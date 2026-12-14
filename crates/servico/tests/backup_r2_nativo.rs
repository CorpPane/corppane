//! Backup R2 nativo (N4e, `CADERNO-3` `C3-34..C3-37`): executor contra um S3 falso local.
//!
//! O "R2" é um servidor HTTP em `127.0.0.1` (TCP puro, sem rede externa): o DNS do teste devolve um
//! IP público para passar pela guarda `R12` e o conector liga tudo no servidor local. O servidor
//! confere `x-amz-content-sha256` contra o corpo, exige `Authorization` SigV4 e guarda cada pedido
//! cru para provar que a chave secreta nunca trafega.
//!
//! - backup → restaurar em pasta vazia → mesmas tabelas, linhas e `user_version`; escrita
//!   concorrente durante a cópia não quebra a consistência; staging limpo;
//! - falha de rede no meio (um `500` isolado e a rede caindo de vez): o backup novo não fica
//!   restaurável, o anterior continua inteiro e é o que a restauração escolhe;
//! - retenção: só sai backup deste executor (o de outra origem fica), resto incompleto velho sai,
//!   o que acabou de subir nunca sai;
//! - adulteração de um byte, chave errada e pasta de destino não vazia: nada é restaurado;
//! - agendador: cron devido ou não.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_equipe::c3::backup_r2::{PoliticaRetencaoBackup, TipoArtefatoBackup};
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use servico::backup_r2_exec::{
    BancoOrigem, DestinoR2, PedidoBackup, criado_em_do_id, executar_backup, gerar_chave_mestra,
    inspecionar_sqlite, listar_backups, novo_backup_id, restaurar_em_pasta, versoes_suportadas,
};
use servico::backup_r2_s3::{ClienteS3, CredenciaisR2, TransporteR2};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

const BUCKET: &str = "bk-teste";
const ID_TESTE: &str = "id-de-teste-r2";
const SEGREDO_TESTE: &str = "segredo-de-teste-r2-nao-e-real-0123456789";
const T0: i64 = 1_765_600_000; // 13/12/2025 04:26:40 UTC

// ------------------------------------------------------------ S3 falso

#[derive(Default)]
struct EstadoS3 {
    objetos: Mutex<BTreeMap<String, Vec<u8>>>,
    pedidos_crus: Mutex<Vec<Vec<u8>>>,
    puts: AtomicUsize,
    /// Responde 500 ao PUT de número N (1 = o primeiro), uma vez.
    falhar_put_n: AtomicUsize,
    /// Rede caída: fecha toda conexão sem responder.
    rede_caida: AtomicBool,
    /// Cai a rede a partir do PUT de número N.
    cair_no_put_n: AtomicUsize,
}

fn decodificar_pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap();
            out.push(u8::from_str_radix(h, 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn resposta(status: u16, corpo: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nContent-Type: application/xml\r\nConnection: close\r\n\r\n",
        corpo.len()
    )
    .into_bytes();
    r.extend_from_slice(corpo);
    r
}

fn xml_escapar(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn atender(mut s: TcpStream, e: Arc<EstadoS3>) {
    if e.rede_caida.load(Ordering::SeqCst) {
        return;
    }
    let mut buf = Vec::new();
    let mut tmp = [0u8; 65536];
    let fim_cab = loop {
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
    };
    let cab = String::from_utf8_lossy(&buf[..fim_cab]).to_string();
    let mut linhas = cab.split("\r\n");
    let primeira = linhas.next().unwrap().to_owned();
    let mut headers = BTreeMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let tam: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < fim_cab + tam {
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let corpo = buf[fim_cab..fim_cab + tam].to_vec();
    e.pedidos_crus.lock().unwrap().push(buf.clone());

    let mut partes = primeira.split(' ');
    let metodo = partes.next().unwrap().to_owned();
    let alvo = partes.next().unwrap().to_owned();
    let (caminho, consulta) = alvo.split_once('?').unwrap_or((alvo.as_str(), ""));
    let caminho = decodificar_pct(caminho);
    let resto = caminho
        .strip_prefix(&format!("/{BUCKET}"))
        .expect("caminho no estilo /bucket/chave");
    let chave = resto.trim_start_matches('/').to_owned();

    let auth = headers.get("authorization").cloned().unwrap_or_default();
    if !auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ID_TESTE}/"))
        || !auth.contains("/auto/s3/aws4_request")
    {
        let _ = s.write_all(&resposta(403, b"<Error/>")).await;
        return;
    }
    let hash: String = Sha256::digest(&corpo)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    if headers.get("x-amz-content-sha256") != Some(&hash) {
        let _ = s
            .write_all(&resposta(400, b"<Error>XAmzContentSHA256Mismatch</Error>"))
            .await;
        return;
    }

    let r = match metodo.as_str() {
        "PUT" => {
            let n = e.puts.fetch_add(1, Ordering::SeqCst) + 1;
            if e.cair_no_put_n.load(Ordering::SeqCst) == n {
                e.rede_caida.store(true, Ordering::SeqCst);
                return;
            }
            if e.falhar_put_n.load(Ordering::SeqCst) == n {
                e.falhar_put_n.store(0, Ordering::SeqCst);
                resposta(500, b"<Error>InternalError</Error>")
            } else {
                e.objetos.lock().unwrap().insert(chave, corpo);
                resposta(200, b"")
            }
        }
        "DELETE" => {
            e.objetos.lock().unwrap().remove(&chave);
            resposta(204, b"")
        }
        "GET" if chave.is_empty() => {
            let q: BTreeMap<String, String> = consulta
                .split('&')
                .filter(|p| !p.is_empty())
                .filter_map(|p| p.split_once('='))
                .map(|(k, v)| (decodificar_pct(k), decodificar_pct(v)))
                .collect();
            assert_eq!(q.get("list-type").map(String::as_str), Some("2"));
            let prefixo = q.get("prefix").cloned().unwrap_or_default();
            let max: usize = q
                .get("max-keys")
                .and_then(|m| m.parse().ok())
                .unwrap_or(1000);
            // Páginas de 3 chaves para exercitar a continuação.
            let pagina = max.min(3);
            let depois = q.get("continuation-token").cloned().unwrap_or_default();
            let objs = e.objetos.lock().unwrap();
            let todos: Vec<(&String, &Vec<u8>)> = objs
                .iter()
                .filter(|(k, _)| k.starts_with(&prefixo) && k.as_str() > depois.as_str())
                .collect();
            let mut xml = String::from("<?xml version=\"1.0\"?><ListBucketResult>");
            for (k, v) in todos.iter().take(pagina) {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size></Contents>",
                    xml_escapar(k),
                    v.len()
                ));
            }
            if todos.len() > pagina {
                xml.push_str(&format!(
                    "<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>",
                    xml_escapar(todos[pagina - 1].0)
                ));
            } else {
                xml.push_str("<IsTruncated>false</IsTruncated>");
            }
            xml.push_str("</ListBucketResult>");
            resposta(200, xml.as_bytes())
        }
        "GET" => match e.objetos.lock().unwrap().get(&chave) {
            Some(v) => resposta(200, v),
            None => resposta(404, b"<Error>NoSuchKey</Error>"),
        },
        _ => resposta(405, b""),
    };
    let _ = s.write_all(&r).await;
    let _ = s.shutdown().await;
}

async fn s3_falso() -> (u16, Arc<EstadoS3>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let estado = Arc::new(EstadoS3::default());
    let e2 = Arc::clone(&estado);
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(atender(s, Arc::clone(&e2)));
        }
    });
    (porta, estado)
}

struct DnsPublico;
impl ResolvedorDns for DnsPublico {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

/// Liga qualquer destino ao S3 falso (o "TLS" do teste é TCP puro).
struct ConectorLocal(u16);
impl ConectorTransporte for ConectorLocal {
    fn conectar<'a>(&'a self, _d: &'a DestinoPinado, _t: Duration) -> FutConectar<'a> {
        let porta = self.0;
        Box::pin(async move {
            let s = TcpStream::connect(("127.0.0.1", porta))
                .await
                .map_err(|e| Recusa::nova(502, format!("tcp de teste: {e}")))?;
            Ok(Box::new(s) as Box<dyn FluxoHttp>)
        })
    }
}

fn destino(porta: u16) -> DestinoR2 {
    let cliente = ClienteS3::novo(
        "https://conta-teste.r2.exemplo",
        BUCKET,
        CredenciaisR2 {
            access_key_id: Zeroizing::new(ID_TESTE.to_owned()),
            secret_access_key: Zeroizing::new(SEGREDO_TESTE.to_owned()),
        },
        TransporteR2 {
            dns: Arc::new(DnsPublico),
            conector: Arc::new(ConectorLocal(porta)),
        },
    );
    DestinoR2::novo(cliente, "nucleo")
}

// ------------------------------------------------------------ bancos de teste

async fn banco(caminho: &Path, uv: u32) -> SqlitePool {
    let opc = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opc)
        .await
        .unwrap();
    for sql in [
        "CREATE TABLE pessoas (id INTEGER PRIMARY KEY, nome TEXT NOT NULL)".to_owned(),
        "CREATE TABLE notas (id INTEGER PRIMARY KEY, pessoa INTEGER NOT NULL REFERENCES pessoas(id), \
         texto TEXT NOT NULL, dado BLOB)"
            .to_owned(),
        "CREATE TABLE \"nome com \"\"aspas\"\"\" (x INTEGER)".to_owned(),
        "CREATE VIRTUAL TABLE busca_notas USING fts5(texto)".to_owned(),
        format!("PRAGMA user_version = {uv}"),
    ] {
        sqlx::query(&sql).execute(&pool).await.unwrap();
    }
    for i in 0..50_i64 {
        sqlx::query("INSERT INTO pessoas (id, nome) VALUES (?1, ?2)")
            .bind(i)
            .bind(format!("pessoa {i} ção"))
            .execute(&pool)
            .await
            .unwrap();
    }
    // ~1,6 MiB de dados pouco compressíveis: mais de um chunk de 1 MiB na cifra.
    for i in 0..200_i64 {
        let dado: Vec<u8> = (0..8192_u32)
            .map(|j| Sha256::digest((i * 8192 + i64::from(j)).to_le_bytes())[0])
            .collect();
        sqlx::query("INSERT INTO notas (pessoa, texto, dado) VALUES (?1, ?2, ?3)")
            .bind(i % 50)
            .bind(format!("nota {i}"))
            .bind(dado)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO busca_notas (texto) VALUES (?1)")
            .bind(format!("nota {i}"))
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO \"nome com \"\"aspas\"\"\" (x) VALUES (1), (2)")
        .execute(&pool)
        .await
        .unwrap();
    pool
}

struct Bancos {
    _dir: tempfile::TempDir,
    origem: Vec<BancoOrigem>,
    staging: std::path::PathBuf,
}

async fn bancos() -> Bancos {
    let dir = tempfile::tempdir().unwrap();
    let n = banco(
        &dir.path().join("nucleo.db"),
        nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO,
    )
    .await;
    let e = banco(
        &dir.path().join("eventos.db"),
        nucleo_fundacao::esquema::VERSAO_ESQUEMA_EVENTOS,
    )
    .await;
    let staging = dir.path().join("staging");
    Bancos {
        origem: vec![
            BancoOrigem {
                nome: "nucleo.db",
                tipo: TipoArtefatoBackup::BancoNucleo,
                pool: n,
            },
            BancoOrigem {
                nome: "eventos.db",
                tipo: TipoArtefatoBackup::BancoEventos,
                pool: e,
            },
        ],
        staging,
        _dir: dir,
    }
}

fn politica(diarios: u32) -> PoliticaRetencaoBackup {
    PoliticaRetencaoBackup {
        retencao_diarios: diarios,
        retencao_semanais: 0,
        retencao_mensais: 0,
    }
}

async fn fazer_backup(
    d: &DestinoR2,
    b: &Bancos,
    chave: &nucleo_equipe::c3::backup_r2::ChaveBackupMestra,
    quando: i64,
    pol: PoliticaRetencaoBackup,
) -> Result<(String, servico::backup_r2_exec::ResultadoBackup), String> {
    let id = novo_backup_id(quando).unwrap();
    let p = PedidoBackup {
        backup_id: &id,
        criado_em_s: quando,
        bancos: &b.origem,
        raiz_staging: &b.staging,
        chave,
        versao_nucleo: "0.0.0-teste",
        politica: pol,
    };
    executar_backup(d, &p).await.map(|r| (id, r))
}

/// Conteúdo de um banco (tabelas comuns e linhas, em ordem) para comparar dois arquivos.
async fn conteudo(caminho: &Path) -> (i64, String) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(caminho)
                .read_only(true),
        )
        .await
        .unwrap();
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    let pessoas: String = sqlx::query_scalar(
        "SELECT group_concat(id || '=' || nome, '|') FROM (SELECT * FROM pessoas ORDER BY id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let notas: String = sqlx::query_scalar(
        "SELECT group_concat(id || ':' || pessoa || ':' || texto || ':' || hex(dado), '|') \
           FROM (SELECT * FROM notas ORDER BY id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let fts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM busca_notas WHERE busca_notas MATCH 'nota'")
            .fetch_one(&pool)
            .await
            .unwrap();
    pool.close().await;
    let h: String = Sha256::digest(format!("{pessoas}#{notas}#{fts}").as_bytes())
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    (uv, h)
}

// ------------------------------------------------------------ testes

#[tokio::test]
async fn backup_e_restauracao_em_pasta_vazia() {
    let (porta, s3) = s3_falso().await;
    let d = destino(porta);
    let b = bancos().await;
    let (chave, _) = gerar_chave_mestra().unwrap();

    // Escrita concorrente durante a cópia (TC3-29): o retrato é consistente.
    let pool_n = b.origem[0].pool.clone();
    let antes: i64 = sqlx::query_scalar("SELECT count(*) FROM pessoas")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    let escritor = tokio::spawn(async move {
        for i in 1000..1200_i64 {
            sqlx::query("INSERT INTO pessoas (id, nome) VALUES (?1, 'concorrente')")
                .bind(i)
                .execute(&pool_n)
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
    });
    let (id, res) = fazer_backup(&d, &b, &chave, T0, politica(14))
        .await
        .unwrap();
    escritor.await.unwrap();
    assert_eq!(res.bancos_qtd, 2);
    assert!(res.aviso_retencao.is_none());
    assert!(res.tamanho_cifrado_bytes > 2 * 1024 * 1024);
    assert_eq!(res.manifesto_hmac.len(), 64);
    assert!(
        std::fs::read_dir(&b.staging).unwrap().next().is_none(),
        "o staging some depois do backup"
    );

    // No bucket: partes cifradas e o manifesto; nada em claro.
    {
        let objs = s3.objetos.lock().unwrap();
        assert!(objs.contains_key(&format!("nucleo/{id}/manifesto.json")));
        assert!(objs.contains_key(&format!("nucleo/{id}/nucleo.db/00000")));
        assert!(objs.contains_key(&format!("nucleo/{id}/eventos.db/00000")));
        for (k, v) in objs.iter() {
            if !k.ends_with("manifesto.json") {
                assert!(
                    !v.windows(15).any(|w| w == b"SQLite format 3"),
                    "{k} não pode ir em claro"
                );
                assert!(!v.windows(7).any(|w| w == b"pessoa "), "{k} vazou texto");
            }
        }
    }
    // A chave secreta nunca trafega (só a assinatura).
    for p in s3.pedidos_crus.lock().unwrap().iter() {
        assert!(
            !p.windows(SEGREDO_TESTE.len())
                .any(|w| w == SEGREDO_TESTE.as_bytes())
        );
    }

    let lista = listar_backups(&d).await.unwrap();
    assert_eq!(lista.len(), 1);
    assert!(lista[0].completo);
    assert_eq!(lista[0].criado_em, T0);

    // Restaurar sem id: o completo mais novo.
    let alvo = tempfile::tempdir().unwrap();
    let pasta = alvo.path().join("restaurado");
    let r = restaurar_em_pasta(&d, None, &chave, &pasta, &versoes_suportadas())
        .await
        .unwrap();
    assert_eq!(r.backup_id, id);
    assert_eq!(r.bancos.len(), 2);
    let mut nomes: Vec<String> = std::fs::read_dir(&pasta)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    nomes.sort();
    assert_eq!(
        nomes,
        vec!["eventos.db", "nucleo.db"],
        "sem staging nem .cifrado"
    );

    // Mesmo conteúdo do original (eventos.db sem escrita concorrente: idêntico).
    let dir_orig = b._dir.path();
    assert_eq!(
        conteudo(&pasta.join("eventos.db")).await,
        conteudo(&dir_orig.join("eventos.db")).await
    );
    let rel_rest = inspecionar_sqlite(&pasta.join("nucleo.db"), "nucleo.db")
        .await
        .unwrap();
    assert_eq!(rel_rest.integrity_check, "ok");
    assert_eq!(
        rel_rest.user_version,
        i64::from(nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO)
    );
    let n_rest = rel_rest.contagens_tabelas["pessoas"] as i64;
    assert!(
        (antes..=antes + 200).contains(&n_rest),
        "retrato consistente: {n_rest}"
    );
    assert!(
        !rel_rest.contagens_tabelas.contains_key("busca_notas"),
        "virtual fora da contagem"
    );
    assert_eq!(rel_rest.contagens_tabelas["nome com \"aspas\""], 2);
    for bk in &r.bancos {
        let bytes = std::fs::read(pasta.join(&bk.nome)).unwrap();
        let h: String = Sha256::digest(&bytes)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(h, bk.sha256);
    }

    // Destino não vazio: recusa sem tocar.
    let r2 = restaurar_em_pasta(&d, Some(&id), &chave, &pasta, &versoes_suportadas()).await;
    assert!(r2.unwrap_err().contains("vazia"));
}

#[tokio::test]
async fn falha_de_rede_nao_estraga_o_anterior() {
    let (porta, s3) = s3_falso().await;
    let d = destino(porta);
    let b = bancos().await;
    let (chave, _) = gerar_chave_mestra().unwrap();

    let (id_a, _) = fazer_backup(&d, &b, &chave, T0, politica(14))
        .await
        .unwrap();
    let objs_a: BTreeMap<String, Vec<u8>> = s3.objetos.lock().unwrap().clone();

    // 1) Um 500 isolado no meio do envio: falha, e o que subiu deste id é apagado.
    let puts = s3.puts.load(Ordering::SeqCst);
    s3.falhar_put_n.store(puts + 3, Ordering::SeqCst);
    let e = fazer_backup(&d, &b, &chave, T0 + 3600, politica(14)).await;
    assert!(e.is_err());
    assert_eq!(
        *s3.objetos.lock().unwrap(),
        objs_a,
        "só o backup anterior, intacto"
    );

    // 2) A rede cai de vez no meio: sobram partes sem manifesto (incompleto), nunca restaurado.
    let puts = s3.puts.load(Ordering::SeqCst);
    s3.cair_no_put_n.store(puts + 2, Ordering::SeqCst);
    let e = fazer_backup(&d, &b, &chave, T0 + 7200, politica(14)).await;
    assert!(e.unwrap_err().contains("rede"), "erro de rede, sem segredo");
    s3.rede_caida.store(false, Ordering::SeqCst);
    s3.cair_no_put_n.store(0, Ordering::SeqCst);
    for (k, v) in &objs_a {
        assert_eq!(
            s3.objetos.lock().unwrap().get(k),
            Some(v),
            "{k} do anterior intacto"
        );
    }
    let lista = listar_backups(&d).await.unwrap();
    assert_eq!(lista.iter().filter(|b| b.completo).count(), 1);
    assert_eq!(lista.iter().find(|b| b.completo).unwrap().backup_id, id_a);
    assert!(
        lista.iter().any(|b| !b.completo),
        "resto incompleto visível"
    );

    let alvo = tempfile::tempdir().unwrap();
    let r = restaurar_em_pasta(
        &d,
        None,
        &chave,
        &alvo.path().join("r"),
        &versoes_suportadas(),
    )
    .await
    .unwrap();
    assert_eq!(r.backup_id, id_a, "a restauração escolhe o último completo");

    // O incompleto pedido por id: recusado, sem banco na pasta.
    let incompleto = lista
        .iter()
        .find(|b| !b.completo)
        .unwrap()
        .backup_id
        .clone();
    let pasta = alvo.path().join("r2");
    let e = restaurar_em_pasta(&d, Some(&incompleto), &chave, &pasta, &versoes_suportadas()).await;
    assert!(e.unwrap_err().contains("manifesto"));
    assert!(!pasta.join("nucleo.db").exists());
}

#[tokio::test]
async fn retencao_so_apaga_o_que_e_deste_executor() {
    let (porta, s3) = s3_falso().await;
    let d = destino(porta);
    let b = bancos().await;
    let (chave, _) = gerar_chave_mestra().unwrap();
    let dia = 86_400;

    // De outra origem (fica sempre) e um resto incompleto velho deste executor (sai).
    let velho = novo_backup_id(T0 - 3 * dia).unwrap();
    {
        let mut o = s3.objetos.lock().unwrap();
        o.insert(
            "nucleo/backup-antigo-node/orquestrador.db.enc".to_owned(),
            vec![1, 2, 3],
        );
        o.insert(format!("nucleo/{velho}/nucleo.db/00000"), vec![9; 10]);
    }

    // O resto incompleto com mais de 24 h sai já na primeira retenção.
    let (id1, r1) = fazer_backup(&d, &b, &chave, T0, politica(2)).await.unwrap();
    assert_eq!(r1.removidos, vec![velho.clone()]);
    // Dois no mesmo dia: fica o mais novo.
    let (id1b, r1b) = fazer_backup(&d, &b, &chave, T0 + 3600, politica(2))
        .await
        .unwrap();
    assert_eq!(r1b.removidos, vec![id1.clone()]);
    let (id2, _) = fazer_backup(&d, &b, &chave, T0 + dia, politica(2))
        .await
        .unwrap();
    let (id3, r3) = fazer_backup(&d, &b, &chave, T0 + 2 * dia, politica(2))
        .await
        .unwrap();
    assert_eq!(
        r3.removidos,
        vec![id1b.clone()],
        "2 diários: o do primeiro dia sai"
    );

    let ids: Vec<String> = listar_backups(&d)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.backup_id)
        .collect();
    assert_eq!(ids, vec![id3.clone(), id2.clone()]);
    let o = s3.objetos.lock().unwrap();
    assert!(o.contains_key("nucleo/backup-antigo-node/orquestrador.db.enc"));
    assert!(!o.keys().any(|k| k.contains(&id1b) || k.contains(&velho)));
    assert!(criado_em_do_id(&id3).is_some());
}

#[tokio::test]
async fn adulteracao_e_chave_errada_nao_restauram() {
    let (porta, s3) = s3_falso().await;
    let d = destino(porta);
    let b = bancos().await;
    let (chave, _) = gerar_chave_mestra().unwrap();
    let (id, _) = fazer_backup(&d, &b, &chave, T0, politica(14))
        .await
        .unwrap();
    let alvo = tempfile::tempdir().unwrap();

    // Chave errada: o HMAC do manifesto falha antes de qualquer artefato.
    let (outra, _) = gerar_chave_mestra().unwrap();
    let pasta = alvo.path().join("chave-errada");
    let e = restaurar_em_pasta(&d, Some(&id), &outra, &pasta, &versoes_suportadas()).await;
    assert!(e.unwrap_err().contains("HMAC"));
    assert!(!pasta.join("nucleo.db").exists());

    // Um byte trocado numa parte: a tag GCM falha, nada vai para a pasta.
    {
        let mut o = s3.objetos.lock().unwrap();
        let parte = o.get_mut(&format!("nucleo/{id}/nucleo.db/00000")).unwrap();
        parte[4000] ^= 0x01;
    }
    let pasta = alvo.path().join("adulterado");
    assert!(
        restaurar_em_pasta(&d, Some(&id), &chave, &pasta, &versoes_suportadas())
            .await
            .is_err()
    );
    assert!(!pasta.join("nucleo.db").exists());
    assert!(!pasta.join("eventos.db").exists());

    // user_version desconhecida (P9): recusada.
    {
        let mut o = s3.objetos.lock().unwrap();
        let parte = o.get_mut(&format!("nucleo/{id}/nucleo.db/00000")).unwrap();
        parte[4000] ^= 0x01;
    }
    let mut versoes = versoes_suportadas();
    versoes.nucleo_max = versoes.nucleo_min;
    let pasta = alvo.path().join("versao");
    let e = restaurar_em_pasta(&d, Some(&id), &chave, &pasta, &versoes).await;
    assert!(e.unwrap_err().contains("user_version"));
    assert!(!pasta.join("nucleo.db").exists());
}

#[test]
fn agendador_respeita_o_cron() {
    use servico::c3_admin::backup_agendado_devido;
    let hora = 3_600_000_i64;
    // 13/12/2025 04:00:00 UTC
    let base = 1_765_598_400_000_i64;
    assert!(!backup_agendado_devido(
        "0 * * * *",
        base,
        base + hora - 60_000
    ));
    assert!(backup_agendado_devido("0 * * * *", base, base + hora));
    assert!(
        backup_agendado_devido("0 * * * *", base, base + 10 * hora),
        "atrasado roda uma vez"
    );
    assert!(!backup_agendado_devido("0 4 * * *", base, base + 23 * hora));
    assert!(backup_agendado_devido("0 4 * * *", base, base + 24 * hora));
    assert!(!backup_agendado_devido(
        "isto não é cron",
        base,
        base + 24 * hora
    ));
}
