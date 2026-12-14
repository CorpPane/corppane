//! Executor do backup cifrado em R2 (`CADERNO-3` `C3-34..C3-37`, `C3-39`).
//!
//! O domínio (cifra, manifesto, retenção, máquina de restauração) é o de
//! `nucleo_equipe::c3::backup_r2`; aqui ficam as partes que tocam disco, banco e rede:
//!
//! 1. **Cópia consistente** (`C3-34.2`): `VACUUM INTO` de cada banco num staging `0700` dentro da
//!    pasta de dados (nunca cópia crua de `.db` aberto). Na cópia: `integrity_check == ok`,
//!    `foreign_key_check` vazio, `user_version` e contagem de linhas de toda tabela comum (as
//!    virtuais ficam de fora; as tabelas-sombra delas entram). Falhou, aborta antes de enviar.
//! 2. **Cifra** (`C3-35`): `cifrar_artefato_streaming` de arquivo para arquivo (memória limitada a
//!    um chunk de 1 MiB), sal e nonces CSPRNG, manifesto assinado com HMAC.
//! 3. **Envio** (`C3-36`): o artefato cifrado vai em partes de 8 MiB
//!    (`<prefixo><backup_id>/<artefato>/<00000>`) e o `manifesto.json` por **último**: backup sem
//!    manifesto é incompleto e nunca é restaurado nem conta para a retenção. Depois, a listagem
//!    confere o tamanho de cada objeto.
//! 4. **Retenção** (`C3-36.3`): só depois de um envio conferido; `planejar_retencao_r2` sobre os
//!    backups completos do bucket. Só apaga ids no formato deste executor (`bk-AAAAMMDDTHHMMSSZ-…`)
//!    e restos incompletos com mais de 24 h. O backup que acabou de subir nunca sai.
//! 5. **Falha**: o staging some, os objetos já enviados deste id são apagados (melhor esforço) e
//!    os backups anteriores não são tocados.
//! 6. **Restauração em pasta vazia** (`C3-37.1`, etapas 1 a 4): baixa o manifesto, confere o
//!    HMAC em tempo constante antes de qualquer artefato, baixa e decifra em streaming, confere
//!    `integrity_check`, `foreign_key_check`, `user_version` suportada e contagem exata por
//!    tabela, e só então põe `nucleo.db`/`eventos.db` na pasta. A troca a quente dos bancos de um
//!    serviço no ar (etapas 5 a 7) não é feita aqui.
//!
//! A chave mestra de backup mora num arquivo `0600` na pasta de dados, fora de qualquer artefato
//! (`C3-35.1`). Nada de credencial em erro, log ou `Debug`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nucleo_equipe::c3::autenticacao_2fa::{codificar_base32_rfc4648, decodificar_base32_rfc4648};
use nucleo_equipe::c3::backup_r2::{
    CHAVE_BACKUP_MESTRA_MIN_BYTES, ChaveBackupMestra, ContextoStagingRestauracao,
    CorpoManifestoBackup, ManifestoBackup, MaquinaRestauracaoBackup, MetadadosArtefatoCifragem,
    MetodoExtracaoSqlite, PoliticaRetencaoBackup, RelatorioIntegridadeSqlite, SAL_BACKUP_BYTES,
    SnapshotRetencao, TAMANHO_CHUNK_BACKUP_BYTES, TipoArtefatoBackup, VERSAO_FORMATO_BACKUP,
    VersoesEsquemaSuportadas, assinar_manifesto_backup, cifrar_artefato_streaming,
    derivar_chaves_snapshot, gerar_nonce_base_artefato_csprng, planejar_retencao_r2,
    validar_backup_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use sqlx::{Connection, Row, SqliteConnection};
use zeroize::Zeroizing;

use crate::backup_r2_s3::ClienteS3;

/// Tamanho de cada objeto enviado ao R2 (um artefato cifrado vira várias partes).
pub const PARTE_BYTES: usize = 8 * 1024 * 1024;
/// Nome do manifesto dentro da pasta do backup no bucket.
pub const NOME_MANIFESTO: &str = "manifesto.json";
/// Arquivo da chave mestra de backup (Base32, `0600`) na pasta de dados.
pub const ARQUIVO_CHAVE_MESTRA: &str = "backup-r2-chave-mestra.key";
/// Pasta de staging (`0700`) na pasta de dados.
pub const PASTA_STAGING: &str = "backup-r2-staging";
/// Teto do manifesto baixado.
const MAX_MANIFESTO_BYTES: usize = 4 * 1024 * 1024;
/// Restos incompletos (sem manifesto) mais velhos que isto saem na retenção.
const IDADE_RESTO_INCOMPLETO_S: i64 = 24 * 3600;
/// Prefixo dos ids deste executor.
const PREFIXO_ID: &str = "bk-";

// ------------------------------------------------------------ destino

/// Bucket e prefixo de um backup (`prefixo` sempre termina em `/`).
#[derive(Debug, Clone)]
pub struct DestinoR2 {
    pub cliente: ClienteS3,
    pub prefixo: String,
}

impl DestinoR2 {
    pub fn novo(cliente: ClienteS3, prefixo: &str) -> Self {
        let mut p = prefixo.trim().trim_start_matches('/').to_owned();
        if !p.is_empty() && !p.ends_with('/') {
            p.push('/');
        }
        Self {
            cliente,
            prefixo: p,
        }
    }

    fn pasta_backup(&self, backup_id: &str) -> String {
        format!("{}{backup_id}/", self.prefixo)
    }

    fn chave_manifesto(&self, backup_id: &str) -> String {
        format!("{}{NOME_MANIFESTO}", self.pasta_backup(backup_id))
    }

    fn chave_parte(&self, backup_id: &str, artefato: &str, indice: usize) -> String {
        format!("{}{artefato}/{indice:05}", self.pasta_backup(backup_id))
    }
}

// ------------------------------------------------------------ ids e chave mestra

fn aleatorio<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| "aleatório do sistema indisponível".to_owned())?;
    Ok(b)
}

/// `bk-AAAAMMDDTHHMMSSZ-<8 hex>` (28 caracteres, `validar_backup_id`).
pub fn novo_backup_id(agora_s: i64) -> Result<String, String> {
    let t = time::OffsetDateTime::from_unix_timestamp(agora_s)
        .map_err(|_| "relógio fora da faixa".to_owned())?;
    let r: [u8; 4] = aleatorio()?;
    let sufixo: String = r.iter().map(|x| format!("{x:02x}")).collect();
    let id = format!(
        "{PREFIXO_ID}{:04}{:02}{:02}T{:02}{:02}{:02}Z-{sufixo}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    validar_backup_id(&id).map_err(|e| e.mensagem)?;
    Ok(id)
}

/// Instante (segundos UTC) de um id deste executor; `None` para id de outra origem.
pub fn criado_em_do_id(id: &str) -> Option<i64> {
    let resto = id.strip_prefix(PREFIXO_ID)?;
    let (data, sufixo) = resto.split_once('-')?;
    if data.len() != 16
        || sufixo.len() != 8
        || !sufixo.bytes().all(|b| b.is_ascii_hexdigit())
        || data.as_bytes().get(8) != Some(&b'T')
        || data.as_bytes().get(15) != Some(&b'Z')
    {
        return None;
    }
    let n = |a: usize, b: usize| data.get(a..b)?.parse::<u32>().ok();
    let mes = time::Month::try_from(u8::try_from(n(4, 6)?).ok()?).ok()?;
    let dia = time::Date::from_calendar_date(
        i32::try_from(n(0, 4)?).ok()?,
        mes,
        u8::try_from(n(6, 8)?).ok()?,
    )
    .ok()?;
    let hora = time::Time::from_hms(
        u8::try_from(n(9, 11)?).ok()?,
        u8::try_from(n(11, 13)?).ok()?,
        u8::try_from(n(13, 15)?).ok()?,
    )
    .ok()?;
    Some(
        time::PrimitiveDateTime::new(dia, hora)
            .assume_utc()
            .unix_timestamp(),
    )
}

/// Gera uma chave mestra nova (32 bytes CSPRNG) e o texto Base32 que a pessoa guarda.
pub fn gerar_chave_mestra() -> Result<(ChaveBackupMestra, Zeroizing<String>), String> {
    let bytes = Zeroizing::new(aleatorio::<CHAVE_BACKUP_MESTRA_MIN_BYTES>()?);
    let texto = Zeroizing::new(codificar_base32_rfc4648(bytes.as_slice()));
    let chave = ChaveBackupMestra::nova(bytes.to_vec()).map_err(|e| e.mensagem)?;
    Ok((chave, texto))
}

/// Lê a chave mestra do texto Base32 (espaços e hífens ignorados, maiúsculas ou minúsculas).
pub fn chave_mestra_do_texto(texto: &str) -> Result<ChaveBackupMestra, String> {
    let limpo: Zeroizing<String> = Zeroizing::new(
        texto
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect(),
    );
    let bytes = Zeroizing::new(
        decodificar_base32_rfc4648(&limpo)
            .map_err(|_| "chave de backup inválida (Base32 esperado)".to_owned())?,
    );
    ChaveBackupMestra::nova(bytes.to_vec())
        .map_err(|_| "chave de backup curta demais (mínimo de 256 bits)".to_owned())
}

pub fn caminho_chave_mestra(pasta_dados: &Path) -> PathBuf {
    pasta_dados.join(ARQUIVO_CHAVE_MESTRA)
}

/// Grava a chave mestra num arquivo novo `0600`. `Ok(false)` se já existe (nada muda).
pub fn gravar_chave_mestra_nova(caminho: &Path, texto: &str) -> Result<bool, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let aberto = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(caminho);
    let mut f = match aberto {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(format!("gravar a chave de backup: {}", e.kind())),
    };
    f.write_all(texto.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("gravar a chave de backup: {}", e.kind()))?;
    Ok(true)
}

/// Lê a chave mestra de um arquivo que tem de ser `0600` (nunca de argumento).
pub fn ler_chave_mestra_arquivo(caminho: &Path) -> Result<ChaveBackupMestra, String> {
    let meta = fs::symlink_metadata(caminho)
        .map_err(|_| format!("chave de backup ausente em {}", caminho.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} não é um arquivo comum", caminho.display()));
    }
    crate::config::chave_privada(caminho)?;
    let texto = Zeroizing::new(
        fs::read_to_string(caminho).map_err(|e| format!("ler a chave de backup: {}", e.kind()))?,
    );
    chave_mestra_do_texto(&texto)
}

/// Faixas de `user_version` que este binário sabe abrir (`P9`: desconhecida é recusada).
pub fn versoes_suportadas() -> VersoesEsquemaSuportadas {
    use nucleo_fundacao::esquema as e;
    VersoesEsquemaSuportadas {
        nucleo_min: i64::from(e::VERSAO_ESQUEMA_LEGADO_MIN),
        nucleo_max: i64::from(e::VERSAO_ESQUEMA_NUCLEO),
        eventos_min: 1,
        eventos_max: i64::from(e::VERSAO_ESQUEMA_EVENTOS),
        app_max: i64::MAX,
    }
}

// ------------------------------------------------------------ disco

/// Cria (se faltar) uma pasta `0700` que não seja link simbólico, e confere o modo.
fn pasta_0700(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(format!("{} não é uma pasta comum", p.display()));
        }
        Ok(_) => {}
        Err(_) => fs::DirBuilder::new()
            .mode(0o700)
            .create(p)
            .map_err(|e| format!("criar pasta {}: {}", p.display(), e.kind()))?,
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("pasta {} em 0700: {}", p.display(), e.kind()))
}

fn sha256_arquivo(p: &Path) -> Result<String, String> {
    let mut f = BufReader::new(fs::File::open(p).map_err(|e| format!("abrir: {}", e.kind()))?);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("ler: {}", e.kind()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|x| format!("{x:02x}")).collect())
}

fn ler_parte(p: &Path, inicio: u64, max: usize) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(p).map_err(|e| format!("abrir artefato: {}", e.kind()))?;
    f.seek(SeekFrom::Start(inicio))
        .map_err(|e| format!("posicionar artefato: {}", e.kind()))?;
    let mut buf = Vec::with_capacity(max);
    f.take(max as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("ler artefato: {}", e.kind()))?;
    Ok(buf)
}

async fn em_bloqueio<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| "tarefa de disco interrompida".to_owned())?
}

// ------------------------------------------------------------ inspeção SQLite

/// Escapa um nome de tabela vindo do próprio `sqlite_master` como identificador entre aspas.
fn identificador(nome: &str) -> String {
    format!("\"{}\"", nome.replace('"', "\"\""))
}

/// `integrity_check`, `foreign_key_check`, `user_version` e contagem de linhas de toda tabela
/// comum de um arquivo SQLite, aberto só para leitura (`C3-34.3`, `C3-37.1.4`).
pub async fn inspecionar_sqlite(
    caminho: &Path,
    nome_artefato: &str,
) -> Result<RelatorioIntegridadeSqlite, String> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .read_only(true)
        .foreign_keys(true);
    let mut c = SqliteConnection::connect_with(&opcoes)
        .await
        .map_err(|e| format!("abrir {nome_artefato} para conferir: {e}"))?;
    let resultado = inspecionar_conexao(&mut c, nome_artefato).await;
    let _ = c.close().await;
    resultado
}

async fn inspecionar_conexao(
    c: &mut SqliteConnection,
    nome_artefato: &str,
) -> Result<RelatorioIntegridadeSqlite, String> {
    let erro = |o: &str, e: sqlx::Error| format!("{o} em {nome_artefato}: {e}");
    let checks: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut *c)
        .await
        .map_err(|e| erro("integrity_check", e))?;
    let fks = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut *c)
        .await
        .map_err(|e| erro("foreign_key_check", e))?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *c)
        .await
        .map_err(|e| erro("user_version", e))?;
    let tabelas: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master \
          WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' \
            AND upper(COALESCE(sql, '')) NOT LIKE 'CREATE VIRTUAL TABLE%' \
          ORDER BY name",
    )
    .fetch_all(&mut *c)
    .await
    .map_err(|e| erro("listar tabelas", e))?;
    let mut contagens = BTreeMap::new();
    for t in tabelas {
        let consulta = format!("SELECT COUNT(*) AS n FROM {}", identificador(&t));
        let linha = sqlx::query(&consulta)
            .fetch_one(&mut *c)
            .await
            .map_err(|e| erro("contar linhas", e))?;
        let n: i64 = linha.try_get("n").map_err(|e| erro("contar linhas", e))?;
        contagens.insert(t, u64::try_from(n).unwrap_or(0));
    }
    Ok(RelatorioIntegridadeSqlite {
        nome_artefato: nome_artefato.to_owned(),
        metodo_extracao: MetodoExtracaoSqlite::VacuumInto,
        integrity_check: checks.join("; "),
        foreign_key_violacoes: fks.len(),
        user_version: uv,
        contagens_tabelas: contagens,
    })
}

/// `VACUUM INTO` do banco do `pool` num arquivo novo (`C3-34.2`), em `0600`.
pub async fn vacuum_into(pool: &SqlitePool, destino: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let destino_txt = destino
        .to_str()
        .ok_or_else(|| "caminho de staging não é UTF-8".to_owned())?
        .to_owned();
    if fs::symlink_metadata(destino).is_ok() {
        return Err("arquivo de staging já existe".to_owned());
    }
    sqlx::query("VACUUM INTO ?1")
        .bind(&destino_txt)
        .execute(pool)
        .await
        .map_err(|e| {
            let _ = fs::remove_file(destino);
            format!("VACUUM INTO: {e}")
        })?;
    fs::set_permissions(destino, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cópia em 0600: {}", e.kind()))
}

// ------------------------------------------------------------ backup

/// Um banco a copiar.
pub struct BancoOrigem {
    /// Nome do artefato (`nucleo.db`, `eventos.db`).
    pub nome: &'static str,
    pub tipo: TipoArtefatoBackup,
    pub pool: SqlitePool,
}

/// Pedido de um backup.
pub struct PedidoBackup<'a> {
    pub backup_id: &'a str,
    pub criado_em_s: i64,
    pub bancos: &'a [BancoOrigem],
    /// Pasta (`0700`) onde nasce `<backup_id>/` do staging.
    pub raiz_staging: &'a Path,
    pub chave: &'a ChaveBackupMestra,
    pub versao_nucleo: &'a str,
    pub politica: PoliticaRetencaoBackup,
}

/// O que o backup gravou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoBackup {
    pub manifesto_sha256: String,
    pub manifesto_hmac: String,
    pub tamanho_cifrado_bytes: u64,
    pub bancos_qtd: u64,
    /// Ids apagados pela retenção.
    pub removidos: Vec<String>,
    /// Retenção falhou (o backup em si está bom e conferido).
    pub aviso_retencao: Option<String>,
}

/// Executa um backup completo (cópia, conferência, cifra, envio, conferência do envio e
/// retenção). Em falha, nada do id fica no bucket (melhor esforço) e o staging some.
pub async fn executar_backup(
    destino: &DestinoR2,
    p: &PedidoBackup<'_>,
) -> Result<ResultadoBackup, String> {
    validar_backup_id(p.backup_id).map_err(|e| e.mensagem)?;
    pasta_0700(p.raiz_staging)?;
    let staging = p.raiz_staging.join(p.backup_id);
    if fs::symlink_metadata(&staging).is_ok() {
        return Err("staging deste backup já existe".to_owned());
    }
    pasta_0700(&staging)?;
    let r = backup_em_staging(destino, p, &staging).await;
    let _ = fs::remove_dir_all(&staging);
    match r {
        Ok(mut res) => {
            match aplicar_retencao(destino, &p.politica, p.backup_id, p.criado_em_s).await {
                Ok(removidos) => res.removidos = removidos,
                Err(e) => res.aviso_retencao = Some(e),
            }
            Ok(res)
        }
        Err(e) => {
            apagar_backup(destino, p.backup_id).await.ok();
            Err(e)
        }
    }
}

async fn backup_em_staging(
    destino: &DestinoR2,
    p: &PedidoBackup<'_>,
    staging: &Path,
) -> Result<ResultadoBackup, String> {
    let sal: [u8; SAL_BACKUP_BYTES] = aleatorio()?;
    let chaves =
        Arc::new(derivar_chaves_snapshot(p.chave, &sal, p.backup_id).map_err(|e| e.mensagem)?);

    let mut artefatos = Vec::with_capacity(p.bancos.len());
    for banco in p.bancos {
        let claro = staging.join(banco.nome);
        vacuum_into(&banco.pool, &claro).await?;
        let rel = inspecionar_sqlite(&claro, banco.nome).await?;
        if rel.integrity_check != "ok" || rel.foreign_key_violacoes != 0 {
            return Err(format!(
                "a cópia de {} falhou na conferência de integridade",
                banco.nome
            ));
        }
        let cifrado = staging.join(format!("{}.cifrado", banco.nome));
        let (chaves_b, id, nome, tipo) = (
            Arc::clone(&chaves),
            p.backup_id.to_owned(),
            banco.nome,
            banco.tipo,
        );
        let (claro_b, cifrado_b) = (claro.clone(), cifrado.clone());
        let mut entrada = em_bloqueio(move || {
            let nonce = gerar_nonce_base_artefato_csprng().map_err(|e| e.mensagem)?;
            let leitor = BufReader::new(
                fs::File::open(&claro_b).map_err(|e| format!("abrir cópia: {}", e.kind()))?,
            );
            let escritor = BufWriter::new(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&cifrado_b)
                    .map_err(|e| format!("criar artefato cifrado: {}", e.kind()))?,
            );
            let meta = MetadadosArtefatoCifragem {
                backup_id: &id,
                nome_artefato: nome,
                tipo,
                nonce_base_artefato: &nonce,
                tamanho_chunk: TAMANHO_CHUNK_BACKUP_BYTES,
            };
            cifrar_artefato_streaming(&chaves_b, &meta, leitor, escritor).map_err(|e| e.mensagem)
        })
        .await?;
        let _ = fs::remove_file(&claro);
        entrada.user_version = Some(rel.user_version);
        entrada.contagens_tabelas = Some(rel.contagens_tabelas);
        artefatos.push((entrada, cifrado));
    }

    let corpo = CorpoManifestoBackup {
        versao_formato: VERSAO_FORMATO_BACKUP,
        backup_id: p.backup_id.to_owned(),
        criado_em: p.criado_em_s,
        versao_nucleo: p.versao_nucleo.to_owned(),
        sal_backup_b64: URL_SAFE_NO_PAD.encode(sal),
        nonce_base_b64: None,
        artefatos: artefatos.iter().map(|(e, _)| e.clone()).collect(),
    };
    let manifesto = assinar_manifesto_backup(corpo, &chaves).map_err(|e| e.mensagem)?;
    let manifesto_bytes =
        serde_json::to_vec(&manifesto).map_err(|_| "serializar o manifesto".to_owned())?;

    // Envio: partes de cada artefato, manifesto por último.
    let mut esperados: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_cifrado: u64 = 0;
    for (entrada, cifrado) in &artefatos {
        let tamanho = fs::metadata(cifrado)
            .map_err(|e| format!("tamanho do artefato: {}", e.kind()))?
            .len();
        if tamanho != entrada.tamanho_cifrado {
            return Err("artefato cifrado diverge do manifesto".to_owned());
        }
        total_cifrado = total_cifrado.saturating_add(tamanho);
        let mut inicio: u64 = 0;
        let mut indice = 0usize;
        while inicio < tamanho {
            let arq = cifrado.clone();
            let parte = em_bloqueio(move || ler_parte(&arq, inicio, PARTE_BYTES)).await?;
            if parte.is_empty() {
                return Err("artefato cifrado acabou antes do esperado".to_owned());
            }
            let chave = destino.chave_parte(p.backup_id, &entrada.nome, indice);
            destino.cliente.put(&chave, &parte).await?;
            esperados.insert(chave, parte.len() as u64);
            inicio = inicio.saturating_add(parte.len() as u64);
            indice += 1;
        }
    }
    let chave_manifesto = destino.chave_manifesto(p.backup_id);
    destino
        .cliente
        .put(&chave_manifesto, &manifesto_bytes)
        .await?;
    esperados.insert(chave_manifesto, manifesto_bytes.len() as u64);

    // Conferência do envio pela listagem (tamanho de cada objeto).
    let listados: BTreeMap<String, u64> = destino
        .cliente
        .listar(&destino.pasta_backup(p.backup_id), None)
        .await?
        .into_iter()
        .map(|o| (o.chave, o.tamanho))
        .collect();
    for (chave, tamanho) in &esperados {
        if listados.get(chave) != Some(tamanho) {
            return Err(
                "conferência pós-envio falhou: objeto ausente ou com tamanho errado".to_owned(),
            );
        }
    }

    Ok(ResultadoBackup {
        manifesto_sha256: crate::util::sha256_hex(&manifesto_bytes),
        manifesto_hmac: manifesto.hmac_sha256,
        tamanho_cifrado_bytes: total_cifrado.saturating_add(manifesto_bytes.len() as u64),
        bancos_qtd: artefatos.len() as u64,
        removidos: Vec::new(),
        aviso_retencao: None,
    })
}

/// Apaga todos os objetos de um backup (manifesto primeiro: o que sobrar fica incompleto).
pub async fn apagar_backup(destino: &DestinoR2, backup_id: &str) -> Result<(), String> {
    let pasta = destino.pasta_backup(backup_id);
    destino
        .cliente
        .delete(&destino.chave_manifesto(backup_id))
        .await?;
    for o in destino.cliente.listar(&pasta, None).await? {
        destino.cliente.delete(&o.chave).await?;
    }
    Ok(())
}

// ------------------------------------------------------------ listagem e retenção

/// Um backup visto no bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNoR2 {
    pub backup_id: String,
    pub criado_em: i64,
    pub completo: bool,
    pub bytes: u64,
}

/// Backups deste executor no bucket, do mais novo para o mais velho.
pub async fn listar_backups(destino: &DestinoR2) -> Result<Vec<BackupNoR2>, String> {
    let mut por_id: BTreeMap<String, BackupNoR2> = BTreeMap::new();
    for o in destino.cliente.listar(&destino.prefixo, None).await? {
        let Some(resto) = o.chave.strip_prefix(&destino.prefixo) else {
            continue;
        };
        let Some((id, dentro)) = resto.split_once('/') else {
            continue;
        };
        let Some(criado_em) = criado_em_do_id(id) else {
            continue;
        };
        let b = por_id.entry(id.to_owned()).or_insert_with(|| BackupNoR2 {
            backup_id: id.to_owned(),
            criado_em,
            completo: false,
            bytes: 0,
        });
        b.bytes = b.bytes.saturating_add(o.tamanho);
        if dentro == NOME_MANIFESTO {
            b.completo = true;
        }
    }
    let mut v: Vec<BackupNoR2> = por_id.into_values().collect();
    v.sort_by(|a, b| {
        b.criado_em
            .cmp(&a.criado_em)
            .then(b.backup_id.cmp(&a.backup_id))
    });
    Ok(v)
}

/// Aplica a retenção depois de um envio conferido. Devolve os ids apagados.
pub async fn aplicar_retencao(
    destino: &DestinoR2,
    politica: &PoliticaRetencaoBackup,
    backup_atual: &str,
    agora_s: i64,
) -> Result<Vec<String>, String> {
    let todos = listar_backups(destino).await?;
    let completos: Vec<SnapshotRetencao> = todos
        .iter()
        .filter(|b| b.completo)
        .map(|b| SnapshotRetencao {
            backup_id: b.backup_id.clone(),
            criado_em: b.criado_em,
        })
        .collect();
    let plano = planejar_retencao_r2(&completos, politica).map_err(|e| e.mensagem)?;
    let mut remover: BTreeSet<String> = plano.remover.into_iter().collect();
    for b in &todos {
        if !b.completo && b.criado_em < agora_s.saturating_sub(IDADE_RESTO_INCOMPLETO_S) {
            remover.insert(b.backup_id.clone());
        }
    }
    remover.remove(backup_atual);
    let mut feitos = Vec::with_capacity(remover.len());
    for id in remover {
        apagar_backup(destino, &id).await?;
        feitos.push(id);
    }
    Ok(feitos)
}

// ------------------------------------------------------------ restauração

/// Um banco restaurado e conferido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BancoRestaurado {
    pub nome: String,
    pub sha256: String,
    pub user_version: i64,
    pub tabelas: usize,
    pub linhas: u64,
}

/// Resumo de uma restauração em pasta vazia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResumoRestauracao {
    pub backup_id: String,
    pub criado_em: i64,
    pub pasta: String,
    pub bancos: Vec<BancoRestaurado>,
    pub duracao_ms: u64,
}

/// Restaura um backup (o pedido ou, sem ele, o completo mais novo) numa pasta vazia ou ainda
/// inexistente, conferindo tudo antes de pôr qualquer banco nela (`C3-37.1`, etapas 1 a 4).
pub async fn restaurar_em_pasta(
    destino: &DestinoR2,
    backup_id: Option<&str>,
    chave: &ChaveBackupMestra,
    pasta: &Path,
    versoes: &VersoesEsquemaSuportadas,
) -> Result<ResumoRestauracao, String> {
    let inicio = Instant::now();
    if !pasta.is_absolute() {
        return Err("a pasta de destino tem de ser um caminho absoluto".to_owned());
    }
    match fs::symlink_metadata(pasta) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err("o destino existe e não é uma pasta comum".to_owned());
        }
        Ok(_) => {
            let mut it = fs::read_dir(pasta).map_err(|e| format!("ler destino: {}", e.kind()))?;
            if it.next().is_some() {
                return Err("a pasta de destino tem de estar vazia".to_owned());
            }
        }
        Err(_) => {}
    }
    pasta_0700(pasta)?;

    let id = match backup_id {
        Some(id) => {
            validar_backup_id(id).map_err(|e| e.mensagem)?;
            id.to_owned()
        }
        None => listar_backups(destino)
            .await?
            .into_iter()
            .find(|b| b.completo)
            .map(|b| b.backup_id)
            .ok_or_else(|| "nenhum backup completo no bucket".to_owned())?,
    };

    let staging = pasta.join(".restaurando");
    pasta_0700(&staging)?;
    let r = restaurar_em_staging(destino, &id, chave, pasta, &staging, versoes).await;
    let _ = fs::remove_dir_all(&staging);
    let (criado_em, bancos) = r?;
    Ok(ResumoRestauracao {
        backup_id: id,
        criado_em,
        pasta: pasta.display().to_string(),
        bancos,
        duracao_ms: u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

async fn restaurar_em_staging(
    destino: &DestinoR2,
    id: &str,
    chave: &ChaveBackupMestra,
    pasta: &Path,
    staging: &Path,
    versoes: &VersoesEsquemaSuportadas,
) -> Result<(i64, Vec<BancoRestaurado>), String> {
    // A pessoa que roda a restauração é a administradora da máquina (CLI) ou já passou pelo
    // Nível 3 (rota): a máquina de estados pede as duas confirmações explícitas.
    let mut maquina = MaquinaRestauracaoBackup::iniciar(id, true, true).map_err(|e| e.mensagem)?;
    maquina
        .etapa1_validar_staging(&ContextoStagingRestauracao {
            modo_dir_staging: 0o700,
            aberto_com_o_nofollow: true,
            mesmo_filesystem_dados: true,
        })
        .map_err(|e| e.mensagem)?;

    let bytes = destino
        .cliente
        .get(&destino.chave_manifesto(id), MAX_MANIFESTO_BYTES)
        .await?
        .ok_or_else(|| "backup sem manifesto (incompleto ou inexistente)".to_owned())?;
    let manifesto: ManifestoBackup =
        serde_json::from_slice(&bytes).map_err(|_| "manifesto ilegível".to_owned())?;
    let criado_em = manifesto.criado_em;
    maquina
        .etapa2_autenticar_manifesto(manifesto.clone(), chave)
        .map_err(|e| e.mensagem)?;

    // Download das partes de cada artefato, em ordem, para `<nome>.cifrado`.
    let pasta_backup = destino.pasta_backup(id);
    let listados = destino.cliente.listar(&pasta_backup, None).await?;
    for entrada in &manifesto.artefatos {
        let pref = format!("{pasta_backup}{}/", entrada.nome);
        let mut partes: Vec<&str> = listados
            .iter()
            .filter(|o| o.chave.starts_with(&pref))
            .map(|o| o.chave.as_str())
            .collect();
        partes.sort_unstable();
        let cifrado = staging.join(format!("{}.cifrado", entrada.nome));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cifrado)
            .map_err(|e| format!("criar artefato baixado: {}", e.kind()))?;
        let mut total: u64 = 0;
        for (i, chave_parte) in partes.iter().enumerate() {
            if *chave_parte != format!("{pref}{i:05}") {
                return Err("partes do artefato fora de ordem ou faltando".to_owned());
            }
            let parte = destino
                .cliente
                .get(chave_parte, PARTE_BYTES + 64 * 1024)
                .await?
                .ok_or_else(|| "parte do artefato sumiu do bucket".to_owned())?;
            total = total.saturating_add(parte.len() as u64);
            if total > entrada.tamanho_cifrado {
                return Err("artefato baixado maior que o manifesto".to_owned());
            }
            f.write_all(&parte)
                .map_err(|e| format!("gravar artefato baixado: {}", e.kind()))?;
        }
        f.sync_all()
            .map_err(|e| format!("gravar artefato baixado: {}", e.kind()))?;
        if total != entrada.tamanho_cifrado {
            return Err("artefato baixado incompleto".to_owned());
        }
    }

    // Etapa 3: decifra em streaming conferindo tags, AAD, ordem e SHA-256.
    let staging_b = staging.to_path_buf();
    let qtd = manifesto.artefatos.len();
    let mut maquina = em_bloqueio(move || {
        maquina
            .etapa3_decifrar_artefatos_streaming(qtd, |entrada| {
                let leitor = BufReader::new(
                    fs::File::open(staging_b.join(format!("{}.cifrado", entrada.nome))).map_err(
                        |_| {
                            nucleo_equipe::c3::ErroC3::improprio(
                                "backup.artefato_ausente",
                                "Artefato baixado ausente no staging.",
                            )
                        },
                    )?,
                );
                let escritor = BufWriter::new(
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(staging_b.join(&entrada.nome))
                        .map_err(|_| {
                            nucleo_equipe::c3::ErroC3::improprio(
                                "backup.escrita_stream_falhou",
                                "Falha ao criar o banco restaurado no staging.",
                            )
                        })?,
                );
                Ok((leitor, escritor))
            })
            .map_err(|e| e.mensagem)?;
        Ok(maquina)
    })
    .await?;

    // Etapa 4: integridade, FKs, user_version e contagens exatas.
    let mut relatorios = Vec::with_capacity(qtd);
    for entrada in &manifesto.artefatos {
        let _ = fs::remove_file(staging.join(format!("{}.cifrado", entrada.nome)));
        relatorios.push(inspecionar_sqlite(&staging.join(&entrada.nome), &entrada.nome).await?);
    }
    maquina
        .etapa4_verificar_bancos_sqlite(&relatorios, versoes)
        .map_err(|e| e.mensagem)?;

    // Tudo conferido: os bancos vão para a pasta.
    let mut bancos = Vec::with_capacity(qtd);
    for (entrada, rel) in manifesto.artefatos.iter().zip(&relatorios) {
        let final_ = pasta.join(&entrada.nome);
        fs::rename(staging.join(&entrada.nome), &final_)
            .map_err(|e| format!("pôr {} na pasta: {}", entrada.nome, e.kind()))?;
        bancos.push(BancoRestaurado {
            nome: entrada.nome.clone(),
            sha256: sha256_arquivo(&final_)?,
            user_version: rel.user_version,
            tabelas: rel.contagens_tabelas.len(),
            linhas: rel.contagens_tabelas.values().sum(),
        });
    }
    Ok((criado_em, bancos))
}

// ------------------------------------------------------------ configuração do R2 para a CLI

/// Arquivo `0600` com o destino R2 para a CLI (mesmos campos do `PUT /api/v1/config/backup`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArquivoR2 {
    pub endpoint_url: String,
    pub bucket: String,
    #[serde(default = "prefixo_padrao")]
    pub prefixo: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

fn prefixo_padrao() -> String {
    "nucleo/".to_owned()
}

/// Lê o arquivo do destino R2 (tem de ser `0600`) e monta o destino com o transporte dado.
pub fn destino_do_arquivo(
    caminho: &Path,
    transporte: crate::backup_r2_s3::TransporteR2,
) -> Result<DestinoR2, String> {
    crate::config::chave_privada(caminho)?;
    let txt = Zeroizing::new(
        fs::read_to_string(caminho).map_err(|e| format!("--r2-arquivo: {}", e.kind()))?,
    );
    let mut a: ArquivoR2 = serde_json::from_str(&txt)
        .map_err(|_| "--r2-arquivo: JSON fora do formato (endpoint_url, bucket, prefixo, access_key_id, secret_access_key)".to_owned())?;
    let endpoint = nucleo_equipe::c3::backup_r2::validar_endpoint_r2_ssrf(&a.endpoint_url)
        .map_err(|e| e.mensagem)?;
    let cliente = ClienteS3::novo(
        &endpoint,
        &a.bucket,
        crate::backup_r2_s3::CredenciaisR2 {
            access_key_id: Zeroizing::new(a.access_key_id.trim().to_owned()),
            secret_access_key: Zeroizing::new(a.secret_access_key.trim().to_owned()),
        },
        transporte,
    );
    {
        use zeroize::Zeroize;
        a.access_key_id.zeroize();
        a.secret_access_key.zeroize();
    }
    Ok(DestinoR2::novo(cliente, &a.prefixo))
}

// ------------------------------------------------------------ CLI

const USO_BACKUP: &str = "uso: servico backup listar --r2-arquivo <0600>\n\
     \x20      servico backup restaurar --r2-arquivo <0600> --chave-arquivo <0600> --destino <pasta vazia> [--backup-id <id>]\n\
     \x20      servico backup testar-restauracao --r2-arquivo <0600> --chave-arquivo <0600> [--backup-id <id>] [--pasta-trabalho <pasta>]\n\
     O --r2-arquivo é um JSON com endpoint_url, bucket, prefixo, access_key_id e secret_access_key.\n\
     A chave de backup vem só de arquivo 0600, nunca de argumento.";

fn arg<'a>(args: &'a [String], nome: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == nome)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// `servico backup {listar,restaurar,testar-restauracao}`: recuperação e ensaio sem o banco vivo
/// (`C3-39`). Saída `Ok` só com tudo conferido.
pub fn cli_backup(args: &[String]) -> Result<String, String> {
    if args
        .iter()
        .any(|a| a.starts_with("--chave=") || a == "--chave" || a.starts_with("--secret"))
    {
        return Err("a chave nunca vai em argumento: use --chave-arquivo (0600)".into());
    }
    let sub = args.first().map(String::as_str).unwrap_or_default();
    let r2 = arg(args, "--r2-arquivo").ok_or_else(|| USO_BACKUP.to_owned())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let destino = destino_do_arquivo(Path::new(r2), crate::backup_r2_s3::TransporteR2::sistema())?;
    match sub {
        "listar" => {
            let v = rt.block_on(listar_backups(&destino))?;
            serde_json::to_string_pretty(&v).map_err(|e| e.to_string())
        }
        "restaurar" | "testar-restauracao" => {
            let chave_arq = arg(args, "--chave-arquivo").ok_or_else(|| USO_BACKUP.to_owned())?;
            let chave = ler_chave_mestra_arquivo(Path::new(chave_arq))?;
            let id = arg(args, "--backup-id");
            if sub == "restaurar" {
                let pasta = arg(args, "--destino").ok_or_else(|| USO_BACKUP.to_owned())?;
                let resumo = rt.block_on(restaurar_em_pasta(
                    &destino,
                    id,
                    &chave,
                    Path::new(pasta),
                    &versoes_suportadas(),
                ))?;
                serde_json::to_string_pretty(&resumo).map_err(|e| e.to_string())
            } else {
                let base = arg(args, "--pasta-trabalho")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir);
                let sufixo: [u8; 6] = aleatorio()?;
                let nome: String = sufixo.iter().map(|x| format!("{x:02x}")).collect();
                let pasta = base.join(format!("ensaio-restauracao-{nome}"));
                let r = rt.block_on(restaurar_em_pasta(
                    &destino,
                    id,
                    &chave,
                    &pasta,
                    &versoes_suportadas(),
                ));
                let _ = fs::remove_dir_all(&pasta);
                let resumo = r?;
                serde_json::to_string_pretty(&resumo).map_err(|e| e.to_string())
            }
        }
        _ => Err(USO_BACKUP.to_owned()),
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn id_ida_e_volta() {
        let agora = 1_765_600_000; // 13/12/2025 04:26:40 UTC
        let id = novo_backup_id(agora).unwrap();
        assert_eq!(id.len(), 28);
        assert!(id.starts_with("bk-20251213T042640Z-"));
        assert_eq!(criado_em_do_id(&id), Some(agora));
        assert_eq!(criado_em_do_id("bk-i2c-000000001"), None);
        assert_eq!(criado_em_do_id("bk-20251313T042640Z-0123abcd"), None);
        assert_eq!(criado_em_do_id("outro-20251213T042640Z-0123abcd"), None);
    }

    #[test]
    fn chave_mestra_texto() {
        let (chave, texto) = gerar_chave_mestra().unwrap();
        assert_eq!(texto.len(), 52);
        let com_espacos: String = texto
            .chars()
            .enumerate()
            .flat_map(|(i, c)| {
                let sep = if i > 0 && i % 4 == 0 { Some('-') } else { None };
                sep.into_iter()
                    .chain(std::iter::once(c.to_ascii_lowercase()))
            })
            .collect();
        assert_eq!(chave_mestra_do_texto(&com_espacos).unwrap(), chave);
        assert!(chave_mestra_do_texto("AAAA").is_err());
        assert!(!format!("{chave:?}").contains(texto.as_str()));
    }

    #[test]
    fn chave_mestra_arquivo_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = caminho_chave_mestra(d.path());
        let (chave, texto) = gerar_chave_mestra().unwrap();
        assert!(gravar_chave_mestra_nova(&p, &texto).unwrap());
        assert!(
            !gravar_chave_mestra_nova(&p, "OUTRA").unwrap(),
            "não sobrescreve"
        );
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(ler_chave_mestra_arquivo(&p).unwrap(), chave);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ler_chave_mestra_arquivo(&p).is_err(), "aberta demais");
    }

    #[test]
    fn identificador_escapado() {
        assert_eq!(identificador("a\"b"), "\"a\"\"b\"");
    }
}
