//! Regressão: fallback multi-nó em `POST /api/v1/config/agentes/contas/{id}/verificacao`
//! quando o nó com `atualizado_em` mais recente não devolve `url_verificacao` (ex.: binário mais
//! antigo no PC enquanto a VPS já extrai o link), e cura de aviso deduplicado com `()` vazio.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

mod z14_comum;

use serde_json::{Value, json};
use servico::banco::NOS;
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use z14_comum::abrir_dominio;

const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
const DONA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-verif-multino-ana-0123456789";
const ORIGEM_OK: &str = "https://tela.exemplo";
const ISCA_URL: &str = "ISCA_VERIF_MULTINO_777";

fn mk_token(t: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", util::sha256_hex(t.as_bytes())),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

struct Amb {
    _dir: tempfile::TempDir,
    srv: Arc<Srv>,
    porta: u16,
}

async fn subir() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();

    let cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![mk_token(TOK_ANA, DONA, Papel::Usuario)],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: raiz.join("trabalho"),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![DONA.to_owned()],
        }],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    let srv = Srv::novo(cfg).unwrap();
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
         VALUES (?1, ?1, 'Ana', 'usuario', 'completo', 'local', 'ativa', ?2, ?3, ?3) \
         ON CONFLICT(pessoa) DO NOTHING",
    )
    .bind(DONA)
    .bind(HASH_SENHA_DEMO)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let nucleo = abrir_dominio(&srv, &[DONA]).await;
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Amb {
        _dir: dir,
        srv,
        porta,
    }
}

async fn conectar_no(
    srv: &Arc<Srv>,
    no_id: &str,
    responder: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
) -> Arc<Mutex<Vec<Value>>> {
    let reg = json!({
        "no": no_id,
        "chave_publica": format!("kpub-{no_id}"),
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": DONA,
        "autorizados": [],
        "estado": "ativo",
        "maquina": no_id,
        "usuario": "leo",
        "criado_em": util::agora(),
    });
    srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    let pedidos_c = pedidos.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            pedidos_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let resultado = responder(v["nome"].as_str().unwrap_or_default(), &v["dados"]);
            let envelope = json!({
                "v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado,
            });
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(envelope);
            }
        }
    });
    pedidos
}

async fn post_json(porta: u16, caminho: &str, corpo: &Value) -> (u16, String, Value) {
    let payload = serde_json::to_vec(corpo).unwrap();
    let req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGEM_OK}\r\nAuthorization: Bearer {TOK_ANA}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&payload).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let cab = String::from_utf8_lossy(&buf[..sep]).to_lowercase();
    let status = cab
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let raw = &buf[sep + 4..];
    let bytes = if cab.contains("transfer-encoding: chunked") {
        let mut r = raw;
        let mut out = Vec::new();
        while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
            r = &r[i + 2..];
            if n == 0 || r.len() < n {
                break;
            }
            out.extend_from_slice(&r[..n]);
            r = &r[n..];
            r = r.strip_prefix(b"\r\n").unwrap_or(r);
        }
        out
    } else {
        raw.to_vec()
    };
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).into_owned() }));
    (status, cab, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verificacao_multino_faz_fallback_para_no_com_url_quando_mais_recente_vem_vazio() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let conta_id = "ct_verif_multino_1";
    let perfil = "c10-ct_verif_multino_1";

    let url_valida = format!(
        "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fdevelopers.google.com%2Fauth&isca={ISCA_URL}"
    );
    let url_valida_c = url_valida.clone();

    let url_no1 = Arc::new(Mutex::new(Option::<String>::None));
    let url_no1_c = url_no1.clone();

    // Nó 1 (simula PC com binário antigo, atualizado 60s DEPOIS): devolve sem URL.
    let ped_pc = conectar_no(&amb.srv, "no-pc-antigo", move |nome, _| {
        assert_eq!(nome, "perfil.conferir");
        let u = url_no1_c.lock().unwrap().clone();
        json!({
            "isolamento": "ok",
            "autenticado": false,
            "verificacao_pendente": true,
            "host_verificacao": Value::Null,
            "url_verificacao": u,
        })
    })
    .await;

    // Nó 2 (simula VPS atualizada, atualizado 60s ANTES): devolve URL válida.
    let ped_vps = conectar_no(&amb.srv, "no-vps-novo", move |nome, _| {
        assert_eq!(nome, "perfil.conferir");
        json!({
            "isolamento": "ok",
            "autenticado": false,
            "verificacao_pendente": true,
            "host_verificacao": "accounts.google.com",
            "url_verificacao": url_valida_c,
        })
    })
    .await;

    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', ?2, 'antigravity', 'login_assinatura', 'agy-teste', 'dono', 'verificacao_pendente', 0, \
                 'verificacao_pendente', '', 'vigente', 'a•••@e•••', ?2, 'titular_reauth', ?3, \
                 'etag-multino1', ?4, ?4, ?4)",
    )
    .bind(conta_id)
    .bind(DONA)
    .bind(util::sha256_hex(conta_id.as_bytes()))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Insere ambos os perfis em verificacao_pendente: PC mais recente (+60s) que VPS.
    for (nid, ts) in [("no-vps-novo", agora - 60), ("no-pc-antigo", agora)] {
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, motivo_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'verificacao_pendente', 'verificacao_pendente', ?4, ?5, ?5)",
        )
        .bind(conta_id)
        .bind(nid)
        .bind(perfil)
        .bind(DONA)
        .bind(ts)
        .execute(pool)
        .await
        .unwrap();
    }

    // 1. Sem `no_id`: tenta o mais recente (`no-pc-antigo`), recebe URL vazia, faz fallback
    //    automático para `no-vps-novo` e entrega a URL validada.
    let (status, cab, body) = post_json(
        amb.porta,
        &format!("/api/v1/config/agentes/contas/{conta_id}/verificacao"),
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    assert!(cab.contains("cache-control: no-store"));
    assert_eq!(body["no_id"], "no-vps-novo");
    assert_eq!(body["host_verificacao"], "accounts.google.com");
    assert_eq!(body["url_verificacao"], url_valida);
    assert_eq!(ped_pc.lock().unwrap().len(), 1);
    assert_eq!(ped_vps.lock().unwrap().len(), 1);

    // URL jamais persiste em nucleo.db ou eventos.db.
    let vaz_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE detalhe LIKE ?1 OR detalhe LIKE '%://%'",
    )
    .bind(format!("%{ISCA_URL}%"))
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(vaz_aud, 0);

    // 2. Com `no_id` explícito (`no-pc-antigo`), respeita o nó pedido e NÃO salta para a VPS.
    travar(&amb.srv.agentes.taxa_verificacao).clear();
    let (status2, _, body2) = post_json(
        amb.porta,
        &format!("/api/v1/config/agentes/contas/{conta_id}/verificacao"),
        &json!({ "no_id": "no-pc-antigo" }),
    )
    .await;
    assert_eq!(status2, 200, "body2={body2}");
    assert_eq!(body2["no_id"], "no-pc-antigo");
    assert!(body2["url_verificacao"].is_null());
    assert_eq!(ped_vps.lock().unwrap().len(), 1);

    // 3. URL hostil no 1º nó DEVE falhar fechado (422) sem tentar silenciosamente o 2º nó.
    travar(&amb.srv.agentes.taxa_verificacao).clear();
    *url_no1.lock().unwrap() = Some("https://phishing.invalid/roubar?t=ISCA_HOSTIL".to_owned());
    let (status3, _, body3) = post_json(
        amb.porta,
        &format!("/api/v1/config/agentes/contas/{conta_id}/verificacao"),
        &json!({}),
    )
    .await;
    assert_eq!(status3, 422, "body3={body3}");
    assert_eq!(body3["erro"]["codigo"], "login.endereco_fora_da_lista");
    assert_eq!(ped_vps.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emitir_aviso_dedup_cura_detalhe_com_parenteses_vazios_e_nao_rebaixa_host() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();
    let chave = "verif:ct_aviso_cura_1";

    // Aviso pré-existente gravado antes da #2736 com `()` vazio.
    servico::agentes_contas::emitir_aviso_dedup(
        &amb.srv,
        DONA,
        "sistema",
        "ct_aviso_cura_1",
        chave,
        "atencao",
        "Conta aguardando verificação no fornecedor",
        "Provedor antigravity pediu verificação (). Abra Contas para conferir.",
        "/config?aba=contas",
        86_400,
    )
    .await;

    // Novo ping da VPS traz o host válido -> deve curar o detalhe existente na mesma linha.
    servico::agentes_contas::emitir_aviso_dedup(
        &amb.srv,
        DONA,
        "sistema",
        "ct_aviso_cura_1",
        chave,
        "atencao",
        "Conta aguardando verificação no fornecedor",
        "Provedor antigravity pediu verificação (accounts.google.com). Abra Contas para conferir.",
        "/config?aba=contas",
        86_400,
    )
    .await;

    let (oc1, det1): (i64, String) = sqlx::query_as(
        "SELECT ocorrencias, detalhe FROM avisos_central WHERE destinatario = ?1 AND chave_dedupe = ?2",
    )
    .bind(DONA)
    .bind(chave)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(oc1, 2);
    assert_eq!(
        det1,
        "Provedor antigravity pediu verificação (accounts.google.com). Abra Contas para conferir."
    );

    // Ping seguinte de um nó antigo sem host NÃO pode rebaixar o detalhe que já tem `(accounts.google.com)`.
    servico::agentes_contas::emitir_aviso_dedup(
        &amb.srv,
        DONA,
        "sistema",
        "ct_aviso_cura_1",
        chave,
        "atencao",
        "Conta aguardando verificação no fornecedor",
        "Provedor antigravity pediu verificação. Abra Contas para conferir.",
        "/config?aba=contas",
        86_400,
    )
    .await;

    let (oc2, det2): (i64, String) = sqlx::query_as(
        "SELECT ocorrencias, detalhe FROM avisos_central WHERE destinatario = ?1 AND chave_dedupe = ?2",
    )
    .bind(DONA)
    .bind(chave)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(oc2, 3);
    assert_eq!(
        det2,
        "Provedor antigravity pediu verificação (accounts.google.com). Abra Contas para conferir."
    );
}
