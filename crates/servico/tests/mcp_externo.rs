//! Testes end-to-end do CorpPane MCP Externo — Fase 1:
//! - API `/api/v1/mcp/tokens` (`GET`, `POST`, `POST .../{id}/revogar`), trava Nível 3 para `execucao`;
//! - Streamable HTTP `/mcp` (raiz sem cookie web) e `/api/orq/mcp` (`POST`, `GET` 405, `DELETE` 204,
//!   `MCP-Protocol-Version`, `WWW-Authenticate` em 401, `notifications/initialized` 202);
//! - Escopos granulares em `tools/list` e `tools/call`, conversa âncora (`mcp-ext:<token_id>`),
//!   origem nunca `pessoa` (`colega`), recheck de conta/área, rate limit por `token_id`, e
//!   preservação integral do comportamento fail-closed de `mcf_...`;
//! - CLI `servico operar mcp-token criar|listar|revogar`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nucleo_equipe::trocas::{DespachanteConversas, PedidoAbrirConversa};
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, ServidorFerramentas, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, MAX_PEDIDOS_TOKEN_MCP_MIN, NucleoDominio};
use servico::operador_local as cli;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-ana-teste-mcp-externo-0123456789";
const TOK_BIA: &str = "tok-bia-teste-mcp-externo-0123456789";

struct Amb {
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    desp: Arc<DespachanteEquipeSrv>,
    pasta_trabalho: String,
    porta: u16,
    _parar: watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

fn token_cfg(valor: &str, pessoa: &str, nome: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", util::sha256_hex(valor.as_bytes())),
        pessoa: pessoa.to_owned(),
        nome: nome.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

async fn subir() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta = dir.path().join("srv");
    std::fs::create_dir_all(&pasta).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz.join("privada")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();

    let mut cfg = Config {
        pasta_dados: pasta.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta.join("dummy.crt"),
        chave_tls: pasta.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![
            token_cfg(TOK_ANA, ANA, "Ana", Papel::Administrador),
            token_cfg(TOK_BIA, BIA, "Bia", Papel::Usuario),
        ],
        origens_permitidas: Vec::new(),
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: vec![ServidorFerramentas {
            nome: "orquestrador".to_owned(),
            url: "https://orq.exemplo/api/orq/mcp".to_owned(),
        }],
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![
            AreaConfig {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("trabalho"),
                cor: "azul".to_owned(),
                arquivada: false,
                membros: vec![ANA.to_owned(), BIA.to_owned()],
            },
            AreaConfig {
                id: "privada".to_owned(),
                nome: "Privada".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("privada"),
                cor: "verde".to_owned(),
                arquivada: false,
                membros: vec![ANA.to_owned()],
            },
        ],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
    };
    cfg.cadernos.c3_pessoas.nivel3_sem_passkey =
        vec![servico::mcp_externo::ACAO_N3_CRIAR_TOKEN.to_owned()];

    let srv = Srv::novo(cfg).unwrap();
    let desp = Arc::new(DespachanteEquipeSrv::novo(&srv));
    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    cfg_n2.despachante_equipe = Some(desp.clone());
    cfg_n2.motor_subchat = Some(desp.clone());
    cfg_n2.motor_retomada = Some(desp.clone());

    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &srv.cfg.area,
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();

    // Garante contas ativas em `auth_contas` com os e-mails de domínio.
    let agora = util::agora_unix();
    for (p, email, nome, papel) in [
        (ANA, ANA_EMAIL, "Ana", "administrador"),
        (BIA, BIA_EMAIL, "Bia", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?3, ?4, 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$dGVzdGU$dGVzdGU', 1, 1, ?5, ?5, NULL) \
             ON CONFLICT(pessoa) DO UPDATE SET \
             email = excluded.email, nome = excluded.nome, papel = excluded.papel, \
             escopo_acesso = excluded.escopo_acesso, estado = excluded.estado, \
             origem_auth = excluded.origem_auth, senha_hash = excluded.senha_hash, \
             atualizado_em = excluded.atualizado_em",
        )
        .bind(p)
        .bind(email)
        .bind(nome)
        .bind(papel)
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
        nucleo
            .areas_srv
            .registrar_identidade(p, email, Some(p), agora)
            .await
            .unwrap();
    }

    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    let soquete = cli::caminho_soquete(&pasta);
    let ol = cli::abrir_soquete(&soquete).unwrap();
    let (tx_parar, rx_parar) = watch::channel(false);
    tokio::spawn(cli::servir(Arc::clone(&srv), ol, rx_parar));

    let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();
    Amb {
        srv,
        nucleo,
        desp,
        pasta_trabalho,
        porta,
        _parar: tx_parar,
        _dir: dir,
    }
}

async fn ligar_no(amb: &Amb, no_id: &str, dono: &str) -> Arc<Mutex<Vec<Value>>> {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-mcp-ext",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": dono,
        "criado_em": util::agora(),
    });
    amb.srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&amb.srv, no_id)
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
    travar(&amb.srv.conexoes).insert(no_id.to_owned(), con.clone());
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = Arc::clone(&log);
    let seq = AtomicUsize::new(0);
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(Saida::Texto(txt)) = rx.recv().await {
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            log2.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let resultado = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "sessao": format!("s-ext-{n}") })
                }
                "sessao.enviar" => json!({ "situacao": "enviado" }),
                _ => json!({ "ok": true }),
            };
            let env = json!({
                "v": 1,
                "tipo": "resposta",
                "id": id,
                "ok": true,
                "resultado": resultado
            });
            if !id.is_empty()
                && let Some(p) = travar(&con.pendentes).remove(&id)
            {
                let _ = p.resposta.send(env);
            }
        }
    });
    log
}

struct RespHttp {
    status: u16,
    headers: String,
    json: Value,
}

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    headers_extra: &[(&str, &str)],
    corpo: Option<&Value>,
) -> RespHttp {
    let dados = corpo
        .map(|v| v.to_string().into_bytes())
        .unwrap_or_default();
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    for (k, v) in headers_extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if corpo.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", dados.len()));

    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    if !dados.is_empty() {
        c.write_all(&dados).await.unwrap();
    }
    let mut buf = Vec::new();
    c.read_to_end(&mut buf).await.unwrap();

    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..sep]).to_string();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut resto = buf.get(sep + 4..).unwrap_or_default().to_vec();
    if cabeca
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut r = resto.as_slice();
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
        resto = out;
    }
    RespHttp {
        status,
        headers: cabeca,
        json: serde_json::from_slice(&resto).unwrap_or(Value::Null),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ciclo_completo_api_tokens_streamable_http_escopos_ancora_e_revogacao() {
    let amb = subir().await;
    let _log = ligar_no(&amb, "no-ana", ANA).await;

    // 1. Sem auth -> 401 em /api/v1/mcp/tokens
    let r_unauth = http_req(amb.porta, "GET", "/api/v1/mcp/tokens", &[], None).await;
    assert_eq!(r_unauth.status, 401);

    // 2. Criar token leitura + conversas
    let auth_ana = format!("Bearer {TOK_ANA}");
    let r_criar = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Claude Code PC",
            "area_id": "trabalho",
            "escopos": ["leitura", "conversas"]
        })),
    )
    .await;
    assert_eq!(r_criar.status, 201, "resp: {:?}", r_criar.json);
    let token_cru = r_criar.json["token"].as_str().unwrap().to_owned();
    assert!(token_cru.starts_with("cp_mcp_"));
    assert_eq!(token_cru.len(), 71);
    let token_id = r_criar.json["registro"]["id"].as_str().unwrap().to_owned();

    // GET lista sem hash/segredo
    let r_lista = http_req(
        amb.porta,
        "GET",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_lista.status, 200);
    let lista_str = r_lista.json.to_string();
    assert!(!lista_str.contains(&token_cru));
    assert!(!lista_str.contains("hash_sha256"));
    assert_eq!(r_lista.json["tokens"].as_array().unwrap().len(), 1);

    // 3. Streamable HTTP em /mcp (sem cookie web)
    // GET -> 405 com Allow: POST, DELETE
    let r_get = http_req(amb.porta, "GET", "/mcp", &[], None).await;
    assert_eq!(r_get.status, 405);
    assert!(
        r_get
            .headers
            .to_ascii_lowercase()
            .contains("allow: post, delete")
    );

    // POST sem Bearer -> 401 com WWW-Authenticate
    let r_sem_tok = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
    )
    .await;
    assert_eq!(r_sem_tok.status, 401);
    assert!(r_sem_tok.headers.contains("Bearer realm=\"CorpPane MCP\""));

    // MCP-Protocol-Version inválido -> 400
    let auth_ext = format!("Bearer {token_cru}");
    let r_proto_bad = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_ext),
            ("MCP-Protocol-Version", "1999-01-01"),
        ],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
    )
    .await;
    assert_eq!(r_proto_bad.status, 400);

    // initialize + notifications/initialized + ping com MCP-Protocol-Version válido
    for proto in ["2025-03-26", "2025-06-18", "2025-11-25"] {
        let r_init = http_req(
            amb.porta,
            "POST",
            "/mcp",
            &[
                ("Authorization", &auth_ext),
                ("MCP-Protocol-Version", proto),
            ],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": proto }
            })),
        )
        .await;
        assert_eq!(r_init.status, 200);
        assert_eq!(r_init.json["result"]["protocolVersion"], proto);
        assert!(
            r_init
                .headers
                .to_ascii_lowercase()
                .contains(&format!("mcp-protocol-version: {proto}"))
        );
    }

    let r_notif = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
    )
    .await;
    assert_eq!(r_notif.status, 202);

    let r_ping = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})),
    )
    .await;
    assert_eq!(r_ping.status, 200);
    assert_eq!(r_ping.json["result"], json!({}));

    // 4. tools/list filtra por escopo (leitura + conversas, sem execucao)
    let r_list = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})),
    )
    .await;
    assert_eq!(r_list.status, 200);
    let tool_names: Vec<&str> = r_list.json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"orq_regras"));
    assert!(tool_names.contains(&"orq_mandar"));
    assert!(tool_names.contains(&"orq_drive"));
    assert!(!tool_names.contains(&"orq_entregar"));
    assert!(!tool_names.contains(&"orq_shell_executar"));
    assert!(!tool_names.contains(&"orq_desktop"));
    assert!(!tool_names.contains(&"orq_codigo"));
    assert!(!tool_names.contains(&"orq_usar"));

    // 5. tools/call fora do escopo (drive salvar / shell_executar) -> isError = true (403)
    let r_forb = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "orq_drive", "arguments": { "acao": "salvar", "caminho": "x.txt", "conteudo": "oi" } }
        })),
    )
    .await;
    assert_eq!(r_forb.status, 200);
    assert_eq!(r_forb.json["result"]["isError"], true);

    // 6. tools/call permitido com âncora (`orq_drive listar`) cria conversa âncora da área
    let r_drive = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "orq_drive", "arguments": { "acao": "listar" } }
        })),
    )
    .await;
    assert_eq!(r_drive.status, 200);
    assert_ne!(
        r_drive.json["result"]["isError"], true,
        "drive listar falhou: {:?}",
        r_drive.json
    );
    assert!(r_drive.json["result"]["content"].is_array());

    // Confere âncora criada e ultimo_uso_em/ultimo_ip preenchidos
    let r_lista2 = http_req(
        amb.porta,
        "GET",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let reg2 = &r_lista2.json["tokens"][0];
    let ancora_id = reg2["conversa_ancora_id"].as_i64().unwrap();
    assert!(ancora_id > 0);
    assert!(reg2["ultimo_uso_em"].as_i64().is_some());
    assert_eq!(reg2["ultimo_ip"].as_str(), Some("127.0.0.1/32"));

    let sess_ancora: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
        .bind(ancora_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(sess_ancora, format!("mcp-ext:{token_id}"));
    let titulo_ancora: String = sqlx::query_scalar("SELECT titulo FROM conversas WHERE id = ?1")
        .bind(ancora_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(titulo_ancora, "MCP externo · Claude Code PC");

    // 7. DELETE /mcp autenticado -> 204
    let r_del = http_req(
        amb.porta,
        "DELETE",
        "/mcp",
        &[("Authorization", &auth_ext)],
        None,
    )
    .await;
    assert_eq!(r_del.status, 204);

    // 8. Revogação invalida o token imediatamente (401 + WWW-Authenticate)
    let r_rev = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/mcp/tokens/{token_id}/revogar"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({})),
    )
    .await;
    assert_eq!(r_rev.status, 200);
    assert_eq!(r_rev.json["ok"], true);

    let r_pos_rev = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({"jsonrpc": "2.0", "id": 6, "method": "ping"})),
    )
    .await;
    assert_eq!(r_pos_rev.status, 401);
    assert!(r_pos_rev.headers.contains("Bearer realm=\"CorpPane MCP\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execucao_exige_nivel3_e_sessao_interna_segue_fail_closed() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    // 1. Sem desafio_id, escopo `execucao` retorna 403 auth.nivel3_obrigatorio
    let r_sem_n3 = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Com Execucao",
            "area_id": "trabalho",
            "escopos": ["leitura", "execucao"]
        })),
    )
    .await;
    assert_eq!(r_sem_n3.status, 403);
    assert_eq!(r_sem_n3.json["erro"]["codigo"], "auth.nivel3_obrigatorio");

    // Bia (não admin) tentando criar com `execucao` -> 403
    let r_bia = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_bia), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Bia Exec",
            "area_id": "trabalho",
            "escopos": ["leitura", "execucao"]
        })),
    )
    .await;
    assert_eq!(r_bia.status, 403);

    // Bia tentando criar token em área privada da Ana -> 403
    let r_bia_area = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_bia), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Bia Area Alheia",
            "area_id": "privada",
            "escopos": ["leitura"]
        })),
    )
    .await;
    assert_eq!(r_bia_area.status, 403);

    // 2. Desafio Nível 3 confirmado (via `sessao` permitido em nivel3_sem_passkey no teste)
    let r_des = http_req(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "acao_codigo": "mcp.tokens.criar",
            "alvo": {
                "nome": "Com Execucao",
                "area_id": "trabalho",
                "escopos": ["leitura", "execucao"]
            }
        })),
    )
    .await;
    assert_eq!(r_des.status, 200, "desafio: {:?}", r_des.json);
    let desafio_id = r_des.json["desafio_id"].as_str().unwrap().to_owned();

    let r_conf = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/nivel3/desafios/{desafio_id}/confirmar"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "metodo": "sessao" })),
    )
    .await;
    assert_eq!(r_conf.status, 200, "confirmar: {:?}", r_conf.json);

    let r_com_n3 = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Com Execucao",
            "area_id": "trabalho",
            "escopos": ["leitura", "execucao"],
            "desafio_id": desafio_id
        })),
    )
    .await;
    assert_eq!(r_com_n3.status, 201, "criar com n3: {:?}", r_com_n3.json);
    let tok_exec = r_com_n3.json["token"].as_str().unwrap().to_owned();
    let auth_exec = format!("Bearer {tok_exec}");

    // tools/list com `execucao` expõe ferramentas de execução
    let r_list = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_exec)],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
    )
    .await;
    let nomes: Vec<&str> = r_list.json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(nomes.contains(&"orq_desktop"));
    assert!(nomes.contains(&"orq_chrome"));
    assert!(nomes.contains(&"orq_computador"));
    assert!(nomes.contains(&"orq_usar"));
    assert!(nomes.contains(&"orq_codigo"));

    // 3. Sessão interna (credencial `mcf_...` sem conversa) segue fail-closed
    let _ = ligar_no(&amb, "no-mcf-teste", ANA).await;
    let sessao_sem_conversa = json!({
        "sessao": "sessao-sem-conversa",
        "no": "no-mcf-teste",
        "dono_sessao": ANA,
        "estado": "aberta",
        "ferramentas_autorizadas": [{
            "nome": "orquestrador",
            "url": "https://orq.exemplo/api/orq/mcp",
            "ferramentas": ["orq_regras"]
        }],
        "criado_em": util::agora(),
    });
    amb.srv
        .banco
        .gravar(SESSOES, "sessao-sem-conversa", &sessao_sem_conversa)
        .unwrap();
    let em = servico::ferramentas::emitir(
        &amb.srv,
        "no-mcf-teste",
        &json!({
            "v": 1,
            "tipo": "pedido",
            "id": "p-cred-sem-conversa",
            "nome": "credencial.emitir",
            "dados": {
                "sessao": "sessao-sem-conversa",
                "servidor_ferramentas": "orquestrador",
                "url": "https://orq.exemplo/api/orq/mcp",
                "ferramentas": ["orq_regras"]
            }
        }),
    );
    let mcf = em["resultado"]["credencial"]
        .as_str()
        .expect("credencial mcf_")
        .to_owned();
    let auth_mcf = format!("Bearer {mcf}");
    let r_mcf_call = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_mcf)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "orq_regras", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(r_mcf_call.status, 200);
    assert_eq!(r_mcf_call.json["result"]["isError"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recheck_conta_area_e_rate_limit_por_token() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    // Cria token da Bia na área `trabalho`
    let r_criar = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_bia), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Token Bia",
            "area_id": "trabalho",
            "escopos": ["leitura"]
        })),
    )
    .await;
    assert_eq!(r_criar.status, 201);
    let tok_bia = r_criar.json["token"].as_str().unwrap().to_owned();
    let auth_ext_bia = format!("Bearer {tok_bia}");

    // Cria token da Ana para testar rate limit por token_id (usando IPs diferentes via loopback único —
    // como ambos rate_mcp_ip e rate_mcp_token são 300/min, testamos o método `permitir_requisicao_mcp_token`
    // no limite exato + HTTP 429)
    let r_criar_ana = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Token Ana Rate",
            "area_id": "trabalho",
            "escopos": ["leitura"]
        })),
    )
    .await;
    assert_eq!(r_criar_ana.status, 201);
    let ana_tok_id = r_criar_ana.json["registro"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ana_tok_cru = r_criar_ana.json["token"].as_str().unwrap().to_owned();

    // Estoura o balde do `token_id` diretamente (sem estourar o IP) -> /mcp devolve 429
    let agora = servico::nucleo::agora_ms();
    for _ in 0..MAX_PEDIDOS_TOKEN_MCP_MIN {
        amb.nucleo
            .permitir_requisicao_mcp_token(&ana_tok_id, agora)
            .unwrap();
    }
    let r_429 = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &format!("Bearer {ana_tok_cru}"))],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
    )
    .await;
    assert_eq!(r_429.status, 429);

    // Suspende conta da Bia -> token da Bia falha fechado com 403
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 1700000000 WHERE pessoa = ?1",
    )
    .bind(BIA)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let r_inativa = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext_bia)],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
    )
    .await;
    assert_eq!(r_inativa.status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operador_local_mcp_token_criar_listar_revogar() {
    let amb = subir().await;
    let soquete = cli::caminho_soquete(amb.srv.cfg.pasta_dados.as_path());
    let soq = soquete.to_str().unwrap();

    // Ensaio de criação não grava
    let ped_ensaio = cli::montar_pedido(
        &cli::parsear_args(&[
            "mcp-token".to_owned(),
            "criar".to_owned(),
            "--soquete".to_owned(),
            soq.to_owned(),
            "--pessoa".to_owned(),
            ANA.to_owned(),
            "--nome".to_owned(),
            "CLI Ensaio".to_owned(),
            "--escopos".to_owned(),
            "leitura,execucao".to_owned(),
            "--ensaiar".to_owned(),
        ])
        .unwrap(),
    );
    let resp_ensaio = cli::pedir(&soquete, &ped_ensaio).await.unwrap();
    assert_eq!(resp_ensaio["ok"], true, "resp_ensaio: {resp_ensaio:?}");
    assert_eq!(resp_ensaio["resultado"]["ensaio"], true);
    assert_eq!(resp_ensaio["resultado"]["exige_nivel3"], true);

    // Criação real via CLI (inclusive com `execucao`)
    let ped_criar = cli::montar_pedido(
        &cli::parsear_args(&[
            "mcp-token".to_owned(),
            "criar".to_owned(),
            "--soquete".to_owned(),
            soq.to_owned(),
            "--pessoa".to_owned(),
            ANA.to_owned(),
            "--nome".to_owned(),
            "CLI Real".to_owned(),
            "--escopos".to_owned(),
            "leitura,execucao".to_owned(),
        ])
        .unwrap(),
    );
    let resp_criar = cli::pedir(&soquete, &ped_criar).await.unwrap();
    assert_eq!(resp_criar["ok"], true, "resp_criar: {resp_criar:?}");
    let token = resp_criar["resultado"]["token"].as_str().unwrap();
    assert!(token.starts_with("cp_mcp_"));
    let tok_id = resp_criar["resultado"]["registro"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Listar via CLI
    let ped_listar = cli::montar_pedido(
        &cli::parsear_args(&[
            "mcp-token".to_owned(),
            "listar".to_owned(),
            "--soquete".to_owned(),
            soq.to_owned(),
            "--pessoa".to_owned(),
            ANA.to_owned(),
        ])
        .unwrap(),
    );
    let resp_listar = cli::pedir(&soquete, &ped_listar).await.unwrap();
    assert_eq!(resp_listar["ok"], true);
    assert_eq!(
        resp_listar["resultado"]["tokens"].as_array().unwrap().len(),
        1
    );

    // Revogar via CLI
    let ped_rev = cli::montar_pedido(
        &cli::parsear_args(&[
            "mcp-token".to_owned(),
            "revogar".to_owned(),
            "--soquete".to_owned(),
            soq.to_owned(),
            "--pessoa".to_owned(),
            ANA.to_owned(),
            "--id".to_owned(),
            tok_id.clone(),
        ])
        .unwrap(),
    );
    let resp_rev = cli::pedir(&soquete, &ped_rev).await.unwrap();
    assert_eq!(resp_rev["ok"], true);
    assert_eq!(resp_rev["resultado"]["id"], tok_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_externo_nunca_emite_origem_como_pessoa() {
    let amb = subir().await;
    let log = ligar_no(&amb, "no-ana", ANA).await;
    let auth_ana = format!("Bearer {TOK_ANA}");

    // Cria sessão/conversa destino existente da Ana na mesma área `trabalho`
    let aberta = amb
        .desp
        .abrir_conversa(PedidoAbrirConversa {
            email: ANA.to_owned(),
            pedido: "Conversa destino".to_owned(),
            agente: "claude".to_owned(),
            modelo: String::new(),
            esforco: String::new(),
            cwd: amb.pasta_trabalho.clone(),
            titulo: "Destino".to_owned(),
            funcionario_id: None,
            startup_id: None,
            mae_id: None,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de: None,
            de: None,
        })
        .await
        .unwrap();
    let t = servico::nucleo::agora_ms();
    let conv_destino_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, mae_id, ultima_atividade, \
         criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Destino', 'trabalho', 'trabalho', 'ativa', 1, ?3, \
         'trabalhando', ?4, 'app', NULL, ?4, ?4, ?4) RETURNING id",
    )
    .bind(ANA_EMAIL)
    .bind(&aberta.sessao)
    .bind(&amb.pasta_trabalho)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Cria token externo com escopo `conversas`
    let r_criar = http_req(
        amb.porta,
        "POST",
        "/api/v1/mcp/tokens",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "nome": "Agente Externo",
            "area_id": "trabalho",
            "escopos": ["conversas"]
        })),
    )
    .await;
    assert_eq!(r_criar.status, 201);
    let auth_ext = format!("Bearer {}", r_criar.json["token"].as_str().unwrap());

    log.lock().unwrap().clear();

    // Chama `orq_mandar` pelo token externo
    let r_mandar = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_ext)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "orq_mandar",
                "arguments": {
                    "conversa": conv_destino_id,
                    "mensagem": "Olá do agente externo"
                }
            }
        })),
    )
    .await;
    assert_eq!(r_mandar.status, 200);
    assert_ne!(
        r_mandar.json["result"]["isError"], true,
        "mandar resp: {:?}",
        r_mandar.json
    );

    let cmds = log.lock().unwrap().clone();
    let envios: Vec<&Value> = cmds
        .iter()
        .filter(|c| c["nome"] == "sessao.enviar")
        .collect();
    assert!(!envios.is_empty(), "esperava sessao.enviar: {cmds:?}");
    for ev in envios {
        let orig = ev["dados"]["origem"].as_str().unwrap_or("");
        assert_ne!(
            orig, "pessoa",
            "token externo NUNCA pode emitir origem=pessoa"
        );
        assert_eq!(orig, "colega");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_seguranca_mcp_externo_ns01_ns02_ns03_ns14_ns15_ns18_ns10_ns13() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let t = servico::nucleo::agora_ms();

    let soquete = cli::caminho_soquete(amb.srv.cfg.pasta_dados.as_path());
    let criar_tok = |nome: &str, escopos: Vec<&str>| {
        let auth_ana = auth_ana.clone();
        let porta = amb.porta;
        let soq = soquete.to_string_lossy().into_owned();
        let soquete = soquete.clone();
        let nome = nome.to_owned();
        let usa_cli = escopos.contains(&"execucao");
        let escopos_csv = escopos.join(",");
        let escopos: Vec<String> = escopos.into_iter().map(str::to_owned).collect();
        async move {
            if usa_cli {
                let ped = cli::montar_pedido(
                    &cli::parsear_args(&[
                        "mcp-token".to_owned(),
                        "criar".to_owned(),
                        "--soquete".to_owned(),
                        soq,
                        "--pessoa".to_owned(),
                        ANA.to_owned(),
                        "--nome".to_owned(),
                        nome.clone(),
                        "--area".to_owned(),
                        "trabalho".to_owned(),
                        "--escopos".to_owned(),
                        escopos_csv,
                    ])
                    .unwrap(),
                );
                let resp = cli::pedir(&soquete, &ped).await.unwrap();
                assert_eq!(resp["ok"], true, "criar token {nome}: {resp:?}");
                return format!("Bearer {}", resp["resultado"]["token"].as_str().unwrap());
            }
            let r = http_req(
                porta,
                "POST",
                "/api/v1/mcp/tokens",
                &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
                Some(&json!({
                    "nome": nome,
                    "area_id": "trabalho",
                    "escopos": escopos
                })),
            )
            .await;
            assert_eq!(r.status, 201, "criar token {nome}: {:?}", r.json);
            format!("Bearer {}", r.json["token"].as_str().unwrap())
        }
    };

    let auth_exec = criar_tok("Só Execução", vec!["execucao"]).await;
    let auth_leitura_ideias = criar_tok("Leitura Ideias", vec!["leitura"]).await;
    let auth_leitura_proxies = criar_tok("Leitura Proxies", vec!["leitura"]).await;

    // N-S15: initialize com protocolVersion desconhecido cai para 2025-06-18
    let r_init = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_leitura_ideias)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "1999-01-01" }
        })),
    )
    .await;
    assert_eq!(r_init.status, 200);
    assert_eq!(r_init.json["result"]["protocolVersion"], "2025-06-18");

    // N-S14: orq_ideias(listar) e orq_ideias(contexto) em token novo sem âncora prévia
    let r_ideias_listar = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_leitura_ideias)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "orq_ideias", "arguments": { "acao": "listar" } }
        })),
    )
    .await;
    assert_eq!(r_ideias_listar.status, 200);
    assert_ne!(
        r_ideias_listar.json["result"]["isError"], true,
        "orq_ideias(listar) falhou: {:?}",
        r_ideias_listar.json
    );

    let r_ideias_ctx = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_leitura_ideias)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "orq_ideias", "arguments": { "acao": "contexto" } }
        })),
    )
    .await;
    assert_eq!(r_ideias_ctx.status, 200);
    assert_ne!(r_ideias_ctx.json["result"]["isError"], true);
    let txt_ctx = r_ideias_ctx.json["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        txt_ctx.contains("\"trabalho\""),
        "esperava trabalho: {txt_ctx}"
    );
    assert!(
        !txt_ctx.contains("\"privada\""),
        "área privada vazou no contexto de ideias: {txt_ctx}"
    );

    // N-S18: orq_proxies ações válidas em token novo sem âncora + recusa de ação vazia/execucao sem escopo
    let r_px_seed = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-mcp-ext-px-seed"),
        ],
        Some(&json!({
            "nome": "Proxy MCP Ext",
            "slug": "px-mcp-ext",
            "protocolo": "socks5h",
            "host": "198.51.100.77",
            "porta": 1080,
            "permitir_agentes": true,
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_px_seed.status, 201, "{:?}", r_px_seed.json);
    for (id, acao) in [(4, "listar"), (5, "status"), (6, "listar_tuneis")] {
        let r_px = http_req(
            amb.porta,
            "POST",
            "/mcp",
            &[("Authorization", &auth_leitura_proxies)],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "orq_proxies", "arguments": { "acao": acao } }
            })),
        )
        .await;
        assert_eq!(r_px.status, 200);
        assert_ne!(
            r_px.json["result"]["isError"], true,
            "orq_proxies({acao}) falhou: {:?}",
            r_px.json
        );
    }
    for (id, args_px) in [
        (7, json!({})),
        (8, json!({ "acao": "testar" })),
        (9, json!({ "acao": "desconhecida" })),
    ] {
        let r_px_neg = http_req(
            amb.porta,
            "POST",
            "/mcp",
            &[("Authorization", &auth_leitura_proxies)],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "orq_proxies", "arguments": args_px }
            })),
        )
        .await;
        assert_eq!(r_px_neg.status, 200);
        assert_eq!(
            r_px_neg.json["result"]["isError"], true,
            "esperava 403 para {args_px}: {:?}",
            r_px_neg.json
        );
    }

    // N-S01: token só `execucao` barrado no orq_codigo ao chamar leitura/conhecimento/conectores/cofre
    for (id, script) in [
        (10, "return await orq.equipe();"),
        (
            11,
            "return await orq.memoria.salvar({ escopo: 'global', tipo: 'fato', titulo: 'x', conteudo: 'y' });",
        ),
        (12, "return await conectores.listar();"),
        (
            13,
            "return await orq.http({ url: 'https://exemplo.invalid/a', chave: 'k' });",
        ),
    ] {
        let r_cod = http_req(
            amb.porta,
            "POST",
            "/mcp",
            &[("Authorization", &auth_exec)],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "orq_codigo",
                    "arguments": { "codigo": script }
                }
            })),
        )
        .await;
        assert_eq!(r_cod.status, 200);
        assert_eq!(
            r_cod.json["result"]["isError"], true,
            "script '{script}' deveria ter sido barrado em token só execucao: {:?}",
            r_cod.json
        );
    }

    // N-S02: memórias em_disputa cross-area filtradas em orq_equipe
    sqlx::query(
        "INSERT INTO memorias (escopo, escopo_id, tipo, titulo, conteudo, estado, area_id, criado_em, atualizado_em) \
         VALUES ('global', '', 'regra', 'Disputa Trabalho', 'conteudo trab', 'em_disputa', 'trabalho', ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO memorias (escopo, escopo_id, tipo, titulo, conteudo, estado, area_id, criado_em, atualizado_em) \
         VALUES ('global', '', 'regra', 'Disputa Privada', 'conteudo priv', 'em_disputa', 'privada', ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let r_eq = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_leitura_ideias)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": { "name": "orq_equipe", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(r_eq.status, 200);
    assert_ne!(r_eq.json["result"]["isError"], true, "{:?}", r_eq.json);
    let txt_eq = r_eq.json["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        txt_eq.contains("Disputa Trabalho"),
        "falta disputa da área: {txt_eq}"
    );
    assert!(
        !txt_eq.contains("Disputa Privada"),
        "vazou disputa da área privada em orq_equipe: {txt_eq}"
    );

    // N-S03: orq_fiscal_subidas só retorna conversas/entregas da área do token
    let conv_trab_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'claude', 'ses-fisc-trab', 'Conv Trab', 'trabalho', 'trabalho', 'ativa', 1, ?2, 'trabalhando', ?3, ?3) \
         RETURNING id",
    )
    .bind(ANA_EMAIL)
    .bind(&amb.pasta_trabalho)
    .bind(t - 3_600_000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let conv_priv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'claude', 'ses-fisc-priv', 'Conv Priv', 'privada', 'privada', 'ativa', 1, ?2, 'trabalhando', ?3, ?3) \
         RETURNING id",
    )
    .bind(ANA_EMAIL)
    .bind(&amb.pasta_trabalho)
    .bind(t - 3_600_000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, sobe, estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'prod-trab', 'r', 'b', '1234567', 'm', 'main', 'release', 'pronta', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(conv_trab_id)
    .bind(t - 3_600_000)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, sobe, estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'prod-priv', 'r', 'b', '1234567', 'm', 'main', 'release', 'pronta', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(conv_priv_id)
    .bind(t - 3_600_000)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let r_fisc = http_req(
        amb.porta,
        "POST",
        "/mcp",
        &[("Authorization", &auth_leitura_ideias)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": { "name": "orq_fiscal_subidas", "arguments": { "acao": "diagnosticar" } }
        })),
    )
    .await;
    assert_eq!(r_fisc.status, 200);
    assert_ne!(r_fisc.json["result"]["isError"], true, "{:?}", r_fisc.json);
    let txt_fisc = r_fisc.json["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let diag: Value = serde_json::from_str(txt_fisc).unwrap();
    assert_eq!(
        diag["total_abertas"], 1,
        "esperava só 1 entrega aberta: {diag}"
    );
    assert!(
        txt_fisc.contains("prod-trab"),
        "faltou prod-trab: {txt_fisc}"
    );
    assert!(
        !txt_fisc.contains("prod-priv"),
        "vazou entrega da área privada em orq_fiscal_subidas: {txt_fisc}"
    );

    // N-S10 / N-S13: pc_tela: em rodar e dimensões fora do teto recusadas no servidor
    for (id, desk_args) in [
        (
            16,
            json!({ "acao": "rodar", "comando": "pc_tela:{\"operacao\":\"capturar\"}" }),
        ),
        (
            17,
            json!({ "acao": "tela", "operacao": "capturar", "largura": 9000 }),
        ),
        (
            18,
            json!({ "acao": "tela", "operacao": "capturar", "altura": 5000 }),
        ),
    ] {
        let r_desk = http_req(
            amb.porta,
            "POST",
            "/mcp",
            &[("Authorization", &auth_exec)],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "orq_desktop", "arguments": desk_args }
            })),
        )
        .await;
        assert_eq!(r_desk.status, 200);
        assert_eq!(
            r_desk.json["result"]["isError"], true,
            "esperava recusa em orq_desktop({desk_args}): {:?}",
            r_desk.json
        );
    }
}
