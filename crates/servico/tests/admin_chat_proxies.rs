//! Testes de integração da Fase 1: Controle Administrativo pelo Chat/Caixa (`admin_chat` + `orq_proxies`):
//! - Modo padrão S-24 (`admin_chat_direto = false`): `criar`/`atualizar`/`remover` geram pedido `ac_...`
//!   em `Por ti › Envios`, incrementam `por-ti/resumo`, não alteram `proxies_conectados` antes da aprovação,
//!   nunca vazam senha em claro na resposta, em `GET /api/v1/por-ti/envios`, em `previa` ou `parametros_json`;
//! - `POST /api/v1/por-ti/envios/{ac_id}/responder`: `resumo` divergente → `409`, não-admin → `403`,
//!   `confirmar` válido → grava `proxies_conectados` com auth cifrada e marca `aprovado`, replay com chave nova → `409`,
//!   `cancelar` marca `negado` sem alterar `proxies_conectados`;
//! - Modo opt-in (`admin_chat_direto = true` via `PUT /api/v1/config/roteador`): admin local executa
//!   `criar`, `atualizar` e `remover` diretamente;
//! - Trava de chamador mesmo com `admin_chat_direto = true`: MCP externo (`ctx.externo.is_some()`),
//!   não-admin e conversa de rotina (`rotinas_so`) são recusados;
//! - Fontes de segredo: `senha_cofre`, `senha_env_arquivo`+`senha_env_chave` (raiz permitida) e
//!   recusa de path traversal / arquivo fora das raízes permitidas.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, EscopoCofreC5, PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre,
};
use nucleo_mcp::mcp::{ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno};
use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use sqlx::Row as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-ana-admin-chat-0123456789abcdef";
const TOK_BIA: &str = "tok-bia-admin-chat-0123456789abcdef";
const SENHA_LIT: &str = "S3nha-Lit3r4l-AdminChat-Teste!";
const SENHA_COFRE: &str = "S3nha-C0fr3-AdminChat-Teste!";
const SENHA_ENV: &str = "S3nha-3nv-AdminChat-Teste!";

struct Amb {
    nucleo: Arc<NucleoDominio>,
    porta: u16,
    area_dir: std::path::PathBuf,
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
    let area_dir = raiz.join("trabalho");
    std::fs::create_dir_all(&area_dir).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let area_dir = std::fs::canonicalize(&area_dir).unwrap();

    let cfg = Config {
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
            caminho: area_dir.clone(),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![ANA.to_owned(), BIA.to_owned()],
        }],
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

    let srv = Srv::novo(cfg).unwrap();
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &srv.cfg.area,
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();

    let agora = util::agora_unix();
    for (p, email, nome, papel) in [
        (ANA, ANA_EMAIL, "Ana", "administrador"),
        (BIA, BIA_EMAIL, "Bia", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?3, ?4, 'completo', 'ativa', 'local', \
                     '$argon2id$v=19$m=19456,t=2,p=1$dGVzdGU$dGVzdGU', 1, 1, ?5, ?5, NULL) \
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

    // Conversas: 42 (admin normal), 43 (admin externo), 44 (rotina), 99 (não-admin).
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, area_trabalho, agente, sessao, titulo, estado, criado_em, atualizado_em) \
         VALUES \
         (42, ?1, 'trabalho', 'claude', 'sess-ac-42', 'Admin 42', 'ativa', ?3, ?3), \
         (43, ?1, 'trabalho', 'claude', 'sess-ac-43', 'Admin 43', 'ativa', ?3, ?3), \
         (44, ?1, 'trabalho', 'claude', 'sess-ac-44', 'Rotina 44', 'ativa', ?3, ?3), \
         (99, ?2, 'trabalho', 'claude', 'sess-ac-99', 'User 99', 'ativa', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(BIA_EMAIL)
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    // Liga conversa 44 como rotina ativa em `rotinas_so`.
    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, cron, conversa_id, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rotina-teste', 'Rotina Teste', '0 * * * *', 44, 'trabalho', ?2, ?2)",
    )
    .bind(ANA_EMAIL)
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    // Semeia cofre local do time com a chave `FARM_PROXY_PASS`.
    let n3 = ContextoAutorizacaoC5::admin_valido(true);
    let cofre = nucleo
        .c5
        .criar_cofre(
            &n3,
            ANA,
            false,
            &nucleo.cofre,
            &PedidoCriarCofre {
                nome: "time-proxies".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora,
        )
        .await
        .expect("criar cofre local");
    nucleo
        .c5
        .salvar_chave_cofre(
            &n3,
            ANA,
            false,
            &nucleo.cofre,
            &PedidoSalvarChave {
                nome: "FARM_PROXY_PASS".to_owned(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: cofre.id,
                valor: SENHA_COFRE.to_owned(),
                servico: "proxy".to_owned(),
                finalidade: "teste admin_chat".to_owned(),
                expira_em: None,
            },
            agora,
        )
        .await
        .expect("salvar chave FARM_PROXY_PASS");

    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    Amb {
        nucleo,
        porta,
        area_dir,
        _dir: dir,
    }
}

struct Resp {
    status: u16,
    bruto: String,
    json: Value,
}

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    headers_extra: &[(&str, &str)],
    corpo: Option<&Value>,
) -> Resp {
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
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let corpo_bytes = &buf[sep.saturating_add(4)..];
    let bruto = String::from_utf8_lossy(corpo_bytes).to_string();
    let json = serde_json::from_slice(corpo_bytes).unwrap_or(Value::Null);
    Resp {
        status,
        bruto,
        json,
    }
}

fn ctx_ana(conversa_id: i64) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn ctx_bia() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: BIA_EMAIL.to_owned(),
        nome: "Bia".to_owned(),
        usuario: BIA.to_owned(),
        conversa_id: 99,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn ctx_ext_execucao() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "MCP Ext".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 43,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_ac".to_owned(),
            nome_token: "Externo".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos: vec![EscopoMcpExterno::Leitura, EscopoMcpExterno::Execucao],
        }),
        ferramentas_permitidas: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fluxo_s24_sem_vazamento_resumo_replay_e_cancelamento() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    // 1. Por padrão, admin_chat_direto = false → criar via orq_proxies gera pedido S-24 pendente.
    let res_criar = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "criar",
                "nome": "Farm Node US",
                "slug": "farm-node-us",
                "protocolo": "https",
                "host": "farm-node.fly.dev",
                "porta": 443,
                "usuario": "corppane_iad",
                "senha": SENHA_LIT,
                "regiao": "US"
            }),
        )
        .await
        .expect("criar deve enfileirar pedido S-24");
    assert!(!res_criar.contains(SENHA_LIT), "senha vazou no retorno MCP");
    let v_criar: Value = serde_json::from_str(&res_criar).unwrap();
    assert_eq!(v_criar["ok"], true);
    assert_eq!(v_criar["pendente"], true);
    assert_eq!(v_criar["modo"], "por_ti_s24");
    let pedido_id = v_criar["pedido_id"].as_str().unwrap().to_owned();
    assert!(pedido_id.starts_with("ac_"));

    // Não gravou em proxies_conectados antes da aprovação.
    let n_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n_antes, 0);

    // Colunas em claro de admin_chat_pedidos jamais contêm a senha.
    let row = sqlx::query(
        "SELECT previa, parametros_json, carga_cifrada FROM admin_chat_pedidos WHERE id = ?1",
    )
    .bind(&pedido_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let previa: String = row.try_get("previa").unwrap();
    let params_json: String = row.try_get("parametros_json").unwrap();
    let carga_cifrada: String = row.try_get("carga_cifrada").unwrap();
    assert!(!previa.contains(SENHA_LIT));
    assert!(!params_json.contains(SENHA_LIT));
    assert!(!carga_cifrada.contains(SENHA_LIT));
    assert!(!carga_cifrada.is_empty());

    // Aparece em GET /api/v1/por-ti/envios e soma em GET /api/orq/por-ti/resumo.
    let r_envios = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_envios.status, 200, "{}", r_envios.bruto);
    assert!(!r_envios.bruto.contains(SENHA_LIT));
    let item = r_envios.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_id))
        .expect("pedido ac_ deve estar listado em por-ti/envios");
    assert_eq!(item["canal"], "admin_chat");
    let resumo = item["resumo"].as_str().unwrap().to_owned();

    let r_resumo = http_req(
        amb.porta,
        "GET",
        "/api/orq/por-ti/resumo",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_resumo.status, 200, "{}", r_resumo.bruto);
    assert!(r_resumo.json["pedidos_admin_chat"].as_u64().unwrap() >= 1);

    let rota_resp = format!("/api/v1/por-ti/envios/{pedido_id}/responder");

    // 2. Resumo divergente → 409.
    let r_div = http_req(
        amb.porta,
        "POST",
        &rota_resp,
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-div-1"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": "ac24 resumo errado",
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_div.status, 409, "{}", r_div.bruto);
    assert_eq!(r_div.json["erro"]["codigo"], "envio.resumo_divergente");

    // 3. Não-admin (Bia) → 403.
    let r_bia = http_req(
        amb.porta,
        "POST",
        &rota_resp,
        &[
            ("Authorization", &auth_bia),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-bia-1"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_bia.status, 403, "{}", r_bia.bruto);

    // 4. Admin + resumo válido → 200, cria proxy cifrado e marca aprovado.
    let r_ok = http_req(
        amb.porta,
        "POST",
        &rota_resp,
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-ok-1"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", r_ok.bruto);
    assert!(!r_ok.bruto.contains(SENHA_LIT));
    assert_eq!(r_ok.json["envio"]["situacao"], "confirmado");

    let px_row = sqlx::query(
        "SELECT slug, host, porta, protocolo, usuario, senha_cifrada \
         FROM proxies_conectados WHERE slug = 'farm-node-us'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        px_row.try_get::<String, _>("host").unwrap(),
        "farm-node.fly.dev"
    );
    assert_eq!(px_row.try_get::<i64, _>("porta").unwrap(), 443);
    assert_eq!(px_row.try_get::<String, _>("protocolo").unwrap(), "https");
    assert_eq!(
        px_row.try_get::<String, _>("usuario").unwrap(),
        "corppane_iad"
    );
    let cifrada: String = px_row.try_get("senha_cifrada").unwrap();
    assert!(!cifrada.is_empty());
    assert!(!cifrada.contains(SENHA_LIT));
    let decifrada = amb.nucleo.cofre.abrir_no_escopo(
        &nucleo_fundacao::cofre::EscopoCofre::Personalizado {
            escopo: "proxies".to_owned(),
            id: "global".to_owned(),
        },
        &cifrada,
    );
    assert_eq!(decifrada.as_deref(), Some(SENHA_LIT));

    let estado_ped: String =
        sqlx::query_scalar("SELECT estado FROM admin_chat_pedidos WHERE id = ?1")
            .bind(&pedido_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(estado_ped, "aprovado");

    // 5. Replay com nova chave de idempotência → 409 envio.ja_decidido.
    let r_rep = http_req(
        amb.porta,
        "POST",
        &rota_resp,
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-ok-2"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_rep.status, 409, "{}", r_rep.bruto);
    assert_eq!(r_rep.json["erro"]["codigo"], "envio.ja_decidido");

    // 6. Atualizar via S-24 e cancelar → estado negado, host continua o mesmo.
    let res_upd = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "atualizar",
                "proxy": "farm-node-us",
                "host": "outro-host.fly.dev",
                "porta": 8443
            }),
        )
        .await
        .unwrap();
    let v_upd: Value = serde_json::from_str(&res_upd).unwrap();
    let upd_id = v_upd["pedido_id"].as_str().unwrap().to_owned();
    let r_envios2 = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let upd_resumo = r_envios2.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&upd_id))
        .unwrap()["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_canc = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{upd_id}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-canc-1"),
        ],
        Some(&json!({
            "decisao": "cancelar",
            "resumo": upd_resumo,
            "origem_entrada": "app",
            "motivo": "nao agora"
        })),
    )
    .await;
    assert_eq!(r_canc.status, 200, "{}", r_canc.bruto);
    assert_eq!(r_canc.json["envio"]["situacao"], "cancelado");
    let host_final: String =
        sqlx::query_scalar("SELECT host FROM proxies_conectados WHERE slug = 'farm-node-us'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(host_final, "farm-node.fly.dev");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modo_direto_travas_de_chamador_e_fontes_de_segredo() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");

    // Ativa opt-in admin_chat_direto via PUT /api/v1/config/roteador.
    let r_get = http_req(
        amb.porta,
        "GET",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_get.status, 200, "{}", r_get.bruto);
    assert_eq!(r_get.json["roteador"]["admin_chat_direto"], false);
    let etag = r_get.json["etag"].as_str().unwrap().to_owned();

    let r_put = http_req(
        amb.porta,
        "PUT",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "roteador": {
                "modelo": r_get.json["roteador"]["modelo"],
                "incluir_fora_caixa": r_get.json["roteador"]["incluir_fora_caixa"],
                "segundo_plano": r_get.json["roteador"]["segundo_plano"],
                "carregar_config_do_projeto": r_get.json["roteador"]["carregar_config_do_projeto"],
                "admin_chat_direto": true
            },
            "classe_modo": r_get.json["classe_modo"],
            "recuperacao": r_get.json["recuperacao"],
            "limites_maquina": r_get.json["limites_maquina"],
            "etag_base": etag
        })),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.bruto);
    assert_eq!(r_put.json["roteador"]["admin_chat_direto"], true);

    // 1. Travas de chamador: MCP externo, não-admin e rotina são recusados mesmo com admin_chat_direto = true.
    let args_mut = json!({
        "acao": "criar",
        "nome": "Proibido",
        "slug": "proibido",
        "protocolo": "https",
        "host": "proibido.example.com",
        "porta": 443
    });
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_ext_execucao(), "proxies", args_mut.clone())
            .await
            .is_err(),
        "MCP externo deve ser recusado"
    );
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_bia(), "proxies", args_mut.clone())
            .await
            .is_err(),
        "não-admin deve ser recusado"
    );
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_ana(44), "proxies", args_mut.clone())
            .await
            .is_err(),
        "rotina deve ser recusada"
    );

    // 2. Criar direto usando senha_cofre.
    let res_cofre = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "criar",
                "nome": "Via Cofre",
                "slug": "via-cofre",
                "protocolo": "https",
                "host": "cofre.example.com",
                "porta": 443,
                "usuario": "u_cofre",
                "senha_cofre": "FARM_PROXY_PASS"
            }),
        )
        .await
        .expect("criar direto via cofre");
    assert!(!res_cofre.contains(SENHA_COFRE));
    let v_cofre: Value = serde_json::from_str(&res_cofre).unwrap();
    assert_eq!(v_cofre["executado"], true);
    assert_eq!(v_cofre["modo"], "direto");

    // 3. Atualizar direto usando senha_env_arquivo + senha_env_chave (dentro da raiz da área).
    let env_path = amb.area_dir.join("farm-proxies-teste.env");
    std::fs::write(&env_path, format!("OUTRA=1\nFARM_NODE_PASS={SENHA_ENV}\n")).unwrap();
    let res_env = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "atualizar",
                "proxy": "via-cofre",
                "host": "env.example.com",
                "senha_env_arquivo": env_path.to_string_lossy(),
                "senha_env_chave": "FARM_NODE_PASS"
            }),
        )
        .await
        .expect("atualizar direto via env_arquivo");
    assert!(!res_env.contains(SENHA_ENV));
    let host_upd: String =
        sqlx::query_scalar("SELECT host FROM proxies_conectados WHERE slug = 'via-cofre'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(host_upd, "env.example.com");

    // 4. Path traversal / fora das raízes permitidas → recusado.
    let err_trav = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "atualizar",
                "proxy": "via-cofre",
                "senha_env_arquivo": format!("{}/../../etc/passwd", amb.area_dir.to_string_lossy()),
                "senha_env_chave": "ROOT"
            }),
        )
        .await;
    assert!(err_trav.is_err(), "path traversal deve ser recusado");

    // 5. Remover direto via admin_chat_direto.
    let res_rem = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "proxies",
            json!({
                "acao": "remover",
                "proxy": "via-cofre"
            }),
        )
        .await
        .expect("remover direto");
    let v_rem: Value = serde_json::from_str(&res_rem).unwrap();
    assert_eq!(v_rem["executado"], true);
    let restam: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados WHERE slug = 'via-cofre'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(restam, 0);
}
