//! Testes de integração de Proxies Conectados:
//! - Contrato `ROTAS_PROXIES` == `api_v1::ROTAS` == `docs/api-v1.schema.json`;
//! - CRUD `/api/v1/conexoes/proxies*`, `url_atalho`, cofre cifrado (nunca vaza senha), `padrao` único,
//!   autorização (401 sem login, 403 membro não-admin na escrita);
//! - MCP `orq_proxies`: `listar`, `status`, `requisitar` com bloqueio SSRF R12, `abrir_tunel`/`listar_tuneis`/`fechar_tunel`,
//!   bloqueio `permitir_agentes = false`, e escopos MCP externos (`leitura` vs `execucao`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use nucleo_mcp::mcp::{ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno};
use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::proxies_rotas::ROTAS_PROXIES;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, api_v1, montar_app, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-ana-proxies-integracao-0123456789";
const TOK_BIA: &str = "tok-bia-proxies-integracao-0123456789";

struct Amb {
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    porta: u16,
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
    let raiz = std::fs::canonicalize(&raiz).unwrap();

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
            caminho: raiz.join("trabalho"),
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

    sqlx::query(
        "INSERT INTO conversas \
         (id, email, area_trabalho, agente, sessao, titulo, estado, criado_em, atualizado_em) \
         VALUES \
         (42, ?1, 'trabalho', 'claude', 'sess-proxies', 'Proxies', 'ativa', ?3, ?3), \
         (43, ?1, 'trabalho', 'claude', 'sess-proxies-43', 'Proxies 43', 'ativa', ?3, ?3), \
         (99, ?2, 'trabalho', 'claude', 'sess-proxies-99', 'Proxies 99', 'ativa', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(BIA_EMAIL)
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    Amb {
        srv,
        nucleo,
        porta,
        _dir: dir,
    }
}

struct Resp {
    status: u16,
    cabeca: String,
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
        cabeca,
        bruto,
        json,
    }
}

fn ctx_ana() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 42,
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

fn ctx_ana_conv(conversa_id: i64) -> ContextoChamadaMcp {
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

fn ctx_ext(escopos: Vec<EscopoMcpExterno>) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "MCP Ext".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 43,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_px".to_owned(),
            nome_token: "Externo".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos,
        }),
        ferramentas_permitidas: None,
    }
}

#[test]
fn contrato_rotas_proxies_paridade_e_esquema() {
    let conjunto: BTreeSet<(&str, &str)> = api_v1::ROTAS.iter().copied().collect();
    for &rota in ROTAS_PROXIES {
        assert!(
            conjunto.contains(&rota),
            "faltando {rota:?} em api_v1::ROTAS"
        );
    }
    let schema_raw = include_str!("../../../docs/api-v1.schema.json");
    let schema: Value = serde_json::from_str(schema_raw).unwrap();
    for &(metodo, caminho) in ROTAS_PROXIES {
        let m_low = metodo.to_ascii_lowercase();
        assert!(
            schema["paths"][caminho][&m_low].is_object(),
            "faltando {metodo} {caminho} em docs/api-v1.schema.json"
        );
    }
}

#[tokio::test]
async fn crud_authz_sigilo_e_mcp_orq_proxies() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    // 1. Sem login -> 401
    let r_unauth = http_req(amb.porta, "GET", "/api/v1/conexoes/proxies", &[], None).await;
    assert_eq!(r_unauth.status, 401);

    // 2. Bia (membro comum) lê 200 mas recebe 403 ao tentar criar
    let r_bia_get = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_bia)],
        None,
    )
    .await;
    assert_eq!(r_bia_get.status, 200);
    assert_eq!(r_bia_get.json["ok"], true);

    let r_bia_post = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_bia),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-bia-1"),
        ],
        Some(&json!({ "nome": "Proxy Bia", "host": "1.2.3.4", "porta": 1080 })),
    )
    .await;
    assert_eq!(r_bia_post.status, 403);

    // 3. Ana (admin) cria proxy 1 via url_atalho com senha; senha vai cifrada e nunca volta na resposta
    let url_atalho_p1 = format!(
        "socks5h://{}:{}@198.51.100.10:1080",
        "usuario", "SENHA_ULTRA_SECRETA"
    );
    let r_p1 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-ana-1"),
        ],
        Some(&json!({
            "nome": "Oracle SP",
            "slug": "farm-a1-br",
            "url_atalho": url_atalho_p1,
            "pais": "br",
            "regiao": "São Paulo",
            "origem": "vps",
            "padrao": true,
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_p1.status, 201, "resp={}", r_p1.bruto);
    assert!(!r_p1.bruto.contains("SENHA_ULTRA_SECRETA"));
    assert!(!r_p1.bruto.contains("senha_cifrada"));
    assert_eq!(r_p1.json["proxy"]["tem_senha"], true);
    assert_eq!(r_p1.json["proxy"]["padrao"], true);
    let p1_id = r_p1.json["proxy"]["id"].as_str().unwrap().to_owned();

    // Cria proxy 2 também marcado como padrao=true -> desmarca proxy 1
    let r_p2 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-ana-2"),
        ],
        Some(&json!({
            "nome": "Fly EUA",
            "slug": "farm-node-us",
            "protocolo": "http",
            "host": "203.0.113.27",
            "porta": 3128,
            "pais": "US",
            "padrao": true,
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_p2.status, 201);
    let p2_id = r_p2.json["proxy"]["id"].as_str().unwrap().to_owned();

    // 4. Bia não vê host/porta/usuario, mas Ana vê metadados (sem senha)
    let r_bia_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_bia)],
        None,
    )
    .await;
    assert_eq!(r_bia_list.json["proxies"][0]["host"], Value::Null);

    let r_ana_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert!(!r_ana_list.bruto.contains("SENHA_ULTRA_SECRETA"));
    let p1_l = r_ana_list.json["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == p1_id)
        .unwrap();
    let p2_l = r_ana_list.json["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == p2_id)
        .unwrap();
    assert_eq!(p1_l["padrao"], false);
    assert_eq!(p2_l["padrao"], true);

    // 5. MCP `orq_proxies` aparece no tools/list para agente normal e respeita escopos externos
    let tools_all = amb.nucleo.mcp.ferramentas_da_conversa(&ctx_ana()).await;
    assert!(tools_all.iter().any(|t| t.name == "orq_proxies"));

    let res_list = amb
        .nucleo
        .mcp
        .chamar_ferramenta(&ctx_ana(), "proxies", json!({ "acao": "listar" }))
        .await
        .unwrap();
    assert!(!res_list.contains("SENHA_ULTRA_SECRETA"));
    let v_list: Value = serde_json::from_str(&res_list).unwrap();
    assert_eq!(v_list["proxies"].as_array().unwrap().len(), 2);

    // Escopo leitura permite listar/status/listar_tuneis e recusa abrir_tunel/requisitar
    let res_ext_ok = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ext(vec![EscopoMcpExterno::Leitura]),
            "proxies",
            json!({ "acao": "listar" }),
        )
        .await;
    assert!(res_ext_ok.is_ok());

    let res_ext_neg = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ext(vec![EscopoMcpExterno::Leitura]),
            "proxies",
            json!({ "acao": "abrir_tunel" }),
        )
        .await;
    assert!(res_ext_neg.is_err());

    // 6. SSRF R12 bloqueia `orq_proxies(acao="requisitar", url="http://127.0.0.1:8080")`
    let err_ssrf = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(),
            "proxies",
            json!({ "acao": "requisitar", "proxy": "farm-a1-br", "url": "http://127.0.0.1:8080/segredo" }),
        )
        .await;
    assert!(err_ssrf.is_err());

    // 7. Abrir túnel -> listar túneis -> fechar túnel
    let res_tunel = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(),
            "proxies",
            json!({ "acao": "abrir_tunel", "proxy": "farm-a1-br", "ttl_s": 120 }),
        )
        .await
        .unwrap();
    let v_tunel: Value = serde_json::from_str(&res_tunel).unwrap();
    let tunel_id = v_tunel["tunel"]["tunel_id"].as_str().unwrap().to_owned();
    assert!(
        v_tunel["tunel"]["proxy_url"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:")
    );

    let res_lt = amb
        .nucleo
        .mcp
        .chamar_ferramenta(&ctx_ana(), "proxies", json!({ "acao": "listar_tuneis" }))
        .await
        .unwrap();
    assert!(res_lt.contains(&tunel_id));

    let _ = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(),
            "proxies",
            json!({ "acao": "fechar_tunel", "tunel_id": tunel_id }),
        )
        .await
        .unwrap();

    // 8. Desligar permitir_agentes bloqueia uso por agente
    let r_patch = http_req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/conexoes/proxies/{p1_id}"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "permitir_agentes": false })),
    )
    .await;
    assert_eq!(r_patch.status, 200);

    let err_bloq = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(),
            "proxies",
            json!({ "acao": "status", "proxy": "farm-a1-br" }),
        )
        .await;
    assert!(err_bloq.is_err());

    // 9. Remover proxy
    let r_del = http_req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/conexoes/proxies/{p2_id}"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        None,
    )
    .await;
    assert_eq!(r_del.status, 200);
}

#[tokio::test]
async fn idempotencia_criacao_proxy_n_s17() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let corpo_a = json!({
        "nome": "Proxy Idemp",
        "slug": "px-idemp-1",
        "protocolo": "socks5h",
        "host": "198.51.100.20",
        "porta": 1080,
        "usuario": "usuario",
        "senha": "segredo-idemp",
        "testar_agora": false
    });

    let r1 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-idem-proxy-1"),
        ],
        Some(&corpo_a),
    )
    .await;
    assert_eq!(r1.status, 201, "resp={}", r1.bruto);
    let id1 = r1.json["proxy"]["id"].as_str().unwrap().to_owned();

    // Replay com mesma chave e mesmo corpo -> 201 com o mesmo id (sem duplicar nem 409 slug_em_uso)
    let r2 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-idem-proxy-1"),
        ],
        Some(&corpo_a),
    )
    .await;
    assert_eq!(r2.status, 201, "replay={}", r2.bruto);
    assert_eq!(r2.json["proxy"]["id"].as_str(), Some(id1.as_str()));

    // Mesma chave com corpo diferente -> 409 contrato.conflito_idempotencia
    let corpo_b = json!({
        "nome": "Proxy Idemp Alterado",
        "slug": "px-idemp-2",
        "protocolo": "socks5h",
        "host": "198.51.100.21",
        "porta": 1080,
        "testar_agora": false
    });
    let r3 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-idem-proxy-1"),
        ],
        Some(&corpo_b),
    )
    .await;
    assert_eq!(r3.status, 409, "conflito={}", r3.bruto);
    assert_eq!(r3.json["erro"]["codigo"], "contrato.conflito_idempotencia");
}

#[tokio::test]
async fn isolamento_tuneis_historico_e_mascaramento_erros_n_s08_n_s16() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    let r_create = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-iso-1"),
        ],
        Some(&json!({
            "nome": "Proxy Isolamento",
            "slug": "px-iso-1",
            "protocolo": "socks5h",
            "host": "198.51.100.55",
            "porta": 1080,
            "usuario": "usr_priv_iso",
            "senha": "pass_priv_iso",
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_create.status, 201);
    let proxy_id = r_create.json["proxy"]["id"].as_str().unwrap().to_owned();

    // Ana (conversa 42) abre túnel
    let res_tunel = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(),
            "proxies",
            json!({ "acao": "abrir_tunel", "proxy": "px-iso-1", "ttl_s": 120 }),
        )
        .await
        .unwrap();
    let v_tunel: Value = serde_json::from_str(&res_tunel).unwrap();
    let tunel_id = v_tunel["tunel"]["tunel_id"].as_str().unwrap().to_owned();

    // N-S08: Bia, outra conversa de Ana (43) e token externo não veem nem fecham túnel da conversa 42
    for outro_ctx in [
        ctx_bia(),
        ctx_ana_conv(43),
        ctx_ext(vec![EscopoMcpExterno::Leitura]),
    ] {
        let lt: Value = serde_json::from_str(
            &amb.nucleo
                .mcp
                .chamar_ferramenta(&outro_ctx, "proxies", json!({ "acao": "listar_tuneis" }))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(lt["tuneis"].as_array().unwrap().len(), 0);

        let ls: Value = serde_json::from_str(
            &amb.nucleo
                .mcp
                .chamar_ferramenta(&outro_ctx, "proxies", json!({ "acao": "listar" }))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ls["tuneis_ativos"].as_array().unwrap().len(), 0);
        assert_eq!(ls["resumo"]["tuneis_ativos"], 0);
    }

    for fechar_ctx in [
        ctx_bia(),
        ctx_ana_conv(43),
        ctx_ext(vec![EscopoMcpExterno::Execucao]),
    ] {
        let err_fechar = amb
            .nucleo
            .mcp
            .chamar_ferramenta(
                &fechar_ctx,
                "proxies",
                json!({ "acao": "fechar_tunel", "tunel_id": tunel_id }),
            )
            .await;
        assert!(err_fechar.is_err());
    }

    // N-S08 + N-S16: popula erro bruto e histórico de Ana e Bia para checar isolamento e sanitização
    let agora = util::agora_unix();
    sqlx::query("UPDATE proxies_conectados SET ultimo_erro = ?1 WHERE id = ?2")
        .bind("Falha TCP ao conectar no proxy [198.51.100.55]:1080 usr_priv_iso (os error 111)")
        .bind(&proxy_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO proxies_usos_hist (proxy_id, proxy_slug, acao, ator, conversa_id, destino_host, ok, erro, em) \
         VALUES (?1, 'px-iso-1', 'requisicao', ?2, 99, 'alvo-bia.test', 0, ?3, ?4)",
    )
    .bind(&proxy_id)
    .bind(BIA_EMAIL)
    .bind("Falha TCP ao conectar no proxy 198.51.100.55:1080 usr_priv_iso (os error 111)")
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Status de Bia vê apenas uso de Bia (com erro sanitizado) e não vê uso/túnel de Ana
    let st_bia: Value = serde_json::from_str(
        &amb.nucleo
            .mcp
            .chamar_ferramenta(
                &ctx_bia(),
                "proxies",
                json!({ "acao": "status", "proxy": "px-iso-1" }),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let st_bia_txt = st_bia.to_string();
    assert!(!st_bia_txt.contains("198.51.100.55"), "st_bia={st_bia_txt}");
    assert!(!st_bia_txt.contains("1080"), "st_bia={st_bia_txt}");
    assert!(!st_bia_txt.contains("usr_priv_iso"), "st_bia={st_bia_txt}");
    assert!(!st_bia_txt.contains("os error"), "st_bia={st_bia_txt}");
    let usos_bia = st_bia["usos_recentes"].as_array().unwrap();
    assert_eq!(usos_bia.len(), 1);
    assert_eq!(usos_bia[0]["ator"], BIA_EMAIL);

    // Status de outra conversa da Ana não vê uso de Bia nem túnel da conversa 42
    let st_ana_43: Value = serde_json::from_str(
        &amb.nucleo
            .mcp
            .chamar_ferramenta(
                &ctx_ana_conv(43),
                "proxies",
                json!({ "acao": "status", "proxy": "px-iso-1" }),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(st_ana_43["usos_recentes"].as_array().unwrap().len(), 0);

    // HTTP GET /api/v1/conexoes/proxies: Bia (!admin) não vê túnel de Ana nem histórico de Ana,
    // nem host/porta/usuario/os error em ultimo_erro ou usos_recentes
    let r_bia_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_bia)],
        None,
    )
    .await;
    assert_eq!(r_bia_list.status, 200);
    assert_eq!(
        r_bia_list.json["tuneis_ativos"].as_array().unwrap().len(),
        0
    );
    assert!(
        !r_bia_list.bruto.contains("198.51.100.55"),
        "bia={}",
        r_bia_list.bruto
    );
    assert!(
        !r_bia_list.bruto.contains("1080"),
        "bia={}",
        r_bia_list.bruto
    );
    assert!(
        !r_bia_list.bruto.contains("usr_priv_iso"),
        "bia={}",
        r_bia_list.bruto
    );
    assert!(
        !r_bia_list.bruto.contains("os error"),
        "bia={}",
        r_bia_list.bruto
    );
    for u in r_bia_list.json["usos_recentes"].as_array().unwrap() {
        assert_ne!(u["ator"], ANA_EMAIL);
    }

    // HTTP GET como Ana (admin) continua vendo túnel e todos os usos
    let r_ana_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_ana_list.status, 200);
    assert_eq!(
        r_ana_list.json["tuneis_ativos"].as_array().unwrap().len(),
        1
    );
    assert!(r_ana_list.json["usos_recentes"].as_array().unwrap().len() >= 2);
}

#[tokio::test]
async fn credenciais_e_exportacao_proxies_authz_formatos_no_store_e_auditoria() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");
    let senha_especial = "S3nh@:p/1#x!z";

    // Proxy 1: habilitado, com credenciais especiais e metadado de provedor (portas HTTP e SOCKS distintas)
    let r_p1 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-exp-1"),
        ],
        Some(&json!({
            "nome": "=SUM(A1) ISP BR",
            "slug": "ps-isp-br-01",
            "protocolo": "socks5h",
            "host": "79.127.208.74",
            "porta": 50101,
            "usuario": "u@1",
            "senha": senha_especial,
            "pais": "BR",
            "regiao": "São Paulo",
            "origem": "provedor",
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_p1.status, 201, "p1={}", r_p1.bruto);
    let p1_id = r_p1.json["proxy"]["id"].as_str().unwrap().to_owned();

    // Marca p1 como conectado e vincula metadados de portas HTTP/SOCKS do provedor
    let agora = util::agora_unix();
    sqlx::query(
        "UPDATE proxies_conectados SET estado = 'conectado', ultimo_ip_saida = '177.88.99.10' WHERE id = ?1",
    )
    .bind(&p1_id)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO proxies_provedores \
         (id, provedor, nome, chave_cofre_id, protocolo_padrao, tipos_json, permitir_agentes_padrao, desligar_ausentes, habilitado, criado_por, criado_em, atualizado_em) \
         VALUES ('pxp_test_exp', 'proxy_seller', 'PS Teste', 'chv_fake', 'socks5h', '[\"isp\"]', 1, 1, 1, 'ana', ?1, ?1)",
    )
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO proxies_provedor_itens \
         (proxy_id, provedor_id, item_externo_id, tipo_externo, pedido_externo, vence_texto, porta_http, porta_socks, atualizado_em) \
         VALUES (?1, 'pxp_test_exp', '999001', 'isp', 'ord-1', '2027-01-30', 50100, 50101, ?2)",
    )
    .bind(&p1_id)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Proxy 2: desligado, sem senha
    let r_p2 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "k-exp-2"),
        ],
        Some(&json!({
            "nome": "VPS Reserva",
            "slug": "vps-reserva",
            "protocolo": "http",
            "host": "203.0.113.44",
            "porta": 3128,
            "habilitado": false,
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_p2.status, 201, "p2={}", r_p2.bruto);
    let p2_id = r_p2.json["proxy"]["id"].as_str().unwrap().to_owned();

    // 1. Autorização e X-Nucleo-Acao em ambas as rotas
    for caminho in [
        format!("/api/v1/conexoes/proxies/{p1_id}/credenciais"),
        "/api/v1/conexoes/proxies/exportar".to_owned(),
    ] {
        let r_unauth = http_req(amb.porta, "POST", &caminho, &[("X-Nucleo-Acao", "1")], None).await;
        assert_eq!(r_unauth.status, 401, "{caminho}");

        let r_bia = http_req(
            amb.porta,
            "POST",
            &caminho,
            &[("Authorization", &auth_bia), ("X-Nucleo-Acao", "1")],
            None,
        )
        .await;
        assert_eq!(r_bia.status, 403, "{caminho}: {}", r_bia.bruto);

        let r_sem_acao = http_req(
            amb.porta,
            "POST",
            &caminho,
            &[("Authorization", &auth_ana)],
            None,
        )
        .await;
        assert_eq!(r_sem_acao.status, 403, "{caminho}: {}", r_sem_acao.bruto);
        assert_eq!(
            r_sem_acao.json["erro"]["codigo"],
            "acesso.cabecalho_acao_obrigatorio"
        );
    }

    // 2. POST /{id}/credenciais como admin -> 200, Cache-Control: no-store, private, formatos corretos
    let r_cred = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/conexoes/proxies/{p1_id}/credenciais"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        None,
    )
    .await;
    assert_eq!(r_cred.status, 200, "cred={}", r_cred.bruto);
    let cab_low = r_cred.cabeca.to_ascii_lowercase();
    assert!(
        cab_low.contains("cache-control: no-store"),
        "cab={}",
        r_cred.cabeca
    );
    assert!(cab_low.contains("pragma: no-cache"), "cab={}", r_cred.cabeca);
    assert!(
        cab_low.contains("vary: cookie, authorization"),
        "cab={}",
        r_cred.cabeca
    );
    assert_eq!(r_cred.json["proxy"]["senha"], senha_especial);
    assert_eq!(r_cred.json["proxy"]["porta_http"], 50100);
    assert_eq!(r_cred.json["proxy"]["porta_socks"], 50101);
    let auth_enc = format!("{}:{}", "u%401", "S3nh%40%3Ap%2F1%23x%21z");
    let url_socks_esp = format!("socks5h://{auth_enc}@79.127.208.74:50101");
    let url_http_esp = format!("http://{auth_enc}@79.127.208.74:50100");
    assert_eq!(r_cred.json["proxy"]["formatos"]["url"], url_socks_esp);
    assert_eq!(r_cred.json["proxy"]["formatos"]["url_http"], url_http_esp);
    assert_eq!(r_cred.json["proxy"]["formatos"]["url_socks5"], url_socks_esp);
    assert_eq!(
        r_cred.json["proxy"]["formatos"]["host_porta_auth"],
        format!("79.127.208.74:50101:u@1:{senha_especial}")
    );
    assert_eq!(
        r_cred.json["proxy"]["formatos"]["auth_host_porta"],
        format!("u@1:{senha_especial}@79.127.208.74:50101")
    );
    assert!(
        r_cred.json["proxy"]["formatos"]["curl"]
            .as_str()
            .unwrap()
            .starts_with("curl -x 'socks5h://u%401:")
    );

    // 404 em ID inexistente
    let r_404 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/px_inexistente/credenciais",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        None,
    )
    .await;
    assert_eq!(r_404.status, 404);

    // 3. POST /exportar padrão (sem senhas) nunca inclui senha
    let r_exp_sem = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({})),
    )
    .await;
    assert_eq!(r_exp_sem.status, 200, "exp_sem={}", r_exp_sem.bruto);
    let cab_exp_low = r_exp_sem.cabeca.to_ascii_lowercase();
    assert!(cab_exp_low.contains("cache-control: no-store"), "cab={}", r_exp_sem.cabeca);
    assert!(cab_exp_low.contains("pragma: no-cache"), "cab={}", r_exp_sem.cabeca);
    assert_eq!(r_exp_sem.json["total"], 2);
    assert_eq!(r_exp_sem.json["inclui_senhas"], false);
    assert_eq!(r_exp_sem.json["nome_arquivo"], "proxies-corppane.txt");
    assert!(!r_exp_sem.bruto.contains(senha_especial));

    // ids: [] explícito retorna 0 itens (não todos)
    let r_exp_vazio = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "ids": [] })),
    )
    .await;
    assert_eq!(r_exp_vazio.status, 200);
    assert_eq!(r_exp_vazio.json["total"], 0);
    assert_eq!(r_exp_vazio.json["conteudo"], "");

    // 4. POST /exportar com senhas, protocolo=http (usa porta_http 50100) e apenas_conectados=true
    let r_exp_http = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "formato": "url",
            "protocolo": "http",
            "incluir_senhas": true,
            "apenas_conectados": true
        })),
    )
    .await;
    assert_eq!(r_exp_http.status, 200, "exp_http={}", r_exp_http.bruto);
    assert_eq!(r_exp_http.json["total"], 1);
    assert_eq!(r_exp_http.json["nome_arquivo"], "proxies-corppane-com-senhas.txt");
    assert_eq!(r_exp_http.json["conteudo"], url_http_esp);

    // 5. CSV com fórmula neutralizada em nome, mantendo senha intacta
    let r_exp_csv = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "formato": "csv",
            "incluir_senhas": true,
            "ids": [p1_id]
        })),
    )
    .await;
    assert_eq!(r_exp_csv.status, 200, "exp_csv={}", r_exp_csv.bruto);
    assert_eq!(r_exp_csv.json["nome_arquivo"], "proxies-corppane-com-senhas.csv");
    let csv = r_exp_csv.json["conteudo"].as_str().unwrap();
    assert!(csv.contains("\"'=SUM(A1) ISP BR\""), "csv={csv}");
    assert!(csv.contains(&format!("\"{senha_especial}\"")), "csv={csv}");
    assert!(csv.contains(",50100,50101,"), "csv={csv}");

    // 6. JSON e ENV
    let r_exp_json = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "formato": "json", "ids": [p2_id] })),
    )
    .await;
    assert_eq!(r_exp_json.status, 200);
    let parsed: Value = serde_json::from_str(r_exp_json.json["conteudo"].as_str().unwrap()).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["slug"], "vps-reserva");

    let r_exp_env = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "formato": "env", "incluir_senhas": true, "apenas_habilitados": true })),
    )
    .await;
    assert_eq!(r_exp_env.status, 200);
    assert_eq!(r_exp_env.json["total"], 1);
    assert!(
        r_exp_env.json["conteudo"]
            .as_str()
            .unwrap()
            .starts_with("PROXY_PS_ISP_BR_01=socks5h://u%401:")
    );

    // 7. Validações 400
    let r_bad_fmt = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "formato": "xml" })),
    )
    .await;
    assert_eq!(r_bad_fmt.status, 400);

    let r_bad_proto = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/exportar",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "protocolo": "ftp" })),
    )
    .await;
    assert_eq!(r_bad_proto.status, 400);

    // 8. GET /api/v1/conexoes/proxies continua sem vazar senha
    let r_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_list.status, 200);
    assert!(!r_list.bruto.contains(senha_especial));

    // 9. Auditoria registrada em eventos.db sem nunca gravar senha em texto claro
    let srv_aud = amb.srv.clone();
    let logs = tokio::task::spawn_blocking(move || srv_aud.banco.auditoria())
        .await
        .unwrap()
        .unwrap();
    let logs_txt = serde_json::to_string(&logs).unwrap();
    assert!(logs_txt.contains("proxies.credenciais.revelar"), "logs={logs_txt}");
    assert!(logs_txt.contains("proxies.exportar"), "logs={logs_txt}");
    assert!(
        !logs_txt.contains(senha_especial),
        "senha vazou na auditoria: {logs_txt}"
    );
}
