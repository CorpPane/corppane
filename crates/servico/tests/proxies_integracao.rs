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
         VALUES (42, ?1, 'trabalho', 'claude', 'sess-proxies', 'Proxies', 'ativa', ?2, ?2)",
    )
    .bind(ANA_EMAIL)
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
        nucleo,
        porta,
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

fn ctx_ana() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 42,
        funcionario_id: 0,
        externo: None,
    }
}

fn ctx_ext(escopos: Vec<EscopoMcpExterno>) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "MCP Ext".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 0,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_px".to_owned(),
            nome_token: "Externo".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos,
        }),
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
            "url_atalho": "socks5h://leo:SENHA_ULTRA_SECRETA@147.15.69.225:1080",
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
            "host": "66.241.124.27",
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
