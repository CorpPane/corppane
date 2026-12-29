//! Testes de integração da sincronização nativa de provedores de proxy (Proxy-Seller API v2):
//! - Autorização HTTP (401 sem login, 403 não-admin, 201 admin) e idempotência;
//! - Chave de API gravada cifrada em `chaves_cofre` (nunca exposta em GET/POST/PATCH/sync/erros);
//! - Sincronização real contra mock HTTP local:
//!   - 3 proxies ISP compartilhando o mesmo gateway `79.127.208.74:50101` com logins distintos + 2 IPv4 dedicados -> 5 proxies distintos sem colapso;
//!   - Adoção idempotente de proxy pré-cadastrado com slug determinístico sem duplicação;
//!   - Desativação automática de proxy expirado/ausente (`desligar_ausentes = true`);
//!   - Erro na API externa redige a chave de API em `ultimo_erro` e preserva proxies existentes;
//! - MCP `orq_proxies`: `listar_provedores`, `conectar_provedor`, `sincronizar_provedor`, `remover_provedor`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::cofre_externo::{
    FutCofreExterno, ItemProtonResumo, ReferenciaProtonPass, ResolvedorCofreExterno,
    ResultadoTesteProton,
};
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, EscopoCofreC5, PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre,
    RepositorioC5,
};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use nucleo_mcp::mcp::{ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno};
use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::operador_local as cli;
use servico::proxies_provedores::{sincronizar_provedor_com, sincronizar_provedor_com_c5};
use zeroize::Zeroizing;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-ana-proxies-prov-0123456789abcdef";
const TOK_BIA: &str = "tok-bia-proxies-prov-0123456789abcdef";
const API_KEY_TESTE: &str = "PsKeySecret9876";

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
             estado = excluded.estado, senha_hash = excluded.senha_hash, atualizado_em = excluded.atualizado_em",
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
         VALUES (42, ?1, 'trabalho', 'claude', 'sess-px-prov', 'Proxies Prov', 'ativa', ?2, ?2)",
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
        srv,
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

struct DnsPublicoFalso;
impl ResolvedorDns for DnsPublicoFalso {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

struct ConectorMockLocal(u16);
impl ConectorTransporte for ConectorMockLocal {
    fn conectar<'a>(&'a self, _d: &'a DestinoPinado, _t: Duration) -> FutConectar<'a> {
        let porta = self.0;
        Box::pin(async move {
            let s = TcpStream::connect(("127.0.0.1", porta))
                .await
                .map_err(|e| Recusa::nova(502, format!("falha mock tcp: {e}")))?;
            Ok(Box::new(s) as Box<dyn FluxoHttp>)
        })
    }
}

#[derive(Clone)]
struct EstadoMockPs {
    modo: String,
}

async fn subir_mock_proxy_seller(estado: Arc<Mutex<EstadoMockPs>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let st = Arc::clone(&estado);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                let primeira = req_txt.lines().next().unwrap_or("");
                let path = primeira.split_whitespace().nth(1).unwrap_or("");
                let modo = st.lock().unwrap().modo.clone();

                let (status_line, body) = if modo == "erro_chave" {
                    (
                        "HTTP/1.1 503 Service Unavailable",
                        format!(
                            r#"{{"status":"error","errors":[{{"message":"Error api key {API_KEY_TESTE}","code":503}}]}}"#
                        ),
                    )
                } else if path.ends_with("/proxy/list/isp") {
                    if !path.contains(API_KEY_TESTE) {
                        (
                            "HTTP/1.1 403 Forbidden",
                            r#"{"status":"error","errors":[{"message":"Unauthorized"}]}"#.to_owned(),
                        )
                    } else if modo == "menos_um" {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"status":"success","data":{"items":[
                              {"id":"6b1c722da0671376464dc1f7","order_number":"NS_ISP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"isp_u1","password":"isp_p1_nova","country":"Brazil","status":"Active","date_end":"06.12.2028"},
                              {"id":"6b1c722da0671376464dc1f8","order_number":"NS_ISP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"isp_u2","password":"isp_p2","country":"Brazil","status":"Active","date_end":"06.12.2028"}
                            ]},"errors":[]}"#.to_owned(),
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"status":"success","data":{"items":[
                              {"id":"6b1c722da0671376464dc1f7","order_number":"NS_ISP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"isp_u1","password":"isp_p1","country":"Brazil","status":"Active","date_end":"06.12.2027"},
                              {"id":"6b1c722da0671376464dc1f8","order_number":"NS_ISP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"isp_u2","password":"isp_p2","country":"Brazil","status":"Active","date_end":"06.12.2027"},
                              {"id":"6b1c722da0671376464dc1f9","order_number":"NS_ISP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"isp_u3","password":"isp_p3","country":"Brazil","status":"Active","date_end":"06.12.2027"}
                            ]},"errors":[]}"#.to_owned(),
                        )
                    }
                } else if path.ends_with("/proxy/list/ipv4") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"status":"success","data":{"items":[
                          {"id":"6b1c7137a0671376464dc1d4","order_number":"NS_V4","ip":"181.215.11.212","port_http":"50100","port_socks":"50101","login":"v4_u","password":"v4_p1","country":"Brazil","status":"Active","date_end":"06.12.2027"},
                          {"id":"6b1c7137a0671376464dc1d5","order_number":"NS_V4","ip":"185.187.233.127","port_http":"50100","port_socks":"50101","login":"v4_u","password":"v4_p2","country":"Brazil","status":"Active","date_end":"06.12.2027"}
                        ]},"errors":[]}"#.to_owned(),
                    )
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        r#"{"status":"error","errors":[{"message":"Not found"}]}"#.to_owned(),
                    )
                };

                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    porta
}

#[tokio::test]
async fn provedor_proxy_seller_cofre_sync_dedup_adocao_e_sigilo() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");

    // 1. Sem login -> 401; não-admin -> 403 na criação e lista vazia na leitura
    let r_unauth = http_req(amb.porta, "GET", "/api/v1/conexoes/proxies/provedores", &[], None).await;
    assert_eq!(r_unauth.status, 401);

    let r_bia_get = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies/provedores",
        &[("Authorization", &auth_bia)],
        None,
    )
    .await;
    assert_eq!(r_bia_get.status, 200);
    assert_eq!(r_bia_get.json["provedores"].as_array().unwrap().len(), 0);

    let r_bia_post = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/provedores",
        &[
            ("Authorization", &auth_bia),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "bia-prov-1"),
        ],
        Some(&json!({ "nome": "Bia PS", "api_key": API_KEY_TESTE })),
    )
    .await;
    assert_eq!(r_bia_post.status, 403);

    // 2. Pré-cadastra 1 proxy manual com o slug determinístico ps-ipv4-br-464dc1d4 (deve ser adotado sem duplicar!)
    let r_pre = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "pre-v4-1"),
        ],
        Some(&json!({
            "slug": "ps-ipv4-br-464dc1d4",
            "nome": "Preexistente",
            "protocolo": "socks5h",
            "host": "181.215.11.212",
            "porta": 50101,
            "origem": "provedor",
            "pais": "BR",
            "padrao": true,
            "testar_agora": false
        })),
    )
    .await;
    assert_eq!(r_pre.status, 201, "resp={}", r_pre.bruto);

    // 3. Admin cria conexão Proxy-Seller com api_key -> salva cifrada no Cofre e nunca vaza na resposta
    let r_criar = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/provedores",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "ana-prov-1"),
        ],
        Some(&json!({
            "provedor": "proxy_seller",
            "nome": "Proxy-Seller BR",
            "api_key": API_KEY_TESTE,
            "protocolo_padrao": "socks5h",
            "tipos": ["isp", "ipv4"],
            "permitir_agentes_padrao": true,
            "desligar_ausentes": true,
            "sincronizar_agora": false
        })),
    )
    .await;
    assert_eq!(r_criar.status, 201, "resp={}", r_criar.bruto);
    assert!(!r_criar.bruto.contains(API_KEY_TESTE), "chave jamais pode vazar na resposta");
    let prov_id = r_criar.json["provedor"]["id"].as_str().unwrap().to_owned();
    let chave_cofre_id = r_criar.json["provedor"]["chave_cofre_id"].as_str().unwrap().to_owned();
    assert!(chave_cofre_id.starts_with("chv_"));

    // Confirma que a chave foi gravada cifrada em chaves_cofre (não em claro)
    let valor_enc: String = sqlx::query_scalar("SELECT valor_enc FROM chaves_cofre WHERE id = ?1")
        .bind(&chave_cofre_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert!(!valor_enc.contains(API_KEY_TESTE));

    // 4. Sobe mock Proxy-Seller (3 ISP no mesmo IP 79.127.208.74 + 2 IPv4) e executa sincronização
    let estado_mock = Arc::new(Mutex::new(EstadoMockPs { modo: "ok".to_owned() }));
    let mock_porta = subir_mock_proxy_seller(Arc::clone(&estado_mock)).await;
    let conector = ConectorMockLocal(mock_porta);

    let (prov_sync, res1) = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_id,
        ANA,
        false,
        "http://proxy-seller.com/personal/api/v2",
        &DnsPublicoFalso,
        &conector,
        true,
    )
    .await
    .unwrap();
    assert_eq!(res1.total_remoto, 5);
    assert_eq!(res1.criados, 4, "1 pré-cadastrado adotado + 4 novos (incluindo os 3 ISP no mesmo gateway)");
    assert_eq!(res1.atualizados, 1);
    assert_eq!(res1.desligados, 0);
    assert_eq!(prov_sync.ultima_sync_ok, Some(true));
    assert_eq!(prov_sync.ultima_sync_total, 5);

    // Confirma os 5 proxies em proxies_conectados e que o `padrao = 1` do pré-existente foi preservado
    let total_px: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(total_px, 5);

    let isp_mesmo_host: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT usuario) FROM proxies_conectados WHERE host = '79.127.208.74' AND porta = 50101",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(isp_mesmo_host, 3, "todos os 3 slots ISP no mesmo gateway devem coexistir");

    let padrao_preservado: i64 = sqlx::query_scalar(
        "SELECT padrao FROM proxies_conectados WHERE slug = 'ps-ipv4-br-464dc1d4'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(padrao_preservado, 1);

    // 5. GET /api/v1/conexoes/proxies inclui `provedores` e `provedor_meta` sem vazar chave nem senhas
    let r_list = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_list.status, 200);
    assert!(!r_list.bruto.contains(API_KEY_TESTE));
    assert!(!r_list.bruto.contains("isp_p1"));
    assert_eq!(r_list.json["provedores"].as_array().unwrap().len(), 1);
    let algum_meta = r_list.json["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["slug"] == "ps-isp-br-464dc1f7")
        .unwrap();
    assert_eq!(algum_meta["provedor_meta"]["tipo_externo"], "isp");
    assert_eq!(algum_meta["provedor_meta"]["vence_texto"], "06.12.2027");

    // 6. Segunda sincronização com 1 ISP ausente -> atualiza 4 e desliga 1 ausente
    estado_mock.lock().unwrap().modo = "menos_um".to_owned();
    let (_prov2, res2) = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_id,
        ANA,
        false,
        "http://proxy-seller.com/personal/api/v2",
        &DnsPublicoFalso,
        &conector,
        true,
    )
    .await
    .unwrap();
    assert_eq!(res2.total_remoto, 4);
    assert_eq!(res2.criados, 0);
    assert_eq!(res2.atualizados, 4);
    assert_eq!(res2.desligados, 1);

    let (hab_3, est_3): (i64, String) = sqlx::query(
        "SELECT habilitado, estado FROM proxies_conectados WHERE slug = 'ps-isp-br-464dc1f9'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .map(|r| (r.get("habilitado"), r.get("estado")))
    .unwrap();
    assert_eq!(hab_3, 0);
    assert_eq!(est_3, "desligado");

    // 7. Erro na API externa: redige API key em ultimo_erro e NÃO desliga os proxies restantes
    estado_mock.lock().unwrap().modo = "erro_chave".to_owned();
    let err_sync = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_id,
        ANA,
        false,
        "http://proxy-seller.com/personal/api/v2",
        &DnsPublicoFalso,
        &conector,
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(err_sync.status, 502);
    assert!(!err_sync.mensagem.contains(API_KEY_TESTE));
    assert!(err_sync.mensagem.contains("[redigido]"));

    let ult_erro: String =
        sqlx::query_scalar("SELECT ultimo_erro FROM proxies_provedores WHERE id = ?1")
            .bind(&prov_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert!(!ult_erro.contains(API_KEY_TESTE));
    assert!(ult_erro.contains("[redigido]"));

    let ativos_apos_erro: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados WHERE habilitado = 1")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(ativos_apos_erro, 4, "erro de API não pode desligar proxies ativos");

    // 8. MCP orq_proxies(acao="listar_provedores") devolve provedores sem expor segredos
    let ctx = ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 42,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    let rpc = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "orq_proxies",
            "arguments": { "acao": "listar_provedores" }
        }
    });
    let resp_mcp = amb
        .nucleo
        .mcp
        .atender_bytes(&ctx, rpc.to_string().as_bytes())
        .await;
    assert_eq!(resp_mcp.status, 200);
    let txt_mcp = resp_mcp.corpo.unwrap().to_string();
    assert!(txt_mcp.contains("Proxy-Seller BR"));
    assert!(txt_mcp.contains("https://proxy-seller.com/?partner=5A2D908380C3456E"));
    assert!(txt_mcp.contains("ZYHFZA_589755"));
    assert!(!txt_mcp.contains(API_KEY_TESTE));

    // 8b. GET /api/v1/conexoes/proxies e /provedores expõem link e cupom de indicação Proxy-Seller
    let r_cat = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_cat.status, 200, "resp={}", r_cat.bruto);
    assert_eq!(
        r_cat.json["provedores_suportados"][0]["indicacao_url"],
        "https://proxy-seller.com/?partner=5A2D908380C3456E"
    );
    assert_eq!(
        r_cat.json["provedores_suportados"][0]["indicacao_cupom"],
        "ZYHFZA_589755"
    );

    let r_pcat = http_req(
        amb.porta,
        "GET",
        "/api/v1/conexoes/proxies/provedores",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_pcat.status, 200, "resp={}", r_pcat.bruto);
    assert_eq!(
        r_pcat.json["provedores_suportados"][0]["indicacao_url"],
        "https://proxy-seller.com/?partner=5A2D908380C3456E"
    );
    assert_eq!(
        r_pcat.json["provedores_suportados"][0]["indicacao_cupom"],
        "ZYHFZA_589755"
    );

    // 9. PATCH atualiza protocolo + DELETE remove conexão preservando os proxies (remover_proxies=false)
    let r_patch = http_req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/conexoes/proxies/provedores/{prov_id}"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({ "protocolo_padrao": "http", "tipos": ["isp"] })),
    )
    .await;
    assert_eq!(r_patch.status, 200, "resp={}", r_patch.bruto);
    assert_eq!(r_patch.json["provedor"]["protocolo_padrao"], "http");

    let r_del = http_req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/conexoes/proxies/provedores/{prov_id}"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        None,
    )
    .await;
    assert_eq!(r_del.status, 200, "resp={}", r_del.bruto);
    assert_eq!(r_del.json["proxies_removidos"], 0);
    let total_depois: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(total_depois, 5);
}

#[derive(Debug)]
struct ResolvedorProtonFake {
    esperado_cofre: &'static str,
    esperado_item: &'static str,
    esperado_campo: &'static str,
    segredo: &'static str,
}

impl ResolvedorCofreExterno for ResolvedorProtonFake {
    fn testar_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, ResultadoTesteProton> {
        Box::pin(async {
            Ok(ResultadoTesteProton {
                ok: true,
                cli_encontrado: true,
                cli_versao: Some("fake-1.0".to_owned()),
                cofres: Vec::new(),
                detalhe: "ok".to_owned(),
            })
        })
    }

    fn listar_itens_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, Vec<ItemProtonResumo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn resolver_referencia_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
        referencia: &'a ReferenciaProtonPass,
    ) -> FutCofreExterno<'a, Zeroizing<String>> {
        let ok = referencia.cofre == self.esperado_cofre
            && referencia.item == self.esperado_item
            && referencia.campo == self.esperado_campo;
        let seg = self.segredo.to_owned();
        Box::pin(async move {
            assert!(ok, "referência Proton inesperada");
            Ok(Zeroizing::new(seg))
        })
    }

    fn criar_item_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
        _titulo: &'a str,
        _campo: &'a str,
        _valor: &'a str,
        _nota: &'a str,
    ) -> FutCofreExterno<'a, ReferenciaProtonPass> {
        Box::pin(async {
            ReferenciaProtonPass::parsear("pass://CorpPane/ProxySeller/api_key")
        })
    }
}

async fn subir_mock_revisao(corpo_isp: Arc<Mutex<String>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let st = Arc::clone(&corpo_isp);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req_txt
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status_line, body) = if !path.contains(API_KEY_TESTE) {
                    (
                        "HTTP/1.1 403 Forbidden",
                        r#"{"status":"error","errors":[{"message":"Unauthorized"}]}"#.to_owned(),
                    )
                } else {
                    ("HTTP/1.1 200 OK", st.lock().unwrap().clone())
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    porta
}

#[tokio::test]
async fn provedor_ajustes_revisao_cofre_externo_colisao_fallback_e_authz() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let agora = util::agora_unix();
    let n3 = ContextoAutorizacaoC5::admin_valido(true);

    // 1. Achado #1 (Proton Pass referencia_externa + resolução por chave_cofre_id sem colisão por nome)
    let fake_proton: Arc<dyn ResolvedorCofreExterno> = Arc::new(ResolvedorProtonFake {
        esperado_cofre: "CorpPane",
        esperado_item: "ProxySeller",
        esperado_campo: "api_key",
        segredo: API_KEY_TESTE,
    });
    let c5_com_proton = RepositorioC5::abrir_sobre_esquema_oficial(
        amb.nucleo.bancos.nucleo.pool.clone(),
        amb.nucleo.bancos.eventos.pool.clone(),
    )
    .await
    .unwrap()
    .com_resolvedor_externo(fake_proton);

    let cofre_proton = c5_com_proton
        .criar_cofre(
            &n3,
            ANA,
            true,
            &amb.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "Proton Proxies".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreC5::Time,
                prioridade: 50,
                credencial: Some(
                    "pst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa::teste"
                        .to_owned(),
                ),
                cofres_visiveis: vec!["CorpPane".to_owned()],
                lista_acesso: Vec::new(),
            },
            Some(true),
            agora,
        )
        .await
        .expect("criar cofre proton");

    let chave_proton = c5_com_proton
        .salvar_chave_cofre(
            &n3,
            ANA,
            true,
            &amb.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "PROXY_SELLER_DUP".to_owned(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: cofre_proton.id.clone(),
                valor: "pass://CorpPane/ProxySeller/api_key".to_owned(),
                servico: "proxy_seller".to_owned(),
                finalidade: "sync proton".to_owned(),
                expira_em: None,
            },
            agora,
        )
        .await
        .expect("salvar chave proton");

    // Cria também uma chave pessoal com o MESMO nome (`PROXY_SELLER_DUP`) contendo chave errada
    // para provar que `abrir_api_key_cofre_com` abre exatamente `chave_cofre_id` sem colisão por nome.
    let cofre_pessoal_ana = c5_com_proton
        .criar_cofre(
            &n3,
            ANA,
            true,
            &amb.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "Pessoal Ana".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 10,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora,
        )
        .await
        .expect("criar cofre pessoal");
    c5_com_proton
        .salvar_chave_cofre(
            &n3,
            ANA,
            true,
            &amb.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "PROXY_SELLER_DUP".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some(ANA.to_owned()),
                cofre_id: cofre_pessoal_ana.id,
                valor: "ChaveErradaPessoal999".to_owned(),
                servico: "proxy_seller".to_owned(),
                finalidade: "conflito de nome".to_owned(),
                expira_em: None,
            },
            agora,
        )
        .await
        .expect("salvar chave pessoal conflitante");

    // Mock com:
    // - dois itens com os MESMOS 8 alfanuméricos finais ("deadbeef") -> testa colisão no mesmo lote (Achado #2)
    // - um item APENAS com port_http ("8080") -> testa fallback socks5h -> http (Achado #3)
    // - um item APENAS com port_socks ("1080") -> testa fallback http -> socks5h (Achado #3)
    let corpo_lote = Arc::new(Mutex::new(
        r#"{"status":"success","data":{"items":[
          {"id":"aaaa1111deadbeef","order_number":"C1","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"col_u1","password":"p1","country":"Brazil","status":"Active"},
          {"id":"bbbb2222deadbeef","order_number":"C1","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"col_u2","password":"p2","country":"Brazil","status":"Active"},
          {"id":"cccc3333http0001","order_number":"C2","ip":"181.215.11.212","port_http":"8080","login":"only_http","password":"p3","country":"Brazil","status":"Active"}
        ]},"errors":[]}"#
            .to_owned(),
    ));
    let mock_porta = subir_mock_revisao(Arc::clone(&corpo_lote)).await;
    let base_mock = format!("http://proxy-seller.com:{mock_porta}/personal/api/v2");

    // Conecta Provedor A apontando para a chave Proton Pass (`protocolo_padrao = socks5h`).
    let r_a = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/provedores",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "prov-revisao-a-1"),
        ],
        Some(&json!({
            "provedor": "proxy_seller",
            "nome": "PS Proton A",
            "chave_cofre_id": chave_proton.id,
            "protocolo_padrao": "socks5h",
            "tipos": ["isp"],
            "sincronizar_agora": false
        })),
    )
    .await;
    assert_eq!(r_a.status, 201, "resp={}", r_a.bruto);
    let prov_a_id = r_a.json["provedor"]["id"].as_str().unwrap().to_owned();

    let (_, res_a) = sincronizar_provedor_com_c5(
        &amb.srv,
        &amb.nucleo,
        &c5_com_proton,
        &prov_a_id,
        ANA,
        false,
        &base_mock,
        &DnsPublicoFalso,
        &ConectorMockLocal(mock_porta),
        false,
    )
    .await
    .expect("sync via Proton Pass deve resolver referencia_externa e ignorar chave pessoal homônima");
    assert_eq!(res_a.criados, 3, "dois itens colidindo sufixo + 1 HTTP-only devem virar 3 proxies");
    assert_eq!(res_a.atualizados, 0);

    // Achado #2 (mesmo lote): ambos os itens terminados em "deadbeef" existem com slugs livres distintos
    let slugs_col: Vec<String> = sqlx::query_scalar(
        "SELECT slug FROM proxies_conectados WHERE slug LIKE 'ps-isp-br-deadbeef%' ORDER BY slug ASC",
    )
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        slugs_col,
        vec![
            "ps-isp-br-deadbeef".to_owned(),
            "ps-isp-br-deadbeef-2".to_owned()
        ]
    );

    // Achado #3 (fallback socks5h -> http): item só com port_http=8080 gravou protocolo='http' e porta=8080
    let (proto_http_only, porta_http_only): (String, i64) = sqlx::query_as(
        "SELECT protocolo, porta FROM proxies_conectados WHERE slug = 'ps-isp-br-http0001'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(proto_http_only, "http");
    assert_eq!(porta_http_only, 8080);

    // 2. Achado #2 (roubo de vínculo entre provedores) + Achado #3 (fallback http -> socks5h)
    let px_a_antes: String = sqlx::query_scalar(
        "SELECT proxy_id FROM proxies_provedor_itens WHERE provedor_id = ?1 AND item_externo_id = 'aaaa1111deadbeef'",
    )
    .bind(&prov_a_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    *corpo_lote.lock().unwrap() = r#"{"status":"success","data":{"items":[
      {"id":"aaaa1111deadbeef","order_number":"C1","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"col_u1_b","password":"p1b","country":"Brazil","status":"Active"},
      {"id":"dddd4444sock0001","order_number":"C3","ip":"185.187.233.127","port_socks":"1080","login":"only_socks","password":"p4","country":"Brazil","status":"Active"}
    ]},"errors":[]}"#
        .to_owned();

    let r_b = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/provedores",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "prov-revisao-b-1"),
        ],
        Some(&json!({
            "provedor": "proxy_seller",
            "nome": "PS Local B",
            "api_key": API_KEY_TESTE,
            "protocolo_padrao": "http",
            "tipos": ["isp"],
            "sincronizar_agora": false
        })),
    )
    .await;
    assert_eq!(r_b.status, 201, "resp={}", r_b.bruto);
    let prov_b_id = r_b.json["provedor"]["id"].as_str().unwrap().to_owned();

    let (_, res_b) = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_b_id,
        ANA,
        false,
        &base_mock,
        &DnsPublicoFalso,
        &ConectorMockLocal(mock_porta),
        false,
    )
    .await
    .expect("sync provedor B");
    assert_eq!(res_b.criados, 2, "provedor B não pode roubar proxy do provedor A");

    let px_a_depois: String = sqlx::query_scalar(
        "SELECT proxy_id FROM proxies_provedor_itens WHERE provedor_id = ?1 AND item_externo_id = 'aaaa1111deadbeef'",
    )
    .bind(&prov_a_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let px_b_depois: String = sqlx::query_scalar(
        "SELECT proxy_id FROM proxies_provedor_itens WHERE provedor_id = ?1 AND item_externo_id = 'aaaa1111deadbeef'",
    )
    .bind(&prov_b_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(px_a_antes, px_a_depois, "vínculo do provedor A deve permanecer intacto");
    assert_ne!(px_a_depois, px_b_depois, "provedor B deve criar proxy próprio com slug livre");

    // Achado #3 (fallback http -> socks5h): item só com port_socks=1080 gravou protocolo='socks5h' e porta=1080
    let (proto_socks_only, porta_socks_only): (String, i64) = sqlx::query_as(
        "SELECT protocolo, porta FROM proxies_conectados WHERE slug = 'ps-isp-br-sock0001'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(proto_socks_only, "socks5h");
    assert_eq!(porta_socks_only, 1080);

    // 3. Achado #4: MCP orq_proxies(acao="listar_provedores") bloqueia não-admin, MCP externo e rotina
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, area_trabalho, agente, sessao, titulo, estado, criado_em, atualizado_em) \
         VALUES \
         (44, ?1, 'trabalho', 'claude', 'sess-rotina-px', 'Rotina PX', 'ativa', ?3, ?3), \
         (99, ?2, 'trabalho', 'claude', 'sess-bia-px', 'Bia PX', 'ativa', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(BIA_EMAIL)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, cron, conversa_id, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rotina-px-teste', 'Rotina PX', '0 * * * *', 44, 'trabalho', ?2, ?2)",
    )
    .bind(ANA_EMAIL)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let rpc_listar_prov = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "orq_proxies",
            "arguments": { "acao": "listar_provedores" }
        }
    });

    // Não-admin (Bia) -> recusado sem vazar metadados
    let ctx_bia = ContextoChamadaMcp {
        email: BIA_EMAIL.to_owned(),
        nome: "Bia".to_owned(),
        usuario: BIA.to_owned(),
        conversa_id: 99,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    let resp_bia = amb
        .nucleo
        .mcp
        .atender_bytes(&ctx_bia, rpc_listar_prov.to_string().as_bytes())
        .await;
    let corpo_bia = resp_bia.corpo.unwrap();
    assert_eq!(corpo_bia["result"]["isError"], true, "não-admin não pode listar provedores: {corpo_bia}");
    assert!(!corpo_bia.to_string().contains("PS Proton A"));

    // Token MCP externo (mesmo com escopo Execucao + Leitura) -> recusado sem vazar metadados
    let ctx_ext = ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 42,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_px_ext".to_owned(),
            nome_token: "Externo".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos: vec![EscopoMcpExterno::Leitura, EscopoMcpExterno::Execucao],
        }),
        ferramentas_permitidas: None,
    };
    let resp_ext = amb
        .nucleo
        .mcp
        .atender_bytes(&ctx_ext, rpc_listar_prov.to_string().as_bytes())
        .await;
    let corpo_ext = resp_ext.corpo.unwrap();
    assert_eq!(corpo_ext["result"]["isError"], true, "MCP externo não pode listar provedores: {corpo_ext}");
    assert!(!corpo_ext.to_string().contains("PS Proton A"));

    // Rotina automática -> recusada sem vazar metadados
    let ctx_rotina = ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 44,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    let resp_rot = amb
        .nucleo
        .mcp
        .atender_bytes(&ctx_rotina, rpc_listar_prov.to_string().as_bytes())
        .await;
    let corpo_rot = resp_rot.corpo.unwrap();
    assert_eq!(corpo_rot["result"]["isError"], true, "rotina não pode listar provedores: {corpo_rot}");
    assert!(!corpo_rot.to_string().contains("PS Proton A"));

    // Admin local ativo -> permitido
    let ctx_ana = ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 42,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    };
    let resp_ana = amb
        .nucleo
        .mcp
        .atender_bytes(&ctx_ana, rpc_listar_prov.to_string().as_bytes())
        .await;
    let corpo_ana = resp_ana.corpo.unwrap();
    assert_ne!(corpo_ana["result"]["isError"], true, "admin local deve listar provedores: {corpo_ana}");
    assert!(corpo_ana.to_string().contains("PS Proton A"));
    assert!(corpo_ana.to_string().contains("PS Local B"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operador_local_provedores_redacao_api_key_subcomandos_e_remocao_tx() {
    let amb = subir().await;
    let soquete = cli::caminho_soquete(&amb.srv.cfg.pasta_dados);
    let sock_ouv = cli::abrir_soquete(&soquete).unwrap();
    let (_parar_tx, parar_rx) = watch::channel(false);
    tokio::spawn(cli::servir(amb.srv.clone(), sock_ouv, parar_rx));
    let soquete_s = soquete.to_string_lossy().to_string();

    // 1. CLI recusa --api-key em argv (com ou sem valor) e combinação --senha-stdin + --api-key-stdin.
    for caso in [
        vec![
            "proxy", "conectar-provedor", "--soquete", &soquete_s, "--pessoa", ANA,
            "--nome", "PS CLI", "--api-key", "PsArgvSegredo777",
        ],
        vec![
            "proxy", "conectar-provedor", "--soquete", &soquete_s, "--pessoa", ANA,
            "--nome", "PS CLI", "--api-key",
        ],
        vec![
            "proxy", "conectar-provedor", "--soquete", &soquete_s, "--pessoa", ANA,
            "--senha-stdin", "--api-key-stdin",
        ],
    ] {
        let a: Vec<String> = caso.into_iter().map(str::to_owned).collect();
        assert!(cli::parsear_args(&a).is_err(), "deveria recusar {a:?}");
    }

    // 2. Flags booleanos de provedor funcionam sem valor (true) e com valor explícito (false/true).
    let op_bools = cli::parsear_args(
        &[
            "proxy",
            "conectar-provedor",
            "--soquete",
            &soquete_s,
            "--pessoa",
            ANA,
            "--nome",
            "PS Bools",
            "--api-key-stdin",
            "--remover-proxies",
            "--permitir-agentes-padrao",
            "--desligar-ausentes",
            "--sincronizar-agora",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>(),
    )
    .expect("flags booleanos sem valor devem ser aceitos");
    assert_eq!(op_bools.dados.get("api_key_stdin"), Some(&json!(true)));
    assert_eq!(op_bools.dados.get("remover_proxies"), Some(&json!(true)));
    assert_eq!(
        op_bools.dados.get("permitir_agentes_padrao"),
        Some(&json!(true))
    );
    assert_eq!(op_bools.dados.get("desligar_ausentes"), Some(&json!(true)));
    assert_eq!(op_bools.dados.get("sincronizar_agora"), Some(&json!(true)));

    let op_false = cli::parsear_args(
        &[
            "proxy",
            "conectar-provedor",
            "--soquete",
            &soquete_s,
            "--pessoa",
            ANA,
            "--sincronizar-agora",
            "false",
            "--testar-apos",
            "false",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>(),
    )
    .expect("flags booleanos com false explícito devem ser aceitos");
    assert_eq!(
        op_false.dados.get("sincronizar_agora"),
        Some(&json!(false))
    );
    assert_eq!(op_false.dados.get("testar_apos"), Some(&json!(false)));

    // 3. Conectar provedor via cli_operar_com_entrada (--api-key-stdin) sem vazar chave.
    let segredo_ok = "PsOperadorSegredo999";
    let args_conectar: Vec<String> = [
        "proxy",
        "conectar-provedor",
        "--soquete",
        &soquete_s,
        "--pessoa",
        ANA,
        "--json",
        "--nome",
        "PS Operador",
        "--tipos",
        "isp,ipv4",
        "--api-key-stdin",
        "--permitir-agentes-padrao",
        "--desligar-ausentes",
        "--sincronizar-agora",
        "false",
        "--testar-apos",
        "false",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let segredo_stdin = format!("{segredo_ok}\n");
    let (saida_con, ok_con) = tokio::task::spawn_blocking(move || {
        let mut cursor = std::io::Cursor::new(segredo_stdin.into_bytes());
        cli::cli_operar_com_entrada(&args_conectar, &mut cursor)
    })
    .await
    .unwrap()
    .expect("conectar-provedor via operador_local");
    assert!(ok_con, "conectar-provedor falhou: {saida_con}");
    assert!(
        !saida_con.contains(segredo_ok),
        "resposta de conectar-provedor não pode conter api_key"
    );
    let json_con: Value = serde_json::from_str(&saida_con).unwrap();
    let prov_id = json_con["resultado"]["provedor"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Subcomandos listar-provedores, provedores e sincronizar-provedor --ensaiar funcionam via operador_local.
    for sub in ["listar-provedores", "provedores"] {
        let op = cli::parsear_args(
            &[
                "proxy", sub, "--soquete", &soquete_s, "--pessoa", ANA, "--json",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        )
        .unwrap();
        let r = cli::pedir(&soquete, &cli::montar_pedido(&op)).await.unwrap();
        assert_eq!(r["ok"], true, "{sub}: {r}");
        assert_eq!(
            r["resultado"]["provedores"].as_array().unwrap().len(),
            1,
            "{sub}: {r}"
        );
        assert!(
            r["resultado"]["provedores_suportados"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "{sub} deve incluir catálogo de provedores"
        );
        assert!(!r.to_string().contains(segredo_ok));
    }

    let op_sync_ens = cli::parsear_args(
        &[
            "proxy",
            "sincronizar-provedor",
            "--soquete",
            &soquete_s,
            "--pessoa",
            ANA,
            "--provedor-id",
            &prov_id,
            "--ensaiar",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let r_sync_ens = cli::pedir(&soquete, &cli::montar_pedido(&op_sync_ens))
        .await
        .unwrap();
    assert_eq!(r_sync_ens["ok"], true, "{r_sync_ens}");
    assert_eq!(r_sync_ens["resultado"]["ensaio"], true);
    assert_eq!(r_sync_ens["resultado"]["acao"], "sincronizar_provedor");

    // 5. Pedido recusado (acao desconhecida) com dados.api_key (string e não-string) é redigido em registro (eventos.db).
    let segredo_rec = "PsRecusadoSegredo888";
    let r_rec = cli::pedir(
        &soquete,
        &json!({
            "v": 1,
            "grupo": "proxy",
            "acao": "acao-inexistente",
            "pessoa": ANA,
            "ensaiar": false,
            "dados": { "api_key": segredo_rec }
        }),
    )
    .await
    .unwrap();
    assert_eq!(r_rec["ok"], false);
    assert_eq!(r_rec["status"], 400);
    assert_eq!(r_rec["erro"]["codigo"], "operador.acao_desconhecida");

    let r_rec_arr = cli::pedir(
        &soquete,
        &json!({
            "v": 1,
            "grupo": "proxy",
            "acao": "acao-inexistente",
            "pessoa": ANA,
            "ensaiar": false,
            "dados": { "api_key": [99999111] }
        }),
    )
    .await
    .unwrap();
    assert_eq!(r_rec_arr["ok"], false);

    let srv_aud = amb.srv.clone();
    let registros = tokio::task::spawn_blocking(move || srv_aud.banco.auditoria().unwrap())
        .await
        .unwrap();
    let mut viu_conectar_omitido = false;
    let mut viu_recusado_omitido = false;
    for reg in &registros {
        let txt = reg.to_string();
        assert!(
            !txt.contains(segredo_ok),
            "auditoria vazou api_key aceita: {txt}"
        );
        assert!(
            !txt.contains(segredo_rec),
            "auditoria vazou api_key recusada: {txt}"
        );
        assert!(
            !txt.contains("99999111"),
            "auditoria vazou api_key não-string: {txt}"
        );
        if reg["grupo"] == "proxy" && reg["acao"] == "conectar-provedor" {
            assert_eq!(reg["dados"]["api_key"], "<omitido>");
            viu_conectar_omitido = true;
        }
        if reg["grupo"] == "proxy" && reg["acao"] == "acao-inexistente" {
            assert_eq!(reg["dados"]["api_key"], "<omitido>");
            viu_recusado_omitido = true;
        }
    }
    assert!(viu_conectar_omitido, "esperava registro de conectar-provedor");
    assert!(viu_recusado_omitido, "esperava registro de ação recusada");

    // 6. Sincroniza 2 proxies e remove via operador_local com --remover-proxies (bare flag, tudo em BEGIN IMMEDIATE).
    let l_mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_porta = l_mock.local_addr().unwrap().port();
    let excluir_no_meio: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let excluir_srv = Arc::clone(&excluir_no_meio);
    let pool_mock = amb.nucleo.pool_nucleo().clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_mock.accept().await {
            let ex = Arc::clone(&excluir_srv);
            let pm = pool_mock.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let alvo_del = ex.lock().unwrap().take();
                if let Some(pid_del) = alvo_del {
                    let _ = sqlx::query("DELETE FROM proxies_provedores WHERE id = ?1")
                        .bind(&pid_del)
                        .execute(&pm)
                        .await;
                }
                let body = if path.ends_with("/proxy/list/isp") {
                    r#"{"status":"success","data":{"items":[
                      {"id":"op111111aaaa0001","order_number":"OP","ip":"79.127.208.74","port_http":"50100","port_socks":"50101","login":"op_u1","password":"op_p1","country":"Brazil","status":"Active"}
                    ]},"errors":[]}"#
                } else {
                    r#"{"status":"success","data":{"items":[
                      {"id":"op222222bbbb0002","order_number":"OP","ip":"181.215.11.212","port_http":"50100","port_socks":"50101","login":"op_u2","password":"op_p2","country":"Brazil","status":"Active"}
                    ]},"errors":[]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let base_mock = format!("http://proxy-seller.exemplo:{mock_porta}/personal/api/v1");

    let (_, res_sync) = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_id,
        ANA,
        false,
        &base_mock,
        &DnsPublicoFalso,
        &ConectorMockLocal(mock_porta),
        false,
    )
    .await
    .expect("sync via provedor conectado no operador");
    assert_eq!(res_sync.criados, 2);

    let op_rem = cli::parsear_args(
        &[
            "proxy",
            "remover-provedor",
            "--soquete",
            &soquete_s,
            "--pessoa",
            ANA,
            "--provedor-id",
            &prov_id,
            "--remover-proxies",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let r_rem = cli::pedir(&soquete, &cli::montar_pedido(&op_rem))
        .await
        .unwrap();
    assert_eq!(r_rem["ok"], true, "{r_rem}");
    assert_eq!(r_rem["resultado"]["proxies_removidos"], 2);

    let n_prov: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_provedores")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let n_itens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_provedor_itens")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let n_px: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!((n_prov, n_itens, n_px), (0, 0, 0));

    // 7. Corrida sync vs remoção: se o provedor for removido durante o HTTP externo,
    // sincronizar_provedor_com aborta dentro do BEGIN IMMEDIATE sem deixar proxy órfão.
    let auth_ana = format!("Bearer {TOK_ANA}");
    let r_p2 = http_req(
        amb.porta,
        "POST",
        "/api/v1/conexoes/proxies/provedores",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "prov-race-1"),
        ],
        Some(&json!({
            "provedor": "proxy_seller",
            "nome": "PS Corrida",
            "api_key": segredo_ok,
            "tipos": ["isp"],
            "sincronizar_agora": false
        })),
    )
    .await;
    assert_eq!(r_p2.status, 201, "{}", r_p2.bruto);
    let prov_race_id = r_p2.json["provedor"]["id"].as_str().unwrap().to_owned();
    *excluir_no_meio.lock().unwrap() = Some(prov_race_id.clone());

    let err_race = sincronizar_provedor_com(
        &amb.srv,
        &amb.nucleo,
        &prov_race_id,
        ANA,
        false,
        &base_mock,
        &DnsPublicoFalso,
        &ConectorMockLocal(mock_porta),
        false,
    )
    .await
    .expect_err("sync deve falhar com 404 se provedor foi removido durante a chamada HTTP");
    assert_eq!(err_race.status, 404);

    let n_px_race: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let n_it_race: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxies_provedor_itens")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        (n_px_race, n_it_race),
        (0, 0),
        "sync concorrente com remoção não pode criar proxy órfão"
    );
}
