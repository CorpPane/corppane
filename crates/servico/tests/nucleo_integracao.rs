//! Bateria de integração HTTP fim a fim da casca `axum` + domínio N2 (`/api/orq/*`).
//!
//! Cobre:
//! - convivência sem colisão entre `/v1/*`, `/api/v1/*`, SPA `web/` e `/api/orq/*`;
//! - segurança HTTP sem bypass (`401`, `403` Origin/Sec-Fetch-Site, headers forjados ignorados,
//!   `403` ponte em ações `tela_com_login`, anti-IDOR cross-usuário/cross-área, `409` nó revogado,
//!   `413` limites de corpo por rota, cabeçalhos C-8 estritos);
//! - contratos das 105 regras de `ORQUESTRADOR.md §8` (Regras/Estado/Caixa/Conversas/Dúvidas,
//!   Subir/Lotes/Fiscal, Agenda/Rotinas/Webhook, Equipe/Memórias/Drive/Tarefas/Escopo/Wiki,
//!   Conectores/Chrome/Nuvem/Ditado, 5 módulos redesenhados, MCP JSON-RPC 2.0 com 26 tools);
//! - loop cooperativo `passo()` com encerramento gracioso sem vazamento de tarefa.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nucleo_regras::regras::AreaDefinicao;
use serde_json::{Value, json};
use servico::banco::{self, CONTAS};
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, RegistroTokenMcp, sha256_hex};
use servico::nucleo::passo::{executar_passo_unico, iniciar_loop};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::sessao_web;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const ORIGEM_OK: &str = "https://tela.exemplo";
const ORIGEM_MAL: &str = "https://mal.exemplo";
const TOKEN_ANA: &str = "tok-humano-ana-0123456789abcdef";
const TOKEN_BOB: &str = "tok-humano-bob-0123456789abcdef";
const TOKEN_SVC: &str = "tok-servico-bot-0123456789abcdef";
const SENHA_ANA: &str = "cavalo-correto-integracao-n2";

#[derive(Debug)]
struct Resp {
    status: u16,
    cab: HashMap<String, Vec<String>>,
    corpo: Vec<u8>,
}

impl Resp {
    fn h(&self, k: &str) -> Option<&str> {
        self.cab
            .get(&k.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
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
}

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let s = TcpStream::connect(("127.0.0.1", porta))
        .await
        .expect("conectar servidor teste");
    http_req_em(s, porta, metodo, caminho, cab, corpo).await
}

/// Como [`http_req`], pelo soquete Unix do proxy da borda (só ele tem o `CF-Connecting-IP`
/// lido; o laço nunca é proxy confiável).
async fn http_req_proxy(
    amb: &AmbienteTeste,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let s = tokio::net::UnixStream::connect(&amb.proxy)
        .await
        .expect("conectar soquete do proxy");
    http_req_em(s, amb.porta, metodo, caminho, cab, corpo).await
}

async fn http_req_em<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let dados = corpo.unwrap_or(&[]);
    let tem_ct = cab
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    if !dados.is_empty() && !tem_ct {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    s.write_all(req.as_bytes())
        .await
        .expect("escrever cabecalho");
    if !dados.is_empty() {
        let _ = s.write_all(dados).await;
    }

    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut buf))
        .await
        .expect("timeout resposta")
        .expect("ler resposta");

    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let corpo = if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp {
        status,
        cab: cabs,
        corpo,
    }
}

struct AmbienteTeste {
    _dir: tempfile::TempDir,
    porta: u16,
    proxy: std::path::PathBuf,
    nucleo: Arc<NucleoDominio>,
    parar: watch::Sender<bool>,
}

impl Drop for AmbienteTeste {
    fn drop(&mut self) {
        let _ = self.parar.send(true);
    }
}

async fn subir_ambiente() -> AmbienteTeste {
    let dir = tempfile::tempdir().expect("tempdir");
    let pasta_srv = dir.path().join("srv");
    let pasta_n2 = dir.path().join("n2");
    std::fs::create_dir_all(&pasta_srv).expect("dir srv");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 srv");
    }
    std::fs::create_dir_all(
        pasta_n2
            .join("areas")
            .join("trabalho")
            .join("operacao")
            .join("tarefas"),
    )
    .expect("dir trabalho tarefas");
    std::fs::create_dir_all(pasta_n2.join("areas").join("trabalho").join("scripts"))
        .expect("dir trabalho scripts");
    std::fs::write(
        pasta_n2
            .join("areas")
            .join("trabalho")
            .join("scripts")
            .join("tarefas.mjs"),
        "// stub fixture\n",
    )
    .expect("stub tarefas.mjs");
    std::fs::create_dir_all(pasta_n2.join("areas").join("restrita")).expect("dir restrita");

    let cfg_srv = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().expect("addr"),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_ANA)),
                pessoa: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                papel: Papel::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_BOB)),
                pessoa: "bob@exemplo.com".to_owned(),
                nome: "Bob".to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_SVC)),
                pessoa: "ana@exemplo.com".to_owned(),
                nome: "Robo".to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Servico,
                escopos: Vec::new(),
            },
        ],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: None,
        raizes_proibidas_extras: Vec::new(),
        area_padrao: None,
        area: Vec::new(),
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: {
            // Z1 (F1): `CF-Connecting-IP` só vale vindo de proxy confiável declarado. A bateria
            // 9e (webhooks) simula o cloudflared em loopback; sem isto todo pedido conta como
            // 127.0.0.1 e as falhas do "atacante" barram as chamadas legítimas seguintes. Pedido
            // sem o cabeçalho continua sendo o IP do soquete.
            // o cloudflared simulado fala pelo soquete Unix do proxy (`http_req_proxy`).
            let mut c = servico::config_cadernos::ConfigCadernos::default();
            c.ip_cliente.cabecalho = Some("cf-connecting-ip".to_owned());
            c
        },
    };

    let srv = Srv::novo(cfg_srv).expect("criar Srv");

    // Cria conta web real para Ana (Argon2id) no redb da casca
    let hash_ana = sessao_web::derivar(SENHA_ANA).expect("derivar senha");
    srv.banco
        .transacao(|tx| {
            banco::gravar(
                tx,
                CONTAS,
                "ana@exemplo.com",
                &json!({
                    "pessoa": "ana@exemplo.com",
                    "nome": "Ana",
                    "papel": "administrador",
                    "senha_hash": hash_ana,
                    "criada_em": "2026-11-29T00:00:00Z",
                    "atualizada_em": "2026-11-29T00:00:00Z",
                }),
            )
        })
        .expect("gravar conta web");

    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
    cfg_n2.areas = vec![
        AreaDefinicao {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            caminho: pasta_n2
                .join("areas")
                .join("trabalho")
                .to_string_lossy()
                .into_owned(),
            membros: Vec::new(),
        },
        AreaDefinicao {
            id: "restrita".to_owned(),
            nome: "Restrita Bob".to_owned(),
            caminho: pasta_n2
                .join("areas")
                .join("restrita")
                .to_string_lossy()
                .into_owned(),
            membros: vec!["bob@exemplo.com".to_owned()],
        },
    ];

    let nucleo = NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[])
        .await
        .expect("abrir NucleoDominio");
    // C-B1: conta da casca que é e-mail não deduz mais `usuario` (a parte antes do `@`).
    // Como o `--mapear-pessoa` faz na virada, a identidade com `usuario` é registrada.
    for (conta, usuario) in [("ana@exemplo.com", "ana"), ("bob@exemplo.com", "bob")] {
        nucleo
            .areas_srv
            .registrar_identidade(conta, conta, Some(usuario), servico::nucleo::agora_ms())
            .await
            .expect("registrar identidade");
    }

    // Retrato inicial da fila de tarefas da área "trabalho" (formato RetratoTarefas).
    let pasta_tar = pasta_n2.join("tarefas");
    std::fs::create_dir_all(&pasta_tar).expect("dir tarefas");
    std::fs::write(
        pasta_tar.join("area-trabalho.json"),
        json!({
            "tipo": "retrato",
            "em": servico::nucleo::agora_ms(),
            "area": "trabalho",
            "tarefas": [],
            "concluidas": []
        })
        .to_string(),
    )
    .expect("retrato tarefas");

    let app = montar_app(srv, Some(nucleo.clone()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1:0");
    let porta = listener.local_addr().expect("local_addr").port();
    let proxy = dir.path().join("proxy.sock");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).expect("meta"));
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener)
        .expect("ouvinte claro")
        .com_proxy_uds(
            servico::ouvinte::soquete_proxy(&proxy).expect("soquete do proxy"),
            vec![uid],
        );
    let (parar_tx, mut parar_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>())
            .with_graceful_shutdown(async move {
                let _ = parar_rx.changed().await;
            })
            .await;
    });

    AmbienteTeste {
        _dir: dir,
        porta,
        proxy,
        nucleo,
        parar: parar_tx,
    }
}

async fn entrar_cookie_ana(porta: u16) -> String {
    let body = json!({ "pessoa": "ana@exemplo.com", "senha": SENHA_ANA }).to_string();
    let r = http_req(
        porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[("Origin", ORIGEM_OK)],
        Some(body.as_bytes()),
    )
    .await;
    assert_eq!(r.status, 200, "login web falhou: {:?}", r.json());
    let set_cookie = r.h("set-cookie").expect("set-cookie ausente");
    set_cookie.split(';').next().expect("par cookie").to_owned()
}

fn bearer(tok: &str) -> String {
    format!("Bearer {tok}")
}

#[tokio::test]
async fn t01_convivencia_casca_web_cookie_e_cabecalhos_c8() {
    let amb = subir_ambiente().await;

    // 1. /saude e SPA / seguem intactos
    let r_saude = http_req(amb.porta, "GET", "/saude", &[], None).await;
    assert_eq!(r_saude.status, 200);
    let r_spa = http_req(amb.porta, "GET", "/", &[], None).await;
    assert_eq!(r_spa.status, 200);

    // 2. Login real na casca /api/v1/sessao-web/entrar gera cookie aceito em /api/orq/*
    let cookie = entrar_cookie_ana(amb.porta).await;
    let r_est = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(r_est.status, 200, "estado com cookie: {:?}", r_est.json());

    // 3. Cabeçalhos C-8 presentes e CSP estrita preservada
    assert_eq!(r_est.h("cache-control"), Some("no-store"));
    assert_eq!(r_est.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(r_est.h("referrer-policy"), Some("no-referrer"));
    let csp = r_est.h("content-security-policy").unwrap_or("");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
}

#[tokio::test]
async fn t02_seguranca_http_sem_bypass_origin_spoof_e_limites() {
    let amb = subir_ambiente().await;
    let cookie = entrar_cookie_ana(amb.porta).await;
    let auth_ana = bearer(TOKEN_ANA);

    // 1. 401 sem credencial em todos os grupos
    for (m, rota) in [
        ("GET", "/api/orq/estado"),
        ("POST", "/api/orq/itens"),
        ("GET", "/api/orq/desktop/resumo"),
        ("GET", "/api/orq/computadores/sites"),
        ("POST", "/api/orq/mcp"),
        ("POST", "/api/orq/no/heartbeat"),
    ] {
        let r = http_req(amb.porta, m, rota, &[], Some(b"{}")).await;
        assert_eq!(r.status, 401, "esperava 401 em {m} {rota}");
    }

    // 2. Cabeçalhos forjáveis (X-Email, X-Via, X-Tela-Com-Login) são completamente ignorados
    let r_spoof = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado",
        &[
            ("X-Email", "ana@exemplo.com"),
            ("X-Via", "tela"),
            ("X-Tela-Com-Login", "1"),
        ],
        None,
    )
    .await;
    assert_eq!(r_spoof.status, 401);

    // 3. Parâmetro proibido na query string (?token=...) -> 401 mesmo com Bearer válido
    let r_q = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?token=segredo",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_q.status, 401);

    // 4. Origin fora da lista -> 403 mesmo em GET
    let r_bad_orig = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado",
        &[("Cookie", &cookie), ("Origin", ORIGEM_MAL)],
        None,
    )
    .await;
    assert_eq!(r_bad_orig.status, 403);

    // 5. Mutação com cookie SEM Origin nem Sec-Fetch-Site: same-origin -> 403
    let r_csrf = http_req(
        amb.porta,
        "POST",
        "/api/orq/itens",
        &[("Cookie", &cookie)],
        Some(br#"{"texto":"teste csrf"}"#),
    )
    .await;
    assert_eq!(r_csrf.status, 403);

    // Com Origin permitido -> 201
    let r_ok = http_req(
        amb.porta,
        "POST",
        "/api/orq/itens",
        &[("Cookie", &cookie), ("Origin", ORIGEM_OK)],
        Some(br#"{"texto":"pedido com origin valido"}"#),
    )
    .await;
    assert_eq!(r_ok.status, 201, "resp: {:?}", r_ok.json());

    // 6. 413 nos limites de corpo (256 KiB padrão; 512 KiB MCP)
    let corpo_300k = vec![b'a'; 300 * 1024];
    let r_413_json = http_req(
        amb.porta,
        "POST",
        "/api/orq/itens",
        &[("Authorization", &auth_ana)],
        Some(&corpo_300k),
    )
    .await;
    assert_eq!(r_413_json.status, 413);
    assert_eq!(r_413_json.json()["erro"]["codigo"], "pedido.grande_demais");

    let corpo_600k = vec![b'b'; 600 * 1024];
    let r_413_mcp = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", "Bearer tok-mcp-qualquer-0123456789")],
        Some(&corpo_600k),
    )
    .await;
    assert_eq!(r_413_mcp.status, 413);
}

#[tokio::test]
async fn t03_regras_105_estado_caixa_conversas_duvidas_e_anti_idor() {
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);
    let auth_bob = bearer(TOKEN_BOB);

    // S01 + S12: estado inicial + troca de área (bloqueia área restrita de Bob!)
    let r_est = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?aba=desktop",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_est.status, 200);
    assert!(r_est.json().get("eu").is_some());

    let r_area_proib = http_req(
        amb.porta,
        "POST",
        "/api/orq/area",
        &[("Authorization", &auth_ana)],
        Some(br#"{"area":"restrita"}"#),
    )
    .await;
    assert_eq!(r_area_proib.status, 403);

    // Configurar preferências (humano OK; TipoAtor::Servico -> 403!)
    let auth_svc = bearer(TOKEN_SVC);
    let r_cfg_svc = http_req(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        &[("Authorization", &auth_svc)],
        Some(br#"{"modelo":"claude-sonnet"}"#),
    )
    .await;
    assert_eq!(r_cfg_svc.status, 403);

    let r_cfg = http_req(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        &[("Authorization", &auth_ana)],
        Some(br#"{"auto_retomar":true}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200);

    // Criar item -> destinar para nova conversa -> entregar -> conferir-todas (R04)
    let r_item = http_req(
        amb.porta,
        "POST",
        "/api/orq/itens",
        &[("Authorization", &auth_ana)],
        Some(r#"{"texto":"Verificar métricas da fila"}"#.as_bytes()),
    )
    .await;
    assert_eq!(r_item.status, 201);
    let item_id = r_item.json()["id"].as_i64().expect("item id");

    // Anti-IDOR: Bob não pode destinar item de Ana
    let r_idor = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/itens/{item_id}/destinar"),
        &[("Authorization", &auth_bob)],
        Some(br#"{"area":"trabalho","titulo":"roubo"}"#),
    )
    .await;
    assert_eq!(r_idor.status, 404);

    let r_dest = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/itens/{item_id}/destinar"),
        &[("Authorization", &auth_ana)],
        Some(r#"{"area":"trabalho","titulo":"Fila de métricas"}"#.as_bytes()),
    )
    .await;
    assert_eq!(r_dest.status, 200, "destinar: {:?}", r_dest.json());

    let r_est2 = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_est2.status, 200);
    let conv_id = r_est2.json()["conversas"][0]["id"]
        .as_i64()
        .expect("conversa criada por destinar");
    let corpo_conf = json!({ "ids": [conv_id] }).to_string();
    let r_conf = http_req(
        amb.porta,
        "POST",
        "/api/orq/conversas/conferir-todas",
        &[("Authorization", &auth_ana)],
        Some(corpo_conf.as_bytes()),
    )
    .await;
    assert_eq!(r_conf.status, 200, "conferir-todas: {:?}", r_conf.json());

    // Dúvida via serviço + responder/reabrir/descartar por HTTP + anti-IDOR Bob
    let p_ana = nucleo_agenda::agendados::PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        via: "chat".to_owned(),
        usuario: "ana".to_owned(),
        eh_ponte: false,
    };
    let duv_id = amb
        .nucleo
        .regras
        .perguntar_pelo_chat(
            &p_ana,
            "sessao-ana-1",
            "Posso subir a correção?",
            &["Sim".to_owned(), "Não".to_owned()],
            Some(item_id),
            servico::nucleo::agora_ms(),
        )
        .await
        .expect("criar duvida");

    let r_duv_bob = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv_id}/responder"),
        &[("Authorization", &auth_bob)],
        Some(br#"{"resposta":"Sim"}"#),
    )
    .await;
    assert_eq!(r_duv_bob.status, 404);

    let r_duv_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv_id}/responder"),
        &[("Authorization", &auth_ana)],
        Some(br#"{"resposta":"Sim","opcao":0}"#),
    )
    .await;
    assert_eq!(
        r_duv_ok.status,
        200,
        "responder duvida: {:?}",
        r_duv_ok.json()
    );
}

#[tokio::test]
async fn t04_agenda_rotinas_webhook_413_e_subir_fiscal() {
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);

    // Agendados CRUD
    let futuro = servico::nucleo::agora_ms() + 3_600_000;
    let corpo_ag = json!({
        "texto": "Checar relatório diário",
        "quando": futuro,
        "repetir": 0,
        "area_trabalho": "trabalho"
    })
    .to_string();
    let r_ag = http_req(
        amb.porta,
        "POST",
        "/api/orq/agendados",
        &[("Authorization", &auth_ana)],
        Some(corpo_ag.as_bytes()),
    )
    .await;
    assert_eq!(r_ag.status, 201, "agendar: {:?}", r_ag.json());
    let ag_id = r_ag.json()["id"].as_i64().expect("agendado id");

    let r_ag_list = http_req(
        amb.porta,
        "GET",
        "/api/orq/agendados",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_ag_list.status, 200);
    assert!(
        !r_ag_list.json()["agendados"]
            .as_array()
            .expect("arr")
            .is_empty()
    );

    let r_ag_del = http_req(
        amb.porta,
        "DELETE",
        &format!("/api/orq/agendados/{ag_id}"),
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_ag_del.status, 200);

    // Rotina SO com webhook + teste 401 sem Bearer + 413 pré-cota (>64 KiB) + 202/200 válido
    let corpo_rot = json!({
        "slug": "rotina-webhook-teste",
        "nome": "Rotina Webhook",
        "descricao": "Disparo de teste",
        "grupo": "operacao",
        "modo": "agente",
        "cron": "",
        "cwd": "",
        "comando": "",
        "gate_cmd": "",
        "prompt": "Processar payload do webhook",
        "webhook": true,
        "ligada": true
    })
    .to_string();
    let r_rot = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &[("Authorization", &auth_ana)],
        Some(corpo_rot.as_bytes()),
    )
    .await;
    assert_eq!(r_rot.status, 201, "criar rotina: {:?}", r_rot.json());
    let rot_id = r_rot.json()["id"].as_i64().expect("rot id");
    let tok_wh = r_rot.json()["token_webhook"]
        .as_str()
        .expect("token_webhook")
        .to_owned();

    // Sem Bearer -> 401
    let r_wh_401 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/rotinas/{rot_id}"),
        &[],
        Some(br#"{"evento":"ping"}"#),
    )
    .await;
    assert_eq!(r_wh_401.status, 401);

    // > 64 KiB pré-cota -> 413
    let grande_wh = vec![b'x'; 70 * 1024];
    let auth_wh = bearer(&tok_wh);
    let r_wh_413 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/rotinas/{rot_id}"),
        &[("Authorization", &auth_wh)],
        Some(&grande_wh),
    )
    .await;
    assert_eq!(r_wh_413.status, 413);

    // Fiscal diagnóstico HTTP
    let r_fisc = http_req(
        amb.porta,
        "GET",
        "/api/orq/subidas/fiscal",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_fisc.status, 200);
}

#[tokio::test]
async fn t05_equipe_memorias_drive_tarefas_wiki_conectores_navegadores() {
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);

    // Equipe: startup + funcionário + listagem
    let r_st = http_req(
        amb.porta,
        "POST",
        "/api/orq/equipe/startups",
        &[("Authorization", &auth_ana)],
        Some(br#"{"slug":"core","nome":"Core"}"#),
    )
    .await;
    assert_eq!(r_st.status, 201, "startup: {:?}", r_st.json());

    let r_fn = http_req(
        amb.porta,
        "POST",
        "/api/orq/equipe/funcionarios",
        &[("Authorization", &auth_ana)],
        Some(br#"{"slug":"dev-infra","nome":"Dev Infra","cargo":"Engenharia"}"#),
    )
    .await;
    assert_eq!(r_fn.status, 201, "func: {:?}", r_fn.json());

    let r_eq = http_req(
        amb.porta,
        "GET",
        "/api/orq/equipe?sem_memorias=1",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_eq.status, 200);

    // Memória
    let r_mem = http_req(
        amb.porta,
        "POST",
        "/api/orq/memorias",
        &[("Authorization", &auth_ana)],
        Some(br#"{"escopo":"global","escopo_id":"","tipo":"regra","titulo":"Regra SQL","conteudo":"Sempre usar query tipada","quote_humano":""}"#),
    )
    .await;
    assert_eq!(r_mem.status, 201, "memoria: {:?}", r_mem.json());

    // Drive: criar pasta + salvar arquivo + listar + apagar
    let r_dp = http_req(
        amb.porta,
        "POST",
        "/api/orq/drive/pasta",
        &[("Authorization", &auth_ana)],
        Some(br#"{"caminho":"docs"}"#),
    )
    .await;
    assert_eq!(r_dp.status, 201, "drive pasta: {:?}", r_dp.json());

    let r_df = http_req(
        amb.porta,
        "POST",
        "/api/orq/drive/arquivo",
        &[("Authorization", &auth_ana)],
        Some(br#"{"caminho":"docs/notas.md","conteudo":"ola drive","nota":"v1"}"#),
    )
    .await;
    assert_eq!(r_df.status, 201, "drive arquivo: {:?}", r_df.json());

    let r_dl = http_req(
        amb.porta,
        "GET",
        "/api/orq/drive",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_dl.status, 200);

    // Tarefas
    let r_tar = http_req(
        amb.porta,
        "POST",
        "/api/orq/tarefas",
        &[("Authorization", &auth_ana)],
        Some(br#"{"titulo":"Auditar latencia","objetivo":"Medir p99","fazer":false}"#),
    )
    .await;
    assert_eq!(r_tar.status, 201, "tarefa: {:?}", r_tar.json());

    // Wiki: criar projeto + fonte grande (> 300 KiB cabe no teto de 2.2 MiB!)
    let r_wp = http_req(
        amb.porta,
        "POST",
        "/api/orq/wiki/projetos",
        &[("Authorization", &auth_ana)],
        Some(br#"{"nome":"Base N2","descricao":"Wiki teste","template":"geral","auto_ingerir":false}"#),
    )
    .await;
    assert_eq!(r_wp.status, 201, "wiki proj: {:?}", r_wp.json());

    let texto_grande = "linha de conhecimento\n".repeat(15_000); // ~330 KiB (> 256 KiB, < 2.2 MiB)
    let corpo_wf = json!({
        "projeto": "base-n2",
        "titulo": "Fonte Grande",
        "conteudo": texto_grande,
        "origem": "texto",
        "url_origem": ""
    })
    .to_string();
    let r_wf = http_req(
        amb.porta,
        "POST",
        "/api/orq/wiki/fontes",
        &[("Authorization", &auth_ana)],
        Some(corpo_wf.as_bytes()),
    )
    .await;
    assert_eq!(r_wf.status, 201, "wiki fonte 330KiB: {:?}", r_wf.json());

    // Conectores, Chrome, Nuvem, Ditado
    assert_eq!(
        http_req(
            amb.porta,
            "GET",
            "/api/orq/conectores",
            &[("Authorization", &auth_ana)],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            amb.porta,
            "POST",
            "/api/orq/chrome/parear-codigo",
            &[("Authorization", &auth_ana)],
            Some(b"{}")
        )
        .await
        .status,
        201
    );
    assert_eq!(
        http_req(
            amb.porta,
            "GET",
            "/api/orq/nuvem/chaves",
            &[("Authorization", &auth_ana)],
            None
        )
        .await
        .status,
        200
    );
    // Ditado: magic-bytes inválidos -> 415; WebM EBML válido -> 200 com estado="erro" do motor padrão
    let r_dit_415 = http_req(
        amb.porta,
        "POST",
        "/api/orq/ditado/transcrever",
        &[("Authorization", &auth_ana), ("Content-Type", "audio/webm")],
        Some(b"fake-audio-bytes-1234"),
    )
    .await;
    assert_eq!(r_dit_415.status, 415);

    let mut webm_min = vec![0x1A, 0x45, 0xDF, 0xA3];
    webm_min.extend_from_slice(&[0u8; 4096]);
    let r_dit_ok = http_req(
        amb.porta,
        "POST",
        "/api/orq/ditado/transcrever",
        &[("Authorization", &auth_ana), ("Content-Type", "audio/webm")],
        Some(&webm_min),
    )
    .await;
    assert_eq!(r_dit_ok.status, 200);
    assert_eq!(r_dit_ok.json()["estado"], "erro");
}

#[tokio::test]
async fn t06_cinco_modulos_redesenho_e_bloqueio_ponte_e_no_revogado() {
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);
    let agora = servico::nucleo::agora_ms();

    // Seed 2 nós desktop no SQLite: um ativo e um revogado
    let tok_ativo = "no-token-ativo-0123456789abcdef0123";
    let tok_revog = "no-token-revog-0123456789abcdef0123";
    let no_ativo_id: i64 = sqlx::query_scalar(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES ('ana@exemplo.com', 'pc-ana', 'PC da Ana', ?1, 'ativo', ?2, ?2, ?2) RETURNING id",
    )
    .bind(sha256_hex(tok_ativo))
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir no ativo");

    let _no_revog_id: i64 = sqlx::query_scalar(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES ('ana@exemplo.com', 'pc-antigo', 'PC Antigo', ?1, 'revogado', ?2, ?2, ?2) RETURNING id",
    )
    .bind(sha256_hex(tok_revog))
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir no revogado");

    amb.nucleo.autorizar_no("ana@exemplo.com", "pc-ana");

    // 1. Heartbeat: ativo 200, revogado 409, inválido 401
    let r_hb = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat",
        &[("x-orq-desktop-token", tok_ativo)],
        Some(br#"{"versao":"2.0.0","so":"linux","capacidades":{"ponte":{}}}"#),
    )
    .await;
    assert_eq!(r_hb.status, 200, "heartbeat ativo: {:?}", r_hb.json());

    let r_hb_rev = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat",
        &[("x-orq-desktop-token", tok_revog)],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_hb_rev.status, 409);

    let r_hb_401 = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat",
        &[("x-orq-desktop-token", "token-desconhecido-0000000000")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_hb_401.status, 401);

    // 2. Desktop: despachar processamento -> nó conclui -> ler tarefa + sync sessões descartando 'ferramenta'
    let r_proc = http_req(
        amb.porta,
        "POST",
        "/api/orq/desktop/processar",
        &[("Authorization", &auth_ana)],
        Some(br#"{"no_slug":"pc-ana","titulo":"Build local","comando":"echo ok","categoria":"pesado"}"#),
    )
    .await;
    assert_eq!(r_proc.status, 201, "processar: {:?}", r_proc.json());
    let tar_id = r_proc.json()["id"].as_i64().expect("tar id");

    let r_upd = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/tarefas/{tar_id}"),
        &[("x-orq-desktop-token", tok_ativo)],
        Some(br#"{"estado":"concluida","resultado":"ok","codigo_saida":0}"#),
    )
    .await;
    assert_eq!(r_upd.status, 200, "upd tar: {:?}", r_upd.json());

    let corpo_sync_sess = json!({
        "sessoes": [{
            "id": 77,
            "titulo": "Sessao Local",
            "situacao": "trabalhando",
            "criado_em": agora,
            "atualizado_em": agora,
            "mensagens": [
                { "id": 1, "papel": "usuario", "conteudo": "oi", "criado_em": agora },
                { "id": 2, "papel": "ferramenta", "conteudo": "segredo tool", "criado_em": agora }
            ]
        }]
    })
    .to_string();
    let r_ss = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/sessoes/sincronizar",
        &[("x-orq-desktop-token", tok_ativo)],
        Some(corpo_sync_sess.as_bytes()),
    )
    .await;
    assert_eq!(r_ss.status, 200, "sync sessoes: {:?}", r_ss.json());

    // 3. Computadores: ponte bloqueada (403) em cookies e clip; humano liberado (200)
    let r_site = http_req(
        amb.porta,
        "POST",
        "/api/orq/computadores/sites",
        &[("Authorization", &auth_ana)],
        Some(br#"{"nome":"Portal Teste","url_inicial":"https://app.exemplo.com","dominios":["app.exemplo.com"]}"#),
    )
    .await;
    assert_eq!(r_site.status, 201, "criar site: {:?}", r_site.json());
    let site_id = r_site.json()["id"].as_i64().expect("site id");

    let r_cook_ponte = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/computadores/sites/{site_id}/cookies"),
        &[("x-orq-desktop-token", tok_ativo)],
        Some(br#"{"cookies":[],"storage":[],"origem":"https://app.exemplo.com"}"#),
    )
    .await;
    assert_eq!(r_cook_ponte.status, 403);

    let r_clip_ponte = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/computadores/sites/{site_id}/clip"),
        &[("x-orq-desktop-token", tok_ativo)],
        None,
    )
    .await;
    assert_eq!(r_clip_ponte.status, 403);

    // Sem daemon CDP configurado (`ExecutorNavegadorPadrao`), o humano passa da guarda da ponte
    // (não recebe 403) e recebe 501 `servidor.nao_ligado` em vez de sucesso falso com clip vazio.
    let r_clip_hum = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/computadores/sites/{site_id}/clip"),
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_clip_hum.status, 501);
    assert_eq!(r_clip_hum.json()["erro"]["codigo"], "servidor.nao_ligado");

    // 4. Sincronia: ponte bloqueada (403) em authIa e clonar_vps
    let r_sync_ponte_cfg = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/sincronia/{no_ativo_id}/config"),
        &[("x-orq-desktop-token", tok_ativo)],
        Some(br#"{"authIa":true}"#),
    )
    .await;
    assert_eq!(r_sync_ponte_cfg.status, 403);

    let r_sync_ponte_acao = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/sincronia/{no_ativo_id}/acao"),
        &[("x-orq-desktop-token", tok_ativo)],
        Some(br#"{"acao":"clonar_vps","slug":"meu-prod"}"#),
    )
    .await;
    assert_eq!(r_sync_ponte_acao.status, 403);

    // 5. Equipe-Conversa: default-deny S-22/S-23 em nó não autorizado
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv Mae', 'trabalho', 'aberta', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("conv mae");

    let r_ctx = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/equipe-conversa/{conv_id}/contexto?sem_equipe=1"),
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_ctx.status, 200);

    let r_sub_negado = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/equipe-conversa/{conv_id}/subchats"),
        &[("Authorization", &auth_ana)],
        Some(br#"{"no_id":"no-nao-autorizado","destino_funcionario_id":1,"assunto":"Teste","mensagem":"Oi"}"#),
    )
    .await;
    assert_eq!(r_sub_negado.status, 403);

    // 6. Retomada resumo
    let r_ret = http_req(
        amb.porta,
        "GET",
        "/api/orq/retomada/resumo",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_ret.status, 200);
}

#[tokio::test]
async fn t07_mcp_jsonrpc_26_tools_fail_closed_e_passo_shutdown() {
    let amb = subir_ambiente().await;
    let agora = servico::nucleo::agora_ms();

    // Cria conversa pertencente a Ana e conversa pertencente a Bob
    let conv_ana: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv MCP Ana', 'trabalho', 'aberta', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("conv ana");

    let conv_bob: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('bob@exemplo.com', 'Conv MCP Bob', 'trabalho', 'aberta', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("conv bob");

    let tok_mcp_ok = "mcp-token-ana-valido-0123456789";
    let tok_mcp_cross = "mcp-token-ana-cross-0123456789";
    amb.nucleo
        .registrar_token_mcp(
            tok_mcp_ok,
            RegistroTokenMcp {
                email: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_ana,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .expect("registrar token ok");
    amb.nucleo
        .registrar_token_mcp(
            tok_mcp_cross,
            RegistroTokenMcp {
                email: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_bob,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .expect("registrar token cross");

    let auth_ok = bearer(tok_mcp_ok);
    let auth_cross = bearer(tok_mcp_cross);

    // 1. initialize
    let r_init = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_ok)],
        Some(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
    )
    .await;
    assert_eq!(r_init.status, 200, "init: {:?}", r_init.json());
    assert!(r_init.json()["result"]["protocolVersion"].is_string());

    // 2. tools/list -> 26 orq_* + 7 servidores SSH + orq_colab + orq_ideias + orq_proxies + orq_banco_ler + orq_publicados + orq_muse + orq_regras
    let r_list = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_ok)],
        Some(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#),
    )
    .await;
    assert_eq!(r_list.status, 200);
    let tools = r_list.json()["result"]["tools"]
        .as_array()
        .expect("tools array")
        .len();
    assert_eq!(
        tools, 40,
        "esperava exatamente 26 ferramentas orq_* + 7 de servidores SSH + orq_colab + orq_ideias + orq_proxies + orq_banco_ler + orq_publicados + orq_muse + orq_regras"
    );

    // 3. tools/call real (orq_conversas)
    let r_call = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_ok)],
        Some(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orq_conversas","arguments":{}}}"#),
    )
    .await;
    assert_eq!(r_call.status, 200, "call: {:?}", r_call.json());
    assert_ne!(r_call.json()["result"]["isError"], json!(true));

    // 4. Fail-closed: token apontando para conversa de Bob é recusado!
    let r_cross = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_cross)],
        Some(br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"orq_conversas","arguments":{}}}"#),
    )
    .await;
    assert_eq!(r_cross.status, 200);
    let v_cross = r_cross.json();
    let falhou = v_cross.get("error").is_some() || v_cross["result"]["isError"] == json!(true);
    assert!(
        falhou,
        "esperava recusa fail-closed em conversa alheia: {v_cross}"
    );

    // 5. Loop cooperativo passo() executa sem erro e encerra limpo no watch signal
    let rel = executar_passo_unico(&amb.nucleo, agora).await;
    assert!(rel.erros.is_empty(), "erros no passo: {:?}", rel.erros);

    let (tx, rx) = watch::channel(false);
    let handle = iniciar_loop(amb.nucleo.clone(), Duration::from_millis(50), rx);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("loop passo() nao encerrou em 1s")
        .expect("join passo()");
}

#[tokio::test]
async fn t08_bloco1_path_traversal_ator_nao_humano_e_parametro_proibido() {
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);
    let auth_svc = bearer(TOKEN_SVC);
    let agora = servico::nucleo::agora_ms();

    // Cria conversa para Ana e nó ativo
    let conv_ana: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv Escopo', 'trabalho', 'aberta', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("conv ana");

    let tok_no = "no-token-b1-0123456789abcdef01234";
    sqlx::query(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES ('ana@exemplo.com', 'pc-b1', 'PC B1', ?1, 'ativo', ?2, ?2, ?2)",
    )
    .bind(sha256_hex(tok_no))
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir no b1");

    // 1. Path traversal e cross-area em post_declarar_escopo
    let r_trav = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/escopo/{conv_ana}"),
        &[("Authorization", &auth_ana)],
        Some(br#"{"arquivos":["a.rs"],"area_trabalho":"../../etc"}"#),
    )
    .await;
    assert_eq!(
        r_trav.status,
        400,
        "path traversal devia ser 400: {:?}",
        r_trav.json()
    );

    let r_restrita = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/escopo/{conv_ana}"),
        &[("Authorization", &auth_ana)],
        Some(br#"{"arquivos":["a.rs"],"area_trabalho":"restrita"}"#),
    )
    .await;
    assert_eq!(
        r_restrita.status,
        403,
        "area restrita devia ser 403: {:?}",
        r_restrita.json()
    );

    let r_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/escopo/{conv_ana}"),
        &[("Authorization", &auth_ana)],
        Some(br#"{"arquivos":["a.rs"],"area_trabalho":"trabalho"}"#),
    )
    .await;
    assert_eq!(
        r_ok.status,
        200,
        "area autorizada devia ser 200: {:?}",
        r_ok.json()
    );

    // 2. TipoAtor::Servico recusado fail-closed (403) em autenticar_humano
    for (m, rota, corpo) in [
        ("GET", "/api/orq/estado", None),
        (
            "POST",
            "/api/orq/equipe/startups",
            Some(&b"{\"slug\":\"s1\",\"nome\":\"S1\"}"[..]),
        ),
        (
            "POST",
            "/api/orq/itens",
            Some(&b"{\"texto\":\"nao humano\"}"[..]),
        ),
    ] {
        let r = http_req(amb.porta, m, rota, &[("Authorization", &auth_svc)], corpo).await;
        assert_eq!(
            r.status, 403,
            "TipoAtor::Servico devia receber 403 em {m} {rota}"
        );
    }

    // Mas em rotas de ponte (autenticar_humano_ou_ponte), Serviço é aceito como ponte (eh_ponte=true)
    let r_ponte = http_req(
        amb.porta,
        "GET",
        "/api/orq/desktop/resumo",
        &[("Authorization", &auth_svc)],
        None,
    )
    .await;
    assert_eq!(r_ponte.status, 200);

    // 3. parametro_proibido (?token=x) bloqueado (401) em todos os novos pontos
    let r_p1 = http_req(
        amb.porta,
        "GET",
        "/api/orq/desktop/resumo?token=vazado",
        &[("x-orq-desktop-token", tok_no)],
        None,
    )
    .await;
    assert_eq!(r_p1.status, 401);

    let r_p2 = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat?token=vazado",
        &[("x-orq-desktop-token", tok_no)],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_p2.status, 401);

    let r_p3 = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/1?token=vazado",
        &[("Authorization", "Bearer abcdef1234567890abcdef1234567890")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_p3.status, 401);

    let r_p4 = http_req(
        amb.porta,
        "POST",
        "/api/orq/chrome/caixa?token=vazado",
        &[("x-chrome-token", "tok-chrome-0123456789abcdef")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_p4.status, 401);
}

#[tokio::test]
async fn t09_bloco2_fs_0600_anti_symlink_zeroizing_e_debug_redigido() {
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir().expect("tempdir b2");

    // 1. Debug de ConfigNucleoDominio redige segredos com [REDACTED]
    let mut cfg_dbg = ConfigNucleoDominio::padrao(tmp.path().join("dbg"));
    cfg_dbg.chave_cofre = Some("SEGREDO-COFRE-SUPER-SENSIVEL-123456".to_owned());
    cfg_dbg.chave_aprovacao_rotinas = Some("SEGREDO-ROTINA-SUPER-SENSIVEL-789012".to_owned());
    let dbg_str = format!("{cfg_dbg:?}");
    assert!(
        !dbg_str.contains("SEGREDO-COFRE"),
        "vazou chave_cofre em Debug"
    );
    assert!(
        !dbg_str.contains("SEGREDO-ROTINA"),
        "vazou chave_aprovacao em Debug"
    );
    assert!(dbg_str.contains("[REDACTED]"));

    // 2. NucleoDominio::abrir cria cofre.key e rotinas-aprovacao.key em 0o600 e pasta em 0o700
    let pasta_ok = tmp.path().join("ok");
    let _dom = NucleoDominio::abrir(ConfigNucleoDominio::padrao(pasta_ok.clone()))
        .await
        .expect("abrir ok");
    #[cfg(unix)]
    {
        let m_dir = std::fs::symlink_metadata(&pasta_ok)
            .expect("meta dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m_dir, 0o700);
        for nome in ["cofre.key", "rotinas-aprovacao.key"] {
            let m = std::fs::symlink_metadata(pasta_ok.join(nome))
                .expect("meta key")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(m, 0o600, "{nome} deve ser 0600");
        }
    }

    // 3. Recusa arquivo de segredo existente com permissões inseguras (0o644)
    #[cfg(unix)]
    {
        let pasta_inseg = tmp.path().join("insegura");
        std::fs::create_dir_all(&pasta_inseg).expect("dir inseg");
        let arq = pasta_inseg.join("cofre.key");
        std::fs::write(&arq, "a".repeat(64)).expect("gravar key");
        std::fs::set_permissions(&arq, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let err = NucleoDominio::abrir(ConfigNucleoDominio::padrao(pasta_inseg)).await;
        assert!(err.is_err(), "devia recusar cofre.key com modo 0644");
    }

    // 4. Recusa symlink em cofre.key (O_NOFOLLOW)
    #[cfg(unix)]
    {
        let pasta_sym = tmp.path().join("symlink");
        std::fs::create_dir_all(&pasta_sym).expect("dir sym");
        let alvo = tmp.path().join("alvo.txt");
        std::fs::write(&alvo, "b".repeat(64)).expect("alvo");
        std::fs::set_permissions(&alvo, std::fs::Permissions::from_mode(0o600))
            .expect("chmod alvo");
        symlink(&alvo, pasta_sym.join("cofre.key")).expect("criar symlink");
        let err = NucleoDominio::abrir(ConfigNucleoDominio::padrao(pasta_sym)).await;
        assert!(err.is_err(), "devia recusar cofre.key symlink");
    }
}

#[tokio::test]
async fn t10_bloco3_5xx_generico_s44_e_validacao_id_webhook() {
    use nucleo_fundacao::Recusa;
    use servico::nucleo::recusa_para_erro;

    // 1. 5xx nunca vaza detalhes internos SQLite/IO em S-44
    let e500 = recusa_para_erro(Recusa::erro_interno(
        "SQLITE_ERROR: /var/lib/segredo/nucleo.db corrupted at page 42",
    ));
    assert_eq!(e500.status, 500);
    assert_eq!(e500.mensagem, "Falha interna do servidor.");
    assert!(!e500.mensagem.contains("SQLITE"));
    assert!(!e500.mensagem.contains("/var/lib"));

    let e503 = recusa_para_erro(Recusa::indisponivel(
        "tcp://10.0.0.9:8080 connection refused",
    ));
    assert_eq!(e503.status, 503);
    assert_eq!(e503.mensagem, "Serviço temporariamente indisponível.");

    // 2. Webhook valida que {id} corresponde ao id ou slug dono do token (404 uniforme em divergência)
    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);

    let corpo_rot = json!({
        "slug": "rotina-b3-dona",
        "nome": "Rotina B3",
        "descricao": "Valida id webhook",
        "grupo": "operacao",
        "modo": "agente",
        "cron": "",
        "cwd": "",
        "comando": "",
        "gate_cmd": "",
        "prompt": "Processar payload",
        "webhook": true,
        "ligada": true
    })
    .to_string();
    let r_rot = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &[("Authorization", &auth_ana)],
        Some(corpo_rot.as_bytes()),
    )
    .await;
    assert_eq!(r_rot.status, 201);
    let rot_id = r_rot.json()["id"].as_i64().expect("rot_id");
    let tok_wh = r_rot.json()["token_webhook"]
        .as_str()
        .expect("tok_wh")
        .to_owned();
    let auth_wh = bearer(&tok_wh);

    // Divergência de {id} numérico e de {slug} -> 404 uniforme idêntico ao token inexistente
    let r_id_errado = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/999999",
        &[("Authorization", &auth_wh)],
        Some(br#"{"evento":"ping"}"#),
    )
    .await;
    assert_eq!(r_id_errado.status, 404);
    assert_eq!(r_id_errado.json()["erro"], "Gatilho não encontrado.");

    let r_slug_errado = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/outro-slug",
        &[("Authorization", &auth_wh)],
        Some(br#"{"evento":"ping"}"#),
    )
    .await;
    assert_eq!(r_slug_errado.status, 404);
    assert_eq!(r_slug_errado.json()["erro"], "Gatilho não encontrado.");

    // Com {slug} correto e payload > 64 KiB -> 413 (passou validação de dono)
    let grande = vec![b'z'; 70 * 1024];
    let r_slug_ok = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/rotina-b3-dona",
        &[("Authorization", &auth_wh)],
        Some(&grande),
    )
    .await;
    assert_eq!(r_slug_ok.status, 413);

    // Com {id} numérico correto e payload > 64 KiB -> 413 (passou validação de dono)
    let r_id_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/rotinas/{rot_id}"),
        &[("Authorization", &auth_wh)],
        Some(&grande),
    )
    .await;
    assert_eq!(r_id_ok.status, 413);
}

#[tokio::test]
async fn t11_bloco4_mcp_ttl_revogacao_poda_e_rate_limit_ip() {
    use servico::nucleo::estado::MAX_PEDIDOS_IP_MCP_MIN;

    let amb = subir_ambiente().await;
    let agora = servico::nucleo::agora_ms();

    let conv_ana: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv MCP B4', 'trabalho', 'aberta', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("conv b4");

    // 1. Token expirado -> 401
    let tok_exp = "mcp-token-expirado-0123456789ab";
    amb.nucleo
        .registrar_token_mcp(
            tok_exp,
            RegistroTokenMcp {
                email: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_ana,
                funcionario_id: 1,
                expira_em: Some(agora - 1_000),
            },
        )
        .expect("reg exp");
    let auth_exp = bearer(tok_exp);
    let r_exp = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_exp)],
        Some(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
    )
    .await;
    assert_eq!(r_exp.status, 401, "token expirado devia retornar 401");

    // 2. Token válido -> 200; após revogar_token_mcp -> 401
    let tok_rev = "mcp-token-revogavel-0123456789a";
    amb.nucleo
        .registrar_token_mcp(
            tok_rev,
            RegistroTokenMcp {
                email: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_ana,
                funcionario_id: 1,
                expira_em: None,
            },
        )
        .expect("reg rev");
    let auth_rev = bearer(tok_rev);
    let r_antes = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_rev)],
        Some(br#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#),
    )
    .await;
    assert_eq!(r_antes.status, 200);

    let revogou = amb.nucleo.revogar_token_mcp(tok_rev).expect("revogar");
    assert!(revogou);
    let r_depois = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_rev)],
        Some(br#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}"#),
    )
    .await;
    assert_eq!(r_depois.status, 401, "token revogado devia retornar 401");

    // 3. Rate limit por IP em POST /api/orq/mcp -> 429 ao atingir MAX_PEDIDOS_IP_MCP_MIN
    //    (chave canônica `seguranca::chave_ip`, C3-04.2: IPv4 `/32` ou IPv6 `/64`).
    let t_rl = servico::nucleo::agora_ms();
    for _ in 0..MAX_PEDIDOS_IP_MCP_MIN {
        let _ = amb.nucleo.permitir_requisicao_mcp("127.0.0.1/32", t_rl);
    }
    let r_429 = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth_rev)],
        Some(br#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}"#),
    )
    .await;
    assert_eq!(
        r_429.status,
        429,
        "esperava 429 no rate-limit IP do MCP: {:?}",
        r_429.json()
    );
}

#[tokio::test]
async fn t12_g1_g2_g5_eventos_agendados_e_webhook_sem_autoridade_pessoa() {
    use nucleo_agenda::rotinas_so::{Gatilho, autoridade_do_disparo};
    use nucleo_arquivos_eventos::eventos::OrigemEvento;
    use sqlx::Row;

    let amb = subir_ambiente().await;
    let auth_ana = bearer(TOKEN_ANA);
    let agora = servico::nucleo::agora_ms();

    // Registra a pessoa no banco (como no primeiro carregamento de /api/orq/estado ou /configurar).
    let r_touch = http_req(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        &[("Authorization", &auth_ana)],
        Some(br#"{"auto_retomar":true}"#),
    )
    .await;
    assert_eq!(r_touch.status, 200);

    // ── G5 (unidade): gatilho webhook.* NUNCA devolve "pessoa", mesmo com prompt aprovado ──
    let g_wh = Gatilho {
        nome: "webhook.rotina-g5".to_owned(),
        dados: serde_json::Map::new(),
        em: agora,
        juntados: 1,
    };
    assert_eq!(
        autoridade_do_disparo("tela", true, "gatilho", Some(&g_wh), "tela"),
        "app",
        "G5: webhook.* deve retornar sempre autoridade=app"
    );

    // ── G5 (ponta a ponta HTTP): webhook aprovado cria item com origem='rotina' e autoridade='app' ──
    let corpo_wh = json!({
        "slug": "rotina-g5-wh",
        "nome": "Rotina G5 Webhook",
        "descricao": "Valida origem e autoridade",
        "grupo": "operacao",
        "modo": "agente",
        "cron": "",
        "cwd": "",
        "comando": "",
        "gate_cmd": "",
        "prompt": "Tratar evento externo com seguranca",
        "gatilho_espera_min": 0,
        "webhook": true,
        "ligada": true
    })
    .to_string();
    let r_wh_rot = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &[("Authorization", &auth_ana)],
        Some(corpo_wh.as_bytes()),
    )
    .await;
    assert_eq!(
        r_wh_rot.status,
        201,
        "criar rotina g5: {:?}",
        r_wh_rot.json()
    );
    let rot_wh_id = r_wh_rot.json()["id"].as_i64().expect("rot_wh_id");
    let tok_wh = r_wh_rot.json()["token_webhook"]
        .as_str()
        .expect("token_webhook")
        .to_owned();
    let auth_wh = bearer(&tok_wh);

    let r_disparo = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/rotinas/{rot_wh_id}"),
        &[("Authorization", &auth_wh)],
        Some(br#"{"evento":"alerta","nivel":"alto"}"#),
    )
    .await;
    assert!(
        r_disparo.status == 200 || r_disparo.status == 202,
        "disparo webhook g5: status={} body={:?}",
        r_disparo.status,
        r_disparo.json()
    );

    // Drena o disparo pendente da rotina se necessário e confere o item na Caixa
    let _ = executar_passo_unico(&amb.nucleo, agora + 1_000).await;
    let item_wh = sqlx::query(
        "SELECT origem, autoridade, texto FROM itens \
         WHERE email = 'ana@exemplo.com' AND texto LIKE '%Tratar evento externo com seguranca%' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(amb.nucleo.pool_nucleo())
    .await
    .expect("consultar item webhook");
    let item_wh = item_wh.expect("item criado pelo disparo de webhook G5");
    let orig_wh: String = item_wh.try_get("origem").expect("origem");
    let aut_wh: String = item_wh.try_get("autoridade").expect("autoridade");
    assert_eq!(orig_wh, "rotina", "G5: origem_rotina deve ser propagada");
    assert_eq!(
        aut_wh, "app",
        "G5: item disparado por webhook nunca pode ter autoridade=pessoa"
    );

    // ── G1: eventos.emitir acorda rotinas_so.ao_evento via listener Weak sem ciclo Arc ──
    let corpo_ev = json!({
        "slug": "rotina-g1-ev",
        "nome": "Rotina G1 Evento",
        "descricao": "Acorda por entrega.no_ar",
        "grupo": "operacao",
        "modo": "agente",
        "cron": "",
        "cwd": "",
        "comando": "",
        "gate_cmd": "",
        "prompt": "Conferir entrega no ar G1",
        "gatilho_evento": "entrega.no_ar",
        "gatilho_espera_min": 0,
        "webhook": false,
        "ligada": true
    })
    .to_string();
    let r_ev_rot = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &[("Authorization", &auth_ana)],
        Some(corpo_ev.as_bytes()),
    )
    .await;
    assert_eq!(
        r_ev_rot.status,
        201,
        "criar rotina g1: {:?}",
        r_ev_rot.json()
    );

    let emitido = amb
        .nucleo
        .eventos
        .emitir(
            "ana@exemplo.com",
            "entrega.no_ar",
            &json!({"produto": "core"}),
            None,
            OrigemEvento::App,
            agora + 2_000,
        )
        .await
        .expect("emitir evento g1");
    assert!(emitido.is_some());

    let item_g1 = sqlx::query(
        "SELECT origem, texto FROM itens \
         WHERE email = 'ana@exemplo.com' AND texto LIKE '%Conferir entrega no ar G1%' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(amb.nucleo.pool_nucleo())
    .await
    .expect("consultar item g1");
    let item_g1 = item_g1.expect("G1: listener eventos.ouvir devia disparar rotina por evento");
    let orig_g1: String = item_g1.try_get("origem").expect("origem g1");
    assert_eq!(orig_g1, "rotina");

    // ── G2: executar_passo_unico promove armado -> agendado e drena agendados vencidos ──
    let vencido_em = agora - 5_000;
    let ag_vencido_id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, repetir, estado, origem, area_trabalho, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Agendado vencido G2', ?1, 0, 'agendado', 'pessoa', 'trabalho', ?1, ?1) RETURNING id",
    )
    .bind(vencido_em)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir agendado vencido");

    let ag_armado_id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, repetir, estado, origem, area_trabalho, evento, evento_dados, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Agendado armado G2', ?1, 0, 'armado', 'pessoa', 'trabalho', 'entrega.no_ar', '{\"ok\":true}', ?1, ?1) RETURNING id",
    )
    .bind(vencido_em)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir agendado armado");

    let rel = executar_passo_unico(&amb.nucleo, agora + 3_000).await;
    assert!(rel.erros.is_empty(), "erros passo G2: {:?}", rel.erros);
    assert!(
        rel.agendados_promovidos >= 1,
        "G2: devia promover armado -> agendado"
    );
    assert!(
        rel.agendados_disparados >= 2,
        "G2: devia drenar os 2 agendados vencidos (disparados={})",
        rel.agendados_disparados
    );

    let (est_v, vezes_v): (String, i64) =
        sqlx::query_as("SELECT estado, vezes FROM agendados WHERE id = ?1")
            .bind(ag_vencido_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .expect("estado vencido pos passo");
    assert_eq!(est_v, "mandado", "agendado único deve ir para mandado");
    assert_eq!(vezes_v, 1);

    let (est_a, vezes_a, dados_a): (String, i64, String) =
        sqlx::query_as("SELECT estado, vezes, evento_dados FROM agendados WHERE id = ?1")
            .bind(ag_armado_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .expect("estado armado pos passo");
    assert_eq!(
        est_a, "armado",
        "agendado por evento recorrente deve se rearmar após disparo"
    );
    assert_eq!(vezes_a, 1);
    assert!(
        dados_a.is_empty(),
        "evento_dados deve ser limpo após disparo"
    );

    let itens_g2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM itens WHERE email = 'ana@exemplo.com' AND texto LIKE '%Agendado % G2%'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("contar itens g2");
    assert_eq!(
        itens_g2, 2,
        "G2: ambos agendados deviam gerar itens na Caixa"
    );
}

#[tokio::test]
async fn agenda_gatilhos_webhooks_hmac_event_keys_e_fanout_http() {
    use nucleo_agenda::gatilhos::hmac_sha256_hex;

    let amb = subir_ambiente().await;
    let auth_ana = format!("Bearer {TOKEN_ANA}");
    let auth_bob = format!("Bearer {TOKEN_BOB}");
    let auth_svc = format!("Bearer {TOKEN_SVC}");
    let cab_ana = [("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)];
    let cab_bob = [("Authorization", auth_bob.as_str()), ("Origin", ORIGEM_OK)];
    let cab_svc = [("Authorization", auth_svc.as_str()), ("Origin", ORIGEM_OK)];

    // 1. Criar rotina de agente escutando externo.github.* e testar G3 (PATCH, alternar, webhook, execucoes)
    let r_rot = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &cab_ana,
        Some(
            &serde_json::to_vec(&json!({
                "slug": "gh-revisor",
                "nome": "Revisor de push GitHub",
                "descricao": "Reage a pushes externos",
                "grupo": "engenharia",
                "modo": "agente",
                "cron": "",
                "cwd": "/tmp",
                "comando": "",
                "gate_cmd": "",
                "prompt": "Analise o push recebido.",
                "gatilho_evento": "externo.github.*",
                "webhook": false,
                "ligada": true
            }))
            .expect("json rotina"),
        ),
    )
    .await;
    assert_eq!(r_rot.status, 201, "criar rotina: {:?}", r_rot.json());
    let rot_id = r_rot.json()["id"].as_i64().expect("rotina id");

    let r_edit = http_req(
        amb.porta,
        "PATCH",
        &format!("/api/orq/rotinas-so/{rot_id}"),
        &cab_ana,
        Some(br#"{"descricao":"Reage a pushes e PRs"}"#),
    )
    .await;
    assert_eq!(r_edit.status, 200, "patch rotina: {:?}", r_edit.json());

    let r_alt = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_id}/alternar"),
        &cab_ana,
        Some(br#"{"ligada":true}"#),
    )
    .await;
    assert_eq!(r_alt.status, 200);

    let r_wh_gen = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_id}/webhook"),
        &cab_ana,
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_wh_gen.status, 200);
    assert!(
        r_wh_gen.json()["token"]
            .as_str()
            .is_some_and(|t| t.len() >= 32)
    );

    let r_wh_del = http_req(
        amb.porta,
        "DELETE",
        &format!("/api/orq/rotinas-so/{rot_id}/webhook"),
        &cab_ana,
        None,
    )
    .await;
    assert_eq!(r_wh_del.status, 200);

    // 2. Serviço/bot não pode criar fonte de webhook (403)
    let r_svc = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes",
        &cab_svc,
        Some(br#"{"slug":"github","nome":"GitHub","modo_auth":"hmac_github"}"#),
    )
    .await;
    assert_eq!(r_svc.status, 403);

    // 3. Criar fonte GitHub HMAC + regra fan-out Caixa
    let r_fonte = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes",
        &cab_ana,
        Some(br#"{"slug":"github","nome":"GitHub","modo_auth":"hmac_github","teto_hora":60}"#),
    )
    .await;
    assert_eq!(r_fonte.status, 201, "criar fonte: {:?}", r_fonte.json());
    let seg_gh = r_fonte.json()["segredo"]
        .as_str()
        .expect("segredo gh")
        .to_owned();

    let r_regra = http_req(
        amb.porta,
        "POST",
        "/api/orq/gatilhos/regras",
        &cab_ana,
        Some(
            &serde_json::to_vec(&json!({
                "nome": "Abrir pedido na Caixa no push",
                "gatilho_evento": "externo.github.*",
                "acao_tipo": "caixa",
                "acao_config": { "texto": "Resumo do push recebido." }
            }))
            .expect("json regra"),
        ),
    )
    .await;
    assert_eq!(r_regra.status, 201, "criar regra: {:?}", r_regra.json());

    // 4. Token na query proibido (401)
    let r_q = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes/github?token=vazado",
        &[],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_q.status, 401);

    // 5. Webhook público assinado GitHub -> 202 + fan-out (rotina + regra caixa = 2 disparos)
    let corpo_gh =
        br#"{"ref":"refs/heads/main","repository":{"full_name":"EmpresaExemplo/nucleo"}}"#;
    let sig = hmac_sha256_hex(seg_gh.as_bytes(), corpo_gh).expect("hmac");
    let sig_hdr = format!("sha256={sig}");
    let r_pub = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes/github",
        &[
            ("Content-Type", "application/json"),
            ("X-GitHub-Event", "push"),
            ("X-GitHub-Delivery", "gh-delivery-001"),
            ("X-Hub-Signature-256", sig_hdr.as_str()),
        ],
        Some(corpo_gh),
    )
    .await;
    assert_eq!(r_pub.status, 202, "webhook publico: {:?}", r_pub.json());
    assert_eq!(r_pub.json()["evento"], "externo.github.push");
    assert_eq!(r_pub.json()["disparos"], 2);
    let entrega_id = r_pub.json()["entrega_id"].as_i64().expect("entrega_id");

    // 6. Retry com mesmo delivery -> 200 duplicado
    let r_dup = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes/github",
        &[
            ("Content-Type", "application/json"),
            ("X-GitHub-Event", "push"),
            ("X-GitHub-Delivery", "gh-delivery-001"),
            ("X-Hub-Signature-256", sig_hdr.as_str()),
        ],
        Some(corpo_gh),
    )
    .await;
    assert_eq!(r_dup.status, 200);
    assert_eq!(r_dup.json()["situacao"], "duplicado");

    // 7. Anti-IDOR + M2 (papel administrador): Bob (Papel::Usuario) não vê entregas da Ana e recebe 403 em mutações admin
    let r_bob_ent = http_req(
        amb.porta,
        "GET",
        "/api/orq/webhooks/entregas",
        &cab_bob,
        None,
    )
    .await;
    assert_eq!(r_bob_ent.status, 200);
    assert_eq!(
        r_bob_ent.json()["entregas"].as_array().map(Vec::len),
        Some(0)
    );

    let r_bob_re = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/entregas/{entrega_id}/reenviar"),
        &cab_bob,
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_bob_re.status, 403);

    let r_bob_fonte = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes",
        &cab_bob,
        Some(br#"{"slug":"bob-hook","nome":"Bob Hook","modo_auth":"bearer"}"#),
    )
    .await;
    assert_eq!(r_bob_fonte.status, 403);

    let r_bob_chave = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/chaves",
        &cab_bob,
        Some(br#"{"nome":"Bob Key","prefixos":["saude.*"]}"#),
    )
    .await;
    assert_eq!(r_bob_chave.status, 403);

    let r_bob_regra = http_req(
        amb.porta,
        "POST",
        "/api/orq/gatilhos/regras",
        &cab_bob,
        Some(br#"{"nome":"Bob SSRF","gatilho_evento":"externo.*","acao_tipo":"webhook_saida","acao_config":{"url":"https://exemplo.com/hook"}}"#),
    )
    .await;
    assert_eq!(r_bob_regra.status, 403);

    // R2-7 (M2): usuário não-administrador também recebe 403 ao editar rotina ou criar script/webhook
    let r_bob_patch_rot = http_req(
        amb.porta,
        "PATCH",
        &format!("/api/orq/rotinas-so/{rot_id}"),
        &cab_bob,
        Some(br#"{"comando":"echo injetado"}"#),
    )
    .await;
    assert_eq!(
        r_bob_patch_rot.status,
        403,
        "M2: PATCH /rotinas-so deve exigir admin: {:?}",
        r_bob_patch_rot.json()
    );
    let r_bob_script = http_req(
        amb.porta,
        "POST",
        "/api/orq/rotinas-so",
        &cab_bob,
        Some(
            &serde_json::to_vec(&json!({
                "slug": "bob-script",
                "nome": "Bob Script",
                "descricao": "Tentativa script nao-admin",
                "grupo": "engenharia",
                "modo": "script",
                "cron": "0 * * * *",
                "cwd": "/tmp",
                "comando": "echo oi",
                "gate_cmd": "",
                "prompt": "",
                "webhook": false
            }))
            .expect("json bob script"),
        ),
    )
    .await;
    assert_eq!(
        r_bob_script.status,
        403,
        "M2: POST /rotinas-so modo script deve exigir admin: {:?}",
        r_bob_script.json()
    );

    // 8. Chave de API de eventos externo.* + escopo de prefixo + revogação
    let r_ch = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/chaves",
        &cab_ana,
        Some(br#"{"nome":"Worker Painel","prefixos":["saude.*"]}"#),
    )
    .await;
    assert_eq!(r_ch.status, 201);
    let chave_id = r_ch.json()["chave"]["id"].as_i64().expect("chave id");
    let tok_ev = r_ch.json()["token"].as_str().expect("token ev").to_owned();
    let auth_ev = format!("Bearer {tok_ev}");

    let r_ev_403 = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/externo",
        &[("Authorization", auth_ev.as_str())],
        Some(br#"{"evento":"outro.teste","dados":{}}"#),
    )
    .await;
    assert_eq!(r_ev_403.status, 403);

    let r_ev_ok = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/externo",
        &[("Authorization", auth_ev.as_str())],
        Some(br#"{"evento":"saude.alerta","dados":{"produto":"nota","status":502}}"#),
    )
    .await;
    assert_eq!(r_ev_ok.status, 202, "evento externo: {:?}", r_ev_ok.json());
    assert_eq!(r_ev_ok.json()["evento"], "externo.saude.alerta");

    // 9. GET /eventos + POST /eventos/simular + GET /rotinas-so/{id}/execucoes
    let r_evs = http_req(amb.porta, "GET", "/api/orq/eventos", &cab_ana, None).await;
    assert_eq!(r_evs.status, 200);
    assert!(
        r_evs.json()["catalogo"]
            .as_array()
            .is_some_and(|a| a.len() >= 30)
    );
    assert!(
        r_evs.json()["eventos"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    // Conferir no SQLite que o item na Caixa criado pela regra tem origem='rotina' e autoridade='app'
    let (orig_cx, aut_cx): (String, String) = sqlx::query_as(
        "SELECT origem, autoridade FROM itens WHERE email = 'ana@exemplo.com' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("item caixa de gatilho");
    assert_eq!(orig_cx, "rotina");
    assert_eq!(aut_cx, "app");

    // 9b. Fonte path_token via /api/orq/webhooks/gatilho/{token}
    let r_pt = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/fontes",
        &cab_ana,
        Some(br#"{"slug":"alerta-url","nome":"Alerta URL","modo_auth":"path_token"}"#),
    )
    .await;
    assert_eq!(
        r_pt.status,
        201,
        "criar fonte path_token: {:?}",
        r_pt.json()
    );
    let tok_pt = r_pt.json()["segredo"].as_str().expect("tok pt").to_owned();

    let r_pt_404 = http_req(
        amb.porta,
        "POST",
        "/api/orq/webhooks/gatilho/token-errado-0000000000000000",
        &[],
        Some(br#"{"ok":true}"#),
    )
    .await;
    assert_eq!(r_pt_404.status, 404);

    let r_pt_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/webhooks/gatilho/{tok_pt}"),
        &[("Content-Type", "application/json")],
        Some(br#"{"alerta":"pico"}"#),
    )
    .await;
    assert_eq!(
        r_pt_ok.status,
        202,
        "path_token publico: {:?}",
        r_pt_ok.json()
    );
    assert_eq!(r_pt_ok.json()["evento"], "externo.alerta-url");

    // 9c. Agendado: criar + mandar-agora + cancelar (G3)
    let futuro_ag = servico::nucleo::agora_ms() + 3_600_000;
    let corpo_ag1 = json!({
        "texto": "Verificar deploy",
        "quando": futuro_ag,
        "repetir": 0,
        "area_trabalho": "trabalho"
    })
    .to_string();
    let r_ag = http_req(
        amb.porta,
        "POST",
        "/api/orq/agendados",
        &cab_ana,
        Some(corpo_ag1.as_bytes()),
    )
    .await;
    assert_eq!(r_ag.status, 201, "criar agendado: {:?}", r_ag.json());
    let ag_id = r_ag.json()["id"].as_i64().expect("ag id");

    let r_ag_now = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/agendados/{ag_id}/mandar-agora"),
        &cab_ana,
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_ag_now.status, 200, "mandar-agora: {:?}", r_ag_now.json());

    let corpo_ag2 = json!({
        "texto": "Agendado para cancelar",
        "quando": futuro_ag + 3_600_000,
        "repetir": 0,
        "area_trabalho": "trabalho"
    })
    .to_string();
    let r_ag2 = http_req(
        amb.porta,
        "POST",
        "/api/orq/agendados",
        &cab_ana,
        Some(corpo_ag2.as_bytes()),
    )
    .await;
    assert_eq!(r_ag2.status, 201, "criar agendado 2: {:?}", r_ag2.json());
    let ag2_id = r_ag2.json()["id"].as_i64().expect("ag2 id");
    let r_ag_canc = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/agendados/{ag2_id}/cancelar"),
        &cab_ana,
        Some(b"{}"),
    )
    .await;
    assert_eq!(
        r_ag_canc.status,
        200,
        "cancelar agendado: {:?}",
        r_ag_canc.json()
    );

    // 9d. M7: mandar-agora num agendado vinculado a conversa devolve 501 e NÃO apaga/fecha o lembrete
    let agora_m7 = servico::nucleo::agora_ms();
    let conv_m7_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, agente, sessao, cwd, orquestrada, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv M7', 'trabalho', 'ativa', 'claude', 'sess-m7', '/tmp', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora_m7)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir conversa m7");
    let ag_conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, criado_em, atualizado_em, area_trabalho) \
         VALUES ('ana@exemplo.com', ?1, 'Lembrete preso a conversa', ?2, 0, 'agendado', ?3, ?3, 'trabalho') RETURNING id",
    )
    .bind(conv_m7_id)
    .bind(futuro_ag + 7_200_000)
    .bind(agora_m7)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir agendado m7");

    let r_ag_m7 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/agendados/{ag_conv_id}/mandar-agora"),
        &cab_ana,
        Some(b"{}"),
    )
    .await;
    assert_eq!(
        r_ag_m7.status,
        501,
        "M7 deve devolver 501: {:?}",
        r_ag_m7.json()
    );
    let est_m7: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
        .bind(ag_conv_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("estado agendado m7");
    assert_eq!(est_m7, "agendado", "M7 não pode consumir o lembrete");

    // R2-4 (M7): rotina armada por evento (repetitiva e de uma vez só) continua 'armado' com
    // evento_dados='' após 501 e NÃO é consumida no próximo executar_passo_unico!
    let ag_arm_rep: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, evento, evento_dados, criado_em, atualizado_em, area_trabalho) \
         VALUES ('ana@exemplo.com', ?1, 'Rotina armada rep', ?2, 1, 'armado', 'entrega.no_ar', '', ?2, ?2, 'trabalho') RETURNING id",
    )
    .bind(conv_m7_id)
    .bind(agora_m7 - 60_000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir rotina armada rep");
    let ag_arm_uma: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, evento, evento_dados, criado_em, atualizado_em, area_trabalho) \
         VALUES ('ana@exemplo.com', ?1, 'Rotina armada unica', ?2, 0, 'armado', 'entrega.no_ar', '', ?2, ?2, 'trabalho') RETURNING id",
    )
    .bind(conv_m7_id)
    .bind(agora_m7 - 60_000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir rotina armada unica");

    for arm_id in [ag_arm_rep, ag_arm_uma] {
        let r_arm = http_req(
            amb.porta,
            "POST",
            &format!("/api/orq/agendados/{arm_id}/mandar-agora"),
            &cab_ana,
            Some(b"{}"),
        )
        .await;
        assert_eq!(
            r_arm.status,
            501,
            "R2-4 deve devolver 501 na rotina armada {arm_id}: {:?}",
            r_arm.json()
        );
    }

    // Executa o passo periódico logo depois: nenhuma das duas rotinas armadas pode ser promovida ou consumida!
    let _rel_r2 = executar_passo_unico(&amb.nucleo, agora_m7 + 5_000).await;
    for arm_id in [ag_arm_rep, ag_arm_uma] {
        let row_arm: (String, String, i64) =
            sqlx::query_as("SELECT estado, evento_dados, vezes FROM agendados WHERE id = ?1")
                .bind(arm_id)
                .fetch_one(amb.nucleo.pool_nucleo())
                .await
                .expect("ler rotina armada pos passo");
        assert_eq!(
            row_arm.0, "armado",
            "R2-4 rotina {arm_id} perdeu estado 'armado'"
        );
        assert_eq!(
            row_arm.1, "",
            "R2-4 rotina {arm_id} manteve evento_dados de teste"
        );
        assert_eq!(
            row_arm.2, 0,
            "R2-4 rotina {arm_id} foi consumida pelo passo"
        );
    }

    // 9e. A1 + R2-3: CF-Connecting-IP separa falhas por IP real e 401s de terceiros no mesmo IP
    // de provedor NÃO bloqueiam entrega válida assinada do mesmo IP!
    for _ in 0..32 {
        let _ = http_req_proxy(
            &amb,
            "POST",
            "/api/orq/webhooks/fontes/github",
            &[
                ("CF-Connecting-IP", "198.51.100.77"),
                ("X-Hub-Signature-256", "sha256=invalido"),
            ],
            Some(b"{}"),
        )
        .await;
    }
    let r_att_429 = http_req_proxy(
        &amb,
        "POST",
        "/api/orq/webhooks/fontes/github",
        &[
            ("CF-Connecting-IP", "198.51.100.77"),
            ("X-Hub-Signature-256", "sha256=invalido"),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_att_429.status, 429, "IP atacante deve bater 429");

    // R2-3: entrega legítima assinada (payload distinto, não replay) vinda do MESMO IP compartilhado (198.51.100.77) continua 202!
    let corpo_gh_mesmo_ip = br#"{"ref":"refs/heads/main","after":"r2-mesmo-ip","repository":{"full_name":"EmpresaExemplo/nucleo"}}"#;
    let sig_mi = hmac_sha256_hex(seg_gh.as_bytes(), corpo_gh_mesmo_ip).expect("hmac mesmo ip");
    let sig_mi_hdr = format!("sha256={sig_mi}");
    let r_mesmo_ip_ok = http_req_proxy(
        &amb,
        "POST",
        "/api/orq/webhooks/fontes/github",
        &[
            ("CF-Connecting-IP", "198.51.100.77"),
            ("Content-Type", "application/json"),
            ("X-GitHub-Event", "push"),
            ("X-GitHub-Delivery", "gh-delivery-r2-mesmo-ip-ok"),
            ("X-Hub-Signature-256", sig_mi_hdr.as_str()),
        ],
        Some(corpo_gh_mesmo_ip),
    )
    .await;
    assert_eq!(
        r_mesmo_ip_ok.status,
        202,
        "R2-3: entrega assinada do mesmo IP compartilhado não pode ser barrada por 401s de terceiros: {:?}",
        r_mesmo_ip_ok.json()
    );

    // Outro IP real passando pelo mesmo proxy continua recebendo 202 normalmente (payload distinto)
    let corpo_gh2 = br#"{"ref":"refs/heads/main","after":"r2-outro-ip","repository":{"full_name":"EmpresaExemplo/nucleo"}}"#;
    let sig2 = hmac_sha256_hex(seg_gh.as_bytes(), corpo_gh2).expect("hmac2");
    let sig2_hdr = format!("sha256={sig2}");
    let r_legit_ok = http_req_proxy(
        &amb,
        "POST",
        "/api/orq/webhooks/fontes/github",
        &[
            ("CF-Connecting-IP", "203.0.113.88"),
            ("Content-Type", "application/json"),
            ("X-GitHub-Event", "push"),
            ("X-GitHub-Delivery", "gh-delivery-a1-ok"),
            ("X-Hub-Signature-256", sig2_hdr.as_str()),
        ],
        Some(corpo_gh2),
    )
    .await;
    assert_eq!(
        r_legit_ok.status,
        202,
        "IP legítimo não pode ser afetado pelo 429 do atacante: {:?}",
        r_legit_ok.json()
    );

    let r_sim = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/simular",
        &cab_ana,
        Some(br#"{"evento":"github.push","dados":{"ref":"main"},"dry_run":true}"#),
    )
    .await;
    assert_eq!(r_sim.status, 200);
    assert_eq!(r_sim.json()["resultado"]["disparos"], 2);

    let r_execs = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/rotinas-so/{rot_id}/execucoes"),
        &cab_ana,
        None,
    )
    .await;
    assert_eq!(r_execs.status, 200);

    // 10. Revogar chave de evento -> 401
    let r_del_ch = http_req(
        amb.porta,
        "DELETE",
        &format!("/api/orq/eventos/chaves/{chave_id}"),
        &cab_ana,
        None,
    )
    .await;
    assert_eq!(r_del_ch.status, 200);
    let r_ev_401 = http_req(
        amb.porta,
        "POST",
        "/api/orq/eventos/externo",
        &[("Authorization", auth_ev.as_str())],
        Some(br#"{"evento":"saude.alerta","dados":{}}"#),
    )
    .await;
    assert_eq!(r_ev_401.status, 401);
}

#[tokio::test]
async fn onda1_orquestracao_dedicada_identidade_e_ponte_sse() {
    let amb = subir_ambiente().await;
    let p = amb.porta;
    let auth_ana = ("Authorization", format!("Bearer {TOKEN_ANA}"));
    let auth_svc = ("Authorization", format!("Bearer {TOKEN_SVC}"));

    // 1) Reconciliação de identidade (`pessoa_identidades`): `leo` -> `leo@exemplo.com`.
    amb.nucleo
        .areas_srv
        .registrar_identidade("leo", "leo@exemplo.com", Some("leo"), 1_000)
        .await
        .expect("registrar identidade");
    let ident_leo = amb
        .nucleo
        .areas_srv
        .resolver_identidade("leo")
        .await
        .expect("resolver leo");
    assert_eq!(ident_leo.email, "leo@exemplo.com");
    assert_eq!(ident_leo.usuario, "leo");

    // 2) Unificação PUT /api/v1/sessao-web/area-ativa ≡ POST /api/orq/area.
    let r_area_orq = http_req(
        p,
        "POST",
        "/api/orq/area",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r_area_orq.status, 200);
    let r_area_v1 = http_req(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"area":"trabalho"}"#),
    )
    .await;
    assert_eq!(r_area_v1.status, 200);
    assert_eq!(r_area_v1.json()["area_ativa"], "trabalho");

    // Área restrita a bob -> 403 para ana em ambas as rotas.
    let r_proib = http_req(
        p,
        "POST",
        "/api/orq/area",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"area":"restrita"}"#),
    )
    .await;
    assert_eq!(r_proib.status, 403);

    // A área autorizada é a que o domínio grava: `area_trabalho` alheio também é 403.
    let futuro = servico::nucleo::agora_ms() + 3_600_000;
    let r_ag_alheio = http_req(
        p,
        "POST",
        "/api/orq/agendados",
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(
            json!({"texto": "Lembrete", "quando": futuro, "repetir": 0, "area_trabalho": "restrita"})
                .to_string()
                .as_bytes(),
        ),
    )
    .await;
    assert_eq!(
        r_ag_alheio.status,
        403,
        "agendado em área alheia: {:?}",
        r_ag_alheio.json()
    );
    let r_rot_alheia = http_req(
        p,
        "POST",
        "/api/orq/rotinas-so",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(
            json!({
                "slug": "rotina-area-alheia",
                "nome": "Rotina alheia",
                "descricao": "",
                "grupo": "operacao",
                "modo": "agente",
                "cron": "",
                "cwd": "",
                "comando": "",
                "gate_cmd": "",
                "prompt": "Nada",
                "webhook": false,
                "ligada": true,
                "area_trabalho": "restrita"
            })
            .to_string()
            .as_bytes(),
        ),
    )
    .await;
    assert_eq!(
        r_rot_alheia.status,
        403,
        "rotina em área alheia: {:?}",
        r_rot_alheia.json()
    );

    // 3) Equipe/Memórias CRUD completo + disputas + benchmarks + trocas.
    let r_stp = http_req(
        p,
        "POST",
        "/api/orq/equipe/startups",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"slug":"st-del","nome":"Startup Del"}"#),
    )
    .await;
    assert_eq!(r_stp.status, 201);
    let stp_id = r_stp.json()["id"].as_i64().expect("startup id");

    let r_set = http_req(
        p,
        "POST",
        "/api/orq/equipe/setores",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(
            json!({"slug":"set-del","nome":"Setor Del","startupId":stp_id})
                .to_string()
                .as_bytes(),
        ),
    )
    .await;
    assert_eq!(r_set.status, 201);
    let set_id = r_set.json()["id"].as_i64().expect("setor id");

    let r_func = http_req(
        p,
        "POST",
        "/api/orq/equipe/funcionarios",
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(
            json!({"slug":"func-del","nome":"Func Del","cargo":"Dev","startupId":stp_id,"setorId":set_id})
                .to_string()
                .as_bytes(),
        ),
    )
    .await;
    assert_eq!(r_func.status, 201);
    let func_id = r_func.json()["id"].as_i64().expect("func id");

    let r_tr = http_req(
        p,
        "GET",
        "/api/orq/equipe/trocas",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_tr.status, 200);
    assert!(r_tr.json()["trocas"].is_array());

    let r_bench = http_req(
        p,
        "PUT",
        "/api/orq/equipe/benchmarks",
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(br#"{"especialidade":"backend_sql","harness":"claude","modelo":"opus","esforco":"high"}"#),
    )
    .await;
    assert_eq!(r_bench.status, 200);

    // Memórias: criar, editar (PATCH), disputa -> responder (403 serviço, 200 humano), apagar (DELETE).
    let r_mem = http_req(
        p,
        "POST",
        "/api/orq/memorias",
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(br#"{"escopo":"global","tipo":"regra","titulo":"Regra Onda1","conteudo":"Conteudo inicial"}"#),
    )
    .await;
    assert_eq!(r_mem.status, 201);
    let mem_id = r_mem.json()["id"].as_i64().expect("mem id");

    // A tela não põe memória em disputa: isso é da resolução de disputa do domínio.
    let r_mem_forca = http_req(
        p,
        "PATCH",
        &format!("/api/orq/memorias/{mem_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"estado":"em_disputa"}"#),
    )
    .await;
    assert_eq!(r_mem_forca.status, 409);
    let r_mem_curto = http_req(
        p,
        "PATCH",
        &format!("/api/orq/memorias/{mem_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"titulo":"x"}"#),
    )
    .await;
    assert_eq!(r_mem_curto.status, 400, "título de 1 caractere");

    let r_mem_patch = http_req(
        p,
        "PATCH",
        &format!("/api/orq/memorias/{mem_id}"),
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(br#"{"titulo":"Regra Onda1 Editada","conteudo":"Conteudo revisado","confianca":"verificada"}"#),
    )
    .await;
    assert_eq!(r_mem_patch.status, 200, "{:?}", r_mem_patch.json());
    let jm = r_mem_patch.json();
    assert_eq!(jm["memoria"]["titulo"], "Regra Onda1 Editada");
    assert_eq!(jm["memoria"]["confianca"], "verificada");
    let usos_antes = jm["memoria"]["usos"].as_i64().expect("usos");
    let r_mem_patch2 = http_req(
        p,
        "PATCH",
        &format!("/api/orq/memorias/{mem_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"conteudo":"Conteudo revisado de novo"}"#),
    )
    .await;
    assert_eq!(r_mem_patch2.status, 200, "{:?}", r_mem_patch2.json());
    assert_eq!(
        r_mem_patch2.json()["memoria"]["usos"].as_i64(),
        Some(usos_antes),
        "editar pela tela não conta uso"
    );
    // Disputa de verdade nasce no domínio (agente contradizendo regra verificada);
    // neste ambiente de teste o estado entra direto no banco.
    sqlx::query("UPDATE memorias SET estado = 'em_disputa' WHERE id = ?1")
        .bind(mem_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("pôr a memória em disputa");

    // Por ti resumo contabiliza a memória em disputa!
    let r_porti = http_req(
        p,
        "GET",
        "/api/orq/por-ti/resumo",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_porti.status, 200);
    assert!(
        r_porti.json()["memorias_disputa"].as_u64().unwrap_or(0) >= 1,
        "por-ti resumo: {}",
        r_porti.json()
    );

    // Serviço não pode responder disputa (403).
    let r_disp_svc = http_req(
        p,
        "POST",
        &format!("/api/orq/memorias/disputas/{mem_id}/responder"),
        &[
            ("Authorization", auth_svc.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"acao":"aceitar"}"#),
    )
    .await;
    assert_eq!(r_disp_svc.status, 403);

    let r_disp_inv = http_req(
        p,
        "POST",
        &format!("/api/orq/memorias/disputas/{mem_id}/responder"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"acao":"qualquer"}"#),
    )
    .await;
    assert_eq!(r_disp_inv.status, 400);

    let r_disp_ok = http_req(
        p,
        "POST",
        &format!("/api/orq/memorias/disputas/{mem_id}/responder"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"acao":"aceitar"}"#),
    )
    .await;
    assert_eq!(r_disp_ok.status, 200);

    let r_mem_del = http_req(
        p,
        "DELETE",
        &format!("/api/orq/memorias/{mem_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        None,
    )
    .await;
    assert_eq!(r_mem_del.status, 200);
    assert_eq!(
        r_mem_del.json()["estado"],
        "arquivada",
        "DELETE arquiva a memória"
    );
    let estado_mem: String = sqlx::query_scalar("SELECT estado FROM memorias WHERE id = ?1")
        .bind(mem_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("memória continua no banco");
    assert_eq!(estado_mem, "arquivada");

    // DELETE de funcionário, setor e startup desativa pelo domínio (nada some do banco).
    let r_del_func = http_req(
        p,
        "DELETE",
        &format!("/api/orq/equipe/funcionarios/{func_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        None,
    )
    .await;
    assert_eq!(r_del_func.status, 200, "{:?}", r_del_func.json());
    assert_eq!(r_del_func.json()["ativo"], false);
    let r_del_set = http_req(
        p,
        "DELETE",
        &format!("/api/orq/equipe/setores/{set_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        None,
    )
    .await;
    assert_eq!(r_del_set.status, 200, "{:?}", r_del_set.json());
    assert_eq!(r_del_set.json()["ativo"], false);
    let r_del_stp = http_req(
        p,
        "DELETE",
        &format!("/api/orq/equipe/startups/{stp_id}"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        None,
    )
    .await;
    assert_eq!(r_del_stp.status, 200, "{:?}", r_del_stp.json());
    assert_eq!(r_del_stp.json()["ativa"], false);
    let func_ainda: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM funcionarios WHERE id = ?1")
        .bind(func_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("contar funcionário");
    assert_eq!(func_ainda, 1, "funcionário desativado continua no banco");
    let r_del_404 = http_req(
        p,
        "DELETE",
        "/api/orq/equipe/funcionarios/999999",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        None,
    )
    .await;
    assert_eq!(r_del_404.status, 404);

    // 4) Drive: salvar 2 versões, ler conteúdo (attachment + CSP_CONTEUDO), listar versões, restaurar e mover.
    let r_dr1 = http_req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"caminho":"docs/onda1.txt","conteudo":"versao um","nota":"v1"}"#),
    )
    .await;
    assert_eq!(r_dr1.status, 201);
    let arq_id = r_dr1.json()["id"].as_i64().expect("drive arq id");

    let r_dr2 = http_req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"caminho":"docs/onda1.txt","conteudo":"versao dois","nota":"v2"}"#),
    )
    .await;
    assert_eq!(r_dr2.status, 201);

    let r_dr_cont = http_req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{arq_id}/conteudo"),
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_dr_cont.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_dr_cont.corpo), "versao dois");
    assert!(
        r_dr_cont
            .h("content-disposition")
            .unwrap_or("")
            .starts_with("attachment;"),
        "drive conteudo precisa de attachment"
    );
    assert_eq!(
        r_dr_cont.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );
    let r_dr_v1 = http_req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{arq_id}/conteudo?versao=1"),
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_dr_v1.status, 200, "versão 1: {:?}", r_dr_v1.json());
    assert_eq!(String::from_utf8_lossy(&r_dr_v1.corpo), "versao um");
    let r_dr_v0 = http_req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{arq_id}/conteudo?versao=0"),
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_dr_v0.status, 400);

    // 4.1) Visualizador de mídia (D3): o conteúdo sai em fluxo, com `Range`, `ETag` forte,
    // `If-Range`, `If-None-Match` e tipo por lista fechada.
    let url_cont = format!("/api/orq/drive/arquivo/{arq_id}/conteudo");
    let etag_dr = r_dr_cont.h("etag").expect("etag do drive").to_owned();
    assert!(etag_dr.starts_with('"') && !etag_dr.starts_with("W/"));
    assert_eq!(r_dr_cont.h("accept-ranges"), Some("bytes"));
    assert_eq!(r_dr_cont.h("content-length"), Some("11"));
    assert_eq!(
        r_dr_cont.h("content-type"),
        Some("application/octet-stream"),
        "texto do Drive nunca sai com tipo ativo"
    );
    assert_eq!(r_dr_cont.h("x-content-type-options"), Some("nosniff"));
    let faixa = |v: &'static str| {
        let url = url_cont.clone();
        let auth = auth_ana.1.clone();
        async move {
            http_req(
                p,
                "GET",
                &url,
                &[("Authorization", auth.as_str()), ("Range", v)],
                None,
            )
            .await
        }
    };
    let r = faixa("bytes=0-5").await;
    assert_eq!(r.status, 206);
    assert_eq!(r.h("content-range"), Some("bytes 0-5/11"));
    assert_eq!(r.h("content-length"), Some("6"));
    assert_eq!(String::from_utf8_lossy(&r.corpo), "versao");
    assert_eq!(r.h("etag"), Some(etag_dr.as_str()));
    assert_eq!(
        r.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );
    // Meio do arquivo sem o começo, e sufixo.
    let r = faixa("bytes=7-").await;
    assert_eq!(r.status, 206);
    assert_eq!(String::from_utf8_lossy(&r.corpo), "dois");
    let r = faixa("bytes=-4").await;
    assert_eq!(r.status, 206);
    assert_eq!(r.h("content-range"), Some("bytes 7-10/11"));
    // Fora do tamanho e multi-faixa: 416 com o tamanho total.
    for v in ["bytes=50-", "bytes=0-1,3-4"] {
        let r = faixa(v).await;
        assert_eq!(r.status, 416, "{v}");
        assert_eq!(r.h("content-range"), Some("bytes */11"), "{v}");
        assert!(r.corpo.is_empty() || !String::from_utf8_lossy(&r.corpo).contains("versao"));
    }
    // If-Range: a ETag certa mantém a faixa; outra (ou fraca) devolve o arquivo todo.
    let r = http_req(
        p,
        "GET",
        &url_cont,
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Range", "bytes=0-5"),
            ("If-Range", etag_dr.as_str()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 206);
    for errada in ["\"outra\"".to_owned(), format!("W/{etag_dr}")] {
        let r = http_req(
            p,
            "GET",
            &url_cont,
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Range", "bytes=0-5"),
                ("If-Range", errada.as_str()),
            ],
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{errada}");
        assert_eq!(String::from_utf8_lossy(&r.corpo), "versao dois");
    }
    let r = http_req(
        p,
        "GET",
        &url_cont,
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("If-None-Match", etag_dr.as_str()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 304);
    assert!(r.corpo.is_empty());
    // HEAD: mesmos cabeçalhos, sem corpo.
    let r = http_req(
        p,
        "HEAD",
        &url_cont,
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-length"), Some("11"));
    assert!(r.corpo.is_empty());
    // Sem credencial, os cabeçalhos condicionais não mudam a resposta (autorização vem antes).
    let sem = http_req(p, "GET", &url_cont, &[], None).await;
    let sem_cond = http_req(
        p,
        "GET",
        &url_cont,
        &[("Range", "bytes=0-5"), ("If-None-Match", etag_dr.as_str())],
        None,
    )
    .await;
    assert!(sem.status == 401 || sem.status == 403, "{}", sem.status);
    assert_eq!(sem_cond.status, sem.status);
    assert!(sem_cond.h("etag").is_none() && sem_cond.h("content-range").is_none());

    // 4.1b) Texto do Drive por faixa (JSON): corta em fronteira segura e confere a etag.
    let url_txt = format!("/api/orq/drive/arquivo/{arq_id}/texto");
    let ler_txt = |qs: String| {
        let url = format!("{url_txt}{qs}");
        let auth = auth_ana.1.clone();
        async move { http_req(p, "GET", &url, &[("Authorization", auth.as_str())], None).await }
    };
    let t = ler_txt(String::new()).await;
    assert_eq!(t.status, 200, "{:?}", t.json());
    assert_eq!(t.json()["conteudo"], "versao dois");
    assert_eq!(t.json()["total"], 11);
    assert_eq!(t.json()["tem_mais"], false);
    assert_eq!(t.json()["etag"].as_str(), Some(etag_dr.as_str()));
    let t = ler_txt("?limite=3".to_owned()).await;
    assert_eq!(t.json()["conteudo"], "ver");
    assert_eq!(t.json()["fim"], 3);
    assert_eq!(t.json()["tem_mais"], true);
    assert_eq!(t.json()["linha_cortada"], true);
    let etag_qs = etag_dr.replace('"', "%22");
    let t = ler_txt(format!("?inicio=3&etag={etag_qs}")).await;
    assert_eq!(t.status, 200);
    assert_eq!(t.json()["conteudo"], "sao dois");
    assert_eq!(
        ler_txt("?inicio=3&etag=%22velha%22".to_owned())
            .await
            .status,
        409
    );
    assert_eq!(ler_txt("?inicio=12".to_owned()).await.status, 416);
    assert_eq!(ler_txt("?limite=0".to_owned()).await.status, 400);
    let sem = http_req(p, "GET", &url_txt, &[], None).await;
    assert!(sem.status == 401 || sem.status == 403, "{}", sem.status);

    // 4.2) Arquivo do Drive trocado por link simbólico para fora da raiz: recusa, sem vazar.
    let r_lnk = http_req(
        p,
        "POST",
        "/api/orq/drive/arquivo",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"caminho":"docs/alvo-de-link.txt","conteudo":"conteudo legitimo","nota":"v1"}"#),
    )
    .await;
    assert_eq!(r_lnk.status, 201);
    let lnk_id = r_lnk.json()["id"].as_i64().expect("drive lnk id");
    #[cfg(unix)]
    {
        fn achar(dir: &std::path::Path, nome: &str) -> Option<std::path::PathBuf> {
            for e in std::fs::read_dir(dir).ok()?.flatten() {
                let c = e.path();
                let tipo = e.file_type().ok()?;
                if tipo.is_dir() {
                    if let Some(a) = achar(&c, nome) {
                        return Some(a);
                    }
                } else if c.file_name().and_then(|n| n.to_str()) == Some(nome) {
                    return Some(c);
                }
            }
            None
        }
        let no_disco =
            achar(amb.nucleo.drive.raiz(), "alvo-de-link.txt").expect("arquivo do drive no disco");
        let fora = amb._dir.path().join("fora-da-raiz.txt");
        std::fs::write(&fora, "SEGREDO-FORA-DA-RAIZ").expect("gravar fora");
        std::fs::remove_file(&no_disco).expect("tirar o arquivo");
        std::os::unix::fs::symlink(&fora, &no_disco).expect("plantar link");
        for extra in [None, Some(("Range", "bytes=0-3"))] {
            let mut cab = vec![("Authorization", auth_ana.1.as_str())];
            cab.extend(extra);
            let r = http_req(
                p,
                "GET",
                &format!("/api/orq/drive/arquivo/{lnk_id}/conteudo"),
                &cab,
                None,
            )
            .await;
            assert_eq!(r.status, 403, "link simbólico: {:?}", r.json());
            assert!(!String::from_utf8_lossy(&r.corpo).contains("SEGREDO"));
            assert!(r.h("etag").is_none() && r.h("content-range").is_none());
        }
        // Devolve o arquivo de verdade: o resto do teste segue com o Drive íntegro.
        std::fs::remove_file(&no_disco).expect("tirar o link");
        std::fs::write(&no_disco, "conteudo legitimo").expect("devolver o arquivo");

        // 4.3) Imagem no Drive: o `/conteudo` sai com o tipo conferido pela assinatura e a
        // `/miniatura` vem do subprocesso confinado, sem ampliar nem levar metadado.
        let r_fig = http_req(
            p,
            "POST",
            "/api/orq/drive/arquivo",
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Origin", ORIGEM_OK),
            ],
            Some(br#"{"caminho":"docs/figura.png","conteudo":"provisorio","nota":"v1"}"#),
        )
        .await;
        assert_eq!(r_fig.status, 201);
        let fig_id = r_fig.json()["id"].as_i64().expect("drive fig id");
        let fig_disco = achar(amb.nucleo.drive.raiz(), "figura.png").expect("figura no disco");
        let mut png = Vec::new();
        image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(640, 320, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, 9])
        }))
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .expect("codificar png");
        std::fs::write(&fig_disco, &png).expect("gravar png");
        let r = http_req(
            p,
            "GET",
            &format!("/api/orq/drive/arquivo/{fig_id}/conteudo"),
            &[("Authorization", auth_ana.1.as_str())],
            None,
        )
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.h("content-type"), Some("image/png"));
        assert_eq!(r.corpo, png);
        let url_mini = format!("/api/orq/drive/arquivo/{fig_id}/miniatura");
        let r = http_req(
            p,
            "GET",
            &format!("{url_mini}?lado=256"),
            &[("Authorization", auth_ana.1.as_str())],
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.json());
        assert_eq!(r.h("content-type"), Some("image/jpeg"));
        assert_eq!(
            r.h("content-security-policy"),
            Some(servico::seguranca::CSP_CONTEUDO)
        );
        let mini = image::load_from_memory(&r.corpo).expect("miniatura do drive");
        assert_eq!((mini.width(), mini.height()), (256, 128));
        let r = http_req(
            p,
            "GET",
            &format!("{url_mini}?lado=7"),
            &[("Authorization", auth_ana.1.as_str())],
            None,
        )
        .await;
        assert_eq!(r.status, 400);
        // Texto não tem miniatura; sem credencial nem chega a olhar o arquivo.
        let r = http_req(
            p,
            "GET",
            &format!("/api/orq/drive/arquivo/{lnk_id}/miniatura"),
            &[("Authorization", auth_ana.1.as_str())],
            None,
        )
        .await;
        assert_eq!(r.status, 415);
        let r = http_req(p, "GET", &url_mini, &[], None).await;
        assert!(r.status == 401 || r.status == 403, "{}", r.status);
    }

    let r_dr_vers = http_req(
        p,
        "GET",
        &format!("/api/orq/drive/arquivo/{arq_id}/versoes"),
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_dr_vers.status, 200);
    assert!(
        r_dr_vers.json()["versoes"]
            .as_array()
            .is_some_and(|v| v.len() >= 2)
    );

    let r_dr_rest = http_req(
        p,
        "POST",
        &format!("/api/orq/drive/arquivo/{arq_id}/restaurar"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"versao":1,"nota":"volta"}"#),
    )
    .await;
    assert_eq!(r_dr_rest.status, 200);

    let r_dr_mov = http_req(
        p,
        "POST",
        &format!("/api/orq/drive/arquivo/{arq_id}/mover"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"novo_caminho":"docs/onda1-movido.txt"}"#),
    )
    .await;
    assert_eq!(r_dr_mov.status, 200);

    // 4b) Tarefas: PATCH /api/orq/tarefas/{id} e POST /api/orq/tarefas/{id}/acao.
    let r_tar_patch = http_req(
        p,
        "PATCH",
        "/api/orq/tarefas/tar-inexistente",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"area":"trabalho","nota":"anotacao onda1","prioridade":2}"#),
    )
    .await;
    assert_eq!(r_tar_patch.status, 404);
    let r_tar_acao = http_req(
        p,
        "POST",
        "/api/orq/tarefas/tar-inexistente/acao",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"area":"trabalho","acao":"fazer","texto":"executar"}"#),
    )
    .await;
    assert_eq!(r_tar_acao.status, 404);
    // Área restrita negada (403) nas rotas de tarefa.
    let r_tar_proib = http_req(
        p,
        "GET",
        "/api/orq/tarefas?area=restrita",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_tar_proib.status, 403);

    // 5) Wiki: páginas, página por id, grafo, checagem, revisões, fontes.
    let r_wp = http_req(
        p,
        "POST",
        "/api/orq/wiki/paginas",
        &[("Authorization", auth_ana.1.as_str()), ("Origin", ORIGEM_OK)],
        Some(br##"{"caminho":"wiki/arquitetura.md","conteudo":"# Arquitetura\n\nConteudo onda 1.","nota":"init"}"##),
    )
    .await;
    assert_eq!(r_wp.status, 201);

    let r_wlist = http_req(
        p,
        "GET",
        "/api/orq/wiki/paginas",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_wlist.status, 200);
    let pags = r_wlist.json()["paginas"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!pags.is_empty());
    let pag_id = pags[0]["id"].as_i64().expect("wiki pag id");

    let r_wget = http_req(
        p,
        "GET",
        &format!("/api/orq/wiki/paginas/{pag_id}"),
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_wget.status, 200);
    assert!(r_wget.json()["pagina"]["conteudo"].is_string());

    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/wiki/grafo",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/wiki/checagem",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/wiki/revisoes",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/wiki/fontes",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );

    // Wiki revisões: criar revisão no banco e responder (403 serviço, 200 humano).
    let proj_wiki_id = pags[0]["projeto_id"].as_i64().expect("wiki proj id");
    let rev_id: i64 = sqlx::query_scalar(
        "INSERT INTO wiki_revisoes (projeto_id, tipo, titulo, detalhe, estado, criado_em) \
         VALUES (?1, 'lacuna', 'Revisao Onda 1', 'Detalhe', 'aberta', 1000) RETURNING id",
    )
    .bind(proj_wiki_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir revisao wiki");
    assert_eq!(
        http_req(
            p,
            "POST",
            &format!("/api/orq/wiki/revisoes/{rev_id}/responder"),
            &[
                ("Authorization", auth_svc.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            Some(br#"{"estado":"resolvida","resolucao":"ok"}"#),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        http_req(
            p,
            "POST",
            &format!("/api/orq/wiki/revisoes/{rev_id}/responder"),
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            Some(br#"{"estado":"resolvida","resolucao":"conferido"}"#),
        )
        .await
        .status,
        200
    );

    // 6) Conectores: criar, permissões, pedidos, usos, apagar.
    let r_con = http_req(
        p,
        "POST",
        "/api/orq/conectores",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"slug":"con-onda1","nome":"Con Onda1","url":"https://exemplo.com/mcp"}"#),
    )
    .await;
    assert_eq!(r_con.status, 201);
    let con_id = r_con.json()["id"].as_i64().expect("conector id");

    assert_eq!(
        http_req(
            p,
            "PUT",
            &format!("/api/orq/conectores/{con_id}/permissoes"),
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            Some(br#"{"funcionario_id":0,"nivel":"leitura","permitidas":[]}"#),
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/conectores/pedidos",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        http_req(
            p,
            "GET",
            "/api/orq/conectores/usos",
            &[("Authorization", auth_ana.1.as_str())],
            None
        )
        .await
        .status,
        200
    );

    // Pedidos de conector: inserir pedido pendente, checar por-ti/resumo, negar como serviço (403) e negar como humano (200).
    let ch_id: i64 = sqlx::query_scalar(
        "INSERT INTO conector_chamadas (email, conector_id, funcionario_id, ferramenta, argumentos, leitura, estado, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', ?1, 0, 'listar', '{}', 0, 'pendente', 1000, 1000) RETURNING id",
    )
    .bind(con_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir pedido conector");
    let r_porti2 = http_req(
        p,
        "GET",
        "/api/orq/por-ti/resumo",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_porti2.status, 200);
    assert!(r_porti2.json()["pedidos_conector"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(
        http_req(
            p,
            "POST",
            &format!("/api/orq/conectores/pedidos/{ch_id}/responder"),
            &[
                ("Authorization", auth_svc.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            Some(br#"{"acao":"negar","motivo":"nao"}"#),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        http_req(
            p,
            "POST",
            &format!("/api/orq/conectores/pedidos/{ch_id}/responder"),
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            Some(br#"{"acao":"negar","motivo":"rejeitado no teste"}"#),
        )
        .await
        .status,
        200
    );

    assert_eq!(
        http_req(
            p,
            "DELETE",
            &format!("/api/orq/conectores/{con_id}"),
            &[
                ("Authorization", auth_ana.1.as_str()),
                ("Origin", ORIGEM_OK)
            ],
            None,
        )
        .await
        .status,
        200
    );

    // 7) Subir: listar entregas e retirar entrega.
    let ent_id: i64 = sqlx::query_scalar(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 'nucleo', 'nucleo', 'feat/x', 'deadbeef', 'teste', 'vps', 'pronta', 1000, 1000) RETURNING id",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir entrega");

    let r_ent = http_req(
        p,
        "GET",
        "/api/orq/subidas/entregas",
        &[("Authorization", auth_ana.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r_ent.status, 200);
    assert!(
        r_ent.json()["entregas"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
    );

    let r_ret = http_req(
        p,
        "POST",
        &format!("/api/orq/subidas/entregas/{ent_id}/retirar"),
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_ret.status, 200);
    assert_eq!(r_ret.json()["estado"], "retirada");

    // 8) Ponte de eventos N2 -> SSE GET /api/v1/fluxo (`orq.atualizado`).
    let mut sse = TcpStream::connect(("127.0.0.1", p))
        .await
        .expect("conectar sse");
    let req_sse = format!(
        "GET /api/v1/fluxo?area=trabalho HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer {TOKEN_ANA}\r\n\r\n"
    );
    sse.write_all(req_sse.as_bytes()).await.expect("enviar sse");
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = http_req(
        p,
        "POST",
        "/api/orq/itens",
        &[
            ("Authorization", auth_ana.1.as_str()),
            ("Origin", ORIGEM_OK),
        ],
        Some(br#"{"texto":"Item ponte SSE Onda 1","area":"trabalho"}"#),
    )
    .await;

    let mut lido = Vec::new();
    let mut tmp = [0u8; 2048];
    let ok_sse = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sse.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return false;
            }
            lido.extend_from_slice(&tmp[..n]);
            let txt = String::from_utf8_lossy(&lido);
            if txt.contains("event: orq.atualizado") && txt.contains("item.criado") {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        ok_sse,
        "Ponte SSE N2 não entregou event: orq.atualizado; recebido: {}",
        String::from_utf8_lossy(&lido)
    );
}

#[tokio::test]
async fn g8_agendado_de_conversa_nao_some_sem_entrega() {
    let amb = subir_ambiente().await;
    let pool = amb.nucleo.pool_nucleo();
    let agora = servico::nucleo::agora_ms();

    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, agente, sessao, cwd, orquestrada, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Conv G8', 'trabalho', 'ativa', 'claude', 'sess-g8', '/tmp', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(pool)
    .await
    .expect("inserir conversa g8");
    let ag_conv: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, origem, area_trabalho, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', ?1, 'Lembrete G8 na conversa', ?2, 0, 'agendado', 'pessoa', 'trabalho', ?2, ?2) RETURNING id",
    )
    .bind(conv_id)
    .bind(agora - 10_000)
    .fetch_one(pool)
    .await
    .expect("inserir agendado de conversa g8");
    // Caixa vencido depois do de conversa: o lote pega só os da Caixa.
    let ag_caixa: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, repetir, estado, origem, area_trabalho, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'Agendado G8 da Caixa', ?1, 0, 'agendado', 'pessoa', 'trabalho', ?1, ?1) RETURNING id",
    )
    .bind(agora - 5_000)
    .fetch_one(pool)
    .await
    .expect("inserir agendado da caixa g8");

    let ler_conv = |id: i64| async move {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT conversas.atualizado_em, agendados.atualizado_em \
             FROM agendados JOIN conversas ON conversas.id = agendados.conversa_id \
             WHERE agendados.id = ?1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("ler carimbos g8")
    };
    let mut carimbos = ler_conv(ag_conv).await;

    // N passos seguidos: o de conversa é tentado uma vez (encerraria se estivesse fora de
    // alcance), volta pra `agendado` e depois fica intocado; o da Caixa drena no mesmo lote.
    let mut caixas = vec![ag_caixa];
    for rodada in 0..5_i64 {
        let rel = executar_passo_unico(&amb.nucleo, agora + 1_000 + rodada).await;
        assert!(
            rel.erros.is_empty(),
            "G8 rodada {rodada}: retido não vira aviso por passo: {:?}",
            rel.erros
        );
        assert_eq!(
            rel.agendados_conversa_retidos, 1,
            "G8 rodada {rodada}: o retido aparece só como contagem"
        );
        assert_eq!(
            rel.agendados_disparados, 1,
            "G8 rodada {rodada}: o da Caixa da rodada drena"
        );
        let (estado, vezes, quando): (String, i64, i64) =
            sqlx::query_as("SELECT estado, vezes, quando FROM agendados WHERE id = ?1")
                .bind(ag_conv)
                .fetch_one(pool)
                .await
                .expect("ler agendado de conversa g8");
        assert_eq!(
            estado, "agendado",
            "G8 rodada {rodada}: sem entrega não vira 'mandado' nem fica em 'mandando'"
        );
        assert_eq!(vezes, 0, "G8 rodada {rodada}: não conta disparo");
        assert_eq!(quando, agora - 10_000, "G8 rodada {rodada}: segue vencido");
        let agora_carimbos = ler_conv(ag_conv).await;
        if rodada == 0 {
            assert_eq!(
                agora_carimbos.0, carimbos.0,
                "G8: conversa já orquestrada não é tocada"
            );
            assert_ne!(
                agora_carimbos.1, carimbos.1,
                "G8: a primeira passada tenta uma vez"
            );
        } else {
            assert_eq!(
                agora_carimbos, carimbos,
                "G8 rodada {rodada}: zero escrita no agendado e na conversa"
            );
        }
        carimbos = agora_carimbos;
        // Próxima rodada: mais um da Caixa vencido no mesmo lote.
        let novo: i64 = sqlx::query_scalar(
            "INSERT INTO agendados (email, texto, quando, repetir, estado, origem, area_trabalho, criado_em, atualizado_em) \
             VALUES ('ana@exemplo.com', 'Agendado G8 da Caixa', ?1, 0, 'agendado', 'pessoa', 'trabalho', ?1, ?1) RETURNING id",
        )
        .bind(agora - 1_000)
        .fetch_one(pool)
        .await
        .expect("inserir mais um da caixa g8");
        caixas.push(novo);
    }
    caixas.pop();

    // Passado o intervalo, tenta de novo uma vez e segue retido.
    let rel = executar_passo_unico(&amb.nucleo, agora + 11 * 60_000).await;
    assert_eq!(rel.agendados_conversa_retidos, 1, "{:?}", rel.erros);
    let (estado, vezes): (String, i64) =
        sqlx::query_as("SELECT estado, vezes FROM agendados WHERE id = ?1")
            .bind(ag_conv)
            .fetch_one(pool)
            .await
            .expect("ler agendado de conversa g8 depois do intervalo");
    assert_eq!((estado.as_str(), vezes), ("agendado", 0));
    assert_ne!(
        ler_conv(ag_conv).await.1,
        carimbos.1,
        "G8: depois do intervalo tenta de novo"
    );

    for id in caixas {
        let (est_caixa, item_caixa): (String, Option<i64>) =
            sqlx::query_as("SELECT estado, item_id FROM agendados WHERE id = ?1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("ler agendado da caixa g8");
        assert_eq!(est_caixa, "mandado", "o caso Caixa continua indo pra Caixa");
        assert!(item_caixa.is_some(), "o caso Caixa cria o item");
    }
}

#[tokio::test]
async fn g8_aprovar_proposta_com_script_exige_admin() {
    let amb = subir_ambiente().await;
    let pool = amb.nucleo.pool_nucleo();
    let auth_ana = format!("Bearer {TOKEN_ANA}");
    let auth_bob = format!("Bearer {TOKEN_BOB}");
    let cab_ana = [("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)];
    let cab_bob = [("Authorization", auth_bob.as_str()), ("Origin", ORIGEM_OK)];

    async fn criar_rotina_agente(porta: u16, cab: &[(&str, &str)], slug: &str) -> i64 {
        let corpo = json!({
            "slug": slug,
            "nome": format!("Rotina {slug}"),
            "descricao": "G8 aprovar",
            "grupo": "operacao",
            "modo": "agente",
            "cron": "0 * * * *",
            "cwd": "",
            "comando": "",
            "gate_cmd": "",
            "prompt": "Resumir o dia",
            "webhook": false,
            "area_trabalho": "trabalho"
        })
        .to_string();
        let r = http_req(
            porta,
            "POST",
            "/api/orq/rotinas-so",
            cab,
            Some(corpo.as_bytes()),
        )
        .await;
        assert_eq!(r.status, 201, "criar rotina {slug}: {:?}", r.json());
        r.json()["id"].as_i64().expect("id rotina")
    }

    async fn propor(pool: &sqlx::SqlitePool, id: i64, modo: &str, comando: &str, prompt: &str) {
        let t = servico::nucleo::agora_ms();
        let prop = json!({
            "tipo": "atualizar",
            "nota": "proposta do agente",
            "por": "agente",
            "em": t,
            "catalogo": false,
            "campos": {
                "nome": "Rotina proposta",
                "descricao": "G8",
                "grupo": "operacao",
                "modo": modo,
                "cron": "0 * * * *",
                "fuso": "UTC",
                "tetoMin": 30,
                "cwd": "",
                "comando": comando,
                "gateCmd": "",
                "prompt": prompt,
                "executarEm": "vps",
                "noDesktopSlug": "",
                "modelo": "",
                "esforco": ""
            }
        })
        .to_string();
        sqlx::query("UPDATE rotinas_so SET proposta = ?1, atualizado_em = ?2 WHERE id = ?3")
            .bind(prop)
            .bind(t)
            .bind(id)
            .execute(pool)
            .await
            .expect("gravar proposta");
    }

    // 1. Bob (não-admin, escreve na área) não aprova proposta que vira script: 403, nada muda.
    let rot_bob = criar_rotina_agente(amb.porta, &cab_bob, "g8-bob-script").await;
    propor(pool, rot_bob, "script", "echo injetado", "").await;
    let r_bob = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_bob}/aprovar"),
        &cab_bob,
        Some(br#"{"ligar":true}"#),
    )
    .await;
    assert_eq!(
        r_bob.status,
        403,
        "G8: não-admin aprovando proposta com script deve receber 403: {:?}",
        r_bob.json()
    );
    let (modo_b, comando_b, proposta_b): (String, String, String) =
        sqlx::query_as("SELECT modo, comando, proposta FROM rotinas_so WHERE id = ?1")
            .bind(rot_bob)
            .fetch_one(pool)
            .await
            .expect("ler rotina bob");
    assert_eq!(modo_b, "agente", "G8: a rotina não pode virar script");
    assert!(
        comando_b.is_empty(),
        "G8: o comando proposto não pode entrar"
    );
    assert!(
        !proposta_b.is_empty(),
        "G8: a proposta segue pendente, sem aprovar"
    );

    // 2. Ana (admin) aprova a mesma forma de proposta na rotina dela: 200 e vira script.
    let rot_ana = criar_rotina_agente(amb.porta, &cab_ana, "g8-ana-script").await;
    propor(pool, rot_ana, "script", "echo aprovado", "").await;
    let r_ana = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_ana}/aprovar"),
        &cab_ana,
        Some(br#"{"ligar":false}"#),
    )
    .await;
    assert_eq!(r_ana.status, 200, "G8: admin aprova: {:?}", r_ana.json());
    let (modo_a, comando_a, proposta_a): (String, String, String) =
        sqlx::query_as("SELECT modo, comando, proposta FROM rotinas_so WHERE id = ?1")
            .bind(rot_ana)
            .fetch_one(pool)
            .await
            .expect("ler rotina ana");
    assert_eq!(modo_a, "script");
    assert_eq!(comando_a, "echo aprovado");
    assert!(proposta_a.is_empty());

    // 3. Bob aprova proposta sem script (só muda o prompt): continua 200.
    let rot_bob2 = criar_rotina_agente(amb.porta, &cab_bob, "g8-bob-prompt").await;
    propor(pool, rot_bob2, "agente", "", "Resumir a semana").await;
    let r_bob2 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_bob2}/aprovar"),
        &cab_bob,
        Some(br#"{"ligar":false}"#),
    )
    .await;
    assert_eq!(
        r_bob2.status,
        200,
        "G8: proposta sem script aprovada por não-admin continua 200: {:?}",
        r_bob2.json()
    );
    let prompt_b2: String = sqlx::query_scalar("SELECT prompt FROM rotinas_so WHERE id = ?1")
        .bind(rot_bob2)
        .fetch_one(pool)
        .await
        .expect("ler rotina bob2");
    assert_eq!(prompt_b2, "Resumir a semana");

    // 4. Versão velha no corpo (a rotina mudou depois da tela): 409, sem aprovar.
    propor(pool, rot_bob2, "agente", "", "Resumir o mês").await;
    let r_velha = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{rot_bob2}/aprovar"),
        &cab_bob,
        Some(br#"{"ligar":false,"esperado_atualizado_em":1}"#),
    )
    .await;
    assert_eq!(
        r_velha.status,
        409,
        "G8: versão diferente da conferida não aprova: {:?}",
        r_velha.json()
    );
}
