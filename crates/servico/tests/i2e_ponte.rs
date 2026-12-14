//! I-2e: ponte C4 (`/_nucleo/*` nos hosts isolados), lançadores de troca única e prévia isolada.
//!
//! Escritos, **não rodados** nesta fatia (sem cargo). Plano:
//!
//! - `a_*`: porta de `Host` (portal × apps × publicados) nos dois sentidos;
//! - `b_*`: `POST /_nucleo/entrar` (caminho feliz, reuso `401`, `Origin` errado `403`, host errado
//!   `401`, `GET` `405`/`401`, query `401`, `Content-Type` `415`);
//! - `c_*`: lançador do portal (app e, desde a E1, publicado; prévia `501`; segredo na query `401`) (CSP com `form-action` exata, sem `unsafe-inline`, sem cookie) e
//!   CSP do portal intacta;
//! - `d_*`: `embutir` (`frame-ancestors` do portal, sem `X-Frame-Options`) e ativos da ponte;
//! - `e_*`: ponte autenticada (`rascunho` `201`/`401`/`403`/`400`, `tela` `204`, `tema` `200`,
//!   app fora do ar `404`);
//! - `f_*`: `pub-senha` (resposta igual para inexistente e senha errada, `303` certo, `403`
//!   cross-site, `429` na 11ª falha com `Retry-After`);
//! - `g_*`: prévia isolada (`previa/estado` `404` desligada e `401` sem sessão; bilhete `401`,
//!   `403`, `404` desligada e `501` ligada).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::time::Duration;

use i2_comum::{
    Ambiente, DOMINIO_APPS, ORIGEM_PORTAL, Resp, SENHA, TOK_ADM, TOK_ANA, acao, bearer, origem,
    pedir, subir, subir_com,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, ManifestoApp, PapelBaseApp, RecursosApp, SaudeApp,
    TipoTransporteApp, TransporteApp, VisibilidadeAreas,
};
use nucleo_subir::c4::repositorio::{
    EntradaAppHospedado, EntradaHospedagemConfig, EntradaIniciarPublicacaoApp,
};
use servico::sessao_web;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const HOST_APP: &str = "achados.apps.exemplo-apps.invalid";
const ORIGEM_APP: &str = "https://achados.apps.exemplo-apps.invalid";
const HOST_PUB: &str = "site.pub.exemplo-pub.invalid";
const ORIGEM_PUB: &str = "https://site.pub.exemplo-pub.invalid";
const ROTULO_PV: &str = "pvabcdefghijklmnopqrstuvwxyz";
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

// ------------------------------------------------------------ HTTP com Host escolhido

/// Como `i2_comum::pedir`, mas com `Host` e `Content-Type` escolhidos (o de lá é fixo).
async fn pedir_host(
    porta: u16,
    metodo: &str,
    caminho: &str,
    host: &str,
    cab: &[(&str, String)],
    tipo: Option<&str>,
    corpo: &str,
) -> Resp {
    let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    pedir_host_por(s, metodo, caminho, host, cab, tipo, corpo).await
}

/// Como [`pedir_host`], mas pelo soquete Unix do proxy da borda (o caminho do túnel).
async fn pedir_host_proxy(
    amb: &Ambiente,
    metodo: &str,
    caminho: &str,
    host: &str,
    cab: &[(&str, String)],
    tipo: Option<&str>,
    corpo: &str,
) -> Resp {
    let s = tokio::net::UnixStream::connect(&amb.proxy).await.unwrap();
    pedir_host_por(s, metodo, caminho, host, cab, tipo, corpo).await
}

async fn pedir_host_por<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    metodo: &str,
    caminho: &str,
    host: &str,
    cab: &[(&str, String)],
    tipo: Option<&str>,
    corpo: &str,
) -> Resp {
    let mut req = format!("{metodo} {caminho} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if !corpo.is_empty() || matches!(metodo, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", corpo.len()));
    }
    if let Some(t) = tipo {
        req.push_str(&format!("Content-Type: {t}\r\n"));
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);

    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 30 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let mut resto = buf.get(i + 4..).unwrap_or_default().to_vec();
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
    if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        let mut out = Vec::new();
        let mut r: &[u8] = &resto;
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
    Resp {
        status,
        cab: cabs,
        corpo: resto,
    }
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn par(k: &'static str, v: &str) -> (&'static str, String) {
    (k, v.to_owned())
}

fn mesma_origem_app() -> Vec<(&'static str, String)> {
    vec![
        par("Origin", ORIGEM_APP),
        par("Sec-Fetch-Site", "same-origin"),
    ]
}

/// `nome=valor` do primeiro `Set-Cookie` com esse prefixo.
fn biscoito(r: &Resp, prefixo: &str) -> Option<String> {
    r.cab.get("set-cookie").and_then(|v| {
        v.iter()
            .find(|c| c.starts_with(prefixo))
            .and_then(|c| c.split(';').next())
            .map(str::to_owned)
    })
}

// ------------------------------------------------------------ preparo

fn manifesto_achados() -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: "achados".to_owned(),
        titulo: "Achados".to_owned(),
        descricao: Some("Painel de achados no palco".to_owned()),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::TodasAreas,
        suporta_areas: true,
        acesso_padrao: AcessoPadraoApp::Area,
        papeis: vec![
            "administrador".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(18_322),
            socket_nome: None,
        },
        comandos: ComandosApp {
            preparar: None,
            iniciar: vec!["./servidor".to_owned()],
        },
        saude: SaudeApp {
            caminho: "/saude".to_owned(),
            timeout_inicial_s: 30,
            intervalo_s: 30,
        },
        rotas_publicas: vec![],
        websocket: false,
        palco_permitido: true,
        cartoes_prefixos: vec!["/cartoes/".to_owned()],
        coop_popups: false,
        cookies_proprios: vec![],
        pacotes_sistema: vec![],
        chaves: vec![],
        env_publico: Default::default(),
        recursos: RecursosApp::default(),
        tarefas_periodicas: vec![],
        mcp: None,
        dados_compartilhados_area: Some(true),
        privado: vec![],
    }
}

/// `hospedagem_config` (portal, apps, publicados) e, se `previa`, a prévia isolada ligada.
async fn hospedagem(amb: &Ambiente, previa: bool) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: DOMINIO_APPS.to_owned(),
                dominio_publicados: Some(DOMINIO_PUB.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: previa,
                previa_estado_habilitado: previa,
                previa_segredo_enc: previa.then(|| "v2:segredo-previa-teste-i2e".to_owned()),
                etag: "hc-i2e-1".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
}

/// App `achados` no ar, com palco liberado e acesso de Ana.
async fn app_achados(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let man = manifesto_achados();
    amb.nucleo
        .c4
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto: man.clone(),
                area_id: Some("trabalho".to_owned()),
                pasta_rel: "apps/achados".to_owned(),
                palco_liberado: true,
                segredo_hmac_enc: "v2:segredo-hmac-app-teste-i2e-0123456789abcdef".to_owned(),
                etag: "app-ach-i2e".to_owned(),
            },
            agora,
        )
        .await
        .expect("registrar app");
    let p = amb
        .nucleo
        .c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-ach-i2e".to_owned(),
                app_slug: "achados".to_owned(),
                manifesto: man,
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-ach-i2e".to_owned()),
                iniciado_por: "adm".to_owned(),
            },
            agora,
        )
        .await
        .expect("iniciar publicação");
    amb.nucleo
        .c4
        .concluir_publicacao_app("achados", &p.id, agora + 1)
        .await
        .expect("concluir publicação");
    amb.nucleo
        .c4
        .definir_acesso_app_pessoa(
            "achados",
            "ana",
            PapelBaseApp::Operador,
            None,
            "adm",
            agora + 2,
        )
        .await
        .expect("acesso de ana");
}

/// Publicado `site` com senha [`SENHA`], ativo e liberado (`PUB-15`). Mesmo INSERT provado no
/// `sqlite3` sobre a migração 051.
async fn publicado_com_senha(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let resumo = sessao_web::derivar(SENHA).unwrap();
    let h = "a".repeat(64);
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, visibilidade, senha_hash, \
         estado, config_hash_sha256, aprovacao_hash_sha256, liberado_por, liberado_em, criado_por, \
         criado_em, atualizado_em) \
         VALUES ('site', 'Site', 'foto', 'trabalho', 'publicados/site', 'senha', ?1, 'ativo', ?2, ?2, \
         'adm', ?3, 'adm', ?3, ?3)",
    )
    .bind(resumo)
    .bind(&h)
    .bind(agora)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("inserir publicado");
}

/// Bilhete de Ana para `achados` pela rota do portal (I-1, `apps.rs`).
async fn bilhete_ana(amb: &Ambiente, corpo: &str) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    r.json()["bilhete"].as_str().unwrap().to_owned()
}

/// Troca de nível superior: `Origin` do portal, formulário.
async fn entrar(amb: &Ambiente, host: &str, bilhete: &str) -> Resp {
    pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        host,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={bilhete}"),
    )
    .await
}

async fn sessao_ana(amb: &Ambiente) -> String {
    let b = bilhete_ana(amb, "{}").await;
    let r = entrar(amb, HOST_APP, &b).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    biscoito(&r, "__Host-app_achados=").expect("cookie da sessão isolada")
}

// ------------------------------------------------------------ a. porta de Host

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_porta_de_host_separa_portal_e_dominio_de_apps() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;

    // `/_nucleo/*` não existe no portal (nem por IP nem pelo nome do portal).
    let r = pedir(amb.porta, "GET", "/_nucleo/tema.css", &[], None).await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css",
        "portal.exemplo.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.codigo(), "recurso.nao_encontrado");

    // Rota do portal no host de app: 404 antes de autenticar (token válido não muda nada).
    let r = pedir_host(
        amb.porta,
        "GET",
        "/api/v1/apps",
        HOST_APP,
        &[bearer(TOK_ANA)],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert!(r.h("set-cookie").is_none());
    let r = pedir_host(
        amb.porta,
        "GET",
        "/",
        HOST_APP,
        &[par("Accept", "text/html")],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "SPA do portal não pode sair no host de app");
    let r = pedir_host(
        amb.porta,
        "GET",
        "/apps/achados/abrir",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "lançador é do portal");
    let r = pedir_host(amb.porta, "GET", "/saude", HOST_PUB, &[], None, "").await;
    assert_eq!(r.status, 404);

    // Host com dois `Host` ou subdomínio mais fundo: nada da ponte responde.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css",
        "x.achados.apps.exemplo-apps.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ b. troca única

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b_entrar_troca_unica_so_por_post() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;

    // GET nunca consome: 405 com `Allow: POST`; segredo na URL: 401.
    let r = pedir_host(amb.porta, "GET", "/_nucleo/entrar", HOST_APP, &[], None, "").await;
    assert_eq!(r.status, 405, "{}", texto(&r));
    assert_eq!(r.h("allow"), Some("POST"));
    let b = bilhete_ana(&amb, "{}").await;
    let r = pedir_host(
        amb.porta,
        "GET",
        &format!("/_nucleo/entrar?bilhete={b}"),
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(r.h("set-cookie").is_none());

    // POST com query: 401; Content-Type errado: 415; Origin de outro site: 403.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar?x=1",
        HOST_APP,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        HOST_APP,
        &[par("Origin", ORIGEM_PORTAL)],
        Some("text/plain"),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(r.status, 415);
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        HOST_APP,
        &[par("Origin", "https://mal.exemplo.invalid")],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(r.status, 403);

    // Bilhete preso ao host: em outro app do mesmo domínio, 401 uniforme.
    let r = entrar(&amb, "outro.apps.exemplo-apps.invalid", &b).await;
    assert_eq!(r.status, 401, "{}", texto(&r));

    // Caminho feliz: 303 para caminho relativo do próprio host e cookie `__Host-app_achados`.
    let b = bilhete_ana(&amb, "{}").await;
    let r = entrar(&amb, HOST_APP, &b).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    let local = r.h("location").unwrap();
    assert!(
        local.starts_with('/') && !local.starts_with("//"),
        "{local}"
    );
    let c = r.h("set-cookie").unwrap();
    assert!(c.starts_with("__Host-app_achados="), "{c}");
    assert!(c.contains("Secure") && c.contains("HttpOnly") && c.contains("Path=/"));
    assert!(!c.contains("Domain="));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert!(r.h("access-control-allow-origin").is_none());

    // Reuso: 401 (o caderno C4-04.5 manda 401 uniforme; o plano dizia 410).
    let r = entrar(&amb, HOST_APP, &b).await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    assert!(r.h("set-cookie").is_none());
}

// ------------------------------------------------------------ c. lançador

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_lancador_com_csp_propria_e_portal_intacto() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;

    let r = pedir(amb.porta, "GET", "/apps/achados/abrir", &[], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let csp = r.h("content-security-policy").unwrap();
    assert!(csp.contains(&format!("form-action {ORIGEM_APP}")), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(csp.contains("'sha256-"), "{csp}");
    assert_eq!(r.h("referrer-policy"), Some("strict-origin"));
    assert!(r.h("set-cookie").is_none());
    let html = texto(&r);
    assert!(html.contains(&format!("action=\"{ORIGEM_APP}/_nucleo/entrar\"")));
    assert!(html.contains("/api/v1/apps/achados/bilhete"));
    // C4-03.4: bilhete por fragmento é só de aparelho pareado; o lançador nunca lê `#b=`.
    assert!(!html.contains("#b="));

    // Inexistente e query: 404 e 400.
    let r = pedir(amb.porta, "GET", "/apps/naoexiste/abrir", &[], None).await;
    assert_eq!(r.status, 404);
    let r = pedir(amb.porta, "GET", "/apps/achados/abrir?b=1", &[], None).await;
    assert_eq!(r.status, 400);
    // Segredo na URL: 401 como no `entrar` (C4-04.2), sem ecoar o valor.
    let r = pedir(
        amb.porta,
        "GET",
        "/apps/achados/abrir?bilhete=segredo-xyz",
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    assert_eq!(r.codigo(), "hospedagem.bilhete_invalido");
    assert!(!texto(&r).contains("segredo-xyz"));
    // Publicado inexistente: 404; prévia desligada: 404.
    let r = pedir(amb.porta, "GET", "/publicados/site/abrir", &[], None).await;
    assert_eq!(r.status, 404);
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/previas/{ROTULO_PV}/abrir"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 404);

    // A CSP das páginas do portal não mudou.
    let r = pedir(amb.porta, "GET", "/", &[par("Accept", "text/html")], None).await;
    let csp = r.h("content-security-policy").unwrap_or_default();
    assert!(!csp.contains(ORIGEM_APP), "{csp}");
    assert_eq!(r.h("x-frame-options"), Some("DENY"));
}

// ------------------------------------------------------------ d. embutir e ativos

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d_embutir_e_ativos_da_ponte() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;

    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/embutir",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let csp = r.h("content-security-policy").unwrap();
    assert!(
        csp.contains(&format!("frame-ancestors {ORIGEM_PORTAL}")),
        "{csp}"
    );
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(r.h("x-frame-options").is_none());
    assert!(texto(&r).contains(&format!("data-portal=\"{ORIGEM_PORTAL}\"")));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/embutir?x=1",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_ne!(r.status, 200);
    // App inexistente no domínio de apps: 404.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/embutir",
        "outro.apps.exemplo-apps.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);

    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.h("content-type").unwrap().starts_with("text/css"));
    assert!(texto(&r).contains("--nucleo-fundo:#ffffff;"));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css?senha=x",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 401);
    let r = pedir_host(amb.porta, "GET", "/_nucleo/app.js", HOST_APP, &[], None, "").await;
    assert_eq!(r.status, 200);
    assert!(texto(&r).contains(&format!("\"{ORIGEM_PORTAL}\"")));
    assert!(!texto(&r).contains("__PORTAL__"));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/fontes/geist.woff2",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/fontes/outra.woff2",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);
    // Ativos da ponte só em host de app.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css",
        HOST_PUB,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ e. ponte autenticada

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e_ponte_rascunho_tela_e_tema() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;
    let sid = sessao_ana(&amb).await;

    let mut com_sessao = mesma_origem_app();
    com_sessao.push(("Cookie", sid.clone()));

    // Sem sessão: 401. Outra origem: 403 (antes da sessão).
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP,
        &mesma_origem_app(),
        Some(JSON),
        r#"{"texto":"oi"}"#,
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP,
        &[
            par("Origin", "https://outro.apps.exemplo-apps.invalid"),
            par("Sec-Fetch-Site", "same-site"),
            ("Cookie", sid.clone()),
        ],
        Some(JSON),
        r#"{"texto":"oi"}"#,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // Campo desconhecido: 400.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP,
        &com_sessao,
        Some(JSON),
        r#"{"texto":"oi","pessoa":"bob"}"#,
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    // Caminho feliz: 201.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP,
        &com_sessao,
        Some(JSON),
        r#"{"texto":"Rascunho vindo do app"}"#,
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["ok"], true);
    assert!(j["id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(j["url"].as_str().unwrap().starts_with(ORIGEM_PORTAL));
    assert!(r.h("access-control-allow-origin").is_none());

    // Tela: 204; tema: 200.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/tela",
        HOST_APP,
        &com_sessao,
        Some(JSON),
        r#"{"titulo":"Lista","detalhe":"Filtro: abertos"}"#,
    )
    .await;
    assert_eq!(r.status, 204, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/ponte/tema",
        HOST_APP,
        &com_sessao,
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["tema"], "sistema");

    // App fora do ar sem revogar a sessão (UPDATE direto, de propósito): a ponte já recusa.
    sqlx::query("UPDATE apps_hospedados SET estado = 'parado' WHERE slug = 'achados'")
        .execute(amb.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/ponte/tema",
        HOST_APP,
        &com_sessao,
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP,
        &com_sessao,
        Some(JSON),
        r#"{"texto":"depois de parado"}"#,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    // A sessão do app não vale em outro host.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/ponte/tema",
        "outro.apps.exemplo-apps.invalid",
        &[
            par("Origin", "https://outro.apps.exemplo-apps.invalid"),
            par("Sec-Fetch-Site", "same-origin"),
            (
                "Cookie",
                sid.replace("__Host-app_achados", "__Host-app_outro"),
            ),
        ],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 401);
}

// ------------------------------------------------------------ f. senha de publicado

async fn senha(amb: &Ambiente, host: &str, origem: &str, valor: &str) -> Resp {
    pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/pub-senha",
        host,
        &[par("Origin", origem), par("Sec-Fetch-Site", "same-origin")],
        Some(FORM),
        &format!("senha={valor}"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f_pub_senha_uniforme_limite_e_sessao() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    publicado_com_senha(&amb).await;

    // Lançador de publicado (E1): página com `form-action` exata do host do publicado.
    let r = pedir(amb.porta, "GET", "/publicados/site/abrir", &[], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let csp = r.h("content-security-policy").unwrap();
    assert!(csp.contains(&format!("form-action {ORIGEM_PUB}")), "{csp}");
    assert_eq!(r.h("referrer-policy"), Some("strict-origin"));
    assert!(texto(&r).contains("/api/v1/publicados/site/bilhete"));

    // Senha errada e publicado inexistente: mesma resposta.
    let errada = senha(&amb, HOST_PUB, ORIGEM_PUB, "errada-mas-longa").await;
    assert_eq!(errada.status, 401, "{}", texto(&errada));
    let inexistente = senha(
        &amb,
        "nada.pub.exemplo-pub.invalid",
        "https://nada.pub.exemplo-pub.invalid",
        "errada-mas-longa",
    )
    .await;
    assert_eq!(inexistente.status, 401);
    assert_eq!(errada.corpo, inexistente.corpo);
    assert!(!texto(&errada).contains("errada-mas-longa"));

    // Cross-site: 403 sem gastar tentativa; sem campo: 400.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/pub-senha",
        HOST_PUB,
        &[
            par("Origin", "https://mal.exemplo.invalid"),
            par("Sec-Fetch-Site", "cross-site"),
        ],
        Some(FORM),
        &format!("senha={SENHA}"),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/pub-senha",
        HOST_PUB,
        &[
            par("Origin", ORIGEM_PUB),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(FORM),
        "outra=1",
    )
    .await;
    assert_eq!(r.status, 400);

    // Certa: 303 para `/` e cookie `__Host-pub_site` (estorna a própria tentativa, Z13c).
    let r = senha(&amb, HOST_PUB, ORIGEM_PUB, SENHA).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("/"));
    assert!(biscoito(&r, "__Host-pub_site=").is_some());

    // 10 falhas na janela; a 11ª é 429 com Retry-After, mesmo com a senha certa. Desde a Z13c
    // (M22) a senha certa estorna só a própria tentativa, sem zerar a janela: a senha errada do
    // começo (mesmo IP, mesmo slug) já é a 1ª das 10.
    for i in 1..10 {
        let r = senha(&amb, HOST_PUB, ORIGEM_PUB, "errada-mas-longa").await;
        assert_eq!(r.status, 401, "tentativa {i}: {}", texto(&r));
    }
    let r = senha(&amb, HOST_PUB, ORIGEM_PUB, SENHA).await;
    assert_eq!(r.status, 429, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.limite_tentativas_senha");
    assert!(
        r.h("retry-after")
            .is_some_and(|v| v.parse::<i64>().unwrap() >= 1)
    );
    assert!(r.h("set-cookie").is_none());
}

// ------------------------------------------------------------ g. prévia isolada

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g_previa_desligada_responde_404() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    let host_pv = format!("{ROTULO_PV}.{DOMINIO_PUB}");
    let r = pedir_host(
        amb.porta,
        "PUT",
        "/_nucleo/previa/estado",
        &host_pv,
        &[
            par("Origin", &format!("https://{host_pv}")),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    let caminho = "/api/v1/areas/trabalho/arquivos/previa-isolada/bilhete";
    // Sem pessoa: 401.
    let r = pedir(amb.porta, "POST", caminho, &[origem(), acao()], Some("{}")).await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    // Sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        amb.porta,
        "POST",
        caminho,
        &[
            bearer(TOK_ANA),
            origem(),
            par("Idempotency-Key", "idem-pv-1"),
        ],
        Some(r#"{"caminho":"docs/index.html"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // Caminho fora da pasta: 404 previa.nao_encontrada.
    let r = pedir(
        amb.porta,
        "POST",
        caminho,
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            par("Idempotency-Key", "idem-pv-2"),
        ],
        Some(r#"{"caminho":"../fora.html"}"#),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    // Desligada: 404 previa.indisponivel.
    let r = pedir(
        amb.porta,
        "POST",
        caminho,
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            par("Idempotency-Key", "idem-pv-3"),
        ],
        Some(r#"{"caminho":"docs/index.html"}"#),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "previa.indisponivel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g_previa_ligada_exige_sessao_e_bilhete_fica_501() {
    let amb = subir().await;
    hospedagem(&amb, true).await;
    let host_pv = format!("{ROTULO_PV}.{DOMINIO_PUB}");
    let r = pedir_host(
        amb.porta,
        "PUT",
        "/_nucleo/previa/estado",
        &host_pv,
        &[
            par("Origin", &format!("https://{host_pv}")),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    // Outra origem: 403.
    let r = pedir_host(
        amb.porta,
        "PUT",
        "/_nucleo/previa/estado",
        &host_pv,
        &[
            par("Origin", ORIGEM_PUB),
            par("Sec-Fetch-Site", "same-site"),
        ],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 403);
    // Lançador da prévia: 501 enquanto o bilhete de prévia não existir.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/previas/{ROTULO_PV}/abrir"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(r.codigo(), "servidor.nao_ligado");

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/arquivos/previa-isolada/bilhete",
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            par("Idempotency-Key", "idem-pv-4"),
        ],
        Some(r#"{"caminho":"docs/index.html"}"#),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(r.codigo(), "servidor.nao_ligado");
}

// ------------------------------------------------------------ h. mesmo eTLD+1

/// Portal, apps e publicados irmãos em `exemplo.invalid` (como `portal`, `painel` e `apps`
/// num mesmo domínio de verdade), com a opção `mesmo_site_aceito` ligada. O portal fica o do harness
/// (`portal.exemplo.invalid`, a origem permitida).
const APPS_IRMAO: &str = "apps.exemplo.invalid";
const PUB_IRMAO: &str = "pub.exemplo.invalid";
const HOST_APP_IRMAO: &str = "achados.apps.exemplo.invalid";
const ORIGEM_APP_IRMAO: &str = "https://achados.apps.exemplo.invalid";
const ORIGEM_PUB_IRMAO: &str = "https://x.pub.exemplo.invalid";

async fn hospedagem_mesmo_site(amb: &Ambiente) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: APPS_IRMAO.to_owned(),
                dominio_publicados: Some(PUB_IRMAO.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-i2e-ms".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: true,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config irmã");
    servico::c4_ponte::invalidar_dominios();
}

/// Ana entra por senha no portal: o `Set-Cookie` inteiro.
async fn entrar_ana_portal(amb: &Ambiente) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem()],
        Some(&format!(r#"{{"pessoa":"ana","senha":"{SENHA}"}}"#)),
    )
    .await;
    assert_eq!(r.status, 200, "entrar ana: {}", texto(&r));
    r.h("set-cookie").expect("Set-Cookie").to_owned()
}

async fn atual_com(amb: &Ambiente, cookie: &str) -> Resp {
    pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("Cookie", cookie.to_owned())],
        None,
    )
    .await
}

fn irmao(origem_val: &str) -> Vec<(&'static str, String)> {
    vec![
        par("Origin", origem_val),
        par("Sec-Fetch-Site", "same-site"),
        acao(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_mesmo_site_portal_so_le_cookie_host() {
    let amb = subir().await;
    hospedagem_mesmo_site(&amb).await;

    // Sem TLS próprio (harness), a opção ligada já força `__Host-motor_web` com `Secure`.
    let set = entrar_ana_portal(&amb).await;
    assert!(set.starts_with("__Host-motor_web="), "{set}");
    assert!(set.contains("; Secure"), "{set}");
    assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
    let valor = set
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("__Host-motor_web=")
        .to_owned();

    let r = atual_com(&amb, &format!("__Host-motor_web={valor}")).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    // O mesmo valor sob qualquer outro nome não vale: um irmão planta `motor_web` ou
    // `__Secure-motor_web` com `Domain=.exemplo.invalid` (cookie tossing), e os cookies de
    // sessão de app e de publicado nunca são sessão do portal.
    for nome in [
        "motor_web",
        "__Secure-motor_web",
        "__Host-app_achados",
        "__Host-pub_site",
        "__Host-previa_x",
        "motor_sessao",
    ] {
        let r = atual_com(&amb, &format!("{nome}={valor}")).await;
        assert_eq!(r.status, 401, "{nome}: {}", texto(&r));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_sem_a_opcao_o_laco_local_segue_com_motor_web() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    let set = entrar_ana_portal(&amb).await;
    assert!(set.starts_with("motor_web="), "{set}");
    // E o mesmo eTLD+1 sem a opção não se grava.
    let e = amb
        .nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: APPS_IRMAO.to_owned(),
                dominio_publicados: Some(PUB_IRMAO.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-i2e-ms-sem".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
            },
            servico::util::agora_unix(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "hospedagem.dominios_nao_distintos", "{e:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_mesmo_site_mutacao_de_irmao_da_403_nas_rotas_do_portal() {
    let amb = subir().await;
    hospedagem_mesmo_site(&amb).await;
    let set = entrar_ana_portal(&amb).await;
    let ck = set.split(';').next().unwrap().to_owned();
    let com_ck = |mut v: Vec<(&'static str, String)>| {
        v.push(("Cookie", ck.clone()));
        v
    };

    // `sessao-web/sair`: Origin irmão, e até o Origin do portal com `same-site`.
    for o in [ORIGEM_PUB_IRMAO, ORIGEM_APP_IRMAO, ORIGEM_PORTAL] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/sair",
            &com_ck(irmao(o)),
            Some("{}"),
        )
        .await;
        assert_eq!(r.status, 403, "sair {o}: {}", texto(&r));
        assert_eq!(r.codigo(), "acesso.origem_proibida");
    }
    // A sessão segue viva (o 403 veio antes do handler).
    assert_eq!(atual_com(&amb, &ck).await.status, 200);

    // C6 (`/api/v1/leituras`, autentica antes da origem): 403 com cookie e com Bearer.
    let corpo = r#"{"recurso_tipo":"aviso","recurso_id":"x"}"#;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/leituras",
        &com_ck(irmao(ORIGEM_PORTAL)),
        Some(corpo),
    )
    .await;
    assert_eq!(r.status, 403, "leituras cookie: {}", texto(&r));
    assert_eq!(r.codigo(), "acesso.origem_proibida");
    let mut cab = irmao(ORIGEM_PORTAL);
    cab.push(bearer(TOK_ANA));
    let r = pedir(amb.porta, "POST", "/api/v1/leituras", &cab, Some(corpo)).await;
    assert_eq!(r.status, 403, "leituras bearer: {}", texto(&r));

    // Outras mutações do portal: bilhete de app (C4), conversa nova, publicado.
    for (metodo, caminho, corpo) in [
        ("POST", "/api/v1/apps/achados/bilhete", "{}"),
        ("PATCH", "/api/v1/publicados/site", r#"{"titulo":"x"}"#),
        ("POST", "/api/v1/publicados", "{}"),
        ("DELETE", "/api/v1/publicados/site", ""),
    ] {
        let r = pedir(
            amb.porta,
            metodo,
            caminho,
            &com_ck(irmao(ORIGEM_PUB_IRMAO)),
            (!corpo.is_empty()).then_some(corpo),
        )
        .await;
        assert_eq!(r.status, 403, "{metodo} {caminho}: {}", texto(&r));
        let r = pedir(
            amb.porta,
            metodo,
            caminho,
            &com_ck(irmao(ORIGEM_PORTAL)),
            (!corpo.is_empty()).then_some(corpo),
        )
        .await;
        assert_eq!(r.status, 403, "{metodo} {caminho} same-site: {}", texto(&r));
    }

    // Do próprio portal (`same-origin`), sair funciona e apaga o `__Host-` com `Secure`.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        &[
            ("Cookie", ck.clone()),
            origem(),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let apaga = r.h("set-cookie").unwrap_or_default();
    assert!(apaga.starts_with("__Host-motor_web=;"), "{apaga}");
    assert!(
        apaga.contains("Max-Age=0") && apaga.contains("; Secure"),
        "{apaga}"
    );
    assert_eq!(atual_com(&amb, &ck).await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_sem_a_opcao_same_site_com_origin_do_portal_nao_e_barrado_aqui() {
    // Controle: a recusa de `same-site` é da opção; sem ela vale só a lista de `Origin`.
    let amb = subir().await;
    hospedagem(&amb, false).await;
    let set = entrar_ana_portal(&amb).await;
    let ck = set.split(';').next().unwrap().to_owned();
    let mut cab = irmao(ORIGEM_PORTAL);
    cab.push(("Cookie", ck));
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        &cab,
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_mesmo_site_sessao_do_portal_e_do_app_nao_se_cruzam() {
    let amb = subir().await;
    hospedagem_mesmo_site(&amb).await;
    app_achados(&amb).await;
    let set = entrar_ana_portal(&amb).await;
    let ck_portal = set.split(';').next().unwrap().to_owned();

    // Sessão do app (bilhete trocado no host do app irmão).
    let b = bilhete_ana(&amb, "{}").await;
    let r = entrar(&amb, HOST_APP_IRMAO, &b).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    let ck_app = biscoito(&r, "__Host-app_achados=").expect("cookie do app");
    let set_app = r
        .cab
        .get("set-cookie")
        .and_then(|v| v.iter().find(|c| c.starts_with("__Host-app_achados=")))
        .cloned()
        .unwrap();
    assert!(
        !set_app.to_ascii_lowercase().contains("domain="),
        "{set_app}"
    );

    // O cookie do app no portal não é sessão.
    assert_eq!(atual_com(&amb, &ck_app).await.status, 401);
    // O do app vale no app (controle) e o do portal não vale no app.
    let mut app = vec![
        par("Origin", ORIGEM_APP_IRMAO),
        par("Sec-Fetch-Site", "same-origin"),
    ];
    app.push(("Cookie", ck_app.clone()));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP_IRMAO,
        &app,
        Some(JSON),
        r#"{"texto":"oi"}"#,
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/ponte/rascunho",
        HOST_APP_IRMAO,
        &[
            par("Origin", ORIGEM_APP_IRMAO),
            par("Sec-Fetch-Site", "same-origin"),
            ("Cookie", ck_portal.clone()),
        ],
        Some(JSON),
        r#"{"texto":"oi"}"#,
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    // Rota do portal no host do app irmão: 404, nem com o cookie do portal.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        HOST_APP_IRMAO,
        &[("Cookie", ck_portal)],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

// ------------------------------------------------------------ h. host desconhecido

/// O corpo não traz nada do portal (HTML da casca ou o `{"ok":true}` de `/saude`).
fn sem_portal(r: &Resp) -> bool {
    let t = texto(r).to_ascii_lowercase().replace(' ', "");
    !t.contains("<html") && !t.contains("<!doctype") && !t.contains("\"ok\":true")
}

///  (1): com a hospedagem gravada, `Host` de ninguém deste núcleo dá `421` em toda rota
/// do portal, sem corpo do portal; `Host` repetido dá `400`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_host_estranho_da_421_sem_o_portal() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    servico::c4_ponte::invalidar_dominios();
    for host in [
        "teste.apps.exemplo.com",
        "achados.painel.exemplo.com",
        "estranho.exemplo.invalid",
        "exemplo.invalid",
        "portal.exemplo.invalid.outro.invalid",
    ] {
        for (m, caminho) in [
            ("GET", "/"),
            ("GET", "/saude"),
            ("GET", "/api/v1/apps"),
            ("GET", "/v1/fluxo"),
            ("GET", "/_nucleo/tema.css"),
            ("POST", "/api/v1/auth/entrar"),
            // : `/api/orq/*` (mesclado depois do filtro) também.
            ("GET", "/api/orq/webhooks/fontes"),
            ("GET", "/api/orq/estado"),
            ("POST", "/api/orq/webhooks/rotinas/x"),
        ] {
            let r = pedir_host(
                amb.porta,
                m,
                caminho,
                host,
                &[par("Accept", "text/html"), bearer(TOK_ANA)],
                None,
                "",
            )
            .await;
            assert_eq!(r.status, 421, "{host} {m} {caminho}: {}", texto(&r));
            assert_eq!(r.codigo(), "pedido.host_desconhecido", "{host} {caminho}");
            assert!(sem_portal(&r), "{host} {caminho}: {}", texto(&r));
            assert!(r.h("set-cookie").is_none(), "{host} {caminho}");
        }
    }
    // Porta, maiúsculas e ponto final não mudam o host; um nome estranho continua estranho.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/saude",
        "Estranho.Exemplo.Invalid.:8443",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 421, "{}", texto(&r));
    // Pelo soquete do proxy da borda (o caminho do túnel), a mesma porta.
    for caminho in ["/", "/saude", "/api/v1/apps"] {
        let r = pedir_host_proxy(
            &amb,
            "GET",
            caminho,
            "teste.apps.exemplo.com",
            &[par("X-Forwarded-For", "203.0.113.9")],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 421, "proxy {caminho}: {}", texto(&r));
        assert!(sem_portal(&r), "proxy {caminho}: {}", texto(&r));
    }
    let r = pedir_host_proxy(
        &amb,
        "GET",
        "/saude",
        "portal.exemplo.invalid",
        &[par("X-Forwarded-For", "203.0.113.9")],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "proxy portal: {}", texto(&r));
    // `Host` repetido: recusa antes de qualquer rota.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/saude",
        "portal.exemplo.invalid",
        &[par("Host", "estranho.exemplo.invalid")],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert!(sem_portal(&r), "{}", texto(&r));
}

///  (2): num host de app ou de publicado, `/`, `/saude`, `/api/v1/...` e o WS do portal
/// nunca devolvem o portal (só o roteamento isolado responde, e sem alvo é `404`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_host_de_app_ou_publicado_nunca_serve_o_portal() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;
    servico::c4_ponte::invalidar_dominios();
    let ws = [
        par("Connection", "Upgrade"),
        par("Upgrade", "websocket"),
        par("Sec-WebSocket-Version", "13"),
        par("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        bearer(TOK_ANA),
    ];
    for host in [
        HOST_APP,
        "outro.apps.exemplo-apps.invalid",
        HOST_PUB,
        "nada.pub.exemplo-pub.invalid",
    ] {
        for caminho in [
            "/",
            "/saude",
            "/api/v1/apps",
            "/api/v1/auth/sessao",
            // : `/api/orq/*` também.
            "/api/orq/webhooks/fontes",
            "/api/orq/estado",
        ] {
            let r = pedir_host(
                amb.porta,
                "GET",
                caminho,
                host,
                &[par("Accept", "text/html"), bearer(TOK_ANA)],
                None,
                "",
            )
            .await;
            assert_eq!(r.status, 404, "{host} {caminho}: {}", texto(&r));
            assert!(sem_portal(&r), "{host} {caminho}: {}", texto(&r));
        }
        let r = pedir_host(amb.porta, "GET", "/v1/fluxo", host, &ws, None, "").await;
        assert_eq!(r.status, 404, "WS do portal em {host}: {}", texto(&r));
        assert!(sem_portal(&r), "{host}: {}", texto(&r));
    }
    // O roteamento isolado segue respondendo no host de app.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_nucleo/tema.css",
        HOST_APP,
        &[],
        None,
        "",
    )
    .await;
    assert_ne!(r.status, 421, "{}", texto(&r));
}

///  (3): o portal segue no host do portal (com porta, maiúsculas e ponto final) e no
/// loopback (`127.0.0.1`, `localhost`, `[::1]`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_portal_segue_no_host_certo_e_no_loopback() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    servico::c4_ponte::invalidar_dominios();
    let porta = amb.porta.to_string();
    for host in [
        "portal.exemplo.invalid".to_owned(),
        "PORTAL.exemplo.invalid.".to_owned(),
        format!("portal.exemplo.invalid:{porta}"),
        format!("127.0.0.1:{porta}"),
        "127.0.0.1".to_owned(),
        format!("localhost:{porta}"),
        "localhost".to_owned(),
        format!("[::1]:{porta}"),
    ] {
        let r = pedir_host(amb.porta, "GET", "/saude", &host, &[], None, "").await;
        assert_eq!(r.status, 200, "{host}: {}", texto(&r));
        let r = pedir_host(
            amb.porta,
            "GET",
            "/api/v1/apps",
            &host,
            &[bearer(TOK_ANA)],
            None,
            "",
        )
        .await;
        assert_ne!(r.status, 421, "{host}: {}", texto(&r));
        assert_ne!(r.status, 404, "{host}: {}", texto(&r));
        // : `/api/orq/*` segue no portal e no laço local.
        let r = pedir_host(
            amb.porta,
            "GET",
            "/api/orq/webhooks/fontes",
            &host,
            &[bearer(TOK_ADM)],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 200, "orq em {host}: {}", texto(&r));
    }
    let r = pedir(amb.porta, "GET", "/", &[par("Accept", "text/html")], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

///  (4): sem hospedagem gravada, nada muda: qualquer `Host` segue para o portal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_sem_hospedagem_o_host_estranho_segue_como_antes() {
    let amb = subir().await;
    servico::c4_ponte::invalidar_dominios();
    for host in ["estranho.exemplo.invalid", "teste.apps.exemplo.com"] {
        let r = pedir_host(amb.porta, "GET", "/saude", host, &[], None, "").await;
        assert_eq!(r.status, 200, "{host}: {}", texto(&r));
        let r = pedir_host(
            amb.porta,
            "GET",
            "/api/v1/apps",
            host,
            &[bearer(TOK_ANA)],
            None,
            "",
        )
        .await;
        assert_ne!(r.status, 421, "{host}: {}", texto(&r));
        let r = pedir_host(
            amb.porta,
            "GET",
            "/api/orq/webhooks/fontes",
            host,
            &[bearer(TOK_ADM)],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 200, "orq em {host}: {}", texto(&r));
    }
}

// ------------------------------------------------------------ h. host só de webhook

const HOST_HOOKS: &str = "nucleo-hooks.exemplo-hooks.invalid";
const TOKEN_HOOKS: &str = "TokenDeTesteHk60123456789abcdefghij";

/// : num host de `[cadernos.borda] hosts_webhook` só as rotas públicas de webhook passam
/// (o webhook funciona); o portal (`/`, `/saude`, API, WS, admin de webhooks, ponte) dá `404`
/// sem cookie nem HTML; um host de webhook fora da lista dá `421`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_host_de_webhook_so_atende_as_rotas_de_webhook() {
    let amb = subir_com(|c| {
        c.cadernos.borda.hosts_webhook = vec!["Nucleo-Hooks.Exemplo-Hooks.invalid.".to_owned()];
    })
    .await;
    hospedagem(&amb, false).await;
    servico::c4_ponte::invalidar_dominios();
    // Fonte de webhook com Bearer, criada pelo portal (laço local).
    let corpo = format!(
        r#"{{"slug":"loja-hooks","nome":"Loja","modo_auth":"bearer","segredo_inicial":"{TOKEN_HOOKS}"}}"#
    );
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/agenda/gatilhos/fontes",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));

    // O webhook funciona no host de webhook (também com porta e maiúsculas).
    for host in [
        HOST_HOOKS.to_owned(),
        format!("NUCLEO-HOOKS.exemplo-hooks.invalid:{}", amb.porta),
    ] {
        let r = pedir_host(
            amb.porta,
            "POST",
            "/api/v1/webhooks/loja-hooks",
            &host,
            &[bearer(TOKEN_HOOKS)],
            Some(JSON),
            "{}",
        )
        .await;
        assert!(r.status < 400, "{host}: {} {}", r.status, texto(&r));
        assert!(r.h("set-cookie").is_none(), "{host}");
    }
    // Token errado: quem responde é a rota (401), não a porta.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-hooks",
        HOST_HOOKS,
        &[bearer("TokenErradoHk60123456789abcdefghijk")],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    // As outras rotas públicas de webhook passam pela porta (a rota decide; nunca 421 nem portal).
    for caminho in [
        "/api/orq/webhooks/rotinas/999",
        "/api/orq/webhooks/fontes/999",
        "/api/orq/webhooks/gatilho/nao-existe",
    ] {
        let r = pedir_host(
            amb.porta,
            "POST",
            caminho,
            HOST_HOOKS,
            &[],
            Some(JSON),
            "{}",
        )
        .await;
        assert_ne!(r.status, 421, "{caminho}: {}", texto(&r));
        assert!(sem_portal(&r), "{caminho}: {}", texto(&r));
    }

    // O portal nunca sai no host de webhook: 404 antes de autenticar, sem cookie.
    for (m, caminho) in [
        ("GET", "/"),
        ("GET", "/saude"),
        ("GET", "/api/v1/apps"),
        ("GET", "/v1/fluxo"),
        ("GET", "/api/orq/webhooks/fontes"),
        ("GET", "/api/orq/webhooks/entregas"),
        ("GET", "/api/v1/webhooks/loja-hooks"),
        ("POST", "/api/v1/webhooks/loja-hooks/x"),
        ("POST", "/api/v1/auth/entrar"),
        ("GET", "/_nucleo/tema.css"),
        ("GET", "/apps/achados/abrir"),
    ] {
        let r = pedir_host(
            amb.porta,
            m,
            caminho,
            HOST_HOOKS,
            &[par("Accept", "text/html"), bearer(TOK_ADM)],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 404, "{m} {caminho}: {}", texto(&r));
        assert_eq!(r.codigo(), "recurso.nao_encontrado", "{m} {caminho}");
        assert!(sem_portal(&r), "{m} {caminho}: {}", texto(&r));
        assert!(r.h("set-cookie").is_none(), "{m} {caminho}");
    }

    // Pelo soquete do proxy da borda (o caminho do túnel): o webhook passa, o portal não.
    let xff = par("X-Forwarded-For", "203.0.113.9");
    let r = pedir_host_proxy(
        &amb,
        "POST",
        "/api/v1/webhooks/loja-hooks",
        HOST_HOOKS,
        &[bearer(TOKEN_HOOKS), xff.clone()],
        Some(JSON),
        "{}",
    )
    .await;
    assert!(r.status < 400, "proxy webhook: {} {}", r.status, texto(&r));
    let r = pedir_host_proxy(
        &amb,
        "POST",
        "/api/orq/eventos/externo",
        HOST_HOOKS,
        std::slice::from_ref(&xff),
        Some(JSON),
        "{}",
    )
    .await;
    assert!(
        r.status != 404 && r.status != 421,
        "eventos/externo passa a porta: {} {}",
        r.status,
        texto(&r)
    );
    for caminho in [
        "/",
        "/saude",
        "/api/v1/apps",
        "/api/orq/eventos/simular",
        "/api/orq/webhooks/fontes",
        "/api/orq/estado",
    ] {
        let r = pedir_host_proxy(
            &amb,
            "GET",
            caminho,
            HOST_HOOKS,
            &[xff.clone(), bearer(TOK_ADM)],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 404, "proxy {caminho}: {}", texto(&r));
        assert!(sem_portal(&r), "proxy {caminho}: {}", texto(&r));
    }
    // Host de webhook fora da lista: 421, nem o webhook passa.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/api/v1/webhooks/loja-hooks",
        "outro-hooks.exemplo-hooks.invalid",
        &[bearer(TOKEN_HOOKS)],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 421, "{}", texto(&r));
    // O portal segue no host dele e no laço local.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/saude",
        "portal.exemplo.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let r = pedir(amb.porta, "GET", "/saude", &[], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}
