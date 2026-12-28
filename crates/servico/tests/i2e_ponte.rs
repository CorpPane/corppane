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
        roteador: None,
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
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
}

/// App `achados` no ar, com palco liberado e acesso de Ana.
async fn app_achados(amb: &Ambiente) {
    app_achados_com(
        amb,
        manifesto_achados(),
        "v2:segredo-hmac-app-teste-i2e-0123456789abcdef".to_owned(),
    )
    .await;
}

/// `achados` publicado (`no_ar`) com o manifesto e o segredo dados; `ana` entra como operadora.
async fn app_achados_com(amb: &Ambiente, man: ManifestoApp, segredo_hmac_enc: String) {
    let agora = servico::util::agora_unix();
    amb.nucleo
        .c4
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto: man.clone(),
                area_id: Some("trabalho".to_owned()),
                pasta_rel: "apps/achados".to_owned(),
                palco_liberado: true,
                segredo_hmac_enc,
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
                host_hospedagem: None,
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
                host_hospedagem: None,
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

// ------------------------------------------------------------: hospedagem por caminho

/// Host por caminho irmão do portal (`portal.exemplo.invalid`), como `app.exemplo.com` e
/// `corppane.exemplo.com` em produção.
const HOST_CAMINHO: &str = "app.exemplo.invalid";
const ORIGEM_CAMINHO: &str = "https://app.exemplo.invalid";

async fn hospedagem_por_caminho(amb: &Ambiente) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: String::new(),
                dominio_publicados: None,
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-i2e-caminho".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: true,
                host_hospedagem: Some(HOST_CAMINHO.to_owned()),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem por caminho");
    servico::c4_ponte::invalidar_dominios();
}

/// : a validação da hospedagem por caminho no repositório: irmão só com a opção, nunca o
/// portal nem pai ou filho dele, sem misturar com os domínios separados nem com prévia isolada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_caminho_validado_no_repositorio() {
    let amb = subir().await;
    let base = |host: &str, mesmo_site: bool| EntradaHospedagemConfig {
        dominio_portal: "portal.exemplo.invalid".to_owned(),
        dominio_apps: String::new(),
        dominio_publicados: None,
        modo_dev_loopback: false,
        bilhete_ttl_s: 45,
        previa_isolada_habilitada: false,
        previa_estado_habilitado: false,
        previa_segredo_enc: None,
        etag: "hc-k".to_owned(),
        ator_pessoa: "adm".to_owned(),
        mesmo_site_aceito: mesmo_site,
        host_hospedagem: Some(host.to_owned()),
    };
    let agora = servico::util::agora_unix();
    for (host, mesmo_site) in [
        (HOST_CAMINHO, false),
        ("portal.exemplo.invalid", true),
        ("exemplo.invalid", true),
        ("x.portal.exemplo.invalid", true),
        ("app.exemplo.invalid.", true),
    ] {
        let e = amb
            .nucleo
            .c4
            .salvar_hospedagem_config(&base(host, mesmo_site), agora)
            .await
            .unwrap_err();
        assert_eq!(e.status, 400, "{host}: {e:?}");
    }
    let mut misto = base(HOST_CAMINHO, true);
    misto.dominio_apps = DOMINIO_APPS.to_owned();
    assert!(
        amb.nucleo
            .c4
            .salvar_hospedagem_config(&misto, agora)
            .await
            .is_err()
    );
    let mut previa = base(HOST_CAMINHO, true);
    previa.previa_isolada_habilitada = true;
    previa.previa_segredo_enc = Some("v2:x".to_owned());
    assert!(
        amb.nucleo
            .c4
            .salvar_hospedagem_config(&previa, agora)
            .await
            .is_err()
    );
    // Domínio de outro registrável: sem a opção.
    let l = amb
        .nucleo
        .c4
        .salvar_hospedagem_config(&base("app.exemplo-app.invalid", false), agora)
        .await
        .expect("host de outro registrável");
    assert_eq!(
        l.host_hospedagem.as_deref(),
        Some("app.exemplo-app.invalid")
    );
    assert_eq!(
        (l.dominio_apps.as_str(), l.dominio_publicados.as_str()),
        ("", "")
    );
    // Irmão com a opção.
    let l = amb
        .nucleo
        .c4
        .salvar_hospedagem_config(&base(HOST_CAMINHO, true), agora)
        .await
        .expect("irmão com a opção");
    assert_eq!(l.host_hospedagem.as_deref(), Some(HOST_CAMINHO));
}

/// : app pelo caminho: `/achados` → `308`; `/achados/…` sem sessão → `303` ao lançador (ou
/// `403` na mutação sem a origem do host), com lançador, bilhete e troca por caminho
/// (`__Secure-app_achados`, `Path=/achados/`); os hosts de subdomínio de app deixam de ser
/// atendidos.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_app_pelo_caminho_redireciona_e_troca() {
    let amb = subir().await;
    hospedagem(&amb, false).await;
    app_achados(&amb).await;
    hospedagem_por_caminho(&amb).await;

    let r = pedir_host(amb.porta, "GET", "/achados", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 308, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("/achados/"));
    for (m, caminho) in [
        ("GET", "/achados/"),
        ("GET", "/achados/tela/x?y=1"),
        ("POST", "/achados/api/coisa"),
    ] {
        let r = pedir_host(
            amb.porta,
            m,
            caminho,
            HOST_CAMINHO,
            &[bearer(TOK_ANA)],
            Some(JSON),
            if m == "POST" { "{}" } else { "" },
        )
        .await;
        // Etapa 3: sem sessão do app, navegação vai ao lançador do portal; mutação sem a origem
        // do host único para na trava `C4-05.1`. O `Bearer` do portal não vale aqui.
        if m == "GET" {
            assert_eq!(r.status, 303, "{m} {caminho}: {}", texto(&r));
            assert_eq!(
                r.h("location"),
                Some(format!("{ORIGEM_PORTAL}/apps/achados/abrir").as_str())
            );
        } else {
            assert_eq!(r.status, 403, "{m} {caminho}: {}", texto(&r));
        }
        assert!(r.h("set-cookie").is_none());
        assert!(sem_portal(&r), "{caminho}: {}", texto(&r));
    }
    // O host de subdomínio do app (do `[apps]` da config, inclusive) não é mais atendido.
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
    assert_eq!(r.status, 421, "{}", texto(&r));
    // Etapa 2: lançador, bilhete e troca por caminho.
    let r = pedir(amb.porta, "GET", "/apps/achados/abrir", &[], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        texto(&r).contains("action=\"https://app.exemplo.invalid/achados/_nucleo/entrar\""),
        "{}",
        texto(&r)
    );
    // Etapa 2 + palco embutido por caminho: GET /achados/_nucleo/embutir + bilhete modo_embutido
    // + POST /achados/_nucleo/entrar com Origin do próprio app e Sec-Fetch-Dest: iframe (same-site).
    let r = pedir_host(
        amb.porta,
        "GET",
        "/achados/_nucleo/embutir",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        texto(&r).contains("action=\"/achados/_nucleo/entrar\""),
        "{}",
        texto(&r)
    );
    assert!(
        r.h("content-security-policy")
            .unwrap_or_default()
            .contains(&format!("frame-ancestors {ORIGEM_PORTAL}")),
        "{:?}",
        r.h("content-security-policy")
    );
    assert!(r.h("x-frame-options").is_none());

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(r#"{"modo_embutido":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let b_emb = r.json()["bilhete"].as_str().unwrap().to_owned();
    let t_emb = pedir_host(
        amb.porta,
        "POST",
        "/achados/_nucleo/entrar",
        HOST_CAMINHO,
        &[
            par("Origin", ORIGEM_CAMINHO),
            par("Sec-Fetch-Dest", "iframe"),
            par("Sec-Fetch-Site", "same-site"),
        ],
        Some(FORM),
        &format!("bilhete={b_emb}"),
    )
    .await;
    assert_eq!(t_emb.status, 303, "{}", texto(&t_emb));
    assert_eq!(t_emb.h("location"), Some("/achados/"));
    let set_emb = t_emb.h("set-cookie").unwrap_or_default().to_owned();
    assert!(set_emb.starts_with("__Secure-app_achados="), "{set_emb}");
    for parte in [
        "; HttpOnly",
        "; Secure",
        "; SameSite=None",
        "; Partitioned",
        "; Path=/achados/",
    ] {
        assert!(set_emb.contains(parte), "{parte}: {set_emb}");
    }
    assert!(!set_emb.to_ascii_lowercase().contains("domain="), "{set_emb}");

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[bearer(TOK_ANA), origem(), acao()],
        Some(r#"{"caminho_relativo":"/tela"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["host_destino"], HOST_CAMINHO, "{j}");
    assert_eq!(j["origem_app"], ORIGEM_CAMINHO, "{j}");
    assert_eq!(
        j["destino_url"], "https://app.exemplo.invalid/achados/tela",
        "{j}"
    );
    assert_eq!(
        j["url_troca"], "https://app.exemplo.invalid/achados/_nucleo/entrar",
        "{j}"
    );
    let b = j["bilhete"].as_str().unwrap().to_owned();
    let t = pedir_host(
        amb.porta,
        "POST",
        "/achados/_nucleo/entrar",
        HOST_CAMINHO,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(t.status, 303, "{}", texto(&t));
    assert_eq!(t.h("location"), Some("/achados/tela"));
    let set = t.h("set-cookie").unwrap_or_default().to_owned();
    assert!(set.starts_with("__Secure-app_achados="), "{set}");
    for parte in [
        "; HttpOnly",
        "; Secure",
        "; SameSite=Lax",
        "; Path=/achados/",
    ] {
        assert!(set.contains(parte), "{parte}: {set}");
    }
    assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
    // O cookie do app nunca é sessão do portal.
    let valor = set
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("__Secure-app_achados=")
        .to_owned();
    for nome in ["__Secure-app_achados", "__Host-motor_web"] {
        let r = atual_com(&amb, &format!("{nome}={valor}")).await;
        assert_eq!(r.status, 401, "{nome}: {}", texto(&r));
    }
    // A lista de apps do portal aponta o endereço por caminho.
    let r = pedir(amb.porta, "GET", "/api/v1/apps", &[bearer(TOK_ANA)], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let apps = r.json()["apps"].as_array().cloned().unwrap_or_default();
    let a = apps
        .iter()
        .find(|a| a["slug"] == "achados")
        .expect("achados na lista");
    assert_eq!(a["url"], "https://app.exemplo.invalid/achados/", "{a}");
    assert_eq!(a["origem_app"], ORIGEM_CAMINHO, "{a}");
    assert_eq!(a["palco_liberado"], true, "{a}");
    assert_eq!(a["modo_abertura"], "aba_isolada", "{a}");
    // A casca do portal inclui o host por caminho no `frame-src` para permitir o iframe do palco.
    let casca = pedir(amb.porta, "GET", "/", &[], None).await;
    assert!(
        casca
            .h("content-security-policy")
            .unwrap_or_default()
            .contains(&format!("frame-src 'self' {ORIGEM_CAMINHO}")),
        "{:?}",
        casca.h("content-security-policy")
    );
}

/// Sessão `__Secure-app_achados` pelo caminho (bilhete de `ana` + troca); devolve `nome=valor`.
async fn sessao_app_caminho(amb: &Ambiente) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[bearer(TOK_ANA), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let b = r.json()["bilhete"].as_str().unwrap().to_owned();
    let t = pedir_host(
        amb.porta,
        "POST",
        "/achados/_nucleo/entrar",
        HOST_CAMINHO,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(t.status, 303, "{}", texto(&t));
    biscoito(&t, "__Secure-app_achados=").expect("cookie da sessão do app")
}

/// App falso no laço local: guarda a cabeça de cada pedido e responde `ok` com cookies, cache e
/// CSP que o proxy tem de filtrar.
async fn app_falso() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let ouvinte = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let porta = ouvinte.local_addr().unwrap().port();
    let vistos = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let v = vistos.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = ouvinte.accept().await else {
                return;
            };
            let v = v.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut pedaco = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut pedaco).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&pedaco[..n]),
                    }
                }
                let i = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
                let tamanho: usize = cabeca
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, x)| x.trim().parse().ok())
                    .unwrap_or(0);
                let mut corpo = buf[i + 4..].to_vec();
                while corpo.len() < tamanho {
                    match s.read(&mut pedaco).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => corpo.extend_from_slice(&pedaco[..n]),
                    }
                }
                v.lock().unwrap().push(format!(
                    "{cabeca}\r\n\r\n{}",
                    String::from_utf8_lossy(&corpo)
                ));
                let resposta = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
                    Set-Cookie: tema=escuro; Path=/\r\n\
                    Set-Cookie: __Host-x=1; Path=/; Secure\r\n\
                    Set-Cookie: d=1; Domain=exemplo.invalid\r\n\
                    Set-Cookie: __Secure-app_outro=z; Path=/outro/\r\n\
                    Cache-Control: public, max-age=600\r\n\
                    Content-Security-Policy: default-src 'self'\r\n\
                    X-Segredo: s\r\nConnection: close, x-segredo\r\n\r\nok";
                let _ = s.write_all(resposta.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (porta, vistos)
}

/// Conferência do `x-ratoeira-identidade` copiada do `APPS.md` da Ratoeira ("Identidade: quem é a
/// pessoa"), como os apps fazem: `payload.assinatura` em base64url sem `=`, HMAC-SHA256 do texto
/// `payload` com o segredo do app, comparação em tempo constante, `exp` não vencido, `app` igual
/// ao do app e papel da lista dele. Devolve o JSON do payload.
fn conferir_identidade_ratoeira(
    cabecalho: &str,
    segredo: &str,
    app: &str,
    papeis: &[String],
) -> Option<serde_json::Value> {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (payload, assinatura) = cabecalho.split_once('.')?;
    if payload.contains('=') || assinatura.contains('=') || assinatura.contains('.') {
        return None;
    }
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(segredo.as_bytes()).ok()?;
    m.update(payload.as_bytes());
    m.verify_slice(&b64.decode(assinatura).ok()?).ok()?;
    let d: serde_json::Value = serde_json::from_slice(&b64.decode(payload).ok()?).ok()?;
    let agora = servico::util::agora_unix();
    let exp = d["exp"].as_i64()?;
    if exp < agora || exp > agora + 60 {
        return None;
    }
    if d["app"] != app || !d["email"].as_str()?.contains('@') {
        return None;
    }
    if !papeis.iter().any(|p| d["papel"] == p.as_str()) {
        return None;
    }
    Some(d)
}

/// Valor do cabeçalho `nome` (minúsculo) numa cabeça de pedido guardada pelo app falso.
fn cab_pedido(cabeca: &str, nome: &str) -> Vec<String> {
    cabeca
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(nome))
        .map(|(_, v)| v.trim().to_owned())
        .collect()
}

/// , etapa 3: proxy reverso do app pelo caminho. O app recebe a URI com o prefixo, a
/// identidade assinada com o segredo dele, só os cookies próprios e nada que o cliente forje; a
/// resposta sai com os cookies presos a `/achados/`, sem salto a salto e com os cabeçalhos do
/// núcleo. Rota pública vai sem sessão, sem identidade e sem cookie; WebSocket fica `501`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_proxy_do_app_pelo_caminho() {
    use nucleo_subir::c4::ciclo_vida_e_ponte::escopo_cofre_app;
    use nucleo_subir::c4::dominios_e_proxy::TipoRotaPublicaProxy;
    use nucleo_subir::c4::manifesto_e_acesso::RotaPublicaApp;
    const SEGREDO: &str = "segredo-do-app-achados-com-mais-de-32-bytes-0123456789";

    let amb = subir().await;
    hospedagem(&amb, false).await;
    let (porta, vistos) = app_falso().await;
    let mut man = manifesto_achados();
    man.transporte.porta = Some(porta);
    man.cookies_proprios = vec!["tema".to_owned()];
    man.rotas_publicas = vec![RotaPublicaApp {
        prefixo: "/p/".to_owned(),
        metodos: vec!["GET".to_owned()],
        tipo: TipoRotaPublicaProxy::LeituraPublica,
        taxa_max_ip_min: None,
    }];
    let segredo_enc = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo_cofre_app("achados").unwrap(), SEGREDO)
        .expect("cifrar segredo do app");
    app_achados_com(&amb, man, segredo_enc).await;
    hospedagem_por_caminho(&amb).await;

    // Sem sessão: nada chega ao app.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/achados/tela",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/achados/api",
        HOST_CAMINHO,
        &[par("Origin", ORIGEM_CAMINHO)],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    assert!(vistos.lock().unwrap().is_empty());

    let sessao = sessao_app_caminho(&amb).await;
    let r = pedir_host(
        amb.porta,
        "GET",
        "/achados/tela?x=1",
        HOST_CAMINHO,
        &[
            par(
                "Cookie",
                &format!("{sessao}; tema=claro; __Host-csrf=1; alheio=2; __Host-motor_web=p"),
            ),
            par("X-Forwarded-For", "6.6.6.6"),
            par("X-Nucleo-Identidade", "forjada.forjada"),
            par("X-Ratoeira-Identidade", "forjada.forjada"),
            par("X-Ratoeira-Mensagem", "forjada"),
            par("Authorization", "Bearer forjado"),
        ],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), "ok");
    assert_eq!(
        r.cab.get("set-cookie").cloned().unwrap_or_default(),
        vec!["tema=escuro; Path=/achados/".to_owned()]
    );
    assert_eq!(r.h("cache-control"), Some("private, no-cache"));
    let csp = r
        .cab
        .get("content-security-policy")
        .cloned()
        .unwrap_or_default();
    assert!(csp.iter().any(|c| c == "default-src 'self'"), "{csp:?}");
    assert!(
        csp.iter()
            .any(|c| c.contains(&format!("frame-ancestors {ORIGEM_PORTAL}"))),
        "{csp:?}"
    );
    assert!(r.h("x-frame-options").is_none());
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert!(r.h("x-segredo").is_none());

    let pedido = vistos.lock().unwrap().last().cloned().unwrap();
    assert!(
        pedido.starts_with("GET /achados/tela?x=1 HTTP/1.1\r\n"),
        "{pedido}"
    );
    assert_eq!(cab_pedido(&pedido, "cookie"), vec!["tema=claro".to_owned()]);
    assert!(!pedido.contains("6.6.6.6"), "{pedido}");
    assert!(!pedido.contains("forjad"), "{pedido}");
    assert!(cab_pedido(&pedido, "authorization").is_empty(), "{pedido}");
    assert_eq!(
        cab_pedido(&pedido, "x-forwarded-prefix"),
        vec!["/achados".to_owned()]
    );
    assert_eq!(
        cab_pedido(&pedido, "x-forwarded-host"),
        vec![HOST_CAMINHO.to_owned()]
    );
    assert_eq!(
        cab_pedido(&pedido, "x-nucleo-ip-cliente").len(),
        1,
        "{pedido}"
    );
    // Etapa 4: só o cabeçalho da Ratoeira; o do núcleo junto dá 401 em parte dos apps.
    assert!(
        cab_pedido(&pedido, "x-nucleo-identidade").is_empty(),
        "{pedido}"
    );
    // Etapa 4: a identidade da Ratoeira, conferida com o algoritmo do `APPS.md`, como o app faz.
    let rat = cab_pedido(&pedido, "x-ratoeira-identidade");
    assert_eq!(rat.len(), 1, "{pedido}");
    let d = conferir_identidade_ratoeira(&rat[0], SEGREDO, "/achados", &manifesto_achados().papeis)
        .expect("x-ratoeira-identidade válida pelo APPS.md");
    assert_eq!(d["email"], "ana@exemplo.invalid", "{d}");
    assert_eq!(d["nome"], "Ana", "{d}");
    assert_eq!(d["papel"], "operador", "{d}");
    assert!(
        cab_pedido(&pedido, "x-ratoeira-mensagem").is_empty(),
        "{pedido}"
    );
    // Assinada com outro segredo, a mesma identidade não passa (o teste confere de verdade).
    assert!(
        conferir_identidade_ratoeira(
            &rat[0],
            "outro-segredo-com-mais-de-32-bytes-000000",
            "/achados",
            &manifesto_achados().papeis
        )
        .is_none()
    );

    // Mutação da mesma origem passa, com corpo.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/achados/api/coisa",
        HOST_CAMINHO,
        &[
            par("Cookie", &sessao),
            par("Origin", ORIGEM_CAMINHO),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(JSON),
        r#"{"a":1}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let pedido = vistos.lock().unwrap().last().cloned().unwrap();
    assert!(
        pedido.starts_with("POST /achados/api/coisa HTTP/1.1\r\n"),
        "{pedido}"
    );
    assert!(pedido.ends_with(r#"{"a":1}"#), "{pedido}");

    // Rota pública: sem sessão, sem identidade e sem cookie nenhum.
    let antes = vistos.lock().unwrap().len();
    let r = pedir_host(
        amb.porta,
        "GET",
        "/achados/p/proposta",
        HOST_CAMINHO,
        &[par("Cookie", &format!("{sessao}; tema=claro"))],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("public, max-age=600"));
    let csp_pub = r
        .cab
        .get("content-security-policy")
        .cloned()
        .unwrap_or_default();
    assert!(
        csp_pub.iter().any(|c| c.contains("frame-ancestors 'none'")),
        "{csp_pub:?}"
    );
    let pedido = vistos.lock().unwrap()[antes].clone();
    assert!(cab_pedido(&pedido, "cookie").is_empty(), "{pedido}");
    assert!(
        cab_pedido(&pedido, "x-nucleo-identidade").is_empty(),
        "{pedido}"
    );

    // A sessão do app vale só no host único: no portal ela não é nada.
    let r = atual_com(&amb, &sessao).await;
    assert_eq!(r.status, 401, "{}", texto(&r));

    // WebSocket de app sem `websocket` no manifesto: `403`, nada chega ao app.
    let antes = vistos.lock().unwrap().len();
    let r = pedir_host(
        amb.porta,
        "GET",
        "/achados/ws",
        HOST_CAMINHO,
        &[
            par("Cookie", &sessao),
            par("Upgrade", "websocket"),
            par("Origin", ORIGEM_CAMINHO),
        ],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "app.websocket_desabilitado");
    assert_eq!(vistos.lock().unwrap().len(), antes);
}

/// App falso de WebSocket no laço local: guarda os cabeçalhos do handshake e devolve cada
/// mensagem de texto com `eco:` na frente.
async fn app_ws_falso() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    let ouvinte = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let porta = ouvinte.local_addr().unwrap().port();
    let vistos = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let v = vistos.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = ouvinte.accept().await else {
                return;
            };
            let v = v.clone();
            tokio::spawn(async move {
                // A assinatura é a do `Callback` do tungstenite; o `Err` grande não é nosso.
                #[allow(clippy::result_large_err)]
                let guardar = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                    let mut g = v.lock().unwrap();
                    g.push(("_caminho".to_owned(), req.uri().to_string()));
                    for (k, val) in req.headers() {
                        g.push((k.as_str().to_owned(), val.to_str().unwrap_or("").to_owned()));
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(s, guardar).await else {
                    return;
                };
                while let Some(Ok(m)) = ws.next().await {
                    if let Message::Text(t) = m {
                        let _ = ws.send(Message::text(format!("eco:{}", t.as_str()))).await;
                    }
                }
            });
        }
    });
    (porta, vistos)
}

/// , etapa 4: a ponte `/_ratoeira/app.js` no host único (com a origem do portal, sem
/// sessão), as rotas da Ratoeira que dependem do portal dela em `501`, e WebSocket ida e volta
/// pelo proxy com a trava de origem, a sessão do app e as duas identidades no handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_ponte_ratoeira_e_ws_pelo_caminho() {
    use futures_util::{SinkExt, StreamExt};
    use nucleo_subir::c4::ciclo_vida_e_ponte::escopo_cofre_app;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    const SEGREDO: &str = "segredo-do-app-achados-com-mais-de-32-bytes-0123456789";

    let amb = subir().await;
    hospedagem(&amb, false).await;
    let (porta, vistos) = app_ws_falso().await;
    let mut man = manifesto_achados();
    man.transporte.porta = Some(porta);
    man.websocket = true;
    let segredo_enc = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo_cofre_app("achados").unwrap(), SEGREDO)
        .expect("cifrar segredo do app");
    app_achados_com(&amb, man, segredo_enc).await;
    hospedagem_por_caminho(&amb).await;

    // A ponte dos apps da Ratoeira.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_ratoeira/app.js",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        r.h("content-type")
            .unwrap_or_default()
            .starts_with("text/javascript")
    );
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert!(r.h("set-cookie").is_none());
    let js = texto(&r);
    assert!(
        js.contains(&format!("var PORTAL=\"{ORIGEM_PORTAL}\";")),
        "{js}"
    );
    assert!(js.contains("window.ratoeira="), "{js}");
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_ratoeira/aviso",
        HOST_CAMINHO,
        &[],
        Some(JSON),
        "{}",
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(r.codigo(), "hospedagem.ponte_ratoeira_indisponivel");
    let r = pedir_host(
        amb.porta,
        "GET",
        "/_ratoeira/outra",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert!(sem_portal(&r), "{}", texto(&r));

    let sessao = sessao_app_caminho(&amb).await;
    let pedido_ws = |origem: Option<&str>, cookie: Option<&str>| {
        let mut req = format!("ws://{HOST_CAMINHO}/achados/ws?canal=1")
            .into_client_request()
            .unwrap();
        if let Some(o) = origem {
            req.headers_mut().insert("origin", o.parse().unwrap());
        }
        if let Some(c) = cookie {
            req.headers_mut().insert("cookie", c.parse().unwrap());
        }
        req.headers_mut()
            .insert("x-ratoeira-identidade", "forjada.forjada".parse().unwrap());
        req
    };
    // Origem de outro host, ou sem sessão: recusado antes do app.
    for (origem, cookie, status) in [
        (Some(ORIGEM_PORTAL), Some(sessao.as_str()), 403),
        (None, Some(sessao.as_str()), 403),
        (Some(ORIGEM_CAMINHO), None, 401),
    ] {
        let s = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
        match tokio_tungstenite::client_async(pedido_ws(origem, cookie), s).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status().as_u16(), status, "{origem:?} {cookie:?}");
            }
            outro => panic!(
                "esperava recusa {status}: {:?}",
                outro.map(|(_, r)| r.status())
            ),
        }
    }
    assert!(vistos.lock().unwrap().is_empty());

    let s = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    let (mut ws, resp) =
        tokio_tungstenite::client_async(pedido_ws(Some(ORIGEM_CAMINHO), Some(&sessao)), s)
            .await
            .expect("WebSocket pelo caminho");
    assert_eq!(resp.status().as_u16(), 101);
    ws.send(Message::text("oi")).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("eco em 10 s")
        .expect("mensagem")
        .expect("quadro");
    assert_eq!(m, Message::text("eco:oi"));
    ws.send(Message::text("de novo")).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m, Message::text("eco:de novo"));
    let _ = ws.close(None).await;

    let h = vistos.lock().unwrap().clone();
    let valor = |k: &str| -> Vec<String> {
        h.iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .collect()
    };
    assert_eq!(valor("_caminho"), vec!["/achados/ws?canal=1".to_owned()]);
    assert!(valor("cookie").is_empty(), "{h:?}");
    let rat = valor("x-ratoeira-identidade");
    assert_eq!(rat.len(), 1, "{h:?}");
    assert!(
        conferir_identidade_ratoeira(&rat[0], SEGREDO, "/achados", &manifesto_achados().papeis)
            .is_some(),
        "{h:?}"
    );
    assert!(valor("x-nucleo-identidade").is_empty(), "{h:?}");
    assert_eq!(valor("x-forwarded-prefix"), vec!["/achados".to_owned()]);
}

/// Assina um aviso no contrato da Ratoeira (`APPS.md`, "Avisar no sino"): base64url sem `=` do
/// HMAC-SHA256 do corpo cru.
fn assinar_aviso_ratoeira(segredo: &str, corpo: &str) -> String {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(segredo.as_bytes()).unwrap();
    m.update(corpo.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
}

/// Uma conta de pessoa do `/etc/passwd` desta máquina (`uid` 1000..65534), para conferir o `uid`.
fn conta_linux_do_host() -> Option<(String, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let mut c = l.split(':');
        let nome = c.next()?;
        let uid: u32 = c.nth(1)?.parse().ok()?;
        let ok = (1000..65534).contains(&uid)
            && nome.len() >= 2
            && nome.len() <= 32
            && nome
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && nome.as_bytes()[0].is_ascii_lowercase();
        ok.then(|| (nome.to_owned(), uid))
    })
}

/// WebSocket em `/achados/ws` pelo host por caminho, pedindo `permessage-deflate` (o túnel não
/// negocia extensão: a resposta não a traz).
async fn ws_pelo_caminho(
    porta: u16,
    sessao: &str,
) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{HOST_CAMINHO}/achados/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("origin", ORIGEM_CAMINHO.parse().unwrap());
    req.headers_mut().insert("cookie", sessao.parse().unwrap());
    req.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate".parse().unwrap(),
    );
    let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    let (ws, resp) = tokio_tungstenite::client_async(req, s)
        .await
        .expect("WebSocket pelo caminho");
    assert!(resp.headers().get("sec-websocket-extensions").is_none());
    ws
}

/// `POST /_ratoeira/aviso` pelo laço local (`Host: 127.0.0.1:<porta>`), assinado como o app.
async fn aviso_pelo_laco(
    porta: u16,
    corpo: String,
    assinatura: String,
    extra: Vec<(&'static str, String)>,
) -> Resp {
    let mut cab = vec![
        par("x-ratoeira-app", "achados"),
        par("x-ratoeira-assinatura", &assinatura),
    ];
    cab.extend(extra);
    pedir_host(
        porta,
        "POST",
        "/_ratoeira/aviso",
        &format!("127.0.0.1:{porta}"),
        &cab,
        Some(JSON),
        &corpo,
    )
    .await
}

/// , etapa 5: `usuario`/`uid` na identidade da Ratoeira, `POST /_ratoeira/aviso` no laço
/// (e só nele), teto de quadro WebSocket e túnel que cai na saída do portal, na hora.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_etapa5_usuario_aviso_no_laco_e_ws() {
    use futures_util::{SinkExt, StreamExt};
    use nucleo_subir::c4::ciclo_vida_e_ponte::escopo_cofre_app;
    use tokio_tungstenite::tungstenite::Message;
    const SEGREDO: &str = "segredo-do-app-achados-com-mais-de-32-bytes-0123456789";

    let amb = subir().await;
    hospedagem(&amb, false).await;
    let (porta_ws, vistos) = app_ws_falso().await;
    let mut man = manifesto_achados();
    man.transporte.porta = Some(porta_ws);
    man.websocket = true;
    let segredo_enc = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo_cofre_app("achados").unwrap(), SEGREDO)
        .expect("cifrar segredo do app");
    app_achados_com(&amb, man, segredo_enc).await;
    hospedagem_por_caminho(&amb).await;

    // 1) `usuario` (e `uid`, se a conta existe no host) na identidade da Ratoeira.
    let conta = conta_linux_do_host();
    let (usuario, uid) = match &conta {
        Some((n, u)) => (n.clone(), Some(*u)),
        None => ("ana_sem_conta".to_owned(), None),
    };
    sqlx::query("UPDATE auth_contas SET usuario_so = ?1, uid_so = ?2 WHERE pessoa = 'ana'")
        .bind(&usuario)
        .bind(uid.map(i64::from))
        .execute(amb.nucleo.c4.nucleo())
        .await
        .unwrap();

    // Sessão do app aberta a partir da sessão web do portal (a saída do portal a derruba).
    let set = entrar_ana_portal(&amb).await;
    let web = set.split(';').next().unwrap().to_owned();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[par("Cookie", &web), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let b = r.json()["bilhete"].as_str().unwrap().to_owned();
    let t = pedir_host(
        amb.porta,
        "POST",
        "/achados/_nucleo/entrar",
        HOST_CAMINHO,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(t.status, 303, "{}", texto(&t));
    let sessao = biscoito(&t, "__Secure-app_achados=").expect("cookie da sessão do app");

    let mut ws = ws_pelo_caminho(amb.porta, &sessao).await;
    ws.send(Message::text("oi")).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m, Message::text("eco:oi"));
    {
        let h = vistos.lock().unwrap().clone();
        let valor = |k: &str| -> Vec<String> {
            h.iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .collect()
        };
        assert!(valor("sec-websocket-extensions").is_empty(), "{h:?}");
        let rat = valor("x-ratoeira-identidade");
        let d = conferir_identidade_ratoeira(
            rat.last().unwrap(),
            SEGREDO,
            "/achados",
            &manifesto_achados().papeis,
        )
        .expect("identidade válida");
        assert_eq!(d["usuario"], usuario.as_str(), "{d}");
        match uid {
            Some(u) => assert_eq!(d["uid"], u, "{d}"),
            None => assert!(d.get("uid").is_none(), "{d}"),
        }
    }

    // 3a) Quadro acima de 1 MiB derruba o túnel; o app não o recebe.
    ws.send(Message::binary(vec![7u8; 1024 * 1024 + 1]))
        .await
        .unwrap();
    let fim = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(_))) => panic!("o eco não podia voltar"),
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(fim.is_ok(), "o túnel devia cair com o quadro grande");

    // 3b) A saída do portal derruba o túnel na hora (não espera os 30 s da reconferência).
    let mut ws = ws_pelo_caminho(amb.porta, &sessao).await;
    ws.send(Message::text("ainda")).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(m, Message::text("eco:ainda"));
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        &[par("Cookie", &web), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert!(r.status < 300, "sair: {} {}", r.status, texto(&r));
    let caiu = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(
        caiu.is_ok(),
        "o túnel devia cair em até 5 s depois da saída"
    );

    // 2) Aviso no contrato da Ratoeira, pelo laço local.
    let laco = format!("127.0.0.1:{}", amb.porta);
    let avisar = |corpo: String, assinatura: String, extra: Vec<(&'static str, String)>| {
        aviso_pelo_laco(amb.porta, corpo, assinatura, extra)
    };
    let agora = servico::util::agora_unix();
    let corpo = format!(
        r#"{{"para":["ana@exemplo.invalid","ninguem@exemplo.invalid"],"texto":"Nota 153 recusada","detalhe":"CNPJ inválido","grave":true,"caminho":"/notas/153","chave":"nota-153","em":{agora}}}"#
    );
    let ass = assinar_aviso_ratoeira(SEGREDO, &corpo);
    let r = avisar(corpo.clone(), ass.clone(), vec![]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(
        r.json(),
        serde_json::json!({"avisados": ["ana@exemplo.invalid"], "ignorados": ["ninguem@exemplo.invalid"]})
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE destinatario = 'ana' AND origem_tipo = 'app' AND origem_id = 'achados'",
    )
    .fetch_one(amb.nucleo.c4.nucleo())
    .await
    .unwrap();
    assert_eq!(n, 1);
    // O mesmo corpo não passa duas vezes.
    let r = avisar(corpo.clone(), ass.clone(), vec![]).await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    // Por papel.
    let corpo_papel =
        format!(r#"{{"para":{{"papel":"operador"}},"texto":"Robô parou","em":{agora}}}"#);
    let r = avisar(
        corpo_papel.clone(),
        assinar_aviso_ratoeira(SEGREDO, &corpo_papel),
        vec![],
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        r.json()["avisados"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "ana@exemplo.invalid"),
        "{}",
        texto(&r)
    );
    // Assinatura de outro segredo, `em` velho e campo desconhecido.
    let outro = format!(r#"{{"para":"ana@exemplo.invalid","texto":"x","em":{agora}}}"#);
    let r = avisar(
        outro.clone(),
        assinar_aviso_ratoeira("outro-segredo-com-mais-de-32-bytes-000000", &outro),
        vec![],
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let velho = format!(
        r#"{{"para":"ana@exemplo.invalid","texto":"x","em":{}}}"#,
        agora - 600
    );
    let r = avisar(
        velho.clone(),
        assinar_aviso_ratoeira(SEGREDO, &velho),
        vec![],
    )
    .await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let torto = format!(r#"{{"para":"ana@exemplo.invalid","texto":"x","em":{agora},"x":1}}"#);
    let r = avisar(
        torto.clone(),
        assinar_aviso_ratoeira(SEGREDO, &torto),
        vec![],
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    // Fora do laço: com cabeçalho de proxy, pelo soquete da borda, pelo portal: 404. No host
    // por caminho: 501.
    let novo = format!(r#"{{"para":"ana@exemplo.invalid","texto":"y","em":{agora}}}"#);
    let ass_novo = assinar_aviso_ratoeira(SEGREDO, &novo);
    let r = avisar(
        novo.clone(),
        ass_novo.clone(),
        vec![par("cf-connecting-ip", "203.0.113.9")],
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let cab_aviso = [
        par("x-ratoeira-app", "achados"),
        par("x-ratoeira-assinatura", &ass_novo),
    ];
    let r = pedir_host_proxy(
        &amb,
        "POST",
        "/_ratoeira/aviso",
        &laco,
        &cab_aviso,
        Some(JSON),
        &novo,
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_ratoeira/aviso",
        HOST_CAMINHO,
        &cab_aviso,
        Some(JSON),
        &novo,
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    // Nada disso gastou o corpo: pelo laço ele ainda passa.
    let r = avisar(novo, ass_novo, vec![]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

/// : o portal nunca sai no host por caminho (também pelo soquete do proxy da borda), e o
/// portal segue no host dele e no loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_portal_nunca_no_host_por_caminho() {
    let amb = subir().await;
    hospedagem_por_caminho(&amb).await;
    for (m, caminho) in [
        ("GET", "/saude"),
        ("GET", "/api/v1/apps"),
        ("GET", "/api/orq/estado"),
        ("GET", "/api/orq/webhooks/fontes"),
        ("POST", "/api/v1/auth/entrar"),
        ("GET", "/_nucleo/tema.css"),
        ("GET", "/v1/fluxo"),
        ("GET", "/index.html"),
    ] {
        let r = pedir_host(
            amb.porta,
            m,
            caminho,
            HOST_CAMINHO,
            &[par("Accept", "text/html"), bearer(TOK_ANA)],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 404, "{m} {caminho}: {}", texto(&r));
        assert!(sem_portal(&r), "{caminho}: {}", texto(&r));
        assert!(r.h("set-cookie").is_none(), "{caminho}");
    }
    let r = pedir_host(amb.porta, "GET", "/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 302, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("https://portal.exemplo.invalid/"));
    assert!(sem_portal(&r), "{}", texto(&r));
    // Pelo soquete do proxy da borda, o mesmo.
    for caminho in ["/saude", "/api/v1/apps", "/api/orq/estado"] {
        let r = pedir_host_proxy(
            &amb,
            "GET",
            caminho,
            HOST_CAMINHO,
            &[par("X-Forwarded-For", "203.0.113.9")],
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 404, "proxy {caminho}: {}", texto(&r));
        assert!(sem_portal(&r), "proxy {caminho}: {}", texto(&r));
    }
    // O portal segue no host dele e no loopback; outro host continua 421.
    for host in ["portal.exemplo.invalid", "localhost", "127.0.0.1"] {
        let r = pedir_host(amb.porta, "GET", "/saude", host, &[], None, "").await;
        assert_eq!(r.status, 200, "{host}: {}", texto(&r));
    }
    let r = pedir_host(
        amb.porta,
        "GET",
        "/saude",
        "outro.exemplo.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 421, "{}", texto(&r));
}

/// : com o host por caminho irmão (`mesmo_site_aceito`), o cookie do portal é só
/// `__Host-motor_web` (sem `Domain`, nunca vai ao host por caminho) e não vale lá; mutação no
/// portal com `Origin` do host por caminho (e `same-site`) dá `403` antes do handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k_caminho_e_portal_nao_se_cruzam() {
    let amb = subir().await;
    hospedagem_por_caminho(&amb).await;
    let set = entrar_ana_portal(&amb).await;
    assert!(set.starts_with("__Host-motor_web="), "{set}");
    assert!(set.contains("; Secure"), "{set}");
    assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
    let ck = set.split(';').next().unwrap().to_owned();
    assert_eq!(atual_com(&amb, &ck).await.status, 200);

    // Portal → host por caminho: o cookie do portal não autentica nada lá.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        HOST_CAMINHO,
        &[par("Cookie", &ck)],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert!(r.h("set-cookie").is_none());

    // Host por caminho → portal: mutação com `Origin` dele é recusada.
    for cab in [
        irmao(ORIGEM_CAMINHO),
        vec![par("Origin", ORIGEM_CAMINHO), acao()],
        irmao(ORIGEM_PORTAL),
    ] {
        let mut cab = cab;
        cab.push(("Cookie", ck.clone()));
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessao-web/sair",
            &cab,
            Some("{}"),
        )
        .await;
        assert_eq!(r.status, 403, "{cab:?}: {}", texto(&r));
        assert_eq!(r.codigo(), "acesso.origem_proibida");
    }
    assert_eq!(
        atual_com(&amb, &ck).await.status,
        200,
        "a sessão segue viva"
    );
    // Cookie com nome de app ou publicado por caminho nunca é sessão do portal.
    let valor = ck.trim_start_matches("__Host-motor_web=");
    for nome in ["__Secure-app_achados", "__Secure-pub_site", "motor_web"] {
        let r = atual_com(&amb, &format!("{nome}={valor}")).await;
        assert_eq!(r.status, 401, "{nome}: {}", texto(&r));
    }
}
