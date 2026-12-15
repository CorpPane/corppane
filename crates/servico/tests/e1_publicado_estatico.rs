//! E1: publicado estático no modo `foto` (`C4-27.2`, `C4-29`, `C4-30`, `C4-32`, `TC4-31`,
//! `TC4-16`, `TC4-33`), lançador e bilhete de publicado.
//!
//! Escritos, **não rodados** nesta fatia (sem cargo). Plano:
//!
//! - `a_*`: cópia: `201` com contagem e ignorados; cópia imutável fora da área; principal pasta,
//!   link, oculto, trancado, fuga e repetido recusados; tetos `422`/`413`;
//! - `b_*`: `time`: sem sessão `303` ao lançador (cookie do portal não vale); bilhete + troca dão
//!   `__Host-pub_<slug>`; conteúdo com os cabeçalhos do host isolado; cookie de outro publicado
//!   não vale; mudar a origem não muda o servido;
//! - `c_*`: caminhos hostis (`..`, `%2e%2e`, `%252e`, `//`, `\`, NUL, `;`, ocultos, trancados,
//!   link, pasta sem `index.html`): `404` igual para todos, sem listagem;
//! - `d_*`: `HEAD`, `Range` (`206`, `416`), `If-None-Match` (`304`), `If-Range`; método e query;
//! - `e_*`: `.md` vira HTML escapado; tipo fora da lista vai como `attachment`;
//! - `f_*`: `publico` liberado sem sessão; `publico` pendente cai em `time`; `senha` liberado com a
//!   página `/_nucleo/pub-senha`, a troca e a sessão; domínio próprio `308`;
//! - `g_*`: lançador `/publicados/{slug}/abrir` com `form-action` exata; `DELETE` apaga a cópia.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use i2_comum::{
    Ambiente, DOMINIO_APPS, ORIGEM_PORTAL, Resp, SENHA, TOK_ANA, acao, bearer, origem, pedir, subir,
};
use nucleo_subir::c4::repositorio::EntradaHospedagemConfig;
use serde_json::{Value, json};
use servico::sessao_web;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const SLUG: &str = "relatorio";
const HOST: &str = "relatorio.pub.exemplo-pub.invalid";
const ORIGEM_HOST: &str = "https://relatorio.pub.exemplo-pub.invalid";
const FORM: &str = "application/x-www-form-urlencoded";
const HEX_APROVADO: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

// ------------------------------------------------------------ HTTP com Host escolhido

async fn pedir_host(
    porta: u16,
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
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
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

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("e1-{n}-0123456789"))
}

fn biscoito(r: &Resp, prefixo: &str) -> Option<String> {
    r.cab.get("set-cookie").and_then(|v| {
        v.iter()
            .find(|c| c.starts_with(prefixo))
            .and_then(|c| c.split(';').next())
            .map(str::to_owned)
    })
}

async fn get(amb: &Ambiente, caminho: &str, cab: &[(&str, String)]) -> Resp {
    pedir_host(amb.porta, "GET", caminho, HOST, cab, None, "").await
}

// ------------------------------------------------------------ preparo

async fn hospedagem(amb: &Ambiente) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: DOMINIO_APPS.to_owned(),
                dominio_publicados: Some(DOMINIO_PUB.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-e1-1".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
    servico::c4_ponte::invalidar_dominios();
}

const INDEX: &str = "<!DOCTYPE html><p>versao-um</p>";
const SVG_COM_SCRIPT: &str =
    "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script><rect/></svg>";

/// `site/` na área `trabalho`: principal, vizinhos válidos e os que nunca podem sair.
fn origem_site(amb: &Ambiente) {
    let r = &amb.raiz_trabalho;
    std::fs::create_dir_all(r.join("site/css/.oculta")).unwrap();
    std::fs::create_dir_all(r.join("site/midia")).unwrap();
    std::fs::write(r.join("site/index.html"), INDEX).unwrap();
    std::fs::write(r.join("site/css/a.css"), "p{color:red}").unwrap();
    std::fs::write(r.join("site/css/.oculta/x.css"), "oculto").unwrap();
    std::fs::write(r.join("site/css/.env"), "SEGREDO=1").unwrap();
    std::fs::write(r.join("site/midia/v.mp4"), vec![7u8; 1000]).unwrap();
    std::fs::write(r.join("site/midia/s.svg"), SVG_COM_SCRIPT).unwrap();
    std::fs::write(r.join("site/dados.xml"), "<x/>").unwrap();
    std::fs::write(
        r.join("site/leia.md"),
        "# Título\n\n<script>alert(1)</script>\n\n[mal](javascript:alert(1)) \
         [m2](JaVaScRiPt:alert(2)) [m3](DATA:text/html,oi) ![m4](data:image/svg+xml,x) \
         ![m5](JAVASCRIPT:alert(5))\n",
    )
    .unwrap();
    std::fs::write(r.join("site/.env"), "SEGREDO=2").unwrap();
    std::fs::write(r.join("site/chave.key"), "PRIVADA").unwrap();
    std::fs::write(r.join("fora.txt"), "fora-da-pasta").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", r.join("site/link")).unwrap();
    std::os::unix::fs::symlink("../../fora.txt", r.join("site/css/link2.css")).unwrap();
    std::os::unix::fs::symlink("index.html", r.join("site/principal-link.html")).unwrap();
}

fn corpo_foto(slug: &str, principal: &str, vizinhos: &[&str]) -> Value {
    json!({
        "slug": slug,
        "titulo": "Relatório",
        "modo": "foto",
        "area_id": "trabalho",
        "origem_rel": principal,
        "arquivos_permitidos": vizinhos,
        "visibilidade": "time",
    })
}

async fn criar(amb: &Ambiente, chave: &str, corpo: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        "/api/v1/publicados",
        &[bearer(TOK_ANA), origem(), acao(), idem(chave)],
        Some(&corpo.to_string()),
    )
    .await
}

/// Publicado `relatorio` (time) com `css`, `midia`, `leia.md` e `dados.xml`.
async fn com_publicado(amb: &Ambiente) -> Value {
    hospedagem(amb).await;
    origem_site(amb);
    let r = criar(
        amb,
        "cria",
        &corpo_foto(
            SLUG,
            "site/index.html",
            &["css", "midia", "leia.md", "dados.xml"],
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    r.json()
}

fn pasta_fotos(amb: &Ambiente, slug: &str) -> PathBuf {
    amb.srv.cfg.pasta_dados.join("publicados").join(slug)
}

/// Bilhete de Ana pelo portal e troca no host do publicado: `nome=valor` do cookie.
async fn sessao_ana(amb: &Ambiente, chave: &str) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/publicados/{SLUG}/bilhete"),
        &[bearer(TOK_ANA), origem(), acao(), idem(chave)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(r.json()["host_destino"], HOST);
    let b = r.json()["bilhete"].as_str().unwrap().to_owned();
    let t = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        HOST,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(t.status, 303, "{}", texto(&t));
    // Uso único: o mesmo bilhete de novo é 401.
    let de_novo = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        HOST,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(de_novo.status, 401);
    biscoito(&t, &format!("__Host-pub_{SLUG}=")).expect("cookie do publicado")
}

/// Muda a visibilidade (e o domínio) direto no banco, já liberada (`PUB-15`) ou não.
async fn expor(amb: &Ambiente, visibilidade: &str, dominio: Option<&str>, liberado: bool) {
    let agora = servico::util::agora_unix();
    let resumo = (visibilidade == "senha").then(|| sessao_web::derivar(SENHA).unwrap());
    sqlx::query(
        "UPDATE publicados SET visibilidade = ?1, senha_hash = ?2, dominio_proprio = ?3, \
         dominio_tls_estado = CASE WHEN ?3 IS NULL THEN 'nenhum' ELSE 'ativo' END, \
         config_hash_sha256 = ?4, aprovacao_hash_sha256 = ?5, liberado_por = ?6, \
         liberado_em = ?7 WHERE slug = ?8",
    )
    .bind(visibilidade)
    .bind(resumo)
    .bind(dominio)
    .bind(HEX_APROVADO)
    .bind(liberado.then_some(HEX_APROVADO))
    .bind(liberado.then_some("adm"))
    .bind(liberado.then_some(agora))
    .bind(SLUG)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("expor publicado");
    servico::c4_ponte::invalidar_dominios();
}

/// Outro hash de configuração aprovado, para liberar de novo depois de mudar a exposição.
const HEX_REAPROVADO: &str = "0ddba11c0ddba11c0ddba11c0ddba11c0ddba11c0ddba11c0ddba11c0ddba11c";

/// Libera de novo a configuração atual: `config_hash_sha256` e `aprovacao_hash_sha256` mudam
/// juntos para `hex` (o gatilho `trg_publicados_invalida_aprovacao` só anula aprovação repetida
/// ou que não bate com a configuração).
async fn reaprovar(amb: &Ambiente, hex: &str) {
    sqlx::query(
        "UPDATE publicados SET config_hash_sha256 = ?1, aprovacao_hash_sha256 = ?1, \
         liberado_por = 'adm', liberado_em = ?2 WHERE slug = ?3",
    )
    .bind(hex)
    .bind(servico::util::agora_unix())
    .bind(SLUG)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("reaprovar publicado");
    servico::c4_ponte::invalidar_dominios();
}

/// Cabeçalhos do host isolado em toda resposta de conteúdo (`C4-05`, `C4-32.2`, `C4-29.4`).
fn confere_moldura(r: &Resp) {
    let csp = r.h("content-security-policy").unwrap_or_default();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");
    assert!(csp.contains("object-src 'none'"), "{csp}");
    assert_eq!(r.h("x-frame-options"), Some("DENY"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.h("cross-origin-opener-policy"), Some("same-origin"));
    assert_eq!(r.h("referrer-policy"), Some("no-referrer"));
    assert!(r.h("set-cookie").is_none());
    assert!(r.h("content-encoding").is_none());
    assert!(r.h("access-control-allow-origin").is_none());
}

// ------------------------------------------------------------ a. cópia

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copia_conta_ignora_e_fica_fora_da_area() {
    let amb = subir().await;
    let j = com_publicado(&amb).await;
    // index, css/a.css, midia/v.mp4, midia/s.svg, leia.md, dados.xml; link2, .oculta e .env
    // ficaram de fora.
    assert_eq!(j["foto"]["itens"], 6, "{j}");
    assert!(j["foto"]["ignorados"].as_u64().unwrap() >= 3, "{j}");
    assert_eq!(j["publicado"]["modo"], "foto");
    assert_eq!(j["publicado"]["origem_rel"], "site/index.html");

    let pasta = pasta_fotos(&amb, SLUG);
    let filhos: Vec<_> = std::fs::read_dir(&pasta).unwrap().collect();
    assert_eq!(filhos.len(), 1, "uma cópia endereçada pelo conteúdo");
    let copia = filhos[0].as_ref().unwrap().path();
    let nome = copia.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(nome.len(), 64);
    assert!(copia.join("css/a.css").is_file());
    assert!(!copia.join("css/link2.css").exists());
    assert!(!copia.join("css/.env").exists());
    assert!(!copia.join("css/.oculta").exists());
    assert!(!copia.join(".env").exists());
    assert!(!copia.join("link").exists());
    // Nenhuma pasta de preparo sobra.
    let raiz = amb.srv.cfg.pasta_dados.join("publicados");
    assert!(std::fs::read_dir(&raiz).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".preparo")
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copia_recusa_principal_e_vizinhos_hostis() {
    let amb = subir().await;
    hospedagem(&amb).await;
    origem_site(&amb);
    let casos: &[(&str, &str, &[&str], u16, &str)] = &[
        ("p1", "site", &[], 400, "publicado.extensao_nao_permitida"),
        (
            "p2",
            "site/dados.xml",
            &[],
            400,
            "publicado.extensao_nao_permitida",
        ),
        (
            "p3",
            "../fora/index.html",
            &[],
            400,
            "publicado.origem_invalida",
        ),
        (
            "p4",
            "site/.env.html",
            &[],
            400,
            "publicado.origem_invalida",
        ),
        (
            "p5",
            "site/principal-link.html",
            &[],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p6",
            "site/nao-existe.html",
            &[],
            400,
            "publicado.origem_invalida",
        ),
        (
            "p7",
            "site/index.html",
            &["link"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p8",
            "site/index.html",
            &[".env"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p9",
            "site/index.html",
            &["chave.key"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p10",
            "site/index.html",
            &["../fora.txt"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p11",
            "site/index.html",
            &["%2e%2e/fora.txt"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p12",
            "site/index.html",
            &["css/link2.css"],
            403,
            "publicado.caminho_proibido",
        ),
        (
            "p13",
            "site/index.html",
            &["nada"],
            400,
            "publicado.origem_invalida",
        ),
        (
            "p14",
            "site/index.html",
            &["css", "css"],
            400,
            "pedido.invalido",
        ),
    ];
    for (i, (slug, principal, viz, status, codigo)) in casos.iter().enumerate() {
        let r = criar(&amb, &format!("h{i}"), &corpo_foto(slug, principal, viz)).await;
        assert_eq!(r.status, *status, "{slug}: {}", texto(&r));
        assert_eq!(r.codigo(), *codigo, "{slug}");
        assert!(!pasta_fotos(&amb, slug).exists(), "{slug}: nada copiado");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copia_respeita_tetos_de_itens_e_tamanho() {
    let amb = subir().await;
    hospedagem(&amb).await;
    let r = &amb.raiz_trabalho;
    std::fs::create_dir_all(r.join("muitos/arq")).unwrap();
    std::fs::write(r.join("muitos/index.html"), "<p>x</p>").unwrap();
    for i in 0..200 {
        std::fs::write(r.join(format!("muitos/arq/{i}.txt")), "x").unwrap();
    }
    let x = criar(
        &amb,
        "t1",
        &corpo_foto("muitos", "muitos/index.html", &["arq"]),
    )
    .await;
    assert_eq!(x.status, 422, "{}", texto(&x));
    assert_eq!(x.codigo(), "publicado.limite_itens");

    std::fs::create_dir_all(r.join("grande")).unwrap();
    std::fs::write(r.join("grande/index.html"), "<p>x</p>").unwrap();
    let f = std::fs::File::create(r.join("grande/g.bin")).unwrap();
    f.set_len(52_428_800).unwrap();
    let x = criar(
        &amb,
        "t2",
        &corpo_foto("grande", "grande/index.html", &["g.bin"]),
    )
    .await;
    assert_eq!(x.status, 413, "{}", texto(&x));
    assert_eq!(x.codigo(), "publicado.tamanho_excedido");
    assert!(!pasta_fotos(&amb, "muitos").exists());
    assert!(!pasta_fotos(&amb, "grande").exists());
}

// ------------------------------------------------------------ b. time

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b_time_exige_sessao_do_publicado_a_cada_pedido() {
    let amb = subir().await;
    com_publicado(&amb).await;

    // Sem sessão: 303 ao lançador do portal. Cookie do portal no host do publicado não vale.
    let lancador = format!("{ORIGEM_PORTAL}/publicados/{SLUG}/abrir");
    for cab in [
        vec![],
        vec![par("Cookie", "__Host-motor_web=qualquer-coisa")],
        vec![bearer(TOK_ANA)],
    ] {
        let r = get(&amb, "/", &cab).await;
        assert_eq!(r.status, 303, "{}", texto(&r));
        assert_eq!(r.h("location"), Some(lancador.as_str()));
        confere_moldura(&r);
    }
    // Rota do portal no host do publicado: nunca responde (é caminho de conteúdo, 303/404).
    let r = get(&amb, "/api/v1/apps", &[bearer(TOK_ANA)]).await;
    assert_ne!(r.status, 200);

    let ck = sessao_ana(&amb, "b1").await;
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    assert_eq!(r.h("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(r.h("x-robots-tag"), Some("noindex, nofollow"));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(r.h("cross-origin-resource-policy"), Some("same-origin"));
    confere_moldura(&r);
    let r = get(&amb, "/css/a.css", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-type"), Some("text/css; charset=utf-8"));

    // A origem muda na área; a cópia servida não.
    std::fs::write(
        amb.raiz_trabalho.join("site/index.html"),
        "<p>versao-dois</p>",
    )
    .unwrap();
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(texto(&r), INDEX);

    // Cookie com outro nome (outro publicado) ou repetido não vira sessão.
    let outro = ck.replace(&format!("__Host-pub_{SLUG}="), "__Host-pub_outro=");
    let r = get(&amb, "/", &[par("Cookie", &outro)]).await;
    assert_eq!(r.status, 303);
    let r = get(&amb, "/", &[par("Cookie", &format!("{ck}; {ck}"))]).await;
    assert_eq!(r.status, 303);

    // Publicado desligado: 404 mesmo com sessão.
    sqlx::query("UPDATE publicados SET estado = 'desligado' WHERE slug = ?1")
        .bind(SLUG)
        .execute(amb.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 404);

    // Slug inexistente: 404 (sem lançador).
    let r = pedir_host(
        amb.porta,
        "GET",
        "/",
        "nada.pub.exemplo-pub.invalid",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ c. caminhos hostis

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_caminhos_hostis_dao_404_uniforme() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "c1").await;
    let base = get(&amb, "/nao-existe.html", &[par("Cookie", &ck)]).await;
    assert_eq!(base.status, 404);
    for ruim in [
        "/../fora.txt",
        "/css/../../fora.txt",
        "/%2e%2e/fora.txt",
        "/%2E%2E/fora.txt",
        "/%252e%252e/fora.txt",
        "/css/..%2f..%2ffora.txt",
        "//etc/passwd",
        "/css//a.css",
        "/css%5ca.css",
        "/css\\a.css",
        "/index.html%00.css",
        "/css/a.css;x",
        "/.env",
        "/css/.env",
        "/css/.oculta/x.css",
        "/chave.key",
        "/link",
        "/css/link2.css",
        "/css",
        "/css/",
        "/midia/",
        "/nucleo-play.json",
        "/.git/config",
    ] {
        let r = get(&amb, ruim, &[par("Cookie", &ck)]).await;
        assert_eq!(r.status, 404, "{ruim}: {}", texto(&r));
        assert_eq!(r.corpo, base.corpo, "{ruim}: sem oráculo");
        assert!(!texto(&r).contains("root:"), "{ruim}");
        assert!(!texto(&r).contains("fora-da-pasta"), "{ruim}");
        assert!(!texto(&r).contains("SEGREDO"), "{ruim}");
        confere_moldura(&r);
    }
}

// ------------------------------------------------------------ d. HEAD, Range, cache, método

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d_head_range_etag_e_metodos() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "d1").await;
    let c = par("Cookie", &ck);

    let r = get(&amb, "/midia/v.mp4", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo.len(), 1000);
    assert_eq!(r.h("content-type"), Some("video/mp4"));
    assert_eq!(r.h("accept-ranges"), Some("bytes"));
    let etag = r.h("etag").unwrap().to_owned();
    assert!(!etag.starts_with("W/"));

    let r = pedir_host(
        amb.porta,
        "HEAD",
        "/midia/v.mp4",
        HOST,
        std::slice::from_ref(&c),
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.corpo.is_empty());
    assert_eq!(r.h("content-length"), Some("1000"));

    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=0-1")],
    )
    .await;
    assert_eq!(r.status, 206);
    assert_eq!(r.corpo.len(), 2);
    assert_eq!(r.h("content-range"), Some("bytes 0-1/1000"));
    assert!(r.h("content-encoding").is_none());

    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=0-1, 4-5")],
    )
    .await;
    assert_eq!(r.status, 416);
    assert_eq!(r.h("content-range"), Some("bytes */1000"));
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=5000-")],
    )
    .await;
    assert_eq!(r.status, 416);

    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("If-None-Match", &etag)],
    )
    .await;
    assert_eq!(r.status, 304);
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[
            c.clone(),
            par("Range", "bytes=0-1"),
            par("If-Range", "\"outra\""),
        ],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo.len(), 1000);
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=0-1"), par("If-Range", &etag)],
    )
    .await;
    assert_eq!(r.status, 206);

    // Só GET/HEAD; mutação e OPTIONS: 405 sem CORS.
    for m in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        let r = pedir_host(amb.porta, m, "/", HOST, std::slice::from_ref(&c), None, "").await;
        assert_eq!(r.status, 405, "{m}");
        assert_eq!(r.h("allow"), Some("GET, HEAD"));
        confere_moldura(&r);
    }
    // Segredo na URL: 401, sem ecoar.
    let r = get(&amb, "/?bilhete=segredo-na-url", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 401);
    assert!(!texto(&r).contains("segredo-na-url"));
    // Query comum é ignorada.
    let r = get(&amb, "/css/a.css?v=2", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200);
}

// ------------------------------------------------------------ e. tipos

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e_markdown_escapado_e_tipo_fora_da_lista_baixa() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "e1").await;
    let r = get(&amb, "/leia.md", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-type"), Some("text/html; charset=utf-8"));
    let h = texto(&r);
    assert!(h.contains("<h1>Título</h1>"), "{h}");
    assert!(!h.contains("<script>"), "{h}");
    assert!(h.contains("&lt;script&gt;"), "{h}");
    let l = h.to_ascii_lowercase();
    for ruim in [
        "href=\"javascript",
        "href=\"data",
        "src=\"data",
        "src=\"javascript",
    ] {
        assert!(!l.contains(ruim), "{ruim}: {h}");
    }
    assert!(!l.contains("<img"), "{h}");
    assert!(h.contains("JaVaScRiPt:alert(2)"), "vira texto: {h}");
    confere_moldura(&r);

    let r = get(&amb, "/dados.xml", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-type"), Some("application/octet-stream"));
    assert_eq!(r.h("content-disposition"), Some("attachment"));
}

// ------------------------------------------------------------ f. publico, senha, domínio

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f_publico_so_liberado_e_sem_ler_cookie() {
    let amb = subir().await;
    com_publicado(&amb).await;

    // Público pendente de PUB-15: continua `time`.
    expor(&amb, "publico", None, false).await;
    let r = get(&amb, "/", &[]).await;
    assert_eq!(r.status, 303, "{}", texto(&r));

    // Liberado: abre sem sessão, igual com ou sem cookie, sem indexação por padrão.
    expor(&amb, "publico", None, true).await;
    let anon = get(&amb, "/", &[]).await;
    assert_eq!(anon.status, 200, "{}", texto(&anon));
    let com_cookie = get(&amb, "/", &[par("Cookie", "__Host-pub_relatorio=lixo")]).await;
    assert_eq!(com_cookie.status, 200);
    assert_eq!(anon.corpo, com_cookie.corpo);
    assert_eq!(anon.h("x-robots-tag"), Some("noindex, nofollow"));
    assert_eq!(anon.h("cache-control"), Some("no-cache"));
    // Navegação vinda de outro site abre (C4-32.2).
    let r = get(
        &amb,
        "/",
        &[
            par("Sec-Fetch-Site", "cross-site"),
            par("Sec-Fetch-Mode", "navigate"),
        ],
    )
    .await;
    assert_eq!(r.status, 200);
    // Caminhos hostis continuam 404 também no público.
    let r = get(&amb, "/%2e%2e/fora.txt", &[]).await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f_senha_liberado_pede_a_senha_e_aceita_sessao() {
    let amb = subir().await;
    com_publicado(&amb).await;
    expor(&amb, "senha", None, true).await;

    let r = get(&amb, "/", &[]).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("/_nucleo/pub-senha"));

    let r = get(&amb, "/_nucleo/pub-senha", &[]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let csp = r.h("content-security-policy").unwrap();
    assert!(csp.contains("style-src 'sha256-"), "{csp}");
    assert!(csp.contains("form-action 'self'"), "{csp}");
    assert!(!csp.contains("script-src"), "{csp}");
    assert!(texto(&r).contains("action=\"/_nucleo/pub-senha\""));
    assert!(!texto(&r).contains("<script"));

    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/pub-senha",
        HOST,
        &[
            par("Origin", ORIGEM_HOST),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(FORM),
        &format!("senha={SENHA}"),
    )
    .await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    let ck = biscoito(&r, "__Host-pub_relatorio=").unwrap();
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);

    // Pendente de novo (aprovação zerada): a sessão de senha deixa de valer.
    expor(&amb, "senha", None, false).await;
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_ne!(r.status, 200);
    // E a tela de senha some (404).
    let r = get(&amb, "/_nucleo/pub-senha", &[]).await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f_dominio_proprio_liberado_redireciona_o_host_padrao() {
    let amb = subir().await;
    com_publicado(&amb).await;
    expor(&amb, "publico", Some("relatorio.cliente.example"), true).await;
    let r = get(&amb, "/css/a.css?x=1", &[]).await;
    assert_eq!(r.status, 308, "{}", texto(&r));
    assert_eq!(
        r.h("location"),
        Some("https://relatorio.cliente.example/css/a.css")
    );
    let r = pedir_host(
        amb.porta,
        "GET",
        "/css/a.css",
        "relatorio.cliente.example",
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    // Caminho hostil não vira redirecionamento.
    let r = get(&amb, "/%2e%2e/fora.txt", &[]).await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ g. lançador e remoção

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g_lancador_e_remocao_apagam_o_acesso() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/publicados/{SLUG}/abrir"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let csp = r.h("content-security-policy").unwrap();
    assert!(csp.contains(&format!("form-action {ORIGEM_HOST}")), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert_eq!(r.h("referrer-policy"), Some("strict-origin"));
    assert!(r.h("set-cookie").is_none());
    assert!(texto(&r).contains(&format!("action=\"{ORIGEM_HOST}/_nucleo/entrar\"")));
    // Segredo na URL do lançador: 401 sem eco.
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/publicados/{SLUG}/abrir?bilhete=xyz-segredo"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(!texto(&r).contains("xyz-segredo"));
    // Lançador nunca responde no host do publicado (lá é caminho de conteúdo).
    let r = get(&amb, &format!("/publicados/{SLUG}/abrir"), &[]).await;
    assert_ne!(r.status, 200);

    let ck = sessao_ana(&amb, "g1").await;
    let r = pedir(
        amb.porta,
        "DELETE",
        &format!("/api/v1/publicados/{SLUG}"),
        &[bearer(TOK_ANA), origem(), acao(), idem("g2")],
        Some(&json!({ "confirmar_slug": SLUG }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(!pasta_fotos(&amb, SLUG).exists(), "cópia apagada");
    assert!(
        amb.raiz_trabalho.join("site/index.html").exists(),
        "origem intacta"
    );
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ h. revisão E1b

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_svg_sai_com_csp_sem_script() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "h1").await;
    let r = get(&amb, "/midia/s.svg", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("content-type"), Some("image/svg+xml"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    let csp = r.h("content-security-policy").unwrap();
    assert!(csp.starts_with("default-src 'none'"), "{csp}");
    assert!(csp.contains("sandbox"), "{csp}");
    assert!(!csp.contains("script-src"), "{csp}");
    // O HTML do publicado segue com a CSP canônica do host isolado.
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert!(
        r.h("content-security-policy")
            .unwrap()
            .contains("script-src 'self'")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_rota_interna_codificada_nao_e_alcancada() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "h2").await;
    let r = get(&amb, "/%5fnucleo/entrar", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    let r = get(&amb, "/%5Fnucleo/pub-senha", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    // Um bilhete válido mandado ao caminho codificado não é consumido nem vira cookie.
    let b = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/publicados/{SLUG}/bilhete"),
        &[bearer(TOK_ANA), origem(), acao(), idem("h3")],
        Some("{}"),
    )
    .await
    .json()["bilhete"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = pedir_host(
        amb.porta,
        "POST",
        "/%5fnucleo/entrar",
        HOST,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(r.status, 405);
    assert!(r.h("set-cookie").is_none());
    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/entrar",
        HOST,
        &[par("Origin", ORIGEM_PORTAL)],
        Some(FORM),
        &format!("bilhete={b}"),
    )
    .await;
    assert_eq!(r.status, 303, "o bilhete seguia sem uso: {}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_host_sem_publicado_e_404_para_tudo() {
    let amb = subir().await;
    hospedagem(&amb).await;
    let host = "nada.pub.exemplo-pub.invalid";
    let mut corpos = Vec::new();
    for (m, caminho) in [
        ("GET", "/"),
        ("GET", "/x?bilhete=segredo-y"),
        ("GET", "/x?token=segredo-z"),
        ("POST", "/x"),
        ("DELETE", "/"),
        ("HEAD", "/"),
    ] {
        let r = pedir_host(amb.porta, m, caminho, host, &[], None, "").await;
        assert_eq!(r.status, 404, "{m} {caminho}");
        assert!(r.h("allow").is_none(), "{m} {caminho}");
        assert!(!texto(&r).contains("segredo"));
        if m != "HEAD" {
            corpos.push(r.corpo);
        }
    }
    assert!(
        corpos.windows(2).all(|w| w[0] == w[1]),
        "404 igual para tudo"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_sessao_grava_uso_no_maximo_uma_vez_por_minuto() {
    let amb = subir().await;
    com_publicado(&amb).await;
    let ck = sessao_ana(&amb, "h4").await;
    let pool = amb.nucleo.c4.nucleo();
    let uso = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT ultimo_uso_em FROM apps_sessoes \
              WHERE tipo_alvo = 'publicado' AND alvo_slug = ?1 AND revogada_em IS NULL",
        )
        .bind(SLUG)
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let recuar = |s: i64| async move {
        sqlx::query(
            "UPDATE apps_sessoes SET ultimo_uso_em = ultimo_uso_em - ?1 \
              WHERE tipo_alvo = 'publicado' AND alvo_slug = ?2",
        )
        .bind(s)
        .bind(SLUG)
        .execute(pool)
        .await
        .unwrap();
    };
    // Dentro da janela: pedidos não gravam.
    recuar(30).await;
    let antes = uso().await;
    for _ in 0..5 {
        let r = get(&amb, "/css/a.css", &[par("Cookie", &ck)]).await;
        assert_eq!(r.status, 200);
    }
    assert_eq!(uso().await, antes, "sem escrita por pedido");
    // Passada a janela: um toque, e os seguintes não gravam de novo.
    recuar(60).await;
    let velho = uso().await;
    let r = get(&amb, "/css/a.css", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200);
    let tocado = uso().await;
    assert!(tocado > velho, "tocou depois da janela");
    let r = get(&amb, "/css/a.css", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200);
    assert_eq!(uso().await, tocado);
}

/// : com portal, apps e publicados irmãos no mesmo eTLD+1 (`mesmo_site_aceito`), a página
/// do publicado mantém a CSP de conteúdo (`frame-ancestors 'none'`, nada do portal) e a moldura.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i_mesmo_site_mantem_a_csp_de_conteudo_sem_o_portal() {
    let amb = subir().await;
    com_publicado(&amb).await;
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo-pub.invalid".to_owned(),
                dominio_apps: "apps.exemplo-pub.invalid".to_owned(),
                dominio_publicados: Some(DOMINIO_PUB.to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-e1-ms".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: true,
                host_hospedagem: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("hospedagem irmã");
    servico::c4_ponte::invalidar_dominios();
    expor(&amb, "senha", None, true).await;

    let r = pedir_host(
        amb.porta,
        "POST",
        "/_nucleo/pub-senha",
        HOST,
        &[
            par("Origin", ORIGEM_HOST),
            par("Sec-Fetch-Site", "same-origin"),
        ],
        Some(FORM),
        &format!("senha={SENHA}"),
    )
    .await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    let ck = biscoito(&r, "__Host-pub_relatorio=").unwrap();
    let r = get(&amb, "/", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    confere_moldura(&r);
    let csp = r.h("content-security-policy").unwrap();
    assert_eq!(
        csp,
        nucleo_subir::c4::mcp_e_range::CSP_PREVIA_ISOLADA,
        "{csp}"
    );
    assert!(!csp.contains("portal."), "{csp}");
    assert!(!csp.contains("exemplo-pub.invalid"), "{csp}");
}

// ------------------------------------------------------------ j. hospedagem por caminho

const HOST_CAMINHO: &str = "app.exemplo-app.invalid";

/// Troca a hospedagem para o modo caminho (`https://app.exemplo-app.invalid/<nome>/`).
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
                etag: "hc-e1-caminho".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: Some(HOST_CAMINHO.to_owned()),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("hospedagem por caminho");
    servico::c4_ponte::invalidar_dominios();
}

async fn no_caminho(amb: &Ambiente, metodo: &str, caminho: &str) -> Resp {
    pedir_host(amb.porta, metodo, caminho, HOST_CAMINHO, &[], None, "").await
}

/// : publicado `foto` público pelo host por caminho: `/relatorio/` serve a cópia com a URI
/// sem o prefixo e a moldura do host isolado; `/relatorio` → `308`; raiz → `302` ao portal;
/// nome desconhecido ou reservado → `404`; caminho torto → `400`; nada do portal; o host de
/// subdomínio antigo deixa de ser atendido (`421`); `time` responde `501` até a sessão por caminho.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn j_publicado_publico_pelo_caminho() {
    let amb = subir().await;
    com_publicado(&amb).await;
    expor(&amb, "publico", None, true).await;
    hospedagem_por_caminho(&amb).await;

    // Conteúdo, com o prefixo tirado antes do servidor estático.
    let r = no_caminho(&amb, "GET", "/relatorio/").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    confere_moldura(&r);
    let r = no_caminho(&amb, "GET", "/relatorio/css/a.css").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), "p{color:red}");
    // Cookie do portal ou de outro nome não muda nada nem é emitido.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/relatorio/",
        HOST_CAMINHO,
        &[par(
            "Cookie",
            "__Host-motor_web=lixo; __Secure-pub_outro=lixo",
        )],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.h("set-cookie").is_none());

    // Sem a barra: 308 para a pasta, com a query.
    let r = no_caminho(&amb, "GET", "/relatorio").await;
    assert_eq!(r.status, 308, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("/relatorio/"));
    let r = no_caminho(&amb, "GET", "/relatorio?x=1").await;
    assert_eq!(r.status, 308);
    assert_eq!(r.h("location"), Some("/relatorio/?x=1"));
    // Raiz: 302 ao portal.
    let r = no_caminho(&amb, "GET", "/").await;
    assert_eq!(r.status, 302, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("https://portal.exemplo.invalid/"));
    assert!(r.h("set-cookie").is_none());

    // Nome desconhecido ou reservado, e as rotas do portal: 404 isolado, sem nada do portal.
    for caminho in [
        "/nada/",
        "/nada",
        "/saude",
        "/api/v1/apps",
        "/api/v1/sessao-web/atual",
        "/api/orq/estado",
        "/api/orq/webhooks/fontes",
        "/_nucleo/tema.css",
        "/_nucleo/entrar",
        "/_corppane/x",
        "/.well-known/security.txt",
        "/favicon.ico",
        "/robots.txt",
        "/v1/fluxo",
    ] {
        let r = no_caminho(&amb, "GET", caminho).await;
        assert_eq!(r.status, 404, "{caminho}: {}", texto(&r));
        let t = texto(&r).to_ascii_lowercase();
        assert!(
            !t.contains("<html") && !t.contains("\"ok\":true"),
            "{caminho}: {t}"
        );
        assert!(r.h("set-cookie").is_none(), "{caminho}");
    }
    // Mutação no host por caminho nunca chega a rota do portal.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        HOST_CAMINHO,
        &[par("Origin", "https://app.exemplo-app.invalid"), acao()],
        Some("application/json"),
        "{}",
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    // Caminho torto: 400, sem tocar no disco.
    for torto in [
        "/relatorio/../x",
        "/relatorio/%2e%2e/fora.txt",
        "/relatorio/%2E%2E/fora.txt",
        "/relatorio%2Fcss/a.css",
        "/relatorio/css%2fa.css",
        "//relatorio/",
        "/relatorio//css/a.css",
        "/relatorio/./index.html",
        "/Relatorio/",
        "/RELATORIO",
        "/relatorio/%5c..%5cfora.txt",
    ] {
        let r = no_caminho(&amb, "GET", torto).await;
        assert_eq!(r.status, 400, "{torto}: {}", texto(&r));
        assert_eq!(r.codigo(), "pedido.caminho_invalido", "{torto}");
    }

    // O host de subdomínio deixa de existir neste modo.
    let r = get(&amb, "/", &[]).await;
    assert_eq!(r.status, 421, "{}", texto(&r));

    // `senha` recém-gravado com a aprovação anterior: o gatilho `trg_publicados_invalida_aprovacao`
    // anula a liberação, e o publicado vale como `time` pendente: sem sessão, `303` ao lançador.
    expor(&amb, "senha", None, true).await;
    let r = no_caminho(&amb, "GET", "/relatorio/").await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(
        r.h("location"),
        Some("https://portal.exemplo.invalid/publicados/relatorio/abrir")
    );
    // `senha` liberado de novo (aprovação nova = config nova): a página de senha ainda não existe
    // no caminho, `501` explícito.
    reaprovar(&amb, HEX_REAPROVADO).await;
    let r = no_caminho(&amb, "GET", "/relatorio/").await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(r.codigo(), "hospedagem.caminho_sessao_pendente");
    assert!(r.h("set-cookie").is_none());
    // `time` sem sessão: 303 ao lançador do portal.
    expor(&amb, "time", None, true).await;
    let r = no_caminho(&amb, "GET", "/relatorio/").await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(
        r.h("location"),
        Some("https://portal.exemplo.invalid/publicados/relatorio/abrir")
    );
}

async fn bilhete_pub_caminho(amb: &Ambiente, slug: &str, chave: &str) -> Value {
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/publicados/{slug}/bilhete"),
        &[bearer(TOK_ANA), origem(), acao(), idem(chave)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    r.json()
}

async fn entrar_caminho(amb: &Ambiente, nome: &str, origin: &str, bilhete: &str) -> Resp {
    pedir_host(
        amb.porta,
        "POST",
        &format!("/{nome}/_nucleo/entrar"),
        HOST_CAMINHO,
        &[par("Origin", origin)],
        Some(FORM),
        &format!("bilhete={bilhete}"),
    )
    .await
}

///  etapa 2: sessão de publicado pelo caminho. O lançador do portal posta em
/// `https://<host>/<slug>/_nucleo/entrar`; a troca dá `__Secure-pub_<slug>` com
/// `Path=/<slug>/` (sem `Domain`) e `303` para `/<slug>/`; o bilhete é preso ao nome (em outro
/// prefixo, `401` sem gastar) e de uso único; a sessão de A não abre B, nem com o nome de B;
/// `/<nome>/_nucleo/*` fora a troca é `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn j_sessao_de_publicado_pelo_caminho() {
    let amb = subir().await;
    com_publicado(&amb).await;
    // Um segundo publicado `time`, `outro`, na mesma área.
    let r = criar(
        &amb,
        "cria-outro",
        &corpo_foto("outro", "site/index.html", &[]),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    hospedagem_por_caminho(&amb).await;

    // Lançador do portal: form para o caminho do publicado.
    let r = pedir(amb.porta, "GET", "/publicados/relatorio/abrir", &[], None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(
        texto(&r).contains("action=\"https://app.exemplo-app.invalid/relatorio/_nucleo/entrar\""),
        "{}",
        texto(&r)
    );

    // Bilhete: host único e URL da troca sob o prefixo.
    let j = bilhete_pub_caminho(&amb, SLUG, "b1").await;
    assert_eq!(j["host_destino"], HOST_CAMINHO, "{j}");
    assert_eq!(
        j["url_troca"], "https://app.exemplo-app.invalid/relatorio/_nucleo/entrar",
        "{j}"
    );
    let b = j["bilhete"].as_str().unwrap().to_owned();

    // Em outro prefixo: 401, sem gastar; com Origin que não é o portal: 403.
    let r = entrar_caminho(&amb, "outro", ORIGEM_PORTAL, &b).await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    let r = entrar_caminho(&amb, SLUG, "https://app.exemplo-app.invalid", &b).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    // GET da troca: 405; outra rota do núcleo sob o prefixo e nome sem dono: 404.
    let r = no_caminho(&amb, "GET", "/relatorio/_nucleo/entrar").await;
    assert_eq!(r.status, 405, "{}", texto(&r));
    for caminho in [
        "/relatorio/_nucleo/tema.css",
        "/relatorio/_nucleo",
        "/nada/_nucleo/entrar",
    ] {
        let r = no_caminho(&amb, "GET", caminho).await;
        assert_eq!(r.status, 404, "{caminho}: {}", texto(&r));
    }
    let r = entrar_caminho(&amb, "nada", ORIGEM_PORTAL, &b).await;
    assert_eq!(r.status, 404, "{}", texto(&r));

    // A troca certa.
    let t = entrar_caminho(&amb, SLUG, ORIGEM_PORTAL, &b).await;
    assert_eq!(t.status, 303, "{}", texto(&t));
    assert_eq!(t.h("location"), Some("/relatorio/"));
    let set = t.h("set-cookie").unwrap_or_default().to_owned();
    assert!(set.starts_with("__Secure-pub_relatorio="), "{set}");
    for parte in [
        "; HttpOnly",
        "; Secure",
        "; SameSite=Lax",
        "; Path=/relatorio/",
    ] {
        assert!(set.contains(parte), "{parte}: {set}");
    }
    assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
    let ck = set.split(';').next().unwrap().to_owned();
    let sid = ck.trim_start_matches("__Secure-pub_relatorio=").to_owned();
    // Uso único.
    let r = entrar_caminho(&amb, SLUG, ORIGEM_PORTAL, &b).await;
    assert_eq!(r.status, 401, "{}", texto(&r));

    // Com a sessão, abre; sem ela ou com o nome do subdomínio, não.
    let com = |c: String| vec![par("Cookie", &c)];
    let r = pedir_host(
        amb.porta,
        "GET",
        "/relatorio/",
        HOST_CAMINHO,
        &com(ck.clone()),
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    confere_moldura(&r);
    let r = pedir_host(
        amb.porta,
        "GET",
        "/relatorio/",
        HOST_CAMINHO,
        &com(format!("__Host-pub_relatorio={sid}")),
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 303, "{}", texto(&r));

    // A sessão de A não abre B: nem com o nome de A, nem renomeada para B.
    for c in [ck.clone(), format!("__Secure-pub_outro={sid}")] {
        let r = pedir_host(
            amb.porta,
            "GET",
            "/outro/",
            HOST_CAMINHO,
            &com(c.clone()),
            None,
            "",
        )
        .await;
        assert_eq!(r.status, 303, "{c}: {}", texto(&r));
        assert_eq!(
            r.h("location"),
            Some("https://portal.exemplo.invalid/publicados/outro/abrir")
        );
    }
}
