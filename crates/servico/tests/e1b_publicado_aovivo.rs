//! Publicado `aovivo` servido pelo servidor de conteúdo (`c4_estatico.rs`, `C4-27.3`, `C4-29`,
//! `C4-32`, `TC4-16`, `TC4-31`, `TC4-33`): a pasta da área lida a cada pedido, com a mesma
//! moldura da cópia (`foto`).
//!
//! Escritos, **não rodados** nesta fatia (sem cargo na VPS). Plano:
//!
//! - `a_*`: pasta inteira (`["*"]`): `time` com bilhete e sessão; conteúdo lido a cada pedido
//!   (mudar e criar arquivo aparece na hora); moldura do host isolado; `noindex`; nada copiado;
//! - `b_*`: por segmento (`junto`): entrada, arquivo e pasta listados saem, o resto `404`;
//! - `c_*`: caminhos hostis (`..`, `%2e%2e`, `%252e`, `//`, `\`, NUL, `;`, ocultos, trancados,
//!   link para fora e para dentro da pasta, `nucleo-play.json`, `ratoeira-play.json`, `.git`)
//!   dão o mesmo `404`, mesmo com `["*"]`;
//! - `d_*`: `Range` (`206`, `416`), `If-None-Match` (`304`), `If-Range`, `HEAD` num `.mp4`, sem
//!   teto de tamanho (o ao vivo não tem o teto da cópia);
//! - `e_*`: pasta sem barra `308` para `<nome>/`; pasta com barra pede `index.html` (sem ele
//!   `404`, nunca listagem); `.md` vira HTML escapado;
//! - `f_*`: arquivo que o núcleo não lê dá `403 publicado.sem_leitura` com o `chmod g+r`;
//! - `g_*`: `publico` liberado pelo host por caminho (`/<slug>/`), o `308` de pasta relativo ao
//!   prefixo; origem fora da área ou trocada por link depois de criada: `404`;
//! - `h_*`: `PATCH` de `arquivos_permitidos` muda o alcance na hora; `*` misturado é `400`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use i2_comum::{
    Ambiente, DOMINIO_APPS, ORIGEM_PORTAL, Resp, TOK_ANA, acao, bearer, origem, pedir, subir,
    subir_com,
};
use nucleo_subir::c4::repositorio::EntradaHospedagemConfig;
use serde_json::{Value, json};
use servico::config::AreaConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const SLUG: &str = "vivo";
const HOST: &str = "vivo.pub.exemplo-pub.invalid";
const HOST_CAMINHO: &str = "app.exemplo-app.invalid";
const FORM: &str = "application/x-www-form-urlencoded";
const HEX_APROVADO: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
const INDEX: &str = "<!DOCTYPE html><p>ao-vivo-um</p>";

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
    ("Idempotency-Key", format!("e1b-{n}-0123456789"))
}

async fn get(amb: &Ambiente, caminho: &str, cab: &[(&str, String)]) -> Resp {
    pedir_host(amb.porta, "GET", caminho, HOST, cab, None, "").await
}

// ------------------------------------------------------------ preparo

async fn hospedagem(amb: &Ambiente, host_caminho: Option<&str>) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: if host_caminho.is_some() {
                    String::new()
                } else {
                    DOMINIO_APPS.to_owned()
                },
                dominio_publicados: if host_caminho.is_some() {
                    None
                } else {
                    Some(DOMINIO_PUB.to_owned())
                },
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: format!("hc-e1b-{}", host_caminho.is_some()),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: host_caminho.map(str::to_owned),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
    servico::c4_ponte::invalidar_dominios();
}

fn escrever(caminho: &std::path::Path, conteudo: &[u8]) {
    std::fs::create_dir_all(caminho.parent().unwrap()).unwrap();
    std::fs::write(caminho, conteudo).unwrap();
}

/// `pub/site/` na área `trabalho` (C4-27.3: o ao vivo exige subpasta, `origem_rel` com `/`): o que sai e o que nunca pode sair.
fn origem_site(amb: &Ambiente) {
    let r = &amb.raiz_trabalho;
    escrever(&r.join("pub/site/index.html"), INDEX.as_bytes());
    escrever(&r.join("pub/site/css/a.css"), b"p{color:red}");
    escrever(&r.join("pub/site/css/.oculta/x.css"), b"oculto");
    escrever(&r.join("pub/site/css/.env"), b"SEGREDO=1");
    escrever(&r.join("pub/site/midia/v.mp4"), &[7u8; 1000]);
    escrever(&r.join("pub/site/docs/index.html"), b"<p>docs</p>");
    escrever(&r.join("pub/site/vazia/nada.txt"), b"nada");
    escrever(&r.join("pub/site/dados.xml"), b"<x/>");
    escrever(&r.join("pub/site/fonte.ttf"), b"ttf");
    escrever(
        &r.join("pub/site/leia.md"),
        b"# T\xc3\xadtulo\n\n<script>alert(1)</script>\n",
    );
    escrever(&r.join("pub/site/.env"), b"SEGREDO=2");
    escrever(&r.join("pub/site/.git/config"), b"[core]");
    escrever(&r.join("pub/site/chave.key"), b"PRIVADA");
    escrever(&r.join("pub/site/nucleo-play.json"), b"{\"segredo\":1}");
    escrever(&r.join("pub/site/ratoeira-play.json"), b"{\"segredo\":2}");
    escrever(
        &r.join("pub/site/midia/ratoeira-play.json"),
        b"{\"segredo\":3}",
    );
    escrever(&r.join("fora.txt"), b"fora-da-pasta");
    escrever(&r.join("pub/fora.txt"), b"fora-da-pasta");
    std::os::unix::fs::symlink("/etc/passwd", r.join("pub/site/link")).unwrap();
    std::os::unix::fs::symlink("../../../fora.txt", r.join("pub/site/css/link2.css")).unwrap();
    std::os::unix::fs::symlink("index.html", r.join("pub/site/principal-link.html")).unwrap();
    std::os::unix::fs::symlink("midia", r.join("pub/site/pasta-link")).unwrap();
}

fn corpo_aovivo(slug: &str, origem_rel: &str, permitidos: &[&str]) -> Value {
    json!({
        "slug": slug,
        "titulo": "Ao vivo",
        "modo": "aovivo",
        "area_id": "trabalho",
        "origem_rel": origem_rel,
        "arquivos_permitidos": permitidos,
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

/// Publicado `vivo` (`time`) sobre `pub/site/` com o alcance dado.
async fn com_aovivo(amb: &Ambiente, permitidos: &[&str]) -> Value {
    hospedagem(amb, None).await;
    origem_site(amb);
    let r = criar(amb, "cria", &corpo_aovivo(SLUG, "pub/site", permitidos)).await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["publicado"]["modo"], "aovivo", "{j}");
    assert!(j.get("foto").is_none(), "ao vivo não copia: {j}");
    j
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
    t.cab
        .get("set-cookie")
        .and_then(|v| {
            v.iter()
                .find(|c| c.starts_with(&format!("__Host-pub_{SLUG}=")))
                .and_then(|c| c.split(';').next())
                .map(str::to_owned)
        })
        .expect("cookie do publicado")
}

async fn expor_publico(amb: &Ambiente) {
    sqlx::query(
        "UPDATE publicados SET visibilidade = 'publico', config_hash_sha256 = ?1, \
         aprovacao_hash_sha256 = ?1, liberado_por = 'adm', liberado_em = ?2 WHERE slug = ?3",
    )
    .bind(HEX_APROVADO)
    .bind(servico::util::agora_unix())
    .bind(SLUG)
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("expor publicado");
    servico::c4_ponte::invalidar_dominios();
}

/// Cabeçalhos do host isolado em toda resposta (`C4-05`, `C4-32.2`, `C4-29.4`).
fn confere_moldura(r: &Resp) {
    let csp = r.h("content-security-policy").unwrap_or_default();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");
    assert_eq!(r.h("x-frame-options"), Some("DENY"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.h("x-robots-tag"), Some("noindex, nofollow"));
    assert_eq!(r.h("referrer-policy"), Some("no-referrer"));
    assert!(r.h("set-cookie").is_none());
    assert!(r.h("content-encoding").is_none());
    assert!(r.h("access-control-allow-origin").is_none());
}

// ------------------------------------------------------------ a. pasta inteira

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pasta_inteira_le_a_cada_pedido_com_a_moldura() {
    let amb = subir().await;
    let j = com_aovivo(&amb, &["*"]).await;
    assert_eq!(j["publicado"]["origem_rel"], "pub/site");
    assert_eq!(j["publicado"]["arquivos_permitidos"], json!(["*"]));
    assert!(
        !amb.srv
            .cfg
            .pasta_dados
            .join("publicados")
            .join(SLUG)
            .exists(),
        "nada copiado"
    );

    // Sem sessão: 303 ao lançador do portal.
    let r = get(&amb, "/", &[]).await;
    assert_eq!(r.status, 303, "{}", texto(&r));
    assert_eq!(
        r.h("location"),
        Some(format!("{ORIGEM_PORTAL}/publicados/{SLUG}/abrir").as_str())
    );

    let ck = sessao_ana(&amb, "a1").await;
    let c = par("Cookie", &ck);
    let r = get(&amb, "/", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    assert_eq!(r.h("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    confere_moldura(&r);
    for (rota, tipo) in [
        ("/index.html", "text/html; charset=utf-8"),
        ("/css/a.css", "text/css; charset=utf-8"),
        ("/midia/v.mp4", "video/mp4"),
        ("/fonte.ttf", "font/ttf"),
        ("/dados.xml", "application/octet-stream"),
    ] {
        let r = get(&amb, rota, std::slice::from_ref(&c)).await;
        assert_eq!(r.status, 200, "{rota}: {}", texto(&r));
        assert_eq!(r.h("content-type"), Some(tipo), "{rota}");
        confere_moldura(&r);
    }

    // Ao vivo: mudar a pasta muda o que sai, sem republicar; arquivo novo aparece na hora.
    std::fs::write(amb.raiz_trabalho.join("pub/site/index.html"), "<p>dois</p>").unwrap();
    let r = get(&amb, "/", std::slice::from_ref(&c)).await;
    assert_eq!(texto(&r), "<p>dois</p>");
    escrever(&amb.raiz_trabalho.join("pub/site/img/novo.png"), b"png");
    let r = get(&amb, "/img/novo.png", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.h("content-type"), Some("image/png"));
    // Apagado some na hora.
    std::fs::remove_file(amb.raiz_trabalho.join("pub/site/img/novo.png")).unwrap();
    let r = get(&amb, "/img/novo.png", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 404);

    // Desligado (estado na linha): 404 mesmo com sessão.
    sqlx::query("UPDATE publicados SET estado = 'desligado' WHERE slug = ?1")
        .bind(SLUG)
        .execute(amb.nucleo.c4.nucleo())
        .await
        .unwrap();
    let r = get(&amb, "/", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ b. por segmento

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b_junto_serve_entrada_arquivo_e_pasta_listados() {
    let amb = subir().await;
    com_aovivo(&amb, &["midia", "fonte.ttf", "docs/index.html"]).await;
    let ck = sessao_ana(&amb, "b1").await;
    let c = par("Cookie", &ck);
    let base = get(&amb, "/nao-existe.html", std::slice::from_ref(&c)).await;
    assert_eq!(base.status, 404);
    for ok in [
        "/",
        "/index.html",
        "/midia/v.mp4",
        "/fonte.ttf",
        "/docs/index.html",
        "/docs/",
    ] {
        let r = get(&amb, ok, std::slice::from_ref(&c)).await;
        assert_eq!(r.status, 200, "{ok}: {}", texto(&r));
    }
    // Fora do alcance: mesmo 404 de quem não existe (existindo ou não no disco).
    for fora in [
        "/css/a.css",
        "/dados.xml",
        "/leia.md",
        "/vazia/nada.txt",
        "/fonte.ttf.bak",
    ] {
        let r = get(&amb, fora, std::slice::from_ref(&c)).await;
        assert_eq!(r.status, 404, "{fora}: {}", texto(&r));
        assert_eq!(r.corpo, base.corpo, "{fora}: sem oráculo");
        confere_moldura(&r);
    }
}

// ------------------------------------------------------------ c. caminhos hostis

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_caminhos_hostis_dao_404_uniforme_mesmo_com_pasta_inteira() {
    let amb = subir().await;
    com_aovivo(&amb, &["*"]).await;
    let ck = sessao_ana(&amb, "c1").await;
    let c = par("Cookie", &ck);
    let base = get(&amb, "/nao-existe.html", std::slice::from_ref(&c)).await;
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
        "/.git/config",
        "/chave.key",
        "/link",
        "/css/link2.css",
        "/principal-link.html",
        "/pasta-link/v.mp4",
        "/nucleo-play.json",
        "/ratoeira-play.json",
        "/RATOEIRA-PLAY.JSON",
        "/midia/ratoeira-play.json",
        "/vazia/",
        "/css/",
    ] {
        let r = get(&amb, ruim, std::slice::from_ref(&c)).await;
        assert_eq!(r.status, 404, "{ruim}: {}", texto(&r));
        assert_eq!(r.corpo, base.corpo, "{ruim}: sem oráculo");
        let t = texto(&r);
        for vazou in [
            "root:",
            "fora-da-pasta",
            "SEGREDO",
            "segredo",
            "PRIVADA",
            "[core]",
        ] {
            assert!(!t.contains(vazou), "{ruim}: {t}");
        }
        assert!(r.h("location").is_none(), "{ruim}: não redireciona");
        confere_moldura(&r);
    }
}

// ------------------------------------------------------------ d. Range

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d_range_etag_e_head_no_mp4_sem_teto() {
    let amb = subir().await;
    com_aovivo(&amb, &["*"]).await;
    let ck = sessao_ana(&amb, "d1").await;
    let c = par("Cookie", &ck);

    let r = get(&amb, "/midia/v.mp4", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo.len(), 1000);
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
    assert_eq!(r.corpo, vec![7u8, 7u8]);
    assert_eq!(r.h("content-range"), Some("bytes 0-1/1000"));
    assert!(r.h("content-encoding").is_none());
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=-10")],
    )
    .await;
    assert_eq!(r.status, 206);
    assert_eq!(r.h("content-range"), Some("bytes 990-999/1000"));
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
        &[c.clone(), par("If-None-Match", &etag)],
    )
    .await;
    assert_eq!(r.status, 304);
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=0-1"), par("If-Range", &etag)],
    )
    .await;
    assert_eq!(r.status, 206);

    // Arquivo mudou: a ETag muda e o If-Range velho devolve o arquivo inteiro.
    std::fs::write(
        amb.raiz_trabalho.join("pub/site/midia/v.mp4"),
        vec![9u8; 1200],
    )
    .unwrap();
    let r = get(
        &amb,
        "/midia/v.mp4",
        &[c.clone(), par("Range", "bytes=0-1"), par("If-Range", &etag)],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo.len(), 1200);

    // Sem o teto de 50 MiB da cópia: arquivo esparso de 60 MiB sai com Range.
    let grande = amb.raiz_trabalho.join("pub/site/midia/grande.mp4");
    let f = std::fs::File::create(&grande).unwrap();
    f.set_len(60 * 1024 * 1024).unwrap();
    drop(f);
    let r = get(
        &amb,
        "/midia/grande.mp4",
        &[c.clone(), par("Range", "bytes=0-1")],
    )
    .await;
    assert_eq!(r.status, 206, "{}", texto(&r));
    assert_eq!(r.h("content-range"), Some("bytes 0-1/62914560"));

    // Só GET/HEAD.
    let r = pedir_host(
        amb.porta,
        "POST",
        "/",
        HOST,
        std::slice::from_ref(&c),
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 405);
    assert_eq!(r.h("allow"), Some("GET, HEAD"));
}

// ------------------------------------------------------------ e. pastas e markdown

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e_pasta_pede_index_e_markdown_escapado() {
    let amb = subir().await;
    com_aovivo(&amb, &["*"]).await;
    let ck = sessao_ana(&amb, "e1").await;
    let c = par("Cookie", &ck);
    // Pasta sem barra: 308 para `<nome>/`, relativo (vale também com prefixo de caminho).
    let r = get(&amb, "/docs", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 308, "{}", texto(&r));
    assert_eq!(r.h("location"), Some("docs/"));
    confere_moldura(&r);
    let r = get(&amb, "/docs/", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200);
    assert_eq!(texto(&r), "<p>docs</p>");
    // Pasta sem `index.html`: 404, nunca listagem.
    let r = get(&amb, "/vazia/", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 404);
    assert!(!texto(&r).contains("nada.txt"));

    let r = get(&amb, "/leia.md", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-type"), Some("text/html; charset=utf-8"));
    let h = texto(&r);
    assert!(h.contains("<h1>Título</h1>"), "{h}");
    assert!(!h.contains("<script>"), "{h}");
    assert!(h.contains("&lt;script&gt;"), "{h}");
}

// ------------------------------------------------------------ f. sem leitura

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f_arquivo_que_o_nucleo_nao_le_da_403_com_o_conserto() {
    let amb = subir().await;
    com_aovivo(&amb, &["*"]).await;
    let ck = sessao_ana(&amb, "f1").await;
    let alvo = amb.raiz_trabalho.join("pub/site/fechado.html");
    escrever(&alvo, b"<p>fechado</p>");
    std::fs::set_permissions(&alvo, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root lê mesmo sem permissão: aí não há o que provar.
    if std::fs::File::open(&alvo).is_ok() {
        eprintln!("rodando com permissão de ler tudo (root?): 403 sem leitura não verificável");
        return;
    }
    let r = get(&amb, "/fechado.html", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "publicado.sem_leitura");
    assert!(texto(&r).contains("chmod g+r"), "{}", texto(&r));
    assert!(!texto(&r).contains("fechado</p>"));
    confere_moldura(&r);
    // Oculto sem leitura continua 404 (o alcance vem antes do disco).
    let oculto = amb.raiz_trabalho.join("pub/site/.fechado");
    escrever(&oculto, b"x");
    std::fs::set_permissions(&oculto, std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = get(&amb, "/.fechado", &[par("Cookie", &ck)]).await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ g. por caminho e origem trocada

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g_publico_pelo_caminho_e_origem_trocada_por_link() {
    // Uma segunda área ativa: a última ativa não arquiva (`trg_areas_ultima_ativa_upd`).
    let amb = subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().unwrap().join("outra");
        std::fs::create_dir_all(&raiz).unwrap();
        cfg.area.push(AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho: raiz,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned()],
        });
    })
    .await;
    com_aovivo(&amb, &["*"]).await;
    expor_publico(&amb).await;
    hospedagem(&amb, Some(HOST_CAMINHO)).await;
    let r = pedir_host(amb.porta, "GET", "/vivo/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(texto(&r), INDEX);
    assert_eq!(r.h("cache-control"), Some("no-cache"));
    let r = pedir_host(
        amb.porta,
        "GET",
        "/vivo/css/a.css",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 200);
    let r = pedir_host(amb.porta, "GET", "/vivo/docs", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 308);
    // Relativo: no navegador, `/vivo/docs` + `docs/` = `/vivo/docs/`.
    assert_eq!(r.h("location"), Some("docs/"));
    let r = pedir_host(amb.porta, "GET", "/vivo/docs/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 200);
    for ruim in ["/vivo/.env", "/vivo/ratoeira-play.json", "/vivo/link"] {
        let r = pedir_host(amb.porta, "GET", ruim, HOST_CAMINHO, &[], None, "").await;
        assert_eq!(r.status, 404, "{ruim}");
    }
    // No modo por caminho, `c4_caminho::rotear` barra `%2e`/fuga antes do `c4_estatico` com 400.
    let r = pedir_host(
        amb.porta,
        "GET",
        "/vivo/%2e%2e/fora.txt",
        HOST_CAMINHO,
        &[],
        None,
        "",
    )
    .await;
    assert_eq!(r.status, 400, "/vivo/%2e%2e/fora.txt");

    // Área arquivada: a página sai do ar na hora (404), e volta quando desarquiva.
    let arquivar = |v: i64| {
        sqlx::query("UPDATE areas SET arquivada = ?1 WHERE id = 'trabalho'")
            .bind(v)
            .execute(amb.nucleo.c4.nucleo())
    };
    arquivar(1).await.expect("arquivar área");
    let r = pedir_host(amb.porta, "GET", "/vivo/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    arquivar(0).await.expect("desarquivar área");
    let r = pedir_host(amb.porta, "GET", "/vivo/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 200, "{}", texto(&r));

    // A pasta de origem trocada por um link (para outra pasta da área) depois de criada:
    // o `openat2` sem seguir link recusa, tudo vira 404.
    let r = &amb.raiz_trabalho;
    escrever(&r.join("outra/index.html"), b"<p>outra</p>");
    std::fs::rename(r.join("pub/site"), r.join("pub/site-velho")).unwrap();
    std::os::unix::fs::symlink(r.join("outra"), r.join("pub/site")).unwrap();
    let r = pedir_host(amb.porta, "GET", "/vivo/", HOST_CAMINHO, &[], None, "").await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert!(!texto(&r).contains("outra"));
}

// ------------------------------------------------------------ h. PATCH do alcance

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h_patch_do_alcance_vale_na_hora() {
    let amb = subir().await;
    let j = com_aovivo(&amb, &["midia"]).await;
    let ck = sessao_ana(&amb, "h1").await;
    let c = par("Cookie", &ck);
    assert_eq!(
        get(&amb, "/css/a.css", std::slice::from_ref(&c))
            .await
            .status,
        404
    );

    let etag = j["publicado"]["etag"].as_str().unwrap().to_owned();
    // `*` misturado com nomes: 400, nada muda.
    let r = pedir(
        amb.porta,
        "PATCH",
        &format!("/api/v1/publicados/{SLUG}"),
        &[bearer(TOK_ANA), origem(), acao(), idem("h2")],
        Some(&json!({ "etag_base": etag, "arquivos_permitidos": ["*", "css"] }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert_eq!(
        get(&amb, "/css/a.css", std::slice::from_ref(&c))
            .await
            .status,
        404
    );

    let r = pedir(
        amb.porta,
        "PATCH",
        &format!("/api/v1/publicados/{SLUG}"),
        &[bearer(TOK_ANA), origem(), acao(), idem("h3")],
        Some(&json!({ "etag_base": etag, "arquivos_permitidos": ["*"] }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["publicado"]["arquivos_permitidos"], json!(["*"]));
    let r = get(&amb, "/css/a.css", std::slice::from_ref(&c)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}
