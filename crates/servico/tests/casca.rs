//! Testes de aceite do Caderno 2 (camada de servidor) contra os executáveis
//! reais `servico` e `motor` com o agente falso: CT-1 a CT-9, CT-12 a
//! CT-14, CT-17 e as medições de servidor do CT-16 (C-33). Os critérios
//! de navegador (Playwright) ficam para a integração do portal.

mod banco;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use banco::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PERMITIDA: &str = "https://tela.exemplo";
const DE_FORA: &str = "https://mal.exemplo";
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";
const PERM_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), display-capture=()";
const SENHA_ANA: &str = "cavalo-correto-bateria";
const SENHA_ADM: &str = "grampo-azul-de-teste-9";

// ------------------------------------------------------------ HTTP cru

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
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
}

fn desfazer_pedacos(mut r: &[u8]) -> Vec<u8> {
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

async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    pedir_em(s, porta, metodo, caminho, cab, corpo).await
}

/// o soquete Unix do proxy da mesa `nome`. Caminho curto no temporário do sistema (o
/// caminho de soquete Unix tem teto de 108 bytes; a pasta de alvo do cargo pode passar dele).
fn soquete_proxy_de(nome: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("orq-{nome}-{}.sock", std::process::id()))
}

/// o trecho de `[cadernos.ip_cliente]` que liga o soquete do proxy da mesa `nome`, com o
/// UID deste processo como o do proxy e `x-real-ip` como cabeçalho.
fn ip_cliente_por_soquete(nome: &str) -> String {
    let uid = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata(env!("CARGO_TARGET_TMPDIR")).unwrap(),
    );
    format!(
        "[cadernos.ip_cliente]\nsoquete_proxy = {:?}\nuids_proxy = [{uid}]\ncabecalho = \"x-real-ip\"\n",
        soquete_proxy_de(nome).display().to_string()
    )
}

/// Como [`pedir`], pelo soquete Unix do proxy da mesa `nome` (o laço nunca é proxy confiável).
async fn pedir_proxy(
    nome: &str,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let s = tokio::net::UnixStream::connect(soquete_proxy_de(nome))
        .await
        .unwrap();
    pedir_em(s, porta, metodo, caminho, cab, corpo).await
}

async fn pedir_em<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let corpo = corpo.unwrap_or_default();
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        corpo.len()
    );
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(60 * S, s.read_to_end(&mut buf))
        .await
        .expect("resposta em 60 s")
        .unwrap();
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
        .is_some_and(|v| v.iter().any(|x| x == "chunked"))
    {
        desfazer_pedacos(resto)
    } else {
        resto.to_vec()
    };
    Resp {
        status,
        cab: cabs,
        corpo,
    }
}

fn gunzip(b: &[u8]) -> Vec<u8> {
    let mut d = flate2::read::GzDecoder::new(b);
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut d, &mut out).unwrap();
    out
}

fn bearer(m: &Mesa, q: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {}", m.token(q)))
}
fn origem(o: &str) -> (&'static str, String) {
    ("Origin", o.to_owned())
}
fn cookie(c: &str) -> (&'static str, String) {
    ("Cookie", c.to_owned())
}

/// S-44: o formato de erro único.
fn erro_unico(r: &Resp, status: u16) {
    assert_eq!(r.status, status, "{r:?} {}", r.texto());
    let j = r.json();
    assert_eq!(j["ok"], false, "{}", r.texto());
    assert!(j["erro"]["codigo"].is_string() && j["erro"]["mensagem"].is_string());
    assert!(
        r.h("content-type")
            .unwrap_or_default()
            .starts_with("application/json")
    );
}

/// C-9 em toda resposta de `/api/*`.
fn cabecalhos_api(r: &Resp, versao: &str) {
    assert_eq!(r.h("cache-control"), Some("no-store"), "{r:?}");
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"), "{r:?}");
    assert_eq!(r.h("x-versao-ativos"), Some(versao), "{r:?}");
}

/// C-8 / PS-C3 em toda página e ativo.
fn cabecalhos_web(r: &Resp) {
    assert_eq!(r.h("content-security-policy"), Some(CSP), "{r:?}");
    let csp = r.h("content-security-policy").unwrap_or_default();
    assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.h("referrer-policy"), Some("same-origin"));
    assert_eq!(r.h("x-frame-options"), Some("DENY"));
    assert_eq!(r.h("cross-origin-opener-policy"), Some("same-origin"));
    assert_eq!(r.h("permissions-policy"), Some(PERM_POLICY));
    // Sem TLS na interface de consumo: sem HSTS.
    assert!(r.h("strict-transport-security").is_none());
}

fn versao_do_html(html: &str) -> String {
    let i = html.find("/ativos/").expect("index cita /ativos/") + "/ativos/".len();
    html[i..i + 16].to_owned()
}

/// Nenhuma referência a `/ativos/` sem a versão logo depois.
fn sem_ativos_sem_versao(texto: &str, v: &str, onde: &str) {
    for (i, _) in texto.match_indices("/ativos/") {
        let resto = &texto[i + "/ativos/".len()..];
        assert!(
            resto.starts_with(&format!("{v}/")),
            "{onde}: referência sem versão: {}",
            &texto[i..(i + 60).min(texto.len())]
        );
    }
}

// ------------------------------------------------------------ SSE cru

struct Sse {
    r: BufReader<TcpStream>,
    status: u16,
    pedacos: bool,
    texto: String,
}

#[derive(Debug, Clone)]
struct EvSse {
    evento: String,
    id: Option<u64>,
    dados: Value,
}

impl Sse {
    async fn abrir(porta: u16, caminho: &str, cab: &[(&str, String)]) -> Sse {
        let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
        let mut req = format!(
            "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAccept: text/event-stream\r\n"
        );
        for (k, v) in cab {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut r = BufReader::new(s);
        let mut primeira = String::new();
        r.read_line(&mut primeira).await.unwrap();
        let status = primeira
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut pedacos = false;
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                break;
            }
            if l.to_ascii_lowercase()
                .starts_with("transfer-encoding: chunked")
            {
                pedacos = true;
            }
        }
        Sse {
            r,
            status,
            pedacos,
            texto: String::new(),
        }
    }

    async fn ler_mais(&mut self) -> bool {
        if self.pedacos {
            let mut tam = String::new();
            if self.r.read_line(&mut tam).await.unwrap_or(0) == 0 {
                return false;
            }
            let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
            if n == 0 {
                return false;
            }
            let mut b = vec![0u8; n + 2];
            if self.r.read_exact(&mut b).await.is_err() {
                return false;
            }
            self.texto.push_str(&String::from_utf8_lossy(&b[..n]));
            true
        } else {
            let mut b = [0u8; 4096];
            match self.r.read(&mut b).await {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    self.texto.push_str(&String::from_utf8_lossy(&b[..n]));
                    true
                }
            }
        }
    }

    /// Próximo evento; `Err(true)` se a conexão fechou, `Err(false)` no prazo.
    async fn proximo(&mut self, prazo: Duration) -> Result<EvSse, bool> {
        let fim = tokio::time::Instant::now() + prazo;
        loop {
            while let Some(i) = self.texto.find("\n\n") {
                let bloco: String = self.texto[..i].to_owned();
                self.texto.drain(..i + 2);
                let (mut evento, mut id, mut dados) = ("message".to_owned(), None, String::new());
                for l in bloco.lines() {
                    if let Some(v) = l.strip_prefix("event:") {
                        evento = v.trim().to_owned();
                    } else if let Some(v) = l.strip_prefix("id:") {
                        let s = v.trim();
                        id = s.strip_prefix("g1:").unwrap_or(s).parse().ok();
                    } else if let Some(v) = l.strip_prefix("data:") {
                        dados.push_str(v.strip_prefix(' ').unwrap_or(v));
                    }
                }
                if !dados.is_empty() {
                    return Ok(EvSse {
                        evento,
                        id,
                        dados: serde_json::from_str(&dados).unwrap_or(Value::Null),
                    });
                }
            }
            match tokio::time::timeout_at(fim, self.ler_mais()).await {
                Ok(true) => {}
                Ok(false) => return Err(true),
                Err(_) => return Err(false),
            }
        }
    }

    async fn ate(&mut self, prazo: Duration, f: impl Fn(&EvSse) -> bool) -> Vec<EvSse> {
        let fim = Instant::now() + prazo;
        let mut v = Vec::new();
        loop {
            let resta = fim.saturating_duration_since(Instant::now());
            let e = self.proximo(resta).await.unwrap_or_else(|f| {
                panic!("fluxo acabou ({f}); lidos {}: {:?}", v.len(), v.last())
            });
            let parar = f(&e);
            v.push(e);
            if parar {
                return v;
            }
        }
    }
}

// ------------------------------------------------------------ contas

/// C-10: contas pelo subcomando, com o servidor parado (trava do redb).
async fn definir_contas(m: &mut Mesa, contas: &[(&str, &str, &str, &str)]) {
    if m.srv.filho.is_some() {
        m.srv.sigterm().await;
    }
    for (pessoa, nome, papel, senha) in contas {
        let mut c = std::process::Command::new(servico_exe());
        c.env("ORQ_TESTE_TOKEN_PESSOA", "1")
            .args(["conta", "definir", "--config"])
            .arg(&m.srv.arquivo_cfg)
            .args([
                "--pessoa",
                pessoa,
                "--nome",
                nome,
                "--papel",
                papel,
                "--senha-stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut f = c.spawn().unwrap();
        {
            use std::io::Write;
            f.stdin
                .as_mut()
                .unwrap()
                .write_all(format!("{senha}\n").as_bytes())
                .unwrap();
        }
        drop(f.stdin.take());
        let s = f.wait_with_output().unwrap();
        assert!(
            s.status.success(),
            "conta definir: {}",
            String::from_utf8_lossy(&s.stderr)
        );
        let saida = format!(
            "{}{}",
            String::from_utf8_lossy(&s.stdout),
            String::from_utf8_lossy(&s.stderr)
        );
        assert!(!saida.contains(senha), "senha na saída do subcomando");
    }
    m.srv.subir().await;
}

async fn entrar(m: &Mesa, pessoa: &str, senha: &str) -> Resp {
    pedir(
        m.srv.porta_api,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(PERMITIDA)],
        Some(&json!({"pessoa": pessoa, "senha": senha}).to_string()),
    )
    .await
}

/// `entrar` como se viesse de `ip`, pelo `x-real-ip` do proxy confiável no soquete Unix da
/// mesa `ct04` (a única que usa; [`ip_cliente_por_soquete`]).
async fn entrar_de(m: &Mesa, pessoa: &str, senha: &str, ip: &str) -> Resp {
    pedir_proxy(
        "ct04",
        m.srv.porta_api,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(PERMITIDA), ("X-Real-IP", ip.to_owned())],
        Some(&json!({"pessoa": pessoa, "senha": senha}).to_string()),
    )
    .await
}

/// `nome=valor` do `Set-Cookie`.
fn par_do_cookie(r: &Resp) -> String {
    r.h("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn estado_bruto(m: &Mesa) -> Vec<u8> {
    let mut out = Vec::new();
    for nome in [
        "bancos/nucleo.db",
        "bancos/nucleo.db-wal",
        "bancos/eventos.db",
        "bancos/eventos.db-wal",
    ] {
        if let Ok(b) = std::fs::read(m.srv.dados.join(nome)) {
            out.extend_from_slice(&b);
        }
    }
    assert!(!out.is_empty(), "nenhum banco SQLite em {:?}", m.srv.dados);
    out
}

fn contem(h: &[u8], agulha: &[u8]) -> bool {
    h.windows(agulha.len()).any(|w| w == agulha)
}

fn hmac_sha256(k: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut chave = [0u8; 64];
    chave[..k.len()].copy_from_slice(k);
    let mut dentro = sha2::Sha256::new();
    dentro.update(chave.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    dentro.update(msg);
    let mut fora = sha2::Sha256::new();
    fora.update(chave.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    fora.update(dentro.finalize());
    fora.finalize().into()
}

fn rfc3339(daqui_s: i64) -> String {
    (time::OffsetDateTime::now_utc() + time::Duration::seconds(daqui_s))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn identidade_proxy(chave: &[u8], pessoa: &str, expira_em: &str) -> String {
    let carga = b64(json!({"pessoa": pessoa, "nome": "Cris", "papel": "usuario", "tipo_ator": "pessoa", "expira_em": expira_em}).to_string().as_bytes());
    let ass = b64(&hmac_sha256(chave, carga.as_bytes()));
    format!("{carga}.{ass}")
}

fn pasta_fora(nome: &str) -> std::path::PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(nome);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rss_kib(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

fn pasta_web() -> std::path::PathBuf {
    raiz().join("crates/servico/web")
}

// ------------------------------------------------------------ CT-1, CT-3, CT-16

/// CT-1 (C-4 a C-6), CT-3 (C-8, C-9; sem a parte do navegador), C-35 e as
/// medições de servidor de C-33 (`GET /` p95, RSS parado, tamanho).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct01_ct03_ativos_cache_compressao_e_cabecalhos() {
    let m = Mesa::nova("ct01", &format!("origens_permitidas = [\"{PERMITIDA}\"]\n")).await;
    let p = m.srv.porta_api;
    let r = pedir(p, "GET", "/", &[], None).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert!(r.h("content-type").unwrap().starts_with("text/html"));
    assert_eq!(r.h("cache-control"), Some("no-cache"));
    let etag = r.h("etag").expect("ETag em /").to_owned();
    cabecalhos_web(&r);
    let html = r.texto();
    let v = versao_do_html(&html);
    assert!(html.contains(&format!("/ativos/{v}/js/main.js")));
    // C-35: sem script nem estilo embutidos na página.
    assert!(!html.contains("<style"));
    assert!(!html.contains(" style="));
    for (i, _) in html.match_indices("<script") {
        let tag = &html[i..i + html[i..].find('>').unwrap()];
        assert!(tag.contains(" src="), "script embutido: {tag}");
    }
    let r304 = pedir(p, "GET", "/", &[("If-None-Match", etag.clone())], None).await;
    assert_eq!(r304.status, 304, "{r304:?}");
    assert!(r304.corpo.is_empty());

    // Ativo versionado: imutável, gzip, ETag, 304.
    let js = format!("/ativos/{v}/js/main.js");
    let claro = pedir(p, "GET", &js, &[], None).await;
    assert_eq!(claro.status, 200);
    assert_eq!(
        claro.h("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert!(
        claro
            .h("content-type")
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(claro.h("content-encoding").is_none());
    cabecalhos_web(&claro);
    let gz = pedir(
        p,
        "GET",
        &js,
        &[("Accept-Encoding", "gzip, br".into())],
        None,
    )
    .await;
    assert_eq!(gz.status, 200);
    assert_eq!(gz.h("content-encoding"), Some("gzip"));
    assert_eq!(gz.h("vary"), Some("Accept-Encoding"));
    assert_eq!(gunzip(&gz.corpo), claro.corpo);
    assert!(gz.corpo.len() < claro.corpo.len());
    let etag_js = claro.h("etag").unwrap().to_owned();
    let r = pedir(p, "GET", &js, &[("If-None-Match", etag_js)], None).await;
    assert_eq!(r.status, 304);
    let etag_gz = gz.h("etag").unwrap().to_owned();
    let r = pedir(
        p,
        "GET",
        &js,
        &[
            ("If-None-Match", etag_gz),
            ("Accept-Encoding", "gzip".into()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 304);
    // CSS e SVG também.
    for (a, t) in [("app.css", "text/css"), ("icone.svg", "image/svg+xml")] {
        let r = pedir(p, "GET", &format!("/ativos/{v}/{a}"), &[], None).await;
        assert_eq!(r.status, 200, "{a}");
        assert!(r.h("content-type").unwrap().starts_with(t));
        cabecalhos_web(&r);
    }
    // Manifesto: no-cache + ETag.
    let r = pedir(p, "GET", "/manifest.webmanifest", &[], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("cache-control"), Some("no-cache"));
    assert!(r.h("etag").is_some());
    assert!(
        r.h("content-type")
            .unwrap()
            .starts_with("application/manifest+json")
    );
    assert!(r.json()["icons"][0]["src"].as_str().unwrap().contains(&v));
    cabecalhos_web(&r);

    // C-6: navegação faz fallback; /api e /ativos não.
    let r = pedir(
        p,
        "GET",
        "/sessoes/s-123",
        &[("Accept", "text/html".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.texto(), html);
    cabecalhos_web(&r);
    let r = pedir(
        p,
        "GET",
        "/api/inexistente",
        &[("Accept", "text/html".into())],
        None,
    )
    .await;
    erro_unico(&r, 404);
    cabecalhos_api(&r, &v);
    let r = pedir(p, "GET", "/api/v1/inexistente", &[bearer(&m, "ana")], None).await;
    erro_unico(&r, 404);
    for a in [
        "/ativos/inexistente",
        &format!("/ativos/{v}/inexistente.js"),
        "/ativos/0000000000000000/js/main.js",
    ] {
        let r = pedir(p, "GET", a, &[("Accept", "text/html".into())], None).await;
        assert_eq!(r.status, 404, "{a}");
        assert!(
            !r.h("content-type").unwrap_or_default().contains("html"),
            "{a}"
        );
        assert!(!r.texto().contains("<html"), "{a}");
    }
    // /saude e /pareamento não caem no HTML.
    let r = pedir(
        p,
        "GET",
        "/pareamento",
        &[("Accept", "text/html".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 404);

    // C-9: /api/v1 com no-store, nosniff e X-Versao-Ativos; gzip no JSON.
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    cabecalhos_api(&r, &v);
    assert_eq!(r.json()["versao_ativos"], v.as_str());
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana"), ("Accept-Encoding", "gzip".into())],
        None,
    )
    .await;
    assert_eq!(r.h("content-encoding"), Some("gzip"));
    let j: Value = serde_json::from_slice(&gunzip(&r.corpo)).unwrap();
    assert_eq!(j["pessoa"], "ana");
    // Caderno 1 intacto (T-14): /v1 sem X-Versao-Ativos, CSP do S-7.
    let r = pedir(p, "GET", "/v1/eu", &[bearer(&m, "ana")], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert!(r.h("x-versao-ativos").is_none());

    // C-35, CT-10 (varredura): nada de montar HTML a partir de texto.
    for e in walk(&pasta_web()) {
        // As fontes `.woff2` são binárias: fora da varredura de texto.
        let Ok(t) = std::fs::read_to_string(&e) else {
            continue;
        };
        for proibido in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "javascript:",
        ] {
            assert!(!t.contains(proibido), "{} usa {proibido}", e.display());
        }
    }

    // C-33: GET / no p95 ≤ 50 ms, ativos iniciais ≤ 150 KiB comprimidos,
    // RSS parado ≤ 80 MiB.
    let mut tempos = Vec::new();
    for _ in 0..200 {
        let t = Instant::now();
        let r = pedir(p, "GET", "/", &[("Accept-Encoding", "gzip".into())], None).await;
        tempos.push(t.elapsed());
        assert_eq!(r.status, 200);
    }
    tempos.sort();
    let p95 = tempos[tempos.len() * 95 / 100];
    // Primeira carga do portal (C-33 em 2 faixas — PS-C4 / PS-G10):
    // Faixa 1: pacote inicial (excluindo `.txt`, `.woff2` e `ativos/*/lazy/`) <= 150 KiB gzip.
    // Faixa 2: cada módulo individual sob `ativos/*/lazy/` <= 60 KiB gzip.
    // Trava estática: nenhum ativo fora de `lazy/` faz `import` estático de `./lazy/...`.
    let mut comprimido = 0usize;
    let mut fontes = 0usize;
    let mut lazy_modulos: Vec<(String, usize)> = Vec::new();
    for e in servico::web::EMBUTIDOS {
        if e.caminho.ends_with(".txt") {
            continue;
        }
        let u = match e.caminho {
            "index.html" => "/".to_owned(),
            "manifest.webmanifest" => "/manifest.webmanifest".to_owned(),
            c => format!("/ativos/{v}/{}", &c["ativos/".len()..]),
        };
        let r = pedir(p, "GET", &u, &[("Accept-Encoding", "gzip".into())], None).await;
        assert_eq!(r.status, 200, "{u}");
        if e.caminho.ends_with(".woff2") {
            fontes += r.corpo.len();
        } else if servico::web::e_modulo_lazy(e.caminho) {
            lazy_modulos.push((e.caminho.to_owned(), r.corpo.len()));
        } else {
            comprimido += r.corpo.len();
            if (e.caminho.ends_with(".js") || e.caminho.ends_with(".mjs"))
                && let Ok(txt) = std::str::from_utf8(e.bytes)
            {
                assert!(
                    !tem_import_estatico_lazy(txt),
                    "C-33/PS-G10: {} faz import estático de ./lazy/",
                    e.caminho
                );
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rss = rss_kib(m.srv.filho.as_ref().unwrap().id().unwrap());
    println!(
        "MEDICAO C-33: GET / p95 = {:.2} ms; pacote inicial comprimido = {} bytes (+ fontes {} bytes; lazy {} módulos); RSS parado = {} KiB",
        p95.as_secs_f64() * 1000.0,
        comprimido,
        fontes,
        lazy_modulos.len(),
        rss
    );
    assert!(p95 <= Duration::from_millis(50), "p95 {p95:?}");
    assert!(
        comprimido <= 150 * 1024,
        "Faixa 1 C-33 acima de 150 KiB: {comprimido} bytes"
    );
    for (nome_mod, tam) in &lazy_modulos {
        assert!(
            *tam <= 60 * 1024,
            "Faixa 2 C-33 módulo lazy {nome_mod} acima de 60 KiB: {tam} bytes"
        );
    }
    // Teto de 80 MiB (C-33) cobrado só em release, que é o que vai pra produção (Leo, 06/12/2026,
    // ): o servidor de debug fica em 92–97 MiB com o mesmo código (61–66 MiB em
    // release). Em debug o número é só impresso acima; o fechamento de cada rodada roda este
    // teste com `--release`. O teste e o servidor saem do mesmo perfil do cargo.
    assert!(rss > 0, "RSS {rss} KiB");
    if cfg!(debug_assertions) {
        println!(
            "MEDICAO C-33: RSS em debug ({rss} KiB) não é cobrado; teto de 80 MiB vale em release"
        );
    } else {
        assert!(rss <= 80 * 1024, "RSS {rss} KiB");
    }
}

/// Detecta `import ... from './lazy/...'`, `export ... from './lazy/...'` ou
/// `import './lazy/...'` estático, inclusive com a lista de nomes em várias linhas
/// (C-B10, R B-6), e deixa passar `import('./lazy/...')` dinâmico. Comentários
/// (`//` e `/* */`) não contam.
fn tem_import_estatico_lazy(src: &str) -> bool {
    // 1) Tira os comentários, mantendo as strings.
    let b = src.as_bytes();
    let mut limpo = String::with_capacity(src.len());
    let mut i = 0;
    let mut aspas: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = aspas {
            limpo.push(c as char);
            if c == b'\\' && i + 1 < b.len() {
                limpo.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if c == q {
                aspas = None;
            }
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if matches!(c, b'\'' | b'"' | b'`') {
            aspas = Some(c);
        }
        limpo.push(c as char);
        i += 1;
    }
    // 2) Procura `from <string>` e `import <string>` (o `import (` dinâmico fica de fora).
    let t = limpo.as_bytes();
    let palavra = |pos: usize, w: &[u8]| {
        t.get(pos..pos + w.len()) == Some(w)
            && (pos == 0
                || !(t[pos - 1].is_ascii_alphanumeric()
                    || t[pos - 1] == b'_'
                    || t[pos - 1] == b'$'
                    || t[pos - 1] == b'.'))
            && t.get(pos + w.len())
                .is_none_or(|n| !(n.is_ascii_alphanumeric() || *n == b'_' || *n == b'$'))
    };
    let string_lazy = |mut pos: usize| {
        while pos < t.len() && t[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let Some(&q) = t.get(pos) else { return false };
        if !matches!(q, b'\'' | b'"' | b'`') {
            return false;
        }
        let fim = t[pos + 1..]
            .iter()
            .position(|x| *x == q)
            .map_or(t.len(), |f| pos + 1 + f);
        String::from_utf8_lossy(&t[pos + 1..fim]).contains("/lazy/")
    };
    for pos in 0..t.len() {
        if palavra(pos, b"from") && string_lazy(pos + 4) {
            return true;
        }
        if palavra(pos, b"import") && string_lazy(pos + 6) {
            return true;
        }
    }
    false
}

fn walk(d: &Path) -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            v.extend(walk(&p));
        } else {
            v.push(p);
        }
    }
    v
}

// ------------------------------------------------------------ CT-2

/// CT-2 (C-7): `--pasta-ativos` serve do disco e recusa todo escape.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct02_pasta_ativos_sem_escape() {
    let mut m = Mesa::nova("ct02", "").await;
    let pasta = pasta_fora("ct02-ativos");
    let segredo = pasta_fora("ct02-segredo");
    std::fs::write(segredo.join("segredo.txt"), "SEGREDO-FORA-DA-PASTA").unwrap();
    std::fs::create_dir_all(pasta.join("ativos")).unwrap();
    for e in walk(&pasta_web()) {
        let rel = e.strip_prefix(pasta_web()).unwrap();
        std::fs::create_dir_all(pasta.join(rel).parent().unwrap()).unwrap();
        std::fs::copy(&e, pasta.join(rel)).unwrap();
    }
    std::fs::write(pasta.join("ativos/js/main.js"), "// do disco: DEV-MARCA\n").unwrap();
    std::fs::write(pasta.join("ativos/.oculto"), "oculto").unwrap();
    std::os::unix::fs::symlink(segredo.join("segredo.txt"), pasta.join("ativos/fuga.txt")).unwrap();
    std::os::unix::fs::symlink(&segredo, pasta.join("ativos/fora")).unwrap();
    std::os::unix::fs::symlink(segredo.join("segredo.txt"), pasta.join("ativos/js/fuga.js"))
        .unwrap();
    m.srv.sigterm().await;
    m.srv.args_extra = vec!["--pasta-ativos".into(), pasta.display().to_string()];
    m.srv.subir().await;
    let p = m.srv.porta_api;
    let html = pedir(p, "GET", "/", &[], None).await;
    assert_eq!(html.status, 200);
    assert_eq!(html.h("cache-control"), Some("no-cache"));
    let v = versao_do_html(&html.texto());
    // Base-3, item 1.5: o caminho versionado vale também do disco; o
    // `index.html` e o manifesto lidos do disco são reescritos na leitura.
    assert_eq!(v, servico::web::VERSAO_ATIVOS);
    sem_ativos_sem_versao(&html.texto(), &v, "index.html do disco");
    let man = pedir(p, "GET", "/manifest.webmanifest", &[], None).await;
    sem_ativos_sem_versao(&man.texto(), &v, "manifesto do disco");
    let r = pedir(p, "GET", &format!("/ativos/{v}/js/main.js"), &[], None).await;
    assert_eq!(r.status, 200);
    assert!(r.texto().contains("DEV-MARCA"), "não veio do disco");
    assert_eq!(r.h("cache-control"), Some("no-cache"), "B-6");
    assert!(r.h("etag").is_some(), "B-6");
    cabecalhos_web(&r);
    let r = pedir(
        p,
        "GET",
        &format!("/ativos/{v}/fontes/geist/geist-latin-wght-normal.woff2"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-type"), Some("font/woff2"));
    for tentativa in [
        "js/fuga.js",
        "js/../../index.html",
        "js/%2e%2e/%2e%2e/index.html",
        "../../../../etc/passwd",
        "../index.html",
        "%2e%2e/%2e%2e/ct02-segredo/segredo.txt",
        "..%2f..%2fct02-segredo%2fsegredo.txt",
        "%2E%2E%5C%2E%2E%5Cetc%5Cpasswd",
        "js/main.js%00.css",
        "%00",
        "fuga.txt",
        "fora/segredo.txt",
        ".oculto",
        "./js/main.js",
        "a//b",
        "%zz",
    ] {
        let r = pedir(p, "GET", &format!("/ativos/{v}/{tentativa}"), &[], None).await;
        assert!(
            r.status == 404 || r.status == 400,
            "{tentativa}: {} {}",
            r.status,
            r.texto()
        );
        assert!(!r.texto().contains("SEGREDO"), "{tentativa}");
        assert!(!r.texto().contains("root:"), "{tentativa}");
    }
    // O escape cru com `..` também não sai pelo HTML da aplicação.
    let r = pedir(
        p,
        "GET",
        "/ativos/../../etc/passwd",
        &[("Accept", "text/html".into())],
        None,
    )
    .await;
    assert!(r.status == 404 || r.status == 400, "{r:?}");
}

// ------------------------------------------------------------ CT-4 a CT-7

/// CT-4 (C-10 a C-13, C-17), CT-5 (C-14), CT-6 (C-15), CT-7 (C-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct04_a_ct07_login_cookie_origem_e_forca_bruta() {
    let fora = pasta_fora("ct04-proxy");
    let chave_proxy = b64(&motor_contrato::identidade::aleatorio::<32>().unwrap());
    let arq = fora.join("proxy.chave");
    std::fs::write(&arq, &chave_proxy).unwrap();
    std::fs::set_permissions(&arq, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    // CT-5: o IP de cada rajada vem do `x-real-ip` do proxy confiável (soquete Unix), para a
    // força bruta não dividir o teto anônimo de `entrar` (Z6, 30 por minuto por IP) com o resto
    // do teste, que fala de 127.0.0.1.
    let extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\n[proxy_confiavel]\nchave = {:?}\n{}",
        arq.display().to_string(),
        ip_cliente_por_soquete("ct04")
    );
    let mut m = Mesa::nova("ct04", &extra).await;
    m.srv.sigterm().await;
    // C-10: senha nunca em argumento; curta, recusada; arquivo aberto, recusado.
    let cfg = m.srv.arquivo_cfg.clone();
    let rodar = |args: &[&str]| {
        std::process::Command::new(servico_exe())
            .env("ORQ_TESTE_TOKEN_PESSOA", "1")
            .args(["conta", "definir", "--config"])
            .arg(&cfg)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let r = rodar(&[
        "--pessoa", "ana", "--nome", "Ana", "--papel", "usuario", "--senha", SENHA_ANA,
    ]);
    assert!(!r.status.success());
    let aberto = fora.join("senha-aberta");
    std::fs::write(&aberto, SENHA_ANA).unwrap();
    std::fs::set_permissions(&aberto, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let r = rodar(&[
        "--pessoa",
        "ana",
        "--nome",
        "Ana",
        "--papel",
        "usuario",
        "--senha-arquivo",
        aberto.to_str().unwrap(),
    ]);
    assert!(!r.status.success(), "arquivo 0644 aceito");
    let curta = fora.join("senha-curta");
    std::fs::write(&curta, "curta\n").unwrap();
    std::fs::set_permissions(&curta, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let r = rodar(&[
        "--pessoa",
        "ana",
        "--nome",
        "Ana",
        "--papel",
        "usuario",
        "--senha-arquivo",
        curta.to_str().unwrap(),
    ]);
    assert!(!r.status.success(), "senha curta aceita");
    // Pelo arquivo 0600 passa.
    let boa = fora.join("senha-boa");
    std::fs::write(&boa, format!("{SENHA_ADM}\n")).unwrap();
    std::fs::set_permissions(&boa, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let r = rodar(&[
        "--pessoa",
        "adm",
        "--nome",
        "Administração",
        "--papel",
        "administrador",
        "--senha-arquivo",
        boa.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    definir_contas(&mut m, &[("ana", "Ana", "usuario", SENHA_ANA)]).await;
    let p = m.srv.porta_api;
    let bruto = estado_bruto(&m);
    assert!(
        !contem(&bruto, SENHA_ANA.as_bytes()),
        "senha em claro no banco"
    );
    assert!(
        !contem(&bruto, SENHA_ADM.as_bytes()),
        "senha em claro no banco"
    );
    assert!(contem(&bruto, b"$argon2id$v=19$m=19456,t=2,p=1$"));

    // CT-5, teto do IP (parte 1): 30 falhas de um IP só dele, já no começo; a parte 2, no fim,
    // espera passar o minuto do teto anônimo (Z6) para provar que quem barra a 31ª é o
    // `Limitador` de 15 min (C-14), e não o teto por minuto.
    const IP_TETO: &str = "198.51.100.20";
    const {
        assert!(
            servico::sessao_web::FALHAS_POR_IP <= servico::sessao_web::ENTRAR_POR_IP_MIN,
            "a rajada tem de caber no minuto do teto anônimo"
        )
    };
    for i in 0..servico::sessao_web::FALHAS_POR_IP {
        erro_unico(
            &entrar_de(&m, &format!("p{i}"), "senha-errada-123", IP_TETO).await,
            401,
        );
    }
    let fim_rajada_ip = Instant::now();

    // C-11: erro único para senha errada e conta inexistente; Argon2id
    // também na inexistente (tempo comparável).
    let t = Instant::now();
    let errada = entrar(&m, "ana", "senha-errada-123").await;
    let t_errada = t.elapsed();
    let t = Instant::now();
    let ninguem = entrar(&m, "zeca", "senha-errada-123").await;
    let t_ninguem = t.elapsed();
    erro_unico(&errada, 401);
    erro_unico(&ninguem, 401);
    assert_eq!(errada.json(), ninguem.json());
    assert!(errada.h("set-cookie").is_none());
    println!("MEDICAO C-11: senha errada {t_errada:?}; conta inexistente {t_ninguem:?}");
    assert!(
        t_ninguem * 3 >= t_errada && t_errada * 3 >= t_ninguem,
        "tempos muito diferentes: {t_errada:?} x {t_ninguem:?}"
    );
    // Tamanho da senha e do corpo.
    let r = entrar(&m, "ana", "curta").await;
    erro_unico(&r, 400);
    let r = entrar(&m, "ana", &"x".repeat(129)).await;
    erro_unico(&r, 400);
    let grande = json!({"pessoa": "ana", "senha": SENHA_ANA, "lixo": "y".repeat(8000)}).to_string();
    let r = pedir(
        p,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(PERMITIDA)],
        Some(&grande),
    )
    .await;
    erro_unico(&r, 413);
    // C-15: entrar exige Origin da lista.
    let corpo = json!({"pessoa": "ana", "senha": SENHA_ANA}).to_string();
    let r = pedir(p, "POST", "/api/v1/sessao-web/entrar", &[], Some(&corpo)).await;
    erro_unico(&r, 403);
    let r = pedir(
        p,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(DE_FORA)],
        Some(&corpo),
    )
    .await;
    erro_unico(&r, 403);

    // Entrada válida.
    let ok = entrar(&m, "ana", SENHA_ANA).await;
    assert_eq!(ok.status, 200, "{}", ok.texto());
    let j = ok.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["pessoa"], "ana");
    assert_eq!(j["nome"], "Ana");
    assert_eq!(j["papel"], "usuario");
    assert_eq!(j["versao_ativos"].as_str().unwrap().len(), 16);
    let sc = ok.h("set-cookie").unwrap().to_owned();
    for attr in ["HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=1209600"] {
        assert!(sc.contains(attr), "{sc}");
    }
    assert!(
        !sc.contains("Secure"),
        "laço local sem TLS: sem Secure ({sc})"
    );
    let c_ana = par_do_cookie(&ok);
    let id = c_ana.split_once('=').unwrap().1.to_owned();
    assert_eq!(id.len(), 43, "256 bits em base64url");
    let bruto = estado_bruto(&m);
    assert!(
        !contem(&bruto, id.as_bytes()),
        "id de sessão em claro no banco"
    );
    let resumo: String = {
        use sha2::Digest;
        sha2::Sha256::digest(id.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert!(contem(&bruto, resumo.as_bytes()), "SHA-256 do id no banco");
    assert!(!m.srv.ler_log().contains(&id));
    assert!(!m.srv.ler_log().contains(SENHA_ANA));

    // C-12: atual por cookie, Bearer e sem credencial.
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[cookie(&c_ana)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["autenticado"], true);
    assert_eq!(j["modo_auth"], "cookie");
    assert_eq!(j["tipo_ator"], "pessoa");
    assert_eq!(j["pessoa"], "ana");
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "robo")],
        None,
    )
    .await;
    assert_eq!(r.json()["modo_auth"], "bearer");
    assert_eq!(r.json()["tipo_ator"], "servico");
    let r = pedir(p, "GET", "/api/v1/sessao-web/atual", &[], None).await;
    erro_unico(&r, 401);
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[cookie(
            "motor_web=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )],
        None,
    )
    .await;
    erro_unico(&r, 401);

    // CT-6: mutação com cookie exige Origin da lista.
    let cod = "/api/v1/nos/pareamento";
    erro_unico(&pedir(p, "POST", cod, &[cookie(&c_ana)], None).await, 403);
    erro_unico(
        &pedir(p, "POST", cod, &[cookie(&c_ana), origem(DE_FORA)], None).await,
        403,
    );
    let r = pedir(p, "POST", cod, &[cookie(&c_ana), origem(PERMITIDA)], None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.json()["comando"].as_str().unwrap().contains("parear"));
    for (met, cam) in [
        ("PATCH", "/api/v1/sessoes/s-x"),
        ("DELETE", "/api/v1/sessoes/s-x/fila/i-1"),
        ("PUT", "/api/v1/nos/no-x/autorizados"),
    ] {
        erro_unico(&pedir(p, met, cam, &[cookie(&c_ana)], None).await, 403);
    }
    // SSE com cookie: Origin, Sec-Fetch-Site ou Referer.
    let sse = |c: Vec<(&'static str, String)>| async move {
        Sse::abrir(p, "/api/v1/fluxo", &c).await.status
    };
    assert_eq!(sse(vec![cookie(&c_ana)]).await, 403);
    assert_eq!(
        sse(vec![
            cookie(&c_ana),
            ("Sec-Fetch-Site", "same-origin".into())
        ])
        .await,
        200
    );
    for site in ["cross-site", "same-site", "none"] {
        assert_eq!(
            sse(vec![cookie(&c_ana), ("Sec-Fetch-Site", site.into())]).await,
            403,
            "{site}"
        );
    }
    assert_eq!(
        sse(vec![
            cookie(&c_ana),
            ("Referer", format!("{PERMITIDA}/sessoes"))
        ])
        .await,
        200
    );
    assert_eq!(
        sse(vec![cookie(&c_ana), ("Referer", format!("{DE_FORA}/"))]).await,
        403
    );
    assert_eq!(sse(vec![cookie(&c_ana), origem(DE_FORA)]).await, 403);
    assert_eq!(sse(vec![cookie(&c_ana), origem(PERMITIDA)]).await, 200);
    let s_sessao = Sse::abrir(p, "/api/v1/sessoes/s-x/fluxo", &[cookie(&c_ana)]).await;
    assert_eq!(s_sessao.status, 403);
    // Bearer: sem Origin passa; com Origin de fora, 403 (também em leitura).
    assert_eq!(sse(vec![bearer(&m, "ana")]).await, 200);
    assert_eq!(sse(vec![bearer(&m, "ana"), origem(DE_FORA)]).await, 403);
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/nos",
            &[bearer(&m, "ana"), origem(DE_FORA)],
            None,
        )
        .await,
        403,
    );
    erro_unico(
        &pedir(p, "POST", cod, &[bearer(&m, "ana"), origem(DE_FORA)], None).await,
        403,
    );
    assert_eq!(
        pedir(p, "POST", cod, &[bearer(&m, "ana")], None)
            .await
            .status,
        200
    );

    // CT-4: sair revoga no banco e derruba o SSE aberto em < 1 s.
    let mut f1 = Sse::abrir(
        p,
        "/api/v1/fluxo",
        &[cookie(&c_ana), ("Sec-Fetch-Site", "same-origin".into())],
    )
    .await;
    assert_eq!(f1.status, 200);
    let mut f2 = Sse::abrir(p, "/api/v1/fluxo", &[cookie(&c_ana), origem(PERMITIDA)]).await;
    assert_eq!(f2.status, 200);
    // Outra sessão da mesma pessoa continua de pé.
    let c_ana2 = par_do_cookie(&entrar(&m, "ana", SENHA_ANA).await);
    let mut f3 = Sse::abrir(p, "/api/v1/fluxo", &[cookie(&c_ana2), origem(PERMITIDA)]).await;
    assert_eq!(f3.status, 200);
    erro_unico(
        &pedir(
            p,
            "POST",
            "/api/v1/sessao-web/sair",
            &[cookie(&c_ana)],
            None,
        )
        .await,
        403,
    );
    let t = Instant::now();
    let r = pedir(
        p,
        "POST",
        "/api/v1/sessao-web/sair",
        &[cookie(&c_ana), origem(PERMITIDA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let sc = r.h("set-cookie").unwrap();
    assert!(
        sc.contains("Max-Age=0") && sc.starts_with("motor_web=;"),
        "{sc}"
    );
    assert_eq!(
        f1.proximo(Duration::from_secs(1)).await.err(),
        Some(true),
        "SSE 1 não caiu"
    );
    assert_eq!(
        f2.proximo(Duration::from_secs(1)).await.err(),
        Some(true),
        "SSE 2 não caiu"
    );
    let queda = t.elapsed();
    println!("MEDICAO C-13: queda dos SSE depois de sair: {queda:?}");
    assert!(queda < Duration::from_secs(1) + Duration::from_millis(200));
    assert_eq!(
        f3.proximo(Duration::from_millis(300)).await.err(),
        Some(false),
        "a outra sessão caiu"
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[cookie(&c_ana)],
            None,
        )
        .await,
        401,
    );
    assert_eq!(sse(vec![cookie(&c_ana), origem(PERMITIDA)]).await, 401);
    assert_eq!(
        pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[cookie(&c_ana2)],
            None
        )
        .await
        .status,
        200
    );

    // CT-7: proxy confiável em loopback.
    let k = chave_proxy.as_bytes();
    let px = |v: String| ("X-Motor-Identidade", v);
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[px(identidade_proxy(k, "cris", &rfc3339(30)))],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["modo_auth"], "proxy");
    assert_eq!(r.json()["pessoa"], "cris");
    assert_eq!(r.json()["tipo_ator"], "pessoa");
    let mut adulterada = identidade_proxy(k, "cris", &rfc3339(30));
    adulterada.push('A');
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[px(adulterada)],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[px(identidade_proxy(k, "cris", &rfc3339(-5)))],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[px(identidade_proxy(k, "cris", &rfc3339(120)))],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/api/v1/sessao-web/atual",
            &[px(identidade_proxy(
                b"outra-chave-de-32-bytes-no-minimo!!",
                "cris",
                &rfc3339(30),
            ))],
            None,
        )
        .await,
        401,
    );

    // CT-5: 6ª falha no par (pessoa, IP) → 429 + Retry-After + auditoria, de um IP só dele.
    const IP_PAR: &str = "198.51.100.10";
    for _ in 0..5 {
        erro_unico(&entrar_de(&m, "bia", "senha-errada-123", IP_PAR).await, 401);
    }
    let r = entrar_de(&m, "bia", "senha-errada-123", IP_PAR).await;
    erro_unico(&r, 429);
    let ra: u64 = r.h("retry-after").expect("Retry-After").parse().unwrap();
    // Acima de 60 s: é a janela de 15 min do `Limitador`, não o teto anônimo por minuto.
    assert!(ra > 60 && ra <= 900, "{ra}");
    // O bloqueio do par vale mesmo com a senha certa de outra pessoa? Não:
    // só o par; a Ana entra.
    assert_eq!(entrar_de(&m, "ana", SENHA_ANA, IP_PAR).await.status, 200);
    // CT-5, teto do IP (parte 2): a 31ª falha no IP, com o minuto do teto anônimo já vencido.
    let falta = (fim_rajada_ip + Duration::from_secs(61)).saturating_duration_since(Instant::now());
    tokio::time::sleep(falta).await;
    let r = entrar_de(&m, "outra", "senha-errada-123", IP_TETO).await;
    erro_unico(&r, 429);
    let ra: u64 = r.h("retry-after").expect("Retry-After").parse().unwrap();
    assert!(ra > 60 && ra <= 900, "teto do IP é o de 15 min: {ra}");
    // Bloqueado por IP: nem a senha certa passa (sem revelar nada).
    erro_unico(&entrar_de(&m, "ana", SENHA_ANA, IP_TETO).await, 429);
    let bruto = estado_bruto(&m);
    assert!(
        contem(&bruto, b"sessao_web.bloqueio"),
        "bloqueio fora da auditoria"
    );
}

// ------------------------------------------------------------ CT-17 (esquema)

/// CT-17 (C-26): `docs/api-v1.schema.json` lista exatamente as rotas do
/// servidor, e cada uma existe de verdade no servidor de pé.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct17_esquema_confere_com_as_rotas() {
    let t = std::fs::read_to_string(raiz().join("docs/api-v1.schema.json")).unwrap();
    let esquema: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(esquema["openapi"].as_str().map(|v| &v[..3]), Some("3.1"));
    let mut doc: Vec<(String, String)> = Vec::new();
    for (caminho, ops) in esquema["paths"].as_object().unwrap() {
        for (metodo, op) in ops.as_object().unwrap() {
            doc.push((metodo.to_ascii_uppercase(), caminho.clone()));
            assert!(
                op["responses"].is_object(),
                "{metodo} {caminho} sem responses"
            );
        }
    }
    doc.sort();
    let mut codigo: Vec<(String, String)> = servico::api_v1::ROTAS
        .iter()
        .map(|(m, c)| ((*m).to_owned(), (*c).to_owned()))
        .collect();
    codigo.sort();
    assert_eq!(doc, codigo, "esquema e rotas divergem");
    // Cada rota responde no servidor real (nunca o 404 de rota desconhecida
    // nem 405).
    // A varredura faz uma mutação por rota (são mais de 280), todas da Ana: com o teto
    // padrão de escritas por pessoa (S-45, 120/min) o filtro responderia 429 antes do
    // roteador a partir da 121ª e a conferência de "rota existe" ficaria vazia nelas.
    let m = Mesa::nova(
        "ct17e",
        &format!(
            "origens_permitidas = [\"{PERMITIDA}\"]\n[limites]\naberturas_por_minuto = 100000\nescritas_por_minuto = 100000\n"
        ),
    )
    .await;
    let p = m.srv.porta_api;
    for (metodo, caminho) in &codigo {
        let concreto = caminho
            .replace("{no}", "no-x")
            .replace("{id}", "par-x")
            .replace("{area}", "area-x")
            .replace("{n}", "1")
            .replace("{sessao}", "s-x")
            .replace("{item}", "i-x")
            .replace("{pedido}", "p-x")
            .replace("{conta_id}", "ct_01teste0000000000")
            .replace("{login_id}", "lg_01teste0000000000")
            .replace("{provedor}", "claude")
            .replace("{aba_id}", "aba-x")
            .replace("{app}", "app-x")
            // I-2·0: marcadores novos das rotas dos cadernos 3 a 7 e 11.
            .replace("{pessoa}", "pessoa-x")
            .replace("{slug}", "slug-x")
            .replace("{nome}", "NOME_X")
            .replace("{ref}", "ref-x")
            .replace("{sha}", "0123456789abcdef0123456789abcdef01234567")
            .replace("{sessao_nav}", "snav-x")
            .replace("{no_id}", "no-x")
            // CADERNO-13 · S2-WIRE: parâmetros das rotas de servidores SSH.
            .replace("{tarefa_id}", "stf_000000000000000000000000")
            .replace("{tunel_id}", "tnl_000000000000000000000000")
            // N3B Subir W-61: conversa do domínio N2 (id numérico).
            .replace("{conversa}", "1")
            .replace("{tid}", "trm_000000000000000000000000");
        // I-2·0: `/api/v1/rede/ao-vivo` também é SSE e não termina em `fluxo`.
        let r = if concreto.ends_with("fluxo") || concreto.ends_with("/ao-vivo") {
            Resp {
                status: Sse::abrir(p, &concreto, &[bearer(&m, "ana")]).await.status,
                cab: HashMap::new(),
                corpo: Vec::new(),
            }
        } else {
            pedir(
                p,
                metodo,
                &concreto,
                &[bearer(&m, "ana"), origem(PERMITIDA)],
                if metodo == "HEAD" || metodo == "GET" {
                    None
                } else {
                    Some("{}")
                },
            )
            .await
        };
        assert_ne!(r.status, 405, "{metodo} {caminho}");
        let rota_desconhecida = r.status == 404
            && !r.corpo.is_empty()
            && r.json()["erro"]["mensagem"] == "Rota desconhecida.";
        assert!(
            !rota_desconhecida,
            "{metodo} {caminho} não existe no servidor"
        );
    }
    // Formatos: os campos `required` do esquema aparecem nas respostas.
    let exigidos = |nome: &str| -> Vec<String> {
        esquema["components"]["schemas"][nome]["required"]
            .as_array()
            .unwrap_or_else(|| panic!("schema {nome}"))
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana")],
        None,
    )
    .await
    .json();
    for k in exigidos("SessaoWebAtual") {
        assert!(r.get(&k).is_some(), "atual sem {k}: {r}");
    }
    let r = pedir(p, "GET", "/api/v1/inexistente", &[bearer(&m, "ana")], None)
        .await
        .json();
    for k in exigidos("Erro") {
        assert!(r.get(&k).is_some(), "erro sem {k}: {r}");
    }
    let r = pedir(
        p,
        "POST",
        "/api/v1/nos/pareamento",
        &[bearer(&m, "ana")],
        None,
    )
    .await
    .json();
    for k in exigidos("CodigoPareamento") {
        assert!(r.get(&k).is_some(), "pareamento sem {k}: {r}");
    }
}

// ------------------------------------------------------------ CT-8, CT-9, CT-12 a CT-14, CT-17

const ROTEIRO_API: &str = r#"
[[passo]]
quando = "crie novo.txt"
acoes = [ { tipo = "editar_arquivo", caminho = "novo.txt", conteudo = "conteúdo X\n" } ]
[[passo]]
quando = "crie outro.txt"
acoes = [ { tipo = "editar_arquivo", caminho = "outro.txt", conteudo = "conteúdo Y\n" } ]
[[passo]]
quando = "lento"
acoes = [ { tipo = "texto", pedacos = 2 }, { tipo = "esperar", ms = 20000 } ]
[[passo]]
acoes = [ { tipo = "texto", pedacos = 3 } ]
"#;

/// Uma página do histórico pela API v1 (C-20).
async fn eventos_v1(m: &Mesa, s: &str, desde: u64) -> Vec<Value> {
    let mut todos = Vec::new();
    let mut d = desde;
    loop {
        let r = pedir(
            m.srv.porta_api,
            "GET",
            &format!("/api/v1/sessoes/{s}/eventos?desde_evento={d}&limite=5000"),
            &[bearer(m, "ana")],
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let j = r.json();
        let l = j["eventos"].as_array().unwrap().clone();
        d = j["ultimo_evento_id"].as_u64().unwrap();
        todos.extend(l);
        if j["mais"] != true {
            return todos;
        }
    }
}

async fn json_api(
    m: &Mesa,
    metodo: &str,
    caminho: &str,
    quem: &str,
    corpo: Option<Value>,
    cab: &[(&str, String)],
) -> (u16, Value) {
    let mut c = vec![bearer(m, quem)];
    c.extend(cab.iter().cloned());
    let corpo = corpo.map(|v| v.to_string());
    let r = pedir(m.srv.porta_api, metodo, caminho, &c, corpo.as_deref()).await;
    (r.status, r.json())
}

/// CT-8, CT-9, CT-12, CT-13, CT-14 e CT-17 na camada API/SSE (sem
/// navegador), contra o motor real e o agente falso.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ct08_ct17_contrato_api_v1_ponta_a_ponta() {
    let mut m = Mesa::nova("ct08", &format!("origens_permitidas = [\"{PERMITIDA}\"]\n")).await;
    m.roteiro(ROTEIRO_API);
    let p = m.srv.porta_api;
    let v = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana")],
        None,
    )
    .await
    .h("x-versao-ativos")
    .unwrap()
    .to_owned();

    // C-18, C-21, S-13: pareamento pela API; aviso só ao criador e ao admin.
    let mut g_ana = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    let mut g_bia = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "bia")]).await;
    let mut g_adm = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "adm")]).await;
    assert_eq!((g_ana.status, g_bia.status, g_adm.status), (200, 200, 200));
    let (st, c) = json_api(&m, "POST", "/api/v1/nos/pareamento", "ana", None, &[]).await;
    assert_eq!(st, 200, "{c}");
    assert!(
        c["comando"]
            .as_str()
            .unwrap()
            .starts_with("motor parear wss://")
    );
    assert!(!c["comando"].as_str().unwrap().contains("curl"));
    let filho = m.parear_motor(c["codigo"].as_str().unwrap());
    let ev = g_ana
        .ate(15 * S, |e| e.evento == "pareamento.aguardando_confirmacao")
        .await;
    let aviso = ev.last().unwrap().dados.clone();
    let id = aviso["dados"]["id"].as_str().unwrap().to_owned();
    let e_adm = g_adm
        .ate(5 * S, |e| e.evento == "pareamento.aguardando_confirmacao")
        .await;
    assert_eq!(e_adm.last().unwrap().dados["dados"]["id"], id.as_str());
    let (_, l) = json_api(&m, "GET", "/api/v1/nos/pareamentos", "ana", None, &[]).await;
    let t = l["pareamentos"][0].clone();
    for k in ["id", "maquina", "usuario", "impressao_digital", "expira_em"] {
        assert!(!t[k].is_null(), "pareamento sem {k}: {t}");
    }
    let (_, l) = json_api(&m, "GET", "/api/v1/nos/pareamentos", "bia", None, &[]).await;
    assert_eq!(l["pareamentos"].as_array().unwrap().len(), 0);
    let (st, _) = json_api(
        &m,
        "POST",
        &format!("/api/v1/nos/pareamentos/{id}/confirmar"),
        "bia",
        Some(json!({"impressao_digital": t["impressao_digital"]})),
        &[],
    )
    .await;
    assert_eq!(st, 403);
    let (st, _) = json_api(
        &m,
        "POST",
        &format!("/api/v1/nos/pareamentos/{id}/confirmar"),
        "ana",
        Some(json!({"impressao_digital": "SHA256:errada"})),
        &[],
    )
    .await;
    assert_eq!(st, 409);
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/nos/pareamentos/{id}/confirmar"),
        "ana",
        Some(json!({"impressao_digital": t["impressao_digital"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let no = r["no"].as_str().unwrap().to_owned();
    m.no = Some(no.clone());
    let saida = tokio::time::timeout(15 * S, filho.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(saida.status.success());
    g_ana
        .ate(5 * S, |e| e.evento == "pareamento.confirmado")
        .await;
    m.subir_motor().await;
    g_ana
        .ate(10 * S, |e| {
            e.evento == "no.conexao" && e.dados["dados"]["estado_conexao"] == "conectado"
        })
        .await;
    g_adm.ate(10 * S, |e| e.evento == "no.conexao").await;
    // A Bia não viu nada de pareamento nem do nó alheio.
    match g_bia.proximo(Duration::from_millis(500)).await {
        Err(false) => {}
        outro => panic!("a Bia recebeu algo: {outro:?}"),
    }

    // C-18, S-22: lista de nós, ultimo_estado, estado e sondar.
    let (_, l) = json_api(&m, "GET", "/api/v1/nos", "ana", None, &[]).await;
    let n = &l["nos"][0];
    for k in [
        "no",
        "maquina",
        "dono",
        "autorizados",
        "estado_conexao",
        "versao_motor",
        "ultimo_sinal_em",
        "ultimo_estado",
    ] {
        assert!(n.get(k).is_some(), "nó sem {k}: {n}");
    }
    assert_eq!(n["estado_conexao"], "conectado");
    let (_, l) = json_api(&m, "GET", "/api/v1/nos", "adm", None, &[]).await;
    assert!(l["nos"][0]["ultimo_estado"].is_null(), "{l}");
    let (_, l) = json_api(&m, "GET", "/api/v1/nos", "bia", None, &[]).await;
    assert_eq!(l["nos"].as_array().unwrap().len(), 0);
    for quem in ["adm", "bia"] {
        let (st, _) = json_api(
            &m,
            "POST",
            &format!("/api/v1/nos/{no}/sondar"),
            quem,
            Some(json!({"agente": "falso"})),
            &[],
        )
        .await;
        assert_eq!(st, 403, "{quem} sondou");
        let (st, _) = json_api(
            &m,
            "GET",
            &format!("/api/v1/nos/{no}/estado"),
            quem,
            None,
            &[],
        )
        .await;
        assert_eq!(st, 403, "{quem} leu o estado");
    }
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/nos/{no}/sondar"),
        "ana",
        Some(json!({"agente": "falso"})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = json_api(
        &m,
        "GET",
        &format!("/api/v1/nos/{no}/estado"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "bia",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 403);
    let (st, r) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (_, l) = json_api(&m, "GET", "/api/v1/nos", "bia", None, &[]).await;
    assert_eq!(
        l["nos"][0]["no"],
        no.as_str(),
        "autorizada passa a ver: {l}"
    );
    let (st, r) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "adm",
        Some(json!({"autorizados": []})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");

    // C-19, C-22, C-25: abrir com Idempotency-Key (repetida devolve a mesma).
    let abrir = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let k1 = [("Idempotency-Key", "abrir-ct08-000000000001".to_owned())];
    let (st, a1) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(abrir.clone()),
        &k1,
    )
    .await;
    assert_eq!(st, 200, "{a1}");
    let s = a1["sessao"].as_str().unwrap().to_owned();
    let (st, a2) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(abrir.clone()),
        &k1,
    )
    .await;
    assert_eq!(st, 200, "{a2}");
    assert_eq!(a2["sessao"], s.as_str(), "mesma chave, mesma sessão");
    // CT-17: serviço não fala como pessoa (S-8).
    let mut com_pessoa = abrir.clone();
    com_pessoa["primeiro_pedido"] = json!({"texto": "oi", "origem": "pessoa"});
    let (st, _) = json_api(&m, "POST", "/api/v1/sessoes", "robo", Some(com_pessoa), &[]).await;
    assert_eq!(st, 403);
    let (st, _) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(json!({"agente": "falso"})),
        &[],
    )
    .await;
    assert_eq!(st, 400, "sem no");

    // C-21: fluxo da sessão com `event: <nome>`.
    let mut fs = Sse::abrir(
        p,
        &format!("/api/v1/sessoes/{s}/fluxo"),
        &[bearer(&m, "ana")],
    )
    .await;
    assert_eq!(fs.status, 200);
    let (st, _) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes/{s}/fluxo"),
        "bia",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 403);
    let k2 = [("Idempotency-Key", "enviar-ct08-000000000001".to_owned())];
    let (st, e1) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "ana",
        Some(json!({"texto": "oi"})),
        &k2,
    )
    .await;
    assert_eq!(st, 200, "{e1}");
    let turno = e1["resultado"]["turno"].as_str().unwrap().to_owned();
    // Duplo clique: mesma chave, sem turno novo (CT-13).
    let (st, e2) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "ana",
        Some(json!({"texto": "oi"})),
        &k2,
    )
    .await;
    assert_eq!(st, 200, "{e2}");
    assert_eq!(e2["resultado"]["turno"], turno.as_str());
    let lidos = fs
        .ate(20 * S, |e| {
            e.evento == "turno.fim" && e.dados["turno"] == turno.as_str()
        })
        .await;
    let nomes: Vec<&str> = lidos.iter().map(|e| e.evento.as_str()).collect();
    assert!(
        nomes.contains(&"sessao.aberta") && nomes.contains(&"mensagem.pedaco"),
        "{nomes:?}"
    );
    for e in &lidos {
        assert_eq!(e.dados["nome"], e.evento.as_str());
        assert_eq!(e.id, e.dados["evento_id"].as_u64());
        for k in [
            "evento_id",
            "no",
            "seq",
            "epoca",
            "nome",
            "sessao",
            "hora",
            "dados",
        ] {
            assert!(e.dados.get(k).is_some(), "evento sem {k}: {:?}", e.dados);
        }
    }
    let inicios = eventos_v1(&m, &s, 0)
        .await
        .iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .count();
    assert_eq!(inicios, 1, "duplo envio criou turno");
    // CT-17: serviço com origem declarada passa; `pessoa`, 403.
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "robo",
        Some(json!({"texto": "do app", "origem": "aplicativo"})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let t_robo = r["resultado"]["turno"].as_str().unwrap().to_owned();
    let (st, _) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "robo",
        Some(json!({"texto": "x", "origem": "pessoa"})),
        &[],
    )
    .await;
    assert_eq!(st, 403);
    let lidos = fs
        .ate(20 * S, |e| {
            e.evento == "turno.fim" && e.dados["turno"] == t_robo.as_str()
        })
        .await;
    let pedido = lidos
        .iter()
        .find(|e| e.evento == "turno.inicio")
        .map(|e| e.dados.clone());
    if let Some(pd) = pedido {
        let txt = pd.to_string();
        assert!(!txt.contains("\"origem\":\"pessoa\""), "{txt}");
    }

    // C-19: listagem com filtros, limite e cursor.
    let (_, b2) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(abrir.clone()),
        &[],
    )
    .await;
    let s2 = b2["sessao"].as_str().unwrap().to_owned();
    let (_, l) = json_api(&m, "GET", "/api/v1/sessoes?agente=falso", "ana", None, &[]).await;
    let ids: Vec<&str> = l["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["sessao"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&s.as_str()) && ids.contains(&s2.as_str()),
        "{l}"
    );
    let item = &l["sessoes"][0];
    for k in [
        "sessao",
        "no",
        "titulo",
        "agente",
        "perfil",
        "pasta",
        "estado",
        "interrompida",
        "modo",
        "modelo",
        "esforco",
        "contexto",
        "itens_na_fila",
        "permissoes_pendentes",
        "criada_em",
        "ultima_atividade",
    ] {
        assert!(item.get(k).is_some(), "item sem {k}: {item}");
    }
    let (_, l) = json_api(&m, "GET", "/api/v1/sessoes?agente=outro", "ana", None, &[]).await;
    assert_eq!(l["sessoes"].as_array().unwrap().len(), 0);
    let (_, l) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes?no={no}&estado=fechada"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(l["sessoes"].as_array().unwrap().len(), 0);
    let (_, p1) = json_api(&m, "GET", "/api/v1/sessoes?limite=1", "ana", None, &[]).await;
    assert_eq!(p1["sessoes"].as_array().unwrap().len(), 1);
    let cur = p1["proximo_cursor"].as_str().expect("cursor").to_owned();
    let (_, p2) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes?limite=1&cursor={cur}"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(p2["sessoes"].as_array().unwrap().len(), 1);
    assert_ne!(p1["sessoes"][0]["sessao"], p2["sessoes"][0]["sessao"]);
    assert!(p2["proximo_cursor"].is_null());
    let (st, _) = json_api(&m, "GET", "/api/v1/sessoes?limite=201", "ana", None, &[]).await;
    assert_eq!(st, 400);
    let (_, l) = json_api(&m, "GET", "/api/v1/sessoes", "bia", None, &[]).await;
    assert_eq!(l["sessoes"].as_array().unwrap().len(), 0);

    // C-20: histórico paginado.
    let todos = eventos_v1(&m, &s, 0).await;
    let (_, pg) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes/{s}/eventos?desde_evento=0&limite=2"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(pg["mais"], true);
    assert_eq!(pg["eventos"].as_array().unwrap().len(), 2);
    assert_eq!(pg["ultimo_evento_id"], todos[1]["evento_id"]);
    let (st, _) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes/{s}/eventos?limite=0"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 400);

    // CT-14 / CM-29: retomada com Last-Event-ID versionado `g1:<seq_global>` sem buraco nem duplicata.
    let corte = todos[todos.len() / 2]["evento_id"].as_u64().unwrap();
    // Cursor sem versão (`42`) devolve `reconectar` com `motivo: "ressincronizar"` (CM-29).
    let mut r_antigo = Sse::abrir(
        p,
        &format!("/api/v1/sessoes/{s}/fluxo"),
        &[bearer(&m, "ana"), ("Last-Event-ID", corte.to_string())],
    )
    .await;
    let ev_rec = r_antigo.proximo(5 * S).await.expect("reconectar");
    assert_eq!(ev_rec.evento, "reconectar");
    assert_eq!(ev_rec.dados["motivo"], "ressincronizar");
    assert!(
        ev_rec.dados["seq_atual"]
            .as_str()
            .is_some_and(|v| v.starts_with("g1:")),
        "{ev_rec:?}"
    );
    let mut rf = Sse::abrir(
        p,
        &format!("/api/v1/sessoes/{s}/fluxo"),
        &[bearer(&m, "ana"), ("Last-Event-ID", format!("g1:{corte}"))],
    )
    .await;
    let ultimo = todos.last().unwrap()["evento_id"].as_u64().unwrap();
    let ret = rf.ate(10 * S, |e| e.id == Some(ultimo)).await;
    let esperados: Vec<u64> = todos
        .iter()
        .filter_map(|e| e["evento_id"].as_u64())
        .filter(|i| *i > corte)
        .collect();
    let recebidos: Vec<u64> = ret.iter().filter_map(|e| e.id).collect();
    assert_eq!(recebidos, esperados);
    let mut rq = Sse::abrir(
        p,
        &format!("/api/v1/sessoes/{s}/fluxo?desde_evento=g1:{corte}"),
        &[bearer(&m, "ana")],
    )
    .await;
    let ret = rq.ate(10 * S, |e| e.id == Some(ultimo)).await;
    assert_eq!(
        ret.iter().filter_map(|e| e.id).collect::<Vec<_>>(),
        esperados
    );

    // C-22: PATCH modo/modelo/esforço.
    let (st, r) = json_api(
        &m,
        "PATCH",
        &format!("/api/v1/sessoes/{s}"),
        "ana",
        Some(json!({"modo": {"classe": "aceita_edicoes"}})),
        &[("Idempotency-Key", "definir-ct08-0000000001".into())],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["modo"]["classe"], "aceita_edicoes");
    let (st, r) = json_api(
        &m,
        "PATCH",
        &format!("/api/v1/sessoes/{s}"),
        "ana",
        Some(json!({"modo": {"classe": "pergunta_sempre"}})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");

    // CT-12: três na fila, editar o 2º, tirar o 3º, parar, soltar.
    let (_, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "ana",
        Some(json!({"texto": "lento 1"})),
        &[],
    )
    .await;
    let t_lento = r["resultado"]["turno"].as_str().unwrap().to_owned();
    fs.ate(10 * S, |e| {
        e.evento == "mensagem.pedaco" && e.dados["turno"] == t_lento.as_str()
    })
    .await;
    for txt in ["fila a", "lento b", "fila c"] {
        let (st, r) = json_api(
            &m,
            "POST",
            &format!("/api/v1/sessoes/{s}/mensagens"),
            "ana",
            Some(json!({"texto": txt})),
            &[],
        )
        .await;
        assert_eq!(st, 200, "{r}");
    }
    let (st, f) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes/{s}/fila"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{f}");
    let itens = f["itens"].as_array().unwrap().clone();
    assert_eq!(itens.len(), 3, "{f}");
    let (_, detalhe) = json_api(&m, "GET", &format!("/api/v1/sessoes/{s}"), "ana", None, &[]).await;
    assert!(detalhe["sessao"].get("ultimo_evento_id").is_some());
    let item2 = itens[1]["item"].as_str().unwrap();
    let item3 = itens[2]["item"].as_str().unwrap();
    let (st, r) = json_api(
        &m,
        "PATCH",
        &format!("/api/v1/sessoes/{s}/fila/{item2}"),
        "ana",
        Some(json!({"texto": "b editado"})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = json_api(
        &m,
        "DELETE",
        &format!("/api/v1/sessoes/{s}/fila/{item3}"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/parar"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    fs.ate(10 * S, |e| {
        e.evento == "turno.fim" && e.dados["turno"] == t_lento.as_str()
    })
    .await;
    let (_, f) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes/{s}/fila"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(f["parada"], true, "{f}");
    assert_eq!(f["itens"].as_array().unwrap().len(), 2, "{f}");
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/fila/soltar"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    // Os dois que ficaram rodam em ordem até o fim.
    let mut fins = 0;
    while fins < 2 {
        let e = fs
            .proximo(30 * S)
            .await
            .expect("turno.fim depois de soltar");
        if e.evento == "turno.fim" {
            fins += 1;
        }
    }
    m.esperar(20 * S, "a fila andar", || {
        let r = m.registro_agente();
        let t = serde_json::to_string(&r).unwrap();
        t.contains("b editado")
    })
    .await;
    let reg = serde_json::to_string(&m.registro_agente()).unwrap();
    let (pa, pb) = (reg.find("fila a").unwrap(), reg.find("b editado").unwrap());
    assert!(pa < pb, "fora de ordem");
    assert!(!reg.contains("fila c"), "o item tirado rodou");
    assert!(!reg.contains("lento b"), "rodou o texto antigo");

    // CT-9: permissão ponta a ponta.
    let mut gp = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    let (_, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        "ana",
        Some(json!({"texto": "crie novo.txt"})),
        &[],
    )
    .await;
    let _t_perm = r["resultado"]["turno"].as_str().unwrap().to_owned();
    gp.ate(20 * S, |e| e.evento == "permissao.pedida").await;
    let (_, l) = json_api(&m, "GET", "/api/v1/permissoes", "ana", None, &[]).await;
    let lista = l["permissoes"].as_array().unwrap().clone();
    assert_eq!(lista.len(), 1, "{l}");
    let pp = lista[0].clone();
    for k in [
        "pedido",
        "sessao",
        "no",
        "turno",
        "chamada",
        "tipo_ferramenta",
        "titulo",
        "conteudo_cru",
        "resumo",
        "caminhos",
        "fora_da_pasta",
        "opcoes",
        "vence_em",
        "sinais_texto",
        "mascarado",
    ] {
        assert!(pp.get(k).is_some(), "permissão sem {k}: {pp}");
    }
    let (_, d) = json_api(&m, "GET", &format!("/api/v1/sessoes/{s}"), "ana", None, &[]).await;
    assert_eq!(
        d["sessao"]["permissoes_pendentes"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "{d}"
    );
    let (_, l) = json_api(&m, "GET", "/api/v1/sessoes", "ana", None, &[]).await;
    let meu = l["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s.as_str())
        .unwrap()
        .clone();
    assert_eq!(meu["permissoes_pendentes"], 1);
    let pedido = pp["pedido"].as_str().unwrap();
    let url = format!("/api/v1/permissoes/{pedido}/responder");
    let base = json!({"sessao": s, "turno": pp["turno"], "opcao": pp["opcoes"][0]["opcao"]});
    // resumo ausente → 400.
    let (st, _) = json_api(&m, "POST", &url, "ana", Some(base.clone()), &[]).await;
    assert_eq!(st, 400);
    // serviço → 403.
    let mut comresumo = base.clone();
    comresumo["resumo"] = pp["resumo"].clone();
    let (st, _) = json_api(&m, "POST", &url, "robo", Some(comresumo.clone()), &[]).await;
    assert_eq!(st, 403);
    // divergente → sem_efeito resumo_diferente (cartão recarrega a projeção).
    let mut divergente = base.clone();
    divergente["resumo"] = json!("hmac-sha256:AAAA");
    let (st, r) = json_api(&m, "POST", &url, "ana", Some(divergente), &[]).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        r,
        json!({"ok": true, "situacao": "sem_efeito", "motivo": "resumo_diferente"})
    );
    // opção inválida → sem_efeito por opção recusada; o pedido segue pendente.
    let mut invalida = comresumo.clone();
    invalida["opcao"] = json!("nao-existe");
    let (st, r) = json_api(&m, "POST", &url, "ana", Some(invalida), &[]).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["situacao"], "sem_efeito", "{r}");
    assert_eq!(r["motivo"], "opcao_invalida", "{r}");
    let (_, l) = json_api(&m, "GET", "/api/v1/permissoes", "ana", None, &[]).await;
    assert_eq!(
        l["permissoes"].as_array().unwrap().len(),
        1,
        "a opção recusada fechou o pedido"
    );
    // aceita.
    let k3 = [("Idempotency-Key", "responder-ct08-00000001".to_owned())];
    let (st, r) = json_api(&m, "POST", &url, "ana", Some(comresumo.clone()), &k3).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["situacao"], "aceita", "{r}");
    gp.ate(20 * S, |e| e.evento == "permissao.encerrada").await;
    // de novo, outra chave → sem_efeito terminal.
    let (st, r) = json_api(&m, "POST", &url, "ana", Some(comresumo), &[]).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["situacao"], "sem_efeito");
    assert_eq!(r["motivo"], "ja_respondida");
    m.esperar(10 * S, "novo.txt", || m.projeto.join("novo.txt").exists())
        .await;
    let (_, l) = json_api(&m, "GET", "/api/v1/permissoes", "ana", None, &[]).await;
    assert_eq!(l["permissoes"].as_array().unwrap().len(), 0);

    // Fechar.
    let (st, r) = json_api(
        &m,
        "POST",
        &format!("/api/v1/sessoes/{s2}/fechar"),
        "ana",
        None,
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    // C-9 em resposta de comando também.
    let r = pedir(p, "GET", "/api/v1/permissoes", &[bearer(&m, "ana")], None).await;
    cabecalhos_api(&r, &v);
}

// ------------------------------------------------------------ Base-2

/// Base-2, itens 2.2, 2.3, 2.4 e 2.6 contra o `servico` real:
/// - C-33: rajada de entradas acima das vagas de Argon2id → excesso `429`
///   (S-44, `Retry-After`), sem acumular derivações (pico de RSS medido);
/// - S-5: `?token=` e `?motor_web=` → `401` mesmo com cookie, `Bearer` ou
///   proxy válidos;
/// - C-13, S-42: fluxos SSE ociosos fechados pelo cliente soltam a tarefa
///   (a vaga do S-45 só volta quando a tarefa sai) e a corrida
///   `sair` × abertura de SSE não deixa fluxo vivo;
/// - C-10/C-11: `servico conta definir` sobre conta existente revoga os
///   cookies anteriores;
/// - C-11: `maxlength="128"` no campo de senha.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base2_semaforo_parametros_sse_e_troca_de_senha() {
    let fora = pasta_fora("base2-proxy");
    let chave_proxy = b64(&motor_contrato::identidade::aleatorio::<32>().unwrap());
    let arq = fora.join("proxy.chave");
    std::fs::write(&arq, &chave_proxy).unwrap();
    std::fs::set_permissions(&arq, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    const FLUXOS: usize = 3;
    let extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\n[proxy_confiavel]\nchave = {:?}\n[limites]\nfluxos_por_pessoa = {FLUXOS}\n{}",
        arq.display().to_string(),
        ip_cliente_por_soquete("base2a")
    );
    let mut m = Mesa::nova("base2a", &extra).await;
    definir_contas(
        &mut m,
        &[
            ("ana", "Ana", "usuario", SENHA_ANA),
            ("bia", "Bia", "usuario", SENHA_ADM),
        ],
    )
    .await;
    let p = m.srv.porta_api;

    // C-11: o campo de senha do formulário aceita até 128 caracteres (o
    // formulário é do portal, montado em `vistas.js`; Base-3, B-8).
    let r = pedir(p, "GET", "/", &[("Accept", "text/html".into())], None).await;
    let v = versao_do_html(&r.texto());
    let vistas = pedir(p, "GET", &format!("/ativos/{v}/js/vistas.js"), &[], None)
        .await
        .texto();
    let campo = vistas
        .lines()
        .find(|l| l.contains("type: 'password'"))
        .expect("campo de senha");
    assert!(
        campo.contains("minlength: String(L.senhaMin), maxlength: String(L.senhaMax)")
            && vistas.contains("senhaMin: 12, senhaMax: 128"),
        "{campo}"
    );

    // S-5 (item 2.4): parâmetro proibido na URL antes de qualquer credencial.
    let ok = entrar(&m, "ana", SENHA_ANA).await;
    assert_eq!(ok.status, 200, "{}", ok.texto());
    let c_ana = par_do_cookie(&ok);
    let k = chave_proxy.as_bytes();
    let credenciais: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("cookie", vec![cookie(&c_ana)]),
        ("bearer", vec![bearer(&m, "ana")]),
        (
            "proxy",
            vec![(
                "X-Motor-Identidade",
                identidade_proxy(k, "cris", &rfc3339(50)),
            )],
        ),
    ];
    for (modo, cab) in &credenciais {
        let r = pedir(p, "GET", "/api/v1/sessoes", cab, None).await;
        assert_eq!(r.status, 200, "{modo} sem parâmetro: {}", r.texto());
        for q in ["token=xyz", "motor_web=xyz", "limite=5&MOTOR_WEB=xyz"] {
            let r = pedir(p, "GET", &format!("/api/v1/sessoes?{q}"), cab, None).await;
            erro_unico(&r, 401);
            assert_eq!(r.json()["erro"]["codigo"], "acesso.nao_autenticado");
        }
    }
    // Fluxo ao vivo também.
    let s = Sse::abrir(
        p,
        "/api/v1/fluxo?motor_web=xyz",
        &[cookie(&c_ana), origem(PERMITIDA)],
    )
    .await;
    assert_eq!(s.status, 401);

    // C-33 (item 2.2): rajada concorrente de 12 entradas (contas
    // inexistentes, Argon2id de enfeite) contra 2 vagas.
    let pid = m.srv.filho.as_ref().unwrap().id().unwrap();
    let rss_antes = rss_kib(pid);
    let parar_amostra = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pico_rss = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(rss_antes));
    let amostra = {
        let (parar, pico) = (parar_amostra.clone(), pico_rss.clone());
        tokio::spawn(async move {
            while !parar.load(std::sync::atomic::Ordering::SeqCst) {
                pico.fetch_max(rss_kib(pid), std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    // 28 entradas realmente concorrentes via tokio::spawn (abaixo do teto de 30/IP)
    // garantem saturação da fila de 2 vagas (ARGON_ESPERA = 200 ms) mesmo em CPUs rápidas.
    // Vêm de um IP só delas (`x-real-ip` do proxy confiável, no soquete Unix): o teto anônimo de `entrar`
    // (Z6, 30 por minuto por IP) não se divide com as entradas da Ana e da Bia logo abaixo.
    let rajada: Vec<_> = (0..28)
        .map(|i| {
            let corpo =
                json!({"pessoa": format!("zeca{i}"), "senha": "senha-errada-123"}).to_string();
            tokio::spawn(async move {
                pedir_proxy(
                    "base2a",
                    p,
                    "POST",
                    "/api/v1/sessao-web/entrar",
                    &[origem(PERMITIDA), ("X-Real-IP", "198.51.100.30".to_owned())],
                    Some(&corpo),
                )
                .await
            })
        })
        .collect();
    let t = Instant::now();
    let mut respostas = Vec::with_capacity(rajada.len());
    for h in rajada {
        respostas.push(h.await.unwrap());
    }
    let duracao = t.elapsed();
    parar_amostra.store(true, std::sync::atomic::Ordering::SeqCst);
    amostra.await.unwrap();
    let mut n401 = 0;
    let mut n429 = 0;
    for r in &respostas {
        match r.status {
            401 => {
                erro_unico(r, 401);
                n401 += 1;
            }
            429 => {
                erro_unico(r, 429);
                assert_eq!(r.json()["erro"]["codigo"], "acesso.taxa_excedida");
                assert_eq!(r.json()["erro"]["pode_repetir"], true);
                let ra: u64 = r.h("retry-after").expect("Retry-After").parse().unwrap();
                assert!(ra >= 1);
                assert!(r.h("set-cookie").is_none());
                n429 += 1;
            }
            outro => panic!("status inesperado na rajada: {outro} {}", r.texto()),
        }
    }
    let pico = pico_rss.load(std::sync::atomic::Ordering::SeqCst);
    println!(
        "MEDICAO C-33 (Argon2id): rajada de 24 entradas em {duracao:?}: {n401} verificadas (401), {n429} recusadas sem derivar (429); RSS {rss_antes} KiB antes, pico {pico} KiB (+{} KiB)",
        pico.saturating_sub(rss_antes)
    );
    assert!(n401 >= 2, "nenhuma verificação passou: {n401}/{n429}");
    assert!(n429 >= 1, "o excesso não foi recusado: {n401}/{n429}");
    // 2 vagas × 19 MiB, com folga para pilhas e buffers; 12 em paralelo
    // seriam 228 MiB.
    assert!(
        pico.saturating_sub(rss_antes) < 80 * 1024,
        "RSS subiu {} KiB",
        pico.saturating_sub(rss_antes)
    );
    // Passada a rajada, a entrada volta a funcionar.
    assert_eq!(entrar(&m, "ana", SENHA_ANA).await.status, 200);

    // C-13, S-42 (item 2.3 i): fluxos ociosos abertos e fechados pelo
    // cliente; a vaga (S-45) só volta quando a tarefa do fluxo sai.
    for caminho in ["/api/v1/fluxo", "/v1/fluxo"] {
        for rodada in 0..4 {
            let mut abertos = Vec::new();
            let t = Instant::now();
            while abertos.len() < FLUXOS {
                let f = Sse::abrir(p, caminho, &[bearer(&m, "bia")]).await;
                match f.status {
                    200 => abertos.push(f),
                    429 if t.elapsed() < Duration::from_secs(2) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    s => panic!(
                        "{caminho} rodada {rodada}: {s} depois de {:?} (tarefa órfã segurando a vaga?)",
                        t.elapsed()
                    ),
                }
            }
            if rodada > 0 {
                println!(
                    "MEDICAO C-13: {caminho} rodada {rodada}: {FLUXOS} vagas de volta em {:?}",
                    t.elapsed()
                );
            }
            let extra = Sse::abrir(p, caminho, &[bearer(&m, "bia")]).await;
            assert_eq!(extra.status, 429, "teto de fluxos por pessoa");
            drop(extra);
            // Fecha sem nenhum evento novo no meio.
            drop(abertos);
        }
    }

    // C-13 (item 2.3 ii): corrida entre `sair` e a abertura do fluxo com
    // o mesmo cookie; nenhum fluxo sobrevive à revogação.
    let mut vivos_401 = 0;
    for _ in 0..12 {
        let c = par_do_cookie(&entrar(&m, "ana", SENHA_ANA).await);
        let cab_sse = vec![cookie(&c), origem(PERMITIDA)];
        let cab_sair = vec![cookie(&c), origem(PERMITIDA)];
        let (mut f, r) = tokio::join!(
            Sse::abrir(p, "/api/v1/fluxo", &cab_sse),
            pedir(p, "POST", "/api/v1/sessao-web/sair", &cab_sair, None)
        );
        assert_eq!(r.status, 200, "{}", r.texto());
        match f.status {
            401 => vivos_401 += 1,
            200 => assert_eq!(
                f.proximo(Duration::from_secs(1)).await.err(),
                Some(true),
                "fluxo sobreviveu a sair"
            ),
            s => panic!("fluxo: {s}"),
        }
        // Depois de sair, nunca abre.
        assert_eq!(Sse::abrir(p, "/api/v1/fluxo", &cab_sse).await.status, 401);
    }
    println!(
        "MEDICAO C-13: corrida sair × fluxo: {vivos_401}/12 recusados com 401, o resto derrubado em < 1 s"
    );

    // C-10 (item 2.6): trocar a senha revoga os cookies anteriores da
    // pessoa (e só dela).
    let c_ana = par_do_cookie(&entrar(&m, "ana", SENHA_ANA).await);
    let c_bia = par_do_cookie(&entrar(&m, "bia", SENHA_ADM).await);
    let atual = |c: String| async move {
        pedir(p, "GET", "/api/v1/sessao-web/atual", &[cookie(&c)], None)
            .await
            .status
    };
    assert_eq!(atual(c_ana.clone()).await, 200);
    let nova = "nova-senha-da-ana-2026";
    definir_contas(&mut m, &[("ana", "Ana", "usuario", nova)]).await;
    let p = m.srv.porta_api;
    let atual = |c: String| async move {
        pedir(p, "GET", "/api/v1/sessao-web/atual", &[cookie(&c)], None)
            .await
            .status
    };
    assert_eq!(atual(c_ana.clone()).await, 401, "cookie anterior à troca");
    assert_eq!(atual(c_bia).await, 200, "a outra pessoa não cai");
    erro_unico(&entrar(&m, "ana", SENHA_ANA).await, 401);
    let r = entrar(&m, "ana", nova).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(atual(par_do_cookie(&r)).await, 200);
    assert!(contem(&estado_bruto(&m), b"sessoes_web_revogadas"));
}

/// M-5 estrito (7ec221f, `api::conferir_pasta_da_area`): a conta comum só abre sessão com a
/// pasta dentro da raiz da área (que tem de existir). A pasta sai da área real da mesa: irmã de
/// `m.projeto`, que o harness (`banco::projeto_na_area_padrao`, 04cea3c) cria dentro da raiz da
/// área padrão (`raiz_areas`/`[[area]]` do `extra`, ou `<dir>/areas`). Devolve a pasta, criada,
/// como texto `'static` (cabe em `json!` dentro de `async move` sem clonar).
fn pasta_na_area(m: &Mesa, nome: &str) -> &'static str {
    let p = m
        .projeto
        .parent()
        .expect("projeto dentro da área")
        .join(nome);
    std::fs::create_dir_all(&p).unwrap();
    Box::leak(p.display().to_string().into_boxed_str())
}

/// Responde ao próximo comando no nó de teste: `recebido` (se tem chave),
/// os eventos (cada um confirmado) e, se `resultado` vier, a `resposta`.
async fn atender_no(
    c: &mut ConexaoDeTeste,
    nome: &str,
    eventos: Vec<Value>,
    resultado: Option<Value>,
) -> Value {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let cmd = loop {
        let m = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if m["tipo"] == "comando" {
            break m;
        }
    };
    assert_eq!(cmd["nome"], nome, "{cmd}");
    if cmd.get("chave").is_some() {
        c.ws.send(Message::text(
            json!({"v": 1, "tipo": "recebido", "id": cmd["id"]}).to_string(),
        ))
        .await
        .unwrap();
    }
    for e in eventos {
        enviar_evento(c, e).await;
    }
    if let Some(r) = resultado {
        responder_no(c, &cmd, r, false).await;
    }
    cmd
}

async fn enviar_evento(c: &mut ConexaoDeTeste, e: Value) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let seq = e["seq"].clone();
    c.ws.send(Message::text(e.to_string())).await.unwrap();
    let conf = ws_receber(&mut c.ws, 5 * S).await.unwrap();
    assert_eq!(conf["ate_seq"], seq, "{conf}");
}

async fn responder_no(c: &mut ConexaoDeTeste, cmd: &Value, resultado: Value, repetida: bool) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let mut r =
        json!({"v": 1, "tipo": "resposta", "id": cmd["id"], "ok": true, "resultado": resultado});
    if repetida {
        r["repetida"] = json!(true);
    }
    c.ws.send(Message::text(r.to_string())).await.unwrap();
}

fn ev_no(seq: u64, nome: &str, sessao: &str, hora: &str, dados: Value) -> Value {
    json!({"v": 1, "tipo": "evento", "seq": seq, "epoca": "ep", "nome": nome, "sessao": sessao, "hora": hora, "dados": dados})
}

/// Base-2, itens 2.5 e 2.6 contra o `servico` real e um nó de teste sobre
/// TLS 1.3:
/// - C-19, W-16: `GET /api/v1/sessoes` em ordem `(ultima_atividade,
///   sessao)` decrescente, com o cursor percorrendo tudo sem repetir nem
///   pular;
/// - C-25, CT-13: `202 Accepted` ao vivo (o nó confirma `recebido` e
///   segura a resposta além de `prazo_comando_s`), acompanhamento pelo
///   fluxo e retentativa com a mesma `Idempotency-Key` sem duplicar o
///   comando (mesma `chave` no nó);
/// - B-4: `no.conexao` com `"estado_conexao": "revogado"` no fluxo global
///   quando o nó revogado cai.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base2_ordem_202_ao_vivo_e_no_revogado() {
    const PRAZO_S: u64 = 2;
    let m = Mesa::nova("base2b", &format!("prazo_comando_s = {PRAZO_S}\n")).await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito");
    let no = n.no.clone();
    let mut global = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(global.status, 200);

    // Três sessões, abertas em A, B, C (horas do nó crescentes).
    let mut seq = 0;
    for (s, hora) in [
        ("s-a", "2026-11-27T08:00:00.000Z"),
        ("s-b", "2026-11-27T08:00:01.000Z"),
        ("s-c", "2026-11-27T08:00:02Z"),
    ] {
        let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p, "modo": {"classe": "pergunta_sempre"}}).to_string();
        let tok = bearer(&m, "ana");
        let abrir =
            tokio::spawn(
                async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo)).await },
            );
        seq += 1;
        let aberta = ev_no(
            seq,
            "sessao.aberta",
            s,
            hora,
            json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
                "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
                "config_pessoal_carregada": false}),
        );
        atender_no(
            &mut c,
            "sessao.abrir",
            vec![aberta],
            Some(json!({"sessao": s, "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
        )
        .await;
        let r = abrir.await.unwrap();
        assert_eq!(r.status, 200, "{}", r.texto());
        assert_eq!(r.json()["sessao"], s);
    }
    let tok_ana = bearer(&m, "ana");
    let lista = |q: String| {
        let tok = tok_ana.clone();
        async move {
            let r = pedir(p, "GET", &format!("/api/v1/sessoes{q}"), &[tok], None).await;
            assert_eq!(r.status, 200, "{}", r.texto());
            r.json()
        }
    };
    let ids = |j: &Value| -> Vec<String> {
        j["sessoes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["sessao"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&lista(String::new()).await), ["s-c", "s-b", "s-a"]);
    // Nova atividade na A (criada antes de todas): passa para o topo.
    seq += 1;
    enviar_evento(
        &mut c,
        ev_no(
            seq,
            "sessao.info",
            "s-a",
            "2026-11-27T08:00:03.500Z",
            json!({"titulo": "A de novo"}),
        ),
    )
    .await;
    let j = lista(String::new()).await;
    assert_eq!(ids(&j), ["s-a", "s-c", "s-b"], "{j}");
    assert_eq!(
        j["sessoes"][0]["ultima_atividade"],
        "2026-11-27T08:00:03.500Z"
    );
    // Cursor: uma por página, tudo na mesma ordem, sem repetir nem pular.
    let mut vistos = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let q = match &cursor {
            None => "?limite=1".to_owned(),
            Some(k) => format!("?limite=1&cursor={k}"),
        };
        let j = lista(q).await;
        vistos.extend(ids(&j));
        match j["proximo_cursor"].as_str() {
            Some(k) => cursor = Some(k.to_owned()),
            None => break,
        }
        assert!(vistos.len() <= 3, "paginação não termina: {vistos:?}");
    }
    assert_eq!(vistos, ["s-a", "s-c", "s-b"]);
    let j = lista("?limite=2".into()).await;
    let k = j["proximo_cursor"].as_str().unwrap().to_owned();
    assert_eq!(ids(&j), ["s-a", "s-c"]);
    assert_eq!(ids(&lista(format!("?limite=2&cursor={k}")).await), ["s-b"]);
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessoes?cursor=lixo",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    erro_unico(&r, 400);

    // C-25, CT-13: 202 ao vivo.
    let mut fs = Sse::abrir(p, "/api/v1/sessoes/s-a/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(fs.status, 200);
    let chave_cli = "mensagem-base2-0000000001";
    let enviar = || {
        let cab = vec![bearer(&m, "ana"), ("Idempotency-Key", chave_cli.to_owned())];
        let corpo = json!({"texto": "oi devagar"}).to_string();
        async move {
            let t = Instant::now();
            let r = pedir(
                p,
                "POST",
                "/api/v1/sessoes/s-a/mensagens",
                &cab,
                Some(&corpo),
            )
            .await;
            (r, t.elapsed())
        }
    };
    let primeiro = tokio::spawn(enviar());
    // O nó confirma `recebido` e não responde.
    let cmd1 = atender_no(&mut c, "sessao.enviar", vec![], None).await;
    let chave_no = cmd1["chave"].as_str().expect("chave").to_owned();
    // Enquanto o prazo corre, o servidor não manda o comando de novo.
    assert!(
        ws_receber(&mut c.ws, Duration::from_millis(1500))
            .await
            .is_none(),
        "comando repetido durante a espera"
    );
    let (r, levou) = primeiro.await.unwrap();
    println!("MEDICAO C-25: 202 depois de {levou:?} (prazo_comando_s = {PRAZO_S})");
    assert_eq!(r.status, 202, "{}", r.texto());
    assert!(levou >= Duration::from_secs(PRAZO_S), "{levou:?}");
    assert_eq!(
        r.json(),
        json!({"ok": true, "em_andamento": true, "chave": chave_no}),
        "formato do C-25"
    );
    cabecalhos_api(&r, r.h("x-versao-ativos").unwrap());
    // Acompanhamento: o turno chega pelo fluxo da sessão.
    seq += 1;
    enviar_evento(
        &mut c,
        ev_no(
            seq,
            "turno.inicio",
            "s-a",
            "2026-11-27T08:00:05.000Z",
            json!({"turno": "t-1", "pedido": {"texto": "oi devagar", "origem": "pessoa"}}),
        ),
    )
    .await;
    let lidos = fs.ate(10 * S, |e| e.evento == "turno.inicio").await;
    assert_eq!(lidos.last().unwrap().dados["sessao"], "s-a");
    // A resposta atrasada do primeiro envio chega e é ignorada.
    responder_no(&mut c, &cmd1, json!({"turno": "t-1"}), false).await;
    // Retentativa com a mesma `Idempotency-Key`: o nó recebe a MESMA
    // chave (deduplica sem rodar de novo) e o cliente fica com o resultado.
    let segundo = tokio::spawn(enviar());
    let cmd2 = atender_no(&mut c, "sessao.enviar", vec![], None).await;
    assert_eq!(
        cmd2["chave"],
        chave_no.as_str(),
        "chave diferente: duplicaria"
    );
    assert_eq!(cmd2["dados"], cmd1["dados"]);
    responder_no(&mut c, &cmd2, json!({"turno": "t-1"}), true).await;
    let (r, _) = segundo.await.unwrap();
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["resultado"]["turno"], "t-1");
    assert_eq!(r.json()["repetida"], true);
    // Nenhum terceiro comando: dois pedidos HTTP, dois envios da mesma chave.
    assert!(
        ws_receber(&mut c.ws, Duration::from_millis(500))
            .await
            .is_none()
    );

    // B-4 (item 2.6): revogado no banco → `no.conexao` `revogado`.
    let r = pedir(
        p,
        "POST",
        &format!("/api/v1/nos/{no}/revogar"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let lidos = global
        .ate(10 * S, |e| {
            e.evento == "no.conexao" && e.dados["dados"]["estado_conexao"] != "conectado"
        })
        .await;
    let e = lidos.last().unwrap();
    assert_eq!(e.dados["dados"]["estado_conexao"], "revogado", "{e:?}");
    assert_eq!(e.dados["dados"]["no"], no.as_str());
    assert!(e.id.is_none(), "aviso sem id (B-4)");
}

// ------------------------------------------------------------ Base-3

/// A árvore `web/` da casca: caminho e SHA-256 de cada arquivo. Gerada, nunca colada à mão:
/// `node scripts/portal-n1b.mjs` (depois de todo merge que mexe em `crates/servico/web/`;
/// `--conferir` só confere).
const PORTAL_N1B: &[(&str, &str)] = &[
    (
        "ativos/app.css",
        "18561f1caa8a464b02d8a495020f22036cd37301f72e1d33a98c2f77f5bece3d",
    ),
    (
        "ativos/css/lazy/apps-palco.css",
        "0e718165b6004346abf8687c02abc742dd8766ef5f15e28157da780f21f5fc64",
    ),
    (
        "ativos/css/lazy/arquivos.css",
        "02f4d98915809ed6d20a1bad7d03ccf5901b30eb39fa970a4c1e3fc89ce243a5",
    ),
    (
        "ativos/css/lazy/browser-cartao.css",
        "af3bb00b30bfc3be3d92ae1dcc27a8fc27809a13315145f7669d9957ae7b23f7",
    ),
    (
        "ativos/css/lazy/caixa-orq.css",
        "0ce0825d8f3eacb77ae0304f3a87ed98524ca3b0713f46192285210c5315b1f1",
    ),
    (
        "ativos/css/lazy/caixa-quadro.css",
        "f4aa279ce95c003d17dd179b35bf8acd2783685b6849c3d4d72c121d756b43e5",
    ),
    (
        "ativos/css/lazy/codigo.css",
        "c238bf838e0fa6cff9173c3a958a11601a0b907f356584ae383e8ebc7f0fd51a",
    ),
    (
        "ativos/css/lazy/colab.css",
        "e7b7970b9c14d12a34ffd2cecc8f92e74e75de01d7b1049e87a6b1dc87113552",
    ),
    (
        "ativos/css/lazy/conexoes.css",
        "0499ce5f34bbe620484c493787fe906aa412809ec12109b516250c830ce4064e",
    ),
    (
        "ativos/css/lazy/config.css",
        "624a5ffe5513f233f028a1084956878d81ef705982979689f29538962b81209d",
    ),
    (
        "ativos/css/lazy/conversa-simples.css",
        "7cfcadf4d98131cf76fba6ceb30efc4e6102f728573213f4aa84c7ab52ff2087",
    ),
    (
        "ativos/css/lazy/divisor-chat.css",
        "6729c5e82f68cd0d315e07f98ee4b9232e6fc2c7bd2c0b29c6614f2475d1aff7",
    ),
    (
        "ativos/css/lazy/ideias.css",
        "a6b9f970afb48dfa56c753a6efae8ddf6909de0722cc6107418ec0cd6327b0a5",
    ),
    (
        "ativos/css/lazy/leitor-md.css",
        "d43dc731ade4e82a3d3e31d9b9b00071294404997c110195a36271d63c5bc60e",
    ),
    (
        "ativos/css/lazy/menuContexto.css",
        "2078c5f165f6085aeb72d0db2ef464fa1bd3e7814171a81efa71719efc733163",
    ),
    (
        "ativos/css/lazy/mesa-chefe.css",
        "d76d265096b08da21253e5d33f1b07b27da4e35af680c6fd9b0192ce5a723a60",
    ),
    (
        "ativos/css/lazy/motion.css",
        "63f7d40dbe98ecbb34fc2bdf73509d1cbcef8becb8bbf84a873c4aa71bf25002",
    ),
    (
        "ativos/css/lazy/n3a-celular.css",
        "6008c647a61de626d8b509a666e7849563bfb782a1f6384b7ff0990e8fee6bdc",
    ),
    (
        "ativos/css/lazy/n3a-conversa-folha.css",
        "b0cec684e2b7fbc73e91fbb16dac40624a462af53867285046749bbddf64299a",
    ),
    (
        "ativos/css/lazy/n3a-eventos-turno.css",
        "848730dee10a8b19858517bce1fadc939cf899ccaf73a0246416a51cd7fd182c",
    ),
    (
        "ativos/css/lazy/n3a-lembrete.css",
        "bae2dae9b07bf10008c1e0c5f473bfef387dea520ba1fc873c2fdb81c4757c2d",
    ),
    (
        "ativos/css/lazy/n3a-mascara-segredo.css",
        "cb8419687d364392b81cae0ca79bb094f010085fd0f2fba7ba42f3e4df614a65",
    ),
    (
        "ativos/css/lazy/n3a-narrador.css",
        "a7831d8acefb1cc547eec5ec6959e00aa75fa257429ecd6c3156b3b6ea7015a3",
    ),
    (
        "ativos/css/lazy/n3a-porti.css",
        "a8a7c96c70b0fae8bc020d29c8aa2646793cc70bb6ffa4c55f3149e02623becc",
    ),
    (
        "ativos/css/lazy/n3a-sessao-filhas.css",
        "0ce55565604ffcfd972b5a703d18c95183645f2a7f30686907e71778df5283d8",
    ),
    (
        "ativos/css/lazy/n3a-ssh-limpar.css",
        "dd65b13811e1e67380066ef10c6fd1e56eb70abe140e31223c4a48aefa4805fd",
    ),
    (
        "ativos/css/lazy/n3a-topo.css",
        "82f480e67c8aa227ab24ff1b4eafa43e1d0b77154461101f2b3da77ec9a50dce",
    ),
    (
        "ativos/css/lazy/n3a-troca-agente.css",
        "f26f478bdba4d51fcde37b2ad189344254b4f515def6fbc5caebcbc399fda043",
    ),
    (
        "ativos/css/lazy/n3a.css",
        "e177f553962c2982d23e1636f8c2322a14a0b87e99503e9e5d76d003a7007b4c",
    ),
    (
        "ativos/css/lazy/n3b-agenda.css",
        "1ea3317a8edaf4197f1143e3858c6ef00f883964c0b60f291578bce146772992",
    ),
    (
        "ativos/css/lazy/n3b-arquivos.css",
        "51120735b5049bd055ef3db4665c048fd729674bf81a53e7c0f4563d784f388b",
    ),
    (
        "ativos/css/lazy/n3b-base.css",
        "34276c641e3b27af051036d85437334a75e3ff8a4b7b76db2733661e4c7da3d9",
    ),
    (
        "ativos/css/lazy/n3b-busca.css",
        "0e41d4721ceecb1a8e7b85535f447726b7cc7bbd264f5bcd79ad88b17ca9c69e",
    ),
    (
        "ativos/css/lazy/n3b-consumo.css",
        "166bbed5a8bc4207f17cc5cef05832636069bec4501bb2ce3626c4e515942d51",
    ),
    (
        "ativos/css/lazy/n3b-equipe.css",
        "751b622d0f04f1470dd3591cfc0f6170a6750b00fd44b7888e0c8bccd339bd06",
    ),
    (
        "ativos/css/lazy/n3b-maquinas.css",
        "146ca1b767a5e626762f408c2400ba906e31675645c9e75e703de7ba074bb3dd",
    ),
    (
        "ativos/css/lazy/n3b-subir.css",
        "cc1f845f7e1ade0e6247f838d950f3328b3c6ac1106d264dbdb0231dcd10564f",
    ),
    (
        "ativos/css/lazy/n4t-computadores.css",
        "0a9fb66fade90a151d67bd8fe472e2a270c9ca1441f10e3c5032d9c9ba5116d0",
    ),
    (
        "ativos/css/lazy/n4t-config-voz.css",
        "7ef48f04995700a24cde7ddf35e64c69bf7a71c404fe34520211f20f834ca38b",
    ),
    (
        "ativos/css/lazy/n4t.css",
        "64d2f6d44bdb5475bad5ddf4258b4afaa3435b0b205d3692188f904198d3b6cc",
    ),
    (
        "ativos/css/lazy/navegador.css",
        "40a6e9d7b4f055be6d59975c9a74b9b9d367412de03c014827d08c9d0786ce5c",
    ),
    (
        "ativos/css/lazy/nuvem-arquivos.css",
        "95c83849bd963e989f4f1c1fd9ea348769adc574357d37e77b5a33a46f31805c",
    ),
    (
        "ativos/css/lazy/paleta-ambar.css",
        "dbeddc48dcc7c64130591dabdd86f75c60ca9b2902ce2f9413e0788c32fe5cbe",
    ),
    (
        "ativos/css/lazy/paleta-contraste.css",
        "fd7f7e5f1575f68af7ff52822f7c973cce844d4e8fc0ca030b6ac5c6c30b2461",
    ),
    (
        "ativos/css/lazy/paleta-lavanda.css",
        "bc36f862061ae41076ae374985322b60b95f75083987d1ebfca531142832a43d",
    ),
    (
        "ativos/css/lazy/paleta-matrix.css",
        "304c65aeb458c67984ed4e1cd2844a80213df25504e4e3a953811093fca0c427",
    ),
    (
        "ativos/css/lazy/paleta-neutro.css",
        "7ea8835eb29adeb27743b0b801ab6c76fb6b6118d5246464b1d29c341201dccb",
    ),
    (
        "ativos/css/lazy/paleta-noturno.css",
        "9143c141a4e86b088bb0783aad57a02fdd216b2ee5180e924bb6da25f6c6c2bf",
    ),
    (
        "ativos/css/lazy/paleta-sepia.css",
        "7a51415548f2bb0b1d66e5652f8c3f3731312eb4244bf70fa68d7433959601cc",
    ),
    (
        "ativos/css/lazy/paleta-solar.css",
        "5538f7f305a5a035d7f91f00b0947b9ae3f243a527e7e464139311a9f9fc8548",
    ),
    (
        "ativos/css/lazy/proxies.css",
        "70a7d37eceb50275aea7f6522a7ee94902ca60f8345a2101a7ff2dd01b6226f8",
    ),
    (
        "ativos/css/lazy/servidores.css",
        "e1cc0da87312d8c483646dd642cbfc88901f4a6d565716767407b4126366dd87",
    ),
    (
        "ativos/css/lazy/simbolos-agentes.css",
        "30db2dee9128a341b5438d2bb13edb08ec4ae9d55077271a9f9cb99b8b034047",
    ),
    (
        "ativos/css/lazy/terminal.css",
        "a3ff66dbaf907d422fc5e72372f35c48dabd2d5e63e8914cbee6916cf527599b",
    ),
    (
        "ativos/css/lazy/visualizador.css",
        "ec07eb2e38cb99c6ba4ee836e6a4bca18a17e45ef9f92988e2d4d706fff04d9c",
    ),
    (
        "ativos/fontes/bricolage-grotesque/OFL.txt",
        "923f4ddf0fd39f9b7794ab0df7332f3d95dc43e8ad7ec2289d6d9e8491177f51",
    ),
    (
        "ativos/fontes/bricolage-grotesque/bricolage-grotesque-latin-wght-normal.woff2",
        "a97804dc9fbe5fc972a08018c5eda4dab7ef2346f64c57e61419d05e6de4ea1c",
    ),
    (
        "ativos/fontes/geist-mono/OFL.txt",
        "cc815ed4fc045f0e991abb10395b7932bd028c6a067deb13316d6002105074e6",
    ),
    (
        "ativos/fontes/geist-mono/geist-mono-latin-wght-normal.woff2",
        "684ad5b531f81d43c1e8c7038262d5db7cdc1f68006e04d6c7769efa8d33c8cc",
    ),
    (
        "ativos/fontes/geist/OFL.txt",
        "71609cbb5c78b5870d712eab73a31d76622635c6ed034ab5cee3b9ecbda8685f",
    ),
    (
        "ativos/fontes/geist/geist-latin-wght-normal.woff2",
        "19f9c92546aa300c312235e3125af1b81394d8db9a4bc4a425cd5b641d2d54e1",
    ),
    (
        "ativos/icone.svg",
        "81a113da80dacae9e9634f15c7edb82af416ddee46333c6ca37f16111ba12603",
    ),
    (
        "ativos/js/abas.js",
        "25acbbcb1ce1025165b3354dee0fcebe847afd521ea2e37f61a02a4158eddcf3",
    ),
    (
        "ativos/js/api.js",
        "53211980d53ac3b8eafd1d674ad63e235ed2c792998f79b20fffc8e53f6c089e",
    ),
    (
        "ativos/js/avatar.js",
        "edbce76c302bd34f27d90aeed7a9d4c3a94a628b3d6d6bba629c0e04e6e89ed5",
    ),
    (
        "ativos/js/caixa.js",
        "097e143d176d848b2e08b5c2a3a98e2e4b89d6f3320284c41ad0e880764637fa",
    ),
    (
        "ativos/js/conversa.js",
        "a9b48db25461eb2ed38d4db3edb503ba7130805b0f5b98813228dcc677b7d68d",
    ),
    (
        "ativos/js/dialogos.js",
        "e1ff5c92590dc7692c18a26f12f20347398c7532fa5d0cf54600ee5351139138",
    ),
    (
        "ativos/js/dom.js",
        "9f23b9e4e77067b8605875c4ef6f4167f8a83d5b0a0d890abe9914ca0dc884bf",
    ),
    (
        "ativos/js/estado.js",
        "62abaa1a282e3518b5fb2cf07372b642c8f5bcb6cfc1046da9907a37115139b7",
    ),
    (
        "ativos/js/lazy/api-lazy.js",
        "150dea42d853bc36f36625525c942efeeb78070c8bb4a73f05a3aada8f8f6a40",
    ),
    (
        "ativos/js/lazy/apps-ext.js",
        "62de96376127022ac7dd8660eedcf1f3ad744626ed34ba023615d4e07d01c82d",
    ),
    (
        "ativos/js/lazy/apps-palco.js",
        "6290fb460e0e1c94bb03c4cf7e3cb56a1b6b89662e0f19e3b8b81c99740f5021",
    ),
    (
        "ativos/js/lazy/areas.js",
        "5b894ca85a22fd583f60265099fbb63e45656aba226592ce62c7c78980b8faaf",
    ),
    (
        "ativos/js/lazy/arquivos-vis.js",
        "b74ca7a94ce5b6288ebb3b6fbc608dcf5e1093448abc18bafbce958387bf97a5",
    ),
    (
        "ativos/js/lazy/arvore-vps.js",
        "9b25d39fe4f8cd36164344f4f03b1214c36614ab1f002fa1ce4e9cb56689fbfe",
    ),
    (
        "ativos/js/lazy/atalhos-folha.js",
        "b3f335e58afdafdd8a2c2ee341f0724be2d6f735da6f516e801a0174686f99dc",
    ),
    (
        "ativos/js/lazy/auto-erro.js",
        "d8c8c6601a7107f8f14ab526db67cb62b96664113955a635d27a88aaa17d3aac",
    ),
    (
        "ativos/js/lazy/browser-cartao.js",
        "50014c6789b6e42298515e37740bdd23ab0595b0040b55c946205c55dda8e1e3",
    ),
    (
        "ativos/js/lazy/busca.js",
        "6a013879509745421f442a99c67c7bec3e18cfbb22e3b956c86c74b469d2de52",
    ),
    (
        "ativos/js/lazy/caixa-orq.js",
        "9d736d92f0c45b7ff490622a1be174c49acd43ec91d9294ba57b256f7991a474",
    ),
    (
        "ativos/js/lazy/caixa-quadro.js",
        "177025cb12a63e7bfeb7de7437eaf63837739833f6b403e58f34a1d84a776f4d",
    ),
    (
        "ativos/js/lazy/colab-painel.js",
        "b1bc7d0772ba68cfd022b7f20f58a9d4c30425f2ac4c35282ef7da41d449ff9f",
    ),
    (
        "ativos/js/lazy/conexoes.js",
        "3fda01802e939fe6eae0b83eab010d8448a7d5e070b490f1161918ae811f5b92",
    ),
    (
        "ativos/js/lazy/config.js",
        "bb5fa7d2977b99cc3bf91e91f681aa554d9f4f2f586e8fa00593175aec9a2773",
    ),
    (
        "ativos/js/lazy/conversa-simples.js",
        "da444066d88f62d8d86ce0e0cd2883ab82c512b36fa206cf148db4d65812447d",
    ),
    (
        "ativos/js/lazy/conversa-subabas.js",
        "ac30f32d6fd4933f22b9ed646f89b20116116df3d168d5728801d462e003a9d1",
    ),
    (
        "ativos/js/lazy/divisor-chat.js",
        "3875399b2663ba4e922a4c968f8f43bf1e894c28cc0237f2d63b1e31311256db",
    ),
    (
        "ativos/js/lazy/dom-patch.js",
        "90ff72ab9f5e781516110e98a91838085efc0abe5739e8424673d05ebb2b671d",
    ),
    (
        "ativos/js/lazy/ferramenta.js",
        "c81901cb22678b7a5e3d5227d61773db56d2f47444920d440a2970ca13244ee9",
    ),
    (
        "ativos/js/lazy/formatar.js",
        "c57bf19866f7a957af64f5c03bb83b9c33c54fcbd548c49ebaf34f9132f903e2",
    ),
    (
        "ativos/js/lazy/gasto-dialogo.js",
        "36746ce627038877452bbc6515b1ac74338cca08a9efa3d40a1c3111ce0509e4",
    ),
    (
        "ativos/js/lazy/ideias.js",
        "42013a3099b0dfc43116dc5eb4e0a0b340b13a365a34dd639ab42caad79d97eb",
    ),
    (
        "ativos/js/lazy/login-cli.js",
        "2cbe3d8bc6bd2f92735b6993632ad7b9e5b971aa76f1b0fcbeac2416ed3ebf00",
    ),
    (
        "ativos/js/lazy/login-dois-passos.js",
        "5568bd1970976688df52fe7a289d23042a5cef4e9a307697395e5466273d8d2a",
    ),
    (
        "ativos/js/lazy/lugar-na-tela.js",
        "8c73d1f9e6830e9c0b8d0ddf12497f6b51a4a6347cb7dfe1242aebacb3e8ad41",
    ),
    (
        "ativos/js/lazy/markdown-doc.js",
        "f80cc4d70676dd5d65290d3cc2de15f7daf203661cff6a3f0b095cd3a88fc025",
    ),
    (
        "ativos/js/lazy/mcp-externo.js",
        "021bac1743801a23991ea0b3fff52b8f520eac145a60e3ca92b96548c2b7559d",
    ),
    (
        "ativos/js/lazy/menuContexto.js",
        "406c09c3421f8ee34fd691d883bd4e7e5e4bf650be94ad17d58e73224b647a7f",
    ),
    (
        "ativos/js/lazy/mesa-chefe-3d.js",
        "c8a904ac7fcd59dacf735d4b8551c2b2aa706328157cfd0e7aeaecab08ae70b6",
    ),
    (
        "ativos/js/lazy/mesa-chefe-motor.js",
        "6cfc0b92a118cd64fe3ac8009d9b04de8de8eb5786d54ea80cdb4f9174fff596",
    ),
    (
        "ativos/js/lazy/mesa-chefe.js",
        "f7b53f289b482348add19075f6b8565d6dc19024809aa21d4a4fd3db6a1d6dcd",
    ),
    (
        "ativos/js/lazy/motion.js",
        "7f65b354bfe08254e8ae4bbb6a1fac3e4bc81387b004859c35bf40dda9c38914",
    ),
    (
        "ativos/js/lazy/muse-sugestao.js",
        "cb6248a995fe79837e387427dfa379faee9cbe6f943bea75d1bfbdba7ff54a84",
    ),
    (
        "ativos/js/lazy/n3a-caixa.js",
        "bf74ec555468caeaa04f20ca59e64415f9707ea854f668112f58cd0fdabe2351",
    ),
    (
        "ativos/js/lazy/n3a-celular.js",
        "2b7e1ef8aee7525b3cad4601c4a91ab2cf1e2f6f268b83355849d22431a197da",
    ),
    (
        "ativos/js/lazy/n3a-compositor.js",
        "d22375716cb80b026e522c9bc66818359b57af82d34654b8cf3d4eef2994bb2a",
    ),
    (
        "ativos/js/lazy/n3a-conversa-folha.js",
        "c568a9d5b6ce4d3a77efb57c38ee534ca33e5dd06b8e49b9cf85e079255ca175",
    ),
    (
        "ativos/js/lazy/n3a-conversa.js",
        "29a6909c3a9ed0e8b535544e44db9993e82d5f0e04b7a93a823d36eafc5bcca4",
    ),
    (
        "ativos/js/lazy/n3a-coordenacao.js",
        "cbb1ae1d3c4faf997f64402280c04de9cdd35dea6a659045347ca684bcbcf7b4",
    ),
    (
        "ativos/js/lazy/n3a-ditado.js",
        "4712884e25a99f780f3b2aaf23e3edef3e380d6b894bb54cf66bcab99e5a04ab",
    ),
    (
        "ativos/js/lazy/n3a-duvida-acoes.js",
        "12a945887f7244c5370278a7b0dfb5d82f736d72644ca7bd2aa2fe50c36ff79a",
    ),
    (
        "ativos/js/lazy/n3a-duvida-chaves.js",
        "7509e835c485d385882f52aa4aa825304769a89a296f1f256da352ed44958c2f",
    ),
    (
        "ativos/js/lazy/n3a-duvida-conversa.js",
        "6d39fb696f958e5e7d9cf740e4001af3e447d5da24860f28e04670b7cd4df559",
    ),
    (
        "ativos/js/lazy/n3a-duvida-permissoes.js",
        "72e8181fb1f61594f84580313b1994e6696b6fdc2b010fbc9236542358a2d8b1",
    ),
    (
        "ativos/js/lazy/n3a-espacos.js",
        "03a45c21bece0f383d541f6a956ce046244cd96fcd234fe5c13c690c8d28c399",
    ),
    (
        "ativos/js/lazy/n3a-eventos-turno.js",
        "0f1d29bdeade15a788692299d94552692c51fd0cc9d38319f8ae9e403650e5d2",
    ),
    (
        "ativos/js/lazy/n3a-identidade-conversa.js",
        "9e15ca07b8b2c61033bd831ced0b1c6ad5a06830be5a8feed9eb13b671a0b8b9",
    ),
    (
        "ativos/js/lazy/n3a-leitor-md.js",
        "29c0b767f55cad392b57fbfb09a0e47c6cfeb6ef65757bfd5cc7bcd180f812ba",
    ),
    (
        "ativos/js/lazy/n3a-leituras.js",
        "ef0000875b85e261cc96d07949cef57a6a8905fcc38da868cad70ac29b1a6fc9",
    ),
    (
        "ativos/js/lazy/n3a-lembrete.js",
        "074c2a2a6540155ec69cf07e21ab619d6aee2c25074d2293cf5a2616fc38fcf0",
    ),
    (
        "ativos/js/lazy/n3a-markdown-chat.js",
        "97809537728321882b3e48fa30fd3b4b72e100395f6c0a8d50c263cd2ada671f",
    ),
    (
        "ativos/js/lazy/n3a-mascara-segredo.js",
        "6f111e1bf0a9d1dc7e9b1197e49e07f24e92b766073988635ce4bdf2dc1fd250",
    ),
    (
        "ativos/js/lazy/n3a-narrador.js",
        "0bc809e6d65a754448662dab68731aa4996eff95ef1e05ee9fe83a77fdc09c94",
    ),
    (
        "ativos/js/lazy/n3a-offline.js",
        "a768aa77f4f2aec3637af5ffcf0bbd29c2799f7ce19bcb05d0f106a929972a43",
    ),
    (
        "ativos/js/lazy/n3a-porti-acoes.js",
        "091f3975c971582a1494c25d12ddc19af20099ba2c8dcd26b7f3249ecaeb98ab",
    ),
    (
        "ativos/js/lazy/n3a-porti-avisos.js",
        "866a9c45b81ac933fa684e34ef18877bc3ff935af4cc84f69b60d52e07a38505",
    ),
    (
        "ativos/js/lazy/n3a-porti.js",
        "9ef35dfbcc3ad8ead07d6d53abfa5047a95e4abb5d1ff19b5267004f5d9e90c6",
    ),
    (
        "ativos/js/lazy/n3a-pwa.js",
        "f92f5dca17a3c23b0667d198f6ea61044a1f54dc402807996fc982746e600402",
    ),
    (
        "ativos/js/lazy/n3a-sessao-filhas.js",
        "88b1ea13b099259d0a9785bcad4ffd26cdebc2d579fef9cea4ebf8f95e2d6044",
    ),
    (
        "ativos/js/lazy/n3a-ssh-limpar.js",
        "d7b6bd38cc56b39485adf19fe1a7aac2b8ba31ff29b6612b87046a6523850e0b",
    ),
    (
        "ativos/js/lazy/n3a-subir-ok.js",
        "4131a4b84b7034310a5bd279dbe0a384c3200a9825c96e7ac04346e9f0e41f08",
    ),
    (
        "ativos/js/lazy/n3a-sw.js",
        "bb2b3d268266cf0ae3dda58709b06f620984b608e215524f5e23c7f3a9978524",
    ),
    (
        "ativos/js/lazy/n3a-tabela-chat.js",
        "635e25a7ee03777b423c399f5f33c6c802940dd103452b9132f049dc17344365",
    ),
    (
        "ativos/js/lazy/n3a-texto-chat.js",
        "11e0d1096e35c679de751dbdabcad180ca1016e874aeb4592ce681ae33c0acfe",
    ),
    (
        "ativos/js/lazy/n3a-topo-conversa.js",
        "b587dc9ec0dc7ab74aadde57c1e7d49a0934e702818808148875f93325c2738a",
    ),
    (
        "ativos/js/lazy/n3a-troca-agente.js",
        "344236572d193b627e9d39753188ba94040683c4bf4c9c861e92c67994c6a829",
    ),
    (
        "ativos/js/lazy/n3b-agenda.js",
        "611ba9092bfc0255d7edf0cabd9b2ec512f7ff5abd1f827d3fa0be6c722007a6",
    ),
    (
        "ativos/js/lazy/n3b-arquivos.js",
        "30f5d7ed8dfeb9a7e5e7b4a8d240f79a4dbf295e769c6a39bce51edd0534d2b6",
    ),
    (
        "ativos/js/lazy/n3b-base.js",
        "1d4eb9b7ce40b362d1218e61e6cc49c8eb762d25b2382e2b6091ea0d91859239",
    ),
    (
        "ativos/js/lazy/n3b-busca.js",
        "0d309c9536800335be412ac4dc0554b57e8ee6852bf9c3edab7b462adc55b326",
    ),
    (
        "ativos/js/lazy/n3b-consumo.js",
        "e2e9cd39ce613e785e8a5238276ffd8fe9fb76f9dc5a4195a14e5a187e3aaf40",
    ),
    (
        "ativos/js/lazy/n3b-equipe-ficha.js",
        "f1b8e0b829c1a9ec5534211b0d05342e113d5f510d0645833e0afdae0db69907",
    ),
    (
        "ativos/js/lazy/n3b-equipe-fixar.js",
        "fc4fe66963d2c940fb729c23bb94a8f269f880bf29d2d9ba8959f8912403afa4",
    ),
    (
        "ativos/js/lazy/n3b-equipe-mais.js",
        "dfed21cc25ceea2e9bdd3494d3b7e8301b34764cf2da13b297f2d7fdc16b92d6",
    ),
    (
        "ativos/js/lazy/n3b-maquinas.js",
        "2f26f8234a583e063570e1e2a5e0e569933ed36d72c9e47ed01868fca608afde",
    ),
    (
        "ativos/js/lazy/n3b-subir.js",
        "c4475633798b8efe7ccf3ff93a2f1a4e45331bbbeaea920cf1ac621a3a2af03e",
    ),
    (
        "ativos/js/lazy/n4t-apps-roteador.js",
        "d74e46f049db4ddb091377363399d93e35dc1944bc0a819e17b283722ca4dc72",
    ),
    (
        "ativos/js/lazy/n4t-apps.js",
        "309c23413244a3a6ab0de78a7265b2a153bb54ea20deacf68623490c4ab4af2a",
    ),
    (
        "ativos/js/lazy/n4t-borda.js",
        "31d785ff3788171ce3d57e6d1f9c939529dfde91c44e881adbd4f06ea3909621",
    ),
    (
        "ativos/js/lazy/n4t-computadores.js",
        "622576c55574dfa71092f1d228b008d331802645b96d7d7c380d84c5f4fac871",
    ),
    (
        "ativos/js/lazy/n4t-comum.js",
        "4003178eec4fd5aef2e018d0d29d13ac74e02cb9c57acc2fee4b09f5e7664e46",
    ),
    (
        "ativos/js/lazy/n4t-conexoes.js",
        "6b03779fed0ec39767404fe58bf409c7bdc6c1bcd9979872a5d842449080ecd5",
    ),
    (
        "ativos/js/lazy/n4t-config-a.js",
        "8b7a2e986f14c636b193e8bcf884abd6d13a04664285a913b0fb9f9f6d7df9d5",
    ),
    (
        "ativos/js/lazy/n4t-config-agentes.js",
        "a6e4fdfc279214f4ed5fe6dc99b5fee7a06e395ea0c4f280db7a2b0e06ba2da0",
    ),
    (
        "ativos/js/lazy/n4t-config-b.js",
        "266a349689113cd91d0a9cb4b81d886c8d7a593ec538b89f90c38a3191d7dcca",
    ),
    (
        "ativos/js/lazy/n4t-config-voz.js",
        "c871e5d8053bd483cdce3ef3f1be4208a9bb2653f7c10382dedb216327bef9eb",
    ),
    (
        "ativos/js/lazy/n4t-desafio.js",
        "5f906a1ecebd12f756bc715190bd4bd234f9b44a6c1ffb793934d9adf8a4f726",
    ),
    (
        "ativos/js/lazy/n4t-faixa-cota.js",
        "7eff89f548b6d973e5fb626ac14537316b84406b982b5140a1a89b9ce2f3a68c",
    ),
    (
        "ativos/js/lazy/n4t-faixa-rede.js",
        "0879d18eadafe88a111696f348d181a95437a701ca31f96867f4ebca473e28e1",
    ),
    (
        "ativos/js/lazy/n4t-filtros-revisao.js",
        "2a03a7acf5bad33bd6a5c6d656b0dcd995228c5d7b3a661099376836cc70210c",
    ),
    (
        "ativos/js/lazy/n4t-rede.js",
        "9f668660848fe2a78f73d4f79881092b8265edbed14e8c29b079017dbbcdf94a",
    ),
    (
        "ativos/js/lazy/nativo-desktop.js",
        "2e5b19ea9f21b728b8b4ca36185fe5059358c32e9b7c27a3541d84bdb9215fad",
    ),
    (
        "ativos/js/lazy/nativo-mobile.js",
        "3fc7bd98c456d20c9091a7aa9a6c0f350b1eb2227a8b59a580690a8a96f6d0d2",
    ),
    (
        "ativos/js/lazy/nativo.js",
        "c512a3925b9950dcbff95760676b2ad40da743acaf4945f205e4ab3cc01d734b",
    ),
    (
        "ativos/js/lazy/navegador-aba.js",
        "1bcaf03f58e49a385d8806994ba4a6bd84798c3659c07bd2079f742ecfcf2334",
    ),
    (
        "ativos/js/lazy/nos.js",
        "dc727497ea66f6aaa3dea90a62b80b66b6e4c6a2e86d01f697d9a75b98cc80f5",
    ),
    (
        "ativos/js/lazy/novaSessao.js",
        "166408ab68d5eb26f953603a6019f9e9d22382d22caaf17a9fd18028b953caef",
    ),
    (
        "ativos/js/lazy/nuvem-arquivos.js",
        "60acade9a5359520c6ec407f45926ba418eb5bf2aacedd24c8e92b512b0c3a34",
    ),
    (
        "ativos/js/lazy/orq-agenda.js",
        "7deea16fb97eacdc500a96d0986dcc08c7db9daa899a53cf3d43095bf68b3312",
    ),
    (
        "ativos/js/lazy/orq-conhecimento.js",
        "8936cd5d895d83ef9f865677638e0f2dec2fe44bbaae39acc3fb5184b84765eb",
    ),
    (
        "ativos/js/lazy/orq-conversas.js",
        "8d3a1cce9ba22176b4fbc7dad8c1961253044b7f04e87ce060c90fabdcc775ed",
    ),
    (
        "ativos/js/lazy/orq-delta.js",
        "c5e32c0bd765c817fe97909853fea890a8df8834beed89886a6d93858aca5248",
    ),
    (
        "ativos/js/lazy/orq-equipe.js",
        "e124614e93ba9102108c99db87bcfb23cfe3491da6646d34f96a3cb0a8863ece",
    ),
    (
        "ativos/js/lazy/orq-subir.js",
        "9f26d5c5a3a140df315a9d148af81f2cc50a1658b05ff1c5c3a02adc31818b81",
    ),
    (
        "ativos/js/lazy/painelLateral.js",
        "c3a4536278ec14553a622715562a4e8d4defdb81c9d773d26dd8804f6c54e58b",
    ),
    (
        "ativos/js/lazy/pedir-ia.js",
        "e6ddca39dcf25fcbb61c49482ef587005f4d79a69ec1ebe65cb0d4013e400262",
    ),
    (
        "ativos/js/lazy/proxies-painel.js",
        "294f0bbfa9a8f29939a260b6590e2768ff941fe7b0e7ec3b77f6e2b35742f26f",
    ),
    (
        "ativos/js/lazy/realce-codigo.js",
        "1133ad282296cee65e359e282df9efdd1d3a0df4fbe6de3a7447f7dbb34089c6",
    ),
    (
        "ativos/js/lazy/servidores-abas.js",
        "2493a735f2604641670b254738ce16a6bd13b12f239fe986223821c29963ddf9",
    ),
    (
        "ativos/js/lazy/servidores-api.js",
        "b57c94df7eb95ea4ea679c63dc70c129f2dca3d8e4e563c35c7dc2e369c5e9a9",
    ),
    (
        "ativos/js/lazy/servidores-arvore.js",
        "0c7701899b5aa1bfbfad44e8f50c4c189309124d8b22819e4981570cf8d63007",
    ),
    (
        "ativos/js/lazy/servidores-modais.js",
        "a8aaad93c5123ebe0157b26bf53ea4c2f0c0a9369327a47bfb2dc6b70bc92791",
    ),
    (
        "ativos/js/lazy/servidores-painel.js",
        "94a447339113fa00bcdd2c7512082278ce6a3504d9e729f2af5986af8a98fd5b",
    ),
    (
        "ativos/js/lazy/servidores-sftp.js",
        "4ff815f8b1d6a5b7023e216b36a484f7750710d1c29f2537ff0a68dd0c422214",
    ),
    (
        "ativos/js/lazy/servidores-terminal.js",
        "0e86e9bdc6d27817a83fdd09b24a8088fd62a620198f9ec453650a65e28ab9ba",
    ),
    (
        "ativos/js/lazy/sessao-id.js",
        "601139ebc27d81270377b2017b7bc3cc7f2c3f2011d3ce8c0b0289ee56706199",
    ),
    (
        "ativos/js/lazy/simbolos-agentes.js",
        "6f1a43899428fd51f25cd88e7dc9f32314bb09b977a8bd7cd27e59fe34284a83",
    ),
    (
        "ativos/js/lazy/terminal-aba.js",
        "1e1ecfaf166e793ceb0c6b2ff804cdbf534b23c05bc7cc22d85256d5350b7db8",
    ),
    (
        "ativos/js/lazy/topo-mais.js",
        "87b3bac93e65fd4481189ccf50417dec2e8775b117a786be75cabdb9659020a8",
    ),
    (
        "ativos/js/lazy/tt-nucleo.js",
        "ea362b27d3e0ce9b9e21822b641100e0bf9bd776cef48e3a4ebf3208aa3b969b",
    ),
    (
        "ativos/js/lazy/vista-conversas.js",
        "517be2570de09f53446120d84d646f01bad4b67125219437e92debfc232fa244",
    ),
    (
        "ativos/js/lazy/vista-porti.js",
        "1bbe5dda4e198487ef0341afe436f6d407539dbecbfd8fa96deaaacf360cb02c",
    ),
    (
        "ativos/js/lazy/vistas-lazy.js",
        "623214228a0475a16d8349fde530abfe069c64e61d9b7d54b0566f0b7d4e8b47",
    ),
    (
        "ativos/js/lazy/visualizador.js",
        "ee3593c64384ab1fe43c214111ba14272f2121ae86e94c5f183620b28d9769a9",
    ),
    (
        "ativos/js/main.js",
        "8690e7a0523654fa6117bb260b7b40cf58d8c86e72cb85287b0e50ff8259451b",
    ),
    (
        "ativos/js/multiAgente.js",
        "1b1528fc8f50c7b2f0e6182b949a005fb8e7fb24f90a895ee769c2337299b4db",
    ),
    (
        "ativos/js/permissao.js",
        "f0767f0592743980aadeef54471656cb79f4dbb3cd78ec4e3cbb12b2bf29847c",
    ),
    (
        "ativos/js/revelar.js",
        "f6ea84248fa852d5a852257c6a5eee3d8676a8bdd45cbc2e039651fbaadd0330",
    ),
    (
        "ativos/js/sidebar.js",
        "fa4a136cf7d2686ea3d9baf120e624120ba739e796de114d91946682875505cc",
    ),
    (
        "ativos/js/sse.js",
        "0cbde6a4f4ee40be86ef458adb71e768555b45a985f447a84cf1d5c5c38589f4",
    ),
    (
        "ativos/js/tema.js",
        "74d1df21f2c2eda690575ea90cf82427d1ea2d7489fe25c20505370ee7d2e61c",
    ),
    (
        "ativos/js/util.js",
        "6dfcba70c8136316375e143dacdd687a2a58330cec3c07dde1e6759b7a96d224",
    ),
    (
        "ativos/js/vistas.js",
        "ebf03a8ea57664d8dea533660491abc414addaba77ad94bf9c6db2a1247928b1",
    ),
    (
        "ativos/pwa/lazy/apple-touch-icon.png",
        "6c32c936baa038498cd544c777af7128ecda28bc0faabd0a0558abff6e1521a8",
    ),
    (
        "ativos/pwa/lazy/icone-192.png",
        "f9a91a79e973da5b9123dfd341a824589a80147fcf9ca6a552cc0d3de96a0503",
    ),
    (
        "ativos/pwa/lazy/icone-512.png",
        "be2ef8abdcb4702210fdcf4f2d8c6c05928530d339899f10ee8014ec1da3cc11",
    ),
    (
        "ativos/pwa/lazy/icone-maskable-512.png",
        "46decfd802ec2e778518f7d575e9c6b2b72806257362216590a6d243d9ae3ff9",
    ),
    (
        "index.html",
        "3cff5a0688203b2c6b1c94fa617624c38c155c32fb5c631e49e98ad081f09799",
    ),
    (
        "manifest.webmanifest",
        "0f68d44d1cb1d109ef5d8f81ccf385e2e0dbf28abf9329a5a3923e045d284968",
    ),
];

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Base-3, item 1.7 / Onda 2 + servidores lazy + custo por tarefa/pedido: a tabela embutida
/// pelo `build.rs` bate com a árvore `web/` do portal (`PORTAL_N1B`), com reescrita de versão
/// em `index.html` e `manifest.webmanifest`.
#[test]
fn base3_tabela_embutida_bate_com_o_portal() {
    use servico::web::EMBUTIDOS;
    let mut caminhos: Vec<&str> = EMBUTIDOS.iter().map(|e| e.caminho).collect();
    caminhos.sort_unstable();
    let mut esperados: Vec<&str> = PORTAL_N1B.iter().map(|(c, _)| *c).collect();
    esperados.sort_unstable();
    assert_eq!(
        caminhos, esperados,
        "os mesmos caminhos (node scripts/portal-n1b.mjs refaz a tabela)"
    );
    for &(c, sha) in PORTAL_N1B {
        let e = EMBUTIDOS.iter().find(|e| e.caminho == c).unwrap();
        // O que está em web/ é o que o build.rs leu.
        let disco = std::fs::read(pasta_web().join(c)).unwrap();
        assert_eq!(e.sha256_origem, sha256_hex(&disco), "{c}: tabela velha");
        assert_eq!(e.sha256_origem, sha, "{c}: diferente da árvore da Onda 2");
        if e.reescrito {
            assert!(["index.html", "manifest.webmanifest"].contains(&c));
            let v = servico::web::VERSAO_ATIVOS;
            let esperado = String::from_utf8(disco)
                .unwrap()
                .replace("\"/ativos/", &format!("\"/ativos/{v}/"));
            assert_eq!(e.bytes, esperado.as_bytes(), "{c}: reescrita do build.rs");
        } else {
            assert_eq!(sha256_hex(e.bytes), e.sha256_origem, "{c}: bytes servidos");
        }
    }
    // Item 1.4: o ícone sai do caminho do módulo.
    let main = std::fs::read_to_string(pasta_web().join("ativos/js/main.js")).unwrap();
    assert!(main.contains("new URL('../icone.svg', import.meta.url)"));
    assert!(!main.contains("'/ativos/"));
}

fn tipo_esperado(caminho: &str) -> &'static str {
    match caminho.rsplit_once('.').map(|(_, e)| e).unwrap_or_default() {
        "html" => "text/html",
        "css" => "text/css",
        "js" => "text/javascript",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain",
        x => panic!("tipo inesperado: {x}"),
    }
}

/// Valores de `href="…"` e `src="…"` de um HTML.
fn refs_html(html: &str) -> Vec<String> {
    let mut v = Vec::new();
    for attr in ["href=\"", "src=\""] {
        for (i, _) in html.match_indices(attr) {
            let ini = i + attr.len();
            let fim = ini + html[ini..].find('"').unwrap();
            v.push(html[ini..fim].to_owned());
        }
    }
    v
}

/// `import … from './x.js'`, `import './x.js'` e `import('./x.js')`.
fn refs_js(js: &str) -> Vec<String> {
    let mut v = Vec::new();
    for marca in ["from '", "import '", "import('", "from \"", "import(\""] {
        for (i, _) in js.match_indices(marca) {
            let ini = i + marca.len();
            let aspa = marca.chars().last().unwrap();
            let Some(n) = js[ini..].find(aspa) else {
                continue;
            };
            let r = &js[ini..ini + n];
            if r.starts_with("./") || r.starts_with("../") {
                v.push(r.to_owned());
            }
        }
    }
    v
}

/// `url(...)` do CSS.
fn refs_css(css: &str) -> Vec<String> {
    let mut v = Vec::new();
    for (i, _) in css.match_indices("url(") {
        let ini = i + 4;
        let fim = ini + css[ini..].find(')').unwrap();
        v.push(css[ini..fim].trim_matches(['"', '\'', ' ']).to_owned());
    }
    v
}

/// Resolve `rel` contra o caminho absoluto `base` (o diretório dele).
fn resolver(base: &str, rel: &str) -> String {
    if rel.starts_with('/') {
        return rel.to_owned();
    }
    let mut partes: Vec<&str> = base.split('/').collect();
    partes.pop();
    for seg in rel.split('/') {
        match seg {
            "." => {}
            ".." => {
                partes.pop();
            }
            s => partes.push(s),
        }
    }
    partes.join("/")
}

/// Base-3, item 1.7 (C-4 a C-9): toda referência do portal servido responde
/// `200` no caminho versionado com o tipo certo, nenhuma referência sem
/// versão sobra, e os cabeçalhos de C-5, C-8 e C-9 em cada tipo de resposta.
/// Também B-8 (S-4, C-11): os limites do formulário servido são os do
/// servidor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base3_portal_embutido_referencias_versionadas() {
    let m = Mesa::nova(
        "base3a",
        &format!("origens_permitidas = [\"{PERMITIDA}\"]\n"),
    )
    .await;
    let p = m.srv.porta_api;
    let r = pedir(p, "GET", "/", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(r.h("content-type").unwrap().starts_with("text/html"));
    assert_eq!(r.h("cache-control"), Some("no-cache"));
    assert!(r.h("etag").is_some());
    cabecalhos_web(&r);
    let html = r.texto();
    let v = versao_do_html(&html);
    assert_eq!(v, servico::web::VERSAO_ATIVOS);
    sem_ativos_sem_versao(&html, &v, "index.html");
    // C-35: sem script nem estilo embutidos.
    assert!(!html.contains("<style") && !html.contains(" style="));
    for (i, _) in html.match_indices("<script") {
        let tag = &html[i..i + html[i..].find('>').unwrap()];
        assert!(tag.contains(" src=\"/ativos/"), "script embutido: {tag}");
    }
    // C-33: a fonte não é pré-carregada. Com `font-display: swap` ela não segura a primeira
    // pintura, e o preload de 29 KB disputava a banda com o app.css que segura (mediana 800 -> 672 ms em
    // 360x740 com rede móvel simulada). Ela chega pelo @font-face do app.css.
    assert!(
        !html.contains("as=\"font\""),
        "fonte pré-carregada volta a disputar a primeira pintura"
    );
    for marca in [
        format!("<link rel=\"icon\" href=\"/ativos/{v}/icone.svg\""),
        format!("<link rel=\"stylesheet\" href=\"/ativos/{v}/app.css\">"),
        format!("<script type=\"module\" src=\"/ativos/{v}/js/main.js\"></script>"),
        format!("<script src=\"/ativos/{v}/js/tema.js\"></script>"),
    ] {
        assert!(html.contains(&marca), "falta {marca}");
    }

    // A marca na barra aponta para `/caixa` (rota SPA, C-6).
    let r_caixa = pedir(p, "GET", "/caixa", &[("Accept", "text/html".into())], None).await;
    assert_eq!(r_caixa.status, 200);
    assert!(r_caixa.h("content-type").unwrap().starts_with("text/html"));
    assert_eq!(r_caixa.texto(), html);
    // N1b.1: F5 ou link direto em qualquer área da casca devolve o portal
    // (navegador manda `Accept: text/html`); sem pedir HTML continua `404`
    // JSON, e `/api`, `/v1` e `/ativos` nunca caem no HTML.
    let accept_navegador = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    for area in [
        "/caixa",
        "/por-ti",
        "/subir",
        "/conversas",
        "/equipe",
        "/agenda",
        "/arquivos",
        "/apps",
        "/conexoes/maquinas",
        "/config/conta",
        "/sessoes/s-1",
        // Onda 1: as rotas de `rotaAtual()` em `ativos/js/main.js`.
        "/orq/caixa",
        "/orq/por-ti",
        "/orq/subir",
        "/orq/conversas",
        "/orq/equipe",
        "/orq/agenda",
        "/agenda/gatilhos",
        "/orq/agenda/gatilhos",
        "/ideias",
        "/orq/ideias",
        "/ideias/empresa",
        "/ideias/pessoal",
        "/ideias/para-voce",
        "/conhecimento",
        "/orq/conhecimento",
        "/navegador",
        "/terminal",
        "/publicados",
        "/habilidades",
        "/conexoes",
        "/nos",
        "/config",
        "/config/areas",
    ] {
        let r = pedir(p, "GET", area, &[("Accept", accept_navegador.into())], None).await;
        assert_eq!(r.status, 200, "{area}");
        assert!(
            r.h("content-type").unwrap().starts_with("text/html"),
            "{area}"
        );
        assert_eq!(r.texto(), html, "{area}");
        let r = pedir(
            p,
            "GET",
            area,
            &[("Accept", "application/json".into())],
            None,
        )
        .await;
        erro_unico(&r, 404);
    }
    for fora in [
        "/api/v1/caixa",
        "/v1/caixa",
        "/ativos/caixa",
        "/api/orq/caixa",
    ] {
        let r = pedir(p, "GET", fora, &[("Accept", accept_navegador.into())], None).await;
        assert_eq!(r.status, 404, "{fora}");
        assert!(!r.texto().contains("<html"), "{fora}");
    }

    let mut fila: Vec<String> = refs_html(&html)
        .into_iter()
        .filter(|r| r.starts_with('/') && r != "/" && r != "/caixa")
        .collect();
    let mut vistos = std::collections::BTreeSet::new();
    let mut tipos = std::collections::BTreeSet::new();
    while let Some(u) = fila.pop() {
        if !vistos.insert(u.clone()) {
            continue;
        }
        let r = pedir(p, "GET", &u, &[], None).await;
        assert_eq!(r.status, 200, "{u}: {}", r.status);
        let tipo = tipo_esperado(&u);
        let ct = r.h("content-type").unwrap_or_default().to_owned();
        assert!(ct.starts_with(tipo), "{u}: {ct}");
        tipos.insert(tipo);
        cabecalhos_web(&r);
        assert!(r.h("etag").is_some(), "{u}");
        if u == "/manifest.webmanifest" {
            assert_eq!(r.h("cache-control"), Some("no-cache"), "{u}");
            let t = r.texto();
            sem_ativos_sem_versao(&t, &v, &u);
            let j = r.json();
            for i in j["icons"].as_array().unwrap() {
                fila.push(i["src"].as_str().unwrap().to_owned());
            }
            continue;
        }
        assert!(u.starts_with(&format!("/ativos/{v}/")), "{u} sem versão");
        assert_eq!(
            r.h("cache-control"),
            Some("public, max-age=31536000, immutable"),
            "{u}"
        );
        // C-5: o textual sai em gzip a pedido, com Vary (fonte e PNG do PWA são binários).
        if tipo != "font/woff2" && tipo != "image/png" {
            let gz = pedir(p, "GET", &u, &[("Accept-Encoding", "gzip".into())], None).await;
            assert_eq!(gz.h("content-encoding"), Some("gzip"), "{u}");
            assert_eq!(gz.h("vary"), Some("Accept-Encoding"), "{u}");
            assert_eq!(gunzip(&gz.corpo), r.corpo, "{u}");
            let t = r.texto();
            sem_ativos_sem_versao(&t, &v, &u);
            let filhos = match tipo {
                "text/javascript" => refs_js(&t),
                "text/css" => refs_css(&t),
                _ => Vec::new(),
            };
            for f in filhos {
                fila.push(resolver(&u, &f));
            }
        } else if tipo == "image/png" {
            assert_eq!(&r.corpo[..8], b"\x89PNG\r\n\x1a\n", "{u}");
        } else {
            assert_eq!(&r.corpo[..4], b"wOF2", "{u}");
        }
    }
    println!("BASE3 referências servidas: {} ({:?})", vistos.len(), tipos);
    // index + manifesto + css + 20 módulos + ícone + 3 fontes.
    assert!(
        vistos.len() >= 26,
        "{} referências: {vistos:?}",
        vistos.len()
    );
    for t in [
        "text/css",
        "text/javascript",
        "image/svg+xml",
        "font/woff2",
        "application/manifest+json",
        "image/png",
    ] {
        assert!(tipos.contains(t), "nenhum {t}");
    }
    // Todo módulo embutido é alcançável a partir do `index.html` (os `lazy/` por
    // `import()` dinâmico): nenhum arquivo `.js` órfão no pacote.
    // Os módulos `ativos/js/lazy/servidores-*.js` entram por `import()` a partir de Conexões, do
    // palco e da paleta unificada (`n3b-busca.js` → `servidores-arvore.js`).
    // N3-A: o service worker e a página offline não saem de `import`: a tela registra o SW
    // (`n3a-pwa.js`, `navigator.serviceWorker.register`) e o SW pré-carrega a página offline.
    // Ficam fora da contagem, mas têm de ser servidos na versão e citados por quem os carrega.
    const SO_DO_SERVICE_WORKER: [&str; 2] =
        ["ativos/js/lazy/n3a-sw.js", "ativos/js/lazy/n3a-offline.js"];
    for c in SO_DO_SERVICE_WORKER {
        let u = format!("/ativos/{v}/{}", &c["ativos/".len()..]);
        let r = pedir(p, "GET", &u, &[], None).await;
        assert_eq!(r.status, 200, "{u}");
        // Rodada final G: só o próprio SW amplia o escopo para `/` (web.rs CAMINHO_SERVICE_WORKER).
        let amplia = c == SO_DO_SERVICE_WORKER[0];
        assert_eq!(
            r.h("service-worker-allowed"),
            amplia.then_some("/"),
            "{u}: Service-Worker-Allowed"
        );
    }
    assert_eq!(
        format!("ativos/{}", servico::web::CAMINHO_SERVICE_WORKER),
        SO_DO_SERVICE_WORKER[0],
        "a constante do servidor aponta para o arquivo real do SW"
    );
    let sw = std::fs::read_to_string(pasta_web().join(SO_DO_SERVICE_WORKER[0])).unwrap();
    assert!(
        sw.contains("/js/lazy/n3a-offline.js"),
        "o SW cita a página offline"
    );
    let pwa = std::fs::read_to_string(pasta_web().join("ativos/js/lazy/n3a-pwa.js")).unwrap();
    assert!(
        pwa.contains("serviceWorker.register("),
        "a tela registra o SW"
    );
    assert!(
        pwa.contains("/js/lazy/n3a-sw.js") && !pwa.contains("`/sw.js"),
        "a tela registra o SW no caminho versionado, nunca /sw.js"
    );
    let modulos = vistos.iter().filter(|u| u.ends_with(".js")).count();
    let embutidos_js = servico::web::EMBUTIDOS
        .iter()
        .filter(|e| e.caminho.ends_with(".js") && !SO_DO_SERVICE_WORKER.contains(&e.caminho))
        .count();
    assert_eq!(
        modulos, embutidos_js,
        "os {embutidos_js} módulos alcançáveis: {vistos:?}"
    );
    for e in servico::web::EMBUTIDOS {
        if e.caminho.ends_with(".woff2") {
            assert!(
                vistos.contains(&format!("/ativos/{v}/{}", &e.caminho["ativos/".len()..])),
                "{} não alcançada",
                e.caminho
            );
        }
    }
    // Caminho sem versão, versão errada e HTML de navegação não servem ativo.
    for u in [
        "/ativos/app.css".to_owned(),
        "/ativos/js/main.js".to_owned(),
        "/ativos/0000000000000000/app.css".to_owned(),
        format!("/ativos/{v}/js/nao-ha.js"),
    ] {
        let r = pedir(p, "GET", &u, &[("Accept", "text/html".into())], None).await;
        assert_eq!(r.status, 404, "{u}");
    }
    // C-9 na API e no 404 JSON.
    let r = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    cabecalhos_api(&r, &v);
    let r = pedir(p, "GET", "/api/v1/nao-ha", &[bearer(&m, "ana")], None).await;
    erro_unico(&r, 404);
    cabecalhos_api(&r, &v);

    // B-8 (S-4, C-11): os limites do formulário servido são os do servidor.
    let vistas = pedir(p, "GET", &format!("/ativos/{v}/js/vistas.js"), &[], None)
        .await
        .texto();
    assert!(
        vistas.contains("LIMITES_CONTA = { pessoaMax: 128, senhaMin: 12, senhaMax: 128 }"),
        "limites do formulário mudaram"
    );
    assert!(vistas.contains("maxlength: String(L.pessoaMax)"));
    assert!(vistas.contains("minlength: String(L.senhaMin), maxlength: String(L.senhaMax)"));
    assert_eq!(servico::sessao_web::SENHA_MIN, 12);
    assert_eq!(servico::sessao_web::SENHA_MAX, 128);
    // O servidor aceita exatamente essa faixa: 129 em pessoa ou senha, ou
    // 11 em senha, é 400 antes de qualquer derivação.
    for (pessoa, senha) in [
        ("a".repeat(129), "x".repeat(16)),
        ("ana".to_owned(), "x".repeat(129)),
        ("ana".to_owned(), "x".repeat(11)),
    ] {
        let r = entrar(&m, &pessoa, &senha).await;
        assert_eq!(
            r.status,
            400,
            "{} {}: {}",
            pessoa.len(),
            senha.len(),
            r.texto()
        );
    }
    for (pessoa, senha) in [
        ("a".repeat(128), "x".repeat(128)),
        ("ana".to_owned(), "x".repeat(12)),
    ] {
        let r = entrar(&m, &pessoa, &senha).await;
        assert_eq!(
            r.status,
            401,
            "{} {}: {}",
            pessoa.len(),
            senha.len(),
            r.texto()
        );
    }
}

/// C-15: o navegador manda `Sec-Fetch-Site: same-origin` no SSE com cookie.
fn mesmo_site() -> (&'static str, String) {
    ("Sec-Fetch-Site", "same-origin".to_owned())
}

/// Base-3, item 3.1 (C-13, S-42): `GET /v1/fluxo` aberto com o cookie de
/// navegador cai no `sair` em até 1 s; reabrir com o mesmo cookie dá `401`;
/// uma corrente aberta com `Bearer` na mesma hora continua de pé.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base3_fluxo_v1_com_cookie_cai_no_sair() {
    let mut m = Mesa::nova(
        "base3b",
        &format!("origens_permitidas = [\"{PERMITIDA}\"]\n"),
    )
    .await;
    definir_contas(&mut m, &[("ana", "Ana", "usuario", SENHA_ANA)]).await;
    let p = m.srv.porta_api;
    let ok = entrar(&m, "ana", SENHA_ANA).await;
    assert_eq!(ok.status, 200, "{}", ok.texto());
    let c = par_do_cookie(&ok);
    let mut v1 = Sse::abrir(p, "/v1/fluxo", &[cookie(&c), mesmo_site()]).await;
    assert_eq!(v1.status, 200, "{}", v1.texto);
    let mut api = Sse::abrir(p, "/api/v1/fluxo", &[cookie(&c), mesmo_site()]).await;
    assert_eq!(api.status, 200, "{}", api.texto);
    let mut b_v1 = Sse::abrir(p, "/v1/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(b_v1.status, 200);
    let mut b_api = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(b_api.status, 200);
    // De pé antes do sair.
    assert_eq!(
        v1.proximo(Duration::from_millis(300)).await.err(),
        Some(false)
    );

    let t = Instant::now();
    let r = pedir(
        p,
        "POST",
        "/api/v1/sessao-web/sair",
        &[cookie(&c), origem(PERMITIDA)],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let mut tempos = Vec::new();
    for (nome, s) in [("/v1/fluxo", &mut v1), ("/api/v1/fluxo", &mut api)] {
        loop {
            match s.proximo(Duration::from_millis(1000)).await {
                Ok(_) => continue,
                Err(true) => break,
                Err(false) => panic!("{nome} com cookie não caiu em 1 s"),
            }
        }
        let dt = t.elapsed();
        assert!(dt <= Duration::from_secs(1), "{nome}: {dt:?}");
        tempos.push((nome, dt));
    }
    println!("BASE3 queda dos SSE com cookie depois de sair: {tempos:?}");
    for caminho in ["/v1/fluxo", "/api/v1/fluxo"] {
        let r = Sse::abrir(p, caminho, &[cookie(&c), mesmo_site()]).await;
        assert_eq!(r.status, 401, "{caminho} reaberto: {}", r.texto);
    }
    // Bearer na mesma hora: de pé.
    for (nome, s) in [("/v1/fluxo", &mut b_v1), ("/api/v1/fluxo", &mut b_api)] {
        match s.proximo(Duration::from_millis(1500)).await {
            Err(false) => {}
            outro => panic!("{nome} com Bearer: {outro:?}"),
        }
    }
    let (st, _) = m.http("GET", "/v1/eu", Some("ana"), None).await;
    assert_eq!(st, 200);
}

/// Base-3, item 3.2 (S-22, C-18): para a pessoa comum, `GET /api/v1/nos`
/// só traz os nós dela ou aqueles em que ela está em `autorizados`; um nó
/// alheio sem autorização não aparece e as rotas dele dão `403` ou `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base3_pessoa_comum_so_ve_nos_dela_ou_autorizados() {
    let m = Mesa::nova("base3c", "").await;
    let da_bia = m.parear_no_de_teste("bia").await.no;
    let autorizado = m.parear_no_de_teste("adm").await.no;
    let alheio = m.parear_no_de_teste("adm").await.no;
    let alheio_ana = m.parear_no_de_teste("ana").await.no;
    let (st, r) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{autorizado}/autorizados"),
        "adm",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, l) = json_api(&m, "GET", "/api/v1/nos", "bia", None, &[]).await;
    assert_eq!(st, 200);
    let mut nos: Vec<&str> = l["nos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["no"].as_str().unwrap())
        .collect();
    nos.sort_unstable();
    let mut esperado = vec![da_bia.as_str(), autorizado.as_str()];
    esperado.sort_unstable();
    assert_eq!(nos, esperado, "{l}");
    for n in l["nos"].as_array().unwrap() {
        let dono = n["dono"].as_str().unwrap();
        if dono == "bia" {
            assert!(n["autorizados"].is_array(), "dona recebe a lista: {n}");
        } else {
            // B-7: autorizada não dona não recebe a lista.
            assert!(n.get("autorizados").is_none(), "{n}");
        }
    }
    for no in [&alheio, &alheio_ana] {
        for (metodo, caminho, corpo) in [
            ("GET", format!("/api/v1/nos/{no}/estado"), None),
            (
                "POST",
                format!("/api/v1/nos/{no}/sondar"),
                Some(json!({"agente": "falso"})),
            ),
            (
                "PUT",
                format!("/api/v1/nos/{no}/autorizados"),
                Some(json!({"autorizados": ["bia"]})),
            ),
            ("POST", format!("/api/v1/nos/{no}/revogar"), Some(json!({}))),
            (
                "POST",
                "/api/v1/sessoes".to_owned(),
                Some(
                    json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}}),
                ),
            ),
        ] {
            let (st, r) = json_api(&m, metodo, &caminho, "bia", corpo, &[]).await;
            assert!(st == 403 || st == 404, "{metodo} {caminho}: {st} {r}");
        }
    }
    // A sessão do nó alheio também não aparece por filtro.
    let (st, l) = json_api(
        &m,
        "GET",
        &format!("/api/v1/sessoes?no={alheio}"),
        "bia",
        None,
        &[],
    )
    .await;
    assert!(
        (st == 200 && l["sessoes"].as_array().unwrap().is_empty()) || st == 403,
        "{st} {l}"
    );
    // E nada mudou nos nós alheios.
    let (_, l) = json_api(&m, "GET", "/api/v1/nos", "adm", None, &[]).await;
    let n = l["nos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["no"] == alheio.as_str())
        .unwrap()
        .clone();
    assert_eq!(n["autorizados"], json!([]), "{n}");
    assert_ne!(n["estado_conexao"], "revogado", "{n}");
}

/// Projeção multi-agente (`equipe: { mae, delegados, resumo }`), segurança
/// S-22/S-23 em `sessao_mae` e evento SSE `equipe.atualizada` sobre o `servico` real.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_multi_agente_contrato_seguranca_e_sse() {
    let m = Mesa::nova("equipe1", "").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c_ana = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c_ana.aceito["tipo"], "aceito");
    let no_ana = n_ana.no.clone();

    let n_bia = m.parear_no_de_teste("bia").await;
    let _c_bia = n_bia.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no_bia = n_bia.no.clone();

    let mut sse_ana = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(sse_ana.status, 200);
    let mut sse_bia = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "bia")]).await;
    assert_eq!(sse_bia.status, 200);

    let mut seq = 0u64;
    let abrir_no_ana = |id: &'static str,
                        hora: &'static str,
                        extra: Value|
     -> tokio::task::JoinHandle<Resp> {
        let mut corpo = json!({
            "no": no_ana,
            "agente": "falso",
            "perfil": "teste",
            "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"},
        });
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                corpo[k] = v.clone();
            }
        }
        let body = corpo.to_string();
        let tok = bearer(&m, "ana");
        let _ = (id, hora);
        tokio::spawn(async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&body)).await })
    };

    // 1. Abrir sessão mãe
    let t_mae = abrir_no_ana(
        "s-mae",
        "2026-11-28T10:00:00.000Z",
        json!({"delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coordenador", "nome": "Coordenador"}}),
    );
    seq += 1;
    let ev_ab = ev_no(
        seq,
        "sessao.aberta",
        "s-mae",
        "2026-11-28T10:00:00.000Z",
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
            "config_pessoal_carregada": false}),
    );
    atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev_ab],
        Some(json!({"sessao": "s-mae", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    let r = t_mae.await.unwrap();
    assert_eq!(r.status, 200, "{}", r.texto());

    // 2. Segurança S-22/S-23: Bia não pode vincular filha à sessão da Ana (403); inexistente dá 404; delegação inválida dá 400.
    let (st, _) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "bia",
        Some(json!({"no": no_bia, "agente": "falso", "perfil": "teste", "pasta": pasta_p, "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae"})),
        &[],
    )
    .await;
    assert_eq!(st, 403, "sessao_mae de outro dono deve dar 403");

    let (st, _) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(json!({"no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p, "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-inexistente"})),
        &[],
    )
    .await;
    assert_eq!(st, 404, "sessao_mae inexistente deve dar 404");

    let (st, _) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(json!({"no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p, "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae", "delegacao": {"slug": "../etc"}})),
        &[],
    )
    .await;
    assert_eq!(st, 400, "delegacao.slug inválido deve dar 400");

    // 3. Abrir filha em repasse + neta (nível 2) e conferir projeção e SSE
    let t_f1 = abrir_no_ana(
        "s-f1",
        "2026-11-28T10:01:00.000Z",
        json!({"sessao_mae": "s-mae", "delegacao": {"tipo": "repasse", "slug": "frontend", "assunto": "Cartões multi-agente"}}),
    );
    seq += 1;
    let ev_f1 = ev_no(
        seq,
        "sessao.aberta",
        "s-f1",
        "2026-11-28T10:01:00.000Z",
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
            "config_pessoal_carregada": false}),
    );
    let cmd_f1 = atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev_f1],
        Some(json!({"sessao": "s-f1", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert!(
        cmd_f1["dados"].get("sessao_mae").is_none() && cmd_f1["dados"].get("delegacao").is_none(),
        "campos de delegação nunca vazam pro contrato do motor: {cmd_f1}"
    );
    assert_eq!(t_f1.await.unwrap().status, 200);

    // Mudar estado da filha para rodando -> deve disparar equipe.atualizada pra Ana (e nunca pra Bia)
    seq += 1;
    enviar_evento(
        &mut c_ana,
        ev_no(
            seq,
            "sessao.estado",
            "s-f1",
            "2026-11-28T10:01:05.000Z",
            json!({"estado": "rodando"}),
        ),
    )
    .await;
    let evs = sse_ana
        .ate(5 * S, |e| {
            e.evento == "equipe.atualizada"
                && e.dados["dados"]["sessao"] == "s-mae"
                && e.dados["dados"]["equipe"]["resumo"]["trabalhando"] == 1
        })
        .await;
    assert!(evs.last().unwrap().id.is_none(), "aviso sem evento_id");

    // Bia não recebe nenhum evento da Ana
    match sse_bia.proximo(Duration::from_millis(400)).await {
        Err(false) => {}
        outro => panic!("Bia recebeu evento alheio: {outro:?}"),
    }

    // Conferir GET /api/v1/sessoes e GET /api/v1/sessoes/{id}
    let (st, l) = json_api(&m, "GET", "/api/v1/sessoes", "ana", None, &[]).await;
    assert_eq!(st, 200);
    let mae_item = l["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == "s-mae")
        .unwrap();
    assert_eq!(mae_item["equipe"]["resumo"]["total"], 1, "{mae_item}");
    assert_eq!(mae_item["equipe"]["resumo"]["trabalhando"], 1, "{mae_item}");
    assert_eq!(mae_item["equipe"]["delegados"][0]["slug"], "frontend");
    assert_eq!(mae_item["equipe"]["delegados"][0]["estado"], "trabalhando");

    let (st, det_f1) = json_api(&m, "GET", "/api/v1/sessoes/s-f1", "ana", None, &[]).await;
    assert_eq!(st, 200);
    assert_eq!(det_f1["sessao"]["equipe"]["mae"]["sessao"], "s-mae");
    assert_eq!(det_f1["sessao"]["equipe"]["mae"]["slug"], "coordenador");
    assert!(
        det_f1["sessao"].get("sessao_mae").is_none(),
        "campo cru não vaza fora de equipe.mae"
    );
}

/// Garante as correções pós-revisão cross-model:
/// - rejeição de `delegacao.estado/parecer/superada` na abertura;
/// - preservação de `sessao_mae` + `delegacao` + índice `equipe_filhas` + SSE no ramo `202 em_andamento`
///   sem vazar para a abertura seguinte no mesmo nó;
/// - isolamento S-22 (`pode_usar_no`) no SSE `equipe.atualizada` após revogação de autorização no nó;
/// - fast-path sem SSE `equipe.atualizada` para sessão isolada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_202_s22_revogacao_e_indice_o1() {
    let m = Mesa::nova("equipe202", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;

    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c_ana = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no_ana = n_ana.no.clone();

    let n_bia = m.parear_no_de_teste("bia").await;
    let mut c_bia = n_bia.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no_bia = n_bia.no.clone();

    // Bia autoriza Ana no nó dela para testar S-22 após revogação.
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no_bia}/autorizados"),
        "bia",
        Some(json!({"autorizados": ["ana"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);

    let mut sse_ana = Sse::abrir(p, "/api/v1/fluxo", &[bearer(&m, "ana")]).await;
    assert_eq!(sse_ana.status, 200);

    let mut seq_ana = 0u64;
    let mut seq_bia = 0u64;

    // 1. Abrir s-mae no nó da Ana
    let corpo_mae = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coordenador", "nome": "Coordenador"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_mae = tokio::spawn(async move {
        pedir(p, "POST", "/api/v1/sessoes", &[tok_ana], Some(&corpo_mae)).await
    });
    seq_ana += 1;
    let ev_mae = ev_no(
        seq_ana,
        "sessao.aberta",
        "s-mae",
        "2026-11-28T11:00:00.000Z",
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
            "config_pessoal_carregada": false}),
    );
    atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev_mae],
        Some(json!({"sessao": "s-mae", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert_eq!(t_mae.await.unwrap().status, 200);

    // 2. Campos mutáveis/terminais recusados na abertura (400)
    for invalido in [
        json!({"estado": "trabalhando"}),
        json!({"parecer": "aprovado"}),
        json!({"superada": true}),
    ] {
        let (st, _) = json_api(
            &m,
            "POST",
            "/api/v1/sessoes",
            "ana",
            Some(json!({
                "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
                "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae", "delegacao": invalido
            })),
            &[],
        )
        .await;
        assert_eq!(st, 400, "delegacao mutável na abertura deve dar 400");
    }

    // 3. Abertura que volta 202 em_andamento: motor só confirma `recebido` e atrasa `sessao.aberta`
    let corpo_202 = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "sessao_mae": "s-mae",
        "delegacao": {"tipo": "repasse", "slug": "tardia", "assunto": "Abertura 202"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_202 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok_ana, ("Idempotency-Key", "idem-202-equipe-1".into())],
            Some(&corpo_202),
        )
        .await
    });
    // Motor confirma `recebido` mas não responde dentro de prazo_abrir_s=1s -> API retorna 202
    let _cmd_202 = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    let r_202 = t_202.await.unwrap();
    assert_eq!(
        r_202.status,
        202,
        "esperava 202 em_andamento: {}",
        r_202.texto()
    );

    // Depois do 202, motor envia `sessao.aberta` para `s-202` -> vínculo + índice + SSE devem funcionar!
    seq_ana += 1;
    enviar_evento(
        &mut c_ana,
        ev_no(
            seq_ana,
            "sessao.aberta",
            "s-202",
            "2026-11-28T11:01:00.000Z",
            json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
                "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
                "config_pessoal_carregada": false}),
        ),
    )
    .await;
    sse_ana
        .ate(5 * S, |e| {
            e.evento == "equipe.atualizada"
                && e.dados["dados"]["sessao"] == "s-mae"
                && e.dados["dados"]["equipe"]["resumo"]["total"] == 1
        })
        .await;
    let (st, det_202) = json_api(&m, "GET", "/api/v1/sessoes/s-202", "ana", None, &[]).await;
    assert_eq!(st, 200);
    assert_eq!(det_202["sessao"]["equipe"]["mae"]["sessao"], "s-mae");

    // 4. Sessão isolada subsequente no mesmo nó NÃO herda vínculo do 202 e não dispara `equipe.atualizada`
    seq_ana += 1;
    enviar_evento(
        &mut c_ana,
        ev_no(
            seq_ana,
            "sessao.aberta",
            "s-solta",
            "2026-11-28T11:01:30.000Z",
            json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
                "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
                "config_pessoal_carregada": false}),
        ),
    )
    .await;
    let (st, l_ana) = json_api(&m, "GET", "/api/v1/sessoes", "ana", None, &[]).await;
    assert_eq!(st, 200);
    let mae_item = l_ana["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == "s-mae")
        .unwrap();
    assert_eq!(
        mae_item["equipe"]["resumo"]["total"], 1,
        "s-solta não pode herdar vínculo do 202"
    );

    // 5. S-22 no SSE: Ana abre filha `s-remota` no nó da Bia; depois Bia revoga Ana de `autorizados`.
    //    No `turno.fim` seguinte de `s-remota`, o SSE `equipe.atualizada` de `s-mae` NÃO pode incluir `s-remota`.
    let corpo_rem = json!({
        "no": no_bia, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "sessao_mae": "s-mae",
        "delegacao": {"tipo": "consulta", "slug": "remoto", "assunto": "Nó compartilhado"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_rem = tokio::spawn(async move {
        pedir(p, "POST", "/api/v1/sessoes", &[tok_ana], Some(&corpo_rem)).await
    });
    seq_bia += 1;
    let ev_rem = ev_no(
        seq_bia,
        "sessao.aberta",
        "s-remota",
        "2026-11-28T11:02:00.000Z",
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
            "config_pessoal_carregada": false}),
    );
    atender_no(
        &mut c_bia,
        "sessao.abrir",
        vec![ev_rem],
        Some(json!({"sessao": "s-remota", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert_eq!(t_rem.await.unwrap().status, 200);
    sse_ana
        .ate(5 * S, |e| {
            e.evento == "equipe.atualizada"
                && e.dados["dados"]["sessao"] == "s-mae"
                && e.dados["dados"]["equipe"]["resumo"]["total"] == 2
        })
        .await;

    // Bia tira Ana de `autorizados` do nó dela
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no_bia}/autorizados"),
        "bia",
        Some(json!({"autorizados": []})),
        &[],
    )
    .await;
    assert_eq!(st, 200);

    // `s-remota` recebe `turno.fim`: SSE de `s-mae` deve trazer total=1 (apenas `s-202`, sem `s-remota`)
    seq_bia += 1;
    enviar_evento(
        &mut c_bia,
        ev_no(
            seq_bia,
            "turno.fim",
            "s-remota",
            "2026-11-28T11:02:10.000Z",
            json!({"turno": "t1", "motivo": "fim", "tokens": {"total": 10}}),
        ),
    )
    .await;
    let evs = sse_ana
        .ate(5 * S, |e| {
            e.evento == "equipe.atualizada"
                && e.dados["dados"]["sessao"] == "s-mae"
                && e.dados["dados"]["equipe"]["resumo"]["total"] == 1
        })
        .await;
    let ultimo = evs.last().unwrap();
    let dels = ultimo.dados["dados"]["equipe"]["delegados"]
        .as_array()
        .unwrap();
    assert!(
        !dels.iter().any(|d| d["sessao"] == "s-remota"),
        "S-22: SSE não pode reintroduzir filha de nó revogado: {ultimo:?}"
    );
}

/// Garante a correção da rodada 3 para abertura em leque após `202` e
/// isolamento `S-23` entre pessoas no mesmo nó:
/// 1. C1 (`@aaa`, "Tarefa A") volta 202; C2 (`@bbb`, "Tarefa B") entra esperando
///    C1 assentar; `sessao.aberta` de C1 chega -> C1 fica com Ana + `@aaa` + "Tarefa A";
///    C2 acorda, volta 202 também e `sessao.aberta` de C2 chega -> C2 fica com Ana + `@bbb` + "Tarefa B".
/// 2. Quando C3 fica sem concluir além do prazo de espera, C4 recebe `409 sessao.abertura_em_andamento`
///    sem sobrescrever `em_voo`; depois C3 conclui intacta.
/// 3. Isolamento `S-23` entre pessoas: Ana volta 202, Bia (autorizada no nó da Ana) abre em seguida ->
///    sessão atrasada da Ana continua sendo da Ana (Bia recebe 403) e Bia recebe só a dela.
/// 4. Resposta tardia `ok: false` após `202` libera `em_voo` e acorda a próxima abertura.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_202_leque_e_isolamento_entre_pessoas() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equipe202leque", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;

    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c_ana = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no_ana = n_ana.no.clone();

    // Ana autoriza Bia no nó dela (cenário cross-user S-23).
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no_ana}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);

    let mut seq = 0u64;
    let ev_aberta = |seq: &mut u64, sid: &str, hora: &str| {
        *seq += 1;
        ev_no(
            *seq,
            "sessao.aberta",
            sid,
            hora,
            json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": pasta_p,
                "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
                "config_pessoal_carregada": false}),
        )
    };

    // Abrir mãe s-mae
    let corpo_mae = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coord"}
    })
    .to_string();
    let tok = bearer(&m, "ana");
    let t_mae =
        tokio::spawn(
            async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo_mae)).await },
        );
    let ev = ev_aberta(&mut seq, "s-mae", "2026-11-28T12:00:00.000Z");
    atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev],
        Some(json!({"sessao": "s-mae", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert_eq!(t_mae.await.unwrap().status, 200);

    // 1. Leque 202: C1 (@aaa) volta 202, C2 (@bbb) entra e espera C1 assentar
    let c1_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
        "delegacao": {"tipo": "repasse", "slug": "aaa", "assunto": "Tarefa A"}
    })
    .to_string();
    let tok = bearer(&m, "ana");
    let t_c1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "leque-c1".into())],
            Some(&c1_body),
        )
        .await
    });
    let _cmd_c1 = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    assert_eq!(t_c1.await.unwrap().status, 202, "C1 deve voltar 202");

    // C2 entra enquanto C1 ainda está em voo
    let c2_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
        "delegacao": {"tipo": "repasse", "slug": "bbb", "assunto": "Tarefa B"}
    })
    .to_string();
    let tok = bearer(&m, "ana");
    let t_c2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "leque-c2".into())],
            Some(&c2_body),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Chega `sessao.aberta` atrasada de C1 -> aplica @aaa/Tarefa A, libera vaga e acorda C2
    let ev = ev_aberta(&mut seq, "s-c1", "2026-11-28T12:00:05.000Z");
    enviar_evento(&mut c_ana, ev).await;

    // C2 acorda, manda comando ao nó e também volta 202
    let _cmd_c2 = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    assert_eq!(t_c2.await.unwrap().status, 202, "C2 deve voltar 202");

    // Chega `sessao.aberta` atrasada de C2 -> aplica @bbb/Tarefa B para Ana
    let ev = ev_aberta(&mut seq, "s-c2", "2026-11-28T12:00:08.000Z");
    enviar_evento(&mut c_ana, ev).await;

    let (st1, d1) = json_api(&m, "GET", "/api/v1/sessoes/s-c1", "ana", None, &[]).await;
    let (st2, d2) = json_api(&m, "GET", "/api/v1/sessoes/s-c2", "ana", None, &[]).await;
    assert_eq!(st1, 200, "Ana vê s-c1: {d1}");
    assert_eq!(st2, 200, "Ana vê s-c2 (não perdeu dono!): {d2}");
    assert_eq!(d1["sessao"]["equipe"]["mae"]["sessao"], "s-mae");
    assert_eq!(d2["sessao"]["equipe"]["mae"]["sessao"], "s-mae");

    let (st_m, dm) = json_api(&m, "GET", "/api/v1/sessoes/s-mae", "ana", None, &[]).await;
    assert_eq!(st_m, 200);
    assert_eq!(dm["sessao"]["equipe"]["resumo"]["total"], 2, "{dm}");
    let dels = dm["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_c1 = dels.iter().find(|x| x["sessao"] == "s-c1").unwrap();
    let d_c2 = dels.iter().find(|x| x["sessao"] == "s-c2").unwrap();
    assert_eq!(d_c1["slug"], "aaa", "s-c1 mantém @aaa: {d_c1}");
    assert_eq!(d_c1["assunto"], "Tarefa A");
    assert_eq!(d_c2["slug"], "bbb", "s-c2 mantém @bbb: {d_c2}");
    assert_eq!(d_c2["assunto"], "Tarefa B");

    // 2. Contenção sem conclusão dentro do prazo: C4 recebe 409 sem sobrescrever C3
    let c3_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
        "delegacao": {"tipo": "repasse", "slug": "ccc", "assunto": "Tarefa C"}
    })
    .to_string();
    let tok = bearer(&m, "ana");
    let t_c3 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "leque-c3".into())],
            Some(&c3_body),
        )
        .await
    });
    let _cmd_c3 = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    assert_eq!(t_c3.await.unwrap().status, 202);

    // C4 espera prazo_abrir_s=1s e retorna 409 repetível sem sobrescrever C3
    let (st4, r4) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(json!({
            "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
            "delegacao": {"tipo": "repasse", "slug": "ddd", "assunto": "Tarefa D"}
        })),
        &[],
    )
    .await;
    assert_eq!(st4, 409, "deve recusar 409 enquanto C3 não assenta: {r4}");
    assert_eq!(r4["erro"]["codigo"], "sessao.abertura_em_andamento");
    assert_eq!(r4["erro"]["pode_repetir"], true);

    // Agora C3 conclui intacta com @ccc/Tarefa C
    let ev = ev_aberta(&mut seq, "s-c3", "2026-11-28T12:00:12.000Z");
    enviar_evento(&mut c_ana, ev).await;
    let (_, dm3) = json_api(&m, "GET", "/api/v1/sessoes/s-mae", "ana", None, &[]).await;
    let d_c3 = dm3["sessao"]["equipe"]["delegados"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == "s-c3")
        .unwrap();
    assert_eq!(d_c3["slug"], "ccc");
    assert_eq!(d_c3["assunto"], "Tarefa C");

    // 3. Isolamento S-23 entre pessoas: Ana volta 202 -> Bia entra no mesmo nó -> sessão da Ana NÃO vira da Bia!
    let ana_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_ana_202 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok_ana, ("Idempotency-Key", "s23-ana".into())],
            Some(&ana_body),
        )
        .await
    });
    let _cmd_ana = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    assert_eq!(t_ana_202.await.unwrap().status, 202);

    let bia_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}
    })
    .to_string();
    let tok_bia = bearer(&m, "bia");
    let t_bia = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok_bia, ("Idempotency-Key", "s23-bia".into())],
            Some(&bia_body),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Chega `sessao.aberta` da Ana enquanto Bia espera -> s-ana fica estritamente com Ana!
    let ev = ev_aberta(&mut seq, "s-ana-priv", "2026-11-28T12:00:15.000Z");
    enviar_evento(&mut c_ana, ev).await;

    // Bia acorda e abre sua própria sessão `s-bia-priv`
    let ev_b = ev_aberta(&mut seq, "s-bia-priv", "2026-11-28T12:00:16.000Z");
    atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev_b],
        Some(json!({"sessao": "s-bia-priv", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert_eq!(t_bia.await.unwrap().status, 200);

    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-priv", "ana", None, &[])
            .await
            .0,
        200,
        "Ana continua dona de s-ana-priv"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-priv", "bia", None, &[])
            .await
            .0,
        403,
        "S-23: Bia NUNCA pode herdar sessão da Ana após 202"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-bia-priv", "bia", None, &[])
            .await
            .0,
        200,
        "Bia é dona de s-bia-priv"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-bia-priv", "ana", None, &[])
            .await
            .0,
        403,
        "S-23: Ana não lê sessão da Bia"
    );

    // 4. Resposta tardia `ok: false` após `202` limpa `em_voo` e acorda a próxima abertura
    let c5_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_c5 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok_ana, ("Idempotency-Key", "err-tardio-1".into())],
            Some(&c5_body),
        )
        .await
    });
    let cmd_c5 = atender_no(&mut c_ana, "sessao.abrir", vec![], None).await;
    assert_eq!(t_c5.await.unwrap().status, 202);

    // Próxima abertura entra esperando C5
    let c6_body = json!({
        "no": no_ana, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}
    })
    .to_string();
    let tok_ana = bearer(&m, "ana");
    let t_c6 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok_ana, ("Idempotency-Key", "err-tardio-2".into())],
            Some(&c6_body),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Motor responde erro tardio para C5 (sem `sessao.aberta`) -> `reconciliar_abertura_tardia` libera vaga!
    c_ana
        .ws
        .send(Message::text(
            json!({
                "v": 1, "tipo": "resposta", "id": cmd_c5["id"], "ok": false,
                "erro": {"codigo": "agente.falha", "mensagem": "falhou", "pode_repetir": true}
            })
            .to_string(),
        ))
        .await
        .unwrap();

    // C6 acorda imediatamente e abre s-c6 com sucesso
    let ev6 = ev_aberta(&mut seq, "s-c6", "2026-11-28T12:00:20.000Z");
    atender_no(
        &mut c_ana,
        "sessao.abrir",
        vec![ev6],
        Some(json!({"sessao": "s-c6", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})),
    )
    .await;
    assert_eq!(t_c6.await.unwrap().status, 200);
}

fn r4_ev_aberta(seq: &mut u64, sid: &str, hora: &str) -> Value {
    *seq += 1;
    ev_no(
        *seq,
        "sessao.aberta",
        sid,
        hora,
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": "/tmp/p",
            "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
            "config_pessoal_carregada": false}),
    )
}

/// : uma abertura com `prazo_abrir_s = 1` conclui em 200, ou volta 202 (a espera da
/// resposta estourou sob carga) e conclui depois: a sessão fica de `pessoa` dentro do prazo.
/// 409 (ou qualquer outro status) falha.
async fn concluiu_sem_409(m: &Mesa, status: u16, pessoa: &str, sessao: &str, contexto: &str) {
    assert!(
        status == 200 || status == 202,
        "{contexto}: status {status} (só 200, ou 202 que conclui)"
    );
    if status == 200 {
        return;
    }
    let fim = std::time::Instant::now() + 10 * S;
    loop {
        let caminho = format!("/api/v1/sessoes/{sessao}");
        let st = json_api(m, "GET", &caminho, pessoa, None, &[]).await.0;
        if st == 200 {
            return;
        }
        assert!(
            std::time::Instant::now() < fim,
            "{contexto}: voltou 202 e {sessao} não ficou de {pessoa} em 10 s (último status {st})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn r4_res_aberta(sid: &str) -> Value {
    json!({"sessao": sid, "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})
}

/// Rodada 4 — Sonda A (contrato §5.2: resposta antes de `sessao.aberta`, S-23 entre pessoas):
/// Ana volta 202; Bia espera no mesmo nó; `resposta ok:true` da Ana chega ANTES da `sessao.aberta`;
/// Bia acorda e fica em voo; `sessao.aberta` da Ana chega depois -> `s-ana-x` continua da Ana
/// (Bia recebe 403) e `s-bia-x` fica com a Bia (Ana recebe 403).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r4_a_resposta_antes_da_aberta_entre_pessoas() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper4a", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let mut seq = 0u64;
    let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}})
    .to_string();

    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_ana = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4a-ana".into())],
            Some(&b),
        )
        .await
    });
    let cmd_ana = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t_ana.await.unwrap().status, 202);

    let (tok, b) = (bearer(&m, "bia"), corpo.clone());
    let t_bia = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4a-bia".into())],
            Some(&b),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Resposta tardia `ok: true` da Ana chega ANTES da `sessao.aberta`
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd_ana["id"], "ok": true, "resultado": r4_res_aberta("s-ana-x")})
            .to_string(),
    ))
    .await
    .unwrap();
    let cmd_bia = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-ana-x", "2026-11-28T12:00:01.000Z"),
    )
    .await;
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-bia-x", "2026-11-28T12:00:02.000Z"),
    )
    .await;
    responder_no(&mut c, &cmd_bia, r4_res_aberta("s-bia-x"), false).await;
    assert_eq!(t_bia.await.unwrap().status, 200);

    let (ga, da) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-x", "ana", None, &[]).await;
    let (gb, _) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-x", "bia", None, &[]).await;
    let (gba, _) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-x", "ana", None, &[]).await;
    let (gbb, db) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-x", "bia", None, &[]).await;
    assert_eq!(ga, 200, "Ana deve ser dona de s-ana-x: {da}");
    assert_eq!(gb, 403, "S-23: Bia não pode acessar s-ana-x");
    assert_eq!(gbb, 200, "Bia deve ser dona de s-bia-x: {db}");
    assert_eq!(gba, 403, "S-23: Ana não pode acessar s-bia-x");

    let (_, la) = json_api(&m, "GET", "/api/v1/sessoes", "ana", None, &[]).await;
    let (_, lb) = json_api(&m, "GET", "/api/v1/sessoes", "bia", None, &[]).await;
    let ids = |l: &Value| -> Vec<String> {
        l["sessoes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["sessao"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&la), vec!["s-ana-x".to_owned()]);
    assert_eq!(ids(&lb), vec!["s-bia-x".to_owned()]);
}

/// Rodada 4 — Sonda B (resposta tardia `ok: true` antes de `sessao.aberta` em leque da mesma pessoa):
/// C1 (`@aaa`, "Tarefa A") volta 202; C2 (`@bbb`, "Tarefa B") espera; resposta tardia de C1 chega
/// antes da `sessao.aberta`; C2 também volta 202; `sessao.aberta` de C1 chega enquanto C2 está em
/// voo; depois chega `sessao.aberta` de C2 -> ambas mantêm dono e delegação corretos na mãe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r4_b_resposta_antes_da_aberta_leque() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper4b", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let mut seq = 0u64;

    let corpo_mae = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coord"}})
    .to_string();
    let tok = bearer(&m, "ana");
    let t =
        tokio::spawn(
            async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo_mae)).await },
        );
    let ev = r4_ev_aberta(&mut seq, "s-mae", "2026-11-28T12:00:00.000Z");
    atender_no(
        &mut c,
        "sessao.abrir",
        vec![ev],
        Some(r4_res_aberta("s-mae")),
    )
    .await;
    assert_eq!(t.await.unwrap().status, 200);

    let filha = |slug: &str, assunto: &str| {
        json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
            "delegacao": {"tipo": "repasse", "slug": slug, "assunto": assunto}})
        .to_string()
    };
    let (tok, b) = (bearer(&m, "ana"), filha("aaa", "Tarefa A"));
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4b-c1".into())],
            Some(&b),
        )
        .await
    });
    let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t1.await.unwrap().status, 202);

    let (tok, b) = (bearer(&m, "ana"), filha("bbb", "Tarefa B"));
    let t2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4b-c2".into())],
            Some(&b),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd1["id"], "ok": true, "resultado": r4_res_aberta("s-c1")})
            .to_string(),
    ))
    .await
    .unwrap();
    let _cmd2 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-c1", "2026-11-28T12:00:05.000Z"),
    )
    .await;
    assert_eq!(t2.await.unwrap().status, 202);
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-c2", "2026-11-28T12:00:08.000Z"),
    )
    .await;

    let (g1, d1) = json_api(&m, "GET", "/api/v1/sessoes/s-c1", "ana", None, &[]).await;
    let (g2, d2) = json_api(&m, "GET", "/api/v1/sessoes/s-c2", "ana", None, &[]).await;
    assert_eq!(g1, 200, "Ana vê s-c1: {d1}");
    assert_eq!(g2, 200, "Ana vê s-c2 (não perdeu dono!): {d2}");

    let (gm, dm) = json_api(&m, "GET", "/api/v1/sessoes/s-mae", "ana", None, &[]).await;
    assert_eq!(gm, 200);
    assert_eq!(dm["sessao"]["equipe"]["resumo"]["total"], 2, "{dm}");
    let dels = dm["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_c1 = dels.iter().find(|x| x["sessao"] == "s-c1").unwrap();
    let d_c2 = dels.iter().find(|x| x["sessao"] == "s-c2").unwrap();
    assert_eq!(d_c1["slug"], "aaa");
    assert_eq!(d_c1["assunto"], "Tarefa A");
    assert_eq!(d_c2["slug"], "bbb");
    assert_eq!(d_c2["assunto"], "Tarefa B");
}

/// Rodada 4 — Sonda C (202 seguido de queda/reconexão do nó + repetição C-25 + replay S-23):
/// 1. Após 202 + queda + reconexão sem resposta/evento, novas aberturas NÃO ficam presas em 409
///    (passam imediatamente após a janela de graça de reconexão e funcionam normalmente);
/// 2. Repetição C-25 com a mesma `Idempotency-Key` (tanto após reconexão quanto na mesma conexão
///    viva) nunca leva 409 e encaminha a mesma `chave` ao nó;
/// 3. Quando o nó reconecta e reenvia `sessao.aberta` dentro da janela de graça enquanto outra
///    pessoa tenta abrir, S-23 continua preservado (a sessão reenviada continua da Ana).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r4_c_202_queda_reconexao_e_repeticao_c25() {
    let m = Mesa::nova("equiper4c", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let mut seq = 0u64;
    let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}});

    // 1. C1 volta 202 e o nó cai sem nunca responder nem emitir evento
    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-c1".into())],
            Some(&b),
        )
        .await
    });
    let _cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t1.await.unwrap().status, 202);
    drop(c);
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Nó reconecta sem eventos pendentes; após janela de graça (200ms > 150ms), destrava!
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 1a. Abertura nova chega no nó `c2` e conclui 200 (sem 409!)
    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t_nova =
        tokio::spawn(async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&b)).await });
    let ev = r4_ev_aberta(&mut seq, "s-pos-queda-1", "2026-11-28T12:10:00.000Z");
    atender_no(
        &mut c2,
        "sessao.abrir",
        vec![ev],
        Some(r4_res_aberta("s-pos-queda-1")),
    )
    .await;
    // : com `prazo_abrir_s = 1`, máquina carregada pode estourar a espera da resposta e
    // a abertura volta 202 (em andamento): certo. O que não pode é 409; e a 202 tem de concluir.
    concluiu_sem_409(
        &m,
        t_nova.await.unwrap().status,
        "ana",
        "s-pos-queda-1",
        "nova abertura após queda não pode dar 409",
    )
    .await;

    // 1b. Mesmo com `c2` mudo (caso literal da Sonda C), nova abertura falha como 503 (nunca 409)
    //     e não volta a travar o nó para a chamada seguinte.
    let (st_mudo, r_mudo) = json_api(
        &m,
        "POST",
        "/api/v1/sessoes",
        "ana",
        Some(corpo.clone()),
        &[],
    )
    .await;
    assert_ne!(
        st_mudo, 409,
        "nó reconectado nunca pode ficar preso em 409: {r_mudo}"
    );
    // Descarta o comando que ficou pendente no socket de `c2` reconectando limpo
    drop(c2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");

    // 1c. 202 + queda + reconexão + repetição C-25 imediata (mesmo antes da janela de graça):
    //     nunca devolve 409 e encaminha a mesma `chave` para `c2`.
    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t_c25_q = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-pos-queda".into())],
            Some(&b),
        )
        .await
    });
    let cmd_q1 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
    assert_eq!(t_c25_q.await.unwrap().status, 202);
    drop(c2);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");
    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t_c25_q2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-pos-queda".into())],
            Some(&b),
        )
        .await
    });
    let ev_q = r4_ev_aberta(&mut seq, "s-c25-pos-queda", "2026-11-28T12:10:30.000Z");
    let cmd_q2 = atender_no(
        &mut c2,
        "sessao.abrir",
        vec![ev_q],
        Some(r4_res_aberta("s-c25-pos-queda")),
    )
    .await;
    assert_eq!(cmd_q2["chave"], cmd_q1["chave"]);
    // : 200, ou 202 (prazo de 1 s estourado sob carga) que conclui; nunca 409.
    concluiu_sem_409(
        &m,
        t_c25_q2.await.unwrap().status,
        "ana",
        "s-c25-pos-queda",
        "repetição C-25 após queda/reconexão não pode dar 409",
    )
    .await;

    // 2. Repetição C-25 na mesma conexão viva: C2 volta 202, repetição com mesma Idempotency-Key
    //    passa imediatamente (sem 409), manda a mesma `chave` e volta 200 repetida=true.
    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t_vivo = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-vivo".into())],
            Some(&b),
        )
        .await
    });
    let cmd_v1 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
    assert_eq!(t_vivo.await.unwrap().status, 202);

    let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
    let t_rep = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-vivo".into())],
            Some(&b),
        )
        .await
    });
    let cmd_v2 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
    assert_eq!(
        cmd_v2["chave"], cmd_v1["chave"],
        "repetição C-25 deve enviar a mesma chave de idempotência ao nó"
    );
    enviar_evento(
        &mut c2,
        r4_ev_aberta(&mut seq, "s-c25-vivo", "2026-11-28T12:11:00.000Z"),
    )
    .await;
    responder_no(&mut c2, &cmd_v2, r4_res_aberta("s-c25-vivo"), true).await;
    let mut r_rep = t_rep.await.unwrap();
    // : sob carga a espera de 1 s pode estourar e a repetição voltar 202. Uma nova
    // tentativa única, depois da conclusão, com a mesma chave e o mesmo corpo, tem de dar 200
    // com `repetida == true` (o nó repete a mesma chave): continua provando a C-25.
    if r_rep.status == 202 {
        concluiu_sem_409(&m, 202, "ana", "s-c25-vivo", "repetição C-25 (202)").await;
        let (tok, b) = (bearer(&m, "ana"), corpo.to_string());
        let t_rep2 = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", "r4c-vivo".into())],
                Some(&b),
            )
            .await
        });
        let cmd_v3 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
        assert_eq!(
            cmd_v3["chave"], cmd_v1["chave"],
            "a nova tentativa da C-25 manda a mesma chave ao nó"
        );
        responder_no(&mut c2, &cmd_v3, r4_res_aberta("s-c25-vivo"), true).await;
        r_rep = t_rep2.await.unwrap();
    }
    assert_eq!(
        r_rep.status,
        200,
        "repetição C-25 não pode dar 409: {}",
        r_rep.texto()
    );
    assert_eq!(r_rep.json()["repetida"], true);

    // 3. Reconexão com reenvio imediato de `sessao.aberta` dentro da janela de graça
    //    (em nó limpo, sem abertura arquivada anterior pendente):
    //    Ana volta 202 -> nó cai e reconecta -> Bia tenta abrir logo na sequência ->
    //    nó reenvia `sessao.aberta("s-ana-replay")` -> continua da Ana (S-23 preservado)!
    drop(c2);
    let n_replay = m.parear_no_de_teste("ana").await;
    let mut c2 = n_replay.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no_replay = n_replay.no.clone();
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no_replay}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let mut seq_r = 0u64;
    let corpo_r = json!({"no": no_replay, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}});

    let (tok, b) = (bearer(&m, "ana"), corpo_r.to_string());
    let t_ana2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-replay-ana".into())],
            Some(&b),
        )
        .await
    });
    let _cmd_ana2 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
    assert_eq!(t_ana2.await.unwrap().status, 202);
    drop(c2);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut c3 = n_replay.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c3.aceito["tipo"], "aceito");

    // O nó reenvia a `sessao.aberta` logo após o `aceito`.: a Bia só abre depois da
    // confirmação dela (`enviar_evento` espera o `ate_seq`, que sai após o commit): sem isso, em
    // máquina carregada a graça de 150 ms da Bia vencia no meio da gravação e a abertura da Ana
    // ia para `aberturas_tardias` já consumida. O que se afirma abaixo não muda.
    enviar_evento(
        &mut c3,
        r4_ev_aberta(&mut seq_r, "s-ana-replay", "2026-11-28T12:12:00.000Z"),
    )
    .await;
    let (tok, b) = (bearer(&m, "bia"), corpo_r.to_string());
    let t_bia = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-replay-bia".into())],
            Some(&b),
        )
        .await
    });
    let ev_b = r4_ev_aberta(&mut seq_r, "s-bia-pos", "2026-11-28T12:12:01.000Z");
    atender_no(
        &mut c3,
        "sessao.abrir",
        vec![ev_b],
        Some(r4_res_aberta("s-bia-pos")),
    )
    .await;
    // : 200, ou 202 (prazo de 1 s estourado sob carga) que conclui; nunca 409.
    concluiu_sem_409(
        &m,
        t_bia.await.unwrap().status,
        "bia",
        "s-bia-pos",
        "abertura da Bia após a reconexão",
    )
    .await;
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-replay", "ana", None, &[])
            .await
            .0,
        200,
        "Ana continua dona da sessão reenviada após reconexão"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-replay", "bia", None, &[])
            .await
            .0,
        403,
        "S-23: Bia não pode herdar sessão reenviada da Ana após reconexão"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-bia-pos", "bia", None, &[])
            .await
            .0,
        200
    );

    // 4. Queda breve sem reinício do motor (arquivamento em `aberturas_tardias`):
    //    Ana volta 202 -> cai e reconecta -> após graça (>150ms), Bia entra em voo ->
    //    chega resposta tardia `cmd_blip` da Ana seguida de `sessao.aberta("s-ana-blip")` ->
    //    `s-ana-blip` continua da Ana (403 p/ Bia) e `em_voo` da Bia permanece intacto!
    let (tok, b) = (bearer(&m, "ana"), corpo_r.to_string());
    let t_blip = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-blip-ana".into())],
            Some(&b),
        )
        .await
    });
    let cmd_blip = atender_no(&mut c3, "sessao.abrir", vec![], None).await;
    assert_eq!(t_blip.await.unwrap().status, 202);
    drop(c3);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut c4 = n_replay.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c4.aceito["tipo"], "aceito");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Bia abre na nova conexão; a entrada da Ana vai para `aberturas_tardias`
    let (tok, b) = (bearer(&m, "bia"), corpo_r.to_string());
    let t_bia_blip = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4c-blip-bia".into())],
            Some(&b),
        )
        .await
    });
    let _cmd_bia_blip = atender_no(&mut c4, "sessao.abrir", vec![], None).await;

    // Motor que não reiniciou envia resposta tardia de `cmd_blip` e `sessao.aberta` da Ana
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    c4.ws
        .send(Message::text(
            json!({"v": 1, "tipo": "resposta", "id": cmd_blip["id"], "ok": true, "resultado": r4_res_aberta("s-ana-blip")})
                .to_string(),
        ))
        .await
        .unwrap();
    // : espera explícita da reconciliação da resposta tardia. A reconciliação tira a
    // abertura da Ana de `aberturas_tardias` antes de gravar `s-ana-blip` com dono; então o 200
    // da Ana aqui (antes da `sessao.aberta`) prova que não sobra abertura arquivada no nó.
    let prazo_rec = std::time::Instant::now() + 10 * S;
    loop {
        let st = json_api(&m, "GET", "/api/v1/sessoes/s-ana-blip", "ana", None, &[])
            .await
            .0;
        if st == 200 {
            break;
        }
        assert!(
            std::time::Instant::now() < prazo_rec,
            "a resposta tardia de cmd_blip não foi reconciliada em 10 s (último status {st})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    enviar_evento(
        &mut c4,
        r4_ev_aberta(&mut seq_r, "s-ana-blip", "2026-11-28T12:13:00.000Z"),
    )
    .await;
    assert_eq!(t_bia_blip.await.unwrap().status, 202);
    enviar_evento(
        &mut c4,
        r4_ev_aberta(&mut seq_r, "s-bia-blip", "2026-11-28T12:13:02.000Z"),
    )
    .await;

    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-blip", "ana", None, &[])
            .await
            .0,
        200,
        "resposta arquivada preserva Ana como dona de s-ana-blip"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-ana-blip", "bia", None, &[])
            .await
            .0,
        403,
        "S-23: Bia não pode ler s-ana-blip"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-bia-blip", "bia", None, &[])
            .await
            .0,
        200,
        "Bia mantém s-bia-blip após resposta arquivada da Ana"
    );
    assert_eq!(
        json_api(&m, "GET", "/api/v1/sessoes/s-bia-blip", "ana", None, &[])
            .await
            .0,
        403,
        "S-23: Ana não pode ler s-bia-blip"
    );
}

/// Rodada 4 — Sonda D (caminho 200 com resposta antes do evento + seguinte 202):
/// C1 conclui no prazo (200) com `resposta` antes de `sessao.aberta`; C2 entra em voo;
/// a `sessao.aberta` de C1 chega enquanto C2 está em voo e NÃO pode apagar o `em_voo` de C2;
/// C2 volta 202 e depois `sessao.aberta` de C2 chega -> ambas ficam com Ana e delegações intactas.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r4_d_ok_resposta_antes_e_seguinte_202() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper4d", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let mut seq = 0u64;

    let corpo_mae = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coord"}})
    .to_string();
    let tok = bearer(&m, "ana");
    let t =
        tokio::spawn(
            async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo_mae)).await },
        );
    let ev = r4_ev_aberta(&mut seq, "s-mae", "2026-11-28T12:00:00.000Z");
    atender_no(
        &mut c,
        "sessao.abrir",
        vec![ev],
        Some(r4_res_aberta("s-mae")),
    )
    .await;
    assert_eq!(t.await.unwrap().status, 200);

    let filha = |slug: &str, assunto: &str| {
        json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
            "delegacao": {"tipo": "repasse", "slug": slug, "assunto": assunto}})
        .to_string()
    };
    let (tok, b) = (bearer(&m, "ana"), filha("aaa", "Tarefa A"));
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4d-c1".into())],
            Some(&b),
        )
        .await
    });
    let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;

    let (tok, b) = (bearer(&m, "ana"), filha("bbb", "Tarefa B"));
    let t2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r4d-c2".into())],
            Some(&b),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // C1 termina 200 com `resposta` ANTES da `sessao.aberta`
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd1["id"], "ok": true, "resultado": r4_res_aberta("s-c1")})
            .to_string(),
    ))
    .await
    .unwrap();
    assert_eq!(t1.await.unwrap().status, 200);

    // C2 entra em voo e recebe `recebido`
    let _cmd2 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    // `sessao.aberta` atrasada de C1 chega enquanto C2 está em voo -> NÃO pode consumir `em_voo` de C2!
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-c1", "2026-11-28T12:00:05.000Z"),
    )
    .await;
    assert_eq!(t2.await.unwrap().status, 202);
    // Agora chega `sessao.aberta` de C2 -> consome `em_voo` de C2 com Ana + @bbb/Tarefa B!
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-c2", "2026-11-28T12:00:08.000Z"),
    )
    .await;

    let (g1, d1) = json_api(&m, "GET", "/api/v1/sessoes/s-c1", "ana", None, &[]).await;
    let (g2, d2) = json_api(&m, "GET", "/api/v1/sessoes/s-c2", "ana", None, &[]).await;
    assert_eq!(g1, 200, "Ana vê s-c1: {d1}");
    assert_eq!(g2, 200, "Ana vê s-c2 (não perdeu dono!): {d2}");

    let (gm, dm) = json_api(&m, "GET", "/api/v1/sessoes/s-mae", "ana", None, &[]).await;
    assert_eq!(gm, 200);
    assert_eq!(dm["sessao"]["equipe"]["resumo"]["total"], 2, "{dm}");
    let dels = dm["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_c1 = dels.iter().find(|x| x["sessao"] == "s-c1").unwrap();
    let d_c2 = dels.iter().find(|x| x["sessao"] == "s-c2").unwrap();
    assert_eq!(d_c1["slug"], "aaa");
    assert_eq!(d_c1["assunto"], "Tarefa A");
    assert_eq!(d_c2["slug"], "bbb");
    assert_eq!(d_c2["assunto"], "Tarefa B");
}

/// Rodada 5 — Sonda E (abertura arquivada após graça de 150 ms, evento antes da resposta, S-23):
/// Ana volta 202 -> nó cai e reconecta -> 250 ms depois Bia abre (Ana arquivada em `aberturas_tardias`) ->
/// chega `sessao.aberta("s-ana-e")` ANTES da `resposta` da Ana -> `s-ana-e` nasce sem dono e não consome
/// `em_voo` da Bia -> `resposta` da Ana reivindica `s-ana-e` para Ana -> Bia conclui `s-bia-e` intacta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r5_e_arquivada_evento_antes_entre_pessoas() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper5e", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let mut seq = 0u64;
    let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}})
    .to_string();

    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_ana = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5e-ana".into())],
            Some(&b),
        )
        .await
    });
    let cmd_ana = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t_ana.await.unwrap().status, 202);
    drop(c);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (tok, b) = (bearer(&m, "bia"), corpo.clone());
    let t_bia = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5e-bia".into())],
            Some(&b),
        )
        .await
    });
    let cmd_bia = atender_no(&mut c2, "sessao.abrir", vec![], None).await;

    // `sessao.aberta` da Ana chega ANTES da `resposta` dela enquanto Bia está em voo!
    enviar_evento(
        &mut c2,
        r4_ev_aberta(&mut seq, "s-ana-e", "2026-11-29T00:00:01.000Z"),
    )
    .await;
    c2.ws
        .send(Message::text(
            json!({"v": 1, "tipo": "resposta", "id": cmd_ana["id"], "ok": true, "resultado": r4_res_aberta("s-ana-e")})
                .to_string(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    enviar_evento(
        &mut c2,
        r4_ev_aberta(&mut seq, "s-bia-e", "2026-11-29T00:00:02.000Z"),
    )
    .await;
    responder_no(&mut c2, &cmd_bia, r4_res_aberta("s-bia-e"), false).await;
    assert_eq!(t_bia.await.unwrap().status, 200);

    let (ga, da) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-e", "ana", None, &[]).await;
    let (gb, _) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-e", "bia", None, &[]).await;
    let (gba, _) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-e", "ana", None, &[]).await;
    let (gbb, db) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-e", "bia", None, &[]).await;
    assert_eq!(ga, 200, "Ana deve recuperar s-ana-e: {da}");
    assert_eq!(gb, 403, "S-23: Bia NUNCA pode herdar s-ana-e");
    assert_eq!(gbb, 200, "Bia deve receber s-bia-e: {db}");
    assert_eq!(gba, 403, "S-23: Ana não pode acessar s-bia-e");

    let (_, la) = json_api(&m, "GET", "/api/v1/sessoes", "ana", None, &[]).await;
    let (_, lb) = json_api(&m, "GET", "/api/v1/sessoes", "bia", None, &[]).await;
    let ids = |l: &Value| -> Vec<String> {
        l["sessoes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["sessao"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&la), vec!["s-ana-e".to_owned()]);
    assert_eq!(ids(&lb), vec!["s-bia-e".to_owned()]);
}

/// Rodada 5 — Sonda F (abertura arquivada após graça, evento antes da resposta, leque da mesma pessoa):
/// C1 `@aaa`/`Tarefa A` volta 202 -> cai e reconecta -> 250 ms depois C2 `@bbb`/`Tarefa B` entra ->
/// `sessao.aberta("s-c1")` chega antes da `resposta` de C1 -> C2 volta 202 -> `sessao.aberta("s-c2")` ->
/// ambas ficam com Ana, delegações corretas e listadas na mãe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r5_f_arquivada_evento_antes_leque() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper5f", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let mut seq = 0u64;

    let corpo_mae = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coord"}})
    .to_string();
    let tok = bearer(&m, "ana");
    let t =
        tokio::spawn(
            async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo_mae)).await },
        );
    let ev = r4_ev_aberta(&mut seq, "s-mae", "2026-11-29T00:00:00.000Z");
    atender_no(
        &mut c,
        "sessao.abrir",
        vec![ev],
        Some(r4_res_aberta("s-mae")),
    )
    .await;
    assert_eq!(t.await.unwrap().status, 200);

    let filha = |slug: &str, assunto: &str| {
        json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae",
            "delegacao": {"tipo": "repasse", "slug": slug, "assunto": assunto}})
        .to_string()
    };
    let (tok, b) = (bearer(&m, "ana"), filha("aaa", "Tarefa A"));
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5f-c1".into())],
            Some(&b),
        )
        .await
    });
    let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t1.await.unwrap().status, 202);
    drop(c);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (tok, b) = (bearer(&m, "ana"), filha("bbb", "Tarefa B"));
    let t2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5f-c2".into())],
            Some(&b),
        )
        .await
    });
    let _cmd2 = atender_no(&mut c2, "sessao.abrir", vec![], None).await;
    enviar_evento(
        &mut c2,
        r4_ev_aberta(&mut seq, "s-c1", "2026-11-29T00:00:05.000Z"),
    )
    .await;
    c2.ws
        .send(Message::text(
            json!({"v": 1, "tipo": "resposta", "id": cmd1["id"], "ok": true, "resultado": r4_res_aberta("s-c1")})
                .to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(t2.await.unwrap().status, 202);
    enviar_evento(
        &mut c2,
        r4_ev_aberta(&mut seq, "s-c2", "2026-11-29T00:00:08.000Z"),
    )
    .await;

    let (g1, d1) = json_api(&m, "GET", "/api/v1/sessoes/s-c1", "ana", None, &[]).await;
    let (g2, d2) = json_api(&m, "GET", "/api/v1/sessoes/s-c2", "ana", None, &[]).await;
    assert_eq!(g1, 200, "Ana vê s-c1: {d1}");
    assert_eq!(g2, 200, "Ana vê s-c2: {d2}");

    let (gm, dm) = json_api(&m, "GET", "/api/v1/sessoes/s-mae", "ana", None, &[]).await;
    assert_eq!(gm, 200);
    assert_eq!(dm["sessao"]["equipe"]["resumo"]["total"], 2, "{dm}");
    let dels = dm["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_c1 = dels.iter().find(|x| x["sessao"] == "s-c1").unwrap();
    let d_c2 = dels.iter().find(|x| x["sessao"] == "s-c2").unwrap();
    assert_eq!(d_c1["slug"], "aaa");
    assert_eq!(d_c1["assunto"], "Tarefa A");
    assert_eq!(d_c2["slug"], "bbb");
    assert_eq!(d_c2["assunto"], "Tarefa B");
}

/// Rodada 5 — Sonda G (repetição C-25 com mesma `Idempotency-Key` e conteúdo divergente):
/// 1. O nó devolve `409 contrato.conflito_idempotencia` sem apagar o `em_voo` da abertura original;
/// 2. A abertura original (`s-orig-g`) conclui intacta com dono Ana (200);
/// 3. Divergência só em `delegacao` também preserva o `em_voo` original (`@aaa`) intacto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r5_g_mesma_chave_outro_conteudo() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper5g", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let mut seq = 0u64;

    let corpo = |pasta: &str| {
        json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta,
            "modo": {"classe": "pergunta_sempre"}})
        .to_string()
    };
    let (tok, b) = (bearer(&m, "ana"), corpo(pasta_p));
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5g-k".into())],
            Some(&b),
        )
        .await
    });
    let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t1.await.unwrap().status, 202);

    // Repetição conflitante (mesma Idempotency-Key, outra pasta)
    let (tok, b) = (bearer(&m, "ana"), corpo(pasta_na_area(&m, "outra")));
    let t1b = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5g-k".into())],
            Some(&b),
        )
        .await
    });
    let cmd1b = loop {
        let mm = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if mm["tipo"] == "comando" {
            break mm;
        }
    };
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd1b["id"], "ok": false,
            "erro": {"codigo": "contrato.conflito_idempotencia", "mensagem": "Esta chave de idempotência já foi usada com outro conteúdo.", "pode_repetir": false}})
            .to_string(),
    ))
    .await
    .unwrap();
    let r1b = t1b.await.unwrap();
    assert_eq!(r1b.status, 409, "{}", r1b.texto());
    assert_eq!(
        r1b.json()["erro"]["codigo"],
        "contrato.conflito_idempotencia"
    );

    // A abertura original segue viva e conclui sem ficar órfã
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-orig-g", "2026-11-29T00:00:01.000Z"),
    )
    .await;
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd1["id"], "ok": true, "resultado": r4_res_aberta("s-orig-g")})
            .to_string(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let (g, d) = json_api(&m, "GET", "/api/v1/sessoes/s-orig-g", "ana", None, &[]).await;
    assert_eq!(
        g, 200,
        "abertura original não pode ficar órfã após conflito C-25: {d}"
    );

    // Caso 2: divergência apenas em `delegacao` com mesma chave também não sobrescreve `em_voo`
    let corpo_mae = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"},
        "delegacao": {"tipo": "repasse", "papel": "principal", "slug": "coord"}})
    .to_string();
    let tok = bearer(&m, "ana");
    let t_mae =
        tokio::spawn(
            async move { pedir(p, "POST", "/api/v1/sessoes", &[tok], Some(&corpo_mae)).await },
        );
    let ev = r4_ev_aberta(&mut seq, "s-mae-g", "2026-11-29T00:00:02.000Z");
    atender_no(
        &mut c,
        "sessao.abrir",
        vec![ev],
        Some(r4_res_aberta("s-mae-g")),
    )
    .await;
    assert_eq!(t_mae.await.unwrap().status, 200);

    let filha = |slug: &str| {
        json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}, "sessao_mae": "s-mae-g",
            "delegacao": {"tipo": "repasse", "slug": slug, "assunto": "Mesmo"}})
        .to_string()
    };
    let (tok, b) = (bearer(&m, "ana"), filha("aaa"));
    let t2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5g-del".into())],
            Some(&b),
        )
        .await
    });
    let _cmd2 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t2.await.unwrap().status, 202);

    // Repetição com mesma chave mas `delegacao.slug` diferente -> motor recusa 409; `em_voo` segue `@aaa`
    let (tok, b) = (bearer(&m, "ana"), filha("bbb"));
    let t2b = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r5g-del".into())],
            Some(&b),
        )
        .await
    });
    let cmd2b = loop {
        let mm = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if mm["tipo"] == "comando" {
            break mm;
        }
    };
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd2b["id"], "ok": false,
            "erro": {"codigo": "contrato.conflito_idempotencia", "mensagem": "conflito", "pode_repetir": false}})
            .to_string(),
    ))
    .await
    .unwrap();
    assert_eq!(t2b.await.unwrap().status, 409);

    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-del-orig", "2026-11-29T00:00:03.000Z"),
    )
    .await;
    let (_, dm) = json_api(&m, "GET", "/api/v1/sessoes/s-mae-g", "ana", None, &[]).await;
    let dels = dm["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_orig = dels.iter().find(|x| x["sessao"] == "s-del-orig").unwrap();
    assert_eq!(
        d_orig["slug"], "aaa",
        "delegação original @aaa preservada: {d_orig}"
    );
}

/// Rodada 6 — Sonda H (`503` sem `recebido` quando o motor já leu o comando e executou):
/// O nó lê `sessao.abrir` da Ana, cai antes de mandar `recebido` e fica fora além de `prazo_abrir_s`
/// (Ana recebe `503`). Ao reconectar, Bia abre e chegam a resposta e o evento antigos da Ana —
/// testado nas duas ordens (`resposta` → `sessao.aberta` e `sessao.aberta` → `resposta`):
/// em ambas, a sessão da Ana continua da Ana (Bia recebe 403) e a da Bia continua da Bia.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r6_h_503_sem_recebido_e_motor_que_executou() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper6h", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;

    for (sufixo, evento_primeiro) in [("resp", false), ("ev", true)] {
        let n_ana = m.parear_no_de_teste("ana").await;
        let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
        let no = n_ana.no.clone();
        let (st, _) = json_api(
            &m,
            "PUT",
            &format!("/api/v1/nos/{no}/autorizados"),
            "ana",
            Some(json!({"autorizados": ["bia"]})),
            &[],
        )
        .await;
        assert_eq!(st, 200);
        let mut seq = 0u64;
        let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}})
        .to_string();

        // Ana envia abertura; nó lê o comando mas cai ANTES de mandar `recebido` -> Ana leva 503.
        let (tok, b) = (bearer(&m, "ana"), corpo.clone());
        let k_ana = format!("r6h-ana-{sufixo}");
        let t_ana = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", k_ana)],
                Some(&b),
            )
            .await
        });
        let cmd_ana = loop {
            let mm = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
            if mm["tipo"] == "comando" {
                break mm;
            }
        };
        drop(c);
        assert_eq!(t_ana.await.unwrap().status, 503);

        // Nó reconecta e Bia abre; o motor (que executou o comando da Ana) envia resposta + evento.
        let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
        assert_eq!(c2.aceito["tipo"], "aceito");
        let (tok, b) = (bearer(&m, "bia"), corpo.clone());
        let k_bia = format!("r6h-bia-{sufixo}");
        let t_bia = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", k_bia)],
                Some(&b),
            )
            .await
        });
        let cmd_bia = atender_no(&mut c2, "sessao.abrir", vec![], None).await;

        let sid_ana = format!("s-ana-h-{sufixo}");
        let sid_bia = format!("s-bia-h-{sufixo}");
        if evento_primeiro {
            enviar_evento(
                &mut c2,
                r4_ev_aberta(&mut seq, &sid_ana, "2026-11-29T01:00:01.000Z"),
            )
            .await;
            c2.ws
                .send(Message::text(
                    json!({"v": 1, "tipo": "resposta", "id": cmd_ana["id"], "ok": true, "resultado": r4_res_aberta(&sid_ana)})
                        .to_string(),
                ))
                .await
                .unwrap();
        } else {
            c2.ws
                .send(Message::text(
                    json!({"v": 1, "tipo": "resposta", "id": cmd_ana["id"], "ok": true, "resultado": r4_res_aberta(&sid_ana)})
                        .to_string(),
                ))
                .await
                .unwrap();
            enviar_evento(
                &mut c2,
                r4_ev_aberta(&mut seq, &sid_ana, "2026-11-29T01:00:01.000Z"),
            )
            .await;
        }
        enviar_evento(
            &mut c2,
            r4_ev_aberta(&mut seq, &sid_bia, "2026-11-29T01:00:02.000Z"),
        )
        .await;
        responder_no(&mut c2, &cmd_bia, r4_res_aberta(&sid_bia), false).await;
        assert_eq!(t_bia.await.unwrap().status, 200);

        let (ga, da) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sid_ana}"),
            "ana",
            None,
            &[],
        )
        .await;
        let (gb, _) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sid_ana}"),
            "bia",
            None,
            &[],
        )
        .await;
        let (gbb, db) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sid_bia}"),
            "bia",
            None,
            &[],
        )
        .await;
        let (gba, _) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sid_bia}"),
            "ana",
            None,
            &[],
        )
        .await;
        assert_eq!(ga, 200, "[{sufixo}] Ana continua dona de {sid_ana}: {da}");
        assert_eq!(gb, 403, "[{sufixo}] S-23: Bia NUNCA pode herdar {sid_ana}");
        assert_eq!(gbb, 200, "[{sufixo}] Bia é dona de {sid_bia}: {db}");
        assert_eq!(gba, 403, "[{sufixo}] S-23: Ana não acessa {sid_bia}");
    }
}

/// Rodada 7 — Sonda I (repetição C-25 recusada com 429 `comandos_em_voo_por_no` preserva `em_voo` original):
/// Com `comandos_em_voo_por_no = 1`, Ana abre (202), um `no.estado` ocupa a vaga, Ana repete C-25 e leva 429;
/// a original herdada é restaurada em `em_voo`, então Bia aguarda a conclusão da Ana (sem sobrescrever),
/// `s-ana-i` fica da Ana (200 Ana / 403 Bia) e `s-bia-i` fica da Bia (200 Bia / 403 Ana).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r7_i_c25_429_preserva_original() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova(
        "equiper7i",
        "prazo_abrir_s = 1\n[limites]\ncomandos_em_voo_por_no = 1\n",
    )
    .await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let (st, _) = json_api(
        &m,
        "PUT",
        &format!("/api/v1/nos/{no}/autorizados"),
        "ana",
        Some(json!({"autorizados": ["bia"]})),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    let mut seq = 0u64;
    let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}})
    .to_string();

    // 1. Ana abre e leva 202.
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7i-ana".into())],
            Some(&b),
        )
        .await
    });
    let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    assert_eq!(t1.await.unwrap().status, 202);

    // 2. Um `no.estado` em voo ocupa a única vaga de comando do nó.
    let tok = bearer(&m, "ana");
    let caminho = format!("/api/v1/nos/{no}/estado");
    let t_est = tokio::spawn(async move { pedir(p, "GET", &caminho, &[tok], None).await });
    let cmd_est = loop {
        let mm = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if mm["tipo"] == "comando" && mm["nome"] == "no.estado" {
            break mm;
        }
    };

    // 3. Ana repete C-25 (mesma chave e conteúdo) e recebe 429; `em_voo` original é restaurado!
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let r2 = pedir(
        p,
        "POST",
        "/api/v1/sessoes",
        &[tok, ("Idempotency-Key", "r7i-ana".into())],
        Some(&b),
    )
    .await;
    assert_eq!(r2.status, 429, "{}", r2.texto());

    // 4. Libera `no.estado`; Bia tenta abrir e aguarda `em_voo` restaurado da Ana.
    responder_no(&mut c, &cmd_est, json!({"estado": "ok"}), false).await;
    assert_eq!(t_est.await.unwrap().status, 200);

    let (tok, b) = (bearer(&m, "bia"), corpo.clone());
    let t3 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7i-bia".into())],
            Some(&b),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 5. Motor termina a original (resposta antes do evento): grava Ana e acorda Bia.
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd1["id"], "ok": true, "resultado": r4_res_aberta("s-ana-i")})
            .to_string(),
    ))
    .await
    .unwrap();
    let cmd3 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-ana-i", "2026-11-29T03:00:01.000Z"),
    )
    .await;
    enviar_evento(
        &mut c,
        r4_ev_aberta(&mut seq, "s-bia-i", "2026-11-29T03:00:02.000Z"),
    )
    .await;
    responder_no(&mut c, &cmd3, r4_res_aberta("s-bia-i"), false).await;
    assert_eq!(t3.await.unwrap().status, 200);

    let (ga, da) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-i", "ana", None, &[]).await;
    let (gb, _) = json_api(&m, "GET", "/api/v1/sessoes/s-ana-i", "bia", None, &[]).await;
    let (gbb, db) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-i", "bia", None, &[]).await;
    let (gba, _) = json_api(&m, "GET", "/api/v1/sessoes/s-bia-i", "ana", None, &[]).await;
    assert_eq!(
        ga, 200,
        "Ana continua dona de s-ana-i após 429 em C-25: {da}"
    );
    assert_eq!(gb, 403, "S-23: Bia NUNCA pode herdar s-ana-i");
    assert_eq!(gbb, 200, "Bia é dona de s-bia-i: {db}");
    assert_eq!(gba, 403, "S-23: Ana não acessa s-bia-i");
}

/// Rodada 7 — Sonda J (mescla de `cmd_ids` na restauração de repetição C-25 sob 503):
/// Ana leva 202 -> nó cai e volta -> Ana repete C-25, nó lê e cai antes do `recebido` (503) ->
/// original volta pro `em_voo` com ambos `cmd_ids` mesclados -> nó volta, passada a graça Bia abre
/// (arquiva a original com os dois `cmd_ids`) -> só chega a resposta da repetição (`cmd2`),
/// nas duas ordens (`resposta → evento` e `evento → resposta`): Ana mantém 200 e Bia leva 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r7_j_c25_503_mescla_cmd_ids() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper7j", "prazo_abrir_s = 1\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    for (suf, ev_primeiro) in [("r", false), ("e", true)] {
        let n_ana = m.parear_no_de_teste("ana").await;
        let mut c = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
        let no = n_ana.no.clone();
        let (st, _) = json_api(
            &m,
            "PUT",
            &format!("/api/v1/nos/{no}/autorizados"),
            "ana",
            Some(json!({"autorizados": ["bia"]})),
            &[],
        )
        .await;
        assert_eq!(st, 200);
        let mut seq = 0u64;
        let corpo = json!({"no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
            "modo": {"classe": "pergunta_sempre"}})
        .to_string();
        let k_ana = format!("r7j-ana-{suf}");

        // 1. Ana abre e leva 202.
        let (tok, b, k) = (bearer(&m, "ana"), corpo.clone(), k_ana.clone());
        let t1 = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", k)],
                Some(&b),
            )
            .await
        });
        let cmd1 = atender_no(&mut c, "sessao.abrir", vec![], None).await;
        assert_eq!(t1.await.unwrap().status, 202);

        // 2. Nó cai e volta; Ana repete C-25; nó lê `cmd2` e cai antes do `recebido` -> 503.
        drop(c);
        let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
        assert_eq!(c2.aceito["tipo"], "aceito");
        let (tok, b, k) = (bearer(&m, "ana"), corpo.clone(), k_ana.clone());
        let t2 = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", k)],
                Some(&b),
            )
            .await
        });
        let cmd2 = loop {
            let mm = ws_receber(&mut c2.ws, 10 * S).await.expect("comando");
            if mm["tipo"] == "comando" {
                break mm;
            }
        };
        assert_eq!(cmd1["chave"], cmd2["chave"]);
        drop(c2);
        assert_eq!(t2.await.unwrap().status, 503);

        // 3. Nó volta; passada a graça, Bia abre (arquivando a original com `[cmd1, cmd2]`).
        let mut c3 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
        assert_eq!(c3.aceito["tipo"], "aceito");
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (tok, b) = (bearer(&m, "bia"), corpo.clone());
        let kb = format!("r7j-bia-{suf}");
        let t3 = tokio::spawn(async move {
            pedir(
                p,
                "POST",
                "/api/v1/sessoes",
                &[tok, ("Idempotency-Key", kb)],
                Some(&b),
            )
            .await
        });
        let cmd3 = atender_no(&mut c3, "sessao.abrir", vec![], None).await;

        // 4. Chega apenas a resposta da repetição (`cmd2`) e os eventos.
        let sa = format!("s-ana-j-{suf}");
        let sb = format!("s-bia-j-{suf}");
        let resp2 = json!({"v": 1, "tipo": "resposta", "id": cmd2["id"], "ok": true,
            "resultado": r4_res_aberta(&sa), "repetida": true})
        .to_string();
        if ev_primeiro {
            enviar_evento(
                &mut c3,
                r4_ev_aberta(&mut seq, &sa, "2026-11-29T02:00:01.000Z"),
            )
            .await;
            c3.ws.send(Message::text(resp2)).await.unwrap();
        } else {
            c3.ws.send(Message::text(resp2)).await.unwrap();
            enviar_evento(
                &mut c3,
                r4_ev_aberta(&mut seq, &sa, "2026-11-29T02:00:01.000Z"),
            )
            .await;
        }
        enviar_evento(
            &mut c3,
            r4_ev_aberta(&mut seq, &sb, "2026-11-29T02:00:02.000Z"),
        )
        .await;
        responder_no(&mut c3, &cmd3, r4_res_aberta(&sb), false).await;
        assert_eq!(t3.await.unwrap().status, 200);

        let (ga, da) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sa}"),
            "ana",
            None,
            &[],
        )
        .await;
        let (gb, _) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sa}"),
            "bia",
            None,
            &[],
        )
        .await;
        let (gbb, db) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sb}"),
            "bia",
            None,
            &[],
        )
        .await;
        let (gba, _) = json_api(
            &m,
            "GET",
            &format!("/api/v1/sessoes/{sb}"),
            "ana",
            None,
            &[],
        )
        .await;
        assert_eq!(ga, 200, "[{suf}] Ana recupera {sa} via cmd2 mesclado: {da}");
        assert_eq!(gb, 403, "[{suf}] S-23: Bia não acessa {sa}");
        assert_eq!(gbb, 200, "[{suf}] Bia é dona de {sb}: {db}");
        assert_eq!(gba, 403, "[{suf}] S-23: Ana não acessa {sb}");
    }
}

// ------------------------------------------------------------ Onda 1 · PS-G2, PS-G9, PS-G10

/// PS-G2 / B4 / PS-C3: percorre toda rota de `api_v1::ROTAS` e garante cabeçalhos
/// fechados (`frame-ancestors 'none'`, `nosniff`, `no-store`, `x-versao-ativos`)
/// além de `CSP_WEB`, `COOP` e `Permissions-Policy` exatos no portal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ps_g2_cabecalhos_fechados_por_rota() {
    let m = Mesa::nova("psg2", &format!("origens_permitidas = [\"{PERMITIDA}\"]\n")).await;
    let p = m.srv.porta_api;

    let r_web = pedir(p, "GET", "/", &[], None).await;
    assert_eq!(r_web.status, 200);
    cabecalhos_web(&r_web);
    let versao = versao_do_html(&r_web.texto());

    // B4 / PS-C3: função fechada de CSP no filtro (somente `/previa` libera `frame-ancestors 'self'`).
    assert!(
        servico::seguranca::csp_da_rota_api("/api/v1/areas").contains("frame-ancestors 'none'")
    );
    assert!(
        servico::seguranca::csp_da_rota_api("/api/orq/drive/arquivo/1/conteudo")
            .contains("sandbox; default-src 'none'; frame-ancestors 'none'")
    );
    assert_eq!(
        servico::seguranca::csp_da_rota_api("/api/v1/areas/trabalho/arquivos/conteudo"),
        servico::seguranca::CSP_CONTEUDO
    );
    assert_eq!(
        servico::seguranca::csp_da_rota_api("/api/v1/areas/trabalho/arquivos/pdf/original"),
        servico::seguranca::CSP_CONTEUDO
    );
    assert_eq!(
        servico::seguranca::csp_da_rota_api("/api/v1/areas/trabalho/arquivos/pdf/pagina/1"),
        servico::seguranca::CSP_CONTEUDO
    );
    assert_eq!(
        servico::seguranca::csp_da_rota_api("/api/v1/areas/trabalho/arquivos/previa"),
        servico::seguranca::CSP_PREVIA
    );

    let mut rotas_com_self = 0usize;
    for (metodo, caminho) in servico::api_v1::ROTAS {
        let concreto = caminho
            .replace("{no}", "no-x")
            .replace("{id}", "area-x")
            .replace("{area}", "area-x")
            .replace("{n}", "1")
            .replace("{sessao}", "s-x")
            .replace("{item}", "i-x")
            .replace("{pedido}", "p-x")
            .replace("{conta_id}", "ct_01teste0000000000")
            .replace("{login_id}", "lg_01teste0000000000")
            .replace("{provedor}", "claude")
            .replace("{aba_id}", "aba-x")
            .replace("{app}", "app-x")
            // I-2·0: marcadores novos das rotas dos cadernos 3 a 7 e 11.
            .replace("{pessoa}", "pessoa-x")
            .replace("{slug}", "slug-x")
            .replace("{nome}", "NOME_X")
            .replace("{ref}", "ref-x")
            .replace("{sha}", "0123456789abcdef0123456789abcdef01234567")
            .replace("{sessao_nav}", "snav-x")
            .replace("{no_id}", "no-x")
            // CADERNO-13 · S2-WIRE: parâmetros das rotas de servidores SSH.
            .replace("{tarefa_id}", "stf_000000000000000000000000")
            .replace("{tunel_id}", "tnl_000000000000000000000000")
            // N3B Subir W-61: conversa do domínio N2 (id numérico).
            .replace("{conversa}", "1")
            .replace("{tid}", "trm_000000000000000000000000");
        // I-2·0: `/api/v1/rede/ao-vivo` também é SSE e não termina em `fluxo`.
        if concreto.ends_with("fluxo") || concreto.ends_with("/ao-vivo") {
            let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
            let req = format!(
                "GET {concreto} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer {}\r\n\r\n",
                m.token("ana")
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(s);
            let mut cab = HashMap::new();
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await.unwrap();
            loop {
                let mut linha = String::new();
                reader.read_line(&mut linha).await.unwrap();
                let tr = linha.trim();
                if tr.is_empty() {
                    break;
                }
                if let Some((k, v)) = tr.split_once(':') {
                    cab.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            assert_eq!(
                cab.get("cache-control").map(String::as_str),
                Some("no-store"),
                "{metodo} {caminho}"
            );
            assert_eq!(
                cab.get("x-content-type-options").map(String::as_str),
                Some("nosniff"),
                "{metodo} {caminho}"
            );
            let csp = cab
                .get("content-security-policy")
                .map(String::as_str)
                .unwrap_or("");
            assert!(
                csp.contains("frame-ancestors 'none'") && !csp.contains("frame-ancestors 'self'"),
                "PS-G2 {metodo} {caminho}: CSP inesperada {csp}"
            );
            assert_eq!(
                cab.get("x-versao-ativos").map(String::as_str),
                Some(versao.as_str()),
                "{metodo} {caminho}"
            );
        } else {
            let r = pedir(
                p,
                metodo,
                &concreto,
                &[bearer(&m, "ana"), origem(PERMITIDA)],
                if *metodo == "HEAD" || *metodo == "GET" {
                    None
                } else {
                    Some("{}")
                },
            )
            .await;
            if *metodo == "GET" && *caminho == "/api/v1/publico/aparencia" {
                assert_eq!(r.h("cache-control"), Some("no-cache"), "{r:?}");
                assert_eq!(r.h("x-content-type-options"), Some("nosniff"), "{r:?}");
                assert_eq!(r.h("x-versao-ativos"), Some(versao.as_str()), "{r:?}");
            } else {
                cabecalhos_api(&r, &versao);
            }
            let csp = r.h("content-security-policy").unwrap_or("");
            if *caminho == "/api/v1/areas/{area}/arquivos/previa" {
                rotas_com_self += 1;
                assert_eq!(
                    csp,
                    servico::seguranca::CSP_PREVIA,
                    "PS-G2 {metodo} {caminho}"
                );
                assert_eq!(
                    r.h("x-dns-prefetch-control"),
                    Some("off"),
                    "PS-G2 {metodo} {caminho}"
                );
            } else {
                assert!(
                    csp.contains("frame-ancestors 'none'")
                        && !csp.contains("frame-ancestors 'self'"),
                    "PS-G2 {metodo} {caminho}: CSP inesperada {csp}"
                );
            }
            if caminho.contains("/arquivos/") {
                assert_eq!(
                    r.h("cross-origin-resource-policy"),
                    Some("same-origin"),
                    "PS-G2 CORP ausente em {metodo} {caminho}"
                );
            }
        }
    }
    assert_eq!(
        rotas_com_self, 1,
        "PS-C3: apenas /arquivos/previa pode ter frame-ancestors 'self'"
    );
}

/// PS-A1 / PS-C1 / PS-G9: áreas reais, raízes proibidas, paleta fechada,
/// `403` sem oráculo, `409` última área ativa, unificação `area-ativa` ≡ `/api/orq/area`,
/// `?area=` em sessões e derrubada imediata de SSE ao remover membro ou arquivar área.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ps_g9_areas_reais_autorizacao_e_derrubada_sse() {
    // PS-A1 sem configuração nenhuma: a `.config` da home e tudo dentro dela (onde moram
    // as pastas de chaves das ferramentas instaladas), o socket do Docker e a home inteira
    // seguem recusados pela regra genérica, sem nome de ferramenta no código.
    for proibida in [
        "/home/pessoa/.config",
        "/home/pessoa/.config/qualquer-ferramenta",
        "/home/pessoa/.config/qualquer-ferramenta/chaves.env",
        "/home/pessoa/.config/outra/sub/pasta",
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/srv/x/docker.sock",
        "/home/pessoa",
    ] {
        assert!(
            servico::config::caminho_raiz_proibido(Path::new(proibida)),
            "PS-A1 sem config devia recusar {proibida}"
        );
    }
    assert!(!servico::config::caminho_raiz_proibido(Path::new(
        "/home/pessoa/projetos/config-nao-oculta"
    )));
    // PS-A1: raízes proibidas sempre recusadas. A pasta de dados do host não é literal do
    // código (R2): vem de `raizes_proibidas_extras` no servico.toml da instalação, que aqui
    // se simula.
    servico::config::acrescentar_raizes_proibidas(&[PathBuf::from("/var/lib/hospedeira")]);
    for proibida in [
        "/",
        "/etc",
        "/etc/hospedeira",
        "/home",
        "/var/lib/hospedeira",
        "/home/pessoa/.config/hospedeira",
        "/var/run/docker.sock",
        // Raiz que contém um caminho proibido também é recusada.
        "/var",
        "/var/lib",
        "/run",
        "/home/pessoa",
        "/home/pessoa/.config",
        "/root/projeto",
        "/proc/1",
    ] {
        assert!(
            servico::config::caminho_raiz_proibido(Path::new(proibida)),
            "PS-A1 devia recusar {proibida}"
        );
    }
    for permitida in [
        "/srv/hospedeira/areas/trabalho",
        "/srv/hospedeira/areas/cliente-x",
        "/home/pessoa/wt/projeto-x",
    ] {
        assert!(
            !servico::config::caminho_raiz_proibido(Path::new(permitida)),
            "PS-A1 não devia recusar {permitida}"
        );
    }

    let raiz_areas = pasta_fora("psg9-areas");
    std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n",
        raiz_areas.display()
    );
    let m = Mesa::nova("psg9", &cfg_extra).await;
    let p = m.srv.porta_api;

    // GET /api/v1/sessao-web/atual já devolve campos enriquecidos (cookie + Bearer).
    let r_atual = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    assert_eq!(r_atual.status, 200, "{}", r_atual.texto());
    let ja = r_atual.json();
    assert_eq!(ja["escopo_acesso"], "completo");
    assert_eq!(ja["area_ativa"], "trabalho");
    assert_eq!(ja["capacidades"]["orquestracao"], true);
    assert_eq!(ja["capacidades"]["areas"], true);
    // : conta completa usa as rotas de plugins (a chave geral vem no `GET /plugins`).
    assert_eq!(ja["capacidades"]["plugins"], true);
    assert!(ja["areas"].as_array().is_some_and(|l| !l.is_empty()));

    // Não-admin e serviço não podem criar área (403).
    let corpo_sec = json!({
        "id": "sec",
        "nome": "Secreta",
        "cor": "roxo",
        "origem": "vazia",
        "membros": ["adm"]
    })
    .to_string();
    let r_ana_criar = pedir(
        p,
        "POST",
        "/api/v1/areas",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&corpo_sec),
    )
    .await;
    erro_unico(&r_ana_criar, 403);
    let r_svc_criar = pedir(
        p,
        "POST",
        "/api/v1/areas",
        &[bearer(&m, "robo"), origem(PERMITIDA)],
        Some(&corpo_sec),
    )
    .await;
    erro_unico(&r_svc_criar, 403);

    // Paleta de 8 cores fechada: cor inválida -> 400.
    let r_cor_ruim = pedir(
        p,
        "POST",
        "/api/v1/areas",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(
            &json!({
                "id": "cor-ruim",
                "nome": "Cor Ruim",
                "cor": "#ff0000",
                "origem": "vazia",
                "membros": ["adm"]
            })
            .to_string(),
        ),
    )
    .await;
    erro_unico(&r_cor_ruim, 400);

    // Tentar arquivar a última área ativa ("trabalho") -> 409.
    let r_ultima = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivar",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some("{}"),
    )
    .await;
    erro_unico(&r_ultima, 409);

    // Admin cria área "sec" restrita apenas a "adm".
    let r_criar = pedir(
        p,
        "POST",
        "/api/v1/areas",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(&corpo_sec),
    )
    .await;
    assert_eq!(r_criar.status, 201, "{}", r_criar.texto());
    let etag_sec = r_criar.json()["area"]["etag"].as_str().unwrap().to_owned();

    // PS-G9: Ana fora de "sec" -> 403 em area-ativa, /api/orq/area, /api/orq/estado, sessoes e SSE.
    let r_ana_ativa = pedir(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(r#"{"area":"sec"}"#),
    )
    .await;
    erro_unico(&r_ana_ativa, 403);
    let r_ana_orq = pedir(
        p,
        "POST",
        "/api/orq/area",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(r#"{"area":"sec"}"#),
    )
    .await;
    erro_unico(&r_ana_orq, 403);
    let r_ana_estado = pedir(
        p,
        "GET",
        "/api/orq/estado?area=sec",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    erro_unico(&r_ana_estado, 403);
    let r_ana_sess = pedir(
        p,
        "GET",
        "/api/v1/sessoes?area=sec",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    erro_unico(&r_ana_sess, 403);
    let r_ana_sse = Sse::abrir(p, "/api/v1/fluxo?area=sec", &[bearer(&m, "ana")]).await;
    assert_eq!(r_ana_sse.status, 403);

    // PS-G9 sem oráculo: área inexistente -> 403 para não-admin (`ana`), 404 para admin (`adm`).
    let r_ana_inex = pedir(
        p,
        "GET",
        "/api/v1/sessoes?area=nao-existe",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    erro_unico(&r_ana_inex, 403);
    let r_adm_inex = pedir(
        p,
        "GET",
        "/api/v1/sessoes?area=nao-existe",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    erro_unico(&r_adm_inex, 404);

    // Admin inclui Ana em "sec" (conferindo também conflito 409 com etag velho).
    let r_etag_ruim = pedir(
        p,
        "PATCH",
        "/api/v1/areas/sec",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(r#"{"etag_base":"\"errado\"","nome":"Outro"}"#),
    )
    .await;
    erro_unico(&r_etag_ruim, 409);

    let r_add = pedir(
        p,
        "PATCH",
        "/api/v1/areas/sec",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(
            &json!({
                "etag_base": etag_sec,
                "membros": ["adm", "ana"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_add.status, 200, "{}", r_add.texto());
    let etag_sec2 = r_add.json()["area"]["etag"].as_str().unwrap().to_owned();

    // Unificação: PUT /api/v1/sessao-web/area-ativa e POST /api/orq/area escrevem na mesma fonte.
    let r_put = pedir(
        p,
        "PUT",
        "/api/v1/sessao-web/area-ativa",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(r#"{"area":"sec"}"#),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.texto());
    let r_ana_atual = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_ana_atual.json()["area_ativa"], "sec");
    // O que a casca já tem (Onda 1 + Onda 2) e o que ainda não tem ficam declarados.
    let cap = &r_ana_atual.json()["capacidades"];
    assert_eq!(cap["apps"], false, "{cap}");
    assert_eq!(cap["arquivos_vps"], true, "{cap}");
    assert_eq!(cap["orquestracao"], true, "{cap}");

    // PS-G9: Ana abre fluxo SSE em `?area=sec`; ao ser removida da área, o fluxo cai imediatamente.
    let mut sse_ana = Sse::abrir(p, "/api/v1/fluxo?area=sec", &[bearer(&m, "ana")]).await;
    assert_eq!(sse_ana.status, 200);

    let r_rem = pedir(
        p,
        "PATCH",
        "/api/v1/areas/sec",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(
            &json!({
                "etag_base": etag_sec2,
                "membros": ["adm"]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_rem.status, 200, "{}", r_rem.texto());

    // Corrente SSE precisa encerrar imediatamente (fim do corpo sem `reconectar`).
    let mut viu_reconectar = false;
    let t_rem = Instant::now();
    let fechou = loop {
        match sse_ana
            .proximo(Duration::from_secs(3).saturating_sub(t_rem.elapsed()))
            .await
        {
            Ok(ev) => {
                if ev.evento == "reconectar" {
                    viu_reconectar = true;
                }
            }
            Err(true) => break true,
            Err(false) => break false,
        }
    };
    assert!(
        fechou,
        "PS-G9: fluxo SSE de membro removido não caiu em 3 s"
    );
    assert!(
        !viu_reconectar,
        "PS-G9: fluxo derrubado não deve mandar reconectar"
    );

    // Admin coloca "sec" como ativa, abre SSE nela e arquiva -> SSE cai e sessao-web/atual migra.
    let r_orq_area = pedir(
        p,
        "POST",
        "/api/orq/area",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(r#"{"area":"sec"}"#),
    )
    .await;
    assert_eq!(r_orq_area.status, 200, "{}", r_orq_area.texto());
    let mut sse_adm = Sse::abrir(p, "/api/v1/fluxo?area=sec", &[bearer(&m, "adm")]).await;
    assert_eq!(sse_adm.status, 200);

    let r_arq = pedir(
        p,
        "POST",
        "/api/v1/areas/sec/arquivar",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some("{}"),
    )
    .await;
    assert_eq!(r_arq.status, 200, "{}", r_arq.texto());

    let t_arq = Instant::now();
    let fechou_arq = loop {
        match sse_adm
            .proximo(Duration::from_secs(3).saturating_sub(t_arq.elapsed()))
            .await
        {
            Ok(_) => continue,
            Err(true) => break true,
            Err(false) => break false,
        }
    };
    assert!(
        fechou_arq,
        "PS-C1: fluxo SSE de área arquivada não caiu em 3 s"
    );

    let r_adm_mig = pedir(
        p,
        "GET",
        "/api/v1/sessao-web/atual",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    let jm = r_adm_mig.json();
    assert_eq!(jm["area_ativa"], "trabalho");
    assert_eq!(jm["area_migrada_de"], "sec");

    let r_desarq = pedir(
        p,
        "POST",
        "/api/v1/areas/sec/desarquivar",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some("{}"),
    )
    .await;
    assert_eq!(r_desarq.status, 200, "{}", r_desarq.texto());
}

/// PS-G10: orçamento C-33 em 2 faixas + trava estática contra import de `./lazy/*`
/// + CLI `servico migrar-legado` (VACUUM INTO sem modificar origem, anti-symlink em mídia).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ps_g10_orcamento_duas_faixas_trava_lazy_e_migrar_legado() {
    let at = servico::web::Ativos::carregar(None).unwrap();
    assert!(
        at.bytes_pacote_inicial() <= 150 * 1024,
        "Faixa 1 C-33: {}",
        at.bytes_pacote_inicial()
    );
    for (nome, bytes) in at.bytes_modulos_lazy() {
        assert!(bytes <= 60 * 1024, "Faixa 2 C-33 {nome}: {bytes}");
    }
    // Trava estática distingue import estático (proibido) de import() dinâmico (permitido).
    assert!(tem_import_estatico_lazy(
        "import { x } from './lazy/vis.js';"
    ));
    assert!(tem_import_estatico_lazy("import './lazy/vis.js';"));
    assert!(!tem_import_estatico_lazy(
        "const m = await import('./lazy/vis.js');"
    ));
    // C-B10 (R B-6): a lista de nomes em várias linhas também pega; `export … from` também;
    // `import (…)` com espaço e comentário continuam passando.
    assert!(tem_import_estatico_lazy(
        "import {\n  a,\n  b,\n} from './lazy/vis.js';"
    ));
    assert!(tem_import_estatico_lazy(
        "import Padrao, {\n  a as b\n}\n  from\n  \"./lazy/vis.js\";"
    ));
    assert!(tem_import_estatico_lazy(
        "export { a } from './lazy/vis.js';"
    ));
    assert!(!tem_import_estatico_lazy(
        "const m = await import ('./lazy/vis.js');"
    ));
    assert!(!tem_import_estatico_lazy(
        "// import { a } from './lazy/vis.js';\n/* import './lazy/x.js'; */ const t = 'from ./lazy/';"
    ));

    // Cria banco SQLite legado sintético v46 + mídia (com symlink malicioso que deve ser ignorado).
    let dir = pasta_fora("psg10-mig");
    let orig_bancos = dir.join("orig-bancos");
    std::fs::create_dir_all(&orig_bancos).unwrap();
    let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos(&orig_bancos)
        .await
        .unwrap();
    sqlx::query("PRAGMA user_version = 46")
        .execute(&conj.nucleo.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em, area_trabalho) \
         VALUES ('leo@exemplo.com', 'Leo', 'leo', 1000, 1000, 'trabalho')",
    )
    .execute(&conj.nucleo.pool)
    .await
    .unwrap();
    conj.fechar().await;

    let orig_db = orig_bancos.join("nucleo.db");
    let orig_bytes_antes = std::fs::read(&orig_db).unwrap();

    let midia = dir.join("midia");
    std::fs::create_dir_all(midia.join("drive")).unwrap();
    std::fs::write(midia.join("drive").join("nota.txt"), "oi").unwrap();
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink("/etc/hostname", midia.join("drive").join("link-mal"));

    let destino = dir.join("dest");
    let saida = std::process::Command::new(env!("CARGO_BIN_EXE_servico"))
        .args([
            "migrar-legado",
            "--origem",
            orig_db.to_str().unwrap(),
            "--destino",
            destino.to_str().unwrap(),
            "--copiar-midia",
            midia.to_str().unwrap(),
            "--mapear-pessoa",
            "leo=leo@exemplo.com",
        ])
        .output()
        .unwrap();
    assert!(
        saida.status.success(),
        "migrar-legado falhou: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let j: Value = serde_json::from_slice(&saida.stdout).unwrap();
    assert_eq!(j["ok"], true);
    assert_eq!(
        j["versao_nucleo"],
        nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(j["pessoas_mapeadas"], 1);
    assert_eq!(j["contagens"]["auth_contas"], 1);
    assert_eq!(j["midia"]["drive_arquivos"], 1);
    assert!(destino.join("drive/nota.txt").is_file());
    assert!(!destino.join("drive/link-mal").exists());
    // Origem permanece intacta.
    assert_eq!(std::fs::read(&orig_db).unwrap(), orig_bytes_antes);
}

/// Regressão do incidente de 21/12/2026 (`#105285` → `#105288`):
/// 1. Cancelar a requisição HTTP/Caixa no meio de `sessao.abrir` arquiva `em_voo` via Drop guard
///    sem deixar abertura zumbi bloqueando o nó para a abertura seguinte;
/// 2. Repetição C-25 sobre abertura anterior após queda/reconexão que recebe `ok: false` do nó
///    (ex.: `ferramentas.credencial_indisponivel`) libera `em_voo` imediatamente sem restaurar a
///    original com `geracao_conexao` morta e `reconectou_em = None`;
/// 3. Mesmo quando a repetição C-25 falha localmente (`503`) após reconexão e restaura a original,
///    `reconectou_em` é carimbado e a janela de graça de 150 ms vence normalmente (nunca trava o nó).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn equipe_r7_cancelamento_reconexao_e_recusa_c25_nao_travam_em_voo() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let m = Mesa::nova("equiper7", "prazo_abrir_s = 2\n").await;
    let pasta_p = pasta_na_area(&m, "p");
    let p = m.srv.porta_api;
    let n_ana = m.parear_no_de_teste("ana").await;
    let mut c1 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let no = n_ana.no.clone();
    let mut seq = 0u64;
    let corpo = json!({
        "no": no, "agente": "falso", "perfil": "teste", "pasta": pasta_p,
        "modo": {"classe": "pergunta_sempre"}
    })
    .to_string();

    // Caso 1: abertura 1 entra, chega no nó, e o chamador cancela/desconecta antes da resposta
    // (simula timeout de 15 s da entrega da Caixa).
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_cancel = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7-cancel-1".into())],
            Some(&b),
        )
        .await
    });
    let _cmd_cancel = loop {
        let mm = ws_receber(&mut c1.ws, 10 * S).await.expect("cmd cancel");
        if mm["tipo"] == "comando" {
            break mm;
        }
    };
    t_cancel.abort();
    let _ = t_cancel.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Nova abertura com outra chave passa sem ficar presa por `r7-cancel-1`.
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_ok1 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7-apos-cancel".into())],
            Some(&b),
        )
        .await
    });
    let ev1 = r4_ev_aberta(&mut seq, "s-r7-1", "2026-12-21T20:00:01.000Z");
    atender_no(
        &mut c1,
        "sessao.abrir",
        vec![ev1],
        Some(r4_res_aberta("s-r7-1")),
    )
    .await;
    concluiu_sem_409(
        &m,
        t_ok1.await.unwrap().status,
        "ana",
        "s-r7-1",
        "nova abertura após cancelamento deve concluir sem 409",
    )
    .await;

    // Caso 2: abertura C-25 volta `202` em G1 -> repetição com a MESMA chave começa em G1 ->
    // nó cai e reconecta em G2 durante a repetição -> motor devolve `ok: false`
    // (`ferramentas.credencial_indisponivel`) em G2 -> próxima abertura com OUTRA chave em G2
    // deve passar imediatamente (reproduz exatamente o incidente `#105285` → `#105288`).
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_202 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7-c25-incidente".into())],
            Some(&b),
        )
        .await
    });
    let _cmd_g1 = atender_no(&mut c1, "sessao.abrir", vec![], None).await;
    assert_eq!(t_202.await.unwrap().status, 202);

    // Repetição C-25 entra em G1 e fica aguardando resposta; enquanto espera, G1 cai e G2 sobe.
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_rep = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7-c25-incidente".into())],
            Some(&b),
        )
        .await
    });
    let _cmd_rep_g1 = loop {
        let mm = ws_receber(&mut c1.ws, 10 * S).await.expect("cmd rep g1");
        if mm["tipo"] == "comando" {
            break mm;
        }
    };
    drop(c1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut c2 = n_ana.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["tipo"], "aceito");

    // `comandos::encaminhar_com_abertura` reenvia na conexão G2; o motor responde recusa definitiva.
    let cmd_rep_g2 = loop {
        let mm = ws_receber(&mut c2.ws, 10 * S).await.expect("cmd rep g2");
        if mm["tipo"] == "comando" {
            break mm;
        }
    };
    c2.ws
        .send(Message::text(
            json!({"v": 1, "tipo": "recebido", "id": cmd_rep_g2["id"]}).to_string(),
        ))
        .await
        .unwrap();
    c2.ws
        .send(Message::text(
            json!({
                "v": 1,
                "tipo": "resposta",
                "id": cmd_rep_g2["id"],
                "ok": false,
                "erro": {
                    "codigo": "ferramentas.credencial_indisponivel",
                    "mensagem": "O servidor não emitiu a credencial do servidor de ferramentas.",
                    "pode_repetir": true
                }
            })
            .to_string(),
        ))
        .await
        .unwrap();
    let r_rep = t_rep.await.unwrap();
    assert_eq!(r_rep.status, 409, "recusa do nó: {}", r_rep.texto());
    assert_eq!(
        r_rep.json()["erro"]["codigo"],
        "ferramentas.credencial_indisponivel"
    );

    // Próxima abertura com OUTRA chave em G2 NÃO pode ficar presa no loop de 150 ms nem dar 409!
    let (tok, b) = (bearer(&m, "ana"), corpo.clone());
    let t_nova_g2 = tokio::spawn(async move {
        pedir(
            p,
            "POST",
            "/api/v1/sessoes",
            &[tok, ("Idempotency-Key", "r7-nova-em-g2".into())],
            Some(&b),
        )
        .await
    });
    let ev2 = r4_ev_aberta(&mut seq, "s-r7-2", "2026-12-21T20:00:05.000Z");
    atender_no(
        &mut c2,
        "sessao.abrir",
        vec![ev2],
        Some(r4_res_aberta("s-r7-2")),
    )
    .await;
    concluiu_sem_409(
        &m,
        t_nova_g2.await.unwrap().status,
        "ana",
        "s-r7-2",
        "nova abertura após recusa C-25 pós-reconexão nunca pode travar em 409",
    )
    .await;
}
