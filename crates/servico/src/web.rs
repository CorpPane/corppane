//! Casca web (Caderno 2, C-4 a C-9): o portal N1 embutido no executável,
//! modo de desenvolvimento `--pasta-ativos`, cache, compressão, roteamento
//! da aplicação e cabeçalhos de segurança.
//!
//! - O `build.rs` percorre `web/` e gera a tabela [`EMBUTIDOS`] (caminho,
//!   bytes, tipo, SHA-256 de origem) e a [`VERSAO_ATIVOS`]: SHA-256 dos
//!   nomes ordenados, tamanhos e conteúdos, truncado em 16 dígitos
//!   hexadecimais. É determinística para o mesmo conteúdo (C-4; B-5).
//! - No `index.html` e no manifesto, as referências absolutas `"/ativos/…`
//!   já saem do `build.rs` reescritas para `"/ativos/<versao>/…` (C-5). Os
//!   módulos se importam por caminho relativo e o CSS chama as fontes com
//!   `./fontes/…`, que herdam a versão do caminho de quem os carregou.
//! - Os ativos versionados ficam em `/ativos/<versao_ativos>/<arquivo>`:
//!   `Cache-Control: public, max-age=31536000, immutable`, `ETag` e
//!   `If-None-Match`. O HTML principal e o manifesto saem com `no-cache` e
//!   `ETag`.
//! - Respostas textuais saem em `gzip` quando o cliente anuncia (C-5); a
//!   versão comprimida dos embutidos é calculada uma vez na subida.
//! - `--pasta-ativos` (C-7; B-6): serve a mesma árvore do disco, no mesmo
//!   caminho versionado (versão dos embutidos), com `no-cache` + `ETag`. O
//!   `index.html` e o manifesto lidos do disco recebem na leitura a mesma
//!   reescrita do `build.rs` (escolha registrada no item 1.5 da Base-3).
//!   Cada caminho é decodificado, recusado com `..`, `.`, segmento vazio,
//!   byte nulo ou `\`, e conferido pelo caminho canônico (resolve links
//!   simbólicos) dentro da pasta; qualquer escape é `404`.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use crate::Srv;
use crate::api::ErroApi;

/// C-8 / PS-C3: política de conteúdo estrita das páginas e ativos da casca.
pub const CSP_WEB: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), display-capture=()";
pub const COOP: &str = "same-origin";
pub const HSTS: &str = "max-age=31536000; includeSubDomains";
pub const CACHE_IMUTAVEL: &str = "public, max-age=31536000, immutable";

/// PS-C4: monta a CSP da casca com `frame-src` em lista fechada a partir das origens permitidas
/// de apps (sem curinga, sem `'unsafe-inline'`, sem `'unsafe-eval'` e jamais `COEP`).
/// Quando `origens_apps` está vazia (ou sem entradas válidas), devolve exatamente [`CSP_WEB`].
pub fn csp_web_com_origens(origens_apps: &[String]) -> String {
    let mut validas: Vec<&str> = Vec::new();
    for o in origens_apps {
        let limpa = o.trim().trim_end_matches('/');
        if crate::config::origem_app_valida(limpa) && !validas.contains(&limpa) {
            validas.push(limpa);
        }
    }
    if validas.is_empty() {
        return CSP_WEB.to_owned();
    }
    let frame_src = format!("frame-src 'self' {};", validas.join(" "));
    CSP_WEB.replacen("frame-src 'self';", &frame_src, 1)
}

/// Rotas SPA da Onda 3 servidas diretamente com `index.html` (`/conversas/nova`, `/navegador/*`, `/terminal/*`, `/ideias/*`).
pub fn rota_spa_onda3(caminho: &str) -> bool {
    if caminho.contains("..") || caminho.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    caminho == "/conversas/nova"
        || caminho == "/navegador"
        || caminho.starts_with("/navegador/")
        || caminho == "/terminal"
        || caminho.starts_with("/terminal/")
        || caminho == "/ideias"
        || caminho.starts_with("/ideias/")
}

/// Um arquivo de `web/` embutido pelo `build.rs`.
pub struct Embutido {
    /// Caminho relativo a `web/` (`index.html`, `ativos/js/main.js`).
    pub caminho: &'static str,
    pub tipo: &'static str,
    /// SHA-256 do arquivo em `web/`, antes de qualquer reescrita.
    pub sha256_origem: &'static str,
    /// `true` no `index.html` e no manifesto (referências versionadas).
    pub reescrito: bool,
    /// O que é servido.
    pub bytes: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/ativos.rs"));

pub struct Arquivo {
    pub tipo: &'static str,
    pub bytes: Vec<u8>,
    pub gz: Option<Vec<u8>>,
    pub etag: String,
}

pub struct Ativos {
    pub versao: String,
    arquivos: HashMap<String, Arquivo>,
    /// Modo de desenvolvimento (C-4, C-7): pasta canônica.
    pasta: Option<PathBuf>,
}

pub fn tipo_de(nome: &str) -> &'static str {
    match nome.rsplit_once('.').map(|(_, e)| e) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("webmanifest") => "application/manifest+json",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// C-5: HTML, CSS, JS, SVG e JSON são textuais (comprimíveis).
pub fn textual(tipo: &str) -> bool {
    tipo.starts_with("text/")
        || tipo.starts_with("image/svg")
        || tipo.starts_with("application/json")
        || tipo.starts_with("application/manifest+json")
}

pub fn gzip(b: &[u8]) -> Option<Vec<u8>> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).ok()?;
    e.finish().ok()
}

fn etag_de(b: &[u8]) -> String {
    format!("\"{}\"", &crate::util::sha256_hex(b)[..32])
}

/// Modo `--pasta-ativos`: a mesma reescrita que o `build.rs` faz nos
/// embutidos, aplicada na leitura do disco.
fn com_versao(nome: &str, b: &[u8], versao: &str) -> Vec<u8> {
    if nome == "index.html" || nome == "manifest.webmanifest" {
        String::from_utf8_lossy(b)
            .replace("\"/ativos/", &format!("\"/ativos/{versao}/"))
            .into_bytes()
    } else {
        b.to_vec()
    }
}

fn arquivo(nome: &str, bytes: Vec<u8>) -> Arquivo {
    let tipo = tipo_de(nome);
    let gz = if textual(tipo) { gzip(&bytes) } else { None };
    Arquivo {
        tipo,
        etag: etag_de(&bytes),
        bytes,
        gz,
    }
}

/// A versão determinística dos ativos embutidos (gerada no `build.rs`).
pub fn versao_embutida() -> String {
    VERSAO_ATIVOS.to_owned()
}

impl Ativos {
    pub fn carregar(pasta: Option<&Path>) -> Result<Ativos, String> {
        let versao = versao_embutida();
        let mut arquivos = HashMap::new();
        for e in EMBUTIDOS {
            arquivos.insert(e.caminho.to_owned(), arquivo(e.caminho, e.bytes.to_vec()));
        }
        let pasta = match pasta {
            Some(p) => {
                let c = std::fs::canonicalize(p)
                    .map_err(|e| format!("--pasta-ativos {}: {e}", p.display()))?;
                if !c.is_dir() {
                    return Err(format!("--pasta-ativos {}: não é pasta", p.display()));
                }
                Some(c)
            }
            None => None,
        };
        Ok(Ativos {
            versao,
            arquivos,
            pasta,
        })
    }

    pub fn desenvolvimento(&self) -> bool {
        self.pasta.is_some()
    }

    /// I-2e (C4-21.1): só as fontes `.woff2` de `ativos/fontes/`, para `/_nucleo/fontes/*`.
    pub(crate) fn fonte_da_ponte(&self, nome: &str) -> Option<Arc<Arquivo>> {
        if !nome.starts_with("ativos/fontes/") || !nome.ends_with(".woff2") || nome.contains("..") {
            return None;
        }
        self.achar(nome)
    }

    /// Um arquivo pelo nome relativo (`index.html`, `ativos/js/main.js`).
    fn achar(&self, nome: &str) -> Option<Arc<Arquivo>> {
        match &self.pasta {
            Some(raiz) => {
                let p = caminho_seguro(raiz, nome)?;
                let b = std::fs::read(p).ok()?;
                Some(Arc::new(arquivo(nome, com_versao(nome, &b, &self.versao))))
            }
            None => self.arquivos.get(nome).map(|a| {
                Arc::new(Arquivo {
                    tipo: a.tipo,
                    bytes: a.bytes.clone(),
                    gz: a.gz.clone(),
                    etag: a.etag.clone(),
                })
            }),
        }
    }

    /// C-33: bytes comprimidos da primeira carga (HTML, manifesto, CSS,
    /// módulos JS, ícone e as fontes `.woff2`, que já vêm comprimidas).
    pub fn bytes_primeira_pintura(&self) -> usize {
        self.arquivos
            .iter()
            .filter(|(n, _)| !n.ends_with(".txt"))
            .map(|(_, a)| a.gz.as_ref().map_or(a.bytes.len(), Vec::len))
            .sum()
    }

    /// C-33 / PS-G10 (Faixa 1): bytes comprimidos do pacote inicial
    /// (excluindo `.txt`, `.woff2` e módulos sob `ativos/*/lazy/`).
    pub fn bytes_pacote_inicial(&self) -> usize {
        self.arquivos
            .iter()
            .filter(|(n, _)| !n.ends_with(".txt") && !n.ends_with(".woff2") && !e_modulo_lazy(n))
            .map(|(_, a)| a.gz.as_ref().map_or(a.bytes.len(), Vec::len))
            .sum()
    }

    /// C-33 / PS-G10 (Faixa 2): bytes comprimidos individuais de cada módulo sob `ativos/*/lazy/`.
    pub fn bytes_modulos_lazy(&self) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = self
            .arquivos
            .iter()
            .filter(|(n, _)| e_modulo_lazy(n))
            .map(|(n, a)| (n.clone(), a.gz.as_ref().map_or(a.bytes.len(), Vec::len)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Indica se um caminho embutido de `web/` pertence à faixa lazy (`ativos/<tipo>/lazy/...`).
pub fn e_modulo_lazy(caminho: &str) -> bool {
    let mut partes = caminho.split('/');
    matches!(
        (partes.next(), partes.next(), partes.next()),
        (Some("ativos"), Some(_), Some("lazy"))
    )
}

/// `%XX` estrito; `None` em sequência inválida ou texto que não é UTF-8.
pub fn decodificar_estrito(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3)?;
            let x = u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
            out.push(x);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// C-7: caminho relativo pedido → arquivo dentro de `raiz` (canônica), ou
/// `None` para qualquer tentativa de escape.
pub fn caminho_seguro(raiz: &Path, pedido: &str) -> Option<PathBuf> {
    let rel = decodificar_estrito(pedido)?;
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return None;
        }
        if seg.chars().any(char::is_control) {
            return None;
        }
    }
    let alvo = std::fs::canonicalize(raiz.join(&rel)).ok()?;
    if !alvo.starts_with(raiz) || !alvo.is_file() {
        return None;
    }
    Some(alvo)
}

pub fn aceita_gzip(c: &HeaderMap) -> bool {
    c.get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|item| {
            let mut partes = item.split(';');
            let nome = partes.next().unwrap_or_default().trim();
            let q_zero = partes.any(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            (nome.eq_ignore_ascii_case("gzip") || nome == "*") && !q_zero
        })
}

fn casa_etag(c: &HeaderMap, etag: &str) -> bool {
    let Some(v) = c.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let base = etag.trim_end_matches('"');
    v.split(',').map(str::trim).any(|x| {
        let x = x.strip_prefix("W/").unwrap_or(x);
        x == "*" || x == etag || x == format!("{base}-gz\"")
    })
}

fn nao_encontrado_simples() -> Response {
    let mut r = (StatusCode::NOT_FOUND, "Não encontrado.\n").into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn servir(a: &Arquivo, cache: &'static str, c: &HeaderMap, cabeca: bool) -> Response {
    let gz = aceita_gzip(c).then_some(a.gz.as_ref()).flatten();
    let etag = match gz {
        Some(_) => format!("{}-gz\"", a.etag.trim_end_matches('"')),
        None => a.etag.clone(),
    };
    let mut r = if casa_etag(c, &a.etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let corpo = gz.unwrap_or(&a.bytes).clone();
        let n = corpo.len();
        let mut r = if cabeca {
            Response::new(Body::empty())
        } else {
            Response::new(Body::from(corpo))
        };
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(a.tipo));
        if cabeca && let Ok(v) = HeaderValue::from_str(&n.to_string()) {
            h.insert(header::CONTENT_LENGTH, v);
        }
        if gz.is_some() {
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        r
    };
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    r
}

/// Caminho (relativo a `/ativos/<versao>/`, já decodificado) do service worker do PWA.
/// É o arquivo real `web/ativos/js/lazy/n3a-sw.js`, que o portal (`n3a-pwa.js`) registra em
/// `/ativos/<versao>/js/lazy/n3a-sw.js` com `scope: '/'` (rodada final G: antes apontava para um
/// `sw.js` que não existe, e o portal registrava `/sw.js`, rota que o servidor não tem).
pub const CAMINHO_SERVICE_WORKER: &str = "js/lazy/n3a-sw.js";

/// : o service worker mora em `/ativos/<versao>/js/lazy/n3a-sw.js` mas registra escopo `/`;
/// só essa rota recebe `Service-Worker-Allowed: /` (nenhum outro ativo amplia escopo).
pub fn rota_service_worker(rel_decodificado: &str) -> bool {
    rel_decodificado == CAMINHO_SERVICE_WORKER
}

/// Prefixos que nunca caem no HTML da aplicação (C-6).
pub fn fora_da_aplicacao(caminho: &str) -> bool {
    let prefixo = |p: &str| caminho == p || caminho.starts_with(&format!("{p}/"));
    prefixo("/api")
        || prefixo("/v1")
        || prefixo("/ativos")
        || prefixo("/interno")
        || prefixo("/saude")
        || prefixo("/pareamento")
        // I-2e: a ponte C4 nunca cai no HTML da aplicação (o portal não tem `/_nucleo/*`).
        || prefixo("/_nucleo")
}

fn quer_html(c: &HeaderMap) -> bool {
    c.get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.contains("text/html"))
}

/// O que não casou com nenhuma rota: ativos, HTML da aplicação, ou `404`
/// JSON (C-6, S-44).
pub async fn fallback(State(srv): State<Arc<Srv>>, m: Method, uri: Uri, c: HeaderMap) -> Response {
    let caminho = uri.path();
    let leitura = m == Method::GET || m == Method::HEAD;
    let cabeca = m == Method::HEAD;
    let at = &srv.ativos;
    if let Some(resto) = caminho.strip_prefix("/ativos/") {
        if !leitura {
            return nao_encontrado_simples();
        }
        let Some((versao, rel)) = resto.split_once('/') else {
            return nao_encontrado_simples();
        };
        if versao != at.versao {
            return nao_encontrado_simples();
        }
        let cache = if at.desenvolvimento() {
            "no-cache"
        } else {
            CACHE_IMUTAVEL
        };
        let decodificado = decodificar_estrito(rel);
        let sw = decodificado.as_deref().is_some_and(rota_service_worker);
        return match decodificado.and_then(|r| {
            // Nos embutidos o nome é exato; na pasta, `caminho_seguro` confere.
            if at.desenvolvimento() {
                at.achar(&format!("ativos/{rel}"))
            } else {
                at.achar(&format!("ativos/{r}"))
            }
        }) {
            Some(a) => {
                let mut r = servir(&a, cache, &c, cabeca);
                if sw {
                    r.headers_mut().insert(
                        HeaderName::from_static("service-worker-allowed"),
                        HeaderValue::from_static("/"),
                    );
                }
                r
            }
            None => nao_encontrado_simples(),
        };
    }
    if leitura && caminho == "/manifest.webmanifest" {
        return match at.achar("manifest.webmanifest") {
            Some(a) => servir(&a, "no-cache", &c, cabeca),
            None => nao_encontrado_simples(),
        };
    }
    let principal = caminho == "/" || caminho == "/index.html";
    let spa = rota_spa_onda3(caminho) || !fora_da_aplicacao(caminho);
    if leitura && (principal || (spa && quer_html(&c))) {
        return match at.achar("index.html") {
            Some(a) => servir(&a, "no-cache", &c, cabeca),
            None => nao_encontrado_simples(),
        };
    }
    ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false).into_response()
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn service_worker_allowed_so_na_rota_do_sw() {
        assert!(rota_service_worker("js/lazy/n3a-sw.js"));
        for outro in [
            "js/lazy/n3a-sw.js.map",
            "js/lazy/sw.js",
            "js/n3a-sw.js",
            "js/lazy/n3a-offline.js",
            "js/lazy/areas.js",
            "/js/lazy/n3a-sw.js",
            "js/lazy/N3A-SW.js",
            "js/lazy/sub/n3a-sw.js",
            "",
        ] {
            assert!(!rota_service_worker(outro), "{outro}");
        }
    }

    #[test]
    fn decodifica_estrito() {
        assert_eq!(decodificar_estrito("a%2Fb").as_deref(), Some("a/b"));
        assert_eq!(decodificar_estrito("%zz"), None);
        assert_eq!(decodificar_estrito("%2"), None);
        assert_eq!(decodificar_estrito("%00").as_deref(), Some("\0"));
    }

    #[test]
    fn gzip_aceito() {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip;q=0.5"),
        );
        assert!(aceita_gzip(&h));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0"),
        );
        assert!(!aceita_gzip(&h));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        assert!(!aceita_gzip(&h));
    }

    #[test]
    fn versao_deterministica() {
        assert_eq!(versao_embutida(), versao_embutida());
        assert_eq!(versao_embutida().len(), 16);
    }

    #[test]
    fn prefixos() {
        assert!(fora_da_aplicacao("/api/v1/x"));
        assert!(fora_da_aplicacao("/saude"));
        assert!(fora_da_aplicacao("/pareamento"));
        assert!(!fora_da_aplicacao("/sessoes/abc"));
        assert!(!fora_da_aplicacao("/apix"));
        assert!(!fora_da_aplicacao("/conversas/nova"));
        assert!(!fora_da_aplicacao("/navegador/padrao"));
        assert!(!fora_da_aplicacao("/terminal/t-1"));
    }

    #[test]
    fn ponte_fora_da_aplicacao() {
        assert!(fora_da_aplicacao("/_nucleo"));
        assert!(fora_da_aplicacao("/_nucleo/entrar"));
        assert!(!fora_da_aplicacao("/_nucleox"));
    }

    #[test]
    fn csp_frame_src_fechada_sem_coep_nem_curinga() {
        assert_eq!(csp_web_com_origens(&[]), CSP_WEB);
        let csp = csp_web_com_origens(&[
            "https://achados.apps.exemplo".to_owned(),
            "https://*.apps.exemplo".to_owned(),
            "https://app2.apps.exemplo:8443".to_owned(),
            "https://inj.exemplo; script-src 'unsafe-inline'".to_owned(),
        ]);
        assert!(
            csp.contains(
                "frame-src 'self' https://achados.apps.exemplo https://app2.apps.exemplo:8443;"
            ),
            "{csp}"
        );
        assert!(!csp.contains("unsafe-inline"));
        assert!(!csp.contains("unsafe-eval"));
        assert!(!csp.contains('*'));
    }

    #[test]
    fn rotas_spa_onda3_reconhecidas() {
        assert!(rota_spa_onda3("/conversas/nova"));
        assert!(rota_spa_onda3("/navegador"));
        assert!(rota_spa_onda3("/navegador/padrao/aba-1"));
        assert!(rota_spa_onda3("/terminal"));
        assert!(rota_spa_onda3("/terminal/term-123"));
        assert!(rota_spa_onda3("/ideias"));
        assert!(rota_spa_onda3(
            "/ideias/fab_ideia_briefing-executivo-diario"
        ));
        assert!(!rota_spa_onda3("/ideias/../etc"));
        assert!(!rota_spa_onda3("/navegador/../etc"));
        assert!(!rota_spa_onda3("/api/v1/apps"));
    }
}
