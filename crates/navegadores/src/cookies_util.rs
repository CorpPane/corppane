//! Normalização de domínios (com tabela de sufixos públicos compostos), URLs de site,
//! sanitização de cookies e `localStorage`, conversão para Playwright e strip defensivo de
//! `value` (porte fiel de `cookies-util.mjs`).
//!
//! Segurança:
//! - `CookieSanitizado` e `StorageOrigemSanitizado` mascaram valores em `fmt::Debug` (`[REDACTED]`);
//! - `CookieMetadados` e [`strip_valor_cookie`] removem estruturalmente o campo `value`, garantindo
//!   que agentes/ferramentas de metadados nunca recebam segredos de sessão.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use nucleo_arquivos_eventos::texto::sem_acento_minusculo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

pub const MAX_COOKIES_TRANSFER: usize = 500;
pub const MAX_COOKIE_VALOR_CHARS: usize = 16_384;
pub const MAX_STORAGE_ORIGENS: usize = 6;
pub const MAX_STORAGE_BYTES: usize = 512_000;
pub const MAX_DOMINIOS_SITE: usize = 10;

/// Sufixos públicos compostos (ccTLD de dois níveis) que nunca podem ser tratados como domínio
/// registrável próprio nem receber cookies amplos.
pub const SUFIXOS_COMPOSTOS: &[&str] = &[
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br", "ind.br",
    "inf.br", "jus.br", "leg.br", "med.br", "adv.br", "eng.br", "esp.br", "etc.br", "far.br",
    "flog.br", "fnd.br", "fot.br", "fst.br", "g12.br", "ggf.br", "imb.br", "jor.br", "lel.br",
    "mat.br", "mus.br", "not.br", "ntr.br", "odo.br", "ppg.br", "pro.br", "psc.br", "psi.br",
    "qsl.br", "radio.br", "rec.br", "slg.br", "srv.br", "taxi.br", "teo.br", "tmp.br", "trd.br",
    "tur.br", "tv.br", "vet.br", "vlog.br", "wiki.br", "zlg.br", "co.uk", "org.uk", "ac.uk",
    "gov.uk", "com.au", "net.au", "org.au", "com.ar", "com.mx", "com.co", "com.pe", "com.pt",
    "co.jp", "co.kr", "co.in", "com.cn", "com.hk", "com.sg", "com.tw", "co.nz", "co.za", "co.il",
];

fn eh_sufixo_composto(s: &str) -> bool {
    SUFIXOS_COMPOSTOS.contains(&s)
}

/// Normaliza identificador de alvo de transferência (`1..=999_999_999` ou `s<id>`).
pub fn normalizar_chave_computador(cru: &Value) -> Option<String> {
    match cru {
        Value::Number(n) => {
            let v = n.as_i64()?;
            if (1..=999_999_999).contains(&v) {
                Some(v.to_string())
            } else {
                None
            }
        }
        Value::String(s) => normalizar_chave_computador_str(s),
        _ => None,
    }
}

pub fn normalizar_chave_computador_str(cru: &str) -> Option<String> {
    let t = cru.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(resto) = t.strip_prefix('s') {
        if resto.is_empty() || resto.len() > 9 || !resto.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: i64 = resto.parse().ok()?;
        if (1..=999_999_999).contains(&n) {
            return Some(format!("s{n}"));
        }
        return None;
    }
    if t.len() <= 9 && t.bytes().all(|b| b.is_ascii_digit()) {
        let n: i64 = t.parse().ok()?;
        if (1..=999_999_999).contains(&n) {
            return Some(n.to_string());
        }
    }
    None
}

/// Converte lista heterogênea de chaves para lista normalizada sem duplicatas.
pub fn chave_para_lista(entrada: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for item in entrada {
        if let Some(k) = normalizar_chave_computador(item)
            && vistos.insert(k.clone())
        {
            out.push(k);
        }
    }
    out
}

/// Gera slug seguro (`[a-z0-9-]`, até 40 chars; se 1 char, anexa `-site`; vazio se sem alfanum).
pub fn slugificar_site(nome: &str) -> String {
    let base = sem_acento_minusculo(nome);
    let mut out = String::with_capacity(base.len());
    let mut prev_hifen = false;
    for ch in base.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_hifen = false;
        } else if !prev_hifen && !out.is_empty() {
            out.push('-');
            prev_hifen = true;
        }
    }
    let aparado = out.trim_matches('-');
    let cortado: String = aparado.chars().take(40).collect();
    let limpo = cortado.trim_end_matches('-');
    if limpo.is_empty() {
        String::new()
    } else if limpo.len() < 2 {
        format!("{limpo}-site")
    } else {
        limpo.to_owned()
    }
}

fn eh_rotulo_dns_valido(rotulo: &str) -> bool {
    let b = rotulo.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Normaliza um domínio público válido para escopo de cookies. Rejeita IPs, `localhost`,
/// domínios internos (`.local`, `.internal`, `.home.arpa`), TLDs numéricos e sufixos públicos
/// compostos (`com.br`, `co.uk`, etc.).
pub fn normalizar_dominio(cru: &str) -> Option<String> {
    let mut s = cru.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 255 {
        return None;
    }
    if s.contains("://") {
        let u = Url::parse(&s).ok()?;
        let host = u.host_str()?;
        s = host.to_ascii_lowercase();
    } else {
        if let Some(pos) = s.find(['/', '?', '#']) {
            s.truncate(pos);
        }
        if s.starts_with('[') || s.ends_with(']') {
            return None;
        }
        if let Some(pos) = s.find(':') {
            s.truncate(pos);
        }
    }

    if let Some(sem_coringa) = s.strip_prefix("*.") {
        s = sem_coringa.to_owned();
    }
    let limpo = s.trim_start_matches('.').trim_end_matches('.');
    if limpo.is_empty() || limpo.len() > 253 {
        return None;
    }
    if limpo == "localhost"
        || limpo.ends_with(".localhost")
        || limpo.ends_with(".local")
        || limpo.ends_with(".internal")
        || limpo.ends_with(".home.arpa")
        || limpo.ends_with(".arpa")
    {
        return None;
    }
    if limpo.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    let partes: Vec<&str> = limpo.split('.').collect();
    if partes.len() < 2 {
        return None;
    }
    for p in &partes {
        if !eh_rotulo_dns_valido(p) {
            return None;
        }
    }
    let tld = *partes.last()?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    if eh_sufixo_composto(limpo) {
        return None;
    }
    Some(limpo.to_owned())
}

/// Normaliza URL inicial de um site (`""` devolve `Some("")`; sem esquema assume `https://`;
/// rejeita esquemas não HTTP(S), credenciais embutidas, hosts internos/IPs e sufixos públicos).
pub fn normalizar_url_site(cru: &str) -> Option<String> {
    let t = cru.trim();
    if t.is_empty() {
        return Some(String::new());
    }
    if t.len() > 2_048 || t.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    let candidata = if lower.starts_with("http://") || lower.starts_with("https://") {
        t.to_owned()
    } else {
        // Rejeita esquemas como javascript:, ftp:, data:, file:
        if let Some(colon) = t.find(':') {
            let antes = &t[..colon];
            if !antes.is_empty()
                && !antes.contains('/')
                && !antes.contains('.')
                && antes
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return None;
            }
        }
        format!("https://{t}")
    };
    let u = Url::parse(&candidata).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let host = u.host_str()?;
    normalizar_dominio(host)?;
    Some(u.to_string())
}

/// Extrai o domínio raiz registrável (eTLD+1) respeitando os 54 sufixos compostos.
pub fn dominio_raiz(cru: &str) -> Option<String> {
    let dom = normalizar_dominio(cru)?;
    let partes: Vec<&str> = dom.split('.').collect();
    if partes.len() < 2 {
        return None;
    }
    let ult2 = format!("{}.{}", partes[partes.len() - 2], partes[partes.len() - 1]);
    if eh_sufixo_composto(&ult2) {
        if partes.len() < 3 {
            return None;
        }
        return Some(format!("{}.{ult2}", partes[partes.len() - 3]));
    }
    Some(ult2)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoListaDominios {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dominios: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro: Option<String>,
}

/// Normaliza uma lista de domínios (array JSON ou string separada por vírgula/ponto-e-vírgula/espaço),
/// aplicando fallback do `url_inicial` quando a lista estiver vazia.
pub fn normalizar_lista_dominios(entrada: &Value, url_inicial: &str) -> ResultadoListaDominios {
    let mut crus: Vec<String> = Vec::new();
    match entrada {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        crus.push(t.to_owned());
                    }
                }
            }
        }
        Value::String(s) => {
            for pedaco in s.split([',', ';', '\n', '\r', '\t', ' ']) {
                let t = pedaco.trim();
                if !t.is_empty() {
                    crus.push(t.to_owned());
                }
            }
        }
        _ => {}
    }

    if crus.is_empty() && !url_inicial.trim().is_empty() {
        if let Some(u) = normalizar_url_site(url_inicial)
            && let Some(raiz) = dominio_raiz(&u)
        {
            return ResultadoListaDominios {
                ok: true,
                dominios: Some(vec![raiz]),
                erro: None,
            };
        }
        return ResultadoListaDominios {
            ok: true,
            dominios: Some(Vec::new()),
            erro: None,
        };
    }

    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for item in crus {
        let Some(norm) = normalizar_dominio(&item) else {
            return ResultadoListaDominios {
                ok: false,
                dominios: None,
                erro: Some(format!(
                    "Domínio inválido ou genérico demais para cookies: \"{item}\". Informe um domínio específico (ex.: kiwify.com.br)."
                )),
            };
        };
        if vistos.insert(norm.clone()) {
            out.push(norm);
        }
    }

    if out.len() > MAX_DOMINIOS_SITE {
        return ResultadoListaDominios {
            ok: false,
            dominios: None,
            erro: Some(format!(
                "No máximo {MAX_DOMINIOS_SITE} domínios por navegador ou importação."
            )),
        };
    }

    ResultadoListaDominios {
        ok: true,
        dominios: Some(out),
        erro: None,
    }
}

/// Faz parse seguro do campo JSON `dominios` persistido no SQLite.
pub fn parsear_dominios_banco(json_str: &str) -> Vec<String> {
    let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(json_str) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for item in arr {
        if let Some(s) = item.as_str()
            && let Some(d) = normalizar_dominio(s)
            && vistos.insert(d.clone())
        {
            out.push(d);
        }
    }
    out
}

/// Normaliza valores de `sameSite` do Chrome/Playwright (`Strict`, `Lax`, `None`).
pub fn mapear_same_site(cru: Option<&str>) -> Option<String> {
    let v = cru?.trim().to_ascii_lowercase();
    match v.as_str() {
        "strict" => Some("Strict".to_owned()),
        "lax" => Some("Lax".to_owned()),
        "none" | "no_restriction" => Some("None".to_owned()),
        _ => None,
    }
}

/// Confere se `host` é igual ou subdomínio estrito de algum domínio normalizado em `dominios`.
pub fn host_casa_com_dominios(host: &str, dominios: &[String]) -> bool {
    let Some(h) = normalizar_dominio(host) else {
        return false;
    };
    for d in dominios {
        if let Some(dn) = normalizar_dominio(d)
            && (h == dn || h.ends_with(&format!(".{dn}")))
        {
            return true;
        }
    }
    false
}

/// Cookie sanitizado pronto para armazenamento temporário ou injeção no Playwright.
/// Implementa `fmt::Debug` mascarando `value` para evitar vazamento em logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieSanitizado {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub host_only: bool,
    pub session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

impl fmt::Debug for CookieSanitizado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSanitizado")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("host_only", &self.host_only)
            .field("session", &self.session)
            .field("same_site", &self.same_site)
            .field("expires", &self.expires)
            .finish()
    }
}

/// Metadados seguros de um cookie — o campo `value` não existe estruturalmente neste tipo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieMetadados {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub host_only: bool,
    pub session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

/// Remove estruturalmente o campo `value` de um `CookieSanitizado`.
pub fn strip_valor_cookie(c: &CookieSanitizado) -> CookieMetadados {
    CookieMetadados {
        name: c.name.clone(),
        domain: c.domain.clone(),
        path: c.path.clone(),
        secure: c.secure,
        http_only: c.http_only,
        host_only: c.host_only,
        session: c.session,
        same_site: c.same_site.clone(),
        expires: c.expires,
    }
}

/// Remove defensivamente `value` de qualquer objeto JSON de cookie vindo da extensão ou de fora.
pub fn strip_valor_cookie_json(item: &Value) -> Value {
    let Some(obj) = item.as_object() else {
        return Value::Null;
    };
    let mut limpo = serde_json::Map::new();
    for (k, v) in obj {
        if k.eq_ignore_ascii_case("value") {
            continue;
        }
        limpo.insert(k.clone(), v.clone());
    }
    Value::Object(limpo)
}

fn limpar_controle(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

/// Sanitiza um objeto JSON bruto de cookie (formato Chrome `chrome.cookies` ou Playwright).
pub fn sanitizar_cookie_entrada(cru: &Value) -> Option<CookieSanitizado> {
    let obj = cru.as_object()?;
    let name_raw = obj.get("name")?.as_str()?;
    let name = limpar_controle(name_raw).trim().to_owned();
    if name.is_empty() || name.len() > 256 {
        return None;
    }

    let value_raw = obj.get("value").and_then(Value::as_str).unwrap_or_default();
    if value_raw.chars().count() > MAX_COOKIE_VALOR_CHARS {
        return None;
    }
    let value = limpar_controle(value_raw);

    let domain_raw = obj.get("domain")?.as_str()?.trim();
    let tinha_ponto = domain_raw.starts_with('.');
    let domain_norm = normalizar_dominio(domain_raw)?;
    let domain = if tinha_ponto {
        format!(".{domain_norm}")
    } else {
        domain_norm
    };

    let host_only = obj
        .get("hostOnly")
        .and_then(Value::as_bool)
        .unwrap_or(!tinha_ponto);

    let path_raw = obj.get("path").and_then(Value::as_str).unwrap_or("/");
    let path_limpo = limpar_controle(path_raw);
    let path = if path_limpo.starts_with('/') && path_limpo.len() <= 1_024 {
        path_limpo
    } else {
        "/".to_owned()
    };

    let same_site = mapear_same_site(obj.get("sameSite").and_then(Value::as_str));
    let http_only = obj
        .get("httpOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut secure = obj.get("secure").and_then(Value::as_bool).unwrap_or(false);
    if name.starts_with("__Host-")
        || name.starts_with("__Secure-")
        || same_site.as_deref() == Some("None")
    {
        secure = true;
    }

    let exp_num = obj
        .get("expires")
        .or_else(|| obj.get("expirationDate"))
        .and_then(Value::as_f64);
    let session_flag = obj.get("session").and_then(Value::as_bool);
    let (session, expires) = match (session_flag, exp_num) {
        (Some(true), _) => (true, None),
        (_, Some(v)) if v.is_finite() && v > 0.0 => (false, Some(v.floor() as i64)),
        _ => (true, None),
    };

    Some(CookieSanitizado {
        name,
        value,
        domain,
        path,
        secure,
        http_only,
        host_only,
        session,
        same_site,
        expires,
    })
}

/// Cookie formatado para `context.addCookies([...])` do Playwright.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookiePlaywright {
    pub name: String,
    pub value: String,
    pub http_only: bool,
    pub secure: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl fmt::Debug for CookiePlaywright {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookiePlaywright")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("http_only", &self.http_only)
            .field("secure", &self.secure)
            .field("same_site", &self.same_site)
            .field("expires", &self.expires)
            .field("url", &self.url)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .finish()
    }
}

/// Converte um [`CookieSanitizado`] para o contrato exato aceito por `addCookies` do Playwright.
pub fn cookie_para_playwright(c: &CookieSanitizado) -> CookiePlaywright {
    let eh_host_prefix = c.name.starts_with("__Host-");
    if c.host_only || eh_host_prefix {
        let esquema = if c.secure { "https" } else { "http" };
        let host = c.domain.trim_start_matches('.');
        CookiePlaywright {
            name: c.name.clone(),
            value: c.value.clone(),
            http_only: c.http_only,
            secure: c.secure,
            same_site: c.same_site.clone(),
            expires: if c.session { None } else { c.expires },
            url: Some(format!("{esquema}://{host}/")),
            domain: None,
            path: None,
        }
    } else {
        CookiePlaywright {
            name: c.name.clone(),
            value: c.value.clone(),
            http_only: c.http_only,
            secure: c.secure,
            same_site: c.same_site.clone(),
            expires: if c.session { None } else { c.expires },
            url: None,
            domain: Some(c.domain.clone()),
            path: Some(c.path.clone()),
        }
    }
}

/// Origem de `localStorage` sanitizada (valores mascarados em `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageOrigemSanitizado {
    pub origin: String,
    pub local_storage: BTreeMap<String, String>,
}

impl fmt::Debug for StorageOrigemSanitizado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageOrigemSanitizado")
            .field("origin", &self.origin)
            .field("chaves_qtd", &self.local_storage.len())
            .field("local_storage", &"[REDACTED]")
            .finish()
    }
}

/// Sanitiza uma lista de origens com `localStorage`, respeitando os limites `MAX_STORAGE_ORIGENS`
/// e `MAX_STORAGE_BYTES`, rejeitando origens internas ou esquemas não HTTP(S).
pub fn sanitizar_storage_entrada(entrada: &Value) -> Vec<StorageOrigemSanitizado> {
    let Some(arr) = entrada.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut bytes_total = 0usize;
    let mut origens_vistas = HashSet::new();

    for item in arr {
        if out.len() >= MAX_STORAGE_ORIGENS || bytes_total >= MAX_STORAGE_BYTES {
            break;
        }
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(origin_raw) = obj.get("origin").and_then(Value::as_str) else {
            continue;
        };
        let Ok(u) = Url::parse(origin_raw.trim()) else {
            continue;
        };
        if u.scheme() != "http" && u.scheme() != "https" {
            continue;
        }
        if !u.username().is_empty() || u.password().is_some() {
            continue;
        }
        let Some(host) = u.host_str() else {
            continue;
        };
        let Some(host_norm) = normalizar_dominio(host) else {
            continue;
        };
        let origin = match u.port() {
            Some(p) => format!("{}://{host_norm}:{p}", u.scheme()),
            None => format!("{}://{host_norm}", u.scheme()),
        };
        if !origens_vistas.insert(origin.clone()) {
            continue;
        }

        let mut mapa = BTreeMap::new();
        if let Some(ls) = obj.get("localStorage").and_then(Value::as_object) {
            for (k, v) in ls {
                if k.is_empty() || k.len() > 256 {
                    continue;
                }
                let Some(val) = v.as_str() else {
                    continue;
                };
                let peso = k.len() + val.len();
                if bytes_total.saturating_add(peso) > MAX_STORAGE_BYTES {
                    break;
                }
                bytes_total = bytes_total.saturating_add(peso);
                mapa.insert(k.clone(), val.to_owned());
            }
        }
        if !mapa.is_empty() {
            out.push(StorageOrigemSanitizado {
                origin,
                local_storage: mapa,
            });
        }
    }

    out
}
