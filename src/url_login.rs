#![forbid(unsafe_code)]
//! Validador fechado de endereço de login e de verificação (`C10-14`, `TC10-03`).
//!
//! Regras normativas:
//! - esquema exatamente `https`;
//! - sem usuário nem senha embutidos, sem porta explícita diferente de `443`,
//!   comprimento até `2048` bytes, sem caracteres de controle, de direção de
//!   texto ou de largura zero (`M-73`);
//! - host normalizado em ASCII minúsculo (rótulos internacionais convertidos
//!   por Punycode RFC 3492 antes de comparar) casando exatamente ou por
//!   subdomínio em fronteira de rótulo com `login_dominios` (entradas com
//!   `exato = true` não aceitam subdomínio);
//! - parâmetros de retorno na consulta **e** no fragmento:
//!   (a) todo parâmetro (exceto `scope` e `resource`) cujo valor, após
//!   desfazer codificação por cento até 2 vezes, comece por `<esquema>://`,
//!   `//` ou `\\`;
//!   (b) parâmetros de nome `redirect_uri`, `redirect_url`, `redirect`,
//!   `return_to`, `return_url`, `continue`, `next`, `callback`,
//!   `callback_url` e `dest` com qualquer valor.
//!   Cada retorno deve ser `https` em `login_dominios` ou `login_retornos`, ou
//!   `http` de laço local (`127.0.0.1`, `[::1]`, `localhost`); em (b), caminho
//!   relativo (`/caminho`, sem `//` nem `/\`) também vale. Nome repetido de
//!   retorno, valor ilegível ou outro esquema (`javascript:`, `data:`, etc.)
//!   reprovam o endereço inteiro.

use std::collections::HashSet;

use serde::Deserialize;

/// Domínio permitido na tabela de agentes (`credenciais.login_dominios` / `login_retornos`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DominioLogin {
    pub dominio: String,
    #[serde(default)]
    pub exato: bool,
}

/// Resultado de um endereço aprovado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlValidada {
    pub url: String,
    pub host: String,
}

/// Motivo fechado de recusa de endereço (sem vazar o endereço inteiro).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroUrlLogin {
    pub host: Option<String>,
    pub host_retorno: Option<String>,
    pub motivo: &'static str,
}

#[derive(Debug)]
struct ErroParametro {
    motivo: &'static str,
    host_retorno: Option<String>,
}

impl From<&'static str> for ErroParametro {
    fn from(motivo: &'static str) -> Self {
        Self {
            motivo,
            host_retorno: None,
        }
    }
}

const TETO_URL_BYTES: usize = 2048;

const PARAMS_RETORNO_NOMEADOS: &[&str] = &[
    "redirect_uri",
    "redirect_url",
    "redirect",
    "return_to",
    "return_url",
    "continue",
    "next",
    "callback",
    "callback_url",
    "dest",
];

const PARAMS_IDENTIFICADOR_ISENTOS: &[&str] = &["scope", "resource"];

/// M-73: caracteres de controle, de direção de texto (bidi) ou de largura zero.
pub fn contem_char_proibido_m73(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        u <= 0x1F
            || u == 0x7F
            || (0x80..=0x9F).contains(&u)
            || u == 0x061C
            || (0x200B..=0x200F).contains(&u)
            || (0x202A..=0x202E).contains(&u)
            || u == 0x2060
            || (0x2066..=0x2069).contains(&u)
            || u == 0xFEFF
    })
}

/// Valida um endereço de login contra as listas fechadas da entrada da tabela.
pub fn validar_url_login(
    url: &str,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
) -> Result<UrlValidada, ErroUrlLogin> {
    if url.is_empty() || url.len() > TETO_URL_BYTES {
        return Err(ErroUrlLogin {
            host: None,
            host_retorno: None,
            motivo: "comprimento_invalido",
        });
    }
    if contem_char_proibido_m73(url) || url.chars().any(char::is_whitespace) {
        return Err(ErroUrlLogin {
            host: None,
            host_retorno: None,
            motivo: "caractere_proibido",
        });
    }
    let Some(resto) = url.strip_prefix("https://") else {
        return Err(ErroUrlLogin {
            host: extrair_host_diagnostico(url),
            host_retorno: None,
            motivo: "esquema_invalido",
        });
    };
    let (autoridade, sufixo) = separar_autoridade(resto);
    if autoridade.is_empty()
        || autoridade.contains('@')
        || autoridade.contains('\\')
        || autoridade.contains('%')
    {
        return Err(ErroUrlLogin {
            host: extrair_host_diagnostico(url),
            host_retorno: None,
            motivo: "autoridade_invalida",
        });
    }
    let (host_bruto, porta) = separar_host_porta(autoridade).ok_or(ErroUrlLogin {
        host: None,
        host_retorno: None,
        motivo: "autoridade_invalida",
    })?;
    if let Some(p) = porta
        && p != "443"
    {
        return Err(ErroUrlLogin {
            host: normalizar_host_ascii(host_bruto),
            host_retorno: None,
            motivo: "porta_invalida",
        });
    }
    let host = normalizar_host_ascii(host_bruto).ok_or(ErroUrlLogin {
        host: None,
        host_retorno: None,
        motivo: "host_invalido",
    })?;
    if !host_na_lista(&host, dominios) {
        return Err(ErroUrlLogin {
            host: Some(host),
            host_retorno: None,
            motivo: "dominio_nao_permitido",
        });
    }

    // Separa caminho, consulta (`?...`) e fragmento (`#...`).
    let (antes_frag, frag) = match sufixo.find('#') {
        Some(i) => (&sufixo[..i], Some(&sufixo[i + 1..])),
        None => (sufixo, None),
    };
    let (caminho, query) = match antes_frag.find('?') {
        Some(i) => (&antes_frag[..i], Some(&antes_frag[i + 1..])),
        None => (antes_frag, None),
    };
    if caminho.contains('\\') {
        return Err(ErroUrlLogin {
            host: Some(host),
            host_retorno: None,
            motivo: "caminho_invalido",
        });
    }

    let mut retornos_vistos: HashSet<String> = HashSet::new();
    if let Some(q) = query
        && !q.is_empty()
    {
        validar_parametros(q, dominios, retornos, &mut retornos_vistos).map_err(|err| {
            ErroUrlLogin {
                host: Some(host.clone()),
                host_retorno: err.host_retorno,
                motivo: err.motivo,
            }
        })?;
    }
    if let Some(f) = frag
        && !f.is_empty()
    {
        // O fragmento pode carregar pares `k=v&...` ou uma query depois de `?`.
        let trecho = match f.find('?') {
            Some(i) => &f[i + 1..],
            None => f,
        };
        if trecho.contains('=') {
            validar_parametros(trecho, dominios, retornos, &mut retornos_vistos).map_err(
                |err| ErroUrlLogin {
                    host: Some(host.clone()),
                    host_retorno: err.host_retorno,
                    motivo: err.motivo,
                },
            )?;
        }
    }

    Ok(UrlValidada {
        url: url.to_owned(),
        host,
    })
}

/// Extrai só o nome do servidor de um endereço `https` válido (para `host_verificacao`).
pub fn extrair_host_seguro(texto: &str) -> Option<String> {
    if texto.is_empty() || texto.len() > TETO_URL_BYTES || contem_char_proibido_m73(texto) {
        return None;
    }
    let bruto = if let Some(r) = texto.strip_prefix("https://") {
        let (aut, _) = separar_autoridade(r);
        if aut.contains('@') || aut.contains('\\') {
            return None;
        }
        separar_host_porta(aut)?.0
    } else if texto.contains("://") || texto.contains('/') || texto.contains('@') {
        return None;
    } else {
        texto
    };
    normalizar_host_ascii(bruto)
}

fn extrair_host_diagnostico(url: &str) -> Option<String> {
    let apos = url.split_once("://")?.1;
    let (aut, _) = separar_autoridade(apos);
    let sem_user = aut.rsplit_once('@').map_or(aut, |(_, h)| h);
    let (h, _) = separar_host_porta(sem_user)?;
    normalizar_host_ascii(h)
}

fn separar_autoridade(s: &str) -> (&str, &str) {
    let fim = s.find(['/', '?', '#']).unwrap_or(s.len());
    (&s[..fim], &s[fim..])
}

fn separar_host_porta(aut: &str) -> Option<(&str, Option<&str>)> {
    if aut.starts_with('[') {
        let fecha = aut.find(']')?;
        let host = &aut[..=fecha];
        let resto = &aut[fecha + 1..];
        if resto.is_empty() {
            return Some((host, None));
        }
        let porta = resto.strip_prefix(':')?;
        if porta.is_empty() || !porta.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(porta)));
    }
    match aut.rfind(':') {
        Some(i) => {
            let host = &aut[..i];
            let porta = &aut[i + 1..];
            if host.contains(':') || porta.is_empty() || !porta.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            Some((host, Some(porta)))
        }
        None => Some((aut, None)),
    }
}

fn validar_parametros(
    trecho: &str,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
    vistos: &mut HashSet<String>,
) -> Result<(), ErroParametro> {
    for par in trecho.split('&') {
        if par.is_empty() {
            continue;
        }
        let (k_bruto, v_bruto) = match par.split_once('=') {
            Some((k, v)) => (k, v),
            None => (par, ""),
        };
        let k_dec = decodificar_porcento(k_bruto).ok_or("parametro_malformado")?;
        let k = k_dec.to_ascii_lowercase();
        let nomeado = PARAMS_RETORNO_NOMEADOS.contains(&k.as_str());
        if !nomeado && PARAMS_IDENTIFICADOR_ISENTOS.contains(&k.as_str()) {
            continue;
        }
        let v_dec = decodificar_ate_duas_vezes(v_bruto);
        if nomeado {
            let v = v_dec.ok_or("retorno_malformado")?;
            if contem_char_proibido_m73(&v) {
                return Err("retorno_caractere_proibido".into());
            }
            if !vistos.insert(k) {
                return Err("retorno_duplicado".into());
            }
            validar_valor_retorno(&v, true, dominios, retornos)?;
        } else if let Some(v) = v_dec
            && parece_endereco_retorno(&v)
        {
            if contem_char_proibido_m73(&v) {
                return Err("retorno_caractere_proibido".into());
            }
            if !vistos.insert(k) {
                return Err("retorno_duplicado".into());
            }
            validar_valor_retorno(&v, false, dominios, retornos)?;
        }
    }
    Ok(())
}

fn parece_endereco_retorno(v: &str) -> bool {
    if v.starts_with("//") || v.starts_with("\\\\") {
        return true;
    }
    if let Some((esq, _)) = v.split_once("://") {
        return esquema_valido(esq);
    }
    false
}

fn esquema_valido(s: &str) -> bool {
    let mut b = s.bytes();
    let Some(primeiro) = b.next() else {
        return false;
    };
    primeiro.is_ascii_alphabetic()
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
}

fn validar_valor_retorno(
    v: &str,
    aceita_relativo: bool,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
) -> Result<(), ErroParametro> {
    if v.is_empty() || v.len() > TETO_URL_BYTES || v.chars().any(char::is_whitespace) {
        return Err("retorno_invalido".into());
    }
    if v.starts_with("//") || v.starts_with("\\\\") {
        return Err("retorno_relativo_protocolo".into());
    }
    if aceita_relativo && v.starts_with('/') {
        if v.starts_with("/\\") || v.contains('\\') {
            return Err("retorno_caminho_invalido".into());
        }
        return Ok(());
    }
    if let Some(resto) = v.strip_prefix("https://") {
        let (aut, sufixo) = separar_autoridade(resto);
        if aut.is_empty() || aut.contains('@') || aut.contains('\\') || aut.contains('%') {
            return Err("retorno_autoridade_invalida".into());
        }
        if sufixo.contains('\\') {
            return Err("retorno_caminho_invalido".into());
        }
        let (h_bruto, porta) = separar_host_porta(aut).ok_or("retorno_autoridade_invalida")?;
        if let Some(p) = porta
            && p != "443"
        {
            return Err(ErroParametro {
                motivo: "retorno_porta_invalida",
                host_retorno: normalizar_host_ascii(h_bruto),
            });
        }
        let host = normalizar_host_ascii(h_bruto).ok_or("retorno_host_invalido")?;
        if host_na_lista(&host, dominios) || host_na_lista(&host, retornos) {
            return Ok(());
        }
        return Err(ErroParametro {
            motivo: "retorno_fora_da_lista",
            host_retorno: Some(host),
        });
    }
    if let Some(resto) = v.strip_prefix("http://") {
        let (aut, sufixo) = separar_autoridade(resto);
        if aut.is_empty() || aut.contains('@') || aut.contains('\\') || aut.contains('%') {
            return Err("retorno_autoridade_invalida".into());
        }
        if sufixo.contains('\\') {
            return Err("retorno_caminho_invalido".into());
        }
        let (h_bruto, porta) = separar_host_porta(aut).ok_or("retorno_autoridade_invalida")?;
        if let Some(p) = porta {
            let num: u16 = p.parse().map_err(|_| "retorno_porta_invalida")?;
            if num == 0 {
                return Err(ErroParametro {
                    motivo: "retorno_porta_invalida",
                    host_retorno: normalizar_host_ascii(h_bruto),
                });
            }
        }
        let h_low = h_bruto.to_ascii_lowercase();
        if h_low == "127.0.0.1" || h_low == "[::1]" || h_low == "localhost" {
            return Ok(());
        }
        return Err(ErroParametro {
            motivo: "retorno_http_nao_local",
            host_retorno: normalizar_host_ascii(h_bruto),
        });
    }
    Err("retorno_esquema_invalido".into())
}

fn decodificar_ate_duas_vezes(s: &str) -> Option<String> {
    let primeiro = decodificar_porcento(s)?;
    if !primeiro.contains('%') {
        return Some(primeiro);
    }
    let segundo = decodificar_porcento(&primeiro)?;
    Some(segundo)
}

fn decodificar_porcento(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn host_na_lista(host: &str, lista: &[DominioLogin]) -> bool {
    lista.iter().any(|d| {
        let Some(alvo) = normalizar_host_ascii(&d.dominio) else {
            return false;
        };
        if d.exato {
            host == alvo
        } else if host == alvo {
            true
        } else if host.len() > alvo.len() && host.ends_with(&alvo) {
            host.as_bytes().get(host.len() - alvo.len() - 1) == Some(&b'.')
        } else {
            false
        }
    })
}

/// Normaliza um host para ASCII minúsculo, convertendo rótulos Unicode com
/// Punycode (RFC 3492) e rejeitando separadores não-ASCII ou rótulos inválidos.
pub fn normalizar_host_ascii(host: &str) -> Option<String> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    // Rejeita pontos Unicode homógrafos (ex.: U+3002, U+FF0E, U+FF61).
    if host
        .chars()
        .any(|c| matches!(c, '\u{3002}' | '\u{FF0E}' | '\u{FF61}'))
    {
        return None;
    }
    let mut rotulos_ascii = Vec::new();
    for rotulo in host.split('.') {
        if rotulo.is_empty() {
            return None;
        }
        let ascii = if rotulo.is_ascii() {
            rotulo.to_ascii_lowercase()
        } else {
            let lower: String = rotulo.chars().flat_map(char::to_lowercase).collect();
            let puny = punycode_encode(&lower)?;
            format!("xn--{puny}")
        };
        if !rotulo_ldh_valido(&ascii) {
            return None;
        }
        rotulos_ascii.push(ascii);
    }
    let joined = rotulos_ascii.join(".");
    if joined.len() > 253 {
        return None;
    }
    Some(joined)
}

fn rotulo_ldh_valido(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 63
        && !r.starts_with('-')
        && !r.ends_with('-')
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Codificação Punycode (RFC 3492) em Rust seguro (sem dependências externas).
fn punycode_encode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 0x80;

    fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
        delta = if first_time { delta / DAMP } else { delta >> 1 };
        delta += delta / num_points;
        let mut k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }

    fn digit_char(d: u32) -> Option<char> {
        match d {
            0..=25 => Some((b'a' + d as u8) as char),
            26..=35 => Some((b'0' + (d - 26) as u8) as char),
            _ => None,
        }
    }

    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    for &c in &chars {
        if c.is_ascii() {
            if !c.is_ascii_alphanumeric() && c != '-' {
                return None;
            }
            out.push(c.to_ascii_lowercase());
        }
    }
    let basic_len = out.len() as u32;
    let mut h = basic_len;
    if basic_len > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = chars.len() as u32;

    while h < total {
        let mut m = u32::MAX;
        for &c in &chars {
            let cu = c as u32;
            if cu >= n && cu < m {
                m = cu;
            }
        }
        if m == u32::MAX {
            return None;
        }
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in &chars {
            let cu = c as u32;
            if cu < n {
                delta = delta.checked_add(1)?;
            } else if cu == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    out.push(digit_char(digit)?);
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit_char(q)?);
                bias = adapt(delta, h + 1, h == basic_len);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

#[cfg(test)]
mod testes {
    use super::*;

    fn lista_padrao() -> Vec<DominioLogin> {
        vec![
            DominioLogin {
                dominio: "claude.ai".into(),
                exato: false,
            },
            DominioLogin {
                dominio: "accounts.google.com".into(),
                exato: true,
            },
        ]
    }

    #[test]
    fn tc10_03_enderecos_validos_e_hostis() {
        let dom = lista_padrao();
        let ret = vec![DominioLogin {
            dominio: "callback.exemplo.invalid".into(),
            exato: true,
        }];

        // Válidos
        let ok = validar_url_login(
            "https://sso.claude.ai:443/oauth/authorize?client_id=1&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcb&scope=https%3A%2F%2Foutro.invalid%2Fscope&resource=https%3A%2F%2Fapi.outro.invalid",
            &dom,
            &ret,
        );
        assert!(ok.is_ok(), "{ok:?}");
        assert_eq!(ok.unwrap().host, "sso.claude.ai");

        assert!(
            validar_url_login(
                "https://accounts.google.com/o/oauth2/v2/auth?redirect_uri=%2Fdone",
                &dom,
                &ret
            )
            .is_ok()
        );
        assert!(
            validar_url_login(
                "https://claude.ai/login?next=https%3A%2F%2Fcallback.exemplo.invalid%2Fok",
                &dom,
                &ret
            )
            .is_ok()
        );
        assert!(
            validar_url_login(
                "https://claude.ai/login?redirect_uri=http%3A%2F%2F%5B%3A%3A1%5D%3A8080%2Fcb",
                &dom,
                &ret
            )
            .is_ok()
        );

        // Hostis: esquema, domínio, subdomínio em exato, IDN homógrafo, userinfo, porta, retornos
        let hostis = [
            "http://claude.ai/login",
            "https://evil.invalid/login",
            "https://notclaude.ai/login",
            "https://sub.accounts.google.com/auth",
            "https://cl\u{0430}ude.ai/login", // 'а' cirílico -> xn--...
            "https://user:pass@claude.ai/login",
            "https://claude.ai:8443/login",
            "https://claude.ai/login?redirect_uri=https://evil.invalid/steal",
            "https://claude.ai/login?redirect_uri=http://evil.invalid/steal",
            "https://claude.ai/login?redirect_uri=javascript:alert(1)",
            "https://claude.ai/login?redirect_uri=data:text/html,hi",
            "https://claude.ai/login?redirect_uri=//evil.invalid/x",
            "https://claude.ai/login?redirect_uri=%252F%252Fevil.invalid",
            "https://claude.ai/login?qualquer=https%3A%2F%2Fevil.invalid%2Fx",
            "https://claude.ai/login?qualquer=https%253A%252F%252Fevil.invalid%252Fx",
            "https://claude.ai/login?qualquer=//evil.invalid",
            "https://claude.ai/login?qualquer=\\\\evil.invalid",
            "https://claude.ai/login#redirect_uri=https://evil.invalid",
            "https://claude.ai/login#x=https%3A%2F%2Fevil.invalid",
            "https://claude.ai/login?next=/ok&next=/outro",
            "https://claude.ai/login?redirect_uri=%ZZ",
            "https://claude.ai/login\u{202E}evil",
            "https://claude.ai/login\u{200B}",
            "https://claude.ai/login\r\nHost: evil",
        ];
        for h in hostis {
            assert!(
                validar_url_login(h, &dom, &ret).is_err(),
                "endereço hostil foi aceito: {h:?}"
            );
        }

        // Acima de 2048 bytes
        let longa = format!("https://claude.ai/{}", "a".repeat(2050));
        assert!(validar_url_login(&longa, &dom, &ret).is_err());
    }

    /// TC10-13: entrada aleatória no analisador de URL nunca entra em pânico.
    #[test]
    fn tc10_13_entrada_aleatoria_nao_entra_em_panico() {
        let dom = lista_padrao();
        let mut estado: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..1000 {
            estado = estado.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = ((estado >> 32) % 256) as usize;
            let mut s = String::with_capacity(len + 16);
            if estado & 1 == 0 {
                s.push_str("https://claude.ai/?");
            }
            for _ in 0..len {
                estado = estado.wrapping_mul(6364136223846793005).wrapping_add(1);
                let byte = ((estado >> 40) % 128) as u8;
                s.push(byte as char);
            }
            let _ = validar_url_login(&s, &dom, &[]);
            let _ = normalizar_host_ascii(&s);
        }
    }

    #[test]
    fn antigravity_aceita_validation_url_cloud_code_assist_e_recusa_host_fora_da_lista() {
        let tab = crate::agentes::Tabela::embutida();
        let ent = tab.entrada("antigravity", "1.5.17");
        assert!(ent.is_some(), "antigravity 1.5.17 na tabela embutida");
        if let Some(ent) = ent {
            let doms = &ent.credenciais.login_dominios;
            let rets = &ent.credenciais.login_retornos;

            for url_ok in [
                "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https://developers.google.com/gemini-code-assist/auth/auth_success_gemini&sarp=1&scc=1&flowName=GlifWebSignIn&authuser",
                "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https%3A%2F%2Fdevelopers.google.com%2Fgemini-code-assist%2Fauth%2Fauth_success_gemini&sarp=1&scc=1&flowName=GlifWebSignIn&authuser",
                "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https%3A%2F%2Fcodeassist.google.com%2Fauth%2Fdone",
                "https://accounts.google.com/o/oauth2/auth?redirect_uri=https%3A%2F%2Fantigravity.google%2Fcb",
            ] {
                let res = validar_url_login(url_ok, doms, rets);
                assert!(
                    res.is_ok(),
                    "validation_url válida recusada ({url_ok}): {res:?}"
                );
                if let Ok(val) = res {
                    assert_eq!(val.host, "accounts.google.com");
                }
            }

            for (url_ruim, host_ret_esperado) in [
                (
                    "https://accounts.google.com/v3/signin/continue?continue=https%3A%2F%2Fevil.invalid%2Fx",
                    "evil.invalid",
                ),
                (
                    "https://accounts.google.com/v3/signin/continue?continue=https%3A%2F%2Fsub.developers.google.com%2Fx",
                    "sub.developers.google.com",
                ),
                (
                    "https://accounts.google.com/v3/signin/continue?continue=https%3A%2F%2Fdevelopers.google.com.evil.invalid%2Fx",
                    "developers.google.com.evil.invalid",
                ),
            ] {
                let res = validar_url_login(url_ruim, doms, rets);
                assert_eq!(
                    res,
                    Err(ErroUrlLogin {
                        host: Some("accounts.google.com".into()),
                        host_retorno: Some(host_ret_esperado.into()),
                        motivo: "retorno_fora_da_lista",
                    }),
                    "endereço hostil deveria falhar com host_retorno: {url_ruim}"
                );
            }
        }
    }
}
