#![forbid(unsafe_code)]
//! Validador fechado de endereços de login e verificação (`C10-14`, `TC10-03`, `EP12-04`),
//! envoltórios voláteis em memória (`Zeroizing`, `[REDACTED]`), mascaramento de identificação
//! e redação de detalhes de auditoria (`C10-05`, `C10-32.3`, `EP10-18`).

use std::collections::HashSet;

use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Domínio permitido na tabela de agentes (`credenciais.login_dominios` / `login_retornos`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DominioLogin {
    pub dominio: String,
    #[serde(default)]
    pub exato: bool,
}

/// URL volátil estritamente em memória (`C10-05.3`, `C10-36.3`, `EP12-04`).
/// Nunca implementa `Display` nem `Serialize`; `Debug` oculta o conteúdo; zerada no `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlVolatil(Zeroizing<String>);

impl UrlVolatil {
    pub fn nova(url: String) -> Self {
        Self(Zeroizing::new(url))
    }

    pub fn como_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for UrlVolatil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Código de login colado ou código de dispositivo estritamente em memória (`C10-36.3`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoVolatil(Zeroizing<String>);

impl SegredoVolatil {
    pub fn novo(valor: String) -> Self {
        Self(Zeroizing::new(valor))
    }

    pub fn expor(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SegredoVolatil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Resultado de um endereço aprovado por `C10-14`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlValidada {
    pub url: UrlVolatil,
    pub host: String,
}

/// Motivo fechado de recusa de endereço (sem vazar a URL completa).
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

pub const TETO_URL_BYTES: usize = 2048;
pub const TETO_CODIGO_LOGIN_BYTES: usize = 2048;
pub const TETO_CHAVE_API_BYTES: usize = 8192;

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

/// Valida código colado em `POST .../logins/{login_id}/codigo`: linha única, `1..=2048` bytes,
/// sem `\r`, `\n`, `\0`, ESC, controles ASCII nem M-73.
pub fn validar_codigo_colado(codigo: &str) -> Result<(), &'static str> {
    if codigo.is_empty() || codigo.len() > TETO_CODIGO_LOGIN_BYTES {
        return Err("comprimento_invalido");
    }
    if contem_char_proibido_m73(codigo) || codigo.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("caractere_proibido");
    }
    Ok(())
}

/// Valida apelido de conta (`1..=60` chars, sem controles/M-73 e sem forma de e-mail `*?@?*.?*`).
pub fn apelido_valido(apelido: &str) -> bool {
    let n = apelido.chars().count();
    if n == 0 || n > 60 || contem_char_proibido_m73(apelido) {
        return false;
    }
    if apelido.trim().is_empty() {
        return false;
    }
    !parece_email(apelido)
}

/// Replica exatamente o padrão SQLite `GLOB '*?@?*.?*'` (qualquer `<>=1>@<>=1>.<>=1>`, `X5`).
pub fn parece_email(s: &str) -> bool {
    for (idx, _) in s.match_indices('@') {
        if idx == 0 {
            continue;
        }
        let depois = &s[idx + 1..];
        if depois
            .match_indices('.')
            .any(|(ponto, _)| ponto > 0 && ponto + 1 < depois.len())
        {
            return true;
        }
    }
    false
}

/// Valida um endereço de login ou verificação contra `login_dominios` e `login_retornos` (`C10-14`).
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
        validar_parametros(q, dominios, retornos, &mut retornos_vistos, 0).map_err(|err| {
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
        validar_fragmento(f, dominios, retornos, &mut retornos_vistos, 0).map_err(|err| {
            ErroUrlLogin {
                host: Some(host.clone()),
                host_retorno: err.host_retorno,
                motivo: err.motivo,
            }
        })?;
    }

    Ok(UrlValidada {
        url: UrlVolatil::nova(url.to_owned()),
        host,
    })
}

/// Extrai só o nome de servidor ASCII normalizado de um endereço `https` ou hostname.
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

/// Mascara um rótulo de conta de fornecedor (`C10-05.5` / `TC10-01` / `EP10-18`, `A3` revisão R1).
/// Garante `length <= 64`, sem ponto depois do `@` (`m•••@e•••`) para jamais disparar falso vazamento
/// de e-mail na auditoria `[^ @"]+@[^ @"]+[.][a-z]{2,}`.
pub fn mascarar_identificacao(rotulo: &str) -> String {
    let limpo = rotulo.trim();
    if limpo.is_empty() || contem_char_proibido_m73(limpo) {
        return String::new();
    }
    let out = if let Some((local, dom)) = limpo.split_once('@') {
        let l_prim: String = local.chars().take(1).collect();
        let d_prim: String = dom.chars().take(1).collect();
        match (!l_prim.is_empty(), !d_prim.is_empty()) {
            (true, true) => format!("{l_prim}•••@{d_prim}•••"),
            (true, false) => format!("{l_prim}•••@•••"),
            _ => "•••@•••".to_owned(),
        }
    } else {
        let pref: String = limpo.chars().take(3).collect();
        format!("{pref}•••")
    };
    out.chars().take(64).collect()
}

/// Leo #104672: o rótulo da conta (o e-mail no fornecedor) como fica guardado em
/// `agentes_contas.identificacao`: aparado, sem caractere proibido (M-73) e com até 254
/// caracteres. Fora disso, `None`, e a coluna fica como está.
pub fn identificacao_guardavel(rotulo: &str) -> Option<&str> {
    let limpo = rotulo.trim();
    if limpo.is_empty() || limpo.chars().count() > 254 || contem_char_proibido_m73(limpo) {
        return None;
    }
    Some(limpo)
}

/// Calcula impressão estável (64 hex) da identidade da conta no fornecedor usando a chave do servidor.
pub fn impressao_identidade(chave_servidor: &[u8], provedor: &str, rotulo: &str) -> String {
    let norm = rotulo.trim().to_lowercase();
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(chave_servidor) else {
        return crate::util::sha256_hex(format!("orq-c10-id:{provedor}:{norm}").as_bytes());
    };
    mac.update(b"orq-c10-identidade-v1\0");
    mac.update(provedor.as_bytes());
    mac.update(b"\0");
    mac.update(norm.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Mascara chave de API exibindo no máximo os 4 últimos caracteres (`C5-41`, `C10-10`).
pub fn mascarar_chave_api(valor: &str) -> String {
    let chars: Vec<char> = valor.chars().collect();
    if chars.len() >= 8 {
        let ult: String = chars[chars.len() - 4..].iter().collect();
        format!("••••{ult}")
    } else {
        "••••••••".to_owned()
    }
}

/// Valida forma mínima da chave de API por provedor/variante antes de gravar no cofre (`C10-10.4`).
pub fn validar_formato_chave_api(
    provedor: &str,
    variante: &str,
    valor: &str,
) -> Result<(), &'static str> {
    if valor.is_empty() || valor.len() > TETO_CHAVE_API_BYTES {
        return Err("comprimento_invalido");
    }
    if contem_char_proibido_m73(valor) || valor.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("caractere_proibido");
    }
    match (provedor, variante) {
        ("claude", "" | "anthropic") => {
            if !valor.starts_with("sk-ant-") || valor.len() < 20 {
                return Err("prefixo_anthropic_invalido");
            }
        }
        ("codex", "" | "openai") => {
            if !valor.starts_with("sk-") || valor.len() < 20 {
                return Err("prefixo_openai_invalido");
            }
        }
        ("grok", "" | "xai") => {
            if !valor.starts_with("xai-") || valor.len() < 16 {
                return Err("prefixo_xai_invalido");
            }
        }
        ("gemini", "" | "google" | "gemini") | ("opencode", "gemini" | "google") => {
            if !valor.starts_with("AIza") || valor.len() < 20 {
                return Err("prefixo_gemini_invalido");
            }
        }
        ("opencode", _) => {
            if valor.len() < 12 {
                return Err("chave_curta_demais");
            }
        }
        // DeepSeek Harness: a chave da DeepSeek (variante `deepseek`) e a do Lyber (variante `lyber`)
        // não têm prefixo que a tabela conheça por medição; só o tamanho mínimo.
        ("deepseek", _) => {
            if valor.len() < 12 {
                return Err("chave_curta_demais");
            }
        }
        _ => {
            if valor.len() < 12 {
                return Err("chave_curta_demais");
            }
        }
    }
    Ok(())
}

/// Sanitiza texto para caber com segurança no `CHECK` de `agentes_contas_auditoria.detalhe` (`<= 400` bytes,
/// sem `://`, `@`, `bearer `, `sk-`, `eyJ`, `ya29.`, `AIza`, `xai-`, `ghp_`, `github_pat_`, `AKIA`,
/// `-----BEGIN `, `orq_at_`, `orq_rt_`, `__host-`).
pub fn redigir_detalhe_auditoria(texto: &str) -> String {
    let mut s: String = texto
        .chars()
        .filter(|c| !c.is_control() && !contem_char_proibido_m73(&c.to_string()))
        .collect();
    for padrao in [
        "://",
        "@",
        "eyJ",
        "ya29.",
        "AIza",
        "ghp_",
        "github_pat_",
        "AKIA",
        "-----BEGIN ",
    ] {
        if s.contains(padrao) {
            s = s.replace(padrao, "_");
        }
    }
    // Redação insensível a caixa para prefixos de token/cookie/chave.
    for padrao_low in ["bearer ", "orq_at_", "orq_rt_", "__host-", "sk-", "xai-"] {
        while let Some(pos) = s.to_ascii_lowercase().find(padrao_low) {
            let fim = (pos + padrao_low.len()).min(s.len());
            if s.is_char_boundary(pos) && s.is_char_boundary(fim) {
                s.replace_range(pos..fim, "[red]");
            } else {
                break;
            }
        }
    }
    while s.len() > 400 {
        s.pop();
    }
    s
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

const MAX_PROFUNDIDADE_RETORNO: u8 = 3;

/// H3: inspeciona todos os segmentos do fragmento tanto na forma bruta quanto após decodificação
/// de `%3D`/`%26`/`%3F` (impedindo bypass via `#redirect_uri%3Dhttps%3A%2F%2Fevil.invalid`).
fn validar_fragmento(
    frag: &str,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
    vistos: &mut HashSet<String>,
    profundidade: u8,
) -> Result<(), ErroParametro> {
    for parte in frag.split('?') {
        if parte.is_empty() {
            continue;
        }
        if parte.contains('=') {
            validar_parametros(parte, dominios, retornos, vistos, profundidade)?;
        } else {
            let dec1 = decodificar_porcento(parte).ok_or("fragmento_malformado")?;
            let dec2 = if dec1.contains('%') {
                decodificar_porcento(&dec1)
            } else {
                None
            };
            // Se decodificar revelou `=` (ex.: `#redirect_uri%3Dhttps%3A%2F%2Fevil.invalid`),
            // inspeciona cada sub-segmento com `validar_parametros`.
            if dec1.contains('=') {
                for sub in dec1.split('?') {
                    if sub.contains('=') {
                        validar_parametros(sub, dominios, retornos, vistos, profundidade)?;
                    }
                }
            }
            if let Some(ref d2) = dec2
                && d2.contains('=')
            {
                let mut vistos_sub = HashSet::new();
                for sub in d2.split('?') {
                    if sub.contains('=') {
                        validar_parametros(sub, dominios, retornos, &mut vistos_sub, profundidade)?;
                    }
                }
            }
            for cand in [Some(parte), Some(dec1.as_str()), dec2.as_deref()]
                .into_iter()
                .flatten()
            {
                for pedaco in cand.split('&') {
                    if parece_endereco_retorno(pedaco) {
                        if contem_char_proibido_m73(pedaco) {
                            return Err("retorno_caractere_proibido".into());
                        }
                        validar_valor_retorno(pedaco, false, dominios, retornos, profundidade)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn validar_parametros(
    trecho: &str,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
    vistos: &mut HashSet<String>,
    profundidade: u8,
) -> Result<(), ErroParametro> {
    for par in trecho.split('&') {
        if par.is_empty() {
            continue;
        }
        let (k_bruto, v_bruto, tem_igual) = match par.split_once('=') {
            Some((k, v)) => (k, v, true),
            None => (par, "", false),
        };
        let k_dec = decodificar_porcento(k_bruto).ok_or("parametro_malformado")?;
        // B3-R2 + H3: segmento sem `=` (incluindo `%3D` disfarçado ou `%` malformado com URL) é conferido.
        if !tem_igual {
            if k_dec.contains('=') {
                validar_parametros(&k_dec, dominios, retornos, vistos, profundidade)?;
                continue;
            }
            let k_val = match decodificar_porcento(&k_dec) {
                Some(d) => d,
                None if k_dec.contains("://") => return Err("parametro_malformado".into()),
                None => k_dec,
            };
            if parece_endereco_retorno(&k_val) {
                if contem_char_proibido_m73(&k_val) {
                    return Err("retorno_caractere_proibido".into());
                }
                validar_valor_retorno(&k_val, false, dominios, retornos, profundidade)?;
            }
            continue;
        }
        let k = k_dec.to_ascii_lowercase();
        let nomeado = PARAMS_RETORNO_NOMEADOS.contains(&k.as_str());
        if !nomeado && PARAMS_IDENTIFICADOR_ISENTOS.contains(&k.as_str()) {
            continue;
        }
        // H3: decodifica até duas vezes SEM silenciar o nível 1 quando o nível 2 falha por `%`/`%25`
        // (antes `decodificar_ate_duas_vezes` devolvia `None` e pulava toda validação em não-nomeados).
        let v_dec1 = decodificar_porcento(v_bruto);
        let v_dec2 = match &v_dec1 {
            Some(p) if p.contains('%') => decodificar_porcento(p),
            Some(p) => Some(p.clone()),
            None => None,
        };
        if nomeado {
            let v = v_dec2.ok_or("retorno_malformado")?;
            if contem_char_proibido_m73(&v) {
                return Err("retorno_caractere_proibido".into());
            }
            if !vistos.insert(k) {
                return Err("retorno_duplicado".into());
            }
            validar_valor_retorno(&v, true, dominios, retornos, profundidade)?;
        } else {
            // Se 1ª decodificação falhou e o valor bruto já tem cara de URL, falha fechado.
            let Some(ref p1) = v_dec1 else {
                if parece_endereco_retorno(v_bruto) {
                    return Err("retorno_malformado".into());
                }
                continue;
            };
            let candidato = v_dec2.as_deref().unwrap_or(p1.as_str());
            let parece = parece_endereco_retorno(v_bruto)
                || parece_endereco_retorno(p1)
                || parece_endereco_retorno(candidato);
            if parece {
                if contem_char_proibido_m73(p1) || contem_char_proibido_m73(candidato) {
                    return Err("retorno_caractere_proibido".into());
                }
                if !vistos.insert(k) {
                    return Err("retorno_duplicado".into());
                }
                // Valida tanto o nível mais decodificado quanto o 1º nível (se divergir).
                validar_valor_retorno(candidato, false, dominios, retornos, profundidade)?;
                if candidato != p1.as_str() && parece_endereco_retorno(p1) {
                    validar_valor_retorno(p1, false, dominios, retornos, profundidade)?;
                }
            }
        }
    }
    Ok(())
}

/// H3: detecta endereços de retorno incluindo espaços/controles à esquerda (`%20`), barras
/// invertidas/mistas (`//`, `\\`, `/\`, `\/`), `<esquema>://` e esquemas perigosos sem `://`
/// (`javascript:`, `data:`, `vbscript:`, `file:`, `blob:`, `http:`, `https:`).
fn parece_endereco_retorno(v: &str) -> bool {
    let t = v.trim_start();
    if t.starts_with("//") || t.starts_with("\\\\") || t.starts_with("/\\") || t.starts_with("\\/")
    {
        return true;
    }
    if let Some((esq, _)) = t.split_once("://") {
        return esquema_valido(esq);
    }
    if let Some((esq, resto)) = t.split_once(':')
        && !resto.is_empty()
        && matches!(
            esq.to_ascii_lowercase().as_str(),
            "http" | "https" | "javascript" | "data" | "vbscript" | "file" | "blob"
        )
    {
        return true;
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

fn validar_sufixo_aninhado(
    sufixo: &str,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
    profundidade: u8,
) -> Result<(), ErroParametro> {
    let (antes_frag, frag) = match sufixo.find('#') {
        Some(i) => (&sufixo[..i], Some(&sufixo[i + 1..])),
        None => (sufixo, None),
    };
    let query = antes_frag.find('?').map(|i| &antes_frag[i + 1..]);
    let tem_aninhado = query.is_some_and(|q| !q.is_empty()) || frag.is_some_and(|f| !f.is_empty());
    if !tem_aninhado {
        return Ok(());
    }
    if profundidade >= MAX_PROFUNDIDADE_RETORNO {
        return Err("retorno_aninhado_profundo".into());
    }
    let mut vistos_sub = HashSet::new();
    if let Some(q) = query
        && !q.is_empty()
    {
        validar_parametros(q, dominios, retornos, &mut vistos_sub, profundidade + 1)?;
    }
    if let Some(f) = frag
        && !f.is_empty()
    {
        validar_fragmento(f, dominios, retornos, &mut vistos_sub, profundidade + 1)?;
    }
    Ok(())
}

fn validar_valor_retorno(
    v: &str,
    aceita_relativo: bool,
    dominios: &[DominioLogin],
    retornos: &[DominioLogin],
    profundidade: u8,
) -> Result<(), ErroParametro> {
    if v.is_empty() || v.len() > TETO_URL_BYTES || v.chars().any(char::is_whitespace) {
        return Err("retorno_invalido".into());
    }
    if v.starts_with("//") || v.starts_with("\\\\") || v.starts_with("/\\") || v.starts_with("\\/")
    {
        return Err("retorno_relativo_protocolo".into());
    }
    if aceita_relativo && v.starts_with('/') {
        if v.starts_with("/\\") || v.contains('\\') {
            return Err("retorno_caminho_invalido".into());
        }
        // H3: valida recursivamente query/fragmento embutidos em retornos relativos
        // (ex.: `?continue=%2FCheckCookie%3Fcontinue%3Dhttps%253A%252F%252Fevil.invalid`).
        validar_sufixo_aninhado(v, dominios, retornos, profundidade)?;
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
            validar_sufixo_aninhado(sufixo, dominios, retornos, profundidade)?;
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

/// Normaliza host em ASCII minúsculo, aplicando Punycode RFC 3492 em rótulos não-ASCII.
pub fn normalizar_host_ascii(host: &str) -> Option<String> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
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
mod testes_r2 {
    use super::*;

    fn dominios_google() -> Vec<DominioLogin> {
        vec![DominioLogin {
            dominio: "accounts.google.com".to_owned(),
            exato: true,
        }]
    }

    #[test]
    fn a1_recusa_open_redirect_em_fragmento_com_interrogacao() {
        let doms = dominios_google();
        // Bypass original da R1: `?x=1` dentro do fragmento `#` não pode esconder `redirect_uri=`.
        let r1 = validar_url_login(
            "https://accounts.google.com/auth#redirect_uri=https://evil.invalid/steal?x=1",
            &doms,
            &[],
        );
        assert!(
            r1.is_err(),
            "A1: open redirect antes de `?` no fragmento deve ser recusado"
        );

        let r2 = validar_url_login(
            "https://accounts.google.com/auth#foo=1&continue=https://evil.invalid/phish?a=1",
            &doms,
            &[],
        );
        assert!(
            r2.is_err(),
            "A1: continue hostil no fragmento deve ser recusado"
        );

        let r3 = validar_url_login(
            "https://accounts.google.com/auth#https://evil.invalid/raw?x=1",
            &doms,
            &[],
        );
        assert!(
            r3.is_err(),
            "A1: URL crua hostil no fragmento deve ser recusada"
        );

        let ok = validar_url_login(
            "https://accounts.google.com/auth#state=ok&redirect_uri=https://accounts.google.com/cb?ok=1",
            &doms,
            &[],
        );
        assert!(ok.is_ok(), "URL legítima com host permitido deve passar");
    }

    #[test]
    fn b3_r2_recusa_segmento_sem_igual_com_url_hostil() {
        let doms = dominios_google();
        let r1 = validar_url_login(
            "https://accounts.google.com/auth#foo=1&https://evil.invalid/steal",
            &doms,
            &[],
        );
        assert!(
            r1.is_err(),
            "B3-R2: segmento sem '=' com URL hostil no fragmento deve ser recusado"
        );
        let r2 = validar_url_login(
            "https://accounts.google.com/auth?foo=1&https://evil.invalid/steal",
            &doms,
            &[],
        );
        assert!(
            r2.is_err(),
            "B3-R2: segmento sem '=' com URL hostil na query deve ser recusado"
        );
        let r3 = validar_url_login(
            "https://accounts.google.com/auth#foo=1&https%3A%2F%2Fevil.invalid%2Fsteal",
            &doms,
            &[],
        );
        assert!(
            r3.is_err(),
            "B3-R2: segmento sem '=' percent-encoded com URL hostil deve ser recusado"
        );
        let ok = validar_url_login(
            "https://accounts.google.com/auth#foo=1&https://accounts.google.com/ok",
            &doms,
            &[],
        );
        assert!(
            ok.is_ok(),
            "B3-R2: segmento sem '=' com host permitido deve passar"
        );
    }

    #[test]
    fn a3_mascarar_identificacao_sem_tld_apos_arroba() {
        let m1 = mascarar_identificacao("maria@empresa.com.br");
        assert_eq!(m1, "m•••@e•••");
        assert!(
            !m1.split_once('@').is_some_and(|(_, dom)| dom.contains('.')),
            "A3 / TC10-01: domínio mascarado nunca pode conter ponto: {m1}"
        );

        let m2 = mascarar_identificacao("ana@fornecedor.invalid");
        assert_eq!(m2, "a•••@f•••");
        assert!(m2.len() <= 64);

        let m3 = mascarar_identificacao("usuario_sem_arroba");
        assert_eq!(m3, "usu•••");
    }

    #[test]
    fn h3_recusa_bypasses_open_redirect_e_x5_parece_email() {
        let doms = dominios_google();
        // Query sem nome e não nomeado com `%` / `%25` que derrubava `decodificar_ate_duas_vezes` para `None`.
        for u in [
            "https://accounts.google.com/auth?foo=https://evil.invalid/%",
            "https://accounts.google.com/auth?foo=https://evil.invalid/%25",
            "https://accounts.google.com/auth?%https://evil.invalid/x",
            "https://accounts.google.com/auth?%25https://evil.invalid/x",
            "https://accounts.google.com/auth?x=%20//evil.invalid/x",
            "https://accounts.google.com/auth?x=/\\evil.invalid/x",
            "https://accounts.google.com/auth?x=javascript:alert(1)",
            "https://accounts.google.com/auth#redirect_uri%3Dhttps%3A%2F%2Fevil.invalid%2Fx",
            "https://accounts.google.com/auth?continue=%2FCheckCookie%3Fcontinue%3Dhttps%253A%252F%252Fevil.invalid%252Fsteal",
            "https://accounts.google.com/auth?continue=https%3A%2F%2Faccounts.google.com%2FCheckCookie%3Fcontinue%3Dhttps%253A%252F%252Fevil.invalid",
        ] {
            assert!(
                validar_url_login(u, &doms, &[]).is_err(),
                "H3: bypass de open redirect deveria ser recusado: {u}"
            );
        }
        // Retorno relativo encadeado apontando para domínio permitido segue aceito.
        assert!(
            validar_url_login(
                "https://accounts.google.com/auth?continue=%2FCheckCookie%3Fcontinue%3Dhttps%253A%252F%252Faccounts.google.com%252Fdone",
                &doms,
                &[],
            )
            .is_ok(),
            "H3: retorno encadeado legítimo para host permitido deve passar"
        );

        // X5: `parece_email` alinha com `GLOB '*?@?*.?*'` do SQLite mesmo quando há ponto logo após `@`.
        assert!(parece_email("a@.b.c"));
        assert!(parece_email("maria@empresa.com"));
        assert!(!parece_email("sem_arroba.com"));
        assert!(!parece_email("a@b"));
        assert!(!parece_email("@b.com"));
    }

    #[test]
    fn deepseek_chave_da_deepseek_e_do_lyber_so_pelo_tamanho() {
        for variante in ["", "deepseek", "lyber"] {
            assert!(
                validar_formato_chave_api("deepseek", variante, "chave-qualquer-123").is_ok(),
                "{variante}"
            );
            assert_eq!(
                validar_formato_chave_api("deepseek", variante, "curta"),
                Err("chave_curta_demais"),
                "{variante}"
            );
            assert_eq!(
                validar_formato_chave_api("deepseek", variante, "com espaco 123456"),
                Err("caractere_proibido"),
                "{variante}"
            );
            assert_eq!(
                validar_formato_chave_api("deepseek", variante, ""),
                Err("comprimento_invalido"),
                "{variante}"
            );
        }
    }

    #[test]
    fn opencode_v2_chave_gemini_e_url_google_ai_ultra() {
        assert!(
            validar_formato_chave_api("opencode", "gemini", "AIzaSyD1234567890abcdefghijk").is_ok()
        );
        assert!(
            validar_formato_chave_api("opencode", "google", "AIzaSyD1234567890abcdefghijk").is_ok()
        );
        assert_eq!(
            validar_formato_chave_api("opencode", "gemini", "sk-not-a-gemini-key-12345"),
            Err("prefixo_gemini_invalido")
        );
        assert!(validar_formato_chave_api("opencode", "opencode", "oc-123456789012").is_ok());
        assert!(validar_formato_chave_api("opencode", "", "oc-123456789012").is_ok());

        let (doms, rets) =
            crate::agentes_catalogo::CatalogoAgentes::global().dominios_login("opencode");
        let url_real = "https://accounts.google.com/o/oauth2/v2/auth?client_id=680186431664-n77kagmc2shlutibutg718vdv027dpl1.apps.googleusercontent.com&redirect_uri=http%3A%2F%2F127.0.0.1%3A40685%2Foauth2callback&response_type=code&scope=openid+email+profile+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgenerative-language.peruserquota&access_type=offline&code_challenge=abc&code_challenge_method=S256&state=xyz&nonce=123";
        let val =
            validar_url_login(url_real, doms, rets).expect("URL OAuth Google AI Ultra válida");
        assert_eq!(val.host, "accounts.google.com");
    }

    #[test]
    fn antigravity_aceita_validation_url_cloud_code_assist_e_recusa_host_fora_da_lista() {
        let (doms, rets) =
            crate::agentes_catalogo::CatalogoAgentes::global().dominios_login("antigravity");
        for url_ok in [
            "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https://developers.google.com/gemini-code-assist/auth/auth_success_gemini&sarp=1&scc=1&flowName=GlifWebSignIn&authuser",
            "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https%3A%2F%2Fdevelopers.google.com%2Fgemini-code-assist%2Fauth%2Fauth_success_gemini&sarp=1&scc=1&flowName=GlifWebSignIn&authuser",
            "https://accounts.google.com/v3/signin/continue?plt=TOKENFALSO&continue=https%3A%2F%2Fcodeassist.google.com%2Fauth%2Fdone",
            "https://accounts.google.com/o/oauth2/auth?redirect_uri=https%3A%2F%2Fantigravity.google%2Fcb",
        ] {
            let val = validar_url_login(url_ok, doms, rets)
                .expect("validation_url válida do Antigravity");
            assert_eq!(val.host, "accounts.google.com");
        }
        for (url_ruim, host_ret) in [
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
            let err = validar_url_login(url_ruim, doms, rets)
                .expect_err("retorno fora da lista deve falhar");
            assert_eq!(err.motivo, "retorno_fora_da_lista");
            assert_eq!(err.host.as_deref(), Some("accounts.google.com"));
            assert_eq!(err.host_retorno.as_deref(), Some(host_ret));
        }
    }
}
