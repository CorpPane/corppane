//! Exportação de diagnóstico local sem segredo (`F20`, `C8-23`..`C8-25`, `TC8-15`, `TC8-16`, `TC8-32`):
//! - Lista branca estritamente fechada de exatamente `7` arquivos internos;
//! - Passagem 1: redator unificado de segredos vivos (claro/base64/base64url/percent),
//!   padrões `C8-24.1` (PEM fechado/truncado, URIs com credenciais, headers, cookies, `ORQ-`/`CHR-`,
//!   tokens do núcleo e terceiros, JWT, browser storage JSON, pares chave=valor), truncamento de IPs (`/24`/`/48`)
//!   e neutralização `M-73`;
//! - Empacotamento PKZIP 2.0 `0600` (`<= 16 MiB` comprimido, `<= 64 MiB` descomprimido, TTL `3600 s`) via `nucleo_fundacao::zip`;
//! - Decodificador PKZIP 2.0 + RFC 1951 DEFLATE 100% puro Rust (`#![forbid(unsafe_code)]`, anti-zip-bomb);
//! - Passagem 2 independente fail-closed: reabre o `.zip` em disco, descomprime 100% das entradas,
//!   confere os `7` arquivos e `SHA-256`, varre canários/padrões e, em qualquer hit, executa `unlink`,
//!   marca `bloqueado_vazamento` em `diagnostico_exportacoes`, registra incidente em `eventos.db` e devolve `500 diagnostico.vazamento_bloqueado`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::zip::{EntradaZip, crc32, criar_zip};
use serde::{Deserialize, Serialize};

use super::antidowngrade::{RegistroAuditoriaExt, RepositorioAtualizacaoP11, mapear_erro_sqlite};
use super::{SegredoEmMemoria, comparar_tempo_constante, sha256_hex};

pub const MAX_DIAGNOSTICO_COMPRIMIDO_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DIAGNOSTICO_DESCOMPRIMIDO_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_LOGS_DIAGNOSTICO_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOGS_DIAGNOSTICO_LINHAS: usize = 2_000;
pub const TTL_DIAGNOSTICO_S: i64 = 3_600;

/// Lista branca fechada dos exatamente `7` arquivos internos do diagnóstico `F20` (`C8-23.2`).
pub const ARQUIVOS_DIAGNOSTICO_F20: [&str; 7] = [
    "resumo.json",
    "metricas_p4.json",
    "atualizacoes.json",
    "receitas_e_clis.json",
    "trocas_endereco.json",
    "logs_servicos.txt",
    "manifesto_diagnostico.json",
];

#[cfg(all(unix, target_os = "linux", target_arch = "x86_64"))]
const FLAG_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(all(unix, target_os = "linux", target_arch = "aarch64"))]
const FLAG_O_NOFOLLOW: i32 = 0x0001_0000;
#[cfg(all(unix, target_os = "macos"))]
const FLAG_O_NOFOLLOW: i32 = 0x0000_0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        target_os = "macos"
    ))
))]
const FLAG_O_NOFOLLOW: i32 = 0x0002_0000;

#[cfg(all(unix, target_os = "linux"))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0800;
#[cfg(all(unix, target_os = "macos"))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0004;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const FLAG_O_NONBLOCK: i32 = 0x0000_0800;

const MAX_BLOCOS_DEFLATE: usize = 65_536;

/// Conteúdo bruto dos `6` arquivos de entrada que serão redigidos na Passagem 1
/// (o 7º arquivo `manifesto_diagnostico.json` é gerado automaticamente pelo pipeline).
#[derive(Debug, Clone)]
pub struct EntradasDiagnosticoBruto {
    pub resumo_json: String,
    pub metricas_p4_json: String,
    pub atualizacoes_json: String,
    pub receitas_e_clis_json: String,
    pub trocas_endereco_json: String,
    pub logs_servicos_txt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaManifestoDiagnostico {
    pub sha256: String,
    pub tamanho_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestoDiagnosticoF20 {
    pub diagnostico_id: String,
    pub gerado_em: i64,
    pub arquivos: BTreeMap<String, EntradaManifestoDiagnostico>,
    pub total_redacoes_aplicadas: usize,
    pub passagem2_zero_vazamentos: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoExportacaoF20 {
    pub diagnostico_id: String,
    pub caminho_arquivo: PathBuf,
    pub caminho_rel: String,
    pub tamanho_bytes: usize,
    pub sha256_arquivo: String,
    pub total_redacoes: usize,
    pub expira_em: i64,
    pub arquivos: Vec<String>,
}

/// Resultado da Passagem 1 de redação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoRedacaoF20 {
    pub texto_redigido: String,
    pub total_redacoes: usize,
}

// =============================================================================
// Codificadores auxiliares de variantes de segredos vivos (Base64 / Base64URL / Percent)
// =============================================================================

const TABELA_B64_STD: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const TABELA_B64_URL: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn codificar_base64(dados: &[u8], tabela: &[u8; 64], padding: bool) -> String {
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < dados.len() {
        let b0 = u32::from(dados[i]);
        let b1 = if i + 1 < dados.len() {
            u32::from(dados[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < dados.len() {
            u32::from(dados[i + 2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(tabela[((n >> 18) & 0x3f) as usize] as char);
        out.push(tabela[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < dados.len() {
            out.push(tabela[((n >> 6) & 0x3f) as usize] as char);
        } else if padding {
            out.push('=');
        }
        if i + 2 < dados.len() {
            out.push(tabela[(n & 0x3f) as usize] as char);
        } else if padding {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn codificar_percent(dados: &[u8], maiusculo: bool) -> String {
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    let hex = if maiusculo { HEX_UP } else { HEX_LO };
    let mut out = String::with_capacity(dados.len() * 3);
    for &b in dados {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn expandir_variantes_segredos_vivos(segredos: &[SegredoEmMemoria]) -> Vec<String> {
    let mut conjunto: BTreeSet<String> = BTreeSet::new();
    for seg in segredos {
        let bytes = seg.como_bytes();
        if bytes.len() < 8 {
            continue;
        }
        if let Some(s) = seg.como_str() {
            conjunto.insert(s.to_owned());
        }
        conjunto.insert(codificar_base64(bytes, TABELA_B64_STD, true));
        conjunto.insert(codificar_base64(bytes, TABELA_B64_STD, false));
        conjunto.insert(codificar_base64(bytes, TABELA_B64_URL, false));
        let pct_up = codificar_percent(bytes, true);
        let pct_lo = codificar_percent(bytes, false);
        conjunto.insert(pct_up);
        conjunto.insert(pct_lo);
    }
    let mut lista: Vec<String> = conjunto.into_iter().filter(|s| s.len() >= 8).collect();
    // Substitui variantes maiores primeiro para evitar redação parcial.
    lista.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    lista
}

// =============================================================================
// Passagem 1 — Redator unificado de segredos, IPs e M-73 (`C8-24.1`)
// =============================================================================

fn neutralizar_m73(entrada: &str) -> (String, usize) {
    let mut out = String::with_capacity(entrada.len());
    let mut count = 0usize;
    for ch in entrada.chars() {
        let cp = ch as u32;
        let proibido = matches!(
            cp,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        ) || matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF)
            || (0xE0000..=0xE007F).contains(&cp)
            || ((cp < 0x20) && !matches!(ch, '\t' | '\n' | '\r'))
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp);
        if proibido {
            count += 1;
        } else {
            out.push(ch);
        }
    }
    (out, count)
}

fn encontrar_aspa_nao_escapada(slice: &str, aspa: u8, parar_em_quebra: bool) -> Option<usize> {
    let b = slice.as_bytes();
    let mut idx = 0usize;
    while idx < b.len() {
        if parar_em_quebra && (b[idx] == b'\n' || b[idx] == b'\r') {
            return Some(idx);
        }
        if b[idx] == aspa {
            let mut barras = 0usize;
            let mut k = idx;
            while k > 0 && b[k - 1] == b'\\' {
                barras += 1;
                k -= 1;
            }
            if barras.is_multiple_of(2) {
                return Some(idx);
            }
        }
        idx += 1;
    }
    None
}

fn encontrar_aspa_json_nao_escapada(slice: &str) -> Option<usize> {
    encontrar_aspa_nao_escapada(slice, b'"', false)
}

fn eh_marcador_redigido_exato(s: &str) -> bool {
    if let Some(resto) = s.strip_prefix("[SEGREDO_REDIGIDO:")
        && let Some(tag) = resto.strip_suffix(']')
    {
        !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
    } else {
        false
    }
}

fn precedido_por_aspa_json_na_linha(texto: &str, ini: usize) -> bool {
    let linha_ini = texto[..ini].rfind('\n').map(|p| p + 1).unwrap_or(0);
    let prefixo = &texto[linha_ini..ini];
    let mut aspas_nao_escapadas = 0usize;
    let b = prefixo.as_bytes();
    for (idx, &ch) in b.iter().enumerate() {
        if ch == b'"' {
            let mut barras = 0usize;
            let mut k = idx;
            while k > 0 && b[k - 1] == b'\\' {
                barras += 1;
                k -= 1;
            }
            if barras.is_multiple_of(2) {
                aspas_nao_escapadas += 1;
            }
        }
    }
    !aspas_nao_escapadas.is_multiple_of(2)
}

fn redigir_blocos_pem(texto: &str) -> (String, usize) {
    let mut out = String::with_capacity(texto.len());
    let mut count = 0usize;
    let upper = texto.to_ascii_uppercase();
    let mut i = 0usize;

    while i < texto.len() {
        if let Some(rel) = upper[i..].find("-----BEGIN ") {
            let ini = i + rel;
            out.push_str(&texto[i..ini]);
            let apos_begin = ini + 11;
            if let Some(fim_linha_cab) = upper[apos_begin..].find("-----") {
                let pos_apos_cab = apos_begin + fim_linha_cab + 5;
                if let Some(end_rel) = upper[pos_apos_cab..].find("-----END ") {
                    let end_ini = pos_apos_cab + end_rel;
                    let apos_end = end_ini + 9;
                    let fim_total = if let Some(fe) = upper[apos_end..].find("-----") {
                        apos_end + fe + 5
                    } else {
                        texto.len()
                    };
                    out.push_str("[SEGREDO_REDIGIDO:PEM]");
                    count += 1;
                    i = fim_total;
                    continue;
                }
                // PEM truncado/criptografado sem `-----END `: redige até fechamento de aspa JSON não-escapada
                // (se iniciado dentro de string JSON) ou EOF, jamais parando em `\n\n` (`#2`).
                let fim_trunc = if precedido_por_aspa_json_na_linha(texto, ini) {
                    encontrar_aspa_json_nao_escapada(&texto[pos_apos_cab..])
                        .map(|p| pos_apos_cab + p)
                        .unwrap_or(texto.len())
                } else {
                    texto.len()
                };
                out.push_str("[SEGREDO_REDIGIDO:PEM]");
                count += 1;
                i = fim_trunc;
                continue;
            }
            // Fallback seguro caso tenha `-----BEGIN ` sem fechamento: redige até aspa JSON ou EOF
            let fim = if precedido_por_aspa_json_na_linha(texto, ini) {
                encontrar_aspa_json_nao_escapada(&texto[apos_begin..])
                    .map(|p| apos_begin + p)
                    .unwrap_or(texto.len())
            } else {
                texto.len()
            };
            out.push_str("[SEGREDO_REDIGIDO:PEM]");
            count += 1;
            i = fim;
        } else {
            out.push_str(&texto[i..]);
            break;
        }
    }
    (out, count)
}

fn eh_delim_token(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'&'
        )
}

fn redigir_uris_com_credenciais(texto: &str) -> (String, usize) {
    let mut out = String::with_capacity(texto.len());
    let mut count = 0usize;
    let bytes = texto.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some(rel) = texto[i..].find("://") {
            let pos_sep = i + rel;
            let apos_sep = pos_sep + 3;
            // Encontra fim do trecho de autoridade (até '/', espaço, aspas, quebra de linha ou fim)
            let mut fim_auth = apos_sep;
            while fim_auth < bytes.len()
                && !matches!(
                    bytes[fim_auth],
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b',' | b';' | b')'
                )
                && !bytes[fim_auth].is_ascii_whitespace()
            {
                fim_auth += 1;
            }
            let autoridade = &texto[apos_sep..fim_auth];
            if let Some(at_rel) = autoridade.rfind('@') {
                let userinfo = &autoridade[..at_rel];
                if userinfo.contains(':') && !userinfo.contains("[SEGREDO_REDIGIDO:") {
                    out.push_str(&texto[i..apos_sep]);
                    out.push_str("[SEGREDO_REDIGIDO:CRED_URL]");
                    out.push_str(&texto[apos_sep + at_rel..fim_auth]);
                    count += 1;
                    i = fim_auth;
                    continue;
                }
            }
            out.push_str(&texto[i..apos_sep]);
            i = apos_sep;
        } else {
            out.push_str(&texto[i..]);
            break;
        }
    }
    (out, count)
}

fn redigir_cabecalhos_http(texto: &str) -> (String, usize) {
    let mut linhas_out = Vec::new();
    let mut count = 0usize;

    for linha in texto.split_inclusive('\n') {
        let (conteudo, terminador) = if let Some(s) = linha.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = linha.strip_suffix('\n') {
            (s, "\n")
        } else {
            (linha, "")
        };

        let mut atual = conteudo.to_owned();

        // 1. Itera sobre TODAS as ocorrências de `Authorization: Bearer|Basic|DPoP <valor>` na linha (`#2`).
        let mut cursor_auth = 0usize;
        while cursor_auth < atual.len() {
            let low = atual.to_ascii_lowercase();
            let Some(rel) = low[cursor_auth..].find("authorization:") else {
                break;
            };
            let pos = cursor_auth + rel;
            let apos = pos + "authorization:".len();
            let trim_offset = atual[apos..].len() - atual[apos..].trim_start().len();
            let val_ini = apos + trim_offset;
            let resto = &atual[val_ini..];
            let resto_low = resto.to_ascii_lowercase();
            let esquema_len = if resto_low.starts_with("bearer ") {
                Some(7)
            } else if resto_low.starts_with("basic ") {
                Some(6)
            } else if resto_low.starts_with("dpop ") {
                Some(5)
            } else {
                None
            };
            if let Some(elen) = esquema_len
                && !resto.starts_with("[SEGREDO_REDIGIDO:")
            {
                let mut fim = val_ini + elen;
                let ab = atual.as_bytes();
                while fim < ab.len() && ab[fim] == b' ' {
                    fim += 1;
                }
                while fim < ab.len() && !eh_delim_token(ab[fim]) {
                    fim += 1;
                }
                let marcador = " [SEGREDO_REDIGIDO:AUTH_HEADER]";
                let mut novo = String::with_capacity(atual.len());
                novo.push_str(&atual[..apos]);
                novo.push_str(marcador);
                novo.push_str(&atual[fim..]);
                atual = novo;
                count += 1;
                cursor_auth = apos + marcador.len();
            } else {
                cursor_auth = apos;
            }
        }

        // 2. Itera sobre TODAS as ocorrências de `Set-Cookie:`, `Cookie:` e `x-nucleo-identidade:` na linha (`#2`).
        let mut cursor_cab = 0usize;
        while cursor_cab < atual.len() {
            let low2 = atual.to_ascii_lowercase();
            let proximo = ["set-cookie:", "cookie:", "x-nucleo-identidade:"]
                .into_iter()
                .filter_map(|cab| {
                    let mut busca = cursor_cab;
                    while busca < low2.len() {
                        let rel = low2[busca..].find(cab)?;
                        let pos = busca + rel;
                        let antes_ok = pos == 0
                            || (!atual.as_bytes()[pos - 1].is_ascii_alphanumeric()
                                && atual.as_bytes()[pos - 1] != b'-'
                                && atual.as_bytes()[pos - 1] != b'_');
                        if antes_ok {
                            return Some((pos, cab));
                        }
                        busca = pos + cab.len();
                    }
                    None
                })
                .min_by_key(|(pos, _)| *pos);

            let Some((pos, cab)) = proximo else {
                break;
            };
            let apos = pos + cab.len();
            let trim_off = atual[apos..].len() - atual[apos..].trim_start().len();
            let val_ini = apos + trim_off;
            let resto = &atual[val_ini..];
            if !resto.is_empty() && !resto.starts_with("[SEGREDO_REDIGIDO:") {
                let fim = if cab == "x-nucleo-identidade:" {
                    let mut f = val_ini;
                    let ab = atual.as_bytes();
                    while f < ab.len() && !eh_delim_token(ab[f]) {
                        f += 1;
                    }
                    f
                } else {
                    // Para Cookie / Set-Cookie, para na aspa não-escapada (se em JSON) ou fim da linha
                    encontrar_aspa_json_nao_escapada(resto)
                        .map(|p| val_ini + p)
                        .unwrap_or(atual.len())
                };
                let tag = if cab == "x-nucleo-identidade:" {
                    "IDENTIDADE"
                } else {
                    "COOKIE"
                };
                let marcador = format!(" [SEGREDO_REDIGIDO:{tag}]");
                let mut novo = String::with_capacity(atual.len());
                novo.push_str(&atual[..apos]);
                novo.push_str(&marcador);
                novo.push_str(&atual[fim..]);
                atual = novo;
                count += 1;
                cursor_cab = apos + marcador.len();
            } else {
                cursor_cab = apos;
            }
        }

        linhas_out.push(format!("{atual}{terminador}"));
    }

    (linhas_out.concat(), count)
}

fn eh_alfanum_maiusculo_pareamento(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn redigir_tokens_e_codigos(texto: &str) -> (String, usize) {
    let mut out = String::with_capacity(texto.len());
    let mut count = 0usize;
    let bytes = texto.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // 1. Códigos ORQ-XXXX-XXXX (somente maiúsculo, preservando orq-aviso/orq-cron/orq-servico)
        if i + 13 <= len
            && &bytes[i..i + 4] == b"ORQ-"
            && bytes[i + 8] == b'-'
            && bytes[i + 4..i + 8]
                .iter()
                .all(|&b| eh_alfanum_maiusculo_pareamento(b))
            && bytes[i + 9..i + 13]
                .iter()
                .all(|&b| eh_alfanum_maiusculo_pareamento(b))
        {
            out.push_str("[SEGREDO_REDIGIDO:CODIGO_ORQ]");
            count += 1;
            i += 13;
            continue;
        }

        // 2. Códigos CHR-XXXX-XXXX (case-insensitive)
        if i + 13 <= len
            && bytes[i..i + 4].eq_ignore_ascii_case(b"CHR-")
            && bytes[i + 8] == b'-'
            && bytes[i + 4..i + 8]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric())
            && bytes[i + 9..i + 13]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric())
        {
            out.push_str("[SEGREDO_REDIGIDO:CODIGO_CHR]");
            count += 1;
            i += 13;
            continue;
        }

        // 3. __Host-<nome>=<valor>
        if i + 7 <= len && bytes[i..i + 7].eq_ignore_ascii_case(b"__host-") {
            let mut j = i + 7;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j < len && bytes[j] == b'=' {
                j += 1;
                while j < len && !eh_delim_token(bytes[j]) {
                    j += 1;
                }
                out.push_str("[SEGREDO_REDIGIDO:COOKIE_HOST]");
                count += 1;
                i = j;
                continue;
            }
        }

        // 4. orqchrome:<16+ hex>
        if i + 10 <= len && bytes[i..i + 10].eq_ignore_ascii_case(b"orqchrome:") {
            let mut j = i + 10;
            while j < len && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j >= i + 26 {
                out.push_str("[SEGREDO_REDIGIDO:TOKEN_CHROME]");
                count += 1;
                i = j;
                continue;
            }
        }

        // 5. Prefixos de tokens do núcleo (`orq_at_`, `orq_rt_`, `mst_`, `bb_`, `bu_`)
        let prefixo_nucleo = [
            (b"orq_at_" as &[u8], 1usize),
            (b"orq_rt_", 1),
            (b"mst_", 1),
            (b"bb_", 1),
            (b"bu_", 1),
        ]
        .into_iter()
        .find(|(p, _)| {
            let antes_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            antes_ok && i + p.len() <= len && bytes[i..i + p.len()].eq_ignore_ascii_case(p)
        });
        if let Some((pref, min_corpo)) = prefixo_nucleo {
            let mut j = i + pref.len();
            while j < len && !eh_delim_token(bytes[j]) {
                j += 1;
            }
            if j >= i + pref.len() + min_corpo {
                out.push_str("[SEGREDO_REDIGIDO:TOKEN_NUCLEO]");
                count += 1;
                i = j;
                continue;
            }
        }

        // 6. Chaves de terceiros (Anthropic, Stripe, OpenAI, GitHub, Google, Slack, AWS — `#6` / `R2-B`)
        // Alinhado com a Passagem 2 (`contem_com_fronteira_ident`): prefixos inequívocos aceitam `'-'` antes
        // (`token-ghp_...`, `bot-xoxb-...`, `google-AIza...`, `aws-AKIA...`, `stripe-sk_live_...`);
        // somente o prefixo genérico `sk-` exige ausência de `'-'` imediatamente antes (evita `task-sk-...`).
        let antes_ident_ok =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let antes_sem_hifen = i == 0 || bytes[i - 1] != b'-';
        if antes_ident_ok {
            let casou_chave = [
                (b"sk-ant-" as &[u8], 16usize, "CHAVE_API", false),
                (b"sk_live_", 12, "CHAVE_API", false),
                (b"sk_test_", 12, "CHAVE_API", false),
                (b"rk_live_", 12, "CHAVE_API", false),
                (b"sk-", 16, "CHAVE_API", true),
                (b"github_pat_", 20, "CHAVE_PROVEDOR", false),
                (b"ghp_", 20, "CHAVE_PROVEDOR", false),
                (b"gho_", 20, "CHAVE_PROVEDOR", false),
                (b"ghu_", 20, "CHAVE_PROVEDOR", false),
                (b"ghs_", 20, "CHAVE_PROVEDOR", false),
                (b"ghr_", 20, "CHAVE_PROVEDOR", false),
                (b"AIza", 20, "CHAVE_PROVEDOR", false),
                (b"xoxb-", 12, "CHAVE_PROVEDOR", false),
                (b"xoxp-", 12, "CHAVE_PROVEDOR", false),
                (b"xoxa-", 12, "CHAVE_PROVEDOR", false),
                (b"xoxr-", 12, "CHAVE_PROVEDOR", false),
                (b"xoxs-", 12, "CHAVE_PROVEDOR", false),
                (b"AKIA", 16, "CHAVE_PROVEDOR", false),
            ]
            .into_iter()
            .find(|(p, _, _, exige_sem_hifen)| {
                (!exige_sem_hifen || antes_sem_hifen)
                    && i + p.len() <= len
                    && &bytes[i..i + p.len()] == *p
            });

            if let Some((pref, min_rest, tag, _)) = casou_chave {
                let mut j = i + pref.len();
                while j < len
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                if j >= i + pref.len() + min_rest {
                    out.push_str(&format!("[SEGREDO_REDIGIDO:{tag}]"));
                    count += 1;
                    i = j;
                    continue;
                }
            }
        }

        // 7. JWT (`eyJ[A-Za-z0-9_-]{10,}.[A-Za-z0-9_-]{10,}.[A-Za-z0-9_-]{10,}`)
        if i + 3 <= len && &bytes[i..i + 3] == b"eyJ" {
            let mut j = i;
            while j < len
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'_'
                    || bytes[j] == b'-'
                    || bytes[j] == b'.')
            {
                j += 1;
            }
            let cand = &texto[i..j];
            let partes: Vec<&str> = cand.split('.').collect();
            if partes.len() == 3
                && partes[0].len() >= 10
                && partes[1].len() >= 10
                && partes[2].len() >= 10
            {
                out.push_str("[SEGREDO_REDIGIDO:JWT]");
                count += 1;
                i = j;
                continue;
            }
        }

        let ch = texto[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

fn redigir_chaves_json_navegador(texto: &str) -> (String, usize) {
    let mut count = 0usize;
    let Ok(mut valor) = serde_json::from_str::<serde_json::Value>(texto) else {
        return (texto.to_owned(), 0);
    };
    fn visitar(v: &mut serde_json::Value, count: &mut usize) {
        match v {
            serde_json::Value::Object(mapa) => {
                for (k, val) in mapa.iter_mut() {
                    let kl = k.to_ascii_lowercase();
                    if matches!(
                        kl.as_str(),
                        "cookies" | "cookie" | "storage" | "localstorage" | "sessionstorage"
                    ) {
                        let ja_redigido = val.as_str().is_some_and(eh_marcador_redigido_exato);
                        if !ja_redigido {
                            *val = serde_json::Value::String(
                                "[SEGREDO_REDIGIDO:BROWSER_STORAGE]".to_owned(),
                            );
                            *count += 1;
                            continue;
                        }
                    }
                    visitar(val, count);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter_mut() {
                    visitar(item, count);
                }
            }
            _ => {}
        }
    }
    visitar(&mut valor, &mut count);
    if count == 0 {
        return (texto.to_owned(), 0);
    }
    match serde_json::to_string_pretty(&valor) {
        Ok(s) => (s, count),
        Err(_) => (texto.to_owned(), 0),
    }
}

const NOMES_CHAVES_SENSIVEIS: &[&str] = &[
    "password",
    "passwd",
    "pgpassword",
    "passphrase",
    "mysql_pwd",
    "senha",
    "secret",
    "token",
    "authorization",
    "set-cookie",
    "x-nucleo-identidade",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "private-key",
    "client_secret",
    "client-secret",
    "access_key",
    "access-key",
    "cookie",
    "cookies",
    "localstorage",
    "sessionstorage",
];

fn chave_eh_sensivel(chave_bruta: &str) -> bool {
    let low = chave_bruta.to_ascii_lowercase();
    if NOMES_CHAVES_SENSIVEIS.contains(&low.as_str()) {
        return true;
    }
    // Chaves compostas com sufixo/segmento sensível (ex.: db_password, ssh_passphrase, pgpassword, auth_token, x-api-key)
    for seg in low.split(['_', '-']) {
        if matches!(
            seg,
            "password" | "passwd" | "passphrase" | "senha" | "secret" | "token"
        ) || seg.ends_with("password")
            || seg.ends_with("passwd")
        {
            return true;
        }
    }
    low.ends_with("api_key")
        || low.ends_with("api-key")
        || low.ends_with("private_key")
        || low.ends_with("private-key")
        || low.ends_with("access_key")
        || low.ends_with("access-key")
}

fn redigir_pares_chave_valor(texto: &str) -> (String, usize) {
    let mut out = String::with_capacity(texto.len());
    let mut count = 0usize;
    let bytes = texto.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let ini_k = i;
            let mut fim_k = i;
            while fim_k < len
                && (bytes[fim_k].is_ascii_alphanumeric()
                    || bytes[fim_k] == b'_'
                    || bytes[fim_k] == b'-')
            {
                fim_k += 1;
            }
            let chave = &texto[ini_k..fim_k];
            let mut j = fim_k;
            // Opcionalmente fecha aspa se for chave JSON `"password": "valor"`
            let chave_com_aspa = j < len && (bytes[j] == b'"' || bytes[j] == b'\'');
            if chave_com_aspa {
                j += 1;
            }
            while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j < len && (bytes[j] == b'=' || bytes[j] == b':') && chave_eh_sensivel(chave) {
                let sep_pos = j;
                j += 1;
                while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < len {
                    let abriu_aspa = if bytes[j] == b'"' || bytes[j] == b'\'' {
                        let q = bytes[j];
                        j += 1;
                        Some(q)
                    } else {
                        None
                    };
                    let val_ini = j;
                    let val_fim = if let Some(q) = abriu_aspa {
                        // Avança até aspa de fechamento precedida por número par de `\` ou quebra de linha (`R2-A`).
                        encontrar_aspa_nao_escapada(&texto[val_ini..], q, true)
                            .map(|rel| val_ini + rel)
                            .unwrap_or(len)
                    } else {
                        while j < len && !eh_delim_token(bytes[j]) {
                            j += 1;
                        }
                        // Se o valor sem aspas começou com `[SEGREDO_REDIGIDO:` e parou no `']'` de fechamento,
                        // inclui o `']'` (e qualquer resíduo colado após ele) para validar marcador exato.
                        if texto[val_ini..j].starts_with("[SEGREDO_REDIGIDO:")
                            && j < len
                            && bytes[j] == b']'
                        {
                            j += 1;
                            while j < len && !eh_delim_token(bytes[j]) {
                                j += 1;
                            }
                        }
                        j
                    };
                    let valor = &texto[val_ini..val_fim];
                    let ignorar_valor = valor.is_empty()
                        || eh_marcador_redigido_exato(valor)
                        || matches!(valor, "null" | "true" | "false" | "0" | "1");
                    if !ignorar_valor {
                        out.push_str(&texto[ini_k..=sep_pos]);
                        out.push_str(&texto[sep_pos + 1..val_ini]);
                        out.push_str("[SEGREDO_REDIGIDO:KV]");
                        if let Some(q) = abriu_aspa
                            && val_fim < len
                            && bytes[val_fim] == q
                        {
                            out.push(q as char);
                            i = val_fim + 1;
                        } else {
                            i = val_fim;
                        }
                        count += 1;
                        continue;
                    }
                }
            }
            out.push_str(chave);
            i = fim_k;
            continue;
        }
        let ch = texto[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

fn truncar_ips_no_texto(texto: &str) -> (String, usize) {
    let mut out = String::with_capacity(texto.len());
    let mut count = 0usize;
    let bytes = texto.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // 1. IPv4-mapped IPv6 explícito `::ffff:a.b.c.d` (`#6`)
        let antes_v6_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'.'
                || bytes[i - 1] == b':');
        if antes_v6_ok
            && i + 7 < len
            && bytes[i..i + 7].eq_ignore_ascii_case(b"::ffff:")
            && bytes[i + 7].is_ascii_digit()
        {
            let mut j = i + 7;
            while j < len && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let v4_str = &texto[i + 7..j];
            if v4_str.matches('.').count() == 3
                && let Ok(v4) = v4_str.parse::<Ipv4Addr>()
            {
                let ja_prefixo = texto[j..].starts_with("/120") && v4_str.ends_with(".0");
                if ja_prefixo {
                    out.push_str(&texto[i..j]);
                } else {
                    let [a, b, c, _] = v4.octets();
                    out.push_str(&format!("::ffff:{a}.{b}.{c}.0/120"));
                    count += 1;
                }
                i = j;
                continue;
            }
        }

        // 2. IPv6 completo (>= 3 `:`, opcionalmente com IPv4 embutido como `0:0:0:0:0:ffff:a.b.c.d`)
        if antes_v6_ok && bytes[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < len && (bytes[j].is_ascii_hexdigit() || bytes[j] == b':' || bytes[j] == b'.')
            {
                j += 1;
            }
            let tok = &texto[i..j];
            if tok.matches(':').count() >= 3
                && let Ok(v6) = tok.parse::<Ipv6Addr>()
            {
                let ja_prefixo_48 = texto[j..].starts_with("/48") && tok.ends_with("::");
                let ja_prefixo_120 = texto[j..].starts_with("/120") && tok.ends_with(".0");
                if ja_prefixo_48 || ja_prefixo_120 {
                    out.push_str(&texto[i..j]);
                } else {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        let [a, b, c, _] = v4.octets();
                        out.push_str(&format!("::ffff:{a}.{b}.{c}.0/120"));
                    } else {
                        let s = v6.segments();
                        out.push_str(&format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]));
                    }
                    count += 1;
                }
                i = j;
                continue;
            }
        }

        // 3. IPv4 exato (inclusive precedido por `:` como `host:203.0.113.42` e seguido por `:porta` `#6`)
        let antes_v4_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.');
        if antes_v4_ok && bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < len && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let tok = &texto[i..j];
            if tok.matches('.').count() == 3 {
                let ja_prefixo = texto[j..].starts_with("/24") && tok.ends_with(".0");
                if !ja_prefixo && let Ok(v4) = tok.parse::<Ipv4Addr>() {
                    let [a, b, c, _] = v4.octets();
                    out.push_str(&format!("{a}.{b}.{c}.0/24"));
                    count += 1;
                    i = j;
                    continue;
                }
            }
            out.push_str(tok);
            i = j;
            continue;
        }

        let ch = texto[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

/// Executa a **Passagem 1** do redator unificado `F20` (`C8-24.1`) sobre um documento textual/JSON.
pub fn redigir_conteudo_f20(
    texto: &str,
    segredos_vivos: &[SegredoEmMemoria],
) -> ResultadoRedacaoF20 {
    let mut total = 0usize;
    let (mut atual, c_m73) = neutralizar_m73(texto);
    total += c_m73;

    // 1. Segredos vivos em todas as 6 representações (claro, b64 std/nopad, b64url, percent upper/lower)
    for variante in expandir_variantes_segredos_vivos(segredos_vivos) {
        if atual.contains(&variante) {
            let ocorrencias = atual.matches(&variante).count();
            atual = atual.replace(&variante, "[SEGREDO_REDIGIDO:SEGREDO_VIVO]");
            total += ocorrencias;
        }
    }

    // 2. PEM (fechado e truncado)
    let (s, c) = redigir_blocos_pem(&atual);
    atual = s;
    total += c;

    // 3. URIs com credenciais (incl. `redis://:senha@host`)
    let (s, c) = redigir_uris_com_credenciais(&atual);
    atual = s;
    total += c;

    // 4. Cabeçalhos HTTP (`Authorization`, `Cookie`, `Set-Cookie`, `x-nucleo-identidade`)
    let (s, c) = redigir_cabecalhos_http(&atual);
    atual = s;
    total += c;

    // 5. Códigos `ORQ-`/`CHR-`, `__Host-`, `orqchrome:`, tokens do núcleo, chaves de terceiros e JWT
    let (s, c) = redigir_tokens_e_codigos(&atual);
    atual = s;
    total += c;

    // 6. Chaves JSON de armazenamento de navegador (`cookies`, `cookie`, `storage`, `localstorage`, `sessionstorage`)
    let (s, c) = redigir_chaves_json_navegador(&atual);
    atual = s;
    total += c;

    // 7. Pares `chave=valor` / `chave:valor`
    let (s, c) = redigir_pares_chave_valor(&atual);
    atual = s;
    total += c;

    // 8. Truncamento de IPs (`/24` e `/48`)
    let (s, c) = truncar_ips_no_texto(&atual);
    atual = s;
    total += c;

    ResultadoRedacaoF20 {
        texto_redigido: atual,
        total_redacoes: total,
    }
}

/// Trunca os logs já redigidos preservando as últimas `2.000` linhas e `<= 4 MiB` (`C8-23.2.6`).
pub fn truncar_logs_cauda_recente(logs_redigidos: &str) -> String {
    let linhas: Vec<&str> = logs_redigidos.lines().collect();
    let inicio = linhas.len().saturating_sub(MAX_LOGS_DIAGNOSTICO_LINHAS);
    let mut cauda = linhas[inicio..].join("\n");
    if cauda.len() > MAX_LOGS_DIAGNOSTICO_BYTES {
        let mut corte = cauda.len() - MAX_LOGS_DIAGNOSTICO_BYTES;
        while corte < cauda.len() && !cauda.is_char_boundary(corte) {
            corte += 1;
        }
        cauda = cauda[corte..].to_owned();
    }
    cauda
}

// =============================================================================
// Passagem 2 — Verificador independente fail-closed (`C8-24.2`)
// =============================================================================

fn contem_com_fronteira_ident(texto: &str, marcador: &str, case_insensitive: bool) -> bool {
    let base = if case_insensitive {
        texto.to_ascii_lowercase()
    } else {
        texto.to_owned()
    };
    let alvo = if case_insensitive {
        marcador.to_ascii_lowercase()
    } else {
        marcador.to_owned()
    };
    let bytes = base.as_bytes();
    let mut inicio = 0usize;
    while inicio < base.len() {
        let Some(rel) = base[inicio..].find(&alvo) else {
            break;
        };
        let pos = inicio + rel;
        let antes_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if antes_ok {
            return true;
        }
        inicio = pos + alvo.len();
    }
    false
}

/// Detecta qualquer sobrevivente de segredo vivo ou padrão proibido em um texto descomprimido.
/// Retorna a lista de achados (vazia = aprovado com 0 vazamentos).
pub fn detectar_vazamentos_passagem2(
    texto: &str,
    segredos_vivos: &[SegredoEmMemoria],
) -> Vec<String> {
    let mut achados = Vec::new();
    for variante in expandir_variantes_segredos_vivos(segredos_vivos) {
        if texto.contains(&variante) {
            achados.push("segredo_vivo_sobrevivente".to_owned());
            break;
        }
    }

    let upper = texto.to_ascii_uppercase();
    if upper.contains("-----BEGIN ") {
        achados.push("bloco_pem_sobrevivente".to_owned());
    }
    let low = texto.to_ascii_lowercase();
    for marcador in ["orqchrome:", "__host-"] {
        if low.contains(marcador) {
            achados.push(format!("prefixo_token_sobrevivente:{marcador}"));
        }
    }
    // Alinhado com a fronteira de token da Passagem 1 (evita falso positivo em `github_bu_sync` / `web_bb_cache`, `#6`).
    for marcador in ["orq_at_", "orq_rt_", "mst_", "bb_", "bu_"] {
        if contem_com_fronteira_ident(texto, marcador, true) {
            achados.push(format!("prefixo_token_sobrevivente:{marcador}"));
        }
    }
    for marcador in [
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AKIA",
    ] {
        if contem_com_fronteira_ident(texto, marcador, false) {
            achados.push(format!("chave_provedor_sobrevivente:{marcador}"));
        }
    }

    // Reexecuta detecção estrutural independente (URI com credenciais, headers, ORQ/CHR, JWT, KV, browser storage)
    let (_, c_uri) = redigir_uris_com_credenciais(texto);
    if c_uri > 0 {
        achados.push("uri_credencial_sobrevivente".to_owned());
    }
    let (_, c_hdr) = redigir_cabecalhos_http(texto);
    if c_hdr > 0 {
        achados.push("header_http_sobrevivente".to_owned());
    }
    let (_, c_tok) = redigir_tokens_e_codigos(texto);
    if c_tok > 0 {
        achados.push("codigo_ou_jwt_sobrevivente".to_owned());
    }
    let (_, c_nav) = redigir_chaves_json_navegador(texto);
    if c_nav > 0 {
        achados.push("browser_storage_json_sobrevivente".to_owned());
    }
    let (_, c_kv) = redigir_pares_chave_valor(texto);
    if c_kv > 0 {
        achados.push("par_kv_sensivel_sobrevivente".to_owned());
    }

    achados
}

// =============================================================================
// Decodificador PKZIP 2.0 + RFC 1951 DEFLATE puro Rust (zero deps novas, zero unsafe)
// =============================================================================

struct LeitorBits<'a> {
    dados: &'a [u8],
    pos_byte: usize,
    buf_bits: u32,
    qtd_bits: u8,
}

impl<'a> LeitorBits<'a> {
    fn novo(dados: &'a [u8]) -> Self {
        Self {
            dados,
            pos_byte: 0,
            buf_bits: 0,
            qtd_bits: 0,
        }
    }

    fn ler_bits(&mut self, n: u8) -> Result<u32, Recusa> {
        while self.qtd_bits < n {
            if self.pos_byte >= self.dados.len() {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: fim inesperado do fluxo DEFLATE",
                ));
            }
            self.buf_bits |= u32::from(self.dados[self.pos_byte]) << self.qtd_bits;
            self.pos_byte += 1;
            self.qtd_bits += 8;
        }
        let mascara = if n == 0 { 0 } else { (1u32 << n) - 1 };
        let val = self.buf_bits & mascara;
        self.buf_bits >>= n;
        self.qtd_bits -= n;
        Ok(val)
    }

    fn alinhar_byte(&mut self) {
        let descarte = self.qtd_bits % 8;
        self.buf_bits >>= descarte;
        self.qtd_bits -= descarte;
    }

    fn ler_u16_le_alinhado(&mut self) -> Result<u16, Recusa> {
        let lo = self.ler_bits(8)? as u16;
        let hi = self.ler_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn ler_bytes_alinhados(&mut self, n: usize, destino: &mut Vec<u8>) -> Result<(), Recusa> {
        for _ in 0..n {
            let b = self.ler_bits(8)? as u8;
            destino.push(b);
        }
        Ok(())
    }
}

const MAX_BITS_HUFFMAN: usize = 15;

struct TabelaHuffman {
    contagens: [u16; MAX_BITS_HUFFMAN + 1],
    simbolos: Vec<u16>,
}

impl TabelaHuffman {
    fn construir(comprimentos: &[u8]) -> Result<Self, Recusa> {
        let mut contagens = [0u16; MAX_BITS_HUFFMAN + 1];
        for &len in comprimentos {
            let l = usize::from(len);
            if l > MAX_BITS_HUFFMAN {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: comprimento Huffman > 15",
                ));
            }
            contagens[l] = contagens[l].saturating_add(1);
        }

        // Validação da desigualdade de Kraft (`left >= 0`, rejeitando árvores super-inscritas, `#3`).
        let mut left: i32 = 1;
        for &qtd in contagens.iter().skip(1) {
            left = (left << 1) - i32::from(qtd);
            if left < 0 {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: árvore Huffman super-inscrita (Kraft < 0)",
                ));
            }
        }

        let mut offsets = [0usize; MAX_BITS_HUFFMAN + 1];
        let mut soma = 0usize;
        for bits in 1..=MAX_BITS_HUFFMAN {
            offsets[bits] = soma;
            soma = soma.saturating_add(usize::from(contagens[bits]));
        }

        let mut simbolos = vec![0u16; soma];
        for (sym, &len) in comprimentos.iter().enumerate() {
            let l = usize::from(len);
            if l != 0 {
                let idx = offsets[l];
                if idx < simbolos.len() {
                    simbolos[idx] = sym as u16;
                    offsets[l] += 1;
                }
            }
        }
        Ok(Self {
            contagens,
            simbolos,
        })
    }

    fn decodificar(&self, leitor: &mut LeitorBits<'_>) -> Result<u16, Recusa> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=MAX_BITS_HUFFMAN {
            code |= leitor.ler_bits(1)? as i32;
            let count = i32::from(self.contagens[len]);
            if code - count < first {
                let pos = index + (code - first) as usize;
                return self.simbolos.get(pos).copied().ok_or_else(|| {
                    Recusa::erro_interno("diagnostico.zip_corrompido: índice Huffman inválido")
                });
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: código Huffman inválido no DEFLATE",
        ))
    }
}

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const ORDEM_CODE_LEN: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn tabelas_huffman_fixas() -> Result<(TabelaHuffman, TabelaHuffman), Recusa> {
    let mut lit = [0u8; 288];
    for c in &mut lit[0..=143] {
        *c = 8;
    }
    for c in &mut lit[144..=255] {
        *c = 9;
    }
    for c in &mut lit[256..=279] {
        *c = 7;
    }
    for c in &mut lit[280..=287] {
        *c = 8;
    }
    let dist = [5u8; 32];
    Ok((
        TabelaHuffman::construir(&lit)?,
        TabelaHuffman::construir(&dist)?,
    ))
}

fn decodificar_tabelas_dinamicas(
    leitor: &mut LeitorBits<'_>,
) -> Result<(TabelaHuffman, TabelaHuffman), Recusa> {
    let hlit = (leitor.ler_bits(5)? as usize) + 257;
    let hdist = (leitor.ler_bits(5)? as usize) + 1;
    let hclen = (leitor.ler_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: cabeçalho Huffman dinâmico fora do limite",
        ));
    }

    let mut cl_lens = [0u8; 19];
    for idx in 0..hclen {
        cl_lens[ORDEM_CODE_LEN[idx]] = leitor.ler_bits(3)? as u8;
    }
    let tabela_cl = TabelaHuffman::construir(&cl_lens)?;

    let total = hlit + hdist;
    let mut todos = Vec::with_capacity(total);
    while todos.len() < total {
        let sym = tabela_cl.decodificar(leitor)?;
        match sym {
            0..=15 => todos.push(sym as u8),
            16 => {
                let anterior = todos.last().copied().ok_or_else(|| {
                    Recusa::erro_interno("diagnostico.zip_corrompido: repetição 16 sem anterior")
                })?;
                let rep = (leitor.ler_bits(2)? as usize) + 3;
                if todos.len() + rep > total {
                    return Err(Recusa::erro_interno(
                        "diagnostico.zip_corrompido: overflow na tabela dinâmica",
                    ));
                }
                todos.extend(std::iter::repeat_n(anterior, rep));
            }
            17 => {
                let rep = (leitor.ler_bits(3)? as usize) + 3;
                if todos.len() + rep > total {
                    return Err(Recusa::erro_interno(
                        "diagnostico.zip_corrompido: overflow na tabela dinâmica",
                    ));
                }
                todos.extend(std::iter::repeat_n(0, rep));
            }
            18 => {
                let rep = (leitor.ler_bits(7)? as usize) + 11;
                if todos.len() + rep > total {
                    return Err(Recusa::erro_interno(
                        "diagnostico.zip_corrompido: overflow na tabela dinâmica",
                    ));
                }
                todos.extend(std::iter::repeat_n(0, rep));
            }
            _ => {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: símbolo inválido em code-lengths",
                ));
            }
        }
    }

    let tabela_lit = TabelaHuffman::construir(&todos[..hlit])?;
    let tabela_dist = TabelaHuffman::construir(&todos[hlit..])?;
    Ok((tabela_lit, tabela_dist))
}

/// Decodificador RFC 1951 DEFLATE cru (`STORE` + `Fixed Huffman` + `Dynamic Huffman`)
/// com teto anti-zip-bomb, teto de blocos anti-CPU-DoS (`<= 65_536`) e rejeição de bytes residuais (`#3`).
pub fn descomprimir_deflate_cru(dados: &[u8], limite_bytes: usize) -> Result<Vec<u8>, Recusa> {
    let mut leitor = LeitorBits::novo(dados);
    let mut saida = Vec::new();
    let mut tabelas_fixas_cache: Option<(TabelaHuffman, TabelaHuffman)> = None;
    let mut blocos = 0usize;

    loop {
        blocos += 1;
        if blocos > MAX_BLOCOS_DEFLATE {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: teto de blocos DEFLATE excedido (anti-DoS)",
            ));
        }

        let bfinal = leitor.ler_bits(1)?;
        let btype = leitor.ler_bits(2)?;
        match btype {
            0 => {
                leitor.alinhar_byte();
                let len = leitor.ler_u16_le_alinhado()?;
                let nlen = leitor.ler_u16_le_alinhado()?;
                if len != !nlen {
                    return Err(Recusa::erro_interno(
                        "diagnostico.zip_corrompido: LEN/NLEN inconsistentes no bloco stored",
                    ));
                }
                let len_us = usize::from(len);
                if saida.len().saturating_add(len_us) > limite_bytes {
                    return Err(Recusa::nova(
                        422,
                        "diagnostico.tamanho_descomprimido_excedido",
                    ));
                }
                leitor.ler_bytes_alinhados(len_us, &mut saida)?;
            }
            1 | 2 => {
                let tabelas_dinamicas;
                let (tab_lit, tab_dist) = if btype == 1 {
                    if tabelas_fixas_cache.is_none() {
                        tabelas_fixas_cache = Some(tabelas_huffman_fixas()?);
                    }
                    let Some((ref tl, ref td)) = tabelas_fixas_cache else {
                        return Err(Recusa::erro_interno(
                            "diagnostico.zip_corrompido: falha ao preparar Huffman fixo",
                        ));
                    };
                    (tl, td)
                } else {
                    tabelas_dinamicas = decodificar_tabelas_dinamicas(&mut leitor)?;
                    (&tabelas_dinamicas.0, &tabelas_dinamicas.1)
                };
                loop {
                    let sym = tab_lit.decodificar(&mut leitor)?;
                    match sym {
                        0..=255 => {
                            if saida.len() >= limite_bytes {
                                return Err(Recusa::nova(
                                    422,
                                    "diagnostico.tamanho_descomprimido_excedido",
                                ));
                            }
                            saida.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let comprimento =
                                LEN_BASE[idx] + (leitor.ler_bits(LEN_EXTRA[idx])? as usize);
                            let dsym = usize::from(tab_dist.decodificar(&mut leitor)?);
                            if dsym >= DIST_BASE.len() {
                                return Err(Recusa::erro_interno(
                                    "diagnostico.zip_corrompido: símbolo de distância inválido",
                                ));
                            }
                            let distancia =
                                DIST_BASE[dsym] + (leitor.ler_bits(DIST_EXTRA[dsym])? as usize);
                            if distancia == 0 || distancia > saida.len() {
                                return Err(Recusa::erro_interno(
                                    "diagnostico.zip_corrompido: backreference fora da janela",
                                ));
                            }
                            if saida.len().saturating_add(comprimento) > limite_bytes {
                                return Err(Recusa::nova(
                                    422,
                                    "diagnostico.tamanho_descomprimido_excedido",
                                ));
                            }
                            for _ in 0..comprimento {
                                let b = saida[saida.len() - distancia];
                                saida.push(b);
                            }
                        }
                        _ => {
                            return Err(Recusa::erro_interno(
                                "diagnostico.zip_corrompido: símbolo literal/length inválido",
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: BTYPE=3 reservado no DEFLATE",
                ));
            }
        }
        if bfinal == 1 {
            break;
        }
    }

    // Rejeita bytes residuais não consumidos após `bfinal == 1` (`#3`).
    leitor.alinhar_byte();
    if leitor.pos_byte != dados.len() || leitor.qtd_bits != 0 {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: bytes extras após o bloco final DEFLATE",
        ));
    }

    Ok(saida)
}

fn somar_checked(a: usize, b: usize) -> Result<usize, Recusa> {
    a.checked_add(b)
        .ok_or_else(|| Recusa::erro_interno("diagnostico.zip_corrompido: overflow de offset"))
}

fn ler_u16_le(slice: &[u8], off: usize) -> Result<u16, Recusa> {
    let fim = somar_checked(off, 2)?;
    let bytes: [u8; 2] = slice
        .get(off..fim)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            Recusa::erro_interno("diagnostico.zip_corrompido: leitura u16 fora dos limites")
        })?;
    Ok(u16::from_le_bytes(bytes))
}

fn ler_u32_le(slice: &[u8], off: usize) -> Result<u32, Recusa> {
    let fim = somar_checked(off, 4)?;
    let bytes: [u8; 4] = slice
        .get(off..fim)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            Recusa::erro_interno("diagnostico.zip_corrompido: leitura u32 fora dos limites")
        })?;
    Ok(u32::from_le_bytes(bytes))
}

/// Lê e descomprime todas as entradas de um arquivo PKZIP 2.0 (STORE/DEFLATE),
/// validando EOCD exato, rejeitando multi-disco/ZIP64/criptografia/data-descriptor,
/// conferindo igualdade integral Local Header == Central Directory, faixas disjuntas,
/// `CRC-32`, tamanhos e teto acumulado `<= limite_total_descomprimido` (`64 MiB`, `#3`).
pub fn ler_zip_seguro(
    bytes_zip: &[u8],
    limite_total_descomprimido: usize,
) -> Result<BTreeMap<String, Vec<u8>>, Recusa> {
    if bytes_zip.len() < 22 {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: menor que EOCD",
        ));
    }
    let busca_ini = bytes_zip.len().saturating_sub(22 + 65_535);
    let mut pos_eocd = None;
    for pos in (busca_ini..=bytes_zip.len() - 22).rev() {
        if ler_u32_le(bytes_zip, pos)? == 0x0605_4b50 {
            let com_len = usize::from(ler_u16_le(bytes_zip, somar_checked(pos, 20)?)?);
            let fim_eocd = somar_checked(somar_checked(pos, 22)?, com_len)?;
            if fim_eocd == bytes_zip.len() {
                pos_eocd = Some(pos);
                break;
            }
        }
    }
    let eocd = pos_eocd.ok_or_else(|| {
        Recusa::erro_interno(
            "diagnostico.zip_corrompido: assinatura EOCD válida ou comprimento de comentário inválido",
        )
    })?;

    let disk_num = ler_u16_le(bytes_zip, somar_checked(eocd, 4)?)?;
    let cd_disk = ler_u16_le(bytes_zip, somar_checked(eocd, 6)?)?;
    let entries_disk = ler_u16_le(bytes_zip, somar_checked(eocd, 8)?)?;
    let entries_total = ler_u16_le(bytes_zip, somar_checked(eocd, 10)?)?;
    let central_len_u32 = ler_u32_le(bytes_zip, somar_checked(eocd, 12)?)?;
    let central_off_u32 = ler_u32_le(bytes_zip, somar_checked(eocd, 16)?)?;
    let comment_len = usize::from(ler_u16_le(bytes_zip, somar_checked(eocd, 20)?)?);

    if somar_checked(somar_checked(eocd, 22)?, comment_len)? != bytes_zip.len() {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: lixo após EOCD",
        ));
    }
    if disk_num != 0 || cd_disk != 0 || entries_disk != entries_total {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: arquivo multi-disco não suportado",
        ));
    }
    if entries_total == 0xFFFF || central_len_u32 == 0xFFFF_FFFF || central_off_u32 == 0xFFFF_FFFF {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: sentinela ZIP64 proibida",
        ));
    }

    let qtd_entradas = usize::from(entries_total);
    let central_len = central_len_u32 as usize;
    let central_off = central_off_u32 as usize;
    let central_end = somar_checked(central_off, central_len)?;
    if central_end != eocd {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: diretório central não termina exatamente no EOCD",
        ));
    }

    let mut entradas = BTreeMap::new();
    let mut faixas_ocupadas: Vec<(usize, usize)> = Vec::with_capacity(qtd_entradas);
    let mut cursor = central_off;
    let mut acumulado = 0usize;

    for _ in 0..qtd_entradas {
        let cab_fim = somar_checked(cursor, 46)?;
        if cab_fim > central_end {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: entrada central truncada",
            ));
        }
        if ler_u32_le(bytes_zip, cursor)? != 0x0201_4b50 {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: assinatura de cabeçalho central inválida",
            ));
        }
        let flags_cd = ler_u16_le(bytes_zip, somar_checked(cursor, 8)?)?;
        if (flags_cd & 0x0001) != 0 || (flags_cd & 0x0008) != 0 {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: criptografia (0x0001) ou data descriptor (0x0008) proibido",
            ));
        }
        let metodo = ler_u16_le(bytes_zip, somar_checked(cursor, 10)?)?;
        let crc_esp = ler_u32_le(bytes_zip, somar_checked(cursor, 16)?)?;
        let comp_len_u32 = ler_u32_le(bytes_zip, somar_checked(cursor, 20)?)?;
        let orig_len_u32 = ler_u32_le(bytes_zip, somar_checked(cursor, 24)?)?;
        let nome_len = usize::from(ler_u16_le(bytes_zip, somar_checked(cursor, 28)?)?);
        let extra_len = usize::from(ler_u16_le(bytes_zip, somar_checked(cursor, 30)?)?);
        let com_len = usize::from(ler_u16_le(bytes_zip, somar_checked(cursor, 32)?)?);
        let local_off_u32 = ler_u32_le(bytes_zip, somar_checked(cursor, 42)?)?;

        if comp_len_u32 == 0xFFFF_FFFF
            || orig_len_u32 == 0xFFFF_FFFF
            || local_off_u32 == 0xFFFF_FFFF
        {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: sentinela ZIP64 em entrada central",
            ));
        }

        let comp_len = comp_len_u32 as usize;
        let orig_len = orig_len_u32 as usize;
        let local_off = local_off_u32 as usize;

        let nome_fim = somar_checked(cab_fim, nome_len)?;
        let prox_cursor = somar_checked(somar_checked(nome_fim, extra_len)?, com_len)?;
        if prox_cursor > central_end {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: metadados centrais ultrapassam central_end",
            ));
        }

        let nome_slice = bytes_zip
            .get(cab_fim..nome_fim)
            .ok_or_else(|| Recusa::erro_interno("diagnostico.zip_corrompido: nome truncado"))?;
        let nome = std::str::from_utf8(nome_slice)
            .map_err(|_| Recusa::erro_interno("diagnostico.zip_corrompido: nome não UTF-8"))?
            .to_owned();

        cursor = prox_cursor;

        if entradas.contains_key(&nome) {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: entrada duplicada no arquivo",
            ));
        }

        // Valida Local File Header == Central Directory (bloqueia ZIP smuggling, `#3`).
        let l_cab_fim = somar_checked(local_off, 30)?;
        if l_cab_fim > central_off || ler_u32_le(bytes_zip, local_off)? != 0x0403_4b50 {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: cabeçalho local inválido",
            ));
        }
        let l_flags = ler_u16_le(bytes_zip, somar_checked(local_off, 6)?)?;
        let l_metodo = ler_u16_le(bytes_zip, somar_checked(local_off, 8)?)?;
        let l_crc = ler_u32_le(bytes_zip, somar_checked(local_off, 14)?)?;
        let l_comp_len = ler_u32_le(bytes_zip, somar_checked(local_off, 18)?)? as usize;
        let l_orig_len = ler_u32_le(bytes_zip, somar_checked(local_off, 22)?)? as usize;
        let l_nome_len = usize::from(ler_u16_le(bytes_zip, somar_checked(local_off, 26)?)?);
        let l_extra_len = usize::from(ler_u16_le(bytes_zip, somar_checked(local_off, 28)?)?);

        let l_nome_fim = somar_checked(l_cab_fim, l_nome_len)?;
        let dados_ini = somar_checked(l_nome_fim, l_extra_len)?;
        let dados_fim = somar_checked(dados_ini, comp_len)?;
        if dados_fim > central_off {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: corpo da entrada invade o diretório central",
            ));
        }

        let l_nome_slice = bytes_zip.get(l_cab_fim..l_nome_fim).ok_or_else(|| {
            Recusa::erro_interno("diagnostico.zip_corrompido: nome local truncado")
        })?;
        if l_flags != flags_cd
            || l_metodo != metodo
            || l_crc != crc_esp
            || l_comp_len != comp_len
            || l_orig_len != orig_len
            || l_nome_slice != nome_slice
        {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: divergência Local Header vs Central Directory (smuggling)",
            ));
        }

        // Garante faixas [local_off, dados_fim) estritamente disjuntas entre entradas (`#3`).
        for &(ant_ini, ant_fim) in &faixas_ocupadas {
            if local_off < ant_fim && ant_ini < dados_fim {
                return Err(Recusa::erro_interno(
                    "diagnostico.zip_corrompido: faixas de dados sobrepostas no arquivo ZIP",
                ));
            }
        }
        faixas_ocupadas.push((local_off, dados_fim));

        let dados_comp = bytes_zip
            .get(dados_ini..dados_fim)
            .ok_or_else(|| Recusa::erro_interno("diagnostico.zip_corrompido: corpo truncado"))?;

        let restante = limite_total_descomprimido.saturating_sub(acumulado);
        let descomprimido = match metodo {
            0 => {
                if dados_comp.len() > restante {
                    return Err(Recusa::nova(
                        422,
                        "diagnostico.tamanho_descomprimido_excedido",
                    ));
                }
                dados_comp.to_vec()
            }
            8 => descomprimir_deflate_cru(dados_comp, restante)?,
            _ => {
                return Err(Recusa::erro_interno(format!(
                    "diagnostico.zip_corrompido: método de compressão {metodo} não suportado"
                )));
            }
        };

        if descomprimido.len() != orig_len || crc32(&descomprimido) != crc_esp {
            return Err(Recusa::erro_interno(
                "diagnostico.zip_corrompido: divergência de CRC-32 ou tamanho descomprimido",
            ));
        }
        acumulado = acumulado.saturating_add(descomprimido.len());
        entradas.insert(nome, descomprimido);
    }

    if cursor != central_end {
        return Err(Recusa::erro_interno(
            "diagnostico.zip_corrompido: bytes extras no diretório central",
        ));
    }

    Ok(entradas)
}

// =============================================================================
// Pipeline completo F20 (Passagem 1 -> ZIP 0600 -> Passagem 2 -> SQLite/Eventos)
// =============================================================================

fn gravar_zip_0600(caminho: &Path, bytes: &[u8]) -> Result<(), Recusa> {
    if let Some(pai) = caminho.parent() {
        fs::create_dir_all(pai).map_err(|e| {
            Recusa::erro_interno(format!("falha ao preparar pasta de diagnóstico: {e}"))
        })?;
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(FLAG_O_NOFOLLOW);
    }
    let mut arq = opts.open(caminho).map_err(|e| {
        Recusa::erro_interno(format!("falha ao criar arquivo de diagnóstico 0600: {e}"))
    })?;
    arq.write_all(bytes).map_err(|e| {
        Recusa::erro_interno(format!("falha ao escrever arquivo de diagnóstico: {e}"))
    })?;
    arq.sync_all().map_err(|e| {
        Recusa::erro_interno(format!("falha ao sincronizar arquivo de diagnóstico: {e}"))
    })?;
    #[cfg(unix)]
    {
        arq.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                Recusa::erro_interno(format!(
                    "falha ao impor 0600 no descritor do diagnóstico: {e}"
                ))
            })?;
    }
    Ok(())
}

fn ler_arquivo_sem_symlink(caminho: &Path, max_bytes: usize) -> Result<Vec<u8>, Recusa> {
    let lmeta = fs::symlink_metadata(caminho).map_err(|e| {
        Recusa::erro_interno(format!("falha ao inspecionar pacote de diagnóstico: {e}"))
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(Recusa::erro_interno(
            "diagnostico.arquivo_inseguro: symlink ou não-arquivo recusado na Passagem 2",
        ));
    }
    if lmeta.len() as usize > max_bytes {
        return Err(Recusa::nova(422, "diagnostico.tamanho_excedido"));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(FLAG_O_NOFOLLOW | FLAG_O_NONBLOCK);
    }
    let arq: File = opts.open(caminho).map_err(|e| {
        Recusa::erro_interno(format!("falha ao reabrir diagnóstico na Passagem 2: {e}"))
    })?;
    let fmeta = arq.metadata().map_err(|e| {
        Recusa::erro_interno(format!("falha ao executar fstat no diagnóstico: {e}"))
    })?;
    if !fmeta.is_file() {
        return Err(Recusa::erro_interno(
            "diagnostico.arquivo_inseguro: descritor aberto não é arquivo regular",
        ));
    }
    let mut buf = Vec::with_capacity(lmeta.len() as usize);
    let mut limitado = arq.take((max_bytes as u64).saturating_add(1));
    limitado.read_to_end(&mut buf).map_err(|e| {
        Recusa::erro_interno(format!("falha ao ler diagnóstico na Passagem 2: {e}"))
    })?;
    if buf.len() > max_bytes {
        return Err(Recusa::nova(422, "diagnostico.tamanho_excedido"));
    }
    Ok(buf)
}

/// Executa o pipeline completo `F20` (Passagem 1 + ZIP `0600` + Passagem 2 + persistência em
/// `diagnostico_exportacoes` e auditoria em `eventos.db`), sem gancho de adulteração (`C8-23`, `C8-24`).
#[allow(clippy::too_many_arguments)]
pub async fn exportar_diagnostico_f20(
    repo: &RepositorioAtualizacaoP11,
    diagnostico_id: &str,
    criado_por: &str,
    pasta_saida: &Path,
    entradas_brutas: &EntradasDiagnosticoBruto,
    segredos_vivos: &[SegredoEmMemoria],
    agora_s: i64,
) -> Result<ResultadoExportacaoF20, Recusa> {
    exportar_diagnostico_f20_com_gancho_pos_p1(
        repo,
        diagnostico_id,
        criado_por,
        pasta_saida,
        entradas_brutas,
        segredos_vivos,
        agora_s,
        None,
    )
    .await
}

/// Gancho opcional executado entre a Passagem 1 e o empacotamento ZIP (para prova negativa `TC8-16`).
pub type GanchoPosPassagem1<'a> = &'a dyn Fn(&mut BTreeMap<String, String>);

/// Versão com gancho opcional pós-Passagem 1 (usado exclusivamente para provar `TC8-16`: injetar
/// um canário após a Passagem 1 e confirmar que a Passagem 2 bloqueia, faz `unlink`, marca
/// `bloqueado_vazamento` e devolve `500 diagnostico.vazamento_bloqueado`).
#[allow(clippy::too_many_arguments)]
pub async fn exportar_diagnostico_f20_com_gancho_pos_p1(
    repo: &RepositorioAtualizacaoP11,
    diagnostico_id: &str,
    criado_por: &str,
    pasta_saida: &Path,
    entradas_brutas: &EntradasDiagnosticoBruto,
    segredos_vivos: &[SegredoEmMemoria],
    agora_s: i64,
    gancho_pos_p1: Option<GanchoPosPassagem1<'_>>,
) -> Result<ResultadoExportacaoF20, Recusa> {
    if diagnostico_id.len() < 32
        || diagnostico_id.contains('/')
        || diagnostico_id.contains('\\')
        || diagnostico_id.contains("..")
    {
        return Err(Recusa::entrada_invalida("diagnostico.id_invalido"));
    }

    let caminho_rel = format!("diagnosticos/{diagnostico_id}.zip");
    let caminho_arquivo = pasta_saida.join(format!("{diagnostico_id}.zip"));
    let expira_em = agora_s.saturating_add(TTL_DIAGNOSTICO_S);

    // 1. Insere registro inicial `estado = 'gerando'` (trigger `trg_diagnostico_so_admin` garante admin ativo).
    sqlx::query(
        "INSERT INTO diagnostico_exportacoes (
            id, criado_por, formato, estado, caminho_rel,
            tamanho_bytes, total_redacoes, passagem2_zero_vazamentos,
            criado_em, expira_em
         ) VALUES (?1, ?2, 'zip', 'gerando', ?3, 0, 0, 0, ?4, ?5)",
    )
    .bind(diagnostico_id)
    .bind(criado_por)
    .bind(&caminho_rel)
    .bind(agora_s)
    .bind(expira_em)
    .execute(&repo.nucleo)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "falha ao abrir registro diagnostico_exportacoes"))?;

    // 2. Passagem 1 — Redação dos 6 arquivos de dados.
    let mut arquivos_texto: BTreeMap<String, String> = BTreeMap::new();
    let mut total_redacoes = 0usize;

    let pares_brutos: [(&str, &str); 6] = [
        ("resumo.json", &entradas_brutas.resumo_json),
        ("metricas_p4.json", &entradas_brutas.metricas_p4_json),
        ("atualizacoes.json", &entradas_brutas.atualizacoes_json),
        (
            "receitas_e_clis.json",
            &entradas_brutas.receitas_e_clis_json,
        ),
        (
            "trocas_endereco.json",
            &entradas_brutas.trocas_endereco_json,
        ),
        ("logs_servicos.txt", &entradas_brutas.logs_servicos_txt),
    ];

    for (nome, bruto) in pares_brutos {
        let r = redigir_conteudo_f20(bruto, segredos_vivos);
        total_redacoes += r.total_redacoes;
        let conteudo_final = if nome == "logs_servicos.txt" {
            truncar_logs_cauda_recente(&r.texto_redigido)
        } else {
            r.texto_redigido
        };
        arquivos_texto.insert(nome.to_owned(), conteudo_final);
    }

    if let Some(gancho) = gancho_pos_p1 {
        gancho(&mut arquivos_texto);
    }

    // 3. Monta o 7º arquivo `manifesto_diagnostico.json`.
    let mut mapa_manifesto = BTreeMap::new();
    for (nome, corpo) in &arquivos_texto {
        mapa_manifesto.insert(
            nome.clone(),
            EntradaManifestoDiagnostico {
                sha256: sha256_hex(corpo.as_bytes()),
                tamanho_bytes: corpo.len(),
            },
        );
    }
    let manifesto = ManifestoDiagnosticoF20 {
        diagnostico_id: diagnostico_id.to_owned(),
        gerado_em: agora_s,
        arquivos: mapa_manifesto,
        total_redacoes_aplicadas: total_redacoes,
        passagem2_zero_vazamentos: true,
    };
    let manifesto_json = serde_json::to_string_pretty(&manifesto).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao serializar manifesto_diagnostico.json: {e}"
        ))
    })?;
    arquivos_texto.insert("manifesto_diagnostico.json".to_owned(), manifesto_json);

    // 4. Empacota via `nucleo_fundacao::zip::criar_zip` e grava em disco com `0600`.
    let entradas_zip: Vec<EntradaZip<'_>> = ARQUIVOS_DIAGNOSTICO_F20
        .iter()
        .filter_map(|&nome| {
            arquivos_texto.get(nome).map(|corpo| EntradaZip {
                nome,
                dados: corpo.as_bytes(),
                mtime_ms: Some(agora_s.saturating_mul(1000)),
            })
        })
        .collect();
    if entradas_zip.len() != ARQUIVOS_DIAGNOSTICO_F20.len() {
        return Err(Recusa::erro_interno(
            "diagnostico.lista_arquivos_incompleta",
        ));
    }

    let bytes_zip = criar_zip(&entradas_zip)?;
    if bytes_zip.len() > MAX_DIAGNOSTICO_COMPRIMIDO_BYTES {
        let _ = sqlx::query("UPDATE diagnostico_exportacoes SET estado = 'falhou' WHERE id = ?1")
            .bind(diagnostico_id)
            .execute(&repo.nucleo)
            .await;
        return Err(Recusa::nova(
            422,
            "diagnostico.tamanho_excedido: pacote comprimido excede 16 MiB",
        ));
    }
    gravar_zip_0600(&caminho_arquivo, &bytes_zip)?;

    // 5. Passagem 2 — Verificador independente fail-closed lendo 100% do arquivo no disco.
    // Em caso de falha de leitura ou corrupção do ZIP, executa `unlink` + `estado = 'falhou'` (`#6`).
    let bytes_lidos = match ler_arquivo_sem_symlink(
        &caminho_arquivo,
        MAX_DIAGNOSTICO_COMPRIMIDO_BYTES,
    ) {
        Ok(b) => b,
        Err(err) => {
            let _ = fs::remove_file(&caminho_arquivo);
            let _ = sqlx::query(
                "UPDATE diagnostico_exportacoes SET estado = 'falhou', apagado_em = ?1 WHERE id = ?2",
            )
            .bind(agora_s)
            .bind(diagnostico_id)
            .execute(&repo.nucleo)
            .await;
            return Err(err);
        }
    };
    let entradas_descomprimidas = match ler_zip_seguro(
        &bytes_lidos,
        MAX_DIAGNOSTICO_DESCOMPRIMIDO_BYTES,
    ) {
        Ok(e) => e,
        Err(err) => {
            let _ = fs::remove_file(&caminho_arquivo);
            let _ = sqlx::query(
                    "UPDATE diagnostico_exportacoes SET estado = 'falhou', apagado_em = ?1 WHERE id = ?2",
                )
                .bind(agora_s)
                .bind(diagnostico_id)
                .execute(&repo.nucleo)
                .await;
            return Err(err);
        }
    };

    let mut motivos_bloqueio: Vec<String> = Vec::new();
    let nomes_esperados: BTreeSet<&str> = ARQUIVOS_DIAGNOSTICO_F20.iter().copied().collect();
    let nomes_reais: BTreeSet<&str> = entradas_descomprimidas.keys().map(String::as_str).collect();
    if nomes_reais != nomes_esperados {
        motivos_bloqueio.push("lista_arquivos_fora_da_whitelist".to_owned());
    }

    // Confere SHA-256 contra manifesto_diagnostico.json descomprimido
    if let Some(m_bytes) = entradas_descomprimidas.get("manifesto_diagnostico.json") {
        match serde_json::from_slice::<ManifestoDiagnosticoF20>(m_bytes) {
            Ok(m_lido) => {
                for (nome, info) in &m_lido.arquivos {
                    match entradas_descomprimidas.get(nome) {
                        Some(dados) => {
                            let h = sha256_hex(dados);
                            if !comparar_tempo_constante(h.as_bytes(), info.sha256.as_bytes())
                                || dados.len() != info.tamanho_bytes
                            {
                                motivos_bloqueio.push(format!("sha256_divergente:{nome}"));
                            }
                        }
                        None => motivos_bloqueio.push(format!("arquivo_ausente:{nome}")),
                    }
                }
            }
            Err(_) => motivos_bloqueio.push("manifesto_invalido".to_owned()),
        }
    } else {
        motivos_bloqueio.push("manifesto_ausente".to_owned());
    }

    // Varredura independente de segredos vivos e padrões proibidos em todas as 7 entradas.
    for (nome, dados) in &entradas_descomprimidas {
        match std::str::from_utf8(dados) {
            Ok(txt) => {
                let achados = detectar_vazamentos_passagem2(txt, segredos_vivos);
                for a in achados {
                    motivos_bloqueio.push(format!("{nome}:{a}"));
                }
            }
            Err(_) => motivos_bloqueio.push(format!("{nome}:conteudo_nao_utf8")),
        }
    }

    if !motivos_bloqueio.is_empty() {
        // FAIL-CLOSED: unlink imediato + estado bloqueado_vazamento + auditoria + 500
        let _ = fs::remove_file(&caminho_arquivo);

        sqlx::query(
            "UPDATE diagnostico_exportacoes
                SET estado = 'bloqueado_vazamento',
                    passagem2_zero_vazamentos = 0,
                    total_redacoes = ?1,
                    apagado_em = ?2
              WHERE id = ?3",
        )
        .bind(total_redacoes as i64)
        .bind(agora_s)
        .bind(diagnostico_id)
        .execute(&repo.nucleo)
        .await
        .map_err(|e| mapear_erro_sqlite(e, "falha ao marcar bloqueado_vazamento"))?;

        let resumo_seguro = format!(
            "passagem2 bloqueou exportacao ({} achados); arquivo apagado do disco",
            motivos_bloqueio.len()
        );
        repo.registrar_auditoria_ext(&RegistroAuditoriaExt {
            subsistema: "diagnostico".to_owned(),
            acao: "passagem2_vazamento_bloqueado".to_owned(),
            ator: criado_por.to_owned(),
            alvo: diagnostico_id.to_owned(),
            resultado: "bloqueado_seguranca".to_owned(),
            detalhe: resumo_seguro.clone(),
            em: agora_s,
        })
        .await?;

        repo.registrar_evento_registro(
            criado_por,
            "diagnostico-f20",
            "diagnostico.vazamento_bloqueado",
            diagnostico_id,
            &resumo_seguro,
            agora_s,
        )
        .await?;

        return Err(Recusa::erro_interno(format!(
            "diagnostico.vazamento_bloqueado: {}",
            motivos_bloqueio.join(", ")
        )));
    }

    // 6. Aprovado pela Passagem 2 -> promove para `estado = 'pronto', passagem2_zero_vazamentos = 1`.
    let sha256_arquivo = sha256_hex(&bytes_lidos);
    let tamanho_bytes = bytes_lidos.len();
    sqlx::query(
        "UPDATE diagnostico_exportacoes
            SET estado = 'pronto',
                tamanho_bytes = ?1,
                sha256_arquivo = ?2,
                total_redacoes = ?3,
                passagem2_zero_vazamentos = 1
          WHERE id = ?4",
    )
    .bind(tamanho_bytes as i64)
    .bind(&sha256_arquivo)
    .bind(total_redacoes as i64)
    .bind(diagnostico_id)
    .execute(&repo.nucleo)
    .await
    .map_err(|e| mapear_erro_sqlite(e, "falha ao promover diagnostico_exportacoes"))?;

    repo.registrar_auditoria_ext(&RegistroAuditoriaExt {
        subsistema: "diagnostico".to_owned(),
        acao: "exportacao_pronta".to_owned(),
        ator: criado_por.to_owned(),
        alvo: diagnostico_id.to_owned(),
        resultado: "ok".to_owned(),
        detalhe: format!(
            "zip 0600 ({tamanho_bytes} B), {total_redacoes} redacoes, passagem2 zero vazamentos"
        ),
        em: agora_s,
    })
    .await?;

    Ok(ResultadoExportacaoF20 {
        diagnostico_id: diagnostico_id.to_owned(),
        caminho_arquivo,
        caminho_rel,
        tamanho_bytes,
        sha256_arquivo,
        total_redacoes,
        expira_em,
        arquivos: ARQUIVOS_DIAGNOSTICO_F20
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    })
}
