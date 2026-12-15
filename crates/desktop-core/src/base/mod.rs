//! Peças-base portáveis do núcleo Desktop (`D2-C` fatia 2).
//!
//! `Recusa` é o tipo verdadeiro, do crate portável `nucleo-recusa`. O resto são
//! cópias fiéis, sem mudar comportamento, de funções pequenas que o `desktop_core` usava de
//! crates do núcleo que não compilam no Windows (`nucleo-subir`, `nucleo-arquivos-eventos`,
//! `nucleo-fundacao`, `nucleo-agenda`). A paridade com cada original é provada em
//! `crates/nucleo-redesenho/tests/desktop_core_paridade.rs`, que depende dos dois lados:
//! mudou o original, o teste reprova até a cópia acompanhar.
//!
//! | Peça | Original |
//! |---|---|
//! | `Cofre`, `EscopoCofre` (módulo `cofre`) | `nucleo_fundacao::cofre` |
//! | `host_interno` | `nucleo_fundacao::ssrf` |
//! | `SegredoTexto`, `codificar_hex`, `sha256_hex`, base64url, `igual_tempo_constante` | `nucleo_subir::c4` |
//! | `PARAMETROS_PROIBIDOS` | `nucleo_subir::c4::dominios_e_proxy` |
//! | `bytes_para_hex`, `hex_aleatorio`, `definir_permissao`, `ler_arquivo_limitado` | `nucleo_arquivos_eventos::texto` |
//! | `detectar_sinais_m73`, `SINAL_M73_*` | `nucleo_agenda::c6::redacao` |

use std::fmt;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

pub mod cofre;

pub use cofre::{Cofre, EscopoCofre};

// ── nucleo-recusa ───────────────────────────────────────────────────────────────────────────
/// O tipo verdadeiro (não cópia): `nucleo_fundacao::Recusa` é reexportação deste.
pub use nucleo_recusa::Recusa;

// ── nucleo_fundacao::ssrf ───────────────────────────────────────────────────────────────────

/// Retorna `true` para nomes de host reconhecidamente internos ou locais.
pub fn host_interno(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
        || h == "metadata.google.internal"
}

// ── nucleo_subir::c4 ────────────────────────────────────────────────────────────────────────

/// Buffer textual sensível com `Debug` redigido e limpeza explícita na queda (`Drop`, `C4-39.5`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoTexto {
    bytes: Vec<u8>,
}

impl SegredoTexto {
    pub fn novo(valor: String) -> Self {
        Self {
            bytes: valor.into_bytes(),
        }
    }

    /// Expõe o valor em claro apenas no ponto exato da serialização HTTP controlada.
    pub fn expor(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SegredoTexto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SegredoTexto {
    fn drop(&mut self) {
        self.bytes.fill(0);
        let _ = black_box(&mut self.bytes);
    }
}

const HEX_DIGITOS: &[u8; 16] = b"0123456789abcdef";

const BASE64URL_ALFABETO: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Codifica bytes em hexadecimal ASCII minúsculo.
pub fn codificar_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITOS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITOS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Calcula `SHA-256` em 64 caracteres hexadecimais minúsculos.
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    codificar_hex(&digest)
}

/// Codifica bytes em Base64URL (RFC 4648 §5) sem padding (`=`).
pub fn codificar_base64url_sem_padding(dados: &[u8]) -> String {
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    let (chunks, resto) = dados.as_chunks::<3>();

    for &[b0, b1, b2] in chunks {
        out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
        out.push(BASE64URL_ALFABETO[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(BASE64URL_ALFABETO[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(BASE64URL_ALFABETO[(b2 & 0x3f) as usize] as char);
    }

    match resto {
        [b0] => {
            out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALFABETO[((b0 & 0x03) << 4) as usize] as char);
        }
        [b0, b1] => {
            out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALFABETO[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(BASE64URL_ALFABETO[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }

    out
}

fn valor_b64url(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodifica Base64URL estrito (RFC 4648 §5) sem padding, rejeitando `=`, caracteres inválidos
/// e bits de cauda não canônicos.
pub fn decodificar_base64url_sem_padding(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let (chunks, resto) = bytes.as_chunks::<4>();

    for &[c0, c1, c2, c3] in chunks {
        let v0 = valor_b64url(c0)?;
        let v1 = valor_b64url(c1)?;
        let v2 = valor_b64url(c2)?;
        let v3 = valor_b64url(c3)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match resto {
        [] => {}
        [c0, c1] => {
            let v0 = valor_b64url(*c0)?;
            let v1 = valor_b64url(*c1)?;
            if (v1 & 0x0f) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = valor_b64url(*c0)?;
            let v1 = valor_b64url(*c1)?;
            let v2 = valor_b64url(*c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return None,
    }

    Some(out)
}

/// Comparação em tempo constante para fatias de mesmo tamanho.
pub fn igual_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x) ^ black_box(y);
    }
    black_box(diff) == 0
}

// ── nucleo_subir::c4::dominios_e_proxy ──────────────────────────────────────────────────────

/// Lista central `PARAMETROS_PROIBIDOS` (`CM-18`, `C4-03.2`, `C4-04.2`):
/// nenhum segredo ou bilhete pode trafegar em query string.
pub const PARAMETROS_PROIBIDOS: &[&str] = &[
    "token",
    "access_token",
    "bearer",
    "auth",
    "authorization",
    "key",
    "secret",
    "senha",
    "password",
    "ticket",
    "bilhete",
    "code",
    "refresh_token",
    "id_token",
    "jwt",
    "api_key",
    "apikey",
    "codigo_pareamento",
    "device_token",
    "orq_at",
    "orq_rt",
    "session",
    "motor_web",
    "__host-motor_web",
];

// ── nucleo_arquivos_eventos::texto ──────────────────────────────────────────────────────────

/// Hexadecimal minúsculo para slices de bytes (ex.: SHA-256 ou bytes aleatórios).
pub fn bytes_para_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Gera `n` bytes aleatórios em hexadecimal minúsculo via entropia do SO (`getrandom`).
pub fn hex_aleatorio(n_bytes: usize) -> Result<String, Recusa> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("falha ao obter entropia do sistema: {e}")))?;
    Ok(bytes_para_hex(&buf))
}

/// Aplica permissão Unix explícita propagando erro (no-op em sistemas não-Unix).
pub fn definir_permissao(caminho: &Path, modo: u32) -> Result<(), Recusa> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(caminho, fs::Permissions::from_mode(modo)).map_err(|e| {
            Recusa::erro_interno(format!(
                "falha ao ajustar permissão {:o} em {}: {e}",
                modo,
                caminho.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (caminho, modo);
    }
    Ok(())
}

/// Lê arquivo regular (não symlink) respeitando o teto `max_bytes` via `Read::take(max + 1)`
/// para impedir alocação descontrolada (DoS) mesmo sob crescimento concorrente.
pub fn ler_arquivo_limitado(
    caminho: &Path,
    rotulo: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Recusa> {
    let meta = fs::symlink_metadata(caminho).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Recusa::nao_encontrado(format!("{rotulo} não encontrado."))
        } else {
            Recusa::erro_interno(format!("falha ao inspecionar {rotulo}: {e}"))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (symlink ou não-arquivo)."
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    let file = File::open(caminho)
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir {rotulo}: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| Recusa::erro_interno(format!("falha ao inspecionar {rotulo}: {e}")))?;
    if !fmeta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (não é arquivo regular)."
        )));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    let cap = usize::try_from(fmeta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler {rotulo}: {e}")))?;
    if buf.len() > max_bytes {
        return Err(Recusa::nova(
            413,
            format!("{rotulo} excede o teto de {max_bytes} bytes."),
        ));
    }
    Ok(buf)
}

// ── nucleo_agenda::c6::redacao ──────────────────────────────────────────────────────────────

/// Rótulo canônico `M-73` para caracteres de controle bidirecional.
pub const SINAL_M73_DIRECAO: &str = "direcao";

/// Rótulo canônico `M-73` para caracteres invisíveis / largura zero.
pub const SINAL_M73_LARGURA_ZERO: &str = "largura_zero";

/// Rótulo canônico `M-73` para caracteres de controle C0/DEL/C1 (exceto `\t` e `\n`).
pub const SINAL_M73_CONTROLE: &str = "controle";

/// Detecta anomalias Unicode `M-73` no texto original usando os 3 rótulos canônicos
/// (`"direcao"`, `"largura_zero"`, `"controle"`), alinhado a `src/mascara.rs`.
pub fn detectar_sinais_m73(texto: &str) -> Vec<&'static str> {
    let (mut dir, mut zero, mut ctrl) = (false, false, false);
    for c in texto.chars() {
        let u = c as u32;
        match u {
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => dir = true,
            0x200B..=0x200D | 0x2060 | 0xFEFF | 0xE0000..=0xE007F => zero = true,
            0x09 | 0x0A => {}
            0x00..=0x1F | 0x7F | 0x80..=0x9F => ctrl = true,
            _ => {}
        }
    }
    let mut t = Vec::new();
    if dir {
        t.push(SINAL_M73_DIRECAO);
    }
    if zero {
        t.push(SINAL_M73_LARGURA_ZERO);
    }
    if ctrl {
        t.push(SINAL_M73_CONTROLE);
    }
    t
}
