//! Pequenas peças comuns: base64url, aleatório, hora RFC 3339, resumo
//! SHA-256, comparação em tempo constante, identificadores e registro sem
//! segredo.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn de_b64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub fn de_b64_fixo<const N: usize>(s: &str) -> Option<[u8; N]> {
    de_b64(s).and_then(|v| v.try_into().ok())
}

/// Bytes aleatórios do sistema operacional.
pub fn aleatorio<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("aleatório do sistema: {e}"))?;
    Ok(b)
}

/// Identificador aleatório não secreto, com prefixo.
pub fn novo_id(prefixo: &str) -> Result<String, String> {
    Ok(format!("{prefixo}-{}", b64(&aleatorio::<12>()?)))
}

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Igualdade em tempo constante (S-5, S-13, S-14, S-24). O tamanho pode
/// vazar; o conteúdo não.
pub fn iguais(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub fn hora_de(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

pub fn agora() -> String {
    hora_de(time::OffsetDateTime::now_utc())
}

pub fn agora_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Identificador do contrato: 1 a 128 caracteres em `[A-Za-z0-9._:-]`.
pub fn id_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

/// Identificador de pessoa (S-4): `[A-Za-z0-9._:@-]`, 1 a 128.
pub fn pessoa_valida(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:@-".contains(&c))
}

/// Registro na saída de erro. Nunca recebe token, código de pareamento nem
/// chave: quem chama só passa identificadores e motivos.
pub fn registrar(oque: &str) {
    eprintln!("{} servico: {oque}", agora());
}
