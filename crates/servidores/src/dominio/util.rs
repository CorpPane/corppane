//! Auxiliares de hexadecimal do domínio (antes em `nucleo_arquivos_eventos::texto`).

use std::fmt::Write as _;

use nucleo_fundacao::recusa::Recusa;

/// Converte bytes em hexadecimal minúsculo.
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
