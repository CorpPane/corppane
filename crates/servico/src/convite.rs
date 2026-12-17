//! Convite de nó (`docs/multi-instalacao.md`, I3): o código de pareamento de uso único junto com
//! o que o nó precisa para **conferir** o servidor, num texto só, para copiar e colar.
//!
//! ```text
//! corppane-convite:1.<endereço>.<código>.<chave do servidor>[.<raiz TLS>]
//! ```
//!
//! - `<endereço>`: o `wss://` do canal dos nós, em base64url sem preenchimento (o endereço tem
//!   pontos, o separador também);
//! - `<código>`: o código de pareamento como sai hoje (`XXXX-XXXX-XXXX`);
//! - `<chave do servidor>`: a chave pública Ed25519 do servidor (32 bytes), em base64url;
//! - `<raiz TLS>`: só com `[instalacao] raiz_tls_nos`: o certificado da autoridade própria do
//!   canal dos nós, em DER, em base64url.
//!
//! Só valores públicos e o código (uso único, no máximo 10 min). Nenhuma chave privada sai daqui.
//! O leitor fica no motor (`src/convite.rs`), com o mesmo vetor de teste.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use crate::util::b64;

/// Prefixo fixo do convite.
pub const PREFIXO: &str = "corppane-convite:";
/// Versão do formato.
pub const VERSAO: &str = "1";

/// Monta o convite. `raiz_der` só com autoridade própria configurada.
pub fn formatar(
    endereco: &str,
    codigo: &str,
    chave_servidor: &[u8; 32],
    raiz_der: Option<&[u8]>,
) -> String {
    let mut t = format!(
        "{PREFIXO}{VERSAO}.{}.{codigo}.{}",
        b64(endereco.as_bytes()),
        b64(chave_servidor)
    );
    if let Some(r) = raiz_der {
        t.push('.');
        t.push_str(&b64(r));
    }
    t
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    /// Vetor fixo, repetido em `src/convite.rs` do motor: os dois lados têm de concordar.
    #[test]
    fn vetor_fixo() {
        let chave = [7u8; 32];
        let t = formatar(
            "wss://mestre.exemplo:8443/contrato",
            "ABCD-EFGH-JKMN",
            &chave,
            None,
        );
        assert_eq!(
            t,
            "corppane-convite:1.d3NzOi8vbWVzdHJlLmV4ZW1wbG86ODQ0My9jb250cmF0bw.ABCD-EFGH-JKMN.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
        );
        let com_raiz = formatar(
            "wss://mestre.exemplo:8443/contrato",
            "ABCD-EFGH-JKMN",
            &chave,
            Some(&[0x30, 0x82, 0x01]),
        );
        assert_eq!(com_raiz, format!("{t}.MIIB"));
    }

    #[test]
    fn so_quatro_ou_cinco_partes_e_sem_espaco() {
        let t = formatar(
            "wss://a.b.c:1/x",
            "0000-0000-0000",
            &[0u8; 32],
            Some(&[1, 2, 3]),
        );
        let resto = t.strip_prefix(PREFIXO).unwrap();
        assert_eq!(resto.split('.').count(), 5);
        assert!(!t.contains(char::is_whitespace));
    }
}
