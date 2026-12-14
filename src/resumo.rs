//! Resumo criptográfico do conteúdo de um pedido de permissão (M-26).
//!
//! Função declarada no contrato (`docs/contrato.md`, seção 6):
//!
//! ```text
//! resumo = "hmac-sha256:" || base64url_sem_preenchimento(
//!            HMAC-SHA-256(chave_de_resumo_do_no,
//!                         "motor-contrato/resumo-permissao" || 0x00 || params_crus))
//! ```
//!
//! `params_crus` são os bytes exatos do valor de `params` da mensagem
//! `session/request_permission`, como chegaram na linha do agente
//! (`motor_acp::ler_linha`), antes de qualquer máscara ou reformatação.
//!
//! Por que HMAC e não SHA-256 puro: o conteúdo que vai ao servidor passa
//! pela máscara de segredos (M-38), mas o resumo é do conteúdo cru. Com um
//! resumo sem chave, quem tem o evento poderia testar palpites do segredo
//! mascarado (senha curta numa URL, por exemplo) contra o resumo. Com a
//! chave do nó, que nunca sai da máquina, isso não é possível. O HMAC-SHA-256
//! continua resistente a colisão para quem não tem a chave, e o mesmo
//! conteúdo dá sempre o mesmo resumo no mesmo nó.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub const PREFIXO: &str = "hmac-sha256:";
const ROTULO: &[u8] = b"motor-contrato/resumo-permissao\0";
const ROTULO_IDENTIDADE: &[u8] = b"motor-contrato/identidade-conta\0";

/// Tamanho da chave de resumo do nó, em bytes.
pub const TAMANHO_CHAVE: usize = 32;

fn novo_hmac(chave: &[u8; TAMANHO_CHAVE]) -> Hmac<Sha256> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(chave).expect("HMAC aceita chave de 32 bytes")
}

/// EP10-18 / C10-05.5: impressão local da identidade da conta no fornecedor.
/// `HMAC-SHA-256(chave_de_resumo_do_no, "motor-contrato/identidade-conta" || 0x00 || agente || 0x00 || rotulo_normalizado)`
/// em 64 dígitos hexadecimais minúsculos.
pub fn impressao_identidade_conta(
    chave: &[u8; TAMANHO_CHAVE],
    agente: &str,
    rotulo: &str,
) -> String {
    let norm = crate::contrato::normalizar_rotulo_identidade(rotulo);
    let mut m = novo_hmac(chave);
    m.update(ROTULO_IDENTIDADE);
    m.update(agente.as_bytes());
    m.update(&[0u8]);
    m.update(norm.as_bytes());
    let saida = m.finalize().into_bytes();
    saida.iter().map(|b| format!("{b:02x}")).collect()
}

/// EP10-18: rótulo curto que não identifica (os 8 primeiros caracteres de `impressao`).
pub fn rotulo_curto_identidade(impressao: &str) -> String {
    impressao.chars().take(8).collect()
}

fn mac(chave: &[u8; TAMANHO_CHAVE], params_crus: &[u8]) -> Hmac<Sha256> {
    let mut m = novo_hmac(chave);
    m.update(ROTULO);
    m.update(params_crus);
    m
}

/// Calcula o resumo de um pedido de permissão.
pub fn resumo(chave: &[u8; TAMANHO_CHAVE], params_crus: &[u8]) -> String {
    let saida = mac(chave, params_crus).finalize().into_bytes();
    format!("{PREFIXO}{}", URL_SAFE_NO_PAD.encode(saida))
}

/// Confere um resumo devolvido pelo servidor, em tempo constante.
pub fn confere(chave: &[u8; TAMANHO_CHAVE], params_crus: &[u8], devolvido: &str) -> bool {
    let Some(b64) = devolvido.strip_prefix(PREFIXO) else {
        return false;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) else {
        return false;
    };
    mac(chave, params_crus).verify_slice(&bytes).is_ok()
}

#[cfg(test)]
mod testes {
    use super::*;

    fn chave_exemplo() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    /// Vetor publicado em docs/contrato.md, seção 6.
    #[test]
    fn vetor_do_contrato() {
        let params = br#"{"sessionId":"s1","toolCall":{"toolCallId":"c1"},"options":[]}"#;
        assert_eq!(
            resumo(&chave_exemplo(), params),
            "hmac-sha256:GRNW5ZiuXuS5xXIiTx1ZTFUktqaAsQuOG5fw1MJgNDA"
        );
    }

    #[test]
    fn mesmo_conteudo_mesmo_resumo_e_um_byte_muda_tudo() {
        let k = chave_exemplo();
        let a = br#"{"a":1}"#;
        let b = br#"{"a": 1}"#; // mesmo JSON, bytes diferentes: resumo diferente
        assert_eq!(resumo(&k, a), resumo(&k, a));
        assert_ne!(resumo(&k, a), resumo(&k, b));
        assert!(confere(&k, a, &resumo(&k, a)));
        assert!(!confere(&k, b, &resumo(&k, a)));
        assert!(!confere(&k, a, "sha256:qualquer"));
        assert!(!confere(&k, a, "hmac-sha256:@@@"));
    }

    #[test]
    fn formato() {
        let r = resumo(&chave_exemplo(), b"x");
        assert!(r.starts_with(PREFIXO));
        assert_eq!(r.len(), PREFIXO.len() + 43);
    }
}
