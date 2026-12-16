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

use motor_contrato::identidade::ParDoNo;
use serde::Serialize;

use crate::util::{b64, sha256_hex};

/// Prefixo fixo do convite.
pub const PREFIXO: &str = "corppane-convite:";
/// Versão do formato.
pub const VERSAO: &str = "1";

/// Prefixo do convite criptográfico da Extensão Chrome.
pub const PREFIXO_CHROME: &str = "corppane-chrome:";
/// Versão do convite da Extensão Chrome.
pub const VERSAO_CHROME: &str = "1";
/// Domínio de assinatura Ed25519 do payload do convite Chrome.
pub const DOMINIO_ASSINATURA_CONVITE_CHROME: &str = "corppane-chrome-convite\0v1\0";
/// Domínio de assinatura Ed25519 da prova de servidor no `POST /extensao/parear`.
pub const DOMINIO_ASSINATURA_PAREAR_CHROME: &str = "corppane-chrome-parear\0v1\0";

#[derive(Serialize)]
struct CargaConviteChrome<'a> {
    v: u8,
    u: &'a str,
    s: &'a str,
    k: &'a str,
    e: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<i64>,
}

/// Monta o convite criptográfico assinado (`corppane-chrome:1.<payload>.<sig>`) e o link
/// completo (`https://<servidor>/#corppane-chrome:1.<payload>.<sig>`) para a Extensão Chrome.
pub fn formatar_chrome(
    url_servidor: &str,
    segredo: &str,
    chave_servidor: &ParDoNo,
    expira_em: i64,
    nome_sugerido: Option<&str>,
    sessao_id: Option<i64>,
) -> Result<(String, String), String> {
    let url_limpa = url_servidor.trim().trim_end_matches('/');
    let chave_pub = b64(&chave_servidor.publica());
    let nome = nome_sugerido.map(str::trim).filter(|x| !x.is_empty());
    let carga = CargaConviteChrome {
        v: 1,
        u: url_limpa,
        s: segredo,
        k: &chave_pub,
        e: expira_em,
        n: nome,
        sid: sessao_id,
    };
    let json_bytes = serde_json::to_vec(&carga).map_err(|e| e.to_string())?;
    let payload_b64 = b64(&json_bytes);
    let msg = format!("{DOMINIO_ASSINATURA_CONVITE_CHROME}{payload_b64}");
    let sig_b64 = b64(&chave_servidor.assinar_bytes(msg.as_bytes()));
    let convite = format!("{PREFIXO_CHROME}{VERSAO_CHROME}.{payload_b64}.{sig_b64}");
    let link_conexao = format!("{url_limpa}/#{convite}");
    Ok((convite, link_conexao))
}

/// Assina a prova mútua do servidor devolvida no `POST /api/v1/conexoes/navegadores/extensao/parear`
/// vinculando o segredo consumido, o `nonce_extensao` e o token emitido, sem expor nenhum segredo.
pub fn assinar_prova_parear_chrome(
    chave_servidor: &ParDoNo,
    codigo: &str,
    nonce_extensao: &str,
    token: &str,
) -> String {
    let msg = format!(
        "{DOMINIO_ASSINATURA_PAREAR_CHROME}{}\0{nonce_extensao}\0{}",
        sha256_hex(codigo.as_bytes()),
        sha256_hex(token.as_bytes()),
    );
    b64(&chave_servidor.assinar_bytes(msg.as_bytes()))
}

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

    #[test]
    fn chrome_convite_e_prova_assinados_deterministico() {
        let par = ParDoNo::da_semente(&[7u8; 32]);
        let segredo = "CPC-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let (convite, link) = formatar_chrome(
            "https://portal.exemplo.com/",
            segredo,
            &par,
            1_797_500_000_000,
            Some("Chrome Trabalho"),
            Some(42),
        )
        .unwrap();
        assert!(convite.starts_with("corppane-chrome:1."));
        assert_eq!(link, format!("https://portal.exemplo.com/#{convite}"));
        let partes: Vec<&str> = convite
            .strip_prefix(PREFIXO_CHROME)
            .unwrap()
            .split('.')
            .collect();
        assert_eq!(partes.len(), 3);
        assert_eq!(partes[0], "1");
        assert!(!convite.contains(char::is_whitespace));

        let payload_bytes = crate::util::de_b64(partes[1]).unwrap();
        let payload_json: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(payload_json["v"], 1);
        assert_eq!(payload_json["u"], "https://portal.exemplo.com");
        assert_eq!(payload_json["s"], segredo);
        assert_eq!(payload_json["k"], b64(&par.publica()));
        assert_eq!(payload_json["e"], 1_797_500_000_000_i64);
        assert_eq!(payload_json["n"], "Chrome Trabalho");
        assert_eq!(payload_json["sid"], 42);

        let prova = assinar_prova_parear_chrome(
            &par,
            segredo,
            "nonce_teste_12345678",
            "orqchrome:token_teste_0123456789abcdef",
        );
        let sig_bytes = crate::util::de_b64(&prova).unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }
}
