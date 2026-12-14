//! TLS estrito (M-3, M-67): só TLS 1.3, cadeia até as raízes do sistema e
//! nome do servidor conferido. Não há opção de desligar a verificação. As
//! raízes vêm de `rustls-native-certs`, que respeita `SSL_CERT_FILE` e
//! `SSL_CERT_DIR` como o resto do sistema (é assim que os testes confiam
//! na autoridade gerada na hora).

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

pub fn config_cliente() -> Result<Arc<ClientConfig>, String> {
    config_cliente_com_raiz(None)
}

/// Com `raiz` (certificado DER vindo do convite e guardado no pareamento, I3): **só** ela vale
/// como raiz, e as do sistema ficam de fora. Sem `raiz`: as do sistema, como sempre.
pub fn config_cliente_com_raiz(raiz: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let mut raizes = RootCertStore::empty();
    match raiz {
        Some(der) => raizes
            .add(rustls_pki_types::CertificateDer::from(der.to_vec()))
            .map_err(|e| format!("raiz TLS do pareamento recusada: {e}"))?,
        None => {
            let achadas = rustls_native_certs::load_native_certs();
            for c in achadas.certs {
                let _ = raizes.add(c);
            }
        }
    }
    if raizes.is_empty() {
        return Err("nenhuma raiz de certificado no sistema".into());
    }
    let provedor = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provedor)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(raizes)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Separa `wss://host:porta/caminho` (ou `https://`) em partes.
pub fn separar_endereco(url: &str) -> Option<(String, u16, String)> {
    let (resto, porta_padrao) = if let Some(r) = url.strip_prefix("wss://") {
        (r, 443)
    } else {
        (url.strip_prefix("https://")?, 443)
    };
    let (hostporta, caminho) = match resto.find('/') {
        Some(i) => (&resto[..i], &resto[i..]),
        None => (resto, "/"),
    };
    if hostporta.contains('@') || hostporta.is_empty() {
        return None;
    }
    let (host, porta) = match hostporta.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (h.to_owned(), p.parse().ok()?),
        _ => (hostporta.to_owned(), porta_padrao),
    };
    Some((
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        porta,
        caminho.to_owned(),
    ))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn enderecos() {
        assert_eq!(
            separar_endereco("wss://localhost:8443/x"),
            Some(("localhost".into(), 8443, "/x".into()))
        );
        assert_eq!(
            separar_endereco("https://ex.com"),
            Some(("ex.com".into(), 443, "/".into()))
        );
        assert_eq!(separar_endereco("http://ex.com"), None);
        assert_eq!(separar_endereco("https://u:s@ex.com/"), None);
    }
}
