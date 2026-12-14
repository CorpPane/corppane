//! Higiene (`TC13-28`, parte que cabe num teste): `forbid(unsafe_code)` intacto, backend `ring`
//! sem `key-rsa`/`aws-lc-rs`/OpenSSL, e a suíte oferecida só com o que a tabela `C13-11` admite.

use nucleo_servidores::cripto::{self, CHAVES_ACEITAS, CIFRAS_ACEITAS, KEX_CLIENTE, MACS_ACEITOS};

use super::comum::Res;

#[test]
fn tc13_28_forbid_unsafe_e_dependencias_do_transporte() -> Res {
    let lib = include_str!("../../src/lib.rs");
    assert!(lib.contains("#![forbid(unsafe_code)]"));
    let manifesto = include_str!("../../Cargo.toml");
    let russh = manifesto
        .lines()
        .find(|l| l.starts_with("russh = "))
        .ok_or("russh fora do manifesto")?;
    assert!(russh.contains("default-features = false"));
    assert!(russh.contains("\"ring\"") && russh.contains("\"flate2\""));
    for proibido in ["key-rsa", "aws-lc", "openssl", "rsa\""] {
        assert!(!russh.contains(proibido), "{proibido} no russh");
    }
    let codigo: String = manifesto
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for proibido in ["libssh2", "openssl", "aws-lc", "key-rsa"] {
        assert!(!codigo.contains(proibido), "{proibido} no manifesto");
    }
    Ok(())
}

#[test]
fn c13_11_oferta_do_cliente_fechada_e_imune_a_terrapin() -> Res {
    let cifras: Vec<&str> = CIFRAS_ACEITAS.iter().map(|c| c.as_ref()).collect();
    assert!(
        cifras
            .iter()
            .all(|c| c.starts_with("aes") && (c.contains("-gcm") || c.ends_with("-ctr"))),
        "{cifras:?}"
    );
    assert!(
        !cifras
            .iter()
            .any(|c| c.contains("chacha") || c.contains("cbc"))
    );
    let macs: Vec<&str> = MACS_ACEITOS.iter().map(|m| m.as_ref()).collect();
    assert!(
        macs.iter()
            .all(|m| m.starts_with("hmac-sha2-") && !m.contains("etm")),
        "{macs:?}"
    );
    let kex: Vec<&str> = KEX_CLIENTE.iter().map(|k| k.as_ref()).collect();
    assert!(kex.contains(&"kex-strict-c-v00@openssh.com"), "{kex:?}");
    assert!(!kex.iter().any(|k| k.contains("sha1")), "{kex:?}");
    let chaves: Vec<&str> = CHAVES_ACEITAS.iter().map(|a| a.as_str()).collect();
    assert_eq!(
        chaves,
        ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"]
    );
    let pref = cripto::preferencias_cliente();
    assert!(pref.key.iter().all(|a| CHAVES_ACEITAS.contains(a)));
    Ok(())
}
