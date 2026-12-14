//! Convite de nó (`docs/multi-instalacao.md`, I3): leitura do texto que a tela do servidor dá
//! junto com o código de pareamento.
//!
//! ```text
//! corppane-convite:1.<endereço>.<código>.<chave do servidor>[.<raiz TLS>]
//! ```
//!
//! Endereço, chave e raiz em base64url sem preenchimento; o código como a tela mostra. Quem
//! monta é o `servico` (`crates/servico/src/convite.rs`), com o mesmo vetor de teste.
//!
//! O que o convite muda no `motor parear`:
//! - a chave pública que o servidor devolver no `pareado` tem de ser a do convite; se não for,
//!   nada é guardado;
//! - com a raiz TLS, o motor confia **só** nela para falar com esse servidor (no pareamento e
//!   depois, porque ela fica no pareamento), em vez das raízes do sistema.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub const PREFIXO: &str = "corppane-convite:";
/// Teto do texto inteiro (a raiz é a parte maior; o `servico` limita a 4 KiB de DER).
pub const TETO_TEXTO: usize = 8 * 1024;
/// Teto do certificado raiz em DER.
pub const TETO_RAIZ_DER: usize = 4096;
/// Teto do endereço.
const TETO_ENDERECO: usize = 512;

/// O convite já conferido na forma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Convite {
    pub endereco: String,
    pub codigo: String,
    pub chave_servidor: [u8; 32],
    pub raiz_tls: Option<Vec<u8>>,
}

fn de_b64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// `XXXX-XXXX-XXXX` no alfabeto do código (Crockford, sem I, L, O, U). Minúsculas viram
/// maiúsculas, como a pessoa pode ter digitado.
fn codigo_valido(c: &str) -> Option<String> {
    let c = c.to_ascii_uppercase();
    let partes: Vec<&str> = c.split('-').collect();
    let ok = partes.len() == 3
        && partes.iter().all(|p| {
            p.len() == 4
                && p.bytes().all(|b| {
                    b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b))
                })
        });
    ok.then_some(c)
}

/// Lê e confere a forma do convite. Espaços e quebras de linha nas pontas são ignorados.
pub fn ler(texto: &str) -> Result<Convite, String> {
    let t = texto.trim();
    if t.len() > TETO_TEXTO {
        return Err("convite grande demais".into());
    }
    let resto = t
        .strip_prefix(PREFIXO)
        .ok_or("isto não é um convite (falta o começo corppane-convite:)")?;
    let partes: Vec<&str> = resto.split('.').collect();
    let (versao, endereco, codigo, chave, raiz) = match partes.as_slice() {
        [v, e, c, k] => (*v, *e, *c, *k, None),
        [v, e, c, k, r] => (*v, *e, *c, *k, Some(*r)),
        _ => return Err("convite com partes a mais ou a menos".into()),
    };
    if versao != "1" {
        return Err(format!(
            "versão do convite {versao:?} desconhecida; atualize o motor"
        ));
    }
    let endereco = de_b64(endereco)
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|e| e.len() <= TETO_ENDERECO && !e.chars().any(char::is_control))
        .ok_or("endereço do convite ilegível")?;
    if !endereco.starts_with("wss://") || crate::tls::separar_endereco(&endereco).is_none() {
        return Err("o endereço do convite não é wss://".into());
    }
    let codigo = codigo_valido(codigo).ok_or("código do convite com forma errada")?;
    let chave_servidor: [u8; 32] = de_b64(chave)
        .and_then(|b| b.try_into().ok())
        .ok_or("chave do servidor no convite ilegível")?;
    let raiz_tls = match raiz {
        None => None,
        Some(r) => {
            let der = de_b64(r)
                .filter(|d| !d.is_empty() && d.len() <= TETO_RAIZ_DER)
                .ok_or("raiz TLS do convite ilegível")?;
            Some(der)
        }
    };
    Ok(Convite {
        endereco,
        codigo,
        chave_servidor,
        raiz_tls,
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    /// O mesmo vetor de `crates/servico/src/convite.rs`.
    const VETOR: &str = "corppane-convite:1.d3NzOi8vbWVzdHJlLmV4ZW1wbG86ODQ0My9jb250cmF0bw.ABCD-EFGH-JKMN.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

    #[test]
    fn le_o_vetor_do_servico() {
        let c = ler(VETOR).unwrap();
        assert_eq!(c.endereco, "wss://mestre.exemplo:8443/contrato");
        assert_eq!(c.codigo, "ABCD-EFGH-JKMN");
        assert_eq!(c.chave_servidor, [7u8; 32]);
        assert_eq!(c.raiz_tls, None);
        let r = ler(&format!("  {VETOR}.MIIB\n")).unwrap();
        assert_eq!(r.raiz_tls, Some(vec![0x30, 0x82, 0x01]));
    }

    #[test]
    fn codigo_em_minusculas_vale() {
        let t = VETOR.replace("ABCD-EFGH-JKMN", "abcd-efgh-jkmn");
        assert_eq!(ler(&t).unwrap().codigo, "ABCD-EFGH-JKMN");
    }

    #[test]
    fn recusas() {
        let casos = [
            ("", "começo"),
            ("corppane-convite:", "partes"),
            (&VETOR.replacen("convite:1.", "convite:2.", 1), "versão"),
            (&VETOR.replace("ABCD-EFGH-JKMN", "ABCD-EFGH-JKM"), "código"),
            (&VETOR.replace("ABCD-EFGH-JKMN", "ABCD-EFGH-JKMO"), "código"),
            (&VETOR.replace("ABCD-EFGH-JKMN", "ABCDEFGHJKMN"), "código"),
            (&VETOR.replace(".BwcH", ".AAAA.AAAA.BwcH"), "partes"),
            (&format!("{VETOR}."), "raiz"),
            (&format!("{VETOR}.***"), "raiz"),
            (
                &VETOR.replace("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc", "BwcH"),
                "chave",
            ),
            // `https://` no lugar de `wss://`.
            (
                &VETOR.replace(
                    "d3NzOi8vbWVzdHJlLmV4ZW1wbG86ODQ0My9jb250cmF0bw",
                    &URL_SAFE_NO_PAD.encode("https://mestre.exemplo:8443/contrato"),
                ),
                "wss",
            ),
            (&format!("{VETOR}.{}", "A".repeat(TETO_TEXTO)), "grande"),
        ];
        for (t, motivo) in casos {
            let e = ler(t).unwrap_err();
            assert!(e.contains(motivo), "{t:?}: {e} (esperava {motivo})");
        }
    }
}
