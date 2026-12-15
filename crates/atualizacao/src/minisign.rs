//! Verificador Minisign real (`D1-A`): a crate `minisign-verify` (Frank Denis, MIT, sem
//! dependências) confere a assinatura Ed25519; aqui fica a forma estrita do `.minisig` e a
//! escolha da chave só entre as 2 fixadas.
//!
//! Aceita o formato padrão `ED` (pré-hash BLAKE2b-512, o que `minisign -S` gera hoje). O legado
//! `Ed` (Ed25519 sobre o arquivo inteiro, `minisign -S -l`) só com
//! [`VerificadorMinisign::aceitando_legado`], para quem já assina assim (o `servico` do C8).

use minisign_verify::{Error as ErroMinisign, PublicKey, Signature};
use nucleo_recusa::Recusa;

use crate::chaves::{
    AssinaturaMinisignVerificada, ChavePublicaMinisignPinada, ChavesPublicasPinadas,
    VerificadorAssinaturaMinisign,
};

/// Teto do `.minisig` inteiro: 4 linhas, a maior delas o comentário confiável.
pub const MAX_MINISIG_BYTES: usize = 4 * 1024;

const PREFIXO_NAO_CONFIAVEL: &str = "untrusted comment: ";
const PREFIXO_CONFIAVEL: &str = "trusted comment: ";

/// Verificador Minisign Ed25519 contra o par de chaves fixadas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerificadorMinisign {
    aceitar_legado: bool,
}

impl VerificadorMinisign {
    /// Só o formato pré-hash `ED`.
    pub const fn novo() -> Self {
        Self {
            aceitar_legado: false,
        }
    }

    /// `ED` e também o legado `Ed` (`minisign -S -l`).
    pub const fn aceitando_legado() -> Self {
        Self {
            aceitar_legado: true,
        }
    }
}

fn invalida(m: &str) -> Recusa {
    Recusa::nova(422, format!("atualizacao.assinatura_invalida: {m}"))
}

/// Confere a forma do `.minisig` antes de entregá-lo à biblioteca, que é tolerante (ignora
/// linhas a mais e aceita qualquer primeira linha): exatamente 4 linhas, com `\n` ou `\r\n`,
/// e só uma quebra final opcional.
fn conferir_forma(minisig: &str) -> Result<(), Recusa> {
    if minisig.len() > MAX_MINISIG_BYTES {
        return Err(invalida(".minisig excede 4 KiB"));
    }
    let b = minisig.as_bytes();
    if b.iter()
        .enumerate()
        .any(|(i, &c)| c == b'\r' && b.get(i + 1) != Some(&b'\n'))
    {
        return Err(invalida("quebra de linha solta (\\r) no .minisig"));
    }
    let corpo = minisig
        .strip_suffix("\r\n")
        .or_else(|| minisig.strip_suffix('\n'))
        .unwrap_or(minisig);
    let linhas: Vec<&str> = corpo
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let [l0, l1, l2, l3] = linhas.as_slice() else {
        return Err(invalida(".minisig deve ter exatamente 4 linhas"));
    };
    if !l0.starts_with(PREFIXO_NAO_CONFIAVEL) {
        return Err(invalida("primeira linha do .minisig fora da forma"));
    }
    if !l2.starts_with(PREFIXO_CONFIAVEL) {
        return Err(invalida("comentário confiável ausente"));
    }
    for l in [l1, l3] {
        if l.is_empty()
            || !l
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(invalida("linha de assinatura fora de base64"));
        }
    }
    Ok(())
}

fn chave_publica(chave: &ChavePublicaMinisignPinada) -> Result<PublicKey, Recusa> {
    PublicKey::from_base64(&chave.chave_publica_b64)
        .map_err(|_| invalida("chave pública fixada ilegível"))
}

impl VerificadorAssinaturaMinisign for VerificadorMinisign {
    fn verificar(
        &self,
        mensagem: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
    ) -> Result<AssinaturaMinisignVerificada, Recusa> {
        conferir_forma(assinatura_minisig)?;
        let assinatura = Signature::decode(assinatura_minisig).map_err(|e| match e {
            ErroMinisign::UnsupportedAlgorithm => invalida("algoritmo de assinatura desconhecido"),
            _ => invalida(".minisig ilegível"),
        })?;
        // A biblioteca recusa com `UnexpectedKeyId` a chave que não assinou: tenta-se cada uma
        // das 2 fixadas, e só elas. Chave de fora (do servidor, de cabeçalho) nunca entra.
        for chave in chaves_pinadas.ambas() {
            match chave_publica(chave)?.verify(mensagem, &assinatura, self.aceitar_legado) {
                Ok(()) => {
                    return Ok(AssinaturaMinisignVerificada {
                        key_id: chave.key_id.clone(),
                        trusted_comment: assinatura.trusted_comment().to_owned(),
                    });
                }
                Err(ErroMinisign::UnexpectedKeyId) => {}
                Err(ErroMinisign::UnexpectedAlgorithm) => {
                    return Err(invalida(
                        "assinatura legada (Ed) recusada; assine no formato pré-hash (ED)",
                    ));
                }
                Err(_) => return Err(invalida("assinatura Ed25519 não confere")),
            }
        }
        Err(invalida("assinada por chave fora das 2 fixadas"))
    }
}
