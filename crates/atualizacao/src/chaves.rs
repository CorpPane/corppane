//! Par de chaves públicas Minisign fixadas e o contrato do verificador, movidos sem mudança de
//! `nucleo_redesenho::atualizacao_p11::manifesto` (`D2-C`), que os reexporta.

use nucleo_recusa::Recusa;

use crate::base::eh_hex_exato;

/// Uma chave pública Minisign Ed25519 compilada/fixada em modo offline (`C8-06.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavePublicaMinisignPinada {
    pub key_id: String,
    pub chave_publica_b64: String,
}

/// Par estritamente fechado de exatamente `2` chaves públicas offline (`chave_primaria` + `chave_rotacao`).
/// Nunca aceita chaves externas recebidas do servidor de releases, cabeçalhos HTTP ou API (`P11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavesPublicasPinadas {
    chave_primaria: ChavePublicaMinisignPinada,
    chave_rotacao: ChavePublicaMinisignPinada,
}

impl ChavesPublicasPinadas {
    pub fn novas(
        chave_primaria: ChavePublicaMinisignPinada,
        chave_rotacao: ChavePublicaMinisignPinada,
    ) -> Result<Self, Recusa> {
        validar_chave_pinada(&chave_primaria)?;
        validar_chave_pinada(&chave_rotacao)?;
        if chave_primaria
            .key_id
            .eq_ignore_ascii_case(&chave_rotacao.key_id)
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: chave_primaria e chave_rotacao devem ter key_id distintos",
            ));
        }
        Ok(Self {
            chave_primaria: ChavePublicaMinisignPinada {
                key_id: chave_primaria.key_id.to_ascii_lowercase(),
                chave_publica_b64: chave_primaria.chave_publica_b64,
            },
            chave_rotacao: ChavePublicaMinisignPinada {
                key_id: chave_rotacao.key_id.to_ascii_lowercase(),
                chave_publica_b64: chave_rotacao.chave_publica_b64,
            },
        })
    }

    pub fn chave_primaria(&self) -> &ChavePublicaMinisignPinada {
        &self.chave_primaria
    }

    pub fn chave_rotacao(&self) -> &ChavePublicaMinisignPinada {
        &self.chave_rotacao
    }

    pub fn ambas(&self) -> [&ChavePublicaMinisignPinada; 2] {
        [&self.chave_primaria, &self.chave_rotacao]
    }

    pub fn buscar_por_key_id(&self, key_id: &str) -> Option<&ChavePublicaMinisignPinada> {
        let norm = key_id.to_ascii_lowercase();
        if self.chave_primaria.key_id == norm {
            Some(&self.chave_primaria)
        } else if self.chave_rotacao.key_id == norm {
            Some(&self.chave_rotacao)
        } else {
            None
        }
    }
}

fn validar_chave_pinada(chave: &ChavePublicaMinisignPinada) -> Result<(), Recusa> {
    if !eh_hex_exato(&chave.key_id, 16, false) {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: key_id Minisign pinado deve ter exatamente 16 hex",
        ));
    }
    if chave.chave_publica_b64.is_empty()
        || chave.chave_publica_b64.len() > 256
        || chave
            .chave_publica_b64
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: chave pública Minisign pinada inválida",
        ));
    }
    Ok(())
}

/// Resultado da verificação criptográfica offline de um `.minisig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssinaturaMinisignVerificada {
    pub key_id: String,
    pub trusted_comment: String,
}

/// Trait puro de verificação Minisign Ed25519 (isolando `minisign-verify` para promoção em `D1-WIRE`).
pub trait VerificadorAssinaturaMinisign: Send + Sync {
    fn verificar(
        &self,
        mensagem: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
    ) -> Result<AssinaturaMinisignVerificada, Recusa>;
}
