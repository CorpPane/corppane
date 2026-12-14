//! Erro do protocolo do `ajudante`: os mesmos campos do `ErroC3` (envelope `S-44`), sem o resto
//! do `nucleo-equipe`. O `nucleo_equipe::c3` converte com `From<ErroProtocolo> for ErroC3`
//! campo a campo; o binário root só lê `codigo`.

use std::error::Error;
use std::fmt;

/// Erro tipado de validação do protocolo (`C3-29`, `C3-31`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroProtocolo {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    pub regra: Option<String>,
    pub detalhes: Option<Box<serde_json::Value>>,
    pub retry_after_s: Option<u64>,
}

impl ErroProtocolo {
    pub fn novo(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        pode_repetir: bool,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            regra: None,
            detalhes: None,
            retry_after_s: None,
        }
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_detalhes(mut self, detalhes: serde_json::Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn com_retry_after(mut self, retry_after_s: u64) -> Self {
        self.retry_after_s = Some(retry_after_s);
        self
    }

    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(400, codigo, mensagem, false)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(403, codigo, mensagem, false)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(409, codigo, mensagem, false)
    }

    pub fn grande_demais(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(413, codigo, mensagem, false)
    }

    pub fn muitas_requisicoes(
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        retry_after_s: u64,
    ) -> Self {
        Self::novo(429, codigo, mensagem, true).com_retry_after(retry_after_s)
    }
}

impl fmt::Display for ErroProtocolo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.codigo, self.status, self.mensagem)
    }
}

impl Error for ErroProtocolo {}
