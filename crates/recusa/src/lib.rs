//! Erro de domínio recusado com código HTTP e mensagem segura para interface.
//!
//! Crate mínimo e portável (`D2-C`): saiu de `nucleo-fundacao::recusa` para que crates
//! que compilam no Windows (`nucleo-desktop-core`, `nucleo-atualizacao`) usem o mesmo tipo.
//! A fundação o reexporta (`nucleo_fundacao::Recusa` e `nucleo_fundacao::recusa::Recusa`), então
//! quem já usava não muda nada e o `?` entre os crates continua valendo.

use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Pedido recusado com o status HTTP e a mensagem devolvida ao chamador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recusa {
    pub status: u16,
    pub mensagem: String,
}

impl Recusa {
    pub fn nova(status: u16, mensagem: impl Into<String>) -> Self {
        Self {
            status,
            mensagem: mensagem.into(),
        }
    }

    pub fn entrada_invalida(mensagem: impl Into<String>) -> Self {
        Self::nova(400, mensagem)
    }

    pub fn nao_autenticado(mensagem: impl Into<String>) -> Self {
        Self::nova(401, mensagem)
    }

    pub fn proibido(mensagem: impl Into<String>) -> Self {
        Self::nova(403, mensagem)
    }

    pub fn nao_encontrado(mensagem: impl Into<String>) -> Self {
        Self::nova(404, mensagem)
    }

    pub fn conflito(mensagem: impl Into<String>) -> Self {
        Self::nova(409, mensagem)
    }

    pub fn erro_interno(mensagem: impl Into<String>) -> Self {
        Self::nova(500, mensagem)
    }

    pub fn indisponivel(mensagem: impl Into<String>) -> Self {
        Self::nova(503, mensagem)
    }
}

impl fmt::Display for Recusa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.mensagem)
    }
}

impl Error for Recusa {}
