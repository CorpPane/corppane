//! Canal de atualização (`estavel`/`previa`), movido sem mudança de
//! `nucleo_redesenho::atualizacao_p11::manifesto` (`D2-C`), que o reexporta.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanalAtualizacao {
    Estavel,
    Previa,
}

impl CanalAtualizacao {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Estavel => "estavel",
            Self::Previa => "previa",
        }
    }

    pub fn de_str(valor: &str) -> Option<Self> {
        match valor {
            "estavel" => Some(Self::Estavel),
            "previa" => Some(Self::Previa),
            _ => None,
        }
    }
}
