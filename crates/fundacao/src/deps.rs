//! Fachada central de dependências e resolução de diretório base da fundação.
//!
//! Substitui o carregador dinâmico em tempo de execução da versão original por
//! reexportações tipadas em tempo de compilação, removendo dependências MPL-2.0
//! descontinuadas (como clientes VNC em navegador) e caminhos fixos externos.

use std::path::{Path, PathBuf};

pub use serde;
pub use serde_json;
pub use sqlx;
pub use tokio;

pub use crate::recusa::Recusa;

/// Versão compilada da crate de fundação.
pub const VERSAO_FUNDACAO: &str = env!("CARGO_PKG_VERSION");

/// Manifesto estático das escolhas de dependência da fundação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoliticaDependencias {
    pub somente_licencas_permissivas: bool,
    pub vnc_terceiro_abolido: bool,
    pub motor_sql: &'static str,
}

pub const POLITICA_DEPENDENCIAS: PoliticaDependencias = PoliticaDependencias {
    somente_licencas_permissivas: true,
    vnc_terceiro_abolido: true,
    motor_sql: "sqlx-sqlite",
};

/// Resolve o diretório de ambiente a partir de uma variável opcional, caindo no
/// caminho padrão quando ausente ou vazia.
pub fn resolver_raiz(ambiente: Option<&str>, fallback: &Path) -> PathBuf {
    match ambiente {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => fallback.to_path_buf(),
    }
}
