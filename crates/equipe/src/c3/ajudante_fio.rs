//! Fio do `ajudante` (fatia C0). Mora em `nucleo_ajudante_fio::fio` desde a C0b; este módulo
//! reexporta tudo de lá e embrulha a única função que devolve erro de validação para devolver
//! [`ErroC3`]. Nenhum caminho de `use` mudou.

pub use nucleo_ajudante_fio::fio::*;

use crate::c3::ErroC3;

/// Ver [`nucleo_ajudante_fio::fio::classificar_quadro_ajudante`].
pub fn classificar_quadro_ajudante(quadro: &[u8]) -> Result<QuadroAjudante, ErroC3> {
    nucleo_ajudante_fio::fio::classificar_quadro_ajudante(quadro).map_err(ErroC3::from)
}
