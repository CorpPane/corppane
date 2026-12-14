//! `nucleo-ajudante`: o processo privilegiado de lista fechada (`C3-28`..`C3-33`).
//!
//! Fatia C0 (transporte e leitura): servidor UDS com `SO_PEERCRED`, quadro de `64 KiB`, parse e
//! validação pelo protocolo que já existe (`nucleo_ajudante_fio::protocolo`), registro fechado das
//! operações ligadas e só duas delas, ambas de leitura: `rede_ler` (os quatro escopos) e
//! `isolamento_conferir { verificar }`. As outras `13` (e `aplicar_hidepid`) respondem
//! `nao_implementada` depois da validação inteira.
//!
//! `apps_n3`: `app_unidade_gerir` das unidades de plugin de nível 3 (F4), atrás de duas travas
//! (C1 e `[apps_n3] ligado`); sem elas não é localizado.
//!
//! Sem código inseguro (o workspace proíbe), sem `unwrap`/`expect`/pânico, sem shell.

#![forbid(unsafe_code)]

pub mod apps_n3;
pub mod comando;
pub mod config;
pub mod diario;
pub mod isolamento;
pub mod rede_ler;
pub mod registro;
pub mod servidor;

/// Versão do binário, devolvida na consulta de estado.
pub const VERSAO: &str = env!("CARGO_PKG_VERSION");
