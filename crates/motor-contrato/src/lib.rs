//! Definições do contrato de fio (`docs/contrato.md`, versão 1), comuns ao
//! motor e ao servidor (S-1). Esta crate não depende da camada do protocolo
//! de agentes (`motor-acp`, M-60), e por isso o servidor pode usá-la.
//!
//! - `contrato`: listas fechadas e envelope (M-7, M-15, M-16, M-30..M-32).
//! - `identidade`: chaves Ed25519 e transcrições do aperto de mão (M-1, M-2,
//!   M-4, M-6, M-67, M-68).

pub mod contrato;
pub mod identidade;
