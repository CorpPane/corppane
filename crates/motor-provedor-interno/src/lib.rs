#![forbid(unsafe_code)]
//! Adaptador interno isolado do motor (`C12-01`..`C12-24`).
//!
//! Mantém toda a lógica de transporte JSON-RPC próprio, máquina de fim de turno
//! real, guarda de integridade pré-execução, gestão do log privado de sessão e
//! resolução determinística de grupos de cota estritamente fora de `motor-acp`.

pub mod classificador;
pub mod grupos;
pub mod integridade;
pub mod log_sessao;
pub mod transporte;
pub mod turno;
pub mod uso;
pub mod verificacao;

/// Versão padrão do protocolo anunciada no aperto de mão.
pub const VERSAO_PROTOCOLO_INTERNO: u16 = 1;

/// Teto de leitura por linha JSON-RPC na saída padrão do processo filho (64 MiB, `C12-23.2`).
pub const TETO_LINHA_BYTES: usize = 64 * 1024 * 1024;

/// Teto da fatia do turno lida do log privado da sessão (64 KiB, `C12-05.2`, `C12-23.2`).
pub const TETO_LOG_FATIA_BYTES: u64 = 64 * 1024;

/// Teto normal em disco para o log privado da sessão (4 MiB, `C12-05.2`, `C12-22`).
pub const TETO_LOG_NORMAL_BYTES: u64 = 4 * 1024 * 1024;

/// Teto duro de emergência em disco para o log privado da sessão (16 MiB, `C12-05.2`).
pub const TETO_LOG_DURO_BYTES: u64 = 16 * 1024 * 1024;

/// Padrões e faixas normativas de `C12-07`, `C12-08` e `C12-09`.
pub const PRAZO_SOSSEGO_MS_PADRAO: u64 = 2_500;
pub const PRAZO_SOSSEGO_MS_MIN: u64 = 500;
pub const PRAZO_SOSSEGO_MS_MAX: u64 = 30_000;

pub const PRAZO_PASSO_SEM_USO_MS_PADRAO: u64 = 5_000;
pub const PRAZO_PASSO_SEM_USO_MS_MIN: u64 = 1_000;
pub const PRAZO_PASSO_SEM_USO_MS_MAX: u64 = 60_000;

pub const PRAZO_COMANDO_TURNO_S_PADRAO: u64 = 3_600;
pub const PRAZO_COMANDO_TURNO_S_MIN: u64 = 60;
pub const PRAZO_COMANDO_TURNO_S_MAX: u64 = 3_600;

pub const MAX_TURNOS_ESPONTANEOS_PADRAO: u32 = 20;
pub const MAX_TURNOS_ESPONTANEOS_MIN: u32 = 1;
pub const MAX_TURNOS_ESPONTANEOS_MAX: u32 = 100;

/// Teto duro de trabalho em segundo plano (`CONV-88`, `C12-08`: 6 horas).
pub const TETO_SEGUNDO_PLANO_S: u64 = 21_600;
