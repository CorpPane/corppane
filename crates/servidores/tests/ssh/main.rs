//! Integração contra `russh::server` real em `127.0.0.1:0` (`CADERNO-13` §12): `TC13-01`..`TC13-08`,
//! `TC13-10`, `TC13-11`, `TC13-15`, `TC13-16`, `TC13-18`..`TC13-20`, `TC13-26`, `TC13-28` no que cabe
//! sem o `servico`. `TC13-27` (DDL) e as políticas puras ficam em `tests/dominio.rs`.

#![forbid(unsafe_code)]

mod comum;
mod mock;
mod sftp_mock;
mod t_exec;
mod t_higiene;
mod t_pool;
mod t_redator_borda;
mod t_sftp;
mod t_tarefas;
mod t_transporte;
mod t_tuneis;
