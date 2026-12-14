//! Domínio puro de Servidores Remotos Conectados via SSH/SFTP/Túneis (`CADERNO-13` v1.1 — Fatia `S1-DOM`).
//!
//! Implementado sem código `unsafe`, sem `unwrap`/`expect`/`panic!`. Nasceu em
//! `crates/nucleo-redesenho/src/servidores_ssh/` (Frente 17) e foi promovido para este crate
//! na Frente 22 (`S2-CRATE`) sem mudança de comportamento: só os dois auxiliares de hexadecimal
//! que vinham de `nucleo-arquivos-eventos` passaram para [`util`], para o crate depender só de
//! `nucleo-fundacao` dentro do núcleo (`C13-06.2`, `M-60`).

pub mod importador_ssh_config;
pub mod migracoes_sql;
pub mod modelo;
pub mod politica_comandos;
pub mod redator;
pub mod repositorio;
pub mod sftp_e_tuneis;
pub mod ssrf_e_transporte;
pub mod util;
