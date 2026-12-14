//! Módulos da Onda 1 (Arquivos e Eventos): `drive`, `anexos`, `tarefas`, `eventos` e `escopo`.
//!
//! Sem `unsafe`, sem `unwrap`/`expect`/`panic!` em produção, com leitura limitada (`Read::take`),
//! validação estrita de caminhos/symlinks, permissões `0o600`/`0o750`, anti-IDOR em anexos e
//! gravação nativa da trilha de eventos no split SQLite (`nucleo.db` + `eventos.db`).

pub mod anexos;
pub mod c5;
pub mod drive;
pub mod escopo;
pub mod eventos;
pub mod tarefas;
pub mod texto;
