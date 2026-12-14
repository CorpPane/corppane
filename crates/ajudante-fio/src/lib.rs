#![forbid(unsafe_code)]
//! Protocolo e fio do `ajudante` privilegiado (`C3-28..C3-33`), num crate só de `serde` e
//! `serde_json`, para o binário root (`nucleo-ajudante`) não puxar o `nucleo-equipe` (`sqlx`,
//! `aes-gcm`, `tokio`) nem a fundação (`reqwest`, `url`).
//!
//! - [`protocolo`]: envelope do pedido, as `15` operações, a matriz `6 × 15` de dupla validação
//!   e os validadores (antes `nucleo_equipe::c3::ajudante`);
//! - [`fio`]: quadro, consulta de estado e resposta tipada (antes `nucleo_equipe::c3::ajudante_fio`);
//! - [`unidade_plugin_n3`]: pedido e unidades `orq-app@pl…` dos plugins de nível 3 (F4);
//! - [`validadores`] e [`ip_reservado`]: o que os dois usavam do `c3` e da fundação.
//!
//! O `nucleo_equipe::c3::ajudante` e o `nucleo_equipe::c3::ajudante_fio` continuam existindo e
//! reexportam tudo daqui: nenhum `use` de fora mudou.

pub mod erro;
pub mod fio;
pub mod ip_reservado;
pub mod protocolo;
pub mod unidade_plugin_n3;
pub mod validadores;

pub use erro::ErroProtocolo;
