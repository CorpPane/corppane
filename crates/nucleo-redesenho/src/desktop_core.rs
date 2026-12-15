//! Núcleo puro do App Desktop, reexportado de `nucleo-desktop-core` (`D2-C` fatia 2).
//!
//! O código mora em `crates/desktop-core`, crate portável que a casca `desktop/` compila no
//! Windows. Aqui fica o mesmo caminho de sempre (`nucleo_redesenho::desktop_core::…`, com os
//! submódulos), inclusive `ErroDesktop::para_recusa` e `From<ErroDesktop> for Recusa`: o
//! `Recusa` de lá é o mesmo tipo da fundação (crate `nucleo-recusa`).

pub use nucleo_desktop_core::*;
