//! O resto do que depende do sistema: espaço livre no disco do
//! armazenamento (M-72), trava exclusiva do armazenamento (M-17, M-22),
//! nome da máquina no pareamento (M-2) e o sinal de término do motor.
//!
//! Windows (esqueleto): espaço livre e trava recusam (o armazenamento não
//! abre); o nome da máquina fica "desconhecida"; o término é só o Ctrl+C.

use std::fs::File;
use std::future::Future;
use std::io;
use std::path::Path;

/// A interface por sistema.
pub trait Diversos {
    /// Bytes livres, para quem não é administrador, no disco de `p`.
    fn espaco_livre(p: &Path) -> io::Result<u64>;
    /// `(total_bytes, livre_bytes)` no disco de `p` (`statvfs`).
    fn espaco_disco(p: &Path) -> io::Result<(u64, u64)>;
    /// Trava exclusiva, sem esperar, no arquivo aberto.
    fn trava_exclusiva(f: &File) -> io::Result<()>;
    /// Nome da máquina.
    fn nome_da_maquina() -> io::Result<String>;
    /// Termina quando o sistema pede ao motor para sair.
    fn esperar_termino() -> impl Future<Output = ()> + Send;
}

#[cfg(target_os = "linux")]
pub type Atual = linux::Linux;
#[cfg(windows)]
pub type Atual = windows::Windows;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::fs::File;
    use std::future::Future;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    pub struct Linux;

    impl super::Diversos for Linux {
        fn espaco_livre(p: &Path) -> io::Result<u64> {
            Self::espaco_disco(p).map(|(_, livre)| livre)
        }

        fn espaco_disco(p: &Path) -> io::Result<(u64, u64)> {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "caminho com byte nulo")
            })?;
            // SAFETY: caminho terminado em nulo e estrutura zerada do tamanho certo.
            let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::statvfs(c.as_ptr(), &mut s) };
            if r == 0 {
                let fr = s.f_frsize as u64;
                Ok((
                    (s.f_blocks as u64).saturating_mul(fr),
                    (s.f_bavail as u64).saturating_mul(fr),
                ))
            } else {
                Err(io::Error::last_os_error())
            }
        }

        fn trava_exclusiva(f: &File) -> io::Result<()> {
            // SAFETY: flock num descritor aberto e válido.
            let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        fn nome_da_maquina() -> io::Result<String> {
            let mut b = [0u8; 256];
            // SAFETY: buffer válido com o tamanho certo.
            let r = unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len()) };
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
            let fim = b.iter().position(|x| *x == 0).unwrap_or(b.len());
            Ok(String::from_utf8_lossy(&b[..fim]).into_owned())
        }

        #[allow(clippy::manual_async_fn)]
        fn esperar_termino() -> impl Future<Output = ()> + Send {
            async {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("sinal");
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
        }
    }
}

/// Esqueleto do Windows. Rust puro, compilado também nos testes do Linux.
#[cfg(any(windows, test))]
pub mod windows {
    use std::fs::File;
    use std::future::Future;
    use std::io;
    use std::path::Path;

    use crate::sistema::recusa_windows;

    pub struct Windows;

    pub(crate) fn motivo() -> String {
        recusa_windows(
            "a conferência de espaço livre e a trava do armazenamento",
            "M-72, M-17",
        )
    }

    fn erro() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, motivo())
    }

    impl super::Diversos for Windows {
        fn espaco_livre(_: &Path) -> io::Result<u64> {
            Err(erro())
        }
        fn espaco_disco(_: &Path) -> io::Result<(u64, u64)> {
            Err(erro())
        }
        fn trava_exclusiva(_: &File) -> io::Result<()> {
            Err(erro())
        }
        fn nome_da_maquina() -> io::Result<String> {
            Err(erro())
        }
        #[allow(clippy::manual_async_fn)]
        fn esperar_termino() -> impl Future<Output = ()> + Send {
            async {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
}

#[cfg(test)]
mod testes {
    use super::Diversos;
    use super::windows::Windows;

    /// Esqueleto do Windows: espaço livre e trava recusam, mesmo onde o
    /// Linux responde.
    #[test]
    fn esqueleto_windows_recusa_disco_e_trava() {
        let d = std::env::temp_dir();
        assert!(super::Atual::espaco_livre(&d).is_ok());
        let e = Windows::espaco_livre(&d).unwrap_err();
        assert!(
            e.to_string().contains("M-72") && e.to_string().contains("recusa"),
            "{e}"
        );
        let p = d.join(format!("motor-unid-win-trava-{}", std::process::id()));
        let f = std::fs::File::create(&p).unwrap();
        assert!(Windows::trava_exclusiva(&f).is_err());
        assert!(
            super::Atual::trava_exclusiva(&f).is_ok(),
            "o esqueleto não deixou a trava presa"
        );
        assert!(Windows::nome_da_maquina().is_err());
        drop(f);
        std::fs::remove_file(&p).unwrap();
    }
}
