//! Ponto local da ponte dos servidores de ferramentas e a conferência do
//! processo do outro lado (M-50).
//!
//! Linux: soquete Unix `0600` numa pasta `0700`, e o motor confere o
//! usuário de quem conecta (`SO_PEERCRED`) antes de atender.
//!
//! Windows (esqueleto): não cria ponto local nenhum e a conferência do outro
//! lado recusa sempre. Sem ponte, sessão com servidor de ferramentas não
//! abre.

use std::future::Future;
use std::io;
use std::path::Path;

use tokio::io::{AsyncRead, AsyncWrite};

/// A interface por sistema.
pub trait PonteLocal {
    type Ouvinte: Send + 'static;
    type Fluxo: AsyncRead + AsyncWrite + Send + 'static;
    /// Cria o ponto local, só do dono, em `p` (a pasta já é privada).
    fn ouvir(p: &Path) -> io::Result<Self::Ouvinte>;
    /// Conecta ao ponto local em `p`.
    fn conectar(p: &Path) -> impl Future<Output = io::Result<Self::Fluxo>> + Send;
    /// Espera a próxima conexão.
    fn aceitar(o: &Self::Ouvinte) -> impl Future<Output = io::Result<Self::Fluxo>> + Send;
    /// M-50: o processo do outro lado é do dono do nó?
    fn conferir_par(f: &Self::Fluxo) -> Result<(), String>;
    /// Lado do agente (`motor ponte-mcp`): copia stdio ↔ ponto local.
    fn rodar_cliente(p: &Path) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
pub type Atual = linux::Linux;
#[cfg(windows)]
pub type Atual = windows::Windows;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::future::Future;
    use std::io;
    use std::path::Path;

    use tokio::net::{UnixListener, UnixStream};

    pub struct Linux;

    impl super::PonteLocal for Linux {
        type Ouvinte = UnixListener;
        type Fluxo = UnixStream;

        fn ouvir(p: &Path) -> io::Result<UnixListener> {
            let _ = std::fs::remove_file(p);
            let ouvinte = UnixListener::bind(p)?;
            std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            Ok(ouvinte)
        }

        #[allow(clippy::manual_async_fn)]
        fn conectar(p: &Path) -> impl Future<Output = io::Result<UnixStream>> + Send {
            let p = p.to_path_buf();
            async move { UnixStream::connect(p).await }
        }

        #[allow(clippy::manual_async_fn)]
        fn aceitar(o: &UnixListener) -> impl Future<Output = io::Result<UnixStream>> + Send {
            async move { o.accept().await.map(|(s, _)| s) }
        }

        fn conferir_par(s: &UnixStream) -> Result<(), String> {
            let eu = crate::caminhos::uid();
            match s.peer_cred() {
                Ok(c) if c.uid() == eu => Ok(()),
                Ok(c) => Err(format!("conexão de outro usuário (uid {})", c.uid())),
                Err(e) => Err(format!("sem a credencial de quem conectou: {e}")),
            }
        }

        fn rodar_cliente(p: &Path) -> io::Result<()> {
            use std::io::{Read, Write};
            let s = std::os::unix::net::UnixStream::connect(p)?;
            let mut s2 = s.try_clone()?;
            std::thread::spawn(move || {
                let mut entrada = std::io::stdin();
                let mut buf = [0u8; 65536];
                loop {
                    match entrada.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s2.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = s2.shutdown(std::net::Shutdown::Write);
            });
            let mut s = s;
            let mut saida = std::io::stdout();
            let mut buf = [0u8; 65536];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        saida.write_all(&buf[..n])?;
                        saida.flush()?;
                    }
                }
            }
            Ok(())
        }
    }
}

/// Esqueleto do Windows: recusa tudo. Rust puro, compilado também nos
/// testes do Linux.
#[cfg(any(windows, test))]
pub mod windows {
    use std::future::Future;
    use std::io;
    use std::path::Path;

    use crate::sistema::recusa_windows;

    pub struct Windows;

    pub(crate) fn motivo() -> String {
        recusa_windows(
            "o ponto local da ponte e a conferência do processo do outro lado",
            "M-50",
        )
    }

    fn erro() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, motivo())
    }

    impl super::PonteLocal for Windows {
        type Ouvinte = ();
        /// Só para dar tipo à interface: o esqueleto nunca produz um.
        type Fluxo = tokio::io::DuplexStream;

        fn ouvir(_: &Path) -> io::Result<()> {
            Err(erro())
        }
        #[allow(clippy::manual_async_fn)]
        fn conectar(_: &Path) -> impl Future<Output = io::Result<tokio::io::DuplexStream>> + Send {
            async { Err(erro()) }
        }
        #[allow(clippy::manual_async_fn)]
        fn aceitar(_: &()) -> impl Future<Output = io::Result<tokio::io::DuplexStream>> + Send {
            async { Err(erro()) }
        }
        fn conferir_par(_: &tokio::io::DuplexStream) -> Result<(), String> {
            Err(motivo())
        }
        fn rodar_cliente(_: &Path) -> io::Result<()> {
            Err(erro())
        }
    }
}

#[cfg(test)]
mod testes {
    use super::PonteLocal;
    use super::windows::Windows;

    /// Esqueleto do Windows: não liga ponte, não aceita conexão, e a
    /// conferência do outro lado recusa até um fluxo do próprio processo.
    #[tokio::test]
    async fn esqueleto_windows_recusa_ponte() {
        let d = std::env::temp_dir().join(format!("motor-unid-win-ponte-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        crate::caminhos::criar_pasta_privada(&d).unwrap();
        let p = d.join("x.sock");
        let e = Windows::ouvir(&p).unwrap_err();
        assert!(
            e.to_string().contains("M-50") && e.to_string().contains("recusa"),
            "{e}"
        );
        assert!(!p.exists(), "o esqueleto não cria o ponto local");
        assert!(Windows::conectar(&p).await.is_err());
        assert!(Windows::aceitar(&()).await.is_err());
        let (a, _b) = tokio::io::duplex(64);
        assert!(Windows::conferir_par(&a).unwrap_err().contains("M-50"));
        assert!(Windows::rodar_cliente(&p).is_err());
        // No Linux, o mesmo ponto liga e a conexão do próprio dono passa.
        let o = super::Atual::ouvir(&p).unwrap();
        let _c = tokio::net::UnixStream::connect(&p).await.unwrap();
        let s = super::Atual::aceitar(&o).await.unwrap();
        assert!(super::Atual::conferir_par(&s).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
