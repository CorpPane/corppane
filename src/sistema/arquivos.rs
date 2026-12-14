//! Dono e permissão de arquivo e pasta (M-66, M-69, M-43).
//!
//! Linux: tudo o que o motor cria é só do dono (pasta `0700`, arquivo
//! `0600`); arquivo que o motor só lê vale só se for do dono e não for
//! gravável por grupo nem por outros, e a pasta dele também.
//!
//! Windows (esqueleto): toda função recusa. Sem a conferência de dono e de
//! lista de acesso, a política conta como ausente (M-11, M-69) e as
//! credenciais não são gravadas nem lidas (M-66, M-43).

use std::fs::File;
use std::io;
use std::path::Path;

/// A interface por sistema.
pub trait Arquivos {
    /// Cria a pasta (e as que faltam no caminho) só do dono. Recusa pasta
    /// que exista com outro dono.
    fn criar_pasta_privada(p: &Path) -> io::Result<()>;
    /// Grava um arquivo só do dono, de uma vez.
    fn gravar_privado(p: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Abre (ou cria) um arquivo só do dono, conferindo o dono.
    fn abrir_privado(p: &Path) -> io::Result<File>;
    /// M-69: o texto do arquivo, ou o motivo de não valer.
    fn ler_arquivo_do_dono(p: &Path) -> Result<String, String>;
}

#[cfg(target_os = "linux")]
pub type Atual = linux::Linux;
#[cfg(windows)]
pub type Atual = windows::Windows;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub struct Linux;

    /// UID efetivo do processo.
    pub fn uid() -> u32 {
        // SAFETY: geteuid não tem pré-condição e não falha.
        unsafe { libc::geteuid() }
    }

    impl super::Arquivos for Linux {
        fn criar_pasta_privada(p: &Path) -> io::Result<()> {
            fs::create_dir_all(p)?;
            let m = fs::metadata(p)?;
            if m.uid() != uid() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} é de outro usuário", p.display()),
                ));
            }
            if m.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }

        /// Arquivo temporário e troca, para nunca deixar arquivo pela metade
        /// nem com permissão aberta.
        fn gravar_privado(p: &Path, bytes: &[u8]) -> io::Result<()> {
            let tmp = p.with_extension("tmp");
            let _ = fs::remove_file(&tmp);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, p)?;
            Ok(())
        }

        fn abrir_privado(p: &Path) -> io::Result<File> {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(p)?;
            let m = f.metadata()?;
            if m.uid() != uid() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} é de outro usuário", p.display()),
                ));
            }
            if m.permissions().mode() & 0o777 != 0o600 {
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            Ok(f)
        }

        /// Arquivo comum, do dono do nó, não gravável por grupo nem por
        /// outros. A pasta que o contém segue a mesma regra (senão outro
        /// usuário trocaria o arquivo).
        fn ler_arquivo_do_dono(p: &Path) -> Result<String, String> {
            let m = match fs::metadata(p) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(format!("{} não existe", p.display()));
                }
                Err(e) => return Err(format!("{}: {e}", p.display())),
            };
            if !m.is_file() {
                return Err(format!("{} não é um arquivo comum", p.display()));
            }
            if m.uid() != uid() {
                return Err(format!(
                    "{} é de outro usuário (uid {})",
                    p.display(),
                    m.uid()
                ));
            }
            if m.permissions().mode() & 0o022 != 0 {
                return Err(format!(
                    "{} pode ser alterado por grupo ou por outros (modo {:o})",
                    p.display(),
                    m.permissions().mode() & 0o777
                ));
            }
            if let Some(pai) = p.parent() {
                let mp = fs::metadata(pai).map_err(|e| format!("{}: {e}", pai.display()))?;
                if mp.uid() != uid() || mp.permissions().mode() & 0o022 != 0 {
                    return Err(format!("a pasta {} não é só do dono", pai.display()));
                }
            }
            fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
        }
    }
}

/// Esqueleto do Windows: recusa tudo. Rust puro, compilado também nos
/// testes do Linux.
#[cfg(any(windows, test))]
pub mod windows {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use crate::sistema::recusa_windows;

    pub struct Windows;

    pub(crate) fn motivo() -> String {
        recusa_windows(
            "a conferência de dono e permissão de arquivo",
            "M-66, M-69, M-43",
        )
    }

    fn erro() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, motivo())
    }

    impl super::Arquivos for Windows {
        fn criar_pasta_privada(_: &Path) -> io::Result<()> {
            Err(erro())
        }
        fn gravar_privado(_: &Path, _: &[u8]) -> io::Result<()> {
            Err(erro())
        }
        fn abrir_privado(_: &Path) -> io::Result<File> {
            Err(erro())
        }
        fn ler_arquivo_do_dono(_: &Path) -> Result<String, String> {
            Err(motivo())
        }
    }
}

#[cfg(test)]
mod testes {
    use super::Arquivos;
    use super::windows::Windows;
    use std::path::Path;

    /// Esqueleto do Windows: cada função recusa, mesmo com um arquivo que
    /// no Linux valeria (do dono, `0600`).
    #[test]
    fn esqueleto_windows_recusa_arquivos() {
        let d = std::env::temp_dir().join(format!("motor-unid-win-arq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        super::Atual::criar_pasta_privada(&d).unwrap();
        let f = d.join("p.toml");
        super::Atual::gravar_privado(&f, b"x = 1").unwrap();
        assert!(
            super::Atual::ler_arquivo_do_dono(&f).is_ok(),
            "no Linux o arquivo vale"
        );

        let e = Windows::ler_arquivo_do_dono(&f).unwrap_err();
        assert!(
            e.contains("Windows") && e.contains("recusa") && e.contains("M-69"),
            "{e}"
        );
        let e = Windows::abrir_privado(&f).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
        assert!(e.to_string().contains("M-66"));
        assert!(Windows::gravar_privado(&d.join("q"), b"y").is_err());
        assert!(!d.join("q").exists(), "o esqueleto não grava nada");
        assert!(Windows::criar_pasta_privada(&d.join("sub")).is_err());
        assert!(!d.join("sub").exists(), "o esqueleto não cria nada");
        assert!(Windows::ler_arquivo_do_dono(Path::new("/nao/existe")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
