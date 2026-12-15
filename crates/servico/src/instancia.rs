//! Instância e trava da pasta de dados (`docs/multi-instalacao.md`, I1) e a raiz TLS do canal
//! dos nós que vai no convite (I3).
//!
//! - `[instalacao] instancia = "<nome>"`: nome curto da instância (`[a-z0-9-]{1,32}`, sem hífen
//!   na ponta). Aparece no registro de subida, em `enderecos.json` e na rota de instalação. Sem
//!   o campo, a instância não tem nome e nada muda.
//! - `[instalacao] raiz_tls_nos = "<arquivo PEM>"`: a autoridade própria que assinou o
//!   certificado do canal dos nós. Com ela, o código de pareamento sai também como convite, e o
//!   nó passa a confiar **só** nessa raiz para falar com este servidor.
//! - Trava: `servico executar` segura `flock` exclusivo em `<pasta_dados>/trava` enquanto roda.
//!   Um segundo `servico` com a mesma pasta (mesmo com outras portas) sai antes de abrir o banco.
//!   A trava some com o processo; não há arquivo velho para apagar à mão.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;

/// Teto do certificado raiz em DER (o convite leva ele inteiro).
pub const TETO_RAIZ_DER: usize = 4096;

/// Nome do arquivo de trava dentro da pasta de dados.
pub const ARQUIVO_TRAVA: &str = "trava";

/// `[instalacao]` do `servico.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigInstalacao {
    /// Nome da instância (`[a-z0-9-]{1,32}`).
    #[serde(default)]
    pub instancia: Option<String>,
    /// Autoridade própria do canal dos nós (PEM; o primeiro certificado do arquivo).
    #[serde(default)]
    pub raiz_tls_nos: Option<PathBuf>,
}

impl ConfigInstalacao {
    /// Conferência na carga (`servico conferir` e `executar`).
    pub fn conferir(&self) -> Result<(), String> {
        if let Some(n) = &self.instancia
            && !nome_valido(n)
        {
            return Err(format!(
                "instalacao.instancia: {n:?} inválido (de 1 a 32 de a-z, 0-9 e -, sem - na ponta)"
            ));
        }
        if let Some(p) = &self.raiz_tls_nos {
            ler_raiz_der(p)?;
        }
        Ok(())
    }
}

/// `[a-z0-9-]{1,32}`, sem `-` no começo nem no fim.
pub fn nome_valido(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && !n.starts_with('-')
        && !n.ends_with('-')
        && n.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Primeiro certificado do PEM, em DER, com teto de tamanho.
pub fn ler_raiz_der(p: &Path) -> Result<Vec<u8>, String> {
    let mut certs = CertificateDer::pem_file_iter(p)
        .map_err(|e| format!("instalacao.raiz_tls_nos {}: {e}", p.display()))?;
    let primeiro = certs
        .next()
        .ok_or_else(|| {
            format!(
                "instalacao.raiz_tls_nos {}: nenhum certificado no arquivo",
                p.display()
            )
        })?
        .map_err(|e| format!("instalacao.raiz_tls_nos {}: {e}", p.display()))?;
    let der = primeiro.as_ref().to_vec();
    if der.len() > TETO_RAIZ_DER {
        return Err(format!(
            "instalacao.raiz_tls_nos {}: certificado maior que {TETO_RAIZ_DER} bytes",
            p.display()
        ));
    }
    Ok(der)
}

/// Trava exclusiva da pasta de dados, segura enquanto o valor existir.
#[derive(Debug)]
pub struct TravaPasta {
    _arquivo: File,
    caminho: PathBuf,
}

impl TravaPasta {
    /// Cria a pasta (`0700`) se faltar, abre `<pasta>/trava` (`0600`, sem seguir link) e pega
    /// `flock` exclusivo sem esperar. Ocupada: erro com o pid de quem segura, quando legível.
    pub fn tomar(pasta: &Path) -> Result<TravaPasta, String> {
        crate::banco::pasta_privada(pasta)?;
        let caminho = pasta.join(ARQUIVO_TRAVA);
        let mut arquivo = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&caminho)
            .map_err(|e| format!("trava {}: {e}", caminho.display()))?;
        match arquivo.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let mut texto = String::new();
                let _ = arquivo.read_to_string(&mut texto);
                let pid = texto
                    .trim()
                    .parse::<u32>()
                    .map(|p| format!(" (pid {p})"))
                    .unwrap_or_default();
                return Err(format!(
                    "pasta de dados em uso por outro servico{pid}: {}",
                    pasta.display()
                ));
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!("trava {}: {e}", caminho.display()));
            }
        }
        // Com a trava na mão: o pid de agora, para a mensagem de quem chegar depois.
        arquivo
            .set_len(0)
            .and_then(|()| arquivo.seek(SeekFrom::Start(0)).map(|_| ()))
            .and_then(|()| arquivo.write_all(format!("{}\n", std::process::id()).as_bytes()))
            .and_then(|()| arquivo.sync_all())
            .map_err(|e| format!("trava {}: {e}", caminho.display()))?;
        Ok(TravaPasta {
            _arquivo: arquivo,
            caminho,
        })
    }

    pub fn caminho(&self) -> &Path {
        &self.caminho
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn nomes_de_instancia() {
        for ok in ["a", "acme", "acme-2", "0", &"a".repeat(32)] {
            assert!(nome_valido(ok), "{ok}");
        }
        for ruim in [
            "",
            "-acme",
            "acme-",
            "Acme",
            "acme_2",
            "acme.2",
            "acmé",
            "a b",
            &"a".repeat(33),
        ] {
            assert!(!nome_valido(ruim), "{ruim:?}");
        }
    }

    #[test]
    fn config_sem_secao_e_com_nome_invalido() {
        assert!(ConfigInstalacao::default().conferir().is_ok());
        let c = ConfigInstalacao {
            instancia: Some("Acme".into()),
            raiz_tls_nos: None,
        };
        let e = c.conferir().unwrap_err();
        assert!(e.contains("instalacao.instancia"), "{e}");
    }

    #[test]
    fn raiz_ausente_ou_sem_certificado_recusa() {
        let d = tempfile::tempdir().unwrap();
        let c = ConfigInstalacao {
            instancia: None,
            raiz_tls_nos: Some(d.path().join("nao-existe.pem")),
        };
        assert!(c.conferir().is_err());
        let vazio = d.path().join("vazio.pem");
        std::fs::write(&vazio, "nada aqui\n").unwrap();
        let e = ler_raiz_der(&vazio).unwrap_err();
        assert!(e.contains("nenhum certificado"), "{e}");
    }

    #[test]
    fn segunda_trava_na_mesma_pasta_recusa_e_solta_ao_largar() {
        let d = tempfile::tempdir().unwrap();
        let pasta = d.path().join("dados");
        let t1 = TravaPasta::tomar(&pasta).unwrap();
        let conteudo = std::fs::read_to_string(t1.caminho()).unwrap();
        assert_eq!(conteudo.trim(), std::process::id().to_string());
        // `flock` é por abertura do arquivo: a segunda abertura, no mesmo processo, já conflita.
        let e = TravaPasta::tomar(&pasta).unwrap_err();
        assert!(e.contains("pasta de dados em uso"), "{e}");
        assert!(e.contains(&format!("pid {}", std::process::id())), "{e}");
        drop(t1);
        // Um filho que outro teste cria em paralelo herda o descritor entre o `fork` e o `exec`
        // e segura o `flock` por um instante: tenta de novo por até 2 s antes de falhar.
        let mut t2 = TravaPasta::tomar(&pasta);
        for _ in 0..100 {
            if t2.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            t2 = TravaPasta::tomar(&pasta);
        }
        drop(t2.unwrap());
        // Outra pasta nunca conflita.
        let _a = TravaPasta::tomar(&d.path().join("a")).unwrap();
        let _b = TravaPasta::tomar(&d.path().join("b")).unwrap();
    }

    #[test]
    fn trava_nao_segue_link() {
        let d = tempfile::tempdir().unwrap();
        let pasta = d.path().join("dados");
        crate::banco::pasta_privada(&pasta).unwrap();
        let alvo = d.path().join("alvo");
        std::fs::write(&alvo, "x").unwrap();
        std::os::unix::fs::symlink(&alvo, pasta.join(ARQUIVO_TRAVA)).unwrap();
        assert!(TravaPasta::tomar(&pasta).is_err());
        assert_eq!(std::fs::read_to_string(&alvo).unwrap(), "x");
    }
}
