#![forbid(unsafe_code)]
//! Log privado por sessão sob `<dados>/logs-sessao/<sessao>/acp.log` (`C12-05.2`, `C12-22`, `C12-23`).
//!
//! - Criado fora de `tmpfs` (`Pastas::dados/logs-sessao/<sessao>/acp.log`),
//!   pasta `0700`, arquivo `0600`, `O_NOFOLLOW`;
//! - Mantém `offset_log_inicio_turno` monotônico por turno com clamp defensivo
//!   em `64 KiB` (`inicio = offset.min(fim).max(fim.saturating_sub(65536))`);
//! - Com `O_APPEND` confirmado pela CLI (`suporta_o_append == true`), trunca
//!   exclusivamente em `Ocioso` (`ftruncate(fd, 0)`) e respeita teto normal de
//!   `4 MiB` (emite aviso uma vez) e teto duro de emergência de `16 MiB`;
//! - Sem `O_APPEND` (`suporta_o_append == false`), a flag não é passada em
//!   sessões contínuas (apenas em invocações efêmeras encerradas ao fim).

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::{TETO_LOG_DURO_BYTES, TETO_LOG_FATIA_BYTES, TETO_LOG_NORMAL_BYTES};

/// Nome do diretório raiz dos logs privados sob `Pastas::dados`.
pub const PASTA_LOGS_SESSAO: &str = "logs-sessao";

/// Nome canônico do arquivo de log da sessão.
pub const ARQUIVO_LOG_SESSAO: &str = "acp.log";

/// Situação do teto físico em disco durante um turno ativo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoTetoLog {
    Normal,
    Ultrapassou4MiB,
    Ultrapassou16MiB,
}

/// Gerenciador do log privado de uma sessão ou invocação curta.
#[derive(Debug)]
pub struct GerenciadorLogSessao {
    pasta_sessao: PathBuf,
    arquivo: PathBuf,
    suporta_o_append: bool,
    offset_inicio_turno: u64,
    aviso_4mib_emitido: bool,
}

/// Valida o identificador usado como nome de subpasta em `<dados>/logs-sessao/<id>`.
fn id_seguro_pasta(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id != "." && id != ".." && !id.contains(['/', '\\', '\0'])
}

fn criar_pasta_privada(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} é link simbólico", p.display()),
        )),
        Ok(m) if !m.is_dir() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} não é pasta", p.display()),
        )),
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o7777 != 0o700 {
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
                }
            }
            #[cfg(not(unix))]
            let _ = m;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(p)
        }
        Err(e) => Err(e),
    }
}

fn abrir_log_sem_seguir(caminho: &Path, criar_escrita: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if criar_escrita {
        opts.write(true).create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if criar_escrita {
            opts.mode(0o600);
        }
    }
    let f = opts.open(caminho)?;
    #[cfg(unix)]
    if criar_escrita {
        use std::os::unix::fs::PermissionsExt;
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "alvo do log não é arquivo regular",
            ));
        }
        if meta.permissions().mode() & 0o7777 != 0o600 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(f)
}

impl GerenciadorLogSessao {
    /// Cria `<dados>/logs-sessao/<sessao>/acp.log` com pasta `0700` e arquivo `0600`.
    pub fn preparar(
        dados_dir: &Path,
        sessao_id: &str,
        suporta_o_append: bool,
    ) -> std::io::Result<Self> {
        if !id_seguro_pasta(sessao_id) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identificador de sessão inválido para log privado",
            ));
        }
        if !dados_dir.exists() {
            std::fs::create_dir_all(dados_dir)?;
        }
        let raiz = dados_dir.join(PASTA_LOGS_SESSAO);
        criar_pasta_privada(&raiz)?;
        let pasta_sessao = raiz.join(sessao_id);
        criar_pasta_privada(&pasta_sessao)?;
        let arquivo = pasta_sessao.join(ARQUIVO_LOG_SESSAO);
        let f = abrir_log_sem_seguir(&arquivo, true)?;
        let tam = f.metadata()?.len();
        Ok(Self {
            pasta_sessao,
            arquivo,
            suporta_o_append,
            offset_inicio_turno: tam,
            aviso_4mib_emitido: false,
        })
    }

    /// Caminho absoluto do arquivo `acp.log`.
    pub fn caminho(&self) -> &Path {
        &self.arquivo
    }

    /// Caminho absoluto da pasta privada da sessão.
    pub fn pasta(&self) -> &Path {
        &self.pasta_sessao
    }

    /// Offset atual do início do turno.
    pub fn offset_inicio_turno(&self) -> u64 {
        self.offset_inicio_turno
    }

    /// Registra o tamanho atual do arquivo como `offset_log_inicio_turno` (`C12-05.2`).
    pub fn marcar_inicio_turno(&mut self) -> std::io::Result<u64> {
        let tam = match abrir_log_sem_seguir(&self.arquivo, false) {
            Ok(f) => f.metadata()?.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        self.offset_inicio_turno = tam;
        self.aviso_4mib_emitido = false;
        Ok(tam)
    }

    /// Lê apenas a fatia do turno atual `[inicio .. fim]` com clamp defensivo em `64 KiB` (`C12-05.2`, `C12-23.2`).
    pub fn ler_fatia_turno(&self) -> std::io::Result<String> {
        let mut f = match abrir_log_sem_seguir(&self.arquivo, false) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(e),
        };
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "log privado não é arquivo regular",
            ));
        }
        let fim = meta.len();
        let inicio = self
            .offset_inicio_turno
            .min(fim)
            .max(fim.saturating_sub(TETO_LOG_FATIA_BYTES));
        let len = fim.saturating_sub(inicio);
        if len == 0 {
            return Ok(String::new());
        }
        f.seek(SeekFrom::Start(inicio))?;
        let mut buf = Vec::with_capacity(len as usize);
        f.take(TETO_LOG_FATIA_BYTES).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Verifica se o arquivo ultrapassou o teto normal (`4 MiB`) ou duro (`16 MiB`) durante turno ativo.
    pub fn verificar_teto_durante_turno(&mut self) -> EstadoTetoLog {
        let tam = match abrir_log_sem_seguir(&self.arquivo, false).and_then(|f| f.metadata()) {
            Ok(m) if m.is_file() => m.len(),
            _ => return EstadoTetoLog::Normal,
        };
        if tam > TETO_LOG_DURO_BYTES {
            return EstadoTetoLog::Ultrapassou16MiB;
        }
        if tam > TETO_LOG_NORMAL_BYTES && !self.aviso_4mib_emitido {
            self.aviso_4mib_emitido = true;
            return EstadoTetoLog::Ultrapassou4MiB;
        }
        EstadoTetoLog::Normal
    }

    /// Trunca o arquivo a `0 B` exclusivamente em `Ocioso`, quando a CLI suporta `O_APPEND` (`C12-05.2`).
    pub fn truncar_em_ocioso(&mut self) -> std::io::Result<bool> {
        if !self.suporta_o_append {
            let _ = self.marcar_inicio_turno();
            return Ok(false);
        }
        let f = abrir_log_sem_seguir(&self.arquivo, true)?;
        f.set_len(0)?;
        self.offset_inicio_turno = 0;
        self.aviso_4mib_emitido = false;
        Ok(true)
    }

    /// Remove por completo a pasta `<dados>/logs-sessao/<sessao>` ao encerrar a sessão.
    pub fn remover(self) {
        let _ = remover_pasta_segura(&self.pasta_sessao);
    }
}

/// Remove `<dados>/logs-sessao/<sessao_id>` se existir (sem seguir links simbólicos).
pub fn limpar_log_sessao(dados_dir: &Path, sessao_id: &str) {
    if !id_seguro_pasta(sessao_id) {
        return;
    }
    let pasta = dados_dir.join(PASTA_LOGS_SESSAO).join(sessao_id);
    let _ = remover_pasta_segura(&pasta);
}

/// Na partida do motor, remove pastas residuais de sessões já encerradas (`C12-05.2`).
pub fn limpar_logs_orfaos(dados_dir: &Path, sessoes_ativas: &HashSet<String>) {
    let raiz = dados_dir.join(PASTA_LOGS_SESSAO);
    let Ok(meta) = std::fs::symlink_metadata(&raiz) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&raiz) else {
        return;
    };
    for ent in entries.flatten() {
        let nome = ent.file_name();
        let Some(s) = nome.to_str() else {
            let _ = remover_pasta_segura(&ent.path());
            continue;
        };
        if !sessoes_ativas.contains(s) {
            let _ = remover_pasta_segura(&ent.path());
        }
    }
}

fn remover_pasta_segura(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => std::fs::remove_file(p),
        Ok(_) => std::fs::remove_dir_all(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use std::io::Write;

    #[test]
    fn permissoes_offset_clamp_64k_teto_e_truncamento_em_ocioso() {
        let tmp = std::env::temp_dir().join(format!("mpi-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut log = GerenciadorLogSessao::preparar(&tmp, "s-1", true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(log.pasta()).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(log.caminho())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // Turno 1 grava um evento antigo.
        std::fs::write(log.caminho(), "VALIDATION_REQUIRED turno1\n").unwrap();
        assert!(log.ler_fatia_turno().unwrap().contains("turno1"));

        // Trunca em Ocioso: zera o arquivo e o offset.
        assert!(log.truncar_em_ocioso().unwrap());
        assert_eq!(log.offset_inicio_turno(), 0);
        assert_eq!(std::fs::metadata(log.caminho()).unwrap().len(), 0);

        // Sem truncar, marcar_inicio_turno avança o offset e impede releitura.
        std::fs::write(log.caminho(), "VALIDATION_REQUIRED velho\n").unwrap();
        log.marcar_inicio_turno().unwrap();
        let mut f = OpenOptions::new().append(true).open(log.caminho()).unwrap();
        writeln!(f, "erro comum turno2").unwrap();
        drop(f);
        let fatia = log.ler_fatia_turno().unwrap();
        assert!(!fatia.contains("VALIDATION_REQUIRED"));
        assert!(fatia.contains("erro comum turno2"));

        // Clamp defensivo de 64 KiB quando o turno escreve mais que 64 KiB.
        log.marcar_inicio_turno().unwrap();
        let grande = vec![b'x'; 100 * 1024];
        let mut f = OpenOptions::new().append(true).open(log.caminho()).unwrap();
        f.write_all(&grande).unwrap();
        f.write_all(b"MARCA_FINAL").unwrap();
        drop(f);
        let fatia = log.ler_fatia_turno().unwrap();
        assert_eq!(fatia.len(), TETO_LOG_FATIA_BYTES as usize);
        assert!(fatia.ends_with("MARCA_FINAL"));

        // Remover apaga tudo.
        let pasta = log.pasta().to_path_buf();
        log.remover();
        assert!(!pasta.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
