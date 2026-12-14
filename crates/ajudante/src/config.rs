//! `ajudante.toml` (`C3-28.3`): dono e modo conferidos no próprio descritor antes de ler.
//!
//! - aberto com `O_NOFOLLOW` e conferido por `fstat` (sem janela entre conferir e ler);
//! - arquivo regular, do mesmo dono do processo (root em produção), sem nenhum bit de grupo nem
//!   de outros (o caderno pede `0600`; aqui `0400` também passa);
//! - a pasta que o contém, do mesmo dono e sem escrita de grupo nem de outros (senão quem escreve
//!   na pasta troca o arquivo);
//! - `<= 64 KiB`, UTF-8, TOML com `deny_unknown_fields`;
//! - `uid_servico_autorizado != 0` e caminho do soquete absoluto, normalizado e curto.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use serde::Deserialize;

/// Caminho do soquete do caderno (`C3-28.2`).
pub const SOQUETE_PADRAO: &str = "/run/orquestrador-ajudante/ajudante.sock";
/// Caminho da configuração do caderno (`C3-28.3`).
pub const CONFIG_PADRAO: &str = "/etc/orquestrador/ajudante.toml";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// `sun_path` tem 108 bytes com o NUL; folga para não chegar perto.
const MAX_CAMINHO_SOQUETE: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigAjudante {
    /// Único `uid` aceito no `SO_PEERCRED` (`C3-28.3`).
    pub uid_servico_autorizado: u32,
    /// Grupo do `servico`: grupo do soquete (`0660`) e da pasta dele (`0710`).
    pub gid_servico: u32,
    #[serde(default = "soquete_padrao")]
    pub soquete: PathBuf,
    /// Lista branca estática de pacotes (`C3-29.3.6`). Sem uso na C0 (nenhuma operação de
    /// escrita), mas entra no contexto da validação como o caderno manda.
    #[serde(default)]
    pub allowlist_pacotes: Vec<String>,
    /// Apps autorizados (`C3-29.3.5`). Idem.
    #[serde(default)]
    pub apps_autorizados_pasta: Vec<String>,
    /// Plugins de nível 3 (F4). Nasce desligado; só vale com a C1 (`ESTADO_SOBERANO_PERSISTIDO`).
    #[serde(default)]
    pub apps_n3: crate::apps_n3::ConfigAppsN3,
}

fn soquete_padrao() -> PathBuf {
    PathBuf::from(SOQUETE_PADRAO)
}

/// Por que a configuração foi recusada. Pequeno e sem texto de fora.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroConfig {
    CaminhoNaoAbsoluto,
    Abrir,
    NaoRegular,
    DonoErrado,
    ModoAberto,
    PastaInsegura,
    GrandeDemais,
    Utf8,
    Esquema,
    UidServicoRoot,
    SoqueteForaDaForma,
    AppsN3ForaDaForma,
}

impl ErroConfig {
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::CaminhoNaoAbsoluto => "config.caminho_nao_absoluto",
            Self::Abrir => "config.nao_abriu",
            Self::NaoRegular => "config.nao_regular",
            Self::DonoErrado => "config.dono_errado",
            Self::ModoAberto => "config.modo_aberto",
            Self::PastaInsegura => "config.pasta_insegura",
            Self::GrandeDemais => "config.grande_demais",
            Self::Utf8 => "config.utf8_invalido",
            Self::Esquema => "config.esquema_invalido",
            Self::UidServicoRoot => "config.uid_servico_root",
            Self::SoqueteForaDaForma => "config.soquete_fora_da_forma",
            Self::AppsN3ForaDaForma => "config.apps_n3_fora_da_forma",
        }
    }
}

/// `uid` efetivo do processo (dono exigido da configuração e do soquete).
pub fn uid_efetivo() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Lê e confere `ajudante.toml`.
pub fn carregar(caminho: &Path) -> Result<ConfigAjudante, ErroConfig> {
    if !caminho_normalizado_absoluto(caminho) {
        return Err(ErroConfig::CaminhoNaoAbsoluto);
    }
    let euid = uid_efetivo();
    conferir_pasta_da_config(caminho, euid)?;
    let fd = rustix::fs::open(
        caminho,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|_| ErroConfig::Abrir)?;
    let arquivo = File::from(fd);
    let meta = arquivo.metadata().map_err(|_| ErroConfig::Abrir)?;
    conferir_meta_config(&meta, euid)?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(ErroConfig::GrandeDemais);
    }
    let mut bytes = Vec::new();
    arquivo
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ErroConfig::Abrir)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(ErroConfig::GrandeDemais);
    }
    let texto = std::str::from_utf8(&bytes).map_err(|_| ErroConfig::Utf8)?;
    let cfg: ConfigAjudante = toml::from_str(texto).map_err(|_| ErroConfig::Esquema)?;
    conferir_valores(&cfg)?;
    Ok(cfg)
}

/// Conferência do arquivo já aberto (também usada pelo `isolamento_conferir`).
pub fn conferir_meta_config(meta: &std::fs::Metadata, euid: u32) -> Result<(), ErroConfig> {
    if !meta.file_type().is_file() {
        return Err(ErroConfig::NaoRegular);
    }
    if meta.uid() != euid {
        return Err(ErroConfig::DonoErrado);
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(ErroConfig::ModoAberto);
    }
    Ok(())
}

fn conferir_pasta_da_config(caminho: &Path, euid: u32) -> Result<(), ErroConfig> {
    let pasta = caminho.parent().ok_or(ErroConfig::CaminhoNaoAbsoluto)?;
    let meta = std::fs::symlink_metadata(pasta).map_err(|_| ErroConfig::Abrir)?;
    if !meta.file_type().is_dir() || meta.uid() != euid || meta.permissions().mode() & 0o022 != 0 {
        return Err(ErroConfig::PastaInsegura);
    }
    Ok(())
}

fn conferir_valores(cfg: &ConfigAjudante) -> Result<(), ErroConfig> {
    if cfg.uid_servico_autorizado == 0 {
        return Err(ErroConfig::UidServicoRoot);
    }
    let texto = cfg.soquete.to_str().ok_or(ErroConfig::SoqueteForaDaForma)?;
    let pasta_ok = cfg
        .soquete
        .parent()
        .is_some_and(|p| p != Path::new("/") && !p.as_os_str().is_empty());
    if !caminho_normalizado_absoluto(&cfg.soquete)
        || texto.len() > MAX_CAMINHO_SOQUETE
        || !texto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
        || !pasta_ok
    {
        return Err(ErroConfig::SoqueteForaDaForma);
    }
    if !crate::apps_n3::config_bem_formada(&cfg.apps_n3) {
        return Err(ErroConfig::AppsN3ForaDaForma);
    }
    Ok(())
}

/// Absoluto, sem `.`, sem `..`, sem `//` e sem `/` no fim.
pub fn caminho_normalizado_absoluto(p: &Path) -> bool {
    let Some(texto) = p.to_str() else {
        return false;
    };
    // Segmentos crus, não `Path::components()`: este normaliza `/run/./a` para `/run/a` e some
    // com o `.` do meio, e também esconde `//` e a barra no fim.
    let Some(resto) = texto.strip_prefix('/') else {
        return false;
    };
    !resto.is_empty()
        && resto
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn caminho_normalizado() {
        assert!(caminho_normalizado_absoluto(Path::new("/run/a/b.sock")));
        assert!(!caminho_normalizado_absoluto(Path::new("run/a")));
        assert!(!caminho_normalizado_absoluto(Path::new("/run/../etc")));
        assert!(!caminho_normalizado_absoluto(Path::new("/run/./a")));
        assert!(!caminho_normalizado_absoluto(Path::new("/run//a")));
        assert!(!caminho_normalizado_absoluto(Path::new("/run/a/")));
        assert!(!caminho_normalizado_absoluto(Path::new("/")));
        for ruim in [
            "",
            "//",
            "//run/a",
            "/./run",
            "/run/.",
            "/run/a/.",
            "/run/a/..",
            "/run/a/../b",
            "/run/a//",
            "/run/a/./b.sock",
            "/..",
        ] {
            assert!(!caminho_normalizado_absoluto(Path::new(ruim)), "{ruim:?}");
        }
        for bom in [
            "/a",
            "/run/.oculto/a.sock",
            "/run/a..b/c",
            "/run/a/b...sock",
        ] {
            assert!(caminho_normalizado_absoluto(Path::new(bom)), "{bom:?}");
        }
    }

    #[test]
    fn valores_conferidos() {
        let base = ConfigAjudante {
            uid_servico_autorizado: 990,
            gid_servico: 990,
            soquete: PathBuf::from(SOQUETE_PADRAO),
            allowlist_pacotes: vec![],
            apps_autorizados_pasta: vec![],
            apps_n3: crate::apps_n3::ConfigAppsN3::default(),
        };
        assert_eq!(conferir_valores(&base), Ok(()));
        assert!(!base.apps_n3.ligado, "apps_n3 nasce desligado");
        let root = ConfigAjudante {
            uid_servico_autorizado: 0,
            ..base.clone()
        };
        assert_eq!(conferir_valores(&root), Err(ErroConfig::UidServicoRoot));
        let mut n3 = base.clone();
        n3.apps_n3.pasta_run = PathBuf::from("/run/x/../y");
        assert_eq!(conferir_valores(&n3), Err(ErroConfig::AppsN3ForaDaForma));
        let mut n3 = base.clone();
        n3.apps_n3.teto_memoria_mb = 0;
        assert_eq!(conferir_valores(&n3), Err(ErroConfig::AppsN3ForaDaForma));
        for ruim in ["/a.sock", "rel.sock", "/run/x/../y.sock", "/run/x y.sock"] {
            let c = ConfigAjudante {
                soquete: PathBuf::from(ruim),
                ..base.clone()
            };
            assert_eq!(
                conferir_valores(&c),
                Err(ErroConfig::SoqueteForaDaForma),
                "{ruim}"
            );
        }
    }
}
