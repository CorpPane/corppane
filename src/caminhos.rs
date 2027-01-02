//! Pastas do motor e permissões de arquivo (M-66, M-69, M-12).
//!
//! - configuração: `$XDG_CONFIG_HOME/motor` (política, configuração local,
//!   tabela de agentes local);
//! - dados: `$XDG_DATA_HOME/motor` (armazenamento, segredos, perfis);
//! - execução: `$XDG_RUNTIME_DIR/motor` (soquetes das pontes), ou
//!   `<dados>/execucao` quando a variável não existe.
//!
//! Tudo o que o motor cria é só do dono: pasta `0700`, arquivo `0600` (M-66).
//! Arquivo que o motor só lê (política, configuração) vale só se for do dono
//! e não for gravável por grupo nem por outros (M-69).

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::sistema::arquivos::{Arquivos, Atual};

#[derive(Debug, Clone)]
pub struct Pastas {
    pub config: PathBuf,
    pub dados: PathBuf,
    pub execucao: PathBuf,
}

fn var_absoluta(nome: &str) -> Option<PathBuf> {
    let v = std::env::var_os(nome)?;
    let p = PathBuf::from(v);
    p.is_absolute().then_some(p)
}

impl Pastas {
    /// Pastas a partir do ambiente do usuário (XDG, com o padrão em `HOME`).
    pub fn do_ambiente() -> Result<Self, String> {
        let home = var_absoluta("HOME");
        let config = var_absoluta("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
            .ok_or("sem HOME nem XDG_CONFIG_HOME")?
            .join("motor");
        let dados = var_absoluta("XDG_DATA_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
            .ok_or("sem HOME nem XDG_DATA_HOME")?
            .join("motor");
        let execucao = var_absoluta("XDG_RUNTIME_DIR")
            .map(|r| r.join("motor"))
            .unwrap_or_else(|| dados.join("execucao"));
        Ok(Pastas {
            config,
            dados,
            execucao,
        })
    }

    pub fn politica(&self) -> PathBuf {
        self.config.join("politica.toml")
    }
    pub fn config_local(&self) -> PathBuf {
        self.config.join("config.toml")
    }
    pub fn agentes_local(&self) -> PathBuf {
        self.config.join("agentes.toml")
    }
    pub fn armazenamento(&self) -> PathBuf {
        self.dados.join("armazenamento.redb")
    }
    pub fn trava(&self) -> PathBuf {
        self.dados.join("armazenamento.trava")
    }
    pub fn segredos(&self) -> PathBuf {
        self.dados.join("segredos")
    }
    pub fn perfis(&self) -> PathBuf {
        self.dados.join("perfis")
    }
    /// Pasta dos soquetes de ponte de uma sessão (contrato, seção 7.3).
    pub fn soquetes(&self, sessao: &str) -> PathBuf {
        self.execucao.join("s").join(sessao)
    }
    /// Pasta dos descritores e diários dos anfitriões persistentes (ADR-001).
    pub fn anfitrioes(&self) -> PathBuf {
        self.dados.join("anfitrioes")
    }
    pub fn descritor_anfitriao(&self, sessao: &str) -> PathBuf {
        self.anfitrioes().join(format!("{sessao}.json"))
    }
    pub fn diario_anfitriao(&self, sessao: &str) -> PathBuf {
        self.anfitrioes().join(format!("{sessao}.diario.jsonl"))
    }
    /// Pasta dos soquetes locais dos anfitriões persistentes (ADR-001).
    pub fn soquetes_anfitriao(&self) -> PathBuf {
        self.execucao.join("h")
    }
    /// Caminho curto do soquete do anfitrião (evita estourar 108 bytes de `sun_path`).
    pub fn soquete_anfitriao(&self, sessao: &str) -> PathBuf {
        use sha2::Digest;
        let h = sha2::Sha256::digest(sessao.as_bytes());
        let mut curto = String::with_capacity(16);
        for b in &h[..8] {
            curto.push_str(&format!("{b:02x}"));
        }
        self.soquetes_anfitriao().join(format!("{curto}.sock"))
    }
    /// Pasta de execução isolada por sessão para `pastas_novas` do agente
    /// (ex.: `configuracao` e `casa`), sem tocar no perfil compartilhado (M-47).
    pub fn pastas_da_sessao(&self, sessao: &str) -> PathBuf {
        self.execucao.join("a").join(sessao)
    }

    /// Retrato leve `0600` (sem segredos) com os contadores de sessões ativas
    /// do motor, para vigias locais (ex.: reinício de Docker no PC) evitarem
    /// derrubar o nó no meio de um turno aberto.
    pub fn estado_vivo(&self) -> PathBuf {
        self.execucao.join("estado-vivo.json")
    }

    /// Cria as pastas próprias do motor, todas `0700`.
    pub fn preparar(&self) -> io::Result<()> {
        for p in [
            &self.dados,
            &self.segredos(),
            &self.perfis(),
            &self.anfitrioes(),
            &self.execucao,
            &self.soquetes_anfitriao(),
        ] {
            criar_pasta_privada(p)?;
        }
        Ok(())
    }
}

/// UID efetivo do processo.
#[cfg(target_os = "linux")]
pub fn uid() -> u32 {
    crate::sistema::arquivos::linux::uid()
}

/// Cria a pasta (e as que faltam no caminho) e deixa a última só do dono
/// (`0700` no Linux). Recusa pasta que exista com outro dono.
pub fn criar_pasta_privada(p: &Path) -> io::Result<()> {
    Atual::criar_pasta_privada(p)
}

/// Grava um arquivo só do dono (`0600` no Linux) de uma vez (arquivo
/// temporário e troca), para nunca deixar arquivo pela metade nem com
/// permissão aberta.
pub fn gravar_privado(p: &Path, bytes: &[u8]) -> io::Result<()> {
    Atual::gravar_privado(p, bytes)
}

/// Abre (ou cria) um arquivo só do dono (`0600` no Linux).
pub fn abrir_privado(p: &Path) -> io::Result<File> {
    Atual::abrir_privado(p)
}

/// M-69: um arquivo de configuração só vale se for arquivo comum, do dono
/// do nó, e não for gravável por grupo nem por outros. A pasta que o contém
/// segue a mesma regra (senão outro usuário trocaria o arquivo). Devolve o
/// texto ou o motivo de não valer. No esqueleto do Windows, sempre o motivo.
pub fn ler_arquivo_do_dono(p: &Path) -> Result<String, String> {
    Atual::ler_arquivo_do_dono(p)
}

/// Caminho real de algo que pode ainda não existir: resolve atalhos da
/// parte que existe e junta o resto. `None` se o resto tem `..` (não dá
/// para saber onde vai parar sem que exista) ou se não é absoluto.
pub fn caminho_real_aproximado(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    if let Ok(real) = fs::canonicalize(p) {
        return Some(real);
    }
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    let mut existente = p.to_path_buf();
    let mut resto: Vec<std::ffi::OsString> = Vec::new();
    loop {
        resto.push(existente.file_name()?.to_owned());
        existente = existente.parent()?.to_path_buf();
        if let Ok(mut r) = fs::canonicalize(&existente) {
            for c in resto.iter().rev() {
                r.push(c);
            }
            return Some(r);
        }
    }
}

/// M-12: `caminho` está dentro de `base` (os dois já reais), comparando por
/// componente de caminho e nunca por começo de texto.
pub fn dentro_de(base: &Path, caminho: &Path) -> bool {
    caminho.starts_with(base)
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn pasta_temp(nome: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("motor-unid-{}-{}", nome, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        criar_pasta_privada(&p).unwrap();
        p
    }

    #[test]
    fn comparacao_por_componente() {
        assert!(dentro_de(
            Path::new("/dados/projeto"),
            Path::new("/dados/projeto/sub/x")
        ));
        assert!(dentro_de(
            Path::new("/dados/projeto"),
            Path::new("/dados/projeto")
        ));
        assert!(!dentro_de(
            Path::new("/dados/projeto"),
            Path::new("/dados/projeto-b")
        ));
        assert!(!dentro_de(Path::new("/dados/projeto"), Path::new("/dados")));
    }

    #[test]
    fn arquivo_do_dono_e_modos() {
        let d = pasta_temp("dono");
        let f = d.join("p.toml");
        gravar_privado(&f, b"x = 1").unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(ler_arquivo_do_dono(&f).is_ok());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            ler_arquivo_do_dono(&f)
                .unwrap_err()
                .contains("grupo ou por outros")
        );
        fs::set_permissions(&f, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(ler_arquivo_do_dono(&f).is_err());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ler_arquivo_do_dono(&f).is_ok());
        assert!(
            ler_arquivo_do_dono(&d.join("nao-existe"))
                .unwrap_err()
                .contains("não existe")
        );
        // Atalho para arquivo de outro dono vale como o arquivo de destino.
        if Path::new("/etc/hostname").exists() {
            let l = d.join("atalho.toml");
            std::os::unix::fs::symlink("/etc/hostname", &l).unwrap();
            assert!(
                ler_arquivo_do_dono(&l)
                    .unwrap_err()
                    .contains("outro usuário")
            );
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn caminho_real_de_arquivo_que_nao_existe() {
        let d = pasta_temp("real");
        let real = fs::canonicalize(&d).unwrap();
        assert_eq!(
            caminho_real_aproximado(&d.join("a/b.txt")),
            Some(real.join("a/b.txt"))
        );
        assert_eq!(caminho_real_aproximado(&d.join("a/../../x")), None);
        assert_eq!(caminho_real_aproximado(Path::new("relativo")), None);
        fs::remove_dir_all(&d).unwrap();
    }
}
