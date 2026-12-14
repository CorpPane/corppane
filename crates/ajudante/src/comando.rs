//! Execução de comando de sistema (`C3-29.2`): só [`ComandoFixo`], que é constante de código.
//!
//! - executável por caminho absoluto fixo, `argv` inteiro fixo (nada do pedido entra aqui: o tipo
//!   só aceita `&'static`);
//! - nunca shell; ambiente limpo (`env_clear` + `PATH` fixo + `LC_ALL=C`), pasta `/`, entrada
//!   nula, saída de erro descartada (nunca vai para o `servico`);
//! - prazo por comando com `SIGKILL` no fim, e teto de saída (passou do teto, mata e falha);
//! - o filho nasce num grupo de processos próprio (`process_group(0)`) e o `SIGKILL` vai para o
//!   grupo inteiro: um neto que segurasse a saída aberta morre junto.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// `PATH` do filho (`C3-29.2`).
pub const PATH_FIXO: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Um comando inteiro decidido em código.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComandoFixo {
    pub executavel: &'static str,
    pub argumentos: &'static [&'static str],
    pub prazo: Duration,
    pub max_saida: usize,
}

/// `nft -j list tables`: só lista (precisa de `CAP_NET_ADMIN`).
pub const NFT_LISTAR_TABELAS: ComandoFixo = ComandoFixo {
    executavel: "/usr/sbin/nft",
    argumentos: &["-j", "list", "tables"],
    prazo: Duration::from_secs(3),
    max_saida: 256 * 1024,
};

/// `nft -j list table inet orq_rede`: só lista a tabela própria (`C11-37.1`).
pub const NFT_LISTAR_TABELA_ORQ: ComandoFixo = ComandoFixo {
    executavel: "/usr/sbin/nft",
    argumentos: &["-j", "list", "table", "inet", "orq_rede"],
    prazo: Duration::from_secs(3),
    max_saida: 8 * 1024 * 1024,
};

/// Todos os comandos que este binário sabe rodar. Um teste confere a forma de cada um.
pub const TODOS: &[ComandoFixo] = &[NFT_LISTAR_TABELAS, NFT_LISTAR_TABELA_ORQ];

/// Falha de execução, sem texto do comando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalhaComando {
    /// Não achou o executável ou não conseguiu criar o processo.
    Indisponivel,
    Prazo,
    SaidaGrandeDemais,
    /// Terminou com status diferente de zero.
    Status,
}

/// Roda o comando e devolve a saída padrão inteira (`<= max_saida`).
pub fn rodar(c: &ComandoFixo) -> Result<Vec<u8>, FalhaComando> {
    let mut filho = Command::new(c.executavel)
        .args(c.argumentos)
        .env_clear()
        .env("PATH", PATH_FIXO)
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| FalhaComando::Indisponivel)?;
    let Some(mut saida) = filho.stdout.take() else {
        matar(&mut filho);
        return Err(FalhaComando::Indisponivel);
    };

    let teto = c.max_saida;
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, FalhaComando>>();
    let leitor = std::thread::Builder::new()
        .name("ajudante-saida".to_owned())
        .spawn(move || {
            let mut buf = Vec::new();
            let lido = saida
                .by_ref()
                .take(u64::try_from(teto).unwrap_or(u64::MAX).saturating_add(1))
                .read_to_end(&mut buf);
            let r = match lido {
                Ok(_) if buf.len() > teto => Err(FalhaComando::SaidaGrandeDemais),
                Ok(_) => Ok(buf),
                Err(_) => Err(FalhaComando::Indisponivel),
            };
            let _ = tx.send(r);
        });
    if leitor.is_err() {
        matar(&mut filho);
        return Err(FalhaComando::Indisponivel);
    }

    let limite = Instant::now() + c.prazo;
    let restante = limite.saturating_duration_since(Instant::now());
    let saida = match rx.recv_timeout(restante) {
        Ok(r) => r,
        Err(_) => Err(FalhaComando::Prazo),
    };
    if saida.is_err() {
        // Prazo ou saída grande: mata antes de esperar.
        matar(&mut filho);
        return saida;
    }
    // Saída lida até o fim; espera o status no que sobrar do prazo.
    loop {
        match filho.try_wait() {
            Ok(Some(st)) if st.success() => return saida,
            Ok(Some(_)) => return Err(FalhaComando::Status),
            Ok(None) if Instant::now() < limite => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(None) | Err(_) => {
                matar(&mut filho);
                return Err(FalhaComando::Prazo);
            }
        }
    }
}

/// `SIGKILL` no grupo do filho e no filho, e espera o filho. Só antes do `wait`: enquanto o filho
/// não foi colhido o número do grupo não volta a ser usado por outro processo.
fn matar(filho: &mut Child) {
    let pid = rustix::process::Pid::from_child(filho);
    if pid != rustix::process::Pid::INIT {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    let _ = filho.kill();
    let _ = filho.wait();
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn comandos_fixos_tem_a_forma_certa() {
        for c in TODOS {
            assert!(
                c.executavel.starts_with("/usr/sbin/") || c.executavel.starts_with("/usr/bin/")
            );
            assert!(!c.executavel.contains(".."));
            for proibido in ["sh", "bash", "dash", "env", "sudo"] {
                assert!(!c.executavel.ends_with(&format!("/{proibido}")));
            }
            // Só leitura na C0: `nft` em modo `list`.
            assert_eq!(c.argumentos.get(1), Some(&"list"));
            assert!(c.prazo <= Duration::from_secs(5));
        }
    }

    #[test]
    fn executavel_ausente_e_falha_tipada() {
        let c = ComandoFixo {
            executavel: "/caminho/que/nao/existe",
            argumentos: &[],
            prazo: Duration::from_secs(1),
            max_saida: 16,
        };
        assert_eq!(rodar(&c), Err(FalhaComando::Indisponivel));
    }

    /// Estado do processo em `/proc/<pid>/stat` (`None` se já sumiu).
    fn estado_proc(pid: u32) -> Option<char> {
        let t = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        t.rsplit_once(") ").and_then(|(_, r)| r.chars().next())
    }

    #[test]
    fn prazo_mata_o_grupo_inteiro() {
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else {
            return;
        };
        let arq = dir.path().join("neto.pid");
        // Só no teste: um `sh` que deixa um neto segurando a saída aberta.
        let script: &'static str =
            Box::leak(format!("sleep 30 & echo $! > '{}'; wait", arq.display()).into_boxed_str());
        let argumentos: &'static [&'static str] = Box::leak(vec!["-c", script].into_boxed_slice());
        let c = ComandoFixo {
            executavel: "/bin/sh",
            argumentos,
            prazo: Duration::from_millis(400),
            max_saida: 16,
        };
        let t0 = Instant::now();
        assert_eq!(rodar(&c), Err(FalhaComando::Prazo));
        assert!(t0.elapsed() < Duration::from_secs(3));
        let neto: u32 = std::fs::read_to_string(&arq)
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .unwrap_or(0);
        assert!(neto > 1, "o neto escreveu o pid");
        let fim = Instant::now() + Duration::from_secs(2);
        while matches!(estado_proc(neto), Some(e) if e != 'Z') && Instant::now() < fim {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            matches!(estado_proc(neto), None | Some('Z')),
            "o neto morreu com o grupo"
        );
    }
}
