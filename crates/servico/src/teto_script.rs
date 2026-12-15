//! Teto de memória dos scripts da agenda (Lote 1 da virada para o CorpPane).
//!
//! Antes, o script nascia no grupo do próprio servidor e herdava o `OOMScoreAdjust=-500` dele: no
//! teto da unidade (`MemoryMax`), o kernel escolhia só pelo tamanho e podia levar o servidor.
//!
//! (a) Todo script nasce por um invólucro `/bin/sh` que sobe o próprio `oom_score_adj` para 1000
//!     antes do `exec` (subir não pede privilégio): no teto da unidade, morre o script.
//! (b) Com o cgroup v2 delegado (`Delegate=memory pids`, `DelegateSubgroup=servico` e
//!     `ProtectControlGroups=no` na unidade), o invólucro ainda põe o script num grupo próprio
//!     `item-<execução>` com `memory.max` e `memory.oom.group=1`; no fim, `cgroup.kill` e `rmdir`
//!     (morrem também os netos que fugiram do grupo de processos). Sem a delegação, fica o (a).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use crate::util;

/// O invólucro: `$1` é o grupo (vazio sem delegação); o resto, o comando do script.
pub const INVOLUCRO: &str = "echo 1000 > /proc/self/oom_score_adj 2>/dev/null; \
if [ -n \"$1\" ]; then echo 0 > \"$1/cgroup.procs\" 2>/dev/null || \
echo \"corppane: script sem teto de memória próprio (grupo $1)\" >&2; fi; shift; exec \"$@\"";

/// Teto padrão de memória de um script, em MB (`cadernos.c6_agenda.memoria_script_mb`).
pub const MEMORIA_SCRIPT_MB_PADRAO: u64 = 4096;

/// Nome do subgrupo do servidor (`DelegateSubgroup=` da unidade).
pub const SUBGRUPO_SERVIDOR: &str = "servico";

const PREFIXO_ITEM: &str = "item-";

static RAIZ: OnceLock<Option<PathBuf>> = OnceLock::new();

/// O comando do script pelo invólucro: o chamador acrescenta os argumentos do programa.
pub fn comando(programa: &str, grupo: Option<&Path>) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("/bin/sh");
    c.arg("-c")
        .arg(INVOLUCRO)
        .arg("corppane-script")
        .arg(grupo.map(Path::as_os_str).unwrap_or_default())
        .arg(programa);
    c
}

/// Caminho do cgroup v2 do processo, da linha `0::<caminho>` de `/proc/self/cgroup`.
pub fn caminho_cgroup_v2(texto: &str) -> Option<&str> {
    let c = texto.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    (c.starts_with('/') && !c.split('/').any(|p| p == "..")).then_some(c)
}

/// A raiz delegada (o grupo da unidade), se o servidor roda no subgrupo `servico` dela e pode
/// ligar `memory` na subárvore. Liga `memory` e `pids` e recolhe grupos `item-*` que sobraram.
pub fn detectar(texto_proc_cgroup: &str, raiz_fs: &Path) -> Option<PathBuf> {
    let rel = caminho_cgroup_v2(texto_proc_cgroup)?;
    let folha = raiz_fs.join(rel.trim_start_matches('/'));
    if folha.file_name()?.to_str()? != SUBGRUPO_SERVIDOR {
        return None;
    }
    let mae = folha.parent()?.to_path_buf();
    let disponiveis = std::fs::read_to_string(mae.join("cgroup.controllers")).ok()?;
    let tem = |c: &str| disponiveis.split_whitespace().any(|x| x == c);
    if !tem("memory") {
        return None;
    }
    let ligados = std::fs::read_to_string(mae.join("cgroup.subtree_control")).ok()?;
    let faltam: Vec<String> = ["memory", "pids"]
        .into_iter()
        .filter(|c| tem(c) && !ligados.split_whitespace().any(|x| x == *c))
        .map(|c| format!("+{c}"))
        .collect();
    if !faltam.is_empty() {
        std::fs::write(mae.join("cgroup.subtree_control"), faltam.join(" ")).ok()?;
    }
    if let Ok(dir) = std::fs::read_dir(&mae) {
        for e in dir.flatten() {
            if e.file_name().to_string_lossy().starts_with(PREFIXO_ITEM) {
                let p = e.path();
                let _ = std::fs::write(p.join("cgroup.kill"), "1");
                let _ = std::fs::remove_dir(&p);
            }
        }
    }
    Some(mae)
}

/// Prepara uma vez, na subida do servidor (`lib.rs`).
pub fn preparar() -> Option<&'static Path> {
    RAIZ.get_or_init(|| {
        let texto = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let r = detectar(&texto, Path::new("/sys/fs/cgroup"));
        match &r {
            Some(p) => util::registrar(&format!(
                "scripts da agenda: grupo próprio com teto de memória em {}",
                p.display()
            )),
            None => util::registrar(
                "scripts da agenda: sem cgroup delegado; o teto é o da unidade (oom_score_adj 1000 no script)",
            ),
        }
        r
    })
    .as_deref()
}

/// O grupo de uma execução.
#[derive(Debug)]
pub struct GrupoItem {
    dir: PathBuf,
    teto_mb: u64,
}

/// Nome do grupo de uma execução: só `[A-Za-z0-9_-]`, até 64.
pub fn nome_do_grupo(execucao_id: &str) -> String {
    let limpo: String = execucao_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    format!("{PREFIXO_ITEM}{limpo}")
}

/// `oom_kill` de `memory.events`.
pub fn mortes_por_memoria(memory_events: &str) -> u64 {
    memory_events
        .lines()
        .find_map(|l| l.strip_prefix("oom_kill "))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0)
}

impl GrupoItem {
    /// Cria o grupo `item-<execução>` com o teto. Sem delegação, `None`.
    pub fn criar(execucao_id: &str, teto_mb: u64) -> Option<Self> {
        let raiz = RAIZ.get().cloned().flatten()?;
        Self::criar_em(&raiz, execucao_id, teto_mb)
            .map_err(|e| util::registrar(&format!("scripts da agenda: grupo não criado: {e}")))
            .ok()
    }

    /// Como [`GrupoItem::criar`], numa raiz dada.
    pub fn criar_em(raiz: &Path, execucao_id: &str, teto_mb: u64) -> Result<Self, String> {
        let dir = raiz.join(nome_do_grupo(execucao_id));
        if dir.exists() {
            let _ = std::fs::write(dir.join("cgroup.kill"), "1");
            let _ = std::fs::remove_dir(&dir);
        }
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let bytes = teto_mb.saturating_mul(1024 * 1024);
        if let Err(e) = std::fs::write(dir.join("memory.max"), bytes.to_string()) {
            let _ = std::fs::remove_dir(&dir);
            return Err(format!("memory.max: {e}"));
        }
        let _ = std::fs::write(dir.join("memory.oom.group"), "1");
        Ok(Self { dir, teto_mb })
    }

    pub fn caminho(&self) -> &Path {
        &self.dir
    }

    /// Encerra o grupo (mata o que sobrou e apaga). Devolve o teto quando o kernel matou algum
    /// processo dele por memória.
    pub async fn encerrar(self) -> Option<u64> {
        let mortes = std::fs::read_to_string(self.dir.join("memory.events"))
            .map(|t| mortes_por_memoria(&t))
            .unwrap_or(0);
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
        for _ in 0..40 {
            if std::fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (mortes > 0).then_some(self.teto_mb)
    }
}

#[cfg(test)]
mod testes {
    use super::{
        GrupoItem, INVOLUCRO, caminho_cgroup_v2, comando, detectar, mortes_por_memoria,
        nome_do_grupo,
    };
    use std::path::Path;

    fn ler(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap_or_default()
    }

    #[test]
    fn caminho_do_cgroup() {
        assert_eq!(
            caminho_cgroup_v2("0::/system.slice/x.service/servico\n"),
            Some("/system.slice/x.service/servico")
        );
        assert_eq!(caminho_cgroup_v2("1:name=systemd:/x\n"), None);
        assert_eq!(caminho_cgroup_v2("0::/a/../b\n"), None);
        assert_eq!(caminho_cgroup_v2("0::relativo\n"), None);
    }

    /// Árvore falsa do cgroup: só com o servidor no subgrupo `servico` e `memory` disponível.
    #[test]
    fn detecta_so_a_unidade_delegada_e_liga_os_controladores() {
        let d = tempfile::tempdir();
        assert!(d.is_ok(), "{d:?}");
        let Ok(d) = d else { return };
        let mae = d.path().join("system.slice/u.service");
        let sobra = mae.join("item-velho");
        for p in [&mae.join("servico"), &sobra] {
            assert!(std::fs::create_dir_all(p).is_ok());
        }
        assert!(std::fs::write(mae.join("cgroup.controllers"), "cpu memory pids\n").is_ok());
        assert!(std::fs::write(mae.join("cgroup.subtree_control"), "").is_ok());
        let proc_ = "0::/system.slice/u.service/servico\n";
        assert_eq!(detectar(proc_, d.path()), Some(mae.clone()));
        assert_eq!(ler(&mae.join("cgroup.subtree_control")), "+memory +pids");
        // O grupo que sobrou de uma rodada anterior leva o kill (o rmdir de verdade é do
        // cgroupfs; aqui a pasta tem o arquivo dentro e fica).
        assert_eq!(ler(&sobra.join("cgroup.kill")), "1");
        // Já ligados: não escreve de novo.
        assert!(std::fs::write(mae.join("cgroup.subtree_control"), "memory pids").is_ok());
        assert_eq!(detectar(proc_, d.path()), Some(mae.clone()));
        assert_eq!(ler(&mae.join("cgroup.subtree_control")), "memory pids");
        // Fora do subgrupo `servico` ou sem `memory`: nada.
        assert_eq!(detectar("0::/system.slice/u.service\n", d.path()), None);
        assert!(std::fs::write(mae.join("cgroup.controllers"), "cpu pids\n").is_ok());
        assert_eq!(detectar(proc_, d.path()), None);
        assert_eq!(detectar("", d.path()), None);
    }

    #[test]
    fn grupo_com_teto_e_nome_limpo() {
        assert_eq!(nome_do_grupo("ab-12_x/../y z"), "item-ab-12_xyz");
        assert_eq!(nome_do_grupo(&"a".repeat(200)).len(), 5 + 64);
        let d = tempfile::tempdir();
        assert!(d.is_ok(), "{d:?}");
        let Ok(d) = d else { return };
        let g = GrupoItem::criar_em(d.path(), "exec-1", 4096);
        assert!(g.is_ok(), "{g:?}");
        let Ok(g) = g else { return };
        assert_eq!(g.caminho(), d.path().join("item-exec-1"));
        assert_eq!(
            ler(&g.caminho().join("memory.max")),
            (4096u64 * 1024 * 1024).to_string()
        );
        assert_eq!(ler(&g.caminho().join("memory.oom.group")), "1");
        assert_eq!(
            mortes_por_memoria("low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\n"),
            2
        );
        assert_eq!(mortes_por_memoria("oom_kill 0\n"), 0);
        assert_eq!(mortes_por_memoria(""), 0);
        // Raiz que não existe: erro, sem grupo.
        assert!(GrupoItem::criar_em(&d.path().join("nao"), "x", 1).is_err());
    }

    /// O invólucro sobe o `oom_score_adj` e executa o programa com os argumentos intactos.
    #[tokio::test]
    async fn involucro_sobe_oom_score_adj_e_mantem_os_argumentos() {
        assert!(INVOLUCRO.contains("oom_score_adj"));
        let mut c = comando("/bin/sh", None);
        c.arg("-c")
            .arg("cat /proc/self/oom_score_adj; printf '%s|' \"$@\"")
            .arg("x")
            .arg("a b")
            .arg("")
            .arg("$HOME");
        let out = c.output().await;
        assert!(out.is_ok(), "{out:?}");
        let Ok(out) = out else { return };
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{txt}");
        assert_eq!(txt, "1000\na b||$HOME|");
        // Grupo que não existe: avisa no stderr e roda mesmo assim.
        let out = comando("/bin/true", Some(Path::new("/nao/existe")))
            .output()
            .await;
        assert!(out.is_ok(), "{out:?}");
        let Ok(out) = out else { return };
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("sem teto de memória próprio"));
    }
}
