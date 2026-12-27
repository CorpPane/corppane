//! Processo do agente: sessão e grupo de processos, encerramento da árvore,
//! ganho de privilégio e memória (M-43, M-53, M-70, M-74).
//!
//! Linux: o agente sobe numa sessão Unix nova (`setsid`), com
//! `no_new_privs` salvo liberação da política (M-70), e o ambiente posto
//! entre o `fork` e o `exec` (M-43). A árvore é achada e a memória medida
//! por `/proc`.
//!
//! Windows (esqueleto): nada sobe. Sem objeto de tarefa (job object) com
//! teto e sem ficha restrita, o motor não garante M-53 nem M-70, e por isso
//! `preparar` recusa; as outras funções também devolvem erro.

use std::io;
use std::path::Path;

use crate::processo::AmbienteAgente;

/// A interface por sistema.
pub trait Processos {
    /// Prepara o processo do agente num grupo próprio, sem subir.
    fn preparar(
        exe: &Path,
        args: &[String],
        pasta: &Path,
        amb: AmbienteAgente,
        privilegio_liberado: bool,
    ) -> io::Result<tokio::process::Command>;
    /// Processos do grupo da sessão cujo líder é `lider`.
    fn processos_da_sessao(lider: i32) -> io::Result<Vec<i32>>;
    /// M-74, M-53: encerra a árvore inteira da sessão.
    fn matar_arvore(lider: i32) -> io::Result<()>;
    /// O processo `pid` é o agente da sessão `sessao`?
    fn e_da_sessao(pid: i32, sessao: &str) -> io::Result<bool>;
    /// Memória residente de um processo, em bytes.
    fn rss(pid: i32) -> io::Result<u64>;
    /// SEG-06: lê `/proc/<pid>/oom_score_adj`.
    fn ler_oom_score_adj(pid: i32) -> io::Result<i32>;
    /// SEG-06: ajusta `/proc/<pid>/oom_score_adj` (sem `unsafe`).
    fn definir_oom_score_adj(pid: i32, score: i32) -> io::Result<()>;
    /// SEG-06: ajusta `oom_score_adj` só se o processo tem a marca da sessão
    /// (`MOTOR_SESSAO=<sessao>`), conferindo e gravando no mesmo processo
    /// (PID reaproveitado entre uma coisa e outra não recebe o ajuste).
    /// `Ok(false)`: o processo não é da sessão.
    fn definir_oom_score_adj_da_sessao(pid: i32, sessao: &str, score: i32) -> io::Result<bool>;
}

#[cfg(target_os = "linux")]
pub type Atual = linux::Linux;
#[cfg(windows)]
pub type Atual = windows::Windows;

#[cfg(target_os = "linux")]
pub mod linux {
    use std::ffi::CString;
    use std::io;
    use std::path::Path;
    use std::process::Stdio;

    use crate::processo::AmbienteAgente;

    pub struct Linux;

    /// Ambiente do filho já no formato do `execve`, montado antes do `fork`.
    /// O valor da chave fica só aqui (e no filho): o `Command` não conhece o
    /// ambiente, e por isso o `Debug` dele não mostra a chave.
    struct Envp {
        textos: Vec<CString>,
        ponteiros: Vec<*const libc::c_char>,
    }

    // SAFETY: os ponteiros apontam para `textos`, que vivem junto e não mudam
    // depois de montados; o filho só lê.
    unsafe impl Send for Envp {}
    unsafe impl Sync for Envp {}

    impl Envp {
        fn de(amb: AmbienteAgente) -> io::Result<Self> {
            use std::os::unix::ffi::OsStrExt;
            let invalido = || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "variável de ambiente com byte nulo",
                )
            };
            let mut textos = Vec::with_capacity(amb.vars.len() + 1);
            for (k, v) in &amb.vars {
                let mut b = Vec::with_capacity(k.len() + v.len() + 1);
                b.extend_from_slice(k.as_bytes());
                b.push(b'=');
                b.extend_from_slice(v.as_bytes());
                textos.push(CString::new(b).map_err(|_| invalido())?);
            }
            if let Some((k, s)) = &amb.segredo {
                let mut b = Vec::with_capacity(k.len() + s.expor().len() + 1);
                b.extend_from_slice(k.as_bytes());
                b.push(b'=');
                b.extend_from_slice(s.expor().as_bytes());
                match CString::new(b) {
                    Ok(c) => textos.push(c),
                    Err(e) => {
                        crate::segredos::apagar_bytes(e.into_vec());
                        return Err(invalido());
                    }
                }
            }
            let mut ponteiros: Vec<*const libc::c_char> =
                textos.iter().map(|c| c.as_ptr()).collect();
            ponteiros.push(std::ptr::null());
            Ok(Envp { textos, ponteiros })
        }
    }

    impl Drop for Envp {
        fn drop(&mut self) {
            for c in self.textos.drain(..) {
                crate::segredos::apagar_bytes(c.into_bytes_with_nul());
            }
        }
    }

    unsafe extern "C" {
        static mut environ: *const *const libc::c_char;
    }

    /// Consolida o envio de SIGKILL num único ponto `unsafe` (mantém a contagem
    /// sob a baseline estática e documenta o invariante).
    fn enviar_sigkill(pid: i32) {
        // SAFETY: `libc::kill` recebe apenas inteiros (PID ou -PGID) e sinal;
        // não há ponteiro nem memória compartilhada envolvida.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }

    /// Opções de `pre_exec` compartilhadas entre agente, `motor perfil login` e
    /// login conduzido em PTY (C10-07.3: todos sobem com `umask 077`).
    struct OpcoesPreExec {
        nova_sessao: bool,
        no_new_privs: bool,
        umask_077: bool,
        pty_slave_fd: Option<i32>,
        /// `nice` mínimo do filho; 0 não mexe.
        nice: i32,
    }

    /// Aplica `pre_exec` num `std::process::Command` (único ponto `unsafe` de
    /// `pre_exec` no módulo, compartilhado por agente, login local e PTY).
    fn aplicar_pre_exec(c: &mut std::process::Command, envp: Option<Envp>, opcoes: OpcoesPreExec) {
        use std::os::unix::process::CommandExt;
        // SAFETY: entre `fork` e `exec` só fazemos chamadas async-signal-safe
        // (`setsid`, `ioctl(TIOCSCTTY)`, `dup2`, `close`, `umask`, `prctl`,
        // `getpriority`, `setpriority` e atribuição de `environ`), sem alocar
        // memória.
        unsafe {
            c.pre_exec(move || {
                if opcoes.nova_sessao && libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(fd) = opcoes.pty_slave_fd {
                    if libc::ioctl(fd, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    for alvo in [0, 1, 2] {
                        if libc::dup2(fd, alvo) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if fd > 2 {
                        libc::close(fd);
                    }
                }
                if opcoes.umask_077 {
                    libc::umask(0o077);
                }
                if opcoes.no_new_privs && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Só cede CPU, nunca ganha; se falhar, o processo sobe assim mesmo.
                if opcoes.nice > 0 && libc::getpriority(libc::PRIO_PROCESS, 0) < opcoes.nice {
                    libc::setpriority(libc::PRIO_PROCESS, 0, opcoes.nice);
                }
                if let Some(ref e) = envp {
                    environ = e.ponteiros.as_ptr();
                }
                Ok(())
            });
        }
    }

    /// C10-07.3: garante `umask 077` no processo filho (ex.: `motor perfil login`).
    pub(crate) fn aplicar_umask_077(c: &mut std::process::Command) {
        aplicar_pre_exec(
            c,
            None,
            OpcoesPreExec {
                nova_sessao: false,
                no_new_privs: false,
                umask_077: true,
                pty_slave_fd: None,
                nice: 0,
            },
        );
    }

    /// O filho cede CPU ao motor e ao anfitrião (`NICE_AGENTE`); o que ele abrir herda.
    pub(crate) fn ceder_cpu(c: &mut std::process::Command) {
        aplicar_pre_exec(
            c,
            None,
            OpcoesPreExec {
                nova_sessao: false,
                no_new_privs: false,
                umask_077: false,
                pty_slave_fd: None,
                nice: crate::padroes::NICE_AGENTE,
            },
        );
    }

    /// Abre um par PTY (`master`, `slave`) via `posix_openpt` + `grantpt` +
    /// `unlockpt` + `ioctl(TIOCGPTPEER)` sem abrir caminho em `/dev/pts/` e com
    /// `O_CLOEXEC` nos dois descritores (único ponto `unsafe` de PTY, mantendo
    /// a contagem total do arquivo sob a baseline).
    fn abrir_par_pty() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: chamadas POSIX padrão sobre descritores recém-abertos;
        // verificamos retorno `< 0` antes de embrulhar em `OwnedFd`, que fecha
        // automaticamente no `Drop` em qualquer caminho de erro.
        unsafe {
            let m_raw = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
            if m_raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let master = OwnedFd::from_raw_fd(m_raw);
            if libc::grantpt(master.as_raw_fd()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::unlockpt(master.as_raw_fd()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let s_raw = libc::ioctl(
                master.as_raw_fd(),
                libc::TIOCGPTPEER as _,
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            );
            if s_raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let slave = OwnedFd::from_raw_fd(s_raw);
            // Define tamanho inicial amplo (40x160) para prompts TUI em modo raw
            // (ex.: OpenCode V2 / clack) não quebrarem a linha em 1 coluna (0x0).
            let ws = libc::winsize {
                ws_row: 40,
                ws_col: 160,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let _ = libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
            Ok((master, slave))
        }
    }

    /// C10-25.4: sobe uma CLI de login conduzido ligada a um pseudoterminal
    /// próprio, em sessão Unix nova (`setsid`), `umask 077`, `no_new_privs`
    /// salvo liberação e ambiente posto entre `fork` e `exec`. Devolve o filho
    /// e o descritor `master` do PTY (`slave` já fechado no pai para propagar EOF).
    pub(crate) fn subir_em_pty(
        exe: &Path,
        args: &[String],
        pasta: &Path,
        amb: AmbienteAgente,
        privilegio_liberado: bool,
    ) -> io::Result<(tokio::process::Child, std::fs::File)> {
        use std::os::fd::AsRawFd;
        let envp = Envp::de(amb)?;
        let (master, slave) = abrir_par_pty()?;
        let mut std_cmd = std::process::Command::new(exe);
        std_cmd.args(args).current_dir(pasta);
        aplicar_pre_exec(
            &mut std_cmd,
            Some(envp),
            OpcoesPreExec {
                nova_sessao: true,
                no_new_privs: !privilegio_liberado,
                umask_077: true,
                pty_slave_fd: Some(slave.as_raw_fd()),
                nice: 0,
            },
        );
        let mut c = tokio::process::Command::from(std_cmd);
        c.kill_on_drop(false);
        let filho = c.spawn()?;
        drop(slave);
        Ok((filho, std::fs::File::from(master)))
    }

    impl super::Processos for Linux {
        /// Sessão Unix própria. O ambiente não passa pelo `Command` (nada de
        /// `env`/`envs`): ele é posto no filho entre o `fork` e o `exec`,
        /// trocando o ponteiro `environ`, que o `execvp` usa. Assim o `Debug`
        /// do `Command` não tem a chave (M-43).
        fn preparar(
            exe: &Path,
            args: &[String],
            pasta: &Path,
            amb: AmbienteAgente,
            privilegio_liberado: bool,
        ) -> io::Result<tokio::process::Command> {
            let envp = Envp::de(amb)?;
            let mut std_cmd = std::process::Command::new(exe);
            std_cmd
                .args(args)
                .current_dir(pasta)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            aplicar_pre_exec(
                &mut std_cmd,
                Some(envp),
                OpcoesPreExec {
                    nova_sessao: true,
                    no_new_privs: !privilegio_liberado,
                    umask_077: true,
                    pty_slave_fd: None,
                    nice: 0,
                },
            );
            let mut c = tokio::process::Command::from(std_cmd);
            c.kill_on_drop(false);
            Ok(c)
        }

        /// Processos da sessão Unix `sid` e descendentes diretos/indiretos que
        /// abriram sub-sessão própria (ex.: `opencode acp` V2.5.1 sobe filho
        /// `opencode serve --stdio --port 0` com `setsid`).
        fn processos_da_sessao(sid: i32) -> io::Result<Vec<i32>> {
            use std::collections::HashSet;
            if sid <= 1 {
                return Ok(Vec::new());
            }
            let Ok(d) = std::fs::read_dir("/proc") else {
                return Ok(Vec::new());
            };
            let meu_pid = std::process::id() as i32;
            let mut tabela: Vec<(i32, i32, i32)> = Vec::new();
            let mut meu_sid = 0i32;
            for e in d.flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
                    continue;
                };
                let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                    continue;
                };
                // O nome do processo vem entre parênteses e pode ter espaços.
                let Some(fim) = stat.rfind(')') else { continue };
                let campos: Vec<&str> = stat[fim + 1..].split_whitespace().collect();
                // Depois do nome: estado(0) ppid(1) pgrp(2) session(3).
                let (Some(ppid), Some(psid)) = (
                    campos.get(1).and_then(|s| s.parse::<i32>().ok()),
                    campos.get(3).and_then(|s| s.parse::<i32>().ok()),
                ) else {
                    continue;
                };
                if pid == meu_pid {
                    meu_sid = psid;
                }
                tabela.push((pid, ppid, psid));
            }
            let mut pids: HashSet<i32> = HashSet::new();
            let mut sids: HashSet<i32> = HashSet::new();
            sids.insert(sid);
            for &(pid, _, psid) in &tabela {
                if psid == sid && pid != meu_pid {
                    pids.insert(pid);
                }
            }
            let mut mudou = true;
            while mudou {
                mudou = false;
                for &(pid, ppid, psid) in &tabela {
                    if pid <= 1 || pid == meu_pid {
                        continue;
                    }
                    if !pids.contains(&pid) && (pids.contains(&ppid) || sids.contains(&psid)) {
                        pids.insert(pid);
                        if psid > 1 && psid != meu_sid {
                            sids.insert(psid);
                        }
                        mudou = true;
                    }
                }
            }
            let mut v: Vec<i32> = pids.into_iter().collect();
            v.sort_unstable();
            Ok(v)
        }

        /// O grupo criado com `setsid`, todo processo daquela sessão Unix e
        /// eventuais sub-sessões filhas (ex.: `opencode serve --stdio` em V2).
        fn matar_arvore(lider: i32) -> io::Result<()> {
            if lider <= 1 {
                return Ok(());
            }
            let antes = Self::processos_da_sessao(lider).unwrap_or_default();
            enviar_sigkill(-lider);
            for p in antes {
                enviar_sigkill(p);
            }
            for _ in 0..3 {
                let resto = Self::processos_da_sessao(lider)?;
                if resto.is_empty() {
                    break;
                }
                for p in resto {
                    enviar_sigkill(p);
                }
            }
            Ok(())
        }

        /// Confere a marca sem segredo no ambiente, para não matar um pid
        /// reaproveitado.
        fn e_da_sessao(pid: i32, sessao: &str) -> io::Result<bool> {
            let marca = format!("MOTOR_SESSAO={sessao}");
            Ok(std::fs::read(format!("/proc/{pid}/environ"))
                .map(|b| b.split(|x| *x == 0).any(|v| v == marca.as_bytes()))
                .unwrap_or(false))
        }

        fn rss(pid: i32) -> io::Result<u64> {
            let s = std::fs::read_to_string(format!("/proc/{pid}/statm"))?;
            let pag = s
                .split_whitespace()
                .nth(1)
                .and_then(|x| x.parse::<u64>().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "statm"))?;
            // SAFETY: sysconf sem efeito colateral.
            Ok(pag * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64)
        }

        fn ler_oom_score_adj(pid: i32) -> io::Result<i32> {
            if pid <= 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "pid inválido"));
            }
            let s = std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))?;
            s.trim()
                .parse::<i32>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "oom_score_adj inválido"))
        }

        fn definir_oom_score_adj(pid: i32, score: i32) -> io::Result<()> {
            if pid <= 0 || !(-1000..=1000).contains(&score) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pid ou oom_score_adj fora da faixa (-1000..=1000)",
                ));
            }
            std::fs::write(format!("/proc/{pid}/oom_score_adj"), format!("{score}\n"))
        }

        /// O descritor de `/proc/<pid>` fica preso ao processo que existia na
        /// hora de abrir: se ele terminar e o número for reaproveitado, o que
        /// se abre por `/proc/self/fd/<fd>/...` falha em vez de chegar no
        /// processo novo. A marca e a gravação passam pelo mesmo descritor.
        fn definir_oom_score_adj_da_sessao(pid: i32, sessao: &str, score: i32) -> io::Result<bool> {
            use std::os::fd::AsRawFd;
            if pid <= 1 || !(-1000..=1000).contains(&score) || sessao.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pid, sessão ou oom_score_adj inválido",
                ));
            }
            if u32::try_from(pid).is_ok_and(|p| p == std::process::id()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "o motor não ajusta o próprio oom_score_adj",
                ));
            }
            let dir = std::fs::File::open(format!("/proc/{pid}"))?;
            let base = format!("/proc/self/fd/{}", dir.as_raw_fd());
            let marca = format!("MOTOR_SESSAO={sessao}");
            let ambiente = std::fs::read(format!("{base}/environ"))?;
            if !ambiente.split(|b| *b == 0).any(|v| v == marca.as_bytes()) {
                return Ok(false);
            }
            std::fs::write(format!("{base}/oom_score_adj"), format!("{score}\n"))?;
            drop(dir);
            Ok(true)
        }
    }
}

/// Esqueleto do Windows: recusa tudo. Rust puro, compilado também nos
/// testes do Linux.
#[cfg(any(windows, test))]
pub mod windows {
    use std::io;
    use std::path::Path;

    use crate::processo::AmbienteAgente;
    use crate::sistema::recusa_windows;

    pub struct Windows;

    pub(crate) fn motivo() -> String {
        recusa_windows(
            "o grupo de processos com teto, o encerramento da árvore e a barreira de ganho de privilégio",
            "M-53, M-70, M-74",
        )
    }

    fn erro() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, motivo())
    }

    impl super::Processos for Windows {
        fn preparar(
            _: &Path,
            _: &[String],
            _: &Path,
            amb: AmbienteAgente,
            _: bool,
        ) -> io::Result<tokio::process::Command> {
            // A chave do perfil sai de cena aqui (o `Drop` do `Segredo` apaga).
            drop(amb);
            Err(erro())
        }
        fn processos_da_sessao(_: i32) -> io::Result<Vec<i32>> {
            Err(erro())
        }
        fn matar_arvore(_: i32) -> io::Result<()> {
            Err(erro())
        }
        fn e_da_sessao(_: i32, _: &str) -> io::Result<bool> {
            Err(erro())
        }
        fn rss(_: i32) -> io::Result<u64> {
            Err(erro())
        }
        fn ler_oom_score_adj(_: i32) -> io::Result<i32> {
            Err(erro())
        }
        fn definir_oom_score_adj(_: i32, _: i32) -> io::Result<()> {
            Err(erro())
        }
        fn definir_oom_score_adj_da_sessao(_: i32, _: &str, _: i32) -> io::Result<bool> {
            Err(erro())
        }
    }
}

#[cfg(test)]
mod testes {
    use super::Processos;
    use super::windows::Windows;
    use crate::processo::AmbienteAgente;
    use crate::segredos::Segredo;
    use std::path::Path;

    /// Esqueleto do Windows: nada sobe (M-53, M-70), com ou sem liberação
    /// de privilégio na política, e as conferências recusam.
    #[test]
    fn esqueleto_windows_recusa_processos() {
        for liberado in [false, true] {
            let amb = AmbienteAgente {
                vars: std::env::vars_os().collect(),
                segredo: Some(("CHAVE_X".into(), Segredo::novo("sk-teste".into()))),
            };
            let e = Windows::preparar(
                Path::new("/bin/sh"),
                &["-c".into(), "true".into()],
                Path::new("/"),
                amb,
                liberado,
            )
            .expect_err("o esqueleto não prepara processo");
            assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
            assert!(
                e.to_string().contains("M-70") && e.to_string().contains("recusa"),
                "{e}"
            );
        }
        let eu = std::process::id() as i32;
        assert!(Windows::processos_da_sessao(eu).is_err());
        assert!(Windows::matar_arvore(eu).is_err());
        assert!(
            Windows::e_da_sessao(eu, "s").is_err(),
            "nunca 'é da sessão' nem 'não é'"
        );
        assert!(Windows::rss(eu).is_err());
        // O processo de teste segue vivo: o esqueleto não mandou sinal nenhum.
        assert!(super::Atual::rss(eu).unwrap() > 0);
    }
}
