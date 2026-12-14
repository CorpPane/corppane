//! Executor confinado do shell rápido: todo comando externo roda **fora** do processo do
//! `servico`, num processo próprio que se tranca antes de chamar o `/bin/sh`.
//!
//! O processo pai (o `servico`) nunca chama `/bin/sh` direto. Ele sobe o executor (o próprio
//! binário, `servico shell-rapido-worker`, ou o binário de teste `shell-rapido-worker`) com o
//! ambiente zerado, e o executor, antes do `exec`:
//!
//! - abre uma sessão Unix nova (`setsid`), para o pai encerrar a árvore inteira pelo grupo;
//! - fecha todo descritor herdado acima de 2 (`close_range(3, ~0)`): um descritor aberto sem
//!   `CLOEXEC` no pai (banco, soquete, cofre) não chega ao comando;
//! - aplica rlimits (sem core, teto de arquivos abertos, de memória de dados, de CPU quando
//!   pedido, e `RLIMIT_FSIZE = 0` quando a escrita está fechada) e grava `oom_score_adj = 1000`
//!   (o comando é o primeiro a morrer se a memória acabar, não o `servico`);
//! - aplica Landlock ABI v4 com `HardRequirement` (sem Landlock completo o comando **não**
//!   roda): leitura e execução só nas pastas do sistema, leitura de poucos arquivos de `/etc`,
//!   a raiz da área da sessão (escrita só quando a política e o papel na área deixam) e nada
//!   mais; nem a pasta de dados, nem `nucleo.db`, nem o cofre, nem `/proc`. TCP (conectar e
//!   escutar) fica sempre negado: comando externo **nunca** tem rede (a permissão de rede da
//!   política vale só para o `fetch` interno, que passa pela guarda SSRF). O Landlock liga
//!   `no_new_privs`;
//! - zera o ambiente de novo e põe só uma lista curta e explícita (`PATH`, `HOME`, `LANG`,
//!   `LC_ALL`, `TERM`, `TMPDIR` quando há pasta temporária, e as variáveis `OUT_*`/`FILE_*`
//!   do lote).
//!
//! - instala o filtro seccomp (`crate::filtro_seccomp`): `socket()` por domínio e tipo,
//!   io_uring negado, sinal só para o próprio grupo (de forma grosseira) e o mesmo para o x32;
//!
//! Comando externo só liga se a sonda de capacidade (`provar_capacidade`, que roda o executor
//! com `--provar`) mostrar Landlock v4 completo **e** o filtro instalado e funcionando; senão o
//! `servico` deixa o executor sem lançador e o comando externo fica fechado.
//!
//! Quando o kernel tem Landlock ABI v6 ou acima, o executor pede também, em melhor esforço,
//! o escopo de sinal e de soquete UNIX abstrato (sinal e conexão só dentro do próprio
//! domínio). A v4 completa segue obrigatória; o escopo não é exigido.
//!
//! O que o Landlock do kernel 6.8 (ABI v4) **não** cobre fica dito aqui para ninguém supor o
//! contrário: datagramas UDP, conexão a soquete UNIX existente e sinal a processo do mesmo
//! usuário. Por isso comando externo continua fechado por padrão na política.
//!
//! Limites conhecidos de memória e processos: `RLIMIT_AS` não é usado (quebra node e JVM,
//! que reservam muito espaço virtual sem usar); `RLIMIT_DATA` limita a memória privada que o
//! comando de fato pode mapear para escrita. `RLIMIT_NPROC` também não serve: ele conta os
//! processos do **usuário** inteiro, e o executor roda com o mesmo usuário do `servico`; um
//! teto baixo travaria o serviço, um alto não segura nada. Contra bomba de processos, o que
//! segura hoje é o teto de CPU e o encerramento do grupo inteiro pelo pai; o fechamento real é
//! um usuário (ou cgroup) por área.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

/// Nome do subcomando com que o `servico` se reexecuta como executor confinado.
pub const SUBCOMANDO_WORKER: &str = "shell-rapido-worker";

/// `PATH` fixo do comando confinado.
pub const PATH_CONFINADO: &str = "/usr/local/bin:/usr/bin:/bin";

/// Quem sobe o executor confinado: o binário e, se houver, o subcomando que o põe nesse papel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lancador {
    pub exe: PathBuf,
    pub subcomando: Option<String>,
}

/// O que o executor recebe por argumento.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PedidoConfinado {
    pub raiz: PathBuf,
    pub cwd: PathBuf,
    pub escrita: bool,
    /// Arquivos fora da raiz que o comando pode só ler (ex.: `$FILE_<id>` do lote).
    pub leituras_extra: Vec<PathBuf>,
    /// Pasta temporária privada desta execução (só com escrita).
    pub tmp: Option<PathBuf>,
    /// Teto de CPU em segundos (`RLIMIT_CPU`), quando houver.
    pub cpu_s: Option<u64>,
    pub cmd: String,
}

/// Nome de variável que pode atravessar para o comando confinado (`OUT_<id>` / `FILE_<id>`).
pub fn nome_var_permitido(nome: &str) -> bool {
    let resto = nome
        .strip_prefix("OUT_")
        .or_else(|| nome.strip_prefix("FILE_"));
    resto.is_some_and(|r| {
        !r.is_empty() && r.len() <= 48 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// Argumentos do executor, na ordem em que `worker_main` lê.
pub fn argumentos(pedido: &PedidoConfinado) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = vec![
        "--raiz".into(),
        pedido.raiz.clone().into_os_string(),
        "--cwd".into(),
        pedido.cwd.clone().into_os_string(),
    ];
    if pedido.escrita {
        a.push("--escrita".into());
    }
    for l in &pedido.leituras_extra {
        a.push("--ler".into());
        a.push(l.clone().into_os_string());
    }
    if let Some(t) = &pedido.tmp {
        a.push("--tmp".into());
        a.push(t.clone().into_os_string());
    }
    if let Some(c) = pedido.cpu_s {
        a.push("--cpu".into());
        a.push(c.to_string().into());
    }
    a.push("--".into());
    a.push(pedido.cmd.clone().into());
    a
}

/// Monta o processo do executor confinado. O ambiente do `servico` **não** passa: o comando
/// nasce com `env_clear()` e só leva as variáveis `OUT_*`/`FILE_*` válidas de `vars`.
pub fn montar_comando(
    lancador: &Lancador,
    pedido: &PedidoConfinado,
    vars: &HashMap<String, String>,
) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(&lancador.exe);
    if let Some(s) = &lancador.subcomando {
        c.arg(s);
    }
    c.args(argumentos(pedido))
        .env_clear()
        .current_dir(&pedido.cwd)
        .kill_on_drop(true);
    for (k, v) in vars {
        if nome_var_permitido(k) && !v.contains('\0') {
            c.env(k, v);
        }
    }
    c
}

/// Encerra a árvore inteira do executor (ele abriu sessão própria; o grupo tem o mesmo número
/// do processo). Sem efeito fora do Linux.
pub fn matar_arvore(pid: Option<u32>) {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Pid, Signal, kill_process_group};
        if let Some(p) = pid
            .and_then(|p| i32::try_from(p).ok())
            .filter(|p| *p > 1)
            .and_then(Pid::from_raw)
        {
            let _ = kill_process_group(p, Signal::KILL);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
    }
}

/// Lê os argumentos do executor (sem o nome do subcomando).
pub fn ler_argumentos(args: &[String]) -> Result<PedidoConfinado, String> {
    let mut p = PedidoConfinado::default();
    let mut raiz = None;
    let mut cwd = None;
    let mut it = args.iter();
    let mut cmd = None;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--raiz" => raiz = it.next().map(PathBuf::from),
            "--cwd" => cwd = it.next().map(PathBuf::from),
            "--escrita" => p.escrita = true,
            // Comando externo nunca tem rede: a permissão de rede vale só para o `fetch`
            // interno, que passa pela guarda SSRF.
            "--rede" => return Err("comando externo não tem rede".to_owned()),
            "--ler" => {
                let v = it.next().ok_or("--ler sem arquivo")?;
                p.leituras_extra.push(PathBuf::from(v));
            }
            "--tmp" => p.tmp = Some(PathBuf::from(it.next().ok_or("--tmp sem pasta")?)),
            "--cpu" => {
                let v = it.next().ok_or("--cpu sem valor")?;
                p.cpu_s = Some(v.parse().map_err(|_| "--cpu inválido")?);
            }
            "--" => {
                cmd = it.next().cloned();
                if it.next().is_some() {
                    return Err("argumento sobrando depois do comando".to_owned());
                }
                break;
            }
            outro => return Err(format!("argumento desconhecido: {outro}")),
        }
    }
    p.raiz = raiz.ok_or("--raiz ausente")?;
    p.cwd = cwd.ok_or("--cwd ausente")?;
    p.cmd = cmd.ok_or("comando ausente depois de --")?;
    if p.cmd.contains('\0') {
        return Err("comando com byte nulo".to_owned());
    }
    if p.tmp.is_some() && !p.escrita {
        return Err("--tmp só com --escrita".to_owned());
    }
    Ok(p)
}

/// Ponto de entrada do executor confinado (`servico shell-rapido-worker ...` ou o binário de
/// teste). Só volta em erro: em sucesso o processo vira o `/bin/sh`.
/// Primeiro argumento que põe o executor no modo de sonda: confina igual, não roda comando,
/// confere de dentro que o confinamento vale e imprime `ok ...`.
pub const ARG_PROVAR: &str = "--provar";

/// Roda o executor em modo de sonda com a raiz pedida e devolve o relato (`ok ...`).
/// Qualquer outra coisa (executor que não sobe, Landlock incompleto, filtro que não instala ou
/// não segura) é erro: quem chama deixa o comando externo fechado.
pub async fn provar_capacidade(
    lancador: &Lancador,
    raiz: &std::path::Path,
) -> Result<String, String> {
    let mut c = tokio::process::Command::new(&lancador.exe);
    if let Some(s) = &lancador.subcomando {
        c.arg(s);
    }
    c.arg(ARG_PROVAR)
        .arg("--raiz")
        .arg(raiz)
        .arg("--cwd")
        .arg(raiz)
        .args(["--", "true"])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let saida = tokio::time::timeout(std::time::Duration::from_secs(10), c.output())
        .await
        .map_err(|_| "a sonda do executor não respondeu em 10 s".to_owned())?
        .map_err(|e| format!("a sonda do executor não subiu: {e}"))?;
    let out = String::from_utf8_lossy(&saida.stdout).trim().to_owned();
    if saida.status.success() && out.starts_with("ok ") {
        Ok(out)
    } else {
        Err(format!(
            "a sonda do executor recusou: {} {}",
            out,
            String::from_utf8_lossy(&saida.stderr).trim()
        ))
    }
}

pub fn worker_main(args: &[String]) -> ExitCode {
    match executar_worker(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("shell rápido: o comando não rodou porque o confinamento falhou: {e}");
            ExitCode::from(126)
        }
    }
}

#[cfg(target_os = "linux")]
fn executar_worker(args: &[String]) -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    let (provar, args) = match args.split_first() {
        Some((a, resto)) if a == ARG_PROVAR => (true, resto),
        _ => (false, args),
    };
    let p = ler_argumentos(args)?;
    let raiz = std::fs::canonicalize(&p.raiz).map_err(|e| format!("raiz: {e}"))?;
    if !raiz.is_dir() || raiz == std::path::Path::new("/") {
        return Err("raiz inválida".to_owned());
    }
    let cwd = std::fs::canonicalize(&p.cwd).map_err(|e| format!("cwd: {e}"))?;
    if !cwd.starts_with(&raiz) || !cwd.is_dir() {
        return Err("cwd fora da raiz da área".to_owned());
    }
    let mut leituras = Vec::new();
    for l in &p.leituras_extra {
        let c = std::fs::canonicalize(l).map_err(|e| format!("--ler: {e}"))?;
        if !c.is_file() {
            return Err("--ler precisa ser arquivo".to_owned());
        }
        leituras.push(c);
    }
    let tmp = match &p.tmp {
        Some(t) => {
            let c = std::fs::canonicalize(t).map_err(|e| format!("--tmp: {e}"))?;
            if !c.is_dir() {
                return Err("--tmp precisa ser pasta".to_owned());
            }
            Some(c)
        }
        None => None,
    };

    rustix::process::setsid().map_err(|e| format!("setsid: {e}"))?;
    cru::fechar_acima_de_2()?;
    aplicar_rlimits(p.escrita, p.cpu_s)?;
    // Antes do Landlock: depois dele `/proc` fica fechado.
    gravar_oom_score_adj()?;
    let escopo = linux::aplicar_landlock(&raiz, p.escrita, &leituras, tmp.as_deref())?;
    // Depois do Landlock (que usa chamadas próprias) e antes do `exec`; o pid do executor é o
    // grupo e a sessão (`setsid` acima).
    crate::filtro_seccomp::instalar(std::process::id())?;
    if provar {
        println!("{}", provar_dentro(escopo)?);
        return Ok(());
    }

    // Lista curta e explícita: nada do ambiente de quem chamou passa, só `OUT_*`/`FILE_*`.
    let vars_lote: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| nome_var_permitido(k))
        .collect();
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(&p.cmd)
        .current_dir(&cwd)
        .env_clear()
        .env("PATH", PATH_CONFINADO)
        .env("HOME", &raiz)
        .env("PWD", &cwd)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "dumb");
    if let Some(t) = &tmp {
        cmd.env("TMPDIR", t);
    }
    for (k, v) in vars_lote {
        cmd.env(k, v);
    }
    let err = cmd.exec();
    Err(format!("exec /bin/sh: {err}"))
}

/// Confere de dentro, já confinado, que o confinamento segura. Cada item que passasse viraria
/// erro (e o comando externo ficaria fechado).
#[cfg(target_os = "linux")]
fn provar_dentro(escopo: bool) -> Result<String, String> {
    // Primeiro, antes de abrir qualquer coisa: nada herdado acima de 2 (o `close_range` valeu).
    if let Some(n) = (3..1024).find(|n| cru::fd_aberto(*n)) {
        return Err(format!("descritor {n} herdado continua aberto"));
    }
    if std::fs::read_to_string("/proc/self/status").is_ok() {
        return Err("Landlock deixou /proc aberto".to_owned());
    }
    if std::os::unix::net::UnixDatagram::unbound().is_ok() {
        return Err("filtro deixou soquete UNIX".to_owned());
    }
    if std::net::UdpSocket::bind("127.0.0.1:0").is_ok() {
        return Err("filtro deixou UDP".to_owned());
    }
    if std::net::TcpListener::bind("127.0.0.1:0").is_ok() {
        return Err("filtro deixou TCP".to_owned());
    }
    if cru::io_uring_setup().is_ok() {
        return Err("filtro deixou io_uring".to_owned());
    }
    let x32 = match cru::socket_x32() {
        Ok(()) => return Err("filtro deixou socket() pelo x32".to_owned()),
        Err(e) if e == libc::EPERM => "negado",
        Err(_) => "ausente",
    };
    let eu = std::process::id();
    if let Some(pai) = rustix::process::getppid()
        && pai.as_raw_nonzero().get().unsigned_abs() < eu
        && rustix::process::test_kill_process(pai).is_ok()
    {
        return Err("filtro deixou sinal para o processo pai".to_owned());
    }
    if let Some(pai) = rustix::process::getppid()
        && cru::prlimit_ler(pai.as_raw_nonzero().get()).is_ok()
    {
        return Err("filtro deixou prlimit64 no processo pai".to_owned());
    }
    if rustix::fs::memfd_create("sonda", rustix::fs::MemfdFlags::CLOEXEC).is_ok() {
        return Err("filtro deixou memfd_create".to_owned());
    }
    if cru::shmget().is_ok() {
        return Err("filtro deixou IPC System V".to_owned());
    }
    if cru::chaveiro_ler().is_ok() {
        return Err("filtro deixou o chaveiro do usuário".to_owned());
    }
    Ok(format!(
        "ok landlock=v4 escopo_v6={} seccomp=sim x32={x32}",
        if escopo { "sim" } else { "não" }
    ))
}

#[cfg(not(target_os = "linux"))]
fn executar_worker(args: &[String]) -> Result<(), String> {
    let _ = ler_argumentos(args)?;
    Err("o executor confinado só existe no Linux; comando externo fica fechado aqui".to_owned())
}

/// Teto de `RLIMIT_DATA` do comando confinado (memória privada gravável: heap, `mmap`
/// anônimo). 4 GiB: folga para node/JVM/compiladores, sem deixar um comando sozinho levar a
/// máquina inteira.
pub const TETO_DADOS: u64 = 4 * 1024 * 1024 * 1024;

/// Valor gravado em `/proc/self/oom_score_adj` do executor (o máximo: morre primeiro).
pub const OOM_SCORE_ADJ: &str = "1000";

#[cfg(target_os = "linux")]
fn gravar_oom_score_adj() -> Result<(), String> {
    // Subir o próprio `oom_score_adj` não pede privilégio. Falhar aqui fecha o comando: sem
    // isso, quem o OOM escolheria poderia ser o `servico`.
    std::fs::write("/proc/self/oom_score_adj", OOM_SCORE_ADJ)
        .map_err(|e| format!("oom_score_adj: {e}"))
}

/// Chamadas cruas do executor: o **único** lugar do pacote com `unsafe` (exceção aprovada na
///  e registrada no `scripts/gate-p10.mjs`). O pacote usa `unsafe_code = "deny"`
/// em vez de `forbid` só por este módulo. Nem a `std` nem o `rustix` 1.1.6 expõem com
/// interface segura `close_range`, `io_uring_setup`, a chamada pelo número x32, `prlimit64`
/// em outro pid só para leitura, IPC System V, `keyctl` ou a consulta de um número cru de
/// descritor.
///
/// Fora o `fechar_acima_de_2`, cada função é uma **tentativa** que a sonda de capacidade
/// (`--provar`) faz já confinada e que tem de dar errado. Ficam públicas (`#[doc(hidden)]`)
/// para o binário de teste usar as mesmas chamadas sem ter `unsafe` próprio.
#[cfg(target_os = "linux")]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod cru {
    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// Fecha tudo de 3 para cima com `close_range` (Linux 5.9+). Em kernel sem `close_range`
    /// devolve erro e o comando não roda (fechado por padrão).
    pub(super) fn fechar_acima_de_2() -> Result<(), String> {
        // SAFETY: `close_range(3, u32::MAX, 0)` só fecha descritores; nenhum descritor de 3 para
        // cima é usado depois daqui por este processo (o Landlock e o `exec` abrem os seus
        // depois, e a `std` não guarda descritor aberto no executor neste ponto).
        let r = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
        if r == 0 {
            return Ok(());
        }
        Err(format!("close_range: {}", std::io::Error::last_os_error()))
    }

    /// O número `n` é um descritor aberto neste processo? (`fcntl(F_GETFD)`, só consulta.)
    pub fn fd_aberto(n: i32) -> bool {
        // SAFETY: `fcntl(F_GETFD)` só consulta o número; não lê nem muda o descritor.
        unsafe { libc::fcntl(n, libc::F_GETFD) >= 0 }
    }

    /// Tenta `io_uring_setup`. `Ok` = conseguiu (o filtro falhou); `Err(errno)` = negado. Um
    /// descritor que viesse ficaria aberto até o fim do processo de sonda.
    pub fn io_uring_setup() -> Result<(), i32> {
        // `struct io_uring_params` tem 120 bytes, alinhada a 8 (`[u64; 15]`); zerada é um
        // pedido válido.
        let mut params = [0u64; 15];
        // SAFETY: o ponteiro aponta para 120 bytes válidos, alinhados a 8 e graváveis durante
        // a chamada.
        let r = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
        if r >= 0 { Ok(()) } else { Err(errno()) }
    }

    /// Tenta **ler** (`new_limit` nulo) o `RLIMIT_CORE` de outro processo com `prlimit64`.
    /// Só leitura: se o filtro falhasse, a sonda não mudaria nada no outro processo.
    pub fn prlimit_ler(pid: i32) -> Result<(), i32> {
        let mut antigo = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `new_limit` nulo (só leitura) e `old_limit` aponta para um `rlimit64`
        // válido e gravável durante a chamada.
        let r = unsafe { libc::prlimit64(pid, libc::RLIMIT_CORE, std::ptr::null(), &mut antigo) };
        if r == 0 { Ok(()) } else { Err(errno()) }
    }

    /// Tenta criar um segmento de memória compartilhada System V (e o apaga se conseguir,
    /// para não deixar segmento órfão no sistema).
    pub fn shmget() -> Result<(), i32> {
        // SAFETY: `shmget` só recebe inteiros; `shmctl(IPC_RMID)` não lê o ponteiro (nulo).
        let id = unsafe {
            let id = libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600);
            if id >= 0 {
                libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
            }
            id
        };
        if id >= 0 { Ok(()) } else { Err(errno()) }
    }

    /// Tenta ler o id do chaveiro do usuário (`keyctl(KEYCTL_GET_KEYRING_ID,
    /// KEY_SPEC_USER_KEYRING, 0)`, sem criar nada).
    pub fn chaveiro_ler() -> Result<(), i32> {
        // SAFETY: `keyctl` com esses argumentos só recebe inteiros.
        let r = unsafe { libc::syscall(libc::SYS_keyctl, 0, -4, 0) };
        if r >= 0 { Ok(()) } else { Err(errno()) }
    }

    /// Tenta `socket(AF_UNIX, SOCK_STREAM)` pelo número x32. `Ok` = conseguiu (o filtro
    /// falhou); `Err(EPERM)` = negado pelo filtro; outro erro = kernel sem x32.
    pub fn socket_x32() -> Result<(), i32> {
        if !cfg!(target_arch = "x86_64") {
            return Err(libc::ENOSYS);
        }
        let nr = libc::SYS_socket | crate::filtro_seccomp::BIT_X32;
        // SAFETY: `socket` só recebe inteiros.
        let r = unsafe { libc::syscall(nr, libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if r >= 0 { Ok(()) } else { Err(errno()) }
    }
}

#[cfg(target_os = "linux")]
fn aplicar_rlimits(escrita: bool, cpu_s: Option<u64>) -> Result<(), String> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let fixar = |r: Resource, v: u64, nome: &str| {
        setrlimit(
            r,
            Rlimit {
                current: Some(v),
                maximum: Some(v),
            },
        )
        .map_err(|e| format!("{nome}: {e}"))
    };
    fixar(Resource::Core, 0, "RLIMIT_CORE")?;
    fixar(Resource::Nofile, 1024, "RLIMIT_NOFILE")?;
    fixar(Resource::Data, TETO_DADOS, "RLIMIT_DATA")?;
    // Sem escrita, nem arquivo comum novo (pipe e `/dev/null` não contam no `RLIMIT_FSIZE`).
    let fsize = if escrita { 1024 * 1024 * 1024 } else { 0 };
    fixar(Resource::Fsize, fsize, "RLIMIT_FSIZE")?;
    if let Some(c) = cpu_s {
        fixar(Resource::Cpu, c.max(1), "RLIMIT_CPU")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::path::{Path, PathBuf};

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, LandlockStatus, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
    };

    /// Pastas do sistema com leitura e execução.
    const SISTEMA: &[&str] = &[
        "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
    ];
    /// Arquivos e pastas de `/etc` que o carregador e as ferramentas comuns leem. `/etc`
    /// inteiro não entra (pode ter configuração do serviço).
    const ETC_SEMPRE: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/mime.types",
        "/etc/inputrc",
        "/etc/terminfo",
    ];

    fn existentes(lista: &[&str]) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = Vec::new();
        for p in lista {
            if let Ok(c) = std::fs::canonicalize(p)
                && !v.contains(&c)
            {
                v.push(c);
            }
        }
        v
    }

    /// Aplica o Landlock. A parte da ABI v4 (arquivos e TCP) é exigida; o escopo da ABI v6
    /// (sinal e soquete UNIX abstrato só dentro do domínio) entra em melhor esforço. Devolve
    /// se o escopo ficou ativo.
    pub(crate) fn aplicar_landlock(
        raiz: &Path,
        escrita: bool,
        leituras: &[PathBuf],
        tmp: Option<&Path>,
    ) -> Result<bool, String> {
        let abi = ABI::V4;
        // Melhor esforço só para o escopo: num kernel sem ABI v6 ele cai fora em silêncio.
        // Logo depois a compatibilidade volta a `HardRequirement` para tudo o que é da v4.
        // TCP (conectar e escutar) sempre negado: comando externo não tem rede.
        let base = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .scope(Scope::from_all(ABI::V6))
            .map_err(|e| format!("landlock escopo: {e}"))?
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| format!("landlock handle_access fs: {e}"))?
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| format!("landlock handle_access net: {e}"))?;
        let mut rs = base.create().map_err(|e| format!("landlock create: {e}"))?;

        rs = rs
            .add_rules(path_beneath_rules(
                existentes(SISTEMA),
                AccessFs::from_read(abi),
            ))
            .map_err(|e| format!("landlock sistema: {e}"))?;
        let etc = existentes(ETC_SEMPRE);
        rs = rs
            .add_rules(path_beneath_rules(
                etc,
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))
            .map_err(|e| format!("landlock etc: {e}"))?;
        rs = rs
            .add_rules(path_beneath_rules(
                existentes(&["/dev/null", "/dev/zero", "/dev/full"]),
                AccessFs::ReadFile | AccessFs::WriteFile,
            ))
            .map_err(|e| format!("landlock dev rw: {e}"))?;
        rs = rs
            .add_rules(path_beneath_rules(
                existentes(&["/dev/urandom", "/dev/random"]),
                AccessFs::ReadFile,
            ))
            .map_err(|e| format!("landlock dev ro: {e}"))?;

        let acesso_raiz = if escrita {
            AccessFs::from_all(abi)
        } else {
            AccessFs::from_read(abi)
        };
        rs = rs
            .add_rules(path_beneath_rules([raiz], acesso_raiz))
            .map_err(|e| format!("landlock raiz: {e}"))?;
        if let Some(t) = tmp {
            rs = rs
                .add_rules(path_beneath_rules([t], AccessFs::from_all(abi)))
                .map_err(|e| format!("landlock tmp: {e}"))?;
        }
        if !leituras.is_empty() {
            rs = rs
                .add_rules(path_beneath_rules(leituras, AccessFs::ReadFile))
                .map_err(|e| format!("landlock leituras: {e}"))?;
        }

        let st = rs
            .restrict_self()
            .map_err(|e| format!("landlock restrict_self: {e}"))?;
        let escopo_no_kernel = matches!(
            st.landlock,
            LandlockStatus::Available { effective_abi, .. } if effective_abi >= ABI::V6
        );
        // Com o kernel na v6 ou acima tudo tem de ficar completo (escopo incluído). Abaixo da
        // v6 o único corte aceito é o do escopo: o resto pediu `HardRequirement` e teria dado
        // erro antes de chegar aqui.
        let aceito = match st.ruleset {
            RulesetStatus::FullyEnforced => true,
            RulesetStatus::PartiallyEnforced => !escopo_no_kernel,
            RulesetStatus::NotEnforced => false,
        };
        if !aceito || !st.no_new_privs {
            return Err(format!(
                "landlock não ficou completo: {:?} (no_new_privs={})",
                st.ruleset, st.no_new_privs
            ));
        }
        Ok(escopo_no_kernel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argumentos_vao_e_voltam() {
        let p = PedidoConfinado {
            raiz: PathBuf::from("/a"),
            cwd: PathBuf::from("/a/b"),
            escrita: true,
            leituras_extra: vec![PathBuf::from("/s/dag-x.txt")],
            tmp: Some(PathBuf::from("/t/1")),
            cpu_s: Some(30),
            cmd: "echo -- --raiz".to_owned(),
        };
        let a: Vec<String> = argumentos(&p)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(ler_argumentos(&a), Ok(p));
    }

    #[test]
    fn argumentos_recusam_lixo() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(ler_argumentos(&s(&["--raiz", "/a", "--cwd", "/a"])).is_err());
        assert!(ler_argumentos(&s(&["--raiz", "/a", "--cwd", "/a", "--x", "--", "ls"])).is_err());
        assert!(ler_argumentos(&s(&["--raiz", "/a", "--cwd", "/a", "--", "ls", "a"])).is_err());
        assert!(
            ler_argumentos(&s(&[
                "--raiz", "/a", "--cwd", "/a", "--tmp", "/t", "--", "ls"
            ]))
            .is_err(),
            "pasta temporária sem escrita"
        );
    }

    #[test]
    fn so_out_e_file_atravessam() {
        assert!(nome_var_permitido("OUT_a"));
        assert!(nome_var_permitido("FILE_job_1"));
        assert!(!nome_var_permitido("OUT_"));
        assert!(!nome_var_permitido("PATH"));
        assert!(!nome_var_permitido("LD_PRELOAD"));
        assert!(!nome_var_permitido("OUT_a-b"));
        assert!(!nome_var_permitido("NUCLEO_CHAVE_COFRE"));
    }
}
