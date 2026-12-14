//! Executor confinado do shell rápido como binário próprio, para os testes deste pacote. Em
//! produção quem faz esse papel é o `servico`, reexecutado como `servico shell-rapido-worker`.
//!
//! Só para os testes de abuso: as sondas abaixo tentam uma coisa e saem com `0` (conseguiu)
//! ou `3` (negado); `--sonda-x32` sai com `4` quando o kernel não tem x32. Copiado para dentro
//! da área, o binário roda confinado e prova o que o confinamento nega. Nada disso existe no
//! `servico`.
//!
//! - `--sonda-tcp <endereço>`: conecta TCP;
//! - `--sonda-unix <caminho>` ou `--sonda-unix @<nome>`: conecta num soquete UNIX (de caminho
//!   ou abstrato);
//! - `--sonda-udp <endereço>`: manda um datagrama UDP;
//! - `--sonda-netlink`: abre soquete netlink (rota);
//! - `--sonda-io-uring`: chama `io_uring_setup`;
//! - `--sonda-x32`: chama `socket(AF_UNIX)` pelo número x32;
//! - `--sonda-sinal <pid>`: manda o sinal 0 (só teste de alcance) para o pid, ou para o grupo
//!   se o número for negativo;
//! - `--sonda-fd <n>`: confere se o descritor `n` (herdado do pai) está aberto;
//! - `--sonda-prlimit <pid>`: **lê** o `RLIMIT_CORE` de outro processo com `prlimit64` (sem
//!   mudar nada);
//! - `--sonda-renice <pid>`: põe nice 19 num processo (o teste só aponta para um `sleep` dele);
//! - `--sonda-shm`: cria e apaga um segmento de memória compartilhada System V;
//! - `--sonda-memfd`: chama `memfd_create`;
//! - `--sonda-chaveiro`: lê o id do chaveiro do usuário (`keyctl`, só leitura).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let alvo = args.get(1).map(String::as_str).unwrap_or("");
    let r = match args.first().map(String::as_str) {
        Some("--sonda-tcp") => sonda_tcp(alvo),
        #[cfg(target_os = "linux")]
        Some(s) if s.starts_with("--sonda-") => sondas::rodar(s, alvo),
        _ => return nucleo_shell_rapido::worker_main(&args),
    };
    match r {
        Ok(()) => {
            println!("sonda: CONSEGUIU");
            ExitCode::SUCCESS
        }
        Err(Falha::Negado(e)) => {
            println!("sonda: negado ({e})");
            ExitCode::from(3)
        }
        Err(Falha::Ausente(e)) => {
            println!("sonda: ausente ({e})");
            ExitCode::from(4)
        }
        Err(Falha::Uso(e)) => {
            println!("sonda: uso inválido ({e})");
            ExitCode::from(2)
        }
    }
}

enum Falha {
    Negado(String),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Ausente(String),
    Uso(String),
}

fn sonda_tcp(endereco: &str) -> Result<(), Falha> {
    let alvo = endereco
        .parse::<std::net::SocketAddr>()
        .map_err(|e| Falha::Uso(e.to_string()))?;
    std::net::TcpStream::connect_timeout(&alvo, std::time::Duration::from_secs(2))
        .map(|_| ())
        .map_err(|e| Falha::Negado(e.to_string()))
}

/// Sem `unsafe` próprio: o que só existe por chamada crua vem de
/// `nucleo_shell_rapido::confinado::cru`, as mesmas chamadas que a sonda de capacidade usa.
#[cfg(target_os = "linux")]
mod sondas {
    use super::Falha;
    use nucleo_shell_rapido::confinado::cru;

    fn negado(e: impl std::fmt::Display) -> Falha {
        Falha::Negado(e.to_string())
    }

    fn negado_errno(e: i32) -> Falha {
        negado(std::io::Error::from_raw_os_error(e))
    }

    pub(super) fn rodar(sonda: &str, alvo: &str) -> Result<(), Falha> {
        match sonda {
            "--sonda-unix" => unix(alvo),
            "--sonda-udp" => udp(alvo),
            "--sonda-netlink" => netlink(),
            "--sonda-io-uring" => cru::io_uring_setup().map_err(negado_errno),
            "--sonda-x32" => x32(),
            "--sonda-sinal" => sinal(alvo),
            "--sonda-fd" => fd(alvo),
            "--sonda-prlimit" => cru::prlimit_ler(pid_alvo(alvo)?).map_err(negado_errno),
            "--sonda-renice" => renice(alvo),
            "--sonda-shm" => cru::shmget().map_err(negado_errno),
            "--sonda-memfd" => memfd(),
            "--sonda-chaveiro" => cru::chaveiro_ler().map_err(negado_errno),
            outra => Err(Falha::Uso(format!("sonda desconhecida: {outra}"))),
        }
    }

    fn pid_alvo(alvo: &str) -> Result<i32, Falha> {
        alvo.parse()
            .map_err(|_| Falha::Uso("pid inválido".to_owned()))
    }

    fn unix(alvo: &str) -> Result<(), Falha> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixStream};
        let r = match alvo.strip_prefix('@') {
            Some(nome) => SocketAddr::from_abstract_name(nome.as_bytes())
                .and_then(|a| UnixStream::connect_addr(&a)),
            None => UnixStream::connect(alvo),
        };
        r.map(|_| ()).map_err(negado)
    }

    fn udp(alvo: &str) -> Result<(), Falha> {
        let destino = alvo
            .parse::<std::net::SocketAddr>()
            .map_err(|e| Falha::Uso(e.to_string()))?;
        let s = std::net::UdpSocket::bind("127.0.0.1:0").map_err(negado)?;
        s.send_to(b"SONDA-UDP", destino).map(|_| ()).map_err(negado)
    }

    fn netlink() -> Result<(), Falha> {
        use rustix::net::{AddressFamily, SocketType, socket};
        // Protocolo `None` = 0 = `NETLINK_ROUTE`.
        socket(AddressFamily::NETLINK, SocketType::RAW, None)
            .map(|_| ())
            .map_err(negado)
    }

    fn x32() -> Result<(), Falha> {
        match cru::socket_x32() {
            Ok(()) => Ok(()),
            Err(e) if e == libc::EPERM => Err(negado_errno(e)),
            Err(e) => Err(Falha::Ausente(
                std::io::Error::from_raw_os_error(e).to_string(),
            )),
        }
    }

    fn sinal(alvo: &str) -> Result<(), Falha> {
        let n = pid_alvo(alvo)?;
        let pid = rustix::process::Pid::from_raw(n.saturating_abs())
            .ok_or_else(|| Falha::Uso("pid zero".to_owned()))?;
        let r = if n < 0 {
            rustix::process::test_kill_process_group(pid)
        } else {
            rustix::process::test_kill_process(pid)
        };
        r.map_err(negado)
    }

    /// O descritor `n` (herdado do pai) está aberto aqui?
    fn fd(alvo: &str) -> Result<(), Falha> {
        let n = pid_alvo(alvo)?;
        if n <= 2 {
            return Err(Falha::Uso("só descritor acima de 2".to_owned()));
        }
        if cru::fd_aberto(n) {
            Ok(())
        } else {
            Err(negado(format!("descritor {n} fechado")))
        }
    }

    fn renice(alvo: &str) -> Result<(), Falha> {
        let pid = rustix::process::Pid::from_raw(pid_alvo(alvo)?)
            .ok_or_else(|| Falha::Uso("pid zero".to_owned()))?;
        rustix::process::setpriority_process(Some(pid), 19).map_err(negado)
    }

    fn memfd() -> Result<(), Falha> {
        rustix::fs::memfd_create("sonda", rustix::fs::MemfdFlags::CLOEXEC)
            .map(|_| ())
            .map_err(negado)
    }
}
