//! Ouvinte da interface de consumo, com ou sem TLS 1.3 (P-36).
//!
//! Sem `tls_consumo`, só no laço local (a configuração já recusou o resto).
//! Com ele, cada conexão faz o aperto TLS 1.3 numa tarefa própria, com
//! prazo, para um cliente lento não segurar os outros. Não há ouvinte em
//! claro para redirecionar.
//!
//! Com `[cadernos.ip_cliente] soquete_proxy`, o mesmo ouvinte aceita também conexões do
//! proxy da borda por um soquete Unix. Cada uma tem o UID do outro lado lido por `SO_PEERCRED`
//! e conferido contra `uids_proxy`; UID fora da lista é fechado na hora. A conexão aceita chega
//! às rotas como [`Par`] com [`ViaPar::ProxyUds`], e só ela (ou par TCP da lista, fora do laço)
//! tem o cabeçalho de IP encaminhado lido.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use crate::seguranca::{PAR_SOQUETE_UNIX, Par, ViaPar};

pub trait Fluxo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Fluxo for T {}

pub type Io = Pin<Box<dyn Fluxo>>;

pub struct Ouvinte {
    local: SocketAddr,
    entrada: Entrada,
    proxy: Option<ProxyUds>,
}

/// O soquete Unix do proxy e os UIDs aceitos nele.
struct ProxyUds {
    ouvinte: UnixListener,
    uids: Vec<u32>,
}

enum Entrada {
    Claro(TcpListener),
    Tls(mpsc::Receiver<(Io, SocketAddr)>),
}

/// Configuração TLS 1.3 só, com certificado e chave de arquivos.
pub fn acceptor(
    certificado: &std::path::Path,
    chave: &std::path::Path,
) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(certificado)
        .map_err(|e| format!("certificado: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("certificado: {e}"))?;
    // A mensagem de erro não leva o conteúdo da chave.
    let chave = PrivateKeyDer::from_pem_file(chave).map_err(|_| "chave TLS ilegível".to_owned())?;
    let provedor = Arc::new(rustls::crypto::ring::default_provider());
    let c = rustls::ServerConfig::builder_with_provider(provedor)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, chave)
        .map_err(|e| format!("certificado ou chave TLS: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(c)))
}

impl Ouvinte {
    pub fn claro(t: TcpListener) -> Result<Ouvinte, String> {
        Ok(Ouvinte {
            local: t.local_addr().map_err(|e| e.to_string())?,
            entrada: Entrada::Claro(t),
            proxy: None,
        })
    }

    pub fn tls(t: TcpListener, tls: TlsAcceptor) -> Result<Ouvinte, String> {
        let local = t.local_addr().map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, par)) = t.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (tls, tx2) = (tls.clone(), tx.clone());
                tokio::spawn(async move {
                    let aperto = tokio::time::timeout(Duration::from_secs(10), tls.accept(tcp));
                    if let Ok(Ok(s)) = aperto.await {
                        let _ = tx2.send((Box::pin(s) as Io, par)).await;
                    }
                });
                if tx.is_closed() {
                    return;
                }
            }
        });
        Ok(Ouvinte {
            local,
            entrada: Entrada::Tls(rx),
            proxy: None,
        })
    }

    /// Aceita também o proxy pelo soquete Unix, conferindo o UID de cada conexão.
    pub fn com_proxy_uds(mut self, ouvinte: UnixListener, uids: Vec<u32>) -> Ouvinte {
        self.proxy = Some(ProxyUds { ouvinte, uids });
        self
    }
}

/// Soquetes passados pelo `systemd` via socket activation (`LISTEN_PID`, `LISTEN_FDS`,
/// `LISTEN_FDNAMES`), evitando `ECONNREFUSED` / 502 durante reinícios do serviço.
#[derive(Default)]
pub struct SoquetesHerdados {
    pub api: Option<TcpListener>,
    pub proxy: Option<UnixListener>,
    pub nos: Option<TcpListener>,
}

/// Adota soquetes herdados do `systemd` quando `LISTEN_PID` bate com o PID atual.
/// Os nomes em `LISTEN_FDNAMES` determinam o destino (`api`, `proxy`/`borda`, `nos`); sem
/// `LISTEN_FDNAMES`, adota apenas se houver um único FD `proxy` ou ignora com segurança.
pub fn adotar_soquetes_systemd() -> SoquetesHerdados {
    let mut out = SoquetesHerdados::default();
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;

        let pid_ok = std::env::var("LISTEN_PID")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|p| p == std::process::id());
        let nfds = std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if !pid_ok || nfds == 0 {
            return out;
        }
        let nomes_raw = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
        let nomes: Vec<&str> = if nomes_raw.is_empty() {
            Vec::new()
        } else {
            nomes_raw.split(':').collect()
        };
        const SD_LISTEN_FDS_START: i32 = 3;
        for i in 0..nfds {
            let fd = SD_LISTEN_FDS_START + i as i32;
            // Garante FD_CLOEXEC para que subprocessos filhos não herdem os ouvintes.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
            let nome = nomes.get(i).copied().unwrap_or("");
            match nome {
                "proxy" | "borda" => {
                    let std_l = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) };
                    if std_l.set_nonblocking(true).is_ok()
                        && let Ok(tok_l) = UnixListener::from_std(std_l)
                    {
                        out.proxy = Some(tok_l);
                    }
                }
                "api" => {
                    let std_l = unsafe { std::net::TcpListener::from_raw_fd(fd) };
                    if std_l.set_nonblocking(true).is_ok()
                        && let Ok(tok_l) = TcpListener::from_std(std_l)
                    {
                        out.api = Some(tok_l);
                    }
                }
                "nos" => {
                    let std_l = unsafe { std::net::TcpListener::from_raw_fd(fd) };
                    if std_l.set_nonblocking(true).is_ok()
                        && let Ok(tok_l) = TcpListener::from_std(std_l)
                    {
                        out.nos = Some(tok_l);
                    }
                }
                _ => {
                    crate::util::registrar(&format!(
                        "systemd socket activation: FD {fd} com nome desconhecido '{nome}' ignorado"
                    ));
                }
            }
        }
    }
    out
}

/// Cria o soquete Unix do proxy em `caminho`: tira um soquete velho (nunca arquivo comum, pasta
/// ou ligação simbólica) e deixa o soquete em `0660`. A pasta (dono e modo) é do implantador.
pub fn soquete_proxy(caminho: &std::path::Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(caminho) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(caminho).map_err(|e| format!("soquete do proxy: {e}"))?;
        }
        Ok(_) => {
            return Err(format!(
                "soquete do proxy: {} já existe e não é soquete",
                caminho.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("soquete do proxy: {e}")),
    }
    let l = UnixListener::bind(caminho).map_err(|e| format!("soquete do proxy: {e}"))?;
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("soquete do proxy: {e}"))?;
    Ok(l)
}

async fn aceitar_entrada(entrada: &mut Entrada) -> (Io, Par) {
    loop {
        match entrada {
            Entrada::Claro(t) => match tokio::net::TcpListener::accept(t).await {
                Ok((s, par)) => return (Box::pin(s), Par::tcp(par)),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Entrada::Tls(rx) => match rx.recv().await {
                Some((io, par)) => return (io, Par::tcp(par)),
                None => std::future::pending::<()>().await,
            },
        }
    }
}

/// A próxima conexão do proxy com UID aceito; as outras são fechadas e registradas. Sem
/// soquete do proxy, nunca termina.
async fn aceitar_proxy(proxy: Option<&ProxyUds>) -> (Io, Par) {
    let Some(p) = proxy else {
        return std::future::pending().await;
    };
    loop {
        let s = match p.ouvinte.accept().await {
            Ok((s, _)) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        match s.peer_cred() {
            Ok(c) if p.uids.contains(&c.uid()) => {
                let par = Par(PAR_SOQUETE_UNIX, ViaPar::ProxyUds { uid: c.uid() });
                return (Box::pin(s), par);
            }
            Ok(c) => crate::util::registrar(&format!(
                "soquete do proxy: conexão do UID {} recusada (fora de uids_proxy)",
                c.uid()
            )),
            Err(e) => {
                crate::util::registrar(&format!("soquete do proxy: SO_PEERCRED ilegível ({e})"));
            }
        }
    }
}

impl Listener for Ouvinte {
    type Io = Io;
    type Addr = Par;

    async fn accept(&mut self) -> (Io, Par) {
        let (entrada, proxy) = (&mut self.entrada, self.proxy.as_ref());
        tokio::select! {
            r = aceitar_entrada(entrada) => r,
            r = aceitar_proxy(proxy) => r,
        }
    }

    fn local_addr(&self) -> std::io::Result<Par> {
        Ok(Par::tcp(self.local))
    }
}

impl Connected<IncomingStream<'_, Ouvinte>> for Par {
    fn connect_info(s: IncomingStream<'_, Ouvinte>) -> Par {
        *s.remote_addr()
    }
}
