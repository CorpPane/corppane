//! Túneis locais isolados (`C13-22`).
//!
//! - `uds` (obrigatório em `base` multi-usuário): soquete Unix criado dentro do diretório
//!   privado do dono. Nenhuma operação por caminho segue link (o diretório é do usuário, que pode
//!   trocar entradas nele a qualquer momento): o diretório abre `O_DIRECTORY|O_NOFOLLOW` e é
//!   conferido pelo `fstat` do fd (dono `uid_dono`, `0700`); o soquete nasce com `fchmod 0600`
//!   **antes** do `bind` (o Linux cria o nó com o modo do inode do soquete `& ~umask`, sem `chmod`
//!   por caminho); o `bind` resolve o nome por `/proc/self/fd/<dirfd>/` (troca do diretório não
//!   redireciona); o dono passa por `fchownat(dirfd, nome, AT_SYMLINK_NOFOLLOW)`, conferido por
//!   `fstatat` sem seguir link (soquete, `uid_dono`, `0600`), e a remoção é `unlinkat` no mesmo fd.
//!   Com o serviço noutro UID (`root` em `base`), o túnel exige `fs.protected_hardlinks = 1`
//!   (sem isso, um hardlink plantado no nome receberia o `chown`). Sem privilégio, sem acesso ao
//!   diretório ou sem `/proc`, `403`/`500` e nada fica no disco. Cada conexão aceita confere
//!   `SO_PEERCRED` (`uid == uid_dono`); conexão de outro UID cai.
//! - `tcp_loopback` (só em `sozinho`): `127.0.0.1` imutável; agente sempre `127.0.0.1:0`.
//! - Destino remoto: IP literal, fora da lista absoluta, casando a allowlist do servidor
//!   (`tuneis_destinos_permitidos_json`, deny-by-default) — régua do domínio.
//! - Teto de `32` conexões simultâneas por túnel, `120 s` de ociosidade por fluxo, TTL
//!   `60..=3600 s`; fechar, expirar ou a derrubada da conexão no pool encerram o ouvinte, os
//!   fluxos e removem o `.sock` em `<= 2 s`.
//!
//! O túnel segura um empréstimo do pool (um canal de sessão) pela vida toda; os canais
//! `direct-tcpip` de cada conexão local não contam no teto de `8` canais de sessão (que existe
//! por causa do `MaxSessions` do OpenSSH, que não limita `direct-tcpip`) e sim no teto de `32`.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, Uid};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::dominio::modelo::{EstadoTunel, ModoInstalacao, TipoBind, validar_ttl_tunel};
use crate::dominio::sftp_e_tuneis::{validar_bind_tunel, validar_destino_tunel};
use crate::pool::Emprestimo;
use crate::transporte::ErroSsh;

/// Conexões locais simultâneas por túnel.
pub const MAX_CONEXOES_POR_TUNEL: usize = 32;
/// Ociosidade máxima de um fluxo encaminhado.
pub const OCIOSIDADE_FLUXO: Duration = Duration::from_secs(120);

/// Onde o túnel escuta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindTunel {
    /// Soquete em `<diretorio_privado>/<tunel_id>.sock`, só para `uid_dono`.
    Uds {
        diretorio_privado: PathBuf,
        uid_dono: u32,
    },
    /// `127.0.0.1:<porta>` (`0` = efêmera).
    TcpLoopback { porta: u16 },
}

/// Pedido de túnel já autorizado pelo chamador (permissão, `S-24`, Nível 3).
#[derive(Debug, Clone)]
pub struct PedidoTunel {
    pub tunel_id: String,
    pub modo: ModoInstalacao,
    pub bind: BindTunel,
    pub host_remoto: String,
    pub porta_remota: u16,
    pub allowlist: Vec<String>,
    pub ttl_s: i64,
    pub eh_agente: bool,
    /// Ociosidade por fluxo (padrão `120 s`; o harness de teste pode encurtar).
    pub ociosidade_fluxo: Duration,
}

/// Túnel ativo.
pub struct TunelAtivo {
    pub tunel_id: String,
    pub tipo_bind: TipoBind,
    /// `127.0.0.1:<porta>` ou caminho do `.sock`.
    pub endereco_local: String,
    pub porta_local: Option<u16>,
    pub caminho_soquete: Option<PathBuf>,
    pub destino: IpAddr,
    pub porta_remota: u16,
    estado: watch::Receiver<EstadoTunel>,
    fechar: watch::Sender<bool>,
    tarefa: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for TunelAtivo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunelAtivo")
            .field("tunel_id", &self.tunel_id)
            .field("endereco_local", &self.endereco_local)
            .finish_non_exhaustive()
    }
}

impl TunelAtivo {
    pub fn estado(&self) -> EstadoTunel {
        *self.estado.borrow()
    }

    /// Espera o túnel sair de `ativo` (fechado, expirado, derrubado) até `prazo`.
    pub async fn aguardar_fim(&mut self, prazo: Duration) -> EstadoTunel {
        let mut rx = self.estado.clone();
        let _ = tokio::time::timeout(prazo, async {
            while rx.borrow_and_update().eh_ativo() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
        if let Some(t) = self.tarefa.take()
            && !self.estado().eh_ativo()
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.estado()
    }

    /// Fecha o túnel (ouvinte, fluxos e `.sock`) em `<= 2 s`.
    pub async fn fechar(mut self) -> EstadoTunel {
        let _ = self.fechar.send(true);
        if let Some(t) = self.tarefa.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.estado()
    }
}

impl Drop for TunelAtivo {
    fn drop(&mut self) {
        let _ = self.fechar.send(true);
    }
}

enum Ouvinte {
    /// O `SoqueteUds` só vive para apagar o `.sock` no `Drop` (nunca é lido).
    Uds {
        ouvinte: UnixListener,
        _soquete: SoqueteUds,
        uid_dono: u32,
    },
    Tcp(TcpListener),
}

/// O `.sock` pelo fd do diretório privado; sai no `Drop` (fim do laço, TTL, tarefa abortada com
/// o runtime encerrando) por `unlinkat`, nunca pelo caminho.
struct SoqueteUds {
    dir: OwnedFd,
    nome: String,
}

impl Drop for SoqueteUds {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&self.dir, self.nome.as_str(), AtFlags::empty());
    }
}

fn erro(recusa: Recusa) -> ErroSsh {
    ErroSsh::from(recusa)
}

/// Abre o diretório privado do dono sem seguir link (`O_DIRECTORY|O_NOFOLLOW`) e confere pelo
/// `fstat` do fd: diretório, do `uid_dono`, sem bit para grupo/outros (`0700`). Tudo o que vem
/// depois trabalha relativo a este fd. Público só para os testes de integração.
#[doc(hidden)]
pub fn abrir_diretorio_privado(dir: &Path, uid_dono: u32) -> Result<OwnedFd, Recusa> {
    let invalido = || Recusa::proibido("servidor.tunel_diretorio_invalido");
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| invalido())?;
    let st = rustix::fs::fstat(&fd).map_err(|_| invalido())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != uid_dono
        || st.st_mode & 0o077 != 0
    {
        return Err(invalido());
    }
    Ok(fd)
}

/// Com o serviço noutro UID, o `chown` só é seguro com `fs.protected_hardlinks = 1` (senão o
/// dono poderia plantar no nome um hardlink para arquivo alheio entre o `bind` e o `chown`).
fn conferir_protecao_hardlink(uid_dono: u32) -> Result<(), Recusa> {
    if rustix::process::geteuid().as_raw() == uid_dono {
        return Ok(());
    }
    let protegido =
        std::fs::read_to_string("/proc/sys/fs/protected_hardlinks").is_ok_and(|v| v.trim() == "1");
    if protegido {
        Ok(())
    } else {
        Err(Recusa::erro_interno("servidor.tunel_sem_protecao_hardlink"))
    }
}

/// Cria o soquete Unix `0600` em `dir/nome` sem nenhuma operação por caminho que siga link:
/// `fchmod 0600` no fd do soquete antes do `bind`, `bind` por `/proc/self/fd/<dirfd>/nome`.
fn criar_soquete_uds(dir: &OwnedFd, nome: &str) -> Result<UnixListener, Recusa> {
    let falhou = || Recusa::erro_interno("servidor.tunel_bind_falhou");
    if rustix::fs::statat(dir, nome, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return Err(Recusa::conflito("servidor.porta_local_em_uso"));
    }
    let sock = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| falhou())?;
    // O nó criado pelo `bind` herda o modo do inode do soquete (`& ~umask`).
    rustix::fs::fchmod(&sock, Mode::from_raw_mode(0o600)).map_err(|_| falhou())?;
    let alvo = format!("/proc/self/fd/{}/{nome}", dir.as_raw_fd());
    let endereco = SocketAddrUnix::new(alvo.as_str()).map_err(|_| falhou())?;
    rustix::net::bind(&sock, &endereco).map_err(|e| match e {
        // Serviço sem acesso ao diretório do dono (outro UID sem privilégio): é o diretório
        // que não serve, não a porta.
        Errno::ACCESS | Errno::PERM => Recusa::proibido("servidor.tunel_diretorio_invalido"),
        Errno::ADDRINUSE | Errno::EXIST => Recusa::conflito("servidor.porta_local_em_uso"),
        _ => falhou(),
    })?;
    if rustix::net::listen(&sock, 128).is_ok()
        && let Ok(l) = UnixListener::from_std(std::os::unix::net::UnixListener::from(sock))
    {
        return Ok(l);
    }
    let _ = rustix::fs::unlinkat(dir, nome, AtFlags::empty());
    Err(falhou())
}

/// Passa o `.sock` ao `uid_dono` sem seguir link (`fchownat(..., AT_SYMLINK_NOFOLLOW)`) e confere
/// por `fstatat` sem seguir link que a entrada é um soquete do dono em `0600`. Se a entrada foi
/// trocada (link, arquivo), a entrada sai (`unlinkat`) e o túnel não nasce
/// (`500 servidor.tunel_permissao_falhou`); um link simbólico nunca é seguido.
///
/// Limite R3-3: se o dono troca o `.sock` por um **hardlink** entre o `bind` e o `fchownat`, o
/// `fchownat` passa a ele o dono daquele inode. Por isso [`abrir_tunel`] não usa mais esta função
/// (o `S2-WIRE` passou a [`criar_soquete_entregue`]); ela fica para os testes do `N1`.
#[doc(hidden)]
pub fn entregar_soquete_ao_dono(dir: &OwnedFd, nome: &str, uid_dono: u32) -> Result<(), Recusa> {
    let dono = Uid::from_raw(uid_dono);
    let certo = rustix::fs::chownat(dir, nome, Some(dono), None, AtFlags::SYMLINK_NOFOLLOW).is_ok()
        && rustix::fs::statat(dir, nome, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| {
            FileType::from_raw_mode(st.st_mode) == FileType::Socket
                && st.st_uid == uid_dono
                && st.st_mode & 0o777 == 0o600
        });
    if certo {
        Ok(())
    } else {
        let _ = rustix::fs::unlinkat(dir, nome, AtFlags::empty());
        Err(Recusa::erro_interno("servidor.tunel_permissao_falhou"))
    }
}

/// Confere, sem seguir link, que `dir/nome` é um soquete do `uid_dono` em `0600`; se não for, a
/// entrada sai (`unlinkat`) e o túnel não nasce.
fn conferir_soquete_do_dono(dir: &OwnedFd, nome: &str, uid_dono: u32) -> Result<(), Recusa> {
    let certo = rustix::fs::statat(dir, nome, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| {
        FileType::from_raw_mode(st.st_mode) == FileType::Socket
            && st.st_uid == uid_dono
            && st.st_mode & 0o777 == 0o600
    });
    if certo {
        Ok(())
    } else {
        let _ = rustix::fs::unlinkat(dir, nome, AtFlags::empty());
        Err(Recusa::erro_interno("servidor.tunel_permissao_falhou"))
    }
}

/// Cria o `.sock` já entregue ao `uid_dono` sem nenhum `chown` sobre um nome que o dono alcança
/// (decisão do `S2-WIRE` sobre o limite R3-3 da `S2-CRATE`).
///
/// - Serviço no mesmo UID do dono (`sozinho`): o soquete já nasce dele; nada de `chown`.
/// - Serviço noutro UID (`root` em `base`): o soquete nasce num diretório de preparo
///   `.orq-preparo-<tunel_id>` criado pelo serviço dentro do diretório do dono (`mkdirat` `0700`,
///   mesmo sistema de arquivos), aberto `O_DIRECTORY|O_NOFOLLOW` e conferido pelo `fstat` (do
///   serviço, `0700`). Ali dentro só o serviço escreve, então o `bind`, o `fchmod 0600` e o
///   `chownat` acontecem sobre um nome que o dono não troca. Só depois o soquete vai para o
///   diretório do dono por `renameat2(RENAME_NOREPLACE)`: se o dono plantou algo no nome, o
///   `rename` falha (`409 servidor.porta_local_em_uso`) e nada muda. O preparo sai no fim
///   (`unlinkat(..., AT_REMOVEDIR)`, que só remove diretório vazio).
#[doc(hidden)]
pub fn criar_soquete_entregue(
    dir: &OwnedFd,
    nome: &str,
    uid_dono: u32,
) -> Result<UnixListener, Recusa> {
    let euid = rustix::process::geteuid().as_raw();
    if euid == uid_dono {
        let l = criar_soquete_uds(dir, nome)?;
        conferir_soquete_do_dono(dir, nome, uid_dono)?;
        return Ok(l);
    }
    let falhou = || Recusa::erro_interno("servidor.tunel_bind_falhou");
    let negado = || Recusa::erro_interno("servidor.tunel_permissao_falhou");
    if rustix::fs::statat(dir, nome, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return Err(Recusa::conflito("servidor.porta_local_em_uso"));
    }
    let preparo = format!(".orq-preparo-{}", nome.trim_end_matches(".sock"));
    rustix::fs::mkdirat(dir, preparo.as_str(), Mode::from_raw_mode(0o700)).map_err(
        |e| match e {
            Errno::EXIST => Recusa::conflito("servidor.porta_local_em_uso"),
            Errno::ACCESS | Errno::PERM => Recusa::proibido("servidor.tunel_diretorio_invalido"),
            _ => falhou(),
        },
    )?;
    let resultado = (|| -> Result<UnixListener, Recusa> {
        let pfd = rustix::fs::openat(
            dir,
            preparo.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| negado())?;
        let st = rustix::fs::fstat(&pfd).map_err(|_| negado())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != euid
            || st.st_mode & 0o077 != 0
        {
            return Err(negado());
        }
        let l = criar_soquete_uds(&pfd, nome)?;
        let entregue = rustix::fs::chownat(
            &pfd,
            nome,
            Some(Uid::from_raw(uid_dono)),
            None,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .is_ok()
            && rustix::fs::statat(&pfd, nome, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| {
                FileType::from_raw_mode(st.st_mode) == FileType::Socket
                    && st.st_uid == uid_dono
                    && st.st_mode & 0o777 == 0o600
            });
        if !entregue {
            let _ = rustix::fs::unlinkat(&pfd, nome, AtFlags::empty());
            return Err(negado());
        }
        if let Err(e) = rustix::fs::renameat_with(&pfd, nome, dir, nome, RenameFlags::NOREPLACE) {
            let _ = rustix::fs::unlinkat(&pfd, nome, AtFlags::empty());
            return Err(match e {
                Errno::EXIST => Recusa::conflito("servidor.porta_local_em_uso"),
                _ => falhou(),
            });
        }
        Ok(l)
    })();
    let _ = rustix::fs::unlinkat(dir, preparo.as_str(), AtFlags::REMOVEDIR);
    let l = resultado?;
    // Depois do `rename` o nome é do dono; a conferência só lê (sem `chown`).
    conferir_soquete_do_dono(dir, nome, uid_dono)?;
    Ok(l)
}

fn validar_id_tunel(id: &str) -> Result<(), Recusa> {
    let ok = id.len() <= 64
        && id.starts_with("tnl_")
        && id[4..].len() >= 8
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Recusa::entrada_invalida("servidor.tunel_id_invalido"))
    }
}

/// Abre o túnel. O empréstimo vem do pool (a conexão já passou pelos portões de rota).
pub async fn abrir_tunel(
    emprestimo: Emprestimo,
    pedido: PedidoTunel,
) -> Result<TunelAtivo, ErroSsh> {
    validar_id_tunel(&pedido.tunel_id).map_err(erro)?;
    validar_ttl_tunel(pedido.ttl_s).map_err(erro)?;
    let destino =
        validar_destino_tunel(&pedido.host_remoto, pedido.porta_remota, &pedido.allowlist)
            .map_err(erro)?;

    let (ouvinte, tipo_bind, endereco_local, porta_local, caminho_soquete) = match &pedido.bind {
        BindTunel::Uds {
            diretorio_privado,
            uid_dono,
        } => {
            let caminho = diretorio_privado.join(format!("{}.sock", pedido.tunel_id));
            let caminho_str = caminho.to_string_lossy().into_owned();
            validar_bind_tunel(
                pedido.modo,
                TipoBind::Uds,
                None,
                None,
                Some(&caminho_str),
                pedido.eh_agente,
            )
            .map_err(erro)?;
            let dir = abrir_diretorio_privado(diretorio_privado, *uid_dono).map_err(erro)?;
            conferir_protecao_hardlink(*uid_dono).map_err(erro)?;
            let nome = format!("{}.sock", pedido.tunel_id);
            // `0600` e dono `uid_dono` (`C13-22.1`), sem nada que siga link e sem `chown`
            // sobre nome que o dono alcança (R3-3, decisão do `S2-WIRE`).
            let l = criar_soquete_entregue(&dir, &nome, *uid_dono).map_err(erro)?;
            (
                Ouvinte::Uds {
                    ouvinte: l,
                    _soquete: SoqueteUds { dir, nome },
                    uid_dono: *uid_dono,
                },
                TipoBind::Uds,
                caminho_str,
                None,
                Some(caminho),
            )
        }
        BindTunel::TcpLoopback { porta } => {
            let porta_pedida = if *porta == 0 { None } else { Some(*porta) };
            validar_bind_tunel(
                pedido.modo,
                TipoBind::TcpLoopback,
                Some("127.0.0.1"),
                porta_pedida,
                None,
                pedido.eh_agente,
            )
            .map_err(erro)?;
            let l = TcpListener::bind(("127.0.0.1", *porta))
                .await
                .map_err(|_| erro(Recusa::conflito("servidor.porta_local_em_uso")))?;
            let efetiva = l
                .local_addr()
                .map_err(|_| erro(Recusa::erro_interno("servidor.tunel_bind_falhou")))?
                .port();
            (
                Ouvinte::Tcp(l),
                TipoBind::TcpLoopback,
                format!("127.0.0.1:{efetiva}"),
                Some(efetiva),
                None,
            )
        }
    };

    let (estado_tx, estado_rx) = watch::channel(EstadoTunel::Ativo);
    let (fechar_tx, fechar_rx) = watch::channel(false);
    let ttl = Duration::from_secs(u64::try_from(pedido.ttl_s).unwrap_or(60));
    let tarefa = tokio::spawn(laco_tunel(
        ouvinte,
        Arc::new(emprestimo),
        destino,
        pedido.porta_remota,
        ttl,
        pedido.ociosidade_fluxo.min(OCIOSIDADE_FLUXO),
        fechar_rx,
        estado_tx,
    ));
    Ok(TunelAtivo {
        tunel_id: pedido.tunel_id,
        tipo_bind,
        endereco_local,
        porta_local,
        caminho_soquete,
        destino,
        porta_remota: pedido.porta_remota,
        estado: estado_rx,
        fechar: fechar_tx,
        tarefa: Some(tarefa),
    })
}

#[allow(clippy::too_many_arguments)]
async fn laco_tunel(
    ouvinte: Ouvinte,
    emprestimo: Arc<Emprestimo>,
    destino: IpAddr,
    porta: u16,
    ttl: Duration,
    ociosidade: Duration,
    mut fechar: watch::Receiver<bool>,
    estado: watch::Sender<EstadoTunel>,
) {
    let expira = tokio::time::Instant::now() + ttl;
    let vagas = Arc::new(Semaphore::new(MAX_CONEXOES_POR_TUNEL));
    let mut fluxos: JoinSet<()> = JoinSet::new();
    let destino_txt = destino.to_string();
    let final_estado = loop {
        let aceito: Option<Box<dyn FluxoLocal>> = tokio::select! {
            () = tokio::time::sleep_until(expira) => break EstadoTunel::Expirado,
            r = fechar.changed() => {
                if r.is_err() || *fechar.borrow() { break EstadoTunel::Encerrado; }
                None
            }
            () = emprestimo.encerrada() => break EstadoTunel::Encerrado,
            Some(_) = fluxos.join_next(), if !fluxos.is_empty() => None,
            a = aceitar(&ouvinte) => a,
        };
        let Some(local) = aceito else { continue };
        let Ok(vaga) = Arc::clone(&vagas).try_acquire_owned() else {
            drop(local);
            continue;
        };
        let emp = Arc::clone(&emprestimo);
        let host = destino_txt.clone();
        fluxos.spawn(async move {
            let _vaga = vaga;
            let Ok(canal) = emp.sessao().canal_tcpip(&host, porta).await else {
                return;
            };
            encaminhar(local, canal.into_stream(), ociosidade).await;
        });
    };
    fluxos.abort_all();
    let _ = tokio::time::timeout(Duration::from_millis(1500), async {
        while fluxos.join_next().await.is_some() {}
    })
    .await;
    // Fecha o ouvinte e, no `uds`, remove o `.sock` (`Drop` de `SoqueteUds`).
    drop(ouvinte);
    let _ = estado.send(final_estado);
}

trait FluxoLocal: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FluxoLocal for T {}

async fn aceitar(ouvinte: &Ouvinte) -> Option<Box<dyn FluxoLocal>> {
    match ouvinte {
        Ouvinte::Tcp(l) => match l.accept().await {
            Ok((s, par)) if par.ip().is_loopback() => {
                let _ = s.set_nodelay(true);
                Some(Box::new(s))
            }
            Ok(_) | Err(_) => None,
        },
        Ouvinte::Uds {
            ouvinte: l,
            uid_dono,
            ..
        } => match l.accept().await {
            Ok((s, _)) => match s.peer_cred() {
                // `SO_PEERCRED`: só o UID do dono entra.
                Ok(cred) if cred.uid() == *uid_dono => Some(Box::new(s)),
                _ => None,
            },
            Err(_) => None,
        },
    }
}

/// Copia nos dois sentidos até EOF, erro ou `ociosidade` sem bytes em nenhum sentido.
async fn encaminhar<A, B>(local: A, remoto: B, ociosidade: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut lr, mut lw) = tokio::io::split(local);
    let (mut rr, mut rw) = tokio::io::split(remoto);
    let mut b1 = vec![0u8; 16 * 1024];
    let mut b2 = vec![0u8; 16 * 1024];
    let mut local_aberto = true;
    let mut remoto_aberto = true;
    while local_aberto || remoto_aberto {
        let passo = tokio::time::timeout(ociosidade, async {
            tokio::select! {
                r = lr.read(&mut b1), if local_aberto => match r {
                    Ok(0) | Err(_) => { let _ = rw.shutdown().await; (false, remoto_aberto, true) }
                    Ok(n) => (rw.write_all(&b1[..n]).await.is_ok(), remoto_aberto, true),
                },
                r = rr.read(&mut b2), if remoto_aberto => match r {
                    Ok(0) | Err(_) => { let _ = lw.shutdown().await; (local_aberto, false, true) }
                    Ok(n) => (local_aberto, lw.write_all(&b2[..n]).await.is_ok(), true),
                },
            }
        })
        .await;
        match passo {
            Ok((l, r, _)) => {
                local_aberto = l;
                remoto_aberto = r;
            }
            Err(_) => break,
        }
    }
}
