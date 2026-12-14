//! Transporte local por Unix Domain Socket (`S-17`, parecer da),
//! ao lado do canal TLS 1.3 (`tls.rs` / `conexao.rs`).
//!
//! Invariantes de segurança (100% Rust seguro, zero `unsafe`):
//! - Diretório pai privado `0o700` pertencente ao `euid` atual (anti-symlink).
//! - Arquivo socket `0o600` (anti-symlink; recusa sobrescrever arquivo regular/dir).
//! - Recusa estrita de caminho >= `SUN_PATH_MAX` (`104` bytes) ou contendo `\0`.
//! - Autenticação obrigatória por credencial do SO (`SO_PEERCRED` via
//!   `tokio::net::UnixStream::peer_cred()`), aceitando apenas `uid` listado
//!   explicitamente em `uids_permitidos` (padrão: somente o `euid` do processo;
//!   lista vazia é fail-closed e recusa todos os peers).
//! - Mesmo contrato de fio JSON (`motor_contrato::contrato::Mensagem`) com
//!   framing length-prefixed (`u32` BE), teto de quadro validado antes de
//!   alocar e fechamento limpo.
//! - O corpo do quadro é lido aos poucos: a memória cresce com os bytes que
//!   chegam, não com o tamanho anunciado no cabeçalho (até 16 MiB).
//! - Prazo por quadro (`timeout_quadro`, padrão 30 s): começado um quadro,
//!   o resto dele (cabeçalho e corpo) tem de chegar no prazo, e a escrita de
//!   um quadro também. A espera ociosa pelo primeiro byte do próximo quadro
//!   não tem prazo: conexão parada é legítima. Quadro cortado no meio deixa
//!   o canal quebrado (o fio perdeu o compasso) e as chamadas seguintes falham.

#[cfg(unix)]
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

use crate::contrato;
use crate::padroes;

/// Limite conservador para `sockaddr_un.sun_path` (POSIX 104 / Linux 108,
/// reservando 1 byte para o terminador NUL).
pub const SUN_PATH_MAX: usize = 104;

/// Teto duro absoluto de um quadro no canal Unix (16 MiB, igual ao WebSocket).
pub const TETO_QUADRO_MAXIMO: usize = padroes::TETO_MENSAGEM_BYTES as usize;

/// Quanto o buffer do corpo reserva de início; o resto cresce com o que chega.
pub const CAPACIDADE_INICIAL_QUADRO: usize = 64 * 1024;

/// Prazo padrão para terminar de ler ou de escrever um quadro começado.
pub const TIMEOUT_QUADRO_PADRAO: Duration = Duration::from_secs(30);

/// Faixa aceita para `timeout_quadro` (fora dela, o valor é trazido para dentro).
pub const TIMEOUT_QUADRO_MIN: Duration = Duration::from_millis(10);
pub const TIMEOUT_QUADRO_MAX: Duration = Duration::from_secs(600);

/// Erros do transporte Unix Socket (`S-17`).
#[derive(Debug, thiserror::Error)]
pub enum ErroUnix {
    #[error("caminho do socket inválido ou acima de SUN_LEN ({SUN_PATH_MAX} bytes): {0}")]
    CaminhoInvalido(String),
    #[error("caminho inseguro (symlink, tipo inválido ou dono diferente): {0}")]
    CaminhoInseguro(String),
    #[error("peer Unix não autorizado (uid={uid_peer}, permitidos={permitidos:?})")]
    UidNaoAutorizado { uid_peer: u32, permitidos: Vec<u32> },
    #[error("quadro acima do teto permitido ({tamanho} > {teto} bytes)")]
    QuadroGrandeDemais { tamanho: usize, teto: usize },
    #[error("quadro vazio ou JSON inválido: {0}")]
    QuadroInvalido(String),
    #[error("quadro não terminou dentro do prazo de {ms} ms")]
    PrazoEsgotado { ms: u64 },
    #[error("canal quebrado por quadro incompleto ou fora do protocolo: feche e reconecte")]
    CanalQuebrado,
    #[error("transporte Unix socket indisponível nesta plataforma")]
    NaoSuportado,
    #[error("erro de E/S no Unix socket: {0}")]
    Io(#[from] io::Error),
}

/// Configuração fail-closed do transporte local por Unix domain socket.
#[derive(Debug, Clone)]
pub struct ConfigUnixSocket {
    pub caminho: PathBuf,
    /// Lista explícita de UIDs autorizados via `SO_PEERCRED`.
    /// Lista vazia recusa todas as conexões (fail-closed).
    pub uids_permitidos: Vec<u32>,
    /// Teto máximo de quadro em bytes (limitado a `TETO_QUADRO_MAXIMO`).
    pub teto_quadro: usize,
    /// Prazo para terminar um quadro começado, na leitura e na escrita
    /// (contra Slowloris). Padrão `TIMEOUT_QUADRO_PADRAO`.
    pub timeout_quadro: Duration,
}

/// Descobre o `euid` efetivo do processo atual no Linux sem usar `unsafe`
/// (via `/proc/self` ou `/proc/self/status`).
#[cfg(unix)]
pub fn euid_atual() -> Result<u32, ErroUnix> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for linha in status.lines() {
            if let Some(resto) = linha.strip_prefix("Uid:") {
                // Formato: Real  Effective  Saved  FS
                if let Some(eff) = resto.split_whitespace().nth(1)
                    && let Ok(uid) = eff.parse::<u32>()
                {
                    return Ok(uid);
                }
            }
        }
    }
    Ok(fs::metadata("/proc/self")?.uid())
}

#[cfg(not(unix))]
pub fn euid_atual() -> Result<u32, ErroUnix> {
    Err(ErroUnix::NaoSuportado)
}

impl ConfigUnixSocket {
    /// Cria configuração segura com default de `uids_permitidos = [euid_atual()]`
    /// e `teto_quadro = TETO_QUADRO_MAXIMO`.
    pub fn padrao_local(caminho: impl Into<PathBuf>) -> Result<Self, ErroUnix> {
        let uid = euid_atual()?;
        Ok(Self {
            caminho: caminho.into(),
            uids_permitidos: vec![uid],
            teto_quadro: TETO_QUADRO_MAXIMO,
            timeout_quadro: TIMEOUT_QUADRO_PADRAO,
        })
    }

    pub fn com_teto_quadro(mut self, teto: usize) -> Self {
        self.teto_quadro = teto.clamp(1, TETO_QUADRO_MAXIMO);
        self
    }

    pub fn com_timeout_quadro(mut self, prazo: Duration) -> Self {
        self.timeout_quadro = prazo.clamp(TIMEOUT_QUADRO_MIN, TIMEOUT_QUADRO_MAX);
        self
    }

    pub fn com_uids_permitidos(mut self, uids: Vec<u32>) -> Self {
        self.uids_permitidos = uids;
        self
    }
}

/// Valida comprimento contra `SUN_LEN` e ausência de byte nulo.
#[cfg(unix)]
pub fn validar_caminho_sun_len(caminho: &Path) -> Result<(), ErroUnix> {
    let bytes = caminho.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(ErroUnix::CaminhoInvalido("caminho vazio".into()));
    }
    if bytes.contains(&0) {
        return Err(ErroUnix::CaminhoInvalido("contém byte nulo".into()));
    }
    if bytes.len() >= SUN_PATH_MAX {
        return Err(ErroUnix::CaminhoInvalido(format!(
            "{} bytes >= limite {}",
            bytes.len(),
            SUN_PATH_MAX
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn validar_caminho_sun_len(_caminho: &Path) -> Result<(), ErroUnix> {
    Err(ErroUnix::NaoSuportado)
}

#[cfg(unix)]
fn garantir_diretorio_privado_unix(dir: &Path, uid_esperado: u32) -> Result<(), ErroUnix> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ErroUnix::CaminhoInseguro(format!(
                    "diretório pai inválido ou symlink: {}",
                    dir.display()
                )));
            }
            if meta.uid() != uid_esperado {
                return Err(ErroUnix::CaminhoInseguro(format!(
                    "diretório pai pertence a uid {} (esperado {})",
                    meta.uid(),
                    uid_esperado
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Nasce 0o700, inclusive os pais que faltarem: sem a janela em que
            // o diretório existe com o modo do umask (0o755) antes do chmod.
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid_esperado {
                return Err(ErroUnix::CaminhoInseguro(format!(
                    "diretório criado inválido: {}",
                    dir.display()
                )));
            }
        }
        Err(e) => return Err(ErroUnix::Io(e)),
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Credenciais do peer autenticadas pelo kernel (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredencialPeer {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Canal autenticado por `SO_PEERCRED` falando mensagens JSON do contrato com
/// framing `u32` big-endian e teto estrito de quadro.
#[cfg(unix)]
pub struct CanalUnix {
    stream: UnixStream,
    peer: CredencialPeer,
    teto_quadro: usize,
    timeout_quadro: Duration,
    /// Quadro cortado no meio ou fora do protocolo: o fio perdeu o compasso.
    quebrado: bool,
}

#[cfg(unix)]
fn truncado(o_que: &str) -> ErroUnix {
    ErroUnix::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        o_que.to_owned(),
    ))
}

#[cfg(unix)]
fn prazo_esgotado(prazo: Duration) -> ErroUnix {
    ErroUnix::PrazoEsgotado {
        ms: u64::try_from(prazo.as_millis()).unwrap_or(u64::MAX),
    }
}

#[cfg(unix)]
impl CanalUnix {
    fn novo(
        stream: UnixStream,
        peer: CredencialPeer,
        teto_quadro: usize,
        timeout: Duration,
    ) -> Self {
        CanalUnix {
            stream,
            peer,
            teto_quadro,
            timeout_quadro: timeout.clamp(TIMEOUT_QUADRO_MIN, TIMEOUT_QUADRO_MAX),
            quebrado: false,
        }
    }

    pub fn peer(&self) -> CredencialPeer {
        self.peer
    }

    /// O canal perdeu o compasso do fio (quadro incompleto, prazo esgotado ou
    /// cabeçalho fora do protocolo) e só serve para fechar.
    pub fn quebrado(&self) -> bool {
        self.quebrado
    }

    pub async fn enviar_mensagem(&mut self, msg: &contrato::Mensagem) -> Result<(), ErroUnix> {
        let payload =
            serde_json::to_vec(msg).map_err(|e| ErroUnix::QuadroInvalido(e.to_string()))?;
        self.enviar_bytes(&payload).await
    }

    pub async fn enviar_valor(&mut self, v: &Value) -> Result<(), ErroUnix> {
        let payload = serde_json::to_vec(v).map_err(|e| ErroUnix::QuadroInvalido(e.to_string()))?;
        self.enviar_bytes(&payload).await
    }

    async fn enviar_bytes(&mut self, payload: &[u8]) -> Result<(), ErroUnix> {
        if self.quebrado {
            return Err(ErroUnix::CanalQuebrado);
        }
        if payload.is_empty() {
            return Err(ErroUnix::QuadroInvalido("payload vazio".into()));
        }
        if payload.len() > self.teto_quadro {
            return Err(ErroUnix::QuadroGrandeDemais {
                tamanho: payload.len(),
                teto: self.teto_quadro,
            });
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| ErroUnix::QuadroGrandeDemais {
            tamanho: payload.len(),
            teto: self.teto_quadro,
        })?;
        // Cabeçalho e corpo numa escrita só: quadro pequeno sai inteiro numa
        // chamada, sem intervalo entre os dois pedaços.
        let mut quadro = Vec::with_capacity(4 + payload.len());
        quadro.extend_from_slice(&len_u32.to_be_bytes());
        quadro.extend_from_slice(payload);
        let prazo = self.timeout_quadro;
        let stream = &mut self.stream;
        let escrita = async move {
            stream.write_all(&quadro).await?;
            stream.flush().await
        };
        // Escrita que não termina no prazo (par que não lê) ou falha no meio
        // deixa um quadro pela metade no fio: o canal não serve mais.
        match tokio::time::timeout(prazo, escrita).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.quebrado = true;
                Err(ErroUnix::Io(e))
            }
            Err(_) => {
                self.quebrado = true;
                Err(prazo_esgotado(prazo))
            }
        }
    }

    /// Recebe próximo quadro bruto, retornando `Ok(None)` em EOF limpo.
    ///
    /// A espera pelo primeiro byte não tem prazo (conexão ociosa); dali em
    /// diante o quadro inteiro tem de chegar em `timeout_quadro`. O corpo é
    /// lido aos poucos, com reserva inicial de no máximo
    /// `CAPACIDADE_INICIAL_QUADRO`: um cabeçalho de 16 MiB sem corpo atrás não
    /// faz o motor reservar 16 MiB.
    async fn receber_bytes(&mut self) -> Result<Option<Vec<u8>>, ErroUnix> {
        if self.quebrado {
            return Err(ErroUnix::CanalQuebrado);
        }
        let mut hdr = [0u8; 4];
        let primeiro = match self.stream.read(&mut hdr).await {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(e) => {
                self.quebrado = true;
                return Err(ErroUnix::Io(e));
            }
        };
        let prazo = self.timeout_quadro;
        let teto = self.teto_quadro;
        let stream = &mut self.stream;
        let resto = async move {
            let mut lidos = primeiro;
            while lidos < hdr.len() {
                let n = stream.read(&mut hdr[lidos..]).await?;
                if n == 0 {
                    return Err(truncado("cabeçalho de quadro truncado"));
                }
                lidos += n;
            }
            let len = u32::from_be_bytes(hdr) as usize;
            if len == 0 {
                return Err(ErroUnix::QuadroInvalido("quadro de tamanho zero".into()));
            }
            if len > teto {
                return Err(ErroUnix::QuadroGrandeDemais { tamanho: len, teto });
            }
            let mut buf = Vec::with_capacity(len.min(CAPACIDADE_INICIAL_QUADRO));
            let lido = (&mut *stream)
                .take(len as u64)
                .read_to_end(&mut buf)
                .await?;
            if lido < len {
                return Err(truncado("corpo de quadro truncado"));
            }
            Ok(buf)
        };
        match tokio::time::timeout(prazo, resto).await {
            Ok(Ok(buf)) => Ok(Some(buf)),
            Ok(Err(e)) => {
                self.quebrado = true;
                Err(e)
            }
            Err(_) => {
                self.quebrado = true;
                Err(prazo_esgotado(prazo))
            }
        }
    }

    pub async fn receber_mensagem(&mut self) -> Result<Option<contrato::Mensagem>, ErroUnix> {
        let Some(buf) = self.receber_bytes().await? else {
            return Ok(None);
        };
        let msg = serde_json::from_slice::<contrato::Mensagem>(&buf)
            .map_err(|e| ErroUnix::QuadroInvalido(e.to_string()))?;
        Ok(Some(msg))
    }

    pub async fn receber_valor(&mut self) -> Result<Option<Value>, ErroUnix> {
        let Some(buf) = self.receber_bytes().await? else {
            return Ok(None);
        };
        let v = serde_json::from_slice::<Value>(&buf)
            .map_err(|e| ErroUnix::QuadroInvalido(e.to_string()))?;
        Ok(Some(v))
    }

    pub async fn fechar(mut self) -> Result<(), ErroUnix> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

#[cfg(unix)]
fn autenticar_peer(
    stream: &UnixStream,
    uids_permitidos: &[u32],
) -> Result<CredencialPeer, ErroUnix> {
    let cred = stream.peer_cred()?;
    let uid = cred.uid();
    let gid = cred.gid();
    let pid = cred.pid();
    if uids_permitidos.is_empty() || !uids_permitidos.contains(&uid) {
        return Err(ErroUnix::UidNaoAutorizado {
            uid_peer: uid,
            permitidos: uids_permitidos.to_vec(),
        });
    }
    Ok(CredencialPeer { uid, gid, pid })
}

/// Servidor Unix domain socket com diretório `0o700`, socket `0o600`,
/// anti-symlink e autenticação obrigatória por `SO_PEERCRED`.
#[cfg(unix)]
pub struct ServidorUnix {
    listener: UnixListener,
    caminho: PathBuf,
    uids_permitidos: Vec<u32>,
    teto_quadro: usize,
    timeout_quadro: Duration,
}

#[cfg(unix)]
impl ServidorUnix {
    pub fn vincular(cfg: ConfigUnixSocket) -> Result<Self, ErroUnix> {
        validar_caminho_sun_len(&cfg.caminho)?;
        let teto_quadro = cfg.teto_quadro.clamp(1, TETO_QUADRO_MAXIMO);
        let meu_uid = euid_atual()?;
        let Some(dir_pai) = cfg.caminho.parent() else {
            return Err(ErroUnix::CaminhoInvalido("socket sem diretório pai".into()));
        };
        garantir_diretorio_privado_unix(dir_pai, meu_uid)?;

        // Anti-symlink (inclusive dangling) e proteção contra sobrescrita de arquivo comum.
        match fs::symlink_metadata(&cfg.caminho) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ErroUnix::CaminhoInseguro(format!(
                        "socket alvo não pode ser symlink: {}",
                        cfg.caminho.display()
                    )));
                }
                if !meta.file_type().is_socket() {
                    return Err(ErroUnix::CaminhoInseguro(format!(
                        "alvo já existe e não é socket: {}",
                        cfg.caminho.display()
                    )));
                }
                fs::remove_file(&cfg.caminho)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(ErroUnix::Io(e)),
        }

        let listener = UnixListener::bind(&cfg.caminho)?;
        fs::set_permissions(&cfg.caminho, fs::Permissions::from_mode(0o600))?;

        // Reconfirma pós-bind que é socket regular e 0o600.
        let meta = fs::symlink_metadata(&cfg.caminho)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            let _ = fs::remove_file(&cfg.caminho);
            return Err(ErroUnix::CaminhoInseguro(
                "tipo inesperado após bind".into(),
            ));
        }

        Ok(Self {
            listener,
            caminho: cfg.caminho,
            uids_permitidos: cfg.uids_permitidos,
            teto_quadro,
            timeout_quadro: cfg.timeout_quadro,
        })
    }

    pub fn caminho(&self) -> &Path {
        &self.caminho
    }

    /// Aceita uma conexão e autentica obrigatoriamente via `SO_PEERCRED`.
    /// Peers com UID não autorizado são desconectados imediatamente.
    pub async fn aceitar(&self) -> Result<CanalUnix, ErroUnix> {
        let (mut stream, _) = self.listener.accept().await?;
        let peer = match autenticar_peer(&stream, &self.uids_permitidos) {
            Ok(p) => p,
            Err(e) => {
                let _ = stream.shutdown().await;
                return Err(e);
            }
        };
        Ok(CanalUnix::novo(
            stream,
            peer,
            self.teto_quadro,
            self.timeout_quadro,
        ))
    }
}

#[cfg(unix)]
impl Drop for ServidorUnix {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.caminho)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.caminho);
        }
    }
}

/// Conecta como cliente a um Unix domain socket validando `SUN_LEN`,
/// anti-symlink e autenticando o servidor via `SO_PEERCRED`.
#[cfg(unix)]
pub async fn conectar(cfg: &ConfigUnixSocket) -> Result<CanalUnix, ErroUnix> {
    validar_caminho_sun_len(&cfg.caminho)?;
    let teto_quadro = cfg.teto_quadro.clamp(1, TETO_QUADRO_MAXIMO);
    let meta = fs::symlink_metadata(&cfg.caminho).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ErroUnix::Io(e)
        } else {
            ErroUnix::CaminhoInseguro(e.to_string())
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(ErroUnix::CaminhoInseguro(format!(
            "destino não é socket regular (ou é symlink): {}",
            cfg.caminho.display()
        )));
    }
    let mut stream = UnixStream::connect(&cfg.caminho).await?;
    let peer = match autenticar_peer(&stream, &cfg.uids_permitidos) {
        Ok(p) => p,
        Err(e) => {
            let _ = stream.shutdown().await;
            return Err(e);
        }
    };
    Ok(CanalUnix::novo(
        stream,
        peer,
        teto_quadro,
        cfg.timeout_quadro,
    ))
}

#[cfg(all(test, unix))]
mod testes {
    use super::*;
    use serde_json::json;

    fn dir_tmp(nome: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/ms17-{nome}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[tokio::test]
    async fn unix_socket_permissoes_peercred_contrato_e_teto() {
        let dir = dir_tmp("ok");
        let sock = dir.join("m.sock");
        let cfg = ConfigUnixSocket::padrao_local(&sock)
            .expect("config")
            .com_teto_quadro(1024);
        let srv = ServidorUnix::vincular(cfg.clone()).expect("bind");

        // Diretório 0o700 e socket 0o600
        assert_eq!(
            fs::symlink_metadata(&dir)
                .expect("dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&sock)
                .expect("sock")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let srv_task = tokio::spawn(async move {
            let mut canal = srv.aceitar().await.expect("aceitar");
            assert_eq!(canal.peer().uid, euid_atual().expect("uid"));
            let m = canal.receber_mensagem().await.expect("recv").expect("msg");
            canal.enviar_mensagem(&m).await.expect("send");
            // Segundo quadro: EOF limpo
            assert!(canal.receber_mensagem().await.expect("eof").is_none());
            drop(srv);
        });

        let mut cli = conectar(&cfg).await.expect("conectar");
        let msg = contrato::Mensagem::Comando {
            v: 1,
            id: "c-1".into(),
            nome: "no.estado".into(),
            chave: None,
            dados: json!({}),
        };
        cli.enviar_mensagem(&msg).await.expect("enviar");
        let eco = cli.receber_mensagem().await.expect("eco").expect("msg");
        assert_eq!(eco, msg);

        // Quadro acima do teto é recusado antes de enviar
        let grande = contrato::Mensagem::Evento {
            v: 1,
            seq: 1,
            epoca: "e".into(),
            nome: "aviso".into(),
            sessao: None,
            turno: None,
            hora: "2026-11-29T00:00:00.000Z".into(),
            dados: json!({"texto": "x".repeat(2048)}),
        };
        assert!(matches!(
            cli.enviar_mensagem(&grande).await,
            Err(ErroUnix::QuadroGrandeDemais { .. })
        ));
        cli.fechar().await.expect("fechar");
        srv_task.await.expect("join");
        assert!(
            !sock.exists(),
            "Drop do ServidorUnix deve limpar o arquivo socket"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_socket_rejeita_uid_nao_autorizado_symlink_e_sun_len() {
        // 1. Recusa SUN_LEN >= 104
        let longo = PathBuf::from(format!("/tmp/{}", "a".repeat(110)));
        assert!(matches!(
            validar_caminho_sun_len(&longo),
            Err(ErroUnix::CaminhoInvalido(_))
        ));

        // 2. Recusa symlink (inclusive dangling)
        let dir = dir_tmp("sec");
        fs::create_dir_all(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        let link = dir.join("dangling.sock");
        std::os::unix::fs::symlink(dir.join("inexistente.sock"), &link).expect("symlink");
        let cfg_link = ConfigUnixSocket::padrao_local(&link).expect("cfg");
        assert!(matches!(
            ServidorUnix::vincular(cfg_link),
            Err(ErroUnix::CaminhoInseguro(_))
        ));

        // 3. Recusa peer de UID diferente (fail-closed)
        let sock = dir.join("uid.sock");
        let outro_uid = euid_atual().expect("uid").wrapping_add(1);
        let cfg_srv = ConfigUnixSocket::padrao_local(&sock)
            .expect("cfg")
            .com_uids_permitidos(vec![outro_uid]);
        let srv = ServidorUnix::vincular(cfg_srv).expect("bind");
        let srv_task = tokio::spawn(async move { srv.aceitar().await });

        let cfg_cli = ConfigUnixSocket::padrao_local(&sock).expect("cfg_cli");
        let cli_res = conectar(&cfg_cli).await;
        // O cliente conecta no socket do mesmo euid, mas o servidor rejeita o UID do cliente!
        let srv_res = srv_task.await.expect("join");
        assert!(matches!(srv_res, Err(ErroUnix::UidNaoAutorizado { .. })));
        if let Ok(mut c) = cli_res {
            // Servidor encerrou a conexão logo após rejeitar SO_PEERCRED
            let _ = c.receber_mensagem().await;
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
