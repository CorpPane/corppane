//! Servidor SSH real em memória (`russh::server`) em `127.0.0.1:0` para os testes de
//! integração (`C13` §12): autentica por chave pública autorizada, executa `exec`/`shell` com
//! `/bin/sh` num `HOME` temporário, encaminha `direct-tcpip` e serve `sftp` sobre o disco local.
//! Também traz o servidor "cru" que só manda um `KEXINIT` escolhido (`TC13-02`).

use std::collections::{HashMap, HashSet};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Sig};
use ssh_key::private::Ed25519Keypair;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::comum::Res;
use super::sftp_mock::SftpFs;

/// Chave Ed25519 nova com semente do `getrandom`.
pub fn chave_ed25519() -> Result<PrivateKey, Box<dyn std::error::Error>> {
    let mut semente = [0u8; 32];
    getrandom::fill(&mut semente).map_err(|e| format!("getrandom: {e}"))?;
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&semente)))
}

/// Estado observável do mock.
#[derive(Default)]
pub struct EstadoMock {
    pub home: PathBuf,
    /// Impressões `SHA256:` das chaves de cliente aceitas.
    pub autorizadas: Mutex<HashSet<String>>,
    pub usuarios: Mutex<Vec<String>>,
    pub tentativas_auth: AtomicUsize,
    pub conexoes: AtomicUsize,
    pub sessoes_ativas: AtomicUsize,
    pub canais_abertos: AtomicUsize,
    pub canais_simultaneos_max: AtomicUsize,
    canais_agora: AtomicUsize,
    pub execs: AtomicUsize,
    pub comandos: Mutex<Vec<String>>,
    pub tcpip: Mutex<Vec<(String, u32)>>,
    pub janelas: Mutex<Vec<(u32, u32)>>,
    pub ptys: Mutex<Vec<(String, u32, u32)>>,
    /// Anuncia `posix-rename@openssh.com` no `SSH_FXP_VERSION`.
    pub sftp_posix_rename: AtomicBool,
    /// Caminhos cujo `lstat` mente "arquivo regular" (prova o `SSH_FXP_FSTAT`).
    pub sftp_mentir_lstat: Mutex<HashSet<PathBuf>>,
    /// Ao abrir um `.orq-tmp-*`, cria antes este arquivo (corrida no `sobrescrever=false`).
    pub sftp_criar_no_tmp: Mutex<Option<PathBuf>>,
    /// Ao abrir um `.orq-tmp-*`, planta antes um symlink no nome do temporário.
    pub sftp_plantar_symlink: Mutex<Option<PathBuf>>,
    /// Temporários `.orq-tmp-*` vistos no `open`.
    pub sftp_temporarios: Mutex<Vec<PathBuf>>,
    /// `SSH_FXP_SETSTAT` (por caminho) e `SSH_FXP_FSETSTAT` (por handle) recebidos.
    pub sftp_setstats: AtomicUsize,
    pub sftp_fsetstats: AtomicUsize,
    /// Cada `SSH_FXP_READ` recebido: (deslocamento, tamanho pedido).
    pub sftp_leituras: Mutex<Vec<(u64, u32)>>,
}

impl EstadoMock {
    fn canal_aberto(&self) {
        self.canais_abertos.fetch_add(1, Ordering::SeqCst);
        let agora = self.canais_agora.fetch_add(1, Ordering::SeqCst) + 1;
        self.canais_simultaneos_max
            .fetch_max(agora, Ordering::SeqCst);
    }

    fn canal_fechado(&self) {
        self.canais_agora.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Servidor SSH falso escutando em `127.0.0.1:<porta>`.
pub struct MockSsh {
    pub porta: u16,
    pub estado: Arc<EstadoMock>,
    host_key: Arc<Mutex<PrivateKey>>,
    tarefa: JoinHandle<()>,
}

impl Drop for MockSsh {
    fn drop(&mut self) {
        self.tarefa.abort();
    }
}

impl MockSsh {
    /// Sobe o mock com uma host key Ed25519 nova e `HOME` em `home`.
    pub async fn subir(home: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let host_key = Arc::new(Mutex::new(chave_ed25519()?));
        let estado = Arc::new(EstadoMock {
            home,
            sftp_posix_rename: AtomicBool::new(true),
            ..Default::default()
        });
        let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
        let porta = ouvinte.local_addr()?.port();
        let (e, k) = (Arc::clone(&estado), Arc::clone(&host_key));
        let tarefa = tokio::spawn(async move {
            while let Ok((tcp, _)) = ouvinte.accept().await {
                e.conexoes.fetch_add(1, Ordering::SeqCst);
                let Ok(chave) = k.lock().map(|g| g.clone()) else {
                    continue;
                };
                let config = Arc::new(server::Config {
                    keys: vec![chave],
                    auth_rejection_time: Duration::from_millis(5),
                    auth_rejection_time_initial: Some(Duration::ZERO),
                    inactivity_timeout: Some(Duration::from_secs(300)),
                    ..Default::default()
                });
                let manipulador = Manipulador {
                    estado: Arc::clone(&e),
                    canais: Arc::default(),
                };
                let est = Arc::clone(&e);
                tokio::spawn(async move {
                    est.sessoes_ativas.fetch_add(1, Ordering::SeqCst);
                    if let Ok(sessao) = server::run_stream(config, tcp, manipulador).await {
                        let _ = sessao.await;
                    }
                    est.sessoes_ativas.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(Self {
            porta,
            estado,
            host_key,
            tarefa,
        })
    }

    pub fn autorizar(&self, publica: &ssh_key::PublicKey) {
        if let Ok(mut a) = self.estado.autorizadas.lock() {
            a.insert(publica.fingerprint(HashAlg::Sha256).to_string());
        }
    }

    pub fn host_key_publica(&self) -> Result<ssh_key::PublicKey, Box<dyn std::error::Error>> {
        let g = self.host_key.lock().map_err(|_| "host key envenenada")?;
        Ok(g.public_key().clone())
    }

    /// Troca a host key (vale para as próximas conexões).
    pub fn trocar_host_key(&self) -> Res {
        let nova = chave_ed25519()?;
        let mut g = self.host_key.lock().map_err(|_| "host key envenenada")?;
        *g = nova;
        Ok(())
    }

    pub fn execs(&self) -> usize {
        self.estado.execs.load(Ordering::SeqCst)
    }

    pub fn ativas(&self) -> usize {
        self.estado.sessoes_ativas.load(Ordering::SeqCst)
    }

    /// Canais de sessão abertos agora (fecha quando o cliente manda `close`).
    pub fn canais_agora(&self) -> usize {
        self.estado.canais_agora.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct Manipulador {
    estado: Arc<EstadoMock>,
    canais: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl Manipulador {
    fn tirar(&self, id: ChannelId) -> Option<Channel<Msg>> {
        self.canais.lock().ok().and_then(|mut m| m.remove(&id))
    }
}

impl server::Handler for Manipulador {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.estado.tentativas_auth.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut u) = self.estado.usuarios.lock() {
            u.push(user.to_owned());
        }
        let impressao = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let ok = self
            .estado
            .autorizadas
            .lock()
            .map(|a| a.contains(&impressao))
            .unwrap_or(false);
        Ok(if ok { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.estado.canal_aberto();
        if let Ok(mut m) = self.canais.lock() {
            m.insert(channel.id(), channel);
        }
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.tirar(channel);
        self.estado.canal_fechado();
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut t) = self.estado.tcpip.lock() {
            t.push((host_to_connect.to_owned(), port_to_connect));
        }
        let alvo = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(alvo).await {
            Ok(mut tcp) => {
                self.estado.canal_aberto();
                reply.accept().await;
                tokio::spawn(async move {
                    let mut fluxo = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut fluxo, &mut tcp).await;
                });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut p) = self.estado.ptys.lock() {
            p.push((term.to_owned(), col_width, row_height));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut j) = self.estado.janelas.lock() {
            j.push((col_width, row_height));
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.tirar(channel) {
            Some(c) => {
                session.channel_success(channel)?;
                tokio::spawn(rodar(c, None, Arc::clone(&self.estado)));
            }
            None => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.estado.execs.fetch_add(1, Ordering::SeqCst);
        let comando = String::from_utf8_lossy(data).into_owned();
        if let Ok(mut c) = self.estado.comandos.lock() {
            c.push(comando.clone());
        }
        match self.tirar(channel) {
            Some(c) => {
                session.channel_success(channel)?;
                tokio::spawn(rodar(c, Some(comando), Arc::clone(&self.estado)));
            }
            None => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match (name, self.tirar(channel)) {
            ("sftp", Some(c)) => {
                session.channel_success(channel)?;
                russh_sftp::server::run(c.into_stream(), SftpFs::novo(Arc::clone(&self.estado)))
                    .await;
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }
}

fn sinalizar(pid: u32, sinal: &Sig) {
    let nome = match sinal {
        Sig::HUP => "HUP",
        Sig::TERM => "TERM",
        Sig::KILL => "KILL",
        Sig::INT => "INT",
        _ => return,
    };
    let _ = std::process::Command::new("kill")
        .args(["-s", nome, "--", &format!("-{pid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `exec` (`Some(comando)`) ou `shell` (`None`) com `/bin/sh` num grupo de processos próprio.
async fn rodar(canal: Channel<Msg>, comando: Option<String>, estado: Arc<EstadoMock>) {
    let mut cmd = tokio::process::Command::new("/bin/sh");
    if let Some(c) = &comando {
        cmd.arg("-c").arg(c);
    }
    cmd.env_clear()
        .env("HOME", &estado.home)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TERM", "dumb")
        .current_dir(&estado.home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let (mut leitura, escrita) = canal.split();
    let Ok(mut filho) = cmd.spawn() else {
        let _ = escrita.exit_status(127).await;
        let _ = escrita.eof().await;
        let _ = escrita.close().await;
        return;
    };
    let pid = filho.id();
    let mut entrada = filho.stdin.take();
    let saida = filho.stdout.take();
    let erro = filho.stderr.take();
    let mut w_out = Box::pin(escrita.make_writer());
    let mut w_err = Box::pin(escrita.make_writer_ext(Some(1)));
    let t_out = tokio::spawn(async move {
        if let Some(mut s) = saida {
            let _ = tokio::io::copy(&mut s, &mut w_out).await;
            let _ = w_out.flush().await;
        }
    });
    let t_err = tokio::spawn(async move {
        if let Some(mut s) = erro {
            let _ = tokio::io::copy(&mut s, &mut w_err).await;
            let _ = w_err.flush().await;
        }
    });
    let leitor = tokio::spawn(async move {
        while let Some(msg) = leitura.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if let Some(e) = entrada.as_mut()
                        && e.write_all(&data).await.is_err()
                    {
                        entrada = None;
                    }
                }
                ChannelMsg::Eof => entrada = None,
                ChannelMsg::Signal { signal } => {
                    if let Some(p) = pid {
                        sinalizar(p, &signal);
                    }
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    });
    let status = filho.wait().await;
    let _ = t_out.await;
    let _ = t_err.await;
    let codigo = status
        .ok()
        .and_then(|s| s.code().or_else(|| s.signal().map(|n| 128 + n)))
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(255);
    let _ = escrita.exit_status(codigo).await;
    let _ = escrita.eof().await;
    let _ = escrita.close().await;
    leitor.abort();
}

// ---------------------------------------------------------------------------------------------
// Servidor cru: só banner + `KEXINIT` escolhido (+ `SSH_MSG_IGNORE` opcional antes do `NEWKEYS`).
// ---------------------------------------------------------------------------------------------

fn lista(texto: &str) -> Vec<u8> {
    let mut v = u32::try_from(texto.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    v.extend_from_slice(texto.as_bytes());
    v
}

fn pacote(payload: &[u8]) -> Vec<u8> {
    let mut preenchimento = 8 - ((5 + payload.len()) % 8);
    if preenchimento < 4 {
        preenchimento += 8;
    }
    let tamanho = 1 + payload.len() + preenchimento;
    let mut v = u32::try_from(tamanho).unwrap_or(0).to_be_bytes().to_vec();
    v.push(u8::try_from(preenchimento).unwrap_or(4));
    v.extend_from_slice(payload);
    v.extend(std::iter::repeat_n(0u8, preenchimento));
    v
}

/// Oferta do servidor cru.
#[derive(Debug, Clone)]
pub struct OfertaCrua {
    pub kex: &'static str,
    pub chaves: &'static str,
    pub cifras: &'static str,
    pub macs: &'static str,
    pub ignorar_antes_de_newkeys: bool,
}

/// Sobe o servidor cru; a tarefa devolve tudo o que o cliente mandou.
pub async fn servidor_cru(
    oferta: OfertaCrua,
) -> Result<(u16, JoinHandle<Vec<u8>>), Box<dyn std::error::Error>> {
    let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
    let porta = ouvinte.local_addr()?.port();
    let tarefa = tokio::spawn(async move {
        let mut recebido = Vec::new();
        let Ok((mut tcp, _)) = ouvinte.accept().await else {
            return recebido;
        };
        if tcp
            .write_all(b"SSH-2.0-OpenSSH_9.6 falso\r\n")
            .await
            .is_err()
        {
            return recebido;
        }
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[7u8; 16]);
        for nome in [
            oferta.kex,
            oferta.chaves,
            oferta.cifras,
            oferta.cifras,
            oferta.macs,
            oferta.macs,
            "none",
            "none",
            "",
            "",
        ] {
            payload.extend(lista(nome));
        }
        payload.push(0);
        payload.extend_from_slice(&[0, 0, 0, 0]);
        let mut saida = pacote(&payload);
        if oferta.ignorar_antes_de_newkeys {
            let mut ignorar = vec![2u8];
            ignorar.extend(lista(""));
            saida.extend(pacote(&ignorar));
        }
        if tcp.write_all(&saida).await.is_err() {
            return recebido;
        }
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => recebido.extend_from_slice(&buf[..n]),
            }
        }
        recebido
    });
    Ok((porta, tarefa))
}

/// Servidor TCP de eco (destino dos túneis e do `direct-tcpip`).
pub async fn eco() -> Result<(u16, JoinHandle<()>), Box<dyn std::error::Error>> {
    let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
    let porta = ouvinte.local_addr()?.port();
    let tarefa = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = ouvinte.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    Ok((porta, tarefa))
}
