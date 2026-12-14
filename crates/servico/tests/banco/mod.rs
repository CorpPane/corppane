//! Banco de testes do servidor do contrato (Caderno 1, seção 11).
//!
//! - o executável `servico` de verdade, numa pasta temporária, com tokens
//!   gerados na hora (só o resumo vai à configuração);
//! - o executável `motor` de verdade e o agente falso, como no banco do
//!   motor (`tests/banco`), pareados pelo fluxo completo da seção 4.2;
//! - um nó de teste escrito aqui, com chave própria, para os casos que o
//!   motor real não produz (não renovar, reconectar depois de revogado);
//! - um repassador TCP entre o motor e o servidor, para cortar o canal;
//! - cliente HTTP e SSE mínimos sobre TCP no laço local.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use motor_contrato::identidade::{self, Papel, ParDoNo, Transcricao};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use sha2::Digest;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

use std::sync::LazyLock;

pub const S: Duration = Duration::from_secs(1);
/// Prazo da subida do servidor de teste até o `/saude` responder.
pub const PRAZO_SUBIDA: Duration = Duration::from_secs(30);

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
pub fn de_b64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap_or_default()
}

fn trava() -> MutexGuard<'static, ()> {
    static T: Mutex<()> = Mutex::new(());
    T.lock().unwrap_or_else(|e| e.into_inner())
}

/// Raiz do espaço de trabalho.
pub fn raiz() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Fontes de que sai cada executável do espaço de trabalho (P-49).
fn fontes_de(pacote: &str) -> Vec<PathBuf> {
    let r = raiz();
    let mut v = vec![r.join("Cargo.toml"), r.join("Cargo.lock")];
    match pacote {
        "motor" => {
            for d in ["src", "dados", "crates/motor-acp", "crates/motor-contrato"] {
                v.push(r.join(d));
            }
        }
        outro => v.push(r.join("crates").join(outro)),
    }
    v
}

/// A hora de mudança mais nova num arquivo ou pasta (sem `target`).
fn mais_novo(p: &Path) -> Option<std::time::SystemTime> {
    let m = std::fs::symlink_metadata(p).ok()?;
    let mut t = m.modified().ok();
    if m.is_dir() {
        for e in std::fs::read_dir(p).ok()?.flatten() {
            if e.file_name() == "target" {
                continue;
            }
            if let Some(x) = mais_novo(&e.path()) {
                t = t.max(Some(x));
            }
        }
    }
    t
}

/// Um executável do espaço de trabalho. O que está ao lado do `servico` só
/// vale se for mais novo que todo o código de que ele sai (P-49: medir com
/// binário velho não vale). Se faltar ou estiver velho, o banco compila
/// numa pasta própria, no mesmo perfil do teste, e o `cargo` garante que
/// esse está em dia.
fn executavel(pacote: &str, nome: &str) -> PathBuf {
    let ao_lado = Path::new(env!("CARGO_BIN_EXE_servico")).with_file_name(nome);
    let fontes = fontes_de(pacote).iter().filter_map(|f| mais_novo(f)).max();
    let feito = std::fs::metadata(&ao_lado).and_then(|m| m.modified()).ok();
    match (feito, fontes) {
        (Some(b), Some(f)) if b >= f => return ao_lado,
        (Some(_), _) => eprintln!(
            "banco: {} é mais velho que o código; compilando de novo (P-49)",
            ao_lado.display()
        ),
        (None, _) => {}
    }
    let release = !cfg!(debug_assertions);
    let alvo = raiz().join(format!("target/banco-{nome}"));
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut c = Command::new(cargo);
    c.args(["build", "--offline", "-p", pacote, "--bin", nome]);
    if release {
        c.arg("--release");
    }
    let ok = c
        .arg("--target-dir")
        .arg(&alvo)
        .current_dir(raiz())
        .status()
        .expect("cargo build");
    assert!(ok.success(), "não compilou {nome}");
    alvo.join(if release { "release" } else { "debug" })
        .join(nome)
}

/// O motor de verdade, como caixa-preta (o servidor não depende da crate
/// dele, S-1).
pub static MOTOR: LazyLock<PathBuf> = LazyLock::new(|| executavel("motor", "motor"));

/// A biblioteca `falha-disco` do espaço de trabalho (disco cheio por
/// `LD_PRELOAD`, sem administrador).
pub fn falha_disco() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let alvo = raiz().join("target/banco-falha-disco");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let ok = Command::new(cargo)
            .args(["build", "--offline", "-p", "falha-disco", "--target-dir"])
            .arg(&alvo)
            .current_dir(raiz())
            .status()
            .expect("cargo build da falha-disco");
        assert!(ok.success(), "não compilou a falha-disco");
        alvo.join("debug/libfalha_disco.so")
    })
    .clone()
}

pub fn agente_falso() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| executavel("agente-falso", "motor-agente-falso"))
        .clone()
}

pub const POLITICA_PADRAO: &str = r#"
agentes_permitidos = ["falso"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 4
"#;

/// Autoridade TLS gerada na hora com o `openssl` do sistema (nenhuma chave
/// vai ao repositório).
pub struct Autoridade {
    pub ca: PathBuf,
    pub localhost: (PathBuf, PathBuf),
}

fn openssl(dir: &Path, args: &[&str]) {
    let s = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl no sistema");
    assert!(
        s.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&s.stderr)
    );
}

pub fn autoridade(dir: &Path) -> Autoridade {
    std::fs::create_dir_all(dir).unwrap();
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=servico-teste-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    std::fs::write(dir.join("localhost.ext"), "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n").unwrap();
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "localhost.key",
            "-out",
            "localhost.csr",
            "-subj",
            "/CN=localhost",
        ],
    );
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "localhost.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "localhost.pem",
            "-days",
            "2",
            "-extfile",
            "localhost.ext",
        ],
    );
    Autoridade {
        ca: dir.join("ca.pem"),
        localhost: (dir.join("localhost.pem"), dir.join("localhost.key")),
    }
}

pub fn servico_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_servico"))
}

pub fn porta_livre() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// ------------------------------------------------------------ servidor

pub struct Servidor {
    pub dados: PathBuf,
    /// Com TLS na interface de consumo (P-36): a autoridade que assina.
    pub ca_consumo: Option<PathBuf>,
    /// Ambiente a mais do processo (por exemplo, `LD_PRELOAD`).
    pub env_extra: Vec<(String, String)>,
    /// Argumentos a mais de `servico executar` (por exemplo,
    /// `--pasta-ativos`, Caderno 2).
    pub args_extra: Vec<String>,
    pub arquivo_cfg: PathBuf,
    pub log: PathBuf,
    pub porta_nos: u16,
    pub porta_api: u16,
    pub filho: Option<tokio::process::Child>,
}

impl Servidor {
    pub async fn subir(&mut self) {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        let mut c = tokio::process::Command::new(servico_exe());
        // CM-3.1: testes de contrato usam tokens sintéticos `tipo_ator = "pessoa"` em laço local;
        // `env_extra` pode sobrescrever `ORQ_TESTE_TOKEN_PESSOA` (ex.: "0") para testar a recusa.
        c.env("ORQ_TESTE_TOKEN_PESSOA", "1")
            .args(["executar", "--config"])
            .arg(&self.arquivo_cfg)
            .args(&self.args_extra)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        for (k, v) in &self.env_extra {
            c.env(k, v);
        }
        self.filho = Some(c.spawn().unwrap());
        // : 30 s (máquina carregada em release: abrir os bancos e migrar vem antes da
        // primeira linha do log). Filho que morre falha na hora, com o código de saída.
        let inicio = Instant::now();
        let fim = inicio + PRAZO_SUBIDA;
        loop {
            let r = match &self.ca_consumo {
                Some(ca) => https_bruto(ca, self.porta_api, "GET", "/saude", &[], None).await,
                None => http_bruto(self.porta_api, "GET", "/saude", &[], None).await,
            };
            if let Ok((200, _)) = r {
                return;
            }
            let saiu = self
                .filho
                .as_mut()
                .and_then(|f| f.try_wait().ok().flatten());
            if let Some(st) = saiu {
                panic!(
                    "o servidor não subiu: o processo saiu com {st} em {:?}\n{}",
                    inicio.elapsed(),
                    self.ler_log_para_falha()
                );
            }
            if Instant::now() >= fim {
                let pid = self.filho.as_ref().and_then(|f| f.id());
                panic!(
                    "o servidor não subiu em {PRAZO_SUBIDA:?}: o processo segue vivo (pid {pid:?}) \
                     sem responder /saude na porta {}\n{}",
                    self.porta_api,
                    self.ler_log_para_falha()
                );
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// O log para a mensagem de falha da subida, dizendo o que um log vazio quer dizer.
    fn ler_log_para_falha(&self) -> String {
        let log = self.ler_log();
        if log.trim().is_empty() {
            format!(
                "(log vazio em {}: o servidor só escreve depois de abrir os bancos e escutar \
                 (\"ouvindo: …\") ou ao falhar; vazio com o processo vivo = ainda subindo; \
                 vazio com o processo morto = morto por sinal antes de escrever)",
                self.log.display()
            )
        } else {
            format!("--- log ({} bytes) ---\n{log}", log.len())
        }
    }

    /// S-40: `SIGTERM` e espera sair.
    pub async fn sigterm(&mut self) -> std::process::ExitStatus {
        let mut f = self.filho.take().expect("servidor de pé");
        // SAFETY: kill num pid que é filho deste teste.
        unsafe {
            libc::kill(f.id().unwrap() as i32, libc::SIGTERM);
        }
        tokio::time::timeout(10 * S, f.wait())
            .await
            .expect("o servidor não saiu em 10 s depois do SIGTERM")
            .unwrap()
    }

    /// Queda do processo (`SIGKILL`), sem chance de fechar nada.
    pub async fn sigkill(&mut self) {
        let mut f = self.filho.take().expect("servidor de pé");
        let _ = f.start_kill();
        let _ = tokio::time::timeout(10 * S, f.wait())
            .await
            .expect("o servidor não morreu com SIGKILL");
    }

    /// O log do servidor.: lido em bytes (um trecho que não é UTF-8 não apaga o resto,
    /// como fazia `read_to_string(..).unwrap_or_default()`); erro de leitura vira texto.
    pub fn ler_log(&self) -> String {
        match std::fs::read(&self.log) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => format!("(não deu para ler o log {}: {e})", self.log.display()),
        }
    }
}

impl Drop for Servidor {
    fn drop(&mut self) {
        if let Some(f) = self.filho.as_mut() {
            let _ = f.start_kill();
        }
    }
}

// ------------------------------------------------------------ HTTP e SSE

pub async fn http_bruto(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(String, String)],
    corpo: Option<&Value>,
) -> std::io::Result<(u16, Value)> {
    let s = TcpStream::connect(("127.0.0.1", porta)).await?;
    trocar(s, porta, metodo, caminho, cab, corpo).await
}

/// O mesmo pedido sobre TLS 1.3 (P-36), conferindo o certificado pela `ca`.
pub async fn https_bruto(
    ca: &Path,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(String, String)],
    corpo: Option<&Value>,
) -> std::io::Result<(u16, Value)> {
    let tcp = TcpStream::connect(("127.0.0.1", porta)).await?;
    let s = cliente_tls(ca)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    trocar(s, porta, metodo, caminho, cab, corpo).await
}

async fn trocar<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: T,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(String, String)],
    corpo: Option<&Value>,
) -> std::io::Result<(u16, Value)> {
    let corpo = corpo.map(|c| c.to_string()).unwrap_or_default();
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        corpo.len()
    );
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&corpo);
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(90 * S, s.read_to_end(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("tempo"))??;
    let t = String::from_utf8_lossy(&buf).into_owned();
    let (cabeca, resto) = t.split_once("\r\n\r\n").unwrap_or((&t, ""));
    let status: u16 = cabeca
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let corpo = if cabeca
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        desfazer_pedacos(resto)
    } else {
        resto.to_owned()
    };
    Ok((status, serde_json::from_str(&corpo).unwrap_or(Value::Null)))
}

fn desfazer_pedacos(t: &str) -> String {
    let mut out = String::new();
    let mut r = t;
    while let Some((tam, resto)) = r.split_once("\r\n") {
        let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
        if n == 0 || resto.len() < n {
            break;
        }
        out.push_str(&resto[..n]);
        r = resto[n..].strip_prefix("\r\n").unwrap_or(&resto[n..]);
    }
    out
}

/// Cliente de fluxo ao vivo (SSE) mínimo.
pub struct Fluxo {
    r: BufReader<TcpStream>,
    pub status: u16,
    pedacos: bool,
    texto: String,
}

#[derive(Debug, Clone)]
pub struct Ev {
    pub tipo: String,
    pub id: Option<u64>,
    pub dados: Value,
}

impl Fluxo {
    pub async fn abrir(porta: u16, caminho: &str, token: &str, ultimo: Option<u64>) -> Fluxo {
        let s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
        Fluxo::sobre(s, porta, caminho, token, ultimo).await
    }

    /// O mesmo, numa conexão já aberta (por exemplo, com janela pequena).
    pub async fn sobre(
        mut s: TcpStream,
        porta: u16,
        caminho: &str,
        token: &str,
        ultimo: Option<u64>,
    ) -> Fluxo {
        let mut req = format!(
            "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAccept: text/event-stream\r\nAuthorization: Bearer {token}\r\n"
        );
        if let Some(u) = ultimo {
            req.push_str(&format!("Last-Event-ID: g1:{u}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut r = BufReader::new(s);
        let mut primeira = String::new();
        r.read_line(&mut primeira).await.unwrap();
        let status = primeira
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut pedacos = false;
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).await.unwrap_or(0) == 0 || l == "\r\n" {
                break;
            }
            if l.to_ascii_lowercase()
                .starts_with("transfer-encoding: chunked")
            {
                pedacos = true;
            }
        }
        Fluxo {
            r,
            status,
            pedacos,
            texto: String::new(),
        }
    }

    async fn ler_mais(&mut self) -> bool {
        if self.pedacos {
            let mut tam = String::new();
            if self.r.read_line(&mut tam).await.unwrap_or(0) == 0 {
                return false;
            }
            let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
            if n == 0 {
                return false;
            }
            let mut b = vec![0u8; n + 2];
            if self.r.read_exact(&mut b).await.is_err() {
                return false;
            }
            self.texto.push_str(&String::from_utf8_lossy(&b[..n]));
            true
        } else {
            let mut b = [0u8; 4096];
            match self.r.read(&mut b).await {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    self.texto.push_str(&String::from_utf8_lossy(&b[..n]));
                    true
                }
            }
        }
    }

    /// Próximo evento (comentários de sinal de vida são pulados).
    pub async fn proximo(&mut self, prazo: Duration) -> Option<Ev> {
        let fim = tokio::time::Instant::now() + prazo;
        loop {
            while let Some(i) = self.texto.find("\n\n") {
                let bloco: String = self.texto[..i].to_owned();
                self.texto.drain(..i + 2);
                let (mut tipo, mut id, mut dados) = ("message".to_owned(), None, String::new());
                for l in bloco.lines() {
                    if let Some(v) = l.strip_prefix("event:") {
                        tipo = v.trim().to_owned();
                    } else if let Some(v) = l.strip_prefix("id:") {
                        let s = v.trim();
                        id = s.strip_prefix("g1:").unwrap_or(s).parse().ok();
                    } else if let Some(v) = l.strip_prefix("data:") {
                        dados.push_str(v.strip_prefix(' ').unwrap_or(v));
                    }
                }
                if !dados.is_empty() {
                    return Some(Ev {
                        tipo,
                        id,
                        dados: serde_json::from_str(&dados).unwrap_or(Value::Null),
                    });
                }
            }
            match tokio::time::timeout_at(fim, self.ler_mais()).await {
                Ok(true) => {}
                _ => return None,
            }
        }
    }

    /// Lê até um evento satisfazer `f`; devolve todos os lidos.
    pub async fn ate(&mut self, prazo: Duration, f: impl Fn(&Ev) -> bool) -> Vec<Ev> {
        let fim = Instant::now() + prazo;
        let mut v = Vec::new();
        loop {
            let resta = fim.saturating_duration_since(Instant::now());
            let e = self.proximo(resta).await.unwrap_or_else(|| {
                panic!(
                    "fluxo acabou ou tempo esgotado; lidos {}: {:?}",
                    v.len(),
                    v.last()
                )
            });
            let parar = f(&e);
            v.push(e);
            if parar {
                return v;
            }
        }
    }
}

// ------------------------------------------------------------ TLS e nó de teste

pub fn cliente_tls(ca: &Path) -> tokio_rustls::TlsConnector {
    let mut raizes = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).unwrap() {
        raizes.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(raizes)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

pub type WsCli = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

pub async fn ws_abrir(ca: &Path, porta: u16, caminho: &str) -> (WsCli, [u8; 32]) {
    let tcp = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    let tls = cliente_tls(ca)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut exp = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exp, identidade::ROTULO_EXPORTADOR_TLS, None)
        .unwrap();
    let (ws, _) = tokio_tungstenite::client_async(format!("wss://localhost:{porta}{caminho}"), tls)
        .await
        .unwrap();
    (ws, exp)
}

pub async fn ws_receber(ws: &mut WsCli, prazo: Duration) -> Option<Value> {
    loop {
        match tokio::time::timeout(prazo, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(t.as_str()).ok(),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

/// Um nó escrito no teste: chave própria, pareamento e aperto de mão pelo
/// contrato (seção 3), sem o motor.
pub struct NoDeTeste {
    pub par: ParDoNo,
    pub no: String,
    pub servidor: String,
    pub chave_servidor: [u8; 32],
}

pub struct ConexaoDeTeste {
    pub ws: WsCli,
    pub exportado: [u8; 32],
    pub nonce: [u8; 32],
    pub desafio: [u8; 32],
    pub aceito: Value,
}

impl NoDeTeste {
    pub fn t<'a>(
        &'a self,
        c: &'a ConexaoDeTeste,
        desafio: &'a [u8; 32],
        versao: u16,
        codigo: &'a str,
    ) -> Transcricao<'a> {
        Transcricao {
            exportado_tls: &c.exportado,
            nonce_no: &c.nonce,
            desafio,
            no: &self.no,
            servidor: &self.servidor,
            versao,
            codigo,
        }
    }

    /// Aperto de mão completo; devolve a conexão e a resposta (`aceito` ou
    /// `recusado`).
    pub async fn conectar(&self, ca: &Path, porta: u16) -> ConexaoDeTeste {
        self.conectar_com(ca, porta, &[1]).await
    }

    /// Aperto de mão dizendo as versões dadas. Sem versão em comum, manda
    /// `incompativel` e a prova com versão 0 (contrato, seção 1.1).
    pub async fn conectar_com(&self, ca: &Path, porta: u16, versoes: &[u32]) -> ConexaoDeTeste {
        self.conectar_declarando(ca, porta, versoes, None).await
    }

    /// Igual a [`Self::conectar_com`], declarando `usuario` (usuário do SO, `CM-4`) no `ola_no`.
    pub async fn conectar_declarando(
        &self,
        ca: &Path,
        porta: u16,
        versoes: &[u32],
        usuario: Option<&str>,
    ) -> ConexaoDeTeste {
        let (mut ws, exportado) = ws_abrir(ca, porta, "/contrato").await;
        let nonce: [u8; 32] = identidade::aleatorio().unwrap();
        let mut ola = json!({"v": 0, "tipo": "ola_no", "versoes": versoes, "no": self.no, "motor": "teste", "nonce": b64(&nonce)});
        if let Some(u) = usuario {
            ola["usuario"] = json!(u);
        }
        ws.send(Message::text(ola.to_string())).await.unwrap();
        let ola = ws_receber(&mut ws, 10 * S).await.expect("ola_servidor");
        assert_eq!(ola["tipo"], "ola_servidor", "{ola}");
        let desafio: [u8; 32] = de_b64(ola["desafio"].as_str().unwrap()).try_into().unwrap();
        let versao: u16 = ola["versao"].as_u64().map(|v| v as u16).unwrap_or(0);
        let mut c = ConexaoDeTeste {
            ws,
            exportado,
            nonce,
            desafio,
            aceito: Value::Null,
        };
        // O servidor prova a identidade do pareamento (M-6).
        let ass: [u8; 64] = de_b64(ola["assinatura"].as_str().unwrap())
            .try_into()
            .unwrap();
        identidade::conferir(
            &self.chave_servidor,
            Papel::Servidor,
            &self.t(&c, &desafio, versao, ""),
            &ass,
        )
        .expect("assinatura do ola_servidor");
        if versao == 0 {
            let inc = json!({"v": 0, "tipo": "incompativel", "versoes": versoes, "erro": {"codigo": "contrato.versao_incompativel", "mensagem": "sem versão em comum", "pode_repetir": false}});
            c.ws.send(Message::text(inc.to_string())).await.unwrap();
        }
        let prova = self
            .par
            .assinar(Papel::No, &self.t(&c, &desafio, versao, ""));
        c.ws.send(Message::text(
            json!({"v": 0, "tipo": "prova", "assinatura": b64(&prova)}).to_string(),
        ))
        .await
        .unwrap();
        c.aceito = ws_receber(&mut c.ws, 10 * S).await.unwrap_or(Value::Null);
        c
    }

    /// Confere um `recusado` assinado sobre `T("recusa")` com o desafio dado.
    pub fn recusa_assinada(&self, c: &ConexaoDeTeste, msg: &Value, desafio: &[u8; 32]) -> bool {
        let codigo = msg["erro"]["codigo"].as_str().unwrap_or_default();
        let Some(ass) = msg["assinatura"]
            .as_str()
            .and_then(|s| <[u8; 64]>::try_from(de_b64(s)).ok())
        else {
            return false;
        };
        identidade::conferir(
            &self.chave_servidor,
            Papel::Recusa,
            &self.t(c, desafio, 0, codigo),
            &ass,
        )
        .is_ok()
    }
}

/// Manda `parear` por uma conexão nova e devolve a conexão aberta.
pub async fn parear_bruto(ca: &Path, porta: u16, codigo: &str, par: &ParDoNo) -> WsCli {
    let (mut ws, _) = ws_abrir(ca, porta, "/pareamento").await;
    ws.send(Message::text(json!({"tipo": "parear", "codigo": codigo, "chave_publica": b64(&par.publica()), "maquina": "maquina-teste", "usuario": "teste", "motor": "0.1.0", "versoes": [1]}).to_string()))
        .await
        .unwrap();
    ws
}

// ------------------------------------------------------------ repassador

/// Repassador TCP: o motor fala com ele, ele fala com o servidor. `cortar`
/// derruba as conexões abertas (as próximas passam).
#[derive(Clone)]
pub struct Repassador {
    pub porta: u16,
    corte: tokio::sync::broadcast::Sender<()>,
}

impl Repassador {
    pub async fn novo(destino: u16) -> Repassador {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = l.local_addr().unwrap().port();
        let (corte, _) = tokio::sync::broadcast::channel(4);
        let c2 = corte.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut a, _)) = l.accept().await else {
                    break;
                };
                let mut rx = c2.subscribe();
                tokio::spawn(async move {
                    let Ok(mut b) = TcpStream::connect(("127.0.0.1", destino)).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                        _ = rx.recv() => {}
                    }
                });
            }
        });
        Repassador { porta, corte }
    }

    pub fn cortar(&self) {
        let _ = self.corte.send(());
    }
}

// ------------------------------------------------------------ mesa

pub struct Mesa {
    pub dir: PathBuf,
    pub aut: Autoridade,
    pub srv: Servidor,
    pub tokens: HashMap<String, String>,
    pub rep: Repassador,
    pub home: PathBuf,
    pub config: PathBuf,
    pub dados: PathBuf,
    pub execucao: PathBuf,
    pub projeto: PathBuf,
    pub registro_agente: PathBuf,
    pub roteiro: PathBuf,
    pub log_motor: PathBuf,
    pub chave_api: String,
    pub executavel_agente: PathBuf,
    pub no: Option<String>,
    motor: Option<tokio::process::Child>,
    _trava: MutexGuard<'static, ()>,
}

pub const ROTEIRO_PADRAO: &str = r#"
[[passo]]
quando = "lento"
acoes = [ { tipo = "texto", pedacos = 3 }, { tipo = "esperar", ms = 1500 }, { tipo = "texto", pedacos = 1 } ]
"#;

pub const CONFIG_MOTOR: &str = r#"
prazo_permissao_s = 30
prazo_parada_apos_cancelar_s = 1
reconexao_inicial_s = 0.2
reconexao_teto_s = 1
sinal_de_vida_s = 3600
"#;

fn privado(p: &Path, t: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// Pessoas dos testes: (token, pessoa, nome, papel, tipo_ator).
const PESSOAS: &[(&str, &str, &str, &str, &str)] = &[
    ("ana", "ana", "Ana", "usuario", "pessoa"),
    ("bia", "bia", "Bia", "usuario", "pessoa"),
    ("adm", "adm", "Administração", "administrador", "pessoa"),
    // Credencial de serviço em nome da Ana (S-8): nunca fala como pessoa.
    ("robo", "ana", "Robô da Ana", "usuario", "servico"),
];

/// M-5 (commit 7ec221f): conta não administradora só abre sessão com a pasta dentro da raiz
/// da área. O projeto do teste nasce, então, dentro da raiz da área padrão, lida do `extra`
/// como o servidor a lê (`raiz_areas`, `area_padrao` ou a primeira `[[area]]` não arquivada,
/// e o `caminho` dela). Sem `raiz_areas` no `extra`, a mesa fixa uma em `<dir>/areas` (fora
/// da `pasta_dados`) e devolve a linha a pôr na config, antes do `extra` (chave de topo).
fn projeto_na_area_padrao(dir: &Path, extra: &str) -> (String, PathBuf) {
    // `extra` que não é TOML sozinho: a mesa não mexe (o servidor é que vai recusar a config).
    let Ok(t) = toml::from_str::<toml::Table>(extra) else {
        let projeto = dir.join("projeto");
        std::fs::create_dir_all(&projeto).unwrap();
        return (String::new(), projeto);
    };
    let (linha, raiz) = match t.get("raiz_areas").and_then(toml::Value::as_str) {
        Some(r) => (String::new(), PathBuf::from(r)),
        None => {
            let r = dir.join("areas");
            (format!("raiz_areas = {:?}\n", r.display().to_string()), r)
        }
    };
    let areas: Vec<&toml::Table> = t
        .get("area")
        .and_then(toml::Value::as_array)
        .map(|v| v.iter().filter_map(toml::Value::as_table).collect())
        .unwrap_or_default();
    fn texto(a: &toml::Table, k: &str) -> Option<String> {
        a.get(k).and_then(toml::Value::as_str).map(str::to_owned)
    }
    let padrao = t
        .get("area_padrao")
        .and_then(toml::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            areas
                .iter()
                .find(|a| a.get("arquivada").and_then(toml::Value::as_bool) != Some(true))
                .and_then(|a| texto(a, "id"))
        })
        .unwrap_or_else(|| "trabalho".to_owned());
    let pasta_area = areas
        .iter()
        .find(|a| texto(a, "id").as_deref() == Some(padrao.as_str()))
        .and_then(|a| texto(a, "caminho"))
        .map(PathBuf::from)
        .unwrap_or_else(|| raiz.join(&padrao));
    let projeto = pasta_area.join("projeto");
    std::fs::create_dir_all(&projeto).unwrap();
    (linha, std::fs::canonicalize(&projeto).unwrap())
}

impl Mesa {
    /// Prepara servidor e motor. `extra` vai ao fim da configuração do
    /// servidor.
    // A trava fica com a mesa durante o teste inteiro, de propósito: os
    // testes sobem processos e não aguentam disputa de CPU.
    pub async fn nova(nome: &str, extra: &str) -> Mesa {
        Mesa::nova_com(nome, extra, None).await
    }

    /// Com TLS na interface de consumo (P-36), assinado pela `ca_consumo`.
    #[allow(clippy::await_holding_lock)]
    pub async fn nova_com(nome: &str, extra: &str, ca_consumo: Option<PathBuf>) -> Mesa {
        let trava = trava();
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("aceite-{nome}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let aut = autoridade(&dir.join("tls"));
        let (porta_nos, porta_api) = (porta_livre(), porta_livre());
        let rep = Repassador::novo(porta_nos).await;
        let mut tokens = HashMap::new();
        let mut cfg_tokens = String::new();
        for (apelido, pessoa, nome, papel, tipo) in PESSOAS {
            let t = format!("mst_{}", b64(&identidade::aleatorio::<32>().unwrap()));
            let h: String = sha2::Sha256::digest(t.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            cfg_tokens.push_str(&format!("[[token]]\nresumo = \"sha256:{h}\"\npessoa = {pessoa:?}\nnome = {nome:?}\npapel = {papel:?}\ntipo_ator = {tipo:?}\n"));
            tokens.insert((*apelido).to_owned(), t);
        }
        let dados_srv = dir.join("srv");
        let (cfg_areas, projeto) = projeto_na_area_padrao(&dir, extra);
        let cfg = format!(
            "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:{porta_nos}\"\nendereco_api = \"127.0.0.1:{porta_api}\"\nendereco_publico = \"wss://localhost:{}/contrato\"\ncertificado = {:?}\nchave_tls = {:?}\n{cfg_areas}{extra}\n{cfg_tokens}",
            dados_srv.display().to_string(),
            rep.porta,
            aut.localhost.0.display().to_string(),
            aut.localhost.1.display().to_string()
        );
        let arquivo_cfg = dir.join("servico.toml");
        privado(&arquivo_cfg, &cfg);
        let srv = Servidor {
            ca_consumo,
            env_extra: Vec::new(),
            args_extra: Vec::new(),
            dados: dados_srv,
            arquivo_cfg,
            log: dir.join("servico.log"),
            porta_nos,
            porta_api,
            filho: None,
        };
        let (home, config, dados, execucao) = (
            dir.join("home"),
            dir.join("home/.config"),
            dir.join("home/.local/share"),
            dir.join("run"),
        );
        for p in [&home, &config.join("motor"), &dados, &execucao] {
            std::fs::create_dir_all(p).unwrap();
            std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
        }
        let chave_api = format!("sk-falsa-{}", b64(&identidade::aleatorio::<18>().unwrap()));
        let mut m = Mesa {
            registro_agente: dir.join("agente.jsonl"),
            roteiro: dir.join("roteiro.toml"),
            log_motor: dir.join("motor.log"),
            executavel_agente: agente_falso(),
            dir,
            aut,
            srv,
            tokens,
            rep,
            home,
            config,
            dados,
            execucao,
            projeto,
            chave_api,
            no: None,
            motor: None,
            _trava: trava,
        };
        m.politica(&format!(
            "pastas_permitidas = [{:?}]\n{}",
            m.projeto.display().to_string(),
            POLITICA_PADRAO
        ));
        m.config_motor(CONFIG_MOTOR);
        m.roteiro(ROTEIRO_PADRAO);
        m.tabela();
        let r = m.rodar(
            &["perfil", "criar", "teste", "--agente", "falso"],
            Some(&m.chave_api.clone()),
        );
        assert!(
            r.status.success(),
            "perfil: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        m.srv.subir().await;
        m
    }

    pub fn token(&self, quem: &str) -> String {
        self.tokens[quem].clone()
    }

    pub async fn http(
        &self,
        metodo: &str,
        caminho: &str,
        quem: Option<&str>,
        corpo: Option<Value>,
    ) -> (u16, Value) {
        let cab: Vec<(String, String)> = quem
            .map(|q| {
                vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.token(q)),
                )]
            })
            .unwrap_or_default();
        http_bruto(self.srv.porta_api, metodo, caminho, &cab, corpo.as_ref())
            .await
            .unwrap()
    }

    pub async fn http_cab(
        &self,
        metodo: &str,
        caminho: &str,
        cab: &[(String, String)],
        corpo: Option<Value>,
    ) -> (u16, Value) {
        http_bruto(self.srv.porta_api, metodo, caminho, cab, corpo.as_ref())
            .await
            .unwrap()
    }

    pub async fn fluxo(&self, caminho: &str, quem: &str, ultimo: Option<u64>) -> Fluxo {
        Fluxo::abrir(self.srv.porta_api, caminho, &self.token(quem), ultimo).await
    }

    pub fn politica(&self, t: &str) {
        privado(&self.config.join("motor/politica.toml"), t);
    }
    pub fn config_motor(&self, t: &str) {
        privado(&self.config.join("motor/config.toml"), t);
    }
    pub fn roteiro(&self, t: &str) {
        std::fs::write(&self.roteiro, t).unwrap();
    }

    /// Troca o executável do agente (por exemplo, um que demora a subir).
    pub fn usar_agente(&mut self, exe: PathBuf) {
        self.executavel_agente = exe;
        self.tabela();
    }

    fn tabela(&self) {
        let t = format!(
            r#"versao_tabela = 1
[[agente]]
id = "falso"
nome = "Agente falso (testes)"
fornecedor = "testes"
pacote = "local"
executavel = {exe:?}
versao_minima = "0.0.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
[agente.ambiente]
remover = ["CHAVE_FALSA"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = {rot:?}
AGENTE_FALSO_REGISTRO = {reg:?}
[agente.sessao]
opcoes_meta = "falso.options"
campo_fontes_config = "settingSources"
fontes_config_pessoal = ["user"]
fontes_config_do_projeto = ["project", "local"]
opcoes_sem_modo_sem_permissao = {{ allowDangerouslySkipPermissions = false }}
uso_modelo_meta = "_falso/model"
[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"
"#,
            exe = self.executavel_agente.display().to_string(),
            rot = self.roteiro.display().to_string(),
            reg = self.registro_agente.display().to_string()
        );
        privado(&self.config.join("motor/agentes.toml"), &t);
    }

    fn ambiente_motor(&self, c: &mut Command) {
        c.env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config)
            .env("XDG_DATA_HOME", &self.dados)
            .env("XDG_RUNTIME_DIR", &self.execucao)
            .env("SSL_CERT_FILE", &self.aut.ca)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("USER", "teste");
    }

    pub fn rodar(&self, args: &[&str], entrada: Option<&str>) -> std::process::Output {
        use std::io::Write;
        let mut c = Command::new(&*MOTOR);
        c.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        self.ambiente_motor(&mut c);
        let mut f = c.spawn().unwrap();
        if let Some(e) = entrada {
            f.stdin.as_mut().unwrap().write_all(e.as_bytes()).unwrap();
        }
        drop(f.stdin.take());
        f.wait_with_output().unwrap()
    }

    /// `motor parear` em segundo plano (ele espera a confirmação).
    pub fn parear_motor(&self, codigo: &str) -> tokio::process::Child {
        let mut c = Command::new(&*MOTOR);
        c.args([
            "parear",
            &format!("wss://localhost:{}", self.rep.porta),
            codigo,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
        self.ambiente_motor(&mut c);
        let mut c = tokio::process::Command::from(c);
        c.kill_on_drop(true);
        c.spawn().unwrap()
    }

    pub async fn codigo(&self, quem: &str) -> String {
        let (st, r) = self
            .http("POST", "/v1/pareamentos/codigo", Some(quem), None)
            .await;
        assert_eq!(st, 200, "{r}");
        r["codigo"].as_str().unwrap().to_owned()
    }

    /// Espera aparecer uma tentativa pendente visível para `quem`.
    pub async fn tentativa(&self, quem: &str) -> Value {
        let fim = Instant::now() + 15 * S;
        loop {
            let (_, r) = self.http("GET", "/v1/pareamentos", Some(quem), None).await;
            if let Some(t) = r["pareamentos"].as_array().and_then(|l| l.first()) {
                return t.clone();
            }
            assert!(
                Instant::now() < fim,
                "nenhuma tentativa pendente: {r}\n{}",
                self.srv.ler_log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Pareamento completo do motor real com a pessoa `quem`.
    pub async fn parear(&mut self, quem: &str) -> String {
        let codigo = self.codigo(quem).await;
        let filho = self.parear_motor(&codigo);
        let t = self.tentativa(quem).await;
        let (st, r) = self
            .http(
                "POST",
                &format!(
                    "/v1/pareamentos/{}/confirmar",
                    t["tentativa"].as_str().unwrap()
                ),
                Some(quem),
                Some(json!({"impressao_digital": t["impressao_digital"]})),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let saida = tokio::time::timeout(15 * S, filho.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let err = String::from_utf8_lossy(&saida.stderr);
        assert!(saida.status.success(), "motor parear: {err}");
        assert!(
            err.contains(t["impressao_digital"].as_str().unwrap()),
            "o nó mostrou outra impressão: {err}"
        );
        let no = r["no"].as_str().unwrap().to_owned();
        self.no = Some(no.clone());
        no
    }

    /// Pareia um nó de teste (sem o motor) com a pessoa `quem`.
    pub async fn parear_no_de_teste(&self, quem: &str) -> NoDeTeste {
        let codigo = self.codigo(quem).await;
        let par = ParDoNo::gerar().unwrap();
        let mut ws = parear_bruto(&self.aut.ca, self.srv.porta_nos, &codigo, &par).await;
        let t = self.tentativa(quem).await;
        assert_eq!(
            t["impressao_digital"],
            identidade::impressao(&par.publica())
        );
        let (st, r) = self
            .http(
                "POST",
                &format!(
                    "/v1/pareamentos/{}/confirmar",
                    t["tentativa"].as_str().unwrap()
                ),
                Some(quem),
                Some(json!({"impressao_digital": t["impressao_digital"]})),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let p = ws_receber(&mut ws, 10 * S).await.expect("pareado");
        assert_eq!(p["tipo"], "pareado", "{p}");
        let chave_servidor: [u8; 32] = de_b64(p["chave_servidor"].as_str().unwrap())
            .try_into()
            .unwrap();
        let ass: [u8; 64] = de_b64(p["assinatura"].as_str().unwrap())
            .try_into()
            .unwrap();
        identidade::conferir_bytes(
            &chave_servidor,
            &identidade::bytes_do_pareamento(&par.publica(), &codigo),
            &ass,
        )
        .expect("assinatura do pareado");
        NoDeTeste {
            par,
            no: p["no"].as_str().unwrap().to_owned(),
            servidor: p["servidor"].as_str().unwrap().to_owned(),
            chave_servidor,
        }
    }

    pub async fn subir_motor(&mut self) {
        let mut c = Command::new(&*MOTOR);
        c.arg("executar");
        self.ambiente_motor(&mut c);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_motor)
            .unwrap();
        c.stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(std::process::Stdio::null());
        let mut c = tokio::process::Command::from(c);
        c.kill_on_drop(true);
        self.motor = Some(c.spawn().unwrap());
        self.esperar_conectado(true).await;
    }

    pub async fn estado_no(&self, quem: &str) -> Value {
        let no = self.no.clone().expect("nó pareado");
        let (_, r) = self.http("GET", "/v1/nos", Some(quem), None).await;
        r["nos"]
            .as_array()
            .and_then(|l| l.iter().find(|n| n["no"] == no.as_str()).cloned())
            .unwrap_or(Value::Null)
    }

    pub async fn esperar_conectado(&self, sim: bool) {
        let fim = Instant::now() + 20 * S;
        loop {
            let e = self.estado_no("ana").await;
            if (e["estado_conexao"] == "conectado") == sim {
                return;
            }
            assert!(
                Instant::now() < fim,
                "nó não ficou {}: {e}\n--- servidor ---\n{}\n--- motor ---\n{}",
                if sim { "conectado" } else { "desconectado" },
                self.srv.ler_log(),
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log_motor).unwrap_or_default()
    }

    pub async fn esperar(&self, prazo: Duration, oque: &str, f: impl Fn() -> bool) {
        let fim = Instant::now() + prazo;
        while !f() {
            assert!(
                Instant::now() < fim,
                "tempo esgotado esperando {oque}\n--- servidor ---\n{}\n--- motor ---\n{}",
                self.srv.ler_log(),
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// Abre uma sessão pela interface de consumo.
    pub async fn abrir(&self, quem: &str, extra: Value) -> String {
        let no = self.no.clone().unwrap();
        let mut d = json!({"agente": "falso", "perfil": "teste", "pasta": self.projeto, "modo": {"classe": "pergunta_sempre"}});
        if let Value::Object(o) = extra {
            for (k, v) in o {
                d[k] = v;
            }
        }
        let (st, r) = self
            .http(
                "POST",
                &format!("/v1/nos/{no}/sessoes"),
                Some(quem),
                Some(d),
            )
            .await;
        assert_eq!(st, 200, "abrir: {r}\n{}", self.log());
        r["resultado"]["sessao"].as_str().unwrap().to_owned()
    }

    pub async fn enviar(&self, quem: &str, s: &str, texto: &str) -> Value {
        let (st, r) = self
            .http(
                "POST",
                &format!("/v1/sessoes/{s}/enviar"),
                Some(quem),
                Some(json!({"texto": texto})),
            )
            .await;
        assert_eq!(st, 200, "enviar: {r}");
        r["resultado"].clone()
    }

    /// Histórico gravado no servidor (eventos.db) de uma sessão.
    pub async fn historico(&self, quem: &str, s: &str) -> Vec<Value> {
        let mut todos = Vec::new();
        let mut desde = 0u64;
        loop {
            let (st, r) = self
                .http(
                    "GET",
                    &format!("/v1/sessoes/{s}/eventos?desde_evento={desde}&limite=5000"),
                    Some(quem),
                    None,
                )
                .await;
            assert_eq!(st, 200, "{r}");
            let l = r["eventos"].as_array().unwrap().clone();
            if let Some(u) = l.last() {
                desde = u["evento_id"].as_u64().unwrap();
            }
            let mais = r["mais"] == true;
            todos.extend(l);
            if !mais {
                return todos;
            }
        }
    }

    pub async fn esperar_evento(
        &self,
        quem: &str,
        s: &str,
        prazo: Duration,
        f: impl Fn(&Value) -> bool,
    ) -> Value {
        let fim = Instant::now() + prazo;
        loop {
            if let Some(e) = self.historico(quem, s).await.into_iter().find(|e| f(e)) {
                return e;
            }
            assert!(
                Instant::now() < fim,
                "evento não chegou ao servidor\n--- servidor ---\n{}\n--- motor ---\n{}",
                self.srv.ler_log(),
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn registro_agente(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.registro_agente)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

impl Drop for Mesa {
    fn drop(&mut self) {
        if let Some(m) = self.motor.as_mut() {
            let _ = m.start_kill();
        }
        for r in self
            .registro_agente()
            .iter()
            .filter(|r| r["tipo"] == "inicio")
        {
            if let Some(pid) = r["pid"].as_i64() {
                let alvo = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
                if alvo.windows(13).any(|w| w == b"MOTOR_SESSAO=") {
                    // SAFETY: SIGKILL num pid que é agente deste teste.
                    unsafe {
                        libc::kill(-(pid as i32), libc::SIGKILL);
                    }
                }
            }
        }
    }
}

/// Seqs em ordem, sem repetido nem buraco, para uma lista de eventos de um
/// nó só (M-30, M-32, S-32).
pub fn sem_buraco_nem_repetido(ev: &[Value]) {
    for w in ev.windows(2) {
        let (a, b) = (w[0]["seq"].as_u64().unwrap(), w[1]["seq"].as_u64().unwrap());
        assert!(b > a, "seq fora de ordem ou repetido: {a} -> {b}");
        let (ia, ib) = (
            w[0]["evento_id"].as_u64().unwrap(),
            w[1]["evento_id"].as_u64().unwrap(),
        );
        assert!(ib > ia, "evento_id fora de ordem: {ia} -> {ib}");
    }
}
