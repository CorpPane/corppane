//! Banco de testes de aceite (docs/plano-de-testes.md, seção 1).
//!
//! - autoridade TLS gerada na hora com o `openssl` do sistema (nenhuma chave
//!   vai ao repositório); o motor confia nela por `SSL_CERT_FILE`;
//! - servidor falso do contrato (pareamento, aperto de mão, comandos,
//!   confirmação de eventos, credenciais de servidor de ferramentas), com
//!   defeitos ligáveis;
//! - servidor de ferramentas falso (MCP por HTTP sobre TLS) que confere
//!   `Authorization: Bearer`, escopo, audiência e revogação;
//! - o executável `motor` de verdade, rodando como caixa-preta numa pasta
//!   temporária própria, e o agente falso (`motor-agente-falso`).
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use motor::identidade::{self, Papel, ParDoNo, Transcricao};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

pub const MOTOR: &str = env!("CARGO_BIN_EXE_motor");

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
fn de_b64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap_or_default()
}

/// Os testes de aceite rodam um de cada vez: cada um sobe o motor, agentes
/// e servidores, e os prazos curtos não aguentam disputa de CPU.
fn trava_global() -> MutexGuard<'static, ()> {
    static T: Mutex<()> = Mutex::new(());
    T.lock().unwrap_or_else(|e| e.into_inner())
}

/// O executável do agente falso. `cargo test` no workspace o compila (a
/// crate `agente-falso` tem teste de integração); se faltar, compila aqui.
/// A hora de mudança mais nova num arquivo ou pasta (sem `target`).
fn mais_novo(p: &Path) -> Option<std::time::SystemTime> {
    let m = std::fs::symlink_metadata(p).ok()?;
    let mut t = m.modified().ok();
    if m.is_dir() {
        for e in std::fs::read_dir(p).ok()?.flatten() {
            if e.file_name() != "target"
                && let Some(x) = mais_novo(&e.path())
            {
                t = t.max(Some(x));
            }
        }
    }
    t
}

pub fn agente_falso() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let ao_lado = Path::new(MOTOR).with_file_name("motor-agente-falso");
        let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
        // P-49: o executável ao lado só vale se for mais novo que o código
        // dele; senão, compila numa pasta própria, no perfil do teste.
        let fontes = [raiz.join("Cargo.lock"), raiz.join("crates/agente-falso")]
            .iter()
            .filter_map(|f| mais_novo(f))
            .max();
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
        let alvo = raiz.join("target/banco-agente-falso");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let mut c = Command::new(cargo);
        c.args([
            "build",
            "--offline",
            "-p",
            "agente-falso",
            "--bin",
            "motor-agente-falso",
        ]);
        if release {
            c.arg("--release");
        }
        let ok = c
            .arg("--target-dir")
            .arg(&alvo)
            .current_dir(raiz)
            .status()
            .expect("cargo build do agente falso");
        assert!(ok.success(), "não compilou o agente falso");
        alvo.join(if release { "release" } else { "debug" })
            .join("motor-agente-falso")
    })
    .clone()
}

/// A biblioteca de simulação de disco cheio (`crates/falha-disco`), para
/// `LD_PRELOAD`. Se faltar, compila aqui.
pub fn falha_disco() -> PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let ao_lado = Path::new(MOTOR).with_file_name("libfalha_disco.so");
        if ao_lado.exists() {
            return ao_lado;
        }
        let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
        let alvo = raiz.join("target/banco-falha-disco");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let ok = Command::new(cargo)
            .args(["build", "--offline", "-p", "falha-disco", "--target-dir"])
            .arg(&alvo)
            .current_dir(raiz)
            .status()
            .expect("cargo build da falha-disco");
        assert!(ok.success(), "não compilou a falha-disco");
        alvo.join("debug/libfalha_disco.so")
    })
    .clone()
}

// ---------------------------------------------------------------- TLS

pub struct Autoridade {
    pub ca: PathBuf,
    pub localhost: (PathBuf, PathBuf),
    pub outro_nome: (PathBuf, PathBuf),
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
            "/CN=motor-teste-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    let folha = |nome: &str, dns: &str| {
        let ext = format!("{nome}.ext");
        std::fs::write(dir.join(&ext), format!("subjectAltName=DNS:{dns}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")).unwrap();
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
                &format!("{nome}.key"),
                "-out",
                &format!("{nome}.csr"),
                "-subj",
                &format!("/CN={dns}"),
            ],
        );
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{nome}.csr"),
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &format!("{nome}.pem"),
                "-days",
                "2",
                "-extfile",
                &ext,
            ],
        );
        (
            dir.join(format!("{nome}.pem")),
            dir.join(format!("{nome}.key")),
        )
    };
    Autoridade {
        ca: dir.join("ca.pem"),
        localhost: folha("localhost", "localhost"),
        outro_nome: folha("outro", "outro.exemplo"),
    }
}

fn acceptor(cert: &(PathBuf, PathBuf)) -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert.0)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let chave = PrivateKeyDer::from_pem_file(&cert.1).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, chave)
    .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

// ---------------------------------------------------------------- servidor falso

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defeito {
    Nenhum,
    /// (a) assina com outra chave Ed25519.
    OutraChave,
    /// (b) assinatura do `ola_servidor` inválida.
    AssinaturaInvalida,
    /// (d) `recusado` `identidade_revogada` assinado.
    RecusaRevogadaAssinada,
    /// (e) `recusado` sem assinatura.
    RecusaSemAssinatura,
}

#[derive(Debug, Clone)]
pub struct Cred {
    pub valor: String,
    pub id: String,
    pub sessao: String,
    pub url: String,
    pub ferramentas: Vec<String>,
    pub expira: Instant,
    pub revogada: bool,
}

pub struct EstadoSrv {
    pub chave: ParDoNo,
    pub outra_chave: ParDoNo,
    pub servidor: String,
    pub no: String,
    pub chave_no: Option<[u8; 32]>,
    pub codigo: String,
    pub defeito: Defeito,
    pub eventos: Vec<Value>,
    pub ultimo_seq: u64,
    pub epoca: Option<String>,
    pub confirmar: bool,
    pub tentativas: u32,
    pub aceitas: u32,
    pub respostas: HashMap<String, Value>,
    pub recebidos: Vec<String>,
    pub creds: Vec<Cred>,
    pub validade_cred: Duration,
    pub pedidos: Vec<Value>,
    pub saida: Option<mpsc::UnboundedSender<String>>,
    pub cortar_apos: Option<u64>,
    pub cortar: Option<tokio::sync::oneshot::Sender<()>>,
    pub comandos_vistos: Vec<Value>,
    /// Quantos apertos de mão cortar logo depois do `ola_no`.
    pub cortar_no_aperto: u32,
    /// Hora de cada tentativa de conexão.
    pub horas_tentativas: Vec<Instant>,
    /// Validade dita em `aceito` (M-4).
    pub validade_s: u64,
    /// Renovações aceitas (prova nova conferida).
    pub renovacoes: u32,
    /// EP10-02: códigos colados disponíveis uma vez por `(login, tentativa)`.
    pub codigos_login: HashMap<(String, u64), String>,
    /// EP10-05: chaves de API do cofre por perfil (entregues por `credencial_agente.obter`).
    pub chaves_agente: HashMap<String, String>,
    /// EP10-05: se `true`, recusa todos os pedidos `credencial_agente.obter`.
    pub recusar_credencial_agente: bool,
    /// Se `Some(msg)`, recusa `credencial.emitir` com essa mensagem (para testar erros transitórios).
    pub recusar_credencial_ferramentas: Option<String>,
    /// F12: itens do cofre com `uso = processo`, por nome, entregues por `chave.resolver`
    /// (`orq-chave NOME -- comando`). Nome fora daqui sai com `chave.recusada`.
    pub chaves_processo: HashMap<String, String>,
}

#[derive(Clone)]
pub struct ServidorFalso {
    pub porta: u16,
    pub e: Arc<Mutex<EstadoSrv>>,
    /// Certificado em uso: `false` = localhost, `true` = outro nome.
    pub outro_cert: Arc<std::sync::atomic::AtomicBool>,
}

impl ServidorFalso {
    pub async fn novo(aut: &Autoridade) -> Self {
        let ouvinte = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = ouvinte.local_addr().unwrap().port();
        let e = Arc::new(Mutex::new(EstadoSrv {
            chave: ParDoNo::gerar().unwrap(),
            outra_chave: ParDoNo::gerar().unwrap(),
            servidor: "srv-teste".into(),
            no: "no-teste".into(),
            chave_no: None,
            codigo: "K7QM-2XRP-9D".into(),
            defeito: Defeito::Nenhum,
            eventos: Vec::new(),
            ultimo_seq: 0,
            epoca: None,
            confirmar: true,
            tentativas: 0,
            aceitas: 0,
            respostas: HashMap::new(),
            recebidos: Vec::new(),
            creds: Vec::new(),
            validade_cred: Duration::from_secs(600),
            pedidos: Vec::new(),
            saida: None,
            cortar_apos: None,
            cortar: None,
            comandos_vistos: Vec::new(),
            cortar_no_aperto: 0,
            horas_tentativas: Vec::new(),
            validade_s: 600,
            renovacoes: 0,
            codigos_login: HashMap::new(),
            chaves_agente: HashMap::new(),
            recusar_credencial_agente: false,
            recusar_credencial_ferramentas: None,
            chaves_processo: HashMap::new(),
        }));
        let outro_cert = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = ServidorFalso {
            porta,
            e,
            outro_cert: outro_cert.clone(),
        };
        let tls = acceptor(&aut.localhost);
        let tls_outro = acceptor(&aut.outro_nome);
        let s2 = s.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = ouvinte.accept().await else {
                    break;
                };
                let outro = outro_cert.load(std::sync::atomic::Ordering::SeqCst);
                if outro {
                    s2.estado().tentativas += 1;
                }
                let tls = if outro {
                    tls_outro.clone()
                } else {
                    tls.clone()
                };
                let s3 = s2.clone();
                tokio::spawn(async move {
                    if let Ok(t) = tls.accept(tcp).await {
                        s3.atender(t).await;
                    }
                });
            }
        });
        s
    }

    pub fn endereco(&self) -> String {
        format!("wss://localhost:{}/contrato", self.porta)
    }

    pub fn estado(&self) -> MutexGuard<'_, EstadoSrv> {
        self.e.lock().unwrap()
    }

    async fn atender(&self, t: tokio_rustls::server::TlsStream<tokio::net::TcpStream>) {
        let mut exportado = [0u8; 32];
        t.get_ref()
            .1
            .export_keying_material(&mut exportado, identidade::ROTULO_EXPORTADOR_TLS, None)
            .unwrap();
        let Ok(mut ws) = tokio_tungstenite::accept_async(t).await else {
            return;
        };
        let Some(Ok(Message::Text(primeira))) = ws.next().await else {
            return;
        };
        let v: Value = serde_json::from_str(primeira.as_str()).unwrap_or_default();
        if v["tipo"] == "parear" {
            return self.parear(&mut ws, v).await;
        }
        if v["tipo"] != "ola_no" {
            return;
        }
        let cortar_aqui = {
            let mut e = self.estado();
            e.tentativas += 1;
            e.horas_tentativas.push(Instant::now());
            let c = e.cortar_no_aperto > 0;
            if c {
                e.cortar_no_aperto -= 1;
            }
            c
        };
        if cortar_aqui {
            let _ = ws.close(None).await;
            return;
        }
        let nonce: [u8; 32] = de_b64(v["nonce"].as_str().unwrap_or_default())
            .try_into()
            .unwrap_or([0; 32]);
        let desafio: [u8; 32] = identidade::aleatorio().unwrap();
        let (defeito, servidor, no) = {
            let e = self.estado();
            (e.defeito, e.servidor.clone(), e.no.clone())
        };
        let assinar =
            |papel: Papel, d: &[u8; 32], versao: u16, codigo: &str, outra: bool| -> String {
                let e = self.estado();
                let tt = Transcricao {
                    exportado_tls: &exportado,
                    nonce_no: &nonce,
                    desafio: d,
                    no: &no,
                    servidor: &servidor,
                    versao,
                    codigo,
                };
                let k = if outra { &e.outra_chave } else { &e.chave };
                b64(&k.assinar(papel, &tt))
            };
        let mut ass = assinar(
            Papel::Servidor,
            &desafio,
            1,
            "",
            defeito == Defeito::OutraChave,
        );
        if defeito == Defeito::AssinaturaInvalida {
            let mut b = de_b64(&ass);
            b[0] ^= 0xff;
            ass = b64(&b);
        }
        let ola = json!({"v": 0, "tipo": "ola_servidor", "versao": 1, "versoes": [1], "servidor": servidor, "desafio": b64(&desafio), "assinatura": ass});
        if ws.send(Message::text(ola.to_string())).await.is_err() {
            return;
        }
        let Some(Ok(Message::Text(prova))) = ws.next().await else {
            return;
        };
        let prova: Value = serde_json::from_str(prova.as_str()).unwrap_or_default();
        // Confere a prova do nó.
        let chave_no = self.estado().chave_no;
        let ok_no = chave_no.is_some_and(|k| {
            let s: [u8; 64] = de_b64(prova["assinatura"].as_str().unwrap_or_default())
                .try_into()
                .unwrap_or([0; 64]);
            let tt = Transcricao {
                exportado_tls: &exportado,
                nonce_no: &nonce,
                desafio: &desafio,
                no: &no,
                servidor: &servidor,
                versao: 1,
                codigo: "",
            };
            identidade::conferir(&k, Papel::No, &tt, &s).is_ok()
        });
        match defeito {
            Defeito::RecusaRevogadaAssinada | Defeito::RecusaSemAssinatura => {
                let codigo = "conexao.identidade_revogada";
                let mut r = json!({"v": 0, "tipo": "recusado", "erro": {"codigo": codigo, "mensagem": "revogado", "pode_repetir": false}});
                if defeito == Defeito::RecusaRevogadaAssinada {
                    let e = self.estado();
                    let tt = Transcricao {
                        exportado_tls: &exportado,
                        nonce_no: &nonce,
                        desafio: &desafio,
                        no: &no,
                        servidor: &servidor,
                        versao: 0,
                        codigo,
                    };
                    r["assinatura"] = json!(b64(&e.chave.assinar(Papel::Recusa, &tt)));
                }
                let _ = ws.send(Message::text(r.to_string())).await;
                let _ = ws.close(None).await;
                return;
            }
            _ => {}
        }
        if !ok_no || defeito != Defeito::Nenhum {
            let _ = ws.close(None).await;
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let (ctx, mut crx) = tokio::sync::oneshot::channel::<()>();
        let aceito = {
            let mut e = self.estado();
            e.aceitas += 1;
            e.saida = Some(tx);
            e.cortar = Some(ctx);
            json!({"v": 0, "tipo": "aceito", "validade_s": e.validade_s, "expira_em": "2099-01-01T00:00:00.000Z", "ultimo_seq": e.ultimo_seq, "epoca": e.epoca})
        };
        if ws.send(Message::text(aceito.to_string())).await.is_err() {
            return;
        }
        let mut desafio_novo = [0u8; 32];
        loop {
            tokio::select! {
                _ = &mut crx => { let _ = ws.close(None).await; break; }
                out = rx.recv() => {
                    let Some(o) = out else { break };
                    if ws.send(Message::text(o)).await.is_err() { break; }
                }
                m = ws.next() => {
                    let Some(Ok(m)) = m else { break };
                    let Message::Text(t) = m else { continue };
                    let v: Value = match serde_json::from_str(t.as_str()) { Ok(v) => v, Err(_) => continue };
                    if v["tipo"] == "renovar" {
                        desafio_novo = identidade::aleatorio().unwrap();
                        let _ = ws.send(Message::text(json!({"v": 0, "tipo": "desafio", "desafio": b64(&desafio_novo)}).to_string())).await;
                        continue;
                    }
                    if v["tipo"] == "prova" {
                        let k = self.estado().chave_no.unwrap();
                        let s: [u8; 64] = de_b64(v["assinatura"].as_str().unwrap_or_default()).try_into().unwrap_or([0; 64]);
                        let tt = Transcricao { exportado_tls: &exportado, nonce_no: &nonce, desafio: &desafio_novo, no: &no, servidor: &servidor, versao: 1, codigo: "" };
                        if identidade::conferir(&k, Papel::No, &tt, &s).is_err() { break; }
                        let val = { let mut e = self.estado(); e.renovacoes += 1; e.validade_s };
                        let _ = ws.send(Message::text(json!({"v": 0, "tipo": "aceito", "validade_s": val}).to_string())).await;
                        continue;
                    }
                    if self.mensagem(&mut ws, v).await { let _ = ws.close(None).await; break; }
                }
            }
        }
        let mut e = self.estado();
        e.saida = None;
    }

    /// Trata uma mensagem do nó; `true` para cortar a conexão.
    async fn mensagem(
        &self,
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        >,
        v: Value,
    ) -> bool {
        match v["tipo"].as_str() {
            Some("evento") => {
                let (confirmar, cortar, seq) = {
                    let mut e = self.estado();
                    let seq = v["seq"].as_u64().unwrap_or(0);
                    e.epoca = v["epoca"].as_str().map(str::to_owned);
                    e.eventos.push(v.clone());
                    let cortar = match e.cortar_apos.as_mut() {
                        Some(n) if *n <= 1 => {
                            e.cortar_apos = None;
                            true
                        }
                        Some(n) => {
                            *n -= 1;
                            false
                        }
                        None => false,
                    };
                    // O servidor falso grava tudo o que recebe; `confirmar` só
                    // controla a mensagem de confirmação.
                    e.ultimo_seq = seq;
                    (e.confirmar, cortar, seq)
                };
                if cortar {
                    return true;
                }
                if confirmar {
                    let _ = ws
                        .send(Message::text(
                            json!({"v": 1, "tipo": "confirmacao", "ate_seq": seq}).to_string(),
                        ))
                        .await;
                }
            }
            Some("recebido") => self
                .estado()
                .recebidos
                .push(v["id"].as_str().unwrap_or_default().into()),
            Some("resposta") => {
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                self.estado().respostas.insert(id, v);
            }
            Some("pedido") => {
                let r = self.pedido(&v);
                let _ = ws.send(Message::text(r.to_string())).await;
            }
            _ => {}
        }
        false
    }

    fn pedido(&self, v: &Value) -> Value {
        let mut e = self.estado();
        e.pedidos.push(v.clone());
        let d = &v["dados"];
        let id = v["id"].clone();
        match v["nome"].as_str() {
            Some("credencial.emitir") => {
                if let Some(msg) = e.recusar_credencial_ferramentas.clone() {
                    return json!({
                        "v": 1,
                        "tipo": "retorno",
                        "id": id,
                        "ok": false,
                        "erro": {
                            "codigo": "ferramentas.credencial_indisponivel",
                            "mensagem": msg,
                            "pode_repetir": true
                        }
                    });
                }
                let valor = format!("cred-{}", b64(&identidade::aleatorio::<24>().unwrap()));
                let cid = format!("c{}", e.creds.len() + 1);
                let validade = e.validade_cred;
                e.creds.push(Cred {
                    valor: valor.clone(),
                    id: cid.clone(),
                    sessao: d["sessao"].as_str().unwrap_or_default().into(),
                    url: d["url"].as_str().unwrap_or_default().into(),
                    ferramentas: d["ferramentas"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default(),
                    expira: Instant::now() + validade,
                    revogada: false,
                });
                let expira =
                    motor::armazenamento::hora_de(time::OffsetDateTime::now_utc() + validade);
                json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {"credencial": valor, "id": cid, "expira_em": expira}})
            }
            Some("credencial.revogar") => {
                let sessao = d["sessao"].as_str().unwrap_or_default().to_owned();
                let ids: Option<Vec<String>> = d["ids"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                });
                for c in e.creds.iter_mut().filter(|c| c.sessao == sessao) {
                    if ids.as_ref().is_none_or(|l| l.contains(&c.id)) {
                        c.revogada = true;
                    }
                }
                json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {}})
            }
            Some("perfil.login_codigo") => {
                let login = d["login"].as_str().unwrap_or_default().to_owned();
                let tent = d["tentativa"].as_u64().unwrap_or(0);
                match e.codigos_login.remove(&(login, tent)) {
                    Some(codigo) => {
                        json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {"codigo": codigo}})
                    }
                    None => {
                        json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": {"codigo": "perfil.login_nao_encontrado", "mensagem": "código indisponível", "pode_repetir": false}})
                    }
                }
            }
            Some("credencial_agente.obter") => {
                let perfil = d["perfil"].as_str().unwrap_or_default();
                if e.recusar_credencial_agente {
                    json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": {"codigo": "perfil.credencial_indisponivel", "mensagem": "recusado pelo servidor", "pode_repetir": true}})
                } else if let Some(seg) = e.chaves_agente.get(perfil).cloned() {
                    json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {"segredo": seg, "id": format!("cofre-{perfil}")}})
                } else {
                    json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": {"codigo": "perfil.credencial_indisponivel", "mensagem": "chave ausente no cofre", "pode_repetir": true}})
                }
            }
            Some("chave.resolver") => {
                let nome = d["nome"].as_str().unwrap_or_default();
                match e.chaves_processo.get(nome).cloned() {
                    Some(valor) => {
                        json!({"v": 1, "tipo": "retorno", "id": id, "ok": true, "resultado": {"nome": nome, "valor": valor}})
                    }
                    None => {
                        json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": {"codigo": "chave.recusada", "mensagem": "item indisponível para processo", "pode_repetir": false}})
                    }
                }
            }
            _ => {
                json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": {"codigo": "contrato.comando_desconhecido", "mensagem": "?", "pode_repetir": false}})
            }
        }
    }

    async fn parear(
        &self,
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        >,
        v: Value,
    ) {
        let (ok, resp) = {
            let mut e = self.estado();
            if v["codigo"] != e.codigo.as_str() {
                (
                    false,
                    json!({"tipo": "recusado", "erro": {"codigo": "pareamento.codigo_invalido", "mensagem": "código inválido"}}),
                )
            } else {
                let pk: [u8; 32] = de_b64(v["chave_publica"].as_str().unwrap_or_default())
                    .try_into()
                    .unwrap_or([0; 32]);
                e.chave_no = Some(pk);
                let ass = e
                    .chave
                    .assinar_bytes(&identidade::bytes_do_pareamento(&pk, &e.codigo));
                e.codigo = "usado".into();
                let end = format!("wss://localhost:{}/contrato", self.porta);
                (
                    true,
                    json!({"tipo": "pareado", "no": e.no, "servidor": e.servidor, "chave_servidor": b64(&e.chave.publica()), "endereco": end, "assinatura": b64(&ass)}),
                )
            }
        };
        let _ = ok;
        let _ = ws.send(Message::text(resp.to_string())).await;
        let _ = ws.close(None).await;
    }

    /// Manda `confirmacao` até o último evento recebido.
    pub fn confirmar_agora(&self) {
        let e = self.estado();
        if let Some(tx) = &e.saida {
            let _ = tx
                .send(json!({"v": 1, "tipo": "confirmacao", "ate_seq": e.ultimo_seq}).to_string());
        }
    }

    pub fn conectado(&self) -> bool {
        self.estado().saida.is_some()
    }

    pub fn cortar(&self) {
        if let Some(c) = self.estado().cortar.take() {
            let _ = c.send(());
        }
    }

    /// Manda um comando e espera a resposta.
    pub async fn comando(&self, nome: &str, chave: Option<&str>, dados: Value) -> Value {
        let id = format!("c-{}", b64(&identidade::aleatorio::<6>().unwrap()));
        let mut msg = json!({"v": 1, "tipo": "comando", "id": id, "nome": nome, "dados": dados});
        if let Some(k) = chave {
            msg["chave"] = json!(k);
        }
        self.estado().comandos_vistos.push(msg.clone());
        let fim = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(tx) = self.estado().saida.clone() {
                let _ = tx.send(msg.to_string());
                break;
            }
            assert!(Instant::now() < fim, "sem conexão para mandar {nome}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        loop {
            if let Some(r) = self.estado().respostas.remove(&id) {
                return r;
            }
            assert!(Instant::now() < fim, "sem resposta para {nome}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub fn eventos(&self) -> Vec<Value> {
        self.estado().eventos.clone()
    }
}

// ---------------------------------------------------------------- servidor de ferramentas falso

#[derive(Clone)]
pub struct FerramentasFalso {
    pub porta: u16,
    pub chamadas: Arc<Mutex<Vec<Value>>>,
    /// Métodos cujo próximo pedido é anotado e fica sem resposta: a conexão cai.
    pub calar: Arc<Mutex<Vec<&'static str>>>,
}

impl FerramentasFalso {
    pub async fn novo(cert: &(PathBuf, PathBuf), srv: ServidorFalso) -> Self {
        let ouvinte = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = ouvinte.local_addr().unwrap().port();
        let chamadas = Arc::new(Mutex::new(Vec::new()));
        let f = FerramentasFalso {
            porta,
            chamadas: chamadas.clone(),
            calar: Arc::default(),
        };
        let calar = f.calar.clone();
        let tls = acceptor(cert);
        let url = f.url();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = ouvinte.accept().await else {
                    break;
                };
                let (tls, srv, ch, url) = (tls.clone(), srv.clone(), chamadas.clone(), url.clone());
                let calar = calar.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = tls.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut b = [0u8; 8192];
                    let (cab, corpo) = loop {
                        let n = s.read(&mut b).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&b[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let cab = String::from_utf8_lossy(&buf[..i]).into_owned();
                            let tam: usize = cab
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            while buf.len() < i + 4 + tam {
                                let n = s.read(&mut b).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&b[..n]);
                            }
                            break (cab, buf[i + 4..].to_vec());
                        }
                    };
                    let token = cab
                        .lines()
                        .find_map(|l| l.strip_prefix("Authorization: Bearer ").map(str::to_owned))
                        .unwrap_or_default();
                    let pedido: Value = serde_json::from_slice(&corpo).unwrap_or_default();
                    let (status, resp) = {
                        let e = srv.estado();
                        let c = e.creds.iter().find(|c| c.valor == token);
                        match c {
                            None => (401, json!({"erro": "credencial desconhecida"})),
                            Some(c) if c.revogada => (401, json!({"erro": "credencial revogada"})),
                            Some(c) if c.expira <= Instant::now() => {
                                (401, json!({"erro": "credencial vencida"}))
                            }
                            Some(c) if c.url != url => (401, json!({"erro": "outra audiência"})),
                            Some(c) => {
                                let nome = pedido["params"]["name"].as_str().unwrap_or_default();
                                if pedido["method"] == "tools/call"
                                    && !c.ferramentas.iter().any(|f| f == nome)
                                {
                                    (403, json!({"erro": "ferramenta fora do escopo"}))
                                } else {
                                    ch.lock()
                                        .unwrap()
                                        .push(json!({"sessao": c.sessao, "pedido": pedido}));
                                    let r = match pedido["method"].as_str() {
                                        Some("initialize") => {
                                            json!({"protocolVersion": "2026-07-28", "capabilities": {"tools": {}}, "serverInfo": {"name": "ferramentas-falso", "version": "0"}})
                                        }
                                        Some("tools/call") => {
                                            json!({"content": [{"type": "text", "text": format!("eco de {nome}")}]})
                                        }
                                        _ => json!({}),
                                    };
                                    if pedido.get("id").is_some() {
                                        (
                                            200,
                                            json!({"jsonrpc": "2.0", "id": pedido["id"], "result": r}),
                                        )
                                    } else {
                                        (202, Value::Null)
                                    }
                                }
                            }
                        }
                    };
                    // Ferramenta lenta: a chamada já está anotada, falta a resposta.
                    if let Some(ms) = pedido["params"]["arguments"]["esperar_ms"].as_u64() {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    let corpo = if resp.is_null() {
                        String::new()
                    } else {
                        resp.to_string()
                    };
                    let r = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nMcp-Session-Id: sessao-mcp-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    );
                    {
                        let mut calar = calar.lock().unwrap();
                        if let Some(i) = calar.iter().position(|m| pedido["method"] == *m) {
                            calar.remove(i);
                            return;
                        }
                    }
                    let _ = s.write_all(r.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        f
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}/mcp", self.porta)
    }
}

/// Faz uma chamada direta ao servidor de ferramentas com uma credencial
/// (para conferir que ele recusa depois de revogada). Devolve o status.
pub async fn chamada_direta(ca: &Path, url: &str, cred: &str) -> u16 {
    // SAFETY: os testes rodam um de cada vez (trava global).
    unsafe { std::env::set_var("SSL_CERT_FILE", ca) };
    let corpo = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "eco", "arguments": {}}}).to_string();
    let r = motor::http::post(
        url,
        &[
            ("Authorization".into(), format!("Bearer {cred}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        corpo.as_bytes(),
    )
    .await;
    r.map(|r| r.status).unwrap_or(0)
}

// ---------------------------------------------------------------- ambiente

pub struct Ambiente {
    pub dir: PathBuf,
    pub home: PathBuf,
    pub config: PathBuf,
    pub dados: PathBuf,
    pub execucao: PathBuf,
    pub projeto: PathBuf,
    pub registro_agente: PathBuf,
    pub roteiro: PathBuf,
    pub log_motor: PathBuf,
    pub aut: Autoridade,
    pub srv: ServidorFalso,
    pub chave_api: String,
    /// Pastas postas na frente do PATH do motor (adaptador instalado no
    /// prefixo do usuário, testes com o agente de verdade).
    pub path_antes: Option<String>,
    /// Variáveis a mais no ambiente do motor (sem segredo).
    pub env_extra: Vec<(String, String)>,
    motor: Option<tokio::process::Child>,
    contador: u64,
    _trava: MutexGuard<'static, ()>,
}

pub const ROTEIRO_PADRAO: &str = r#"
[[passo]]
quando = "lento"
acoes = [ { tipo = "texto", pedacos = 3 }, { tipo = "esperar", ms = 1500 }, { tipo = "texto", pedacos = 1 } ]
"#;

pub const POLITICA_PADRAO: &str = r#"
agentes_permitidos = ["falso"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 4
"#;

pub const CONFIG_PADRAO: &str = r#"
prazo_permissao_s = 30
prazo_parada_apos_cancelar_s = 1
reconexao_inicial_s = 0.2
reconexao_teto_s = 2
sinal_de_vida_s = 3600
anfitriao_persistente = false
"#;

fn privado(p: &Path, t: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

impl Ambiente {
    #[allow(clippy::await_holding_lock)]
    pub async fn novo(nome: &str) -> Self {
        let trava = trava_global();
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("aceite-{nome}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let aut = autoridade(&dir.join("tls"));
        let srv = ServidorFalso::novo(&aut).await;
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
        let projeto = dir.join("projeto");
        std::fs::create_dir_all(&projeto).unwrap();
        // Chave falsa de forma realista e aleatória por execução (teste 11).
        let chave_api = format!("sk-falsa-{}", b64(&identidade::aleatorio::<18>().unwrap()));
        let a = Ambiente {
            registro_agente: dir.join("agente.jsonl"),
            roteiro: dir.join("roteiro.toml"),
            log_motor: dir.join("motor.log"),
            dir,
            home,
            config,
            dados,
            execucao,
            projeto,
            aut,
            srv,
            chave_api,
            path_antes: None,
            env_extra: Vec::new(),
            motor: None,
            contador: 0,
            _trava: trava,
        };
        a.politica(&format!(
            "pastas_permitidas = [{:?}]\n{POLITICA_PADRAO}",
            a.projeto.display().to_string()
        ));
        // Modo anfitrião (padrão de produção) em vez do direto, para rodar a mesma
        // bateria nos dois modos: `MOTOR_TESTE_ANFITRIAO=1 cargo test ...`.
        let anfitriao = std::env::var_os("MOTOR_TESTE_ANFITRIAO").is_some_and(|v| v == "1");
        a.config_local(&if anfitriao {
            CONFIG_PADRAO.replace("anfitriao_persistente = false\n", "")
        } else {
            CONFIG_PADRAO.to_owned()
        });
        a.roteiro(ROTEIRO_PADRAO);
        a.tabela_local();
        let r = a.rodar(
            &["perfil", "criar", "teste", "--agente", "falso"],
            Some(&a.chave_api),
        );
        assert!(
            r.status.success(),
            "perfil: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        let codigo = a.srv.estado().codigo.clone();
        let r = a.rodar(&["parear", &a.srv.endereco(), &codigo], None);
        assert!(
            r.status.success(),
            "parear: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        a
    }

    pub fn arquivo_politica(&self) -> PathBuf {
        self.config.join("motor/politica.toml")
    }

    pub fn politica(&self, t: &str) {
        privado(&self.arquivo_politica(), t);
    }

    pub fn config_local(&self, t: &str) {
        privado(&self.config.join("motor/config.toml"), t);
    }

    pub fn roteiro(&self, t: &str) {
        std::fs::write(&self.roteiro, t).unwrap();
    }

    fn tabela_local(&self) {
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
            exe = agente_falso().display().to_string(),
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
            .env(
                "PATH",
                match &self.path_antes {
                    Some(p) => format!("{p}:{}", std::env::var("PATH").unwrap_or_default()),
                    None => std::env::var("PATH").unwrap_or_default(),
                },
            )
            .env("USER", "teste");
        for (k, v) in &self.env_extra {
            c.env(k, v);
        }
    }

    pub fn rodar(&self, args: &[&str], entrada: Option<&str>) -> std::process::Output {
        use std::io::Write;
        let mut c = Command::new(MOTOR);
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

    /// Sobe `motor executar` e espera a conexão.
    pub async fn subir(&mut self) {
        self.subir_com_binario(Path::new(MOTOR), Duration::from_secs(20))
            .await;
    }

    /// Sobe um executável `motor` específico com prazo configurável até conectar.
    pub async fn subir_com_binario(&mut self, bin: &Path, prazo: Duration) {
        let mut c = Command::new(bin);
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
        self.esperar(prazo, "conexão do motor", || self.srv.conectado())
            .await;
    }

    /// Sobe `motor executar` sem esperar conexão (servidor com defeito).
    pub async fn subir_sem_esperar(&mut self) {
        let mut c = Command::new(MOTOR);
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
    }

    /// SIGKILL no motor (sem aviso).
    pub async fn matar_motor(&mut self) {
        if let Some(mut m) = self.motor.take() {
            let _ = m.start_kill();
            let _ = m.wait().await;
        }
        let fim = Instant::now() + Duration::from_secs(5);
        while self.srv.conectado() && Instant::now() < fim {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.srv.estado().saida = None;
    }

    /// SIGTERM gracioso no motor (simula `systemctl --user restart motor.service`).
    pub async fn parar_motor_gracioso(&mut self) {
        let _ = self
            .parar_motor_gracioso_com_prazo(Duration::from_secs(10))
            .await;
    }

    /// SIGTERM gracioso no motor com prazo explícito; devolve `(duracao, saiu_limpo)`.
    pub async fn parar_motor_gracioso_com_prazo(&mut self, prazo: Duration) -> (Duration, bool) {
        let t0 = Instant::now();
        let mut saiu_limpo = false;
        if let Some(mut m) = self.motor.take() {
            if let Some(pid) = m.id() {
                // SAFETY: SIGTERM no processo `motor` iniciado por este teste.
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
            }
            if let Ok(Ok(st)) = tokio::time::timeout(prazo, m.wait()).await {
                saiu_limpo = st.success();
            } else {
                let _ = m.start_kill();
                let _ = m.wait().await;
            }
        }
        let dur = t0.elapsed();
        let fim = Instant::now() + Duration::from_secs(5);
        while self.srv.conectado() && Instant::now() < fim {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.srv.estado().saida = None;
        (dur, saiu_limpo)
    }

    pub fn pastas(&self) -> motor::caminhos::Pastas {
        motor::caminhos::Pastas {
            config: self.config.join("motor"),
            dados: self.dados.join("motor"),
            execucao: self.execucao.join("motor"),
        }
    }

    pub fn descritor_anfitriao(
        &self,
        sessao: &str,
    ) -> Option<motor::anfitriao::DescritorAnfitriao> {
        motor::anfitriao::ler_descritor(&self.pastas(), sessao)
            .ok()
            .flatten()
    }

    /// Simula queda abrupta do anfitrião (SIGKILL no anfitrião e no agente),
    /// deixando o descritor em disco para testar a recuperação `M-58`.
    pub fn matar_anfitriao(&self, sessao: &str) {
        if let Some(desc) = self.descritor_anfitriao(sessao) {
            if motor::processo::e_da_sessao(desc.pid_agente, sessao) {
                motor::processo::matar_arvore(desc.pid_agente);
            }
            if motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, sessao) {
                motor::processo::matar_arvore(desc.pid_anfitriao);
            }
        }
    }

    pub fn pid_motor(&self) -> Option<u32> {
        self.motor.as_ref().and_then(|m| m.id())
    }

    pub async fn esperar(&self, prazo: Duration, oque: &str, f: impl Fn() -> bool) {
        let fim = Instant::now() + prazo;
        while !f() {
            assert!(
                Instant::now() < fim,
                "tempo esgotado esperando {oque}\n--- log do motor ---\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log_motor).unwrap_or_default()
    }

    pub fn chave(&mut self) -> String {
        self.contador += 1;
        format!(
            "chave-teste-{:08}-{}",
            self.contador,
            b64(&identidade::aleatorio::<6>().unwrap())
        )
    }

    /// Comando que muda estado, com chave nova.
    pub async fn cmd(&mut self, nome: &str, dados: Value) -> Value {
        let k = self.chave();
        self.srv.comando(nome, Some(&k), dados).await
    }

    /// Comando que só lê.
    pub async fn ler(&self, nome: &str, dados: Value) -> Value {
        self.srv.comando(nome, None, dados).await
    }

    pub async fn abrir(&mut self, extra: Value) -> String {
        let mut d = json!({"agente": "falso", "perfil": "teste", "pasta": self.projeto, "modo": {"classe": "pergunta_sempre"}});
        if let Value::Object(o) = extra {
            for (k, v) in o {
                d[k] = v;
            }
        }
        let r = self.cmd("sessao.abrir", d).await;
        assert_eq!(r["ok"], true, "sessao.abrir falhou: {r}\n{}", self.log());
        r["resultado"]["sessao"].as_str().unwrap().to_owned()
    }

    pub async fn enviar(&mut self, sessao: &str, texto: &str) -> Value {
        let r = self
            .cmd(
                "sessao.enviar",
                json!({"sessao": sessao, "texto": texto, "origem": "pessoa"}),
            )
            .await;
        assert_eq!(r["ok"], true, "sessao.enviar falhou: {r}");
        r["resultado"].clone()
    }

    pub fn eventos(&self) -> Vec<Value> {
        self.srv.eventos()
    }

    pub fn eventos_de(&self, sessao: &str) -> Vec<Value> {
        self.eventos()
            .into_iter()
            .filter(|e| e["sessao"] == sessao)
            .collect()
    }

    /// Espera um evento que satisfaça `f` e o devolve.
    pub async fn evento(&self, prazo: Duration, oque: &str, f: impl Fn(&Value) -> bool) -> Value {
        let fim = Instant::now() + prazo;
        loop {
            if let Some(e) = self.eventos().into_iter().find(|e| f(e)) {
                return e;
            }
            assert!(
                Instant::now() < fim,
                "tempo esgotado esperando evento: {oque}\n--- log do motor ---\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn fim_de_turno(&self, sessao: &str, turno: &str) -> Value {
        self.evento(Duration::from_secs(20), "turno.fim", |e| {
            e["nome"] == "turno.fim" && e["sessao"] == sessao && e["turno"] == turno
        })
        .await
    }

    pub fn registro_agente(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.registro_agente)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Mensagens que o agente falso recebeu com o método dado.
    pub fn agente_recebeu(&self, metodo: &str) -> Vec<Value> {
        self.registro_agente()
            .into_iter()
            .filter(|r| r["tipo"] == "recebido" && r["dados"]["method"] == metodo)
            .map(|r| r["dados"].clone())
            .collect()
    }

    /// Confere que a sequência que o servidor recebeu começa em 1 (ou no
    /// primeiro), sem repetido e sem buraco (M-30, M-32).
    pub fn sequencia_sem_buraco(&self) {
        let ev = self.eventos();
        for w in ev.windows(2) {
            let (a, b) = (w[0]["seq"].as_u64().unwrap(), w[1]["seq"].as_u64().unwrap());
            assert_eq!(b, a + 1, "sequência com repetido ou buraco: {a} -> {b}");
        }
        if let Some(p) = ev.first() {
            assert_eq!(p["seq"], 1, "sequência não começa em 1");
        }
    }
}

impl Drop for Ambiente {
    fn drop(&mut self) {
        if let Some(m) = self.motor.as_mut() {
            let _ = m.start_kill();
        }
        // Anfitriões destacados remanescentes deste teste.
        let pastas = self.pastas();
        if let Ok(dir) = std::fs::read_dir(pastas.anfitrioes()) {
            for ent in dir.flatten() {
                if let Ok(txt) = std::fs::read_to_string(ent.path())
                    && let Ok(desc) =
                        serde_json::from_str::<motor::anfitriao::DescritorAnfitriao>(&txt)
                {
                    motor::anfitriao::encerrar_por_descritor(&pastas, &desc);
                }
            }
        }
        // Agentes que sobraram (a marca MOTOR_SESSAO fica no ambiente deles).
        let reg = self.registro_agente();
        for r in reg.iter().filter(|r| r["tipo"] == "inicio") {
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
