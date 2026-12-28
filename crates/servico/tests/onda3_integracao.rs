//! Suíte de integração da Onda 3 (`Trilha 3C`):
//! - Navegador Interno (`/api/v1/areas/{area}/navegador/*`): auth, `X-Nucleo-Acao: 1`,
//!   isolamento `S-23`, guarda anti-SSRF `R12`/`D6`, `modo == observar` bloqueando entrada,
//!   tradução de eventos, zero CDP cru (`PS-N1`), SSE de frames + derrubada imediata em `sair`
//!   (`C-13`), captura salva com `openat2` e upload confinado (`PS-A3`/`PS-A6`/`PS-N4`).
//! - Terminal PTY (`/api/v1/areas/{area}/terminal/*`): criar, listar, escrever `stdin`, ler SSE
//!   e replay `Last-Event-ID`, redimensionar, sinal, `X-Nucleo-Acao: 1`, limite `8` por pessoa,
//!   confinamento de `cwd` à raiz da área e limpeza do grupo de processos.
//! - Apps no Palco & Ponte (`/api/v1/apps*`, `/api/v1/conversas/rascunhos/{id}/abrir`):
//!   listagem com `so_apps` default-deny, fixados com idempotência, bilhete de uso único,
//!   consumo CAS atômico de rascunho com `404` uniforme sem oráculo, detecção `M-73`,
//!   rate-limit `30/h`, `/api/v1/apps/telas` (TTL `30 min`, corte `120`/`140`), CSP `frame-src`
//!   em lista fechada sem `COEP`, rotas SPA da Onda 3 e capacidades em `/api/v1/sessao-web/atual`.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nucleo_navegadores::c7::ErroC7;
use nucleo_navegadores::cdp_pipe::{
    ConfigMotorCdp, ControleProcessoChrome, GerenciadorCdpPipe, LancadorChromePipe, ParPipeCdp,
    PedidoLancamentoChrome, ProcessoChromePipe,
};
use nucleo_navegadores::cliente_unico::{
    ERRO_AUTENTICACAO_UDS, ERRO_CLIENTE_TOMADO, SegredoClienteUds,
};
use nucleo_navegadores::daemon::{
    ClienteDaemonNavegador, ConfigDaemonNavegador, ServidorDaemonNavegador,
};
use nucleo_redesenho::computadores::{PedidoCriarSite, SessaoChamadorComp};
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    CorpoContextoTelaPonte, CorpoRascunhoPonte, LimitadorJanelaLru, registrar_contexto_tela,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, ManifestoApp, PapelBaseApp, RecursosApp, SaudeApp,
    TipoTransporteApp, TransporteApp, VisibilidadeAreas,
};
use nucleo_subir::c4::repositorio::{
    EntradaAppHospedado, EntradaConsumirBilhete, EntradaHospedagemConfig,
    EntradaIniciarPublicacaoApp,
};
use serde_json::{Value, json};
use servico::banco::{self, CONTAS};
use servico::config::{
    AppsConfig, AreaConfig, Config, Limites, NavegadorConfig, Papel, TerminalConfig, TipoAtor,
    Token,
};
use servico::nucleo::estado::{
    ConfigNucleoDominio, NucleoDominio, perfil_daemon_do_site, sha256_hex,
};
use servico::ouvinte::Ouvinte;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, sessao_web};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const ORIGEM_PORTAL: &str = "https://portal.exemplo.invalid";
const ORIGEM_APP_ACHADOS: &str = "https://achados.apps.exemplo-apps.invalid";
const DOMINIO_APPS: &str = "apps.exemplo-apps.invalid";
const TOK_ANA: &str = "tok-o3-ana-0123456789abcdef";
const TOK_ADM: &str = "tok-o3-adm-0123456789abcdef";
const TOK_BOB: &str = "tok-o3-bob-0123456789abcdef";
const TOK_SO_APPS: &str = "tok-o3-soapps-0123456789abcdef";
const TOK_SVC: &str = "tok-o3-svc-0123456789abcdef";
const SENHA_ANA: &str = "cavalo-correto-bateria-onda3";
const SEGREDO_APP_ENC: &str = "v2:segredo-hmac-app-teste-onda3-0123456789abcdef";

// ------------------------------------------------------------ HTTP e SSE auxiliares

#[derive(Debug)]
struct Resp {
    status: u16,
    cab: HashMap<String, Vec<String>>,
    corpo: Vec<u8>,
}

impl Resp {
    fn h(&self, k: &str) -> Option<&str> {
        self.cab
            .get(&k.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }

    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
        r = &r[i + 2..];
        if n == 0 || r.len() < n {
            break;
        }
        out.extend_from_slice(&r[..n]);
        r = &r[n..];
        r = r.strip_prefix(b"\r\n").unwrap_or(r);
    }
    out
}

async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let corpo = corpo.unwrap_or_default();
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    if !corpo.is_empty() || matches!(metodo, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", corpo.len()));
    }
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);

    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let corpo = if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp {
        status,
        cab: cabs,
        corpo,
    }
}

struct SseCliente {
    status: u16,
    leitor: BufReader<TcpStream>,
    chunked: bool,
    buf_linhas: Vec<String>,
}

#[derive(Debug, Clone)]
struct EventoSse {
    id: Option<String>,
    evento: String,
    dados: String,
}

impl SseCliente {
    async fn abrir(porta: u16, caminho: &str, cab: &[(&str, String)]) -> Self {
        let mut req = format!(
            "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAccept: text/event-stream\r\n"
        );
        for (k, v) in cab {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut leitor = BufReader::new(s);
        let mut primeira = String::new();
        leitor.read_line(&mut primeira).await.unwrap();
        let status = primeira
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let mut chunked = false;
        loop {
            let mut l = String::new();
            leitor.read_line(&mut l).await.unwrap();
            if l == "\r\n" || l == "\n" || l.is_empty() {
                break;
            }
            if l.to_ascii_lowercase().starts_with("transfer-encoding:")
                && l.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
        Self {
            status,
            leitor,
            chunked,
            buf_linhas: Vec::new(),
        }
    }

    async fn ler_linha_sse(&mut self, prazo: Duration) -> Result<Option<String>, bool> {
        if !self.buf_linhas.is_empty() {
            return Ok(Some(self.buf_linhas.remove(0)));
        }
        if !self.chunked {
            let mut l = String::new();
            return match tokio::time::timeout(prazo, self.leitor.read_line(&mut l)).await {
                Ok(Ok(0)) => Ok(None),
                Ok(Ok(_)) => Ok(Some(l)),
                Ok(Err(_)) => Ok(None),
                Err(_) => Err(false),
            };
        }
        let mut cab_tam = String::new();
        match tokio::time::timeout(prazo, self.leitor.read_line(&mut cab_tam)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Ok(None),
            Err(_) => return Err(false),
        }
        let tam = usize::from_str_radix(cab_tam.trim(), 16).unwrap_or(0);
        if tam == 0 {
            return Ok(None);
        }
        let mut dados = vec![0u8; tam];
        match tokio::time::timeout(prazo, self.leitor.read_exact(&mut dados)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Ok(None),
            Err(_) => return Err(false),
        }
        let mut crlf = [0u8; 2];
        let _ = tokio::time::timeout(prazo, self.leitor.read_exact(&mut crlf)).await;
        let texto = String::from_utf8_lossy(&dados).into_owned();
        let mut pedacos: Vec<String> = texto.split_inclusive('\n').map(str::to_owned).collect();
        if pedacos.is_empty() {
            return Ok(Some(String::new()));
        }
        let primeira = pedacos.remove(0);
        self.buf_linhas.extend(pedacos);
        Ok(Some(primeira))
    }

    /// Retorna `Ok(EventoSse)`, `Err(true)` em EOF (stream fechou), `Err(false)` em timeout.
    async fn proximo(&mut self, prazo: Duration) -> Result<EventoSse, bool> {
        let inicio = Instant::now();
        let mut id: Option<String> = None;
        let mut evento = String::new();
        let mut dados = String::new();
        loop {
            let resta = prazo.saturating_sub(inicio.elapsed());
            if resta.is_zero() {
                return Err(false);
            }
            let linha = match self.ler_linha_sse(resta).await? {
                Some(l) => l,
                None => return Err(true),
            };
            let limpa = linha.trim_end_matches(['\r', '\n']);
            if limpa.is_empty() {
                if !evento.is_empty() || !dados.is_empty() {
                    return Ok(EventoSse { id, evento, dados });
                }
                continue;
            }
            if limpa.starts_with(':') {
                continue;
            }
            if let Some(v) = limpa.strip_prefix("id:") {
                id = Some(v.trim().to_owned());
            } else if let Some(v) = limpa.strip_prefix("event:") {
                evento = v.trim().to_owned();
            } else if let Some(v) = limpa.strip_prefix("data:") {
                if !dados.is_empty() {
                    dados.push('\n');
                }
                dados.push_str(v.trim_start());
            }
        }
    }
}

fn h_bearer(tok: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {tok}"))
}

fn h_origem(orig: &str) -> (&'static str, String) {
    ("Origin", orig.to_owned())
}

fn h_acao() -> (&'static str, String) {
    ("X-Nucleo-Acao", "1".to_owned())
}

fn h_cookie(c: &str) -> (&'static str, String) {
    ("Cookie", c.to_owned())
}

// ------------------------------------------------------------ mock Chrome CDP pipe (3B)

struct ControleProcessoFalso {
    pid: u32,
    encerrado: Arc<AtomicBool>,
}

impl ControleProcessoChrome for ControleProcessoFalso {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn encerrar<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            self.encerrado.store(true, Ordering::SeqCst);
            Ok(())
        })
    }
}

type EscritorPipe = Arc<Mutex<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>>;

struct InstanciaChromeTeste {
    escrita_eventos: EscritorPipe,
    session_id_ultima: Arc<Mutex<Option<String>>>,
}

impl InstanciaChromeTeste {
    async fn emitir_quadro(&self, dados_b64: &str) {
        let sid = self.session_id_ultima.lock().await.clone();
        let mut msg = json!({
            "method": "Page.screencastFrame",
            "params": {
                "data": dados_b64,
                "sessionId": 1,
                "metadata": {
                    "deviceWidth": 1280,
                    "deviceHeight": 800,
                    "timestamp": 1733240000.0
                }
            }
        });
        if let Some(s) = sid
            && let Some(o) = msg.as_object_mut()
        {
            o.insert("sessionId".to_owned(), Value::String(s));
        }
        let mut bytes = serde_json::to_vec(&msg).unwrap();
        bytes.push(0);
        let mut w = self.escrita_eventos.lock().await;
        let _ = w.write_all(&bytes).await;
        let _ = w.flush().await;
    }
}

struct LancadorChromeFalso {
    instancias: Arc<Mutex<Vec<Arc<InstanciaChromeTeste>>>>,
    prox_pid: AtomicU64,
}

impl LancadorChromeFalso {
    fn novo() -> Arc<Self> {
        Arc::new(Self {
            instancias: Arc::new(Mutex::new(Vec::new())),
            prox_pid: AtomicU64::new(50_000),
        })
    }

    async fn ultima(&self) -> Option<Arc<InstanciaChromeTeste>> {
        self.instancias.lock().await.last().cloned()
    }
}

impl LancadorChromePipe for LancadorChromeFalso {
    fn lancar<'a>(
        &'a self,
        pedido: PedidoLancamentoChrome,
    ) -> Pin<Box<dyn Future<Output = Result<ProcessoChromePipe, ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            let (lado_motor, lado_chrome) = ParPipeCdp::par_duplex(2 * 1024 * 1024);
            let encerrado = Arc::new(AtomicBool::new(false));
            let escrita_chrome: EscritorPipe = Arc::new(Mutex::new(lado_chrome.escrita));
            let session_ultima = Arc::new(Mutex::new(None::<String>));

            let escrita_loop = Arc::clone(&escrita_chrome);
            let session_loop = Arc::clone(&session_ultima);
            let mut leitura_chrome = lado_chrome.leitura;

            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(8192);
                let mut chunk = [0u8; 8192];
                let mut prox_target = 1u64;
                let mut prox_session = 1u64;
                let mut prox_ctx = 1u64;
                let mut historico: Vec<(i64, String)> =
                    vec![(1, "https://app.exemplo.com.br/".to_owned())];
                let mut indice_hist = 0usize;

                loop {
                    match leitura_chrome.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let fatia = &chunk[..n];
                            let mut inicio = 0usize;
                            for (idx, &b) in fatia.iter().enumerate() {
                                if b == 0 {
                                    buf.extend_from_slice(&fatia[inicio..idx]);
                                    if !buf.is_empty()
                                        && let Ok(req) = serde_json::from_slice::<Value>(&buf)
                                    {
                                        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                                        let method = req
                                            .get("method")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_owned();
                                        let session_id = req
                                            .get("sessionId")
                                            .and_then(Value::as_str)
                                            .map(str::to_owned);
                                        let params =
                                            req.get("params").cloned().unwrap_or_else(|| json!({}));

                                        let result = match method.as_str() {
                                            "Target.createBrowserContext" => {
                                                let c = format!("ctx-{prox_ctx}");
                                                prox_ctx += 1;
                                                json!({ "browserContextId": c })
                                            }
                                            "Target.createTarget" => {
                                                let t = format!("tgt-{prox_target}");
                                                prox_target += 1;
                                                json!({ "targetId": t })
                                            }
                                            "Target.attachToTarget" => {
                                                let s = format!("sid-{prox_session}");
                                                prox_session += 1;
                                                *session_loop.lock().await = Some(s.clone());
                                                json!({ "sessionId": s })
                                            }
                                            "Page.navigate" => {
                                                if let Some(u) =
                                                    params.get("url").and_then(Value::as_str)
                                                {
                                                    let nid = (historico.len() as i64) + 1;
                                                    historico.push((nid, u.to_owned()));
                                                    indice_hist = historico.len() - 1;
                                                }
                                                json!({ "frameId": "frame-main" })
                                            }
                                            "Page.getNavigationHistory" => {
                                                let entries: Vec<Value> = historico
                                                    .iter()
                                                    .map(|(eid, u)| {
                                                        json!({
                                                            "id": eid,
                                                            "url": u,
                                                            "title": "Pagina Teste"
                                                        })
                                                    })
                                                    .collect();
                                                json!({
                                                    "currentIndex": indice_hist,
                                                    "entries": entries,
                                                })
                                            }
                                            "Page.navigateToHistoryEntry" => {
                                                if let Some(eid) =
                                                    params.get("entryId").and_then(Value::as_i64)
                                                    && let Some(pos) = historico
                                                        .iter()
                                                        .position(|(h, _)| *h == eid)
                                                {
                                                    indice_hist = pos;
                                                }
                                                json!({})
                                            }
                                            "Page.getFrameTree" => json!({
                                                "frameTree": {
                                                    "frame": {
                                                        "id": "frame-main",
                                                        "url": "https://app.exemplo.com.br/"
                                                    }
                                                }
                                            }),
                                            "Page.createIsolatedWorld" => json!({
                                                "executionContextId": 777
                                            }),
                                            "Runtime.evaluate" => json!({
                                                "result": {
                                                    "type": "string",
                                                    "value": "selecao-isolada-onda3"
                                                }
                                            }),
                                            "Page.captureScreenshot" => json!({
                                                "data": STANDARD.encode(b"\x89PNG\r\n\x1a\nFAKEPNG")
                                            }),
                                            _ => json!({}),
                                        };

                                        let mut resp = json!({
                                            "id": id,
                                            "result": result,
                                        });
                                        if let Some(sid) = session_id
                                            && let Some(m) = resp.as_object_mut()
                                        {
                                            m.insert("sessionId".to_owned(), Value::String(sid));
                                        }
                                        let mut out = serde_json::to_vec(&resp).unwrap();
                                        out.push(0);
                                        let mut w = escrita_loop.lock().await;
                                        if w.write_all(&out).await.is_err()
                                            || w.flush().await.is_err()
                                        {
                                            return;
                                        }
                                    }
                                    buf.clear();
                                    inicio = idx + 1;
                                }
                            }
                            if inicio < fatia.len() {
                                buf.extend_from_slice(&fatia[inicio..]);
                            }
                        }
                    }
                }
            });

            let inst = Arc::new(InstanciaChromeTeste {
                escrita_eventos: escrita_chrome,
                session_id_ultima: session_ultima,
            });
            self.instancias.lock().await.push(inst);

            let pid =
                u32::try_from(self.prox_pid.fetch_add(1, Ordering::Relaxed)).unwrap_or(50_000);
            Ok(ProcessoChromePipe {
                pipe: lado_motor,
                controle: Box::new(ControleProcessoFalso { pid, encerrado }),
                flags_aplicadas: pedido.flags,
            })
        })
    }
}

// ------------------------------------------------------------ ambiente de integração

struct AmbienteOnda3 {
    _tmp: tempfile::TempDir,
    porta: u16,
    _srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    raiz_trabalho: PathBuf,
    daemon: Option<ServidorDaemonNavegador>,
    lancador: Option<Arc<LancadorChromeFalso>>,
}

fn token_cfg(tok: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(tok)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

async fn subir_ambiente(com_daemon: bool) -> AmbienteOnda3 {
    subir_ambiente_com(com_daemon, |_| {}).await
}

/// Um ambiente abre por vez (mesmo arranjo do `i2_comum` e do): `Srv::novo` e
/// `abrir_com_bancos` migram os bancos com o prazo padrão do pool do sqlx (30 s).
static ABRINDO: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

/// Igual a [`subir_ambiente`], com um ajuste da `Config` antes de subir o servidor.
async fn subir_ambiente_com(com_daemon: bool, ajuste: impl FnOnce(&mut Config)) -> AmbienteOnda3 {
    let abrindo = ABRINDO
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pasta_srv = dir.join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();

    let raiz_areas = dir.join("areas");
    let raiz_trabalho = raiz_areas.join("trabalho");
    std::fs::create_dir_all(raiz_trabalho.join("docs")).unwrap();
    std::fs::create_dir_all(raiz_trabalho.join("prints")).unwrap();
    std::fs::create_dir_all(raiz_trabalho.join(".git")).unwrap();
    std::fs::write(raiz_trabalho.join("docs/ok.txt"), "conteudo-seguro-area").unwrap();
    std::fs::write(raiz_trabalho.join(".env"), "SEGREDO=nao_vazar").unwrap();
    std::fs::write(raiz_trabalho.join(".git/config"), "[core]\n").unwrap();
    let _ = symlink("/etc/hostname", raiz_trabalho.join("docs/link-fora.txt"));

    let raiz_areas = std::fs::canonicalize(&raiz_areas).unwrap();
    let raiz_trabalho = raiz_areas.join("trabalho");

    // O daemon sobe depois do `ajuste` (abaixo), para seguir `navegador.cliente_unico`.
    let socket_daemon = com_daemon.then(|| dir.join("nav-daemon.sock"));

    let mut cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            token_cfg(TOK_ANA, "ana", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_ADM, "adm", Papel::Administrador, TipoAtor::Pessoa),
            token_cfg(TOK_BOB, "bob", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_SO_APPS, "soapps", Papel::Usuario, TipoAtor::Pessoa),
            token_cfg(TOK_SVC, "robo", Papel::Usuario, TipoAtor::Servico),
        ],
        origens_permitidas: vec![ORIGEM_PORTAL.to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        raiz_areas: Some(raiz_areas.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: raiz_trabalho.clone(),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["ana".to_owned(), "adm".to_owned(), "bob".to_owned()],
        }],
        navegador: NavegadorConfig {
            habilitado: Some(com_daemon),
            socket_daemon: socket_daemon.clone(),
            teto_abas: 8,
            teto_perfis: 2,
            ocioso_min: 15,
            pasta_uploads_tmp: Some(dir.join("nav-uploads")),
            uploads_grupo: None,
            cliente_unico: false,
        },
        terminal: TerminalConfig {
            habilitado: true,
            shell: Some(PathBuf::from("/bin/sh")),
            teto_sessoes_pessoa: 8,
            ocioso_s: 1_800,
            max_entrada_bytes: 16_384,
            // A2: o padrão é `true`; estes testes abrem terminal com membro não-admin (Ana),
            // então desligam a exigência de propósito. O padrão é provado em
            // `onda3_terminal_padrao_so_admin_abre`.
            exigir_admin: false,
        },
        apps: AppsConfig {
            habilitado: Some(true),
            dominio_portal: Some("portal.exemplo.invalid".to_owned()),
            dominio_apps: Some(DOMINIO_APPS.to_owned()),
        },
        origens_apps_permitidas: vec![ORIGEM_APP_ACHADOS.to_owned()],
        pasta_ativos: None,
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    ajuste(&mut cfg);

    let (daemon, lancador) = if let Some(sock) = socket_daemon.clone() {
        let pasta_perfis = dir.join("nav-perfis");
        std::fs::create_dir_all(&pasta_perfis).unwrap();
        let lanc = LancadorChromeFalso::novo();
        let cfg_motor = ConfigMotorCdp::padrao(pasta_perfis);
        let ger =
            GerenciadorCdpPipe::novo(cfg_motor, Arc::clone(&lanc) as Arc<dyn LancadorChromePipe>);
        let srv_daemon = ServidorDaemonNavegador::iniciar(
            ConfigDaemonNavegador::novo(sock).com_cliente_unico(cfg.navegador.cliente_unico),
            ger,
        )
        .await
        .expect("subir daemon UDS de teste");
        (Some(srv_daemon), Some(lanc))
    } else {
        (None, None)
    };

    let srv = Srv::novo(cfg).expect("criar Srv");

    // Cria conta web real para Ana (para testar cookie + sair derrubando SSE)
    let hash_ana = sessao_web::derivar(SENHA_ANA).expect("derivar senha");
    srv.banco
        .transacao(|tx| {
            banco::gravar(
                tx,
                CONTAS,
                "ana",
                &json!({
                    "pessoa": "ana",
                    "email": "ana@exemplo.invalid",
                    "nome": "Ana",
                    "papel": "usuario",
                    "estado": "ativa",
                    "senha_hash": hash_ana,
                    "versao_seguranca": 1,
                    "atualizada_em": "2026-12-03T00:00:00.000Z"
                }),
            )
        })
        .expect("gravar conta web ana");

    // Garante contas `adm`, `bob` e `soapps` em `auth_contas` com escopos distintos.
    let pool = srv.banco.pool_nucleo();
    let agora = servico::util::agora_unix();
    for (p, email, nome, papel, escopo) in [
        (
            "adm",
            "adm@exemplo.invalid",
            "Adm",
            "administrador",
            "completo",
        ),
        ("bob", "bob@exemplo.invalid", "Bob", "usuario", "completo"),
        (
            "soapps",
            "soapps@exemplo.invalid",
            "SoApps",
            "usuario",
            "so_apps",
        ),
    ] {
        sqlx::query(
            "INSERT OR IGNORE INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'ativa', 'local', ?6, ?7, ?7)",
        )
        .bind(p)
        .bind(email)
        .bind(nome)
        .bind(papel)
        .bind(escopo)
        .bind(&hash_ana)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }

    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let pessoas: Vec<String> = vec!["adm".into(), "ana".into(), "bob".into()];
    let nucleo =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &seeds, &pessoas)
            .await
            .expect("abrir NucleoDominio");
    drop(abrindo);

    // Rebaixa `bob` para `somente_leitura` na área `trabalho` para testar bloqueio no terminal.
    sqlx::query("UPDATE areas_membros SET papel_area = 'somente_leitura' WHERE area_id = 'trabalho' AND pessoa = 'bob'")
        .execute(pool)
        .await
        .unwrap();

    let app = montar_app(Arc::clone(&srv), Some(Arc::clone(&nucleo)));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = tcp.local_addr().unwrap().port();
    let ouvinte = Ouvinte::claro(tcp).unwrap();
    tokio::spawn(async move {
        let svc = app.into_make_service_with_connect_info::<Par>();
        let _ = axum::serve(ouvinte, svc).await;
    });

    AmbienteOnda3 {
        _tmp: tmp,
        porta,
        _srv: srv,
        nucleo,
        raiz_trabalho,
        daemon,
        lancador,
    }
}

/// Linhas em `bilhetes_app` (A1: mutação recusada não grava bilhete).
async fn contar_bilhetes(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM bilhetes_app")
        .fetch_one(pool)
        .await
        .expect("contar bilhetes_app")
}

fn manifesto_achados() -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: "achados".to_owned(),
        titulo: "Achados".to_owned(),
        descricao: Some("Painel de achados no palco".to_owned()),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::TodasAreas,
        suporta_areas: true,
        acesso_padrao: AcessoPadraoApp::Area,
        papeis: vec![
            "administrador".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(18_321),
            socket_nome: None,
        },
        comandos: ComandosApp {
            preparar: None,
            iniciar: vec!["./servidor".to_owned()],
        },
        saude: SaudeApp {
            caminho: "/saude".to_owned(),
            timeout_inicial_s: 30,
            intervalo_s: 30,
        },
        rotas_publicas: vec![],
        websocket: false,
        palco_permitido: true,
        cartoes_prefixos: vec!["/cartoes/".to_owned()],
        coop_popups: false,
        cookies_proprios: vec![],
        pacotes_sistema: vec![],
        chaves: vec![],
        env_publico: Default::default(),
        recursos: RecursosApp::default(),
        tarefas_periodicas: vec![],
        mcp: None,
        roteador: None,
        dados_compartilhados_area: Some(true),
        privado: vec![],
    }
}

// ------------------------------------------------------------ 1. Sessão, capacidades e CSP

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_sessao_capacidades_csp_frame_src_sem_coep_e_rotas_spa() {
    let amb = subir_ambiente(true).await;

    // Sessão completa (Ana) enxerga todas as capacidades da Onda 3 e origens permitidas.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["capacidades"]["navegador_interno"], true, "{j}");
    assert_eq!(j["capacidades"]["terminal"], true, "{j}");
    assert_eq!(j["capacidades"]["terminal_vps"], true, "{j}");
    assert_eq!(j["capacidades"]["apps"], true, "{j}");
    assert_eq!(
        j["origens_apps_permitidas"],
        json!([ORIGEM_APP_ACHADOS]),
        "{j}"
    );

    // Conta `so_apps` nunca recebe navegador/terminal/arquivos.
    let r_so = pedir(
        amb.porta,
        "GET",
        "/api/v1/sessao-web/atual",
        &[h_bearer(TOK_SO_APPS)],
        None,
    )
    .await;
    assert_eq!(r_so.status, 200, "{}", r_so.texto());
    let j_so = r_so.json();
    assert_eq!(j_so["escopo_acesso"], "so_apps");
    assert_eq!(j_so["capacidades"]["navegador_interno"], false);
    assert_eq!(j_so["capacidades"]["terminal"], false);
    assert_eq!(j_so["capacidades"]["terminal_vps"], false);
    assert_eq!(j_so["capacidades"]["arquivos_vps"], false);
    assert_eq!(j_so["capacidades"]["apps"], true);

    // Rotas SPA da Onda 3 servem `index.html` com `frame-src` em lista fechada e ZERO `COEP`.
    for rota in [
        "/",
        "/conversas/nova",
        "/navegador",
        "/navegador/padrao",
        "/terminal",
        "/terminal/term-1",
    ] {
        let rw = pedir(
            amb.porta,
            "GET",
            rota,
            &[("Accept", "text/html".to_owned())],
            None,
        )
        .await;
        assert_eq!(rw.status, 200, "rota {rota}");
        assert!(
            rw.h("content-type").unwrap_or("").starts_with("text/html"),
            "rota {rota}"
        );
        let csp = rw.h("content-security-policy").unwrap_or("");
        assert!(
            // F1 da frente de plugins: com domínio de apps, a origem das vistas de plugin entra
            // no fim da lista fechada.
            csp.contains(&format!(
                "frame-src 'self' {ORIGEM_APP_ACHADOS} https://plugins.{DOMINIO_APPS};"
            )),
            "CSP da rota {rota}: {csp}"
        );
        assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
        assert!(
            rw.h("cross-origin-embedder-policy").is_none(),
            "PS-C4: jamais emitir COEP na casca ({rota})"
        );
    }

    if let Some(d) = amb.daemon {
        d.encerrar().await;
    }
}

// ------------------------------------------------------------ 2. Navegador Interno

/// R1 (T2): com `navegador.cliente_unico`, o servico se registra no daemon com um segredo só
/// dele, o navegador funciona pela API, um processo sem o segredo (agente, terminal) é recusado
/// no socket e um intruso com outro segredo não toma o lugar; a auditoria não leva o segredo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_navegador_cliente_unico_registra_recusa_intruso_e_audita() {
    let amb = subir_ambiente_com(true, |c| c.navegador.cliente_unico = true).await;
    let daemon = amb.daemon.as_ref().expect("daemon");
    let sock = amb
        ._srv
        .cfg
        .navegador
        .socket_daemon
        .clone()
        .expect("socket");
    assert!(daemon.instancia_cliente_unico().is_some());
    assert!(!daemon.cliente_unico_tem_dono());

    // Boot: o servico registra antes de qualquer outro processo (o executar faz isto antes
    // de abrir a API; aqui chamamos a mesma função).
    servico::navegador::conferir_cliente_unico(&amb._srv)
        .await
        .expect("servico registra");
    assert!(daemon.cliente_unico_tem_dono());

    // Processo do mesmo grupo sem o segredo: recusado no aperto de mão.
    let sem = ClienteDaemonNavegador::novo(sock.clone());
    let r = sem
        .enviar_comando_bruto("listar_abas", json!({ "perfil_id": "x" }))
        .await
        .expect("daemon responde a recusa");
    assert!(!r.ok);
    assert_eq!(r.erro.unwrap().codigo, ERRO_AUTENTICACAO_UDS);

    // Intruso com outro segredo: não registra (vira "tomado" do lado dele).
    let intruso = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([0x5a; 32]));
    assert_eq!(
        intruso.conferir_registro().await.unwrap_err().codigo,
        ERRO_CLIENTE_TOMADO
    );

    // O navegador segue funcionando pela API do servico.
    let r_login = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[h_origem(ORIGEM_PORTAL)],
        Some(&json!({ "pessoa": "ana", "senha": SENHA_ANA }).to_string()),
    )
    .await;
    assert_eq!(r_login.status, 200, "{}", r_login.texto());
    let set_cookie = r_login.h("set-cookie").expect("cookie web").to_owned();
    let cookie_par = set_cookie.split(';').next().unwrap().to_owned();
    let r_aba = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(&json!({ "perfil": "padrao", "url": "https://app.exemplo.com.br/" }).to_string()),
    )
    .await;
    assert_eq!(r_aba.status, 201, "{}", r_aba.texto());

    // Conferências seguintes não geram evento novo (mesma instância).
    servico::navegador::conferir_cliente_unico(&amb._srv)
        .await
        .unwrap();

    let aud = amb._srv.banco.auditoria().unwrap();
    let do_cliente: Vec<&Value> = aud
        .iter()
        .filter(|r| {
            r["tipo"]
                .as_str()
                .is_some_and(|t| t.starts_with("navegador.cliente_unico."))
        })
        .collect();
    assert_eq!(do_cliente.len(), 1, "{do_cliente:?}");
    assert_eq!(do_cliente[0]["tipo"], "navegador.cliente_unico.registrado");
    assert_eq!(
        do_cliente[0]["instancia_daemon"].as_str(),
        daemon.instancia_cliente_unico()
    );
    // Nada com cara de segredo (64 hex) nos registros do cliente único.
    let texto = serde_json::to_string(&do_cliente).unwrap();
    let tem_64_hex = texto
        .as_bytes()
        .windows(64)
        .any(|w| w.iter().all(|b| b.is_ascii_hexdigit()));
    assert!(!tem_64_hex, "auditoria não pode carregar o segredo");
}

/// Sobe um daemon com cliente único no mesmo socket (simula o reinício do contêiner irmão).
async fn subir_daemon_unico(amb: &AmbienteOnda3) -> ServidorDaemonNavegador {
    let sock = amb
        ._srv
        .cfg
        .navegador
        .socket_daemon
        .clone()
        .expect("socket");
    let pasta_perfis = amb._tmp.path().join("nav-perfis-2");
    std::fs::create_dir_all(&pasta_perfis).unwrap();
    let ger = GerenciadorCdpPipe::novo(
        ConfigMotorCdp::padrao(pasta_perfis),
        LancadorChromeFalso::novo() as Arc<dyn LancadorChromePipe>,
    );
    ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock).com_cliente_unico(true),
        ger,
    )
    .await
    .expect("daemon de novo")
}

fn tipos_cliente_unico(amb: &AmbienteOnda3) -> Vec<Value> {
    amb._srv
        .banco
        .auditoria()
        .unwrap()
        .into_iter()
        .filter(|r| {
            r["tipo"]
                .as_str()
                .is_some_and(|t| t.starts_with("navegador.cliente_unico."))
        })
        .collect()
}

/// T3: a vigia percebe o reinício do daemon, registra de novo e audita; tomada na janela é
/// auditada e a vigia para. Sem sleep fixo: espera o resultado com prazo (o laço é de 1 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_navegador_vigia_reinicio_e_tomada_do_cliente_unico() {
    let mut amb = subir_ambiente_com(true, |c| c.navegador.cliente_unico = true).await;
    servico::navegador::conferir_cliente_unico(&amb._srv)
        .await
        .expect("registra");
    let d1 = amb.daemon.take().expect("daemon");
    let i1 = d1.instancia_cliente_unico().unwrap().to_owned();

    // Reinício com a vigia rodando: ela registra na instância nova sozinha.
    let (parar_tx, parar_rx) = tokio::sync::watch::channel(false);
    let vigia = servico::navegador::iniciar_vigia_cliente_unico(amb._srv.clone(), parar_rx)
        .expect("vigia liga com cliente_unico");
    d1.encerrar().await;
    let d2 = subir_daemon_unico(&amb).await;
    let i2 = d2.instancia_cliente_unico().unwrap().to_owned();
    let prazo =
        tokio::time::Instant::now() + 10 * servico::navegador::INTERVALO_VIGIA_CLIENTE_UNICO;
    while !d2.cliente_unico_tem_dono() {
        assert!(tokio::time::Instant::now() < prazo, "a vigia não registrou");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let reinicio = loop {
        let v = tipos_cliente_unico(&amb);
        if let Some(r) = v
            .iter()
            .find(|r| r["tipo"] == "navegador.cliente_unico.daemon_reiniciado")
        {
            break r.clone();
        }
        assert!(
            tokio::time::Instant::now() < prazo,
            "sem auditoria do reinício: {v:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert_eq!(reinicio["instancia_anterior"].as_str(), Some(i1.as_str()));
    assert_eq!(reinicio["instancia_daemon"].as_str(), Some(i2.as_str()));
    parar_tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), vigia)
        .await
        .expect("vigia para com o sinal")
        .unwrap();

    // Tomada na janela: sem a vigia, o daemon volta e um intruso registra primeiro.
    d2.encerrar().await;
    let d3 = subir_daemon_unico(&amb).await;
    let intruso =
        ClienteDaemonNavegador::novo(amb._srv.cfg.navegador.socket_daemon.clone().unwrap())
            .com_segredo(SegredoClienteUds::de_bytes([0x33; 32]));
    intruso
        .conferir_registro()
        .await
        .expect("intruso ganha a janela");
    let (_parar_tx, parar_rx) = tokio::sync::watch::channel(false);
    let vigia =
        servico::navegador::iniciar_vigia_cliente_unico(amb._srv.clone(), parar_rx).expect("vigia");
    // A vigia detecta, audita e para sozinha (sem sinal de parar).
    tokio::time::timeout(
        10 * servico::navegador::INTERVALO_VIGIA_CLIENTE_UNICO,
        vigia,
    )
    .await
    .expect("vigia para sozinha quando tomado")
    .unwrap();
    let v = tipos_cliente_unico(&amb);
    let tomado: Vec<&Value> = v
        .iter()
        .filter(|r| r["tipo"] == "navegador.cliente_unico.tomado")
        .collect();
    assert_eq!(tomado.len(), 1, "{v:?}");
    assert_eq!(tomado[0]["instancia_daemon"].as_str(), Some(i2.as_str()));
    // E o servico não fala mais com o daemon: falha fechada.
    let cli = amb.nucleo.cliente_daemon_navegador.clone().unwrap();
    assert!(cli.tomado());
    assert_eq!(
        servico::navegador::conferir_cliente_unico(&amb._srv)
            .await
            .unwrap_err()
            .codigo,
        ERRO_CLIENTE_TOMADO
    );
    d3.encerrar().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_navegador_rotas_auth_acao_ssrf_sse_upload_e_sem_cdp_cru() {
    let amb = subir_ambiente(true).await;

    // 1. Estado do navegador disponível
    let r_est = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_est.status, 200, "{}", r_est.texto());
    assert_eq!(r_est.json()["disponivel"], true);
    assert_eq!(r_est.json()["teto_abas"], 8);

    // 2. Falta de X-Nucleo-Acao: 1 em mutação -> 403
    let r_sem_acao = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL)],
        Some(r#"{"perfil":"padrao","url":"https://app.exemplo.com.br/"}"#),
    )
    .await;
    assert_eq!(r_sem_acao.status, 403, "{}", r_sem_acao.texto());

    // 3. Serviço não humano e conta so_apps bloqueados (403)
    let r_svc = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_SVC)],
        None,
    )
    .await;
    assert_eq!(r_svc.status, 403);
    let r_so = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_SO_APPS)],
        None,
    )
    .await;
    assert_eq!(r_so.status, 403);

    // 4. SSRF R12/D6 bloqueado na abertura de aba (loopback, metadata, file://)
    for url_ruim in [
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        let r_ssrf = pedir(
            amb.porta,
            "POST",
            "/api/v1/areas/trabalho/navegador/abas",
            &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
            Some(&json!({ "perfil": "padrao", "url": url_ruim }).to_string()),
        )
        .await;
        assert!(
            matches!(r_ssrf.status, 400 | 403),
            "SSRF {url_ruim} deveria falhar: {} {}",
            r_ssrf.status,
            r_ssrf.texto()
        );
    }

    // 5. Login web real da Ana para validar cookie + derrubada de SSE em `sair`
    let r_login = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[h_origem(ORIGEM_PORTAL)],
        Some(&json!({ "pessoa": "ana", "senha": SENHA_ANA }).to_string()),
    )
    .await;
    assert_eq!(r_login.status, 200, "{}", r_login.texto());
    let set_cookie = r_login.h("set-cookie").expect("cookie web").to_owned();
    let cookie_par = set_cookie.split(';').next().unwrap().to_owned();

    // 6. Abre aba com Idempotency-Key e confirma replay idempotente
    let corpo_abrir = json!({
        "perfil": "padrao",
        "url": "https://app.exemplo.com.br/",
        "largura": 1280,
        "altura": 800
    })
    .to_string();
    let r_aba = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[
            h_cookie(&cookie_par),
            h_origem(ORIGEM_PORTAL),
            h_acao(),
            ("Idempotency-Key", "idem-nav-abrir-1".to_owned()),
        ],
        Some(&corpo_abrir),
    )
    .await;
    assert_eq!(r_aba.status, 201, "{}", r_aba.texto());
    let aba_id = r_aba.json()["aba"]["aba_id"].as_str().unwrap().to_owned();

    let r_aba_rep = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[
            h_cookie(&cookie_par),
            h_origem(ORIGEM_PORTAL),
            h_acao(),
            ("Idempotency-Key", "idem-nav-abrir-1".to_owned()),
        ],
        Some(&corpo_abrir),
    )
    .await;
    assert_eq!(r_aba_rep.status, 201);
    assert_eq!(r_aba_rep.json()["aba"]["aba_id"].as_str().unwrap(), aba_id);

    // 7. Isolamento S-23: mesmo `adm` não pode operar na aba da Ana
    let r_adm_invade = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/navegar"),
        &[h_bearer(TOK_ADM), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"url":"https://exemplo.com/"}"#),
    )
    .await;
    assert_eq!(r_adm_invade.status, 403, "{}", r_adm_invade.texto());

    // 8. Entrada em modo observar é recusada com 403 navegador.somente_observacao
    let r_ent_obs = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/entrada"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"eventos":[{"tipo":"mouse","acao":"pressionar","botao":"esquerdo","x":10,"y":20}]}"#),
    )
    .await;
    assert_eq!(r_ent_obs.status, 403, "{}", r_ent_obs.texto());
    assert_eq!(
        r_ent_obs.json()["erro"]["codigo"],
        "navegador.somente_observacao"
    );

    // 9. Assume controle e envia entrada (mouse + tecla + colar); rejeita CDP cru
    let r_modo = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/modo"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"modo":"assumir"}"#),
    )
    .await;
    assert_eq!(r_modo.status, 200, "{}", r_modo.texto());
    assert_eq!(r_modo.json()["modo"], "assumir");

    let r_cdp_cru = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/entrada"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"eventos":[{"method":"Network.getAllCookies"}]}"#),
    )
    .await;
    assert_eq!(r_cdp_cru.status, 403, "{}", r_cdp_cru.texto());
    assert_eq!(
        r_cdp_cru.json()["erro"]["codigo"],
        "navegador.cdp_cru_proibido"
    );

    let r_ent = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/entrada"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"eventos":[{"tipo":"mouse","acao":"pressionar","botao":"esquerdo","x":40,"y":50},{"tipo":"tecla","acao":"pressionar","tecla":"a","codigo":"KeyA"},{"tipo":"colar","texto":"oi"}]}"#),
    )
    .await;
    assert_eq!(r_ent.status, 200, "{}", r_ent.texto());
    assert_eq!(r_ent.json()["aceitos"], 3);

    // 10. Copiar em mundo isolado + captura salva na área + bloqueio em `.env`
    let r_cop = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/copiar"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_cop.status, 200, "{}", r_cop.texto());
    assert_eq!(r_cop.json()["texto"], "selecao-isolada-onda3");

    let r_cap_ok = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/captura"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"formato":"png","salvar_na_area":{"caminho":"prints/tela.png"}}"#),
    )
    .await;
    assert_eq!(r_cap_ok.status, 200, "{}", r_cap_ok.texto());
    assert!(amb.raiz_trabalho.join("prints/tela.png").is_file());

    let r_cap_env = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/captura"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"formato":"png","salvar_na_area":{"caminho":".env"}}"#),
    )
    .await;
    assert_eq!(r_cap_env.status, 403);

    // 11. Upload confinado: bloqueia `.env`, `.git/config` e symlink para fora
    let r_up_env = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/upload"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"pedido_id":"up-1","origem":"area","caminho":".env"}"#),
    )
    .await;
    assert_eq!(r_up_env.status, 403);

    let r_up_git = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/upload"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"pedido_id":"up-2","origem":"area","caminho":".git/config"}"#),
    )
    .await;
    assert_eq!(r_up_git.status, 404);

    let r_up_sym = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/upload"),
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"pedido_id":"up-3","origem":"area","caminho":"docs/link-fora.txt"}"#),
    )
    .await;
    assert_eq!(r_up_sym.status, 403);

    // 11b. A4: fluxos SSE (screencast e terminal) com cookie pedidos de outro site -> 403 do filtro
    // geral (`seguranca::conferir_origem`, ramo de fluxo de `caminho_de_fluxo`), antes da rota.
    for caminho in [
        format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/fluxo?formato=jpeg"),
        "/api/v1/areas/trabalho/terminal/sessoes/qualquer/fluxo".to_owned(),
    ] {
        let r_cross = pedir(
            amb.porta,
            "GET",
            &caminho,
            &[
                h_cookie(&cookie_par),
                ("Sec-Fetch-Site", "cross-site".to_owned()),
            ],
            None,
        )
        .await;
        assert_eq!(r_cross.status, 403, "{caminho}: {}", r_cross.texto());
        assert_eq!(
            r_cross.json()["erro"]["codigo"],
            "acesso.origem_proibida",
            "{caminho}"
        );
        let r_origem_fora = pedir(
            amb.porta,
            "GET",
            &caminho,
            &[
                h_cookie(&cookie_par),
                h_origem("https://malicioso.fora.invalid"),
            ],
            None,
        )
        .await;
        assert_eq!(
            r_origem_fora.status,
            403,
            "{caminho}: {}",
            r_origem_fora.texto()
        );
    }

    // 12. Fluxo SSE recebe quadro e cai imediatamente em POST /api/v1/sessao-web/sair (C-13)
    let mut sse = SseCliente::abrir(
        amb.porta,
        &format!("/api/v1/areas/trabalho/navegador/abas/{aba_id}/fluxo?formato=jpeg"),
        &[
            h_cookie(&cookie_par),
            ("Sec-Fetch-Site", "same-origin".to_owned()),
        ],
    )
    .await;
    assert_eq!(sse.status, 200);
    let ev1 = sse
        .proximo(Duration::from_secs(3))
        .await
        .expect("estado inicial");
    assert_eq!(ev1.evento, "estado");

    if let Some(ref lanc) = amb.lancador
        && let Some(inst) = lanc.ultima().await
    {
        inst.emitir_quadro(&STANDARD.encode(b"\xFF\xD8\xFFFAKEJPEG"))
            .await;
    }
    let mut viu_quadro = false;
    for _ in 0..4 {
        if let Ok(ev) = sse.proximo(Duration::from_secs(2)).await
            && ev.evento == "quadro"
        {
            viu_quadro = true;
            break;
        }
    }
    assert!(viu_quadro, "SSE deve entregar evento quadro do daemon");

    let r_sair = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessao-web/sair",
        &[h_cookie(&cookie_par), h_origem(ORIGEM_PORTAL)],
        Some("{}"),
    )
    .await;
    assert_eq!(r_sair.status, 200);

    let fechou = matches!(sse.proximo(Duration::from_secs(3)).await, Err(true));
    assert!(
        fechou,
        "C-13: sair deve derrubar imediatamente o SSE do navegador"
    );

    if let Some(d) = amb.daemon {
        d.encerrar().await;
    }
}

// ------------------------------------------------------------ 3. Terminal PTY

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_terminal_pty_fluxo_resize_sinal_limite_8_confinamento_e_cleanup() {
    let amb = subir_ambiente(false).await;

    // 1. Mutação sem X-Nucleo-Acao -> 403
    let r_sem = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL)],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_sem.status, 403);

    // 2. Conta `somente_leitura` (bob) e `servico` bloqueados -> 403
    let r_ro = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_BOB), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_ro.status, 403, "{}", r_ro.texto());

    let r_svc = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_SVC), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_svc.status, 403);

    // 3. Confinamento de cwd: travessia `..`, `.git` ou link simbólico são recusados
    for pasta_ruim in ["../fora", ".git", "docs/link-fora.txt"] {
        let r_esc = pedir(
            amb.porta,
            "POST",
            "/api/v1/areas/trabalho/terminal/sessoes",
            &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
            Some(&json!({ "pasta": pasta_ruim }).to_string()),
        )
        .await;
        assert!(
            matches!(r_esc.status, 400 | 403 | 404),
            "pasta {pasta_ruim} deveria ser recusada: {}",
            r_esc.status
        );
    }

    // 4. Cria terminal real na área `trabalho`, escreve `pwd && echo ONDA3_PTY_OK`, lê SSE
    let r_cria = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":100,"rows":30,"titulo":"Teste PTY"}"#),
    )
    .await;
    assert_eq!(r_cria.status, 201, "{}", r_cria.texto());
    let term_id = r_cria.json()["sessao"]["id"].as_str().unwrap().to_owned();

    let mut sse = SseCliente::abrir(
        amb.porta,
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{term_id}/fluxo"),
        &[h_bearer(TOK_ANA)],
    )
    .await;
    assert_eq!(sse.status, 200);

    let r_in = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{term_id}/entrada"),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"dados":"pwd && echo \"ONDA3\"\"_PTY_OK\"\n"}"#),
    )
    .await;
    assert_eq!(r_in.status, 200, "{}", r_in.texto());

    let raiz_str = amb.raiz_trabalho.to_string_lossy().into_owned();
    let mut saida_total = String::new();
    let mut ultimo_id: Option<String> = None;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(5)
        && !(saida_total.contains("ONDA3_PTY_OK") && saida_total.contains(&raiz_str))
    {
        if let Ok(ev) = sse.proximo(Duration::from_millis(800)).await
            && ev.evento == "saida"
        {
            ultimo_id = ev.id;
            let v: Value = serde_json::from_str(&ev.dados).unwrap_or(Value::Null);
            if let Some(d) = v["dados"].as_str() {
                saida_total.push_str(d);
            }
        }
    }
    assert!(
        saida_total.contains("ONDA3_PTY_OK") && saida_total.contains(&raiz_str),
        "saída PTY inesperada (esperado {raiz_str} + ONDA3_PTY_OK): {saida_total:?}"
    );
    assert!(
        ultimo_id.is_some(),
        "eventos SSE devem emitir id sequencial"
    );

    // 5. Redimensionamento (com clamp) e sinal SIGINT
    let r_res = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{term_id}/redimensionar"),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":500,"rows":2}"#),
    )
    .await;
    assert_eq!(r_res.status, 200);
    assert_eq!(r_res.json()["cols"], 300);
    assert_eq!(r_res.json()["rows"], 5);

    let r_sig = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{term_id}/sinal"),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"sinal":"SIGINT"}"#),
    )
    .await;
    assert_eq!(r_sig.status, 200);

    // 6. S-23: mesmo `adm` não entra no terminal da Ana
    let r_adm = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{term_id}/entrada"),
        &[h_bearer(TOK_ADM), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"dados":"id\n"}"#),
    )
    .await;
    assert_eq!(r_adm.status, 403);

    // 7. Limite rígido de 8 terminais ativos por pessoa (já existe 1, abre +7, o 9º dá 429)
    let mut ids = vec![term_id];
    for _ in 0..7 {
        let rc = pedir(
            amb.porta,
            "POST",
            "/api/v1/areas/trabalho/terminal/sessoes",
            &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
            Some(r#"{"cols":80,"rows":24}"#),
        )
        .await;
        assert_eq!(rc.status, 201, "{}", rc.texto());
        ids.push(rc.json()["sessao"]["id"].as_str().unwrap().to_owned());
    }
    let r_nono = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_nono.status, 429, "{}", r_nono.texto());
    assert_eq!(r_nono.json()["erro"]["codigo"], "terminal.limite_sessoes");

    // 8. Fecha todos os 8 terminais e valida liberação limpa
    for tid in ids {
        let rf = pedir(
            amb.porta,
            "POST",
            &format!("/api/v1/areas/trabalho/terminal/sessoes/{tid}/fechar"),
            &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
            Some("{}"),
        )
        .await;
        assert_eq!(rf.status, 200, "{}", rf.texto());
    }
    let r_lista = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_lista.status, 200);
    assert_eq!(r_lista.json()["sessoes"].as_array().unwrap().len(), 0);
}

/// A2 (revisão da Onda 3): com o `TerminalConfig` padrão (`exigir_admin = true`), membro com
/// escrita na área mas sem papel de administrador recebe 403 e nada é aberto; o administrador abre.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_terminal_padrao_so_admin_abre() {
    assert!(
        TerminalConfig::default().exigir_admin,
        "padrão do terminal tem que exigir administrador (A2)"
    );
    let amb = subir_ambiente_com(false, |cfg| {
        cfg.terminal = TerminalConfig {
            habilitado: true,
            shell: Some(PathBuf::from("/bin/sh")),
            ..TerminalConfig::default()
        };
    })
    .await;

    // A capacidade anunciada ao portal segue a mesma regra (o botão some para não-admin).
    for (tok, esperado) in [(TOK_ANA, false), (TOK_ADM, true)] {
        let r_cap = pedir(
            amb.porta,
            "GET",
            "/api/v1/sessao-web/atual",
            &[h_bearer(tok)],
            None,
        )
        .await;
        assert_eq!(r_cap.status, 200, "{}", r_cap.texto());
        assert_eq!(
            r_cap.json()["capacidades"]["terminal"],
            esperado,
            "{}",
            r_cap.texto()
        );
    }

    // Ana: membro com escrita na área, papel `usuario` -> 403
    let r_ana = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_ana.status, 403, "{}", r_ana.texto());
    assert_eq!(r_ana.json()["erro"]["codigo"], "acesso.proibido");
    // A recusa vem na autorização (`terminal.rs`, antes de alocar PTY); listar também é recusado.
    let r_lista_ana = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_lista_ana.status, 403, "{}", r_lista_ana.texto());

    // Administrador -> abre (201) e fecha (200)
    let r_adm = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/terminal/sessoes",
        &[h_bearer(TOK_ADM), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"cols":80,"rows":24}"#),
    )
    .await;
    assert_eq!(r_adm.status, 201, "{}", r_adm.texto());
    let tid = r_adm.json()["sessao"]["id"].as_str().unwrap().to_owned();
    let r_fecha = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/areas/trabalho/terminal/sessoes/{tid}/fechar"),
        &[h_bearer(TOK_ADM), h_origem(ORIGEM_PORTAL), h_acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_fecha.status, 200, "{}", r_fecha.texto());
}

// ------------------------------------------------------------ 4. Apps no Palco & Ponte

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_apps_bilhete_single_use_rascunho_cas_m73_rate_limit_e_telas() {
    let amb = subir_ambiente(false).await;
    let agora = servico::util::agora_unix();

    // Semeia `hospedagem_config` e app hospedado `achados` no ar via `RepositorioC4`
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: DOMINIO_APPS.to_owned(),
                dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: "hc-o3-1".to_owned(),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            agora,
        )
        .await
        .expect("salvar hospedagem_config");

    let man = manifesto_achados();
    amb.nucleo
        .c4
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto: man.clone(),
                area_id: Some("trabalho".to_owned()),
                pasta_rel: "apps/achados".to_owned(),
                palco_liberado: true,
                segredo_hmac_enc: SEGREDO_APP_ENC.to_owned(),
                etag: "app-ach-1".to_owned(),
            },
            agora,
        )
        .await
        .expect("registrar app achados");
    let pub_app = amb
        .nucleo
        .c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-ach-1".to_owned(),
                app_slug: "achados".to_owned(),
                manifesto: man,
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-ach-1".to_owned()),
                iniciado_por: "adm".to_owned(),
            },
            agora,
        )
        .await
        .expect("iniciar publicacao");
    amb.nucleo
        .c4
        .concluir_publicacao_app("achados", &pub_app.id, agora + 1)
        .await
        .expect("concluir publicacao");
    amb.nucleo
        .c4
        .definir_acesso_app_pessoa(
            "achados",
            "ana",
            PapelBaseApp::Operador,
            None,
            "adm",
            agora + 2,
        )
        .await
        .expect("conceder acesso a ana");

    // 1. GET /api/v1/apps retorna `achados` para Ana e lista vazia (default-deny) para `soapps`
    let r_apps = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps?area=trabalho",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_apps.status, 200, "{}", r_apps.texto());
    let apps = r_apps.json()["apps"].as_array().unwrap().clone();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["slug"], "achados");
    assert_eq!(apps[0]["modo_abertura"], "aba_isolada");

    let r_apps_so = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps",
        &[h_bearer(TOK_SO_APPS)],
        None,
    )
    .await;
    assert_eq!(r_apps_so.status, 200);
    assert_eq!(r_apps_so.json()["apps"].as_array().unwrap().len(), 0);

    // 2a. A1 (anti-CSRF): PUT /api/v1/apps/fixados sem `X-Nucleo-Acao` -> 403 e nada fixado
    let r_fix_sem = pedir(
        amb.porta,
        "PUT",
        "/api/v1/apps/fixados",
        &[
            h_bearer(TOK_ANA),
            h_origem(ORIGEM_PORTAL),
            ("Idempotency-Key", "idem-fix-0".to_owned()),
        ],
        Some(r#"{"fixados":["achados"]}"#),
    )
    .await;
    assert_eq!(r_fix_sem.status, 403, "{}", r_fix_sem.texto());
    assert_eq!(
        r_fix_sem.json()["erro"]["codigo"],
        "acesso.cabecalho_acao_obrigatorio"
    );
    let r_apps_depois = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps?area=trabalho",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_apps_depois.status, 200, "{}", r_apps_depois.texto());
    assert_eq!(
        r_apps_depois.json()["fixados"],
        json!([]),
        "PUT recusado não pode fixar nada"
    );

    // 2b. PUT /api/v1/apps/fixados com Idempotency-Key e `X-Nucleo-Acao: 1`
    let r_fix = pedir(
        amb.porta,
        "PUT",
        "/api/v1/apps/fixados",
        &[
            h_bearer(TOK_ANA),
            h_origem(ORIGEM_PORTAL),
            h_acao(),
            ("Idempotency-Key", "idem-fix-1".to_owned()),
        ],
        Some(r#"{"fixados":["achados"]}"#),
    )
    .await;
    assert_eq!(r_fix.status, 200, "{}", r_fix.texto());
    assert_eq!(r_fix.json()["fixados"], json!(["achados"]));

    // 3a. A1 (anti-CSRF): POST /bilhete sem `X-Nucleo-Acao` -> 403 e nenhum bilhete gravado
    let bilhetes_antes = contar_bilhetes(amb.nucleo.c4.nucleo()).await;
    let r_bil_sem = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL)],
        Some(r#"{"modo_embutido":true}"#),
    )
    .await;
    assert_eq!(r_bil_sem.status, 403, "{}", r_bil_sem.texto());
    assert_eq!(
        r_bil_sem.json()["erro"]["codigo"],
        "acesso.cabecalho_acao_obrigatorio"
    );
    assert_eq!(
        contar_bilhetes(amb.nucleo.c4.nucleo()).await,
        bilhetes_antes,
        "POST recusado não pode emitir bilhete"
    );

    // 3b. POST /api/v1/apps/achados/bilhete emite bilhete single-use e 2º consumo falha
    let r_bil = pedir(
        amb.porta,
        "POST",
        "/api/v1/apps/achados/bilhete",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"modo_embutido":true}"#),
    )
    .await;
    assert_eq!(r_bil.status, 200, "{}", r_bil.texto());
    let j_bil = r_bil.json();
    let bilhete = j_bil["bilhete"].as_str().unwrap().to_owned();
    assert!(!bilhete.is_empty());
    assert_eq!(j_bil["origem_app"], ORIGEM_APP_ACHADOS);

    let ent_consumo = EntradaConsumirBilhete {
        bilhete_claro: bilhete,
        host_requisicao: format!("achados.{DOMINIO_APPS}"),
        modo_embutido_esperado: true,
        epoca_seguranca_global_atual: 1,
        ttl_sessao_s: None,
    };
    let prim_uso = amb
        .nucleo
        .c4
        .consumir_bilhete_e_emitir_sessao(&ent_consumo, agora + 3)
        .await;
    assert!(prim_uso.is_ok(), "1º consumo do bilhete deve passar");
    let seg_uso = amb
        .nucleo
        .c4
        .consumir_bilhete_e_emitir_sessao(&ent_consumo, agora + 4)
        .await;
    assert!(
        seg_uso.is_err(),
        "2º consumo do bilhete deve falhar (single-use)"
    );

    // 4. Rascunho da ponte: M-73, não-oráculo 404 (origem errada, outra pessoa, reuso) e CAS atômico
    let rasc = amb
        .nucleo
        .c4
        .criar_rascunho_ponte(
            "achados",
            "ana",
            ORIGEM_PORTAL,
            &CorpoRascunhoPonte {
                texto: "Relatório seguro\u{202E} com sinal M-73".to_owned(),
                enviar: Some(true),
                auto_enviar: Some(true),
            },
            agora,
        )
        .await
        .expect("criar rascunho");

    // Origem divergente -> 404 sem oráculo
    let r_orig_err = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/conversas/rascunhos/{}/abrir", rasc.id),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"origem_app":"https://malicioso.fora.invalid"}"#),
    )
    .await;
    assert_eq!(r_orig_err.status, 404);
    let cod_orig_err = r_orig_err.json()["erro"]["codigo"]
        .as_str()
        .unwrap()
        .to_owned();

    // Outra pessoa (bob) -> mesmo 404 uniforme sem oráculo
    let r_outro = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/conversas/rascunhos/{}/abrir", rasc.id),
        &[h_bearer(TOK_BOB), h_origem(ORIGEM_PORTAL), h_acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_outro.status, 404);
    assert_eq!(r_outro.json()["erro"]["codigo"], cod_orig_err);

    // A1 (anti-CSRF): pedido válido, mas sem `X-Nucleo-Acao` -> 403 e o rascunho não é consumido
    let r_rasc_sem = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/conversas/rascunhos/{}/abrir", rasc.id),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL)],
        Some(&json!({ "origem_app": ORIGEM_APP_ACHADOS }).to_string()),
    )
    .await;
    assert_eq!(r_rasc_sem.status, 403, "{}", r_rasc_sem.texto());
    assert_eq!(
        r_rasc_sem.json()["erro"]["codigo"],
        "acesso.cabecalho_acao_obrigatorio"
    );

    // Consumo válido por Ana -> 200 com sinais_m73 e origem_entrada="compartilhar"
    // (prova também que o pedido sem cabeçalho acima não consumiu o rascunho)
    let r_ok = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/conversas/rascunhos/{}/abrir", rasc.id),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(&json!({ "origem_app": ORIGEM_APP_ACHADOS }).to_string()),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", r_ok.texto());
    let j_ok = r_ok.json();
    assert_eq!(j_ok["app_slug"], "achados");
    assert_eq!(j_ok["app_nome"], "Achados");
    assert_eq!(j_ok["origem_entrada"], "compartilhar");
    assert_eq!(j_ok["requer_clique_humano"], true);
    assert!(
        !j_ok["sinais_m73"].as_array().unwrap().is_empty(),
        "deve sinalizar M-73: {j_ok}"
    );

    // 2º consumo (CAS atômico) -> mesmo 404 sem oráculo
    let r_rep = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/conversas/rascunhos/{}/abrir", rasc.id),
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(&json!({ "origem_app": ORIGEM_APP_ACHADOS }).to_string()),
    )
    .await;
    assert_eq!(r_rep.status, 404);
    assert_eq!(r_rep.json()["erro"]["codigo"], cod_orig_err);

    // Rate-limit 30/h na criação de rascunhos (1 já criado acima; mais 29 passam, 31º -> 429)
    for i in 0..29 {
        let res = amb
            .nucleo
            .c4
            .criar_rascunho_ponte(
                "achados",
                "ana",
                ORIGEM_PORTAL,
                &CorpoRascunhoPonte {
                    texto: format!("Rascunho {i}"),
                    enviar: None,
                    auto_enviar: None,
                },
                agora + 1,
            )
            .await;
        assert!(res.is_ok(), "rascunho #{i} deveria passar");
    }
    let res_31 = amb
        .nucleo
        .c4
        .criar_rascunho_ponte(
            "achados",
            "ana",
            ORIGEM_PORTAL,
            &CorpoRascunhoPonte {
                texto: "Estouro 31".to_owned(),
                enviar: None,
                auto_enviar: None,
            },
            agora + 2,
        )
        .await;
    let Err((err_31, retry_after)) = res_31 else {
        panic!("31º rascunho na mesma hora deveria retornar 429");
    };
    assert_eq!(err_31.status, 429);
    assert!(retry_after.is_some());

    // 5. GET /api/v1/apps/telas: TTL 30 min, corte 120/140 e isolamento por pessoa
    let mut lim_tela = LimitadorJanelaLru::novo(128, 60, 60);
    let ctx_ana = registrar_contexto_tela(
        "achados",
        "ana",
        &CorpoContextoTelaPonte {
            titulo: Some("T".repeat(160)),
            detalhe: Some("D".repeat(180)),
        },
        &mut lim_tela,
        agora,
    )
    .expect("tela ana");
    let ctx_bob = registrar_contexto_tela(
        "achados",
        "bob",
        &CorpoContextoTelaPonte {
            titulo: Some("Tela do Bob".to_owned()),
            detalhe: None,
        },
        &mut lim_tela,
        agora,
    )
    .expect("tela bob");
    let ctx_vencida = registrar_contexto_tela(
        "outro",
        "ana",
        &CorpoContextoTelaPonte {
            titulo: Some("Antiga".to_owned()),
            detalhe: None,
        },
        &mut lim_tela,
        agora - 3_600,
    )
    .expect("tela vencida");
    amb.nucleo.registrar_tela_app(ctx_ana);
    amb.nucleo.registrar_tela_app(ctx_bob);
    amb.nucleo.registrar_tela_app(ctx_vencida);

    let r_telas = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps/telas",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_telas.status, 200, "{}", r_telas.texto());
    let telas = r_telas.json()["telas"].as_array().unwrap().clone();
    assert_eq!(telas.len(), 1, "só a tela vigente da Ana: {telas:?}");
    assert_eq!(telas[0]["app_slug"], "achados");
    assert_eq!(telas[0]["app_nome"], "Achados");
    assert_eq!(telas[0]["titulo"].as_str().unwrap().chars().count(), 120);
    assert_eq!(telas[0]["detalhe"].as_str().unwrap().chars().count(), 140);
}

/// Navegador de site (`navegadores_site`, o do `orq_computador`) na tela do Navegador interno:
/// o perfil `site:<slug>` aparece no estado, a aba nova abre no endereço inicial do site e cai no
/// perfil do daemon desse site (`perfil_daemon_do_site`), onde o agente também trabalha. Quem não
/// tem o site cadastrado não alcança esse perfil: o mesmo slug cai no perfil da área dele.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onda3_navegador_perfil_de_site_e_o_mesmo_do_orq_computador() {
    let amb = subir_ambiente(true).await;
    let email_ana = amb
        .nucleo
        .areas_srv
        .resolver_identidade_sync("ana")
        .unwrap()
        .email;
    let site = amb
        .nucleo
        .computadores
        .criar_site(
            &SessaoChamadorComp::tela_com_login(email_ana.clone()),
            PedidoCriarSite {
                nome: "Kiwify".to_owned(),
                url_inicial: "https://app.exemplo.com.br/entrar".to_owned(),
                dominios: vec!["exemplo.com.br".to_owned()],
                descricao: String::new(),
                importar_cookies: false,
                cookies: Vec::new(),
                storage: Vec::new(),
            },
            1_797_000_000_000,
        )
        .await
        .unwrap();
    assert_eq!(site.slug, "kiwify");
    let perfil_site = perfil_daemon_do_site(&email_ana, site.id, &site.slug);
    // Mesmo formato de antes (`ExecutorCdpVps`): o perfil já criado pelo agente segue o mesmo.
    assert_eq!(
        perfil_site,
        format!(
            "site_{}_{}_kiwify",
            &sha256_hex(&email_ana.trim().to_ascii_lowercase())[..12],
            site.id
        )
    );
    let cli = ClienteDaemonNavegador::novo(amb._tmp.path().join("nav-daemon.sock"));

    // 1. O estado oferece o navegador de site à dona, e só a ela.
    let r_est = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_est.status, 200, "{}", r_est.texto());
    let perfis = r_est.json()["perfis"].as_array().unwrap().clone();
    let p = perfis
        .iter()
        .find(|p| p["id"] == "site:kiwify")
        .unwrap_or_else(|| panic!("perfil do site no estado: {perfis:?}"));
    assert_eq!(p["tipo"], "persistente_site");
    assert_eq!(p["rotulo"], "Site Kiwify");
    assert_eq!(p["ligado"], false);
    let r_est_bob = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(r_est_bob.status, 200, "{}", r_est_bob.texto());
    assert!(
        !r_est_bob.json()["perfis"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "site:kiwify"),
        "Bob não vê o site da Ana: {}",
        r_est_bob.texto()
    );

    // 2. Aba nova sem `url` no perfil do site: abre no endereço inicial, no perfil do site.
    let r_aba = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"perfil":"site:kiwify","tipo_perfil":"persistente_site"}"#),
    )
    .await;
    assert_eq!(r_aba.status, 201, "{}", r_aba.texto());
    assert_eq!(r_aba.json()["perfil"], "site:kiwify");
    let aba_id = r_aba.json()["aba"]["aba_id"].as_str().unwrap().to_owned();
    let abas_site = cli.listar_abas(&perfil_site).await.unwrap();
    let aba = abas_site
        .iter()
        .find(|a| a.aba_id == aba_id)
        .unwrap_or_else(|| panic!("aba no perfil do site: {abas_site:?}"));
    assert!(
        aba.url.starts_with("https://app.exemplo.com.br/entrar"),
        "endereço inicial do site: {}",
        aba.url
    );

    // 3. A lista da tela e o estado seguem o mesmo perfil.
    let r_lista = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/abas?perfil=site:kiwify",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r_lista.status, 200, "{}", r_lista.texto());
    assert!(
        r_lista.json()["abas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["aba_id"] == aba_id.as_str()),
        "{}",
        r_lista.texto()
    );
    let r_est2 = pedir(
        amb.porta,
        "GET",
        "/api/v1/areas/trabalho/navegador/estado",
        &[h_bearer(TOK_ANA)],
        None,
    )
    .await;
    let perfis2 = r_est2.json()["perfis"].as_array().unwrap().clone();
    let do_site: Vec<&Value> = perfis2
        .iter()
        .filter(|p| p["id"] == "site:kiwify")
        .collect();
    assert_eq!(do_site.len(), 1, "o site aparece uma vez: {perfis2:?}");
    assert_eq!(do_site[0]["ligado"], true);

    // 4. Bob com o mesmo slug: perfil da área dele, nunca o perfil do site da Ana.
    let r_aba_bob = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/abas",
        &[h_bearer(TOK_BOB), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"perfil":"site:kiwify","url":"https://app.exemplo.com.br/"}"#),
    )
    .await;
    assert_eq!(r_aba_bob.status, 201, "{}", r_aba_bob.texto());
    let aba_bob = r_aba_bob.json()["aba"]["aba_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let abas_site = cli.listar_abas(&perfil_site).await.unwrap();
    assert!(
        abas_site.iter().all(|a| a.aba_id != aba_bob),
        "aba do Bob fora do perfil do site da Ana: {abas_site:?}"
    );

    // 5. Desligar o perfil pela tela encerra o perfil do site no daemon.
    let r_enc = pedir(
        amb.porta,
        "POST",
        "/api/v1/areas/trabalho/navegador/encerrar",
        &[h_bearer(TOK_ANA), h_origem(ORIGEM_PORTAL), h_acao()],
        Some(r#"{"perfil":"site:kiwify"}"#),
    )
    .await;
    assert_eq!(r_enc.status, 200, "{}", r_enc.texto());
    match cli.listar_abas(&perfil_site).await {
        Err(e) => assert_eq!(e.status, 404, "{e:?}"),
        Ok(abas) => assert!(abas.is_empty(), "perfil do site encerrado: {abas:?}"),
    }
}
