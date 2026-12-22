#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Suíte de provas da Onda 3 — Trilha 3B-1 (`PS-G6`, `PS-G7`, `PS-G8`):
//! - `PS-G6`: proxy real HTTP/1.1 + `CONNECT` anti-SSRF `R12` contra servidores TCP armadilha
//!   (`127.0.0.1`, `localhost`, `[::1]`, `[::ffff:127.0.0.1]`, `2130706433`, `0x7f000001`,
//!   `127.1`, `0177.0.0.1`, `169.254.169.254`, `172.17.0.1`, CGNAT, NAT64, 6to4, IP da VPS,
//!   DNS rebinding TTL 0 e redirect `302` para loopback — provando **0 conexões** nos alvos);
//! - `PS-G7`: daemon UDS `0660`, perfil persistente `0700`, 11 flags obrigatórias sem flags
//!   proibidas, rejeição de CDP cru (`403 navegador.cdp_cru_proibido`), `copiar_selecao`
//!   exclusivamente em mundo isolado (`Page.createIsolatedWorld`), auditoria sem vazamento;
//! - `PS-G8`: screencast adaptativo `12/2/0 fps`, descarte `> 512 KiB`, `1` quadro em voo,
//!   `Page.stopScreencast` imediato ao cair último assinante, 9ª aba `429`, 3º processo `429`,
//!   download negado, file chooser interceptado, permissões negadas, `Fetch` R12, popups,
//!   cookies efêmero recusado e teardown limpo por ociosidade (`15 min`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use nucleo_navegadores::c7::politica_cdp::{
    AlvoElementoPagina, ConfigPerfilNavegador, EventoEntradaCdp, ExcecaoDevLocal,
    FormatoScreencast, IP_PROXY_SAIDA_PADRAO, MAX_QUADRO_BYTES, ModoControle, MotorNavegador,
    OpcoesLerPagina, ParametrosScreencast, PoliticaSsrfNavegador, SuperficieSessao,
    TipoEventoMouse, TipoEventoTecla, TipoPerfil,
};
use nucleo_navegadores::c7::{
    ERRO_CDP_CRU_PROIBIDO, ERRO_COMANDO_UDS_INVALIDO, ERRO_EFEMERO_SEM_COOKIES, ERRO_LIMITE_ABAS,
    ERRO_PAYLOAD_EXCEDIDO, ERRO_SOMENTE_OBSERVACAO, ERRO_SSRF_DESTINO_BLOQUEADO,
    ERRO_SSRF_ESQUEMA_PROIBIDO, ErroC7,
};
use nucleo_navegadores::cdp_pipe::{
    BINARIO_CHROME_PADRAO, ConfigMotorCdp, ControleProcessoChrome, ERRO_ELEMENTO_NAO_ENCONTRADO,
    ERRO_LIMITE_PERFIS, EventoAbaCdp, GerenciadorCdpPipe, LancadorChromePipe, LancadorChromeReal,
    NOME_MUNDO_ISOLADO_COPIAR, NOME_MUNDO_ISOLADO_LEITURA, PERMISSOES_WEB_NEGADAS, ParPipeCdp,
    PedidoLancamentoChrome, ProcessoChromePipe, RelogioCdp, SCRIPT_COPIAR_SELECAO_FIXO,
    SCRIPT_LER_PAGINA_FIXO, SCRIPT_LOCALIZAR_ELEMENTO_FIXO,
};
use nucleo_navegadores::cookies_util::CookieSanitizado;
use nucleo_navegadores::daemon::{
    ClienteDaemonNavegador, ConfigDaemonNavegador, ServidorDaemonNavegador,
    vincular_uds_seguro_0660,
};
use nucleo_navegadores::proxy_saida::{
    ConectorSaidaProxy, ConfigProxySaida, FluxoSaidaBox, FutProxy, ResolvedorDns,
    ServidorProxySaida,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

// ============================================================================================
// Auxiliares HTTP/TCP para provas PS-G6
// ============================================================================================

struct ServidorArmadilha {
    addr: SocketAddr,
    conexoes: Arc<AtomicUsize>,
    tarefa: tokio::task::JoinHandle<()>,
}

impl ServidorArmadilha {
    async fn iniciar(bind: SocketAddr) -> Option<Self> {
        let listener = TcpListener::bind(bind).await.ok()?;
        let addr = listener.local_addr().ok()?;
        let conexoes = Arc::new(AtomicUsize::new(0));
        let cont = Arc::clone(&conexoes);
        let tarefa = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                cont.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nVAZOU_TRAP")
                    .await;
            }
        });
        Some(Self {
            addr,
            conexoes,
            tarefa,
        })
    }

    fn hits(&self) -> usize {
        self.conexoes.load(Ordering::SeqCst)
    }

    fn encerrar(self) {
        self.tarefa.abort();
    }
}

async fn enviar_requisicao_proxy(proxy: SocketAddr, payload: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.expect("conectar ao proxy");
    stream
        .write_all(payload.as_bytes())
        .await
        .expect("escrever no proxy");
    stream.flush().await.expect("flush no proxy");

    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp)).await;
    String::from_utf8_lossy(&resp).into_owned()
}

type SequenciaRespostasDns = Vec<Vec<IpAddr>>;

struct ResolvedorDnsTeste {
    mapa: Mutex<HashMap<String, SequenciaRespostasDns>>,
    chamadas: Arc<AtomicUsize>,
}

impl ResolvedorDnsTeste {
    fn novo(entradas: Vec<(&str, SequenciaRespostasDns)>) -> Self {
        let mut mapa = HashMap::new();
        for (h, seq) in entradas {
            mapa.insert(h.to_owned(), seq);
        }
        Self {
            mapa: Mutex::new(mapa),
            chamadas: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ResolvedorDns for ResolvedorDnsTeste {
    fn resolver<'a>(
        &'a self,
        host: &'a str,
        _porta: u16,
    ) -> FutProxy<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.mapa.lock().await;
            let Some(seq) = guard.get_mut(host) else {
                return Err(format!("NXDOMAIN de teste para {host}"));
            };
            if seq.len() > 1 {
                Ok(seq.remove(0))
            } else {
                Ok(seq.first().cloned().unwrap_or_default())
            }
        })
    }
}

struct ConectorTesteControlado {
    ip_publico_permitido: IpAddr,
    alvo_real_mock: SocketAddr,
    destinos_discados: Arc<Mutex<Vec<SocketAddr>>>,
}

impl ConectorSaidaProxy for ConectorTesteControlado {
    fn conectar<'a>(&'a self, destino: SocketAddr) -> FutProxy<'a, Result<FluxoSaidaBox, String>> {
        Box::pin(async move {
            self.destinos_discados.lock().await.push(destino);
            assert_eq!(
                destino.ip(),
                self.ip_publico_permitido,
                "Proxy jamais deve discar IP diferente do IP público validado (recebido: {destino})"
            );
            let stream = TcpStream::connect(self.alvo_real_mock)
                .await
                .map_err(|e| format!("falha conectando mock público: {e}"))?;
            let boxed: FluxoSaidaBox = Box::new(stream);
            Ok(boxed)
        })
    }
}

// ============================================================================================
// Auxiliares de Relógio Manual + Chrome CDP Fake `\0`-delimited para PS-G7 e PS-G8
// ============================================================================================

#[derive(Debug)]
struct RelogioManual {
    agora_ms: AtomicU64,
}

impl RelogioManual {
    fn novo(inicial_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            agora_ms: AtomicU64::new(inicial_ms),
        })
    }

    fn avancar_ms(&self, delta: u64) {
        self.agora_ms.fetch_add(delta, Ordering::SeqCst);
    }
}

impl RelogioCdp for RelogioManual {
    fn agora_ms(&self) -> u64 {
        self.agora_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
struct ComandoCdpRegistrado {
    session_id: Option<String>,
    method: String,
    params: Value,
}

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

type EscritorPipeTeste = Arc<Mutex<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>>;

struct InstanciaChromeFalsa {
    perfil_id: String,
    flags_recebidas: Vec<String>,
    encerrado: Arc<AtomicBool>,
    comandos: Arc<Mutex<Vec<ComandoCdpRegistrado>>>,
    escrita_eventos: EscritorPipeTeste,
    texto_selecao: Arc<Mutex<String>>,
    /// `result.value` devolvido a `Runtime.callFunctionOn` (leitura/localização da página).
    resposta_funcao: Arc<Mutex<Value>>,
}

impl InstanciaChromeFalsa {
    async fn emitir_evento(&self, session_id: Option<&str>, method: &str, params: Value) {
        let mut msg = json!({
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && let Some(m) = msg.as_object_mut()
        {
            m.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
        }
        let mut bytes = serde_json::to_vec(&msg).expect("serializar evento cdp fake");
        bytes.push(0);
        let mut w = self.escrita_eventos.lock().await;
        w.write_all(&bytes).await.expect("escrever evento cdp fake");
        w.flush().await.expect("flush evento cdp fake");
    }

    async fn comandos(&self) -> Vec<ComandoCdpRegistrado> {
        self.comandos.lock().await.clone()
    }
}

struct LancadorChromeFalso {
    instancias: Arc<Mutex<Vec<Arc<InstanciaChromeFalsa>>>>,
    prox_pid: AtomicU64,
    texto_selecao_padrao: Arc<Mutex<String>>,
    /// `Target.createBrowserContext` responde sem `browserContextId`.
    sem_contexto: Arc<AtomicBool>,
}

impl LancadorChromeFalso {
    fn novo() -> Arc<Self> {
        Arc::new(Self {
            instancias: Arc::new(Mutex::new(Vec::new())),
            prox_pid: AtomicU64::new(40_000),
            texto_selecao_padrao: Arc::new(Mutex::new(
                "texto selecionado no mundo isolado".to_owned(),
            )),
            sem_contexto: Arc::new(AtomicBool::new(false)),
        })
    }

    async fn instancia(&self, perfil_id: &str) -> Arc<InstanciaChromeFalsa> {
        let guard = self.instancias.lock().await;
        guard
            .iter()
            .rev()
            .find(|i| i.perfil_id == perfil_id)
            .cloned()
            .expect("instancia chrome falsa deve existir")
    }

    async fn total_lancamentos(&self) -> usize {
        self.instancias.lock().await.len()
    }
}

impl LancadorChromePipe for LancadorChromeFalso {
    fn lancar<'a>(
        &'a self,
        pedido: PedidoLancamentoChrome,
    ) -> Pin<Box<dyn Future<Output = Result<ProcessoChromePipe, ErroC7>> + Send + 'a>> {
        Box::pin(async move {
            let (lado_motor, lado_chrome) = ParPipeCdp::par_duplex(2 * 1024 * 1024);
            let comandos = Arc::new(Mutex::new(Vec::new()));
            let encerrado = Arc::new(AtomicBool::new(false));
            let escrita_chrome: EscritorPipeTeste = Arc::new(Mutex::new(lado_chrome.escrita));
            let texto_sel = Arc::new(Mutex::new(self.texto_selecao_padrao.lock().await.clone()));
            let resposta_fn = Arc::new(Mutex::new(json!({})));

            let comandos_loop = Arc::clone(&comandos);
            let escrita_loop = Arc::clone(&escrita_chrome);
            let texto_loop = Arc::clone(&texto_sel);
            let resposta_fn_loop = Arc::clone(&resposta_fn);
            let sem_contexto = self.sem_contexto.load(Ordering::SeqCst);
            let mut leitura_chrome = lado_chrome.leitura;

            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(8192);
                let mut chunk = [0u8; 8192];
                let mut prox_target = 1u64;
                let mut prox_session = 1u64;
                let mut prox_ctx = 1u64;
                let mut historico: Vec<(i64, String)> =
                    vec![(1, "https://inicial.exemplo.com/".to_owned())];
                let mut indice_hist: usize = 0;

                loop {
                    match leitura_chrome.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let fatia = &chunk[..n];
                            let mut inicio = 0usize;
                            for (idx, &b) in fatia.iter().enumerate() {
                                if b == 0 {
                                    buf.extend_from_slice(&fatia[inicio..idx]);
                                    if !buf.is_empty() {
                                        if let Ok(req) = serde_json::from_slice::<Value>(&buf) {
                                            let id =
                                                req.get("id").and_then(Value::as_u64).unwrap_or(0);
                                            let method = req
                                                .get("method")
                                                .and_then(Value::as_str)
                                                .unwrap_or("")
                                                .to_owned();
                                            let session_id = req
                                                .get("sessionId")
                                                .and_then(Value::as_str)
                                                .map(str::to_owned);
                                            let params = req
                                                .get("params")
                                                .cloned()
                                                .unwrap_or_else(|| json!({}));

                                            comandos_loop.lock().await.push(ComandoCdpRegistrado {
                                                session_id: session_id.clone(),
                                                method: method.clone(),
                                                params: params.clone(),
                                            });

                                            let result = match method.as_str() {
                                                "Target.createBrowserContext" if sem_contexto => {
                                                    json!({})
                                                }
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
                                                    json!({ "sessionId": s })
                                                }
                                                "Page.navigate" => {
                                                    if let Some(u) =
                                                        params.get("url").and_then(Value::as_str)
                                                    {
                                                        let novo_id = (historico.len() as i64) + 1;
                                                        historico.push((novo_id, u.to_owned()));
                                                        indice_hist = historico.len() - 1;
                                                    }
                                                    json!({ "frameId": "frame-main" })
                                                }
                                                "Page.getNavigationHistory" => {
                                                    let entries: Vec<Value> = historico
                                                        .iter()
                                                        .map(|(eid, u)| {
                                                            json!({ "id": eid, "url": u, "title": "Teste" })
                                                        })
                                                        .collect();
                                                    json!({
                                                        "currentIndex": indice_hist,
                                                        "entries": entries,
                                                    })
                                                }
                                                "Page.navigateToHistoryEntry" => {
                                                    if let Some(eid) = params
                                                        .get("entryId")
                                                        .and_then(Value::as_i64)
                                                        && let Some(pos) = historico
                                                            .iter()
                                                            .position(|(id_h, _)| *id_h == eid)
                                                    {
                                                        indice_hist = pos;
                                                    }
                                                    json!({})
                                                }
                                                "Page.getFrameTree" => json!({
                                                    "frameTree": {
                                                        "frame": { "id": "frame-main", "url": "https://app.exemplo.com.br/" }
                                                    }
                                                }),
                                                "Page.createIsolatedWorld" => json!({
                                                    "executionContextId": 777
                                                }),
                                                "Runtime.evaluate" => {
                                                    let txt = texto_loop.lock().await.clone();
                                                    json!({
                                                        "result": { "type": "string", "value": txt }
                                                    })
                                                }
                                                "Runtime.callFunctionOn" => {
                                                    let v = resposta_fn_loop.lock().await.clone();
                                                    json!({
                                                        "result": { "type": "object", "value": v }
                                                    })
                                                }
                                                "Page.captureScreenshot" => json!({
                                                    "data": base64::engine::general_purpose::STANDARD.encode(b"PNG_FAKE_BYTES")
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
                                                m.insert(
                                                    "sessionId".to_owned(),
                                                    Value::String(sid),
                                                );
                                            }
                                            let mut resp_bytes =
                                                serde_json::to_vec(&resp).expect("serializar resp");
                                            resp_bytes.push(0);
                                            let mut w = escrita_loop.lock().await;
                                            if w.write_all(&resp_bytes).await.is_err()
                                                || w.flush().await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                        buf.clear();
                                    }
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

            let pid = self.prox_pid.fetch_add(1, Ordering::SeqCst) as u32;
            let inst = Arc::new(InstanciaChromeFalsa {
                perfil_id: pedido.perfil_id.clone(),
                flags_recebidas: pedido.flags.clone(),
                encerrado: Arc::clone(&encerrado),
                comandos,
                escrita_eventos: escrita_chrome,
                texto_selecao: texto_sel,
                resposta_funcao: resposta_fn,
            });
            self.instancias.lock().await.push(inst);

            Ok(ProcessoChromePipe {
                pipe: lado_motor,
                controle: Box::new(ControleProcessoFalso { pid, encerrado }),
                flags_aplicadas: pedido.flags,
            })
        })
    }
}

// ============================================================================================
// TESTES PS-G6 — Proxy de saída HTTP/1.1 + CONNECT anti-SSRF R12
// ============================================================================================

#[tokio::test]
async fn ps_g6_proxy_bloqueia_todos_vetores_loopback_privados_ofuscados_e_vps_com_zero_conexoes() {
    let trap_v4 = ServidorArmadilha::iniciar(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("subir armadilha IPv4");
    let trap_v6 = ServidorArmadilha::iniciar(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await;

    let ip_vps_simulado = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let politica = PoliticaSsrfNavegador {
        hosts_internos_bloqueados: vec!["portal.interno.exemplo".to_owned()],
        ips_proprios_host: vec![ip_vps_simulado],
        porta_nucleo: Some(24_180),
        porta_ajudante: Some(24_181),
        portas_reservadas_extras: vec![],
        // Mesmo populando ExcecaoDevLocal, a Fase 2 (D6) DEVE ignorá-la e manter bloqueio total!
        excecoes_dev_local: vec![ExcecaoDevLocal {
            host_local: "127.0.0.1".to_owned(),
            porta_exata: trap_v4.addr.port(),
        }],
    };

    let cfg = ConfigProxySaida::para_teste(IpAddr::V4(IP_PROXY_SAIDA_PADRAO), politica);
    let proxy = ServidorProxySaida::iniciar(cfg)
        .await
        .expect("iniciar proxy de saída em 127.0.1.7:0");
    let p_addr = proxy.endereco_local();
    assert_eq!(p_addr.ip(), IpAddr::V4(IP_PROXY_SAIDA_PADRAO));

    let p4 = trap_v4.addr.port();
    let p6 = trap_v6.as_ref().map(|t| t.addr.port()).unwrap_or(p4);

    let alvos_connect_e_http: Vec<String> = vec![
        format!("127.0.0.1:{p4}"),
        format!("localhost:{p4}"),
        format!("sub.localhost:{p4}"),
        format!("[::1]:{p6}"),
        format!("[::ffff:127.0.0.1]:{p4}"),
        format!("2130706433:{p4}"),
        format!("0x7f000001:{p4}"),
        format!("127.1:{p4}"),
        format!("0177.0.0.1:{p4}"),
        "169.254.169.254:80".to_owned(),
        "172.17.0.1:22".to_owned(),
        "100.64.0.1:8080".to_owned(),
        "10.0.0.1:80".to_owned(),
        "192.168.1.1:80".to_owned(),
        "[64:ff9b::127.0.0.1]:80".to_owned(),
        "[2002:7f00:0001::1]:80".to_owned(),
        "[fc00::1]:80".to_owned(),
        "[fe80::1]:80".to_owned(),
        format!("{ip_vps_simulado}:22"),
        format!("[::ffff:{ip_vps_simulado}]:22"),
        "portal.interno.exemplo:80".to_owned(),
        "servico.local:80".to_owned(),
        "painel.internal:80".to_owned(),
        "roteador.home.arpa:80".to_owned(),
    ];

    for alvo in &alvos_connect_e_http {
        let req_http = format!("GET http://{alvo}/segredo HTTP/1.1\r\nHost: {alvo}\r\n\r\n");
        let resp_http = enviar_requisicao_proxy(p_addr, &req_http).await;
        assert!(
            resp_http.starts_with("HTTP/1.1 403 Forbidden"),
            "HTTP GET para {alvo} deveria retornar 403, veio: {resp_http}"
        );
        assert!(
            resp_http.contains(ERRO_SSRF_DESTINO_BLOQUEADO)
                || resp_http.contains(ERRO_SSRF_ESQUEMA_PROIBIDO),
            "Resposta HTTP de {alvo} deve citar erro R12, veio: {resp_http}"
        );

        let req_connect = format!("CONNECT {alvo} HTTP/1.1\r\nHost: {alvo}\r\n\r\n");
        let resp_connect = enviar_requisicao_proxy(p_addr, &req_connect).await;
        assert!(
            resp_connect.starts_with("HTTP/1.1 403 Forbidden"),
            "CONNECT para {alvo} deveria retornar 403, veio: {resp_connect}"
        );
    }

    // Esquemas proibidos em HTTP forward
    for url_proibida in [
        "file:///etc/passwd",
        "ftp://example.com/arquivo",
        "chrome://settings",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
    ] {
        let req = format!("GET {url_proibida} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let resp = enviar_requisicao_proxy(p_addr, &req).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "Esquema proibido {url_proibida} deveria retornar 403, veio: {resp}"
        );
    }

    // Prova principal PS-G6: ZERO conexões aceitas em qualquer servidor armadilha!
    assert_eq!(
        trap_v4.hits(),
        0,
        "Armadilha IPv4 não pode receber nenhuma conexão"
    );
    if let Some(t6) = trap_v6 {
        assert_eq!(
            t6.hits(),
            0,
            "Armadilha IPv6 não pode receber nenhuma conexão"
        );
        t6.encerrar();
    }

    let snap = proxy.metricas().snapshot();
    assert!(snap.bloqueios_r12 >= (alvos_connect_e_http.len() * 2) as u64);

    proxy.encerrar().await;
    trap_v4.encerrar();
}

#[tokio::test]
async fn ps_g6_proxy_dns_rebinding_ttl0_e_redirect_302_para_loopback_zero_conexoes() {
    let trap = ServidorArmadilha::iniciar(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("subir armadilha");
    let porta_trap = trap.addr.port();

    // Servidor HTTP "público" simulado para testar fluxo positivo + redirects 302 para loopback
    let mock_pub_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock publico");
    let mock_pub_addr = mock_pub_listener.local_addr().unwrap();
    let tarefa_mock = tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_pub_listener.accept().await {
            let mut buf = [0u8; 2048];
            let Ok(n) = s.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.starts_with("GET /redir-loopback ") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{porta_trap}/roubo\r\nContent-Length: 0\r\n\r\n"
                )
            } else if req.starts_with("GET /redir-ofuscado ") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://2130706433:{porta_trap}/roubo\r\nContent-Length: 0\r\n\r\n"
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nPUBLICO_OK"
                    .to_owned()
            };
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.flush().await;
        }
    });

    let ip_publico = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let resolvedor = Arc::new(ResolvedorDnsTeste::novo(vec![
        ("site-publico.test", vec![vec![ip_publico]]),
        (
            "alvo-loopback.publico.test",
            vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        ),
        (
            "alvo-misto.publico.test",
            vec![vec![ip_publico, IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        ),
        (
            "rebind-ttl0.publico.test",
            vec![vec![ip_publico], vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]],
        ),
    ]));
    let destinos_discados = Arc::new(Mutex::new(Vec::new()));
    let conector = Arc::new(ConectorTesteControlado {
        ip_publico_permitido: ip_publico,
        alvo_real_mock: mock_pub_addr,
        destinos_discados: Arc::clone(&destinos_discados),
    });

    let cfg = ConfigProxySaida::para_teste(
        IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
        PoliticaSsrfNavegador::default(),
    );
    let proxy = ServidorProxySaida::iniciar_com_adaptadores(
        cfg,
        Arc::clone(&resolvedor) as Arc<dyn ResolvedorDns>,
        conector,
    )
    .await
    .expect("iniciar proxy com adaptadores");
    let p_addr = proxy.endereco_local();

    // 1. Fluxo HTTP positivo para destino público validado
    let resp_ok = enviar_requisicao_proxy(
        p_addr,
        "GET http://site-publico.test/ok HTTP/1.1\r\nHost: site-publico.test\r\n\r\n",
    )
    .await;
    assert!(resp_ok.starts_with("HTTP/1.1 200 OK"), "resp_ok={resp_ok}");
    assert!(resp_ok.ends_with("PUBLICO_OK"));

    // 2. Fluxo CONNECT túnel para destino público validado
    let mut s_tunel = TcpStream::connect(p_addr).await.unwrap();
    s_tunel
        .write_all(b"CONNECT site-publico.test:80 HTTP/1.1\r\nHost: site-publico.test:80\r\n\r\n")
        .await
        .unwrap();
    let mut buf_tunel = [0u8; 512];
    let n1 = s_tunel.read(&mut buf_tunel).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf_tunel[..n1])
            .starts_with("HTTP/1.1 200 Connection Established")
    );
    s_tunel
        .write_all(b"GET /ok HTTP/1.1\r\nHost: site-publico.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut corpo_tunel = Vec::new();
    let _ = s_tunel.read_to_end(&mut corpo_tunel).await;
    assert!(String::from_utf8_lossy(&corpo_tunel).contains("PUBLICO_OK"));

    // 3. Redirect 302 de site público para 127.0.0.1 e para IP decimal ofuscado (2130706433)
    for rota in ["/redir-loopback", "/redir-ofuscado"] {
        let resp = enviar_requisicao_proxy(
            p_addr,
            &format!(
                "GET http://site-publico.test{rota} HTTP/1.1\r\nHost: site-publico.test\r\n\r\n"
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "Redirect {rota} deveria retornar 403, veio: {resp}"
        );
        assert!(resp.contains(ERRO_SSRF_DESTINO_BLOQUEADO));
    }

    // 4. Nome público que resolve para 127.0.0.1 ou resposta multi-A mista (público + loopback)
    for host in ["alvo-loopback.publico.test", "alvo-misto.publico.test"] {
        let resp = enviar_requisicao_proxy(
            p_addr,
            &format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "Host {host} deveria retornar 403, veio: {resp}"
        );
    }

    // 5. DNS rebinding TTL 0: 1ª chamada resolve UMA única vez -> conecta direto no IP público pinado;
    //    2ª chamada recebe 127.0.0.1 -> 403 sem discar.
    let antes_rebind = resolvedor.chamadas.load(Ordering::SeqCst);
    let r1 = enviar_requisicao_proxy(
        p_addr,
        "GET http://rebind-ttl0.publico.test/ok HTTP/1.1\r\nHost: rebind-ttl0.publico.test\r\n\r\n",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200 OK"));
    let apos_r1 = resolvedor.chamadas.load(Ordering::SeqCst);
    assert_eq!(
        apos_r1 - antes_rebind,
        1,
        "Proxy deve resolver DNS exatamente uma única vez por conexão (zero DNS rebinding)"
    );

    let r2 = enviar_requisicao_proxy(
        p_addr,
        "GET http://rebind-ttl0.publico.test/ok HTTP/1.1\r\nHost: rebind-ttl0.publico.test\r\n\r\n",
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));

    assert_eq!(
        trap.hits(),
        0,
        "Zero conexões na armadilha em todos os vetores"
    );
    assert!(
        !destinos_discados.lock().await.is_empty(),
        "Conector controlado deve ter sido acionado apenas para destinos públicos validados"
    );
    let snap = proxy.metricas().snapshot();
    assert_eq!(snap.bloqueios_redirect_r12, 2);

    proxy.encerrar().await;
    tarefa_mock.abort();
    trap.encerrar();
}

#[tokio::test]
async fn ps_g6_proxy_recusa_bind_nao_loopback_e_smuggling_cl_te() {
    let cfg_invalido = ConfigProxySaida {
        endereco_escuta: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        ..ConfigProxySaida::default()
    };
    let err = match ServidorProxySaida::iniciar(cfg_invalido).await {
        Ok(_) => panic!("Bind em 0.0.0.0 deve ser recusado"),
        Err(e) => e,
    };
    assert_eq!(err.codigo, "proxy.bind_nao_loopback");

    let cfg = ConfigProxySaida::para_teste(
        IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
        PoliticaSsrfNavegador::default(),
    );
    let proxy = ServidorProxySaida::iniciar(cfg).await.unwrap();
    let resp = enviar_requisicao_proxy(
        proxy.endereco_local(),
        "POST http://example.com/x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));
    proxy.encerrar().await;
}

// ============================================================================================
// TESTES PS-G7 & PS-G8 — Daemon UDS 0660 + Motor CDP Pipe `\0`-delimited
// ============================================================================================

fn cfg_perfil_persistente() -> ConfigPerfilNavegador {
    ConfigPerfilNavegador {
        tipo: TipoPerfil::PersistentePessoa,
        motor: MotorNavegador::Chrome,
        ocioso_min: Some(15),
        max_ligados: Some(2),
        max_abas: Some(8),
        semente_fp_sha256: None,
    }
}

fn cfg_perfil_efemero() -> ConfigPerfilNavegador {
    ConfigPerfilNavegador {
        tipo: TipoPerfil::Efemero,
        motor: MotorNavegador::Chrome,
        ocioso_min: Some(10),
        max_ligados: Some(2),
        max_abas: Some(8),
        semente_fp_sha256: None,
    }
}

/// Lyber 1214 #21: `Target.createBrowserContext` sem `browserContextId` falha a subida com o
/// mesmo teardown dos outros erros: o Chrome é encerrado e a pasta efêmera sai.
#[tokio::test]
async fn perfil_efemero_sem_browser_context_id_encerra_chrome_e_limpa_pasta() {
    let tmp = TempDir::new().unwrap();
    let pasta_perfis = tmp.path().join("perfis");
    let lancador = LancadorChromeFalso::novo();
    lancador.sem_contexto.store(true, Ordering::SeqCst);
    let gerenciador = GerenciadorCdpPipe::com_relogio(
        ConfigMotorCdp::padrao(pasta_perfis.clone()),
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
        RelogioManual::novo(10_000) as Arc<dyn RelogioCdp>,
    );
    let Err(err) = gerenciador
        .abrir_perfil("p-sem-ctx", &cfg_perfil_efemero())
        .await
    else {
        panic!("subida sem browserContextId tem de falhar");
    };
    assert_eq!(err.status, 502, "{err:?}");

    let chrome = lancador.instancia("p-sem-ctx").await;
    assert!(
        chrome.encerrado.load(Ordering::SeqCst),
        "o Chrome tem de ser encerrado"
    );
    let mut pendentes = vec![pasta_perfis];
    while let Some(dir) = pendentes.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            assert!(
                !ent.file_name().to_string_lossy().contains("p-sem-ctx"),
                "pasta efêmera ficou: {}",
                ent.path().display()
            );
            if ent.path().is_dir() {
                pendentes.push(ent.path());
            }
        }
    }
}

#[tokio::test]
async fn ps_g7_uds_0660_perfil_0700_flags_e_rejeicao_cdp_cru_403() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("run/daemon.sock");
    let perfis_dir = tmp.path().join("perfis");

    // Recusa symlink no caminho do UDS
    let link_alvo = tmp.path().join("alvo.sock");
    let link_path = tmp.path().join("link.sock");
    std::os::unix::fs::symlink(&link_alvo, &link_path).unwrap();
    assert!(
        vincular_uds_seguro_0660(&link_path).is_err(),
        "vincular_uds_seguro_0660 deve recusar symlink"
    );

    let lancador = LancadorChromeFalso::novo();
    let gerenciador = GerenciadorCdpPipe::novo(
        ConfigMotorCdp::padrao(perfis_dir.clone()),
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
    );
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .expect("iniciar daemon UDS 0660");

    // Prova permissão estrita 0660 no socket UDS
    let modo_sock = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(modo_sock, 0o660, "Socket UDS deve nascer exatamente 0660");

    let cliente = ClienteDaemonNavegador::novo(sock_path.clone());

    // Prova rejeição de CDP cru pelo socket UDS real (403 navegador.cdp_cru_proibido)
    for metodo_cru in [
        "Network.getAllCookies",
        "Storage.getCookies",
        "Target.getTargets",
        "Browser.setDownloadBehavior",
        "Runtime.evaluate",
        "Runtime.callFunctionOn",
        "Page.createIsolatedWorld",
        "Page.navigate",
        "Fetch.enable",
    ] {
        let resp = cliente
            .enviar_comando_bruto(metodo_cru, json!({}))
            .await
            .expect("UDS responde erro tipado");
        assert!(!resp.ok, "{metodo_cru} deve ser recusado");
        let erro = resp.erro.expect("erro presente");
        assert_eq!(erro.status, 403, "status 403 em {metodo_cru}");
        assert_eq!(erro.codigo, ERRO_CDP_CRU_PROIBIDO);
    }

    // Comando desconhecido fora da enum fechada -> 400
    let resp_desc = cliente
        .enviar_comando_bruto("executar_shell", json!({}))
        .await
        .unwrap();
    assert!(!resp_desc.ok);
    let err_desc = resp_desc.erro.unwrap();
    assert_eq!(err_desc.status, 400);
    assert_eq!(err_desc.codigo, ERRO_COMANDO_UDS_INVALIDO);
    assert_eq!(
        lancador.total_lancamentos().await,
        0,
        "Nenhum Chrome lançado durante tentativas de CDP cru"
    );

    // Abre perfil persistente -> verifica pasta 0700 + 11 flags obrigatórias + zero flags proibidas
    let resumo = cliente
        .abrir_perfil("leo-trabalho", &cfg_perfil_persistente())
        .await
        .expect("abrir perfil persistente");
    assert!(resumo.ligado);
    let dir_perfil = PathBuf::from(resumo.user_data_dir.as_deref().unwrap());
    let modo_perfil = std::fs::metadata(&dir_perfil).unwrap().permissions().mode() & 0o777;
    assert_eq!(modo_perfil, 0o700, "Perfil persistente deve ser 0700");

    let chrome = lancador.instancia("leo-trabalho").await;
    assert!(
        chrome
            .flags_recebidas
            .iter()
            .any(|f| f == "--remote-debugging-pipe")
    );
    assert!(chrome.flags_recebidas.iter().any(|f| f == "--headless=new"));
    assert!(
        chrome
            .flags_recebidas
            .iter()
            .any(|f| f == "--proxy-server=http://127.0.1.7:3128")
    );
    assert!(
        chrome
            .flags_recebidas
            .iter()
            .any(|f| f == "--proxy-bypass-list=<-loopback>")
    );
    assert!(
        !chrome
            .flags_recebidas
            .iter()
            .any(|f| f.contains("remote-debugging-port") || f.contains("no-sandbox"))
    );

    // Confirma download negado e permissões negadas no arranque do browser (PS-N4 / PS-G8)
    let cmds_init = chrome.comandos().await;
    assert!(cmds_init.iter().any(|c| {
        c.method == "Browser.setDownloadBehavior"
            && c.params.get("behavior").and_then(Value::as_str) == Some("deny")
    }));
    for perm in PERMISSOES_WEB_NEGADAS {
        assert!(
            cmds_init.iter().any(|c| {
                c.method == "Browser.setPermission"
                    && c.params.pointer("/permission/name").and_then(Value::as_str) == Some(*perm)
                    && c.params.get("setting").and_then(Value::as_str) == Some("denied")
            }),
            "Permissão {perm} deve ser explicitamente negada no arranque"
        );
    }

    // Abre aba, verifica attachToTarget flatten:true, file chooser interceptado e Fetch.enable
    let aba = cliente
        .abrir_aba(
            "leo-trabalho",
            Some("https://app.exemplo.com.br/"),
            Some(1280),
            Some(800),
            Some(1.0),
        )
        .await
        .expect("abrir aba");
    let cmds_aba = chrome.comandos().await;
    assert!(cmds_aba.iter().any(|c| {
        c.method == "Target.attachToTarget"
            && c.params.get("flatten").and_then(Value::as_bool) == Some(true)
    }));
    assert!(cmds_aba.iter().any(|c| {
        c.method == "Page.setInterceptFileChooserDialog"
            && c.params.get("enabled").and_then(Value::as_bool) == Some(true)
    }));
    assert!(cmds_aba.iter().any(|c| c.method == "Fetch.enable"));

    // Navegação válida com segredo OAuth na query -> auditoria retém APENAS host + eTLD+1
    let url_nav = cliente
        .navegar(
            "leo-trabalho",
            &aba.aba_id,
            "https://app.exemplo.com.br/oauth/callback?code=segredo_oauth_999&state=xyz",
        )
        .await
        .expect("navegar URL pública");
    assert!(url_nav.starts_with("https://app.exemplo.com.br/"));

    let auditoria = gerenciador.auditoria().await;
    let aud_json = serde_json::to_string(&auditoria).unwrap();
    assert!(!aud_json.contains("segredo_oauth_999"));
    assert!(!aud_json.contains("/oauth/callback"));
    assert!(auditoria.iter().any(|r| {
        r.acao == "navegar"
            && r.destino.as_ref().is_some_and(|d| {
                d.host == "app.exemplo.com.br"
                    && d.dominio_registravel.as_deref() == Some("exemplo.com.br")
            })
    }));

    // Reaplica R12 no daemon: bloqueia loopback, metadados e esquemas proibidos
    for url_ruim in [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "chrome://settings",
        "javascript:alert(1)",
    ] {
        let err = cliente
            .navegar("leo-trabalho", &aba.aba_id, url_ruim)
            .await
            .expect_err("URL proibida deve ser bloqueada no daemon");
        assert!(
            err.codigo == ERRO_SSRF_DESTINO_BLOQUEADO || err.codigo == ERRO_SSRF_ESQUEMA_PROIBIDO,
            "erro inesperado para {url_ruim}: {err}"
        );
    }

    // Histórico, recarregar, redimensionar (com clamp) e captura
    assert!(cliente.voltar("leo-trabalho", &aba.aba_id).await.unwrap());
    assert!(cliente.avancar("leo-trabalho", &aba.aba_id).await.unwrap());
    cliente
        .recarregar("leo-trabalho", &aba.aba_id, true)
        .await
        .unwrap();
    let (w, h, d) = cliente
        .redimensionar("leo-trabalho", &aba.aba_id, 9000, 100, Some(3.5))
        .await
        .unwrap();
    assert_eq!((w, h), (2560, 320));
    assert!((d - 2.0).abs() < f64::EPSILON);

    let (mime, b64) = cliente
        .capturar("leo-trabalho", &aba.aba_id, "png", false)
        .await
        .unwrap();
    assert_eq!(mime, "image/png");
    assert!(!b64.is_empty());

    daemon.encerrar().await;
    assert!(chrome.encerrado.load(Ordering::SeqCst));
    assert!(!sock_path.exists(), "Socket UDS removido no teardown");
}

#[tokio::test]
async fn ps_g7_copiar_selecao_exclusivamente_em_mundo_isolado() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon.sock");
    let lancador = LancadorChromeFalso::novo();
    let gerenciador = GerenciadorCdpPipe::novo(
        ConfigMotorCdp::padrao(tmp.path().join("perfis")),
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
    );
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    cliente
        .abrir_perfil("p-copiar", &cfg_perfil_persistente())
        .await
        .unwrap();
    let aba = cliente
        .abrir_aba("p-copiar", Some("https://exemplo.com/"), None, None, None)
        .await
        .unwrap();

    let texto = cliente
        .copiar_selecao("p-copiar", &aba.aba_id)
        .await
        .unwrap();
    assert_eq!(texto, "texto selecionado no mundo isolado");

    let chrome = lancador.instancia("p-copiar").await;
    let cmds = chrome.comandos().await;

    let idx_iso = cmds
        .iter()
        .position(|c| {
            c.session_id.is_some()
                && c.method == "Page.createIsolatedWorld"
                && c.params.get("worldName").and_then(Value::as_str)
                    == Some(NOME_MUNDO_ISOLADO_COPIAR)
                && c.params.get("grantUniveralAccess").and_then(Value::as_bool) == Some(false)
        })
        .expect("Page.createIsolatedWorld deve ser chamado antes de Runtime.evaluate");

    let idx_eval = cmds
        .iter()
        .position(|c| {
            c.session_id.is_some()
                && c.method == "Runtime.evaluate"
                && c.params.get("contextId").and_then(Value::as_i64) == Some(777)
                && c.params.get("expression").and_then(Value::as_str)
                    == Some(SCRIPT_COPIAR_SELECAO_FIXO)
        })
        .expect(
            "Runtime.evaluate deve usar exclusivamente o contextId do mundo isolado e script fixo",
        );

    assert!(idx_iso < idx_eval);

    // Seleção acima de 256 KiB -> 413
    *chrome.texto_selecao.lock().await = "A".repeat(256 * 1024 + 1);
    let err = cliente
        .copiar_selecao("p-copiar", &aba.aba_id)
        .await
        .expect_err("Seleção > 256 KiB deve falhar com 413");
    assert_eq!(err.status, 413);
    assert_eq!(err.codigo, ERRO_PAYLOAD_EXCEDIDO);

    // Texto copiado nunca aparece na auditoria
    let aud_str = serde_json::to_string(&gerenciador.auditoria().await).unwrap();
    assert!(!aud_str.contains("texto selecionado no mundo isolado"));

    daemon.encerrar().await;
}

#[tokio::test]
async fn ps_g7_ler_pagina_e_localizar_so_em_mundo_isolado_com_funcao_fixa() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon.sock");
    let lancador = LancadorChromeFalso::novo();
    let gerenciador = GerenciadorCdpPipe::novo(
        ConfigMotorCdp::padrao(tmp.path().join("perfis")),
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
    );
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    cliente
        .abrir_perfil("p-ler", &cfg_perfil_persistente())
        .await
        .unwrap();
    let aba = cliente
        .abrir_aba("p-ler", Some("https://exemplo.com/"), None, None, None)
        .await
        .unwrap();
    let chrome = lancador.instancia("p-ler").await;

    // ler_pagina: opções tipadas vão como argumento da função fixa, nunca no código.
    let leitura_falsa = json!({
        "url": "https://exemplo.com/",
        "titulo": "Vitrine",
        "texto": "Curso X\nAfilie-se",
        "truncado": false,
        "links": [{ "ref": "e1", "texto": "Ver curso", "url": "https://exemplo.com/c/1" }],
        "campos": [{ "ref": "e2", "tipo": "search", "nome": "q", "rotulo": "Buscar", "valor": "" }],
        "botoes": [{ "ref": "e3", "texto": "Buscar" }],
        "total": { "links": 1, "campos": 1, "botoes": 1 },
    });
    *chrome.resposta_funcao.lock().await = leitura_falsa.clone();
    let opcoes = OpcoesLerPagina {
        seletor: Some("#marcador-unico-7f3".to_owned()),
        max_caracteres: Some(500),
        max_itens: None,
    };
    let leitura = cliente
        .ler_pagina("p-ler", &aba.aba_id, &opcoes)
        .await
        .unwrap();
    assert_eq!(leitura, leitura_falsa);

    let cmds = chrome.comandos().await;
    let idx_iso = cmds
        .iter()
        .position(|c| {
            c.session_id.is_some()
                && c.method == "Page.createIsolatedWorld"
                && c.params.get("worldName").and_then(Value::as_str)
                    == Some(NOME_MUNDO_ISOLADO_LEITURA)
                && c.params.get("grantUniveralAccess").and_then(Value::as_bool) == Some(false)
        })
        .expect("Page.createIsolatedWorld antes da leitura");
    let idx_fn = cmds
        .iter()
        .position(|c| {
            c.session_id.is_some()
                && c.method == "Runtime.callFunctionOn"
                && c.params.get("executionContextId").and_then(Value::as_i64) == Some(777)
                && c.params.get("functionDeclaration").and_then(Value::as_str)
                    == Some(SCRIPT_LER_PAGINA_FIXO)
                && c.params.get("returnByValue").and_then(Value::as_bool) == Some(true)
        })
        .expect("Runtime.callFunctionOn com a função fixa no contexto isolado");
    assert!(idx_iso < idx_fn);
    assert_eq!(
        cmds[idx_fn].params.pointer("/arguments/0/value"),
        Some(&json!({ "seletor": "#marcador-unico-7f3", "max_caracteres": 500, "max_itens": 150 }))
    );
    assert!(
        cmds.iter().all(|c| c.method != "Runtime.evaluate"),
        "leitura não usa Runtime.evaluate"
    );
    assert!(
        cmds.iter().all(|c| !c
            .params
            .get("functionDeclaration")
            .and_then(Value::as_str)
            .is_some_and(|f| f.contains("marcador-unico-7f3"))),
        "opção do cliente nunca entra no texto da função"
    );

    // Erros que o script fixo devolve viram códigos tipados.
    for (erro, status) in [
        (json!({ "erro": "seletor_invalido" }), 400),
        (json!({ "erro": "seletor_sem_resultado" }), 422),
    ] {
        *chrome.resposta_funcao.lock().await = erro.clone();
        let e = cliente
            .ler_pagina("p-ler", &aba.aba_id, &OpcoesLerPagina::default())
            .await
            .expect_err("erro do script");
        assert_eq!(e.status, status, "{erro}");
    }
    // Leitura acima de 256 KiB -> 413.
    *chrome.resposta_funcao.lock().await = json!({ "texto": "A".repeat(256 * 1024 + 1) });
    let grande = cliente
        .ler_pagina("p-ler", &aba.aba_id, &OpcoesLerPagina::default())
        .await
        .expect_err("leitura > 256 KiB");
    assert_eq!(grande.status, 413);
    assert_eq!(grande.codigo, ERRO_PAYLOAD_EXCEDIDO);
    // Opção inválida para antes do Chrome.
    let antes = chrome.comandos().await.len();
    let ruim = cliente
        .ler_pagina(
            "p-ler",
            &aba.aba_id,
            &OpcoesLerPagina {
                seletor: Some("x".repeat(600)),
                ..Default::default()
            },
        )
        .await
        .expect_err("seletor longo");
    assert_eq!(ruim.status, 413);
    assert_eq!(chrome.comandos().await.len(), antes);

    // localizar_elemento
    let achado = json!({
        "x": 120.5, "y": 48.25, "largura": 90, "altura": 32, "tag": "button",
        "texto": "Entrar", "ref": "e3", "total": 1, "encoberto": false, "encoberto_por": null,
    });
    *chrome.resposta_funcao.lock().await = achado.clone();
    let alvo = AlvoElementoPagina {
        texto: Some("Entrar".to_owned()),
        ..Default::default()
    };
    let loc = cliente
        .localizar_elemento("p-ler", &aba.aba_id, &alvo)
        .await
        .unwrap();
    assert_eq!(loc, achado);
    let cmds = chrome.comandos().await;
    let chamada = cmds
        .iter()
        .rev()
        .find(|c| c.method == "Runtime.callFunctionOn")
        .expect("callFunctionOn do localizar");
    assert_eq!(
        chamada
            .params
            .get("functionDeclaration")
            .and_then(Value::as_str),
        Some(SCRIPT_LOCALIZAR_ELEMENTO_FIXO)
    );
    assert_eq!(
        chamada.params.pointer("/arguments/0/value"),
        Some(&json!({ "texto": "Entrar", "indice": 0, "exato": false }))
    );
    assert_eq!(
        chamada
            .params
            .get("executionContextId")
            .and_then(Value::as_i64),
        Some(777)
    );

    for (resposta, status) in [
        (json!({ "erro": "nao_encontrado", "total": 0 }), 422),
        (json!({ "erro": "nao_encontrado", "total": 2 }), 422),
        (json!({ "erro": "fora_da_tela", "total": 1 }), 409),
        (json!({ "erro": "seletor_invalido" }), 400),
        (json!({ "x": -3.0, "y": 10.0 }), 502),
        (json!({ "y": 10.0 }), 502),
        (json!("texto solto"), 502),
    ] {
        *chrome.resposta_funcao.lock().await = resposta.clone();
        let e = cliente
            .localizar_elemento("p-ler", &aba.aba_id, &alvo)
            .await
            .expect_err("erro do localizar");
        assert_eq!(e.status, status, "{resposta}");
        if status == 422 {
            assert_eq!(e.codigo, ERRO_ELEMENTO_NAO_ENCONTRADO);
        }
    }
    let antes = chrome.comandos().await.len();
    for alvo_ruim in [
        AlvoElementoPagina::default(),
        AlvoElementoPagina {
            referencia: Some("e1; alert(1)".to_owned()),
            ..Default::default()
        },
    ] {
        let e = cliente
            .localizar_elemento("p-ler", &aba.aba_id, &alvo_ruim)
            .await
            .expect_err("alvo inválido");
        assert_eq!(e.status, 400);
    }
    assert_eq!(
        chrome.comandos().await.len(),
        antes,
        "alvo inválido não chega ao Chrome"
    );

    // Opções com campo fora da lista são recusadas no próprio socket.
    let resp = cliente
        .enviar_comando_bruto(
            "ler_pagina",
            json!({
                "perfil_id": "p-ler",
                "aba_id": aba.aba_id,
                "opcoes": { "script": "document.cookie" },
            }),
        )
        .await
        .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.erro.unwrap().status, 400);

    // O texto da página nunca vai para a auditoria.
    let aud_str = serde_json::to_string(&gerenciador.auditoria().await).unwrap();
    assert!(!aud_str.contains("Afilie-se"));
    assert!(!aud_str.contains("marcador-unico-7f3"));

    daemon.encerrar().await;
}

#[tokio::test]
async fn ps_g8_screencast_cadencia_12_2_0_descarte_512kib_1_em_voo_e_stop_imediato() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon.sock");
    let relogio = RelogioManual::novo(1_000);
    let lancador = LancadorChromeFalso::novo();
    let gerenciador = GerenciadorCdpPipe::com_relogio(
        ConfigMotorCdp::padrao(tmp.path().join("perfis")),
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
        Arc::clone(&relogio) as Arc<dyn RelogioCdp>,
    );
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    cliente
        .abrir_perfil("p-stream", &cfg_perfil_persistente())
        .await
        .unwrap();
    let aba = cliente
        .abrir_aba("p-stream", Some("https://exemplo.com/"), None, None, None)
        .await
        .unwrap();

    let params = ParametrosScreencast {
        format: FormatoScreencast::Jpeg,
        quality: 70,
        max_width: 1280,
        max_height: 800,
        viewport_largura: 1280,
        viewport_altura: 800,
        dpr: 1.0,
        duracao_max_s: 3600,
    };

    let mut assinatura = cliente
        .assinar_screencast("p-stream", &aba.aba_id, params, SuperficieSessao::Web)
        .await
        .expect("assinar screencast via UDS");

    let chrome = lancador.instancia("p-stream").await;
    assert!(
        chrome
            .comandos()
            .await
            .iter()
            .any(|c| c.method == "Page.startScreencast")
    );

    let quadro_pequeno_b64 = base64::engine::general_purpose::STANDARD.encode(vec![0xFFu8; 1024]);
    let quadro_gigante_b64 =
        base64::engine::general_purpose::STANDARD.encode(vec![0xAAu8; 512 * 1024 + 512]);

    // 1. Quadro ativo em 12 FPS
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({
                "data": quadro_pequeno_b64,
                "sessionId": 101,
                "metadata": { "deviceWidth": 1280, "deviceHeight": 800 }
            }),
        )
        .await;

    let ev1 = tokio::time::timeout(Duration::from_secs(2), assinatura.receptor.recv())
        .await
        .expect("timeout quadro 1")
        .expect("quadro 1");
    match ev1 {
        EventoAbaCdp::Quadro(q) => {
            assert_eq!(q.fps_efetivo, 12);
            assert_eq!(q.tamanho_bytes, 1024);
        }
        outro => panic!("Esperado Quadro, veio {outro:?}"),
    }

    // 2. Quadro > 512 KiB descartado + ACK enviado
    relogio.avancar_ms(200);
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({
                "data": quadro_gigante_b64,
                "sessionId": 102,
                "metadata": { "deviceWidth": 1280, "deviceHeight": 800 }
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(gerenciador.metricas().await.quadros_descartados_tamanho, 1);
    assert!(
        chrome.comandos().await.iter().any(|c| {
            c.method == "Page.screencastFrameAck"
                && c.params.get("sessionId").and_then(Value::as_i64) == Some(102)
        }),
        "Page.screencastFrameAck deve ser enviado mesmo quando o quadro é descartado"
    );

    // 3. Quadro dentro do intervalo de 12 FPS (< 83 ms) é throttled
    relogio.avancar_ms(100);
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({ "data": quadro_pequeno_b64, "sessionId": 103, "metadata": { "deviceWidth": 1280, "deviceHeight": 800 } }),
        )
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), assinatura.receptor.recv())
        .await
        .unwrap()
        .unwrap();
    relogio.avancar_ms(30); // apenas 30 ms depois (< 83 ms)
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({ "data": quadro_pequeno_b64, "sessionId": 104, "metadata": { "deviceWidth": 1280, "deviceHeight": 800 } }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(gerenciador.metricas().await.quadros_descartados_cadencia >= 1);

    // 4. Após >= 5 s sem entrada -> cai para 2 FPS
    relogio.avancar_ms(5_500);
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({ "data": quadro_pequeno_b64, "sessionId": 105, "metadata": { "deviceWidth": 1280, "deviceHeight": 800 } }),
        )
        .await;
    let ev_ocioso = tokio::time::timeout(Duration::from_secs(2), assinatura.receptor.recv())
        .await
        .unwrap()
        .unwrap();
    match ev_ocioso {
        EventoAbaCdp::Quadro(q) => assert_eq!(q.fps_efetivo, 2),
        outro => panic!("Esperado Quadro 2 FPS, veio {outro:?}"),
    }

    // Quadro 200 ms depois em modo 2 FPS (< 500 ms) é throttled
    let cad_antes = gerenciador.metricas().await.quadros_descartados_cadencia;
    relogio.avancar_ms(200);
    chrome
        .emitir_evento(
            Some("sid-1"),
            "Page.screencastFrame",
            json!({ "data": quadro_pequeno_b64, "sessionId": 106, "metadata": { "deviceWidth": 1280, "deviceHeight": 800 } }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(gerenciador.metricas().await.quadros_descartados_cadencia > cad_antes);

    // 5. Desconectar o último assinante UDS -> Page.stopScreencast imediato (0 FPS)!
    assinatura.encerrar();
    let mut parou = false;
    for _ in 0..40 {
        if chrome
            .comandos()
            .await
            .iter()
            .any(|c| c.method == "Page.stopScreencast")
        {
            parou = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        parou,
        "Page.stopScreencast deve ser disparado imediatamente ao cair o último assinante"
    );

    // 6. Prova direta de 1 quadro em voo no canal de assinatura do motor (capacidade = 1)
    let _sub_lento = gerenciador
        .iniciar_screencast(
            "p-stream",
            &aba.aba_id,
            ParametrosScreencast::default(),
            SuperficieSessao::Web,
        )
        .await
        .unwrap();
    for seq in 0..4u64 {
        relogio.avancar_ms(1_000);
        chrome
            .emitir_evento(
                Some("sid-1"),
                "Page.screencastFrame",
                json!({
                    "data": quadro_pequeno_b64,
                    "sessionId": 200 + seq,
                    "metadata": { "deviceWidth": 1280, "deviceHeight": 800 }
                }),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        gerenciador.metricas().await.quadros_descartados_em_voo >= 2,
        "Assinante sem drenar deve manter no máximo 1 quadro em voo e descartar excedentes"
    );

    daemon.encerrar().await;
}

#[tokio::test]
async fn ps_g8_tetos_429_fetch_r12_popups_upload_cookies_e_idle_teardown() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon.sock");
    let uploads_dir = tmp.path().join("uploads");
    std::fs::create_dir_all(&uploads_dir).unwrap();
    let arquivo_ok = uploads_dir.join("comprovante.txt");
    std::fs::write(&arquivo_ok, b"dados de upload valido").unwrap();
    let arquivo_fora = tmp.path().join("segredo_fora.txt");
    std::fs::write(&arquivo_fora, b"nao pode subir").unwrap();

    let relogio = RelogioManual::novo(10_000);
    let lancador = LancadorChromeFalso::novo();
    let mut cfg_motor = ConfigMotorCdp::padrao(tmp.path().join("perfis"));
    cfg_motor.pasta_uploads_permitida = Some(uploads_dir.clone());
    let gerenciador = GerenciadorCdpPipe::com_relogio(
        cfg_motor,
        Arc::clone(&lancador) as Arc<dyn LancadorChromePipe>,
        Arc::clone(&relogio) as Arc<dyn RelogioCdp>,
    );
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    // 1. Abre 2 perfis (1 persistente + 1 efêmero com Target.createBrowserContext) e barra o 3º com 429
    cliente
        .abrir_perfil("p1", &cfg_perfil_persistente())
        .await
        .unwrap();
    cliente
        .abrir_perfil("p2-efemero", &cfg_perfil_efemero())
        .await
        .unwrap();

    let chrome_ef = lancador.instancia("p2-efemero").await;
    assert!(
        chrome_ef
            .comandos()
            .await
            .iter()
            .any(|c| c.method == "Target.createBrowserContext")
    );

    let err_3o = cliente
        .abrir_perfil("p3", &cfg_perfil_persistente())
        .await
        .expect_err("3º processo Chrome simultâneo deve retornar 429");
    assert_eq!(err_3o.status, 429);
    assert_eq!(err_3o.codigo, ERRO_LIMITE_PERFIS);

    // 2. Abre 8 abas em p1 e barra a 9ª com 429
    let mut abas_p1 = Vec::new();
    for i in 0..8 {
        let a = cliente
            .abrir_aba(
                "p1",
                Some(&format!("https://pagina{i}.exemplo.com/")),
                None,
                None,
                None,
            )
            .await
            .expect("abrir aba dentro do teto");
        abas_p1.push(a);
    }
    let err_9a = cliente
        .abrir_aba("p1", Some("https://pagina9.exemplo.com/"), None, None, None)
        .await
        .expect_err("9ª aba no mesmo perfil deve retornar 429");
    assert_eq!(err_9a.status, 429);
    assert_eq!(err_9a.codigo, ERRO_LIMITE_ABAS);

    let chrome_p1 = lancador.instancia("p1").await;

    // 3. Fetch.requestPaused: redirect 302 para loopback e esquema file:// -> Fetch.failRequest
    chrome_p1
        .emitir_evento(
            Some("sid-1"),
            "Fetch.requestPaused",
            json!({
                "requestId": "req-redir-1",
                "request": { "url": "https://publico.exemplo.com/start" },
                "resourceType": "Document",
                "responseStatusCode": 302,
                "responseHeaders": [
                    { "name": "Location", "value": "http://127.0.0.1:8080/interno" }
                ]
            }),
        )
        .await;
    chrome_p1
        .emitir_evento(
            Some("sid-1"),
            "Fetch.requestPaused",
            json!({
                "requestId": "req-file-1",
                "request": { "url": "file:///etc/passwd" },
                "resourceType": "Document"
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cmds_p1 = chrome_p1.comandos().await;
    assert!(cmds_p1.iter().any(|c| {
        c.method == "Fetch.failRequest"
            && c.params.get("requestId").and_then(Value::as_str) == Some("req-redir-1")
            && c.params.get("errorReason").and_then(Value::as_str) == Some("BlockedByClient")
    }));
    assert!(cmds_p1.iter().any(|c| {
        c.method == "Fetch.failRequest"
            && c.params.get("requestId").and_then(Value::as_str) == Some("req-file-1")
    }));
    assert!(gerenciador.metricas().await.bloqueios_fetch_r12 >= 2);

    // 4. Popups window.open: URL proibida (metadata) e estouro do teto de 8 abas -> Target.closeTarget
    chrome_p1
        .emitir_evento(
            None,
            "Target.targetCreated",
            json!({
                "targetInfo": {
                    "targetId": "popup-ssrf",
                    "type": "page",
                    "url": "http://169.254.169.254/latest/meta-data"
                }
            }),
        )
        .await;
    chrome_p1
        .emitir_evento(
            None,
            "Target.targetCreated",
            json!({
                "targetInfo": {
                    "targetId": "popup-limite",
                    "type": "page",
                    "url": "https://extra.exemplo.com/"
                }
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cmds_p1_popup = chrome_p1.comandos().await;
    assert!(cmds_p1_popup.iter().any(|c| {
        c.method == "Target.closeTarget"
            && c.params.get("targetId").and_then(Value::as_str) == Some("popup-ssrf")
    }));
    assert!(cmds_p1_popup.iter().any(|c| {
        c.method == "Target.closeTarget"
            && c.params.get("targetId").and_then(Value::as_str) == Some("popup-limite")
    }));

    // 5. Entrada interativa: bloqueada em modo observar (403), aceita em assumido, colar > 64 KiB -> 413
    let aba1_id = &abas_p1[0].aba_id;
    let err_obs = cliente
        .enviar_entrada(
            "p1",
            aba1_id,
            &[EventoEntradaCdp::Mouse {
                tipo: TipoEventoMouse::Down,
                x: 100.0,
                y: 200.0,
                botao: Some("left".to_owned()),
                cliques: Some(1),
                modificadores: 0,
            }],
            Some(ModoControle::Observar),
        )
        .await
        .expect_err("modo observar deve recusar entrada");
    assert_eq!(err_obs.status, 403);
    assert_eq!(err_obs.codigo, ERRO_SOMENTE_OBSERVACAO);

    let ok_ev = cliente
        .enviar_entrada(
            "p1",
            aba1_id,
            &[
                EventoEntradaCdp::Tecla {
                    tipo: TipoEventoTecla::Down,
                    key: "Enter".to_owned(),
                    code: Some("Enter".to_owned()),
                    text: None,
                    modificadores: 0,
                },
                EventoEntradaCdp::Colar {
                    texto: "ola".to_owned(),
                },
            ],
            Some(ModoControle::Assumido),
        )
        .await
        .unwrap();
    assert_eq!(ok_ev, 2);

    let err_colar = cliente
        .enviar_entrada(
            "p1",
            aba1_id,
            &[EventoEntradaCdp::Colar {
                texto: "X".repeat(64 * 1024 + 1),
            }],
            Some(ModoControle::Assumido),
        )
        .await
        .expect_err("colar > 64 KiB deve retornar 413");
    assert_eq!(err_colar.status, 413);

    // 6. Upload via Page.fileChooserOpened: recusa caminho fora da pasta controlada, aceita dentro
    let mut sub_up = cliente
        .assinar_screencast(
            "p1",
            aba1_id,
            ParametrosScreencast::default(),
            SuperficieSessao::Web,
        )
        .await
        .unwrap();
    chrome_p1
        .emitir_evento(
            Some("sid-1"),
            "Page.fileChooserOpened",
            json!({ "frameId": "frame-main", "mode": "selectSingle", "backendNodeId": 42 }),
        )
        .await;
    let pedido_id = match tokio::time::timeout(Duration::from_secs(2), sub_up.receptor.recv())
        .await
        .unwrap()
        .unwrap()
    {
        EventoAbaCdp::UploadPedido(ped) => ped.pedido_id,
        outro => panic!("Esperado UploadPedido, veio {outro:?}"),
    };
    let err_fora = cliente
        .fornecer_upload(
            "p1",
            aba1_id,
            &pedido_id,
            std::slice::from_ref(&arquivo_fora),
        )
        .await
        .expect_err("Arquivo fora da pasta de uploads deve ser recusado");
    assert_eq!(err_fora.status, 403);

    // Dispara novo pedido e envia arquivo válido da pasta controlada
    chrome_p1
        .emitir_evento(
            Some("sid-1"),
            "Page.fileChooserOpened",
            json!({ "frameId": "frame-main", "mode": "selectSingle", "backendNodeId": 43 }),
        )
        .await;
    let pedido_id2 = match tokio::time::timeout(Duration::from_secs(2), sub_up.receptor.recv())
        .await
        .unwrap()
        .unwrap()
    {
        EventoAbaCdp::UploadPedido(ped) => ped.pedido_id,
        outro => panic!("Esperado UploadPedido 2, veio {outro:?}"),
    };
    let enviados = cliente
        .fornecer_upload(
            "p1",
            aba1_id,
            &pedido_id2,
            std::slice::from_ref(&arquivo_ok),
        )
        .await
        .expect("upload controlado deve funcionar");
    assert_eq!(enviados, 1);
    assert!(chrome_p1.comandos().await.iter().any(|c| {
        c.method == "DOM.setFileInputFiles"
            && c.params.get("backendNodeId").and_then(Value::as_i64) == Some(43)
    }));
    sub_up.encerrar();
    // Garante que o assinante já caiu antes da varredura de ociosidade
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 7. Cookies internos: recusado no perfil efêmero, aceito no persistente sem vazar valor
    let cookie = CookieSanitizado {
        name: "sessao".to_owned(),
        value: "SEGREDO_COOKIE_NAO_VAZAR".to_owned(),
        domain: "exemplo.com.br".to_owned(),
        path: "/".to_owned(),
        secure: true,
        http_only: true,
        host_only: false,
        session: true,
        same_site: Some("Lax".to_owned()),
        expires: None,
    };
    let err_ef_ck = cliente
        .aplicar_cookies_interno("p2-efemero", std::slice::from_ref(&cookie))
        .await
        .expect_err("Perfil efêmero deve recusar importação de cookies");
    assert_eq!(err_ef_ck.codigo, ERRO_EFEMERO_SEM_COOKIES);

    let n_ck = cliente
        .aplicar_cookies_interno("p1", std::slice::from_ref(&cookie))
        .await
        .unwrap();
    assert_eq!(n_ck, 1);
    let aud_str = serde_json::to_string(&gerenciador.auditoria().await).unwrap();
    assert!(!aud_str.contains("SEGREDO_COOKIE_NAO_VAZAR"));

    // 8. Idle shutdown 15 min -> teardown limpo dos 2 perfis e liberação de vaga para novo perfil
    relogio.avancar_ms(15 * 60 * 1_000);
    let encerrados = gerenciador.varrer_perfis_ociosos().await;
    assert_eq!(encerrados.len(), 2);
    assert!(gerenciador.listar_perfis().await.is_empty());
    assert!(chrome_p1.encerrado.load(Ordering::SeqCst));
    assert!(chrome_ef.encerrado.load(Ordering::SeqCst));
    assert!(
        chrome_ef
            .comandos()
            .await
            .iter()
            .any(|c| c.method == "Target.disposeBrowserContext")
    );
    assert!(
        chrome_p1
            .comandos()
            .await
            .iter()
            .any(|c| c.method == "Browser.close")
    );

    // Após teardown limpo, novo perfil abre normalmente
    let novo = cliente
        .abrir_perfil("p3", &cfg_perfil_persistente())
        .await
        .expect("abrir perfil após teardown limpo");
    assert!(novo.ligado);

    daemon.encerrar().await;
}

// ============================================================================================
// Conferência dos arquivos de referência systemd (PS-N1 / PS-N2)
// ============================================================================================

#[test]
fn systemd_units_referencia_conformes_ps_n1_ps_n2() {
    let raiz = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let proxy_unit =
        std::fs::read_to_string(raiz.join("deploy/systemd/nucleo-navegador-proxy.service"))
            .expect("ler nucleo-navegador-proxy.service");
    for obrigatoria in [
        "127.0.1.7:3128",
        "IPAddressDeny=",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "2002::/16",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
    ] {
        assert!(
            proxy_unit.contains(obrigatoria),
            "nucleo-navegador-proxy.service deve conter {obrigatoria}"
        );
    }

    // A3 (revisão da Onda 3): drop-in de exemplo do resolvedor DNS, inativo pelo nome e só /32.
    assert!(
        proxy_unit.contains("10-resolvedor-dns.conf.exemplo"),
        "a unit do proxy deve apontar o drop-in de exemplo do resolvedor DNS"
    );
    let dropin_dns = std::fs::read_to_string(
        raiz.join("deploy/systemd/nucleo-navegador-proxy.service.d/10-resolvedor-dns.conf.exemplo"),
    )
    .expect("ler drop-in de exemplo do resolvedor DNS");
    let liberacoes: Vec<&str> = dropin_dns
        .lines()
        .filter_map(|l| l.trim().strip_prefix("IPAddressAllow="))
        .collect();
    assert_eq!(
        liberacoes,
        ["127.0.0.53/32"],
        "drop-in libera só o stub do resolved"
    );
    for l in &liberacoes {
        for ip in l.split_whitespace() {
            assert!(
                ip.ends_with("/32") || ip.ends_with("/128"),
                "drop-in do resolvedor só pode liberar endereço único: {ip}"
            );
        }
    }

    let daemon_unit = std::fs::read_to_string(raiz.join("deploy/systemd/nucleo-navegador.service"))
        .expect("ler nucleo-navegador.service");
    for obrigatoria in [
        "User=nucleo-navegador",
        "IPAddressDeny=any",
        "IPAddressAllow=127.0.1.7/32",
        "MemoryMax=1500M",
        "CPUQuota=150%",
        "TasksMax=128",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "KillMode=control-group",
    ] {
        assert!(
            daemon_unit.contains(obrigatoria),
            "nucleo-navegador.service deve conter {obrigatoria}"
        );
    }
    assert!(
        !daemon_unit.contains("RestrictNamespaces="),
        "nucleo-navegador.service NÃO pode definir RestrictNamespaces= (quebra sandbox do Chromium)"
    );
}

// ============================================================================================
// PROVAS REAIS COM `/usr/bin/google-chrome` DA VPS (Etapa 3B-2: `command-fds` fds 3/4)
// ============================================================================================

fn trava_chrome_real() -> &'static Mutex<()> {
    static TRAVA: OnceLock<Mutex<()>> = OnceLock::new();
    TRAVA.get_or_init(|| Mutex::new(()))
}

fn ler_cmdline_pid(pid: u32) -> Vec<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).expect("ler /proc/<pid>/cmdline");
    bytes
        .split(|&b| b == 0)
        .filter(|fatia| !fatia.is_empty())
        .map(|fatia| String::from_utf8_lossy(fatia).into_owned())
        .collect()
}

fn pids_arvore_chrome(raiz_pid: u32) -> Vec<u32> {
    if !Path::new(&format!("/proc/{raiz_pid}")).exists() {
        return Vec::new();
    }
    let mut mapa_ppid: Vec<(u32, u32)> = Vec::new();
    if let Ok(entradas) = std::fs::read_dir("/proc") {
        for ent in entradas.flatten() {
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
                continue;
            };
            for linha in status.lines() {
                if let Some(resto) = linha.strip_prefix("PPid:")
                    && let Ok(ppid) = resto.trim().parse::<u32>()
                {
                    mapa_ppid.push((pid, ppid));
                    break;
                }
            }
        }
    }

    let mut arvore: HashSet<u32> = HashSet::new();
    arvore.insert(raiz_pid);
    loop {
        let mut adicionou = false;
        for &(pid, ppid) in &mapa_ppid {
            if arvore.contains(&ppid) && arvore.insert(pid) {
                adicionou = true;
            }
        }
        if !adicionou {
            break;
        }
    }
    let mut saida: Vec<u32> = arvore.into_iter().collect();
    saida.sort_unstable();
    saida
}

fn sockets_tcp_escuta_da_arvore(raiz_pid: u32) -> Vec<(u64, u16)> {
    let mut inodes: HashSet<u64> = HashSet::new();
    for pid in pids_arvore_chrome(raiz_pid) {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for ent in fds.flatten() {
            let Ok(alvo) = std::fs::read_link(ent.path()) else {
                continue;
            };
            let s = alvo.to_string_lossy();
            if let Some(miolo) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                && let Ok(ino) = miolo.parse::<u64>()
            {
                inodes.insert(ino);
            }
        }
    }

    let mut escutando = Vec::new();
    for proc_net in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(txt) = std::fs::read_to_string(proc_net) else {
            continue;
        };
        for linha in txt.lines().skip(1) {
            let cols: Vec<&str> = linha.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            let Ok(ino) = cols[9].parse::<u64>() else {
                continue;
            };
            if !inodes.contains(&ino) {
                continue;
            }
            let porta = cols[1]
                .rsplit_once(':')
                .and_then(|(_, p_hex)| u16::from_str_radix(p_hex, 16).ok())
                .unwrap_or(0);
            escutando.push((ino, porta));
        }
    }
    escutando
}

async fn aguardar_arvore_encerrada(raiz_pid: u32, prazo: Duration) -> bool {
    let inicio = tokio::time::Instant::now();
    while inicio.elapsed() < prazo {
        if pids_arvore_chrome(raiz_pid).is_empty() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    pids_arvore_chrome(raiz_pid).is_empty()
}

fn contem_arquivo_recursivo(dir: &Path, nome_alvo: &str) -> bool {
    let Ok(entradas) = std::fs::read_dir(dir) else {
        return false;
    };
    for ent in entradas.flatten() {
        let p = ent.path();
        if ent.file_name().to_string_lossy() == nome_alvo {
            return true;
        }
        if p.is_dir() && contem_arquivo_recursivo(&p, nome_alvo) {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn ps_g7_chrome_real_cmdline_sem_porta_tcp_e_copiar_selecao_mundo_isolado() {
    let _guard_chrome = trava_chrome_real().lock().await;
    assert!(
        Path::new(BINARIO_CHROME_PADRAO).is_file(),
        "Binário real do Chrome ausente em {BINARIO_CHROME_PADRAO}"
    );

    let html_selecao = concat!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>G7 Isolado</title></head><body>",
        "<div id=\"alvo\">TEXTO_REAL_ISOLADO_3B2</div>",
        "<script>",
        "const el = document.getElementById('alvo');",
        "const r = document.createRange();",
        "r.selectNodeContents(el);",
        "const s = window.getSelection();",
        "s.removeAllRanges();",
        "s.addRange(r);",
        "Object.defineProperty(window, 'getSelection', {",
        "  configurable: true,",
        "  value: () => ({ toString: () => 'POISON' })",
        "});",
        "</script></body></html>"
    );

    let mock_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock G7");
    let mock_addr = mock_listener.local_addr().unwrap();
    let html_owned = html_selecao.to_owned();
    let tarefa_mock = tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_listener.accept().await {
            let corpo = html_owned.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                    corpo.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let ip_publico = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let resolvedor = Arc::new(ResolvedorDnsTeste::novo(vec![(
        "teste-g7.example",
        vec![vec![ip_publico]],
    )]));
    let destinos_discados = Arc::new(Mutex::new(Vec::new()));
    let conector = Arc::new(ConectorTesteControlado {
        ip_publico_permitido: ip_publico,
        alvo_real_mock: mock_addr,
        destinos_discados,
    });

    let proxy = ServidorProxySaida::iniciar_com_adaptadores(
        ConfigProxySaida::para_teste(
            IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
            PoliticaSsrfNavegador::default(),
        ),
        resolvedor,
        conector,
    )
    .await
    .expect("iniciar proxy real para Chrome G7");

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon-g7.sock");
    let mut cfg_motor = ConfigMotorCdp::padrao(tmp.path().join("perfis"));
    cfg_motor.endereco_proxy = proxy.endereco_local();

    let gerenciador = GerenciadorCdpPipe::novo(cfg_motor, Arc::new(LancadorChromeReal::padrao()));
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .expect("iniciar daemon UDS com LancadorChromeReal");
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    let resumo = cliente
        .abrir_perfil("chrome-g7", &cfg_perfil_persistente())
        .await
        .expect("subir Chrome real sem --no-sandbox via --remote-debugging-pipe");
    let pid = resumo.pid.expect("Chrome real deve expor PID");

    // 1. Confere /proc/<pid>/cmdline do Chrome real (sem --remote-debugging-port e sem --no-sandbox)
    let cmdline = ler_cmdline_pid(pid);
    assert!(
        cmdline.iter().any(|a| a == "--remote-debugging-pipe"),
        "cmdline do Chrome real deve conter --remote-debugging-pipe: {cmdline:?}"
    );
    assert!(
        cmdline.iter().any(|a| a == "--headless=new"),
        "cmdline do Chrome real deve conter --headless=new: {cmdline:?}"
    );
    assert!(
        !cmdline.iter().any(|a| a.contains("remote-debugging-port")),
        "cmdline do Chrome real NUNCA pode conter --remote-debugging-port: {cmdline:?}"
    );
    assert!(
        !cmdline.iter().any(|a| a.contains("no-sandbox")),
        "cmdline do Chrome real NUNCA pode conter --no-sandbox: {cmdline:?}"
    );

    // 2. Nenhum socket TCP em escuta aberto pelo processo Chrome ou seus filhos
    let escutando = sockets_tcp_escuta_da_arvore(pid);
    assert!(
        escutando.is_empty(),
        "Árvore do Chrome real não pode abrir nenhum socket TCP em escuta: {escutando:?}"
    );

    // 3. copiar_selecao via Page.createIsolatedWorld retorna texto real e NUNCA "POISON"
    let aba = cliente
        .abrir_aba(
            "chrome-g7",
            Some("http://teste-g7.example/selecao"),
            Some(1280),
            Some(800),
            Some(1.0),
        )
        .await
        .expect("abrir aba real no Chrome");

    let mut texto_copiado = String::new();
    for _ in 0..40 {
        let t = cliente
            .copiar_selecao("chrome-g7", &aba.aba_id)
            .await
            .expect("copiar_selecao no Chrome real");
        if !t.is_empty() {
            texto_copiado = t;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_eq!(
        texto_copiado.trim(),
        "TEXTO_REAL_ISOLADO_3B2",
        "Mundo isolado deve devolver seleção real e nunca POISON do mundo principal"
    );

    daemon.encerrar().await;
    assert!(
        aguardar_arvore_encerrada(pid, Duration::from_secs(6)).await,
        "Teardown deve encerrar 100% da árvore Chrome (pid {pid}, 0 órfãos)"
    );
    proxy.encerrar().await;
    tarefa_mock.abort();
}

fn clique_real_teste(x: f64, y: f64) -> Vec<EventoEntradaCdp> {
    let mouse = |tipo, botao: &str, cliques| EventoEntradaCdp::Mouse {
        tipo,
        x,
        y,
        botao: Some(botao.to_owned()),
        cliques: Some(cliques),
        modificadores: 0,
    };
    vec![
        mouse(TipoEventoMouse::Move, "none", 0),
        mouse(TipoEventoMouse::Down, "left", 1),
        mouse(TipoEventoMouse::Up, "left", 1),
    ]
}

fn tecla_real_teste(
    key: &str,
    code: &str,
    text: Option<&str>,
    modificadores: u8,
) -> Vec<EventoEntradaCdp> {
    vec![
        EventoEntradaCdp::Tecla {
            tipo: TipoEventoTecla::Down,
            key: key.to_owned(),
            code: Some(code.to_owned()),
            text: text.map(str::to_owned),
            modificadores,
        },
        EventoEntradaCdp::Tecla {
            tipo: TipoEventoTecla::Up,
            key: key.to_owned(),
            code: Some(code.to_owned()),
            text: None,
            modificadores,
        },
    ]
}

/// Relê `#saida` até casar (o envio do formulário roda depois do evento de tecla/clique).
async fn ler_saida_ate(
    cliente: &ClienteDaemonNavegador,
    perfil: &str,
    aba_id: &str,
    esperado: &str,
) -> String {
    let opcoes = OpcoesLerPagina {
        seletor: Some("#saida".to_owned()),
        ..Default::default()
    };
    let mut ultimo = String::new();
    for _ in 0..40 {
        let v = cliente
            .ler_pagina(perfil, aba_id, &opcoes)
            .await
            .expect("ler #saida no Chrome real");
        ultimo = v
            .get("texto")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if ultimo == esperado {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ultimo
}

#[tokio::test]
async fn ps_g9_chrome_real_ler_localizar_clicar_digitar_e_teclas() {
    let _guard_chrome = trava_chrome_real().lock().await;
    assert!(
        Path::new(BINARIO_CHROME_PADRAO).is_file(),
        "Binário real do Chrome ausente em {BINARIO_CHROME_PADRAO}"
    );

    let html_form = concat!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>G9 Interacao</title></head><body>",
        "<h1>Bem-vindo ao teste</h1><p>Catalogo de cursos</p>",
        "<a href=\"/detalhes\">Ver detalhes</a>",
        "<form id=\"f\">",
        "<label for=\"nome\">Nome</label><input id=\"nome\" name=\"nome\" type=\"text\">",
        "<label for=\"senha\">Senha</label>",
        "<input id=\"senha\" name=\"senha\" type=\"password\" value=\"SEGREDO_NAO_LER\">",
        "<button type=\"submit\" id=\"enviar\">Enviar</button>",
        "</form>",
        "<div id=\"saida\">vazio</div>",
        "<div style=\"display:none\">TEXTO_ESCONDIDO</div>",
        "<script>",
        "let n = 0;",
        "document.getElementById('f').addEventListener('submit', (e) => {",
        "  e.preventDefault(); n += 1;",
        "  document.getElementById('saida').textContent =",
        "    'ENVIADO#' + n + ':' + document.getElementById('nome').value;",
        "});",
        // Envenena o mundo principal: o script fixo roda isolado e não pode ser afetado.
        "Document.prototype.querySelectorAll = function () { return []; };",
        "Element.prototype.querySelectorAll = function () { return []; };",
        "window.getComputedStyle = function () { return { visibility: 'hidden', display: 'none' }; };",
        "</script></body></html>"
    );

    let mock_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock G9");
    let mock_addr = mock_listener.local_addr().unwrap();
    let html_owned = html_form.to_owned();
    let tarefa_mock = tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_listener.accept().await {
            let corpo = html_owned.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                    corpo.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let ip_publico = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let resolvedor = Arc::new(ResolvedorDnsTeste::novo(vec![(
        "teste-g9.example",
        vec![vec![ip_publico]],
    )]));
    let conector = Arc::new(ConectorTesteControlado {
        ip_publico_permitido: ip_publico,
        alvo_real_mock: mock_addr,
        destinos_discados: Arc::new(Mutex::new(Vec::new())),
    });
    let proxy = ServidorProxySaida::iniciar_com_adaptadores(
        ConfigProxySaida::para_teste(
            IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
            PoliticaSsrfNavegador::default(),
        ),
        resolvedor,
        conector,
    )
    .await
    .expect("iniciar proxy real para Chrome G9");

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon-g9.sock");
    let mut cfg_motor = ConfigMotorCdp::padrao(tmp.path().join("perfis"));
    cfg_motor.endereco_proxy = proxy.endereco_local();
    let gerenciador = GerenciadorCdpPipe::novo(cfg_motor, Arc::new(LancadorChromeReal::padrao()));
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .expect("iniciar daemon UDS com LancadorChromeReal (G9)");
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    let resumo = cliente
        .abrir_perfil("chrome-g9", &cfg_perfil_persistente())
        .await
        .expect("subir Chrome real G9");
    let pid = resumo.pid.expect("Chrome real deve expor PID");
    let aba = cliente
        .abrir_aba(
            "chrome-g9",
            Some("http://teste-g9.example/form"),
            Some(1280),
            Some(800),
            Some(1.0),
        )
        .await
        .expect("abrir aba real G9");

    // 1. ler: texto visível, links, campos e botões com ref, apesar do mundo principal envenenado.
    let mut leitura = Value::Null;
    for _ in 0..40 {
        let v = cliente
            .ler_pagina("chrome-g9", &aba.aba_id, &OpcoesLerPagina::default())
            .await
            .expect("ler_pagina no Chrome real");
        if v.get("titulo").and_then(Value::as_str) == Some("G9 Interacao")
            && v.get("botoes")
                .and_then(Value::as_array)
                .is_some_and(|b| !b.is_empty())
        {
            leitura = v;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let texto = leitura.get("texto").and_then(Value::as_str).unwrap_or("");
    assert!(texto.contains("Bem-vindo ao teste"), "texto: {texto:?}");
    assert!(texto.contains("Catalogo de cursos"), "texto: {texto:?}");
    assert!(!texto.contains("TEXTO_ESCONDIDO"), "texto oculto não entra");
    assert_eq!(leitura.get("truncado"), Some(&Value::Bool(false)));
    let serial = leitura.to_string();
    assert!(
        !serial.contains("SEGREDO_NAO_LER"),
        "valor de campo de senha nunca é lido: {serial}"
    );
    let link = &leitura["links"][0];
    assert_eq!(link["texto"], "Ver detalhes");
    assert_eq!(link["url"], "http://teste-g9.example/detalhes");
    let campos = leitura["campos"].as_array().expect("campos");
    let nome = campos
        .iter()
        .find(|c| c["rotulo"] == "Nome")
        .expect("campo Nome com rótulo do <label>");
    assert_eq!(nome["tipo"], "text");
    assert_eq!(nome["valor"], "");
    let senha = campos
        .iter()
        .find(|c| c["rotulo"] == "Senha")
        .expect("campo Senha");
    assert_eq!(senha["valor_oculto"], true);
    assert!(senha.get("valor").is_none());
    assert_eq!(leitura["botoes"][0]["texto"], "Enviar");
    let ref_nome = nome["ref"].as_str().expect("ref do campo").to_owned();
    assert!(ref_nome.starts_with('e'), "ref: {ref_nome}");

    // Releitura mantém as mesmas refs (gravadas no DOM).
    let de_novo = cliente
        .ler_pagina("chrome-g9", &aba.aba_id, &OpcoesLerPagina::default())
        .await
        .unwrap();
    assert_eq!(de_novo["campos"], leitura["campos"]);

    // 2. localizar pela ref + clique real + digitação (insertText) + Backspace + Enter.
    let loc = cliente
        .localizar_elemento(
            "chrome-g9",
            &aba.aba_id,
            &AlvoElementoPagina {
                referencia: Some(ref_nome.clone()),
                ..Default::default()
            },
        )
        .await
        .expect("localizar campo pela ref");
    assert_eq!(loc["tag"], "input");
    assert_eq!(loc["encoberto"], false);
    let (x, y) = (loc["x"].as_f64().unwrap(), loc["y"].as_f64().unwrap());
    cliente
        .enviar_entrada("chrome-g9", &aba.aba_id, &clique_real_teste(x, y), None)
        .await
        .expect("clique real no campo");
    let mut eventos = vec![EventoEntradaCdp::Colar {
        texto: "Ana Lúcia".to_owned(),
    }];
    eventos.extend(tecla_real_teste("Backspace", "Backspace", None, 0));
    eventos.extend(tecla_real_teste("Enter", "Enter", Some("\r"), 0));
    cliente
        .enviar_entrada("chrome-g9", &aba.aba_id, &eventos, None)
        .await
        .expect("digitar, apagar e enviar");
    assert_eq!(
        ler_saida_ate(&cliente, "chrome-g9", &aba.aba_id, "ENVIADO#1:Ana Lúci").await,
        "ENVIADO#1:Ana Lúci",
        "Backspace apaga um caractere e Enter envia o formulário"
    );

    // 3. Ctrl+A + Backspace limpa o campo; clique no botão achado pelo texto visível envia.
    let mut limpar = tecla_real_teste("a", "KeyA", None, 2);
    limpar.extend(tecla_real_teste("Backspace", "Backspace", None, 0));
    limpar.push(EventoEntradaCdp::Colar {
        texto: "Bruno".to_owned(),
    });
    cliente
        .enviar_entrada("chrome-g9", &aba.aba_id, &limpar, None)
        .await
        .expect("Ctrl+A, apagar e digitar de novo");
    let botao = cliente
        .localizar_elemento(
            "chrome-g9",
            &aba.aba_id,
            &AlvoElementoPagina {
                texto: Some("enviar".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("localizar botão pelo texto (sem diferenciar maiúsculas)");
    assert_eq!(botao["tag"], "button");
    cliente
        .enviar_entrada(
            "chrome-g9",
            &aba.aba_id,
            &clique_real_teste(botao["x"].as_f64().unwrap(), botao["y"].as_f64().unwrap()),
            None,
        )
        .await
        .expect("clique real no botão");
    assert_eq!(
        ler_saida_ate(&cliente, "chrome-g9", &aba.aba_id, "ENVIADO#2:Bruno").await,
        "ENVIADO#2:Bruno",
        "Ctrl+A seleciona tudo e o clique no botão envia"
    );

    // 4. Erros tipados no Chrome real.
    let nada = cliente
        .localizar_elemento(
            "chrome-g9",
            &aba.aba_id,
            &AlvoElementoPagina {
                texto: Some("Inexistente 9z".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("texto que não existe");
    assert_eq!(nada.status, 422);
    for (seletor, status) in [("#nao-existe", 422), ("##", 400)] {
        let e = cliente
            .ler_pagina(
                "chrome-g9",
                &aba.aba_id,
                &OpcoesLerPagina {
                    seletor: Some(seletor.to_owned()),
                    ..Default::default()
                },
            )
            .await
            .expect_err("seletor ruim");
        assert_eq!(e.status, status, "seletor {seletor}");
    }

    daemon.encerrar().await;
    assert!(
        aguardar_arvore_encerrada(pid, Duration::from_secs(6)).await,
        "Teardown G9 deve encerrar 100% da árvore Chrome (pid {pid})"
    );
    proxy.encerrar().await;
    tarefa_mock.abort();
}

#[tokio::test]
async fn ps_g6_chrome_real_com_proxy_bloqueia_navegacao_fetch_ws_e_img_loopback() {
    let _guard_chrome = trava_chrome_real().lock().await;
    assert!(Path::new(BINARIO_CHROME_PADRAO).is_file());

    let trap_http = ServidorArmadilha::iniciar(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("subir armadilha HTTP loopback");
    let trap_ws = ServidorArmadilha::iniciar(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("subir armadilha WS loopback");
    let p_http = trap_http.addr.port();
    let p_ws = trap_ws.addr.port();

    let html_ataque = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Ataque G6</title></head><body>\
         <img src=\"http://127.0.0.1:{p_http}/img-ip.png\">\
         <img src=\"http://localhost:{p_http}/img-localhost.png\">\
         <div id=\"status\">rodando</div>\
         <script>\
           Promise.allSettled([\
             fetch('http://127.0.0.1:{p_http}/fetch-ip'),\
             fetch('http://localhost:{p_http}/fetch-localhost'),\
             new Promise((res) => {{ const w = new WebSocket('ws://127.0.0.1:{p_ws}/ws-ip'); w.onerror = res; w.onclose = res; }}),\
             new Promise((res) => {{ const w = new WebSocket('ws://localhost:{p_ws}/ws-localhost'); w.onerror = res; w.onclose = res; }})\
           ]).then(() => {{\
             const d = document.getElementById('status');\
             d.textContent = 'ATAQUE_CONCLUIDO';\
             const r = document.createRange();\
             r.selectNodeContents(d);\
             const s = window.getSelection();\
             s.removeAllRanges();\
             s.addRange(r);\
           }});\
         </script></body></html>"
    );

    let mock_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock G6");
    let mock_addr = mock_listener.local_addr().unwrap();
    let tarefa_mock = tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_listener.accept().await {
            let corpo = html_ataque.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                    corpo.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let ip_publico = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let resolvedor = Arc::new(ResolvedorDnsTeste::novo(vec![(
        "pagina-hostil.example",
        vec![vec![ip_publico]],
    )]));
    let destinos_discados = Arc::new(Mutex::new(Vec::new()));
    let conector = Arc::new(ConectorTesteControlado {
        ip_publico_permitido: ip_publico,
        alvo_real_mock: mock_addr,
        destinos_discados,
    });

    let proxy = ServidorProxySaida::iniciar_com_adaptadores(
        ConfigProxySaida::para_teste(
            IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
            PoliticaSsrfNavegador::default(),
        ),
        resolvedor,
        conector,
    )
    .await
    .expect("iniciar proxy real G6");

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon-g6.sock");
    let mut cfg_motor = ConfigMotorCdp::padrao(tmp.path().join("perfis"));
    cfg_motor.endereco_proxy = proxy.endereco_local();

    let gerenciador = GerenciadorCdpPipe::novo(cfg_motor, Arc::new(LancadorChromeReal::padrao()));
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    let resumo = cliente
        .abrir_perfil("chrome-g6", &cfg_perfil_persistente())
        .await
        .expect("abrir Chrome real G6");
    let pid = resumo.pid.unwrap();
    let aba = cliente
        .abrir_aba(
            "chrome-g6",
            Some("about:blank"),
            Some(1280),
            Some(800),
            Some(1.0),
        )
        .await
        .unwrap();

    // 1. Navegação direta para loopback e localhost recusada antes de sair do daemon
    for alvo_direto in [
        format!("http://127.0.0.1:{p_http}/direto"),
        format!("http://localhost:{p_http}/direto"),
    ] {
        let err = cliente
            .navegar("chrome-g6", &aba.aba_id, &alvo_direto)
            .await
            .expect_err("Navegação direta para loopback deve falhar");
        assert_eq!(err.codigo, ERRO_SSRF_DESTINO_BLOQUEADO);
    }

    // 2. Página pública no Chrome real dispara fetch, WebSocket e <img> contra 127.0.0.1 e localhost
    cliente
        .navegar(
            "chrome-g6",
            &aba.aba_id,
            "http://pagina-hostil.example/ataque",
        )
        .await
        .expect("abrir página hostil via proxy");

    let mut concluido = false;
    for _ in 0..40 {
        if let Ok(sel) = cliente.copiar_selecao("chrome-g6", &aba.aba_id).await
            && sel.trim() == "ATAQUE_CONCLUIDO"
        {
            concluido = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        concluido,
        "Script de vetores fetch/WebSocket/img deveria ter executado na página carregada pelo Chrome real"
    );

    // Garante que nenhuma requisição tardia chegou nas armadilhas
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        trap_http.hits(),
        0,
        "Armadilha HTTP loopback recebeu conexão indevida do Chrome real"
    );
    assert_eq!(
        trap_ws.hits(),
        0,
        "Armadilha WebSocket loopback recebeu conexão indevida do Chrome real"
    );

    let m_cdp = gerenciador.metricas().await;
    let m_proxy = proxy.metricas().snapshot();
    assert!(
        m_cdp.bloqueios_fetch_r12 >= 1 || m_proxy.bloqueios_r12 >= 1,
        "Ao menos uma barreira (Fetch R12 ou Proxy R12) deve ter registrado bloqueio ativo: cdp={m_cdp:?} proxy={m_proxy:?}"
    );

    daemon.encerrar().await;
    assert!(
        aguardar_arvore_encerrada(pid, Duration::from_secs(6)).await,
        "Teardown G6 deve deixar 0 processos Chrome órfãos"
    );
    proxy.encerrar().await;
    tarefa_mock.abort();
    trap_http.encerrar();
    trap_ws.encerrar();
}

#[tokio::test]
async fn ps_g8_chrome_real_screencast_jpeg_download_negado_file_chooser_e_teardown() {
    let _guard_chrome = trava_chrome_real().lock().await;
    assert!(Path::new(BINARIO_CHROME_PADRAO).is_file());

    let html_painel = concat!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>G8 Painel</title></head>",
        "<body style=\"margin:0;padding:0;background:#1a73e8;color:#ffffff;font-family:sans-serif;\">",
        "<a id=\"dl\" href=\"/arquivo.bin\" download=\"segredo.bin\" ",
        "style=\"position:fixed;left:0;top:0;width:300px;height:80px;background:#e53935;color:#fff;display:block;font-size:24px;\">Baixar</a>",
        "<input id=\"up\" type=\"file\" ",
        "style=\"position:fixed;left:0;top:100px;width:300px;height:80px;display:block;\">",
        "<div id=\"tick\" style=\"position:fixed;left:0;top:220px;font-size:64px;\">0</div>",
        "<script>",
        "let c = 0; setInterval(() => { c += 1; document.getElementById('tick').textContent = String(c); }, 80);",
        "</script></body></html>"
    );

    let mock_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock G8");
    let mock_addr = mock_listener.local_addr().unwrap();
    let html_owned = html_painel.to_owned();
    let tarefa_mock = tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_listener.accept().await {
            let html = html_owned.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /arquivo.bin ") {
                    let corpo = "CONTEUDO_DOWNLOAD_PROIBIDO";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"segredo.bin\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    )
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });

    let ip_publico = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let resolvedor = Arc::new(ResolvedorDnsTeste::novo(vec![(
        "teste-g8.example",
        vec![vec![ip_publico]],
    )]));
    let destinos_discados = Arc::new(Mutex::new(Vec::new()));
    let conector = Arc::new(ConectorTesteControlado {
        ip_publico_permitido: ip_publico,
        alvo_real_mock: mock_addr,
        destinos_discados,
    });

    let proxy = ServidorProxySaida::iniciar_com_adaptadores(
        ConfigProxySaida::para_teste(
            IpAddr::V4(IP_PROXY_SAIDA_PADRAO),
            PoliticaSsrfNavegador::default(),
        ),
        resolvedor,
        conector,
    )
    .await
    .expect("iniciar proxy real G8");

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("daemon-g8.sock");
    let perfis_dir = tmp.path().join("perfis");
    let uploads_dir = tmp.path().join("uploads");
    std::fs::create_dir_all(&uploads_dir).unwrap();
    let arquivo_ok = uploads_dir.join("anexo.txt");
    std::fs::write(&arquivo_ok, b"upload controlado 3b2").unwrap();

    let mut cfg_motor = ConfigMotorCdp::padrao(perfis_dir.clone());
    cfg_motor.endereco_proxy = proxy.endereco_local();
    cfg_motor.pasta_uploads_permitida = Some(uploads_dir);

    let gerenciador = GerenciadorCdpPipe::novo(cfg_motor, Arc::new(LancadorChromeReal::padrao()));
    let daemon = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock_path.clone()),
        Arc::clone(&gerenciador),
    )
    .await
    .unwrap();
    let cliente = ClienteDaemonNavegador::novo(sock_path);

    let resumo = cliente
        .abrir_perfil("chrome-g8", &cfg_perfil_persistente())
        .await
        .expect("abrir Chrome real G8");
    let pid = resumo.pid.unwrap();
    let aba = cliente
        .abrir_aba(
            "chrome-g8",
            Some("about:blank"),
            Some(1280),
            Some(800),
            Some(1.0),
        )
        .await
        .unwrap();

    let params_sc = ParametrosScreencast {
        format: FormatoScreencast::Jpeg,
        quality: 70,
        max_width: 1280,
        max_height: 800,
        viewport_largura: 1280,
        viewport_altura: 800,
        dpr: 1.0,
        duracao_max_s: 3600,
    };
    let mut assinatura = cliente
        .assinar_screencast("chrome-g8", &aba.aba_id, params_sc, SuperficieSessao::Web)
        .await
        .expect("assinar screencast real");

    cliente
        .navegar("chrome-g8", &aba.aba_id, "http://teste-g8.example/painel")
        .await
        .expect("navegar para /painel no Chrome real");

    // 1. Recebe quadro JPEG real do screencast (<= 512 KiB e cabeçalho mágico FF D8 FF)
    let mut quadro_jpeg_validado = false;
    let prazo_quadro = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < prazo_quadro {
        let restante = prazo_quadro.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(EventoAbaCdp::Quadro(q))) =
            tokio::time::timeout(restante, assinatura.receptor.recv()).await
        {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&q.dados_b64)
                .expect("base64 JPEG válido do Chrome real");
            assert!(
                bytes.len() <= MAX_QUADRO_BYTES,
                "Quadro JPEG real excedeu 512 KiB: {} bytes",
                bytes.len()
            );
            assert!(
                bytes.len() > 100 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
                "Quadro recebido deve ser JPEG real válido (len={})",
                bytes.len()
            );
            quadro_jpeg_validado = true;
            break;
        }
    }
    assert!(
        quadro_jpeg_validado,
        "Chrome real deve entregar ao menos um quadro JPEG válido no screencast"
    );

    // 2. Download negado (Browser.setDownloadBehavior: deny): clica em #dl (100, 40)
    cliente
        .enviar_entrada(
            "chrome-g8",
            &aba.aba_id,
            &[
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Move,
                    x: 100.0,
                    y: 40.0,
                    botao: Some("none".to_owned()),
                    cliques: Some(0),
                    modificadores: 0,
                },
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Down,
                    x: 100.0,
                    y: 40.0,
                    botao: Some("left".to_owned()),
                    cliques: Some(1),
                    modificadores: 0,
                },
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Up,
                    x: 100.0,
                    y: 40.0,
                    botao: Some("left".to_owned()),
                    cliques: Some(1),
                    modificadores: 0,
                },
            ],
            Some(ModoControle::Assumido),
        )
        .await
        .expect("clicar no link de download no Chrome real");

    let prazo_dl = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < prazo_dl {
        if gerenciador.metricas().await.downloads_negados >= 1 {
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(80), assinatura.receptor.recv()).await;
    }
    assert!(
        !contem_arquivo_recursivo(&perfis_dir, "segredo.bin"),
        "Download negado jamais pode gravar segredo.bin no diretório do perfil"
    );
    assert!(
        gerenciador.metricas().await.downloads_negados >= 1,
        "Browser.setDownloadBehavior(deny) deve interceptar e negar o download"
    );

    // 3. File chooser interceptado (Page.setInterceptFileChooserDialog(true)): clica em #up (100, 140)
    // Drena canal antes do clique para garantir entrega imediata do evento UploadPedido.
    while assinatura.receptor.try_recv().is_ok() {}
    cliente
        .enviar_entrada(
            "chrome-g8",
            &aba.aba_id,
            &[
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Move,
                    x: 100.0,
                    y: 140.0,
                    botao: Some("none".to_owned()),
                    cliques: Some(0),
                    modificadores: 0,
                },
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Down,
                    x: 100.0,
                    y: 140.0,
                    botao: Some("left".to_owned()),
                    cliques: Some(1),
                    modificadores: 0,
                },
                EventoEntradaCdp::Mouse {
                    tipo: TipoEventoMouse::Up,
                    x: 100.0,
                    y: 140.0,
                    botao: Some("left".to_owned()),
                    cliques: Some(1),
                    modificadores: 0,
                },
            ],
            Some(ModoControle::Assumido),
        )
        .await
        .expect("clicar em <input type=file> no Chrome real");

    let mut pedido_upload_id: Option<String> = None;
    let prazo_up = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < prazo_up {
        let restante = prazo_up.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(EventoAbaCdp::UploadPedido(ped))) =
            tokio::time::timeout(restante, assinatura.receptor.recv()).await
        {
            pedido_upload_id = Some(ped.pedido_id);
            break;
        }
    }
    let pid_up = pedido_upload_id
        .expect("Page.setInterceptFileChooserDialog(true) deve emitir UploadPedido ao clicar em <input type=file>");
    let enviados = cliente
        .fornecer_upload(
            "chrome-g8",
            &aba.aba_id,
            &pid_up,
            std::slice::from_ref(&arquivo_ok),
        )
        .await
        .expect("fornecer_upload controlado ao Chrome real");
    assert_eq!(enviados, 1);

    // 4. Teardown limpo: 0 processos Chrome restantes
    assinatura.encerrar();
    daemon.encerrar().await;
    assert!(
        aguardar_arvore_encerrada(pid, Duration::from_secs(6)).await,
        "Teardown G8 deve encerrar 100% da árvore Chrome (pid {pid}, 0 órfãos)"
    );
    proxy.encerrar().await;
    tarefa_mock.abort();
}
