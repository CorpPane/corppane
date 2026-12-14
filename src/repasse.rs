//! Ouvinte HTTP/1.1 local por sessão para perfil de repasse de conta compartilhada
//! (`F8`, `docs/contas-compartilhadas.md` §2.9, contrato revisão 11).
//!
//! O agente fala com `http://127.0.0.1:<porta>/r/<segredo>`. Nenhuma chave de API
//! existe neste nó: o ouvinte valida o segredo local em tempo constante, filtra
//! cabeçalhos pela lista fechada do provedor (descartando qualquer cabeçalho de
//! autenticação do agente), e leva a chamada pelo canal WS autenticado via
//! `repasse.abrir`, `repasse.ler` e `repasse.cancelar`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::contrato::{self, Erro};
use crate::nucleo::{Motor, iguais_tempo_constante};

/// Teto do bloco de cabeçalhos HTTP recebidos do agente local (`64 KiB`).
const TETO_CABECALHOS_HTTP: usize = 64 * 1024;
/// Teto de cabeçalhos encaminhados ao servidor por chamada.
const TETO_QTD_CABECALHOS: usize = 32;
/// Teto de conexões TCP simultâneas aceitas pelo ouvinte local (evita exaustão local).
const MAX_CONEXOES_OUVINTE: usize = 16;
/// Tempo máximo para receber linha de pedido + cabeçalhos antes da autenticação do segredo.
const PRAZO_LER_CABECALHOS: Duration = Duration::from_secs(10);
/// Tempo máximo para o agente enviar linha de pedido + cabeçalhos + corpo na conexão local.
const PRAZO_LER_PEDIDO: Duration = Duration::from_secs(30);
/// Margem acima dos prazos do servidor para o `pedido` no canal WS.
const MARGEM_CANAL_S: u64 = 10;
/// Prazo curto para mandar `repasse.cancelar` (melhor esforço ao encerrar).
const PRAZO_CANCELAR: Duration = Duration::from_secs(5);

/// Cabeçalhos nunca encaminhados do agente ao servidor, mesmo que constem por engano na lista.
const CABECALHOS_SEMPRE_DESCARTADOS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "expect",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
];

/// Cabeçalhos da resposta do fornecedor que o ouvinte gerencia diretamente (framing HTTP/1.1).
const CABECALHOS_RESPOSTA_OMITIDOS: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "te",
    "trailer",
    "upgrade",
];

/// Transporte de pedidos `repasse.*` até o servidor (abstraído para testes unitários).
pub trait CanalRepasse: Send + Sync + 'static {
    fn pedir<'a>(
        &'a self,
        nome: &'a str,
        dados: Value,
        prazo: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Erro>> + Send + 'a>>;
}

impl CanalRepasse for Motor {
    fn pedir<'a>(
        &'a self,
        nome: &'a str,
        dados: Value,
        prazo: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Erro>> + Send + 'a>> {
        let nome = nome.to_owned();
        Box::pin(async move {
            self.pedir_ao_servidor_com_erro(
                &nome,
                dados,
                prazo,
                contrato::REPASSE_FORNECEDOR_INDISPONIVEL,
            )
            .await
        })
    }
}

/// Ouvinte HTTP/1.1 local (`127.0.0.1:0`) preso ao ciclo de vida de uma sessão de agente.
/// Ao ser descartado (`Drop`), sinaliza encerramento do loop de aceite e cancela todos os
/// repasses em curso na sessão.
pub struct OuvinteRepasse {
    url_base: String,
    encerrar: watch::Sender<bool>,
}

impl OuvinteRepasse {
    /// Sobe um ouvinte local `127.0.0.1:0` para a sessão informada, com segredo aleatório de
    /// 32 bytes no caminho (`/r/<segredo>`). Registra o segredo na máscara do motor.
    pub async fn iniciar(
        motor: Arc<Motor>,
        sessao: String,
        perfil: String,
        cabecalhos_permitidos: Vec<String>,
    ) -> Result<Self, Erro> {
        let segredo = gerar_segredo_local()?;
        motor.mascara.registrar(&segredo);
        Self::iniciar_com_canal(motor, sessao, perfil, cabecalhos_permitidos, segredo).await
    }

    /// Variante genérica com qualquer `CanalRepasse` (usada também pelos testes).
    pub async fn iniciar_com_canal<C: CanalRepasse>(
        canal: Arc<C>,
        sessao: String,
        perfil: String,
        cabecalhos_permitidos: Vec<String>,
        segredo: String,
    ) -> Result<Self, Erro> {
        let ouvinte = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            Erro::novo(
                contrato::INTERNO,
                format!("Não foi possível abrir o ouvinte local de repasse: {e}."),
            )
        })?;
        let porta = ouvinte
            .local_addr()
            .map_err(|e| {
                Erro::novo(
                    contrato::INTERNO,
                    format!("Falha ao ler a porta do ouvinte local de repasse: {e}."),
                )
            })?
            .port();
        let url_base = format!("http://127.0.0.1:{porta}/r/{segredo}");
        let (encerrar, mut encerrar_rx) = watch::channel(false);
        let ctx = Arc::new(ContextoOuvinte {
            canal,
            sessao,
            perfil,
            segredo,
            cabecalhos_permitidos: cabecalhos_permitidos
                .into_iter()
                .map(|c| c.to_ascii_lowercase())
                .collect(),
        });

        let sem_conexoes = Arc::new(tokio::sync::Semaphore::new(MAX_CONEXOES_OUVINTE));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = encerrar_rx.changed() => {
                        if *encerrar_rx.borrow() {
                            break;
                        }
                    }
                    aceito = ouvinte.accept() => {
                        match aceito {
                            Ok((mut stream, _)) => {
                                let _ = stream.set_nodelay(true);
                                match sem_conexoes.clone().try_acquire_owned() {
                                    Ok(perm) => {
                                        let c = ctx.clone();
                                        let rx = encerrar_rx.clone();
                                        tokio::spawn(async move {
                                            let _perm = perm;
                                            tratar_conexao(stream, c, rx).await;
                                        });
                                    }
                                    Err(_) => {
                                        tokio::spawn(async move {
                                            let _ = escrever_erro_http(
                                                &mut stream,
                                                503,
                                                contrato::REPASSE_LIMITE.codigo,
                                                "Muitas conexões locais simultâneas no ouvinte.",
                                            )
                                            .await;
                                        });
                                    }
                                }
                            }
                            Err(_) => {
                                if *encerrar_rx.borrow() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { url_base, encerrar })
    }

    /// Endereço base (`http://127.0.0.1:<p>/r/<segredo>`) a passar ao processo do agente.
    pub fn url_base(&self) -> &str {
        &self.url_base
    }
}

impl Drop for OuvinteRepasse {
    fn drop(&mut self) {
        let _ = self.encerrar.send(true);
    }
}

struct ContextoOuvinte<C: CanalRepasse> {
    canal: Arc<C>,
    sessao: String,
    perfil: String,
    segredo: String,
    cabecalhos_permitidos: Vec<String>,
}

/// Gera 32 bytes aleatórios em base64url sem preenchimento (43 caracteres).
fn gerar_segredo_local() -> Result<String, Erro> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| {
        Erro::novo(
            contrato::INTERNO,
            format!("Falha ao gerar segredo aleatório para o ouvinte de repasse: {e}."),
        )
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Gera `id_repasse`: 18 bytes aleatórios em base64url sem preenchimento = 24 chars `[A-Za-z0-9_-]`.
fn gerar_id_repasse() -> String {
    let mut bytes = [0u8; 18];
    if getrandom::fill(&mut bytes).is_err() {
        let u = uuid::Uuid::new_v4();
        let b = u.as_bytes();
        bytes[..16].copy_from_slice(b);
        bytes[16] = b[0] ^ 0x5a;
        bytes[17] = b[15] ^ 0xa5;
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

struct CabecalhosHttpLocal {
    metodo: String,
    alvo: String,
    cabecalhos: Vec<(String, String)>,
    content_length: Option<usize>,
    chunked: bool,
    espera_continue: bool,
    sobra: Vec<u8>,
    inicio: Instant,
}

enum ErroLeituraHttp {
    MalFormado,
    GrandeDemais,
    NaoImplementado,
    TempoEsgotado,
    ConexaoFechada,
}

async fn responder_erro_leitura<W: AsyncWrite + Unpin>(w: &mut W, e: ErroLeituraHttp) {
    match e {
        ErroLeituraHttp::ConexaoFechada => {}
        ErroLeituraHttp::MalFormado => {
            let _ = escrever_erro_http(
                w,
                400,
                "contrato.mensagem_invalida",
                "Pedido HTTP local mal formado.",
            )
            .await;
        }
        ErroLeituraHttp::GrandeDemais => {
            let _ = escrever_erro_http(
                w,
                413,
                contrato::REPASSE_GRANDE_DEMAIS.codigo,
                "Corpo do pedido acima do teto do repasse.",
            )
            .await;
        }
        ErroLeituraHttp::NaoImplementado => {
            let _ = escrever_erro_http(
                w,
                501,
                "contrato.mensagem_invalida",
                "Transfer-Encoding não suportado pelo ouvinte de repasse.",
            )
            .await;
        }
        ErroLeituraHttp::TempoEsgotado => {
            let _ = escrever_erro_http(
                w,
                408,
                contrato::REPASSE_TEMPO_ESGOTADO.codigo,
                "Tempo esgotado ao ler pedido HTTP local.",
            )
            .await;
        }
    }
}

async fn tratar_conexao<C: CanalRepasse>(
    mut stream: tokio::net::TcpStream,
    ctx: Arc<ContextoOuvinte<C>>,
    mut encerrar_rx: watch::Receiver<bool>,
) {
    // Fase 1: lê apenas linha de pedido + cabeçalhos e autentica método e `/r/<segredo>` em tempo
    // constante ANTES de responder `100 Continue` ou alocar/ler qualquer byte do corpo.
    let cab = match ler_cabecalhos_http(&mut stream, &mut encerrar_rx).await {
        Ok(c) => c,
        Err(e) => {
            responder_erro_leitura(&mut stream, e).await;
            return;
        }
    };

    if cab.metodo != "GET" && cab.metodo != "POST" {
        let _ = escrever_erro_http(
            &mut stream,
            405,
            contrato::REPASSE_DESTINO_PROIBIDO.codigo,
            "Método HTTP não permitido no repasse.",
        )
        .await;
        return;
    }

    let Some((caminho, consulta)) = validar_e_extrair_alvo(&cab.alvo, &ctx.segredo) else {
        let _ = escrever_erro_http(
            &mut stream,
            404,
            "repasse.nao_encontrado",
            "Caminho inválido no ouvinte local.",
        )
        .await;
        return;
    };

    // Fase 2: após autenticar o segredo local, confere teto, envia `100 Continue` (se pedido)
    // e lê o corpo completo (consumindo trailers + `\r\n` no modo chunked).
    if let Some(n) = cab.content_length
        && n > contrato::REPASSE_MAX_CORPO_PEDIDO_BYTES
    {
        responder_erro_leitura(&mut stream, ErroLeituraHttp::GrandeDemais).await;
        return;
    }
    if cab.espera_continue
        && (stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
            || stream.flush().await.is_err())
    {
        return;
    }
    let corpo = if cab.chunked {
        match ler_corpo_chunked(&mut stream, cab.sobra, cab.inicio, &mut encerrar_rx).await {
            Ok(b) => b,
            Err(e) => {
                responder_erro_leitura(&mut stream, e).await;
                return;
            }
        }
    } else if let Some(n) = cab.content_length {
        match ler_corpo_fixo(&mut stream, cab.sobra, n, cab.inicio, &mut encerrar_rx).await {
            Ok(b) => b,
            Err(e) => {
                responder_erro_leitura(&mut stream, e).await;
                return;
            }
        }
    } else {
        Vec::new()
    };

    let cabecalhos_filtrados = filtrar_cabecalhos(&cab.cabecalhos, &ctx.cabecalhos_permitidos);
    let id_repasse = gerar_id_repasse();
    let prazo_global = Instant::now() + Duration::from_secs(contrato::REPASSE_CHAMADA_INTEIRA_S);

    let mut dados_abrir = json!({
        "sessao": ctx.sessao,
        "perfil": ctx.perfil,
        "id_repasse": id_repasse,
        "metodo": cab.metodo,
        "caminho": caminho,
        "cabecalhos": cabecalhos_filtrados,
    });
    if let Some(q) = consulta {
        dados_abrir["consulta"] = json!(q);
    }
    if !corpo.is_empty() {
        dados_abrir["corpo_b64"] = json!(URL_SAFE_NO_PAD.encode(&corpo));
    }

    let (mut leitor_tcp, mut escritor_tcp) = stream.into_split();
    let prazo_abrir = Duration::from_secs(contrato::REPASSE_PRIMEIRO_BYTE_S + MARGEM_CANAL_S);

    let resp_abrir = tokio::select! {
        res = ctx.canal.pedir("repasse.abrir", dados_abrir, prazo_abrir) => res,
        _ = aguardar_encerramento(&mut encerrar_rx) => {
            enviar_cancelar(&ctx.canal, &id_repasse).await;
            return;
        }
        _ = aguardar_desconexao_real(&mut leitor_tcp) => {
            enviar_cancelar(&ctx.canal, &id_repasse).await;
            return;
        }
    };

    let ret_abrir = match resp_abrir {
        Ok(v) => v,
        Err(e) => {
            let (status, codigo, msg) = mapear_erro_servidor(&e);
            let _ = escrever_erro_http(&mut escritor_tcp, status, codigo, msg).await;
            return;
        }
    };

    let status = ret_abrir["status"]
        .as_u64()
        .and_then(|s| u16::try_from(s).ok())
        .filter(|s| (100..=599).contains(s))
        .unwrap_or(502);
    let cabecalhos_resp = extrair_cabecalhos_resposta(&ret_abrir["cabecalhos"]);
    let fim = ret_abrir["fim"].as_bool().unwrap_or(false);
    let primeiro_corpo = match ret_abrir.get("corpo_b64").and_then(Value::as_str) {
        Some(b64) if !b64.is_empty() => match URL_SAFE_NO_PAD.decode(b64) {
            Ok(b) => b,
            Err(_) => {
                if !fim {
                    enviar_cancelar(&ctx.canal, &id_repasse).await;
                }
                let _ = escrever_erro_http(
                    &mut escritor_tcp,
                    502,
                    contrato::REPASSE_FORNECEDOR_INDISPONIVEL.codigo,
                    "Resposta de repasse mal formada.",
                )
                .await;
                return;
            }
        },
        _ => Vec::new(),
    };

    if primeiro_corpo.len() > contrato::REPASSE_MAX_RESPOSTA_BYTES {
        if !fim {
            enviar_cancelar(&ctx.canal, &id_repasse).await;
        }
        let _ = escrever_erro_http(
            &mut escritor_tcp,
            502,
            contrato::REPASSE_GRANDE_DEMAIS.codigo,
            "Resposta acima do teto do repasse.",
        )
        .await;
        return;
    }

    if fim {
        let _ = escrever_resposta_completa(
            &mut escritor_tcp,
            status,
            &cabecalhos_resp,
            &primeiro_corpo,
        )
        .await;
        return;
    }

    // Resposta em fluxo (SSE ou corpo grande em partes): HTTP/1.1 Transfer-Encoding: chunked.
    if escrever_cabecalhos_chunked(&mut escritor_tcp, status, &cabecalhos_resp)
        .await
        .is_err()
    {
        enviar_cancelar(&ctx.canal, &id_repasse).await;
        return;
    }

    let mut total_bytes: usize = primeiro_corpo.len();
    if !primeiro_corpo.is_empty()
        && escrever_chunk(&mut escritor_tcp, &primeiro_corpo)
            .await
            .is_err()
    {
        enviar_cancelar(&ctx.canal, &id_repasse).await;
        return;
    }

    let mut seq: u64 = 0;
    let prazo_ler = Duration::from_secs(contrato::REPASSE_LONG_POLL_S + MARGEM_CANAL_S);

    loop {
        if Instant::now() >= prazo_global {
            enviar_cancelar(&ctx.canal, &id_repasse).await;
            return;
        }

        let resp_ler = tokio::select! {
            res = ctx.canal.pedir("repasse.ler", json!({ "id_repasse": id_repasse, "seq": seq }), prazo_ler) => res,
            _ = aguardar_encerramento(&mut encerrar_rx) => {
                enviar_cancelar(&ctx.canal, &id_repasse).await;
                return;
            }
            _ = aguardar_desconexao_real(&mut leitor_tcp) => {
                enviar_cancelar(&ctx.canal, &id_repasse).await;
                return;
            }
        };

        let ret_ler = match resp_ler {
            Ok(v) => v,
            Err(_) => {
                // Mid-stream failure: fecha sem o chunk final `0\r\n\r\n` para sinalizar truncamento.
                enviar_cancelar(&ctx.canal, &id_repasse).await;
                return;
            }
        };

        if let Some(partes) = ret_ler.get("partes").and_then(Value::as_array) {
            for parte in partes {
                let Some(b64) = parte.as_str() else {
                    enviar_cancelar(&ctx.canal, &id_repasse).await;
                    return;
                };
                if b64.is_empty() {
                    continue;
                }
                let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) else {
                    enviar_cancelar(&ctx.canal, &id_repasse).await;
                    return;
                };
                total_bytes = total_bytes.saturating_add(bytes.len());
                if total_bytes > contrato::REPASSE_MAX_RESPOSTA_BYTES {
                    enviar_cancelar(&ctx.canal, &id_repasse).await;
                    return;
                }
                if escrever_chunk(&mut escritor_tcp, &bytes).await.is_err() {
                    enviar_cancelar(&ctx.canal, &id_repasse).await;
                    return;
                }
            }
        }

        if let Some(prox_seq) = ret_ler.get("seq").and_then(Value::as_u64) {
            seq = prox_seq;
        }

        if ret_ler.get("erro").is_some_and(|e| !e.is_null()) {
            // Servidor sinalizou erro no meio do fluxo: encerra sem chunk final.
            return;
        }

        if ret_ler["fim"].as_bool() == Some(true) {
            let _ = escritor_tcp.write_all(b"0\r\n\r\n").await;
            let _ = escritor_tcp.flush().await;
            return;
        }
    }
}

async fn aguardar_encerramento(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Monitora o lado de leitura do socket do agente após o pedido completo.
/// Half-close legítimo (`SHUT_WR` → `Ok(0)`) não é tratado como cancelamento: aguarda indefinidamente
/// até que uma escrita falhe ou a sessão encerre. RST (`Err(_)`) ou bytes extras inesperados após
/// pedido completo (`Ok(n > 0)`) sinalizam aborto imediato.
async fn aguardar_desconexao_real<R: AsyncRead + Unpin>(leitor: &mut R) {
    let mut buf = [0u8; 16];
    if let Ok(0) = leitor.read(&mut buf).await {
        std::future::pending::<()>().await;
    }
}

async fn enviar_cancelar<C: CanalRepasse>(canal: &Arc<C>, id_repasse: &str) {
    let _ = canal
        .pedir(
            "repasse.cancelar",
            json!({ "id_repasse": id_repasse }),
            PRAZO_CANCELAR,
        )
        .await;
}

/// Mapeia erro devolvido pelo servidor em `repasse.abrir` para status HTTP no ouvinte local.
/// Nó novo contra servidor antigo recebe `contrato.comando_desconhecido` e devolve 503 sem
/// derrubar a conexão do nó (§2.9).
pub fn mapear_erro_servidor(e: &Erro) -> (u16, &'static str, &'static str) {
    if e.codigo == contrato::COMANDO_DESCONHECIDO.codigo {
        return (
            503,
            "repasse.indisponivel",
            "Servidor não suporta repasse de conta compartilhada.",
        );
    }
    if e.codigo == contrato::REPASSE_SEM_ALCANCE.codigo {
        return (
            403,
            contrato::REPASSE_SEM_ALCANCE.codigo,
            "Concessão de uso indisponível ou revogada.",
        );
    }
    if e.codigo == contrato::REPASSE_DESTINO_PROIBIDO.codigo {
        return (
            403,
            contrato::REPASSE_DESTINO_PROIBIDO.codigo,
            "Destino fora da lista permitida para este provedor.",
        );
    }
    if e.codigo == contrato::REPASSE_GRANDE_DEMAIS.codigo {
        return (
            413,
            contrato::REPASSE_GRANDE_DEMAIS.codigo,
            "Pedido ou resposta acima do teto do repasse.",
        );
    }
    if e.codigo == contrato::REPASSE_LIMITE.codigo {
        return (
            429,
            contrato::REPASSE_LIMITE.codigo,
            "Limite de chamadas do repasse atingido.",
        );
    }
    if e.codigo == contrato::CONTA_TETO_PESSOA_ATINGIDO.codigo {
        return (
            429,
            contrato::CONTA_TETO_PESSOA_ATINGIDO.codigo,
            "Teto diário de uso desta pessoa nesta conta atingido.",
        );
    }
    if e.codigo == contrato::REPASSE_TEMPO_ESGOTADO.codigo {
        return (
            504,
            contrato::REPASSE_TEMPO_ESGOTADO.codigo,
            "Tempo esgotado no repasse ao fornecedor.",
        );
    }
    (
        502,
        contrato::REPASSE_FORNECEDOR_INDISPONIVEL.codigo,
        "Fornecedor indisponível pelo repasse.",
    )
}

/// Valida o prefixo `/r/<segredo>` em tempo constante e extrai `(caminho, consulta)`.
pub fn validar_e_extrair_alvo(
    alvo: &str,
    segredo_esperado: &str,
) -> Option<(String, Option<String>)> {
    let apos_r = alvo.strip_prefix("/r/")?;
    let fim_segredo = apos_r.find(['/', '?']).unwrap_or(apos_r.len());
    let segredo_recebido = &apos_r[..fim_segredo];
    if !iguais_tempo_constante(segredo_recebido.as_bytes(), segredo_esperado.as_bytes()) {
        return None;
    }
    let resto = &apos_r[fim_segredo..];
    if resto.is_empty() {
        return Some(("/".to_owned(), None));
    }
    if let Some(q) = resto.strip_prefix('?') {
        let consulta = if q.is_empty() {
            None
        } else {
            Some(q.to_owned())
        };
        return Some(("/".to_owned(), consulta));
    }
    match resto.split_once('?') {
        Some((cam, q)) => {
            let consulta = if q.is_empty() {
                None
            } else {
                Some(q.to_owned())
            };
            Some((cam.to_owned(), consulta))
        }
        None => Some((resto.to_owned(), None)),
    }
}

/// Mantém apenas os cabeçalhos na lista fechada do provedor, descartando autenticação e
/// qualquer nome/valor com caracteres de controle.
pub fn filtrar_cabecalhos(
    recebidos: &[(String, String)],
    permitidos: &[String],
) -> Vec<[String; 2]> {
    let mut out = Vec::new();
    for (nome, valor) in recebidos {
        if out.len() >= TETO_QTD_CABECALHOS {
            break;
        }
        let min = nome.trim().to_ascii_lowercase();
        if min.is_empty() || CABECALHOS_SEMPRE_DESCARTADOS.contains(&min.as_str()) {
            continue;
        }
        if !permitidos.iter().any(|p| p == &min) {
            continue;
        }
        let v = valor.trim();
        if v.contains(['\r', '\n', '\0']) {
            continue;
        }
        out.push([min, v.to_owned()]);
    }
    out
}

fn extrair_cabecalhos_resposta(v: &Value) -> Vec<(String, String)> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(par) = item.as_array() else {
            continue;
        };
        if par.len() != 2 {
            continue;
        }
        let (Some(k), Some(val)) = (par[0].as_str(), par[1].as_str()) else {
            continue;
        };
        let k_trim = k.trim();
        let val_trim = val.trim();
        if k_trim.is_empty()
            || k_trim.contains(['\r', '\n', ':', '\0'])
            || val_trim.contains(['\r', '\n', '\0'])
        {
            continue;
        }
        let k_min = k_trim.to_ascii_lowercase();
        if CABECALHOS_RESPOSTA_OMITIDOS.contains(&k_min.as_str()) {
            continue;
        }
        out.push((k_trim.to_owned(), val_trim.to_owned()));
    }
    out
}

async fn ler_cabecalhos_http<S: AsyncRead + Unpin>(
    stream: &mut S,
    encerrar_rx: &mut watch::Receiver<bool>,
) -> Result<CabecalhosHttpLocal, ErroLeituraHttp> {
    let inicio = Instant::now();
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let fim_cab = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= TETO_CABECALHOS_HTTP {
            return Err(ErroLeituraHttp::GrandeDemais);
        }
        let restante = PRAZO_LER_CABECALHOS
            .checked_sub(inicio.elapsed())
            .ok_or(ErroLeituraHttp::TempoEsgotado)?;
        let n = tokio::select! {
            _ = aguardar_encerramento(encerrar_rx) => return Err(ErroLeituraHttp::ConexaoFechada),
            res = tokio::time::timeout(restante, stream.read(&mut tmp)) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(ErroLeituraHttp::ConexaoFechada),
                Err(_) => return Err(ErroLeituraHttp::TempoEsgotado),
            }
        };
        if n == 0 {
            return Err(ErroLeituraHttp::ConexaoFechada);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > TETO_CABECALHOS_HTTP && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Err(ErroLeituraHttp::GrandeDemais);
        }
    };

    let cab_str = std::str::from_utf8(&buf[..fim_cab]).map_err(|_| ErroLeituraHttp::MalFormado)?;
    let mut linhas = cab_str.split("\r\n");
    let primeira = linhas.next().ok_or(ErroLeituraHttp::MalFormado)?;
    let mut partes = primeira.split(' ');
    let metodo = partes.next().ok_or(ErroLeituraHttp::MalFormado)?.to_owned();
    let alvo = partes.next().ok_or(ErroLeituraHttp::MalFormado)?.to_owned();
    let versao = partes.next().ok_or(ErroLeituraHttp::MalFormado)?;
    if partes.next().is_some() || (versao != "HTTP/1.1" && versao != "HTTP/1.0") {
        return Err(ErroLeituraHttp::MalFormado);
    }

    let mut cabecalhos = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut espera_continue = false;

    for linha in linhas {
        if linha.is_empty() {
            continue;
        }
        let (nome, valor) = linha.split_once(':').ok_or(ErroLeituraHttp::MalFormado)?;
        let nome_trim = nome.trim();
        let valor_trim = valor.trim();
        if nome_trim.is_empty() || nome_trim.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ErroLeituraHttp::MalFormado);
        }
        if nome_trim.eq_ignore_ascii_case("content-length") {
            let n: usize = valor_trim
                .parse()
                .map_err(|_| ErroLeituraHttp::MalFormado)?;
            if let Some(anterior) = content_length
                && anterior != n
            {
                return Err(ErroLeituraHttp::MalFormado);
            }
            content_length = Some(n);
        } else if nome_trim.eq_ignore_ascii_case("transfer-encoding") {
            if valor_trim.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(ErroLeituraHttp::NaoImplementado);
            }
        } else if nome_trim.eq_ignore_ascii_case("expect")
            && valor_trim.eq_ignore_ascii_case("100-continue")
        {
            espera_continue = true;
        }
        cabecalhos.push((nome_trim.to_owned(), valor_trim.to_owned()));
    }

    if chunked && content_length.is_some() {
        return Err(ErroLeituraHttp::MalFormado);
    }

    let sobra = buf[fim_cab + 4..].to_vec();
    Ok(CabecalhosHttpLocal {
        metodo,
        alvo,
        cabecalhos,
        content_length,
        chunked,
        espera_continue,
        sobra,
        inicio,
    })
}

async fn ler_corpo_fixo<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    tamanho: usize,
    inicio: Instant,
    encerrar_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>, ErroLeituraHttp> {
    if tamanho == 0 {
        return Ok(Vec::new());
    }
    if buf.len() >= tamanho {
        buf.truncate(tamanho);
        return Ok(buf);
    }
    let mut tmp = [0u8; 16384];
    while buf.len() < tamanho {
        let restante = PRAZO_LER_PEDIDO
            .checked_sub(inicio.elapsed())
            .ok_or(ErroLeituraHttp::TempoEsgotado)?;
        let falta = (tamanho - buf.len()).min(tmp.len());
        let n = tokio::select! {
            _ = aguardar_encerramento(encerrar_rx) => return Err(ErroLeituraHttp::ConexaoFechada),
            res = tokio::time::timeout(restante, stream.read(&mut tmp[..falta])) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(ErroLeituraHttp::ConexaoFechada),
                Err(_) => return Err(ErroLeituraHttp::TempoEsgotado),
            }
        };
        if n == 0 {
            return Err(ErroLeituraHttp::ConexaoFechada);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

async fn ler_corpo_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut bruto: Vec<u8>,
    inicio: Instant,
    encerrar_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>, ErroLeituraHttp> {
    let mut saida = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 16384];

    loop {
        // Garante que há uma linha `\r\n` de tamanho de chunk.
        let fim_linha = loop {
            if let Some(rel) = bruto[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if bruto.len() - pos > 1024 {
                return Err(ErroLeituraHttp::MalFormado);
            }
            let restante = PRAZO_LER_PEDIDO
                .checked_sub(inicio.elapsed())
                .ok_or(ErroLeituraHttp::TempoEsgotado)?;
            let n = tokio::select! {
                _ = aguardar_encerramento(encerrar_rx) => return Err(ErroLeituraHttp::ConexaoFechada),
                res = tokio::time::timeout(restante, stream.read(&mut tmp)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(ErroLeituraHttp::ConexaoFechada),
                    Err(_) => return Err(ErroLeituraHttp::TempoEsgotado),
                }
            };
            if n == 0 {
                return Err(ErroLeituraHttp::ConexaoFechada);
            }
            bruto.extend_from_slice(&tmp[..n]);
        };

        let linha_tam =
            std::str::from_utf8(&bruto[pos..fim_linha]).map_err(|_| ErroLeituraHttp::MalFormado)?;
        let hex = linha_tam.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex, 16).map_err(|_| ErroLeituraHttp::MalFormado)?;
        pos = fim_linha + 2;

        if tam == 0 {
            // RFC 9112 §7.1: consome obrigatoriamente eventuais trailers até a linha vazia `\r\n`,
            // para não deixar bytes residuais no socket antes do `select!` de resposta.
            let mut bytes_trailers: usize = 0;
            loop {
                let fim_tr = loop {
                    if let Some(rel) = bruto[pos..].windows(2).position(|w| w == b"\r\n") {
                        break pos + rel;
                    }
                    if bytes_trailers.saturating_add(bruto.len() - pos) > TETO_CABECALHOS_HTTP {
                        return Err(ErroLeituraHttp::GrandeDemais);
                    }
                    let restante = PRAZO_LER_PEDIDO
                        .checked_sub(inicio.elapsed())
                        .ok_or(ErroLeituraHttp::TempoEsgotado)?;
                    let n = tokio::select! {
                        _ = aguardar_encerramento(encerrar_rx) => return Err(ErroLeituraHttp::ConexaoFechada),
                        res = tokio::time::timeout(restante, stream.read(&mut tmp)) => match res {
                            Ok(Ok(n)) => n,
                            Ok(Err(_)) => return Err(ErroLeituraHttp::ConexaoFechada),
                            Err(_) => return Err(ErroLeituraHttp::TempoEsgotado),
                        }
                    };
                    if n == 0 {
                        return Err(ErroLeituraHttp::ConexaoFechada);
                    }
                    bruto.extend_from_slice(&tmp[..n]);
                };
                if fim_tr == pos {
                    // Linha vazia `\r\n`: fim definitivo do corpo chunked.
                    break;
                }
                bytes_trailers = bytes_trailers.saturating_add((fim_tr - pos) + 2);
                if bytes_trailers > TETO_CABECALHOS_HTTP {
                    return Err(ErroLeituraHttp::GrandeDemais);
                }
                pos = fim_tr + 2;
                if pos > 65536 {
                    bruto.drain(..pos);
                    pos = 0;
                }
            }
            break;
        }
        if saida.len().saturating_add(tam) > contrato::REPASSE_MAX_CORPO_PEDIDO_BYTES {
            return Err(ErroLeituraHttp::GrandeDemais);
        }

        let necessario = pos.saturating_add(tam).saturating_add(2);
        while bruto.len() < necessario {
            let restante = PRAZO_LER_PEDIDO
                .checked_sub(inicio.elapsed())
                .ok_or(ErroLeituraHttp::TempoEsgotado)?;
            let n = tokio::select! {
                _ = aguardar_encerramento(encerrar_rx) => return Err(ErroLeituraHttp::ConexaoFechada),
                res = tokio::time::timeout(restante, stream.read(&mut tmp)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(ErroLeituraHttp::ConexaoFechada),
                    Err(_) => return Err(ErroLeituraHttp::TempoEsgotado),
                }
            };
            if n == 0 {
                return Err(ErroLeituraHttp::ConexaoFechada);
            }
            bruto.extend_from_slice(&tmp[..n]);
        }

        if &bruto[pos + tam..pos + tam + 2] != b"\r\n" {
            return Err(ErroLeituraHttp::MalFormado);
        }
        saida.extend_from_slice(&bruto[pos..pos + tam]);
        pos += tam + 2;

        if pos > 65536 {
            bruto.drain(..pos);
            pos = 0;
        }
    }

    Ok(saida)
}

fn motivo_http(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

async fn escrever_erro_http<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: u16,
    codigo: &str,
    mensagem: &str,
) -> std::io::Result<()> {
    let corpo = json!({
        "error": {
            "type": codigo,
            "message": mensagem,
        }
    })
    .to_string();
    let cab = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        motivo_http(status),
        corpo.len()
    );
    w.write_all(cab.as_bytes()).await?;
    w.write_all(corpo.as_bytes()).await?;
    w.flush().await
}

async fn escrever_resposta_completa<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: u16,
    cabecalhos: &[(String, String)],
    corpo: &[u8],
) -> std::io::Result<()> {
    let mut cab = format!("HTTP/1.1 {status} {}\r\n", motivo_http(status));
    for (k, v) in cabecalhos {
        cab.push_str(&format!("{k}: {v}\r\n"));
    }
    cab.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        corpo.len()
    ));
    w.write_all(cab.as_bytes()).await?;
    if !corpo.is_empty() {
        w.write_all(corpo).await?;
    }
    w.flush().await
}

async fn escrever_cabecalhos_chunked<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: u16,
    cabecalhos: &[(String, String)],
) -> std::io::Result<()> {
    let mut cab = format!("HTTP/1.1 {status} {}\r\n", motivo_http(status));
    for (k, v) in cabecalhos {
        cab.push_str(&format!("{k}: {v}\r\n"));
    }
    cab.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    w.write_all(cab.as_bytes()).await?;
    w.flush().await
}

async fn escrever_chunk<W: AsyncWrite + Unpin>(w: &mut W, dados: &[u8]) -> std::io::Result<()> {
    let prefixo = format!("{:x}\r\n", dados.len());
    w.write_all(prefixo.as_bytes()).await?;
    w.write_all(dados).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

#[cfg(test)]
mod testes {
    use std::sync::Mutex;

    use tokio::net::TcpStream;

    use super::*;

    type Res = Result<(), Box<dyn std::error::Error>>;

    struct CanalTeste {
        chamadas: Mutex<Vec<(String, Value)>>,
        respostas: Mutex<std::collections::VecDeque<Result<Value, Erro>>>,
    }

    impl CanalTeste {
        fn novo(respostas: Vec<Result<Value, Erro>>) -> Arc<Self> {
            Arc::new(Self {
                chamadas: Mutex::new(Vec::new()),
                respostas: Mutex::new(respostas.into()),
            })
        }

        fn chamadas(&self) -> Vec<(String, Value)> {
            self.chamadas.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }

    impl CanalRepasse for CanalTeste {
        fn pedir<'a>(
            &'a self,
            nome: &'a str,
            dados: Value,
            _prazo: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Value, Erro>> + Send + 'a>> {
            let nome = nome.to_owned();
            Box::pin(async move {
                if let Ok(mut g) = self.chamadas.lock() {
                    g.push((nome.clone(), dados));
                }
                if nome == "repasse.cancelar" {
                    return Ok(json!({}));
                }
                let prox = self.respostas.lock().ok().and_then(|mut q| q.pop_front());
                prox.unwrap_or_else(|| {
                    Err(Erro::novo(
                        contrato::REPASSE_FORNECEDOR_INDISPONIVEL,
                        "sem resposta preparada",
                    ))
                })
            })
        }
    }

    fn extrair_porta(url: &str) -> Result<u16, Box<dyn std::error::Error>> {
        let sem_http = url.strip_prefix("http://127.0.0.1:").ok_or("url")?;
        let porta_str = sem_http.split('/').next().ok_or("porta")?;
        Ok(porta_str.parse()?)
    }

    async fn enviar_cru(porta: u16, req: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
        let mut s = TcpStream::connect(("127.0.0.1", porta)).await?;
        s.write_all(req).await?;
        s.flush().await?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    #[test]
    fn valida_segredo_e_filtra_cabecalhos() {
        assert_eq!(
            validar_e_extrair_alvo("/r/seg123/v1/messages?alt=sse", "seg123"),
            Some(("/v1/messages".to_owned(), Some("alt=sse".to_owned())))
        );
        assert_eq!(
            validar_e_extrair_alvo("/r/errado/v1/messages", "seg123"),
            None
        );
        assert_eq!(validar_e_extrair_alvo("/v1/messages", "seg123"), None);

        let permitidos = vec![
            "anthropic-version".to_owned(),
            "content-type".to_owned(),
            "accept".to_owned(),
        ];
        let recebidos = vec![
            ("X-Api-Key".to_owned(), "repasse".to_owned()),
            ("Authorization".to_owned(), "Bearer vazou".to_owned()),
            ("Anthropic-Version".to_owned(), "2023-06-01".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("X-Hostil".to_owned(), "nao-passa".to_owned()),
        ];
        assert_eq!(
            filtrar_cabecalhos(&recebidos, &permitidos),
            vec![
                ["anthropic-version".to_owned(), "2023-06-01".to_owned()],
                ["content-type".to_owned(), "application/json".to_owned()],
            ]
        );
    }

    #[tokio::test]
    async fn ouvinte_repassa_completo_descarta_auth_e_trata_servidor_antigo() -> Res {
        let canal = CanalTeste::novo(vec![
            Ok(json!({
                "status": 200,
                "cabecalhos": [["content-type", "application/json"]],
                "fluxo": false,
                "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"ok":true}"#),
                "fim": true
            })),
            Err(Erro::novo(
                contrato::COMANDO_DESCONHECIDO,
                "Pedido desconhecido.",
            )),
        ]);
        let ouvinte = OuvinteRepasse::iniciar_com_canal(
            canal.clone(),
            "sess-1".into(),
            "perf-rep".into(),
            vec!["anthropic-version".into(), "content-type".into()],
            "segredo-local-teste-32bytes-0001".into(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        let porta = extrair_porta(ouvinte.url_base())?;

        // 1. Segredo errado -> 404 sem tocar o servidor.
        let r404 = enviar_cru(
            porta,
            b"POST /r/errado/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await?;
        assert!(r404.starts_with("HTTP/1.1 404 "), "{r404}");
        assert!(canal.chamadas().is_empty());

        // 2. Pedido válido: x-api-key descartado, anthropic-version encaminhado.
        let req = concat!(
            "POST /r/segredo-local-teste-32bytes-0001/v1/messages HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "x-api-key: repasse\r\n",
            "Authorization: Bearer nao-vai\r\n",
            "Anthropic-Version: 2023-06-01\r\n",
            "Content-Type: application/json\r\n",
            "X-Extra: fora\r\n",
            "Content-Length: 14\r\n\r\n",
            r#"{"oi":"mundo"}"#,
        );
        let r200 = enviar_cru(porta, req.as_bytes()).await?;
        assert!(r200.starts_with("HTTP/1.1 200 OK\r\n"), "{r200}");
        assert!(r200.ends_with(r#"{"ok":true}"#), "{r200}");

        let chamadas = canal.chamadas();
        assert_eq!(chamadas.len(), 1);
        assert_eq!(chamadas[0].0, "repasse.abrir");
        assert_eq!(chamadas[0].1["sessao"], "sess-1");
        assert_eq!(chamadas[0].1["perfil"], "perf-rep");
        assert_eq!(chamadas[0].1["caminho"], "/v1/messages");
        assert_eq!(
            chamadas[0].1["cabecalhos"],
            json!([
                ["anthropic-version", "2023-06-01"],
                ["content-type", "application/json"]
            ])
        );
        let id_rep = chamadas[0].1["id_repasse"].as_str().ok_or("id_repasse")?;
        assert!(contrato::id_repasse_valido(id_rep));

        // 3. Servidor antigo devolve contrato.comando_desconhecido -> HTTP 503.
        let r503 = enviar_cru(porta, req.as_bytes()).await?;
        assert!(
            r503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{r503}"
        );
        assert!(r503.contains("repasse.indisponivel"), "{r503}");
        Ok(())
    }

    #[tokio::test]
    async fn ouvinte_faz_fluxo_chunked_via_repasse_ler() -> Res {
        let canal = CanalTeste::novo(vec![
            Ok(json!({
                "status": 200,
                "cabecalhos": [["content-type", "text/event-stream"]],
                "fluxo": true,
                "corpo_b64": URL_SAFE_NO_PAD.encode(b"data: 1\n\n"),
                "fim": false
            })),
            Ok(json!({
                "partes": [URL_SAFE_NO_PAD.encode(b"data: 2\n\n")],
                "seq": 1,
                "fim": false
            })),
            Ok(json!({
                "partes": [URL_SAFE_NO_PAD.encode(b"data: fim\n\n")],
                "seq": 2,
                "fim": true
            })),
        ]);
        let ouvinte = OuvinteRepasse::iniciar_com_canal(
            canal.clone(),
            "sess-sse".into(),
            "perf-rep".into(),
            vec!["accept".into()],
            "segredo-sse-00000000000000000001".into(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        let porta = extrair_porta(ouvinte.url_base())?;

        // Pedido chunked vindo do agente.
        let req = concat!(
            "POST /r/segredo-sse-00000000000000000001/v1/messages HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Accept: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "2\r\n{}\r\n0\r\n\r\n",
        );
        let resp = enviar_cru(porta, req.as_bytes()).await?;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.contains("Transfer-Encoding: chunked\r\n"), "{resp}");
        assert!(resp.contains("data: 1\n\n"), "{resp}");
        assert!(resp.contains("data: 2\n\n"), "{resp}");
        assert!(resp.contains("data: fim\n\n"), "{resp}");
        assert!(resp.ends_with("0\r\n\r\n"), "{resp}");

        let chamadas = canal.chamadas();
        assert_eq!(chamadas.len(), 3);
        assert_eq!(chamadas[0].0, "repasse.abrir");
        assert_eq!(chamadas[1].0, "repasse.ler");
        assert_eq!(chamadas[1].1["seq"], 0);
        assert_eq!(chamadas[2].0, "repasse.ler");
        assert_eq!(chamadas[2].1["seq"], 1);
        Ok(())
    }

    #[tokio::test]
    async fn ouvinte_rejeita_pre_corpo_sem_segredo_e_aceita_chunked_com_trailer_e_half_close() -> Res
    {
        let canal = CanalTeste::novo(vec![Ok(json!({
            "status": 200,
            "cabecalhos": [["content-type", "application/json"]],
            "fluxo": false,
            "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"ok":1}"#),
            "fim": true
        }))]);
        let ouvinte = OuvinteRepasse::iniciar_com_canal(
            canal.clone(),
            "sess-tr".into(),
            "perf-rep".into(),
            vec!["content-type".into()],
            "segredo-trailer-0000000000000001".into(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
        let porta = extrair_porta(ouvinte.url_base())?;

        // 1. Segredo inválido com Expect: 100-continue e Content-Length de 4 MiB -> 404 imediato
        // sem enviar `100 Continue` nem aguardar os 4 MiB do corpo.
        let mut s_ruim = TcpStream::connect(("127.0.0.1", porta)).await?;
        s_ruim
            .write_all(
                b"POST /r/errado/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 4194304\r\n\r\n",
            )
            .await?;
        s_ruim.flush().await?;
        let mut resp_ruim = Vec::new();
        s_ruim.read_to_end(&mut resp_ruim).await?;
        let txt_ruim = String::from_utf8_lossy(&resp_ruim);
        assert!(txt_ruim.starts_with("HTTP/1.1 404 "), "{txt_ruim}");
        assert!(!txt_ruim.contains("100 Continue"), "{txt_ruim}");
        assert!(canal.chamadas().is_empty());

        // 2. Chunked com trailer + `\r\n` final em pacote separado + half-close (SHUT_WR).
        let mut s_ok = TcpStream::connect(("127.0.0.1", porta)).await?;
        s_ok.write_all(
            b"POST /r/segredo-trailer-0000000000000001/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
        )
        .await?;
        s_ok.flush().await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        s_ok.write_all(b"X-Trailer: ignorado\r\n\r\n").await?;
        s_ok.flush().await?;
        s_ok.shutdown().await?;
        let mut resp_ok = Vec::new();
        s_ok.read_to_end(&mut resp_ok).await?;
        let txt_ok = String::from_utf8_lossy(&resp_ok);
        assert!(txt_ok.starts_with("HTTP/1.1 200 OK\r\n"), "{txt_ok}");
        assert!(txt_ok.ends_with(r#"{"ok":1}"#), "{txt_ok}");
        assert_eq!(canal.chamadas().len(), 1);
        Ok(())
    }
}
