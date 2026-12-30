//! Canal dos nós (S-10): WebSocket sobre TLS 1.3, um objeto JSON por quadro
//! de texto, teto de 16 MiB, quadro binário fecha com
//! `contrato.mensagem_invalida`, ping a cada 30 s.
//!
//! Só dois caminhos existem aqui: `/pareamento` (S-13 a S-15) e `/contrato`
//! (S-11, S-16 a S-19, S-32, S-34). Nenhuma rota da interface de consumo é
//! servida neste ouvinte, e nada daqui vale como credencial de consumo
//! (S-2).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use motor_contrato::contrato;
use motor_contrato::identidade::{self, Papel, Transcricao};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::banco::{self, CODIGOS, NOS, TENTATIVAS};
use crate::{AoVivo, Conexao, Decisao, Espera, Pendente, Saida, Srv, projecao, travar, util};

pub const TETO_MENSAGEM: usize = 16 * 1024 * 1024;

/// S-33 (P-48): prazo de fechamento do lote de eventos de um nó, contado do
/// primeiro evento do lote. Declarado; o teto da S-33 é 20 ms.
pub const PRAZO_LOTE: Duration = Duration::from_millis(10);
/// S-33: o lote fecha antes do prazo quando chega a este tamanho.
pub const TETO_LOTE: usize = 64;
/// Vida do canal (contrato, seção 1): o servidor manda `ping` do WebSocket nesta cadência e
/// fecha a conexão do nó que passou um intervalo inteiro sem dar sinal de vida ([`VigiaPong`]).
pub const INTERVALO_PING: Duration = Duration::from_secs(30);
type Ws = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

/// Atraso da batida do ping (quanto depois da hora marcada o laço conseguiu olhá-la) a partir
/// do qual quem perdeu a hora foi o servidor, não o nó.
pub const TOLERANCIA_DE_ATRASO: Duration = Duration::from_secs(3);

/// Cadência da vida do canal. Em produção é sempre [`Cadencia::PADRAO`]; o teste roda o laço
/// com batida curta.
#[derive(Debug, Clone, Copy)]
struct Cadencia {
    /// De quanto em quanto tempo o servidor manda o ping.
    intervalo: Duration,
    /// Atraso da batida a partir do qual o silêncio do nó deixa de valer como prova.
    tolerancia: Duration,
}

impl Cadencia {
    const PADRAO: Cadencia = Cadencia {
        intervalo: INTERVALO_PING,
        tolerancia: TOLERANCIA_DE_ATRASO,
    };
}

/// O que fazer numa batida do ping ([`VigiaPong::batida`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Batida {
    /// O nó deu sinal de vida desde o último ping: manda outro.
    Ping,
    /// O nó ficou calado, mas o laço do servidor esteve parado: manda outro ping e espera mais
    /// um intervalo antes de decidir.
    PingAdiado,
    /// Um intervalo inteiro sem nenhum quadro do nó: fecha.
    Fechar,
}

/// Vigia da vida do canal no lado do servidor (#105056).
///
/// O nó está vivo se chegou **qualquer** quadro dele desde o último ping (o `pong`, um evento,
/// uma resposta): quem manda quadro tem de pé o mesmo laço que responde o `pong`. O `pong`
/// chega atrás do que já estava no caminho quando o `ping` saiu, e o servidor lê isso em lotes
/// com gravação no meio: esperar só por ele derruba nó que está mandando dado.
///
/// E o servidor só julga quando ele próprio esteve em dia. Se a batida saiu atrasada além da
/// tolerância, o laço ficou parado (servidor sem CPU, gravação lenta) e o silêncio não prova
/// nada: o nó ganha mais um intervalo, uma vez só por silêncio.
#[derive(Debug, Default)]
struct VigiaPong {
    /// Há ping sem nenhum quadro do nó depois dele.
    esperando: bool,
    /// O silêncio em curso já ganhou o intervalo extra.
    adiado: bool,
}

impl VigiaPong {
    /// Chegou um quadro do nó, de qualquer tipo.
    fn chegou_quadro(&mut self) {
        self.esperando = false;
        self.adiado = false;
    }

    /// Batida do ping; `atraso` é quanto o laço demorou para olhá-la depois da hora marcada.
    fn batida(&mut self, atraso: Duration, tolerancia: Duration) -> Batida {
        if !self.esperando {
            self.esperando = true;
            return Batida::Ping;
        }
        if atraso >= tolerancia && !self.adiado {
            self.adiado = true;
            return Batida::PingAdiado;
        }
        Batida::Fechar
    }
}

/// Registro de um nó no banco de estado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct No {
    pub no: String,
    pub chave_publica: String,
    pub impressao_digital: String,
    pub dono: String,
    #[serde(default)]
    pub autorizados: Vec<String>,
    /// `ativo` ou `revogado`.
    pub estado: String,
    pub maquina: String,
    /// Leo: nome de exibição dado pelo dono ou administrador (`PATCH /api/v1/nos/{no}`);
    /// sem ele, as telas mostram `maquina` (o hostname do pareamento).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nome: Option<String>,
    pub usuario: String,
    #[serde(default)]
    pub motor: Option<String>,
    #[serde(default)]
    pub ultimo_seq: u64,
    #[serde(default)]
    pub epoca: Option<String>,
    #[serde(default)]
    pub versao_incompativel: bool,
    #[serde(default)]
    pub ultimo_no_estado: Option<Value>,
    #[serde(default)]
    pub sinal_de_vida: Option<String>,
    pub criado_em: String,
}

/// Código de pareamento: só o resumo vai ao banco (S-12).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Codigo {
    pub resumo: String,
    pub criador: String,
    pub expira_unix: i64,
    pub expira_em: String,
    pub usado: bool,
}

/// Tentativa de pareamento (S-13).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tentativa {
    pub tentativa: String,
    pub codigo_resumo: String,
    pub chave_publica: String,
    pub impressao_digital: String,
    pub maquina: String,
    pub usuario: String,
    pub motor: String,
    pub criador: String,
    /// `aguardando_confirmacao`, `confirmada`, `recusada`, `vencida`,
    /// `abandonada`.
    pub estado: String,
    pub criada_em: String,
    pub expira_unix: i64,
    #[serde(default)]
    pub no: Option<String>,
}

pub fn acceptor(cfg: &crate::config::Config) -> Result<TlsAcceptor, String> {
    crate::ouvinte::acceptor(&cfg.certificado, &cfg.chave_tls)
}

/// Normaliza o código para o resumo: sem traços e espaços, maiúsculo.
pub fn normalizar_codigo(c: &str) -> String {
    c.chars()
        .filter(|x| !matches!(x, '-' | ' '))
        .map(|x| x.to_ascii_uppercase())
        .collect()
}

/// Resumo do código (S-12). O código em claro nunca vai ao banco.
pub fn resumo_codigo(c: &str) -> String {
    util::sha256_hex(format!("motor-servico/codigo\0{}", normalizar_codigo(c)).as_bytes())
}

fn texto(v: &Value) -> Message {
    Message::text(v.to_string())
}

fn erro_json(codigo: &str, mensagem: &str, pode_repetir: bool) -> Value {
    json!({"codigo": codigo, "mensagem": mensagem, "pode_repetir": pode_repetir})
}

pub async fn atender(srv: Arc<Srv>, tls: TlsAcceptor, tcp: TcpStream, par: SocketAddr) {
    if srv.desligando.load(Ordering::SeqCst) {
        return;
    }
    let Ok(Ok(t)) = tokio::time::timeout(Duration::from_secs(15), tls.accept(tcp)).await else {
        return;
    };
    let mut exportado = [0u8; 32];
    if t.get_ref()
        .1
        .export_keying_material(&mut exportado, identidade::ROTULO_EXPORTADOR_TLS, None)
        .is_err()
    {
        return;
    }
    let caminho = Arc::new(std::sync::Mutex::new(String::new()));
    let c2 = caminho.clone();
    // A assinatura (com `ErrorResponse` grande) é a que o tungstenite pede.
    #[allow(clippy::result_large_err)]
    let cb = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let p = req.uri().path().to_owned();
        if p == "/contrato" || p == "/pareamento" {
            *travar(&c2) = p;
            Ok(resp)
        } else {
            let mut r = ErrorResponse::new(Some("não encontrado".into()));
            *r.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
            Err(r)
        }
    };
    let cfg_ws = WebSocketConfig::default()
        .max_message_size(Some(TETO_MENSAGEM))
        .max_frame_size(Some(TETO_MENSAGEM));
    let Ok(Ok(mut ws)) = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::accept_hdr_async_with_config(t, cb, Some(cfg_ws)),
    )
    .await
    else {
        return;
    };
    let caminho = travar(&caminho).clone();
    let Some(v) = receber(&mut ws, Duration::from_secs(15)).await else {
        let _ = ws.close(None).await;
        return;
    };
    match (caminho.as_str(), v["tipo"].as_str()) {
        ("/pareamento", Some("parear")) => pareamento(&srv, &mut ws, &v, par).await,
        ("/contrato", Some("ola_no")) => contrato(&srv, ws, exportado, &v).await,
        _ => {
            let _ = ws.close(None).await;
        }
    }
}

/// Próxima mensagem de texto como JSON. Quadro binário ou JSON inválido:
/// `None` (quem chama fecha).
async fn receber(ws: &mut Ws, prazo: Duration) -> Option<Value> {
    loop {
        let m = tokio::time::timeout(prazo, ws.next()).await.ok()??.ok()?;
        match m {
            Message::Text(t) => {
                return serde_json::from_str::<Value>(t.as_str())
                    .ok()
                    .filter(Value::is_object);
            }
            Message::Ping(_) | Message::Pong(_) => continue,
            _ => return None,
        }
    }
}

// ------------------------------------------------------------ pareamento

const JANELA_BLOQUEIO: Duration = Duration::from_secs(15 * 60);

/// S-15: falhas por endereço, guardadas no banco de estado para o
/// bloqueio sobreviver a um reinício. Banco ilegível conta como bloqueado.
fn chave_falhas(ip: std::net::IpAddr) -> String {
    format!("falhas_pareamento:{ip}")
}

fn falhas_recentes(l: Vec<i64>) -> Vec<i64> {
    let limite = util::agora_unix() - i64::try_from(JANELA_BLOQUEIO.as_secs()).unwrap_or(900);
    l.into_iter().filter(|t| *t > limite).collect()
}

fn bloqueado(srv: &Srv, ip: std::net::IpAddr) -> bool {
    let _ordem = travar(&srv.falhas_pareamento);
    match srv.banco.ler::<Vec<i64>>(banco::META, &chave_falhas(ip)) {
        Ok(l) => falhas_recentes(l.unwrap_or_default()).len() >= 5,
        Err(_) => true,
    }
}

fn falhou(srv: &Srv, ip: std::net::IpAddr) {
    let _ordem = travar(&srv.falhas_pareamento);
    let k = chave_falhas(ip);
    let r = srv.banco.transacao(move |tx| {
        let mut l =
            falhas_recentes(banco::ler::<Vec<i64>>(tx, banco::META, &k)?.unwrap_or_default());
        l.push(util::agora_unix());
        banco::gravar(tx, banco::META, &k, &l)?;
        if l.len() >= 5 {
            banco::auditar(
                tx,
                &json!({"tipo": "pareamento.bloqueio", "ip": ip.to_string()}),
            )?;
        }
        Ok(())
    });
    if r.is_err() {
        util::registrar("falha ao gravar tentativa de pareamento inválida");
    }
}

async fn recusar_pareamento(ws: &mut Ws, codigo: &str, mensagem: &str) {
    let _ = ws
        .send(texto(
            &json!({"tipo": "recusado", "erro": erro_json(codigo, mensagem, false)}),
        ))
        .await;
    let _ = ws.close(None).await;
}

fn texto_curto(v: &Value, max: usize) -> Option<String> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.chars().count() <= max)
        .map(str::to_owned)
}

async fn pareamento(srv: &Arc<Srv>, ws: &mut Ws, v: &Value, par: SocketAddr) {
    let ip = par.ip();
    if bloqueado(srv, ip) {
        srv.banco
            .auditar(json!({"tipo": "pareamento.recusado_bloqueado", "ip": ip.to_string()}));
        return recusar_pareamento(
            ws,
            "pareamento.bloqueado",
            "Tentativas demais deste endereço. Espere 15 minutos.",
        )
        .await;
    }
    let campos = (
        texto_curto(&v["codigo"], 64),
        v["chave_publica"]
            .as_str()
            .and_then(util::de_b64_fixo::<32>),
        texto_curto(&v["maquina"], 256),
        texto_curto(&v["usuario"], 256),
        texto_curto(&v["motor"], 64),
        v["versoes"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_u64)),
    );
    let (Some(codigo), Some(chave), Some(maquina), Some(usuario), Some(motor), true) = campos
    else {
        return recusar_pareamento(
            ws,
            "contrato.campo_invalido",
            "Campos do pareamento inválidos.",
        )
        .await;
    };
    let resumo = resumo_codigo(&codigo);
    let registro: Option<Codigo> = srv.banco.ler(CODIGOS, &resumo).ok().flatten();
    let valido = registro.as_ref().is_some_and(|c| {
        util::iguais(c.resumo.as_bytes(), resumo.as_bytes())
            && !c.usado
            && c.expira_unix > util::agora_unix()
    });
    let Some(registro) = registro.filter(|_| valido) else {
        falhou(srv, ip);
        srv.banco
            .auditar(json!({"tipo": "pareamento.codigo_invalido", "ip": ip.to_string()}));
        return recusar_pareamento(
            ws,
            "pareamento.codigo_invalido",
            "Código inválido, vencido ou já usado.",
        )
        .await;
    };
    let impressao = identidade::impressao(&chave);
    let Ok(id) = util::novo_id("par") else {
        return recusar_pareamento(ws, "no.interno", "Falha interna.").await;
    };
    let (tx, rx) = oneshot::channel();
    // No máximo uma tentativa pendente por código (S-13, item 2).
    let registrada: Result<(), (&str, &str)> = (|| {
        let mut esperas = travar(&srv.esperas);
        let pendentes: Vec<Tentativa> = esperas
            .keys()
            .filter_map(|k| srv.banco.ler::<Tentativa>(TENTATIVAS, k).ok().flatten())
            .collect();
        if pendentes
            .iter()
            .any(|t| t.codigo_resumo == resumo && t.estado == "aguardando_confirmacao")
        {
            srv.banco.auditar(
                json!({"tipo": "pareamento.segunda_tentativa_recusada", "ip": ip.to_string()}),
            );
            return Err((
                "pareamento.tentativa_pendente",
                "Já existe uma tentativa aguardando confirmação para este código.",
            ));
        }
        let t = Tentativa {
            tentativa: id.clone(),
            codigo_resumo: resumo.clone(),
            chave_publica: util::b64(&chave),
            impressao_digital: impressao.clone(),
            maquina,
            usuario,
            motor,
            criador: registro.criador.clone(),
            estado: "aguardando_confirmacao".into(),
            criada_em: util::agora(),
            expira_unix: registro.expira_unix,
            no: None,
        };
        if srv.banco.gravar(TENTATIVAS, &id, &t).is_err() {
            return Err(("no.interno", "Falha ao gravar."));
        }
        esperas.insert(id.clone(), Espera { decisao: tx });
        Ok(())
    })();
    if let Err((codigo, mensagem)) = registrada {
        return recusar_pareamento(ws, codigo, mensagem).await;
    }
    srv.banco.auditar(json!({"tipo": "pareamento.aguardando", "tentativa": id, "criador": registro.criador, "impressao_digital": impressao}));
    // C-21, S-13: só o criador do código ou administrador recebe.
    let publico = crate::Publico::Pareamento(registro.criador.clone());
    if let Ok(Some(t)) = srv.banco.ler::<Tentativa>(TENTATIVAS, &id) {
        let expira_em = time::OffsetDateTime::from_unix_timestamp(t.expira_unix)
            .map(util::hora_de)
            .unwrap_or_default();
        srv.avisar(
            "pareamento.aguardando_confirmacao",
            json!({"id": id, "maquina": t.maquina, "usuario": t.usuario, "impressao_digital": t.impressao_digital, "expira_em": expira_em}),
            publico.clone(),
        );
    }
    let falta =
        Duration::from_secs(u64::try_from(registro.expira_unix - util::agora_unix()).unwrap_or(0));
    let mut rx = rx;
    let decisao = loop {
        tokio::select! {
            d = &mut rx => break d.ok(),
            _ = tokio::time::sleep(falta) => break None,
            m = ws.next() => match m {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => { travar(&srv.esperas).remove(&id); marcar_tentativa(srv, &id, "abandonada"); return; }
            },
        }
    };
    travar(&srv.esperas).remove(&id);
    let fim = match &decisao {
        Some(Decisao::Confirmada { .. }) => "pareamento.confirmado",
        Some(Decisao::Recusada) => "pareamento.recusado",
        None => "pareamento.vencido",
    };
    let mut dados_fim = json!({"id": id});
    if let Some(Decisao::Confirmada { no }) = &decisao {
        dados_fim["no"] = json!(no);
    }
    srv.avisar(fim, dados_fim, publico);
    match decisao {
        Some(Decisao::Confirmada { no }) => {
            let ass = srv
                .chave
                .assinar_bytes(&identidade::bytes_do_pareamento(&chave, &codigo));
            let r = json!({"tipo": "pareado", "no": no, "servidor": srv.servidor, "chave_servidor": util::b64(&srv.chave.publica()),
                "endereco": srv.endereco_publico(), "assinatura": util::b64(&ass)});
            let _ = ws.send(texto(&r)).await;
            let _ = ws.close(None).await;
        }
        Some(Decisao::Recusada) => {
            marcar_tentativa(srv, &id, "recusada");
            recusar_pareamento(ws, "pareamento.recusado", "A pessoa recusou o pareamento.").await
        }
        None => {
            marcar_tentativa(srv, &id, "vencida");
            recusar_pareamento(
                ws,
                "pareamento.codigo_invalido",
                "O código venceu sem confirmação.",
            )
            .await
        }
    }
}

fn marcar_tentativa(srv: &Srv, id: &str, estado: &str) {
    let id_s = id.to_owned();
    let estado_s = estado.to_owned();
    let r = srv.banco.transacao(move |tx| {
        if let Some(mut t) = banco::ler::<Tentativa>(tx, TENTATIVAS, &id_s)?
            && t.estado == "aguardando_confirmacao"
        {
            t.estado = estado_s;
            banco::gravar(tx, TENTATIVAS, &id_s, &t)?;
        }
        Ok(())
    });
    if r.is_err() {
        util::registrar("falha ao marcar tentativa de pareamento");
    }
}

// ------------------------------------------------------------ contrato

struct Aperto {
    exportado: [u8; 32],
    nonce: [u8; 32],
    no: String,
    servidor: String,
}

impl Aperto {
    fn t<'a>(&'a self, desafio: &'a [u8; 32], versao: u16, codigo: &'a str) -> Transcricao<'a> {
        Transcricao {
            exportado_tls: &self.exportado,
            nonce_no: &self.nonce,
            desafio,
            no: &self.no,
            servidor: &self.servidor,
            versao,
            codigo,
        }
    }
}

/// `recusado` assinado sobre `T("recusa")` com o desafio vigente.
fn recusa_assinada(
    srv: &Srv,
    a: &Aperto,
    desafio: &[u8; 32],
    codigo: &str,
    mensagem: &str,
) -> Value {
    let ass = srv.chave.assinar(Papel::Recusa, &a.t(desafio, 0, codigo));
    json!({"v": 0, "tipo": "recusado", "erro": erro_json(codigo, mensagem, codigo == contrato::CREDENCIAL_VENCIDA.codigo || codigo == contrato::DESAFIO_INVALIDO.codigo), "assinatura": util::b64(&ass)})
}

async fn fechar_com<S>(ws: &mut WebSocketStream<S>, v: &Value)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = ws.send(texto(v)).await;
    let _ = ws.close(None).await;
}

/// Usuário do SO fixado no pareamento, normalizado como o espelho `nos_usuarios_so`
/// (`agentes_contas::garantir_no_em_nos_usuarios_so`): sem espaço nas pontas, até 64 caracteres,
/// `motor` quando o pareamento não trouxe usuário.
fn usuario_so_fixado(usuario: &str) -> String {
    let u = usuario.trim();
    if u.is_empty() {
        "motor".to_owned()
    } else {
        u.chars().take(64).collect()
    }
}

async fn contrato(srv: &Arc<Srv>, mut ws: Ws, exportado: [u8; 32], ola: &Value) {
    let no = ola["no"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .map(str::to_owned);
    let nonce = ola["nonce"].as_str().and_then(util::de_b64_fixo::<32>);
    let versoes: Option<Vec<u64>> = ola["versoes"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_u64).collect());
    let (Some(no), Some(nonce), Some(versoes)) = (no, nonce, versoes) else {
        let _ = ws.send(texto(&json!({"v": 0, "tipo": "recusado", "erro": erro_json(contrato::DESAFIO_INVALIDO.codigo, "ola_no mal formado", true)}))).await;
        let _ = ws.close(None).await;
        return;
    };
    let a = Aperto {
        exportado,
        nonce,
        no: no.clone(),
        servidor: srv.servidor.clone(),
    };
    // S-11: maior versão em comum.
    let versao: Option<u16> = crate::VERSOES
        .iter()
        .copied()
        .filter(|v| versoes.contains(&u64::from(*v)))
        .max()
        .and_then(|v| u16::try_from(v).ok());
    let Ok(desafio) = util::aleatorio::<32>() else {
        return;
    };
    let ass = srv
        .chave
        .assinar(Papel::Servidor, &a.t(&desafio, versao.unwrap_or(0), ""));
    let ola_srv = json!({"v": 0, "tipo": "ola_servidor", "versao": versao, "versoes": crate::VERSOES, "servidor": srv.servidor,
        "desafio": util::b64(&desafio), "assinatura": util::b64(&ass)});
    if ws.send(texto(&ola_srv)).await.is_err() {
        return;
    }
    let mut incompativel = versao.is_none();
    let prova = loop {
        let Some(m) = receber(&mut ws, Duration::from_secs(15)).await else {
            let _ = ws.close(None).await;
            return;
        };
        match m["tipo"].as_str() {
            Some("incompativel") => incompativel = true,
            Some("prova") => break m,
            _ => {
                let _ = ws.close(None).await;
                return;
            }
        }
    };
    let registro: Option<No> = srv.banco.ler(NOS, &no).ok().flatten();
    let Some(registro) = registro else {
        srv.banco
            .auditar(json!({"tipo": "conexao.identidade_recusada", "no": no}));
        return fechar_com(
            &mut ws,
            &recusa_assinada(
                srv,
                &a,
                &desafio,
                contrato::IDENTIDADE_RECUSADA.codigo,
                "Nó desconhecido.",
            ),
        )
        .await;
    };
    let versao_no = if incompativel { 0 } else { versao.unwrap_or(0) };
    let chave_no = util::de_b64_fixo::<32>(&registro.chave_publica);
    let assinatura = prova["assinatura"]
        .as_str()
        .and_then(util::de_b64_fixo::<64>);
    let prova_ok = match (chave_no, assinatura) {
        (Some(k), Some(s)) => {
            identidade::conferir(&k, Papel::No, &a.t(&desafio, versao_no, ""), &s).is_ok()
        }
        _ => false,
    };
    if !prova_ok {
        srv.banco
            .auditar(json!({"tipo": "conexao.desafio_invalido", "no": no}));
        return fechar_com(
            &mut ws,
            &recusa_assinada(
                srv,
                &a,
                &desafio,
                contrato::DESAFIO_INVALIDO.codigo,
                "Prova inválida.",
            ),
        )
        .await;
    }
    if registro.estado != "ativo" {
        srv.banco
            .auditar(json!({"tipo": "conexao.identidade_revogada", "no": no}));
        return fechar_com(
            &mut ws,
            &recusa_assinada(
                srv,
                &a,
                &desafio,
                contrato::IDENTIDADE_REVOGADA.codigo,
                "Nó revogado.",
            ),
        )
        .await;
    }
    // CM-4.1/CM-4.3 (A7): o usuário do SO foi fixado no pareamento; o nó que reconecta declarando
    // outro (campo opcional `usuario` no `ola_no`) é recusado na conexão, com aviso ao dono. O
    // que o nó declara nunca muda o fixado: trocar exige novo pareamento.
    if let Some(declarado) = ola.get("usuario").filter(|v| !v.is_null()) {
        let fixado = usuario_so_fixado(&registro.usuario);
        let confere = declarado
            .as_str()
            .is_some_and(|u| util::iguais(u.trim().as_bytes(), fixado.as_bytes()));
        if !confere {
            srv.banco.auditar(
                json!({"tipo": "conexao.usuario_so_divergente", "no": no, "dono": registro.dono}),
            );
            let srv_av = srv.clone();
            let dono = registro.dono.clone();
            let no_av = no.clone();
            tokio::spawn(async move {
                crate::m1_aparelhos::avisar_seguranca_no_sino(
                    &srv_av,
                    &dono,
                    &no_av,
                    &format!("no.usuario_so_divergente:{no_av}"),
                    "Nó recusado: usuário do sistema diferente",
                    "Um nó seu tentou reconectar declarando outro usuário do sistema operacional e foi recusado. Para trocar o usuário, pareie o nó de novo.",
                )
                .await;
            });
            return fechar_com(
                &mut ws,
                &recusa_assinada(
                    srv,
                    &a,
                    &desafio,
                    contrato::IDENTIDADE_RECUSADA.codigo,
                    "Usuário do sistema operacional diferente do fixado no pareamento.",
                ),
            )
            .await;
        }
    }
    // S-11: estado visível na consulta de nós.
    let motor = ola["motor"]
        .as_str()
        .map(|s| s.chars().take(64).collect::<String>());
    let no_tx = no.clone();
    let r = srv.banco.transacao(move |tx| {
        if let Some(mut n) = banco::ler::<No>(tx, NOS, &no_tx)? {
            n.versao_incompativel = incompativel;
            n.motor = motor;
            banco::gravar(tx, NOS, &no_tx, &n)?;
        }
        Ok(())
    });
    if r.is_err() {
        let _ = ws.close(None).await;
        return;
    }
    // S-17: uma conexão autenticada por nó; a antiga fecha antes.
    if let Some(antiga) = srv.conexao(&no) {
        let _ = antiga.saida.send(Saida::Substituida);
        let mut f = antiga.fechada.clone();
        let _ = tokio::time::timeout(Duration::from_secs(5), f.wait_for(|x| *x)).await;
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let (fechou_tx, fechou_rx) = watch::channel(false);
    let geracao = srv.geracao.fetch_add(1, Ordering::SeqCst);
    let con = Arc::new(Conexao {
        no: no.clone(),
        geracao,
        saida: tx,
        pendentes: Default::default(),
        fechada: fechou_rx,
        compativel: !incompativel,
    });
    travar(&srv.conexoes).insert(no.clone(), con.clone());
    srv.avisar(
        "no.conexao",
        json!({"no": no, "estado_conexao": if incompativel { "versao_incompativel" } else { "conectado" }}),
        crate::Publico::No(no.clone()),
    );
    let validade = Duration::from_secs(srv.cfg.validade_conexao_s);
    let expira = time::OffsetDateTime::now_utc() + validade;
    let aceito = json!({"v": 0, "tipo": "aceito", "validade_s": srv.cfg.validade_conexao_s, "expira_em": util::hora_de(expira),
        "ultimo_seq": registro.ultimo_seq, "epoca": registro.epoca});
    srv.banco
        .auditar(json!({"tipo": "conexao.aceita", "no": no, "versao_incompativel": incompativel}));
    util::registrar(&format!("nó {no} conectado"));
    srv.agentes.limpar_recuperacao_paradas();
    srv.agentes.acordar_esperas.notify_one();
    if ws.send(texto(&aceito)).await.is_ok() {
        {
            let mut mapa = travar(&srv.em_voo);
            if let Some(ab) = mapa.get_mut(&no)
                && ab.geracao_conexao != geracao
            {
                ab.reconectou_em = Some(std::time::Instant::now());
            }
        }
        srv.notificar_abertura(&no);
        // Hidrata o retrato completo (`agentes`, `politica`, `perfis`, `voz`) assim que o nó
        // conecta, sem depender de alguém abrir a tela de Máquinas antes da distribuição decidir.
        if !incompativel {
            let srv_est = Arc::clone(&srv);
            let no_est = no.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if !srv_est
                    .conexao(&no_est)
                    .is_some_and(|c| c.geracao == geracao)
                {
                    return;
                }
                if let Ok(crate::comandos::Resultado::Resposta(v)) = crate::comandos::encaminhar(
                    &srv_est,
                    &no_est,
                    "no.estado",
                    json!({}),
                    None,
                    Duration::from_secs(10),
                )
                .await
                    && v["ok"] == true
                    && v["resultado"].is_object()
                {
                    crate::api::guardar_retrato_completo(&srv_est, &no_est, &v["resultado"]);
                    crate::nos_metricas::registrar_de_no_estado(&srv_est, &no_est, &v["resultado"])
                        .await;
                    crate::distribuicao_rotas::vincular_areas_padrao_do_no(
                        &srv_est,
                        &no_est,
                        &v["resultado"],
                    )
                    .await;
                    crate::distribuicao_rotas::conferir_prontidao_distribuicao_no(
                        &srv_est,
                        &no_est,
                        &v["resultado"],
                    )
                    .await;
                }
            });
        }
        laco(
            srv,
            &mut ws,
            &a,
            desafio,
            versao_no,
            rx,
            &con,
            Cadencia::PADRAO,
        )
        .await;
    }
    let _ = fechou_tx.send(true);
    srv.repasse.cancelar_do_no(&no);
    {
        let mut c = travar(&srv.conexoes);
        if c.get(&no).is_some_and(|x| x.geracao == geracao) {
            c.remove(&no);
        }
    }
    travar(&con.pendentes).clear();
    srv.notificar_abertura(&no);
    if srv.conexao(&no).is_none() {
        // B-4 (Base-2, item 2.6): nó já revogado no banco sai como
        // `revogado`, não `desconectado` (a tela não espera ele voltar).
        let revogado = srv
            .banco
            .ler::<No>(NOS, &no)
            .ok()
            .flatten()
            .is_some_and(|n| n.estado == "revogado");
        srv.avisar(
            "no.conexao",
            json!({"no": no, "estado_conexao": if revogado { "revogado" } else { "desconectado" }}),
            crate::Publico::No(no.clone()),
        );
    }
    util::registrar(&format!("nó {no} desconectado"));
}

// Os oito argumentos são o estado da conexão que o aperto de mão montou; a cadência do ping
// vem por argumento para o teste rodar o laço com batida curta.
#[allow(clippy::too_many_arguments)]
async fn laco<S>(
    srv: &Arc<Srv>,
    ws: &mut WebSocketStream<S>,
    a: &Aperto,
    desafio_inicial: [u8; 32],
    versao: u16,
    mut rx: mpsc::UnboundedReceiver<Saida>,
    con: &Arc<Conexao>,
    cadencia: Cadencia,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let validade = Duration::from_secs(srv.cfg.validade_conexao_s);
    let mut expira = tokio::time::Instant::now() + validade;
    let mut desafio = desafio_inicial;
    let mut renovando = false;
    let mut ping = tokio::time::interval(cadencia.intervalo);
    // Batida perdida não se recupera em rajada: depois de o laço ficar parado, a próxima vem
    // um intervalo inteiro adiante. Em rajada, a segunda batida fechava a conexão no mesmo
    // instante em que a primeira mandava o ping (#105056).
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut vigia = VigiaPong::default();
    // S-33 (P-48): o lote aberto, só em memória. Nada dele foi confirmado,
    // publicado nem respondido; se a conexão ou o processo cair, o nó
    // reenvia a partir do `ultimo_seq` gravado.
    let mut pend: Vec<Value> = Vec::new();
    let mut prazo: Option<tokio::time::Instant> = None;
    // F8: teto de tarefas `repasse.*` em voo simultaneamente nesta conexão de nó.
    let sem_repasse = Arc::new(tokio::sync::Semaphore::new(64));
    // Pedidos do nó (`credencial.*`, `perfil.login_codigo`, `credencial_agente.*`,
    // `credencial_cli.*`, `chave.resolver`) rodam fora do laço WS numa fila FIFO limitada
    // para nunca travar `Ping`/`Pong` nem respostas de comandos quando o SQLite estiver ocupado.
    let (tx_pedidos, mut rx_pedidos) = mpsc::channel::<Value>(256);
    {
        let srv_p = srv.clone();
        let no_p = a.no.clone();
        let saida_p = con.saida.clone();
        tokio::spawn(async move {
            while let Some(v) = rx_pedidos.recv().await {
                let r = if v["nome"] == "chave.resolver" {
                    crate::cofre_processo::resolver(&srv_p, &no_p, &v).await
                } else {
                    let srv_b = srv_p.clone();
                    let no_b = no_p.clone();
                    let id_fallback = v["id"].clone();
                    match tokio::task::spawn_blocking(move || pedido_do_no(&srv_b, &no_b, &v)).await
                    {
                        Ok(r) => r,
                        Err(_) => json!({
                            "v": 1,
                            "tipo": "retorno",
                            "id": id_fallback,
                            "ok": false,
                            "erro": erro_json(
                                contrato::INTERNO.codigo,
                                "Falha interna ao atender pedido do nó.",
                                true,
                            ),
                        }),
                    }
                };
                if saida_p.send(Saida::Texto(r.to_string())).is_err() {
                    break;
                }
            }
        });
    }
    loop {
        let fecha_em =
            prazo.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
        tokio::select! {
            biased;
            s = rx.recv() => match s {
                Some(Saida::Texto(t)) => { if ws.send(Message::text(t)).await.is_err() { return } }
                Some(Saida::Revogar) => {
                    // S-19: assina com o desafio vigente (o do aperto ou o da última renovação).
                    // O lote aberto não é gravado nem confirmado.
                    return fechar_com(ws, &recusa_assinada(srv, a, &desafio, contrato::IDENTIDADE_REVOGADA.codigo, "O nó foi revogado.")).await;
                }
                Some(Saida::Substituida | Saida::Encerrar) | None => {
                    // S-40: o lote aberto fecha antes de a conexão sair.
                    let _ = gravar_eventos(srv, ws, &a.no, std::mem::take(&mut pend)).await;
                    let _ = ws.close(None).await;
                    return
                }
            },
            _ = tokio::time::sleep_until(fecha_em), if prazo.is_some() => {
                // S-33: o lote fecha pelo prazo.
                prazo = None;
                if !gravar_eventos(srv, ws, &a.no, std::mem::take(&mut pend)).await { return }
            }
            _ = tokio::time::sleep_until(expira) => {
                // S-18: venceu sem renovação concluída.
                srv.banco.auditar(json!({"tipo": "conexao.credencial_vencida", "no": a.no}));
                return fechar_com(ws, &recusa_assinada(srv, a, &desafio, contrato::CREDENCIAL_VENCIDA.codigo, "A credencial de conexão venceu.")).await;
            }
            // A leitura vem antes da batida do ping (#105056): com o laço atrasado, o que o nó
            // já mandou (o `pong` inclusive) é lido antes de alguém concluir que ele sumiu.
            m = ws.next() => {
                let Some(Ok(m)) = m else { return };
                vigia.chegou_quadro();
                let mut lote = vec![m];
                // Lê de uma vez o que já chegou.
                while lote.len() < TETO_LOTE {
                    match ws.next().now_or_never() {
                        Some(Some(Ok(x))) => lote.push(x),
                        _ => break,
                    }
                }
                let eventos = &mut pend;
                for m in lote {
                    let v = match m {
                        Message::Text(t) => match serde_json::from_str::<Value>(t.as_str()) {
                            Ok(v) if v.is_object() => v,
                            _ => { fechar_invalida(ws).await; return }
                        },
                        Message::Pong(_) | Message::Ping(_) | Message::Frame(_) => continue,
                        Message::Binary(_) => { fechar_invalida(ws).await; return }
                        Message::Close(_) => { let _ = gravar_eventos(srv, ws, &a.no, std::mem::take(eventos)).await; return }
                    };
                    if v["tipo"] == "evento" {
                        // S-33: o lote abre no primeiro evento e fecha pelo
                        // prazo (PRAZO_LOTE) ou pelo tamanho (TETO_LOTE).
                        if eventos.is_empty() {
                            prazo = Some(tokio::time::Instant::now() + PRAZO_LOTE);
                        }
                        eventos.push(v);
                        if eventos.len() >= TETO_LOTE {
                            prazo = None;
                            if !gravar_eventos(srv, ws, &a.no, std::mem::take(eventos)).await { return }
                        }
                        continue;
                    }
                    // Qualquer outra mensagem do nó (resposta, recebido,
                    // pedido, renovação) fecha o lote antes: a resposta de um
                    // comando só segue depois de gravado tudo o que o nó
                    // mandou antes dela (M-15, M-17, S-32).
                    prazo = None;
                    if !gravar_eventos(srv, ws, &a.no, std::mem::take(eventos)).await { return }
                    match v["tipo"].as_str() {
                        Some("renovar") => {
                            let Ok(d) = util::aleatorio::<32>() else { return };
                            desafio = d;
                            renovando = true;
                            if ws.send(texto(&json!({"v": 0, "tipo": "desafio", "desafio": util::b64(&desafio)}))).await.is_err() { return }
                        }
                        Some("prova") if renovando => {
                            let chave: Option<No> = srv.banco.ler(NOS, &a.no).ok().flatten();
                            let k = chave.and_then(|n| util::de_b64_fixo::<32>(&n.chave_publica));
                            let s = v["assinatura"].as_str().and_then(util::de_b64_fixo::<64>);
                            let ok = matches!((k, s), (Some(k), Some(s)) if identidade::conferir(&k, Papel::No, &a.t(&desafio, versao, ""), &s).is_ok());
                            if !ok {
                                return fechar_com(ws, &recusa_assinada(srv, a, &desafio, contrato::DESAFIO_INVALIDO.codigo, "Prova de renovação inválida.")).await;
                            }
                            renovando = false;
                            expira = tokio::time::Instant::now() + validade;
                            let nova = util::hora_de(time::OffsetDateTime::now_utc() + validade);
                            srv.banco.auditar(json!({"tipo": "conexao.renovada", "no": a.no}));
                            util::registrar(&format!("nó {}: credencial de conexão renovada", a.no));
                            if ws.send(texto(&json!({"v": 0, "tipo": "aceito", "validade_s": srv.cfg.validade_conexao_s, "expira_em": nova}))).await.is_err() { return }
                        }
                        Some("recebido") => {
                            if let Some(id) = v["id"].as_str()
                                && let Some(p) = travar(&con.pendentes).get(id)
                            {
                                p.recebido.store(true, Ordering::SeqCst);
                                util::registrar(&format!("nó {}: recebido {id}", a.no));
                            }
                        }
                        Some("resposta") => {
                            if let Some(id) = v["id"].as_str() {
                                let p: Option<Pendente> = travar(&con.pendentes).remove(id);
                                if let Some(p) = p {
                                    let _ = p.resposta.send(v);
                                } else {
                                    reconciliar_abertura_tardia(srv, &a.no, id, &v);
                                }
                            }
                        }
                        Some("pedido") => {
                            if matches!(
                                v["nome"].as_str(),
                                Some("repasse.abrir" | "repasse.ler" | "repasse.cancelar")
                            ) {
                                // F8 (§2.9): pedidos de repasse fazem rede/long-poll e rodam em
                                // tarefa própria com teto por conexão para não bloquear o WS.
                                match sem_repasse.clone().try_acquire_owned() {
                                    Ok(perm) => {
                                        let srv_c = srv.clone();
                                        let no_c = a.no.clone();
                                        let tx_c = con.saida.clone();
                                        tokio::spawn(async move {
                                            let _perm = perm;
                                            let r = crate::agentes_repasse::tratar_pedido_no(
                                                srv_c, no_c, v,
                                            )
                                            .await;
                                            let _ = tx_c.send(Saida::Texto(r.to_string()));
                                        });
                                    }
                                    Err(_) => {
                                        let r = json!({
                                            "v": 1,
                                            "tipo": "retorno",
                                            "id": v["id"].clone(),
                                            "ok": false,
                                            "erro": erro_json(
                                                contrato::REPASSE_LIMITE.codigo,
                                                "Muitos pedidos de repasse simultâneos neste nó.",
                                                true,
                                            ),
                                        });
                                        if ws.send(texto(&r)).await.is_err() { return }
                                    }
                                }
                            } else if let Err(err) = tx_pedidos.try_send(v) {
                                let v_orig = err.into_inner();
                                let r = json!({
                                    "v": 1,
                                    "tipo": "retorno",
                                    "id": v_orig["id"].clone(),
                                    "ok": false,
                                    "erro": erro_json(
                                        contrato::INTERNO.codigo,
                                        "Muitos pedidos pendentes neste nó; tente novamente.",
                                        true,
                                    ),
                                });
                                if ws.send(texto(&r)).await.is_err() { return }
                            }
                        }
                        _ => {}
                    }
                }
                // Os eventos que sobraram ficam no lote aberto, até o prazo.
            }
            agendada = ping.tick() => {
                let atraso = tokio::time::Instant::now().saturating_duration_since(agendada);
                match vigia.batida(atraso, cadencia.tolerancia) {
                    // O atraso fica no registro mesmo quando não derruba ninguém: é a prova
                    // de que o laço deste nó ficou parado, e por quanto tempo.
                    Batida::Ping => if atraso >= cadencia.tolerancia {
                        util::registrar(&format!(
                            "nó {}: o laço do servidor atrasou {} ms na batida do ping; a conexão segue",
                            a.no,
                            atraso.as_millis()
                        ));
                    },
                    Batida::PingAdiado => util::registrar(&format!(
                        "nó {}: sem sinal de vida desde o último ping, mas o laço do servidor atrasou {} ms; espera mais um intervalo antes de fechar",
                        a.no,
                        atraso.as_millis()
                    )),
                    Batida::Fechar => {
                        util::registrar(&format!(
                            "nó {}: sem sinal de vida desde o último ping, há {:.1} s; fechando a conexão",
                            a.no,
                            (cadencia.intervalo + atraso).as_secs_f64()
                        ));
                        let _ = ws.close(None).await;
                        return;
                    }
                }
                if ws.send(Message::Ping(Vec::new().into())).await.is_err() { return }
            }
        }
    }
}

async fn fechar_invalida<S>(ws: &mut WebSocketStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    let _ = ws
        .close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: contrato::MENSAGEM_INVALIDA.codigo.into(),
        }))
        .await;
}

/// Reconcilia uma `resposta` de `sessao.abrir` que chegou após `202 em_andamento`:
/// - se `ok: true`, cria ou marca `SESSOES[sessao]` com dono/mãe/delegação ANTES de
///   soltar `em_voo` (cobre a ordem do contrato §5.2 `resposta` → `sessao.aberta`);
/// - se `ok: false`, libera `em_voo` para a próxima abertura não ficar presa;
/// - também consulta `aberturas_tardias` caso a vaga ativa já tenha expirado após
///   queda/reconexão sem reinício do motor.
fn reconciliar_abertura_tardia(srv: &Srv, no: &str, cmd_id: &str, v: &Value) {
    let ativa = travar(&srv.em_voo)
        .get(no)
        .filter(|cur| cur.cmd_ids.iter().any(|c| c == cmd_id))
        .cloned();
    let (ab, era_ativa) = match ativa {
        Some(ab) => (ab, true),
        None => {
            let agora = std::time::Instant::now();
            let mut tardias = travar(&srv.aberturas_tardias);
            tardias.retain(|_, t| t.expira_em > agora);
            let achada = tardias
                .get(cmd_id)
                .filter(|t| t.no == no)
                .map(|t| t.abertura.clone());
            if let Some(ref a) = achada {
                for cid in &a.cmd_ids {
                    tardias.remove(cid);
                }
            }
            match achada {
                Some(ab) => (ab, false),
                None => return,
            }
        }
    };
    let mut sessao_para_notificar: Option<String> = None;
    if v["ok"] == true
        && let Some(sessao) = v["resultado"]["sessao"]
            .as_str()
            .filter(|s| util::id_valido(s))
    {
        let sessao_s = sessao.to_owned();
        let no_s = no.to_owned();
        let ab_tx = ab.clone();
        let gravou = srv.banco.transacao(move |tx| {
            let mut s: Value = banco::ler::<Value>(tx, crate::banco::SESSOES, &sessao_s)?
                .unwrap_or_else(|| {
                    projecao::sessao_nova(&sessao_s, &no_s, Some(&ab_tx.pessoa), &ab_tx.dados)
                });
            if s["no"] != no_s.as_str() {
                return Ok(());
            }
            if s["dono_sessao"].is_null() {
                s["dono_sessao"] = json!(ab_tx.pessoa);
            }
            if s["dono_sessao"] == ab_tx.pessoa.as_str() {
                if s.get("area").is_none_or(Value::is_null)
                    && let Some(ar) = &ab_tx.area
                {
                    s["area"] = json!(ar);
                }
                if s.get("sessao_mae").is_none()
                    && let Some(m) = &ab_tx.sessao_mae
                    && m != &sessao_s
                {
                    s["sessao_mae"] = json!(m);
                    banco::registrar_vinculo_tx(tx, m, &sessao_s)?;
                }
                if s.get("delegacao").is_none()
                    && let Some(del) = &ab_tx.delegacao
                {
                    s["delegacao"] = del.clone();
                }
                if s.get("tarefa_id").is_none_or(Value::is_null)
                    && let Some(tid) = &ab_tx.tarefa_id
                {
                    s["tarefa_id"] = json!(tid);
                }
                if s.get("item_id").is_none_or(Value::is_null)
                    && let Some(iid) = ab_tx.item_id
                {
                    s["item_id"] = json!(iid);
                }
                if s.get("reserva").is_none()
                    && let Some(resv) = ab_tx.dados.get("reserva").filter(|v| v.is_array())
                {
                    s["reserva"] = resv.clone();
                }
                banco::gravar(tx, crate::banco::SESSOES, &sessao_s, &s)?;
                // A10 (revisão R1) + R5 (MÉDIO): tenta persistir `agentes_contas_conversas` sob
                // `SAVEPOINT` na abertura tardia (`202`), preservando `servico_sessoes` com
                // `dono_sessao`/`reserva`/`delegacao` caso a conta tenha ficado inelegível.
                if let Some((ref prov, ref cr)) = ab_tx.conta_resolvida {
                    let _ = crate::agentes_contas::tentar_registrar_conta_da_conversa_tx(
                        tx,
                        &sessao_s,
                        &ab_tx.pessoa,
                        &no_s,
                        prov,
                        &cr.conta_id,
                        cr.escolha,
                        "resposta_tardia",
                    )?;
                }
            }
            Ok(())
        });
        if gravou.is_ok() && (ab.sessao_mae.is_some() || ab.delegacao.is_some()) {
            sessao_para_notificar = Some(sessao.to_owned());
        }
    }
    // : respondida (ok ou não), a abertura terminou: sai da vaga ativa e também de
    // `aberturas_tardias`, caso tenha sido arquivada depois da leitura de `ativa`.
    if era_ativa && srv.liberar_abertura(no, ab.id) {
        srv.notificar_abertura(no);
    }
    if let Some(sid) = sessao_para_notificar {
        crate::equipe::notificar_atualizacao(srv, &ab.pessoa, &sid);
    }
}

/// Pedidos do nó (seção 7 do contrato): credenciais de servidores de
/// ferramentas (S-26, S-28), código de login (`C10-26`) e credenciais de agente (`C10-28`).
fn pedido_do_no(srv: &Srv, no: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    match v["nome"].as_str() {
        Some("credencial.emitir") => crate::ferramentas::emitir(srv, no, v),
        Some("credencial.revogar") => crate::ferramentas::revogar_do_no(srv, no, v),
        Some("perfil.login_codigo") => crate::agentes_contas::pedido_login_codigo(srv, no, v),
        Some("credencial_agente.obter") => {
            crate::agentes_contas::pedido_credencial_agente(srv, no, v)
        }
        // Leo: token de CLI do cofre, só com o bilhete de um `cli.login` a este nó.
        Some("credencial_cli.obter") => crate::login_cli::pedido_credencial_cli(no, v),
        _ => {
            json!({"v": 1, "tipo": "retorno", "id": id, "ok": false, "erro": erro_json(contrato::COMANDO_DESCONHECIDO.codigo, "Pedido desconhecido.", false)})
        }
    }
}

/// Envelope mínimo de um evento (S-32).
fn envelope_valido(e: &Value) -> bool {
    e["seq"].as_u64().is_some_and(|s| s >= 1)
        && e["epoca"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 128)
        && e["nome"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 128)
        && e["hora"].is_string()
        && e["dados"].is_object()
        && e.get("sessao")
            .is_none_or(|s| s.as_str().is_some_and(util::id_valido))
}

/// Grava um lote de eventos antes de confirmar (S-32, S-33, S-34) e manda
/// `confirmacao`. `false` quando a conexão tem de fechar.
async fn gravar_eventos<S>(
    srv: &Arc<Srv>,
    ws: &mut WebSocketStream<S>,
    no: &str,
    lote: Vec<Value>,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if lote.is_empty() {
        return true;
    }
    if !lote.iter().all(envelope_valido) {
        fechar_invalida(ws).await;
        return false;
    }
    // M1-R2: aplica contrapressão antes de avançar `ultimo_seq` caso o worker FIFO de contas/limites
    // deste nó tenha atingido o teto de lotes pendentes; o nó reconecta e reenvia sem perda.
    if srv.agentes.fila_eventos_cheia(no) {
        util::registrar(&format!(
            "nó {no}: fila de pós-processamento de agentes cheia; fechando para reenvio"
        ));
        let _ = ws.close(None).await;
        return false;
    }
    // A gravação (dois `fsync`) roda fora dos fios do tokio, para não parar
    // o fluxo ao vivo nem as rotas enquanto o disco trabalha. A confirmação
    // só sai quando ela volta (S-32, S-33).
    let (srv2, no2) = (srv.clone(), no.to_owned());
    let Ok(Some((ult, houve, salto, aceitos_agentes, permissoes_abertas))) =
        tokio::task::spawn_blocking(move || gravar_lote(&srv2, &no2, lote)).await
    else {
        return false;
    };
    for (sessao_id, dados_perm) in permissoes_abertas {
        crate::filtros_revisao_rotas::tentar_auto_aprovar_permissao_sessao(
            Arc::clone(srv),
            no.to_owned(),
            sessao_id,
            dados_perm,
        );
    }
    // C1 (revisão R1) + M1-R2: enfileira IMEDIATAMENTE após o commit de `gravar_lote` e ANTES de
    // `ws.send(confirmacao)`, no worker FIFO serializado por `no_id` (reutilizado em `Substituida`),
    // evitando perda permanente se `ws.send(confirmacao)` falhar e mantendo `laco()` livre.
    if !aceitos_agentes.is_empty() {
        for ev in aceitos_agentes
            .iter()
            .filter(|e| e["nome"].as_str() == Some("no.estado"))
        {
            if let Some(agentes) = ev["dados"].get("agentes").and_then(Value::as_array) {
                let pares = crate::modelos_descoberta::extrair_modelos_de_agentes_estado(agentes);
                if !pares.is_empty() {
                    let srv_bg = Arc::clone(srv);
                    tokio::spawn(async move {
                        for (prov, modelos) in pares {
                            let _ = crate::modelos_descoberta::registrar_modelos_provedor(
                                &srv_bg, &prov, &modelos,
                            )
                            .await;
                        }
                    });
                }
            }
        }
        srv.agentes.enfileirar_eventos_no(srv, no, aceitos_agentes);
    }
    if houve
        && ws
            .send(texto(
                &json!({"v": 1, "tipo": "confirmacao", "ate_seq": ult}),
            ))
            .await
            .is_err()
    {
        return false;
    }
    if salto {
        util::registrar(&format!(
            "nó {no}: salto na sequência; fechando para reenvio"
        ));
        let _ = ws.close(None).await;
        return false;
    }
    true
}

/// : o `gravar_lote` do canal com uma pausa injetada entre a leitura da abertura em voo
/// e a gravação (a "gravação lenta"), para o teste de integração fixar a ordem da disputa
/// sem relógio. `pub` + `#[doc(hidden)]`; `true` = gravou.
#[doc(hidden)]
pub fn gravar_lote_com_pausa_para_teste(
    srv: &Srv,
    no: &str,
    lote: Vec<Value>,
    pausa: &dyn Fn(),
) -> bool {
    gravar_lote_com(srv, no, lote, Some(pausa)).is_some()
}

/// O mesmo `gravar_lote` do canal, para o teste de integração gravar um lote do nó sem
/// WebSocket (`pub` + `#[doc(hidden)]`, como `m1_midias`). `true` = gravou.
#[doc(hidden)]
pub fn gravar_lote_do_no_para_teste(srv: &Srv, no: &str, lote: Vec<Value>) -> bool {
    gravar_lote(srv, no, lote).is_some()
}

/// Confere a sequência e grava o lote (S-32). `None` quando a conexão tem
/// de fechar; senão `(ate_seq, confirmar?, houve salto?, eventos_agentes, permissoes_abertas)`.
#[allow(clippy::type_complexity)]
fn gravar_lote(
    srv: &Srv,
    no: &str,
    lote: Vec<Value>,
) -> Option<(u64, bool, bool, Vec<Value>, Vec<(String, Value)>)> {
    gravar_lote_com(srv, no, lote, None)
}

#[allow(clippy::type_complexity)]
fn gravar_lote_com(
    srv: &Srv,
    no: &str,
    lote: Vec<Value>,
    pausa: Option<&dyn Fn()>,
) -> Option<(u64, bool, bool, Vec<Value>, Vec<(String, Value)>)> {
    let registro: Option<No> = srv.banco.ler(NOS, no).ok().flatten();
    let registro = registro?;
    let (mut ult, mut ep) = (registro.ultimo_seq, registro.epoca.clone());
    let mut aceitos = Vec::new();
    let mut trocas = Vec::new();
    let mut salto = None;
    let mut houve = false;
    for mut e in lote {
        let (seq, epoca) = (
            e["seq"].as_u64().unwrap_or(0),
            e["epoca"].as_str().unwrap_or_default().to_owned(),
        );
        if ep.as_deref() != Some(epoca.as_str()) {
            trocas.push(json!({"tipo": "eventos.troca_de_epoca", "no": no, "de": ep, "para": epoca, "primeiro_seq": seq}));
            ep = Some(epoca);
            ult = seq;
            crate::agentes_contas::sanitizar_evento_antes_de_gravar(&mut e);
            crate::nucleo::origem::anotar_evento(srv, &mut e);
            aceitos.push(e);
        } else if seq <= ult {
            // M-32: reenvio duplicado; não grava nem publica, só confirma.
            houve = true;
        } else if seq == ult + 1 {
            ult = seq;
            crate::agentes_contas::sanitizar_evento_antes_de_gravar(&mut e);
            crate::nucleo::origem::anotar_evento(srv, &mut e);
            aceitos.push(e);
        } else {
            salto = Some((ult, seq));
            break;
        }
    }
    if !gravar_e_publicar(srv, no, &aceitos, ult, ep, &trocas, salto, pausa) {
        return None;
    }
    let teve_aceitos = !aceitos.is_empty();
    let encerradas_lote: std::collections::HashSet<String> = aceitos
        .iter()
        .filter(|e| e["nome"].as_str() == Some("permissao.encerrada"))
        .filter_map(|e| {
            e["dados"]["pedido"]
                .as_str()
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
        })
        .collect();
    let mut permissoes_abertas: Vec<(String, Value)> = Vec::new();
    let mut aceitos_agentes: Vec<Value> = Vec::new();
    for e in aceitos {
        match e["nome"].as_str() {
            Some("permissao.pedida") => {
                let ped = e["dados"]["pedido"].as_str().unwrap_or_default();
                let sid = e["sessao"].as_str().unwrap_or_default();
                if !ped.is_empty() && !sid.is_empty() && !encerradas_lote.contains(ped) {
                    let mut dados = e["dados"].clone();
                    if dados.get("turno").is_none_or(Value::is_null)
                        && let Some(o) = dados.as_object_mut()
                    {
                        o.insert("turno".to_owned(), e["turno"].clone());
                    }
                    permissoes_abertas.push((sid.to_owned(), dados));
                }
            }
            Some(
                "conta.estado"
                | "perfil.login"
                | "sessao.aberta"
                | "turno.inicio"
                | "turno.fim"
                | "limite"
                | "no.estado",
            ) => aceitos_agentes.push(e),
            _ => {}
        }
    }
    Some((
        ult,
        houve || teve_aceitos,
        salto.is_some(),
        aceitos_agentes,
        permissoes_abertas,
    ))
}

/// Uma transação atômica no `nucleo.db` (outbox + projeção + auditoria) seguida
/// de repasse ao `eventos.db` e publicação ao vivo em ordem de `seq_global` (CM-2.4, S-42).
#[allow(clippy::too_many_arguments)]
fn gravar_e_publicar(
    srv: &Srv,
    no: &str,
    aceitos: &[Value],
    ult: u64,
    ep: Option<String>,
    trocas: &[Value],
    salto: Option<(u64, u64)>,
    pausa: Option<&dyn Fn()>,
) -> bool {
    let _ordem = travar(&srv.gravacao);
    let para_gravar: Vec<Value> = aceitos
        .iter()
        .filter(|e| e["nome"] != "no.estado")
        .cloned()
        .collect();
    // Enquanto houver abertura `202` arquivada pendente neste nó, uma `sessao.aberta`
    // inédita pode ser da abertura antiga e não pode ser atribuída ao `em_voo` corrente
    // (nem consumi-lo); quem reivindica dono/vínculo é a `resposta` correspondente.
    let em_voo = if srv.tem_abertura_tardia_no(no) {
        None
    } else {
        travar(&srv.em_voo).get(no).cloned()
    };
    if let Some(p) = pausa {
        p();
    }
    let consumiu_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let consumiu_tx = consumiu_flag.clone();
    let para_gravar_tx = para_gravar.clone();
    let aceitos_tx = aceitos.to_vec();
    let trocas_tx = trocas.to_vec();
    let no_tx = no.to_owned();
    let em_voo_tx = em_voo.clone();
    let gravados = match srv
        .banco
        .gravar_lote_e_estado(no, &para_gravar, move |tx, gravados| {
            let ids: std::collections::HashMap<(&str, u64), u64> = para_gravar_tx
                .iter()
                .zip(gravados)
                .map(|(e, g)| {
                    (
                        (
                            e["epoca"].as_str().unwrap_or_default(),
                            e["seq"].as_u64().unwrap_or(0),
                        ),
                        g.evento_id,
                    )
                })
                .collect();
            let mut n = banco::ler::<No>(tx, NOS, &no_tx)?.ok_or("nó sumiu")?;
            n.ultimo_seq = ult;
            n.epoca = ep.clone();
            let mut em_voo_restante = em_voo_tx.as_ref();
            for e in &aceitos_tx {
                let chave_ev = (
                    e["epoca"].as_str().unwrap_or_default(),
                    e["seq"].as_u64().unwrap_or(0),
                );
                let id = ids.get(&chave_ev).copied();
                if projecao::aplicar(tx, &mut n, e, id, em_voo_restante)? {
                    consumiu_tx.store(true, Ordering::SeqCst);
                    em_voo_restante = None;
                }
            }
            banco::gravar(tx, NOS, &no_tx, &n)?;
            for t in &trocas_tx {
                banco::auditar(tx, t)?;
            }
            if let Some((a, b)) = salto {
                banco::auditar(
                    tx,
                    &json!({"tipo": "eventos.salto", "no": no_tx, "ultimo_seq": a, "recebido": b}),
                )?;
            }
            Ok(())
        }) {
        Ok(g) => g,
        Err(e) => {
            util::registrar(&format!("nó {no}: falha ao gravar eventos/projeção: {e}"));
            return false;
        }
    };
    let consumiu_em_voo = consumiu_flag.load(Ordering::SeqCst);
    // : entre a leitura de `em_voo` acima e aqui, a graça de outra abertura pode ter
    // vencido e arquivado esta (já consumida) em `aberturas_tardias`; deixada lá, ela tiraria
    // o dono da próxima sessão do nó por 10 min. `liberar_abertura` limpa as duas.
    if consumiu_em_voo
        && let Some(v) = &em_voo
        && srv.liberar_abertura(no, v.id)
    {
        srv.notificar_abertura(no);
    }
    // C-21, S-22: o detalhe de `no.estado` vai só a dono e autorizados.
    for e in aceitos.iter().filter(|e| e["nome"] == "no.estado") {
        srv.avisar(
            "no.estado",
            json!({"no": no, "hora": e["hora"], "dados": e["dados"]}),
            crate::Publico::DetalheDoNo(no.to_owned()),
        );
    }
    let mut equipe_tocadas: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut gasto_tocadas: std::collections::HashSet<String> = std::collections::HashSet::new();
    for g in gravados {
        let env = g.envelope;
        let sessao = env["sessao"].as_str().map(str::to_owned);
        if let Some(sid) = &sessao {
            if matches!(
                env["nome"].as_str(),
                Some(
                    "sessao.aberta"
                        | "sessao.estado"
                        | "sessao.info"
                        | "turno.fim"
                        | "fila.mudou"
                        | "permissao.pedida"
                        | "permissao.encerrada"
                )
            ) {
                equipe_tocadas.insert(sid.clone());
            }
            if env["nome"].as_str() == Some("turno.fim")
                || (env["nome"].as_str() == Some("uso") && env["dados"].get("custo").is_some())
            {
                gasto_tocadas.insert(sid.clone());
            }
        }
        let _ = srv.ao_vivo.send(AoVivo {
            seq_global: g.seq_global,
            evento_id: g.evento_id,
            sessao,
            envelope: Arc::new(env),
        });
    }
    // Solta a trava global `gravacao` antes de consultar/notificar equipe e gasto (evita bloquear outros nós).
    drop(_ordem);
    for sid in equipe_tocadas {
        if let Ok(Some(s)) = srv.banco.ler::<Value>(crate::banco::SESSOES, &sid)
            && let Some(dono) = s["dono_sessao"].as_str()
        {
            let tem_mae = s.get("sessao_mae").and_then(Value::as_str).is_some();
            if tem_mae || srv.banco.tem_filhas(&sid).unwrap_or(false) {
                crate::equipe::notificar_atualizacao(srv, dono, &sid);
            }
        }
    }
    for sid in gasto_tocadas {
        if let Ok(Some(s)) = srv.banco.ler::<Value>(crate::banco::SESSOES, &sid)
            && let Some(dono) = s["dono_sessao"].as_str()
        {
            crate::gasto::notificar_atualizacao(srv, dono, &sid);
        }
    }
    true
}

#[cfg(test)]
mod testes_vida_do_canal {
    //! #105056: o servidor derrubava nó saudável por "falta de pong" depois de ele próprio
    //! ficar parado. Os testes rodam o laço de verdade sobre um canal em memória, com batida
    //! curta, e param o laço de dois jeitos: preso num envio que não cabe no canal
    //! ([`prender_laco_num_envio`]) ou com o fio inteiro dormindo.

    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;

    const NO: &str = "no-de-teste";
    const INTERVALO: Duration = Duration::from_millis(300);
    /// Sem o intervalo extra do laço atrasado: o que segura a conexão é só a ordem do laço.
    const SEM_ADIAMENTO: Cadencia = Cadencia {
        intervalo: INTERVALO,
        tolerancia: Duration::MAX,
    };
    const COM_ADIAMENTO: Cadencia = Cadencia {
        intervalo: INTERVALO,
        tolerancia: Duration::from_millis(30),
    };

    #[test]
    fn vigia_fecha_depois_de_um_intervalo_calado_com_o_laco_em_dia() {
        let mut v = VigiaPong::default();
        let em_dia = Duration::from_millis(2);
        assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Ping);
        assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Fechar);
    }

    #[test]
    fn vigia_qualquer_quadro_do_no_vale_como_sinal_de_vida() {
        let mut v = VigiaPong::default();
        let em_dia = Duration::from_millis(2);
        for _ in 0..5 {
            assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Ping);
            v.chegou_quadro();
        }
    }

    #[test]
    fn vigia_laco_atrasado_da_um_intervalo_a_mais_uma_vez_so() {
        let mut v = VigiaPong::default();
        let em_dia = Duration::from_millis(2);
        let atrasado = TOLERANCIA_DE_ATRASO + Duration::from_secs(40);
        assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Ping);
        // O servidor ficou 40 s sem olhar o canal: o silêncio não prova nada.
        assert_eq!(v.batida(atrasado, TOLERANCIA_DE_ATRASO), Batida::PingAdiado);
        // Mais um intervalo calado: fecha, mesmo com o laço atrasado de novo (servidor que
        // nunca fica em dia não segura para sempre a conexão de nó morto).
        assert_eq!(v.batida(atrasado, TOLERANCIA_DE_ATRASO), Batida::Fechar);

        // Um quadro no meio zera a conta, inclusive o intervalo extra já gasto.
        let mut v = VigiaPong::default();
        assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Ping);
        assert_eq!(v.batida(atrasado, TOLERANCIA_DE_ATRASO), Batida::PingAdiado);
        v.chegou_quadro();
        assert_eq!(v.batida(em_dia, TOLERANCIA_DE_ATRASO), Batida::Ping);
        assert_eq!(v.batida(atrasado, TOLERANCIA_DE_ATRASO), Batida::PingAdiado);
    }

    #[test]
    fn cadencia_padrao_e_a_do_contrato() {
        assert_eq!(Cadencia::PADRAO.intervalo, Duration::from_secs(30));
        assert!(Cadencia::PADRAO.tolerancia < Cadencia::PADRAO.intervalo);
    }

    fn srv_de_teste() -> (tempfile::TempDir, Arc<Srv>) {
        let dir = tempfile::tempdir().unwrap();
        let pasta = dir.path().join("srv");
        std::fs::create_dir_all(&pasta).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg: crate::config::Config = toml::from_str(&format!(
            "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:0\"\ncertificado = {:?}\nchave_tls = {:?}\nendereco_api = \"127.0.0.1:0\"\n",
            pasta,
            pasta.join("dummy.crt"),
            pasta.join("dummy.key"),
        ))
        .unwrap();
        let srv = Srv::novo(cfg).expect("Srv::novo");
        (dir, srv)
    }

    type WsTeste = WebSocketStream<tokio::io::DuplexStream>;

    /// Quanto cabe no canal em memória, em cada sentido.
    const CANAL: usize = 64 * 1024;

    /// O laço do servidor rodando sobre um canal em memória, visto do lado do nó.
    struct Bancada {
        /// A ponta do nó.
        no: WsTeste,
        /// A fila de saída da conexão: o que as rotas mandam ao nó.
        saida: mpsc::UnboundedSender<Saida>,
        /// A tarefa do laço. Devolve a ponta do servidor quando o laço sai, para o canal não
        /// fechar por baixo do nó de teste antes de ele ler o que ficou no caminho.
        tarefa: tokio::task::JoinHandle<WsTeste>,
    }

    async fn subir_laco(srv: &Arc<Srv>, cadencia: Cadencia) -> Bancada {
        let (lado_srv, lado_no) = tokio::io::duplex(CANAL);
        let mut ws_srv = WebSocketStream::from_raw_socket(lado_srv, Role::Server, None).await;
        let ws_no = WebSocketStream::from_raw_socket(lado_no, Role::Client, None).await;
        let (tx_saida, rx_saida) = mpsc::unbounded_channel::<Saida>();
        let (_fechou_tx, fechou_rx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: NO.to_owned(),
            geracao: 1,
            saida: tx_saida.clone(),
            pendentes: Default::default(),
            fechada: fechou_rx,
            compativel: true,
        });
        let srv = srv.clone();
        let tarefa = tokio::spawn(async move {
            let a = Aperto {
                exportado: [0u8; 32],
                nonce: [0u8; 32],
                no: NO.to_owned(),
                servidor: "srv-de-teste".to_owned(),
            };
            laco(
                &srv,
                &mut ws_srv,
                &a,
                [0u8; 32],
                1,
                rx_saida,
                &con,
                cadencia,
            )
            .await;
            ws_srv
        });
        Bancada {
            no: ws_no,
            saida: tx_saida,
            tarefa,
        }
    }

    /// Prende o laço num envio: um recado maior que o canal, que só acaba de sair quando o nó
    /// de teste ler. É como o laço para em produção (envio com o nó sem ler, gravação lenta):
    /// dentro de um ramo, sem olhar o relógio nem o soquete, com o resto do servidor rodando.
    fn prender_laco_num_envio(b: &Bancada) {
        let recado = "x".repeat(CANAL * 3);
        assert!(b.saida.send(Saida::Texto(recado)).is_ok());
    }

    /// Próximo quadro que o servidor mandou ao nó de teste; `None` se a conexão acabou.
    async fn proximo(ws: &mut WsTeste) -> Option<Message> {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(m))) => Some(m),
            Ok(_) => None,
            Err(_) => panic!("o servidor não mandou nada em 10 s"),
        }
    }

    fn pong() -> Message {
        Message::Pong(Vec::new().into())
    }

    /// O caso do #105056: o laço do nó ficou parado além da batida seguinte e, ao voltar,
    /// olhava a batida antes de ler o soquete: fechava a conexão com o `pong` do nó parado no
    /// buffer.
    #[tokio::test]
    async fn pong_parado_no_soquete_e_lido_antes_de_o_servidor_julgar() {
        let (_dir, srv) = srv_de_teste();
        let mut b = subir_laco(&srv, SEM_ADIAMENTO).await;

        assert!(
            matches!(proximo(&mut b.no).await, Some(Message::Ping(_))),
            "o primeiro quadro do servidor é o ping"
        );
        // Com o ping no ar, o laço para num envio e a batida seguinte vence com ele parado.
        prender_laco_num_envio(&b);
        tokio::time::sleep(INTERVALO + Duration::from_millis(80)).await;
        // O nó responde o ping e só depois lê o recado: quando o laço volta, a batida vencida
        // e o `pong` estão prontos na mesma olhada.
        b.no.send(pong()).await.unwrap();
        assert!(matches!(proximo(&mut b.no).await, Some(Message::Text(_))));

        let quadro = proximo(&mut b.no).await;
        assert!(
            matches!(quadro, Some(Message::Ping(_))),
            "com o pong já no soquete o servidor tem de mandar o ping seguinte, não fechar; veio {quadro:?}"
        );
        assert!(!b.tarefa.is_finished(), "a conexão do nó segue de pé");
        b.tarefa.abort();
    }

    /// Laço parado por mais de dois intervalos: as batidas perdidas não podem sair em rajada
    /// (ping e, no mesmo instante, fechamento por falta de pong).
    #[tokio::test]
    async fn batidas_perdidas_nao_saem_em_rajada() {
        let (_dir, srv) = srv_de_teste();
        let mut b = subir_laco(&srv, SEM_ADIAMENTO).await;
        // O laço para antes do primeiro ping e duas batidas vencem com ele parado.
        prender_laco_num_envio(&b);
        tokio::time::sleep(INTERVALO * 2 + Duration::from_millis(80)).await;
        assert!(matches!(proximo(&mut b.no).await, Some(Message::Text(_))));

        assert!(matches!(proximo(&mut b.no).await, Some(Message::Ping(_))));
        b.no.send(pong()).await.unwrap();
        let quadro = proximo(&mut b.no).await;
        assert!(
            matches!(quadro, Some(Message::Ping(_))),
            "depois da parada o nó tem um intervalo inteiro para responder; veio {quadro:?}"
        );
        assert!(!b.tarefa.is_finished());
        b.tarefa.abort();
    }

    /// Servidor e nó parados juntos (a máquina inteira sem CPU): quando o servidor volta
    /// primeiro, a batida está atrasada e não há nada para ler. Não é prova de nó morto.
    ///
    /// Runtime de um fio só: o `std::thread::sleep` para **todas** as tarefas, e os
    /// `yield_now` deixam o relógio do runtime e o laço rodarem sem o nó de teste tocar no
    /// soquete (a resposta automática dele ao ping só sai na próxima leitura ou escrita).
    #[tokio::test]
    async fn laco_atrasado_da_mais_um_intervalo_antes_de_fechar() {
        let (_dir, srv) = srv_de_teste();
        let mut b = subir_laco(&srv, COM_ADIAMENTO).await;

        assert!(matches!(proximo(&mut b.no).await, Some(Message::Ping(_))));
        // O nó ainda não respondeu e tudo para por mais de um intervalo.
        std::thread::sleep(INTERVALO + Duration::from_millis(120));
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }

        let quadro = proximo(&mut b.no).await;
        assert!(
            matches!(quadro, Some(Message::Ping(_))),
            "batida atrasada: o servidor manda outro ping em vez de fechar; veio {quadro:?}"
        );
        b.no.send(pong()).await.unwrap();
        assert!(matches!(proximo(&mut b.no).await, Some(Message::Ping(_))));
        assert!(!b.tarefa.is_finished());
        b.tarefa.abort();
    }

    /// Nó mandando dado sem parar não cai por causa do `pong` (que em produção chega atrás do
    /// que já estava no caminho); nó calado de verdade continua caindo.
    #[tokio::test]
    async fn no_que_manda_quadro_fica_e_no_calado_cai() {
        let (_dir, srv) = srv_de_teste();
        let mut b = subir_laco(&srv, COM_ADIAMENTO).await;

        // A ponta do nó nunca lê, então nunca responde `pong`: só manda quadros de texto.
        let fim = tokio::time::Instant::now() + INTERVALO * 5;
        while tokio::time::Instant::now() < fim {
            b.no.send(Message::text(json!({"v": 1, "tipo": "nada"}).to_string()))
                .await
                .unwrap();
            tokio::time::sleep(INTERVALO / 4).await;
        }
        assert!(
            !b.tarefa.is_finished(),
            "cinco intervalos sem pong, mas com quadros chegando: a conexão fica"
        );

        // Agora o nó se cala: o servidor fecha sozinho.
        let _ws_srv = tokio::time::timeout(Duration::from_secs(10), &mut b.tarefa)
            .await
            .expect("nó calado tem de cair")
            .unwrap();
        let mut viu_fechamento = false;
        while let Some(m) = proximo(&mut b.no).await {
            if matches!(m, Message::Close(_)) {
                viu_fechamento = true;
                break;
            }
        }
        assert!(viu_fechamento, "o servidor avisa o fechamento ao nó");
    }

    /// Regressão de produção: `sessao.aberta` recebida no laço real do canal precisa passar pelo
    /// filtro `aceitos_agentes` em `gravar_lote`, entrar no worker FIFO (`enfileirar_eventos_no`)
    /// e reconciliar `agentes_contas_perfis.opcoes_json` e `opcoes_versao_cli` preservando modos.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessao_aberta_no_laco_do_canal_reconcilia_opcoes_json_do_perfil() {
        let (_dir, srv) = srv_de_teste();
        let agora = util::agora_unix();
        let pool = srv.banco.pool_nucleo();

        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, criado_em, atualizado_em) \
             VALUES ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'usuario', 'completo', 'oidc', \
                     'ativa', ?1, ?1) \
             ON CONFLICT(pessoa) DO UPDATE SET estado = 'ativa', escopo_acesso = 'completo', origem_auth = 'oidc'",
        )
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        let no_reg = json!({
            "no": NO,
            "chave_publica": "kpub-teste-canal",
            "impressao_digital": util::sha256_hex(NO.as_bytes()),
            "dono": "ana@exemplo.com",
            "autorizados": [],
            "estado": "ativo",
            "maquina": "maq-teste-canal",
            "usuario": "leo",
            "criado_em": util::agora(),
        });
        srv.banco.gravar(NOS, NO, &no_reg).unwrap();
        crate::agentes_contas::garantir_no_em_nos_usuarios_so(&srv, NO)
            .await
            .unwrap();

        let opcoes_antigo = json!({
            "modos": [{"id": "default", "nome": "Default"}],
            "config": [{
                "id": "model",
                "category": "model",
                "currentValue": "gemini-4-neon",
                "options": [
                    {"value": "gemini-4-neon", "name": "Gemini 4 Neon"}
                ]
            }]
        })
        .to_string();
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES ('ct_canal_aberta_1', 'pessoal', 'ana@exemplo.com', 'antigravity', \
                     'login_assinatura', 'agy-canal', 'dono', 'ativa', 0, 'ativa', '', \
                     'vigente', 'a•••@exemplo.com', 'ana@exemplo.com', 'titular_reauth', \
                     ?1, 'etag-12345678', ?2, ?2, ?2)",
        )
        .bind(util::sha256_hex(b"ct_canal_aberta_1"))
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, opcoes_json, \
              opcoes_medidas_em, opcoes_versao_cli, criado_em, atualizado_em) \
             VALUES ('ct_canal_aberta_1', ?1, 'c10-ct_canal_aberta_1', 'importado_pasta', \
                     'pronto', 'ana@exemplo.com', ?2, ?3, '1.5.24', ?3, ?3)",
        )
        .bind(NO)
        .bind(&opcoes_antigo)
        .bind(agora - 86_400)
        .execute(pool)
        .await
        .unwrap();

        let mut b = subir_laco(&srv, Cadencia::PADRAO).await;
        let ev = json!({
            "v": 1,
            "tipo": "evento",
            "nome": "sessao.aberta",
            "seq": 1,
            "epoca": "ep-canal-opcoes-1",
            "hora": util::agora(),
            "sessao": "s-canal-opcoes-1",
            "dados": {
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "perfil": {"nome": "c10-ct_canal_aberta_1", "tipo": "login_no_agente"},
                "anuncio": {
                    "agente": {"id": "antigravity", "nome": "Antigravity ACP Server", "versao": "1.5.25"},
                    "opcoes": [{
                        "id": "model",
                        "categoria": "model",
                        "atual": "gemini-4-neon",
                        "valores": [
                            {"valor": "gemini-4-neon", "nome": "Gemini Neon"},
                            {"valor": "gemini-helium", "nome": "Gemini Helium"}
                        ]
                    }]
                }
            }
        });
        b.no.send(Message::text(ev.to_string())).await.unwrap();

        let mut confirmou = false;
        while let Some(m) = proximo(&mut b.no).await {
            if let Message::Text(t) = m
                && let Ok(v) = serde_json::from_str::<Value>(t.as_str())
                && v["tipo"] == "confirmacao"
                && v["ate_seq"] == 1
            {
                confirmou = true;
                break;
            }
        }
        assert!(
            confirmou,
            "servidor deve confirmar o lote com sessao.aberta"
        );

        // `enfileirar_eventos_no` roda antes do envio de `confirmacao`; aguarda a drenagem FIFO.
        srv.agentes
            .aguardar_drenagem_eventos(Duration::from_secs(5))
            .await;

        let (op_atual, ver_atual, med_em): (String, String, Option<i64>) = sqlx::query_as(
            "SELECT opcoes_json, opcoes_versao_cli, opcoes_medidas_em \
               FROM agentes_contas_perfis \
              WHERE conta_id = 'ct_canal_aberta_1' AND no_id = ?1",
        )
        .bind(NO)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(ver_atual, "1.5.25");
        assert!(med_em.is_some_and(|t| t >= agora));
        assert!(
            crate::modelos_descoberta::perfil_oferece_modelo(
                Some(&op_atual),
                "antigravity",
                "gemini-helium"
            ),
            "opcoes_json deve incluir gemini-helium após sessao.aberta no canal: {op_atual}"
        );
        let v_op: Value = serde_json::from_str(&op_atual).unwrap();
        assert_eq!(v_op["modos"][0]["id"], "default");
        b.tarefa.abort();
    }
}
