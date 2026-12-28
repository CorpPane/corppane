//! Conexão com o servidor (M-2..M-9, M-31, M-32, M-67, M-68; contrato,
//! seções 1, 3 e 5.2).
//!
//! O nó abre a conexão (não escuta em porta nenhuma). TLS 1.3 estrito, e por
//! cima a prova de identidade dos dois lados, amarrada ao valor exportado da
//! sessão TLS. Só recusa **assinada** pelo servidor desparelha o nó.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::armazenamento::EventoNovo;
use crate::contrato;
use crate::identidade::{self, Papel, ParDoNo, TAMANHO_ALEATORIO, Transcricao};
use crate::nucleo::Motor;
use crate::segredos::{Pareamento, Segredos};
use crate::tls;

type Ws = WebSocketStream<TlsStream<TcpStream>>;

const TETO_MENSAGEM: usize = 16 * 1024 * 1024;

/// Eventos mandados de uma vez antes de olhar de novo a fila de envio e a
/// leitura (entrega 8).
const FATIA_EVENTOS: usize = 32;

/// Vida do canal (contrato, seção 1): o nó manda `ping` do WebSocket nesta cadência.
const INTERVALO_PING: Duration = Duration::from_secs(30);
/// Sem nenhum quadro do servidor por mais que isto, o canal caiu e o nó reconecta (M-8).
const SILENCIO_MAXIMO: Duration = Duration::from_secs(60);
/// Atraso da batida do ping (quanto depois da hora marcada o laço conseguiu olhá-la) a partir
/// do qual quem perdeu a hora foi o nó, não o servidor.
const TOLERANCIA_DE_ATRASO: Duration = Duration::from_secs(3);

/// O que a batida do ping concluiu sobre o canal ([`VigiaServidor::batida`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Canal {
    /// O servidor deu sinal de vida dentro do prazo.
    DePe,
    /// O servidor está calado além do prazo, mas o laço do nó esteve parado: espera mais um
    /// intervalo antes de decidir.
    Adiado { calado: Duration, atraso: Duration },
    /// Calado além do prazo: o nó reconecta.
    Caiu { calado: Duration },
}

/// Vigia da vida do canal no lado do nó (#105056).
///
/// O servidor está vivo se chegou **qualquer** quadro dele dentro de [`SILENCIO_MAXIMO`] (o
/// `pong`, uma `confirmacao`, um comando). Com o servidor ocupado gravando uma fila de eventos,
/// o `pong` só sai depois que ele lê o `ping`, que está atrás dos eventos no mesmo canal:
/// esperar só pelo `pong` derrubava a conexão com as confirmações chegando.
///
/// E o nó só julga quando ele próprio esteve em dia. Se a batida saiu atrasada além de
/// [`TOLERANCIA_DE_ATRASO`], o laço ficou parado (preso num envio porque o servidor não lia, ou
/// a máquina sem CPU) e não leu o que o servidor mandou: o servidor ganha mais um intervalo,
/// uma vez só por silêncio.
#[derive(Debug)]
struct VigiaServidor {
    ultima_entrada: Instant,
    /// O silêncio em curso já ganhou o intervalo extra.
    adiado: bool,
}

impl VigiaServidor {
    fn novo(agora: Instant) -> Self {
        Self {
            ultima_entrada: agora,
            adiado: false,
        }
    }

    /// Chegou um quadro do servidor, de qualquer tipo.
    fn chegou_quadro(&mut self, agora: Instant) {
        self.ultima_entrada = agora;
        self.adiado = false;
    }

    /// Batida do ping; `atraso` é quanto o laço demorou para olhá-la depois da hora marcada.
    fn batida(&mut self, agora: Instant, atraso: Duration) -> Canal {
        let calado = agora.saturating_duration_since(self.ultima_entrada);
        if calado <= SILENCIO_MAXIMO {
            return Canal::DePe;
        }
        if atraso >= TOLERANCIA_DE_ATRASO && !self.adiado {
            self.adiado = true;
            return Canal::Adiado { calado, atraso };
        }
        Canal::Caiu { calado }
    }
}

#[derive(Debug)]
enum Falha {
    /// Recusa assinada: para de tentar (M-68).
    Desparelhar(String),
    /// Qualquer outra: reconecta com espera.
    Rede(String),
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn de_b64<const N: usize>(v: &Value) -> Option<[u8; N]> {
    let b = URL_SAFE_NO_PAD.decode(v.as_str()?).ok()?;
    <[u8; N]>::try_from(b.as_slice()).ok()
}

fn hostname() -> String {
    use crate::sistema::diversos::{Atual, Diversos};
    Atual::nome_da_maquina().unwrap_or_else(|_| "desconhecida".into())
}

/// Conecta o socket TCP com prazo de 10 s e liga `TCP_NODELAY` para evitar
/// atraso de Nagle + delayed ACK no canal de comandos e eventos.
async fn conectar_tcp(host: &str, porta: u16) -> Result<TcpStream, Falha> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, porta)))
        .await
        .map_err(|_| Falha::Rede("tempo esgotado".into()))?
        .map_err(|e| Falha::Rede(e.to_string()))?;
    if let Err(e) = tcp.set_nodelay(true) {
        eprintln!("motor: aviso ao ativar TCP_NODELAY em {host}:{porta}: {e}");
    }
    Ok(tcp)
}

/// Abre TLS + WebSocket com a configuração TLS informada e devolve o valor
/// exportado da sessão TLS.
async fn abrir_com_tls(
    cfg: Arc<rustls::ClientConfig>,
    host: &str,
    porta: u16,
    caminho: &str,
) -> Result<(Ws, [u8; 32]), Falha> {
    let nome = ServerName::try_from(host.to_owned()).map_err(|e| Falha::Rede(e.to_string()))?;
    let tcp = conectar_tcp(host, porta).await?;
    let tls = TlsConnector::from(cfg)
        .connect(nome, tcp)
        .await
        .map_err(|e| Falha::Rede(format!("TLS: {e}")))?;
    let mut exportado = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exportado, identidade::ROTULO_EXPORTADOR_TLS, None)
        .map_err(|e| Falha::Rede(format!("exportador TLS: {e}")))?;
    let url = format!("wss://{host}:{porta}{caminho}");
    let cfg_ws = WebSocketConfig::default()
        .max_message_size(Some(TETO_MENSAGEM))
        .max_frame_size(Some(TETO_MENSAGEM));
    let (ws, _) = tokio_tungstenite::client_async_with_config(url, tls, Some(cfg_ws))
        .await
        .map_err(|e| Falha::Rede(format!("WebSocket: {e}")))?;
    Ok((ws, exportado))
}

/// Abre TLS + WebSocket e devolve o valor exportado da sessão TLS. Com `raiz` (I3), o TLS
/// confia só nela; sem, nas raízes do sistema.
async fn abrir(
    endereco: &str,
    caminho_extra: Option<&str>,
    raiz: Option<&[u8]>,
) -> Result<(Ws, [u8; 32]), Falha> {
    let (host, porta, caminho) =
        tls::separar_endereco(endereco).ok_or_else(|| Falha::Rede("endereço inválido".into()))?;
    if !endereco.starts_with("wss://") {
        return Err(Falha::Rede("só wss://".into()));
    }
    let cfg = tls::config_cliente_com_raiz(raiz).map_err(Falha::Rede)?;
    abrir_com_tls(cfg, &host, porta, caminho_extra.unwrap_or(&caminho)).await
}

async fn receber_json(ws: &mut Ws, prazo: Duration) -> Result<Value, Falha> {
    loop {
        let m = tokio::time::timeout(prazo, ws.next())
            .await
            .map_err(|_| Falha::Rede("o servidor não respondeu".into()))?
            .ok_or_else(|| Falha::Rede("conexão fechada".into()))?
            .map_err(|e| Falha::Rede(e.to_string()))?;
        match m {
            Message::Text(t) => {
                return serde_json::from_str(t.as_str())
                    .map_err(|_| Falha::Rede("mensagem inválida".into()));
            }
            Message::Binary(_) => return Err(Falha::Rede("quadro binário".into())),
            Message::Close(_) => return Err(Falha::Rede("conexão fechada".into())),
            _ => {}
        }
    }
}

async fn mandar(ws: &mut Ws, v: &Value) -> Result<(), Falha> {
    ws.send(Message::text(v.to_string()))
        .await
        .map_err(|e| Falha::Rede(e.to_string()))
}

struct Aperto {
    exportado: [u8; 32],
    nonce: [u8; 32],
    no: String,
    servidor: String,
    versao: u16,
}

impl Aperto {
    fn transcricao<'a>(
        &'a self,
        desafio: &'a [u8; 32],
        versao: u16,
        codigo: &'a str,
    ) -> Transcricao<'a> {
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

/// `recusado`: só desparelha com assinatura válida e código de identidade
/// (contrato, seção 3.5).
fn tratar_recusa(msg: &Value, a: &Aperto, desafio: &[u8; 32], chave_srv: &[u8; 32]) -> Falha {
    let codigo = msg["erro"]["codigo"].as_str().unwrap_or_default();
    let assinatura: Option<[u8; 64]> = de_b64(&msg["assinatura"]);
    let valida = assinatura.is_some_and(|s| {
        identidade::conferir(
            chave_srv,
            Papel::Recusa,
            &a.transcricao(desafio, 0, codigo),
            &s,
        )
        .is_ok()
    });
    if valida
        && (codigo == contrato::IDENTIDADE_RECUSADA.codigo
            || codigo == contrato::IDENTIDADE_REVOGADA.codigo)
    {
        Falha::Desparelhar(codigo.to_owned())
    } else {
        Falha::Rede(format!(
            "recusa {} (assinatura {})",
            codigo,
            if valida { "válida" } else { "inválida" }
        ))
    }
}

/// Mantém a conexão, com reconexão crescente (M-8), até o nó ser
/// desparelhado (M-68).
pub async fn manter(m: Arc<Motor>) {
    let mut espera = m.cfg.reconexao_inicial;
    loop {
        if m.saindo() {
            return;
        }
        if m.desparelhado.load(Ordering::SeqCst) {
            eprintln!("motor: nó desparelhado; não reconecta. Pareie de novo com `motor parear`.");
            return;
        }
        let Some(par) = m.segredos.pareamento() else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let inicio = Instant::now();
        let r = uma_conexao(&m, &par).await;
        m.ligar_saida(None);
        if m.saindo() {
            return;
        }
        match r {
            Err(Falha::Desparelhar(c)) => {
                eprintln!("motor: o servidor recusou a identidade do nó ({c}): nó desparelhado.");
                let _ = m.segredos.marcar_desparelhado(&c);
                m.desparelhado.store(true, Ordering::SeqCst);
                continue;
            }
            Err(Falha::Rede(e)) => eprintln!("motor: conexão caiu ou falhou: {e}"),
            Ok(()) => eprintln!("motor: conexão encerrada"),
        }
        if inicio.elapsed() >= Duration::from_secs(60) {
            espera = m.cfg.reconexao_inicial;
        }
        // ±20% de variação.
        let var = identidade::aleatorio::<1>().map(|b| b[0]).unwrap_or(128) as f64 / 255.0;
        let s = espera.as_secs_f64() * (0.8 + 0.4 * var);
        tokio::time::sleep(Duration::from_secs_f64(s)).await;
        espera = (espera * 2).min(m.cfg.reconexao_teto);
    }
}

async fn uma_conexao(m: &Arc<Motor>, par: &Pareamento) -> Result<(), Falha> {
    let chave_srv: [u8; 32] = de_b64(&json!(par.chave_servidor))
        .ok_or_else(|| Falha::Rede("chave do servidor guardada inválida".into()))?;
    let par_no: ParDoNo = m
        .segredos
        .par_do_no()
        .map_err(|e| Falha::Rede(e.to_string()))?;
    let raiz = match &par.raiz_tls {
        None => None,
        Some(r) => Some(
            URL_SAFE_NO_PAD
                .decode(r)
                .map_err(|_| Falha::Rede("raiz TLS guardada no pareamento inválida".into()))?,
        ),
    };
    let (mut ws, exportado) = abrir(&par.endereco, None, raiz.as_deref()).await?;
    let nonce: [u8; TAMANHO_ALEATORIO] =
        identidade::aleatorio().map_err(|_| Falha::Rede("aleatório".into()))?;
    mandar(&mut ws, &json!({"v": 0, "tipo": "ola_no", "versoes": contrato::VERSOES_CONTRATO, "no": par.no, "motor": crate::VERSAO_MOTOR, "nonce": b64(&nonce)})).await?;
    let ola = receber_json(&mut ws, Duration::from_secs(15)).await?;
    if ola["tipo"] != "ola_servidor" {
        return Err(Falha::Rede("aperto de mão fora de ordem".into()));
    }
    let desafio: [u8; 32] = de_b64(&ola["desafio"])
        .ok_or_else(|| Falha::Rede(contrato::DESAFIO_INVALIDO.codigo.into()))?;
    let versao_srv = ola["versao"].as_u64().map(|v| v as u16);
    let mut a = Aperto {
        exportado,
        nonce,
        no: par.no.clone(),
        servidor: par.servidor.clone(),
        versao: 0,
    };
    // M-6, M-67: o servidor prova ser o do pareamento.
    let assinatura: Option<[u8; 64]> = de_b64(&ola["assinatura"]);
    let prova_ok = ola["servidor"] == par.servidor.as_str()
        && assinatura.is_some_and(|s| {
            identidade::conferir(
                &chave_srv,
                Papel::Servidor,
                &a.transcricao(&desafio, versao_srv.unwrap_or(0), ""),
                &s,
            )
            .is_ok()
        });
    if !prova_ok {
        let _ = ws.close(None).await;
        return Err(Falha::Rede(format!(
            "{}: o servidor não provou ser o do pareamento",
            contrato::IDENTIDADE_SERVIDOR_INVALIDA.codigo
        )));
    }
    // M-7: versão.
    let versao_ok = versao_srv.is_some_and(|v| contrato::VERSOES_CONTRATO.contains(&u32::from(v)));
    a.versao = if versao_ok {
        versao_srv.unwrap_or(0)
    } else {
        0
    };
    if !versao_ok {
        mandar(&mut ws, &json!({"v": 0, "tipo": "incompativel", "versoes": contrato::VERSOES_CONTRATO,
            "erro": {"codigo": contrato::VERSAO_INCOMPATIVEL.codigo, "mensagem": "Sem versão do contrato em comum.", "pode_repetir": false}})).await?;
    }
    let ass = par_no.assinar(Papel::No, &a.transcricao(&desafio, a.versao, ""));
    mandar(
        &mut ws,
        &json!({"v": 0, "tipo": "prova", "assinatura": b64(&ass)}),
    )
    .await?;
    let resp = receber_json(&mut ws, Duration::from_secs(15)).await?;
    match resp["tipo"].as_str() {
        Some("aceito") => {}
        Some("recusado") => return Err(tratar_recusa(&resp, &a, &desafio, &chave_srv)),
        _ => return Err(Falha::Rede("aperto de mão fora de ordem".into())),
    }
    let validade = Duration::from_secs(resp["validade_s"].as_u64().unwrap_or(600).clamp(10, 900));
    let mut renovar_em = Instant::now() + validade * 2 / 3;
    let mut desafio_atual = desafio;
    // M-32: reenvio a partir do que o servidor tem.
    let mut proximo = {
        let minha = m.arm.epoca();
        let ultimo = m.arm.seq_duravel();
        if resp["epoca"].as_str() == Some(minha.as_str()) {
            let tem = resp["ultimo_seq"].as_u64().unwrap_or(0);
            if tem > ultimo {
                m.emitir(vec![m.aviso(None, "outro", "O servidor diz ter eventos além dos que o nó gravou (armazenamento restaurado de cópia?).", json!({"detalhes": {"ultimo_seq_servidor": tem, "ultimo_seq_no": ultimo}}))]);
                ultimo + 1
            } else {
                let _ = m.arm.confirmar(tem);
                tem + 1
            }
        } else {
            m.arm.primeiro_seq().ok().flatten().unwrap_or(1)
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    if versao_ok {
        m.ligar_saida(Some(tx));
        let revogar: Vec<String> =
            std::mem::take(&mut *m.revogar_na_conexao.lock().expect("revogar"));
        for s in revogar {
            let m2 = m.clone();
            tokio::spawn(async move {
                let _ = m2
                    .pedir_ao_servidor(
                        "credencial.revogar",
                        json!({"sessao": s}),
                        Duration::from_secs(10),
                    )
                    .await;
            });
        }
        m.cutucar_sessoes();
    }
    let mut ping = tokio::time::interval(INTERVALO_PING);
    // Batida perdida não sai em rajada: depois de o laço ficar parado, a próxima vem um
    // intervalo inteiro adiante.
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut vigia = VigiaServidor::novo(Instant::now());
    let mut vida = tokio::time::interval(m.cfg.sinal_de_vida);
    vida.tick().await;
    loop {
        let aviso = m.arm.novo_evento.notified();
        tokio::pin!(aviso);
        aviso.as_mut().enable();
        // M-31: só manda o que já está durável, em ordem.
        let ha_eventos = versao_ok && proximo <= m.arm.seq_duravel();
        // Entrega 8: a ordem dos ramos é a prioridade (`biased`). A fila de
        // envio (`recebido`, respostas, pedidos) vai à frente dos eventos;
        // a leitura vem logo depois, e é nela que o `pong` do WebSocket é
        // posto na frente do próximo quadro. Os eventos saem em fatias de
        // `FATIA_EVENTOS`, e entre uma fatia e outra os ramos de cima são
        // olhados de novo.
        tokio::select! {
            biased;
            out = rx.recv() => {
                if let Some(s) = out {
                    ws.send(Message::text(s)).await.map_err(|e| Falha::Rede(e.to_string()))?;
                }
            }
            msg = ws.next() => {
                let msg = match msg {
                    None => return Ok(()),
                    Some(Err(e)) => return Err(Falha::Rede(e.to_string())),
                    Some(Ok(x)) => x,
                };
                vigia.chegou_quadro(Instant::now());
                let v: Value = match msg {
                    Message::Text(t) => match serde_json::from_str(t.as_str()) {
                        Ok(v) => v,
                        Err(_) => continue,
                    },
                    Message::Close(_) => return Ok(()),
                    Message::Binary(_) => return Err(Falha::Rede(contrato::MENSAGEM_INVALIDA.codigo.into())),
                    _ => continue,
                };
                match v["tipo"].as_str() {
                    Some("comando") => { tokio::spawn(m.clone().receber_comando(v, versao_ok)); }
                    Some("confirmacao") => {
                        let antes = m.arm.retencao().degrau;
                        if let Some(ate) = v["ate_seq"].as_u64() {
                            let _ = m.arm.confirmar(ate);
                        }
                        if antes >= 1 && m.arm.retencao().degrau == 0 {
                            m.cutucar_sessoes();
                        }
                    }
                    Some("retorno") => m.receber_retorno(&v),
                    Some("desafio") => {
                        // M-4: renovação sem intervenção.
                        let Some(d) = de_b64::<32>(&v["desafio"]) else { return Err(Falha::Rede(contrato::DESAFIO_INVALIDO.codigo.into())) };
                        desafio_atual = d;
                        let ass = par_no.assinar(Papel::No, &a.transcricao(&desafio_atual, a.versao, ""));
                        mandar(&mut ws, &json!({"v": 0, "tipo": "prova", "assinatura": b64(&ass)})).await?;
                    }
                    Some("aceito") => {
                        let val = Duration::from_secs(v["validade_s"].as_u64().unwrap_or(600).clamp(10, 900));
                        renovar_em = Instant::now() + val * 2 / 3;
                    }
                    Some("recusado") => return Err(tratar_recusa(&v, &a, &desafio_atual, &chave_srv)),
                    _ => {}
                }
            }
            _ = tokio::time::sleep_until(renovar_em) => {
                mandar(&mut ws, &json!({"v": 0, "tipo": "renovar"})).await?;
                renovar_em = Instant::now() + Duration::from_secs(3600);
            }
            agendada = ping.tick() => {
                let agora = Instant::now();
                let atraso = agora.saturating_duration_since(agendada);
                match vigia.batida(agora, atraso) {
                    // O atraso fica no registro mesmo quando o canal segue: é a prova de que o
                    // laço do nó ficou parado, e por quanto tempo.
                    Canal::DePe => if atraso >= TOLERANCIA_DE_ATRASO {
                        eprintln!(
                            "motor: o laço do nó atrasou {} ms na batida do ping; o canal segue",
                            atraso.as_millis()
                        );
                    },
                    Canal::Adiado { calado, atraso } => eprintln!(
                        "motor: {} s sem quadro do servidor, mas o laço do nó atrasou {} ms; espera mais um intervalo antes de reconectar",
                        calado.as_secs(),
                        atraso.as_millis()
                    ),
                    Canal::Caiu { calado } => return Err(Falha::Rede(format!(
                        "sem pong do servidor ({} s sem nenhum quadro dele)",
                        calado.as_secs()
                    ))),
                }
                ws.send(Message::Ping(Vec::new().into())).await.map_err(|e| Falha::Rede(e.to_string()))?;
            }
            _ = vida.tick() => {
                if versao_ok {
                    // M-9: sinal de vida só com a conexão de pé.
                    m.emitir(vec![EventoNovo::novo("no.estado", None, None, m.no_estado(false))]);
                }
            }
            _ = std::future::ready(()), if ha_eventos => {
                let fatia = m.arm.eventos_duraveis_desde(proximo, FATIA_EVENTOS).map_err(|e| Falha::Rede(e.to_string()))?;
                for (seq, b) in fatia {
                    ws.feed(Message::text(String::from_utf8_lossy(&b).into_owned())).await.map_err(|e| Falha::Rede(e.to_string()))?;
                    proximo = seq + 1;
                }
                ws.flush().await.map_err(|e| Falha::Rede(e.to_string()))?;
            }
            _ = &mut aviso => {}
        }
    }
}

/// O que o convite fixa no pareamento (I3, `src/convite.rs`).
#[derive(Debug, Clone, Default)]
pub struct Fixos {
    /// A chave pública do servidor tem de ser esta, senão nada é guardado.
    pub chave_servidor: Option<[u8; 32]>,
    /// Única raiz TLS aceita para este servidor (agora e depois, guardada no pareamento).
    pub raiz_tls: Option<Vec<u8>>,
}

/// `motor parear <endereço> <código>` (M-2; contrato, seção 3.2), ou `motor parear --convite`
/// com `fixos` vindos do convite.
pub async fn parear(
    segredos: &Segredos,
    endereco: &str,
    codigo: &str,
    fixos: &Fixos,
) -> Result<Pareamento, String> {
    let par = segredos.par_do_no().map_err(|e| e.to_string())?;
    let publica = par.publica();
    eprintln!(
        "Impressão da chave deste nó: {}",
        identidade::impressao(&publica)
    );
    eprintln!("Confira se a tela do servidor mostra a mesma impressão antes de confirmar.");
    let (mut ws, _) = abrir(endereco, Some("/pareamento"), fixos.raiz_tls.as_deref())
        .await
        .map_err(|e| format!("{e:?}"))?;
    let usuario = std::env::var("USER").unwrap_or_default();
    mandar(&mut ws, &json!({"tipo": "parear", "codigo": codigo, "chave_publica": b64(&publica), "maquina": hostname(),
        "usuario": usuario, "motor": crate::VERSAO_MOTOR, "versoes": contrato::VERSOES_CONTRATO}))
    .await
    .map_err(|e| format!("{e:?}"))?;
    let r = receber_json(&mut ws, Duration::from_secs(660))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let _ = ws.close(None).await;
    if r["tipo"] != "pareado" {
        return Err(format!(
            "pareamento recusado: {}",
            r["erro"]["mensagem"].as_str().unwrap_or("sem motivo")
        ));
    }
    let chave: [u8; 32] = de_b64(&r["chave_servidor"]).ok_or("chave do servidor inválida")?;
    let ass: [u8; 64] = de_b64(&r["assinatura"]).ok_or("assinatura inválida")?;
    identidade::conferir_bytes(
        &chave,
        &identidade::bytes_do_pareamento(&publica, codigo),
        &ass,
    )
    .map_err(|_| "a assinatura do servidor não confere: nada foi guardado".to_owned())?;
    // I3: com convite, a chave do servidor é a dele (comparação de valor público, sem segredo).
    if let Some(esperada) = &fixos.chave_servidor
        && esperada != &chave
    {
        return Err(format!(
            "a chave deste servidor ({}) não é a do convite ({}): nada foi guardado",
            identidade::impressao(&chave),
            identidade::impressao(esperada)
        ));
    }
    let novo_endereco = r["endereco"].as_str().unwrap_or(endereco);
    if !novo_endereco.starts_with("wss://") {
        return Err("endereço devolvido não é wss://".into());
    }
    let p = Pareamento {
        endereco: novo_endereco.to_owned(),
        servidor: r["servidor"]
            .as_str()
            .ok_or("sem identificador do servidor")?
            .to_owned(),
        chave_servidor: b64(&chave),
        no: r["no"]
            .as_str()
            .ok_or("sem identificador do nó")?
            .to_owned(),
        raiz_tls: fixos.raiz_tls.as_deref().map(b64),
    };
    segredos.guardar_pareamento(&p).map_err(|e| e.to_string())?;
    Ok(p)
}

#[cfg(test)]
mod testes {
    use super::*;

    use std::path::{Path, PathBuf};
    use std::process::Command;

    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn vigia_servidor_calado_alem_do_prazo_derruba_o_canal() {
        let t0 = Instant::now();
        let mut v = VigiaServidor::novo(t0);
        let em_dia = Duration::from_millis(1);
        assert_eq!(v.batida(t0 + Duration::from_secs(30), em_dia), Canal::DePe);
        assert_eq!(v.batida(t0 + Duration::from_secs(60), em_dia), Canal::DePe);
        assert_eq!(
            v.batida(t0 + Duration::from_secs(90), em_dia),
            Canal::Caiu {
                calado: Duration::from_secs(90)
            }
        );
    }

    #[test]
    fn vigia_qualquer_quadro_do_servidor_vale_como_sinal_de_vida() {
        // Servidor gravando uma fila de eventos: as confirmações chegam, o `pong` demora.
        let t0 = Instant::now();
        let mut v = VigiaServidor::novo(t0);
        let em_dia = Duration::from_millis(1);
        for s in (30..=300u64).step_by(30) {
            v.chegou_quadro(t0 + Duration::from_secs(s - 5));
            assert_eq!(
                v.batida(t0 + Duration::from_secs(s), em_dia),
                Canal::DePe,
                "aos {s} s"
            );
        }
    }

    #[test]
    fn vigia_laco_do_no_atrasado_da_um_intervalo_a_mais_uma_vez_so() {
        let t0 = Instant::now();
        let em_dia = Duration::from_millis(1);
        // O laço do nó ficou 70 s preso num envio (o servidor não lia): a batida dos 60 s só
        // foi olhada aos 130 s.
        let agora = t0 + Duration::from_secs(130);
        let atraso = Duration::from_secs(70);

        let mut v = VigiaServidor::novo(t0);
        assert_eq!(v.batida(t0 + Duration::from_secs(30), em_dia), Canal::DePe);
        assert_eq!(
            v.batida(agora, atraso),
            Canal::Adiado {
                calado: Duration::from_secs(130),
                atraso
            }
        );
        // Mais um intervalo sem nada: cai, mesmo com o laço atrasado de novo.
        assert_eq!(
            v.batida(agora + Duration::from_secs(30), atraso),
            Canal::Caiu {
                calado: Duration::from_secs(160)
            }
        );

        // Com um quadro no intervalo extra o canal segue, e a conta zera.
        let mut v = VigiaServidor::novo(t0);
        assert!(matches!(v.batida(agora, atraso), Canal::Adiado { .. }));
        v.chegou_quadro(agora + Duration::from_secs(1));
        assert_eq!(
            v.batida(agora + Duration::from_secs(30), em_dia),
            Canal::DePe
        );
        assert!(matches!(
            v.batida(agora + Duration::from_secs(100), atraso),
            Canal::Adiado { .. }
        ));
    }

    #[test]
    fn cadencia_do_no_e_a_do_contrato() {
        assert_eq!(INTERVALO_PING, Duration::from_secs(30));
        assert!(SILENCIO_MAXIMO >= INTERVALO_PING * 2);
        assert!(TOLERANCIA_DE_ATRASO < INTERVALO_PING);
    }

    struct LimparDir(PathBuf);

    impl Drop for LimparDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rodar_openssl(dir: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
        let saida = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()?;
        if !saida.status.success() {
            return Err(format!(
                "openssl {:?} falhou: {}",
                args,
                String::from_utf8_lossy(&saida.stderr)
            )
            .into());
        }
        Ok(())
    }

    #[tokio::test]
    async fn conectar_tcp_ativa_nodelay() -> Result<(), Box<dyn std::error::Error>> {
        let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
        let porta = ouvinte.local_addr()?.port();
        let servidor = tokio::spawn(async move {
            let _ = ouvinte.accept().await;
        });

        let tcp = conectar_tcp("127.0.0.1", porta)
            .await
            .map_err(|e| format!("conectar_tcp falhou: {e:?}"))?;
        assert!(matches!(tcp.nodelay(), Ok(true)));

        drop(tcp);
        let _ = servidor.await;
        Ok(())
    }

    #[tokio::test]
    async fn abrir_com_tls_ativa_nodelay_no_websocket() -> Result<(), Box<dyn std::error::Error>> {
        let dir =
            std::env::temp_dir().join(format!("motor-conexao-nodelay-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let _limpar = LimparDir(dir.clone());

        rodar_openssl(
            &dir,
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
                "1",
                "-subj",
                "/CN=motor-conexao-teste-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        )?;
        std::fs::write(
            dir.join("srv.ext"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
        )?;
        rodar_openssl(
            &dir,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                "srv.key",
                "-out",
                "srv.csr",
                "-subj",
                "/CN=127.0.0.1",
            ],
        )?;
        rodar_openssl(
            &dir,
            &[
                "x509",
                "-req",
                "-in",
                "srv.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                "srv.pem",
                "-days",
                "1",
                "-extfile",
                "srv.ext",
            ],
        )?;

        let provedor = Arc::new(rustls::crypto::ring::default_provider());
        let mut raizes = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(dir.join("ca.pem"))? {
            raizes.add(c?)?;
        }
        let cfg_cli = Arc::new(
            ClientConfig::builder_with_provider(provedor.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(raizes)
                .with_no_client_auth(),
        );

        let certs_srv: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(dir.join("srv.pem"))?.collect::<Result<Vec<_>, _>>()?;
        let chave_srv = PrivateKeyDer::from_pem_file(dir.join("srv.key"))?;
        let cfg_srv = Arc::new(
            ServerConfig::builder_with_provider(provedor)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(certs_srv, chave_srv)?,
        );
        let acceptor = TlsAcceptor::from(cfg_srv);

        let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
        let porta = ouvinte.local_addr()?.port();
        let servidor = tokio::spawn(async move {
            if let Ok((tcp, _)) = ouvinte.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await
            {
                let _ = ws.next().await;
            }
        });

        let (mut ws, exportado) = abrir_com_tls(cfg_cli, "127.0.0.1", porta, "/contrato")
            .await
            .map_err(|e| format!("abrir_com_tls falhou: {e:?}"))?;
        assert!(matches!(ws.get_ref().get_ref().0.nodelay(), Ok(true)));
        assert_ne!(exportado, [0u8; 32]);

        let _ = ws.close(None).await;
        let _ = servidor.await;
        Ok(())
    }
}
