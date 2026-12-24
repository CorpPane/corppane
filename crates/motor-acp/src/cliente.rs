//! Cliente ACP v1 sobre stdio (JSON-RPC 2.0, uma mensagem por linha).
//!
//! Esta é a parte da camada que conversa com o processo do agente. O resto
//! do motor só vê os tipos daqui (`Entrada`, `Atualizacao`,
//! `PedidoPermissao`...), nunca nomes de método nem campos do protocolo
//! (M-60). Os bytes crus de `params` de `session/request_permission` são
//! guardados para o resumo do M-26.
//!
//! Fontes: ACP-transp, ACP-init, ACP-sess, ACP-turno, ACP-ferr, ACP-modos
//! (PROVENANCE.md).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::{MotivoFim, TipoOpcao, ler_linha, tipo_ferramenta_no_contrato};

/// Teto de uma linha vinda do agente. Linha maior é descartada.
pub const TETO_LINHA: usize = 64 * 1024 * 1024;

/// Rastro opcional do protocolo (`MOTOR_RASTRO_ACP=1` no ambiente do motor):
/// só o sentido, o método e o id de cada mensagem, nunca `params` nem
/// `result`, que podem trazer texto do agente ou da pessoa. Serve para o
/// diagnóstico e para os testes com o agente de verdade conferirem a ordem
/// das mensagens (M-18, M-21). Vai para a saída de erro do motor (registro).
fn rastro_ligado() -> bool {
    static R: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *R.get_or_init(|| std::env::var_os("MOTOR_RASTRO_ACP").is_some_and(|v| v == "1"))
}

fn rastro(sentido: &str, o_que: &str, id: Option<&str>) {
    if rastro_ligado() {
        match id {
            Some(i) => eprintln!("motor-acp: {sentido} {o_que} #{i}"),
            None => eprintln!("motor-acp: {sentido} {o_que}"),
        }
    }
}

/// Erro de um pedido JSON-RPC ao agente.
#[derive(Debug, Clone)]
pub struct ErroRpc {
    pub codigo: i64,
    pub mensagem: String,
}

impl ErroRpc {
    /// ACP `auth_required` (esquema do ACP, `ErrorCode`): `session/new` pode
    /// responder isto quando o agente exige login.
    pub const LOGIN_EXIGIDO: i64 = -32000;
    /// Local, não vem do agente: a conexão com ele acabou. Fora das faixas
    /// do JSON-RPC e do ACP, para não ser lido como `auth_required`.
    pub const CONEXAO_ENCERRADA: i64 = -1;

    /// O agente disse que falta login (M-42).
    pub fn exige_login(&self) -> bool {
        self.codigo == Self::LOGIN_EXIGIDO
    }
}

impl std::fmt::Display for ErroRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "erro {} do agente: {}", self.codigo, self.mensagem)
    }
}

/// Identificador JSON-RPC de um pedido do agente, como veio (texto JSON).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdRpc(pub String);

/// Um bloco de conteúdo de chamada de ferramenta, já sem o formato do
/// protocolo.
#[derive(Debug, Clone)]
pub enum Conteudo {
    Texto(String),
    Diff {
        caminho: String,
        antigo: Option<String>,
        novo: String,
    },
    Terminal(String),
    Imagem {
        mime: String,
        tamanho: usize,
    },
    Outro(Value),
}

#[derive(Debug, Clone)]
pub struct Local {
    pub caminho: String,
    pub linha: Option<u64>,
}

/// Chamada de ferramenta (nova ou atualização).
#[derive(Debug, Clone)]
pub struct Ferramenta {
    pub chamada: String,
    pub nova: bool,
    pub titulo: Option<String>,
    /// Tipo já no nome do contrato (`ler`, `editar`...).
    pub tipo: Option<&'static str>,
    /// `pendente` | `rodando` | `concluida` | `falhou`.
    pub estado: Option<&'static str>,
    pub locais: Vec<Local>,
    pub conteudo: Option<Vec<Conteudo>>,
}

#[derive(Debug, Clone)]
pub struct PassoPlano {
    pub conteudo: String,
    pub prioridade: &'static str,
    pub estado: &'static str,
}

/// `session/update`, traduzido.
#[derive(Debug, Clone)]
pub enum Atualizacao {
    /// `de`: `agente`, `raciocinio` ou `usuario` (eco do pedido ou
    /// histórico recarregado).
    Pedaco {
        de: &'static str,
        texto: String,
        mensagem: Option<String>,
    },
    Ferramenta(Ferramenta),
    Plano(Vec<PassoPlano>),
    ModoAtual(String),
    Comandos(Vec<(String, Option<String>)>),
    Info {
        titulo: Option<String>,
    },
    Uso {
        usado: u64,
        janela: u64,
        custo: Option<(String, String)>,
        meta: Value,
    },
    /// `config_option_update`: a lista inteira de opções de configuração,
    /// como o agente mandou.
    OpcoesConfig(Value),
    Outra(String),
}

/// Uma opção de configuração de sessão do ACP (`configOptions`), só com o
/// que o motor usa. Valores em grupos vêm achatados, na ordem do agente.
#[derive(Debug, Clone, PartialEq)]
pub struct OpcaoConfig {
    pub id: String,
    pub categoria: Option<String>,
    pub atual: Option<String>,
    /// (valor, nome, descrição)
    pub valores: Vec<(String, String, Option<String>)>,
}

/// Valor de opção na forma em que o motor o mostra, guarda e valida. O `dsh` (DeepSeek Harness)
/// anuncia o valor da opção de modelo como um array JSON em texto, `["rota","modelo"]`; o motor
/// trabalha com `rota:modelo`, o nome que a equipe e o ranking de modelos usam. Qualquer outro
/// valor passa como veio, inclusive array que não tem exatamente dois textos não vazios.
pub fn canonizar_valor_opcao(valor: &str) -> String {
    if valor.starts_with('[')
        && let Ok(partes) = serde_json::from_str::<Vec<String>>(valor)
        && let [rota, modelo] = partes.as_slice()
        && !rota.is_empty()
        && !modelo.is_empty()
    {
        return format!("{rota}:{modelo}");
    }
    valor.to_owned()
}

/// Os valores que o agente anunciou para uma opção `select` (grupos achatados, na ordem dele).
fn valores_crus(o: &Value) -> Vec<&Value> {
    let mut valores = Vec::new();
    for x in o["options"].as_array().into_iter().flatten() {
        match x.get("group") {
            Some(_) => valores.extend(x["options"].as_array().into_iter().flatten()),
            None => valores.push(x),
        }
    }
    valores
}

/// O valor que o agente anunciou (o cru) para o valor `canonico` da opção `opcao_id` de `v`
/// (`configOptions`), para mandá-lo de volta em `session/set_config_option`. Valor que o agente
/// anunciou igual ao pedido vale primeiro; sem valor anunciado que vire `canonico`, `None`.
pub fn valor_cru_da_opcao(v: &Value, opcao_id: &str, canonico: &str) -> Option<String> {
    let crus: Vec<&str> = v
        .as_array()?
        .iter()
        .filter(|o| o["type"] == "select" && o["id"] == opcao_id)
        .flat_map(valores_crus)
        .filter_map(|x| x["value"].as_str())
        .collect();
    crus.iter()
        .find(|c| **c == canonico)
        .or_else(|| crus.iter().find(|c| canonizar_valor_opcao(c) == canonico))
        .map(|c| (*c).to_owned())
}

/// Lê as opções de configuração (`configOptions`) de uma resposta ou de um
/// `config_option_update`. Só o tipo `select`; os demais ficam de fora. Os valores vêm na forma
/// canônica ([`canonizar_valor_opcao`]); para mandar um de volta ao agente, [`valor_cru_da_opcao`].
pub fn opcoes_config(v: &Value) -> Vec<OpcaoConfig> {
    let valor = |o: &Value| -> Option<(String, String, Option<String>)> {
        Some((
            canonizar_valor_opcao(o["value"].as_str()?),
            o["name"].as_str().unwrap_or_default().to_owned(),
            o["description"].as_str().map(str::to_owned),
        ))
    };
    v.as_array()
        .map(|a| {
            a.iter()
                .filter(|o| o["type"] == "select")
                .filter_map(|o| {
                    let valores = valores_crus(o).into_iter().filter_map(valor).collect();
                    Some(OpcaoConfig {
                        id: o["id"].as_str()?.to_owned(),
                        categoria: o["category"].as_str().map(str::to_owned),
                        atual: o["currentValue"].as_str().map(canonizar_valor_opcao),
                        valores,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A primeira opção da categoria (`model`, `thought_level`, `mode`...).
pub fn opcao_da_categoria(v: &Value, categoria: &str) -> Option<OpcaoConfig> {
    opcoes_config(v)
        .into_iter()
        .find(|o| o.categoria.as_deref() == Some(categoria))
}

#[derive(Debug, Clone)]
pub struct Opcao {
    pub id: String,
    pub nome: String,
    /// `None`: tipo desconhecido (M-79: não repassar).
    pub tipo: Option<TipoOpcao>,
}

/// `session/request_permission`, traduzido, com os bytes crus de `params`.
#[derive(Debug, Clone)]
pub struct PedidoPermissao {
    pub sessao_acp: String,
    pub params_crus: String,
    pub ferramenta: Ferramenta,
    pub opcoes: Vec<Opcao>,
}

/// O que chega do agente.
#[derive(Debug)]
pub enum Entrada {
    Atualizacao {
        sessao_acp: String,
        atualizacao: Atualizacao,
    },
    Permissao {
        id: IdRpc,
        pedido: PedidoPermissao,
    },
    /// Pedido do agente que o motor não atende (o cliente já respondeu erro).
    PedidoNaoAtendido {
        metodo: String,
    },
    /// Linha que não é JSON-RPC válido.
    LinhaInvalida(String),
    /// A saída padrão do agente fechou.
    Fechou,
}

/// Modo anunciado pelo agente.
#[derive(Debug, Clone)]
pub struct Modo {
    pub id: String,
    pub nome: String,
    pub descricao: Option<String>,
}

/// Método de extensão ACP para injeção no turno ativo (`_session/steering`),
/// anunciado pelo agente em `initialize.result._meta.steering.supported = true`.
pub const METODO_STEERING: &str = "_session/steering";

/// O que o agente anunciou no `initialize`.
#[derive(Debug, Clone)]
pub struct Anuncio {
    pub protocolo: u64,
    pub agente: Value,
    pub capacidades: Value,
    pub metodos_autenticacao: Value,
    pub carrega_sessao: bool,
    pub retoma_sessao: bool,
    pub instrucoes: bool,
    /// O resultado do `initialize` inteiro, como veio: agente que não manda
    /// `agentInfo` diz a versão em outro lugar (a tabela aponta onde).
    pub resultado: Value,
}

impl Anuncio {
    /// Verdadeiro quando o agente anunciou suporte ao protocolo ACP `_session/steering`
    /// em `initialize.result._meta.steering.supported = true`.
    pub fn suporta_steering(&self) -> bool {
        self.resultado
            .pointer("/_meta/steering/supported")
            .and_then(Value::as_bool)
            == Some(true)
    }
}

/// Resultado da criação, carga ou retomada de sessão.
#[derive(Debug, Clone)]
pub struct SessaoAgente {
    pub id: String,
    pub modos: Vec<Modo>,
    pub modo_atual: Option<String>,
    pub opcoes_config: Value,
    /// Quando o agente não anuncia `modes` e oferece o modo como opção de
    /// configuração de categoria `mode` (forma mais nova do ACP): o
    /// identificador dessa opção. Trocar de modo, aí, é
    /// `session/set_config_option` nela, não `session/set_mode`.
    pub modo_por_opcao: Option<String>,
}

/// Servidor MCP stdio que o agente deve subir (a ponte do motor).
#[derive(Debug, Clone)]
pub struct ServidorMcp {
    pub nome: String,
    pub comando: String,
    pub args: Vec<String>,
}

/// Bloco de um pedido (prompt).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum BlocoPedido {
    Texto(String),
    Imagem { mime: String, dados_b64: String },
    Arquivo { caminho: String },
}

/// Classificação pura de uma linha JSON-RPC vinda do agente (usada pelo
/// cliente direto e pelo anfitrião persistente por sessão, ADR-001).
#[derive(Debug, Clone)]
pub enum LinhaAcpTraduzida {
    Resposta {
        id: u64,
        resultado: Result<Value, ErroRpc>,
    },
    Atualizacao {
        sessao_acp: String,
        atualizacao: Atualizacao,
    },
    Permissao {
        id: IdRpc,
        pedido: PedidoPermissao,
    },
    PedidoOutro {
        id: IdRpc,
        metodo: String,
    },
    PermissaoMalFormada {
        id: IdRpc,
    },
    NotificacaoOutro,
    LinhaInvalida(String),
}

/// Traduz uma linha JSON-RPC vinda da saída padrão do agente sem efeito colateral.
pub fn traduzir_linha_agente(linha: &str) -> LinhaAcpTraduzida {
    let crua = match ler_linha(linha) {
        Ok(c) => c,
        Err(e) => return LinhaAcpTraduzida::LinhaInvalida(e.to_string()),
    };
    let Ok(v) = serde_json::from_str::<Value>(linha) else {
        return LinhaAcpTraduzida::LinhaInvalida("JSON inválido".into());
    };
    match (crua.metodo.as_deref(), crua.id) {
        (Some(m), id) => rastro(
            "<-",
            if m == "session/update" {
                v["params"]["update"]["sessionUpdate"].as_str().unwrap_or(m)
            } else {
                m
            },
            id,
        ),
        (None, id) => rastro(
            "<-",
            if v.get("error").is_some() {
                "erro"
            } else {
                "resposta"
            },
            id,
        ),
    }
    match (crua.metodo.as_deref(), crua.id) {
        (Some(metodo), Some(id)) => {
            let id = IdRpc(id.to_owned());
            if metodo == crate::METODO_PEDIDO_PERMISSAO {
                let params = crua.params_crus.unwrap_or("null").to_owned();
                match traduzir_permissao(&v["params"], params) {
                    Some(pedido) => LinhaAcpTraduzida::Permissao { id, pedido },
                    None => LinhaAcpTraduzida::PermissaoMalFormada { id },
                }
            } else {
                LinhaAcpTraduzida::PedidoOutro {
                    id,
                    metodo: metodo.to_owned(),
                }
            }
        }
        (Some("session/update"), None) => {
            let p = &v["params"];
            let sessao_acp = p["sessionId"].as_str().unwrap_or_default().to_owned();
            LinhaAcpTraduzida::Atualizacao {
                sessao_acp,
                atualizacao: traduzir_atualizacao(&p["update"]),
            }
        }
        (Some(_), None) => LinhaAcpTraduzida::NotificacaoOutro,
        (None, Some(_)) => {
            let Some(id) = v["id"].as_u64() else {
                return LinhaAcpTraduzida::LinhaInvalida("resposta sem id numérico".into());
            };
            let resultado = if let Some(e) = v.get("error") {
                Err(ErroRpc {
                    codigo: e["code"].as_i64().unwrap_or(-32603),
                    mensagem: extrair_mensagem_erro_rpc(e),
                })
            } else {
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            };
            LinhaAcpTraduzida::Resposta { id, resultado }
        }
        (None, None) => LinhaAcpTraduzida::LinhaInvalida("mensagem sem método nem id".into()),
    }
}

/// Constrói `Anuncio` a partir do `result` de `initialize`.
pub fn anuncio_do_resultado(r: &Value) -> Anuncio {
    let caps = r.get("agentCapabilities").cloned().unwrap_or(json!({}));
    let sess = &caps["sessionCapabilities"];
    Anuncio {
        protocolo: r["protocolVersion"].as_u64().unwrap_or(0),
        agente: r.get("agentInfo").cloned().unwrap_or(Value::Null),
        metodos_autenticacao: r.get("authMethods").cloned().unwrap_or(json!([])),
        carrega_sessao: caps["loadSession"].as_bool().unwrap_or(false),
        retoma_sessao: sess.get("resume").is_some_and(|v| !v.is_null()),
        instrucoes: sess.get("systemPrompt").is_some_and(|v| !v.is_null()),
        capacidades: caps,
        resultado: r.clone(),
    }
}

/// Constrói `SessaoAgente` a partir do `result` de `session/new`, `session/resume` ou `session/load`.
pub fn sessao_do_resultado(id: String, r: &Value) -> SessaoAgente {
    Conexao::sessao_do_resultado(id, r)
}

/// Monta os parâmetros de `session/new`, `session/resume` ou `session/load`.
pub fn params_sessao(
    cwd: &str,
    mcp: &[ServidorMcp],
    meta: &Value,
    instrucoes: Option<&str>,
) -> Value {
    Conexao::params_sessao(cwd, mcp, meta, instrucoes)
}

/// Converte um caminho de arquivo em uma URI `file://` válida (RFC 8089 / RFC 3986),
/// aplicando percent-encoding UTF-8 por segmento e preservando `/`.
///
/// Mantém a mesma especificação de `motor_contrato::contrato::caminho_para_file_uri`
/// (crate `motor-acp` não depende de `motor-contrato` por M-60).
pub fn caminho_para_file_uri(caminho: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity("file://".len() + caminho.len());
    out.push_str("file://");
    for (i, segmento) in caminho.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for &b in segmento.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

/// Monta os parâmetros de `session/prompt`.
pub fn params_prompt(sessao: &str, blocos: &[BlocoPedido], meta: &Value) -> Value {
    let prompt: Vec<Value> = blocos
        .iter()
        .map(|b| match b {
            BlocoPedido::Texto(t) => json!({"type": "text", "text": t}),
            BlocoPedido::Imagem { mime, dados_b64 } => json!({"type": "image", "mimeType": mime, "data": dados_b64}),
            BlocoPedido::Arquivo { caminho } => {
                json!({"type": "resource_link", "uri": caminho_para_file_uri(caminho), "name": caminho})
            }
        })
        .collect();
    let mut p = json!({"sessionId": sessao, "prompt": prompt});
    if !meta.is_null() {
        p["_meta"] = meta.clone();
    }
    p
}

/// Monta os parâmetros de `_session/steering` com `idleBehavior = "promptRequired"`,
/// para que o agente nunca crie um turno paralelo destacado se o turno ativo já tiver
/// terminado ao receber o pedido.
pub fn params_steering(sessao: &str, blocos: &[BlocoPedido], meta: &Value) -> Value {
    let mut meta_steer = match meta {
        Value::Object(o) => Value::Object(o.clone()),
        _ => json!({}),
    };
    if let Some(o) = meta_steer.as_object_mut() {
        o.insert("steering".into(), json!({"idleBehavior": "promptRequired"}));
    }
    params_prompt(sessao, blocos, &meta_steer)
}

/// Lê uma linha delimitada por `\n` com teto `TETO_LINHA`.
pub async fn ler_linha_limitada<R: AsyncRead + Unpin>(
    r: &mut BufReader<R>,
) -> Option<Option<String>> {
    ler_uma_linha(r).await
}

type Pendentes = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, ErroRpc>>>>>;

/// Conexão com um agente.
#[derive(Clone)]
pub struct Conexao {
    escrita: mpsc::UnboundedSender<String>,
    pendentes: Pendentes,
    proximo: Arc<AtomicU64>,
}

impl Conexao {
    /// Liga a conexão à entrada e à saída padrão do processo do agente.
    pub fn nova<W, R>(
        entrada_do_agente: W,
        saida_do_agente: R,
    ) -> (Conexao, mpsc::UnboundedReceiver<Entrada>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        let (tx_escrita, mut rx_escrita) = mpsc::unbounded_channel::<String>();
        let (tx_entrada, rx_entrada) = mpsc::unbounded_channel();
        let pendentes: Pendentes = Arc::new(Mutex::new(HashMap::new()));
        let mut w = entrada_do_agente;
        tokio::spawn(async move {
            while let Some(linha) = rx_escrita.recv().await {
                if w.write_all(linha.as_bytes()).await.is_err() || w.write_all(b"\n").await.is_err()
                {
                    break;
                }
                let _ = w.flush().await;
            }
        });
        let conexao = Conexao {
            escrita: tx_escrita,
            pendentes: pendentes.clone(),
            proximo: Arc::new(AtomicU64::new(1)),
        };
        let c2 = conexao.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(saida_do_agente);
            loop {
                match ler_uma_linha(&mut r).await {
                    None => break,
                    Some(None) => {
                        let _ =
                            tx_entrada.send(Entrada::LinhaInvalida("linha grande demais".into()));
                    }
                    Some(Some(linha)) => {
                        if let Some(e) = c2.tratar_linha(&linha) {
                            let _ = tx_entrada.send(e);
                        }
                    }
                }
            }
            // Ninguém mais vai responder: os pedidos pendentes falham.
            for (_, tx) in c2.pendentes.lock().expect("pendentes").drain() {
                let _ = tx.send(Err(ErroRpc {
                    codigo: ErroRpc::CONEXAO_ENCERRADA,
                    mensagem: "o agente fechou a conexão".into(),
                }));
            }
            let _ = tx_entrada.send(Entrada::Fechou);
        });
        (conexao, rx_entrada)
    }

    fn tratar_linha(&self, linha: &str) -> Option<Entrada> {
        let crua = match ler_linha(linha) {
            Ok(c) => c,
            Err(e) => return Some(Entrada::LinhaInvalida(e.to_string())),
        };
        let v: Value = serde_json::from_str(linha).ok()?;
        match (crua.metodo.as_deref(), crua.id) {
            (Some(m), id) => rastro(
                "<-",
                if m == "session/update" {
                    v["params"]["update"]["sessionUpdate"].as_str().unwrap_or(m)
                } else {
                    m
                },
                id,
            ),
            (None, id) => rastro(
                "<-",
                if v.get("error").is_some() {
                    "erro"
                } else {
                    "resposta"
                },
                id,
            ),
        }
        match (crua.metodo.as_deref(), crua.id) {
            (Some(metodo), Some(id)) => {
                let id = IdRpc(id.to_owned());
                if metodo == crate::METODO_PEDIDO_PERMISSAO {
                    let params = crua.params_crus.unwrap_or("null").to_owned();
                    match traduzir_permissao(&v["params"], params) {
                        Some(pedido) => Some(Entrada::Permissao { id, pedido }),
                        None => {
                            self.responder_erro(&id, -32602, "parâmetros inválidos");
                            Some(Entrada::LinhaInvalida(
                                "pedido de permissão mal formado".into(),
                            ))
                        }
                    }
                } else {
                    // O motor não anuncia fs nem terminal: qualquer outro
                    // pedido do agente recebe "método não encontrado".
                    self.responder_erro(&id, -32601, "método não atendido por este cliente");
                    Some(Entrada::PedidoNaoAtendido {
                        metodo: metodo.to_owned(),
                    })
                }
            }
            (Some("session/update"), None) => {
                let p = &v["params"];
                let sessao_acp = p["sessionId"].as_str().unwrap_or_default().to_owned();
                Some(Entrada::Atualizacao {
                    sessao_acp,
                    atualizacao: traduzir_atualizacao(&p["update"]),
                })
            }
            (Some(_), None) => None,
            (None, Some(_)) => {
                let id = v["id"].as_u64()?;
                let tx = self.pendentes.lock().expect("pendentes").remove(&id)?;
                let r = if let Some(e) = v.get("error") {
                    Err(ErroRpc {
                        codigo: e["code"].as_i64().unwrap_or(-32603),
                        mensagem: extrair_mensagem_erro_rpc(e),
                    })
                } else {
                    Ok(v.get("result").cloned().unwrap_or(Value::Null))
                };
                let _ = tx.send(r);
                None
            }
            (None, None) => Some(Entrada::LinhaInvalida("mensagem sem método nem id".into())),
        }
    }

    fn enviar(&self, v: &Value) {
        let _ = self.escrita.send(v.to_string());
    }

    /// Manda um pedido e devolve onde a resposta vai chegar.
    pub fn pedir(&self, metodo: &str, params: Value) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        let id = self.proximo.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pendentes.lock().expect("pendentes").insert(id, tx);
        rastro("->", metodo, Some(&id.to_string()));
        self.enviar(&json!({"jsonrpc": "2.0", "id": id, "method": metodo, "params": params}));
        rx
    }

    async fn pedir_e_esperar(&self, metodo: &str, params: Value) -> Result<Value, ErroRpc> {
        self.pedir(metodo, params).await.unwrap_or_else(|_| {
            Err(ErroRpc {
                codigo: ErroRpc::CONEXAO_ENCERRADA,
                mensagem: "conexão encerrada".into(),
            })
        })
    }

    fn notificar(&self, metodo: &str, params: Value) {
        rastro("->", metodo, None);
        self.enviar(&json!({"jsonrpc": "2.0", "method": metodo, "params": params}));
    }

    fn responder(&self, id: &IdRpc, resultado: Value) {
        rastro("->", "resposta", Some(&id.0));
        let id: Value = serde_json::from_str(&id.0).unwrap_or(Value::Null);
        self.enviar(&json!({"jsonrpc": "2.0", "id": id, "result": resultado}));
    }

    fn responder_erro(&self, id: &IdRpc, codigo: i64, mensagem: &str) {
        let id: Value = serde_json::from_str(&id.0).unwrap_or(Value::Null);
        self.enviar(
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": codigo, "message": mensagem}}),
        );
    }

    /// `initialize` (ACP v1).
    pub async fn inicializar(&self, nome: &str, versao: &str) -> Result<Anuncio, ErroRpc> {
        let r = self
            .pedir_e_esperar("initialize", crate::pedido_inicializacao(nome, versao))
            .await?;
        let caps = r.get("agentCapabilities").cloned().unwrap_or(json!({}));
        let sess = &caps["sessionCapabilities"];
        Ok(Anuncio {
            protocolo: r["protocolVersion"].as_u64().unwrap_or(0),
            agente: r.get("agentInfo").cloned().unwrap_or(Value::Null),
            metodos_autenticacao: r.get("authMethods").cloned().unwrap_or(json!([])),
            carrega_sessao: caps["loadSession"].as_bool().unwrap_or(false),
            retoma_sessao: sess.get("resume").is_some_and(|v| !v.is_null()),
            instrucoes: sess.get("systemPrompt").is_some_and(|v| !v.is_null()),
            capacidades: caps,
            resultado: r,
        })
    }

    fn params_sessao(
        cwd: &str,
        mcp: &[ServidorMcp],
        meta: &Value,
        instrucoes: Option<&str>,
    ) -> Value {
        let servidores: Vec<Value> = mcp
            .iter()
            .map(|s| json!({"name": s.nome, "command": s.comando, "args": s.args, "env": []}))
            .collect();
        let mut p = json!({"cwd": cwd, "mcpServers": servidores});
        if !meta.is_null() {
            p["_meta"] = meta.clone();
        }
        if let Some(i) = instrucoes.filter(|s| !s.is_empty()) {
            p["systemPrompt"] = json!({
                "mode": "append",
                "content": [{"type": "text", "text": i}],
            });
        }
        p
    }

    fn sessao_do_resultado(id: String, r: &Value) -> SessaoAgente {
        let m = &r["modes"];
        let mut modos: Vec<Modo> = m["availableModes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        Some(Modo {
                            id: x["id"].as_str()?.to_owned(),
                            nome: x["name"].as_str().unwrap_or_default().to_owned(),
                            descricao: x["description"].as_str().map(str::to_owned),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut modo_atual = m["currentModeId"].as_str().map(str::to_owned);
        let opcoes_config = r.get("configOptions").cloned().unwrap_or(Value::Null);
        let mut modo_por_opcao = None;
        // Sem `modes`: o modo pode vir como opção de configuração de
        // categoria `mode`. Os valores dela viram os modos da sessão.
        if modos.is_empty()
            && let Some(o) = opcao_da_categoria(&opcoes_config, "mode")
        {
            modos = o
                .valores
                .iter()
                .map(|(v, n, d)| Modo {
                    id: v.clone(),
                    nome: n.clone(),
                    descricao: d.clone(),
                })
                .collect();
            modo_atual = o.atual.clone();
            modo_por_opcao = Some(o.id);
        }
        SessaoAgente {
            id,
            modos,
            modo_atual,
            opcoes_config,
            modo_por_opcao,
        }
    }

    /// `session/new`.
    pub async fn nova_sessao(
        &self,
        cwd: &str,
        mcp: &[ServidorMcp],
        meta: &Value,
        instrucoes: Option<&str>,
    ) -> Result<SessaoAgente, ErroRpc> {
        let r = self
            .pedir_e_esperar(
                "session/new",
                Self::params_sessao(cwd, mcp, meta, instrucoes),
            )
            .await?;
        let id = r["sessionId"]
            .as_str()
            .ok_or(ErroRpc {
                codigo: -32603,
                mensagem: "session/new sem sessionId".into(),
            })?
            .to_owned();
        Ok(Self::sessao_do_resultado(id, &r))
    }

    /// Retoma (`session/resume`) ou recarrega (`session/load`) uma sessão,
    /// conforme o agente anunciou.
    pub async fn reabrir_sessao(
        &self,
        anuncio: &Anuncio,
        id: &str,
        cwd: &str,
        mcp: &[ServidorMcp],
        meta: &Value,
    ) -> Result<SessaoAgente, ErroRpc> {
        let mut p = Self::params_sessao(cwd, mcp, meta, None);
        p["sessionId"] = json!(id);
        let metodo = if anuncio.retoma_sessao {
            "session/resume"
        } else if anuncio.carrega_sessao {
            "session/load"
        } else {
            return Err(ErroRpc {
                codigo: -32601,
                mensagem: "o agente não retoma nem recarrega sessão".into(),
            });
        };
        let r = self.pedir_e_esperar(metodo, p).await?;
        Ok(Self::sessao_do_resultado(id.to_owned(), &r))
    }

    /// `session/set_config_option` (opção do tipo `select`). Devolve a lista
    /// inteira de opções, como o agente respondeu.
    pub async fn definir_opcao(
        &self,
        sessao: &str,
        opcao: &str,
        valor: &str,
    ) -> Result<Value, ErroRpc> {
        let r = self
            .pedir_e_esperar(
                "session/set_config_option",
                json!({"sessionId": sessao, "configId": opcao, "value": valor}),
            )
            .await?;
        Ok(r.get("configOptions").cloned().unwrap_or(Value::Null))
    }

    /// `session/set_mode`.
    pub async fn definir_modo(&self, sessao: &str, modo: &str) -> Result<(), ErroRpc> {
        self.pedir_e_esperar(
            "session/set_mode",
            json!({"sessionId": sessao, "modeId": modo}),
        )
        .await
        .map(|_| ())
    }

    /// Manda o pedido de forma assíncrona (`session/prompt`); a resposta
    /// (motivo de fim) chega no receptor.
    pub fn pedido(
        &self,
        sessao: &str,
        blocos: &[BlocoPedido],
        meta: &Value,
    ) -> oneshot::Receiver<Result<Value, ErroRpc>> {
        self.pedir("session/prompt", params_prompt(sessao, blocos, meta))
    }

    /// `session/cancel` (notificação).
    pub fn cancelar(&self, sessao: &str) {
        self.notificar("session/cancel", json!({"sessionId": sessao}));
    }

    /// Responde um pedido de permissão com uma opção.
    pub fn responder_permissao(&self, id: &IdRpc, opcao: &str) {
        self.responder(
            id,
            json!({"outcome": {"outcome": "selected", "optionId": opcao}}),
        );
    }

    /// Responde um pedido de permissão como cancelado (turno cancelado).
    pub fn permissao_cancelada(&self, id: &IdRpc) {
        self.responder(id, json!({"outcome": {"outcome": "cancelled"}}));
    }
}

/// Motivo de fim de turno a partir da resposta do `session/prompt`.
pub fn motivo_fim(resposta: &Value) -> Option<MotivoFim> {
    MotivoFim::do_protocolo(resposta["stopReason"].as_str()?)
}

/// Tokens do turno, quando o agente informa (`usage` na resposta).
pub fn tokens_do_turno(resposta: &Value) -> Value {
    let u = &resposta["usage"];
    if u.is_null() {
        return Value::Null;
    }
    let mut t =
        json!({"entrada": u["inputTokens"], "saida": u["outputTokens"], "total": u["totalTokens"]});
    // Leitura e gravação de cache, quando o agente informa (o total do
    // adaptador do Claude inclui as duas).
    for (de, para) in [
        ("cachedReadTokens", "cache_lida"),
        ("cachedWriteTokens", "cache_gravada"),
    ] {
        if u[de].is_u64() {
            t[para] = u[de].clone();
        }
    }
    t
}

/// Meta da origem do pedido (regra P-10): vai em `_meta.origem`.
pub fn meta_do_pedido(origem: &str) -> Value {
    json!({"origem": origem})
}

/// Lê uma linha com teto. `None`: fim; `Some(None)`: linha grande demais
/// (descartada).
async fn ler_uma_linha<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Option<Option<String>> {
    let mut buf = Vec::new();
    let mut grande = false;
    loop {
        let disponivel = match r.fill_buf().await {
            Ok(b) => b,
            Err(_) => return None,
        };
        if disponivel.is_empty() {
            return if buf.is_empty() && !grande {
                None
            } else {
                Some(fim_da_linha(buf, grande))
            };
        }
        let (usar, achou) = match disponivel.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (disponivel.len(), false),
        };
        if !grande {
            buf.extend_from_slice(&disponivel[..usar]);
            if buf.len() > TETO_LINHA {
                grande = true;
                buf = Vec::new();
            }
        }
        r.consume(usar);
        if achou {
            return Some(fim_da_linha(buf, grande));
        }
    }
}

fn fim_da_linha(mut buf: Vec<u8>, grande: bool) -> Option<String> {
    if grande {
        return None;
    }
    while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

fn estado_ferramenta(s: &str) -> Option<&'static str> {
    match s {
        "pending" => Some("pendente"),
        "in_progress" => Some("rodando"),
        "completed" => Some("concluida"),
        "failed" => Some("falhou"),
        _ => None,
    }
}

fn traduzir_conteudo(v: &Value) -> Vec<Conteudo> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|c| match c["type"].as_str() {
                    Some("content") => match c["content"]["type"].as_str() {
                        Some("text") => Conteudo::Texto(
                            c["content"]["text"].as_str().unwrap_or_default().to_owned(),
                        ),
                        Some("image") => Conteudo::Imagem {
                            mime: c["content"]["mimeType"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
                            tamanho: c["content"]["data"].as_str().map_or(0, |d| d.len() * 3 / 4),
                        },
                        _ => Conteudo::Outro(c.clone()),
                    },
                    Some("diff") => Conteudo::Diff {
                        caminho: c["path"].as_str().unwrap_or_default().to_owned(),
                        antigo: c["oldText"].as_str().map(str::to_owned),
                        novo: c["newText"].as_str().unwrap_or_default().to_owned(),
                    },
                    Some("terminal") => {
                        Conteudo::Terminal(c["terminalId"].as_str().unwrap_or_default().to_owned())
                    }
                    _ => Conteudo::Outro(c.clone()),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn traduzir_ferramenta(u: &Value, nova: bool) -> Option<Ferramenta> {
    Some(Ferramenta {
        chamada: u["toolCallId"].as_str()?.to_owned(),
        nova,
        titulo: u["title"].as_str().map(str::to_owned),
        tipo: u["kind"].as_str().map(tipo_ferramenta_no_contrato),
        estado: u["status"].as_str().and_then(estado_ferramenta),
        locais: u["locations"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|l| {
                        Some(Local {
                            caminho: l["path"].as_str()?.to_owned(),
                            linha: l["line"].as_u64(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        conteudo: u
            .get("content")
            .filter(|c| !c.is_null())
            .map(traduzir_conteudo),
    })
}

fn texto_do_bloco(c: &Value) -> String {
    match c["type"].as_str() {
        Some("text") => c["text"].as_str().unwrap_or_default().to_owned(),
        Some(t) => format!("[{t}]"),
        None => String::new(),
    }
}

/// Traduz um `session/update`.
pub fn extrair_mensagem_erro_rpc(e: &Value) -> String {
    let base = e["message"].as_str().unwrap_or("").trim();
    let Some(data) = e.get("data") else {
        return base.to_owned();
    };
    let mut extras: Vec<String> = Vec::new();
    match data {
        Value::String(s) => {
            let s = s.trim();
            if !s.is_empty() && !base.to_ascii_lowercase().contains(&s.to_ascii_lowercase()) {
                extras.push(s.chars().take(240).collect());
            }
        }
        Value::Object(map) => {
            if let Some(st) = map
                .get("status")
                .or_else(|| map.get("statusCode"))
                .or_else(|| map.get("status_code"))
                .and_then(Value::as_u64)
            {
                let tag = format!("HTTP {st}");
                if !base.contains(&st.to_string()) {
                    extras.push(tag);
                }
            }
            for k in ["error", "code", "details", "message"] {
                if let Some(s) = map.get(k).and_then(Value::as_str) {
                    let s = s.trim();
                    if !s.is_empty()
                        && !base.to_ascii_lowercase().contains(&s.to_ascii_lowercase())
                        && !extras
                            .iter()
                            .any(|x| x.to_ascii_lowercase().contains(&s.to_ascii_lowercase()))
                    {
                        extras.push(s.chars().take(200).collect());
                    }
                }
            }
        }
        _ => {}
    }
    if extras.is_empty() {
        return base.to_owned();
    }
    let sufixo = extras.join(" — ");
    if base.is_empty() {
        sufixo.chars().take(320).collect()
    } else {
        format!("{base}: {sufixo}").chars().take(320).collect()
    }
}

fn traduzir_atualizacao(u: &Value) -> Atualizacao {
    let tipo = u["sessionUpdate"].as_str().unwrap_or_default();
    let pedaco = |de| Atualizacao::Pedaco {
        de,
        texto: texto_do_bloco(&u["content"]),
        mensagem: u["messageId"].as_str().map(str::to_owned),
    };
    match tipo {
        "agent_message_chunk" => pedaco("agente"),
        "agent_thought_chunk" => pedaco("raciocinio"),
        "user_message_chunk" => pedaco("usuario"),
        "tool_call" => traduzir_ferramenta(u, true)
            .map_or(Atualizacao::Outra(tipo.into()), Atualizacao::Ferramenta),
        "tool_call_update" => traduzir_ferramenta(u, false)
            .map_or(Atualizacao::Outra(tipo.into()), Atualizacao::Ferramenta),
        "plan" => Atualizacao::Plano(
            u["entries"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|e| PassoPlano {
                            conteudo: e["content"].as_str().unwrap_or_default().to_owned(),
                            prioridade: match e["priority"].as_str() {
                                Some("high") => "alta",
                                Some("low") => "baixa",
                                _ => "media",
                            },
                            estado: match e["status"].as_str() {
                                Some("in_progress") => "em_andamento",
                                Some("completed") => "concluido",
                                _ => "pendente",
                            },
                        })
                        .collect()
                })
                .unwrap_or_default(),
        ),
        "current_mode_update" => {
            Atualizacao::ModoAtual(u["currentModeId"].as_str().unwrap_or_default().to_owned())
        }
        "available_commands_update" => Atualizacao::Comandos(
            u["availableCommands"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|c| {
                            Some((
                                c["name"].as_str()?.to_owned(),
                                c["description"].as_str().map(str::to_owned),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        ),
        "config_option_update" => Atualizacao::OpcoesConfig(u["configOptions"].clone()),
        "session_info_update" => Atualizacao::Info {
            titulo: u["title"].as_str().map(str::to_owned),
        },
        "usage_update" => Atualizacao::Uso {
            usado: u["used"].as_u64().unwrap_or(0),
            janela: u["size"].as_u64().unwrap_or(0),
            custo: u["cost"]["amount"].as_f64().map(|a| {
                (
                    a.to_string(),
                    u["cost"]["currency"].as_str().unwrap_or("").to_owned(),
                )
            }),
            meta: u["_meta"].clone(),
        },
        outro => Atualizacao::Outra(outro.to_owned()),
    }
}

fn traduzir_permissao(p: &Value, params_crus: String) -> Option<PedidoPermissao> {
    Some(PedidoPermissao {
        sessao_acp: p["sessionId"].as_str()?.to_owned(),
        ferramenta: traduzir_ferramenta(&p["toolCall"], false)?,
        opcoes: p["options"]
            .as_array()?
            .iter()
            .filter_map(|o| {
                Some(Opcao {
                    id: o["optionId"].as_str()?.to_owned(),
                    nome: o["name"].as_str().unwrap_or_default().to_owned(),
                    tipo: o["kind"].as_str().and_then(TipoOpcao::do_protocolo),
                })
            })
            .collect(),
        params_crus,
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn valor_de_opcao_do_dsh_vira_rota_e_modelo() {
        assert_eq!(
            canonizar_valor_opcao(r#"["lyber","kimi-k31-pro-abliterated"]"#),
            "lyber:kimi-k31-pro-abliterated"
        );
        assert_eq!(
            canonizar_valor_opcao(r#"["deepseek-official","deepseek-v4-flash"]"#),
            "deepseek-official:deepseek-v4-flash"
        );
        // O que não é `["rota","modelo"]` passa como veio.
        for v in [
            "default",
            "opus[1m]",
            "lyber:hy4-abliterated",
            "",
            "[",
            "[]",
            r#"["so-um"]"#,
            r#"["a","b","c"]"#,
            r#"["","b"]"#,
            r#"["a",""]"#,
            r#"[1,2]"#,
            r#"{"a":"b"}"#,
        ] {
            assert_eq!(canonizar_valor_opcao(v), v, "{v}");
        }
    }

    #[test]
    fn opcoes_do_dsh_vem_canonicas_e_voltam_ao_valor_cru() {
        let v = json!([
            {"id": "model", "name": "Model", "category": "model", "type": "select",
             "currentValue": r#"["deepseek-official","deepseek-v4-flash"]"#,
             "options": [
                {"group": "deepseek-official", "name": "DeepSeek API", "options": [
                    {"value": r#"["deepseek-official","deepseek-v4-flash"]"#, "name": "deepseek-v4-flash"}]},
                {"group": "lyber", "name": "Lyber AI", "options": [
                    {"value": r#"["lyber","kimi-k31-pro-abliterated"]"#, "name": "Kimi K3.1 Pro Abliterated"},
                    {"value": r#"["lyber","hy4-abliterated"]"#, "name": "HY4 Abliterated"}]}]},
            {"id": "reasoning_effort", "name": "Reasoning effort", "category": "thought_level",
             "type": "select", "currentValue": "high",
             "options": [{"value": "off", "name": "Off"}, {"value": "high", "name": "High"}]}
        ]);
        let m = opcao_da_categoria(&v, "model").unwrap();
        assert_eq!(
            m.atual.as_deref(),
            Some("deepseek-official:deepseek-v4-flash")
        );
        let valores: Vec<&str> = m.valores.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(
            valores,
            [
                "deepseek-official:deepseek-v4-flash",
                "lyber:kimi-k31-pro-abliterated",
                "lyber:hy4-abliterated"
            ]
        );
        // O nome mostrado continua o do agente.
        assert_eq!(m.valores[1].1, "Kimi K3.1 Pro Abliterated");
        // O esforço não muda.
        let e = opcao_da_categoria(&v, "thought_level").unwrap();
        assert_eq!(e.atual.as_deref(), Some("high"));

        // Volta ao valor que o agente anunciou.
        assert_eq!(
            valor_cru_da_opcao(&v, "model", "lyber:kimi-k31-pro-abliterated").as_deref(),
            Some(r#"["lyber","kimi-k31-pro-abliterated"]"#)
        );
        assert_eq!(
            valor_cru_da_opcao(&v, "reasoning_effort", "high").as_deref(),
            Some("high")
        );
        // Valor que o agente não anunciou, ou opção que não existe: nada.
        assert_eq!(valor_cru_da_opcao(&v, "model", "lyber:outro"), None);
        assert_eq!(valor_cru_da_opcao(&v, "model", "high"), None);
        assert_eq!(valor_cru_da_opcao(&v, "mode", "high"), None);
        assert_eq!(valor_cru_da_opcao(&json!(null), "model", "x"), None);
    }

    #[test]
    fn valor_igual_ao_anunciado_vale_antes_do_canonico() {
        // Um agente que já anuncia `a:b` e também `["a","b"]` recebe de volta o que pediram.
        let v = json!([{"id": "model", "type": "select", "category": "model",
            "options": [{"value": r#"["a","b"]"#, "name": "x"}, {"value": "a:b", "name": "y"}]}]);
        assert_eq!(
            valor_cru_da_opcao(&v, "model", "a:b").as_deref(),
            Some("a:b")
        );
    }

    #[test]
    fn opcoes_de_configuracao() {
        let v = json!([
            {"id": "model", "name": "Model", "category": "model", "type": "select", "currentValue": "default",
             "options": [{"value": "default", "name": "Default"}, {"value": "haiku", "name": "Haiku", "description": "barato"}]},
            {"id": "effort", "name": "Effort", "category": "thought_level", "type": "select", "currentValue": "low",
             "options": [{"group": "g", "name": "G", "options": [{"value": "low", "name": "Low"}, {"value": "high", "name": "High"}]}]},
            {"id": "flag", "name": "Flag", "type": "boolean", "currentValue": true}
        ]);
        let o = opcoes_config(&v);
        assert_eq!(o.len(), 2);
        let m = opcao_da_categoria(&v, "model").unwrap();
        assert_eq!(
            (m.id.as_str(), m.atual.as_deref()),
            ("model", Some("default"))
        );
        assert_eq!(
            m.valores[1],
            ("haiku".into(), "Haiku".into(), Some("barato".into()))
        );
        let e = opcao_da_categoria(&v, "thought_level").unwrap();
        assert_eq!(
            e.valores.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            ["low", "high"]
        );
        assert!(opcao_da_categoria(&v, "mode").is_none());
        assert!(matches!(
            traduzir_atualizacao(
                &json!({"sessionUpdate": "config_option_update", "configOptions": v})
            ),
            Atualizacao::OpcoesConfig(_)
        ));
    }

    #[tokio::test]
    async fn pedido_resposta_e_permissao_crua() {
        let (motor_lado, agente_lado) = tokio::io::duplex(1 << 16);
        let (ler_agente, escrever_agente) = tokio::io::split(agente_lado);
        let (ler_motor, escrever_motor) = tokio::io::split(motor_lado);
        let (c, mut rx) = Conexao::nova(escrever_motor, ler_motor);
        let mut agente = BufReader::new(ler_agente);
        let mut w = escrever_agente;
        let resposta = c.pedir(
            "session/set_mode",
            json!({"sessionId": "s", "modeId": "ask"}),
        );
        let mut linha = String::new();
        agente.read_line(&mut linha).await.unwrap();
        let v: Value = serde_json::from_str(&linha).unwrap();
        assert_eq!(v["method"], "session/set_mode");
        let params = r#"{ "sessionId":"s","toolCall":{"toolCallId":"c1","kind":"edit","title":"x"},"options":[{"optionId":"a","name":"Sim","kind":"allow_once"},{"optionId":"z","name":"?","kind":"allow_forever"}]}"#;
        let msgs = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}\n{{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"session/request_permission\",\"params\":{params}}}\n",
            v["id"]
        );
        w.write_all(msgs.as_bytes()).await.unwrap();
        assert!(resposta.await.unwrap().is_ok());
        match rx.recv().await.unwrap() {
            Entrada::Permissao { id, pedido } => {
                assert_eq!(id.0, "\"p1\"");
                assert_eq!(pedido.params_crus, params);
                assert_eq!(pedido.ferramenta.tipo, Some("editar"));
                assert_eq!(pedido.opcoes.len(), 2);
                assert!(pedido.opcoes[1].tipo.is_none());
                c.responder_permissao(&id, "a");
            }
            e => panic!("esperava permissão: {e:?}"),
        }
        linha.clear();
        agente.read_line(&mut linha).await.unwrap();
        let v: Value = serde_json::from_str(&linha).unwrap();
        assert_eq!(v["id"], "p1");
        assert_eq!(v["result"]["outcome"]["optionId"], "a");
    }

    #[test]
    fn traducoes() {
        match traduzir_atualizacao(
            &json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "oi"}}),
        ) {
            Atualizacao::Pedaco { de, texto, .. } => {
                assert_eq!((de, texto.as_str()), ("agente", "oi"))
            }
            _ => panic!(),
        }
        match traduzir_atualizacao(
            &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c", "status": "in_progress",
            "content": [{"type": "diff", "path": "/a", "oldText": null, "newText": "x"}]}),
        ) {
            Atualizacao::Ferramenta(f) => {
                assert_eq!(f.estado, Some("rodando"));
                assert!(
                    matches!(f.conteudo.unwrap()[0], Conteudo::Diff { ref antigo, .. } if antigo.is_none())
                );
            }
            _ => panic!(),
        }
    }

    /// Lote 2: sem `modes`, o modo vem da opção de configuração de categoria
    /// `mode` (como o OpenCode 1.19.6 faz); com `modes`, a opção não manda.
    #[test]
    fn modos_pela_opcao_de_categoria_mode() {
        let opcoes = json!([
            {"id": "model", "type": "select", "category": "model", "currentValue": "m1",
             "options": [{"value": "m1", "name": "M1"}]},
            {"id": "mode", "type": "select", "category": "mode", "currentValue": "build",
             "options": [{"value": "build", "name": "build"}, {"value": "plan", "name": "plan", "description": "só planeja"}]}
        ]);
        let s = Conexao::sessao_do_resultado(
            "s1".into(),
            &json!({"sessionId": "s1", "configOptions": opcoes}),
        );
        assert_eq!(
            s.modos.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["build", "plan"]
        );
        assert_eq!(s.modos[1].descricao.as_deref(), Some("só planeja"));
        assert_eq!(s.modo_atual.as_deref(), Some("build"));
        assert_eq!(s.modo_por_opcao.as_deref(), Some("mode"));

        let com_modes = json!({"sessionId": "s2", "configOptions": opcoes,
            "modes": {"currentModeId": "ask", "availableModes": [{"id": "ask", "name": "Ask"}]}});
        let s = Conexao::sessao_do_resultado("s2".into(), &com_modes);
        assert_eq!(
            s.modos.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["ask"]
        );
        assert_eq!(s.modo_atual.as_deref(), Some("ask"));
        assert!(s.modo_por_opcao.is_none());

        // Sem `modes` e sem opção de modo: nenhum modo (a tabela pode fixar um).
        let s = Conexao::sessao_do_resultado("s3".into(), &json!({"sessionId": "s3"}));
        assert!(s.modos.is_empty() && s.modo_atual.is_none() && s.modo_por_opcao.is_none());
    }

    #[test]
    fn caminho_para_file_uri_escapa_espaco_acento_e_delimitadores() {
        assert_eq!(
            caminho_para_file_uri("/srv/Projeto Ação #1 (v2)/nota 100%? (ok).txt"),
            "file:///srv/Projeto%20A%C3%A7%C3%A3o%20%231%20%28v2%29/nota%20100%25%3F%20%28ok%29.txt"
        );
        let caminho = "/tmp/Projeto Ação #1 (v2)/relatório #2?x=100% (v2).md";
        let p = params_prompt(
            "s1",
            &[BlocoPedido::Arquivo {
                caminho: caminho.to_owned(),
            }],
            &Value::Null,
        );
        assert_eq!(p["prompt"][0]["type"], "resource_link");
        assert_eq!(p["prompt"][0]["name"], caminho);
        assert_eq!(
            p["prompt"][0]["uri"],
            "file:///tmp/Projeto%20A%C3%A7%C3%A3o%20%231%20%28v2%29/relat%C3%B3rio%20%232%3Fx%3D100%25%20%28v2%29.md"
        );
    }

    #[tokio::test]
    async fn ciclo_pasta_espaco_acento_abrir_enviar_anexo_e_reabrir_resume_load() {
        let pasta = "/tmp/Projeto Ação #1 (v2)";
        let anexo = "/tmp/Projeto Ação #1 (v2)/nota 100%? #1 (v2).txt";
        let uri_esperada = "file:///tmp/Projeto%20A%C3%A7%C3%A3o%20%231%20%28v2%29/nota%20100%25%3F%20%231%20%28v2%29.txt";

        let (motor_lado, agente_lado) = tokio::io::duplex(1 << 16);
        let (ler_agente, mut escrever_agente) = tokio::io::split(agente_lado);
        let (ler_motor, escrever_motor) = tokio::io::split(motor_lado);
        let (c, _rx) = Conexao::nova(escrever_motor, ler_motor);
        let mut agente = BufReader::new(ler_agente);

        // 1. session/new preserva cwd com espaço, acento, # e parênteses.
        let (sess_res, req_new) = tokio::join!(
            c.nova_sessao(pasta, &[], &Value::Null, None),
            async {
                let mut linha = String::new();
                agente.read_line(&mut linha).await.unwrap();
                let req: Value = serde_json::from_str(&linha).unwrap();
                escrever_agente
                .write_all(
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"sessionId\":\"sess-1\"}}}}\n",
                        req["id"]
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                req
            }
        );
        assert_eq!(req_new["method"], "session/new");
        assert_eq!(req_new["params"]["cwd"], pasta);
        let sess = sess_res.unwrap();
        assert_eq!(sess.id, "sess-1");

        // 2. session/prompt via Conexao::pedido envia resource_link com URI percent-encoded.
        let rx_prompt = c.pedido(
            "sess-1",
            &[
                BlocoPedido::Texto("leia o anexo".into()),
                BlocoPedido::Arquivo {
                    caminho: anexo.to_owned(),
                },
            ],
            &Value::Null,
        );
        let mut linha = String::new();
        agente.read_line(&mut linha).await.unwrap();
        let req_prompt: Value = serde_json::from_str(&linha).unwrap();
        assert_eq!(req_prompt["method"], "session/prompt");
        assert_eq!(req_prompt["params"]["prompt"][1]["type"], "resource_link");
        assert_eq!(req_prompt["params"]["prompt"][1]["uri"], uri_esperada);
        assert_eq!(req_prompt["params"]["prompt"][1]["name"], anexo);
        escrever_agente
            .write_all(
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"stopReason\":\"end_turn\"}}}}\n",
                    req_prompt["id"]
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert!(rx_prompt.await.unwrap().is_ok());

        // 3. Reabertura com session/resume e depois session/load preserva cwd exato.
        for (retoma, carrega, metodo_esperado) in [
            (true, true, "session/resume"),
            (false, true, "session/load"),
        ] {
            let anuncio = Anuncio {
                protocolo: 1,
                agente: Value::Null,
                capacidades: json!({}),
                metodos_autenticacao: json!([]),
                carrega_sessao: carrega,
                retoma_sessao: retoma,
                instrucoes: false,
                resultado: json!({}),
            };
            let (reaberta_res, req_reabrir) = tokio::join!(
                c.reabrir_sessao(&anuncio, "sess-1", pasta, &[], &Value::Null),
                async {
                    let mut l = String::new();
                    agente.read_line(&mut l).await.unwrap();
                    let req: Value = serde_json::from_str(&l).unwrap();
                    escrever_agente
                        .write_all(
                            format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}\n",
                                req["id"]
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    req
                }
            );
            assert_eq!(req_reabrir["method"], metodo_esperado);
            assert_eq!(req_reabrir["params"]["sessionId"], "sess-1");
            assert_eq!(req_reabrir["params"]["cwd"], pasta);
            let reaberta = reaberta_res.unwrap();
            assert_eq!(reaberta.id, "sess-1");
        }
    }

    #[test]
    fn params_sessao_system_prompt_segue_acp_v1() {
        let p = params_sessao("/tmp", &[], &Value::Null, Some("Siga o plano."));
        assert_eq!(
            p["systemPrompt"],
            json!({
                "mode": "append",
                "content": [{"type": "text", "text": "Siga o plano."}],
            })
        );
        assert!(p["systemPrompt"].get("text").is_none());
        assert!(
            params_sessao("/tmp", &[], &Value::Null, None)
                .get("systemPrompt")
                .is_none()
        );
        assert!(
            params_sessao("/tmp", &[], &Value::Null, Some(""))
                .get("systemPrompt")
                .is_none()
        );
    }

    #[test]
    fn anuncio_detecta_steering_e_params_steering_inclui_prompt_required() {
        let sem = anuncio_do_resultado(&json!({
            "protocolVersion": 1,
            "agentCapabilities": {"_meta": {"claudeCode": {"promptQueueing": true}}}
        }));
        assert!(!sem.suporta_steering());

        let com = anuncio_do_resultado(&json!({
            "protocolVersion": 1,
            "agentCapabilities": {},
            "_meta": {"steering": {"supported": true}}
        }));
        assert!(com.suporta_steering());

        let meta = json!({"origem": "pessoa", "prioridade": "entrar_ja"});
        let p = params_steering("acp-1", &[BlocoPedido::Texto("agora".into())], &meta);
        assert_eq!(p["sessionId"], "acp-1");
        assert_eq!(p["prompt"], json!([{"type": "text", "text": "agora"}]));
        assert_eq!(p["_meta"]["origem"], "pessoa");
        assert_eq!(p["_meta"]["prioridade"], "entrar_ja");
        assert_eq!(p["_meta"]["steering"]["idleBehavior"], "promptRequired");
    }
}
