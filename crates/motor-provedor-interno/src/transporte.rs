#![forbid(unsafe_code)]
//! Transporte JSON-RPC 2.0 sobre `stdin`/`stdout` próprio do adaptador interno (`C12-02`, `C12-03`, `C12-23`).
//!
//! Totalmente isolado de `crates/motor-acp/`:
//! - Enquadramento por linha com teto duro de `64 MiB` (`TETO_LINHA_BYTES`), sem pânico;
//! - Extração fiel dos bytes exatos de `params` em `session/request_permission`
//!   antes de análise ou máscara para o resumo HMAC `M-26`;
//! - `clientInfo` sempre honesto com nome e versão reais do `motor` (`C12-03.4`);
//! - Suporte nativo a `initialize`, `session/new`, `session/resume`, `session/load`,
//!   `session/prompt`, `session/cancel`, `session/set_mode`, `session/set_config_option`,
//!   `session/request_permission` e `session/update`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::{TETO_LINHA_BYTES, VERSAO_PROTOCOLO_INTERNO};

/// Erro JSON-RPC devolvido pela CLI ou pelo fechamento da conexão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroRpcInterno {
    pub codigo: i64,
    pub mensagem: String,
    pub dados: Option<Value>,
}

impl ErroRpcInterno {
    /// ACP `-32000`: autenticação ausente ou expirada (`M-42`, `C12-15.1`).
    pub const LOGIN_EXIGIDO: i64 = -32000;
    /// Código local indicando fechamento do transporte (fora da faixa JSON-RPC).
    pub const CONEXAO_ENCERRADA: i64 = -1;

    pub fn exige_login(&self) -> bool {
        self.codigo == Self::LOGIN_EXIGIDO
    }
}

impl std::fmt::Display for ErroRpcInterno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "erro {} do agente: {}", self.codigo, self.mensagem)
    }
}

impl std::error::Error for ErroRpcInterno {}

/// Identificador JSON-RPC cru (como veio no texto JSON).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdRpcInterno(pub String);

/// Os quatro tipos fechados de opção de permissão do contrato (`M-79`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipoOpcaoInterna {
    PermitirUmaVez,
    PermitirSempre,
    NegarUmaVez,
    NegarSempre,
}

impl TipoOpcaoInterna {
    pub fn do_protocolo(s: &str) -> Option<Self> {
        match s {
            "allow_once" => Some(Self::PermitirUmaVez),
            "allow_always" => Some(Self::PermitirSempre),
            "reject_once" => Some(Self::NegarUmaVez),
            "reject_always" => Some(Self::NegarSempre),
            _ => None,
        }
    }

    pub fn no_contrato(self) -> &'static str {
        match self {
            Self::PermitirUmaVez => "permitir_uma_vez",
            Self::PermitirSempre => "permitir_sempre",
            Self::NegarUmaVez => "negar_uma_vez",
            Self::NegarSempre => "negar_sempre",
        }
    }
}

/// Motivos fechados de fim de turno do protocolo (`C12-06.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoFimInterno {
    Fim,
    LimiteDeTokens,
    LimiteDePassos,
    Recusa,
    Cancelado,
}

impl MotivoFimInterno {
    pub fn do_protocolo(s: &str) -> Option<Self> {
        match s {
            "end_turn" => Some(Self::Fim),
            "max_tokens" => Some(Self::LimiteDeTokens),
            "max_turn_requests" => Some(Self::LimiteDePassos),
            "refusal" => Some(Self::Recusa),
            "cancelled" => Some(Self::Cancelado),
            _ => None,
        }
    }

    pub fn no_contrato(self) -> &'static str {
        match self {
            Self::Fim => "fim",
            Self::LimiteDeTokens => "limite_de_tokens",
            Self::LimiteDePassos => "limite_de_passos",
            Self::Recusa => "recusa",
            Self::Cancelado => "cancelado",
        }
    }

    pub fn eh_normal(self) -> bool {
        matches!(self, Self::Fim)
    }
}

/// Mapeamento fechado de `ToolKind` para o contrato de fio.
pub fn tipo_ferramenta_no_contrato(s: &str) -> &'static str {
    match s {
        "read" => "ler",
        "edit" => "editar",
        "delete" => "apagar",
        "move" => "mover",
        "search" => "buscar",
        "execute" => "executar",
        "think" => "pensar",
        "fetch" => "baixar",
        "switch_mode" => "trocar_modo",
        _ => "outro",
    }
}

#[derive(Debug, Clone)]
pub enum ConteudoInterno {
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
pub struct LocalInterno {
    pub caminho: String,
    pub linha: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct FerramentaInterna {
    pub chamada: String,
    pub nova: bool,
    pub titulo: Option<String>,
    pub tipo: Option<&'static str>,
    pub estado: Option<&'static str>,
    pub locais: Vec<LocalInterno>,
    pub conteudo: Option<Vec<ConteudoInterno>>,
}

#[derive(Debug, Clone)]
pub struct PassoPlanoInterno {
    pub conteudo: String,
    pub prioridade: &'static str,
    pub estado: &'static str,
}

#[derive(Debug, Clone)]
pub enum AtualizacaoInterna {
    Pedaco {
        de: &'static str,
        texto: String,
        mensagem: Option<String>,
    },
    Ferramenta(FerramentaInterna),
    Plano(Vec<PassoPlanoInterno>),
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
    OpcoesConfig(Value),
    Outra(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct OpcaoValorInterno {
    pub valor: String,
    pub nome: String,
    pub descricao: Option<String>,
    /// Grupo nativo anunciado pelo agente, quando existir (`C12-12.2`).
    pub grupo_nativo: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OpcaoConfigInterna {
    pub id: String,
    pub categoria: Option<String>,
    pub atual: Option<String>,
    pub valores: Vec<OpcaoValorInterno>,
}

#[derive(Debug, Clone)]
pub struct OpcaoPermissaoInterna {
    pub id: String,
    pub nome: String,
    pub tipo: Option<TipoOpcaoInterna>,
}

#[derive(Debug, Clone)]
pub struct PedidoPermissaoInterno {
    pub sessao_id: String,
    pub params_crus: String,
    pub ferramenta: FerramentaInterna,
    pub opcoes: Vec<OpcaoPermissaoInterna>,
}

#[derive(Debug, Clone)]
pub struct ModoInterno {
    pub id: String,
    pub nome: String,
    pub descricao: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AnuncioInterno {
    pub protocolo: u64,
    pub agente: Value,
    pub capacidades: Value,
    pub metodos_autenticacao: Value,
    pub carrega_sessao: bool,
    pub retoma_sessao: bool,
    pub instrucoes: bool,
    pub resultado: Value,
}

#[derive(Debug, Clone)]
pub struct SessaoInterna {
    pub id: String,
    pub modos: Vec<ModoInterno>,
    pub modo_atual: Option<String>,
    pub opcoes_config: Value,
    pub modo_por_opcao: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServidorMcpInterno {
    pub nome: String,
    pub comando: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BlocoPedidoInterno {
    Texto(String),
    Imagem { mime: String, dados_b64: String },
    Arquivo { caminho: String },
}

#[derive(Debug)]
pub enum EntradaInterna {
    Atualizacao {
        sessao_id: String,
        atualizacao: AtualizacaoInterna,
    },
    Permissao {
        id: IdRpcInterno,
        pedido: PedidoPermissaoInterno,
    },
    PedidoNaoAtendido {
        metodo: String,
    },
    LinhaInvalida(String),
    Fechou,
}

#[derive(Debug, Clone)]
pub enum LinhaInternaTraduzida {
    Resposta {
        id: u64,
        resultado: Result<Value, ErroRpcInterno>,
    },
    Atualizacao {
        sessao_id: String,
        atualizacao: AtualizacaoInterna,
    },
    Permissao {
        id: IdRpcInterno,
        pedido: PedidoPermissaoInterno,
    },
    PedidoOutro {
        id: IdRpcInterno,
        metodo: String,
    },
    PermissaoMalFormada {
        id: IdRpcInterno,
    },
    NotificacaoOutro,
    LinhaInvalida(String),
}

// =========================================================================
// Scanner JSON puro para extração fiel de `params` (HMAC M-26)
// =========================================================================

struct CamposCrus<'a> {
    id: Option<&'a str>,
    metodo: Option<String>,
    params: Option<&'a str>,
}

const LIMITE_PROFUNDIDADE_SCANNER: usize = 128;

fn pular_espacos(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn fim_string_json(b: &[u8], inicio: usize) -> Option<usize> {
    if b.get(inicio) != Some(&b'"') {
        return None;
    }
    let mut i = inicio + 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Some(i + 1),
            b'\\' => {
                i = i.checked_add(2)?;
            }
            0..=0x1F => return None,
            _ => i += 1,
        }
    }
    None
}

fn fim_valor_json(b: &[u8], inicio: usize, profundidade: usize) -> Option<usize> {
    if profundidade > LIMITE_PROFUNDIDADE_SCANNER {
        return None;
    }
    let i = pular_espacos(b, inicio);
    let primeiro = *b.get(i)?;
    match primeiro {
        b'"' => fim_string_json(b, i),
        b'{' | b'[' => {
            let mut pos = i + 1;
            let mut pilha: Vec<u8> = vec![if primeiro == b'{' { b'}' } else { b']' }];
            while pos < b.len() {
                if pilha.len() > LIMITE_PROFUNDIDADE_SCANNER {
                    return None;
                }
                match b[pos] {
                    b'"' => {
                        pos = fim_string_json(b, pos)?;
                    }
                    b'{' => {
                        pilha.push(b'}');
                        pos += 1;
                    }
                    b'[' => {
                        pilha.push(b']');
                        pos += 1;
                    }
                    b'}' | b']' => {
                        let esperado = pilha.pop()?;
                        if b[pos] != esperado {
                            return None;
                        }
                        pos += 1;
                        if pilha.is_empty() {
                            return Some(pos);
                        }
                    }
                    _ => pos += 1,
                }
            }
            None
        }
        _ => {
            let mut pos = i;
            while pos < b.len()
                && !matches!(b[pos], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                pos += 1;
            }
            if pos == i { None } else { Some(pos) }
        }
    }
}

/// Extrai `id`, `method` e o trecho exato de `params` da linha JSON-RPC sem alterar nenhum byte.
fn extrair_campos_crus(linha: &str) -> Result<CamposCrus<'_>, &'static str> {
    let b = linha.as_bytes();
    let mut i = pular_espacos(b, 0);
    if b.get(i) != Some(&b'{') {
        return Err("mensagem JSON-RPC não começa por objeto");
    }
    i += 1;
    let mut id = None;
    let mut metodo = None;
    let mut params = None;

    loop {
        i = pular_espacos(b, i);
        match b.get(i) {
            Some(b'}') => break,
            Some(b'"') => {}
            _ => return Err("chave JSON inválida"),
        }
        let fim_chave = fim_string_json(b, i).ok_or("chave JSON sem fechamento")?;
        let chave_str = linha
            .get(i..fim_chave)
            .ok_or("chave fora de fronteira UTF-8")?;
        let chave: String = serde_json::from_str(chave_str).map_err(|_| "chave JSON malformada")?;

        i = pular_espacos(b, fim_chave);
        if b.get(i) != Some(&b':') {
            return Err("esperado ':' após chave JSON");
        }
        i = pular_espacos(b, i + 1);
        let fim_val = fim_valor_json(b, i, 0).ok_or("valor JSON malformado ou profundo demais")?;
        let val_cru = linha
            .get(i..fim_val)
            .ok_or("valor fora de fronteira UTF-8")?;

        match chave.as_str() {
            "id" => id = Some(val_cru),
            "method" => {
                if let Ok(m) = serde_json::from_str::<String>(val_cru) {
                    metodo = Some(m);
                }
            }
            "params" => params = Some(val_cru),
            _ => {}
        }

        i = pular_espacos(b, fim_val);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => break,
            _ => return Err("separador JSON inválido"),
        }
    }

    Ok(CamposCrus { id, metodo, params })
}

// =========================================================================
// Tradução pura de mensagens e opções
// =========================================================================

/// Monta o payload de `initialize` sempre com identidade honesta do `motor` (`C12-03.4`).
pub fn pedido_inicializacao(nome: &str, versao: &str) -> Value {
    json!({
        "protocolVersion": VERSAO_PROTOCOLO_INTERNO,
        "clientCapabilities": {},
        "clientInfo": { "name": nome, "version": versao },
    })
}

/// Monta os parâmetros de `session/new`, `session/resume` ou `session/load`.
pub fn params_sessao(
    cwd: &str,
    mcp: &[ServidorMcpInterno],
    meta: &Value,
    instrucoes: Option<&str>,
) -> Value {
    let servidores: Vec<Value> = mcp
        .iter()
        .map(|s| json!({"name": s.nome, "command": s.comando, "args": s.args, "env": []}))
        .collect();
    let mut p = json!({"cwd": cwd, "mcpServers": servidores});
    if let Some(texto) = instrucoes.filter(|s| !s.is_empty()) {
        p["systemPrompt"] = json!({
            "mode": "append",
            "content": [{"type": "text", "text": texto}],
        });
    }
    if !meta.is_null() {
        p["_meta"] = meta.clone();
    }
    p
}

/// Monta os parâmetros de `session/prompt`.
pub fn params_prompt(sessao: &str, blocos: &[BlocoPedidoInterno], meta: &Value) -> Value {
    let prompt: Vec<Value> = blocos
        .iter()
        .map(|b| match b {
            BlocoPedidoInterno::Texto(t) => json!({"type": "text", "text": t}),
            BlocoPedidoInterno::Imagem { mime, dados_b64 } => {
                json!({"type": "image", "mimeType": mime, "data": dados_b64})
            }
            BlocoPedidoInterno::Arquivo { caminho } => {
                json!({
                    "type": "resource_link",
                    "uri": motor_contrato::contrato::caminho_para_file_uri(caminho),
                    "name": caminho
                })
            }
        })
        .collect();
    let mut p = json!({"sessionId": sessao, "prompt": prompt});
    if !meta.is_null() {
        p["_meta"] = meta.clone();
    }
    p
}

/// Interpreta o resultado de `initialize`.
pub fn anuncio_do_resultado(r: &Value) -> AnuncioInterno {
    let cap = r.get("agentCapabilities").cloned().unwrap_or(json!({}));
    let sess = &cap["sessionCapabilities"];
    AnuncioInterno {
        protocolo: r["protocolVersion"].as_u64().unwrap_or(0),
        agente: r.get("agentInfo").cloned().unwrap_or(Value::Null),
        metodos_autenticacao: r.get("authMethods").cloned().unwrap_or(json!([])),
        carrega_sessao: cap["loadSession"].as_bool().unwrap_or(false),
        retoma_sessao: sess.get("resume").is_some_and(|v| !v.is_null()),
        instrucoes: sess.get("systemPrompt").is_some_and(|v| !v.is_null())
            || cap["promptCapabilities"]["systemPrompt"]
                .as_bool()
                .unwrap_or(false),
        capacidades: cap,
        resultado: r.clone(),
    }
}

/// Lê as opções `select` de `configOptions` preservando eventual nome de grupo nativo (`C12-12.2`).
pub fn opcoes_config(v: &Value) -> Vec<OpcaoConfigInterna> {
    let extrair_valor = |o: &Value, grupo_herdado: Option<&str>| -> Option<OpcaoValorInterno> {
        let grupo_proprio = o
            .get("quotaGroup")
            .or_else(|| o.get("quota_group"))
            .or_else(|| o.get("group"))
            .and_then(Value::as_str);
        Some(OpcaoValorInterno {
            valor: o["value"].as_str()?.to_owned(),
            nome: o["name"].as_str().unwrap_or_default().to_owned(),
            descricao: o["description"].as_str().map(str::to_owned),
            grupo_nativo: grupo_proprio.or(grupo_herdado).map(str::to_owned),
        })
    };

    v.as_array()
        .map(|a| {
            a.iter()
                .filter(|o| o["type"] == "select")
                .filter_map(|o| {
                    let mut valores = Vec::new();
                    for x in o["options"].as_array().into_iter().flatten() {
                        if let Some(grupo_obj) = x.get("group") {
                            let grupo_nome = x["name"].as_str().or_else(|| grupo_obj.as_str());
                            valores.extend(
                                x["options"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .filter_map(|item| extrair_valor(item, grupo_nome)),
                            );
                        } else if let Some(val) = extrair_valor(x, None) {
                            valores.push(val);
                        }
                    }
                    Some(OpcaoConfigInterna {
                        id: o["id"].as_str()?.to_owned(),
                        categoria: o["category"].as_str().map(str::to_owned),
                        atual: o["currentValue"].as_str().map(str::to_owned),
                        valores,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn opcao_da_categoria(v: &Value, categoria: &str) -> Option<OpcaoConfigInterna> {
    opcoes_config(v)
        .into_iter()
        .find(|o| o.categoria.as_deref() == Some(categoria))
}

/// Interpreta o resultado de `session/new`, `session/resume` ou `session/load`.
pub fn sessao_do_resultado(id: String, r: &Value) -> SessaoInterna {
    let opcoes = r.get("configOptions").cloned().unwrap_or(Value::Null);
    let m = &r["modes"];
    let modos_diretos: Vec<ModoInterno> = m["availableModes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some(ModoInterno {
                        id: x["id"].as_str()?.to_owned(),
                        nome: x["name"].as_str().unwrap_or_default().to_owned(),
                        descricao: x["description"].as_str().map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let (modos, modo_atual, modo_por_opcao) = if !modos_diretos.is_empty() {
        (
            modos_diretos,
            m["currentModeId"].as_str().map(str::to_owned),
            None,
        )
    } else if let Some(op) = opcao_da_categoria(&opcoes, "mode") {
        let modos = op
            .valores
            .into_iter()
            .map(|v| ModoInterno {
                id: v.valor,
                nome: v.nome,
                descricao: v.descricao,
            })
            .collect();
        (modos, op.atual, Some(op.id))
    } else {
        (Vec::new(), None, None)
    };
    SessaoInterna {
        id,
        modos,
        modo_atual,
        opcoes_config: opcoes,
        modo_por_opcao,
    }
}

/// Motivo de fim de turno vindo do `session/prompt`.
pub fn motivo_fim(resposta: &Value) -> Option<MotivoFimInterno> {
    MotivoFimInterno::do_protocolo(resposta["stopReason"].as_str()?)
}

/// Tokens do turno a partir do `usage` da resposta de `session/prompt`.
pub fn tokens_do_turno(resposta: &Value) -> Value {
    let u = &resposta["usage"];
    if u.is_null() {
        return Value::Null;
    }
    let mut t = json!({
        "entrada": u["inputTokens"],
        "saida": u["outputTokens"],
        "total": u["totalTokens"],
    });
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

/// Traduz uma linha JSON-RPC vinda do processo filho sem efeitos colaterais (`C12-23.2`, `TC12-10`).
pub fn traduzir_linha(linha: &str) -> LinhaInternaTraduzida {
    if linha.len() > TETO_LINHA_BYTES {
        return LinhaInternaTraduzida::LinhaInvalida("linha acima do teto de 64 MiB".into());
    }
    let crua = match extrair_campos_crus(linha) {
        Ok(c) => c,
        Err(m) => return LinhaInternaTraduzida::LinhaInvalida(m.into()),
    };
    let Ok(v) = serde_json::from_str::<Value>(linha) else {
        return LinhaInternaTraduzida::LinhaInvalida("JSON inválido".into());
    };
    match (crua.metodo.as_deref(), crua.id) {
        (None, Some(id_str)) => {
            let Ok(id) = id_str.parse::<u64>() else {
                return LinhaInternaTraduzida::LinhaInvalida("id de resposta inválido".into());
            };
            let resultado = if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                Err(ErroRpcInterno {
                    codigo: err["code"].as_i64().unwrap_or(-32603),
                    mensagem: err["message"]
                        .as_str()
                        .unwrap_or("erro sem mensagem")
                        .into(),
                    dados: err.get("data").cloned().filter(|d| !d.is_null()),
                })
            } else {
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            };
            LinhaInternaTraduzida::Resposta { id, resultado }
        }
        (Some("session/update"), None) => {
            let p = &v["params"];
            let sessao_id = p["sessionId"].as_str().unwrap_or_default().to_owned();
            let atualizacao = traduzir_atualizacao(&p["update"]);
            LinhaInternaTraduzida::Atualizacao {
                sessao_id,
                atualizacao,
            }
        }
        (Some("session/request_permission"), Some(id_str)) => {
            let id = IdRpcInterno(id_str.to_owned());
            let params_crus = crua.params.unwrap_or_default().to_owned();
            match traduzir_permissao(&v["params"], params_crus) {
                Some(pedido) => LinhaInternaTraduzida::Permissao { id, pedido },
                None => LinhaInternaTraduzida::PermissaoMalFormada { id },
            }
        }
        (Some(metodo), Some(id_str)) => LinhaInternaTraduzida::PedidoOutro {
            id: IdRpcInterno(id_str.to_owned()),
            metodo: metodo.to_owned(),
        },
        (Some(_), None) => LinhaInternaTraduzida::NotificacaoOutro,
        (None, None) => LinhaInternaTraduzida::LinhaInvalida("mensagem sem id nem method".into()),
    }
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

fn traduzir_conteudo(v: &Value) -> Vec<ConteudoInterno> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|c| match c["type"].as_str() {
                    Some("content") => match c["content"]["type"].as_str() {
                        Some("text") => ConteudoInterno::Texto(
                            c["content"]["text"].as_str().unwrap_or_default().to_owned(),
                        ),
                        Some("image") => ConteudoInterno::Imagem {
                            mime: c["content"]["mimeType"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
                            tamanho: c["content"]["data"].as_str().map_or(0, |d| d.len() * 3 / 4),
                        },
                        _ => ConteudoInterno::Outro(c.clone()),
                    },
                    Some("diff") => ConteudoInterno::Diff {
                        caminho: c["path"].as_str().unwrap_or_default().to_owned(),
                        antigo: c["oldText"].as_str().map(str::to_owned),
                        novo: c["newText"].as_str().unwrap_or_default().to_owned(),
                    },
                    Some("terminal") => ConteudoInterno::Terminal(
                        c["terminalId"].as_str().unwrap_or_default().to_owned(),
                    ),
                    _ => ConteudoInterno::Outro(c.clone()),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn traduzir_ferramenta(u: &Value, nova: bool) -> Option<FerramentaInterna> {
    Some(FerramentaInterna {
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
                        Some(LocalInterno {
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

pub fn traduzir_atualizacao(u: &Value) -> AtualizacaoInterna {
    let tipo = u["sessionUpdate"].as_str().unwrap_or_default();
    let pedaco = |de| AtualizacaoInterna::Pedaco {
        de,
        texto: texto_do_bloco(&u["content"]),
        mensagem: u["messageId"].as_str().map(str::to_owned),
    };
    match tipo {
        "agent_message_chunk" => pedaco("agente"),
        "agent_thought_chunk" => pedaco("raciocinio"),
        "user_message_chunk" => pedaco("usuario"),
        "tool_call" => traduzir_ferramenta(u, true).map_or(
            AtualizacaoInterna::Outra(tipo.into()),
            AtualizacaoInterna::Ferramenta,
        ),
        "tool_call_update" => traduzir_ferramenta(u, false).map_or(
            AtualizacaoInterna::Outra(tipo.into()),
            AtualizacaoInterna::Ferramenta,
        ),
        "plan" => AtualizacaoInterna::Plano(
            u["entries"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|e| PassoPlanoInterno {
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
        "current_mode_update" => AtualizacaoInterna::ModoAtual(
            u["currentModeId"].as_str().unwrap_or_default().to_owned(),
        ),
        "available_commands_update" => AtualizacaoInterna::Comandos(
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
        "config_option_update" => AtualizacaoInterna::OpcoesConfig(u["configOptions"].clone()),
        "session_info_update" => AtualizacaoInterna::Info {
            titulo: u["title"].as_str().map(str::to_owned),
        },
        "usage_update" => AtualizacaoInterna::Uso {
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
        outro => AtualizacaoInterna::Outra(outro.to_owned()),
    }
}

fn traduzir_permissao(p: &Value, params_crus: String) -> Option<PedidoPermissaoInterno> {
    Some(PedidoPermissaoInterno {
        sessao_id: p["sessionId"].as_str()?.to_owned(),
        ferramenta: traduzir_ferramenta(&p["toolCall"], false)?,
        opcoes: p["options"]
            .as_array()?
            .iter()
            .filter_map(|o| {
                Some(OpcaoPermissaoInterna {
                    id: o["optionId"].as_str()?.to_owned(),
                    nome: o["name"].as_str().unwrap_or_default().to_owned(),
                    tipo: o["kind"].as_str().and_then(TipoOpcaoInterna::do_protocolo),
                })
            })
            .collect(),
        params_crus,
    })
}

// =========================================================================
// Conexão assíncrona JSON-RPC sobre stdio (modo direto / sondagem / conferência)
// =========================================================================

type Pendentes = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, ErroRpcInterno>>>>>;

/// Conexão ativa com o processo filho da CLI no transporte interno.
#[derive(Clone)]
pub struct ConexaoInterna {
    saida: mpsc::UnboundedSender<String>,
    proximo_id: Arc<AtomicU64>,
    pendentes: Pendentes,
}

impl ConexaoInterna {
    /// Sobe os laços de escrita e leitura sobre o transporte stdio do filho.
    pub fn nova<W, R>(mut escrever: W, ler: R) -> (Self, mpsc::UnboundedReceiver<EntradaInterna>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        let (tx_out, mut rx_out) = mpsc::unbounded_channel::<String>();
        let (tx_in, rx_in) = mpsc::unbounded_channel::<EntradaInterna>();
        let pendentes: Pendentes = Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            while let Some(mut linha) = rx_out.recv().await {
                linha.push('\n');
                if escrever.write_all(linha.as_bytes()).await.is_err() {
                    break;
                }
                if escrever.flush().await.is_err() {
                    break;
                }
            }
        });

        let pend_leitor = Arc::clone(&pendentes);
        let out_leitor = tx_out.clone();
        tokio::spawn(async move {
            let mut leitor = BufReader::new(ler);
            while let Some(maybe_linha) = ler_uma_linha(&mut leitor).await {
                let Some(linha) = maybe_linha else {
                    let _ = tx_in.send(EntradaInterna::LinhaInvalida(
                        "linha acima do teto de 64 MiB ou UTF-8 inválido".into(),
                    ));
                    continue;
                };
                if linha.trim().is_empty() {
                    continue;
                }
                match traduzir_linha(&linha) {
                    LinhaInternaTraduzida::Resposta { id, resultado } => {
                        let tx = pend_leitor
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send(resultado);
                        }
                    }
                    LinhaInternaTraduzida::Atualizacao {
                        sessao_id,
                        atualizacao,
                    } => {
                        let _ = tx_in.send(EntradaInterna::Atualizacao {
                            sessao_id,
                            atualizacao,
                        });
                    }
                    LinhaInternaTraduzida::Permissao { id, pedido } => {
                        let _ = tx_in.send(EntradaInterna::Permissao { id, pedido });
                    }
                    LinhaInternaTraduzida::PermissaoMalFormada { id } => {
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32602,\"message\":\"session/request_permission malformado\"}}}}",
                            id.0
                        );
                        let _ = out_leitor.send(resp);
                    }
                    LinhaInternaTraduzida::PedidoOutro { id, metodo } => {
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"método não suportado pelo motor\"}}}}",
                            id.0
                        );
                        let _ = out_leitor.send(resp);
                        let _ = tx_in.send(EntradaInterna::PedidoNaoAtendido { metodo });
                    }
                    LinhaInternaTraduzida::NotificacaoOutro => {}
                    LinhaInternaTraduzida::LinhaInvalida(m) => {
                        let _ = tx_in.send(EntradaInterna::LinhaInvalida(m));
                    }
                }
            }
            let resto: Vec<_> = pend_leitor
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, tx)| tx)
                .collect();
            for tx in resto {
                let _ = tx.send(Err(ErroRpcInterno {
                    codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                    mensagem: "a saída padrão do agente fechou".into(),
                    dados: None,
                }));
            }
            let _ = tx_in.send(EntradaInterna::Fechou);
        });

        (
            Self {
                saida: tx_out,
                proximo_id: Arc::new(AtomicU64::new(1)),
                pendentes,
            },
            rx_in,
        )
    }

    pub fn pedir(
        &self,
        metodo: &str,
        params: Value,
    ) -> oneshot::Receiver<Result<Value, ErroRpcInterno>> {
        let id = self.proximo_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pendentes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": metodo,
            "params": params,
        });
        if self.saida.send(msg.to_string()).is_err()
            && let Some(tx) = self
                .pendentes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id)
        {
            let _ = tx.send(Err(ErroRpcInterno {
                codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                mensagem: "entrada do agente fechada".into(),
                dados: None,
            }));
        }
        rx
    }

    pub fn notificar(&self, metodo: &str, params: Value) {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": metodo,
            "params": params,
        });
        let _ = self.saida.send(msg.to_string());
    }

    pub fn responder(&self, id: &IdRpcInterno, resultado: Value) {
        let resp = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
            id.0, resultado
        );
        let _ = self.saida.send(resp);
    }

    pub async fn inicializar(
        &self,
        nome: &str,
        versao: &str,
    ) -> Result<AnuncioInterno, ErroRpcInterno> {
        let r = self
            .pedir("initialize", pedido_inicializacao(nome, versao))
            .await
            .map_err(|_| ErroRpcInterno {
                codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                mensagem: "conexão encerrada durante initialize".into(),
                dados: None,
            })??;
        Ok(anuncio_do_resultado(&r))
    }

    pub async fn nova_sessao(
        &self,
        cwd: &str,
        mcp: &[ServidorMcpInterno],
        meta: &Value,
        instrucoes: Option<&str>,
    ) -> Result<SessaoInterna, ErroRpcInterno> {
        let r = self
            .pedir("session/new", params_sessao(cwd, mcp, meta, instrucoes))
            .await
            .map_err(|_| ErroRpcInterno {
                codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                mensagem: "conexão encerrada durante session/new".into(),
                dados: None,
            })??;
        let id = r["sessionId"]
            .as_str()
            .ok_or_else(|| ErroRpcInterno {
                codigo: -32603,
                mensagem: "session/new sem sessionId".into(),
                dados: None,
            })?
            .to_owned();
        Ok(sessao_do_resultado(id, &r))
    }

    pub async fn reabrir_sessao(
        &self,
        anuncio: &AnuncioInterno,
        id: &str,
        cwd: &str,
        mcp: &[ServidorMcpInterno],
        meta: &Value,
    ) -> Result<SessaoInterna, ErroRpcInterno> {
        let mut params = params_sessao(cwd, mcp, meta, None);
        params["sessionId"] = json!(id);
        let metodo = if anuncio.retoma_sessao {
            "session/resume"
        } else if anuncio.carrega_sessao {
            "session/load"
        } else {
            return Err(ErroRpcInterno {
                codigo: -32601,
                mensagem: "o agente não anuncia session/resume nem session/load".into(),
                dados: None,
            });
        };
        let r = self
            .pedir(metodo, params)
            .await
            .map_err(|_| ErroRpcInterno {
                codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                mensagem: "conexão encerrada durante reabertura".into(),
                dados: None,
            })??;
        Ok(sessao_do_resultado(id.to_owned(), &r))
    }

    pub async fn definir_modo(&self, sessao_id: &str, modo: &str) -> Result<(), ErroRpcInterno> {
        self.pedir(
            "session/set_mode",
            json!({"sessionId": sessao_id, "modeId": modo}),
        )
        .await
        .map_err(|_| ErroRpcInterno {
            codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
            mensagem: "conexão encerrada durante session/set_mode".into(),
            dados: None,
        })??;
        Ok(())
    }

    pub async fn definir_opcao(
        &self,
        sessao_id: &str,
        opcao: &str,
        valor: &str,
    ) -> Result<Value, ErroRpcInterno> {
        let r = self
            .pedir(
                "session/set_config_option",
                json!({"sessionId": sessao_id, "configId": opcao, "value": valor}),
            )
            .await
            .map_err(|_| ErroRpcInterno {
                codigo: ErroRpcInterno::CONEXAO_ENCERRADA,
                mensagem: "conexão encerrada durante session/set_config_option".into(),
                dados: None,
            })??;
        Ok(r.get("configOptions").cloned().unwrap_or(Value::Null))
    }

    pub fn pedido(
        &self,
        sessao_id: &str,
        blocos: &[BlocoPedidoInterno],
        meta: &Value,
    ) -> oneshot::Receiver<Result<Value, ErroRpcInterno>> {
        self.pedir("session/prompt", params_prompt(sessao_id, blocos, meta))
    }

    pub fn cancelar(&self, sessao_id: &str) {
        self.notificar("session/cancel", json!({"sessionId": sessao_id}));
    }

    pub fn responder_permissao(&self, id: &IdRpcInterno, opcao: &str) {
        self.responder(
            id,
            json!({"outcome": {"outcome": "selected", "optionId": opcao}}),
        );
    }

    pub fn permissao_cancelada(&self, id: &IdRpcInterno) {
        self.responder(id, json!({"outcome": {"outcome": "cancelled"}}));
    }
}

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
            if buf.len() > TETO_LINHA_BYTES {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn extrai_params_crus_exatos_e_suporta_1000_entradas_malformadas() {
        let params = r#"{ "sessionId":"s","toolCall":{"toolCallId":"c1","kind":"execute","title":"echo \"ok\""},"options":[{"optionId":"a","name":"Sim","kind":"allow_once"}]}"#;
        let linha = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"session/request_permission\",\"params\":{params}}}"
        );
        match traduzir_linha(&linha) {
            LinhaInternaTraduzida::Permissao { id, pedido } => {
                assert_eq!(id.0, "\"p1\"");
                assert_eq!(pedido.params_crus, params);
                assert_eq!(pedido.ferramenta.tipo, Some("executar"));
            }
            outro => panic!("esperava permissão, veio {outro:?}"),
        }

        // Profundidade excessiva não entra em pânico.
        let profundo = format!("{}{}", "[".repeat(512), "]".repeat(512));
        assert!(matches!(
            traduzir_linha(&profundo),
            LinhaInternaTraduzida::LinhaInvalida(_)
        ));

        // 1.000 entradas pseudo-aleatórias / hostis (TC12-10).
        let mut s: u64 = 0x517C_C1B7_2722_0A95;
        for _ in 0..1000 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = ((s >> 32) % 300) as usize;
            let mut bytes = Vec::with_capacity(n);
            for _ in 0..n {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                bytes.push((s >> 40) as u8);
            }
            let texto = String::from_utf8_lossy(&bytes);
            let _ = traduzir_linha(&texto);
        }
    }

    #[test]
    fn client_info_sempre_honesto() {
        let init = pedido_inicializacao("motor", "0.1.0");
        assert_eq!(init["clientInfo"]["name"], "motor");
        assert_eq!(init["clientInfo"]["version"], "0.1.0");
    }

    #[test]
    fn orcamento_c12_22_p95_repasse_1000_pedacos() {
        use crate::turno::{ConfigTurnoReal, MaquinaTurnoReal};
        use std::time::Instant;

        let mut mq = MaquinaTurnoReal::nova(ConfigTurnoReal::default());
        mq.iniciar_turno_pedido();
        let mut latencias_us = Vec::with_capacity(1000);
        for i in 0..1000u32 {
            let linha = format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{{\"sessionId\":\"s1\",\"update\":{{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{{\"type\":\"text\",\"text\":\"#{i:04} \"}}}}}}}}"
            );
            let t0 = Instant::now();
            match traduzir_linha(&linha) {
                LinhaInternaTraduzida::Atualizacao { .. } => {
                    let _ = mq.ao_pedaco_modelo(Instant::now());
                }
                outro => panic!("esperava atualização, veio {outro:?}"),
            }
            latencias_us.push(t0.elapsed().as_micros());
        }
        latencias_us.sort_unstable();
        let p95_us = latencias_us[949];
        assert!(
            p95_us <= 10_000,
            "p95 de repasse do adaptador interno ({p95_us} us) excedeu 10 ms (C12-22)"
        );
    }

    #[tokio::test]
    async fn transporte_interno_pasta_espaco_acento_anexo_resume_e_load() {
        let pasta = "/tmp/Projeto Ação #1 (v2)";
        let anexo = "/tmp/Projeto Ação #1 (v2)/relatório 100%? #1 (v2).txt";
        let uri_esperada = "file:///tmp/Projeto%20A%C3%A7%C3%A3o%20%231%20%28v2%29/relat%C3%B3rio%20100%25%3F%20%231%20%28v2%29.txt";

        let p = params_prompt(
            "s-int",
            &[BlocoPedidoInterno::Arquivo {
                caminho: anexo.to_owned(),
            }],
            &Value::Null,
        );
        assert_eq!(p["prompt"][0]["type"], "resource_link");
        assert_eq!(p["prompt"][0]["uri"], uri_esperada);
        assert_eq!(p["prompt"][0]["name"], anexo);

        let (motor_lado, agente_lado) = tokio::io::duplex(1 << 16);
        let (ler_agente, mut escrever_agente) = tokio::io::split(agente_lado);
        let (ler_motor, escrever_motor) = tokio::io::split(motor_lado);
        let (c, _rx) = ConexaoInterna::nova(escrever_motor, ler_motor);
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
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"sessionId\":\"s-int\"}}}}\n",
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
        assert_eq!(sess.id, "s-int");

        // 2. session/prompt via ConexaoInterna::pedido percent-codifica file:// URI.
        let rx_prompt = c.pedido(
            "s-int",
            &[
                BlocoPedidoInterno::Texto("verifique".into()),
                BlocoPedidoInterno::Arquivo {
                    caminho: anexo.to_owned(),
                },
            ],
            &Value::Null,
        );
        let mut linha = String::new();
        agente.read_line(&mut linha).await.unwrap();
        let req_prompt: Value = serde_json::from_str(&linha).unwrap();
        assert_eq!(req_prompt["method"], "session/prompt");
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

        // 3. Reabertura com session/resume e session/load preserva cwd.
        for (retoma, carrega, metodo_esperado) in [
            (true, true, "session/resume"),
            (false, true, "session/load"),
        ] {
            let anuncio = AnuncioInterno {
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
                c.reabrir_sessao(&anuncio, "s-int", pasta, &[], &Value::Null),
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
            assert_eq!(req_reabrir["params"]["sessionId"], "s-int");
            assert_eq!(req_reabrir["params"]["cwd"], pasta);
            let reaberta = reaberta_res.unwrap();
            assert_eq!(reaberta.id, "s-int");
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
}
