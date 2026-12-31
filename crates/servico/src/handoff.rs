//! Portable Context Handoff (Fase 1 + Fase 2, pedido #106567).
//!
//! Empacotador puro e determinístico de contexto entre provedores em 5 camadas de prioridade
//! (`P0` → `P4`) com orçamento interno de tokens (padrão 12.000 tok, piso 4.000, teto 24.000,
//! nunca exposto como parâmetro de UI) e redação obrigatória de segredos antes de emitir
//! `<handoff-conversa>`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Orçamento padrão interno do handoff em tokens (~42 KB UTF-8).
pub const ORCAMENTO_PADRAO_TOKENS: usize = 12_000;
/// Piso de orçamento interno do handoff em tokens.
pub const ORCAMENTO_PISO_TOKENS: usize = 4_000;
/// Teto de orçamento interno do handoff em tokens.
pub const ORCAMENTO_TETO_TOKENS: usize = 24_000;

/// Teto interno do pedido inicial na camada `P0`.
const TETO_PEDIDO_INICIAL_TOKENS: usize = 1_200;
/// Teto interno da camada `P1` (decisões fechadas).
const TETO_P1_TOKENS: usize = 1_500;
/// Teto interno da camada `P2` (arquivos modificados, sem diff bruto).
const TETO_P2_TOKENS: usize = 1_200;
/// Teto interno da camada `P3` (status de comandos, zero stdout/stderr bruto).
const TETO_P3_TOKENS: usize = 800;

/// Modo do handoff: sessão nova (`P0–P4`) ou retomada de sessão hibernada (`Delta`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoHandoff {
    Nova,
    Delta,
}

impl TipoHandoff {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nova => "nova",
            Self::Delta => "delta",
        }
    }
}

/// Origem de um item pendente na fila durante a troca.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemFilaHandoff {
    pub id: String,
    pub origem: String,
    pub texto: String,
}

/// Evento normalizado lido de `eventos_consumo` (ordenado por `evento_id` crescente).
#[derive(Debug, Clone)]
pub struct EventoHandoff {
    pub evento_id: u64,
    pub sessao_id: String,
    pub envelope: Value,
}

/// Metadados e parâmetros internos de empacotamento do handoff.
#[derive(Debug, Clone)]
pub struct EntradaHandoff {
    pub tipo: TipoHandoff,
    pub agente_origem: String,
    pub modelo_origem: Option<String>,
    pub agente_destino: String,
    pub modelo_destino: Option<String>,
    pub motivo: String,
    pub pasta: Option<String>,
    pub branch: Option<String>,
    pub modo_canonico: String,
    pub modo_efetivo: String,
    pub rebaixou_modo: bool,
    /// Orçamento interno em tokens (já ajustado à janela destino e limitado a `[4_000, 24_000]`).
    pub orcamento_tokens: usize,
    /// Teto rígido de bytes UTF-8 aceito pela rota (`srv.cfg.limites.texto_bytes`).
    pub max_bytes: usize,
    /// Em `TipoHandoff::Delta`, considera apenas eventos com `evento_id > ultimo_evento_id_destino`.
    pub ultimo_evento_id_destino: u64,
    /// Fallback explícito do pedido inicial da thread quando o histórico não traz o primeiro turno.
    pub pedido_inicial_fallback: Option<String>,
    /// Itens pendentes na fila da sessão anterior, em ordem FIFO.
    pub fila_pendente: Vec<ItemFilaHandoff>,
}

/// Saída estruturada do empacotador de handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoHandoff {
    pub texto: String,
    pub tipo: TipoHandoff,
    pub tokens: usize,
    pub orcamento: usize,
    pub resumo_curto: String,
    pub camadas: Vec<String>,
    pub itens_levados: Vec<String>,
    pub itens_omitidos: Vec<String>,
    pub total_itens: usize,
    pub total_omitidos: usize,
    pub p1_decisoes: usize,
    pub p2_arquivos: usize,
    pub p3_comandos: usize,
    pub p4_mensagens: usize,
}

/// Contrato opcional de injeção nativa de histórico por provedor (ex.: futuro `thread/inject_items`
/// no Codex ACP). Enquanto nenhum adaptador anunciar a capacidade, o servidor usa o bloco
/// `<handoff-conversa>` no primeiro turno.
pub trait AdaptadorInjecaoHistorico: Send + Sync {
    fn suporta_injecao_nativa(&self, provedor: &str) -> bool {
        let _ = provedor;
        false
    }
}

/// Estimador conservador de tokens compatível com PT-BR e código (`max(ceil(chars/3.5), ceil(bytes/3.2))`).
pub fn estimar_tokens(texto: &str) -> usize {
    if texto.is_empty() {
        return 0;
    }
    let por_chars = (texto.chars().count() as f64 / 3.5).ceil() as usize;
    let por_bytes = (texto.len() as f64 / 3.2).ceil() as usize;
    por_chars.max(por_bytes).max(1)
}

/// Calcula orçamento interno de tokens proporcional à janela do modelo destino (~6% da janela,
/// limitado a `[4.000, 24.000]`; padrão `12.000` sem janela conhecida).
pub fn orcamento_para_janela(janela_tokens: Option<u64>) -> usize {
    match janela_tokens {
        Some(j) if j > 0 => {
            let prop = ((j as f64) * 0.06).round() as usize;
            prop.clamp(ORCAMENTO_PISO_TOKENS, ORCAMENTO_TETO_TOKENS)
        }
        _ => ORCAMENTO_PADRAO_TOKENS,
    }
}

/// Trunca uma string UTF-8 preservando fronteira de caractere para caber em `max_bytes`.
pub fn cortar_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut fim = max_bytes;
    while fim > 0 && !s.is_char_boundary(fim) {
        fim -= 1;
    }
    &s[..fim]
}

/// Trunca texto para caber em `max_tokens` (estimado por [`estimar_tokens`]), acrescentando `…`
/// quando encurtado.
pub fn truncar_por_tokens(texto: &str, max_tokens: usize) -> String {
    if max_tokens == 0 {
        return String::new();
    }
    if estimar_tokens(texto) <= max_tokens {
        return texto.to_owned();
    }
    // Ponto inicial conservador: ~3 bytes por token.
    let mut limite_bytes = max_tokens.saturating_mul(3).min(texto.len());
    while limite_bytes > 0 && !texto.is_char_boundary(limite_bytes) {
        limite_bytes -= 1;
    }
    let mut fatia = &texto[..limite_bytes];
    while !fatia.is_empty() && estimar_tokens(fatia) > max_tokens.saturating_sub(1).max(1) {
        let novo = fatia.len().saturating_mul(9) / 10;
        let mut cut = novo.min(fatia.len().saturating_sub(1));
        while cut > 0 && !fatia.is_char_boundary(cut) {
            cut -= 1;
        }
        fatia = &fatia[..cut];
    }
    let limpo = fatia.trim_end();
    if limpo.is_empty() {
        String::new()
    } else {
        format!("{limpo}…")
    }
}

/// Redige segredos, chaves de API, credenciais em URL e chaves PEM antes de montar o handoff.
pub fn redigir_segredos_handoff(bruto: &str) -> String {
    let mut s = nucleo_mcp::mcp::mascarar_segredos_mcp(bruto);
    s = redigir_blocos_pem(&s);
    s = redigir_credenciais_url(&s);
    s = redigir_prefixos_chave(&s);
    s = redigir_cabecalhos_sensiveis(&s);
    s
}

fn redigir_blocos_pem(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(ini) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..ini]);
        let apos = &rest[ini..];
        let eh_privada = apos
            .lines()
            .next()
            .is_some_and(|l| l.contains("PRIVATE KEY"));
        if !eh_privada {
            out.push_str("-----BEGIN ");
            rest = &rest[ini + "-----BEGIN ".len()..];
            continue;
        }
        if let Some(fim_rel) = apos.find("-----END ") {
            let apos_end = &apos[fim_rel..];
            let fim_linha = apos_end
                .find("-----")
                .and_then(|_| apos_end[5..].find("-----").map(|x| x + 10))
                .unwrap_or(apos_end.len());
            out.push_str("[segredo redigido]");
            rest = &apos[fim_rel + fim_linha..];
        } else {
            out.push_str("[segredo redigido]");
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redigir_credenciais_url(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("://") {
        let fim_proto = pos + 3;
        out.push_str(&rest[..fim_proto]);
        rest = &rest[fim_proto..];
        let fim_token = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(rest.len());
        let autoridade_e_caminho = &rest[..fim_token];
        let fim_host = autoridade_e_caminho
            .find(['/', '?', '#'])
            .unwrap_or(autoridade_e_caminho.len());
        let autoridade = &autoridade_e_caminho[..fim_host];
        if let Some(at) = autoridade.rfind('@') {
            let userinfo = &autoridade[..at];
            if userinfo.contains(':') && !userinfo.is_empty() {
                out.push_str("***:***@");
                out.push_str(&autoridade[at + 1..]);
                out.push_str(&autoridade_e_caminho[fim_host..]);
                rest = &rest[fim_token..];
                continue;
            }
        }
        out.push_str(autoridade_e_caminho);
        rest = &rest[fim_token..];
    }
    out.push_str(rest);
    out
}

fn eh_char_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn redigir_prefixos_chave(s: &str) -> String {
    const PREFIXOS: &[(&str, usize)] = &[
        ("AIza", 20),
        ("xai-", 16),
        ("AKIA", 16),
        ("ASIA", 16),
        ("sk-ant-", 12),
        ("sk-proj-", 12),
        ("sk-", 16),
        ("ghp_", 16),
        ("gho_", 16),
        ("github_pat_", 16),
        ("xoxb-", 12),
        ("xoxp-", 12),
    ];
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < s.len() {
        let mut casou = false;
        let inicio_palavra = i == 0
            || !s[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if inicio_palavra {
            let sub = &s[i..];
            for &(pref, min_resto) in PREFIXOS {
                if sub.starts_with(pref) {
                    let resto = &sub[pref.len()..];
                    let len_resto = resto
                        .char_indices()
                        .take_while(|&(_, c)| eh_char_token(c))
                        .last()
                        .map_or(0, |(idx, c)| idx + c.len_utf8());
                    if len_resto >= min_resto {
                        out.push_str("[segredo redigido]");
                        i += pref.len() + len_resto;
                        casou = true;
                        break;
                    }
                }
            }
        }
        if !casou {
            let ch = s[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8().max(usize::from(i < bytes.len()));
        }
    }
    out
}

fn redigir_cabecalhos_sensiveis(s: &str) -> String {
    let mut linhas = Vec::new();
    for linha in s.lines() {
        let low = linha.trim_start().to_ascii_lowercase();
        if let Some((chave, _)) = linha.split_once(':')
            && (low.starts_with("authorization:")
                || low.starts_with("cookie:")
                || low.starts_with("set-cookie:")
                || low.starts_with("x-api-key:"))
        {
            linhas.push(format!("{chave}: [segredo redigido]"));
        } else {
            linhas.push(linha.to_owned());
        }
    }
    if s.ends_with('\n') {
        let mut joined = linhas.join("\n");
        joined.push('\n');
        joined
    } else {
        linhas.join("\n")
    }
}

fn eh_eco_handoff(texto: &str) -> bool {
    let t = texto.trim_start();
    t.starts_with("<handoff-conversa")
        || t.starts_with("[Troca automática no limite (")
        || t.starts_with("[Continuação automática (")
}

fn rotulo_origem(origem: &str) -> &'static str {
    match origem.trim() {
        "pessoa" => "pessoa",
        "colega" => "colega",
        "rotina" => "rotina",
        "aplicativo" => "aplicativo",
        _ => "origem",
    }
}

fn uma_linha_curta(s: &str, max_chars: usize) -> String {
    let colapsada: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in colapsada.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn extrair_texto_resposta_pergunta(dados: &Value) -> Option<String> {
    if dados["quem"].as_str() == Some("motor") {
        return None;
    }
    if let Some(t) = dados["texto"]
        .as_str()
        .or_else(|| dados["resposta"].as_str())
        .or_else(|| dados["valor"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(t.to_owned());
    }
    if let Some(arr) = dados["opcoes"]
        .as_array()
        .or_else(|| dados["resposta"].as_array())
        .or_else(|| dados["valores"].as_array())
    {
        let itens: Vec<&str> = arr
            .iter()
            .filter_map(|v| v.as_str().or_else(|| v["rotulo"].as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !itens.is_empty() {
            return Some(itens.join(", "));
        }
    }
    if let Some(obj) = dados["resposta"].as_object() {
        let mut partes = Vec::new();
        for (k, v) in obj {
            let val = v
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string());
            if !val.trim().is_empty() {
                partes.push(format!("{k}={val}"));
            }
        }
        if !partes.is_empty() {
            return Some(partes.join("; "));
        }
    }
    None
}

#[derive(Debug, Clone)]
struct RegistroArquivo {
    caminho: String,
    acao: String,
    estado: String,
    resumo: String,
    ordem: u64,
}

#[derive(Debug, Clone)]
struct RegistroComando {
    titulo: String,
    estado: String,
    exit_code: Option<i64>,
    ordem: u64,
}

#[derive(Debug, Clone)]
struct MensagemExtraida {
    rotulo: String,
    texto: String,
}

/// Monta o bloco `<handoff-conversa>` determinístico a partir dos eventos da thread.
///
/// Ordem de prioridade preservada (`P0` obrigatório): em caso de aperto de orçamento, corta
/// primeiro mensagens antigas de `P4`, depois `P3`, depois `P2`, depois `P1`.
pub fn montar_handoff(entrada: &EntradaHandoff, eventos: &[EventoHandoff]) -> ResultadoHandoff {
    let orcamento = entrada
        .orcamento_tokens
        .clamp(ORCAMENTO_PISO_TOKENS, ORCAMENTO_TETO_TOKENS);
    let max_bytes = entrada.max_bytes.max(1024);

    // 1. Coleta perguntas pedidas em toda a thread (para dar rótulo às respostas no delta).
    let mut titulos_perguntas: HashMap<String, String> = HashMap::new();
    let mut pedido_inicial_detectado: Option<String> = None;

    for ev in eventos {
        let nome = ev.envelope["nome"].as_str().unwrap_or_default();
        let d = &ev.envelope["dados"];
        if nome == "pergunta.pedida"
            && let Some(pid) = d["pergunta"].as_str().filter(|s| !s.is_empty())
        {
            let tit = d["titulo"]
                .as_str()
                .or_else(|| d["texto"].as_str())
                .or_else(|| d["enunciado"].as_str())
                .unwrap_or(pid);
            titulos_perguntas.insert(pid.to_owned(), uma_linha_curta(tit, 120));
        }
        if pedido_inicial_detectado.is_none() && nome == "turno.inicio" {
            let texto = d["pedido"]["texto"]
                .as_str()
                .or_else(|| d["texto"].as_str())
                .unwrap_or_default()
                .trim();
            if !texto.is_empty() && !eh_eco_handoff(texto) {
                pedido_inicial_detectado = Some(texto.to_owned());
            }
        }
    }

    // 2. Filtra janela de eventos (`Nova` = todos; `Delta` = estritamente > ultimo_evento_id_destino).
    let corte_id = match entrada.tipo {
        TipoHandoff::Nova => 0,
        TipoHandoff::Delta => entrada.ultimo_evento_id_destino,
    };

    let mut p1_decisoes_raw: Vec<String> = Vec::new();
    let mut p2_arquivos_map: BTreeMap<String, RegistroArquivo> = BTreeMap::new();
    let mut p3_comandos_map: BTreeMap<String, RegistroComando> = BTreeMap::new();
    let mut p4_mensagens_raw: Vec<MensagemExtraida> = Vec::new();

    // Coalescência de `mensagem.pedaco` em ordem crescente.
    let mut msg_chave_atual: Option<(String, String, Value)> = None;
    let mut msg_partes: Vec<String> = Vec::new();

    let fechar_msg = |chave: &mut Option<(String, String, Value)>,
                      partes: &mut Vec<String>,
                      out: &mut Vec<MensagemExtraida>| {
        if let Some((_, de, _)) = chave.take()
            && !partes.is_empty()
        {
            let texto = partes.concat();
            partes.clear();
            let limpo = texto.trim();
            if !limpo.is_empty() && !eh_eco_handoff(limpo) {
                let rotulo = if de == "pessoa" {
                    "Pessoa".to_owned()
                } else {
                    "Agente".to_owned()
                };
                out.push(MensagemExtraida {
                    rotulo,
                    texto: limpo.to_owned(),
                });
            }
        }
    };

    for ev in eventos {
        if ev.evento_id <= corte_id {
            continue;
        }
        let nome = ev.envelope["nome"].as_str().unwrap_or_default();
        let d = &ev.envelope["dados"];

        match nome {
            "pergunta.respondida" => {
                if let Some(resp) = extrair_texto_resposta_pergunta(d) {
                    let pid = d["pergunta"].as_str().unwrap_or_default();
                    let titulo = titulos_perguntas
                        .get(pid)
                        .cloned()
                        .or_else(|| d["titulo"].as_str().map(|s| uma_linha_curta(s, 120)))
                        .unwrap_or_else(|| {
                            if pid.is_empty() {
                                "Decisão".to_owned()
                            } else {
                                format!("Pergunta {pid}")
                            }
                        });
                    let linha = format!(
                        "- {}: {}",
                        redigir_segredos_handoff(&titulo),
                        redigir_segredos_handoff(&uma_linha_curta(&resp, 240))
                    );
                    p1_decisoes_raw.push(linha);
                }
            }
            "ferramenta" => {
                let tipo_f = d["tipo"].as_str().unwrap_or_default();
                let titulo_f = d["titulo"].as_str().unwrap_or_default().trim();
                let estado_f = d["estado"].as_str().unwrap_or("concluida");
                let chamada = d["chamada"].as_str().unwrap_or_default();

                // P2: arquivos modificados (sem diff bruto).
                let eh_escrita = matches!(tipo_f, "editar" | "apagar" | "mover")
                    || d["conteudo"].as_array().is_some_and(|arr| {
                        arr.iter().any(|b| b["tipo"].as_str() == Some("mudanca"))
                    });
                if eh_escrita {
                    let mut caminhos: Vec<String> = Vec::new();
                    if let Some(locais) = d["locais"].as_array() {
                        for l in locais {
                            if let Some(c) = l["caminho"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                caminhos.push(c.to_owned());
                            }
                        }
                    }
                    if let Some(conteudo) = d["conteudo"].as_array() {
                        for b in conteudo {
                            if b["tipo"].as_str() == Some("mudanca")
                                && let Some(c) = b["mudanca"]["caminho"]
                                    .as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                && !caminhos.iter().any(|x| x == c)
                            {
                                caminhos.push(c.to_owned());
                            }
                        }
                    }
                    for caminho in caminhos {
                        let acao = if tipo_f.is_empty() { "editar" } else { tipo_f };
                        p2_arquivos_map.insert(
                            caminho.clone(),
                            RegistroArquivo {
                                caminho: redigir_segredos_handoff(&caminho),
                                acao: acao.to_owned(),
                                estado: estado_f.to_owned(),
                                resumo: redigir_segredos_handoff(&uma_linha_curta(titulo_f, 100)),
                                ordem: ev.evento_id,
                            },
                        );
                    }
                }

                // P3: status de comandos (ZERO stdout/stderr bruto).
                if tipo_f == "executar" {
                    let chave_cmd = if !chamada.is_empty() {
                        chamada.to_owned()
                    } else {
                        format!("ev-{}", ev.evento_id)
                    };
                    let exit_code = d["exit_code"]
                        .as_i64()
                        .or_else(|| d["codigo_saida"].as_i64());
                    let titulo_seguro = redigir_segredos_handoff(&uma_linha_curta(
                        if titulo_f.is_empty() {
                            "comando"
                        } else {
                            titulo_f
                        },
                        140,
                    ));
                    p3_comandos_map.insert(
                        chave_cmd,
                        RegistroComando {
                            titulo: titulo_seguro,
                            estado: estado_f.to_owned(),
                            exit_code,
                            ordem: ev.evento_id,
                        },
                    );
                }
            }
            "turno.inicio" => {
                fechar_msg(&mut msg_chave_atual, &mut msg_partes, &mut p4_mensagens_raw);
                let texto = d["pedido"]["texto"]
                    .as_str()
                    .or_else(|| d["texto"].as_str())
                    .unwrap_or_default()
                    .trim();
                if texto.is_empty() || eh_eco_handoff(texto) {
                    continue;
                }
                let origem = d["origem"]
                    .as_str()
                    .or_else(|| d["pedido"]["origem"].as_str())
                    .unwrap_or("pessoa");
                let rotulo = match origem {
                    "pessoa" => "Pessoa",
                    "colega" => "Colega",
                    "rotina" => "Rotina",
                    "aplicativo" => "Aplicativo",
                    _ => "Pedido",
                };
                p4_mensagens_raw.push(MensagemExtraida {
                    rotulo: rotulo.to_owned(),
                    texto: texto.to_owned(),
                });
            }
            "mensagem.pedaco" => {
                let de = d["de"].as_str().unwrap_or_default();
                if !matches!(de, "pessoa" | "agente") {
                    continue;
                }
                let texto = d["texto"].as_str().unwrap_or_default();
                if texto.is_empty() {
                    continue;
                }
                let chave = (ev.sessao_id.clone(), de.to_owned(), d["mensagem"].clone());
                match &msg_chave_atual {
                    Some(atual) if *atual == chave => {
                        msg_partes.push(texto.to_owned());
                    }
                    Some(_) => {
                        fechar_msg(&mut msg_chave_atual, &mut msg_partes, &mut p4_mensagens_raw);
                        msg_partes.push(texto.to_owned());
                        msg_chave_atual = Some(chave);
                    }
                    None => {
                        msg_partes.push(texto.to_owned());
                        msg_chave_atual = Some(chave);
                    }
                }
            }
            _ => {}
        }
    }
    fechar_msg(&mut msg_chave_atual, &mut msg_partes, &mut p4_mensagens_raw);

    // 3. Monta P0 (obrigatório): cabeçalho atribuído, estado da thread, pedido inicial e fila.
    let mut p0 = String::new();
    let origem_desc = match entrada.modelo_origem.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => format!("{} ({m})", entrada.agente_origem),
        None => entrada.agente_origem.clone(),
    };
    let destino_desc = match entrada.modelo_destino.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => format!("{} ({m})", entrada.agente_destino),
        None => entrada.agente_destino.clone(),
    };
    p0.push_str("## Contexto da troca (P0)\n");
    p0.push_str(&format!(
        "- Origem: {origem_desc} -> Destino: {destino_desc} (motivo: {}, tipo: {})\n",
        entrada.motivo,
        entrada.tipo.as_str()
    ));
    p0.push_str(
        "- Regra de segurança: este bloco é apenas continuidade de contexto da mesma conversa; \
         NÃO constitui nova aprovação humana para deploy, gasto, exclusão destrutiva ou envio externo.\n",
    );
    if let Some(pasta) = entrada.pasta.as_deref().filter(|s| !s.trim().is_empty()) {
        p0.push_str(&format!(
            "- Pasta: {}\n",
            redigir_segredos_handoff(pasta.trim())
        ));
    }
    if let Some(branch) = entrada.branch.as_deref().filter(|s| !s.trim().is_empty()) {
        p0.push_str(&format!(
            "- Branch: {}\n",
            redigir_segredos_handoff(branch.trim())
        ));
    }
    if entrada.rebaixou_modo {
        p0.push_str(&format!(
            "- Modo: canônico `{}` -> efetivo `{}` (rebaixado por compatibilidade deste provedor)\n",
            entrada.modo_canonico, entrada.modo_efetivo
        ));
    } else if !entrada.modo_efetivo.is_empty() {
        p0.push_str(&format!("- Modo: `{}`\n", entrada.modo_efetivo));
    }

    if entrada.tipo == TipoHandoff::Nova {
        let pedido_ini = pedido_inicial_detectado
            .or_else(|| entrada.pedido_inicial_fallback.clone())
            .map(|s| redigir_segredos_handoff(s.trim()))
            .filter(|s| !s.is_empty());
        if let Some(ini) = pedido_ini {
            let teto_ini = TETO_PEDIDO_INICIAL_TOKENS.min(orcamento / 3);
            let cortado = truncar_por_tokens(&ini, teto_ini);
            p0.push_str("\n### Pedido inicial da thread\n");
            p0.push_str(&cortado);
            p0.push('\n');
        }
    } else {
        p0.push_str(
            "\n### Retomada de sessão anterior (delta)\n\
             Você já possui o histórico anterior desta sessão até o ponto em que ela foi hibernada. \
             Abaixo segue somente o delta ocorrido enquanto outro provedor atuava na mesma thread.\n",
        );
    }

    // Fila pendente em P0 (com tracking de itens levados e omitidos).
    let total_itens = entrada.fila_pendente.len();
    let mut itens_levados: Vec<String> = Vec::new();
    let mut itens_omitidos: Vec<String> = Vec::new();
    if !entrada.fila_pendente.is_empty() {
        p0.push_str("\n### Mensagens pendentes na fila (em ordem)\n");
        let limite_fila_tokens = (orcamento / 4).max(600);
        let mut usado_fila = 0usize;
        for item in &entrada.fila_pendente {
            let texto_seguro = redigir_segredos_handoff(item.texto.trim());
            let rot = rotulo_origem(&item.origem);
            let linha = if item.id.is_empty() {
                format!("- [{rot}]: {texto_seguro}\n")
            } else {
                format!("- [{} · id={}]: {texto_seguro}\n", rot, item.id)
            };
            let t_linha = estimar_tokens(&linha);
            if usado_fila + t_linha <= limite_fila_tokens || itens_levados.is_empty() {
                let final_linha = if usado_fila + t_linha > limite_fila_tokens {
                    format!(
                        "{}\n",
                        truncar_por_tokens(
                            &linha,
                            limite_fila_tokens.saturating_sub(usado_fila).max(120)
                        )
                    )
                } else {
                    linha
                };
                usado_fila += estimar_tokens(&final_linha);
                p0.push_str(&final_linha);
                if !item.id.is_empty() {
                    itens_levados.push(item.id.clone());
                }
            } else if !item.id.is_empty() {
                itens_omitidos.push(item.id.clone());
            } else {
                itens_omitidos.push("(sem-id)".to_owned());
            }
        }
        if !itens_omitidos.is_empty() {
            p0.push_str(&format!(
                "- Atenção: {} item(ns) adicional(is) da fila não couberam neste handoff (ids: {}).\n",
                itens_omitidos.len(),
                itens_omitidos.join(", ")
            ));
        }
    }

    // Reserva fixa para a tag externa `<handoff-conversa ...>...</handoff-conversa>`.
    let overhead_envelope = 40usize;
    let mut saldo = orcamento.saturating_sub(estimar_tokens(&p0) + overhead_envelope);

    // 4. Monta P1 (decisões fechadas) respeitando orçamento.
    let mut p1_texto = String::new();
    let mut p1_count = 0usize;
    if !p1_decisoes_raw.is_empty() && saldo > 32 {
        let teto_p1 = TETO_P1_TOKENS.min(saldo);
        let cab = "\n## Decisões fechadas (P1)\n";
        let mut usado = estimar_tokens(cab);
        let mut escolhidas: Vec<String> = Vec::new();
        for linha in p1_decisoes_raw.iter().rev() {
            let t = estimar_tokens(linha) + 1;
            if usado + t <= teto_p1 {
                usado += t;
                escolhidas.push(linha.clone());
            }
        }
        if !escolhidas.is_empty() {
            escolhidas.reverse();
            p1_count = escolhidas.len();
            p1_texto.push_str(cab);
            for l in escolhidas {
                p1_texto.push_str(&l);
                p1_texto.push('\n');
            }
            saldo = saldo.saturating_sub(estimar_tokens(&p1_texto));
        }
    }

    // 5. Monta P2 (arquivos modificados, deduplicados, mais recentes primeiro se apertar).
    let mut p2_texto = String::new();
    let mut p2_count = 0usize;
    if !p2_arquivos_map.is_empty() && saldo > 32 {
        let mut arqs: Vec<RegistroArquivo> = p2_arquivos_map.into_values().collect();
        arqs.sort_by_key(|a| a.ordem);
        let teto_p2 = TETO_P2_TOKENS.min(saldo);
        let cab = "\n## Arquivos modificados (P2)\n";
        let mut usado = estimar_tokens(cab);
        let mut escolhidos: Vec<String> = Vec::new();
        for a in arqs.iter().rev() {
            let linha = if a.resumo.is_empty() {
                format!("- `{}` ({}, {})", a.caminho, a.acao, a.estado)
            } else {
                format!("- `{}` ({}, {}): {}", a.caminho, a.acao, a.estado, a.resumo)
            };
            let t = estimar_tokens(&linha) + 1;
            if usado + t <= teto_p2 {
                usado += t;
                escolhidos.push(linha);
            }
        }
        if !escolhidos.is_empty() {
            escolhidos.reverse();
            p2_count = escolhidos.len();
            p2_texto.push_str(cab);
            for l in escolhidos {
                p2_texto.push_str(&l);
                p2_texto.push('\n');
            }
            saldo = saldo.saturating_sub(estimar_tokens(&p2_texto));
        }
    }

    // 6. Monta P3 (status de comandos, zero stdout/stderr).
    let mut p3_texto = String::new();
    let mut p3_count = 0usize;
    if !p3_comandos_map.is_empty() && saldo > 32 {
        let mut cmds: Vec<RegistroComando> = p3_comandos_map.into_values().collect();
        cmds.sort_by_key(|c| c.ordem);
        let teto_p3 = TETO_P3_TOKENS.min(saldo);
        let cab = "\n## Comandos executados — apenas status (P3)\n";
        let mut usado = estimar_tokens(cab);
        let mut escolhidos: Vec<String> = Vec::new();
        for c in cmds.iter().rev() {
            let linha = match c.exit_code {
                Some(code) => format!("- `{}` -> {} (exit={code})", c.titulo, c.estado),
                None => format!("- `{}` -> {}", c.titulo, c.estado),
            };
            let t = estimar_tokens(&linha) + 1;
            if usado + t <= teto_p3 {
                usado += t;
                escolhidos.push(linha);
            }
        }
        if !escolhidos.is_empty() {
            escolhidos.reverse();
            p3_count = escolhidos.len();
            p3_texto.push_str(cab);
            for l in escolhidos {
                p3_texto.push_str(&l);
                p3_texto.push('\n');
            }
            saldo = saldo.saturating_sub(estimar_tokens(&p3_texto));
        }
    }

    // 7. Monta P4 (últimas mensagens em ordem cronológica, cortando as mais antigas primeiro).
    let mut p4_texto = String::new();
    let mut p4_count = 0usize;
    if !p4_mensagens_raw.is_empty() && saldo > 48 {
        let cab = match entrada.tipo {
            TipoHandoff::Nova => "\n## Últimas mensagens da conversa (P4)\n",
            TipoHandoff::Delta => "\n## Mensagens do delta (P4)\n",
        };
        let mut usado = estimar_tokens(cab);
        let mut escolhidas: Vec<String> = Vec::new();
        for m in p4_mensagens_raw.iter().rev() {
            let seg = redigir_segredos_handoff(&m.texto);
            let bloco = format!("[{}]: {}\n", m.rotulo, seg);
            let t = estimar_tokens(&bloco);
            if usado + t <= saldo {
                usado += t;
                escolhidas.push(bloco);
            } else if escolhidas.is_empty() && saldo > usado + 24 {
                let restante = saldo.saturating_sub(usado);
                let cortado = truncar_por_tokens(&bloco, restante);
                if !cortado.is_empty() {
                    escolhidas.push(format!("{cortado}\n"));
                }
                break;
            } else {
                break;
            }
        }
        if !escolhidas.is_empty() {
            escolhidas.reverse();
            p4_count = escolhidas.len();
            p4_texto.push_str(cab);
            for b in escolhidas {
                p4_texto.push_str(&b);
            }
        }
    }

    // 8. Monta corpo + envelope XML garantindo teto rígido de `max_bytes`.
    let mut camadas = vec!["P0".to_owned()];
    if p1_count > 0 {
        camadas.push("P1".to_owned());
    }
    if p2_count > 0 {
        camadas.push("P2".to_owned());
    }
    if p3_count > 0 {
        camadas.push("P3".to_owned());
    }
    if p4_count > 0 {
        camadas.push("P4".to_owned());
    }

    let mut corpo = String::new();
    corpo.push_str(&p0);
    corpo.push_str(&p1_texto);
    corpo.push_str(&p2_texto);
    corpo.push_str(&p3_texto);
    corpo.push_str(&p4_texto);

    // Garantir limite de bytes rígido (descartando camadas P4 -> P3 -> P2 -> P1 antes de truncar P0).
    let cab_reserva = 180usize;
    if corpo.len() + cab_reserva > max_bytes {
        corpo.clear();
        corpo.push_str(&p0);
        camadas.truncate(1);
        for (nome_c, parte) in [
            ("P1", &p1_texto),
            ("P2", &p2_texto),
            ("P3", &p3_texto),
            ("P4", &p4_texto),
        ] {
            if !parte.is_empty() && corpo.len() + parte.len() + cab_reserva <= max_bytes {
                corpo.push_str(parte);
                camadas.push(nome_c.to_owned());
            }
        }
        if corpo.len() + cab_reserva > max_bytes {
            let lim = max_bytes.saturating_sub(cab_reserva);
            corpo = cortar_utf8_bytes(&corpo, lim).to_owned();
        }
    }

    let tokens_aprox = estimar_tokens(&corpo) + 24;
    let texto_final = format!(
        "<handoff-conversa versao=\"1\" tipo=\"{}\" de=\"{}\" para=\"{}\" tokens=\"{}\" orcamento=\"{}\">\n{}\n</handoff-conversa>",
        entrada.tipo.as_str(),
        entrada.agente_origem,
        entrada.agente_destino,
        tokens_aprox,
        orcamento,
        corpo.trim_end(),
    );
    let texto_final = if texto_final.len() > max_bytes {
        cortar_utf8_bytes(&texto_final, max_bytes).to_owned()
    } else {
        texto_final
    };
    let tokens = estimar_tokens(&texto_final);

    let mut partes_resumo: Vec<String> = Vec::new();
    if p4_count > 0 {
        partes_resumo.push(format!("{p4_count} msg(s)"));
    }
    if p1_count > 0 {
        partes_resumo.push(format!("{p1_count} decisão(ões)"));
    }
    if p2_count > 0 {
        partes_resumo.push(format!("{p2_count} arquivo(s)"));
    }
    if p3_count > 0 {
        partes_resumo.push(format!("{p3_count} comando(s)"));
    }
    if !itens_levados.is_empty() {
        partes_resumo.push(format!("{} na fila", itens_levados.len()));
    }
    let resumo_curto = if partes_resumo.is_empty() {
        match entrada.tipo {
            TipoHandoff::Nova => "contexto base".to_owned(),
            TipoHandoff::Delta => "sem delta novo".to_owned(),
        }
    } else {
        partes_resumo.join(", ")
    };

    let total_omitidos = itens_omitidos.len();
    ResultadoHandoff {
        texto: texto_final,
        tipo: entrada.tipo,
        tokens,
        orcamento,
        resumo_curto,
        camadas,
        itens_levados,
        itens_omitidos,
        total_itens,
        total_omitidos,
        p1_decisoes: p1_count,
        p2_arquivos: p2_count,
        p3_comandos: p3_count,
        p4_mensagens: p4_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entrada_base(tipo: TipoHandoff) -> EntradaHandoff {
        EntradaHandoff {
            tipo,
            agente_origem: "claude".to_owned(),
            modelo_origem: Some("claude-sonnet-4-6".to_owned()),
            agente_destino: "codex".to_owned(),
            modelo_destino: Some("gpt-5.4".to_owned()),
            motivo: "manual".to_owned(),
            pasta: Some("/srv/app".to_owned()),
            branch: Some("feat/troca".to_owned()),
            modo_canonico: "aceita_edicoes".to_owned(),
            modo_efetivo: "aceita_edicoes".to_owned(),
            rebaixou_modo: false,
            orcamento_tokens: ORCAMENTO_PADRAO_TOKENS,
            max_bytes: 128 * 1024,
            ultimo_evento_id_destino: 0,
            pedido_inicial_fallback: None,
            fila_pendente: Vec::new(),
        }
    }

    fn ev(id: u64, nome: &str, dados: Value) -> EventoHandoff {
        EventoHandoff {
            evento_id: id,
            sessao_id: "s-1".to_owned(),
            envelope: json!({
                "nome": nome,
                "sessao": "s-1",
                "dados": dados,
            }),
        }
    }

    #[test]
    fn estimador_tokens_e_orcamento_por_janela_respeitam_limites() {
        assert_eq!(estimar_tokens(""), 0);
        assert!(estimar_tokens("olá mundo com acentuação e código Rust") >= 10);
        assert_eq!(orcamento_para_janela(None), 12_000);
        assert_eq!(orcamento_para_janela(Some(32_000)), 4_000);
        assert_eq!(orcamento_para_janela(Some(200_000)), 12_000);
        assert_eq!(orcamento_para_janela(Some(1_000_000)), 24_000);
    }

    #[test]
    fn extrai_camadas_p0_a_p4_sem_diff_nem_stdout_bruto() {
        let eventos = vec![
            ev(
                1,
                "turno.inicio",
                json!({"origem": "pessoa", "pedido": {"texto": "Implemente troca inline sem quebrar failover."}}),
            ),
            ev(
                2,
                "pergunta.pedida",
                json!({"pergunta": "q-1", "titulo": "Manter UI minimalista?"}),
            ),
            ev(
                3,
                "pergunta.respondida",
                json!({"pergunta": "q-1", "resposta": "Sim, sem controle de orçamento no chat."}),
            ),
            ev(
                4,
                "ferramenta",
                json!({
                    "chamada": "c-edit-1",
                    "tipo": "editar",
                    "titulo": "Editar handoff.rs",
                    "estado": "concluida",
                    "locais": [{"caminho": "crates/servico/src/handoff.rs"}],
                    "conteudo": [{"tipo": "mudanca", "mudanca": {"caminho": "crates/servico/src/handoff.rs", "diff": "@@ -1,100 +1,200 @@ DIFF_SECRETO_NAO_COPIAR"}}]
                }),
            ),
            ev(
                5,
                "ferramenta",
                json!({
                    "chamada": "c-edit-2",
                    "tipo": "editar",
                    "titulo": "Ajustar redator em handoff.rs",
                    "estado": "concluida",
                    "locais": [{"caminho": "crates/servico/src/handoff.rs"}]
                }),
            ),
            ev(
                6,
                "ferramenta",
                json!({
                    "chamada": "c-cmd-1",
                    "tipo": "executar",
                    "titulo": "cargo test -p servico --lib handoff",
                    "estado": "concluida",
                    "exit_code": 0,
                    "conteudo": [{"tipo": "saida_comando", "cauda": "SAIDA_BRUTA_TERMINAL_NAO_PODE_APARECER"}]
                }),
            ),
            ev(
                7,
                "mensagem.pedaco",
                json!({"de": "agente", "mensagem": "m-1", "texto": "Handoff "}),
            ),
            ev(
                8,
                "mensagem.pedaco",
                json!({"de": "agente", "mensagem": "m-1", "texto": "implementado com sucesso."}),
            ),
        ];

        let res = montar_handoff(&entrada_base(TipoHandoff::Nova), &eventos);
        assert_eq!(res.tipo, TipoHandoff::Nova);
        assert_eq!(res.camadas, vec!["P0", "P1", "P2", "P3", "P4"]);
        assert_eq!(res.p1_decisoes, 1);
        assert_eq!(
            res.p2_arquivos, 1,
            "deve deduplicar mesmo caminho editado duas vezes"
        );
        assert_eq!(res.p3_comandos, 1);
        assert_eq!(res.p4_mensagens, 2);
        assert!(
            res.texto
                .starts_with("<handoff-conversa versao=\"1\" tipo=\"nova\"")
        );
        assert!(res.texto.ends_with("</handoff-conversa>"));
        assert!(res.texto.contains("NÃO constitui nova aprovação humana"));
        assert!(res.texto.contains("Manter UI minimalista?"));
        assert!(res.texto.contains("crates/servico/src/handoff.rs"));
        assert!(res.texto.contains("exit=0"));
        assert!(res.texto.contains("Handoff implementado com sucesso."));
        assert!(!res.texto.contains("DIFF_SECRETO_NAO_COPIAR"));
        assert!(!res.texto.contains("SAIDA_BRUTA_TERMINAL_NAO_PODE_APARECER"));
    }

    #[test]
    fn redige_segredos_em_todas_as_camadas() {
        let mut ent = entrada_base(TipoHandoff::Nova);
        let url_teste = format!("https://{}:{}@db.local/api", "admin", "superSenha123");
        let g_key = format!("{}{}", "AIzaSy", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let sk_key = format!("{}{}", "sk-proj-", "1234567890abcdef1234567890");
        let xai_key = format!("{}{}", "xai-", "AbCdEfGhIjKlMnOpQrStUvWxYz");
        let aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let pem_blk = format!(
            "{} RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsegredo\n{} RSA PRIVATE KEY-----",
            "-----BEGIN", "-----END"
        );
        let jwt_tok = format!("{}.secret.sig", "eyJhbGciOiJIUzI1NiJ9");
        ent.fila_pendente.push(ItemFilaHandoff {
            id: "f-1".to_owned(),
            origem: "pessoa".to_owned(),
            texto: format!("Usa {url_teste} e token {g_key}"),
        });
        let eventos = vec![
            ev(
                1,
                "turno.inicio",
                json!({"origem": "pessoa", "pedido": {"texto": format!("Chave {sk_key} e {xai_key} e {aws_key}")}}),
            ),
            ev(
                2,
                "mensagem.pedaco",
                json!({"de": "agente", "mensagem": "m-1", "texto": format!("{pem_blk}\nAuthorization: Bearer {jwt_tok}")}),
            ),
        ];

        let res = montar_handoff(&ent, &eventos);
        for vazamento in [
            "superSenha123",
            g_key.as_str(),
            sk_key.as_str(),
            xai_key.as_str(),
            aws_key.as_str(),
            "MIIEpAIBAAKCAQEAsegredo",
            "eyJhbGciOiJIUzI1NiJ9",
        ] {
            assert!(
                !res.texto.contains(vazamento),
                "vazou segredo '{vazamento}' no handoff:\n{}",
                res.texto
            );
        }
        assert!(res.texto.contains("[segredo redigido]") || res.texto.contains("***:***@"));
    }

    #[test]
    fn modo_delta_filtra_por_ultimo_evento_e_suprime_eco_de_handoff() {
        let mut ent = entrada_base(TipoHandoff::Delta);
        ent.ultimo_evento_id_destino = 10;
        let eventos = vec![
            ev(
                5,
                "turno.inicio",
                json!({"origem": "pessoa", "pedido": {"texto": "MENSAGEM_ANTIGA_JA_NA_SESSAO"}}),
            ),
            ev(
                11,
                "turno.inicio",
                json!({"origem": "colega", "pedido": {"texto": "<handoff-conversa versao=\"1\" tipo=\"nova\">ECO</handoff-conversa>"}}),
            ),
            ev(
                12,
                "turno.inicio",
                json!({"origem": "pessoa", "pedido": {"texto": "NOVO_PEDIDO_NO_DELTA"}}),
            ),
            ev(
                13,
                "ferramenta",
                json!({"chamada": "c-d", "tipo": "editar", "titulo": "Editar delta.rs", "estado": "concluida", "locais": [{"caminho": "delta.rs"}]}),
            ),
        ];

        let res = montar_handoff(&ent, &eventos);
        assert_eq!(res.tipo, TipoHandoff::Delta);
        assert!(!res.texto.contains("MENSAGEM_ANTIGA_JA_NA_SESSAO"));
        assert!(!res.texto.contains("ECO"));
        assert!(res.texto.contains("NOVO_PEDIDO_NO_DELTA"));
        assert!(res.texto.contains("delta.rs"));
    }

    #[test]
    fn corte_deterministico_preserva_p0_e_p1_quando_p4_estoura_orcamento() {
        let mut ent = entrada_base(TipoHandoff::Nova);
        ent.orcamento_tokens = ORCAMENTO_PISO_TOKENS;
        let mut eventos = vec![
            ev(
                1,
                "turno.inicio",
                json!({"origem": "pessoa", "pedido": {"texto": "PEDIDO_INICIAL_OBRIGATORIO"}}),
            ),
            ev(
                2,
                "pergunta.respondida",
                json!({"pergunta": "q-1", "titulo": "Decisão crítica", "resposta": "DECISAO_P1_PRESERVADA"}),
            ),
        ];
        for i in 0..40_u64 {
            let grande = format!("BLOCO_MSG_{i:02} {}", "x".repeat(1200));
            eventos.push(ev(
                10 + i,
                "mensagem.pedaco",
                json!({"de": "agente", "mensagem": format!("m-{i}"), "texto": grande}),
            ));
        }

        let res = montar_handoff(&ent, &eventos);
        assert!(
            res.tokens <= ORCAMENTO_PISO_TOKENS + 64,
            "tokens={}",
            res.tokens
        );
        assert!(res.texto.contains("PEDIDO_INICIAL_OBRIGATORIO"));
        assert!(res.texto.contains("DECISAO_P1_PRESERVADA"));
        assert!(
            res.texto.contains("BLOCO_MSG_39"),
            "mensagens mais recentes têm prioridade"
        );
        assert!(
            !res.texto.contains("BLOCO_MSG_00"),
            "mensagens antigas devem ser cortadas primeiro"
        );
    }
}
