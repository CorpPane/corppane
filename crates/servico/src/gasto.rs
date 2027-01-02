#![forbid(unsafe_code)]
//! Contabilização de tokens e custo em dólar (US$) por sessão/pedido e por tarefa.
//!
//! Fontes de dado e garantias:
//! - Incrementa em O(1) dentro de `servico_sessoes.dados_json["gasto_estado"]` na mesma
//!   transação atômica de `projecao::aplicar` (deduplicada por `no.ultimo_seq`, sem contagem dupla);
//! - Respeita tanto o custo exato informado pelo agente em `uso.custo` (cumulativo no processo
//!   do adaptador, tratando reinício/reset de contador) quanto a estimativa transparente via
//!   tabela de preços (`nucleo_equipe::benchmarks::catalogo_modelos_curado` + `benchmarks` em
//!   `nucleo.db`) quando o agente informa apenas tokens;
//! - Detecta automaticamente a convenção de cache do provedor (Anthropic: `entrada` sem cache;
//!   OpenAI/Google: `entrada` inclui `cache_lida`) para não cobrar cache duas vezes;
//! - Nunca inventa US$ 0,00 para modelo sem preço conhecido: marca `origem_custo` explicitamente
//!   (`informado`, `estimado`, `misto`, `parcial`, `indisponivel`, `vazio`);
//! - Agregação de árvore multi-agente (`servico_sessoes_filhas`) e vínculo de tarefas aplicam
//!   isolamento estrito `S-22`/`S-23`/`C-B2` (dono + nó autorizado + área autorizada).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use nucleo_arquivos_eventos::tarefas::{ListaTarefas, Tarefa, id_tarefa_valido};
use nucleo_equipe::benchmarks::{catalogo_modelos_curado, normalizar_id_modelo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::Publico;
use crate::Srv;
use crate::banco::SESSOES;
use crate::canal::No;
use crate::equipe::{MAX_ANCESTRAIS, MAX_PROFUNDIDADE};
use crate::sessoes_lote::FonteSessoes;

pub const VERSAO_GASTO_ESTADO: u8 = 1;
pub const CAMPO_GASTO_ESTADO: &str = "gasto_estado";
pub const MAX_MODELOS_SESSAO: usize = 32;
pub const MAX_TAREFAS_SESSAO: usize = 32;
pub const MAX_TURNOS_RECENTES: usize = 120;
const MAX_USD_POR_EVENTO: f64 = 1_000_000.0;
const MICROS_POR_USD: f64 = 1_000_000.0;

/// Preço por 1 milhão de tokens em dólares (US$), mais fatores de cache.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PrecoModelo {
    pub entrada_por_1m: f64,
    pub saida_por_1m: f64,
    pub mult_cache_lida: f64,
    pub mult_cache_gravada: f64,
}

/// Tabela de preços por modelo em memória, montada do catálogo curado e da tabela `benchmarks`.
#[derive(Debug, Clone, Default)]
pub struct TabelaPrecos {
    exatos: HashMap<String, PrecoModelo>,
    por_harness_modelo: HashMap<(String, String), PrecoModelo>,
}

impl TabelaPrecos {
    /// Carrega o catálogo curado embutido (sem acesso a banco).
    pub fn curada() -> Self {
        let mut t = Self::default();
        for it in catalogo_modelos_curado() {
            if let (Some(pi), Some(po)) = (it.preco_in, it.preco_out) {
                t.inserir(&it.harness, &it.modelo, pi, po);
            }
        }
        // Aliases conhecidos de versões publicadas da família Claude/Gemini/Grok.
        for (h, m, pi, po) in [
            ("claude", "claude-fable-5-2", 8.0, 40.0),
            ("claude", "claude-opus-5-6", 4.0, 20.0),
            ("claude", "claude-sonnet-5-6", 2.0, 10.0),
            ("claude", "claude-opus-5-5", 4.0, 20.0),
            ("claude", "claude-sonnet-5-5", 2.0, 10.0),
            ("claude", "claude-haiku-5-5", 0.10, 0.50),
            ("claude", "claude-opus-4-6", 5.0, 25.0),
            ("claude", "claude-opus-4-5", 5.0, 25.0),
            ("claude", "claude-opus-4-1", 15.0, 75.0),
            ("claude", "claude-opus-4", 15.0, 75.0),
            ("claude", "claude-sonnet-4-6", 3.0, 15.0),
            ("claude", "claude-sonnet-4-5", 3.0, 15.0),
            ("claude", "claude-sonnet-4", 3.0, 15.0),
            ("claude", "claude-3-7-sonnet", 3.0, 15.0),
            ("claude", "claude-3-5-sonnet", 3.0, 15.0),
            ("claude", "claude-haiku-4-5", 1.0, 5.0),
            ("claude", "claude-3-5-haiku", 0.80, 4.0),
            ("antigravity", "gemini-4-carbon", 4.0, 20.0),
            ("antigravity", "gemini-4-neon", 3.0, 15.0),
            ("antigravity", "gemini-4-hydrogen", 1.5, 7.5),
            ("antigravity", "gemini-3.5-flash-lite", 0.30, 2.50),
            ("antigravity", "gemini-flash-lite-latest", 0.30, 2.50),
            ("antigravity", "gemini-2.5-pro", 1.25, 10.0),
            ("antigravity", "gemini-2.5-flash", 0.15, 0.60),
            ("gemini", "gemini-4-carbon", 4.0, 20.0),
            ("gemini", "gemini-4-neon", 3.0, 15.0),
            ("gemini", "gemini-4-hydrogen", 1.5, 7.5),
            ("gemini", "gemini-3.5-flash-lite", 0.30, 2.50),
            ("gemini", "gemini-flash-lite-latest", 0.30, 2.50),
            ("gemini", "gemini-2.5-pro", 1.25, 10.0),
            ("gemini", "gemini-2.5-flash", 0.15, 0.60),
            ("opencode", "gemini-4-carbon", 4.0, 20.0),
            ("opencode", "gemini-4-neon", 3.0, 15.0),
            ("opencode", "gemini-4-hydrogen", 1.5, 7.5),
            ("opencode", "gemini-3.5-flash-lite", 0.30, 2.50),
            ("opencode", "gemini-flash-lite-latest", 0.30, 2.50),
            ("grok", "grok-4", 3.0, 15.0),
        ] {
            t.inserir_se_ausente(h, m, pi, po);
        }
        t
    }

    /// Carrega o catálogo curado e sobrescreve/complementa com os preços vivos da tabela `benchmarks`.
    pub async fn carregar_do_banco(pool: &SqlitePool) -> Self {
        let mut t = Self::curada();
        let rows = match sqlx::query("SELECT ranking FROM benchmarks")
            .fetch_all(pool)
            .await
        {
            Ok(r) => r,
            Err(_) => return t,
        };
        for r in rows {
            let Ok(rk_str) = r.try_get::<String, _>("ranking") else {
                continue;
            };
            let Ok(lista) = serde_json::from_str::<Vec<Value>>(&rk_str) else {
                continue;
            };
            for ent in lista {
                let Some(modelo) = ent.get("modelo").and_then(Value::as_str) else {
                    continue;
                };
                let harness = ent
                    .get("harness")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let pi = ent
                    .get("precoIn")
                    .or_else(|| ent.get("preco_in"))
                    .and_then(Value::as_f64);
                let po = ent
                    .get("precoOut")
                    .or_else(|| ent.get("preco_out"))
                    .and_then(Value::as_f64);
                if let (Some(pi), Some(po)) = (pi, po) {
                    t.inserir(harness, modelo, pi, po);
                }
            }
        }
        t
    }

    fn inserir(&mut self, harness: &str, modelo: &str, pi: f64, po: f64) {
        if !pi.is_finite() || !po.is_finite() || pi < 0.0 || po < 0.0 {
            return;
        }
        let h = harness.trim().to_ascii_lowercase();
        let m = chave_modelo(modelo);
        if m.is_empty() {
            return;
        }
        let (ml, mg) = fatores_cache(&h, &m);
        let p = PrecoModelo {
            entrada_por_1m: pi,
            saida_por_1m: po,
            mult_cache_lida: ml,
            mult_cache_gravada: mg,
        };
        self.exatos.insert(m.clone(), p);
        if !h.is_empty() {
            self.por_harness_modelo.insert((h, m), p);
        }
    }

    fn inserir_se_ausente(&mut self, harness: &str, modelo: &str, pi: f64, po: f64) {
        let h = harness.trim().to_ascii_lowercase();
        let m = chave_modelo(modelo);
        if m.is_empty() || !pi.is_finite() || !po.is_finite() || pi < 0.0 || po < 0.0 {
            return;
        }
        let (ml, mg) = fatores_cache(&h, &m);
        let p = PrecoModelo {
            entrada_por_1m: pi,
            saida_por_1m: po,
            mult_cache_lida: ml,
            mult_cache_gravada: mg,
        };
        self.exatos.entry(m.clone()).or_insert(p);
        if !h.is_empty() {
            self.por_harness_modelo.entry((h, m)).or_insert(p);
        }
    }

    /// Resolve preço por 1M de tokens para `(agente, modelo)`.
    /// Devolve `None` quando o modelo não tem preço cadastrado (nunca inventa `0`).
    pub fn resolver(&self, agente: &str, modelo: &str) -> Option<PrecoModelo> {
        let h = agente.trim().to_ascii_lowercase();
        let bruto = normalizar_id_modelo(Some(modelo));
        let m = chave_modelo(&bruto);
        if m.is_empty() {
            return None;
        }
        // Modelos gratuitos explícitos (ex.: opencode/*-free).
        if m.ends_with("-free") || m.ends_with("/free") || m == "free" {
            return Some(PrecoModelo {
                entrada_por_1m: 0.0,
                saida_por_1m: 0.0,
                mult_cache_lida: 0.0,
                mult_cache_gravada: 0.0,
            });
        }

        // 1) Correspondência exata por (harness, modelo) e por modelo.
        if let Some(p) = self.por_harness_modelo.get(&(h.clone(), m.clone())) {
            return Some(*p);
        }
        if let Some(p) = self.exatos.get(&m) {
            return Some(*p);
        }

        // 2) Tira prefixo de provedor (`anthropic/`, `google/`, `openai/`, `xai/`, `opencode/`)
        //    e sufixo de data (`-20250514`, `-20261101`, `@20260101`).
        let sem_prov = m
            .rsplit_once('/')
            .map(|(_, resto)| resto)
            .unwrap_or(m.as_str());
        let sem_data = remover_sufixo_data(sem_prov);
        for cand in [sem_prov, sem_data] {
            if cand.is_empty() {
                continue;
            }
            if let Some(p) = self
                .por_harness_modelo
                .get(&(h.clone(), cand.to_owned()))
                .or_else(|| self.exatos.get(cand))
            {
                return Some(*p);
            }
        }

        // 3) Casamento por família explícita (ex.: `claude-opus-5-6-20261221` -> `claude-opus-5-6`).
        for (prefixo, alias) in [
            ("claude-fable", "fable"),
            ("claude-opus-5-6", "claude-opus-5-6"),
            ("claude-sonnet-5-6", "claude-sonnet-5-6"),
            ("claude-opus-5", "opus"),
            ("claude-sonnet-5", "sonnet"),
            ("claude-haiku-5", "haiku"),
            ("claude-opus-4-6", "claude-opus-4-6"),
            ("claude-opus-4-5", "claude-opus-4-5"),
            ("claude-opus-4", "claude-opus-4"),
            ("claude-sonnet-4-6", "claude-sonnet-4-6"),
            ("claude-sonnet-4-5", "claude-sonnet-4-5"),
            ("claude-sonnet-4", "claude-sonnet-4"),
            ("claude-haiku-4-5", "claude-haiku-4-5"),
            ("gemini-4-carbon", "gemini-4-carbon"),
            ("gemini-4-neon", "gemini-4-neon"),
            ("gemini-4-hydrogen", "gemini-4-hydrogen"),
            ("gemini-3.8-flash", "gemini-3.8-flash"),
            ("gemini-3-8-flash", "gemini-3.8-flash"),
            ("gemini-3.5-flash-lite", "gemini-3.5-flash-lite"),
            ("gemini-flash-lite-latest", "gemini-flash-lite-latest"),
            ("gemini-2.5-pro", "gemini-2.5-pro"),
            ("gemini-2.5-flash", "gemini-2.5-flash"),
            ("grok-4.7-build-fast", "grok-4.7-build-fast"),
            ("grok-4.7-fast", "grok-4.7-build-fast"),
            ("grok-4.7", "grok-4.7"),
        ] {
            if sem_data.starts_with(prefixo)
                && let Some(p) = self.exatos.get(alias)
            {
                return Some(*p);
            }
        }
        None
    }
}

fn chave_modelo(m: &str) -> String {
    m.trim().to_ascii_lowercase()
}

fn remover_sufixo_data(s: &str) -> &str {
    let base = s.split('@').next().unwrap_or(s);
    if let Some((esq, dir)) = base.rsplit_once('-')
        && dir.len() == 8
        && dir.bytes().all(|b| b.is_ascii_digit())
        && !esq.is_empty()
    {
        return esq;
    }
    base
}

fn fatores_cache(harness: &str, modelo: &str) -> (f64, f64) {
    if modelo.contains("claude") && (modelo.contains("5-6") || modelo.contains("5.6")) {
        (0.05, 1.25)
    } else if harness == "claude"
        || modelo.contains("claude")
        || matches!(modelo, "fable" | "opus" | "sonnet" | "haiku")
    {
        (0.10, 1.25)
    } else if harness == "grok" || modelo.contains("grok") {
        (0.25, 1.0)
    } else {
        (0.10, 1.0)
    }
}

/// Tokens normalizados de um turno (sem contagem dupla entre `entrada` e cache).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokensTurnoNormalizados {
    pub entrada: u64,
    pub saida: u64,
    pub cache_lida: u64,
    pub cache_gravada: u64,
    pub total: u64,
}

/// Normaliza os campos de tokens do evento `turno.fim` (ou fallback `dados.uso`).
/// Detecta automaticamente se `entrada` já incluía `cache_lida`/`cache_gravada` (estilo OpenAI/Gemini)
/// ou se `entrada` é apenas a entrada fora do cache (estilo Anthropic/Claude ACP).
pub fn normalizar_tokens_turno(obj: &Value) -> Option<TokensTurnoNormalizados> {
    if !obj.is_object() {
        return None;
    }
    let ent_opt = ler_u64(obj, &["entrada", "inputTokens", "input_tokens"]);
    let sai_opt = ler_u64(obj, &["saida", "outputTokens", "output_tokens"]);
    let tot_opt = ler_u64(obj, &["total", "totalTokens", "total_tokens"]);
    let cl = ler_u64(
        obj,
        &["cache_lida", "cachedReadTokens", "cache_read_input_tokens"],
    )
    .unwrap_or(0);
    let cg = ler_u64(
        obj,
        &[
            "cache_gravada",
            "cachedWriteTokens",
            "cache_creation_input_tokens",
        ],
    )
    .unwrap_or(0);

    if ent_opt.is_none() && sai_opt.is_none() && tot_opt.is_none() && cl == 0 && cg == 0 {
        return None;
    }
    let ent_bruta = ent_opt.unwrap_or(0);
    let sai = sai_opt.unwrap_or(0);
    let soma_cache = cl.saturating_add(cg);

    // Se `total == entrada + saida` com cache > 0 e `entrada >= cache`, `entrada` já embute o cache.
    let (entrada, total) = match tot_opt {
        Some(tot)
            if soma_cache > 0
                && ent_bruta >= soma_cache
                && tot == ent_bruta.saturating_add(sai) =>
        {
            (ent_bruta.saturating_sub(soma_cache), tot)
        }
        Some(tot) => {
            let soma_tudo = ent_bruta.saturating_add(sai).saturating_add(soma_cache);
            (ent_bruta, tot.max(soma_tudo))
        }
        None => (
            ent_bruta,
            ent_bruta.saturating_add(sai).saturating_add(soma_cache),
        ),
    };

    Some(TokensTurnoNormalizados {
        entrada,
        saida: sai,
        cache_lida: cl,
        cache_gravada: cg,
        total,
    })
}

fn ler_u64(obj: &Value, chaves: &[&str]) -> Option<u64> {
    for k in chaves {
        if let Some(v) = obj.get(*k) {
            if let Some(u) = v.as_u64() {
                return Some(u);
            }
            if let Some(i) = v.as_i64()
                && i >= 0
            {
                return Some(i as u64);
            }
        }
    }
    None
}

/// Estima custo em microdólares (1 US$ = 1_000_000 micros) a partir de tokens normalizados e preço.
pub fn estimar_micros(tk: TokensTurnoNormalizados, preco: PrecoModelo) -> u64 {
    let usd = (tk.entrada as f64 * preco.entrada_por_1m
        + tk.cache_lida as f64 * preco.entrada_por_1m * preco.mult_cache_lida
        + tk.cache_gravada as f64 * preco.entrada_por_1m * preco.mult_cache_gravada
        + tk.saida as f64 * preco.saida_por_1m)
        / 1_000_000.0;
    usd_para_micros(usd)
}

pub fn usd_para_micros(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    let limitado = usd.min(MAX_USD_POR_EVENTO);
    (limitado * MICROS_POR_USD).round() as u64
}

pub fn micros_para_usd(micros: u64) -> f64 {
    (micros as f64) / MICROS_POR_USD
}

pub(crate) fn ler_custo_usd_micros(custo: &Value) -> Option<u64> {
    if !custo.is_object() {
        return None;
    }
    let moeda = custo
        .get("moeda")
        .or_else(|| custo.get("currency"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !moeda.is_empty() && !moeda.eq_ignore_ascii_case("USD") {
        return None;
    }
    let val = custo
        .get("valor")
        .or_else(|| custo.get("amount"))
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        })?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(usd_para_micros(val))
}

/// Extrai um `tarefa_id` canônico de um texto de pedido (ex.: ``Toca a tarefa `foo-20261203` ``).
pub fn extrair_tarefa_id_de_texto(texto: &str) -> Option<String> {
    let bytes = texto.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    // 1) Padrão canônico de `tarefas::texto_fazer`: "Toca a tarefa `<id>`"
    for marcador in [
        "Toca a tarefa `",
        "toca a tarefa `",
        "tarefa `",
        "tarefa_id: ",
        "tarefa_id:",
        "tarefa:",
    ] {
        if let Some(pos) = texto.find(marcador) {
            let resto = &texto[pos + marcador.len()..];
            let cand: String = resto
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect();
            if id_tarefa_valido(&cand) {
                return Some(cand);
            }
        }
    }
    // 2) "Toca a tarefa <id>" sem crase
    for marcador in ["Toca a tarefa ", "toca a tarefa "] {
        if let Some(pos) = texto.find(marcador) {
            let resto = texto[pos + marcador.len()..].trim_start();
            let cand: String = resto
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect();
            if id_tarefa_valido(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Extrai `pedido #<id>` de uma nota de histórico de tarefa.
fn extrair_itens_ids_de_nota(nota: &str) -> Vec<i64> {
    let mut saida = Vec::new();
    let lower = nota.to_ascii_lowercase();
    let mut resto = lower.as_str();
    while let Some(pos) = resto.find("pedido #") {
        let depois = &resto[pos + "pedido #".len()..];
        let digitos: String = depois.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(id) = digitos.parse::<i64>()
            && id > 0
            && !saida.contains(&id)
        {
            saida.push(id);
        }
        resto = depois;
    }
    saida
}

/// Extrai um `conversa_id` numérico de um `owner` no formato `orquestrador-1407`, `orq-1407`, `conversa-1407` ou `orquestrador:.
fn extrair_conversa_id_de_owner(owner: &str) -> Option<i64> {
    let s = owner.trim().to_ascii_lowercase();
    for pref in [
        "orquestrador:#",
        "orquestrador-",
        "orq-",
        "conversa-",
        "conv-",
    ] {
        if let Some(resto) = s.strip_prefix(pref) {
            let digitos: String = resto.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digitos.parse::<i64>()
                && id > 0
            {
                return Some(id);
            }
        }
    }
    None
}

// ------------------------------------------------------------ estruturas persistidas e projetadas

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcumuladorParcial {
    #[serde(default)]
    pub turnos: u64,
    #[serde(default)]
    pub tokens_entrada: u64,
    #[serde(default)]
    pub tokens_saida: u64,
    #[serde(default)]
    pub tokens_cache_lida: u64,
    #[serde(default)]
    pub tokens_cache_gravada: u64,
    #[serde(default)]
    pub tokens_total: u64,
    #[serde(default)]
    pub custo_informado_micros: u64,
    #[serde(default)]
    pub custo_estimado_micros: u64,
    #[serde(default)]
    pub turnos_informados: u64,
    #[serde(default)]
    pub turnos_estimados: u64,
    #[serde(default)]
    pub turnos_sem_preco: u64,
}

impl AcumuladorParcial {
    pub fn custo_total_micros(&self) -> u64 {
        self.custo_informado_micros
            .saturating_add(self.custo_estimado_micros)
    }

    pub fn origem_custo(&self) -> &'static str {
        let tem_inf = self.turnos_informados > 0 || self.custo_informado_micros > 0;
        let tem_est = self.turnos_estimados > 0 || self.custo_estimado_micros > 0;
        let tem_sem = self.turnos_sem_preco > 0;
        match (tem_inf, tem_est, tem_sem) {
            (false, false, false) => "vazio",
            (false, false, true) => "indisponivel",
            (true, false, false) => "informado",
            (false, true, false) => "estimado",
            (true, true, false) => "misto",
            (_, _, true) => "parcial",
        }
    }

    pub fn somar(&mut self, outro: &Self) {
        self.turnos = self.turnos.saturating_add(outro.turnos);
        self.tokens_entrada = self.tokens_entrada.saturating_add(outro.tokens_entrada);
        self.tokens_saida = self.tokens_saida.saturating_add(outro.tokens_saida);
        self.tokens_cache_lida = self
            .tokens_cache_lida
            .saturating_add(outro.tokens_cache_lida);
        self.tokens_cache_gravada = self
            .tokens_cache_gravada
            .saturating_add(outro.tokens_cache_gravada);
        self.tokens_total = self.tokens_total.saturating_add(outro.tokens_total);
        self.custo_informado_micros = self
            .custo_informado_micros
            .saturating_add(outro.custo_informado_micros);
        self.custo_estimado_micros = self
            .custo_estimado_micros
            .saturating_add(outro.custo_estimado_micros);
        self.turnos_informados = self
            .turnos_informados
            .saturating_add(outro.turnos_informados);
        self.turnos_estimados = self.turnos_estimados.saturating_add(outro.turnos_estimados);
        self.turnos_sem_preco = self.turnos_sem_preco.saturating_add(outro.turnos_sem_preco);
    }

    pub fn tem_dados(&self) -> bool {
        self.turnos > 0 || self.tokens_total > 0 || self.custo_total_micros() > 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcumuladorModelo {
    #[serde(default)]
    pub agente: String,
    #[serde(flatten)]
    pub acum: AcumuladorParcial,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistroTurnoGasto {
    pub turno: String,
    #[serde(default)]
    pub modelo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tarefa_id: String,
    #[serde(default)]
    pub tokens_entrada: u64,
    #[serde(default)]
    pub tokens_saida: u64,
    #[serde(default)]
    pub tokens_cache_lida: u64,
    #[serde(default)]
    pub tokens_cache_gravada: u64,
    #[serde(default)]
    pub tokens_total: u64,
    #[serde(default)]
    pub custo_micros: u64,
    #[serde(default)]
    pub origem_custo: String,
    /// Unix (s) do `turno.fim`; `0` nos turnos gravados antes do (calibração semanal 20x).
    #[serde(default, skip_serializing_if = "fim_em_vazio")]
    pub fim_em: i64,
}

fn fim_em_vazio(v: &i64) -> bool {
    *v == 0
}

/// Estado incremental persistido em `servico_sessoes.dados_json["gasto_estado"]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EstadoGastoSessao {
    #[serde(default)]
    pub versao: u8,
    #[serde(flatten)]
    pub acum: AcumuladorParcial,
    #[serde(default)]
    pub ultimo_custo_raw_micros: u64,
    #[serde(default)]
    pub custo_inicio_turno_micros: u64,
    #[serde(default)]
    pub modelo_turno_atual: String,
    #[serde(default)]
    pub tarefa_ativa: String,
    #[serde(default)]
    pub tarefas_tocadas: Vec<String>,
    #[serde(default)]
    pub por_modelo: BTreeMap<String, AcumuladorModelo>,
    #[serde(default)]
    pub por_tarefa: BTreeMap<String, AcumuladorParcial>,
    #[serde(default)]
    pub turnos_recentes: Vec<RegistroTurnoGasto>,
}

/// Resumo público de tokens e dólar (para sessão própria, total do pedido ou tarefa).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoNumeros {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessoes: Option<usize>,
    pub turnos: u64,
    pub tokens_entrada: u64,
    pub tokens_saida: u64,
    pub tokens_cache_lida: u64,
    pub tokens_cache_gravada: u64,
    pub tokens_total: u64,
    pub custo_micros: u64,
    pub custo_usd: f64,
    pub custo_informado_micros: u64,
    pub custo_estimado_micros: u64,
    pub origem_custo: &'static str,
    pub moeda: &'static str,
}

impl GastoNumeros {
    pub fn de_acumulador(a: &AcumuladorParcial, sessoes: Option<usize>) -> Self {
        let total_micros = a.custo_total_micros();
        Self {
            sessoes,
            turnos: a.turnos,
            tokens_entrada: a.tokens_entrada,
            tokens_saida: a.tokens_saida,
            tokens_cache_lida: a.tokens_cache_lida,
            tokens_cache_gravada: a.tokens_cache_gravada,
            tokens_total: a.tokens_total,
            custo_micros: total_micros,
            custo_usd: micros_para_usd(total_micros),
            custo_informado_micros: a.custo_informado_micros,
            custo_estimado_micros: a.custo_estimado_micros,
            origem_custo: a.origem_custo(),
            moeda: "USD",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoPorModelo {
    pub modelo: String,
    pub agente: String,
    pub turnos: u64,
    pub tokens_entrada: u64,
    pub tokens_saida: u64,
    pub tokens_cache_lida: u64,
    pub tokens_cache_gravada: u64,
    pub tokens_total: u64,
    pub custo_micros: u64,
    pub custo_usd: f64,
    pub origem_custo: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoSessaoItem {
    pub sessao: String,
    pub titulo: String,
    pub agente: String,
    pub modelo: String,
    pub papel: String,
    pub turnos: u64,
    pub tokens_total: u64,
    pub custo_micros: u64,
    pub custo_usd: f64,
    pub origem_custo: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoTurnoItem {
    pub tokens_entrada: u64,
    pub tokens_saida: u64,
    pub tokens_cache_lida: u64,
    pub tokens_cache_gravada: u64,
    pub tokens_total: u64,
    pub custo_micros: u64,
    pub custo_usd: f64,
    pub origem_custo: String,
    pub modelo: String,
    /// `%` do semanal de uma conta Claude Max 20x; `null` sem base ou sem custo.
    pub pct_semana_20x: Option<f64>,
}

/// Projeção enxuta embutida em `GET /api/v1/sessoes` e no SSE `gasto.atualizado`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoSessaoLista {
    pub proprio: GastoNumeros,
    pub total: GastoNumeros,
    pub delegados_sessoes: usize,
    /// Régua do `%` da semana de uma conta 20x; some sem base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semanal_20x: Option<crate::gasto_semanal::Semanal20x>,
}

/// Projeção detalhada embutida em `GET /api/v1/sessoes/{sessao}`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoSessaoDetalhe {
    pub proprio: GastoNumeros,
    pub total: GastoNumeros,
    pub delegados_sessoes: usize,
    pub por_modelo: Vec<GastoPorModelo>,
    pub filhas: Vec<GastoSessaoItem>,
    pub por_turno: BTreeMap<String, GastoTurnoItem>,
    pub tarefas_ids: Vec<String>,
    /// Base do `%` do fim de turno; `null` quando não há calibração nem config.
    pub semanal_20x: Option<crate::gasto_semanal::Semanal20x>,
}

impl GastoSessaoDetalhe {
    /// Põe a base semanal 20x e o `%` de cada turno (a tela só formata).
    pub fn aplicar_semanal_20x(&mut self, base: Option<crate::gasto_semanal::Semanal20x>) {
        for t in self.por_turno.values_mut() {
            t.pct_semana_20x = if t.origem_custo == "indisponivel" {
                None
            } else {
                crate::gasto_semanal::pct_do_turno(t.custo_usd, base.as_ref())
            };
        }
        self.semanal_20x = base;
    }
}

/// Resumo de gasto acoplado a cada tarefa em `GET /api/orq/tarefas`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoTarefaResumo {
    #[serde(flatten)]
    pub numeros: GastoNumeros,
    pub pedidos: usize,
    /// Régua do `%` da semana de uma conta 20x; some sem base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semanal_20x: Option<crate::gasto_semanal::Semanal20x>,
}

/// Detalhe completo de gasto de uma tarefa (`GET /api/orq/tarefas/{id}/gasto`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GastoTarefaDetalhe {
    pub tarefa_id: String,
    pub titulo: String,
    pub resumo: GastoTarefaResumo,
    pub por_sessao: Vec<GastoSessaoItem>,
    pub por_modelo: Vec<GastoPorModelo>,
}

// ------------------------------------------------------------ atualização em projecao::aplicar

fn registrar_tarefa_tocada(st: &mut EstadoGastoSessao, tid: &str) {
    if !id_tarefa_valido(tid) {
        return;
    }
    st.tarefa_ativa = tid.to_owned();
    if !st.tarefas_tocadas.iter().any(|x| x == tid) && st.tarefas_tocadas.len() < MAX_TAREFAS_SESSAO
    {
        st.tarefas_tocadas.push(tid.to_owned());
    }
}

fn ler_estado(s: &Value) -> EstadoGastoSessao {
    s.get(CAMPO_GASTO_ESTADO)
        .and_then(|v| serde_json::from_value::<EstadoGastoSessao>(v.clone()).ok())
        .unwrap_or_else(|| {
            let mut st = EstadoGastoSessao {
                versao: VERSAO_GASTO_ESTADO,
                ..EstadoGastoSessao::default()
            };
            if let Some(tid) = s.get("tarefa_id").and_then(Value::as_str) {
                registrar_tarefa_tocada(&mut st, tid);
            }
            st
        })
}

fn salvar_estado(s: &mut Value, st: &EstadoGastoSessao) {
    if let Ok(v) = serde_json::to_value(st) {
        s[CAMPO_GASTO_ESTADO] = v;
    }
}

fn chave_modelo_sessao(s: &Value, st: &EstadoGastoSessao, dados: &Value) -> String {
    let m = dados
        .get("modelo")
        .and_then(Value::as_str)
        .or_else(|| {
            dados
                .get("uso")
                .and_then(|u| u.get("modelo"))
                .and_then(Value::as_str)
        })
        .or_else(|| (!st.modelo_turno_atual.is_empty()).then_some(st.modelo_turno_atual.as_str()))
        .or_else(|| s.get("modelo").and_then(Value::as_str))
        .unwrap_or("")
        .trim();
    if m.is_empty() {
        s.get("agente")
            .and_then(Value::as_str)
            .unwrap_or("desconhecido")
            .trim()
            .to_owned()
    } else {
        m.chars().take(96).collect()
    }
}

fn adicionar_em_por_modelo(
    st: &mut EstadoGastoSessao,
    agente: &str,
    modelo: &str,
    delta: &AcumuladorParcial,
) {
    let chave = if st.por_modelo.contains_key(modelo) || st.por_modelo.len() < MAX_MODELOS_SESSAO {
        modelo.to_owned()
    } else {
        "outros".to_owned()
    };
    let ent = st
        .por_modelo
        .entry(chave)
        .or_insert_with(|| AcumuladorModelo {
            agente: agente.to_owned(),
            acum: AcumuladorParcial::default(),
        });
    if ent.agente.is_empty() && !agente.is_empty() {
        ent.agente = agente.to_owned();
    }
    ent.acum.somar(delta);
}

fn adicionar_em_por_tarefa(st: &mut EstadoGastoSessao, tarefa_id: &str, delta: &AcumuladorParcial) {
    if !id_tarefa_valido(tarefa_id) {
        return;
    }
    if !st.por_tarefa.contains_key(tarefa_id) && st.por_tarefa.len() >= MAX_TAREFAS_SESSAO {
        return;
    }
    st.por_tarefa
        .entry(tarefa_id.to_owned())
        .or_default()
        .somar(delta);
}

/// Atualiza `s["gasto_estado"]` dentro da transação de `projecao::aplicar`.
/// Retorna `true` quando tokens ou custo mudaram (para disparo de `gasto.atualizado`).
pub fn aplicar_evento_sessao(
    s: &mut Value,
    nome: &str,
    d: &Value,
    turno_env: Option<&str>,
) -> bool {
    let mut st = ler_estado(s);
    if st.versao == 0 {
        st.versao = VERSAO_GASTO_ESTADO;
    }
    if let Some(tid) = s.get("tarefa_id").and_then(Value::as_str) {
        registrar_tarefa_tocada(&mut st, tid);
    }

    let agente = s
        .get("agente")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();

    let mut mudou_visivel = false;
    match nome {
        "sessao.aberta" => {
            // Nova instância de processo do adaptador: contador cumulativo de `uso.custo` recomeça do zero.
            st.ultimo_custo_raw_micros = 0;
            if let Some(m) = d.get("modelo").and_then(Value::as_str).map(str::trim)
                && !m.is_empty()
            {
                st.modelo_turno_atual = m.chars().take(96).collect();
            }
            salvar_estado(s, &st);
        }
        "sessao.info" => {
            if let Some(m) = d.get("modelo").and_then(Value::as_str).map(str::trim)
                && !m.is_empty()
            {
                st.modelo_turno_atual = m.chars().take(96).collect();
                salvar_estado(s, &st);
            }
        }
        "sessao.estado" => {
            let interrompida = d
                .get("interrompida")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let encerrou_proc = matches!(
                d.get("estado").and_then(Value::as_str),
                Some("fechada" | "erro" | "dormindo")
            );
            if interrompida || encerrou_proc {
                st.ultimo_custo_raw_micros = 0;
                salvar_estado(s, &st);
            }
        }
        "turno.inicio" => {
            st.custo_inicio_turno_micros = st.acum.custo_informado_micros;
            if let Some(txt) = d
                .get("pedido")
                .and_then(|p| p.get("texto"))
                .and_then(Value::as_str)
                && let Some(tid) = extrair_tarefa_id_de_texto(txt)
            {
                registrar_tarefa_tocada(&mut st, &tid);
            }
            salvar_estado(s, &st);
        }
        "uso" => {
            let mut tocou = false;
            if let Some(m) = d.get("modelo").and_then(Value::as_str).map(str::trim)
                && !m.is_empty()
            {
                st.modelo_turno_atual = m.chars().take(96).collect();
                tocou = true;
            }
            if let Some(raw_micros) = d.get("custo").and_then(ler_custo_usd_micros) {
                let delta = if raw_micros >= st.ultimo_custo_raw_micros {
                    raw_micros.saturating_sub(st.ultimo_custo_raw_micros)
                } else {
                    // Processo do agente reiniciou e zerou seu acumulador local.
                    raw_micros
                };
                st.ultimo_custo_raw_micros = raw_micros;
                if delta > 0 {
                    st.acum.custo_informado_micros =
                        st.acum.custo_informado_micros.saturating_add(delta);
                    let modelo = chave_modelo_sessao(s, &st, d);
                    let d_acum = AcumuladorParcial {
                        custo_informado_micros: delta,
                        ..AcumuladorParcial::default()
                    };
                    adicionar_em_por_modelo(&mut st, &agente, &modelo, &d_acum);
                    let tarefa_at = st.tarefa_ativa.clone();
                    if !tarefa_at.is_empty() {
                        adicionar_em_por_tarefa(&mut st, &tarefa_at, &d_acum);
                    }
                    mudou_visivel = true;
                }
                tocou = true;
            }
            if tocou {
                salvar_estado(s, &st);
            }
        }
        "turno.fim" => {
            let turno_id = d
                .get("turno")
                .and_then(Value::as_str)
                .or(turno_env)
                .unwrap_or("")
                .trim()
                .to_owned();
            let modelo = chave_modelo_sessao(s, &st, d);
            let tokens = d
                .get("tokens")
                .and_then(normalizar_tokens_turno)
                .or_else(|| d.get("uso").and_then(normalizar_tokens_turno));

            // Custo informado durante este turno (por `uso.custo` acumulado ou explícito no próprio `turno.fim`).
            let mut delta_inf = st
                .acum
                .custo_informado_micros
                .saturating_sub(st.custo_inicio_turno_micros);
            let mut extra_inf_nao_contabilizado: u64 = 0;
            if delta_inf == 0 {
                let explicito = d
                    .get("uso")
                    .and_then(|u| u.get("custo_usd"))
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map(usd_para_micros)
                    .or_else(|| d.get("custo").and_then(ler_custo_usd_micros));
                if let Some(m_inf) = explicito
                    && m_inf > 0
                {
                    delta_inf = m_inf;
                    extra_inf_nao_contabilizado = m_inf;
                    st.acum.custo_informado_micros =
                        st.acum.custo_informado_micros.saturating_add(m_inf);
                }
            }
            st.custo_inicio_turno_micros = st.acum.custo_informado_micros;

            let tabela = TabelaPrecos::curada();
            let (delta_est, origem_turno, t_inf, t_est, t_sem) = if delta_inf > 0 {
                (0u64, "informado", 1u64, 0u64, 0u64)
            } else if let Some(tk) = tokens {
                if tk.total == 0 {
                    (0u64, "vazio", 0u64, 0u64, 0u64)
                } else if let Some(preco) = tabela.resolver(&agente, &modelo) {
                    (estimar_micros(tk, preco), "estimado", 0u64, 1u64, 0u64)
                } else {
                    (0u64, "indisponivel", 0u64, 0u64, 1u64)
                }
            } else {
                (0u64, "vazio", 0u64, 0u64, 0u64)
            };

            let tk = tokens.unwrap_or_default();
            let delta_geral = AcumuladorParcial {
                turnos: 1,
                tokens_entrada: tk.entrada,
                tokens_saida: tk.saida,
                tokens_cache_lida: tk.cache_lida,
                tokens_cache_gravada: tk.cache_gravada,
                tokens_total: tk.total,
                // `custo_informado_micros` vindo de `uso` já foi somado em `st.acum` durante o turno.
                custo_informado_micros: 0,
                custo_estimado_micros: delta_est,
                turnos_informados: t_inf,
                turnos_estimados: t_est,
                turnos_sem_preco: t_sem,
            };
            st.acum.somar(&delta_geral);

            let delta_sub = AcumuladorParcial {
                custo_informado_micros: extra_inf_nao_contabilizado,
                ..delta_geral
            };
            adicionar_em_por_modelo(&mut st, &agente, &modelo, &delta_sub);
            let tarefa_at = st.tarefa_ativa.clone();
            if !tarefa_at.is_empty() {
                adicionar_em_por_tarefa(&mut st, &tarefa_at, &delta_sub);
            }

            if !turno_id.is_empty() {
                if st.turnos_recentes.len() >= MAX_TURNOS_RECENTES {
                    let excesso = st.turnos_recentes.len() + 1 - MAX_TURNOS_RECENTES;
                    st.turnos_recentes.drain(0..excesso);
                }
                st.turnos_recentes.push(RegistroTurnoGasto {
                    turno: turno_id,
                    modelo,
                    tarefa_id: tarefa_at,
                    tokens_entrada: tk.entrada,
                    tokens_saida: tk.saida,
                    tokens_cache_lida: tk.cache_lida,
                    tokens_cache_gravada: tk.cache_gravada,
                    tokens_total: tk.total,
                    custo_micros: delta_inf.saturating_add(delta_est),
                    origem_custo: origem_turno.to_owned(),
                    fim_em: crate::util::agora_unix(),
                });
            }

            salvar_estado(s, &st);
            mudou_visivel = true;
        }
        _ => {}
    }
    mudou_visivel
}

/// Reavalia turnos `indisponivel` de uma sessão com a tabela viva do banco (`benchmarks`),
/// caso um preço novo tenha sido sincronizado depois do turno ter acontecido.
fn recomputar_com_tabela(s: &Value, tabela: &TabelaPrecos) -> EstadoGastoSessao {
    let mut st = ler_estado(s);
    // Sessão legada anterior ao `gasto_estado`: extrai ao menos o último turno se disponível.
    if s.get(CAMPO_GASTO_ESTADO).is_none()
        && !st.acum.tem_dados()
        && let Some(uf) = s.get("ultimo_turno_fim")
        && uf.is_object()
    {
        let mut copia = s.clone();
        aplicar_evento_sessao(&mut copia, "turno.fim", uf, None);
        st = ler_estado(&copia);
    }
    if st.acum.turnos_sem_preco == 0 {
        return st;
    }
    let agente = s
        .get("agente")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    // Reavalia apenas os baldes `por_modelo` que ainda estavam sem preço.
    let mut delta_total_est = 0u64;
    let mut turnos_resolvidos = 0u64;
    for (modelo, m_acum) in &mut st.por_modelo {
        if m_acum.acum.turnos_sem_preco == 0 {
            continue;
        }
        let ag = if m_acum.agente.is_empty() {
            agente
        } else {
            m_acum.agente.as_str()
        };
        let Some(preco) = tabela.resolver(ag, modelo) else {
            continue;
        };
        if m_acum.acum.custo_informado_micros == 0 && m_acum.acum.custo_estimado_micros == 0 {
            let est = estimar_micros(
                TokensTurnoNormalizados {
                    entrada: m_acum.acum.tokens_entrada,
                    saida: m_acum.acum.tokens_saida,
                    cache_lida: m_acum.acum.tokens_cache_lida,
                    cache_gravada: m_acum.acum.tokens_cache_gravada,
                    total: m_acum.acum.tokens_total,
                },
                preco,
            );
            m_acum.acum.custo_estimado_micros = est;
            let n = m_acum.acum.turnos_sem_preco;
            m_acum.acum.turnos_estimados = m_acum.acum.turnos_estimados.saturating_add(n);
            m_acum.acum.turnos_sem_preco = 0;
            delta_total_est = delta_total_est.saturating_add(est);
            turnos_resolvidos = turnos_resolvidos.saturating_add(n);
        }
    }
    if turnos_resolvidos > 0 {
        st.acum.custo_estimado_micros = st
            .acum
            .custo_estimado_micros
            .saturating_add(delta_total_est);
        st.acum.turnos_estimados = st.acum.turnos_estimados.saturating_add(turnos_resolvidos);
        st.acum.turnos_sem_preco = st.acum.turnos_sem_preco.saturating_sub(turnos_resolvidos);
        for tr in &mut st.turnos_recentes {
            if tr.origem_custo == "indisponivel"
                && let Some(preco) = tabela.resolver(agente, &tr.modelo)
            {
                let est_turno = estimar_micros(
                    TokensTurnoNormalizados {
                        entrada: tr.tokens_entrada,
                        saida: tr.tokens_saida,
                        cache_lida: tr.tokens_cache_lida,
                        cache_gravada: tr.tokens_cache_gravada,
                        total: tr.tokens_total,
                    },
                    preco,
                );
                tr.custo_micros = est_turno;
                tr.origem_custo = "estimado".to_owned();
                if !tr.tarefa_id.is_empty()
                    && let Some(t_acum) = st.por_tarefa.get_mut(&tr.tarefa_id)
                    && t_acum.turnos_sem_preco > 0
                {
                    t_acum.custo_estimado_micros =
                        t_acum.custo_estimado_micros.saturating_add(est_turno);
                    t_acum.turnos_estimados = t_acum.turnos_estimados.saturating_add(1);
                    t_acum.turnos_sem_preco = t_acum.turnos_sem_preco.saturating_sub(1);
                }
            }
        }
    }
    st
}

// ------------------------------------------------------------ projeção de sessões (S-22 / S-23 / C-B2)

fn pode_usar_no_pessoa<F: FonteSessoes + ?Sized>(
    fonte: &F,
    pessoa: &str,
    no: &str,
    cache: &mut HashMap<String, bool>,
) -> bool {
    if let Some(&ok) = cache.get(no) {
        return ok;
    }
    let ok = fonte.pode_usar_no(pessoa, no);
    cache.insert(no.to_owned(), ok);
    ok
}

fn sessao_visivel_para<F: FonteSessoes + ?Sized>(
    srv: &Srv,
    fonte: &F,
    pessoa: &str,
    s: &Value,
    nos_cache: &mut HashMap<String, bool>,
) -> bool {
    if s["dono_sessao"].as_str() != Some(pessoa) {
        return false;
    }
    let no_ok = s["no"]
        .as_str()
        .is_some_and(|n| pode_usar_no_pessoa(fonte, pessoa, n, nos_cache));
    if !no_ok {
        return false;
    }
    match srv.nucleo() {
        Some(n) => {
            let area = n.areas_srv.area_da_sessao_sync(s);
            n.areas_srv.eh_membro_sync(pessoa, &area)
        }
        None => true,
    }
}

fn coletar_descendentes_visiveis<F: FonteSessoes + ?Sized>(
    srv: &Srv,
    fonte: &F,
    pessoa: &str,
    raiz_id: &str,
    nos_cache: &mut HashMap<String, bool>,
) -> Vec<(String, Value)> {
    let mut saida = Vec::new();
    let mut fila: VecDeque<(String, u8)> = VecDeque::new();
    let mut visitados: HashSet<String> = HashSet::new();
    visitados.insert(raiz_id.to_owned());

    for fid in fonte.filhas_de(raiz_id) {
        fila.push_back((fid, 1));
    }

    while let Some((fid, prof)) = fila.pop_front() {
        if prof > MAX_PROFUNDIDADE || !visitados.insert(fid.clone()) {
            continue;
        }
        let Some(f) = fonte.sessao(&fid) else {
            continue;
        };
        if !sessao_visivel_para(srv, fonte, pessoa, &f, nos_cache) {
            continue;
        }
        saida.push((fid.clone(), f));
        if prof < MAX_PROFUNDIDADE {
            for neta in fonte.filhas_de(&fid) {
                fila.push_back((neta, prof + 1));
            }
        }
    }
    saida
}

fn papel_da_sessao(s: &Value) -> String {
    s.get("delegacao")
        .and_then(|d| {
            d.get("papel")
                .and_then(Value::as_str)
                .or_else(|| d.get("tipo").and_then(Value::as_str))
        })
        .unwrap_or("principal")
        .trim()
        .to_owned()
}

fn resumo_sessao_item(sid: &str, s: &Value, acum: &AcumuladorParcial) -> GastoSessaoItem {
    let titulo = s
        .get("titulo")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .or_else(|| s.get("pasta").and_then(Value::as_str))
        .unwrap_or(sid)
        .to_owned();
    let agente = s
        .get("agente")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let modelo = s
        .get("modelo")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cm = acum.custo_total_micros();
    GastoSessaoItem {
        sessao: sid.to_owned(),
        titulo,
        agente,
        modelo,
        papel: papel_da_sessao(s),
        turnos: acum.turnos,
        tokens_total: acum.tokens_total,
        custo_micros: cm,
        custo_usd: micros_para_usd(cm),
        origem_custo: acum.origem_custo(),
    }
}

fn agregar_por_modelo(mapa: &BTreeMap<String, AcumuladorModelo>) -> Vec<GastoPorModelo> {
    let mut lista: Vec<GastoPorModelo> = mapa
        .iter()
        .filter(|(_, m)| m.acum.tem_dados())
        .map(|(modelo, m)| {
            let cm = m.acum.custo_total_micros();
            GastoPorModelo {
                modelo: modelo.clone(),
                agente: m.agente.clone(),
                turnos: m.acum.turnos,
                tokens_entrada: m.acum.tokens_entrada,
                tokens_saida: m.acum.tokens_saida,
                tokens_cache_lida: m.acum.tokens_cache_lida,
                tokens_cache_gravada: m.acum.tokens_cache_gravada,
                tokens_total: m.acum.tokens_total,
                custo_micros: cm,
                custo_usd: micros_para_usd(cm),
                origem_custo: m.acum.origem_custo(),
            }
        })
        .collect();
    lista.sort_by(|a, b| {
        b.custo_micros
            .cmp(&a.custo_micros)
            .then_with(|| b.tokens_total.cmp(&a.tokens_total))
            .then_with(|| a.modelo.cmp(&b.modelo))
    });
    lista
}

/// Projeta o resumo compacto de gasto de uma sessão (próprio + árvore de delegados visíveis).
pub fn projetar_sessao_lista(
    srv: &Srv,
    pessoa: &str,
    sessao_id: &str,
    tabela: &TabelaPrecos,
) -> GastoSessaoLista {
    projetar_sessao_lista_de(srv, srv, pessoa, sessao_id, tabela, || {
        crate::gasto_semanal::base_guardada(srv)
    })
}

/// [`projetar_sessao_lista`] com a sessão, as filhas e o acesso ao nó lidos de `fonte` (o banco
/// ou o retrato em lote da lista) e a base semanal dada por `semanal` (lida uma vez por lista).
pub(crate) fn projetar_sessao_lista_de<F: FonteSessoes + ?Sized>(
    srv: &Srv,
    fonte: &F,
    pessoa: &str,
    sessao_id: &str,
    tabela: &TabelaPrecos,
    semanal: impl FnOnce() -> Option<crate::gasto_semanal::Semanal20x>,
) -> GastoSessaoLista {
    let mut nos_cache = HashMap::new();
    let Some(raiz) = fonte.sessao(sessao_id) else {
        let zero = AcumuladorParcial::default();
        return GastoSessaoLista {
            proprio: GastoNumeros::de_acumulador(&zero, None),
            total: GastoNumeros::de_acumulador(&zero, Some(0)),
            delegados_sessoes: 0,
            semanal_20x: None,
        };
    };
    if !sessao_visivel_para(srv, fonte, pessoa, &raiz, &mut nos_cache) {
        let zero = AcumuladorParcial::default();
        return GastoSessaoLista {
            proprio: GastoNumeros::de_acumulador(&zero, None),
            total: GastoNumeros::de_acumulador(&zero, Some(0)),
            delegados_sessoes: 0,
            semanal_20x: None,
        };
    }
    let st_raiz = recomputar_com_tabela(&raiz, tabela);
    let mut total = st_raiz.acum.clone();
    let desc = coletar_descendentes_visiveis(srv, fonte, pessoa, sessao_id, &mut nos_cache);
    let mut filhas_com_uso = 0usize;
    for (_, f) in &desc {
        let st_f = recomputar_com_tabela(f, tabela);
        if st_f.acum.tem_dados() {
            filhas_com_uso += 1;
        }
        total.somar(&st_f.acum);
    }
    let sessoes_tot = 1 + desc.len();
    GastoSessaoLista {
        proprio: GastoNumeros::de_acumulador(&st_raiz.acum, None),
        total: GastoNumeros::de_acumulador(&total, Some(sessoes_tot)),
        delegados_sessoes: filhas_com_uso.max(desc.len()),
        semanal_20x: semanal(),
    }
}

/// Projeta o detalhe completo de gasto de uma sessão (próprio + árvore + por modelo + por turno).
pub fn projetar_sessao_detalhe(
    srv: &Srv,
    pessoa: &str,
    sessao_id: &str,
    tabela: &TabelaPrecos,
) -> GastoSessaoDetalhe {
    let mut nos_cache = HashMap::new();
    let Ok(Some(raiz)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        let zero = AcumuladorParcial::default();
        return GastoSessaoDetalhe {
            proprio: GastoNumeros::de_acumulador(&zero, None),
            total: GastoNumeros::de_acumulador(&zero, Some(0)),
            delegados_sessoes: 0,
            por_modelo: Vec::new(),
            filhas: Vec::new(),
            por_turno: BTreeMap::new(),
            tarefas_ids: Vec::new(),
            semanal_20x: None,
        };
    };
    if !sessao_visivel_para(srv, srv, pessoa, &raiz, &mut nos_cache) {
        let zero = AcumuladorParcial::default();
        return GastoSessaoDetalhe {
            proprio: GastoNumeros::de_acumulador(&zero, None),
            total: GastoNumeros::de_acumulador(&zero, Some(0)),
            delegados_sessoes: 0,
            por_modelo: Vec::new(),
            filhas: Vec::new(),
            por_turno: BTreeMap::new(),
            tarefas_ids: Vec::new(),
            semanal_20x: None,
        };
    }

    let st_raiz = recomputar_com_tabela(&raiz, tabela);
    let mut total = st_raiz.acum.clone();
    let mut modelos: BTreeMap<String, AcumuladorModelo> = st_raiz.por_modelo.clone();
    let mut filhas = Vec::new();
    let desc = coletar_descendentes_visiveis(srv, srv, pessoa, sessao_id, &mut nos_cache);
    for (fid, f) in &desc {
        let st_f = recomputar_com_tabela(f, tabela);
        total.somar(&st_f.acum);
        for (mod_k, mod_v) in &st_f.por_modelo {
            let ent = modelos
                .entry(mod_k.clone())
                .or_insert_with(|| AcumuladorModelo {
                    agente: mod_v.agente.clone(),
                    acum: AcumuladorParcial::default(),
                });
            if ent.agente.is_empty() && !mod_v.agente.is_empty() {
                ent.agente = mod_v.agente.clone();
            }
            ent.acum.somar(&mod_v.acum);
        }
        filhas.push(resumo_sessao_item(fid, f, &st_f.acum));
    }
    filhas.sort_by(|a, b| {
        b.custo_micros
            .cmp(&a.custo_micros)
            .then_with(|| b.tokens_total.cmp(&a.tokens_total))
            .then_with(|| a.sessao.cmp(&b.sessao))
    });

    let mut por_turno = BTreeMap::new();
    for tr in &st_raiz.turnos_recentes {
        por_turno.insert(
            tr.turno.clone(),
            GastoTurnoItem {
                tokens_entrada: tr.tokens_entrada,
                tokens_saida: tr.tokens_saida,
                tokens_cache_lida: tr.tokens_cache_lida,
                tokens_cache_gravada: tr.tokens_cache_gravada,
                tokens_total: tr.tokens_total,
                custo_micros: tr.custo_micros,
                custo_usd: micros_para_usd(tr.custo_micros),
                origem_custo: tr.origem_custo.clone(),
                modelo: tr.modelo.clone(),
                pct_semana_20x: None,
            },
        );
    }

    GastoSessaoDetalhe {
        proprio: GastoNumeros::de_acumulador(&st_raiz.acum, None),
        total: GastoNumeros::de_acumulador(&total, Some(1 + desc.len())),
        delegados_sessoes: desc.len(),
        por_modelo: agregar_por_modelo(&modelos),
        filhas,
        por_turno,
        tarefas_ids: st_raiz.tarefas_tocadas,
        semanal_20x: None,
    }
}

/// Emite aviso efêmero `gasto.atualizado` para a sessão e seus ancestrais visíveis (espelho de `equipe::notificar_atualizacao`).
pub fn notificar_atualizacao(srv: &Srv, pessoa: &str, sessao_alterada: &str) {
    let Ok(Some(raiz)) = srv.banco.ler::<Value>(SESSOES, sessao_alterada) else {
        return;
    };
    if raiz["dono_sessao"].as_str() != Some(pessoa) {
        return;
    }
    let tabela = TabelaPrecos::curada();
    let mut alvos = Vec::new();
    let mut vistos = HashSet::new();
    let mut cur = Some((sessao_alterada.to_owned(), raiz));
    for _ in 0..=MAX_ANCESTRAIS {
        let Some((id, s)) = cur.take() else {
            break;
        };
        if !vistos.insert(id.clone()) {
            break;
        }
        let area = srv
            .nucleo()
            .map(|n| n.areas_srv.area_da_sessao_sync(&s))
            .or_else(|| s.get("area").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        alvos.push((id, area));
        let mae_id = s
            .get("sessao_mae")
            .and_then(Value::as_str)
            .map(str::to_owned);
        cur = mae_id.and_then(|mid| {
            srv.banco
                .ler::<Value>(SESSOES, &mid)
                .ok()
                .flatten()
                .filter(|m| m["dono_sessao"].as_str() == Some(pessoa))
                .map(|m| (mid, m))
        });
    }
    for (id, area) in alvos {
        let resumo = projetar_sessao_lista(srv, pessoa, &id, &tabela);
        srv.avisar(
            "gasto.atualizado",
            json!({ "sessao": id, "area": area, "gasto": resumo }),
            Publico::Pessoa(pessoa.to_owned()),
        );
    }
}

// ------------------------------------------------------------ agregação por tarefa e por item/conversa do Orquestrador

#[derive(Debug, Clone)]
struct ConversaRow {
    sessao: Option<String>,
    sessoes_antes: Vec<String>,
}

#[derive(Debug, Clone)]
struct ItemRow {
    id: i64,
    texto: String,
    conversa_id: Option<i64>,
}

const MAX_PROFUNDIDADE_CONVERSA_GASTO: i64 = 32;
const TAMANHO_LOTE_SQL_GASTO: usize = 400;
const MAX_ENTRADAS_CACHE_SESSAO_GASTO: usize = 2_048;

#[derive(Debug, Clone)]
struct EntradaSessaoGastoCache {
    atualizado_em: i64,
    gasto_rev: i64,
    dono_sessao: String,
    no_efetivo: String,
    area_json: Option<String>,
    pasta_json: Option<String>,
    sessao_mae: Option<String>,
    estado: EstadoGastoSessao,
    ultimo_acesso_ms: i64,
}

/// Cache leve em memória por `sessao_id` para o enriquecimento de `GET /api/orq/estado`.
///
/// Evita reler e parsear dezenas de megabytes de `servico_sessoes.dados_json` (~33 KB/sessão ×
/// ~400 sessões) a cada atualização: guarda apenas o `EstadoGastoSessao` (~1,7 KB) e metadados
/// mínimos de visibilidade/árvore, invalidados por `servico_sessoes_gasto_rev.rev` (migração 127)
/// ou `atualizado_em`.
#[derive(Debug, Default)]
pub struct CacheGastoSessoes {
    entradas: Mutex<HashMap<String, EntradaSessaoGastoCache>>,
}

impl CacheGastoSessoes {
    pub fn novo() -> Self {
        Self::default()
    }

    fn obter(
        &self,
        sid: &str,
        dono: &str,
        atualizado_em: i64,
        gasto_rev: i64,
        agora_s: i64,
        agora_ms: i64,
    ) -> Option<EntradaSessaoGastoCache> {
        // Com `gasto_rev > 0` (trigger 127 ativo), a revisão é estritamente monotônica por mutação
        // de gasto/metadados — segura mesmo dentro do mesmo segundo. Sem linha no índice (`rev == 0`,
        // sessão antiga pré-127 nunca mais alterada), exige guarda de 1 s sobre `atualizado_em`.
        // `gasto_rev < 0` indica fallback sem tabela `servico_sessoes_gasto_rev` (não usa cache).
        if gasto_rev < 0 || (gasto_rev == 0 && atualizado_em >= agora_s - 1) {
            return None;
        }
        let mut mapa = self.entradas.lock().unwrap_or_else(|e| e.into_inner());
        let ent = mapa.get_mut(sid)?;
        let valido = ent.dono_sessao == dono
            && ent.gasto_rev == gasto_rev
            && (gasto_rev > 0 || ent.atualizado_em == atualizado_em);
        if valido {
            ent.ultimo_acesso_ms = agora_ms;
            Some(ent.clone())
        } else {
            None
        }
    }

    fn guardar(&self, sid: String, ent: EntradaSessaoGastoCache) {
        if ent.gasto_rev < 0 {
            return;
        }
        let mut mapa = self.entradas.lock().unwrap_or_else(|e| e.into_inner());
        if mapa.len() >= MAX_ENTRADAS_CACHE_SESSAO_GASTO && !mapa.contains_key(&sid) {
            if let Some(antiga) = mapa
                .iter()
                .min_by_key(|(_, v)| v.ultimo_acesso_ms)
                .map(|(k, _)| k.clone())
            {
                mapa.remove(&antiga);
            }
        }
        mapa.insert(sid, ent);
    }
}

fn sessao_resumo_visivel_na_area(
    srv: &Srv,
    pessoa_casca: &str,
    area_id: &str,
    dono_sessao: &str,
    no_efetivo: &str,
    area_json: Option<&str>,
    pasta_json: Option<&str>,
    nos_ok: &HashMap<String, bool>,
) -> bool {
    if dono_sessao != pessoa_casca {
        return false;
    }
    if no_efetivo.is_empty() || !nos_ok.get(no_efetivo).copied().unwrap_or(false) {
        return false;
    }
    let area_s = match area_json.map(str::trim).filter(|x| !x.is_empty()) {
        Some(a) => a.to_owned(),
        None => {
            if let Some(n) = srv.nucleo() {
                let mut obj = serde_json::Map::new();
                if let Some(p) = pasta_json {
                    obj.insert("pasta".to_owned(), Value::String(p.to_owned()));
                }
                n.areas_srv.area_da_sessao_sync(&Value::Object(obj))
            } else {
                String::new()
            }
        }
    };
    if let Some(n) = srv.nucleo()
        && !n.areas_srv.eh_membro_sync(pessoa_casca, &area_s)
    {
        return false;
    }
    if !area_id.is_empty() && !area_s.is_empty() && area_s != area_id {
        return false;
    }
    true
}

async fn carregar_nos_permitidos(
    pool: &SqlitePool,
    pessoa_casca: &str,
    no_ids: &BTreeSet<String>,
) -> HashMap<String, bool> {
    let mut nos_ok = HashMap::with_capacity(no_ids.len());
    if no_ids.is_empty() {
        return nos_ok;
    }
    let lista: Vec<&str> = no_ids.iter().map(String::as_str).collect();
    for lote in lista.chunks(TAMANHO_LOTE_SQL_GASTO) {
        let ph = (0..lote.len())
            .map(|i| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT no_id, dados_json FROM servico_nos WHERE no_id IN ({ph})");
        let mut q = sqlx::query(&sql);
        for nid in lote {
            q = q.bind(*nid);
        }
        if let Ok(rows) = q.fetch_all(pool).await {
            for r in rows {
                let Ok(nid) = r.try_get::<String, _>("no_id") else {
                    continue;
                };
                let Ok(raw) = r.try_get::<String, _>("dados_json") else {
                    continue;
                };
                let ok = serde_json::from_str::<No>(&raw).ok().is_some_and(|n| {
                    n.dono == pessoa_casca || n.autorizados.iter().any(|p| p == pessoa_casca)
                });
                nos_ok.insert(nid, ok);
            }
        }
    }
    nos_ok
}

fn sessao_visivel_na_area(
    srv: &Srv,
    pessoa_casca: &str,
    area_id: &str,
    s: &Value,
    nos_ok: &HashMap<String, bool>,
) -> bool {
    if s["dono_sessao"].as_str() != Some(pessoa_casca) {
        return false;
    }
    let no_ok = s["no"]
        .as_str()
        .is_some_and(|n| nos_ok.get(n).copied().unwrap_or(false));
    if !no_ok {
        return false;
    }
    let area_s = srv
        .nucleo()
        .map(|n| n.areas_srv.area_da_sessao_sync(s))
        .or_else(|| s.get("area").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    if let Some(n) = srv.nucleo()
        && !n.areas_srv.eh_membro_sync(pessoa_casca, &area_s)
    {
        return false;
    }
    if !area_id.is_empty() && !area_s.is_empty() && area_s != area_id {
        return false;
    }
    true
}

fn precisa_recomputar_com_tabela(s: &Value, st: &EstadoGastoSessao) -> bool {
    st.acum.turnos_sem_preco > 0
        || (s.get(CAMPO_GASTO_ESTADO).is_none()
            && !st.acum.tem_dados()
            && s.get("ultimo_turno_fim").is_some_and(Value::is_object))
}

async fn finalizar_sessoes_carregadas(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    area_id: &str,
    brutas: Vec<(String, String, Value)>,
) -> (
    HashMap<String, Value>,
    HashMap<String, EstadoGastoSessao>,
    HashMap<String, Vec<String>>,
) {
    let mut no_ids = BTreeSet::new();
    for (_, nid, s) in &brutas {
        if !nid.is_empty() {
            no_ids.insert(nid.clone());
        } else if let Some(n) = s.get("no").and_then(Value::as_str)
            && !n.is_empty()
        {
            no_ids.insert(n.to_owned());
        }
    }
    let nos_ok = carregar_nos_permitidos(pool, pessoa_casca, &no_ids).await;

    let mut sessoes = HashMap::new();
    let mut estados = HashMap::new();
    let mut filhas_sessao: HashMap<String, Vec<String>> = HashMap::new();
    let mut pendentes_recomp: Vec<String> = Vec::new();

    for (sid, _, s) in brutas {
        if !sessao_visivel_na_area(srv, pessoa_casca, area_id, &s, &nos_ok) {
            continue;
        }
        if let Some(mae) = s.get("sessao_mae").and_then(Value::as_str)
            && !mae.is_empty()
            && mae != sid
        {
            let ent = filhas_sessao.entry(mae.to_owned()).or_default();
            if !ent.iter().any(|x| x == &sid) {
                ent.push(sid.clone());
            }
        }
        let st = ler_estado(&s);
        if precisa_recomputar_com_tabela(&s, &st) {
            pendentes_recomp.push(sid.clone());
        }
        sessoes.insert(sid.clone(), s);
        estados.insert(sid, st);
    }

    if !pendentes_recomp.is_empty() {
        let tabela = TabelaPrecos::carregar_do_banco(pool).await;
        for sid in pendentes_recomp {
            if let Some(s) = sessoes.get(&sid) {
                let st = recomputar_com_tabela(s, &tabela);
                estados.insert(sid, st);
            }
        }
    }

    (sessoes, estados, filhas_sessao)
}

struct IndiceOrqArea {
    sessoes: HashMap<String, Value>,
    estados: HashMap<String, EstadoGastoSessao>,
    filhas_sessao: HashMap<String, Vec<String>>,
    conversas: HashMap<i64, ConversaRow>,
    filhas_conversa: HashMap<i64, Vec<i64>>,
    itens: HashMap<i64, ItemRow>,
    semanal_20x: Option<crate::gasto_semanal::Semanal20x>,
}

impl IndiceOrqArea {
    async fn carregar(
        srv: &Srv,
        pool: &SqlitePool,
        pessoa_casca: &str,
        email: &str,
        area_id: &str,
    ) -> Self {
        let mut brutas = Vec::new();
        if let Ok(rows) = sqlx::query(
            "SELECT sessao_id, no_id, dados_json FROM servico_sessoes \
             WHERE dono_sessao = ?1 ORDER BY sessao_id",
        )
        .bind(pessoa_casca)
        .fetch_all(pool)
        .await
        {
            for r in rows {
                let Ok(sid) = r.try_get::<String, _>("sessao_id") else {
                    continue;
                };
                let no_id: String = r.try_get("no_id").unwrap_or_default();
                let Ok(raw) = r.try_get::<String, _>("dados_json") else {
                    continue;
                };
                if let Ok(s) = serde_json::from_str::<Value>(&raw) {
                    brutas.push((sid, no_id, s));
                }
            }
        }
        let (sessoes, estados, filhas_sessao) =
            finalizar_sessoes_carregadas(srv, pool, pessoa_casca, area_id, brutas).await;

        let mut conversas = HashMap::new();
        let mut filhas_conversa: HashMap<i64, Vec<i64>> = HashMap::new();
        if let Ok(rows) = sqlx::query(
            "SELECT id, sessao, sessoes_antes, mae_id \
             FROM conversas \
             WHERE email = ?1 AND (area_trabalho = ?2 OR area_trabalho = '')",
        )
        .bind(email)
        .bind(area_id)
        .fetch_all(pool)
        .await
        {
            for r in rows {
                let id: i64 = r.try_get("id").unwrap_or(0);
                if id <= 0 {
                    continue;
                }
                let sessao: Option<String> = r
                    .try_get::<Option<String>, _>("sessao")
                    .ok()
                    .flatten()
                    .filter(|x| !x.trim().is_empty());
                let antes_str: String = r.try_get("sessoes_antes").unwrap_or_default();
                let sessoes_antes: Vec<String> =
                    serde_json::from_str::<Vec<String>>(&antes_str).unwrap_or_default();
                let mae_id: Option<i64> = r.try_get::<Option<i64>, _>("mae_id").ok().flatten();
                if let Some(m) = mae_id
                    && m > 0
                {
                    filhas_conversa.entry(m).or_default().push(id);
                }
                conversas.insert(
                    id,
                    ConversaRow {
                        sessao,
                        sessoes_antes,
                    },
                );
            }
        }

        let mut itens = HashMap::new();
        if let Ok(rows) = sqlx::query(
            "SELECT id, texto, conversa_id \
             FROM itens \
             WHERE email = ?1 AND (area_trabalho = ?2 OR area_trabalho = '')",
        )
        .bind(email)
        .bind(area_id)
        .fetch_all(pool)
        .await
        {
            for r in rows {
                let id: i64 = r.try_get("id").unwrap_or(0);
                if id <= 0 {
                    continue;
                }
                let texto: String = r.try_get("texto").unwrap_or_default();
                let conversa_id: Option<i64> =
                    r.try_get::<Option<i64>, _>("conversa_id").ok().flatten();
                itens.insert(
                    id,
                    ItemRow {
                        id,
                        texto,
                        conversa_id,
                    },
                );
            }
        }

        Self {
            sessoes,
            estados,
            filhas_sessao,
            conversas,
            filhas_conversa,
            itens,
            semanal_20x: crate::gasto_semanal::base_guardada_async(
                pool,
                srv.cfg.gasto.semanal_20x_usd,
            )
            .await,
        }
    }

    /// Versão enxuta para `GET /api/orq/estado`: carrega apenas as conversas realmente presentes
    /// na resposta (e suas sub-conversas via `mae_id`) e os metadados de gasto das sessões ligadas
    /// a elas (e descendentes via `servico_sessoes_filhas`), usando `cache_sessoes` por
    /// `(sessao_id, gasto_rev)` e `json_extract` direcionado para nunca ler 20–30 MB de `dados_json`.
    async fn carregar_para_conversas(
        srv: &Srv,
        pool: &SqlitePool,
        pessoa_casca: &str,
        email: &str,
        area_id: &str,
        cids_raiz: &[i64],
        cache_sessoes: Option<&CacheGastoSessoes>,
    ) -> Self {
        let mut conversas = HashMap::new();
        let mut filhas_conversa: HashMap<i64, Vec<i64>> = HashMap::new();
        let mut sids_raiz: BTreeSet<String> = BTreeSet::new();

        for lote in cids_raiz.chunks(TAMANHO_LOTE_SQL_GASTO) {
            let ph = (0..lote.len())
                .map(|i| format!("?{}", i + 3))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "WITH RECURSIVE conv_arvore(id, sessao, sessoes_antes, mae_id, prof) AS ( \
                   SELECT id, sessao, sessoes_antes, mae_id, 0 \
                   FROM conversas \
                   WHERE email = ?1 AND (area_trabalho = ?2 OR area_trabalho = '') AND id IN ({ph}) \
                   UNION \
                   SELECT c.id, c.sessao, c.sessoes_antes, c.mae_id, a.prof + 1 \
                   FROM conversas c \
                   JOIN conv_arvore a ON c.mae_id = a.id \
                   WHERE a.prof < {MAX_PROFUNDIDADE_CONVERSA_GASTO} \
                     AND c.email = ?1 AND (c.area_trabalho = ?2 OR c.area_trabalho = '') \
                 ) \
                 SELECT DISTINCT id, sessao, sessoes_antes, mae_id FROM conv_arvore"
            );
            let mut q = sqlx::query(&sql).bind(email).bind(area_id);
            for cid in lote {
                q = q.bind(*cid);
            }
            if let Ok(rows) = q.fetch_all(pool).await {
                for r in rows {
                    let id: i64 = r.try_get("id").unwrap_or(0);
                    if id <= 0 || conversas.contains_key(&id) {
                        continue;
                    }
                    let sessao: Option<String> = r
                        .try_get::<Option<String>, _>("sessao")
                        .ok()
                        .flatten()
                        .filter(|x| !x.trim().is_empty());
                    let antes_str: String = r.try_get("sessoes_antes").unwrap_or_default();
                    let sessoes_antes: Vec<String> =
                        serde_json::from_str::<Vec<String>>(&antes_str).unwrap_or_default();
                    let mae_id: Option<i64> = r.try_get::<Option<i64>, _>("mae_id").ok().flatten();
                    if let Some(m) = mae_id
                        && m > 0
                    {
                        let ent = filhas_conversa.entry(m).or_default();
                        if !ent.contains(&id) {
                            ent.push(id);
                        }
                    }
                    if let Some(ref sid) = sessao {
                        sids_raiz.insert(sid.clone());
                    }
                    for s_ant in &sessoes_antes {
                        let s_trim = s_ant.trim();
                        if !s_trim.is_empty() {
                            sids_raiz.insert(s_trim.to_owned());
                        }
                    }
                    conversas.insert(
                        id,
                        ConversaRow {
                            sessao,
                            sessoes_antes,
                        },
                    );
                }
            }
        }

        if sids_raiz.is_empty() {
            return Self {
                sessoes: HashMap::new(),
                estados: HashMap::new(),
                filhas_sessao: HashMap::new(),
                conversas,
                filhas_conversa,
                itens: HashMap::new(),
                semanal_20x: None,
            };
        }

        let sids_vec: Vec<String> = sids_raiz.into_iter().collect();
        let mut vistas_sid: HashSet<String> = HashSet::new();
        let mut metadados: Vec<(String, String, i64, i64)> = Vec::new();
        let mut arestas_filhas: Vec<(String, String)> = Vec::new();
        let max_prof = i64::from(MAX_PROFUNDIDADE);

        // Passo 1: expande a árvore de sessões lendo apenas colunas escalares (zero `dados_json`).
        let mut tem_tabela_gasto_rev = true;
        for lote in sids_vec.chunks(TAMANHO_LOTE_SQL_GASTO) {
            let ph = (0..lote.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let sql_com_rev = format!(
                "WITH RECURSIVE ses_arvore(sid, prof) AS ( \
                   SELECT sessao_id, 0 FROM servico_sessoes \
                   WHERE dono_sessao = ?1 AND sessao_id IN ({ph}) \
                   UNION \
                   SELECT f.filha_sessao, a.prof + 1 \
                   FROM servico_sessoes_filhas f \
                   JOIN ses_arvore a ON f.mae_sessao = a.sid \
                   WHERE a.prof < {max_prof} \
                 ) \
                 SELECT DISTINCT s.sessao_id, s.no_id, s.atualizado_em, \
                        COALESCE(r.rev, 0) AS gasto_rev \
                 FROM servico_sessoes s \
                 JOIN ses_arvore a ON s.sessao_id = a.sid \
                 LEFT JOIN servico_sessoes_gasto_rev r ON r.sessao_id = s.sessao_id \
                 WHERE s.dono_sessao = ?1"
            );
            let rows_opt = if tem_tabela_gasto_rev {
                let mut q = sqlx::query(&sql_com_rev).bind(pessoa_casca);
                for sid in lote {
                    q = q.bind(sid);
                }
                match q.fetch_all(pool).await {
                    Ok(rows) => Some((rows, true)),
                    Err(_) => {
                        tem_tabela_gasto_rev = false;
                        None
                    }
                }
            } else {
                None
            };
            let (rows, usou_rev) = match rows_opt {
                Some(pair) => pair,
                None => {
                    let sql_sem_rev = format!(
                        "WITH RECURSIVE ses_arvore(sid, prof) AS ( \
                           SELECT sessao_id, 0 FROM servico_sessoes \
                           WHERE dono_sessao = ?1 AND sessao_id IN ({ph}) \
                           UNION \
                           SELECT f.filha_sessao, a.prof + 1 \
                           FROM servico_sessoes_filhas f \
                           JOIN ses_arvore a ON f.mae_sessao = a.sid \
                           WHERE a.prof < {max_prof} \
                         ) \
                         SELECT DISTINCT s.sessao_id, s.no_id, s.atualizado_em \
                         FROM servico_sessoes s \
                         JOIN ses_arvore a ON s.sessao_id = a.sid \
                         WHERE s.dono_sessao = ?1"
                    );
                    let mut q = sqlx::query(&sql_sem_rev).bind(pessoa_casca);
                    for sid in lote {
                        q = q.bind(sid);
                    }
                    match q.fetch_all(pool).await {
                        Ok(r) => (r, false),
                        Err(_) => continue,
                    }
                }
            };
            for r in rows {
                let Ok(sid) = r.try_get::<String, _>("sessao_id") else {
                    continue;
                };
                if !vistas_sid.insert(sid.clone()) {
                    continue;
                }
                let no_id: String = r.try_get("no_id").unwrap_or_default();
                let atu: i64 = r.try_get("atualizado_em").unwrap_or(0);
                let rev: i64 = if usou_rev {
                    r.try_get("gasto_rev").unwrap_or(0)
                } else {
                    -1
                };
                metadados.push((sid, no_id, atu, rev));
            }
        }

        if metadados.is_empty() {
            return Self {
                sessoes: HashMap::new(),
                estados: HashMap::new(),
                filhas_sessao: HashMap::new(),
                conversas,
                filhas_conversa,
                itens: HashMap::new(),
                semanal_20x: None,
            };
        }

        let agora_s = crate::util::agora_unix();
        let agora_ms = agora_s.saturating_mul(1_000);
        let mut prontas: Vec<(String, EntradaSessaoGastoCache)> =
            Vec::with_capacity(metadados.len());
        let mut faltam_sids: Vec<(String, i64)> = Vec::new();

        for (sid, _no_id, atu, rev) in metadados {
            if let Some(cache) = cache_sessoes
                && let Some(hit) = cache.obter(&sid, pessoa_casca, atu, rev, agora_s, agora_ms)
            {
                prontas.push((sid, hit));
            } else {
                faltam_sids.push((sid, rev));
            }
        }

        // Passo 2: busca apenas as sessões ausentes/alteradas, projetando só os campos usados
        // (`gasto_estado` tem ~1,7 KB vs ~33 KB de `dados_json`).
        let mut pendentes_recomp: Vec<(
            String,
            String,
            i64,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = Vec::new();
        if !faltam_sids.is_empty() {
            let rev_por_sid: HashMap<String, i64> = faltam_sids.iter().cloned().collect();
            let lista_sids: Vec<String> = faltam_sids.into_iter().map(|(s, _)| s).collect();
            for lote in lista_sids.chunks(TAMANHO_LOTE_SQL_GASTO) {
                let ph = (0..lote.len())
                    .map(|i| format!("?{}", i + 2))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql_proj = format!(
                    "SELECT sessao_id, no_id, atualizado_em, \
                            json_extract(dados_json, '$.dono_sessao') AS dono_json, \
                            json_extract(dados_json, '$.no') AS no_json, \
                            json_extract(dados_json, '$.area') AS area_json, \
                            json_extract(dados_json, '$.pasta') AS pasta_json, \
                            json_extract(dados_json, '$.sessao_mae') AS sessao_mae, \
                            json_extract(dados_json, '$.tarefa_id') AS tarefa_id, \
                            json_extract(dados_json, '$.gasto_estado') AS gasto_estado_json, \
                            CASE WHEN json_extract(dados_json, '$.gasto_estado') IS NULL \
                                  AND json_extract(dados_json, '$.ultimo_turno_fim') IS NOT NULL \
                                 THEN dados_json ELSE NULL END AS dados_fallback \
                     FROM servico_sessoes \
                     WHERE dono_sessao = ?1 AND sessao_id IN ({ph})"
                );
                let mut q = sqlx::query(&sql_proj).bind(pessoa_casca);
                for sid in lote {
                    q = q.bind(sid);
                }
                if let Ok(rows) = q.fetch_all(pool).await {
                    for r in rows {
                        let Ok(sid) = r.try_get::<String, _>("sessao_id") else {
                            continue;
                        };
                        let atu: i64 = r.try_get("atualizado_em").unwrap_or(0);
                        let rev = rev_por_sid.get(&sid).copied().unwrap_or(-1);
                        let dono_json: String = r
                            .try_get::<Option<String>, _>("dono_json")
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let no_json: String = r
                            .try_get::<Option<String>, _>("no_json")
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let no_efetivo = no_json;
                        let area_json: Option<String> =
                            r.try_get::<Option<String>, _>("area_json").ok().flatten();
                        let pasta_json: Option<String> =
                            r.try_get::<Option<String>, _>("pasta_json").ok().flatten();
                        let sessao_mae: Option<String> = r
                            .try_get::<Option<String>, _>("sessao_mae")
                            .ok()
                            .flatten()
                            .filter(|s| !s.is_empty() && s != &sid);
                        let tarefa_id: Option<String> =
                            r.try_get::<Option<String>, _>("tarefa_id").ok().flatten();
                        let gasto_raw: Option<String> = r
                            .try_get::<Option<String>, _>("gasto_estado_json")
                            .ok()
                            .flatten();
                        let dados_fallback: Option<String> = r
                            .try_get::<Option<String>, _>("dados_fallback")
                            .ok()
                            .flatten();

                        let mut st = gasto_raw
                            .as_deref()
                            .and_then(|g| serde_json::from_str::<EstadoGastoSessao>(g).ok())
                            .unwrap_or_else(|| {
                                let mut novo = EstadoGastoSessao {
                                    versao: VERSAO_GASTO_ESTADO,
                                    ..EstadoGastoSessao::default()
                                };
                                if let Some(ref tid) = tarefa_id {
                                    registrar_tarefa_tocada(&mut novo, tid);
                                }
                                novo
                            });

                        let precisa_tabela = st.acum.turnos_sem_preco > 0
                            || (gasto_raw.is_none()
                                && !st.acum.tem_dados()
                                && dados_fallback.is_some());
                        if precisa_tabela {
                            pendentes_recomp.push((
                                sid,
                                dono_json,
                                atu,
                                rev,
                                Some(no_efetivo),
                                area_json,
                                pasta_json,
                                sessao_mae,
                            ));
                            continue;
                        }
                        let _ = &mut st;
                        let ent = EntradaSessaoGastoCache {
                            atualizado_em: atu,
                            gasto_rev: rev,
                            dono_sessao: dono_json,
                            no_efetivo,
                            area_json,
                            pasta_json,
                            sessao_mae,
                            estado: st,
                            ultimo_acesso_ms: agora_ms,
                        };
                        if let Some(cache) = cache_sessoes {
                            cache.guardar(sid.clone(), ent.clone());
                        }
                        prontas.push((sid, ent));
                    }
                }
            }
        }

        // Caso raro (sessão legada sem `gasto_estado` ou com `turnos_sem_preco > 0`): lê `dados_json`
        // apenas dessa sessão e recomputa com `TabelaPrecos` sem guardar no cache por sessão.
        if !pendentes_recomp.is_empty() {
            let tabela = TabelaPrecos::carregar_do_banco(pool).await;
            let sids_rec: Vec<String> = pendentes_recomp.iter().map(|x| x.0.clone()).collect();
            let mut raw_por_sid: HashMap<String, Value> = HashMap::new();
            for lote in sids_rec.chunks(TAMANHO_LOTE_SQL_GASTO) {
                let ph = (0..lote.len())
                    .map(|i| format!("?{}", i + 2))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql_raw = format!(
                    "SELECT sessao_id, dados_json FROM servico_sessoes \
                     WHERE dono_sessao = ?1 AND sessao_id IN ({ph})"
                );
                let mut q = sqlx::query(&sql_raw).bind(pessoa_casca);
                for sid in lote {
                    q = q.bind(sid);
                }
                if let Ok(rows) = q.fetch_all(pool).await {
                    for r in rows {
                        if let (Ok(sid), Ok(raw)) = (
                            r.try_get::<String, _>("sessao_id"),
                            r.try_get::<String, _>("dados_json"),
                        ) && let Ok(v) = serde_json::from_str::<Value>(&raw)
                        {
                            raw_por_sid.insert(sid, v);
                        }
                    }
                }
            }
            for (sid, dono_json, atu, rev, no_ef_opt, area_json, pasta_json, sessao_mae) in
                pendentes_recomp
            {
                if let Some(val_s) = raw_por_sid.get(&sid) {
                    let st = recomputar_com_tabela(val_s, &tabela);
                    prontas.push((
                        sid,
                        EntradaSessaoGastoCache {
                            atualizado_em: atu,
                            gasto_rev: rev,
                            dono_sessao: dono_json,
                            no_efetivo: no_ef_opt.unwrap_or_default(),
                            area_json,
                            pasta_json,
                            sessao_mae,
                            estado: st,
                            ultimo_acesso_ms: agora_ms,
                        },
                    ));
                }
            }
        }

        if !vistas_sid.is_empty() {
            let carregadas: Vec<String> = vistas_sid.iter().cloned().collect();
            for lote in carregadas.chunks(TAMANHO_LOTE_SQL_GASTO) {
                let ph = (0..lote.len())
                    .map(|i| format!("?{}", i + 1))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql_f = format!(
                    "SELECT mae_sessao, filha_sessao FROM servico_sessoes_filhas \
                     WHERE mae_sessao IN ({ph})"
                );
                let mut q = sqlx::query(&sql_f);
                for sid in lote {
                    q = q.bind(sid);
                }
                if let Ok(rows) = q.fetch_all(pool).await {
                    for r in rows {
                        if let (Ok(m), Ok(f)) = (
                            r.try_get::<String, _>("mae_sessao"),
                            r.try_get::<String, _>("filha_sessao"),
                        ) && !m.is_empty()
                            && !f.is_empty()
                            && m != f
                        {
                            arestas_filhas.push((m, f));
                        }
                    }
                }
            }
        }

        let mut no_ids = BTreeSet::new();
        for (_, ent) in &prontas {
            if !ent.no_efetivo.is_empty() {
                no_ids.insert(ent.no_efetivo.clone());
            }
        }
        let nos_ok = carregar_nos_permitidos(pool, pessoa_casca, &no_ids).await;

        let mut sessoes = HashMap::with_capacity(prontas.len());
        let mut estados = HashMap::with_capacity(prontas.len());
        let mut filhas_sessao: HashMap<String, Vec<String>> = HashMap::new();
        for (sid, ent) in prontas {
            if !sessao_resumo_visivel_na_area(
                srv,
                pessoa_casca,
                area_id,
                &ent.dono_sessao,
                &ent.no_efetivo,
                ent.area_json.as_deref(),
                ent.pasta_json.as_deref(),
                &nos_ok,
            ) {
                continue;
            }
            if let Some(mae) = ent.sessao_mae
                && !mae.is_empty()
                && mae != sid
            {
                let ent_f = filhas_sessao.entry(mae).or_default();
                if !ent_f.iter().any(|x| x == &sid) {
                    ent_f.push(sid.clone());
                }
            }
            sessoes.insert(sid.clone(), Value::Null);
            estados.insert(sid, ent.estado);
        }

        for (m, f) in arestas_filhas {
            if sessoes.contains_key(&f) {
                let ent = filhas_sessao.entry(m).or_default();
                if !ent.iter().any(|x| x == &f) {
                    ent.push(f);
                }
            }
        }

        let semanal_20x = if sessoes.is_empty() {
            None
        } else {
            crate::gasto_semanal::base_guardada_async(pool, srv.cfg.gasto.semanal_20x_usd).await
        };

        Self {
            sessoes,
            estados,
            filhas_sessao,
            conversas,
            filhas_conversa,
            itens: HashMap::new(),
            semanal_20x,
        }
    }

    fn expandir_sessoes_de_conversa(&self, conversa_id: i64, out: &mut BTreeSet<String>) {
        let mut fila = VecDeque::new();
        let mut convs_vistas = HashSet::new();
        fila.push_back(conversa_id);
        while let Some(cid) = fila.pop_front() {
            if !convs_vistas.insert(cid) {
                continue;
            }
            if let Some(c) = self.conversas.get(&cid) {
                if let Some(ref sid) = c.sessao {
                    self.expandir_arvore_sessao(sid, out);
                }
                for s_ant in &c.sessoes_antes {
                    if !s_ant.trim().is_empty() {
                        self.expandir_arvore_sessao(s_ant, out);
                    }
                }
            }
            if let Some(filhas) = self.filhas_conversa.get(&cid) {
                for &fid in filhas {
                    fila.push_back(fid);
                }
            }
        }
    }

    fn expandir_arvore_sessao(&self, raiz_sid: &str, out: &mut BTreeSet<String>) {
        let mut fila = VecDeque::new();
        let mut vistas = HashSet::new();
        fila.push_back((raiz_sid.to_owned(), 0u8));
        while let Some((sid, prof)) = fila.pop_front() {
            if prof > MAX_PROFUNDIDADE || !vistas.insert(sid.clone()) {
                continue;
            }
            if self.sessoes.contains_key(&sid) {
                out.insert(sid.clone());
            }
            if prof < MAX_PROFUNDIDADE
                && let Some(filhas) = self.filhas_sessao.get(&sid)
            {
                for fid in filhas {
                    fila.push_back((fid.clone(), prof + 1));
                }
            }
        }
    }

    /// Calcula gasto de uma conversa (incluindo `sessoes_antes`, sub-conversas `mae_id` e sessões filhas).
    fn gasto_conversa(&self, conversa_id: i64) -> Option<GastoNumeros> {
        let mut sids = BTreeSet::new();
        self.expandir_sessoes_de_conversa(conversa_id, &mut sids);
        if sids.is_empty() {
            return None;
        }
        let mut acum = AcumuladorParcial::default();
        for sid in &sids {
            if let Some(st) = self.estados.get(sid) {
                acum.somar(&st.acum);
            }
        }
        Some(GastoNumeros::de_acumulador(&acum, Some(sids.len())))
    }

    /// Calcula detalhe de gasto de uma tarefa, somando sessões/pedidos vinculados sem duplicar.
    fn calcular_tarefa(&self, t: &Tarefa, pedidos_da_tarefa: &[i64]) -> GastoTarefaDetalhe {
        // Sessões atribuídas inteiramente (com árvore de descendentes) vs. atribuídas parcialmente
        // (quando uma única conversa longa trabalhou em várias tarefas distintas).
        let mut sids_inteiros: BTreeSet<String> = BTreeSet::new();
        let mut sids_parciais: BTreeSet<String> = BTreeSet::new();
        let mut pedidos_unicos: BTreeSet<i64> = BTreeSet::new();

        // 1) Sessões com `tarefa_id` explícito ou que tocaram esta tarefa via `turno.inicio`.
        for (sid, s) in &self.sessoes {
            let explicita = s.get("tarefa_id").and_then(Value::as_str) == Some(t.id.as_str());
            let st = self.estados.get(sid);
            let tocou = st.is_some_and(|e| {
                e.tarefas_tocadas.iter().any(|x| x == &t.id) || e.por_tarefa.contains_key(&t.id)
            });
            if explicita || tocou {
                let multi_tarefa = st.is_some_and(|e| e.tarefas_tocadas.len() > 1);
                if multi_tarefa
                    && !explicita
                    && st.is_some_and(|e| e.por_tarefa.contains_key(&t.id))
                {
                    sids_parciais.insert(sid.clone());
                } else {
                    self.expandir_arvore_sessao(sid, &mut sids_inteiros);
                }
            }
        }

        // 2) Pedidos na fila de tarefas (`PedidoTarefa.item`).
        for &item_id in pedidos_da_tarefa {
            if item_id > 0 {
                pedidos_unicos.insert(item_id);
                if let Some(it) = self.itens.get(&item_id)
                    && let Some(cid) = it.conversa_id
                {
                    self.expandir_sessoes_de_conversa(cid, &mut sids_inteiros);
                }
            }
        }

        // 3) Itens da Caixa cujo texto menciona ``Toca a tarefa `<id>` ``.
        for it in self.itens.values() {
            if extrair_tarefa_id_de_texto(&it.texto).as_deref() == Some(t.id.as_str()) {
                pedidos_unicos.insert(it.id);
                if let Some(cid) = it.conversa_id {
                    self.expandir_sessoes_de_conversa(cid, &mut sids_inteiros);
                }
            }
        }

        // 4) Owner e histórico da tarefa (`sessao_id` direto, `orquestrador-<cid>` ou `pedido #<id>`).
        if let Some(ref own) = t.owner {
            let ow = own.trim();
            if self.sessoes.contains_key(ow) {
                self.expandir_arvore_sessao(ow, &mut sids_inteiros);
            } else if let Some(cid) = extrair_conversa_id_de_owner(ow) {
                self.expandir_sessoes_de_conversa(cid, &mut sids_inteiros);
            }
        }
        for ev in &t.historico {
            if let Some(ref por) = ev.por {
                let p = por.trim();
                if self.sessoes.contains_key(p) {
                    self.expandir_arvore_sessao(p, &mut sids_inteiros);
                } else if let Some(cid) = extrair_conversa_id_de_owner(p) {
                    self.expandir_sessoes_de_conversa(cid, &mut sids_inteiros);
                }
            }
            if let Some(ref nota) = ev.nota {
                for iid in extrair_itens_ids_de_nota(nota) {
                    pedidos_unicos.insert(iid);
                    if let Some(it) = self.itens.get(&iid)
                        && let Some(cid) = it.conversa_id
                    {
                        self.expandir_sessoes_de_conversa(cid, &mut sids_inteiros);
                    }
                }
            }
        }

        // Garante que nenhuma sessão seja contada duas vezes entre inteiro e parcial.
        for sid in &sids_inteiros {
            sids_parciais.remove(sid);
        }

        let mut total = AcumuladorParcial::default();
        let mut modelos: BTreeMap<String, AcumuladorModelo> = BTreeMap::new();
        let mut por_sessao = Vec::new();

        for sid in &sids_inteiros {
            let (Some(s), Some(st)) = (self.sessoes.get(sid), self.estados.get(sid)) else {
                continue;
            };
            total.somar(&st.acum);
            for (mk, mv) in &st.por_modelo {
                let ent = modelos
                    .entry(mk.clone())
                    .or_insert_with(|| AcumuladorModelo {
                        agente: mv.agente.clone(),
                        acum: AcumuladorParcial::default(),
                    });
                if ent.agente.is_empty() && !mv.agente.is_empty() {
                    ent.agente = mv.agente.clone();
                }
                ent.acum.somar(&mv.acum);
            }
            por_sessao.push(resumo_sessao_item(sid, s, &st.acum));
        }

        for sid in &sids_parciais {
            let (Some(s), Some(st)) = (self.sessoes.get(sid), self.estados.get(sid)) else {
                continue;
            };
            let Some(parcial) = st.por_tarefa.get(&t.id) else {
                continue;
            };
            total.somar(parcial);
            // Quebra por modelo aproximada dos turnos recentes desta tarefa nesta sessão multi-tarefa.
            let agente = s.get("agente").and_then(Value::as_str).unwrap_or_default();
            for tr in st.turnos_recentes.iter().filter(|x| x.tarefa_id == t.id) {
                let ent = modelos
                    .entry(tr.modelo.clone())
                    .or_insert_with(|| AcumuladorModelo {
                        agente: agente.to_owned(),
                        acum: AcumuladorParcial::default(),
                    });
                let (ci, ce, ti, te, ts) = match tr.origem_custo.as_str() {
                    "informado" => (tr.custo_micros, 0, 1, 0, 0),
                    "estimado" => (0, tr.custo_micros, 0, 1, 0),
                    "indisponivel" => (0, 0, 0, 0, 1),
                    _ => (0, 0, 0, 0, 0),
                };
                ent.acum.somar(&AcumuladorParcial {
                    turnos: 1,
                    tokens_entrada: tr.tokens_entrada,
                    tokens_saida: tr.tokens_saida,
                    tokens_cache_lida: tr.tokens_cache_lida,
                    tokens_cache_gravada: tr.tokens_cache_gravada,
                    tokens_total: tr.tokens_total,
                    custo_informado_micros: ci,
                    custo_estimado_micros: ce,
                    turnos_informados: ti,
                    turnos_estimados: te,
                    turnos_sem_preco: ts,
                });
            }
            por_sessao.push(resumo_sessao_item(sid, s, parcial));
        }

        por_sessao.sort_by(|a, b| {
            b.custo_micros
                .cmp(&a.custo_micros)
                .then_with(|| b.tokens_total.cmp(&a.tokens_total))
                .then_with(|| a.sessao.cmp(&b.sessao))
        });

        let qtd_sessoes = sids_inteiros.len() + sids_parciais.len();
        let qtd_pedidos = pedidos_unicos.len().max(qtd_sessoes);
        GastoTarefaDetalhe {
            tarefa_id: t.id.clone(),
            titulo: t.titulo.clone(),
            resumo: GastoTarefaResumo {
                numeros: GastoNumeros::de_acumulador(&total, Some(qtd_sessoes)),
                pedidos: qtd_pedidos,
                semanal_20x: self.semanal_20x.clone(),
            },
            por_sessao,
            por_modelo: agregar_por_modelo(&modelos),
        }
    }
}

/// Enriquece a resposta JSON de `GET /api/orq/tarefas` com `gasto` em cada tarefa (aberta e concluída)
/// e `gasto_resumo` no topo.
pub async fn enriquecer_lista_tarefas_json(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    email: &str,
    area_id: &str,
    lista: &ListaTarefas,
) -> Value {
    let mut val = serde_json::to_value(lista).unwrap_or_else(|_| json!({}));
    let idx = IndiceOrqArea::carregar(srv, pool, pessoa_casca, email, area_id).await;

    let mut itens_por_tarefa: HashMap<String, Vec<i64>> = HashMap::new();
    for p in &lista.pedidos {
        if let Some(iid) = p.item {
            itens_por_tarefa
                .entry(p.tarefa.clone())
                .or_default()
                .push(iid);
        }
    }

    let mut total_area = AcumuladorParcial::default();
    let mut tarefas_com_gasto = 0usize;
    let mut sessoes_unicas_area: HashSet<String> = HashSet::new();

    for (chave, fonte) in [
        ("tarefas", &lista.tarefas),
        ("concluidas", &lista.concluidas),
    ] {
        if let Some(arr) = val.get_mut(chave).and_then(Value::as_array_mut) {
            for (slot, t) in arr.iter_mut().zip(fonte.iter()) {
                let peds = itens_por_tarefa
                    .get(&t.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let det = idx.calcular_tarefa(t, peds);
                if det.resumo.numeros.tokens_total > 0 || det.resumo.numeros.custo_micros > 0 {
                    tarefas_com_gasto += 1;
                }
                for s in &det.por_sessao {
                    if sessoes_unicas_area.insert(s.sessao.clone())
                        && let Some(st) = idx.estados.get(&s.sessao)
                    {
                        total_area.somar(&st.acum);
                    }
                }
                if let Some(obj) = slot.as_object_mut()
                    && let Ok(gv) = serde_json::to_value(&det.resumo)
                {
                    obj.insert("gasto".to_owned(), gv);
                }
            }
        }
    }

    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "gasto_resumo".to_owned(),
            json!({
                "tarefas_com_gasto": tarefas_com_gasto,
                "sessoes": sessoes_unicas_area.len(),
                "total": com_semanal_20x(json!(GastoNumeros::de_acumulador(&total_area, Some(sessoes_unicas_area.len()))), idx.semanal_20x.as_ref()),
                "semanal_20x": idx.semanal_20x,
            }),
        );
    }
    val
}

/// Detalhe de gasto para uma tarefa específica (`GET /api/orq/tarefas/{id}/gasto`).
pub async fn detalhe_gasto_tarefa(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    email: &str,
    area_id: &str,
    lista: &ListaTarefas,
    tarefa_id: &str,
) -> Option<GastoTarefaDetalhe> {
    let t = lista
        .tarefas
        .iter()
        .chain(lista.concluidas.iter())
        .find(|x| x.id == tarefa_id)?;
    let idx = IndiceOrqArea::carregar(srv, pool, pessoa_casca, email, area_id).await;
    let peds: Vec<i64> = lista
        .pedidos
        .iter()
        .filter(|p| p.tarefa == tarefa_id)
        .filter_map(|p| p.item)
        .collect();
    Some(idx.calcular_tarefa(t, &peds))
}

/// Painel consolidado de gasto por tarefa e por pedido/sessão na área (`GET /api/orq/gasto`).
pub async fn resumo_gasto_area(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    email: &str,
    area_id: &str,
    lista_tarefas: Option<&ListaTarefas>,
) -> Value {
    let idx = IndiceOrqArea::carregar(srv, pool, pessoa_casca, email, area_id).await;

    let mut total_geral = AcumuladorParcial::default();
    let mut modelos_geral: BTreeMap<String, AcumuladorModelo> = BTreeMap::new();
    let mut por_pedido: Vec<Value> = Vec::new();

    // Sessões raiz da área (sem `sessao_mae` ou cuja mãe não está nesta lista) representam pedidos.
    let raizes: Vec<&String> = idx
        .sessoes
        .iter()
        .filter(|(_, s)| {
            s.get("sessao_mae")
                .and_then(Value::as_str)
                .is_none_or(|m| !idx.sessoes.contains_key(m))
        })
        .map(|(sid, _)| sid)
        .collect();

    for st in idx.estados.values() {
        total_geral.somar(&st.acum);
        for (mk, mv) in &st.por_modelo {
            let ent = modelos_geral
                .entry(mk.clone())
                .or_insert_with(|| AcumuladorModelo {
                    agente: mv.agente.clone(),
                    acum: AcumuladorParcial::default(),
                });
            if ent.agente.is_empty() && !mv.agente.is_empty() {
                ent.agente = mv.agente.clone();
            }
            ent.acum.somar(&mv.acum);
        }
    }

    for sid in raizes {
        let Some(s) = idx.sessoes.get(sid) else {
            continue;
        };
        let mut arvore = BTreeSet::new();
        idx.expandir_arvore_sessao(sid, &mut arvore);
        let mut acum = AcumuladorParcial::default();
        let mut modelos_ped: BTreeMap<String, AcumuladorModelo> = BTreeMap::new();
        for a_sid in &arvore {
            if let Some(st) = idx.estados.get(a_sid) {
                acum.somar(&st.acum);
                for (mk, mv) in &st.por_modelo {
                    let ent = modelos_ped
                        .entry(mk.clone())
                        .or_insert_with(|| AcumuladorModelo {
                            agente: mv.agente.clone(),
                            acum: AcumuladorParcial::default(),
                        });
                    if ent.agente.is_empty() && !mv.agente.is_empty() {
                        ent.agente = mv.agente.clone();
                    }
                    ent.acum.somar(&mv.acum);
                }
            }
        }
        let item = resumo_sessao_item(sid, s, &acum);
        let origem_ped = crate::agentes_contas::classificar_origem_consumo(Some(s), &Value::Null);
        por_pedido.push(json!({
            "sessao": item.sessao,
            "titulo": item.titulo,
            "agente": item.agente,
            "modelo": item.modelo,
            "origem": origem_ped,
            "estado": s.get("estado").cloned().unwrap_or(Value::Null),
            "delegados_sessoes": arvore.len().saturating_sub(1),
            "por_modelo": agregar_por_modelo(&modelos_ped),
            "gasto": com_semanal_20x(json!(GastoNumeros::de_acumulador(&acum, Some(arvore.len()))), idx.semanal_20x.as_ref()),
        }));
    }
    por_pedido.sort_by(|a, b| {
        let ca = a["gasto"]["custo_micros"].as_u64().unwrap_or(0);
        let cb = b["gasto"]["custo_micros"].as_u64().unwrap_or(0);
        let ta = a["gasto"]["tokens_total"].as_u64().unwrap_or(0);
        let tb = b["gasto"]["tokens_total"].as_u64().unwrap_or(0);
        cb.cmp(&ca).then_with(|| tb.cmp(&ta))
    });

    let mut por_tarefa: Vec<Value> = Vec::new();
    if let Some(lista) = lista_tarefas {
        let mut itens_por_tarefa: HashMap<String, Vec<i64>> = HashMap::new();
        for p in &lista.pedidos {
            if let Some(iid) = p.item {
                itens_por_tarefa
                    .entry(p.tarefa.clone())
                    .or_default()
                    .push(iid);
            }
        }
        for t in lista.tarefas.iter().chain(lista.concluidas.iter()) {
            let peds = itens_por_tarefa
                .get(&t.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let det = idx.calcular_tarefa(t, peds);
            if det.resumo.numeros.tokens_total > 0
                || det.resumo.numeros.custo_micros > 0
                || det.resumo.pedidos > 0
            {
                por_tarefa.push(json!({
                    "tarefa_id": t.id,
                    "titulo": t.titulo,
                    "status": t.status.as_str(),
                    "gasto": det.resumo,
                }));
            }
        }
        por_tarefa.sort_by(|a, b| {
            let ca = a["gasto"]["custo_micros"].as_u64().unwrap_or(0);
            let cb = b["gasto"]["custo_micros"].as_u64().unwrap_or(0);
            let ta = a["gasto"]["tokens_total"].as_u64().unwrap_or(0);
            let tb = b["gasto"]["tokens_total"].as_u64().unwrap_or(0);
            cb.cmp(&ca).then_with(|| tb.cmp(&ta))
        });
    }

    json!({
        "ok": true,
        "area": area_id,
        "total": com_semanal_20x(json!(GastoNumeros::de_acumulador(&total_geral, Some(idx.sessoes.len()))), idx.semanal_20x.as_ref()),
        "por_modelo": agregar_por_modelo(&modelos_geral),
        "por_pedido": por_pedido,
        "por_tarefa": por_tarefa,
        "semanal_20x": idx.semanal_20x,
    })
}

/// Põe a régua `semanal_20x` dentro de um objeto `gasto` já serializado; sem base, nada muda.
pub fn com_semanal_20x(mut gasto: Value, base: Option<&crate::gasto_semanal::Semanal20x>) -> Value {
    if let Some(b) = base
        && let Some(obj) = gasto.as_object_mut()
        && let Ok(bv) = serde_json::to_value(b)
    {
        obj.insert("semanal_20x".to_owned(), bv);
    }
    gasto
}

/// Enriquece a resposta de `GET /api/orq/estado` com `gasto` em cada item da Caixa e conversa.
pub async fn enriquecer_estado_orq_json(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    email: &str,
    area_id: &str,
    val: &mut Value,
) {
    enriquecer_estado_orq_json_com_cache(srv, pool, pessoa_casca, email, area_id, val, None).await;
}

/// Versão com cache por sessão (`CacheGastoSessoes`) para o caminho quente de `GET /api/orq/estado`.
pub async fn enriquecer_estado_orq_json_com_cache(
    srv: &Srv,
    pool: &SqlitePool,
    pessoa_casca: &str,
    email: &str,
    area_id: &str,
    val: &mut Value,
    cache_sessoes: Option<&CacheGastoSessoes>,
) {
    let mut cids = BTreeSet::new();
    for chave in [
        "conversas",
        "andamento",
        "esperando",
        "concluidas",
        "paradas",
    ] {
        if let Some(arr) = val.get(chave).and_then(Value::as_array) {
            for c in arr {
                let cid = c.get("id").and_then(Value::as_i64).unwrap_or(0);
                if cid > 0 {
                    cids.insert(cid);
                }
            }
        }
    }
    for chave in ["itens", "fila"] {
        if let Some(arr) = val.get(chave).and_then(Value::as_array) {
            for it in arr {
                let cid = it
                    .get("conversa_id")
                    .or_else(|| it.get("conversaId"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if cid > 0 {
                    cids.insert(cid);
                }
            }
        }
    }
    if cids.is_empty() {
        return;
    }

    let cids_vec: Vec<i64> = cids.into_iter().collect();
    let idx = IndiceOrqArea::carregar_para_conversas(
        srv,
        pool,
        pessoa_casca,
        email,
        area_id,
        &cids_vec,
        cache_sessoes,
    )
    .await;
    if idx.sessoes.is_empty() {
        return;
    }

    // Conversas em todas as seções que carregam `{ id, ... }` no estado do Orquestrador.
    for chave in [
        "conversas",
        "andamento",
        "esperando",
        "concluidas",
        "paradas",
    ] {
        if let Some(arr) = val.get_mut(chave).and_then(Value::as_array_mut) {
            for c in arr {
                let cid = c.get("id").and_then(Value::as_i64).unwrap_or(0);
                if cid > 0
                    && let Some(g) = idx.gasto_conversa(cid)
                    && let Some(obj) = c.as_object_mut()
                    && let Ok(gv) = serde_json::to_value(g)
                {
                    obj.insert(
                        "gasto".to_owned(),
                        com_semanal_20x(gv, idx.semanal_20x.as_ref()),
                    );
                }
            }
        }
    }

    // Itens da Caixa (`itens` / `fila`): ligam pelo `conversa_id`.
    for chave in ["itens", "fila"] {
        if let Some(arr) = val.get_mut(chave).and_then(Value::as_array_mut) {
            for it in arr {
                let cid = it
                    .get("conversa_id")
                    .or_else(|| it.get("conversaId"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if cid > 0
                    && let Some(g) = idx.gasto_conversa(cid)
                    && let Some(obj) = it.as_object_mut()
                    && let Ok(gv) = serde_json::to_value(g)
                {
                    obj.insert(
                        "gasto".to_owned(),
                        com_semanal_20x(gv, idx.semanal_20x.as_ref()),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regua_semanal_20x_so_entra_com_base() {
        let base = crate::gasto_semanal::Semanal20x {
            usd: 2100.0,
            fonte: "config",
            calibrado_em: None,
        };
        let g = com_semanal_20x(json!({"custo_usd": 0.82}), Some(&base));
        assert_eq!(g["semanal_20x"]["usd"], 2100.0);
        assert_eq!(g["semanal_20x"]["fonte"], "config");
        let sem = com_semanal_20x(json!({"custo_usd": 0.82}), None);
        assert!(sem.get("semanal_20x").is_none());
        let zero = AcumuladorParcial::default();
        let lista = GastoSessaoLista {
            proprio: GastoNumeros::de_acumulador(&zero, None),
            total: GastoNumeros::de_acumulador(&zero, Some(0)),
            delegados_sessoes: 0,
            semanal_20x: None,
        };
        let v = serde_json::to_value(&lista).unwrap_or_default();
        assert!(v.get("semanal_20x").is_none(), "sem base o campo some");
        let r = GastoTarefaResumo {
            numeros: GastoNumeros::de_acumulador(&zero, None),
            pedidos: 0,
            semanal_20x: Some(base),
        };
        let v = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(v["semanal_20x"]["usd"], 2100.0);
        assert_eq!(v["pedidos"], 0);
    }

    #[test]
    fn normaliza_tokens_anthropic_e_openai_sem_contagem_dupla() {
        // Anthropic: entrada=1000 (sem cache), cache_lida=10000, cache_gravada=2000, saida=500, total=13500
        let cl = json!({
            "entrada": 1000,
            "saida": 500,
            "cache_lida": 10000,
            "cache_gravada": 2000,
            "total": 13500
        });
        let n = normalizar_tokens_turno(&cl).unwrap_or_default();
        assert_eq!(n.entrada, 1000);
        assert_eq!(n.cache_lida, 10000);
        assert_eq!(n.cache_gravada, 2000);
        assert_eq!(n.saida, 500);
        assert_eq!(n.total, 13500);

        // OpenAI/Gemini: entrada=11000 (inclui cache_lida=10000), saida=500, total=11500
        let gm = json!({
            "entrada": 11000,
            "saida": 500,
            "cache_lida": 10000,
            "total": 11500
        });
        let n2 = normalizar_tokens_turno(&gm).unwrap_or_default();
        assert_eq!(n2.entrada, 1000);
        assert_eq!(n2.cache_lida, 10000);
        assert_eq!(n2.saida, 500);
        assert_eq!(n2.total, 11500);
    }

    #[test]
    fn acumula_custo_informado_cumulativo_e_reinicio_de_processo() {
        let mut s = json!({
            "sessao": "s_1",
            "agente": "claude",
            "modelo": "opus",
            "dono_sessao": "leo"
        });
        aplicar_evento_sessao(&mut s, "sessao.aberta", &json!({"modelo": "opus"}), None);
        aplicar_evento_sessao(&mut s, "turno.inicio", &json!({"turno": "t1"}), Some("t1"));
        assert!(aplicar_evento_sessao(
            &mut s,
            "uso",
            &json!({"contexto_usado": 5000, "janela": 200000, "custo": {"valor": "0.050000", "moeda": "USD"}}),
            Some("t1"),
        ));
        // Repetição do mesmo valor cumulativo não soma duas vezes.
        assert!(!aplicar_evento_sessao(
            &mut s,
            "uso",
            &json!({"contexto_usado": 5000, "janela": 200000, "custo": {"valor": "0.050000", "moeda": "USD"}}),
            Some("t1"),
        ));
        aplicar_evento_sessao(
            &mut s,
            "turno.fim",
            &json!({"turno": "t1", "motivo": "fim", "tokens": {"entrada": 4000, "saida": 1000, "total": 5000}}),
            Some("t1"),
        );

        // Turno 2 no mesmo processo: cumulativo vai de 0.05 para 0.12 (delta 0.07).
        aplicar_evento_sessao(&mut s, "turno.inicio", &json!({"turno": "t2"}), Some("t2"));
        aplicar_evento_sessao(
            &mut s,
            "uso",
            &json!({"contexto_usado": 12000, "janela": 200000, "custo": {"valor": "0.120000", "moeda": "USD"}}),
            Some("t2"),
        );
        aplicar_evento_sessao(
            &mut s,
            "turno.fim",
            &json!({"turno": "t2", "motivo": "fim", "tokens": {"entrada": 6000, "saida": 1000, "total": 7000}}),
            Some("t2"),
        );

        // Processo reinicia (dormindo -> acorda) e novo turno reporta 0.03 (menor que 0.12 anterior!).
        aplicar_evento_sessao(
            &mut s,
            "sessao.estado",
            &json!({"estado": "dormindo"}),
            None,
        );
        aplicar_evento_sessao(&mut s, "turno.inicio", &json!({"turno": "t3"}), Some("t3"));
        aplicar_evento_sessao(
            &mut s,
            "uso",
            &json!({"contexto_usado": 15000, "janela": 200000, "custo": {"valor": "0.030000", "moeda": "USD"}}),
            Some("t3"),
        );
        aplicar_evento_sessao(
            &mut s,
            "turno.fim",
            &json!({"turno": "t3", "motivo": "fim", "tokens": {"entrada": 2500, "saida": 500, "total": 3000}}),
            Some("t3"),
        );

        let st = ler_estado(&s);
        assert_eq!(st.acum.turnos, 3);
        assert_eq!(st.acum.tokens_total, 15000);
        assert_eq!(st.acum.custo_informado_micros, 150_000); // $0.05 + $0.07 + $0.03 = $0.15
        assert_eq!(st.acum.custo_estimado_micros, 0);
        assert_eq!(st.acum.origem_custo(), "informado");
        assert_eq!(st.turnos_recentes.len(), 3);
        assert_eq!(st.turnos_recentes[0].custo_micros, 50_000);
        assert_eq!(st.turnos_recentes[1].custo_micros, 70_000);
        assert_eq!(st.turnos_recentes[2].custo_micros, 30_000);
    }

    #[test]
    fn estima_custo_pela_tabela_e_nao_inventa_para_modelo_desconhecido() {
        // Gemini 4 Neon ($3/1M entrada, $15/1M saída, cache lida 10% = $0.30/1M)
        let mut s = json!({
            "sessao": "s_ag",
            "agente": "antigravity",
            "modelo": "gemini-4-neon",
            "dono_sessao": "leo"
        });
        aplicar_evento_sessao(
            &mut s,
            "turno.fim",
            &json!({
                "turno": "t1",
                "motivo": "fim",
                "tokens": {
                    "entrada": 1_000_000,
                    "saida": 100_000,
                    "cache_lida": 1_000_000,
                    "total": 2_100_000
                }
            }),
            Some("t1"),
        );
        let st = ler_estado(&s);
        // 1M * $3 + 1M * $0.30 + 0.1M * $15 = $3.00 + $0.30 + $1.50 = $4.80
        assert_eq!(st.acum.custo_estimado_micros, 4_800_000);
        assert_eq!(st.acum.origem_custo(), "estimado");

        // Modelo sem preço cadastrado -> origem "indisponivel", sem inventar 0 como estimado.
        let mut s2 = json!({
            "sessao": "s_unk",
            "agente": "codex",
            "modelo": "modelo-futuro-xyz",
            "dono_sessao": "leo"
        });
        aplicar_evento_sessao(
            &mut s2,
            "turno.fim",
            &json!({"turno": "t1", "motivo": "fim", "tokens": {"entrada": 5000, "saida": 1000, "total": 6000}}),
            Some("t1"),
        );
        let st2 = ler_estado(&s2);
        assert_eq!(st2.acum.tokens_total, 6000);
        assert_eq!(st2.acum.custo_total_micros(), 0);
        assert_eq!(st2.acum.origem_custo(), "indisponivel");
    }

    #[test]
    fn extrai_tarefa_id_do_pedido_canonico() {
        let t = "Toca a tarefa `nucleo-custo-20261203` da fila (operacao/tarefas, agora em prontas): Custo";
        assert_eq!(
            extrair_tarefa_id_de_texto(t).as_deref(),
            Some("nucleo-custo-20261203")
        );
        assert_eq!(extrair_tarefa_id_de_texto("Ola mundo"), None);
    }

    #[test]
    fn resolve_precos_gemini_4_no_opencode_v2() {
        let tab = TabelaPrecos::curada();
        let carbon = tab
            .resolver("opencode", "google-ai-plan/gemini-4-carbon")
            .expect("gemini-4-carbon");
        assert_eq!(carbon.entrada_por_1m, 4.0);
        assert_eq!(carbon.saida_por_1m, 20.0);

        let neon = tab
            .resolver("opencode", "google/gemini-4-neon")
            .expect("gemini-4-neon");
        assert_eq!(neon.entrada_por_1m, 3.0);
        assert_eq!(neon.saida_por_1m, 15.0);

        let hydro = tab
            .resolver("opencode", "google-ai-plan/gemini-4-hydrogen")
            .expect("gemini-4-hydrogen");
        assert_eq!(hydro.entrada_por_1m, 1.5);
        assert_eq!(hydro.saida_por_1m, 7.5);

        let lite = tab
            .resolver("opencode", "google-ai-plan/gemini-3.5-flash-lite")
            .expect("gemini-3.5-flash-lite");
        assert_eq!(lite.entrada_por_1m, 0.30);
        assert_eq!(lite.saida_por_1m, 2.50);
    }

    #[test]
    fn resolve_precos_claude_56_com_cache_005() {
        let tab = TabelaPrecos::curada();
        for (modelo, exp_in, exp_out) in [
            ("claude-opus-5-6", 4.0, 20.0),
            ("claude-opus-5-6-20261221", 4.0, 20.0),
            ("anthropic/claude-opus-5-6", 4.0, 20.0),
            ("claude-sonnet-5-6", 2.0, 10.0),
            ("claude-sonnet-5-6-20261221", 2.0, 10.0),
        ] {
            let p = tab.resolver("claude", modelo).expect(modelo);
            assert_eq!(p.entrada_por_1m, exp_in, "{modelo}");
            assert_eq!(p.saida_por_1m, exp_out, "{modelo}");
            assert_eq!(p.mult_cache_lida, 0.05, "{modelo}");
            assert_eq!(p.mult_cache_gravada, 1.25, "{modelo}");
        }
        // Histórico 5.5 preservado
        let opus_55 = tab.resolver("claude", "claude-opus-5-5").expect("opus 5.5");
        assert_eq!(opus_55.entrada_por_1m, 4.0);
        assert_eq!(opus_55.saida_por_1m, 20.0);
        let sonnet_55 = tab
            .resolver("claude", "claude-sonnet-5-5")
            .expect("sonnet 5.5");
        assert_eq!(sonnet_55.entrada_por_1m, 2.0);
        assert_eq!(sonnet_55.saida_por_1m, 10.0);
    }
}
