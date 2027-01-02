//! Catálogo de benchmarks, resolução de modelo por especialidade com trava cross-model,
//! fila de reserva por limite, sincronização Kaggle Benchmarks + Artificial Analysis e persistência em `nucleo.db`.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqliteConnection, SqlitePool};

use crate::tx::tx_imediata;

pub const ESPECIALIDADES: &[&str] = &[
    "frontend_ui",
    "arquitetura",
    "backend_sql",
    "revisao_cross",
    "copy_conteudo",
    "midia_video",
    "pesquisa",
    "triagem",
    "sem_censura",
    "geral",
];

pub const PERFIS_BENCHMARK: &[&str] = &["desempenho", "custo_beneficio"];

pub const HARNESSES: &[&str] = &[
    "claude",
    "antigravity",
    "grok",
    "codex",
    "opencode",
    "deepseek",
];

/// Níveis de esforço canônicos aceitos pelos validadores do núcleo.
///
/// Divergência intencional do oráculo TS legado (`oraculos/benchmarks.cases.jsonl`):
/// inclui `"persistent"` (nível 6, acima de `"max"`), exigido por agentes com esforço
/// de raciocínio prolongado (ex.: Codex `0.177.1` / `GPT-6.3-Astra`), preservando os
/// níveis `low`..`max` (1..=5) do oráculo legado.
pub const ESFORCOS_VALIDOS: &[&str] = &["low", "medium", "high", "xhigh", "max", "persistent"];

pub const FAMILIA_DA_CASA: &str = "anthropic";
pub const MAX_RESERVA: usize = 5;
pub const MAX_MODELOS_ARTIFICIAL_ANALYSIS: usize = 5_000;
pub const MAX_NOME_MODELO_AA_CHARS: usize = 160;
pub const MAX_LINHAS_KAGGLE: usize = 2_000;
pub const MAX_NOME_MODELO_KAGGLE_CHARS: usize = 160;
pub const URL_BASE_KAGGLE_BENCHMARKS: &str = "https://www.kaggle.com/api/v1/benchmarks";
pub const URL_BASE_LMARENA_HF: &str = "https://datasets-server.huggingface.co/filter";
pub const MAX_LINHAS_LMARENA: usize = 500;
pub const MIN_AMOSTRA_TELEMETRIA_INTERNA: usize = 5;
pub const JANELA_TELEMETRIA_INTERNA_MS: i64 = 30 * 86_400 * 1_000;
pub const PESO_MAX_TELEMETRIA_INTERNA: f64 = 0.20;
pub const URL_CATALOGO_LYBER: &str = "https://api.lyber.ai/v1/catalog";
pub const MAX_MODELOS_LYBER: usize = 500;

#[inline]
fn chave_f64_finita(v: f64) -> f64 {
    if !v.is_finite() {
        f64::NEG_INFINITY
    } else if v == 0.0 {
        0.0
    } else {
        v
    }
}

#[inline]
fn cmp_desc_f64(a: f64, b: f64) -> Ordering {
    chave_f64_finita(b).total_cmp(&chave_f64_finita(a))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfilBenchmark {
    #[default]
    Desempenho,
    CustoBeneficio,
}

impl PerfilBenchmark {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desempenho => "desempenho",
            Self::CustoBeneficio => "custo_beneficio",
        }
    }

    pub fn parsear(s: &str) -> Option<Self> {
        match s.trim() {
            "desempenho" => Some(Self::Desempenho),
            "custo_beneficio" => Some(Self::CustoBeneficio),
            _ => None,
        }
    }
}

pub fn rotulo_especialidade(esp: &str) -> &'static str {
    match esp {
        "frontend_ui" => "Frontend / UI / Design",
        "arquitetura" => "Arquitetura & Incidentes",
        "backend_sql" => "Backend / Workers / SQL",
        "revisao_cross" => "Revisão Cross-Model",
        "copy_conteudo" => "Copy, Reels & Suporte",
        "midia_video" => "Vídeo, VSL, Motion & Imagem",
        "pesquisa" => "Pesquisa Web & Social",
        "triagem" => "Triagem, Web & Tarefas Simples",
        "sem_censura" => "Sem Censura / Red Team & Lotes DSH",
        "geral" => "Geral / Coordenação",
        _ => "Geral",
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaRanking {
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esforco_economico: Option<String>,
    pub nome: String,
    pub score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elo: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_in: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_out: Option<f64>,
    pub motivo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixado: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaRankingEnriquecida {
    #[serde(flatten)]
    pub entrada: EntradaRanking,
    pub custo: f64,
    pub eficiencia: f64,
    pub esforco_ativo: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PropostaBenchmark {
    pub especialidade: String,
    pub atual: EntradaRanking,
    pub sugerido: EntradaRanking,
    pub fonte: String,
    pub motivo: String,
    pub em: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemCatalogoModelo {
    pub harness: String,
    pub modelo: String,
    pub nome: String,
    pub esforco_padrao: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_in: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_out: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemCatalogoConta {
    #[serde(flatten)]
    pub item: ItemCatalogoModelo,
    pub conferido: bool,
    pub esforcos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcaoDaConta {
    pub valor: String,
    pub nome: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcoesAgente {
    pub modelos: Vec<OpcaoDaConta>,
    pub esforcos: Vec<OpcaoDaConta>,
}

pub type OpcoesAgentes = HashMap<String, OpcoesAgente>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FuncionarioModeloRef {
    pub modo_modelo: String,
    pub especialidade: String,
    pub papel: String,
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub conta: String,
    pub fallback_harness: String,
    pub fallback_modelo: String,
}

#[derive(Debug, Clone)]
pub struct OpcoesResolverModelo<'a> {
    pub autor_harness: Option<&'a str>,
    pub autor_modelo: Option<&'a str>,
    pub limitados: Option<&'a HashSet<String>>,
    pub perfil: PerfilBenchmark,
    /// Espelho de `mesmaFamiliaSeNada !== false` no TS: quando `true` (padrão), se o
    /// revisor não tiver outra família livre e o padrão dele também estiver bloqueado, cai para
    /// o primeiro modelo livre do ranking (mesma família do autor, avisando no motivo) em vez
    /// de devolver o padrão esgotado. `reserva_do_funcionario` passa `false`.
    pub mesma_familia_se_nada: bool,
}

impl Default for OpcoesResolverModelo<'_> {
    fn default() -> Self {
        Self {
            autor_harness: None,
            autor_modelo: None,
            limitados: None,
            perfil: PerfilBenchmark::Desempenho,
            mesma_familia_se_nada: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolucaoModelo {
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub conta: String,
    pub origem: String,
    pub motivo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemReserva {
    pub agente: String,
    pub modelo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esforco: Option<String>,
}

/// M1: o que a conta da pessoa oferece no nó da conversa, para a reserva de modelos.
/// `provedores`: os agentes em que ela tem conta ao alcance (sem conta, o agente não entra);
/// `opcoes`: os modelos e esforços medidos por agente (agente com conta e sem medição: o
/// modelo não é conferido, como em [`problema_na_escolha`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContaDaPessoa {
    pub opcoes: OpcoesAgentes,
    pub provedores: HashSet<String>,
}

impl ContaDaPessoa {
    /// O item nasceria nesta conta: tem modelo (a marca "girar contas" do Orquestrador antigo
    /// não vale aqui: a fila de contas é do failover), o agente tem conta e, medido, o modelo.
    pub fn serve(&self, item: &ItemReserva) -> bool {
        !item.modelo.trim().is_empty()
            && self.provedores.contains(&item.agente)
            && problema_na_escolha(&self.opcoes, &item.agente, &item.modelo, "").is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaBenchmarkManual {
    #[serde(default)]
    pub restaurar: bool,
    pub harness: Option<String>,
    pub modelo: Option<String>,
    pub esforco: Option<String>,
    pub esforco_economico: Option<String>,
    #[serde(default)]
    pub promover: bool,
    pub nome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MudancaBenchmarkAuto {
    pub especialidade: String,
    pub de: String,
    pub para: String,
    pub motivo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoSincronizacaoBenchmarks {
    pub lidos: usize,
    pub mapeados: usize,
    pub propostas: usize,
    #[serde(default)]
    pub aplicadas: usize,
    #[serde(default)]
    pub mudancas: Vec<MudancaBenchmarkAuto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalaKaggle {
    Percentual,
    Razao,
    Elo,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FonteBoardKaggle {
    pub slug: &'static str,
    pub titulo: &'static str,
    pub task: Option<&'static str>,
    pub peso: f64,
    pub escala: EscalaKaggle,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FonteBoardLmarena {
    pub config: &'static str,
    pub titulo: &'static str,
    pub peso: f64,
    pub escala: EscalaKaggle,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DadosModeloAA {
    pub entrada: EntradaRanking,
    pub coding_index: Option<f64>,
    pub math_index: Option<f64>,
    pub terminal_bench: Option<f64>,
    pub tokens_por_segundo: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TelemetriaInternaModelo {
    pub total: usize,
    pub concluidas: usize,
    pub falhas: usize,
    pub trocas_limite: usize,
    pub entregas_no_ar: usize,
    pub entregas_falhas: usize,
    pub nota: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FonteBenchmarkInfo {
    pub slug: String,
    pub titulo: String,
    pub url: String,
    pub peso: f64,
    pub escala: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EntradaKaggle {
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub nome: String,
    pub nota_normalizada: f64,
    pub valor_bruto: f64,
    pub elo_bruto: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoSincronizacaoCompleta {
    pub boards_consultados: usize,
    pub boards_com_sucesso: usize,
    pub linhas_lidas_kaggle: usize,
    #[serde(default)]
    pub lmarena_boards_consultados: usize,
    #[serde(default)]
    pub lmarena_boards_com_sucesso: usize,
    #[serde(default)]
    pub linhas_lidas_lmarena: usize,
    pub modelos_aa_lidos: usize,
    #[serde(default)]
    pub modelos_lyber_lidos: usize,
    #[serde(default)]
    pub modelos_telemetria_interna: usize,
    pub mapeados: usize,
    pub propostas: usize,
    #[serde(default)]
    pub aplicadas: usize,
    #[serde(default)]
    pub mudancas: Vec<MudancaBenchmarkAuto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeloLyberCatalogo {
    pub id: String,
    pub nome: String,
    pub ready: bool,
    pub zdr_elegivel: bool,
    pub contexto: Option<u64>,
    pub imagem: bool,
    pub esforco: String,
    pub esforco_economico: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_in: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preco_out: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoSincronizacaoLyber {
    pub lidos: usize,
    pub ativos: usize,
    pub adicionados: usize,
    pub atualizados: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoLyber {
    pub mudou: bool,
    pub benchmarks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoNeon {
    pub mudou: bool,
    pub benchmarks: usize,
    pub funcionarios: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoRevisaoSemGrok {
    pub mudou: bool,
    pub benchmarks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoClaude56 {
    pub mudou: bool,
    pub benchmarks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoCalibracaoHeliumElo {
    pub mudou: bool,
    pub benchmarks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMigracaoFuncionariosHelium {
    pub mudou: bool,
    pub funcionarios: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkLinha {
    pub especialidade: String,
    pub fonte: String,
    pub ranking: Vec<EntradaRanking>,
    pub proposta: Option<PropostaBenchmark>,
    pub atualizado_em: i64,
}

// ── Catálogo calibrado padrão (sem gemini-4-carbon) ─────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn er(
    harness: &str,
    modelo: &str,
    esforco: &str,
    esforco_economico: &str,
    nome: &str,
    score: f64,
    elo: Option<f64>,
    preco_in: Option<f64>,
    preco_out: Option<f64>,
    motivo: &str,
) -> EntradaRanking {
    EntradaRanking {
        harness: harness.to_owned(),
        modelo: modelo.to_owned(),
        esforco: esforco.to_owned(),
        esforco_economico: Some(esforco_economico.to_owned()),
        nome: nome.to_owned(),
        score,
        elo,
        preco_in,
        preco_out,
        motivo: motivo.to_owned(),
        fixado: None,
    }
}

pub fn benchmark_padrao(especialidade: &str) -> (&'static str, Vec<EntradaRanking>) {
    match especialidade {
        "frontend_ui" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "medium",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 absoluto no Artificial Analysis v5.1 (64.8 em Max; 62.0 em Xhigh; 61.2 em High) por metade do preço do Fable ($4/$20 vs $8/$40).",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "#3 geral no Artificial Analysis v5.1 (61.6 em Max; 59.0 em Xhigh; 58.1 em High); referência consolidada em UI/Design.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "59.1 no Artificial Analysis v5.1 (Xhigh; 56.8 em High; $3/$15); ótimo fallback cross-family em frontend.",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "59.1 no Artificial Analysis v5.1 (Max; 57.4 em Xhigh; 54.2 em High) a $2/$10 — líder em custo-benefício entre modelos de fronteira.",
                ),
            ],
        ),
        "arquitetura" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "high",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 absoluto no Artificial Analysis v5.1 (64.8 em Max; 62.0 em Xhigh; Terminal-Bench 4.1 73.2%); arquitetura e sistemas complexos a $4/$20.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "61.6 no Artificial Analysis v5.1 (Max; HLE Diamond 80.2%; GDPval 1833); reserva de máxima profundidade.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "59.1 no Artificial Analysis v5.1 (Xhigh; 56.8 em High; $3/$15); fallback cross-family.",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "59.1 no Artificial Analysis v5.1 (Max; 57.4 em Xhigh; 54.2 em High) a $2/$10 — campeão de inteligência/cota.",
                ),
            ],
        ),
        "backend_sql" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "medium",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 absoluto no Artificial Analysis v5.1 (64.8 em Max; Terminal-Bench 4.1 73.2%; FrontierCode 53.2% em Xhigh/High) a $4/$20 pra engenharia e SQL.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "61.6 no Artificial Analysis v5.1 (Max; 59.0 em Xhigh) pra refatorações difíceis e raciocínio profundo.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "59.1 no Artificial Analysis v5.1 (Xhigh; 56.8 em High) a $3/$15; fallback cross-family que alivia cota do Claude.",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "59.1 no Artificial Analysis v5.1 (Max; 54.2 em High com FrontierCode 52.4%) a $2/$10 — campeão de custo-benefício.",
                ),
            ],
        ),
        "revisao_cross" => (
            "artificial_analysis_cross_model_2026-12",
            vec![
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "Revisor cross-model #1 contra código feito no Claude (59.1 no AA v5.1 em Xhigh; 56.8 em High).",
                ),
                er(
                    "claude",
                    "opus",
                    "max",
                    "high",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "Revisor cross-model #1 absoluto (64.8 no AA v5.1 em Max; $4/$20) quando o autor usou Gemini ou Codex.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "Revisor cross-model de reserva (61.6 no AA v5.1 em Max) quando o autor usou Gemini ou Codex.",
                ),
            ],
        ),
        "copy_conteudo" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "medium",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 absoluto no Artificial Analysis v5.1 (64.8 em Max; GDPval 1766) em escrita estratégica e copy complexa a $4/$20.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "61.6 no Artificial Analysis v5.1 (Max; GDPval 1833) em copy longa e persuasão complexa.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "Alto desempenho (59.1 no AA v5.1 em Xhigh; 56.8 em High) com ótimo equilíbrio de custo ($3/$15).",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "59.1 no AA v5.1 (Max; GDPval 1801) a $2/$10 — excelente PT-BR e aderência à marca com baixo consumo de cota.",
                ),
                er(
                    "grok",
                    "grok-4.7",
                    "high",
                    "medium",
                    "Grok 4.7",
                    34.0,
                    None,
                    Some(2.0),
                    Some(6.0),
                    "Fallback criativo pra memes e pautas quentes.",
                ),
            ],
        ),
        "midia_video" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "medium",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 no Artificial Analysis v5.1 (64.8 em Max; $4/$20) pra direção de cena, Remotion/HyperFrames, VSL e motion graphics.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "61.6 no AA v5.1 (Max; 58.1 em High) pra direção de cena complexa e VSL.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "Multimodal rápido (59.1 no AA v5.1 em Xhigh; 56.8 em High) e fallback cross-family.",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "Ágil e econômico (59.1 em Max; 54.2 em High; $2/$10) pra cortes rápidos, banners, thumbs e tarefas rotineiras de mídia.",
                ),
            ],
        ),
        "pesquisa" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "grok",
                    "grok-4.7",
                    "high",
                    "medium",
                    "Grok 4.7",
                    34.0,
                    Some(1420.0),
                    Some(2.0),
                    Some(6.0),
                    "Acesso nativo a X/web em tempo real.",
                ),
                er(
                    "claude",
                    "opus",
                    "max",
                    "high",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "Máxima profundidade analítica e síntese técnica (64.8 no AA v5.1 em Max; $4/$20).",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "Alta profundidade analítica (61.6 no AA v5.1 em Max; HLE Diamond 80.2%).",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "Síntese longa e pesquisa técnica com ótimo custo-benefício (59.1 no AA v5.1 em Xhigh; 56.8 em High; $3/$15).",
                ),
            ],
        ),
        "triagem" => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "sonnet",
                    "high",
                    "low",
                    "Claude Sonnet 5.6",
                    54.2,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "Alta precisão (54.2 em High; 49.1 em Medium; 45.9 em Low) em uso de ferramentas, navegador e triagem operacional a $2/$10.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "medium",
                    "low",
                    "Gemini 4 Neon",
                    50.5,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "Reserva cross-family (50.5 em Medium no AA v5.1) em tarefas web simples e triagem operacional.",
                ),
                er(
                    "claude",
                    "haiku",
                    "max",
                    "low",
                    "Claude Haiku 5.5",
                    34.1,
                    None,
                    Some(0.1),
                    Some(0.5),
                    "Campeão de inteligência/cota ($0.10/$0.50; 34.1 em Max vs 31.2 em Xhigh no AA v5.1).",
                ),
            ],
        ),
        "sem_censura" => (
            "lyber_abliterated_2026-12",
            vec![
                er(
                    "deepseek",
                    "lyber:kimi-k31-pro-abliterated",
                    "high",
                    "low",
                    "Kimi K3.1 Pro (DSH)",
                    54.0,
                    None,
                    Some(4.0),
                    Some(15.0),
                    "#1 sem censura em copy PT-BR direta, raciocínio denso, visão (64 tok/img) e response_format: json_object (ZDR, 1M ctx, 262k saída).",
                ),
                er(
                    "deepseek",
                    "lyber:cyberseek-1214",
                    "high",
                    "low",
                    "CyberSeek 1214 (DSH)",
                    53.0,
                    None,
                    Some(0.33),
                    Some(1.33),
                    "Foco em cibersegurança, red team e código sem filtro (Full ZDR, $0.33/$1.33, 1.04M ctx, 262k saída, visão, CVE-Bench 67,5%).",
                ),
                er(
                    "deepseek",
                    "lyber:deepseek-v4.1-flash-1214-abliterated",
                    "high",
                    "low",
                    "DeepSeek V4.1 Flash 1214 (DSH)",
                    52.5,
                    None,
                    Some(0.30),
                    Some(1.20),
                    "Campeão de custo-benefício sem censura com ZDR ($0.30/$1.20; substitui o aposentado 1017; visão, 1M ctx, 262k saída, thinking_token_budget).",
                ),
                er(
                    "deepseek",
                    "lyber:ergo-abliterated",
                    "high",
                    "high",
                    "Ergo Abliterated (DSH)",
                    49.0,
                    None,
                    Some(1.10),
                    Some(3.33),
                    "Raciocínio longo só texto com ZDR ($1.10/$3.33; 1M ctx, 131k saída; reasoning sempre ligado em high).",
                ),
                er(
                    "grok",
                    "grok-4.7",
                    "high",
                    "medium",
                    "Grok 4.7",
                    35.2,
                    None,
                    Some(2.0),
                    Some(6.0),
                    "Reserva de outra família caso a Lyber AI oscile ou fique fora do ar.",
                ),
            ],
        ),
        _ => (
            "artificial_analysis_2026-12",
            vec![
                er(
                    "claude",
                    "opus",
                    "max",
                    "medium",
                    "Claude Opus 5.6",
                    64.8,
                    None,
                    Some(4.0),
                    Some(20.0),
                    "#1 absoluto no Artificial Analysis v5.1 (64.8 em Max; AutomationBench-AA 91.8%; $4/$20) pra coordenação e tarefas complexas.",
                ),
                er(
                    "claude",
                    "fable",
                    "max",
                    "high",
                    "Claude Fable 5.2",
                    61.6,
                    None,
                    Some(8.0),
                    Some(40.0),
                    "61.6 no AA v5.1 (Max) pra raciocínio prolongado e planejamento complexo.",
                ),
                er(
                    "antigravity",
                    "gemini-4-neon",
                    "xhigh",
                    "high",
                    "Gemini 4 Neon",
                    59.1,
                    None,
                    Some(3.0),
                    Some(15.0),
                    "59.1 no AA v5.1 (Xhigh; 56.8 em High; $3/$15); fallback imediato cross-family.",
                ),
                er(
                    "claude",
                    "sonnet",
                    "max",
                    "high",
                    "Claude Sonnet 5.6",
                    59.1,
                    None,
                    Some(2.0),
                    Some(10.0),
                    "59.1 em Max (54.2 em High) a $2/$10 — campeão do perfil inteligência/cota pro dia a dia.",
                ),
            ],
        ),
    }
}

pub fn catalogo_modelos_curado() -> Vec<ItemCatalogoModelo> {
    let cm =
        |h: &str, m: &str, n: &str, e: &str, s: Option<f64>, pi: Option<f64>, po: Option<f64>| {
            ItemCatalogoModelo {
                harness: h.to_owned(),
                modelo: m.to_owned(),
                nome: n.to_owned(),
                esforco_padrao: e.to_owned(),
                score: s,
                preco_in: pi,
                preco_out: po,
            }
        };
    vec![
        cm(
            "claude",
            "opus",
            "Claude Opus 5.6",
            "max",
            Some(64.8),
            Some(4.0),
            Some(20.0),
        ),
        cm(
            "claude",
            "fable",
            "Claude Fable 5.2",
            "max",
            Some(61.6),
            Some(8.0),
            Some(40.0),
        ),
        cm(
            "claude",
            "sonnet",
            "Claude Sonnet 5.6",
            "max",
            Some(59.1),
            Some(2.0),
            Some(10.0),
        ),
        cm(
            "claude",
            "haiku",
            "Claude Haiku 5.5",
            "max",
            Some(34.1),
            Some(0.1),
            Some(0.5),
        ),
        cm(
            "antigravity",
            "gemini-4-neon",
            "Gemini 4 Neon",
            "xhigh",
            Some(59.1),
            Some(3.0),
            Some(15.0),
        ),
        cm(
            "antigravity",
            "gemini-helium",
            "Gemini Helium",
            "xhigh",
            Some(55.0),
            Some(1.5),
            Some(7.5),
        ),
        cm(
            "antigravity",
            "gemini-pro-orchestrator-neon",
            "Orchestrator (Neon)",
            "xhigh",
            Some(60.5),
            Some(3.0),
            Some(15.0),
        ),
        cm(
            "antigravity",
            "gemini-4-hydrogen",
            "Gemini 4 Hydrogen",
            "high",
            Some(46.8),
            Some(1.5),
            Some(7.5),
        ),
        cm(
            "grok",
            "grok-4.7",
            "Grok 4.7",
            "high",
            Some(34.0),
            Some(2.0),
            Some(6.0),
        ),
        cm(
            "grok",
            "grok-4.7-build-fast",
            "Grok 4.7 Fast",
            "low",
            Some(31.1),
            Some(0.5),
            Some(1.5),
        ),
        cm(
            "codex",
            "gpt-6.3-astra",
            "GPT-6.3 Astra (Codex)",
            "persistent",
            Some(61.5),
            Some(8.0),
            Some(40.0),
        ),
        cm(
            "codex",
            "gpt-6.2-astra",
            "GPT-6.2 Astra (Codex)",
            "xhigh",
            Some(61.0),
            Some(3.0),
            Some(12.0),
        ),
        cm(
            "codex",
            "gpt-6.1-sol",
            "GPT-6.1 Sol (Codex)",
            "max",
            Some(58.0),
            Some(2.5),
            Some(10.0),
        ),
        cm(
            "codex",
            "gpt-6-astra",
            "GPT-6 Astra (Codex)",
            "max",
            Some(56.9),
            Some(3.0),
            Some(15.0),
        ),
        cm(
            "codex",
            "gpt-6.2-sol",
            "GPT-6.2 Sol (Codex)",
            "xhigh",
            Some(53.8),
            Some(2.0),
            Some(10.0),
        ),
        cm(
            "deepseek",
            "deepseek-r2",
            "DeepSeek R2",
            "high",
            None,
            None,
            None,
        ),
        cm(
            "deepseek",
            "lyber:kimi-k31-pro-abliterated",
            "Kimi K3.1 Pro (DSH)",
            "high",
            Some(54.0),
            Some(4.0),
            Some(15.0),
        ),
        cm(
            "deepseek",
            "lyber:cyberseek-1214",
            "CyberSeek 1214 (DSH)",
            "high",
            Some(53.0),
            Some(0.33),
            Some(1.33),
        ),
        cm(
            "deepseek",
            "lyber:deepseek-v4.1-flash-1214-abliterated",
            "DeepSeek V4.1 Flash 1214 (DSH)",
            "high",
            Some(52.5),
            Some(0.30),
            Some(1.20),
        ),
        cm(
            "deepseek",
            "lyber:ergo-abliterated",
            "Ergo Abliterated (DSH)",
            "high",
            Some(49.0),
            Some(1.10),
            Some(3.33),
        ),
        cm(
            "deepseek",
            "lyber:qwen4-35b-a3b-abliterated",
            "Qwen4 35B A3B (DSH · sem ZDR)",
            "high",
            Some(44.0),
            Some(0.04),
            Some(0.15),
        ),
        cm(
            "opencode",
            "auto",
            "OpenCode (padrão)",
            "high",
            None,
            None,
            None,
        ),
        cm(
            "opencode",
            "lyber/deepseek-v4.1-flash-1214-abliterated",
            "DeepSeek V4.1 Flash 1214 (Lyber)",
            "high",
            Some(52.5),
            Some(0.30),
            Some(1.20),
        ),
        cm(
            "opencode",
            "lyber/cyberseek-1214",
            "CyberSeek 1214 (Lyber)",
            "high",
            Some(53.0),
            Some(0.33),
            Some(1.33),
        ),
        cm(
            "opencode",
            "lyber/kimi-k31-pro-abliterated",
            "Kimi K3.1 Pro (Lyber)",
            "high",
            Some(54.0),
            Some(4.0),
            Some(15.0),
        ),
        cm(
            "opencode",
            "lyber/qwen4-35b-a3b-abliterated",
            "Qwen4 35B A3B (Lyber · sem ZDR)",
            "high",
            Some(44.0),
            Some(0.04),
            Some(0.15),
        ),
    ]
}

// ── Funções puras (oráculo TS N/N + divergência intencional `persistent` P0-R1) ─────────────
//
// Divergência intencional do oráculo TS legado (`oraculos/benchmarks.cases.jsonl`), toda ela
// para aceitar `persistent`, o esforço prolongado que o motor ACP anuncia dinamicamente
// (ex.: Codex `0.177.1` / `GPT-6.3-Astra`):
// - `nivel_esforco` dá `"persistent" => 6`, acima de `"max" => 5`; por tabela,
//   `esforco_que_cabe` e `catalogo_da_conta` passam a enxergar o nível. Os legados (`low`=1,
//   `medium`=2, `high`=3, `xhigh`=4, `max`=5, `""`/inválido=0) seguem idênticos ao TS;
// - `ordenar_ranking_por_perfil`, no custo-benefício sem esforço econômico, rebaixa
//   `persistent` para `medium`, como já fazia com `max` e `xhigh`;
// - `esforco_do_nome_aa` reconhece `(persistent` no nome do modelo.
//
// Sem `trim`, como o `nivelEsforco` do TS (`String(e || '').toLowerCase()`): `" max"`,
// `"max "` e `"max\n"` dão 0 nos dois (TS do SO em `e99bec142`, rodado em 12/12/2026). O
// porte anterior aparava e dava 5; tirar o `trim` devolve a paridade, não é regressão.
//
// Maiúsculas valem aqui (`"HIGH"` = 3, como no oráculo) porque a função só ordena níveis.
// Quem valida entrada compara com `ESFORCOS_VALIDOS` sem dobrar maiúsculas: `"HIGH"` tem
// nível, mas é recusado na fronteira.

pub fn nivel_esforco(e: Option<&str>) -> u8 {
    let s = e.unwrap_or("");
    if s.eq_ignore_ascii_case("persistent") {
        6
    } else if s.eq_ignore_ascii_case("max") {
        5
    } else if s.eq_ignore_ascii_case("xhigh") {
        4
    } else if s.eq_ignore_ascii_case("high") {
        3
    } else if s.eq_ignore_ascii_case("medium") {
        2
    } else if s.eq_ignore_ascii_case("low") {
        1
    } else {
        0
    }
}

pub fn normalizar_id_modelo(modelo: Option<&str>) -> String {
    let s = modelo.unwrap_or("").trim();
    if !s.starts_with('[') {
        return s.to_owned();
    }
    if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(s)
        && arr.len() == 2
        && let (Some(a), Some(b)) = (arr[0].as_str(), arr[1].as_str())
        && !a.is_empty()
        && !b.is_empty()
    {
        return format!("{a}:{b}");
    }
    s.to_owned()
}

pub fn dividir_modelo(spec: Option<&str>) -> (String, String) {
    let s = spec.unwrap_or("").trim();
    if s.is_empty() {
        return (String::new(), String::new());
    }
    if let Some(idx) = s.find('/')
        && idx > 0
        && idx < s.len() - 1
    {
        return (
            s[..idx].to_ascii_lowercase(),
            normalizar_id_modelo(Some(&s[idx + 1..])),
        );
    }
    (String::new(), normalizar_id_modelo(Some(s)))
}

pub fn com_agente_conhecido(v: &str) -> bool {
    let partes: Vec<&str> = v.split('/').collect();
    match partes.as_slice() {
        [_] => true,
        [ag, m] => HARNESSES.contains(ag) && !m.is_empty(),
        // OpenCode usa IDs compostos `provedor/modelo` (ex.: `opencode/lyber/cyberseek-1214`).
        ["opencode", prov, m] => !prov.is_empty() && !m.is_empty(),
        _ => false,
    }
}

pub fn ler_opcoes_agentes(cru: Option<&str>) -> OpcoesAgentes {
    let parsed: serde_json::Value = cru
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let Some(obj) = parsed.as_object() else {
        return OpcoesAgentes::new();
    };
    let extrair_lista = |v: Option<&serde_json::Value>| -> Vec<OpcaoDaConta> {
        let Some(arr) = v.and_then(|x| x.as_array()) else {
            return Vec::new();
        };
        arr.iter()
            .filter_map(|item| {
                let m = item.as_object()?;
                let valor = m.get("valor")?.as_str()?.to_owned();
                let nome = m
                    .get("nome")
                    .and_then(|n| n.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| valor.clone());
                Some(OpcaoDaConta { valor, nome })
            })
            .collect()
    };

    let mut saida = OpcoesAgentes::new();
    if let Some(ag) = obj.get("agentes").and_then(|x| x.as_object()) {
        for (harness, v) in ag {
            let modelos = extrair_lista(v.get("modelos"));
            let esforcos = extrair_lista(v.get("esforcos"));
            if !modelos.is_empty() {
                saida.insert(harness.clone(), OpcoesAgente { modelos, esforcos });
            }
        }
    }
    if !saida.contains_key("claude") {
        let modelos = extrair_lista(obj.get("modelos"));
        if !modelos.is_empty() {
            let esforcos = extrair_lista(obj.get("esforcos"));
            saida.insert("claude".to_owned(), OpcoesAgente { modelos, esforcos });
        }
    }
    saida
}

pub fn ler_limitados(cru: Option<&str>, agora_ms: i64) -> HashSet<String> {
    let mut saida = HashSet::new();
    let Some(s) = cru else {
        return saida;
    };
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_str::<serde_json::Value>(s) else {
        return saida;
    };
    let Some(esg) = obj.get("esgotadas").and_then(|v| v.as_object()) else {
        return saida;
    };
    for (k, v) in esg {
        if k.is_empty() {
            continue;
        }
        if let Some(n) = v.as_f64()
            && n.is_finite()
            && n > agora_ms as f64
        {
            saida.insert(k.clone());
        }
    }
    saida
}

fn achar_opcao<'a>(lista: &'a [OpcaoDaConta], v: &str) -> Option<&'a OpcaoDaConta> {
    let norm = normalizar_id_modelo(Some(v));
    if let Some(hit) = lista.iter().find(|x| x.valor == norm || x.valor == v) {
        return Some(hit);
    }
    let norm_low = norm.to_ascii_lowercase();
    lista.iter().find(|x| {
        x.valor.to_ascii_lowercase() == norm_low || x.nome.to_ascii_lowercase() == norm_low
    })
}

pub fn esforco_que_cabe(op: &OpcoesAgentes, harness: &str, esforco: &str) -> String {
    let Some(da_conta) = op.get(harness) else {
        return esforco.to_owned();
    };
    let mut lista: Vec<&str> = da_conta
        .esforcos
        .iter()
        .map(|e| e.valor.as_str())
        .filter(|e| nivel_esforco(Some(e)) > 0)
        .collect();
    if esforco.is_empty() || lista.is_empty() || lista.contains(&esforco) {
        return esforco.to_owned();
    }
    let n = nivel_esforco(Some(esforco));
    let mut abaixo: Vec<&str> = lista
        .iter()
        .copied()
        .filter(|e| nivel_esforco(Some(e)) <= n)
        .collect();
    abaixo.sort_by_key(|e| std::cmp::Reverse(nivel_esforco(Some(e))));
    if let Some(hit) = abaixo.first() {
        return (*hit).to_owned();
    }
    lista.sort_by_key(|e| nivel_esforco(Some(e)));
    lista
        .first()
        .map(|s| (*s).to_owned())
        .unwrap_or_else(|| esforco.to_owned())
}

pub fn problema_na_escolha(
    op: &OpcoesAgentes,
    harness: &str,
    modelo: &str,
    esforco: &str,
) -> String {
    let Some(da_conta) = op.get(harness) else {
        return String::new();
    };
    if !modelo.is_empty() && achar_opcao(&da_conta.modelos, modelo).is_none() {
        let disp = da_conta
            .modelos
            .iter()
            .map(|m| m.valor.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            "O {harness} da tua conta não tem o modelo \"{modelo}\". Os que tem: {disp}."
        );
    }
    if !esforco.is_empty()
        && !da_conta.esforcos.is_empty()
        && achar_opcao(&da_conta.esforcos, esforco).is_none()
    {
        let disp = da_conta
            .esforcos
            .iter()
            .map(|e| e.valor.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            "O {harness} da tua conta não tem o esforço \"{esforco}\". Os que tem: {disp}."
        );
    }
    String::new()
}

pub fn catalogo_da_conta(op: &OpcoesAgentes) -> Vec<ItemCatalogoConta> {
    let curado_lista = catalogo_modelos_curado();
    let mut harnesses: Vec<String> = Vec::new();
    let mut h_vistos: HashSet<String> = HashSet::new();
    for c in &curado_lista {
        if h_vistos.insert(c.harness.clone()) {
            harnesses.push(c.harness.clone());
        }
    }
    let mut extras: Vec<&String> = op.keys().collect();
    extras.sort();
    for h in extras {
        if h_vistos.insert(h.clone()) {
            harnesses.push(h.clone());
        }
    }

    let mut saida = Vec::new();
    let mut vistos: HashSet<String> = HashSet::new();
    for h in harnesses {
        if let Some(da_conta) = op.get(&h) {
            let esforcos: Vec<String> = da_conta
                .esforcos
                .iter()
                .map(|e| e.valor.clone())
                .filter(|e| nivel_esforco(Some(e)) > 0)
                .collect();
            for m in &da_conta.modelos {
                let c = curado_lista
                    .iter()
                    .find(|x| x.harness == h && x.modelo == m.valor);
                let esf_pad = c.map(|x| x.esforco_padrao.as_str()).unwrap_or("high");
                saida.push(ItemCatalogoConta {
                    item: ItemCatalogoModelo {
                        harness: h.clone(),
                        modelo: m.valor.clone(),
                        nome: c.map(|x| x.nome.clone()).unwrap_or_else(|| m.nome.clone()),
                        esforco_padrao: esforco_que_cabe(op, &h, esf_pad),
                        score: c.and_then(|x| x.score),
                        preco_in: c.and_then(|x| x.preco_in),
                        preco_out: c.and_then(|x| x.preco_out),
                    },
                    conferido: true,
                    esforcos: esforcos.clone(),
                });
                vistos.insert(format!("{h}:{}", m.valor));
            }
        } else {
            for c in curado_lista.iter().filter(|x| x.harness == h) {
                if !vistos.insert(format!("{h}:{}", c.modelo)) {
                    continue;
                }
                saida.push(ItemCatalogoConta {
                    item: c.clone(),
                    conferido: false,
                    esforcos: Vec::new(),
                });
            }
        }
    }
    saida
}

pub fn custo_blended(preco_in: Option<f64>, preco_out: Option<f64>) -> f64 {
    let pin = preco_in.unwrap_or(3.0);
    let pout = preco_out.unwrap_or(15.0);
    let r = (((pin * 3.0 + pout) / 4.0) * 100.0).round() / 100.0;
    if r == 0.0 { 0.0 } else { r }
}

pub fn indice_eficiencia(score: f64, preco_in: Option<f64>, preco_out: Option<f64>) -> f64 {
    let custo = custo_blended(preco_in, preco_out).max(0.05);
    let denom = (1.0 + custo).log2().max(0.45);
    let r = ((score / denom) * 10.0).round() / 10.0;
    if r == 0.0 { 0.0 } else { r }
}

pub fn ordenar_ranking_por_perfil(
    lista: &[EntradaRanking],
    perfil: PerfilBenchmark,
    especialidade: &str,
) -> Vec<EntradaRankingEnriquecida> {
    let mut enriquecida: Vec<EntradaRankingEnriquecida> = lista
        .iter()
        .map(|e| {
            let custo = custo_blended(e.preco_in, e.preco_out);
            let eficiencia = indice_eficiencia(e.score, e.preco_in, e.preco_out);
            let esforco_ativo = if perfil == PerfilBenchmark::CustoBeneficio {
                e.esforco_economico
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        if e.esforco == "persistent" || e.esforco == "max" || e.esforco == "xhigh" {
                            "medium".to_owned()
                        } else {
                            e.esforco.clone()
                        }
                    })
            } else {
                e.esforco.clone()
            };
            EntradaRankingEnriquecida {
                entrada: e.clone(),
                custo,
                eficiencia,
                esforco_ativo,
            }
        })
        .collect();

    let fixo = |x: &EntradaRankingEnriquecida| u8::from(x.entrada.fixado == Some(true));

    match perfil {
        PerfilBenchmark::CustoBeneficio => {
            enriquecida.sort_by(|a, b| {
                fixo(b)
                    .cmp(&fixo(a))
                    .then_with(|| cmp_desc_f64(a.eficiencia, b.eficiencia))
                    .then_with(|| cmp_desc_f64(a.entrada.score, b.entrada.score))
            });
        }
        PerfilBenchmark::Desempenho => {
            // Todas as especialidades ordenam pelo `score` calibrado (que já combina cada arena
            // Elo normalizada + benchmarks de razão + AA + telemetria 30d), usando `elo` apenas
            // como desempate. Ordenar `frontend_ui`/`pesquisa` por Elo bruto antes do `score`
            // distorcia o ranking entre arenas de escalas diferentes (ex.: LMArena WebDev ~1750+
            // vs Kaggle Landing Page ~1470), jogando `gemini-helium` acima de `gemini-4-neon`.
            let _ = especialidade;
            enriquecida.sort_by(|a, b| {
                fixo(b)
                    .cmp(&fixo(a))
                    .then_with(|| cmp_desc_f64(a.entrada.score, b.entrada.score))
                    .then_with(|| {
                        cmp_desc_f64(a.entrada.elo.unwrap_or(0.0), b.entrada.elo.unwrap_or(0.0))
                    })
            });
        }
    }
    enriquecida
}

/// Grupo de cota de um modelo do Antigravity (desde 29/11/2026, Orquestrador): o plano do Google tem uma cota
/// pros Gemini e outra pros Claude/GPT-OSS. O roteador marca `antigravity:gemini` ou `antigravity:claude` quando só um
/// grupo parou em todas as contas, e só os modelos daquele grupo saem da escolha (mesma regra de `lib/benchmarks.ts`).
pub fn grupo_antigravity(m: &str) -> Option<&'static str> {
    let s = m.to_lowercase();
    if ["claude", "gpt", "opus", "sonnet"]
        .iter()
        .any(|x| s.contains(x))
    {
        Some("claude")
    } else if s.contains("gemini") {
        Some("gemini")
    } else {
        None
    }
}

pub fn familia_de(harness: &str, modelo: &str) -> String {
    let m = normalizar_id_modelo(Some(modelo)).to_ascii_lowercase();
    if m.contains("claude") || matches!(m.as_str(), "opus" | "sonnet" | "haiku" | "fable") {
        return "anthropic".to_owned();
    }
    if m.contains("gemini") {
        return "google".to_owned();
    }
    if m.contains("grok") {
        return "xai".to_owned();
    }
    if m.contains("gpt") || harness == "codex" {
        return "openai".to_owned();
    }
    if m.contains("kimi") || m.contains("moonshot") {
        return "moonshot".to_owned();
    }
    if m.contains("hy4") {
        return "hy4".to_owned();
    }
    if m.contains("qwen") {
        return "qwen".to_owned();
    }
    if m.contains("ergo") {
        return "ergo".to_owned();
    }
    if m.contains("deepseek") || m.contains("cyberseek") || harness == "deepseek" {
        return "deepseek".to_owned();
    }
    if m.is_empty() {
        return match harness {
            "claude" => "anthropic",
            "antigravity" => "google",
            "grok" => "xai",
            "codex" => "openai",
            "deepseek" => "deepseek",
            "" => "outro",
            outro => outro,
        }
        .to_owned();
    }
    if harness.is_empty() {
        "outro".to_owned()
    } else {
        harness.to_owned()
    }
}

pub fn resolver_modelo(
    func: &FuncionarioModeloRef,
    rankings: &HashMap<String, Vec<EntradaRanking>>,
    opc: &OpcoesResolverModelo<'_>,
) -> ResolucaoModelo {
    let bloqueado = |h: &str, m: &str| -> bool {
        let Some(lim) = opc.limitados else {
            return false;
        };
        let m_norm = normalizar_id_modelo(Some(m));
        lim.contains(h)
            || lim.contains(&format!("{h}:*"))
            || (!m_norm.is_empty()
                && (lim.contains(&format!("{h}:{m_norm}")) || lim.contains(&m_norm)))
            || (h == "antigravity"
                && !m_norm.is_empty()
                && grupo_antigravity(&m_norm)
                    .is_some_and(|g| lim.contains(&format!("antigravity:{g}"))))
    };

    let eh_revisor = func.papel == "revisor" || func.especialidade == "revisao_cross";
    let tem_autor = opc.autor_harness.is_some_and(|s| !s.is_empty())
        || opc.autor_modelo.is_some_and(|s| !s.is_empty());
    let autor_fam = if tem_autor {
        familia_de(
            opc.autor_harness.unwrap_or(""),
            opc.autor_modelo.unwrap_or(""),
        )
    } else if eh_revisor {
        FAMILIA_DA_CASA.to_owned()
    } else {
        String::new()
    };
    let precisa_cross = !autor_fam.is_empty() && eh_revisor;

    // 1) Modo fixo
    if func.modo_modelo == "fixo" {
        let colide = precisa_cross && familia_de(&func.harness, &func.modelo) == autor_fam;
        if !bloqueado(&func.harness, &func.modelo) && !colide {
            return ResolucaoModelo {
                harness: func.harness.clone(),
                modelo: func.modelo.clone(),
                esforco: func.esforco.clone(),
                conta: func.conta.clone(),
                origem: "fixo".to_owned(),
                motivo: "Modelo fixado no funcionário.".to_owned(),
            };
        }
        if !func.fallback_harness.is_empty()
            && !func.fallback_modelo.is_empty()
            && !bloqueado(&func.fallback_harness, &func.fallback_modelo)
            && (!precisa_cross
                || familia_de(&func.fallback_harness, &func.fallback_modelo) != autor_fam)
        {
            return ResolucaoModelo {
                harness: func.fallback_harness.clone(),
                modelo: func.fallback_modelo.clone(),
                esforco: func.esforco.clone(),
                conta: String::new(),
                origem: if colide { "cross-model" } else { "fallback" }.to_owned(),
                motivo: if colide {
                    "Trocado pro fallback pra garantir revisão cross-model."
                } else {
                    "Primário em limite: caiu pro fallback configurado."
                }
                .to_owned(),
            };
        }
    }

    // 2) Modo benchmark (ou fallback do fixo)
    let fallback_padrao;
    let base: &[EntradaRanking] = match rankings.get(&func.especialidade) {
        Some(v) => v.as_slice(),
        None => {
            fallback_padrao = benchmark_padrao(&func.especialidade).1;
            fallback_padrao.as_slice()
        }
    };
    let lista = ordenar_ranking_por_perfil(base, opc.perfil, &func.especialidade);
    for (i, cand) in lista.iter().enumerate() {
        if bloqueado(&cand.entrada.harness, &cand.entrada.modelo) {
            continue;
        }
        if precisa_cross && familia_de(&cand.entrada.harness, &cand.entrada.modelo) == autor_fam {
            continue;
        }
        let esforco = if !cand.esforco_ativo.is_empty() {
            cand.esforco_ativo.clone()
        } else if !cand.entrada.esforco.is_empty() {
            cand.entrada.esforco.clone()
        } else {
            func.esforco.clone()
        };
        let conta = if cand.entrada.harness == func.harness {
            func.conta.clone()
        } else {
            String::new()
        };
        let origem = if precisa_cross && i > 0 {
            "cross-model"
        } else if i == 0 {
            "benchmark"
        } else {
            "fallback"
        };
        let motivo = if precisa_cross && i > 0 {
            format!(
                "{} (cross-model vs {autor_fam}): {}",
                cand.entrada.nome, cand.entrada.motivo
            )
        } else if i == 0 {
            if cand.entrada.fixado == Some(true) {
                format!(
                    "{}: fixado na mão em 1º nesta especialidade.",
                    cand.entrada.nome
                )
            } else if opc.perfil == PerfilBenchmark::CustoBeneficio {
                format!(
                    "{} (efic. {}): {}",
                    cand.entrada.nome, cand.eficiencia, cand.entrada.motivo
                )
            } else {
                format!(
                    "{} (score {}): {}",
                    cand.entrada.nome, cand.entrada.score, cand.entrada.motivo
                )
            }
        } else {
            format!(
                "Fallback #{} ({}): {}",
                i + 1,
                cand.entrada.nome,
                cand.entrada.motivo
            )
        };
        return ResolucaoModelo {
            harness: cand.entrada.harness.clone(),
            modelo: cand.entrada.modelo.clone(),
            esforco,
            conta,
            origem: origem.to_owned(),
            motivo,
        };
    }

    // 3) Revisor sem nenhuma outra família livre:
    // - em modo `benchmark`, o campo legado `func.modelo` não é escolha fixa — degrada sempre
    //   para o topo livre do ranking (ex.: Neon ou Helium, nunca um padrão legado inferior);
    // - em modo `fixo`, só degrada para o topo livre do ranking se o modelo fixo estiver bloqueado.
    // Só aqui, e o motivo diz que não é cross-model.
    if precisa_cross
        && opc.mesma_familia_se_nada
        && (func.modo_modelo != "fixo" || bloqueado(&func.harness, &func.modelo))
        && let Some(livre) = lista
            .iter()
            .find(|c| !bloqueado(&c.entrada.harness, &c.entrada.modelo))
    {
        let esforco = if !livre.esforco_ativo.is_empty() {
            livre.esforco_ativo.clone()
        } else if !livre.entrada.esforco.is_empty() {
            livre.entrada.esforco.clone()
        } else {
            func.esforco.clone()
        };
        let conta = if livre.entrada.harness == func.harness {
            func.conta.clone()
        } else {
            String::new()
        };
        return ResolucaoModelo {
            harness: livre.entrada.harness.clone(),
            modelo: livre.entrada.modelo.clone(),
            esforco,
            conta,
            origem: "fallback".to_owned(),
            motivo: format!(
                "{}: nenhuma família diferente de {autor_fam} livre (limite ou crédito); revisão na mesma família do autor, não cross-model.",
                livre.entrada.nome
            ),
        };
    }

    ResolucaoModelo {
        harness: func.harness.clone(),
        modelo: func.modelo.clone(),
        esforco: func.esforco.clone(),
        conta: func.conta.clone(),
        origem: "fixo".to_owned(),
        motivo: "Sem alternativa livre no ranking; mantendo o padrão do funcionário.".to_owned(),
    }
}

/// Orquestrador #104670: os agentes em que a abertura acha conta. É o critério de
/// `modulo_contas_ativo_para_provedor` (serviço), lido de uma vez para todos os agentes: conta
/// de verdade (fora a semente `sem_conta`), regra ou padrão de alguém. Com agente fora deste
/// conjunto o servidor manda `sessao.abrir` sem perfil e o motor recusa ("Sem conta disponível
/// para o agente…"). Leitura que falha devolve vazio, e vazio não filtra nada
/// ([`harness_sem_conta`]): a escolha do modelo nunca para por causa desta consulta.
pub async fn agentes_com_conta(pool: &SqlitePool) -> HashSet<String> {
    let lidos: Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "SELECT provedor FROM agentes_contas WHERE tipo != 'sem_conta' \
         UNION SELECT provedor FROM agentes_contas_regras \
         UNION SELECT provedor FROM agentes_contas_padrao",
    )
    .fetch_all(pool)
    .await;
    lidos.unwrap_or_default().into_iter().collect()
}

/// Conta, cota e restrições por modelo que impedem a abertura agora, mapeadas para chaves
/// entendidas por [`resolver_modelo`] (`"<provedor>"`, `"<provedor>:<modelo>"`,
/// `"antigravity:claude"`, `"antigravity:gemini"`).
///
/// Falha de leitura ou usuário sem registro devolve vazio (não bloqueia a escolha).
pub async fn limitados_das_contas(
    pool: &SqlitePool,
    email: &str,
    agora_ms: i64,
) -> HashSet<String> {
    let mut saida = HashSet::new();
    let email_trim = email.trim();
    if email_trim.is_empty() {
        return saida;
    }
    let pessoa: Option<String> =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE lower(email) = lower(?1) LIMIT 1")
            .bind(email_trim)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(pessoa) = pessoa
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return saida;
    };

    let agora_s = agora_ms / 1000;
    let corte_credito = agora_s.saturating_sub(7 * 86_400);

    let regras_rows =
        sqlx::query("SELECT provedor, regra FROM agentes_contas_regras WHERE pessoa = ?1")
            .bind(&pessoa)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let mut regras: HashMap<String, String> = HashMap::new();
    for r in regras_rows {
        if let (Ok(p), Ok(reg)) = (
            r.try_get::<String, _>("provedor"),
            r.try_get::<String, _>("regra"),
        ) {
            regras.insert(p, reg);
        }
    }

    let Ok(alcance_rows) = sqlx::query(
        "SELECT c.conta_id, c.provedor, c.escopo_conta, c.tipo, c.estado_conta, c.pausada, c.ciclo, \
                EXISTS (SELECT 1 FROM agentes_contas_perfis f WHERE f.conta_id = c.conta_id) AS tem_perfil, \
                EXISTS (SELECT 1 FROM agentes_contas_perfis f WHERE f.conta_id = c.conta_id AND f.estado_local = 'pronto') AS tem_perfil_pronto \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
          WHERE v.pessoa = ?1 \
            AND NOT (c.escopo_conta = 'pessoal' AND COALESCE(c.dono_pessoa, '') != ?1)",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    else {
        return saida;
    };
    if alcance_rows.is_empty() {
        return saida;
    }

    struct ContaAlcanceRow {
        conta_id: String,
        escopo_conta: String,
        tipo: String,
        estado_conta: String,
        pausada: i64,
        ciclo: String,
        tem_perfil: i64,
        tem_perfil_pronto: i64,
    }

    let mut por_provedor: HashMap<String, Vec<ContaAlcanceRow>> = HashMap::new();
    for r in alcance_rows {
        let Ok(conta_id) = r.try_get::<String, _>("conta_id") else {
            continue;
        };
        let Ok(provedor) = r.try_get::<String, _>("provedor") else {
            continue;
        };
        let Ok(escopo_conta) = r.try_get::<String, _>("escopo_conta") else {
            continue;
        };
        let Ok(tipo) = r.try_get::<String, _>("tipo") else {
            continue;
        };
        let Ok(estado_conta) = r.try_get::<String, _>("estado_conta") else {
            continue;
        };
        let pausada = r.try_get::<i64, _>("pausada").unwrap_or(0);
        let Ok(ciclo) = r.try_get::<String, _>("ciclo") else {
            continue;
        };
        let tem_perfil = r.try_get::<i64, _>("tem_perfil").unwrap_or(0);
        let tem_perfil_pronto = r.try_get::<i64, _>("tem_perfil_pronto").unwrap_or(0);
        por_provedor
            .entry(provedor)
            .or_default()
            .push(ContaAlcanceRow {
                conta_id,
                escopo_conta,
                tipo,
                estado_conta,
                pausada,
                ciclo,
                tem_perfil,
                tem_perfil_pronto,
            });
    }

    for (provedor, rows) in por_provedor {
        let tem_chave_api_pronta = rows.iter().any(|c| {
            c.tipo == "chave_api"
                && c.ciclo != "removendo"
                && c.pausada == 0
                && c.estado_conta == "ativa"
                && (c.tem_perfil == 0 || c.tem_perfil_pronto != 0)
        });
        let auto_rows: Vec<&ContaAlcanceRow> =
            rows.iter().filter(|c| c.tipo != "chave_api").collect();
        if auto_rows.is_empty() {
            // Provedor só com `chave_api` (ex.: DeepSeek/Lyber): quando nenhuma conta está ativa
            // e com perfil pronto, marca como limitado para o roteador escolher reserva.
            if !tem_chave_api_pronta {
                saida.insert(provedor);
            }
            continue;
        }
        let regra = regras
            .get(&provedor)
            .map(String::as_str)
            .unwrap_or("so_propria");
        let contas_ok: Vec<&str> = auto_rows
            .iter()
            .filter(|c| {
                let regra_ok = match regra {
                    "so_propria" => c.escopo_conta == "pessoal" || c.tipo == "sem_conta",
                    "sempre_time" => c.escopo_conta == "time" || c.tipo == "sem_conta",
                    _ => true,
                };
                let perfil_ok =
                    c.tipo == "sem_conta" || c.tem_perfil == 0 || c.tem_perfil_pronto != 0;
                c.ciclo != "removendo"
                    && c.pausada == 0
                    && c.estado_conta == "ativa"
                    && regra_ok
                    && perfil_ok
            })
            .map(|c| c.conta_id.as_str())
            .collect();

        if contas_ok.is_empty() {
            if !tem_chave_api_pronta {
                saida.insert(provedor);
            }
            continue;
        }

        let cotas_rows = sqlx::query(
            "SELECT conta_id, grupo_cota \
               FROM agentes_cotas_estado \
              WHERE provedor = ?1 \
                AND (estado_grupo = 'credito_aparte' \
                  OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                      AND (volta_efetiva_em IS NULL OR volta_efetiva_em > ?2)))",
        )
        .bind(&provedor)
        .bind(agora_s)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let mut grupos_limitados: HashMap<String, HashSet<String>> = HashMap::new();
        for cr in cotas_rows {
            if let (Ok(cid), Ok(grp)) = (
                cr.try_get::<String, _>("conta_id"),
                cr.try_get::<String, _>("grupo_cota"),
            ) {
                grupos_limitados.entry(cid).or_default().insert(grp);
            }
        }

        let restr_rows = sqlx::query(
            "SELECT conta_id, modelo \
               FROM agentes_modelos_restricoes \
              WHERE provedor = ?1 \
                AND ((motivo = 'credito_aparte' AND medido_em > ?2) \
                  OR (motivo = 'limitado_modelo' AND volta_em > ?3))",
        )
        .bind(&provedor)
        .bind(corte_credito)
        .bind(agora_s)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let mut restritos_por_modelo: HashMap<String, HashSet<String>> = HashMap::new();
        for rr in restr_rows {
            if let (Ok(cid), Ok(mod_cru)) = (
                rr.try_get::<String, _>("conta_id"),
                rr.try_get::<String, _>("modelo"),
            ) {
                let m_norm = normalizar_id_modelo(Some(&mod_cru));
                if !m_norm.is_empty() {
                    restritos_por_modelo.entry(m_norm).or_default().insert(cid);
                }
            }
        }

        if provedor == "antigravity" {
            for (db_grupo, bench_grupo) in [("claude_gpt", "claude"), ("gemini", "gemini")] {
                let livres: Vec<&str> = contas_ok
                    .iter()
                    .copied()
                    .filter(|cid| {
                        grupos_limitados
                            .get(*cid)
                            .is_none_or(|gs| !gs.contains(db_grupo) && !gs.contains("desconhecido"))
                    })
                    .collect();
                if livres.is_empty() {
                    saida.insert(format!("antigravity:{bench_grupo}"));
                } else {
                    for (m_norm, contas_restritas) in &restritos_por_modelo {
                        if grupo_antigravity(m_norm) == Some(bench_grupo)
                            && livres.iter().all(|c| contas_restritas.contains(*c))
                        {
                            saida.insert(format!("antigravity:{m_norm}"));
                        }
                    }
                }
            }
            if saida.contains("antigravity:claude") && saida.contains("antigravity:gemini") {
                saida.insert("antigravity".to_owned());
            }
        } else if provedor == "opencode" {
            let livres: Vec<&str> = contas_ok
                .iter()
                .copied()
                .filter(|cid| {
                    grupos_limitados
                        .get(*cid)
                        .is_none_or(|gs| !gs.contains("padrao") && !gs.contains("desconhecido"))
                })
                .collect();
            if livres.is_empty() && !tem_chave_api_pronta {
                saida.insert("opencode".to_owned());
            } else if !livres.is_empty() {
                for (m_norm, contas_restritas) in &restritos_por_modelo {
                    if livres.iter().all(|c| contas_restritas.contains(*c)) {
                        saida.insert(format!("opencode:{m_norm}"));
                    }
                }
            }
        } else {
            let livres: Vec<&str> = contas_ok
                .iter()
                .copied()
                .filter(|cid| !grupos_limitados.contains_key(*cid))
                .collect();
            if livres.is_empty() && !tem_chave_api_pronta {
                saida.insert(provedor);
            } else if !livres.is_empty() {
                for (m_norm, contas_restritas) in &restritos_por_modelo {
                    if livres.iter().all(|c| contas_restritas.contains(*c)) {
                        saida.insert(format!("{provedor}:{m_norm}"));
                        if provedor == "claude" {
                            let low = m_norm.to_ascii_lowercase();
                            for alias in ["fable", "opus", "sonnet", "haiku"] {
                                if low.contains(alias) {
                                    saida.insert(format!("claude:{alias}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    saida
}

/// Orquestrador #104670: os agentes candidatos deste funcionário (ranking da especialidade,
/// padrão e fallback dele) que não têm conta, para entrarem em `limitados` do
/// [`resolver_modelo`]: a conversa nasce no próximo candidato com conta em vez de falhar na
/// abertura. Só devolve algo quando pelo menos um candidato tem conta: sem nenhum (instalação
/// sem contas cadastradas, ou nenhum agente do funcionário conectado), a escolha fica como
/// antes e a abertura mostra o erro que manda conectar a conta.
pub fn harness_sem_conta(
    com_conta: &HashSet<String>,
    func: &FuncionarioModeloRef,
    rankings: &HashMap<String, Vec<EntradaRanking>>,
) -> HashSet<String> {
    let padrao;
    let ranking: &[EntradaRanking] = match rankings.get(&func.especialidade) {
        Some(v) => v.as_slice(),
        None => {
            padrao = benchmark_padrao(&func.especialidade).1;
            padrao.as_slice()
        }
    };
    let candidatos: HashSet<&str> = ranking
        .iter()
        .map(|e| e.harness.as_str())
        .chain([func.harness.as_str(), func.fallback_harness.as_str()])
        .filter(|h| !h.is_empty())
        .collect();
    if !candidatos.iter().any(|h| com_conta.contains(*h)) {
        return HashSet::new();
    }
    candidatos
        .into_iter()
        .filter(|h| !com_conta.contains(*h))
        .map(str::to_owned)
        .collect()
}

/// Perfis ativos e prontos de uma pessoa agrupados por provedor (`opcoes_json` de cada conta
/// elegível), para filtrar modelos comprovadamente ausentes antes de [`resolver_modelo`].
#[derive(Debug, Default, Clone)]
pub struct PerfisAtivosPorProvedor {
    por_provedor: HashMap<String, Vec<Option<String>>>,
}

impl PerfisAtivosPorProvedor {
    /// Chaves `<provedor>:<modelo>` do ranking da especialidade (e padrão/fallback do funcionário)
    /// comprovadamente ausentes de `opcoes_json` em todas as contas ativas/prontas da pessoa.
    /// Se não há contas do provedor ou se alguma conta elegível não tem lista de modelos medida,
    /// não exclui o modelo (zero falso positivo).
    pub fn modelos_ausentes(
        &self,
        func: &FuncionarioModeloRef,
        rankings: &HashMap<String, Vec<EntradaRanking>>,
    ) -> HashSet<String> {
        if self.por_provedor.is_empty() {
            return HashSet::new();
        }
        let padrao;
        let base: &[EntradaRanking] = match rankings.get(&func.especialidade) {
            Some(v) => v.as_slice(),
            None => {
                padrao = benchmark_padrao(&func.especialidade).1;
                padrao.as_slice()
            }
        };
        let mut saida = HashSet::new();
        let candidatos = base
            .iter()
            .map(|e| (e.harness.as_str(), e.modelo.as_str()))
            .chain([
                (func.harness.as_str(), func.modelo.as_str()),
                (
                    func.fallback_harness.as_str(),
                    func.fallback_modelo.as_str(),
                ),
            ]);
        for (h, m) in candidatos {
            let prov = h.trim();
            let mod_id = m.trim();
            if prov.is_empty() || mod_id.is_empty() {
                continue;
            }
            if let Some(perfis) = self.por_provedor.get(prov)
                && modelo_ausente_nos_perfis_opcoes(perfis, prov, mod_id)
            {
                let m_norm = normalizar_id_modelo(Some(mod_id));
                if !m_norm.is_empty() {
                    saida.insert(format!("{prov}:{m_norm}"));
                }
                saida.insert(format!("{prov}:{mod_id}"));
            }
        }
        saida
    }
}

fn limpar_modelo_id_opcoes(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extrai os identificadores de modelo anunciados num `opcoes_json` de `agentes_contas_perfis`,
/// cobrindo os três formatos gravados pelo motor (`opcoes[]`, `config[]`, `modelos[]`).
pub fn extrair_modelos_de_opcoes_json(opcoes: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;

    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if out.len() >= 256 {
            return;
        }
        if let Some(limpo) = limpar_modelo_id_opcoes(raw)
            && vistos.insert(limpo.clone())
        {
            out.push(limpo);
        }
    };

    if let Some(arr) = opcoes.get("opcoes").and_then(Value::as_array) {
        for item in arr {
            let eh_modelo = item
                .get("categoria")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if !eh_modelo {
                continue;
            }
            if let Some(valores) = item.get("valores").and_then(Value::as_array) {
                for v in valores {
                    let id_opt = v
                        .as_str()
                        .or_else(|| {
                            v.get("valor")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            v.get("value")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            v.get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        });
                    if let Some(s) = id_opt {
                        push(s);
                    }
                }
            }
            if let Some(atual) = item
                .get("atual")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                push(atual);
            }
        }
    }

    if let Some(arr) = opcoes.get("config").and_then(Value::as_array) {
        for item in arr {
            let eh_modelo = item
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if !eh_modelo {
                continue;
            }
            if let Some(opts) = item.get("options").and_then(Value::as_array) {
                for opt in opts {
                    let id_opt = opt
                        .as_str()
                        .or_else(|| {
                            opt.get("value")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            opt.get("valor")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            opt.get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        });
                    if let Some(s) = id_opt {
                        push(s);
                    }
                }
            }
            if let Some(atual) = item
                .get("currentValue")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                push(atual);
            }
        }
    }

    if let Some(arr) = opcoes.get("modelos").and_then(Value::as_array) {
        for m in arr {
            let id_opt = m
                .as_str()
                .or_else(|| {
                    m.get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| {
                    m.get("modelo")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| {
                    m.get("nome")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                });
            if let Some(s) = id_opt {
                push(s);
            }
        }
    }

    out
}

fn perfil_oferece_modelo_opcoes(
    opcoes_json: Option<&str>,
    provedor: &str,
    modelo_alvo: &str,
) -> bool {
    let alvo_trim = modelo_alvo.trim();
    if alvo_trim.is_empty() {
        return true;
    }
    let Some(raw) = opcoes_json.map(str::trim).filter(|s| s.len() > 2) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return true;
    };
    let oferecidos = extrair_modelos_de_opcoes_json(&val);
    if oferecidos.is_empty() {
        return true;
    }
    let prefixo = format!("{provedor}/");
    let sem_pref = alvo_trim
        .strip_prefix(&prefixo)
        .unwrap_or(alvo_trim)
        .trim();
    if oferecidos.iter().any(|m| {
        m.eq_ignore_ascii_case(alvo_trim)
            || m.eq_ignore_ascii_case(sem_pref)
            || m.strip_prefix(&prefixo)
                .is_some_and(|ms| ms.eq_ignore_ascii_case(sem_pref))
    }) {
        return true;
    }
    if provedor.eq_ignore_ascii_case("claude") {
        let low = sem_pref.to_ascii_lowercase();
        if matches!(low.as_str(), "opus" | "sonnet" | "haiku" | "fable") {
            let pref = format!("claude-{low}");
            return oferecidos
                .iter()
                .any(|m| m.to_ascii_lowercase().starts_with(&pref));
        }
    }
    false
}

fn modelo_ausente_nos_perfis_opcoes(
    perfis: &[Option<String>],
    provedor: &str,
    modelo: &str,
) -> bool {
    if perfis.is_empty() || modelo.trim().is_empty() {
        return false;
    }
    let mut tem_medicao = false;
    for opcoes in perfis {
        let tem_lista_medida = opcoes
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .is_some_and(|v| !extrair_modelos_de_opcoes_json(&v).is_empty());
        if tem_lista_medida {
            tem_medicao = true;
        }
        if perfil_oferece_modelo_opcoes(opcoes.as_deref(), provedor, modelo) {
            return false;
        }
    }
    tem_medicao
}

/// Carrega os `opcoes_json` das contas ativas e perfis prontos da pessoa (identificada por `email`),
/// respeitando a regra de escopo (`so_propria`/`sempre_time`) em `agentes_contas_regras`.
/// Falha de leitura ou banco sem tabelas de contas devolve mapa vazio (nunca bloqueia a escolha).
pub async fn carregar_perfis_ativos_por_provedor(
    pool: &SqlitePool,
    email: &str,
) -> PerfisAtivosPorProvedor {
    let email_trim = email.trim();
    if email_trim.is_empty() {
        return PerfisAtivosPorProvedor::default();
    }
    let pessoa: Option<String> =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE lower(email) = lower(?1) LIMIT 1")
            .bind(email_trim)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(pessoa) = pessoa
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return PerfisAtivosPorProvedor::default();
    };

    let regras_rows =
        sqlx::query("SELECT provedor, regra FROM agentes_contas_regras WHERE pessoa = ?1")
            .bind(&pessoa)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let mut regras: HashMap<String, String> = HashMap::new();
    for r in regras_rows {
        if let (Ok(p), Ok(reg)) = (
            r.try_get::<String, _>("provedor"),
            r.try_get::<String, _>("regra"),
        ) {
            regras.insert(p, reg);
        }
    }

    let Ok(linhas) = sqlx::query(
        "SELECT a.provedor AS provedor, c.escopo_conta AS escopo_conta, \
                c.tipo AS tipo, f.opcoes_json AS opcoes_json \
           FROM agentes_contas_alcance a \
           JOIN agentes_contas c ON c.conta_id = a.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = a.conta_id \
                                            AND f.estado_local = 'pronto' \
          WHERE a.pessoa = ?1 \
            AND c.ciclo != 'removendo' \
            AND c.pausada = 0 \
            AND c.estado_conta = 'ativa' \
            AND (c.escopo_conta != 'pessoal' OR COALESCE(c.dono_pessoa, '') = ?1) \
            AND (c.tipo IN ('sem_conta', 'chave_api') OR f.conta_id IS NOT NULL)",
    )
    .bind(&pessoa)
    .fetch_all(pool)
    .await
    else {
        return PerfisAtivosPorProvedor::default();
    };

    let mut por_provedor: HashMap<String, Vec<Option<String>>> = HashMap::new();
    for l in linhas {
        let Ok(provedor) = l.try_get::<String, _>("provedor") else {
            continue;
        };
        let escopo_conta = l.try_get::<String, _>("escopo_conta").unwrap_or_default();
        let tipo = l.try_get::<String, _>("tipo").unwrap_or_default();
        let regra = regras
            .get(&provedor)
            .map(String::as_str)
            .unwrap_or("so_propria");
        let regra_ok = match regra {
            "so_propria" => {
                escopo_conta == "pessoal" || tipo == "sem_conta" || tipo == "chave_api"
            }
            "sempre_time" => escopo_conta == "time" || tipo == "sem_conta" || tipo == "chave_api",
            _ => true,
        };
        if !regra_ok {
            continue;
        }
        let opcoes: Option<String> = l.try_get("opcoes_json").ok().flatten();
        por_provedor.entry(provedor).or_default().push(opcoes);
    }

    PerfisAtivosPorProvedor { por_provedor }
}

/// Chaves `<provedor>:<modelo>` do ranking do funcionário comprovadamente ausentes em
/// `agentes_contas_perfis.opcoes_json` nas contas ativas/prontas da pessoa (`email`), para
/// entrar em `limitados` antes de [`resolver_modelo`] / `resolver_modelo_para_item`.
pub async fn modelos_ausentes_das_contas(
    pool: &SqlitePool,
    email: &str,
    func: &FuncionarioModeloRef,
    rankings: &HashMap<String, Vec<EntradaRanking>>,
) -> HashSet<String> {
    let perfis = carregar_perfis_ativos_por_provedor(pool, email).await;
    perfis.modelos_ausentes(func, rankings)
}

/// O mesmo modelo Claude rodando pelo Antigravity (desde 29/11/2026, Orquestrador #1636; mesma regra de
/// `claudeNoAntigravity` em `lib/benchmarks.ts`): só a mesma linha (Opus ou Sonnet), na versão mais nova que a conta
/// tem; sem retrato do Antigravity, o id de hoje; conta sem Claude, nada.
pub fn claude_no_antigravity(op: &OpcoesAgentes, modelo_claude: &str) -> Option<String> {
    let m = normalizar_id_modelo(Some(modelo_claude)).to_lowercase();
    let linha = if m.contains("opus") {
        "opus"
    } else if m.contains("sonnet") {
        "sonnet"
    } else {
        return None;
    };
    let Some(lista) = op
        .get("antigravity")
        .map(|a| &a.modelos)
        .filter(|l| !l.is_empty())
    else {
        return Some(format!("claude-{linha}-5-5"));
    };
    let txt = |x: &OpcaoDaConta| format!("{} {}", x.valor, x.nome).to_lowercase();
    // a primeira versão "N-M" ou "N.M" do id/nome (claude-opus-5-5, Claude Opus 4.6)
    let versao = |x: &OpcaoDaConta| -> (u32, u32) {
        let t = txt(x);
        let b = t.as_bytes();
        for i in 0..b.len() {
            if !b[i].is_ascii_digit() || (i > 0 && b[i - 1].is_ascii_digit()) {
                continue;
            }
            let mut j = i;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < b.len() && (b[j] == b'-' || b[j] == b'.') && b[j + 1].is_ascii_digit() {
                let mut k = j + 1;
                while k < b.len() && b[k].is_ascii_digit() {
                    k += 1;
                }
                return (
                    t[i..j].parse().unwrap_or(0),
                    t[j + 1..k].parse().unwrap_or(0),
                );
            }
        }
        (0, 0)
    };
    let mut claude: Vec<&OpcaoDaConta> =
        lista.iter().filter(|x| txt(x).contains("claude")).collect();
    claude.sort_by_key(|x| std::cmp::Reverse(versao(x)));
    claude
        .iter()
        .find(|x| txt(x).contains(linha))
        .or(claude.first())
        .map(|x| x.valor.clone())
}

pub fn reserva_do_funcionario(
    func: &FuncionarioModeloRef,
    rankings: &HashMap<String, Vec<EntradaRanking>>,
    perfil: PerfilBenchmark,
    opcoes: &OpcoesAgentes,
    atual: Option<(&str, &str)>,
    autor: Option<(&str, &str)>,
    max: usize,
) -> Vec<ItemReserva> {
    let mut limitados = HashSet::new();
    if let Some((h, m)) = atual {
        let mod_atual = normalizar_id_modelo(Some(m));
        if !mod_atual.is_empty() {
            limitados.insert(format!("{h}:{mod_atual}"));
            if h.is_empty() {
                limitados.insert(mod_atual);
            }
        }
    }
    let mut lista: Vec<ItemReserva> = Vec::new();
    // Claude pelo Antigravity logo depois do Claude do Claude Code; a conversa que já está num Claude do Claude
    // Code tem o mesmo modelo pelo Antigravity como primeira reserva
    let com_antigravity = |lista: &mut Vec<ItemReserva>,
                           limitados: &mut HashSet<String>,
                           harness: &str,
                           modelo: &str,
                           esforco: &str| {
        if harness != "claude" || lista.len() >= max {
            return;
        }
        let Some(m) = claude_no_antigravity(opcoes, modelo) else {
            return;
        };
        let k = format!("antigravity:{m}");
        if limitados.contains(&k) || !problema_na_escolha(opcoes, "antigravity", &m, "").is_empty()
        {
            return;
        }
        limitados.insert(k);
        let ef = esforco_que_cabe(opcoes, "antigravity", esforco);
        lista.push(ItemReserva {
            agente: "antigravity".into(),
            modelo: m,
            esforco: if ef.is_empty() { None } else { Some(ef) },
        });
    };
    if let Some(("claude", m)) = atual {
        let mod_atual = normalizar_id_modelo(Some(m));
        if !mod_atual.is_empty() {
            com_antigravity(
                &mut lista,
                &mut limitados,
                "claude",
                &mod_atual,
                &func.esforco,
            );
        }
    }
    for _ in 0..16 {
        if lista.len() >= max {
            break;
        }
        let r = resolver_modelo(
            func,
            rankings,
            &OpcoesResolverModelo {
                autor_harness: autor.map(|a| a.0),
                autor_modelo: autor.map(|a| a.1),
                limitados: Some(&limitados),
                perfil,
                mesma_familia_se_nada: false,
            },
        );
        let k = format!("{}:{}", r.harness, r.modelo);
        if r.modelo.is_empty() || limitados.contains(&k) || limitados.contains(&r.modelo) {
            break;
        }
        limitados.insert(k);
        if !problema_na_escolha(opcoes, &r.harness, &r.modelo, "").is_empty() {
            continue;
        }
        let esforco = esforco_que_cabe(opcoes, &r.harness, &r.esforco);
        let (h_r, m_r, e_r) = (r.harness.clone(), r.modelo.clone(), r.esforco.clone());
        lista.push(ItemReserva {
            agente: r.harness,
            modelo: r.modelo,
            esforco: if esforco.is_empty() {
                None
            } else {
                Some(esforco)
            },
        });
        com_antigravity(&mut lista, &mut limitados, &h_r, &m_r, &e_r);
    }
    lista
}

fn esforco_do_nome_aa(nome: &str, padrao: &str) -> String {
    let low = nome.to_ascii_lowercase();
    let checar = |alvo: &str| -> bool {
        let mut rest = low.as_str();
        while let Some(pos) = rest.find(alvo) {
            let apos = pos + alvo.len();
            let boundary = rest
                .as_bytes()
                .get(apos)
                .is_none_or(|&b| !(b.is_ascii_alphanumeric() || b == b'_'));
            if boundary {
                return true;
            }
            rest = &rest[apos..];
        }
        false
    };
    if checar("(persistent") {
        return "persistent".to_owned();
    }
    if checar("(max") {
        return "max".to_owned();
    }
    if checar("(xhigh") {
        return "xhigh".to_owned();
    }
    if checar("(high") {
        return "high".to_owned();
    }
    if checar("(medium") {
        return "medium".to_owned();
    }
    if checar("(low") {
        return "low".to_owned();
    }
    padrao.to_owned()
}

fn mapear_nome_aa(nome: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let low = nome.to_ascii_lowercase();
    let contem_seq = |partes: &[&str]| -> bool {
        let mut rest = low.as_str();
        for p in partes {
            let Some(i) = rest.find(p) else {
                return false;
            };
            rest = &rest[i + p.len()..];
        }
        true
    };
    if contem_seq(&["claude", "fable"]) && (low.contains("5.2") || low.contains("5-2")) {
        return Some(("claude", "fable", "max"));
    }
    if contem_seq(&["claude", "opus"]) && (low.contains("5.6") || low.contains("5-6")) {
        return Some(("claude", "opus", "max"));
    }
    if contem_seq(&["claude", "sonnet"]) && (low.contains("5.6") || low.contains("5-6")) {
        return Some(("claude", "sonnet", "max"));
    }
    if contem_seq(&["claude", "haiku"]) && (low.contains("5.5") || low.contains("5-5")) {
        return Some(("claude", "haiku", "max"));
    }
    if contem_seq(&["gemini", "helium"]) {
        return Some(("antigravity", "gemini-helium", "xhigh"));
    }
    if contem_seq(&["orchestrator", "neon"]) {
        return Some(("antigravity", "gemini-pro-orchestrator-neon", "xhigh"));
    }
    if contem_seq(&["gemini", "4", "neon"]) {
        return Some(("antigravity", "gemini-4-neon", "xhigh"));
    }
    if contem_seq(&["gemini", "4", "hydrogen"]) {
        return Some(("antigravity", "gemini-4-hydrogen", "high"));
    }
    if contem_seq(&["gemini", "4", "argon"]) {
        return Some(("antigravity", "gemini-4-argon", "medium"));
    }
    if contem_seq(&["grok", "4", "7", "fast"]) {
        return Some(("grok", "grok-4.7-build-fast", "low"));
    }
    if contem_seq(&["grok", "4", "7"]) {
        return Some(("grok", "grok-4.7", "high"));
    }
    if contem_seq(&["gpt", "6.3", "astra"]) || contem_seq(&["gpt-6.3-astra"]) {
        return Some(("codex", "gpt-6.3-astra", "persistent"));
    }
    if contem_seq(&["gpt", "6.2", "astra"]) || contem_seq(&["gpt-6.2-astra"]) {
        return Some(("codex", "gpt-6.2-astra", "xhigh"));
    }
    if contem_seq(&["gpt", "6.2", "sol"]) || contem_seq(&["gpt-6.2-sol"]) {
        return Some(("codex", "gpt-6.2-sol", "xhigh"));
    }
    if contem_seq(&["gpt", "6.1", "sol"]) || contem_seq(&["gpt-6.1-sol"]) {
        return Some(("codex", "gpt-6.1-sol", "max"));
    }
    if (contem_seq(&["gpt", "6", "astra"]) || contem_seq(&["gpt-6-astra"]))
        && !low.contains("6.2")
        && !low.contains("6.3")
    {
        return Some(("codex", "gpt-6-astra", "max"));
    }
    None
}

/// Parseia o payload JSON da API v2 do Artificial Analysis (`/api/v2/language/models/free`),
/// extraindo também sub-índices (`coding_index`, `math_index`, `terminal_bench`) e velocidade
/// (`median_output_tokens_per_second`), deduplicando por `(harness, modelo)` pela variante
/// de maior `intelligence_index`.
pub fn parsear_artificial_analysis_detalhado(
    payload: &serde_json::Value,
) -> (usize, Vec<DadosModeloAA>) {
    let Some(modelos) = payload.get("data").and_then(|v| v.as_array()) else {
        return (0, Vec::new());
    };
    let limite = modelos.len().min(MAX_MODELOS_ARTIFICIAL_ANALYSIS);
    let mut melhor_por_par: HashMap<String, DadosModeloAA> = HashMap::new();
    for m in modelos.iter().take(limite) {
        let nome_bruto = m
            .get("name")
            .and_then(|v| v.as_str())
            .or_else(|| m.get("slug").and_then(|v| v.as_str()))
            .unwrap_or("");
        let nome = cortar_chars(nome_bruto.trim(), MAX_NOME_MODELO_AA_CHARS, false);
        let Some((harness, modelo, esf_padrao)) = mapear_nome_aa(&nome) else {
            continue;
        };
        let evals = m.get("evaluations");
        let ler_eval = |chaves: &[&str]| -> Option<f64> {
            let e = evals?;
            for k in chaves {
                if let Some(v) = e.get(*k).and_then(|x| x.as_f64())
                    && v.is_finite()
                    && v > 0.0
                {
                    let norm = if v <= 1.0 { v * 100.0 } else { v };
                    return Some((norm * 10.0).round() / 10.0);
                }
            }
            None
        };
        let score_raw = evals
            .and_then(|e| e.get("artificial_analysis_intelligence_index"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let score = (score_raw * 10.0).round() / 10.0;
        if !score.is_finite() || score <= 0.0 {
            continue;
        }
        let chave = format!("{harness}:{modelo}");
        if let Some(ant) = melhor_por_par.get(&chave)
            && ant.entrada.score >= score
        {
            continue;
        }
        let coding_index = ler_eval(&["artificial_analysis_coding_index", "coding_index"]);
        let math_index = ler_eval(&["artificial_analysis_math_index", "math_index"]);
        let terminal_bench = ler_eval(&["terminalbench_hard", "terminal_bench", "terminalbench"]);
        let tokens_por_segundo = m
            .get("median_output_tokens_per_second")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0);
        let preco_in = m
            .get("pricing")
            .and_then(|p| p.get("price_1m_input_tokens"))
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0);
        let preco_out = m
            .get("pricing")
            .and_then(|p| p.get("price_1m_output_tokens"))
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0);
        let esforco = esforco_do_nome_aa(&nome, esf_padrao);
        melhor_por_par.insert(
            chave,
            DadosModeloAA {
                entrada: EntradaRanking {
                    harness: harness.to_owned(),
                    modelo: modelo.to_owned(),
                    esforco,
                    esforco_economico: None,
                    nome,
                    score,
                    elo: None,
                    preco_in,
                    preco_out,
                    motivo: format!("Artificial Analysis Intelligence Index {score}."),
                    fixado: None,
                },
                coding_index,
                math_index,
                terminal_bench,
                tokens_por_segundo,
            },
        );
    }
    let mut mapeados: Vec<DadosModeloAA> = melhor_por_par.into_values().collect();
    mapeados.sort_by(|a, b| {
        cmp_desc_f64(a.entrada.score, b.entrada.score)
            .then_with(|| a.entrada.modelo.cmp(&b.entrada.modelo))
    });
    (limite, mapeados)
}

/// Combina os sub-índices do Artificial Analysis v2 de acordo com a especialidade.
pub fn score_aa_para_especialidade(esp: &str, d: &DadosModeloAA) -> f64 {
    let intel = d.entrada.score;
    let score = match esp {
        "arquitetura" | "backend_sql" | "frontend_ui" | "revisao_cross" => {
            match (d.coding_index, d.terminal_bench) {
                (Some(c), Some(t)) => 0.45 * c + 0.30 * t + 0.25 * intel,
                (Some(c), None) => 0.65 * c + 0.35 * intel,
                (None, Some(t)) => 0.50 * t + 0.50 * intel,
                (None, None) => intel,
            }
        }
        "triagem" => {
            let base = match d.math_index {
                Some(m) => 0.65 * intel + 0.35 * m,
                None => intel,
            };
            // Pequeno bônus de latência (até +3 pts) para modelos rápidos na triagem.
            let bonus_vel = d
                .tokens_por_segundo
                .map(|tps| ((tps / 80.0).ln_1p() * 2.0).clamp(0.0, 3.0))
                .unwrap_or(0.0);
            (base + bonus_vel).min(100.0)
        }
        _ => intel,
    };
    (score * 10.0).round() / 10.0
}

/// Parseia o payload JSON da API v2 do Artificial Analysis (`/api/v2/language/models/free`),
/// deduplicando por `(harness, modelo)` mantendo a variante de maior score (ignorando modelos
/// fora do mapa, como `gemini-4-carbon`).
pub fn parsear_artificial_analysis(payload: &serde_json::Value) -> (usize, Vec<EntradaRanking>) {
    let (limite, detalhado) = parsear_artificial_analysis_detalhado(payload);
    let mapeados = detalhado.into_iter().map(|d| d.entrada).collect();
    (limite, mapeados)
}

// ── Kaggle Benchmarks (https://www.kaggle.com/api/v1/benchmarks/<owner>/<slug>/leaderboard) ─

const KAGGLE_FRONTEND_UI: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "swe-bench/swe-bench-multimodal",
        titulo: "SWE-bench Multimodal",
        task: None,
        peso: 0.35,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/landing-page-arena",
        titulo: "Landing Page Arena",
        task: None,
        peso: 0.30,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "kaggle/svg-arena",
        titulo: "SVG Arena",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "google/facts-multimodal",
        titulo: "FACTS Multimodal",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_ARQUITETURA: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "scale-ai/swebenchpro-v2-leaderboard",
        titulo: "SWE-bench Pro HARD-51",
        task: Some("HARD-51"),
        peso: 0.30,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "swe-bench/swe-bench-verified",
        titulo: "SWE-bench Verified",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/yc-bench",
        titulo: "YC-Bench",
        task: Some("Mean Final Funds"),
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/scicode",
        titulo: "SciCode",
        task: Some("SciCode Main Standard"),
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/gpqa",
        titulo: "GPQA Diamond",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_BACKEND_SQL: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "scale-ai/swebenchpro-v2-leaderboard",
        titulo: "SWE-bench Pro HARD-51",
        task: Some("HARD-51"),
        peso: 0.35,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "swe-bench/swe-bench-verified",
        titulo: "SWE-bench Verified",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "openclaw-foundation/shellbench",
        titulo: "ShellBench",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/livecodebench",
        titulo: "LiveCodeBench V6",
        task: Some("LiveCodeBench V6"),
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/scicode",
        titulo: "SciCode",
        task: Some("SciCode Main Standard"),
        peso: 0.10,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_REVISAO_CROSS: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "scale-ai/swebenchpro-v2-leaderboard",
        titulo: "SWE-bench Pro HARD-51",
        task: Some("HARD-51"),
        peso: 0.30,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "deepmind/hfe",
        titulo: "DeepMind HFE",
        task: None,
        peso: 0.30,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "swe-bench/swe-bench-verified",
        titulo: "SWE-bench Verified",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "google/facts-grounding",
        titulo: "FACTS Grounding",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_COPY_CONTEUDO: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "jobbench/jobbench-v1",
        titulo: "JobBench v1",
        task: None,
        peso: 0.45,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/eli5-arena",
        titulo: "ELI5 Arena",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "kaggle/corp-speak-arena",
        titulo: "Corp-Speak Arena",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "google/facts-parametric",
        titulo: "FACTS Parametric",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_MIDIA_VIDEO: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "heygen/code2video-arena",
        titulo: "Code2Video Arena",
        task: None,
        peso: 0.35,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "kaggle/animated-story-arena",
        titulo: "Animated Story Arena",
        task: None,
        peso: 0.30,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "kaggle/svg-arena",
        titulo: "SVG Arena",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "google/facts-multimodal",
        titulo: "FACTS Multimodal",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_PESQUISA: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "openai/browsecomp",
        titulo: "BrowseComp",
        task: None,
        peso: 0.25,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "google/facts-search",
        titulo: "FACTS Search",
        task: None,
        peso: 0.25,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "google/facts",
        titulo: "Google FACTS",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "quadrillion-ai/qualsbench",
        titulo: "QualsBench",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "openai/simpleqa",
        titulo: "SimpleQA",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_TRIAGEM: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "zapier/automationbench-1-5",
        titulo: "AutomationBench 1.5",
        task: None,
        peso: 0.35,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "scale-ai/mcp-atlas",
        titulo: "MCP Atlas",
        task: None,
        peso: 0.35,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/osworld-2-1",
        titulo: "OSWorld 2.1",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/math-500",
        titulo: "MATH-500",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

const KAGGLE_GERAL: &[FonteBoardKaggle] = &[
    FonteBoardKaggle {
        slug: "jobbench/jobbench-v1",
        titulo: "JobBench v1",
        task: None,
        peso: 0.25,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/yc-bench",
        titulo: "YC-Bench",
        task: Some("Mean Final Funds"),
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "deepmind/hfe",
        titulo: "DeepMind HFE",
        task: None,
        peso: 0.20,
        escala: EscalaKaggle::Razao,
    },
    FonteBoardKaggle {
        slug: "kaggle/game-arena",
        titulo: "Game Arena",
        task: Some("Score"),
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardKaggle {
        slug: "open-benchmarks/mmlu-pro",
        titulo: "MMLU-Pro",
        task: None,
        peso: 0.15,
        escala: EscalaKaggle::Razao,
    },
];

// ── LMArena (https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset) ────────────────

const LMARENA_FRONTEND_UI: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "webdev",
        titulo: "LMArena WebDev",
        peso: 0.65,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "vision",
        titulo: "LMArena Vision",
        peso: 0.35,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_ARQUITETURA: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "agent_capability",
        titulo: "LMArena Agent Capability",
        peso: 0.55,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "agent_task_outcome",
        titulo: "LMArena Agent Task Outcome",
        peso: 0.45,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_BACKEND_SQL: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "agent_capability",
        titulo: "LMArena Agent Capability",
        peso: 0.50,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "agent_task_outcome",
        titulo: "LMArena Agent Task Outcome",
        peso: 0.50,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_REVISAO_CROSS: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "text_factuality",
        titulo: "LMArena Text Factuality",
        peso: 0.55,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "agent_task_outcome",
        titulo: "LMArena Agent Task Outcome",
        peso: 0.45,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_COPY_CONTEUDO: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "text_style_control",
        titulo: "LMArena Text Arena",
        peso: 0.45,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "document",
        titulo: "LMArena Document",
        peso: 0.35,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "text_factuality",
        titulo: "LMArena Text Factuality",
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_MIDIA_VIDEO: &[FonteBoardLmarena] = &[FonteBoardLmarena {
    config: "vision",
    titulo: "LMArena Vision",
    peso: 1.0,
    escala: EscalaKaggle::Elo,
}];

const LMARENA_PESQUISA: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "search",
        titulo: "LMArena Search",
        peso: 0.55,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "search_factuality",
        titulo: "LMArena Search Factuality",
        peso: 0.45,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_TRIAGEM: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "agent_task_outcome",
        titulo: "LMArena Agent Task Outcome",
        peso: 0.60,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "agent_capability",
        titulo: "LMArena Agent Capability",
        peso: 0.40,
        escala: EscalaKaggle::Elo,
    },
];

const LMARENA_GERAL: &[FonteBoardLmarena] = &[
    FonteBoardLmarena {
        config: "text_style_control",
        titulo: "LMArena Text Arena",
        peso: 0.50,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "document",
        titulo: "LMArena Document",
        peso: 0.30,
        escala: EscalaKaggle::Elo,
    },
    FonteBoardLmarena {
        config: "agent_task_outcome",
        titulo: "LMArena Agent Task Outcome",
        peso: 0.20,
        escala: EscalaKaggle::Elo,
    },
];

pub fn boards_lmarena_especialidade(esp: &str) -> &'static [FonteBoardLmarena] {
    match esp {
        "frontend_ui" => LMARENA_FRONTEND_UI,
        "arquitetura" => LMARENA_ARQUITETURA,
        "backend_sql" => LMARENA_BACKEND_SQL,
        "revisao_cross" => LMARENA_REVISAO_CROSS,
        "copy_conteudo" => LMARENA_COPY_CONTEUDO,
        "midia_video" => LMARENA_MIDIA_VIDEO,
        "pesquisa" => LMARENA_PESQUISA,
        "triagem" => LMARENA_TRIAGEM,
        "geral" => LMARENA_GERAL,
        _ => &[],
    }
}

pub fn configs_lmarena_unicos() -> Vec<&'static str> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for &esp in ESPECIALIDADES {
        for b in boards_lmarena_especialidade(esp) {
            if vistos.insert(b.config) {
                out.push(b.config);
            }
        }
    }
    out
}

/// Parseia a resposta JSON do Hugging Face Datasets Server para `lmarena-ai/leaderboard-dataset`,
/// aceitando tanto `index_score` (agent_capability / agent_task_outcome) quanto `rating` (demais arenas).
pub fn parsear_lmarena_leaderboard(
    payload: &serde_json::Value,
    escala: EscalaKaggle,
) -> (usize, HashMap<(String, String), EntradaKaggle>) {
    let Some(rows) = payload.get("rows").and_then(|v| v.as_array()) else {
        return (0, HashMap::new());
    };
    let limite = rows.len().min(MAX_LINHAS_LMARENA);
    let extrair_val = |linha: &serde_json::Value| -> Option<f64> {
        linha
            .get("index_score")
            .or_else(|| linha.get("rating"))
            .or_else(|| linha.get("score"))
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0)
    };
    let mut max_val = f64::NEG_INFINITY;
    for item in rows.iter().take(limite) {
        let linha = item.get("row").unwrap_or(item);
        if let Some(v) = extrair_val(linha)
            && v > max_val
        {
            max_val = v;
        }
    }
    let mut melhor_por_par: HashMap<(String, String), EntradaKaggle> = HashMap::new();
    for item in rows.iter().take(limite) {
        let linha = item.get("row").unwrap_or(item);
        let Some(valor_bruto) = extrair_val(linha) else {
            continue;
        };
        let nome_bruto = linha
            .get("model_name")
            .or_else(|| linha.get("model"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if nome_bruto.trim().is_empty() {
            continue;
        }
        let Some((harness, modelo, esf_padrao)) =
            mapear_nome_kaggle("", nome_bruto, nome_bruto)
        else {
            continue;
        };
        let nome = cortar_chars(nome_bruto.trim(), MAX_NOME_MODELO_KAGGLE_CHARS, false);
        let nota_normalizada = match escala {
            EscalaKaggle::Percentual => {
                let p = if valor_bruto <= 1.0 {
                    valor_bruto * 100.0
                } else {
                    valor_bruto
                };
                p.clamp(0.0, 100.0)
            }
            EscalaKaggle::Razao => {
                if max_val > 0.0 && valor_bruto >= 0.0 {
                    ((valor_bruto / max_val) * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                }
            }
            EscalaKaggle::Elo => {
                if max_val.is_finite() {
                    (200.0 / (1.0 + 10.0_f64.powf((max_val - valor_bruto) / 400.0)))
                        .clamp(0.0, 100.0)
                } else {
                    50.0
                }
            }
        };
        let esforco = esforco_do_nome_aa(nome_bruto, esf_padrao);
        let chave = (harness.to_owned(), modelo.to_owned());
        if let Some(ant) = melhor_por_par.get(&chave)
            && ant.valor_bruto >= valor_bruto
        {
            continue;
        }
        melhor_por_par.insert(
            chave,
            EntradaKaggle {
                harness: harness.to_owned(),
                modelo: modelo.to_owned(),
                esforco,
                nome,
                nota_normalizada,
                valor_bruto,
                elo_bruto: (escala == EscalaKaggle::Elo).then_some(valor_bruto),
            },
        );
    }
    (limite, melhor_por_par)
}

pub fn fontes_benchmarks_especialidade(esp: &str) -> Vec<FonteBenchmarkInfo> {
    let mut out: Vec<FonteBenchmarkInfo> = boards_kaggle_especialidade(esp)
        .iter()
        .map(|b| FonteBenchmarkInfo {
            slug: b.slug.to_owned(),
            titulo: b.titulo.to_owned(),
            url: format!("https://www.kaggle.com/benchmarks/{}", b.slug),
            peso: b.peso,
            escala: match b.escala {
                EscalaKaggle::Elo => "elo",
                EscalaKaggle::Razao => "razao",
                EscalaKaggle::Percentual => "percentual",
            }
            .to_owned(),
        })
        .collect();
    for lm in boards_lmarena_especialidade(esp) {
        out.push(FonteBenchmarkInfo {
            slug: format!("lmarena/{}", lm.config),
            titulo: lm.titulo.to_owned(),
            url: "https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset".to_owned(),
            peso: lm.peso,
            escala: "elo".to_owned(),
        });
    }
    out
}

pub fn boards_kaggle_especialidade(esp: &str) -> &'static [FonteBoardKaggle] {
    match esp {
        "frontend_ui" => KAGGLE_FRONTEND_UI,
        "arquitetura" => KAGGLE_ARQUITETURA,
        "backend_sql" => KAGGLE_BACKEND_SQL,
        "revisao_cross" => KAGGLE_REVISAO_CROSS,
        "copy_conteudo" => KAGGLE_COPY_CONTEUDO,
        "midia_video" => KAGGLE_MIDIA_VIDEO,
        "pesquisa" => KAGGLE_PESQUISA,
        "triagem" => KAGGLE_TRIAGEM,
        "geral" => KAGGLE_GERAL,
        _ => &[],
    }
}

pub fn slugs_kaggle_unicos() -> Vec<&'static str> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for &esp in ESPECIALIDADES {
        for b in boards_kaggle_especialidade(esp) {
            if vistos.insert(b.slug) {
                out.push(b.slug);
            }
        }
    }
    out
}

fn esforco_do_nome_kaggle(cfg: &str, padrao: &str) -> String {
    let tokens: Vec<String> = cfg
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for nivel in ["persistent", "max", "xhigh", "high", "medium", "low"] {
        if tokens.iter().any(|t| t == nivel) {
            return nivel.to_owned();
        }
    }
    padrao.to_owned()
}

pub fn mapear_nome_kaggle(
    slug: &str,
    nome: &str,
    cfg: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let low = format!("{slug} {nome} {cfg}").to_ascii_lowercase();
    let tem_token = |alvo: &str| -> bool {
        low.split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
            .any(|t| t == alvo)
    };
    if low.contains("gemini") && low.contains("carbon") {
        return None;
    }
    if low.contains("claude")
        && low.contains("fable")
        && (low.contains("5.2") || low.contains("5-2"))
    {
        return Some(("claude", "fable", "max"));
    }
    if low.contains("claude")
        && low.contains("opus")
        && (low.contains("5.6") || low.contains("5-6"))
    {
        return Some(("claude", "opus", "max"));
    }
    if low.contains("claude")
        && low.contains("sonnet")
        && (low.contains("5.6") || low.contains("5-6"))
    {
        return Some(("claude", "sonnet", "max"));
    }
    if low.contains("claude")
        && low.contains("haiku")
        && (low.contains("5.5") || low.contains("5-5"))
    {
        return Some(("claude", "haiku", "max"));
    }
    if low.contains("gemini") && low.contains("helium") {
        return Some(("antigravity", "gemini-helium", "xhigh"));
    }
    if low.contains("orchestrator") && low.contains("neon") {
        return Some(("antigravity", "gemini-pro-orchestrator-neon", "xhigh"));
    }
    if low.contains("gemini") && tem_token("4") && low.contains("neon") {
        return Some(("antigravity", "gemini-4-neon", "xhigh"));
    }
    if low.contains("gemini") && tem_token("4") && low.contains("hydrogen") {
        return Some(("antigravity", "gemini-4-hydrogen", "high"));
    }
    if low.contains("gemini") && tem_token("4") && low.contains("argon") {
        return Some(("antigravity", "gemini-4-argon", "medium"));
    }
    if low.contains("grok") && (low.contains("4.7") || low.contains("4-7")) && low.contains("fast")
    {
        return Some(("grok", "grok-4.7-build-fast", "low"));
    }
    if low.contains("grok") && (low.contains("4.7") || low.contains("4-7")) {
        return Some(("grok", "grok-4.7", "high"));
    }
    if low.contains("gpt-6.3-astra") || low.contains("gpt-6.3 astra") {
        return Some(("codex", "gpt-6.3-astra", "persistent"));
    }
    if low.contains("gpt-6.2-astra") || low.contains("gpt-6.2 astra") {
        return Some(("codex", "gpt-6.2-astra", "xhigh"));
    }
    if low.contains("gpt-6.2-sol") || low.contains("gpt-6.2 sol") {
        return Some(("codex", "gpt-6.2-sol", "xhigh"));
    }
    if low.contains("gpt-6.1-sol") || low.contains("gpt-6.1 sol") {
        return Some(("codex", "gpt-6.1-sol", "max"));
    }
    if low.contains("gpt-6-astra") || low.contains("gpt-6 astra") {
        return Some(("codex", "gpt-6-astra", "max"));
    }
    None
}

fn extrair_valor_task_kaggle(linha: &serde_json::Value, task_alvo: Option<&str>) -> Option<f64> {
    let tasks = linha.get("taskResults").and_then(|v| v.as_array())?;
    let task = match task_alvo {
        Some(alvo) => tasks.iter().find(|t| {
            t.get("benchmarkTaskName")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n == alvo)
        }),
        None => tasks.first(),
    }?;
    let val = task
        .get("result")
        .and_then(|r| {
            r.get("numericResult")
                .and_then(|nr| nr.get("value"))
                .or_else(|| {
                    r.get("numericResultNullable")
                        .and_then(|nr| nr.get("value"))
                })
        })
        .and_then(|v| v.as_f64())?;
    if val.is_finite() { Some(val) } else { None }
}

/// Parseia o JSON de `GET /api/v1/benchmarks/<owner>/<slug>/leaderboard`, aplicando teto
/// defensivo (`MAX_LINHAS_KAGGLE`), normalizando na escala do board e deduplicando por
/// `(harness, modelo)` pela variante de maior pontuação bruta.
pub fn parsear_kaggle_leaderboard(
    payload: &serde_json::Value,
    task_alvo: Option<&str>,
    escala: EscalaKaggle,
) -> (usize, HashMap<(String, String), EntradaKaggle>) {
    let Some(rows) = payload.get("rows").and_then(|v| v.as_array()) else {
        return (0, HashMap::new());
    };
    let limite = rows.len().min(MAX_LINHAS_KAGGLE);
    let mut max_val = f64::NEG_INFINITY;
    for linha in rows.iter().take(limite) {
        if let Some(v) = extrair_valor_task_kaggle(linha, task_alvo)
            && v > max_val
        {
            max_val = v;
        }
    }
    let mut melhor_por_par: HashMap<(String, String), EntradaKaggle> = HashMap::new();
    for linha in rows.iter().take(limite) {
        let Some(valor_bruto) = extrair_valor_task_kaggle(linha, task_alvo) else {
            continue;
        };
        let slug = linha
            .get("modelVersionSlug")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let nome_bruto = linha
            .get("modelVersionName")
            .and_then(|v| v.as_str())
            .unwrap_or(slug);
        let cfg = linha
            .get("modelVersionConfigName")
            .and_then(|v| v.as_str())
            .or_else(|| linha.get("agentName").and_then(|v| v.as_str()))
            .unwrap_or("");
        let Some((harness, modelo, esf_padrao)) = mapear_nome_kaggle(slug, nome_bruto, cfg) else {
            continue;
        };
        let nome = cortar_chars(
            if cfg.trim().is_empty() {
                nome_bruto.trim()
            } else {
                cfg.trim()
            },
            MAX_NOME_MODELO_KAGGLE_CHARS,
            false,
        );
        let nota_normalizada = match escala {
            EscalaKaggle::Percentual => {
                let p = if valor_bruto <= 1.0 {
                    valor_bruto * 100.0
                } else {
                    valor_bruto
                };
                p.clamp(0.0, 100.0)
            }
            EscalaKaggle::Razao => {
                if max_val > 0.0 && valor_bruto >= 0.0 {
                    ((valor_bruto / max_val) * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                }
            }
            EscalaKaggle::Elo => {
                if max_val.is_finite() {
                    (200.0 / (1.0 + 10.0_f64.powf((max_val - valor_bruto) / 400.0)))
                        .clamp(0.0, 100.0)
                } else {
                    50.0
                }
            }
        };
        let esforco = esforco_do_nome_kaggle(cfg, esf_padrao);
        let chave = (harness.to_owned(), modelo.to_owned());
        if let Some(ant) = melhor_por_par.get(&chave)
            && ant.valor_bruto >= valor_bruto
        {
            continue;
        }
        melhor_por_par.insert(
            chave,
            EntradaKaggle {
                harness: harness.to_owned(),
                modelo: modelo.to_owned(),
                esforco,
                nome,
                nota_normalizada,
                valor_bruto,
                elo_bruto: (escala == EscalaKaggle::Elo).then_some(valor_bruto),
            },
        );
    }
    (limite, melhor_por_par)
}

// ── Persistência transacional em nucleo.db ──────────────────────────────────────────────────

pub async fn garantir_benchmarks(pool: &SqlitePool, agora_ms: i64) -> Result<(), Recusa> {
    let existentes: Vec<String> = sqlx::query_scalar("SELECT especialidade FROM benchmarks")
        .fetch_all(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let ja: HashSet<String> = existentes.into_iter().collect();
    if ja.len() < ESPECIALIDADES.len() || !ESPECIALIDADES.iter().all(|e| ja.contains(*e)) {
        tx_imediata!(pool, |tx| {
            for &esp in ESPECIALIDADES {
                if ja.contains(esp) {
                    continue;
                }
                let (fonte, ranking) = benchmark_padrao(esp);
                let ranking_json = serde_json::to_string(&ranking)
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                sqlx::query(
                    "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
                     VALUES (?, ?, ?, '', ?) ON CONFLICT(especialidade) DO NOTHING",
                )
                .bind(esp)
                .bind(fonte)
                .bind(&ranking_json)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            }
            Ok(())
        })?;
    }
    garantir_migracao_revisao_sem_grok(pool, agora_ms).await?;
    garantir_migracao_lyber_modelos(pool, agora_ms).await?;
    garantir_migracao_claude_56(pool, agora_ms).await?;
    garantir_migracao_calibracao_helium_elo(pool, agora_ms).await?;
    garantir_migracao_funcionarios_helium(pool, agora_ms).await?;
    Ok(())
}

pub async fn listar_benchmarks(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<Vec<BenchmarkLinha>, Recusa> {
    garantir_benchmarks(pool, agora_ms).await?;
    let rows = sqlx::query(
        "SELECT especialidade, fonte, ranking, proposta, atualizado_em FROM benchmarks",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let especialidade: String = r
            .try_get("especialidade")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let fonte: String = r
            .try_get("fonte")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let ranking_raw: String = r
            .try_get("ranking")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let proposta_raw: String = r
            .try_get("proposta")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let atualizado_em: i64 = r
            .try_get("atualizado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let ranking: Vec<EntradaRanking> = serde_json::from_str(&ranking_raw).unwrap_or_default();
        let proposta: Option<PropostaBenchmark> = if proposta_raw.trim().is_empty() {
            None
        } else {
            serde_json::from_str(&proposta_raw).ok()
        };
        out.push(BenchmarkLinha {
            especialidade,
            fonte,
            ranking,
            proposta,
            atualizado_em,
        });
    }
    Ok(out)
}

pub async fn mapa_benchmarks(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<HashMap<String, Vec<EntradaRanking>>, Recusa> {
    let linhas = listar_benchmarks(pool, agora_ms).await?;
    Ok(linhas
        .into_iter()
        .map(|l| (l.especialidade, l.ranking))
        .collect())
}

pub async fn definir_benchmark_manual(
    pool: &SqlitePool,
    opcoes_conta: &OpcoesAgentes,
    especialidade: &str,
    entrada: &EntradaBenchmarkManual,
    agora_ms: i64,
) -> Result<Option<EntradaRanking>, Recusa> {
    if !ESPECIALIDADES.contains(&especialidade) {
        return Err(Recusa::nao_encontrado("Especialidade não encontrada."));
    }
    garantir_benchmarks(pool, agora_ms).await?;

    tx_imediata!(pool, |tx| {
        if entrada.restaurar {
            let row_atual =
                sqlx::query("SELECT fonte, ranking FROM benchmarks WHERE especialidade = ?")
                    .bind(especialidade)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let fonte_atual: String = row_atual
                .as_ref()
                .and_then(|r| r.try_get("fonte").ok())
                .unwrap_or_default();
            let ranking_atual: Vec<EntradaRanking> = row_atual
                .as_ref()
                .and_then(|r| r.try_get::<String, _>("ranking").ok())
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();

            let (nova_fonte, novo_ranking) =
                if fonte_atual.contains("kaggle") && !ranking_atual.is_empty() {
                    let mut limpo: Vec<EntradaRanking> = ranking_atual
                        .into_iter()
                        .filter(|x| !(x.motivo == "Posto na mão." && x.score <= 0.0))
                        .map(|mut x| {
                            x.fixado = None;
                            x
                        })
                        .collect();
                    if limpo.is_empty() {
                        let (f, r) = benchmark_padrao(especialidade);
                        (f.to_owned(), r)
                    } else {
                        ordenar_entradas_por_medicao(especialidade, &mut limpo);
                        let f = fonte_atual
                            .strip_prefix("manual+")
                            .unwrap_or(&fonte_atual)
                            .to_owned();
                        (f, limpo)
                    }
                } else {
                    let (f, r) = benchmark_padrao(especialidade);
                    (f.to_owned(), r)
                };

            let ranking_json = serde_json::to_string(&novo_ranking)
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "UPDATE benchmarks SET fonte = ?, ranking = ?, proposta = '', atualizado_em = ? \
                 WHERE especialidade = ?",
            )
            .bind(&nova_fonte)
            .bind(&ranking_json)
            .bind(agora_ms)
            .bind(especialidade)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            return Ok(None);
        }

        let harness = entrada
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| HARNESSES.contains(s))
            .ok_or_else(|| Recusa::entrada_invalida("Informe harness válido e modelo."))?;
        let modelo = normalizar_id_modelo(entrada.modelo.as_deref());
        if modelo.is_empty() || modelo.chars().count() > 80 {
            return Err(Recusa::entrada_invalida("Informe harness e modelo."));
        }
        if let Some(ref e) = entrada.esforco
            && !ESFORCOS_VALIDOS.contains(&e.as_str())
        {
            return Err(Recusa::entrada_invalida("Esforço inválido."));
        }
        if let Some(ref e) = entrada.esforco_economico
            && !ESFORCOS_VALIDOS.contains(&e.as_str())
        {
            return Err(Recusa::entrada_invalida("Esforço econômico inválido."));
        }

        let prob1 = problema_na_escolha(
            opcoes_conta,
            harness,
            &modelo,
            entrada.esforco.as_deref().unwrap_or(""),
        );
        if !prob1.is_empty() {
            return Err(Recusa::entrada_invalida(prob1));
        }
        if let Some(ref ee) = entrada.esforco_economico {
            let prob2 = problema_na_escolha(opcoes_conta, harness, &modelo, ee);
            if !prob2.is_empty() {
                return Err(Recusa::entrada_invalida(prob2));
            }
        }

        let row_atual =
            sqlx::query("SELECT fonte, ranking FROM benchmarks WHERE especialidade = ?")
                .bind(especialidade)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let fonte_atual: String = row_atual
            .as_ref()
            .and_then(|r| r.try_get("fonte").ok())
            .unwrap_or_default();
        let row_ranking: Option<String> = row_atual.and_then(|r| r.try_get("ranking").ok());
        let mut ranking: Vec<EntradaRanking> = row_ranking
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| benchmark_padrao(especialidade).1);

        let idx = ranking
            .iter()
            .position(|x| x.harness == harness && x.modelo == modelo);
        let catalogo = catalogo_modelos_curado();
        let cat = catalogo
            .iter()
            .find(|c| c.harness == harness && c.modelo == modelo);

        let mut item_atual = if let Some(i) = idx {
            let mut existente = ranking.remove(i);
            if let Some(ref e) = entrada.esforco {
                existente.esforco = e.clone();
            }
            if let Some(ref ee) = entrada.esforco_economico {
                existente.esforco_economico = Some(ee.clone());
            }
            existente
        } else {
            EntradaRanking {
                harness: harness.to_owned(),
                modelo: modelo.clone(),
                esforco: entrada
                    .esforco
                    .clone()
                    .or_else(|| cat.map(|c| c.esforco_padrao.clone()))
                    .unwrap_or_else(|| "high".to_owned()),
                esforco_economico: Some(
                    entrada
                        .esforco_economico
                        .clone()
                        .unwrap_or_else(|| "medium".to_owned()),
                ),
                nome: entrada
                    .nome
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| cat.map(|c| c.nome.clone()))
                    .unwrap_or_else(|| format!("{harness}/{modelo}")),
                score: cat.and_then(|c| c.score).unwrap_or(0.0),
                elo: None,
                preco_in: cat.and_then(|c| c.preco_in),
                preco_out: cat.and_then(|c| c.preco_out),
                motivo: "Posto na mão.".to_owned(),
                fixado: None,
            }
        };

        if entrada.promover {
            for x in &mut ranking {
                x.fixado = None;
            }
            item_atual.fixado = Some(true);
            ranking.insert(0, item_atual.clone());
        } else if let Some(i) = idx {
            ranking.insert(i, item_atual.clone());
        } else {
            ranking.push(item_atual.clone());
        }

        let nova_fonte = if fonte_atual.contains("kaggle") {
            if fonte_atual.starts_with("manual+") {
                fonte_atual
            } else {
                format!("manual+{fonte_atual}")
            }
        } else {
            "manual+artificial_analysis".to_owned()
        };
        let ranking_json =
            serde_json::to_string(&ranking).map_err(|e| Recusa::erro_interno(e.to_string()))?;
        sqlx::query(
            "UPDATE benchmarks SET ranking = ?, proposta = '', fonte = ?, atualizado_em = ? \
             WHERE especialidade = ?",
        )
        .bind(&ranking_json)
        .bind(&nova_fonte)
        .bind(agora_ms)
        .bind(especialidade)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        Ok(Some(item_atual))
    })
}

fn ordenar_entradas_por_medicao(_esp: &str, lista: &mut [EntradaRanking]) {
    lista.sort_by(|a, b| {
        cmp_desc_f64(a.score, b.score)
            .then_with(|| cmp_desc_f64(a.elo.unwrap_or(0.0), b.elo.unwrap_or(0.0)))
    });
}

fn ordenar_preservando_fixados(_esp: &str, lista: &mut [EntradaRanking]) {
    let fixo = |x: &EntradaRanking| u8::from(x.fixado == Some(true));
    lista.sort_by(|a, b| {
        fixo(b)
            .cmp(&fixo(a))
            .then_with(|| cmp_desc_f64(a.score, b.score))
            .then_with(|| cmp_desc_f64(a.elo.unwrap_or(0.0), b.elo.unwrap_or(0.0)))
    });
}

fn supera_lider_com_margem(_esp: &str, melhor: &EntradaRanking, atual: &EntradaRanking) -> bool {
    if melhor.harness == atual.harness && melhor.modelo == atual.modelo {
        return false;
    }
    melhor.score >= atual.score + 3.0
}

fn descrever_troca_benchmark(
    _esp: &str,
    novo: &EntradaRanking,
    anterior: &EntradaRanking,
    origem: &str,
) -> String {
    format!(
        "{} ({}) passou {} ({}) {}.",
        novo.nome, novo.score, anterior.nome, anterior.score, origem
    )
}

async fn ler_troca_automatica_benchmark_tx(tx: &mut SqliteConnection) -> Result<bool, Recusa> {
    let val: Option<String> = sqlx::query_scalar(
        "SELECT valor FROM empresa_config WHERE chave = 'troca_automatica_benchmark' LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(val.is_none_or(|v| v.trim() != "0"))
}

pub async fn sincronizar_benchmarks_com_dados(
    pool: &SqlitePool,
    total_lidos: usize,
    mapeados: &[EntradaRanking],
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoBenchmarks, Recusa> {
    garantir_benchmarks(pool, agora_ms).await?;
    let por_modelo: HashMap<String, &EntradaRanking> = mapeados
        .iter()
        .map(|m| (format!("{}:{}", m.harness, m.modelo), m))
        .collect();

    tx_imediata!(pool, |tx| {
        let troca_automatica = ler_troca_automatica_benchmark_tx(tx).await?;
        let rows = sqlx::query("SELECT especialidade, ranking FROM benchmarks")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut propostas = 0usize;
        let mut aplicadas = 0usize;
        let mut mudancas: Vec<MudancaBenchmarkAuto> = Vec::new();
        for r in rows {
            let esp: String = r
                .try_get("especialidade")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_raw: String = r
                .try_get("ranking")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_antes: Vec<EntradaRanking> =
                serde_json::from_str(&ranking_raw).unwrap_or_default();
            if ranking_antes.is_empty() {
                continue;
            }
            let tem_fixado = ranking_antes.iter().any(|x| x.fixado == Some(true));
            let lider_anterior = {
                let mut prev = ranking_antes.clone();
                ordenar_preservando_fixados(&esp, &mut prev);
                prev.into_iter().next()
            };

            let mut atualizado: Vec<EntradaRanking> = ranking_antes
                .into_iter()
                .map(|mut item| {
                    if let Some(novo) = por_modelo.get(&format!("{}:{}", item.harness, item.modelo))
                    {
                        let mesmo_ou_maior = nivel_esforco(Some(&novo.esforco))
                            >= nivel_esforco(Some(&item.esforco));
                        if mesmo_ou_maior || novo.score > item.score {
                            item.score = novo.score;
                        }
                        if novo.preco_in.is_some() {
                            item.preco_in = novo.preco_in;
                        }
                        if novo.preco_out.is_some() {
                            item.preco_out = novo.preco_out;
                        }
                    }
                    item
                })
                .collect();

            if (esp == "arquitetura" || esp == "backend_sql")
                && let Some(topo_aa) = mapeados.first()
                && !atualizado
                    .iter()
                    .any(|x| x.harness == topo_aa.harness && x.modelo == topo_aa.modelo)
            {
                let mut novo = topo_aa.clone();
                novo.fixado = None;
                atualizado.push(novo);
            }

            if troca_automatica {
                ordenar_preservando_fixados(&esp, &mut atualizado);
                if !tem_fixado
                    && let (Some(ant), Some(novo)) = (lider_anterior.as_ref(), atualizado.first())
                    && (novo.harness != ant.harness || novo.modelo != ant.modelo)
                {
                    let motivo =
                        descrever_troca_benchmark(&esp, novo, ant, "no Artificial Analysis");
                    aplicadas += 1;
                    mudancas.push(MudancaBenchmarkAuto {
                        especialidade: esp.clone(),
                        de: format!("{}/{}", ant.harness, ant.modelo),
                        para: format!("{}/{}", novo.harness, novo.modelo),
                        motivo,
                    });
                }
                let novo_ranking_json = serde_json::to_string(&atualizado)
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                sqlx::query(
                    "UPDATE benchmarks SET ranking = ?, proposta = '', atualizado_em = ? WHERE especialidade = ?",
                )
                .bind(&novo_ranking_json)
                .bind(agora_ms)
                .bind(&esp)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                continue;
            }

            let Some(lider_atual) = atualizado.first().cloned() else {
                continue;
            };
            let melhor: Option<EntradaRanking> = if esp == "arquitetura" || esp == "backend_sql" {
                mapeados.first().cloned()
            } else {
                let mut copia = atualizado.clone();
                ordenar_entradas_por_medicao(&esp, &mut copia);
                copia.into_iter().next()
            };

            let mut prop_json = String::new();
            if let Some(m) = melhor
                && supera_lider_com_margem(&esp, &m, &lider_atual)
            {
                let pr = PropostaBenchmark {
                    especialidade: esp.clone(),
                    atual: lider_atual.clone(),
                    sugerido: m.clone(),
                    fonte: "artificial_analysis_v2".to_owned(),
                    motivo: descrever_troca_benchmark(
                        &esp,
                        &m,
                        &lider_atual,
                        "no Artificial Analysis",
                    ),
                    em: agora_ms,
                };
                prop_json =
                    serde_json::to_string(&pr).map_err(|e| Recusa::erro_interno(e.to_string()))?;
                propostas += 1;
            }

            let novo_ranking_json = serde_json::to_string(&atualizado)
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "UPDATE benchmarks SET ranking = ?, proposta = ?, atualizado_em = ? WHERE especialidade = ?",
            )
            .bind(&novo_ranking_json)
            .bind(&prop_json)
            .bind(agora_ms)
            .bind(&esp)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }

        Ok(ResultadoSincronizacaoBenchmarks {
            lidos: total_lidos,
            mapeados: mapeados.len(),
            propostas,
            aplicadas,
            mudancas,
        })
    })
}

fn normalizar_modelo_telemetria(agente: &str, modelo_raw: &str) -> String {
    let m = normalizar_id_modelo(Some(modelo_raw)).trim().to_ascii_lowercase();
    if m.is_empty() {
        return String::new();
    }
    if agente == "claude" {
        if m.contains("fable") {
            return "fable".to_owned();
        }
        if m.contains("opus") {
            return "opus".to_owned();
        }
        if m.contains("sonnet") {
            return "sonnet".to_owned();
        }
        if m.contains("haiku") {
            return "haiku".to_owned();
        }
    }
    m
}

/// Agrega a telemetria real dos últimos 30 dias do CorpPane (`conversas`, `conversas_troca_limite`
/// e `entregas`) por `(especialidade, harness, modelo)`.
/// Só entra no ranking quando há amostra mínima (`MIN_AMOSTRA_TELEMETRIA_INTERNA = 5`).
/// Consultas em tabelas opcionais falham em silêncio para compatibilidade com bancos mínimos de teste.
pub async fn calcular_telemetria_interna_30d(
    pool: &SqlitePool,
    agora_ms: i64,
) -> HashMap<(String, String, String), TelemetriaInternaModelo> {
    let corte = agora_ms.saturating_sub(JANELA_TELEMETRIA_INTERNA_MS);

    // 1. Conversas nos últimos 30 dias agrupadas por especialidade do funcionário (ou 'geral') + agente + modelo.
    let conv_rows: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT COALESCE(NULLIF(f.especialidade, ''), 'geral'), \
                c.agente, \
                c.modelo_atual, \
                COALESCE(c.situacao, ''), \
                COALESCE(c.estado, ''), \
                COALESCE(c.limite, '') \
           FROM conversas c \
           LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
          WHERE c.atualizado_em >= ?1 \
            AND c.agente != '' \
            AND c.modelo_atual != ''",
    )
    .bind(corte)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    // (total, concluidas, falhas, trocas_limite, entregas_no_ar, entregas_falhas)
    let mut acum: HashMap<(String, String, String), (usize, usize, usize, usize, usize, usize)> =
        HashMap::new();

    for (esp, agente, modelo_raw, situacao, estado, limite) in conv_rows {
        let modelo = normalizar_modelo_telemetria(&agente, &modelo_raw);
        if modelo.is_empty() {
            continue;
        }
        let ent = acum
            .entry((esp, agente, modelo))
            .or_insert((0, 0, 0, 0, 0, 0));
        ent.0 += 1;
        let tem_falha = matches!(situacao.as_str(), "parou" | "travada" | "erro")
            || !limite.trim().is_empty();
        if tem_falha {
            ent.2 += 1;
        } else if situacao == "concluida" || estado == "concluida" || estado == "arquivada" {
            ent.1 += 1;
        }
    }

    // 2. Trocas por limite nos últimos 30 dias (penaliza modelos/provedores que travam em cota).
    let troca_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT COALESCE(NULLIF(f.especialidade, ''), 'geral'), \
                c.agente, \
                COALESCE(NULLIF(t.de_modelo, ''), c.modelo_atual) \
           FROM conversas_troca_limite t \
           JOIN conversas c ON c.id = t.conversa_id \
           LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
          WHERE t.em >= ?1",
    )
    .bind(corte)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (esp, agente, modelo_raw) in troca_rows {
        let modelo = normalizar_modelo_telemetria(&agente, &modelo_raw);
        if let Some(ent) = acum.get_mut(&(esp, agente, modelo)) {
            ent.3 += 1;
        }
    }

    // 3. Entregas associadas às conversas nos últimos 30 dias (sucesso no ar vs falha/rejeição).
    let entrega_rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT COALESCE(NULLIF(f.especialidade, ''), 'geral'), \
                c.agente, \
                c.modelo_atual, \
                COALESCE(e.estado, '') \
           FROM entregas e \
           JOIN conversas c ON c.id = e.conversa_id \
           LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
          WHERE COALESCE(e.atualizado_em, e.criado_em, 0) >= ?1 \
            AND c.agente != '' \
            AND c.modelo_atual != ''",
    )
    .bind(corte)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (esp, agente, modelo_raw, est_ent) in entrega_rows {
        let modelo = normalizar_modelo_telemetria(&agente, &modelo_raw);
        if let Some(ent) = acum.get_mut(&(esp, agente, modelo)) {
            if matches!(est_ent.as_str(), "no_ar" | "aprovada" | "pronta") {
                ent.4 += 1;
            } else if matches!(est_ent.as_str(), "falhou" | "rejeitada" | "recusada") {
                ent.5 += 1;
            }
        }
    }

    let mut out = HashMap::new();
    for (chave, (total, concluidas, falhas, trocas_limite, ent_ok, ent_fail)) in acum {
        if total < MIN_AMOSTRA_TELEMETRIA_INTERNA {
            continue;
        }
        let em_curso_ok = total.saturating_sub(concluidas.saturating_add(falhas));
        let taxa_conv = ((concluidas as f64) + 0.65 * (em_curso_ok as f64)) / (total as f64);
        let taxa_estabilidade = 1.0 - ((trocas_limite as f64) / (total as f64)).min(1.0);
        let base_conv = (0.75 * taxa_conv + 0.25 * taxa_estabilidade) * 100.0;
        let total_ent = ent_ok + ent_fail;
        let nota_bruta = if total_ent > 0 {
            let taxa_ent = (ent_ok as f64 / total_ent as f64) * 100.0;
            0.75 * base_conv + 0.25 * taxa_ent
        } else {
            base_conv
        };
        let nota = (nota_bruta.clamp(0.0, 100.0) * 10.0).round() / 10.0;
        out.insert(
            chave,
            TelemetriaInternaModelo {
                total,
                concluidas,
                falhas,
                trocas_limite,
                entregas_no_ar: ent_ok,
                entregas_falhas: ent_fail,
                nota,
            },
        );
    }
    out
}

/// Sincroniza os rankings de cada especialidade combinando placares ao vivo do Kaggle
/// Benchmarks (por especialidade) e Artificial Analysis (quando disponível).
/// Wrapper retrocompatível para [`sincronizar_benchmarks_completo`].
pub async fn sincronizar_benchmarks_kaggle_e_aa(
    pool: &SqlitePool,
    boards_kaggle: &HashMap<String, serde_json::Value>,
    total_aa_lidos: usize,
    aa_mapeados: &[EntradaRanking],
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoCompleta, Recusa> {
    let aa_det: Vec<DadosModeloAA> = aa_mapeados
        .iter()
        .cloned()
        .map(|entrada| DadosModeloAA {
            entrada,
            coding_index: None,
            math_index: None,
            terminal_bench: None,
            tokens_por_segundo: None,
        })
        .collect();
    let lmarena_vazio = HashMap::new();
    sincronizar_benchmarks_completo(
        pool,
        boards_kaggle,
        &lmarena_vazio,
        total_aa_lidos,
        &aa_det,
        agora_ms,
    )
    .await
}

/// Sincroniza os rankings combinando **4 sinais reais**:
/// 1. Kaggle Benchmarks (placares por especialidade, com tasks explícitas);
/// 2. LMArena (`lmarena-ai/leaderboard-dataset`, arenas especializadas em Elo);
/// 3. Artificial Analysis v2 (com sub-índices `coding_index`, `math_index`, `terminal_bench` e velocidade);
/// 4. Telemetria interna dos últimos 30 dias do próprio CorpPane (peso gradual de 8% a 20% quando `>= 5` conversas).
pub async fn sincronizar_benchmarks_completo(
    pool: &SqlitePool,
    boards_kaggle: &HashMap<String, serde_json::Value>,
    boards_lmarena: &HashMap<String, serde_json::Value>,
    total_aa_lidos: usize,
    aa_detalhado: &[DadosModeloAA],
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoCompleta, Recusa> {
    garantir_benchmarks(pool, agora_ms).await?;

    let aa_por_modelo: HashMap<(String, String), &DadosModeloAA> = aa_detalhado
        .iter()
        .map(|m| ((m.entrada.harness.clone(), m.entrada.modelo.clone()), m))
        .collect();
    let catalogo = catalogo_modelos_curado();
    let cat_por_modelo: HashMap<(String, String), &ItemCatalogoModelo> = catalogo
        .iter()
        .map(|c| ((c.harness.clone(), c.modelo.clone()), c))
        .collect();
    let telemetria_30d = calcular_telemetria_interna_30d(pool, agora_ms).await;

    // Parseia cada board Kaggle único recebido apenas uma vez
    type BoardParseado = (usize, HashMap<(String, String), EntradaKaggle>);
    type MapaBoardsParseados = HashMap<(&'static str, Option<&'static str>), BoardParseado>;
    let mut parsed_boards: MapaBoardsParseados = HashMap::new();
    let mut linhas_lidas_kaggle = 0usize;
    let mut boards_com_sucesso = 0usize;
    let mut slugs_sucesso = HashSet::new();

    for &esp in ESPECIALIDADES {
        for b in boards_kaggle_especialidade(esp) {
            if parsed_boards.contains_key(&(b.slug, b.task)) {
                continue;
            }
            if let Some(payload) = boards_kaggle.get(b.slug) {
                let (n, mapa) = parsear_kaggle_leaderboard(payload, b.task, b.escala);
                if slugs_sucesso.insert(b.slug) {
                    linhas_lidas_kaggle += n;
                    boards_com_sucesso += 1;
                }
                parsed_boards.insert((b.slug, b.task), (n, mapa));
            }
        }
    }

    // Parseia cada config LMArena único recebido apenas uma vez
    let mut parsed_lmarena: HashMap<&'static str, BoardParseado> = HashMap::new();
    let mut linhas_lidas_lmarena = 0usize;
    let mut lmarena_boards_com_sucesso = 0usize;
    for &esp in ESPECIALIDADES {
        for lm in boards_lmarena_especialidade(esp) {
            if parsed_lmarena.contains_key(lm.config) {
                continue;
            }
            if let Some(payload) = boards_lmarena.get(lm.config) {
                let (n, mapa) = parsear_lmarena_leaderboard(payload, lm.escala);
                linhas_lidas_lmarena += n;
                lmarena_boards_com_sucesso += 1;
                parsed_lmarena.insert(lm.config, (n, mapa));
            }
        }
    }

    let modelos_telemetria_interna = telemetria_30d.len();

    tx_imediata!(pool, |tx| {
        let troca_automatica = ler_troca_automatica_benchmark_tx(tx).await?;
        let rows = sqlx::query("SELECT especialidade, fonte, ranking FROM benchmarks")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut propostas = 0usize;
        let mut aplicadas = 0usize;
        let mut mudancas: Vec<MudancaBenchmarkAuto> = Vec::new();
        let mut modelos_mapeados_globais: HashSet<(String, String)> = aa_detalhado
            .iter()
            .map(|m| (m.entrada.harness.clone(), m.entrada.modelo.clone()))
            .collect();

        for r in rows {
            let esp: String = r
                .try_get("especialidade")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if esp == "sem_censura" {
                continue;
            }
            let fonte_atual: String = r
                .try_get("fonte")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_raw: String = r
                .try_get("ranking")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_antes: Vec<EntradaRanking> =
                serde_json::from_str(&ranking_raw).unwrap_or_default();
            if ranking_antes.is_empty() {
                continue;
            }
            let tem_fixado = ranking_antes.iter().any(|x| x.fixado == Some(true));
            let lider_anterior = {
                let mut prev = ranking_antes.clone();
                ordenar_preservando_fixados(&esp, &mut prev);
                prev.into_iter().next()
            };

            // Agrega notas do Kaggle + LMArena para esta especialidade (peso relativo 0.65 Kaggle / 0.35 LMArena).
            // Cada placar ativo é centrado na própria média entre os modelos mapeados antes de ponderar
            // (efeito fixo por placar), eliminando o paradoxo de Simpson onde faltar em uma arena dura
            // (ex.: ELI5 Arena ou Landing Page Arena) dava bônus fantasma a modelos ausentes. Da mesma
            // forma, Elos de arenas em escalas diferentes são ancorados à escala da arena Elo de maior
            // peso antes da média, mantendo o valor exato quando há apenas uma arena Elo.
            let boards_esp = boards_kaggle_especialidade(&esp);
            let lm_esp = boards_lmarena_especialidade(&esp);
            // (peso_ef, titulo, usou_kaggle, entradas_filtradas, media_norm, media_elo)
            type BoardAtivo<'a> = (
                f64,
                &'static str,
                bool,
                Vec<(&'a (String, String), &'a EntradaKaggle)>,
                f64,
                Option<f64>,
            );
            let mut fontes_ativas: Vec<(
                f64,
                &'static str,
                bool,
                &HashMap<(String, String), EntradaKaggle>,
            )> = Vec::new();
            for b in boards_esp {
                if let Some((_, mapa)) = parsed_boards.get(&(b.slug, b.task)) {
                    fontes_ativas.push((b.peso * 0.65, b.titulo, true, mapa));
                }
            }
            for lm in lm_esp {
                if let Some((_, mapa)) = parsed_lmarena.get(lm.config) {
                    fontes_ativas.push((lm.peso * 0.35, lm.titulo, false, mapa));
                }
            }

            let mut boards_ativos: Vec<BoardAtivo<'_>> = Vec::new();
            let mut esp_usou_kaggle = false;
            let mut esp_usou_lmarena = false;
            let mut esp_usou_interno = false;

            for (peso_ef, titulo, eh_kaggle, mapa) in fontes_ativas {
                let entradas: Vec<(&(String, String), &EntradaKaggle)> = mapa
                    .iter()
                    .filter(|(par, _)| {
                        !(esp == "revisao_cross" && par.0 == "grok" && par.1 == "grok-4.7")
                    })
                    .collect();
                if entradas.is_empty() {
                    continue;
                }
                if eh_kaggle {
                    esp_usou_kaggle = true;
                } else {
                    esp_usou_lmarena = true;
                }
                let soma_norm: f64 = entradas.iter().map(|(_, e)| e.nota_normalizada).sum();
                let media_norm = soma_norm / entradas.len() as f64;
                let mut soma_elo = 0.0;
                let mut n_elo = 0usize;
                for (par, e) in &entradas {
                    modelos_mapeados_globais.insert((*par).clone());
                    if let Some(elo) = e.elo_bruto {
                        soma_elo += elo;
                        n_elo += 1;
                    }
                }
                let media_elo = (n_elo > 0).then(|| soma_elo / n_elo as f64);
                boards_ativos.push((peso_ef, titulo, eh_kaggle, entradas, media_norm, media_elo));
            }

            let soma_pesos_ativos: f64 = boards_ativos.iter().map(|b| b.0).sum();
            let media_global_norm = if soma_pesos_ativos > 0.0 {
                boards_ativos.iter().map(|b| b.0 * b.4).sum::<f64>() / soma_pesos_ativos
            } else {
                0.0
            };
            // Escala Elo de referência: média da arena Elo de maior peso efetivo na especialidade.
            let mut peso_elo_ref = -1.0_f64;
            let mut elo_ref: Option<f64> = None;
            for b in &boards_ativos {
                if let Some(m_elo) = b.5
                    && b.0 > peso_elo_ref
                {
                    peso_elo_ref = b.0;
                    elo_ref = Some(m_elo);
                }
            }

            // (soma_delta_norm_ponderada, soma_pesos, soma_elo_ancorado_ponderada, soma_pesos_elo, n_boards, melhor_esforco_entrada, titulos, usou_kaggle, usou_lmarena)
            type AcumExterno = (
                f64,
                f64,
                f64,
                f64,
                usize,
                EntradaKaggle,
                Vec<&'static str>,
                bool,
                bool,
            );
            let mut acum: HashMap<(String, String), AcumExterno> = HashMap::new();

            for (peso_ef, titulo, eh_kaggle, entradas, media_norm, media_elo) in boards_ativos {
                for (par, ent) in entradas {
                    let entry = acum.entry(par.clone()).or_insert_with(|| {
                        (0.0, 0.0, 0.0, 0.0, 0, ent.clone(), Vec::new(), false, false)
                    });
                    entry.0 += (ent.nota_normalizada - media_norm) * peso_ef;
                    entry.1 += peso_ef;
                    if let (Some(elo), Some(m_elo), Some(e_ref)) = (ent.elo_bruto, media_elo, elo_ref)
                    {
                        let elo_ancorado = (elo - m_elo) + e_ref;
                        entry.2 += elo_ancorado * peso_ef;
                        entry.3 += peso_ef;
                    }
                    entry.4 += 1;
                    if nivel_esforco(Some(&ent.esforco)) > nivel_esforco(Some(&entry.5.esforco)) {
                        entry.5 = ent.clone();
                    }
                    if !entry.6.contains(&titulo) {
                        entry.6.push(titulo);
                    }
                    if eh_kaggle {
                        entry.7 = true;
                    } else {
                        entry.8 = true;
                    }
                }
            }

            let tem_tel_esp = ranking_antes.iter().any(|x| {
                telemetria_30d.contains_key(&(esp.clone(), x.harness.clone(), x.modelo.clone()))
            });
            if acum.is_empty() && aa_detalhado.is_empty() && !tem_tel_esp {
                continue;
            }

            type ScoreExternoAgregado = (f64, Option<f64>, usize, EntradaKaggle, String);
            let mut sk_por_par: HashMap<(String, String), ScoreExternoAgregado> = HashMap::new();
            for (par, (sn_delta, sp, se, spe, nb, ent, titulos, _, _)) in acum {
                if sp > 0.0 {
                    let sk = (media_global_norm + (sn_delta / sp)).clamp(0.0, 100.0);
                    let elo = (spe > 0.0).then(|| (se / spe).round());
                    let lista_tit = titulos.join(" · ");
                    sk_por_par.insert(par, (sk, elo, nb, ent, lista_tit));
                }
            }

            let score_aa_de =
                |par: &(String, String), fallback_item: Option<&EntradaRanking>| -> Option<f64> {
                    if let Some(aa) = aa_por_modelo.get(par) {
                        return Some(score_aa_para_especialidade(&esp, aa));
                    }
                    if let Some(cat) = cat_por_modelo.get(par)
                        && let Some(s) = cat.score
                    {
                        return Some(s);
                    }
                    fallback_item.map(|x| x.score).filter(|&s| s > 0.0)
                };

            // Calibra a escala Kaggle/LMArena (0..100) para a escala de eficiência da casa usando âncora AA/catálogo
            let mut soma_delta = 0.0;
            let mut n_delta = 0usize;
            for (par, (sk, _, _, _, _)) in &sk_por_par {
                if let Some(s_aa) = score_aa_de(par, None) {
                    soma_delta += s_aa - sk;
                    n_delta += 1;
                }
            }
            let delta = if n_delta > 0 {
                soma_delta / n_delta as f64
            } else {
                0.0
            };

            let aplicar_telemetria = |par: &(String, String), score_ext: f64| -> (f64, Option<&TelemetriaInternaModelo>) {
                let chave = (esp.clone(), par.0.clone(), par.1.clone());
                let Some(tel) = telemetria_30d.get(&chave) else {
                    return (score_ext, None);
                };
                // Peso cresce linearmente de 8% (5 conversas) até 20% (>= 20 conversas).
                let frac = ((tel.total.saturating_sub(MIN_AMOSTRA_TELEMETRIA_INTERNA)) as f64 / 15.0)
                    .clamp(0.0, 1.0);
                let peso = 0.08 + (PESO_MAX_TELEMETRIA_INTERNA - 0.08) * frac;
                let nota_calibrada = (tel.nota * 0.70).clamp(15.0, 75.0);
                let misto = ((1.0 - peso) * score_ext + peso * nota_calibrada).clamp(1.0, 100.0);
                (((misto * 10.0).round() / 10.0), Some(tel))
            };

            let compor_score = |par: &(String, String),
                                fallback_item: Option<&EntradaRanking>|
             -> Option<(f64, Option<f64>, usize, Option<&TelemetriaInternaModelo>)> {
                let kag = sk_por_par.get(par);
                let aa_s = score_aa_de(par, fallback_item);
                let base = match (kag, aa_s) {
                    (Some((sk, elo, nb, _, _)), Some(s_aa)) => {
                        let alinhado = (sk + delta).clamp(1.0, 100.0);
                        let comp = ((0.5 * s_aa + 0.5 * alinhado) * 10.0).round() / 10.0;
                        Some((comp, *elo, *nb))
                    }
                    (Some((sk, elo, nb, _, _)), None) => {
                        let alinhado = ((sk + delta).clamp(1.0, 100.0) * 10.0).round() / 10.0;
                        Some((alinhado, *elo, *nb))
                    }
                    (None, Some(s_aa)) if aa_por_modelo.contains_key(par) => {
                        let elo = aa_por_modelo.get(par).and_then(|aa| aa.entrada.elo);
                        Some((s_aa, elo, 0))
                    }
                    (None, Some(s_fb))
                        if telemetria_30d
                            .contains_key(&(esp.clone(), par.0.clone(), par.1.clone())) =>
                    {
                        Some((s_fb, fallback_item.and_then(|x| x.elo), 0))
                    }
                    _ => None,
                }?;
                let (score_final, tel_opt) = aplicar_telemetria(par, base.0);
                Some((score_final, base.1, base.2, tel_opt))
            };

            let mut atualizado: Vec<EntradaRanking> = ranking_antes
                .into_iter()
                .map(|mut item| {
                    let par = (item.harness.clone(), item.modelo.clone());
                    if let Some(cat) = cat_por_modelo.get(&par) {
                        item.nome = cat.nome.clone();
                        if !aa_por_modelo.contains_key(&par) {
                            if cat.preco_in.is_some() {
                                item.preco_in = cat.preco_in;
                            }
                            if cat.preco_out.is_some() {
                                item.preco_out = cat.preco_out;
                            }
                        }
                    }
                    if let Some(aa) = aa_por_modelo.get(&par) {
                        if aa.entrada.preco_in.is_some() {
                            item.preco_in = aa.entrada.preco_in;
                        }
                        if aa.entrada.preco_out.is_some() {
                            item.preco_out = aa.entrada.preco_out;
                        }
                    }
                    if let Some((novo_score, novo_elo, nb, tel_opt)) =
                        compor_score(&par, Some(&item))
                    {
                        if tel_opt.is_some() {
                            esp_usou_interno = true;
                        }
                        let mesmo_ou_maior = aa_por_modelo.get(&par).is_none_or(|aa| {
                            nivel_esforco(Some(&aa.entrada.esforco))
                                >= nivel_esforco(Some(&item.esforco))
                        });
                        if nb > 0 || tel_opt.is_some() || mesmo_ou_maior || novo_score > item.score
                        {
                            item.score = novo_score;
                        }
                        if let Some(e) = novo_elo {
                            item.elo = Some(e);
                        }
                        let sufixo_tel = tel_opt
                            .map(|t| format!(" + interno 30d ({}%, {} convs)", t.nota, t.total))
                            .unwrap_or_default();
                        if nb > 0 {
                            let (sk_arred, lista_tit) = sk_por_par
                                .get(&par)
                                .map(|(sk, _, _, _, tit)| {
                                    ((sk * 10.0).round() / 10.0, tit.as_str())
                                })
                                .unwrap_or((novo_score, "Benchmarks"));
                            let sufixo_aa = if aa_por_modelo.contains_key(&par) {
                                " + AA ao vivo"
                            } else if cat_por_modelo.get(&par).and_then(|c| c.score).is_some() {
                                " + AA"
                            } else {
                                ""
                            };
                            let rotulo_boards = if lista_tit.is_empty() {
                                format!("Kaggle ({nb} placar(es), norm. {sk_arred})")
                            } else {
                                format!("{lista_tit} ({nb} placar(es), norm. {sk_arred})")
                            };
                            item.motivo =
                                format!("{rotulo_boards}{sufixo_aa}{sufixo_tel}: score {novo_score}.");
                        } else if !sufixo_tel.is_empty() {
                            let base_m = item
                                .motivo
                                .split(" + interno 30d")
                                .next()
                                .unwrap_or(&item.motivo)
                                .trim_end_matches('.');
                            item.motivo = format!("{base_m}{sufixo_tel}: score {novo_score}.");
                        }
                    }
                    item
                })
                .collect();

            // Inclui candidatos do catálogo que pontuaram bem no Kaggle/LMArena nessa especialidade e ainda não estavam na lista
            for (par, (sk, elo, nb, ent, lista_tit)) in &sk_por_par {
                if atualizado
                    .iter()
                    .any(|x| x.harness == par.0 && x.modelo == par.1)
                {
                    continue;
                }
                let Some(cat) = cat_por_modelo.get(par) else {
                    continue;
                };
                let Some((comp, _, _, tel_opt)) = compor_score(par, None) else {
                    continue;
                };
                if tel_opt.is_some() {
                    esp_usou_interno = true;
                }
                let sk_arred = (sk * 10.0).round() / 10.0;
                let rotulo_boards = if lista_tit.is_empty() {
                    format!("Kaggle ({nb} placar(es), norm. {sk_arred})")
                } else {
                    format!("{lista_tit} ({nb} placar(es), norm. {sk_arred})")
                };
                let sufixo_tel = tel_opt
                    .map(|t| format!(" + interno 30d ({}%, {} convs)", t.nota, t.total))
                    .unwrap_or_default();
                atualizado.push(EntradaRanking {
                    harness: cat.harness.clone(),
                    modelo: cat.modelo.clone(),
                    esforco: if ent.esforco.is_empty() {
                        cat.esforco_padrao.clone()
                    } else {
                        ent.esforco.clone()
                    },
                    esforco_economico: Some("medium".to_owned()),
                    nome: cat.nome.clone(),
                    score: comp,
                    elo: *elo,
                    preco_in: cat.preco_in,
                    preco_out: cat.preco_out,
                    motivo: format!("{rotulo_boards} + catálogo{sufixo_tel}: score {comp}."),
                    fixado: None,
                });
            }

            let usa_kaggle = esp_usou_kaggle;
            let usa_lmarena = esp_usou_lmarena;
            let usa_aa = !aa_detalhado.is_empty();
            let mut partes_fonte: Vec<&str> = Vec::new();
            if usa_kaggle {
                partes_fonte.push(if !usa_lmarena && !usa_aa && !esp_usou_interno {
                    "kaggle_benchmarks"
                } else {
                    "kaggle"
                });
            }
            if usa_lmarena {
                partes_fonte.push("lmarena");
            }
            if usa_aa {
                partes_fonte.push(if !usa_kaggle && !usa_lmarena && !esp_usou_interno {
                    "artificial_analysis_v2"
                } else {
                    "artificial_analysis"
                });
            }
            if esp_usou_interno {
                partes_fonte.push("interno");
            }
            let tag_fonte_str = if partes_fonte.is_empty() {
                fonte_atual.clone()
            } else {
                partes_fonte.join("+")
            };
            let nova_fonte = if tem_fixado && !tag_fonte_str.starts_with("manual+") {
                format!("manual+{tag_fonte_str}")
            } else if !tem_fixado {
                tag_fonte_str
                    .strip_prefix("manual+")
                    .unwrap_or(&tag_fonte_str)
                    .to_owned()
            } else {
                tag_fonte_str.clone()
            };
            let origem_texto = match (usa_kaggle, usa_lmarena, usa_aa) {
                (true, true, true) => "nos placares Kaggle + LMArena + AA",
                (true, true, false) => "nos placares Kaggle + LMArena",
                (true, false, true) => "nos placares Kaggle + AA",
                (true, false, false) => "nos placares Kaggle",
                (false, true, true) => "nos placares LMArena + AA",
                (false, true, false) => "nos placares LMArena",
                (false, false, true) => "no Artificial Analysis",
                (false, false, false) => "na telemetria interna 30d",
            };

            if troca_automatica {
                ordenar_preservando_fixados(&esp, &mut atualizado);
                if !tem_fixado
                    && let (Some(ant), Some(novo)) = (lider_anterior.as_ref(), atualizado.first())
                    && (novo.harness != ant.harness || novo.modelo != ant.modelo)
                {
                    let motivo = descrever_troca_benchmark(&esp, novo, ant, origem_texto);
                    aplicadas += 1;
                    mudancas.push(MudancaBenchmarkAuto {
                        especialidade: esp.clone(),
                        de: format!("{}/{}", ant.harness, ant.modelo),
                        para: format!("{}/{}", novo.harness, novo.modelo),
                        motivo,
                    });
                }
                let novo_ranking_json = serde_json::to_string(&atualizado)
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                sqlx::query(
                    "UPDATE benchmarks SET fonte = ?, ranking = ?, proposta = '', atualizado_em = ? WHERE especialidade = ?",
                )
                .bind(&nova_fonte)
                .bind(&novo_ranking_json)
                .bind(agora_ms)
                .bind(&esp)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                continue;
            }

            let Some(lider_atual) = atualizado.first().cloned() else {
                continue;
            };
            let mut copia = atualizado.clone();
            ordenar_entradas_por_medicao(&esp, &mut copia);
            let melhor = copia.into_iter().next();

            let mut prop_json = String::new();
            if let Some(m) = melhor
                && supera_lider_com_margem(&esp, &m, &lider_atual)
            {
                let pr = PropostaBenchmark {
                    especialidade: esp.clone(),
                    atual: lider_atual.clone(),
                    sugerido: m.clone(),
                    fonte: tag_fonte_str.clone(),
                    motivo: descrever_troca_benchmark(&esp, &m, &lider_atual, origem_texto),
                    em: agora_ms,
                };
                prop_json =
                    serde_json::to_string(&pr).map_err(|e| Recusa::erro_interno(e.to_string()))?;
                propostas += 1;
            }

            let novo_ranking_json = serde_json::to_string(&atualizado)
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "UPDATE benchmarks SET fonte = ?, ranking = ?, proposta = ?, atualizado_em = ? WHERE especialidade = ?",
            )
            .bind(&nova_fonte)
            .bind(&novo_ranking_json)
            .bind(&prop_json)
            .bind(agora_ms)
            .bind(&esp)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }

        Ok(ResultadoSincronizacaoCompleta {
            boards_consultados: slugs_kaggle_unicos().len(),
            boards_com_sucesso,
            linhas_lidas_kaggle,
            lmarena_boards_consultados: configs_lmarena_unicos().len(),
            lmarena_boards_com_sucesso,
            linhas_lidas_lmarena,
            modelos_aa_lidos: total_aa_lidos,
            modelos_lyber_lidos: 0,
            modelos_telemetria_interna,
            mapeados: modelos_mapeados_globais.len(),
            propostas,
            aplicadas,
            mudancas,
        })
    })
}

fn id_modelo_lyber_valido(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 72
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn micro_usdc_para_usd(v: Option<&serde_json::Value>) -> Option<f64> {
    let n = v?.as_f64()?;
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    Some(((n / 1_000_000.0) * 1_000_000.0).round() / 1_000_000.0)
}

/// Parseia o payload de `GET https://api.lyber.ai/v1/catalog` (ou `/v1/models`),
/// retornando `(total_lidos, modelos_ativos_mapeados)`.
pub fn parsear_catalogo_lyber(payload: &serde_json::Value) -> (usize, Vec<ModeloLyberCatalogo>) {
    let Some(lista) = payload.get("data").and_then(|v| v.as_array()) else {
        return (0, Vec::new());
    };
    let limite = lista.len().min(MAX_MODELOS_LYBER);
    let mut vistos = HashSet::new();
    let mut ativos = Vec::new();
    for item in lista.iter().take(limite) {
        let Some(id_cru) = item.get("id").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if !id_modelo_lyber_valido(id_cru) || !vistos.insert(id_cru.to_owned()) {
            continue;
        }
        let ly = item.get("lyber").and_then(|v| v.as_object());
        let ready = ly
            .and_then(|o| o.get("ready"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if !ready {
            continue;
        }
        let offering = ly
            .and_then(|o| o.get("offering"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        // Allowlist estrita: apenas `offering == "hosted"` qualifica para o topo automático
        // com ZDR (`offering` ausente, `self_hosted`, `self-hosted` ou desconhecido ficam fora).
        let zdr_elegivel = offering.eq_ignore_ascii_case("hosted")
            && !id_cru.eq_ignore_ascii_case("qwen4-35b-a3b-abliterated");

        let nome_bruto = ly
            .and_then(|o| o.get("presentation"))
            .and_then(|p| p.get("display_name"))
            .and_then(|v| v.as_str())
            .or_else(|| item.get("name").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id_cru);
        let nome = cortar_chars(nome_bruto, MAX_NOME_MODELO_AA_CHARS, false);

        let contexto = item
            .get("context_length")
            .and_then(|v| v.as_u64())
            .filter(|&c| c > 0);
        let imagem = ly
            .and_then(|o| o.get("image_input"))
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| id_cru == "kimi-k31-pro-abliterated");

        let opcoes_esf: Vec<String> = ly
            .and_then(|o| o.get("reasoning_effort_options"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        let esforco = if opcoes_esf.iter().any(|e| e == "high") || opcoes_esf.is_empty() {
            "high".to_owned()
        } else {
            opcoes_esf
                .iter()
                .find(|e| ESFORCOS_VALIDOS.contains(&e.as_str()))
                .cloned()
                .unwrap_or_else(|| "high".to_owned())
        };
        let esforco_economico = if opcoes_esf.iter().any(|e| e == "low") {
            "low".to_owned()
        } else {
            esforco.clone()
        };

        let billing = item.get("billing");
        let preco_in =
            micro_usdc_para_usd(billing.and_then(|b| b.get("input_micro_usdc_per_million_tokens")));
        let preco_out = micro_usdc_para_usd(
            billing.and_then(|b| b.get("output_micro_usdc_per_million_tokens")),
        );

        ativos.push(ModeloLyberCatalogo {
            id: id_cru.to_owned(),
            nome,
            ready,
            zdr_elegivel,
            contexto,
            imagem,
            esforco,
            esforco_economico,
            preco_in,
            preco_out,
        });
    }
    (limite, ativos)
}

/// Atualiza a especialidade `sem_censura` em `nucleo.db` a partir do catálogo ao vivo da Lyber:
/// atualiza preços de modelos Lyber já presentes, adiciona novos modelos `ready` com ZDR
/// elegível sem derrubar líderes curados nem itens com `fixado: true`, e mantém `grok/grok-4.7`.
pub async fn sincronizar_catalogo_lyber(
    pool: &SqlitePool,
    total_lidos: usize,
    modelos: &[ModeloLyberCatalogo],
    agora_ms: i64,
) -> Result<ResultadoSincronizacaoLyber, Recusa> {
    garantir_benchmarks(pool, agora_ms).await?;
    let ativos: Vec<&ModeloLyberCatalogo> = modelos.iter().filter(|m| m.ready).collect();
    if ativos.is_empty() {
        return Ok(ResultadoSincronizacaoLyber {
            lidos: total_lidos,
            ativos: 0,
            adicionados: 0,
            atualizados: 0,
        });
    }

    let curado = catalogo_modelos_curado();
    let padrao_sem = benchmark_padrao("sem_censura").1;
    tx_imediata!(pool, |tx| {
        let row = sqlx::query(
            "SELECT fonte, ranking FROM benchmarks WHERE especialidade = 'sem_censura'",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let Some(row) = row else {
            return Ok(ResultadoSincronizacaoLyber {
                lidos: total_lidos,
                ativos: ativos.len(),
                adicionados: 0,
                atualizados: 0,
            });
        };

        let fonte_atual: String = row
            .try_get("fonte")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let ranking_raw: String = row
            .try_get("ranking")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut ranking: Vec<EntradaRanking> =
            serde_json::from_str(&ranking_raw).unwrap_or_default();

        let por_id_dsh: HashMap<String, &ModeloLyberCatalogo> = ativos
            .iter()
            .map(|m| (format!("lyber:{}", m.id), *m))
            .collect();
        let mut atualizados = 0usize;
        let mut adicionados = 0usize;

        // 1) Atualiza preços ao vivo dos modelos Lyber já presentes no ranking (incluindo opencode/lyber/*)
        for item in &mut ranking {
            let m_opt = if item.harness == "deepseek" {
                por_id_dsh
                    .get(&normalizar_id_modelo(Some(&item.modelo)))
                    .copied()
            } else if item.harness == "opencode" {
                item.modelo
                    .strip_prefix("lyber/")
                    .and_then(|suf| por_id_dsh.get(&format!("lyber:{suf}")).copied())
            } else {
                None
            };
            if let Some(m) = m_opt {
                let mut mudou_item = false;
                if m.preco_in.is_some() && item.preco_in != m.preco_in {
                    item.preco_in = m.preco_in;
                    mudou_item = true;
                }
                if m.preco_out.is_some() && item.preco_out != m.preco_out {
                    item.preco_out = m.preco_out;
                    mudou_item = true;
                }
                if mudou_item {
                    atualizados += 1;
                }
            }
        }

        // 2) Inclui novos modelos Lyber prontos com ZDR elegível que ainda não estão no ranking
        let pos_grok = ranking
            .iter()
            .position(|x| x.harness == "grok" && x.modelo == "grok-4.7");
        let mut inserir_em = pos_grok.unwrap_or(ranking.len());

        for m in &ativos {
            if !m.zdr_elegivel {
                continue;
            }
            let modelo_dsh = format!("lyber:{}", m.id);
            let ja_existe = ranking.iter().any(|x| {
                x.harness == "deepseek" && normalizar_id_modelo(Some(&x.modelo)) == modelo_dsh
            });
            if ja_existe {
                continue;
            }
            let (nova, medido) = if let Some(pad) = padrao_sem
                .iter()
                .find(|x| x.harness == "deepseek" && x.modelo == modelo_dsh)
            {
                let mut e = pad.clone();
                if m.preco_in.is_some() {
                    e.preco_in = m.preco_in;
                }
                if m.preco_out.is_some() {
                    e.preco_out = m.preco_out;
                }
                (e, true)
            } else {
                let cat = curado
                    .iter()
                    .find(|x| x.harness == "deepseek" && x.modelo == modelo_dsh);
                let nome = cat
                    .map(|c| c.nome.clone())
                    .unwrap_or_else(|| format!("{} (DSH)", m.nome));
                let score_curado = cat.and_then(|c| c.score).filter(|&s| s > 0.0);
                // Modelo recém-descoberto sem benchmark medido recebe nota 0.0 (mesma convenção de
                // `definir_benchmark_manual`), garantindo `eficiencia = 0.0` e impedindo que modelos
                // baratos sem medição derrubem líderes curados em `desempenho` ou `custo_beneficio`.
                let score = score_curado.unwrap_or(0.0);
                let ctx_txt = m
                    .contexto
                    .map(|c| format!("{}k ctx", c / 1000))
                    .unwrap_or_else(|| "1M ctx".to_owned());
                let visao_txt = if m.imagem { "visão" } else { "só texto" };
                let sufixo_med = if score_curado.is_some() {
                    "ZDR"
                } else {
                    "ZDR; sem benchmark medido"
                };
                (
                    EntradaRanking {
                        harness: "deepseek".to_owned(),
                        modelo: modelo_dsh,
                        esforco: m.esforco.clone(),
                        esforco_economico: Some(m.esforco_economico.clone()),
                        nome,
                        score,
                        elo: None,
                        preco_in: m.preco_in.or_else(|| cat.and_then(|c| c.preco_in)),
                        preco_out: m.preco_out.or_else(|| cat.and_then(|c| c.preco_out)),
                        motivo: format!(
                            "Descoberto via catálogo ao vivo da Lyber ({ctx_txt}, {visao_txt}, {sufixo_med})."
                        ),
                        fixado: None,
                    },
                    score_curado.is_some(),
                )
            };
            if medido {
                ranking.insert(inserir_em, nova);
                inserir_em += 1;
            } else {
                ranking.push(nova);
            }
            adicionados += 1;
        }

        let nova_fonte = if fonte_atual.starts_with("manual+") {
            "manual+lyber_abliterated_live".to_owned()
        } else {
            "lyber_abliterated_live".to_owned()
        };

        if adicionados > 0 || atualizados > 0 || fonte_atual != nova_fonte {
            let novo_ranking_json =
                serde_json::to_string(&ranking).map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "UPDATE benchmarks SET fonte = ?, ranking = ?, atualizado_em = ? WHERE especialidade = 'sem_censura'",
            )
            .bind(&nova_fonte)
            .bind(&novo_ranking_json)
            .bind(agora_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }

        Ok(ResultadoSincronizacaoLyber {
            lidos: total_lidos,
            ativos: ativos.len(),
            adicionados,
            atualizados,
        })
    })
}

/// Reconcilia propostas pendentes quando o modo automático é ligado:
/// especialidades sem modelo fixado à mão são reordenadas pela medição e promovidas;
/// especialidades com modelo fixado preservam o fixado e têm a proposta pendente limpa.
pub async fn reconciliar_propostas_automaticas(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<Vec<MudancaBenchmarkAuto>, Recusa> {
    garantir_migracao_revisao_sem_grok(pool, agora_ms).await?;
    tx_imediata!(pool, |tx| {
        let rows = sqlx::query(
            "SELECT especialidade, fonte, ranking, proposta FROM benchmarks WHERE proposta != ''",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut mudancas = Vec::new();
        for r in rows {
            let esp: String = r
                .try_get("especialidade")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let fonte_atual: String = r
                .try_get("fonte")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_raw: String = r
                .try_get("ranking")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let mut ranking: Vec<EntradaRanking> =
                serde_json::from_str(&ranking_raw).unwrap_or_default();
            if ranking.is_empty() {
                sqlx::query(
                    "UPDATE benchmarks SET proposta = '', atualizado_em = ? WHERE especialidade = ?",
                )
                .bind(agora_ms)
                .bind(&esp)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                continue;
            }
            let tem_fixado = ranking.iter().any(|x| x.fixado == Some(true));
            if tem_fixado {
                sqlx::query(
                    "UPDATE benchmarks SET proposta = '', atualizado_em = ? WHERE especialidade = ?",
                )
                .bind(agora_ms)
                .bind(&esp)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                continue;
            }

            let anterior = ranking.first().cloned();
            ordenar_entradas_por_medicao(&esp, &mut ranking);
            if let (Some(ant), Some(novo)) = (anterior.as_ref(), ranking.first())
                && (novo.harness != ant.harness || novo.modelo != ant.modelo)
            {
                mudancas.push(MudancaBenchmarkAuto {
                    especialidade: esp.clone(),
                    de: format!("{}/{}", ant.harness, ant.modelo),
                    para: format!("{}/{}", novo.harness, novo.modelo),
                    motivo: descrever_troca_benchmark(&esp, novo, ant, "pela medição automática"),
                });
            }
            let nova_fonte = fonte_atual.strip_prefix("manual+").unwrap_or(&fonte_atual);
            let novo_ranking_json =
                serde_json::to_string(&ranking).map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query(
                "UPDATE benchmarks SET fonte = ?, ranking = ?, proposta = '', atualizado_em = ? WHERE especialidade = ?",
            )
            .bind(nova_fonte)
            .bind(&novo_ranking_json)
            .bind(agora_ms)
            .bind(&esp)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }

        Ok(mudancas)
    })
}

/// Timestamp (`atualizado_em` em ms) da sincronização Kaggle mais recente fora `sem_censura`.
pub async fn ultimo_sync_benchmarks_kaggle_ms(pool: &SqlitePool) -> Result<Option<i64>, Recusa> {
    let ts: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(atualizado_em) FROM benchmarks \
         WHERE especialidade != 'sem_censura' AND fonte LIKE '%kaggle%'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(ts)
}

pub async fn resolver_proposta_benchmark(
    pool: &SqlitePool,
    especialidade: &str,
    aceitar: bool,
    agora_ms: i64,
) -> Result<Option<EntradaRanking>, Recusa> {
    garantir_migracao_revisao_sem_grok(pool, agora_ms).await?;
    tx_imediata!(pool, |tx| {
        let row = sqlx::query("SELECT ranking, proposta FROM benchmarks WHERE especialidade = ?")
            .bind(especialidade)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?
            .ok_or_else(|| {
                Recusa::nao_encontrado("Não há proposta pendente nessa especialidade.")
            })?;
        let prop_raw: String = row
            .try_get("proposta")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if prop_raw.trim().is_empty() {
            return Err(Recusa::nao_encontrado(
                "Não há proposta pendente nessa especialidade.",
            ));
        }

        if !aceitar {
            sqlx::query(
                "UPDATE benchmarks SET proposta = '', atualizado_em = ? WHERE especialidade = ?",
            )
            .bind(agora_ms)
            .bind(especialidade)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            return Ok(None);
        }

        let prop: PropostaBenchmark = serde_json::from_str(&prop_raw)
            .map_err(|e| Recusa::erro_interno(format!("proposta corrompida: {e}")))?;
        let ranking_raw: String = row
            .try_get("ranking")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut ranking: Vec<EntradaRanking> =
            serde_json::from_str::<Vec<EntradaRanking>>(&ranking_raw)
                .unwrap_or_default()
                .into_iter()
                .filter(|x| {
                    !(x.harness == prop.sugerido.harness && x.modelo == prop.sugerido.modelo)
                })
                .map(|mut x| {
                    x.fixado = None;
                    x
                })
                .collect();
        let mut lider = prop.sugerido;
        lider.fixado = None;
        ranking.insert(0, lider.clone());

        let novo_ranking =
            serde_json::to_string(&ranking).map_err(|e| Recusa::erro_interno(e.to_string()))?;
        sqlx::query(
            "UPDATE benchmarks SET ranking = ?, proposta = '', fonte = ?, atualizado_em = ? WHERE especialidade = ?",
        )
        .bind(&novo_ranking)
        .bind(&prop.fonte)
        .bind(agora_ms)
        .bind(especialidade)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        Ok(Some(lider))
    })
}

const CHAVE_MIGRACAO_NEON: &str = "migracao_carbon_para_neon_20261125";

/// Migração única e idempotente `gemini-4-carbon -> gemini-4-neon`, preservando `fixado` e `triagem`.
pub async fn garantir_migracao_gemini_neon(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoNeon, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_NEON)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoNeon {
            mudou: false,
            benchmarks: 0,
            funcionarios: 0,
        });
    }

    tx_imediata!(pool, |tx| {
        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_NEON)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            return Ok(ResultadoMigracaoNeon {
                mudou: false,
                benchmarks: 0,
                funcionarios: 0,
            });
        }
        let benchs = sqlx::query("SELECT especialidade, ranking, proposta FROM benchmarks")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let funcs = sqlx::query("SELECT id, modelo, fallback_modelo FROM funcionarios")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if benchs.is_empty() && funcs.is_empty() {
            return Ok(ResultadoMigracaoNeon {
                mudou: false,
                benchmarks: 0,
                funcionarios: 0,
            });
        }

        let mut n_benchmarks = 0usize;
        let mut n_funcionarios = 0usize;

        for b in benchs {
            let esp: String = b
                .try_get("especialidade")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking_raw: String = b
                .try_get("ranking")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let proposta_raw: String = b
                .try_get("proposta")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ranking: Vec<EntradaRanking> =
                serde_json::from_str(&ranking_raw).unwrap_or_default();
            let padrao_esp = benchmark_padrao(&esp).1;
            let padrao_neon = padrao_esp
                .iter()
                .find(|x| x.harness == "antigravity" && x.modelo == "gemini-4-neon");
            let tem_carbon = ranking.iter().any(|x| x.modelo == "gemini-4-carbon");
            let carbon_fixado = ranking
                .iter()
                .any(|x| x.modelo == "gemini-4-carbon" && x.fixado == Some(true));
            let outro_fixado = ranking
                .iter()
                .any(|x| x.modelo != "gemini-4-carbon" && x.fixado == Some(true));
            let tem_neon = ranking
                .iter()
                .any(|x| x.harness == "antigravity" && x.modelo == "gemini-4-neon");

            let mut novo_ranking: Vec<EntradaRanking> = if tem_carbon && !tem_neon {
                if let Some(pn) = padrao_neon {
                    let mut inseriu = false;
                    let mut out = Vec::with_capacity(ranking.len());
                    for item in ranking {
                        if item.modelo == "gemini-4-carbon" {
                            if !inseriu {
                                let mut sub = pn.clone();
                                if carbon_fixado {
                                    sub.fixado = Some(true);
                                }
                                out.push(sub);
                                inseriu = true;
                            }
                        } else {
                            out.push(item);
                        }
                    }
                    out
                } else {
                    ranking
                        .into_iter()
                        .filter(|x| x.modelo != "gemini-4-carbon")
                        .collect()
                }
            } else if tem_carbon {
                ranking
                    .into_iter()
                    .filter(|x| x.modelo != "gemini-4-carbon")
                    .collect()
            } else {
                ranking
            };

            if let Some(pn) = padrao_neon
                && pn.esforco == "xhigh"
            {
                for item in &mut novo_ranking {
                    if item.harness != "antigravity" || item.modelo != "gemini-4-neon" {
                        continue;
                    }
                    let fixado = item.fixado == Some(true) || (carbon_fixado && !outro_fixado);
                    let atualizar_motivo = item.score < pn.score
                        || item.motivo.to_ascii_lowercase().contains("carbon");
                    item.esforco = pn.esforco.clone();
                    item.esforco_economico = pn.esforco_economico.clone();
                    item.nome = pn.nome.clone();
                    item.score = pn.score;
                    if pn.elo.is_some() {
                        item.elo = pn.elo;
                    }
                    item.preco_in = pn.preco_in;
                    item.preco_out = pn.preco_out;
                    if atualizar_motivo {
                        item.motivo = pn.motivo.clone();
                    }
                    if fixado {
                        item.fixado = Some(true);
                    }
                }
            }

            let mut nova_proposta = proposta_raw.clone();
            if !proposta_raw.is_empty()
                && let Ok(prop) = serde_json::from_str::<PropostaBenchmark>(&proposta_raw)
                && prop.sugerido.modelo == "gemini-4-carbon"
            {
                nova_proposta.clear();
            }

            let novo_ranking_json = serde_json::to_string(&novo_ranking)
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if novo_ranking_json != ranking_raw || nova_proposta != proposta_raw {
                sqlx::query(
                    "UPDATE benchmarks SET ranking = ?, proposta = ?, atualizado_em = ? WHERE especialidade = ?",
                )
                .bind(&novo_ranking_json)
                .bind(&nova_proposta)
                .bind(agora_ms)
                .bind(&esp)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                n_benchmarks += 1;
            }
        }

        for f in funcs {
            let id: i64 = f
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let modelo: String = f
                .try_get("modelo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let fb: String = f
                .try_get("fallback_modelo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let muda_mod = modelo == "gemini-4-carbon";
            let muda_fb = fb == "gemini-4-carbon";
            if !muda_mod && !muda_fb {
                continue;
            }
            if muda_mod && muda_fb {
                sqlx::query(
                    "UPDATE funcionarios SET modelo = 'gemini-4-neon', esforco = 'xhigh', \
                     fallback_modelo = 'gemini-4-neon', atualizado_em = ? WHERE id = ?",
                )
                .bind(agora_ms)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            } else if muda_mod {
                sqlx::query(
                    "UPDATE funcionarios SET modelo = 'gemini-4-neon', esforco = 'xhigh', \
                     atualizado_em = ? WHERE id = ?",
                )
                .bind(agora_ms)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            } else {
                sqlx::query(
                    "UPDATE funcionarios SET fallback_modelo = 'gemini-4-neon', atualizado_em = ? WHERE id = ?",
                )
                .bind(agora_ms)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            }
            n_funcionarios += 1;
        }

        sqlx::query(
            "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
             ON CONFLICT(chave) DO NOTHING",
        )
        .bind(CHAVE_MIGRACAO_NEON)
        .bind(agora_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        Ok(ResultadoMigracaoNeon {
            mudou: n_benchmarks > 0 || n_funcionarios > 0,
            benchmarks: n_benchmarks,
            funcionarios: n_funcionarios,
        })
    })
}

const CHAVE_MIGRACAO_REVISAO_SEM_GROK: &str = "migracao_revisao_sem_grok_20261210";

/// Guarda RAII para transação `BEGIN IMMEDIATE` em `benchmarks`: se a futura for cancelada/dropada
/// antes do `COMMIT`/`ROLLBACK` limpo (`!is_in_transaction`), descarta a conexão com `close_on_drop()`
/// sem jamais devolvê-la ao pool em transação aberta.
struct GuardaTxImediataBench {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Sqlite>>,
    limpa: bool,
}

impl GuardaTxImediataBench {
    const fn nova(conn: sqlx::pool::PoolConnection<sqlx::Sqlite>) -> Self {
        Self {
            conn: Some(conn),
            limpa: false,
        }
    }

    fn marcar_limpa_se_fora_tx(&mut self) {
        if let Some(conn) = self.conn.as_deref()
            && !sqlx::Connection::is_in_transaction(conn)
        {
            self.limpa = true;
        }
    }
}

impl Drop for GuardaTxImediataBench {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take()
            && (!self.limpa || sqlx::Connection::is_in_transaction(&*conn))
        {
            conn.close_on_drop();
        }
    }
}

/// Migração única e idempotente que remove `grok/grok-4.7` da linha `revisao_cross`
/// já persistida em `benchmarks` (e de eventual proposta pendente dela), preservando
/// os demais modelos, customizações (`fixado`, scores, esforços) e outras especialidades.
///
/// Usa `BEGIN IMMEDIATE` com rechecagem de `empresa_config` dentro da transação exclusiva
/// (respeitando `busy_timeout` no pool WAL de 16 conexões sem `SQLITE_BUSY_SNAPSHOT` nem TOCTOU)
/// e compara remoção/proposta estruturalmente (evitando `UPDATE` cosmético em JSON vindo do TS).
pub async fn garantir_migracao_revisao_sem_grok(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoRevisaoSemGrok, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_REVISAO_SEM_GROK)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoRevisaoSemGrok {
            mudou: false,
            benchmarks: 0,
        });
    }

    let pool_conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut guarda = GuardaTxImediataBench::nova(pool_conn);
    let res: Result<ResultadoMigracaoRevisaoSemGrok, Recusa> = {
        let conn = guarda
            .conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("Conexão SQLite ausente.".to_owned()))?;
        let mut tx = sqlx::Connection::begin_with(conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_REVISAO_SEM_GROK)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            tx.rollback()
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(ResultadoMigracaoRevisaoSemGrok {
                mudou: false,
                benchmarks: 0,
            })
        } else {
            let row = sqlx::query(
                "SELECT ranking, proposta FROM benchmarks WHERE especialidade = 'revisao_cross'",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            if let Some(row) = row {
                let ranking_raw: String = row
                    .try_get("ranking")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let proposta_raw: String = row
                    .try_get("proposta")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let ranking: Vec<EntradaRanking> =
                    serde_json::from_str(&ranking_raw).unwrap_or_default();
                let qtd_original = ranking.len();
                let eh_grok_revisao = |h: &str, m: &str| h == "grok" && m == "grok-4.7";
                let filtrado: Vec<EntradaRanking> = ranking
                    .into_iter()
                    .filter(|x| !eh_grok_revisao(&x.harness, &x.modelo))
                    .collect();
                let mudou_ranking = filtrado.len() != qtd_original || filtrado.is_empty();
                let novo_ranking = if filtrado.is_empty() {
                    benchmark_padrao("revisao_cross").1
                } else {
                    filtrado
                };

                let mut nova_proposta = proposta_raw.clone();
                let mut mudou_proposta = false;
                if !proposta_raw.is_empty()
                    && let Ok(prop) = serde_json::from_str::<PropostaBenchmark>(&proposta_raw)
                    && eh_grok_revisao(&prop.sugerido.harness, &prop.sugerido.modelo)
                {
                    nova_proposta.clear();
                    mudou_proposta = true;
                }

                let mut n_benchmarks = 0usize;
                if mudou_ranking || mudou_proposta {
                    let novo_ranking_json = if mudou_ranking {
                        serde_json::to_string(&novo_ranking)
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?
                    } else {
                        ranking_raw
                    };
                    sqlx::query(
                        "UPDATE benchmarks SET ranking = ?, proposta = ?, atualizado_em = ? \
                         WHERE especialidade = 'revisao_cross'",
                    )
                    .bind(&novo_ranking_json)
                    .bind(&nova_proposta)
                    .bind(agora_ms)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    n_benchmarks = 1;
                }

                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
                     ON CONFLICT(chave) DO NOTHING",
                )
                .bind(CHAVE_MIGRACAO_REVISAO_SEM_GROK)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoRevisaoSemGrok {
                    mudou: n_benchmarks > 0,
                    benchmarks: n_benchmarks,
                })
            } else {
                tx.rollback()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoRevisaoSemGrok {
                    mudou: false,
                    benchmarks: 0,
                })
            }
        }
    };
    if res.is_ok() {
        guarda.marcar_limpa_se_fora_tx();
    }
    drop(guarda);
    res
}

const CHAVE_MIGRACAO_LYBER_MODELOS: &str = "migracao_lyber_modelos_20261218";

/// Migração única e idempotente que atualiza a linha `sem_censura` já persistida em `benchmarks`
/// trocando os modelos aposentados da Lyber (`1017` e `hy4-abliterated`, salvo se fixados à mão
/// pelo titular) pela linha ativa (`cyberseek-1214`, `deepseek-v4.1-flash-1214-abliterated`,
/// `ergo-abliterated`), preservando customizações (`fixado`) e `grok/grok-4.7`.
pub async fn garantir_migracao_lyber_modelos(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoLyber, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_LYBER_MODELOS)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoLyber {
            mudou: false,
            benchmarks: 0,
        });
    }

    let pool_conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut guarda = GuardaTxImediataBench::nova(pool_conn);
    let res: Result<ResultadoMigracaoLyber, Recusa> = {
        let conn = guarda
            .conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("Conexão SQLite ausente.".to_owned()))?;
        let mut tx = sqlx::Connection::begin_with(conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_LYBER_MODELOS)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            tx.rollback()
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(ResultadoMigracaoLyber {
                mudou: false,
                benchmarks: 0,
            })
        } else {
            let row = sqlx::query(
                "SELECT fonte, ranking FROM benchmarks WHERE especialidade = 'sem_censura'",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            if let Some(row) = row {
                let fonte_atual: String = row
                    .try_get("fonte")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let ranking_raw: String = row
                    .try_get("ranking")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let ranking: Vec<EntradaRanking> =
                    serde_json::from_str(&ranking_raw).unwrap_or_default();
                let (fonte_padrao, padrao) = benchmark_padrao("sem_censura");

                let eh_aposentado = |x: &EntradaRanking| {
                    x.harness == "deepseek"
                        && matches!(
                            normalizar_id_modelo(Some(&x.modelo)).as_str(),
                            "lyber:deepseek-v4.1-flash-1017-abliterated" | "lyber:hy4-abliterated"
                        )
                        && x.fixado != Some(true)
                };

                let mut novo: Vec<EntradaRanking> = ranking
                    .iter()
                    .filter(|x| !eh_aposentado(x))
                    .cloned()
                    .collect();

                let mut pos_insercao = novo
                    .iter()
                    .position(|x| x.harness == "grok" && x.modelo == "grok-4.7")
                    .unwrap_or(novo.len());

                for item_padrao in &padrao {
                    let ja_tem = novo.iter().any(|x| {
                        x.harness == item_padrao.harness
                            && normalizar_id_modelo(Some(&x.modelo)) == item_padrao.modelo
                    });
                    if !ja_tem {
                        if item_padrao.harness == "grok" {
                            novo.push(item_padrao.clone());
                        } else {
                            novo.insert(pos_insercao, item_padrao.clone());
                            pos_insercao += 1;
                        }
                    }
                }

                let nova_fonte = if fonte_atual == "lyber_abliterated_2026-11" {
                    fonte_padrao.to_owned()
                } else if fonte_atual == "manual+lyber_abliterated_2026-11" {
                    format!("manual+{fonte_padrao}")
                } else {
                    fonte_atual.clone()
                };

                let mudou = novo != ranking || nova_fonte != fonte_atual;
                let mut n_benchmarks = 0usize;
                if mudou {
                    let novo_ranking_json = serde_json::to_string(&novo)
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    sqlx::query(
                        "UPDATE benchmarks SET fonte = ?, ranking = ?, atualizado_em = ? \
                         WHERE especialidade = 'sem_censura'",
                    )
                    .bind(&nova_fonte)
                    .bind(&novo_ranking_json)
                    .bind(agora_ms)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    n_benchmarks = 1;
                }

                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
                     ON CONFLICT(chave) DO NOTHING",
                )
                .bind(CHAVE_MIGRACAO_LYBER_MODELOS)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoLyber {
                    mudou,
                    benchmarks: n_benchmarks,
                })
            } else {
                tx.rollback()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoLyber {
                    mudou: false,
                    benchmarks: 0,
                })
            }
        }
    };
    if res.is_ok() {
        guarda.marcar_limpa_se_fora_tx();
    }
    drop(guarda);
    res
}

const CHAVE_MIGRACAO_CLAUDE_56: &str = "migracao_claude_56_aa_v51_20261221";
const INTERVALO_RESYNC_KAGGLE_MS: i64 = 21_600_000;

/// Par `(aa_v501, aa_v51, preco_in, preco_out)` para modelos cuja nota base foi recalibrada
/// no Artificial Analysis Intelligence Index v5.1 (dez/2026).
fn recalibracao_aa_v51(
    especialidade: &str,
    eh_kaggle: bool,
    harness: &str,
    modelo: &str,
) -> Option<(f64, f64, Option<f64>, Option<f64>)> {
    match (harness, modelo) {
        ("claude", "fable") => Some((65.0, 61.6, Some(8.0), Some(40.0))),
        ("antigravity", "gemini-4-neon") => {
            if especialidade == "triagem" && !eh_kaggle {
                Some((54.9, 50.5, Some(3.0), Some(15.0)))
            } else {
                Some((61.6, 59.1, Some(3.0), Some(15.0)))
            }
        }
        ("antigravity", "gemini-4-hydrogen") => Some((48.0, 46.8, Some(1.5), Some(7.5))),
        ("claude", "haiku") => Some((34.6, 34.1, Some(0.1), Some(0.5))),
        ("grok", "grok-4.7") => Some((35.2, 34.0, Some(2.0), Some(6.0))),
        ("codex", "gpt-6.3-astra") => Some((63.5, 61.5, Some(8.0), Some(40.0))),
        ("codex", "gpt-6.2-sol") => Some((55.7, 53.8, Some(2.0), Some(10.0))),
        _ => None,
    }
}

/// Migração única e idempotente que atualiza linhas já persistidas em `benchmarks` para
/// Claude Opus 5.6 (AA v5.1 64.8) e Claude Sonnet 5.6 (AA v5.1 59.1 / 54.2 em triagem),
/// recalibra âncoras v5.0.1 -> v5.1 dos demais modelos (preservando `fixado`, `elo` existente
/// e `sem_censura`) e agenda resync imediato do Kaggle quando a linha é `kaggle*`.
///
/// Usa `BEGIN IMMEDIATE` + rechecagem dentro da transação exclusiva (sem `SQLITE_BUSY_SNAPSHOT`
/// nem TOCTOU) e comparação estrutural (evitando `UPDATE` cosmético).
pub async fn garantir_migracao_claude_56(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoClaude56, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_CLAUDE_56)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoClaude56 {
            mudou: false,
            benchmarks: 0,
        });
    }

    let pool_conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut guarda = GuardaTxImediataBench::nova(pool_conn);
    let res: Result<ResultadoMigracaoClaude56, Recusa> = {
        let conn = guarda
            .conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("Conexão SQLite ausente.".to_owned()))?;
        let mut tx = sqlx::Connection::begin_with(conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_CLAUDE_56)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            tx.rollback()
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(ResultadoMigracaoClaude56 {
                mudou: false,
                benchmarks: 0,
            })
        } else {
            let rows = sqlx::query(
                "SELECT especialidade, fonte, ranking, proposta, atualizado_em FROM benchmarks",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            if rows.is_empty() {
                tx.rollback()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoClaude56 {
                    mudou: false,
                    benchmarks: 0,
                })
            } else {
                let mut n_benchmarks = 0usize;

                for row in rows {
                    let esp: String = row
                        .try_get("especialidade")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    if esp == "sem_censura" {
                        continue;
                    }
                    let fonte_atual: String = row
                        .try_get("fonte")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let ranking_raw: String = row
                        .try_get("ranking")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let proposta_raw: String = row
                        .try_get("proposta")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let ranking: Vec<EntradaRanking> =
                        serde_json::from_str(&ranking_raw).unwrap_or_default();
                    if ranking.is_empty() {
                        continue;
                    }

                    let (fonte_padrao, padrao) = benchmark_padrao(&esp);
                    let eh_kaggle = fonte_atual.contains("kaggle");
                    let tem_fixado = ranking.iter().any(|x| x.fixado == Some(true));
                    let tem_55_ou_legado = fonte_atual.contains("2026-11")
                        || eh_kaggle
                        || ranking.iter().any(|x| {
                            (x.harness == "claude"
                                && matches!(x.modelo.as_str(), "opus" | "sonnet")
                                && x.nome.contains("5.5"))
                                || (x.harness == "claude"
                                    && x.modelo == "fable"
                                    && (x.score - 65.0).abs() < 1e-6)
                                || (x.harness == "antigravity"
                                    && x.modelo == "gemini-4-neon"
                                    && ((x.score - 61.6).abs() < 1e-6
                                        || (x.score - 54.9).abs() < 1e-6))
                                || (x.harness == "codex"
                                    && x.modelo == "gpt-6.3-astra"
                                    && x.preco_in == Some(4.0))
                        });

                    if !tem_55_ou_legado {
                        continue;
                    }

                    let mut novo = ranking.clone();
                    let mut mudou_entradas = false;

                    for item in &mut novo {
                        if item.harness == "claude" && item.modelo == "opus" {
                            if item.nome != "Claude Opus 5.6"
                                || (item.score - 64.8).abs() > 1e-6
                                || item.esforco != "max"
                            {
                                item.nome = "Claude Opus 5.6".to_owned();
                                item.esforco = "max".to_owned();
                                item.score = 64.8;
                                item.preco_in = Some(4.0);
                                item.preco_out = Some(20.0);
                                item.motivo = if eh_kaggle {
                                    "Artificial Analysis v5.1: 64.8 em Max (aguardando placares Kaggle 5.6)."
                                        .to_owned()
                                } else {
                                    padrao
                                        .iter()
                                        .find(|p| p.harness == "claude" && p.modelo == "opus")
                                        .map(|p| p.motivo.clone())
                                        .unwrap_or_else(|| {
                                            "Artificial Analysis v5.1: 64.8 em Max ($4/$20)."
                                                .to_owned()
                                        })
                                };
                                mudou_entradas = true;
                            }
                            continue;
                        }
                        if item.harness == "claude" && item.modelo == "sonnet" {
                            let (alvo_esf, alvo_score) = if esp == "triagem" {
                                ("high", 54.2)
                            } else {
                                ("max", 59.1)
                            };
                            if item.nome != "Claude Sonnet 5.6"
                                || (item.score - alvo_score).abs() > 1e-6
                                || item.esforco != alvo_esf
                            {
                                item.nome = "Claude Sonnet 5.6".to_owned();
                                item.esforco = alvo_esf.to_owned();
                                item.score = alvo_score;
                                item.preco_in = Some(2.0);
                                item.preco_out = Some(10.0);
                                item.motivo = if eh_kaggle {
                                    format!(
                                        "Artificial Analysis v5.1: {alvo_score} em {} (aguardando placares Kaggle 5.6).",
                                        if alvo_esf == "high" { "High" } else { "Max" }
                                    )
                                } else {
                                    padrao
                                        .iter()
                                        .find(|p| p.harness == "claude" && p.modelo == "sonnet")
                                        .map(|p| p.motivo.clone())
                                        .unwrap_or_else(|| {
                                            format!(
                                                "Artificial Analysis v5.1: {alvo_score} ($2/$10)."
                                            )
                                        })
                                };
                                mudou_entradas = true;
                            }
                            continue;
                        }
                        if let Some((v501, v51, pi, po)) =
                            recalibracao_aa_v51(&esp, eh_kaggle, &item.harness, &item.modelo)
                        {
                            let novo_score = if eh_kaggle {
                                (((item.score + 0.5 * (v51 - v501)).clamp(1.0, 100.0)) * 10.0)
                                    .round()
                                    / 10.0
                            } else {
                                v51
                            };
                            if (item.score - novo_score).abs() > 1e-6 {
                                item.score = novo_score;
                                mudou_entradas = true;
                            }
                            if item.harness == "claude"
                                && item.modelo == "haiku"
                                && item.esforco == "xhigh"
                            {
                                item.esforco = "max".to_owned();
                                mudou_entradas = true;
                            }
                            if pi.is_some() && item.preco_in != pi {
                                item.preco_in = pi;
                                mudou_entradas = true;
                            }
                            if po.is_some() && item.preco_out != po {
                                item.preco_out = po;
                                mudou_entradas = true;
                            }
                        } else if item.harness == "codex"
                            && item.modelo == "gpt-6-astra"
                            && (item.preco_in.is_none() || item.preco_out.is_none())
                        {
                            item.preco_in = Some(3.0);
                            item.preco_out = Some(15.0);
                            mudou_entradas = true;
                        }
                    }

                    // Garante presença de Opus 5.6 e Sonnet 5.6 quando constam no padrão da especialidade
                    for item_padrao in &padrao {
                        if item_padrao.harness == "claude"
                            && matches!(item_padrao.modelo.as_str(), "opus" | "sonnet")
                            && !novo.iter().any(|x| {
                                x.harness == item_padrao.harness && x.modelo == item_padrao.modelo
                            })
                        {
                            let mut inserido = item_padrao.clone();
                            if eh_kaggle {
                                inserido.motivo = format!(
                                    "Artificial Analysis v5.1: {} (aguardando placares Kaggle 5.6).",
                                    inserido.score
                                );
                            }
                            novo.push(inserido);
                            mudou_entradas = true;
                        }
                    }

                    if mudou_entradas && !tem_fixado {
                        ordenar_preservando_fixados(&esp, &mut novo);
                    }

                    let nova_fonte = if fonte_atual.contains("2026-11") {
                        if fonte_atual.starts_with("manual+") {
                            format!("manual+{fonte_padrao}")
                        } else {
                            fonte_padrao.to_owned()
                        }
                    } else {
                        fonte_atual.clone()
                    };

                    let mut nova_proposta = proposta_raw.clone();
                    if !proposta_raw.is_empty()
                        && let Ok(prop) = serde_json::from_str::<PropostaBenchmark>(&proposta_raw)
                        && (prop.atual.nome.contains("5.5") || prop.sugerido.nome.contains("5.5"))
                    {
                        nova_proposta.clear();
                    }

                    let mudou_linha = novo != ranking
                        || nova_fonte != fonte_atual
                        || nova_proposta != proposta_raw;
                    if mudou_linha {
                        let novo_ranking_json = serde_json::to_string(&novo)
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        let novo_atualizado_em = if eh_kaggle {
                            agora_ms.saturating_sub(INTERVALO_RESYNC_KAGGLE_MS).max(1)
                        } else {
                            agora_ms
                        };
                        sqlx::query(
                            "UPDATE benchmarks SET fonte = ?, ranking = ?, proposta = ?, atualizado_em = ? \
                             WHERE especialidade = ?",
                        )
                        .bind(&nova_fonte)
                        .bind(&novo_ranking_json)
                        .bind(&nova_proposta)
                        .bind(novo_atualizado_em)
                        .bind(&esp)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        n_benchmarks += 1;
                    }
                }

                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
                     ON CONFLICT(chave) DO NOTHING",
                )
                .bind(CHAVE_MIGRACAO_CLAUDE_56)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoClaude56 {
                    mudou: n_benchmarks > 0,
                    benchmarks: n_benchmarks,
                })
            }
        }
    };
    if res.is_ok() {
        guarda.marcar_limpa_se_fora_tx();
    }
    drop(guarda);
    res
}

const CHAVE_MIGRACAO_CALIBRACAO_HELIUM_ELO: &str = "migracao_calibracao_helium_elo_20270101";

/// Migração única e idempotente que corrige bancos legados onde `antigravity/gemini-helium`
/// subiu acima de `antigravity/gemini-4-neon` por:
/// 1) score curado inflado (`62.0` / `$3/$15` em vez de `55.0` / `$1.5/$7.5` no AA v5.1);
/// 2) ordenação antiga por Elo bruto em `frontend_ui` e `pesquisa` somada à média de Elos
///    entre arenas de escalas incompatíveis.
///
/// Recalibra entradas de `gemini-helium`, reordena cada especialidade afetada por `score`
/// (preservando `fixado`), limpa propostas obsoletas e recua `atualizado_em` em todas as linhas
/// `kaggle`/`lmarena` recentes (fora `sem_censura`) para que `ultimo_sync_benchmarks_kaggle_ms`
/// (`MAX(atualizado_em)`) dispare resync imediato no próximo ciclo de `benchmarks_sync`.
pub async fn garantir_migracao_calibracao_helium_elo(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoCalibracaoHeliumElo, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_CALIBRACAO_HELIUM_ELO)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoCalibracaoHeliumElo {
            mudou: false,
            benchmarks: 0,
        });
    }

    let pool_conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut guarda = GuardaTxImediataBench::nova(pool_conn);
    let res: Result<ResultadoMigracaoCalibracaoHeliumElo, Recusa> = {
        let conn = guarda
            .conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("Conexão SQLite ausente.".to_owned()))?;
        let mut tx = sqlx::Connection::begin_with(conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_CALIBRACAO_HELIUM_ELO)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            tx.rollback()
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(ResultadoMigracaoCalibracaoHeliumElo {
                mudou: false,
                benchmarks: 0,
            })
        } else {
            let rows = sqlx::query(
                "SELECT especialidade, fonte, ranking, proposta, atualizado_em FROM benchmarks",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            if rows.is_empty() {
                tx.rollback()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoCalibracaoHeliumElo {
                    mudou: false,
                    benchmarks: 0,
                })
            } else {
                let mut n_benchmarks = 0usize;

                for row in rows {
                    let esp: String = row
                        .try_get("especialidade")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    if esp == "sem_censura" {
                        continue;
                    }
                    let fonte_atual: String = row
                        .try_get("fonte")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let ranking_raw: String = row
                        .try_get("ranking")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let proposta_raw: String = row
                        .try_get("proposta")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let atualizado_em_atual: i64 = row
                        .try_get("atualizado_em")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let fonte_lower = fonte_atual.to_ascii_lowercase();
                    let eh_externo =
                        fonte_lower.contains("kaggle") || fonte_lower.contains("lmarena");
                    let teto_resync = agora_ms.saturating_sub(INTERVALO_RESYNC_KAGGLE_MS).max(1);
                    let ranking: Vec<EntradaRanking> =
                        serde_json::from_str(&ranking_raw).unwrap_or_default();
                    let mut novo = ranking.clone();
                    let mut recalibrou_helium = false;

                    if !novo.is_empty() {
                        for item in &mut novo {
                            if let Some((base, resto)) = item.motivo.split_once(" + interno 30d")
                                && resto.contains(" + interno 30d")
                            {
                                let ultimo = item
                                    .motivo
                                    .rsplit_once(" + interno 30d")
                                    .map(|(_, r)| r)
                                    .unwrap_or(resto);
                                item.motivo = format!(
                                    "{} + interno 30d{}",
                                    base.trim_end_matches('.'),
                                    ultimo
                                );
                            }
                            if item.harness == "antigravity" && item.modelo == "gemini-helium" {
                                let preco_antigo = item.preco_in == Some(3.0)
                                    || item.preco_out == Some(15.0)
                                    || (item.preco_in.is_none() && item.score > 55.0);
                                if preco_antigo {
                                    let novo_score = if eh_externo {
                                        // Desconta metade da diferença AA curada (55.0 - 62.0 = -7.0 -> -3.5)
                                        (((item.score - 3.5).clamp(1.0, 100.0)) * 10.0).round()
                                            / 10.0
                                    } else {
                                        55.0
                                    };
                                    item.score = novo_score;
                                    item.preco_in = Some(1.5);
                                    item.preco_out = Some(7.5);
                                    recalibrou_helium = true;
                                }
                            }
                        }

                        // Reordena (preservando fixado) apenas linhas afetadas pela recalibração do
                        // Helium ou pela antiga ordenação por Elo bruto (`frontend_ui` / `pesquisa`).
                        if recalibrou_helium || matches!(esp.as_str(), "frontend_ui" | "pesquisa") {
                            ordenar_preservando_fixados(&esp, &mut novo);
                        }
                    }

                    let mut nova_proposta = proposta_raw.clone();
                    if !proposta_raw.is_empty()
                        && let Ok(prop) = serde_json::from_str::<PropostaBenchmark>(&proposta_raw)
                        && ((prop.sugerido.harness == "antigravity"
                            && prop.sugerido.modelo == "gemini-helium")
                            || esp == "frontend_ui"
                            || esp == "pesquisa")
                    {
                        nova_proposta.clear();
                    }

                    let mudou_linha = novo != ranking || nova_proposta != proposta_raw;
                    // Recua `atualizado_em` em toda linha externa recente para que
                    // `ultimo_sync_benchmarks_kaggle_ms` (`MAX(atualizado_em)`) não adie o resync
                    // pós-boot quando outra especialidade Kaggle não precisou mudar ranking.
                    let precisa_recuar_sync = eh_externo && atualizado_em_atual > teto_resync;
                    if mudou_linha || precisa_recuar_sync {
                        let novo_atualizado_em = if eh_externo {
                            atualizado_em_atual.min(teto_resync)
                        } else {
                            agora_ms
                        };
                        if mudou_linha {
                            let novo_ranking_json = serde_json::to_string(&novo)
                                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                            sqlx::query(
                                "UPDATE benchmarks SET ranking = ?, proposta = ?, atualizado_em = ? \
                                 WHERE especialidade = ?",
                            )
                            .bind(&novo_ranking_json)
                            .bind(&nova_proposta)
                            .bind(novo_atualizado_em)
                            .bind(&esp)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        } else {
                            sqlx::query(
                                "UPDATE benchmarks SET atualizado_em = ? WHERE especialidade = ?",
                            )
                            .bind(novo_atualizado_em)
                            .bind(&esp)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        }
                        n_benchmarks += 1;
                    }
                }

                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
                     ON CONFLICT(chave) DO NOTHING",
                )
                .bind(CHAVE_MIGRACAO_CALIBRACAO_HELIUM_ELO)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoCalibracaoHeliumElo {
                    mudou: n_benchmarks > 0,
                    benchmarks: n_benchmarks,
                })
            }
        }
    };
    if res.is_ok() {
        guarda.marcar_limpa_se_fora_tx();
    }
    drop(guarda);
    res
}

const CHAVE_MIGRACAO_FUNCIONARIOS_HYDROGEN_PARA_HELIUM: &str =
    "migracao_funcionarios_hydrogen_para_helium_20270102";

/// Migração única e idempotente que substitui o legado `antigravity/gemini-4-hydrogen`
/// (gravado em lote quando Neon ficou indisponível) por `antigravity/gemini-helium`
/// (mesmo preço $1.5/$7.5 e superior em todas as especialidades) nas colunas `modelo` e
/// `fallback_modelo` da tabela `funcionarios`, preservando `modo_modelo` e `esforco`.
pub async fn garantir_migracao_funcionarios_helium(
    pool: &SqlitePool,
    agora_ms: i64,
) -> Result<ResultadoMigracaoFuncionariosHelium, Recusa> {
    let ja: Option<String> = sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
        .bind(CHAVE_MIGRACAO_FUNCIONARIOS_HYDROGEN_PARA_HELIUM)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    if ja.is_some() {
        return Ok(ResultadoMigracaoFuncionariosHelium {
            mudou: false,
            funcionarios: 0,
        });
    }

    let pool_conn = pool
        .acquire()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut guarda = GuardaTxImediataBench::nova(pool_conn);
    let res: Result<ResultadoMigracaoFuncionariosHelium, Recusa> = {
        let conn = guarda
            .conn
            .as_deref_mut()
            .ok_or_else(|| Recusa::erro_interno("Conexão SQLite ausente.".to_owned()))?;
        let mut tx = sqlx::Connection::begin_with(conn, "BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let ja_tx: Option<String> =
            sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?")
                .bind(CHAVE_MIGRACAO_FUNCIONARIOS_HYDROGEN_PARA_HELIUM)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_tx.is_some() {
            tx.rollback()
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            Ok(ResultadoMigracaoFuncionariosHelium {
                mudou: false,
                funcionarios: 0,
            })
        } else {
            let tem_tabela: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'funcionarios'",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let total_funcs: i64 = if tem_tabela.is_some() {
                sqlx::query_scalar("SELECT COUNT(*) FROM funcionarios")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
            } else {
                0
            };
            if total_funcs == 0 {
                tx.rollback()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoFuncionariosHelium {
                    mudou: false,
                    funcionarios: 0,
                })
            } else {
                let rows = sqlx::query(
                    "SELECT id, harness, modelo, fallback_harness, fallback_modelo \
                     FROM funcionarios \
                     WHERE (harness = 'antigravity' AND modelo = 'gemini-4-hydrogen') \
                        OR (fallback_harness = 'antigravity' AND fallback_modelo = 'gemini-4-hydrogen')",
                )
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                let mut n_funcionarios = 0usize;
                for row in rows {
                    let id: i64 = row
                        .try_get("id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let harness: String = row
                        .try_get("harness")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let modelo: String = row
                        .try_get("modelo")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let fb_harness: String = row
                        .try_get("fallback_harness")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let fb_modelo: String = row
                        .try_get("fallback_modelo")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let muda_mod = harness == "antigravity" && modelo == "gemini-4-hydrogen";
                    let muda_fb = fb_harness == "antigravity" && fb_modelo == "gemini-4-hydrogen";
                    if muda_mod && muda_fb {
                        sqlx::query(
                            "UPDATE funcionarios SET modelo = 'gemini-helium', \
                             fallback_modelo = 'gemini-helium', atualizado_em = ? WHERE id = ?",
                        )
                        .bind(agora_ms)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    } else if muda_mod {
                        sqlx::query(
                            "UPDATE funcionarios SET modelo = 'gemini-helium', \
                             atualizado_em = ? WHERE id = ?",
                        )
                        .bind(agora_ms)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    } else if muda_fb {
                        sqlx::query(
                            "UPDATE funcionarios SET fallback_modelo = 'gemini-helium', \
                             atualizado_em = ? WHERE id = ?",
                        )
                        .bind(agora_ms)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    }
                    if muda_mod || muda_fb {
                        n_funcionarios += 1;
                    }
                }

                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, '1', ?) \
                     ON CONFLICT(chave) DO NOTHING",
                )
                .bind(CHAVE_MIGRACAO_FUNCIONARIOS_HYDROGEN_PARA_HELIUM)
                .bind(agora_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                Ok(ResultadoMigracaoFuncionariosHelium {
                    mudou: n_funcionarios > 0,
                    funcionarios: n_funcionarios,
                })
            }
        }
    };
    if res.is_ok() {
        guarda.marcar_limpa_se_fora_tx();
    }
    drop(guarda);
    res
}

#[cfg(test)]
mod testes_reserva_m1 {
    use super::*;

    fn revisor() -> FuncionarioModeloRef {
        FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "revisao_cross".into(),
            papel: "revisor".into(),
            harness: "claude".into(),
            modelo: "fable".into(),
            esforco: "high".into(),
            conta: String::new(),
            fallback_harness: String::new(),
            fallback_modelo: String::new(),
        }
    }

    fn reserva(
        func: &FuncionarioModeloRef,
        atual: (&str, &str),
        autor: Option<(&str, &str)>,
    ) -> Vec<ItemReserva> {
        reserva_do_funcionario(
            func,
            &HashMap::new(),
            PerfilBenchmark::default(),
            &OpcoesAgentes::new(),
            Some(atual),
            autor,
            MAX_RESERVA,
        )
    }

    /// Paridade com o Orquestrador de hoje (oráculo `benchmarks.cases.jsonl` #81): a família do
    /// autor sai pelo `resolver_modelo`; o último recurso (o padrão do funcionário) entra mesmo
    /// sendo da família do autor, e a função não tem trava a mais.
    #[test]
    fn revisor_com_autor_evita_a_familia_do_autor() {
        let r = reserva(
            &revisor(),
            ("grok", "grok-4.7"),
            Some(("antigravity", "gemini-4-neon")),
        );
        assert!(!r.is_empty());
        assert!(
            r.iter()
                .all(|i| familia_de(&i.agente, &i.modelo) != "google"),
            "{r:?}"
        );
        assert!(r.iter().any(|i| i.modelo == "fable"));
    }

    #[test]
    fn executor_segue_livre_e_conta_da_pessoa_filtra() {
        let mut func = revisor();
        func.papel = "executor".into();
        func.especialidade = "geral".into();
        let r = reserva(&func, ("claude", "fable"), None);
        assert!(r.iter().any(|i| i.agente == "claude"));
        let mut conta = ContaDaPessoa::default();
        conta.provedores.insert("claude".into());
        conta.opcoes.insert(
            "claude".into(),
            OpcoesAgente {
                modelos: vec![OpcaoDaConta {
                    valor: "opus".into(),
                    nome: "Opus".into(),
                }],
                esforcos: Vec::new(),
            },
        );
        let servem: Vec<_> = r.iter().filter(|i| conta.serve(i)).collect();
        assert!(!servem.is_empty());
        assert!(
            servem
                .iter()
                .all(|i| i.agente == "claude" && i.modelo == "opus")
        );
        // A marca de "girar contas" (sem modelo) nunca serve.
        assert!(!conta.serve(&ItemReserva {
            agente: "claude".into(),
            modelo: String::new(),
            esforco: None,
        }));
    }
}

#[cfg(test)]
mod testes_grupo_antigravity {
    use super::*;

    #[test]
    fn grupo_do_modelo_antigravity() {
        assert_eq!(grupo_antigravity("gemini-4-neon"), Some("gemini"));
        assert_eq!(grupo_antigravity("claude-opus-5-5-medium"), Some("claude"));
        assert_eq!(grupo_antigravity("gpt-oss-120b-medium"), Some("claude"));
        assert_eq!(grupo_antigravity("grok-5"), None);
    }

    #[test]
    fn so_o_grupo_parado_sai_da_escolha() {
        let func = FuncionarioModeloRef {
            modo_modelo: "fixo".into(),
            especialidade: "geral".into(),
            papel: String::new(),
            harness: "antigravity".into(),
            modelo: "gemini-4-neon".into(),
            esforco: "high".into(),
            conta: String::new(),
            fallback_harness: "antigravity".into(),
            fallback_modelo: "claude-opus-5-5-medium".into(),
        };
        let rankings = HashMap::new();
        let gemini: HashSet<String> = ["antigravity:gemini".to_string()].into();
        let opc = OpcoesResolverModelo {
            limitados: Some(&gemini),
            ..Default::default()
        };
        assert_eq!(
            resolver_modelo(&func, &rankings, &opc).modelo,
            "claude-opus-5-5-medium"
        );
        let claude: HashSet<String> = ["antigravity:claude".to_string()].into();
        let opc = OpcoesResolverModelo {
            limitados: Some(&claude),
            ..Default::default()
        };
        assert_eq!(
            resolver_modelo(&func, &rankings, &opc).modelo,
            "gemini-4-neon"
        );
    }

    #[test]
    fn claude_pelo_antigravity_na_reserva() {
        let o = |v: &str, n: &str| OpcaoDaConta {
            valor: v.into(),
            nome: n.into(),
        };
        let mut op = OpcoesAgentes::new();
        op.insert(
            "antigravity".into(),
            OpcoesAgente {
                modelos: vec![
                    o("gemini-4-neon", "Neon"),
                    o("claude-opus-4-6", "Claude Opus 4.6"),
                    o("claude-opus-5-5", "Claude Opus 5.5"),
                    o("claude-sonnet-5-5", "Claude Sonnet 5.5"),
                ],
                esforcos: vec![o("low", "Low"), o("medium", "Medium"), o("high", "High")],
            },
        );
        assert_eq!(
            claude_no_antigravity(&op, "opus").as_deref(),
            Some("claude-opus-5-5")
        );
        assert_eq!(
            claude_no_antigravity(&op, "sonnet").as_deref(),
            Some("claude-sonnet-5-5")
        );
        assert_eq!(claude_no_antigravity(&op, "fable"), None);
        assert_eq!(
            claude_no_antigravity(&OpcoesAgentes::new(), "opus").as_deref(),
            Some("claude-opus-5-5")
        );
        let func = FuncionarioModeloRef {
            modo_modelo: "fixo".into(),
            especialidade: "geral".into(),
            papel: "executor".into(),
            harness: "claude".into(),
            modelo: "opus".into(),
            esforco: "max".into(),
            conta: String::new(),
            fallback_harness: "antigravity".into(),
            fallback_modelo: "gemini-4-neon".into(),
        };
        let r = reserva_do_funcionario(
            &func,
            &HashMap::new(),
            PerfilBenchmark::default(),
            &op,
            Some(("claude", "opus")),
            None,
            5,
        );
        assert_eq!(r[0].agente, "antigravity");
        assert_eq!(r[0].modelo, "claude-opus-5-5");
        assert_eq!(r[0].esforco.as_deref(), Some("high"));
        assert_eq!(r[1].modelo, "gemini-4-neon");
    }

    #[test]
    fn revisao_cross_sem_grok_e_reserva_do_revisor() {
        let (_, ranking) = benchmark_padrao("revisao_cross");
        assert!(
            !ranking
                .iter()
                .any(|x| x.harness == "grok" && x.modelo == "grok-4.7"),
            "revisao_cross não deve conter grok/grok-4.7 (#4371)"
        );
        let pares: Vec<(&str, &str)> = ranking
            .iter()
            .map(|x| (x.harness.as_str(), x.modelo.as_str()))
            .collect();
        assert_eq!(
            pares,
            vec![
                ("antigravity", "gemini-4-neon"),
                ("claude", "opus"),
                ("claude", "fable"),
            ]
        );

        let rev = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "revisao_cross".into(),
            papel: "revisor".into(),
            harness: "antigravity".into(),
            modelo: "gemini-4-neon".into(),
            esforco: "xhigh".into(),
            conta: String::new(),
            fallback_harness: "claude".into(),
            fallback_modelo: "opus".into(),
        };
        let empty_rankings = HashMap::new();
        let empty_op = OpcoesAgentes::new();
        // Contra autor Claude (ou sem autor): nenhuma outra família além de Gemini -> reserva vazia (gira contas do Antigravity)
        let r_claude = reserva_do_funcionario(
            &rev,
            &empty_rankings,
            PerfilBenchmark::Desempenho,
            &empty_op,
            Some(("antigravity", "gemini-4-neon")),
            None,
            5,
        );
        assert!(r_claude.is_empty());

        // Contra autor Gemini: Opus 5.6 (#1) -> Opus via Antigravity -> Fable 5.2, sem grok/grok-4.7
        let r_gemini = reserva_do_funcionario(
            &rev,
            &empty_rankings,
            PerfilBenchmark::Desempenho,
            &empty_op,
            Some(("claude", "opus")),
            Some(("antigravity", "gemini-4-neon")),
            5,
        );
        let modelos: Vec<(&str, &str)> = r_gemini
            .iter()
            .map(|x| (x.agente.as_str(), x.modelo.as_str()))
            .collect();
        assert_eq!(
            &modelos[..2],
            &[("antigravity", "claude-opus-5-5"), ("claude", "fable")]
        );
        assert!(!modelos.contains(&("grok", "grok-4.7")));
    }

    #[test]
    fn revisao_cross_fallback_mesma_familia_quando_gemini_limitado() {
        let rev = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "revisao_cross".into(),
            papel: "revisor".into(),
            harness: "antigravity".into(),
            modelo: "gemini-4-neon".into(),
            esforco: "xhigh".into(),
            conta: String::new(),
            fallback_harness: "claude".into(),
            fallback_modelo: "opus".into(),
        };
        let rankings = HashMap::new();
        let lim: HashSet<String> = ["antigravity:gemini".to_string()].into();

        // Modo benchmark: sem outra família livre e padrão bloqueado -> degrada para claude/opus (#1 AA v5.1) com aviso
        let r_bench = resolver_modelo(
            &rev,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("claude"),
                autor_modelo: Some("opus"),
                limitados: Some(&lim),
                ..Default::default()
            },
        );
        assert_eq!(r_bench.harness, "claude");
        assert_eq!(r_bench.modelo, "opus");
        assert_eq!(r_bench.origem, "fallback");
        assert!(r_bench.motivo.contains("não cross-model"));

        // Modo fixo: fallback claude/opus colide com autor -> ranking sem outra família -> mesma degradação
        let mut rev_fixo = rev.clone();
        rev_fixo.modo_modelo = "fixo".into();
        let r_fixo = resolver_modelo(
            &rev_fixo,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("claude"),
                autor_modelo: Some("opus"),
                limitados: Some(&lim),
                ..Default::default()
            },
        );
        assert_eq!(r_fixo.harness, "claude");
        assert_eq!(r_fixo.modelo, "opus");
        assert!(r_fixo.motivo.contains("não cross-model"));

        // Com mesma_familia_se_nada = false (usado em reserva_do_funcionario): mantém padrão
        let r_sem = resolver_modelo(
            &rev,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("claude"),
                autor_modelo: Some("opus"),
                limitados: Some(&lim),
                mesma_familia_se_nada: false,
                ..Default::default()
            },
        );
        assert_eq!(r_sem.harness, "antigravity");
        assert_eq!(r_sem.modelo, "gemini-4-neon");
        assert_eq!(r_sem.origem, "fixo");
    }

    #[test]
    fn nivel_esforco_e_esforco_que_cabe_aceitam_persistent_e_recusam_invalidos() {
        assert_eq!(
            ESFORCOS_VALIDOS,
            &["low", "medium", "high", "xhigh", "max", "persistent"]
        );

        let mut anterior = 0u8;
        for &e in ESFORCOS_VALIDOS {
            let n = nivel_esforco(Some(e));
            assert!(
                n > anterior,
                "nível de {e} deveria ser maior que {anterior}"
            );
            anterior = n;
        }
        assert_eq!(nivel_esforco(Some("low")), 1);
        assert_eq!(nivel_esforco(Some("medium")), 2);
        assert_eq!(nivel_esforco(Some("high")), 3);
        assert_eq!(nivel_esforco(Some("HIGH")), 3);
        assert_eq!(nivel_esforco(Some("xhigh")), 4);
        assert_eq!(nivel_esforco(Some("max")), 5);
        assert_eq!(nivel_esforco(Some("persistent")), 6);
        assert_eq!(nivel_esforco(Some("PERSISTENT")), 6);

        for ruim in [
            None,
            Some(""),
            Some("invalido"),
            Some("baixo"),
            Some(" persistent"),
            Some("persistent "),
            Some(" persistent "),
            Some("persistent\n"),
            Some("persistent\r"),
            Some("persistent\t"),
            Some("persistent\0"),
            Some("persistent; rm -rf /"),
            Some("persistent high"),
            Some("max\n"),
        ] {
            assert_eq!(nivel_esforco(ruim), 0, "deveria recusar {ruim:?}");
        }

        let o = |v: &str, n: &str| OpcaoDaConta {
            valor: v.into(),
            nome: n.into(),
        };
        let mut op = OpcoesAgentes::new();
        op.insert(
            "codex".into(),
            OpcoesAgente {
                modelos: vec![o("gpt-6.3-astra", "GPT-6.3 Astra")],
                esforcos: vec![
                    o("low", "Low"),
                    o("medium", "Medium"),
                    o("high", "High"),
                    o("xhigh", "Xhigh"),
                    o("persistent", "Persistent"),
                ],
            },
        );
        op.insert(
            "claude".into(),
            OpcoesAgente {
                modelos: vec![o("opus", "Opus")],
                esforcos: vec![
                    o("low", "Low"),
                    o("medium", "Medium"),
                    o("high", "High"),
                    o("max", "Max"),
                ],
            },
        );

        // Codex aceita persistent sem rebaixar; max não promove para persistent.
        assert_eq!(esforco_que_cabe(&op, "codex", "persistent"), "persistent");
        assert_eq!(esforco_que_cabe(&op, "codex", "max"), "xhigh");
        // Claude sem persistent degrada para o mais próximo abaixo (max).
        assert_eq!(esforco_que_cabe(&op, "claude", "persistent"), "max");

        // Catálogo da conta preserva persistent na lista do Codex.
        let cat = catalogo_da_conta(&op);
        let codex_item = cat
            .iter()
            .find(|c| c.item.harness == "codex" && c.item.modelo == "gpt-6.3-astra");
        assert!(codex_item.is_some());
        if let Some(c) = codex_item {
            assert!(c.esforcos.iter().any(|e| e == "persistent"));
        }

        // Perfil CustoBeneficio sem esforco_economico rebaixa persistent para medium.
        let ranking = vec![EntradaRanking {
            harness: "codex".into(),
            modelo: "gpt-6.3-astra".into(),
            esforco: "persistent".into(),
            esforco_economico: None,
            nome: "GPT-6.3 Astra".into(),
            score: 64.0,
            elo: None,
            preco_in: Some(4.0),
            preco_out: Some(16.0),
            motivo: "Teste".into(),
            fixado: None,
        }];
        let ord_eco =
            ordenar_ranking_por_perfil(&ranking, PerfilBenchmark::CustoBeneficio, "arquitetura");
        assert_eq!(ord_eco[0].esforco_ativo, "medium");
        let ord_des =
            ordenar_ranking_por_perfil(&ranking, PerfilBenchmark::Desempenho, "arquitetura");
        assert_eq!(ord_des[0].esforco_ativo, "persistent");

        // Parser de nome AA reconhece (Persistent).
        assert_eq!(
            esforco_do_nome_aa("GPT-6.3 Astra (Persistent)", "high"),
            "persistent"
        );
    }

    #[test]
    fn placares_kaggle_expandidos_e_modelos_codex_mapeados() {
        let slugs = slugs_kaggle_unicos();
        assert!(
            slugs.len() >= 25,
            "esperado >= 25 placares Kaggle únicos, obtido {}",
            slugs.len()
        );
        for &esp in ESPECIALIDADES {
            let boards = boards_kaggle_especialidade(esp);
            if boards.is_empty() {
                continue;
            }
            let soma: f64 = boards.iter().map(|b| b.peso).sum();
            assert!(
                (soma - 1.0).abs() < 1e-6,
                "soma dos pesos em {esp} deve ser 1.0 (foi {soma})"
            );
            let lm_boards = boards_lmarena_especialidade(esp);
            if !lm_boards.is_empty() {
                let soma_lm: f64 = lm_boards.iter().map(|b| b.peso).sum();
                assert!(
                    (soma_lm - 1.0).abs() < 1e-6,
                    "soma dos pesos LMArena em {esp} deve ser 1.0 (foi {soma_lm})"
                );
            }
            let fontes = fontes_benchmarks_especialidade(esp);
            assert_eq!(fontes.len(), boards.len() + lm_boards.len());
            assert!(fontes.iter().all(|f| {
                f.url.starts_with("https://www.kaggle.com/benchmarks/")
                    || f.url
                        .starts_with("https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset")
            }));
        }
        for (nome, esp_mod, esf) in [
            ("GPT-6.3 Astra", "gpt-6.3-astra", "persistent"),
            ("GPT-6.2 Astra", "gpt-6.2-astra", "xhigh"),
            ("GPT-6.1 Sol", "gpt-6.1-sol", "max"),
            ("GPT-6.2 Sol", "gpt-6.2-sol", "xhigh"),
            ("GPT-6 Astra", "gpt-6-astra", "max"),
        ] {
            assert_eq!(
                mapear_nome_kaggle(nome, nome, ""),
                Some(("codex", esp_mod, esf)),
                "kaggle {nome}"
            );
            assert_eq!(
                mapear_nome_aa(nome),
                Some(("codex", esp_mod, esf)),
                "aa {nome}"
            );
        }
    }

    #[test]
    fn claude_56_mapeado_em_aa_kaggle_e_antigravity_ignorando_55() {
        // AA: Opus 5.6 e Sonnet 5.6 mapeiam corretamente (inclusive formato "(Max, Default Fallback)")
        assert_eq!(
            mapear_nome_aa("Claude Opus 5.6 (Max, Default Fallback)"),
            Some(("claude", "opus", "max"))
        );
        assert_eq!(
            mapear_nome_aa("Claude Sonnet 5.6 (Max, Default Fallback)"),
            Some(("claude", "sonnet", "max"))
        );
        assert_eq!(
            esforco_do_nome_aa("Claude Opus 5.6 (Max, Default Fallback)", "high"),
            "max"
        );
        assert_eq!(
            esforco_do_nome_aa("Claude Sonnet 5.6 (High)", "max"),
            "high"
        );
        // Versão aposentada 5.5 (mesmo com dígitos 6 no sufixo, ex.: 2026) não deve sobrescrever 5.6
        assert_eq!(mapear_nome_aa("Claude Opus 5.5 (Max)"), None);
        assert_eq!(mapear_nome_aa("Claude Opus 5.5 (2026)"), None);
        assert_eq!(mapear_nome_aa("Claude Sonnet 5.5 (High)"), None);
        // Haiku 5.5 segue ativo
        assert_eq!(
            mapear_nome_aa("Claude Haiku 5.5 (Max)"),
            Some(("claude", "haiku", "max"))
        );

        let payload_aa = serde_json::json!({
            "data": [
                {
                    "name": "Claude Opus 5.6 (Max, Default Fallback)",
                    "evaluations": { "artificial_analysis_intelligence_index": 64.8 },
                    "pricing": { "price_1m_input_tokens": 4.0, "price_1m_output_tokens": 20.0 }
                },
                {
                    "name": "Claude Opus 5.6 (High)",
                    "evaluations": { "artificial_analysis_intelligence_index": 61.2 },
                    "pricing": { "price_1m_input_tokens": 4.0, "price_1m_output_tokens": 20.0 }
                },
                {
                    "name": "Claude Opus 5.5 (Max)",
                    "evaluations": { "artificial_analysis_intelligence_index": 55.0 },
                    "pricing": { "price_1m_input_tokens": 4.0, "price_1m_output_tokens": 20.0 }
                },
                {
                    "name": "Claude Sonnet 5.6 (Max, Default Fallback)",
                    "evaluations": { "artificial_analysis_intelligence_index": 59.1 },
                    "pricing": { "price_1m_input_tokens": 2.0, "price_1m_output_tokens": 10.0 }
                }
            ]
        });
        let (lidos, map) = parsear_artificial_analysis(&payload_aa);
        assert_eq!(lidos, 4);
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].modelo, "opus");
        assert_eq!(map[0].esforco, "max");
        assert_eq!(map[0].score, 64.8);
        assert_eq!(map[1].modelo, "sonnet");
        assert_eq!(map[1].esforco, "max");
        assert_eq!(map[1].score, 59.1);

        // Kaggle: aceita 5.6 / 5-6 e ignora 5.5 / 5-5
        assert_eq!(
            mapear_nome_kaggle("claude-opus-5-6", "Claude Opus 5.6", "Claude Opus 5.6 Max"),
            Some(("claude", "opus", "max"))
        );
        assert_eq!(
            mapear_nome_kaggle("claude-sonnet-5-6", "Claude Sonnet 5.6", ""),
            Some(("claude", "sonnet", "max"))
        );
        assert_eq!(
            mapear_nome_kaggle("claude-opus-5-5-default", "Claude Opus 5.5", ""),
            None
        );
        assert_eq!(
            mapear_nome_kaggle("claude-sonnet-5-5-default", "Claude Sonnet 5.5", ""),
            None
        );

        // Antigravity: quando anunciar 5-6 nas opções da conta, escolhe 5-6 sobre 5-5 automaticamente
        let o = |v: &str, n: &str| OpcaoDaConta {
            valor: v.into(),
            nome: n.into(),
        };
        let mut op = OpcoesAgentes::new();
        op.insert(
            "antigravity".into(),
            OpcoesAgente {
                modelos: vec![
                    o("claude-opus-5-5", "Claude Opus 5.5"),
                    o("claude-opus-5-6", "Claude Opus 5.6"),
                    o("claude-sonnet-5-5", "Claude Sonnet 5.5"),
                    o("claude-sonnet-5-6", "Claude Sonnet 5.6"),
                ],
                esforcos: vec![o("high", "High"), o("max", "Max")],
            },
        );
        assert_eq!(
            claude_no_antigravity(&op, "opus").as_deref(),
            Some("claude-opus-5-6")
        );
        assert_eq!(
            claude_no_antigravity(&op, "sonnet").as_deref(),
            Some("claude-sonnet-5-6")
        );
    }
}

/// Orquestrador #104670: conversa de funcionário não nasce em agente sem conta quando há outro
/// candidato com conta.
#[cfg(test)]
mod testes_agente_com_conta {
    use super::*;

    fn entrada(harness: &str, modelo: &str, nome: &str, score: f64) -> EntradaRanking {
        EntradaRanking {
            harness: harness.into(),
            modelo: modelo.into(),
            esforco: "high".into(),
            esforco_economico: None,
            nome: nome.into(),
            score,
            elo: None,
            preco_in: None,
            preco_out: None,
            motivo: "Teste".into(),
            fixado: None,
        }
    }

    fn func(modo: &str, especialidade: &str, harness: &str, modelo: &str) -> FuncionarioModeloRef {
        FuncionarioModeloRef {
            modo_modelo: modo.into(),
            especialidade: especialidade.into(),
            papel: String::new(),
            harness: harness.into(),
            modelo: modelo.into(),
            esforco: "high".into(),
            conta: String::new(),
            fallback_harness: String::new(),
            fallback_modelo: String::new(),
        }
    }

    fn contas(agentes: &[&str]) -> HashSet<String> {
        agentes.iter().copied().map(str::to_owned).collect()
    }

    /// Ranking de "arquitetura" com um modelo do `codex` à frente do Claude.
    fn ranking_com_codex_na_frente() -> HashMap<String, Vec<EntradaRanking>> {
        [(
            "arquitetura".to_owned(),
            vec![
                entrada("codex", "gpt-6.3-astra", "GPT-6.3 Astra", 70.0),
                entrada("claude", "fable", "Claude Fable 5.2", 65.0),
            ],
        )]
        .into()
    }

    /// A escolha como os pontos de nascimento fazem: os agentes sem conta entram em `limitados`.
    fn resolver(
        f: &FuncionarioModeloRef,
        rankings: &HashMap<String, Vec<EntradaRanking>>,
        com_conta: &HashSet<String>,
    ) -> ResolucaoModelo {
        let sem_conta = harness_sem_conta(com_conta, f, rankings);
        resolver_modelo(
            f,
            rankings,
            &OpcoesResolverModelo {
                limitados: Some(&sem_conta),
                ..Default::default()
            },
        )
    }

    /// O caso do pedido: o 1º do ranking é de um agente sem conta (`codex`).
    #[test]
    fn primeiro_do_ranking_sem_conta_cai_no_proximo_com_conta() {
        let rankings = ranking_com_codex_na_frente();
        let f = func("benchmark", "arquitetura", "claude", "opus");
        let com_conta = contas(&["claude", "antigravity"]);

        assert_eq!(
            harness_sem_conta(&com_conta, &f, &rankings),
            contas(&["codex"])
        );
        let r = resolver(&f, &rankings, &com_conta);
        assert_eq!(r.harness, "claude");
        assert_eq!(r.modelo, "fable");
        assert_eq!(r.origem, "fallback");

        // Com conta no codex, o 1º do ranking segue valendo.
        let com_codex = contas(&["claude", "codex"]);
        assert!(harness_sem_conta(&com_codex, &f, &rankings).is_empty());
        let r = resolver(&f, &rankings, &com_codex);
        assert_eq!(r.harness, "codex");
        assert_eq!(r.modelo, "gpt-6.3-astra");
        assert_eq!(r.origem, "benchmark");
    }

    #[test]
    fn fixado_no_funcionario_sem_conta_cai_no_fallback_dele_ou_no_ranking() {
        // Sem linha no banco vale o ranking padrão de "geral", que tem Claude.
        let rankings = HashMap::new();
        let com_conta = contas(&["claude"]);
        let mut f = func("fixo", "geral", "codex", "gpt-6.3-astra");

        // Sem fallback configurado: o primeiro do ranking com conta.
        let r = resolver(&f, &rankings, &com_conta);
        assert_eq!(r.harness, "claude");
        assert_ne!(r.origem, "fixo");

        // Com fallback configurado num agente com conta: ele.
        f.fallback_harness = "claude".into();
        f.fallback_modelo = "opus".into();
        let r = resolver(&f, &rankings, &com_conta);
        assert_eq!(r.harness, "claude");
        assert_eq!(r.modelo, "opus");
        assert_eq!(r.origem, "fallback");
    }

    #[test]
    fn sem_candidato_com_conta_a_escolha_fica_como_antes() {
        let rankings = ranking_com_codex_na_frente();
        let f = func("benchmark", "arquitetura", "claude", "opus");

        // Instalação sem conta nenhuma (ou leitura que falhou): nada bloqueado.
        assert!(harness_sem_conta(&HashSet::new(), &f, &rankings).is_empty());
        // Só há conta num agente que não é candidato deste funcionário: nada bloqueado.
        let so_grok = contas(&["grok"]);
        assert!(harness_sem_conta(&so_grok, &f, &rankings).is_empty());
        assert_eq!(resolver(&f, &rankings, &so_grok).harness, "codex");
    }

    /// Agente em que a pessoa não tem conta (`deepseek`, do ranking padrão do Sem Censura: o agente
    /// existe no módulo de contas desde a 116, mas aqui ela só tem OpenCode e Claude) sai do mesmo
    /// jeito; sem outro com conta no ranking, vale o padrão do funcionário.
    #[test]
    fn agente_fora_do_modulo_de_contas_cai_no_padrao_do_funcionario() {
        // Ranking padrão de "sem_censura": só `deepseek` e `grok`.
        let rankings = HashMap::new();
        let f = func(
            "benchmark",
            "sem_censura",
            "opencode",
            "lyber/deepseek-v4.1-flash-1214-abliterated",
        );
        let com_conta = contas(&["opencode", "claude"]);

        let sem_conta = harness_sem_conta(&com_conta, &f, &rankings);
        assert!(sem_conta.contains("deepseek") && sem_conta.contains("grok"));
        assert!(!sem_conta.contains("opencode"));
        let r = resolver(&f, &rankings, &com_conta);
        assert_eq!(r.harness, "opencode");
        assert_eq!(r.modelo, "lyber/deepseek-v4.1-flash-1214-abliterated");
    }

    /// Modelo fixado na mão em 1º (Modelos e reservas) num agente sem conta: nasce no próximo.
    #[test]
    fn fixado_na_mao_em_agente_sem_conta_cai_no_proximo() {
        let mut fixado = entrada(
            "opencode",
            "lyber/deepseek-v4.1-flash-1214-abliterated",
            "opencode/lyber/deepseek-v4.1-flash-1214-abliterated",
            0.0,
        );
        fixado.fixado = Some(true);
        let rankings: HashMap<String, Vec<EntradaRanking>> = [(
            "sem_censura".to_owned(),
            vec![fixado, entrada("grok", "grok-4.7", "Grok 4.7", 35.2)],
        )]
        .into();
        let f = func("benchmark", "sem_censura", "grok", "grok-4.7");

        let r = resolver(&f, &rankings, &contas(&["grok"]));
        assert_eq!(r.harness, "grok");
        assert_eq!(r.modelo, "grok-4.7");

        let r = resolver(&f, &rankings, &contas(&["grok", "opencode"]));
        assert_eq!(r.harness, "opencode");
        assert!(r.motivo.contains("fixado na mão"));
    }

    #[test]
    fn catalogo_e_familias_lyber_novos_modelos() {
        let cat = catalogo_modelos_curado();
        for (h, m) in [
            ("deepseek", "lyber:kimi-k31-pro-abliterated"),
            ("deepseek", "lyber:cyberseek-1214"),
            ("deepseek", "lyber:deepseek-v4.1-flash-1214-abliterated"),
            ("deepseek", "lyber:ergo-abliterated"),
            ("deepseek", "lyber:qwen4-35b-a3b-abliterated"),
            ("opencode", "lyber/deepseek-v4.1-flash-1214-abliterated"),
            ("opencode", "lyber/cyberseek-1214"),
            ("opencode", "lyber/kimi-k31-pro-abliterated"),
            ("opencode", "lyber/qwen4-35b-a3b-abliterated"),
        ] {
            assert!(
                cat.iter().any(|c| c.harness == h && c.modelo == m),
                "esperado {h}/{m} em catalogo_modelos_curado"
            );
        }
        // qwen4 (sem ZDR) fica no catálogo curado, mas fora do ranking padrão automático de sem_censura
        let (fonte, sem) = benchmark_padrao("sem_censura");
        assert_eq!(fonte, "lyber_abliterated_2026-12");
        assert!(
            !sem.iter()
                .any(|e| e.modelo == "lyber:qwen4-35b-a3b-abliterated")
        );
        assert!(sem.iter().any(|e| e.modelo == "lyber:cyberseek-1214"));
        assert!(
            sem.iter()
                .any(|e| e.modelo == "lyber:deepseek-v4.1-flash-1214-abliterated")
        );
        assert!(sem.iter().any(|e| e.modelo == "lyber:ergo-abliterated"));

        // Famílias cross-model
        assert_eq!(familia_de("deepseek", "lyber:cyberseek-1214"), "deepseek");
        assert_eq!(familia_de("opencode", "lyber/cyberseek-1214"), "deepseek");
        assert_eq!(familia_de("deepseek", "lyber:ergo-abliterated"), "ergo");
        assert_eq!(
            familia_de("deepseek", "lyber:qwen4-35b-a3b-abliterated"),
            "qwen"
        );
        assert_eq!(
            familia_de("opencode", "lyber/qwen4-35b-a3b-abliterated"),
            "qwen"
        );
        assert!(com_agente_conhecido("opencode/lyber/cyberseek-1214"));
        assert!(com_agente_conhecido(
            "opencode/lyber/deepseek-v4.1-flash-1214-abliterated"
        ));
        assert!(!com_agente_conhecido("opencode/lyber/"));
        assert!(!com_agente_conhecido("opencode//cyberseek-1214"));
        assert!(!com_agente_conhecido("claude/a/b"));
        assert!(!com_agente_conhecido("a/b/c"));
    }

    #[test]
    fn parsear_catalogo_lyber_filtra_indisponiveis_e_separa_zdr() -> Result<(), &'static str> {
        let payload = serde_json::json!({
            "object": "list",
            "data": [
                {
                    "id": "cyberseek-1214",
                    "name": "CyberSeek 1214",
                    "context_length": 1040000,
                    "billing": {
                        "input_micro_usdc_per_million_tokens": 330000,
                        "output_micro_usdc_per_million_tokens": 1330000
                    },
                    "lyber": {
                        "ready": true,
                        "offering": "hosted",
                        "image_input": true,
                        "reasoning_effort_options": ["none", "low", "high", "xhigh", "max"]
                    }
                },
                {
                    "id": "qwen4-35b-a3b-abliterated",
                    "name": "Qwen4 35B A3B Abliterated",
                    "context_length": 1048576,
                    "billing": {
                        "input_micro_usdc_per_million_tokens": 40000,
                        "output_micro_usdc_per_million_tokens": 150000
                    },
                    "lyber": {
                        "ready": true,
                        "offering": "self_hosted",
                        "image_input": true,
                        "reasoning_effort_options": ["none", "low", "high", "xhigh"]
                    }
                },
                {
                    "id": "sem-offering-abliterated",
                    "name": "Sem Offering",
                    "context_length": 1048576,
                    "lyber": { "ready": true, "image_input": false }
                },
                {
                    "id": "self-hifen-abliterated",
                    "name": "Self Com Hifen",
                    "context_length": 1048576,
                    "lyber": { "ready": true, "offering": "self-hosted" }
                },
                {
                    "id": "hy4-flash-abliterated",
                    "name": "HY4 Flash Abliterated",
                    "context_length": 1048576,
                    "lyber": { "ready": false, "offering": "self_hosted" }
                }
            ]
        });

        let (lidos, ativos) = parsear_catalogo_lyber(&payload);
        assert_eq!(lidos, 5);
        assert_eq!(ativos.len(), 4);
        let cs = ativos
            .iter()
            .find(|m| m.id == "cyberseek-1214")
            .ok_or("cyberseek-1214 ausente")?;
        assert!(cs.zdr_elegivel);
        assert!(cs.imagem);
        assert_eq!(cs.preco_in, Some(0.33));
        assert_eq!(cs.preco_out, Some(1.33));
        assert_eq!(cs.esforco, "high");
        assert_eq!(cs.esforco_economico, "low");

        let qw = ativos
            .iter()
            .find(|m| m.id == "qwen4-35b-a3b-abliterated")
            .ok_or("qwen4 ausente")?;
        assert!(!qw.zdr_elegivel);
        assert_eq!(qw.preco_in, Some(0.04));
        assert_eq!(qw.preco_out, Some(0.15));

        // Allowlist estrita: `offering` ausente ou `self-hosted` não qualifica ZDR
        let sem_off = ativos
            .iter()
            .find(|m| m.id == "sem-offering-abliterated")
            .ok_or("sem-offering ausente")?;
        assert!(!sem_off.zdr_elegivel);

        let self_hif = ativos
            .iter()
            .find(|m| m.id == "self-hifen-abliterated")
            .ok_or("self-hifen ausente")?;
        assert!(!self_hif.zdr_elegivel);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes_limitados_das_contas {
    use super::*;
    use nucleo_fundacao::esquema::abrir_conjunto_bancos;

    const EMAIL: &str = "ana@exemplo.com";
    const PESSOA: &str = "ana";
    const HASH_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HASH_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    async fn abrir_pool_com_pessoa() -> (tempfile::TempDir, SqlitePool) {
        let tmp = tempfile::tempdir().unwrap();
        let conj = abrir_conjunto_bancos(&tmp.path().join("bancos"))
            .await
            .unwrap();
        let pool = conj.nucleo.pool;
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'Ana', 'administrador', 'completo', 'ativa', 'local', \
                     '$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890', \
                     1, 1, 1700000000, 1700000000)",
        )
        .bind(PESSOA)
        .bind(EMAIL)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
             VALUES (?1, 'Ana', ?2, 1700000000000, 1700000000000)",
        )
        .bind(EMAIL)
        .bind(PESSOA)
        .execute(&pool)
        .await
        .unwrap();
        (tmp, pool)
    }

    async fn inserir_conta(pool: &SqlitePool, conta_id: &str, provedor: &str, identidade: &str) {
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, impressao_identidade, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', ?1, 'dono', \
                     'ativa', 0, 'ativa', 'vigente', ?4, \
                     ?2, 'titular_reauth', ?4, 'etag-teste', 1700000000, 1700000000, 1700000000)",
        )
        .bind(conta_id)
        .bind(PESSOA)
        .bind(provedor)
        .bind(identidade)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn limitados_das_contas_bloqueia_so_modelo_restrito_quando_outra_conta_esta_esgotada() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_700_000_000_000i64;
        let agora_s = agora_ms / 1000;

        inserir_conta(&pool, "ct_teste_awjj", "claude", HASH_A).await;
        inserir_conta(&pool, "ct_teste_wahyahw", "claude", HASH_B).await;
        inserir_conta(&pool, "ct_teste_agy", "antigravity", HASH_A).await;

        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_grupo, \
              uso_semanal_pct, volta_efetiva_em, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'claude', 'ct_teste_awjj', 'padrao', 'limitado_semanal', 100.0, ?2, ?3, ?3)",
        )
        .bind(PESSOA)
        .bind(agora_s + 3600)
        .bind(agora_s)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_grupo, \
              uso_semanal_pct, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'claude', 'ct_teste_wahyahw', 'padrao', 'aviso_80', 80.0, ?2, ?2)",
        )
        .bind(PESSOA)
        .bind(agora_s)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_modelos_restricoes \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'claude', 'ct_teste_wahyahw', 'padrao', 'fable', 'limitado_modelo', ?2, ?3, ?3)",
        )
        .bind(PESSOA)
        .bind(agora_s + 1800)
        .bind(agora_s)
        .execute(&pool)
        .await
        .unwrap();

        let lim = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(lim.contains("claude:fable"), "{lim:?}");
        assert!(!lim.contains("claude"), "{lim:?}");

        let rankings: HashMap<String, Vec<EntradaRanking>> = [(
            "backend_sql".to_owned(),
            vec![
                EntradaRanking {
                    harness: "claude".into(),
                    modelo: "fable".into(),
                    esforco: "max".into(),
                    esforco_economico: Some("high".into()),
                    nome: "Claude Fable 5.2".into(),
                    score: 62.9,
                    elo: None,
                    preco_in: Some(8.0),
                    preco_out: Some(40.0),
                    motivo: "Teste".into(),
                    fixado: None,
                },
                EntradaRanking {
                    harness: "antigravity".into(),
                    modelo: "gemini-4-neon".into(),
                    esforco: "xhigh".into(),
                    esforco_economico: Some("high".into()),
                    nome: "Gemini 4 Neon".into(),
                    score: 62.4,
                    elo: None,
                    preco_in: Some(3.0),
                    preco_out: Some(15.0),
                    motivo: "Teste".into(),
                    fixado: None,
                },
                EntradaRanking {
                    harness: "claude".into(),
                    modelo: "opus".into(),
                    esforco: "max".into(),
                    esforco_economico: Some("medium".into()),
                    nome: "Claude Opus 5.5".into(),
                    score: 59.2,
                    elo: None,
                    preco_in: Some(4.0),
                    preco_out: Some(20.0),
                    motivo: "Teste".into(),
                    fixado: None,
                },
            ],
        )]
        .into();
        let func_ref = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "backend_sql".into(),
            papel: String::new(),
            harness: "claude".into(),
            modelo: "opus".into(),
            esforco: "high".into(),
            conta: String::new(),
            fallback_harness: "antigravity".into(),
            fallback_modelo: "gemini-4-hydrogen".into(),
        };

        let res_manual = resolver_modelo(
            &func_ref,
            &rankings,
            &OpcoesResolverModelo {
                limitados: Some(&lim),
                ..Default::default()
            },
        );
        assert_eq!(res_manual.harness, "antigravity");
        assert_eq!(res_manual.modelo, "gemini-4-neon");

        let mut lim_rotina = lim.clone();
        lim_rotina.insert("antigravity".into());
        let res_rotina = resolver_modelo(
            &func_ref,
            &rankings,
            &OpcoesResolverModelo {
                limitados: Some(&lim_rotina),
                ..Default::default()
            },
        );
        assert_eq!(res_rotina.harness, "claude");
        assert_eq!(res_rotina.modelo, "opus");
    }

    #[tokio::test]
    async fn limitados_das_contas_ignora_restricao_expirada() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_700_000_000_000i64;
        let agora_s = agora_ms / 1000;

        inserir_conta(&pool, "ct_wahyahw", "claude", HASH_A).await;
        sqlx::query(
            "INSERT INTO agentes_modelos_restricoes \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'claude', 'ct_wahyahw', 'padrao', 'fable', 'limitado_modelo', ?2, ?3, ?3)",
        )
        .bind(PESSOA)
        .bind(agora_s)
        .bind(agora_s - 60)
        .execute(&pool)
        .await
        .unwrap();

        let lim = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(lim.is_empty(), "{lim:?}");
    }

    #[tokio::test]
    async fn limitados_das_contas_bloqueia_provedor_quando_todas_contas_esgotadas() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_700_000_000_000i64;
        let agora_s = agora_ms / 1000;

        inserir_conta(&pool, "ct_teste_a", "claude", HASH_A).await;
        inserir_conta(&pool, "ct_teste_b", "claude", HASH_B).await;
        for cid in ["ct_teste_a", "ct_teste_b"] {
            sqlx::query(
                "INSERT INTO agentes_cotas_estado \
                 (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_grupo, \
                  uso_semanal_pct, volta_efetiva_em, medido_em, atualizado_em) \
                 VALUES ('pessoal', ?1, 'claude', ?2, 'padrao', 'limitado_semanal', 100.0, ?3, ?4, ?4)",
            )
            .bind(PESSOA)
            .bind(cid)
            .bind(agora_s + 3600)
            .bind(agora_s)
            .execute(&pool)
            .await
            .unwrap();
        }

        let lim = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(lim.contains("claude"), "{lim:?}");
    }

    #[tokio::test]
    async fn limitados_das_contas_antigravity_por_grupo() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_700_000_000_000i64;
        let agora_s = agora_ms / 1000;

        inserir_conta(&pool, "ct_teste_agy", "antigravity", HASH_A).await;
        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_grupo, \
              uso_5h_pct, volta_efetiva_em, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'antigravity', 'ct_teste_agy', 'claude_gpt', 'limitado_5h', 100.0, ?2, ?3, ?3)",
        )
        .bind(PESSOA)
        .bind(agora_s + 1800)
        .bind(agora_s)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, estado_grupo, \
              uso_5h_pct, medido_em, atualizado_em) \
             VALUES ('pessoal', ?1, 'antigravity', 'ct_teste_agy', 'gemini', 'livre', 0.0, ?2, ?2)",
        )
        .bind(PESSOA)
        .bind(agora_s)
        .execute(&pool)
        .await
        .unwrap();

        let lim = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(lim.contains("antigravity:claude"), "{lim:?}");
        assert!(!lim.contains("antigravity:gemini"), "{lim:?}");
        assert!(!lim.contains("antigravity"), "{lim:?}");
    }

    #[tokio::test]
    async fn limitados_das_contas_provedor_so_chave_api_sem_conta_pronta() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_700_000_000_000i64;

        sqlx::query(
            "INSERT INTO cofres_externos \
             (id, nome, provedor, escopo, dono_pessoa, prioridade, estado, \
              criado_por, criado_em, atualizado_em, etag) \
             VALUES ('cof_ana', 'Local', 'local_hkdf', 'pessoal', ?1, 100, 'ativo', \
                     ?1, 1700000000, 1700000000, 'etag-cof')",
        )
        .bind(PESSOA)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO chaves_cofre \
             (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
              sufixo_mascarado, criado_por, criado_em, rotacionado_em, etag) \
             VALUES ('chv_ds_1', 'LYBER_API_KEY', 'pessoal', ?1, 'cof_ana', 'secreto_local', \
                     'enc', '1234', ?1, 1700000000, 1700000000, 'etag-chv')",
        )
        .bind(PESSOA)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, chave_cofre_id, \
              cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES ('ct_teste_ds1', 'pessoal', ?1, 'deepseek', 'chave_api', 'lyber', 'ds1', 'dono', \
                     'verificacao_pendente', 0, 'verificacao_pendente', 'vigente', 'chv_ds_1', \
                     ?1, 1700000000, 'cob-1', \
                     ?1, 'titular_reauth', ?2, 'etag-ds1', 1700000000, 1700000000, 1700000000)",
        )
        .bind(PESSOA)
        .bind(HASH_A)
        .execute(&pool)
        .await
        .unwrap();

        let lim_pendente = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(lim_pendente.contains("deepseek"), "{lim_pendente:?}");

        sqlx::query(
            "UPDATE agentes_contas SET estado_conta = 'ativa', estado_tecnico = 'ativa' \
              WHERE conta_id = 'ct_teste_ds1'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let lim_ativa = limitados_das_contas(&pool, EMAIL, agora_ms).await;
        assert!(!lim_ativa.contains("deepseek"), "{lim_ativa:?}");
    }

    #[test]
    fn kaggle_tasks_explicitas_lmarena_aa_detalhado_e_novos_gemini() {
        // 1. Tasks explícitas nos boards multi-task do Kaggle
        let arq = boards_kaggle_especialidade("arquitetura");
        assert!(arq
            .iter()
            .any(|b| b.slug == "kaggle/yc-bench" && b.task == Some("Mean Final Funds")));
        assert!(arq
            .iter()
            .any(|b| b.slug == "open-benchmarks/scicode" && b.task == Some("SciCode Main Standard")));
        let ger = boards_kaggle_especialidade("geral");
        assert!(ger
            .iter()
            .any(|b| b.slug == "kaggle/game-arena" && b.task == Some("Score")));

        // 2. Novos modelos Gemini mapeados
        assert_eq!(
            mapear_nome_kaggle("gemini-helium", "Gemini Helium", "xhigh"),
            Some(("antigravity", "gemini-helium", "xhigh"))
        );
        assert_eq!(
            mapear_nome_aa("Orchestrator (Neon)"),
            Some(("antigravity", "gemini-pro-orchestrator-neon", "xhigh"))
        );

        // 3. Parser LMArena com index_score e rating
        let lm_payload = serde_json::json!({
            "rows": [
                {"row": {"model_name": "Claude Fable 5.2 (Max)", "index_score": 1449.0}},
                {"row": {"model_name": "Gemini 4 Neon", "index_score": 1420.0}},
                {"row": {"model_name": "Modelo Desconhecido", "index_score": 1500.0}}
            ]
        });
        let (n_lm, mapa_lm) = parsear_lmarena_leaderboard(&lm_payload, EscalaKaggle::Elo);
        assert_eq!(n_lm, 3);
        let fable = mapa_lm
            .get(&("claude".to_owned(), "fable".to_owned()))
            .expect("fable mapeado");
        let neon = mapa_lm
            .get(&("antigravity".to_owned(), "gemini-4-neon".to_owned()))
            .expect("neon mapeado");
        assert!(fable.nota_normalizada > neon.nota_normalizada);
        assert_eq!(fable.elo_bruto, Some(1449.0));

        // 4. Artificial Analysis v2 detalhado por especialidade
        let aa_payload = serde_json::json!({
            "data": [{
                "name": "Gemini 4 Neon (Xhigh)",
                "evaluations": {
                    "artificial_analysis_intelligence_index": 60.0,
                    "artificial_analysis_coding_index": 74.0,
                    "artificial_analysis_math_index": 68.0,
                    "terminalbench_hard": 70.0
                },
                "median_output_tokens_per_second": 120.0,
                "pricing": {"price_1m_input_tokens": 3.0, "price_1m_output_tokens": 15.0}
            }]
        });
        let (n_aa, det) = parsear_artificial_analysis_detalhado(&aa_payload);
        assert_eq!(n_aa, 1);
        assert_eq!(det.len(), 1);
        assert!(score_aa_para_especialidade("backend_sql", &det[0]) > 65.0);
        assert!(score_aa_para_especialidade("triagem", &det[0]) > 62.0);
        assert_eq!(score_aa_para_especialidade("geral", &det[0]), 60.0);
    }

    #[tokio::test]
    async fn sincronizar_benchmarks_completo_combina_lmarena_e_telemetria_interna_30d() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_798_460_000_000i64;
        garantir_benchmarks(&pool, agora_ms).await.unwrap();

        // Cria funcionário na especialidade arquitetura + 6 conversas concluídas (Gemini 4 Neon) e 6 falhas (Claude Fable)
        sqlx::query(
            "INSERT INTO funcionarios (id, slug, nome, especialidade, modo_modelo, harness, modelo, esforco, ativo, criado_em, atualizado_em) \
             VALUES (901, 'arch-test', 'Arch Test', 'arquitetura', 'benchmark', 'claude', 'fable', 'max', 1, ?1, ?1)",
        )
        .bind(agora_ms)
        .execute(&pool)
        .await
        .unwrap();

        for i in 0..6 {
            sqlx::query(
                "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, funcionario_id, modelo_atual, criado_em, atualizado_em) \
                 VALUES (?1, 'antigravity', ?2, 'ok', 'trabalho', 'concluida', 'concluida', 901, 'gemini-4-neon', ?3, ?3)",
            )
            .bind(EMAIL)
            .bind(format!("s-neon-{i}"))
            .bind(agora_ms - 1_000)
            .execute(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, funcionario_id, modelo_atual, limite, criado_em, atualizado_em) \
                 VALUES (?1, 'claude', ?2, 'fail', 'trabalho', 'parou', 'ativa', 901, 'claude-fable-5-2', 'limitado', ?3, ?3)",
            )
            .bind(EMAIL)
            .bind(format!("s-fable-{i}"))
            .bind(agora_ms - 1_000)
            .execute(&pool)
            .await
            .unwrap();
        }

        let tel = calcular_telemetria_interna_30d(&pool, agora_ms).await;
        let t_neon = tel
            .get(&(
                "arquitetura".to_owned(),
                "antigravity".to_owned(),
                "gemini-4-neon".to_owned(),
            ))
            .expect("telemetria neon >= 5");
        let t_fable = tel
            .get(&(
                "arquitetura".to_owned(),
                "claude".to_owned(),
                "fable".to_owned(),
            ))
            .expect("telemetria fable >= 5");
        assert!(t_neon.nota > 90.0, "neon nota={}", t_neon.nota);
        assert!(t_fable.nota < 40.0, "fable nota={}", t_fable.nota);

        let mut lm = HashMap::new();
        lm.insert(
            "agent_capability".to_owned(),
            serde_json::json!({
                "rows": [
                    {"row": {"model_name": "Gemini 4 Neon", "index_score": 1460.0}},
                    {"row": {"model_name": "Claude Fable 5.2 (Max)", "index_score": 1455.0}}
                ]
            }),
        );
        let res = sincronizar_benchmarks_completo(
            &pool,
            &HashMap::new(),
            &lm,
            0,
            &[],
            agora_ms,
        )
        .await
        .unwrap();
        assert_eq!(res.lmarena_boards_com_sucesso, 1);
        assert!(res.modelos_telemetria_interna >= 2);
        let bms = listar_benchmarks(&pool, agora_ms).await.unwrap();
        let arq = bms.iter().find(|b| b.especialidade == "arquitetura").unwrap();
        assert!(arq.fonte.contains("lmarena"), "fonte={}", arq.fonte);
        assert!(arq.fonte.contains("interno"), "fonte={}", arq.fonte);
        let r_neon = arq
            .ranking
            .iter()
            .find(|r| r.modelo == "gemini-4-neon")
            .unwrap();
        assert!(r_neon.motivo.contains("interno 30d"), "motivo={}", r_neon.motivo);
    }

    #[tokio::test]
    async fn modelos_ausentes_das_contas_pula_gemini_helium_ausente_em_opcoes_json() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        inserir_conta(&pool, "ct_ag_teste_1", "antigravity", HASH_A).await;
        inserir_conta(&pool, "ct_ag_teste_2", "antigravity", HASH_B).await;
        inserir_conta(&pool, "ct_cl_teste_1", "claude", HASH_A).await;

        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES ('no-vps', ?1, 'ana', 1000, 'linux', 'chave-vps', 1700000000)",
        )
        .bind(PESSOA)
        .execute(&pool)
        .await
        .unwrap();

        let opcoes_ag_1 = serde_json::json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "valores": [
                    {"valor": "gemini-4-neon"},
                    {"valor": "gemini-4-hydrogen"}
                ]
            }]
        })
        .to_string();
        let opcoes_ag_2 = serde_json::json!({
            "config": [{
                "id": "model",
                "category": "model",
                "options": [
                    {"value": "gemini-4-hydrogen"}
                ]
            }]
        })
        .to_string();

        for (cid, op) in [
            ("ct_ag_teste_1", opcoes_ag_1.as_str()),
            ("ct_ag_teste_2", opcoes_ag_2.as_str()),
            ("ct_cl_teste_1", "{}"),
        ] {
            sqlx::query(
                "INSERT INTO agentes_contas_perfis \
                 (conta_id, no_id, perfil_nome, origem, estado_local, opcoes_json, conduzido_por, criado_em, atualizado_em) \
                 VALUES (?1, 'no-vps', ?1, 'importado_pasta', 'pronto', ?2, ?3, 1700000000, 1700000000)",
            )
            .bind(cid)
            .bind(op)
            .bind(PESSOA)
            .execute(&pool)
            .await
            .unwrap();
        }

        let func = FuncionarioModeloRef {
            papel: "especialista".to_owned(),
            especialidade: "arquitetura".to_owned(),
            modo_modelo: "benchmark".to_owned(),
            harness: "antigravity".to_owned(),
            modelo: "gemini-helium".to_owned(),
            esforco: "xhigh".to_owned(),
            conta: String::new(),
            fallback_harness: "claude".to_owned(),
            fallback_modelo: "opus".to_owned(),
        };
        let mut rankings: HashMap<String, Vec<EntradaRanking>> = HashMap::new();
        rankings.insert(
            "arquitetura".to_owned(),
            vec![
                EntradaRanking {
                    harness: "antigravity".to_owned(),
                    modelo: "gemini-helium".to_owned(),
                    esforco: "xhigh".to_owned(),
                    esforco_economico: None,
                    nome: "Gemini Helium".to_owned(),
                    score: 99.0,
                    elo: None,
                    preco_in: None,
                    preco_out: None,
                    motivo: "topo".to_owned(),
                    fixado: None,
                },
                EntradaRanking {
                    harness: "antigravity".to_owned(),
                    modelo: "gemini-4-neon".to_owned(),
                    esforco: "xhigh".to_owned(),
                    esforco_economico: None,
                    nome: "Gemini 4 Neon".to_owned(),
                    score: 95.0,
                    elo: None,
                    preco_in: None,
                    preco_out: None,
                    motivo: "segundo".to_owned(),
                    fixado: None,
                },
                EntradaRanking {
                    harness: "claude".to_owned(),
                    modelo: "opus".to_owned(),
                    esforco: "max".to_owned(),
                    esforco_economico: None,
                    nome: "Claude Opus".to_owned(),
                    score: 90.0,
                    elo: None,
                    preco_in: None,
                    preco_out: None,
                    motivo: "terceiro".to_owned(),
                    fixado: None,
                },
            ],
        );

        let ausentes = modelos_ausentes_das_contas(&pool, EMAIL, &func, &rankings).await;
        assert!(ausentes.contains("antigravity:gemini-helium"));
        assert!(!ausentes.contains("antigravity:gemini-4-neon"));
        assert!(
            !ausentes.contains("claude:opus"),
            "conta sem lista medida ('{{}}') não pode gerar falso positivo"
        );

        let res = resolver_modelo(
            &func,
            &rankings,
            &OpcoesResolverModelo {
                limitados: Some(&ausentes),
                perfil: PerfilBenchmark::Desempenho,
                ..OpcoesResolverModelo::default()
            },
        );
        assert_eq!(res.harness, "antigravity");
        assert_eq!(res.modelo, "gemini-4-neon");
    }

    #[tokio::test]
    async fn modelos_ausentes_das_contas_sem_falso_positivo_quando_outra_conta_sem_medicao() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        inserir_conta(&pool, "ct_ag_medida", "antigravity", HASH_A).await;
        inserir_conta(&pool, "ct_ag_sem_med", "antigravity", HASH_B).await;

        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES ('no-vps', ?1, 'ana', 1000, 'linux', 'chave-vps', 1700000000)",
        )
        .bind(PESSOA)
        .execute(&pool)
        .await
        .unwrap();

        let opcoes_medida = serde_json::json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "valores": [{"valor": "gemini-4-neon"}]
            }]
        })
        .to_string();

        for (cid, op) in [("ct_ag_medida", opcoes_medida.as_str()), ("ct_ag_sem_med", "{}")] {
            sqlx::query(
                "INSERT INTO agentes_contas_perfis \
                 (conta_id, no_id, perfil_nome, origem, estado_local, opcoes_json, conduzido_por, criado_em, atualizado_em) \
                 VALUES (?1, 'no-vps', ?1, 'importado_pasta', 'pronto', ?2, ?3, 1700000000, 1700000000)",
            )
            .bind(cid)
            .bind(op)
            .bind(PESSOA)
            .execute(&pool)
            .await
            .unwrap();
        }

        let func = FuncionarioModeloRef {
            papel: "especialista".to_owned(),
            especialidade: "arquitetura".to_owned(),
            modo_modelo: "benchmark".to_owned(),
            harness: "antigravity".to_owned(),
            modelo: "gemini-helium".to_owned(),
            esforco: "xhigh".to_owned(),
            conta: String::new(),
            fallback_harness: String::new(),
            fallback_modelo: String::new(),
        };
        let mut rankings: HashMap<String, Vec<EntradaRanking>> = HashMap::new();
        rankings.insert(
            "arquitetura".to_owned(),
            vec![EntradaRanking {
                harness: "antigravity".to_owned(),
                modelo: "gemini-helium".to_owned(),
                esforco: "xhigh".to_owned(),
                esforco_economico: None,
                nome: "Gemini Helium".to_owned(),
                score: 99.0,
                elo: None,
                preco_in: None,
                preco_out: None,
                motivo: "topo".to_owned(),
                fixado: None,
            }],
        );

        let ausentes = modelos_ausentes_das_contas(&pool, EMAIL, &func, &rankings).await;
        assert!(
            ausentes.is_empty(),
            "com conta ativa sem medição de modelos, não pode excluir gemini-helium"
        );
    }

    #[tokio::test]
    async fn frontend_ui_multi_arena_nao_rebaixa_neon_abaixo_de_helium_por_elo_bruto() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_798_780_000_000i64;
        garantir_benchmarks(&pool, agora_ms).await.unwrap();

        let mut kaggle = HashMap::new();
        kaggle.insert(
            "kaggle/landing-page-arena".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "gpt-6.1-sol",
                        "modelVersionName": "GPT-6.1 Sol",
                        "modelVersionConfigName": "GPT-6.1 Sol Max",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1683.8 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "Gemini 4 Neon High Reasoning",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1473.0 } } }]
                    }
                ]
            }),
        );
        kaggle.insert(
            "kaggle/svg-arena".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "gpt-6.1-sol",
                        "modelVersionName": "GPT-6.1 Sol",
                        "modelVersionConfigName": "GPT-6.1 Sol Max",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1714.5 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "Gemini 4 Neon High Reasoning",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1686.3 } } }]
                    }
                ]
            }),
        );
        kaggle.insert(
            "google/facts-multimodal".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.6505 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-helium",
                        "modelVersionName": "Gemini Helium",
                        "modelVersionConfigName": "",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.5932 } } }]
                    }
                ]
            }),
        );

        let mut lm = HashMap::new();
        lm.insert(
            "webdev".to_owned(),
            serde_json::json!({
                "rows": [
                    {"row": {"model_name": "Claude Opus 5.6 (Max)", "rating": 1914.0}},
                    {"row": {"model_name": "Gemini 4 Neon (xHigh)", "rating": 1759.9}},
                    {"row": {"model_name": "Gemini Helium (xHigh)", "rating": 1754.4}}
                ]
            }),
        );

        sincronizar_benchmarks_completo(&pool, &kaggle, &lm, 0, &[], agora_ms)
            .await
            .unwrap();

        let mapa = mapa_benchmarks(&pool, agora_ms).await.unwrap();
        let front = mapa.get("frontend_ui").expect("frontend_ui");
        let idx_neon = front
            .iter()
            .position(|e| e.harness == "antigravity" && e.modelo == "gemini-4-neon")
            .expect("neon em frontend_ui");
        let idx_helium = front
            .iter()
            .position(|e| e.harness == "antigravity" && e.modelo == "gemini-helium")
            .expect("helium em frontend_ui");
        assert!(
            idx_neon < idx_helium,
            "Neon deve ficar à frente de Helium em frontend_ui: neon=#{idx_neon} ({:?}) vs helium=#{idx_helium} ({:?})",
            front[idx_neon],
            front[idx_helium]
        );
        assert!(
            front[idx_neon].score > front[idx_helium].score,
            "score Neon ({}) deve superar Helium ({})",
            front[idx_neon].score,
            front[idx_helium].score
        );

        // Com Claude limitado e Codex sem conta, @front-ui nasce em gemini-4-neon (não gemini-helium).
        let func = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "frontend_ui".into(),
            papel: "especialista".into(),
            harness: "claude".into(),
            modelo: "fable".into(),
            esforco: "high".into(),
            conta: String::new(),
            fallback_harness: "claude".into(),
            fallback_modelo: "opus".into(),
        };
        let lim: HashSet<String> = ["claude".to_owned(), "codex".to_owned()].into();
        let res = resolver_modelo(
            &func,
            &mapa,
            &OpcoesResolverModelo {
                limitados: Some(&lim),
                perfil: PerfilBenchmark::Desempenho,
                ..OpcoesResolverModelo::default()
            },
        );
        assert_eq!(res.harness, "antigravity");
        assert_eq!(res.modelo, "gemini-4-neon");
    }

    #[tokio::test]
    async fn copy_conteudo_nao_sofre_paradoxo_de_simpson_por_arena_ausente_do_helium() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let agora_ms = 1_798_780_000_000i64;
        garantir_benchmarks(&pool, agora_ms).await.unwrap();

        let mut kaggle = HashMap::new();
        kaggle.insert(
            "jobbench/jobbench-v1".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "Gemini 4 Neon Xhigh Reasoning",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.7219 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-helium",
                        "modelVersionName": "Gemini Helium",
                        "modelVersionConfigName": "Gemini Helium Xhigh Reasoning",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.6299 } } }]
                    }
                ]
            }),
        );
        kaggle.insert(
            "kaggle/eli5-arena".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "gpt-6.1-sol",
                        "modelVersionName": "GPT-6.1 Sol",
                        "modelVersionConfigName": "GPT-6.1 Sol Max",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1656.7 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "Gemini 4 Neon High Reasoning",
                        "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1440.9 } } }]
                    }
                ]
            }),
        );
        kaggle.insert(
            "google/facts-parametric".to_owned(),
            serde_json::json!({
                "rows": [
                    {
                        "modelVersionSlug": "claude-opus-5-6",
                        "modelVersionName": "Claude Opus 5.6",
                        "modelVersionConfigName": "Max",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.8576 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-4-neon",
                        "modelVersionName": "Gemini 4 Neon",
                        "modelVersionConfigName": "",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.8115 } } }]
                    },
                    {
                        "modelVersionSlug": "gemini-helium",
                        "modelVersionName": "Gemini Helium",
                        "modelVersionConfigName": "",
                        "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.7875 } } }]
                    }
                ]
            }),
        );

        let mut lm = HashMap::new();
        lm.insert(
            "text_style_control".to_owned(),
            serde_json::json!({
                "rows": [
                    {"row": {"model_name": "Gemini 4 Neon (xHigh)", "rating": 1518.5}},
                    {"row": {"model_name": "Gemini Helium (xHigh)", "rating": 1496.2}}
                ]
            }),
        );
        lm.insert(
            "text_factuality".to_owned(),
            serde_json::json!({
                "rows": [
                    {"row": {"model_name": "Gemini 4 Neon (xHigh)", "rating": 1508.7}},
                    {"row": {"model_name": "Gemini Helium (xHigh)", "rating": 1499.8}}
                ]
            }),
        );

        sincronizar_benchmarks_completo(&pool, &kaggle, &lm, 0, &[], agora_ms)
            .await
            .unwrap();

        let mapa = mapa_benchmarks(&pool, agora_ms).await.unwrap();
        let copy = mapa.get("copy_conteudo").expect("copy_conteudo");
        let neon = copy
            .iter()
            .find(|e| e.harness == "antigravity" && e.modelo == "gemini-4-neon")
            .expect("neon em copy_conteudo");
        let helium = copy
            .iter()
            .find(|e| e.harness == "antigravity" && e.modelo == "gemini-helium")
            .expect("helium em copy_conteudo");
        assert!(
            neon.score >= helium.score + 2.0,
            "Neon ({}) deve vencer Helium ({}) com folga em copy_conteudo após correção de Simpson + AA",
            neon.score,
            helium.score
        );
        assert_eq!(helium.preco_in, Some(1.5));
        assert_eq!(helium.preco_out, Some(7.5));

        let func = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "copy_conteudo".into(),
            papel: "especialista".into(),
            harness: "claude".into(),
            modelo: "sonnet".into(),
            esforco: "medium".into(),
            conta: String::new(),
            fallback_harness: "antigravity".into(),
            fallback_modelo: "gemini-4-hydrogen".into(),
        };
        let lim: HashSet<String> = ["claude".to_owned(), "codex".to_owned()].into();
        let res = resolver_modelo(
            &func,
            &mapa,
            &OpcoesResolverModelo {
                limitados: Some(&lim),
                perfil: PerfilBenchmark::Desempenho,
                ..OpcoesResolverModelo::default()
            },
        );
        assert_eq!(res.harness, "antigravity");
        assert_eq!(res.modelo, "gemini-4-neon");
    }

    #[tokio::test]
    async fn migracao_calibracao_helium_elo_reordena_banco_legado_e_e_idempotente() {
        let (_tmp, pool) = abrir_pool_com_pessoa().await;
        let t0 = 1_798_780_000_000i64;

        // Banco vazio: no-op e não grava chave em empresa_config
        let vazio = garantir_migracao_calibracao_helium_elo(&pool, t0)
            .await
            .unwrap();
        assert!(!vazio.mudou);
        assert_eq!(vazio.benchmarks, 0);

        // Semeia estado corrompido idêntico à produção (31/12/2026)
        let front_corrompido = serde_json::json!([
            {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.6","score":70.9,"elo":1914.0,"precoIn":4.0,"precoOut":20.0,"motivo":"LMArena WebDev"},
            {"harness":"codex","modelo":"gpt-6.2-sol","esforco":"xhigh","esforcoEconomico":"medium","nome":"GPT-6.2 Sol (Codex)","score":50.9,"elo":1756.0,"precoIn":2.0,"precoOut":10.0,"motivo":"WebDev"},
            {"harness":"antigravity","modelo":"gemini-helium","esforco":"xhigh","esforcoEconomico":"medium","nome":"Gemini Helium","score":56.9,"elo":1754.0,"precoIn":3.0,"precoOut":15.0,"motivo":"WebDev"},
            {"harness":"codex","modelo":"gpt-6.3-astra","esforco":"persistent","esforcoEconomico":"medium","nome":"GPT-6.3 Astra (Codex)","score":72.5,"elo":1738.0,"precoIn":8.0,"precoOut":40.0,"motivo":"WebDev + Vision"},
            {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"high","esforcoEconomico":"medium","nome":"Gemini 4 Neon","score":57.6,"elo":1641.0,"precoIn":3.0,"precoOut":15.0,"motivo":"Landing + SVG + WebDev"}
        ])
        .to_string();
        let copy_corrompido = serde_json::json!([
            {"harness":"antigravity","modelo":"gemini-helium","esforco":"xhigh","esforcoEconomico":"medium","nome":"Gemini Helium","score":65.3,"elo":1497.0,"precoIn":3.0,"precoOut":15.0,"motivo":"4 placares + AA"},
            {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.6","score":64.5,"elo":1489.0,"precoIn":4.0,"precoOut":20.0,"motivo":"2 placares + AA"},
            {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"high","esforcoEconomico":"medium","nome":"Gemini 4 Neon","score":63.8,"elo":1488.0,"precoIn":3.0,"precoOut":15.0,"motivo":"5 placares + AA"}
        ])
        .to_string();
        let pesquisa_corrompido = serde_json::json!([
            {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"medium","nome":"Gemini 4 Neon","score":63.4,"elo":1716.0,"precoIn":3.0,"precoOut":15.0,"motivo":"QualsBench"},
            {"harness":"antigravity","modelo":"gemini-4-hydrogen","esforco":"high","esforcoEconomico":"medium","nome":"Gemini 4 Hydrogen","score":52.8,"elo":1611.0,"precoIn":1.5,"precoOut":7.5,"motivo":"QualsBench"},
            {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.6","score":65.3,"elo":1463.0,"precoIn":4.0,"precoOut":20.0,"motivo":"Artificial Analysis v5.1: 64.8 em Max (aguardando placares Kaggle 5.6) + interno 30d (98.2%, 11 convs): score 65.3 + interno 30d (98.2%, 11 convs): score 65.3."}
        ])
        .to_string();
        let arq_fixado = serde_json::json!([
            {"harness":"claude","modelo":"sonnet","esforco":"max","esforcoEconomico":"high","nome":"Claude Sonnet 5.6","score":62.7,"precoIn":2.0,"precoOut":10.0,"fixado":true,"motivo":"Fixado"},
            {"harness":"claude","modelo":"fable","esforco":"max","esforcoEconomico":"high","nome":"Claude Fable 5.2","score":73.1,"precoIn":8.0,"precoOut":40.0,"motivo":"Fable"}
        ])
        .to_string();
        // Caso da revisão: especialidade Kaggle recente (1h atrás) sem Helium 3.0/15.0 nem
        // motivo duplicado não deve manter MAX(atualizado_em) recente e travar resync pós-boot.
        let triagem_recente = serde_json::json!([
            {"harness":"antigravity","modelo":"gemini-helium","esforco":"medium","esforcoEconomico":"low","nome":"Gemini Helium","score":55.0,"precoIn":1.5,"precoOut":7.5,"motivo":"LMArena Text Arena: score 55."}
        ])
        .to_string();
        let geral_antigo = serde_json::json!([
            {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.6","score":64.8,"precoIn":4.0,"precoOut":20.0,"motivo":"LMArena"}
        ])
        .to_string();
        let prop_helium = serde_json::json!({
            "especialidade": "copy_conteudo",
            "atual": {"harness":"claude","modelo":"opus","esforco":"max","nome":"Claude Opus 5.6","score":64.5,"motivo":""},
            "sugerido": {"harness":"antigravity","modelo":"gemini-helium","esforco":"xhigh","nome":"Gemini Helium","score":65.3,"motivo":""},
            "fonte": "kaggle+lmarena+interno",
            "motivo": "Helium passou Opus",
            "em": t0 - 1_000
        })
        .to_string();

        let ts_geral_antigo = t0 - 2 * INTERVALO_RESYNC_KAGGLE_MS;
        for (esp, fonte, rk, prop, upd) in [
            ("frontend_ui", "kaggle+lmarena+interno", &front_corrompido, "", t0),
            (
                "copy_conteudo",
                "kaggle+lmarena+interno",
                &copy_corrompido,
                prop_helium.as_str(),
                t0,
            ),
            ("pesquisa", "kaggle+lmarena+interno", &pesquisa_corrompido, "", t0),
            ("arquitetura", "manual+kaggle+lmarena", &arq_fixado, "", t0),
            (
                "triagem",
                "kaggle+lmarena+interno",
                &triagem_recente,
                "",
                t0 - 3_600_000,
            ),
            (
                "geral",
                "kaggle+lmarena",
                &geral_antigo,
                "",
                ts_geral_antigo,
            ),
        ] {
            sqlx::query(
                "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(esp)
            .bind(fonte)
            .bind(rk)
            .bind(prop)
            .bind(upd)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Concorrência WAL: 8 chamadas simultâneas, exatamente 1 aplica
        let mut handles = Vec::with_capacity(8);
        for i in 0..8i64 {
            let p = pool.clone();
            handles.push(tokio::spawn(async move {
                garantir_migracao_calibracao_helium_elo(&p, t0 + 100 + i).await
            }));
        }
        let mut mudaram = 0usize;
        for h in handles {
            let r = h.await.unwrap().unwrap();
            if r.mudou {
                // frontend_ui, copy_conteudo, pesquisa (alterados) + arquitetura, triagem (recuo de sync);
                // geral já tinha atualizado_em < teto_resync e não precisou de UPDATE.
                assert_eq!(r.benchmarks, 5);
                mudaram += 1;
            }
        }
        assert_eq!(mudaram, 1);

        let ultimo_kaggle = ultimo_sync_benchmarks_kaggle_ms(&pool)
            .await
            .unwrap()
            .expect("deve haver timestamp Kaggle");
        assert!(
            ultimo_kaggle <= t0 + 200 - INTERVALO_RESYNC_KAGGLE_MS,
            "MAX(atualizado_em) Kaggle deve ficar recuado >= 6h para disparar resync imediato no boot: {ultimo_kaggle}"
        );
        let geral_upd_direto: i64 = sqlx::query_scalar(
            "SELECT atualizado_em FROM benchmarks WHERE especialidade = 'geral'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            geral_upd_direto, ts_geral_antigo,
            "linha Kaggle já antiga não deve ser adiantada"
        );

        let (tri_rk_direto, tri_upd_direto): (String, i64) = sqlx::query_as(
            "SELECT ranking, atualizado_em FROM benchmarks WHERE especialidade = 'triagem'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            tri_rk_direto, triagem_recente,
            "triagem sem Helium legado não deve ter ranking reescrito"
        );
        assert!(
            tri_upd_direto <= t0 + 200 - INTERVALO_RESYNC_KAGGLE_MS,
            "triagem recente deve ter atualizado_em recuado >= 6h: {tri_upd_direto}"
        );

        let pesq_rk_direto: String = sqlx::query_scalar(
            "SELECT ranking FROM benchmarks WHERE especialidade = 'pesquisa'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let pesq_direto: Vec<EntradaRanking> = serde_json::from_str(&pesq_rk_direto).unwrap();
        assert_eq!(pesq_direto[0].modelo, "opus");
        assert_eq!(
            pesq_direto[0].motivo,
            "Artificial Analysis v5.1: 64.8 em Max (aguardando placares Kaggle 5.6) + interno 30d (98.2%, 11 convs): score 65.3."
        );

        let linhas = listar_benchmarks(&pool, t0 + 500).await.unwrap();

        // frontend_ui: GPT-6.3 Astra (72.5) > Opus (70.9) > Neon (57.6) > Helium (53.4) > GPT-6.2 Sol (50.9)
        let front = linhas.iter().find(|b| b.especialidade == "frontend_ui").unwrap();
        assert_eq!(front.ranking[0].modelo, "gpt-6.3-astra");
        let idx_f_neon = front.ranking.iter().position(|x| x.modelo == "gemini-4-neon").unwrap();
        let idx_f_hel = front.ranking.iter().position(|x| x.modelo == "gemini-helium").unwrap();
        assert!(idx_f_neon < idx_f_hel);
        assert_eq!(front.ranking[idx_f_hel].score, 53.4);
        assert_eq!(front.ranking[idx_f_hel].preco_in, Some(1.5));
        assert_eq!(front.ranking[idx_f_hel].preco_out, Some(7.5));
        assert!(front.atualizado_em <= t0 + 500 - INTERVALO_RESYNC_KAGGLE_MS);

        // copy_conteudo: Opus (64.5) > Neon (63.8) > Helium (61.8); proposta obsoleta do Helium limpa
        let copy = linhas.iter().find(|b| b.especialidade == "copy_conteudo").unwrap();
        assert_eq!(copy.ranking[0].modelo, "opus");
        assert_eq!(copy.ranking[1].modelo, "gemini-4-neon");
        assert_eq!(copy.ranking[2].modelo, "gemini-helium");
        assert_eq!(copy.ranking[2].score, 61.8);
        assert!(copy.proposta.is_none());

        // pesquisa: Opus (65.3) > Neon (63.4) > Hydrogen (52.8)
        let pesq = linhas.iter().find(|b| b.especialidade == "pesquisa").unwrap();
        assert_eq!(pesq.ranking[0].modelo, "opus");
        assert_eq!(pesq.ranking[1].modelo, "gemini-4-neon");
        assert_eq!(pesq.ranking[2].modelo, "gemini-4-hydrogen");

        // arquitetura: mantém fixado manual intocado, com atualizado_em recuado para resync
        let arq = linhas.iter().find(|b| b.especialidade == "arquitetura").unwrap();
        assert_eq!(arq.ranking[0].modelo, "sonnet");
        assert_eq!(arq.ranking[0].fixado, Some(true));
        assert!(arq.atualizado_em <= t0 + 500 - INTERVALO_RESYNC_KAGGLE_MS);

        // triagem: Helium preservado em 55.0 e atualizado_em recuado para não travar resync
        let tri = linhas.iter().find(|b| b.especialidade == "triagem").unwrap();
        let hel_tri = tri
            .ranking
            .iter()
            .find(|x| x.harness == "antigravity" && x.modelo == "gemini-helium")
            .unwrap();
        assert_eq!(hel_tri.score, 55.0);
        assert!(tri.atualizado_em <= t0 + 500 - INTERVALO_RESYNC_KAGGLE_MS);

        // 2ª chamada é no-op
        let seg = garantir_migracao_calibracao_helium_elo(&pool, t0 + 900)
            .await
            .unwrap();
        assert!(!seg.mudou);
        assert_eq!(seg.benchmarks, 0);
    }

    #[test]
    fn revisao_cross_benchmark_padrao_legado_livre_escolhe_topo_ranking_e_nao_hydrogen() {
        // Reproduz #106837: @rev-codigo em modo benchmark com padrão legado antigravity/gemini-4-hydrogen
        // (livre), autor em antigravity/gemini-4-neon, Claude limitado e Codex sem conta.
        let rev = FuncionarioModeloRef {
            modo_modelo: "benchmark".into(),
            especialidade: "revisao_cross".into(),
            papel: "revisor".into(),
            harness: "antigravity".into(),
            modelo: "gemini-4-hydrogen".into(),
            esforco: "xhigh".into(),
            conta: String::new(),
            fallback_harness: "claude".into(),
            fallback_modelo: "opus".into(),
        };
        let mut rankings = HashMap::new();
        rankings.insert(
            "revisao_cross".to_owned(),
            vec![
                er("claude", "opus", "max", "medium", "Claude Opus 5.6", 65.2, None, Some(4.0), Some(20.0), "Opus"),
                er("codex", "gpt-6.3-astra", "persistent", "medium", "GPT-6.3 Astra (Codex)", 63.2, None, Some(8.0), Some(40.0), "Astra"),
                er("antigravity", "gemini-4-neon", "high", "medium", "Gemini 4 Neon", 62.8, None, Some(3.0), Some(15.0), "Neon"),
                er("claude", "sonnet", "max", "medium", "Claude Sonnet 5.6", 57.5, None, Some(2.0), Some(10.0), "Sonnet"),
                er("antigravity", "gemini-helium", "xhigh", "medium", "Gemini Helium", 56.4, None, Some(1.5), Some(7.5), "Helium"),
                er("antigravity", "gemini-4-hydrogen", "high", "medium", "Gemini 4 Hydrogen", 53.8, None, Some(1.5), Some(7.5), "Hydrogen"),
            ],
        );
        let lim_outras: HashSet<String> = ["claude".to_string(), "codex".to_string()].into();

        // Deve escolher o topo livre do ranking (gemini-4-neon), nunca o campo legado gemini-4-hydrogen.
        let r_neon = resolver_modelo(
            &rev,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("antigravity"),
                autor_modelo: Some("gemini-4-neon"),
                limitados: Some(&lim_outras),
                ..Default::default()
            },
        );
        assert_eq!(r_neon.harness, "antigravity");
        assert_eq!(r_neon.modelo, "gemini-4-neon");
        assert_eq!(r_neon.origem, "fallback");
        assert!(r_neon.motivo.contains("não cross-model"));

        // Se gemini-4-neon também estiver limitado, deve degradar para gemini-helium (nunca hydrogen).
        let mut lim_com_neon = lim_outras.clone();
        lim_com_neon.insert("antigravity:gemini-4-neon".to_string());
        let r_helium = resolver_modelo(
            &rev,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("antigravity"),
                autor_modelo: Some("gemini-4-neon"),
                limitados: Some(&lim_com_neon),
                ..Default::default()
            },
        );
        assert_eq!(r_helium.harness, "antigravity");
        assert_eq!(r_helium.modelo, "gemini-helium");
        assert_eq!(r_helium.origem, "fallback");
        assert!(r_helium.motivo.contains("não cross-model"));

        // Em modo fixo com modelo livre, preserva a escolha fixa do usuário quando não há outra família livre.
        let mut rev_fixo = rev;
        rev_fixo.modo_modelo = "fixo".into();
        rev_fixo.modelo = "gemini-helium".into();
        let r_fixo = resolver_modelo(
            &rev_fixo,
            &rankings,
            &OpcoesResolverModelo {
                autor_harness: Some("antigravity"),
                autor_modelo: Some("gemini-4-neon"),
                limitados: Some(&lim_outras),
                ..Default::default()
            },
        );
        assert_eq!(r_fixo.harness, "antigravity");
        assert_eq!(r_fixo.modelo, "gemini-helium");
        assert_eq!(r_fixo.origem, "fixo");
    }

    #[tokio::test]
    async fn migracao_funcionarios_hydrogen_para_helium_idempotente_e_concorrente() {
        let dir = tempfile::tempdir().unwrap();
        let caminho = dir.path().join("mig-func-helium.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&caminho)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE empresa_config (chave TEXT PRIMARY KEY, valor TEXT NOT NULL, atualizado_em INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE funcionarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT NOT NULL UNIQUE,
                modo_modelo TEXT NOT NULL,
                harness TEXT NOT NULL,
                modelo TEXT NOT NULL,
                esforco TEXT NOT NULL,
                fallback_harness TEXT NOT NULL,
                fallback_modelo TEXT NOT NULL,
                atualizado_em INTEGER NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .unwrap();

        let t0 = 1_798_909_000_000i64;
        // Banco vazio não grava chave nem marca concluído
        let vazio = garantir_migracao_funcionarios_helium(&pool, t0)
            .await
            .unwrap();
        assert!(!vazio.mudou);
        assert_eq!(vazio.funcionarios, 0);

        for (slug, modo, h, m, esf, fh, fm) in [
            ("rev-codigo", "benchmark", "antigravity", "gemini-4-hydrogen", "xhigh", "claude", "opus"),
            ("curador-wiki", "fixo", "antigravity", "gemini-4-hydrogen", "medium", "claude", "sonnet"),
            ("chefe", "benchmark", "claude", "opus", "medium", "antigravity", "gemini-4-hydrogen"),
            ("ambos", "benchmark", "antigravity", "gemini-4-hydrogen", "high", "antigravity", "gemini-4-hydrogen"),
            ("release", "fixo", "claude", "sonnet", "medium", "claude", "opus"),
        ] {
            sqlx::query(
                "INSERT INTO funcionarios (slug, modo_modelo, harness, modelo, esforco, fallback_harness, fallback_modelo, atualizado_em) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(slug)
            .bind(modo)
            .bind(h)
            .bind(m)
            .bind(esf)
            .bind(fh)
            .bind(fm)
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();
        }

        let (r1, r2, r3) = tokio::join!(
            garantir_migracao_funcionarios_helium(&pool, t0 + 100),
            garantir_migracao_funcionarios_helium(&pool, t0 + 101),
            garantir_migracao_funcionarios_helium(&pool, t0 + 102),
        );
        let rs = [r1.unwrap(), r2.unwrap(), r3.unwrap()];
        assert_eq!(rs.iter().filter(|r| r.mudou).count(), 1);
        assert_eq!(
            rs.iter().find(|r| r.mudou).unwrap().funcionarios,
            4
        );

        let ler = |slug: &'static str| {
            let p = pool.clone();
            async move {
                sqlx::query_as::<_, (String, String, String, String, String)>(
                    "SELECT modo_modelo, modelo, esforco, fallback_harness, fallback_modelo FROM funcionarios WHERE slug = ?",
                )
                .bind(slug)
                .fetch_one(&p)
                .await
                .unwrap()
            }
        };
        assert_eq!(
            ler("rev-codigo").await,
            ("benchmark".into(), "gemini-helium".into(), "xhigh".into(), "claude".into(), "opus".into())
        );
        assert_eq!(
            ler("curador-wiki").await,
            ("fixo".into(), "gemini-helium".into(), "medium".into(), "claude".into(), "sonnet".into())
        );
        assert_eq!(
            ler("chefe").await,
            ("benchmark".into(), "opus".into(), "medium".into(), "antigravity".into(), "gemini-helium".into())
        );
        assert_eq!(
            ler("ambos").await,
            ("benchmark".into(), "gemini-helium".into(), "high".into(), "antigravity".into(), "gemini-helium".into())
        );
        assert_eq!(
            ler("release").await,
            ("fixo".into(), "sonnet".into(), "medium".into(), "claude".into(), "opus".into())
        );

        // Alteração manual posterior para hydrogen é preservada (migração roda uma única vez)
        sqlx::query("UPDATE funcionarios SET modelo = 'gemini-4-hydrogen' WHERE slug = 'curador-wiki'")
            .execute(&pool)
            .await
            .unwrap();
        let seg = garantir_migracao_funcionarios_helium(&pool, t0 + 500)
            .await
            .unwrap();
        assert!(!seg.mudou);
        assert_eq!(seg.funcionarios, 0);
        assert_eq!(ler("curador-wiki").await.1, "gemini-4-hydrogen");
    }
}
