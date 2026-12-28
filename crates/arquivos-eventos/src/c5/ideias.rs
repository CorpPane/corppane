#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]
//! Domínio puro e catálogo embarcado (`D6`) de Ideias, Rotinas Prontas e Brainstorming
//! Personalizado (migração oficial `091-ideias-prontas.sql`).
//!
//! Invariantes principais:
//! - `D6`: as 40 ideias de fábrica vivem em `dados/catalogo-fabrica/ideias-prontas.json` (100%
//!   embarcadas em compile-time, zero rede, `fab_ideia_<slug>` imutável).
//! - `A4` / `S-24`: nenhuma operação do domínio envia pedido, cria agendamento nem liga rotina
//!   sozinha. O agente só propõe em `estado = 'disponivel'`.
//! - `M-73`: validação estrita contra controles C0/C1 e Unicode invisível/bidi em todos os campos
//!   textuais; corpo do prompt admite apenas `\n`, `\r` e `\t`.

use std::collections::HashSet;
use std::sync::LazyLock;

use nucleo_fundacao::cron::cron_valido;
use serde::{Deserialize, Serialize};

use crate::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, PapelArea, TipoOperacaoC5, validar_autorizacao_c5,
};
use crate::c5::prompts::{validar_corpo_prompt, validar_slug_prompt, validar_variaveis_prompt};
use crate::c5::{ErroC5, TipoSinalTexto, contem_controle_ou_m73, tipos_sinais_texto};

/// Versão publicada no envelope `GET /api/v1/ideias` (alinhada ao `CONTRATO.md`).
pub const VERSAO_CATALOGO_IDEIAS: &str = "2026.12.27";

/// Prefixo determinístico de ideia de fábrica (imutável, fora do banco).
pub const PREFIXO_ID_IDEIA_FABRICA: &str = "fab_ideia_";
/// Prefixo de ideia persistida (`brainstorming` ou `customizada`).
pub const PREFIXO_ID_IDEIA: &str = "ide_";
/// Prefixo de override de estado de fábrica (`ideias_fabrica_estados`).
pub const PREFIXO_ID_IDEIA_FABRICA_ESTADO: &str = "ife_";
/// Prefixo de rodada de brainstorming (`ideias_rodadas`).
pub const PREFIXO_ID_RODADA_BRAINSTORMING: &str = "brd_";
/// Bytes CSPRNG do sufixo hexadecimal (`32` hex minúsculos).
pub const BYTES_ID_IDEIA: usize = 16;

pub const MAX_TITULO_IDEIA: usize = 140;
pub const MAX_DESCRICAO_IDEIA: usize = 500;
pub const MAX_COMO_FUNCIONA_IDEIA: usize = 600;
pub const MAX_MOTIVO_PERSONALIZACAO: usize = 300;
pub const MAX_FOCO_BRAINSTORMING: usize = 400;
pub const MAX_TITULO_BLOCO_INCLUIDO: usize = 60;
pub const MAX_DESC_BLOCO_INCLUIDO: usize = 280;
pub const MAX_BLOCOS_INCLUIDO: usize = 4;
pub const MAX_REQUISITOS_IDEIA: usize = 12;
pub const MAX_PROPOSTAS_POR_CHAMADA_MCP: usize = 12;
pub const MAX_PROPOSTAS_POR_RODADA: usize = 24;
pub const MAX_IDEIAS_BRAINSTORMING_DISPONIVEIS_ESCOPO: usize = 40;
pub const MAX_RODADAS_BRAINSTORMING_HORA: usize = 5;

const JSON_CATALOGO_FABRICA: &str =
    include_str!("../../../../dados/catalogo-fabrica/ideias-prontas.json");
const MD_ROTEIRO_BRAINSTORMING: &str =
    include_str!("../../../../dados/catalogo-fabrica/brainstorming-roteiro.md");

/// 15 ícones oficiais fechados + `centelha` como fallback.
pub const ICONES_IDEIA: [&str; 16] = [
    "alvo",
    "caixa-entrada",
    "calendario",
    "cifrao",
    "doc",
    "equipe",
    "escudo",
    "grafico",
    "lua",
    "lupa",
    "mala",
    "microfone",
    "raio",
    "relogio",
    "sacola",
    "centelha",
];

pub const ICONE_PADRAO_IDEIA: &str = "centelha";

/// Metadados estáticos de uma das 10 categorias fechadas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CategoriaIdeiaInfo {
    pub id: &'static str,
    pub esfera: EsferaIdeia,
    pub nome: &'static str,
    pub ordem: u8,
}

/// As 10 categorias fechadas do catálogo (6 `empresa` + 4 `pessoal`).
pub const CATEGORIAS_IDEIA: [CategoriaIdeiaInfo; 10] = [
    CategoriaIdeiaInfo {
        id: "briefing-gestao",
        esfera: EsferaIdeia::Empresa,
        nome: "Briefing & Gestão",
        ordem: 1,
    },
    CategoriaIdeiaInfo {
        id: "caixa-atendimento",
        esfera: EsferaIdeia::Empresa,
        nome: "Caixa, E-mail & Atendimento",
        ordem: 2,
    },
    CategoriaIdeiaInfo {
        id: "financeiro-custos",
        esfera: EsferaIdeia::Empresa,
        nome: "Financeiro, Custos & Assinaturas",
        ordem: 3,
    },
    CategoriaIdeiaInfo {
        id: "vendas-clientes",
        esfera: EsferaIdeia::Empresa,
        nome: "Vendas, Clientes & Comercial",
        ordem: 4,
    },
    CategoriaIdeiaInfo {
        id: "marketing-radar",
        esfera: EsferaIdeia::Empresa,
        nome: "Marketing, Conteúdo & Concorrentes",
        ordem: 5,
    },
    CategoriaIdeiaInfo {
        id: "operacao-processos",
        esfera: EsferaIdeia::Empresa,
        nome: "Operação, Projetos & Compras Corporativas",
        ordem: 6,
    },
    CategoriaIdeiaInfo {
        id: "rotina-produtividade",
        esfera: EsferaIdeia::Pessoal,
        nome: "Rotina & Produtividade",
        ordem: 7,
    },
    CategoriaIdeiaInfo {
        id: "financas-pessoais",
        esfera: EsferaIdeia::Pessoal,
        nome: "Finanças Pessoais",
        ordem: 8,
    },
    CategoriaIdeiaInfo {
        id: "compras-pesquisa",
        esfera: EsferaIdeia::Pessoal,
        nome: "Compras & Comparativos",
        ordem: 9,
    },
    CategoriaIdeiaInfo {
        id: "viagens-habitos",
        esfera: EsferaIdeia::Pessoal,
        nome: "Viagens, Eventos, Saúde & Estudos",
        ordem: 10,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsferaIdeia {
    Empresa,
    Pessoal,
}

impl EsferaIdeia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Empresa => "empresa",
            Self::Pessoal => "pessoal",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "empresa" => Some(Self::Empresa),
            "pessoal" => Some(Self::Pessoal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsferaBrainstorming {
    Empresa,
    Pessoal,
    Ambas,
}

impl EsferaBrainstorming {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Empresa => "empresa",
            Self::Pessoal => "pessoal",
            Self::Ambas => "ambas",
        }
    }

    /// Valor textual usado no placeholder `{{esfera}}` do roteiro de brainstorming.
    pub const fn rotulo_roteiro(self) -> &'static str {
        match self {
            Self::Empresa => "empresa",
            Self::Pessoal => "pessoal",
            Self::Ambas => "ambas",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "empresa" => Some(Self::Empresa),
            "pessoal" => Some(Self::Pessoal),
            "ambas" | "ambos" | "todas" => Some(Self::Ambas),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoIdeia {
    Pedido,
    Agendamento,
    Rotina,
}

impl TipoIdeia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Pedido => "pedido",
            Self::Agendamento => "agendamento",
            Self::Rotina => "rotina",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "pedido" => Some(Self::Pedido),
            "agendamento" => Some(Self::Agendamento),
            "rotina" => Some(Self::Rotina),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemIdeia {
    Fabrica,
    Brainstorming,
    Customizada,
}

impl OrigemIdeia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Fabrica => "fabrica",
            Self::Brainstorming => "brainstorming",
            Self::Customizada => "customizada",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "fabrica" => Some(Self::Fabrica),
            "brainstorming" => Some(Self::Brainstorming),
            "customizada" => Some(Self::Customizada),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoIdeia {
    Disponivel,
    Instalada,
    Dispensada,
}

impl EstadoIdeia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Disponivel => "disponivel",
            Self::Instalada => "instalada",
            Self::Dispensada => "dispensada",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "disponivel" => Some(Self::Disponivel),
            "instalada" => Some(Self::Instalada),
            "dispensada" => Some(Self::Dispensada),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoBlocoIncluido {
    Pesquisa,
    Analise,
    Tarefa,
    TarefaRecorrente,
    Agendamento,
    Monitoramento,
}

impl TipoBlocoIncluido {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Pesquisa => "pesquisa",
            Self::Analise => "analise",
            Self::Tarefa => "tarefa",
            Self::TarefaRecorrente => "tarefa_recorrente",
            Self::Agendamento => "agendamento",
            Self::Monitoramento => "monitoramento",
        }
    }

    pub const fn titulo_padrao(self) -> &'static str {
        match self {
            Self::Pesquisa => "Pesquisar",
            Self::Analise => "Analisar",
            Self::Tarefa => "Tarefa",
            Self::TarefaRecorrente => "Tarefa recorrente",
            Self::Agendamento => "Agendamento",
            Self::Monitoramento => "Monitoramento",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocoIncluido {
    pub tipo: TipoBlocoIncluido,
    #[serde(default)]
    pub titulo: String,
    pub descricao: String,
    #[serde(default)]
    pub pede_aprovacao: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrequenciaSugerida {
    pub rotulo: String,
    pub cron: String,
    pub intervalo_minutos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuso: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequisitoStatus {
    pub chave: String,
    pub satisfeito: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoVinculoIdeia {
    Prompt,
    Agendado,
    RotinaSo,
    AgendaItem,
}

impl DestinoVinculoIdeia {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Agendado => "agendado",
            Self::RotinaSo => "rotina_so",
            Self::AgendaItem => "agenda_item",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s.trim() {
            "prompt" => Some(Self::Prompt),
            "agendado" => Some(Self::Agendado),
            "rotina_so" => Some(Self::RotinaSo),
            "agenda_item" => Some(Self::AgendaItem),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VinculoIdeia {
    pub tipo: DestinoVinculoIdeia,
    pub id: String,
    pub ativo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pausada: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxima_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcoesPermitidasIdeia {
    pub usar_agora: bool,
    pub agendar: bool,
    pub editar: bool,
    pub instalar: bool,
    pub desinstalar: bool,
    pub dispensar: bool,
}

/// Representação canônica `ItemIdeia` devolvida por `GET /api/v1/ideias` e rotas de mutação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemIdeia {
    pub id: String,
    pub slug: String,
    pub esfera: EsferaIdeia,
    pub origem: OrigemIdeia,
    pub categoria: String,
    pub tipo: TipoIdeia,
    pub icone: String,
    pub titulo: String,
    pub descricao: String,
    pub incluido: Vec<BlocoIncluido>,
    pub como_funciona: String,
    pub corpo_prompt: String,
    pub variaveis: Vec<String>,
    pub frequencia_sugerida: Option<FrequenciaSugerida>,
    pub requisitos: Vec<String>,
    pub requisitos_status: Vec<RequisitoStatus>,
    pub motivo_personalizacao: String,
    pub slug_paleta: Option<String>,
    pub rodada_id: Option<String>,
    pub estado_efetivo: EstadoIdeia,
    pub instalada: bool,
    pub vinculos: Vec<VinculoIdeia>,
    pub editavel: bool,
    pub removivel: bool,
    pub acoes_permitidas: AcoesPermitidasIdeia,
    pub etag: String,
    pub sinais_texto: Vec<TipoSinalTexto>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContadoresIdeias {
    pub para_voce: usize,
    pub empresa: usize,
    pub pessoal: usize,
    pub instaladas: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RodadaBrainstorming {
    pub id: String,
    pub esfera: EsferaBrainstorming,
    pub area_id: Option<String>,
    pub pessoa: String,
    pub foco: String,
    pub conversa_id: Option<i64>,
    pub sessao_id: String,
    pub estado: String,
    pub total_propostas: i64,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RespostaListaIdeias {
    pub versao_catalogo: String,
    pub area: Option<String>,
    pub categorias: Vec<CategoriaIdeiaInfo>,
    pub contadores: ContadoresIdeias,
    pub itens: Vec<ItemIdeia>,
    pub ultima_rodada: Option<RodadaBrainstorming>,
    pub proximo_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltroIdeias {
    pub esfera: Option<EsferaIdeia>,
    pub tipo: Option<TipoIdeia>,
    pub categoria: Option<String>,
    pub origem: Option<OrigemIdeia>,
    pub estado: Option<EstadoIdeia>,
    pub incluir_dispensadas: bool,
    pub area_id: Option<String>,
    pub rodada_id: Option<String>,
    pub q: Option<String>,
    pub cursor: Option<String>,
    pub limite: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoCriarIdeia {
    pub esfera: EsferaIdeia,
    #[serde(default, alias = "area")]
    pub area_id: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    pub categoria: String,
    pub tipo: TipoIdeia,
    #[serde(default)]
    pub icone: Option<String>,
    pub titulo: String,
    #[serde(default)]
    pub descricao: Option<String>,
    #[serde(default)]
    pub incluido: Option<Vec<BlocoIncluido>>,
    #[serde(default)]
    pub como_funciona: Option<String>,
    pub corpo_prompt: String,
    #[serde(default)]
    pub variaveis: Option<Vec<String>>,
    #[serde(default)]
    pub frequencia_sugerida: Option<FrequenciaSugerida>,
    #[serde(default)]
    pub requisitos: Option<Vec<String>>,
    #[serde(default)]
    pub motivo_personalizacao: Option<String>,
    #[serde(default)]
    pub slug_paleta: Option<String>,
}

/// Diferencia campo ausente (`None`) de `null` explícito (`Some(None)`) em `PATCH`.
fn desserializar_opcao_dupla<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoAtualizarIdeia {
    #[serde(default)]
    pub etag_base: String,
    #[serde(default)]
    pub categoria: Option<String>,
    #[serde(default)]
    pub tipo: Option<TipoIdeia>,
    #[serde(default)]
    pub icone: Option<String>,
    #[serde(default)]
    pub titulo: Option<String>,
    #[serde(default)]
    pub descricao: Option<String>,
    #[serde(default)]
    pub incluido: Option<Vec<BlocoIncluido>>,
    #[serde(default)]
    pub como_funciona: Option<String>,
    #[serde(default)]
    pub corpo_prompt: Option<String>,
    #[serde(default)]
    pub variaveis: Option<Vec<String>>,
    /// `Some(Some(f))` atualiza, `Some(None)` limpa (`null` explícito), `None` mantém (ausente).
    #[serde(default, deserialize_with = "desserializar_opcao_dupla")]
    pub frequencia_sugerida: Option<Option<FrequenciaSugerida>>,
    #[serde(default)]
    pub requisitos: Option<Vec<String>>,
    #[serde(default)]
    pub motivo_personalizacao: Option<String>,
    /// `Some(Some(s))` atualiza, `Some(None)` limpa (`null` explícito), `None` mantém (ausente).
    #[serde(default, deserialize_with = "desserializar_opcao_dupla")]
    pub slug_paleta: Option<Option<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInstalarIdeia {
    #[serde(default, alias = "area")]
    pub area_id: Option<String>,
    #[serde(default)]
    pub salvar_na_paleta: bool,
    #[serde(default)]
    pub destino_tipo: Option<DestinoVinculoIdeia>,
    #[serde(default)]
    pub destino_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoVincularIdeia {
    #[serde(default, alias = "area")]
    pub area_id: Option<String>,
    pub destino_tipo: DestinoVinculoIdeia,
    pub destino_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoProporIdeiaMcp {
    #[serde(default)]
    pub slug: Option<String>,
    pub esfera: EsferaIdeia,
    pub categoria: String,
    pub tipo: TipoIdeia,
    #[serde(default)]
    pub icone: Option<String>,
    pub titulo: String,
    pub descricao: String,
    pub incluido: Vec<BlocoIncluido>,
    pub como_funciona: String,
    pub corpo_prompt: String,
    #[serde(default)]
    pub variaveis: Vec<String>,
    #[serde(default)]
    pub frequencia_sugerida: Option<FrequenciaSugerida>,
    #[serde(default)]
    pub requisitos: Vec<String>,
    pub motivo_personalizacao: String,
    #[serde(default)]
    pub slug_paleta: Option<String>,
}

// ------------------------------------------------------------ catálogo embarcado (D6)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdeiaFabrica {
    pub id: String,
    pub slug: String,
    pub esfera: EsferaIdeia,
    pub categoria: String,
    pub tipo: TipoIdeia,
    pub icone: String,
    pub titulo: String,
    pub descricao: String,
    pub incluido: Vec<BlocoIncluido>,
    pub como_funciona: String,
    pub corpo_prompt: String,
    pub variaveis: Vec<String>,
    pub frequencia_sugerida: Option<FrequenciaSugerida>,
    pub requisitos: Vec<String>,
    pub etag: String,
    pub ordem: usize,
}

#[derive(Debug, Clone)]
pub struct CatalogoFabricaIdeias {
    pub versao: u32,
    pub fuso_padrao: String,
    pub itens: Vec<IdeiaFabrica>,
}

#[derive(Debug, Deserialize)]
struct ArquivoFabricaBruto {
    versao: u32,
    #[serde(default)]
    fuso_padrao: String,
    ideias: Vec<IdeiaFabricaBruta>,
}

#[derive(Debug, Deserialize)]
struct IdeiaFabricaBruta {
    slug: String,
    esfera: EsferaIdeia,
    categoria: String,
    tipo: TipoIdeia,
    icone: String,
    titulo: String,
    descricao: String,
    incluido: Vec<BlocoIncluido>,
    como_funciona: String,
    #[serde(default)]
    frequencia_sugerida: Option<FrequenciaSugerida>,
    #[serde(default)]
    requisitos: Vec<String>,
    #[serde(default)]
    variaveis: Vec<String>,
    corpo_prompt: String,
}

static CATALOGO_FABRICA: LazyLock<Result<CatalogoFabricaIdeias, String>> =
    LazyLock::new(|| carregar_catalogo_fabrica_de_str(JSON_CATALOGO_FABRICA));

/// Devolve o catálogo embarcado de fábrica (`D6`, 53 ideias PT-BR), validado uma vez na carga.
pub fn catalogo_fabrica_ideias() -> Result<&'static CatalogoFabricaIdeias, ErroC5> {
    CATALOGO_FABRICA.as_ref().map_err(|msg| {
        ErroC5::interno(
            "ideias.catalogo_fabrica_invalido",
            format!("Catálogo embarcado de ideias inválido: {msg}"),
        )
    })
}

/// Busca uma ideia embarcada pelo id determinístico `fab_ideia_<slug>`.
pub fn buscar_ideia_fabrica(id: &str) -> Result<Option<&'static IdeiaFabrica>, ErroC5> {
    if !eh_id_ideia_fabrica(id) {
        return Ok(None);
    }
    let cat = catalogo_fabrica_ideias()?;
    Ok(cat.itens.iter().find(|i| i.id == id))
}

fn carregar_catalogo_fabrica_de_str(bruto: &str) -> Result<CatalogoFabricaIdeias, String> {
    let parsed: ArquivoFabricaBruto =
        serde_json::from_str(bruto).map_err(|e| format!("JSON mal formado: {e}"))?;
    let mut slugs_vistos = HashSet::new();
    let mut itens = Vec::with_capacity(parsed.ideias.len());
    let fuso_padrao = if parsed.fuso_padrao.trim().is_empty() {
        "America/Sao_Paulo".to_owned()
    } else {
        parsed.fuso_padrao.trim().to_owned()
    };

    for (ordem, raw) in parsed.ideias.into_iter().enumerate() {
        let slug = validar_slug_prompt(&raw.slug)
            .map_err(|e| format!("item #{ordem} slug '{}': {}", raw.slug, e.mensagem))?;
        if !slugs_vistos.insert(slug.clone()) {
            return Err(format!("slug duplicado no catálogo de fábrica: {slug}"));
        }
        let categoria = validar_categoria_ideia(&raw.categoria, Some(raw.esfera))
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let icone = validar_icone_ideia(&raw.icone)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let titulo = validar_titulo_ideia(&raw.titulo)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let descricao = validar_descricao_ideia(&raw.descricao, true)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let incluido = validar_blocos_incluido(&raw.incluido)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let como_funciona = validar_como_funciona(&raw.como_funciona, true)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let corpo_prompt = validar_corpo_prompt(&raw.corpo_prompt)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let variaveis = validar_variaveis_prompt(&raw.variaveis)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let frequencia_sugerida = validar_frequencia_sugerida(
            raw.tipo,
            raw.frequencia_sugerida.as_ref(),
            Some(&fuso_padrao),
        )
        .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let requisitos = validar_requisitos_ideia(&raw.requisitos)
            .map_err(|e| format!("item '{slug}': {}", e.mensagem))?;
        let id = format!("{PREFIXO_ID_IDEIA_FABRICA}{slug}");
        let etag = format!("fab-v{}-{slug}", parsed.versao);
        itens.push(IdeiaFabrica {
            id,
            slug,
            esfera: raw.esfera,
            categoria,
            tipo: raw.tipo,
            icone,
            titulo,
            descricao,
            incluido,
            como_funciona,
            corpo_prompt,
            variaveis,
            frequencia_sugerida,
            requisitos,
            etag,
            ordem,
        });
    }

    if itens.is_empty() {
        return Err("catálogo de fábrica vazio".to_owned());
    }

    Ok(CatalogoFabricaIdeias {
        versao: parsed.versao,
        fuso_padrao,
        itens,
    })
}

/// Extrai o bloco ```` ```text ... ``` ```` do roteiro embarcado `brainstorming-roteiro.md` e
/// interpola com segurança os placeholders oficiais, anexando `rodada_id` e área de trabalho.
pub fn montar_prompt_brainstorming(
    esfera: EsferaBrainstorming,
    foco_opcional: &str,
    ferramenta_ideias: &str,
    prefixo_mcp: &str,
    rodada_id: &str,
    area_id: Option<&str>,
    quantidade: usize,
) -> String {
    let base =
        extrair_bloco_texto_roteiro(MD_ROTEIRO_BRAINSTORMING).unwrap_or(MD_ROTEIRO_BRAINSTORMING);
    let foco_limpo = if foco_opcional.trim().is_empty() {
        "(nenhum foco específico informado)"
    } else {
        foco_opcional.trim()
    };
    let mut texto = base
        .replace("{{esfera}}", esfera.rotulo_roteiro())
        .replace("{{foco_opcional}}", foco_limpo)
        .replace("{{ferramenta_ideias}}", ferramenta_ideias)
        .replace("{{prefixo_mcp}}", prefixo_mcp);
    let qtd = quantidade.clamp(3, MAX_PROPOSTAS_POR_CHAMADA_MCP);
    let area_txt = area_id.unwrap_or("(pessoal)");
    texto.push_str(&format!(
        "\n\n[METADADOS DA RODADA]\nrodada_id: {rodada_id}\narea_alvo: {area_txt}\nquantidade_alvo: {qtd}\nPasse `rodada_id: \"{rodada_id}\"` ao chamar `{ferramenta_ideias}` (`acao: \"contexto\"` e `acao: \"propor\"`). Nunca envie pedidos, crie agendamentos ou ligue rotinas sozinho; apenas salve as ideias em estado `disponivel`."
    ));
    texto
}

fn extrair_bloco_texto_roteiro(md: &str) -> Option<&str> {
    let inicio_marcador = "```text\n";
    let ini = md.find(inicio_marcador)? + inicio_marcador.len();
    let resto = &md[ini..];
    let fim = resto.find("\n```")?;
    Some(resto[..fim].trim())
}

// ------------------------------------------------------------ validações puras (M-73)

fn invalido(campo: &str, mensagem: &str) -> ErroC5 {
    ErroC5::invalido(format!("ideias.{campo}_invalido"), mensagem.to_owned())
}

pub fn erro_ideia_nao_encontrada() -> ErroC5 {
    ErroC5::nao_encontrado("ideias.nao_encontrada", "Ideia não encontrada.")
}

pub fn erro_fabrica_imutavel() -> ErroC5 {
    ErroC5::proibido(
        "ideias.fabrica_imutavel",
        "Ideias embarcadas de fábrica são somente leitura.",
    )
}

pub fn eh_id_ideia_fabrica(id: &str) -> bool {
    id.strip_prefix(PREFIXO_ID_IDEIA_FABRICA)
        .is_some_and(|resto| validar_slug_prompt(resto).is_ok())
}

pub fn eh_id_ideia_persistida(id: &str) -> bool {
    id.strip_prefix(PREFIXO_ID_IDEIA).is_some_and(|resto| {
        resto.len() == BYTES_ID_IDEIA * 2
            && resto
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub fn eh_id_rodada_brainstorming(id: &str) -> bool {
    id.strip_prefix(PREFIXO_ID_RODADA_BRAINSTORMING)
        .is_some_and(|resto| {
            resto.len() == BYTES_ID_IDEIA * 2
                && resto
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

pub fn conferir_id_ideia_para_edicao(id: &str) -> Result<(), ErroC5> {
    if eh_id_ideia_fabrica(id) {
        return Err(erro_fabrica_imutavel());
    }
    if !eh_id_ideia_persistida(id) {
        return Err(erro_ideia_nao_encontrada());
    }
    Ok(())
}

pub fn validar_categoria_ideia(
    categoria: &str,
    esfera_esperada: Option<EsferaIdeia>,
) -> Result<String, ErroC5> {
    let cat = categoria.trim();
    let Some(info) = CATEGORIAS_IDEIA.iter().find(|c| c.id == cat) else {
        return Err(invalido(
            "categoria",
            "Categoria fora das 10 categorias fechadas de Ideias.",
        ));
    };
    if let Some(esf) = esfera_esperada
        && info.esfera != esf
    {
        return Err(invalido(
            "categoria",
            "Categoria não pertence à esfera informada (empresa/pessoal).",
        ));
    }
    Ok(info.id.to_owned())
}

pub fn validar_icone_ideia(icone: &str) -> Result<String, ErroC5> {
    let limpo = icone.trim();
    if limpo.is_empty() {
        return Ok(ICONE_PADRAO_IDEIA.to_owned());
    }
    if ICONES_IDEIA.contains(&limpo) {
        Ok(limpo.to_owned())
    } else {
        Err(invalido(
            "icone",
            "Ícone fora da lista fechada de 15 ícones (+ centelha).",
        ))
    }
}

pub fn validar_titulo_ideia(titulo: &str) -> Result<String, ErroC5> {
    let aparado = titulo.trim();
    let n = aparado.chars().count();
    if n == 0 || n > MAX_TITULO_IDEIA || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "titulo",
            "Título da ideia deve ter 1 a 140 caracteres visíveis sem controle ou M-73.",
        ));
    }
    Ok(aparado.to_owned())
}

pub fn validar_descricao_ideia(descricao: &str, obrigatoria: bool) -> Result<String, ErroC5> {
    let aparado = descricao.trim();
    let n = aparado.chars().count();
    if (obrigatoria && n == 0) || n > MAX_DESCRICAO_IDEIA || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "descricao",
            "Descrição da ideia deve ter até 500 caracteres visíveis sem controle ou M-73.",
        ));
    }
    Ok(aparado.to_owned())
}

pub fn validar_como_funciona(texto: &str, obrigatorio: bool) -> Result<String, ErroC5> {
    let aparado = texto.trim();
    let n = aparado.chars().count();
    if (obrigatorio && n == 0) || n > MAX_COMO_FUNCIONA_IDEIA || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "como_funciona",
            "Campo como_funciona deve ter até 600 caracteres visíveis sem controle ou M-73.",
        ));
    }
    Ok(aparado.to_owned())
}

pub fn validar_motivo_personalizacao(texto: &str, obrigatorio: bool) -> Result<String, ErroC5> {
    let aparado = texto.trim();
    let n = aparado.chars().count();
    if (obrigatorio && n == 0) || n > MAX_MOTIVO_PERSONALIZACAO || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "motivo_personalizacao",
            "Motivo de personalização deve ter até 300 caracteres visíveis sem controle ou M-73.",
        ));
    }
    Ok(aparado.to_owned())
}

pub fn validar_foco_brainstorming(texto: &str) -> Result<String, ErroC5> {
    let aparado = texto.trim();
    if aparado.chars().count() > MAX_FOCO_BRAINSTORMING || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "foco",
            "Foco do brainstorming deve ter até 400 caracteres visíveis sem controle ou M-73.",
        ));
    }
    Ok(aparado.to_owned())
}

pub fn validar_blocos_incluido(blocos: &[BlocoIncluido]) -> Result<Vec<BlocoIncluido>, ErroC5> {
    if blocos.is_empty() || blocos.len() > MAX_BLOCOS_INCLUIDO {
        return Err(invalido(
            "incluido",
            "Campo incluido deve ter entre 1 e 4 blocos.",
        ));
    }
    let mut saida = Vec::with_capacity(blocos.len());
    for b in blocos {
        let titulo_bruto = b.titulo.trim();
        let titulo = if titulo_bruto.is_empty() {
            b.tipo.titulo_padrao().to_owned()
        } else {
            let n = titulo_bruto.chars().count();
            if n > MAX_TITULO_BLOCO_INCLUIDO || contem_controle_ou_m73(titulo_bruto) {
                return Err(invalido(
                    "incluido",
                    "Título de bloco incluído deve ter 1 a 60 caracteres visíveis.",
                ));
            }
            titulo_bruto.to_owned()
        };
        let desc = b.descricao.trim();
        let nd = desc.chars().count();
        if nd == 0 || nd > MAX_DESC_BLOCO_INCLUIDO || contem_controle_ou_m73(desc) {
            return Err(invalido(
                "incluido",
                "Descrição de bloco incluído deve ter 1 a 280 caracteres visíveis.",
            ));
        }
        saida.push(BlocoIncluido {
            tipo: b.tipo,
            titulo,
            descricao: desc.to_owned(),
            pede_aprovacao: b.pede_aprovacao,
        });
    }
    Ok(saida)
}

/// Sintetiza 1 bloco padrão em `incluido` quando uma ideia customizada omite o campo.
pub fn sintetizar_bloco_padrao(tipo: TipoIdeia, descricao: &str) -> Vec<BlocoIncluido> {
    let (btipo, padrao_desc) = match tipo {
        TipoIdeia::Pedido => (
            TipoBlocoIncluido::Tarefa,
            "Executa o pedido sob demanda na Caixa ou na conversa ativa após você enviar.",
        ),
        TipoIdeia::Agendamento => (
            TipoBlocoIncluido::Agendamento,
            "Agenda o disparo para a data e horário confirmados por você.",
        ),
        TipoIdeia::Rotina => (
            TipoBlocoIncluido::TarefaRecorrente,
            "Executa de forma recorrente na agenda após sua confirmação explícita.",
        ),
    };
    let desc_limpa = descricao.trim();
    let desc_final = if !desc_limpa.is_empty()
        && desc_limpa.chars().count() <= MAX_DESC_BLOCO_INCLUIDO
        && !contem_controle_ou_m73(desc_limpa)
    {
        desc_limpa.to_owned()
    } else {
        padrao_desc.to_owned()
    };
    vec![BlocoIncluido {
        tipo: btipo,
        titulo: btipo.titulo_padrao().to_owned(),
        descricao: desc_final,
        pede_aprovacao: false,
    }]
}

pub fn validar_frequencia_sugerida(
    tipo: TipoIdeia,
    freq: Option<&FrequenciaSugerida>,
    fuso_padrao: Option<&str>,
) -> Result<Option<FrequenciaSugerida>, ErroC5> {
    let Some(f) = freq else {
        return Ok(None);
    };
    if tipo == TipoIdeia::Pedido {
        return Err(invalido(
            "frequencia_sugerida",
            "Ideia do tipo pedido não aceita frequencia_sugerida.",
        ));
    }
    let rotulo = f.rotulo.trim();
    if rotulo.is_empty() || rotulo.chars().count() > 120 || contem_controle_ou_m73(rotulo) {
        return Err(invalido(
            "frequencia_sugerida",
            "Rótulo da frequência sugerida deve ter 1 a 120 caracteres visíveis.",
        ));
    }
    let cron = f.cron.trim();
    if !cron_valido(cron) {
        return Err(invalido(
            "frequencia_sugerida",
            "Expressão cron inválida em frequencia_sugerida (esperados 5 campos válidos).",
        ));
    }
    if f.intervalo_minutos == 0 || f.intervalo_minutos > 525_600 {
        return Err(invalido(
            "frequencia_sugerida",
            "intervalo_minutos deve estar entre 1 e 525600.",
        ));
    }
    let fuso = match f.fuso.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(fz) => {
            if fz.len() > 64 || contem_controle_ou_m73(fz) {
                return Err(invalido("frequencia_sugerida", "Fuso horário inválido."));
            }
            Some(fz.to_owned())
        }
        None => fuso_padrao.map(str::to_owned),
    };
    Ok(Some(FrequenciaSugerida {
        rotulo: rotulo.to_owned(),
        cron: cron.to_owned(),
        intervalo_minutos: f.intervalo_minutos,
        fuso,
    }))
}

pub fn validar_requisitos_ideia(reqs: &[String]) -> Result<Vec<String>, ErroC5> {
    if reqs.len() > MAX_REQUISITOS_IDEIA {
        return Err(invalido("requisitos", "No máximo 12 requisitos por ideia."));
    }
    let mut saida = Vec::with_capacity(reqs.len());
    for r in reqs {
        let limpo = r.trim().to_ascii_lowercase();
        let ok = !limpo.is_empty()
            && limpo.len() <= 40
            && limpo
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && limpo
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !ok {
            return Err(invalido(
                "requisitos",
                "Requisito deve ter 1 a 40 caracteres [a-z0-9_-].",
            ));
        }
        if !saida.iter().any(|x| x == &limpo) {
            saida.push(limpo);
        }
    }
    Ok(saida)
}

/// Deriva um slug seguro `[a-z0-9-]{1,63}` a partir do título quando omitido pelo chamador.
pub fn derivar_slug_ideia(titulo: &str) -> String {
    let mut out = String::new();
    let mut ultimo_hifen = true;
    for ch in titulo.chars() {
        let ascii = match ch {
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => Some('a'),
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => Some('e'),
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => Some('i'),
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => Some('o'),
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => Some('u'),
            'ç' | 'Ç' => Some('c'),
            'ñ' | 'Ñ' => Some('n'),
            c if c.is_ascii_alphanumeric() => Some(c.to_ascii_lowercase()),
            _ => None,
        };
        if let Some(c) = ascii {
            out.push(c);
            ultimo_hifen = false;
        } else if !ultimo_hifen && !out.is_empty() {
            out.push('-');
            ultimo_hifen = true;
        }
        if out.len() >= 56 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "ideia".to_owned()
    } else {
        out
    }
}

/// Autorização C5 para mutação numa ideia conforme esfera (`empresa` exige área ativa com escrita).
pub fn autorizar_mutacao_ideia(
    ctx: &ContextoAutorizacaoC5,
    esfera: EsferaIdeia,
) -> Result<(), ErroC5> {
    validar_autorizacao_c5(
        ctx,
        TipoOperacaoC5::Mutacao,
        esfera == EsferaIdeia::Empresa,
        false,
    )?;
    if esfera == EsferaIdeia::Empresa
        && !matches!(
            ctx.papel_area,
            Some(PapelArea::Administrador | PapelArea::Operador)
        )
    {
        return Err(ErroC5::proibido(
            "ideias.somente_leitura",
            "Apenas operadores ou administradores da área podem alterar ideias da empresa.",
        ));
    }
    Ok(())
}

/// Calcula sinais `M-73` consolidados dos textos visíveis de uma ideia.
pub fn sinais_texto_ideia(
    titulo: &str,
    descricao: &str,
    como_funciona: &str,
    corpo_prompt: &str,
    motivo: &str,
) -> Vec<TipoSinalTexto> {
    let mut todos = Vec::new();
    for s in [titulo, descricao, como_funciona, corpo_prompt, motivo] {
        for sig in tipos_sinais_texto(s) {
            if !todos.contains(&sig) {
                todos.push(sig);
            }
        }
    }
    todos
}

/// Avalia `requisitos_status` com base no conjunto de chaves ativas da pessoa/área.
pub fn montar_requisitos_status(
    requisitos: &[String],
    ativos: &HashSet<String>,
) -> Vec<RequisitoStatus> {
    requisitos
        .iter()
        .map(|chave| RequisitoStatus {
            chave: chave.clone(),
            satisfeito: ativos.contains(chave),
        })
        .collect()
}

/// Calcula `acoes_permitidas` de forma consistente para a UI (rodapé + menu `...`).
pub fn calcular_acoes_permitidas(
    origem: OrigemIdeia,
    tipo: TipoIdeia,
    estado_efetivo: EstadoIdeia,
    pode_escrever: bool,
    pode_editar_conteudo: bool,
) -> AcoesPermitidasIdeia {
    let instalada = estado_efetivo == EstadoIdeia::Instalada;
    AcoesPermitidasIdeia {
        usar_agora: true,
        agendar: pode_escrever
            && matches!(
                tipo,
                TipoIdeia::Agendamento | TipoIdeia::Rotina | TipoIdeia::Pedido
            ),
        editar: pode_editar_conteudo && origem != OrigemIdeia::Fabrica,
        instalar: pode_escrever && !instalada,
        desinstalar: pode_escrever && instalada,
        dispensar: pode_escrever && estado_efetivo != EstadoIdeia::Dispensada,
    }
}

/// Verifica se a ideia casa com a busca textual `q` (case-insensitive).
pub fn ideia_casa_busca(item: &ItemIdeia, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    item.slug.contains(&q)
        || item.titulo.to_lowercase().contains(&q)
        || item.descricao.to_lowercase().contains(&q)
        || item.como_funciona.to_lowercase().contains(&q)
        || item.motivo_personalizacao.to_lowercase().contains(&q)
        || item.incluido.iter().any(|b| {
            b.titulo.to_lowercase().contains(&q) || b.descricao.to_lowercase().contains(&q)
        })
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn catalogo_fabrica_50_ideias_valido_e_coerente() -> Result<(), ErroC5> {
        let cat = catalogo_fabrica_ideias()?;
        assert_eq!(cat.itens.len(), 53);
        let emp = cat
            .itens
            .iter()
            .filter(|i| i.esfera == EsferaIdeia::Empresa)
            .count();
        let pes = cat
            .itens
            .iter()
            .filter(|i| i.esfera == EsferaIdeia::Pessoal)
            .count();
        assert_eq!(emp, 39);
        assert_eq!(pes, 14);
        for slug in [
            "wiki-compactar-paginas-inchadas",
            "wiki-enxugar-log-e-indice",
            "wiki-mesclar-duplicatas",
            "wiki-cartoes-executivos",
            "wiki-detector-caducidade",
            "digest-conversas-para-wiki",
            "auditor-doc-vs-codigo",
            "faxina-drive-e-tarefas",
            "triagem-pos-falha-rotinas",
            "otimizador-continuo-seo-geo",
            "ronda-exposicao-portas",
            "revisao-borda-access-tls",
            "triagem-escudo-l7-bloqueios",
        ] {
            let id = format!("{PREFIXO_ID_IDEIA_FABRICA}{slug}");
            let it = buscar_ideia_fabrica(&id)?
                .ok_or_else(|| ErroC5::nao_encontrado("ideia.ausente", slug))?;
            assert_eq!(it.tipo, TipoIdeia::Rotina, "{slug}");
            assert_eq!(it.esfera, EsferaIdeia::Empresa, "{slug}");
            assert!(it.frequencia_sugerida.is_some(), "{slug}");
        }
        for item in &cat.itens {
            assert!(item.id.starts_with(PREFIXO_ID_IDEIA_FABRICA));
            assert!((1..=4).contains(&item.incluido.len()));
            assert!(!item.como_funciona.is_empty());
            assert!(
                sinais_texto_ideia(
                    &item.titulo,
                    &item.descricao,
                    &item.como_funciona,
                    &item.corpo_prompt,
                    ""
                )
                .is_empty()
            );
        }
        Ok(())
    }

    #[test]
    fn prompt_brainstorming_interpola_todos_placeholders() {
        let p = montar_prompt_brainstorming(
            EsferaBrainstorming::Ambas,
            "reduzir tempo de triagem",
            "orq_ideias",
            "orq_",
            "brd_0123456789abcdef0123456789abcdef",
            Some("trabalho"),
            8,
        );
        assert!(!p.contains("{{esfera}}"));
        assert!(!p.contains("{{foco_opcional}}"));
        assert!(!p.contains("{{ferramenta_ideias}}"));
        assert!(p.contains("orq_ideias"));
        assert!(p.contains("Esfera pedida: ambas"));
        assert!(p.contains("esfera: \"ambas\""));
        assert!(!p.contains("\"ambos\""));
        assert!(p.contains("omitir o campo"));
        assert!(p.contains("reduzir tempo de triagem"));
        assert!(p.contains("brd_0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn patch_diferencia_ausente_de_null_explicito_m1() -> Result<(), Box<dyn std::error::Error>> {
        let ausente: PedidoAtualizarIdeia = serde_json::from_str(r#"{"etag_base":"e1"}"#)?;
        assert_eq!(ausente.frequencia_sugerida, None);
        assert_eq!(ausente.slug_paleta, None);

        let nulo: PedidoAtualizarIdeia = serde_json::from_str(
            r#"{"etag_base":"e1","frequencia_sugerida":null,"slug_paleta":null}"#,
        )?;
        assert_eq!(nulo.frequencia_sugerida, Some(None));
        assert_eq!(nulo.slug_paleta, Some(None));

        let preenchido: PedidoAtualizarIdeia = serde_json::from_str(
            r#"{"etag_base":"e1","slug_paleta":"meu-atalho","frequencia_sugerida":{"rotulo":"Diário","cron":"0 9 * * *","intervalo_minutos":1440}}"#,
        )?;
        assert_eq!(preenchido.slug_paleta, Some(Some("meu-atalho".to_owned())));
        assert!(matches!(preenchido.frequencia_sugerida, Some(Some(_))));
        Ok(())
    }

    #[test]
    fn validacao_rejeita_m73_e_incluido_vazio() {
        assert!(validar_titulo_ideia("Teste \u{202E}bidi").is_err());
        assert!(validar_como_funciona("ok \u{200B}invisivel", true).is_err());
        assert!(validar_blocos_incluido(&[]).is_err());
        assert!(conferir_id_ideia_para_edicao("fab_ideia_plano-do-dia-caixa-e-agenda").is_err());
    }
}
