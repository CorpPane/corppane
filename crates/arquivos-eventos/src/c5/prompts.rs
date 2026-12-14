#![forbid(unsafe_code)]
//! Prompts prontos do `CADERNO-5` (`C5-34.4`,, `TC5-33`): domínio puro dos prompts
//! customizados e das ativações por escopo que persistem em `prompts_prontos` (`nucleo.db`, migração
//! oficial `052`).
//!
//! - Os 17 prompts embarcados (`escopo: "fabrica"`) não estão no banco: ficam em
//!   `dados/catalogo-fabrica/` e são somente leitura (`PATCH`/`DELETE` → `403`). Aqui só se reconhece
//!   o id deles para recusar a escrita antes de qualquer `SELECT`.
//! - Escopos persistidos: `pessoal` (titular = ator) e `equipe` (área; escrita só `administrador`).
//! - Validação espelha os `CHECK`s da Seção 8.1 (item 7b), com o mesmo teto em caracteres
//!   (`length()` do SQLite conta caracteres em `TEXT`), e recusa controle e Unicode invisível
//!   (`M-73`) em slug, nome, resumo e variáveis; no corpo só quebra de linha e tabulação passam.
//! - Inserir um prompt no compositor nunca envia nada (`A4`/`S-24`/`M-73`): isso é da tela; o
//!   domínio só guarda texto.

use serde::{Deserialize, Serialize};

use crate::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, TipoOperacaoC5, validar_autorizacao_c5,
};
use crate::c5::{ErroC5, classificar_unicode_m73, contem_controle_ou_m73};

/// As 9 categorias fechadas da taxonomia do catálogo (`C5-34.4`), na ordem do caderno.
pub const CATEGORIAS_PROMPT: [&str; 9] = [
    "essencial",
    "rust",
    "frontend-web",
    "api-dados",
    "seguranca",
    "agentes-ia",
    "qualidade-testes",
    "operacao-docs",
    "pesquisa-conteudo",
];

/// Prefixo do id de prompt customizado persistido (`prm_<hex>`, Seção 8.1).
pub const PREFIXO_ID_PROMPT: &str = "prm_";
/// Prefixo do id de prompt embarcado de fábrica (somente leitura, fora do banco).
pub const PREFIXO_ID_PROMPT_FABRICA: &str = "fab_";
/// Bytes de entropia do sufixo do id (`32` dígitos hexadecimais).
pub const BYTES_ID_PROMPT: usize = 16;

pub const MAX_SLUG_PROMPT: usize = 63;
pub const MAX_NOME_PROMPT: usize = 120;
pub const MAX_RESUMO_PROMPT: usize = 400;
pub const MAX_CORPO_PROMPT: usize = 32_768;
/// Teto de variáveis `{{...}}` declaradas por prompt.
pub const MAX_VARIAVEIS_PROMPT: usize = 32;
/// Teto do nome de uma variável `{{nome}}`.
pub const MAX_NOME_VARIAVEL_PROMPT: usize = 40;

/// Escopo persistido de um prompt customizado (`fabrica` nunca vai para o banco).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoPrompt {
    Pessoal,
    Equipe,
}

impl EscopoPrompt {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Equipe => "equipe",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s {
            "pessoal" => Some(Self::Pessoal),
            "equipe" => Some(Self::Equipe),
            _ => None,
        }
    }
}

/// Origem da linha: criada pela pessoa (`customizado`) ou ativada a partir do catálogo embarcado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemPrompt {
    Customizado,
    Catalogo,
}

impl OrigemPrompt {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Customizado => "customizado",
            Self::Catalogo => "catalogo",
        }
    }

    pub fn de_str(s: &str) -> Option<Self> {
        match s {
            "customizado" => Some(Self::Customizado),
            "catalogo" => Some(Self::Catalogo),
            _ => None,
        }
    }
}

/// Prompt customizado como sai do repositório (`GET /api/v1/prompts`, item não-`fabrica`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptPronto {
    pub id: String,
    pub slug: String,
    pub escopo: EscopoPrompt,
    pub origem: OrigemPrompt,
    pub area_id: Option<String>,
    pub pessoa: Option<String>,
    pub categoria: String,
    pub nome: String,
    pub resumo: String,
    pub corpo: String,
    pub variaveis: Vec<String>,
    pub ligado: bool,
    pub etag: String,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

/// `POST /api/v1/prompts`: `{ area?, escopo, slug, nome, resumo?, categoria, corpo, variaveis? }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoCriarPrompt {
    pub escopo: EscopoPrompt,
    #[serde(default)]
    pub area_id: Option<String>,
    pub slug: String,
    pub nome: String,
    #[serde(default)]
    pub resumo: Option<String>,
    pub categoria: String,
    pub corpo: String,
    #[serde(default)]
    pub variaveis: Option<Vec<String>>,
    /// `catalogo` quando a linha ativa um item embarcado; `customizado` por padrão.
    #[serde(default)]
    pub origem: Option<OrigemPrompt>,
}

/// `PATCH /api/v1/prompts/{id}`: campos opcionais + `etag_base` obrigatório (`409` em divergência).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoAtualizarPrompt {
    pub etag_base: String,
    #[serde(default)]
    pub nome: Option<String>,
    #[serde(default)]
    pub resumo: Option<String>,
    #[serde(default)]
    pub categoria: Option<String>,
    #[serde(default)]
    pub corpo: Option<String>,
    #[serde(default)]
    pub variaveis: Option<Vec<String>>,
    #[serde(default)]
    pub ligado: Option<bool>,
}

/// Filtros de `GET /api/v1/prompts` (`?area=&q=&categoria=&escopo=`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiltroPrompts {
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub categoria: Option<String>,
    #[serde(default)]
    pub escopo: Option<EscopoPrompt>,
}

/// Campos de um prompt já validados e normalizados, prontos para o `INSERT`/`UPDATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CamposPromptValidados {
    pub nome: String,
    pub resumo: String,
    pub categoria: String,
    pub corpo: String,
    pub variaveis: Vec<String>,
}

fn invalido(campo: &str, mensagem: &str) -> ErroC5 {
    ErroC5::invalido(format!("prompts.{campo}_invalido"), mensagem.to_owned())
}

/// Slug `[a-z0-9][a-z0-9-]{0,62}` (mesmo `CHECK` da tabela).
pub fn validar_slug_prompt(slug: &str) -> Result<String, ErroC5> {
    let ok = !slug.is_empty()
        && slug.len() <= MAX_SLUG_PROMPT
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && slug
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !ok {
        return Err(invalido(
            "slug",
            "Slug do prompt deve ter 1 a 63 caracteres [a-z0-9-] e começar por letra ou dígito.",
        ));
    }
    Ok(slug.to_owned())
}

/// Categoria entre as 9 fechadas (`C5-34.4`).
pub fn validar_categoria_prompt(categoria: &str) -> Result<String, ErroC5> {
    if CATEGORIAS_PROMPT.contains(&categoria) {
        Ok(categoria.to_owned())
    } else {
        Err(invalido(
            "categoria",
            "Categoria fora das 9 categorias fechadas do catálogo.",
        ))
    }
}

/// Nome: aparado, `1..=120` caracteres, sem controle nem Unicode invisível (`M-73`).
pub fn validar_nome_prompt(nome: &str) -> Result<String, ErroC5> {
    let aparado = nome.trim();
    let n = aparado.chars().count();
    if n == 0 || n > MAX_NOME_PROMPT || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "nome",
            "Nome do prompt deve ter 1 a 120 caracteres visíveis.",
        ));
    }
    Ok(aparado.to_owned())
}

/// Resumo: aparado, até `400` caracteres, sem controle nem Unicode invisível (`M-73`).
pub fn validar_resumo_prompt(resumo: &str) -> Result<String, ErroC5> {
    let aparado = resumo.trim();
    if aparado.chars().count() > MAX_RESUMO_PROMPT || contem_controle_ou_m73(aparado) {
        return Err(invalido(
            "resumo",
            "Resumo do prompt deve ter até 400 caracteres visíveis.",
        ));
    }
    Ok(aparado.to_owned())
}

/// Corpo: até `32768` caracteres, com conteúdo visível; aceita `\n`, `\r` e `\t`, recusa outro
/// controle e Unicode invisível ou bidirecional (`M-73`). O texto é guardado sem aparar.
pub fn validar_corpo_prompt(corpo: &str) -> Result<String, ErroC5> {
    let n = corpo.chars().count();
    if corpo.trim().is_empty() || n > MAX_CORPO_PROMPT {
        return Err(invalido(
            "corpo",
            "Corpo do prompt deve ter conteúdo e até 32768 caracteres.",
        ));
    }
    let proibido = corpo.chars().any(|c| {
        let cp = c as u32;
        let controle =
            (cp <= 0x1F && !matches!(c, '\n' | '\r' | '\t')) || (0x7F..=0x9F).contains(&cp);
        controle || classificar_unicode_m73(c).is_some()
    });
    if proibido {
        return Err(invalido(
            "corpo",
            "Corpo do prompt contém caractere de controle ou Unicode invisível (M-73).",
        ));
    }
    Ok(corpo.to_owned())
}

/// Variáveis `{{nome}}`: até `32`, cada uma `[a-z_][a-z0-9_]{0,39}`, sem repetição (ordem mantida).
pub fn validar_variaveis_prompt(variaveis: &[String]) -> Result<Vec<String>, ErroC5> {
    if variaveis.len() > MAX_VARIAVEIS_PROMPT {
        return Err(invalido("variaveis", "No máximo 32 variáveis por prompt."));
    }
    let mut saida: Vec<String> = Vec::with_capacity(variaveis.len());
    for v in variaveis {
        let ok = !v.is_empty()
            && v.len() <= MAX_NOME_VARIAVEL_PROMPT
            && v.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !ok {
            return Err(invalido(
                "variaveis",
                "Variável deve ter 1 a 40 caracteres [a-z0-9_] e não começar por dígito.",
            ));
        }
        if saida.iter().any(|x| x == v) {
            return Err(invalido("variaveis", "Variável repetida no prompt."));
        }
        saida.push(v.clone());
    }
    Ok(saida)
}

/// Valida e normaliza todos os campos de um prompt novo.
pub fn validar_campos_prompt(
    nome: &str,
    resumo: Option<&str>,
    categoria: &str,
    corpo: &str,
    variaveis: Option<&[String]>,
) -> Result<CamposPromptValidados, ErroC5> {
    Ok(CamposPromptValidados {
        nome: validar_nome_prompt(nome)?,
        resumo: validar_resumo_prompt(resumo.unwrap_or(""))?,
        categoria: validar_categoria_prompt(categoria)?,
        corpo: validar_corpo_prompt(corpo)?,
        variaveis: validar_variaveis_prompt(variaveis.unwrap_or(&[]))?,
    })
}

/// `true` se `id` é de um prompt embarcado de fábrica (somente leitura).
pub fn eh_id_prompt_fabrica(id: &str) -> bool {
    id.strip_prefix(PREFIXO_ID_PROMPT_FABRICA)
        .is_some_and(|resto| {
            !resto.is_empty()
                && resto.len() <= MAX_SLUG_PROMPT
                && resto
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `true` se `id` tem a forma de prompt customizado (`prm_` + 32 hexadecimais minúsculos).
pub fn eh_id_prompt_customizado(id: &str) -> bool {
    id.strip_prefix(PREFIXO_ID_PROMPT).is_some_and(|resto| {
        resto.len() == BYTES_ID_PROMPT * 2
            && resto
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Erro `404` sem oráculo: o mesmo para id inexistente, prompt `pessoal` de outro titular e prompt
/// `equipe` de área fora do acesso.
pub fn erro_prompt_nao_encontrado() -> ErroC5 {
    ErroC5::nao_encontrado("prompts.nao_encontrado", "Prompt não encontrado.")
}

/// Recusa escrita em prompt embarcado e id mal formado antes de qualquer `SELECT`.
pub fn conferir_id_prompt_para_escrita(id: &str) -> Result<(), ErroC5> {
    if eh_id_prompt_fabrica(id) {
        return Err(ErroC5::proibido(
            "prompts.fabrica_imutavel",
            "Prompts embarcados de fábrica são somente leitura.",
        ));
    }
    if !eh_id_prompt_customizado(id) {
        return Err(erro_prompt_nao_encontrado());
    }
    Ok(())
}

/// `C5-04` para escrita num escopo: humano, aparelho `>= operacao`, `so_apps` recusado; em
/// `equipe`, papel da área com escrita e conta `administrador` (`membro`/`usuario` → `403`).
pub fn autorizar_escrita_prompt(
    ctx: &ContextoAutorizacaoC5,
    escopo: EscopoPrompt,
) -> Result<(), ErroC5> {
    validar_autorizacao_c5(
        ctx,
        TipoOperacaoC5::Mutacao,
        escopo == EscopoPrompt::Equipe,
        false,
    )?;
    if escopo == EscopoPrompt::Equipe && !ctx.papel_conta.eh_administrador() {
        return Err(ErroC5::proibido(
            "prompts.requer_admin",
            "Prompts de equipe só podem ser gerenciados por administrador.",
        ));
    }
    Ok(())
}

/// `true` se o prompt casa com `q` (sem diferenciar caixa) em slug, nome ou resumo.
pub fn prompt_casa_busca(p: &PromptPronto, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    q.is_empty()
        || p.slug.contains(&q)
        || p.nome.to_lowercase().contains(&q)
        || p.resumo.to_lowercase().contains(&q)
}
