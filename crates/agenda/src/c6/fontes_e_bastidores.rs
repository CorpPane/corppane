//! Domínio puro complementar do Caderno 6 v1.5 (`C6-04..C6-06`, `C6-12`, `C6-14`, `C6-30`):
//! - Unificação das 5 fontes de `agenda_itens`, chave canônica estável, validação de metadados
//!   (`nome`, `quando` 5 campos / intervalo, `fuso` IANA, `pasta`, `avisar`, `ligada`, `escopo`)
//!   e parser/gerador determinístico de frontmatter `.md` com round-trip e teto `64 KiB` (`C6-06`);
//! - Ciclo de vida da conta e governança (`completo -> so_apps`, suspensão, reativação,
//!   arquivamento de área e remoção/rebaixamento de membro, `C6-05`);
//! - Envelopes UDS `SO_PEERCRED` estritos (`deny_unknown_fields`) para `orq-cron` (`C6-12`) e
//!   `orq-aviso` (`C6-14`), mais controlador de taxa em memória com poda de chaves vazias,
//!   teto LRU `O(1)` amortizado e relógio estritamente fail-closed;
//! - Projeções filtradas de Visão do Time (`AUT-14`), Bastidores da Máquina (`AUT-15`) e
//!   parser seguro do Mapa Externo `_contexto/automacoes.md` (`AUT-16`, teto `256 KiB`, `M-73`);
//! - Matriz consolidada de autorização (`C6-04` + `C6-30`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::error::Error;
use std::fmt;

use nucleo_arquivos_eventos::eventos::{nome_evento_valido, padrao_valido};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::cron::cron_valido;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::c6::avisos::{
    DecisaoTaxaAviso, GravidadeAviso, JANELA_RATE_LIMIT_AVISOS_S, JANELA_SUPRESSAO_CONSOLIDADA_S,
    MAX_CHAVE_DEDUPE_CHARS, OrigemTaxaAviso, PoliticaAviso, TextoAvisoSanitizado,
    preparar_texto_aviso, validar_rota_destino,
};
use crate::c6::execucao::{
    EstadoAprovacaoScript, validar_args_argv, validar_executavel_argv, validar_teto_min,
};
use crate::c6::redacao::{
    RedatorSegredos, SINAL_M73_CONTROLE, SINAL_M73_DIRECAO, SINAL_M73_LARGURA_ZERO,
    detectar_sinais_m73, remover_controles_e_ansi, truncar_utf8_chars,
};

/// Teto anti-OOM de arquivo `.md` de rotina (`64 KiB`, `C6-06`).
pub const MAX_ARQUIVO_MD_BYTES: usize = 64 * 1024;
/// Teto do corpo (pedido) de rotina `.md` em escalares UTF-8 (`20.000` chars, `C6-06.1`).
pub const MAX_CORPO_ROTINA_MD_CHARS: usize = 20_000;
/// Limite de linhas do frontmatter YAML de rotina `.md` (anti-DoS).
pub const MAX_LINHAS_FRONTMATTER_MD: usize = 64;

/// Teto de envelope JSON recebido pela CLI `orq-cron` via UDS (`64 KiB`, `C6-12`).
pub const MAX_ENVELOPE_ORQ_CRON_BYTES: usize = 64 * 1024;
/// Teto de envelope JSON recebido pela CLI `orq-aviso` via UDS (`8 KiB`, `C6-14.2`).
pub const MAX_ENVELOPE_ORQ_AVISO_BYTES: usize = 8 * 1024;

/// Teto anti-OOM do arquivo de mapa externo `_contexto/automacoes.md` (`256 KiB`, `AUT-16`).
pub const MAX_MAPA_EXTERNO_BYTES: usize = 256 * 1024;
/// Teto de entradas extraídas do mapa externo (anti-DoS).
pub const MAX_ENTRADAS_MAPA_EXTERNO: usize = 1_000;

/// Limites de metadados de `agenda_itens` (`C6-06`).
pub const MAX_ID_AGENDA_BYTES: usize = 64;
pub const MAX_SLUG_AGENDA_BYTES: usize = 64;
pub const MAX_NOME_AGENDA_CHARS: usize = 80;
pub const MAX_FUSO_IANA_BYTES: usize = 64;
pub const MAX_PASTA_REL_BYTES: usize = 512;
pub const MAX_APP_SLUG_BYTES: usize = 32;
pub const MAX_EVENTO_AGENDA_BYTES: usize = 90;
pub const MAX_APP_TIMERS_ATIVOS: usize = 10;
pub const MAX_AGENDADOS_POR_PESSOA: usize = 60;
pub const MAX_AGENDADOS_POR_CONVERSA: usize = 5;
pub const INTERVALO_MIN_AGENDADO: u32 = 60;
pub const INTERVALO_MAX_AGENDADO: u32 = 43_200;
pub const INTERVALO_MIN_APP_TIMER: u32 = 1;
pub const HORIZONTE_MAX_AGENTE_S: i64 = 90 * 86_400;
pub const HORIZONTE_MAX_HUMANO_S: i64 = 366 * 86_400;
pub const ANTECEDENCIA_MIN_AGENTE_S: i64 = 300;

/// Cache de leitura de bastidores da máquina (`30 s`, `C6-12.3`).
pub const CACHE_BASTIDORES_TTL_S: i64 = 30;
/// Teto de descrição sanitizada em bastidores (`AUT-15`).
pub const MAX_DESCRICAO_BASTIDOR_CHARS: usize = 200;

/// Códigos de saída determinísticos das CLIs `orq-cron` e `orq-aviso` (`C6-12`, `C6-14`).
pub const CLI_EXIT_OK: i32 = 0;
pub const CLI_EXIT_ARGUMENTO_INVALIDO: i32 = 2;
pub const CLI_EXIT_PERMISSAO_RECUSADA: i32 = 3;
pub const CLI_EXIT_LIMITE_TAXA: i32 = 4;
pub const CLI_EXIT_SERVICO_INDISPONIVEL: i32 = 5;

/// Capacidade padrão do controlador de taxa LRU em memória.
pub const CAPACIDADE_PADRAO_TAXA_LRU: usize = 4_096;

/// Escopo explícito exigido para ator de serviço disparar script aprovado (`C6-30`).
pub const ESCOPO_SERVICO_AGENDADOR_INTERNO: &str = "agenda:agendador_interno";

const REGIOES_IANA_VALIDAS: &[&str] = &[
    "Africa",
    "America",
    "Antarctica",
    "Arctic",
    "Asia",
    "Atlantic",
    "Australia",
    "Etc",
    "Europe",
    "Indian",
    "Pacific",
];

// =============================================================================
// Erro tipado de domínio
// =============================================================================

/// Erro determinístico de validação/autorização para `fontes_e_bastidores`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroFonteBastidorC6 {
    pub codigo: String,
    pub mensagem: String,
    pub status_http: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codigo_saida_cli: Option<i32>,
    pub registrar_auditoria: bool,
}

impl ErroFonteBastidorC6 {
    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 400,
            codigo_saida_cli: Some(CLI_EXIT_ARGUMENTO_INVALIDO),
            registrar_auditoria: false,
        }
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 401,
            codigo_saida_cli: Some(CLI_EXIT_PERMISSAO_RECUSADA),
            registrar_auditoria: true,
        }
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 403,
            codigo_saida_cli: Some(CLI_EXIT_PERMISSAO_RECUSADA),
            registrar_auditoria: true,
        }
    }

    pub fn somente_apps() -> Self {
        Self::proibido(
            "acesso.somente_apps",
            "Conta em modo somente apps não possui acesso a esta operação.",
        )
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 404,
            codigo_saida_cli: Some(CLI_EXIT_ARGUMENTO_INVALIDO),
            registrar_auditoria: false,
        }
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 409,
            codigo_saida_cli: Some(CLI_EXIT_ARGUMENTO_INVALIDO),
            registrar_auditoria: false,
        }
    }

    pub fn muito_grande(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 413,
            codigo_saida_cli: Some(CLI_EXIT_ARGUMENTO_INVALIDO),
            registrar_auditoria: false,
        }
    }

    pub fn limitado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 429,
            codigo_saida_cli: Some(CLI_EXIT_LIMITE_TAXA),
            registrar_auditoria: true,
        }
    }
}

impl fmt::Display for ErroFonteBastidorC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (HTTP {}): {}",
            self.codigo, self.status_http, self.mensagem
        )
    }
}

impl Error for ErroFonteBastidorC6 {}

impl From<ErroFonteBastidorC6> for Recusa {
    fn from(erro: ErroFonteBastidorC6) -> Self {
        match erro.status_http {
            401 => Recusa::nao_autenticado(erro.mensagem),
            403 => Recusa::proibido(erro.mensagem),
            404 => Recusa::nao_encontrado(erro.mensagem),
            409 => Recusa::conflito(erro.mensagem),
            _ => Recusa::entrada_invalida(erro.mensagem),
        }
    }
}

// =============================================================================
// C6-06 — Unificação das 5 fontes de `agenda_itens` e validações de metadados
// =============================================================================

/// Enum fechado das 5 fontes unificadas de `agenda_itens` (`C6-06`):
/// 1. `RotinaAgente`: rotina `.md` de agente (`rotinas_so` + `.md` sincronizado);
/// 2. `Script`: script/cron sem agente (`orq-cron`);
/// 3. `Agendado`: lembrete/agendamento de conversa (`agendados`);
/// 4. `AppTimer`: rotina/timer periódico declarado em app hospedado (`APP-24`);
/// 5. `GatilhoWebhook`: gatilho externo/webhook ou rotina reativa de sistema (`047`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FonteAgenda {
    RotinaAgente,
    Script,
    Agendado,
    AppTimer,
    GatilhoWebhook,
}

impl FonteAgenda {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RotinaAgente => "rotina_agente",
            Self::Script => "script",
            Self::Agendado => "agendado",
            Self::AppTimer => "app_timer",
            Self::GatilhoWebhook => "gatilho_webhook",
        }
    }

    pub const fn todas() -> [Self; 5] {
        [
            Self::RotinaAgente,
            Self::Script,
            Self::Agendado,
            Self::AppTimer,
            Self::GatilhoWebhook,
        ]
    }

    pub const fn exige_autoridade_app(self) -> bool {
        matches!(self, Self::GatilhoWebhook | Self::AppTimer)
    }
}

/// Autoridade gravada no item de agenda (`agenda_itens.autoridade`, nunca `"pessoa"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoridadeAgenda {
    Rotina,
    App,
}

impl AutoridadeAgenda {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rotina => "rotina",
            Self::App => "app",
        }
    }
}

/// Escopo de titularidade de um item de agenda (pessoal vs área/time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoItemAgenda {
    #[default]
    Pessoal,
    Area,
}

impl EscopoItemAgenda {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Area => "area",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ErroFonteBastidorC6> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pessoal" => Ok(Self::Pessoal),
            "area" | "área" | "time" => Ok(Self::Area),
            _ => Err(ErroFonteBastidorC6::invalido(
                "agenda.escopo_invalido",
                "escopo deve ser 'pessoal' ou 'area'.",
            )),
        }
    }
}

/// Dono de execução na virada gradual (`agenda_itens.dono_motor`, `C6-07.3`, `C6-27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DonoMotor {
    #[default]
    Novo,
    Antigo,
    Pausado,
}

impl DonoMotor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Novo => "novo",
            Self::Antigo => "antigo",
            Self::Pausado => "pausado",
        }
    }
}

/// Especificação de disparo validada (`quando`: cron 5 campos, intervalo em minutos, pontual ou evento).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo_quando", rename_all = "snake_case")]
pub enum QuandoAgenda {
    Cron { expressao: String },
    IntervaloMin { minutos: u32 },
    Pontual { quando_epoch_s: i64 },
    Evento { nome_evento: String },
}

impl QuandoAgenda {
    /// Formata de modo determinístico para o campo `quando` do frontmatter `.md`.
    pub fn como_texto_frontmatter(&self) -> String {
        match self {
            Self::Cron { expressao } => expressao.clone(),
            Self::IntervaloMin { minutos } => format!("intervalo:{minutos}m"),
            Self::Pontual { quando_epoch_s } => format!("pontual:{quando_epoch_s}"),
            Self::Evento { nome_evento } => format!("evento:{nome_evento}"),
        }
    }

    /// Interpreta uma string `quando` (expressão cron 5 campos, `intervalo:<N>m`,
    /// `pontual:<epoch_s>` ou `evento:<padrao>`).
    pub fn parse_frontmatter(bruto: &str) -> Result<Self, ErroFonteBastidorC6> {
        garantir_sem_m73_nem_controle(bruto, "quando")?;
        let s = bruto.trim();
        if s.is_empty() {
            return Err(ErroFonteBastidorC6::invalido(
                "agenda.quando_vazio",
                "Campo 'quando' é obrigatório.",
            ));
        }

        if let Some(resto) = s.strip_prefix("intervalo:") {
            let num_str = resto.strip_suffix('m').unwrap_or(resto);
            let minutos = num_str.parse::<u32>().map_err(|_| {
                ErroFonteBastidorC6::invalido(
                    "agenda.quando_intervalo_invalido",
                    "Intervalo em 'quando' deve ser um inteiro positivo em minutos.",
                )
            })?;
            if !(INTERVALO_MIN_APP_TIMER..=INTERVALO_MAX_AGENDADO).contains(&minutos) {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.quando_intervalo_faixa",
                    format!(
                        "Intervalo em 'quando' deve estar entre {INTERVALO_MIN_APP_TIMER} e {INTERVALO_MAX_AGENDADO} minutos."
                    ),
                ));
            }
            return Ok(Self::IntervaloMin { minutos });
        }

        if let Some(resto) = s.strip_prefix("pontual:") {
            let epoch_s = resto.parse::<i64>().map_err(|_| {
                ErroFonteBastidorC6::invalido(
                    "agenda.quando_pontual_invalido",
                    "Timestamp em 'pontual:<epoch_s>' inválido.",
                )
            })?;
            if epoch_s <= 0 {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.quando_pontual_invalido",
                    "Timestamp em 'pontual:<epoch_s>' deve ser positivo.",
                ));
            }
            return Ok(Self::Pontual {
                quando_epoch_s: epoch_s,
            });
        }

        if s.starts_with("evento:") {
            let Some(evento) = bruto.strip_prefix("evento:") else {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.evento_invalido",
                    "evento não pode conter espaços nas extremidades.",
                ));
            };
            validar_padrao_evento_agenda(evento, "evento")?;
            return Ok(Self::Evento {
                nome_evento: evento.to_owned(),
            });
        }

        // Normaliza espaços internos da expressão cron de 5 campos.
        let partes: Vec<&str> = s.split_whitespace().collect();
        if partes.len() != 5 {
            return Err(ErroFonteBastidorC6::invalido(
                "agenda.cron_invalido",
                "Expressão cron em 'quando' deve conter exatamente 5 campos.",
            ));
        }
        let normalizada = partes.join(" ");
        if !cron_valido(&normalizada) {
            return Err(ErroFonteBastidorC6::invalido(
                "agenda.cron_invalido",
                "Expressão cron de 5 campos inválida.",
            ));
        }
        Ok(Self::Cron {
            expressao: normalizada,
        })
    }

    /// Verifica se este `QuandoAgenda` casa com o evento concreto `evento_emitido`
    /// (nome exato ou família com sufixo `.*`). Retorna `false` para agendamentos por horário.
    pub fn casa_evento(&self, evento_emitido: &str) -> bool {
        match self {
            Self::Evento { nome_evento } => evento_casa_padrao(nome_evento, evento_emitido),
            Self::Cron { .. } | Self::IntervaloMin { .. } | Self::Pontual { .. } => false,
        }
    }
}

/// Valida padrão de evento de agenda (`C6-06`): aceita nome exato (`entrega.no_ar`) ou família
/// com sufixo `.*` (`entrega.*`, `externo.github.*`), recusando `*` solto/duplo/no meio,
/// espaços, caracteres de controle e sinais `M-73`.
pub fn validar_padrao_evento_agenda(valor: &str, campo: &str) -> Result<(), ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(valor, campo)?;
    if valor.is_empty() || valor.len() > MAX_EVENTO_AGENDA_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            format!("agenda.{campo}_tamanho"),
            format!("{campo} deve ter entre 1 e {MAX_EVENTO_AGENDA_BYTES} bytes."),
        ));
    }
    if !padrao_valido(valor) {
        return Err(ErroFonteBastidorC6::invalido(
            format!("agenda.{campo}_invalido"),
            format!(
                "{campo} inválido: informe nome exato (ex.: entrega.no_ar) ou família com sufixo '.*' (ex.: entrega.*)."
            ),
        ));
    }
    Ok(())
}

/// Verifica se um nome de evento concreto emitido (`dominio.acontecimento`) casa com o padrão
/// de agenda (`entrega.no_ar` exato ou família `entrega.*` por prefixo de segmento).
/// Falha fechado (`false`) quando o padrão ou o evento concreto não são válidos.
pub fn evento_casa_padrao(padrao: &str, evento_emitido: &str) -> bool {
    if padrao.len() > MAX_EVENTO_AGENDA_BYTES
        || evento_emitido.len() > MAX_EVENTO_AGENDA_BYTES
        || !padrao_valido(padrao)
        || !nome_evento_valido(evento_emitido)
    {
        return false;
    }
    if let Some(base) = padrao.strip_suffix(".*") {
        evento_emitido
            .strip_prefix(base)
            .is_some_and(|resto| resto.starts_with('.') && resto.len() > 1)
    } else {
        padrao == evento_emitido
    }
}

/// Gera os até 4 valores exatos de `agenda_itens.cron_expr` (`evento:<padrao>`) capazes de casar
/// o evento concreto `evento_emitido` (nome exato + famílias `.*` por segmento).
pub(crate) fn padroes_candidatos_evento_cron(
    evento_emitido: &str,
) -> Result<[String; 4], ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(evento_emitido, "evento")?;
    if evento_emitido.is_empty() || evento_emitido.len() > MAX_EVENTO_AGENDA_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.evento_tamanho",
            format!("evento deve ter entre 1 e {MAX_EVENTO_AGENDA_BYTES} bytes."),
        ));
    }
    if !nome_evento_valido(evento_emitido) {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.evento_invalido",
            "evento concreto inválido: informe nome sem coringa (ex.: entrega.no_ar).",
        ));
    }
    let exato = format!("evento:{evento_emitido}");
    let mut candidatos = [exato.clone(), exato.clone(), exato.clone(), exato];
    let mut idx = 1usize;
    for (pos, byte) in evento_emitido.bytes().enumerate() {
        if byte == b'.'
            && let Some(prefixo) = evento_emitido.get(..pos)
            && let Some(slot) = candidatos.get_mut(idx)
        {
            *slot = format!("evento:{prefixo}.*");
            idx += 1;
        }
    }
    Ok(candidatos)
}

/// Chave canônica estável de um item de `agenda_itens`: `<tipo>:<pessoa>:<slug>` + hash SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChaveCanonicaAgenda {
    pub fonte: FonteAgenda,
    pub pessoa: String,
    pub slug: String,
    pub chave: String,
    pub hash_sha256: String,
}

impl ChaveCanonicaAgenda {
    /// Constrói e valida a chave canônica estável para `(fonte, pessoa, slug)` (`UNIQUE(pessoa, tipo, slug)`).
    pub fn construir(
        fonte: FonteAgenda,
        pessoa: &str,
        slug: &str,
    ) -> Result<Self, ErroFonteBastidorC6> {
        validar_identificador_simples(pessoa, "pessoa", 1, 64)?;
        validar_slug_agenda(slug)?;
        let chave = format!("{}:{}:{}", fonte.as_str(), pessoa, slug);
        let hash_sha256 = sha256_hex(chave.as_bytes());
        Ok(Self {
            fonte,
            pessoa: pessoa.to_owned(),
            slug: slug.to_owned(),
            chave,
            hash_sha256,
        })
    }
}

/// Metadados validados de um item unificado em `agenda_itens` (`C6-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosItemAgenda {
    pub fonte: FonteAgenda,
    pub chave_canonica: ChaveCanonicaAgenda,
    pub nome: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub pasta_rel: Option<String>,
    pub avisar: PoliticaAviso,
    pub ligada: bool,
    pub escopo: EscopoItemAgenda,
    pub area_id: Option<String>,
    pub app_slug: Option<String>,
    pub autoridade: AutoridadeAgenda,
    pub teto_min: u16,
    pub de_agente: bool,
}

/// Entrada bruta para validação de metadados unificados de `agenda_itens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaMetadadosAgenda {
    pub fonte: FonteAgenda,
    pub pessoa: String,
    pub slug: String,
    pub nome: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub pasta_rel: Option<String>,
    pub avisar: PoliticaAviso,
    pub ligada: bool,
    pub escopo: EscopoItemAgenda,
    pub area_id: Option<String>,
    pub app_slug: Option<String>,
    pub autoridade: AutoridadeAgenda,
    pub teto_min: Option<u16>,
    pub de_agente: bool,
}

/// Valida integralmente os metadados de um item das 5 fontes unificadas (`C6-06`).
pub fn validar_metadados_item_agenda(
    entrada: &EntradaMetadadosAgenda,
    agora_s: Option<i64>,
) -> Result<MetadadosItemAgenda, ErroFonteBastidorC6> {
    let chave_canonica =
        ChaveCanonicaAgenda::construir(entrada.fonte, &entrada.pessoa, &entrada.slug)?;
    let nome = validar_nome_agenda(&entrada.nome)?;
    let fuso = validar_fuso_iana(&entrada.fuso)?;

    if entrada.escopo == EscopoItemAgenda::Area && entrada.area_id.is_none() {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.area_obrigatoria",
            "Item com escopo 'area' exige 'area_id' preenchido.",
        ));
    }
    if let Some(area_id) = &entrada.area_id {
        validar_identificador_simples(area_id, "area_id", 1, 64)?;
    }

    let pasta_rel = match &entrada.pasta_rel {
        Some(p) if !p.trim().is_empty() => Some(validar_pasta_relativa(p, false)?),
        _ => None,
    };

    // Validação geral de todas as variantes de `quando` para todas as 5 fontes (`C6-06`).
    validar_quando_geral(&entrada.quando)?;

    // Validação específica por fonte (`C6-06.1..5`).
    if entrada.fonte.exige_autoridade_app() && entrada.autoridade != AutoridadeAgenda::App {
        return Err(ErroFonteBastidorC6::proibido(
            "agenda.autoridade_app_obrigatoria",
            format!(
                "{} deve possuir obrigatoriamente autoridade = 'app'.",
                entrada.fonte.as_str()
            ),
        ));
    }

    let eh_app_timer = entrada.fonte == FonteAgenda::AppTimer;
    let teto_min = validar_teto_min(entrada.teto_min, eh_app_timer)
        .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;

    match entrada.fonte {
        FonteAgenda::GatilhoWebhook => {}
        FonteAgenda::AppTimer => {
            let Some(app_slug) = &entrada.app_slug else {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.app_slug_obrigatorio",
                    "app_timer exige app_slug preenchido.",
                ));
            };
            validar_app_slug(app_slug)?;
            if let QuandoAgenda::IntervaloMin { minutos } = entrada.quando
                && !(INTERVALO_MIN_APP_TIMER..=INTERVALO_MAX_AGENDADO).contains(&minutos)
            {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.app_timer_intervalo",
                    "app_timer aceita intervalo mínimo de 1 minuto (60 s).",
                ));
            }
        }
        FonteAgenda::Agendado => match &entrada.quando {
            QuandoAgenda::IntervaloMin { minutos } => {
                if !(INTERVALO_MIN_AGENDADO..=INTERVALO_MAX_AGENDADO).contains(minutos) {
                    return Err(ErroFonteBastidorC6::invalido(
                        "agenda.agendado_intervalo_invalido",
                        format!(
                            "agendado recorrente aceita intervalo entre {INTERVALO_MIN_AGENDADO} e {INTERVALO_MAX_AGENDADO} minutos."
                        ),
                    ));
                }
            }
            QuandoAgenda::Pontual { quando_epoch_s } => {
                if let Some(agora) = agora_s {
                    let delta = quando_epoch_s.saturating_sub(agora);
                    if entrada.de_agente {
                        if delta < ANTECEDENCIA_MIN_AGENTE_S {
                            return Err(ErroFonteBastidorC6::invalido(
                                "agenda.agendado_antecedencia_agente",
                                "agendado criado por agente exige antecedência mínima de 5 minutos.",
                            ));
                        }
                        if delta > HORIZONTE_MAX_AGENTE_S {
                            return Err(ErroFonteBastidorC6::invalido(
                                "agenda.agendado_horizonte_agente",
                                "agendado criado por agente tem horizonte máximo de 90 dias.",
                            ));
                        }
                    } else if delta > HORIZONTE_MAX_HUMANO_S {
                        return Err(ErroFonteBastidorC6::invalido(
                            "agenda.agendado_horizonte_humano",
                            "agendado tem horizonte máximo de 366 dias.",
                        ));
                    }
                }
            }
            QuandoAgenda::Cron { .. } | QuandoAgenda::Evento { .. } => {}
        },
        FonteAgenda::RotinaAgente | FonteAgenda::Script => {}
    }

    if let Some(app_slug) = &entrada.app_slug
        && !eh_app_timer
    {
        validar_app_slug(app_slug)?;
    }

    Ok(MetadadosItemAgenda {
        fonte: entrada.fonte,
        chave_canonica,
        nome,
        quando: entrada.quando.clone(),
        fuso,
        pasta_rel,
        avisar: entrada.avisar,
        ligada: entrada.ligada,
        escopo: entrada.escopo,
        area_id: entrada.area_id.clone(),
        app_slug: entrada.app_slug.clone(),
        autoridade: entrada.autoridade,
        teto_min,
        de_agente: entrada.de_agente,
    })
}

pub(crate) fn validar_quando_geral(quando: &QuandoAgenda) -> Result<(), ErroFonteBastidorC6> {
    match quando {
        QuandoAgenda::Cron { expressao } => {
            garantir_sem_m73_nem_controle(expressao, "quando")?;
            let partes: Vec<&str> = expressao.split_whitespace().collect();
            if partes.len() != 5 || !cron_valido(&partes.join(" ")) {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.cron_invalido",
                    "Expressão cron de 5 campos inválida.",
                ));
            }
            Ok(())
        }
        QuandoAgenda::IntervaloMin { minutos } => {
            if !(INTERVALO_MIN_APP_TIMER..=INTERVALO_MAX_AGENDADO).contains(minutos) {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.quando_intervalo_faixa",
                    format!(
                        "Intervalo em 'quando' deve estar entre {INTERVALO_MIN_APP_TIMER} e {INTERVALO_MAX_AGENDADO} minutos."
                    ),
                ));
            }
            Ok(())
        }
        QuandoAgenda::Pontual { quando_epoch_s } => {
            if *quando_epoch_s <= 0 {
                return Err(ErroFonteBastidorC6::invalido(
                    "agenda.quando_pontual_invalido",
                    "Timestamp pontual deve ser positivo.",
                ));
            }
            Ok(())
        }
        QuandoAgenda::Evento { nome_evento } => {
            validar_padrao_evento_agenda(nome_evento, "nome_evento")
        }
    }
}

/// Planeja sincronia atômica de `app_timer` (`C6-06.4`, `TC6-15`):
/// desativa primeiro os removidos antes de ativar os novos, recusando `> 10` ativos por app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoSincroniaAppTimers {
    pub app_slug: String,
    pub desativar_primeiro: Vec<String>,
    pub upsert_ativos: Vec<String>,
    pub total_ativos_final: usize,
}

pub fn planejar_sincronia_app_timers(
    app_slug: &str,
    slugs_ativos_atuais: &[String],
    slugs_desejados_ativos: &[String],
) -> Result<PlanoSincroniaAppTimers, ErroFonteBastidorC6> {
    validar_app_slug(app_slug)?;
    let mut desejados_unicos = BTreeSet::new();
    for slug in slugs_desejados_ativos {
        validar_slug_agenda(slug)?;
        if !desejados_unicos.insert(slug.clone()) {
            return Err(ErroFonteBastidorC6::invalido(
                "app_timer.slug_duplicado",
                format!("Timer duplicado '{slug}' no manifesto do app '{app_slug}'."),
            ));
        }
    }
    if desejados_unicos.len() > MAX_APP_TIMERS_ATIVOS {
        return Err(ErroFonteBastidorC6::invalido(
            "app_timer.limite_por_app",
            format!("Cada app pode declarar no máximo {MAX_APP_TIMERS_ATIVOS} timers ativos."),
        ));
    }

    let mut desativar_primeiro = Vec::new();
    for atual in slugs_ativos_atuais {
        if !desejados_unicos.contains(atual) {
            desativar_primeiro.push(atual.clone());
        }
    }
    desativar_primeiro.sort();
    desativar_primeiro.dedup();

    let upsert_ativos: Vec<String> = desejados_unicos.into_iter().collect();
    let total_ativos_final = upsert_ativos.len();
    Ok(PlanoSincroniaAppTimers {
        app_slug: app_slug.to_owned(),
        desativar_primeiro,
        upsert_ativos,
        total_ativos_final,
    })
}

/// Valida teto de agendados ativos por pessoa (`60`) e por conversa (`5`) (`C6-06.2`).
pub fn validar_tetos_agendados(
    ativos_na_pessoa: usize,
    ativos_na_conversa: usize,
) -> Result<(), ErroFonteBastidorC6> {
    if ativos_na_pessoa >= MAX_AGENDADOS_POR_PESSOA {
        return Err(ErroFonteBastidorC6::limitado(
            "agendado.limite_por_pessoa",
            format!("Limite de {MAX_AGENDADOS_POR_PESSOA} agendados ativos por pessoa atingido."),
        ));
    }
    if ativos_na_conversa >= MAX_AGENDADOS_POR_CONVERSA {
        return Err(ErroFonteBastidorC6::limitado(
            "agendado.limite_por_conversa",
            format!(
                "Limite de {MAX_AGENDADOS_POR_CONVERSA} agendados ativos por conversa atingido."
            ),
        ));
    }
    Ok(())
}

// =============================================================================
// C6-06.1 — Parser e Gerador Determinístico de Frontmatter `.md` de Rotinas
// =============================================================================

/// Estrutura canônica de uma rotina `.md` (`C6-06.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotinaMarkdown {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub nome: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub agente: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modelo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esforco: Option<String>,
    pub pasta_rel: String,
    pub escopo: EscopoItemAgenda,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    pub avisar: PoliticaAviso,
    pub ligada: bool,
    pub corpo: String,
    pub sinais_texto_corpo: Vec<String>,
    pub sha256_conteudo: String,
}

/// Decisão pura de sincronização entre arquivo `.md` em disco e `agenda_itens` (`C6-06.1`, `TC6-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "acao", rename_all = "snake_case")]
pub enum DecisaoSincroniaMd {
    SemAlteracao {
        sha256: String,
    },
    Atualizar {
        rotina: Box<RotinaMarkdown>,
        novo_sha256: String,
    },
    PreservarAnteriorEAvisar {
        motivo_codigo: String,
        motivo_mensagem: String,
        chave_dedupe_aviso: String,
    },
}

/// Analisa um arquivo `.md` de rotina com frontmatter YAML fechado (`C6-06.1`):
/// - Recusa `> 64 KiB` (anti-OOM) e UTF-8 inválido;
/// - Recusa campos desconhecidos (incluindo campos perigosos como `comando`, `shell`, `env`, `autoridade`),
///   campos duplicados, sintaxe YAML perigosa (`&`, `*`, `<<`, `!!`), travessia `..`, `\` e controles/`M-73`;
/// - Preserva o corpo exato em round-trip (verificando `1..=20.000` chars UTF-8).
pub fn parsear_rotina_md(bytes: &[u8]) -> Result<RotinaMarkdown, ErroFonteBastidorC6> {
    if bytes.len() > MAX_ARQUIVO_MD_BYTES {
        return Err(ErroFonteBastidorC6::muito_grande(
            "rotina_md.muito_grande",
            format!("Arquivo de rotina .md excede o limite de {MAX_ARQUIVO_MD_BYTES} bytes."),
        ));
    }
    let texto = std::str::from_utf8(bytes).map_err(|_| {
        ErroFonteBastidorC6::invalido(
            "rotina_md.utf8_invalido",
            "Arquivo de rotina .md contém sequência UTF-8 inválida.",
        )
    })?;

    let normalizado = texto.replace("\r\n", "\n");
    let sha256_conteudo = sha256_hex(normalizado.as_bytes());

    let Some(apos_abertura) = normalizado.strip_prefix("---\n") else {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.frontmatter_ausente",
            "Arquivo de rotina .md deve iniciar com frontmatter '---'.",
        ));
    };

    // Procura a linha de fechamento `---` (ou `---\n`) de forma linear sem fatiamento inseguro.
    let mut linhas_fm: Vec<&str> = Vec::new();
    let mut resto_corpo: Option<&str> = None;
    let mut restante = apos_abertura;
    loop {
        if let Some((linha, depois)) = restante.split_once('\n') {
            if linha == "---" {
                resto_corpo = Some(depois);
                break;
            }
            linhas_fm.push(linha);
            if linhas_fm.len() > MAX_LINHAS_FRONTMATTER_MD {
                return Err(ErroFonteBastidorC6::invalido(
                    "rotina_md.frontmatter_muito_longo",
                    format!("Frontmatter de rotina .md excede {MAX_LINHAS_FRONTMATTER_MD} linhas."),
                ));
            }
            restante = depois;
        } else {
            if restante == "---" {
                resto_corpo = Some("");
            }
            break;
        }
    }

    let Some(corpo) = resto_corpo else {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.frontmatter_nao_fechado",
            "Frontmatter de rotina .md não possui delimitador de fechamento '---'.",
        ));
    };

    let mut campos: BTreeMap<String, String> = BTreeMap::new();
    for linha in linhas_fm {
        let trimmed = linha.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        garantir_sem_m73_nem_controle(linha, "frontmatter")?;
        if linha.starts_with(' ') || linha.starts_with('\t') || trimmed.starts_with('-') {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.yaml_estruturado_proibido",
                "Frontmatter aceita apenas pares escalares simples 'chave: valor'.",
            ));
        }

        let Some((chave_bruta, valor_bruto)) = linha.split_once(':') else {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.linha_invalida",
                "Linha inválida no frontmatter: esperado 'chave: valor'.",
            ));
        };
        let chave = chave_bruta.trim();
        if chave.is_empty()
            || !chave
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
        {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.chave_invalida",
                format!("Chave de frontmatter inválida: '{chave}'."),
            ));
        }

        let chave_canonica = match chave {
            "id" | "nome" | "quando" | "fuso" | "agente" | "modelo" | "esforco" | "pasta_rel"
            | "escopo" | "area_id" | "avisar" | "ligada" => chave,
            "pasta" => "pasta_rel",
            "espaco" => "escopo",
            _ => {
                return Err(ErroFonteBastidorC6::invalido(
                    "rotina_md.campo_desconhecido",
                    format!("Campo não permitido no frontmatter de rotina: '{chave}'."),
                ));
            }
        };

        if campos.contains_key(chave_canonica) {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.chave_duplicada",
                format!("Campo duplicado no frontmatter: '{chave_canonica}'."),
            ));
        }

        let valor = decodificar_valor_escalar_yaml(valor_bruto)?;
        garantir_sem_m73_nem_controle(&valor, chave_canonica)?;
        campos.insert(chave_canonica.to_owned(), valor);
    }

    let id = match campos.get("id") {
        Some(v) => {
            validar_identificador_simples(v, "id", 1, MAX_ID_AGENDA_BYTES)?;
            Some(v.clone())
        }
        None => None,
    };

    let nome_bruto = campos.get("nome").ok_or_else(|| {
        ErroFonteBastidorC6::invalido("rotina_md.nome_ausente", "Campo 'nome' é obrigatório.")
    })?;
    let nome = validar_nome_agenda(nome_bruto)?;

    let quando_bruto = campos.get("quando").ok_or_else(|| {
        ErroFonteBastidorC6::invalido("rotina_md.quando_ausente", "Campo 'quando' é obrigatório.")
    })?;
    let quando = QuandoAgenda::parse_frontmatter(quando_bruto)?;

    let fuso = match campos.get("fuso") {
        Some(v) => validar_fuso_iana(v)?,
        None => "UTC".to_owned(),
    };

    let agente = campos
        .get("agente")
        .ok_or_else(|| {
            ErroFonteBastidorC6::invalido(
                "rotina_md.agente_ausente",
                "Campo 'agente' é obrigatório.",
            )
        })?
        .clone();
    validar_identificador_simples(&agente, "agente", 1, 64)?;

    let modelo = match campos.get("modelo") {
        Some(v) if !v.is_empty() => {
            validar_texto_simples_sem_controle(v, "modelo", 1, 128)?;
            Some(v.clone())
        }
        _ => None,
    };

    let esforco = match campos.get("esforco") {
        Some(v) if !v.is_empty() => {
            validar_identificador_simples(v, "esforco", 1, 32)?;
            Some(v.clone())
        }
        _ => None,
    };

    let pasta_bruta = campos.get("pasta_rel").ok_or_else(|| {
        ErroFonteBastidorC6::invalido(
            "rotina_md.pasta_ausente",
            "Campo 'pasta_rel' (ou 'pasta') é obrigatório.",
        )
    })?;
    let pasta_rel = validar_pasta_relativa(pasta_bruta, false)?;

    let escopo = match campos.get("escopo") {
        Some(v) => EscopoItemAgenda::parse(v)?,
        None => EscopoItemAgenda::Pessoal,
    };

    let area_id = match campos.get("area_id") {
        Some(v) if !v.is_empty() => {
            validar_identificador_simples(v, "area_id", 1, 64)?;
            Some(v.clone())
        }
        _ => None,
    };
    if escopo == EscopoItemAgenda::Area && area_id.is_none() {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.area_obrigatoria",
            "Rotina com escopo 'area' exige 'area_id'.",
        ));
    }

    let avisar = match campos.get("avisar") {
        Some(v) => PoliticaAviso::parse(v)
            .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?,
        None => PoliticaAviso::QuandoPrecisar,
    };

    let ligada = match campos.get("ligada") {
        Some(v) => parse_booleano_frontmatter(v)?,
        None => true,
    };

    if corpo.trim().is_empty() {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.corpo_vazio",
            "Pedido da rotina .md não pode ser vazio.",
        ));
    }
    let chars_corpo = corpo.chars().count();
    if chars_corpo > MAX_CORPO_ROTINA_MD_CHARS {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.corpo_muito_longo",
            format!("Pedido da rotina .md excede {MAX_CORPO_ROTINA_MD_CHARS} caracteres."),
        ));
    }
    let sinais_texto_corpo = detectar_sinais_m73_strings(corpo);

    Ok(RotinaMarkdown {
        id,
        nome,
        quando,
        fuso,
        agente,
        modelo,
        esforco,
        pasta_rel,
        escopo,
        area_id,
        avisar,
        ligada,
        corpo: corpo.to_owned(),
        sinais_texto_corpo,
        sha256_conteudo,
    })
}

/// Gera a representação `.md` determinística de uma [`RotinaMarkdown`] preservando o corpo em
/// round-trip e garantindo que o arquivo gerado respeita o teto de `64 KiB` (`C6-06.1`).
pub fn gerar_rotina_md(rotina: &RotinaMarkdown) -> Result<String, ErroFonteBastidorC6> {
    if let Some(id) = &rotina.id {
        validar_identificador_simples(id, "id", 1, MAX_ID_AGENDA_BYTES)?;
    }
    let nome = validar_nome_agenda(&rotina.nome)?;
    let fuso = validar_fuso_iana(&rotina.fuso)?;
    validar_identificador_simples(&rotina.agente, "agente", 1, 64)?;
    if let Some(modelo) = &rotina.modelo {
        validar_texto_simples_sem_controle(modelo, "modelo", 1, 128)?;
    }
    if let Some(esforco) = &rotina.esforco {
        validar_identificador_simples(esforco, "esforco", 1, 32)?;
    }
    let pasta_rel = validar_pasta_relativa(&rotina.pasta_rel, false)?;
    if rotina.escopo == EscopoItemAgenda::Area && rotina.area_id.is_none() {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.area_obrigatoria",
            "Rotina com escopo 'area' exige 'area_id'.",
        ));
    }
    if let Some(area_id) = &rotina.area_id {
        validar_identificador_simples(area_id, "area_id", 1, 64)?;
    }
    if rotina.corpo.trim().is_empty() {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.corpo_vazio",
            "Pedido da rotina .md não pode ser vazio.",
        ));
    }
    if rotina.corpo.chars().count() > MAX_CORPO_ROTINA_MD_CHARS {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.corpo_muito_longo",
            format!("Pedido da rotina .md excede {MAX_CORPO_ROTINA_MD_CHARS} caracteres."),
        ));
    }
    let quando_txt = rotina.quando.como_texto_frontmatter();
    // Revalida o `quando` antes de emitir para garantir round-trip determinístico.
    let _ = QuandoAgenda::parse_frontmatter(&quando_txt)?;

    let mut out = String::new();
    out.push_str("---\n");
    if let Some(id) = &rotina.id {
        out.push_str(&format!("id: {}\n", codificar_valor_yaml_seguro(id)));
    }
    out.push_str(&format!("nome: {}\n", codificar_valor_yaml_seguro(&nome)));
    out.push_str(&format!(
        "quando: {}\n",
        codificar_valor_yaml_seguro(&quando_txt)
    ));
    out.push_str(&format!("fuso: {}\n", codificar_valor_yaml_seguro(&fuso)));
    out.push_str(&format!(
        "agente: {}\n",
        codificar_valor_yaml_seguro(&rotina.agente)
    ));
    if let Some(modelo) = &rotina.modelo {
        out.push_str(&format!(
            "modelo: {}\n",
            codificar_valor_yaml_seguro(modelo)
        ));
    }
    if let Some(esforco) = &rotina.esforco {
        out.push_str(&format!(
            "esforco: {}\n",
            codificar_valor_yaml_seguro(esforco)
        ));
    }
    out.push_str(&format!(
        "pasta_rel: {}\n",
        codificar_valor_yaml_seguro(&pasta_rel)
    ));
    out.push_str(&format!("escopo: {}\n", rotina.escopo.as_str()));
    if let Some(area_id) = &rotina.area_id {
        out.push_str(&format!(
            "area_id: {}\n",
            codificar_valor_yaml_seguro(area_id)
        ));
    }
    out.push_str(&format!("avisar: {}\n", rotina.avisar.as_str()));
    out.push_str(&format!(
        "ligada: {}\n",
        if rotina.ligada { "true" } else { "false" }
    ));
    out.push_str("---\n");
    out.push_str(&rotina.corpo.replace("\r\n", "\n"));

    if out.len() > MAX_ARQUIVO_MD_BYTES {
        return Err(ErroFonteBastidorC6::muito_grande(
            "rotina_md.muito_grande",
            format!("Arquivo de rotina .md gerado excede {MAX_ARQUIVO_MD_BYTES} bytes."),
        ));
    }
    Ok(out)
}

/// Avalia sincronização de arquivo `.md` em disco contra o último estado persistido (`C6-06.1`, `TC6-19`):
/// - Mesmo SHA-256 → `SemAlteracao` (zero loop);
/// - Novo conteúdo válido → `Atualizar`;
/// - Erro de sintaxe/validação → `PreservarAnteriorEAvisar` (nunca derruba nem apaga o último válido).
pub fn avaliar_sincronia_rotina_md(
    slug: &str,
    sha256_atual: &str,
    conteudo_disco: &[u8],
) -> DecisaoSincroniaMd {
    // Teto anti-OOM aplicado antes de `from_utf8`, `replace` ou SHA-256 (`C6-06.1`).
    if conteudo_disco.len() > MAX_ARQUIVO_MD_BYTES {
        return DecisaoSincroniaMd::PreservarAnteriorEAvisar {
            motivo_codigo: "rotina_md.muito_grande".to_owned(),
            motivo_mensagem: format!(
                "Arquivo de rotina .md excede o limite de {MAX_ARQUIVO_MD_BYTES} bytes."
            ),
            chave_dedupe_aviso: format!("rotina_md.erro_sintaxe:{slug}"),
        };
    }

    if let Ok(texto) = std::str::from_utf8(conteudo_disco) {
        let norm = texto.replace("\r\n", "\n");
        let sha = sha256_hex(norm.as_bytes());
        if sha == sha256_atual {
            return DecisaoSincroniaMd::SemAlteracao { sha256: sha };
        }
    }

    match parsear_rotina_md(conteudo_disco) {
        Ok(rotina) => {
            let novo_sha256 = rotina.sha256_conteudo.clone();
            DecisaoSincroniaMd::Atualizar {
                rotina: Box::new(rotina),
                novo_sha256,
            }
        }
        Err(erro) => DecisaoSincroniaMd::PreservarAnteriorEAvisar {
            motivo_codigo: erro.codigo,
            motivo_mensagem: erro.mensagem,
            chave_dedupe_aviso: format!("rotina_md.erro_sintaxe:{slug}"),
        },
    }
}

// =============================================================================
// C6-05 — Ciclo de vida da conta e governança de áreas
// =============================================================================

/// Estado da conta (`auth_contas.estado`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoConta {
    ConvitePendente,
    Ativa,
    Suspensa,
}

/// Escopo de acesso da conta (`auth_contas.escopo_acesso`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcesso {
    Completo,
    SoApps,
}

/// Papel global da conta (`auth_contas.papel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelGlobal {
    Administrador,
    Usuario,
}

/// Papel do membro dentro de uma área (`areas_membros.papel_area`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelArea {
    Administrador,
    Operador,
    SomenteLeitura,
}

impl PapelArea {
    pub const fn pode_operar(self) -> bool {
        matches!(self, Self::Administrador | Self::Operador)
    }
}

/// Motivo de suspensão gravado em `agenda_itens.suspensa_por` (`C6-05`, DDL `agenda_itens`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoSuspensaoItem {
    #[default]
    Nenhum,
    ContaSuspensa,
    ContaSoApps,
    Manual,
    Freio,
    ErroAprovacao,
    AreaArquivada,
    SemAcessoArea,
}

impl MotivoSuspensaoItem {
    pub const fn as_str_sql(self) -> &'static str {
        match self {
            Self::Nenhum => "",
            Self::ContaSuspensa => "conta_suspensa",
            Self::ContaSoApps => "conta_so_apps",
            Self::Manual => "manual",
            Self::Freio => "freio",
            Self::ErroAprovacao => "erro_aprovacao",
            Self::AreaArquivada => "area_arquivada",
            Self::SemAcessoArea => "sem_acesso_area",
        }
    }
}

/// Candidato a dono substituto para rotinas de área/time ao suspender ou rebaixar o titular (`C6-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DonoSubstitutoArea {
    pub pessoa: String,
    pub estado_conta: EstadoConta,
    pub escopo_acesso: EscopoAcesso,
    pub papel_global: PapelGlobal,
    pub papel_na_area: Option<PapelArea>,
    pub area_arquivada: bool,
}

impl DonoSubstitutoArea {
    pub fn eh_elegivel(&self) -> bool {
        self.estado_conta == EstadoConta::Ativa
            && self.escopo_acesso == EscopoAcesso::Completo
            && !self.area_arquivada
            && (self.papel_global == PapelGlobal::Administrador
                || self.papel_na_area.is_some_and(PapelArea::pode_operar))
    }
}

/// Snapshot puro de um item de agenda para avaliação de transições de ciclo de vida (`C6-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemAgendaGovernanca {
    pub item_id: String,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub escopo: EscopoItemAgenda,
    pub dono_motor: DonoMotor,
    pub ligada: bool,
    pub suspensa_por: MotivoSuspensaoItem,
    pub possui_script_aprovado: bool,
    pub lease_ativo: bool,
    pub execucao_ativa_id: Option<String>,
    pub esperas_limite_ativas: Vec<String>,
    pub esperas_no_ativas: Vec<String>,
}

/// Ação planejada sobre um item na transição de ciclo de vida (`C6-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "acao", rename_all = "snake_case")]
pub enum AcaoItemCicloVida {
    SuspenderPreservandoLigada {
        item_id: String,
        suspensa_por: MotivoSuspensaoItem,
        ligada_preservada: bool,
    },
    DesativarPorSoApps {
        item_id: String,
    },
    TransferirAreaParaSubstituto {
        item_id: String,
        area_id: String,
        novo_dono: String,
        revogar_selo_script_n3: bool,
        bloqueia_disparo_ate_reaprovacao: bool,
    },
    RestaurarComRecalculo {
        item_id: String,
        recalcular_proxima_a_partir_de_s: i64,
    },
}

/// Ação sobre esperas durante transição de ciclo de vida (`C6-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoEsperasCicloVida {
    SuspensaConta,
    CanceladaManual,
}

/// Plano determinístico produzido pelas transições puras de ciclo de vida (`C6-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoTransicaoCicloVida {
    pub acoes_itens: Vec<AcaoItemCicloVida>,
    pub execucoes_a_cancelar: Vec<String>,
    pub leases_a_revogar: Vec<String>,
    pub esperas_limite_afetadas: Vec<String>,
    pub esperas_no_afetadas: Vec<String>,
    pub destino_esperas: Option<DestinoEsperasCicloVida>,
}

/// Planeja a cascata de suspensão de conta (`auth_contas.estado = 'suspensa'`, `C6-05.1`):
/// - Pausa itens pessoais (`suspensa_por = conta_suspensa`, preservando `ligada` original);
/// - Para itens de área: transfere para `dono_substituto` elegível (revogando selo N3 e bloqueando
///   disparo até reaprovação caso possua script aprovado, `C6-09.3`), ou suspende caso não haja substituto válido;
/// - Lista execuções ativas a encerrar (`<= 2 s`), leases a revogar e esperas a marcar `suspensa_conta`.
pub fn planejar_suspensao_conta(
    pessoa: &str,
    itens: &[ItemAgendaGovernanca],
    substitutos_por_area: &BTreeMap<String, DonoSubstitutoArea>,
) -> PlanoTransicaoCicloVida {
    let mut plano = PlanoTransicaoCicloVida {
        acoes_itens: Vec::new(),
        execucoes_a_cancelar: Vec::new(),
        leases_a_revogar: Vec::new(),
        esperas_limite_afetadas: Vec::new(),
        esperas_no_afetadas: Vec::new(),
        destino_esperas: Some(DestinoEsperasCicloVida::SuspensaConta),
    };

    for item in itens.iter().filter(|i| i.pessoa == pessoa) {
        // Sempre encerra execuções, revoga leases e suspende esperas da conta suspensa (<= 2 s),
        // inclusive quando o item de área é transferido para um dono substituto (`C6-05.1`).
        if let Some(exec_id) = &item.execucao_ativa_id {
            plano.execucoes_a_cancelar.push(exec_id.clone());
        }
        if item.lease_ativo {
            plano.leases_a_revogar.push(item.item_id.clone());
        }
        plano
            .esperas_limite_afetadas
            .extend(item.esperas_limite_ativas.iter().cloned());
        plano
            .esperas_no_afetadas
            .extend(item.esperas_no_ativas.iter().cloned());

        if item.escopo == EscopoItemAgenda::Area
            && let Some(area_id) = &item.area_id
            && let Some(sub) = substitutos_por_area.get(area_id)
            && sub.pessoa != pessoa
            && sub.eh_elegivel()
        {
            let revogar_n3 = item.possui_script_aprovado;
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::TransferirAreaParaSubstituto {
                    item_id: item.item_id.clone(),
                    area_id: area_id.clone(),
                    novo_dono: sub.pessoa.clone(),
                    revogar_selo_script_n3: revogar_n3,
                    bloqueia_disparo_ate_reaprovacao: revogar_n3,
                });
            continue;
        }

        // Nunca sobrescreve motivo prévio (`ErroAprovacao`, `Manual`, `ContaSoApps`, etc.),
        // impedindo que uma reativação futura restaure itens anteriormente bloqueados.
        if item.suspensa_por == MotivoSuspensaoItem::Nenhum {
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::SuspenderPreservandoLigada {
                    item_id: item.item_id.clone(),
                    suspensa_por: MotivoSuspensaoItem::ContaSuspensa,
                    ligada_preservada: item.ligada,
                });
        }
    }

    plano
}

/// Planeja a cascata obrigatória antes do rebaixamento `completo -> so_apps` (`C6-05.2`):
/// - Encerra execuções ativas, revoga leases, desativa itens pessoais (`ligada = 0, suspensa_por = conta_so_apps`)
///   e cancela todas as esperas ativas (`cancelada_manual`);
/// - Itens de área podem ser transferidos a dono substituto elegível (respeitando trava N3 para scripts)
///   ou desativados em caso de ausência de substituto.
pub fn planejar_rebaixamento_so_apps(
    pessoa: &str,
    itens: &[ItemAgendaGovernanca],
    substitutos_por_area: &BTreeMap<String, DonoSubstitutoArea>,
) -> PlanoTransicaoCicloVida {
    let mut plano = PlanoTransicaoCicloVida {
        acoes_itens: Vec::new(),
        execucoes_a_cancelar: Vec::new(),
        leases_a_revogar: Vec::new(),
        esperas_limite_afetadas: Vec::new(),
        esperas_no_afetadas: Vec::new(),
        destino_esperas: Some(DestinoEsperasCicloVida::CanceladaManual),
    };

    for item in itens.iter().filter(|i| i.pessoa == pessoa) {
        if let Some(exec_id) = &item.execucao_ativa_id {
            plano.execucoes_a_cancelar.push(exec_id.clone());
        }
        if item.lease_ativo {
            plano.leases_a_revogar.push(item.item_id.clone());
        }
        plano
            .esperas_limite_afetadas
            .extend(item.esperas_limite_ativas.iter().cloned());
        plano
            .esperas_no_afetadas
            .extend(item.esperas_no_ativas.iter().cloned());

        if item.escopo == EscopoItemAgenda::Area
            && let Some(area_id) = &item.area_id
            && let Some(sub) = substitutos_por_area.get(area_id)
            && sub.pessoa != pessoa
            && sub.eh_elegivel()
        {
            let revogar_n3 = item.possui_script_aprovado;
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::TransferirAreaParaSubstituto {
                    item_id: item.item_id.clone(),
                    area_id: area_id.clone(),
                    novo_dono: sub.pessoa.clone(),
                    revogar_selo_script_n3: revogar_n3,
                    bloqueia_disparo_ate_reaprovacao: revogar_n3,
                });
        } else {
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::DesativarPorSoApps {
                    item_id: item.item_id.clone(),
                });
        }
    }

    plano
}

/// Validação equivalente ao gatilho `trg_auth_contas_rebaixamento_so_apps_agenda` (`C6-05.2`):
/// recusa `409 conta.so_apps_agenda_ativa` enquanto restar item elegível, lease ativo ou espera ativa.
pub fn validar_pre_rebaixamento_so_apps(
    pessoa: &str,
    itens: &[ItemAgendaGovernanca],
) -> Result<(), ErroFonteBastidorC6> {
    for item in itens.iter().filter(|i| i.pessoa == pessoa) {
        let item_ativo = item.ligada && item.suspensa_por == MotivoSuspensaoItem::Nenhum;
        let tem_pendencia = item_ativo
            || item.lease_ativo
            || !item.esperas_limite_ativas.is_empty()
            || !item.esperas_no_ativas.is_empty();
        if tem_pendencia {
            return Err(ErroFonteBastidorC6::conflito(
                "conta.so_apps_agenda_ativa",
                format!(
                    "Não é possível rebaixar '{pessoa}' para so_apps enquanto restar item, lease ou espera ativa ({}).",
                    item.item_id
                ),
            ));
        }
    }
    Ok(())
}

/// Planeja a reativação de conta (`C6-05.5`): restaura exclusivamente itens com
/// `suspensa_por == ContaSuspensa` em áreas ativas e autorizadas, recalculando `proxima_em` a
/// partir de `agora_s` (sem tempestade de misfire).
pub fn planejar_reativacao_conta(
    pessoa: &str,
    papel_global: PapelGlobal,
    itens: &[ItemAgendaGovernanca],
    areas_arquivadas: &BTreeSet<String>,
    papeis_areas: &BTreeMap<String, PapelArea>,
    agora_s: i64,
) -> PlanoTransicaoCicloVida {
    let mut acoes_itens = Vec::new();
    for item in itens.iter().filter(|i| i.pessoa == pessoa) {
        if item.suspensa_por != MotivoSuspensaoItem::ContaSuspensa {
            continue;
        }
        if let Some(area_id) = &item.area_id {
            if areas_arquivadas.contains(area_id) {
                continue;
            }
            let autorizado_area = papel_global == PapelGlobal::Administrador
                || papeis_areas
                    .get(area_id)
                    .copied()
                    .is_some_and(PapelArea::pode_operar);
            if !autorizado_area {
                continue;
            }
        }
        acoes_itens.push(AcaoItemCicloVida::RestaurarComRecalculo {
            item_id: item.item_id.clone(),
            recalcular_proxima_a_partir_de_s: agora_s,
        });
    }
    PlanoTransicaoCicloVida {
        acoes_itens,
        execucoes_a_cancelar: Vec::new(),
        leases_a_revogar: Vec::new(),
        esperas_limite_afetadas: Vec::new(),
        esperas_no_afetadas: Vec::new(),
        destino_esperas: None,
    }
}

/// Planeja arquivamento de área (`areas.arquivada = 1`, `C6-05.3`).
pub fn planejar_arquivamento_area(
    area_id: &str,
    itens: &[ItemAgendaGovernanca],
) -> PlanoTransicaoCicloVida {
    let mut plano = PlanoTransicaoCicloVida {
        acoes_itens: Vec::new(),
        execucoes_a_cancelar: Vec::new(),
        leases_a_revogar: Vec::new(),
        esperas_limite_afetadas: Vec::new(),
        esperas_no_afetadas: Vec::new(),
        destino_esperas: Some(DestinoEsperasCicloVida::CanceladaManual),
    };
    for item in itens
        .iter()
        .filter(|i| i.area_id.as_deref() == Some(area_id))
    {
        if let Some(exec_id) = &item.execucao_ativa_id {
            plano.execucoes_a_cancelar.push(exec_id.clone());
        }
        if item.lease_ativo {
            plano.leases_a_revogar.push(item.item_id.clone());
        }
        plano
            .esperas_limite_afetadas
            .extend(item.esperas_limite_ativas.iter().cloned());
        plano
            .esperas_no_afetadas
            .extend(item.esperas_no_ativas.iter().cloned());
        if item.suspensa_por == MotivoSuspensaoItem::Nenhum {
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::SuspenderPreservandoLigada {
                    item_id: item.item_id.clone(),
                    suspensa_por: MotivoSuspensaoItem::AreaArquivada,
                    ligada_preservada: item.ligada,
                });
        }
    }
    plano
}

/// Planeja remoção de membro ou rebaixamento para `somente_leitura` em uma área (`C6-05.3`).
pub fn planejar_perda_acesso_area(
    area_id: &str,
    pessoa: &str,
    papel_global: PapelGlobal,
    novo_papel_area: Option<PapelArea>,
    itens: &[ItemAgendaGovernanca],
) -> PlanoTransicaoCicloVida {
    let mut plano = PlanoTransicaoCicloVida {
        acoes_itens: Vec::new(),
        execucoes_a_cancelar: Vec::new(),
        leases_a_revogar: Vec::new(),
        esperas_limite_afetadas: Vec::new(),
        esperas_no_afetadas: Vec::new(),
        destino_esperas: Some(DestinoEsperasCicloVida::CanceladaManual),
    };
    if papel_global == PapelGlobal::Administrador
        || novo_papel_area.is_some_and(PapelArea::pode_operar)
    {
        return plano;
    }

    for item in itens
        .iter()
        .filter(|i| i.pessoa == pessoa && i.area_id.as_deref() == Some(area_id))
    {
        if let Some(exec_id) = &item.execucao_ativa_id {
            plano.execucoes_a_cancelar.push(exec_id.clone());
        }
        if item.lease_ativo {
            plano.leases_a_revogar.push(item.item_id.clone());
        }
        plano
            .esperas_limite_afetadas
            .extend(item.esperas_limite_ativas.iter().cloned());
        plano
            .esperas_no_afetadas
            .extend(item.esperas_no_ativas.iter().cloned());
        if item.suspensa_por == MotivoSuspensaoItem::Nenhum {
            plano
                .acoes_itens
                .push(AcaoItemCicloVida::SuspenderPreservandoLigada {
                    item_id: item.item_id.clone(),
                    suspensa_por: MotivoSuspensaoItem::SemAcessoArea,
                    ligada_preservada: item.ligada,
                });
        }
    }
    plano
}

/// Verifica elegibilidade estrita de disparo no agendador (`C6-05.4`, `C6-07.1`).
pub fn validar_elegibilidade_disparo(
    item: &ItemAgendaGovernanca,
    estado_conta: EstadoConta,
    escopo_acesso: EscopoAcesso,
    papel_global: PapelGlobal,
    area_arquivada: bool,
    papel_na_area: Option<PapelArea>,
) -> Result<(), ErroFonteBastidorC6> {
    if escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroFonteBastidorC6::somente_apps());
    }
    if estado_conta != EstadoConta::Ativa {
        return Err(ErroFonteBastidorC6::proibido(
            "conta.inativa",
            "Conta não está ativa para disparo de agenda.",
        ));
    }
    if item.dono_motor != DonoMotor::Novo {
        return Err(ErroFonteBastidorC6::conflito(
            "agenda.dono_motor_nao_novo",
            "Item não pertence ao novo motor de agendamento.",
        ));
    }
    if !item.ligada || item.suspensa_por != MotivoSuspensaoItem::Nenhum {
        return Err(ErroFonteBastidorC6::conflito(
            "agenda.item_suspenso_ou_desligado",
            "Item desligado ou suspenso não é elegível para disparo.",
        ));
    }
    if item.area_id.is_some() {
        if area_arquivada {
            return Err(ErroFonteBastidorC6::proibido(
                "area.arquivada",
                "Área arquivada não dispara itens de agenda.",
            ));
        }
        let autorizado = papel_global == PapelGlobal::Administrador
            || papel_na_area.is_some_and(PapelArea::pode_operar);
        if !autorizado {
            return Err(ErroFonteBastidorC6::proibido(
                "area.sem_acesso",
                "Titular não possui vínculo operacional ativo na área do item.",
            ));
        }
    }
    Ok(())
}

// =============================================================================
// C6-12 & C6-14 — CLIs `orq-cron` e `orq-aviso` via UDS `SO_PEERCRED`
// =============================================================================

/// Credencial real do processo par fornecida pelo kernel via `SO_PEERCRED` (`C6-03.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredencialPeerUds {
    pub uid_peer: u32,
    pub gid_peer: u32,
    pub pid_peer: u32,
}

/// Identidade mapeada pelo servidor a partir do `uid_peer` entregue pelo kernel (`C6-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo_identidade", rename_all = "snake_case")]
pub enum IdentidadePeerUds {
    Conta {
        pessoa: String,
        uid_so: u32,
        estado: EstadoConta,
        escopo_acesso: EscopoAcesso,
        papel: PapelGlobal,
    },
    App {
        app_slug: String,
        uid_app: u32,
    },
    Servico {
        uid_servico: u32,
    },
}

impl IdentidadePeerUds {
    pub const fn uid_esperado(&self) -> u32 {
        match self {
            Self::Conta { uid_so, .. } => *uid_so,
            Self::App { uid_app, .. } => *uid_app,
            Self::Servico { uid_servico } => *uid_servico,
        }
    }
}

/// Envelope estrito da CLI `orq-cron` via UDS (`C6-12.1`, `deny_unknown_fields`, `<= 64 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeOrqCron {
    pub versao: u8,
    pub verbo: VerboOrqCron,
}

/// Verbos suportados pela CLI `orq-cron` (`C6-12.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "acao", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerboOrqCron {
    Listar {
        #[serde(default)]
        pessoa_alvo: Option<String>,
        #[serde(default)]
        area_id: Option<String>,
    },
    Estado {
        slug: String,
        #[serde(default)]
        pessoa_alvo: Option<String>,
    },
    Executar {
        slug: String,
        #[serde(default)]
        pessoa_alvo: Option<String>,
        chave_idempotencia: String,
    },
    Envolver {
        nome: String,
        #[serde(default)]
        teto_min: Option<u16>,
        #[serde(default)]
        codigo_vazia: Option<i32>,
        executavel: String,
        #[serde(default)]
        args: Vec<String>,
    },
}

/// Chamada validada da CLI `orq-cron` pronta para despacho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChamadaOrqCronValidada {
    pub pessoa_efetiva: String,
    pub eh_administrador: bool,
    pub verbo: VerboOrqCron,
}

/// Valida `SO_PEERCRED` (`uid_peer == uid_esperado`), identidade da conta e envelope JSON estrito
/// da CLI `orq-cron` (`C6-12.1`, `TC6-07`).
pub fn validar_chamada_orq_cron(
    payload_bytes: &[u8],
    peer: &CredencialPeerUds,
    identidade: &IdentidadePeerUds,
) -> Result<ChamadaOrqCronValidada, ErroFonteBastidorC6> {
    validar_peercred_basico(peer, identidade.uid_esperado())?;

    let (pessoa_peer, eh_admin) = match identidade {
        IdentidadePeerUds::Conta {
            pessoa,
            estado,
            escopo_acesso,
            papel,
            ..
        } => {
            if *escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroFonteBastidorC6::somente_apps());
            }
            if *estado != EstadoConta::Ativa {
                return Err(ErroFonteBastidorC6::proibido(
                    "uds.conta_inativa",
                    "Conta inativa não pode usar orq-cron.",
                ));
            }
            (pessoa.clone(), *papel == PapelGlobal::Administrador)
        }
        IdentidadePeerUds::App { .. } => {
            return Err(ErroFonteBastidorC6::proibido(
                "uds.ator_invalido",
                "Apps hospedados não podem invocar orq-cron de conta.",
            ));
        }
        IdentidadePeerUds::Servico { .. } => {
            return Err(ErroFonteBastidorC6::proibido(
                "uds.ator_invalido",
                "Processo de serviço deve usar o agendador interno, não a CLI de conta orq-cron.",
            ));
        }
    };

    if payload_bytes.len() > MAX_ENVELOPE_ORQ_CRON_BYTES {
        return Err(ErroFonteBastidorC6::muito_grande(
            "orq_cron.envelope_muito_grande",
            format!("Envelope orq-cron excede {MAX_ENVELOPE_ORQ_CRON_BYTES} bytes."),
        ));
    }

    let envelope: EnvelopeOrqCron = serde_json::from_slice(payload_bytes).map_err(|_| {
        ErroFonteBastidorC6::invalido(
            "orq_cron.envelope_invalido",
            "Envelope JSON de orq-cron inválido ou com campos desconhecidos.",
        )
    })?;
    if envelope.versao != 1 {
        return Err(ErroFonteBastidorC6::invalido(
            "orq_cron.versao_nao_suportada",
            "Versão de protocolo orq-cron não suportada (esperado 1).",
        ));
    }

    let pessoa_efetiva = match &envelope.verbo {
        VerboOrqCron::Listar {
            pessoa_alvo,
            area_id,
        } => {
            if let Some(area) = area_id {
                validar_identificador_simples(area, "area_id", 1, 64)?;
            }
            resolver_pessoa_alvo_cli(&pessoa_peer, eh_admin, pessoa_alvo.as_deref())?
        }
        VerboOrqCron::Estado { slug, pessoa_alvo } => {
            validar_slug_agenda(slug)?;
            resolver_pessoa_alvo_cli(&pessoa_peer, eh_admin, pessoa_alvo.as_deref())?
        }
        VerboOrqCron::Executar {
            slug,
            pessoa_alvo,
            chave_idempotencia,
        } => {
            validar_slug_agenda(slug)?;
            validar_identificador_simples(chave_idempotencia, "chave_idempotencia", 1, 128)?;
            resolver_pessoa_alvo_cli(&pessoa_peer, eh_admin, pessoa_alvo.as_deref())?
        }
        VerboOrqCron::Envolver {
            nome,
            teto_min,
            codigo_vazia,
            executavel,
            args,
        } => {
            let _ = validar_nome_agenda(nome)?;
            let _ = validar_teto_min(*teto_min, false)
                .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;
            if let Some(cv) = codigo_vazia
                && !(1..=255).contains(cv)
            {
                return Err(ErroFonteBastidorC6::invalido(
                    "orq_cron.codigo_vazia_invalido",
                    "codigo_vazia deve estar entre 1 e 255.",
                ));
            }
            validar_executavel_argv(executavel)
                .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;
            validar_args_argv(args)
                .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;
            pessoa_peer
        }
    };

    Ok(ChamadaOrqCronValidada {
        pessoa_efetiva,
        eh_administrador: eh_admin,
        verbo: envelope.verbo,
    })
}

/// Categorias aceitas pela CLI `orq-aviso` (`C6-14.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoriaOrqAviso {
    #[default]
    Rotina,
    Script,
    Sistema,
    Seguranca,
    App,
}

impl CategoriaOrqAviso {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rotina => "rotina",
            Self::Script => "script",
            Self::Sistema => "sistema",
            Self::Seguranca => "seguranca",
            Self::App => "app",
        }
    }
}

/// Envelope estrito da CLI `orq-aviso` via UDS (`C6-14.2`, `deny_unknown_fields`, `<= 8 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeOrqAviso {
    pub versao: u8,
    pub titulo: String,
    #[serde(default)]
    pub detalhe: String,
    #[serde(default)]
    pub destinatario: Option<String>,
    #[serde(default)]
    pub categoria: Option<CategoriaOrqAviso>,
    #[serde(default)]
    pub gravidade: Option<GravidadeAviso>,
    #[serde(default)]
    pub chave_dedupe: Option<String>,
    #[serde(default)]
    pub rota: Option<String>,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub silencioso: bool,
}

/// Chamada validada e redigida da CLI `orq-aviso` pronta para o pipeline `C6-16`/`C6-17`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChamadaOrqAvisoValidada {
    pub destinatario: String,
    pub categoria: CategoriaOrqAviso,
    pub gravidade: GravidadeAviso,
    pub texto: TextoAvisoSanitizado,
    pub chave_dedupe: String,
    pub rota_destino: Option<String>,
    pub area_id: Option<String>,
    pub silencioso: bool,
    pub origem_taxa: OrigemTaxaAviso,
    pub chave_taxa: String,
}

/// Valida `SO_PEERCRED` (`uid_peer == uid_esperado`), permissões anti-forja (`TC6-07`), envelope
/// estrito `<= 8 KiB` e aplica redação obrigatória de segredos + `M-73` (`C6-14.2`, `C6-17.3`).
pub fn validar_chamada_orq_aviso(
    payload_bytes: &[u8],
    peer: &CredencialPeerUds,
    identidade: &IdentidadePeerUds,
    redator: &RedatorSegredos,
) -> Result<ChamadaOrqAvisoValidada, ErroFonteBastidorC6> {
    validar_peercred_basico(peer, identidade.uid_esperado())?;

    // Rejeita `so_apps` e conta inativa antes de qualquer parsing JSON (`C6-04`, `C6-14.2`).
    if let IdentidadePeerUds::Conta {
        estado,
        escopo_acesso,
        ..
    } = identidade
    {
        if *escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroFonteBastidorC6::somente_apps());
        }
        if *estado != EstadoConta::Ativa {
            return Err(ErroFonteBastidorC6::proibido(
                "uds.conta_inativa",
                "Conta inativa não pode emitir avisos via orq-aviso.",
            ));
        }
    }

    if payload_bytes.len() > MAX_ENVELOPE_ORQ_AVISO_BYTES {
        return Err(ErroFonteBastidorC6::muito_grande(
            "orq_aviso.envelope_muito_grande",
            format!("Envelope orq-aviso excede {MAX_ENVELOPE_ORQ_AVISO_BYTES} bytes."),
        ));
    }

    let envelope: EnvelopeOrqAviso = serde_json::from_slice(payload_bytes).map_err(|_| {
        ErroFonteBastidorC6::invalido(
            "orq_aviso.envelope_invalido",
            "Envelope JSON de orq-aviso inválido ou com campos desconhecidos.",
        )
    })?;
    if envelope.versao != 1 {
        return Err(ErroFonteBastidorC6::invalido(
            "orq_aviso.versao_nao_suportada",
            "Versão de protocolo orq-aviso não suportada (esperado 1).",
        ));
    }

    let (destinatario, categoria, origem_taxa, chave_taxa) = match identidade {
        IdentidadePeerUds::Conta { pessoa, papel, .. } => {
            let cat = envelope.categoria.unwrap_or(CategoriaOrqAviso::Script);
            let eh_admin = *papel == PapelGlobal::Administrador;

            if !eh_admin {
                if let Some(dest) = &envelope.destinatario
                    && dest != pessoa
                {
                    return Err(ErroFonteBastidorC6::proibido(
                        "orq_aviso.destinatario_proibido",
                        "Usuário comum só pode emitir aviso via orq-aviso para si mesmo.",
                    ));
                }
                if matches!(
                    cat,
                    CategoriaOrqAviso::Sistema
                        | CategoriaOrqAviso::Seguranca
                        | CategoriaOrqAviso::App
                ) {
                    return Err(ErroFonteBastidorC6::proibido(
                        "orq_aviso.origem_forjada",
                        "Usuário comum não pode forjar categoria sistema, seguranca ou app.",
                    ));
                }
                (
                    pessoa.clone(),
                    cat,
                    OrigemTaxaAviso::CliOrqAviso,
                    format!("cli:{pessoa}"),
                )
            } else {
                let dest = match &envelope.destinatario {
                    Some(d) => {
                        validar_identificador_simples(d, "destinatario", 1, 64)?;
                        d.clone()
                    }
                    None => pessoa.clone(),
                };
                (
                    dest,
                    cat,
                    OrigemTaxaAviso::CliOrqAviso,
                    format!("cli:{pessoa}"),
                )
            }
        }
        IdentidadePeerUds::App { app_slug, .. } => {
            let cat = envelope.categoria.unwrap_or(CategoriaOrqAviso::App);
            if cat != CategoriaOrqAviso::App {
                return Err(ErroFonteBastidorC6::proibido(
                    "orq_aviso.origem_forjada",
                    "App hospedado só pode emitir avisos na categoria 'app'.",
                ));
            }
            let Some(dest) = &envelope.destinatario else {
                return Err(ErroFonteBastidorC6::invalido(
                    "orq_aviso.destinatario_obrigatorio",
                    "Emissão por app exige destinatario explícito.",
                ));
            };
            validar_identificador_simples(dest, "destinatario", 1, 64)?;
            (
                dest.clone(),
                CategoriaOrqAviso::App,
                OrigemTaxaAviso::AppHospedado,
                format!("app:{app_slug}"),
            )
        }
        IdentidadePeerUds::Servico { .. } => {
            let Some(dest) = &envelope.destinatario else {
                return Err(ErroFonteBastidorC6::invalido(
                    "orq_aviso.destinatario_obrigatorio",
                    "Emissão por serviço exige destinatario explícito.",
                ));
            };
            validar_identificador_simples(dest, "destinatario", 1, 64)?;
            let cat = envelope.categoria.unwrap_or(CategoriaOrqAviso::Sistema);
            (
                dest.clone(),
                cat,
                OrigemTaxaAviso::CliOrqAviso,
                format!("servico:{dest}"),
            )
        }
    };

    let rota_destino = match &envelope.rota {
        Some(r) if !r.is_empty() => {
            let validada = validar_rota_destino(r)
                .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;
            Some(validada)
        }
        _ => None,
    };

    let chave_dedupe = match &envelope.chave_dedupe {
        Some(k) if !k.is_empty() => {
            if k.chars().count() > MAX_CHAVE_DEDUPE_CHARS || k.len() > MAX_CHAVE_DEDUPE_CHARS {
                return Err(ErroFonteBastidorC6::invalido(
                    "orq_aviso.chave_dedupe_muito_longa",
                    format!("chave_dedupe excede {MAX_CHAVE_DEDUPE_CHARS} caracteres."),
                ));
            }
            garantir_sem_m73_nem_controle(k, "chave_dedupe")?;
            if k.chars().any(char::is_whitespace) {
                return Err(ErroFonteBastidorC6::invalido(
                    "orq_aviso.chave_dedupe_invalida",
                    "chave_dedupe não aceita espaços em branco.",
                ));
            }
            k.clone()
        }
        _ => String::new(),
    };

    let area_id = match &envelope.area_id {
        Some(a) if !a.is_empty() => {
            validar_identificador_simples(a, "area_id", 1, 64)?;
            Some(a.clone())
        }
        _ => None,
    };

    let texto = preparar_texto_aviso(&envelope.titulo, &envelope.detalhe, redator)
        .map_err(|e| ErroFonteBastidorC6::invalido(e.codigo, e.mensagem))?;

    Ok(ChamadaOrqAvisoValidada {
        destinatario,
        categoria,
        gravidade: envelope.gravidade.unwrap_or(GravidadeAviso::Info),
        texto,
        chave_dedupe,
        rota_destino,
        area_id,
        silencioso: envelope.silencioso,
        origem_taxa,
        chave_taxa,
    })
}

fn validar_peercred_basico(
    peer: &CredencialPeerUds,
    uid_esperado: u32,
) -> Result<(), ErroFonteBastidorC6> {
    if peer.pid_peer == 0 {
        return Err(ErroFonteBastidorC6::proibido(
            "uds.pid_invalido",
            "Credencial SO_PEERCRED com PID inválido.",
        ));
    }
    if peer.uid_peer != uid_esperado {
        return Err(ErroFonteBastidorC6::proibido(
            "uds.peercred_divergente",
            "UID do processo par (SO_PEERCRED) não corresponde ao titular esperado.",
        ));
    }
    Ok(())
}

fn resolver_pessoa_alvo_cli(
    pessoa_peer: &str,
    eh_admin: bool,
    pessoa_alvo: Option<&str>,
) -> Result<String, ErroFonteBastidorC6> {
    match pessoa_alvo {
        None => Ok(pessoa_peer.to_owned()),
        Some(alvo) => {
            validar_identificador_simples(alvo, "pessoa_alvo", 1, 64)?;
            if alvo != pessoa_peer && !eh_admin {
                return Err(ErroFonteBastidorC6::proibido(
                    "uds.pessoa_alvo_proibida",
                    "Usuário comum não pode operar orq-cron sobre outra pessoa.",
                ));
            }
            Ok(alvo.to_owned())
        }
    }
}

// =============================================================================
// Controlador de taxa em memória: LRU O(1) amortizado + poda de chaves vazias
// + relógio estritamente fail-closed
// =============================================================================

#[derive(Debug, Clone)]
struct EntradaTaxaChave {
    chave: String,
    origem: OrigemTaxaAviso,
    emissoes_s: VecDeque<i64>,
    ultima_supressao_em_s: Option<i64>,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Mapa de controle de taxa em memória com:
/// - Teto rígido de chaves com evicção **LRU `O(1)` amortizado** (lista duplamente encadeada
///   em arena indexada, zero `unsafe`, zero alocação `O(N)` por requisição);
/// - **Poda automática de chaves vazias** quando a janela deslizante expira e não há supressão ativa;
/// - **Relógio estritamente fail-closed**: sob recuo de relógio ou timestamp futuro (`ts > agora_s`),
///   cada registro conta como `ts.min(agora_s)` (nunca esvaziando a janela nem gerando `Retry-After`
///   acima do teto da janela).
#[derive(Debug, Clone)]
pub struct ControladorTaxaLru {
    capacidade_max: usize,
    indice: HashMap<String, usize>,
    nos: Vec<Option<EntradaTaxaChave>>,
    livres: Vec<usize>,
    cabeca: Option<usize>,
    cauda: Option<usize>,
}

impl ControladorTaxaLru {
    /// Cria controlador com teto mínimo de 1 chave.
    pub fn novo(capacidade_max: usize) -> Self {
        let cap = capacidade_max.max(1);
        Self {
            capacidade_max: cap,
            indice: HashMap::new(),
            nos: Vec::new(),
            livres: Vec::new(),
            cabeca: None,
            cauda: None,
        }
    }

    pub fn capacidade_max(&self) -> usize {
        self.capacidade_max
    }

    pub fn chaves_ativas(&self) -> usize {
        self.indice.len()
    }

    /// Avalia e registra uma tentativa para `(chave, origem)` no instante `agora_s` em `O(1)` amortizado.
    pub fn tentar_registrar(
        &mut self,
        chave: &str,
        origem: OrigemTaxaAviso,
        agora_s: i64,
    ) -> DecisaoTaxaAviso {
        let idx = if let Some(&existente) = self.indice.get(chave) {
            self.promover_para_cabeca(existente);
            existente
        } else {
            if self.indice.len() >= self.capacidade_max {
                self.evictar_cauda();
            }
            self.inserir_cabeca(chave.to_owned(), origem)
        };

        let Some(slot) = self.nos.get_mut(idx).and_then(Option::as_mut) else {
            return DecisaoTaxaAviso::Limitado {
                retry_after_s: JANELA_RATE_LIMIT_AVISOS_S,
                emitir_aviso_supressao: false,
                status_http: 429,
                codigo_saida_cli: CLI_EXIT_LIMITE_TAXA,
            };
        };
        slot.origem = origem;
        podar_deque_fail_closed(&mut slot.emissoes_s, agora_s);
        let dec = avaliar_taxa_deque_fail_closed(
            slot.origem,
            &slot.emissoes_s,
            slot.ultima_supressao_em_s,
            agora_s,
        );
        match &dec {
            DecisaoTaxaAviso::Permitido { .. } => {
                // Em recuo de relógio, registra sob o relógio efetivo para manter ordem não decrescente.
                let ultimo = slot.emissoes_s.back().copied().unwrap_or(agora_s);
                let marca = agora_s.max(ultimo);
                slot.emissoes_s.push_back(marca);
            }
            DecisaoTaxaAviso::Limitado {
                emitir_aviso_supressao: true,
                ..
            } => {
                slot.ultima_supressao_em_s = Some(agora_s);
            }
            DecisaoTaxaAviso::Limitado {
                emitir_aviso_supressao: false,
                ..
            } => {}
        }
        dec
    }

    /// Consulta e poda a chave específica em `O(1)`: se a janela estiver vazia e sem supressão
    /// ativa, remove a chave do mapa imediatamente (poda de chaves vazias).
    pub fn podar_chave_se_vazia(&mut self, chave: &str, agora_s: i64) -> bool {
        let Some(&idx) = self.indice.get(chave) else {
            return false;
        };
        let deve_remover = {
            let Some(slot) = self.nos.get_mut(idx).and_then(Option::as_mut) else {
                return false;
            };
            podar_deque_fail_closed(&mut slot.emissoes_s, agora_s);
            let supressao_ativa = slot.ultima_supressao_em_s.is_some_and(|u| {
                let efetivo = u.min(agora_s);
                agora_s.saturating_sub(efetivo) < JANELA_SUPRESSAO_CONSOLIDADA_S
            });
            if !supressao_ativa {
                slot.ultima_supressao_em_s = None;
            }
            slot.emissoes_s.is_empty() && slot.ultima_supressao_em_s.is_none()
        };

        if deve_remover {
            self.remover_indice(idx);
            true
        } else {
            false
        }
    }

    /// Poda incrementalmente até `max_passos` chaves vazias a partir da cauda LRU (`O(max_passos)`).
    pub fn podar_cauda_vazias(&mut self, agora_s: i64, max_passos: usize) -> usize {
        let mut removidas = 0usize;
        let mut cursor = self.cauda;
        let mut passos = 0usize;

        while let Some(idx) = cursor {
            if passos >= max_passos {
                break;
            }
            passos += 1;

            let (anterior, vazia) = match self.nos.get_mut(idx).and_then(Option::as_mut) {
                Some(slot) => {
                    let ant = slot.ant;
                    podar_deque_fail_closed(&mut slot.emissoes_s, agora_s);
                    let sup_ativa = slot.ultima_supressao_em_s.is_some_and(|u| {
                        let efetivo = u.min(agora_s);
                        agora_s.saturating_sub(efetivo) < JANELA_SUPRESSAO_CONSOLIDADA_S
                    });
                    if !sup_ativa {
                        slot.ultima_supressao_em_s = None;
                    }
                    (
                        ant,
                        slot.emissoes_s.is_empty() && slot.ultima_supressao_em_s.is_none(),
                    )
                }
                None => break,
            };

            if vazia {
                self.remover_indice(idx);
                removidas += 1;
            }
            cursor = anterior;
        }
        removidas
    }

    fn inserir_cabeca(&mut self, chave: String, origem: OrigemTaxaAviso) -> usize {
        let entrada = EntradaTaxaChave {
            chave: chave.clone(),
            origem,
            emissoes_s: VecDeque::new(),
            ultima_supressao_em_s: None,
            ant: None,
            prox: self.cabeca,
        };
        let idx = if let Some(livre) = self.livres.pop() {
            if let Some(slot) = self.nos.get_mut(livre) {
                *slot = Some(entrada);
            }
            livre
        } else {
            let novo_idx = self.nos.len();
            self.nos.push(Some(entrada));
            novo_idx
        };

        if let Some(antiga_cabeca) = self.cabeca
            && let Some(slot_cab) = self.nos.get_mut(antiga_cabeca).and_then(Option::as_mut)
        {
            slot_cab.ant = Some(idx);
        } else {
            self.cauda = Some(idx);
        }
        self.cabeca = Some(idx);
        self.indice.insert(chave, idx);
        idx
    }

    fn promover_para_cabeca(&mut self, idx: usize) {
        if self.cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(slot) => (slot.ant, slot.prox),
            None => return,
        };

        if let Some(a) = ant
            && let Some(slot_a) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            slot_a.prox = prox;
        }
        if let Some(p) = prox
            && let Some(slot_p) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            slot_p.ant = ant;
        } else if self.cauda == Some(idx) {
            self.cauda = ant;
        }

        let antiga_cabeca = self.cabeca;
        if let Some(slot) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            slot.ant = None;
            slot.prox = antiga_cabeca;
        }
        if let Some(c) = antiga_cabeca
            && let Some(slot_c) = self.nos.get_mut(c).and_then(Option::as_mut)
        {
            slot_c.ant = Some(idx);
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
    }

    fn evictar_cauda(&mut self) {
        if let Some(idx) = self.cauda {
            self.remover_indice(idx);
        }
    }

    fn remover_indice(&mut self, idx: usize) {
        let Some(removido) = self.nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.indice.remove(&removido.chave);

        if let Some(a) = removido.ant {
            if let Some(slot_a) = self.nos.get_mut(a).and_then(Option::as_mut) {
                slot_a.prox = removido.prox;
            }
        } else if self.cabeca == Some(idx) {
            self.cabeca = removido.prox;
        }

        if let Some(p) = removido.prox {
            if let Some(slot_p) = self.nos.get_mut(p).and_then(Option::as_mut) {
                slot_p.ant = removido.ant;
            }
        } else if self.cauda == Some(idx) {
            self.cauda = removido.ant;
        }

        self.livres.push(idx);
    }
}

fn podar_deque_fail_closed(emissoes_s: &mut VecDeque<i64>, agora_s: i64) {
    // Só expira entradas estritamente antigas (`ts <= agora_s` e `agora_s - ts >= janela`).
    // Timestamps futuros (`ts > agora_s`, ex.: recuo de relógio) permanecem ativos (fail-closed).
    while let Some(&frente) = emissoes_s.front() {
        if frente <= agora_s && agora_s.saturating_sub(frente) >= JANELA_RATE_LIMIT_AVISOS_S {
            emissoes_s.pop_front();
        } else {
            break;
        }
    }
}

fn avaliar_taxa_deque_fail_closed(
    origem: OrigemTaxaAviso,
    emissoes_s: &VecDeque<i64>,
    ultima_supressao_em_s: Option<i64>,
    agora_s: i64,
) -> DecisaoTaxaAviso {
    let limite_hora = origem.limite_por_hora() as usize;
    let intervalo_rajada_s = JANELA_RATE_LIMIT_AVISOS_S / 10;

    let mut ativos_hora = 0usize;
    let mut mais_antigo_para_hora: Option<i64> = None;

    // A fila está ordenada de forma não decrescente; no máximo `limite_hora` (<= 60) itens.
    for &ts in emissoes_s {
        // Fail-closed em recuo de relógio: `ts > agora_s` conta como `agora_s` (ativo),
        // impedindo zerar a janela e mantendo `Retry-After` estritamente em `1..=janela`.
        let efetivo = ts.min(agora_s);
        if agora_s.saturating_sub(efetivo) < JANELA_RATE_LIMIT_AVISOS_S {
            ativos_hora += 1;
        }
    }

    let mut retry_after_s: Option<i64> = None;

    if ativos_hora >= limite_hora {
        let pular = ativos_hora.saturating_sub(limite_hora);
        let mut vistos = 0usize;
        for &ts in emissoes_s {
            let efetivo = ts.min(agora_s);
            if agora_s.saturating_sub(efetivo) < JANELA_RATE_LIMIT_AVISOS_S {
                if vistos == pular {
                    mais_antigo_para_hora = Some(efetivo);
                    break;
                }
                vistos += 1;
            }
        }
        if let Some(ref_ts) = mais_antigo_para_hora {
            let libera = ref_ts.saturating_add(JANELA_RATE_LIMIT_AVISOS_S);
            let espera = libera
                .saturating_sub(agora_s)
                .clamp(1, JANELA_RATE_LIMIT_AVISOS_S);
            retry_after_s = Some(retry_after_s.map_or(espera, |a| a.max(espera)));
        }
    }

    if let Some(rajada) = origem.rajada_maxima() {
        let rajada_usize = rajada as usize;
        let mut ativos_rajada = 0usize;
        for &ts in emissoes_s {
            let efetivo = ts.min(agora_s);
            if agora_s.saturating_sub(efetivo) < intervalo_rajada_s {
                ativos_rajada += 1;
            }
        }
        if ativos_rajada >= rajada_usize {
            let pular = ativos_rajada.saturating_sub(rajada_usize);
            let mut vistos = 0usize;
            for &ts in emissoes_s {
                let efetivo = ts.min(agora_s);
                if agora_s.saturating_sub(efetivo) < intervalo_rajada_s {
                    if vistos == pular {
                        let libera = efetivo.saturating_add(intervalo_rajada_s);
                        let espera = libera.saturating_sub(agora_s).clamp(1, intervalo_rajada_s);
                        retry_after_s = Some(retry_after_s.map_or(espera, |a| a.max(espera)));
                        break;
                    }
                    vistos += 1;
                }
            }
        }
    }

    if let Some(retry) = retry_after_s {
        // Fail-closed também na supressão consolidada: se `agora_s < ultima`, não libera novo aviso.
        let pode_supressao = match ultima_supressao_em_s {
            None => true,
            Some(ultima) => {
                agora_s >= ultima
                    && agora_s.saturating_sub(ultima) >= JANELA_SUPRESSAO_CONSOLIDADA_S
            }
        };
        return DecisaoTaxaAviso::Limitado {
            retry_after_s: retry.clamp(1, JANELA_RATE_LIMIT_AVISOS_S),
            emitir_aviso_supressao: pode_supressao,
            status_http: 429,
            codigo_saida_cli: CLI_EXIT_LIMITE_TAXA,
        };
    }

    let restantes = limite_hora.saturating_sub(ativos_hora.saturating_add(1));
    DecisaoTaxaAviso::Permitido {
        restantes_na_hora: u32::try_from(restantes).unwrap_or(0),
    }
}

// =============================================================================
// AUT-14 — Visão do Time, AUT-15 — Bastidores da Máquina, AUT-16 — Mapa Externo
// =============================================================================

/// Registro bruto de item de agenda usado como entrada para projeção de Visão do Time (`AUT-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemAgendaBrutoVisao {
    pub item_id: String,
    pub fonte: FonteAgenda,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub escopo: EscopoItemAgenda,
    pub slug: String,
    pub nome: String,
    pub ligada: bool,
    pub suspensa_por: MotivoSuspensaoItem,
    pub dono_motor: DonoMotor,
    pub proxima_em_s: Option<i64>,
    pub politica_aviso: PoliticaAviso,
    pub estado_aprovacao_script: Option<EstadoAprovacaoScript>,
    pub arquivo_md_rel: Option<String>,
    pub pasta_rel: Option<String>,
}

/// Filtro de consulta da Visão do Time (`AUT-14`, `C6-12.2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiltroVisaoTime {
    #[serde(default)]
    pub pessoa: Option<String>,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub fonte: Option<FonteAgenda>,
    #[serde(default)]
    pub somente_ativas: bool,
}

/// Projeção segura de item na Visão do Time (`AUT-14`): sem segredos, sem rotinas pessoais de
/// terceiros e sem expor caminhos privados de outra pessoa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemVisaoTimeProjetado {
    pub item_id: String,
    pub fonte: FonteAgenda,
    pub pessoa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    pub escopo: EscopoItemAgenda,
    pub slug: String,
    pub nome: String,
    pub ligada: bool,
    pub suspensa_por: MotivoSuspensaoItem,
    pub dono_motor: DonoMotor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxima_em_s: Option<i64>,
    pub politica_aviso: PoliticaAviso,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estado_aprovacao_script: Option<EstadoAprovacaoScript>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arquivo_md_rel: Option<String>,
}

/// Projeta a visão do time (`AUT-14`) filtrando estritamente por titularidade e áreas autorizadas:
/// - `so_apps` recebe `403 acesso.somente_apps`;
/// - `Usuario` só vê seus próprios itens pessoais e itens de área das suas áreas autorizadas
///   (nunca rotinas pessoais de terceiros, nem caminhos privados de outra pessoa);
/// - `Administrador` vê todas as áreas/pessoas conforme filtro.
pub fn projetar_visao_time(
    ator: &ContextoAutorizacaoC6,
    filtro: &FiltroVisaoTime,
    itens: &[ItemAgendaBrutoVisao],
    redator: &RedatorSegredos,
) -> Result<Vec<ItemVisaoTimeProjetado>, ErroFonteBastidorC6> {
    validar_precondicoes_acesso_padrao(ator, false)?;

    let eh_admin =
        ator.papel == PapelGlobal::Administrador && ator.tipo_ator == TipoAtorAgenda::Pessoa;

    if !eh_admin
        && let Some(area_req) = &filtro.area_id
        && !ator.areas_papeis.contains_key(area_req)
    {
        return Err(ErroFonteBastidorC6::proibido(
            "area.sem_acesso",
            "Sem acesso à área solicitada.",
        ));
    }

    let mut saida = Vec::new();
    for item in itens {
        if let Some(p) = &filtro.pessoa
            && &item.pessoa != p
        {
            continue;
        }
        if let Some(a) = &filtro.area_id
            && item.area_id.as_deref() != Some(a.as_str())
        {
            continue;
        }
        if let Some(f) = filtro.fonte
            && item.fonte != f
        {
            continue;
        }
        if filtro.somente_ativas
            && (!item.ligada || item.suspensa_por != MotivoSuspensaoItem::Nenhum)
        {
            continue;
        }

        let proprio = item.pessoa == ator.pessoa;
        let visivel = if eh_admin {
            true
        } else {
            match item.escopo {
                EscopoItemAgenda::Pessoal => proprio,
                EscopoItemAgenda::Area => item
                    .area_id
                    .as_deref()
                    .is_some_and(|aid| ator.areas_papeis.contains_key(aid)),
            }
        };
        if !visivel {
            continue;
        }

        // Nunca vaza caminhos de rotina pessoal de terceiros; mesmo em área, só exibe caminho se
        // for o próprio dono ou administrador.
        let arquivo_md_rel = if eh_admin || proprio {
            item.arquivo_md_rel.clone()
        } else {
            None
        };

        let nome_red = redator.redigir(&item.nome).texto;
        let (nome_limpo, _) = truncar_utf8_chars(&nome_red, MAX_NOME_AGENDA_CHARS);

        saida.push(ItemVisaoTimeProjetado {
            item_id: item.item_id.clone(),
            fonte: item.fonte,
            pessoa: item.pessoa.clone(),
            area_id: item.area_id.clone(),
            escopo: item.escopo,
            slug: item.slug.clone(),
            nome: nome_limpo.to_owned(),
            ligada: item.ligada,
            suspensa_por: item.suspensa_por,
            dono_motor: item.dono_motor,
            proxima_em_s: item.proxima_em_s,
            politica_aviso: item.politica_aviso,
            estado_aprovacao_script: item.estado_aprovacao_script,
            arquivo_md_rel,
        });
    }

    Ok(saida)
}

/// Origem de temporizador em Bastidores da Máquina (`AUT-15`, `C6-12.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemBastidor {
    Systemd,
    AppTimer,
    Agendador,
}

/// Entrada bruta coletada do sistema para Bastidores (`AUT-15`, nunca serializada para fora).
#[derive(Clone, PartialEq, Eq)]
pub struct EntradaBastidorBruta {
    pub unidade: String,
    pub origem: OrigemBastidor,
    pub proxima_em_s: Option<i64>,
    pub ultima_em_s: Option<i64>,
    pub estado: String,
    pub descricao: String,
    /// Campos sensíveis mantidos apenas no coletor interno e SEMPRE descartados na projeção.
    pub env_bruto_descartado: BTreeMap<String, String>,
    pub args_brutos_descartados: Vec<String>,
}

impl fmt::Debug for EntradaBastidorBruta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntradaBastidorBruta")
            .field("unidade", &self.unidade)
            .field("origem", &self.origem)
            .field("proxima_em_s", &self.proxima_em_s)
            .field("ultima_em_s", &self.ultima_em_s)
            .field("estado", &self.estado)
            .field("env_bruto_descartado", &"[REDACTED]")
            .field("args_brutos_descartados", &"[REDACTED]")
            .finish()
    }
}

/// Projeção somente leitura e segura de Bastidores da Máquina (`AUT-15`, zero env/segredos/args).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaBastidorSegura {
    pub unidade: String,
    pub origem: OrigemBastidor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxima_em_s: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultima_em_s: Option<i64>,
    pub estado: String,
    pub descricao: String,
}

/// Cache puro de `30 s` para Bastidores (`C6-12.3`), fail-closed sob recuo de relógio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBastidores {
    gerado_em_s: i64,
    entradas: Vec<EntradaBastidorSegura>,
}

impl CacheBastidores {
    pub fn novo(gerado_em_s: i64, entradas: Vec<EntradaBastidorSegura>) -> Self {
        Self {
            gerado_em_s,
            entradas,
        }
    }

    /// Retorna o snapshot em cache somente se `0 <= agora_s - gerado_em_s < 30` (fail-closed em
    /// recuo de relógio `agora_s < gerado_em_s`).
    pub fn obter_se_valido(&self, agora_s: i64) -> Option<&[EntradaBastidorSegura]> {
        if agora_s < self.gerado_em_s {
            return None;
        }
        if agora_s.saturating_sub(self.gerado_em_s) < CACHE_BASTIDORES_TTL_S {
            Some(&self.entradas)
        } else {
            None
        }
    }
}

/// Projeta Bastidores da Máquina (`AUT-15`, `C6-12.3`):
/// - Exclusivo `administrador` + `completo` + `ativa` + `tipo_ator == pessoa`;
/// - Descarta 100% de `env` e `args` brutos e redige qualquer segredo/atribuição sensível da descrição.
pub fn projetar_bastidores_maquina(
    ator: &ContextoAutorizacaoC6,
    entradas_brutas: &[EntradaBastidorBruta],
    redator: &RedatorSegredos,
) -> Result<Vec<EntradaBastidorSegura>, ErroFonteBastidorC6> {
    let _ = avaliar_autorizacao_c6(ator, &OperacaoAgendaC6::ConsultarBastidores)?;

    let mut saida = Vec::with_capacity(entradas_brutas.len());
    for ent in entradas_brutas {
        let unidade_red = remover_controles_e_ansi(&redator.redigir(&ent.unidade).texto);
        let (unidade_limpa, _) = truncar_utf8_chars(unidade_red.trim(), 128);
        let estado_red = remover_controles_e_ansi(&redator.redigir(&ent.estado).texto);
        let (estado_limpo, _) = truncar_utf8_chars(estado_red.trim(), 64);

        let desc_sem_segredo = sanitizar_descricao_bastidor(&ent.descricao, redator);

        saida.push(EntradaBastidorSegura {
            unidade: unidade_limpa.to_owned(),
            origem: ent.origem,
            proxima_em_s: ent.proxima_em_s,
            ultima_em_s: ent.ultima_em_s,
            estado: estado_limpo.to_owned(),
            descricao: desc_sem_segredo,
        });
    }
    Ok(saida)
}

fn sanitizar_descricao_bastidor(bruta: &str, redator: &RedatorSegredos) -> String {
    let red = redator.redigir(bruta).texto;
    let limpo = remover_controles_e_ansi(&red);
    // Remove também atribuições inline suspeitas `CHAVE=valor` ou flags `--token`/`--password`.
    let mut tokens_seguros = Vec::new();
    let mut ocultar_proximo = false;
    for tok in limpo.split_whitespace() {
        if ocultar_proximo {
            tokens_seguros.push("[REDACTED]");
            ocultar_proximo = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "--token" | "--secret" | "--password" | "--api-key" | "--chave" | "-p"
        ) {
            tokens_seguros.push(tok);
            ocultar_proximo = true;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("secret")
                || kl.contains("pass")
                || kl.contains("key")
                || kl.contains("chave")
                || kl.contains("auth")
                || kl.contains("cookie")
            {
                tokens_seguros.push("[REDACTED]");
                continue;
            }
        }
        tokens_seguros.push(tok);
    }
    let juntado = tokens_seguros.join(" ");
    let (cortado, _) = truncar_utf8_chars(&juntado, MAX_DESCRICAO_BASTIDOR_CHARS);
    cortado.to_owned()
}

/// Estado normalizado de uma automação listada no mapa externo (`AUT-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAutomacaoExterna {
    #[default]
    Ativa,
    Pausada,
    Desconhecida,
}

impl EstadoAutomacaoExterna {
    pub fn parse(bruto: &str) -> Self {
        match bruto.trim().to_ascii_lowercase().as_str() {
            "ativa" | "ativo" | "ligada" | "ligado" | "sim" | "ok" | "em_producao" | "rodando"
            | "true" => Self::Ativa,
            "pausada" | "pausado" | "desligada" | "desligado" | "inativa" | "inativo" | "nao"
            | "não" | "false" | "arquivada" => Self::Pausada,
            _ => Self::Desconhecida,
        }
    }
}

/// Entrada estruturada extraída do mapa externo `_contexto/automacoes.md` (`AUT-16`, `C6-12.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaMapaExterno {
    pub nome: String,
    pub o_que_faz: String,
    pub onde_roda: String,
    pub quando: String,
    pub dono: String,
    pub estado: EstadoAutomacaoExterna,
    pub ativa: bool,
    pub onde_deixa_resultado: String,
    pub como_saber_se_quebrou: String,
    pub sinais_texto: Vec<String>,
}

/// Resultado do parser seguro do mapa externo (`AUT-16`, teto `256 KiB`, `M-73`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapaExternoParseado {
    pub entradas: Vec<EntradaMapaExterno>,
    pub sinais_texto_global: Vec<String>,
    pub linhas_ignoradas: usize,
}

/// Analisa `_contexto/automacoes.md` de forma puramente declarativa (`AUT-16`, `C6-12.4`):
/// - Rejeita entrada `> 256 KiB` (anti-OOM) ou UTF-8 inválido;
/// - Extrai entradas estruturadas de tabelas Markdown e/ou blocos de lista sem nunca executar nada;
/// - Aplica redação de segredos e registra sinais `M-73` por linha e no documento inteiro.
pub fn parsear_mapa_externo_md(
    bytes: &[u8],
    redator: &RedatorSegredos,
) -> Result<MapaExternoParseado, ErroFonteBastidorC6> {
    if bytes.len() > MAX_MAPA_EXTERNO_BYTES {
        return Err(ErroFonteBastidorC6::muito_grande(
            "mapa_externo.muito_grande",
            format!("Arquivo de mapa externo excede o limite de {MAX_MAPA_EXTERNO_BYTES} bytes."),
        ));
    }
    let texto = std::str::from_utf8(bytes).map_err(|_| {
        ErroFonteBastidorC6::invalido(
            "mapa_externo.utf8_invalido",
            "Arquivo de mapa externo contém UTF-8 inválido.",
        )
    })?;

    let sinais_texto_global = detectar_sinais_m73_strings(texto);
    let mut entradas: Vec<EntradaMapaExterno> = Vec::new();
    let mut linhas_ignoradas = 0usize;

    let mut cabecalho_tabela: Option<Vec<String>> = None;
    let mut aguardando_separador = false;
    let mut dentro_codigo = false;

    for linha_bruta in texto.split('\n') {
        let linha = linha_bruta.strip_suffix('\r').unwrap_or(linha_bruta);
        let trimmed = linha.trim();

        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            dentro_codigo = !dentro_codigo;
            cabecalho_tabela = None;
            aguardando_separador = false;
            continue;
        }
        if dentro_codigo || trimmed.is_empty() {
            cabecalho_tabela = None;
            aguardando_separador = false;
            continue;
        }

        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            let celulas = dividir_linha_tabela_md(trimmed);
            if celulas.is_empty() {
                linhas_ignoradas += 1;
                continue;
            }
            if aguardando_separador {
                if linha_eh_separador_tabela_md(&celulas) {
                    aguardando_separador = false;
                    continue;
                }
                cabecalho_tabela = None;
                aguardando_separador = false;
            }

            if cabecalho_tabela.is_none() {
                let cols: Vec<String> = celulas
                    .iter()
                    .map(|c| normalizar_nome_coluna_tabela(c))
                    .collect();
                cabecalho_tabela = Some(cols);
                aguardando_separador = true;
                continue;
            }

            if entradas.len() >= MAX_ENTRADAS_MAPA_EXTERNO {
                return Err(ErroFonteBastidorC6::invalido(
                    "mapa_externo.muitas_entradas",
                    format!(
                        "Mapa externo excede o limite de {MAX_ENTRADAS_MAPA_EXTERNO} entradas."
                    ),
                ));
            }

            if let Some(cols) = &cabecalho_tabela {
                if let Some(ent) = construir_entrada_tabela(cols, &celulas, linha, redator) {
                    entradas.push(ent);
                } else {
                    linhas_ignoradas += 1;
                }
            }
            continue;
        }

        cabecalho_tabela = None;
        aguardando_separador = false;

        // Também aceita entradas em lista estruturada: `- nome | onde_roda | quando | dono | estado`
        if let Some(corpo_lista) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            && corpo_lista.contains('|')
        {
            if entradas.len() >= MAX_ENTRADAS_MAPA_EXTERNO {
                return Err(ErroFonteBastidorC6::invalido(
                    "mapa_externo.muitas_entradas",
                    format!(
                        "Mapa externo excede o limite de {MAX_ENTRADAS_MAPA_EXTERNO} entradas."
                    ),
                ));
            }
            let partes: Vec<String> = corpo_lista
                .split('|')
                .map(|p| p.trim().to_owned())
                .collect();
            let cols_padrao = [
                "nome".to_owned(),
                "onde_roda".to_owned(),
                "quando".to_owned(),
                "dono".to_owned(),
                "estado".to_owned(),
            ];
            if let Some(ent) = construir_entrada_tabela(&cols_padrao, &partes, linha, redator) {
                entradas.push(ent);
            } else {
                linhas_ignoradas += 1;
            }
        } else {
            linhas_ignoradas += 1;
        }
    }

    Ok(MapaExternoParseado {
        entradas,
        sinais_texto_global,
        linhas_ignoradas,
    })
}

fn dividir_linha_tabela_md(linha: &str) -> Vec<String> {
    let interna = linha
        .strip_prefix('|')
        .unwrap_or(linha)
        .strip_suffix('|')
        .unwrap_or(linha);
    interna.split('|').map(|c| c.trim().to_owned()).collect()
}

fn linha_eh_separador_tabela_md(celulas: &[String]) -> bool {
    !celulas.is_empty()
        && celulas.iter().all(|c| {
            let t = c.trim();
            !t.is_empty()
                && t.bytes().all(|b| b == b'-' || b == b':' || b == b' ')
                && t.contains('-')
        })
}

fn normalizar_nome_coluna_tabela(bruto: &str) -> String {
    let limpo = remover_controles_e_ansi(bruto).to_ascii_lowercase();
    let mut out = String::with_capacity(limpo.len());
    let mut ultimo_sub = true;
    for ch in limpo.chars() {
        let mapped = match ch {
            'á' | 'à' | 'â' | 'ã' => 'a',
            'é' | 'ê' => 'e',
            'í' => 'i',
            'ó' | 'ô' | 'õ' => 'o',
            'ú' => 'u',
            'ç' => 'c',
            c if c.is_ascii_alphanumeric() => c,
            _ => '_',
        };
        if mapped == '_' {
            if !ultimo_sub {
                out.push('_');
                ultimo_sub = true;
            }
        } else {
            out.push(mapped);
            ultimo_sub = false;
        }
    }
    if out.ends_with('_') {
        out.pop();
    }
    out
}

fn construir_entrada_tabela(
    cols: &[String],
    celulas: &[String],
    linha_bruta: &str,
    redator: &RedatorSegredos,
) -> Option<EntradaMapaExterno> {
    let mut nome = String::new();
    let mut o_que_faz = String::new();
    let mut onde_roda = String::new();
    let mut quando = String::new();
    let mut dono = String::new();
    let mut estado_str = String::new();
    let mut onde_deixa_resultado = String::new();
    let mut como_saber_se_quebrou = String::new();

    for (idx, col) in cols.iter().enumerate() {
        let valor_bruto = celulas.get(idx).map(String::as_str).unwrap_or("");
        let valor_red = redator.redigir(valor_bruto).texto;
        let valor_limpo = remover_controles_e_ansi(&valor_red).trim().to_owned();
        let (cortado, _) = truncar_utf8_chars(&valor_limpo, 240);
        let val = cortado.to_owned();

        match col.as_str() {
            "automacao" | "nome" | "rotina" | "item" => {
                if nome.is_empty() {
                    nome = val;
                }
            }
            "o_que_faz" | "descricao" | "funcao" => o_que_faz = val,
            "onde_roda" | "onde" | "ambiente" | "executor" => onde_roda = val,
            "quando" | "gatilho" | "cadencia" | "frequencia" | "gatilho_cadencia" => quando = val,
            "dono" | "responsavel" | "titular" | "owner" => dono = val,
            "estado" | "status" | "ativa" | "situacao" => estado_str = val,
            "onde_deixa_resultado" | "resultado" | "saida" => onde_deixa_resultado = val,
            "como_saber_se_quebrou" | "alerta" | "monitoramento" => como_saber_se_quebrou = val,
            _ => {}
        }
    }

    if nome.is_empty() {
        return None;
    }

    let estado = if estado_str.is_empty() {
        EstadoAutomacaoExterna::Ativa
    } else {
        EstadoAutomacaoExterna::parse(&estado_str)
    };
    let ativa = estado == EstadoAutomacaoExterna::Ativa;
    let sinais_texto = detectar_sinais_m73_strings(linha_bruta);

    Some(EntradaMapaExterno {
        nome,
        o_que_faz,
        onde_roda,
        quando,
        dono,
        estado,
        ativa,
        onde_deixa_resultado,
        como_saber_se_quebrou,
        sinais_texto,
    })
}

// =============================================================================
// C6-04 + C6-30 — Matriz consolidada de autorização
// =============================================================================

/// Tipo de ator na cadeia `C6-04.1` (`S-8`, `S-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorAgenda {
    Pessoa,
    Servico,
}

/// Escopo do aparelho autenticado (`CM-13`, `C6-04.1.8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

/// Contexto completo avaliado pela cadeia fechada `C6-04` + matriz `C6-30`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoAutorizacaoC6 {
    pub parametro_proibido_query: bool,
    pub superficie_nativa_com_cookie: bool,
    pub autenticado: bool,
    pub origem_valida: bool,
    pub dois_passos_pendente: bool,
    pub tipo_ator: TipoAtorAgenda,
    pub papel: PapelGlobal,
    pub escopo_acesso: EscopoAcesso,
    pub estado_conta: EstadoConta,
    pub escopo_aparelho: EscopoAparelho,
    pub nivel3_confirmado: bool,
    pub pessoa: String,
    pub areas_papeis: BTreeMap<String, PapelArea>,
    pub areas_arquivadas: BTreeSet<String>,
    pub escopos_servico: BTreeSet<String>,
}

/// Operações da matriz fechada `C6-30`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operacao", rename_all = "snake_case")]
pub enum OperacaoAgendaC6 {
    ListarRotinas {
        todas_instalacao: bool,
        area_id: Option<String>,
    },
    GerirRotinaPura {
        dono: String,
        area_id: Option<String>,
        eh_mutacao: bool,
    },
    ProporScriptOuGateCmd {
        area_id: Option<String>,
    },
    GerirOuAprovarScriptOuGateCmd {
        mover_vinculo: bool,
    },
    DispararScriptAprovado {
        dono: String,
        area_id: Option<String>,
    },
    VerLogScript {
        dono: String,
        area_id: Option<String>,
    },
    ListarAppTimers,
    RodarAppTimerManual,
    GerirGatilhosWebhooks {
        dono: String,
        area_id: Option<String>,
        eh_webhook_saida_ou_rotacao: bool,
    },
    ConsultarBastidores,
    LerMapaExterno {
        area_id: String,
    },
    EmitirAviso {
        destinatario: String,
    },
    LerAvisosSino {
        destinatario: String,
        eh_aviso_de_app_ou_conta: bool,
    },
    MarcarAvisosLidosPainel {
        destinatario: String,
    },
    MarcarAvisoLidoLeituras {
        destinatario: String,
        eh_aviso_de_app_ou_conta: bool,
    },
    ConsultarLimitesAgentes {
        escopo_instalacao: bool,
    },
    GerirEsperaLimite {
        dono: String,
        eh_mutacao: bool,
    },
    GerirEsperaNo {
        dono: String,
        no_autorizado_a7: bool,
        eh_mutacao: bool,
    },
    TrocarDonoMotorLote,
}

impl OperacaoAgendaC6 {
    pub const fn eh_mutacao(&self) -> bool {
        match self {
            Self::ListarRotinas { .. }
            | Self::VerLogScript { .. }
            | Self::ListarAppTimers
            | Self::ConsultarBastidores
            | Self::LerMapaExterno { .. }
            | Self::LerAvisosSino { .. }
            | Self::ConsultarLimitesAgentes { .. } => false,
            Self::GerirRotinaPura { eh_mutacao, .. }
            | Self::GerirEsperaLimite { eh_mutacao, .. }
            | Self::GerirEsperaNo { eh_mutacao, .. } => *eh_mutacao,
            Self::ProporScriptOuGateCmd { .. }
            | Self::GerirOuAprovarScriptOuGateCmd { .. }
            | Self::DispararScriptAprovado { .. }
            | Self::RodarAppTimerManual
            | Self::GerirGatilhosWebhooks { .. }
            | Self::EmitirAviso { .. }
            | Self::MarcarAvisosLidosPainel { .. }
            | Self::MarcarAvisoLidoLeituras { .. }
            | Self::TrocarDonoMotorLote => true,
        }
    }

    pub const fn exige_nivel3(&self) -> bool {
        match self {
            Self::GerirOuAprovarScriptOuGateCmd { .. } | Self::TrocarDonoMotorLote => true,
            Self::GerirGatilhosWebhooks {
                eh_webhook_saida_ou_rotacao,
                ..
            } => *eh_webhook_saida_ou_rotacao,
            _ => false,
        }
    }
}

/// Decisão positiva detalhada de autorização (`C6-04`, `C6-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoAutorizacaoC6 {
    pub permitido: bool,
    pub nivel3_verificado: bool,
    pub somente_proposta_pendente_n3: bool,
}

/// Avaliador puro da cadeia fechada `C6-04.1` (9 passos) e da matriz `C6-30`.
pub fn avaliar_autorizacao_c6(
    ctx: &ContextoAutorizacaoC6,
    op: &OperacaoAgendaC6,
) -> Result<DecisaoAutorizacaoC6, ErroFonteBastidorC6> {
    // Passos 1..5: cadeia central de entrada (`C6-04.1.1..5`, ordem 401 antes de 403 em Origin!).
    if ctx.parametro_proibido_query {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "auth.parametro_proibido",
            "Segredo ou token em query string é proibido.",
        ));
    }
    if ctx.superficie_nativa_com_cookie {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.superficie_invalida",
            "Superfície nativa não pode carregar cookie de sessão web.",
        ));
    }
    if !ctx.autenticado {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "auth.nao_autenticado",
            "Autenticação obrigatória.",
        ));
    }
    // Passo 3 (`C6-04.1.3`): vigência da conta (`estado == ativa`) antes da checagem de Origin (401).
    if ctx.estado_conta != EstadoConta::Ativa {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "conta.inativa",
            "Conta não está ativa.",
        ));
    }
    if op.eh_mutacao() && !ctx.origem_valida {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.origem_invalida",
            "Cabeçalho Origin inválido para mutação.",
        ));
    }
    if ctx.dois_passos_pendente {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.dois_passos_obrigatorio",
            "Confirmação de dois passos pendente.",
        ));
    }

    // Passo 7 antecipado para allowlist fechada de `so_apps` (`C6-04.1.7`, `C3-18.1`, `TC6-13`).
    if ctx.escopo_acesso == EscopoAcesso::SoApps {
        return avaliar_allowlist_so_apps(ctx, op);
    }

    // Passo 8: restrição de aparelho `leitura` (`CM-13`, `C6-04.1.8`).
    if op.eh_mutacao()
        && ctx.escopo_aparelho == EscopoAparelho::Leitura
        && !matches!(op, OperacaoAgendaC6::MarcarAvisoLidoLeituras { .. })
    {
        return Err(ErroFonteBastidorC6::proibido(
            "aparelho.escopo_leitura",
            "Aparelho em escopo de leitura não pode executar mutações.",
        ));
    }

    let eh_admin_pessoa =
        ctx.papel == PapelGlobal::Administrador && ctx.tipo_ator == TipoAtorAgenda::Pessoa;

    // Passo 8 (Nível 3 administrativo `CM-27`): verifica Nível 3 sem early return para que o passo 9
    // (ex.: bloqueio de `areas_arquivadas` em `GerirGatilhosWebhooks`) sempre execute.
    let nivel3_verificado = if op.exige_nivel3() {
        exigir_nivel3_administrativo(ctx)?;
        true
    } else {
        false
    };

    match op {
        OperacaoAgendaC6::ListarRotinas {
            todas_instalacao,
            area_id,
        } => {
            if *todas_instalacao && !eh_admin_pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "agenda.admin_obrigatorio",
                    "Listagem global da instalação exige administrador.",
                ));
            }
            if let Some(aid) = area_id {
                validar_acesso_area_leitura(ctx, aid)?;
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::GerirRotinaPura {
            dono,
            area_id,
            eh_mutacao,
        } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico && *eh_mutacao {
                // Serviço só lê rotinas ou cria agendado `de_agente` (não muta rotina humana).
                return Err(ErroFonteBastidorC6::proibido(
                    "agenda.servico_somente_leitura",
                    "Ator de serviço não pode alterar rotinas diretamente.",
                ));
            }
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "agenda.recurso_alheio",
                    "Sem permissão sobre rotina de outra pessoa.",
                ));
            }
            if let Some(aid) = area_id {
                if *eh_mutacao {
                    validar_acesso_area_operacao(ctx, aid)?;
                } else {
                    validar_acesso_area_leitura(ctx, aid)?;
                }
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::ProporScriptOuGateCmd { area_id } => {
            if let Some(aid) = area_id {
                validar_acesso_area_operacao(ctx, aid)?;
            } else if ctx.tipo_ator == TipoAtorAgenda::Pessoa
                && ctx.papel == PapelGlobal::Usuario
                && !ctx.areas_papeis.is_empty()
                && ctx
                    .areas_papeis
                    .values()
                    .all(|&p| p == PapelArea::SomenteLeitura)
            {
                return Err(ErroFonteBastidorC6::proibido(
                    "script.somente_leitura",
                    "Membro somente leitura não pode propor scripts.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: true,
            })
        }

        OperacaoAgendaC6::GerirOuAprovarScriptOuGateCmd { .. }
        | OperacaoAgendaC6::TrocarDonoMotorLote => {
            // Já tratado acima por `exige_nivel3()`, mantido por exaustividade fail-closed.
            exigir_nivel3_administrativo(ctx)?;
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: true,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::DispararScriptAprovado { dono, area_id } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico {
                if !ctx
                    .escopos_servico
                    .contains(ESCOPO_SERVICO_AGENDADOR_INTERNO)
                {
                    return Err(ErroFonteBastidorC6::proibido(
                        "script.escopo_servico_ausente",
                        "Ator de serviço exige escopo explícito 'agenda:agendador_interno' para disparar script.",
                    ));
                }
                if let Some(aid) = area_id
                    && ctx.areas_arquivadas.contains(aid)
                {
                    return Err(ErroFonteBastidorC6::proibido(
                        "area.arquivada",
                        "Área arquivada não aceita disparo de scripts.",
                    ));
                }
                return Ok(DecisaoAutorizacaoC6 {
                    permitido: true,
                    nivel3_verificado,
                    somente_proposta_pendente_n3: false,
                });
            }
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "script.recurso_alheio",
                    "Sem permissão para disparar script de outra pessoa.",
                ));
            }
            if let Some(aid) = area_id {
                validar_acesso_area_operacao(ctx, aid)?;
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::VerLogScript { dono, area_id } => {
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "script.recurso_alheio",
                    "Sem permissão para ler logs de script de outra pessoa.",
                ));
            }
            if let Some(aid) = area_id {
                validar_acesso_area_leitura(ctx, aid)?;
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::ListarAppTimers => Ok(DecisaoAutorizacaoC6 {
            permitido: true,
            nivel3_verificado: false,
            somente_proposta_pendente_n3: false,
        }),

        OperacaoAgendaC6::RodarAppTimerManual => {
            if !eh_admin_pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "app_timer.admin_obrigatorio",
                    "Disparo manual de app_timer exige administrador humano.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::GerirGatilhosWebhooks {
            dono,
            area_id,
            eh_webhook_saida_ou_rotacao: _,
        } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico {
                return Err(ErroFonteBastidorC6::proibido(
                    "webhook.servico_proibido",
                    "Ator de serviço não pode gerir fontes ou regras de webhook.",
                ));
            }
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "webhook.recurso_alheio",
                    "Sem permissão sobre webhook de outra pessoa.",
                ));
            }
            if let Some(aid) = area_id {
                validar_acesso_area_operacao(ctx, aid)?;
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::ConsultarBastidores => {
            if !eh_admin_pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "bastidores.admin_obrigatorio",
                    "Consulta de bastidores da máquina é exclusiva de administrador humano.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::LerMapaExterno { area_id } => {
            validar_acesso_area_leitura(ctx, area_id)?;
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::EmitirAviso { destinatario } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico {
                if !ctx.escopos_servico.contains("avisos:emitir") {
                    return Err(ErroFonteBastidorC6::proibido(
                        "aviso.escopo_servico_ausente",
                        "Ator de serviço precisa do escopo 'avisos:emitir'.",
                    ));
                }
            } else if !eh_admin_pessoa && destinatario != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "aviso.destinatario_proibido",
                    "Usuário comum só pode emitir aviso para si mesmo.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::LerAvisosSino { destinatario, .. } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico
                && !ctx.escopos_servico.contains("avisos:ler")
            {
                return Err(ErroFonteBastidorC6::proibido(
                    "aviso.escopo_servico_ausente",
                    "Ator de serviço precisa do escopo 'avisos:ler'.",
                ));
            }
            if destinatario != &ctx.pessoa {
                // `404` sem oráculo para `ref` alheio (`C6-16.2`, `C6-30`).
                return Err(ErroFonteBastidorC6::nao_encontrado(
                    "aviso.nao_encontrado",
                    "Aviso não encontrado.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::MarcarAvisosLidosPainel { destinatario } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico {
                return Err(ErroFonteBastidorC6::proibido(
                    "aviso.servico_proibido",
                    "Ator de serviço não marca avisos pelo painel.",
                ));
            }
            if destinatario != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "aviso.recurso_alheio",
                    "Sem permissão para marcar avisos de outra pessoa.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::MarcarAvisoLidoLeituras { destinatario, .. } => {
            if ctx.tipo_ator == TipoAtorAgenda::Servico {
                return Err(ErroFonteBastidorC6::proibido(
                    "aviso.servico_proibido",
                    "Ator de serviço não marca leituras de pessoa.",
                ));
            }
            if destinatario != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::nao_encontrado(
                    "aviso.nao_encontrado",
                    "Aviso não encontrado.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::ConsultarLimitesAgentes { escopo_instalacao } => {
            if *escopo_instalacao && !eh_admin_pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "limites.admin_obrigatorio",
                    "Escopo de instalação em limites exige administrador humano.",
                ));
            }
            if ctx.tipo_ator == TipoAtorAgenda::Servico
                && !ctx.escopos_servico.contains("agentes:limites:ler")
            {
                return Err(ErroFonteBastidorC6::proibido(
                    "limites.escopo_servico_ausente",
                    "Ator de serviço exige escopo 'agentes:limites:ler'.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::GerirEsperaLimite { dono, eh_mutacao } => {
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "espera_limite.recurso_alheio",
                    "Sem permissão sobre espera por limite de outra pessoa.",
                ));
            }
            if *eh_mutacao
                && ctx.tipo_ator == TipoAtorAgenda::Pessoa
                && ctx.papel == PapelGlobal::Usuario
                && !ctx.areas_papeis.is_empty()
                && ctx
                    .areas_papeis
                    .values()
                    .all(|&p| p == PapelArea::SomenteLeitura)
            {
                return Err(ErroFonteBastidorC6::proibido(
                    "espera_limite.somente_leitura",
                    "Membro somente leitura não pode alterar ou cancelar esperas por limite.",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }

        OperacaoAgendaC6::GerirEsperaNo {
            dono,
            no_autorizado_a7,
            eh_mutacao,
        } => {
            if *eh_mutacao
                && ctx.tipo_ator == TipoAtorAgenda::Pessoa
                && ctx.papel == PapelGlobal::Usuario
                && !ctx.areas_papeis.is_empty()
                && ctx
                    .areas_papeis
                    .values()
                    .all(|&p| p == PapelArea::SomenteLeitura)
            {
                return Err(ErroFonteBastidorC6::proibido(
                    "espera_no.somente_leitura",
                    "Membro somente leitura não pode criar ou alterar esperas por nó.",
                ));
            }
            if !*no_autorizado_a7 {
                return Err(ErroFonteBastidorC6::proibido(
                    "no.isolamento_usuario_so",
                    "Operação recusada pelo isolamento de usuário do SO (A7).",
                ));
            }
            if !eh_admin_pessoa && dono != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::proibido(
                    "no.isolamento_usuario_so",
                    "Operação recusada pelo isolamento de usuário do SO (A7).",
                ));
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }
    }
}

fn validar_precondicoes_acesso_padrao(
    ctx: &ContextoAutorizacaoC6,
    eh_mutacao: bool,
) -> Result<(), ErroFonteBastidorC6> {
    if ctx.parametro_proibido_query {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "auth.parametro_proibido",
            "Segredo ou token em query string é proibido.",
        ));
    }
    if ctx.superficie_nativa_com_cookie {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.superficie_invalida",
            "Superfície nativa não pode carregar cookie de sessão web.",
        ));
    }
    if !ctx.autenticado {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "auth.nao_autenticado",
            "Autenticação obrigatória.",
        ));
    }
    if ctx.estado_conta != EstadoConta::Ativa {
        return Err(ErroFonteBastidorC6::nao_autenticado(
            "conta.inativa",
            "Conta não está ativa.",
        ));
    }
    if eh_mutacao && !ctx.origem_valida {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.origem_invalida",
            "Cabeçalho Origin inválido para mutação.",
        ));
    }
    if ctx.dois_passos_pendente {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.dois_passos_obrigatorio",
            "Confirmação de dois passos pendente.",
        ));
    }
    if ctx.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroFonteBastidorC6::somente_apps());
    }
    Ok(())
}

fn avaliar_allowlist_so_apps(
    ctx: &ContextoAutorizacaoC6,
    op: &OperacaoAgendaC6,
) -> Result<DecisaoAutorizacaoC6, ErroFonteBastidorC6> {
    match op {
        OperacaoAgendaC6::LerAvisosSino {
            destinatario,
            eh_aviso_de_app_ou_conta,
        }
        | OperacaoAgendaC6::MarcarAvisoLidoLeituras {
            destinatario,
            eh_aviso_de_app_ou_conta,
        } => {
            if ctx.tipo_ator != TipoAtorAgenda::Pessoa {
                return Err(ErroFonteBastidorC6::somente_apps());
            }
            if destinatario != &ctx.pessoa {
                return Err(ErroFonteBastidorC6::nao_encontrado(
                    "aviso.nao_encontrado",
                    "Aviso não encontrado.",
                ));
            }
            if !*eh_aviso_de_app_ou_conta {
                return Err(ErroFonteBastidorC6::somente_apps());
            }
            Ok(DecisaoAutorizacaoC6 {
                permitido: true,
                nivel3_verificado: false,
                somente_proposta_pendente_n3: false,
            })
        }
        _ => Err(ErroFonteBastidorC6::somente_apps()),
    }
}

fn exigir_nivel3_administrativo(ctx: &ContextoAutorizacaoC6) -> Result<(), ErroFonteBastidorC6> {
    if ctx.tipo_ator != TipoAtorAgenda::Pessoa {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.nivel3_servico_proibido",
            "Ator de serviço nunca pode satisfazer confirmação Nível 3.",
        ));
    }
    if ctx.papel != PapelGlobal::Administrador || ctx.escopo_acesso != EscopoAcesso::Completo {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.nivel3_admin_obrigatorio",
            "Ação Nível 3 exige administrador com escopo completo.",
        ));
    }
    if ctx.escopo_aparelho != EscopoAparelho::Admin {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.nivel3_aparelho_admin_obrigatorio",
            "Ação Nível 3 exige aparelho com escopo admin.",
        ));
    }
    if !ctx.nivel3_confirmado {
        return Err(ErroFonteBastidorC6::proibido(
            "auth.nivel3_desafio_obrigatorio",
            "Ação administrativa exige desafio assinado admin_nivel3.",
        ));
    }
    Ok(())
}

fn validar_acesso_area_leitura(
    ctx: &ContextoAutorizacaoC6,
    area_id: &str,
) -> Result<(), ErroFonteBastidorC6> {
    if ctx.papel == PapelGlobal::Administrador && ctx.tipo_ator == TipoAtorAgenda::Pessoa {
        return Ok(());
    }
    if !ctx.areas_papeis.contains_key(area_id) {
        return Err(ErroFonteBastidorC6::proibido(
            "area.sem_acesso",
            "Sem acesso à área informada.",
        ));
    }
    Ok(())
}

fn validar_acesso_area_operacao(
    ctx: &ContextoAutorizacaoC6,
    area_id: &str,
) -> Result<(), ErroFonteBastidorC6> {
    if ctx.areas_arquivadas.contains(area_id) {
        return Err(ErroFonteBastidorC6::proibido(
            "area.arquivada",
            "Área arquivada não aceita mutações.",
        ));
    }
    if ctx.papel == PapelGlobal::Administrador && ctx.tipo_ator == TipoAtorAgenda::Pessoa {
        return Ok(());
    }
    match ctx.areas_papeis.get(area_id).copied() {
        Some(papel) if papel.pode_operar() => Ok(()),
        _ => Err(ErroFonteBastidorC6::proibido(
            "area.sem_permissao_mutacao",
            "Sem permissão operacional na área informada.",
        )),
    }
}

// =============================================================================
// Helpers puros de validação, YAML escalar seguro e SHA-256
// =============================================================================

/// Valida `slug` de `agenda_itens`: `1..=64` ASCII minúsculo `[a-z0-9._-]`, sem `/`, `\` ou `..`.
pub fn validar_slug_agenda(slug: &str) -> Result<(), ErroFonteBastidorC6> {
    if slug.is_empty() || slug.len() > MAX_SLUG_AGENDA_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.slug_tamanho",
            format!("slug deve ter entre 1 e {MAX_SLUG_AGENDA_BYTES} bytes."),
        ));
    }
    if slug == "." || slug.contains("..") || slug.contains('/') || slug.contains('\\') {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.slug_invalido",
            "slug não pode conter '/', '\\' nem '..'.",
        ));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.slug_caracteres",
            "slug aceita apenas letras ASCII minúsculas, dígitos, '-', '_' e '.'.",
        ));
    }
    Ok(())
}

/// Valida `app_slug` (`1..=32` minúsculo `[a-z0-9-]`).
pub fn validar_app_slug(app_slug: &str) -> Result<(), ErroFonteBastidorC6> {
    if app_slug.is_empty() || app_slug.len() > MAX_APP_SLUG_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.app_slug_tamanho",
            format!("app_slug deve ter entre 1 e {MAX_APP_SLUG_BYTES} bytes."),
        ));
    }
    if app_slug.starts_with('-')
        || app_slug.ends_with('-')
        || !app_slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.app_slug_invalido",
            "app_slug aceita apenas [a-z0-9-] sem hífen nas extremidades.",
        ));
    }
    Ok(())
}

/// Valida `nome` (`1..=80` chars UTF-8, sem controles nem sinais `M-73`).
pub fn validar_nome_agenda(nome: &str) -> Result<String, ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(nome, "nome")?;
    let trimmed = nome.trim();
    if trimmed.is_empty() {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.nome_vazio",
            "nome não pode ser vazio.",
        ));
    }
    if trimmed.chars().count() > MAX_NOME_AGENDA_CHARS {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.nome_muito_longo",
            format!("nome excede {MAX_NOME_AGENDA_CHARS} caracteres."),
        ));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.nome_multilinha",
            "nome deve ocupar uma única linha.",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Valida identificador de fuso horário IANA (`UTC`, `Etc/UTC`, `America/Sao_Paulo`, etc.).
pub fn validar_fuso_iana(fuso: &str) -> Result<String, ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(fuso, "fuso")?;
    let s = fuso.trim();
    if s.is_empty() || s.len() > MAX_FUSO_IANA_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.fuso_invalido",
            format!("fuso IANA deve ter entre 1 e {MAX_FUSO_IANA_BYTES} bytes."),
        ));
    }
    if s == "UTC" {
        return Ok("UTC".to_owned());
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") || s.contains("..") {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.fuso_invalido",
            "fuso IANA contém formato de caminho inválido.",
        ));
    }
    let segmentos: Vec<&str> = s.split('/').collect();
    if !(2..=3).contains(&segmentos.len()) {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.fuso_invalido",
            "fuso IANA deve ser 'UTC' ou '<Regiao>/<Cidade>'.",
        ));
    }
    let regiao = segmentos.first().copied().unwrap_or("");
    if !REGIOES_IANA_VALIDAS.contains(&regiao) {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.fuso_regiao_desconhecida",
            format!("Região de fuso IANA inválida: '{regiao}'."),
        ));
    }
    for seg in segmentos.iter().skip(1) {
        if seg.is_empty()
            || seg == &"."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return Err(ErroFonteBastidorC6::invalido(
                "agenda.fuso_segmento_invalido",
                "Segmento inválido no identificador de fuso IANA.",
            ));
        }
    }
    Ok(s.to_owned())
}

/// Valida caminho relativo (`pasta_rel` / `arquivo_md_rel`), barrando `/`, `\`, `..`, `.`,
/// prefixo de drive, controles e sinais `M-73`.
pub fn validar_pasta_relativa(
    caminho: &str,
    exigir_extensao_md: bool,
) -> Result<String, ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(caminho, "caminho")?;
    let s = caminho.trim();
    if s.is_empty() || s.len() > MAX_PASTA_REL_BYTES {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.caminho_tamanho",
            format!("caminho relativo deve ter entre 1 e {MAX_PASTA_REL_BYTES} bytes."),
        ));
    }
    if s.starts_with('/')
        || s.ends_with('/')
        || s.contains('\\')
        || s.contains("..")
        || s.contains("//")
        || s.contains(':')
        || s.chars()
            .any(|c| matches!(c, '*' | '?' | '$' | '`' | ';' | '|' | '&' | '<' | '>'))
    {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.caminho_invalido",
            "caminho relativo não pode ser absoluto nem conter '..', '\\', '//', ':' ou metacaracteres.",
        ));
    }
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErroFonteBastidorC6::invalido(
                "agenda.caminho_travessia",
                "caminho relativo contém segmento inválido.",
            ));
        }
    }
    if exigir_extensao_md && !s.ends_with(".md") {
        return Err(ErroFonteBastidorC6::invalido(
            "agenda.arquivo_md_extensao",
            "arquivo_md_rel deve terminar com '.md'.",
        ));
    }
    Ok(s.to_owned())
}

pub(crate) fn validar_identificador_simples(
    valor: &str,
    campo: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(valor, campo)?;
    if valor.len() < min_len || valor.len() > max_len {
        return Err(ErroFonteBastidorC6::invalido(
            format!("agenda.{campo}_tamanho"),
            format!("{campo} deve ter entre {min_len} e {max_len} bytes."),
        ));
    }
    if valor == "."
        || valor.contains("..")
        || valor.contains('/')
        || valor.contains('\\')
        || valor.contains(':')
        || !valor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ErroFonteBastidorC6::invalido(
            format!("agenda.{campo}_invalido"),
            format!("{campo} contém caracteres não permitidos."),
        ));
    }
    Ok(())
}

fn validar_texto_simples_sem_controle(
    valor: &str,
    campo: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), ErroFonteBastidorC6> {
    garantir_sem_m73_nem_controle(valor, campo)?;
    let n = valor.chars().count();
    if n < min_len || n > max_len || valor.contains('\n') || valor.contains('\r') {
        return Err(ErroFonteBastidorC6::invalido(
            format!("agenda.{campo}_invalido"),
            format!("{campo} deve ter entre {min_len} e {max_len} caracteres em linha única."),
        ));
    }
    Ok(())
}

pub(crate) fn detectar_sinais_m73_strings(s: &str) -> Vec<String> {
    detectar_sinais_m73(s)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub(crate) fn garantir_sem_m73_nem_controle(
    s: &str,
    campo: &str,
) -> Result<(), ErroFonteBastidorC6> {
    let sinais = detectar_sinais_m73(s);
    if !sinais.is_empty() {
        let tipo = if sinais.contains(&SINAL_M73_DIRECAO) {
            SINAL_M73_DIRECAO
        } else if sinais.contains(&SINAL_M73_LARGURA_ZERO) {
            SINAL_M73_LARGURA_ZERO
        } else {
            SINAL_M73_CONTROLE
        };
        return Err(ErroFonteBastidorC6::invalido(
            format!("texto.m73_{tipo}"),
            format!("Campo '{campo}' contém caractere proibido ({tipo} / M-73)."),
        ));
    }
    if s.chars().any(|c| {
        let u = c as u32;
        u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u)
    }) {
        return Err(ErroFonteBastidorC6::invalido(
            "texto.controle_proibido",
            format!("Campo '{campo}' contém caractere de controle proibido."),
        ));
    }
    Ok(())
}

fn decodificar_valor_escalar_yaml(valor_bruto: &str) -> Result<String, ErroFonteBastidorC6> {
    let trimmed = valor_bruto.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    // Bloqueia sintaxes YAML perigosas ou estruturadas (tags, anchors, aliases, blocos),
    // mantendo compatibilidade com expressões cron não-citadas iniciadas por `* ` ou `*/`.
    let eh_alias_yaml =
        trimmed.starts_with('*') && !trimmed.starts_with("* ") && !trimmed.starts_with("*/");
    if trimmed.starts_with('!')
        || trimmed.starts_with('&')
        || eh_alias_yaml
        || trimmed.starts_with('[')
        || trimmed.starts_with('{')
        || matches!(trimmed, "|" | ">" | "|-" | ">-" | "|+" | ">+")
    {
        return Err(ErroFonteBastidorC6::invalido(
            "rotina_md.yaml_sintaxe_proibida",
            "Frontmatter não aceita tags, anchors, aliases, coleções inline nem blocos YAML.",
        ));
    }

    if let Some(dentro) = trimmed.strip_prefix('"') {
        let Some(corpo) = dentro.strip_suffix('"') else {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.aspas_nao_fechadas",
                "String com aspas duplas não fechada no frontmatter.",
            ));
        };
        let mut out = String::with_capacity(corpo.len());
        let mut chars = corpo.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(_) | None => {
                        return Err(ErroFonteBastidorC6::invalido(
                            "rotina_md.escape_nao_suportado",
                            "Escape não suportado em valor de frontmatter (apenas \\\" e \\\\).",
                        ));
                    }
                }
            } else if c == '"' {
                return Err(ErroFonteBastidorC6::invalido(
                    "rotina_md.aspas_invalidas",
                    "Aspas duplas não escapadas dentro de valor citado no frontmatter.",
                ));
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }

    if let Some(dentro) = trimmed.strip_prefix('\'') {
        let Some(corpo) = dentro.strip_suffix('\'') else {
            return Err(ErroFonteBastidorC6::invalido(
                "rotina_md.aspas_nao_fechadas",
                "String com aspas simples não fechada no frontmatter.",
            ));
        };
        let mut out = String::with_capacity(corpo.len());
        let mut chars = corpo.chars();
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.next() == Some('\'') {
                    out.push('\'');
                } else {
                    return Err(ErroFonteBastidorC6::invalido(
                        "rotina_md.aspas_invalidas",
                        "Aspas simples não escapadas dentro de valor citado no frontmatter.",
                    ));
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }

    Ok(trimmed.to_owned())
}

fn codificar_valor_yaml_seguro(valor: &str) -> String {
    let precisa_aspas = valor.is_empty()
        || valor.starts_with([
            ' ', '\t', '-', '?', ':', '!', '&', '*', '[', ']', '{', '}', '#', '"', '\'', '|', '>',
        ])
        || valor.ends_with([' ', '\t'])
        || valor.contains(':')
        || valor.contains('#')
        || valor.contains('"')
        || valor.contains('\\')
        || valor.contains('*');
    if !precisa_aspas {
        return valor.to_owned();
    }
    let mut out = String::with_capacity(valor.len() + 2);
    out.push('"');
    for c in valor.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_booleano_frontmatter(valor: &str) -> Result<bool, ErroFonteBastidorC6> {
    match valor.trim().to_ascii_lowercase().as_str() {
        "true" | "sim" | "1" => Ok(true),
        "false" | "nao" | "não" | "0" => Ok(false),
        _ => Err(ErroFonteBastidorC6::invalido(
            "rotina_md.booleano_invalido",
            format!("Valor booleano inválido para 'ligada': '{valor}'."),
        )),
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(TAB[(b >> 4) as usize] as char);
        out.push(TAB[(b & 0x0F) as usize] as char);
    }
    out
}
