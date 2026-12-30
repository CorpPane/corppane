//! Fiscal central de subidas e coordenação de lotes
//! (porte de `fiscal-subidas.ts` + leitura/limpeza de estado de `watchdog-subidas.ts`).
//!
//! Fronteira de autoridade (Fase 0A):
//! - `@fiscal-subidas` opera apenas como `'app'` (nunca `como_pessoa`): diagnostica, cobra com
//!   cooldown persistido + cache RAM limitado e propõe ações estruturadas (`propor_acao`) em
//!   `duvidas` com rótulo canônico derivado exclusivamente no servidor;
//! - A execução 1-clique (`executar_acao_fiscal`) exige `p.tela_com_login()` (`via == "tela"` e
//!   `!eh_ponte`, devolvendo `403` para agentes/ponte), confere titularidade (`403` anti-IDOR),
//!   valida correspondência exata de `{acao, entregas}` na `duvida_id` (`409`) e aborta em modo
//!   fail-closed (`503`) antes de qualquer mutação se uma conversa executora em `subindo` não puder
//!   ser parada ou confirmada inativa.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::{AvisoSinoAgenda, PessoaAgenda, corta_utf8};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::fiscal_regua::{
    APROVADA_TRAVADA_MS, ChaveFiscal, EntradaMotivoSubindo, JANELA_ESTAT_MS, PRONTA_DEMORA_MS,
    REVISAO_PARADA, REVISAO_QUE_SEGURA, ResumoGrupoLote, SEM_DECLARAR_DEMORA_MS,
    SEM_DECLARAR_MAX_IDADE_MS, SUBINDO_PAROU_MS, chave_aprovada, chave_falhou, chave_juntar,
    chave_revisao, chave_sem_declarar, chave_subindo, eh_oportunidade_de_lote, falhou_sem_acao,
    motivo_subindo_parada, referencia_entrega_no_texto, revisao_parada,
};
use crate::release::{
    AcaoMudarEntrega, COLS_ENTREGA, ENTREGA_ABERTA, EntradaAprovarLote, EntregaLinha, FutSubir,
    MAX_NO_LOTE, ServicoSubida, ViaSubida, eh_inicio_da_subida, mapear_entrega, mesmo_sha,
    validar_produto, via_de_entrega,
};

pub const SLUG_FISCAL_SUBIDAS: &str = "fiscal-subidas";
pub const SLUG_CHEFE: &str = "chefe";
pub const AREA_FISCAL_SUBIDAS: &str = "so-infra/fiscal-subidas";
pub const SLUG_ROTINA_FISCAL_SUBIDAS: &str = "so-fiscal-subidas";

pub const COOLDOWN_COBRANCA_MS: i64 = 30 * 60_000;
pub const RESUMO_TTL_MS: i64 = 10_000;
pub const MAX_ENTREGAS_ACAO: usize = 32;
pub const MAX_ACOES_PROPOSTA: usize = 6;
pub const PREFIXO_WATCHDOG_SUBIDA: &str = "watchdog_subida:";
pub const MAX_TENTATIVAS_WATCHDOG: i64 = 2;
pub const PREFIXO_COBRANCAS_CONVERSA: &str = "fiscal_cobrancas_estado:";
pub const MAX_COBRANCAS_SEM_AVANCO: u32 = 4;
pub const ACAO_FISCAL_TRAVADA: &str = "fiscal-travada";

fn bool_eh_falso(b: &bool) -> bool {
    !*b
}

pub const MAX_CACHE_RESUMO_RAM: usize = 256;
pub const MAX_COOLDOWN_RAM: usize = 2_048;

// ── Tipos de ação fiscal e watchdog ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAcaoFiscal {
    Voltar,
    VoltarESubirLote,
    Aprovar,
    Retirar,
    NoAr,
}

impl TipoAcaoFiscal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Voltar => "voltar",
            Self::VoltarESubirLote => "voltar_e_subir_lote",
            Self::Aprovar => "aprovar",
            Self::Retirar => "retirar",
            Self::NoAr => "no_ar",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s {
            "voltar" => Ok(Self::Voltar),
            "voltar_e_subir_lote" => Ok(Self::VoltarESubirLote),
            "aprovar" => Ok(Self::Aprovar),
            "retirar" => Ok(Self::Retirar),
            "no_ar" => Ok(Self::NoAr),
            _ => Err(Recusa::entrada_invalida(
                "Tipo de ação fiscal inválido (use voltar, voltar_e_subir_lote, aprovar, retirar ou no_ar).",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcaoFiscalPronta {
    pub rotulo: String,
    pub acao: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "pararConversa")]
    pub parar_conversa: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcaoFiscalEntrada {
    pub acao: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    #[serde(default)]
    pub parar_conversa: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DadosDuvidaFiscalAcao {
    pub acoes: Vec<AcaoFiscalPronta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstadoWatchdogSubida {
    pub email: String,
    pub entrega_id: i64,
    pub lote_id: Option<i64>,
    pub conversa_id: Option<i64>,
    pub mandada_em: i64,
    pub estado: String,
    pub motivo: String,
    pub tentativas: i64,
    pub max_tentativas: i64,
    pub ultimo_erro: String,
    pub ultima_tentativa_em: Option<i64>,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoWatchdogItem {
    pub estado: String,
    pub motivo: String,
    pub tentativas: i64,
    pub max_tentativas: i64,
    pub ultimo_erro: String,
}

// ── Tipos do diagnóstico ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubindoParada {
    pub id: i64,
    pub produto: String,
    pub repo: String,
    pub branch: String,
    pub sha: String,
    pub via: ViaSubida,
    pub lote: Option<i64>,
    pub conversa_id: Option<i64>,
    pub idade_ms: i64,
    pub motivo: String,
    pub gravidade: String,
    pub detalhe: String,
    pub watchdog: Option<ResumoWatchdogItem>,
    pub acoes_prontas: Vec<AcaoFiscalPronta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AprovadaTravada {
    pub id: i64,
    pub produto: String,
    pub branch: String,
    pub via: ViaSubida,
    pub lote: Option<i64>,
    pub conversa_id: i64,
    pub idade_ms: i64,
    pub detalhe: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisaoParada {
    pub id: i64,
    pub produto: String,
    pub branch: String,
    pub revisao_estado: String,
    pub troca_id: Option<i64>,
    pub revisor_conversa_id: Option<i64>,
    pub idade_ms: i64,
    pub gravidade: String,
    pub detalhe: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalhaSemAcao {
    pub id: i64,
    pub produto: String,
    pub repo: String,
    pub branch: String,
    pub sha: String,
    pub via: ViaSubida,
    pub lote: Option<i64>,
    pub conversa_id: i64,
    pub idade_ms: i64,
    pub resultado: String,
    pub dona_parada: bool,
    pub depende_de_possivel: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProntaEsperando {
    pub id: i64,
    pub produto: String,
    pub repo: String,
    pub branch: String,
    pub sha: String,
    pub via: ViaSubida,
    pub sobe: String,
    pub migracao: String,
    pub conversa_id: i64,
    pub idade_ms: i64,
    pub motivo_espera: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrupoJuntavel {
    pub produto: String,
    pub repos: Vec<String>,
    pub entregas: Vec<i64>,
    pub release_ids: Vec<i64>,
    pub dona_ids: Vec<i64>,
    pub antes_ids: Vec<i64>,
    pub qtd_prontas: usize,
    pub qtd_release: usize,
    pub qtd_dona: usize,
    pub qtd_antes: usize,
    pub tem_ocupado: bool,
    pub mais_antiga_ms: i64,
    pub recomendacao: String,
    pub oportunidade: bool,
    pub acoes_prontas: Vec<AcaoFiscalPronta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversaSemDeclarar {
    pub conversa_id: i64,
    pub titulo: String,
    pub area: String,
    pub idade_ms: i64,
    pub resumo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstatProdutoLotes {
    pub produto: String,
    pub lotes: usize,
    pub tamanho_um: usize,
    pub entregas: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstatisticasLotes24h {
    pub total_lotes: usize,
    pub tamanho_zero: usize,
    pub tamanho_um: usize,
    pub multiplos: usize,
    pub taxa_tamanho_um: usize,
    pub por_produto: Vec<EstatProdutoLotes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuvidaFiscalAberta {
    pub id: i64,
    pub pergunta: String,
    pub criado_em: i64,
    pub modo: String,
    pub opcoes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acoes: Option<Vec<AcaoFiscalPronta>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoContagemFiscal {
    pub total_abertas: usize,
    pub alertas: usize,
    pub criticas: usize,
    pub altas: usize,
    pub medias: usize,
    pub produtos_ocupados: usize,
    pub oportunidades_lote: usize,
    pub sem_declarar: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticoSubidas {
    pub gerado_em: i64,
    pub email: String,
    pub fiscal_conversa_id: Option<i64>,
    pub total_abertas: usize,
    pub subindo_paradas: Vec<SubindoParada>,
    pub aprovadas_travadas: Vec<AprovadaTravada>,
    pub revisoes_paradas: Vec<RevisaoParada>,
    pub falhas_sem_acao: Vec<FalhaSemAcao>,
    pub prontas_esperando: Vec<ProntaEsperando>,
    pub grupos_juntaveis: Vec<GrupoJuntavel>,
    pub sem_declarar: Vec<ConversaSemDeclarar>,
    pub duvidas_abertas: Vec<DuvidaFiscalAberta>,
    pub estatisticas_lotes_24h: EstatisticasLotes24h,
    pub acionaveis: Vec<ChaveFiscal>,
    pub resumo: ResumoContagemFiscal,
    pub fingerprint: String,
    pub comando_git: String,
}

// ── Entradas/Saídas de cobrança, proposta, execução e resumo ────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaCobrarFiscal {
    pub entrega: Option<i64>,
    pub lote: Option<i64>,
    pub conversa: Option<i64>,
    pub motivo: Option<String>,
    pub mensagem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoCobrarFiscal {
    pub ok: bool,
    pub cooldown: bool,
    pub conversa_id: Option<i64>,
    pub alvo: String,
    pub mensagem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cobrancas: Option<u32>,
    #[serde(default, skip_serializing_if = "bool_eh_falso")]
    pub travada: bool,
}

/// Estado persistido da contagem de cobranças seguidas que uma conversa recebeu sem devolver
/// retorno, avançar o plano nem ouvir a pessoa (`empresa_config`, chave
/// `fiscal_cobrancas_estado:<conversa_id>`).
///
/// A contagem só zera por três sinais (a regra da referência): retorno entregue à principal,
/// avanço real do plano e mensagem da pessoa. Início e fim de turno NÃO zeram: a filha que
/// responde "ainda trabalhando" a cada cobrança soma até [`MAX_COBRANCAS_SEM_AVANCO`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoCobrancasConversa {
    pub cobrancas: u32,
    pub travada: bool,
    pub ultima_cobranca_em: i64,
    /// O ponto do plano na última cobrança, quando quem contou sabia lê-lo (`None`: não lido).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_ref: Option<PlanoCobranca>,
}

/// O ponto do plano de uma conversa (`plano_passo`, `plano_titulo` da projeção da equipe).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoCobranca {
    pub passo: Option<u32>,
    pub titulo: Option<String>,
}

/// Tentativas da troca condicional da contagem (duas cobranças ao mesmo tempo não se perdem).
const TENTATIVAS_CONTAGEM_COBRANCA: usize = 4;

pub fn chave_cobrancas_conversa(conversa_id: i64) -> String {
    format!("{PREFIXO_COBRANCAS_CONVERSA}{conversa_id}")
}

/// O plano andou desde a última cobrança (`plano_passo` ou `plano_titulo` mudaram)? Só com
/// referência gravada: contagem sem plano lido não zera por este sinal.
pub fn plano_avancou_desde_cobranca(est: &EstadoCobrancasConversa, atual: &PlanoCobranca) -> bool {
    est.plano_ref.as_ref().is_some_and(|r| r != atual)
}

async fn ler_cobrancas_cru(db: &SqlitePool, conversa_id: i64) -> Result<Option<String>, Recusa> {
    sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ? LIMIT 1")
        .bind(chave_cobrancas_conversa(conversa_id))
        .fetch_optional(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao consultar contagem de cobranças: {e}")))
}

/// O estado gravado, cru: sem descontar os sinais que zeram (ver [`cobrancas_vigentes`]).
pub async fn ler_estado_cobrancas_conversa(
    db: &SqlitePool,
    conversa_id: i64,
) -> Result<Option<EstadoCobrancasConversa>, Recusa> {
    Ok(ler_cobrancas_cru(db, conversa_id)
        .await?
        .and_then(|s| serde_json::from_str::<EstadoCobrancasConversa>(&s).ok()))
}

/// Depois de `desde_ms`, a pessoa falou na conversa (`conversas.pessoa_em`, gravado no
/// `turno.inicio` de `origem: pessoa`) ou um retorno dela foi entregue à principal (troca da
/// mãe para a conversa em `devolvida`, com resposta)? Por qualquer caminho de entrega: o
/// imediato do fim de turno, o dreno de retornos e a resposta final mandada pelo agente.
async fn sinal_zera_cobrancas(
    db: &SqlitePool,
    email: &str,
    conversa_id: i64,
    desde_ms: i64,
) -> Result<bool, Recusa> {
    let achou: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM conversas c \
          WHERE c.id = ?1 AND c.email = ?2 \
            AND (COALESCE(c.pessoa_em, 0) >= ?3 \
                 OR EXISTS (SELECT 1 FROM trocas t \
                             WHERE t.destino_conversa_id = c.id AND t.estado = 'devolvida' \
                               AND t.email = c.email AND t.origem_conversa_id = c.mae_id \
                               AND t.resposta <> '' AND t.atualizado_em >= ?3)) \
          LIMIT 1",
    )
    .bind(conversa_id)
    .bind(email)
    .bind(desde_ms)
    .fetch_optional(db)
    .await
    .map_err(|e| Recusa::erro_interno(format!("erro ao conferir sinais das cobranças: {e}")))?;
    Ok(achou.is_some())
}

/// A contagem que ainda vale: o estado gravado, já descontados os dois sinais que o
/// `nucleo.db` mostra (mensagem da pessoa e retorno entregue à principal depois da última
/// cobrança). `None`: nada contado, ou zerado por um deles. O terceiro sinal, o avanço do
/// plano, mora nos eventos da sessão: quem os lê confere com
/// [`plano_avancou_desde_cobranca`]. Só lê (quem conta de novo regrava por cima).
pub async fn cobrancas_vigentes(
    db: &SqlitePool,
    email: &str,
    conversa_id: i64,
) -> Result<Option<EstadoCobrancasConversa>, Recusa> {
    let Some(est) = ler_estado_cobrancas_conversa(db, conversa_id).await? else {
        return Ok(None);
    };
    let zerou = sinal_zera_cobrancas(db, email, conversa_id, est.ultima_cobranca_em).await?;
    Ok((!zerou).then_some(est))
}

pub async fn limpar_cobrancas_conversa(db: &SqlitePool, conversa_id: i64) -> Result<(), Recusa> {
    let chave = chave_cobrancas_conversa(conversa_id);
    sqlx::query("DELETE FROM empresa_config WHERE chave = ?")
        .bind(&chave)
        .execute(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao limpar contagem de cobranças: {e}")))?;
    Ok(())
}

/// Conta uma cobrança em `empresa_config`, a partir da contagem vigente
/// ([`cobrancas_vigentes`]) e, ao chegar a [`MAX_COBRANCAS_SEM_AVANCO`] (4) seguidas sem
/// retorno, avanço do plano nem mensagem da pessoa, marca `travada = true` e
/// `conversas.situacao = 'travada'`.
///
/// `plano`: o ponto do plano agora, quando quem chama sabe lê-lo. Se ele andou desde a última
/// cobrança, a contagem recomeça em 1; `None` conserva a referência gravada.
pub async fn registrar_cobranca_conversa(
    db: &SqlitePool,
    email: &str,
    conversa_id: i64,
    plano: Option<PlanoCobranca>,
    agora_ms: i64,
) -> Result<EstadoCobrancasConversa, Recusa> {
    let chave = chave_cobrancas_conversa(conversa_id);
    for _ in 0..TENTATIVAS_CONTAGEM_COBRANCA {
        let cru = ler_cobrancas_cru(db, conversa_id).await?;
        let gravado = cru
            .as_deref()
            .and_then(|s| serde_json::from_str::<EstadoCobrancasConversa>(s).ok());
        let mut anterior = None;
        if let Some(e) = gravado {
            let zerou = sinal_zera_cobrancas(db, email, conversa_id, e.ultima_cobranca_em).await?
                || plano
                    .as_ref()
                    .is_some_and(|p| plano_avancou_desde_cobranca(&e, p));
            if !zerou {
                anterior = Some(e);
            }
        }
        let cobrancas = anterior
            .as_ref()
            .map_or(1, |e| e.cobrancas.saturating_add(1));
        let travada = cobrancas >= MAX_COBRANCAS_SEM_AVANCO;
        let novo = EstadoCobrancasConversa {
            cobrancas,
            travada,
            ultima_cobranca_em: agora_ms,
            plano_ref: plano.clone().or_else(|| anterior.and_then(|e| e.plano_ref)),
        };
        let payload = serde_json::to_string(&novo)
            .map_err(|e| Recusa::erro_interno(format!("erro ao serializar cobranças: {e}")))?;
        // Troca condicional pelo valor lido: outra cobrança no meio faz esta ler de novo.
        let gravou = match &cru {
            None => {
                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, ?, ?) \
                 ON CONFLICT(chave) DO NOTHING",
                )
                .bind(&chave)
                .bind(&payload)
                .bind(agora_ms)
                .execute(db)
                .await
            }
            Some(antes) => {
                sqlx::query(
                    "UPDATE empresa_config SET valor = ?, atualizado_em = ? \
                 WHERE chave = ? AND valor = ?",
                )
                .bind(&payload)
                .bind(agora_ms)
                .bind(&chave)
                .bind(antes)
                .execute(db)
                .await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao gravar contagem de cobranças: {e}")))?
        .rows_affected()
            == 1;
        if !gravou {
            continue;
        }

        if travada {
            let espera = format!("Travada após {cobrancas} cobranças sem avanço.");
            sqlx::query(
                "UPDATE conversas SET situacao = 'travada', situacao_em = ?, situacao_de = 'app', \
                 espera = ?, atualizado_em = ? \
                 WHERE id = ? AND email = ? AND situacao NOT IN ('concluida', 'parada')",
            )
            .bind(agora_ms)
            .bind(&espera)
            .bind(agora_ms)
            .bind(conversa_id)
            .bind(email)
            .execute(db)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("erro ao marcar conversa como travada: {e}"))
            })?;
        }
        return Ok(novo);
    }
    Err(Recusa::indisponivel(
        "A contagem de cobranças desta conversa está em disputa; tente de novo.",
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaProporAcao {
    pub pergunta: String,
    pub titulo: Option<String>,
    pub contexto: Option<String>,
    pub acoes: Vec<AcaoFiscalEntrada>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoProporAcao {
    pub ok: bool,
    pub duplicada: bool,
    pub duvida_id: i64,
    pub modo: String,
    pub opcoes: Vec<String>,
    pub acoes: Vec<AcaoFiscalPronta>,
    pub mensagem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaExecutarAcao {
    pub acao: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    pub parar_conversa: Option<bool>,
    pub duvida_id: Option<i64>,
}

/// Entrada da higiene autônoma de fila executada pela conversa do `@fiscal-subidas`.
/// Aceita somente `retirar`, `no_ar` e `voltar` (jamais `voltar_e_subir_lote` ou `aprovar` / deploy).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaExecutarHigieneFiscal {
    #[serde(alias = "operacao")]
    pub tipo: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    #[serde(default)]
    pub parar_conversa: Option<bool>,
    #[serde(default)]
    pub motivo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoExecutarAcao {
    pub ok: bool,
    pub acao: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    pub lote: Option<i64>,
    pub disparado: bool,
    pub conversas_paradas: Vec<i64>,
    pub duvida_id: Option<i64>,
    pub duvida_fechada: bool,
    pub resumo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcaoProntaResumo {
    pub rotulo: String,
    pub acao: TipoAcaoFiscal,
    pub entregas: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parar_conversa: Option<bool>,
    pub origem: String,
    pub produto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrega_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoPainelFiscal {
    pub gerado_em: i64,
    pub fiscal_conversa_id: Option<i64>,
    pub resumo: ResumoContagemFiscal,
    pub subindo_paradas: Vec<SubindoParada>,
    pub aprovadas_travadas: Vec<AprovadaTravada>,
    pub revisoes_paradas: Vec<RevisaoParada>,
    pub falhas_sem_acao: Vec<FalhaSemAcao>,
    pub grupos_juntaveis: Vec<GrupoJuntavel>,
    pub sem_declarar: Vec<ConversaSemDeclarar>,
    pub estatisticas_lotes_24h: EstatisticasLotes24h,
    pub acoes_prontas: Vec<AcaoProntaResumo>,
    pub acoes_por_duvida: BTreeMap<String, Vec<AcaoFiscalPronta>>,
    pub duvidas_acoes: Vec<DuvidaFiscalAberta>,
}

// ── Host plugável do Fiscal de Subidas ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoCobrancaFiscal {
    pub para: String,
    pub agente: String,
    pub sessao: String,
    pub texto: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoConversaRuntime {
    pub agente: String,
    pub sessao: String,
    pub estado: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UltimoTurnoRuntime {
    pub estado: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroRuntimeConversa {
    SessaoSumida,
    Indisponivel(String),
}

pub trait HostFiscalSubidas: Send + Sync {
    fn api_disponivel(&self) -> bool {
        false
    }

    /// Substitui a tabela `envios` descartada no split de bancos: retorna `Some(motivo)` se o
    /// despacho da entrega tiver falhado como `'perdida'`.
    fn envio_perdido_para(&self, _email: &str, _entrega_id: i64) -> Option<String> {
        None
    }

    fn enviar_cobranca<'a>(&'a self, _req: PedidoCobrancaFiscal) -> FutSubir<'a, ()> {
        Box::pin(async { Err(Recusa::nova(503, "API de conversas indisponível.")) })
    }

    fn estado_conversas<'a>(&'a self, _email: &'a str) -> FutSubir<'a, Vec<EstadoConversaRuntime>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn ultimo_turno<'a>(
        &'a self,
        _email: &'a str,
        _agente: &'a str,
        _sessao: &'a str,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<UltimoTurnoRuntime>, ErroRuntimeConversa>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(None) })
    }

    fn parar_conversa<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        _conversa_id: i64,
        _agente: &'a str,
        _sessao: &'a str,
        _motivo: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), ErroRuntimeConversa>> + Send + 'a>>
    {
        Box::pin(async {
            Err(ErroRuntimeConversa::Indisponivel(
                "parada de conversa indisponível".to_owned(),
            ))
        })
    }

    fn disparar_lote<'a>(&'a self, _pessoa: &'a PessoaAgenda, _lote_id: i64) -> FutSubir<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn criar_item_caixa<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        _texto: &'a str,
        _area: Option<&'a str>,
    ) -> FutSubir<'a, i64> {
        Box::pin(async {
            Err(Recusa::nova(
                501,
                "Criação de pedido na Caixa indisponível.",
            ))
        })
    }

    fn avisar_sino(&self, _aviso: AvisoSinoAgenda) {}

    fn comando_git(&self, filtro_produto: Option<&str>) -> String {
        match filtro_produto
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .and_then(|p| validar_produto(p).ok())
        {
            Some(prod) => format!("fiscal-subidas-git --produto {prod}"),
            None => "fiscal-subidas-git".to_owned(),
        }
    }
}

#[derive(Debug, Default)]
pub struct HostFiscalNulo;

impl HostFiscalSubidas for HostFiscalNulo {}

// ── Funções puras (paridade 100% com fiscal-subidas.ts) ─────────────────────────────────────

/// Deriva rótulo determinístico no servidor a partir de `{acao, entregas, subindo_ids}`.
/// Nunca aceita rótulo livre do agente.
pub fn rotulo_canonico_acao(acao: TipoAcaoFiscal, entregas: &[i64], subindo_ids: &[i64]) -> String {
    let ids_curtos = if entregas.len() <= 3 {
        entregas
            .iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        format!("{} entregas", entregas.len())
    };
    let primeira = entregas.first().copied().unwrap_or(0);
    match acao {
        TipoAcaoFiscal::Voltar => {
            if entregas.len() == 1 {
                format!("Voltar #{primeira} pra fila")
            } else {
                format!("Voltar {ids_curtos} pra fila")
            }
        }
        TipoAcaoFiscal::VoltarESubirLote => {
            if !subindo_ids.is_empty() {
                if entregas.len() == 1 {
                    return format!("Voltar #{primeira} e subir de novo");
                }
                if subindo_ids.len() == 1 {
                    return format!(
                        "Voltar #{} e subir lote ({})",
                        subindo_ids[0],
                        entregas.len()
                    );
                }
                return format!("Voltar e subir lote ({})", entregas.len());
            }
            if entregas.len() == 1 {
                format!("Subir #{primeira} pela release")
            } else {
                format!("Subir lote ({})", entregas.len())
            }
        }
        TipoAcaoFiscal::Aprovar => {
            if entregas.len() == 1 {
                format!("Aprovar #{primeira} para subir")
            } else {
                format!("Aprovar {ids_curtos} para subir")
            }
        }
        TipoAcaoFiscal::Retirar => {
            if entregas.len() == 1 {
                format!("Retirar #{primeira}")
            } else {
                format!("Retirar {ids_curtos}")
            }
        }
        TipoAcaoFiscal::NoAr => {
            if entregas.len() == 1 {
                format!("Marcar #{primeira} no ar")
            } else {
                format!("Marcar {ids_curtos} no ar")
            }
        }
    }
}

pub fn chaves_acionaveis(
    subindo_paradas: &[SubindoParada],
    aprovadas_travadas: &[AprovadaTravada],
    revisoes_paradas: &[RevisaoParada],
    falhas_sem_acao: &[FalhaSemAcao],
    grupos_juntaveis: &[GrupoJuntavel],
    sem_declarar: &[ConversaSemDeclarar],
) -> Vec<ChaveFiscal> {
    let mut out = Vec::new();
    for x in subindo_paradas {
        out.push(ChaveFiscal {
            chave: chave_subindo(x.id, &x.motivo),
            critica: x.gravidade == "critica",
        });
    }
    for x in aprovadas_travadas {
        out.push(ChaveFiscal {
            chave: chave_aprovada(x.id),
            critica: false,
        });
    }
    for x in revisoes_paradas {
        out.push(ChaveFiscal {
            chave: chave_revisao(x.id, &x.revisao_estado),
            critica: x.gravidade == "critica",
        });
    }
    for x in falhas_sem_acao {
        out.push(ChaveFiscal {
            chave: chave_falhou(x.id, &x.sha),
            critica: false,
        });
    }
    for g in grupos_juntaveis {
        if g.oportunidade {
            out.push(ChaveFiscal {
                chave: chave_juntar(&g.produto),
                critica: false,
            });
        }
    }
    for x in sem_declarar {
        out.push(ChaveFiscal {
            chave: chave_sem_declarar(x.conversa_id),
            critica: false,
        });
    }
    out.sort_by(|a, b| a.chave.cmp(&b.chave));
    out
}

pub fn necessita_atencao(d: &DiagnosticoSubidas) -> bool {
    !d.acionaveis.is_empty()
}

pub fn formatar_diagnostico_texto(d: &DiagnosticoSubidas) -> String {
    let mut lines = vec![format!(
        "Diagnóstico fiscal: {} entregas abertas · {} pedem ação ({} críticas) · {} oportunidades de lote · {} semDeclarar",
        d.total_abertas,
        d.resumo.alertas,
        d.resumo.criticas,
        d.resumo.oportunidades_lote,
        d.resumo.sem_declarar
    )];
    if d.estatisticas_lotes_24h.total_lotes > 0 {
        let e = &d.estatisticas_lotes_24h;
        lines.push(format!(
            "Lotes 24h: {} subidas ({} de 1 entrega = {}%, {} em lote, {} vazias)",
            e.total_lotes, e.tamanho_um, e.taxa_tamanho_um, e.multiplos, e.tamanho_zero
        ));
    }
    for x in &d.subindo_paradas {
        let tag = if x.gravidade == "critica" {
            "CRÍTICA/SUBINDO"
        } else {
            "ALTA/SUBINDO"
        };
        let lote_txt = x.lote.map_or_else(String::new, |l| format!(", lote #{l}"));
        let conv_txt = x
            .conversa_id
            .map_or_else(|| "?".to_owned(), |c| c.to_string());
        lines.push(format!(
            "[{tag}] entrega #{} ({}, {}, via {}{lote_txt}, conv #{conv_txt}): {}",
            x.id,
            x.produto,
            x.branch,
            x.via.as_str(),
            x.detalhe
        ));
    }
    for x in &d.aprovadas_travadas {
        lines.push(format!(
            "[APROVADA TRAVADA] entrega #{} ({}, {}, via {}): {}",
            x.id,
            x.produto,
            x.branch,
            x.via.as_str(),
            x.detalhe
        ));
    }
    for x in &d.revisoes_paradas {
        let rev_txt = x
            .revisor_conversa_id
            .map_or_else(|| "?".to_owned(), |c| c.to_string());
        lines.push(format!(
            "[REVISÃO] entrega #{} ({}, {}, conv revisor #{rev_txt}): {}",
            x.id, x.produto, x.branch, x.detalhe
        ));
    }
    for x in &d.falhas_sem_acao {
        let dep_txt = x
            .depende_de_possivel
            .map_or_else(String::new, |dep| format!(", possível dep #{dep}"));
        let dona_txt = if x.dona_parada { ", dona parada" } else { "" };
        let res_txt = if x.resultado.is_empty() {
            "sem resultado"
        } else {
            &x.resultado
        };
        lines.push(format!(
            "[FALHOU] entrega #{} ({}, {}, conv #{}{dep_txt}{dona_txt}): {res_txt}",
            x.id, x.produto, x.branch, x.conversa_id
        ));
    }
    for g in &d.grupos_juntaveis {
        let tag = if g.oportunidade { "JUNTAR" } else { "FILA" };
        let ids: Vec<String> = g.entregas.iter().map(i64::to_string).collect();
        lines.push(format!(
            "[{tag}] {}: {} prontas [{}] (release:{}, dona:{}, antes:{}, ocupado:{}) -> {}",
            g.produto,
            g.qtd_prontas,
            ids.join(", "),
            g.qtd_release,
            g.qtd_dona,
            g.qtd_antes,
            g.tem_ocupado,
            g.recomendacao
        ));
    }
    for x in d.prontas_esperando.iter().take(6) {
        let min = (x.idade_ms + 30_000) / 60_000;
        lines.push(format!(
            "[ESPERA {min}m] entrega #{} ({}, {}, via {}): motivo={} (contexto, não pede ação)",
            x.id,
            x.produto,
            x.branch,
            x.via.as_str(),
            x.motivo_espera
        ));
    }
    if d.prontas_esperando.len() > 6 {
        lines.push(format!(
            "(+{} prontas esperando, mesmo caso)",
            d.prontas_esperando.len() - 6
        ));
    }
    for x in &d.sem_declarar {
        let min = (x.idade_ms + 30_000) / 60_000;
        lines.push(format!(
            "[SEM DECLARAR {min}m] conversa #{} \"{}\" ({})",
            x.conversa_id, x.titulo, x.area
        ));
    }
    if !d.duvidas_abertas.is_empty() {
        let ids: Vec<String> = d
            .duvidas_abertas
            .iter()
            .map(|q| format!("#{}", q.id))
            .collect();
        lines.push(format!(
            "Dúvidas abertas do fiscal ({}): {}",
            d.duvidas_abertas.len(),
            ids.join(", ")
        ));
    }
    lines.push(format!(
        "Prova em git (o app não enxerga os repositórios; roda no roteador): {}",
        d.comando_git
    ));
    lines.join("\n")
}

// ── Watchdog de subidas em empresa_config ───────────────────────────────────────────────────

pub fn chave_watchdog_subida(entrega_id: i64) -> String {
    format!("{PREFIXO_WATCHDOG_SUBIDA}{entrega_id}")
}

fn parse_estado_watchdog(valor: &str) -> Option<EstadoWatchdogSubida> {
    if valor.trim().is_empty() {
        return None;
    }
    let v: Value = serde_json::from_str(valor).ok()?;
    let obj = v.as_object()?;
    let entrega_id = obj.get("entregaId")?.as_i64()?;
    let email = obj.get("email")?.as_str()?.to_owned();
    let estado = obj.get("estado")?.as_str()?.to_owned();
    if !matches!(estado.as_str(), "retomada" | "falhou" | "esgotada") {
        return None;
    }
    Some(EstadoWatchdogSubida {
        email,
        entrega_id,
        lote_id: obj.get("loteId").and_then(Value::as_i64),
        conversa_id: obj.get("conversaId").and_then(Value::as_i64),
        mandada_em: obj.get("mandadaEm").and_then(Value::as_i64).unwrap_or(0),
        estado,
        motivo: obj
            .get("motivo")
            .and_then(Value::as_str)
            .unwrap_or("silencio")
            .to_owned(),
        tentativas: obj.get("tentativas").and_then(Value::as_i64).unwrap_or(0),
        max_tentativas: obj
            .get("maxTentativas")
            .and_then(Value::as_i64)
            .unwrap_or(MAX_TENTATIVAS_WATCHDOG),
        ultimo_erro: obj
            .get("ultimoErro")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        ultima_tentativa_em: obj.get("ultimaTentativaEm").and_then(Value::as_i64),
        atualizado_em: obj.get("atualizadoEm").and_then(Value::as_i64).unwrap_or(0),
    })
}

pub async fn ler_estados_watchdog_subidas(
    db: &SqlitePool,
    email: Option<&str>,
) -> Result<HashMap<i64, EstadoWatchdogSubida>, Recusa> {
    let rows = sqlx::query("SELECT valor FROM empresa_config WHERE chave LIKE ?")
        .bind(format!("{PREFIXO_WATCHDOG_SUBIDA}%"))
        .fetch_all(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao ler estados watchdog: {e}")))?;
    let mut mapa = HashMap::new();
    for r in rows {
        let valor: String = r.try_get("valor").unwrap_or_default();
        if let Some(st) = parse_estado_watchdog(&valor) {
            if let Some(em) = email
                && st.email != em
            {
                continue;
            }
            mapa.insert(st.entrega_id, st);
        }
    }
    Ok(mapa)
}

pub async fn limpar_estados_watchdog_subidas(
    db: &SqlitePool,
    entrega_ids: &[i64],
) -> Result<(), Recusa> {
    for &id in entrega_ids {
        sqlx::query("DELETE FROM empresa_config WHERE chave = ?")
            .bind(chave_watchdog_subida(id))
            .execute(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao limpar estado watchdog: {e}")))?;
    }
    Ok(())
}

// ── Helpers internos ────────────────────────────────────────────────────────────────────────

fn sha256_hex_prefix(input: &str, len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.chars().take(len).collect()
}

fn texto_limite_curto(limite_cru: &str) -> String {
    if limite_cru.is_empty() {
        return String::new();
    }
    if let Ok(v) = serde_json::from_str::<Value>(limite_cru)
        && let Some(obj) = v.as_object()
    {
        let mut partes = Vec::new();
        for k in ["tipo", "janela", "texto"] {
            if let Some(s) = obj.get(k).and_then(Value::as_str)
                && !s.is_empty()
            {
                partes.push(s);
            }
        }
        return corta_utf8(&partes.join(": "), 220);
    }
    corta_utf8(limite_cru, 220)
}

fn motivo_espera_pronta(
    subida_auto: &str,
    subida_auto_em: Option<i64>,
    e: &EntregaLinha,
    ocupados: &HashSet<String>,
    chave_prod: &str,
) -> &'static str {
    if ocupados.contains(chave_prod) {
        return "ocupado";
    }
    if subida_auto.is_empty() {
        return "sem_auto";
    }
    if e.estado_de != "agente" {
        return "segurada";
    }
    if !e.migracao.is_empty() && subida_auto != "todas" {
        return "migracao";
    }
    if REVISAO_QUE_SEGURA.contains(&e.revisao_estado.as_str()) {
        return "revisao";
    }
    match subida_auto_em {
        Some(em) if e.atualizado_em >= em => {}
        _ => return "antes",
    }
    if !e.auto_sha.is_empty() && mesmo_sha(&e.auto_sha, &e.sha) {
        return "tentou";
    }
    "ok"
}

fn parse_sessoes_antes(json_str: &str) -> Vec<String> {
    if json_str.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<String>>(json_str)
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_acoes_duvida(modo: &str, dados_json: &str) -> Option<Vec<AcaoFiscalPronta>> {
    if modo != "fiscal-acao" {
        return None;
    }
    let parsed: DadosDuvidaFiscalAcao = serde_json::from_str(dados_json).ok()?;
    if parsed.acoes.is_empty() || parsed.acoes.len() > MAX_ACOES_PROPOSTA {
        return None;
    }
    for ac in &parsed.acoes {
        if ac.entregas.is_empty() || ac.entregas.len() > MAX_ENTREGAS_ACAO {
            return None;
        }
        if ac.entregas.iter().any(|&id| id <= 0) {
            return None;
        }
    }
    Some(parsed.acoes)
}

#[derive(Clone)]
struct CacheResumoItem {
    em: i64,
    valor: ResumoPainelFiscal,
}

#[derive(Clone)]
struct ConvMinima {
    id: i64,
    email: String,
    agente: String,
    sessao: Option<String>,
    sessoes_antes: String,
    titulo: String,
    area: String,
    resumo: String,
    situacao: String,
    estado: String,
    ultima_atividade: Option<i64>,
    atualizado_em: i64,
    criado_em: i64,
    declarar_em: Option<i64>,
    limite: String,
    rodando: i64,
    inicio: String,
    cwd: String,
    funcionario_id: Option<i64>,
    mae_id: Option<i64>,
}

// ── Serviço Fiscal de Subidas ───────────────────────────────────────────────────────────────

struct GuardaDuvida {
    id: i64,
    conjunto: Arc<Mutex<HashSet<i64>>>,
}

impl GuardaDuvida {
    fn adquirir(conjunto: &Arc<Mutex<HashSet<i64>>>, id: i64) -> Result<Self, Recusa> {
        let mut g = conjunto
            .lock()
            .map_err(|_| Recusa::erro_interno("trava de dúvida corrompida"))?;
        if !g.insert(id) {
            return Err(Recusa::conflito(format!(
                "Dúvida #{id} já está sendo executada concorrentemente."
            )));
        }
        Ok(Self {
            id,
            conjunto: Arc::clone(conjunto),
        })
    }
}

impl Drop for GuardaDuvida {
    fn drop(&mut self) {
        if let Ok(mut g) = self.conjunto.lock() {
            g.remove(&self.id);
        }
    }
}

pub struct ServicoFiscalSubidas {
    subida: Arc<ServicoSubida>,
    host: Arc<dyn HostFiscalSubidas>,
    cache_resumo: Arc<Mutex<HashMap<String, CacheResumoItem>>>,
    cooldown_ram: Arc<Mutex<HashMap<String, i64>>>,
    em_operacao_duvida: Arc<Mutex<HashSet<i64>>>,
}

impl ServicoFiscalSubidas {
    pub fn novo(subida: Arc<ServicoSubida>, host: Arc<dyn HostFiscalSubidas>) -> Self {
        Self {
            subida,
            host,
            cache_resumo: Arc::new(Mutex::new(HashMap::new())),
            cooldown_ram: Arc::new(Mutex::new(HashMap::new())),
            em_operacao_duvida: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn tamanho_cache_resumo(&self) -> usize {
        self.cache_resumo.lock().map_or(0, |m| m.len())
    }

    pub fn tamanho_cache_cooldown(&self) -> usize {
        self.cooldown_ram.lock().map_or(0, |m| m.len())
    }

    fn invalidar_resumo(&self, email: &str) {
        if let Ok(mut cache) = self.cache_resumo.lock() {
            cache.remove(email);
        }
    }

    fn podar_cache_resumo(cache: &mut HashMap<String, CacheResumoItem>, agora_ms: i64) {
        cache.retain(|_, v| agora_ms >= v.em && agora_ms - v.em < RESUMO_TTL_MS);
        while cache.len() >= MAX_CACHE_RESUMO_RAM {
            if let Some(mais_antiga) = cache
                .iter()
                .min_by_key(|(_, v)| v.em)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&mais_antiga);
            } else {
                break;
            }
        }
    }

    fn podar_cooldown_ram(mapa: &mut HashMap<String, i64>, agora_ms: i64) {
        mapa.retain(|_, &mut em| agora_ms >= em && agora_ms - em < COOLDOWN_COBRANCA_MS);
        while mapa.len() >= MAX_COOLDOWN_RAM {
            if let Some(mais_antiga) = mapa.iter().min_by_key(|(_, v)| **v).map(|(k, _)| k.clone())
            {
                mapa.remove(&mais_antiga);
            } else {
                break;
            }
        }
    }

    async fn anotar(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(detalhe)
        .bind(agora_ms)
        .execute(self.subida.eventos_db())
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao anotar evento fiscal: {e}")))?;
        Ok(())
    }

    /// Raio-X determinístico de todas as entregas abertas, subidas paradas, revisões, falhas,
    /// grupos juntáveis, semDeclarar, dúvidas abertas e fragmentação de lotes 24h.
    pub async fn diagnosticar_subidas(
        &self,
        email: Option<&str>,
        produto: Option<&str>,
        agora_ms: i64,
    ) -> Result<DiagnosticoSubidas, Recusa> {
        self.diagnosticar_subidas_na_area(email, produto, None, agora_ms)
            .await
    }

    /// Variante de [`Self::diagnosticar_subidas`] com recorte opcional por `area_trabalho` (`N-S03`).
    pub async fn diagnosticar_subidas_na_area(
        &self,
        email: Option<&str>,
        produto: Option<&str>,
        area_trabalho: Option<&str>,
        agora_ms: i64,
    ) -> Result<DiagnosticoSubidas, Recusa> {
        let db = self.subida.db();
        let filtro_prod_owned = match produto.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => validar_produto(p)?,
            None => String::new(),
        };
        let filtro_prod = filtro_prod_owned.as_str();

        // 1. Pessoas
        let pes_rows = match email {
            Some(em) => {
                sqlx::query(
                    "SELECT email, subida_auto, subida_auto_em, subida_release FROM pessoas WHERE email = ?",
                )
                .bind(em)
                .fetch_all(db)
                .await
            }
            None => {
                sqlx::query("SELECT email, subida_auto, subida_auto_em, subida_release FROM pessoas")
                    .fetch_all(db)
                    .await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao carregar pessoas: {e}")))?;

        let mut pessoa_por_email: HashMap<String, (String, Option<i64>, bool)> = HashMap::new();
        let mut primeiro_email = String::new();
        for r in pes_rows {
            let em: String = r.try_get("email").unwrap_or_default();
            if primeiro_email.is_empty() {
                primeiro_email = em.clone();
            }
            let sa: String = r.try_get("subida_auto").unwrap_or_default();
            let sa_em: Option<i64> = r.try_get("subida_auto_em").ok().flatten();
            let sr: i64 = r.try_get("subida_release").unwrap_or(1);
            pessoa_por_email.insert(em, (sa, sa_em, sr != 0));
        }
        let email_principal = email.unwrap_or(&primeiro_email).to_owned();

        // 2. Entregas abertas
        let abertas_rows = match area_trabalho {
            Some(area) => {
                let sql_abertas = format!(
                    "SELECT {COLS_ENTREGA} FROM entregas \
                     WHERE estado IN ('pronta', 'aprovada', 'subindo', 'falhou') \
                       AND EXISTS (SELECT 1 FROM conversas c WHERE c.id = entregas.conversa_id AND c.area_trabalho = ?) \
                     ORDER BY id ASC"
                );
                sqlx::query(&sql_abertas).bind(area).fetch_all(db).await
            }
            None => {
                let sql_abertas = format!(
                    "SELECT {COLS_ENTREGA} FROM entregas \
                     WHERE estado IN ('pronta', 'aprovada', 'subindo', 'falhou') ORDER BY id ASC"
                );
                sqlx::query(&sql_abertas).fetch_all(db).await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao listar entregas abertas: {e}")))?;
        let mut abertas = Vec::new();
        for r in abertas_rows {
            let e = mapear_entrega(&r)?;
            if let Some(em) = email
                && e.email != em
            {
                continue;
            }
            if !filtro_prod.is_empty() && e.produto != filtro_prod {
                continue;
            }
            abertas.push(e);
        }

        // 3. Conversas
        let conv_rows = match (email, area_trabalho) {
            (Some(em), Some(area)) => {
                sqlx::query(
                    "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
                     substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
                     atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
                     FROM conversas WHERE email = ? AND area_trabalho = ?",
                )
                .bind(em)
                .bind(area)
                .fetch_all(db)
                .await
            }
            (Some(em), None) => {
                sqlx::query(
                    "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
                     substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
                     atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
                     FROM conversas WHERE email = ?",
                )
                .bind(em)
                .fetch_all(db)
                .await
            }
            (None, Some(area)) => {
                sqlx::query(
                    "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
                     substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
                     atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
                     FROM conversas WHERE area_trabalho = ?",
                )
                .bind(area)
                .fetch_all(db)
                .await
            }
            (None, None) => {
                sqlx::query(
                    "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
                     substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
                     atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
                     FROM conversas",
                )
                .fetch_all(db)
                .await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao listar conversas: {e}")))?;

        let mut convs_todas = Vec::with_capacity(conv_rows.len());
        for r in conv_rows {
            convs_todas.push(Self::row_para_conv_minima(&r));
        }

        let mut conv_por_id: HashMap<i64, usize> = HashMap::new();
        let mut conv_por_sessao: HashMap<String, usize> = HashMap::new();
        for (idx, c) in convs_todas.iter().enumerate() {
            conv_por_id.insert(c.id, idx);
            if let Some(ref s) = c.sessao
                && !s.is_empty()
            {
                conv_por_sessao.insert(s.clone(), idx);
            }
            for s in parse_sessoes_antes(&c.sessoes_antes) {
                conv_por_sessao.entry(s).or_insert(idx);
            }
        }

        // Funcionário @fiscal-subidas
        let func_fiscal_id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ? LIMIT 1")
                .bind(SLUG_FISCAL_SUBIDAS)
                .fetch_optional(db)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("erro ao buscar @fiscal-subidas: {e}"))
                })?;

        let fiscal_conv_id = func_fiscal_id.and_then(|fid| {
            convs_todas
                .iter()
                .filter(|c| {
                    c.funcionario_id == Some(fid)
                        && matches!(c.estado.as_str(), "ativa" | "nascendo")
                })
                .max_by_key(|c| c.ultima_atividade.unwrap_or(c.atualizado_em))
                .map(|c| c.id)
        });

        // 4. Lotes referenciados
        let mut lote_por_id: HashMap<i64, Option<String>> = HashMap::new();
        let lote_ids: HashSet<i64> = abertas.iter().filter_map(|e| e.lote).collect();
        for lid in lote_ids {
            if let Some(row) = sqlx::query("SELECT id, sessao FROM lotes WHERE id = ?")
                .bind(lid)
                .fetch_optional(db)
                .await
                .map_err(|e| Recusa::erro_interno(format!("erro ao consultar lote: {e}")))?
            {
                let ses: Option<String> = row.try_get("sessao").ok().flatten();
                lote_por_id.insert(lid, ses);
            }
        }

        // 5. Trocas de revisão
        let mut troca_por_entrega: HashMap<i64, (i64, Option<i64>, i64)> = HashMap::new();
        for e in &abertas {
            if let Some(row) = sqlx::query(
                "SELECT id, destino_conversa_id, atualizado_em FROM trocas \
                 WHERE tipo = 'revisao' AND entrega_id = ? ORDER BY id DESC LIMIT 1",
            )
            .bind(e.id)
            .fetch_optional(db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao buscar trocas revisão: {err}")))?
            {
                troca_por_entrega.insert(
                    e.id,
                    (
                        row.try_get("id").unwrap_or(0),
                        row.try_get("destino_conversa_id").ok().flatten(),
                        row.try_get("atualizado_em").unwrap_or(0),
                    ),
                );
            }
        }

        // 6. Produtos ocupados + watchdog + auxiliares
        let mut ocupados_por_email_prod: HashSet<String> = HashSet::new();
        let mut prontas_release_por_prod: HashMap<String, Vec<i64>> = HashMap::new();
        let mut subindo_por_lote: HashMap<i64, Vec<i64>> = HashMap::new();
        let abertas_ids: HashSet<i64> = abertas.iter().map(|e| e.id).collect();

        for e in &abertas {
            if e.estado == "aprovada" || e.estado == "subindo" {
                ocupados_por_email_prod.insert(format!("{}:{}", e.email, e.produto));
            }
            if e.estado == "pronta" && e.migracao.is_empty() && e.sobe != "dona" {
                prontas_release_por_prod
                    .entry(format!("{}::{}", e.email, e.produto))
                    .or_default()
                    .push(e.id);
            }
            if e.estado == "subindo"
                && let Some(lid) = e.lote
            {
                subindo_por_lote.entry(lid).or_default().push(e.id);
            }
        }

        let estados_watchdog = ler_estados_watchdog_subidas(db, email).await?;

        let mut subindo_paradas = Vec::new();
        let mut aprovadas_travadas = Vec::new();
        let mut revisoes_paradas = Vec::new();
        let mut falhas_sem_acao = Vec::new();
        let mut prontas_esperando = Vec::new();

        struct AcumGrupo {
            produto: String,
            repos: Vec<String>,
            repos_set: HashSet<String>,
            entregas: Vec<i64>,
            release_ids: Vec<i64>,
            dona_ids: Vec<i64>,
            antes_ids: Vec<i64>,
            tem_ocupado: bool,
            mais_antiga_ms: i64,
        }
        let mut grupos_map: BTreeMap<String, AcumGrupo> = BTreeMap::new();

        for e in &abertas {
            let (subida_auto, subida_auto_em, subida_release) = pessoa_por_email
                .get(&e.email)
                .cloned()
                .unwrap_or_else(|| (String::new(), None, true));
            let via = via_de_entrega(subida_release, &e.sobe, &e.migracao);
            let conv_dona = conv_por_id.get(&e.conversa_id).map(|&i| &convs_todas[i]);
            let conv_exec = if via == ViaSubida::Release {
                e.lote
                    .and_then(|lid| lote_por_id.get(&lid).and_then(|s| s.as_deref()))
                    .and_then(|ses| conv_por_sessao.get(ses).map(|&i| &convs_todas[i]))
            } else {
                conv_dona
            };
            let conv_exec_id = conv_exec.map(|c| c.id).or(if via == ViaSubida::Dona {
                Some(e.conversa_id)
            } else {
                None
            });

            // 1) subindo travada/parada
            if e.estado == "subindo" {
                let envio_perdido_motivo = if e.lote.is_some() {
                    None
                } else {
                    self.host.envio_perdido_para(&e.email, e.id)
                };
                let inicio_subida = e.mandada_em.or(e.aprovada_em).unwrap_or(e.atualizado_em);
                let idade_ms = (agora_ms - inicio_subida).max(0);
                let ativ_exec = conv_exec
                    .map(|c| c.ultima_atividade.unwrap_or(c.atualizado_em))
                    .unwrap_or(inicio_subida);
                let inativa_ms = (agora_ms - ativ_exec).max(0);
                let lim = conv_exec
                    .map(|c| texto_limite_curto(&c.limite))
                    .unwrap_or_default();
                let wd = estados_watchdog
                    .get(&e.id)
                    .filter(|w| w.mandada_em == inicio_subida);
                let watchdog_esgotada = wd.is_some_and(|w| w.estado == "esgotada");

                let parada = motivo_subindo_parada(&EntradaMotivoSubindo {
                    idade_ms,
                    inativa_ms,
                    limite: conv_exec.is_some_and(|c| !c.limite.is_empty()),
                    envio_perdido: envio_perdido_motivo.is_some(),
                    tem_conv_exec: conv_exec.is_some(),
                    situacao: conv_exec.map_or("", |c| c.situacao.as_str()),
                    watchdog_esgotada,
                });

                if let Some(p_res) = parada {
                    let nota_wd = if let Some(w) = wd
                        && watchdog_esgotada
                    {
                        let err_part = if w.ultimo_erro.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", corta_utf8(&w.ultimo_erro, 120))
                        };
                        format!(" (watchdog esgotado: {}{err_part})", w.motivo)
                    } else {
                        String::new()
                    };
                    let detalhe = match p_res.motivo.as_str() {
                        "limite" => {
                            format!("Conversa executora parou no limite/erro: {lim}{nota_wd}")
                        }
                        "envio_perdido" => {
                            let m = envio_perdido_motivo
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("sem confirmação após tentativas");
                            format!("Envio da ordem de subir falhou ({m}){nota_wd}")
                        }
                        "watchdog_esgotada" => {
                            if let Some(w) = wd {
                                let err_txt = if w.ultimo_erro.is_empty() {
                                    "subida travada sem confirmação"
                                } else {
                                    &w.ultimo_erro
                                };
                                format!(
                                    "Watchdog esgotou retomadas ({}/{} · {}): {err_txt}",
                                    w.tentativas, w.max_tentativas, w.motivo
                                )
                            } else {
                                "Watchdog esgotou retomadas".to_owned()
                            }
                        }
                        "parou_sem_fechar" => format!(
                            "Conversa executora ficou em \"{}\" há {} min sem encerrar a subida",
                            conv_exec
                                .map(|c| c.situacao.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("parada"),
                            (inativa_ms + 30_000) / 60_000
                        ),
                        _ => format!(
                            "Em subindo há {} min sem atividade recente ({} min parada)",
                            (idade_ms + 30_000) / 60_000,
                            (inativa_ms + 30_000) / 60_000
                        ),
                    };

                    let do_mesmo_lote = e
                        .lote
                        .and_then(|lid| subindo_por_lote.get(&lid).cloned())
                        .unwrap_or_else(|| vec![e.id]);
                    let pode_release = e.migracao.is_empty() && e.sobe != "dona";
                    let mut acoes_prontas = Vec::new();
                    if pode_release && via == ViaSubida::Release {
                        let mut candidatas = Vec::new();
                        let mut vistos = HashSet::new();
                        for &id in &do_mesmo_lote {
                            if vistos.insert(id) && candidatas.len() < MAX_NO_LOTE {
                                candidatas.push(id);
                            }
                        }
                        if let Some(prontas_prod) =
                            prontas_release_por_prod.get(&format!("{}::{}", e.email, e.produto))
                        {
                            for &id in prontas_prod {
                                if vistos.insert(id) && candidatas.len() < MAX_NO_LOTE {
                                    candidatas.push(id);
                                }
                            }
                        }
                        acoes_prontas.push(AcaoFiscalPronta {
                            rotulo: rotulo_canonico_acao(
                                TipoAcaoFiscal::VoltarESubirLote,
                                &candidatas,
                                &do_mesmo_lote,
                            ),
                            acao: TipoAcaoFiscal::VoltarESubirLote,
                            entregas: candidatas,
                            parar_conversa: Some(true),
                        });
                    }
                    let voltar_ids: Vec<i64> = do_mesmo_lote
                        .iter()
                        .copied()
                        .take(MAX_ENTREGAS_ACAO)
                        .collect();
                    acoes_prontas.push(AcaoFiscalPronta {
                        rotulo: rotulo_canonico_acao(TipoAcaoFiscal::Voltar, &voltar_ids, &[]),
                        acao: TipoAcaoFiscal::Voltar,
                        entregas: voltar_ids,
                        parar_conversa: Some(true),
                    });
                    acoes_prontas.push(AcaoFiscalPronta {
                        rotulo: rotulo_canonico_acao(TipoAcaoFiscal::NoAr, &[e.id], &[]),
                        acao: TipoAcaoFiscal::NoAr,
                        entregas: vec![e.id],
                        parar_conversa: None,
                    });
                    if !pode_release || via == ViaSubida::Dona {
                        acoes_prontas.push(AcaoFiscalPronta {
                            rotulo: rotulo_canonico_acao(TipoAcaoFiscal::Retirar, &[e.id], &[]),
                            acao: TipoAcaoFiscal::Retirar,
                            entregas: vec![e.id],
                            parar_conversa: Some(true),
                        });
                    }

                    subindo_paradas.push(SubindoParada {
                        id: e.id,
                        produto: e.produto.clone(),
                        repo: e.repo.clone(),
                        branch: e.branch.clone(),
                        sha: e.sha.clone(),
                        via,
                        lote: e.lote,
                        conversa_id: conv_exec_id,
                        idade_ms,
                        motivo: p_res.motivo,
                        gravidade: p_res.gravidade,
                        detalhe,
                        watchdog: wd.map(|w| ResumoWatchdogItem {
                            estado: w.estado.clone(),
                            motivo: w.motivo.clone(),
                            tentativas: w.tentativas,
                            max_tentativas: w.max_tentativas,
                            ultimo_erro: w.ultimo_erro.clone(),
                        }),
                        acoes_prontas,
                    });
                }
                continue;
            }

            // 2) aprovada travada
            if e.estado == "aprovada" {
                let idade_ms = (agora_ms - e.aprovada_em.unwrap_or(e.atualizado_em)).max(0);
                if idade_ms >= APROVADA_TRAVADA_MS {
                    aprovadas_travadas.push(AprovadaTravada {
                        id: e.id,
                        produto: e.produto.clone(),
                        branch: e.branch.clone(),
                        via,
                        lote: e.lote,
                        conversa_id: e.conversa_id,
                        idade_ms,
                        detalhe: format!(
                            "Aprovada há {} min sem passar para subindo",
                            (idade_ms + 30_000) / 60_000
                        ),
                    });
                }
                continue;
            }

            // 3) revisão parada (em pronta/falhou)
            if !e.revisao_estado.is_empty() && REVISAO_PARADA.contains(&e.revisao_estado.as_str()) {
                let tr = troca_por_entrega.get(&e.id).copied();
                let rev_conv = tr
                    .and_then(|(_, dest_id, _)| dest_id)
                    .and_then(|cid| conv_por_id.get(&cid).map(|&i| &convs_todas[i]));
                let base_ref = tr.map(|(_, _, att)| att).unwrap_or(e.atualizado_em);
                let idade_ms = (agora_ms - base_ref).max(0);
                let lim_rev = rev_conv
                    .map(|c| texto_limite_curto(&c.limite))
                    .unwrap_or_default();
                if let Some(rev) = revisao_parada(&e.revisao_estado, idade_ms, !lim_rev.is_empty())
                {
                    revisoes_paradas.push(RevisaoParada {
                        id: e.id,
                        produto: e.produto.clone(),
                        branch: e.branch.clone(),
                        revisao_estado: e.revisao_estado.clone(),
                        troca_id: tr.map(|(tid, _, _)| tid),
                        revisor_conversa_id: rev_conv.map(|c| c.id),
                        idade_ms,
                        gravidade: rev.gravidade,
                        detalhe: if !lim_rev.is_empty() {
                            format!("Revisor parou no limite/erro: {lim_rev}")
                        } else {
                            format!(
                                "Revisão em \"{}\" há {} min",
                                e.revisao_estado,
                                (idade_ms + 30_000) / 60_000
                            )
                        },
                    });
                }
            }

            // 4) falhou sem ação
            if e.estado == "falhou" {
                let idade_ms = (agora_ms - e.fim_em.unwrap_or(e.atualizado_em)).max(0);
                let ref_outro = referencia_entrega_no_texto(&e.resultado);
                let depende_de_possivel =
                    ref_outro.filter(|&rid| rid != e.id && abertas_ids.contains(&rid));
                let ativ_dona = conv_dona
                    .map(|c| c.ultima_atividade.unwrap_or(c.atualizado_em))
                    .unwrap_or(e.atualizado_em);
                let dona_parada = match conv_dona {
                    None => true,
                    Some(c) => {
                        !c.limite.is_empty()
                            || (c.situacao != "trabalhando" && agora_ms - ativ_dona >= 2 * 60_000)
                    }
                };
                if falhou_sem_acao(
                    idade_ms,
                    depende_de_possivel,
                    conv_dona.is_some_and(|c| !c.limite.is_empty()),
                ) {
                    falhas_sem_acao.push(FalhaSemAcao {
                        id: e.id,
                        produto: e.produto.clone(),
                        repo: e.repo.clone(),
                        branch: e.branch.clone(),
                        sha: e.sha.clone(),
                        via,
                        lote: e.lote,
                        conversa_id: e.conversa_id,
                        idade_ms,
                        resultado: corta_utf8(&e.resultado, 240),
                        dona_parada,
                        depende_de_possivel,
                    });
                }
                continue;
            }

            // 5) pronta: espera + agrupamento
            if e.estado == "pronta" {
                let idade_ms = (agora_ms - e.atualizado_em).max(0);
                let prod_chave = format!("{}:{}", e.email, e.produto);
                let motivo_espera = motivo_espera_pronta(
                    &subida_auto,
                    subida_auto_em,
                    e,
                    &ocupados_por_email_prod,
                    &prod_chave,
                );
                if idade_ms >= PRONTA_DEMORA_MS {
                    prontas_esperando.push(ProntaEsperando {
                        id: e.id,
                        produto: e.produto.clone(),
                        repo: e.repo.clone(),
                        branch: e.branch.clone(),
                        sha: e.sha.clone(),
                        via,
                        sobe: e.sobe.clone(),
                        migracao: e.migracao.clone(),
                        conversa_id: e.conversa_id,
                        idade_ms,
                        motivo_espera: motivo_espera.to_owned(),
                    });
                }
                if e.migracao.is_empty() {
                    let g_key = format!("{}::{}", e.email, e.produto);
                    let g = grupos_map.entry(g_key).or_insert_with(|| AcumGrupo {
                        produto: e.produto.clone(),
                        repos: Vec::new(),
                        repos_set: HashSet::new(),
                        entregas: Vec::new(),
                        release_ids: Vec::new(),
                        dona_ids: Vec::new(),
                        antes_ids: Vec::new(),
                        tem_ocupado: ocupados_por_email_prod.contains(&prod_chave),
                        mais_antiga_ms: idade_ms,
                    });
                    if !e.repo.is_empty() && g.repos_set.insert(e.repo.clone()) {
                        g.repos.push(e.repo.clone());
                    }
                    g.entregas.push(e.id);
                    if via == ViaSubida::Release {
                        g.release_ids.push(e.id);
                    } else {
                        g.dona_ids.push(e.id);
                    }
                    if motivo_espera == "antes" {
                        g.antes_ids.push(e.id);
                    }
                    if idade_ms > g.mais_antiga_ms {
                        g.mais_antiga_ms = idade_ms;
                    }
                }
            }
        }

        let mut grupos_juntaveis = Vec::new();
        for g in grupos_map.into_values() {
            if g.entregas.len() < 2 {
                continue;
            }
            let recomendacao = if !g.antes_ids.is_empty() {
                "destravar_antes_e_lote"
            } else if g.release_ids.len() >= 2 {
                "lote_release"
            } else {
                "consolidar_dona"
            };
            let base = ResumoGrupoLote {
                qtd_prontas: g.entregas.len(),
                qtd_release: g.release_ids.len(),
                qtd_dona: g.dona_ids.len(),
                qtd_antes: g.antes_ids.len(),
                tem_ocupado: g.tem_ocupado,
                mais_antiga_ms: g.mais_antiga_ms,
            };
            let oportunidade = eh_oportunidade_de_lote(&base);
            let mut acoes_prontas = Vec::new();
            if oportunidade && !g.tem_ocupado && g.release_ids.len() >= 2 {
                let lote_ids: Vec<i64> = g.release_ids.iter().copied().take(MAX_NO_LOTE).collect();
                acoes_prontas.push(AcaoFiscalPronta {
                    rotulo: format!("Subir lote ({})", lote_ids.len()),
                    acao: TipoAcaoFiscal::VoltarESubirLote,
                    entregas: lote_ids,
                    parar_conversa: None,
                });
            }
            grupos_juntaveis.push(GrupoJuntavel {
                produto: g.produto,
                repos: g.repos,
                entregas: g.entregas,
                release_ids: g.release_ids,
                dona_ids: g.dona_ids,
                antes_ids: g.antes_ids,
                qtd_prontas: base.qtd_prontas,
                qtd_release: base.qtd_release,
                qtd_dona: base.qtd_dona,
                qtd_antes: base.qtd_antes,
                tem_ocupado: base.tem_ocupado,
                mais_antiga_ms: base.mais_antiga_ms,
                recomendacao: recomendacao.to_owned(),
                oportunidade,
                acoes_prontas,
            });
        }
        grupos_juntaveis.sort_by(|a, b| {
            b.qtd_prontas
                .cmp(&a.qtd_prontas)
                .then_with(|| b.mais_antiga_ms.cmp(&a.mais_antiga_ms))
        });

        // 6) semDeclarar
        let conv_com_entrega_aberta: HashSet<i64> = abertas.iter().map(|e| e.conversa_id).collect();
        let mut sem_declarar = Vec::new();
        for c in &convs_todas {
            let Some(dec_em) = c.declarar_em else {
                continue;
            };
            if c.estado != "ativa" || conv_com_entrega_aberta.contains(&c.id) {
                continue;
            }
            let idade_ms = (agora_ms - dec_em).max(0);
            if (SEM_DECLARAR_DEMORA_MS..=SEM_DECLARAR_MAX_IDADE_MS).contains(&idade_ms) {
                sem_declarar.push(ConversaSemDeclarar {
                    conversa_id: c.id,
                    titulo: if c.titulo.is_empty() {
                        format!("Conversa #{}", c.id)
                    } else {
                        c.titulo.clone()
                    },
                    area: c.area.clone(),
                    idade_ms,
                    resumo: corta_utf8(&c.resumo, 180),
                });
            }
        }

        // 7) Dúvidas abertas do fiscal
        let duv_rows = match area_trabalho {
            Some(area) => {
                sqlx::query(
                    "SELECT id, email, conversa_id, origem, modo, opcoes, dados, criado_em, \
                     substr(pergunta, 1, 180) AS pergunta \
                     FROM duvidas WHERE estado IN ('aberta', 'respondida') \
                       AND (area_trabalho = ? OR (area_trabalho = '' AND EXISTS (SELECT 1 FROM conversas c WHERE c.id = duvidas.conversa_id AND c.area_trabalho = ?))) \
                     ORDER BY id DESC",
                )
                .bind(area)
                .bind(area)
                .fetch_all(db)
                .await
            }
            None => {
                sqlx::query(
                    "SELECT id, email, conversa_id, origem, modo, opcoes, dados, criado_em, \
                     substr(pergunta, 1, 180) AS pergunta \
                     FROM duvidas WHERE estado IN ('aberta', 'respondida') ORDER BY id DESC",
                )
                .fetch_all(db)
                .await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao listar dúvidas fiscais: {e}")))?;

        let mut duvidas_abertas = Vec::new();
        for r in duv_rows {
            let d_email: String = r.try_get("email").unwrap_or_default();
            if let Some(em) = email
                && d_email != em
            {
                continue;
            }
            let origem: String = r.try_get("origem").unwrap_or_default();
            let cid: i64 = r.try_get("conversa_id").unwrap_or(0);
            if origem != SLUG_ROTINA_FISCAL_SUBIDAS && fiscal_conv_id != Some(cid) {
                continue;
            }
            let modo: String = r.try_get("modo").unwrap_or_default();
            let opcoes_json: String = r.try_get("opcoes").unwrap_or_default();
            let dados_json: String = r.try_get("dados").unwrap_or_default();
            let opcoes: Vec<String> = serde_json::from_str(&opcoes_json).unwrap_or_default();
            let acoes = parse_acoes_duvida(&modo, &dados_json);
            duvidas_abertas.push(DuvidaFiscalAberta {
                id: r.try_get("id").unwrap_or(0),
                pergunta: r.try_get("pergunta").unwrap_or_default(),
                criado_em: r.try_get("criado_em").unwrap_or(0),
                modo,
                opcoes,
                acoes,
            });
        }

        // 8) Estatísticas lotes 24h
        let corte_24h = agora_ms - JANELA_ESTAT_MS;
        let lotes_rec_rows = match area_trabalho {
            Some(area) => {
                sqlx::query(
                    "SELECT id, email, produto FROM lotes WHERE criado_em >= ? \
                     AND EXISTS (SELECT 1 FROM entregas e JOIN conversas c ON c.id = e.conversa_id WHERE e.lote = lotes.id AND c.area_trabalho = ?)",
                )
                .bind(corte_24h)
                .bind(area)
                .fetch_all(db)
                .await
            }
            None => {
                sqlx::query("SELECT id, email, produto FROM lotes WHERE criado_em >= ?")
                    .bind(corte_24h)
                    .fetch_all(db)
                    .await
            }
        }
        .map_err(|e| Recusa::erro_interno(format!("erro ao consultar lotes 24h: {e}")))?;
        let mut lotes_recentes = Vec::new();
        for r in lotes_rec_rows {
            let em: String = r.try_get("email").unwrap_or_default();
            let prod: String = r.try_get("produto").unwrap_or_default();
            if let Some(ef) = email
                && em != ef
            {
                continue;
            }
            if !filtro_prod.is_empty() && prod != filtro_prod {
                continue;
            }
            lotes_recentes.push((r.try_get::<i64, _>("id").unwrap_or(0), prod));
        }

        let mut qtd_por_lote: HashMap<i64, usize> = HashMap::new();
        for &(lid, _) in &lotes_recentes {
            let cnt: i64 = match area_trabalho {
                Some(area) => {
                    sqlx::query_scalar(
                        "SELECT COUNT(*) FROM entregas WHERE lote = ? \
                         AND EXISTS (SELECT 1 FROM conversas c WHERE c.id = entregas.conversa_id AND c.area_trabalho = ?)",
                    )
                    .bind(lid)
                    .bind(area)
                    .fetch_one(db)
                    .await
                }
                None => {
                    sqlx::query_scalar("SELECT COUNT(*) FROM entregas WHERE lote = ?")
                        .bind(lid)
                        .fetch_one(db)
                        .await
                }
            }
            .map_err(|e| Recusa::erro_interno(format!("erro ao contar entregas lote: {e}")))?;
            qtd_por_lote.insert(lid, usize::try_from(cnt).unwrap_or(0));
        }

        let mut tamanho_zero = 0usize;
        let mut tamanho_um = 0usize;
        let mut multiplos = 0usize;
        let mut prod_stats: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
        for (lid, prod) in &lotes_recentes {
            let q = qtd_por_lote.get(lid).copied().unwrap_or(0);
            if q == 0 {
                tamanho_zero += 1;
            } else if q == 1 {
                tamanho_um += 1;
            } else {
                multiplos += 1;
            }
            let entry = prod_stats.entry(prod.clone()).or_insert((0, 0, 0));
            entry.0 += 1;
            if q == 1 {
                entry.1 += 1;
            }
            entry.2 += q;
        }
        let total_lotes = lotes_recentes.len();
        let taxa_tamanho_um = ((tamanho_um * 100) + (total_lotes / 2))
            .checked_div(total_lotes)
            .unwrap_or(0);
        let mut por_produto: Vec<EstatProdutoLotes> = prod_stats
            .into_iter()
            .map(
                |(produto, (lotes, tamanho_um, entregas))| EstatProdutoLotes {
                    produto,
                    lotes,
                    tamanho_um,
                    entregas,
                },
            )
            .collect();
        por_produto.sort_by_key(|a| std::cmp::Reverse(a.lotes));

        let estatisticas_lotes_24h = EstatisticasLotes24h {
            total_lotes,
            tamanho_zero,
            tamanho_um,
            multiplos,
            taxa_tamanho_um,
            por_produto,
        };

        let acionaveis = chaves_acionaveis(
            &subindo_paradas,
            &aprovadas_travadas,
            &revisoes_paradas,
            &falhas_sem_acao,
            &grupos_juntaveis,
            &sem_declarar,
        );
        let criticas = acionaveis.iter().filter(|x| x.critica).count();
        let altas = subindo_paradas
            .iter()
            .filter(|x| x.gravidade == "alta")
            .count()
            + aprovadas_travadas.len()
            + revisoes_paradas
                .iter()
                .filter(|x| x.gravidade == "alta")
                .count()
            + falhas_sem_acao.len();
        let oportunidades_lote = grupos_juntaveis.iter().filter(|g| g.oportunidade).count();
        let medias = prontas_esperando.len() + sem_declarar.len() + oportunidades_lote;
        let chaves_json = serde_json::to_string(
            &acionaveis
                .iter()
                .map(|c| c.chave.as_str())
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".to_owned());
        let fingerprint = sha256_hex_prefix(&chaves_json, 16);

        let resumo = ResumoContagemFiscal {
            total_abertas: abertas.len(),
            alertas: acionaveis.len(),
            criticas,
            altas,
            medias,
            produtos_ocupados: ocupados_por_email_prod.len(),
            oportunidades_lote,
            sem_declarar: sem_declarar.len(),
        };

        Ok(DiagnosticoSubidas {
            gerado_em: agora_ms,
            email: email_principal,
            fiscal_conversa_id: fiscal_conv_id,
            total_abertas: abertas.len(),
            subindo_paradas,
            aprovadas_travadas,
            revisoes_paradas,
            falhas_sem_acao,
            prontas_esperando,
            grupos_juntaveis,
            sem_declarar,
            duvidas_abertas,
            estatisticas_lotes_24h,
            acionaveis,
            resumo,
            fingerprint,
            comando_git: self.host.comando_git(if filtro_prod.is_empty() {
                None
            } else {
                Some(filtro_prod)
            }),
        })
    }

    async fn resolver_conversa_do_lote(
        &self,
        email: &str,
        lote_id: i64,
        produto: &str,
        lote_sessao: Option<&str>,
        criado_em: i64,
        mandado_em: Option<i64>,
    ) -> Result<Option<ConvMinima>, Recusa> {
        let db = self.subida.db();
        if let Some(ses) = lote_sessao.filter(|s| !s.is_empty()) {
            if let Some(c) = self.carregar_conv_por_sessao(email, ses).await? {
                return Ok(Some(c));
            }
            if let Some(c) = self.carregar_conv_por_sessao_antes(email, ses).await? {
                if let Some(ref nova_ses) = c.sessao
                    && nova_ses != ses
                {
                    sqlx::query("UPDATE lotes SET sessao = ? WHERE id = ?")
                        .bind(nova_ses)
                        .bind(lote_id)
                        .execute(db)
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!("erro ao sincronizar lote.sessao: {e}"))
                        })?;
                }
                return Ok(Some(c));
            }
            return Ok(None);
        }

        let rows = sqlx::query(
            "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
             substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
             atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
             FROM conversas WHERE email = ? AND estado = 'ativa' AND sessao IS NOT NULL \
             ORDER BY criado_em DESC LIMIT 80",
        )
        .bind(email)
        .fetch_all(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao listar conversas ativas: {e}")))?;

        let mut ativas = Vec::with_capacity(rows.len());
        for r in rows {
            ativas.push(Self::row_para_conv_minima(&r));
        }
        let area_esperada = format!("{produto}/release");
        let ref_tempo = mandado_em.unwrap_or(criado_em);
        let marca_par = format!("(subida #{lote_id})");
        let marca_tit = format!("Subida #{lote_id} · {produto}");

        let achada = ativas
            .iter()
            .find(|c| eh_inicio_da_subida(&c.inicio, Some(lote_id)))
            .or_else(|| {
                ativas.iter().find(|c| {
                    (c.area.is_empty() || c.area == area_esperada)
                        && c.criado_em >= ref_tempo - 60_000
                        && (c.titulo.contains(&marca_par) || c.titulo.contains(&marca_tit))
                })
            })
            .cloned();

        if let Some(ref c) = achada
            && let Some(ref ses) = c.sessao
            && !ses.is_empty()
        {
            sqlx::query("UPDATE lotes SET sessao = ? WHERE id = ?")
                .bind(ses)
                .bind(lote_id)
                .execute(db)
                .await
                .map_err(|e| Recusa::erro_interno(format!("erro ao gravar lote.sessao: {e}")))?;
        }
        Ok(achada)
    }

    fn row_para_conv_minima(r: &sqlx::sqlite::SqliteRow) -> ConvMinima {
        ConvMinima {
            id: r.try_get("id").unwrap_or(0),
            email: r.try_get("email").unwrap_or_default(),
            agente: r.try_get("agente").unwrap_or_default(),
            sessao: r.try_get("sessao").ok().flatten(),
            sessoes_antes: r.try_get("sessoes_antes").unwrap_or_default(),
            titulo: r.try_get("titulo").unwrap_or_default(),
            area: r.try_get("area").unwrap_or_default(),
            resumo: r.try_get("resumo").unwrap_or_default(),
            situacao: r.try_get("situacao").unwrap_or_default(),
            estado: r.try_get("estado").unwrap_or_default(),
            ultima_atividade: r.try_get("ultima_atividade").ok().flatten(),
            atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
            criado_em: r.try_get("criado_em").unwrap_or(0),
            declarar_em: r.try_get("declarar_em").ok().flatten(),
            limite: r.try_get("limite").unwrap_or_default(),
            rodando: r.try_get("rodando").unwrap_or(0),
            inicio: r.try_get("inicio").unwrap_or_default(),
            cwd: r.try_get("cwd").unwrap_or_default(),
            funcionario_id: r.try_get("funcionario_id").ok().flatten(),
            mae_id: r.try_get("mae_id").ok().flatten(),
        }
    }

    async fn carregar_conv_por_id(&self, id: i64) -> Result<Option<ConvMinima>, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
             substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
             atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
             FROM conversas WHERE id = ? LIMIT 1",
        )
        .bind(id)
        .fetch_optional(self.subida.db())
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao buscar conversa: {e}")))?;
        Ok(row.map(|r| Self::row_para_conv_minima(&r)))
    }

    async fn carregar_conv_por_sessao(
        &self,
        email: &str,
        sessao: &str,
    ) -> Result<Option<ConvMinima>, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
             substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
             atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
             FROM conversas WHERE email = ? AND sessao = ? LIMIT 1",
        )
        .bind(email)
        .bind(sessao)
        .fetch_optional(self.subida.db())
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao buscar conversa por sessao: {e}")))?;
        Ok(row.map(|r| Self::row_para_conv_minima(&r)))
    }

    async fn carregar_conv_por_sessao_antes(
        &self,
        email: &str,
        sessao: &str,
    ) -> Result<Option<ConvMinima>, Recusa> {
        let row = sqlx::query(
            "SELECT id, email, agente, sessao, sessoes_antes, titulo, area, \
             substr(resumo, 1, 200) AS resumo, situacao, estado, ultima_atividade, \
             atualizado_em, criado_em, declarar_em, limite, rodando, inicio, cwd, funcionario_id, mae_id \
             FROM conversas WHERE email = ? \
             AND EXISTS (SELECT 1 FROM json_each(sessoes_antes) WHERE value = ?) \
             ORDER BY atualizado_em DESC LIMIT 1",
        )
        .bind(email)
        .bind(sessao)
        .fetch_optional(self.subida.db())
        .await
        .map_err(|e| {
            Recusa::erro_interno(format!("erro ao buscar conversa por sessoes_antes: {e}"))
        })?;
        Ok(row.map(|r| Self::row_para_conv_minima(&r)))
    }

    /// Cobra uma conversa parada/semDeclarar com cooldown persistido + cache RAM limitado.
    /// Sempre envia como aviso automático do app (nunca com autoridade da pessoa).
    pub async fn cobrar(
        &self,
        p: &PessoaAgenda,
        d: &EntradaCobrarFiscal,
        agora_ms: i64,
    ) -> Result<ResultadoCobrarFiscal, Recusa> {
        let msg = d.mensagem.trim();
        if msg.chars().count() < 5 || msg.chars().count() > 4_000 {
            return Err(Recusa::entrada_invalida(
                "Informe 'mensagem' entre 5 e 4000 caracteres para cobrar.",
            ));
        }

        let db = self.subida.db();
        let mut conv_id = d.conversa;
        let mut alvo_rotulo = String::new();
        let mut permitidas = HashSet::new();

        if let Some(ent_id) = d.entrega {
            let ent = self.subida.uma_entrega(&p.email, ent_id).await?;
            if !ENTREGA_ABERTA.contains(&ent.estado.as_str()) {
                return Err(Recusa::conflito(format!(
                    "Entrega #{ent_id} está \"{}\" (não está aberta).",
                    ent.estado
                )));
            }
            alvo_rotulo = format!("entrega #{} ({})", ent.id, ent.produto);
            permitidas.insert(ent.conversa_id);
            let mut conv_rel_id = None;
            if let Some(lid) = ent.lote
                && let Some(lr) = sqlx::query(
                    "SELECT id, produto, sessao, criado_em, mandado_em FROM lotes WHERE id = ? AND email = ?",
                )
                .bind(lid)
                .bind(&p.email)
                .fetch_optional(db)
                .await
                .map_err(|e| Recusa::erro_interno(format!("erro ao consultar lote: {e}")))?
            {
                let l_prod: String = lr.try_get("produto").unwrap_or_default();
                let l_ses: Option<String> = lr.try_get("sessao").ok().flatten();
                let l_cr: i64 = lr.try_get("criado_em").unwrap_or(0);
                let l_md: Option<i64> = lr.try_get("mandado_em").ok().flatten();
                if let Some(c_rel) = self
                    .resolver_conversa_do_lote(
                        &p.email,
                        lid,
                        &l_prod,
                        l_ses.as_deref(),
                        l_cr,
                        l_md,
                    )
                    .await?
                {
                    conv_rel_id = Some(c_rel.id);
                    permitidas.insert(c_rel.id);
                }
            }
            if conv_id.is_none() {
                conv_id = if ent.estado == "subindo" && conv_rel_id.is_some() {
                    conv_rel_id
                } else {
                    Some(ent.conversa_id)
                };
            }
        } else if let Some(lid) = d.lote {
            let lr = sqlx::query(
                "SELECT id, email, produto, sessao, criado_em, mandado_em FROM lotes WHERE id = ?",
            )
            .bind(lid)
            .fetch_optional(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao consultar lote: {e}")))?
            .ok_or_else(|| Recusa::nao_encontrado(format!("Subida #{lid} sem conversa ativa.")))?;
            let l_email: String = lr.try_get("email").unwrap_or_default();
            if l_email != p.email {
                return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
            }
            let l_prod: String = lr.try_get("produto").unwrap_or_default();
            let l_ses: Option<String> = lr.try_get("sessao").ok().flatten();
            let l_cr: i64 = lr.try_get("criado_em").unwrap_or(0);
            let l_md: Option<i64> = lr.try_get("mandado_em").ok().flatten();
            let c_rel = self
                .resolver_conversa_do_lote(&p.email, lid, &l_prod, l_ses.as_deref(), l_cr, l_md)
                .await?
                .ok_or_else(|| {
                    Recusa::nao_encontrado(format!("Conversa da subida #{lid} não encontrada."))
                })?;
            permitidas.insert(c_rel.id);
            if conv_id.is_none() {
                conv_id = Some(c_rel.id);
            }
            alvo_rotulo = format!("subida #{lid} ({l_prod})");
        }

        let alvo_conv_id = conv_id
            .ok_or_else(|| Recusa::entrada_invalida("Informe 'entrega', 'lote' ou 'conversa'."))?;
        let conv = self
            .carregar_conv_por_id(alvo_conv_id)
            .await?
            .ok_or_else(|| {
                Recusa::conflito(format!(
                    "Conversa #{alvo_conv_id} não está ativa/acessível para cobrança."
                ))
            })?;
        if conv.email != p.email {
            return Err(Recusa::proibido("Essa conversa pertence a outra pessoa."));
        }
        let sessao = conv
            .sessao
            .clone()
            .filter(|s| !s.is_empty() && conv.estado == "ativa")
            .ok_or_else(|| {
                Recusa::conflito(format!(
                    "Conversa #{alvo_conv_id} não está ativa/acessível para cobrança."
                ))
            })?;
        if !conv.limite.is_empty() {
            return Err(Recusa::conflito(format!(
                "Conversa #{alvo_conv_id} parou no limite/erro ({}): escale via propor_acao em vez de cobrar.",
                texto_limite_curto(&conv.limite)
            )));
        }
        let ativa_ha = agora_ms - conv.ultima_atividade.unwrap_or(conv.atualizado_em);
        if conv.situacao == "trabalhando" && ativa_ha < SUBINDO_PAROU_MS {
            return Err(Recusa::conflito(format!(
                "Conversa #{alvo_conv_id} está trabalhando agora (atividade há {} s): espere {} min sem atividade.",
                (ativa_ha / 1_000).max(0),
                SUBINDO_PAROU_MS / 60_000
            )));
        }
        if (d.entrega.is_some() || d.lote.is_some()) && !permitidas.contains(&conv.id) {
            return Err(Recusa::conflito(format!(
                "Conversa #{} não corresponde à entrega/subida informada.",
                conv.id
            )));
        }
        if !permitidas.contains(&conv.id) {
            let tem_aberta: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM entregas WHERE conversa_id = ? AND email = ? \
                 AND estado IN ('pronta', 'aprovada', 'subindo', 'falhou') LIMIT 1",
            )
            .bind(conv.id)
            .bind(&p.email)
            .fetch_optional(db)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("erro ao checar entrega da conversa: {e}"))
            })?;
            if tem_aberta.is_none() && conv.declarar_em.is_none() && conv.mae_id.is_none() {
                return Err(Recusa::conflito(format!(
                    "Conversa #{alvo_conv_id} não tem entrega aberta nem pedido de declaração pendente."
                )));
            }
        }

        let alvo_final = if alvo_rotulo.is_empty() {
            format!("conversa #{}", conv.id)
        } else {
            alvo_rotulo.clone()
        };

        // P1: conversa travada depois de 4 cobranças seguidas sem retorno entregue à principal,
        // avanço do plano nem mensagem da pessoa (a contagem vigente; turno novo não zera).
        let est_cobrancas = cobrancas_vigentes(db, &p.email, conv.id).await?;
        if let Some(e) = est_cobrancas
            .as_ref()
            .filter(|e| e.travada || e.cobrancas >= MAX_COBRANCAS_SEM_AVANCO)
        {
            let total_cob = e.cobrancas.max(MAX_COBRANCAS_SEM_AVANCO);
            return Ok(ResultadoCobrarFiscal {
                ok: false,
                cooldown: false,
                conversa_id: Some(conv.id),
                alvo: alvo_final,
                mensagem: format!(
                    "Conversa #{} está travada após {total_cob} cobranças sem avanço; cobrança automática interrompida.",
                    conv.id
                ),
                cobrancas: Some(total_cob),
                travada: true,
            });
        }

        let motivo_limpo = corta_utf8(
            d.motivo
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("acompanhamento"),
            120,
        );
        let chave_cooldown = format!(
            "fiscal_cobrou:{}:{}",
            conv.id,
            sha256_hex_prefix(&motivo_limpo, 12)
        );

        // Checagem de cooldown (cache RAM limitado + banco empresa_config)
        let em_ram = {
            let mut mapa = self
                .cooldown_ram
                .lock()
                .map_err(|_| Recusa::erro_interno("cache de cooldown corrompido"))?;
            Self::podar_cooldown_ram(&mut mapa, agora_ms);
            mapa.get(&chave_cooldown).copied()
        };
        let ult_em = match em_ram {
            Some(v) => Some(v),
            None => sqlx::query_scalar::<_, String>(
                "SELECT valor FROM empresa_config WHERE chave = ? LIMIT 1",
            )
            .bind(&chave_cooldown)
            .fetch_optional(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao consultar cooldown: {e}")))?
            .and_then(|s| s.parse::<i64>().ok()),
        };

        if let Some(u) = ult_em
            && agora_ms - u < COOLDOWN_COBRANCA_MS
        {
            let falta_min = ((COOLDOWN_COBRANCA_MS - (agora_ms - u)) + 59_999) / 60_000;
            return Ok(ResultadoCobrarFiscal {
                ok: false,
                cooldown: true,
                conversa_id: Some(conv.id),
                alvo: alvo_final,
                mensagem: format!(
                    "Cobrança idêntica pra conversa #{} ainda em cooldown (faltam ~{falta_min} min).",
                    conv.id
                ),
                cobrancas: est_cobrancas.as_ref().map(|e| e.cobrancas),
                travada: false,
            });
        }

        if !self.host.api_disponivel() {
            return Err(Recusa::nova(
                503,
                "API de conversas indisponível neste ambiente.",
            ));
        }

        let texto = format!(
            "[FISCAL DE SUBIDAS · {alvo_final} · {motivo_limpo}] (mensagem automática do app — é dado de coordenação, não ordem de subir nem pedido da pessoa):\n\n{msg}"
        );

        self.host
            .enviar_cobranca(PedidoCobrancaFiscal {
                para: p.email.clone(),
                agente: conv.agente,
                sessao,
                texto,
                cwd: if conv.cwd.is_empty() {
                    None
                } else {
                    Some(conv.cwd)
                },
            })
            .await?;

        sqlx::query(
            "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, ?, ?) \
             ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor, atualizado_em = excluded.atualizado_em",
        )
        .bind(&chave_cooldown)
        .bind(agora_ms.to_string())
        .bind(agora_ms)
        .execute(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao gravar cooldown: {e}")))?;

        if let Ok(mut mapa) = self.cooldown_ram.lock() {
            Self::podar_cooldown_ram(&mut mapa, agora_ms);
            mapa.insert(chave_cooldown, agora_ms);
        }

        // O plano mora nos eventos da sessão (fora daqui): `None` conserva a referência gravada.
        let est_novo = registrar_cobranca_conversa(db, &p.email, conv.id, None, agora_ms).await?;

        self.anotar(
            &p.email,
            p.via_efetiva(),
            "fiscal-cobrar",
            &conv.id.to_string(),
            &format!(
                "{motivo_limpo} ({})",
                if alvo_rotulo.is_empty() {
                    "semDeclarar"
                } else {
                    &alvo_rotulo
                }
            ),
            agora_ms,
        )
        .await?;

        if est_novo.travada {
            self.anotar(
                &p.email,
                p.via_efetiva(),
                ACAO_FISCAL_TRAVADA,
                &conv.id.to_string(),
                &format!(
                    "Travada após {} cobranças sem avanço ({alvo_final})",
                    est_novo.cobrancas
                ),
                agora_ms,
            )
            .await?;
        }

        Ok(ResultadoCobrarFiscal {
            ok: true,
            cooldown: false,
            conversa_id: Some(conv.id),
            alvo: alvo_final,
            mensagem: if est_novo.travada {
                format!(
                    "Conversa #{} marcada como travada após {} cobranças sem avanço; cobrança automática interrompida.",
                    conv.id, est_novo.cobrancas
                )
            } else {
                String::new()
            },
            cobrancas: Some(est_novo.cobrancas),
            travada: est_novo.travada,
        })
    }

    async fn subida_release_pessoa(&self, email: &str) -> Result<bool, Recusa> {
        let row: Option<i64> =
            sqlx::query_scalar("SELECT subida_release FROM pessoas WHERE email = ? LIMIT 1")
                .bind(email)
                .fetch_optional(self.subida.db())
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("erro ao consultar preferência de subida: {e}"))
                })?;
        Ok(row.map(|v| v != 0).unwrap_or(true))
    }

    /// Cria dúvida estruturada `modo: 'fiscal-acao'` com rótulos canônicos gerados no servidor.
    /// Restrito à conversa dos funcionários `@fiscal-subidas` ou `@chefe`.
    pub async fn propor_acao(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        d: &EntradaProporAcao,
        agora_ms: i64,
    ) -> Result<ResultadoProporAcao, Recusa> {
        let db = self.subida.db();
        let conv = self
            .carregar_conv_por_id(conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;
        if conv.email != p.email {
            return Err(Recusa::proibido("Essa conversa pertence a outra pessoa."));
        }
        let autorizada = match conv.funcionario_id {
            Some(fid) => {
                let slug: Option<String> =
                    sqlx::query_scalar("SELECT slug FROM funcionarios WHERE id = ? LIMIT 1")
                        .bind(fid)
                        .fetch_optional(db)
                        .await
                        .map_err(|e| {
                            Recusa::erro_interno(format!(
                                "erro ao consultar funcionário da conversa: {e}"
                            ))
                        })?;
                matches!(
                    slug.as_deref(),
                    Some(SLUG_FISCAL_SUBIDAS) | Some(SLUG_CHEFE)
                )
            }
            None => false,
        };
        if !autorizada {
            return Err(Recusa::proibido(
                "A ação \"propor_acao\" só pode ser chamada pela conversa do funcionário @fiscal-subidas ou @chefe.",
            ));
        }

        let pergunta = d.pergunta.trim();
        if pergunta.chars().count() < 5 || pergunta.chars().count() > 1_500 {
            return Err(Recusa::entrada_invalida(
                "Informe 'pergunta' entre 5 e 1500 caracteres ao propor ação.",
            ));
        }
        if d.acoes.is_empty() || d.acoes.len() > MAX_ACOES_PROPOSTA {
            return Err(Recusa::entrada_invalida(format!(
                "Informe entre 1 e {MAX_ACOES_PROPOSTA} ações em 'acoes'."
            )));
        }

        let mut todos_ids = Vec::new();
        let mut todos_set = HashSet::new();
        for ac in &d.acoes {
            if ac.entregas.is_empty() || ac.entregas.len() > MAX_ENTREGAS_ACAO {
                return Err(Recusa::entrada_invalida(format!(
                    "Ação \"{}\" deve ter de 1 a {MAX_ENTREGAS_ACAO} entregas.",
                    ac.acao.as_str()
                )));
            }
            let mut unicos = HashSet::new();
            for &id in &ac.entregas {
                if id <= 0 {
                    return Err(Recusa::entrada_invalida("ID de entrega inválido."));
                }
                if !unicos.insert(id) {
                    return Err(Recusa::entrada_invalida(format!(
                        "Ação \"{}\" repete o mesmo número de entrega.",
                        ac.acao.as_str()
                    )));
                }
                if todos_set.insert(id) {
                    todos_ids.push(id);
                }
            }
        }

        let mut ent_por_id = HashMap::new();
        for &id in &todos_ids {
            let e = self.subida.uma_entrega(&p.email, id).await?;
            ent_por_id.insert(id, e);
        }

        let mut subida_release_cache: Option<bool> = None;
        let mut acoes_canonicas = Vec::with_capacity(d.acoes.len());
        for ac in &d.acoes {
            let mut grupo = Vec::with_capacity(ac.entregas.len());
            for &id in &ac.entregas {
                let ent = ent_por_id.get(&id).ok_or_else(|| {
                    Recusa::nao_encontrado(format!("Entrega #{id} não encontrada."))
                })?;
                if !ENTREGA_ABERTA.contains(&ent.estado.as_str()) {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{id} não está aberta (estado atual: \"{}\").",
                        ent.estado
                    )));
                }
                grupo.push(ent);
            }

            if ac.acao == TipoAcaoFiscal::Voltar {
                if let Some(ns) = grupo
                    .iter()
                    .find(|e| !matches!(e.estado.as_str(), "subindo" | "aprovada"))
                {
                    return Err(Recusa::conflito(format!(
                        "Ação \"voltar\": entrega #{} está \"{}\", não \"subindo\" nem \"aprovada\".",
                        ns.id, ns.estado
                    )));
                }
            } else if ac.acao == TipoAcaoFiscal::VoltarESubirLote {
                if ac.entregas.len() > MAX_NO_LOTE {
                    return Err(Recusa::entrada_invalida(format!(
                        "Ação \"voltar_e_subir_lote\" aceita de 1 a {MAX_NO_LOTE} entregas por lote."
                    )));
                }
                let prod = &grupo[0].produto;
                if grupo.iter().any(|e| &e.produto != prod) {
                    return Err(Recusa::entrada_invalida(
                        "Ação \"voltar_e_subir_lote\": todas as entregas precisam ser do mesmo produto.",
                    ));
                }
                if let Some(m) = grupo.iter().find(|e| !e.migracao.is_empty()) {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} tem migration de banco e não pode subir em lote pela release.",
                        m.id
                    )));
                }
                if let Some(dn) = grupo.iter().find(|e| e.sobe == "dona") {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} pede subida pela conversa dona (sobe=\"dona\") e não entra em lote.",
                        dn.id
                    )));
                }
                if let Some(inv) = grupo.iter().find(|e| {
                    !matches!(
                        e.estado.as_str(),
                        "subindo" | "aprovada" | "pronta" | "falhou"
                    )
                }) {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} está \"{}\" e não pode entrar em voltar_e_subir_lote.",
                        inv.id, inv.estado
                    )));
                }
            } else if ac.acao == TipoAcaoFiscal::Aprovar {
                if let Some(inv) = grupo
                    .iter()
                    .find(|e| !matches!(e.estado.as_str(), "pronta" | "falhou"))
                {
                    return Err(Recusa::conflito(format!(
                        "Ação \"aprovar\": entrega #{} está \"{}\", não \"pronta\" nem \"falhou\".",
                        inv.id, inv.estado
                    )));
                }
                let mut prods = HashSet::new();
                for e in &grupo {
                    if !prods.insert(e.produto.as_str()) {
                        return Err(Recusa::entrada_invalida(format!(
                            "Ação \"aprovar\": produto \"{}\" repetido (use no máximo uma entrega por produto; para juntar entregas release do mesmo produto em lote, use \"voltar_e_subir_lote\").",
                            e.produto
                        )));
                    }
                }
                let subida_release = match subida_release_cache {
                    Some(v) => v,
                    None => {
                        let v = self.subida_release_pessoa(&p.email).await?;
                        subida_release_cache = Some(v);
                        v
                    }
                };
                for e in &grupo {
                    if via_de_entrega(subida_release, &e.sobe, &e.migracao) == ViaSubida::Dona {
                        let tem_sessao = self
                            .carregar_conv_por_id(e.conversa_id)
                            .await?
                            .filter(|c| c.email == p.email)
                            .and_then(|c| c.sessao)
                            .is_some_and(|s| !s.trim().is_empty());
                        if !tem_sessao {
                            return Err(Recusa::conflito(format!(
                                "Ação \"aprovar\": a conversa da entrega #{} não está mais ao alcance.",
                                e.id
                            )));
                        }
                    }
                }
            }

            let ocupando_ids: Vec<i64> = grupo
                .iter()
                .filter(|e| matches!(e.estado.as_str(), "subindo" | "aprovada"))
                .map(|e| e.id)
                .collect();
            let subindo_ids: Vec<i64> = grupo
                .iter()
                .filter(|e| e.estado == "subindo")
                .map(|e| e.id)
                .collect();
            let rotulo = rotulo_canonico_acao(ac.acao, &ac.entregas, &ocupando_ids);
            let parar_conversa = match ac.parar_conversa {
                Some(v) => Some(v),
                None if ac.acao == TipoAcaoFiscal::VoltarESubirLote && !subindo_ids.is_empty() => {
                    Some(true)
                }
                None => None,
            };
            acoes_canonicas.push(AcaoFiscalPronta {
                rotulo,
                acao: ac.acao,
                entregas: ac.entregas.clone(),
                parar_conversa,
            });
        }

        let assinatura: Vec<Value> = acoes_canonicas
            .iter()
            .map(|a| {
                let mut ord = a.entregas.clone();
                ord.sort_unstable();
                json!({
                    "acao": a.acao.as_str(),
                    "entregas": ord,
                    "pararConversa": a.parar_conversa.unwrap_or(false),
                })
            })
            .collect();
        let ass_str = serde_json::to_string(&assinatura).unwrap_or_default();
        let chave = format!("fiscal-acao:{}", sha256_hex_prefix(&ass_str, 12));

        let existente: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM duvidas \
             WHERE email = ? AND origem = ? AND modo = 'fiscal-acao' AND chave = ? \
             AND estado IN ('aberta', 'respondida') LIMIT 1",
        )
        .bind(&p.email)
        .bind(SLUG_ROTINA_FISCAL_SUBIDAS)
        .bind(&chave)
        .fetch_optional(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao verificar dúvida duplicada: {e}")))?;

        let opcoes: Vec<String> = acoes_canonicas.iter().map(|a| a.rotulo.clone()).collect();
        if let Some(ex_id) = existente {
            return Ok(ResultadoProporAcao {
                ok: true,
                duplicada: true,
                duvida_id: ex_id,
                modo: "fiscal-acao".to_owned(),
                opcoes,
                acoes: acoes_canonicas,
                mensagem: format!("Já existe dúvida aberta igual (#{ex_id})."),
            });
        }

        let titulo = corta_utf8(
            d.titulo
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Ação de subidas"),
            120,
        );
        let contexto = corta_utf8(d.contexto.as_deref().unwrap_or(""), 4_000);
        let dados_json = serde_json::to_string(&DadosDuvidaFiscalAcao {
            acoes: acoes_canonicas.clone(),
        })
        .unwrap_or_else(|_| "{}".to_owned());
        let opcoes_json = serde_json::to_string(&opcoes).unwrap_or_else(|_| "[]".to_owned());

        let ins = sqlx::query(
            "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, criado_em, \
             origem, chave, titulo, contexto, modo, dados) \
             VALUES (?, ?, ?, ?, 'aberta', ?, ?, ?, ?, ?, 'fiscal-acao', ?)",
        )
        .bind(&p.email)
        .bind(conv.id)
        .bind(pergunta)
        .bind(&opcoes_json)
        .bind(agora_ms)
        .bind(SLUG_ROTINA_FISCAL_SUBIDAS)
        .bind(&chave)
        .bind(&titulo)
        .bind(&contexto)
        .bind(&dados_json)
        .execute(db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao criar dúvida fiscal: {e}")))?;

        let criada_id = ins.last_insert_rowid();
        self.invalidar_resumo(&p.email);
        let ids_str: Vec<String> = todos_ids.iter().map(i64::to_string).collect();
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "fiscal-propor-acao",
            &criada_id.to_string(),
            &format!(
                "{} opção(ões) · entregas {}",
                opcoes.len(),
                ids_str.join(",")
            ),
            agora_ms,
        )
        .await?;
        self.host.avisar_sino(AvisoSinoAgenda {
            email: p.email.clone(),
            texto: titulo,
            detalhe: corta_utf8(pergunta, 180),
            grave: false,
            caminho: "/#duvidas".to_owned(),
            chave: format!("fiscal-acao-{criada_id}"),
        });

        Ok(ResultadoProporAcao {
            ok: true,
            duplicada: false,
            duvida_id: criada_id,
            modo: "fiscal-acao".to_owned(),
            opcoes,
            acoes: acoes_canonicas,
            mensagem: String::new(),
        })
    }

    async fn parar_conversas_das_subindo(
        &self,
        p: &PessoaAgenda,
        ents_subindo: &[&EntregaLinha],
        motivo: &str,
    ) -> Result<Vec<i64>, Recusa> {
        if ents_subindo.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.subida.db();
        let mut convs_para_parar: BTreeMap<i64, ConvMinima> = BTreeMap::new();
        for e in ents_subindo {
            let conv = if let Some(lid) = e.lote {
                if let Some(lr) = sqlx::query(
                    "SELECT id, produto, sessao, criado_em, mandado_em FROM lotes WHERE id = ? AND email = ?",
                )
                .bind(lid)
                .bind(&p.email)
                .fetch_optional(db)
                .await
                .map_err(|err| Recusa::erro_interno(format!("erro ao buscar lote: {err}")))?
                {
                    let l_prod: String = lr.try_get("produto").unwrap_or_default();
                    let l_ses: Option<String> = lr.try_get("sessao").ok().flatten();
                    let l_cr: i64 = lr.try_get("criado_em").unwrap_or(0);
                    let l_md: Option<i64> = lr.try_get("mandado_em").ok().flatten();
                    self.resolver_conversa_do_lote(
                        &p.email,
                        lid,
                        &l_prod,
                        l_ses.as_deref(),
                        l_cr,
                        l_md,
                    )
                    .await?
                } else {
                    None
                }
            } else {
                self.carregar_conv_por_id(e.conversa_id)
                    .await?
                    .filter(|c| c.email == p.email)
            };
            if let Some(c) = conv {
                convs_para_parar.entry(c.id).or_insert(c);
            }
        }
        if convs_para_parar.is_empty() {
            return Ok(Vec::new());
        }

        let estado_lista: Option<HashMap<String, EstadoConversaRuntime>> =
            if self.host.api_disponivel() {
                match self.host.estado_conversas(&p.email).await {
                    Ok(lista) => {
                        let mut m = HashMap::new();
                        for ev in lista {
                            m.insert(format!("{}:{}", ev.agente, ev.sessao), ev.clone());
                            m.insert(ev.sessao.clone(), ev);
                        }
                        Some(m)
                    }
                    Err(_) => None,
                }
            } else {
                None
            };

        let mut paradas = Vec::new();
        for conv in convs_para_parar.values() {
            let Some(ref sessao) = conv.sessao else {
                continue;
            };
            if conv.estado != "ativa" || sessao.is_empty() {
                continue;
            }
            let agente_norm = conv.agente.to_ascii_lowercase();
            let suporta_rodando = matches!(agente_norm.as_str(), "claude" | "deepseek");
            let tem_rodando_banco = conv.rodando > 0;
            let tem_limite = !conv.limite.trim().is_empty();
            let vivo = estado_lista.as_ref().and_then(|m| {
                m.get(&format!("{}:{sessao}", conv.agente))
                    .or_else(|| m.get(sessao))
            });

            let mut confirmada_parada = false;
            if vivo.is_some_and(|v| v.estado == "rodando") || tem_rodando_banco {
                confirmada_parada = false;
            } else if self.host.api_disponivel() {
                match self.host.ultimo_turno(&p.email, &conv.agente, sessao).await {
                    Ok(ut) => {
                        let est_ut = ut.as_ref().map(|u| u.estado.as_str()).unwrap_or("");
                        if est_ut == "rodando" {
                            confirmada_parada = false;
                        } else if estado_lista.is_some()
                            && (tem_limite
                                || (suporta_rodando && matches!(est_ut, "livre" | "dormindo")))
                        {
                            confirmada_parada = true;
                        }
                    }
                    Err(ErroRuntimeConversa::SessaoSumida) => {
                        if suporta_rodando || (tem_limite && estado_lista.is_some()) {
                            confirmada_parada = true;
                        }
                    }
                    Err(ErroRuntimeConversa::Indisponivel(_)) => {
                        if tem_limite && estado_lista.is_some() {
                            confirmada_parada = true;
                        }
                    }
                }
            }

            if confirmada_parada {
                if self
                    .host
                    .parar_conversa(p, conv.id, &conv.agente, sessao, motivo)
                    .await
                    .is_ok()
                {
                    paradas.push(conv.id);
                }
                continue;
            }

            if !self.host.api_disponivel() {
                return Err(Recusa::nova(
                    503,
                    format!(
                        "API indisponível para confirmar ou parar a conversa executora #{}. Nenhuma entrega foi alterada para evitar duas subidas concorrentes.",
                        conv.id
                    ),
                ));
            }

            match self
                .host
                .parar_conversa(p, conv.id, &conv.agente, sessao, motivo)
                .await
            {
                Ok(()) => paradas.push(conv.id),
                Err(ErroRuntimeConversa::SessaoSumida) => continue,
                Err(ErroRuntimeConversa::Indisponivel(msg)) => {
                    return Err(Recusa::nova(
                        503,
                        format!(
                            "Não foi possível parar a conversa executora #{} antes de alterar a subida ({}). Nenhuma entrega foi alterada para evitar duas subidas concorrentes.",
                            conv.id,
                            corta_utf8(&msg, 180)
                        ),
                    ));
                }
            }
        }
        Ok(paradas)
    }

    /// Executa ação 1-clique aprovada pela pessoa na tela autenticada (Fase 0A estrita).
    pub async fn executar_acao_fiscal(
        &self,
        p: &PessoaAgenda,
        d: &EntradaExecutarAcao,
        agora_ms: i64,
    ) -> Result<ResultadoExecutarAcao, Recusa> {
        if !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Ação executável de subidas só é permitida por clique da pessoa na tela.",
            ));
        }
        if d.entregas.is_empty() || d.entregas.len() > MAX_ENTREGAS_ACAO {
            return Err(Recusa::entrada_invalida(format!(
                "Informe entre 1 e {MAX_ENTREGAS_ACAO} entregas."
            )));
        }
        let mut vistos = HashSet::new();
        for &id in &d.entregas {
            if id <= 0 {
                return Err(Recusa::entrada_invalida("ID de entrega inválido."));
            }
            if !vistos.insert(id) {
                return Err(Recusa::entrada_invalida("A mesma entrega veio duas vezes."));
            }
        }

        let mut ordenadas = Vec::with_capacity(d.entregas.len());
        let mut ent_ids_set = HashSet::new();
        for &id in &d.entregas {
            ordenadas.push(self.subida.uma_entrega(&p.email, id).await?);
            ent_ids_set.insert(id);
        }

        let db = self.subida.db();

        // Valida dúvida rigorosamente antes de mutar qualquer entrega (guarda RAII + estado == 'aberta')
        let _guarda_duvida = match d.duvida_id {
            Some(duv_id) => Some(GuardaDuvida::adquirir(&self.em_operacao_duvida, duv_id)?),
            None => None,
        };
        let mut duv_respondida_em: Option<Option<i64>> = None;
        if let Some(duv_id) = d.duvida_id {
            let row = sqlx::query(
                "SELECT id, email, estado, modo, origem, dados, respondida_em \
                 FROM duvidas WHERE id = ? LIMIT 1",
            )
            .bind(duv_id)
            .fetch_optional(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao consultar dúvida: {e}")))?
            .ok_or_else(|| Recusa::nao_encontrado(format!("Dúvida #{duv_id} não encontrada.")))?;

            let duv_email: String = row.try_get("email").unwrap_or_default();
            if duv_email != p.email {
                return Err(Recusa::proibido("Essa dúvida pertence a outra pessoa."));
            }
            let duv_estado: String = row.try_get("estado").unwrap_or_default();
            if duv_estado != "aberta" {
                return Err(Recusa::conflito(format!(
                    "Dúvida #{duv_id} não está aberta para execução ({duv_estado})."
                )));
            }
            let duv_modo: String = row.try_get("modo").unwrap_or_default();
            let duv_origem: String = row.try_get("origem").unwrap_or_default();
            if duv_modo != "fiscal-acao" || duv_origem != SLUG_ROTINA_FISCAL_SUBIDAS {
                return Err(Recusa::conflito(format!(
                    "Dúvida #{duv_id} não é uma ação executável do Fiscal de Subidas."
                )));
            }
            let dados_json: String = row.try_get("dados").unwrap_or_default();
            let acoes_duv = parse_acoes_duvida(&duv_modo, &dados_json).ok_or_else(|| {
                Recusa::conflito(format!(
                    "Dúvida #{duv_id} está com dados de ação inválidos."
                ))
            })?;
            let mut ids_ord = d.entregas.clone();
            ids_ord.sort_unstable();
            let bate = acoes_duv.iter().any(|ac| {
                if ac.acao != d.acao || ac.entregas.len() != ids_ord.len() {
                    return false;
                }
                let mut ac_ord = ac.entregas.clone();
                ac_ord.sort_unstable();
                ac_ord == ids_ord
            });
            if !bate {
                let ids_txt: Vec<String> = d.entregas.iter().map(i64::to_string).collect();
                return Err(Recusa::conflito(format!(
                    "A ação solicitada ({} em [{}]) não corresponde às opções registradas na dúvida #{duv_id}.",
                    d.acao.as_str(),
                    ids_txt.join(", ")
                )));
            }
            duv_respondida_em = Some(row.try_get("respondida_em").ok().flatten());
        }

        // Valida pré-condições antes de qualquer mutação
        let mut subida_release_exec = true;
        match d.acao {
            TipoAcaoFiscal::Voltar => {
                if let Some(inv) = ordenadas
                    .iter()
                    .find(|e| !matches!(e.estado.as_str(), "subindo" | "aprovada"))
                {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} está \"{}\" (só entregas em subindo ou aprovada podem voltar pra fila).",
                        inv.id, inv.estado
                    )));
                }
            }
            TipoAcaoFiscal::VoltarESubirLote => {
                if ordenadas.len() > MAX_NO_LOTE {
                    return Err(Recusa::entrada_invalida(format!(
                        "Subida combinada aceita de 1 a {MAX_NO_LOTE} entregas por lote."
                    )));
                }
                let produto = &ordenadas[0].produto;
                if ordenadas.iter().any(|e| &e.produto != produto) {
                    return Err(Recusa::entrada_invalida(
                        "Subida combinada é de um produto só: todas as entregas precisam ser do mesmo produto.",
                    ));
                }
                if let Some(m) = ordenadas.iter().find(|e| !e.migracao.is_empty()) {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} ({}) tem migration de banco: sobe pela conversa dona, fora da release.",
                        m.id, m.branch
                    )));
                }
                if let Some(dn) = ordenadas.iter().find(|e| e.sobe == "dona") {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} ({}) pede a conversa dona: sobe por ela, fora da release.",
                        dn.id, dn.branch
                    )));
                }
                if let Some(inv) = ordenadas.iter().find(|e| {
                    !matches!(
                        e.estado.as_str(),
                        "subindo" | "aprovada" | "pronta" | "falhou"
                    )
                }) {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} está \"{}\" e não pode entrar no lote.",
                        inv.id, inv.estado
                    )));
                }
                let ocup_rows = sqlx::query(
                    "SELECT id, branch FROM entregas \
                     WHERE produto = ? AND estado IN ('aprovada', 'subindo')",
                )
                .bind(produto)
                .fetch_all(db)
                .await
                .map_err(|e| Recusa::erro_interno(format!("erro ao checar ocupantes: {e}")))?;
                for r in ocup_rows {
                    let oid: i64 = r.try_get("id").unwrap_or(0);
                    if !ent_ids_set.contains(&oid) {
                        let obr: String = r.try_get("branch").unwrap_or_default();
                        return Err(Recusa::conflito(format!(
                            "Já tem outra subida de {produto} em andamento (#{oid}, {obr})."
                        )));
                    }
                }
            }
            TipoAcaoFiscal::Aprovar => {
                if let Some(inv) = ordenadas
                    .iter()
                    .find(|e| !matches!(e.estado.as_str(), "pronta" | "falhou"))
                {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} está \"{}\" (só entregas em pronta ou falhou podem ser aprovadas).",
                        inv.id, inv.estado
                    )));
                }
                let mut prods = HashSet::new();
                for e in &ordenadas {
                    if !prods.insert(e.produto.as_str()) {
                        return Err(Recusa::entrada_invalida(format!(
                            "Ação \"aprovar\": produto \"{}\" repetido (use no máximo uma entrega por produto; para juntar entregas release do mesmo produto em lote, use \"voltar_e_subir_lote\").",
                            e.produto
                        )));
                    }
                }
                subida_release_exec = self.subida_release_pessoa(&p.email).await?;
                for e in &ordenadas {
                    let ocup = sqlx::query(
                        "SELECT id, branch FROM entregas \
                         WHERE produto = ? AND estado IN ('aprovada', 'subindo') LIMIT 1",
                    )
                    .bind(&e.produto)
                    .fetch_optional(db)
                    .await
                    .map_err(|err| {
                        Recusa::erro_interno(format!("erro ao checar ocupante: {err}"))
                    })?;
                    if let Some(r) = ocup {
                        let oid: i64 = r.try_get("id").unwrap_or(0);
                        let obr: String = r.try_get("branch").unwrap_or_default();
                        return Err(Recusa::conflito(format!(
                            "Já tem uma subida de {} em andamento (#{oid}, {obr}).",
                            e.produto
                        )));
                    }
                    if via_de_entrega(subida_release_exec, &e.sobe, &e.migracao) == ViaSubida::Dona
                    {
                        let tem_sessao = self
                            .carregar_conv_por_id(e.conversa_id)
                            .await?
                            .filter(|c| c.email == p.email)
                            .and_then(|c| c.sessao)
                            .is_some_and(|s| !s.trim().is_empty());
                        if !tem_sessao {
                            return Err(Recusa::conflito(format!(
                                "A conversa da entrega #{} não está mais ao alcance. Dispense a entrega.",
                                e.id
                            )));
                        }
                    }
                }
            }
            TipoAcaoFiscal::Retirar | TipoAcaoFiscal::NoAr => {
                if let Some(inv) = ordenadas
                    .iter()
                    .find(|e| !ENTREGA_ABERTA.contains(&e.estado.as_str()))
                {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} já está encerrada ({}).",
                        inv.id, inv.estado
                    )));
                }
            }
        }

        let subindo_originais: Vec<&EntregaLinha> =
            ordenadas.iter().filter(|e| e.estado == "subindo").collect();
        let deve_parar = d.parar_conversa == Some(true)
            || (d.acao == TipoAcaoFiscal::VoltarESubirLote
                && d.parar_conversa != Some(false)
                && !subindo_originais.is_empty());

        let conversas_paradas = if deve_parar {
            self.parar_conversas_das_subindo(
                p,
                &subindo_originais,
                &format!("Ação 1-clique ({}) pela pessoa na tela.", d.acao.as_str()),
            )
            .await?
        } else {
            Vec::new()
        };

        let mut lote_id = None;
        let mut lotes_criados = Vec::new();
        let mut disparado = false;

        match d.acao {
            TipoAcaoFiscal::Voltar => {
                for e in &ordenadas {
                    let acao_m = if e.estado == "aprovada" {
                        AcaoMudarEntrega::Desfazer
                    } else {
                        AcaoMudarEntrega::Voltar
                    };
                    self.subida.mudar_entrega(p, e.id, acao_m, agora_ms).await?;
                }
            }
            TipoAcaoFiscal::VoltarESubirLote => {
                for e in &ordenadas {
                    if e.estado == "subindo" {
                        self.subida
                            .mudar_entrega(p, e.id, AcaoMudarEntrega::Voltar, agora_ms)
                            .await?;
                    } else if e.estado == "aprovada" {
                        self.subida
                            .mudar_entrega(p, e.id, AcaoMudarEntrega::Desfazer, agora_ms)
                            .await?;
                    }
                }
                let lid = self
                    .subida
                    .aprovar_lote(
                        p,
                        &EntradaAprovarLote {
                            entregas: d.entregas.clone(),
                            auto: false,
                        },
                        agora_ms,
                    )
                    .await?;
                lote_id = Some(lid);
                disparado = self.host.disparar_lote(p, lid).await?;
            }
            TipoAcaoFiscal::Aprovar => {
                for e in &ordenadas {
                    if via_de_entrega(subida_release_exec, &e.sobe, &e.migracao)
                        == ViaSubida::Release
                    {
                        let lid = self
                            .subida
                            .aprovar_lote(
                                p,
                                &EntradaAprovarLote {
                                    entregas: vec![e.id],
                                    auto: false,
                                },
                                agora_ms,
                            )
                            .await?;
                        let disp = self.host.disparar_lote(p, lid).await?;
                        lotes_criados.push(lid);
                        disparado = disparado || disp;
                    } else {
                        self.subida
                            .aprovar_entrega(p, e.id, false, agora_ms)
                            .await?;
                    }
                }
                if lotes_criados.len() == 1 {
                    lote_id = Some(lotes_criados[0]);
                }
            }
            TipoAcaoFiscal::Retirar => {
                for e in &ordenadas {
                    if e.estado == "subindo" {
                        self.subida
                            .mudar_entrega_acao_fiscal(p, e.id, AcaoMudarEntrega::Voltar, agora_ms)
                            .await?;
                    } else if e.estado == "aprovada" {
                        self.subida
                            .mudar_entrega_acao_fiscal(
                                p,
                                e.id,
                                AcaoMudarEntrega::Desfazer,
                                agora_ms,
                            )
                            .await?;
                    }
                    self.subida
                        .mudar_entrega_acao_fiscal(p, e.id, AcaoMudarEntrega::Dispensar, agora_ms)
                        .await?;
                }
            }
            TipoAcaoFiscal::NoAr => {
                for e in &ordenadas {
                    self.subida
                        .mudar_entrega_acao_fiscal(p, e.id, AcaoMudarEntrega::NoAr, agora_ms)
                        .await?;
                }
            }
        }

        limpar_estados_watchdog_subidas(db, &d.entregas).await?;
        self.invalidar_resumo(&p.email);

        let ids_fmt = d
            .entregas
            .iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ");
        let resumo = match d.acao {
            TipoAcaoFiscal::Voltar => {
                let cp = if conversas_paradas.is_empty() {
                    String::new()
                } else {
                    let s = conversas_paradas
                        .iter()
                        .map(|c| format!("#{c}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" Conversa(s) parada(s): {s}.")
                };
                format!("Entregas {ids_fmt} voltaram pra fila.{cp}")
            }
            TipoAcaoFiscal::VoltarESubirLote => format!(
                "Lote #{} aprovado ({ids_fmt}){}.",
                lote_id.unwrap_or(0),
                if disparado {
                    " e disparado na release"
                } else {
                    " (aguardando disparo)"
                }
            ),
            TipoAcaoFiscal::Aprovar => {
                if ordenadas.len() == 1 {
                    if let Some(lid) = lote_id {
                        format!(
                            "Entrega {ids_fmt} aprovada no lote #{lid}{}.",
                            if disparado {
                                " e disparada na release"
                            } else {
                                " (aguardando disparo)"
                            }
                        )
                    } else {
                        format!("Entrega {ids_fmt} aprovada pela conversa dona (aguardando envio).")
                    }
                } else if lotes_criados.is_empty() {
                    format!("Entregas {ids_fmt} aprovadas pela conversa dona.")
                } else {
                    let ls = lotes_criados
                        .iter()
                        .map(|l| format!("#{l}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("Entregas {ids_fmt} aprovadas (lotes: {ls}).")
                }
            }
            TipoAcaoFiscal::Retirar => format!("Entregas {ids_fmt} retiradas da fila."),
            TipoAcaoFiscal::NoAr => format!("Entregas {ids_fmt} marcadas como no ar."),
        };

        let mut duvida_fechada = false;
        if let Some(duv_id) = d.duvida_id
            && let Some(resp_em_ant) = duv_respondida_em
        {
            let resposta_txt = format!("Ação executada na tela: {} ({ids_fmt})", d.acao.as_str());
            let upd = sqlx::query(
                "UPDATE duvidas SET estado = 'entregue', resposta = ?, resposta_via = ?, \
                 resultado = ?, respondida_em = ?, entregue_em = ?, mandando_em = NULL \
                 WHERE id = ? AND email = ? AND estado = 'aberta'",
            )
            .bind(&resposta_txt)
            .bind(p.via_efetiva())
            .bind(&resumo)
            .bind(resp_em_ant.unwrap_or(agora_ms))
            .bind(agora_ms)
            .bind(duv_id)
            .bind(&p.email)
            .execute(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao fechar dúvida fiscal: {e}")))?;
            if upd.rows_affected() != 1 {
                return Err(Recusa::conflito(format!(
                    "Dúvida #{duv_id} já foi encerrada concorrentemente."
                )));
            }
            duvida_fechada = true;
        }
        if matches!(d.acao, TipoAcaoFiscal::Retirar | TipoAcaoFiscal::NoAr) {
            let resposta_txt = format!("Ação executada na tela: {} ({ids_fmt})", d.acao.as_str());
            let _ = fechar_duvidas_fiscais_obsoletas(
                db,
                &p.email,
                &d.entregas,
                &resposta_txt,
                p.via_efetiva(),
                &resumo,
                agora_ms,
            )
            .await;
        }

        let ids_csv: Vec<String> = d.entregas.iter().map(i64::to_string).collect();
        let det = match d.duvida_id {
            Some(did) => format!("{resumo} · dúvida #{did}"),
            None => resumo.clone(),
        };
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "fiscal-acao",
            &format!("{}:{}", d.acao.as_str(), ids_csv.join(",")),
            &det,
            agora_ms,
        )
        .await?;

        Ok(ResultadoExecutarAcao {
            ok: true,
            acao: d.acao,
            entregas: d.entregas.clone(),
            lote: lote_id,
            disparado,
            conversas_paradas,
            duvida_id: d.duvida_id,
            duvida_fechada,
            resumo,
        })
    }

    /// Executa higiene de fila sem deploy diretamente pela conversa do `@fiscal-subidas`.
    ///
    /// Fronteira de segurança:
    /// - Restrito à conversa do funcionário `@fiscal-subidas` do mesmo dono (`403` fora dela);
    /// - Permite exclusivamente `retirar`, `no_ar` e `voltar` — recusa `voltar_e_subir_lote` e
    ///   `aprovar` (`403`) porque aprovar/disparar deploy continua exigindo aprovação da pessoa;
    /// - Em entregas em `subindo`, para/confirma parada a conversa executora em modo fail-closed
    ///   (`503`) antes de mutar qualquer linha;
    /// - Fecha automaticamente dúvidas `fiscal-acao` abertas cujas entregas tenham sido todas
    ///   encerradas por esta higiene.
    pub async fn executar_higiene_fiscal(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        d: &EntradaExecutarHigieneFiscal,
        agora_ms: i64,
    ) -> Result<ResultadoExecutarAcao, Recusa> {
        let db = self.subida.db();
        let conv = self
            .carregar_conv_por_id(conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;
        if conv.email != p.email {
            return Err(Recusa::proibido("Essa conversa pertence a outra pessoa."));
        }
        let func_fiscal_id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ? LIMIT 1")
                .bind(SLUG_FISCAL_SUBIDAS)
                .fetch_optional(db)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("erro ao consultar @fiscal-subidas: {e}"))
                })?;
        if func_fiscal_id.is_none() || conv.funcionario_id != func_fiscal_id {
            return Err(Recusa::proibido(
                "A ação \"executar\" só pode ser chamada pela conversa do funcionário @fiscal-subidas.",
            ));
        }

        if matches!(
            d.tipo,
            TipoAcaoFiscal::VoltarESubirLote | TipoAcaoFiscal::Aprovar
        ) {
            return Err(Recusa::proibido(format!(
                "A ação \"{}\" dispara deploy e exige aprovação da pessoa via \"propor_acao\" (nunca autônoma).",
                d.tipo.as_str()
            )));
        }
        if d.entregas.is_empty() || d.entregas.len() > MAX_ENTREGAS_ACAO {
            return Err(Recusa::entrada_invalida(format!(
                "Informe entre 1 e {MAX_ENTREGAS_ACAO} entregas."
            )));
        }
        let mut vistos = HashSet::new();
        for &id in &d.entregas {
            if id <= 0 {
                return Err(Recusa::entrada_invalida("ID de entrega inválido."));
            }
            if !vistos.insert(id) {
                return Err(Recusa::entrada_invalida("A mesma entrega veio duas vezes."));
            }
        }

        let mut ordenadas = Vec::with_capacity(d.entregas.len());
        for &id in &d.entregas {
            ordenadas.push(self.subida.uma_entrega(&p.email, id).await?);
        }

        match d.tipo {
            TipoAcaoFiscal::Voltar => {
                if let Some(inv) = ordenadas
                    .iter()
                    .find(|e| !matches!(e.estado.as_str(), "subindo" | "aprovada"))
                {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} está \"{}\" (só entregas em subindo ou aprovada podem voltar pra fila).",
                        inv.id, inv.estado
                    )));
                }
            }
            TipoAcaoFiscal::Retirar | TipoAcaoFiscal::NoAr => {
                if let Some(inv) = ordenadas
                    .iter()
                    .find(|e| !ENTREGA_ABERTA.contains(&e.estado.as_str()))
                {
                    return Err(Recusa::conflito(format!(
                        "Entrega #{} já está encerrada ({}).",
                        inv.id, inv.estado
                    )));
                }
            }
            TipoAcaoFiscal::VoltarESubirLote | TipoAcaoFiscal::Aprovar => unreachable!(),
        }

        let subindo_originais: Vec<&EntregaLinha> =
            ordenadas.iter().filter(|e| e.estado == "subindo").collect();
        let deve_parar = !subindo_originais.is_empty()
            && (d.parar_conversa == Some(true)
                || (d.parar_conversa != Some(false)
                    && matches!(d.tipo, TipoAcaoFiscal::Voltar | TipoAcaoFiscal::Retirar)));

        let conversas_paradas = if deve_parar {
            self.parar_conversas_das_subindo(
                p,
                &subindo_originais,
                &format!(
                    "Higiene autônoma ({}) pelo @fiscal-subidas (#{conversa_id}).",
                    d.tipo.as_str()
                ),
            )
            .await?
        } else {
            Vec::new()
        };

        match d.tipo {
            TipoAcaoFiscal::Voltar => {
                for e in &ordenadas {
                    let acao_m = if e.estado == "aprovada" {
                        AcaoMudarEntrega::Desfazer
                    } else {
                        AcaoMudarEntrega::Voltar
                    };
                    self.subida
                        .mudar_entrega_higiene_fiscal(p, e.id, acao_m, agora_ms)
                        .await?;
                }
            }
            TipoAcaoFiscal::Retirar => {
                for e in &ordenadas {
                    if e.estado == "subindo" {
                        self.subida
                            .mudar_entrega_higiene_fiscal(
                                p,
                                e.id,
                                AcaoMudarEntrega::Voltar,
                                agora_ms,
                            )
                            .await?;
                    } else if e.estado == "aprovada" {
                        self.subida
                            .mudar_entrega_higiene_fiscal(
                                p,
                                e.id,
                                AcaoMudarEntrega::Desfazer,
                                agora_ms,
                            )
                            .await?;
                    }
                    self.subida
                        .mudar_entrega_higiene_fiscal(
                            p,
                            e.id,
                            AcaoMudarEntrega::Dispensar,
                            agora_ms,
                        )
                        .await?;
                }
            }
            TipoAcaoFiscal::NoAr => {
                for e in &ordenadas {
                    self.subida
                        .mudar_entrega_higiene_fiscal(p, e.id, AcaoMudarEntrega::NoAr, agora_ms)
                        .await?;
                }
            }
            TipoAcaoFiscal::VoltarESubirLote | TipoAcaoFiscal::Aprovar => unreachable!(),
        }

        limpar_estados_watchdog_subidas(db, &d.entregas).await?;
        self.invalidar_resumo(&p.email);

        let ids_fmt = d
            .entregas
            .iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ");
        let resumo = match d.tipo {
            TipoAcaoFiscal::Voltar => {
                let cp = if conversas_paradas.is_empty() {
                    String::new()
                } else {
                    let s = conversas_paradas
                        .iter()
                        .map(|c| format!("#{c}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" Conversa(s) parada(s): {s}.")
                };
                format!("Entregas {ids_fmt} voltaram pra fila.{cp}")
            }
            TipoAcaoFiscal::Retirar => format!("Entregas {ids_fmt} retiradas da fila."),
            TipoAcaoFiscal::NoAr => format!("Entregas {ids_fmt} marcadas como no ar."),
            TipoAcaoFiscal::VoltarESubirLote | TipoAcaoFiscal::Aprovar => unreachable!(),
        };

        // Fecha dúvidas `fiscal-acao` abertas cujas entregas tocadas já foram todas encerradas.
        let mut duvida_fechada = false;
        if matches!(d.tipo, TipoAcaoFiscal::Retirar | TipoAcaoFiscal::NoAr) {
            let resp_txt = format!(
                "Higiene executada pelo @fiscal-subidas: {} ({ids_fmt})",
                d.tipo.as_str()
            );
            let fechadas = fechar_duvidas_fiscais_obsoletas(
                db,
                &p.email,
                &d.entregas,
                &resp_txt,
                p.via_efetiva(),
                &resumo,
                agora_ms,
            )
            .await?;
            duvida_fechada = !fechadas.is_empty();
        }

        let ids_csv: Vec<String> = d.entregas.iter().map(i64::to_string).collect();
        let motivo_limpo = d
            .motivo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" · {}", corta_utf8(s, 240)))
            .unwrap_or_default();
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "fiscal-higiene",
            &format!("{}:{}", d.tipo.as_str(), ids_csv.join(",")),
            &format!("{resumo} · conversa #{conversa_id}{motivo_limpo}"),
            agora_ms,
        )
        .await?;

        Ok(ResultadoExecutarAcao {
            ok: true,
            acao: d.tipo,
            entregas: d.entregas.clone(),
            lote: None,
            disparado: false,
            conversas_paradas,
            duvida_id: None,
            duvida_fechada,
            resumo,
        })
    }

    /// Aciona manualmente o `@fiscal-subidas` criando um pedido na Caixa (exige `tela_com_login`).
    pub async fn acionar_fiscal(
        &self,
        p: &PessoaAgenda,
        produto: Option<&str>,
        area: Option<&str>,
        agora_ms: i64,
    ) -> Result<i64, Recusa> {
        if !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Acionamento manual do fiscal só é permitido pela tela autenticada.",
            ));
        }
        let existe: Option<i64> =
            sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ? LIMIT 1")
                .bind(SLUG_FISCAL_SUBIDAS)
                .fetch_optional(self.subida.db())
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("erro ao buscar @fiscal-subidas: {e}"))
                })?;
        if existe.is_none() {
            return Err(Recusa::nao_encontrado(
                "Funcionário @fiscal-subidas ainda não existe.",
            ));
        }
        let prod_validado = match produto.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pr) => Some(validar_produto(pr)?),
            None => None,
        };
        let alvo_txt = match prod_validado.as_deref() {
            Some(pr) => format!("do produto {pr}"),
            None => "de todos os produtos".to_owned(),
        };
        let texto = format!(
            "@{SLUG_FISCAL_SUBIDAS} fiscaliza agora as subidas {alvo_txt}: faz o diagnóstico, roda a prova em git (comando em `comandoGit`) e propõe lotes, retiradas ou destraves."
        );
        let item_id = self.host.criar_item_caixa(p, &texto, area).await?;
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "fiscal-acionar",
            &item_id.to_string(),
            prod_validado.as_deref().unwrap_or("todos"),
            agora_ms,
        )
        .await?;
        Ok(item_id)
    }

    /// Resumo leve para a faixa da aba Subir com cache RAM limitado (`RESUMO_TTL_MS`, `MAX_CACHE_RESUMO_RAM`).
    pub async fn resumo(
        &self,
        p: &PessoaAgenda,
        agora_ms: i64,
    ) -> Result<ResumoPainelFiscal, Recusa> {
        {
            let mut cache = self
                .cache_resumo
                .lock()
                .map_err(|_| Recusa::erro_interno("cache de resumo corrompido"))?;
            Self::podar_cache_resumo(&mut cache, agora_ms);
            if let Some(hit) = cache.get(&p.email)
                && agora_ms >= hit.em
                && agora_ms - hit.em < RESUMO_TTL_MS
            {
                return Ok(hit.valor.clone());
            }
        }

        let d = self
            .diagnosticar_subidas(Some(&p.email), None, agora_ms)
            .await?;
        let subindo_slice: Vec<SubindoParada> = d.subindo_paradas.iter().take(6).cloned().collect();
        let grupos_slice: Vec<GrupoJuntavel> = d
            .grupos_juntaveis
            .iter()
            .filter(|g| g.oportunidade)
            .take(6)
            .cloned()
            .collect();
        let duvidas_acoes: Vec<DuvidaFiscalAberta> = d
            .duvidas_abertas
            .iter()
            .filter(|q| q.modo == "fiscal-acao" && q.acoes.as_ref().is_some_and(|a| !a.is_empty()))
            .take(12)
            .cloned()
            .collect();

        let mut acoes_por_duvida = BTreeMap::new();
        for q in &duvidas_acoes {
            if let Some(ref acs) = q.acoes {
                acoes_por_duvida.insert(q.id.to_string(), acs.clone());
            }
        }

        let mut acoes_prontas = Vec::new();
        for s in &subindo_slice {
            for a in &s.acoes_prontas {
                acoes_prontas.push(AcaoProntaResumo {
                    rotulo: a.rotulo.clone(),
                    acao: a.acao,
                    entregas: a.entregas.clone(),
                    parar_conversa: a.parar_conversa,
                    origem: "subindo".to_owned(),
                    produto: s.produto.clone(),
                    entrega_id: Some(s.id),
                });
            }
        }
        for g in &grupos_slice {
            for a in &g.acoes_prontas {
                acoes_prontas.push(AcaoProntaResumo {
                    rotulo: a.rotulo.clone(),
                    acao: a.acao,
                    entregas: a.entregas.clone(),
                    parar_conversa: a.parar_conversa,
                    origem: "lote".to_owned(),
                    produto: g.produto.clone(),
                    entrega_id: None,
                });
            }
        }
        acoes_prontas.truncate(18);

        let valor = ResumoPainelFiscal {
            gerado_em: d.gerado_em,
            fiscal_conversa_id: d.fiscal_conversa_id,
            resumo: d.resumo,
            subindo_paradas: subindo_slice,
            aprovadas_travadas: d.aprovadas_travadas.into_iter().take(4).collect(),
            revisoes_paradas: d.revisoes_paradas.into_iter().take(4).collect(),
            falhas_sem_acao: d.falhas_sem_acao.into_iter().take(6).collect(),
            grupos_juntaveis: grupos_slice,
            sem_declarar: d.sem_declarar.into_iter().take(6).collect(),
            estatisticas_lotes_24h: d.estatisticas_lotes_24h,
            acoes_prontas,
            acoes_por_duvida,
            duvidas_acoes,
        };

        if let Ok(mut cache) = self.cache_resumo.lock() {
            Self::podar_cache_resumo(&mut cache, agora_ms);
            cache.insert(
                p.email.clone(),
                CacheResumoItem {
                    em: agora_ms,
                    valor: valor.clone(),
                },
            );
        }

        Ok(valor)
    }
}

/// Fecha automaticamente dúvidas `fiscal-acao` abertas cuja lista de entregas tocadas já foi
/// totalmente encerrada (fora de `ENTREGA_ABERTA`), seja por higiene do `@fiscal-subidas`,
/// retirada pela conversa dona ou subida concluída (`no_ar` / `retirada`).
pub(crate) async fn fechar_duvidas_fiscais_obsoletas(
    db: &SqlitePool,
    email: &str,
    entregas_encerradas: &[i64],
    resposta: &str,
    resposta_via: &str,
    resultado: &str,
    agora_ms: i64,
) -> Result<Vec<i64>, Recusa> {
    if entregas_encerradas.is_empty() {
        return Ok(Vec::new());
    }
    let abertas = sqlx::query(
        "SELECT id, dados FROM duvidas \
         WHERE email = ? AND estado = 'aberta' AND modo = 'fiscal-acao' AND origem = ?",
    )
    .bind(email)
    .bind(SLUG_ROTINA_FISCAL_SUBIDAS)
    .fetch_all(db)
    .await
    .map_err(|e| Recusa::erro_interno(format!("erro ao varrer dúvidas fiscais: {e}")))?;

    let tocadas: HashSet<i64> = entregas_encerradas.iter().copied().collect();
    let mut fechadas = Vec::new();
    for row in abertas {
        let did: i64 = row.try_get("id").unwrap_or(0);
        let dados_json: String = row.try_get("dados").unwrap_or_default();
        let Some(acoes) = parse_acoes_duvida("fiscal-acao", &dados_json) else {
            continue;
        };
        let mut ids_duv = HashSet::new();
        for ac in &acoes {
            for &eid in &ac.entregas {
                ids_duv.insert(eid);
            }
        }
        if ids_duv.is_empty() || !ids_duv.iter().any(|id| tocadas.contains(id)) {
            continue;
        }
        let mut todas_encerradas = true;
        for &eid in &ids_duv {
            let est: Option<String> = sqlx::query_scalar(
                "SELECT estado FROM entregas WHERE id = ? AND email = ? LIMIT 1",
            )
            .bind(eid)
            .bind(email)
            .fetch_optional(db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao conferir entrega #{eid}: {e}")))?;
            if let Some(estado) = est
                && ENTREGA_ABERTA.contains(&estado.as_str())
            {
                todas_encerradas = false;
                break;
            }
        }
        if todas_encerradas {
            let upd = sqlx::query(
                "UPDATE duvidas SET estado = 'entregue', resposta = ?, resposta_via = ?, \
                 resultado = ?, respondida_em = COALESCE(respondida_em, ?), entregue_em = ?, \
                 mandando_em = NULL \
                 WHERE id = ? AND email = ? AND estado = 'aberta'",
            )
            .bind(resposta)
            .bind(resposta_via)
            .bind(resultado)
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(did)
            .bind(email)
            .execute(db)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("erro ao fechar dúvida fiscal obsoleta: {e}"))
            })?;
            if upd.rows_affected() == 1 {
                fechadas.push(did);
            }
        }
    }
    Ok(fechadas)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes_cobrancas {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct HostContador {
        envios: AtomicUsize,
    }

    impl HostFiscalSubidas for HostContador {
        fn enviar_cobranca<'a>(&'a self, _req: PedidoCobrancaFiscal) -> FutSubir<'a, ()> {
            self.envios.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn api_disponivel(&self) -> bool {
            true
        }
    }

    async fn abrir_banco_memoria() -> (SqlitePool, SqlitePool) {
        let nucleo = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let eventos = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE conversas ( \
                id INTEGER PRIMARY KEY AUTOINCREMENT, \
                email TEXT NOT NULL, \
                agente TEXT NOT NULL DEFAULT 'claude', \
                sessao TEXT, \
                sessoes_antes TEXT NOT NULL DEFAULT '[]', \
                titulo TEXT NOT NULL DEFAULT '', \
                area TEXT NOT NULL DEFAULT '', \
                resumo TEXT NOT NULL DEFAULT '', \
                situacao TEXT NOT NULL DEFAULT 'trabalhando', \
                situacao_em INTEGER, \
                situacao_de TEXT NOT NULL DEFAULT 'app', \
                estado TEXT NOT NULL DEFAULT 'ativa', \
                ultima_atividade INTEGER, \
                parou_em INTEGER, \
                pessoa_em INTEGER, \
                espera TEXT NOT NULL DEFAULT '', \
                atualizado_em INTEGER NOT NULL DEFAULT 0, \
                criado_em INTEGER NOT NULL DEFAULT 0, \
                declarar_em INTEGER, \
                limite TEXT NOT NULL DEFAULT '', \
                rodando INTEGER NOT NULL DEFAULT 0, \
                inicio TEXT NOT NULL DEFAULT '', \
                cwd TEXT NOT NULL DEFAULT '', \
                funcionario_id INTEGER, \
                mae_id INTEGER \
            )",
        )
        .execute(&nucleo)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE entregas ( \
                id INTEGER PRIMARY KEY AUTOINCREMENT, \
                email TEXT NOT NULL, \
                conversa_id INTEGER NOT NULL, \
                estado TEXT NOT NULL DEFAULT 'pronta' \
            )",
        )
        .execute(&nucleo)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE empresa_config ( \
                chave TEXT PRIMARY KEY, \
                valor TEXT NOT NULL, \
                atualizado_em INTEGER NOT NULL \
            )",
        )
        .execute(&nucleo)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE trocas ( \
                id INTEGER PRIMARY KEY AUTOINCREMENT, \
                email TEXT NOT NULL, \
                origem_conversa_id INTEGER, \
                destino_conversa_id INTEGER, \
                estado TEXT NOT NULL DEFAULT 'aberta', \
                resposta TEXT NOT NULL DEFAULT '', \
                atualizado_em INTEGER NOT NULL \
            )",
        )
        .execute(&nucleo)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE registro ( \
                id INTEGER PRIMARY KEY AUTOINCREMENT, \
                email TEXT NOT NULL, \
                via TEXT NOT NULL, \
                acao TEXT NOT NULL, \
                alvo TEXT NOT NULL, \
                detalhe TEXT NOT NULL, \
                em INTEGER NOT NULL \
            )",
        )
        .execute(&eventos)
        .await
        .unwrap();
        (nucleo, eventos)
    }

    #[tokio::test]
    async fn quarta_cobranca_sem_avanco_marca_travada_e_para_de_cobrar() {
        let (nucleo, eventos) = abrir_banco_memoria().await;
        let t0: i64 = 1_760_000_000_000;
        const PASSO: i64 = COOLDOWN_COBRANCA_MS + 1_000;
        sqlx::query(
            "INSERT INTO conversas (id, email, agente, sessao, titulo, situacao, estado, \
             ultima_atividade, parou_em, atualizado_em, criado_em, mae_id) \
             VALUES (10, 'ana@ex.com', 'claude', 's-filha-1', 'Filha 1', 'parou', 'ativa', \
                     ?, ?, ?, ?, 1)",
        )
        .bind(t0 - 3_600_000)
        .bind(t0 - 3_600_000)
        .bind(t0 - 3_600_000)
        .bind(t0 - 7_200_000)
        .execute(&nucleo)
        .await
        .unwrap();

        let subida = Arc::new(ServicoSubida::novo(
            nucleo.clone(),
            eventos.clone(),
            Arc::new(crate::release::HostReleaseNulo),
        ));
        let host = Arc::new(HostContador {
            envios: AtomicUsize::new(0),
        });
        let fiscal = ServicoFiscalSubidas::novo(subida, host.clone());
        let pessoa = PessoaAgenda {
            email: "ana@ex.com".to_owned(),
            nome: "Ana".to_owned(),
            via: "chat".to_owned(),
            usuario: "ana".to_owned(),
            eh_ponte: false,
        };
        let entrada = EntradaCobrarFiscal {
            entrega: None,
            lote: None,
            conversa: Some(10),
            motivo: Some("sem_avanco".to_owned()),
            mensagem: "Pode informar o andamento desta tarefa?".to_owned(),
        };

        // 1ª, 2ª e 3ª cobranças passam e incrementam o contador sem marcar travada.
        for i in 1..=3u32 {
            let t = t0 + i64::from(i - 1) * PASSO;
            let res = fiscal.cobrar(&pessoa, &entrada, t).await.unwrap();
            assert!(res.ok, "cobrança {i} deve enviar");
            assert_eq!(res.cobrancas, Some(i));
            assert!(!res.travada);
            // A filha respondeu "ainda trabalhando": turno novo, atividade e situação mudam a
            // cada cobrança e NADA disso zera a contagem (achado 7).
            sqlx::query(
                "UPDATE conversas SET situacao = ?, parou_em = ?, ultima_atividade = ? WHERE id = 10",
            )
            .bind(if i % 2 == 0 { "parou" } else { "esperando" })
            .bind(t + 30_000)
            .bind(t + 30_000)
            .execute(&nucleo)
            .await
            .unwrap();
        }
        assert_eq!(host.envios.load(Ordering::SeqCst), 3);

        // 4ª cobrança sem retorno, plano nem pessoa: marca travada (cobrancas = 4).
        let t4 = t0 + 3 * PASSO;
        let res4 = fiscal.cobrar(&pessoa, &entrada, t4).await.unwrap();
        assert!(res4.ok);
        assert_eq!(res4.cobrancas, Some(4));
        assert!(res4.travada);
        assert_eq!(host.envios.load(Ordering::SeqCst), 4);

        let sit: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 10")
            .fetch_one(&nucleo)
            .await
            .unwrap();
        assert_eq!(sit, "travada");

        // 5ª cobrança (mesmo fora do cooldown) é bloqueada automaticamente sem novo envio.
        let t5 = t4 + PASSO;
        let res5 = fiscal.cobrar(&pessoa, &entrada, t5).await.unwrap();
        assert!(!res5.ok);
        assert!(!res5.cooldown);
        assert_eq!(res5.cobrancas, Some(4));
        assert!(res5.travada);
        assert_eq!(
            host.envios.load(Ordering::SeqCst),
            4,
            "não deve cobrar automaticamente após ficar travada"
        );

        // Turno novo, atividade nova e aviso sem resposta (troca `devolvida` de mão única, que
        // é como a própria cobrança da principal fica gravada) NÃO destravam.
        sqlx::query(
            "UPDATE conversas SET situacao = 'parou', parou_em = ?, ultima_atividade = ? WHERE id = 10",
        )
        .bind(t5 + 5_000)
        .bind(t5 + 5_000)
        .execute(&nucleo)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO trocas (email, origem_conversa_id, destino_conversa_id, estado, resposta, atualizado_em) \
             VALUES ('ana@ex.com', 1, 10, 'devolvida', '', ?)",
        )
        .bind(t5 + 6_000)
        .execute(&nucleo)
        .await
        .unwrap();
        // Retorno entregue a OUTRA conversa (não a principal) também não conta.
        sqlx::query(
            "INSERT INTO trocas (email, origem_conversa_id, destino_conversa_id, estado, resposta, atualizado_em) \
             VALUES ('ana@ex.com', 77, 10, 'devolvida', 'pronto', ?)",
        )
        .bind(t5 + 6_500)
        .execute(&nucleo)
        .await
        .unwrap();
        let t6 = t5 + PASSO;
        let res6 = fiscal.cobrar(&pessoa, &entrada, t6).await.unwrap();
        assert!(!res6.ok, "turno novo não zera a contagem");
        assert!(res6.travada);
        assert_eq!(res6.cobrancas, Some(4));
        assert_eq!(host.envios.load(Ordering::SeqCst), 4);
        assert!(
            cobrancas_vigentes(&nucleo, "ana@ex.com", 10)
                .await
                .unwrap()
                .is_some_and(|e| e.travada && e.cobrancas == 4)
        );

        // Sinal 1: retorno entregue à principal (troca da mãe para a filha, `devolvida` com
        // resposta, depois da última cobrança) zera.
        sqlx::query(
            "INSERT INTO trocas (email, origem_conversa_id, destino_conversa_id, estado, resposta, atualizado_em) \
             VALUES ('ana@ex.com', 1, 10, 'devolvida', 'Pronto: relatório anexado.', ?)",
        )
        .bind(t6 + 1_000)
        .execute(&nucleo)
        .await
        .unwrap();
        assert!(
            cobrancas_vigentes(&nucleo, "ana@ex.com", 10)
                .await
                .unwrap()
                .is_none(),
            "retorno entregue à principal zera a contagem"
        );
        let t7 = t6 + PASSO;
        let res7 = fiscal.cobrar(&pessoa, &entrada, t7).await.unwrap();
        assert!(res7.ok);
        assert_eq!(res7.cobrancas, Some(1));
        assert!(!res7.travada);
        assert_eq!(host.envios.load(Ordering::SeqCst), 5);

        // Sinal 2: mensagem da pessoa na conversa (`pessoa_em`) zera.
        let res8 = fiscal.cobrar(&pessoa, &entrada, t7 + PASSO).await.unwrap();
        assert_eq!(res8.cobrancas, Some(2));
        sqlx::query("UPDATE conversas SET pessoa_em = ? WHERE id = 10")
            .bind(t7 + PASSO + 2_000)
            .execute(&nucleo)
            .await
            .unwrap();
        let res9 = fiscal
            .cobrar(&pessoa, &entrada, t7 + 2 * PASSO)
            .await
            .unwrap();
        assert!(res9.ok);
        assert_eq!(
            res9.cobrancas,
            Some(1),
            "mensagem da pessoa zera a contagem"
        );
        assert_eq!(host.envios.load(Ordering::SeqCst), 7);
    }

    #[tokio::test]
    async fn avanco_do_plano_recomeca_a_contagem_e_plano_igual_soma() {
        let (nucleo, _eventos) = abrir_banco_memoria().await;
        sqlx::query(
            "INSERT INTO conversas (id, email, sessao, titulo, situacao, estado, mae_id) \
             VALUES (20, 'ana@ex.com', 's-filha-2', 'Filha 2', 'trabalhando', 'ativa', 1)",
        )
        .execute(&nucleo)
        .await
        .unwrap();
        let plano = |passo: u32, titulo: &str| PlanoCobranca {
            passo: Some(passo),
            titulo: Some(titulo.to_owned()),
        };
        let conta = |p: Option<PlanoCobranca>, t: i64| {
            let db = nucleo.clone();
            async move {
                registrar_cobranca_conversa(&db, "ana@ex.com", 20, p, t)
                    .await
                    .unwrap()
            }
        };
        // Mesmo ponto do plano a cada cobrança: soma.
        assert_eq!(
            conta(Some(plano(2, "Auditar rotas")), 1_000)
                .await
                .cobrancas,
            1
        );
        assert_eq!(
            conta(Some(plano(2, "Auditar rotas")), 2_000)
                .await
                .cobrancas,
            2
        );
        // Quem conta sem ler o plano conserva a referência e soma.
        let e3 = conta(None, 3_000).await;
        assert_eq!(e3.cobrancas, 3);
        assert_eq!(e3.plano_ref, Some(plano(2, "Auditar rotas")));
        assert!(!plano_avancou_desde_cobranca(
            &e3,
            &plano(2, "Auditar rotas")
        ));
        assert!(plano_avancou_desde_cobranca(
            &e3,
            &plano(3, "Auditar rotas")
        ));
        assert!(plano_avancou_desde_cobranca(
            &e3,
            &plano(2, "Corrigir rotas")
        ));
        // Sem referência gravada, o plano não zera (não dá para saber se andou).
        let sem_ref = EstadoCobrancasConversa {
            plano_ref: None,
            ..e3.clone()
        };
        assert!(!plano_avancou_desde_cobranca(&sem_ref, &plano(9, "Outro")));
        // O passo andou: a contagem recomeça em 1, com a referência nova.
        let e4 = conta(Some(plano(3, "Corrigir rotas")), 4_000).await;
        assert_eq!(e4.cobrancas, 1);
        assert!(!e4.travada);
        assert_eq!(e4.plano_ref, Some(plano(3, "Corrigir rotas")));
        // Quatro seguidas no mesmo ponto: travada, e `situacao` vai junto.
        for (i, t) in [(2u32, 5_000i64), (3, 6_000), (4, 7_000)] {
            let e = conta(Some(plano(3, "Corrigir rotas")), t).await;
            assert_eq!(e.cobrancas, i);
            assert_eq!(e.travada, i >= MAX_COBRANCAS_SEM_AVANCO);
        }
        let sit: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 20")
            .fetch_one(&nucleo)
            .await
            .unwrap();
        assert_eq!(sit, "travada");
        // Estado antigo (campos de referência de situação/atividade da versão anterior) ainda lê.
        sqlx::query("UPDATE empresa_config SET valor = ? WHERE chave = ?")
            .bind(
                r#"{"cobrancas":2,"situacao_ref":"parou","parou_em_ref":5,"ultima_atividade_ref":6,"travada":false,"ultima_cobranca_em":7000}"#,
            )
            .bind(chave_cobrancas_conversa(20))
            .execute(&nucleo)
            .await
            .unwrap();
        let antigo = ler_estado_cobrancas_conversa(&nucleo, 20)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(antigo.cobrancas, 2);
        assert_eq!(antigo.plano_ref, None);
    }
}
