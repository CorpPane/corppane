//! Domínio puro de execução do Caderno 6 (`C6-07`, `C6-08`, `C6-09`, `C6-11`):
//! - Chaves canônicas de disparo `chave_disparo` (`C6-07.1`);
//! - Políticas determinísticas de atraso (`misfire`), concorrência, backoff one-shot,
//!   limiar de falhas consecutivas periódicas e validação de `teto_min` (`C6-08`);
//! - Segurança de scripts (`argv` tipado, `shell` opt-in, validação de `env_nao_secreto`,
//!   hash canônico SHA-256 sobre a tupla exata de 11 campos e verificação HMAC-SHA256 em
//!   tempo constante com código `126` / `sem_aprovacao`, `C6-09`);
//! - Avaliador puro de `gate_cmd` (`C6-11`, payload limitado a `16 KiB` UTF-8, redigido
//!   e encapsulado como dado não confiável).

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use hmac::{Hmac, Mac};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::c6::redacao::{RedatorSegredos, truncar_utf8_bytes};
use crate::rotina_aprovacao::{ChaveAprovacao, hash_hex_valido};

type HmacSha256 = Hmac<Sha256>;

/// Tamanho mínimo e máximo em bytes de `chave_disparo` (`agenda_execucoes_hist` CHECK).
pub const MIN_CHAVE_DISPARO_BYTES: usize = 4;
pub const MAX_CHAVE_DISPARO_BYTES: usize = 160;

/// Tolerância padrão, mínima e máxima de `misfire` em segundos (`C6-08.1`).
pub const TOLERANCIA_MISFIRE_PADRAO_S: i64 = 300;
pub const TOLERANCIA_MISFIRE_MIN_S: i64 = 30;
pub const TOLERANCIA_MISFIRE_MAX_S: i64 = 86_400;
/// Janela máxima de recuperação de atraso em `executar_uma_vez` (`86_400 s` = 24 h).
pub const MAX_ATRASO_MISFIRE_S: i64 = 86_400;

/// Backoff determinístico para retentativas de `agendado` one-shot (`C6-08.3`).
pub const BACKOFF_ONESHOT_S: [u64; 3] = [30, 120, 600];
pub const MAX_RETENTATIVAS_ONESHOT: u32 = 3;

/// Recuo progressivo quando o freio de falhas seguidas pausa uma rotina (`suspensa_por = 'freio'`):
/// +1 h após a 5ª falha, +6 h se a 1ª retentativa falhar, +24 h a partir da 2ª retentativa (diária).
pub const RECUO_FREIO_ROTINA_S: [i64; 3] = [3_600, 6 * 3_600, 24 * 3_600];

/// Atraso de recuo (em segundos) para a próxima tentativa automática de uma rotina pausada pelo
/// freio (`falhas_seguidas >= max_falhas`): +1 h, +6 h, +24 h e depois uma vez por dia (24 h).
pub fn atraso_recuo_freio_s(falhas_seguidas: u32, max_falhas: u32) -> i64 {
    let excesso = falhas_seguidas.saturating_sub(max_falhas) as usize;
    RECUO_FREIO_ROTINA_S[excesso.min(RECUO_FREIO_ROTINA_S.len() - 1)]
}

/// Limites de timeout rígido `teto_min` (`C6-08.4`).
pub const TETO_MIN_PADRAO: u16 = 30;
pub const TETO_MIN_MINIMO: u16 = 1;
pub const TETO_MIN_MAXIMO: u16 = 240;
pub const TETO_APP_TIMER_MAXIMO: u16 = 60;
pub const TETO_GATE_CMD_PADRAO_MIN: u16 = 5;

/// Códigos de saída padronizados (`C6-08.4`, `C6-09.3`, `C6-11.2`).
pub const CODIGO_SAIDA_TIMEOUT: i32 = 124;
pub const CODIGO_SAIDA_SEM_APROVACAO: i32 = 126;
pub const CODIGO_VAZIA_PADRAO: i32 = 10;
/// Código de saída reservado para scripts vigia que rodaram sem erro técnico e encontraram um
/// problema para avisar o dono ("achei problema, avise"): grava a execução como `ok` com código
/// `20`, emite aviso a cada achado (em Por ti / sino) e nunca soma em `falhas_seguidas` nem aciona
/// o freio. Escolhido fora de `0`, `10`, `75–79`, `124`, `126`, POSIX (`128+`) e `<sysexits.h>` (`64–78`).
pub const CODIGO_SAIDA_ALERTA_VIGIA: i32 = 20;

/// R2 (freio da rotina). `codigo_saida` das execuções `cancelada` que o freio grava:
/// - pulada porque a execução anterior ainda roda (não conta em nada);
pub const CODIGO_SAIDA_PULADA_ANTERIOR: i32 = 75;
/// - barrada pelo teto de execuções do agente em 24 h: a conclusão desliga o item na mesma
///   transação, e a linha é marco do teto (só conta o que despachou depois dela);
pub const CODIGO_SAIDA_FREIO_TETO: i32 = 76;
/// - religada pela tela depois de desligada: só marco do teto, nunca uma execução de verdade.
pub const CODIGO_SAIDA_RELIGADA: i32 = 77;
/// - o despacho foi `ok`, mas o turno do agente que ele abriu terminou em erro (recusa ou
///   motivo desconhecido): a execução fica `ok` (conta no teto) com este código, e a falha
///   entra uma vez só em `falhas_seguidas`.
pub const CODIGO_SAIDA_TURNO_FALHOU: i32 = 78;
/// - o despacho criou item na fila, mas a entrega do item terminou em `erro` antes de abrir turno
///   (ex.: sem conta disponível para o agente ou prazo de 15 min vencido): a execução passa a
///   `falhou` com este código e entra uma vez só em `falhas_seguidas` (disjuntor).
pub const CODIGO_SAIDA_ITEM_ERRO: i32 = 79;

/// Limites defensivos para especificação de scripts (`C6-09`).
pub const MAX_EXECUTAVEL_BYTES: usize = 4_096;
pub const MAX_ARGS_QTD: usize = 256;
pub const MAX_ARG_BYTES: usize = 32_768;
pub const MAX_COMANDO_SHELL_BYTES: usize = 65_536;
pub const MAX_CWD_REL_BYTES: usize = 1_024;
pub const MAX_ENV_CHAVE_BYTES: usize = 64;
pub const MAX_ENV_VALOR_BYTES: usize = 8_192;
pub const MAX_ENV_ENTRADAS: usize = 64;
pub const MAX_ENV_TOTAL_BYTES: usize = 65_536;

/// Teto do payload sanitizado de `gate_cmd` em bytes UTF-8 válidos (`16 KiB`, `C6-11.2`).
pub const TETO_PAYLOAD_GATE_CMD_BYTES: usize = 16 * 1024;

/// Envelope explícito que marca o stdout de `gate_cmd` como dado não confiável (`C6-11.2`).
pub const MARCADOR_INICIO_GATE_NAO_CONFIAVEL: &str = "<dado_nao_confiavel origem=\"gate_cmd\">\n";
pub const MARCADOR_FIM_GATE_NAO_CONFIAVEL: &str = "\n</dado_nao_confiavel>";

const VERSAO_HASH_EXEC_C6: &str = "c6-script-exec-v1";

/// Variáveis de ambiente explicitamente proibidas em `env_nao_secreto` (`C6-09.4`, BAIXO #6).
pub const ENV_NAO_SECRETO_PROIBIDAS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "IFS",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "RUSTFLAGS",
    "GCONV_PATH",
    "SHELLOPTS",
    "PS4",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "GIT_SSH_COMMAND",
];

/// Prefixos de variáveis de ambiente proibidos em `env_nao_secreto` (`C6-09.4`, BAIXO #6).
pub const ENV_NAO_SECRETO_PREFIXOS_PROIBIDOS: &[&str] = &["LD_", "DYLD_", "NUCLEO_"];

/// Origem lógica de disparo (`agenda_execucoes_hist.origem_disparo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemDisparoC6 {
    Cron,
    Manual,
    Evento,
    Webhook,
    Misfire,
    RetomadaLimite,
    RetomadaNo,
    AppTimer,
}

impl OrigemDisparoC6 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cron => "cron",
            Self::Manual => "manual",
            Self::Evento => "evento",
            Self::Webhook => "webhook",
            Self::Misfire => "misfire",
            Self::RetomadaLimite => "retomada_limite",
            Self::RetomadaNo => "retomada_no",
            Self::AppTimer => "app_timer",
        }
    }
}

/// Estado de execução (`agenda_execucoes_hist.estado`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoExecucaoC6 {
    Rodando,
    Ok,
    Vazia,
    Falhou,
    Timeout,
    Cancelada,
    PuladaAtraso,
    Interrompida,
    SemAprovacao,
}

impl EstadoExecucaoC6 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rodando => "rodando",
            Self::Ok => "ok",
            Self::Vazia => "vazia",
            Self::Falhou => "falhou",
            Self::Timeout => "timeout",
            Self::Cancelada => "cancelada",
            Self::PuladaAtraso => "pulada_atraso",
            Self::Interrompida => "interrompida",
            Self::SemAprovacao => "sem_aprovacao",
        }
    }
}

/// Erro de validação determinística de domínio (`C6-07`, `C6-08`, `C6-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroExecucaoC6 {
    pub codigo: String,
    pub mensagem: String,
}

impl ErroExecucaoC6 {
    pub fn novo(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
        }
    }
}

impl fmt::Display for ErroExecucaoC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.codigo, self.mensagem)
    }
}

impl Error for ErroExecucaoC6 {}

impl From<ErroExecucaoC6> for Recusa {
    fn from(erro: ErroExecucaoC6) -> Self {
        Recusa::entrada_invalida(erro.mensagem)
    }
}

// =============================================================================
// C6-07.1 — Chaves canônicas `chave_disparo`
// =============================================================================

/// Chave canônica e validada de idempotência de disparo (`UNIQUE(item_id, chave_disparo)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChaveDisparo(String);

impl ChaveDisparo {
    /// `cron:<slot_utc_epoch_min>` (também usado para misfire coalescido no slot mais recente).
    pub fn cron(slot_utc_epoch_min: i64) -> Result<Self, ErroExecucaoC6> {
        if slot_utc_epoch_min < 0 {
            return Err(ErroExecucaoC6::novo(
                "chave_disparo.slot_invalido",
                "slot_utc_epoch_min não pode ser negativo.",
            ));
        }
        Self::finalizar(format!("cron:{slot_utc_epoch_min}"))
    }

    /// Converte timestamp em segundos UTC para `cron:<slot_utc_epoch_min>`.
    pub fn cron_de_epoch_s(epoch_s: i64) -> Result<Self, ErroExecucaoC6> {
        if epoch_s < 0 {
            return Err(ErroExecucaoC6::novo(
                "chave_disparo.slot_invalido",
                "timestamp UTC do slot não pode ser negativo.",
            ));
        }
        Self::cron(epoch_s.div_euclid(60))
    }

    /// `oneshot:<agendado_id>:<quando_epoch_s>`
    pub fn oneshot(agendado_id: &str, quando_epoch_s: i64) -> Result<Self, ErroExecucaoC6> {
        validar_segmento_chave("agendado_id", agendado_id, true)?;
        if quando_epoch_s < 0 {
            return Err(ErroExecucaoC6::novo(
                "chave_disparo.quando_invalido",
                "quando_epoch_s não pode ser negativo.",
            ));
        }
        Self::finalizar(format!("oneshot:{agendado_id}:{quando_epoch_s}"))
    }

    /// `manual:<idempotency_key>`
    pub fn manual(idempotency_key: &str) -> Result<Self, ErroExecucaoC6> {
        validar_segmento_chave("idempotency_key", idempotency_key, false)?;
        Self::finalizar(format!("manual:{idempotency_key}"))
    }

    /// `evento:<fonte_ou_seq>:<chave_entrega>`
    pub fn evento(fonte_ou_seq: &str, chave_entrega: &str) -> Result<Self, ErroExecucaoC6> {
        validar_segmento_chave("fonte_ou_seq", fonte_ou_seq, true)?;
        validar_segmento_chave("chave_entrega", chave_entrega, false)?;
        Self::finalizar(format!("evento:{fonte_ou_seq}:{chave_entrega}"))
    }

    /// `webhook:<rotina_ou_fonte>:<chave_entrega>`
    pub fn webhook(rotina_ou_fonte: &str, chave_entrega: &str) -> Result<Self, ErroExecucaoC6> {
        validar_segmento_chave("rotina_ou_fonte", rotina_ou_fonte, true)?;
        validar_segmento_chave("chave_entrega", chave_entrega, false)?;
        Self::finalizar(format!("webhook:{rotina_ou_fonte}:{chave_entrega}"))
    }

    /// `retomada:<espera_id>:<tentativa>`
    pub fn retomada(espera_id: &str, tentativa: u32) -> Result<Self, ErroExecucaoC6> {
        validar_segmento_chave("espera_id", espera_id, true)?;
        if tentativa == 0 {
            return Err(ErroExecucaoC6::novo(
                "chave_disparo.tentativa_invalida",
                "tentativa de retomada deve ser >= 1.",
            ));
        }
        Self::finalizar(format!("retomada:{espera_id}:{tentativa}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    fn finalizar(bruta: String) -> Result<Self, ErroExecucaoC6> {
        let len = bruta.len();
        if !(MIN_CHAVE_DISPARO_BYTES..=MAX_CHAVE_DISPARO_BYTES).contains(&len) {
            return Err(ErroExecucaoC6::novo(
                "chave_disparo.tamanho_invalido",
                format!(
                    "chave_disparo deve ter entre {MIN_CHAVE_DISPARO_BYTES} e {MAX_CHAVE_DISPARO_BYTES} bytes."
                ),
            ));
        }
        Ok(Self(bruta))
    }
}

impl fmt::Display for ChaveDisparo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn contem_controle_qualquer(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u)
    })
}

fn validar_segmento_chave(
    campo: &str,
    valor: &str,
    proibir_dois_pontos: bool,
) -> Result<(), ErroExecucaoC6> {
    if valor.is_empty() {
        return Err(ErroExecucaoC6::novo(
            "chave_disparo.segmento_vazio",
            format!("Campo '{campo}' da chave_disparo não pode ser vazio."),
        ));
    }
    if contem_controle_qualquer(valor) || valor.chars().any(char::is_whitespace) {
        return Err(ErroExecucaoC6::novo(
            "chave_disparo.caractere_invalido",
            format!(
                "Campo '{campo}' da chave_disparo não aceita controles, NUL nem espaços em branco."
            ),
        ));
    }
    if proibir_dois_pontos && valor.contains(':') {
        return Err(ErroExecucaoC6::novo(
            "chave_disparo.delimitador_invalido",
            format!("Campo '{campo}' da chave_disparo não pode conter ':'."),
        ));
    }
    Ok(())
}

// =============================================================================
// C6-08 — Políticas determinísticas (misfire, concorrência, backoff, limiar, teto)
// =============================================================================

/// Política de tratamento de atraso (`misfire`) por item (`C6-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaMisfire {
    #[default]
    Pular,
    ExecutarUmaVez,
    FalharEAvisar,
}

impl PoliticaMisfire {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pular => "pular",
            Self::ExecutarUmaVez => "executar_uma_vez",
            Self::FalharEAvisar => "falhar_e_avisar",
        }
    }

    /// Política padrão conforme periodicidade/tipo (`C6-08.1`):
    /// - `< 60 min` → `pular`
    /// - `>= 60 min`, one-shot ou `app_timer` com `recuperar_perdida = true` → `executar_uma_vez`.
    pub const fn padrao_para(
        periodicidade_min: Option<u32>,
        eh_oneshot: bool,
        app_timer_recuperar_perdida: bool,
    ) -> Self {
        if eh_oneshot || app_timer_recuperar_perdida {
            return Self::ExecutarUmaVez;
        }
        match periodicidade_min {
            Some(min) if min >= 60 => Self::ExecutarUmaVez,
            _ => Self::Pular,
        }
    }
}

/// Parâmetros de entrada do avaliador puro [`avaliar_misfire`].
#[derive(Debug, Clone)]
pub struct EntradaMisfire<'a> {
    pub politica: PoliticaMisfire,
    pub agora_s: i64,
    /// Timestamps UTC (em segundos) dos slots vencidos (ou do próximo slot previsto).
    pub slots_vencidos_s: &'a [i64],
    /// Tolerância em segundos (`30..=86_400`; `None` aplica padrão `300 s`).
    pub tolerancia_misfire_s: Option<i64>,
    /// Janela máxima para recuperação em `executar_uma_vez` (`None` aplica `86_400 s`).
    pub max_atraso_s: Option<i64>,
}

/// Decisão determinística de [`avaliar_misfire`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoMisfire {
    /// Nenhum slot está vencido em relação a `agora_s`.
    AindaNaoVencido,
    /// Disparo normal dentro da tolerância (`origem_disparo = "cron"`).
    DispararNormal {
        chave_disparo: ChaveDisparo,
        origem_disparo: OrigemDisparoC6,
        slot_s: i64,
        juntados: u32,
    },
    /// Coalescência de `1..=N` slots perdidos em exatamente 1 disparo (`C6-08.1`).
    ExecutarCoalescido {
        chave_disparo: ChaveDisparo,
        origem_disparo: OrigemDisparoC6,
        slot_s: i64,
        juntados: u32,
        atraso_s: i64,
    },
    /// Política `pular` ou atraso além de `max_atraso_s` (`estado = "pulada_atraso"`).
    PuladaAtraso {
        estado: EstadoExecucaoC6,
        juntados: u32,
        atraso_s: i64,
    },
    /// Política `falhar_e_avisar` (`estado = "falhou"`, notifica o dono via `C6-16`).
    FalharEAvisar {
        estado: EstadoExecucaoC6,
        juntados: u32,
        atraso_s: i64,
        avisar_dono: bool,
    },
}

/// Avalia slots vencidos segundo a política `politica_misfire` (`C6-08.1`).
pub fn avaliar_misfire(entrada: &EntradaMisfire<'_>) -> Result<DecisaoMisfire, ErroExecucaoC6> {
    if entrada.agora_s < 0 {
        return Err(ErroExecucaoC6::novo(
            "misfire.agora_invalido",
            "agora_s não pode ser negativo.",
        ));
    }
    let tolerancia_s = entrada
        .tolerancia_misfire_s
        .unwrap_or(TOLERANCIA_MISFIRE_PADRAO_S);
    if !(TOLERANCIA_MISFIRE_MIN_S..=TOLERANCIA_MISFIRE_MAX_S).contains(&tolerancia_s) {
        return Err(ErroExecucaoC6::novo(
            "misfire.tolerancia_invalida",
            format!(
                "tolerancia_misfire_s deve estar entre {TOLERANCIA_MISFIRE_MIN_S} e {TOLERANCIA_MISFIRE_MAX_S}."
            ),
        ));
    }
    let max_atraso_s = entrada.max_atraso_s.unwrap_or(MAX_ATRASO_MISFIRE_S);
    if max_atraso_s <= 0 {
        return Err(ErroExecucaoC6::novo(
            "misfire.max_atraso_invalido",
            "max_atraso_s deve ser positivo.",
        ));
    }

    let mut vencidos: Vec<i64> = Vec::new();
    for &slot in entrada.slots_vencidos_s {
        if slot < 0 {
            return Err(ErroExecucaoC6::novo(
                "misfire.slot_invalido",
                "Timestamp de slot não pode ser negativo.",
            ));
        }
        if slot <= entrada.agora_s {
            vencidos.push(slot);
        }
    }
    if vencidos.is_empty() {
        return Ok(DecisaoMisfire::AindaNaoVencido);
    }

    vencidos.sort_unstable();
    vencidos.dedup();

    let primeiro_slot_s = vencidos[0];
    let slot_mais_recente_s = vencidos[vencidos.len() - 1];
    let juntados = u32::try_from(vencidos.len()).unwrap_or(u32::MAX);
    let atraso_primeiro_s = entrada.agora_s.saturating_sub(primeiro_slot_s);
    let atraso_recente_s = entrada.agora_s.saturating_sub(slot_mais_recente_s);

    // Dentro da tolerância de atraso: dispara normalmente o slot mais recente sem misfire.
    if atraso_primeiro_s <= tolerancia_s {
        let chave_disparo = ChaveDisparo::cron_de_epoch_s(slot_mais_recente_s)?;
        return Ok(DecisaoMisfire::DispararNormal {
            chave_disparo,
            origem_disparo: OrigemDisparoC6::Cron,
            slot_s: slot_mais_recente_s,
            juntados,
        });
    }

    match entrada.politica {
        PoliticaMisfire::Pular => Ok(DecisaoMisfire::PuladaAtraso {
            estado: EstadoExecucaoC6::PuladaAtraso,
            juntados,
            atraso_s: atraso_primeiro_s,
        }),
        PoliticaMisfire::ExecutarUmaVez => {
            if atraso_recente_s > max_atraso_s {
                return Ok(DecisaoMisfire::PuladaAtraso {
                    estado: EstadoExecucaoC6::PuladaAtraso,
                    juntados,
                    atraso_s: atraso_recente_s,
                });
            }
            let chave_disparo = ChaveDisparo::cron_de_epoch_s(slot_mais_recente_s)?;
            Ok(DecisaoMisfire::ExecutarCoalescido {
                chave_disparo,
                origem_disparo: OrigemDisparoC6::Misfire,
                slot_s: slot_mais_recente_s,
                juntados,
                atraso_s: atraso_primeiro_s,
            })
        }
        PoliticaMisfire::FalharEAvisar => Ok(DecisaoMisfire::FalharEAvisar {
            estado: EstadoExecucaoC6::Falhou,
            juntados,
            atraso_s: atraso_primeiro_s,
            avisar_dono: true,
        }),
    }
}

/// Política de sobreposição quando o item já possui lease ativo (`C6-08.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaConcorrencia {
    #[default]
    PularSeRodando,
    EnfileirarUm,
    CancelarAnterior,
}

impl PoliticaConcorrencia {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PularSeRodando => "pular_se_rodando",
            Self::EnfileirarUm => "enfileirar_um",
            Self::CancelarAnterior => "cancelar_anterior",
        }
    }
}

/// Decisão determinística sobre sobreposição de execuções (`C6-08.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoConcorrencia {
    /// Lease livre ou vencido: pode tentar aquisição atômica `A6` imediatamente.
    AdquirirAgora,
    /// `pular_se_rodando`: descarta o novo slot sem enfileirar nem lançar cópia paralela.
    PularSlot,
    /// `enfileirar_um`: persiste no máximo 1 execução pendente coalescida em `agenda_leases`.
    EnfileirarUm {
        disparo_enfileirado_em: i64,
        disparo_enfileirado_chave: ChaveDisparo,
        substituiu_anterior: bool,
    },
    /// `cancelar_anterior`: encerra o processo atual (`C6-10`) e aguarda término antes de adquirir novo lease.
    CancelarAnterior { aguardar_confirmacao_termino: bool },
}

/// Indica se o lease atual permanece ativo e vigente no instante `agora_s` (`C6-07.1`).
pub const fn lease_esta_ativo(
    estado_ativo: bool,
    lease_expira_em: Option<i64>,
    agora_s: i64,
) -> bool {
    if !estado_ativo {
        return false;
    }
    match lease_expira_em {
        Some(exp) => exp > agora_s,
        None => false,
    }
}

/// Decisor puro para política de concorrência quando chega um novo disparo (`C6-08.2`).
pub fn decidir_concorrencia(
    politica: PoliticaConcorrencia,
    lease_ativo: bool,
    ja_tem_enfileirado: bool,
    novo_disparo_em_s: i64,
    nova_chave: &ChaveDisparo,
) -> DecisaoConcorrencia {
    if !lease_ativo {
        return DecisaoConcorrencia::AdquirirAgora;
    }
    match politica {
        PoliticaConcorrencia::PularSeRodando => DecisaoConcorrencia::PularSlot,
        PoliticaConcorrencia::EnfileirarUm => DecisaoConcorrencia::EnfileirarUm {
            disparo_enfileirado_em: novo_disparo_em_s,
            disparo_enfileirado_chave: nova_chave.clone(),
            substituiu_anterior: ja_tem_enfileirado,
        },
        PoliticaConcorrencia::CancelarAnterior => DecisaoConcorrencia::CancelarAnterior {
            aguardar_confirmacao_termino: true,
        },
    }
}

/// Backoff exponencial determinístico para retentativas de `agendado` one-shot (`C6-08.3`).
///
/// `tentativa` é 1-based (1ª retentativa → `Some(30)`, 2ª → `Some(120)`, 3ª → `Some(600)`,
/// `0` ou `>= 4` → `None`).
pub const fn backoff_oneshot_s(tentativa: u32) -> Option<u64> {
    match tentativa {
        1 => Some(BACKOFF_ONESHOT_S[0]),
        2 => Some(BACKOFF_ONESHOT_S[1]),
        3 => Some(BACKOFF_ONESHOT_S[2]),
        _ => None,
    }
}

/// Limiar de falhas consecutivas para alarme em rotinas/scripts periódicos (`C6-08.3`):
/// - `>= 1440 min` (diário/semanal) → `1`
/// - `>= 60 min` (horário) → `2`
/// - `15..60 min` → `2`
/// - `< 15 min` → `3`
pub const fn limiar_falhas_consecutivas(periodicidade_min: u32) -> u32 {
    if periodicidade_min >= 1_440 {
        1
    } else if periodicidade_min < 15 {
        3
    } else {
        2
    }
}

/// Indica se a contagem de falhas consecutivas atingiu o limiar de alarme da frequência.
pub const fn atingiu_limiar_falhas_consecutivas(
    falhas_seguidas: u32,
    periodicidade_min: u32,
) -> bool {
    falhas_seguidas >= limiar_falhas_consecutivas(periodicidade_min)
}

/// Valida timeout rígido `teto_min` (`1..=240` padrão `30`; `app_timer`: `1..=60` padrão `30`).
pub fn validar_teto_min(teto_min: Option<u16>, eh_app_timer: bool) -> Result<u16, ErroExecucaoC6> {
    let valor = teto_min.unwrap_or(TETO_MIN_PADRAO);
    let maximo = if eh_app_timer {
        TETO_APP_TIMER_MAXIMO
    } else {
        TETO_MIN_MAXIMO
    };
    if !(TETO_MIN_MINIMO..=maximo).contains(&valor) {
        return Err(ErroExecucaoC6::novo(
            "teto_min.fora_da_faixa",
            format!("teto_min deve estar entre {TETO_MIN_MINIMO} e {maximo} minutos."),
        ));
    }
    Ok(valor)
}

// =============================================================================
// C6-09 — Segurança de scripts, env_nao_secreto, hash canônico e selo HMAC
// =============================================================================

/// Modo de execução de script (`argv` padrão sem shell implícito; `shell` opt-in, `C6-09.1/.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoExecScript {
    #[default]
    Argv,
    Shell,
}

impl ModoExecScript {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Argv => "argv",
            Self::Shell => "shell",
        }
    }
}

/// Estado de aprovação Nível 3 de `agenda_scripts` (`C6-09.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAprovacaoScript {
    #[default]
    PendenteN3,
    Aprovado,
    Revogado,
}

impl EstadoAprovacaoScript {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendenteN3 => "pendente_n3",
            Self::Aprovado => "aprovado",
            Self::Revogado => "revogado",
        }
    }
}

/// Valida o campo `executavel` no modo `argv` (`C6-09.1`, BAIXO #7):
/// aceita exclusivamente caminho absoluto (`/…`) ou nome simples de binário no `PATH`
/// (recusando caminhos relativos como `./coletor`, `bin/coletor`, `a/b`, `.`, `..`, `\`,
/// `//`, barra final, NUL/controles e metacaracteres de shell).
pub fn validar_executavel_argv(executavel: &str) -> Result<(), ErroExecucaoC6> {
    if executavel.is_empty() {
        return Err(ErroExecucaoC6::novo(
            "script.executavel_vazio",
            "executavel é obrigatório no modo argv.",
        ));
    }
    if executavel.len() > MAX_EXECUTAVEL_BYTES {
        return Err(ErroExecucaoC6::novo(
            "script.executavel_muito_longo",
            format!("executavel excede {MAX_EXECUTAVEL_BYTES} bytes."),
        ));
    }
    if executavel == "." || executavel.contains("..") {
        return Err(ErroExecucaoC6::novo(
            "script.executavel_travessia",
            "executavel não pode ser '.' nem conter '..'.",
        ));
    }
    if executavel.contains('\\') {
        return Err(ErroExecucaoC6::novo(
            "script.executavel_contrabarra",
            "executavel não pode conter '\\'.",
        ));
    }
    if executavel.contains('/') {
        if !executavel.starts_with('/') {
            return Err(ErroExecucaoC6::novo(
                "script.executavel_relativo",
                "executavel com '/' deve ser caminho absoluto começando por '/'.",
            ));
        }
        if executavel.ends_with('/') || executavel.contains("//") {
            return Err(ErroExecucaoC6::novo(
                "script.executavel_caminho_invalido",
                "executavel absoluto não pode terminar em '/' nem conter '//'.",
            ));
        }
        if executavel
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(ErroExecucaoC6::novo(
                "script.executavel_travessia",
                "executavel absoluto contém segmento inválido ('.', '..' ou vazio).",
            ));
        }
    }
    for c in executavel.chars() {
        let u = c as u32;
        if u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u) {
            return Err(ErroExecucaoC6::novo(
                "script.executavel_controle",
                "executavel não pode conter NUL ou caracteres de controle.",
            ));
        }
        if matches!(c, ';' | '&' | '|' | '`' | '$' | '(' | ')' | '<' | '>' | ' ') {
            return Err(ErroExecucaoC6::novo(
                "script.executavel_metacaractere",
                "executavel contém metacaractere de shell ou espaço proibido.",
            ));
        }
    }
    Ok(())
}

/// Valida os argumentos literais passados ao `execve` no modo `argv` (`C6-09.1`).
/// Metacaracteres de shell são permitidos como texto literal (não passam por shell);
/// somente NUL (`\0`) e limites defensivos de tamanho/quantidade são recusados.
pub fn validar_args_argv(args: &[String]) -> Result<(), ErroExecucaoC6> {
    if args.len() > MAX_ARGS_QTD {
        return Err(ErroExecucaoC6::novo(
            "script.args_excedido",
            format!("args excede o limite de {MAX_ARGS_QTD} argumentos."),
        ));
    }
    for (idx, arg) in args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(ErroExecucaoC6::novo(
                "script.arg_com_nul",
                format!("Argumento #{idx} contém byte NUL proibido."),
            ));
        }
        if arg.len() > MAX_ARG_BYTES {
            return Err(ErroExecucaoC6::novo(
                "script.arg_muito_longo",
                format!("Argumento #{idx} excede {MAX_ARG_BYTES} bytes."),
            ));
        }
    }
    Ok(())
}

/// Valida `cwd_rel` relativo à raiz da área (`agenda_scripts` CHECK + `C6-09.5`).
pub fn validar_cwd_rel(cwd_rel: &str) -> Result<(), ErroExecucaoC6> {
    if cwd_rel.is_empty() {
        return Ok(());
    }
    if cwd_rel.len() > MAX_CWD_REL_BYTES {
        return Err(ErroExecucaoC6::novo(
            "script.cwd_muito_longo",
            format!("cwd_rel excede {MAX_CWD_REL_BYTES} bytes."),
        ));
    }
    if cwd_rel.starts_with('/') || cwd_rel.contains("..") || cwd_rel.contains('\\') {
        return Err(ErroExecucaoC6::novo(
            "script.cwd_invalido",
            "cwd_rel deve ser relativo à área, sem '/', '..' nem '\\'.",
        ));
    }
    if contem_controle_qualquer(cwd_rel) {
        return Err(ErroExecucaoC6::novo(
            "script.cwd_controle",
            "cwd_rel não pode conter caracteres de controle ou NUL.",
        ));
    }
    Ok(())
}

/// Valida uma especificação executável (`modo_exec`, `executavel`, `args`, `comando_shell`, `cwd_rel`).
pub fn validar_especificacao_script(
    modo_exec: ModoExecScript,
    executavel: &str,
    args: &[String],
    comando_shell: &str,
    cwd_rel: &str,
) -> Result<(), ErroExecucaoC6> {
    validar_cwd_rel(cwd_rel)?;
    match modo_exec {
        ModoExecScript::Argv => {
            if !comando_shell.is_empty() {
                return Err(ErroExecucaoC6::novo(
                    "script.argv_com_comando_shell",
                    "modo_exec='argv' recusa comando_shell preenchido.",
                ));
            }
            validar_executavel_argv(executavel)?;
            validar_args_argv(args)?;
        }
        ModoExecScript::Shell => {
            if comando_shell.trim().is_empty() {
                return Err(ErroExecucaoC6::novo(
                    "script.shell_vazio",
                    "modo_exec='shell' exige comando_shell não vazio.",
                ));
            }
            if comando_shell.contains('\0') {
                return Err(ErroExecucaoC6::novo(
                    "script.shell_com_nul",
                    "comando_shell não pode conter byte NUL.",
                ));
            }
            if comando_shell.len() > MAX_COMANDO_SHELL_BYTES {
                return Err(ErroExecucaoC6::novo(
                    "script.shell_muito_longo",
                    format!("comando_shell excede {MAX_COMANDO_SHELL_BYTES} bytes."),
                ));
            }
            if executavel.contains('\0') {
                return Err(ErroExecucaoC6::novo(
                    "script.executavel_controle",
                    "executavel não pode conter byte NUL.",
                ));
            }
            validar_args_argv(args)?;
        }
    }
    Ok(())
}

/// Valida um nome de variável em `env_nao_secreto` (`^[A-Z0-9_]{1,64}$`, `C6-09.4`).
pub fn validar_chave_env_nao_secreto(chave: &str) -> Result<(), ErroExecucaoC6> {
    if chave.is_empty() || chave.len() > MAX_ENV_CHAVE_BYTES {
        return Err(ErroExecucaoC6::novo(
            "env.chave_tamanho_invalido",
            format!("Nome de variável deve ter entre 1 e {MAX_ENV_CHAVE_BYTES} caracteres."),
        ));
    }
    let formato_ok = chave
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !formato_ok {
        return Err(ErroExecucaoC6::novo(
            "env.chave_formato_invalido",
            format!("Variável '{chave}' fora do padrão ^[A-Z0-9_]{{1,64}}$."),
        ));
    }
    if ENV_NAO_SECRETO_PROIBIDAS.contains(&chave)
        || ENV_NAO_SECRETO_PREFIXOS_PROIBIDOS
            .iter()
            .any(|pref| chave.starts_with(pref))
    {
        return Err(ErroExecucaoC6::novo(
            "env.chave_proibida",
            format!("Sobrescrita da variável protegida '{chave}' é proibida."),
        ));
    }
    Ok(())
}

/// Valida integralmente o mapa `env_nao_secreto` (`C6-09.4`).
pub fn validar_env_nao_secreto(env: &BTreeMap<String, String>) -> Result<(), ErroExecucaoC6> {
    if env.len() > MAX_ENV_ENTRADAS {
        return Err(ErroExecucaoC6::novo(
            "env.entradas_excedidas",
            format!("env_nao_secreto excede o limite de {MAX_ENV_ENTRADAS} variáveis."),
        ));
    }
    let mut bytes_totais = 0usize;
    for (chave, valor) in env {
        validar_chave_env_nao_secreto(chave)?;
        if valor.contains('\0') {
            return Err(ErroExecucaoC6::novo(
                "env.valor_com_nul",
                format!("Valor da variável '{chave}' contém byte NUL proibido."),
            ));
        }
        if valor.len() > MAX_ENV_VALOR_BYTES {
            return Err(ErroExecucaoC6::novo(
                "env.valor_muito_longo",
                format!("Valor da variável '{chave}' excede {MAX_ENV_VALOR_BYTES} bytes."),
            ));
        }
        bytes_totais = bytes_totais.saturating_add(chave.len() + valor.len());
        if bytes_totais > MAX_ENV_TOTAL_BYTES {
            return Err(ErroExecucaoC6::novo(
                "env.tamanho_total_excedido",
                format!("env_nao_secreto excede o teto total de {MAX_ENV_TOTAL_BYTES} bytes."),
            ));
        }
    }
    Ok(())
}

/// Entrada canônica de 11 campos de um script/gate_cmd (`C6-09.3`) para cálculo de
/// `hash_exec_sha256_c6` e verificação de selo HMAC-SHA256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaScriptC6 {
    pub item_id: String,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub no_id: Option<String>,
    pub modo_exec: ModoExecScript,
    pub executavel: String,
    pub args: Vec<String>,
    pub comando_shell: String,
    pub cwd_rel: String,
    pub env_nao_secreto: BTreeMap<String, String>,
    pub chaves_refs: Vec<String>,
}

impl EntradaScriptC6 {
    /// Valida especificação (`argv`/`shell`/`cwd_rel`) e `env_nao_secreto`.
    pub fn validar(&self) -> Result<(), ErroExecucaoC6> {
        if self.item_id.is_empty() || contem_controle_qualquer(&self.item_id) {
            return Err(ErroExecucaoC6::novo(
                "script.item_id_invalido",
                "item_id é obrigatório e não pode conter caracteres de controle.",
            ));
        }
        if self.pessoa.is_empty() || contem_controle_qualquer(&self.pessoa) {
            return Err(ErroExecucaoC6::novo(
                "script.pessoa_invalida",
                "pessoa é obrigatória e não pode conter caracteres de controle.",
            ));
        }
        if let Some(ref area) = self.area_id
            && (area.is_empty() || contem_controle_qualquer(area))
        {
            return Err(ErroExecucaoC6::novo(
                "script.area_id_invalida",
                "area_id quando presente não pode ser vazia nem conter controles.",
            ));
        }
        if let Some(ref no) = self.no_id
            && (no.is_empty() || contem_controle_qualquer(no))
        {
            return Err(ErroExecucaoC6::novo(
                "script.no_id_invalido",
                "no_id quando presente não pode ser vazio nem conter controles.",
            ));
        }
        validar_especificacao_script(
            self.modo_exec,
            &self.executavel,
            &self.args,
            &self.comando_shell,
            &self.cwd_rel,
        )?;
        validar_env_nao_secreto(&self.env_nao_secreto)?;
        for (idx, chave_ref) in self.chaves_refs.iter().enumerate() {
            if chave_ref.is_empty() || contem_controle_qualquer(chave_ref) {
                return Err(ErroExecucaoC6::novo(
                    "script.chave_ref_invalida",
                    format!("chaves_refs[{idx}] é vazia ou contém controles."),
                ));
            }
        }
        Ok(())
    }
}

/// Motivo estruturado de recusa pré-execução do selo de aprovação (`codigo_saida = 126`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoBloqueioSeloC6 {
    EstadoNaoAprovado,
    DesafioN3AusenteOuInvalido,
    HashExecInvalido,
    SeloAusenteOuInvalido,
    SeloDivergente,
}

/// Erro tipado devolvido por [`selo_hmac_c6`] e [`verificar_selo_c6`] (`C6-09.3`):
/// sempre sinaliza `codigo_saida = 126` e `estado = "sem_aprovacao"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroSeloScriptC6 {
    pub motivo: MotivoBloqueioSeloC6,
    pub codigo_saida: i32,
    pub estado: EstadoExecucaoC6,
    pub mensagem: String,
}

impl ErroSeloScriptC6 {
    fn bloqueado(motivo: MotivoBloqueioSeloC6, mensagem: impl Into<String>) -> Self {
        Self {
            motivo,
            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
            estado: EstadoExecucaoC6::SemAprovacao,
            mensagem: mensagem.into(),
        }
    }
}

impl fmt::Display for ErroSeloScriptC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sem_aprovacao (exit {}): {}",
            self.codigo_saida, self.mensagem
        )
    }
}

impl Error for ErroSeloScriptC6 {}

impl From<ErroSeloScriptC6> for Recusa {
    fn from(erro: ErroSeloScriptC6) -> Self {
        Recusa::conflito(erro.mensagem)
    }
}

#[derive(Serialize)]
struct TuplaHashExecC6<'a>(
    &'static str,
    &'a str,
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    &'static str,
    &'a str,
    &'a [String],
    &'a str,
    &'a str,
    &'a BTreeMap<String, String>,
    &'a [String],
);

/// Calcula o hash canônico SHA-256 (64 hex minúsculos) sobre a tupla exata de `C6-09.3`:
/// `(item_id, pessoa, area_id, no_id, modo_exec, executavel, args_json, comando_shell,
/// cwd_rel, env_nao_secreto_json, chaves_refs_json)`.
///
/// Opcionais ausentes são serializados como `null` e as chaves de `env_nao_secreto` são
/// ordenadas deterministicamente (`BTreeMap`).
pub fn hash_exec_sha256_c6(entrada: &EntradaScriptC6) -> String {
    let tupla = TuplaHashExecC6(
        VERSAO_HASH_EXEC_C6,
        &entrada.item_id,
        &entrada.pessoa,
        entrada.area_id.as_deref(),
        entrada.no_id.as_deref(),
        entrada.modo_exec.as_str(),
        &entrada.executavel,
        &entrada.args,
        &entrada.comando_shell,
        &entrada.cwd_rel,
        &entrada.env_nao_secreto,
        &entrada.chaves_refs,
    );
    let mut hasher = Sha256::new();
    if let Ok(serial) = serde_json::to_vec(&tupla) {
        hasher.update(&serial);
    }
    codificar_hex(&hasher.finalize())
}

/// Calcula o selo `aprov_selo_hmac = HMAC-SHA256(k_aprov_rotinas, hash_exec_sha256)` (`C6-09.3`).
pub fn selo_hmac_c6(chave: &ChaveAprovacao, hash_hex: &str) -> Result<String, ErroSeloScriptC6> {
    if !hash_hex_valido(hash_hex) {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::HashExecInvalido,
            "hash_exec_sha256 deve ser um SHA-256 válido em 64 caracteres hex minúsculos.",
        ));
    }
    let Ok(mut mac) = HmacSha256::new_from_slice(chave.as_bytes()) else {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::SeloAusenteOuInvalido,
            "Falha interna ao inicializar HMAC-SHA256.",
        ));
    };
    mac.update(hash_hex.as_bytes());
    let tag = mac.finalize().into_bytes();
    Ok(codificar_hex(&tag))
}

/// Verificação obrigatória pré-execução de script/`gate_cmd` (`C6-09.3`):
/// recalcula `hash_exec_sha256_c6(entrada)` a partir do estado vivo de `(agenda_itens,
/// agenda_scripts)` e verifica `estado_aprovacao == Aprovado`, `desafio_n3_hash` válido e
/// `aprov_selo_hmac` em tempo constante via `subtle::ConstantTimeEq`.
///
/// Qualquer divergência (incluindo mudança silenciosa de `pessoa`, `area_id` ou `no_id`),
/// ausência de `desafio_n3_hash` ou estado diferente de `aprovado` bloqueia antes do `spawn`
/// com erro tipado (`codigo_saida = 126`, `estado = "sem_aprovacao"`).
pub fn verificar_selo_c6(
    chave: &ChaveAprovacao,
    entrada: &EntradaScriptC6,
    selo_hmac: Option<&str>,
    desafio_n3_hash: Option<&str>,
    estado_aprovacao: EstadoAprovacaoScript,
) -> Result<String, ErroSeloScriptC6> {
    if estado_aprovacao != EstadoAprovacaoScript::Aprovado {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::EstadoNaoAprovado,
            format!(
                "Script em estado '{}' exige aprovação Nível 3 antes de executar.",
                estado_aprovacao.as_str()
            ),
        ));
    }
    let Some(n3_hash) = desafio_n3_hash.filter(|h| hash_hex_valido(h)) else {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::DesafioN3AusenteOuInvalido,
            "desafio_n3_hash ausente ou inválido: execução bloqueada.",
        ));
    };
    let _ = n3_hash;

    let Some(selo_recebido_hex) = selo_hmac else {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::SeloAusenteOuInvalido,
            "aprov_selo_hmac ausente: execução bloqueada.",
        ));
    };
    let Some(selo_recebido_bytes) = decodificar_hex_32(selo_recebido_hex) else {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::SeloAusenteOuInvalido,
            "aprov_selo_hmac fora do formato hex-64: execução bloqueada.",
        ));
    };

    let hash_atual = hash_exec_sha256_c6(entrada);
    let selo_esperado_hex = selo_hmac_c6(chave, &hash_atual)?;
    let Some(selo_esperado_bytes) = decodificar_hex_32(&selo_esperado_hex) else {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::SeloDivergente,
            "Falha interna ao decodificar selo esperado.",
        ));
    };

    if !bool::from(selo_recebido_bytes.ct_eq(&selo_esperado_bytes)) {
        return Err(ErroSeloScriptC6::bloqueado(
            MotivoBloqueioSeloC6::SeloDivergente,
            "aprov_selo_hmac diverge da tupla atual do script (comando, argumentos, env, chaves ou titularidade/área/nó alterados).",
        ));
    }

    Ok(hash_atual)
}

fn codificar_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TAB[(b >> 4) as usize] as char);
        out.push(TAB[(b & 0x0F) as usize] as char);
    }
    out
}

fn decodificar_hex_32(s: &str) -> Option<[u8; 32]> {
    if !hash_hex_valido(s) {
        return None;
    }
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

// =============================================================================
// C6-11 — Avaliador `gate_cmd`
// =============================================================================

/// Desfecho tipado do processo de `gate_cmd` (`C6-08.4`, `C6-11.1/.2`, BAIXO #8),
/// distinguindo código de saída normal, estouro de timeout (`124`) e término por sinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesfechoGate {
    Saiu(i32),
    Timeout,
    Sinal(Option<i32>),
}

/// Decisão determinística sobre o retorno do `gate_cmd` de uma rotina (`C6-11.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoGateCmd {
    /// Código `0`: abre a rotina de agente com eventual payload `<= 16 KiB` UTF-8,
    /// redigido e encapsulado como dado não confiável.
    Prosseguir {
        payload_sanitizado: String,
        truncado: bool,
        sinais_texto: Vec<String>,
        segredos_redigidos_qtd: usize,
        dado_nao_confiavel: bool,
    },
    /// Código igual a `codigo_vazia` (padrão `10`): encerra como `vazia`, sem abrir IA nem avisar.
    Vazia {
        codigo_saida: i32,
        estado: EstadoExecucaoC6,
        abrir_ia: bool,
        avisar: bool,
    },
    /// Timeout (`estado = "timeout"`, `codigo_saida = Some(124)`), sinal ou outro código ≠ `0`.
    Falhou {
        codigo_saida: Option<i32>,
        estado: EstadoExecucaoC6,
        avisar_falha_tecnica: bool,
    },
}

/// Avalia o desfecho tipado de `gate_cmd` (`C6-08.4`, `C6-11.2`):
/// - `DesfechoGate::Saiu(0)` → [`DecisaoGateCmd::Prosseguir`] com payload sanitizado `<= 16 KiB` UTF-8,
///   redigido pelo [`RedatorSegredos`] e encapsulado como dado não confiável;
/// - `DesfechoGate::Saiu(codigo_vazia)` (padrão `10`, recusando `0`) → [`DecisaoGateCmd::Vazia`]
///   (não abre IA nem avisa);
/// - `DesfechoGate::Timeout` → [`DecisaoGateCmd::Falhou`] com `estado = Timeout`,
///   `codigo_saida = Some(124)` e `avisar_falha_tecnica = true`;
/// - `DesfechoGate::Sinal(_)` ou outro código ≠ `0` → [`DecisaoGateCmd::Falhou`] com
///   `estado = Falhou` e `avisar_falha_tecnica = true`.
pub fn avaliar_gate_cmd(
    desfecho: DesfechoGate,
    codigo_vazia_opt: Option<u8>,
    stdout_bruto: &str,
    redator: &RedatorSegredos,
) -> DecisaoGateCmd {
    let codigo_vazia = codigo_vazia_opt
        .filter(|&c| c != 0)
        .map(i32::from)
        .unwrap_or(CODIGO_VAZIA_PADRAO);

    match desfecho {
        DesfechoGate::Saiu(0) => {
            let red = redator.redigir(stdout_bruto);
            if red.texto.trim().is_empty() {
                return DecisaoGateCmd::Prosseguir {
                    payload_sanitizado: String::new(),
                    truncado: false,
                    sinais_texto: red.sinais_texto,
                    segredos_redigidos_qtd: red.segredos_redigidos_qtd,
                    dado_nao_confiavel: true,
                };
            }

            let neutro = neutralizar_fechamento_envelope(&red.texto);
            let overhead =
                MARCADOR_INICIO_GATE_NAO_CONFIAVEL.len() + MARCADOR_FIM_GATE_NAO_CONFIAVEL.len();
            let limite_corpo = TETO_PAYLOAD_GATE_CMD_BYTES.saturating_sub(overhead);
            let (corpo, truncado) = truncar_utf8_bytes(&neutro, limite_corpo);

            let mut payload = String::with_capacity(overhead + corpo.len());
            payload.push_str(MARCADOR_INICIO_GATE_NAO_CONFIAVEL);
            payload.push_str(corpo);
            payload.push_str(MARCADOR_FIM_GATE_NAO_CONFIAVEL);

            DecisaoGateCmd::Prosseguir {
                payload_sanitizado: payload,
                truncado,
                sinais_texto: red.sinais_texto,
                segredos_redigidos_qtd: red.segredos_redigidos_qtd,
                dado_nao_confiavel: true,
            }
        }
        DesfechoGate::Saiu(cod) if cod == codigo_vazia => DecisaoGateCmd::Vazia {
            codigo_saida: cod,
            estado: EstadoExecucaoC6::Vazia,
            abrir_ia: false,
            avisar: false,
        },
        DesfechoGate::Saiu(cod) => DecisaoGateCmd::Falhou {
            codigo_saida: Some(cod),
            estado: EstadoExecucaoC6::Falhou,
            avisar_falha_tecnica: true,
        },
        DesfechoGate::Timeout => DecisaoGateCmd::Falhou {
            codigo_saida: Some(CODIGO_SAIDA_TIMEOUT),
            estado: EstadoExecucaoC6::Timeout,
            avisar_falha_tecnica: true,
        },
        DesfechoGate::Sinal(_) => DecisaoGateCmd::Falhou {
            codigo_saida: None,
            estado: EstadoExecucaoC6::Falhou,
            avisar_falha_tecnica: true,
        },
    }
}

/// Neutraliza qualquer tentativa de fechar precocemente `</dado_nao_confiavel>` (case-insensitive)
/// no payload vindo de `gate_cmd`, evitando quebra de fronteira de prompt.
fn neutralizar_fechamento_envelope(texto: &str) -> String {
    const ALVO: &[u8] = b"</dado_nao_confiavel";
    let bytes = texto.as_bytes();
    if bytes.len() < ALVO.len() {
        return texto.to_owned();
    }
    let mut out = String::with_capacity(texto.len());
    let mut last = 0usize;
    let mut i = 0usize;
    while i + ALVO.len() <= bytes.len() {
        if bytes[i..i + ALVO.len()].eq_ignore_ascii_case(ALVO) {
            out.push_str(&texto[last..i]);
            out.push_str("&lt;/dado_nao_confiavel");
            i += ALVO.len();
            last = i;
        } else {
            i += 1;
        }
    }
    if last == 0 {
        texto.to_owned()
    } else {
        out.push_str(&texto[last..]);
        out
    }
}
