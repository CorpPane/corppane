#![forbid(unsafe_code)]

//! Camada de persistência SQLite (`sqlx`) canônica do Caderno 6 v1.5 (`N4b` · §6 `C6-29` —
//! `nucleo.db` e `eventos.db`, zero `redb`, zero `INSERT OR REPLACE`):
//! - [`DDL_NUCLEO_C6`] (`§6.1.B`), [`DDL_NUCLEO_C6_POS_C10`] (`§6.1.C`: `EP10-13` + `EP12-05`) e
//!   [`DDL_EVENTOS_C6`] (`§6.2` + contrato canônico `eventos.db` `001`/`003`), idempotentes `2x`
//!   em banco isolado de teste; em banco oficial (`abrir_conjunto_bancos`) o esquema vem da
//!   migração consolidada dos cadernos e o DDL embutido recusa (`esquema.oficial_sem_ddl_embutido`);
//! - [`aplicar_esquema_nucleo_c6`], [`aplicar_esquema_nucleo_c6_pos_c10`],
//!   [`aplicar_esquema_eventos_c6`] e [`migrar_c6_v14_para_v15`] (upgrade incremental `EP12-05`
//!   com reconstrução `C8-26.4` em `12` passos preservando dados e gatilho externo);
//! - [`RepositorioC6`] sobre `sqlx::SqlitePool` com `impl_from_row_sqlite!` (100% `try_get`, zero
//!   `Row::get`), transações `BEGIN IMMEDIATE` `Send`-safe via macro `tx_imediata!` com `COMMIT` em
//!   `Ok` e `ROLLBACK` limpo em `Err`/cancelamento, e zero interpolação SQL:
//!   - agendamentos unificados das 5 fontes (`rotina_agente`, `agendado`, `script`, `app_timer`,
//!     `gatilho_webhook`), sincronia `.md` anti-loop, troca atômica de `app_timer` (teto `10`) e
//!     ciclo de vida `so_apps`/suspensão/reativação/áreas (`C6-05`, `C6-06`);
//!   - aprovação Nível 3 + selo HMAC-SHA256 (`agenda_scripts`, `verificar_selo_c6`, bloqueio `126`,
//!     purga segura de `auth_desafios`, `C6-09`);
//!   - cerca anti-duplicidade `A6` (`agenda_leases` + `agenda_execucoes_hist` com CAS `BEGIN IMMEDIATE`,
//!     `fencing_token` monotônico, `UNIQUE(item_id, chave_disparo)`, `enfileirar_um`, backoff
//!     exponencial `30 s -> 120 s -> 600 s` e disjuntor de falhas consecutivas, `C6-07`, `C6-08`);
//!   - pipeline unificado de avisos (`avisos_central`, `avisos_contadores`, `estados_leitura`, Push
//!     Neutro `{ref, cat, n}`, deduplicação `6 h`, cooldown `60 s`, taxa `10/h` rajada `3` / `60/h`,
//!     supressão `15 min`, poda `200`/`100`, `404` sem oráculo, `orq-aviso` e `orq-cron` via UDS
//!     `SO_PEERCRED`, `C6-12`, `C6-14..C6-18`);
//!   - cotas `(conta, grupo_cota)` + restrições por modelo (`agentes_cotas_estado`,
//!     `agentes_modelos_restricoes`, reconciliação estrita por janela e antecipação coerente,
//!     `GET /api/v1/agentes/limites` sem segredos, `C6-19..C6-22`);
//!   - esperas por limite (`AGT-22`: `+2 min`, teto `5`, anti-loop, recuperação de `retomando`) e
//!     esperas por computador/nó (`PC-10` + `A7`: `12..=72 h`, bloqueio `so_apps`/alheio, expiração
//!     fail-closed sob recuo de relógio, despertar CAS único, `C6-21`, `C6-23`);
//!   - importação idempotente `2x` (`C6-25`), virada `N6` em lote atômico (`dono_motor`, `C6-27`),
//!     telemetria de wrappers `P14` (`C6-28`), logs redigidos `<= 256 KiB` (`agenda_execucoes_log`),
//!     auditoria append-only (`registro` sem segredos) e drenagem canônica `eventos_outbox` →
//!     `eventos_consumo` (`CM-2.4`, zero colisão de `seq_global`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Connection, Executor, FromRow, Row, SqliteConnection, Transaction};

use crate::c6::avisos::{
    DecisaoTaxaAviso, ErroAvisoC6, GravidadeAviso, JANELA_DEDUPE_AVISO_S,
    JANELA_RATE_LIMIT_AVISOS_S, OrigemTaxaAviso, PoliticaAviso, avaliar_taxa_aviso, gerar_ref_push,
    preparar_texto_aviso, push_em_cooldown, validar_chave_dedupe_rede, validar_rota_destino,
};
use crate::c6::esperas_e_virada::{
    ChaveDedupImportacao, ColisaoImportacao, EntradaImportacaoAgendado, EntradaImportacaoRotinaSo,
    EntradaImportacaoScript, EntradaInventarioWrapper, EntradaTelemetriaWrapper,
    ErroEsperaViradaC6, EstadoEsperaNo, EstadoImportadorAgenda, LoteImportacaoAgenda, LoteViradaN6,
    MAX_ESPERAS_NO_ATIVAS_POR_PESSOA, NoPareadoInfo, OrigemImportacao, PRAZO_ESPERA_NO_MAX_S,
    PRAZO_ESPERA_NO_MIN_S, RelatorioImportacao, RelatorioValidacaoP14, SolicitacaoEsperaNo,
    TipoWrapperTransitorio, TitularEsperaNo, sanitizar_motivo_espera_no, validar_conclusao_p14,
    validar_isolamento_no_a7, validar_prazo_espera_no_horas,
};
use crate::c6::execucao::{
    CODIGO_SAIDA_FREIO_TETO, CODIGO_SAIDA_ITEM_ERRO, CODIGO_SAIDA_RELIGADA,
    CODIGO_SAIDA_SEM_APROVACAO, CODIGO_SAIDA_TURNO_FALHOU, ChaveDisparo, DecisaoConcorrencia,
    EntradaScriptC6, ErroExecucaoC6, ErroSeloScriptC6, EstadoAprovacaoScript, EstadoExecucaoC6,
    ModoExecScript, OrigemDisparoC6, PoliticaConcorrencia, PoliticaMisfire,
    atingiu_limiar_falhas_consecutivas, atraso_recuo_freio_s, backoff_oneshot_s,
    decidir_concorrencia, hash_exec_sha256_c6, lease_esta_ativo, selo_hmac_c6, validar_cwd_rel,
    validar_teto_min, verificar_selo_c6,
};
use crate::c6::fontes_e_bastidores::{
    AutoridadeAgenda, CategoriaOrqAviso, CredencialPeerUds, DecisaoSincroniaMd, DonoMotor,
    EntradaMetadadosAgenda, ErroFonteBastidorC6, EscopoAcesso, EscopoItemAgenda, EstadoConta,
    FonteAgenda, IdentidadePeerUds, MAX_AGENDADOS_POR_PESSOA, MotivoSuspensaoItem, PapelGlobal,
    PlanoSincroniaAppTimers, QuandoAgenda, VerboOrqCron, avaliar_sincronia_rotina_md,
    garantir_sem_m73_nem_controle, padroes_candidatos_evento_cron, parsear_rotina_md,
    planejar_sincronia_app_timers, sha256_hex, validar_app_slug, validar_chamada_orq_aviso,
    validar_chamada_orq_cron, validar_fuso_iana, validar_identificador_simples,
    validar_metadados_item_agenda, validar_nome_agenda, validar_slug_agenda,
};
use crate::c6::redacao::{
    BufferSaidaLimitado, RedatorSegredos, SaidaCapturadaRedigida, TETO_BUFFER_SAIDA_BYTES,
    truncar_utf8_bytes, truncar_utf8_chars,
};
use crate::rotina_aprovacao::{ChaveAprovacao, hash_hex_valido};

/// Teto de retenção ativa na central de avisos por titular (`C6-16.4`).
pub const MAX_AVISOS_ATIVOS_POR_PESSOA: i64 = 200;
/// Mínimo de avisos recentes preservados ao podar avisos lidos (`C6-16.4`).
pub const MIN_AVISOS_RECENTES_SINO: i64 = 100;
/// TTL de reavaliação da restrição `credito_aparte` (`7 dias`, `C6-19.2`, `EP12-05`).
pub const TTL_CREDITO_APARTE_S: i64 = 7 * 86_400;
/// Piso mínimo de intervalo entre retomadas de limite (`120 s`, `C6-21.1/.2`).
pub const INTERVALO_MIN_RETOMADA_LIMITE_S: i64 = 120;
/// Janela máxima de atraso recuperável após reinício em `agenda_esperas_limite` (`24 h`, `C6-21.3`).
pub const MAX_ATRASO_ESPERA_LIMITE_S: i64 = 86_400;
/// Piso crescente anti-loop quando o provedor rejeita imediatamente a retomada (`C6-21.2`).
pub const BACKOFF_ESPERA_LIMITE_S: [i64; 5] = [120, 300, 900, 1_800, 3_600];
/// TTL padrão de lease da cerca `A6` (`60 s`, `C6-07.2`).
pub const LEASE_TTL_PADRAO_S: i64 = 60;
/// Teto em bytes UTF-8 reais para `agenda_execucoes_hist.resumo_redigido` (`8 KiB`, `C6-10.3`).
pub const MAX_RESUMO_EXECUCAO_BYTES: usize = 8 * 1024;
/// Teto em bytes UTF-8 para `agenda_wrappers_telemetria.chamador_resumo` (`C6-29` §6.2).
pub const MAX_CHAMADOR_WRAPPER_CHARS: usize = 160;
/// Máximo de tentativas permitidas em `agenda_esperas_limite` (`AGT-22`, `C6-21.2`).
pub const MAX_TENTATIVAS_ESPERA_LIMITE: u32 = 5;

/// Macro local que implementa `sqlx::FromRow<'r, SqliteRow>` exclusivamente via `Row::try_get`
/// (sem depender da feature `derive` do `sqlx`, zero `Row::get`).
macro_rules! impl_from_row_sqlite {
    ($nome:ident { $($campo:ident),+ $(,)? }) => {
        impl<'r> FromRow<'r, SqliteRow> for $nome {
            fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
                Ok(Self {
                    $(
                        $campo: row.try_get(stringify!($campo))?,
                    )+
                })
            }
        }
    };
}

/// Guarda RAII síncrona para `PoolConnection<Sqlite>` em [`tx_imediata!`]:
/// garante que, mesmo em pools externos sem `.after_release` (como `abrir_conjunto_bancos`),
/// qualquer cancelamento/`Drop` — inclusive na janela de `sqlx-sqlite 0.8.6` entre
/// `worker.begin()` e `lock_handle().await` antes de construir `Transaction` — ou falha de
/// `COMMIT`/`ROLLBACK` descarte a conexão via `PoolConnection::close_on_drop`, nunca devolvendo
/// transação aberta ao pool.
struct GuardaTxImediata {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Sqlite>>,
    limpa: bool,
}

impl GuardaTxImediata {
    fn conn_mut(&mut self) -> Result<&mut SqliteConnection, ErroRepositorioC6> {
        self.conn.as_deref_mut().ok_or_else(|| {
            ErroRepositorioC6::erro_interno(
                "sqlite.conexao_ausente",
                "Conexão SQLite ausente na guarda da transação imediata.",
            )
        })
    }

    fn marcar_limpa_se_fora_tx(&mut self) {
        self.limpa = self
            .conn
            .as_deref()
            .is_some_and(|conn| !sqlx::Connection::is_in_transaction(conn));
    }
}

impl Drop for GuardaTxImediata {
    fn drop(&mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        if !self.limpa || sqlx::Connection::is_in_transaction(&*conn) {
            conn.close_on_drop();
        }
    }
}

async fn adquirir_conexao_limpa_tx(
    pool: &SqlitePool,
) -> Result<GuardaTxImediata, ErroRepositorioC6> {
    for _ in 0..8 {
        let mut conn = pool.acquire().await.map_err(mapear_erro_sqlx)?;
        if !sqlx::Connection::is_in_transaction(&*conn) {
            return Ok(GuardaTxImediata {
                conn: Some(conn),
                limpa: false,
            });
        }
        conn.close_on_drop();
        drop(conn);
    }
    Err(ErroRepositorioC6::erro_interno(
        "sqlite.conexao_em_transacao_suja",
        "Pool SQLite devolveu conexões com transação aberta residual.",
    ))
}

/// Executa um bloco assíncrono em transação exclusiva `BEGIN IMMEDIATE`, `Send`-safe sob
/// `tokio::spawn` e resiliente a cancelamento/`Drop` mesmo em pools externos sem `.after_release`:
/// - adquire `PoolConnection` sob [`GuardaTxImediata`] (descarta conexões sujas residuais e
///   fecha a conexão em `Drop` caso a transação não termine limpa fora de transação);
/// - inicia `BEGIN IMMEDIATE` via `sqlx::Connection::begin_with`;
/// - pools abertos por [`abrir_pool_sqlite_c6`] e `abrir_conjunto_bancos` garantem
///   `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON` em toda conexão;
/// - faz `COMMIT` em `Ok`, `ROLLBACK` explícito em `Err` e só devolve a conexão ao pool após
///   confirmar `Ok` + `!is_in_transaction`.
macro_rules! tx_imediata {
    ($pool:expr, |$conn:ident| $corpo:expr) => {{
        let mut __guarda = adquirir_conexao_limpa_tx($pool).await?;
        let mut __tx_fechada_ok = false;
        let __res: Result<_, ErroRepositorioC6> = {
            let __conn_mut: &mut SqliteConnection = __guarda.conn_mut()?;
            let mut __tx: Transaction<'_, sqlx::Sqlite> =
                sqlx::Connection::begin_with(__conn_mut, "BEGIN IMMEDIATE")
                    .await
                    .map_err(mapear_erro_sqlx)?;
            let __res_corpo: Result<_, ErroRepositorioC6> = async {
                let $conn: &mut SqliteConnection = &mut *__tx;
                $corpo
            }
            .await;
            match __res_corpo {
                Ok(__valor) => {
                    __tx.commit().await.map_err(mapear_erro_sqlx)?;
                    __tx_fechada_ok = true;
                    Ok(__valor)
                }
                Err(__erro) => {
                    if __tx.rollback().await.is_ok() {
                        __tx_fechada_ok = true;
                    }
                    Err(__erro)
                }
            }
        };
        if __tx_fechada_ok {
            __guarda.marcar_limpa_se_fora_tx();
        }
        drop(__guarda);
        __res
    }};
}

// =============================================================================
// Erro tipado da camada de persistência SQLite (`C6-29`)
// =============================================================================

/// Erro estruturado devolvido por [`RepositorioC6`] e funções de esquema `C6-29`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroRepositorioC6 {
    pub codigo: String,
    pub mensagem: String,
    pub status_http: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
}

impl ErroRepositorioC6 {
    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 400,
            regra: None,
        }
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 403,
            regra: None,
        }
    }

    pub fn somente_apps() -> Self {
        Self::proibido(
            "acesso.somente_apps",
            "Conta em modo somente apps não possui acesso a esta operação.",
        )
        .com_regra("W-98")
    }

    pub fn isolamento_no_a7() -> Self {
        Self::proibido(
            "no.isolamento_usuario_so",
            "Nó indisponível ou não autorizado para o titular.",
        )
        .com_regra("A7")
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 404,
            regra: None,
        }
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 409,
            regra: None,
        }
    }

    pub fn fencing_obsoleto() -> Self {
        Self::conflito(
            "agenda.fencing_obsoleto",
            "fencing_token obsoleto ou execução não detém mais o lease ativo.",
        )
        .com_regra("C6-07.2")
    }

    pub fn item_em_execucao(item_id: &str) -> Self {
        Self::conflito(
            "agenda.item_em_execucao",
            format!("Item '{item_id}' possui lease ativo em execução."),
        )
        .com_regra("C6-07.3")
    }

    pub fn limitado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 429,
            regra: None,
        }
    }

    pub fn erro_interno(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 500,
            regra: None,
        }
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }
}

impl fmt::Display for ErroRepositorioC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (HTTP {}): {}",
            self.codigo, self.status_http, self.mensagem
        )
    }
}

impl Error for ErroRepositorioC6 {}

impl From<ErroExecucaoC6> for ErroRepositorioC6 {
    fn from(erro: ErroExecucaoC6) -> Self {
        Self::invalido(erro.codigo, erro.mensagem)
    }
}

impl From<ErroSeloScriptC6> for ErroRepositorioC6 {
    fn from(erro: ErroSeloScriptC6) -> Self {
        Self::conflito("script.sem_aprovacao", erro.mensagem).com_regra("C6-09.3")
    }
}

impl From<ErroAvisoC6> for ErroRepositorioC6 {
    fn from(erro: ErroAvisoC6) -> Self {
        if erro.codigo == "aviso.entropia_indisponivel" {
            Self::erro_interno(erro.codigo, erro.mensagem)
        } else {
            Self::invalido(erro.codigo, erro.mensagem)
        }
    }
}

impl From<ErroFonteBastidorC6> for ErroRepositorioC6 {
    fn from(erro: ErroFonteBastidorC6) -> Self {
        Self {
            codigo: erro.codigo,
            mensagem: erro.mensagem,
            status_http: erro.status_http,
            regra: None,
        }
    }
}

impl From<ErroEsperaViradaC6> for ErroRepositorioC6 {
    fn from(erro: ErroEsperaViradaC6) -> Self {
        Self {
            codigo: erro.codigo,
            mensagem: erro.mensagem,
            status_http: erro.status_http,
            regra: None,
        }
    }
}

impl From<ErroRepositorioC6> for Recusa {
    fn from(erro: ErroRepositorioC6) -> Self {
        match erro.status_http {
            401 => Recusa::nao_autenticado(erro.mensagem),
            403 => Recusa::proibido(erro.mensagem),
            404 => Recusa::nao_encontrado(erro.mensagem),
            409 => Recusa::conflito(erro.mensagem),
            500 => Recusa::erro_interno(erro.mensagem),
            _ => Recusa::entrada_invalida(erro.mensagem),
        }
    }
}

fn mapear_erro_sqlx(err: sqlx::Error) -> ErroRepositorioC6 {
    if let sqlx::Error::Database(ref db_err) = err {
        let msg = db_err.message();
        if msg.contains("acesso.somente_apps") {
            return ErroRepositorioC6::somente_apps();
        }
        if msg.contains("no.isolamento_usuario_so") {
            return ErroRepositorioC6::isolamento_no_a7();
        }
        if msg.contains("app_timer.limite_por_app") {
            return ErroRepositorioC6::conflito(
                "app_timer.limite_por_app",
                "Cada app hospedado pode manter no máximo 10 timers ativos.",
            )
            .com_regra("C6-06.4");
        }
        if msg.contains("script.reaprovacao_nivel3_obrigatoria") {
            return ErroRepositorioC6::proibido(
                "script.reaprovacao_nivel3_obrigatoria",
                "Alterar pessoa, area_id ou no_id de item com script aprovado exige revogação e nova aprovação Nível 3.",
            )
            .com_regra("C6-09.3");
        }
        if msg.contains("script.aprovacao_nivel3_obrigatoria") {
            return ErroRepositorioC6::proibido(
                "script.aprovacao_nivel3_obrigatoria",
                "Aprovação de script exige administrador ativo completo com desafio admin_nivel3 consumido.",
            )
            .com_regra("C6-09.3");
        }
        if msg.contains("agenda.fencing_regressivo") {
            return ErroRepositorioC6::fencing_obsoleto();
        }
        if msg.contains("agenda.lease_delete_proibido") {
            return ErroRepositorioC6::conflito(
                "agenda.lease_delete_proibido",
                "Exclusão direta de lease ativo é proibida enquanto o item de agenda existir.",
            )
            .com_regra("C6-07");
        }
        if msg.contains("espera_limite.transicao_invalida") {
            return ErroRepositorioC6::conflito(
                "espera_limite.transicao_invalida",
                "Transição inválida em agenda_esperas_limite (tentativas/fencing regressivos ou estado terminal).",
            )
            .com_regra("C6-21.2");
        }
        if msg.contains("espera_limite.delete_proibido") {
            return ErroRepositorioC6::conflito(
                "espera_limite.delete_proibido",
                "Exclusão direta de espera por limite terminal ou já iniciada é proibida.",
            )
            .com_regra("C6-21");
        }
        if msg.contains("espera_no.delete_proibido") {
            return ErroRepositorioC6::conflito(
                "espera_no.delete_proibido",
                "Exclusão direta de espera por nó terminal ou com fencing ativo é proibida.",
            )
            .com_regra("C6-23");
        }
        if msg.contains("conta.so_apps_agenda_ativa") {
            return ErroRepositorioC6::conflito(
                "conta.so_apps_agenda_ativa",
                "Não é possível rebaixar a conta para so_apps enquanto restar item, lease ou espera ativa.",
            )
            .com_regra("C6-05.2");
        }
        if msg.contains("cota.conta_inexistente") {
            return ErroRepositorioC6::invalido(
                "cota.conta_inexistente",
                "Conta não registrada em agentes_contas para o escopo/provedor informado.",
            )
            .com_regra("EP10-13");
        }
        if msg.contains("cota.estado_divergente") {
            return ErroRepositorioC6::conflito(
                "cota.estado_divergente",
                "estado_conta e apelido_conta de agentes_cotas_estado acompanham estritamente agentes_contas.",
            )
            .com_regra("EP10-13");
        }
        if msg.contains("auditoria.registro_somente_acrescimo") {
            return ErroRepositorioC6::conflito(
                "auditoria.registro_somente_acrescimo",
                "A tabela registro em eventos.db é estritamente append-only.",
            )
            .com_regra("S-38");
        }
        if msg.contains("UNIQUE constraint failed") {
            return ErroRepositorioC6::conflito(
                "sqlite.conflito_unicidade",
                "Registro viola restrição de unicidade no banco SQLite.",
            )
            .com_regra("C6-29");
        }
        if msg.contains("CHECK constraint failed") {
            return ErroRepositorioC6::invalido(
                "sqlite.restricao_check",
                "Dados violam restrição CHECK do esquema SQLite.",
            )
            .com_regra("C6-29");
        }
        if msg.contains("FOREIGN KEY constraint failed") {
            return ErroRepositorioC6::invalido(
                "sqlite.chave_estrangeira",
                "Referência de chave estrangeira inexistente ou bloqueada.",
            )
            .com_regra("C6-29");
        }
    }
    ErroRepositorioC6::erro_interno(
        "agenda.erro_persistencia",
        format!("Erro de persistência SQLite no repositório C6: {err}"),
    )
    .com_regra("C6-29")
}

// =============================================================================
// C6-29 — DDLs canônicos idempotentes (`2x`) em `nucleo.db` e `eventos.db`
// =============================================================================

/// Esquema SQLite incremental canônico do Caderno 6 v1.5 em `nucleo.db` (`§6.1.B`, idempotente `2x`,
/// zero `redb`, zero `INSERT OR REPLACE`).
///
/// Inclui:
/// - pré-requisitos canônicos de FK idênticos à migração `049-banco-unico.sql` / `046-esquema-nucleo.sql`
///   (`auth_contas`, `auth_desafios`, `areas`, `areas_membros`, `nos_usuarios_so`, `nos_autorizados_so`,
///   `rotinas_so`, `agendados`, `push_preferencias`, `estados_leitura`, `eventos_outbox`) — no-op em
///   bancos abertos por `abrir_conjunto_bancos` (`v49`), autocontido em bancos standalone;
/// - todas as `10` tabelas, `23` índices e `17` gatilhos de `CADERNO-6` v1.5 `§6.1.B` (sem depender
///   de `agentes_contas`, que pertence ao bloco diferido [`DDL_NUCLEO_C6_POS_C10`]).
pub const DDL_NUCLEO_C6: &str = r#"
-- =============================================================================
-- Pré-requisitos canônicos de FK (idênticos a 046 + 049; no-op em banco v49)
-- =============================================================================

CREATE TABLE IF NOT EXISTS auth_contas (
    pessoa                  TEXT PRIMARY KEY CHECK (length(pessoa) BETWEEN 1 AND 128),
    email                   TEXT NOT NULL UNIQUE
                            CHECK (length(email) BETWEEN 3 AND 254 AND instr(email, '@') > 1),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
    papel                   TEXT NOT NULL CHECK (papel IN ('administrador', 'usuario')),
    escopo_acesso           TEXT NOT NULL DEFAULT 'completo'
                            CHECK (escopo_acesso IN ('completo', 'so_apps')),
    estado                  TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado IN ('convite_pendente', 'ativa', 'suspensa')),
    origem_auth             TEXT NOT NULL DEFAULT 'local'
                            CHECK (origem_auth IN ('local', 'oidc')),
    senha_hash              TEXT CHECK (senha_hash IS NULL OR senha_hash LIKE '$argon2id$v=19$%'),
    totp_segredo_enc        TEXT CHECK (totp_segredo_enc IS NULL OR totp_segredo_enc LIKE 'v2:%'),
    totp_ativo              INTEGER NOT NULL DEFAULT 0 CHECK (totp_ativo IN (0, 1)),
    totp_ultimo_passo       INTEGER CHECK (totp_ultimo_passo IS NULL OR totp_ultimo_passo >= 0),
    totp_pendente_enc       TEXT CHECK (totp_pendente_enc IS NULL OR totp_pendente_enc LIKE 'v2:%'),
    totp_pendente_expira_em INTEGER,
    versao_seguranca        INTEGER NOT NULL DEFAULT 1 CHECK (versao_seguranca >= 1),
    epoca_aparelhos         INTEGER NOT NULL DEFAULT 1 CHECK (epoca_aparelhos >= 1),
    usuario_so              TEXT UNIQUE
                            CHECK (usuario_so IS NULL OR (length(usuario_so) BETWEEN 2 AND 32 AND usuario_so != 'root')),
    uid_so                  INTEGER UNIQUE CHECK (uid_so IS NULL OR uid_so >= 1000),
    area_ativa_id           TEXT,
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    desativado_em           INTEGER,
    CHECK (papel != 'administrador' OR escopo_acesso = 'completo'),
    CHECK (origem_auth != 'local' OR estado = 'convite_pendente' OR senha_hash IS NOT NULL),
    CHECK (totp_ativo = 0 OR totp_segredo_enc IS NOT NULL),
    CHECK (escopo_acesso != 'so_apps' OR (usuario_so IS NULL AND uid_so IS NULL AND area_ativa_id IS NULL)),
    CHECK ((estado = 'suspensa') = (desativado_em IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS auth_desafios (
    id                      TEXT PRIMARY KEY CHECK (length(id) >= 32),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'pre_2fa_web',
                                'pre_2fa_primeira_entrada',
                                'webauthn_registro',
                                'webauthn_login',
                                'admin_nivel3',
                                'titular_reauth'
                            )),
    pessoa                  TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    aparelho_origem_id      TEXT,
    sessao_web_hash         TEXT,
    origem_http             TEXT NOT NULL DEFAULT '',
    ip_prefixo              TEXT NOT NULL DEFAULT '',
    acao_codigo             TEXT,
    acao_hash_sha256        TEXT CHECK (acao_hash_sha256 IS NULL OR length(acao_hash_sha256) = 64),
    resumo_canonico_json    TEXT NOT NULL DEFAULT '{}',
    estado_webauthn_enc     TEXT CHECK (estado_webauthn_enc IS NULL OR estado_webauthn_enc LIKE 'v2:%'),
    tentativas              INTEGER NOT NULL DEFAULT 0 CHECK (tentativas BETWEEN 0 AND 5),
    estado                  TEXT NOT NULL DEFAULT 'aberto'
                            CHECK (estado IN ('aberto', 'consumido', 'queimado', 'expirado')),
    criado_em               INTEGER NOT NULL,
    expira_em               INTEGER NOT NULL,
    consumido_em            INTEGER,
    CHECK (expira_em > criado_em AND expira_em <= criado_em + 300),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth', 'webauthn_registro', 'webauthn_login')
           OR expira_em <= criado_em + 120),
    CHECK (tipo NOT IN ('admin_nivel3', 'titular_reauth')
           OR (pessoa IS NOT NULL AND acao_codigo IS NOT NULL AND acao_hash_sha256 IS NOT NULL)),
    CHECK (tipo NOT IN ('pre_2fa_web', 'webauthn_registro') OR pessoa IS NOT NULL),
    CHECK (estado != 'consumido' OR consumido_em IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS areas (
    id                  TEXT PRIMARY KEY
                        CHECK (length(id) BETWEEN 1 AND 63 AND id = lower(id) AND instr(id, '/') = 0 AND instr(id, '..') = 0),
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    raiz_rel            TEXT NOT NULL UNIQUE
                        CHECK (raiz_rel != '' AND substr(raiz_rel, 1, 1) != '/' AND instr(raiz_rel, '..') = 0 AND instr(raiz_rel, '\') = 0),
    arquivada           INTEGER NOT NULL DEFAULT 0 CHECK (arquivada IN (0, 1)),
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    descricao           TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    cor                 TEXT NOT NULL DEFAULT 'neutro'
                        CHECK (cor IN ('neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa')),
    grupo_so            TEXT NOT NULL DEFAULT '',
    politica_acesso     TEXT NOT NULL DEFAULT 'lista'
                        CHECK (politica_acesso IN ('lista', 'todos_membros', 'somente_admins')),
    dono_pessoa         TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    cota_bytes          INTEGER CHECK (cota_bytes IS NULL OR cota_bytes > 0),
    arquivada_em        INTEGER,
    arquivada_por       TEXT,
    etag                TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS areas_membros (
    area_id             TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    papel_area          TEXT NOT NULL CHECK (papel_area IN ('administrador', 'operador', 'somente_leitura')),
    adicionado_por      TEXT NOT NULL,
    adicionado_em       INTEGER NOT NULL,
    notificacoes_ativas INTEGER NOT NULL DEFAULT 1 CHECK (notificacoes_ativas IN (0, 1)),
    PRIMARY KEY (area_id, pessoa)
);

CREATE TABLE IF NOT EXISTS nos_usuarios_so (
    no_id               TEXT PRIMARY KEY CHECK (length(no_id) BETWEEN 1 AND 128),
    dono_pessoa         TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    usuario_so_fixado   TEXT NOT NULL CHECK (length(usuario_so_fixado) BETWEEN 1 AND 64),
    uid_so_fixado       INTEGER CHECK (uid_so_fixado IS NULL OR uid_so_fixado >= 1000),
    sistema_op          TEXT NOT NULL CHECK (sistema_op IN ('linux', 'windows', 'macos')),
    impressao_chave_no  TEXT NOT NULL,
    pareado_em          INTEGER NOT NULL,
    revogado_em         INTEGER
);

CREATE TABLE IF NOT EXISTS nos_autorizados_so (
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    autorizado_por      TEXT NOT NULL,
    autorizado_em       INTEGER NOT NULL,
    PRIMARY KEY (no_id, pessoa)
);

-- Forma oficial de `rotinas_so` (dono: 046-esquema-nucleo.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS `rotinas_so` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`slug` text NOT NULL,
	`nome` text NOT NULL,
	`descricao` text DEFAULT '' NOT NULL,
	`grupo` text DEFAULT '' NOT NULL,
	`modo` text DEFAULT 'script' NOT NULL,
	`cron` text NOT NULL,
	`fuso` text DEFAULT 'UTC' NOT NULL,
	`ligada` integer DEFAULT true NOT NULL,
	`teto_min` integer DEFAULT 30 NOT NULL,
	`cwd` text DEFAULT '' NOT NULL,
	`comando` text DEFAULT '' NOT NULL,
	`gate_cmd` text DEFAULT '' NOT NULL,
	`prompt` text DEFAULT '' NOT NULL,
	`funcionario_id` integer,
	`conversa_id` integer,
	`item_id` integer,
	`area_trabalho` text DEFAULT '' NOT NULL,
	`proxima_em` integer,
	`rodando_desde` integer,
	`execucao_atual` text DEFAULT '' NOT NULL,
	`ultimo_inicio` integer,
	`ultimo_fim` integer,
	`ultimo_estado` text DEFAULT '' NOT NULL,
	`ultimo_codigo` integer,
	`ultimo_resumo` text DEFAULT '' NOT NULL,
	`falhas_seguidas` integer DEFAULT 0 NOT NULL,
	`alarme_ativo` integer DEFAULT false NOT NULL,
	`total_execucoes` integer DEFAULT 0 NOT NULL,
	`total_vazias` integer DEFAULT 0 NOT NULL,
	`total_falhas` integer DEFAULT 0 NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, `gatilho_evento` text DEFAULT '' NOT NULL, `gatilho_filtro` text DEFAULT '{}' NOT NULL, `gatilho_espera_min` integer DEFAULT 1 NOT NULL, `webhook_hash` text DEFAULT '' NOT NULL, `webhook_dica` text DEFAULT '' NOT NULL, `gatilho_pendente` text DEFAULT '' NOT NULL, `ultimo_gatilho_em` integer, `total_gatilhos` integer DEFAULT 0 NOT NULL, `total_juntados` integer DEFAULT 0 NOT NULL, `modelo` text DEFAULT '' NOT NULL, `esforco` text DEFAULT '' NOT NULL, `aprov_exec` text DEFAULT '' NOT NULL, `aprov_prompt` text DEFAULT '' NOT NULL, `aprov_selo` text DEFAULT '' NOT NULL, `aprov_em` integer, `aprov_por` text DEFAULT '' NOT NULL, `aprov_legado` integer DEFAULT false NOT NULL, `gatilho_via` text DEFAULT '' NOT NULL, `executar_em` text DEFAULT 'vps' NOT NULL, `no_desktop_slug` text DEFAULT '' NOT NULL, `proposta` text DEFAULT '' NOT NULL);

-- Forma oficial de `agendados` (dono: 046-esquema-nucleo.sql); copiada verbatim do esquema oficial.
CREATE TABLE IF NOT EXISTS `agendados` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`email` text NOT NULL,
	`conversa_id` integer,
	`texto` text NOT NULL,
	`quando` integer NOT NULL,
	`repetir` integer DEFAULT 0 NOT NULL,
	`origem` text DEFAULT 'pessoa' NOT NULL,
	`estado` text DEFAULT 'agendado' NOT NULL,
	`area_trabalho` text DEFAULT '' NOT NULL,
	`vezes` integer DEFAULT 0 NOT NULL,
	`ultimo_em` integer,
	`item_id` integer,
	`cancelado_por` text DEFAULT '' NOT NULL,
	`criado_em` integer NOT NULL,
	`atualizado_em` integer NOT NULL
, funcionario_id INTEGER, `evento` text DEFAULT '' NOT NULL, `evento_filtro` text DEFAULT '{}' NOT NULL, `evento_sempre` integer DEFAULT true NOT NULL, `evento_espera_min` integer DEFAULT 0 NOT NULL, `evento_dados` text DEFAULT '' NOT NULL, `evento_pulados` integer DEFAULT 0 NOT NULL, `dias_semana` text DEFAULT '' NOT NULL, `modelo_tarefa` text DEFAULT '' NOT NULL, `esforco_tarefa` text DEFAULT '' NOT NULL);

CREATE TABLE IF NOT EXISTS push_preferencias (
    pessoa              TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    duvida              INTEGER NOT NULL DEFAULT 1 CHECK (duvida IN (0, 1)),
    permissao           INTEGER NOT NULL DEFAULT 1 CHECK (permissao IN (0, 1)),
    aviso               INTEGER NOT NULL DEFAULT 1 CHECK (aviso IN (0, 1)),
    entrega             INTEGER NOT NULL DEFAULT 1 CHECK (entrega IN (0, 1)),
    silencio_inicio_min INTEGER CHECK (silencio_inicio_min IS NULL OR silencio_inicio_min BETWEEN 0 AND 1439),
    silencio_fim_min    INTEGER CHECK (silencio_fim_min IS NULL OR silencio_fim_min BETWEEN 0 AND 1439),
    fuso_iana           TEXT NOT NULL DEFAULT 'UTC',
    atualizado_em       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS estados_leitura (
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    recurso_tipo        TEXT NOT NULL CHECK (recurso_tipo IN ('sessao', 'conversa', 'duvida', 'aviso', 'entrega', 'permissao')),
    recurso_id          TEXT NOT NULL CHECK (length(recurso_id) BETWEEN 1 AND 128),
    lido_ate_seq        INTEGER NOT NULL DEFAULT 0 CHECK (lido_ate_seq >= 0),
    atualizado_em       INTEGER NOT NULL,
    PRIMARY KEY (pessoa, recurso_tipo, recurso_id)
);

CREATE TABLE IF NOT EXISTS eventos_outbox (
    seq_global          INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id           INTEGER,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    criado_em           INTEGER NOT NULL,
    copiado_em          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_pendente ON eventos_outbox(seq_global) WHERE copiado_em IS NULL;
CREATE INDEX IF NOT EXISTS idx_eventos_outbox_copiado  ON eventos_outbox(copiado_em) WHERE copiado_em IS NOT NULL;

-- =============================================================================
-- CADERNO-6 v1.5 §6.1.B · Esquema SQLite Incremental em nucleo.db (10 tabelas)
-- =============================================================================

-- 1. Registro unificado de agendamentos (5 fontes: rotina_agente, agendado, script, app_timer, gatilho_webhook)
CREATE TABLE IF NOT EXISTS agenda_itens (
    id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    tipo                    TEXT NOT NULL CHECK (tipo IN (
                                'rotina_agente',
                                'agendado',
                                'script',
                                'app_timer',
                                'gatilho_webhook'
                            )),
    pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
    slug                    TEXT NOT NULL
                            CHECK (length(slug) BETWEEN 1 AND 64 AND slug = lower(slug) AND instr(slug, '/') = 0 AND instr(slug, '..') = 0),
    nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
    descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
    rotina_so_id            INTEGER REFERENCES rotinas_so(id) ON DELETE CASCADE,
    agendado_id             INTEGER REFERENCES agendados(id) ON DELETE CASCADE,
    app_slug                TEXT CHECK (app_slug IS NULL OR (length(app_slug) BETWEEN 1 AND 32 AND app_slug = lower(app_slug))),
    no_id                   TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
    dono_motor              TEXT NOT NULL DEFAULT 'novo'
                            CHECK (dono_motor IN ('novo', 'antigo', 'pausado')),
    ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
    suspensa_por            TEXT NOT NULL DEFAULT ''
                            CHECK (suspensa_por IN (
                                '', 'conta_suspensa', 'conta_so_apps', 'manual',
                                'erro_aprovacao', 'area_arquivada', 'freio', 'sem_acesso_area'
                            )),
    cron_expr               TEXT NOT NULL DEFAULT '',
    fuso                    TEXT NOT NULL DEFAULT 'UTC' CHECK (length(fuso) BETWEEN 1 AND 64),
    politica_misfire        TEXT NOT NULL DEFAULT 'pular'
                            CHECK (politica_misfire IN ('pular', 'executar_uma_vez', 'falhar_e_avisar')),
    tolerancia_misfire_s    INTEGER NOT NULL DEFAULT 300 CHECK (tolerancia_misfire_s BETWEEN 30 AND 86400),
    concorrencia            TEXT NOT NULL DEFAULT 'pular_se_rodando'
                            CHECK (concorrencia IN ('pular_se_rodando', 'enfileirar_um', 'cancelar_anterior')),
    teto_min                INTEGER NOT NULL DEFAULT 30 CHECK (teto_min BETWEEN 1 AND 240),
    politica_aviso          TEXT NOT NULL DEFAULT 'quando_precisar'
                            CHECK (politica_aviso IN ('quando_precisar', 'sempre', 'so_erro')),
    autoridade              TEXT NOT NULL DEFAULT 'rotina'
                            CHECK (autoridade IN ('rotina', 'app')),
    arquivo_md_rel          TEXT CHECK (
                                arquivo_md_rel IS NULL OR (
                                    arquivo_md_rel != ''
                                    AND substr(arquivo_md_rel, 1, 1) != '/'
                                    AND instr(arquivo_md_rel, '..') = 0
                                    AND instr(arquivo_md_rel, '\') = 0
                                )
                            ),
    arquivo_md_sha256       TEXT CHECK (arquivo_md_sha256 IS NULL OR length(arquivo_md_sha256) = 64),
    proxima_em              INTEGER,
    falhas_seguidas         INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
    etag                    TEXT NOT NULL DEFAULT '',
    criado_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    UNIQUE (pessoa, tipo, slug),
    CHECK (tipo != 'app_timer' OR (app_slug IS NOT NULL AND teto_min <= 60)),
    CHECK (tipo != 'gatilho_webhook' OR autoridade = 'app'),
    CHECK (arquivo_md_rel IS NULL OR tipo = 'rotina_agente')
);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_proxima  ON agenda_itens(dono_motor, ligada, suspensa_por, proxima_em);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_pessoa   ON agenda_itens(pessoa, tipo, ligada);
CREATE INDEX IF NOT EXISTS idx_agenda_itens_app      ON agenda_itens(app_slug, ligada) WHERE app_slug IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agenda_itens_area     ON agenda_itens(area_id) WHERE area_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agenda_itens_no       ON agenda_itens(no_id) WHERE no_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_bloqueia_so_apps_ins
BEFORE INSERT ON agenda_itens
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_bloqueia_so_apps_upd
BEFORE UPDATE OF pessoa ON agenda_itens
WHEN EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = NEW.pessoa AND escopo_acesso = 'so_apps')
BEGIN
    SELECT RAISE(ABORT, 'acesso.somente_apps');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_no_isolamento_a7_ins
BEFORE INSERT ON agenda_itens
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
     SELECT 1
       FROM nos_usuarios_so n
       JOIN auth_contas c ON c.pessoa = NEW.pessoa
      WHERE n.no_id = NEW.no_id
        AND n.revogado_em IS NULL
        AND c.estado = 'ativa'
        AND c.escopo_acesso = 'completo'
        AND (
            NEW.pessoa = n.dono_pessoa
            OR (
                EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                AND c.usuario_so IS NOT NULL
                AND c.usuario_so = n.usuario_so_fixado
            )
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_no_isolamento_a7_upd
BEFORE UPDATE OF pessoa, no_id ON agenda_itens
WHEN NEW.no_id IS NOT NULL
 AND NOT EXISTS (
     SELECT 1
       FROM nos_usuarios_so n
       JOIN auth_contas c ON c.pessoa = NEW.pessoa
      WHERE n.no_id = NEW.no_id
        AND n.revogado_em IS NULL
        AND c.estado = 'ativa'
        AND c.escopo_acesso = 'completo'
        AND (
            NEW.pessoa = n.dono_pessoa
            OR (
                EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                AND c.usuario_so IS NOT NULL
                AND c.usuario_so = n.usuario_so_fixado
            )
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_app_timers_limite
BEFORE INSERT ON agenda_itens
WHEN NEW.tipo = 'app_timer'
 AND NEW.ligada = 1
 AND NOT EXISTS (
     SELECT 1 FROM agenda_itens
      WHERE id = NEW.id
         OR (pessoa = NEW.pessoa AND tipo = NEW.tipo AND slug = NEW.slug)
 )
 AND (SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = NEW.app_slug AND ligada = 1) >= 10
BEGIN
    SELECT RAISE(ABORT, 'app_timer.limite_por_app');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_app_timers_limite_upd
BEFORE UPDATE OF tipo, app_slug, ligada ON agenda_itens
WHEN NEW.tipo = 'app_timer'
 AND NEW.ligada = 1
 AND (
     OLD.tipo != 'app_timer'
     OR COALESCE(OLD.app_slug, '') != COALESCE(NEW.app_slug, '')
     OR OLD.ligada != 1
 )
 AND (SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = NEW.app_slug AND ligada = 1 AND id != OLD.id) >= 10
BEGIN
    SELECT RAISE(ABORT, 'app_timer.limite_por_app');
END;

-- 2. Especificação executável e aprovação Nível 3 + selo HMAC-SHA256
CREATE TABLE IF NOT EXISTS agenda_scripts (
    item_id                 TEXT PRIMARY KEY REFERENCES agenda_itens(id) ON DELETE CASCADE,
    modo_exec               TEXT NOT NULL CHECK (modo_exec IN ('argv', 'shell')),
    executavel              TEXT NOT NULL DEFAULT '',
    args_json               TEXT NOT NULL DEFAULT '[]',
    comando_shell           TEXT NOT NULL DEFAULT '',
    cwd_rel                 TEXT NOT NULL DEFAULT ''
                            CHECK (substr(cwd_rel, 1, 1) != '/' AND instr(cwd_rel, '..') = 0 AND instr(cwd_rel, '\') = 0),
    env_nao_secreto_json    TEXT NOT NULL DEFAULT '{}',
    chaves_refs_json        TEXT NOT NULL DEFAULT '[]',
    codigo_vazia            INTEGER CHECK (codigo_vazia IS NULL OR codigo_vazia BETWEEN 1 AND 255),
    estado_aprovacao        TEXT NOT NULL DEFAULT 'pendente_n3'
                            CHECK (estado_aprovacao IN ('pendente_n3', 'aprovado', 'revogado')),
    hash_exec_sha256        TEXT NOT NULL CHECK (length(hash_exec_sha256) = 64),
    aprov_selo_hmac         TEXT CHECK (aprov_selo_hmac IS NULL OR length(aprov_selo_hmac) = 64),
    aprovado_por            TEXT REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
    desafio_n3_id           TEXT REFERENCES auth_desafios(id) ON DELETE SET NULL,
    desafio_n3_hash         TEXT CHECK (desafio_n3_hash IS NULL OR length(desafio_n3_hash) = 64),
    aprovado_em             INTEGER,
    atualizado_em           INTEGER NOT NULL,
    CHECK (
        (modo_exec = 'argv'  AND executavel != '' AND comando_shell = '') OR
        (modo_exec = 'shell' AND comando_shell != '')
    ),
    CHECK (
        estado_aprovacao != 'aprovado' OR (
            aprov_selo_hmac IS NOT NULL
            AND aprovado_por IS NOT NULL
            AND desafio_n3_hash IS NOT NULL
            AND aprovado_em IS NOT NULL
        )
    )
);

CREATE TRIGGER IF NOT EXISTS trg_agenda_itens_protege_script_aprovado_upd
BEFORE UPDATE OF pessoa, area_id, no_id ON agenda_itens
WHEN (
    NEW.pessoa != OLD.pessoa
    OR COALESCE(NEW.area_id, '') != COALESCE(OLD.area_id, '')
    OR COALESCE(NEW.no_id, '') != COALESCE(OLD.no_id, '')
)
 AND EXISTS (
     SELECT 1 FROM agenda_scripts s
      WHERE s.item_id = OLD.id
        AND s.estado_aprovacao = 'aprovado'
 )
BEGIN
    SELECT RAISE(ABORT, 'script.reaprovacao_nivel3_obrigatoria');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_scripts_aprovador_admin_ins
BEFORE INSERT ON agenda_scripts
WHEN NEW.estado_aprovacao = 'aprovado'
 AND (
     NEW.desafio_n3_id IS NULL
     OR NOT EXISTS (
         SELECT 1
           FROM auth_contas c
           JOIN auth_desafios d ON d.id = NEW.desafio_n3_id
          WHERE c.pessoa = NEW.aprovado_por
            AND c.papel = 'administrador'
            AND c.escopo_acesso = 'completo'
            AND c.estado = 'ativa'
            AND d.tipo = 'admin_nivel3'
            AND d.estado = 'consumido'
            AND d.pessoa = NEW.aprovado_por
            AND d.acao_hash_sha256 = NEW.desafio_n3_hash
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'script.aprovacao_nivel3_obrigatoria');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_scripts_aprovador_admin_upd
BEFORE UPDATE OF estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, desafio_n3_id, desafio_n3_hash ON agenda_scripts
WHEN NEW.estado_aprovacao = 'aprovado'
 AND NOT (
     OLD.estado_aprovacao = 'aprovado'
     AND OLD.desafio_n3_id IS NOT NULL
     AND NEW.desafio_n3_id IS NULL
     AND NEW.desafio_n3_hash = OLD.desafio_n3_hash
     AND NEW.hash_exec_sha256 = OLD.hash_exec_sha256
     AND NEW.aprov_selo_hmac = OLD.aprov_selo_hmac
     AND NEW.aprovado_por = OLD.aprovado_por
 )
 AND (
     NEW.desafio_n3_id IS NULL
     OR NOT EXISTS (
         SELECT 1
           FROM auth_contas c
           JOIN auth_desafios d ON d.id = NEW.desafio_n3_id
          WHERE c.pessoa = NEW.aprovado_por
            AND c.papel = 'administrador'
            AND c.escopo_acesso = 'completo'
            AND c.estado = 'ativa'
            AND d.tipo = 'admin_nivel3'
            AND d.estado = 'consumido'
            AND d.pessoa = NEW.aprovado_por
            AND d.acao_hash_sha256 = NEW.desafio_n3_hash
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'script.aprovacao_nivel3_obrigatoria');
END;

-- 3. Cerca A6: lease atômico com fencing_token monotônico e fila persistente enfileirar_um
CREATE TABLE IF NOT EXISTS agenda_leases (
    item_id                     TEXT PRIMARY KEY REFERENCES agenda_itens(id) ON DELETE CASCADE,
    fencing_token               INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado                      TEXT NOT NULL DEFAULT 'livre' CHECK (estado IN ('livre', 'ativo')),
    detentor_id                 TEXT NOT NULL DEFAULT '',
    execucao_id                 TEXT,
    adquirido_em                INTEGER,
    heartbeat_em                INTEGER,
    lease_expira_em             INTEGER,
    disparo_enfileirado_em      INTEGER,
    disparo_enfileirado_chave   TEXT CHECK (
                                    disparo_enfileirado_chave IS NULL
                                    OR length(disparo_enfileirado_chave) BETWEEN 4 AND 160
                                ),
    CHECK (
        (estado = 'livre' AND detentor_id = '' AND execucao_id IS NULL) OR
        (estado = 'ativo' AND detentor_id != '' AND execucao_id IS NOT NULL AND adquirido_em IS NOT NULL AND lease_expira_em > adquirido_em)
    ),
    CHECK ((disparo_enfileirado_em IS NULL) = (disparo_enfileirado_chave IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_agenda_leases_expira      ON agenda_leases(estado, lease_expira_em);
CREATE INDEX IF NOT EXISTS idx_agenda_leases_enfileirado ON agenda_leases(disparo_enfileirado_em)
    WHERE disparo_enfileirado_em IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_agenda_leases_fencing_monotonico
BEFORE UPDATE OF fencing_token, estado, detentor_id, execucao_id, lease_expira_em ON agenda_leases
WHEN NEW.fencing_token < OLD.fencing_token
  OR (
      NEW.estado = 'ativo'
      AND (
          OLD.estado != 'ativo'
          OR COALESCE(NEW.execucao_id, '') != COALESCE(OLD.execucao_id, '')
          OR NEW.detentor_id != OLD.detentor_id
      )
      AND NEW.fencing_token <= OLD.fencing_token
  )
  OR (
      OLD.estado = 'ativo'
      AND NEW.estado = 'ativo'
      AND NEW.detentor_id = OLD.detentor_id
      AND COALESCE(NEW.execucao_id, '') = COALESCE(OLD.execucao_id, '')
      AND COALESCE(NEW.lease_expira_em, 0) < COALESCE(OLD.lease_expira_em, 0)
      AND NEW.fencing_token <= OLD.fencing_token
  )
BEGIN
    SELECT RAISE(ABORT, 'agenda.fencing_regressivo');
END;

CREATE TRIGGER IF NOT EXISTS trg_agenda_leases_bloqueia_del_ativo
BEFORE DELETE ON agenda_leases
WHEN EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id)
BEGIN
    SELECT RAISE(ABORT, 'agenda.lease_delete_proibido');
END;

-- 4. Histórico transacional de execuções com chave de disparo única por janela
CREATE TABLE IF NOT EXISTS agenda_execucoes_hist (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    item_id             TEXT NOT NULL REFERENCES agenda_itens(id) ON DELETE CASCADE,
    chave_disparo       TEXT NOT NULL CHECK (length(chave_disparo) BETWEEN 4 AND 160),
    fencing_token       INTEGER NOT NULL CHECK (fencing_token >= 1),
    origem_disparo      TEXT NOT NULL CHECK (origem_disparo IN (
                            'cron', 'manual', 'evento', 'webhook',
                            'misfire', 'retomada_limite', 'retomada_no', 'app_timer'
                        )),
    autoridade          TEXT NOT NULL DEFAULT 'rotina' CHECK (autoridade IN ('rotina', 'app')),
    estado              TEXT NOT NULL DEFAULT 'rodando' CHECK (estado IN (
                            'rodando', 'ok', 'vazia', 'falhou', 'timeout',
                            'cancelada', 'pulada_atraso', 'interrompida', 'sem_aprovacao'
                        )),
    codigo_saida        INTEGER,
    juntados            INTEGER NOT NULL DEFAULT 1 CHECK (juntados >= 1),
    sessao_id           TEXT,
    no_id               TEXT,
    resumo_redigido     TEXT NOT NULL DEFAULT '' CHECK (length(CAST(resumo_redigido AS BLOB)) <= 8192),
    aviso_emitido       INTEGER NOT NULL DEFAULT 0 CHECK (aviso_emitido IN (0, 1)),
    inicio_em           INTEGER NOT NULL,
    fim_em              INTEGER,
    duracao_ms          INTEGER CHECK (duracao_ms IS NULL OR duracao_ms >= 0),
    UNIQUE (item_id, chave_disparo),
    CHECK (origem_disparo != 'webhook' OR autoridade = 'app'),
    CHECK (fim_em IS NULL OR fim_em >= inicio_em)
);
CREATE INDEX IF NOT EXISTS idx_agenda_exec_item_inicio ON agenda_execucoes_hist(item_id, inicio_em DESC);
CREATE INDEX IF NOT EXISTS idx_agenda_exec_estado      ON agenda_execucoes_hist(estado, inicio_em);

-- 5. Central unificada de avisos
CREATE TABLE IF NOT EXISTS avisos_central (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    ref_push            TEXT NOT NULL UNIQUE CHECK (length(ref_push) >= 32),
    destinatario        TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    area_id             TEXT REFERENCES areas(id) ON DELETE SET NULL,
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'rotina', 'script', 'sistema', 'seguranca', 'app', 'pessoa', 'limite', 'espera_no'
                        )),
    origem_id           TEXT NOT NULL DEFAULT '',
    categoria_push      TEXT NOT NULL DEFAULT 'aviso' CHECK (categoria_push IN ('duvida', 'permissao', 'aviso', 'entrega')),
    gravidade           TEXT NOT NULL DEFAULT 'info' CHECK (gravidade IN ('info', 'atencao', 'critico')),
    chave_dedupe        TEXT NOT NULL DEFAULT '' CHECK (length(chave_dedupe) <= 128),
    titulo              TEXT NOT NULL CHECK (length(titulo) BETWEEN 1 AND 140),
    detalhe             TEXT NOT NULL DEFAULT '' CHECK (length(detalhe) <= 300),
    rota_destino        TEXT NOT NULL DEFAULT ''
                        CHECK (
                            rota_destino = '' OR (
                                substr(rota_destino, 1, 1) = '/'
                                AND substr(rota_destino, 1, 2) != '//'
                                AND instr(rota_destino, '\') = 0
                            )
                        ),
    sinais_texto_json   TEXT NOT NULL DEFAULT '[]',
    ocorrencias         INTEGER NOT NULL DEFAULT 1 CHECK (ocorrencias >= 1),
    lido_em             INTEGER,
    ultimo_push_em      INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_avisos_dest_lido   ON avisos_central(destinatario, lido_em, atualizado_em DESC);
CREATE INDEX IF NOT EXISTS idx_avisos_dedupe      ON avisos_central(destinatario, origem_tipo, origem_id, chave_dedupe, lido_em)
    WHERE chave_dedupe != '';

-- 6. Contadores de avisos mantidos na escrita (zero COUNT(*) em leitura de tela)
CREATE TABLE IF NOT EXISTS avisos_contadores (
    pessoa              TEXT PRIMARY KEY REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    nao_lidos_total     INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_total >= 0),
    nao_lidos_rotinas   INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_rotinas >= 0),
    nao_lidos_criticos  INTEGER NOT NULL DEFAULT 0 CHECK (nao_lidos_criticos >= 0),
    atualizado_em       INTEGER NOT NULL
);

-- 7. Estado de cota independente por (escopo_conta, dono_pessoa?, provedor, conta_id, grupo_cota)
CREATE TABLE IF NOT EXISTS agentes_cotas_estado (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    escopo_conta            TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
    dono_pessoa             TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor                TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id                TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota              TEXT NOT NULL DEFAULT 'padrao'
                            CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    apelido_conta           TEXT NOT NULL DEFAULT '' CHECK (length(apelido_conta) <= 60),
    estado_conta            TEXT NOT NULL DEFAULT 'ativa'
                            CHECK (estado_conta IN ('ativa', 'login_vencido', 'verificacao_pendente', 'pausada', 'indisponivel')),
    estado_grupo            TEXT NOT NULL DEFAULT 'livre'
                            CHECK (estado_grupo IN ('livre', 'aviso_80', 'limitado_5h', 'limitado_semanal', 'credito_aparte')),
    uso_5h_pct              REAL NOT NULL DEFAULT 0.0 CHECK (uso_5h_pct >= 0.0 AND uso_5h_pct <= 100.0),
    volta_5h_em             INTEGER,
    uso_semanal_pct         REAL NOT NULL DEFAULT 0.0 CHECK (uso_semanal_pct >= 0.0 AND uso_semanal_pct <= 100.0),
    volta_semanal_em        INTEGER,
    volta_efetiva_em        INTEGER,
    ultimo_erro_codigo      TEXT NOT NULL DEFAULT '',
    verificacao_reteste_em  INTEGER,
    medido_em               INTEGER NOT NULL,
    atualizado_em           INTEGER NOT NULL,
    fonte_ultima_marca      TEXT NOT NULL DEFAULT 'erro_turno'
                            CHECK (fonte_ultima_marca IN ('erro_turno', 'leitura_uso')),
    marca_erro_em           INTEGER,
    medido_5h_em            INTEGER,
    medido_semanal_em       INTEGER,
    CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)),
    CHECK (estado_grupo NOT IN ('limitado_5h', 'limitado_semanal') OR volta_efetiva_em IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_cotas_pessoal
    ON agentes_cotas_estado(dono_pessoa, provedor, conta_id, grupo_cota)
    WHERE escopo_conta = 'pessoal';
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_cotas_time
    ON agentes_cotas_estado(provedor, conta_id, grupo_cota)
    WHERE escopo_conta = 'time';
CREATE INDEX IF NOT EXISTS idx_ag_cotas_prov_grupo
    ON agentes_cotas_estado(escopo_conta, dono_pessoa, provedor, grupo_cota, estado_grupo);
CREATE INDEX IF NOT EXISTS idx_ag_cotas_volta
    ON agentes_cotas_estado(volta_efetiva_em) WHERE volta_efetiva_em IS NOT NULL;

-- 8. Espera e retomada automática no limite (AGT-22 + EP12-05)
CREATE TABLE IF NOT EXISTS agenda_esperas_limite (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id            TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota          TEXT NOT NULL DEFAULT 'padrao'
                        CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN (
                            'limitado_5h', 'limitado_semanal', 'todos_grupos_limitados', 'limitado_modelo'
                        )),
    modelo              TEXT CHECK (modelo IS NULL OR length(modelo) BETWEEN 1 AND 128),
    volta_em            INTEGER NOT NULL,
    retomar_em          INTEGER NOT NULL,
    tentativas          INTEGER NOT NULL DEFAULT 0,
    max_tentativas      INTEGER NOT NULL DEFAULT 5 CHECK (max_tentativas BETWEEN 1 AND 5),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'retomando', 'concluida', 'cancelada_manual', 'esgotada', 'suspensa_conta')),
    ultimo_disparo_em   INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    cancelado_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (motivo_limite != 'limitado_modelo' OR modelo IS NOT NULL),
    CHECK (retomar_em >= volta_em + 120),
    CHECK (tentativas BETWEEN 0 AND max_tentativas),
    CHECK (estado != 'retomando' OR fencing_token >= 1),
    CHECK (estado != 'cancelada_manual' OR cancelado_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_esp_lim_retomar ON agenda_esperas_limite(estado, retomar_em);
CREATE INDEX IF NOT EXISTS idx_esp_lim_sessao  ON agenda_esperas_limite(sessao_id, estado) WHERE sessao_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_esp_lim_pessoa  ON agenda_esperas_limite(pessoa, estado);
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_sessao_ativa
    ON agenda_esperas_limite(sessao_id)
    WHERE sessao_id IS NOT NULL AND estado IN ('aguardando', 'retomando');
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_item_ativo
    ON agenda_esperas_limite(item_id)
    WHERE item_id IS NOT NULL AND estado IN ('aguardando', 'retomando');

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_teto_5
BEFORE UPDATE OF tentativas, estado, fencing_token ON agenda_esperas_limite
WHEN NEW.tentativas < OLD.tentativas
  OR NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') AND NEW.estado != OLD.estado)
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.transicao_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_bloqueia_del
BEFORE DELETE ON agenda_esperas_limite
WHEN (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') OR OLD.fencing_token > 0 OR OLD.tentativas > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.delete_proibido');
END;

-- 9. Espera por computador / nó pareado (PC-10 + isolamento A7)
CREATE TABLE IF NOT EXISTS agenda_esperas_no (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    no_id               TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
    usuario_so_esperado TEXT NOT NULL CHECK (length(usuario_so_esperado) BETWEEN 1 AND 64),
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    motivo              TEXT NOT NULL CHECK (length(motivo) BETWEEN 1 AND 500),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no', 'suspensa_conta')),
    criado_em           INTEGER NOT NULL,
    expira_em           INTEGER NOT NULL,
    acordada_em         INTEGER,
    resolvida_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (expira_em >= criado_em + 43200 AND expira_em <= criado_em + 259200),
    CHECK (estado != 'acordada' OR acordada_em IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_esp_no_aguardando ON agenda_esperas_no(no_id, estado, expira_em);
CREATE INDEX IF NOT EXISTS idx_esp_no_pessoa     ON agenda_esperas_no(pessoa, estado);

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_isolamento_a7_ins
BEFORE INSERT ON agenda_esperas_no
WHEN NOT EXISTS (
    SELECT 1
      FROM nos_usuarios_so n
      JOIN auth_contas c ON c.pessoa = NEW.pessoa
     WHERE n.no_id = NEW.no_id
       AND n.revogado_em IS NULL
       AND n.usuario_so_fixado = NEW.usuario_so_esperado
       AND c.estado = 'ativa'
       AND c.escopo_acesso = 'completo'
       AND (
           NEW.pessoa = n.dono_pessoa
           OR (
               EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
               AND c.usuario_so IS NOT NULL
               AND c.usuario_so = n.usuario_so_fixado
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_isolamento_a7_upd
BEFORE UPDATE OF pessoa, no_id, usuario_so_esperado, fencing_token, estado ON agenda_esperas_no
WHEN NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no') AND NEW.estado != OLD.estado)
  OR (
      NEW.estado IN ('aguardando', 'acordada')
      AND NOT EXISTS (
          SELECT 1
            FROM nos_usuarios_so n
            JOIN auth_contas c ON c.pessoa = NEW.pessoa
           WHERE n.no_id = NEW.no_id
             AND n.revogado_em IS NULL
             AND n.usuario_so_fixado = NEW.usuario_so_esperado
             AND c.estado = 'ativa'
             AND c.escopo_acesso = 'completo'
             AND (
                 NEW.pessoa = n.dono_pessoa
                 OR (
                     EXISTS (SELECT 1 FROM nos_autorizados_so a WHERE a.no_id = n.no_id AND a.pessoa = NEW.pessoa)
                     AND c.usuario_so IS NOT NULL
                     AND c.usuario_so = n.usuario_so_fixado
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'no.isolamento_usuario_so');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_no_bloqueia_del
BEFORE DELETE ON agenda_esperas_no
WHEN (OLD.estado IN ('acordada', 'expirada', 'cancelada_manual', 'seguiu_sem_no') OR OLD.fencing_token > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND EXISTS (SELECT 1 FROM nos_usuarios_so WHERE no_id = OLD.no_id)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_no.delete_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps_agenda
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM agenda_itens WHERE pessoa = NEW.pessoa AND ligada = 1 AND suspensa_por = '')
     OR EXISTS (
         SELECT 1
           FROM agenda_leases l
           JOIN agenda_itens i ON i.id = l.item_id
          WHERE i.pessoa = NEW.pessoa
            AND l.estado = 'ativo'
     )
     OR EXISTS (SELECT 1 FROM agenda_esperas_limite WHERE pessoa = NEW.pessoa AND estado IN ('aguardando', 'retomando'))
     OR EXISTS (SELECT 1 FROM agenda_esperas_no WHERE pessoa = NEW.pessoa AND estado = 'aguardando')
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_agenda_ativa');
END;

-- 10. Controle de idempotência da importação e lotes da virada N6 (C6-25, C6-27)
CREATE TABLE IF NOT EXISTS agenda_migracao_estado (
    origem_tipo         TEXT NOT NULL CHECK (origem_tipo IN (
                            'rotina_md', 'rotina_so', 'script_crontab', 'agendado', 'app_timer', 'webhook'
                        )),
    origem_chave        TEXT NOT NULL CHECK (length(origem_chave) BETWEEN 1 AND 160),
    item_id             TEXT NOT NULL REFERENCES agenda_itens(id) ON DELETE CASCADE,
    lote_virada         INTEGER NOT NULL DEFAULT 0 CHECK (lote_virada BETWEEN 0 AND 3),
    hash_origem_sha256  TEXT NOT NULL CHECK (length(hash_origem_sha256) = 64),
    importado_em        INTEGER NOT NULL,
    PRIMARY KEY (origem_tipo, origem_chave)
);
CREATE INDEX IF NOT EXISTS idx_agenda_mig_lote ON agenda_migracao_estado(lote_virada, item_id);
"#;

/// Bloco separado pós-`CADERNO-10` `§7.1.B` (`CADERNO-6` v1.5 `§6.1.C` — `EP10-13` + `EP12-05`):
/// `4` gatilhos sobre `agentes_cotas_estado` e a 11ª tabela de `nucleo.db`
/// (`agentes_modelos_restricoes` + `2` índices únicos parciais).
///
/// Aplicar SOMENTE após `agentes_contas` existir e após a guarda de linhas órfãs
/// ([`aplicar_esquema_nucleo_c6_pos_c10`]).
pub const DDL_NUCLEO_C6_POS_C10: &str = r#"
CREATE TRIGGER IF NOT EXISTS trg_cotas_conta_registrada_ins
BEFORE INSERT ON agentes_cotas_estado
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas a
     WHERE a.conta_id = NEW.conta_id AND a.provedor = NEW.provedor
       AND a.escopo_conta = NEW.escopo_conta AND a.dono_pessoa IS NEW.dono_pessoa
)
BEGIN
    SELECT RAISE(ABORT, 'cota.conta_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_conta_registrada_upd
BEFORE UPDATE OF escopo_conta, dono_pessoa, provedor, conta_id ON agentes_cotas_estado
WHEN NOT EXISTS (
    SELECT 1 FROM agentes_contas a
     WHERE a.conta_id = NEW.conta_id AND a.provedor = NEW.provedor
       AND a.escopo_conta = NEW.escopo_conta AND a.dono_pessoa IS NEW.dono_pessoa
)
BEGIN
    SELECT RAISE(ABORT, 'cota.conta_inexistente');
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_nasce_como_a_conta
AFTER INSERT ON agentes_cotas_estado
BEGIN
    UPDATE agentes_cotas_estado
       SET estado_conta  = (SELECT a.estado_conta FROM agentes_contas a WHERE a.conta_id = NEW.conta_id),
           apelido_conta = (SELECT a.apelido FROM agentes_contas a WHERE a.conta_id = NEW.conta_id)
     WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_cotas_estado_da_conta_upd
BEFORE UPDATE OF estado_conta, apelido_conta, conta_id ON agentes_cotas_estado
WHEN EXISTS (SELECT 1 FROM agentes_contas a
              WHERE a.conta_id = NEW.conta_id
                AND (a.estado_conta != NEW.estado_conta OR a.apelido != NEW.apelido_conta))
BEGIN
    SELECT RAISE(ABORT, 'cota.estado_divergente');
END;

CREATE TABLE IF NOT EXISTS agentes_modelos_restricoes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    escopo_conta    TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
    dono_pessoa     TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    provedor        TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id        TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64)
                    REFERENCES agentes_contas(conta_id) ON DELETE CASCADE,
    grupo_cota      TEXT NOT NULL DEFAULT 'padrao'
                    CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    modelo          TEXT NOT NULL CHECK (length(modelo) BETWEEN 1 AND 128),
    motivo          TEXT NOT NULL CHECK (motivo IN ('credito_aparte', 'limitado_modelo')),
    volta_em        INTEGER,
    medido_em       INTEGER NOT NULL,
    atualizado_em   INTEGER NOT NULL,
    CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)),
    CHECK (motivo != 'limitado_modelo' OR volta_em IS NOT NULL),
    CHECK (motivo != 'credito_aparte' OR volta_em IS NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_mod_rest_pessoal
    ON agentes_modelos_restricoes(dono_pessoa, provedor, conta_id, modelo)
    WHERE escopo_conta = 'pessoal';
CREATE UNIQUE INDEX IF NOT EXISTS uq_ag_mod_rest_time
    ON agentes_modelos_restricoes(provedor, conta_id, modelo)
    WHERE escopo_conta = 'time';
"#;

/// Esquema SQLite incremental canônico do Caderno 6 em `eventos.db` (`§6.2`, idempotente `2x`,
/// append-only, compatível 1:1 com `001-esquema-eventos.sql` + `003-eventos-consumo.sql`).
pub const DDL_EVENTOS_C6: &str = r#"
CREATE TABLE IF NOT EXISTS registro (
    id      INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    email   TEXT NOT NULL,
    via     TEXT NOT NULL,
    acao    TEXT NOT NULL,
    alvo    TEXT NOT NULL DEFAULT '',
    detalhe TEXT NOT NULL DEFAULT '',
    em      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS registro_em ON registro(em);

CREATE TRIGGER IF NOT EXISTS trg_registro_imutavel_upd
BEFORE UPDATE ON registro
BEGIN
    SELECT RAISE(ABORT, 'auditoria.registro_somente_acrescimo');
END;

CREATE TABLE IF NOT EXISTS eventos_consumo (
    seq_global          INTEGER PRIMARY KEY,
    evento_id           INTEGER UNIQUE,
    sessao_id           TEXT NOT NULL DEFAULT '',
    no_id               TEXT NOT NULL DEFAULT '',
    area_id             TEXT NOT NULL DEFAULT '',
    pessoa              TEXT NOT NULL DEFAULT '',
    nome                TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 128),
    hora                TEXT NOT NULL DEFAULT '',
    envelope_json       TEXT NOT NULL,
    tamanho_bytes       INTEGER NOT NULL DEFAULT 0 CHECK (tamanho_bytes >= 0),
    criado_em           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_ev  ON eventos_consumo(sessao_id, evento_id) WHERE sessao_id != '' AND evento_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ev_consumo_sessao_seq ON eventos_consumo(sessao_id, seq_global) WHERE sessao_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_no_seq     ON eventos_consumo(no_id, seq_global) WHERE no_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_area_seq   ON eventos_consumo(area_id, seq_global) WHERE area_id != '';
CREATE INDEX IF NOT EXISTS idx_ev_consumo_criado     ON eventos_consumo(criado_em, seq_global);

CREATE TABLE IF NOT EXISTS eventos_consumo_meta (
    id                          INTEGER PRIMARY KEY CHECK (id = 1),
    total_bytes                 INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    total_linhas                INTEGER NOT NULL DEFAULT 0 CHECK (total_linhas >= 0),
    ultimo_evento_id            INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_evento_id >= 0),
    ultimo_auditoria_outbox_id  INTEGER NOT NULL DEFAULT 0 CHECK (ultimo_auditoria_outbox_id >= 0)
);

INSERT INTO eventos_consumo_meta (id, total_bytes, total_linhas, ultimo_evento_id, ultimo_auditoria_outbox_id)
VALUES (1, 0, 0, 0, 0)
ON CONFLICT(id) DO NOTHING;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_ins
AFTER INSERT ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = total_bytes + NEW.tamanho_bytes,
           total_linhas = total_linhas + 1,
           ultimo_evento_id = CASE
               WHEN NEW.evento_id IS NOT NULL AND NEW.evento_id > ultimo_evento_id THEN NEW.evento_id
               ELSE ultimo_evento_id
           END
     WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_ev_consumo_meta_del
AFTER DELETE ON eventos_consumo
BEGIN
    UPDATE eventos_consumo_meta
       SET total_bytes = CASE
               WHEN total_bytes >= OLD.tamanho_bytes THEN total_bytes - OLD.tamanho_bytes
               ELSE 0
           END,
           total_linhas = CASE
               WHEN total_linhas > 0 THEN total_linhas - 1
               ELSE 0
           END
     WHERE id = 1;
END;

CREATE TABLE IF NOT EXISTS push_entregas (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    inscricao_id        TEXT NOT NULL,
    pessoa              TEXT NOT NULL,
    canal               TEXT NOT NULL CHECK (canal IN ('apns', 'fcm', 'web_push')),
    categoria           TEXT NOT NULL CHECK (categoria IN ('duvida', 'permissao', 'aviso', 'entrega', 'leitura')),
    ref_opaca           TEXT NOT NULL CHECK (length(ref_opaca) >= 16),
    estado              TEXT NOT NULL CHECK (estado IN ('enviado', 'falha_temporaria', 'removido_410', 'suprimido')),
    codigo_http         INTEGER,
    criado_em           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_entregas_criado ON push_entregas(criado_em);
CREATE INDEX IF NOT EXISTS idx_push_entregas_pessoa ON push_entregas(pessoa, criado_em);

-- =============================================================================
-- CADERNO-6 §6.2 · 2 tabelas append-only próprias do Caderno 6 em eventos.db
-- =============================================================================

CREATE TABLE IF NOT EXISTS agenda_execucoes_log (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    execucao_id             TEXT NOT NULL UNIQUE CHECK (length(execucao_id) BETWEEN 8 AND 64),
    item_id                 TEXT NOT NULL,
    pessoa                  TEXT NOT NULL,
    fencing_token           INTEGER NOT NULL CHECK (fencing_token >= 1),
    stdout_stderr_redigido  TEXT NOT NULL DEFAULT '' CHECK (length(CAST(stdout_stderr_redigido AS BLOB)) <= 262144),
    bytes_totais            INTEGER NOT NULL DEFAULT 0 CHECK (bytes_totais >= 0),
    truncado                INTEGER NOT NULL DEFAULT 0 CHECK (truncado IN (0, 1)),
    segredos_redigidos_qtd  INTEGER NOT NULL DEFAULT 0 CHECK (segredos_redigidos_qtd >= 0),
    sinais_texto_json       TEXT NOT NULL DEFAULT '[]',
    gravado_em              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agenda_log_item_em ON agenda_execucoes_log(item_id, gravado_em DESC);
CREATE INDEX IF NOT EXISTS idx_agenda_log_em      ON agenda_execucoes_log(gravado_em);

CREATE TABLE IF NOT EXISTS agenda_wrappers_telemetria (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    wrapper_tipo    TEXT NOT NULL CHECK (wrapper_tipo IN ('cron', 'aviso', 'dreno_aviso_arquivo')),
    chamador_resumo TEXT NOT NULL DEFAULT '' CHECK (length(chamador_resumo) <= 160),
    pessoa          TEXT NOT NULL,
    em              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agenda_wrap_tipo_em ON agenda_wrappers_telemetria(wrapper_tipo, em DESC);
"#;

// =============================================================================
// Abertura de pool, aplicação idempotente de esquemas, upgrade v1.4->v1.5 e integridade
// =============================================================================

/// Abre um `SqlitePool` configurado conforme `C6-29`: `WAL`, `busy_timeout = 15 s`,
/// `PRAGMA foreign_keys = ON` e `PRAGMA recursive_triggers = ON`.
pub async fn abrir_pool_sqlite_c6(
    caminho: &Path,
    max_conexoes: u32,
) -> Result<SqlitePool, ErroRepositorioC6> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");

    SqlitePoolOptions::new()
        .max_connections(max_conexoes.max(1))
        .after_release(|conn, _meta| Box::pin(async move { Ok(!conn.is_in_transaction()) }))
        .connect_with(opcoes)
        .await
        .map_err(mapear_erro_sqlx)
}

/// Recusa o DDL embutido em banco oficial (`PRAGMA user_version != 0` ou tabela sentinela do
/// caminho oficial presente, ver `nucleo_fundacao::esquema::motivo_banco_oficial`): o esquema oficial vem só
/// das migrações versionadas da fundação (`nucleo_fundacao::esquema`). O DDL embutido serve
/// apenas ao caminho de teste isolado (banco vazio).
async fn recusar_ddl_embutido_em_banco_oficial(
    pool: &SqlitePool,
    contexto: &str,
) -> Result<(), ErroRepositorioC6> {
    let motivo = nucleo_fundacao::esquema::motivo_banco_oficial(pool)
        .await
        .map_err(|e| {
            ErroRepositorioC6::conflito("esquema.versao_ilegivel", e.to_string()).com_regra("C6-29")
        })?;
    if let Some(motivo) = motivo {
        return Err(ErroRepositorioC6::conflito(
            "esquema.oficial_sem_ddl_embutido",
            format!(
                "{contexto}: banco do esquema oficial ({motivo}); DDL embutido só vale para teste isolado."
            ),
        )
        .com_regra("C6-29"));
    }
    Ok(())
}

/// Aplica [`DDL_NUCLEO_C6`] de forma idempotente (`2x`) garantindo `PRAGMA foreign_keys = ON` e
/// `PRAGMA recursive_triggers = ON`, e executa upgrade incremental `v1.4 -> v1.5` (`EP12-05`) se
/// detectar tabela anterior.
pub async fn aplicar_esquema_nucleo_c6(pool: &SqlitePool) -> Result<(), ErroRepositorioC6> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c6").await?;
    tx_imediata!(pool, |conn| {
        conn.execute(sqlx::raw_sql(DDL_NUCLEO_C6))
            .await
            .map_err(mapear_erro_sqlx)?;
        Ok(())
    })?;
    let _ = migrar_c6_v14_para_v15(pool).await?;
    Ok(())
}

/// Linha órfã encontrada em `agentes_cotas_estado` antes de aplicar `§6.1.C` (`C6-29.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CotaOrfaDetectada {
    pub id: i64,
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
}
impl_from_row_sqlite!(CotaOrfaDetectada {
    id,
    escopo_conta,
    dono_pessoa,
    provedor,
    conta_id,
    grupo_cota,
});

/// Aplica o bloco separado [`DDL_NUCLEO_C6_POS_C10`] (`§6.1.C`: `EP10-13` + `EP12-05`) após
/// `CADERNO-10` criar `agentes_contas`, impondo antes a guarda de linhas órfãs (`C6-29.2`):
/// havendo qualquer linha em `agentes_cotas_estado` sem conta correspondente em `agentes_contas`,
/// aborta sem apagar nada listando as órfãs na mensagem.
pub async fn aplicar_esquema_nucleo_c6_pos_c10(pool: &SqlitePool) -> Result<(), ErroRepositorioC6> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_nucleo_c6_pos_c10").await?;
    tx_imediata!(pool, |conn| {
        let existe_agentes_contas: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'agentes_contas'",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
        if existe_agentes_contas == 0 {
            return Err(ErroRepositorioC6::conflito(
                "migracao.agentes_contas_ausente",
                "Bloco §6.1.C exige que agentes_contas (CADERNO-10 §7.1.B) já exista.",
            )
            .com_regra("C6-29.2"));
        }

        let orfas: Vec<CotaOrfaDetectada> = sqlx::query_as(
            "SELECT c.id, c.escopo_conta, c.dono_pessoa, c.provedor, c.conta_id, c.grupo_cota \
               FROM agentes_cotas_estado c \
              WHERE NOT EXISTS ( \
                  SELECT 1 FROM agentes_contas a \
                   WHERE a.conta_id = c.conta_id \
                     AND a.provedor = c.provedor \
                     AND a.escopo_conta = c.escopo_conta \
                     AND a.dono_pessoa IS c.dono_pessoa \
              ) \
              ORDER BY c.id ASC",
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        if !orfas.is_empty() {
            let resumo: Vec<String> = orfas
                .iter()
                .map(|o| {
                    format!(
                        "id={}({}:{}/{})",
                        o.id, o.provedor, o.conta_id, o.grupo_cota
                    )
                })
                .collect();
            return Err(ErroRepositorioC6::conflito(
                "migracao.cotas_orfas_detectadas",
                format!(
                    "Abortado sem apagar dados: {} linha(s) órfã(s) em agentes_cotas_estado sem par em agentes_contas: {}",
                    orfas.len(),
                    resumo.join(", ")
                ),
            )
            .com_regra("C6-29.2"));
        }

        conn.execute(sqlx::raw_sql(DDL_NUCLEO_C6_POS_C10))
            .await
            .map_err(mapear_erro_sqlx)?;
        Ok(())
    })
}

/// Aplica [`DDL_EVENTOS_C6`] de forma idempotente (`2x`) em `eventos.db` com `PRAGMA foreign_keys = ON`
/// e `PRAGMA recursive_triggers = ON`.
pub async fn aplicar_esquema_eventos_c6(pool: &SqlitePool) -> Result<(), ErroRepositorioC6> {
    recusar_ddl_embutido_em_banco_oficial(pool, "aplicar_esquema_eventos_c6").await?;
    tx_imediata!(pool, |conn| {
        conn.execute(sqlx::raw_sql(DDL_EVENTOS_C6))
            .await
            .map_err(mapear_erro_sqlx)?;
        Ok(())
    })
}

/// Relatório da migração incremental `v1.4 -> v1.5` (`EP12-05`, `C6-29.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioMigracaoV15 {
    pub colunas_adicionadas_cotas: Vec<String>,
    pub esperas_limite_reconstruida: bool,
    pub linhas_esperas_preservadas: i64,
}

struct ColunaTableInfo {
    name: String,
}
impl_from_row_sqlite!(ColunaTableInfo { name });

struct ViolacaoFkLinha {
    table: String,
}
impl_from_row_sqlite!(ViolacaoFkLinha { table });

/// Migração incremental idempotente `v1.4 -> v1.5` (`C6-29.2` / `EP12-05`):
/// - (a) inspeciona `PRAGMA table_info(agentes_cotas_estado)` e adiciona apenas as colunas ausentes
///   (`fonte_ultima_marca`, `marca_erro_em`, `medido_5h_em`, `medido_semanal_em`);
/// - (b) se `agenda_esperas_limite` ainda estiver em v1.4 (sem `'limitado_modelo'` / coluna `modelo`),
///   executa a reconstrução `C8-26.4` em `12` passos preservando 100% das linhas e recriando os
///   `5` índices, `2` gatilhos próprios e o gatilho externo `trg_auth_contas_rebaixamento_so_apps_agenda`.
pub async fn migrar_c6_v14_para_v15(
    pool: &SqlitePool,
) -> Result<RelatorioMigracaoV15, ErroRepositorioC6> {
    let mut colunas_adicionadas_cotas = Vec::new();

    // (a) Colunas aditivas em `agentes_cotas_estado` protegidas por `PRAGMA table_info`.
    let adicionadas: Vec<String> = tx_imediata!(pool, |conn| {
        let cols: Vec<ColunaTableInfo> =
            sqlx::query_as("PRAGMA table_info('agentes_cotas_estado')")
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
        let mut inseridas = Vec::new();
        if !cols.is_empty() {
            let nomes: BTreeSet<&str> = cols.iter().map(|c| c.name.as_str()).collect();
            let adicoes: [(&str, &str); 4] = [
                (
                    "fonte_ultima_marca",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN fonte_ultima_marca TEXT NOT NULL DEFAULT 'erro_turno' CHECK (fonte_ultima_marca IN ('erro_turno', 'leitura_uso'))",
                ),
                (
                    "marca_erro_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN marca_erro_em INTEGER",
                ),
                (
                    "medido_5h_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN medido_5h_em INTEGER",
                ),
                (
                    "medido_semanal_em",
                    "ALTER TABLE agentes_cotas_estado ADD COLUMN medido_semanal_em INTEGER",
                ),
            ];
            for (nome, ddl_alter) in adicoes {
                if !nomes.contains(nome) {
                    conn.execute(sqlx::raw_sql(ddl_alter))
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    inseridas.push(nome.to_owned());
                }
            }
        }
        Ok(inseridas)
    })?;
    colunas_adicionadas_cotas.extend(adicionadas);

    // (b) Reconstrução em 12 passos de `agenda_esperas_limite` se ainda estiver em v1.4.
    // Pré-checagem somente leitura no pool (evita desconectar conexão quando já está em v1.5).
    let ddl_pre: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'agenda_esperas_limite'",
    )
    .fetch_optional(pool)
    .await
    .map_err(mapear_erro_sqlx)?;

    let precisa_reconstruir_pre = ddl_pre
        .as_deref()
        .is_some_and(|sql| !sql.contains("limitado_modelo") || !sql.contains("modelo"));

    if !precisa_reconstruir_pre {
        return Ok(RelatorioMigracaoV15 {
            colunas_adicionadas_cotas,
            esperas_limite_reconstruida: false,
            linhas_esperas_preservadas: 0,
        });
    }

    // Desacopla (`detach`) uma conexão exclusiva do pool ANTES de `PRAGMA foreign_keys = OFF`:
    // mesmo sob cancelamento/`Drop` (`tokio::time::timeout`), essa conexão jamais retorna ao pool
    // com `foreign_keys = 0`.
    let mut conn: SqliteConnection = pool.acquire().await.map_err(mapear_erro_sqlx)?.detach();

    // Passo 1: `PRAGMA foreign_keys = OFF` fora da transação (`C8-26.4`) + verificação explícita.
    conn.execute("PRAGMA foreign_keys = OFF;")
        .await
        .map_err(mapear_erro_sqlx)?;
    let fk_desligado: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if fk_desligado != 0 {
        let _ = conn.close().await;
        return Err(ErroRepositorioC6::erro_interno(
            "migracao.pragma_fk_off_falhou",
            format!("PRAGMA foreign_keys = OFF retornou {fk_desligado}."),
        )
        .com_regra("C6-29.2"));
    }

    // Passo 2: inicia transação exclusiva `BEGIN IMMEDIATE` direto na conexão desacoplada (`Send`-safe).
    conn.execute("BEGIN IMMEDIATE")
        .await
        .map_err(mapear_erro_sqlx)?;

    let resultado_reconstrucao = executar_reconstrucao_esperas_limite_v15(&mut conn).await;

    let resultado_commit = match resultado_reconstrucao {
        Ok(Some(preservadas)) => {
            if let Err(e) = conn.execute("COMMIT").await {
                let _ = conn.execute("ROLLBACK").await;
                Err(mapear_erro_sqlx(e))
            } else {
                Ok(Some(preservadas))
            }
        }
        Ok(None) => {
            let _ = conn.execute("ROLLBACK").await;
            Ok(None)
        }
        Err(err) => {
            let _ = conn.execute("ROLLBACK").await;
            Err(err)
        }
    };

    // Passo 12: religar e verificar `PRAGMA foreign_keys = ON` + `recursive_triggers = ON`
    // na conexão desacoplada e fechá-la explicitamente (jamais retorna ao pool).
    let res_religar = conn
        .execute("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;")
        .await
        .map_err(mapear_erro_sqlx);
    let fk_religado: Result<i64, ErroRepositorioC6> = if res_religar.is_ok() {
        sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut conn)
            .await
            .map_err(mapear_erro_sqlx)
    } else {
        Ok(0)
    };
    let _ = conn.close().await;

    let preservadas_opt = resultado_commit?;
    res_religar?;
    if fk_religado? != 1 {
        return Err(ErroRepositorioC6::erro_interno(
            "migracao.pragma_fk_on_falhou",
            "PRAGMA foreign_keys não pôde ser reativado para 1 após reconstrução.",
        )
        .com_regra("C6-29.2"));
    }

    match preservadas_opt {
        Some(linhas_esperas_preservadas) => Ok(RelatorioMigracaoV15 {
            colunas_adicionadas_cotas,
            esperas_limite_reconstruida: true,
            linhas_esperas_preservadas,
        }),
        None => Ok(RelatorioMigracaoV15 {
            colunas_adicionadas_cotas,
            esperas_limite_reconstruida: false,
            linhas_esperas_preservadas: 0,
        }),
    }
}

async fn executar_reconstrucao_esperas_limite_v15(
    conn: &mut SqliteConnection,
) -> Result<Option<i64>, ErroRepositorioC6> {
    // Recheca `sqlite_master` DENTRO do `BEGIN IMMEDIATE` (elimina TOCTOU entre migradores concorrentes).
    let ddl_atual: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'agenda_esperas_limite'",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    let ainda_v14 = ddl_atual
        .as_deref()
        .is_some_and(|sql| !sql.contains("limitado_modelo") || !sql.contains("modelo"));
    if !ainda_v14 {
        return Ok(None);
    }

    let sql_reconstrucao = r#"
DROP TRIGGER IF EXISTS trg_auth_contas_rebaixamento_so_apps_agenda;

CREATE TABLE agenda_esperas_limite_nova (
    id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
    sessao_id           TEXT,
    item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
    provedor            TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)),
    conta_id            TEXT NOT NULL CHECK (length(conta_id) BETWEEN 1 AND 64),
    grupo_cota          TEXT NOT NULL DEFAULT 'padrao'
                        CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota)),
    motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN (
                            'limitado_5h', 'limitado_semanal', 'todos_grupos_limitados', 'limitado_modelo'
                        )),
    modelo              TEXT CHECK (modelo IS NULL OR length(modelo) BETWEEN 1 AND 128),
    volta_em            INTEGER NOT NULL,
    retomar_em          INTEGER NOT NULL,
    tentativas          INTEGER NOT NULL DEFAULT 0,
    max_tentativas      INTEGER NOT NULL DEFAULT 5 CHECK (max_tentativas BETWEEN 1 AND 5),
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    estado              TEXT NOT NULL DEFAULT 'aguardando'
                        CHECK (estado IN ('aguardando', 'retomando', 'concluida', 'cancelada_manual', 'esgotada', 'suspensa_conta')),
    ultimo_disparo_em   INTEGER,
    criado_em           INTEGER NOT NULL,
    atualizado_em       INTEGER NOT NULL,
    cancelado_em        INTEGER,
    CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
    CHECK (motivo_limite != 'limitado_modelo' OR modelo IS NOT NULL),
    CHECK (retomar_em >= volta_em + 120),
    CHECK (tentativas BETWEEN 0 AND max_tentativas),
    CHECK (estado != 'retomando' OR fencing_token >= 1),
    CHECK (estado != 'cancelada_manual' OR cancelado_em IS NOT NULL)
);

INSERT INTO agenda_esperas_limite_nova (
    id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota,
    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas,
    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em
)
SELECT
    id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota,
    motivo_limite, NULL, volta_em, retomar_em, tentativas, max_tentativas,
    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em
FROM agenda_esperas_limite;

DROP TABLE agenda_esperas_limite;
ALTER TABLE agenda_esperas_limite_nova RENAME TO agenda_esperas_limite;

CREATE INDEX IF NOT EXISTS idx_esp_lim_retomar ON agenda_esperas_limite(estado, retomar_em);
CREATE INDEX IF NOT EXISTS idx_esp_lim_sessao  ON agenda_esperas_limite(sessao_id, estado) WHERE sessao_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_esp_lim_pessoa  ON agenda_esperas_limite(pessoa, estado);
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_sessao_ativa
    ON agenda_esperas_limite(sessao_id)
    WHERE sessao_id IS NOT NULL AND estado IN ('aguardando', 'retomando');
CREATE UNIQUE INDEX IF NOT EXISTS uq_esp_lim_item_ativo
    ON agenda_esperas_limite(item_id)
    WHERE item_id IS NOT NULL AND estado IN ('aguardando', 'retomando');

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_teto_5
BEFORE UPDATE OF tentativas, estado, fencing_token ON agenda_esperas_limite
WHEN NEW.tentativas < OLD.tentativas
  OR NEW.fencing_token < OLD.fencing_token
  OR (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') AND NEW.estado != OLD.estado)
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.transicao_invalida');
END;

CREATE TRIGGER IF NOT EXISTS trg_esperas_limite_bloqueia_del
BEFORE DELETE ON agenda_esperas_limite
WHEN (OLD.estado IN ('esgotada', 'cancelada_manual', 'concluida') OR OLD.fencing_token > 0 OR OLD.tentativas > 0)
 AND EXISTS (SELECT 1 FROM auth_contas WHERE pessoa = OLD.pessoa)
 AND (OLD.item_id IS NULL OR EXISTS (SELECT 1 FROM agenda_itens WHERE id = OLD.item_id))
BEGIN
    SELECT RAISE(ABORT, 'espera_limite.delete_proibido');
END;

CREATE TRIGGER IF NOT EXISTS trg_auth_contas_rebaixamento_so_apps_agenda
BEFORE UPDATE OF escopo_acesso ON auth_contas
WHEN NEW.escopo_acesso = 'so_apps'
 AND (
     EXISTS (SELECT 1 FROM agenda_itens WHERE pessoa = NEW.pessoa AND ligada = 1 AND suspensa_por = '')
     OR EXISTS (
         SELECT 1
           FROM agenda_leases l
           JOIN agenda_itens i ON i.id = l.item_id
          WHERE i.pessoa = NEW.pessoa
            AND l.estado = 'ativo'
     )
     OR EXISTS (SELECT 1 FROM agenda_esperas_limite WHERE pessoa = NEW.pessoa AND estado IN ('aguardando', 'retomando'))
     OR EXISTS (SELECT 1 FROM agenda_esperas_no WHERE pessoa = NEW.pessoa AND estado = 'aguardando')
 )
BEGIN
    SELECT RAISE(ABORT, 'conta.so_apps_agenda_ativa');
END;
"#;

    conn.execute(sqlx::raw_sql(sql_reconstrucao))
        .await
        .map_err(mapear_erro_sqlx)?;

    let fk_violacoes: Vec<ViolacaoFkLinha> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if let Some(primeira) = fk_violacoes.first() {
        return Err(ErroRepositorioC6::erro_interno(
            "migracao.fk_invalida_pos_reconstrucao",
            format!("PRAGMA foreign_key_check falhou em '{}'.", primeira.table),
        )
        .com_regra("C6-29.2"));
    }

    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if ic != "ok" {
        return Err(ErroRepositorioC6::erro_interno(
            "migracao.integridade_falhou",
            format!("PRAGMA integrity_check falhou após reconstrução: {ic}"),
        )
        .com_regra("C6-29.2"));
    }

    let preservadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agenda_esperas_limite")
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

    Ok(Some(preservadas))
}

/// Verifica `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` vazio (`C6-29`).
pub async fn verificar_integridade_sqlite(pool: &SqlitePool) -> Result<(), ErroRepositorioC6> {
    let mut conn = pool.acquire().await.map_err(mapear_erro_sqlx)?;
    (&mut *conn)
        .execute(sqlx::raw_sql(
            "PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;",
        ))
        .await
        .map_err(mapear_erro_sqlx)?;

    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if ic != "ok" {
        return Err(ErroRepositorioC6::erro_interno(
            "sqlite.integrity_check_falhou",
            format!("PRAGMA integrity_check retornou '{ic}'."),
        )
        .com_regra("C6-29"));
    }

    let fk: Vec<ViolacaoFkLinha> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
    if let Some(primeira) = fk.first() {
        return Err(ErroRepositorioC6::erro_interno(
            "sqlite.foreign_key_check_falhou",
            format!(
                "PRAGMA foreign_key_check encontrou {} violação(ões), primeira em '{}'.",
                fk.len(),
                primeira.table
            ),
        )
        .com_regra("C6-29"));
    }
    Ok(())
}

// =============================================================================
// Helpers internos: CSPRNG IDs, parsers de enum, outbox CM-2.4 e sanitização
// =============================================================================

fn gerar_id_c6(prefixo: &str) -> Result<String, ErroRepositorioC6> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).map_err(|_| {
        ErroRepositorioC6::erro_interno(
            "agenda.entropia_indisponivel",
            "Falha ao obter entropia CSPRNG para identificador.",
        )
    })?;
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(prefixo.len() + 1 + 24);
    hex.push_str(prefixo);
    hex.push('_');
    for b in bytes {
        hex.push(TAB[(b >> 4) as usize] as char);
        hex.push(TAB[(b & 0x0F) as usize] as char);
    }
    Ok(hex)
}

fn validar_timestamp(ts: i64, campo: &str) -> Result<(), ErroRepositorioC6> {
    if ts < 0 {
        return Err(ErroRepositorioC6::invalido(
            "agenda.timestamp_invalido",
            format!("Campo '{campo}' não pode ser negativo."),
        ));
    }
    Ok(())
}

fn gerar_etag(semente: &str, agora_s: i64) -> String {
    let hash = sha256_hex(format!("{semente}:{agora_s}").as_bytes());
    hash[..16].to_owned()
}

#[allow(clippy::too_many_arguments)]
fn calcular_etag_item(
    item_id: &str,
    pessoa: &str,
    area_id: Option<&str>,
    no_id: Option<&str>,
    nome: &str,
    descricao: &str,
    cron_expr: &str,
    fuso: &str,
    ligada: bool,
    suspensa_por: &str,
    teto_min: u16,
    politica_misfire: PoliticaMisfire,
    concorrencia: PoliticaConcorrencia,
    politica_aviso: PoliticaAviso,
    proxima_em: Option<i64>,
    dono_motor: DonoMotor,
    atualizado_em: i64,
) -> String {
    let semente = format!(
        "{item_id}|{pessoa}|{}|{}|{nome}|{descricao}|{cron_expr}|{fuso}|{}|{suspensa_por}|{teto_min}|{}|{}|{}|{}|{}",
        area_id.unwrap_or(""),
        no_id.unwrap_or(""),
        i64::from(ligada),
        politica_misfire.as_str(),
        concorrencia.as_str(),
        politica_aviso.as_str(),
        proxima_em.map_or_else(String::new, |p| p.to_string()),
        dono_motor.as_str(),
    );
    gerar_etag(&semente, atualizado_em)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn parse_campo_cron_mascara(
    campo: &str,
    min_val: u32,
    max_val: u32,
    sete_eh_zero: bool,
) -> Option<u64> {
    let mut mascara = 0u64;
    for parte in campo.split(',') {
        let parte = parte.trim();
        if parte.is_empty() {
            return None;
        }
        let (base, passo) = match parte.split_once('/') {
            Some((b, p)) => {
                let step = p.parse::<u32>().ok()?;
                if step == 0 {
                    return None;
                }
                (b, step)
            }
            None => (parte, 1u32),
        };
        let (inicio, fim) = if base == "*" {
            (min_val, max_val)
        } else if let Some((a_str, b_str)) = base.split_once('-') {
            let a = a_str.parse::<u32>().ok()?;
            let b = b_str.parse::<u32>().ok()?;
            if a < min_val || b > max_val || a > b {
                return None;
            }
            (a, b)
        } else {
            let v = base.parse::<u32>().ok()?;
            if v < min_val || v > max_val {
                return None;
            }
            if parte.contains('/') {
                (v, max_val)
            } else {
                (v, v)
            }
        };
        let mut v = inicio;
        while v <= fim {
            let bit = if sete_eh_zero && v == 7 { 0 } else { v };
            if bit < 64 {
                mascara |= 1u64 << bit;
            }
            v = match v.checked_add(passo) {
                Some(prox) => prox,
                None => break,
            };
        }
    }
    (mascara != 0).then_some(mascara)
}

/// Calcula o próximo disparo estritamente posterior a `apos_s` (`> apos_s`) para uma expressão
/// `QuandoAgenda` (cron de 5 campos, `intervalo:<N>m` ou `pontual:<epoch_s>`) respeitando `fuso`
/// (via TZif v2/v3 do sistema ou tabela determinística de fusos fixos).
pub fn calcular_proximo_disparo_cron(cron_expr: &str, fuso: &str, apos_s: i64) -> Option<i64> {
    let quando = QuandoAgenda::parse_frontmatter(cron_expr).ok()?;
    match quando {
        QuandoAgenda::Evento { .. } => None,
        QuandoAgenda::Pontual { quando_epoch_s } => {
            (quando_epoch_s > apos_s).then_some(quando_epoch_s)
        }
        QuandoAgenda::IntervaloMin { minutos } => {
            let min_alvo = apos_s.div_euclid(60).checked_add(i64::from(minutos))?;
            min_alvo.checked_mul(60)
        }
        QuandoAgenda::Cron { expressao } => {
            let partes: Vec<&str> = expressao.split_whitespace().collect();
            if partes.len() != 5 {
                return None;
            }
            let min_mask = parse_campo_cron_mascara(partes[0], 0, 59, false)?;
            let hora_mask = parse_campo_cron_mascara(partes[1], 0, 23, false)?;
            let dom_coringa = partes[2] == "*";
            let dom_mask = parse_campo_cron_mascara(partes[2], 1, 31, false)?;
            let mes_mask = parse_campo_cron_mascara(partes[3], 1, 12, false)?;
            let dow_coringa = partes[4] == "*";
            let dow_mask = parse_campo_cron_mascara(partes[4], 0, 7, true)?;

            let fuso_limpo = fuso.trim();
            #[cfg(unix)]
            let tzif_cache = carregar_tzif_unix(fuso_limpo);

            let mut t = apos_s.div_euclid(60).checked_add(1)?.checked_mul(60)?;
            let limite_t = apos_s.saturating_add(4 * 366 * 86_400);
            for _ in 0..600_000usize {
                if t > limite_t {
                    return None;
                }
                #[cfg(unix)]
                let off = resolver_offset_fuso_com_tzif_s(t, fuso_limpo, tzif_cache.as_deref());
                #[cfg(not(unix))]
                let off = resolver_offset_fuso_s(t, fuso_limpo);

                let local_s = t.checked_add(off)?;
                let dias = local_s.div_euclid(86_400);
                let seg_dia = local_s.rem_euclid(86_400);
                let (_, mes, dom) = civil_from_days(dias);
                let dow = u32::try_from((dias + 4).rem_euclid(7)).ok()?;
                let hora = u32::try_from(seg_dia / 3_600).ok()?;
                let min = u32::try_from((seg_dia % 3_600) / 60).ok()?;

                let mes_ok = (mes_mask & (1u64 << mes)) != 0;
                let dom_ok = (dom_mask & (1u64 << dom)) != 0;
                let dow_ok = (dow_mask & (1u64 << dow)) != 0;
                let dia_ok = if dom_coringa && dow_coringa {
                    true
                } else if dom_coringa {
                    dow_ok
                } else if dow_coringa {
                    dom_ok
                } else {
                    dom_ok || dow_ok
                };

                if !mes_ok || !dia_ok {
                    // Avança preservando margem de segurança contra transições de DST.
                    let salto_s = if hora < 22 {
                        i64::from(22 - hora) * 3_600 - i64::from(min) * 60
                    } else {
                        i64::from(60 - min) * 60
                    };
                    t = t.checked_add(salto_s.max(60))?;
                    continue;
                }
                if (hora_mask & (1u64 << hora)) == 0 {
                    let salto_s = i64::from(60 - min) * 60;
                    t = t.checked_add(salto_s.max(60))?;
                    continue;
                }
                if (min_mask & (1u64 << min)) == 0 {
                    t = t.checked_add(60)?;
                    continue;
                }
                return Some(t);
            }
            None
        }
    }
}

/// Recalcula individualmente `proxima_em` ao restaurar ou virar um item de agenda:
/// - itens recorrentes (`cron` / `intervalo`) recebem o próximo disparo próprio após `agora_s`;
/// - itens pontuais futuros permanecem intactos; vencidos seguem `politica_misfire`;
/// - itens orientados a evento permanecem `None`.
fn recalcular_proxima_em_restauracao(
    cron_expr: &str,
    fuso: &str,
    politica_misfire: PoliticaMisfire,
    agora_s: i64,
    fallback_s: Option<i64>,
) -> Option<i64> {
    match QuandoAgenda::parse_frontmatter(cron_expr) {
        Ok(QuandoAgenda::Cron { .. } | QuandoAgenda::IntervaloMin { .. }) => {
            calcular_proximo_disparo_cron(cron_expr, fuso, agora_s).or(fallback_s)
        }
        Ok(QuandoAgenda::Pontual { quando_epoch_s }) => {
            if quando_epoch_s > agora_s {
                Some(quando_epoch_s)
            } else {
                match politica_misfire {
                    PoliticaMisfire::Pular | PoliticaMisfire::FalharEAvisar => None,
                    PoliticaMisfire::ExecutarUmaVez => Some(agora_s),
                }
            }
        }
        Ok(QuandoAgenda::Evento { .. }) => None,
        Err(_) => fallback_s,
    }
}

fn parse_fonte_agenda(s: &str) -> Result<FonteAgenda, ErroRepositorioC6> {
    match s {
        "rotina_agente" => Ok(FonteAgenda::RotinaAgente),
        "agendado" => Ok(FonteAgenda::Agendado),
        "script" => Ok(FonteAgenda::Script),
        "app_timer" => Ok(FonteAgenda::AppTimer),
        "gatilho_webhook" => Ok(FonteAgenda::GatilhoWebhook),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.tipo_invalido_banco",
            format!("Valor desconhecido em agenda_itens.tipo: '{s}'."),
        )),
    }
}

fn parse_dono_motor(s: &str) -> Result<DonoMotor, ErroRepositorioC6> {
    match s {
        "novo" => Ok(DonoMotor::Novo),
        "antigo" => Ok(DonoMotor::Antigo),
        "pausado" => Ok(DonoMotor::Pausado),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.dono_motor_invalido_banco",
            format!("Valor desconhecido em agenda_itens.dono_motor: '{s}'."),
        )),
    }
}

fn parse_motivo_suspensao(s: &str) -> Result<MotivoSuspensaoItem, ErroRepositorioC6> {
    match s {
        "" => Ok(MotivoSuspensaoItem::Nenhum),
        "conta_suspensa" => Ok(MotivoSuspensaoItem::ContaSuspensa),
        "conta_so_apps" => Ok(MotivoSuspensaoItem::ContaSoApps),
        "manual" => Ok(MotivoSuspensaoItem::Manual),
        "freio" => Ok(MotivoSuspensaoItem::Freio),
        "erro_aprovacao" => Ok(MotivoSuspensaoItem::ErroAprovacao),
        "area_arquivada" => Ok(MotivoSuspensaoItem::AreaArquivada),
        "sem_acesso_area" => Ok(MotivoSuspensaoItem::SemAcessoArea),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.suspensa_por_invalido_banco",
            format!("Valor desconhecido em agenda_itens.suspensa_por: '{s}'."),
        )),
    }
}

fn parse_politica_misfire(s: &str) -> Result<PoliticaMisfire, ErroRepositorioC6> {
    match s {
        "pular" => Ok(PoliticaMisfire::Pular),
        "executar_uma_vez" => Ok(PoliticaMisfire::ExecutarUmaVez),
        "falhar_e_avisar" => Ok(PoliticaMisfire::FalharEAvisar),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.politica_misfire_invalida_banco",
            format!("Valor desconhecido em agenda_itens.politica_misfire: '{s}'."),
        )),
    }
}

fn parse_politica_concorrencia(s: &str) -> Result<PoliticaConcorrencia, ErroRepositorioC6> {
    match s {
        "pular_se_rodando" => Ok(PoliticaConcorrencia::PularSeRodando),
        "enfileirar_um" => Ok(PoliticaConcorrencia::EnfileirarUm),
        "cancelar_anterior" => Ok(PoliticaConcorrencia::CancelarAnterior),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.concorrencia_invalida_banco",
            format!("Valor desconhecido em agenda_itens.concorrencia: '{s}'."),
        )),
    }
}

fn parse_autoridade_agenda(s: &str) -> Result<AutoridadeAgenda, ErroRepositorioC6> {
    match s {
        "rotina" => Ok(AutoridadeAgenda::Rotina),
        "app" => Ok(AutoridadeAgenda::App),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.autoridade_invalida_banco",
            format!("Valor desconhecido em autoridade: '{s}'."),
        )),
    }
}

fn parse_modo_exec(s: &str) -> Result<ModoExecScript, ErroRepositorioC6> {
    match s {
        "argv" => Ok(ModoExecScript::Argv),
        "shell" => Ok(ModoExecScript::Shell),
        _ => Err(ErroRepositorioC6::erro_interno(
            "script.modo_exec_invalido_banco",
            format!("Valor desconhecido em agenda_scripts.modo_exec: '{s}'."),
        )),
    }
}

fn parse_estado_aprovacao(s: &str) -> Result<EstadoAprovacaoScript, ErroRepositorioC6> {
    match s {
        "pendente_n3" => Ok(EstadoAprovacaoScript::PendenteN3),
        "aprovado" => Ok(EstadoAprovacaoScript::Aprovado),
        "revogado" => Ok(EstadoAprovacaoScript::Revogado),
        _ => Err(ErroRepositorioC6::erro_interno(
            "script.estado_aprovacao_invalido_banco",
            format!("Valor desconhecido em agenda_scripts.estado_aprovacao: '{s}'."),
        )),
    }
}

fn parse_estado_execucao(s: &str) -> Result<EstadoExecucaoC6, ErroRepositorioC6> {
    match s {
        "rodando" => Ok(EstadoExecucaoC6::Rodando),
        "ok" => Ok(EstadoExecucaoC6::Ok),
        "vazia" => Ok(EstadoExecucaoC6::Vazia),
        "falhou" => Ok(EstadoExecucaoC6::Falhou),
        "timeout" => Ok(EstadoExecucaoC6::Timeout),
        "cancelada" => Ok(EstadoExecucaoC6::Cancelada),
        "pulada_atraso" => Ok(EstadoExecucaoC6::PuladaAtraso),
        "interrompida" => Ok(EstadoExecucaoC6::Interrompida),
        "sem_aprovacao" => Ok(EstadoExecucaoC6::SemAprovacao),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.estado_execucao_invalido_banco",
            format!("Valor desconhecido em agenda_execucoes_hist.estado: '{s}'."),
        )),
    }
}

fn parse_origem_disparo(s: &str) -> Result<OrigemDisparoC6, ErroRepositorioC6> {
    match s {
        "cron" => Ok(OrigemDisparoC6::Cron),
        "manual" => Ok(OrigemDisparoC6::Manual),
        "evento" => Ok(OrigemDisparoC6::Evento),
        "webhook" => Ok(OrigemDisparoC6::Webhook),
        "misfire" => Ok(OrigemDisparoC6::Misfire),
        "retomada_limite" => Ok(OrigemDisparoC6::RetomadaLimite),
        "retomada_no" => Ok(OrigemDisparoC6::RetomadaNo),
        "app_timer" => Ok(OrigemDisparoC6::AppTimer),
        _ => Err(ErroRepositorioC6::erro_interno(
            "agenda.origem_disparo_invalida_banco",
            format!("Valor desconhecido em agenda_execucoes_hist.origem_disparo: '{s}'."),
        )),
    }
}

fn parse_gravidade_aviso(s: &str) -> Result<GravidadeAviso, ErroRepositorioC6> {
    match s {
        "info" => Ok(GravidadeAviso::Info),
        "atencao" => Ok(GravidadeAviso::Atencao),
        "critico" => Ok(GravidadeAviso::Critico),
        _ => Err(ErroRepositorioC6::erro_interno(
            "aviso.gravidade_invalida_banco",
            format!("Valor desconhecido em avisos_central.gravidade: '{s}'."),
        )),
    }
}

fn parse_estado_conta(s: &str) -> Result<EstadoConta, ErroRepositorioC6> {
    match s {
        "convite_pendente" => Ok(EstadoConta::ConvitePendente),
        "ativa" => Ok(EstadoConta::Ativa),
        "suspensa" => Ok(EstadoConta::Suspensa),
        _ => Err(ErroRepositorioC6::erro_interno(
            "conta.estado_invalido_banco",
            format!("Valor desconhecido em auth_contas.estado: '{s}'."),
        )),
    }
}

fn parse_escopo_acesso(s: &str) -> Result<EscopoAcesso, ErroRepositorioC6> {
    match s {
        "completo" => Ok(EscopoAcesso::Completo),
        "so_apps" => Ok(EscopoAcesso::SoApps),
        _ => Err(ErroRepositorioC6::erro_interno(
            "conta.escopo_invalido_banco",
            format!("Valor desconhecido em auth_contas.escopo_acesso: '{s}'."),
        )),
    }
}

fn parse_papel_global(s: &str) -> Result<PapelGlobal, ErroRepositorioC6> {
    match s {
        "administrador" => Ok(PapelGlobal::Administrador),
        "usuario" => Ok(PapelGlobal::Usuario),
        _ => Err(ErroRepositorioC6::erro_interno(
            "conta.papel_invalido_banco",
            format!("Valor desconhecido em auth_contas.papel: '{s}'."),
        )),
    }
}

fn parse_estado_espera_no(s: &str) -> Result<EstadoEsperaNo, ErroRepositorioC6> {
    match s {
        "aguardando" => Ok(EstadoEsperaNo::Aberta),
        "acordada" => Ok(EstadoEsperaNo::Retomada),
        "expirada" => Ok(EstadoEsperaNo::Expirada),
        "cancelada_manual" => Ok(EstadoEsperaNo::Cancelada),
        "seguiu_sem_no" => Ok(EstadoEsperaNo::SeguiuSemNo),
        "suspensa_conta" => Ok(EstadoEsperaNo::SuspensaConta),
        _ => Err(ErroRepositorioC6::erro_interno(
            "espera_no.estado_invalido_banco",
            format!("Valor desconhecido em agenda_esperas_no.estado: '{s}'."),
        )),
    }
}

fn serializar_json<T: Serialize>(valor: &T) -> Result<String, ErroRepositorioC6> {
    serde_json::to_string(valor).map_err(|e| {
        ErroRepositorioC6::erro_interno(
            "agenda.serializacao_json",
            format!("Falha ao serializar JSON interno: {e}"),
        )
    })
}

fn redigir_valor_json(valor: &Value, redator: &RedatorSegredos) -> Value {
    match valor {
        Value::String(s) => Value::String(redator.redigir(s).texto),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| redigir_valor_json(item, redator))
                .collect(),
        ),
        Value::Object(map) => {
            let mut novo = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let k_lower = k.to_ascii_lowercase();
                if k_lower.contains("senha")
                    || k_lower.contains("secret")
                    || k_lower.contains("segredo")
                    || k_lower.contains("token")
                    || k_lower.contains("password")
                    || k_lower.contains("authorization")
                    || k_lower.contains("cookie")
                    || k_lower.contains("api_key")
                    || k_lower.contains("apikey")
                    || k_lower.contains("private_key")
                {
                    novo.insert(
                        k.clone(),
                        Value::String("[SEGREDO_REDIGIDO:CAMPO]".to_owned()),
                    );
                } else {
                    novo.insert(k.clone(), redigir_valor_json(v, redator));
                }
            }
            Value::Object(novo)
        }
        _ => valor.clone(),
    }
}

struct NovoEventoOutbox<'a> {
    sessao_id: &'a str,
    no_id: &'a str,
    area_id: &'a str,
    pessoa: &'a str,
    nome: &'a str,
    payload: &'a Value,
    criado_em: i64,
}

/// Insere evento canônico no outbox transacional `eventos_outbox` (`nucleo.db`, `CM-2.4`) dentro
/// da mesma transação `BEGIN IMMEDIATE` da mutação, preservando `seq_global` único e monotônico
/// para drenagem sem colisão em `eventos.db.eventos_consumo`.
async fn enfileirar_outbox_tx(
    conn: &mut SqliteConnection,
    ev: &NovoEventoOutbox<'_>,
) -> Result<i64, ErroRepositorioC6> {
    let envelope = json!({
        "nome": ev.nome,
        "pessoa": ev.pessoa,
        "area_id": ev.area_id,
        "sessao_id": ev.sessao_id,
        "no_id": ev.no_id,
        "em": ev.criado_em,
        "dados": ev.payload,
    });
    let envelope_json = serializar_json(&envelope)?;
    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox \
         (sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         RETURNING seq_global",
    )
    .bind(ev.sessao_id)
    .bind(ev.no_id)
    .bind(ev.area_id)
    .bind(ev.pessoa)
    .bind(ev.nome)
    .bind(ev.criado_em.to_string())
    .bind(&envelope_json)
    .bind(ev.criado_em)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(seq)
}

// =============================================================================
// Estruturas públicas e linhas tipadas SQLite (`impl_from_row_sqlite!`)
// =============================================================================

#[derive(Debug, Clone)]
struct ContaAuthBasicaRow {
    pessoa: String,
    papel: String,
    escopo_acesso: String,
    estado: String,
    usuario_so: Option<String>,
}
impl_from_row_sqlite!(ContaAuthBasicaRow {
    pessoa,
    papel,
    escopo_acesso,
    estado,
    usuario_so,
});

#[derive(Debug, Clone)]
struct NoUsuarioSoRow {
    no_id: String,
    dono_pessoa: String,
    usuario_so_fixado: String,
    revogado_em: Option<i64>,
}
impl_from_row_sqlite!(NoUsuarioSoRow {
    no_id,
    dono_pessoa,
    usuario_so_fixado,
    revogado_em,
});

#[derive(Debug, Clone)]
struct PessoaSimplesRow {
    pessoa: String,
}
impl_from_row_sqlite!(PessoaSimplesRow { pessoa });

#[derive(Debug, Clone)]
struct SlugSimplesRow {
    slug: String,
}
impl_from_row_sqlite!(SlugSimplesRow { slug });

#[derive(Debug, Clone)]
struct IdSimplesRow {
    id: String,
}
impl_from_row_sqlite!(IdSimplesRow { id });

#[derive(Debug, Clone)]
struct ItemAgendaRow {
    id: String,
    tipo: String,
    pessoa: String,
    area_id: Option<String>,
    slug: String,
    nome: String,
    descricao: String,
    rotina_so_id: Option<i64>,
    agendado_id: Option<i64>,
    app_slug: Option<String>,
    no_id: Option<String>,
    dono_motor: String,
    ligada: i64,
    suspensa_por: String,
    cron_expr: String,
    fuso: String,
    politica_misfire: String,
    tolerancia_misfire_s: i64,
    concorrencia: String,
    teto_min: i64,
    politica_aviso: String,
    autoridade: String,
    arquivo_md_rel: Option<String>,
    arquivo_md_sha256: Option<String>,
    proxima_em: Option<i64>,
    falhas_seguidas: i64,
    etag: String,
    criado_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(ItemAgendaRow {
    id,
    tipo,
    pessoa,
    area_id,
    slug,
    nome,
    descricao,
    rotina_so_id,
    agendado_id,
    app_slug,
    no_id,
    dono_motor,
    ligada,
    suspensa_por,
    cron_expr,
    fuso,
    politica_misfire,
    tolerancia_misfire_s,
    concorrencia,
    teto_min,
    politica_aviso,
    autoridade,
    arquivo_md_rel,
    arquivo_md_sha256,
    proxima_em,
    falhas_seguidas,
    etag,
    criado_em,
    atualizado_em,
});

/// Registro completo de um item em `agenda_itens` (`C6-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemAgendaRegistro {
    pub id: String,
    pub tipo: FonteAgenda,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub rotina_so_id: Option<i64>,
    pub agendado_id: Option<i64>,
    pub app_slug: Option<String>,
    pub no_id: Option<String>,
    pub dono_motor: DonoMotor,
    pub ligada: bool,
    pub suspensa_por: MotivoSuspensaoItem,
    pub cron_expr: String,
    pub fuso: String,
    pub politica_misfire: PoliticaMisfire,
    pub tolerancia_misfire_s: i64,
    pub concorrencia: PoliticaConcorrencia,
    pub teto_min: u16,
    pub politica_aviso: PoliticaAviso,
    pub autoridade: AutoridadeAgenda,
    pub arquivo_md_rel: Option<String>,
    pub arquivo_md_sha256: Option<String>,
    pub proxima_em: Option<i64>,
    pub falhas_seguidas: u32,
    pub etag: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl TryFrom<ItemAgendaRow> for ItemAgendaRegistro {
    type Error = ErroRepositorioC6;

    fn try_from(r: ItemAgendaRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            tipo: parse_fonte_agenda(&r.tipo)?,
            pessoa: r.pessoa,
            area_id: r.area_id,
            slug: r.slug,
            nome: r.nome,
            descricao: r.descricao,
            rotina_so_id: r.rotina_so_id,
            agendado_id: r.agendado_id,
            app_slug: r.app_slug,
            no_id: r.no_id,
            dono_motor: parse_dono_motor(&r.dono_motor)?,
            ligada: r.ligada != 0,
            suspensa_por: parse_motivo_suspensao(&r.suspensa_por)?,
            cron_expr: r.cron_expr,
            fuso: r.fuso,
            politica_misfire: parse_politica_misfire(&r.politica_misfire)?,
            tolerancia_misfire_s: r.tolerancia_misfire_s,
            concorrencia: parse_politica_concorrencia(&r.concorrencia)?,
            teto_min: u16::try_from(r.teto_min).unwrap_or(30),
            politica_aviso: PoliticaAviso::parse(&r.politica_aviso)?,
            autoridade: parse_autoridade_agenda(&r.autoridade)?,
            arquivo_md_rel: r.arquivo_md_rel,
            arquivo_md_sha256: r.arquivo_md_sha256,
            proxima_em: r.proxima_em,
            falhas_seguidas: u32::try_from(r.falhas_seguidas).unwrap_or(0),
            etag: r.etag,
            criado_em: r.criado_em,
            atualizado_em: r.atualizado_em,
        })
    }
}

/// Entrada validada para criar ou atualizar um item das 5 fontes unificadas (`agenda_itens`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovoItemAgendaC6 {
    pub id: Option<String>,
    pub tipo: FonteAgenda,
    pub pessoa: String,
    pub area_id: Option<String>,
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub rotina_so_id: Option<i64>,
    pub agendado_id: Option<i64>,
    pub app_slug: Option<String>,
    pub no_id: Option<String>,
    pub dono_motor: DonoMotor,
    pub ligada: bool,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub politica_misfire: PoliticaMisfire,
    pub tolerancia_misfire_s: i64,
    pub concorrencia: PoliticaConcorrencia,
    pub teto_min: Option<u16>,
    pub politica_aviso: PoliticaAviso,
    pub autoridade: AutoridadeAgenda,
    pub de_agente: bool,
    pub arquivo_md_rel: Option<String>,
    pub arquivo_md_sha256: Option<String>,
    pub proxima_em: Option<i64>,
    pub agora_s: i64,
}

/// Patch com concorrência otimista (`etag_base`) sobre `agenda_itens`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchItemAgendaC6 {
    pub pessoa: Option<String>,
    pub area_id: Option<Option<String>>,
    pub no_id: Option<Option<String>>,
    pub nome: Option<String>,
    pub descricao: Option<String>,
    pub ligada: Option<bool>,
    pub cron_expr: Option<String>,
    pub fuso: Option<String>,
    pub politica_misfire: Option<PoliticaMisfire>,
    pub concorrencia: Option<PoliticaConcorrencia>,
    pub teto_min: Option<u16>,
    pub politica_aviso: Option<PoliticaAviso>,
    pub proxima_em: Option<Option<i64>>,
    pub agora_s: i64,
}

/// Especificação de um timer de app na sincronização atômica (`C6-06.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecAppTimerC6 {
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub teto_min: Option<u16>,
    pub recuperar_perdida: bool,
    pub proxima_em: Option<i64>,
}

/// Prova de Nível 3 consumida (`apps.publicar`) para selar atomicamente os `app_timer` de uma
/// publicação em `agenda_scripts` (`C4-15.2.7`, `C4-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvaPublicacaoAppC6 {
    pub aprovador: String,
    pub desafio_n3_id: String,
    pub desafio_n3_hash: String,
}

/// Especificação completa de um `app_timer` na publicação de app (`C4-15`, `C4-18.3`):
/// persiste `agenda_itens`, `agenda_leases` e `agenda_scripts` + `aprov_selo_hmac` numa
/// única transação atômica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecAppTimerPublicacaoC6 {
    pub item_id: String,
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub teto_min: Option<u16>,
    pub recuperar_perdida: bool,
    pub proxima_em: Option<i64>,
    pub entrada_script: EntradaScriptC6,
    pub hash_exec_sha256: String,
    pub aprov_selo_hmac: String,
}

/// Resumo da sincronização completa de `app_timer` durante publicação de app (`C4-15`, `C4-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoSincroniaAppTimersPublicacao {
    pub plano: PlanoSincroniaAppTimers,
    /// `item_id`s desativados/revogados nesta publicação para cancelamento em voo no executor A6.
    pub removidos_item_ids: Vec<String>,
}

/// Resumo da suspensão dos `app_timer` de um app hospedado (`C4-16.1`, `C4-18.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoSuspensaoAppTimers {
    pub itens_afetados: u64,
    pub leases_revogados: u64,
    pub execucoes_canceladas: Vec<String>,
    pub item_ids: Vec<String>,
}

/// Resumo da cascata de ciclo de vida da conta ou área (`C6-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoCascataCicloVida {
    pub itens_afetados: u64,
    pub leases_revogados: u64,
    pub execucoes_canceladas: Vec<String>,
    pub esperas_limite_afetadas: u64,
    pub esperas_no_afetadas: u64,
}

#[derive(Debug, Clone)]
struct ScriptAgendaRow {
    item_id: String,
    modo_exec: String,
    executavel: String,
    args_json: String,
    comando_shell: String,
    cwd_rel: String,
    env_nao_secreto_json: String,
    chaves_refs_json: String,
    codigo_vazia: Option<i64>,
    estado_aprovacao: String,
    hash_exec_sha256: String,
    aprov_selo_hmac: Option<String>,
    aprovado_por: Option<String>,
    desafio_n3_id: Option<String>,
    desafio_n3_hash: Option<String>,
    aprovado_em: Option<i64>,
    atualizado_em: i64,
}
impl_from_row_sqlite!(ScriptAgendaRow {
    item_id,
    modo_exec,
    executavel,
    args_json,
    comando_shell,
    cwd_rel,
    env_nao_secreto_json,
    chaves_refs_json,
    codigo_vazia,
    estado_aprovacao,
    hash_exec_sha256,
    aprov_selo_hmac,
    aprovado_por,
    desafio_n3_id,
    desafio_n3_hash,
    aprovado_em,
    atualizado_em,
});

/// Registro persistido em `agenda_scripts` (`C6-09`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptAgendaRegistro {
    pub item_id: String,
    pub modo_exec: ModoExecScript,
    pub executavel: String,
    pub args: Vec<String>,
    pub comando_shell: String,
    pub cwd_rel: String,
    pub env_nao_secreto: BTreeMap<String, String>,
    pub chaves_refs: Vec<String>,
    pub codigo_vazia: Option<u8>,
    pub estado_aprovacao: EstadoAprovacaoScript,
    pub hash_exec_sha256: String,
    pub aprov_selo_hmac: Option<String>,
    pub aprovado_por: Option<String>,
    pub desafio_n3_id: Option<String>,
    pub desafio_n3_hash: Option<String>,
    pub aprovado_em: Option<i64>,
    pub atualizado_em: i64,
}

impl fmt::Debug for ScriptAgendaRegistro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptAgendaRegistro")
            .field("item_id", &self.item_id)
            .field("modo_exec", &self.modo_exec)
            .field("estado_aprovacao", &self.estado_aprovacao)
            .field("hash_exec_sha256", &self.hash_exec_sha256)
            .field("tem_selo_hmac", &self.aprov_selo_hmac.is_some())
            .field("aprovado_por", &self.aprovado_por)
            .field("tem_desafio_n3_hash", &self.desafio_n3_hash.is_some())
            .finish()
    }
}

impl TryFrom<ScriptAgendaRow> for ScriptAgendaRegistro {
    type Error = ErroRepositorioC6;

    fn try_from(r: ScriptAgendaRow) -> Result<Self, Self::Error> {
        let args: Vec<String> = serde_json::from_str(&r.args_json).map_err(|e| {
            ErroRepositorioC6::erro_interno(
                "script.args_json_corrompido",
                format!("Falha ao ler args_json de agenda_scripts: {e}"),
            )
        })?;
        let env_nao_secreto: BTreeMap<String, String> =
            serde_json::from_str(&r.env_nao_secreto_json).map_err(|e| {
                ErroRepositorioC6::erro_interno(
                    "script.env_json_corrompido",
                    format!("Falha ao ler env_nao_secreto_json de agenda_scripts: {e}"),
                )
            })?;
        let chaves_refs: Vec<String> = serde_json::from_str(&r.chaves_refs_json).map_err(|e| {
            ErroRepositorioC6::erro_interno(
                "script.chaves_json_corrompido",
                format!("Falha ao ler chaves_refs_json de agenda_scripts: {e}"),
            )
        })?;
        let codigo_vazia = r
            .codigo_vazia
            .and_then(|c| u8::try_from(c).ok())
            .filter(|&c| c != 0);
        Ok(Self {
            item_id: r.item_id,
            modo_exec: parse_modo_exec(&r.modo_exec)?,
            executavel: r.executavel,
            args,
            comando_shell: r.comando_shell,
            cwd_rel: r.cwd_rel,
            env_nao_secreto,
            chaves_refs,
            codigo_vazia,
            estado_aprovacao: parse_estado_aprovacao(&r.estado_aprovacao)?,
            hash_exec_sha256: r.hash_exec_sha256,
            aprov_selo_hmac: r.aprov_selo_hmac,
            aprovado_por: r.aprovado_por,
            desafio_n3_id: r.desafio_n3_id,
            desafio_n3_hash: r.desafio_n3_hash,
            aprovado_em: r.aprovado_em,
            atualizado_em: r.atualizado_em,
        })
    }
}

/// Especificação de proposta/edição de script para `agenda_scripts` (sempre nasce `pendente_n3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovoScriptC6 {
    pub item_id: String,
    pub modo_exec: ModoExecScript,
    pub executavel: String,
    pub args: Vec<String>,
    pub comando_shell: String,
    pub cwd_rel: String,
    pub env_nao_secreto: BTreeMap<String, String>,
    pub chaves_refs: Vec<String>,
    pub codigo_vazia: Option<u8>,
}

/// Script aprovado e validado em tempo constante pronto para `spawn` (`C6-09.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptVerificadoC6 {
    pub entrada: EntradaScriptC6,
    pub hash_exec_sha256: String,
    pub codigo_vazia: Option<u8>,
    pub aprovado_por: String,
}

#[derive(Debug, Clone)]
struct LeaseRow {
    item_id: String,
    fencing_token: i64,
    estado: String,
    detentor_id: String,
    execucao_id: Option<String>,
    adquirido_em: Option<i64>,
    heartbeat_em: Option<i64>,
    lease_expira_em: Option<i64>,
    disparo_enfileirado_em: Option<i64>,
    disparo_enfileirado_chave: Option<String>,
}
impl_from_row_sqlite!(LeaseRow {
    item_id,
    fencing_token,
    estado,
    detentor_id,
    execucao_id,
    adquirido_em,
    heartbeat_em,
    lease_expira_em,
    disparo_enfileirado_em,
    disparo_enfileirado_chave,
});

/// Estado de um lease na tabela `agenda_leases` (`C6-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseAgendaRegistro {
    pub item_id: String,
    pub fencing_token: i64,
    pub ativo: bool,
    pub detentor_id: String,
    pub execucao_id: Option<String>,
    pub adquirido_em: Option<i64>,
    pub heartbeat_em: Option<i64>,
    pub lease_expira_em: Option<i64>,
    pub disparo_enfileirado_em: Option<i64>,
    pub disparo_enfileirado_chave: Option<String>,
}

impl From<LeaseRow> for LeaseAgendaRegistro {
    fn from(r: LeaseRow) -> Self {
        Self {
            item_id: r.item_id,
            fencing_token: r.fencing_token,
            ativo: r.estado == "ativo",
            detentor_id: r.detentor_id,
            execucao_id: r.execucao_id,
            adquirido_em: r.adquirido_em,
            heartbeat_em: r.heartbeat_em,
            lease_expira_em: r.lease_expira_em,
            disparo_enfileirado_em: r.disparo_enfileirado_em,
            disparo_enfileirado_chave: r.disparo_enfileirado_chave,
        }
    }
}

#[derive(Debug, Clone)]
struct ExecucaoHistRow {
    id: String,
    item_id: String,
    chave_disparo: String,
    fencing_token: i64,
    origem_disparo: String,
    autoridade: String,
    estado: String,
    codigo_saida: Option<i64>,
    juntados: i64,
    sessao_id: Option<String>,
    no_id: Option<String>,
    resumo_redigido: String,
    aviso_emitido: i64,
    inicio_em: i64,
    fim_em: Option<i64>,
    duracao_ms: Option<i64>,
}
impl_from_row_sqlite!(ExecucaoHistRow {
    id,
    item_id,
    chave_disparo,
    fencing_token,
    origem_disparo,
    autoridade,
    estado,
    codigo_saida,
    juntados,
    sessao_id,
    no_id,
    resumo_redigido,
    aviso_emitido,
    inicio_em,
    fim_em,
    duracao_ms,
});

/// Linha lida de `agenda_execucoes_hist` (`C6-07`/`C6-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecucaoHistRegistro {
    pub id: String,
    pub item_id: String,
    pub chave_disparo: String,
    pub fencing_token: i64,
    pub origem_disparo: OrigemDisparoC6,
    pub autoridade: AutoridadeAgenda,
    pub estado: EstadoExecucaoC6,
    pub codigo_saida: Option<i32>,
    pub juntados: u32,
    pub sessao_id: Option<String>,
    pub no_id: Option<String>,
    pub resumo_redigido: String,
    pub aviso_emitido: bool,
    pub inicio_em: i64,
    pub fim_em: Option<i64>,
    pub duracao_ms: Option<i64>,
}

impl TryFrom<ExecucaoHistRow> for ExecucaoHistRegistro {
    type Error = ErroRepositorioC6;

    fn try_from(r: ExecucaoHistRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            item_id: r.item_id,
            chave_disparo: r.chave_disparo,
            fencing_token: r.fencing_token,
            origem_disparo: parse_origem_disparo(&r.origem_disparo)?,
            autoridade: parse_autoridade_agenda(&r.autoridade)?,
            estado: parse_estado_execucao(&r.estado)?,
            codigo_saida: r.codigo_saida.and_then(|c| i32::try_from(c).ok()),
            juntados: u32::try_from(r.juntados).unwrap_or(1),
            sessao_id: r.sessao_id,
            no_id: r.no_id,
            resumo_redigido: r.resumo_redigido,
            aviso_emitido: r.aviso_emitido != 0,
            inicio_em: r.inicio_em,
            fim_em: r.fim_em,
            duracao_ms: r.duracao_ms,
        })
    }
}

/// Parâmetros de aquisição atômica da cerca `A6` (`C6-07.1`).
#[derive(Debug, Clone)]
pub struct RequisicaoDisparoA6<'a> {
    pub item_id: &'a str,
    pub detentor_id: &'a str,
    pub chave_disparo: &'a ChaveDisparo,
    pub origem_disparo: OrigemDisparoC6,
    pub juntados: u32,
    pub sessao_id: Option<&'a str>,
    pub agora_s: i64,
    pub lease_ttl_s: i64,
    pub limpar_enfileirado: bool,
    /// Chave HMAC obrigatória quando o item possuir linha em `agenda_scripts` (`C6-09.3`).
    pub chave_aprovacao: Option<&'a ChaveAprovacao>,
}

/// Lease + execução adquiridos atomicamente sob cerca `A6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisparoAdquiridoA6 {
    pub execucao_id: String,
    pub item_id: String,
    pub chave_disparo: String,
    pub fencing_token: i64,
    pub lease_expira_em: i64,
    pub autoridade: AutoridadeAgenda,
}

/// Resultado determinístico da tentativa de aquisição sob cerca `A6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoDisparoA6 {
    Adquirido(DisparoAdquiridoA6),
    JaDisparadoNoSlot,
    PuladoJaRodando,
    EnfileiradoUm {
        disparo_enfileirado_chave: String,
        substituiu_anterior: bool,
    },
    CancelarAnteriorRequerido {
        execucao_atual_id: Option<String>,
        fencing_atual: i64,
    },
    BloqueadoSemAprovacao {
        execucao_id: String,
        codigo_saida: i32,
        motivo: String,
    },
}

/// Entrada de conclusão de execução sob proteção `fencing_token` (`C6-07.2`, `C6-08.3`).
#[derive(Debug, Clone)]
pub struct DesfechoExecucaoA6<'a> {
    pub item_id: &'a str,
    pub execucao_id: &'a str,
    pub fencing_token: i64,
    pub estado: EstadoExecucaoC6,
    pub codigo_saida: Option<i32>,
    pub resumo_bruto: &'a str,
    pub aviso_emitido: bool,
    pub fim_em: i64,
    pub duracao_ms: i64,
    pub proxima_em_normal: Option<i64>,
    /// Periodicidade em minutos (para avaliação de limiar de falhas consecutivas `C6-08.3`).
    pub periodicidade_min: Option<u32>,
    /// Se `true` e `estado` é `Falhou`/`Timeout`, aplica backoff `30 s -> 120 s -> 600 s` (máx. 3).
    pub eh_oneshot_transitorio: bool,
    /// Se `Some(max)` e `falhas_seguidas >= max`, abre o disjuntor desligando/suspendendo o item.
    pub disjuntor_max_falhas: Option<u32>,
}

/// R2: resultado de [`RepositorioC6::julgar_turno_da_execucao_a6`] e
/// [`RepositorioC6::falhar_execucao_despachada_a6`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JulgamentoTurnoA6 {
    /// O turno com erro somou uma falha (a primeira vez para esta execução).
    pub contou: bool,
    pub falhas_seguidas: u32,
    /// A falha somada acabou de colocar a rotina em pausa pelo freio (`suspensa_por = 'freio'`).
    pub desligou: bool,
    /// A rotina está em pausa pelo freio após este julgamento (seja agora ou em retentativa).
    pub em_pausa_freio: bool,
    /// A rotina estava pausada pelo freio e voltou ao normal automaticamente.
    pub saiu_do_freio: bool,
    /// Próxima tentativa de recuo gravada quando `em_pausa_freio` é verdadeiro.
    pub proxima_tentativa_em: Option<i64>,
}

/// Resultado da conclusão de execução com backoff, disjuntor e eventual disparo enfileirado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoConclusaoA6 {
    pub falhas_seguidas: u32,
    pub atingiu_alarme_falhas: bool,
    /// A execução acabou de abrir o disjuntor (transição para pausa pelo freio ou desligamento
    /// one-shot). Em retentativas subsequentes já em `suspensa_por = 'freio'`, fica `false`.
    pub disjuntor_aberto: bool,
    /// A rotina está em pausa pelo freio (`suspensa_por = 'freio'`) após esta conclusão.
    pub em_pausa_freio: bool,
    /// A rotina saiu automaticamente de `suspensa_por = 'freio'` após sucesso.
    pub saiu_do_freio: bool,
    /// R2: a execução barrada pelo teto de 24 h desligou o item (e a rotina espelhada).
    pub desligou_pelo_teto: bool,
    pub backoff_aplicado_s: Option<u64>,
    pub proxima_em_atualizada: Option<i64>,
    pub disparo_enfileirado_pendente: Option<String>,
}

// =============================================================================
// Estruturas de Avisos (`C6-14..C6-18`)
// =============================================================================

#[derive(Debug, Clone)]
struct AvisoCentralRow {
    id: String,
    ref_push: String,
    destinatario: String,
    area_id: Option<String>,
    origem_tipo: String,
    origem_id: String,
    categoria_push: String,
    gravidade: String,
    chave_dedupe: String,
    titulo: String,
    detalhe: String,
    rota_destino: String,
    sinais_texto_json: String,
    ocorrencias: i64,
    lido_em: Option<i64>,
    ultimo_push_em: Option<i64>,
    criado_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(AvisoCentralRow {
    id,
    ref_push,
    destinatario,
    area_id,
    origem_tipo,
    origem_id,
    categoria_push,
    gravidade,
    chave_dedupe,
    titulo,
    detalhe,
    rota_destino,
    sinais_texto_json,
    ocorrencias,
    lido_em,
    ultimo_push_em,
    criado_em,
    atualizado_em,
});

/// Registro persistido em `avisos_central` (`C6-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvisoCentralRegistro {
    pub id: String,
    pub ref_push: String,
    pub destinatario: String,
    pub area_id: Option<String>,
    pub origem_tipo: String,
    pub origem_id: String,
    pub categoria_push: String,
    pub gravidade: GravidadeAviso,
    pub chave_dedupe: String,
    pub titulo: String,
    pub detalhe: String,
    pub rota_destino: String,
    pub sinais_texto: Vec<String>,
    pub ocorrencias: u32,
    pub lido_em: Option<i64>,
    pub ultimo_push_em: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl TryFrom<AvisoCentralRow> for AvisoCentralRegistro {
    type Error = ErroRepositorioC6;

    fn try_from(r: AvisoCentralRow) -> Result<Self, Self::Error> {
        let sinais_texto: Vec<String> =
            serde_json::from_str(&r.sinais_texto_json).unwrap_or_default();
        Ok(Self {
            id: r.id,
            ref_push: r.ref_push,
            destinatario: r.destinatario,
            area_id: r.area_id,
            origem_tipo: r.origem_tipo,
            origem_id: r.origem_id,
            categoria_push: r.categoria_push,
            gravidade: parse_gravidade_aviso(&r.gravidade)?,
            chave_dedupe: r.chave_dedupe,
            titulo: r.titulo,
            detalhe: r.detalhe,
            rota_destino: r.rota_destino,
            sinais_texto,
            ocorrencias: u32::try_from(r.ocorrencias).unwrap_or(1),
            lido_em: r.lido_em,
            ultimo_push_em: r.ultimo_push_em,
            criado_em: r.criado_em,
            atualizado_em: r.atualizado_em,
        })
    }
}

#[derive(Debug, Clone)]
struct ContadoresAvisosRow {
    nao_lidos_total: i64,
    nao_lidos_rotinas: i64,
    nao_lidos_criticos: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(ContadoresAvisosRow {
    nao_lidos_total,
    nao_lidos_rotinas,
    nao_lidos_criticos,
    atualizado_em,
});

/// Contadores mantidos na escrita em `avisos_contadores` (zero `COUNT(*)` em leitura de tela).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContadoresAvisos {
    pub nao_lidos_total: u64,
    pub nao_lidos_rotinas: u64,
    pub nao_lidos_criticos: u64,
    pub atualizado_em: i64,
}

impl From<ContadoresAvisosRow> for ContadoresAvisos {
    fn from(r: ContadoresAvisosRow) -> Self {
        Self {
            nao_lidos_total: u64::try_from(r.nao_lidos_total).unwrap_or(0),
            nao_lidos_rotinas: u64::try_from(r.nao_lidos_rotinas).unwrap_or(0),
            nao_lidos_criticos: u64::try_from(r.nao_lidos_criticos).unwrap_or(0),
            atualizado_em: r.atualizado_em,
        }
    }
}

#[derive(Debug, Clone)]
struct PushPreferenciasRow {
    duvida: i64,
    permissao: i64,
    aviso: i64,
    entrega: i64,
    silencio_inicio_min: Option<i64>,
    silencio_fim_min: Option<i64>,
    fuso_iana: String,
}
impl_from_row_sqlite!(PushPreferenciasRow {
    duvida,
    permissao,
    aviso,
    entrega,
    silencio_inicio_min,
    silencio_fim_min,
    fuso_iana,
});

/// Envelope fechado de Push Neutro (`M-16`, `CM-24.1`, `C6-16.2`):
/// carrega **exclusivamente** `{ ref, cat, n }` — zero título, detalhe ou texto dinâmico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopePushNeutro {
    #[serde(rename = "ref")]
    pub ref_opaca: String,
    pub cat: String,
    pub n: u64,
}

/// Entrada para emissão de aviso no pipeline unificado `C6-16`/`C6-17`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovoAvisoC6 {
    pub destinatario: String,
    pub area_id: Option<String>,
    pub origem_tipo: String,
    pub origem_id: String,
    pub categoria_push: String,
    pub gravidade: GravidadeAviso,
    pub chave_dedupe: String,
    pub titulo: String,
    pub detalhe: String,
    pub rota_destino: Option<String>,
    pub silencioso: bool,
    pub origem_taxa: Option<OrigemTaxaAviso>,
    pub agora_s: i64,
}

/// Resultado da emissão de aviso (criado, deduplicado ou bloqueado por taxa `429`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoEmissaoAvisoC6 {
    Aceito {
        aviso: Box<AvisoCentralRegistro>,
        deduplicado: bool,
        contadores: ContadoresAvisos,
        push_neutro: Option<EnvelopePushNeutro>,
        push_em_cooldown: bool,
        push_suprimido_silencio: bool,
    },
    Limitado {
        retry_after_s: i64,
        aviso_supressao_emitido: bool,
        status_http: u16,
        codigo_saida_cli: i32,
    },
}

/// Filtro de listagem de `GET /api/v1/por-ti/avisos` (`C6-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FiltroAvisosPorTi {
    #[default]
    Todos,
    NaoLidos,
    PrecisaDeTi,
    Pessoas,
    Rotinas,
}

/// Resposta paginada da central de avisos com contadores mantidos na escrita.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListaAvisosPorTi {
    pub itens: Vec<AvisoCentralRegistro>,
    pub contadores: ContadoresAvisos,
}

/// Resultado da marcação de avisos como lidos (`POST /leituras` ou `marcar-lidos`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoLeituraAviso {
    pub marcados_qtd: u64,
    pub contadores: ContadoresAvisos,
    pub push_badge_silencioso: EnvelopePushNeutro,
}

// =============================================================================
// Estruturas de Cotas `(conta, grupo_cota)`, Restrições de Modelo e Esperas
// =============================================================================

#[derive(Debug, Clone)]
struct CotaGrupoRow {
    id: i64,
    escopo_conta: String,
    dono_pessoa: Option<String>,
    provedor: String,
    conta_id: String,
    grupo_cota: String,
    apelido_conta: String,
    estado_conta: String,
    estado_grupo: String,
    uso_5h_pct: f64,
    volta_5h_em: Option<i64>,
    uso_semanal_pct: f64,
    volta_semanal_em: Option<i64>,
    volta_efetiva_em: Option<i64>,
    ultimo_erro_codigo: String,
    verificacao_reteste_em: Option<i64>,
    medido_em: i64,
    atualizado_em: i64,
    fonte_ultima_marca: String,
    marca_erro_em: Option<i64>,
    medido_5h_em: Option<i64>,
    medido_semanal_em: Option<i64>,
}
impl_from_row_sqlite!(CotaGrupoRow {
    id,
    escopo_conta,
    dono_pessoa,
    provedor,
    conta_id,
    grupo_cota,
    apelido_conta,
    estado_conta,
    estado_grupo,
    uso_5h_pct,
    volta_5h_em,
    uso_semanal_pct,
    volta_semanal_em,
    volta_efetiva_em,
    ultimo_erro_codigo,
    verificacao_reteste_em,
    medido_em,
    atualizado_em,
    fonte_ultima_marca,
    marca_erro_em,
    medido_5h_em,
    medido_semanal_em,
});

/// Registro persistido em `agentes_cotas_estado` (`C6-19`, `EP12-05`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CotaGrupoRegistro {
    pub id: i64,
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub apelido_conta: String,
    pub estado_conta: String,
    pub estado_grupo: String,
    pub uso_5h_pct: f64,
    pub volta_5h_em: Option<i64>,
    pub uso_semanal_pct: f64,
    pub volta_semanal_em: Option<i64>,
    pub volta_efetiva_em: Option<i64>,
    pub ultimo_erro_codigo: String,
    pub verificacao_reteste_em: Option<i64>,
    pub medido_em: i64,
    pub atualizado_em: i64,
    pub fonte_ultima_marca: String,
    pub marca_erro_em: Option<i64>,
    pub medido_5h_em: Option<i64>,
    pub medido_semanal_em: Option<i64>,
    pub livre: bool,
}

impl From<CotaGrupoRow> for CotaGrupoRegistro {
    fn from(r: CotaGrupoRow) -> Self {
        let livre =
            r.estado_conta == "ativa" && matches!(r.estado_grupo.as_str(), "livre" | "aviso_80");
        Self {
            id: r.id,
            escopo_conta: r.escopo_conta,
            dono_pessoa: r.dono_pessoa,
            provedor: r.provedor,
            conta_id: r.conta_id,
            grupo_cota: r.grupo_cota,
            apelido_conta: r.apelido_conta,
            estado_conta: r.estado_conta,
            estado_grupo: r.estado_grupo,
            uso_5h_pct: r.uso_5h_pct,
            volta_5h_em: r.volta_5h_em,
            uso_semanal_pct: r.uso_semanal_pct,
            volta_semanal_em: r.volta_semanal_em,
            volta_efetiva_em: r.volta_efetiva_em,
            ultimo_erro_codigo: r.ultimo_erro_codigo,
            verificacao_reteste_em: r.verificacao_reteste_em,
            medido_em: r.medido_em,
            atualizado_em: r.atualizado_em,
            fonte_ultima_marca: r.fonte_ultima_marca,
            marca_erro_em: r.marca_erro_em,
            medido_5h_em: r.medido_5h_em,
            medido_semanal_em: r.medido_semanal_em,
            livre,
        }
    }
}

/// Tipo de evento de limite recebido do contrato do motor (`C6-19.2`, `EP12-05`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum TipoEventoCotaC6 {
    /// Leitura periódica de uso (`fonte = 'leitura_uso'`) de uma janela específica (`5h` ou `semanal`).
    LeituraUso {
        janela_semanal: bool,
        uso_pct: f64,
        volta_em: Option<i64>,
    },
    /// Erro de turno indicando esgotamento na janela de 5 h.
    Limitado5h { volta_em: Option<i64> },
    /// Erro de turno indicando esgotamento na janela semanal.
    LimitadoSemanal { volta_em: Option<i64> },
    /// Evento `limite { tipo: "limitado" }` sem janela identificada (`EP12-05`):
    /// grava `estado_grupo = 'limitado_5h'` + `ultimo_erro_codigo = 'limitado_janela_desconhecida'`.
    LimitadoJanelaDesconhecida { volta_em: Option<i64> },
    /// Bloqueio do grupo inteiro por crédito à parte (sem modelo específico).
    CreditoAparteGrupo,
}

/// Entrada de atualização de cota em `agentes_cotas_estado` (`C6-19`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AtualizacaoCotaGrupoC6 {
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub apelido_conta: String,
    pub estado_conta: String,
    pub evento: TipoEventoCotaC6,
    pub agora_s: i64,
}

#[derive(Debug, Clone)]
struct RestricaoModeloRow {
    id: i64,
    escopo_conta: String,
    dono_pessoa: Option<String>,
    provedor: String,
    conta_id: String,
    grupo_cota: String,
    modelo: String,
    motivo: String,
    volta_em: Option<i64>,
    medido_em: i64,
    atualizado_em: i64,
}
impl_from_row_sqlite!(RestricaoModeloRow {
    id,
    escopo_conta,
    dono_pessoa,
    provedor,
    conta_id,
    grupo_cota,
    modelo,
    motivo,
    volta_em,
    medido_em,
    atualizado_em,
});

/// Registro persistido em `agentes_modelos_restricoes` (`§6.1.C`, `EP12-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestricaoModeloRegistro {
    pub id: i64,
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub modelo: String,
    pub motivo: String,
    pub volta_em: Option<i64>,
    pub medido_em: i64,
    pub atualizado_em: i64,
}

impl From<RestricaoModeloRow> for RestricaoModeloRegistro {
    fn from(r: RestricaoModeloRow) -> Self {
        Self {
            id: r.id,
            escopo_conta: r.escopo_conta,
            dono_pessoa: r.dono_pessoa,
            provedor: r.provedor,
            conta_id: r.conta_id,
            grupo_cota: r.grupo_cota,
            modelo: r.modelo,
            motivo: r.motivo,
            volta_em: r.volta_em,
            medido_em: r.medido_em,
            atualizado_em: r.atualizado_em,
        }
    }
}

/// Entrada para gravação de restrição por modelo individual (`EP12-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovaRestricaoModeloC6 {
    pub escopo_conta: String,
    pub dono_pessoa: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub modelo: String,
    pub motivo: String,
    pub volta_em: Option<i64>,
    pub agora_s: i64,
}

/// Projeção sanitizada de um modelo restrito em `GET /api/v1/agentes/limites` (`C6-22.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeloRestritoPublico {
    pub modelo: String,
    pub grupo_cota: String,
    pub motivo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volta_em: Option<i64>,
    pub medido_em: i64,
}

/// Projeção sanitizada de um grupo de cota em `GET /api/v1/agentes/limites` (`C6-22.3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrupoCotaPublico {
    pub grupo_cota: String,
    pub estado_grupo: String,
    pub uso_5h_pct: f64,
    pub volta_5h_em: Option<i64>,
    pub uso_semanal_pct: f64,
    pub volta_semanal_em: Option<i64>,
    pub volta_efetiva_em: Option<i64>,
    pub livre: bool,
    pub medido_em: i64,
}

/// Projeção sanitizada de uma conta em `GET /api/v1/agentes/limites` (zero segredos, `C6-22.3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContaLimitesPublica {
    pub provedor: String,
    pub conta_id: String,
    pub apelido: String,
    pub escopo: String,
    pub estado_conta: String,
    pub grupos: Vec<GrupoCotaPublico>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub modelos_restritos: Vec<ModeloRestritoPublico>,
}

/// Resposta consolidada e sanitizada de `GET /api/v1/agentes/limites` (`C6-22`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RespostaLimitesAgentesC6 {
    pub atualizado_em: i64,
    pub contas: Vec<ContaLimitesPublica>,
    pub esperas_ativas_qtd: u64,
}

#[derive(Debug, Clone)]
struct EsperaLimiteRow {
    id: String,
    pessoa: String,
    sessao_id: Option<String>,
    item_id: Option<String>,
    provedor: String,
    conta_id: String,
    grupo_cota: String,
    motivo_limite: String,
    modelo: Option<String>,
    volta_em: i64,
    retomar_em: i64,
    tentativas: i64,
    max_tentativas: i64,
    fencing_token: i64,
    estado: String,
    ultimo_disparo_em: Option<i64>,
    criado_em: i64,
    atualizado_em: i64,
    cancelado_em: Option<i64>,
}
impl_from_row_sqlite!(EsperaLimiteRow {
    id,
    pessoa,
    sessao_id,
    item_id,
    provedor,
    conta_id,
    grupo_cota,
    motivo_limite,
    modelo,
    volta_em,
    retomar_em,
    tentativas,
    max_tentativas,
    fencing_token,
    estado,
    ultimo_disparo_em,
    criado_em,
    atualizado_em,
    cancelado_em,
});

/// Registro persistido em `agenda_esperas_limite` (`C6-21`, `AGT-22`, `EP12-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsperaLimiteRegistro {
    pub id: String,
    pub pessoa: String,
    pub sessao_id: Option<String>,
    pub item_id: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub motivo_limite: String,
    pub modelo: Option<String>,
    pub volta_em: i64,
    pub retomar_em: i64,
    pub tentativas: u32,
    pub max_tentativas: u32,
    pub fencing_token: i64,
    pub estado: String,
    pub ultimo_disparo_em: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub cancelado_em: Option<i64>,
}

impl From<EsperaLimiteRow> for EsperaLimiteRegistro {
    fn from(r: EsperaLimiteRow) -> Self {
        Self {
            id: r.id,
            pessoa: r.pessoa,
            sessao_id: r.sessao_id,
            item_id: r.item_id,
            provedor: r.provedor,
            conta_id: r.conta_id,
            grupo_cota: r.grupo_cota,
            motivo_limite: r.motivo_limite,
            modelo: r.modelo,
            volta_em: r.volta_em,
            retomar_em: r.retomar_em,
            tentativas: u32::try_from(r.tentativas).unwrap_or(0),
            max_tentativas: u32::try_from(r.max_tentativas).unwrap_or(5),
            fencing_token: r.fencing_token,
            estado: r.estado,
            ultimo_disparo_em: r.ultimo_disparo_em,
            criado_em: r.criado_em,
            atualizado_em: r.atualizado_em,
            cancelado_em: r.cancelado_em,
        }
    }
}

/// Entrada para criação de espera por cota/limite (`C6-21.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovaEsperaLimiteC6 {
    pub id: Option<String>,
    pub pessoa: String,
    pub sessao_id: Option<String>,
    pub item_id: Option<String>,
    pub provedor: String,
    pub conta_id: String,
    pub grupo_cota: String,
    pub motivo_limite: String,
    pub modelo: Option<String>,
    pub volta_em: i64,
    pub jitter_s: i64,
    pub max_tentativas: Option<u32>,
    pub agora_s: i64,
}

/// Resultado da tentativa de aquisição atômica de retomada em `agenda_esperas_limite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoRetomadaLimite {
    Adquirida {
        espera: EsperaLimiteRegistro,
        chave_disparo: String,
    },
    AindaNaoPronta,
    Esgotada {
        espera: EsperaLimiteRegistro,
    },
    Inelegivel {
        motivo: String,
    },
}

/// Resumo da reconciliação de `agenda_esperas_limite` na partida do serviço (`C6-21.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResumoReconciliacaoEsperasLimite {
    pub retomando_recuperadas: u64,
    pub marcadas_esgotadas: u64,
}

#[derive(Debug, Clone)]
struct EsperaNoRow {
    id: String,
    pessoa: String,
    no_id: String,
    usuario_so_esperado: String,
    sessao_id: Option<String>,
    item_id: Option<String>,
    motivo: String,
    fencing_token: i64,
    estado: String,
    criado_em: i64,
    expira_em: i64,
    acordada_em: Option<i64>,
    resolvida_em: Option<i64>,
}
impl_from_row_sqlite!(EsperaNoRow {
    id,
    pessoa,
    no_id,
    usuario_so_esperado,
    sessao_id,
    item_id,
    motivo,
    fencing_token,
    estado,
    criado_em,
    expira_em,
    acordada_em,
    resolvida_em,
});

/// Registro persistido em `agenda_esperas_no` (`C6-23`, `PC-10` + `A7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsperaNoRegistro {
    pub id: String,
    pub pessoa: String,
    pub no_id: String,
    pub usuario_so_esperado: String,
    pub sessao_id: Option<String>,
    pub item_id: Option<String>,
    pub motivo: String,
    pub fencing_token: i64,
    pub estado: EstadoEsperaNo,
    pub criado_em: i64,
    pub expira_em: i64,
    pub acordada_em: Option<i64>,
    pub resolvida_em: Option<i64>,
}

impl TryFrom<EsperaNoRow> for EsperaNoRegistro {
    type Error = ErroRepositorioC6;

    fn try_from(r: EsperaNoRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            pessoa: r.pessoa,
            no_id: r.no_id,
            usuario_so_esperado: r.usuario_so_esperado,
            sessao_id: r.sessao_id,
            item_id: r.item_id,
            motivo: r.motivo,
            fencing_token: r.fencing_token,
            estado: parse_estado_espera_no(&r.estado)?,
            criado_em: r.criado_em,
            expira_em: r.expira_em,
            acordada_em: r.acordada_em,
            resolvida_em: r.resolvida_em,
        })
    }
}

/// Resultado do registro SQLite de espera por computador/nó (`C6-23.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoEsperaNoSqlite {
    JaConectado { no_id: String },
    Criada { espera: EsperaNoRegistro },
    Deduplicada { espera: EsperaNoRegistro },
}

// =============================================================================
// Estruturas de `eventos.db` (logs, telemetria wrappers, auditoria, outbox/consumo)
// =============================================================================

#[derive(Debug, Clone)]
struct LogExecucaoRow {
    id: i64,
    execucao_id: String,
    item_id: String,
    pessoa: String,
    fencing_token: i64,
    stdout_stderr_redigido: String,
    bytes_totais: i64,
    truncado: i64,
    segredos_redigidos_qtd: i64,
    sinais_texto_json: String,
    gravado_em: i64,
}
impl_from_row_sqlite!(LogExecucaoRow {
    id,
    execucao_id,
    item_id,
    pessoa,
    fencing_token,
    stdout_stderr_redigido,
    bytes_totais,
    truncado,
    segredos_redigidos_qtd,
    sinais_texto_json,
    gravado_em,
});

/// Registro persistido em `eventos.db.agenda_execucoes_log` (`<= 256 KiB` UTF-8 redigido).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogExecucaoRegistro {
    pub id: i64,
    pub execucao_id: String,
    pub item_id: String,
    pub pessoa: String,
    pub fencing_token: i64,
    pub stdout_stderr_redigido: String,
    pub bytes_totais: u64,
    pub truncado: bool,
    pub segredos_redigidos_qtd: usize,
    pub sinais_texto: Vec<String>,
    pub gravado_em: i64,
}

impl From<LogExecucaoRow> for LogExecucaoRegistro {
    fn from(r: LogExecucaoRow) -> Self {
        let sinais_texto: Vec<String> =
            serde_json::from_str(&r.sinais_texto_json).unwrap_or_default();
        Self {
            id: r.id,
            execucao_id: r.execucao_id,
            item_id: r.item_id,
            pessoa: r.pessoa,
            fencing_token: r.fencing_token,
            stdout_stderr_redigido: r.stdout_stderr_redigido,
            bytes_totais: u64::try_from(r.bytes_totais).unwrap_or(0),
            truncado: r.truncado != 0,
            segredos_redigidos_qtd: usize::try_from(r.segredos_redigidos_qtd).unwrap_or(0),
            sinais_texto,
            gravado_em: r.gravado_em,
        }
    }
}

/// Entrada para gravação de saída bruta (redigida e truncada em `<= 256 KiB` antes da persistência).
#[derive(Debug, Clone)]
pub struct NovoLogExecucaoC6<'a> {
    pub execucao_id: &'a str,
    pub item_id: &'a str,
    pub pessoa: &'a str,
    pub fencing_token: i64,
    pub saida_bruta: &'a [u8],
    pub gravado_em: i64,
}

#[derive(Debug, Clone)]
struct TelemetriaWrapperRow {
    wrapper_tipo: String,
    chamador_resumo: String,
    pessoa: String,
    em: i64,
}
impl_from_row_sqlite!(TelemetriaWrapperRow {
    wrapper_tipo,
    chamador_resumo,
    pessoa,
    em,
});

/// Linha lida de `eventos.db.registro` (auditoria append-only sem segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAuditoriaC6 {
    pub id: i64,
    pub email: String,
    pub via: String,
    pub acao: String,
    pub alvo: String,
    pub detalhe: String,
    pub em: i64,
}
impl_from_row_sqlite!(RegistroAuditoriaC6 {
    id,
    email,
    via,
    acao,
    alvo,
    detalhe,
    em,
});

/// Evento drenado em `eventos.db.eventos_consumo` (`CM-2.4` / `CM-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoConsumoC6 {
    pub seq_global: i64,
    pub evento_id: Option<i64>,
    pub sessao_id: String,
    pub no_id: String,
    pub area_id: String,
    pub pessoa: String,
    pub nome: String,
    pub hora: String,
    pub envelope_json: String,
    pub tamanho_bytes: i64,
    pub criado_em: i64,
}
impl_from_row_sqlite!(EventoConsumoC6 {
    seq_global,
    evento_id,
    sessao_id,
    no_id,
    area_id,
    pessoa,
    nome,
    hora,
    envelope_json,
    tamanho_bytes,
    criado_em,
});

/// Resultado do despacho da CLI `orq-cron` via UDS `SO_PEERCRED` (`C6-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "acao", rename_all = "snake_case")]
pub enum ResultadoOrqCronSqlite {
    Lista {
        itens: Vec<ItemAgendaRegistro>,
    },
    Estado {
        item: Box<ItemAgendaRegistro>,
        lease: Option<Box<LeaseAgendaRegistro>>,
        ultima_execucao: Option<Box<ExecucaoHistRegistro>>,
    },
    Disparo {
        disparo: ResultadoDisparoA6,
    },
    Envolvido {
        nome: String,
        teto_min: u16,
        codigo_vazia: Option<i32>,
    },
}

/// Entrada estruturada para gravação append-only em `eventos.db.registro` (`S-38`).
#[derive(Debug, Clone)]
pub struct EntradaAuditoriaC6<'a> {
    pub email: &'a str,
    pub via: &'a str,
    pub acao: &'a str,
    pub alvo: &'a str,
    pub detalhe_json: &'a Value,
    pub em_s: i64,
}

/// Contexto operacional de uma chamada UDS `orq-cron` (`C6-12.1`).
#[derive(Debug)]
pub struct ContextoOrqCronUds<'a> {
    pub peer: &'a CredencialPeerUds,
    pub identidade: &'a IdentidadePeerUds,
    pub chave_aprovacao: &'a ChaveAprovacao,
    pub detentor_id: &'a str,
    pub agora_s: i64,
}

/// Parâmetros da troca atômica de `dono_motor` em lote (`C6-07.3`, `C6-27`).
#[derive(Debug, Clone)]
pub struct OpcoesTrocaDonoLote<'a> {
    pub de: DonoMotor,
    pub para: DonoMotor,
    pub exigir_scripts_aprovados: bool,
    pub ator: &'a str,
    pub agora_s: i64,
}

/// Item importado para o C6 (`agenda_migracao_estado`) com o estado do script dele, para o
/// operador local decidir o que aprovar e o que virar por lote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemImportadoC6 {
    pub item_id: String,
    pub tipo: String,
    pub pessoa: String,
    pub slug: String,
    pub dono_motor: String,
    pub lote_virada: i64,
    pub importado_em: i64,
    /// `None`: item sem script (rotina de agente sem `gate_cmd`).
    pub estado_aprovacao: Option<String>,
    pub hash_exec_sha256: Option<String>,
    pub script_atualizado_em: Option<i64>,
}

impl_from_row_sqlite!(ItemImportadoC6 {
    item_id,
    tipo,
    pessoa,
    slug,
    dono_motor,
    lote_virada,
    importado_em,
    estado_aprovacao,
    hash_exec_sha256,
    script_atualizado_em,
});

// =============================================================================
// Repositório SQLite canônico do Caderno 6 (`RepositorioC6`)
// =============================================================================

/// Códigos de ação (`auth_desafios.acao_codigo`) que valem para aprovar script ou `gate_cmd` de
/// rotina em [`RepositorioC6::aprovar_script_nivel3_com_prova`]. A rota tem de criar o desafio
/// com um destes (recomendado: `agenda.script.aprovar` e `agenda.rotina.aprovar`).
pub const ACOES_APROVACAO_SCRIPT_N3: [&str; 4] = [
    "script.aprovar",
    "agenda.script.aprovar",
    "rotina.script.aprovar",
    "agenda.rotina.aprovar",
];

/// Código de ação (`auth_desafios.acao_codigo`) da aprovação em lote
/// ([`RepositorioC6::aprovar_scripts_nivel3_lote_com_prova`]): um desafio cujo `alvo` lista cada
/// item e o seu hash. Fica fora de [`ACOES_APROVACAO_SCRIPT_N3`] de propósito: a aprovação
/// individual não aceita uma prova de lote.
pub const ACAO_APROVACAO_LOTE_N3: &str = "agenda.aprovar_lote";

/// Teto de itens de uma aprovação em lote ([`RepositorioC6::aprovar_scripts_nivel3_lote_com_prova`]).
pub const APROVACAO_LOTE_MAX_ITENS: usize = 100;

/// Um item de [`RepositorioC6::aprovar_scripts_nivel3_lote_com_prova`]: o `agenda_itens.id` e o
/// `hash_exec_sha256` que a pessoa viu no resumo do desafio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemAprovacaoLoteC6 {
    pub item_id: String,
    pub hash_exec_esperado: String,
}

/// Token de gatilho externo recém-rotacionado ([`RepositorioC6::rotacionar_token_rotina`]).
/// O `token` claro só existe aqui (some da memória ao cair); `Debug` não o mostra.
pub struct TokenRotinaRotacionado {
    pub item_id: String,
    pub rotina_so_id: i64,
    pub token: zeroize::Zeroizing<String>,
    /// Últimos 4 caracteres do token (o que a tela mostra depois).
    pub dica: String,
}

impl fmt::Debug for TokenRotinaRotacionado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRotinaRotacionado")
            .field("item_id", &self.item_id)
            .field("rotina_so_id", &self.rotina_so_id)
            .field("token", &"[REDACTED]")
            .field("dica", &self.dica)
            .finish()
    }
}

/// Repositório SQLite transacional do Caderno 6 sobre `nucleo.db` e `eventos.db` (`C6-29`).
#[derive(Clone)]
pub struct RepositorioC6 {
    nucleo: SqlitePool,
    eventos: Option<SqlitePool>,
}

impl RepositorioC6 {
    /// Construtor de produção: confere que `nucleo.db` e `eventos.db` estão exatamente na versão do
    /// esquema oficial da fundação (`VERSAO_ESQUEMA_NUCLEO` / `VERSAO_ESQUEMA_EVENTOS`) e falha
    /// fechado se não estiverem. Não roda DDL: todos os objetos do caderno vêm da migração oficial.
    pub async fn abrir_sobre_esquema_oficial(
        nucleo: SqlitePool,
        eventos: SqlitePool,
    ) -> Result<Self, ErroRepositorioC6> {
        nucleo_fundacao::esquema::conferir_esquema_oficial(&nucleo, Some(&eventos))
            .await
            .map_err(|e| {
                ErroRepositorioC6::conflito("esquema.versao_inesperada", e.to_string())
                    .com_regra("C6-29")
            })?;
        Ok(Self::novo(nucleo, eventos))
    }

    /// Cria repositório acoplado a `nucleo.db` e `eventos.db`.
    pub fn novo(nucleo: SqlitePool, eventos: SqlitePool) -> Self {
        Self {
            nucleo,
            eventos: Some(eventos),
        }
    }

    /// Cria repositório acoplado apenas a `nucleo.db` (gravações em `eventos.db` desabilitadas).
    pub fn somente_nucleo(nucleo: SqlitePool) -> Self {
        Self {
            nucleo,
            eventos: None,
        }
    }

    pub fn pool_nucleo(&self) -> &SqlitePool {
        &self.nucleo
    }

    pub fn pool_eventos(&self) -> Option<&SqlitePool> {
        self.eventos.as_ref()
    }

    /// Aplica idempotentemente (`2x`) `DDL_NUCLEO_C6` e, quando acoplado, `DDL_EVENTOS_C6`.
    pub async fn inicializar_esquemas(&self) -> Result<(), ErroRepositorioC6> {
        aplicar_esquema_nucleo_c6(&self.nucleo).await?;
        if let Some(ref ev) = self.eventos {
            aplicar_esquema_eventos_c6(ev).await?;
        }
        Ok(())
    }

    /// Valida `PRAGMA integrity_check == "ok"` e `PRAGMA foreign_key_check` vazio em ambos os bancos.
    pub async fn verificar_integridade(&self) -> Result<(), ErroRepositorioC6> {
        verificar_integridade_sqlite(&self.nucleo).await?;
        if let Some(ref ev) = self.eventos {
            verificar_integridade_sqlite(ev).await?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Grupo 1 — Agendamentos unificados das 5 fontes (`agenda_itens`),
    // `app_timer`, sincronia `.md` e ciclo de vida `C6-05`
    // -------------------------------------------------------------------------

    /// Cria ou atualiza atomicamente um item das 5 fontes unificadas (`agenda_itens`) usando
    /// `INSERT ... ON CONFLICT(pessoa, tipo, slug) DO UPDATE` (zero `INSERT OR REPLACE`) e
    /// garante a linha de controle em `agenda_leases`.
    pub async fn criar_ou_atualizar_item(
        &self,
        entrada: &NovoItemAgendaC6,
    ) -> Result<ItemAgendaRegistro, ErroRepositorioC6> {
        validar_timestamp(entrada.agora_s, "agora_s")?;
        if entrada.descricao.chars().count() > 500 {
            return Err(ErroRepositorioC6::invalido(
                "agenda.descricao_muito_longa",
                "descricao excede o limite de 500 caracteres.",
            ));
        }
        if !(30..=86_400).contains(&entrada.tolerancia_misfire_s) {
            return Err(ErroRepositorioC6::invalido(
                "agenda.tolerancia_misfire_invalida",
                "tolerancia_misfire_s deve estar entre 30 e 86400 segundos.",
            ));
        }
        if let Some(ref rel) = entrada.arquivo_md_rel {
            if entrada.tipo != FonteAgenda::RotinaAgente {
                return Err(ErroRepositorioC6::invalido(
                    "agenda.arquivo_md_somente_rotina",
                    "arquivo_md_rel só é permitido para tipo = 'rotina_agente'.",
                ));
            }
            if rel.is_empty() || rel.starts_with('/') || rel.contains("..") || rel.contains('\\') {
                return Err(ErroRepositorioC6::invalido(
                    "agenda.arquivo_md_rel_invalido",
                    "arquivo_md_rel deve ser caminho relativo seguro sem '/', '..' nem '\\'.",
                ));
            }
        }
        if let Some(ref sha) = entrada.arquivo_md_sha256
            && !hash_hex_valido(sha)
        {
            return Err(ErroRepositorioC6::invalido(
                "agenda.arquivo_md_sha256_invalido",
                "arquivo_md_sha256 deve ser SHA-256 em 64 hex minúsculos.",
            ));
        }

        let escopo = if entrada.area_id.is_some() {
            EscopoItemAgenda::Area
        } else {
            EscopoItemAgenda::Pessoal
        };
        let meta = validar_metadados_item_agenda(
            &EntradaMetadadosAgenda {
                fonte: entrada.tipo,
                pessoa: entrada.pessoa.clone(),
                slug: entrada.slug.clone(),
                nome: entrada.nome.clone(),
                quando: entrada.quando.clone(),
                fuso: entrada.fuso.clone(),
                pasta_rel: None,
                avisar: entrada.politica_aviso,
                ligada: entrada.ligada,
                escopo,
                area_id: entrada.area_id.clone(),
                app_slug: entrada.app_slug.clone(),
                autoridade: entrada.autoridade,
                teto_min: entrada.teto_min,
                de_agente: entrada.de_agente,
            },
            Some(entrada.agora_s),
        )?;

        let item_id_novo = match &entrada.id {
            Some(id) => {
                validar_identificador_simples(id, "id", 8, 64)?;
                id.clone()
            }
            None => gerar_id_c6("agitem")?,
        };
        let cron_expr = entrada.quando.como_texto_frontmatter();

        tx_imediata!(&self.nucleo, |conn| {
            // Guarda unificada: titular ativo (`completo`) + área ativa/autorizada para escrita (`C6-05`).
            let _conta = validar_titular_e_area_escrita_tx(
                &mut *conn,
                &entrada.pessoa,
                entrada.area_id.as_deref(),
            )
            .await?;

            // Carrega eventual item pré-existente para proteger teto `60`, troca de `dono_motor`
            // com lease ativo e religação limpa pós-`suspensa_por = 'manual'`.
            struct ItemPrevioResumoRow {
                id: String,
                dono_motor: String,
                ligada: i64,
                suspensa_por: String,
                falhas_seguidas: i64,
            }
            impl_from_row_sqlite!(ItemPrevioResumoRow {
                id,
                dono_motor,
                ligada,
                suspensa_por,
                falhas_seguidas,
            });

            let previo: Option<ItemPrevioResumoRow> = sqlx::query_as(
                "SELECT id, dono_motor, ligada, suspensa_por, falhas_seguidas \
                   FROM agenda_itens \
                  WHERE pessoa = ?1 AND tipo = ?2 AND slug = ?3",
            )
            .bind(&entrada.pessoa)
            .bind(entrada.tipo.as_str())
            .bind(&entrada.slug)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            // Recusa `409 agenda.item_em_execucao` se o upsert tentar alterar `dono_motor` com lease ativo.
            if let Some(ref p) = previo
                && p.dono_motor != entrada.dono_motor.as_str()
            {
                let lease_ativo: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agenda_leases WHERE item_id = ?1 AND estado = 'ativo'",
                )
                .bind(&p.id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if lease_ativo > 0 {
                    return Err(ErroRepositorioC6::item_em_execucao(&p.id));
                }
            }

            let religando_manual =
                entrada.ligada && previo.as_ref().is_some_and(|p| p.suspensa_por == "manual");
            let suspensa_resultante = match &previo {
                Some(_) if religando_manual => "",
                Some(p) => p.suspensa_por.as_str(),
                None => "",
            };
            let falhas_resultantes = match &previo {
                Some(_) if religando_manual => 0i64,
                Some(p) => p.falhas_seguidas,
                None => 0i64,
            };
            let proxima_efetiva =
                if religando_manual && entrada.proxima_em.is_none_or(|p| p < entrada.agora_s) {
                    calcular_proximo_disparo_cron(&cron_expr, &meta.fuso, entrada.agora_s)
                        .or(entrada.proxima_em)
                } else {
                    entrada.proxima_em
                };
            let item_id_etag = previo
                .as_ref()
                .map_or(item_id_novo.as_str(), |p| p.id.as_str());
            let etag = calcular_etag_item(
                item_id_etag,
                &entrada.pessoa,
                entrada.area_id.as_deref(),
                entrada.no_id.as_deref(),
                &meta.nome,
                &entrada.descricao,
                &cron_expr,
                &meta.fuso,
                entrada.ligada,
                suspensa_resultante,
                meta.teto_min,
                entrada.politica_misfire,
                entrada.concorrencia,
                entrada.politica_aviso,
                proxima_efetiva,
                entrada.dono_motor,
                entrada.agora_s,
            );

            // Se for `agendado` novo ativo ou transição `inativo -> ativo`, aplica teto de 60 por pessoa (`C6-06.2`).
            if entrada.tipo == FonteAgenda::Agendado
                && entrada.ligada
                && suspensa_resultante.is_empty()
            {
                let ja_contava_ativo = previo
                    .as_ref()
                    .is_some_and(|p| p.ligada == 1 && p.suspensa_por.is_empty());
                if !ja_contava_ativo {
                    let ativos: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM agenda_itens \
                          WHERE pessoa = ?1 AND tipo = 'agendado' AND ligada = 1 AND suspensa_por = ''",
                    )
                    .bind(&entrada.pessoa)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    if usize::try_from(ativos).unwrap_or(usize::MAX) >= MAX_AGENDADOS_POR_PESSOA {
                        return Err(ErroRepositorioC6::limitado(
                            "agendado.limite_por_pessoa",
                            format!("Limite de {MAX_AGENDADOS_POR_PESSOA} agendados ativos por pessoa atingido."),
                        )
                        .com_regra("C6-06.2"));
                    }
                }
            }

            let row: ItemAgendaRow = sqlx::query_as(
                "INSERT INTO agenda_itens ( \
                    id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, \
                    ?8, ?9, ?10, ?11, ?12, \
                    ?13, ?14, ?15, ?16, ?17, \
                    ?18, ?19, ?20, ?21, \
                    ?22, ?23, ?24, ?25, \
                    ?26, ?27, ?28, ?28 \
                 ) \
                 ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                    area_id = excluded.area_id, \
                    nome = excluded.nome, \
                    descricao = excluded.descricao, \
                    rotina_so_id = excluded.rotina_so_id, \
                    agendado_id = excluded.agendado_id, \
                    app_slug = excluded.app_slug, \
                    no_id = excluded.no_id, \
                    dono_motor = excluded.dono_motor, \
                    ligada = excluded.ligada, \
                    suspensa_por = excluded.suspensa_por, \
                    cron_expr = excluded.cron_expr, \
                    fuso = excluded.fuso, \
                    politica_misfire = excluded.politica_misfire, \
                    tolerancia_misfire_s = excluded.tolerancia_misfire_s, \
                    concorrencia = excluded.concorrencia, \
                    teto_min = excluded.teto_min, \
                    politica_aviso = excluded.politica_aviso, \
                    autoridade = excluded.autoridade, \
                    arquivo_md_rel = excluded.arquivo_md_rel, \
                    arquivo_md_sha256 = excluded.arquivo_md_sha256, \
                    proxima_em = excluded.proxima_em, \
                    falhas_seguidas = excluded.falhas_seguidas, \
                    etag = excluded.etag, \
                    atualizado_em = excluded.atualizado_em \
                 RETURNING id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em",
            )
            .bind(&item_id_novo)
            .bind(entrada.tipo.as_str())
            .bind(&entrada.pessoa)
            .bind(&entrada.area_id)
            .bind(&entrada.slug)
            .bind(&meta.nome)
            .bind(&entrada.descricao)
            .bind(entrada.rotina_so_id)
            .bind(entrada.agendado_id)
            .bind(&entrada.app_slug)
            .bind(&entrada.no_id)
            .bind(entrada.dono_motor.as_str())
            .bind(i64::from(entrada.ligada))
            .bind(suspensa_resultante)
            .bind(&cron_expr)
            .bind(&meta.fuso)
            .bind(entrada.politica_misfire.as_str())
            .bind(entrada.tolerancia_misfire_s)
            .bind(entrada.concorrencia.as_str())
            .bind(i64::from(meta.teto_min))
            .bind(entrada.politica_aviso.as_str())
            .bind(entrada.autoridade.as_str())
            .bind(&entrada.arquivo_md_rel)
            .bind(&entrada.arquivo_md_sha256)
            .bind(proxima_efetiva)
            .bind(falhas_resultantes)
            .bind(&etag)
            .bind(entrada.agora_s)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            sqlx::query(
                "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                 VALUES (?1, 0, 'livre', '') \
                 ON CONFLICT(item_id) DO NOTHING",
            )
            .bind(&row.id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            ItemAgendaRegistro::try_from(row)
        })
    }

    /// Busca um item de `agenda_itens` por `id`.
    pub async fn obter_item(
        &self,
        item_id: &str,
    ) -> Result<Option<ItemAgendaRegistro>, ErroRepositorioC6> {
        let row: Option<ItemAgendaRow> = sqlx::query_as(
            "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em \
               FROM agenda_itens WHERE id = ?1",
        )
        .bind(item_id)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        row.map(ItemAgendaRegistro::try_from).transpose()
    }

    /// Busca um item por `(pessoa, tipo, slug)`.
    pub async fn obter_item_por_slug(
        &self,
        pessoa: &str,
        tipo: FonteAgenda,
        slug: &str,
    ) -> Result<Option<ItemAgendaRegistro>, ErroRepositorioC6> {
        let row: Option<ItemAgendaRow> = sqlx::query_as(
            "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em \
               FROM agenda_itens \
              WHERE pessoa = ?1 AND tipo = ?2 AND slug = ?3",
        )
        .bind(pessoa)
        .bind(tipo.as_str())
        .bind(slug)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        row.map(ItemAgendaRegistro::try_from).transpose()
    }

    /// Lista itens estritamente elegíveis ao disparo pelo novo motor em `agora_s` (`C6-05.4`, `C6-07.1`):
    /// `dono_motor = 'novo'`, `ligada = 1`, `suspensa_por IN ('', 'freio')` (itens em pausa pelo
    /// freio só vencem na janela de recuo +1 h / +6 h / +24 h gravada em `proxima_em`), conta
    /// ativa + `completo`, área não arquivada e vínculo ativo em `areas_membros` (ou administrador).
    pub async fn listar_itens_elegiveis(
        &self,
        agora_s: i64,
        limite: u32,
    ) -> Result<Vec<ItemAgendaRegistro>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let lim = i64::from(limite.clamp(1, 500));
        let rows: Vec<ItemAgendaRow> = sqlx::query_as(
            "SELECT i.id, i.tipo, i.pessoa, i.area_id, i.slug, i.nome, i.descricao, \
                    i.rotina_so_id, i.agendado_id, i.app_slug, i.no_id, i.dono_motor, \
                    i.ligada, i.suspensa_por, i.cron_expr, i.fuso, i.politica_misfire, \
                    i.tolerancia_misfire_s, i.concorrencia, i.teto_min, i.politica_aviso, \
                    i.autoridade, i.arquivo_md_rel, i.arquivo_md_sha256, i.proxima_em, \
                    i.falhas_seguidas, i.etag, i.criado_em, i.atualizado_em \
               FROM agenda_itens i \
               JOIN auth_contas c ON c.pessoa = i.pessoa \
               LEFT JOIN areas ar ON ar.id = i.area_id \
              WHERE i.dono_motor = 'novo' \
                AND i.ligada = 1 \
                AND i.suspensa_por IN ('', 'freio') \
                AND i.proxima_em IS NOT NULL \
                AND i.proxima_em <= ?1 \
                AND c.estado = 'ativa' \
                AND c.escopo_acesso = 'completo' \
                AND ( \
                    i.area_id IS NULL \
                    OR ( \
                        ar.arquivada = 0 \
                        AND ( \
                            c.papel = 'administrador' \
                            OR ( \
                                ar.politica_acesso != 'somente_admins' \
                                AND EXISTS ( \
                                    SELECT 1 FROM areas_membros am \
                                     WHERE am.area_id = i.area_id \
                                       AND am.pessoa = i.pessoa \
                                       AND am.papel_area IN ('administrador', 'operador') \
                                ) \
                            ) \
                        ) \
                    ) \
                ) \
                AND ( \
                    i.no_id IS NULL \
                    OR EXISTS ( \
                        SELECT 1 FROM nos_usuarios_so n \
                         WHERE n.no_id = i.no_id \
                           AND n.revogado_em IS NULL \
                           AND ( \
                               n.dono_pessoa = i.pessoa \
                               OR ( \
                                   EXISTS ( \
                                       SELECT 1 FROM nos_autorizados_so na \
                                        WHERE na.no_id = n.no_id \
                                          AND na.pessoa = i.pessoa \
                                   ) \
                                   AND c.usuario_so IS NOT NULL \
                                   AND c.usuario_so = n.usuario_so_fixado \
                               ) \
                           ) \
                    ) \
                ) \
              ORDER BY i.proxima_em ASC, i.id ASC \
              LIMIT ?2",
        )
        .bind(agora_s)
        .bind(lim)
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        rows.into_iter().map(ItemAgendaRegistro::try_from).collect()
    }

    /// Lista itens estritamente elegíveis ao disparo por evento pelo novo motor (`C6-05.4`):
    /// `pessoa = ?`, `dono_motor = 'novo'`, `ligada = 1`, `suspensa_por = ''`, conta ativa +
    /// `completo`, área/nó autorizados e `cron_expr` (`evento:<padrao>`) casando exatamente o
    /// evento concreto emitido ou sua família `.*`.
    pub async fn listar_itens_elegiveis_por_evento(
        &self,
        pessoa: &str,
        evento_emitido: &str,
        limite: u32,
    ) -> Result<Vec<ItemAgendaRegistro>, ErroRepositorioC6> {
        validar_identificador_simples(pessoa, "pessoa", 1, 64)?;
        let [cand0, cand1, cand2, cand3] = padroes_candidatos_evento_cron(evento_emitido)?;
        let lim = i64::from(limite.clamp(1, 500));
        let rows: Vec<ItemAgendaRow> = sqlx::query_as(
            "SELECT i.id, i.tipo, i.pessoa, i.area_id, i.slug, i.nome, i.descricao, \
                    i.rotina_so_id, i.agendado_id, i.app_slug, i.no_id, i.dono_motor, \
                    i.ligada, i.suspensa_por, i.cron_expr, i.fuso, i.politica_misfire, \
                    i.tolerancia_misfire_s, i.concorrencia, i.teto_min, i.politica_aviso, \
                    i.autoridade, i.arquivo_md_rel, i.arquivo_md_sha256, i.proxima_em, \
                    i.falhas_seguidas, i.etag, i.criado_em, i.atualizado_em \
               FROM agenda_itens i \
               JOIN auth_contas c ON c.pessoa = i.pessoa \
               LEFT JOIN areas ar ON ar.id = i.area_id \
              WHERE i.pessoa = ?1 \
                AND i.dono_motor = 'novo' \
                AND i.ligada = 1 \
                AND ( \
                    i.suspensa_por = '' \
                    OR (i.suspensa_por = 'freio' AND (i.proxima_em IS NULL OR i.proxima_em <= CAST(strftime('%s', 'now') AS INTEGER))) \
                ) \
                AND i.cron_expr IN (?2, ?3, ?4, ?5) \
                AND c.estado = 'ativa' \
                AND c.escopo_acesso = 'completo' \
                AND ( \
                    i.area_id IS NULL \
                    OR ( \
                        ar.arquivada = 0 \
                        AND ( \
                            c.papel = 'administrador' \
                            OR ( \
                                ar.politica_acesso != 'somente_admins' \
                                AND EXISTS ( \
                                    SELECT 1 FROM areas_membros am \
                                     WHERE am.area_id = i.area_id \
                                       AND am.pessoa = i.pessoa \
                                       AND am.papel_area IN ('administrador', 'operador') \
                                ) \
                            ) \
                        ) \
                    ) \
                ) \
                AND ( \
                    i.no_id IS NULL \
                    OR EXISTS ( \
                        SELECT 1 FROM nos_usuarios_so n \
                         WHERE n.no_id = i.no_id \
                           AND n.revogado_em IS NULL \
                           AND ( \
                               n.dono_pessoa = i.pessoa \
                               OR ( \
                                   EXISTS ( \
                                       SELECT 1 FROM nos_autorizados_so na \
                                        WHERE na.no_id = n.no_id \
                                          AND na.pessoa = i.pessoa \
                                   ) \
                                   AND c.usuario_so IS NOT NULL \
                                   AND c.usuario_so = n.usuario_so_fixado \
                               ) \
                           ) \
                    ) \
                ) \
              ORDER BY i.criado_em ASC, i.id ASC \
              LIMIT ?6",
        )
        .bind(pessoa)
        .bind(&cand0)
        .bind(&cand1)
        .bind(&cand2)
        .bind(&cand3)
        .bind(lim)
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        let itens: Vec<ItemAgendaRegistro> = rows
            .into_iter()
            .map(ItemAgendaRegistro::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(itens
            .into_iter()
            .filter(|item| {
                QuandoAgenda::parse_frontmatter(&item.cron_expr)
                    .is_ok_and(|q| q.casa_evento(evento_emitido))
            })
            .collect())
    }

    /// Atualiza item com concorrência otimista (`etag_base`, `409` em divergência).
    /// Alterar `(pessoa, area_id, no_id)` em item com script aprovado é bloqueado (`403` + trigger).
    pub async fn atualizar_item_com_etag(
        &self,
        item_id: &str,
        etag_base: &str,
        patch: &PatchItemAgendaC6,
    ) -> Result<ItemAgendaRegistro, ErroRepositorioC6> {
        validar_timestamp(patch.agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let atual_row: ItemAgendaRow = sqlx::query_as(
                "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                        rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                        ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                        tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                        autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                        falhas_seguidas, etag, criado_em, atualizado_em \
                   FROM agenda_itens WHERE id = ?1",
            )
            .bind(item_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "agenda.item_nao_encontrado",
                    "Item de agenda não encontrado.",
                )
            })?;

            if atual_row.etag != etag_base {
                return Err(ErroRepositorioC6::conflito(
                    "agenda.etag_divergente",
                    "O item de agenda foi alterado concorrentemente; releia antes de editar.",
                )
                .com_regra("C6-13"));
            }

            let atual = ItemAgendaRegistro::try_from(atual_row)?;
            let nova_pessoa = patch.pessoa.clone().unwrap_or_else(|| atual.pessoa.clone());
            let nova_area = patch
                .area_id
                .clone()
                .unwrap_or_else(|| atual.area_id.clone());
            let novo_no = patch.no_id.clone().unwrap_or_else(|| atual.no_id.clone());

            // Guarda unificada: titular resultante ativo (`completo`) + área ativa/autorizada (`C6-05`).
            let _conta =
                validar_titular_e_area_escrita_tx(&mut *conn, &nova_pessoa, nova_area.as_deref())
                    .await?;

            let novo_nome = match &patch.nome {
                Some(n) => validar_nome_agenda(n)?,
                None => atual.nome.clone(),
            };
            let nova_desc = patch
                .descricao
                .clone()
                .unwrap_or_else(|| atual.descricao.clone());
            if nova_desc.chars().count() > 500 {
                return Err(ErroRepositorioC6::invalido(
                    "agenda.descricao_muito_longa",
                    "descricao excede 500 caracteres.",
                ));
            }
            let nova_ligada = patch.ligada.unwrap_or(atual.ligada);
            let novo_cron = match &patch.cron_expr {
                Some(expr) => {
                    let quando_validado = QuandoAgenda::parse_frontmatter(expr)?;
                    quando_validado.como_texto_frontmatter()
                }
                None => atual.cron_expr.clone(),
            };
            let novo_fuso = match &patch.fuso {
                Some(f) => validar_fuso_iana(f)?,
                None => atual.fuso.clone(),
            };
            let nova_misfire = patch.politica_misfire.unwrap_or(atual.politica_misfire);
            let nova_conc = patch.concorrencia.unwrap_or(atual.concorrencia);
            let novo_teto = validar_teto_min(
                Some(patch.teto_min.unwrap_or(atual.teto_min)),
                atual.tipo == FonteAgenda::AppTimer,
            )?;
            let nova_pol_aviso = patch.politica_aviso.unwrap_or(atual.politica_aviso);
            // Ao religar explicitamente item suspenso por `'manual'` ou `'freio'`, limpa
            // `suspensa_por`, zera `falhas_seguidas` e recalcula `proxima_em`.
            let era_freio = atual.suspensa_por == MotivoSuspensaoItem::Freio;
            let religando_manual = patch.ligada == Some(true)
                && matches!(
                    atual.suspensa_por,
                    MotivoSuspensaoItem::Manual | MotivoSuspensaoItem::Freio
                );
            let nova_suspensa = if religando_manual {
                MotivoSuspensaoItem::Nenhum
            } else {
                atual.suspensa_por
            };
            let novas_falhas = if religando_manual {
                0
            } else {
                atual.falhas_seguidas
            };
            let mut nova_proxima = patch.proxima_em.unwrap_or(atual.proxima_em);
            if religando_manual && (era_freio || nova_proxima.is_none_or(|p| p < patch.agora_s)) {
                nova_proxima = recalcular_proxima_em_restauracao(
                    &novo_cron,
                    &novo_fuso,
                    nova_misfire,
                    patch.agora_s,
                    if era_freio { None } else { nova_proxima },
                );
            }

            // Aplica teto de 60 agendados ativos quando patch ativa, religa pós-suspensão manual ou transfere titular.
            let era_ativo = atual.ligada && atual.suspensa_por == MotivoSuspensaoItem::Nenhum;
            if atual.tipo == FonteAgenda::Agendado
                && nova_ligada
                && nova_suspensa == MotivoSuspensaoItem::Nenhum
                && (!era_ativo || atual.pessoa != nova_pessoa)
            {
                let ativos: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agenda_itens \
                      WHERE pessoa = ?1 AND tipo = 'agendado' AND ligada = 1 AND suspensa_por = '' \
                        AND id != ?2",
                )
                .bind(&nova_pessoa)
                .bind(item_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if usize::try_from(ativos).unwrap_or(usize::MAX) >= MAX_AGENDADOS_POR_PESSOA {
                    return Err(ErroRepositorioC6::limitado(
                        "agendado.limite_por_pessoa",
                        format!("Limite de {MAX_AGENDADOS_POR_PESSOA} agendados ativos por pessoa atingido."),
                    )
                    .com_regra("C6-06.2"));
                }
            }
            let novo_etag = calcular_etag_item(
                item_id,
                &nova_pessoa,
                nova_area.as_deref(),
                novo_no.as_deref(),
                &novo_nome,
                &nova_desc,
                &novo_cron,
                &novo_fuso,
                nova_ligada,
                nova_suspensa.as_str_sql(),
                novo_teto,
                nova_misfire,
                nova_conc,
                nova_pol_aviso,
                nova_proxima,
                atual.dono_motor,
                patch.agora_s,
            );

            let atualizado: ItemAgendaRow = sqlx::query_as(
                "UPDATE agenda_itens \
                    SET pessoa = ?1, area_id = ?2, no_id = ?3, nome = ?4, descricao = ?5, \
                        ligada = ?6, suspensa_por = ?7, falhas_seguidas = ?8, cron_expr = ?9, \
                        fuso = ?10, politica_misfire = ?11, concorrencia = ?12, teto_min = ?13, \
                        politica_aviso = ?14, proxima_em = ?15, etag = ?16, atualizado_em = ?17 \
                  WHERE id = ?18 AND etag = ?19 \
                 RETURNING id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em",
            )
            .bind(&nova_pessoa)
            .bind(&nova_area)
            .bind(&novo_no)
            .bind(&novo_nome)
            .bind(&nova_desc)
            .bind(i64::from(nova_ligada))
            .bind(nova_suspensa.as_str_sql())
            .bind(i64::from(novas_falhas))
            .bind(&novo_cron)
            .bind(&novo_fuso)
            .bind(nova_misfire.as_str())
            .bind(nova_conc.as_str())
            .bind(i64::from(novo_teto))
            .bind(nova_pol_aviso.as_str())
            .bind(nova_proxima)
            .bind(&novo_etag)
            .bind(patch.agora_s)
            .bind(item_id)
            .bind(etag_base)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::conflito(
                    "agenda.etag_divergente",
                    "Conflito de concorrência otimista ao atualizar item de agenda.",
                )
            })?;

            if religando_manual && era_freio {
                fechar_avisos_freio_tx(&mut *conn, &atual.pessoa, &atual.id, patch.agora_s).await?;
            }

            ItemAgendaRegistro::try_from(atualizado)
        })
    }

    /// Sincroniza atomicamente os `app_timer` de um app hospedado (`C6-06.4`, `TC6-15`):
    /// 1. desativa primeiro (`ligada = 0`) os timers removidos;
    /// 2. aplica `INSERT ... ON CONFLICT DO UPDATE` nos timers declarados (máx. `10` ativos,
    ///    `teto_min <= 60`, `autoridade = 'app'`), permitindo troca sem falso bloqueio.
    pub async fn sincronizar_app_timers(
        &self,
        pessoa: &str,
        app_slug: &str,
        area_id: Option<&str>,
        timers: &[SpecAppTimerC6],
        agora_s: i64,
    ) -> Result<PlanoSincroniaAppTimers, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        validar_app_slug(app_slug)?;
        let slugs_desejados: Vec<String> = timers.iter().map(|t| t.slug.clone()).collect();

        tx_imediata!(&self.nucleo, |conn| {
            let _conta = validar_titular_e_area_escrita_tx(&mut *conn, pessoa, area_id).await?;

            let atuais_rows: Vec<SlugSimplesRow> = sqlx::query_as(
                "SELECT slug FROM agenda_itens \
                  WHERE tipo = 'app_timer' AND app_slug = ?1 AND ligada = 1",
            )
            .bind(app_slug)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let atuais: Vec<String> = atuais_rows.into_iter().map(|r| r.slug).collect();

            let plano = planejar_sincronia_app_timers(app_slug, &atuais, &slugs_desejados)?;

            // Passo 1: desativar removidos antes de ativar novos (evita falso disparo do trigger de 10)
            // e revogar eventual selo em `agenda_scripts` + limpar fila de lease.
            for slug_remover in &plano.desativar_primeiro {
                let ids_remover: Vec<IdSimplesRow> = sqlx::query_as(
                    "SELECT id FROM agenda_itens \
                      WHERE tipo = 'app_timer' AND app_slug = ?1 AND slug = ?2",
                )
                .bind(app_slug)
                .bind(slug_remover)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                for rem in ids_remover {
                    sqlx::query(
                        "UPDATE auth_desafios SET estado = 'queimado' \
                          WHERE estado = 'consumido' \
                            AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1)",
                    )
                    .bind(&rem.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    sqlx::query(
                        "UPDATE agenda_scripts \
                            SET estado_aprovacao = 'revogado', \
                                aprov_selo_hmac = NULL, \
                                aprovado_por = NULL, \
                                desafio_n3_id = NULL, \
                                desafio_n3_hash = NULL, \
                                aprovado_em = NULL, \
                                atualizado_em = ?1 \
                          WHERE item_id = ?2",
                    )
                    .bind(agora_s)
                    .bind(&rem.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    sqlx::query(
                        "UPDATE agenda_leases \
                            SET disparo_enfileirado_chave = NULL, \
                                disparo_enfileirado_em = NULL \
                          WHERE item_id = ?1",
                    )
                    .bind(&rem.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }
                sqlx::query(
                    "UPDATE agenda_itens \
                        SET ligada = 0, atualizado_em = ?1 \
                      WHERE tipo = 'app_timer' AND app_slug = ?2 AND slug = ?3",
                )
                .bind(agora_s)
                .bind(app_slug)
                .bind(slug_remover)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            // Passo 2: UPSERT dos timers ativos declarados.
            for spec in timers {
                let teto = validar_teto_min(spec.teto_min, true)?;
                let nome = validar_nome_agenda(&spec.nome)?;
                let fuso = validar_fuso_iana(&spec.fuso)?;
                let misfire = PoliticaMisfire::padrao_para(None, false, spec.recuperar_perdida);
                let novo_id = gerar_id_c6("apptim")?;
                let etag = gerar_etag(&format!("{app_slug}:{}:{}", spec.slug, nome), agora_s);
                let cron_expr = spec.quando.como_texto_frontmatter();

                let id_final: String = sqlx::query_scalar(
                    "INSERT INTO agenda_itens ( \
                        id, tipo, pessoa, area_id, slug, nome, descricao, app_slug, \
                        dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                        tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                        autoridade, proxima_em, falhas_seguidas, etag, criado_em, atualizado_em \
                     ) VALUES ( \
                        ?1, 'app_timer', ?2, ?3, ?4, ?5, ?6, ?7, \
                        'novo', 1, '', ?8, ?9, ?10, \
                        300, 'pular_se_rodando', ?11, 'so_erro', \
                        'app', ?12, 0, ?13, ?14, ?14 \
                     ) \
                     ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                        area_id = excluded.area_id, \
                        nome = excluded.nome, \
                        descricao = excluded.descricao, \
                        app_slug = excluded.app_slug, \
                        ligada = 1, \
                        cron_expr = excluded.cron_expr, \
                        fuso = excluded.fuso, \
                        politica_misfire = excluded.politica_misfire, \
                        teto_min = excluded.teto_min, \
                        autoridade = 'app', \
                        proxima_em = excluded.proxima_em, \
                        etag = excluded.etag, \
                        atualizado_em = excluded.atualizado_em \
                     RETURNING id",
                )
                .bind(&novo_id)
                .bind(pessoa)
                .bind(area_id)
                .bind(&spec.slug)
                .bind(&nome)
                .bind(&spec.descricao)
                .bind(app_slug)
                .bind(&cron_expr)
                .bind(&fuso)
                .bind(misfire.as_str())
                .bind(i64::from(teto))
                .bind(spec.proxima_em)
                .bind(&etag)
                .bind(agora_s)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') \
                     ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&id_final)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            Ok(plano)
        })
    }

    /// Sincronização completa e atômica dos `app_timer` durante `POST /api/v1/apps/{app}/publicar`
    /// (`C4-15.2.7`, `C4-18.3`, `C6-06.4`, `C6-09.3`):
    /// 1. valida prova `admin_nivel3` consumida (`apps.publicar`) de administrador completo ativo,
    ///    sem reuso prévio em `agenda_scripts`;
    /// 2. desativa e revoga em `agenda_scripts` quaisquer timers removidos do manifesto antes de
    ///    ativar novos (permite troca no teto de `10` sem falso disparo do gatilho);
    /// 3. persiste `agenda_itens` + `agenda_leases` + `agenda_scripts` (`estado_aprovacao = 'aprovado'`,
    ///    `hash_exec_sha256`, `aprov_selo_hmac`, `desafio_n3_id`, `desafio_n3_hash`) de forma
    ///    atômica e idempotente (incluindo troca de administrador publicador sem violar
    ///    `trg_agenda_itens_protege_script_aprovado_upd`);
    /// 4. queima o desafio `auth_desafios` (`estado = 'queimado'`) no final da mesma transação.
    ///
    /// `timers_ligados = false` (`app publicar --tarefas desligadas`): os timers do
    /// manifesto entram (ou ficam) selados e aprovados, mas desligados como uma pausa à mão
    /// (`ligada = 0`, `suspensa_por = 'manual'`), na mesma transação: nenhum dispara até
    /// `app tarefas ligar`. `true` é o comportamento de sempre.
    #[allow(clippy::too_many_arguments)]
    pub async fn sincronizar_app_timers_publicacao(
        &self,
        pessoa: &str,
        app_slug: &str,
        area_id: Option<&str>,
        timers: &[SpecAppTimerPublicacaoC6],
        prova: &ProvaPublicacaoAppC6,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
        timers_ligados: bool,
    ) -> Result<ResultadoSincroniaAppTimersPublicacao, ErroRepositorioC6> {
        let ligada_nova = i64::from(timers_ligados);
        let suspensa_nova = if timers_ligados { "" } else { "manual" };
        validar_timestamp(agora_s, "agora_s")?;
        validar_app_slug(app_slug)?;

        let aprovador = prova.aprovador.trim();
        let desafio_id = prova.desafio_n3_id.trim();
        let desafio_hash = prova.desafio_n3_hash.trim().to_ascii_lowercase();
        if aprovador.is_empty()
            || aprovador != pessoa
            || desafio_id.is_empty()
            || desafio_id.len() > 128
            || !desafio_id.bytes().all(|b| b.is_ascii_graphic())
            || !hash_hex_valido(&desafio_hash)
        {
            return Err(ErroRepositorioC6::invalido(
                "app_timer.prova_invalida",
                "Prova de Nível 3 fora do formato para sincronização de app_timer.",
            )
            .com_regra("C4-18.3"));
        }

        let prefixo_id = format!("app_timer:{app_slug}:");
        let mut ids_desejados = BTreeSet::new();
        let mut slugs_desejados = Vec::with_capacity(timers.len());
        let mut slugs_desejados_set = BTreeSet::new();
        for spec in timers {
            if spec.item_id.len() < 8
                || spec.item_id.len() > 64
                || !spec.item_id.starts_with(&prefixo_id)
                || garantir_sem_m73_nem_controle(&spec.item_id, "item_id").is_err()
            {
                return Err(ErroRepositorioC6::invalido(
                    "app_timer.item_id_invalido",
                    format!(
                        "item_id '{}' inválido para app_timer (esperado app_timer:<slug>:<id>, 8..=64 bytes).",
                        spec.item_id
                    ),
                )
                .com_regra("C4-18.2"));
            }
            validar_slug_agenda(&spec.slug)?;
            if !ids_desejados.insert(spec.item_id.as_str())
                || !slugs_desejados_set.insert(spec.slug.as_str())
            {
                return Err(ErroRepositorioC6::invalido(
                    "app_timer.duplicado",
                    format!("Timer duplicado no manifesto: '{}'.", spec.slug),
                )
                .com_regra("C4-18.2"));
            }
            let _ = validar_teto_min(spec.teto_min, true)?;
            let _ = validar_nome_agenda(&spec.nome)?;
            let _ = validar_fuso_iana(&spec.fuso)?;
            if spec.entrada_script.modo_exec != ModoExecScript::Argv {
                return Err(ErroRepositorioC6::invalido(
                    "app_timer.modo_exec_invalido",
                    "app_timer aceita estritamente modo_exec='argv'.",
                )
                .com_regra("C4-18.2"));
            }
            if spec.entrada_script.no_id.is_some()
                || spec.entrada_script.item_id != spec.item_id
                || spec.entrada_script.pessoa != pessoa
                || spec.entrada_script.area_id.as_deref() != area_id
            {
                return Err(ErroRepositorioC6::invalido(
                    "app_timer.entrada_divergente",
                    "EntradaScriptC6 diverge do titular, área ou item_id do app_timer.",
                )
                .com_regra("C4-18.3"));
            }
            spec.entrada_script.validar()?;
            let hash_calc = hash_exec_sha256_c6(&spec.entrada_script);
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                spec.hash_exec_sha256.as_bytes(),
                hash_calc.as_bytes(),
            )) {
                return Err(ErroRepositorioC6::proibido(
                    "app_timer.hash_divergente",
                    "hash_exec_sha256 diverge da entrada canônica do app_timer.",
                )
                .com_regra("C4-18.3"));
            }
            verificar_selo_c6(
                chave,
                &spec.entrada_script,
                Some(spec.aprov_selo_hmac.as_str()),
                Some(desafio_hash.as_str()),
                EstadoAprovacaoScript::Aprovado,
            )
            .map_err(|e| {
                ErroRepositorioC6::proibido("app_timer.selo_invalido", e.mensagem)
                    .com_regra("C4-18.3")
            })?;
            slugs_desejados.push(spec.slug.clone());
        }

        struct TimerExistenteRow {
            id: String,
            pessoa: String,
            area_id: Option<String>,
            no_id: Option<String>,
            slug: String,
            cron_expr: String,
            fuso: String,
            ligada: i64,
            proxima_em: Option<i64>,
        }
        impl_from_row_sqlite!(TimerExistenteRow {
            id,
            pessoa,
            area_id,
            no_id,
            slug,
            cron_expr,
            fuso,
            ligada,
            proxima_em,
        });

        let resultado = tx_imediata!(&self.nucleo, |conn| {
            let _conta = validar_titular_e_area_escrita_tx(&mut *conn, pessoa, area_id).await?;

            // Uso único estrito entre publicações: um desafio já aplicado a qualquer script é recusado.
            let ja_usado: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM agenda_scripts WHERE desafio_n3_id = ?1")
                    .bind(desafio_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            if ja_usado > 0 {
                return Err(ErroRepositorioC6::conflito(
                    "script.desafio_n3_ja_utilizado",
                    "Desafio admin_nivel3 já foi utilizado em outra aprovação.",
                )
                .com_regra("C4-18.3"));
            }

            let confere: Option<i64> = sqlx::query_scalar(
                "SELECT 1 \
                   FROM auth_desafios d \
                   JOIN auth_contas c ON c.pessoa = d.pessoa \
                  WHERE d.id = ?1 \
                    AND d.tipo = 'admin_nivel3' \
                    AND d.estado = 'consumido' \
                    AND d.pessoa = ?2 \
                    AND d.acao_codigo = 'apps.publicar' \
                    AND lower(d.acao_hash_sha256) = ?3 \
                    AND c.papel = 'administrador' \
                    AND c.escopo_acesso = 'completo' \
                    AND c.estado = 'ativa'",
            )
            .bind(desafio_id)
            .bind(aprovador)
            .bind(&desafio_hash)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if confere.is_none() {
                return Err(ErroRepositorioC6::proibido(
                    "script.aprovacao_nivel3_obrigatoria",
                    "Publicação de app_timer exige administrador completo ativo com desafio admin_nivel3 consumido para apps.publicar.",
                )
                .com_regra("C4-18.3"));
            }

            let existentes: Vec<TimerExistenteRow> = sqlx::query_as(
                "SELECT id, pessoa, area_id, no_id, slug, cron_expr, fuso, ligada, proxima_em \
                   FROM agenda_itens \
                  WHERE tipo = 'app_timer' AND app_slug = ?1 \
                  ORDER BY id ASC",
            )
            .bind(app_slug)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let atuais_ativos: Vec<String> = existentes
                .iter()
                .filter(|r| r.ligada != 0)
                .map(|r| r.slug.clone())
                .collect();
            let plano = planejar_sincronia_app_timers(app_slug, &atuais_ativos, &slugs_desejados)?;

            // Eleição determinística de no máximo 1 linha existente vencedora por spec do manifesto:
            // prioriza quem já detém o slot `UNIQUE(pessoa, tipo, slug)` para evitar colisão quando
            // há duplicidade legada entre administradores distintos no mesmo `(app_slug, slug)`.
            let mut vencedores_por_idx: BTreeMap<usize, usize> = BTreeMap::new();
            let mut vencedores_idx_exist: BTreeSet<usize> = BTreeSet::new();
            for (idx_spec, spec) in timers.iter().enumerate() {
                let escolhido = existentes
                    .iter()
                    .enumerate()
                    .find(|(i, ex)| {
                        !vencedores_idx_exist.contains(i)
                            && ex.id == spec.item_id
                            && ex.pessoa == pessoa
                    })
                    .or_else(|| {
                        existentes.iter().enumerate().find(|(i, ex)| {
                            !vencedores_idx_exist.contains(i)
                                && ex.slug == spec.slug
                                && ex.pessoa == pessoa
                        })
                    })
                    .or_else(|| {
                        existentes.iter().enumerate().find(|(i, ex)| {
                            !vencedores_idx_exist.contains(i) && ex.id == spec.item_id
                        })
                    })
                    .or_else(|| {
                        existentes.iter().enumerate().find(|(i, ex)| {
                            !vencedores_idx_exist.contains(i) && ex.slug == spec.slug
                        })
                    })
                    .map(|(i, _)| i);
                if let Some(i_ex) = escolhido {
                    vencedores_por_idx.insert(idx_spec, i_ex);
                    vencedores_idx_exist.insert(i_ex);
                }
            }

            // Passo 1: desativar, revogar selos e cancelar execuções/leases de TODOS os timers não
            // eleitos (removidos do manifesto OU duplicatas excedentes de outro admin) ANTES de
            // ativar novos (evita falso disparo do gatilho de 10 timers e mata processos em voo).
            let mut removidos_item_ids = Vec::new();
            for (i_ex, ex) in existentes.iter().enumerate() {
                if vencedores_idx_exist.contains(&i_ex) {
                    continue;
                }
                sqlx::query(
                    "UPDATE auth_desafios SET estado = 'queimado' \
                      WHERE estado = 'consumido' \
                        AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1)",
                )
                .bind(&ex.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                sqlx::query(
                    "UPDATE agenda_scripts \
                        SET estado_aprovacao = 'revogado', \
                            aprov_selo_hmac = NULL, \
                            aprovado_por = NULL, \
                            desafio_n3_id = NULL, \
                            desafio_n3_hash = NULL, \
                            aprovado_em = NULL, \
                            atualizado_em = ?1 \
                      WHERE item_id = ?2",
                )
                .bind(agora_s)
                .bind(&ex.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE item_id = ?2 AND estado = 'rodando'",
                )
                .bind(agora_s)
                .bind(&ex.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                sqlx::query(
                    "UPDATE agenda_leases \
                        SET estado = 'livre', detentor_id = '', execucao_id = NULL, \
                            heartbeat_em = ?1, \
                            disparo_enfileirado_chave = NULL, \
                            disparo_enfileirado_em = NULL \
                      WHERE item_id = ?2",
                )
                .bind(agora_s)
                .bind(&ex.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                sqlx::query(
                    "UPDATE agenda_itens \
                        SET ligada = 0, atualizado_em = ?1 \
                      WHERE id = ?2",
                )
                .bind(agora_s)
                .bind(&ex.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                removidos_item_ids.push(ex.id.clone());
            }

            // Passo 2: upsert atômico de `agenda_itens` + `agenda_leases` + `agenda_scripts` selado.
            for (idx_spec, spec) in timers.iter().enumerate() {
                let teto = validar_teto_min(spec.teto_min, true)?;
                let nome = validar_nome_agenda(&spec.nome)?;
                let fuso = validar_fuso_iana(&spec.fuso)?;
                let misfire = PoliticaMisfire::padrao_para(None, false, spec.recuperar_perdida);
                let cron_expr = spec.quando.como_texto_frontmatter();
                let etag = gerar_etag(&format!("{app_slug}:{}:{}", spec.slug, nome), agora_s);

                let existente = vencedores_por_idx.get(&idx_spec).map(|&i| &existentes[i]);

                let proxima_efetiva = match existente {
                    Some(ex)
                        if ex.ligada != 0
                            && ex.cron_expr == cron_expr
                            && ex.fuso == fuso
                            && ex.proxima_em.is_some_and(|p| p > agora_s) =>
                    {
                        ex.proxima_em
                    }
                    _ => spec
                        .proxima_em
                        .or_else(|| calcular_proximo_disparo_cron(&cron_expr, &fuso, agora_s)),
                };

                let id_final = if let Some(ex) = existente {
                    // Se o titular, a área ou `no_id` mudou (ex.: outro admin republicou), queima
                    // o desafio antigo ANTES de limpar `desafio_n3_id` e rebaixa o selo antigo para
                    // satisfazer `trg_agenda_itens_protege_script_aprovado_upd`.
                    if ex.pessoa != pessoa || ex.area_id.as_deref() != area_id || ex.no_id.is_some()
                    {
                        sqlx::query(
                            "UPDATE auth_desafios SET estado = 'queimado' \
                              WHERE estado = 'consumido' \
                                AND id != ?1 \
                                AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?2)",
                        )
                        .bind(desafio_id)
                        .bind(&ex.id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        sqlx::query(
                            "UPDATE agenda_scripts \
                                SET estado_aprovacao = 'pendente_n3', \
                                    aprov_selo_hmac = NULL, \
                                    aprovado_por = NULL, \
                                    desafio_n3_id = NULL, \
                                    desafio_n3_hash = NULL, \
                                    aprovado_em = NULL, \
                                    atualizado_em = ?1 \
                              WHERE item_id = ?2",
                        )
                        .bind(agora_s)
                        .bind(&ex.id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    }
                    sqlx::query(
                        "UPDATE agenda_itens \
                            SET pessoa = ?1, \
                                area_id = ?2, \
                                no_id = NULL, \
                                slug = ?3, \
                                nome = ?4, \
                                descricao = ?5, \
                                app_slug = ?6, \
                                dono_motor = 'novo', \
                                ligada = ?15, \
                                suspensa_por = ?16, \
                                cron_expr = ?7, \
                                fuso = ?8, \
                                politica_misfire = ?9, \
                                tolerancia_misfire_s = 300, \
                                concorrencia = 'pular_se_rodando', \
                                teto_min = ?10, \
                                politica_aviso = 'so_erro', \
                                autoridade = 'app', \
                                proxima_em = ?11, \
                                falhas_seguidas = 0, \
                                etag = ?12, \
                                atualizado_em = ?13 \
                          WHERE id = ?14",
                    )
                    .bind(pessoa)
                    .bind(area_id)
                    .bind(&spec.slug)
                    .bind(&nome)
                    .bind(&spec.descricao)
                    .bind(app_slug)
                    .bind(&cron_expr)
                    .bind(&fuso)
                    .bind(misfire.as_str())
                    .bind(i64::from(teto))
                    .bind(proxima_efetiva)
                    .bind(&etag)
                    .bind(agora_s)
                    .bind(&ex.id)
                    .bind(ligada_nova)
                    .bind(suspensa_nova)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    ex.id.clone()
                } else {
                    sqlx::query(
                        "INSERT INTO agenda_itens ( \
                            id, tipo, pessoa, area_id, slug, nome, descricao, app_slug, \
                            dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                            tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                            autoridade, proxima_em, falhas_seguidas, etag, criado_em, atualizado_em \
                         ) VALUES ( \
                            ?1, 'app_timer', ?2, ?3, ?4, ?5, ?6, ?7, \
                            'novo', ?15, ?16, ?8, ?9, ?10, \
                            300, 'pular_se_rodando', ?11, 'so_erro', \
                            'app', ?12, 0, ?13, ?14, ?14 \
                         )",
                    )
                    .bind(&spec.item_id)
                    .bind(pessoa)
                    .bind(area_id)
                    .bind(&spec.slug)
                    .bind(&nome)
                    .bind(&spec.descricao)
                    .bind(app_slug)
                    .bind(&cron_expr)
                    .bind(&fuso)
                    .bind(misfire.as_str())
                    .bind(i64::from(teto))
                    .bind(proxima_efetiva)
                    .bind(&etag)
                    .bind(agora_s)
                    .bind(ligada_nova)
                    .bind(suspensa_nova)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    spec.item_id.clone()
                };

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') \
                     ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&id_final)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                // Se uma linha legada pré-existente mantinha outro `id`, recalcula o hash/selo sobre `id_final`.
                let (hash_final, selo_final) = if id_final == spec.item_id {
                    (spec.hash_exec_sha256.clone(), spec.aprov_selo_hmac.clone())
                } else {
                    let mut entrada_ajustada = spec.entrada_script.clone();
                    entrada_ajustada.item_id = id_final.clone();
                    entrada_ajustada.validar()?;
                    let h = hash_exec_sha256_c6(&entrada_ajustada);
                    let s = selo_hmac_c6(chave, &h)?;
                    (h, s)
                };

                let args_json = serializar_json(&spec.entrada_script.args)?;
                let env_json = serializar_json(&spec.entrada_script.env_nao_secreto)?;
                let chaves_json = serializar_json(&spec.entrada_script.chaves_refs)?;

                // Queima eventual desafio antigo diferente antes de gravar o novo selo.
                sqlx::query(
                    "UPDATE auth_desafios SET estado = 'queimado' \
                      WHERE estado = 'consumido' \
                        AND id != ?1 \
                        AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?2)",
                )
                .bind(desafio_id)
                .bind(&id_final)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_scripts ( \
                        item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                        env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
                        estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, \
                        desafio_n3_id, desafio_n3_hash, aprovado_em, atualizado_em \
                     ) VALUES ( \
                        ?1, ?2, ?3, ?4, ?5, ?6, \
                        ?7, ?8, NULL, \
                        'aprovado', ?9, ?10, ?11, \
                        ?12, ?13, ?14, ?14 \
                     ) \
                     ON CONFLICT(item_id) DO UPDATE SET \
                        modo_exec = excluded.modo_exec, \
                        executavel = excluded.executavel, \
                        args_json = excluded.args_json, \
                        comando_shell = excluded.comando_shell, \
                        cwd_rel = excluded.cwd_rel, \
                        env_nao_secreto_json = excluded.env_nao_secreto_json, \
                        chaves_refs_json = excluded.chaves_refs_json, \
                        codigo_vazia = NULL, \
                        estado_aprovacao = 'aprovado', \
                        hash_exec_sha256 = excluded.hash_exec_sha256, \
                        aprov_selo_hmac = excluded.aprov_selo_hmac, \
                        aprovado_por = excluded.aprovado_por, \
                        desafio_n3_id = excluded.desafio_n3_id, \
                        desafio_n3_hash = excluded.desafio_n3_hash, \
                        aprovado_em = excluded.aprovado_em, \
                        atualizado_em = excluded.atualizado_em",
                )
                .bind(&id_final)
                .bind(spec.entrada_script.modo_exec.as_str())
                .bind(&spec.entrada_script.executavel)
                .bind(&args_json)
                .bind(&spec.entrada_script.comando_shell)
                .bind(&spec.entrada_script.cwd_rel)
                .bind(&env_json)
                .bind(&chaves_json)
                .bind(&hash_final)
                .bind(&selo_final)
                .bind(aprovador)
                .bind(desafio_id)
                .bind(&desafio_hash)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            // Passo 3: queima o desafio `admin_nivel3` (`apps.publicar`) ao final da transação,
            // depois que todos os `<= 10` timers do manifesto foram selados sob os gatilhos do banco.
            sqlx::query(
                "UPDATE auth_desafios SET estado = 'queimado' \
                  WHERE id = ?1 AND estado = 'consumido'",
            )
            .bind(desafio_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            Ok(ResultadoSincroniaAppTimersPublicacao {
                plano,
                removidos_item_ids,
            })
        })?;

        let detalhe = json!({
            "app_slug": app_slug,
            "total_ativos": resultado.plano.total_ativos_final,
            "desativados": resultado.plano.desativar_primeiro.len(),
            "removidos_cancelados": resultado.removidos_item_ids.len(),
            "desafio_id": desafio_id,
            "acao_hash": desafio_hash,
        });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: aprovador,
                    via: "nivel3",
                    acao: "app_timer.sincronizados",
                    alvo: app_slug,
                    detalhe_json: &detalhe,
                    em_s: agora_s,
                },
                redator,
            )
            .await;

        Ok(resultado)
    }

    /// Suspende todos os `app_timer` de um app hospedado (`C4-16.1`, `C4-18.3`):
    /// desliga (`ligada = 0`, `suspensa_por = 'manual'`), cancela execuções `rodando` no histórico
    /// e libera leases ativos/enfileirados, preservando o histórico e devolvendo os `item_id`s
    /// para cancelamento imediato de processos em voo no executor A6.
    pub async fn suspender_app_timers(
        &self,
        app_slug: &str,
        agora_s: i64,
    ) -> Result<ResumoSuspensaoAppTimers, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        validar_app_slug(app_slug)?;

        tx_imediata!(&self.nucleo, |conn| {
            let ids_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT i.id \
                   FROM agenda_itens i \
                   LEFT JOIN agenda_leases l ON l.item_id = i.id \
                  WHERE i.tipo = 'app_timer' AND i.app_slug = ?1 \
                    AND ( \
                        i.ligada = 1 \
                        OR l.estado = 'ativo' \
                        OR EXISTS ( \
                            SELECT 1 FROM agenda_execucoes_hist e \
                             WHERE e.item_id = i.id AND e.estado = 'rodando' \
                        ) \
                    ) \
                  ORDER BY i.id ASC",
            )
            .bind(app_slug)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let item_ids: Vec<String> = ids_rows.into_iter().map(|r| r.id).collect();

            let execs_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT e.id \
                   FROM agenda_execucoes_hist e \
                   JOIN agenda_itens i ON i.id = e.item_id \
                  WHERE i.tipo = 'app_timer' AND i.app_slug = ?1 AND e.estado = 'rodando'",
            )
            .bind(app_slug)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let execucoes_canceladas: Vec<String> = execs_rows.into_iter().map(|r| r.id).collect();

            if !execucoes_canceladas.is_empty() {
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE estado = 'rodando' \
                        AND item_id IN ( \
                            SELECT id FROM agenda_itens \
                             WHERE tipo = 'app_timer' AND app_slug = ?2 \
                        )",
                )
                .bind(agora_s)
                .bind(app_slug)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let leases_revogados = sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, \
                        heartbeat_em = ?1, \
                        disparo_enfileirado_chave = NULL, \
                        disparo_enfileirado_em = NULL \
                  WHERE item_id IN ( \
                        SELECT id FROM agenda_itens \
                         WHERE tipo = 'app_timer' AND app_slug = ?2 \
                    ) \
                    AND (estado = 'ativo' OR disparo_enfileirado_chave IS NOT NULL)",
            )
            .bind(agora_s)
            .bind(app_slug)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let itens_afetados = sqlx::query(
                "UPDATE agenda_itens \
                    SET ligada = 0, suspensa_por = 'manual', atualizado_em = ?1 \
                  WHERE tipo = 'app_timer' AND app_slug = ?2 \
                    AND ligada = 1",
            )
            .bind(agora_s)
            .bind(app_slug)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoSuspensaoAppTimers {
                itens_afetados,
                leases_revogados,
                execucoes_canceladas,
                item_ids,
            })
        })
    }

    /// Sincroniza uma rotina `.md` contra `agenda_itens` (`C6-06.1`, `TC6-19`):
    /// - se `arquivo_md_sha256` não mudou → `SemAlteracao` (zero loop);
    /// - se sintaxe válida → atualiza `agenda_itens` e `arquivo_md_sha256`;
    /// - se erro de sintaxe → preserva o último agendamento válido e emite aviso deduplicado (`AUT-10`).
    pub async fn sincronizar_rotina_md(
        &self,
        item_id: &str,
        bytes_md: &[u8],
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<DecisaoSincroniaMd, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let item = self.obter_item(item_id).await?.ok_or_else(|| {
            ErroRepositorioC6::nao_encontrado(
                "agenda.item_nao_encontrado",
                "Rotina não encontrada para sincronização .md.",
            )
        })?;
        if item.tipo != FonteAgenda::RotinaAgente {
            return Err(ErroRepositorioC6::invalido(
                "rotina_md.tipo_incompativel",
                "Somente itens do tipo rotina_agente suportam sincronização .md.",
            ));
        }

        let sha_atual = item.arquivo_md_sha256.as_deref().unwrap_or("");
        let decisao = avaliar_sincronia_rotina_md(&item.slug, sha_atual, bytes_md);

        match &decisao {
            DecisaoSincroniaMd::SemAlteracao { .. } => Ok(decisao),
            DecisaoSincroniaMd::Atualizar {
                rotina,
                novo_sha256,
            } => {
                let cron_expr = rotina.quando.como_texto_frontmatter();
                let etag = gerar_etag(&format!("{item_id}:{novo_sha256}"), agora_s);
                tx_imediata!(&self.nucleo, |conn| {
                    sqlx::query(
                        "UPDATE agenda_itens \
                            SET nome = ?1, cron_expr = ?2, fuso = ?3, politica_aviso = ?4, \
                                ligada = ?5, arquivo_md_sha256 = ?6, etag = ?7, atualizado_em = ?8 \
                          WHERE id = ?9",
                    )
                    .bind(&rotina.nome)
                    .bind(&cron_expr)
                    .bind(&rotina.fuso)
                    .bind(rotina.avisar.as_str())
                    .bind(i64::from(rotina.ligada))
                    .bind(novo_sha256)
                    .bind(&etag)
                    .bind(agora_s)
                    .bind(item_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    Ok(())
                })?;
                Ok(decisao)
            }
            DecisaoSincroniaMd::PreservarAnteriorEAvisar {
                motivo_codigo,
                motivo_mensagem,
                chave_dedupe_aviso,
            } => {
                let _ = self
                    .emitir_aviso(
                        &NovoAvisoC6 {
                            destinatario: item.pessoa.clone(),
                            area_id: item.area_id.clone(),
                            origem_tipo: "rotina".to_owned(),
                            origem_id: item.id.clone(),
                            categoria_push: "aviso".to_owned(),
                            gravidade: GravidadeAviso::Atencao,
                            chave_dedupe: chave_dedupe_aviso.clone(),
                            titulo: format!("Erro no arquivo .md da rotina '{}'", item.slug),
                            detalhe: format!(
                                "Último agendamento válido preservado ({motivo_codigo}): {motivo_mensagem}"
                            ),
                            rota_destino: Some(format!("/agenda/rotinas/{}", item.id)),
                            silencioso: false,
                            origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                            agora_s,
                        },
                        redator,
                    )
                    .await?;
                Ok(decisao)
            }
        }
    }

    /// Cascata de suspensão de conta (`C6-05.1`):
    /// preserva `ligada`, marca `suspensa_por = 'conta_suspensa'`, cancela execuções em curso,
    /// revoga leases ativos e suspende esperas (`suspensa_conta`).
    pub async fn suspender_conta_agenda(
        &self,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<ResumoCascataCicloVida, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let execs_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT e.id \
                   FROM agenda_execucoes_hist e \
                   JOIN agenda_itens i ON i.id = e.item_id \
                  WHERE i.pessoa = ?1 AND e.estado = 'rodando'",
            )
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let execucoes_canceladas: Vec<String> = execs_rows.into_iter().map(|r| r.id).collect();

            if !execucoes_canceladas.is_empty() {
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE estado = 'rodando' \
                        AND item_id IN (SELECT id FROM agenda_itens WHERE pessoa = ?2)",
                )
                .bind(agora_s)
                .bind(pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let leases_revogados = sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, \
                        heartbeat_em = ?1 \
                  WHERE estado = 'ativo' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE pessoa = ?2)",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let itens_afetados = sqlx::query(
                "UPDATE agenda_itens \
                    SET suspensa_por = 'conta_suspensa', atualizado_em = ?1 \
                  WHERE pessoa = ?2 AND suspensa_por IN ('', 'freio')",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_limite_afetadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'suspensa_conta', atualizado_em = ?1 \
                  WHERE pessoa = ?2 AND estado IN ('aguardando', 'retomando')",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_no_afetadas = sqlx::query(
                "UPDATE agenda_esperas_no \
                    SET estado = 'suspensa_conta', resolvida_em = ?1 \
                  WHERE pessoa = ?2 AND estado = 'aguardando'",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoCascataCicloVida {
                itens_afetados,
                leases_revogados,
                execucoes_canceladas,
                esperas_limite_afetadas,
                esperas_no_afetadas,
            })
        })
    }

    /// Reativa exclusivamente itens com `suspensa_por = 'conta_suspensa'` em áreas ativas e
    /// autorizadas, recalculando `proxima_em` individualmente para cada item a partir de `agora_s`
    /// pelo seu próprio `cron_expr` e `fuso` (`C6-05.5`, `TC6-14(a)` — sem tempestade).
    pub async fn reativar_conta_agenda(
        &self,
        pessoa: &str,
        proxima_em_s: i64,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let fallback_seguro = proxima_em_s.max(agora_s);
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(conn, pessoa).await?;
            if conta.estado != "ativa" || conta.escopo_acesso != "completo" {
                return Err(ErroRepositorioC6::conflito(
                    "conta.nao_elegivel_reativacao",
                    "Conta precisa estar ativa e em escopo completo para reativar a agenda.",
                ));
            }
            struct ItemRestauracaoRow {
                id: String,
                cron_expr: String,
                fuso: String,
                politica_misfire: String,
            }
            impl_from_row_sqlite!(ItemRestauracaoRow {
                id,
                cron_expr,
                fuso,
                politica_misfire,
            });

            let alvos: Vec<ItemRestauracaoRow> = sqlx::query_as(
                "SELECT id, cron_expr, fuso, politica_misfire \
                   FROM agenda_itens \
                  WHERE pessoa = ?1 \
                    AND suspensa_por = 'conta_suspensa' \
                    AND ( \
                        area_id IS NULL \
                        OR EXISTS ( \
                            SELECT 1 FROM areas ar \
                             WHERE ar.id = agenda_itens.area_id \
                               AND ar.arquivada = 0 \
                               AND ( \
                                   ?2 = 'administrador' \
                                   OR ( \
                                       ar.politica_acesso != 'somente_admins' \
                                       AND EXISTS ( \
                                           SELECT 1 FROM areas_membros am \
                                            WHERE am.area_id = ar.id \
                                              AND am.pessoa = ?1 \
                                              AND am.papel_area IN ('administrador', 'operador') \
                                       ) \
                                   ) \
                               ) \
                        ) \
                    ) \
                  ORDER BY id ASC",
            )
            .bind(pessoa)
            .bind(&conta.papel)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut restaurados = 0u64;
            for alvo in alvos {
                let misfire = parse_politica_misfire(&alvo.politica_misfire)?;
                let nova_proxima = recalcular_proxima_em_restauracao(
                    &alvo.cron_expr,
                    &alvo.fuso,
                    misfire,
                    agora_s,
                    Some(fallback_seguro),
                );
                let afetadas = sqlx::query(
                    "UPDATE agenda_itens \
                        SET suspensa_por = '', proxima_em = ?1, atualizado_em = ?2 \
                      WHERE id = ?3 AND suspensa_por = 'conta_suspensa'",
                )
                .bind(nova_proxima)
                .bind(agora_s)
                .bind(&alvo.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                restaurados += afetadas;
            }
            Ok(restaurados)
        })
    }

    /// Restaura itens com `suspensa_por = 'conta_so_apps'` quando a conta retorna para
    /// `escopo_acesso = 'completo'` e está `ativa`, religando (`ligada = 1`) e recalculando
    /// individualmente `proxima_em` pelo `cron_expr`/`fuso` de cada item (respeitando teto `60`
    /// para `agendado` e política de acesso das áreas).
    pub async fn restaurar_conta_completo_agenda(
        &self,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(conn, pessoa).await?;
            if conta.estado != "ativa" || conta.escopo_acesso != "completo" {
                return Err(ErroRepositorioC6::conflito(
                    "conta.nao_elegivel_reativacao",
                    "Conta precisa estar ativa e em escopo completo para restaurar agenda pós-so_apps.",
                ));
            }
            struct ItemRestauracaoRow {
                id: String,
                tipo: String,
                cron_expr: String,
                fuso: String,
                politica_misfire: String,
            }
            impl_from_row_sqlite!(ItemRestauracaoRow {
                id,
                tipo,
                cron_expr,
                fuso,
                politica_misfire,
            });

            let mut agendados_ativos: usize = usize::try_from(
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM agenda_itens \
                      WHERE pessoa = ?1 AND tipo = 'agendado' AND ligada = 1 AND suspensa_por = ''",
                )
                .bind(pessoa)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?,
            )
            .unwrap_or(usize::MAX);

            let alvos: Vec<ItemRestauracaoRow> = sqlx::query_as(
                "SELECT id, tipo, cron_expr, fuso, politica_misfire \
                   FROM agenda_itens \
                  WHERE pessoa = ?1 \
                    AND suspensa_por = 'conta_so_apps' \
                    AND ( \
                        area_id IS NULL \
                        OR EXISTS ( \
                            SELECT 1 FROM areas ar \
                             WHERE ar.id = agenda_itens.area_id \
                               AND ar.arquivada = 0 \
                               AND ( \
                                   ?2 = 'administrador' \
                                   OR ( \
                                       ar.politica_acesso != 'somente_admins' \
                                       AND EXISTS ( \
                                           SELECT 1 FROM areas_membros am \
                                            WHERE am.area_id = ar.id \
                                              AND am.pessoa = ?1 \
                                              AND am.papel_area IN ('administrador', 'operador') \
                                       ) \
                                   ) \
                               ) \
                        ) \
                    ) \
                  ORDER BY criado_em ASC, id ASC",
            )
            .bind(pessoa)
            .bind(&conta.papel)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut restaurados = 0u64;
            for alvo in alvos {
                let ligar = if alvo.tipo == "agendado" {
                    if agendados_ativos < MAX_AGENDADOS_POR_PESSOA {
                        agendados_ativos += 1;
                        1i64
                    } else {
                        0i64
                    }
                } else {
                    1i64
                };
                let misfire = parse_politica_misfire(&alvo.politica_misfire)?;
                let nova_proxima = recalcular_proxima_em_restauracao(
                    &alvo.cron_expr,
                    &alvo.fuso,
                    misfire,
                    agora_s,
                    None,
                );
                let afetadas = sqlx::query(
                    "UPDATE agenda_itens \
                        SET ligada = ?1, suspensa_por = '', proxima_em = ?2, atualizado_em = ?3 \
                      WHERE id = ?4 AND suspensa_por = 'conta_so_apps'",
                )
                .bind(ligar)
                .bind(nova_proxima)
                .bind(agora_s)
                .bind(&alvo.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                restaurados += afetadas;
            }
            Ok(restaurados)
        })
    }

    /// Cascata obrigatória antes do rebaixamento `completo -> so_apps` (`C6-05.2`, `TC6-14`):
    /// encerra execuções ativas, revoga leases, desativa itens (`ligada = 0, suspensa_por = 'conta_so_apps'`)
    /// e cancela esperas ativas (`cancelada_manual`), liberando o gatilho `trg_auth_contas_rebaixamento_so_apps_agenda`.
    pub async fn preparar_rebaixamento_so_apps(
        &self,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<ResumoCascataCicloVida, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let execs_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT e.id \
                   FROM agenda_execucoes_hist e \
                   JOIN agenda_itens i ON i.id = e.item_id \
                  WHERE i.pessoa = ?1 AND e.estado = 'rodando'",
            )
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let execucoes_canceladas: Vec<String> = execs_rows.into_iter().map(|r| r.id).collect();

            if !execucoes_canceladas.is_empty() {
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE estado = 'rodando' \
                        AND item_id IN (SELECT id FROM agenda_itens WHERE pessoa = ?2)",
                )
                .bind(agora_s)
                .bind(pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let leases_revogados = sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, \
                        heartbeat_em = ?1 \
                  WHERE estado = 'ativo' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE pessoa = ?2)",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let itens_afetados = sqlx::query(
                "UPDATE agenda_itens \
                    SET ligada = 0, suspensa_por = 'conta_so_apps', atualizado_em = ?1 \
                  WHERE pessoa = ?2 AND (ligada = 1 OR suspensa_por != 'conta_so_apps')",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_limite_afetadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE pessoa = ?2 AND estado IN ('aguardando', 'retomando')",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_no_afetadas = sqlx::query(
                "UPDATE agenda_esperas_no \
                    SET estado = 'cancelada_manual', resolvida_em = ?1 \
                  WHERE pessoa = ?2 AND estado = 'aguardando'",
            )
            .bind(agora_s)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoCascataCicloVida {
                itens_afetados,
                leases_revogados,
                execucoes_canceladas,
                esperas_limite_afetadas,
                esperas_no_afetadas,
            })
        })
    }

    /// Cascata de arquivamento de área (`C6-05.3`): encerra execuções, revoga leases, marca
    /// `suspensa_por = 'area_arquivada'` e cancela esperas vinculadas a itens da área.
    pub async fn arquivar_area_agenda(
        &self,
        area_id: &str,
        agora_s: i64,
    ) -> Result<ResumoCascataCicloVida, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let execs_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT e.id \
                   FROM agenda_execucoes_hist e \
                   JOIN agenda_itens i ON i.id = e.item_id \
                  WHERE i.area_id = ?1 AND e.estado = 'rodando'",
            )
            .bind(area_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let execucoes_canceladas: Vec<String> = execs_rows.into_iter().map(|r| r.id).collect();

            if !execucoes_canceladas.is_empty() {
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE estado = 'rodando' \
                        AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2)",
                )
                .bind(agora_s)
                .bind(area_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let leases_revogados = sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, heartbeat_em = ?1 \
                  WHERE estado = 'ativo' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2)",
            )
            .bind(agora_s)
            .bind(area_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let itens_afetados = sqlx::query(
                "UPDATE agenda_itens \
                    SET suspensa_por = 'area_arquivada', atualizado_em = ?1 \
                  WHERE area_id = ?2 AND suspensa_por IN ('', 'freio')",
            )
            .bind(agora_s)
            .bind(area_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_limite_afetadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE estado IN ('aguardando', 'retomando') \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2)",
            )
            .bind(agora_s)
            .bind(area_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_no_afetadas = sqlx::query(
                "UPDATE agenda_esperas_no \
                    SET estado = 'cancelada_manual', resolvida_em = ?1 \
                  WHERE estado = 'aguardando' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2)",
            )
            .bind(agora_s)
            .bind(area_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoCascataCicloVida {
                itens_afetados,
                leases_revogados,
                execucoes_canceladas,
                esperas_limite_afetadas,
                esperas_no_afetadas,
            })
        })
    }

    /// Reativa itens com `suspensa_por = 'area_arquivada'` após desarquivamento de área (`C6-05.3`),
    /// apenas para titulares ativos/completos que ainda têm acesso de escrita, recalculando
    /// `proxima_em` individualmente para cada item a partir de `agora_s` pelo seu `cron_expr`/`fuso`
    /// (nunca retroativo e sem tempestade `TC6-14(a)`).
    pub async fn desarquivar_area_agenda(
        &self,
        area_id: &str,
        proxima_em_s: i64,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let fallback_seguro = proxima_em_s.max(agora_s);
        tx_imediata!(&self.nucleo, |conn| {
            struct ItemRestauracaoRow {
                id: String,
                cron_expr: String,
                fuso: String,
                politica_misfire: String,
            }
            impl_from_row_sqlite!(ItemRestauracaoRow {
                id,
                cron_expr,
                fuso,
                politica_misfire,
            });

            let alvos: Vec<ItemRestauracaoRow> = sqlx::query_as(
                "SELECT id, cron_expr, fuso, politica_misfire \
                   FROM agenda_itens \
                  WHERE area_id = ?1 \
                    AND suspensa_por = 'area_arquivada' \
                    AND EXISTS ( \
                        SELECT 1 \
                          FROM areas ar \
                          JOIN auth_contas c ON c.pessoa = agenda_itens.pessoa \
                         WHERE ar.id = agenda_itens.area_id \
                           AND ar.arquivada = 0 \
                           AND c.estado = 'ativa' \
                           AND c.escopo_acesso = 'completo' \
                           AND ( \
                               c.papel = 'administrador' \
                               OR ( \
                                   ar.politica_acesso != 'somente_admins' \
                                   AND EXISTS ( \
                                       SELECT 1 FROM areas_membros am \
                                        WHERE am.area_id = ar.id \
                                          AND am.pessoa = c.pessoa \
                                          AND am.papel_area IN ('administrador', 'operador') \
                                   ) \
                               ) \
                           ) \
                    ) \
                  ORDER BY id ASC",
            )
            .bind(area_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut restaurados = 0u64;
            for alvo in alvos {
                let misfire = parse_politica_misfire(&alvo.politica_misfire)?;
                let nova_proxima = recalcular_proxima_em_restauracao(
                    &alvo.cron_expr,
                    &alvo.fuso,
                    misfire,
                    agora_s,
                    Some(fallback_seguro),
                );
                let afetadas = sqlx::query(
                    "UPDATE agenda_itens \
                        SET suspensa_por = '', proxima_em = ?1, atualizado_em = ?2 \
                      WHERE id = ?3 AND suspensa_por = 'area_arquivada'",
                )
                .bind(nova_proxima)
                .bind(agora_s)
                .bind(&alvo.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                restaurados += afetadas;
            }
            Ok(restaurados)
        })
    }

    /// Restaura itens com `suspensa_por = 'sem_acesso_area'` de um membro readmitido na área
    /// (`C6-05.3`), validando vínculo ativo de escrita e recalculando `proxima_em` individualmente
    /// pelo `cron_expr`/`fuso` de cada item (sem tempestade).
    pub async fn restaurar_membro_area_agenda(
        &self,
        area_id: &str,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let _conta = validar_titular_e_area_escrita_tx(conn, pessoa, Some(area_id)).await?;
            struct ItemRestauracaoRow {
                id: String,
                cron_expr: String,
                fuso: String,
                politica_misfire: String,
            }
            impl_from_row_sqlite!(ItemRestauracaoRow {
                id,
                cron_expr,
                fuso,
                politica_misfire,
            });

            let alvos: Vec<ItemRestauracaoRow> = sqlx::query_as(
                "SELECT id, cron_expr, fuso, politica_misfire \
                   FROM agenda_itens \
                  WHERE area_id = ?1 \
                    AND pessoa = ?2 \
                    AND suspensa_por = 'sem_acesso_area' \
                  ORDER BY id ASC",
            )
            .bind(area_id)
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut restaurados = 0u64;
            for alvo in alvos {
                let misfire = parse_politica_misfire(&alvo.politica_misfire)?;
                let nova_proxima = recalcular_proxima_em_restauracao(
                    &alvo.cron_expr,
                    &alvo.fuso,
                    misfire,
                    agora_s,
                    None,
                );
                let afetadas = sqlx::query(
                    "UPDATE agenda_itens \
                        SET suspensa_por = '', proxima_em = ?1, atualizado_em = ?2 \
                      WHERE id = ?3 AND suspensa_por = 'sem_acesso_area'",
                )
                .bind(nova_proxima)
                .bind(agora_s)
                .bind(&alvo.id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                restaurados += afetadas;
            }
            Ok(restaurados)
        })
    }

    /// Cascata de remoção/rebaixamento de membro em `areas_membros` (`C6-05.3`).
    pub async fn remover_ou_rebaixar_membro_area_agenda(
        &self,
        area_id: &str,
        pessoa: &str,
        agora_s: i64,
    ) -> Result<ResumoCascataCicloVida, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let execs_rows: Vec<IdSimplesRow> = sqlx::query_as(
                "SELECT e.id \
                   FROM agenda_execucoes_hist e \
                   JOIN agenda_itens i ON i.id = e.item_id \
                  WHERE i.area_id = ?1 AND i.pessoa = ?2 AND e.estado = 'rodando'",
            )
            .bind(area_id)
            .bind(pessoa)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let execucoes_canceladas: Vec<String> = execs_rows.into_iter().map(|r| r.id).collect();

            if !execucoes_canceladas.is_empty() {
                sqlx::query(
                    "UPDATE agenda_execucoes_hist \
                        SET estado = 'cancelada', fim_em = MAX(inicio_em, ?1), \
                            duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                      WHERE estado = 'rodando' \
                        AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2 AND pessoa = ?3)",
                )
                .bind(agora_s)
                .bind(area_id)
                .bind(pessoa)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let leases_revogados = sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, heartbeat_em = ?1 \
                  WHERE estado = 'ativo' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2 AND pessoa = ?3)",
            )
            .bind(agora_s)
            .bind(area_id)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let itens_afetados = sqlx::query(
                "UPDATE agenda_itens \
                    SET suspensa_por = 'sem_acesso_area', atualizado_em = ?1 \
                  WHERE area_id = ?2 AND pessoa = ?3 AND suspensa_por IN ('', 'freio')",
            )
            .bind(agora_s)
            .bind(area_id)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_limite_afetadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE estado IN ('aguardando', 'retomando') \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2 AND pessoa = ?3)",
            )
            .bind(agora_s)
            .bind(area_id)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let esperas_no_afetadas = sqlx::query(
                "UPDATE agenda_esperas_no \
                    SET estado = 'cancelada_manual', resolvida_em = ?1 \
                  WHERE estado = 'aguardando' \
                    AND item_id IN (SELECT id FROM agenda_itens WHERE area_id = ?2 AND pessoa = ?3)",
            )
            .bind(agora_s)
            .bind(area_id)
            .bind(pessoa)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoCascataCicloVida {
                itens_afetados,
                leases_revogados,
                execucoes_canceladas,
                esperas_limite_afetadas,
                esperas_no_afetadas,
            })
        })
    }

    // -------------------------------------------------------------------------
    // Grupo 2 — Scripts (`agenda_scripts`), Aprovação Nível 3 e Selo HMAC (`C6-09`)
    // -------------------------------------------------------------------------

    /// Salva ou atualiza a especificação de um script/`gate_cmd` em `agenda_scripts` sempre em
    /// estado `pendente_n3` (limpando eventual selo anterior) após validar 100% da especificação.
    pub async fn salvar_proposta_script(
        &self,
        spec: &NovoScriptC6,
        agora_s: i64,
    ) -> Result<ScriptAgendaRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        if let Some(cv) = spec.codigo_vazia
            && cv == 0
        {
            return Err(ErroRepositorioC6::invalido(
                "script.codigo_vazia_invalido",
                "codigo_vazia deve estar entre 1 e 255.",
            ));
        }

        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, &spec.item_id).await?;
            let entrada = EntradaScriptC6 {
                item_id: item.id.clone(),
                pessoa: item.pessoa.clone(),
                area_id: item.area_id.clone(),
                no_id: item.no_id.clone(),
                modo_exec: spec.modo_exec,
                executavel: spec.executavel.clone(),
                args: spec.args.clone(),
                comando_shell: spec.comando_shell.clone(),
                cwd_rel: spec.cwd_rel.clone(),
                env_nao_secreto: spec.env_nao_secreto.clone(),
                chaves_refs: spec.chaves_refs.clone(),
            };
            entrada.validar()?;
            let hash_exec = hash_exec_sha256_c6(&entrada);
            let args_json = serializar_json(&spec.args)?;
            let env_json = serializar_json(&spec.env_nao_secreto)?;
            let chaves_json = serializar_json(&spec.chaves_refs)?;

            let desafio_antigo: Option<Option<String>> =
                sqlx::query_scalar("SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1")
                    .bind(&spec.item_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

            let row: ScriptAgendaRow = sqlx::query_as(
                "INSERT INTO agenda_scripts ( \
                    item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                    env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
                    estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, \
                    desafio_n3_id, desafio_n3_hash, aprovado_em, atualizado_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, ?5, ?6, \
                    ?7, ?8, ?9, \
                    'pendente_n3', ?10, NULL, NULL, \
                    NULL, NULL, NULL, ?11 \
                 ) \
                 ON CONFLICT(item_id) DO UPDATE SET \
                    modo_exec = excluded.modo_exec, \
                    executavel = excluded.executavel, \
                    args_json = excluded.args_json, \
                    comando_shell = excluded.comando_shell, \
                    cwd_rel = excluded.cwd_rel, \
                    env_nao_secreto_json = excluded.env_nao_secreto_json, \
                    chaves_refs_json = excluded.chaves_refs_json, \
                    codigo_vazia = excluded.codigo_vazia, \
                    estado_aprovacao = 'pendente_n3', \
                    hash_exec_sha256 = excluded.hash_exec_sha256, \
                    aprov_selo_hmac = NULL, \
                    aprovado_por = NULL, \
                    desafio_n3_id = NULL, \
                    desafio_n3_hash = NULL, \
                    aprovado_em = NULL, \
                    atualizado_em = excluded.atualizado_em \
                 RETURNING item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                    env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
                    estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, \
                    desafio_n3_id, desafio_n3_hash, aprovado_em, atualizado_em",
            )
            .bind(&spec.item_id)
            .bind(spec.modo_exec.as_str())
            .bind(&spec.executavel)
            .bind(&args_json)
            .bind(&spec.comando_shell)
            .bind(&spec.cwd_rel)
            .bind(&env_json)
            .bind(&chaves_json)
            .bind(spec.codigo_vazia.map(i64::from))
            .bind(&hash_exec)
            .bind(agora_s)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            // Defesa em profundidade: queima eventual desafio anterior ainda em estado `consumido`
            // ao sobrescrever a proposta, impedindo replay ao restaurar o hash anterior.
            if let Some(Some(ref d_id)) = desafio_antigo {
                sqlx::query(
                    "UPDATE auth_desafios SET estado = 'queimado' \
                      WHERE id = ?1 AND estado = 'consumido'",
                )
                .bind(d_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            ScriptAgendaRegistro::try_from(row)
        })
    }

    /// Aprova um script/`gate_cmd` sob Nível 3 (`CM-27` + `C6-09.3`):
    /// verifica desafio `admin_nivel3` consumido, recalcula `hash_exec_sha256_c6`, gera
    /// `aprov_selo_hmac = HMAC-SHA256(k_aprov_rotinas, hash_exec_sha256)` e grava atomicamente
    /// (duplamente protegido por `trg_agenda_scripts_aprovador_admin_upd`).
    pub async fn aprovar_script_nivel3(
        &self,
        item_id: &str,
        aprovador: &str,
        desafio_n3_id: &str,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ScriptAgendaRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let aprovado = tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(&mut *conn, item_id).await?;
            let script = carregar_script_tx(&mut *conn, item_id)
                .await?
                .ok_or_else(|| {
                    ErroRepositorioC6::nao_encontrado(
                        "script.nao_encontrado",
                        "Especificação de script não encontrada para este item.",
                    )
                })?;

            let entrada = montar_entrada_script(&item, &script);
            entrada.validar()?;
            let hash_atual = hash_exec_sha256_c6(&entrada);

            // Uso único de `desafio_n3_id`: bloqueia replay entre scripts ou reuso de desafio já aplicado.
            let ja_usado: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM agenda_scripts WHERE desafio_n3_id = ?1")
                    .bind(desafio_n3_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            if ja_usado > 0 {
                return Err(ErroRepositorioC6::conflito(
                    "script.desafio_n3_ja_utilizado",
                    "Desafio admin_nivel3 já foi utilizado em outra aprovação de script.",
                )
                .com_regra("C6-09.3"));
            }

            let acao_hash: Option<String> = sqlx::query_scalar(
                "SELECT d.acao_hash_sha256 \
                   FROM auth_desafios d \
                   JOIN auth_contas c ON c.pessoa = d.pessoa \
                  WHERE d.id = ?1 \
                    AND d.tipo = 'admin_nivel3' \
                    AND d.estado = 'consumido' \
                    AND d.pessoa = ?2 \
                    AND d.acao_codigo IN ('script.aprovar', 'agenda.script.aprovar', 'rotina.script.aprovar') \
                    AND d.acao_hash_sha256 = ?3 \
                    AND c.papel = 'administrador' \
                    AND c.escopo_acesso = 'completo' \
                    AND c.estado = 'ativa'",
            )
            .bind(desafio_n3_id)
            .bind(aprovador)
            .bind(&hash_atual)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .flatten();

            let Some(desafio_n3_hash) = acao_hash.filter(|h| hash_hex_valido(h)) else {
                return Err(ErroRepositorioC6::proibido(
                    "script.aprovacao_nivel3_obrigatoria",
                    "Aprovação de script exige administrador completo ativo com desafio admin_nivel3 consumido vinculado à ação e ao hash canônico do script.",
                )
                .com_regra("C6-09.3"));
            };

            let selo = selo_hmac_c6(chave, &hash_atual)?;
            let row = gravar_aprovacao_script_tx(
                &mut *conn,
                &item,
                &hash_atual,
                &selo,
                aprovador,
                desafio_n3_id,
                &desafio_n3_hash,
                agora_s,
                false,
            )
            .await?;

            ScriptAgendaRegistro::try_from(row)
        })?;

        let detalhe_aprov = json!({
            "hash_exec_sha256": aprovado.hash_exec_sha256,
            "modo_exec": aprovado.modo_exec.as_str(),
        });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: aprovador,
                    via: "nivel3",
                    acao: "script.aprovado",
                    alvo: item_id,
                    detalhe_json: &detalhe_aprov,
                    em_s: agora_s,
                },
                redator,
            )
            .await;

        Ok(aprovado)
    }

    /// Aprova um script/`gate_cmd` (ou o `gate_cmd` de uma rotina: mesma linha de
    /// `agenda_scripts`) sob Nível 3 com a prova **já conferida e queimada por quem chama**
    /// (`CM-27`, `C6-09.3`; Z12a item 1).
    ///
    /// Diferente de [`Self::aprovar_script_nivel3`], não compara o hash do desafio com o hash do
    /// script (o C3 grava `calcular_acao_hash_confirmacao` sobre `{acao, alvo}`, que nunca é o
    /// `hash_exec_sha256`). Quem chama passa:
    /// - `desafio_id` e `acao_hash_desafio`: `ProvaUsada { desafio_id, acao_hash }` de
    ///   `i2_comum::exigir_nivel3`; aqui só se confere que é o mesmo desafio `admin_nivel3`
    ///   `consumido` da pessoa no `auth_desafios` (o gatilho `trg_agenda_scripts_aprovador_admin_upd`
    ///   exige isso) e se grava `desafio_n3_hash = acao_hash_desafio`;
    /// - `hash_exec_esperado`: o `hash_exec_sha256` que a pessoa viu e confirmou (vai no `alvo` do
    ///   desafio). Se o script mudou entre a tela e a aprovação, recusa com
    ///   `409 script.hash_divergente` e nada muda.
    ///
    /// Recusas: `400 script.prova_invalida` (formato), `404 script.nao_encontrado`,
    /// `409 script.hash_divergente`, `409 script.desafio_n3_ja_utilizado`,
    /// `403 script.aprovacao_nivel3_obrigatoria` (desafio não é `admin_nivel3` consumido da pessoa
    /// com esse hash, ação fora de [`ACOES_APROVACAO_SCRIPT_N3`], ou aprovador não é administrador
    /// completo ativo). Grava o selo, queima o desafio no `auth_desafios` e restaura item suspenso
    /// apenas quando aguardava aprovação N3 ou em `freio` (preservando `ligada = 0` e
    /// `suspensa_por = 'manual'` quando o item foi pausado manualmente); audita `script.aprovado`
    /// com `desafio_id` e `acao_hash`.
    #[allow(clippy::too_many_arguments)]
    pub async fn aprovar_script_nivel3_com_prova(
        &self,
        item_id: &str,
        aprovador: &str,
        desafio_id: &str,
        acao_hash_desafio: &str,
        hash_exec_esperado: &str,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ScriptAgendaRegistro, ErroRepositorioC6> {
        self.aprovar_script_nivel3_com_prova_interno(
            item_id,
            aprovador,
            desafio_id,
            acao_hash_desafio,
            hash_exec_esperado,
            chave,
            agora_s,
            redator,
            false,
        )
        .await
    }

    /// Variante de [`Self::aprovar_script_nivel3_com_prova`] para reaprovacões após edição de
    /// configuração (`operador_local scripts env` / `scripts chaves`): grava o selo HMAC e queima
    /// o desafio preservando intactos `agenda_itens.ligada`, `suspensa_por`, `falhas_seguidas` e
    /// `proxima_em` (nunca religa item pausado manualmente nem limpa `freio`).
    #[allow(clippy::too_many_arguments)]
    pub async fn aprovar_script_nivel3_com_prova_preservando_pausa(
        &self,
        item_id: &str,
        aprovador: &str,
        desafio_id: &str,
        acao_hash_desafio: &str,
        hash_exec_esperado: &str,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ScriptAgendaRegistro, ErroRepositorioC6> {
        self.aprovar_script_nivel3_com_prova_interno(
            item_id,
            aprovador,
            desafio_id,
            acao_hash_desafio,
            hash_exec_esperado,
            chave,
            agora_s,
            redator,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn aprovar_script_nivel3_com_prova_interno(
        &self,
        item_id: &str,
        aprovador: &str,
        desafio_id: &str,
        acao_hash_desafio: &str,
        hash_exec_esperado: &str,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
        preservar_pausa: bool,
    ) -> Result<ScriptAgendaRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let desafio_id = desafio_id.trim();
        let acao_hash_desafio = acao_hash_desafio.trim().to_ascii_lowercase();
        let hash_exec_esperado = hash_exec_esperado.trim().to_ascii_lowercase();
        if desafio_id.is_empty()
            || desafio_id.len() > 128
            || !desafio_id.bytes().all(|b| b.is_ascii_graphic())
            || !hash_hex_valido(&acao_hash_desafio)
            || !hash_hex_valido(&hash_exec_esperado)
        {
            return Err(ErroRepositorioC6::invalido(
                "script.prova_invalida",
                "Prova de Nível 3 ou hash do script fora do formato.",
            )
            .com_regra("C6-09.3"));
        }
        let aprovado = tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(&mut *conn, item_id).await?;
            let script = carregar_script_tx(&mut *conn, item_id)
                .await?
                .ok_or_else(|| {
                    ErroRepositorioC6::nao_encontrado(
                        "script.nao_encontrado",
                        "Especificação de script não encontrada para este item.",
                    )
                })?;

            let entrada = montar_entrada_script(&item, &script);
            entrada.validar()?;
            let hash_atual = hash_exec_sha256_c6(&entrada);
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                hash_exec_esperado.as_bytes(),
                hash_atual.as_bytes(),
            )) {
                return Err(ErroRepositorioC6::conflito(
                    "script.hash_divergente",
                    "O script mudou depois da confirmação; confira e confirme de novo.",
                )
                .com_regra("C6-09.3"));
            }

            let ja_usado: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM agenda_scripts WHERE desafio_n3_id = ?1")
                    .bind(desafio_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            if ja_usado > 0 {
                return Err(ErroRepositorioC6::conflito(
                    "script.desafio_n3_ja_utilizado",
                    "Desafio admin_nivel3 já foi utilizado em outra aprovação de script.",
                )
                .com_regra("C6-09.3"));
            }

            // Conferências de domínio (não recalcula hash): o desafio é o `admin_nivel3` consumido
            // desta pessoa, com o mesmo hash que o C3 gravou, e ela é administradora completa ativa.
            let confere: Option<i64> = sqlx::query_scalar(
                "SELECT 1 \
                   FROM auth_desafios d \
                   JOIN auth_contas c ON c.pessoa = d.pessoa \
                  WHERE d.id = ?1 \
                    AND d.tipo = 'admin_nivel3' \
                    AND d.estado = 'consumido' \
                    AND d.pessoa = ?2 \
                    AND d.acao_codigo IN ('script.aprovar', 'agenda.script.aprovar', \
                                          'rotina.script.aprovar', 'agenda.rotina.aprovar') \
                    AND lower(d.acao_hash_sha256) = ?3 \
                    AND c.papel = 'administrador' \
                    AND c.escopo_acesso = 'completo' \
                    AND c.estado = 'ativa'",
            )
            .bind(desafio_id)
            .bind(aprovador)
            .bind(&acao_hash_desafio)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if confere.is_none() {
                return Err(ErroRepositorioC6::proibido(
                    "script.aprovacao_nivel3_obrigatoria",
                    "Aprovação de script exige administrador completo ativo com desafio admin_nivel3 consumido para esta ação.",
                )
                .com_regra("C6-09.3"));
            }

            let selo = selo_hmac_c6(chave, &hash_atual)?;
            let row = gravar_aprovacao_script_tx(
                &mut *conn,
                &item,
                &hash_atual,
                &selo,
                aprovador,
                desafio_id,
                &acao_hash_desafio,
                agora_s,
                preservar_pausa,
            )
            .await?;
            ScriptAgendaRegistro::try_from(row)
        })?;

        let detalhe_aprov = json!({
            "hash_exec_sha256": aprovado.hash_exec_sha256,
            "modo_exec": aprovado.modo_exec.as_str(),
            "desafio_id": desafio_id,
            "acao_hash": acao_hash_desafio,
        });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: aprovador,
                    via: "nivel3",
                    acao: "script.aprovado",
                    alvo: item_id,
                    detalhe_json: &detalhe_aprov,
                    em_s: agora_s,
                },
                redator,
            )
            .await;

        Ok(aprovado)
    }

    /// Aprova vários scripts/`gate_cmd` (de script ou de rotina) com **uma** prova de Nível 3, já
    /// conferida e queimada por quem chama (`CM-27`, `C6-09.3`), numa transação só: ou todos
    /// ficam `aprovado`, ou nada muda.
    ///
    /// É a [`Self::aprovar_script_nivel3_com_prova`] estendida a N itens: as mesmas conferências por
    /// item (item e especificação existem, a entrada valida, o hash recalculado na transação é o
    /// que a pessoa viu) e a mesma gravação (selo HMAC, `desafio_n3_id`/`desafio_n3_hash`, religa
    /// item suspenso por `manual`). Diferenças: o desafio tem de ser da ação
    /// [`ACAO_APROVACAO_LOTE_N3`]; todos os itens gravam o mesmo `desafio_n3_id` (o banco não pede
    /// unicidade, e os gatilhos só exigem o desafio `consumido` da pessoa com esse hash); e o
    /// desafio só é queimado depois do último item, porque os gatilhos recusam desafio queimado.
    ///
    /// Recusas: `400 script.prova_invalida` (formato), `400 script.lote_invalido` (vazio, acima de
    /// [`APROVACAO_LOTE_MAX_ITENS`] ou item repetido), `404 agenda.item_nao_encontrado` /
    /// `404 script.nao_encontrado`, `409 script.hash_divergente` (qualquer item), `409
    /// script.desafio_n3_ja_utilizado`, `403 script.aprovacao_nivel3_obrigatoria`. Audita
    /// `script.aprovado` por item, com `lote: true`, depois do commit.
    #[allow(clippy::too_many_arguments)]
    pub async fn aprovar_scripts_nivel3_lote_com_prova(
        &self,
        itens: &[ItemAprovacaoLoteC6],
        aprovador: &str,
        desafio_id: &str,
        acao_hash_desafio: &str,
        chave: &ChaveAprovacao,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<Vec<ScriptAgendaRegistro>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let desafio_id = desafio_id.trim();
        let acao_hash_desafio = acao_hash_desafio.trim().to_ascii_lowercase();
        if desafio_id.is_empty()
            || desafio_id.len() > 128
            || !desafio_id.bytes().all(|b| b.is_ascii_graphic())
            || !hash_hex_valido(&acao_hash_desafio)
        {
            return Err(ErroRepositorioC6::invalido(
                "script.prova_invalida",
                "Prova de Nível 3 ou hash do script fora do formato.",
            )
            .com_regra("C6-09.3"));
        }
        if itens.is_empty() || itens.len() > APROVACAO_LOTE_MAX_ITENS {
            return Err(ErroRepositorioC6::invalido(
                "script.lote_invalido",
                format!("O lote precisa ter de 1 a {APROVACAO_LOTE_MAX_ITENS} itens."),
            )
            .com_regra("C6-09.3"));
        }
        let mut vistos = BTreeSet::new();
        let mut pares: Vec<(String, String)> = Vec::with_capacity(itens.len());
        for it in itens {
            let id = it.item_id.trim().to_owned();
            let hash = it.hash_exec_esperado.trim().to_ascii_lowercase();
            if id.is_empty() || id.len() > 64 || !hash_hex_valido(&hash) {
                return Err(ErroRepositorioC6::invalido(
                    "script.prova_invalida",
                    "Prova de Nível 3 ou hash do script fora do formato.",
                )
                .com_regra("C6-09.3"));
            }
            if !vistos.insert(id.clone()) {
                return Err(ErroRepositorioC6::invalido(
                    "script.lote_invalido",
                    "Item repetido no lote.",
                )
                .com_regra("C6-09.3"));
            }
            pares.push((id, hash));
        }

        let aprovados = tx_imediata!(&self.nucleo, |conn| {
            let ja_usado: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM agenda_scripts WHERE desafio_n3_id = ?1")
                    .bind(desafio_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            if ja_usado > 0 {
                return Err(ErroRepositorioC6::conflito(
                    "script.desafio_n3_ja_utilizado",
                    "Desafio admin_nivel3 já foi utilizado em outra aprovação de script.",
                )
                .com_regra("C6-09.3"));
            }

            let confere: Option<i64> = sqlx::query_scalar(
                "SELECT 1 \
                   FROM auth_desafios d \
                   JOIN auth_contas c ON c.pessoa = d.pessoa \
                  WHERE d.id = ?1 \
                    AND d.tipo = 'admin_nivel3' \
                    AND d.estado = 'consumido' \
                    AND d.pessoa = ?2 \
                    AND d.acao_codigo = ?3 \
                    AND lower(d.acao_hash_sha256) = ?4 \
                    AND c.papel = 'administrador' \
                    AND c.escopo_acesso = 'completo' \
                    AND c.estado = 'ativa'",
            )
            .bind(desafio_id)
            .bind(aprovador)
            .bind(ACAO_APROVACAO_LOTE_N3)
            .bind(&acao_hash_desafio)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if confere.is_none() {
                return Err(ErroRepositorioC6::proibido(
                    "script.aprovacao_nivel3_obrigatoria",
                    "Aprovação de script exige administrador completo ativo com desafio admin_nivel3 consumido para esta ação.",
                )
                .com_regra("C6-09.3"));
            }

            let mut gravados = Vec::with_capacity(pares.len());
            for (item_id, hash_esperado) in &pares {
                let item = carregar_item_tx(&mut *conn, item_id).await?;
                let script = carregar_script_tx(&mut *conn, item_id)
                    .await?
                    .ok_or_else(|| {
                        ErroRepositorioC6::nao_encontrado(
                            "script.nao_encontrado",
                            "Especificação de script não encontrada para este item.",
                        )
                    })?;
                let entrada = montar_entrada_script(&item, &script);
                entrada.validar()?;
                let hash_atual = hash_exec_sha256_c6(&entrada);
                if !bool::from(subtle::ConstantTimeEq::ct_eq(
                    hash_esperado.as_bytes(),
                    hash_atual.as_bytes(),
                )) {
                    return Err(ErroRepositorioC6::conflito(
                        "script.hash_divergente",
                        format!(
                            "O script do item '{item_id}' mudou depois da confirmação; confira e confirme de novo."
                        ),
                    )
                    .com_regra("C6-09.3"));
                }
                let selo = selo_hmac_c6(chave, &hash_atual)?;
                let row = gravar_selo_script_tx(
                    &mut *conn,
                    &item,
                    &hash_atual,
                    &selo,
                    aprovador,
                    desafio_id,
                    &acao_hash_desafio,
                    agora_s,
                    false,
                )
                .await?;
                gravados.push(ScriptAgendaRegistro::try_from(row)?);
            }
            queimar_desafio_aprovacao_tx(&mut *conn, desafio_id).await?;
            Ok(gravados)
        })?;

        for aprovado in &aprovados {
            let detalhe_aprov = json!({
                "hash_exec_sha256": aprovado.hash_exec_sha256,
                "modo_exec": aprovado.modo_exec.as_str(),
                "desafio_id": desafio_id,
                "acao_hash": acao_hash_desafio,
                "lote": true,
                "lote_itens": aprovados.len(),
            });
            let _ = self
                .registrar_auditoria(
                    &EntradaAuditoriaC6 {
                        email: aprovador,
                        via: "nivel3",
                        acao: "script.aprovado",
                        alvo: &aprovado.item_id,
                        detalhe_json: &detalhe_aprov,
                        em_s: agora_s,
                    },
                    redator,
                )
                .await;
        }

        Ok(aprovados)
    }

    /// Rotaciona o token de gatilho externo de uma rotina (`POST /agenda/rotinas/{id}/token`,
    /// `C6:176`, W-50; Z12a item 2). `item_id` é o `agenda_itens.id` de tipo rotina, ligado a
    /// `rotinas_so` por `rotina_so_id`.
    ///
    /// **Autorização com quem chama:** administrador + pessoa + Nível 3 conferidos e queimados
    /// antes (`i2_comum::exigir_nivel3`); `desafio_id` e `acao_hash_desafio` só vão para a
    /// auditoria. Gera 32 bytes CSPRNG (base64url sem padding, 43 caracteres, aceito por
    /// `rotinas_so::token_webhook_valido`), grava só `webhook_hash = hash_token_webhook(token)`
    /// e a dica (4 últimos caracteres) em `rotinas_so`, invalidando o token anterior na mesma
    /// escrita, e devolve o token claro **uma única vez** (a rota responde com `no-store`; nada
    /// do token vai para auditoria ou log). `rotinas_so.atualizado_em` é em milissegundos
    /// (`agora_s * 1000`), como o legado grava.
    ///
    /// Recusas: `400 agenda.item_id_invalido`, `400 rotina.prova_invalida`,
    /// `404 rotina.nao_encontrada` (item não existe ou não tem `rotina_so_id`).
    pub async fn rotacionar_token_rotina(
        &self,
        item_id: &str,
        ator: &str,
        desafio_id: &str,
        acao_hash_desafio: &str,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<TokenRotinaRotacionado, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let item_id = item_id.trim();
        if item_id.len() < 8 || item_id.len() > 64 {
            return Err(ErroRepositorioC6::invalido(
                "agenda.item_id_invalido",
                "Identificador de item inválido.",
            ));
        }
        let desafio_id = desafio_id.trim();
        let acao_hash_desafio = acao_hash_desafio.trim().to_ascii_lowercase();
        if desafio_id.is_empty()
            || desafio_id.len() > 128
            || !desafio_id.bytes().all(|b| b.is_ascii_graphic())
            || !hash_hex_valido(&acao_hash_desafio)
        {
            return Err(ErroRepositorioC6::invalido(
                "rotina.prova_invalida",
                "Prova de Nível 3 fora do formato.",
            )
            .com_regra("C6:176"));
        }
        let agora_ms = agora_s.checked_mul(1000).ok_or_else(|| {
            ErroRepositorioC6::invalido("agora_s.invalido", "agora_s fora da faixa.")
        })?;

        let mut bruto = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bruto).map_err(|_| {
            ErroRepositorioC6::erro_interno(
                "agenda.entropia_indisponivel",
                "Falha ao obter entropia CSPRNG para o token.",
            )
        })?;
        let token = zeroize::Zeroizing::new(base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            bruto.as_slice(),
        ));
        let hash = crate::rotinas_so::hash_token_webhook(&token);
        let dica: String = token
            .get(token.len().saturating_sub(4)..)
            .unwrap_or_default()
            .to_owned();

        let rotina_so_id: i64 = tx_imediata!(&self.nucleo, |conn| {
            let rotina: Option<Option<i64>> =
                sqlx::query_scalar("SELECT rotina_so_id FROM agenda_itens WHERE id = ?1")
                    .bind(item_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            let Some(Some(rotina_so_id)) = rotina else {
                return Err(ErroRepositorioC6::nao_encontrado(
                    "rotina.nao_encontrada",
                    "Rotina não encontrada para este item.",
                ));
            };
            let afetadas = sqlx::query(
                "UPDATE rotinas_so \
                    SET webhook_hash = ?1, webhook_dica = ?2, atualizado_em = ?3 \
                  WHERE id = ?4",
            )
            .bind(&hash)
            .bind(&dica)
            .bind(agora_ms)
            .bind(rotina_so_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();
            if afetadas != 1 {
                return Err(ErroRepositorioC6::nao_encontrado(
                    "rotina.nao_encontrada",
                    "Rotina não encontrada para este item.",
                ));
            }
            Ok(rotina_so_id)
        })?;

        let detalhe = json!({
            "item_id": item_id,
            "rotina_so_id": rotina_so_id,
            "dica": dica,
            "desafio_id": desafio_id,
            "acao_hash": acao_hash_desafio,
        });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: ator,
                    via: "nivel3",
                    acao: "rotina.token_rotacionado",
                    alvo: item_id,
                    detalhe_json: &detalhe,
                    em_s: agora_s,
                },
                redator,
            )
            .await;

        Ok(TokenRotinaRotacionado {
            item_id: item_id.to_owned(),
            rotina_so_id,
            token,
            dica,
        })
    }

    /// Revoga a aprovação Nível 3 de um script (`estado_aprovacao = 'revogado'`), invalidando
    /// imediatamente o selo HMAC e desbloqueando eventual movimentação `(pessoa, area_id, no_id)`.
    pub async fn revogar_script(
        &self,
        item_id: &str,
        ator: &str,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<(), ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let desafio_antigo: Option<Option<String>> =
                sqlx::query_scalar("SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1")
                    .bind(item_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

            let afetadas = sqlx::query(
                "UPDATE agenda_scripts \
                    SET estado_aprovacao = 'revogado', \
                        aprov_selo_hmac = NULL, \
                        desafio_n3_id = NULL, \
                        desafio_n3_hash = NULL, \
                        atualizado_em = ?1 \
                  WHERE item_id = ?2",
            )
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();
            if afetadas == 0 {
                return Err(ErroRepositorioC6::nao_encontrado(
                    "script.nao_encontrado",
                    "Script não encontrado para revogação.",
                ));
            }
            if let Some(Some(ref d_id)) = desafio_antigo {
                sqlx::query(
                    "UPDATE auth_desafios SET estado = 'queimado' \
                      WHERE id = ?1 AND estado = 'consumido'",
                )
                .bind(d_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }
            // Retira o script revogado da fila de elegíveis para evitar loop de ticks/bloqueios `126`.
            sqlx::query(
                "UPDATE agenda_itens \
                    SET ligada = 0, suspensa_por = 'manual', atualizado_em = ?1 \
                  WHERE id = ?2 AND suspensa_por = ''",
            )
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(())
        })?;

        let detalhe_rev = json!({ "item_id": item_id });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: ator,
                    via: "nivel3",
                    acao: "script.revogado",
                    alvo: item_id,
                    detalhe_json: &detalhe_rev,
                    em_s: agora_s,
                },
                redator,
            )
            .await;
        Ok(())
    }

    /// Remove um item da agenda (`DELETE /agenda/rotinas/{id}`, `C6:173`), mantendo as conversas
    /// (que não moram aqui). **Autorização fica com quem chama:** `C6-04` (dono ou administrador)
    /// e o `etag_base` (concorrência otimista, `409`) são conferidos antes, no handler; esta
    /// função não os repete. **Execução em voo:** se o item tinha execução `rodando`, a linha dela
    /// e o lease ativo somem na cascata; o executor segue com um fencing que não existe mais e o
    /// `concluir_execucao_a6` dele é recusado, então o resultado dessa execução é descartado (a
    /// auditoria conta quantas estavam rodando em `execucoes_rodando`).
    /// Numa transação imediata: queima o desafio Nível 3 consumido de um script aprovado (como
    /// `revogar_script`) e apaga o item; o esquema oficial leva junto, por `ON DELETE CASCADE`,
    /// lease, execuções, script, logs e esperas de limite e de nó (os gatilhos que barram apagar
    /// Remove um item de `agenda_itens` (e cascata de `agenda_leases` e `agenda_execucoes_hist`)
    /// dentro de uma única transação `BEGIN IMMEDIATE`, conferindo opcionalmente `etag_base`
    /// em CAS condicional (`409 agenda.etag_divergente` se mudou; BF-16). Devolve `false` se o
    /// item não existe. Audita `agenda.item_removido` depois do `COMMIT`.
    pub async fn remover_item(
        &self,
        id: &str,
        etag_base: Option<&str>,
        ator: &str,
        agora_s: i64,
    ) -> Result<bool, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let id = id.trim();
        if id.len() < 8 || id.len() > 64 {
            return Err(ErroRepositorioC6::invalido(
                "agenda.item_id_invalido",
                "Identificador de item inválido.",
            ));
        }
        let etag_esperada = etag_base.map(|s| s.trim()).filter(|s| !s.is_empty());
        if let Some(raw) = etag_base
            && raw.trim().is_empty()
        {
            return Err(ErroRepositorioC6::invalido(
                "agenda.etag_invalida",
                "etag_base não pode ser vazia.",
            ));
        }
        let removido: Option<(String, i64)> = tx_imediata!(&self.nucleo, |conn| {
            let linha: Option<(String, String)> =
                sqlx::query_as("SELECT tipo, etag FROM agenda_itens WHERE id = ?1")
                    .bind(id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            let Some((tipo, etag_atual)) = linha else {
                return Ok(None);
            };
            if let Some(esperada) = etag_esperada
                && etag_atual != esperada
            {
                return Err(ErroRepositorioC6::conflito(
                    "agenda.etag_divergente",
                    "Item da agenda foi alterado concorrentemente; leia novamente.",
                ));
            }
            let execucoes_rodando: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM agenda_execucoes_hist \
                  WHERE item_id = ?1 AND estado = 'rodando'",
            )
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            sqlx::query(
                "UPDATE auth_desafios SET estado = 'queimado' \
                  WHERE estado = 'consumido' \
                    AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1)",
            )
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let apagados = if let Some(esperada) = etag_esperada {
                sqlx::query("DELETE FROM agenda_itens WHERE id = ?1 AND etag = ?2")
                    .bind(id)
                    .bind(esperada)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected()
            } else {
                sqlx::query("DELETE FROM agenda_itens WHERE id = ?1")
                    .bind(id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected()
            };
            if apagados != 1 {
                if etag_esperada.is_some() {
                    return Err(ErroRepositorioC6::conflito(
                        "agenda.etag_divergente",
                        "Item da agenda foi alterado concorrentemente; leia novamente.",
                    ));
                }
                return Ok(None);
            }
            Ok(Some((tipo, execucoes_rodando)))
        })?;
        let Some((tipo, execucoes_rodando)) = removido else {
            return Ok(false);
        };

        let detalhe = json!({
            "item_id": id,
            "tipo": tipo,
            "execucoes_rodando": execucoes_rodando,
        });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: ator,
                    via: "agenda",
                    acao: "agenda.item_removido",
                    alvo: id,
                    detalhe_json: &detalhe,
                    em_s: agora_s,
                },
                &RedatorSegredos::novo(),
            )
            .await;
        Ok(true)
    }

    /// Pausa (`ligar = false`) ou liga um item com concorrência otimista (`etag_base`, `409`
    /// `agenda.etag_divergente` se mudou), na mesma regra do R2 (`rotinas_so.alternar`):
    ///
    /// - pausar: `ligada = 0`; `suspensa_por` vira `manual` só se não havia outro motivo. A
    ///   rotina legada espelhada (`rotinas_so`) desliga na mesma transação.
    /// - ligar: só religa item parado à mão ou pelo freio (`suspensa_por` vazio ou `manual`;
    ///   outro motivo é `409 agenda.item_suspenso`): limpa `suspensa_por`, zera
    ///   `falhas_seguidas`, recalcula `proxima_em` e grava o marco [`CODIGO_SAIDA_RELIGADA`]
    ///   (o teto de 24 h recomeça dali). A rotina legada espelhada liga junto.
    ///
    /// Item já no estado pedido não muda nada (`muda = false`) nem grava marco. A auditoria vai
    /// para `registro` com o `via` dado (`agenda` pela tela, `operador_local` pelo operador).
    #[allow(clippy::too_many_arguments)]
    pub async fn pausar_ou_ligar_item(
        &self,
        item_id: &str,
        etag_base: &str,
        ligar: bool,
        ator: &str,
        via: &str,
        resumo_religada: &str,
        agora_s: i64,
    ) -> Result<(ItemAgendaRegistro, bool), ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let (item, muda) = tx_imediata!(&self.nucleo, |conn| {
            let atual_row: ItemAgendaRow = sqlx::query_as(
                "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                        rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                        ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                        tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                        autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                        falhas_seguidas, etag, criado_em, atualizado_em \
                   FROM agenda_itens WHERE id = ?1",
            )
            .bind(item_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "agenda.item_nao_encontrado",
                    "Item de agenda não encontrado.",
                )
            })?;
            if atual_row.etag != etag_base {
                return Err(ErroRepositorioC6::conflito(
                    "agenda.etag_divergente",
                    "O item de agenda foi alterado concorrentemente; releia antes de mudar.",
                )
                .com_regra("C6-13"));
            }
            let atual = ItemAgendaRegistro::try_from(atual_row)?;
            let ativo = atual.ligada && atual.suspensa_por == MotivoSuspensaoItem::Nenhum;
            if (ligar && ativo) || (!ligar && !atual.ligada) {
                return Ok((atual, false));
            }
            if ligar
                && !matches!(
                    atual.suspensa_por,
                    MotivoSuspensaoItem::Nenhum
                        | MotivoSuspensaoItem::Manual
                        | MotivoSuspensaoItem::Freio
                )
            {
                return Err(ErroRepositorioC6::conflito(
                    "agenda.item_suspenso",
                    format!(
                        "O item está suspenso por '{}'; resolva o motivo antes de ligar.",
                        atual.suspensa_por.as_str_sql()
                    ),
                ));
            }
            let era_freio = atual.suspensa_por == MotivoSuspensaoItem::Freio;
            let (nova_suspensa, novas_falhas, nova_proxima) = if ligar {
                let prox = if era_freio || atual.proxima_em.is_none_or(|p| p < agora_s) {
                    recalcular_proxima_em_restauracao(
                        &atual.cron_expr,
                        &atual.fuso,
                        atual.politica_misfire,
                        agora_s,
                        if era_freio { None } else { atual.proxima_em },
                    )
                } else {
                    atual.proxima_em
                };
                (MotivoSuspensaoItem::Nenhum, 0, prox)
            } else if matches!(
                atual.suspensa_por,
                MotivoSuspensaoItem::Nenhum | MotivoSuspensaoItem::Freio
            ) {
                (
                    MotivoSuspensaoItem::Manual,
                    atual.falhas_seguidas,
                    atual.proxima_em,
                )
            } else {
                (atual.suspensa_por, atual.falhas_seguidas, atual.proxima_em)
            };
            let novo_etag = calcular_etag_item(
                &atual.id,
                &atual.pessoa,
                atual.area_id.as_deref(),
                atual.no_id.as_deref(),
                &atual.nome,
                &atual.descricao,
                &atual.cron_expr,
                &atual.fuso,
                ligar,
                nova_suspensa.as_str_sql(),
                atual.teto_min,
                atual.politica_misfire,
                atual.concorrencia,
                atual.politica_aviso,
                nova_proxima,
                atual.dono_motor,
                agora_s,
            );
            let atualizado: ItemAgendaRow = sqlx::query_as(
                "UPDATE agenda_itens \
                    SET ligada = ?1, suspensa_por = ?2, falhas_seguidas = ?3, proxima_em = ?4, \
                        etag = ?5, atualizado_em = ?6 \
                  WHERE id = ?7 AND etag = ?8 \
                 RETURNING id, tipo, pessoa, area_id, slug, nome, descricao, \
                    rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                    ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                    tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                    autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                    falhas_seguidas, etag, criado_em, atualizado_em",
            )
            .bind(i64::from(ligar))
            .bind(nova_suspensa.as_str_sql())
            .bind(i64::from(novas_falhas))
            .bind(nova_proxima)
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(&atual.id)
            .bind(etag_base)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::conflito(
                    "agenda.etag_divergente",
                    "Conflito de concorrência otimista ao mudar item de agenda.",
                )
            })?;
            if ligar {
                gravar_marco_religada_tx(&mut *conn, &atual.id, resumo_religada, agora_s * 1000)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            }
            if era_freio {
                fechar_avisos_freio_tx(&mut *conn, &atual.pessoa, &atual.id, agora_s).await?;
            }
            // R2: a rotina legada espelhada (o que a tela antiga mostra) segue o item.
            if let Some(rso) = atual.rotina_so_id {
                if ligar {
                    sqlx::query(
                        "UPDATE rotinas_so \
                            SET ligada = 1, proxima_em = ?1, alarme_ativo = 0, \
                                gatilho_pendente = '', atualizado_em = ?2 \
                          WHERE id = ?3",
                    )
                    .bind(nova_proxima.map(|p| p.saturating_mul(1000)))
                    .bind(agora_s.saturating_mul(1000))
                    .bind(rso)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                } else {
                    desligar_rotina_so_tx(conn, rso, agora_s).await?;
                }
            }
            Ok((ItemAgendaRegistro::try_from(atualizado)?, true))
        })?;
        if muda {
            let detalhe = json!({
                "item_id": item.id,
                "tipo": item.tipo.as_str(),
                "rotina_so_id": item.rotina_so_id,
                "dono_motor": item.dono_motor.as_str(),
            });
            let _ = self
                .registrar_auditoria(
                    &EntradaAuditoriaC6 {
                        email: ator,
                        via,
                        acao: if ligar {
                            "agenda.item_religado"
                        } else {
                            "agenda.item_pausado"
                        },
                        alvo: &item.id,
                        detalhe_json: &detalhe,
                        em_s: agora_s,
                    },
                    &RedatorSegredos::novo(),
                )
                .await;
        }
        Ok((item, muda))
    }

    /// Itens importados (`agenda_migracao_estado`) de um lote de virada (`lote`) ou um item só
    /// (`item_id`), com o script de cada um, em ordem de `item_id`. No máximo 2.000.
    pub async fn listar_itens_importados(
        &self,
        lote: Option<i64>,
        item_id: Option<&str>,
    ) -> Result<Vec<ItemImportadoC6>, ErroRepositorioC6> {
        if let Some(l) = lote
            && !(0..=3).contains(&l)
        {
            return Err(ErroRepositorioC6::invalido(
                "agenda.lote_invalido",
                "O lote de virada vai de 0 a 3.",
            ));
        }
        sqlx::query_as::<_, ItemImportadoC6>(
            "SELECT ai.id AS item_id, ai.tipo, ai.pessoa, ai.slug, ai.dono_motor, \
                    MAX(me.lote_virada) AS lote_virada, MAX(me.importado_em) AS importado_em, \
                    sc.estado_aprovacao, sc.hash_exec_sha256, \
                    sc.atualizado_em AS script_atualizado_em \
               FROM agenda_migracao_estado me \
               JOIN agenda_itens ai ON ai.id = me.item_id \
               LEFT JOIN agenda_scripts sc ON sc.item_id = ai.id \
              WHERE (?1 IS NULL OR me.lote_virada = ?1) AND (?2 IS NULL OR ai.id = ?2) \
              GROUP BY ai.id \
              ORDER BY ai.id \
              LIMIT 2000",
        )
        .bind(lote)
        .bind(item_id)
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)
    }

    /// Obtém o registro atual de `agenda_scripts`.
    pub async fn obter_script(
        &self,
        item_id: &str,
    ) -> Result<Option<ScriptAgendaRegistro>, ErroRepositorioC6> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        carregar_script_tx(&mut conn, item_id).await
    }

    /// Verificação obrigatória pré-execução de script/`gate_cmd` (`C6-09.3`):
    /// lê o estado vivo de `(agenda_itens, agenda_scripts)` e verifica `aprov_selo_hmac` em tempo
    /// constante via [`verificar_selo_c6`].
    pub async fn verificar_script_para_execucao(
        &self,
        item_id: &str,
        chave: &ChaveAprovacao,
    ) -> Result<ScriptVerificadoC6, ErroSeloScriptC6> {
        let item = self.obter_item(item_id).await.ok().flatten();
        let script = self.obter_script(item_id).await.ok().flatten();
        let (Some(item), Some(script)) = (item, script) else {
            return Err(ErroSeloScriptC6 {
                motivo: crate::c6::execucao::MotivoBloqueioSeloC6::EstadoNaoAprovado,
                codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                estado: EstadoExecucaoC6::SemAprovacao,
                mensagem: "Item ou especificação de script inexistente no banco.".to_owned(),
            });
        };
        if item.tipo == FonteAgenda::AppTimer && script.modo_exec != ModoExecScript::Argv {
            return Err(ErroSeloScriptC6 {
                motivo: crate::c6::execucao::MotivoBloqueioSeloC6::EstadoNaoAprovado,
                codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                estado: EstadoExecucaoC6::SemAprovacao,
                mensagem: "app_timer exige modo_exec='argv'; execução em modo shell recusada (fail-closed 126)."
                    .to_owned(),
            });
        }
        let entrada = montar_entrada_script(&item, &script);
        let hash_atual = verificar_selo_c6(
            chave,
            &entrada,
            script.aprov_selo_hmac.as_deref(),
            script.desafio_n3_hash.as_deref(),
            script.estado_aprovacao,
        )?;
        Ok(ScriptVerificadoC6 {
            entrada,
            hash_exec_sha256: hash_atual,
            codigo_vazia: script.codigo_vazia,
            aprovado_por: script.aprovado_por.unwrap_or_default(),
        })
    }
}

async fn carregar_conta_basica_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<ContaAuthBasicaRow, ErroRepositorioC6> {
    sqlx::query_as(
        "SELECT pessoa, papel, escopo_acesso, estado, usuario_so \
           FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?
    .ok_or_else(|| {
        ErroRepositorioC6::nao_encontrado(
            "conta.nao_encontrada",
            "Conta titular não encontrada em auth_contas.",
        )
    })
}

struct AreaAcessoRow {
    arquivada: i64,
    politica_acesso: String,
}
impl_from_row_sqlite!(AreaAcessoRow {
    arquivada,
    politica_acesso,
});

/// Guarda unificada de escrita em itens de agenda (`C6-05`):
/// exige conta ativa em escopo `completo` e, quando `area_id` está presente, área existente e
/// não arquivada com permissão de escrita (`administrador` global ou membro `administrador`/`operador`
/// em área cuja `politica_acesso != 'somente_admins'`).
async fn validar_titular_e_area_escrita_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    area_id: Option<&str>,
) -> Result<ContaAuthBasicaRow, ErroRepositorioC6> {
    let conta = carregar_conta_basica_tx(&mut *conn, pessoa).await?;
    if conta.escopo_acesso == "so_apps" {
        return Err(ErroRepositorioC6::somente_apps());
    }
    if conta.estado != "ativa" {
        return Err(ErroRepositorioC6::proibido(
            "conta.inativa",
            "Conta inativa não pode criar ou alterar itens de agenda.",
        )
        .com_regra("C6-05.4"));
    }

    if let Some(aid) = area_id {
        let area_opt: Option<AreaAcessoRow> =
            sqlx::query_as("SELECT arquivada, politica_acesso FROM areas WHERE id = ?1")
                .bind(aid)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
        let Some(area) = area_opt else {
            return Err(ErroRepositorioC6::proibido(
                "area.arquivada_ou_inexistente",
                "Área inexistente bloqueia operação na agenda.",
            )
            .com_regra("C6-05.3"));
        };
        if area.arquivada != 0 {
            return Err(ErroRepositorioC6::proibido(
                "area.arquivada_ou_inexistente",
                "Área arquivada bloqueia operação na agenda.",
            )
            .com_regra("C6-05.3"));
        }
        if conta.papel != "administrador" {
            if area.politica_acesso == "somente_admins" {
                return Err(ErroRepositorioC6::proibido(
                    "area.somente_admins",
                    "Área restrita a administradores bloqueia operação por usuário comum.",
                )
                .com_regra("C6-05.3"));
            }
            let papel_area: Option<String> = sqlx::query_scalar(
                "SELECT papel_area FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2",
            )
            .bind(aid)
            .bind(pessoa)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if !matches!(papel_area.as_deref(), Some("administrador" | "operador")) {
                return Err(ErroRepositorioC6::proibido(
                    "area.sem_permissao_operar",
                    "Titular não possui papel ativo de operador/administrador na área.",
                )
                .com_regra("C6-05.4"));
            }
        }
    }

    Ok(conta)
}

async fn carregar_item_tx(
    conn: &mut SqliteConnection,
    item_id: &str,
) -> Result<ItemAgendaRegistro, ErroRepositorioC6> {
    let row: ItemAgendaRow = sqlx::query_as(
        "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                falhas_seguidas, etag, criado_em, atualizado_em \
           FROM agenda_itens WHERE id = ?1",
    )
    .bind(item_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?
    .ok_or_else(|| {
        ErroRepositorioC6::nao_encontrado(
            "agenda.item_nao_encontrado",
            "Item de agenda não encontrado.",
        )
    })?;
    ItemAgendaRegistro::try_from(row)
}

/// R2: desliga a rotina legada (`rotinas_so`, em ms) espelhada por um item A6 que o freio
/// desligou, para a tela mostrar o mesmo estado que o motor.
/// Marco de religada (`CODIGO_SAIDA_RELIGADA`) no histórico do item: o teto de execuções do
/// agente em 24 h recomeça dali. Usado pelo R2 (`rotinas_so`) e por
/// [`RepositorioC6::pausar_ou_ligar_item`]; o `resumo` diz quem religou.
pub(crate) async fn gravar_marco_religada_tx(
    conn: &mut SqliteConnection,
    item_id: &str,
    resumo: &str,
    agora_ms: i64,
) -> Result<(), sqlx::Error> {
    // O marco é único mesmo com dois religamentos no mesmo milissegundo.
    let seq: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(rowid), 0) + 1 FROM agenda_execucoes_hist")
            .fetch_one(&mut *conn)
            .await?;
    let agora_s = agora_ms.div_euclid(1000);
    sqlx::query(
        "INSERT INTO agenda_execucoes_hist \
           (id, item_id, chave_disparo, fencing_token, origem_disparo, estado, codigo_saida, \
            resumo_redigido, inicio_em, fim_em, duracao_ms) \
         VALUES (?1, ?2, ?3, 1, 'manual', 'cancelada', ?4, ?5, ?6, ?6, 0) \
         ON CONFLICT DO NOTHING",
    )
    .bind(format!("religada-{agora_ms}-{seq}-{item_id}"))
    .bind(item_id)
    .bind(format!("religar:{agora_ms}:{seq}"))
    .bind(CODIGO_SAIDA_RELIGADA)
    .bind(resumo)
    .bind(agora_s)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn desligar_rotina_so_tx(
    conn: &mut SqliteConnection,
    rotina_so_id: i64,
    agora_s: i64,
) -> Result<(), ErroRepositorioC6> {
    sqlx::query(
        "UPDATE rotinas_so SET ligada = 0, proxima_em = NULL, atualizado_em = ?1 \
          WHERE id = ?2 AND ligada = 1",
    )
    .bind(agora_s.saturating_mul(1000))
    .bind(rotina_so_id)
    .execute(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(())
}

/// Parte comum da aprovação Nível 3 de script dentro da transação (`C6-09.3`): grava selo e
/// prova, queima o desafio `admin_nivel3` (uso único) e, quando aplicável, restaura o item em
/// `agenda_itens` preservando pausas manuais.
#[allow(clippy::too_many_arguments)]
async fn gravar_aprovacao_script_tx(
    conn: &mut SqliteConnection,
    item: &ItemAgendaRegistro,
    hash_atual: &str,
    selo: &str,
    aprovador: &str,
    desafio_id: &str,
    desafio_hash: &str,
    agora_s: i64,
    preservar_pausa: bool,
) -> Result<ScriptAgendaRow, ErroRepositorioC6> {
    let row = gravar_selo_script_tx(
        &mut *conn,
        item,
        hash_atual,
        selo,
        aprovador,
        desafio_id,
        desafio_hash,
        agora_s,
        preservar_pausa,
    )
    .await?;
    queimar_desafio_aprovacao_tx(&mut *conn, desafio_id).await?;
    Ok(row)
}

/// Queima o desafio `admin_nivel3` já `consumido` de uma aprovação de script (uso único).
async fn queimar_desafio_aprovacao_tx(
    conn: &mut SqliteConnection,
    desafio_id: &str,
) -> Result<(), ErroRepositorioC6> {
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' \
          WHERE id = ?1 AND estado = 'consumido'",
    )
    .bind(desafio_id)
    .execute(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(())
}

/// Decide se a aprovação Nível 3 de um script deve restaurar `agenda_itens` para `ligada = 1,
/// suspensa_por = ''` ou preservar a pausa existente.
///
/// - `preservar_pausa = true` (`operador_local scripts env` / `scripts chaves`): nunca altera
///   `agenda_itens.ligada`, `suspensa_por`, `falhas_seguidas` ou `proxima_em`.
/// - Item vinculado a `rotinas_so`: só restaura se `rotinas_so.ligada != 0`; quando a rotina está
///   pausada (`rotinas_so.ligada = 0`), preserva `agenda_itens.ligada = 0, suspensa_por = 'manual'`.
/// - Item autônomo (`rotina_so_id IS NULL`): preserva pausa manual (`pausar_ou_ligar_item`,
///   `suspender_app_timers`, `app publicar --tarefas desligadas`, teto 24 h) e restaura apenas
///   `freio` ou suspensão automática de bloqueio sem aprovação (`sem_aprovacao` / exit 126).
async fn deve_religar_apos_aprovacao_tx(
    conn: &mut SqliteConnection,
    item: &ItemAgendaRegistro,
    preservar_pausa: bool,
) -> Result<bool, ErroRepositorioC6> {
    if preservar_pausa {
        return Ok(false);
    }
    match item.suspensa_por {
        MotivoSuspensaoItem::Freio => {
            if let Some(rotina_so_id) = item.rotina_so_id {
                let rot_ligada: Option<i64> =
                    sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
                        .bind(rotina_so_id)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                if rot_ligada == Some(0) {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        MotivoSuspensaoItem::Manual => {
            if let Some(rotina_so_id) = item.rotina_so_id {
                let rot_ligada: Option<i64> =
                    sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
                        .bind(rotina_so_id)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                return Ok(rot_ligada.is_some_and(|v| v != 0));
            }
            if item.ligada {
                return Ok(false);
            }
            let etag_pausa_manual = calcular_etag_item(
                &item.id,
                &item.pessoa,
                item.area_id.as_deref(),
                item.no_id.as_deref(),
                &item.nome,
                &item.descricao,
                &item.cron_expr,
                &item.fuso,
                false,
                MotivoSuspensaoItem::Manual.as_str_sql(),
                item.teto_min,
                item.politica_misfire,
                item.concorrencia,
                item.politica_aviso,
                item.proxima_em,
                item.dono_motor,
                item.atualizado_em,
            );
            if item.etag == etag_pausa_manual {
                return Ok(false);
            }
            let ultimo_hist: Option<(String, Option<i64>, Option<i64>)> = sqlx::query_as(
                "SELECT estado, codigo_saida, fim_em \
                   FROM agenda_execucoes_hist \
                  WHERE item_id = ?1 \
                  ORDER BY rowid DESC \
                  LIMIT 1",
            )
            .bind(&item.id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let foi_bloqueio_126 = ultimo_hist.is_some_and(|(estado, cod, fim_em)| {
                estado == "sem_aprovacao"
                    && cod == Some(i64::from(CODIGO_SAIDA_SEM_APROVACAO))
                    && fim_em == Some(item.atualizado_em)
            });
            Ok(foi_bloqueio_126)
        }
        _ => Ok(false),
    }
}

/// Grava selo e prova de um script e, quando permitido por [`deve_religar_apos_aprovacao_tx`],
/// restaura o item suspenso, **sem** queimar o desafio: os gatilhos
/// `trg_agenda_scripts_aprovador_admin_*` exigem o desafio ainda `consumido`, então a aprovação em
/// lote grava todos os itens e só queima no fim.
#[allow(clippy::too_many_arguments)]
async fn gravar_selo_script_tx(
    conn: &mut SqliteConnection,
    item: &ItemAgendaRegistro,
    hash_atual: &str,
    selo: &str,
    aprovador: &str,
    desafio_id: &str,
    desafio_hash: &str,
    agora_s: i64,
    preservar_pausa: bool,
) -> Result<ScriptAgendaRow, ErroRepositorioC6> {
    let row: ScriptAgendaRow = sqlx::query_as(
        "UPDATE agenda_scripts \
            SET estado_aprovacao = 'aprovado', \
                hash_exec_sha256 = ?1, \
                aprov_selo_hmac = ?2, \
                aprovado_por = ?3, \
                desafio_n3_id = ?4, \
                desafio_n3_hash = ?5, \
                aprovado_em = ?6, \
                atualizado_em = ?6 \
          WHERE item_id = ?7 \
         RETURNING item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
            env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
            estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, \
            desafio_n3_id, desafio_n3_hash, aprovado_em, atualizado_em",
    )
    .bind(hash_atual)
    .bind(selo)
    .bind(aprovador)
    .bind(desafio_id)
    .bind(desafio_hash)
    .bind(agora_s)
    .bind(&item.id)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    if deve_religar_apos_aprovacao_tx(&mut *conn, item, preservar_pausa).await? {
        let era_freio = item.suspensa_por == MotivoSuspensaoItem::Freio;
        let nova_proxima = if era_freio || item.proxima_em.is_none_or(|p| p < agora_s) {
            recalcular_proxima_em_restauracao(
                &item.cron_expr,
                &item.fuso,
                item.politica_misfire,
                agora_s,
                if era_freio { None } else { item.proxima_em },
            )
        } else {
            item.proxima_em
        };
        sqlx::query(
            "UPDATE agenda_itens \
                SET ligada = 1, suspensa_por = '', falhas_seguidas = 0, \
                    proxima_em = ?1, atualizado_em = ?2 \
              WHERE id = ?3 AND suspensa_por IN ('manual', 'freio')",
        )
        .bind(nova_proxima)
        .bind(agora_s)
        .bind(&item.id)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
        if era_freio {
            fechar_avisos_freio_tx(&mut *conn, &item.pessoa, &item.id, agora_s).await?;
        }
    }
    Ok(row)
}

async fn carregar_script_tx(
    conn: &mut SqliteConnection,
    item_id: &str,
) -> Result<Option<ScriptAgendaRegistro>, ErroRepositorioC6> {
    let row: Option<ScriptAgendaRow> = sqlx::query_as(
        "SELECT item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
                estado_aprovacao, hash_exec_sha256, aprov_selo_hmac, aprovado_por, \
                desafio_n3_id, desafio_n3_hash, aprovado_em, atualizado_em \
           FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(item_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    row.map(ScriptAgendaRegistro::try_from).transpose()
}

fn montar_entrada_script(
    item: &ItemAgendaRegistro,
    script: &ScriptAgendaRegistro,
) -> EntradaScriptC6 {
    EntradaScriptC6 {
        item_id: item.id.clone(),
        pessoa: item.pessoa.clone(),
        area_id: item.area_id.clone(),
        no_id: item.no_id.clone(),
        modo_exec: script.modo_exec,
        executavel: script.executavel.clone(),
        args: script.args.clone(),
        comando_shell: script.comando_shell.clone(),
        cwd_rel: script.cwd_rel.clone(),
        env_nao_secreto: script.env_nao_secreto.clone(),
        chaves_refs: script.chaves_refs.clone(),
    }
}

impl RepositorioC6 {
    // -------------------------------------------------------------------------
    // Grupo 3 — Cerca anti-duplicidade `A6` (`agenda_leases`, `agenda_execucoes_hist`),
    // `enfileirar_um`, backoff, disjuntor e `orq-cron` (`C6-07`, `C6-08`, `C6-12`)
    // -------------------------------------------------------------------------

    /// Adquire atomicamente em `BEGIN IMMEDIATE` a cerca anti-duplicidade `A6` (`C6-07.1`):
    /// 1. confere elegibilidade completa do item (`dono_motor = 'novo'`, `ligada = 1`, `suspensa_por = ''`,
    ///    conta ativa `completo`, área não arquivada + vínculo em `areas_membros`/admin);
    /// 2. se o item possuir linha em `agenda_scripts`, verifica `verificar_selo_c6` em tempo constante
    ///    ANTES do `spawn` — divergência grava `estado = 'sem_aprovacao'` (`codigo_saida = 126`),
    ///    emite aviso e registra auditoria crítica em `eventos.db`;
    /// 3. executa CAS condicional em `agenda_leases` (`estado = 'livre' OR lease_expira_em <= agora_s`)
    ///    incrementando `fencing_token` monotonicamente;
    /// 4. insere em `agenda_execucoes_hist` com `UNIQUE(item_id, chave_disparo)` na mesma transação
    ///    (conflito desfaz a aquisição → garantia matemática de no máximo 1 disparo por janela).
    pub async fn adquirir_disparo_a6(
        &self,
        req: &RequisicaoDisparoA6<'_>,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoDisparoA6, ErroRepositorioC6> {
        validar_timestamp(req.agora_s, "agora_s")?;
        if req.detentor_id.trim().is_empty() {
            return Err(ErroRepositorioC6::invalido(
                "agenda.detentor_invalido",
                "detentor_id não pode ser vazio.",
            ));
        }
        let ttl_s = req.lease_ttl_s.max(5);
        let agora_s = req.agora_s;
        let expira_em = agora_s.saturating_add(ttl_s);
        let juntados = i64::from(req.juntados.max(1));
        let req_item_id = req.item_id.to_owned();
        let req_detentor_id = req.detentor_id.to_owned();
        let req_chave_disparo = req.chave_disparo.clone();
        let req_origem_disparo = req.origem_disparo;
        let req_sessao_id = req.sessao_id.map(str::to_owned);
        let req_limpar_enfileirado = req.limpar_enfileirado;
        let req_chave_aprovacao = req
            .chave_aprovacao
            .map(|c| ChaveAprovacao::de_bytes(*c.as_bytes()));

        let (resultado, auditoria_sem_aprovacao) = tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(&mut *conn, &req_item_id).await?;
            validar_elegibilidade_item_tx(&mut *conn, &item).await?;

            if req_origem_disparo == OrigemDisparoC6::Webhook
                && item.suspensa_por != MotivoSuspensaoItem::Nenhum
            {
                return Err(ErroRepositorioC6::conflito(
                    "agenda.item_suspenso_ou_desligado",
                    "Item suspenso não é elegível para disparo por webhook.",
                )
                .com_regra("C6-05.4"));
            }

            // C6-06.5: disparo por webhook roda sempre com autoridade 'app' (nunca 'rotina' nem
            // 'pessoa'), mesmo quando o item migrado (rotina_agente / script) tem autoridade
            // 'rotina' para execuções por cron/manual. Satisfaz o CHECK de `agenda_execucoes_hist`.
            let autoridade_efetiva = if req_origem_disparo == OrigemDisparoC6::Webhook {
                AutoridadeAgenda::App
            } else {
                item.autoridade
            };

            // Garante que a linha de lease existe (zero `INSERT OR REPLACE`).
            sqlx::query(
                "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                 VALUES (?1, 0, 'livre', '') \
                 ON CONFLICT(item_id) DO NOTHING",
            )
            .bind(&item.id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            // Verifica previamente se o mesmo `(item_id, chave_disparo)` já foi processado (inclusive
            // bloqueio `126` prévio no mesmo slot), impedindo duplicação e loop de ticks/pushes.
            let ja_existe: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM agenda_execucoes_hist \
                  WHERE item_id = ?1 AND chave_disparo = ?2",
            )
            .bind(&item.id)
            .bind(req_chave_disparo.as_str())
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if ja_existe > 0 {
                if req_limpar_enfileirado {
                    sqlx::query(
                        "UPDATE agenda_leases \
                            SET disparo_enfileirado_chave = NULL, \
                                disparo_enfileirado_em = NULL \
                          WHERE item_id = ?1",
                    )
                    .bind(&item.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }
                return Ok((ResultadoDisparoA6::JaDisparadoNoSlot, None));
            }

            // Verificação obrigatória de selo HMAC pré-execução para `FonteAgenda::Script` e
            // `FonteAgenda::AppTimer` (fail-closed 126 mesmo se ausente em `agenda_scripts`) ou
            // qualquer item que possua `agenda_scripts` (`C6-09.3`, `C4-18.3`).
            let script_opt = carregar_script_tx(&mut *conn, &item.id).await?;
            if matches!(item.tipo, FonteAgenda::Script | FonteAgenda::AppTimer)
                || script_opt.is_some()
            {
                let validacao = match (script_opt.as_ref(), req_chave_aprovacao.as_ref()) {
                    (None, _) => Err(ErroSeloScriptC6 {
                        motivo: crate::c6::execucao::MotivoBloqueioSeloC6::SeloAusenteOuInvalido,
                        codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                        estado: EstadoExecucaoC6::SemAprovacao,
                        mensagem: format!(
                            "Item do tipo '{}' não possui especificação aprovada em agenda_scripts (bloqueio fail-closed 126).",
                            item.tipo.as_str()
                        ),
                    }),
                    (Some(script), Some(chave)) => {
                        if item.tipo == FonteAgenda::AppTimer
                            && script.modo_exec != ModoExecScript::Argv
                        {
                            Err(ErroSeloScriptC6 {
                                motivo: crate::c6::execucao::MotivoBloqueioSeloC6::EstadoNaoAprovado,
                                codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                                estado: EstadoExecucaoC6::SemAprovacao,
                                mensagem: "app_timer exige modo_exec='argv'; execução em modo shell recusada (fail-closed 126)."
                                    .to_owned(),
                            })
                        } else {
                            let entrada = montar_entrada_script(&item, script);
                            verificar_selo_c6(
                                chave,
                                &entrada,
                                script.aprov_selo_hmac.as_deref(),
                                script.desafio_n3_hash.as_deref(),
                                script.estado_aprovacao,
                            )
                        }
                    }
                    (Some(_), None) => Err(ErroSeloScriptC6 {
                        motivo: crate::c6::execucao::MotivoBloqueioSeloC6::SeloAusenteOuInvalido,
                        codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                        estado: EstadoExecucaoC6::SemAprovacao,
                        mensagem: "Chave de aprovação HMAC não informada para verificação obrigatória pré-execução.".to_owned(),
                    }),
                };
                if let Err(erro_selo) = validacao {
                    let exec_id = gerar_id_c6("agexec")?;
                    let fencing_atual: i64 = sqlx::query_scalar(
                        "SELECT MAX(fencing_token, 1) FROM agenda_leases WHERE item_id = ?1",
                    )
                    .bind(&item.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    let resumo_red = redator.redigir(&erro_selo.mensagem).texto;
                    let (resumo_trunc, _) =
                        truncar_utf8_bytes(&resumo_red, MAX_RESUMO_EXECUCAO_BYTES);

                    // Grava `sem_aprovacao` (exit 126) de forma idempotente pelo slot (`UNIQUE(item_id, chave_disparo)`)
                    // sem adquirir lease nem lançar processo, e suspende o item (`ligada = 0, suspensa_por = 'manual'`)
                    // para jamais entrar em loop infinito de ticks/pushes (`C6-09.3`).
                    sqlx::query(
                        "INSERT INTO agenda_execucoes_hist ( \
                            id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                            estado, codigo_saida, juntados, sessao_id, no_id, resumo_redigido, \
                            aviso_emitido, inicio_em, fim_em, duracao_ms \
                         ) VALUES ( \
                            ?1, ?2, ?3, ?4, ?5, ?6, \
                            'sem_aprovacao', ?7, ?8, ?9, ?10, ?11, \
                            1, ?12, ?12, 0 \
                         )",
                    )
                    .bind(&exec_id)
                    .bind(&item.id)
                    .bind(req_chave_disparo.as_str())
                    .bind(fencing_atual)
                    .bind(req_origem_disparo.as_str())
                    .bind(autoridade_efetiva.as_str())
                    .bind(i64::from(CODIGO_SAIDA_SEM_APROVACAO))
                    .bind(juntados)
                    .bind(req_sessao_id.as_deref())
                    .bind(&item.no_id)
                    .bind(resumo_trunc)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    sqlx::query(
                        "UPDATE agenda_itens \
                            SET ligada = 0, suspensa_por = 'manual', atualizado_em = ?1 \
                          WHERE id = ?2",
                    )
                    .bind(agora_s)
                    .bind(&item.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    if req_limpar_enfileirado {
                        sqlx::query(
                            "UPDATE agenda_leases \
                                SET disparo_enfileirado_chave = NULL, \
                                    disparo_enfileirado_em = NULL \
                              WHERE item_id = ?1",
                        )
                        .bind(&item.id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    }

                    let _ = enfileirar_outbox_tx(
                        &mut *conn,
                        &NovoEventoOutbox {
                            sessao_id: req_sessao_id.as_deref().unwrap_or(""),
                            no_id: item.no_id.as_deref().unwrap_or(""),
                            area_id: item.area_id.as_deref().unwrap_or(""),
                            pessoa: &item.pessoa,
                            nome: "agenda.execucao",
                            payload: &json!({
                                "item_id": item.id,
                                "execucao_id": exec_id,
                                "tipo": item.tipo.as_str(),
                                "estado": "sem_aprovacao",
                                "codigo_saida": CODIGO_SAIDA_SEM_APROVACAO,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;

                    // Emite aviso crítico `126` atomicamente na mesma transação para TODOS os
                    // administradores ativos (`C6-09.3`), não apenas `item.pessoa`.
                    struct AdminPessoaRow {
                        pessoa: String,
                    }
                    impl_from_row_sqlite!(AdminPessoaRow { pessoa });
                    let admins: Vec<AdminPessoaRow> = sqlx::query_as(
                        "SELECT pessoa FROM auth_contas \
                          WHERE papel = 'administrador' AND estado = 'ativa' \
                          ORDER BY pessoa ASC",
                    )
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    for adm in admins {
                        let _ = emitir_aviso_tx(
                            &mut *conn,
                            &NovoAvisoC6 {
                                destinatario: adm.pessoa,
                                area_id: item.area_id.clone(),
                                origem_tipo: "seguranca".to_owned(),
                                origem_id: item.id.clone(),
                                categoria_push: "aviso".to_owned(),
                                gravidade: GravidadeAviso::Critico,
                                chave_dedupe: format!("script.sem_aprovacao:{}", item.id),
                                titulo: "Execução de script bloqueada sem aprovação válida (126)"
                                    .to_owned(),
                                detalhe: erro_selo.mensagem.clone(),
                                rota_destino: Some(format!("/agenda/scripts/{}", item.id)),
                                silencioso: false,
                                origem_taxa: None,
                                agora_s,
                            },
                            redator,
                        )
                        .await;
                    }

                    return Ok((
                        ResultadoDisparoA6::BloqueadoSemAprovacao {
                            execucao_id: exec_id,
                            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
                            motivo: erro_selo.mensagem.clone(),
                        },
                        Some((item.pessoa, item.id, erro_selo.mensagem)),
                    ));
                }
            }

            // Tenta CAS atômico em `agenda_leases`.
            let exec_id = gerar_id_c6("agexec")?;
            let limpar_flag = i64::from(req_limpar_enfileirado);
            let novo_fencing: Option<i64> = sqlx::query_scalar(
                "UPDATE agenda_leases \
                    SET fencing_token = fencing_token + 1, \
                        estado = 'ativo', \
                        detentor_id = ?1, \
                        execucao_id = ?2, \
                        adquirido_em = ?3, \
                        heartbeat_em = ?3, \
                        lease_expira_em = ?4, \
                        disparo_enfileirado_em = CASE WHEN ?5 = 1 THEN NULL ELSE disparo_enfileirado_em END, \
                        disparo_enfileirado_chave = CASE WHEN ?5 = 1 THEN NULL ELSE disparo_enfileirado_chave END \
                  WHERE item_id = ?6 \
                    AND (estado = 'livre' OR lease_expira_em <= ?3) \
                 RETURNING fencing_token",
            )
            .bind(&req_detentor_id)
            .bind(&exec_id)
            .bind(agora_s)
            .bind(expira_em)
            .bind(limpar_flag)
            .bind(&item.id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let Some(fencing_token) = novo_fencing else {
                // Lease está ativo e vigente → aplica política de concorrência (`C6-08.2`).
                let lease_atual: LeaseRow = sqlx::query_as(
                    "SELECT item_id, fencing_token, estado, detentor_id, execucao_id, \
                            adquirido_em, heartbeat_em, lease_expira_em, \
                            disparo_enfileirado_em, disparo_enfileirado_chave \
                       FROM agenda_leases WHERE item_id = ?1",
                )
                .bind(&item.id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let ativo_real = lease_esta_ativo(
                    lease_atual.estado == "ativo",
                    lease_atual.lease_expira_em,
                    agora_s,
                );
                let decisao = decidir_concorrencia(
                    item.concorrencia,
                    ativo_real,
                    lease_atual.disparo_enfileirado_chave.is_some(),
                    agora_s,
                    &req_chave_disparo,
                );
                return match decisao {
                    DecisaoConcorrencia::PularSlot | DecisaoConcorrencia::AdquirirAgora => {
                        Ok((ResultadoDisparoA6::PuladoJaRodando, None))
                    }
                    DecisaoConcorrencia::EnfileirarUm {
                        disparo_enfileirado_em,
                        disparo_enfileirado_chave,
                        substituiu_anterior,
                    } => {
                        sqlx::query(
                            "UPDATE agenda_leases \
                                SET disparo_enfileirado_em = ?1, \
                                    disparo_enfileirado_chave = ?2 \
                              WHERE item_id = ?3",
                        )
                        .bind(disparo_enfileirado_em)
                        .bind(disparo_enfileirado_chave.as_str())
                        .bind(&item.id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        Ok((
                            ResultadoDisparoA6::EnfileiradoUm {
                                disparo_enfileirado_chave: disparo_enfileirado_chave.into_string(),
                                substituiu_anterior,
                            },
                            None,
                        ))
                    }
                    DecisaoConcorrencia::CancelarAnterior { .. } => Ok((
                        ResultadoDisparoA6::CancelarAnteriorRequerido {
                            execucao_atual_id: lease_atual.execucao_id,
                            fencing_atual: lease_atual.fencing_token,
                        },
                        None,
                    )),
                };
            };

            // Insere histórico sob `UNIQUE(item_id, chave_disparo)`; conflito desfaz a transação inteira.
            sqlx::query(
                "INSERT INTO agenda_execucoes_hist ( \
                    id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                    estado, juntados, sessao_id, no_id, resumo_redigido, aviso_emitido, inicio_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, ?5, ?6, \
                    'rodando', ?7, ?8, ?9, '', 0, ?10 \
                 )",
            )
            .bind(&exec_id)
            .bind(&item.id)
            .bind(req_chave_disparo.as_str())
            .bind(fencing_token)
            .bind(req_origem_disparo.as_str())
            .bind(autoridade_efetiva.as_str())
            .bind(juntados)
            .bind(req_sessao_id.as_deref())
            .bind(&item.no_id)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let _ = enfileirar_outbox_tx(
                &mut *conn,
                &NovoEventoOutbox {
                    sessao_id: req_sessao_id.as_deref().unwrap_or(""),
                    no_id: item.no_id.as_deref().unwrap_or(""),
                    area_id: item.area_id.as_deref().unwrap_or(""),
                    pessoa: &item.pessoa,
                    nome: "agenda.execucao",
                    payload: &json!({
                        "item_id": item.id,
                        "execucao_id": exec_id,
                        "tipo": item.tipo.as_str(),
                        "estado": "rodando",
                        "fencing_token": fencing_token,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok((
                ResultadoDisparoA6::Adquirido(DisparoAdquiridoA6 {
                    execucao_id: exec_id,
                    item_id: item.id,
                    chave_disparo: req_chave_disparo.as_str().to_owned(),
                    fencing_token,
                    lease_expira_em: expira_em,
                    autoridade: autoridade_efetiva,
                }),
                None,
            ))
        })?;

        if let Some((pessoa, item_id_bloq, motivo)) = auditoria_sem_aprovacao {
            let detalhe_bloq =
                json!({ "codigo_saida": CODIGO_SAIDA_SEM_APROVACAO, "motivo": motivo });
            let _ = self
                .registrar_auditoria(
                    &EntradaAuditoriaC6 {
                        email: &pessoa,
                        via: "agendador",
                        acao: "script.bloqueado_sem_aprovacao",
                        alvo: &item_id_bloq,
                        detalhe_json: &detalhe_bloq,
                        em_s: agora_s,
                    },
                    redator,
                )
                .await;
        }

        Ok(resultado)
    }

    /// Renova o heartbeat de um lease ativo (`C6-07.2`).
    /// Recusa com `409 agenda.fencing_obsoleto` se `fencing_token`, `detentor_id` ou `execucao_id`
    /// não corresponderem ao lease vigente (e nunca reduz `lease_expira_em`).
    pub async fn renovar_heartbeat_lease(
        &self,
        item_id: &str,
        detentor_id: &str,
        execucao_id: &str,
        fencing_token: i64,
        agora_s: i64,
        lease_ttl_s: i64,
    ) -> Result<i64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let nova_expiracao = agora_s.saturating_add(lease_ttl_s.max(5));
        tx_imediata!(&self.nucleo, |conn| {
            let exp: Option<i64> = sqlx::query_scalar(
                "UPDATE agenda_leases \
                    SET heartbeat_em = ?1, \
                        lease_expira_em = MAX(COALESCE(lease_expira_em, ?2), ?2) \
                  WHERE item_id = ?3 \
                    AND estado = 'ativo' \
                    AND detentor_id = ?4 \
                    AND execucao_id = ?5 \
                    AND fencing_token = ?6 \
                 RETURNING lease_expira_em",
            )
            .bind(agora_s)
            .bind(nova_expiracao)
            .bind(item_id)
            .bind(detentor_id)
            .bind(execucao_id)
            .bind(fencing_token)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            exp.ok_or_else(ErroRepositorioC6::fencing_obsoleto)
        })
    }

    /// Registra o desfecho final de uma execução validando estritamente `fencing_token` (`C6-07.2`),
    /// libera o lease, aplica backoff exponencial one-shot (`30 s -> 120 s -> 600 s`) e disjuntor de
    /// falhas consecutivas (`C6-08.3`), e enfileira `agenda.execucao` no outbox transacional.
    pub async fn concluir_execucao_a6(
        &self,
        req: &DesfechoExecucaoA6<'_>,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoConclusaoA6, ErroRepositorioC6> {
        validar_timestamp(req.fim_em, "fim_em")?;
        if req.estado == EstadoExecucaoC6::Rodando {
            return Err(ErroRepositorioC6::invalido(
                "agenda.estado_conclusao_invalido",
                "Desfecho final não pode manter estado 'rodando'.",
            ));
        }

        let red = redator.redigir(req.resumo_bruto);
        let (resumo_trunc, _) = truncar_utf8_bytes(&red.texto, MAX_RESUMO_EXECUCAO_BYTES);
        let duracao_ms = req.duracao_ms.max(0);

        let resultado = tx_imediata!(&self.nucleo, |conn| {
            let lease_opt: Option<LeaseRow> = sqlx::query_as(
                "SELECT item_id, fencing_token, estado, detentor_id, execucao_id, \
                        adquirido_em, heartbeat_em, lease_expira_em, \
                        disparo_enfileirado_em, disparo_enfileirado_chave \
                   FROM agenda_leases WHERE item_id = ?1",
            )
            .bind(req.item_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let Some(lease) = lease_opt else {
                return Err(ErroRepositorioC6::fencing_obsoleto());
            };
            if lease.estado != "ativo"
                || lease.fencing_token != req.fencing_token
                || lease.execucao_id.as_deref() != Some(req.execucao_id)
            {
                return Err(ErroRepositorioC6::fencing_obsoleto());
            }

            let item = carregar_item_tx(conn, req.item_id).await?;

            // Atualiza histórico com proteção de fencing_token.
            let afetadas = sqlx::query(
                "UPDATE agenda_execucoes_hist \
                    SET estado = ?1, \
                        codigo_saida = ?2, \
                        resumo_redigido = ?3, \
                        aviso_emitido = ?4, \
                        fim_em = MAX(inicio_em, ?5), \
                        duracao_ms = ?6 \
                  WHERE id = ?7 \
                    AND item_id = ?8 \
                    AND fencing_token = ?9 \
                    AND estado = 'rodando'",
            )
            .bind(req.estado.as_str())
            .bind(req.codigo_saida.map(i64::from))
            .bind(resumo_trunc)
            .bind(i64::from(req.aviso_emitido))
            .bind(req.fim_em)
            .bind(duracao_ms)
            .bind(req.execucao_id)
            .bind(req.item_id)
            .bind(req.fencing_token)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();
            if afetadas == 0 {
                return Err(ErroRepositorioC6::fencing_obsoleto());
            }

            // Libera o lease mantendo `fencing_token` intacto (monotônico) e preservando eventual fila `enfileirar_um`.
            sqlx::query(
                "UPDATE agenda_leases \
                    SET estado = 'livre', detentor_id = '', execucao_id = NULL, heartbeat_em = ?1 \
                  WHERE item_id = ?2 AND fencing_token = ?3",
            )
            .bind(req.fim_em)
            .bind(req.item_id)
            .bind(req.fencing_token)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            // Calcula `falhas_seguidas`, backoff one-shot (`30 s -> 120 s -> 600 s`), pausa pelo
            // freio com recuo (`+1 h -> +6 h -> +24 h`) e teto de 24 h (`C6-08.3`, R2).
            // C6-26.1: em executor de dúvida (`evento:duvida.respondida.*`), saída 75
            // (`CODIGO_SAIDA_NAO_AGIU`) é recusa segura sem efeito colateral (ex.: rascunho mudou
            // ou sumiu no destino), não falha técnica — mantém `falhou/75` no histórico para o
            // despacho reabrir a dúvida, sem somar em `falhas_seguidas` nem abrir o freio.
            let recusa_limpa_duvida = item.cron_expr.starts_with("evento:duvida.respondida.")
                && req.estado == EstadoExecucaoC6::Falhou
                && req.codigo_saida == Some(crate::c6::execucao::CODIGO_SAIDA_PULADA_ANTERIOR);
            // Tarefa 3: falha de infraestrutura da casa antes do turno em `rotina_agente`
            // (marcada com `CODIGO_SAIDA_ITEM_ERRO` no despacho direto) não soma em
            // `falhas_seguidas` nem pausa/desliga a rotina.
            let problema_casa = item.tipo == FonteAgenda::RotinaAgente
                && req.estado == EstadoExecucaoC6::Falhou
                && req.codigo_saida == Some(CODIGO_SAIDA_ITEM_ERRO);
            let eh_falha = !recusa_limpa_duvida
                && !problema_casa
                && matches!(
                    req.estado,
                    EstadoExecucaoC6::Falhou | EstadoExecucaoC6::Timeout
                );
            // R2: o despacho `ok` de rotina de agente não prova que a rotina deu certo: quem
            // zera (ou soma) as falhas é o fim do turno do agente
            // (`julgar_turno_da_execucao_a6`). Já `vazia` (gate sem novidade) ou script `ok`
            // (inclusive alerta vigia `20`) provam que a rotina rodou bem.
            let zera_falhas = req.estado == EstadoExecucaoC6::Vazia
                || (req.estado == EstadoExecucaoC6::Ok && item.tipo != FonteAgenda::RotinaAgente);
            let novas_falhas = if zera_falhas {
                0
            } else if eh_falha {
                item.falhas_seguidas.saturating_add(1)
            } else {
                item.falhas_seguidas
            };

            let atingiu_alarme_falhas = eh_falha
                && req
                    .periodicidade_min
                    .is_some_and(|p| atingiu_limiar_falhas_consecutivas(novas_falhas, p));

            // Suspensão estrutural (área arquivada, conta suspensa, sem acesso) que chegou no
            // meio da execução fica como está: o freio não a troca por `freio` nem `manual`.
            let era_freio = item.suspensa_por == MotivoSuspensaoItem::Freio;
            let sem_suspensao = item.suspensa_por == MotivoSuspensaoItem::Nenhum;
            let pode_frear = sem_suspensao || era_freio;
            let atingiu_disjuntor = eh_falha
                && pode_frear
                && req
                    .disjuntor_max_falhas
                    .is_some_and(|max| max > 0 && novas_falhas >= max);
            let desligar_oneshot = atingiu_disjuntor && req.eh_oneshot_transitorio;
            let pausar_freio = atingiu_disjuntor && !req.eh_oneshot_transitorio;
            let saiu_do_freio = zera_falhas && era_freio;

            // R2: a execução barrada pelo teto de 24 h desliga o item na mesma transação que a
            // grava e solta o lease; ninguém dispara entre a barrada e o desligamento.
            // Conservador: teto de 24 h continua desligando (`manual`), não volta sozinho.
            let barrada_pelo_teto = pode_frear
                && req.estado == EstadoExecucaoC6::Cancelada
                && req.codigo_saida == Some(CODIGO_SAIDA_FREIO_TETO);
            // Religada pela tela depois que esta execução começou (a contagem do teto veio
            // antes do marco): a pessoa já decidiu, o teto recomeça e não desliga.
            let religada_no_meio = if barrada_pelo_teto {
                sqlx::query_scalar::<_, i64>(
                    "SELECT EXISTS (SELECT 1 FROM agenda_execucoes_hist \
                      WHERE item_id = ?1 AND estado = 'cancelada' AND codigo_saida = ?2 \
                        AND rowid > (SELECT rowid FROM agenda_execucoes_hist WHERE id = ?3))",
                )
                .bind(req.item_id)
                .bind(CODIGO_SAIDA_RELIGADA)
                .bind(req.execucao_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                    != 0
            } else {
                false
            };
            let freio_teto = barrada_pelo_teto && !religada_no_meio;

            let backoff_aplicado_s = if eh_falha && req.eh_oneshot_transitorio {
                backoff_oneshot_s(novas_falhas)
            } else if pausar_freio {
                let max = req.disjuntor_max_falhas.unwrap_or(5);
                let atraso = atraso_recuo_freio_s(novas_falhas, max);
                u64::try_from(atraso).ok()
            } else {
                None
            };

            let desligar_definitivo = desligar_oneshot || freio_teto;

            let proxima_em_atualizada = if pausar_freio {
                let max = req.disjuntor_max_falhas.unwrap_or(5);
                Some(
                    req.fim_em
                        .saturating_add(atraso_recuo_freio_s(novas_falhas, max)),
                )
            } else if saiu_do_freio {
                req.proxima_em_normal.or_else(|| {
                    recalcular_proxima_em_restauracao(
                        &item.cron_expr,
                        &item.fuso,
                        item.politica_misfire,
                        req.fim_em,
                        None,
                    )
                })
            } else if era_freio && !desligar_definitivo {
                if req.proxima_em_normal.is_some() {
                    let max = req.disjuntor_max_falhas.unwrap_or(5);
                    Some(
                        req.fim_em
                            .saturating_add(atraso_recuo_freio_s(novas_falhas, max)),
                    )
                } else {
                    item.proxima_em
                }
            } else {
                match backoff_aplicado_s {
                    Some(atraso) => Some(
                        req.fim_em
                            .saturating_add(i64::try_from(atraso).unwrap_or(600)),
                    ),
                    None => match (req.proxima_em_normal, item.proxima_em) {
                        (Some(novo), Some(atual)) => Some(novo.max(atual)),
                        (Some(novo), None) => Some(novo),
                        (None, atual) => atual,
                    },
                }
            };

            let disjuntor_aberto = desligar_oneshot || (pausar_freio && !era_freio);
            let em_pausa_freio =
                !desligar_definitivo && !saiu_do_freio && (pausar_freio || era_freio);
            let nova_ligada = if desligar_definitivo {
                0
            } else if pausar_freio || saiu_do_freio {
                1
            } else {
                i64::from(item.ligada)
            };
            let nova_suspensa = if desligar_definitivo {
                "manual"
            } else if pausar_freio {
                "freio"
            } else if saiu_do_freio {
                ""
            } else {
                item.suspensa_por.as_str_sql()
            };

            sqlx::query(
                "UPDATE agenda_itens \
                    SET falhas_seguidas = ?1, \
                        proxima_em = ?2, \
                        ligada = ?3, \
                        suspensa_por = ?4, \
                        atualizado_em = ?5 \
                  WHERE id = ?6",
            )
            .bind(i64::from(novas_falhas))
            .bind(proxima_em_atualizada)
            .bind(nova_ligada)
            .bind(nova_suspensa)
            .bind(req.fim_em)
            .bind(req.item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            // Fecha avisos antigos de falha ao entrar em pausa pelo freio (troca pelo aviso único
            // de pausa) e fecha o aviso de pausa/falha quando a rotina volta ao normal sozinha.
            if pausar_freio && !era_freio {
                fechar_avisos_falha_tx(conn, &item.pessoa, &item.id, req.fim_em).await?;
            } else if saiu_do_freio {
                fechar_avisos_freio_tx(conn, &item.pessoa, &item.id, req.fim_em).await?;
            }

            // R2: só o desligamento definitivo (teto de 24 h / one-shot) desliga a rotina legada
            // espelhada; pausa pelo freio continua em recuo automático.
            if desligar_definitivo && let Some(rso) = item.rotina_so_id {
                desligar_rotina_so_tx(conn, rso, req.fim_em).await?;
            }

            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: item.no_id.as_deref().unwrap_or(""),
                    area_id: item.area_id.as_deref().unwrap_or(""),
                    pessoa: &item.pessoa,
                    nome: "agenda.execucao",
                    payload: &json!({
                        "item_id": item.id,
                        "execucao_id": req.execucao_id,
                        "tipo": item.tipo.as_str(),
                        "estado": req.estado.as_str(),
                        "codigo_saida": req.codigo_saida,
                        "duracao_ms": duracao_ms,
                        "falhas_seguidas": novas_falhas,
                        "disjuntor_aberto": disjuntor_aberto,
                        "em_pausa_freio": em_pausa_freio,
                        "saiu_do_freio": saiu_do_freio,
                    }),
                    criado_em: req.fim_em,
                },
            )
            .await?;

            Ok(ResultadoConclusaoA6 {
                falhas_seguidas: novas_falhas,
                atingiu_alarme_falhas,
                disjuntor_aberto,
                em_pausa_freio,
                saiu_do_freio,
                desligou_pelo_teto: freio_teto,
                backoff_aplicado_s,
                proxima_em_atualizada,
                disparo_enfileirado_pendente: lease.disparo_enfileirado_chave,
            })
        })?;

        Ok(resultado)
    }

    /// R2: julga a execução de rotina de agente pelo fim do turno que o despacho abriu.
    /// - Turno ok: zera `falhas_seguidas`; se estava pausada pelo freio (`suspensa_por = 'freio'`),
    ///   limpa a pausa, volta ao cron normal e fecha o aviso de freio automaticamente.
    /// - Turno com erro: soma 1 falha, uma vez por execução (a linha `ok` ganha o código
    ///   [`CODIGO_SAIDA_TURNO_FALHOU`]); a partir de `max_falhas` seguidas põe/mantém o item em
    ///   pausa pelo freio (`suspensa_por = 'freio'`) com recuo +1 h, +6 h, +24 h.
    pub async fn julgar_turno_da_execucao_a6(
        &self,
        item_id: &str,
        execucao_id: &str,
        turno_falhou: bool,
        max_falhas: u32,
        agora_s: i64,
    ) -> Result<JulgamentoTurnoA6, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, item_id).await?;
            let era_freio = item.suspensa_por == MotivoSuspensaoItem::Freio;
            // Só a execução mais nova do item, e ainda sem julgamento de falha, se julga pelo
            // turno: o fim tardio (ou repetido) de uma execução antiga não zera as falhas das
            // mais novas nem vira falha depois.
            let julgavel: i64 = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM agenda_execucoes_hist e \
                  WHERE e.id = ?1 AND e.item_id = ?2 AND e.estado = 'ok' AND e.codigo_saida = 0 \
                    AND NOT EXISTS (SELECT 1 FROM agenda_execucoes_hist n \
                                     WHERE n.item_id = e.item_id AND n.rowid > e.rowid \
                                       AND n.estado IN ('ok', 'falhou', 'timeout')))",
            )
            .bind(execucao_id)
            .bind(item_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if julgavel == 0 {
                return Ok(JulgamentoTurnoA6 {
                    contou: false,
                    falhas_seguidas: item.falhas_seguidas,
                    desligou: false,
                    em_pausa_freio: era_freio,
                    saiu_do_freio: false,
                    proxima_tentativa_em: None,
                });
            }
            if !turno_falhou {
                let nova_proxima = if era_freio {
                    recalcular_proxima_em_restauracao(
                        &item.cron_expr,
                        &item.fuso,
                        item.politica_misfire,
                        agora_s,
                        None,
                    )
                } else {
                    item.proxima_em
                };
                if era_freio || item.falhas_seguidas > 0 {
                    sqlx::query(
                        "UPDATE agenda_itens \
                            SET falhas_seguidas = 0, \
                                suspensa_por = CASE WHEN suspensa_por = 'freio' THEN '' ELSE suspensa_por END, \
                                proxima_em = ?1, \
                                atualizado_em = ?2 \
                          WHERE id = ?3",
                    )
                    .bind(nova_proxima)
                    .bind(agora_s)
                    .bind(item_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }
                if era_freio {
                    fechar_avisos_freio_tx(conn, &item.pessoa, &item.id, agora_s).await?;
                }
                return Ok(JulgamentoTurnoA6 {
                    contou: false,
                    falhas_seguidas: 0,
                    desligou: false,
                    em_pausa_freio: false,
                    saiu_do_freio: era_freio,
                    proxima_tentativa_em: None,
                });
            }
            let marcou = sqlx::query(
                "UPDATE agenda_execucoes_hist SET codigo_saida = ?1 \
                  WHERE id = ?2 AND item_id = ?3 AND estado = 'ok' AND codigo_saida = 0",
            )
            .bind(CODIGO_SAIDA_TURNO_FALHOU)
            .bind(execucao_id)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected()
                > 0;
            if !marcou {
                return Ok(JulgamentoTurnoA6 {
                    contou: false,
                    falhas_seguidas: item.falhas_seguidas,
                    desligou: false,
                    em_pausa_freio: era_freio,
                    saiu_do_freio: false,
                    proxima_tentativa_em: None,
                });
            }
            let novas = item.falhas_seguidas.saturating_add(1);
            // Suspensão estrutural fica como está (ver `concluir_execucao_a6`).
            let pode_frear = item.ligada
                && matches!(
                    item.suspensa_por,
                    MotivoSuspensaoItem::Nenhum | MotivoSuspensaoItem::Freio
                );
            let em_pausa_freio = pode_frear && max_falhas > 0 && novas >= max_falhas;
            let pausou_agora = em_pausa_freio && !era_freio;
            let proxima_tentativa_em = em_pausa_freio
                .then(|| agora_s.saturating_add(atraso_recuo_freio_s(novas, max_falhas)));
            let proxima_gravar = proxima_tentativa_em.or(item.proxima_em);
            sqlx::query(
                "UPDATE agenda_itens \
                    SET falhas_seguidas = ?1, \
                        suspensa_por = CASE WHEN ?2 = 1 THEN 'freio' ELSE suspensa_por END, \
                        proxima_em = ?3, \
                        atualizado_em = ?4 \
                  WHERE id = ?5",
            )
            .bind(i64::from(novas))
            .bind(i64::from(em_pausa_freio))
            .bind(proxima_gravar)
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if pausou_agora {
                fechar_avisos_falha_tx(conn, &item.pessoa, &item.id, agora_s).await?;
            }
            Ok(JulgamentoTurnoA6 {
                contou: true,
                falhas_seguidas: novas,
                desligou: pausou_agora,
                em_pausa_freio,
                saiu_do_freio: false,
                proxima_tentativa_em,
            })
        })
    }

    /// R2: o item da Caixa despachado por `rotina_agente` terminou em `erro` real (não de infra da
    /// casa) antes de abrir turno.
    /// - Converte a execução em `agenda_execucoes_hist` de `ok` (`codigo_saida = 0`) para `falhou`
    ///   com `codigo_saida = CODIGO_SAIDA_ITEM_ERRO` e o resumo redigido do erro;
    /// - Soma 1 em `agenda_itens.falhas_seguidas` (idempotente: uma única vez por execução);
    /// - A partir da `max_falhas`-ésima falha seguida põe/mantém o item em pausa pelo freio
    ///   (`suspensa_por = 'freio'`, recuo `+1 h -> +6 h -> +24 h`), enfileirando `agenda.execucao`.
    pub async fn falhar_execucao_despachada_a6(
        &self,
        item_id: &str,
        execucao_id: &str,
        resumo_bruto: &str,
        max_falhas: u32,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<JulgamentoTurnoA6, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let red = redator.redigir(resumo_bruto);
        let (resumo_trunc, _) = truncar_utf8_bytes(&red.texto, MAX_RESUMO_EXECUCAO_BYTES);
        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, item_id).await?;
            let era_freio = item.suspensa_por == MotivoSuspensaoItem::Freio;
            let marcou = sqlx::query(
                "UPDATE agenda_execucoes_hist \
                    SET estado = 'falhou', \
                        codigo_saida = ?1, \
                        resumo_redigido = ?2, \
                        fim_em = MAX(COALESCE(fim_em, inicio_em), ?3) \
                  WHERE id = ?4 AND item_id = ?5 AND estado = 'ok' AND codigo_saida = 0",
            )
            .bind(CODIGO_SAIDA_ITEM_ERRO)
            .bind(resumo_trunc)
            .bind(agora_s)
            .bind(execucao_id)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected()
                > 0;
            if !marcou {
                return Ok(JulgamentoTurnoA6 {
                    contou: false,
                    falhas_seguidas: item.falhas_seguidas,
                    desligou: false,
                    em_pausa_freio: era_freio,
                    saiu_do_freio: false,
                    proxima_tentativa_em: None,
                });
            }
            let novas = item.falhas_seguidas.saturating_add(1);
            let pode_frear = item.ligada
                && matches!(
                    item.suspensa_por,
                    MotivoSuspensaoItem::Nenhum | MotivoSuspensaoItem::Freio
                );
            let em_pausa_freio = pode_frear && max_falhas > 0 && novas >= max_falhas;
            let pausou_agora = em_pausa_freio && !era_freio;
            let proxima_tentativa_em = em_pausa_freio
                .then(|| agora_s.saturating_add(atraso_recuo_freio_s(novas, max_falhas)));
            let proxima_gravar = proxima_tentativa_em.or(item.proxima_em);
            sqlx::query(
                "UPDATE agenda_itens \
                    SET falhas_seguidas = ?1, \
                        suspensa_por = CASE WHEN ?2 = 1 THEN 'freio' ELSE suspensa_por END, \
                        proxima_em = ?3, \
                        atualizado_em = ?4 \
                  WHERE id = ?5",
            )
            .bind(i64::from(novas))
            .bind(i64::from(em_pausa_freio))
            .bind(proxima_gravar)
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if pausou_agora {
                fechar_avisos_falha_tx(conn, &item.pessoa, &item.id, agora_s).await?;
            }
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: item.no_id.as_deref().unwrap_or(""),
                    area_id: item.area_id.as_deref().unwrap_or(""),
                    pessoa: &item.pessoa,
                    nome: "agenda.execucao",
                    payload: &json!({
                        "item_id": item.id,
                        "execucao_id": execucao_id,
                        "tipo": item.tipo.as_str(),
                        "estado": EstadoExecucaoC6::Falhou.as_str(),
                        "codigo_saida": Some(CODIGO_SAIDA_ITEM_ERRO),
                        "duracao_ms": 0,
                        "falhas_seguidas": novas,
                        "disjuntor_aberto": pausou_agora,
                        "em_pausa_freio": em_pausa_freio,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;
            Ok(JulgamentoTurnoA6 {
                contou: true,
                falhas_seguidas: novas,
                desligou: pausou_agora,
                em_pausa_freio,
                saiu_do_freio: false,
                proxima_tentativa_em,
            })
        })
    }

    /// Tarefa 3: o item da Caixa despachado por `rotina_agente` falhou antes do turno por
    /// problema de infraestrutura da casa (sem conta elegível, permissão do perfil, provedor sem
    /// rotina, agente recusou abrir, nó desconectado, etc.).
    /// - Marca a execução em `agenda_execucoes_hist` como `falhou` (`codigo_saida = 79`) com o
    ///   resumo de problema da casa (idempotente: uma única vez por execução);
    /// - **Não** soma em `falhas_seguidas` e **não** pausa nem desliga o item (`agenda_itens`
    ///   permanece ligado para tentar novamente na próxima janela normal).
    /// Devolve `Ok(true)` se a execução foi convertida nesta chamada.
    pub async fn registrar_erro_infra_execucao_despachada_a6(
        &self,
        item_id: &str,
        execucao_id: &str,
        resumo_bruto: &str,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<bool, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let red = redator.redigir(resumo_bruto);
        let (resumo_trunc, _) = truncar_utf8_bytes(&red.texto, MAX_RESUMO_EXECUCAO_BYTES);
        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, item_id).await?;
            let marcou = sqlx::query(
                "UPDATE agenda_execucoes_hist \
                    SET estado = 'falhou', \
                        codigo_saida = ?1, \
                        resumo_redigido = ?2, \
                        fim_em = MAX(COALESCE(fim_em, inicio_em), ?3) \
                  WHERE id = ?4 AND item_id = ?5 AND estado = 'ok' AND codigo_saida = 0",
            )
            .bind(CODIGO_SAIDA_ITEM_ERRO)
            .bind(resumo_trunc)
            .bind(agora_s)
            .bind(execucao_id)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected()
                > 0;
            if !marcou {
                return Ok(false);
            }
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: item.no_id.as_deref().unwrap_or(""),
                    area_id: item.area_id.as_deref().unwrap_or(""),
                    pessoa: &item.pessoa,
                    nome: "agenda.execucao",
                    payload: &json!({
                        "item_id": item.id,
                        "execucao_id": execucao_id,
                        "tipo": item.tipo.as_str(),
                        "estado": EstadoExecucaoC6::Falhou.as_str(),
                        "codigo_saida": Some(CODIGO_SAIDA_ITEM_ERRO),
                        "duracao_ms": 0,
                        "falhas_seguidas": item.falhas_seguidas,
                        "disjuntor_aberto": false,
                        "problema_casa": true,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;
            Ok(true)
        })
    }

    /// Registra 1 linha `estado = 'pulada_atraso'` em `agenda_execucoes_hist` e avança `proxima_em`
    /// (`C6-08.1` política `pular`).
    pub async fn registrar_misfire_pulada(
        &self,
        item_id: &str,
        chave_disparo: &ChaveDisparo,
        juntados: u32,
        proxima_em_futura: Option<i64>,
        agora_s: i64,
    ) -> Result<String, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, item_id).await?;
            sqlx::query(
                "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                 VALUES (?1, 0, 'livre', '') \
                 ON CONFLICT(item_id) DO NOTHING",
            )
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let fencing: i64 = sqlx::query_scalar(
                "SELECT MAX(fencing_token, 1) FROM agenda_leases WHERE item_id = ?1",
            )
            .bind(item_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let exec_id = gerar_id_c6("agskip")?;
            sqlx::query(
                "INSERT INTO agenda_execucoes_hist ( \
                    id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                    estado, juntados, resumo_redigido, aviso_emitido, inicio_em, fim_em, duracao_ms \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, 'misfire', ?5, \
                    'pulada_atraso', ?6, '', 0, ?7, ?7, 0 \
                 )",
            )
            .bind(&exec_id)
            .bind(item_id)
            .bind(chave_disparo.as_str())
            .bind(fencing)
            .bind(item.autoridade.as_str())
            .bind(i64::from(juntados.max(1)))
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            if let Some(prox) = proxima_em_futura {
                sqlx::query(
                    "UPDATE agenda_itens SET proxima_em = ?1, atualizado_em = ?2 WHERE id = ?3",
                )
                .bind(prox)
                .bind(agora_s)
                .bind(item_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            Ok(exec_id)
        })
    }

    /// Registra 1 linha `estado = 'falhou'` em `agenda_execucoes_hist`, avança `proxima_em`
    /// e incrementa `falhas_seguidas` (`C6-08.1` política `falhar_e_avisar`).
    #[allow(clippy::too_many_arguments)]
    pub async fn registrar_misfire_falha(
        &self,
        item_id: &str,
        chave_disparo: &ChaveDisparo,
        juntados: u32,
        motivo_bruto: &str,
        proxima_em_futura: Option<i64>,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<String, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let red = redator.redigir(motivo_bruto);
        let (resumo_trunc, _) = truncar_utf8_bytes(&red.texto, MAX_RESUMO_EXECUCAO_BYTES);
        tx_imediata!(&self.nucleo, |conn| {
            let item = carregar_item_tx(conn, item_id).await?;
            sqlx::query(
                "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                 VALUES (?1, 0, 'livre', '') \
                 ON CONFLICT(item_id) DO NOTHING",
            )
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let fencing: i64 = sqlx::query_scalar(
                "SELECT MAX(fencing_token, 1) FROM agenda_leases WHERE item_id = ?1",
            )
            .bind(item_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let exec_id = gerar_id_c6("agmisf")?;
            let inserida = sqlx::query(
                "INSERT INTO agenda_execucoes_hist ( \
                    id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                    estado, juntados, resumo_redigido, aviso_emitido, inicio_em, fim_em, duracao_ms \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, 'misfire', ?5, \
                    'falhou', ?6, ?7, 1, ?8, ?8, 0 \
                 ) \
                 ON CONFLICT(item_id, chave_disparo) DO NOTHING",
            )
            .bind(&exec_id)
            .bind(item_id)
            .bind(chave_disparo.as_str())
            .bind(fencing)
            .bind(item.autoridade.as_str())
            .bind(i64::from(juntados.max(1)))
            .bind(resumo_trunc)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let novas_falhas = if inserida > 0 {
                item.falhas_seguidas.saturating_add(1)
            } else {
                item.falhas_seguidas
            };
            sqlx::query(
                "UPDATE agenda_itens \
                    SET falhas_seguidas = ?1, \
                        proxima_em = COALESCE(?2, proxima_em), \
                        atualizado_em = ?3 \
                  WHERE id = ?4",
            )
            .bind(i64::from(novas_falhas))
            .bind(proxima_em_futura)
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            Ok(exec_id)
        })
    }

    /// Atualiza apenas `proxima_em` de um item (ex.: após slot já disparado ou pulado por
    /// sobreposição), evitando reavaliação em loop do mesmo minuto vencido.
    pub async fn avancar_proxima_em(
        &self,
        item_id: &str,
        proxima_em: Option<i64>,
        agora_s: i64,
    ) -> Result<(), ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            sqlx::query(
                "UPDATE agenda_itens SET proxima_em = ?1, atualizado_em = ?2 WHERE id = ?3",
            )
            .bind(proxima_em)
            .bind(agora_s)
            .bind(item_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(())
        })
    }

    /// Lista itens elegíveis que possuem disparo pendente em `agenda_leases` (`enfileirar_um`)
    /// com lease já livre ou vencido em `agora_s` (`C6-08.2`).
    pub async fn listar_enfileirados_prontos(
        &self,
        agora_s: i64,
        limite: u32,
    ) -> Result<Vec<(ItemAgendaRegistro, String)>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let lim = i64::from(limite.clamp(1, 200));
        struct EnfileiradoRow {
            item_id: String,
            disparo_enfileirado_chave: String,
        }
        impl_from_row_sqlite!(EnfileiradoRow {
            item_id,
            disparo_enfileirado_chave,
        });
        let rows: Vec<EnfileiradoRow> = sqlx::query_as(
            "SELECT l.item_id, l.disparo_enfileirado_chave \
               FROM agenda_leases l \
               JOIN agenda_itens i ON i.id = l.item_id \
               JOIN auth_contas c ON c.pessoa = i.pessoa \
               LEFT JOIN areas ar ON ar.id = i.area_id \
              WHERE l.disparo_enfileirado_em IS NOT NULL \
                AND l.disparo_enfileirado_chave IS NOT NULL \
                AND (l.estado = 'livre' OR l.lease_expira_em <= ?1) \
                AND i.dono_motor = 'novo' \
                AND i.ligada = 1 \
                AND i.suspensa_por = '' \
                AND c.estado = 'ativa' \
                AND c.escopo_acesso = 'completo' \
                AND ( \
                    i.area_id IS NULL \
                    OR ( \
                        ar.arquivada = 0 \
                        AND ( \
                            c.papel = 'administrador' \
                            OR ( \
                                ar.politica_acesso != 'somente_admins' \
                                AND EXISTS ( \
                                    SELECT 1 FROM areas_membros am \
                                     WHERE am.area_id = i.area_id \
                                       AND am.pessoa = i.pessoa \
                                       AND am.papel_area IN ('administrador', 'operador') \
                                ) \
                            ) \
                        ) \
                    ) \
                ) \
              ORDER BY l.disparo_enfileirado_em ASC, l.item_id ASC \
              LIMIT ?2",
        )
        .bind(agora_s)
        .bind(lim)
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            if let Some(item) = self.obter_item(&r.item_id).await? {
                out.push((item, r.disparo_enfileirado_chave));
            }
        }
        Ok(out)
    }

    /// Verifica em modo somente leitura se um disparo `cancelar_anterior` é elegível antes de
    /// cancelar a execução em voo quando o semáforo `max_concorrentes` está saturado:
    /// exige `dono_motor = 'novo'`, `ligada = 1`, `suspensa_por = ''`, `concorrencia =
    /// 'cancelar_anterior'`, `(item_id, chave_disparo)` ainda ausente em `agenda_execucoes_hist`
    /// e (para scripts ou itens com `agenda_scripts`) selo HMAC N3 válido.
    pub async fn disparo_elegivel_para_cancelar_anterior(
        &self,
        item_id: &str,
        chave_disparo: &ChaveDisparo,
        chave_aprovacao: &ChaveAprovacao,
    ) -> Result<bool, ErroRepositorioC6> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let item = match carregar_item_tx(&mut conn, item_id).await {
            Ok(i) => i,
            Err(_) => return Ok(false),
        };
        if item.dono_motor != DonoMotor::Novo
            || !item.ligada
            || item.suspensa_por != MotivoSuspensaoItem::Nenhum
            || item.concorrencia != PoliticaConcorrencia::CancelarAnterior
        {
            return Ok(false);
        }
        let ja_existe: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agenda_execucoes_hist \
              WHERE item_id = ?1 AND chave_disparo = ?2",
        )
        .bind(&item.id)
        .bind(chave_disparo.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;
        if ja_existe > 0 {
            return Ok(false);
        }
        let script_opt = carregar_script_tx(&mut conn, &item.id).await?;
        if matches!(item.tipo, FonteAgenda::Script | FonteAgenda::AppTimer) || script_opt.is_some()
        {
            let Some(script) = script_opt.as_ref() else {
                return Ok(false);
            };
            if item.tipo == FonteAgenda::AppTimer && script.modo_exec != ModoExecScript::Argv {
                return Ok(false);
            }
            let entrada = montar_entrada_script(&item, script);
            if verificar_selo_c6(
                chave_aprovacao,
                &entrada,
                script.aprov_selo_hmac.as_deref(),
                script.desafio_n3_hash.as_deref(),
                script.estado_aprovacao,
            )
            .is_err()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reconciliação na partida do `servico` (`C6-07.4`): marca execuções com leases vencidos de
    /// um detentor anterior como `interrompida` e libera seus leases mantendo `fencing_token`.
    pub async fn reconciliar_leases_na_partida(
        &self,
        detentor_anterior: &str,
        agora_s: i64,
    ) -> Result<Vec<String>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let vencidos: Vec<LeaseRow> = sqlx::query_as(
                "SELECT item_id, fencing_token, estado, detentor_id, execucao_id, \
                        adquirido_em, heartbeat_em, lease_expira_em, \
                        disparo_enfileirado_em, disparo_enfileirado_chave \
                   FROM agenda_leases \
                  WHERE estado = 'ativo' \
                    AND detentor_id = ?1 \
                    AND lease_expira_em <= ?2",
            )
            .bind(detentor_anterior)
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut interrompidas = Vec::with_capacity(vencidos.len());
            for l in vencidos {
                if let Some(ref exec_id) = l.execucao_id {
                    sqlx::query(
                        "UPDATE agenda_execucoes_hist \
                            SET estado = 'interrompida', fim_em = MAX(inicio_em, ?1), \
                                duracao_ms = MAX(0, (MAX(inicio_em, ?1) - inicio_em) * 1000) \
                          WHERE id = ?2 AND estado = 'rodando'",
                    )
                    .bind(agora_s)
                    .bind(exec_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    interrompidas.push(exec_id.clone());
                }
                sqlx::query(
                    "UPDATE agenda_leases \
                        SET estado = 'livre', detentor_id = '', execucao_id = NULL, heartbeat_em = ?1 \
                      WHERE item_id = ?2 AND fencing_token = ?3",
                )
                .bind(agora_s)
                .bind(&l.item_id)
                .bind(l.fencing_token)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            Ok(interrompidas)
        })
    }

    /// Reconciliação idempotente na partida do agendador A6: materializa rotinas de `rotinas_so`
    /// que usam shell na VPS (`modo = 'script'` ou `modo = 'agente'` com `gate_cmd`), estão
    /// ligadas (não são propostas `criar` pendentes) e ainda não possuem linha em `agenda_itens`.
    ///
    /// Cada rotina materializada nasce com `dono_motor = 'novo'`, `ligada = 0`,
    /// `suspensa_por = 'manual'` e `agenda_scripts.estado_aprovacao = 'pendente_n3'`, limpando
    /// eventual `rodando_desde` preso no legado.
    pub async fn reconciliar_rotinas_so_shell_na_partida(
        &self,
        agora_ms: i64,
    ) -> Result<Vec<String>, ErroRepositorioC6> {
        let agora_s = agora_ms.div_euclid(1000);
        validar_timestamp(agora_s, "agora_ms")?;
        tx_imediata!(&self.nucleo, |conn| {
            let tem_rotinas: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rotinas_so'",
            )
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if tem_rotinas == 0 {
                return Ok(Vec::new());
            }

            let ids: Vec<i64> = sqlx::query_scalar(
                "SELECT r.id \
                   FROM rotinas_so r \
                  WHERE r.ligada != 0 \
                    AND NOT EXISTS (SELECT 1 FROM agenda_itens ai WHERE ai.rotina_so_id = r.id) \
                    AND ( \
                        (lower(trim(r.modo)) = 'script' AND lower(trim(r.executar_em)) = 'vps' AND trim(r.comando) != '') \
                        OR (lower(trim(r.modo)) = 'agente' AND trim(r.gate_cmd) != '') \
                    ) \
                  ORDER BY r.id ASC",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut criadas = Vec::new();
            for rid in ids {
                if let Some(item_id) =
                    sincronizar_rotina_so_shell_tx(&mut *conn, rid, "", agora_ms)
                        .await
                        .map_err(mapear_erro_sqlx)?
                {
                    criadas.push(item_id);
                }
            }
            Ok(criadas)
        })
    }

    /// Consulta o estado atual do lease de um item.
    pub async fn obter_lease(
        &self,
        item_id: &str,
    ) -> Result<Option<LeaseAgendaRegistro>, ErroRepositorioC6> {
        let row: Option<LeaseRow> = sqlx::query_as(
            "SELECT item_id, fencing_token, estado, detentor_id, execucao_id, \
                    adquirido_em, heartbeat_em, lease_expira_em, \
                    disparo_enfileirado_em, disparo_enfileirado_chave \
               FROM agenda_leases WHERE item_id = ?1",
        )
        .bind(item_id)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        Ok(row.map(LeaseAgendaRegistro::from))
    }

    /// Lista execuções recentes de um item (`agenda_execucoes_hist`).
    pub async fn listar_execucoes_item(
        &self,
        item_id: &str,
        limite: u32,
    ) -> Result<Vec<ExecucaoHistRegistro>, ErroRepositorioC6> {
        self.listar_execucoes_item_paginado(item_id, limite, None)
            .await
            .map(|(v, _)| v)
    }

    /// Lista execuções recentes de um item (`agenda_execucoes_hist`) com paginação real por
    /// cursor `(inicio_em, id)` em ordem `inicio_em DESC, id DESC` (BF-16).
    pub async fn listar_execucoes_item_paginado(
        &self,
        item_id: &str,
        limite: u32,
        cursor: Option<(i64, &str)>,
    ) -> Result<(Vec<ExecucaoHistRegistro>, Option<(i64, String)>), ErroRepositorioC6> {
        let lim = usize::try_from(limite.clamp(1, 200)).unwrap_or(50);
        let lim_mais_um = i64::try_from(lim + 1).unwrap_or(201);
        let rows: Vec<ExecucaoHistRow> = if let Some((cur_inicio, cur_id)) = cursor {
            sqlx::query_as(
                "SELECT id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                        estado, codigo_saida, juntados, sessao_id, no_id, resumo_redigido, \
                        aviso_emitido, inicio_em, fim_em, duracao_ms \
                   FROM agenda_execucoes_hist \
                  WHERE item_id = ?1 \
                    AND (inicio_em < ?2 OR (inicio_em = ?2 AND id < ?3)) \
                  ORDER BY inicio_em DESC, id DESC \
                  LIMIT ?4",
            )
            .bind(item_id)
            .bind(cur_inicio)
            .bind(cur_id)
            .bind(lim_mais_um)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sqlx)?
        } else {
            sqlx::query_as(
                "SELECT id, item_id, chave_disparo, fencing_token, origem_disparo, autoridade, \
                        estado, codigo_saida, juntados, sessao_id, no_id, resumo_redigido, \
                        aviso_emitido, inicio_em, fim_em, duracao_ms \
                   FROM agenda_execucoes_hist \
                  WHERE item_id = ?1 \
                  ORDER BY inicio_em DESC, id DESC \
                  LIMIT ?2",
            )
            .bind(item_id)
            .bind(lim_mais_um)
            .fetch_all(&self.nucleo)
            .await
            .map_err(mapear_erro_sqlx)?
        };
        let tem_mais = rows.len() > lim;
        let mut regs: Vec<ExecucaoHistRegistro> = rows
            .into_iter()
            .take(lim)
            .map(ExecucaoHistRegistro::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let proximo = if tem_mais {
            regs.last().map(|u| (u.inicio_em, u.id.clone()))
        } else {
            None
        };
        let _ = &mut regs;
        Ok((regs, proximo))
    }

    /// Despacha envelope UDS `SO_PEERCRED` da CLI `orq-cron` acoplado ao SQLite (`C6-12.1`).
    pub async fn executar_orq_cron_uds(
        &self,
        payload_bytes: &[u8],
        ctx: &ContextoOrqCronUds<'_>,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoOrqCronSqlite, ErroRepositorioC6> {
        let validada = match validar_chamada_orq_cron(payload_bytes, ctx.peer, ctx.identidade) {
            Ok(v) => v,
            Err(err) => {
                if err.registrar_auditoria {
                    let detalhe_rec =
                        json!({ "uid_peer": ctx.peer.uid_peer, "pid_peer": ctx.peer.pid_peer });
                    let _ = self
                        .registrar_auditoria(
                            &EntradaAuditoriaC6 {
                                email: "uds",
                                via: "orq-cron",
                                acao: "orq_cron.recusado",
                                alvo: &err.codigo,
                                detalhe_json: &detalhe_rec,
                                em_s: ctx.agora_s,
                            },
                            redator,
                        )
                        .await;
                }
                return Err(err.into());
            }
        };

        match validada.verbo {
            VerboOrqCron::Listar { area_id, .. } => {
                let rows: Vec<ItemAgendaRow> = match area_id {
                    Some(ref area) => sqlx::query_as(
                        "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                                rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                                ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                                tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                                autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                                falhas_seguidas, etag, criado_em, atualizado_em \
                           FROM agenda_itens \
                          WHERE pessoa = ?1 AND area_id = ?2 \
                          ORDER BY slug ASC",
                    )
                    .bind(&validada.pessoa_efetiva)
                    .bind(area)
                    .fetch_all(&self.nucleo)
                    .await
                    .map_err(mapear_erro_sqlx)?,
                    None => sqlx::query_as(
                        "SELECT id, tipo, pessoa, area_id, slug, nome, descricao, \
                                rotina_so_id, agendado_id, app_slug, no_id, dono_motor, \
                                ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                                tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, \
                                autoridade, arquivo_md_rel, arquivo_md_sha256, proxima_em, \
                                falhas_seguidas, etag, criado_em, atualizado_em \
                           FROM agenda_itens \
                          WHERE pessoa = ?1 \
                          ORDER BY slug ASC",
                    )
                    .bind(&validada.pessoa_efetiva)
                    .fetch_all(&self.nucleo)
                    .await
                    .map_err(mapear_erro_sqlx)?,
                };
                let itens: Result<Vec<ItemAgendaRegistro>, _> =
                    rows.into_iter().map(ItemAgendaRegistro::try_from).collect();
                Ok(ResultadoOrqCronSqlite::Lista { itens: itens? })
            }
            VerboOrqCron::Estado { slug, .. } => {
                let item = self
                    .obter_item_por_slug(&validada.pessoa_efetiva, FonteAgenda::Script, &slug)
                    .await?
                    .ok_or_else(|| {
                        ErroRepositorioC6::nao_encontrado(
                            "orq_cron.slug_nao_encontrado",
                            "Script não encontrado para o titular.",
                        )
                    })?;
                let lease = self.obter_lease(&item.id).await?;
                let ultima_execucao = self
                    .listar_execucoes_item(&item.id, 1)
                    .await?
                    .into_iter()
                    .next();
                Ok(ResultadoOrqCronSqlite::Estado {
                    item: Box::new(item),
                    lease: lease.map(Box::new),
                    ultima_execucao: ultima_execucao.map(Box::new),
                })
            }
            VerboOrqCron::Executar {
                slug,
                chave_idempotencia,
                ..
            } => {
                let item = self
                    .obter_item_por_slug(&validada.pessoa_efetiva, FonteAgenda::Script, &slug)
                    .await?
                    .ok_or_else(|| {
                        ErroRepositorioC6::nao_encontrado(
                            "orq_cron.slug_nao_encontrado",
                            "Script não encontrado para execução manual.",
                        )
                    })?;
                let chave = ChaveDisparo::manual(&chave_idempotencia)?;
                let disparo = self
                    .adquirir_disparo_a6(
                        &RequisicaoDisparoA6 {
                            item_id: &item.id,
                            detentor_id: ctx.detentor_id,
                            chave_disparo: &chave,
                            origem_disparo: OrigemDisparoC6::Manual,
                            juntados: 1,
                            sessao_id: None,
                            agora_s: ctx.agora_s,
                            lease_ttl_s: LEASE_TTL_PADRAO_S,
                            limpar_enfileirado: false,
                            chave_aprovacao: Some(ctx.chave_aprovacao),
                        },
                        redator,
                    )
                    .await?;
                Ok(ResultadoOrqCronSqlite::Disparo { disparo })
            }
            VerboOrqCron::Envolver {
                nome,
                teto_min,
                codigo_vazia,
                ..
            } => {
                let teto = validar_teto_min(teto_min, false)?;
                Ok(ResultadoOrqCronSqlite::Envolvido {
                    nome,
                    teto_min: teto,
                    codigo_vazia,
                })
            }
        }
    }

    // -------------------------------------------------------------------------
    // Grupo 4 — Pipeline Unificado de Avisos (`avisos_central`, `avisos_contadores`,
    // Push Neutro `{ref, cat, n}`, deduplicação, rate-limit, leitura e `orq-aviso`)
    // -------------------------------------------------------------------------

    /// Emite aviso no pipeline unificado `C6-16`/`C6-17` dentro de `BEGIN IMMEDIATE`:
    /// - aplica redação obrigatória de segredos + `M-73` antes de gravar (`preparar_texto_aviso`);
    /// - valida `rota_destino` anti-Open-Redirect (`W-92`) e chaves `rede.<tipo>:<ref>` (`EP11-07`);
    /// - deduplica não lidos na janela de `6 h` (`ocorrencias += 1`) com cooldown de push `60 s`;
    /// - aplica limite de taxa (`10/h` rajada `3` para rotina/script, `60/h` para CLI/app) com no
    ///   máximo `1` aviso consolidado de supressão a cada `15 min`;
    /// - gera `ref_push` CSPRNG `>= 128 bits`, atualiza `avisos_contadores` na escrita, respeita
    ///   `push_preferencias` (janela de silêncio furada apenas por `critico`), devolve Push Neutro
    ///   fechado `{ref, cat, n}`, poda lidos antigos mantendo `200`/`100` e grava `aviso.criado`/
    ///   `aviso.atualizado` em `eventos_outbox` (`CM-2.4`).
    pub async fn emitir_aviso(
        &self,
        req: &NovoAvisoC6,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6> {
        let preparado = preparar_emissao_aviso(req, redator)?;
        tx_imediata!(&self.nucleo, |conn| {
            emitir_aviso_preparado_tx(conn, req, &preparado).await
        })
    }

    /// Emite 1 aviso único enquanto já não existir um aviso aberto (`lido_em IS NULL`) com a
    /// mesma tupla `(destinatario, origem_tipo, origem_id, chave_dedupe)`, sem limite de janela de
    /// 6 h: se já houver aviso aberto, apenas soma `ocorrencias` e atualiza `detalhe`/`atualizado_em`
    /// sem criar nova linha nem reenviar push. Usado pelo aviso único de pausa pelo freio e pelo
    /// aviso consolidado por causa de infraestrutura.
    pub async fn emitir_ou_atualizar_aviso_aberto(
        &self,
        req: &NovoAvisoC6,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6> {
        let preparado = preparar_emissao_aviso(req, redator)?;
        tx_imediata!(&self.nucleo, |conn| {
            if !req.chave_dedupe.is_empty() {
                let existente: Option<AvisoCentralRow> = sqlx::query_as(
                    "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                            ultimo_push_em, criado_em, atualizado_em \
                       FROM avisos_central \
                      WHERE destinatario = ?1 \
                        AND origem_tipo = ?2 \
                        AND origem_id = ?3 \
                        AND chave_dedupe = ?4 \
                        AND lido_em IS NULL \
                      ORDER BY atualizado_em DESC \
                      LIMIT 1",
                )
                .bind(&req.destinatario)
                .bind(&req.origem_tipo)
                .bind(&req.origem_id)
                .bind(&req.chave_dedupe)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(prev) = existente {
                    let atualizado_row: AvisoCentralRow = sqlx::query_as(
                        "UPDATE avisos_central \
                            SET ocorrencias = ocorrencias + 1, \
                                detalhe = ?1, \
                                sinais_texto_json = ?2, \
                                atualizado_em = MAX(atualizado_em, ?3) \
                          WHERE id = ?4 \
                         RETURNING id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                            ultimo_push_em, criado_em, atualizado_em",
                    )
                    .bind(&preparado.detalhe)
                    .bind(&preparado.sinais_json)
                    .bind(req.agora_s)
                    .bind(&prev.id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

                    let aviso = AvisoCentralRegistro::try_from(atualizado_row)?;
                    let contadores =
                        carregar_contadores_avisos_tx(conn, &req.destinatario).await?;
                    let _ = enfileirar_outbox_tx(
                        conn,
                        &NovoEventoOutbox {
                            sessao_id: "",
                            no_id: "",
                            area_id: aviso.area_id.as_deref().unwrap_or(""),
                            pessoa: &aviso.destinatario,
                            nome: "aviso.atualizado",
                            payload: &json!({
                                "aviso_id": aviso.id,
                                "ref_push": aviso.ref_push,
                                "origem_tipo": aviso.origem_tipo,
                                "gravidade": aviso.gravidade.as_str(),
                                "titulo": aviso.titulo,
                                "ocorrencias": aviso.ocorrencias,
                                "area_id": aviso.area_id,
                            }),
                            criado_em: req.agora_s,
                        },
                    )
                    .await?;

                    return Ok(ResultadoEmissaoAvisoC6::Aceito {
                        aviso: Box::new(aviso),
                        deduplicado: true,
                        contadores,
                        push_neutro: None,
                        push_em_cooldown: true,
                        push_suprimido_silencio: false,
                    });
                }
            }
            emitir_aviso_preparado_tx(conn, req, &preparado).await
        })
    }

    /// Consulta detalhe de um aviso por `ref_push` (`GET /api/v1/avisos/{ref}`, `C6-16.2`):
    /// recusa conta inativa (`403`) e devolve o mesmo `404 aviso.nao_encontrado` sem oráculo para
    /// `ref` inexistente, alheio ou fora da allowlist `so_apps` (`app`/`sistema`/`seguranca`).
    pub async fn obter_aviso_por_ref(
        &self,
        destinatario: &str,
        ref_push: &str,
    ) -> Result<AvisoCentralRegistro, ErroRepositorioC6> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let conta = carregar_conta_basica_tx(&mut conn, destinatario).await?;
        if conta.estado != "ativa" {
            return Err(ErroRepositorioC6::proibido(
                "conta.inativa",
                "Conta inativa não pode consultar avisos.",
            )
            .com_regra("C6-05.4"));
        }
        let so_apps_flag = i64::from(conta.escopo_acesso == "so_apps");

        let row: Option<AvisoCentralRow> = sqlx::query_as(
            "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                    categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                    rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                    ultimo_push_em, criado_em, atualizado_em \
               FROM avisos_central \
              WHERE ref_push = ?1 \
                AND destinatario = ?2 \
                AND (?3 = 0 OR origem_tipo IN ('app', 'sistema', 'seguranca'))",
        )
        .bind(ref_push)
        .bind(destinatario)
        .bind(so_apps_flag)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        let Some(r) = row else {
            return Err(ErroRepositorioC6::nao_encontrado(
                "aviso.nao_encontrado",
                "Aviso não encontrado.",
            ));
        };
        AvisoCentralRegistro::try_from(r)
    }

    /// Lista avisos do sino (`GET /api/v1/por-ti/avisos`) lendo contadores diretamente de
    /// `avisos_contadores` (zero `COUNT(*)`). Contas inativas são recusadas (`403`); contas
    /// `so_apps` veem somente avisos da allowlist (`app`/`sistema`/`seguranca`).
    pub async fn listar_avisos_por_ti(
        &self,
        destinatario: &str,
        so_apps: bool,
        filtro: FiltroAvisosPorTi,
        area_id: Option<&str>,
        limite: u32,
    ) -> Result<ListaAvisosPorTi, ErroRepositorioC6> {
        let lim = i64::from(limite.clamp(1, 200));
        let filtro_str = match filtro {
            FiltroAvisosPorTi::Todos => "todos",
            FiltroAvisosPorTi::NaoLidos => "nao_lidos",
            FiltroAvisosPorTi::PrecisaDeTi => "precisa_de_ti",
            FiltroAvisosPorTi::Pessoas => "pessoas",
            FiltroAvisosPorTi::Rotinas => "rotinas",
        };

        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let conta = carregar_conta_basica_tx(&mut conn, destinatario).await?;
        if conta.estado != "ativa" {
            return Err(ErroRepositorioC6::proibido(
                "conta.inativa",
                "Conta inativa não pode listar avisos.",
            )
            .com_regra("C6-05.4"));
        }
        let so_apps_flag = i64::from(so_apps || conta.escopo_acesso == "so_apps");
        let contadores = carregar_contadores_avisos_tx(&mut conn, destinatario).await?;
        let rows: Vec<AvisoCentralRow> = sqlx::query_as(
            "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                    categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                    rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                    ultimo_push_em, criado_em, atualizado_em \
               FROM avisos_central \
              WHERE destinatario = ?1 \
                AND (?2 = 0 OR origem_tipo IN ('app', 'sistema', 'seguranca')) \
                AND (?3 IS NULL OR area_id = ?3) \
                AND ( \
                    ?4 = 'todos' \
                    OR (?4 = 'nao_lidos' AND lido_em IS NULL) \
                    OR (?4 = 'precisa_de_ti' AND lido_em IS NULL AND gravidade IN ('atencao', 'critico')) \
                    OR (?4 = 'pessoas' AND origem_tipo = 'pessoa') \
                    OR (?4 = 'rotinas' AND origem_tipo IN ('rotina', 'script')) \
                ) \
              ORDER BY atualizado_em DESC, id DESC \
              LIMIT ?5",
        )
        .bind(destinatario)
        .bind(so_apps_flag)
        .bind(area_id)
        .bind(filtro_str)
        .bind(lim)
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        let itens: Result<Vec<AvisoCentralRegistro>, _> = rows
            .into_iter()
            .map(AvisoCentralRegistro::try_from)
            .collect();
        Ok(ListaAvisosPorTi {
            itens: itens?,
            contadores,
        })
    }

    /// Marca 1 aviso próprio como lido (`POST /api/v1/leituras` `recurso_tipo = 'aviso'`, aceito
    /// inclusive para `so_apps` e aparelho `leitura`, `C6-16.3`):
    /// CAS sobre `lido_em IS NULL`, decrementa atomicamente `avisos_contadores`, atualiza
    /// `estados_leitura` e grava `leitura.atualizada` em `eventos_outbox`.
    pub async fn marcar_aviso_lido(
        &self,
        destinatario: &str,
        aviso_id: &str,
        agora_s: i64,
    ) -> Result<ResultadoLeituraAviso, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(&mut *conn, destinatario).await?;
            if conta.estado != "ativa" {
                return Err(ErroRepositorioC6::proibido(
                    "conta.inativa",
                    "Conta inativa não pode marcar avisos como lidos.",
                )
                .com_regra("C6-05.4"));
            }
            let so_apps_flag = i64::from(conta.escopo_acesso == "so_apps");

            let aviso: AvisoCentralRow = sqlx::query_as(
                "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                        categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                        rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                        ultimo_push_em, criado_em, atualizado_em \
                   FROM avisos_central \
                  WHERE id = ?1 \
                    AND destinatario = ?2 \
                    AND (?3 = 0 OR origem_tipo IN ('app', 'sistema', 'seguranca'))",
            )
            .bind(aviso_id)
            .bind(destinatario)
            .bind(so_apps_flag)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado("aviso.nao_encontrado", "Aviso não encontrado.")
            })?;

            let afetadas = sqlx::query(
                "UPDATE avisos_central \
                    SET lido_em = ?1, atualizado_em = ?1 \
                  WHERE id = ?2 AND destinatario = ?3 AND lido_em IS NULL",
            )
            .bind(agora_s)
            .bind(aviso_id)
            .bind(destinatario)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            let contadores = if afetadas == 1 {
                let eh_rotina = matches!(aviso.origem_tipo.as_str(), "rotina" | "script");
                let eh_critico = aviso.gravidade == "critico";
                decrementar_contadores_aviso_tx(
                    conn,
                    destinatario,
                    1,
                    i64::from(eh_rotina),
                    i64::from(eh_critico),
                    agora_s,
                )
                .await?
            } else {
                carregar_contadores_avisos_tx(conn, destinatario).await?
            };

            let seq = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: "",
                    area_id: aviso.area_id.as_deref().unwrap_or(""),
                    pessoa: destinatario,
                    nome: "leitura.atualizada",
                    payload: &json!({
                        "recurso_tipo": "aviso",
                        "recurso_id": aviso_id,
                        "nao_lidos_total": contadores.nao_lidos_total,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            sqlx::query(
                "INSERT INTO estados_leitura (pessoa, recurso_tipo, recurso_id, lido_ate_seq, atualizado_em) \
                 VALUES (?1, 'aviso', ?2, ?3, ?4) \
                 ON CONFLICT(pessoa, recurso_tipo, recurso_id) DO UPDATE SET \
                    lido_ate_seq = MAX(estados_leitura.lido_ate_seq, excluded.lido_ate_seq), \
                    atualizado_em = excluded.atualizado_em",
            )
            .bind(destinatario)
            .bind(aviso_id)
            .bind(seq)
            .bind(agora_s)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            Ok(ResultadoLeituraAviso {
                marcados_qtd: afetadas,
                contadores,
                push_badge_silencioso: EnvelopePushNeutro {
                    ref_opaca: aviso.ref_push,
                    cat: "leitura".to_owned(),
                    n: contadores.nao_lidos_total,
                },
            })
        })
    }

    /// Marca avisos em lote (`POST /api/v1/por-ti/avisos/marcar-lidos`, `C6-16.3`/`C6-18`):
    /// recusa `so_apps` com `403 acesso.somente_apps`.
    pub async fn marcar_avisos_lidos_lote(
        &self,
        destinatario: &str,
        ids: Option<&[String]>,
        agora_s: i64,
    ) -> Result<ResultadoLeituraAviso, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(&mut *conn, destinatario).await?;
            if conta.estado != "ativa" {
                return Err(ErroRepositorioC6::proibido(
                    "conta.inativa",
                    "Conta inativa não pode marcar avisos como lidos em lote.",
                )
                .com_regra("C6-05.4"));
            }
            if conta.escopo_acesso == "so_apps" {
                return Err(ErroRepositorioC6::somente_apps());
            }

            let alvos: Vec<AvisoCentralRow> = match ids {
                None => sqlx::query_as(
                    "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                            ultimo_push_em, criado_em, atualizado_em \
                       FROM avisos_central \
                      WHERE destinatario = ?1 AND lido_em IS NULL",
                )
                .bind(destinatario)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?,
                Some(lista) => {
                    let mut encontrados = Vec::new();
                    for id in lista {
                        if let Some(row) = sqlx::query_as::<_, AvisoCentralRow>(
                            "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                                    categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                                    rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                                    ultimo_push_em, criado_em, atualizado_em \
                               FROM avisos_central \
                              WHERE id = ?1 AND destinatario = ?2 AND lido_em IS NULL",
                        )
                        .bind(id)
                        .bind(destinatario)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?
                        {
                            encontrados.push(row);
                        }
                    }
                    encontrados
                }
            };

            let mut total_dec = 0i64;
            let mut ultima_ref = String::new();

            for av in &alvos {
                let afetadas = sqlx::query(
                    "UPDATE avisos_central SET lido_em = ?1, atualizado_em = ?1 \
                      WHERE id = ?2 AND destinatario = ?3 AND lido_em IS NULL",
                )
                .bind(agora_s)
                .bind(&av.id)
                .bind(destinatario)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                if afetadas == 1 {
                    total_dec += 1;
                    ultima_ref = av.ref_push.clone();
                }
            }

            // Recalcula `avisos_contadores` a partir da contagem real de `avisos_central`
            // quando há leitura em lote ou `ids: None` (mesmo com `total_dec == 0`),
            // reconciliando qualquer drift histórico para que "Marcar todos como lidos" zere.
            let contadores = if ids.is_none() || total_dec > 0 {
                reconciliar_contadores_avisos_tx(conn, destinatario, agora_s).await?
            } else {
                carregar_contadores_avisos_tx(conn, destinatario).await?
            };

            let ref_badge = if ultima_ref.is_empty() {
                gerar_ref_push()?
            } else {
                ultima_ref
            };
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: "",
                    area_id: "",
                    pessoa: destinatario,
                    nome: "leitura.atualizada",
                    payload: &json!({
                        "recurso_tipo": "aviso",
                        "marcados_qtd": total_dec,
                        "nao_lidos_total": contadores.nao_lidos_total,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(ResultadoLeituraAviso {
                marcados_qtd: u64::try_from(total_dec).unwrap_or(0),
                contadores,
                push_badge_silencioso: EnvelopePushNeutro {
                    ref_opaca: ref_badge,
                    cat: "leitura".to_owned(),
                    n: contadores.nao_lidos_total,
                },
            })
        })
    }

    /// Marca como lidos os avisos não lidos de `destinatario` cujo `origem_id` bata exatamente
    /// com `origens_exatas` ou comece por algum prefixo em `prefixos_origem`.
    ///
    /// Atualiza atomicamente `avisos_contadores` e grava `leitura.atualizada` em `eventos_outbox`
    /// somente quando ao menos um aviso foi efetivamente marcado como lido.
    pub async fn marcar_avisos_lidos_por_origem(
        &self,
        destinatario: &str,
        origens_exatas: &[String],
        prefixos_origem: &[String],
        agora_s: i64,
    ) -> Result<ResultadoLeituraAviso, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let dest = destinatario.trim();
        let exatas: Vec<&str> = {
            let mut v = Vec::new();
            let mut vistos = std::collections::HashSet::new();
            for s in origens_exatas {
                let limpo = s.trim();
                if !limpo.is_empty() && vistos.insert(limpo) {
                    v.push(limpo);
                }
            }
            v
        };
        let prefixos: Vec<String> = {
            let mut v = Vec::new();
            let mut vistos = std::collections::HashSet::new();
            for s in prefixos_origem {
                let limpo = s.trim();
                if !limpo.is_empty() && vistos.insert(limpo) {
                    v.push(escapar_like_prefixo(limpo));
                }
            }
            v
        };
        if dest.is_empty() || (exatas.is_empty() && prefixos.is_empty()) {
            let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
            let contadores = if dest.is_empty() {
                ContadoresAvisos::default()
            } else {
                carregar_contadores_avisos_tx(&mut conn, dest).await?
            };
            return Ok(ResultadoLeituraAviso {
                marcados_qtd: 0,
                contadores,
                push_badge_silencioso: EnvelopePushNeutro {
                    ref_opaca: gerar_ref_push()?,
                    cat: "leitura".to_owned(),
                    n: contadores.nao_lidos_total,
                },
            });
        }

        tx_imediata!(&self.nucleo, |conn| {
            let mut vistos_ids: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut alvos: Vec<AvisoCentralRow> = Vec::new();

            for orig in &exatas {
                let rows: Vec<AvisoCentralRow> = sqlx::query_as(
                    "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                            ultimo_push_em, criado_em, atualizado_em \
                       FROM avisos_central \
                      WHERE destinatario = ?1 AND origem_id = ?2 AND lido_em IS NULL",
                )
                .bind(dest)
                .bind(*orig)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                for row in rows {
                    if vistos_ids.insert(row.id.clone()) {
                        alvos.push(row);
                    }
                }
            }

            for padrao in &prefixos {
                let rows: Vec<AvisoCentralRow> = sqlx::query_as(
                    "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                            ultimo_push_em, criado_em, atualizado_em \
                       FROM avisos_central \
                      WHERE destinatario = ?1 \
                        AND origem_id LIKE ?2 ESCAPE '\\' \
                        AND lido_em IS NULL",
                )
                .bind(dest)
                .bind(padrao)
                .fetch_all(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                for row in rows {
                    if vistos_ids.insert(row.id.clone()) {
                        alvos.push(row);
                    }
                }
            }

            if alvos.is_empty() {
                let contadores = carregar_contadores_avisos_tx(conn, dest).await?;
                return Ok(ResultadoLeituraAviso {
                    marcados_qtd: 0,
                    contadores,
                    push_badge_silencioso: EnvelopePushNeutro {
                        ref_opaca: gerar_ref_push()?,
                        cat: "leitura".to_owned(),
                        n: contadores.nao_lidos_total,
                    },
                });
            }

            let mut total_dec = 0i64;
            let mut rotinas_dec = 0i64;
            let mut criticos_dec = 0i64;
            let mut ultima_ref = String::new();

            for av in &alvos {
                let afetadas = sqlx::query(
                    "UPDATE avisos_central SET lido_em = ?1, atualizado_em = ?1 \
                      WHERE id = ?2 AND destinatario = ?3 AND lido_em IS NULL",
                )
                .bind(agora_s)
                .bind(&av.id)
                .bind(dest)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                if afetadas == 1 {
                    total_dec += 1;
                    if matches!(av.origem_tipo.as_str(), "rotina" | "script") {
                        rotinas_dec += 1;
                    }
                    if av.gravidade == "critico" {
                        criticos_dec += 1;
                    }
                    ultima_ref = av.ref_push.clone();
                }
            }

            let contadores = if total_dec > 0 {
                decrementar_contadores_aviso_tx(
                    conn,
                    dest,
                    total_dec,
                    rotinas_dec,
                    criticos_dec,
                    agora_s,
                )
                .await?
            } else {
                carregar_contadores_avisos_tx(conn, dest).await?
            };

            let ref_badge = if ultima_ref.is_empty() {
                gerar_ref_push()?
            } else {
                ultima_ref
            };
            if total_dec > 0 {
                let _ = enfileirar_outbox_tx(
                    conn,
                    &NovoEventoOutbox {
                        sessao_id: "",
                        no_id: "",
                        area_id: "",
                        pessoa: dest,
                        nome: "leitura.atualizada",
                        payload: &json!({
                            "recurso_tipo": "aviso",
                            "marcados_qtd": total_dec,
                            "nao_lidos_total": contadores.nao_lidos_total,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
            }

            Ok(ResultadoLeituraAviso {
                marcados_qtd: u64::try_from(total_dec).unwrap_or(0),
                contadores,
                push_badge_silencioso: EnvelopePushNeutro {
                    ref_opaca: ref_badge,
                    cat: "leitura".to_owned(),
                    n: contadores.nao_lidos_total,
                },
            })
        })
    }

    /// Lê diretamente os contadores mantidos na escrita (`avisos_contadores`).
    pub async fn obter_contadores_avisos(
        &self,
        pessoa: &str,
    ) -> Result<ContadoresAvisos, ErroRepositorioC6> {
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        carregar_contadores_avisos_tx(&mut conn, pessoa).await
    }

    /// Despacha envelope UDS `SO_PEERCRED` da CLI `orq-aviso` acoplado ao SQLite (`C6-14.2`).
    pub async fn executar_orq_aviso_uds(
        &self,
        payload_bytes: &[u8],
        peer: &CredencialPeerUds,
        identidade: &IdentidadePeerUds,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6> {
        let validada = match validar_chamada_orq_aviso(payload_bytes, peer, identidade, redator) {
            Ok(v) => v,
            Err(err) => {
                if err.registrar_auditoria {
                    let detalhe_rec =
                        json!({ "uid_peer": peer.uid_peer, "pid_peer": peer.pid_peer });
                    let _ = self
                        .registrar_auditoria(
                            &EntradaAuditoriaC6 {
                                email: "uds",
                                via: "orq-aviso",
                                acao: "orq_aviso.recusado",
                                alvo: &err.codigo,
                                detalhe_json: &detalhe_rec,
                                em_s: agora_s,
                            },
                            redator,
                        )
                        .await;
                }
                return Err(err.into());
            }
        };

        let origem_tipo = match validada.categoria {
            CategoriaOrqAviso::Rotina => "rotina",
            CategoriaOrqAviso::Script => "script",
            CategoriaOrqAviso::Sistema => "sistema",
            CategoriaOrqAviso::Seguranca => "seguranca",
            CategoriaOrqAviso::App => "app",
        };
        self.emitir_aviso(
            &NovoAvisoC6 {
                destinatario: validada.destinatario,
                area_id: validada.area_id,
                origem_tipo: origem_tipo.to_owned(),
                origem_id: validada.chave_taxa,
                categoria_push: "aviso".to_owned(),
                gravidade: validada.gravidade,
                chave_dedupe: validada.chave_dedupe,
                titulo: validada.texto.titulo,
                detalhe: validada.texto.detalhe,
                rota_destino: validada.rota_destino,
                silencioso: validada.silencioso,
                origem_taxa: Some(validada.origem_taxa),
                agora_s,
            },
            redator,
        )
        .await
    }
}

async fn validar_elegibilidade_item_tx(
    conn: &mut SqliteConnection,
    item: &ItemAgendaRegistro,
) -> Result<(), ErroRepositorioC6> {
    if item.dono_motor != DonoMotor::Novo {
        return Err(ErroRepositorioC6::conflito(
            "agenda.dono_motor_nao_novo",
            "Item não pertence ao novo motor de agendamento.",
        )
        .com_regra("C6-07.3"));
    }
    if !item.ligada
        || !matches!(
            item.suspensa_por,
            MotivoSuspensaoItem::Nenhum | MotivoSuspensaoItem::Freio
        )
    {
        return Err(ErroRepositorioC6::conflito(
            "agenda.item_suspenso_ou_desligado",
            "Item desligado ou suspenso não é elegível para disparo.",
        )
        .com_regra("C6-05.4"));
    }

    let conta =
        validar_titular_e_area_escrita_tx(&mut *conn, &item.pessoa, item.area_id.as_deref())
            .await?;

    // Revalidação obrigatória de isolamento de nó `A7` no instante do disparo (`C6-05.4`, `C6-23`).
    if let Some(ref no_id) = item.no_id {
        let titular = TitularEsperaNo {
            pessoa: conta.pessoa,
            papel: parse_papel_global(&conta.papel)?,
            estado_conta: parse_estado_conta(&conta.estado)?,
            escopo_acesso: parse_escopo_acesso(&conta.escopo_acesso)?,
            usuario_so: conta.usuario_so,
        };
        let no_info = carregar_no_pareado_info_tx(&mut *conn, no_id, true).await?;
        validar_isolamento_no_a7(&titular, no_info.as_ref())?;
    }

    Ok(())
}

struct AvisoPreparadoTx {
    rota_validada: String,
    titulo: String,
    detalhe: String,
    sinais_json: String,
    eh_rotina_ou_script: bool,
    eh_critico: bool,
}

fn preparar_emissao_aviso(
    req: &NovoAvisoC6,
    redator: &RedatorSegredos,
) -> Result<AvisoPreparadoTx, ErroRepositorioC6> {
    validar_timestamp(req.agora_s, "agora_s")?;
    if !matches!(
        req.origem_tipo.as_str(),
        "rotina" | "script" | "sistema" | "seguranca" | "app" | "pessoa" | "limite" | "espera_no"
    ) {
        return Err(ErroRepositorioC6::invalido(
            "aviso.origem_tipo_invalido",
            "origem_tipo fora da lista fechada de avisos_central.",
        ));
    }
    if !matches!(
        req.categoria_push.as_str(),
        "duvida" | "permissao" | "aviso" | "entrega"
    ) {
        return Err(ErroRepositorioC6::invalido(
            "aviso.categoria_push_invalida",
            "categoria_push deve ser duvida, permissao, aviso ou entrega.",
        ));
    }

    let rota_validada = match &req.rota_destino {
        Some(r) if !r.is_empty() => validar_rota_destino(r)?,
        _ => String::new(),
    };
    if !req.chave_dedupe.is_empty() {
        if req.chave_dedupe.chars().count() > 128 || req.chave_dedupe.len() > 128 {
            return Err(ErroRepositorioC6::invalido(
                "aviso.chave_dedupe_muito_longa",
                "chave_dedupe excede 128 caracteres.",
            ));
        }
        garantir_sem_m73_nem_controle(&req.chave_dedupe, "chave_dedupe")?;
        if req
            .chave_dedupe
            .trim()
            .to_ascii_lowercase()
            .starts_with("supressao:")
        {
            return Err(ErroRepositorioC6::invalido(
                "aviso.chave_dedupe_reservada",
                "Prefixo 'supressao:' em chave_dedupe é reservado ao controle interno de taxa.",
            )
            .com_regra("C6-17.2"));
        }
        if req.chave_dedupe.starts_with("rede.") {
            let _ = validar_chave_dedupe_rede(&req.chave_dedupe)?;
        }
    }

    let texto = preparar_texto_aviso(&req.titulo, &req.detalhe, redator)?;
    let sinais_json = serializar_json(&texto.sinais_texto)?;
    Ok(AvisoPreparadoTx {
        rota_validada,
        titulo: texto.titulo,
        detalhe: texto.detalhe,
        sinais_json,
        eh_rotina_ou_script: matches!(req.origem_tipo.as_str(), "rotina" | "script"),
        eh_critico: req.gravidade == GravidadeAviso::Critico,
    })
}

async fn emitir_aviso_tx(
    conn: &mut SqliteConnection,
    req: &NovoAvisoC6,
    redator: &RedatorSegredos,
) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6> {
    let preparado = preparar_emissao_aviso(req, redator)?;
    emitir_aviso_preparado_tx(conn, req, &preparado).await
}

async fn emitir_aviso_preparado_tx(
    conn: &mut SqliteConnection,
    req: &NovoAvisoC6,
    prep: &AvisoPreparadoTx,
) -> Result<ResultadoEmissaoAvisoC6, ErroRepositorioC6> {
    // Valida destinatário ativo e allowlist de `so_apps` (`app`, `sistema`, `seguranca`, `C6-16`).
    let conta = carregar_conta_basica_tx(&mut *conn, &req.destinatario).await?;
    if conta.estado != "ativa" {
        return Err(ErroRepositorioC6::proibido(
            "conta.inativa",
            "Conta inativa não pode receber ou operar avisos.",
        )
        .com_regra("C6-05.4"));
    }
    if conta.escopo_acesso == "so_apps"
        && !matches!(req.origem_tipo.as_str(), "app" | "sistema" | "seguranca")
    {
        return Err(ErroRepositorioC6::somente_apps());
    }

    // 1. Deduplicação em `6 h` para aviso não lido com a mesma tupla (`C6-17.1`).
    if !req.chave_dedupe.is_empty() {
        let corte_dedupe = req.agora_s.saturating_sub(JANELA_DEDUPE_AVISO_S);
        let existente: Option<AvisoCentralRow> = sqlx::query_as(
            "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                    categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                    rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                    ultimo_push_em, criado_em, atualizado_em \
               FROM avisos_central \
              WHERE destinatario = ?1 \
                AND origem_tipo = ?2 \
                AND origem_id = ?3 \
                AND chave_dedupe = ?4 \
                AND lido_em IS NULL \
                AND atualizado_em >= ?5 \
                AND atualizado_em <= ?6 \
              ORDER BY atualizado_em DESC \
              LIMIT 1",
        )
        .bind(&req.destinatario)
        .bind(&req.origem_tipo)
        .bind(&req.origem_id)
        .bind(&req.chave_dedupe)
        .bind(corte_dedupe)
        .bind(req.agora_s)
        .fetch_optional(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        if let Some(prev) = existente {
            let em_cooldown = push_em_cooldown(prev.ultimo_push_em, req.agora_s);
            let suprimido_silencio = req.silencioso
                || push_suprimido_por_preferencia_tx(
                    conn,
                    &req.destinatario,
                    &req.categoria_push,
                    req.gravidade,
                    req.agora_s,
                )
                .await?;
            let enviar_push = !em_cooldown && !suprimido_silencio;
            let novo_ultimo_push = if enviar_push {
                Some(req.agora_s)
            } else {
                prev.ultimo_push_em
            };

            let atualizado_row: AvisoCentralRow = sqlx::query_as(
                "UPDATE avisos_central \
                    SET ocorrencias = ocorrencias + 1, \
                        detalhe = ?1, \
                        sinais_texto_json = ?2, \
                        ultimo_push_em = ?3, \
                        atualizado_em = ?4 \
                  WHERE id = ?5 \
                 RETURNING id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                    categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                    rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                    ultimo_push_em, criado_em, atualizado_em",
            )
            .bind(&prep.detalhe)
            .bind(&prep.sinais_json)
            .bind(novo_ultimo_push)
            .bind(req.agora_s)
            .bind(&prev.id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let aviso = AvisoCentralRegistro::try_from(atualizado_row)?;
            let contadores = carregar_contadores_avisos_tx(conn, &req.destinatario).await?;
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: "",
                    area_id: aviso.area_id.as_deref().unwrap_or(""),
                    pessoa: &aviso.destinatario,
                    nome: "aviso.atualizado",
                    payload: &json!({
                        "aviso_id": aviso.id,
                        "ref_push": aviso.ref_push,
                        "origem_tipo": aviso.origem_tipo,
                        "gravidade": aviso.gravidade.as_str(),
                        "titulo": aviso.titulo,
                        "ocorrencias": aviso.ocorrencias,
                        "area_id": aviso.area_id,
                    }),
                    criado_em: req.agora_s,
                },
            )
            .await?;

            let push_neutro = enviar_push.then(|| EnvelopePushNeutro {
                ref_opaca: aviso.ref_push.clone(),
                cat: aviso.categoria_push.clone(),
                n: contadores.nao_lidos_total,
            });
            return Ok(ResultadoEmissaoAvisoC6::Aceito {
                aviso: Box::new(aviso),
                deduplicado: true,
                contadores,
                push_neutro,
                push_em_cooldown: em_cooldown,
                push_suprimido_silencio: suprimido_silencio,
            });
        }
    }

    // 2. Limite de taxa por origem (`C6-17.2`): 10/h (rajada 3) rotina/script ou 60/h CLI/app.
    if let Some(origem_taxa) = req.origem_taxa {
        let corte_hora = req.agora_s.saturating_sub(JANELA_RATE_LIMIT_AVISOS_S);
        let por_origem_global = matches!(
            origem_taxa,
            OrigemTaxaAviso::CliOrqAviso | OrigemTaxaAviso::AppHospedado
        );
        let chave_supressao = if por_origem_global {
            format!("supressao:origem:{}", req.origem_id)
        } else {
            format!("supressao:{}:{}", req.origem_tipo, req.origem_id)
        };

        struct TsRow {
            criado_em: i64,
        }
        impl_from_row_sqlite!(TsRow { criado_em });

        // `CliOrqAviso`/`AppHospedado` contabiliza por `origem_id` globalmente (sem segmentar
        // por `destinatario` nem `origem_tipo`), impedindo bypass de `60/h`. Exclui somente
        // o aviso interno de supressão (`origem_tipo = 'sistema'` + `supressao:%`).
        let recentes: Vec<TsRow> = if por_origem_global {
            sqlx::query_as(
                "SELECT criado_em FROM avisos_central \
                  WHERE origem_id = ?1 \
                    AND NOT (origem_tipo = 'sistema' AND chave_dedupe LIKE 'supressao:%') \
                    AND criado_em > ?2 \
                    AND criado_em <= ?3 \
                  ORDER BY criado_em ASC",
            )
            .bind(&req.origem_id)
            .bind(corte_hora)
            .bind(req.agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
        } else {
            sqlx::query_as(
                "SELECT criado_em FROM avisos_central \
                  WHERE origem_tipo = ?1 \
                    AND origem_id = ?2 \
                    AND NOT (origem_tipo = 'sistema' AND chave_dedupe LIKE 'supressao:%') \
                    AND criado_em > ?3 \
                    AND criado_em <= ?4 \
                  ORDER BY criado_em ASC",
            )
            .bind(&req.origem_tipo)
            .bind(&req.origem_id)
            .bind(corte_hora)
            .bind(req.agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
        };
        let hist_ts: Vec<i64> = recentes.into_iter().map(|r| r.criado_em).collect();

        let ultima_supressao: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(atualizado_em) FROM avisos_central \
              WHERE destinatario = ?1 AND chave_dedupe = ?2",
        )
        .bind(&req.destinatario)
        .bind(&chave_supressao)
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        if let DecisaoTaxaAviso::Limitado {
            retry_after_s,
            emitir_aviso_supressao,
            status_http,
            codigo_saida_cli,
        } = avaliar_taxa_aviso(origem_taxa, &hist_ts, ultima_supressao, req.agora_s)
        {
            if emitir_aviso_supressao {
                let sup_id = gerar_id_c6("avsup")?;
                let sup_ref = gerar_ref_push()?;
                let sup_titulo = "Avisos repetidos foram temporariamente suprimidos";
                sqlx::query(
                    "INSERT INTO avisos_central ( \
                        id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                        categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                        rota_destino, sinais_texto_json, ocorrencias, criado_em, atualizado_em \
                     ) VALUES ( \
                        ?1, ?2, ?3, ?4, 'sistema', ?5, \
                        'aviso', 'atencao', ?6, \
                        ?7, \
                        'Limite de taxa por origem atingido; novos avisos serão retomados após a janela.', \
                        '', '[]', 1, ?8, ?8 \
                     )",
                )
                .bind(&sup_id)
                .bind(&sup_ref)
                .bind(&req.destinatario)
                .bind(&req.area_id)
                .bind(&req.origem_id)
                .bind(&chave_supressao)
                .bind(sup_titulo)
                .bind(req.agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                let _ = incrementar_contadores_aviso_tx(
                    &mut *conn,
                    &req.destinatario,
                    false,
                    false,
                    req.agora_s,
                )
                .await?;

                podar_avisos_lidos_antigos_tx(&mut *conn, &req.destinatario).await?;

                let _ = enfileirar_outbox_tx(
                    &mut *conn,
                    &NovoEventoOutbox {
                        sessao_id: "",
                        no_id: "",
                        area_id: req.area_id.as_deref().unwrap_or(""),
                        pessoa: &req.destinatario,
                        nome: "aviso.criado",
                        payload: &json!({
                            "aviso_id": sup_id,
                            "ref_push": sup_ref,
                            "origem_tipo": "sistema",
                            "gravidade": "atencao",
                            "titulo": sup_titulo,
                            "ocorrencias": 1,
                            "area_id": req.area_id,
                        }),
                        criado_em: req.agora_s,
                    },
                )
                .await?;
            }
            return Ok(ResultadoEmissaoAvisoC6::Limitado {
                retry_after_s,
                aviso_supressao_emitido: emitir_aviso_supressao,
                status_http,
                codigo_saida_cli,
            });
        }
    }

    // 3. Inserção canônica + contadores mantidos na escrita + Push Neutro + outbox CM-2.4.
    let aviso_id = gerar_id_c6("aviso")?;
    let ref_push = gerar_ref_push()?;
    let suprimido_silencio = req.silencioso
        || push_suprimido_por_preferencia_tx(
            conn,
            &req.destinatario,
            &req.categoria_push,
            req.gravidade,
            req.agora_s,
        )
        .await?;
    let ultimo_push_em = (!suprimido_silencio).then_some(req.agora_s);

    let inserido_row: AvisoCentralRow = sqlx::query_as(
        "INSERT INTO avisos_central ( \
            id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
            ultimo_push_em, criado_em, atualizado_em \
         ) VALUES ( \
            ?1, ?2, ?3, ?4, ?5, ?6, \
            ?7, ?8, ?9, ?10, ?11, \
            ?12, ?13, 1, NULL, \
            ?14, ?15, ?15 \
         ) \
         RETURNING id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
            categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
            rota_destino, sinais_texto_json, ocorrencias, lido_em, \
            ultimo_push_em, criado_em, atualizado_em",
    )
    .bind(&aviso_id)
    .bind(&ref_push)
    .bind(&req.destinatario)
    .bind(&req.area_id)
    .bind(&req.origem_tipo)
    .bind(&req.origem_id)
    .bind(&req.categoria_push)
    .bind(req.gravidade.as_str())
    .bind(&req.chave_dedupe)
    .bind(&prep.titulo)
    .bind(&prep.detalhe)
    .bind(&prep.rota_validada)
    .bind(&prep.sinais_json)
    .bind(ultimo_push_em)
    .bind(req.agora_s)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    let contadores = incrementar_contadores_aviso_tx(
        conn,
        &req.destinatario,
        prep.eh_rotina_ou_script,
        prep.eh_critico,
        req.agora_s,
    )
    .await?;

    // Retenção: mantém até 200 avisos ativos podando lidos mais antigos acima dos 100 recentes (`C6-16.4`).
    podar_avisos_lidos_antigos_tx(conn, &req.destinatario).await?;

    let aviso = AvisoCentralRegistro::try_from(inserido_row)?;
    let _ = enfileirar_outbox_tx(
        conn,
        &NovoEventoOutbox {
            sessao_id: "",
            no_id: "",
            area_id: aviso.area_id.as_deref().unwrap_or(""),
            pessoa: &aviso.destinatario,
            nome: "aviso.criado",
            payload: &json!({
                "aviso_id": aviso.id,
                "ref_push": aviso.ref_push,
                "origem_tipo": aviso.origem_tipo,
                "gravidade": aviso.gravidade.as_str(),
                "titulo": aviso.titulo,
                "ocorrencias": aviso.ocorrencias,
                "area_id": aviso.area_id,
            }),
            criado_em: req.agora_s,
        },
    )
    .await?;

    let push_neutro = (!suprimido_silencio).then(|| EnvelopePushNeutro {
        ref_opaca: aviso.ref_push.clone(),
        cat: aviso.categoria_push.clone(),
        n: contadores.nao_lidos_total,
    });

    Ok(ResultadoEmissaoAvisoC6::Aceito {
        aviso: Box::new(aviso),
        deduplicado: false,
        contadores,
        push_neutro,
        push_em_cooldown: false,
        push_suprimido_silencio: suprimido_silencio,
    })
}

async fn carregar_contadores_avisos_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<ContadoresAvisos, ErroRepositorioC6> {
    let row: Option<ContadoresAvisosRow> = sqlx::query_as(
        "SELECT nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em \
           FROM avisos_contadores WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(row.map(ContadoresAvisos::from).unwrap_or_default())
}

async fn incrementar_contadores_aviso_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    eh_rotina: bool,
    eh_critico: bool,
    agora_s: i64,
) -> Result<ContadoresAvisos, ErroRepositorioC6> {
    let inc_rot = i64::from(eh_rotina);
    let inc_crit = i64::from(eh_critico);
    let row: ContadoresAvisosRow = sqlx::query_as(
        "INSERT INTO avisos_contadores ( \
            pessoa, nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em \
         ) VALUES (?1, 1, ?2, ?3, ?4) \
         ON CONFLICT(pessoa) DO UPDATE SET \
            nao_lidos_total = avisos_contadores.nao_lidos_total + 1, \
            nao_lidos_rotinas = avisos_contadores.nao_lidos_rotinas + excluded.nao_lidos_rotinas, \
            nao_lidos_criticos = avisos_contadores.nao_lidos_criticos + excluded.nao_lidos_criticos, \
            atualizado_em = excluded.atualizado_em \
         RETURNING nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em",
    )
    .bind(pessoa)
    .bind(inc_rot)
    .bind(inc_crit)
    .bind(agora_s)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(ContadoresAvisos::from(row))
}

async fn decrementar_contadores_aviso_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    dec_total: i64,
    dec_rotinas: i64,
    dec_criticos: i64,
    agora_s: i64,
) -> Result<ContadoresAvisos, ErroRepositorioC6> {
    let row: ContadoresAvisosRow = sqlx::query_as(
        "INSERT INTO avisos_contadores ( \
            pessoa, nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em \
         ) VALUES (?1, 0, 0, 0, ?5) \
         ON CONFLICT(pessoa) DO UPDATE SET \
            nao_lidos_total = MAX(0, avisos_contadores.nao_lidos_total - ?2), \
            nao_lidos_rotinas = MAX(0, avisos_contadores.nao_lidos_rotinas - ?3), \
            nao_lidos_criticos = MAX(0, avisos_contadores.nao_lidos_criticos - ?4), \
            atualizado_em = ?5 \
         RETURNING nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em",
    )
    .bind(pessoa)
    .bind(dec_total.max(0))
    .bind(dec_rotinas.max(0))
    .bind(dec_criticos.max(0))
    .bind(agora_s)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(ContadoresAvisos::from(row))
}

async fn reconciliar_contadores_avisos_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    agora_s: i64,
) -> Result<ContadoresAvisos, ErroRepositorioC6> {
    let (total, rotinas, criticos): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), \
                COALESCE(SUM(CASE WHEN origem_tipo IN ('rotina', 'script') THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN gravidade = 'critico' THEN 1 ELSE 0 END), 0) \
           FROM avisos_central \
          WHERE destinatario = ?1 AND lido_em IS NULL",
    )
    .bind(pessoa)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    let row: ContadoresAvisosRow = sqlx::query_as(
        "INSERT INTO avisos_contadores ( \
            pessoa, nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em \
         ) VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(pessoa) DO UPDATE SET \
            nao_lidos_total = excluded.nao_lidos_total, \
            nao_lidos_rotinas = excluded.nao_lidos_rotinas, \
            nao_lidos_criticos = excluded.nao_lidos_criticos, \
            atualizado_em = excluded.atualizado_em \
         RETURNING nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em",
    )
    .bind(pessoa)
    .bind(total.max(0))
    .bind(rotinas.max(0))
    .bind(criticos.max(0))
    .bind(agora_s)
    .fetch_one(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(ContadoresAvisos::from(row))
}

/// Fecha (marca `lido_em` e atualiza `avisos_contadores` + `leitura.atualizada`) avisos abertos
/// de uma rotina/script cujo `chave_dedupe` começa com algum dos prefixos informados.
async fn fechar_avisos_por_prefixo_tx(
    conn: &mut SqliteConnection,
    destinatario: &str,
    origem_id: &str,
    prefixos: &[&str],
    agora_s: i64,
) -> Result<u64, ErroRepositorioC6> {
    if prefixos.is_empty() {
        return Ok(0);
    }
    let abertos: Vec<AvisoCentralRow> = sqlx::query_as(
        "SELECT id, ref_push, destinatario, area_id, origem_tipo, origem_id, \
                categoria_push, gravidade, chave_dedupe, titulo, detalhe, \
                rota_destino, sinais_texto_json, ocorrencias, lido_em, \
                ultimo_push_em, criado_em, atualizado_em \
           FROM avisos_central \
          WHERE destinatario = ?1 \
            AND origem_id = ?2 \
            AND lido_em IS NULL",
    )
    .bind(destinatario)
    .bind(origem_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    let mut total_dec = 0i64;
    let mut rotinas_dec = 0i64;
    let mut criticos_dec = 0i64;

    for av in abertos {
        if !prefixos.iter().any(|p| av.chave_dedupe.starts_with(p)) {
            continue;
        }
        let afetadas = sqlx::query(
            "UPDATE avisos_central \
                SET lido_em = ?1, atualizado_em = MAX(atualizado_em, ?1) \
              WHERE id = ?2 AND destinatario = ?3 AND lido_em IS NULL",
        )
        .bind(agora_s)
        .bind(&av.id)
        .bind(destinatario)
        .execute(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?
        .rows_affected();
        if afetadas == 1 {
            total_dec += 1;
            if matches!(av.origem_tipo.as_str(), "rotina" | "script") {
                rotinas_dec += 1;
            }
            if av.gravidade == "critico" {
                criticos_dec += 1;
            }
        }
    }

    if total_dec > 0 {
        let contadores = decrementar_contadores_aviso_tx(
            conn,
            destinatario,
            total_dec,
            rotinas_dec,
            criticos_dec,
            agora_s,
        )
        .await?;
        let _ = enfileirar_outbox_tx(
            conn,
            &NovoEventoOutbox {
                sessao_id: "",
                no_id: "",
                area_id: "",
                pessoa: destinatario,
                nome: "leitura.atualizada",
                payload: &json!({
                    "recurso_tipo": "aviso",
                    "marcados_qtd": total_dec,
                    "nao_lidos_total": contadores.nao_lidos_total,
                }),
                criado_em: agora_s,
            },
        )
        .await?;
    }

    Ok(u64::try_from(total_dec).unwrap_or(0))
}

async fn fechar_avisos_falha_tx(
    conn: &mut SqliteConnection,
    destinatario: &str,
    item_id: &str,
    agora_s: i64,
) -> Result<u64, ErroRepositorioC6> {
    fechar_avisos_por_prefixo_tx(conn, destinatario, item_id, &["agenda.falha:"], agora_s).await
}

async fn fechar_avisos_freio_tx(
    conn: &mut SqliteConnection,
    destinatario: &str,
    item_id: &str,
    agora_s: i64,
) -> Result<u64, ErroRepositorioC6> {
    fechar_avisos_por_prefixo_tx(
        conn,
        destinatario,
        item_id,
        &["agenda.freio:pausa:", "agenda.falha:"],
        agora_s,
    )
    .await
}

fn escapar_like_prefixo(prefixo: &str) -> String {
    let mut out = String::with_capacity(prefixo.len() + 4);
    for ch in prefixo.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

async fn push_suprimido_por_preferencia_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    categoria_push: &str,
    gravidade: GravidadeAviso,
    agora_s: i64,
) -> Result<bool, ErroRepositorioC6> {
    let pref: Option<PushPreferenciasRow> = sqlx::query_as(
        "SELECT duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min, fuso_iana \
           FROM push_preferencias WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;

    let Some(p) = pref else {
        return Ok(false);
    };
    let categoria_ativa = match categoria_push {
        "duvida" => p.duvida != 0,
        "permissao" => p.permissao != 0,
        "entrega" => p.entrega != 0,
        _ => p.aviso != 0,
    };
    if !categoria_ativa {
        return Ok(true);
    }

    // Janela de silêncio furada exclusivamente por `gravidade == 'critico'` (`C6-16.2`).
    if gravidade == GravidadeAviso::Critico {
        return Ok(false);
    }
    if let (Some(ini), Some(fim)) = (p.silencio_inicio_min, p.silencio_fim_min) {
        let min_do_dia = minuto_do_dia_em_fuso(agora_s, &p.fuso_iana);
        let em_silencio = if ini <= fim {
            min_do_dia >= ini && min_do_dia < fim
        } else {
            min_do_dia >= ini || min_do_dia < fim
        };
        if em_silencio {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Calcula o minuto local do dia (`0..1440`) aplicando `fuso_iana` sem dependências externas:
/// 1. tenta resolver via TZif v2/v3 do sistema (`/usr/share/zoneinfo/<fuso>`, validado contra travessia);
/// 2. recorre à tabela determinística de fusos fixos (`UTC`, fusos do Brasil / Cone Sul, `Etc/GMT±N`, `±HH:MM`).
fn minuto_do_dia_em_fuso(agora_s: i64, fuso_iana: &str) -> i64 {
    let fuso = fuso_iana.trim();
    let offset_s = resolver_offset_fuso_s(agora_s, fuso);
    agora_s
        .saturating_add(offset_s)
        .div_euclid(60)
        .rem_euclid(1_440)
}

fn resolver_offset_fuso_s(agora_s: i64, fuso: &str) -> i64 {
    #[cfg(unix)]
    {
        let tzif = carregar_tzif_unix(fuso);
        resolver_offset_fuso_com_tzif_s(agora_s, fuso, tzif.as_deref())
    }
    #[cfg(not(unix))]
    {
        resolver_offset_fuso_estatico_s(fuso)
    }
}

#[cfg(unix)]
fn resolver_offset_fuso_com_tzif_s(agora_s: i64, fuso: &str, tzif: Option<&[u8]>) -> i64 {
    if fuso.is_empty() || matches!(fuso, "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Z") {
        return 0;
    }
    if let Some(off) = parse_offset_fixo_ou_etc_gmt(fuso) {
        return off;
    }
    if let Some(bytes) = tzif
        && let Some(off) = parse_tzif_offset_s(bytes, agora_s)
    {
        return off;
    }
    resolver_offset_fuso_estatico_s(fuso)
}

fn resolver_offset_fuso_estatico_s(fuso: &str) -> i64 {
    if fuso.is_empty() || matches!(fuso, "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Z") {
        return 0;
    }
    if let Some(off) = parse_offset_fixo_ou_etc_gmt(fuso) {
        return off;
    }
    match fuso {
        "America/Sao_Paulo"
        | "America/Fortaleza"
        | "America/Recife"
        | "America/Belem"
        | "America/Bahia"
        | "America/Maceio"
        | "America/Araguaina"
        | "America/Santarem"
        | "America/Argentina/Buenos_Aires"
        | "America/Montevideo" => -3 * 3_600,
        "America/Manaus"
        | "America/Cuiaba"
        | "America/Campo_Grande"
        | "America/Porto_Velho"
        | "America/Boa_Vista" => -4 * 3_600,
        "America/Rio_Branco" | "America/Eirunepe" => -5 * 3_600,
        "America/Noronha" => -2 * 3_600,
        "Europe/Lisbon" | "Europe/London" => 0,
        "Europe/Madrid" | "Europe/Paris" | "Europe/Berlin" => 3_600,
        "Asia/Tokyo" => 9 * 3_600,
        _ => 0,
    }
}

fn parse_offset_fixo_ou_etc_gmt(fuso: &str) -> Option<i64> {
    // POSIX `Etc/GMT+3` significa UTC-3; `Etc/GMT-3` significa UTC+3.
    if let Some(resto) = fuso.strip_prefix("Etc/GMT") {
        let b = resto.as_bytes();
        let (sinal, digitos) = match b.first().copied() {
            Some(b'+') => (-1i64, &resto[1..]),
            Some(b'-') => (1i64, &resto[1..]),
            _ => return None,
        };
        let horas: i64 = digitos.parse().ok()?;
        if (0..=14).contains(&horas) {
            return Some(sinal * horas * 3_600);
        }
        return None;
    }
    // Offset explícito `±HH:MM`.
    let b = fuso.as_bytes();
    if b.len() == 6 && (b[0] == b'+' || b[0] == b'-') && b[3] == b':' {
        let sinal = if b[0] == b'+' { 1i64 } else { -1i64 };
        let h: i64 = fuso.get(1..3)?.parse().ok()?;
        let m: i64 = fuso.get(4..6)?.parse().ok()?;
        if (0..=14).contains(&h) && (0..=59).contains(&m) {
            return Some(sinal * (h * 3_600 + m * 60));
        }
    }
    None
}

#[cfg(unix)]
fn carregar_tzif_unix(fuso: &str) -> Option<Vec<u8>> {
    if fuso.is_empty()
        || matches!(fuso, "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Z")
        || parse_offset_fixo_ou_etc_gmt(fuso).is_some()
        || validar_fuso_iana(fuso).is_err()
        || fuso.starts_with('/')
        || fuso.contains("..")
        || fuso.contains('\\')
        || fuso.contains('\0')
    {
        return None;
    }
    let caminho = Path::new("/usr/share/zoneinfo").join(fuso);
    let meta = std::fs::metadata(&caminho).ok()?;
    if !meta.is_file() || meta.len() > 65_536 {
        return None;
    }
    std::fs::read(&caminho).ok()
}

#[cfg(unix)]
fn ler_u32_be(bytes: &[u8], off: usize) -> Option<usize> {
    let fatia = bytes.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = fatia.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(arr)).ok()
}

#[cfg(unix)]
fn ler_i32_be(bytes: &[u8], off: usize) -> Option<i32> {
    let fatia = bytes.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = fatia.try_into().ok()?;
    Some(i32::from_be_bytes(arr))
}

#[cfg(unix)]
fn ler_i64_be(bytes: &[u8], off: usize) -> Option<i64> {
    let fatia = bytes.get(off..off.checked_add(8)?)?;
    let arr: [u8; 8] = fatia.try_into().ok()?;
    Some(i64::from_be_bytes(arr))
}

/// Parser puro e seguro de TZif v2/v3 (RFC 8536) devolvendo `utoff` em segundos para `agora_s`.
#[cfg(unix)]
fn parse_tzif_offset_s(bytes: &[u8], agora_s: i64) -> Option<i64> {
    if bytes.get(0..4) != Some(b"TZif") {
        return None;
    }
    let ver = *bytes.get(4)?;
    let v1_isut = ler_u32_be(bytes, 20)?;
    let v1_isstd = ler_u32_be(bytes, 24)?;
    let v1_leap = ler_u32_be(bytes, 28)?;
    let v1_time = ler_u32_be(bytes, 32)?;
    let v1_type = ler_u32_be(bytes, 36)?;
    let v1_char = ler_u32_be(bytes, 40)?;

    // Em TZif v2/v3 usamos o segundo bloco (64-bit) para cobrir timestamps além de 2038.
    let (hdr_off, tam_tempo) = if ver == b'2' || ver == b'3' {
        let corpo_v1 = v1_time
            .checked_mul(5)?
            .checked_add(v1_type.checked_mul(6)?)?
            .checked_add(v1_char)?
            .checked_add(v1_leap.checked_mul(8)?)?
            .checked_add(v1_isstd)?
            .checked_add(v1_isut)?;
        let off2 = 44usize.checked_add(corpo_v1)?;
        if bytes.get(off2..off2.checked_add(4)?) != Some(b"TZif") {
            return None;
        }
        (off2, 8usize)
    } else {
        (0usize, 4usize)
    };

    let n_time = ler_u32_be(bytes, hdr_off.checked_add(32)?)?;
    let n_type = ler_u32_be(bytes, hdr_off.checked_add(36)?)?;
    if n_type == 0 {
        return None;
    }

    let inicio_tempos = hdr_off.checked_add(44)?;
    let inicio_indices = inicio_tempos.checked_add(n_time.checked_mul(tam_tempo)?)?;
    let inicio_tipos = inicio_indices.checked_add(n_time)?;

    let mut transicoes = Vec::with_capacity(n_time);
    for i in 0..n_time {
        let pos = inicio_tempos.checked_add(i.checked_mul(tam_tempo)?)?;
        let ts = if tam_tempo == 8 {
            ler_i64_be(bytes, pos)?
        } else {
            i64::from(ler_i32_be(bytes, pos)?)
        };
        transicoes.push(ts);
    }

    let tipo_idx = if transicoes.is_empty() {
        0usize
    } else {
        let pos = transicoes.partition_point(|&t| t <= agora_s);
        if pos == 0 {
            0usize
        } else {
            usize::from(*bytes.get(inicio_indices.checked_add(pos - 1)?)?)
        }
    };
    if tipo_idx >= n_type {
        return None;
    }
    let off_tipo = inicio_tipos.checked_add(tipo_idx.checked_mul(6)?)?;
    let utoff = ler_i32_be(bytes, off_tipo)?;
    Some(i64::from(utoff))
}

async fn podar_avisos_lidos_antigos_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<(), ErroRepositorioC6> {
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central WHERE destinatario = ?1")
            .bind(pessoa)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

    if total <= MAX_AVISOS_ATIVOS_POR_PESSOA {
        return Ok(());
    }
    let excedente = total.saturating_sub(MAX_AVISOS_ATIVOS_POR_PESSOA);
    sqlx::query(
        "DELETE FROM avisos_central \
          WHERE id IN ( \
              SELECT id FROM avisos_central \
               WHERE destinatario = ?1 \
                 AND lido_em IS NOT NULL \
                 AND id NOT IN ( \
                     SELECT id FROM avisos_central \
                      WHERE destinatario = ?1 \
                      ORDER BY atualizado_em DESC, criado_em DESC, id DESC \
                      LIMIT ?2 \
                 ) \
               ORDER BY atualizado_em ASC, criado_em ASC, id ASC \
               LIMIT ?3 \
          )",
    )
    .bind(pessoa)
    .bind(MIN_AVISOS_RECENTES_SINO)
    .bind(excedente)
    .execute(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    Ok(())
}

impl RepositorioC6 {
    // -------------------------------------------------------------------------
    // Grupo 5 — Cotas `(conta, grupo_cota)`, Restrições de Modelo e
    // `GET /api/v1/agentes/limites` (`C6-19..C6-22`, `EP10-13`, `EP12-05`)
    // -------------------------------------------------------------------------

    /// Atualiza ou cria linha em `agentes_cotas_estado` sem `INSERT OR REPLACE` e sem tocar
    /// `estado_conta`/`apelido_conta` no `DO UPDATE SET` (`C6-19.2`, `EP10-13`, `EP12-05`),
    /// aplicando reconciliação estrita por janela (`5h` vs `semanal` vs `limitado_janela_desconhecida`)
    /// e antecipação coerente de `agenda_esperas_limite` quando o grupo volta a ficar livre (`C6-21.1`).
    pub async fn registrar_evento_cota(
        &self,
        ev: &AtualizacaoCotaGrupoC6,
    ) -> Result<CotaGrupoRegistro, ErroRepositorioC6> {
        validar_timestamp(ev.agora_s, "agora_s")?;
        if !matches!(ev.escopo_conta.as_str(), "pessoal" | "time") {
            return Err(ErroRepositorioC6::invalido(
                "cota.escopo_invalido",
                "escopo_conta deve ser 'pessoal' ou 'time'.",
            ));
        }
        if (ev.escopo_conta == "pessoal") != ev.dono_pessoa.is_some() {
            return Err(ErroRepositorioC6::invalido(
                "cota.dono_incompativel",
                "Conta 'pessoal' exige dono_pessoa e conta 'time' exige dono_pessoa = None.",
            ));
        }
        let provedor = ev.provedor.trim().to_ascii_lowercase();
        let grupo_cota = ev.grupo_cota.trim().to_ascii_lowercase();
        if provedor.is_empty() || provedor.len() > 48 {
            return Err(ErroRepositorioC6::invalido(
                "cota.provedor_invalido",
                "provedor deve ter entre 1 e 48 caracteres.",
            ));
        }
        if grupo_cota.is_empty() || grupo_cota.len() > 48 {
            return Err(ErroRepositorioC6::invalido(
                "cota.grupo_invalido",
                "grupo_cota deve ter entre 1 e 48 caracteres.",
            ));
        }
        if ev.conta_id.is_empty() || ev.conta_id.len() > 64 {
            return Err(ErroRepositorioC6::invalido(
                "cota.conta_id_invalido",
                "conta_id deve ter entre 1 e 64 caracteres.",
            ));
        }

        tx_imediata!(&self.nucleo, |conn| {
            // Lê estado anterior (se existir) para aplicar reconciliação estrita por janela (`EP12-05`).
            let anterior: Option<CotaGrupoRow> = if ev.escopo_conta == "pessoal" {
                sqlx::query_as(
                    "SELECT id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                            apelido_conta, estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, \
                            uso_semanal_pct, volta_semanal_em, volta_efetiva_em, ultimo_erro_codigo, \
                            verificacao_reteste_em, medido_em, atualizado_em, fonte_ultima_marca, \
                            marca_erro_em, medido_5h_em, medido_semanal_em \
                       FROM agentes_cotas_estado \
                      WHERE escopo_conta = 'pessoal' \
                        AND dono_pessoa = ?1 AND provedor = ?2 AND conta_id = ?3 AND grupo_cota = ?4",
                )
                .bind(&ev.dono_pessoa)
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            } else {
                sqlx::query_as(
                    "SELECT id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                            apelido_conta, estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, \
                            uso_semanal_pct, volta_semanal_em, volta_efetiva_em, ultimo_erro_codigo, \
                            verificacao_reteste_em, medido_em, atualizado_em, fonte_ultima_marca, \
                            marca_erro_em, medido_5h_em, medido_semanal_em \
                       FROM agentes_cotas_estado \
                      WHERE escopo_conta = 'time' \
                        AND provedor = ?1 AND conta_id = ?2 AND grupo_cota = ?3",
                )
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            };

            let mut uso_5h_pct = anterior.as_ref().map_or(0.0, |a| a.uso_5h_pct);
            let mut volta_5h_em = anterior.as_ref().and_then(|a| a.volta_5h_em);
            let mut uso_semanal_pct = anterior.as_ref().map_or(0.0, |a| a.uso_semanal_pct);
            let mut volta_semanal_em = anterior.as_ref().and_then(|a| a.volta_semanal_em);
            let mut estado_grupo = anterior
                .as_ref()
                .map_or_else(|| "livre".to_owned(), |a| a.estado_grupo.clone());
            let mut volta_efetiva_em = anterior.as_ref().and_then(|a| a.volta_efetiva_em);
            let mut ultimo_erro_codigo = anterior
                .as_ref()
                .map_or_else(String::new, |a| a.ultimo_erro_codigo.clone());
            let mut fonte_ultima_marca = match &ev.evento {
                TipoEventoCotaC6::LeituraUso { .. } => "leitura_uso".to_owned(),
                _ => "erro_turno".to_owned(),
            };
            let fonte_anterior = anterior
                .as_ref()
                .map(|a| a.fonte_ultima_marca.as_str())
                .unwrap_or("erro_turno");
            let mut marca_erro_em = anterior.as_ref().and_then(|a| a.marca_erro_em);
            let mut medido_5h_em = anterior.as_ref().and_then(|a| a.medido_5h_em);
            let mut medido_semanal_em = anterior.as_ref().and_then(|a| a.medido_semanal_em);

            let estava_limitado =
                matches!(estado_grupo.as_str(), "limitado_5h" | "limitado_semanal");
            let mut reconciliou_para_livre = false;

            match &ev.evento {
                TipoEventoCotaC6::Limitado5h { volta_em } => {
                    let volta = volta_em.unwrap_or_else(|| ev.agora_s.saturating_add(3_600));
                    uso_5h_pct = 100.0;
                    volta_5h_em = Some(volta);
                    estado_grupo = "limitado_5h".to_owned();
                    volta_efetiva_em = Some(volta_semanal_em.map_or(volta, |vs| {
                        if uso_semanal_pct >= 100.0 {
                            vs.max(volta)
                        } else {
                            volta
                        }
                    }));
                    ultimo_erro_codigo = "limitado_5h".to_owned();
                    marca_erro_em = Some(ev.agora_s);
                }
                TipoEventoCotaC6::LimitadoSemanal { volta_em } => {
                    let volta = volta_em.unwrap_or_else(|| ev.agora_s.saturating_add(3_600));
                    uso_semanal_pct = 100.0;
                    volta_semanal_em = Some(volta);
                    estado_grupo = "limitado_semanal".to_owned();
                    volta_efetiva_em = Some(volta_5h_em.map_or(volta, |v5| {
                        if uso_5h_pct >= 100.0 {
                            v5.max(volta)
                        } else {
                            volta
                        }
                    }));
                    ultimo_erro_codigo = "limitado_semanal".to_owned();
                    marca_erro_em = Some(ev.agora_s);
                }
                TipoEventoCotaC6::LimitadoJanelaDesconhecida { volta_em } => {
                    let volta = volta_em.unwrap_or_else(|| ev.agora_s.saturating_add(3_600));
                    estado_grupo = "limitado_5h".to_owned();
                    volta_efetiva_em = Some(volta);
                    ultimo_erro_codigo = "limitado_janela_desconhecida".to_owned();
                    marca_erro_em = Some(ev.agora_s);
                }
                TipoEventoCotaC6::CreditoAparteGrupo => {
                    estado_grupo = "credito_aparte".to_owned();
                    volta_efetiva_em = None;
                    ultimo_erro_codigo = "credito_aparte".to_owned();
                    marca_erro_em = Some(ev.agora_s);
                }
                TipoEventoCotaC6::LeituraUso {
                    janela_semanal,
                    uso_pct,
                    volta_em,
                } => {
                    if !uso_pct.is_finite() || !(0.0..=100.0).contains(uso_pct) {
                        return Err(ErroRepositorioC6::invalido(
                            "cota.uso_pct_invalido",
                            "uso_pct deve estar entre 0.0 e 100.0.",
                        ));
                    }
                    if *janela_semanal {
                        uso_semanal_pct = *uso_pct;
                        volta_semanal_em = *volta_em;
                        medido_semanal_em = Some(ev.agora_s);
                    } else {
                        uso_5h_pct = *uso_pct;
                        volta_5h_em = *volta_em;
                        medido_5h_em = Some(ev.agora_s);
                    }

                    if *uso_pct >= 100.0 {
                        let volta = volta_em.unwrap_or_else(|| ev.agora_s.saturating_add(3_600));
                        if *janela_semanal {
                            estado_grupo = "limitado_semanal".to_owned();
                            volta_semanal_em = Some(volta);
                        } else if estado_grupo != "limitado_semanal" {
                            estado_grupo = "limitado_5h".to_owned();
                            volta_5h_em = Some(volta);
                        }
                        volta_efetiva_em = Some(match (volta_5h_em, volta_semanal_em) {
                            (Some(v5), Some(vs))
                                if uso_5h_pct >= 100.0 && uso_semanal_pct >= 100.0 =>
                            {
                                v5.max(vs)
                            }
                            (Some(v5), _) if uso_5h_pct >= 100.0 => v5,
                            (_, Some(vs)) if uso_semanal_pct >= 100.0 => vs,
                            _ => volta,
                        });
                    } else {
                        let marca_err = marca_erro_em.unwrap_or(i64::MIN);
                        let m5_novo = medido_5h_em.is_some_and(|m| m > marca_err);
                        let ms_novo = medido_semanal_em.is_some_and(|m| m > marca_err);

                        const LIMIAR_LIMPEZA_ERRO_TURNO_PCT: f64 = 95.0;
                        let erro_turno_vigente = estava_limitado
                            && fonte_anterior == "erro_turno"
                            && volta_efetiva_em.is_none_or(|v| v > ev.agora_s);
                        let limiar = if erro_turno_vigente {
                            LIMIAR_LIMPEZA_ERRO_TURNO_PCT
                        } else {
                            100.0
                        };

                        // Se `semanal` recuperou mas `5h` ainda está em 100%, rebaixa para
                        // `limitado_5h` sem travar em `limitado_semanal` quando `5h` recuperar depois.
                        if estado_grupo == "limitado_semanal"
                            && *janela_semanal
                            && ms_novo
                            && uso_semanal_pct < limiar
                            && uso_5h_pct >= 100.0
                        {
                            estado_grupo = "limitado_5h".to_owned();
                            volta_efetiva_em = volta_5h_em.or(volta_efetiva_em);
                        }

                        let pode_limpar = if ultimo_erro_codigo == "limitado_janela_desconhecida" {
                            m5_novo && ms_novo && uso_5h_pct < limiar && uso_semanal_pct < limiar
                        } else if estado_grupo == "limitado_5h" {
                            m5_novo && uso_5h_pct < limiar && uso_semanal_pct < 100.0
                        } else if estado_grupo == "limitado_semanal" {
                            ms_novo && uso_semanal_pct < limiar && uso_5h_pct < 100.0
                        } else {
                            estado_grupo != "credito_aparte"
                        };

                        if pode_limpar {
                            let max_uso = uso_5h_pct.max(uso_semanal_pct);
                            estado_grupo = if max_uso >= 80.0 {
                                "aviso_80".to_owned()
                            } else {
                                "livre".to_owned()
                            };
                            volta_efetiva_em = None;
                            ultimo_erro_codigo.clear();
                            if estava_limitado {
                                reconciliou_para_livre = true;
                            }
                        } else if erro_turno_vigente {
                            fonte_ultima_marca = "erro_turno".to_owned();
                        }
                    }
                }
            }

            let row: CotaGrupoRow = if ev.escopo_conta == "pessoal" {
                sqlx::query_as(
                    "INSERT INTO agentes_cotas_estado ( \
                        escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        apelido_conta, estado_conta, estado_grupo, \
                        uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em, \
                        volta_efetiva_em, ultimo_erro_codigo, medido_em, atualizado_em, \
                        fonte_ultima_marca, marca_erro_em, medido_5h_em, medido_semanal_em \
                     ) VALUES ( \
                        'pessoal', ?1, ?2, ?3, ?4, \
                        ?5, ?6, ?7, \
                        ?8, ?9, ?10, ?11, \
                        ?12, ?13, ?14, ?14, \
                        ?15, ?16, ?17, ?18 \
                     ) \
                     ON CONFLICT(dono_pessoa, provedor, conta_id, grupo_cota) \
                     WHERE escopo_conta = 'pessoal' \
                     DO UPDATE SET \
                        estado_grupo = excluded.estado_grupo, \
                        uso_5h_pct = excluded.uso_5h_pct, \
                        volta_5h_em = excluded.volta_5h_em, \
                        uso_semanal_pct = excluded.uso_semanal_pct, \
                        volta_semanal_em = excluded.volta_semanal_em, \
                        volta_efetiva_em = excluded.volta_efetiva_em, \
                        ultimo_erro_codigo = excluded.ultimo_erro_codigo, \
                        medido_em = excluded.medido_em, \
                        atualizado_em = excluded.atualizado_em, \
                        fonte_ultima_marca = excluded.fonte_ultima_marca, \
                        marca_erro_em = excluded.marca_erro_em, \
                        medido_5h_em = excluded.medido_5h_em, \
                        medido_semanal_em = excluded.medido_semanal_em \
                     RETURNING id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        apelido_conta, estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, \
                        uso_semanal_pct, volta_semanal_em, volta_efetiva_em, ultimo_erro_codigo, \
                        verificacao_reteste_em, medido_em, atualizado_em, fonte_ultima_marca, \
                        marca_erro_em, medido_5h_em, medido_semanal_em",
                )
                .bind(&ev.dono_pessoa)
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .bind(&ev.apelido_conta)
                .bind(&ev.estado_conta)
                .bind(&estado_grupo)
                .bind(uso_5h_pct)
                .bind(volta_5h_em)
                .bind(uso_semanal_pct)
                .bind(volta_semanal_em)
                .bind(volta_efetiva_em)
                .bind(&ultimo_erro_codigo)
                .bind(ev.agora_s)
                .bind(&fonte_ultima_marca)
                .bind(marca_erro_em)
                .bind(medido_5h_em)
                .bind(medido_semanal_em)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            } else {
                sqlx::query_as(
                    "INSERT INTO agentes_cotas_estado ( \
                        escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        apelido_conta, estado_conta, estado_grupo, \
                        uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em, \
                        volta_efetiva_em, ultimo_erro_codigo, medido_em, atualizado_em, \
                        fonte_ultima_marca, marca_erro_em, medido_5h_em, medido_semanal_em \
                     ) VALUES ( \
                        'time', NULL, ?1, ?2, ?3, \
                        ?4, ?5, ?6, \
                        ?7, ?8, ?9, ?10, \
                        ?11, ?12, ?13, ?13, \
                        ?14, ?15, ?16, ?17 \
                     ) \
                     ON CONFLICT(provedor, conta_id, grupo_cota) \
                     WHERE escopo_conta = 'time' \
                     DO UPDATE SET \
                        estado_grupo = excluded.estado_grupo, \
                        uso_5h_pct = excluded.uso_5h_pct, \
                        volta_5h_em = excluded.volta_5h_em, \
                        uso_semanal_pct = excluded.uso_semanal_pct, \
                        volta_semanal_em = excluded.volta_semanal_em, \
                        volta_efetiva_em = excluded.volta_efetiva_em, \
                        ultimo_erro_codigo = excluded.ultimo_erro_codigo, \
                        medido_em = excluded.medido_em, \
                        atualizado_em = excluded.atualizado_em, \
                        fonte_ultima_marca = excluded.fonte_ultima_marca, \
                        marca_erro_em = excluded.marca_erro_em, \
                        medido_5h_em = excluded.medido_5h_em, \
                        medido_semanal_em = excluded.medido_semanal_em \
                     RETURNING id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        apelido_conta, estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, \
                        uso_semanal_pct, volta_semanal_em, volta_efetiva_em, ultimo_erro_codigo, \
                        verificacao_reteste_em, medido_em, atualizado_em, fonte_ultima_marca, \
                        marca_erro_em, medido_5h_em, medido_semanal_em",
                )
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .bind(&ev.apelido_conta)
                .bind(&ev.estado_conta)
                .bind(&estado_grupo)
                .bind(uso_5h_pct)
                .bind(volta_5h_em)
                .bind(uso_semanal_pct)
                .bind(volta_semanal_em)
                .bind(volta_efetiva_em)
                .bind(&ultimo_erro_codigo)
                .bind(ev.agora_s)
                .bind(&fonte_ultima_marca)
                .bind(marca_erro_em)
                .bind(medido_5h_em)
                .bind(medido_semanal_em)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            };

            // Antecipação coerente em `agenda_esperas_limite` mantendo `CHECK (retomar_em >= volta_em + 120)` (`EP12-05`).
            // Em escopo `pessoal`, filtra estritamente por `pessoa = dono_pessoa` (evita cruzar titulares).
            let filtro_pessoa_espera: Option<&str> = if ev.escopo_conta == "pessoal" {
                ev.dono_pessoa.as_deref()
            } else {
                None
            };
            if reconciliou_para_livre {
                sqlx::query(
                    "UPDATE agenda_esperas_limite \
                        SET volta_em = MIN(volta_em, MAX(?1, COALESCE(ultimo_disparo_em + 120, ?1)) - 120), \
                            retomar_em = MAX(?1, COALESCE(ultimo_disparo_em + 120, ?1)), \
                            atualizado_em = ?1 \
                      WHERE provedor = ?2 \
                        AND conta_id = ?3 \
                        AND grupo_cota = ?4 \
                        AND estado = 'aguardando' \
                        AND motivo_limite != 'limitado_modelo' \
                        AND (?5 IS NULL OR pessoa = ?5)",
                )
                .bind(ev.agora_s)
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .bind(filtro_pessoa_espera)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            } else if let Some(nova_volta) = volta_efetiva_em {
                sqlx::query(
                    "UPDATE agenda_esperas_limite \
                        SET volta_em = MIN(volta_em, ?1), \
                            retomar_em = MAX(MIN(volta_em, ?1) + 120, COALESCE(ultimo_disparo_em + 120, ?1 + 120)), \
                            atualizado_em = ?2 \
                      WHERE provedor = ?3 \
                        AND conta_id = ?4 \
                        AND grupo_cota = ?5 \
                        AND estado = 'aguardando' \
                        AND motivo_limite != 'limitado_modelo' \
                        AND volta_em > ?1 \
                        AND (?6 IS NULL OR pessoa = ?6)",
                )
                .bind(nova_volta)
                .bind(ev.agora_s)
                .bind(&provedor)
                .bind(&ev.conta_id)
                .bind(&grupo_cota)
                .bind(filtro_pessoa_espera)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }

            let reg = CotaGrupoRegistro::from(row);
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: "",
                    no_id: "",
                    area_id: "",
                    pessoa: reg.dono_pessoa.as_deref().unwrap_or(""),
                    nome: "limite.atualizado",
                    payload: &json!({
                        "provedor": reg.provedor,
                        "conta_id": reg.conta_id,
                        "grupo_cota": reg.grupo_cota,
                        "estado_grupo": reg.estado_grupo,
                        "volta_efetiva_em": reg.volta_efetiva_em,
                    }),
                    criado_em: ev.agora_s,
                },
            )
            .await?;

            Ok(reg)
        })
    }

    /// Registra restrição por modelo individual em `agentes_modelos_restricoes` (`§6.1.C`, `EP12-05`)
    /// sem bloquear outros modelos do mesmo grupo nem alterar `agentes_cotas_estado.estado_grupo`.
    pub async fn registrar_restricao_modelo(
        &self,
        req: &NovaRestricaoModeloC6,
    ) -> Result<RestricaoModeloRegistro, ErroRepositorioC6> {
        validar_timestamp(req.agora_s, "agora_s")?;
        if !matches!(req.escopo_conta.as_str(), "pessoal" | "time") {
            return Err(ErroRepositorioC6::invalido(
                "restricao.escopo_invalido",
                "escopo_conta deve ser 'pessoal' ou 'time'.",
            ));
        }
        if (req.escopo_conta == "pessoal") != req.dono_pessoa.is_some() {
            return Err(ErroRepositorioC6::invalido(
                "restricao.dono_incompativel",
                "Conta 'pessoal' exige dono_pessoa e 'time' exige dono_pessoa = None.",
            ));
        }
        if !matches!(req.motivo.as_str(), "credito_aparte" | "limitado_modelo") {
            return Err(ErroRepositorioC6::invalido(
                "restricao.motivo_invalido",
                "motivo deve ser 'credito_aparte' ou 'limitado_modelo'.",
            ));
        }
        let volta_efetiva = match req.motivo.as_str() {
            "credito_aparte" => None,
            _ => Some(
                req.volta_em
                    .unwrap_or_else(|| req.agora_s.saturating_add(3_600)),
            ),
        };
        let provedor = req.provedor.trim().to_ascii_lowercase();
        let grupo_cota = req.grupo_cota.trim().to_ascii_lowercase();

        tx_imediata!(&self.nucleo, |conn| {
            let row: RestricaoModeloRow = if req.escopo_conta == "pessoal" {
                sqlx::query_as(
                    "INSERT INTO agentes_modelos_restricoes ( \
                        escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        modelo, motivo, volta_em, medido_em, atualizado_em \
                     ) VALUES ('pessoal', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8) \
                     ON CONFLICT(dono_pessoa, provedor, conta_id, modelo) \
                     WHERE escopo_conta = 'pessoal' \
                     DO UPDATE SET \
                        grupo_cota = excluded.grupo_cota, \
                        motivo = excluded.motivo, \
                        volta_em = excluded.volta_em, \
                        medido_em = excluded.medido_em, \
                        atualizado_em = excluded.atualizado_em \
                     RETURNING id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        modelo, motivo, volta_em, medido_em, atualizado_em",
                )
                .bind(&req.dono_pessoa)
                .bind(&provedor)
                .bind(&req.conta_id)
                .bind(&grupo_cota)
                .bind(&req.modelo)
                .bind(&req.motivo)
                .bind(volta_efetiva)
                .bind(req.agora_s)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            } else {
                sqlx::query_as(
                    "INSERT INTO agentes_modelos_restricoes ( \
                        escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        modelo, motivo, volta_em, medido_em, atualizado_em \
                     ) VALUES ('time', NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
                     ON CONFLICT(provedor, conta_id, modelo) \
                     WHERE escopo_conta = 'time' \
                     DO UPDATE SET \
                        grupo_cota = excluded.grupo_cota, \
                        motivo = excluded.motivo, \
                        volta_em = excluded.volta_em, \
                        medido_em = excluded.medido_em, \
                        atualizado_em = excluded.atualizado_em \
                     RETURNING id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        modelo, motivo, volta_em, medido_em, atualizado_em",
                )
                .bind(&provedor)
                .bind(&req.conta_id)
                .bind(&grupo_cota)
                .bind(&req.modelo)
                .bind(&req.motivo)
                .bind(volta_efetiva)
                .bind(req.agora_s)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
            };
            Ok(RestricaoModeloRegistro::from(row))
        })
    }

    /// Expira restrições de modelo por conclusão de turno (`modelo = Some`), mudança de plano
    /// (`modelo = None` → limpa `credito_aparte` da conta) ou vencimento de TTL `7 dias` / `volta_em`.
    pub async fn expirar_restricoes_modelo(
        &self,
        conta_id: &str,
        modelo_turno_fim: Option<&str>,
        mudou_plano: bool,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let corte_ttl = agora_s.saturating_sub(TTL_CREDITO_APARTE_S);
        tx_imediata!(&self.nucleo, |conn| {
            let mut removidas = 0u64;
            if let Some(modelo) = modelo_turno_fim {
                removidas += sqlx::query(
                    "DELETE FROM agentes_modelos_restricoes WHERE conta_id = ?1 AND modelo = ?2",
                )
                .bind(conta_id)
                .bind(modelo)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
            }
            if mudou_plano {
                removidas += sqlx::query(
                    "DELETE FROM agentes_modelos_restricoes \
                      WHERE conta_id = ?1 AND motivo = 'credito_aparte'",
                )
                .bind(conta_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
            }
            removidas += sqlx::query(
                "DELETE FROM agentes_modelos_restricoes \
                  WHERE conta_id = ?1 \
                    AND ( \
                        (motivo = 'limitado_modelo' AND volta_em <= ?2) \
                        OR (motivo = 'credito_aparte' AND medido_em <= ?3) \
                    )",
            )
            .bind(conta_id)
            .bind(agora_s)
            .bind(corte_ttl)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();
            Ok(removidas)
        })
    }

    /// Projeção consolidada e sanitizada de `GET /api/v1/agentes/limites` (`C6-22`):
    /// recusa `so_apps` (`403`), isola membro às suas contas + `time` e retorna ZERO segredos.
    pub async fn consultar_limites_agentes(
        &self,
        solicitante: &str,
        escopo_instalacao: bool,
        provedor_filtro: Option<&str>,
        grupo_filtro: Option<&str>,
        agora_s: i64,
    ) -> Result<RespostaLimitesAgentesC6, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let mut conn = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let conta = carregar_conta_basica_tx(&mut conn, solicitante).await?;
        if conta.escopo_acesso == "so_apps" {
            return Err(ErroRepositorioC6::somente_apps());
        }
        if conta.estado != "ativa" {
            return Err(ErroRepositorioC6::proibido(
                "conta.inativa",
                "Conta inativa não pode consultar limites de agentes.",
            )
            .com_regra("C6-05.4"));
        }
        let eh_admin = conta.papel == "administrador";
        if escopo_instalacao && !eh_admin {
            return Err(ErroRepositorioC6::proibido(
                "limites.escopo_instalacao_proibido",
                "Somente administrador pode consultar escopo=instalacao.",
            )
            .com_regra("C6-22.2"));
        }
        let ver_todas = i64::from(escopo_instalacao && eh_admin);
        let prov_norm = provedor_filtro.map(|p| p.trim().to_ascii_lowercase());
        let grp_norm = grupo_filtro.map(|g| g.trim().to_ascii_lowercase());

        let cotas: Vec<CotaGrupoRow> = sqlx::query_as(
            "SELECT id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                    apelido_conta, estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, \
                    uso_semanal_pct, volta_semanal_em, volta_efetiva_em, ultimo_erro_codigo, \
                    verificacao_reteste_em, medido_em, atualizado_em, fonte_ultima_marca, \
                    marca_erro_em, medido_5h_em, medido_semanal_em \
               FROM agentes_cotas_estado \
              WHERE (?1 = 1 OR escopo_conta = 'time' OR dono_pessoa = ?2) \
                AND (?3 IS NULL OR provedor = ?3) \
                AND (?4 IS NULL OR grupo_cota = ?4) \
              ORDER BY provedor ASC, conta_id ASC, grupo_cota ASC",
        )
        .bind(ver_todas)
        .bind(solicitante)
        .bind(&prov_norm)
        .bind(&grp_norm)
        .fetch_all(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        let tem_tab_restricoes: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master \
              WHERE type = 'table' AND name = 'agentes_modelos_restricoes'",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        let mut restricoes_por_conta: BTreeMap<(String, String), Vec<ModeloRestritoPublico>> =
            BTreeMap::new();
        if tem_tab_restricoes > 0 {
            let corte_ttl = agora_s.saturating_sub(TTL_CREDITO_APARTE_S);
            let restricoes: Vec<RestricaoModeloRow> = sqlx::query_as(
                "SELECT id, escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, \
                        modelo, motivo, volta_em, medido_em, atualizado_em \
                   FROM agentes_modelos_restricoes \
                  WHERE (?1 = 1 OR escopo_conta = 'time' OR dono_pessoa = ?2) \
                    AND ( \
                        (motivo = 'limitado_modelo' AND volta_em > ?3) \
                        OR (motivo = 'credito_aparte' AND medido_em > ?4) \
                    ) \
                  ORDER BY modelo ASC",
            )
            .bind(ver_todas)
            .bind(solicitante)
            .bind(agora_s)
            .bind(corte_ttl)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            for r in restricoes {
                restricoes_por_conta
                    .entry((r.provedor, r.conta_id))
                    .or_default()
                    .push(ModeloRestritoPublico {
                        modelo: r.modelo,
                        grupo_cota: r.grupo_cota,
                        motivo: r.motivo,
                        volta_em: r.volta_em,
                        medido_em: r.medido_em,
                    });
            }
        }

        let mut agrupado: BTreeMap<(String, String), ContaLimitesPublica> = BTreeMap::new();
        for c in cotas {
            let livre = c.estado_conta == "ativa"
                && matches!(c.estado_grupo.as_str(), "livre" | "aviso_80");
            let chave = (c.provedor.clone(), c.conta_id.clone());
            let entrada = agrupado.entry(chave.clone()).or_insert_with(|| {
                let modelos_restritos = restricoes_por_conta.remove(&chave).unwrap_or_default();
                ContaLimitesPublica {
                    provedor: c.provedor.clone(),
                    conta_id: c.conta_id.clone(),
                    apelido: c.apelido_conta.clone(),
                    escopo: c.escopo_conta.clone(),
                    estado_conta: c.estado_conta.clone(),
                    grupos: Vec::new(),
                    modelos_restritos,
                }
            });
            entrada.grupos.push(GrupoCotaPublico {
                grupo_cota: c.grupo_cota,
                estado_grupo: c.estado_grupo,
                uso_5h_pct: c.uso_5h_pct,
                volta_5h_em: c.volta_5h_em,
                uso_semanal_pct: c.uso_semanal_pct,
                volta_semanal_em: c.volta_semanal_em,
                volta_efetiva_em: c.volta_efetiva_em,
                livre,
                medido_em: c.medido_em,
            });
        }

        let esperas_ativas: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agenda_esperas_limite \
              WHERE (?1 = 1 OR pessoa = ?2) AND estado IN ('aguardando', 'retomando')",
        )
        .bind(ver_todas)
        .bind(solicitante)
        .fetch_one(&mut *conn)
        .await
        .map_err(mapear_erro_sqlx)?;

        Ok(RespostaLimitesAgentesC6 {
            atualizado_em: agora_s,
            contas: agrupado.into_values().collect(),
            esperas_ativas_qtd: u64::try_from(esperas_ativas).unwrap_or(0),
        })
    }

    // -------------------------------------------------------------------------
    // Grupo 6 — Esperas por Limite (`AGT-22`, `C6-21`) e Esperas por Nó
    // (`PC-10` + `A7`, `C6-23`)
    // -------------------------------------------------------------------------

    /// Cria espera durável em `agenda_esperas_limite` (`retomar_em = volta_em + 120 + jitter`,
    /// `max_tentativas <= 5`, `modelo` obrigatório em `limitado_modelo`, unicidade por sessão/item).
    pub async fn registrar_espera_limite(
        &self,
        req: &NovaEsperaLimiteC6,
    ) -> Result<EsperaLimiteRegistro, ErroRepositorioC6> {
        validar_timestamp(req.agora_s, "agora_s")?;
        validar_timestamp(req.volta_em, "volta_em")?;
        if req.sessao_id.is_none() && req.item_id.is_none() {
            return Err(ErroRepositorioC6::invalido(
                "espera_limite.alvo_obrigatorio",
                "sessao_id ou item_id deve ser informado.",
            ));
        }
        if !matches!(
            req.motivo_limite.as_str(),
            "limitado_5h" | "limitado_semanal" | "todos_grupos_limitados" | "limitado_modelo"
        ) {
            return Err(ErroRepositorioC6::invalido(
                "espera_limite.motivo_invalido",
                "motivo_limite inválido.",
            ));
        }
        if req.motivo_limite == "limitado_modelo" {
            let Some(ref m) = req.modelo else {
                return Err(ErroRepositorioC6::invalido(
                    "espera_limite.modelo_obrigatorio",
                    "motivo_limite='limitado_modelo' exige campo modelo preenchido (1..128).",
                ));
            };
            if m.is_empty() || m.len() > 128 {
                return Err(ErroRepositorioC6::invalido(
                    "espera_limite.modelo_invalido",
                    "modelo deve ter entre 1 e 128 caracteres.",
                ));
            }
        }
        let max_tent = req.max_tentativas.unwrap_or(MAX_TENTATIVAS_ESPERA_LIMITE);
        if !(1..=MAX_TENTATIVAS_ESPERA_LIMITE).contains(&max_tent) {
            return Err(ErroRepositorioC6::invalido(
                "espera_limite.max_tentativas_invalido",
                "max_tentativas deve estar entre 1 e 5.",
            ));
        }
        let jitter = req.jitter_s.clamp(0, 15);
        let retomar_em = req
            .volta_em
            .saturating_add(INTERVALO_MIN_RETOMADA_LIMITE_S)
            .saturating_add(jitter);
        let espera_id = match &req.id {
            Some(id) => {
                validar_identificador_simples(id, "id", 8, 64)?;
                id.clone()
            }
            None => gerar_id_c6("esplim")?,
        };
        let provedor = req.provedor.trim().to_ascii_lowercase();
        let grupo_cota = req.grupo_cota.trim().to_ascii_lowercase();

        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(&mut *conn, &req.pessoa).await?;
            if conta.escopo_acesso == "so_apps" {
                return Err(ErroRepositorioC6::somente_apps());
            }
            if conta.estado != "ativa" {
                return Err(ErroRepositorioC6::proibido(
                    "conta.inativa",
                    "Conta inativa não pode registrar espera por limite.",
                ));
            }
            // Anti-IDOR/DoS: se `item_id` foi informado, exige titularidade e elegibilidade (`C6-21`).
            if let Some(ref item_id) = req.item_id {
                let item = carregar_item_tx(&mut *conn, item_id).await?;
                if item.pessoa != req.pessoa {
                    return Err(ErroRepositorioC6::proibido(
                        "espera_limite.item_alheio",
                        "item_id informado não pertence ao titular da espera por limite.",
                    )
                    .com_regra("C6-21"));
                }
                validar_elegibilidade_item_tx(&mut *conn, &item).await?;
            }

            let row: EsperaLimiteRow = sqlx::query_as(
                "INSERT INTO agenda_esperas_limite ( \
                    id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, criado_em, atualizado_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, \
                    ?8, ?9, ?10, ?11, 0, ?12, \
                    0, 'aguardando', ?13, ?13 \
                 ) \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(&espera_id)
            .bind(&req.pessoa)
            .bind(&req.sessao_id)
            .bind(&req.item_id)
            .bind(&provedor)
            .bind(&req.conta_id)
            .bind(&grupo_cota)
            .bind(&req.motivo_limite)
            .bind(&req.modelo)
            .bind(req.volta_em)
            .bind(retomar_em)
            .bind(i64::from(max_tent))
            .bind(req.agora_s)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let reg = EsperaLimiteRegistro::from(row);
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: "",
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.limite_criada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "provedor": reg.provedor,
                        "conta_id": reg.conta_id,
                        "grupo_cota": reg.grupo_cota,
                        "tentativas": reg.tentativas,
                        "estado": reg.estado,
                    }),
                    criado_em: req.agora_s,
                },
            )
            .await?;

            Ok(reg)
        })
    }

    /// Adquire atomicamente (CAS `BEGIN IMMEDIATE`) a próxima tentativa de retomada de uma espera
    /// por limite (`C6-21.2`), revalidando elegibilidade, piso mínimo `120 s` desde `ultimo_disparo_em`,
    /// fail-closed sob recuo de relógio e teto rígido de `5` tentativas.
    pub async fn adquirir_retomada_espera_limite(
        &self,
        espera_id: &str,
        agora_s: i64,
    ) -> Result<ResultadoRetomadaLimite, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let row: EsperaLimiteRow = sqlx::query_as(
                "SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                        motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                        fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em \
                   FROM agenda_esperas_limite WHERE id = ?1",
            )
            .bind(espera_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "espera_limite.nao_encontrada",
                    "Espera por limite não encontrada.",
                )
            })?;

            if row.estado != "aguardando" {
                return Ok(ResultadoRetomadaLimite::AindaNaoPronta);
            }
            // Fail-closed sob recuo de relógio.
            if agora_s < row.criado_em || agora_s < row.retomar_em {
                return Ok(ResultadoRetomadaLimite::AindaNaoPronta);
            }
            if let Some(ult) = row.ultimo_disparo_em
                && agora_s < ult.saturating_add(INTERVALO_MIN_RETOMADA_LIMITE_S)
            {
                return Ok(ResultadoRetomadaLimite::AindaNaoPronta);
            }

            // Revalidação de elegibilidade (`C6-21.2`).
            let conta = carregar_conta_basica_tx(conn, &row.pessoa).await?;
            if conta.estado != "ativa" || conta.escopo_acesso != "completo" {
                return Ok(ResultadoRetomadaLimite::Inelegivel {
                    motivo: "conta_inativa_ou_so_apps".to_owned(),
                });
            }
            if let Some(ref iid) = row.item_id {
                let item = carregar_item_tx(conn, iid).await?;
                if let Err(e) = validar_elegibilidade_item_tx(conn, &item).await {
                    return Ok(ResultadoRetomadaLimite::Inelegivel { motivo: e.codigo });
                }
            }

            if row.tentativas >= row.max_tentativas {
                let esg: EsperaLimiteRow = sqlx::query_as(
                    "UPDATE agenda_esperas_limite \
                        SET estado = 'esgotada', atualizado_em = ?1 \
                      WHERE id = ?2 AND estado = 'aguardando' \
                     RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                        motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                        fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
                )
                .bind(agora_s)
                .bind(espera_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                let reg = EsperaLimiteRegistro::from(esg);
                let _ = enfileirar_outbox_tx(
                    conn,
                    &NovoEventoOutbox {
                        sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                        no_id: "",
                        area_id: "",
                        pessoa: &reg.pessoa,
                        nome: "espera.limite_encerrada",
                        payload: &json!({
                            "espera_id": reg.id,
                            "provedor": reg.provedor,
                            "conta_id": reg.conta_id,
                            "grupo_cota": reg.grupo_cota,
                            "tentativas": reg.tentativas,
                            "estado": "esgotada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let red_interno = RedatorSegredos::novo();
                let _ = emitir_aviso_tx(
                    conn,
                    &NovoAvisoC6 {
                        destinatario: reg.pessoa.clone(),
                        area_id: None,
                        origem_tipo: "limite".to_owned(),
                        origem_id: reg.id.clone(),
                        categoria_push: "aviso".to_owned(),
                        gravidade: GravidadeAviso::Atencao,
                        chave_dedupe: format!("espera_limite:esgotada:{}", reg.id),
                        titulo: "Retomada automática no limite esgotada".to_owned(),
                        detalhe: format!(
                            "A conta '{}' ({}/{}) continuou limitada após {} tentativas.",
                            reg.conta_id, reg.provedor, reg.grupo_cota, reg.tentativas
                        ),
                        rota_destino: reg.sessao_id.as_deref().map(|s| format!("/conversas/{s}")),
                        silencioso: false,
                        origem_taxa: None,
                        agora_s,
                    },
                    &red_interno,
                )
                .await;
                return Ok(ResultadoRetomadaLimite::Esgotada { espera: reg });
            }

            let adquirida: Option<EsperaLimiteRow> = sqlx::query_as(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'retomando', \
                        tentativas = tentativas + 1, \
                        fencing_token = fencing_token + 1, \
                        ultimo_disparo_em = ?1, \
                        atualizado_em = ?1 \
                  WHERE id = ?2 \
                    AND estado = 'aguardando' \
                    AND retomar_em <= ?1 \
                    AND tentativas < max_tentativas \
                    AND (ultimo_disparo_em IS NULL OR ultimo_disparo_em + 120 <= ?1) \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(agora_s)
            .bind(espera_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let Some(adq) = adquirida else {
                return Ok(ResultadoRetomadaLimite::AindaNaoPronta);
            };
            let reg = EsperaLimiteRegistro::from(adq);
            let chave = ChaveDisparo::retomada(&reg.id, reg.tentativas)?;
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: "",
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.limite_retomada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "provedor": reg.provedor,
                        "conta_id": reg.conta_id,
                        "grupo_cota": reg.grupo_cota,
                        "tentativas": reg.tentativas,
                        "estado": reg.estado,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(ResultadoRetomadaLimite::Adquirida {
                espera: reg,
                chave_disparo: chave.into_string(),
            })
        })
    }

    /// Conclui com sucesso uma espera em `'retomando'` validando `fencing_token`.
    pub async fn concluir_retomada_espera_limite(
        &self,
        espera_id: &str,
        fencing_token: i64,
        agora_s: i64,
    ) -> Result<EsperaLimiteRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let row: Option<EsperaLimiteRow> = sqlx::query_as(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'concluida', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'retomando' AND fencing_token = ?3 \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(agora_s)
            .bind(espera_id)
            .bind(fencing_token)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let reg =
                EsperaLimiteRegistro::from(row.ok_or_else(ErroRepositorioC6::fencing_obsoleto)?);
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: "",
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.limite_encerrada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "provedor": reg.provedor,
                        "conta_id": reg.conta_id,
                        "grupo_cota": reg.grupo_cota,
                        "tentativas": reg.tentativas,
                        "estado": reg.estado,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;
            Ok(reg)
        })
    }

    /// Trata nova recusa de limite durante `'retomando'` (`C6-21.2`):
    /// se atingiu `tentativas >= max_tentativas` (`5`), marca `'esgotada'` e notifica o dono via `C6-16`;
    /// caso contrário aplica piso crescente anti-loop (`120 s -> 300 s -> 900 s -> 1800 s -> 3600 s`)
    /// garantindo `retomar_em >= volta_em + 120` e volta atomicamente para `'aguardando'`.
    pub async fn reagendar_espera_limite_apos_recusa(
        &self,
        espera_id: &str,
        fencing_token: i64,
        novo_volta_em: Option<i64>,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<EsperaLimiteRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let (reg, emitir_aviso_esgotada) = tx_imediata!(&self.nucleo, |conn| {
            let atual: EsperaLimiteRow = sqlx::query_as(
                "SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                        motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                        fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em \
                   FROM agenda_esperas_limite WHERE id = ?1",
            )
            .bind(espera_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "espera_limite.nao_encontrada",
                    "Espera por limite não encontrada.",
                )
            })?;

            if atual.estado != "retomando" || atual.fencing_token != fencing_token {
                return Err(ErroRepositorioC6::fencing_obsoleto());
            }

            if atual.tentativas >= atual.max_tentativas {
                let esg: EsperaLimiteRow = sqlx::query_as(
                    "UPDATE agenda_esperas_limite \
                        SET estado = 'esgotada', atualizado_em = ?1 \
                      WHERE id = ?2 AND fencing_token = ?3 \
                     RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                        motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                        fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
                )
                .bind(agora_s)
                .bind(espera_id)
                .bind(fencing_token)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                let reg = EsperaLimiteRegistro::from(esg);
                let _ = enfileirar_outbox_tx(
                    conn,
                    &NovoEventoOutbox {
                        sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                        no_id: "",
                        area_id: "",
                        pessoa: &reg.pessoa,
                        nome: "espera.limite_encerrada",
                        payload: &json!({
                            "espera_id": reg.id,
                            "provedor": reg.provedor,
                            "conta_id": reg.conta_id,
                            "grupo_cota": reg.grupo_cota,
                            "tentativas": reg.tentativas,
                            "estado": "esgotada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                return Ok((reg, true));
            }

            let idx = usize::try_from(atual.tentativas.saturating_sub(1))
                .unwrap_or(0)
                .min(BACKOFF_ESPERA_LIMITE_S.len() - 1);
            let piso_backoff = BACKOFF_ESPERA_LIMITE_S[idx];
            let volta_bruta = novo_volta_em.unwrap_or(agora_s);
            let retomar_alvo = volta_bruta
                .saturating_add(INTERVALO_MIN_RETOMADA_LIMITE_S)
                .max(agora_s.saturating_add(piso_backoff));
            let volta_ajustada =
                volta_bruta.min(retomar_alvo.saturating_sub(INTERVALO_MIN_RETOMADA_LIMITE_S));

            let reag: EsperaLimiteRow = sqlx::query_as(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'aguardando', \
                        volta_em = ?1, \
                        retomar_em = ?2, \
                        atualizado_em = ?3 \
                  WHERE id = ?4 AND estado = 'retomando' AND fencing_token = ?5 \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(volta_ajustada)
            .bind(retomar_alvo)
            .bind(agora_s)
            .bind(espera_id)
            .bind(fencing_token)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok((EsperaLimiteRegistro::from(reag), false))
        })?;

        if emitir_aviso_esgotada {
            let _ = self
                .emitir_aviso(
                    &NovoAvisoC6 {
                        destinatario: reg.pessoa.clone(),
                        area_id: None,
                        origem_tipo: "limite".to_owned(),
                        origem_id: reg.id.clone(),
                        categoria_push: "aviso".to_owned(),
                        gravidade: GravidadeAviso::Atencao,
                        chave_dedupe: format!("espera_limite:esgotada:{}", reg.id),
                        titulo: "Retomada automática no limite esgotada".to_owned(),
                        detalhe: format!(
                            "A conta '{}' ({}/{}) continuou limitada após {} tentativas.",
                            reg.conta_id, reg.provedor, reg.grupo_cota, reg.tentativas
                        ),
                        rota_destino: reg.sessao_id.as_deref().map(|s| format!("/conversas/{s}")),
                        silencioso: false,
                        origem_taxa: None,
                        agora_s,
                    },
                    redator,
                )
                .await;
        }
        Ok(reg)
    }

    /// Reconcilia `agenda_esperas_limite` na partida do serviço (`C6-21.3`):
    /// recupera linhas presas em `'retomando'` (preservando `tentativas` e `fencing_token` se
    /// `agora - retomar_em <= 24 h`, senão `'esgotada'`) e marca `'aguardando'` atrasadas `> 24 h`
    /// como `'esgotada'`.
    pub async fn reconciliar_esperas_limite_na_partida(
        &self,
        agora_s: i64,
    ) -> Result<ResumoReconciliacaoEsperasLimite, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let corte_24h = agora_s.saturating_sub(MAX_ATRASO_ESPERA_LIMITE_S);
        tx_imediata!(&self.nucleo, |conn| {
            let esgotadas_rows: Vec<EsperaLimiteRow> = sqlx::query_as(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'esgotada', atualizado_em = ?1 \
                  WHERE estado IN ('aguardando', 'retomando') \
                    AND retomar_em < ?2 \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(agora_s)
            .bind(corte_24h)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let marcadas_esgotadas = u64::try_from(esgotadas_rows.len()).unwrap_or(0);

            let red_interno = RedatorSegredos::novo();
            for row in esgotadas_rows {
                let reg = EsperaLimiteRegistro::from(row);
                let _ = enfileirar_outbox_tx(
                    conn,
                    &NovoEventoOutbox {
                        sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                        no_id: "",
                        area_id: "",
                        pessoa: &reg.pessoa,
                        nome: "espera.limite_encerrada",
                        payload: &json!({
                            "espera_id": reg.id,
                            "provedor": reg.provedor,
                            "conta_id": reg.conta_id,
                            "grupo_cota": reg.grupo_cota,
                            "tentativas": reg.tentativas,
                            "estado": "esgotada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let _ = emitir_aviso_tx(
                    conn,
                    &NovoAvisoC6 {
                        destinatario: reg.pessoa.clone(),
                        area_id: None,
                        origem_tipo: "limite".to_owned(),
                        origem_id: reg.id.clone(),
                        categoria_push: "aviso".to_owned(),
                        gravidade: GravidadeAviso::Atencao,
                        chave_dedupe: format!("espera_limite:esgotada:{}", reg.id),
                        titulo: "Retomada automática no limite esgotada".to_owned(),
                        detalhe: format!(
                            "A retomada da conta '{}' ({}/{}) excedeu a janela de 24 h após reinício e foi encerrada.",
                            reg.conta_id, reg.provedor, reg.grupo_cota
                        ),
                        rota_destino: reg.sessao_id.as_deref().map(|s| format!("/conversas/{s}")),
                        silencioso: false,
                        origem_taxa: None,
                        agora_s,
                    },
                    &red_interno,
                )
                .await;
            }

            let retomando_recuperadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'aguardando', atualizado_em = ?1 \
                  WHERE estado = 'retomando' \
                    AND retomar_em >= ?2",
            )
            .bind(agora_s)
            .bind(corte_24h)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();

            Ok(ResumoReconciliacaoEsperasLimite {
                retomando_recuperadas,
                marcadas_esgotadas,
            })
        })
    }

    /// Cancela manualmente uma espera por limite (`DELETE /api/v1/agenda/esperas/limite/{id}` ou
    /// mensagem humana na conversa, `C6-21.4`).
    pub async fn cancelar_espera_limite(
        &self,
        espera_id: &str,
        solicitante: &str,
        agora_s: i64,
    ) -> Result<EsperaLimiteRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(&mut *conn, solicitante).await?;
            if conta.escopo_acesso == "so_apps" {
                return Err(ErroRepositorioC6::somente_apps());
            }
            if conta.estado != "ativa" {
                return Err(ErroRepositorioC6::proibido(
                    "conta.inativa",
                    "Conta inativa não pode cancelar espera por limite.",
                )
                .com_regra("C6-05.4"));
            }
            let atual: EsperaLimiteRow = sqlx::query_as(
                "SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                        motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                        fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em \
                   FROM agenda_esperas_limite WHERE id = ?1",
            )
            .bind(espera_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "espera_limite.nao_encontrada",
                    "Espera por limite não encontrada.",
                )
            })?;

            if atual.pessoa != solicitante && conta.papel != "administrador" {
                return Err(ErroRepositorioC6::proibido(
                    "espera_limite.acesso_negado",
                    "Sem permissão para cancelar espera por limite de outro titular.",
                ));
            }
            if !matches!(atual.estado.as_str(), "aguardando" | "retomando") {
                return Err(ErroRepositorioC6::conflito(
                    "espera_limite.ja_encerrada",
                    "Espera por limite já foi encerrada.",
                ));
            }

            let canc: EsperaLimiteRow = sqlx::query_as(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE id = ?2 AND estado IN ('aguardando', 'retomando') \
                 RETURNING id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, \
                    motivo_limite, modelo, volta_em, retomar_em, tentativas, max_tentativas, \
                    fencing_token, estado, ultimo_disparo_em, criado_em, atualizado_em, cancelado_em",
            )
            .bind(agora_s)
            .bind(espera_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let reg = EsperaLimiteRegistro::from(canc);
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: "",
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.limite_encerrada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "provedor": reg.provedor,
                        "conta_id": reg.conta_id,
                        "grupo_cota": reg.grupo_cota,
                        "tentativas": reg.tentativas,
                        "estado": "cancelada_manual",
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;
            Ok(reg)
        })
    }

    /// Cancela atomicamente espera por limite ativa de uma conversa quando a pessoa envia nova
    /// mensagem manual (`PLT-AGT-22`, `C6-21.4`).
    pub async fn cancelar_espera_limite_por_sessao(
        &self,
        sessao_id: &str,
        agora_s: i64,
    ) -> Result<u64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        tx_imediata!(&self.nucleo, |conn| {
            let afetadas = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE sessao_id = ?2 AND estado IN ('aguardando', 'retomando')",
            )
            .bind(agora_s)
            .bind(sessao_id)
            .execute(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .rows_affected();
            Ok(afetadas)
        })
    }

    /// Registra espera por computador/nó (`PC-10` + isolamento estrito `A7`, `C6-23.1`):
    /// - recusa `so_apps` (`403 acesso.somente_apps`), conta inativa, nó inexistente, revogado ou
    ///   de outro usuário OS (`403 no.isolamento_usuario_so` sem oráculo);
    /// - valida `prazo_horas ∈ 12..=72` (padrão `12`), teto `20` abertas/pessoa (`429`) e
    ///   deduplicação idempotente por `(pessoa, no_id, sessao_id|item_id)`.
    pub async fn registrar_espera_no(
        &self,
        titular_pessoa: &str,
        no_conectado: bool,
        solicitacao: &SolicitacaoEsperaNo,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoEsperaNoSqlite, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let prazo_horas = validar_prazo_espera_no_horas(solicitacao.prazo_horas)?;
        let (motivo_limpo, _sinais) = sanitizar_motivo_espera_no(&solicitacao.motivo, redator)?;
        if solicitacao.conversa_id.is_none() && solicitacao.item_id.is_none() {
            return Err(ErroRepositorioC6::invalido(
                "espera_no.alvo_obrigatorio",
                "conversa_id ou item_id deve ser informado.",
            ));
        }
        if let Some(ref cid) = solicitacao.conversa_id {
            validar_identificador_simples(cid, "conversa_id", 1, 64)?;
        }
        if let Some(ref iid) = solicitacao.item_id {
            validar_identificador_simples(iid, "item_id", 1, 64)?;
        }

        tx_imediata!(&self.nucleo, |conn| {
            let titular = carregar_titular_espera_no_tx(&mut *conn, titular_pessoa).await?;
            let no_info =
                carregar_no_pareado_info_tx(&mut *conn, &solicitacao.no_id, no_conectado).await?;
            validar_isolamento_no_a7(&titular, no_info.as_ref())?;
            let Some(no) = no_info else {
                return Err(ErroRepositorioC6::isolamento_no_a7());
            };

            // Anti-IDOR/DoS: se `item_id` foi informado, exige titularidade e elegibilidade (`C6-23`).
            if let Some(ref item_id) = solicitacao.item_id {
                let item = carregar_item_tx(&mut *conn, item_id).await?;
                if item.pessoa != titular_pessoa {
                    return Err(ErroRepositorioC6::proibido(
                        "espera_no.item_alheio",
                        "item_id informado não pertence ao titular da espera por nó.",
                    )
                    .com_regra("C6-23"));
                }
                if let Some(ref item_no) = item.no_id
                    && item_no != &no.no_id
                {
                    return Err(ErroRepositorioC6::proibido(
                        "espera_no.no_divergente_do_item",
                        "item_id está vinculado a outro nó pareado.",
                    )
                    .com_regra("C6-23"));
                }
                validar_elegibilidade_item_tx(&mut *conn, &item).await?;
            }

            if no.conectado {
                return Ok(ResultadoEsperaNoSqlite::JaConectado { no_id: no.no_id });
            }

            // Deduplicação idempotente por `(pessoa, no_id, sessao_id/item_id)` ativa.
            let existente: Option<EsperaNoRow> = sqlx::query_as(
                "SELECT id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em \
                   FROM agenda_esperas_no \
                  WHERE pessoa = ?1 \
                    AND no_id = ?2 \
                    AND estado = 'aguardando' \
                    AND sessao_id IS ?3 \
                    AND item_id IS ?4 \
                  LIMIT 1",
            )
            .bind(titular_pessoa)
            .bind(&no.no_id)
            .bind(&solicitacao.conversa_id)
            .bind(&solicitacao.item_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            if let Some(prev) = existente {
                // Fail-closed sob recuo ou vencimento: expira a antiga emitindo evento + aviso
                // atomicamente antes de abrir nova (`C6-23.3`, `TC6-27`).
                if agora_s < prev.criado_em || agora_s >= prev.expira_em {
                    let tempo_ef = agora_s.max(prev.criado_em);
                    let afetadas = sqlx::query(
                        "UPDATE agenda_esperas_no \
                            SET estado = 'expirada', resolvida_em = ?1 \
                          WHERE id = ?2 AND estado = 'aguardando'",
                    )
                    .bind(tempo_ef)
                    .bind(&prev.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected();
                    if afetadas > 0 {
                        let _ = enfileirar_outbox_tx(
                            &mut *conn,
                            &NovoEventoOutbox {
                                sessao_id: prev.sessao_id.as_deref().unwrap_or(""),
                                no_id: &prev.no_id,
                                area_id: "",
                                pessoa: &prev.pessoa,
                                nome: "espera.no_encerrada",
                                payload: &json!({
                                    "espera_id": prev.id,
                                    "no_id": prev.no_id,
                                    "estado": "expirada",
                                }),
                                criado_em: tempo_ef,
                            },
                        )
                        .await?;
                        let red_interno = RedatorSegredos::novo();
                        let _ = emitir_aviso_tx(
                            &mut *conn,
                            &NovoAvisoC6 {
                                destinatario: prev.pessoa.clone(),
                                area_id: None,
                                origem_tipo: "espera_no".to_owned(),
                                origem_id: prev.id.clone(),
                                categoria_push: "aviso".to_owned(),
                                gravidade: GravidadeAviso::Atencao,
                                chave_dedupe: format!("espera_no:{}:expirada", prev.id),
                                titulo: "Espera por computador expirada".to_owned(),
                                detalhe: "O prazo da espera por computador encerrou sem reconexão."
                                    .to_owned(),
                                rota_destino: prev
                                    .sessao_id
                                    .as_deref()
                                    .map(|s| format!("/conversas/{s}")),
                                silencioso: false,
                                origem_taxa: None,
                                agora_s: tempo_ef,
                            },
                            &red_interno,
                        )
                        .await;
                    }
                } else {
                    return Ok(ResultadoEsperaNoSqlite::Deduplicada {
                        espera: EsperaNoRegistro::try_from(prev)?,
                    });
                }
            }

            let abertas: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM agenda_esperas_no \
                  WHERE pessoa = ?1 AND estado = 'aguardando'",
            )
            .bind(titular_pessoa)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            if usize::try_from(abertas).unwrap_or(usize::MAX) >= MAX_ESPERAS_NO_ATIVAS_POR_PESSOA {
                return Err(ErroRepositorioC6::limitado(
                    "espera_no.limite_por_pessoa",
                    format!(
                        "Limite de {MAX_ESPERAS_NO_ATIVAS_POR_PESSOA} esperas por nó ativas por titular atingido."
                    ),
                )
                .com_regra("C6-23.1"));
            }

            let espera_id = gerar_id_c6("espno")?;
            let expira_em = agora_s.saturating_add(i64::from(prazo_horas) * 3_600);
            let row: EsperaNoRow = sqlx::query_as(
                "INSERT INTO agenda_esperas_no ( \
                    id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                    fencing_token, estado, criado_em, expira_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, \
                    0, 'aguardando', ?8, ?9 \
                 ) \
                 RETURNING id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                    fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em",
            )
            .bind(&espera_id)
            .bind(titular_pessoa)
            .bind(&no.no_id)
            .bind(&no.usuario_so_fixado)
            .bind(&solicitacao.conversa_id)
            .bind(&solicitacao.item_id)
            .bind(&motivo_limpo)
            .bind(agora_s)
            .bind(expira_em)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let reg = EsperaNoRegistro::try_from(row)?;
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: &reg.no_id,
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.no_criada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "no_id": reg.no_id,
                        "estado": reg.estado.estado_sql(),
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;

            Ok(ResultadoEsperaNoSqlite::Criada { espera: reg })
        })
    }

    /// Desperta atomicamente (CAS `BEGIN IMMEDIATE`) esperas `aguardando` de um nó após reconexão
    /// autenticada (`C6-23.2`, `A7`, `A6`):
    /// - valida `nos_usuarios_so.revogado_em IS NULL` e `usuario_so_conectado == usuario_so_fixado`
    ///   (divergência devolve `403 no.isolamento_usuario_so` e acorda `0` esperas);
    /// - revalida `A7` por titular no instante do despertar (recusando se revogado no meio da espera);
    /// - fail-closed sob recuo de relógio (`agora_s < criado_em` nunca acorda);
    /// - garante no máximo `1` despertar mesmo sob reconexões concorrentes.
    pub async fn despertar_esperas_no_reconexao(
        &self,
        no_id: &str,
        usuario_so_conectado: &str,
        agora_s: i64,
    ) -> Result<Vec<EsperaNoRegistro>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let no_id_owned = no_id.to_owned();
        let usuario_so_owned = usuario_so_conectado.to_owned();
        tx_imediata!(&self.nucleo, |conn| {
            let no_opt = carregar_no_pareado_info_tx(&mut *conn, &no_id_owned, true).await?;
            let Some(no_info) = no_opt else {
                return Err(ErroRepositorioC6::isolamento_no_a7());
            };
            if no_info.revogado || no_info.usuario_so_fixado != usuario_so_owned {
                return Err(ErroRepositorioC6::isolamento_no_a7());
            }

            let candidatas: Vec<EsperaNoRow> = sqlx::query_as(
                "SELECT id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em \
                   FROM agenda_esperas_no \
                  WHERE no_id = ?1 AND estado = 'aguardando' \
                  ORDER BY criado_em ASC, id ASC",
            )
            .bind(&no_id_owned)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut acordadas = Vec::new();
            for cand in candidatas {
                let duracao = cand.expira_em.saturating_sub(cand.criado_em);
                if !(PRAZO_ESPERA_NO_MIN_S..=PRAZO_ESPERA_NO_MAX_S).contains(&duracao) {
                    continue;
                }
                // Fail-closed sob recuo de relógio: nunca desperta se `agora_s < criado_em`.
                if agora_s < cand.criado_em {
                    continue;
                }
                // Se já venceu o prazo, transita para expirada emitindo evento + aviso atomicamente (`C6-23.3`).
                if agora_s >= cand.expira_em {
                    let afetadas = sqlx::query(
                        "UPDATE agenda_esperas_no \
                            SET estado = 'expirada', resolvida_em = ?1 \
                          WHERE id = ?2 AND estado = 'aguardando'",
                    )
                    .bind(agora_s)
                    .bind(&cand.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                    .rows_affected();
                    if afetadas > 0 {
                        let _ = enfileirar_outbox_tx(
                            &mut *conn,
                            &NovoEventoOutbox {
                                sessao_id: cand.sessao_id.as_deref().unwrap_or(""),
                                no_id: &cand.no_id,
                                area_id: "",
                                pessoa: &cand.pessoa,
                                nome: "espera.no_encerrada",
                                payload: &json!({
                                    "espera_id": cand.id,
                                    "no_id": cand.no_id,
                                    "estado": "expirada",
                                }),
                                criado_em: agora_s,
                            },
                        )
                        .await?;
                        let red_interno = RedatorSegredos::novo();
                        let _ = emitir_aviso_tx(
                            &mut *conn,
                            &NovoAvisoC6 {
                                destinatario: cand.pessoa.clone(),
                                area_id: None,
                                origem_tipo: "espera_no".to_owned(),
                                origem_id: cand.id.clone(),
                                categoria_push: "aviso".to_owned(),
                                gravidade: GravidadeAviso::Atencao,
                                chave_dedupe: format!("espera_no:{}:expirada", cand.id),
                                titulo: "Espera por computador expirada".to_owned(),
                                detalhe: "O prazo da espera por computador encerrou sem reconexão."
                                    .to_owned(),
                                rota_destino: cand
                                    .sessao_id
                                    .as_deref()
                                    .map(|s| format!("/conversas/{s}")),
                                silencioso: false,
                                origem_taxa: None,
                                agora_s,
                            },
                            &red_interno,
                        )
                        .await;
                    }
                    continue;
                }

                if cand.usuario_so_esperado != usuario_so_owned {
                    continue;
                }
                let Ok(titular) = carregar_titular_espera_no_tx(&mut *conn, &cand.pessoa).await
                else {
                    continue;
                };
                if validar_isolamento_no_a7(&titular, Some(&no_info)).is_err() {
                    continue;
                }
                // Se a espera referencia `item_id`, revalida titularidade + elegibilidade do item/área/nó.
                if let Some(ref item_id) = cand.item_id {
                    let Ok(item) = carregar_item_tx(&mut *conn, item_id).await else {
                        continue;
                    };
                    if item.pessoa != cand.pessoa
                        || item.no_id.as_deref().is_some_and(|n| n != cand.no_id)
                        || validar_elegibilidade_item_tx(&mut *conn, &item)
                            .await
                            .is_err()
                    {
                        continue;
                    }
                }

                let atualizada: Option<EsperaNoRow> = sqlx::query_as(
                    "UPDATE agenda_esperas_no \
                        SET estado = 'acordada', \
                            acordada_em = ?1, \
                            resolvida_em = ?1, \
                            fencing_token = fencing_token + 1 \
                      WHERE id = ?2 \
                        AND estado = 'aguardando' \
                        AND expira_em > ?1 \
                        AND criado_em <= ?1 \
                     RETURNING id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em",
                )
                .bind(agora_s)
                .bind(&cand.id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(row) = atualizada {
                    let reg = EsperaNoRegistro::try_from(row)?;
                    let _ = enfileirar_outbox_tx(
                        &mut *conn,
                        &NovoEventoOutbox {
                            sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                            no_id: &reg.no_id,
                            area_id: "",
                            pessoa: &reg.pessoa,
                            nome: "espera.no_acordada",
                            payload: &json!({
                                "espera_id": reg.id,
                                "no_id": reg.no_id,
                                "estado": "acordada",
                                "fencing_token": reg.fencing_token,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                    acordadas.push(reg);
                }
            }

            Ok(acordadas)
        })
    }

    /// Expira atomicamente esperas por nó vencidas (`expira_em <= agora_s`) OU sob recuo crítico
    /// de relógio (`agora_s < criado_em`, modo fail-closed `C6-23.3`), notificando o titular via `C6-16`.
    pub async fn expirar_esperas_no_vencidas(
        &self,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<Vec<EsperaNoRegistro>, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let expiradas = tx_imediata!(&self.nucleo, |conn| {
            let alvos: Vec<EsperaNoRow> = sqlx::query_as(
                "SELECT id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em \
                   FROM agenda_esperas_no \
                  WHERE estado = 'aguardando' \
                    AND (expira_em <= ?1 OR ?1 < criado_em)",
            )
            .bind(agora_s)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;

            let mut out = Vec::with_capacity(alvos.len());
            for a in alvos {
                let tempo_ef = agora_s.max(a.criado_em);
                let atualizada: Option<EsperaNoRow> = sqlx::query_as(
                    "UPDATE agenda_esperas_no \
                        SET estado = 'expirada', resolvida_em = ?1 \
                      WHERE id = ?2 AND estado = 'aguardando' \
                     RETURNING id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em",
                )
                .bind(tempo_ef)
                .bind(&a.id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(row) = atualizada {
                    let reg = EsperaNoRegistro::try_from(row)?;
                    let _ = enfileirar_outbox_tx(
                        conn,
                        &NovoEventoOutbox {
                            sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                            no_id: &reg.no_id,
                            area_id: "",
                            pessoa: &reg.pessoa,
                            nome: "espera.no_encerrada",
                            payload: &json!({
                                "espera_id": reg.id,
                                "no_id": reg.no_id,
                                "estado": "expirada",
                            }),
                            criado_em: tempo_ef,
                        },
                    )
                    .await?;
                    out.push(reg);
                }
            }
            Ok(out)
        })?;

        for exp in &expiradas {
            let _ = self
                .emitir_aviso(
                    &NovoAvisoC6 {
                        destinatario: exp.pessoa.clone(),
                        area_id: None,
                        origem_tipo: "espera_no".to_owned(),
                        origem_id: exp.id.clone(),
                        categoria_push: "aviso".to_owned(),
                        gravidade: GravidadeAviso::Atencao,
                        chave_dedupe: format!("espera_no:{}:expirada", exp.id),
                        titulo: "Espera por computador expirada".to_owned(),
                        detalhe: "O prazo da espera por computador encerrou sem reconexão."
                            .to_owned(),
                        rota_destino: exp.sessao_id.as_deref().map(|s| format!("/conversas/{s}")),
                        silencioso: false,
                        origem_taxa: None,
                        agora_s: agora_s.max(exp.criado_em),
                    },
                    redator,
                )
                .await;
        }
        Ok(expiradas)
    }

    /// Cancela manualmente ou manda seguir sem nó (`cancelada_manual` / `seguiu_sem_no`, `C6-23.3`).
    pub async fn encerrar_espera_no_manual(
        &self,
        espera_id: &str,
        solicitante_pessoa: &str,
        seguir_sem_no: bool,
        agora_s: i64,
    ) -> Result<EsperaNoRegistro, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let estado_destino = if seguir_sem_no {
            "seguiu_sem_no"
        } else {
            "cancelada_manual"
        };
        tx_imediata!(&self.nucleo, |conn| {
            let conta = carregar_conta_basica_tx(conn, solicitante_pessoa).await?;
            if conta.escopo_acesso == "so_apps" {
                return Err(ErroRepositorioC6::somente_apps());
            }
            if conta.estado != "ativa" {
                return Err(ErroRepositorioC6::isolamento_no_a7());
            }
            let atual: EsperaNoRow = sqlx::query_as(
                "SELECT id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                        fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em \
                   FROM agenda_esperas_no WHERE id = ?1",
            )
            .bind(espera_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .ok_or_else(|| {
                ErroRepositorioC6::nao_encontrado(
                    "espera_no.nao_encontrada",
                    "Espera por nó não encontrada.",
                )
            })?;
            if atual.pessoa != solicitante_pessoa && conta.papel != "administrador" {
                return Err(ErroRepositorioC6::isolamento_no_a7());
            }
            if atual.estado != "aguardando" {
                return Err(ErroRepositorioC6::conflito(
                    "espera_no.ja_encerrada",
                    "Espera por nó já foi encerrada.",
                ));
            }
            let tempo_ef = agora_s.max(atual.criado_em);
            let row: EsperaNoRow = sqlx::query_as(
                "UPDATE agenda_esperas_no \
                    SET estado = ?1, resolvida_em = ?2 \
                  WHERE id = ?3 AND estado = 'aguardando' \
                 RETURNING id, pessoa, no_id, usuario_so_esperado, sessao_id, item_id, motivo, \
                    fencing_token, estado, criado_em, expira_em, acordada_em, resolvida_em",
            )
            .bind(estado_destino)
            .bind(tempo_ef)
            .bind(espera_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            let reg = EsperaNoRegistro::try_from(row)?;
            let _ = enfileirar_outbox_tx(
                conn,
                &NovoEventoOutbox {
                    sessao_id: reg.sessao_id.as_deref().unwrap_or(""),
                    no_id: &reg.no_id,
                    area_id: "",
                    pessoa: &reg.pessoa,
                    nome: "espera.no_encerrada",
                    payload: &json!({
                        "espera_id": reg.id,
                        "no_id": reg.no_id,
                        "estado": estado_destino,
                    }),
                    criado_em: tempo_ef,
                },
            )
            .await?;
            Ok(reg)
        })
    }

    // -------------------------------------------------------------------------
    // Grupo 7 — Importação Idempotente `2x` (`C6-25`), Virada `N6` (`C6-27`),
    // Logs `<= 256 KiB`, Telemetria `P14` (`C6-28`), Auditoria e Outbox `CM-2.4`
    // -------------------------------------------------------------------------

    /// Executa importação idempotente de rotinas `.md`, scripts `crontab` (`pendente_n3`),
    /// agendados e referências de chave (`C6-25`):
    /// - `ensaiar = true`: valida e calcula relatório sem gravar nenhum byte em `nucleo.db`;
    /// - `ensaiar = false`: persiste atomicamente em `agenda_itens` (`dono_motor = 'antigo'`),
    ///   `agenda_scripts` (`estado_aprovacao = 'pendente_n3'`), `agenda_leases` e
    ///   `agenda_migracao_estado` (`ON CONFLICT(origem_tipo, origem_chave) DO UPDATE`),
    ///   garantindo `0` duplicatas em execuções `2x`.
    pub async fn importar_lote_agenda(
        &self,
        lote: &LoteImportacaoAgenda,
        ensaiar: bool,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<RelatorioImportacao, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let mut conn_leitura = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
        let so_apps_rows: Vec<PessoaSimplesRow> =
            sqlx::query_as("SELECT pessoa FROM auth_contas WHERE escopo_acesso = 'so_apps'")
                .fetch_all(&mut *conn_leitura)
                .await
                .map_err(mapear_erro_sqlx)?;
        let contas_so_apps: BTreeSet<String> = so_apps_rows.into_iter().map(|r| r.pessoa).collect();
        drop(conn_leitura);

        // Valida integralmente no importador puro primeiro (`ensaiar = false` na instância
        // local em memória para popular `registros()` apenas com as chaves aceitas sem segredo
        // em claro nem colisão intra-lote).
        let mut importador_puro = EstadoImportadorAgenda::novo();
        let relatorio_base =
            importador_puro.importar_lote(lote, false, &contas_so_apps, redator)?;
        let chaves_aceitas: BTreeSet<ChaveDedupImportacao> =
            importador_puro.registros().keys().cloned().collect();

        if ensaiar {
            // Consulta somente leitura do estado existente para o --ensaiar refletir com precisão
            // o que seria importado, atualizado ou inalterado contra o banco atual (0 bytes gravados).
            struct EstadoMigPrevRow {
                origem_tipo: String,
                origem_chave: String,
                item_id: String,
                hash_origem_sha256: String,
                dono_motor: String,
            }
            impl_from_row_sqlite!(EstadoMigPrevRow {
                origem_tipo,
                origem_chave,
                item_id,
                hash_origem_sha256,
                dono_motor,
            });
            struct ScriptEstadoRow {
                item_id: String,
                estado_aprovacao: String,
            }
            impl_from_row_sqlite!(ScriptEstadoRow {
                item_id,
                estado_aprovacao,
            });
            struct ItemChaveExistenteRow {
                id: String,
                pessoa: String,
                tipo: String,
                slug: String,
            }
            impl_from_row_sqlite!(ItemChaveExistenteRow {
                id,
                pessoa,
                tipo,
                slug,
            });
            let mut conn_ro = self.nucleo.acquire().await.map_err(mapear_erro_sqlx)?;
            let prev_rows: Vec<EstadoMigPrevRow> = sqlx::query_as(
                "SELECT me.origem_tipo, me.origem_chave, me.item_id, me.hash_origem_sha256, \
                        ai.dono_motor \
                   FROM agenda_migracao_estado me \
                   JOIN agenda_itens ai ON ai.id = me.item_id",
            )
            .fetch_all(&mut *conn_ro)
            .await
            .map_err(mapear_erro_sqlx)?;
            let scr_rows: Vec<ScriptEstadoRow> =
                sqlx::query_as("SELECT item_id, estado_aprovacao FROM agenda_scripts")
                    .fetch_all(&mut *conn_ro)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            let itens_rows: Vec<ItemChaveExistenteRow> =
                sqlx::query_as("SELECT id, pessoa, tipo, slug FROM agenda_itens")
                    .fetch_all(&mut *conn_ro)
                    .await
                    .map_err(mapear_erro_sqlx)?;
            drop(conn_ro);

            let prev_mapa: BTreeMap<(String, String), (String, String, String)> = prev_rows
                .into_iter()
                .map(|r| {
                    (
                        (r.origem_tipo, r.origem_chave),
                        (r.item_id, r.hash_origem_sha256, r.dono_motor),
                    )
                })
                .collect();
            let scr_mapa: BTreeMap<String, String> = scr_rows
                .into_iter()
                .map(|r| (r.item_id, r.estado_aprovacao))
                .collect();
            let itens_unicos: BTreeMap<(String, String, String), String> = itens_rows
                .into_iter()
                .map(|r| ((r.pessoa, r.tipo, r.slug), r.id))
                .collect();

            let mut importados = 0usize;
            let mut atualizados = 0usize;
            let mut inalterados = 0usize;
            let mut scripts_pendentes_n3 = 0usize;
            let mut colisoes = relatorio_base.colisoes;

            let mut vistos_ensaio: BTreeSet<(String, String)> = BTreeSet::new();

            for ent in &lote.rotinas_so {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::RotinaSo,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_ensaio.insert(("rotina_so".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let modo_norm = ent.modo.trim().to_ascii_lowercase();
                let tipo_str = match modo_norm.as_str() {
                    "script" => "script",
                    "agente" => "rotina_agente",
                    _ => continue,
                };
                let Ok(hash_orig) = hash_origem_rotina_so(ent) else {
                    continue;
                };
                match prev_mapa.get(&("rotina_so".to_owned(), origem_chave.clone())) {
                    Some((iid, h, dono)) if dono == "novo" || h == &hash_orig => {
                        inalterados += 1;
                        if ent.tem_script()
                            && scr_mapa.get(iid).map(String::as_str) != Some("aprovado")
                        {
                            scripts_pendentes_n3 += 1;
                        }
                    }
                    Some(_) => {
                        atualizados += 1;
                        if ent.tem_script() {
                            scripts_pendentes_n3 += 1;
                        }
                    }
                    None => {
                        let chave_u = (ent.pessoa.clone(), tipo_str.to_owned(), ent.slug.clone());
                        if let Some(id_conf) = itens_unicos.get(&chave_u) {
                            colisoes.push(ColisaoImportacao {
                                origem_tipo: OrigemImportacao::RotinaSo,
                                origem_chave,
                                conflita_com_origem_chave: id_conf.clone(),
                                chave_unica: format!("{}:{tipo_str}:{}", ent.pessoa, ent.slug),
                            });
                            continue;
                        }
                        importados += 1;
                        if ent.tem_script() {
                            scripts_pendentes_n3 += 1;
                        }
                    }
                }
            }

            for ent in &lote.rotinas_md {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::RotinaMd,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                let Ok(rot) = parsear_rotina_md(ent.conteudo_md.as_bytes()) else {
                    continue;
                };
                if !vistos_ensaio.insert(("rotina_md".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let hash_orig = sha256_hex(
                    format!(
                        "rotina_md:{}:{}:{}:{}",
                        ent.pessoa, ent.slug, ent.arquivo_md_rel, rot.sha256_conteudo
                    )
                    .as_bytes(),
                );
                match prev_mapa.get(&("rotina_md".to_owned(), origem_chave.clone())) {
                    Some((_, h, dono)) if dono == "novo" || h == &hash_orig => inalterados += 1,
                    Some(_) => atualizados += 1,
                    None => {
                        let chave_u = (
                            ent.pessoa.clone(),
                            "rotina_agente".to_owned(),
                            ent.slug.clone(),
                        );
                        if let Some(id_conf) = itens_unicos.get(&chave_u) {
                            colisoes.push(ColisaoImportacao {
                                origem_tipo: OrigemImportacao::RotinaMd,
                                origem_chave,
                                conflita_com_origem_chave: id_conf.clone(),
                                chave_unica: format!("{}:rotina_agente:{}", ent.pessoa, ent.slug),
                            });
                            continue;
                        }
                        importados += 1;
                    }
                }
            }

            for ent in &lote.scripts_crontab {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::ScriptCrontab,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_ensaio.insert(("script_crontab".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let Ok(hash_orig) = hash_origem_script_crontab(ent) else {
                    continue;
                };
                match prev_mapa.get(&("script_crontab".to_owned(), origem_chave.clone())) {
                    Some((iid, h, dono)) if dono == "novo" || h == &hash_orig => {
                        inalterados += 1;
                        if scr_mapa.get(iid).map(String::as_str) != Some("aprovado") {
                            scripts_pendentes_n3 += 1;
                        }
                    }
                    Some(_) => {
                        atualizados += 1;
                        scripts_pendentes_n3 += 1;
                    }
                    None => {
                        let chave_u = (ent.pessoa.clone(), "script".to_owned(), ent.slug.clone());
                        if let Some(id_conf) = itens_unicos.get(&chave_u) {
                            colisoes.push(ColisaoImportacao {
                                origem_tipo: OrigemImportacao::ScriptCrontab,
                                origem_chave,
                                conflita_com_origem_chave: id_conf.clone(),
                                chave_unica: format!("{}:script:{}", ent.pessoa, ent.slug),
                            });
                            continue;
                        }
                        importados += 1;
                        scripts_pendentes_n3 += 1;
                    }
                }
            }

            for ent in &lote.agendados {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::Agendado,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_ensaio.insert(("agendado".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let cron_expr = ent.quando.como_texto_frontmatter();
                let Ok(fuso_val) = validar_fuso_iana(&ent.fuso) else {
                    continue;
                };
                let hash_orig = hash_origem_agendado(ent, &cron_expr, &fuso_val);
                match prev_mapa.get(&("agendado".to_owned(), origem_chave.clone())) {
                    Some((_, h, dono)) if dono == "novo" || h == &hash_orig => inalterados += 1,
                    Some(_) => atualizados += 1,
                    None => {
                        let chave_u = (ent.pessoa.clone(), "agendado".to_owned(), ent.slug.clone());
                        if let Some(id_conf) = itens_unicos.get(&chave_u) {
                            colisoes.push(ColisaoImportacao {
                                origem_tipo: OrigemImportacao::Agendado,
                                origem_chave,
                                conflita_com_origem_chave: id_conf.clone(),
                                chave_unica: format!("{}:agendado:{}", ent.pessoa, ent.slug),
                            });
                            continue;
                        }
                        importados += 1;
                    }
                }
            }

            return Ok(RelatorioImportacao {
                ensaio: true,
                total_analisados: relatorio_base.total_analisados,
                importados,
                atualizados,
                inalterados,
                scripts_pendentes_n3,
                chaves_refs_delegadas: relatorio_base.chaves_refs_delegadas,
                colisoes,
                erros: relatorio_base.erros,
            });
        }

        tx_imediata!(&self.nucleo, |conn| {
            struct PrevMigItemRow {
                item_id: String,
                hash_origem_sha256: String,
                dono_motor: String,
            }
            impl_from_row_sqlite!(PrevMigItemRow {
                item_id,
                hash_origem_sha256,
                dono_motor,
            });

            let mut importados = 0usize;
            let mut atualizados = 0usize;
            let mut inalterados = 0usize;
            let mut scripts_pendentes_n3 = 0usize;
            let mut colisoes = relatorio_base.colisoes;
            let mut vistos_tx: BTreeSet<(String, String)> = BTreeSet::new();

            // 0. Rotinas `rotinas_so` (modo `script` ou `agente`, sempre `dono_motor = 'antigo'`;
            //    scripts e `gate_cmd` nascem `pendente_n3` e preservam aprovação se inalterados).
            for ent in &lote.rotinas_so {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::RotinaSo,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_tx.insert(("rotina_so".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let Ok(nome_val) = validar_nome_agenda(&ent.nome) else {
                    continue;
                };
                let Ok(fuso_val) = validar_fuso_iana(&ent.fuso) else {
                    continue;
                };
                let Ok(teto) = validar_teto_min(ent.teto_min, false) else {
                    continue;
                };
                let modo_norm = ent.modo.trim().to_ascii_lowercase();
                let tipo_str = match modo_norm.as_str() {
                    "script" => "script",
                    "agente" => "rotina_agente",
                    _ => continue,
                };
                let cron_limpo = ent.cron_expr.trim();
                let lote_idx = i64::from(ent.lote_virada.unwrap_or(0).min(3));
                let hash_orig = hash_origem_rotina_so(ent)?;
                let prev_mig: Option<PrevMigItemRow> = sqlx::query_as(
                    "SELECT me.item_id, me.hash_origem_sha256, ai.dono_motor \
                       FROM agenda_migracao_estado me \
                       JOIN agenda_itens ai ON ai.id = me.item_id \
                      WHERE me.origem_tipo = 'rotina_so' AND me.origem_chave = ?1",
                )
                .bind(&origem_chave)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(ref pm) = prev_mig
                    && (pm.dono_motor == "novo" || pm.hash_origem_sha256 == hash_orig)
                {
                    inalterados += 1;
                    if ent.tem_script() {
                        let estado_atual: Option<String> = sqlx::query_scalar(
                            "SELECT estado_aprovacao FROM agenda_scripts WHERE item_id = ?1",
                        )
                        .bind(&pm.item_id)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        if estado_atual.as_deref() != Some("aprovado") {
                            scripts_pendentes_n3 += 1;
                        }
                    }
                    continue;
                }

                struct RotinaItemPrevioRow {
                    id: String,
                    area_id: Option<String>,
                    no_id: Option<String>,
                }
                impl_from_row_sqlite!(RotinaItemPrevioRow { id, area_id, no_id });

                let item_previo: Option<RotinaItemPrevioRow> = sqlx::query_as(
                    "SELECT id, area_id, no_id FROM agenda_itens \
                      WHERE pessoa = ?1 AND tipo = ?2 AND slug = ?3",
                )
                .bind(&ent.pessoa)
                .bind(tipo_str)
                .bind(&ent.slug)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_mig.is_none()
                    && let Some(ref ip) = item_previo
                {
                    colisoes.push(ColisaoImportacao {
                        origem_tipo: OrigemImportacao::RotinaSo,
                        origem_chave,
                        conflita_com_origem_chave: ip.id.clone(),
                        chave_unica: format!("{}:{tipo_str}:{}", ent.pessoa, ent.slug),
                    });
                    continue;
                }
                let prev_hash = prev_mig.as_ref().map(|p| p.hash_origem_sha256.clone());

                let novo_id = gerar_id_c6("migrs")?;
                let alvo_id = item_previo
                    .as_ref()
                    .map_or_else(|| novo_id.clone(), |p| p.id.clone());
                let script_prev = if item_previo.is_some() {
                    carregar_script_tx(&mut *conn, &alvo_id).await?
                } else {
                    None
                };

                let tem_script = ent.tem_script();
                let args_json = serializar_json(&ent.args)?;
                let env_json = serializar_json(&ent.env_nao_secreto)?;
                let chaves_json = serializar_json(&ent.chaves_refs)?;
                let hash_exec = if tem_script {
                    let spec_entrada = EntradaScriptC6 {
                        item_id: alvo_id.clone(),
                        pessoa: ent.pessoa.clone(),
                        area_id: ent.area_id.clone(),
                        no_id: item_previo.as_ref().and_then(|p| p.no_id.clone()),
                        modo_exec: ent.modo_exec,
                        executavel: ent.executavel.clone(),
                        args: ent.args.clone(),
                        comando_shell: ent.comando_shell.clone(),
                        cwd_rel: ent.cwd_rel.clone(),
                        env_nao_secreto: ent.env_nao_secreto.clone(),
                        chaves_refs: ent.chaves_refs.clone(),
                    };
                    spec_entrada.validar()?;
                    Some(hash_exec_sha256_c6(&spec_entrada))
                } else {
                    None
                };

                let era_aprovado = script_prev
                    .as_ref()
                    .is_some_and(|s| s.estado_aprovacao == EstadoAprovacaoScript::Aprovado);
                let area_mudou = item_previo
                    .as_ref()
                    .is_some_and(|p| p.area_id != ent.area_id);
                let preservar_aprovacao = tem_script
                    && era_aprovado
                    && !area_mudou
                    && script_prev
                        .as_ref()
                        .zip(hash_exec.as_ref())
                        .is_some_and(|(s, h)| {
                            &s.hash_exec_sha256 == h && s.codigo_vazia == ent.codigo_vazia
                        });
                let rebaixou_aprovado = era_aprovado && !preservar_aprovacao;

                if rebaixou_aprovado {
                    if let Some(ref d_id) =
                        script_prev.as_ref().and_then(|s| s.desafio_n3_id.as_ref())
                    {
                        sqlx::query(
                            "UPDATE auth_desafios SET estado = 'queimado' \
                              WHERE id = ?1 AND estado = 'consumido'",
                        )
                        .bind(d_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    }
                    sqlx::query(
                        "UPDATE agenda_scripts \
                            SET estado_aprovacao = 'pendente_n3', \
                                aprov_selo_hmac = NULL, \
                                aprovado_por = NULL, \
                                desafio_n3_id = NULL, \
                                desafio_n3_hash = NULL, \
                                aprovado_em = NULL, \
                                atualizado_em = ?1 \
                          WHERE item_id = ?2",
                    )
                    .bind(agora_s)
                    .bind(&alvo_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                let fuso_cron = nucleo_fundacao::cron::FusoCron::parse(&fuso_val)
                    .unwrap_or(nucleo_fundacao::cron::FusoCron::Utc);
                let period_min = (!cron_limpo.is_empty()).then(|| {
                    let m = nucleo_fundacao::cron::intervalo_estimado_min(
                        cron_limpo,
                        fuso_cron,
                        agora_s.saturating_mul(1000),
                    );
                    u32::try_from(m.max(1)).unwrap_or(60)
                });
                let politica_misfire =
                    PoliticaMisfire::padrao_para(period_min, false, false).as_str();
                let politica_aviso = if tipo_str == "script" {
                    "so_erro"
                } else {
                    "quando_precisar"
                };
                let proxima_em = if ent.ligada && !cron_limpo.is_empty() {
                    calcular_proximo_disparo_cron(cron_limpo, &fuso_val, agora_s)
                } else {
                    None
                };
                let etag = gerar_etag(&hash_orig, agora_s);
                let descricao_ok: String = ent.descricao.chars().take(500).collect();

                let item_id: String = if preservar_aprovacao {
                    sqlx::query_scalar(
                        "UPDATE agenda_itens \
                            SET nome = ?1, \
                                descricao = ?2, \
                                rotina_so_id = COALESCE(?3, rotina_so_id), \
                                ligada = ?4, \
                                cron_expr = ?5, \
                                fuso = ?6, \
                                teto_min = ?7, \
                                proxima_em = ?8, \
                                etag = ?9, \
                                atualizado_em = ?10 \
                          WHERE id = ?11 \
                         RETURNING id",
                    )
                    .bind(&nome_val)
                    .bind(&descricao_ok)
                    .bind(ent.rotina_so_id)
                    .bind(i64::from(ent.ligada))
                    .bind(cron_limpo)
                    .bind(&fuso_val)
                    .bind(i64::from(teto))
                    .bind(proxima_em)
                    .bind(&etag)
                    .bind(agora_s)
                    .bind(&alvo_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                } else {
                    let ligada_update = if rebaixou_aprovado {
                        0i64
                    } else {
                        i64::from(ent.ligada)
                    };
                    let suspensa_update = if rebaixou_aprovado { "manual" } else { "" };
                    sqlx::query_scalar(
                        "INSERT INTO agenda_itens ( \
                            id, tipo, pessoa, area_id, slug, nome, descricao, rotina_so_id, \
                            dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                            tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, autoridade, \
                            proxima_em, etag, criado_em, atualizado_em \
                         ) VALUES ( \
                            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, \
                            'antigo', ?9, ?10, ?11, ?12, ?13, \
                            300, 'pular_se_rodando', ?14, ?15, 'rotina', \
                            ?16, ?17, ?18, ?18 \
                         ) \
                         ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                            area_id = excluded.area_id, \
                            nome = excluded.nome, \
                            descricao = excluded.descricao, \
                            rotina_so_id = COALESCE(excluded.rotina_so_id, agenda_itens.rotina_so_id), \
                            ligada = excluded.ligada, \
                            suspensa_por = excluded.suspensa_por, \
                            cron_expr = excluded.cron_expr, \
                            fuso = excluded.fuso, \
                            politica_misfire = excluded.politica_misfire, \
                            teto_min = excluded.teto_min, \
                            proxima_em = excluded.proxima_em, \
                            etag = excluded.etag, \
                            atualizado_em = excluded.atualizado_em \
                         RETURNING id",
                    )
                    .bind(&alvo_id)
                    .bind(tipo_str)
                    .bind(&ent.pessoa)
                    .bind(&ent.area_id)
                    .bind(&ent.slug)
                    .bind(&nome_val)
                    .bind(&descricao_ok)
                    .bind(ent.rotina_so_id)
                    .bind(ligada_update)
                    .bind(suspensa_update)
                    .bind(cron_limpo)
                    .bind(&fuso_val)
                    .bind(politica_misfire)
                    .bind(i64::from(teto))
                    .bind(politica_aviso)
                    .bind(proxima_em)
                    .bind(&etag)
                    .bind(agora_s)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                };

                if tem_script {
                    if !preservar_aprovacao && let Some(ref h_exec) = hash_exec {
                        sqlx::query(
                            "INSERT INTO agenda_scripts ( \
                                item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                                env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
                                estado_aprovacao, hash_exec_sha256, atualizado_em \
                             ) VALUES ( \
                                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pendente_n3', ?10, ?11 \
                             ) \
                             ON CONFLICT(item_id) DO UPDATE SET \
                                modo_exec = excluded.modo_exec, \
                                executavel = excluded.executavel, \
                                args_json = excluded.args_json, \
                                comando_shell = excluded.comando_shell, \
                                cwd_rel = excluded.cwd_rel, \
                                env_nao_secreto_json = excluded.env_nao_secreto_json, \
                                chaves_refs_json = excluded.chaves_refs_json, \
                                codigo_vazia = excluded.codigo_vazia, \
                                estado_aprovacao = 'pendente_n3', \
                                hash_exec_sha256 = excluded.hash_exec_sha256, \
                                aprov_selo_hmac = NULL, \
                                aprovado_por = NULL, \
                                desafio_n3_id = NULL, \
                                desafio_n3_hash = NULL, \
                                aprovado_em = NULL, \
                                atualizado_em = excluded.atualizado_em",
                        )
                        .bind(&item_id)
                        .bind(ent.modo_exec.as_str())
                        .bind(&ent.executavel)
                        .bind(&args_json)
                        .bind(&ent.comando_shell)
                        .bind(&ent.cwd_rel)
                        .bind(&env_json)
                        .bind(&chaves_json)
                        .bind(ent.codigo_vazia.map(i64::from))
                        .bind(h_exec)
                        .bind(agora_s)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                        scripts_pendentes_n3 += 1;
                    }
                } else if script_prev.is_some() {
                    sqlx::query("DELETE FROM agenda_scripts WHERE item_id = ?1")
                        .bind(&item_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                }

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&item_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_migracao_estado \
                     (origem_tipo, origem_chave, item_id, lote_virada, hash_origem_sha256, importado_em) \
                     VALUES ('rotina_so', ?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(origem_tipo, origem_chave) DO UPDATE SET \
                        item_id = excluded.item_id, \
                        lote_virada = excluded.lote_virada, \
                        hash_origem_sha256 = excluded.hash_origem_sha256, \
                        importado_em = excluded.importado_em",
                )
                .bind(&origem_chave)
                .bind(&item_id)
                .bind(lote_idx)
                .bind(&hash_orig)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_hash.is_some() {
                    atualizados += 1;
                } else {
                    importados += 1;
                }
            }

            // 1. Rotinas `.md` (`dono_motor = 'antigo'`).
            for ent in &lote.rotinas_md {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::RotinaMd,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_tx.insert(("rotina_md".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let Ok(rot) = parsear_rotina_md(ent.conteudo_md.as_bytes()) else {
                    continue;
                };
                let lote_idx = i64::from(ent.lote_virada.unwrap_or(0).min(3));
                let hash_orig = sha256_hex(
                    format!(
                        "rotina_md:{}:{}:{}:{}",
                        ent.pessoa, ent.slug, ent.arquivo_md_rel, rot.sha256_conteudo
                    )
                    .as_bytes(),
                );
                let prev_mig: Option<PrevMigItemRow> = sqlx::query_as(
                    "SELECT me.item_id, me.hash_origem_sha256, ai.dono_motor \
                       FROM agenda_migracao_estado me \
                       JOIN agenda_itens ai ON ai.id = me.item_id \
                      WHERE me.origem_tipo = 'rotina_md' AND me.origem_chave = ?1",
                )
                .bind(&origem_chave)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(ref pm) = prev_mig
                    && (pm.dono_motor == "novo" || pm.hash_origem_sha256 == hash_orig)
                {
                    inalterados += 1;
                    continue;
                }

                if prev_mig.is_none() {
                    let conflito_id: Option<String> = sqlx::query_scalar(
                        "SELECT id FROM agenda_itens \
                          WHERE pessoa = ?1 AND tipo = 'rotina_agente' AND slug = ?2",
                    )
                    .bind(&ent.pessoa)
                    .bind(&ent.slug)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    if let Some(cid) = conflito_id {
                        colisoes.push(ColisaoImportacao {
                            origem_tipo: OrigemImportacao::RotinaMd,
                            origem_chave,
                            conflita_com_origem_chave: cid,
                            chave_unica: format!("{}:rotina_agente:{}", ent.pessoa, ent.slug),
                        });
                        continue;
                    }
                }
                let prev_hash = prev_mig.as_ref().map(|p| p.hash_origem_sha256.clone());

                let novo_id = gerar_id_c6("migrot")?;
                let cron_expr = rot.quando.como_texto_frontmatter();
                let proxima_em = if rot.ligada {
                    calcular_proximo_disparo_cron(&cron_expr, &rot.fuso, agora_s)
                } else {
                    None
                };
                let etag = gerar_etag(&hash_orig, agora_s);
                let item_id: String = sqlx::query_scalar(
                    "INSERT INTO agenda_itens ( \
                        id, tipo, pessoa, area_id, slug, nome, descricao, \
                        dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                        tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, autoridade, \
                        arquivo_md_rel, arquivo_md_sha256, proxima_em, etag, criado_em, atualizado_em \
                     ) VALUES ( \
                        ?1, 'rotina_agente', ?2, ?3, ?4, ?5, '', \
                        'antigo', ?6, '', ?7, ?8, 'pular', \
                        300, 'pular_se_rodando', 30, ?9, 'rotina', \
                        ?10, ?11, ?12, ?13, ?14, ?14 \
                     ) \
                     ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                        area_id = excluded.area_id, \
                        nome = excluded.nome, \
                        ligada = excluded.ligada, \
                        cron_expr = excluded.cron_expr, \
                        fuso = excluded.fuso, \
                        politica_aviso = excluded.politica_aviso, \
                        arquivo_md_rel = excluded.arquivo_md_rel, \
                        arquivo_md_sha256 = excluded.arquivo_md_sha256, \
                        proxima_em = excluded.proxima_em, \
                        etag = excluded.etag, \
                        atualizado_em = excluded.atualizado_em \
                     RETURNING id",
                )
                .bind(&novo_id)
                .bind(&ent.pessoa)
                .bind(&ent.area_id)
                .bind(&ent.slug)
                .bind(&rot.nome)
                .bind(i64::from(rot.ligada))
                .bind(&cron_expr)
                .bind(&rot.fuso)
                .bind(rot.avisar.as_str())
                .bind(&ent.arquivo_md_rel)
                .bind(&rot.sha256_conteudo)
                .bind(proxima_em)
                .bind(&etag)
                .bind(agora_s)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&item_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_migracao_estado \
                     (origem_tipo, origem_chave, item_id, lote_virada, hash_origem_sha256, importado_em) \
                     VALUES ('rotina_md', ?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(origem_tipo, origem_chave) DO UPDATE SET \
                        item_id = excluded.item_id, \
                        lote_virada = excluded.lote_virada, \
                        hash_origem_sha256 = excluded.hash_origem_sha256, \
                        importado_em = excluded.importado_em",
                )
                .bind(&origem_chave)
                .bind(&item_id)
                .bind(lote_idx)
                .bind(&hash_orig)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_hash.is_some() {
                    atualizados += 1;
                } else {
                    importados += 1;
                }
            }

            // 2. Scripts `crontab` (sempre `dono_motor = 'antigo'` e `estado_aprovacao = 'pendente_n3'`).
            for ent in &lote.scripts_crontab {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::ScriptCrontab,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_tx.insert(("script_crontab".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let Ok(nome_val) = validar_nome_agenda(&ent.nome) else {
                    continue;
                };
                let Ok(fuso_val) = validar_fuso_iana(&ent.fuso) else {
                    continue;
                };
                let Ok(teto) = validar_teto_min(ent.teto_min, false) else {
                    continue;
                };
                let lote_idx = i64::from(ent.lote_virada.unwrap_or(0).min(3));
                let args_json = serializar_json(&ent.args)?;
                let env_json = serializar_json(&ent.env_nao_secreto)?;
                let chaves_json = serializar_json(&ent.chaves_refs)?;
                let hash_orig = hash_origem_script_crontab(ent)?;

                let prev_mig: Option<PrevMigItemRow> = sqlx::query_as(
                    "SELECT me.item_id, me.hash_origem_sha256, ai.dono_motor \
                       FROM agenda_migracao_estado me \
                       JOIN agenda_itens ai ON ai.id = me.item_id \
                      WHERE me.origem_tipo = 'script_crontab' AND me.origem_chave = ?1",
                )
                .bind(&origem_chave)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if let Some(ref pm) = prev_mig
                    && (pm.dono_motor == "novo" || pm.hash_origem_sha256 == hash_orig)
                {
                    inalterados += 1;
                    let estado_atual: Option<String> = sqlx::query_scalar(
                        "SELECT estado_aprovacao FROM agenda_scripts WHERE item_id = ?1",
                    )
                    .bind(&pm.item_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    if estado_atual.as_deref() != Some("aprovado") {
                        scripts_pendentes_n3 += 1;
                    }
                    continue;
                }

                struct ScriptItemPrevioRow {
                    id: String,
                    area_id: Option<String>,
                    no_id: Option<String>,
                }
                impl_from_row_sqlite!(ScriptItemPrevioRow { id, area_id, no_id });

                let item_previo: Option<ScriptItemPrevioRow> = sqlx::query_as(
                    "SELECT id, area_id, no_id FROM agenda_itens \
                      WHERE pessoa = ?1 AND tipo = 'script' AND slug = ?2",
                )
                .bind(&ent.pessoa)
                .bind(&ent.slug)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_mig.is_none()
                    && let Some(ref ip) = item_previo
                {
                    colisoes.push(ColisaoImportacao {
                        origem_tipo: OrigemImportacao::ScriptCrontab,
                        origem_chave,
                        conflita_com_origem_chave: ip.id.clone(),
                        chave_unica: format!("{}:script:{}", ent.pessoa, ent.slug),
                    });
                    continue;
                }
                let prev_hash = prev_mig.as_ref().map(|p| p.hash_origem_sha256.clone());

                let novo_id = gerar_id_c6("migscr")?;
                let alvo_id = item_previo
                    .as_ref()
                    .map_or_else(|| novo_id.clone(), |p| p.id.clone());
                let script_prev = if item_previo.is_some() {
                    carregar_script_tx(&mut *conn, &alvo_id).await?
                } else {
                    None
                };

                let spec_entrada = EntradaScriptC6 {
                    item_id: alvo_id.clone(),
                    pessoa: ent.pessoa.clone(),
                    area_id: ent.area_id.clone(),
                    no_id: item_previo.as_ref().and_then(|p| p.no_id.clone()),
                    modo_exec: ent.modo_exec,
                    executavel: ent.executavel.clone(),
                    args: ent.args.clone(),
                    comando_shell: ent.comando_shell.clone(),
                    cwd_rel: ent.cwd_rel.clone(),
                    env_nao_secreto: ent.env_nao_secreto.clone(),
                    chaves_refs: ent.chaves_refs.clone(),
                };
                spec_entrada.validar()?;
                let hash_exec = hash_exec_sha256_c6(&spec_entrada);

                let era_aprovado = script_prev
                    .as_ref()
                    .is_some_and(|s| s.estado_aprovacao == EstadoAprovacaoScript::Aprovado);
                let area_mudou = item_previo
                    .as_ref()
                    .is_some_and(|p| p.area_id != ent.area_id);
                let preservar_aprovacao = era_aprovado
                    && !area_mudou
                    && script_prev
                        .as_ref()
                        .is_some_and(|s| s.hash_exec_sha256 == hash_exec);
                let rebaixou_aprovado = era_aprovado && !preservar_aprovacao;

                // Se um script aprovado teve `area_id` ou `hash_exec` alterado, rebaixa `agenda_scripts`
                // ANTES do `UPDATE agenda_itens` para que `trg_agenda_itens_protege_script_aprovado_upd`
                // não aborte o lote inteiro, queimando eventual desafio anterior e suspendendo só este script.
                if rebaixou_aprovado {
                    if let Some(ref d_id) =
                        script_prev.as_ref().and_then(|s| s.desafio_n3_id.as_ref())
                    {
                        sqlx::query(
                            "UPDATE auth_desafios SET estado = 'queimado' \
                              WHERE id = ?1 AND estado = 'consumido'",
                        )
                        .bind(d_id)
                        .execute(&mut *conn)
                        .await
                        .map_err(mapear_erro_sqlx)?;
                    }
                    sqlx::query(
                        "UPDATE agenda_scripts \
                            SET estado_aprovacao = 'pendente_n3', \
                                aprov_selo_hmac = NULL, \
                                aprovado_por = NULL, \
                                desafio_n3_id = NULL, \
                                desafio_n3_hash = NULL, \
                                aprovado_em = NULL, \
                                atualizado_em = ?1 \
                          WHERE item_id = ?2",
                    )
                    .bind(agora_s)
                    .bind(&alvo_id)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                }

                let cron_limpo = ent.cron_expr.trim();
                let proxima_em = if ent.ligada {
                    calcular_proximo_disparo_cron(cron_limpo, &fuso_val, agora_s)
                } else {
                    None
                };
                let etag = gerar_etag(&hash_orig, agora_s);
                let item_id: String = if preservar_aprovacao {
                    sqlx::query_scalar(
                        "UPDATE agenda_itens \
                            SET nome = ?1, \
                                ligada = ?2, \
                                cron_expr = ?3, \
                                fuso = ?4, \
                                teto_min = ?5, \
                                proxima_em = ?6, \
                                etag = ?7, \
                                atualizado_em = ?8 \
                          WHERE id = ?9 \
                         RETURNING id",
                    )
                    .bind(&nome_val)
                    .bind(i64::from(ent.ligada))
                    .bind(cron_limpo)
                    .bind(&fuso_val)
                    .bind(i64::from(teto))
                    .bind(proxima_em)
                    .bind(&etag)
                    .bind(agora_s)
                    .bind(&alvo_id)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                } else {
                    let ligada_update = if rebaixou_aprovado {
                        0i64
                    } else {
                        i64::from(ent.ligada)
                    };
                    let suspensa_update = if rebaixou_aprovado { "manual" } else { "" };
                    sqlx::query_scalar(
                        "INSERT INTO agenda_itens ( \
                            id, tipo, pessoa, area_id, slug, nome, descricao, \
                            dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                            tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, autoridade, \
                            proxima_em, etag, criado_em, atualizado_em \
                         ) VALUES ( \
                            ?1, 'script', ?2, ?3, ?4, ?5, '', \
                            'antigo', ?6, ?7, ?8, ?9, 'pular', \
                            300, 'pular_se_rodando', ?10, 'so_erro', 'rotina', \
                            ?11, ?12, ?13, ?13 \
                         ) \
                         ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                            area_id = excluded.area_id, \
                            nome = excluded.nome, \
                            ligada = excluded.ligada, \
                            suspensa_por = excluded.suspensa_por, \
                            cron_expr = excluded.cron_expr, \
                            fuso = excluded.fuso, \
                            teto_min = excluded.teto_min, \
                            proxima_em = excluded.proxima_em, \
                            etag = excluded.etag, \
                            atualizado_em = excluded.atualizado_em \
                         RETURNING id",
                    )
                    .bind(&alvo_id)
                    .bind(&ent.pessoa)
                    .bind(&ent.area_id)
                    .bind(&ent.slug)
                    .bind(&nome_val)
                    .bind(ligada_update)
                    .bind(suspensa_update)
                    .bind(cron_limpo)
                    .bind(&fuso_val)
                    .bind(i64::from(teto))
                    .bind(proxima_em)
                    .bind(&etag)
                    .bind(agora_s)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?
                };

                if !preservar_aprovacao {
                    sqlx::query(
                        "INSERT INTO agenda_scripts ( \
                            item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
                            env_nao_secreto_json, chaves_refs_json, estado_aprovacao, \
                            hash_exec_sha256, atualizado_em \
                         ) VALUES ( \
                            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pendente_n3', ?9, ?10 \
                         ) \
                         ON CONFLICT(item_id) DO UPDATE SET \
                            modo_exec = excluded.modo_exec, \
                            executavel = excluded.executavel, \
                            args_json = excluded.args_json, \
                            comando_shell = excluded.comando_shell, \
                            cwd_rel = excluded.cwd_rel, \
                            env_nao_secreto_json = excluded.env_nao_secreto_json, \
                            chaves_refs_json = excluded.chaves_refs_json, \
                            estado_aprovacao = 'pendente_n3', \
                            hash_exec_sha256 = excluded.hash_exec_sha256, \
                            aprov_selo_hmac = NULL, \
                            aprovado_por = NULL, \
                            desafio_n3_id = NULL, \
                            desafio_n3_hash = NULL, \
                            aprovado_em = NULL, \
                            atualizado_em = excluded.atualizado_em",
                    )
                    .bind(&item_id)
                    .bind(ent.modo_exec.as_str())
                    .bind(&ent.executavel)
                    .bind(&args_json)
                    .bind(&ent.comando_shell)
                    .bind(&ent.cwd_rel)
                    .bind(&env_json)
                    .bind(&chaves_json)
                    .bind(&hash_exec)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    scripts_pendentes_n3 += 1;
                }

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&item_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_migracao_estado \
                     (origem_tipo, origem_chave, item_id, lote_virada, hash_origem_sha256, importado_em) \
                     VALUES ('script_crontab', ?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(origem_tipo, origem_chave) DO UPDATE SET \
                        item_id = excluded.item_id, \
                        lote_virada = excluded.lote_virada, \
                        hash_origem_sha256 = excluded.hash_origem_sha256, \
                        importado_em = excluded.importado_em",
                )
                .bind(&origem_chave)
                .bind(&item_id)
                .bind(lote_idx)
                .bind(&hash_orig)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_hash.is_some() {
                    atualizados += 1;
                } else {
                    importados += 1;
                }
            }

            // 3. Agendados (`dono_motor = 'antigo'`, preservando `autoridade = 'rotina'`).
            for ent in &lote.agendados {
                let origem_chave = ent.origem_chave.trim().to_owned();
                let chave = ChaveDedupImportacao {
                    origem_tipo: OrigemImportacao::Agendado,
                    origem_chave: origem_chave.clone(),
                };
                if !chaves_aceitas.contains(&chave) {
                    continue;
                }
                if !vistos_tx.insert(("agendado".to_owned(), origem_chave.clone())) {
                    continue;
                }
                let Ok(nome_val) = validar_nome_agenda(&ent.nome) else {
                    continue;
                };
                let Ok(fuso_val) = validar_fuso_iana(&ent.fuso) else {
                    continue;
                };
                let lote_idx = i64::from(ent.lote_virada.unwrap_or(0).min(3));
                let cron_expr = ent.quando.como_texto_frontmatter();
                let hash_orig = hash_origem_agendado(ent, &cron_expr, &fuso_val);
                let prev_mig: Option<PrevMigItemRow> = sqlx::query_as(
                    "SELECT me.item_id, me.hash_origem_sha256, ai.dono_motor \
                       FROM agenda_migracao_estado me \
                       JOIN agenda_itens ai ON ai.id = me.item_id \
                      WHERE me.origem_tipo = 'agendado' AND me.origem_chave = ?1",
                )
                .bind(&origem_chave)
                .fetch_optional(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if let Some(ref pm) = prev_mig
                    && (pm.dono_motor == "novo" || pm.hash_origem_sha256 == hash_orig)
                {
                    inalterados += 1;
                    continue;
                }

                if prev_mig.is_none() {
                    let conflito_id: Option<String> = sqlx::query_scalar(
                        "SELECT id FROM agenda_itens \
                          WHERE pessoa = ?1 AND tipo = 'agendado' AND slug = ?2",
                    )
                    .bind(&ent.pessoa)
                    .bind(&ent.slug)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;
                    if let Some(cid) = conflito_id {
                        colisoes.push(ColisaoImportacao {
                            origem_tipo: OrigemImportacao::Agendado,
                            origem_chave,
                            conflita_com_origem_chave: cid,
                            chave_unica: format!("{}:agendado:{}", ent.pessoa, ent.slug),
                        });
                        continue;
                    }
                }
                let prev_hash = prev_mig.as_ref().map(|p| p.hash_origem_sha256.clone());

                let novo_id = gerar_id_c6("migagd")?;
                let etag = gerar_etag(&hash_orig, agora_s);
                let proxima = if !ent.ligada {
                    None
                } else {
                    match ent.quando {
                        QuandoAgenda::Pontual { quando_epoch_s } => Some(quando_epoch_s),
                        _ => calcular_proximo_disparo_cron(&cron_expr, &fuso_val, agora_s),
                    }
                };
                let item_id: String = sqlx::query_scalar(
                    "INSERT INTO agenda_itens ( \
                        id, tipo, pessoa, area_id, slug, nome, descricao, agendado_id, \
                        dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                        tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, autoridade, \
                        proxima_em, etag, criado_em, atualizado_em \
                     ) VALUES ( \
                        ?1, 'agendado', ?2, ?3, ?4, ?5, '', ?6, \
                        'antigo', ?7, '', ?8, ?9, 'executar_uma_vez', \
                        300, 'pular_se_rodando', 30, 'quando_precisar', 'rotina', \
                        ?10, ?11, ?12, ?12 \
                     ) \
                     ON CONFLICT(pessoa, tipo, slug) DO UPDATE SET \
                        area_id = excluded.area_id, \
                        nome = excluded.nome, \
                        agendado_id = COALESCE(excluded.agendado_id, agenda_itens.agendado_id), \
                        ligada = excluded.ligada, \
                        cron_expr = excluded.cron_expr, \
                        fuso = excluded.fuso, \
                        proxima_em = excluded.proxima_em, \
                        etag = excluded.etag, \
                        atualizado_em = excluded.atualizado_em \
                     RETURNING id",
                )
                .bind(&novo_id)
                .bind(&ent.pessoa)
                .bind(&ent.area_id)
                .bind(&ent.slug)
                .bind(&nome_val)
                .bind(ent.agendado_id)
                .bind(i64::from(ent.ligada))
                .bind(&cron_expr)
                .bind(&fuso_val)
                .bind(proxima)
                .bind(&etag)
                .bind(agora_s)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
                     VALUES (?1, 0, 'livre', '') ON CONFLICT(item_id) DO NOTHING",
                )
                .bind(&item_id)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "INSERT INTO agenda_migracao_estado \
                     (origem_tipo, origem_chave, item_id, lote_virada, hash_origem_sha256, importado_em) \
                     VALUES ('agendado', ?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(origem_tipo, origem_chave) DO UPDATE SET \
                        item_id = excluded.item_id, \
                        lote_virada = excluded.lote_virada, \
                        hash_origem_sha256 = excluded.hash_origem_sha256, \
                        importado_em = excluded.importado_em",
                )
                .bind(&origem_chave)
                .bind(&item_id)
                .bind(lote_idx)
                .bind(&hash_orig)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                if prev_hash.is_some() {
                    atualizados += 1;
                } else {
                    importados += 1;
                }
            }

            Ok(RelatorioImportacao {
                ensaio: false,
                total_analisados: relatorio_base.total_analisados,
                importados,
                atualizados,
                inalterados,
                scripts_pendentes_n3,
                chaves_refs_delegadas: relatorio_base.chaves_refs_delegadas,
                colisoes,
                erros: relatorio_base.erros,
            })
        })
    }

    /// Troca atômica de `dono_motor` em lote (`POST /api/v1/agenda/dono-lote`, `C6-07.3`, `C6-27`):
    /// recusa toda a transação com `409 agenda.item_em_execucao` se QUALQUER item do lote possuir
    /// lease `estado = 'ativo'` (zero alteração parcial).
    pub async fn trocar_dono_motor_lote(
        &self,
        item_ids: &[String],
        opcoes: &OpcoesTrocaDonoLote<'_>,
        redator: &RedatorSegredos,
    ) -> Result<usize, ErroRepositorioC6> {
        validar_timestamp(opcoes.agora_s, "agora_s")?;
        if item_ids.is_empty() {
            return Ok(0);
        }

        let trocados = tx_imediata!(&self.nucleo, |conn| {
            // Valida 100% dos itens ANTES de alterar qualquer linha.
            let mut itens_lote = Vec::with_capacity(item_ids.len());
            for item_id in item_ids {
                let item = carregar_item_tx(conn, item_id).await?;
                if item.dono_motor != opcoes.de {
                    return Err(ErroRepositorioC6::conflito(
                        "agenda.dono_motor_divergente",
                        format!(
                            "Item '{}' está em dono_motor '{}' (esperado '{}').",
                            item.id,
                            item.dono_motor.as_str(),
                            opcoes.de.as_str()
                        ),
                    ));
                }
                let lease_ativo: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM agenda_leases WHERE item_id = ?1 AND estado = 'ativo'",
                )
                .bind(item_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
                if lease_ativo > 0 {
                    return Err(ErroRepositorioC6::item_em_execucao(item_id));
                }

                if opcoes.exigir_scripts_aprovados
                    && opcoes.para == DonoMotor::Novo
                    && let Some(script) = carregar_script_tx(conn, item_id).await?
                    && script.estado_aprovacao != EstadoAprovacaoScript::Aprovado
                {
                    return Err(ErroRepositorioC6::conflito(
                        "virada.script_sem_aprovacao",
                        format!(
                            "Script '{}' precisa estar aprovado (Nível 3) antes de virar para dono_motor='novo'.",
                            item_id
                        ),
                    )
                    .com_regra("C6-27"));
                }
                itens_lote.push(item);
            }

            let mut total = 0usize;
            for item in &itens_lote {
                // Ao virar para o novo motor (`C6-27`), garante que todo item recorrente ligado
                // com `proxima_em` ausente ou vencido receba o próximo disparo individual a partir
                // de `agora_s`, impedindo itens migrados invisíveis em `listar_itens_elegiveis`.
                let nova_proxima = if opcoes.para == DonoMotor::Novo
                    && item.ligada
                    && item.suspensa_por == MotivoSuspensaoItem::Nenhum
                    && item.proxima_em.is_none_or(|p| p < opcoes.agora_s)
                {
                    match QuandoAgenda::parse_frontmatter(&item.cron_expr) {
                        Ok(QuandoAgenda::Cron { .. } | QuandoAgenda::IntervaloMin { .. }) => {
                            calcular_proximo_disparo_cron(
                                &item.cron_expr,
                                &item.fuso,
                                opcoes.agora_s,
                            )
                            .or(item.proxima_em)
                        }
                        _ => item.proxima_em,
                    }
                } else {
                    item.proxima_em
                };
                let afetadas = sqlx::query(
                    "UPDATE agenda_itens \
                        SET dono_motor = ?1, proxima_em = ?2, atualizado_em = ?3 \
                      WHERE id = ?4 AND dono_motor = ?5",
                )
                .bind(opcoes.para.as_str())
                .bind(nova_proxima)
                .bind(opcoes.agora_s)
                .bind(&item.id)
                .bind(opcoes.de.as_str())
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?
                .rows_affected();
                total += usize::try_from(afetadas).unwrap_or(0);
            }
            Ok(total)
        })?;

        let alvo_troca = format!("{}->{}", opcoes.de.as_str(), opcoes.para.as_str());
        let detalhe_troca = json!({ "quantidade": trocados });
        let _ = self
            .registrar_auditoria(
                &EntradaAuditoriaC6 {
                    email: opcoes.ator,
                    via: "virada_n6",
                    acao: "agenda.dono_lote_trocado",
                    alvo: &alvo_troca,
                    detalhe_json: &detalhe_troca,
                    em_s: opcoes.agora_s,
                },
                redator,
            )
            .await;

        Ok(trocados)
    }

    /// Troca atomicamente o `dono_motor` de todos os itens pertencentes a um `lote_virada` (`0..=3`)
    /// registrado em `agenda_migracao_estado` (`C6-27`).
    pub async fn trocar_dono_por_lote_virada(
        &self,
        lote: LoteViradaN6,
        opcoes: &OpcoesTrocaDonoLote<'_>,
        redator: &RedatorSegredos,
    ) -> Result<usize, ErroRepositorioC6> {
        let rows: Vec<IdSimplesRow> = sqlx::query_as(
            "SELECT DISTINCT item_id AS id FROM agenda_migracao_estado WHERE lote_virada = ?1 ORDER BY item_id ASC",
        )
        .bind(i64::from(lote.indice_sql()))
        .fetch_all(&self.nucleo)
        .await
        .map_err(mapear_erro_sqlx)?;
        let ids: Vec<String> = rows.into_iter().map(|r| r.id).collect();
        self.trocar_dono_motor_lote(&ids, opcoes, redator).await
    }

    /// Grava log de execução em `eventos.db.agenda_execucoes_log` aplicando obrigatoriamente
    /// [`BufferSaidaLimitado`] (`<= 256 KiB` UTF-8 reais) + [`RedatorSegredos`] (`C6-10.3`).
    pub async fn gravar_log_execucao(
        &self,
        entrada: &NovoLogExecucaoC6<'_>,
        redator: &RedatorSegredos,
    ) -> Result<LogExecucaoRegistro, ErroRepositorioC6> {
        let mut buf = BufferSaidaLimitado::novo();
        buf.escrever(entrada.saida_bruta);
        let saida = buf.finalizar_redigido(redator);
        self.gravar_log_execucao_capturado(
            entrada.execucao_id,
            entrada.item_id,
            entrada.pessoa,
            entrada.fencing_token,
            &saida,
            entrada.gravado_em,
        )
        .await
    }

    /// Grava log de execução já capturado em streaming por [`BufferSaidaLimitado::finalizar_redigido`],
    /// preservando `bytes_totais`, `truncado`, `segredos_redigidos_qtd` e `sinais_texto` reais (`C6-10.3`).
    pub async fn gravar_log_execucao_capturado(
        &self,
        execucao_id: &str,
        item_id: &str,
        pessoa: &str,
        fencing_token: i64,
        saida: &SaidaCapturadaRedigida,
        gravado_em: i64,
    ) -> Result<LogExecucaoRegistro, ErroRepositorioC6> {
        validar_timestamp(gravado_em, "gravado_em")?;
        if fencing_token < 1 {
            return Err(ErroRepositorioC6::invalido(
                "log.fencing_token_invalido",
                "fencing_token deve ser >= 1.",
            ));
        }
        let Some(ref pool_ev) = self.eventos else {
            return Err(ErroRepositorioC6::erro_interno(
                "eventos.pool_ausente",
                "Repositório não está acoplado a eventos.db.",
            ));
        };

        let (texto_final, truncado_extra) =
            truncar_utf8_bytes(&saida.texto_redigido, TETO_BUFFER_SAIDA_BYTES);
        let truncado = saida.truncado || truncado_extra;
        let sinais_json = serializar_json(&saida.sinais_texto)?;
        let bytes_totais_i64 = i64::try_from(saida.bytes_totais).unwrap_or(i64::MAX);
        let segredos_qtd_i64 = i64::try_from(saida.segredos_redigidos_qtd).unwrap_or(i64::MAX);

        tx_imediata!(pool_ev, |conn| {
            let row: LogExecucaoRow = sqlx::query_as(
                "INSERT INTO agenda_execucoes_log ( \
                    execucao_id, item_id, pessoa, fencing_token, stdout_stderr_redigido, \
                    bytes_totais, truncado, segredos_redigidos_qtd, sinais_texto_json, gravado_em \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                 RETURNING id, execucao_id, item_id, pessoa, fencing_token, stdout_stderr_redigido, \
                    bytes_totais, truncado, segredos_redigidos_qtd, sinais_texto_json, gravado_em",
            )
            .bind(execucao_id)
            .bind(item_id)
            .bind(pessoa)
            .bind(fencing_token)
            .bind(texto_final)
            .bind(bytes_totais_i64)
            .bind(i64::from(truncado))
            .bind(segredos_qtd_i64)
            .bind(&sinais_json)
            .bind(gravado_em)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(LogExecucaoRegistro::from(row))
        })
    }

    /// Lê log redigido de execução em `eventos.db.agenda_execucoes_log` validando titularidade/admin.
    pub async fn obter_log_execucao(
        &self,
        execucao_id: &str,
        solicitante: &str,
        eh_admin: bool,
    ) -> Result<LogExecucaoRegistro, ErroRepositorioC6> {
        self.obter_log_execucao_interno(execucao_id, None, solicitante, eh_admin)
            .await
    }

    /// Lê log redigido exigindo que `log.item_id == item_id` ANTES da checagem de titularidade
    /// (`404` se não pertence ao item, evitando oráculo `403` entre itens; BF-16).
    pub async fn obter_log_execucao_do_item(
        &self,
        execucao_id: &str,
        item_id: &str,
        solicitante: &str,
        eh_admin: bool,
    ) -> Result<LogExecucaoRegistro, ErroRepositorioC6> {
        self.obter_log_execucao_interno(execucao_id, Some(item_id), solicitante, eh_admin)
            .await
    }

    async fn obter_log_execucao_interno(
        &self,
        execucao_id: &str,
        item_id_esperado: Option<&str>,
        solicitante: &str,
        eh_admin: bool,
    ) -> Result<LogExecucaoRegistro, ErroRepositorioC6> {
        let Some(ref pool_ev) = self.eventos else {
            return Err(ErroRepositorioC6::erro_interno(
                "eventos.pool_ausente",
                "Repositório não está acoplado a eventos.db.",
            ));
        };
        let row: Option<LogExecucaoRow> = sqlx::query_as(
            "SELECT id, execucao_id, item_id, pessoa, fencing_token, stdout_stderr_redigido, \
                    bytes_totais, truncado, segredos_redigidos_qtd, sinais_texto_json, gravado_em \
               FROM agenda_execucoes_log WHERE execucao_id = ?1",
        )
        .bind(execucao_id)
        .fetch_optional(pool_ev)
        .await
        .map_err(mapear_erro_sqlx)?;

        let Some(r) = row else {
            return Err(ErroRepositorioC6::nao_encontrado(
                "log.nao_encontrado",
                "Log de execução não encontrado.",
            ));
        };
        if let Some(esperado) = item_id_esperado
            && r.item_id != esperado
        {
            return Err(ErroRepositorioC6::nao_encontrado(
                "log.nao_encontrado",
                "Log de execução não encontrado.",
            ));
        }
        if r.pessoa != solicitante && !eh_admin {
            return Err(ErroRepositorioC6::proibido(
                "log.acesso_negado",
                "Sem permissão para ler log de execução de outro titular.",
            ));
        }
        Ok(LogExecucaoRegistro::from(r))
    }

    /// Registra invocação de wrapper transitório em `eventos.db.agenda_wrappers_telemetria` (`C6-28.3`),
    /// redigindo `chamador_resumo` para zero segredos e truncando em `<= 160` chars.
    pub async fn registrar_telemetria_wrapper(
        &self,
        entrada: &EntradaTelemetriaWrapper,
        redator: &RedatorSegredos,
    ) -> Result<i64, ErroRepositorioC6> {
        validar_timestamp(entrada.em_s, "em_s")?;
        let Some(ref pool_ev) = self.eventos else {
            return Err(ErroRepositorioC6::erro_interno(
                "eventos.pool_ausente",
                "Repositório não está acoplado a eventos.db.",
            ));
        };
        let tipo_str = match entrada.wrapper_tipo {
            TipoWrapperTransitorio::Cron => "cron",
            TipoWrapperTransitorio::Aviso => "aviso",
            TipoWrapperTransitorio::DrenoAvisoArquivo => "dreno_aviso_arquivo",
        };
        let red = redator.redigir(&entrada.chamador_resumo).texto;
        let (resumo, _) = truncar_utf8_chars(&red, MAX_CHAMADOR_WRAPPER_CHARS);

        tx_imediata!(pool_ev, |conn| {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO agenda_wrappers_telemetria (wrapper_tipo, chamador_resumo, pessoa, em) \
                 VALUES (?1, ?2, ?3, ?4) RETURNING id",
            )
            .bind(tipo_str)
            .bind(resumo)
            .bind(&entrada.pessoa)
            .bind(entrada.em_s)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(id)
        })
    }

    /// Avalia o portão bloqueante `P14` (`C6-28.4`) lendo a telemetria real de
    /// `eventos.db.agenda_wrappers_telemetria` e aplicando [`validar_conclusao_p14`].
    pub async fn avaliar_p14_sqlite(
        &self,
        inventario: &[EntradaInventarioWrapper],
        janela_observacao_s: i64,
        agora_s: i64,
        scripts_pendentes: &[String],
    ) -> Result<RelatorioValidacaoP14, ErroRepositorioC6> {
        let mut telemetria = Vec::new();
        if let Some(ref pool_ev) = self.eventos {
            let rows: Vec<TelemetriaWrapperRow> = sqlx::query_as(
                "SELECT wrapper_tipo, chamador_resumo, pessoa, em \
                   FROM agenda_wrappers_telemetria \
                  ORDER BY em DESC LIMIT 10000",
            )
            .fetch_all(pool_ev)
            .await
            .map_err(mapear_erro_sqlx)?;
            for r in rows {
                let wrapper_tipo = match r.wrapper_tipo.as_str() {
                    "cron" => TipoWrapperTransitorio::Cron,
                    "aviso" => TipoWrapperTransitorio::Aviso,
                    _ => TipoWrapperTransitorio::DrenoAvisoArquivo,
                };
                telemetria.push(EntradaTelemetriaWrapper {
                    wrapper_tipo,
                    chamador_resumo: r.chamador_resumo,
                    pessoa: r.pessoa,
                    em_s: r.em,
                });
            }
        }
        Ok(validar_conclusao_p14(
            inventario,
            &telemetria,
            janela_observacao_s,
            agora_s,
            scripts_pendentes,
        ))
    }

    /// Grava entrada append-only de auditoria em `eventos.db.registro` (`S-38`, retenção `365 d`),
    /// redigindo obrigatoriamente `alvo` e `detalhe_json` (zero segredos crus ou argumentos sensíveis).
    pub async fn registrar_auditoria(
        &self,
        entrada: &EntradaAuditoriaC6<'_>,
        redator: &RedatorSegredos,
    ) -> Result<Option<i64>, ErroRepositorioC6> {
        validar_timestamp(entrada.em_s, "em_s")?;
        let Some(ref pool_ev) = self.eventos else {
            return Ok(None);
        };
        let alvo_red = redator.redigir(entrada.alvo).texto;
        let detalhe_sanitizado = redigir_valor_json(entrada.detalhe_json, redator);
        let detalhe_str = serializar_json(&detalhe_sanitizado)?;

        let em_ms = if entrada.em_s < 100_000_000_000 {
            entrada.em_s.saturating_mul(1_000)
        } else {
            entrada.em_s
        };
        let id = tx_imediata!(pool_ev, |conn| {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
            )
            .bind(entrada.email)
            .bind(entrada.via)
            .bind(entrada.acao)
            .bind(&alvo_red)
            .bind(&detalhe_str)
            .bind(em_ms)
            .fetch_one(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
            Ok(id)
        })?;
        Ok(Some(id))
    }

    /// Lista entradas recentes de auditoria em `eventos.db.registro`.
    pub async fn listar_auditoria(
        &self,
        limite: u32,
    ) -> Result<Vec<RegistroAuditoriaC6>, ErroRepositorioC6> {
        let Some(ref pool_ev) = self.eventos else {
            return Ok(Vec::new());
        };
        let lim = i64::from(limite.clamp(1, 500));
        sqlx::query_as(
            "SELECT id, email, via, acao, alvo, detalhe, em \
               FROM registro ORDER BY id DESC LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(pool_ev)
        .await
        .map_err(mapear_erro_sqlx)
    }

    /// Sincroniza a sequência `AUTOINCREMENT` de `nucleo.db.eventos_outbox` com o maior `seq_global`
    /// já gravado em `eventos.db.eventos_consumo` (padrão canônico `CM-2.4` de `crates/servico`),
    /// garantindo zero colisão de `seq_global` mesmo quando outros subsistemas já gravaram eventos.
    pub async fn sincronizar_sequencia_outbox(
        &self,
        agora_s: i64,
    ) -> Result<i64, ErroRepositorioC6> {
        validar_timestamp(agora_s, "agora_s")?;
        let Some(ref pool_ev) = self.eventos else {
            return Ok(0);
        };
        let max_ev: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
                .fetch_one(pool_ev)
                .await
                .map_err(mapear_erro_sqlx)?;

        let max_meta: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(ultimo_evento_id), 0) FROM eventos_consumo_meta WHERE id = 1",
        )
        .fetch_optional(pool_ev)
        .await
        .map_err(mapear_erro_sqlx)?
        .unwrap_or(0);

        let piso = max_ev.max(max_meta);
        if piso <= 0 {
            return Ok(0);
        }

        tx_imediata!(&self.nucleo, |conn| {
            let seq_atual: i64 =
                sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_outbox")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(mapear_erro_sqlx)?;

            let seq_sqlite: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq, 0) FROM sqlite_sequence WHERE name = 'eventos_outbox'",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?
            .unwrap_or(0);

            if seq_atual.max(seq_sqlite) < piso {
                sqlx::query(
                    "INSERT INTO eventos_outbox \
                     (seq_global, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em, copiado_em) \
                     VALUES (?1, '', '', '', '', 'boot.marcador', '', '{}', ?2, ?2) \
                     ON CONFLICT(seq_global) DO NOTHING",
                )
                .bind(piso)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;

                sqlx::query(
                    "DELETE FROM eventos_outbox WHERE seq_global = ?1 AND nome = 'boot.marcador'",
                )
                .bind(piso)
                .execute(&mut *conn)
                .await
                .map_err(mapear_erro_sqlx)?;
            }
            Ok(piso)
        })
    }

    /// Lista eventos recentes em `eventos.db.eventos_consumo` ordenados por `seq_global`.
    pub async fn listar_eventos_consumo(
        &self,
        limite: u32,
    ) -> Result<Vec<EventoConsumoC6>, ErroRepositorioC6> {
        let Some(ref pool_ev) = self.eventos else {
            return Ok(Vec::new());
        };
        let lim = i64::from(limite.clamp(1, 500));
        sqlx::query_as(
            "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                    envelope_json, tamanho_bytes, criado_em \
               FROM eventos_consumo ORDER BY seq_global DESC LIMIT ?1",
        )
        .bind(lim)
        .fetch_all(pool_ev)
        .await
        .map_err(mapear_erro_sqlx)
    }
}

async fn carregar_titular_espera_no_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<TitularEsperaNo, ErroRepositorioC6> {
    let conta = carregar_conta_basica_tx(conn, pessoa).await?;
    Ok(TitularEsperaNo {
        pessoa: conta.pessoa,
        papel: parse_papel_global(&conta.papel)?,
        estado_conta: parse_estado_conta(&conta.estado)?,
        escopo_acesso: parse_escopo_acesso(&conta.escopo_acesso)?,
        usuario_so: conta.usuario_so,
    })
}

async fn carregar_no_pareado_info_tx(
    conn: &mut SqliteConnection,
    no_id: &str,
    conectado: bool,
) -> Result<Option<NoPareadoInfo>, ErroRepositorioC6> {
    let row: Option<NoUsuarioSoRow> = sqlx::query_as(
        "SELECT no_id, dono_pessoa, usuario_so_fixado, revogado_em \
           FROM nos_usuarios_so WHERE no_id = ?1",
    )
    .bind(no_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(mapear_erro_sqlx)?;
    let Some(r) = row else {
        return Ok(None);
    };
    let aut_rows: Vec<PessoaSimplesRow> =
        sqlx::query_as("SELECT pessoa FROM nos_autorizados_so WHERE no_id = ?1")
            .bind(no_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(mapear_erro_sqlx)?;
    let autorizados: BTreeSet<String> = aut_rows.into_iter().map(|a| a.pessoa).collect();
    Ok(Some(NoPareadoInfo {
        no_id: r.no_id,
        dono_pessoa: r.dono_pessoa,
        usuario_so_fixado: r.usuario_so_fixado,
        autorizados_mesmo_usuario_so: autorizados,
        conectado,
        revogado: r.revogado_em.is_some(),
    }))
}

fn hash_origem_rotina_so(ent: &EntradaImportacaoRotinaSo) -> Result<String, ErroRepositorioC6> {
    let args_json = serializar_json(&ent.args)?;
    let env_json = serializar_json(&ent.env_nao_secreto)?;
    let chaves_json = serializar_json(&ent.chaves_refs)?;
    let lote_idx = ent.lote_virada.unwrap_or(0).min(3);
    let modo_norm = ent.modo.trim().to_ascii_lowercase();
    let payload = format!(
        "rotina_so:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        ent.pessoa,
        ent.area_id.as_deref().unwrap_or(""),
        ent.slug,
        ent.nome.trim(),
        ent.descricao,
        modo_norm,
        ent.cron_expr.trim(),
        ent.fuso.trim(),
        ent.ligada,
        ent.teto_min.unwrap_or(30),
        ent.tem_script(),
        ent.modo_exec.as_str(),
        ent.executavel,
        args_json,
        ent.comando_shell,
        ent.cwd_rel,
        env_json,
        chaves_json,
        ent.codigo_vazia.unwrap_or(0),
        lote_idx,
    );
    Ok(sha256_hex(payload.as_bytes()))
}
/// Hash de origem do agendado: tudo o que o upsert grava em `agenda_itens`, senão a
/// reimportação que só muda `nome` ou `area_id` cai em `inalterados` e não os aplica
/// (DeepSeek 1214 #9).
fn hash_origem_agendado(
    ent: &EntradaImportacaoAgendado,
    cron_expr: &str,
    fuso_val: &str,
) -> String {
    sha256_hex(
        format!(
            "agendado:{}:{}:{}:{}:{}:{}:{}:{}",
            ent.pessoa,
            ent.area_id.as_deref().unwrap_or(""),
            ent.slug,
            ent.nome.trim(),
            cron_expr,
            fuso_val,
            ent.de_agente,
            ent.ligada
        )
        .as_bytes(),
    )
}

/// Hash de origem do script: inclui `nome`, `fuso` e `teto_min`, que o upsert grava,
/// como já faz [`hash_origem_rotina_so`] (DeepSeek 1214 #10).
fn hash_origem_script_crontab(ent: &EntradaImportacaoScript) -> Result<String, ErroRepositorioC6> {
    let args_json = serializar_json(&ent.args)?;
    let env_json = serializar_json(&ent.env_nao_secreto)?;
    let chaves_json = serializar_json(&ent.chaves_refs)?;
    let lote_idx = ent.lote_virada.unwrap_or(0).min(3);
    let payload = format!(
        "script_crontab:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        ent.pessoa,
        ent.area_id.as_deref().unwrap_or(""),
        ent.slug,
        ent.nome.trim(),
        ent.cron_expr.trim(),
        ent.fuso.trim(),
        ent.teto_min.unwrap_or(30),
        ent.ligada,
        ent.modo_exec.as_str(),
        ent.executavel,
        args_json,
        ent.comando_shell,
        ent.cwd_rel,
        env_json,
        chaves_json,
        lote_idx,
    );
    Ok(sha256_hex(payload.as_bytes()))
}

// =============================================================================
// Ponte transacional `rotinas_so` (shell/gate na VPS) → `agenda_itens` + `agenda_scripts`
// =============================================================================

struct RotinaSoPonteRow {
    id: i64,
    email: String,
    slug: String,
    nome: String,
    descricao: String,
    modo: String,
    cron: String,
    fuso: String,
    ligada: i64,
    teto_min: i64,
    cwd: String,
    comando: String,
    gate_cmd: String,
    executar_em: String,
    area_trabalho: String,
    rodando_desde: Option<i64>,
    proposta: String,
    aprov_em: Option<i64>,
    aprov_por: String,
    aprov_selo: String,
}

impl_from_row_sqlite!(RotinaSoPonteRow {
    id,
    email,
    slug,
    nome,
    descricao,
    modo,
    cron,
    fuso,
    ligada,
    teto_min,
    cwd,
    comando,
    gate_cmd,
    executar_em,
    area_trabalho,
    rodando_desde,
    proposta,
    aprov_em,
    aprov_por,
    aprov_selo,
});

struct ItemAgendaPonteRow {
    id: String,
    tipo: String,
    pessoa: String,
    area_id: Option<String>,
    no_id: Option<String>,
    dono_motor: String,
    ligada: i64,
    suspensa_por: String,
}

impl_from_row_sqlite!(ItemAgendaPonteRow {
    id,
    tipo,
    pessoa,
    area_id,
    no_id,
    dono_motor,
    ligada,
    suspensa_por,
});

fn normalizar_slug_ponte(raw: &str, rotina_id: i64) -> String {
    let mut limpo = String::with_capacity(raw.len().min(64));
    let mut ultimo_hifen = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        let ok = ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_');
        if ok {
            limpo.push(ch);
            ultimo_hifen = false;
        } else if !ultimo_hifen && !limpo.is_empty() {
            limpo.push('-');
            ultimo_hifen = true;
        }
        if limpo.len() >= 64 {
            break;
        }
    }
    let trimmed = limpo.trim_matches('-').to_owned();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('/') {
        format!("rotina-{rotina_id}")
    } else {
        trimmed
    }
}

fn normalizar_cwd_rel_ponte(
    cwd_bruto: &str,
    raiz_rel: Option<&str>,
    raizes_abs: &[String],
) -> String {
    let t = cwd_bruto.trim();
    if t.is_empty() {
        return String::new();
    }
    if !t.starts_with('/') {
        let limpo = t.trim_start_matches("./").trim_end_matches('/');
        if validar_cwd_rel(limpo).is_ok() {
            return limpo.to_owned();
        }
        return String::new();
    }
    let t_sem_barra = t.trim_end_matches('/');
    for raiz_raw in raizes_abs {
        let raiz = raiz_raw.trim().trim_end_matches('/');
        if raiz.is_empty() {
            continue;
        }
        if t_sem_barra == raiz {
            return String::new();
        }
        if let Some(sub) = t_sem_barra.strip_prefix(&format!("{raiz}/"))
            && validar_cwd_rel(sub).is_ok()
        {
            return sub.to_owned();
        }
    }
    if let Some(rel) = raiz_rel.map(|r| r.trim_matches('/')).filter(|r| !r.is_empty()) {
        let sufixo_exato = format!("/{rel}");
        if t_sem_barra.ends_with(&sufixo_exato) {
            return String::new();
        }
        let marcador = format!("/{rel}/");
        if let Some((_, sub)) = t_sem_barra.rsplit_once(&marcador)
            && validar_cwd_rel(sub).is_ok()
        {
            return sub.to_owned();
        }
    }
    String::new()
}

async fn queimar_desafio_script_tx(
    conn: &mut SqliteConnection,
    item_id: &str,
) -> Result<(), sqlx::Error> {
    let tem_desafios: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'auth_desafios'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if tem_desafios == 0 {
        return Ok(());
    }
    sqlx::query(
        "UPDATE auth_desafios SET estado = 'queimado' \
          WHERE estado = 'consumido' \
            AND id = (SELECT desafio_n3_id FROM agenda_scripts WHERE item_id = ?1)",
    )
    .bind(item_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn resolver_slug_disponivel_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    tipo: &str,
    slug_base: &str,
    rotina_id: i64,
    excluir_item_id: Option<&str>,
) -> Result<String, sqlx::Error> {
    let conflito: Option<String> = sqlx::query_scalar(
        "SELECT id FROM agenda_itens \
          WHERE pessoa = ?1 AND tipo = ?2 AND slug = ?3 \
            AND (?4 IS NULL OR id != ?4) \
          LIMIT 1",
    )
    .bind(pessoa)
    .bind(tipo)
    .bind(slug_base)
    .bind(excluir_item_id)
    .fetch_optional(&mut *conn)
    .await?;
    if conflito.is_none() {
        return Ok(slug_base.to_owned());
    }
    let sufixo = format!("-r{rotina_id}");
    let max_pref = 64usize.saturating_sub(sufixo.len());
    let pref: String = slug_base.chars().take(max_pref).collect();
    Ok(format!("{}{sufixo}", pref.trim_end_matches('-')))
}

/// Materializa ou sincroniza uma rotina de `rotinas_so` que usa shell na VPS (`modo = 'script'`
/// com `executar_em = 'vps'` e `comando != ''`, ou `modo = 'agente'` com `gate_cmd != ''`) em
/// `agenda_itens` + `agenda_leases` + `agenda_scripts`.
///
/// Regras de segurança C6-09.3 preservadas:
/// - Nunca grava `estado_aprovacao = 'aprovado'` sem desafio Nível 3 + selo HMAC;
/// - Item novo ou com mudança no hash executável / área / tipo / `codigo_vazia` nasce/rebaixa em
///   `estado_aprovacao = 'pendente_n3'` com `agenda_itens.ligada = 0` e `suspensa_por = 'manual'`
///   (preservando suspensão estrutural se já havia);
/// - Mudança apenas de metadados não executáveis (`nome`, `descricao`, `cron`, `fuso`, `teto_min`)
///   preserva intacta eventual aprovação Nível 3 já selada;
/// - Proposta `tipo = 'criar'` ainda não aprovada em "Por ti" não é materializada;
/// - Banco legado sem as tabelas C6 (ou sem `auth_contas` da pessoa) retorna `Ok(None)` sem erro.
pub(crate) async fn sincronizar_rotina_so_shell_tx(
    conn: &mut SqliteConnection,
    rotina_id: i64,
    area_raiz_hint: &str,
    agora_ms: i64,
) -> Result<Option<String>, sqlx::Error> {
    let tabelas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master \
          WHERE type = 'table' \
            AND name IN ('agenda_itens', 'agenda_scripts', 'agenda_leases', 'auth_contas', 'pessoas')",
    )
    .fetch_one(&mut *conn)
    .await?;
    if tabelas < 5 {
        return Ok(None);
    }

    let Some(r) = sqlx::query_as::<_, RotinaSoPonteRow>(
        "SELECT id, email, slug, nome, descricao, modo, cron, fuso, ligada, teto_min, cwd, \
                comando, gate_cmd, executar_em, area_trabalho, rodando_desde, proposta, \
                aprov_em, aprov_por, aprov_selo \
           FROM rotinas_so WHERE id = ?1",
    )
    .bind(rotina_id)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };

    // Proposta de criação ainda pendente em "Por ti": só entra em agenda_itens após aprovada.
    let eh_proposta_criar_pendente =
        crate::rotinas_so::ler_proposta(&r.proposta).is_some_and(|p| p.tipo == "criar")
            && r.aprov_em.is_none()
            && r.aprov_por.trim().is_empty()
            && r.aprov_selo.trim().is_empty();
    if eh_proposta_criar_pendente {
        return Ok(None);
    }

    let modo = r.modo.trim().to_ascii_lowercase();
    let exec_em = r.executar_em.trim().to_ascii_lowercase();
    let comando_trim = r.comando.trim();
    let gate_trim = r.gate_cmd.trim();
    let usa_shell_vps = (modo == "script" && exec_em == "vps" && !comando_trim.is_empty())
        || (modo == "agente" && !gate_trim.is_empty());

    let item_prev: Option<ItemAgendaPonteRow> = sqlx::query_as(
        "SELECT id, tipo, pessoa, area_id, no_id, dono_motor, ligada, suspensa_por \
           FROM agenda_itens WHERE rotina_so_id = ?1 LIMIT 1",
    )
    .bind(r.id)
    .fetch_optional(&mut *conn)
    .await?;

    let agora_s = agora_ms.div_euclid(1000).max(1);

    if !usa_shell_vps {
        let Some(prev) = item_prev else {
            return Ok(None);
        };
        if modo == "script" && exec_em != "vps" {
            // Script de PC/pc_se_online volta ao despachante desktop do `rotinas_so`.
            queimar_desafio_script_tx(&mut *conn, &prev.id).await?;
            sqlx::query("DELETE FROM agenda_itens WHERE id = ?1")
                .bind(&prev.id)
                .execute(&mut *conn)
                .await?;
            return Ok(None);
        }
        if modo == "agente" && gate_trim.is_empty() {
            // Rotina de agente removeu o gate_cmd: limpa eventual agenda_scripts obsoleto.
            queimar_desafio_script_tx(&mut *conn, &prev.id).await?;
            sqlx::query("DELETE FROM agenda_scripts WHERE item_id = ?1")
                .bind(&prev.id)
                .execute(&mut *conn)
                .await?;
        }
        return Ok(Some(prev.id));
    }

    let pessoa: Option<String> = sqlx::query_scalar(
        "SELECT usuario FROM pessoas WHERE lower(email) = lower(?1) LIMIT 1",
    )
    .bind(r.email.trim())
    .fetch_optional(&mut *conn)
    .await?
    .flatten();
    let Some(pessoa) = pessoa
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    let conta_valida: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM auth_contas WHERE pessoa = ?1 AND escopo_acesso != 'so_apps' LIMIT 1",
    )
    .bind(&pessoa)
    .fetch_optional(&mut *conn)
    .await?;
    if conta_valida.is_none() {
        return Ok(None);
    }

    let (tipo_str, comando_shell, codigo_vazia, politica_aviso) = if modo == "script" {
        ("script", comando_trim.to_owned(), None, PoliticaAviso::SoErro)
    } else {
        (
            "rotina_agente",
            gate_trim.to_owned(),
            Some(1u8),
            PoliticaAviso::QuandoPrecisar,
        )
    };

    let slug_base = normalizar_slug_ponte(&r.slug, r.id);
    let nome_limpo: String = {
        let n = r.nome.trim();
        let base = if n.is_empty() { slug_base.as_str() } else { n };
        base.chars().take(80).collect()
    };
    let desc_limpa: String = r.descricao.trim().chars().take(500).collect();
    let cron_limpo = r.cron.trim();
    let fuso_limpo = {
        let f = r.fuso.trim();
        if f.is_empty() || f.len() > 64 {
            "UTC"
        } else {
            f
        }
    };
    let teto_u16 = u16::try_from(r.teto_min.clamp(1, 240)).unwrap_or(30);

    // Se ainda não existe item vinculado por `rotina_so_id`, adota eventual item órfão do mesmo
    // `(pessoa, tipo, slug)` sem `rotina_so_id`.
    let item_prev = match item_prev {
        Some(p) => Some(p),
        None => sqlx::query_as::<_, ItemAgendaPonteRow>(
            "SELECT id, tipo, pessoa, area_id, no_id, dono_motor, ligada, suspensa_por \
               FROM agenda_itens \
              WHERE pessoa = ?1 AND tipo = ?2 AND slug = ?3 AND rotina_so_id IS NULL \
              LIMIT 1",
        )
        .bind(&pessoa)
        .bind(tipo_str)
        .bind(&slug_base)
        .fetch_optional(&mut *conn)
        .await?,
    };

    let mut area_id: Option<String> = None;
    let mut raiz_rel: Option<String> = None;
    let mut raizes_abs: Vec<String> = Vec::new();
    if !area_raiz_hint.trim().is_empty() {
        raizes_abs.push(area_raiz_hint.trim().to_owned());
    }
    let area_bruta = {
        let da_rotina = r.area_trabalho.trim();
        if !da_rotina.is_empty() {
            da_rotina
        } else {
            item_prev
                .as_ref()
                .and_then(|p| p.area_id.as_deref())
                .map(str::trim)
                .unwrap_or("")
        }
    };
    if !area_bruta.is_empty() {
        let tem_areas: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'areas'",
        )
        .fetch_one(&mut *conn)
        .await?;
        if tem_areas > 0
            && let Some((aid, rrel)) = sqlx::query_as::<_, (String, String)>(
                "SELECT id, COALESCE(raiz_rel, '') FROM areas WHERE id = ?1 LIMIT 1",
            )
            .bind(area_bruta)
            .fetch_optional(&mut *conn)
            .await?
        {
            raizes_abs.push(format!("/srv/corppane/areas/{aid}"));
            let tem_nos_areas: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'nos_areas'",
            )
            .fetch_one(&mut *conn)
            .await?;
            if tem_nos_areas > 0 {
                let raizes_nos: Vec<String> = sqlx::query_scalar(
                    "SELECT raiz_no FROM nos_areas \
                      WHERE area_id = ?1 AND trim(raiz_no) != '' \
                      ORDER BY no_id ASC",
                )
                .bind(&aid)
                .fetch_all(&mut *conn)
                .await?;
                raizes_abs.extend(raizes_nos);
            }
            area_id = Some(aid);
            raiz_rel = (!rrel.trim().is_empty()).then_some(rrel);
        }
    }

    let cwd_rel = normalizar_cwd_rel_ponte(&r.cwd, raiz_rel.as_deref(), &raizes_abs);

    let slug_final = resolver_slug_disponivel_tx(
        &mut *conn,
        &pessoa,
        tipo_str,
        &slug_base,
        r.id,
        item_prev.as_ref().map(|p| p.id.as_str()),
    )
    .await?;

    let alvo_id = match &item_prev {
        Some(p) => p.id.clone(),
        None => gerar_id_c6("rso").unwrap_or_else(|_| format!("rso_{:020x}", r.id)),
    };
    let no_id_prev = item_prev.as_ref().and_then(|p| p.no_id.clone());

    let script_prev: Option<(String, String, Option<i64>, String, String)> = if item_prev.is_some() {
        sqlx::query_as(
            "SELECT estado_aprovacao, hash_exec_sha256, codigo_vazia, \
                    env_nao_secreto_json, chaves_refs_json \
               FROM agenda_scripts WHERE item_id = ?1",
        )
        .bind(&alvo_id)
        .fetch_optional(&mut *conn)
        .await?
    } else {
        None
    };

    let env_nao_secreto: BTreeMap<String, String> = script_prev
        .as_ref()
        .and_then(|(_, _, _, env_json, _)| serde_json::from_str(env_json).ok())
        .unwrap_or_default();
    let chaves_refs: Vec<String> = script_prev
        .as_ref()
        .and_then(|(_, _, _, _, chaves_json)| serde_json::from_str(chaves_json).ok())
        .unwrap_or_default();
    let env_json_gravar =
        serde_json::to_string(&env_nao_secreto).unwrap_or_else(|_| "{}".to_owned());
    let chaves_json_gravar =
        serde_json::to_string(&chaves_refs).unwrap_or_else(|_| "[]".to_owned());

    let entrada_script = EntradaScriptC6 {
        item_id: alvo_id.clone(),
        pessoa: pessoa.clone(),
        area_id: area_id.clone(),
        no_id: no_id_prev.clone(),
        modo_exec: ModoExecScript::Shell,
        executavel: String::new(),
        args: Vec::new(),
        comando_shell: comando_shell.clone(),
        cwd_rel: cwd_rel.clone(),
        env_nao_secreto,
        chaves_refs,
    };
    if entrada_script.validar().is_err() {
        return Ok(None);
    }
    let hash_exec = hash_exec_sha256_c6(&entrada_script);

    let era_aprovado = script_prev
        .as_ref()
        .is_some_and(|(est, _, _, _, _)| est == "aprovado");
    let mesmo_escopo = item_prev
        .as_ref()
        .is_some_and(|p| p.pessoa == pessoa && p.tipo == tipo_str && p.area_id == area_id);
    let preservar_aprovacao = era_aprovado
        && mesmo_escopo
        && script_prev.as_ref().is_some_and(|(_, h, cv, _, _)| {
            h == &hash_exec && *cv == codigo_vazia.map(i64::from)
        });

    let fuso_cron = nucleo_fundacao::cron::FusoCron::parse(fuso_limpo)
        .unwrap_or(nucleo_fundacao::cron::FusoCron::Utc);
    let period_min = (!cron_limpo.is_empty()).then(|| {
        let m = nucleo_fundacao::cron::intervalo_estimado_min(
            cron_limpo,
            fuso_cron,
            agora_s.saturating_mul(1000),
        );
        u32::try_from(m.max(1)).unwrap_or(60)
    });
    let politica_misfire = PoliticaMisfire::padrao_para(period_min, false, false);

    if preservar_aprovacao {
        let prev_ligada = item_prev.as_ref().is_some_and(|p| p.ligada != 0);
        let prev_susp = item_prev
            .as_ref()
            .map(|p| p.suspensa_por.as_str())
            .unwrap_or("");
        let prev_dono = item_prev
            .as_ref()
            .and_then(|p| parse_dono_motor(&p.dono_motor).ok())
            .unwrap_or(DonoMotor::Novo);
        let prox_s = if prev_ligada && !cron_limpo.is_empty() {
            calcular_proximo_disparo_cron(cron_limpo, fuso_limpo, agora_s)
        } else {
            None
        };
        let etag = calcular_etag_item(
            &alvo_id,
            &pessoa,
            area_id.as_deref(),
            no_id_prev.as_deref(),
            &nome_limpo,
            &desc_limpa,
            cron_limpo,
            fuso_limpo,
            prev_ligada,
            prev_susp,
            teto_u16,
            politica_misfire,
            PoliticaConcorrencia::PularSeRodando,
            politica_aviso,
            prox_s,
            prev_dono,
            agora_s,
        );
        sqlx::query(
            "UPDATE agenda_itens \
                SET nome = ?1, descricao = ?2, rotina_so_id = ?3, \
                    cron_expr = ?4, fuso = ?5, politica_misfire = ?6, \
                    teto_min = ?7, politica_aviso = ?8, proxima_em = ?9, \
                    etag = ?10, atualizado_em = ?11 \
              WHERE id = ?12",
        )
        .bind(&nome_limpo)
        .bind(&desc_limpa)
        .bind(r.id)
        .bind(cron_limpo)
        .bind(fuso_limpo)
        .bind(politica_misfire.as_str())
        .bind(i64::from(teto_u16))
        .bind(politica_aviso.as_str())
        .bind(prox_s)
        .bind(&etag)
        .bind(agora_s)
        .bind(&alvo_id)
        .execute(&mut *conn)
        .await?;
        return Ok(Some(alvo_id));
    }

    if era_aprovado {
        queimar_desafio_script_tx(&mut *conn, &alvo_id).await?;
        sqlx::query(
            "UPDATE agenda_scripts \
                SET estado_aprovacao = 'pendente_n3', \
                    aprov_selo_hmac = NULL, \
                    aprovado_por = NULL, \
                    desafio_n3_id = NULL, \
                    desafio_n3_hash = NULL, \
                    aprovado_em = NULL, \
                    atualizado_em = ?1 \
              WHERE item_id = ?2",
        )
        .bind(agora_s)
        .bind(&alvo_id)
        .execute(&mut *conn)
        .await?;
    }

    let suspensa_nova = match item_prev.as_ref().map(|p| p.suspensa_por.as_str()) {
        Some(
            s @ ("conta_suspensa" | "conta_so_apps" | "area_arquivada" | "sem_acesso_area"),
        ) => s,
        _ if r.ligada != 0 => "manual",
        _ => "",
    };
    let dono_motor_eff = item_prev
        .as_ref()
        .and_then(|p| parse_dono_motor(&p.dono_motor).ok())
        .unwrap_or(DonoMotor::Novo);
    let etag = calcular_etag_item(
        &alvo_id,
        &pessoa,
        area_id.as_deref(),
        no_id_prev.as_deref(),
        &nome_limpo,
        &desc_limpa,
        cron_limpo,
        fuso_limpo,
        false,
        suspensa_nova,
        teto_u16,
        politica_misfire,
        PoliticaConcorrencia::PularSeRodando,
        politica_aviso,
        None,
        dono_motor_eff,
        agora_s,
    );

    if item_prev.is_some() {
        sqlx::query(
            "UPDATE agenda_itens \
                SET tipo = ?1, pessoa = ?2, area_id = ?3, slug = ?4, \
                    nome = ?5, descricao = ?6, rotina_so_id = ?7, \
                    ligada = 0, suspensa_por = ?8, \
                    cron_expr = ?9, fuso = ?10, politica_misfire = ?11, \
                    teto_min = ?12, politica_aviso = ?13, proxima_em = NULL, \
                    etag = ?14, atualizado_em = ?15 \
              WHERE id = ?16",
        )
        .bind(tipo_str)
        .bind(&pessoa)
        .bind(&area_id)
        .bind(&slug_final)
        .bind(&nome_limpo)
        .bind(&desc_limpa)
        .bind(r.id)
        .bind(suspensa_nova)
        .bind(cron_limpo)
        .bind(fuso_limpo)
        .bind(politica_misfire.as_str())
        .bind(i64::from(teto_u16))
        .bind(politica_aviso.as_str())
        .bind(&etag)
        .bind(agora_s)
        .bind(&alvo_id)
        .execute(&mut *conn)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO agenda_itens ( \
                id, tipo, pessoa, area_id, slug, nome, descricao, rotina_so_id, \
                dono_motor, ligada, suspensa_por, cron_expr, fuso, politica_misfire, \
                tolerancia_misfire_s, concorrencia, teto_min, politica_aviso, autoridade, \
                proxima_em, falhas_seguidas, etag, criado_em, atualizado_em \
             ) VALUES ( \
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, \
                'novo', 0, ?9, ?10, ?11, ?12, \
                300, 'pular_se_rodando', ?13, ?14, 'rotina', \
                NULL, 0, ?15, ?16, ?16 \
             )",
        )
        .bind(&alvo_id)
        .bind(tipo_str)
        .bind(&pessoa)
        .bind(&area_id)
        .bind(&slug_final)
        .bind(&nome_limpo)
        .bind(&desc_limpa)
        .bind(r.id)
        .bind(suspensa_nova)
        .bind(cron_limpo)
        .bind(fuso_limpo)
        .bind(politica_misfire.as_str())
        .bind(i64::from(teto_u16))
        .bind(politica_aviso.as_str())
        .bind(&etag)
        .bind(agora_s)
        .execute(&mut *conn)
        .await?;
    }

    sqlx::query(
        "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id) \
         VALUES (?1, 0, 'livre', '') ON CONFLICT(item_id) DO NOTHING",
    )
    .bind(&alvo_id)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "INSERT INTO agenda_scripts ( \
            item_id, modo_exec, executavel, args_json, comando_shell, cwd_rel, \
            env_nao_secreto_json, chaves_refs_json, codigo_vazia, \
            estado_aprovacao, hash_exec_sha256, atualizado_em \
         ) VALUES ( \
            ?1, 'shell', '', '[]', ?2, ?3, ?4, ?5, ?6, 'pendente_n3', ?7, ?8 \
         ) \
         ON CONFLICT(item_id) DO UPDATE SET \
            modo_exec = 'shell', \
            executavel = '', \
            args_json = '[]', \
            comando_shell = excluded.comando_shell, \
            cwd_rel = excluded.cwd_rel, \
            env_nao_secreto_json = excluded.env_nao_secreto_json, \
            chaves_refs_json = excluded.chaves_refs_json, \
            codigo_vazia = excluded.codigo_vazia, \
            estado_aprovacao = 'pendente_n3', \
            hash_exec_sha256 = excluded.hash_exec_sha256, \
            aprov_selo_hmac = NULL, \
            aprovado_por = NULL, \
            desafio_n3_id = NULL, \
            desafio_n3_hash = NULL, \
            aprovado_em = NULL, \
            atualizado_em = excluded.atualizado_em",
    )
    .bind(&alvo_id)
    .bind(&comando_shell)
    .bind(&cwd_rel)
    .bind(&env_json_gravar)
    .bind(&chaves_json_gravar)
    .bind(codigo_vazia.map(i64::from))
    .bind(&hash_exec)
    .bind(agora_s)
    .execute(&mut *conn)
    .await?;

    // Na primeira materialização, limpa eventual execução órfã presa em `via = "roteador"`.
    if item_prev.is_none() && r.rodando_desde.is_some() {
        sqlx::query(
            "UPDATE rotinas_so \
                SET rodando_desde = NULL, execucao_atual = '', atualizado_em = ?1 \
              WHERE id = ?2 AND rodando_desde IS NOT NULL",
        )
        .bind(agora_ms)
        .bind(r.id)
        .execute(&mut *conn)
        .await?;
        let tem_execs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rotinas_execucoes'",
        )
        .fetch_one(&mut *conn)
        .await?;
        if tem_execs > 0 {
            sqlx::query(
                "UPDATE rotinas_execucoes \
                    SET estado = 'cancelada', fim = ?1, duracao_ms = MAX(0, ?1 - inicio), \
                        cauda_log = CASE WHEN trim(cauda_log) = '' \
                            THEN 'Migrada para o motor A6; aguardando aprovação Nível 3 na aba Agenda.' \
                            ELSE cauda_log END \
                  WHERE rotina_id = ?2 AND estado = 'rodando'",
            )
            .bind(agora_ms)
            .bind(r.id)
            .execute(&mut *conn)
            .await?;
        }
    }

    Ok(Some(alvo_id))
}
