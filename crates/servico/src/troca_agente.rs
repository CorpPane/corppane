//! Troca inline de agente/modelo com 1 thread canônica -> N sessões de provedor
//! (Fase 1 + Fase 2, pedido #106567).
//!
//! Responsabilidades:
//! - Estado durável da thread em `thread_estado` e `thread_sessoes` (migração 126), suportando
//!   tanto conversas do Orquestrador (`conv:<id>`) quanto sessões diretas (`ses:<sessao_raiz>`).
//! - Catálogo contextual `GET /api/v1/sessoes/{sessao}/agentes`.
//! - Troca inline `POST /api/v1/sessoes/{sessao}/trocar-agente` (imediata ou enfileirada em
//!   `troca_pendente_json`, executada no `turno.fim`) e cancelamento `DELETE`.
//! - Hibernação + retomada por `(thread_id, provedor, conta_id)` com delta (`evento_id > ultimo_evento_id`)
//!   e fallback automático para nova sessão com handoff `P0–P4`.
//! - Preservação de `modo_canonico` com rebaixamento fail-closed (`409 troca.modo_incompativel`
//!   quando não há classe compatível) e restauração ao voltar.
//! - Guardas anti split-brain: sessão `hibernada` nunca é acordada por failover, fila parada,
//!   esperas de limite, lembretes ou retornos de subchat/colega.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::agentes_catalogo::CatalogoAgentes;
use crate::agentes_contas::{
    encaminhar_no, erro_com_detalhes, estado_provedor_no_no, modulo_contas_ativo_para_provedor,
    registrar_conta_da_conversa, resolver_conta_automatica, sessao_serve_rotina,
};
use crate::api::{self, ErroApi};
use crate::autenticacao::Ator;
use crate::banco::{self, NOS, SESSOES};
use crate::canal::No;
use crate::comandos::Resultado as CmdRes;
use crate::handoff::{
    self, EntradaHandoff, EventoHandoff, ItemFilaHandoff, ResultadoHandoff, TipoHandoff,
};
use crate::i2_comum::{chave_idempotencia, com_idempotencia, exigir_acao, json_corpo};
use crate::nucleo::despachante::{
    ClasseModo, EncaixeModoAgente, classe_modo_da_sessao, classes_do_agente,
    encaixar_classe_no_agente, registro_rebaixamento,
};
use crate::seguranca::Identidade;
use crate::{AoVivo, Srv, util};

/// Linha de `thread_sessoes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadSessaoRow {
    pub thread_id: String,
    pub sessao_id: String,
    pub provedor: String,
    pub conta_id: String,
    pub modelo_ultimo: String,
    pub esforco_ultimo: String,
    pub estado: String,
    pub ultimo_evento_id: u64,
    pub criada_em: i64,
    pub ultima_vez_em: i64,
}

fn default_true_bool() -> bool {
    true
}

/// Troca enfileirada para o fim do turno corrente (`thread_estado.troca_pendente_json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrocaPendente {
    pub agente: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modelo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esforco: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conta_id: Option<String>,
    pub epoca_base: i64,
    pub criada_em: i64,
    #[serde(default)]
    pub motivo: String,
    #[serde(default = "default_true_bool")]
    pub ator_humano: bool,
}

/// Estado agregado da thread.
#[derive(Debug, Clone)]
pub struct ThreadEstado {
    pub thread_id: String,
    pub conversa_id: Option<i64>,
    pub dono_pessoa: String,
    pub modo_canonico: String,
    pub troca_pendente: Option<TrocaPendente>,
    pub epoca_troca: i64,
    pub sessoes: Vec<ThreadSessaoRow>,
}

impl ThreadEstado {
    pub fn sessao_ativa(&self) -> Option<&ThreadSessaoRow> {
        self.sessoes.iter().find(|s| s.estado == "ativa")
    }
}

/// Corpo de `POST /api/v1/sessoes/{sessao}/trocar-agente` (sem campo de orçamento de tokens).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaTrocarAgente {
    pub agente: String,
    #[serde(default)]
    pub modelo: Option<String>,
    #[serde(default)]
    pub esforco: Option<String>,
    #[serde(default)]
    pub conta_id: Option<String>,
    #[serde(default)]
    pub quando: Option<String>,
    #[serde(default)]
    pub parar_segundo_plano: Option<bool>,
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

fn troca_pendente_para_json(p: &TrocaPendente) -> Value {
    json!({
        "agente": p.agente,
        "modelo": p.modelo,
        "esforco": p.esforco,
        "conta_id": p.conta_id,
        "epoca_base": p.epoca_base,
        "criada_em": p.criada_em,
    })
}

fn parse_troca_pendente(raw: &str) -> Option<TrocaPendente> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    serde_json::from_str::<TrocaPendente>(t).ok()
}

fn sessao_em_turno(sess: &Value) -> bool {
    !sess["turno"].is_null()
        || matches!(
            sess["estado"].as_str(),
            Some("rodando" | "esperando_permissao" | "aguardando_permissao")
        )
}

fn segundo_plano_interno_info(sess: &Value) -> (bool, Vec<Value>) {
    let sp_int = &sess["segundo_plano_interno"];
    let sp_ext = &sess["segundo_plano"];
    let ativo_int = sp_int["ativo"].as_bool() == Some(true);
    let ativo_ext_motor =
        sp_ext["ativo"].as_bool() == Some(true) && sp_ext["origem"].as_str() == Some("motor");
    let ativo = ativo_int || ativo_ext_motor;
    if !ativo {
        return (false, Vec::new());
    }
    let mut comandos = sess
        .get("segundo_plano_comandos")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if comandos.is_empty() {
        let src = if ativo_int { sp_int } else { sp_ext };
        comandos.push(json!({
            "motivo": src["motivo"].as_str().unwrap_or("comando_longo_em_fundo"),
            "iniciado_em": src.get("iniciado_em").cloned().unwrap_or(Value::Null),
        }));
    }
    (true, comandos)
}

fn normalizar_esforco_destino(agente: &str, esforco: Option<&str>) -> Option<String> {
    let raw = esforco?.trim();
    if raw.is_empty() {
        return None;
    }
    let low = raw.to_ascii_lowercase();
    let canon = match agente {
        "antigravity" => match low.as_str() {
            "max" | "persistent" => "xhigh",
            "minimal" | "baixo" => "low",
            "medio" | "médio" => "medium",
            "alto" => "high",
            _ => raw,
        },
        "claude" => match low.as_str() {
            "xhigh" | "persistent" => "max",
            "minimal" | "baixo" => "low",
            "medio" | "médio" => "medium",
            "alto" => "high",
            _ => raw,
        },
        "codex" => match low.as_str() {
            "max" => "xhigh",
            "baixo" => "low",
            "medio" | "médio" => "medium",
            "alto" => "high",
            _ => raw,
        },
        _ => raw,
    };
    Some(canon.to_owned())
}

fn avaliar_modo_para_destino(
    modo_canonico: ClasseModo,
    agente_destino: &str,
) -> Result<(ClasseModo, bool), ErroApi> {
    match encaixar_classe_no_agente(modo_canonico, agente_destino) {
        EncaixeModoAgente::Mantida(c) => Ok((c, false)),
        EncaixeModoAgente::Rebaixada { efetiva, .. } => Ok((efetiva, true)),
        EncaixeModoAgente::SemCompativel {
            pedida,
            disponiveis,
        } => {
            let lista: Vec<&str> = disponiveis.iter().map(|c| c.as_str()).collect();
            Err(erro_com_detalhes(
                409,
                "troca.modo_incompativel",
                &format!(
                    "O agente '{agente_destino}' não possui modo compatível com '{}' sem escalar permissão.",
                    pedida.as_str()
                ),
                false,
                json!({
                    "agente": agente_destino,
                    "modo_canonico": pedida.as_str(),
                    "modos_suportados": lista,
                }),
            ))
        }
    }
}

fn extrair_itens_fila_handoff(sess: &Value) -> Vec<ItemFilaHandoff> {
    let Some(itens) = sess["fila"]["itens"].as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(itens.len());
    for it in itens {
        let texto = it["texto"]
            .as_str()
            .or_else(|| it["previa"].as_str())
            .unwrap_or_default()
            .trim();
        if texto.is_empty() {
            continue;
        }
        let id = it["item"]
            .as_str()
            .or_else(|| it["id"].as_str())
            .unwrap_or_default()
            .trim()
            .to_owned();
        let origem = it["origem"].as_str().unwrap_or("pessoa").trim().to_owned();
        out.push(ItemFilaHandoff {
            id,
            origem,
            texto: texto.to_owned(),
        });
    }
    out
}

async fn ler_conversa_id_da_sessao(pool: &SqlitePool, sessao_id: &str) -> Option<i64> {
    sqlx::query_scalar::<_, i64>("SELECT id FROM conversas WHERE sessao = ?1 LIMIT 1")
        .bind(sessao_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

async fn ler_conta_da_sessao(pool: &SqlitePool, sessao_id: &str) -> String {
    sqlx::query_scalar::<_, String>(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1 LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or_default()
}

async fn carregar_thread_por_id(pool: &SqlitePool, thread_id: &str) -> Option<ThreadEstado> {
    let row = sqlx::query(
        "SELECT thread_id, conversa_id, dono_pessoa, modo_canonico, troca_pendente_json, epoca_troca \
           FROM thread_estado WHERE thread_id = ?1",
    )
    .bind(thread_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let sess_rows = sqlx::query(
        "SELECT thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, \
                estado, ultimo_evento_id, criada_em, ultima_vez_em \
           FROM thread_sessoes WHERE thread_id = ?1 ORDER BY criada_em ASC, sessao_id ASC",
    )
    .bind(thread_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut sessoes = Vec::with_capacity(sess_rows.len());
    for sr in sess_rows {
        sessoes.push(ThreadSessaoRow {
            thread_id: sr.try_get("thread_id").unwrap_or_default(),
            sessao_id: sr.try_get("sessao_id").unwrap_or_default(),
            provedor: sr.try_get("provedor").unwrap_or_default(),
            conta_id: sr.try_get("conta_id").unwrap_or_default(),
            modelo_ultimo: sr.try_get("modelo_ultimo").unwrap_or_default(),
            esforco_ultimo: sr.try_get("esforco_ultimo").unwrap_or_default(),
            estado: sr.try_get("estado").unwrap_or_default(),
            ultimo_evento_id: sr.try_get::<i64, _>("ultimo_evento_id").unwrap_or(0).max(0) as u64,
            criada_em: sr.try_get("criada_em").unwrap_or(0),
            ultima_vez_em: sr.try_get("ultima_vez_em").unwrap_or(0),
        });
    }

    let pend_raw: String = row.try_get("troca_pendente_json").unwrap_or_default();
    Some(ThreadEstado {
        thread_id: row.try_get("thread_id").unwrap_or_default(),
        conversa_id: row.try_get("conversa_id").ok().flatten(),
        dono_pessoa: row.try_get("dono_pessoa").unwrap_or_default(),
        modo_canonico: row.try_get("modo_canonico").unwrap_or_default(),
        troca_pendente: parse_troca_pendente(&pend_raw),
        epoca_troca: row.try_get("epoca_troca").unwrap_or(0),
        sessoes,
    })
}

/// Lê a thread da sessão sem criar linha nova (somente leitura para `GET`).
pub async fn ler_thread_da_sessao(pool: &SqlitePool, sessao_id: &str) -> Option<ThreadEstado> {
    let tid: Option<String> =
        sqlx::query_scalar("SELECT thread_id FROM thread_sessoes WHERE sessao_id = ?1 LIMIT 1")
            .bind(sessao_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if let Some(tid) = tid {
        return carregar_thread_por_id(pool, &tid).await;
    }
    if let Some(cid) = ler_conversa_id_da_sessao(pool, sessao_id).await {
        let tid = format!("conv:{cid}");
        if let Some(th) = carregar_thread_por_id(pool, &tid).await {
            return Some(th);
        }
    }
    None
}

/// Garante que `sessao_id` possua registro em `thread_estado` e `thread_sessoes`.
pub async fn garantir_thread_para_sessao(
    srv: &Srv,
    sessao_id: &str,
    sess: &Value,
) -> Result<ThreadEstado, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    if let Some(th) = ler_thread_da_sessao(pool, sessao_id).await {
        return Ok(th);
    }
    let agora = util::agora_unix().max(1);
    let conv_id = ler_conversa_id_da_sessao(pool, sessao_id).await;
    let thread_id = match conv_id {
        Some(id) => format!("conv:{id}"),
        None => format!("ses:{sessao_id}"),
    };
    let dono = sess["dono_sessao"].as_str().unwrap_or_default().to_owned();
    let provedor = sess["agente"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("desconhecido")
        .to_owned();
    let modo_canonico = sess["modo_canonico"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| classe_modo_da_sessao(sess).map(|c| c.as_str().to_owned()))
        .unwrap_or_else(|| ClasseModo::PerguntaSempre.as_str().to_owned());
    let modelo_ultimo = sess["modelo"].as_str().unwrap_or_default().to_owned();
    let esforco_ultimo = sess["esforco"].as_str().unwrap_or_default().to_owned();
    let conta_id = ler_conta_da_sessao(pool, sessao_id).await;
    let ultimo_ev = srv
        .banco
        .ultimo_evento_da_sessao(sessao_id)
        .unwrap_or(0)
        .max(sess["ultimo_evento_id"].as_u64().unwrap_or(0));

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    sqlx::query(
        "INSERT OR IGNORE INTO thread_estado \
         (thread_id, conversa_id, dono_pessoa, modo_canonico, troca_pendente_json, epoca_troca, criada_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, '', 0, ?5, ?5)",
    )
    .bind(&thread_id)
    .bind(conv_id)
    .bind(&dono)
    .bind(&modo_canonico)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let ja_ativa: Option<String> = sqlx::query_scalar(
        "SELECT sessao_id FROM thread_sessoes WHERE thread_id = ?1 AND estado = 'ativa' LIMIT 1",
    )
    .bind(&thread_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let estado_ins = if ja_ativa.is_none() || ja_ativa.as_deref() == Some(sessao_id) {
        "ativa"
    } else {
        "hibernada"
    };

    sqlx::query(
        "INSERT OR IGNORE INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
    )
    .bind(&thread_id)
    .bind(sessao_id)
    .bind(&provedor)
    .bind(&conta_id)
    .bind(&modelo_ultimo)
    .bind(&esforco_ultimo)
    .bind(estado_ins)
    .bind(ultimo_ev as i64)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    carregar_thread_por_id(pool, &thread_id)
        .await
        .ok_or_else(|| ErroApi::interno("Falha ao recarregar thread recém-criada."))
}

// =========================================================================
// Guardas anti split-brain e utilitários públicos para o restante do servidor
// =========================================================================

/// Verdadeiro quando `sessao_id` está marcada como `'hibernada'` em `thread_sessoes`.
pub async fn eh_sessao_hibernada(pool: &SqlitePool, sessao_id: &str) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM thread_sessoes WHERE sessao_id = ?1 AND estado = 'hibernada' LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
}

/// Se `sessao_id` pertence a uma thread e não é a sessão ativa (ex.: `hibernada`), devolve a
/// `sessao_ativa` dessa thread; caso contrário devolve `None`.
pub async fn resolver_sessao_ativa_se_hibernada(
    pool: &SqlitePool,
    sessao_id: &str,
) -> Option<String> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT thread_id, estado FROM thread_sessoes WHERE sessao_id = ?1 LIMIT 1")
            .bind(sessao_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let (tid, est) = row?;
    if est == "ativa" {
        return None;
    }
    let ativa: Option<String> = sqlx::query_scalar(
        "SELECT sessao_id FROM thread_sessoes WHERE thread_id = ?1 AND estado = 'ativa' LIMIT 1",
    )
    .bind(&tid)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    ativa.filter(|a| a != sessao_id)
}

/// Conjunto de sessões hibernadas visíveis da pessoa (para ocultar na lista da barra lateral).
pub async fn sessoes_hibernadas_da_pessoa(pool: &SqlitePool, pessoa: &str) -> HashSet<String> {
    let linhas: Vec<String> = sqlx::query_scalar(
        "SELECT ts.sessao_id \
           FROM thread_sessoes ts \
           JOIN thread_estado te ON te.thread_id = ts.thread_id \
          WHERE ts.estado = 'hibernada' \
            AND (te.dono_pessoa = ?1 OR te.dono_pessoa = '')",
    )
    .bind(pessoa)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    linhas.into_iter().collect()
}

/// Todas as sessões da thread à qual `sessao_id` pertence (em ordem de criação), ou `[sessao_id]`
/// se a sessão ainda não participou de troca.
pub async fn sessoes_da_thread_de(pool: &SqlitePool, sessao_id: &str) -> Vec<String> {
    let tid: Option<String> =
        sqlx::query_scalar("SELECT thread_id FROM thread_sessoes WHERE sessao_id = ?1 LIMIT 1")
            .bind(sessao_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(tid) = tid else {
        return vec![sessao_id.to_owned()];
    };
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT sessao_id FROM thread_sessoes WHERE thread_id = ?1 ORDER BY criada_em ASC, sessao_id ASC",
    )
    .bind(&tid)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        vec![sessao_id.to_owned()]
    } else {
        rows
    }
}

/// Versão síncrona (via ponte do `Banco`) usada dentro da tarefa de SSE `fluxo_com`.
pub fn sessoes_da_thread_de_sync(srv: &Srv, sessao_id: &str) -> Vec<String> {
    let pool = srv.banco.pool_nucleo().clone();
    let sid = sessao_id.to_owned();
    let res: Result<Vec<String>, String> = srv
        .banco
        .executar_async(move || async move { Ok(sessoes_da_thread_de(&pool, &sid).await) });
    res.unwrap_or_else(|_| vec![sessao_id.to_owned()])
}

/// Atualiza `thread_estado.modo_canonico` quando o usuário altera explicitamente o modo da sessão
/// por `PATCH /api/v1/sessoes/{sessao}` (`sessao.definir`).
pub async fn atualizar_modo_canonico_sessao(srv: &Srv, sessao_id: &str, modo_classe: &str) {
    let classe = modo_classe.trim();
    if classe.is_empty() || ClasseModo::parse_str(classe).is_none() {
        return;
    }
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix().max(1);
    let _ = sqlx::query(
        "UPDATE thread_estado \
            SET modo_canonico = ?1, atualizado_em = ?2 \
          WHERE thread_id = (SELECT thread_id FROM thread_sessoes WHERE sessao_id = ?3 LIMIT 1)",
    )
    .bind(classe)
    .bind(agora)
    .bind(sessao_id)
    .execute(pool)
    .await;
}

/// Injeta `thread_id`, `sessao_ativa`, `modo_canonico`, `troca_pendente` e `sessoes_thread` no
/// objeto de `GET /api/v1/sessoes/{sessao}`.
pub async fn enriquecer_detalhe_sessao(srv: &Srv, sessao_id: &str, sess_json: &mut Value) {
    let pool = srv.banco.pool_nucleo();
    if let Some(th) = ler_thread_da_sessao(pool, sessao_id).await {
        let ativa = th
            .sessao_ativa()
            .map(|r| r.sessao_id.clone())
            .unwrap_or_else(|| sessao_id.to_owned());
        let lista_s: Vec<Value> = th
            .sessoes
            .iter()
            .map(|r| {
                json!({
                    "sessao_id": r.sessao_id,
                    "provedor": r.provedor,
                    "conta_id": if r.conta_id.is_empty() { Value::Null } else { json!(r.conta_id) },
                    "modelo_ultimo": if r.modelo_ultimo.is_empty() { Value::Null } else { json!(r.modelo_ultimo) },
                    "esforco_ultimo": if r.esforco_ultimo.is_empty() { Value::Null } else { json!(r.esforco_ultimo) },
                    "estado": r.estado,
                    "ultimo_evento_id": r.ultimo_evento_id,
                    "ultima_vez_em": r.ultima_vez_em,
                })
            })
            .collect();
        sess_json["thread_id"] = json!(th.thread_id);
        sess_json["sessao_ativa"] = json!(ativa);
        sess_json["modo_canonico"] = json!(th.modo_canonico);
        sess_json["troca_pendente"] = th
            .troca_pendente
            .as_ref()
            .map_or(Value::Null, troca_pendente_para_json);
        sess_json["sessoes_thread"] = Value::Array(lista_s);
    } else {
        let conv_id = ler_conversa_id_da_sessao(pool, sessao_id).await;
        let tid = match conv_id {
            Some(id) => format!("conv:{id}"),
            None => format!("ses:{sessao_id}"),
        };
        let modo_can = classe_modo_da_sessao(sess_json)
            .map(|c| c.as_str().to_owned())
            .unwrap_or_else(|| ClasseModo::PerguntaSempre.as_str().to_owned());
        sess_json["thread_id"] = json!(tid);
        sess_json["sessao_ativa"] = json!(sessao_id);
        sess_json["modo_canonico"] = json!(modo_can);
        sess_json["troca_pendente"] = Value::Null;
        sess_json["sessoes_thread"] = json!([{
            "sessao_id": sessao_id,
            "provedor": sess_json["agente"].as_str().unwrap_or_default(),
            "conta_id": Value::Null,
            "modelo_ultimo": sess_json.get("modelo").cloned().unwrap_or(Value::Null),
            "esforco_ultimo": sess_json.get("esforco").cloned().unwrap_or(Value::Null),
            "estado": "ativa",
            "ultimo_evento_id": sess_json["ultimo_evento_id"].as_u64().unwrap_or(0),
            "ultima_vez_em": util::agora_unix(),
        }]);
    }
}

// =========================================================================
// Emissão de eventos sintéticos `thread.troca_*` (banco + SSE ao vivo)
// =========================================================================

fn emitir_evento_thread(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
    area_id: &str,
    pessoa: &str,
    nome: &str,
    dados: Value,
) -> Option<u64> {
    match srv
        .banco
        .publicar_evento_sintetico_sessao(sessao_id, no_id, area_id, pessoa, nome, &dados)
    {
        Ok((ev_id, env)) => {
            let _ = srv.ao_vivo.send(AoVivo {
                seq_global: ev_id,
                evento_id: ev_id,
                sessao: Some(sessao_id.to_owned()),
                envelope: Arc::new(env),
            });
            Some(ev_id)
        }
        Err(e) => {
            util::registrar(&format!(
                "troca_agente: falhou emitir {nome} em {sessao_id}: {e}"
            ));
            None
        }
    }
}

// =========================================================================
// Coleta de eventos da thread + Handoff unificado (manual e failover)
// =========================================================================

async fn coletar_eventos_da_thread(
    srv: &Srv,
    sessoes: &[String],
    limite: usize,
) -> Vec<EventoHandoff> {
    if sessoes.is_empty() {
        return Vec::new();
    }
    let pool_e = srv.banco.pool_eventos();
    let lim = limite as i64;
    let mut todos: Vec<EventoHandoff> = Vec::new();
    for sid in sessoes {
        let rows = sqlx::query(
            "SELECT evento_id, envelope_json \
               FROM eventos_consumo \
              WHERE sessao_id = ?1 AND evento_id IS NOT NULL \
              ORDER BY evento_id DESC \
              LIMIT ?2",
        )
        .bind(sid)
        .bind(lim)
        .fetch_all(pool_e)
        .await
        .unwrap_or_default();
        for r in rows {
            let eid = r.try_get::<i64, _>("evento_id").unwrap_or(0).max(0) as u64;
            let raw: String = r.try_get("envelope_json").unwrap_or_default();
            if let Ok(env) = serde_json::from_str::<Value>(&raw) {
                todos.push(EventoHandoff {
                    evento_id: eid,
                    sessao_id: sid.clone(),
                    envelope: env,
                });
            }
        }
    }
    todos.sort_by_key(|e| e.evento_id);
    if todos.len() > limite {
        let cortar = todos.len() - limite;
        todos.drain(..cortar);
    }
    todos
}

/// Constrói o handoff unificado `P0–P4` para o failover cross-motor (`agentes_limites.rs`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn montar_handoff_para_failover(
    srv: &Srv,
    sessao_id: &str,
    provedor_antes: &str,
    provedor_destino: &str,
    modelo_destino: Option<&str>,
    modo_canonico: ClasseModo,
    modo_efetivo: ClasseModo,
    sess_old: &Value,
) -> ResultadoHandoff {
    let sessoes = sessoes_da_thread_de(srv.banco.pool_nucleo(), sessao_id).await;
    let eventos = coletar_eventos_da_thread(srv, &sessoes, 1200).await;
    let janela = sess_old["contexto"]["janela"].as_u64();
    let pedido_fallback = sess_old["primeiro_pedido"]["texto"]
        .as_str()
        .or_else(|| sess_old["titulo"].as_str())
        .map(str::to_owned);
    let entrada = EntradaHandoff {
        tipo: TipoHandoff::Nova,
        agente_origem: provedor_antes.to_owned(),
        modelo_origem: sess_old["modelo"].as_str().map(str::to_owned),
        agente_destino: provedor_destino.to_owned(),
        modelo_destino: modelo_destino.map(str::to_owned),
        motivo: "limite".to_owned(),
        pasta: sess_old["pasta"].as_str().map(str::to_owned),
        branch: sess_old["branch"].as_str().map(str::to_owned),
        modo_canonico: modo_canonico.as_str().to_owned(),
        modo_efetivo: modo_efetivo.as_str().to_owned(),
        rebaixou_modo: modo_efetivo != modo_canonico,
        orcamento_tokens: handoff::orcamento_para_janela(janela),
        max_bytes: srv.cfg.limites.texto_bytes,
        ultimo_evento_id_destino: 0,
        pedido_inicial_fallback: pedido_fallback,
        fila_pendente: extrair_itens_fila_handoff(sess_old),
    };
    handoff::montar_handoff(&entrada, &eventos)
}

/// Atualiza `thread_estado`/`thread_sessoes` e emite `thread.troca_aplicada` quando o failover
/// automático no limite troca de provedor (`agentes_limites.rs`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn registrar_troca_failover_na_thread(
    srv: &Srv,
    no_id: &str,
    pessoa: &str,
    sessao_anterior: &str,
    sess_old: &Value,
    nova_sessao: &str,
    provedor_antes: &str,
    provedor_destino: &str,
    conta_destino: &str,
    modelo_destino: Option<&str>,
    esforco_destino: Option<&str>,
    modo_canonico: ClasseModo,
    modo_efetivo: ClasseModo,
    handoff_res: &ResultadoHandoff,
) {
    let Ok(th) = garantir_thread_para_sessao(srv, sessao_anterior, sess_old).await else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix().max(1);
    let ult_ev = srv
        .banco
        .ultimo_evento_da_sessao(sessao_anterior)
        .unwrap_or(0);
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(_) => return,
    };
    let _ = sqlx::query(
        "UPDATE thread_sessoes SET estado = 'fechada', ultimo_evento_id = ?1, ultima_vez_em = ?2 \
          WHERE thread_id = ?3 AND sessao_id = ?4",
    )
    .bind(ult_ev as i64)
    .bind(agora)
    .bind(&th.thread_id)
    .bind(sessao_anterior)
    .execute(&mut *tx)
    .await;

    let _ = sqlx::query(
        "INSERT INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ativa', 0, ?7, ?7) \
         ON CONFLICT(thread_id, sessao_id) DO UPDATE SET \
             estado = 'ativa', conta_id = excluded.conta_id, modelo_ultimo = excluded.modelo_ultimo, \
             esforco_ultimo = excluded.esforco_ultimo, ultima_vez_em = excluded.ultima_vez_em",
    )
    .bind(&th.thread_id)
    .bind(nova_sessao)
    .bind(provedor_destino)
    .bind(conta_destino)
    .bind(modelo_destino.unwrap_or_default())
    .bind(esforco_destino.unwrap_or_default())
    .bind(agora)
    .execute(&mut *tx)
    .await;

    let _ = sqlx::query(
        "UPDATE thread_estado SET troca_pendente_json = '', epoca_troca = epoca_troca + 1, atualizado_em = ?1 \
          WHERE thread_id = ?2",
    )
    .bind(agora)
    .bind(&th.thread_id)
    .execute(&mut *tx)
    .await;

    if tx.commit().await.is_err() {
        return;
    }

    let area_id = sess_old["area"].as_str().unwrap_or_default();
    let ultimo_ev_conhecido =
        ult_ev.max(srv.banco.ultimo_evento_da_sessao(nova_sessao).unwrap_or(0));
    let dados = json!({
        "thread_id": th.thread_id,
        "de": {
            "sessao": sessao_anterior,
            "agente": provedor_antes,
            "modelo": sess_old.get("modelo").cloned().unwrap_or(Value::Null),
            "esforco": sess_old.get("esforco").cloned().unwrap_or(Value::Null),
        },
        "para": {
            "sessao": nova_sessao,
            "agente": provedor_destino,
            "modelo": modelo_destino,
            "esforco": esforco_destino,
        },
        "motivo": "limite",
        "retomou_sessao": false,
        "motivo_fallback": Value::Null,
        "modo_canonico": modo_canonico.as_str(),
        "modo_efetivo": modo_efetivo.as_str(),
        "rebaixou_modo": modo_efetivo != modo_canonico,
        "epoca_troca": th.epoca_troca + 1,
        "ultimo_evento_id": ultimo_ev_conhecido,
        "handoff": {
            "tipo": handoff_res.tipo.as_str(),
            "tokens": handoff_res.tokens,
            "resumo_curto": handoff_res.resumo_curto,
            "camadas": handoff_res.camadas,
        },
    });
    let _ = emitir_evento_thread(
        srv,
        nova_sessao,
        no_id,
        area_id,
        pessoa,
        "thread.troca_aplicada",
        dados,
    );
}

// =========================================================================
// Helpers de catálogo / modelos no nó para `GET /api/v1/sessoes/{sessao}/agentes`
// =========================================================================

fn extrair_agentes_no(no_opt: Option<&No>) -> (bool, HashMap<String, Value>) {
    let mut mapa = HashMap::new();
    let Some(st) = no_opt.and_then(|n| n.ultimo_no_estado.as_ref()) else {
        return (false, mapa);
    };
    if let Some(arr) = st["agentes"].as_array() {
        for item in arr {
            if let Some(ag) = item["agente"]
                .as_str()
                .or_else(|| item["id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                mapa.insert(ag.to_ascii_lowercase(), item.clone());
            }
        }
        return (true, mapa);
    }
    if let Some(obj) = st["agentes"].as_object() {
        for (k, v) in obj {
            mapa.insert(k.to_ascii_lowercase(), v.clone());
        }
        return (true, mapa);
    }
    (false, mapa)
}

fn normalizar_esforcos_json(v: Option<&Value>) -> (Vec<String>, Option<String>) {
    let mut lista = Vec::new();
    let mut padrao = None;
    let Some(val) = v else {
        return (lista, padrao);
    };
    if let Some(arr) = val.as_array() {
        for it in arr {
            if let Some(s) = it.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                lista.push(s.to_owned());
            } else if let Some(s) = it["valor"]
                .as_str()
                .or_else(|| it["id"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if it["padrao"].as_bool() == Some(true) {
                    padrao = Some(s.to_owned());
                }
                lista.push(s.to_owned());
            }
        }
    }
    if padrao.is_none() {
        padrao = lista.first().cloned();
    }
    (lista, padrao)
}

fn eh_opcao_modelo(item: &Value) -> bool {
    item.get("categoria")
        .or_else(|| item.get("category"))
        .and_then(Value::as_str)
        .is_some_and(|c| c.eq_ignore_ascii_case("model"))
        || item
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.eq_ignore_ascii_case("model"))
}

fn eh_opcao_esforco(item: &Value) -> bool {
    let bate = |s: &str| {
        s.eq_ignore_ascii_case("thought_level")
            || s.eq_ignore_ascii_case("effort")
            || s.eq_ignore_ascii_case("reasoning_effort")
    };
    item.get("categoria")
        .or_else(|| item.get("category"))
        .and_then(Value::as_str)
        .is_some_and(bate)
        || item.get("id").and_then(Value::as_str).is_some_and(bate)
}

fn inserir_esforco_unico(lista: &mut Vec<String>, val: &str) {
    let t = val.trim();
    if !t.is_empty() && !lista.iter().any(|x| x == t) {
        lista.push(t.to_owned());
    }
}

fn extrair_esforcos_de_opcoes(op_val: &Value) -> (Vec<String>, Option<String>) {
    let mut lista: Vec<String> = Vec::new();
    let mut padrao: Option<String> = None;

    if let Some(arr) = op_val.get("opcoes").and_then(Value::as_array) {
        for item in arr.iter().filter(|i| eh_opcao_esforco(i)) {
            if let Some(valores) = item.get("valores").and_then(Value::as_array) {
                for v in valores {
                    if let Some(s) = v
                        .as_str()
                        .or_else(|| v.get("valor").and_then(Value::as_str))
                        .or_else(|| v.get("value").and_then(Value::as_str))
                        .or_else(|| v.get("id").and_then(Value::as_str))
                    {
                        inserir_esforco_unico(&mut lista, s);
                    }
                }
            }
            if padrao.is_none()
                && let Some(atual) = item
                    .get("atual")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                inserir_esforco_unico(&mut lista, atual);
                padrao = Some(atual.to_owned());
            }
        }
    }

    if lista.is_empty()
        && let Some(arr) = op_val
            .get("config")
            .and_then(Value::as_array)
            .or_else(|| op_val.get("opcoes_config").and_then(Value::as_array))
    {
        for item in arr.iter().filter(|i| eh_opcao_esforco(i)) {
            if let Some(opts) = item.get("options").and_then(Value::as_array) {
                for opt in opts {
                    if let Some(sub) = opt.get("options").and_then(Value::as_array) {
                        for so in sub {
                            if let Some(s) = so
                                .as_str()
                                .or_else(|| so.get("value").and_then(Value::as_str))
                                .or_else(|| so.get("valor").and_then(Value::as_str))
                                .or_else(|| so.get("id").and_then(Value::as_str))
                            {
                                inserir_esforco_unico(&mut lista, s);
                            }
                        }
                    } else if let Some(s) = opt
                        .as_str()
                        .or_else(|| opt.get("value").and_then(Value::as_str))
                        .or_else(|| opt.get("valor").and_then(Value::as_str))
                        .or_else(|| opt.get("id").and_then(Value::as_str))
                    {
                        inserir_esforco_unico(&mut lista, s);
                    }
                }
            }
            if padrao.is_none()
                && let Some(atual) = item
                    .get("currentValue")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                inserir_esforco_unico(&mut lista, atual);
                padrao = Some(atual.to_owned());
            }
        }
    }

    if lista.is_empty() {
        return normalizar_esforcos_json(op_val.get("esforcos"));
    }
    if padrao.is_none() {
        padrao = lista.first().cloned();
    }
    (lista, padrao)
}

#[allow(clippy::too_many_arguments)]
fn inserir_modelo_unico(
    out: &mut Vec<Value>,
    vistos: &mut HashSet<String>,
    esforcos_globais: &[String],
    esforco_padrao_global: Option<&str>,
    valor_raw: &str,
    nome_raw: Option<&str>,
    esf_item: Option<&Value>,
    pad_item: Option<&str>,
) {
    let valor = valor_raw.trim();
    if valor.is_empty() || !vistos.insert(valor.to_owned()) {
        return;
    }
    let nome = nome_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(valor);
    let (esf_m, pad_m) = normalizar_esforcos_json(esf_item);
    let esforcos = if esf_m.is_empty() {
        esforcos_globais.to_vec()
    } else {
        esf_m
    };
    let esforco_padrao = pad_item
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(pad_m)
        .or_else(|| esforco_padrao_global.map(str::to_owned));
    out.push(json!({
        "valor": valor,
        "nome": nome,
        "esforcos": esforcos,
        "esforco_padrao": esforco_padrao,
    }));
}

fn parsear_modelos_de_opcoes(op_val: &Value) -> Vec<Value> {
    let (esforcos_globais, esforco_padrao_global) = extrair_esforcos_de_opcoes(op_val);
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    let pad_global = esforco_padrao_global.as_deref();

    // 1. Formato ACP normalizado pelo motor (`agentes_contas_perfis.opcoes_json` e `sess["anuncio"]`):
    //    `opcoes: [{ id/categoria: "model", atual, valores: [{ valor, nome }] }]`.
    if let Some(arr) = op_val.get("opcoes").and_then(Value::as_array) {
        for item in arr.iter().filter(|i| eh_opcao_modelo(i)) {
            if let Some(valores) = item.get("valores").and_then(Value::as_array) {
                for v in valores {
                    let valor = v
                        .as_str()
                        .or_else(|| v.get("valor").and_then(Value::as_str))
                        .or_else(|| v.get("value").and_then(Value::as_str))
                        .or_else(|| v.get("id").and_then(Value::as_str))
                        .unwrap_or_default();
                    let nome = v
                        .get("nome")
                        .and_then(Value::as_str)
                        .or_else(|| v.get("name").and_then(Value::as_str));
                    inserir_modelo_unico(
                        &mut out,
                        &mut vistos,
                        &esforcos_globais,
                        pad_global,
                        valor,
                        nome,
                        v.get("esforcos"),
                        v.get("esforco_padrao").and_then(Value::as_str),
                    );
                }
            }
            if let Some(atual) = item.get("atual").and_then(Value::as_str) {
                inserir_modelo_unico(
                    &mut out,
                    &mut vistos,
                    &esforcos_globais,
                    pad_global,
                    atual,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    // 2. Formato ACP bruto (`config` / `opcoes_config`), somente quando `opcoes` não trouxe modelos
    //    (evita duplicar valores crus tipo JSON-array do DeepSeek quando `opcoes` já normalizou).
    if out.is_empty()
        && let Some(arr) = op_val
            .get("config")
            .and_then(Value::as_array)
            .or_else(|| op_val.get("opcoes_config").and_then(Value::as_array))
    {
        for item in arr.iter().filter(|i| eh_opcao_modelo(i)) {
            if let Some(opts) = item.get("options").and_then(Value::as_array) {
                for opt in opts {
                    if let Some(sub) = opt.get("options").and_then(Value::as_array) {
                        for so in sub {
                            let valor = so
                                .as_str()
                                .or_else(|| so.get("value").and_then(Value::as_str))
                                .or_else(|| so.get("valor").and_then(Value::as_str))
                                .or_else(|| so.get("id").and_then(Value::as_str))
                                .unwrap_or_default();
                            let nome = so
                                .get("name")
                                .and_then(Value::as_str)
                                .or_else(|| so.get("nome").and_then(Value::as_str));
                            inserir_modelo_unico(
                                &mut out,
                                &mut vistos,
                                &esforcos_globais,
                                pad_global,
                                valor,
                                nome,
                                None,
                                None,
                            );
                        }
                    } else {
                        let valor = opt
                            .as_str()
                            .or_else(|| opt.get("value").and_then(Value::as_str))
                            .or_else(|| opt.get("valor").and_then(Value::as_str))
                            .or_else(|| opt.get("id").and_then(Value::as_str))
                            .unwrap_or_default();
                        let nome = opt
                            .get("name")
                            .and_then(Value::as_str)
                            .or_else(|| opt.get("nome").and_then(Value::as_str));
                        inserir_modelo_unico(
                            &mut out,
                            &mut vistos,
                            &esforcos_globais,
                            pad_global,
                            valor,
                            nome,
                            None,
                            None,
                        );
                    }
                }
            }
            if let Some(atual) = item.get("currentValue").and_then(Value::as_str) {
                inserir_modelo_unico(
                    &mut out,
                    &mut vistos,
                    &esforcos_globais,
                    pad_global,
                    atual,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    // 3. Formato legado / fixtures (`modelos: [...]` ou `opcoes.modelos: [...]`).
    let arr_legado = op_val["modelos"]
        .as_array()
        .or_else(|| op_val["opcoes"]["modelos"].as_array());
    if let Some(arr) = arr_legado {
        for item in arr {
            let valor = item["id"]
                .as_str()
                .or_else(|| item["valor"].as_str())
                .or_else(|| item["modelo"].as_str())
                .or_else(|| item.as_str())
                .unwrap_or_default();
            let nome = item["nome"]
                .as_str()
                .or_else(|| item["name"].as_str());
            inserir_modelo_unico(
                &mut out,
                &mut vistos,
                &esforcos_globais,
                pad_global,
                valor,
                nome,
                item.get("esforcos"),
                item["esforco_padrao"].as_str(),
            );
        }
    }
    out
}

async fn buscar_conta_por_id_no_no(
    pool: &SqlitePool,
    no_id: &str,
    conta_id: &str,
    provedor: &str,
) -> Option<(String, String, Value)> {
    let cid = conta_id.trim();
    if cid.is_empty() {
        return None;
    }
    let row = sqlx::query(
        "SELECT c.conta_id, c.apelido, COALESCE(f.opcoes_json, '{}') AS opcoes_json \
           FROM agentes_contas c \
           JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?2 \
          WHERE c.conta_id = ?1 AND c.provedor = ?3 \
            AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
            AND f.estado_local = 'pronto' \
          LIMIT 1",
    )
    .bind(cid)
    .bind(no_id)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let apelido: String = row.try_get("apelido").unwrap_or_default();
    let op_str: String = row.try_get("opcoes_json").unwrap_or_default();
    let op_val: Value = serde_json::from_str(&op_str).unwrap_or_else(|_| json!({}));
    Some((cid.to_owned(), apelido, op_val))
}

async fn buscar_conta_padrao_no_no(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
) -> Option<(String, String, Value)> {
    let conta_res = resolver_conta_automatica(pool, pessoa, no_id, provedor, None)
        .await
        .ok();
    let cid = if let Some(ref cr) = conta_res {
        cr.conta_id.clone()
    } else {
        // Fallback: qualquer conta pronta ao alcance da pessoa nesse nó.
        sqlx::query_scalar::<_, String>(
            "SELECT c.conta_id \
               FROM agentes_contas_alcance a \
               JOIN agentes_contas c ON c.conta_id = a.conta_id \
               JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?2 \
              WHERE a.pessoa = ?1 AND c.provedor = ?3 \
                AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
                AND f.estado_local = 'pronto' \
              ORDER BY c.prioridade ASC, c.criada_em ASC LIMIT 1",
        )
        .bind(pessoa)
        .bind(no_id)
        .bind(provedor)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()?
    };

    let row = sqlx::query(
        "SELECT c.apelido, COALESCE(f.opcoes_json, '{}') AS opcoes_json \
           FROM agentes_contas c \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?2 \
          WHERE c.conta_id = ?1 LIMIT 1",
    )
    .bind(&cid)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let apelido: String = row.try_get("apelido").unwrap_or_default();
    let op_str: String = row.try_get("opcoes_json").unwrap_or_default();
    let op_val: Value = serde_json::from_str(&op_str).unwrap_or_else(|_| json!({}));
    Some((cid, apelido, op_val))
}

// =========================================================================
// Rota 1: `GET /api/v1/sessoes/{sessao}/agentes`
// =========================================================================

pub async fn listar_agentes_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(sessao_param): Path<String>,
) -> Response {
    match listar_agentes_sessao_impl(&srv, &ident, &sessao_param).await {
        Ok(v) => json_resp(StatusCode::OK, v),
        Err(e) => e.into_response(),
    }
}

async fn listar_agentes_sessao_impl(
    srv: &Arc<Srv>,
    ident: &Identidade,
    sessao_param: &str,
) -> Result<Value, ErroApi> {
    let ator = ident.ator()?;
    let pool = srv.banco.pool_nucleo();
    let sessao_ativa_id = resolver_sessao_ativa_se_hibernada(pool, sessao_param)
        .await
        .unwrap_or_else(|| sessao_param.to_owned());
    let sess = api::sessao_autorizada(srv, &ator, &sessao_ativa_id, false).await?;
    let no_id = sess["no"].as_str().unwrap_or_default().to_owned();
    let no_reg = srv.banco.ler::<No>(NOS, &no_id).ok().flatten();
    let no_online = srv.conectado(&no_id);

    let th_opt = ler_thread_da_sessao(pool, &sessao_ativa_id).await;
    let conv_id = match &th_opt {
        Some(t) => t.conversa_id,
        None => ler_conversa_id_da_sessao(pool, &sessao_ativa_id).await,
    };
    let thread_id = th_opt
        .as_ref()
        .map(|t| t.thread_id.clone())
        .unwrap_or_else(|| match conv_id {
            Some(id) => format!("conv:{id}"),
            None => format!("ses:{sessao_ativa_id}"),
        });

    let agente_atual = sess["agente"].as_str().unwrap_or_default().to_owned();
    let modelo_atual = sess["modelo"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let esforco_atual = sess["esforco"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let modo_efetivo_cls = classe_modo_da_sessao(&sess).unwrap_or(ClasseModo::PerguntaSempre);
    let modo_canonico_cls = th_opt
        .as_ref()
        .and_then(|t| ClasseModo::parse_str(&t.modo_canonico))
        .or_else(|| {
            sess["modo_canonico"]
                .as_str()
                .and_then(ClasseModo::parse_str)
        })
        .unwrap_or(modo_efetivo_cls);
    let rebaixou_modo = modo_efetivo_cls != modo_canonico_cls;
    let em_turno = sessao_em_turno(&sess);
    let (segundo_plano_ativo, _) = segundo_plano_interno_info(&sess);
    let troca_pendente = th_opt
        .as_ref()
        .and_then(|t| t.troca_pendente.as_ref())
        .map(troca_pendente_para_json);

    let serve_rotina = sessao_serve_rotina(pool, &sessao_ativa_id, &sess).await;
    let conta_atual_sessao = ler_conta_da_sessao(pool, &sessao_ativa_id).await;
    let (tem_lista_agentes_no, agentes_no) = extrair_agentes_no(no_reg.as_ref());
    let cat = CatalogoAgentes::global();

    // Ordem: catálogo canônico + agentes extras presentes no nó (ex.: agentes de teste).
    let mut ordem_ids: Vec<(String, String)> = Vec::new();
    let mut vistos = HashSet::new();
    for ent in cat.entradas_ordenadas() {
        if ent.desligada.is_some() && !agentes_no.contains_key(&ent.id) {
            continue;
        }
        if vistos.insert(ent.id.clone()) {
            let nome = if ent.nome.is_empty() {
                ent.id.clone()
            } else {
                ent.nome.clone()
            };
            ordem_ids.push((ent.id.clone(), nome));
        }
    }
    let mut extras: Vec<String> = agentes_no
        .keys()
        .filter(|k| !vistos.contains(*k))
        .cloned()
        .collect();
    extras.sort();
    for ag in extras {
        vistos.insert(ag.clone());
        ordem_ids.push((ag.clone(), ag));
    }
    if !agente_atual.is_empty() && vistos.insert(agente_atual.clone()) {
        ordem_ids.push((agente_atual.clone(), agente_atual.clone()));
    }

    let mut provedores_out = Vec::with_capacity(ordem_ids.len());
    for (ag_id, nome_ag) in ordem_ids {
        let info_no = agentes_no.get(&ag_id);
        let instalado = if tem_lista_agentes_no {
            info_no.is_some_and(|v| v["instalado"].as_bool().unwrap_or(true))
        } else {
            ag_id == agente_atual
        };

        let (desligado_no, _, _) = estado_provedor_no_no(pool, &no_id, &ag_id)
            .await
            .unwrap_or((false, false, None));
        let mod_contas = modulo_contas_ativo_para_provedor(pool, &ag_id)
            .await
            .unwrap_or(false);
        let conta_info = if ag_id == agente_atual && !conta_atual_sessao.is_empty() {
            match buscar_conta_por_id_no_no(pool, &no_id, &conta_atual_sessao, &ag_id).await {
                Some(info) => Some(info),
                None => buscar_conta_padrao_no_no(pool, &ator.pessoa, &no_id, &ag_id).await,
            }
        } else {
            buscar_conta_padrao_no_no(pool, &ator.pessoa, &no_id, &ag_id).await
        };
        let (conta_padrao_id, conta_apelido, mut modelos) = match conta_info {
            Some((cid, ap, op_val)) => {
                let ms = parsear_modelos_de_opcoes(&op_val);
                (Some(cid), if ap.is_empty() { None } else { Some(ap) }, ms)
            }
            None => (None, None, Vec::new()),
        };

        if modelos.is_empty()
            && let Some(ino) = info_no
        {
            modelos = parsear_modelos_de_opcoes(ino);
        }
        if modelos.is_empty()
            && ag_id == agente_atual
            && let Some(anuncio) = sess.get("anuncio")
        {
            modelos = parsear_modelos_de_opcoes(anuncio);
        }

        // Busca sessão hibernada compatível e elegível para retomada (Fase 2).
        let sessao_hibernada = th_opt.as_ref().and_then(|th| {
            th.sessoes
                .iter()
                .rev()
                .find(|r| {
                    r.estado == "hibernada"
                        && r.provedor == ag_id
                        && match conta_padrao_id.as_deref() {
                            Some(cid) => r.conta_id == cid || r.conta_id.is_empty(),
                            None => true,
                        }
                        && sessao_hibernada_elegivel(srv, &r.sessao_id, &no_id).is_ok()
                })
                .map(|r| r.sessao_id.clone())
        });
        let retoma_sessao = sessao_hibernada.is_some();

        let modos_suportados: Vec<&str> = classes_do_agente(&ag_id)
            .map(|cs| cs.into_iter().map(|c| c.as_str()).collect())
            .unwrap_or_default();

        let aceita_sem_conta = cat
            .entrada(&ag_id)
            .is_some_and(|e| e.aceita_tipo_c10("sem_conta"));

        let motivo_indisponivel: Option<&'static str> = if !no_online {
            Some("no_desconectado")
        } else if !instalado {
            Some("nao_instalado")
        } else if desligado_no {
            Some("provedor_desligado")
        } else if serve_rotina && !cat.rotinas_suportadas(&ag_id) {
            Some("nao_suporta_rotinas")
        } else if matches!(
            encaixar_classe_no_agente(modo_canonico_cls, &ag_id),
            EncaixeModoAgente::SemCompativel { .. }
        ) {
            Some("modo_incompativel")
        } else if mod_contas && conta_padrao_id.is_none() && !aceita_sem_conta {
            Some("sem_conta_pronta")
        } else {
            None
        };
        let disponivel = motivo_indisponivel.is_none();

        provedores_out.push(json!({
            "agente": ag_id,
            "nome": nome_ag,
            "instalado": instalado,
            "disponivel": disponivel,
            "motivo_indisponivel": motivo_indisponivel,
            "retoma_sessao": retoma_sessao,
            "sessao_hibernada": sessao_hibernada,
            "conta_padrao_id": conta_padrao_id,
            "conta_apelido": conta_apelido,
            "modos_suportados": modos_suportados,
            "modelos": modelos,
        }));
    }

    Ok(json!({
        "ok": true,
        "thread_id": thread_id,
        "sessao_ativa": sessao_ativa_id,
        "agente_atual": agente_atual,
        "modelo_atual": modelo_atual,
        "esforco_atual": esforco_atual,
        "modo_canonico": modo_canonico_cls.as_str(),
        "modo_efetivo": modo_efetivo_cls.as_str(),
        "rebaixou_modo": rebaixou_modo,
        "em_turno": em_turno,
        "segundo_plano_ativo": segundo_plano_ativo,
        "troca_pendente": troca_pendente,
        "provedores": provedores_out,
    }))
}

// =========================================================================
// Rota 2: `POST /api/v1/sessoes/{sessao}/trocar-agente`
// =========================================================================

pub async fn trocar_agente_rota(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Path(sessao_param): Path<String>,
    corpo: Bytes,
) -> Response {
    if let Err(e) = exigir_acao(&headers) {
        return e.into_response();
    }
    let ator = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let entrada: EntradaTrocarAgente = match json_corpo(&corpo) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let chave_opt = match chave_idempotencia(&headers) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let rota_idem = format!("/api/v1/sessoes/{sessao_param}/trocar-agente");
    let resumo = util::sha256_hex(&corpo);

    let executar =
        || async { trocar_agente_impl(&srv, &ator, &sessao_param, entrada, &headers).await };

    match chave_opt {
        Some(chave) => {
            match com_idempotencia(
                &srv,
                &ator.pessoa,
                "POST",
                &rota_idem,
                &chave,
                &resumo,
                executar,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => e.into_response(),
            }
        }
        None => match executar().await {
            Ok(r) => r,
            Err(e) => e.into_response(),
        },
    }
}

async fn trocar_agente_impl(
    srv: &Arc<Srv>,
    ator: &Ator,
    sessao_param: &str,
    req: EntradaTrocarAgente,
    headers: &HeaderMap,
) -> Result<Response, ErroApi> {
    let agente_alvo = req.agente.trim().to_ascii_lowercase();
    if agente_alvo.is_empty() || !util::id_valido(&agente_alvo) {
        return Err(ErroApi::invalido("Campo 'agente' inválido."));
    }
    let quando = req
        .quando
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    if !matches!(quando, "auto" | "apos_turno" | "interromper") {
        return Err(ErroApi::invalido(
            "Campo 'quando' deve ser 'auto', 'apos_turno' ou 'interromper'.",
        ));
    }
    let modelo_req = req
        .modelo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let esforco_req = req
        .esforco
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let conta_req = req
        .conta_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let pool = srv.banco.pool_nucleo();
    let s_ativa = resolver_sessao_ativa_se_hibernada(pool, sessao_param)
        .await
        .unwrap_or_else(|| sessao_param.to_owned());

    let _trava = srv.agentes.trava_sessao(&s_ativa).lock_owned().await;
    let sess = api::sessao_autorizada(srv, ator, &s_ativa, true).await?;
    if sess["estado"].as_str() == Some("fechada") {
        return Err(ErroApi::novo(
            409,
            "sessao.fechada",
            "Não é possível trocar o agente de uma sessão fechada.",
            false,
        ));
    }

    let no_id = sess["no"].as_str().unwrap_or_default().to_owned();
    if !srv.conectado(&no_id) {
        return Err(crate::comandos::desconectado());
    }

    let agente_atual = sess["agente"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let conta_atual = ler_conta_da_sessao(pool, &s_ativa).await;
    let mesma_conta = conta_req
        .as_deref()
        .is_none_or(|c| c == conta_atual.as_str());

    // Mesmo agente (e mesma conta): delega para `sessao.definir` (modelo/esforço).
    // Se nem modelo nem esforço foram pedidos (ex.: provedor sem catálogo de modelos clicado
    // de novo), devolve no-op idempotente sem enviar `sessao.definir` vazio ao motor (que
    // recusaria com `contrato.campo_invalido` em `/modo`).
    if agente_alvo == agente_atual && mesma_conta {
        let esforco_norm = normalizar_esforco_destino(&agente_atual, esforco_req.as_deref());
        let (mod_res, esf_res) = if modelo_req.is_none() && esforco_norm.is_none() {
            (
                sess["modelo"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                sess["esforco"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            )
        } else {
            let mut dados_def = json!({ "sessao": s_ativa });
            if let Some(ref m) = modelo_req {
                dados_def["modelo"] = json!(m);
            }
            if let Some(ref ef) = esforco_norm {
                dados_def["esforco"] = json!(ef);
            }
            let mut res = encaminhar_no(
                srv,
                &no_id,
                "sessao.definir",
                dados_def,
                Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
            )
            .await?;
            // Se o esforço padrão não existe nesse modelo/agente mas o modelo foi pedido,
            // tenta aplicar somente o modelo para não travar a troca.
            let mut esforco_efetivo = esforco_norm.clone();
            if let CmdRes::Resposta(ref v) = res
                && v["ok"] != true
                && v["erro"]["codigo"].as_str() == Some("agente.opcao_indisponivel")
                && modelo_req.is_some()
                && esforco_efetivo.is_some()
            {
                let d_retry = json!({
                    "sessao": s_ativa,
                    "modelo": modelo_req.as_deref().unwrap_or_default(),
                });
                esforco_efetivo = None;
                res = encaminhar_no(
                    srv,
                    &no_id,
                    "sessao.definir",
                    d_retry,
                    Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
                )
                .await?;
            }
            let (mod_r, esf_r) = match res {
                CmdRes::Resposta(v) => {
                    if v["ok"] != true {
                        let cod = v["erro"]["codigo"].as_str().unwrap_or("motor.recusou");
                        let msg = v["erro"]["mensagem"]
                            .as_str()
                            .unwrap_or("Falha ao atualizar modelo/esforço.");
                        return Err(ErroApi::novo(409, cod, msg, false));
                    }
                    let r = &v["resultado"];
                    (
                        r["modelo"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .or(modelo_req.clone())
                            .or_else(|| sess["modelo"].as_str().map(str::to_owned)),
                        r["esforco"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .or(esforco_efetivo)
                            .or_else(|| sess["esforco"].as_str().map(str::to_owned)),
                    )
                }
                CmdRes::EmAndamento { .. } => (
                    modelo_req.or_else(|| sess["modelo"].as_str().map(str::to_owned)),
                    esforco_efetivo.or_else(|| sess["esforco"].as_str().map(str::to_owned)),
                ),
            };
            // Atualiza o retrato `SESSOES` imediatamente após `sessao.definir` aceito.
            let sid_up = s_ativa.clone();
            let mod_up = mod_r.clone();
            let esf_up = esf_r.clone();
            let _ = srv.banco.transacao(move |tx| {
                if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_up)? {
                    if let Some(ref m) = mod_up {
                        s["modelo"] = json!(m);
                    }
                    if let Some(ref ef) = esf_up {
                        s["esforco"] = json!(ef);
                    }
                    banco::gravar(tx, SESSOES, &sid_up, &s)?;
                }
                Ok(())
            });
            (mod_r, esf_r)
        };

        let th_opt = ler_thread_da_sessao(pool, &s_ativa).await;
        if let Some(ref th) = th_opt {
            let agora = util::agora_unix().max(1);
            let _ = sqlx::query(
                "UPDATE thread_sessoes \
                    SET modelo_ultimo = COALESCE(NULLIF(?1, ''), modelo_ultimo), \
                        esforco_ultimo = COALESCE(NULLIF(?2, ''), esforco_ultimo), \
                        ultima_vez_em = ?3 \
                  WHERE thread_id = ?4 AND sessao_id = ?5",
            )
            .bind(mod_res.as_deref().unwrap_or_default())
            .bind(esf_res.as_deref().unwrap_or_default())
            .bind(agora)
            .bind(&th.thread_id)
            .bind(&s_ativa)
            .execute(pool)
            .await;
        }
        let modo_ef = classe_modo_da_sessao(&sess).unwrap_or(ClasseModo::PerguntaSempre);
        let modo_can = th_opt
            .as_ref()
            .and_then(|t| ClasseModo::parse_str(&t.modo_canonico))
            .unwrap_or(modo_ef);
        let thread_id = th_opt
            .as_ref()
            .map(|t| t.thread_id.clone())
            .unwrap_or_else(|| format!("ses:{s_ativa}"));
        let epoca = th_opt.as_ref().map_or(0, |t| t.epoca_troca);
        let ultimo_ev_s = srv
            .banco
            .ultimo_evento_da_sessao(&s_ativa)
            .unwrap_or(0)
            .max(sess["ultimo_evento_id"].as_u64().unwrap_or(0));

        return Ok(json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "resultado": {
                    "situacao": "trocada",
                    "thread_id": thread_id,
                    "sessao_anterior": s_ativa,
                    "sessao_ativa": s_ativa,
                    "agente": agente_atual,
                    "modelo": mod_res,
                    "esforco": esf_res,
                    "modo_canonico": modo_can.as_str(),
                    "modo_efetivo": modo_ef.as_str(),
                    "rebaixou_modo": modo_ef != modo_can,
                    "retomou_sessao": true,
                    "motivo_fallback": Value::Null,
                    "handoff_tokens": 0,
                    "handoff": Value::Null,
                    "ultimo_evento_id": ultimo_ev_s,
                    "epoca_troca": epoca,
                }
            }),
        ));
    }

    // Troca cross-provider (ou troca explícita de conta): garante thread materializada.
    let th = garantir_thread_para_sessao(srv, &s_ativa, &sess).await?;
    let modo_canonico = ClasseModo::parse_str(&th.modo_canonico)
        .or_else(|| classe_modo_da_sessao(&sess))
        .unwrap_or(ClasseModo::PerguntaSempre);

    // 1. Validações de segurança, compatibilidade e disponibilidade no nó.
    let serve_rotina = sessao_serve_rotina(pool, &s_ativa, &sess).await;
    if serve_rotina && !CatalogoAgentes::global().rotinas_suportadas(&agente_alvo) {
        return Err(erro_com_detalhes(
            422,
            "agente.recurso_nao_suportado",
            "Este provedor não suporta execução automática em rotinas nesta versão.",
            false,
            json!({ "recurso": "rotinas", "agente": agente_alvo }),
        ));
    }

    let (modo_efetivo, rebaixou_modo) = avaliar_modo_para_destino(modo_canonico, &agente_alvo)?;

    let no_reg = srv.banco.ler::<No>(NOS, &no_id).ok().flatten();
    let (tem_lista_agentes, agentes_no) = extrair_agentes_no(no_reg.as_ref());
    if tem_lista_agentes
        && !agentes_no
            .get(&agente_alvo)
            .is_some_and(|v| v["instalado"].as_bool().unwrap_or(true))
    {
        return Err(erro_com_detalhes(
            409,
            "troca.provedor_indisponivel",
            &format!("O agente '{agente_alvo}' não está instalado neste nó."),
            false,
            json!({ "agente": agente_alvo, "motivo": "nao_instalado" }),
        ));
    }
    let (desligado_no, _, _) = estado_provedor_no_no(pool, &no_id, &agente_alvo)
        .await
        .unwrap_or((false, false, None));
    if desligado_no {
        return Err(erro_com_detalhes(
            409,
            "troca.provedor_indisponivel",
            &format!("O provedor '{agente_alvo}' está desligado neste nó."),
            false,
            json!({ "agente": agente_alvo, "motivo": "provedor_desligado" }),
        ));
    }

    // 2. Bloqueio de segundo plano interno ativo (exige `parar_segundo_plano: true`).
    let (sp_ativo, sp_comandos) = segundo_plano_interno_info(&sess);
    if sp_ativo {
        if req.parar_segundo_plano != Some(true) {
            return Err(erro_com_detalhes(
                409,
                "troca.segundo_plano_ativo",
                "Há comando em segundo plano ativo nesta sessão. Confirme com parar_segundo_plano: true para interromper antes de trocar.",
                false,
                json!({ "comandos": sp_comandos }),
            ));
        }
        let _ = api::parar_na_sessao(srv, ator, &s_ativa, headers).await;
    }

    // 3. Sessão ocupada em turno ativo -> enfileira ou interrompe.
    let em_turno = sessao_em_turno(&sess);
    if quando == "apos_turno" || (em_turno && quando != "interromper") {
        let pend = TrocaPendente {
            agente: agente_alvo,
            modelo: modelo_req,
            esforco: esforco_req,
            conta_id: conta_req,
            epoca_base: th.epoca_troca,
            criada_em: util::agora_unix(),
            motivo: "manual".to_owned(),
            ator_humano: ator.humano(),
        };
        gravar_troca_pendente(srv, &th.thread_id, &s_ativa, &sess, &ator.pessoa, &pend).await?;
        return Ok(json_resp(
            StatusCode::ACCEPTED,
            json!({
                "ok": true,
                "resultado": {
                    "situacao": "enfileirada",
                    "troca_pendente": troca_pendente_para_json(&pend),
                }
            }),
        ));
    }

    if em_turno && quando == "interromper" {
        let _ = api::parar_na_sessao(srv, ator, &s_ativa, headers).await;
        let sess_pos = srv
            .banco
            .ler::<Value>(SESSOES, &s_ativa)
            .ok()
            .flatten()
            .unwrap_or_else(|| sess.clone());
        if sessao_em_turno(&sess_pos) {
            let pend = TrocaPendente {
                agente: agente_alvo,
                modelo: modelo_req,
                esforco: esforco_req,
                conta_id: conta_req,
                epoca_base: th.epoca_troca,
                criada_em: util::agora_unix(),
                motivo: "interrompido".to_owned(),
                ator_humano: ator.humano(),
            };
            gravar_troca_pendente(srv, &th.thread_id, &s_ativa, &sess_pos, &ator.pessoa, &pend)
                .await?;
            return Ok(json_resp(
                StatusCode::ACCEPTED,
                json!({
                    "ok": true,
                    "resultado": {
                        "situacao": "enfileirada",
                        "troca_pendente": troca_pendente_para_json(&pend),
                    }
                }),
            ));
        }
    }

    // 4. Sessão livre -> executa troca imediata (com retomada hibernada + fallback).
    let res = executar_troca_imediata_travada(
        srv,
        ator,
        &th,
        &s_ativa,
        &sess,
        &agente_alvo,
        modelo_req.as_deref(),
        esforco_req.as_deref(),
        conta_req.as_deref(),
        modo_canonico,
        modo_efetivo,
        rebaixou_modo,
        "manual",
    )
    .await?;

    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "resultado": res,
        }),
    ))
}

async fn gravar_troca_pendente(
    srv: &Srv,
    thread_id: &str,
    sessao_id: &str,
    sess: &Value,
    pessoa: &str,
    pend: &TrocaPendente,
) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let pend_json = serde_json::to_string(pend).map_err(|e| ErroApi::interno(&e.to_string()))?;
    let agora = util::agora_unix().max(1);
    sqlx::query(
        "UPDATE thread_estado SET troca_pendente_json = ?1, atualizado_em = ?2 WHERE thread_id = ?3",
    )
    .bind(&pend_json)
    .bind(agora)
    .bind(thread_id)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let no_id = sess["no"].as_str().unwrap_or_default();
    let area_id = sess["area"].as_str().unwrap_or_default();
    let _ = emitir_evento_thread(
        srv,
        sessao_id,
        no_id,
        area_id,
        pessoa,
        "thread.troca_enfileirada",
        json!({
            "thread_id": thread_id,
            "sessao": sessao_id,
            "troca_pendente": troca_pendente_para_json(pend),
        }),
    );
    Ok(())
}

// =========================================================================
// Rota 3: `DELETE /api/v1/sessoes/{sessao}/trocar-agente`
// =========================================================================

pub async fn cancelar_troca_pendente_rota(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Path(sessao_param): Path<String>,
) -> Response {
    if let Err(e) = exigir_acao(&headers) {
        return e.into_response();
    }
    let ator = match ident.ator() {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    match cancelar_troca_pendente_impl(&srv, &ator, &sessao_param).await {
        Ok(v) => json_resp(StatusCode::OK, v),
        Err(e) => e.into_response(),
    }
}

async fn cancelar_troca_pendente_impl(
    srv: &Arc<Srv>,
    ator: &Ator,
    sessao_param: &str,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let s_ativa = resolver_sessao_ativa_se_hibernada(pool, sessao_param)
        .await
        .unwrap_or_else(|| sessao_param.to_owned());
    let _trava = srv.agentes.trava_sessao(&s_ativa).lock_owned().await;
    let sess = api::sessao_autorizada(srv, ator, &s_ativa, true).await?;

    let Some(th) = ler_thread_da_sessao(pool, &s_ativa).await else {
        return Err(ErroApi::novo(
            409,
            "troca.ja_aplicada",
            "Não há troca pendente para cancelar.",
            false,
        ));
    };
    let Some(pend) = th.troca_pendente else {
        return Err(ErroApi::novo(
            409,
            "troca.ja_aplicada",
            "A troca pendente já foi aplicada ou não existe.",
            false,
        ));
    };

    let agora = util::agora_unix().max(1);
    let res = sqlx::query(
        "UPDATE thread_estado SET troca_pendente_json = '', atualizado_em = ?1 \
          WHERE thread_id = ?2 AND troca_pendente_json != ''",
    )
    .bind(agora)
    .bind(&th.thread_id)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if res.rows_affected() == 0 {
        return Err(ErroApi::novo(
            409,
            "troca.ja_aplicada",
            "A troca pendente já foi aplicada.",
            false,
        ));
    }

    let no_id = sess["no"].as_str().unwrap_or_default();
    let area_id = sess["area"].as_str().unwrap_or_default();
    let _ = emitir_evento_thread(
        srv,
        &s_ativa,
        no_id,
        area_id,
        &ator.pessoa,
        "thread.troca_cancelada",
        json!({
            "thread_id": th.thread_id,
            "sessao": s_ativa,
            "motivo": "cancelada_usuario",
            "troca_cancelada": troca_pendente_para_json(&pend),
        }),
    );

    Ok(json!({
        "ok": true,
        "resultado": {
            "cancelada": true,
        }
    }))
}

// =========================================================================
// Gancho `turno.fim`: executa troca enfileirada exatamente uma vez (CAS em `epoca_troca`)
// =========================================================================

pub async fn ao_turno_fim_executar_troca_pendente(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let Some(sessao_id) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    // Leitura rápida sem trava: 99,9% das sessões não têm troca pendente.
    let tem_pend: Option<(String, String)> = sqlx::query_as(
        "SELECT te.thread_id, te.troca_pendente_json \
           FROM thread_sessoes ts \
           JOIN thread_estado te ON te.thread_id = ts.thread_id \
          WHERE ts.sessao_id = ?1 AND ts.estado = 'ativa' AND te.troca_pendente_json != '' \
          LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if tem_pend.is_none() {
        return;
    }

    let _trava = srv.agentes.trava_sessao(sessao_id).lock_owned().await;
    let Some(th) = ler_thread_da_sessao(pool, sessao_id).await else {
        return;
    };
    let Some(pend) = th.troca_pendente.clone() else {
        return;
    };
    if th.epoca_troca != pend.epoca_base {
        // Outra execução já aplicou; limpa resíduo se ainda existir.
        let _ = sqlx::query(
            "UPDATE thread_estado SET troca_pendente_json = '' WHERE thread_id = ?1 AND epoca_troca != ?2",
        )
        .bind(&th.thread_id)
        .bind(pend.epoca_base)
        .execute(pool)
        .await;
        return;
    }

    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return;
    };
    if sess["no"].as_str() != Some(no_id) || sess["estado"].as_str() == Some("fechada") {
        return;
    }
    let pessoa = sess["dono_sessao"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(&th.dono_pessoa)
        .to_owned();
    let ator = Ator {
        pessoa: pessoa.clone(),
        nome: String::new(),
        papel: crate::config::Papel::Usuario,
        tipo_ator: if pend.ator_humano {
            crate::config::TipoAtor::Pessoa
        } else {
            crate::config::TipoAtor::Servico
        },
        escopos: Vec::new(),
    };
    let modo_canonico = ClasseModo::parse_str(&th.modo_canonico)
        .or_else(|| classe_modo_da_sessao(&sess))
        .unwrap_or(ClasseModo::PerguntaSempre);
    let motivo = if pend.motivo.is_empty() {
        "apos_turno"
    } else {
        pend.motivo.as_str()
    };

    let aval = avaliar_modo_para_destino(modo_canonico, &pend.agente);
    let res = match aval {
        Ok((modo_efetivo, rebaixou_modo)) => {
            executar_troca_imediata_travada(
                srv,
                &ator,
                &th,
                sessao_id,
                &sess,
                &pend.agente,
                pend.modelo.as_deref(),
                pend.esforco.as_deref(),
                pend.conta_id.as_deref(),
                modo_canonico,
                modo_efetivo,
                rebaixou_modo,
                motivo,
            )
            .await
        }
        Err(e) => Err(e),
    };

    if let Err(err) = res {
        let agora = util::agora_unix().max(1);
        let _ = sqlx::query(
            "UPDATE thread_estado SET troca_pendente_json = '', atualizado_em = ?1 WHERE thread_id = ?2",
        )
        .bind(agora)
        .bind(&th.thread_id)
        .execute(pool)
        .await;
        let area_id = sess["area"].as_str().unwrap_or_default();
        let _ = emitir_evento_thread(
            srv,
            sessao_id,
            no_id,
            area_id,
            &pessoa,
            "thread.troca_cancelada",
            json!({
                "thread_id": th.thread_id,
                "sessao": sessao_id,
                "motivo": "falha_execucao",
                "erro": {
                    "codigo": err.codigo,
                    "mensagem": err.mensagem,
                },
                "troca_cancelada": troca_pendente_para_json(&pend),
            }),
        );
    }
}

// =========================================================================
// Núcleo atômico da troca: hibernação, retomada com delta, fallback e commit
// =========================================================================

#[allow(clippy::too_many_arguments)]
async fn executar_troca_imediata_travada(
    srv: &Arc<Srv>,
    ator: &Ator,
    th: &ThreadEstado,
    sessao_anterior: &str,
    sess_old: &Value,
    agente_destino: &str,
    modelo_req: Option<&str>,
    esforco_req: Option<&str>,
    conta_req: Option<&str>,
    modo_canonico: ClasseModo,
    modo_efetivo: ClasseModo,
    rebaixou_modo: bool,
    motivo: &str,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let no_id = sess_old["no"].as_str().unwrap_or_default().to_owned();
    let provedor_antes = sess_old["agente"].as_str().unwrap_or_default().to_owned();
    let area_id = sess_old["area"].as_str().unwrap_or_default().to_owned();
    let esforco_norm = normalizar_esforco_destino(agente_destino, esforco_req);

    // 1. Resolve conta destino (se o módulo de contas estiver ativo para o provedor ou conta explícita).
    let mod_contas = modulo_contas_ativo_para_provedor(pool, agente_destino)
        .await
        .unwrap_or(false);
    let conta_destino: Option<String> = if let Some(cid) = conta_req {
        Some(cid.to_owned())
    } else if mod_contas {
        match resolver_conta_automatica(pool, &ator.pessoa, &no_id, agente_destino, modelo_req)
            .await
        {
            Ok(cr) => Some(cr.conta_id),
            Err(e) => {
                let aceita_sem_conta = CatalogoAgentes::global()
                    .entrada(agente_destino)
                    .is_some_and(|ent| ent.aceita_tipo_c10("sem_conta"));
                if aceita_sem_conta {
                    None
                } else {
                    return Err(erro_com_detalhes(
                        409,
                        "troca.provedor_indisponivel",
                        &e.mensagem,
                        false,
                        json!({ "agente": agente_destino, "motivo": "sem_conta_pronta" }),
                    ));
                }
            }
        }
    } else {
        None
    };
    let conta_destino_str = conta_destino.as_deref().unwrap_or_default();

    // 2. Coleta eventos da thread e itens da fila da sessão anterior.
    let sessoes_thread = sessoes_da_thread_de(pool, sessao_anterior).await;
    let eventos = coletar_eventos_da_thread(srv, &sessoes_thread, 1500).await;
    let fila_pendente = extrair_itens_fila_handoff(sess_old);
    let janela = sess_old["contexto"]["janela"].as_u64();
    let orcamento = handoff::orcamento_para_janela(janela);
    let pedido_fallback = sess_old["primeiro_pedido"]["texto"]
        .as_str()
        .or_else(|| sess_old["titulo"].as_str())
        .map(str::to_owned);

    let origem_bloqueada = sess_old["origem_bloqueada"].as_bool().unwrap_or(false)
        || sess_old["primeiro_pedido"]["origem"].as_str() == Some("aplicativo");
    let serve_rotina = sessao_serve_rotina(pool, sessao_anterior, sess_old).await;
    let origem_handoff = if serve_rotina {
        "rotina"
    } else if origem_bloqueada {
        "aplicativo"
    } else {
        "colega"
    };

    // 3. Procura sessão hibernada para `(thread_id, provedor, conta_id)` (Fase 2).
    let cand_hib: Option<(String, i64)> = sqlx::query_as(
        "SELECT sessao_id, ultimo_evento_id FROM thread_sessoes \
          WHERE thread_id = ?1 AND provedor = ?2 AND estado = 'hibernada' \
            AND (?3 = '' OR conta_id = ?3 OR conta_id = '') \
          ORDER BY ultima_vez_em DESC LIMIT 1",
    )
    .bind(&th.thread_id)
    .bind(agente_destino)
    .bind(conta_destino_str)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let mut retomou_sessao = false;
    let mut motivo_fallback: Option<String> = None;
    let mut nova_sessao = String::new();
    let mut handoff_usado: Option<ResultadoHandoff> = None;
    let mut modelo_efetivo_final = modelo_req.map(str::to_owned);
    let mut esforco_efetivo_final = esforco_norm.clone();
    let mut modo_efetivo_final = modo_efetivo;
    let mut rebaixou_modo_final = rebaixou_modo;
    let mut modo_rebaixado_no: Option<Value> = None;

    if let Some((sid_hib, ult_ev_hib)) = cand_hib {
        match sessao_hibernada_elegivel(srv, &sid_hib, &no_id) {
            Ok(s_hib) => {
                // Se a sessão hibernou em `estado == "erro"`, transiciona para `"livre"` antes de
                // reabrir no nó para não barrar `credencial.emitir` (`ferramentas.rs:313-315`).
                let retomada_erro = if s_hib["estado"].as_str() == Some("erro") {
                    preparar_retomada_erro_hibernada(srv, &no_id, &ator.pessoa, &sid_hib)
                } else {
                    None
                };

                // Se a sessão hibernada estava com fila parada, tenta soltar via `fila.soltar`
                // antes de enviar delta (`agentes_limites.rs:5439-5442`). Se a fila seguir parada
                // ou `fila.soltar` falhar, cai no fallback limpo para sessão nova.
                let fila_ok = if s_hib["fila"]["parada"].as_bool() == Some(true) {
                    match encaminhar_no(
                        srv,
                        &no_id,
                        "fila.soltar",
                        json!({ "sessao": sid_hib, "automatico": true }),
                        Duration::from_secs(srv.cfg.prazo_comando_s.min(10)),
                    )
                    .await
                    {
                        Ok(CmdRes::Resposta(ref v))
                            if v["ok"] == true
                                && !crate::agentes_limites::fila_seguiu_parada(&v["resultado"]) =>
                        {
                            Ok(())
                        }
                        Ok(CmdRes::EmAndamento { .. }) => Ok(()),
                        _ => Err("sessao_hibernada_fila_parada".to_owned()),
                    }
                } else {
                    Ok(())
                };

                let def_ok = match fila_ok {
                    Ok(()) => {
                        // Aplica modo canônico/efetivo + modelo/esforço na sessão hibernada antes do delta.
                        let mut d_def = json!({
                            "sessao": sid_hib,
                            "modo": { "classe": modo_efetivo.as_str() },
                        });
                        if let Some(m) = modelo_req {
                            d_def["modelo"] = json!(m);
                        }
                        if let Some(ref ef) = esforco_norm {
                            d_def["esforco"] = json!(ef);
                        }
                        match encaminhar_no(
                            srv,
                            &no_id,
                            "sessao.definir",
                            d_def,
                            Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
                        )
                        .await
                        {
                            Ok(CmdRes::Resposta(v)) if v["ok"] == true => {
                                if modelo_efetivo_final.is_none() {
                                    modelo_efetivo_final =
                                        v["resultado"]["modelo"].as_str().map(str::to_owned);
                                }
                                if esforco_efetivo_final.is_none() {
                                    esforco_efetivo_final =
                                        v["resultado"]["esforco"].as_str().map(str::to_owned);
                                }
                                if let Some(m_real) = v["resultado"].get("modo").and_then(|m| {
                                    crate::nucleo::despachante::classe_do_modo_valor(
                                        m,
                                        agente_destino,
                                    )
                                }) {
                                    modo_efetivo_final = m_real;
                                    rebaixou_modo_final = modo_efetivo_final != modo_canonico;
                                }
                                Ok(())
                            }
                            Ok(CmdRes::EmAndamento { .. }) => Ok(()),
                            Ok(CmdRes::Resposta(v)) => Err(v["erro"]["codigo"]
                                .as_str()
                                .unwrap_or("sessao.resume_recusado")
                                .to_owned()),
                            Err(e) => Err(e.codigo),
                        }
                    }
                    Err(cod) => Err(cod),
                };

                match def_ok {
                    Ok(()) => {
                        let ent_delta = EntradaHandoff {
                            tipo: TipoHandoff::Delta,
                            agente_origem: provedor_antes.clone(),
                            modelo_origem: sess_old["modelo"].as_str().map(str::to_owned),
                            agente_destino: agente_destino.to_owned(),
                            modelo_destino: modelo_efetivo_final.clone(),
                            motivo: motivo.to_owned(),
                            pasta: sess_old["pasta"].as_str().map(str::to_owned),
                            branch: sess_old["branch"].as_str().map(str::to_owned),
                            modo_canonico: modo_canonico.as_str().to_owned(),
                            modo_efetivo: modo_efetivo_final.as_str().to_owned(),
                            rebaixou_modo: rebaixou_modo_final,
                            orcamento_tokens: orcamento,
                            max_bytes: srv.cfg.limites.texto_bytes,
                            ultimo_evento_id_destino: ult_ev_hib.max(0) as u64,
                            pedido_inicial_fallback: None,
                            fila_pendente: fila_pendente.clone(),
                        };
                        let res_delta = handoff::montar_handoff(&ent_delta, &eventos);
                        let d_env = json!({
                            "sessao": sid_hib,
                            "texto": res_delta.texto,
                            "origem": origem_handoff,
                        });
                        match encaminhar_no(
                            srv,
                            &no_id,
                            "sessao.enviar",
                            d_env,
                            Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
                        )
                        .await
                        {
                            Ok(CmdRes::Resposta(v)) if v["ok"] == true => {
                                if api::guardado_em_fila_parada(&v) {
                                    if let Some(ult_antes) = retomada_erro {
                                        reverter_retomada_erro_hibernada(
                                            srv, &no_id, &sid_hib, ult_antes,
                                        );
                                    }
                                    motivo_fallback =
                                        Some("sessao_hibernada_fila_parada".to_owned());
                                    marcar_sessao_thread_fechada(pool, &th.thread_id, &sid_hib)
                                        .await;
                                } else {
                                    retomou_sessao = true;
                                    nova_sessao = sid_hib;
                                    handoff_usado = Some(res_delta);
                                }
                            }
                            Ok(CmdRes::EmAndamento { .. }) => {
                                retomou_sessao = true;
                                nova_sessao = sid_hib;
                                handoff_usado = Some(res_delta);
                            }
                            Ok(CmdRes::Resposta(v)) => {
                                if let Some(ult_antes) = retomada_erro {
                                    reverter_retomada_erro_hibernada(
                                        srv, &no_id, &sid_hib, ult_antes,
                                    );
                                }
                                let cod = v["erro"]["codigo"]
                                    .as_str()
                                    .unwrap_or("sessao.resume_falhou")
                                    .to_owned();
                                motivo_fallback = Some(cod);
                                marcar_sessao_thread_fechada(pool, &th.thread_id, &sid_hib).await;
                            }
                            Err(e) => {
                                if let Some(ult_antes) = retomada_erro {
                                    reverter_retomada_erro_hibernada(
                                        srv, &no_id, &sid_hib, ult_antes,
                                    );
                                }
                                motivo_fallback = Some(e.codigo);
                                marcar_sessao_thread_fechada(pool, &th.thread_id, &sid_hib).await;
                            }
                        }
                    }
                    Err(cod) => {
                        if let Some(ult_antes) = retomada_erro {
                            reverter_retomada_erro_hibernada(srv, &no_id, &sid_hib, ult_antes);
                        }
                        motivo_fallback = Some(cod);
                        marcar_sessao_thread_fechada(pool, &th.thread_id, &sid_hib).await;
                    }
                }
            }
            Err(motivo_recusa) => {
                motivo_fallback = Some(motivo_recusa.to_owned());
                marcar_sessao_thread_fechada(pool, &th.thread_id, &sid_hib).await;
            }
        }
    }

    // 4. Sem sessão hibernada reutilizável (ou fallback): abre nova sessão com handoff P0–P4.
    let handoff_final = if let Some(h) = handoff_usado {
        h
    } else {
        modo_efetivo_final = modo_efetivo;
        rebaixou_modo_final = rebaixou_modo;

        let ent_nova = EntradaHandoff {
            tipo: TipoHandoff::Nova,
            agente_origem: provedor_antes.clone(),
            modelo_origem: sess_old["modelo"].as_str().map(str::to_owned),
            agente_destino: agente_destino.to_owned(),
            modelo_destino: modelo_req.map(str::to_owned),
            motivo: motivo.to_owned(),
            pasta: sess_old["pasta"].as_str().map(str::to_owned),
            branch: sess_old["branch"].as_str().map(str::to_owned),
            modo_canonico: modo_canonico.as_str().to_owned(),
            modo_efetivo: modo_efetivo.as_str().to_owned(),
            rebaixou_modo,
            orcamento_tokens: orcamento,
            max_bytes: srv.cfg.limites.texto_bytes,
            ultimo_evento_id_destino: 0,
            pedido_inicial_fallback: pedido_fallback,
            fila_pendente,
        };
        let res_nova = handoff::montar_handoff(&ent_nova, &eventos);

        // Em troca iniciada por pessoa dona (não rotina), preserva o `Ator` humano real e
        // `origem: "pessoa"` para não acionar falsos bloqueios de serviço/Trava 3 em sessões
        // filhas (`sessao_mae`) elevadas explicitamente pela pessoa dona.
        let troca_humana = ator.humano() && !serve_rotina;
        let origem_abertura = if troca_humana {
            "pessoa"
        } else {
            origem_handoff
        };

        let mut d_abrir = json!({
            "agente": agente_destino,
            "modo": { "classe": modo_efetivo.as_str() },
            "primeiro_pedido": {
                "texto": res_nova.texto,
                "origem": origem_abertura,
            },
        });
        if let Some(m) = modelo_req {
            d_abrir["modelo"] = json!(m);
        }
        if let Some(ref ef) = esforco_norm {
            d_abrir["esforco"] = json!(ef);
        }
        if let Some(pasta) = sess_old["pasta"].as_str().filter(|s| !s.trim().is_empty()) {
            d_abrir["pasta"] = json!(pasta);
        }
        if !area_id.is_empty() {
            d_abrir["area"] = json!(area_id);
        }
        if let Some(mae) = sess_old["sessao_mae"]
            .as_str()
            .filter(|s| util::id_valido(s))
        {
            d_abrir["sessao_mae"] = json!(mae);
        }
        if sess_old["carregar_config_do_projeto"].as_bool() == Some(true) {
            d_abrir["carregar_config_do_projeto"] = json!(true);
        }

        let chave_abrir = format!(
            "troca-inline-{}",
            util::sha256_hex(
                format!(
                    "{}-{}-{}-{}-{}",
                    th.thread_id,
                    th.epoca_troca,
                    sessao_anterior,
                    agente_destino,
                    util::agora_unix()
                )
                .as_bytes()
            )
        );
        let mut h_abrir = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&chave_abrir) {
            h_abrir.insert("idempotency-key", hv);
        }

        let resp = if troca_humana {
            if let Some(ref cid) = conta_destino {
                d_abrir["conta_id"] = json!(cid);
            }
            api::abrir_sessao_com(
                Arc::clone(srv),
                ator.clone(),
                h_abrir,
                no_id.clone(),
                d_abrir,
            )
            .await?
        } else {
            api::abrir_sessao_interna_servidor(
                Arc::clone(srv),
                &ator.pessoa,
                h_abrir,
                no_id.clone(),
                d_abrir,
                conta_destino.as_deref(),
            )
            .await?
        };

        let status_r = resp.status();
        let corpo_bytes = axum::body::to_bytes(resp.into_body(), 131_072)
            .await
            .map_err(|_| ErroApi::interno("Falha ao ler resposta de abertura de sessão."))?;
        let val_r: Value = serde_json::from_slice(&corpo_bytes).unwrap_or(Value::Null);
        if status_r != StatusCode::OK {
            let cod = val_r["erro"]["codigo"]
                .as_str()
                .unwrap_or("troca.abertura_falhou");
            let msg = val_r["erro"]["mensagem"]
                .as_str()
                .unwrap_or("Não foi possível abrir a nova sessão no provedor destino.");
            return Err(ErroApi::novo(status_r.as_u16(), cod, msg, false));
        }

        let sid_nova = val_r["resultado"]["sessao"]
            .as_str()
            .filter(|s| util::id_valido(s))
            .unwrap_or_default()
            .to_owned();
        if sid_nova.is_empty() {
            return Err(ErroApi::interno("Nó não retornou ID da nova sessão."));
        }
        if modelo_efetivo_final.is_none() {
            modelo_efetivo_final = val_r["resultado"]["modelo"].as_str().map(str::to_owned);
        }
        if esforco_efetivo_final.is_none() {
            esforco_efetivo_final = val_r["resultado"]["esforco"].as_str().map(str::to_owned);
        }

        // Consistência estrita: adota o modo efetivo realmente aplicado na abertura pelo nó/travas
        // (evita gravar `modo_efetivo` otimista caso Trava 2/3 ou política tenha rebaixado).
        let sess_nova_gravada = srv.banco.ler::<Value>(SESSOES, &sid_nova).ok().flatten();
        let modo_aplicado_no = val_r["resultado"]
            .get("modo")
            .and_then(|m| crate::nucleo::despachante::classe_do_modo_valor(m, agente_destino))
            .or_else(|| sess_nova_gravada.as_ref().and_then(classe_modo_da_sessao));
        if let Some(m_real) = modo_aplicado_no {
            modo_efetivo_final = m_real;
            rebaixou_modo_final = modo_efetivo_final != modo_canonico;
        }
        modo_rebaixado_no = val_r["resultado"]
            .get("modo_rebaixado")
            .filter(|v| v.is_object())
            .cloned()
            .or_else(|| {
                sess_nova_gravada
                    .as_ref()
                    .and_then(|s| s.get("modo_rebaixado"))
                    .filter(|v| v.is_object())
                    .cloned()
            });

        if let Some(ref cid) = conta_destino {
            let _ = registrar_conta_da_conversa(
                srv,
                &sid_nova,
                &ator.pessoa,
                &no_id,
                agente_destino,
                cid,
                "manual",
            )
            .await;
        }
        nova_sessao = sid_nova;
        res_nova
    };

    // 5. Commit atômico em `thread_sessoes` + `thread_estado` (garante 1 ativa por thread).
    let agora = util::agora_unix().max(1);
    let ultimo_ev_ant = srv
        .banco
        .ultimo_evento_da_sessao(sessao_anterior)
        .unwrap_or(0)
        .max(sess_old["ultimo_evento_id"].as_u64().unwrap_or(0));

    let _ = crate::agentes_limites::cancelar_esperas_da_sessao(srv, sessao_anterior).await;

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    sqlx::query(
        "UPDATE thread_sessoes \
            SET estado = 'hibernada', ultimo_evento_id = ?1, ultima_vez_em = ?2 \
          WHERE thread_id = ?3 AND sessao_id = ?4",
    )
    .bind(ultimo_ev_ant as i64)
    .bind(agora)
    .bind(&th.thread_id)
    .bind(sessao_anterior)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    sqlx::query(
        "INSERT INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ativa', 0, ?7, ?7) \
         ON CONFLICT(thread_id, sessao_id) DO UPDATE SET \
             estado = 'ativa', \
             conta_id = COALESCE(NULLIF(excluded.conta_id, ''), thread_sessoes.conta_id), \
             modelo_ultimo = COALESCE(NULLIF(excluded.modelo_ultimo, ''), thread_sessoes.modelo_ultimo), \
             esforco_ultimo = COALESCE(NULLIF(excluded.esforco_ultimo, ''), thread_sessoes.esforco_ultimo), \
             ultima_vez_em = excluded.ultima_vez_em",
    )
    .bind(&th.thread_id)
    .bind(&nova_sessao)
    .bind(agente_destino)
    .bind(conta_destino_str)
    .bind(modelo_efetivo_final.as_deref().unwrap_or_default())
    .bind(esforco_efetivo_final.as_deref().unwrap_or_default())
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let nova_epoca: i64 = sqlx::query_scalar(
        "UPDATE thread_estado \
            SET troca_pendente_json = '', epoca_troca = epoca_troca + 1, atualizado_em = ?1 \
          WHERE thread_id = ?2 \
         RETURNING epoca_troca",
    )
    .bind(agora)
    .bind(&th.thread_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    // 6. Atualiza projeção em `servico_sessoes` (hibernação da antiga + herança de título/filhas/modo).
    let titulo_herdado: Option<String> = sess_old["titulo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !crate::projecao::eh_titulo_generico_sessao(s))
        .map(ToOwned::to_owned);
    let mae_herdada: Option<String> = sess_old["sessao_mae"]
        .as_str()
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != nova_sessao.as_str())
        .map(ToOwned::to_owned);
    let del_herdada: Option<Value> = sess_old.get("delegacao").filter(|v| v.is_object()).cloned();
    let modo_reb_reg = modo_rebaixado_no.or_else(|| {
        if rebaixou_modo_final {
            registro_rebaixamento(modo_canonico, modo_efetivo_final, agente_destino)
        } else {
            None
        }
    });

    {
        let sid_old = sessao_anterior.to_owned();
        let sid_new = nova_sessao.clone();
        let tid = th.thread_id.clone();
        let modo_can_s = modo_canonico.as_str().to_owned();
        let modo_ef_s = modo_efetivo_final.as_str().to_owned();
        let mod_final = modelo_efetivo_final.clone();
        let esf_final = esforco_efetivo_final.clone();
        let fila_toda = handoff_final.total_omitidos == 0;
        let _ = srv.banco.transacao(move |tx_b| {
            if let Some(mut s_old) = banco::ler::<Value>(tx_b, SESSOES, &sid_old)? {
                s_old["hibernada_em_thread"] = json!(tid);
                s_old["substituida_por"] = json!(sid_new);
                if fila_toda {
                    s_old["fila"] = Value::Null;
                }
                banco::gravar(tx_b, SESSOES, &sid_old, &s_old)?;
            }
            if let Some(mut s_new) = banco::ler::<Value>(tx_b, SESSOES, &sid_new)? {
                if let Some(obj) = s_new.as_object_mut() {
                    obj.remove("hibernada_em_thread");
                    obj.remove("substituida_por");
                }
                s_new["modo_canonico"] = json!(modo_can_s);
                s_new["modo"] = json!({ "classe": modo_ef_s });
                if let Some(ref mr) = modo_reb_reg {
                    s_new["modo_rebaixado"] = mr.clone();
                } else if let Some(obj) = s_new.as_object_mut() {
                    obj.remove("modo_rebaixado");
                }
                if let Some(ref m) = mod_final {
                    s_new["modelo"] = json!(m);
                }
                if let Some(ref ef) = esf_final {
                    s_new["esforco"] = json!(ef);
                }
                if let Some(ref tit) = titulo_herdado {
                    s_new["titulo"] = json!(tit);
                    s_new["titulo_fixo"] = json!(true);
                }
                if s_new.get("sessao_mae").and_then(Value::as_str).is_none()
                    && let Some(ref mae) = mae_herdada
                {
                    s_new["sessao_mae"] = json!(mae);
                }
                if s_new.get("delegacao").is_none_or(Value::is_null)
                    && let Some(ref del) = del_herdada
                {
                    s_new["delegacao"] = del.clone();
                }
                banco::gravar(tx_b, SESSOES, &sid_new, &s_new)?;
                if let Some(ref mae) = mae_herdada {
                    let _ = banco::remover_vinculo_tx(tx_b, mae, &sid_old);
                }
            }
            let _ = banco::migrar_filhas_tx(tx_b, &sid_old, &sid_new);
            Ok(())
        });
    }

    // 7. Mantém `conversas.sessao` e `conversas.sessoes_antes` atualizados (`R19`) e concilia dúvidas.
    if let Some(n) = srv.nucleo() {
        let troca_eq = nucleo_equipe::empresa::TrocaAplicada {
            agente: agente_destino.to_owned(),
            sessao: nova_sessao.clone(),
            antes_agente: Some(provedor_antes.clone()),
            antes_sessao: Some(sessao_anterior.to_owned()),
            para_modelo: modelo_efetivo_final.clone(),
            de_conta: String::new(),
            para_conta: String::new(),
            motivo: format!("troca_inline_{motivo}"),
        };
        let _ = n
            .equipe
            .registrar_troca_aplicada(&troca_eq, agora.saturating_mul(1000))
            .await;

        let todos_levados = handoff_final.total_itens > 0 && handoff_final.total_omitidos == 0;
        let _ = n
            .regras
            .duvidas_guardadas_na_troca_de_sessao(
                sessao_anterior,
                &nova_sessao,
                &handoff_final.itens_levados,
                todos_levados,
                "servidor",
                agora.saturating_mul(1000),
            )
            .await;
    }

    crate::equipe::notificar_atualizacao(srv, &ator.pessoa, &nova_sessao);

    // 8. Emite evento sintético `thread.troca_aplicada` (persistido + SSE ao vivo).
    let handoff_obj = json!({
        "tipo": handoff_final.tipo.as_str(),
        "tokens": handoff_final.tokens,
        "resumo_curto": handoff_final.resumo_curto,
        "camadas": handoff_final.camadas,
    });
    let ultimo_ev_nova = srv.banco.ultimo_evento_da_sessao(&nova_sessao).unwrap_or(0);
    let ultimo_ev_eventos = eventos.iter().map(|e| e.evento_id).max().unwrap_or(0);
    let ultimo_ev_conhecido = ultimo_ev_ant.max(ultimo_ev_nova).max(ultimo_ev_eventos);

    let dados_ev = json!({
        "thread_id": th.thread_id,
        "de": {
            "sessao": sessao_anterior,
            "agente": provedor_antes,
            "modelo": sess_old.get("modelo").cloned().unwrap_or(Value::Null),
            "esforco": sess_old.get("esforco").cloned().unwrap_or(Value::Null),
        },
        "para": {
            "sessao": nova_sessao,
            "agente": agente_destino,
            "modelo": modelo_efetivo_final,
            "esforco": esforco_efetivo_final,
        },
        "motivo": motivo,
        "retomou_sessao": retomou_sessao,
        "motivo_fallback": motivo_fallback,
        "modo_canonico": modo_canonico.as_str(),
        "modo_efetivo": modo_efetivo_final.as_str(),
        "rebaixou_modo": rebaixou_modo_final,
        "epoca_troca": nova_epoca,
        "ultimo_evento_id": ultimo_ev_conhecido,
        "handoff": handoff_obj.clone(),
    });
    let ev_troca_id = emitir_evento_thread(
        srv,
        &nova_sessao,
        &no_id,
        &area_id,
        &ator.pessoa,
        "thread.troca_aplicada",
        dados_ev,
    );
    let ultimo_ev_final = ev_troca_id.unwrap_or(0).max(ultimo_ev_conhecido);

    Ok(json!({
        "situacao": "trocada",
        "thread_id": th.thread_id,
        "sessao_anterior": sessao_anterior,
        "sessao_ativa": nova_sessao,
        "agente": agente_destino,
        "modelo": modelo_efetivo_final,
        "esforco": esforco_efetivo_final,
        "modo_canonico": modo_canonico.as_str(),
        "modo_efetivo": modo_efetivo_final.as_str(),
        "rebaixou_modo": rebaixou_modo_final,
        "retomou_sessao": retomou_sessao,
        "motivo_fallback": motivo_fallback,
        "handoff_tokens": handoff_final.tokens,
        "handoff": handoff_obj,
        "ultimo_evento_id": ultimo_ev_final,
        "epoca_troca": nova_epoca,
    }))
}

fn sessao_hibernada_elegivel(srv: &Srv, sid: &str, no_id: &str) -> Result<Value, &'static str> {
    let Some(s) = srv.banco.ler::<Value>(SESSOES, sid).ok().flatten() else {
        return Err("sessao_hibernada_indisponivel");
    };
    if s["no"].as_str() != Some(no_id) || s["estado"].as_str() == Some("fechada") {
        return Err("sessao_hibernada_indisponivel");
    }
    if s["estado"].as_str() == Some("parada_no_limite") {
        return Err("sessao_hibernada_parada_no_limite");
    }
    Ok(s)
}

/// Limpa `estado = "erro"` para `"livre"` antes de retomar uma sessão hibernada, permitindo que
/// `ferramentas::emitir` (`credencial.emitir`) aceite reemissão MCP durante a reabertura.
fn preparar_retomada_erro_hibernada(
    srv: &Srv,
    no_id: &str,
    pessoa: &str,
    sid: &str,
) -> Option<Option<Value>> {
    let s_tx = sid.to_owned();
    let no_tx = no_id.to_owned();
    let dono_tx = pessoa.to_owned();
    srv.banco
        .transacao(move |tx| {
            let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? else {
                return Ok(None);
            };
            if cur["no"].as_str() != Some(no_tx.as_str())
                || cur["dono_sessao"].as_str() != Some(dono_tx.as_str())
                || cur["estado"].as_str() != Some("erro")
            {
                return Ok(None);
            }
            let ultimo_evento_antes = cur.get("ultimo_evento_id").cloned();
            cur["estado"] = json!("livre");
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
            Ok(Some(ultimo_evento_antes))
        })
        .ok()
        .flatten()
}

fn reverter_retomada_erro_hibernada(
    srv: &Srv,
    no_id: &str,
    sid: &str,
    ultimo_evento_antes: Option<Value>,
) {
    let s_tx = sid.to_owned();
    let no_tx = no_id.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &s_tx)? else {
            return Ok(());
        };
        if cur["no"].as_str() == Some(no_tx.as_str())
            && cur["estado"].as_str() == Some("livre")
            && cur.get("ultimo_evento_id") == ultimo_evento_antes.as_ref()
        {
            cur["estado"] = json!("erro");
            banco::gravar(tx, SESSOES, &s_tx, &cur)?;
        }
        Ok(())
    });
}

async fn marcar_sessao_thread_fechada(pool: &SqlitePool, thread_id: &str, sessao_id: &str) {
    let agora = util::agora_unix().max(1);
    let _ = sqlx::query(
        "UPDATE thread_sessoes SET estado = 'fechada', ultima_vez_em = ?1 \
          WHERE thread_id = ?2 AND sessao_id = ?3",
    )
    .bind(agora)
    .bind(thread_id)
    .bind(sessao_id)
    .execute(pool)
    .await;
}
