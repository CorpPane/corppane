#![forbid(unsafe_code)]
//! Cotas por `(provedor, conta_id, grupo_cota)`, restrições individuais por modelo
//! (`agentes_modelos_restricoes`), failover por fila de contingência e lista de reserva,
//! esperas duráveis com retomada sob cerca `A6` (`agenda_esperas_limite`) e rotas
//! `/api/v1/agentes/limites` + `/api/v1/agenda/esperas/limite*` (`CADERNO-6` v1.5
//! `C6-19..C6-24` + `CADERNO-12` v1.4 `EP12-05`).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::agentes_catalogo::{CatalogoAgentes, provedor_valido};
use crate::agentes_contas::{
    GuardaAberturaChaveEmVoo, assegurar_perfil_chave_api_no_no, assegurar_perfil_sem_conta_no_no,
    auditar_agentes, destinatarios_conta_pub, emitir_aviso_dedup, encaminhar_no, erro_com_detalhes,
    estado_provedor_no_no, exigir_pessoa_completa, garantir_linha_cota_grupo,
    nome_perfil_para_conta, nome_perfil_sem_conta, novo_id_c10, registrar_conta_da_conversa,
    resolver_conta_automatica, traduzir_erro_sql,
};
use crate::api::{ErroApi, consulta, param};
use crate::banco::{self, SESSOES};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

fn resposta_sem_cache(status: StatusCode, v: Value) -> Response {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    r
}

/// TTL de reavaliação de `credito_aparte` em `agentes_modelos_restricoes` (`7 dias`, `EP12-05`).
pub const TTL_CREDITO_APARTE_S: i64 = 604_800;
/// Margem mínima entre `volta_em` e `retomar_em` (`+2 min`, `C6-21.1`).
pub const MARGEM_RETOMADA_S: i64 = 120;
/// Janela máxima para recuperação após reinício (`24 h`, `C6-21.3`).
pub const JANELA_RECUPERACAO_REINICIO_S: i64 = 86_400;
/// Teto rígido de tentativas de retomada automática (`C6-21.2`).
pub const MAX_TENTATIVAS_ESPERA_LIMITE: i64 = 5;
/// Padrão de volta quando o fornecedor não informa `volta_em` (`1 h`, `PLT-AGT-17`).
pub const VOLTA_PADRAO_S: i64 = 3_600;
/// Teto razoável para timestamps Unix em segundos (`2100-01-01T00:00:00Z`), rejeitando
/// milissegundos Unix e valores próximos de `i64::MAX` que violariam `retomar_em >= volta_em + 120` (`H6`).
pub const MAX_TIMESTAMP_UNIX_S: i64 = 4_102_444_800;
/// Estratégia padrão da fila de contas (/): focar na conta que renova antes
/// (`semanal -> 5h -> maior uso -> ordem da fila`) para gastar 100% da cota antes de vencer.
pub const ESTRATEGIA_FILA_PADRAO: &str = "renova_primeiro";
const DURACAO_JANELA_5H_S: f64 = 5.0 * 3_600.0;
const DURACAO_JANELA_SEMANAL_S: f64 = 7.0 * 86_400.0;

/// Estratégia de ordenação das contas livres na fila de contingência e na abertura automática.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstrategiaFila {
    /// Menor uso máximo (entre 5 h e semanal) primeiro — comportamento original.
    MenorUso,
    /// Foca na conta que vai renovar mais rápido para usar 100% da cota antes de vencer:
    /// 1) menor `volta_semanal_em` futura (sem ciclo semanal iniciado fica atrás);
    /// 2) menor `volta_5h_em` futura (empate na semanal ou provedor só de 5 h);
    /// 3) maior uso efetivo (termina de drenar a conta já em uso em vez de espalhar);
    /// 4) ordem da fila (`posicao ASC`), depois `conta_id ASC`.
    RenovaPrimeiro,
    /// Segue estritamente a ordem manual definida na fila (`posicao ASC`).
    OrdemFila,
    /// Conta mais atrás do ritmo da janela primeiro (`uso - ritmo`), desempatando por menor uso e fila.
    Equilibrado,
}

impl EstrategiaFila {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "menor_uso" => Some(Self::MenorUso),
            "renova_primeiro" => Some(Self::RenovaPrimeiro),
            "ordem_fila" => Some(Self::OrdemFila),
            "equilibrado" => Some(Self::Equilibrado),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MenorUso => "menor_uso",
            Self::RenovaPrimeiro => "renova_primeiro",
            Self::OrdemFila => "ordem_fila",
            Self::Equilibrado => "equilibrado",
        }
    }

    pub fn padrao() -> Self {
        Self::parse(ESTRATEGIA_FILA_PADRAO).unwrap_or(Self::MenorUso)
    }
}

/// Métricas de cota usadas para ordenar contas elegíveis conforme [`EstrategiaFila`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MetricasCotaOrdenacao {
    pub uso_5h_pct: f64,
    pub volta_5h_em: Option<i64>,
    pub uso_semanal_pct: f64,
    pub volta_semanal_em: Option<i64>,
    pub posicao: i64,
}

fn metricas_efetivas(
    m: &MetricasCotaOrdenacao,
    agora: i64,
) -> (f64, Option<i64>, f64, Option<i64>) {
    // Janela cuja `volta` já passou (`<= agora`) já virou: uso efetivo volta a 0 e não entra como
    // próxima renovação futura (mesma regra H6(1) de reconciliação).
    let v5 = m.volta_5h_em.filter(|&v| v > agora);
    let u5 = if m.volta_5h_em.is_some_and(|v| v <= agora) {
        0.0
    } else {
        m.uso_5h_pct.clamp(0.0, 100.0)
    };
    let vs = m.volta_semanal_em.filter(|&v| v > agora);
    let us = if m.volta_semanal_em.is_some_and(|v| v <= agora) {
        0.0
    } else {
        m.uso_semanal_pct.clamp(0.0, 100.0)
    };
    (u5, v5, us, vs)
}

fn desvio_equilibrado(u5: f64, v5: Option<i64>, us: f64, vs: Option<i64>, agora: i64) -> f64 {
    let ritmo = |volta: Option<i64>, duracao_s: f64| -> f64 {
        match volta {
            Some(v) if v > agora => (1.0 - (v - agora) as f64 / duracao_s).clamp(0.0, 1.0) * 100.0,
            _ => 0.0,
        }
    };
    (u5 - ritmo(v5, DURACAO_JANELA_5H_S)).max(us - ritmo(vs, DURACAO_JANELA_SEMANAL_S))
}

/// Ordena duas contas elegíveis pela estratégia escolhida (pura, determinística).
pub fn comparar_por_estrategia(
    estrategia: EstrategiaFila,
    a: &MetricasCotaOrdenacao,
    a_id: &str,
    b: &MetricasCotaOrdenacao,
    b_id: &str,
    agora: i64,
) -> std::cmp::Ordering {
    let (u5a, v5a, usa, vsa) = metricas_efetivas(a, agora);
    let (u5b, v5b, usb, vsb) = metricas_efetivas(b, agora);
    let uso_a = u5a.max(usa);
    let uso_b = u5b.max(usb);

    match estrategia {
        EstrategiaFila::MenorUso => uso_a
            .total_cmp(&uso_b)
            .then_with(|| a.posicao.cmp(&b.posicao))
            .then_with(|| a_id.cmp(b_id)),
        EstrategiaFila::RenovaPrimeiro => {
            //  : sai da conta em >= 95% (5h ou semanal); se nenhuma estiver
            // abaixo de 95%, todas voltam a competir pela ordem normal (fallback automático).
            let a_acima_95 = u5a >= 95.0 || usa >= 95.0;
            let b_acima_95 = u5b >= 95.0 || usb >= 95.0;
            let vsa_k = vsa.unwrap_or(i64::MAX);
            let vsb_k = vsb.unwrap_or(i64::MAX);
            let v5a_k = v5a.unwrap_or(i64::MAX);
            let v5b_k = v5b.unwrap_or(i64::MAX);
            a_acima_95
                .cmp(&b_acima_95)
                .then_with(|| vsa_k.cmp(&vsb_k))
                .then_with(|| v5a_k.cmp(&v5b_k))
                .then_with(|| uso_b.total_cmp(&uso_a))
                .then_with(|| a.posicao.cmp(&b.posicao))
                .then_with(|| a_id.cmp(b_id))
        }
        EstrategiaFila::OrdemFila => a.posicao.cmp(&b.posicao).then_with(|| a_id.cmp(b_id)),
        EstrategiaFila::Equilibrado => {
            let da = desvio_equilibrado(u5a, v5a, usa, vsa, agora);
            let db = desvio_equilibrado(u5b, v5b, usb, vsb, agora);
            da.total_cmp(&db)
                .then_with(|| uso_a.total_cmp(&uso_b))
                .then_with(|| a.posicao.cmp(&b.posicao))
                .then_with(|| a_id.cmp(b_id))
        }
    }
}

/// Converte `volta_em` vindo de evento do motor (RFC 3339 ou Unix segundos) em Unix segundos.
/// Rejeita valores `<= 0`, timestamps em milissegundos e valores acima de `MAX_TIMESTAMP_UNIX_S` (`H6`).
pub fn parsear_volta_em(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return (n > 0 && n <= MAX_TIMESTAMP_UNIX_S).then_some(n);
    }
    let s = v.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        let ts = dt.unix_timestamp();
        return (ts > 0 && ts <= MAX_TIMESTAMP_UNIX_S).then_some(ts);
    }
    s.parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && *n <= MAX_TIMESTAMP_UNIX_S)
}

/// Normaliza `grupo_cota` para letras minúsculas (1..=48 caracteres), garantindo
/// aderência ao `CHECK (length(grupo_cota) BETWEEN 1 AND 48 AND grupo_cota = lower(grupo_cota))`.
pub fn normalizar_grupo_cota(
    provedor: &str,
    grupo_raw: Option<&str>,
    modelo_raw: Option<&str>,
) -> String {
    let escolhido = if let Some(g) = grupo_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let resolvido = CatalogoAgentes::global().resolver_grupo_cota(provedor, Some(g));
        if resolvido == "desconhecido" && !g.eq_ignore_ascii_case("desconhecido") {
            g.to_ascii_lowercase()
        } else {
            resolvido
        }
    } else {
        CatalogoAgentes::global().resolver_grupo_cota(provedor, modelo_raw)
    };
    let limpo: String = escolhido
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if limpo.is_empty() {
        "padrao".to_owned()
    } else {
        limpo
    }
}

/// Escala de backoff crescente em segundos (`C6-21.2`, `TC6-12`).
pub fn backoff_retomada_s(tentativa: i64) -> i64 {
    match tentativa {
        i64::MIN..=1 => 120,
        2 => 300,
        3 => 900,
        4 => 1_800,
        _ => 3_600,
    }
}

// =========================================================================
// Ingestão do evento `limite` vindo do nó (`C6-19`, `EP12-05`)
// =========================================================================

/// Processa evento `limite` autenticado do contrato do nó (`EP10-06`, `EP12-03`, `EP12-05`).
/// Resolve a conta exclusivamente por `(no_id, perfil)` — jamais por `conta_id` enviado pelo nó.
pub async fn processar_evento_limite(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let dados = &ev["dados"];
    let sessao_ev = ev["sessao"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .map(str::to_owned);
    let pool = srv.banco.pool_nucleo();

    let conta_resolvida = resolver_conta_do_evento_limite(
        pool,
        no_id,
        dados["perfil"].as_str(),
        sessao_ev.as_deref(),
    )
    .await;

    let Some(conta) = conta_resolvida else {
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "perfil_desconhecido",
            "",
            "",
            no_id,
            "",
            "negado",
            "perfil.nao_registrado",
            "evento limite de perfil nao registrado",
        )
        .await;
        return;
    };

    if conta.ciclo == "removendo" {
        return;
    }

    let tipo = dados["tipo"].as_str().unwrap_or("").trim();
    if tipo.is_empty() {
        return;
    }
    let fonte_default = if tipo == "uso" {
        "leitura_uso"
    } else {
        "erro_turno"
    };
    let fonte = dados["fonte"]
        .as_str()
        .map(str::trim)
        .filter(|s| matches!(*s, "erro_turno" | "leitura_uso"))
        .unwrap_or(fonte_default);
    let janela = dados["janela"].as_str().map(str::trim).unwrap_or("");
    let modelo = dados["modelo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned);
    let uso_pct = dados["uso_pct"].as_f64().map(|x| x.clamp(0.0, 100.0));
    let volta_em_opt = parsear_volta_em(&dados["volta_em"]);
    let medido_em_opt = parsear_volta_em(&dados["medido_em"]);
    let grupo_cota = normalizar_grupo_cota(
        &conta.provedor,
        dados["grupo_cota"].as_str(),
        modelo.as_deref(),
    );
    let agora = util::agora_unix();

    // Limpa restrições individuais expiradas da conta antes de projetar.
    let _ = limpar_restricoes_expiradas(pool, Some(&conta.conta_id), agora).await;

    // Garante a linha canônica de `(provedor, conta_id, grupo_cota)` em `agentes_cotas_estado`.
    let Ok(cota_row_id) = garantir_linha_cota_grupo(
        pool,
        &conta.escopo_conta,
        conta.dono_pessoa.as_deref(),
        &conta.provedor,
        &conta.conta_id,
        &grupo_cota,
        &conta.apelido,
        &conta.estado_conta,
        agora,
    )
    .await
    else {
        return;
    };

    match tipo {
        "credito_aparte" => {
            let (estado_grupo_real, volta_real) = if let Some(ref mod_id) = modelo {
                let _ = upsert_modelo_restricao(
                    pool,
                    &conta.escopo_conta,
                    conta.dono_pessoa.as_deref(),
                    &conta.provedor,
                    &conta.conta_id,
                    &grupo_cota,
                    mod_id,
                    "credito_aparte",
                    None,
                    agora,
                )
                .await;
                // M10 (revisão R1): emite o estado real da linha de cota do grupo (nunca hardcoded `"livre"`).
                match ler_cota_linha(pool, cota_row_id).await {
                    Some(c) => (c.estado_grupo, c.volta_efetiva_em),
                    None => ("livre".to_owned(), None),
                }
            } else {
                let _ = sqlx::query(
                    "UPDATE agentes_cotas_estado \
                        SET estado_grupo = 'credito_aparte', \
                            ultimo_erro_codigo = 'credito_aparte', \
                            fonte_ultima_marca = 'erro_turno', \
                            marca_erro_em = ?1, \
                            medido_em = ?1, \
                            atualizado_em = ?1 \
                      WHERE id = ?2",
                )
                .bind(agora)
                .bind(cota_row_id)
                .execute(pool)
                .await;
                ("credito_aparte".to_owned(), None)
            };
            emitir_evento_limite_atualizado(
                srv,
                &conta,
                &grupo_cota,
                &estado_grupo_real,
                volta_real,
                modelo.as_deref(),
                Some("credito_aparte"),
            )
            .await;

            if let Some(sid) = sessao_ev {
                let srv_f = srv.clone();
                let no_f = no_id.to_owned();
                let conta_f = conta.clone();
                let grupo_f = grupo_cota.clone();
                let mod_f = modelo.clone();
                tokio::spawn(async move {
                    aplicar_failover_ou_espera(
                        &srv_f,
                        &no_f,
                        &sid,
                        &conta_f,
                        &grupo_f,
                        "credito_aparte",
                        mod_f.as_deref(),
                        None,
                    )
                    .await;
                });
            }
        }
        "limitado_modelo" => {
            let mod_id = modelo.unwrap_or_else(|| "desconhecido".to_owned());
            let ve = volta_em_opt
                .filter(|v| *v > agora)
                .unwrap_or(agora + VOLTA_PADRAO_S);
            let _ = upsert_modelo_restricao(
                pool,
                &conta.escopo_conta,
                conta.dono_pessoa.as_deref(),
                &conta.provedor,
                &conta.conta_id,
                &grupo_cota,
                &mod_id,
                "limitado_modelo",
                Some(ve),
                agora,
            )
            .await;
            // M10 (revisão R1): preserva o estado real da linha de cota do grupo no evento SSE.
            let estado_grupo_real = ler_cota_linha(pool, cota_row_id)
                .await
                .map(|c| c.estado_grupo)
                .unwrap_or_else(|| "livre".to_owned());
            emitir_evento_limite_atualizado(
                srv,
                &conta,
                &grupo_cota,
                &estado_grupo_real,
                Some(ve),
                Some(&mod_id),
                Some("limitado_modelo"),
            )
            .await;

            if let Some(sid) = sessao_ev {
                let srv_f = srv.clone();
                let no_f = no_id.to_owned();
                let conta_f = conta.clone();
                let grupo_f = grupo_cota.clone();
                tokio::spawn(async move {
                    aplicar_failover_ou_espera(
                        &srv_f,
                        &no_f,
                        &sid,
                        &conta_f,
                        &grupo_f,
                        "limitado_modelo",
                        Some(&mod_id),
                        Some(ve),
                    )
                    .await;
                });
            }
        }
        "limitado_5h" | "limitado_semanal" | "limitado" => {
            // H6(2): `volta_em <= agora` (ex.: relógio/parser devolvendo `agora - 1`) jamais pode
            // liberar conta recém-esgotada — aplica fallback de `VOLTA_PADRAO_S`.
            let ve_ev = volta_em_opt
                .filter(|v| *v > agora)
                .unwrap_or(agora + VOLTA_PADRAO_S);
            let pct_ev = uso_pct.unwrap_or(100.0);
            let ts_erro = medido_em_opt.unwrap_or(agora);

            // A11 (revisão R1): encapsula leitura + cálculo + escrita em `BEGIN IMMEDIATE`
            // para evitar lost update entre eventos `5h` e `semanal` concorrentes.
            let Ok(mut tx) = pool.begin_with("BEGIN IMMEDIATE").await else {
                return;
            };
            let Some(atual) = ler_cota_linha_tx(&mut tx, cota_row_id).await else {
                let _ = tx.rollback().await;
                return;
            };

            let (novo_estado, u5, v5, us, vs, ve_ef, cod_erro) = match tipo {
                "limitado_5h" => {
                    let v5_n = Some(ve_ev);
                    if atual.estado_grupo == "limitado_semanal"
                        && atual.volta_semanal_em.is_some_and(|vs_a| vs_a > ve_ev)
                    {
                        let vef = atual.volta_semanal_em.map_or(ve_ev, |x| x.max(ve_ev));
                        (
                            "limitado_semanal",
                            pct_ev,
                            v5_n,
                            atual.uso_semanal_pct,
                            atual.volta_semanal_em,
                            vef,
                            "limitado_semanal",
                        )
                    } else {
                        (
                            "limitado_5h",
                            pct_ev,
                            v5_n,
                            atual.uso_semanal_pct,
                            atual.volta_semanal_em,
                            ve_ev,
                            "limitado_5h",
                        )
                    }
                }
                "limitado_semanal" => {
                    let vef = atual.volta_5h_em.map_or(ve_ev, |v5_a| v5_a.max(ve_ev));
                    (
                        "limitado_semanal",
                        atual.uso_5h_pct,
                        atual.volta_5h_em,
                        pct_ev,
                        Some(ve_ev),
                        vef,
                        "limitado_semanal",
                    )
                }
                // `tipo = "limitado"` sem janela conhecida (`C6-19.2` / `EP12-05` / `A3-R2`):
                // preserva `limitado_semanal` e nunca encurta `volta_efetiva_em` vigente.
                _ => {
                    let v5_n = Some(atual.volta_5h_em.map_or(ve_ev, |v5_a| v5_a.max(ve_ev)));
                    if atual.estado_grupo == "limitado_semanal"
                        && atual.volta_semanal_em.is_some_and(|vs_a| vs_a > ve_ev)
                    {
                        let vef = atual
                            .volta_semanal_em
                            .map_or(ve_ev, |x| x.max(ve_ev))
                            .max(atual.volta_efetiva_em.unwrap_or(0));
                        (
                            "limitado_semanal",
                            pct_ev,
                            v5_n,
                            atual.uso_semanal_pct,
                            atual.volta_semanal_em,
                            vef,
                            "limitado_semanal",
                        )
                    } else {
                        let vef = atual
                            .volta_efetiva_em
                            .filter(|&x| x > agora)
                            .map_or(ve_ev, |x| x.max(ve_ev));
                        (
                            "limitado_5h",
                            pct_ev,
                            v5_n,
                            atual.uso_semanal_pct,
                            atual.volta_semanal_em,
                            vef,
                            "limitado_janela_desconhecida",
                        )
                    }
                }
            };

            let upd_ok = sqlx::query(
                "UPDATE agentes_cotas_estado \
                    SET estado_grupo = ?1, \
                        uso_5h_pct = ?2, \
                        volta_5h_em = ?3, \
                        uso_semanal_pct = ?4, \
                        volta_semanal_em = ?5, \
                        volta_efetiva_em = ?6, \
                        ultimo_erro_codigo = ?7, \
                        fonte_ultima_marca = 'erro_turno', \
                        marca_erro_em = ?8, \
                        medido_em = ?8, \
                        atualizado_em = ?9 \
                  WHERE id = ?10",
            )
            .bind(novo_estado)
            .bind(u5)
            .bind(v5)
            .bind(us)
            .bind(vs)
            .bind(ve_ef)
            .bind(cod_erro)
            .bind(ts_erro)
            .bind(agora)
            .bind(cota_row_id)
            .execute(&mut *tx)
            .await
            .is_ok();
            if upd_ok {
                if tx.commit().await.is_err() {
                    return;
                }
            } else {
                let _ = tx.rollback().await;
                return;
            }

            emitir_evento_limite_atualizado(
                srv,
                &conta,
                &grupo_cota,
                novo_estado,
                Some(ve_ef),
                modelo.as_deref(),
                None,
            )
            .await;

            if let Some(sid) = sessao_ev {
                let srv_f = srv.clone();
                let no_f = no_id.to_owned();
                let conta_f = conta.clone();
                let grupo_f = grupo_cota.clone();
                let tipo_f = tipo.to_owned();
                let mod_f = modelo.clone();
                tokio::spawn(async move {
                    aplicar_failover_ou_espera(
                        &srv_f,
                        &no_f,
                        &sid,
                        &conta_f,
                        &grupo_f,
                        &tipo_f,
                        mod_f.as_deref(),
                        Some(ve_ef),
                    )
                    .await;
                });
            }
        }
        "uso" => {
            reconciliar_leitura_uso(
                srv,
                &conta,
                cota_row_id,
                &grupo_cota,
                janela,
                uso_pct.unwrap_or(0.0),
                volta_em_opt,
                medido_em_opt,
                fonte,
                agora,
            )
            .await;
        }
        _ => {}
    }
}

#[derive(Debug, Clone)]
struct ContaLimiteInfo {
    conta_id: String,
    provedor: String,
    escopo_conta: String,
    dono_pessoa: Option<String>,
    apelido: String,
    estado_conta: String,
    ciclo: String,
}

async fn resolver_conta_do_evento_limite(
    pool: &SqlitePool,
    no_id: &str,
    perfil_opt: Option<&str>,
    sessao_opt: Option<&str>,
) -> Option<ContaLimiteInfo> {
    if let Some(perfil) = perfil_opt.filter(|s| util::id_valido(s)) {
        let row = sqlx::query(
            "SELECT c.conta_id, c.provedor, c.escopo_conta, c.dono_pessoa, c.apelido, \
                    c.estado_conta, c.ciclo \
               FROM agentes_contas_perfis f \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
              WHERE f.no_id = ?1 AND f.perfil_nome = ?2",
        )
        .bind(no_id)
        .bind(perfil)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some(r) = row {
            return Some(ContaLimiteInfo {
                conta_id: r.try_get("conta_id").ok()?,
                provedor: r.try_get("provedor").ok()?,
                escopo_conta: r.try_get("escopo_conta").ok()?,
                dono_pessoa: r.try_get("dono_pessoa").ok().flatten(),
                apelido: r.try_get("apelido").ok()?,
                estado_conta: r.try_get("estado_conta").ok()?,
                ciclo: r.try_get("ciclo").ok()?,
            });
        }
        return None;
    }

    let sid = sessao_opt?;
    let row = sqlx::query(
        "SELECT c.conta_id, c.provedor, c.escopo_conta, c.dono_pessoa, c.apelido, \
                c.estado_conta, c.ciclo \
           FROM agentes_contas_conversas ac \
           JOIN agentes_contas c ON c.conta_id = ac.conta_id \
          WHERE ac.sessao_id = ?1 AND ac.no_id = ?2",
    )
    .bind(sid)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    Some(ContaLimiteInfo {
        conta_id: row.try_get("conta_id").ok()?,
        provedor: row.try_get("provedor").ok()?,
        escopo_conta: row.try_get("escopo_conta").ok()?,
        dono_pessoa: row.try_get("dono_pessoa").ok().flatten(),
        apelido: row.try_get("apelido").ok()?,
        estado_conta: row.try_get("estado_conta").ok()?,
        ciclo: row.try_get("ciclo").ok()?,
    })
}

struct CotaLinha {
    estado_grupo: String,
    uso_5h_pct: f64,
    volta_5h_em: Option<i64>,
    uso_semanal_pct: f64,
    volta_semanal_em: Option<i64>,
    volta_efetiva_em: Option<i64>,
    ultimo_erro_codigo: String,
    fonte_ultima_marca: String,
    marca_erro_em: Option<i64>,
    medido_5h_em: Option<i64>,
    medido_semanal_em: Option<i64>,
}

fn cota_linha_de_row(r: sqlx::sqlite::SqliteRow) -> Option<CotaLinha> {
    Some(CotaLinha {
        estado_grupo: r.try_get("estado_grupo").ok()?,
        uso_5h_pct: r.try_get("uso_5h_pct").ok()?,
        volta_5h_em: r.try_get("volta_5h_em").ok().flatten(),
        uso_semanal_pct: r.try_get("uso_semanal_pct").ok()?,
        volta_semanal_em: r.try_get("volta_semanal_em").ok().flatten(),
        volta_efetiva_em: r.try_get("volta_efetiva_em").ok().flatten(),
        ultimo_erro_codigo: r.try_get("ultimo_erro_codigo").ok()?,
        fonte_ultima_marca: r.try_get("fonte_ultima_marca").ok()?,
        marca_erro_em: r.try_get("marca_erro_em").ok().flatten(),
        medido_5h_em: r.try_get("medido_5h_em").ok().flatten(),
        medido_semanal_em: r.try_get("medido_semanal_em").ok().flatten(),
    })
}

async fn ler_cota_linha_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    id: i64,
) -> Option<CotaLinha> {
    let r = sqlx::query(
        "SELECT estado_grupo, uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em, \
                volta_efetiva_em, ultimo_erro_codigo, fonte_ultima_marca, marca_erro_em, \
                medido_5h_em, medido_semanal_em \
           FROM agentes_cotas_estado WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .ok()
    .flatten()?;
    cota_linha_de_row(r)
}

async fn ler_cota_linha(pool: &SqlitePool, id: i64) -> Option<CotaLinha> {
    let r = sqlx::query(
        "SELECT estado_grupo, uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em, \
                volta_efetiva_em, ultimo_erro_codigo, fonte_ultima_marca, marca_erro_em, \
                medido_5h_em, medido_semanal_em \
           FROM agentes_cotas_estado WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    cota_linha_de_row(r)
}

#[allow(clippy::too_many_arguments)]
async fn reconciliar_leitura_uso(
    srv: &Arc<Srv>,
    conta: &ContaLimiteInfo,
    cota_row_id: i64,
    grupo_cota: &str,
    janela: &str,
    pct: f64,
    volta_em_opt: Option<i64>,
    medido_em_opt: Option<i64>,
    _fonte: &str,
    agora: i64,
) {
    let pool = srv.banco.pool_nucleo();
    // A11 (revisão R1): leitura e atualização dentro de `BEGIN IMMEDIATE`, sem nunca fabricar
    // `marca_erro_em + 1` (se `ts_med <= marca_erro_em`, a medição não derruba `erro_turno`).
    let Ok(mut tx) = pool.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let Some(atual) = ler_cota_linha_tx(&mut tx, cota_row_id).await else {
        let _ = tx.rollback().await;
        return;
    };
    let eh_semanal = matches!(
        janela.to_ascii_lowercase().as_str(),
        "semanal" | "weekly" | "7d" | "semana"
    );

    let erro_em = atual.marca_erro_em.unwrap_or(0);
    // H6(3): quando há `erro_turno` vigente (`volta_efetiva_em > agora` ou ausente), uma leitura
    // `/usage` sem `medido_em` explícito não tem prova de ser posterior ao erro e jamais pode
    // derrubar `erro_turno` ou zerar a marcação da janela.
    let erro_turno_vigente = erro_em > 0
        && atual.fonte_ultima_marca == "erro_turno"
        && matches!(
            atual.estado_grupo.as_str(),
            "limitado_5h" | "limitado_semanal"
        )
        && atual.volta_efetiva_em.is_none_or(|v| v > agora);

    let ts_med = medido_em_opt.unwrap_or(agora);
    let ts_janela_opt = match medido_em_opt {
        Some(t) => Some(t),
        None if erro_turno_vigente => None,
        None => Some(agora),
    };

    // H6(1): jamais reaproveitar `volta_5h_em` / `volta_semanal_em` / `volta_efetiva_em` expirados (`<= agora`).
    let volta_futura = |cand: Option<i64>, fallback: Option<i64>| -> i64 {
        cand.filter(|v| *v > agora)
            .or_else(|| fallback.filter(|v| *v > agora))
            .unwrap_or(agora + VOLTA_PADRAO_S)
    };
    // Trava que já venceu (`volta_efetiva_em <= agora`) não volta a valer por leitura que não prova
    // limite. Antes, a 1ª leitura `< 100%` depois do vencimento empurrava a trava para a virada da
    // janela lida (ou `agora + VOLTA_PADRAO_S`). Com a trava de novo em vigor, a leitura da outra
    // janela deixava de valer (`H6(3)`) e a conta nunca mais saía do limite: em 20/12/2026 as duas
    // contas Claude estavam presas desde a véspera, uma com 2% de uso. Trava em vigor fica como
    // está; linha sem trava gravada segue com o fallback futuro, porque a escolha de conta trata
    // `NULL` como presa.
    let manter_trava = |volta_janela: Option<i64>| -> Option<i64> {
        match atual.volta_efetiva_em {
            Some(vencida) if vencida <= agora => Some(vencida),
            outra => Some(volta_futura(outra, volta_janela)),
        }
    };
    let volta_ev_futura = volta_em_opt.filter(|v| *v > agora);
    let pct_confiavel_para_limpar = ts_janela_opt.is_some_and(|t| t > erro_em);

    let (u5, v5, m5, us, vs, ms) = if eh_semanal {
        let us_n = if pct < 100.0 && erro_turno_vigente && !pct_confiavel_para_limpar {
            atual.uso_semanal_pct
        } else {
            pct
        };
        let vs_n = if us_n >= 100.0 {
            Some(volta_futura(volta_ev_futura, atual.volta_semanal_em))
        } else {
            volta_ev_futura.or_else(|| atual.volta_semanal_em.filter(|v| *v > agora))
        };
        let ms_n = ts_janela_opt.or(atual.medido_semanal_em);
        (
            atual.uso_5h_pct,
            atual.volta_5h_em.filter(|v| *v > agora),
            atual.medido_5h_em,
            us_n,
            vs_n,
            ms_n,
        )
    } else {
        let u5_n = if pct < 100.0 && erro_turno_vigente && !pct_confiavel_para_limpar {
            atual.uso_5h_pct
        } else {
            pct
        };
        let v5_n = if u5_n >= 100.0 {
            Some(volta_futura(volta_ev_futura, atual.volta_5h_em))
        } else {
            volta_ev_futura.or_else(|| atual.volta_5h_em.filter(|v| *v > agora))
        };
        let m5_n = ts_janela_opt.or(atual.medido_5h_em);
        (
            u5_n,
            v5_n,
            m5_n,
            atual.uso_semanal_pct,
            atual.volta_semanal_em.filter(|v| *v > agora),
            atual.medido_semanal_em,
        )
    };

    let m5_pos = m5.is_some_and(|t| t > erro_em);
    let ms_pos = ms.is_some_and(|t| t > erro_em);
    // Leituras periódicas em `95%..100%` (ex.: Antigravity reportando `99.1%` enquanto já bloqueia
    // com `Individual quota reached` até a mesma virada) NÃO comprovam reset de um `erro_turno`
    // vigente (`volta_efetiva_em > agora`); só folga real `< 95%` derruba a trava antes da virada.
    const LIMIAR_LIMPEZA_ERRO_TURNO_PCT: f64 = 95.0;
    let trava_erro_ativa = erro_turno_vigente;

    let estado_livre_ou_aviso = |u5_v: f64, us_v: f64| -> &'static str {
        if u5_v >= 80.0 || us_v >= 80.0 {
            "aviso_80"
        } else {
            "livre"
        }
    };

    let (novo_estado, nova_volta_ef, novo_erro_cod, nova_fonte): (&str, Option<i64>, &str, &str) =
        if atual.ultimo_erro_codigo == "limitado_janela_desconhecida"
            && atual.estado_grupo == "limitado_5h"
        {
            // `limitado` (janela desconhecida) só libera quando AMBAS as janelas confirmam folga
            // após `marca_erro_em` (`C6-19.2`, `EP12-05`, `TC12-17`).
            let limiar = if trava_erro_ativa {
                LIMIAR_LIMPEZA_ERRO_TURNO_PCT
            } else {
                100.0
            };
            if us >= 100.0 {
                (
                    "limitado_semanal",
                    Some(volta_futura(vs, atual.volta_efetiva_em)),
                    "limitado_semanal",
                    "leitura_uso",
                )
            } else if m5_pos && ms_pos && u5 < limiar && us < limiar {
                (estado_livre_ou_aviso(u5, us), None, "", "leitura_uso")
            } else {
                // Só a leitura que chega em 100% (aqui, a de `5h`) arma a trava até a virada da
                // janela; abaixo disso a trava fica como está, para a outra janela poder confirmar.
                let volta = if pct >= 100.0 {
                    Some(volta_futura(atual.volta_efetiva_em, v5))
                } else {
                    manter_trava(v5)
                };
                (
                    "limitado_5h",
                    volta,
                    "limitado_janela_desconhecida",
                    &atual.fonte_ultima_marca,
                )
            }
        } else if atual.estado_grupo == "limitado_semanal" {
            if !eh_semanal {
                // Leitura `5h < 100%` NUNCA limpa `limitado_semanal` (`EP12-05`, `TC12-17`, `TC6-25`)!
                // Também não rearma a trava vencida: só a de `5h` em 100% trava de novo.
                let volta = if pct >= 100.0 {
                    Some(volta_futura(atual.volta_efetiva_em, vs))
                } else {
                    manter_trava(vs)
                };
                (
                    "limitado_semanal",
                    volta,
                    &atual.ultimo_erro_codigo,
                    &atual.fonte_ultima_marca,
                )
            } else if us >= 100.0 {
                (
                    "limitado_semanal",
                    Some(volta_futura(vs, atual.volta_efetiva_em)),
                    &atual.ultimo_erro_codigo,
                    "leitura_uso",
                )
            } else if ms_pos && (!trava_erro_ativa || us < LIMIAR_LIMPEZA_ERRO_TURNO_PCT) {
                if u5 >= 100.0 {
                    (
                        "limitado_5h",
                        Some(volta_futura(v5, None)),
                        "limitado_5h",
                        "leitura_uso",
                    )
                } else {
                    (estado_livre_ou_aviso(u5, us), None, "", "leitura_uso")
                }
            } else {
                (
                    "limitado_semanal",
                    manter_trava(vs),
                    &atual.ultimo_erro_codigo,
                    &atual.fonte_ultima_marca,
                )
            }
        } else if atual.estado_grupo == "limitado_5h" {
            if eh_semanal {
                if us >= 100.0 {
                    (
                        "limitado_semanal",
                        Some(volta_futura(vs, atual.volta_efetiva_em)),
                        "limitado_semanal",
                        "leitura_uso",
                    )
                } else {
                    // Leitura `semanal < 100%` NUNCA limpa `limitado_5h` (`EP12-05`)! Também não
                    // rearma a trava vencida (conta sem sessão de 5 h ativa só manda a semanal).
                    (
                        "limitado_5h",
                        manter_trava(v5),
                        &atual.ultimo_erro_codigo,
                        &atual.fonte_ultima_marca,
                    )
                }
            } else if u5 >= 100.0 {
                (
                    "limitado_5h",
                    Some(volta_futura(v5, atual.volta_efetiva_em)),
                    &atual.ultimo_erro_codigo,
                    "leitura_uso",
                )
            } else if m5_pos && (!trava_erro_ativa || u5 < LIMIAR_LIMPEZA_ERRO_TURNO_PCT) {
                if us >= 100.0 {
                    (
                        "limitado_semanal",
                        Some(volta_futura(vs, None)),
                        "limitado_semanal",
                        "leitura_uso",
                    )
                } else {
                    (estado_livre_ou_aviso(u5, us), None, "", "leitura_uso")
                }
            } else {
                (
                    "limitado_5h",
                    manter_trava(v5),
                    &atual.ultimo_erro_codigo,
                    &atual.fonte_ultima_marca,
                )
            }
        } else if atual.estado_grupo == "credito_aparte" {
            (
                "credito_aparte",
                atual.volta_efetiva_em,
                &atual.ultimo_erro_codigo,
                &atual.fonte_ultima_marca,
            )
        } else if us >= 100.0 {
            (
                "limitado_semanal",
                Some(volta_futura(vs, None)),
                "limitado_semanal",
                "leitura_uso",
            )
        } else if u5 >= 100.0 {
            (
                "limitado_5h",
                Some(volta_futura(v5, None)),
                "limitado_5h",
                "leitura_uso",
            )
        } else {
            (estado_livre_ou_aviso(u5, us), None, "", "leitura_uso")
        };

    let upd_ok = sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = ?1, \
                uso_5h_pct = ?2, \
                volta_5h_em = ?3, \
                uso_semanal_pct = ?4, \
                volta_semanal_em = ?5, \
                volta_efetiva_em = ?6, \
                ultimo_erro_codigo = ?7, \
                fonte_ultima_marca = ?8, \
                medido_5h_em = ?9, \
                medido_semanal_em = ?10, \
                medido_em = ?11, \
                atualizado_em = ?12 \
          WHERE id = ?13",
    )
    .bind(novo_estado)
    .bind(u5)
    .bind(v5)
    .bind(us)
    .bind(vs)
    .bind(nova_volta_ef)
    .bind(novo_erro_cod)
    .bind(nova_fonte)
    .bind(m5)
    .bind(ms)
    .bind(ts_med)
    .bind(agora)
    .bind(cota_row_id)
    .execute(&mut *tx)
    .await
    .is_ok();
    if upd_ok {
        if tx.commit().await.is_err() {
            return;
        }
    } else {
        let _ = tx.rollback().await;
        return;
    }

    emitir_evento_limite_atualizado(
        srv,
        conta,
        grupo_cota,
        novo_estado,
        nova_volta_ef,
        None,
        None,
    )
    .await;

    // Antecipação coerente em `agenda_esperas_limite` (`EP12-05`, `C6-21.1`, `TC6-26`):
    // somente quando reconciliação por janela devolve o grupo de limitado -> livre/aviso_80.
    let era_limitado = matches!(
        atual.estado_grupo.as_str(),
        "limitado_5h" | "limitado_semanal"
    );
    let liberou = matches!(novo_estado, "livre" | "aviso_80");
    if era_limitado && liberou {
        let _ =
            antecipar_esperas_do_grupo(pool, &conta.provedor, &conta.conta_id, grupo_cota, agora)
                .await;
        srv.agentes.limpar_recuperacao_paradas();
        srv.agentes.acordar_esperas.notify_one();
    }

    // : histórico semanal por conta e grupo (pico de uso).
    if let Some(semana_fim) = vs.filter(|&v| v > 0) {
        let _ = sqlx::query(
            "INSERT INTO agentes_cotas_semanas \
                (conta_id, provedor, grupo_cota, semana_fim, pico_uso_pct, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (conta_id, provedor, grupo_cota, semana_fim) DO UPDATE SET \
                pico_uso_pct = MAX(agentes_cotas_semanas.pico_uso_pct, excluded.pico_uso_pct), \
                atualizado_em = excluded.atualizado_em",
        )
        .bind(&conta.conta_id)
        .bind(&conta.provedor)
        .bind(grupo_cota)
        .bind(semana_fim)
        .bind(us)
        .bind(agora)
        .execute(pool)
        .await;
    }

    // : sino em 80% e 95% da semana, uma vez por janela e conta.
    if us >= 80.0 {
        let janela_ts = vs.unwrap_or_else(|| agora - (agora % 604_800));
        disparar_aviso_semanal_pct(srv, conta, grupo_cota, us, janela_ts, agora).await;
    }
}

async fn destinatarios_aviso_conta(
    pool: &SqlitePool,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
) -> Vec<String> {
    if escopo_conta == "pessoal" {
        return dono_pessoa.map(|p| vec![p.to_owned()]).unwrap_or_default();
    }
    sqlx::query_scalar::<_, String>(
        "SELECT pessoa FROM auth_contas \
          WHERE papel = 'administrador' AND estado = 'ativa' AND escopo_acesso = 'completo'",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
}

/// Normaliza timestamp de renovação ao minuto (em segundos Unix) para evitar
/// avisos duplicados quando provedores oscilam alguns segundos no `volta_em`.
fn normalizar_volta_minuto(volta_em: i64) -> i64 {
    (volta_em / 60) * 60
}

async fn disparar_aviso_semanal_pct(
    srv: &Srv,
    conta: &ContaLimiteInfo,
    grupo_cota: &str,
    uso_semanal_pct: f64,
    volta_em: i64,
    agora: i64,
) {
    let pool = srv.banco.pool_nucleo();
    let volta_norm = normalizar_volta_minuto(volta_em);
    let marca = if uso_semanal_pct >= 95.0 { 95 } else { 80 };
    if marca == 95 {
        // Se pulou direto de <80% para >=95%, marca 80 como já superada nesta janela.
        let _ = sqlx::query(
            "INSERT INTO agentes_cotas_avisos \
                (conta_id, provedor, grupo_cota, janela, marca, volta_em, enviado_em) \
             VALUES (?1, ?2, ?3, 'semanal', 80, ?4, ?5) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&conta.conta_id)
        .bind(&conta.provedor)
        .bind(grupo_cota)
        .bind(volta_norm)
        .bind(agora)
        .execute(pool)
        .await;
    }
    let inseriu: Option<i64> = sqlx::query_scalar(
        "INSERT INTO agentes_cotas_avisos \
            (conta_id, provedor, grupo_cota, janela, marca, volta_em, enviado_em) \
         VALUES (?1, ?2, ?3, 'semanal', ?4, ?5, ?6) \
         ON CONFLICT DO NOTHING \
         RETURNING id",
    )
    .bind(&conta.conta_id)
    .bind(&conta.provedor)
    .bind(grupo_cota)
    .bind(marca)
    .bind(volta_norm)
    .bind(agora)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if inseriu.is_none() {
        return;
    }
    let gravidade = if marca >= 95 { "alto" } else { "aviso" };
    let nome = if conta.apelido.is_empty() {
        conta.conta_id.as_str()
    } else {
        conta.apelido.as_str()
    };
    let titulo = if marca >= 95 {
        format!(
            "{nome} ({}) chegou a {:.0}% da cota semanal",
            conta.provedor, uso_semanal_pct
        )
    } else {
        format!("{nome} ({}) passou de 80% da cota semanal", conta.provedor)
    };
    let detalhe = format!(
        "Grupo {grupo_cota} com {:.0}% usado na janela semanal.",
        uso_semanal_pct
    );
    let chave = format!(
        "cota_semanal_{marca}:{}:{}:{grupo_cota}:{volta_norm}",
        conta.provedor, conta.conta_id
    );
    for dest in
        destinatarios_aviso_conta(pool, &conta.escopo_conta, conta.dono_pessoa.as_deref()).await
    {
        emitir_aviso_dedup(
            srv,
            &dest,
            "sistema",
            "cotas_consumo",
            &chave,
            gravidade,
            &titulo,
            &detalhe,
            "/config/agentes",
            7 * 86_400,
        )
        .await;
    }
}

/// : aviso de sobra a 24 h da renovação com >= 30% sem usar, uma vez por semana da conta.
pub async fn verificar_avisos_sobra_24h(srv: &Srv) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let teto_24h = agora + 86_400;
    type Sobra24hRow = (
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        f64,
        i64,
    );
    let linhas: Vec<Sobra24hRow> = sqlx::query_as(
        "SELECT q.conta_id, q.provedor, c.escopo_conta, c.dono_pessoa, c.apelido, \
                    q.grupo_cota, q.uso_semanal_pct, q.volta_semanal_em \
               FROM agentes_cotas_estado q \
               JOIN agentes_contas c ON c.conta_id = q.conta_id \
              WHERE c.ciclo = 'vigente' \
                AND c.estado_conta = 'ativa' \
                AND q.volta_semanal_em IS NOT NULL \
                AND q.volta_semanal_em > ?1 \
                AND q.volta_semanal_em <= ?2 \
                AND q.uso_semanal_pct <= 70.0",
    )
    .bind(agora)
    .bind(teto_24h)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for (conta_id, provedor, escopo_conta, dono_pessoa, apelido, grupo_cota, us, vs) in linhas {
        let vs_norm = normalizar_volta_minuto(vs);
        let inseriu: Option<i64> = sqlx::query_scalar(
            "INSERT INTO agentes_cotas_avisos \
                (conta_id, provedor, grupo_cota, janela, marca, volta_em, enviado_em) \
             VALUES (?1, ?2, ?3, 'sobra_24h', 0, ?4, ?5) \
             ON CONFLICT DO NOTHING \
             RETURNING id",
        )
        .bind(&conta_id)
        .bind(&provedor)
        .bind(&grupo_cota)
        .bind(vs_norm)
        .bind(agora)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if inseriu.is_none() {
            continue;
        }
        let sobra = (100.0 - us).clamp(0.0, 100.0);
        let horas = ((vs - agora) as f64 / 3600.0).ceil().max(1.0) as i64;
        let nome = if apelido.is_empty() {
            conta_id.as_str()
        } else {
            apelido.as_str()
        };
        let titulo = format!("{nome} ({provedor}) renova em {horas} h com {sobra:.0}% sem usar");
        let detalhe = format!(
            "Grupo {grupo_cota} com apenas {us:.0}% usado e renovação semanal em menos de 24 h."
        );
        let chave = format!("cota_sobra_24h:{provedor}:{conta_id}:{grupo_cota}:{vs_norm}");
        for dest in destinatarios_aviso_conta(pool, &escopo_conta, dono_pessoa.as_deref()).await {
            emitir_aviso_dedup(
                srv,
                &dest,
                "sistema",
                "cotas_consumo",
                &chave,
                "aviso",
                &titulo,
                &detalhe,
                "/config/agentes",
                7 * 86_400,
            )
            .await;
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrevisaoSobraGrupo {
    pub ritmo_pct: Option<f64>,
    pub previsao_fim_em: Option<i64>,
    pub sobra_atual_pct: Option<f64>,
    pub sobra_prevista_pct: Option<f64>,
    pub destaque_sobra: Option<&'static str>,
}

/// Calcula ritmo da janela semanal, previsão de fim no ritmo atual, sobra e destaque
/// ("agora" <= 24 h com >= 15% sem usar; "logo" <= 72 h com >= 30% sem usar), no molde do
/// Consumo antigo (`lib/regras.mjs`).
pub fn calcular_previsao_e_sobra(
    uso_semanal_pct: f64,
    volta_semanal_em: Option<i64>,
    ate_em: i64,
    agora: i64,
    estado_conta: &str,
) -> PrevisaoSobraGrupo {
    let Some(volta) = volta_semanal_em.filter(|&v| v > agora) else {
        return PrevisaoSobraGrupo {
            ritmo_pct: None,
            previsao_fim_em: None,
            sobra_atual_pct: None,
            sobra_prevista_pct: None,
            destaque_sobra: None,
        };
    };
    if estado_conta != "ativa" {
        return PrevisaoSobraGrupo {
            ritmo_pct: None,
            previsao_fim_em: None,
            sobra_atual_pct: None,
            sobra_prevista_pct: None,
            destaque_sobra: None,
        };
    }
    let duracao = DURACAO_JANELA_SEMANAL_S;
    let uso = uso_semanal_pct.clamp(0.0, 100.0);
    let sobra_atual = (100.0 - uso).max(0.0);
    let faltam = (volta - agora) as f64;
    let decorrido = (ate_em as f64) - ((volta as f64) - duracao);
    let ritmo_pct = if decorrido > 0.0 {
        Some(((decorrido / duracao) * 100.0).clamp(0.0, 100.0))
    } else {
        None
    };

    let previsao_fim_em = if uso >= 100.0 {
        Some(ate_em)
    } else if uso > 0.0 && decorrido >= 6.0 * 3600.0 {
        let fim = (ate_em as f64) + ((100.0 - uso) / uso) * decorrido;
        if fim < volta as f64 {
            Some(fim.round() as i64)
        } else {
            None
        }
    } else {
        None
    };

    let sobra_prevista_pct = if decorrido >= 6.0 * 3600.0 {
        let proj = (uso * (duracao / decorrido)).min(100.0);
        Some((100.0 - proj).max(0.0))
    } else {
        None
    };

    let destaque_sobra = if faltam <= 24.0 * 3600.0 && sobra_atual >= 15.0 {
        Some("agora")
    } else if faltam <= 72.0 * 3600.0 && sobra_atual >= 30.0 {
        Some("logo")
    } else {
        None
    };

    PrevisaoSobraGrupo {
        ritmo_pct,
        previsao_fim_em,
        sobra_atual_pct: Some(sobra_atual),
        sobra_prevista_pct,
        destaque_sobra,
    }
}

/// Atualiza simultaneamente `volta_em` e `retomar_em` em linhas `'aguardando'` do grupo liberado,
/// mantendo matematicamente `CHECK (retomar_em >= volta_em + 120)` e o piso `>= 120 s` desde
/// `ultimo_disparo_em` (`EP12-05`, `TC6-12`, `TC6-26`).
pub async fn antecipar_esperas_do_grupo(
    pool: &SqlitePool,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    agora: i64,
) -> u64 {
    sqlx::query(
        "UPDATE agenda_esperas_limite \
            SET volta_em = MIN(volta_em, MAX(?1, COALESCE(ultimo_disparo_em + 120, ?1)) - 120), \
                retomar_em = MAX(?1, COALESCE(ultimo_disparo_em + 120, ?1)), \
                atualizado_em = ?1 \
          WHERE provedor = ?2 \
            AND conta_id = ?3 \
            AND grupo_cota = ?4 \
            AND estado = 'aguardando'",
    )
    .bind(agora)
    .bind(provedor)
    .bind(conta_id)
    .bind(grupo_cota)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
async fn upsert_modelo_restricao(
    pool: &SqlitePool,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    modelo: &str,
    motivo: &str,
    volta_em: Option<i64>,
    agora: i64,
) -> Result<(), ErroApi> {
    let sql = if escopo_conta == "time" {
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
         VALUES ('time', NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
         ON CONFLICT(provedor, conta_id, modelo) WHERE escopo_conta = 'time' DO UPDATE SET \
             grupo_cota = excluded.grupo_cota, \
             motivo = excluded.motivo, \
             volta_em = excluded.volta_em, \
             medido_em = excluded.medido_em, \
             atualizado_em = excluded.atualizado_em"
    } else {
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
         VALUES ('pessoal', ?8, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
         ON CONFLICT(dono_pessoa, provedor, conta_id, modelo) WHERE escopo_conta = 'pessoal' DO UPDATE SET \
             grupo_cota = excluded.grupo_cota, \
             motivo = excluded.motivo, \
             volta_em = excluded.volta_em, \
             medido_em = excluded.medido_em, \
             atualizado_em = excluded.atualizado_em"
    };

    let q = sqlx::query(sql)
        .bind(provedor)
        .bind(conta_id)
        .bind(grupo_cota)
        .bind(modelo)
        .bind(motivo)
        .bind(volta_em)
        .bind(agora);
    let q = if escopo_conta == "time" {
        q
    } else {
        q.bind(dono_pessoa)
    };
    q.execute(pool).await.map_err(|e| traduzir_erro_sql(&e))?;
    Ok(())
}

/// Remove restrições expiradas de `agentes_modelos_restricoes` (TTL `7 dias` para `credito_aparte`,
/// `volta_em <= agora` para `limitado_modelo`).
pub async fn limpar_restricoes_expiradas(
    pool: &SqlitePool,
    conta_id_opt: Option<&str>,
    agora: i64,
) -> u64 {
    let corte_credito = agora.saturating_sub(TTL_CREDITO_APARTE_S);
    if let Some(cid) = conta_id_opt {
        sqlx::query(
            "DELETE FROM agentes_modelos_restricoes \
              WHERE conta_id = ?1 \
                AND ((motivo = 'credito_aparte' AND medido_em <= ?2) \
                  OR (motivo = 'limitado_modelo' AND volta_em <= ?3))",
        )
        .bind(cid)
        .bind(corte_credito)
        .bind(agora)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0)
    } else {
        sqlx::query(
            "DELETE FROM agentes_modelos_restricoes \
              WHERE (motivo = 'credito_aparte' AND medido_em <= ?1) \
                 OR (motivo = 'limitado_modelo' AND volta_em <= ?2)",
        )
        .bind(corte_credito)
        .bind(agora)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0)
    }
}

async fn emitir_evento_limite_atualizado(
    srv: &Srv,
    conta: &ContaLimiteInfo,
    grupo_cota: &str,
    estado_grupo: &str,
    volta_efetiva_em: Option<i64>,
    modelo: Option<&str>,
    motivo_modelo: Option<&str>,
) {
    let mut dados = json!({
        "provedor": conta.provedor,
        "conta_id": conta.conta_id,
        "grupo_cota": grupo_cota,
        "estado_grupo": estado_grupo,
    });
    if let Some(ve) = volta_efetiva_em {
        dados["volta_efetiva_em"] = json!(ve);
    }
    if let Some(m) = modelo {
        dados["modelo"] = json!(m);
    }
    if let Some(mm) = motivo_modelo {
        dados["motivo_modelo"] = json!(mm);
    }
    let dests = destinatarios_conta_pub(
        srv.banco.pool_nucleo(),
        &conta.conta_id,
        &conta.escopo_conta,
        conta.dono_pessoa.as_deref(),
    )
    .await;
    for p in &dests {
        srv.avisar_persistido("limite.atualizado", dados.clone(), p, "");
    }
    if matches!(
        estado_grupo,
        "limitado_5h" | "limitado_semanal" | "credito_aparte" | "livre" | "aviso_80"
    ) {
        let agora = util::agora_unix();
        for p in dests {
            verificar_e_avisar_sem_cota_total(srv, &p, agora).await;
        }
    }
}

/// Verifica se todas as contas reais de IA disponíveis para `pessoa` (excluindo `sem_conta`)
/// estão sem cota ou paradas. Quando `contas_total > 0 && contas_livres == 0`, grava aviso
/// crítico deduplicado no sino (`avisos_central`, gravidade `"critico"`) e emite evento SSE
/// `cotas.esgotadas`. Quando alguma conta volta a ficar livre, emite `sem_cota_total: false`.
pub async fn verificar_e_avisar_sem_cota_total(srv: &Srv, pessoa: &str, agora: i64) {
    let pool = srv.banco.pool_nucleo();
    let contas_rows: Vec<(String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT c.conta_id, c.escopo_conta, c.dono_pessoa, c.provedor, c.estado_conta \
           FROM agentes_contas c \
          WHERE c.ciclo = 'vigente' \
            AND c.tipo != 'sem_conta' \
            AND ( \
                (c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?1) \
             OR (c.escopo_conta = 'time' AND EXISTS ( \
                    SELECT 1 FROM agentes_contas_alcance v WHERE v.pessoa = ?1 AND v.conta_id = c.conta_id \
                )) \
            )",
    )
    .bind(pessoa)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if contas_rows.is_empty() {
        return;
    }

    let mut contas_total = 0usize;
    let mut contas_livres = 0usize;
    let mut proxima_volta_em: Option<i64> = None;

    for (conta_id, escopo_conta, dono_pessoa, provedor, estado_conta) in contas_rows {
        contas_total += 1;
        if estado_conta != "ativa" {
            continue;
        }
        let cotas_rows: Vec<(String, Option<i64>)> = sqlx::query_as(
            "SELECT estado_grupo, volta_efetiva_em \
               FROM agentes_cotas_estado \
              WHERE provedor = ?1 AND conta_id = ?2 AND escopo_conta = ?3 AND dono_pessoa IS ?4",
        )
        .bind(&provedor)
        .bind(&conta_id)
        .bind(&escopo_conta)
        .bind(&dono_pessoa)
        .fetch_all(pool)
        .await
        .unwrap_or_default();

        if cotas_rows.is_empty() {
            contas_livres += 1;
            continue;
        }
        let mut conta_livre = false;
        for (eg, vef) in cotas_rows {
            let grupo_livre = matches!(eg.as_str(), "livre" | "aviso_80")
                || (matches!(eg.as_str(), "limitado_5h" | "limitado_semanal")
                    && vef.is_some_and(|v| v <= agora));
            if grupo_livre {
                conta_livre = true;
            } else if let Some(v) = vef.filter(|x| *x > agora) {
                proxima_volta_em = Some(match proxima_volta_em {
                    Some(prev) => prev.min(v),
                    None => v,
                });
            }
        }
        if conta_livre {
            contas_livres += 1;
        }
    }

    if contas_livres == 0 {
        let mut detalhe =
            format!("Todas as {contas_total} contas disponíveis estão sem cota ou paradas.");
        if let Some(v) = proxima_volta_em
            && v > agora
        {
            let min = ((v - agora) as f64 / 60.0).ceil().max(1.0) as i64;
            let quando = if min >= 60 {
                let h = min / 60;
                let m = min % 60;
                if m > 0 {
                    format!("{h} h {m} min")
                } else {
                    format!("{h} h")
                }
            } else {
                format!("{min} min")
            };
            detalhe.push_str(&format!(" Próxima volta em ~{quando}."));
        }
        emitir_aviso_dedup(
            srv,
            pessoa,
            "sistema",
            "cotas_esgotadas",
            &format!("sem_cota_total:{pessoa}"),
            "critico",
            "Sem cota de IA disponível em nenhuma conta",
            &detalhe,
            "/config/agentes",
            1800,
        )
        .await;
        srv.avisar(
            "cotas.esgotadas",
            json!({
                "sem_cota_total": true,
                "contas_total": contas_total,
                "contas_livres": 0,
                "proxima_volta_em": proxima_volta_em,
            }),
            crate::Publico::Pessoa(pessoa.to_owned()),
        );
    } else {
        srv.avisar(
            "cotas.esgotadas",
            json!({
                "sem_cota_total": false,
                "contas_total": contas_total,
                "contas_livres": contas_livres,
                "proxima_volta_em": Value::Null,
            }),
            crate::Publico::Pessoa(pessoa.to_owned()),
        );
    }
}

// =========================================================================
// Failover automático por `(conta, grupo_cota)` + lista de reserva (`C6-20`)
// + criação de espera durável (`C6-21`)
// =========================================================================

/// A8 (revisão R1): verifica que o nó não foi revogado em `nos_usuarios_so` e que o provedor
/// não está desligado naquele nó em `agentes_provedores_nos`.
async fn no_ativo_e_provedor_ligado(pool: &SqlitePool, no_id: &str, provedor: &str) -> bool {
    let revogado: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM nos_usuarios_so WHERE no_id = ?1 AND revogado_em IS NOT NULL LIMIT 1",
    )
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if revogado.is_some() {
        return false;
    }
    match estado_provedor_no_no(pool, no_id, provedor).await {
        Ok((desligado, _, _)) => !desligado,
        Err(_) => false,
    }
}

/// Chave composta `(conta_id, modelo)` usada em `ja_tentadas` durante uma parada de failover:
/// evita que falha específica de um modelo (ex.: `409 agente.opcao_indisponivel`) queime a mesma
/// conta para os demais modelos da lista de reserva.
fn chave_tentativa_failover(conta_id: &str, modelo: Option<&str>) -> String {
    match modelo.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => format!("{conta_id}::{}", m.to_ascii_lowercase()),
        None => conta_id.to_owned(),
    }
}

fn conta_ja_tentada_para_modelo(
    ja_tentadas: &HashSet<String>,
    conta_id: &str,
    modelo: Option<&str>,
) -> bool {
    if ja_tentadas.contains(conta_id) {
        return true;
    }
    modelo
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .is_some_and(|m| ja_tentadas.contains(&format!("{conta_id}::{}", m.to_ascii_lowercase())))
}

/// Normaliza valores de `esforco` incompatíveis entre motores antes do failover (ex.: Claude `"max"`
/// → Antigravity `"xhigh"`, evitando `409 agente.opcao_indisponivel`).
fn normalizar_esforco_para_agente(agente: &str, esforco: Option<&str>) -> Option<String> {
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

fn rank_esforco(valor: &str) -> Option<u8> {
    match valor.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "minimal" => Some(0),
        "low" | "baixo" => Some(1),
        "medium" | "medio" | "médio" => Some(2),
        "high" | "alto" => Some(3),
        "xhigh" => Some(4),
        "max" => Some(5),
        "persistent" => Some(6),
        _ => None,
    }
}

/// Escolhe o esforço mais próximo (preferindo rebaixamento <= desejado) dentre os `oferecidos`
/// anunciados num `409 agente.opcao_indisponivel`.
fn escolher_esforco_oferecido(desejado: &str, oferecidos: &[String]) -> Option<String> {
    if oferecidos.is_empty() {
        return None;
    }
    if let Some(exato) = oferecidos
        .iter()
        .find(|v| v.eq_ignore_ascii_case(desejado.trim()))
    {
        return Some(exato.clone());
    }
    let alvo = rank_esforco(desejado)?;
    let mut abaixo: Option<(u8, &String)> = None;
    let mut acima: Option<(u8, &String)> = None;
    for cand in oferecidos {
        let Some(r) = rank_esforco(cand) else {
            continue;
        };
        if r <= alvo {
            if abaixo.is_none_or(|(melhor, _)| r > melhor) {
                abaixo = Some((r, cand));
            }
        } else if acima.is_none_or(|(melhor, _)| r < melhor) {
            acima = Some((r, cand));
        }
    }
    abaixo.or(acima).map(|(_, s)| s.clone())
}

/// Extrai `(recurso, oferecidos)` quando o motor devolve `agente.opcao_indisponivel`.
fn extrair_opcao_indisponivel(v: &Value) -> Option<(String, Vec<String>)> {
    let err = v.get("erro").unwrap_or(v);
    if err["codigo"].as_str() != Some("agente.opcao_indisponivel") {
        return None;
    }
    let det = &err["detalhes"];
    let recurso = det["recurso"].as_str()?.trim().to_owned();
    let oferecidos = det["oferecidos"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some((recurso, oferecidos))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultadoCrossFailover {
    Sucesso,
    FalhaConta,
    OpcaoModeloIndisponivel,
}

#[allow(clippy::too_many_arguments)]
async fn aplicar_failover_ou_espera(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    conta_atual: &ContaLimiteInfo,
    grupo_atual: &str,
    tipo_limite: &str,
    modelo_atual: Option<&str>,
    volta_em_opt: Option<i64>,
) -> bool {
    // A10 (revisão R1): serializa failover contra `PUT /sessoes/{s}/conta`, `sessao.enviar`, `sessao.fechar` e retomada.
    let trava = srv.agentes.trava_sessao(sessao_id);
    let _guarda_sessao = trava.lock().await;
    aplicar_failover_ou_espera_travada(
        srv,
        no_id,
        sessao_id,
        conta_atual,
        grupo_atual,
        tipo_limite,
        modelo_atual,
        volta_em_opt,
        false,
    )
    .await
}

/// Executa failover/espera assumindo que o chamador já segura `srv.agentes.trava_sessao(sessao_id)`.
/// Devolve `true` quando a sessão foi migrada/retomada de imediato (ou já havia sido movida).
/// `pedido_por_alguem`: o failover vem de um Soltar/Retentar que alguém pediu, não de evento,
/// varredura ou fim de espera.
#[allow(clippy::too_many_arguments)]
async fn aplicar_failover_ou_espera_travada(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    conta_atual: &ContaLimiteInfo,
    grupo_atual: &str,
    tipo_limite: &str,
    modelo_atual: Option<&str>,
    volta_em_opt: Option<i64>,
    pedido_por_alguem: bool,
) -> bool {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // H7(1)(2): revalida sessão aberta e vínculo `conta_atual` APÓS adquirir `trava_sessao`.
    let sess_opt = srv.banco.ler::<Value>(SESSOES, sessao_id).ok().flatten();
    // P-2: a troca para outro agente fecha esta sessão e abre outra já com pedido (um turno
    // novo). Numa fila parada de propósito isso desfaria a parada sem ninguém pedir: fora do
    // Soltar pedido por alguém, essas opções ficam de fora e a sessão espera quem solte.
    // A troca de conta no mesmo agente segue valendo: ela não começa turno (`fila.soltar`
    // com `automatico`).
    let parada_de_proposito = sess_opt
        .as_ref()
        .is_some_and(|s| s["fila"]["parada"] == true && !crate::api::fila_parada_por_queda(s));
    let sem_troca_de_agente = !pedido_por_alguem && parada_de_proposito;
    if let Some(ref s) = sess_opt {
        if matches!(s["estado"].as_str(), Some("fechada" | "encerrada")) {
            return false;
        }
        if let Some(no_s) = s["no"].as_str()
            && !no_s.is_empty()
            && no_s != no_id
        {
            return false;
        }
    }
    let vinculo_atual: Option<(String, String)> = sqlx::query_as(
        "SELECT pessoa, conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let pessoa: String = match vinculo_atual {
        Some((p, cid_atual)) => {
            if cid_atual != conta_atual.conta_id {
                // H7(1): outra troca (failover concorrente ou manual) já moveu a sessão para outra conta.
                return false;
            }
            p
        }
        None => match sess_opt
            .as_ref()
            .and_then(|s| s["dono_sessao"].as_str())
            .map(str::to_owned)
        {
            Some(p) => p,
            None => return false,
        },
    };

    let conta_indisponivel = matches!(
        tipo_limite,
        "falta_login" | "verificacao_pendente" | "sem_licenca"
    );

    // Marca a conta atual como já tentada nesta parada (em `limitado_modelo` / `opcao_indisponivel`
    // chaveia só por `(conta, modelo)` para liberar outros modelos da mesma conta; nos demais, a conta toda).
    let chave_inicial = if matches!(tipo_limite, "limitado_modelo" | "opcao_indisponivel") {
        chave_tentativa_failover(&conta_atual.conta_id, modelo_atual)
    } else {
        conta_atual.conta_id.clone()
    };
    let mut ja_tentadas = srv
        .agentes
        .marcar_e_listar_tentadas_parada(sessao_id, &chave_inicial);

    type FilaFailoverRow = (i64, i64, i64, String, String, String);
    let cfg_opt: Option<FilaFailoverRow> = sqlx::query_as(
        "SELECT troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
                redefinicao_modo, redefinicao_chrome_sessao \
           FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(&pessoa)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (
        troca_automatica,
        _retornar_primaria,
        esperar_no_limite,
        estrategia_str,
        redef_modo_str,
        redef_sessao,
    ) = match cfg_opt {
        Some(cfg) => cfg,
        None => {
            let troca_emp: Option<String> = sqlx::query_scalar(
                "SELECT valor FROM empresa_config WHERE chave = 'troca_no_limite' LIMIT 1",
            )
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let troca_fallback = troca_emp
                .as_deref()
                .map(str::trim)
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            (
                i64::from(troca_fallback),
                0,
                0,
                ESTRATEGIA_FILA_PADRAO.to_owned(),
                crate::agentes_redefinicao::REDEFINICAO_MODO_PADRAO.to_owned(),
                String::new(),
            )
        }
    };
    let estrategia = EstrategiaFila::parse(&estrategia_str).unwrap_or_else(EstrategiaFila::padrao);
    let redef_modo = crate::agentes_redefinicao::ModoRedefinicao::parse(&redef_modo_str)
        .unwrap_or_else(crate::agentes_redefinicao::ModoRedefinicao::padrao);

    // Conversa de rotina só troca para agente que roda rotina (`rotinas_suportadas`); sem
    // opção permitida, espera a cota voltar e avisa (nunca cai no Antigravity, #104535).
    let serve_rotina = crate::agentes_contas::sessao_serve_rotina(
        pool,
        sessao_id,
        sess_opt.as_ref().unwrap_or(&Value::Null),
    )
    .await;
    let mut pulados_sem_rotina: Vec<String> = Vec::new();

    let modelo_ef = modelo_atual.or_else(|| {
        sess_opt
            .as_ref()
            .and_then(|s| s["modelo"].as_str())
            .filter(|m| !m.is_empty())
    });

    // Passo 1 (`C6-20.3(1)` + `H7(3)`): percorre TODAS as contas elegíveis na fila (`entra = 1`)
    // ordenadas pela estratégia da fila (`estrategia`) para o mesmo `(provedor, grupo_atual, modelo_ef)` até uma suceder.
    if troca_automatica == 1 {
        let candidatas = listar_contas_fila_livres(
            pool,
            &pessoa,
            no_id,
            &conta_atual.provedor,
            grupo_atual,
            modelo_ef,
            &ja_tentadas,
            estrategia,
            agora,
        )
        .await;
        for cand in candidatas {
            if executar_troca_perfil_failover(
                srv,
                no_id,
                sessao_id,
                &pessoa,
                &conta_atual.provedor,
                &conta_atual.conta_id,
                &cand,
                grupo_atual,
                None,
                None,
                tipo_limite,
            )
            .await
            {
                return true;
            }
            ja_tentadas = srv.agentes.marcar_e_listar_tentadas_parada(
                sessao_id,
                &chave_tentativa_failover(&cand.conta_id, modelo_ef),
            );
        }
    }

    // Passo 1.5: quando nenhuma outra conta livre do mesmo provedor assumiu,
    // avalia redefinição gratuita de limite ("Reset for free" / banked reset) conforme política.
    if !conta_indisponivel
        && tipo_limite != "credito_aparte"
        && crate::agentes_redefinicao::tentar_redefinicao_no_limite(
            srv,
            &pessoa,
            &conta_atual.conta_id,
            &conta_atual.provedor,
            redef_modo,
            &redef_sessao,
        )
        .await
    {
        let ev_dados = json!({
            "sessao_id": sessao_id,
            "provedor": conta_atual.provedor,
            "de_conta_id": conta_atual.conta_id,
            "para_conta_id": conta_atual.conta_id,
            "conta_id": conta_atual.conta_id,
            "grupo_cota": grupo_atual,
            "estado_grupo": "livre",
            "motivo": "redefinicao_limite",
        });
        srv.avisar_persistido("limite.troca_aplicada", ev_dados, &pessoa, no_id);
        retomar_turno_pos_failover(srv, no_id, sessao_id, None).await;
        return true;
    }

    // Passo 2 (`C6-20.3(2)`): atualiza a lista `reserva` pela equipe antes de decidir (garante
    // que o ranking de benchmarks e mudanças na Equipe entrem na hora) e percorre até 6 opções
    // na ordem exata da lista, inclusive trocando de motor quando o próximo colocado for outro.
    let reserva: Vec<Value> = match crate::reserva_modelos::atualizar_reserva_da_sessao(
        srv,
        &pessoa,
        sessao_id,
        no_id,
        modelo_ef,
        agora.saturating_mul(1000),
    )
    .await
    {
        Some(Value::Array(arr)) => arr.into_iter().take(6).collect(),
        _ => sess_opt
            .as_ref()
            .and_then(|s| s["reserva"].as_array())
            .map(|arr| arr.iter().take(6).cloned().collect())
            .unwrap_or_default(),
    };

    for op in &reserva {
        let op_agente = op["agente"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(conta_atual.provedor.as_str());
        let op_modelo = op["modelo"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let op_esforco = op["esforco"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let op_grupo = normalizar_grupo_cota(op_agente, None, op_modelo);

        if op_agente != conta_atual.provedor {
            if sem_troca_de_agente {
                continue;
            }
            if serve_rotina && !CatalogoAgentes::global().rotinas_suportadas(op_agente) {
                if !pulados_sem_rotina.iter().any(|p| p == op_agente) {
                    pulados_sem_rotina.push(op_agente.to_owned());
                }
                continue;
            }
            if troca_automatica == 1 {
                let candidatas = listar_candidatas_cross_agente(
                    pool,
                    &pessoa,
                    no_id,
                    op_agente,
                    &op_grupo,
                    op_modelo,
                    &ja_tentadas,
                    estrategia,
                    agora,
                )
                .await;
                for cand in candidatas {
                    match executar_troca_outro_agente_failover(
                        srv,
                        no_id,
                        sessao_id,
                        &pessoa,
                        &conta_atual.provedor,
                        &conta_atual.conta_id,
                        &cand,
                        op_agente,
                        &op_grupo,
                        op_modelo,
                        op_esforco,
                        agora,
                    )
                    .await
                    {
                        ResultadoCrossFailover::Sucesso => return true,
                        ResultadoCrossFailover::OpcaoModeloIndisponivel
                        | ResultadoCrossFailover::FalhaConta => {
                            ja_tentadas = srv.agentes.marcar_e_listar_tentadas_parada(
                                sessao_id,
                                &chave_tentativa_failover(&cand.conta_id, op_modelo),
                            );
                        }
                    }
                }
            }
            continue;
        }

        // 2a. Tenta a própria `conta_atual` se o grupo ou modelo alternativo está livre e sem restrição.
        let muda_grupo_ou_modelo =
            op_grupo != grupo_atual || (op_modelo.is_some() && op_modelo != modelo_ef);
        if !conta_indisponivel
            && muda_grupo_ou_modelo
            && conta_elegivel_e_livre_para_modelo(
                pool,
                &pessoa,
                no_id,
                &conta_atual.provedor,
                &conta_atual.conta_id,
                &op_grupo,
                op_modelo,
                agora,
            )
            .await
            && executar_troca_modelo_mesma_conta(
                srv,
                no_id,
                sessao_id,
                &pessoa,
                &conta_atual.provedor,
                &conta_atual.conta_id,
                &op_grupo,
                op_modelo,
                op_esforco,
                tipo_limite,
            )
            .await
        {
            return true;
        }

        // 2b. Percorre todas as contas elegíveis da fila (`entra = 1`) para a opção de reserva (`H7(3)`).
        if troca_automatica == 1 {
            let candidatas = listar_contas_fila_livres(
                pool,
                &pessoa,
                no_id,
                &conta_atual.provedor,
                &op_grupo,
                op_modelo,
                &ja_tentadas,
                estrategia,
                agora,
            )
            .await;
            for cand in candidatas {
                if executar_troca_perfil_failover(
                    srv,
                    no_id,
                    sessao_id,
                    &pessoa,
                    &conta_atual.provedor,
                    &conta_atual.conta_id,
                    &cand,
                    &op_grupo,
                    op_modelo,
                    op_esforco,
                    "reserva_fila",
                )
                .await
                {
                    return true;
                }
                ja_tentadas = srv.agentes.marcar_e_listar_tentadas_parada(
                    sessao_id,
                    &chave_tentativa_failover(&cand.conta_id, op_modelo),
                );
            }
        }
    }

    // Passo 2c (fallback automático de modelo quando o modelo/grupo bateu limite ou ficou
    // indisponível na conta): tenta trocar para outro modelo compatível na própria conta ou em
    // outra conta da fila (ex.: Fable no Claude; `claude_gpt` → `gemini-4-neon`/`gemini-4-hydrogen`
    // no Antigravity quando todas as contas de Claude no Antigravity bateram 100% semanal).
    let permite_fallback_modelo = troca_automatica == 1
        && matches!(
            tipo_limite,
            "limitado_modelo" | "limitado_semanal" | "limitado_5h" | "opcao_indisponivel"
        )
        && (reserva.is_empty()
            || matches!(tipo_limite, "limitado_modelo" | "opcao_indisponivel")
            || conta_atual.provedor == "antigravity");
    if permite_fallback_modelo {
        let fallbacks: &[&str] = match conta_atual.provedor.as_str() {
            "claude" => &["sonnet", "opus", "claude-sonnet-5-6", "claude-opus-5-6"],
            "antigravity" => &[
                "gemini-4-neon",
                "gemini-helium",
                "claude-sonnet-5-5",
                "claude-opus-5-5",
                "gemini-4-hydrogen",
            ],
            "codex" => &["gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.1-sol"],
            "gemini" => &["gemini-4-neon", "gemini-helium", "gemini-4-hydrogen"],
            "grok" => &["grok-4.7", "grok-4.7-build-fast"],
            _ => &[],
        };
        for &cand_mod in fallbacks {
            if modelo_ef.is_some_and(|m| m.eq_ignore_ascii_case(cand_mod)) {
                continue;
            }
            let cand_grupo = normalizar_grupo_cota(&conta_atual.provedor, None, Some(cand_mod));
            if !conta_indisponivel
                && conta_elegivel_e_livre_para_modelo(
                    pool,
                    &pessoa,
                    no_id,
                    &conta_atual.provedor,
                    &conta_atual.conta_id,
                    &cand_grupo,
                    Some(cand_mod),
                    agora,
                )
                .await
                && executar_troca_modelo_mesma_conta(
                    srv,
                    no_id,
                    sessao_id,
                    &pessoa,
                    &conta_atual.provedor,
                    &conta_atual.conta_id,
                    &cand_grupo,
                    Some(cand_mod),
                    None,
                    "fallback_modelo_padrao",
                )
                .await
            {
                return true;
            }
            let candidatas = listar_contas_fila_livres(
                pool,
                &pessoa,
                no_id,
                &conta_atual.provedor,
                &cand_grupo,
                Some(cand_mod),
                &ja_tentadas,
                estrategia,
                agora,
            )
            .await;
            for cand in candidatas {
                if executar_troca_perfil_failover(
                    srv,
                    no_id,
                    sessao_id,
                    &pessoa,
                    &conta_atual.provedor,
                    &conta_atual.conta_id,
                    &cand,
                    &cand_grupo,
                    Some(cand_mod),
                    None,
                    "fallback_modelo_padrao",
                )
                .await
                {
                    return true;
                }
                ja_tentadas = srv.agentes.marcar_e_listar_tentadas_parada(
                    sessao_id,
                    &chave_tentativa_failover(&cand.conta_id, Some(cand_mod)),
                );
            }
        }
    }

    // Passo 2d: conversa manual sem lista `reserva` e sem conta livre no provedor atual ->
    // tenta automaticamente outro provedor geral elegível com conta autenticada ativa/pronta/livre
    // neste nó (respeitando `serve_rotina` / `rotinas_suportadas`).
    // `opencode` (`sem_conta`) e `deepseek` (Lyber/sem-censura) nunca entram no fallback
    // automático genérico para evitar vazar conversas privadas/financeiras para provedores
    // não solicitados explicitamente na reserva.
    if reserva.is_empty() && troca_automatica == 1 && !sem_troca_de_agente {
        const PROVEDORES_FALLBACK: &[&str] = &["claude", "antigravity", "codex", "gemini"];
        for &prov_cand in PROVEDORES_FALLBACK {
            if prov_cand == conta_atual.provedor {
                continue;
            }
            if serve_rotina && !CatalogoAgentes::global().rotinas_suportadas(prov_cand) {
                if !pulados_sem_rotina.iter().any(|p| p == prov_cand) {
                    pulados_sem_rotina.push(prov_cand.to_owned());
                }
                continue;
            }
            let op_grupo = normalizar_grupo_cota(prov_cand, None, None);
            let candidatas = listar_candidatas_cross_agente(
                pool,
                &pessoa,
                no_id,
                prov_cand,
                &op_grupo,
                None,
                &ja_tentadas,
                estrategia,
                agora,
            )
            .await;
            for cand in candidatas {
                match executar_troca_outro_agente_failover(
                    srv,
                    no_id,
                    sessao_id,
                    &pessoa,
                    &conta_atual.provedor,
                    &conta_atual.conta_id,
                    &cand,
                    prov_cand,
                    &op_grupo,
                    None,
                    None,
                    agora,
                )
                .await
                {
                    ResultadoCrossFailover::Sucesso => return true,
                    ResultadoCrossFailover::OpcaoModeloIndisponivel
                    | ResultadoCrossFailover::FalhaConta => {
                        ja_tentadas = srv.agentes.marcar_e_listar_tentadas_parada(
                            sessao_id,
                            &chave_tentativa_failover(&cand.conta_id, None),
                        );
                    }
                }
            }
        }
    }

    if serve_rotina {
        avisar_rotina_esperando_cota(
            srv,
            &pessoa,
            sessao_id,
            &conta_atual.provedor,
            &pulados_sem_rotina,
            tipo_limite,
        )
        .await;
    }

    // Passo 3 (`C6-21.1`): nenhuma opção livre -> grava espera durável em `agenda_esperas_limite`
    // se `esperar_no_limite == 1` (ou a conversa é de rotina: ela espera a cota em vez de ir a
    // agente sem rotina) e o bloqueio tem volta temporal (nunca para `credito_aparte`,
    // `opcao_indisponivel` nem falha de login).
    if (esperar_no_limite != 1 && !serve_rotina)
        || matches!(tipo_limite, "credito_aparte" | "opcao_indisponivel")
        || conta_indisponivel
    {
        return false;
    }

    let motivo_limite = match tipo_limite {
        "limitado_semanal" => "limitado_semanal",
        "limitado_modelo" => "limitado_modelo",
        _ => "limitado_5h",
    };
    let modelo_esp = if motivo_limite == "limitado_modelo" {
        Some(modelo_ef.unwrap_or("desconhecido").to_owned())
    } else {
        None
    };

    let mut melhor_conta = conta_atual.conta_id.clone();
    let mut melhor_volta = volta_em_opt.unwrap_or(agora + VOLTA_PADRAO_S);

    // Escolhe o menor `volta_em` dentre as contas elegíveis na fila (`PLT-AGT-22`).
    if troca_automatica == 1
        && motivo_limite != "limitado_modelo"
        && let Some((cid_m, v_m)) = menor_volta_na_fila(
            pool,
            &pessoa,
            no_id,
            &conta_atual.provedor,
            grupo_atual,
            modelo_ef,
            agora,
        )
        .await
        && v_m < melhor_volta
    {
        melhor_conta = cid_m;
        melhor_volta = v_m;
    }

    let _ = criar_espera_limite(
        srv,
        &pessoa,
        Some(sessao_id),
        None,
        &conta_atual.provedor,
        &melhor_conta,
        grupo_atual,
        motivo_limite,
        modelo_esp.as_deref(),
        melhor_volta,
        agora,
    )
    .await;
    false
}

async fn resolver_conta_por_id(pool: &SqlitePool, conta_id: &str) -> Option<ContaLimiteInfo> {
    let row = sqlx::query(
        "SELECT conta_id, provedor, escopo_conta, dono_pessoa, apelido, estado_conta, ciclo \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    Some(ContaLimiteInfo {
        conta_id: row.try_get("conta_id").ok()?,
        provedor: row.try_get("provedor").ok()?,
        escopo_conta: row.try_get("escopo_conta").ok()?,
        dono_pessoa: row.try_get("dono_pessoa").ok().flatten(),
        apelido: row.try_get("apelido").ok()?,
        estado_conta: row.try_get("estado_conta").ok()?,
        ciclo: row.try_get("ciclo").ok()?,
    })
}

fn tipo_limite_de_motivo_parada(motivo: &str) -> &'static str {
    match motivo.trim() {
        "falta_login" => "falta_login",
        "verificacao_pendente" => "verificacao_pendente",
        "sem_licenca" => "sem_licenca",
        "credito_aparte" => "credito_aparte",
        "limitado_modelo" | "limite_modelo" => "limitado_modelo",
        _ => "limitado",
    }
}

/// Atualiza `agentes_contas_perfis.opcoes_json` com a lista `oferecidos` devolvida pelo motor em
/// `agente.opcao_indisponivel` (`recurso == "modelo"`), garantindo que seletores subsequentes não
/// roteiem modelos ausentes para esta conta.
async fn sincronizar_modelos_oferecidos_perfil(
    pool: &SqlitePool,
    conta_id: &str,
    no_id: &str,
    oferecidos: &[String],
) {
    if oferecidos.is_empty() {
        return;
    }
    let atual: Option<String> = sqlx::query_scalar(
        "SELECT opcoes_json FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2 LIMIT 1",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some(novo_json) = crate::modelos_descoberta::mesclar_modelos_oferecidos_em_opcoes_json(
        atual.as_deref(),
        oferecidos,
    )
    .filter(|s| s.len() <= 65_536) else {
        return;
    };
    let agora = util::agora_unix();
    let _ = sqlx::query(
        "UPDATE agentes_contas_perfis \
            SET opcoes_json = ?1, opcoes_medidas_em = ?2, atualizado_em = ?2 \
          WHERE conta_id = ?3 AND no_id = ?4 \
            AND estado_local != 'removendo' \
            AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
    )
    .bind(&novo_json)
    .bind(agora)
    .bind(conta_id)
    .bind(no_id)
    .execute(pool)
    .await;
}

/// Reage imediatamente a eventos `erro` vindos do nó:
/// - `sessao.interrompida_por_reinicio`: acorda a varredura de retomada para continuar o chat
///   automaticamente (soltando a fila parada por queda ou enviando continuação);
/// - `agente.opcao_indisponivel` para `recurso == "modelo"`: reconcilia `opcoes_json` do perfil
///   com os `oferecidos` reais e dispara failover automático para a fila nunca ficar parada.
pub async fn ao_evento_erro(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let dados = &ev["dados"];
    if dados["codigo"].as_str() == Some("sessao.interrompida_por_reinicio") {
        srv.agentes.acordar_esperas.notify_one();
        return;
    }
    if dados["codigo"].as_str() != Some("agente.opcao_indisponivel") {
        return;
    }
    let det = &dados["detalhes"];
    if det["recurso"].as_str() != Some("modelo") {
        return;
    }
    let Some(sessao_id) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = resolver_conta_do_evento_limite(pool, no_id, None, Some(sessao_id)).await
    else {
        return;
    };
    if conta.ciclo == "removendo" {
        return;
    }
    let oferecidos: Vec<String> = det["oferecidos"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !oferecidos.is_empty() {
        sincronizar_modelos_oferecidos_perfil(pool, &conta.conta_id, no_id, &oferecidos).await;
    }
    if !srv.agentes.pode_tentar_recuperacao_parada(sessao_id) {
        return;
    }
    srv.agentes.registrar_tentativa_recuperacao_parada(sessao_id);

    let sess = srv.banco.ler::<Value>(SESSOES, sessao_id).ok().flatten();
    let modelo = det["valor"]
        .as_str()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or_else(|| {
            sess.as_ref()
                .and_then(|s| s["modelo"].as_str())
                .map(str::trim)
                .filter(|m| !m.is_empty())
        })
        .map(str::to_owned);
    let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo.as_deref());
    let srv_f = srv.clone();
    let no_f = no_id.to_owned();
    let sid_f = sessao_id.to_owned();
    tokio::spawn(async move {
        let _ = aplicar_failover_ou_espera(
            &srv_f,
            &no_f,
            &sid_f,
            &conta,
            &grupo,
            "opcao_indisponivel",
            modelo.as_deref(),
            None,
        )
        .await;
    });
}

/// Aciona failover imediato quando uma sessão entra em `parada_no_limite` sem evento `limite`
/// no mesmo lote (ex.: `falta_login`, `verificacao_pendente` ou motor antigo que emitiu
/// `conta.estado` sem `sessao`).
pub async fn ao_sessao_estado(
    srv: &Arc<Srv>,
    no_id: &str,
    ev: &Value,
    sessoes_com_limite: &HashSet<&str>,
) {
    if ev["dados"]["estado"].as_str() != Some("parada_no_limite") {
        return;
    }
    let Some(sessao_id) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    if sessoes_com_limite.contains(sessao_id) {
        return;
    }
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = resolver_conta_do_evento_limite(pool, no_id, None, Some(sessao_id)).await
    else {
        return;
    };
    if conta.ciclo == "removendo" {
        return;
    }
    let sess = srv.banco.ler::<Value>(SESSOES, sessao_id).ok().flatten();
    let modelo = sess
        .as_ref()
        .and_then(|s| s["modelo"].as_str())
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned);
    let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo.as_deref());
    let motivo_raw = ev["dados"]["motivo"].as_str().unwrap_or("");
    let tipo_lim = tipo_limite_de_motivo_parada(motivo_raw).to_owned();
    let srv_f = srv.clone();
    let no_f = no_id.to_owned();
    let sid_f = sessao_id.to_owned();
    tokio::spawn(async move {
        let _ = aplicar_failover_ou_espera(
            &srv_f,
            &no_f,
            &sid_f,
            &conta,
            &grupo,
            &tipo_lim,
            modelo.as_deref(),
            None,
        )
        .await;
    });
}

/// Quando `conta.estado` marca uma conta como indisponível (`falta_login`, `verificacao_pendente`),
/// migra imediatamente `sessao_ev` (se houver) e quaisquer sessões dessa conta já em
/// `parada_no_limite` neste nó para a próxima conta saudável da fila ou lista de reserva.
pub async fn disparar_failover_conta_indisponivel(
    srv: &Arc<Srv>,
    no_id: &str,
    conta_id: &str,
    sessao_ev: Option<&str>,
    motivo: &str,
) {
    if !srv.conectado(no_id) || srv.desligando.load(Ordering::SeqCst) {
        return;
    }
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = resolver_conta_por_id(pool, conta_id).await else {
        return;
    };
    if conta.ciclo == "removendo" {
        return;
    }

    let mut alvos: Vec<String> = Vec::new();
    if let Some(sid) = sessao_ev.filter(|s| util::id_valido(s)) {
        alvos.push(sid.to_owned());
    }
    let paradas: Vec<String> = sqlx::query_scalar(
        "SELECT ac.sessao_id \
           FROM agentes_contas_conversas ac \
           JOIN servico_sessoes ss ON ss.sessao_id = ac.sessao_id \
          WHERE ac.conta_id = ?1 AND ac.no_id = ?2 \
            AND ss.no_id = ?2 AND ss.estado = 'parada_no_limite' \
          ORDER BY ss.atualizado_em DESC LIMIT 16",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for sid in paradas {
        if util::id_valido(&sid) && !alvos.iter().any(|x| x == &sid) {
            alvos.push(sid);
        }
    }
    if alvos.is_empty() {
        return;
    }

    let srv_f = srv.clone();
    let no_f = no_id.to_owned();
    let motivo_f = motivo.to_owned();
    tokio::spawn(async move {
        for sid in alvos {
            let sess = srv_f.banco.ler::<Value>(SESSOES, &sid).ok().flatten();
            let modelo = sess
                .as_ref()
                .and_then(|s| s["modelo"].as_str())
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_owned);
            let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo.as_deref());
            let _ = aplicar_failover_ou_espera(
                &srv_f,
                &no_f,
                &sid,
                &conta,
                &grupo,
                &motivo_f,
                modelo.as_deref(),
                None,
            )
            .await;
        }
    });
}

/// Aviso no sino: a rotina parou no limite e não trocou para agente sem rotina; espera a cota.
async fn avisar_rotina_esperando_cota(
    srv: &Arc<Srv>,
    pessoa: &str,
    sessao_id: &str,
    provedor: &str,
    pulados: &[String],
    tipo_limite: &str,
) {
    let nao_trocou = if pulados.is_empty() {
        String::new()
    } else {
        format!(
            " Não trocou para {} porque esse agente não roda rotina.",
            pulados.join(", ")
        )
    };
    let espera = if tipo_limite == "credito_aparte" {
        "Precisa de crédito ou de outra conta desse agente para seguir."
    } else {
        "Ela segue sozinha quando a cota voltar."
    };
    emitir_aviso_dedup(
        srv,
        pessoa,
        "limite",
        sessao_id,
        &format!("rotina_espera_cota:{sessao_id}"),
        "atencao",
        "Rotina esperando a cota do agente",
        &format!(
            "A conversa de rotina bateu o limite em {provedor} e ficou esperando.{nao_trocou} {espera}"
        ),
        "/config/agentes",
        3600,
    )
    .await;
}

#[derive(Debug, Clone)]
struct CandidataFila {
    conta_id: String,
    perfil_nome: String,
    tipo: String,
    metricas: MetricasCotaOrdenacao,
}

#[allow(clippy::too_many_arguments)]
async fn filtrar_candidatas_fila_rows(
    pool: &SqlitePool,
    rows: Vec<sqlx::sqlite::SqliteRow>,
    provedor: &str,
    modelo_alvo: Option<&str>,
    ja_tentadas: &HashSet<String>,
    visto: &mut HashSet<String>,
    agora: i64,
    posicao_padrao: i64,
) -> Vec<CandidataFila> {
    let mut candidatas = Vec::new();
    for r in rows {
        let Ok(cid) = r.try_get::<String, _>("conta_id") else {
            continue;
        };
        if conta_ja_tentada_para_modelo(ja_tentadas, &cid, modelo_alvo) || !visto.insert(cid.clone()) {
            continue;
        }
        let posicao: i64 = r.try_get("posicao").unwrap_or(posicao_padrao);
        let tipo: String = r.try_get("tipo").unwrap_or_default();
        let perfil_nome: Option<String> = r.try_get("perfil_nome").ok().flatten();
        let estado_local: Option<String> = r.try_get("estado_local").ok().flatten();
        let opcoes_json: Option<String> = r.try_get("opcoes_json").ok().flatten();

        // M2 (revisão R1): `chave_api` sem perfil prévio materializa sob demanda no nó.
        let pnome = if let Some(pn) = perfil_nome {
            if estado_local.as_deref() != Some("pronto") {
                continue;
            }
            pn
        } else if tipo == "sem_conta" {
            nome_perfil_sem_conta(provedor)
        } else if tipo == "chave_api" {
            nome_perfil_para_conta(&cid)
        } else {
            continue;
        };

        if let Some(m_id) = modelo_alvo
            && !crate::modelos_descoberta::perfil_oferece_modelo(
                opcoes_json.as_deref(),
                provedor,
                m_id,
            )
        {
            continue;
        }

        let est_grupo: Option<String> = r.try_get("estado_grupo").ok().flatten();
        let volta_ef: Option<i64> = r.try_get("volta_efetiva_em").ok().flatten();
        let grupo_livre = match est_grupo.as_deref() {
            None | Some("livre") | Some("aviso_80") => true,
            Some("limitado_5h") | Some("limitado_semanal") => volta_ef.is_some_and(|v| v <= agora),
            _ => false,
        };
        if !grupo_livre {
            continue;
        }

        if let Some(m_id) = modelo_alvo
            && modelo_restrito_ativo(pool, &cid, m_id, agora).await
        {
            continue;
        }

        let u5: f64 = r.try_get("uso_5h_pct").unwrap_or(0.0);
        let v5: Option<i64> = r.try_get("volta_5h_em").ok().flatten();
        let us: f64 = r.try_get("uso_semanal_pct").unwrap_or(0.0);
        let vs: Option<i64> = r.try_get("volta_semanal_em").ok().flatten();
        candidatas.push(CandidataFila {
            conta_id: cid,
            perfil_nome: pnome,
            tipo,
            metricas: MetricasCotaOrdenacao {
                uso_5h_pct: u5,
                volta_5h_em: v5,
                uso_semanal_pct: us,
                volta_semanal_em: vs,
                posicao,
            },
        });
    }
    candidatas
}

#[allow(clippy::too_many_arguments)]
async fn listar_contas_fila_livres(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    grupo_cota: &str,
    modelo_alvo: Option<&str>,
    ja_tentadas: &HashSet<String>,
    estrategia: EstrategiaFila,
    agora: i64,
) -> Vec<CandidataFila> {
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return Vec::new();
    }

    let rows_explicitas = sqlx::query(
        "SELECT fi.conta_id, fi.posicao, c.tipo, c.estado_conta, c.ciclo, \
                f.perfil_nome, f.estado_local, f.opcoes_json, \
                q.estado_grupo, q.uso_5h_pct, q.volta_5h_em, \
                q.uso_semanal_pct, q.volta_semanal_em, q.volta_efetiva_em \
           FROM agentes_fila_itens fi \
           JOIN agentes_contas_alcance v ON v.pessoa = fi.pessoa AND v.conta_id = fi.conta_id \
           JOIN agentes_contas c ON c.conta_id = fi.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?3 \
           LEFT JOIN agentes_cotas_estado q \
             ON q.provedor = c.provedor AND q.conta_id = c.conta_id AND q.grupo_cota = ?4 \
            AND q.escopo_conta = c.escopo_conta AND q.dono_pessoa IS c.dono_pessoa \
          WHERE fi.pessoa = ?1 AND fi.entra = 1 AND c.provedor = ?2 \
            AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_provedores_nos pn \
                 WHERE pn.no_id = ?3 AND pn.provedor = c.provedor AND pn.estado = 'desligado' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM nos_usuarios_so n \
                 WHERE n.no_id = ?3 AND n.revogado_em IS NOT NULL \
            ) \
          ORDER BY fi.posicao ASC",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(no_id)
    .bind(grupo_cota)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    // Contas de assinatura elegíveis sem linha em `agentes_fila_itens` entram automaticamente
    // após as explícitas (`entra = 0` continua bloqueado; `chave_api` nunca entra sem `entra = 1`).
    let rows_auto = sqlx::query(
        "SELECT c.conta_id, 1000000 AS posicao, c.tipo, c.estado_conta, c.ciclo, \
                f.perfil_nome, f.estado_local, f.opcoes_json, \
                q.estado_grupo, q.uso_5h_pct, q.volta_5h_em, \
                q.uso_semanal_pct, q.volta_semanal_em, q.volta_efetiva_em \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
           JOIN agentes_contas_perfis f \
             ON f.conta_id = c.conta_id AND f.no_id = ?3 AND f.estado_local = 'pronto' \
           LEFT JOIN agentes_cotas_estado q \
             ON q.provedor = c.provedor AND q.conta_id = c.conta_id AND q.grupo_cota = ?4 \
            AND q.escopo_conta = c.escopo_conta AND q.dono_pessoa IS c.dono_pessoa \
          WHERE v.pessoa = ?1 AND c.provedor = ?2 \
            AND c.tipo IN ('login_assinatura', 'token_longo') \
            AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_fila_itens fi2 \
                 WHERE fi2.pessoa = ?1 AND fi2.conta_id = c.conta_id \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_provedores_nos pn \
                 WHERE pn.no_id = ?3 AND pn.provedor = c.provedor AND pn.estado = 'desligado' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM nos_usuarios_so n \
                 WHERE n.no_id = ?3 AND n.revogado_em IS NOT NULL \
            ) \
          ORDER BY c.prioridade ASC, c.criada_em ASC, c.conta_id ASC",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(no_id)
    .bind(grupo_cota)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut visto = HashSet::new();
    let mut candidatas = filtrar_candidatas_fila_rows(
        pool,
        rows_explicitas,
        provedor,
        modelo_alvo,
        ja_tentadas,
        &mut visto,
        agora,
        999,
    )
    .await;
    candidatas.sort_by(|a, b| {
        comparar_por_estrategia(
            estrategia,
            &a.metricas,
            &a.conta_id,
            &b.metricas,
            &b.conta_id,
            agora,
        )
    });

    let mut automaticas = filtrar_candidatas_fila_rows(
        pool,
        rows_auto,
        provedor,
        modelo_alvo,
        ja_tentadas,
        &mut visto,
        agora,
        1_000_000,
    )
    .await;
    automaticas.sort_by(|a, b| {
        comparar_por_estrategia(
            estrategia,
            &a.metricas,
            &a.conta_id,
            &b.metricas,
            &b.conta_id,
            agora,
        )
    });
    candidatas.extend(automaticas);
    candidatas
}

#[allow(clippy::too_many_arguments)]
async fn conta_elegivel_e_livre_para_modelo(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    modelo_opt: Option<&str>,
    agora: i64,
) -> bool {
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return false;
    }

    type ElegivelCotaRow = (
        String,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
    );
    let ok_sel: Option<ElegivelCotaRow> = sqlx::query_as(
        "SELECT c.tipo, f.estado_local, q.estado_grupo, q.volta_efetiva_em, f.opcoes_json \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?3 \
           LEFT JOIN agentes_cotas_estado q \
             ON q.provedor = c.provedor AND q.conta_id = c.conta_id AND q.grupo_cota = ?4 \
            AND q.escopo_conta = c.escopo_conta AND q.dono_pessoa IS c.dono_pessoa \
          WHERE v.pessoa = ?1 AND c.conta_id = ?2 AND c.provedor = ?5 \
            AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_provedores_nos pn \
                 WHERE pn.no_id = ?3 AND pn.provedor = c.provedor AND pn.estado = 'desligado' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM nos_usuarios_so n \
                 WHERE n.no_id = ?3 AND n.revogado_em IS NOT NULL \
            )",
    )
    .bind(pessoa)
    .bind(conta_id)
    .bind(no_id)
    .bind(grupo_cota)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some((tipo, estado_local, est_grupo, volta_ef, opcoes_json)) = ok_sel else {
        return false;
    };
    let perfil_ok = match tipo.as_str() {
        "sem_conta" => true,
        "chave_api" => estado_local.is_none() || estado_local.as_deref() == Some("pronto"),
        _ => estado_local.as_deref() == Some("pronto"),
    };
    if !perfil_ok {
        return false;
    }
    if let Some(m_id) = modelo_opt
        && !crate::modelos_descoberta::perfil_oferece_modelo(
            opcoes_json.as_deref(),
            provedor,
            m_id,
        )
    {
        return false;
    }
    let grupo_livre = match est_grupo.as_deref() {
        None | Some("livre") | Some("aviso_80") => true,
        Some("limitado_5h") | Some("limitado_semanal") => volta_ef.is_some_and(|v| v <= agora),
        _ => false,
    };
    if !grupo_livre {
        return false;
    }
    if let Some(m_id) = modelo_opt
        && modelo_restrito_ativo(pool, conta_id, m_id, agora).await
    {
        return false;
    }
    true
}

pub async fn modelo_restrito_ativo(
    pool: &SqlitePool,
    conta_id: &str,
    modelo: &str,
    agora: i64,
) -> bool {
    let corte_credito = agora.saturating_sub(TTL_CREDITO_APARTE_S);
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_modelos_restricoes \
          WHERE conta_id = ?1 AND modelo = ?2 \
            AND ((motivo = 'credito_aparte' AND medido_em > ?3) \
              OR (motivo = 'limitado_modelo' AND volta_em > ?4)) \
          LIMIT 1",
    )
    .bind(conta_id)
    .bind(modelo)
    .bind(corte_credito)
    .bind(agora)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
}

async fn menor_volta_na_fila(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    grupo_cota: &str,
    modelo_opt: Option<&str>,
    agora: i64,
) -> Option<(String, i64)> {
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return None;
    }
    let rows: Vec<(String, i64, Option<String>)> = sqlx::query_as(
        "SELECT c.conta_id, q.volta_efetiva_em, f.opcoes_json \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
           LEFT JOIN agentes_fila_itens fi ON fi.pessoa = v.pessoa AND fi.conta_id = c.conta_id \
           JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?3 AND f.estado_local = 'pronto' \
           JOIN agentes_cotas_estado q \
             ON q.provedor = c.provedor AND q.conta_id = c.conta_id AND q.grupo_cota = ?4 \
            AND q.escopo_conta = c.escopo_conta AND q.dono_pessoa IS c.dono_pessoa \
          WHERE v.pessoa = ?1 AND c.provedor = ?2 \
            AND c.estado_conta = 'ativa' AND c.ciclo = 'vigente' \
            AND ( \
                fi.entra = 1 \
                OR (fi.conta_id IS NULL AND c.tipo IN ('login_assinatura', 'token_longo')) \
            ) \
            AND q.volta_efetiva_em IS NOT NULL AND q.volta_efetiva_em > ?5 \
            AND NOT EXISTS ( \
                SELECT 1 FROM agentes_provedores_nos pn \
                 WHERE pn.no_id = ?3 AND pn.provedor = c.provedor AND pn.estado = 'desligado' \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM nos_usuarios_so n \
                 WHERE n.no_id = ?3 AND n.revogado_em IS NOT NULL \
            ) \
          ORDER BY q.volta_efetiva_em ASC, COALESCE(fi.posicao, 1000000) ASC, c.prioridade ASC, c.criada_em ASC LIMIT 16",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(no_id)
    .bind(grupo_cota)
    .bind(agora)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    rows.into_iter().find_map(|(cid, volta, opcoes_json)| {
        let oferece = modelo_opt.is_none_or(|m| {
            crate::modelos_descoberta::perfil_oferece_modelo(opcoes_json.as_deref(), provedor, m)
        });
        oferece.then_some((cid, volta))
    })
}

#[allow(clippy::too_many_arguments)]
async fn executar_troca_perfil_failover(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    pessoa: &str,
    provedor: &str,
    de_conta_id: &str,
    cand: &CandidataFila,
    grupo_cota: &str,
    modelo_opt: Option<&str>,
    esforco_opt: Option<&str>,
    motivo: &str,
) -> bool {
    if !srv.conectado(no_id) {
        return false;
    }
    // M2 + C3 + C2-R2: materializa `chave_api` ou `sem_conta` sob demanda se necessário e segura guarda RAII.
    let perfil_ef = if cand.tipo == "chave_api" {
        match assegurar_perfil_chave_api_no_no(srv, no_id, provedor, &cand.conta_id, pessoa).await {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else if cand.tipo == "sem_conta" {
        match assegurar_perfil_sem_conta_no_no(srv, no_id, provedor, &cand.conta_id, pessoa).await {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else {
        cand.perfil_nome.clone()
    };
    let _guarda_chave = if cand.tipo == "chave_api" {
        Some(GuardaAberturaChaveEmVoo::entrar(
            srv.agentes.clone(),
            no_id,
            &perfil_ef,
            &cand.conta_id,
            pessoa,
        ))
    } else {
        None
    };
    let resp = encaminhar_no(
        srv,
        no_id,
        "sessao.trocar_perfil",
        json!({ "sessao": sessao_id, "perfil": perfil_ef }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
    )
    .await;
    drop(_guarda_chave);
    let ok = matches!(resp, Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true);
    if !ok {
        return false;
    }
    let sessao_acp_renovada = matches!(
        resp,
        Ok(crate::comandos::Resultado::Resposta(ref v)) if resultado_troca_renovou_acp(v)
    );

    let _ = srv.agentes.marcar_e_listar_tentadas_parada(
        sessao_id,
        &chave_tentativa_failover(&cand.conta_id, modelo_opt),
    );
    let _ = registrar_conta_da_conversa(
        srv,
        sessao_id,
        pessoa,
        no_id,
        provedor,
        &cand.conta_id,
        "contingencia",
    )
    .await;

    let sid_p = sessao_id.to_owned();
    let perf_p = perfil_ef.clone();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_p)? {
            s["perfil"] = json!(perf_p);
            banco::gravar(tx, SESSOES, &sid_p, &s)?;
        }
        Ok(())
    });

    let mut esforco_ef = normalizar_esforco_para_agente(provedor, esforco_opt);
    if modelo_opt.is_some() || esforco_ef.is_some() {
        let mut d_def = json!({ "sessao": sessao_id });
        if let Some(m) = modelo_opt {
            d_def["modelo"] = json!(m);
        }
        if let Some(ref ef) = esforco_ef {
            d_def["esforco"] = json!(ef);
        }
        let mut r_def = encaminhar_no(
            srv,
            no_id,
            "sessao.definir",
            d_def,
            Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
        )
        .await;
        if let Ok(crate::comandos::Resultado::Resposta(ref v)) = r_def
            && v["ok"] != true
            && let Some((rec, ofer)) = extrair_opcao_indisponivel(v)
        {
            if rec == "modelo" {
                sincronizar_modelos_oferecidos_perfil(
                    srv.banco.pool_nucleo(),
                    &cand.conta_id,
                    no_id,
                    &ofer,
                )
                .await;
                return false;
            }
            if rec == "esforco" {
                esforco_ef = esforco_ef
                    .as_deref()
                    .and_then(|des| escolher_esforco_oferecido(des, &ofer));
                if modelo_opt.is_some() || esforco_ef.is_some() {
                    let mut d_retry = json!({ "sessao": sessao_id });
                    if let Some(m) = modelo_opt {
                        d_retry["modelo"] = json!(m);
                    }
                    if let Some(ref ef) = esforco_ef {
                        d_retry["esforco"] = json!(ef);
                    }
                    r_def = encaminhar_no(
                        srv,
                        no_id,
                        "sessao.definir",
                        d_retry,
                        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
                    )
                    .await;
                }
            }
        }
        if matches!(r_def, Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true) {
            // B4 (revisão R1): atualiza `SESSOES[sessao]["modelo"]` imediatamente após `sessao.definir`.
            let sid_m = sessao_id.to_owned();
            let mod_m = modelo_opt.map(str::to_owned);
            let esf_m = esforco_ef.clone();
            let _ = srv.banco.transacao(move |tx| {
                if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_m)? {
                    if let Some(ref m) = mod_m {
                        s["modelo"] = json!(m);
                    }
                    if let Some(ref ef) = esf_m {
                        s["esforco"] = json!(ef);
                    }
                    banco::gravar(tx, SESSOES, &sid_m, &s)?;
                }
                Ok(())
            });
        } else if modelo_opt.is_some() {
            return false;
        }
    }

    let mut ev_dados = json!({
        "sessao_id": sessao_id,
        "provedor": provedor,
        "de_conta_id": de_conta_id,
        "para_conta_id": cand.conta_id,
        "conta_id": cand.conta_id,
        "grupo_cota": grupo_cota,
        "estado_grupo": "livre",
        "motivo": motivo,
    });
    if let Some(m) = modelo_opt {
        ev_dados["modelo"] = json!(m);
    }
    // M2 (reservas de modelo): registro na conversa e aviso, depois de soltar a trava.
    crate::reserva_modelos::ao_aplicar_troca(srv, &ev_dados, no_id);
    srv.avisar_persistido("limite.troca_aplicada", ev_dados, pessoa, no_id);
    let texto_retomada = if sessao_acp_renovada {
        Some(
            montar_contexto_continuidade_failover(
                srv, sessao_id, no_id, provedor, provedor, modelo_opt,
            )
            .await,
        )
    } else {
        None
    };
    let retomou = retomar_turno_pos_failover_com_chave(
        srv,
        no_id,
        sessao_id,
        texto_retomada.as_deref(),
        None,
    )
    .await;
    if sessao_acp_renovada && !retomou {
        let sid_c = sessao_id.to_owned();
        let prov_c = provedor.to_owned();
        let perf_c = perfil_ef.clone();
        let mot_c = motivo.to_owned();
        let _ = srv.banco.transacao(move |tx| {
            if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_c)? {
                marcar_continuidade_pendente_em_sessao(&mut s, &prov_c, None, &perf_c, &mot_c);
                banco::gravar(tx, SESSOES, &sid_c, &s)?;
            }
            Ok(())
        });
    }
    true
}

/// P-2: resposta do motor ao `fila.soltar` com `automatico: true` quando a fila estava parada
/// de propósito (a pessoa parou, freio contra laço, anfitrião vivo não adotado, ou sessão
/// anterior ao motivo): `situacao: "parada"`. A sessão saiu do limite, mas a fila segue como
/// a pessoa deixou, e quem chamou não manda mais nada à conversa.
pub(crate) fn fila_seguiu_parada(resultado: &Value) -> bool {
    resultado["situacao"].as_str() == Some("parada")
}

/// Limpa `estado = "erro"` para `"livre"` antes de retomar uma sessão pós-failover, permitindo
/// que o nó emita credencial MCP (`ferramentas::emitir`) ao acordar o turno, sem jamais tocar em
/// sessões `"fechada"`/`"encerrada"`. Devolve `Some(ultimo_evento_id)` se a transição ocorreu.
fn preparar_retomada_erro_failover(
    srv: &Srv,
    no_id: &str,
    sessao_id: &str,
) -> Option<Option<Value>> {
    let sid = sessao_id.to_owned();
    let nid = no_id.to_owned();
    srv.banco
        .transacao(move |tx| {
            let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &sid)? else {
                return Ok(None);
            };
            if cur["no"] != nid.as_str() || cur["estado"].as_str() != Some("erro") {
                return Ok(None);
            }
            let ult = cur.get("ultimo_evento_id").cloned();
            cur["estado"] = json!("livre");
            banco::gravar(tx, SESSOES, &sid, &cur)?;
            Ok(Some(ult))
        })
        .ok()
        .flatten()
}

fn restaurar_erro_failover_se_nao_avancou(
    srv: &Srv,
    no_id: &str,
    sessao_id: &str,
    retomada: Option<Option<Value>>,
) {
    let Some(ultimo_antes) = retomada else {
        return;
    };
    let sid = sessao_id.to_owned();
    let nid = no_id.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        let Some(mut cur) = banco::ler::<Value>(tx, SESSOES, &sid)? else {
            return Ok(());
        };
        if cur["no"] == nid.as_str()
            && cur["estado"].as_str() == Some("livre")
            && cur.get("ultimo_evento_id") == ultimo_antes.as_ref()
        {
            cur["estado"] = json!("erro");
            banco::gravar(tx, SESSOES, &sid, &cur)?;
        }
        Ok(())
    });
}

async fn retomar_turno_pos_failover(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    texto_override: Option<&str>,
) {
    let _ = retomar_turno_pos_failover_com_chave(srv, no_id, sessao_id, texto_override, None).await;
}

async fn retomar_turno_pos_failover_com_chave(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    texto_override: Option<&str>,
    chave_envio: Option<&str>,
) -> bool {
    // Evita `ferramentas.credencial_indisponivel` ao acordar sessões que ficaram em `estado = "erro"`.
    let retomada_erro = preparar_retomada_erro_failover(srv, no_id, sessao_id);
    // P-2: quem solta aqui é o serviço, por conta própria (`automatico`). O motor não
    // desfaz a parada de propósito: só a pessoa solta o que ela parou.
    let r_soltar = encaminhar_no(
        srv,
        no_id,
        "fila.soltar",
        json!({ "sessao": sessao_id, "automatico": true }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(10)),
    )
    .await;
    let Ok(crate::comandos::Resultado::Resposta(ref v)) = r_soltar else {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    };
    if v["ok"] != true {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    }
    let res = &v["resultado"];
    if fila_seguiu_parada(res) {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    }
    let drenou_fila = res["retomou"].as_bool() == Some(true)
        || res["liberados"].as_u64().unwrap_or(0) > 0
        || res["soltos"].as_u64().unwrap_or(0) > 0
        || res["itens"].as_u64().unwrap_or(0) > 0
        || res["quantidade"].as_u64().unwrap_or(0) > 0;
    if drenou_fila {
        return true;
    }
    let texto = texto_override.unwrap_or("Continue de onde parou após troca automática no limite.");
    let payload = json!({
        "sessao": sessao_id,
        "origem": "aplicativo",
        "texto": texto,
    });
    let prazo = Duration::from_secs(srv.cfg.prazo_comando_s.min(20));
    let r_env = if let Some(chave) = chave_envio.filter(|k| !k.is_empty()) {
        crate::comandos::encaminhar(
            srv,
            no_id,
            "sessao.enviar",
            payload,
            Some(chave.to_owned()),
            prazo,
        )
        .await
    } else {
        encaminhar_no(srv, no_id, "sessao.enviar", payload, prazo).await
    };
    let aceito = matches!(
        r_env,
        Ok(crate::comandos::Resultado::Resposta(ref vr)) if vr["ok"] == true
    ) || matches!(r_env, Ok(crate::comandos::Resultado::EmAndamento { .. }));
    if !aceito {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
    }
    aceito
}

/// Solta a fila de uma sessão parada por queda (`parada_por = "queda"`) que já tem itens
/// aguardando, sem injetar texto sintético quando a fila estiver vazia. O motor só acata
/// `automatico: true` para paradas de queda, preservando `parada_por = "pessoa"`.
async fn soltar_fila_parada_por_queda(srv: &Arc<Srv>, no_id: &str, sessao_id: &str) -> bool {
    if crate::troca_agente::eh_sessao_hibernada(srv.banco.pool_nucleo(), sessao_id).await {
        return false;
    }
    let retomada_erro = preparar_retomada_erro_failover(srv, no_id, sessao_id);
    let r_soltar = encaminhar_no(
        srv,
        no_id,
        "fila.soltar",
        json!({ "sessao": sessao_id, "automatico": true }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(10)),
    )
    .await;
    let Ok(crate::comandos::Resultado::Resposta(ref v)) = r_soltar else {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    };
    if v["ok"] != true {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    }
    let res = &v["resultado"];
    if fila_seguiu_parada(res) {
        restaurar_erro_failover_se_nao_avancou(srv, no_id, sessao_id, retomada_erro);
        return false;
    }
    let drenou_fila = res["retomou"].as_bool() == Some(true)
        || res["liberados"].as_u64().unwrap_or(0) > 0
        || res["soltos"].as_u64().unwrap_or(0) > 0
        || res["itens"].as_u64().unwrap_or(0) > 0
        || res["quantidade"].as_u64().unwrap_or(0) > 0;
    if drenou_fila {
        crate::api::duvidas_guardadas_seguem(srv, sessao_id, "soltar", v).await;
    }
    drenou_fila
}

#[allow(clippy::too_many_arguments)]
async fn executar_troca_modelo_mesma_conta(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    pessoa: &str,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    modelo_opt: Option<&str>,
    esforco_opt: Option<&str>,
    motivo: &str,
) -> bool {
    let mut esforco_ef = normalizar_esforco_para_agente(provedor, esforco_opt);
    if !srv.conectado(no_id) || (modelo_opt.is_none() && esforco_ef.is_none()) {
        return false;
    }
    let mut d_def = json!({ "sessao": sessao_id });
    if let Some(m) = modelo_opt {
        d_def["modelo"] = json!(m);
    }
    if let Some(ref ef) = esforco_ef {
        d_def["esforco"] = json!(ef);
    }
    let mut resp = encaminhar_no(
        srv,
        no_id,
        "sessao.definir",
        d_def,
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await;
    if let Ok(crate::comandos::Resultado::Resposta(ref v)) = resp
        && v["ok"] != true
        && let Some((rec, ofer)) = extrair_opcao_indisponivel(v)
        && rec == "esforco"
    {
        esforco_ef = esforco_ef
            .as_deref()
            .and_then(|des| escolher_esforco_oferecido(des, &ofer));
        if modelo_opt.is_some() || esforco_ef.is_some() {
            let mut d_retry = json!({ "sessao": sessao_id });
            if let Some(m) = modelo_opt {
                d_retry["modelo"] = json!(m);
            }
            if let Some(ref ef) = esforco_ef {
                d_retry["esforco"] = json!(ef);
            }
            resp = encaminhar_no(
                srv,
                no_id,
                "sessao.definir",
                d_retry,
                Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
            )
            .await;
        }
    }
    let ok = matches!(resp, Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true);
    if !ok {
        return false;
    }

    // B4 (revisão R1): atualiza `SESSOES[sessao]["modelo"]` imediatamente após `sessao.definir`.
    let sid_m = sessao_id.to_owned();
    let mod_m = modelo_opt.map(str::to_owned);
    let esf_m = esforco_ef.clone();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_m)? {
            if let Some(ref m) = mod_m {
                s["modelo"] = json!(m);
            }
            if let Some(ref ef) = esf_m {
                s["esforco"] = json!(ef);
            }
            banco::gravar(tx, SESSOES, &sid_m, &s)?;
        }
        Ok(())
    });

    let mut ev_dados = json!({
        "sessao_id": sessao_id,
        "provedor": provedor,
        "de_conta_id": conta_id,
        "para_conta_id": conta_id,
        "conta_id": conta_id,
        "grupo_cota": grupo_cota,
        "estado_grupo": "livre",
        "motivo": motivo,
    });
    if let Some(m) = modelo_opt {
        ev_dados["modelo"] = json!(m);
    }
    // M2 (reservas de modelo): registro na conversa e aviso, depois de soltar a trava.
    crate::reserva_modelos::ao_aplicar_troca(srv, &ev_dados, no_id);
    srv.avisar_persistido("limite.troca_aplicada", ev_dados, pessoa, no_id);
    retomar_turno_pos_failover(srv, no_id, sessao_id, None).await;
    true
}

#[allow(clippy::too_many_arguments)]
async fn listar_candidatas_cross_agente(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    grupo_cota: &str,
    modelo_alvo: Option<&str>,
    ja_tentadas: &HashSet<String>,
    estrategia: EstrategiaFila,
    agora: i64,
) -> Vec<CandidataFila> {
    let na_fila: Vec<CandidataFila> = listar_contas_fila_livres(
        pool,
        pessoa,
        no_id,
        provedor,
        grupo_cota,
        modelo_alvo,
        ja_tentadas,
        estrategia,
        agora,
    )
    .await
    .into_iter()
    .filter(|c| c.tipo != "sem_conta")
    .collect();
    if !na_fila.is_empty() {
        return na_fila;
    }
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return Vec::new();
    }
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT c.conta_id, c.tipo, f.perfil_nome \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?3 \
          WHERE v.pessoa = ?1 AND c.provedor = ?2 \
            AND c.estado_conta = 'ativa' AND c.pausada = 0 AND c.ciclo = 'vigente' \
            AND c.tipo != 'sem_conta' \
            AND (c.escopo_conta != 'pessoal' OR c.dono_pessoa = ?1) \
          ORDER BY c.prioridade ASC, c.criada_em ASC, c.conta_id ASC",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(no_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut saida = Vec::new();
    for (idx, (cid, tipo, perfil_nome)) in rows.into_iter().enumerate() {
        if conta_ja_tentada_para_modelo(ja_tentadas, &cid, modelo_alvo) {
            continue;
        }
        if !conta_elegivel_e_livre_para_modelo(
            pool,
            pessoa,
            no_id,
            provedor,
            &cid,
            grupo_cota,
            modelo_alvo,
            agora,
        )
        .await
        {
            continue;
        }
        let pnome = match perfil_nome {
            Some(p) if !p.is_empty() => p,
            _ if tipo == "sem_conta" => nome_perfil_sem_conta(provedor),
            _ => nome_perfil_para_conta(&cid),
        };
        saida.push(CandidataFila {
            conta_id: cid,
            perfil_nome: pnome,
            tipo,
            metricas: MetricasCotaOrdenacao {
                uso_5h_pct: 0.0,
                volta_5h_em: None,
                uso_semanal_pct: 0.0,
                volta_semanal_em: None,
                posicao: idx as i64,
            },
        });
    }
    saida
}

async fn ler_apelido_conta_failover(pool: &SqlitePool, conta_id: &str) -> String {
    if conta_id.is_empty() {
        return String::new();
    }
    sqlx::query_scalar::<_, String>("SELECT apelido FROM agentes_contas WHERE conta_id = ?1")
        .bind(conta_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Item pendente lido da cópia da fila de uma sessão antes da troca para outro agente.
#[derive(Debug, Clone)]
struct ItemFilaContinuidade {
    item_id: Option<String>,
    origem: String,
    texto: String,
    anexos: usize,
    numero_msg: Option<String>,
}

/// Texto de abertura da nova sessão na troca para outro agente + recibo dos itens da fila
/// levados inteiros e dos omitidos por limite de tamanho.
#[derive(Debug, Clone, Default)]
struct ContinuidadeComFila {
    texto: String,
    #[cfg_attr(not(test), allow(dead_code))]
    itens_levados: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    itens_omitidos: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    total_itens: usize,
}

fn cortar_bytes_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut fim = max_bytes;
    while fim > 0 && !s.is_char_boundary(fim) {
        fim -= 1;
    }
    &s[..fim]
}

fn rotulo_origem_fila(origem: &str) -> String {
    match origem.trim() {
        "pessoa" => "pessoa".to_owned(),
        "colega" => "colega (não é palavra de uma pessoa)".to_owned(),
        "rotina" => "rotina (não é palavra de uma pessoa)".to_owned(),
        "aplicativo" => "aplicativo (não é palavra de uma pessoa)".to_owned(),
        "" => "desconhecida (não é palavra de uma pessoa)".to_owned(),
        outra => format!("{outra} (não é palavra de uma pessoa)"),
    }
}

/// Extrai a primeira referência numerada conhecida do texto de uma mensagem da fila
/// (`dúvida #102833`, `mensagem #106351`, `repasse #106432`, `agendado #…`, `pedido #…`, ou `#N`).
fn extrair_numero_mensagem(texto: &str) -> Option<String> {
    let lower = texto.to_lowercase();
    let padroes: &[(&str, &str)] = &[
        ("dúvida #", "dúvida #"),
        ("duvida #", "dúvida #"),
        ("repasse #", "repasse #"),
        ("mensagem #", "mensagem #"),
        ("sub chat #", "sub chat #"),
        ("agendado #", "agendado #"),
        ("entrega #", "entrega #"),
        ("orquestrador #", "pedido #"),
    ];
    for &(agulha, rotulo) in padroes {
        if let Some(pos) = lower.find(agulha) {
            let resto = &lower[pos + agulha.len()..];
            let digitos: String = resto.chars().take_while(char::is_ascii_digit).collect();
            if !digitos.is_empty() {
                return Some(format!("{rotulo}{digitos}"));
            }
        }
    }
    let bytes = texto.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' {
            let digitos: String = texto[idx + 1..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if digitos.len() >= 2 {
                return Some(format!("#{digitos}"));
            }
        }
    }
    None
}

/// Lê os itens pendentes da cópia da fila de `sess_old` (nas duas formas do `fila.mudou`),
/// preservando a ordem exata da fila (`posicao`, com desempate pela ordem do array).
fn extrair_itens_fila_sessao(sess_old: &Value) -> Vec<ItemFilaContinuidade> {
    let Some(arr) = sess_old["fila"]["itens"]
        .as_array()
        .or_else(|| sess_old["fila"]["fila"]["itens"].as_array())
    else {
        return Vec::new();
    };
    let mut ordenados: Vec<(u64, usize, &Value)> = arr
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let pos = v["posicao"].as_u64().unwrap_or(u64::MAX);
            (pos, i, v)
        })
        .collect();
    ordenados.sort_by_key(|(pos, i, _)| (*pos, *i));

    let mut out = Vec::with_capacity(ordenados.len());
    for (_, _, v) in ordenados {
        let item_id = v["item"]
            .as_str()
            .or_else(|| v["id"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let origem = v["origem"].as_str().unwrap_or_default().trim().to_owned();
        let texto = v["texto"].as_str().unwrap_or_default().to_owned();
        let anexos = v["anexos"].as_array().map_or(0, Vec::len);
        if texto.is_empty() && anexos == 0 && item_id.is_none() {
            continue;
        }
        let numero_msg = extrair_numero_mensagem(&texto);
        out.push(ItemFilaContinuidade {
            item_id,
            origem,
            texto,
            anexos,
            numero_msg,
        });
    }
    out
}

/// Compõe o texto de continuidade respeitando rigorosamente `teto_bytes`: inclui os itens da fila
/// na ordem, cada um rotulado com a origem, e cita explicitamente (com número/posição/id) qualquer
/// item que não couber no limite de bytes.
fn compor_continuidade_com_fila(
    cab: &str,
    resumo: &str,
    destaque_pedido: Option<&str>,
    rodape: &str,
    itens: &[ItemFilaContinuidade],
    teto_bytes: usize,
) -> ContinuidadeComFila {
    let juntar_base = |res: &str, ped: Option<&str>, meio: Option<&str>, fim: &str| -> String {
        let mut partes: Vec<String> = Vec::with_capacity(5);
        partes.push(cab.to_owned());
        if !res.is_empty() {
            partes.push(format!("Contexto recente da conversa anterior:\n{res}"));
        }
        if let Some(p) = ped.filter(|s| !s.is_empty()) {
            partes.push(p.to_owned());
        }
        if let Some(m) = meio.filter(|s| !s.is_empty()) {
            partes.push(m.to_owned());
        }
        partes.push(fim.to_owned());
        partes.join("\n\n")
    };

    if itens.is_empty() {
        let mut texto = juntar_base(resumo, destaque_pedido, None, rodape);
        if texto.len() > teto_bytes {
            texto = cortar_bytes_utf8(&texto, teto_bytes).to_owned();
        }
        return ContinuidadeComFila {
            texto,
            itens_levados: Vec::new(),
            itens_omitidos: Vec::new(),
            total_itens: 0,
        };
    }

    let total = itens.len();
    let rodape_fila = format!(
        "{rodape} Atenda na ordem as mensagens da fila acima, respeitando a origem de cada uma."
    );
    let cab_fila = format!(
        "Mensagens que aguardavam na fila da sessão anterior ({total}, na ordem; respeite a origem de cada uma):"
    );

    // Garante orçamento útil para a fila caso `teto_bytes` seja apertado: preserva cabeçalho e
    // rodapé e reduz primeiro o histórico antigo, nunca deixando a fila sem espaço.
    let fixo_min = cab.len() + cab_fila.len() + rodape_fila.len() + 8;
    let mut res_usado = resumo.to_owned();
    let mut ped_usado = destaque_pedido.map(str::to_owned);
    let reserva_min_fila = 512usize.min(teto_bytes.saturating_sub(fixo_min));
    let mut overhead = juntar_base(
        &res_usado,
        ped_usado.as_deref(),
        Some(&cab_fila),
        &rodape_fila,
    )
    .len();
    if overhead + reserva_min_fila > teto_bytes {
        let alvo_ctx = teto_bytes.saturating_sub(fixo_min + reserva_min_fila);
        if ped_usado.as_deref().map_or(0, str::len) > alvo_ctx / 2 {
            ped_usado = ped_usado.map(|p| cortar_bytes_utf8(&p, alvo_ctx / 2).to_owned());
        }
        let sobra_res = alvo_ctx.saturating_sub(ped_usado.as_deref().map_or(0, str::len) + 64);
        if res_usado.len() > sobra_res {
            res_usado = cortar_bytes_utf8(&res_usado, sobra_res).to_owned();
        }
        overhead = juntar_base(
            &res_usado,
            ped_usado.as_deref(),
            Some(&cab_fila),
            &rodape_fila,
        )
        .len();
    }

    let orcamento_fila = teto_bytes.saturating_sub(overhead);
    let cab_omitidos =
        format!("Mensagens da fila que não couberam (limite de {teto_bytes} bytes):");
    const RESERVA_CAUDA_OMITIDOS: usize = 160;

    let mut blocos_preparados: Vec<(String, String)> = Vec::with_capacity(total);
    for (idx, it) in itens.iter().enumerate() {
        let pos = idx + 1;
        let rotulo = rotulo_origem_fila(&it.origem);
        let mut meta = format!("Fila {pos}/{total} · origem: {rotulo}");
        if let Some(ref num) = it.numero_msg {
            meta.push_str(&format!(" · {num}"));
        }
        if let Some(ref id) = it.item_id {
            meta.push_str(&format!(" · item {id}"));
        }
        if it.anexos > 0 {
            meta.push_str(&format!(" · {} anexo(s) não reenviado(s)", it.anexos));
        }
        let bloco = if it.texto.is_empty() {
            format!("[{meta}]")
        } else {
            format!("[{meta}]\n{}", it.texto)
        };
        let linha_omit = format!(
            "- Mensagem {pos}/{total} · origem: {rotulo}{}{} ({} bytes): não coube no limite de {teto_bytes} bytes.",
            it.numero_msg
                .as_deref()
                .map_or_else(String::new, |n| format!(" · {n}")),
            it.item_id
                .as_deref()
                .map_or_else(String::new, |id| format!(" · item {id}")),
            it.texto.len(),
        );
        blocos_preparados.push((bloco, linha_omit));
    }

    let mut incluidos: Vec<String> = Vec::new();
    let mut omitidos: Vec<(usize, String)> = Vec::new();
    let mut itens_levados: Vec<String> = Vec::new();
    let mut itens_omitidos: Vec<String> = Vec::new();
    let mut bytes_incluidos = 0usize;
    let mut bytes_omitidos_linhas = 0usize;

    for (idx, (bloco, linha_omit)) in blocos_preparados.iter().enumerate() {
        let it = &itens[idx];
        let pos = idx + 1;
        let extra_bloco = 2 + bloco.len();
        // Se restam itens após este, reservamos espaço para avisar se eles não couberem.
        let reserva_futuros = if idx + 1 < total {
            let soma_fut: usize = blocos_preparados[idx + 1..]
                .iter()
                .map(|(_, l)| l.len() + 1)
                .sum();
            let bloco_aviso_fut =
                cab_omitidos.len() + 3 + soma_fut.min(4_096) + RESERVA_CAUDA_OMITIDOS;
            if omitidos.is_empty() {
                bloco_aviso_fut
            } else {
                soma_fut.min(4_096) + RESERVA_CAUDA_OMITIDOS
            }
        } else {
            0
        };
        let custo_omit_atual = if omitidos.is_empty() {
            0
        } else {
            2 + cab_omitidos.len() + 1 + bytes_omitidos_linhas + RESERVA_CAUDA_OMITIDOS
        };
        if bytes_incluidos + extra_bloco + custo_omit_atual + reserva_futuros <= orcamento_fila {
            incluidos.push(bloco.clone());
            bytes_incluidos += extra_bloco;
            if let Some(ref id) = it.item_id {
                itens_levados.push(id.clone());
            }
        } else {
            omitidos.push((pos, linha_omit.clone()));
            bytes_omitidos_linhas += linha_omit.len() + 1;
            if let Some(ref id) = it.item_id {
                itens_omitidos.push(id.clone());
            }
        }
    }

    let mut secao_fila = cab_fila;
    for b in &incluidos {
        secao_fila.push_str("\n\n");
        secao_fila.push_str(b);
    }
    if !omitidos.is_empty() {
        let mut bloco_omit = format!("\n\n{cab_omitidos}");
        let max_bloco_omit = teto_bytes.saturating_sub(
            juntar_base(
                &res_usado,
                ped_usado.as_deref(),
                Some(&secao_fila),
                &rodape_fila,
            )
            .len(),
        );
        let mut mostradas = 0usize;
        for (i, (_, linha)) in omitidos.iter().enumerate() {
            let restam_depois = omitidos.len() - i - 1;
            let reserva_cauda = if restam_depois > 0 {
                RESERVA_CAUDA_OMITIDOS
            } else {
                0
            };
            if bloco_omit.len() + 1 + linha.len() + reserva_cauda <= max_bloco_omit {
                bloco_omit.push('\n');
                bloco_omit.push_str(linha);
                mostradas += 1;
            } else {
                let faltam = omitidos.len() - mostradas;
                let prim = omitidos[mostradas].0;
                let ult = omitidos[omitidos.len() - 1].0;
                let cauda = format!(
                    "\n- ... e mais {faltam} mensagem(ns) da fila (posições {prim} a {ult}) não couberam no limite de {teto_bytes} bytes."
                );
                if bloco_omit.len() + cauda.len() <= max_bloco_omit {
                    bloco_omit.push_str(&cauda);
                }
                break;
            }
        }
        if bloco_omit.len() <= max_bloco_omit {
            secao_fila.push_str(&bloco_omit);
        }
    }

    let mut texto = juntar_base(
        &res_usado,
        ped_usado.as_deref(),
        Some(&secao_fila),
        &rodape_fila,
    );
    if texto.len() > teto_bytes {
        texto = cortar_bytes_utf8(&texto, teto_bytes).to_owned();
    }
    ContinuidadeComFila {
        texto,
        itens_levados,
        itens_omitidos,
        total_itens: total,
    }
}

const CHAVE_CONTINUIDADE_PENDENTE: &str = "continuidade_pendente";
const ORCAMENTO_RESUMO_CONTINUIDADE_CHARS: usize = 14_000;
const TETO_BLOCO_CONTINUIDADE_CHARS: usize = 8_000;
const LIMITE_EVENTOS_CONTINUIDADE: i64 = 1_600;

/// Indica se a resposta de `sessao.trocar_perfil` renovou (ou exige nova) sessão interna ACP,
/// perdendo a memória volátil anterior do agente se o serviço não injetar o histórico recente.
pub(crate) fn resultado_troca_renovou_acp(v: &Value) -> bool {
    if v["resultado"]["sessao_acp_renovada"] == true || v["sessao_acp_renovada"] == true {
        return true;
    }
    let perfil_mudou = v["resultado"]["perfil_anterior"]
        .as_str()
        .zip(v["resultado"]["perfil_novo"].as_str())
        .is_none_or(|(a, b)| a != b);
    perfil_mudou && v["resultado"]["reiniciou_processo"].as_bool() == Some(false)
}

/// Registra na projeção durável `SESSOES[sessao_id]` que o próximo envio para esta sessão
/// precisa levar o contexto de continuidade do histórico recente (troca de conta com ACP nova).
pub(crate) fn marcar_continuidade_pendente_em_sessao(
    s: &mut Value,
    provedor: &str,
    perfil_anterior: Option<&str>,
    perfil_novo: &str,
    motivo: &str,
) {
    let anterior = perfil_anterior
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            s["perfil"]
                .as_str()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
        });
    s[CHAVE_CONTINUIDADE_PENDENTE] = json!({
        "provedor": provedor,
        "perfil_anterior": anterior,
        "perfil_novo": perfil_novo,
        "motivo": motivo,
        "criado_em": util::agora_unix(),
    });
}

/// Remove a marcação `continuidade_pendente` da sessão (chamar somente após o nó aceitar o envio).
pub(crate) fn limpar_continuidade_pendente_sessao(srv: &Srv, sessao_id: &str) {
    let sid = sessao_id.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid)?
            && s.as_object_mut()
                .is_some_and(|o| o.remove(CHAVE_CONTINUIDADE_PENDENTE).is_some())
        {
            banco::gravar(tx, SESSOES, &sid, &s)?;
        }
        Ok(())
    });
}

/// Encurta um bloco longo preservando início (~35%, assunto/título) e final (~65%, propostas
/// numeradas, perguntas e fechamento) para nunca decepar a cauda de respostas extensas.
fn resumir_bloco_cabeca_cauda(texto: &str, max_chars: usize) -> String {
    let total = texto.chars().count();
    if total <= max_chars || max_chars < 64 {
        return nucleo_arquivos_eventos::texto::cortar_chars(texto, max_chars, true);
    }
    const MARCADOR: &str = "\n[... trecho intermediário omitido ...]\n";
    let marcador_chars = MARCADOR.chars().count();
    let util = max_chars.saturating_sub(marcador_chars);
    let cabeca_n = (util * 35 / 100).max(1);
    let cauda_n = util.saturating_sub(cabeca_n).max(1);
    let cabeca: String = texto.chars().take(cabeca_n).collect();
    let cauda: String = texto.chars().skip(total.saturating_sub(cauda_n)).collect();
    format!("{cabeca}{MARCADOR}{cauda}")
}

/// Extrai o histórico recente (pedidos da pessoa e respostas do agente) de `eventos_consumo`
/// preservando a cauda das mensagens longas.
async fn coletar_historico_continuidade(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
) -> (String, Option<String>) {
    // Inclui tanto `mensagem.pedaco` (respostas do agente) quanto `turno.inicio` (mensagens reais
    // enviadas pela pessoa / colega / rotina em `dados.pedido.texto`), filtrando antes do LIMIT
    // para que centenas de eventos `ferramenta`/`uso` não apaguem o último pedido da pessoa.
    let linhas: Vec<String> = sqlx::query_scalar(
        "SELECT envelope_json FROM eventos_consumo \
          WHERE sessao_id = ?1 AND evento_id IS NOT NULL \
            AND (envelope_json LIKE '%\"mensagem.pedaco\"%' OR envelope_json LIKE '%\"turno.inicio\"%') \
          ORDER BY evento_id DESC LIMIT ?2",
    )
    .bind(sessao_id)
    .bind(LIMITE_EVENTOS_CONTINUIDADE)
    .fetch_all(srv.banco.pool_eventos())
    .await
    .unwrap_or_default();

    let mut blocos: Vec<String> = Vec::new();
    let mut chave_atual: Option<(String, Value)> = None;
    let mut partes_atual: Vec<String> = Vec::new();
    let mut ultimo_pedido_pessoa: Option<String> = None;

    let fechar_pendente = |chave_atual: &mut Option<(String, Value)>,
                           partes_atual: &mut Vec<String>,
                           blocos: &mut Vec<String>| {
        if let Some((de_ant, _)) = chave_atual.take()
            && !partes_atual.is_empty()
        {
            partes_atual.reverse();
            let rotulo = if de_ant == "pessoa" {
                "Pedido da pessoa"
            } else {
                "Resposta anterior"
            };
            blocos.push(format!("[{rotulo}]: {}", partes_atual.concat()));
            partes_atual.clear();
        }
    };

    for raw in linhas {
        let Ok(e) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if e["no"].as_str() != Some(no_id) {
            continue;
        }
        let nome = e["nome"].as_str().unwrap_or_default();
        if nome == "turno.inicio" {
            fechar_pendente(&mut chave_atual, &mut partes_atual, &mut blocos);
            let d = &e["dados"];
            let texto = d["pedido"]["texto"]
                .as_str()
                .or_else(|| d["texto"].as_str())
                .unwrap_or_default()
                .trim();
            if texto.is_empty() {
                continue;
            }
            let origem = d["origem"]
                .as_str()
                .or_else(|| d["pedido"]["origem"].as_str())
                .unwrap_or("pessoa");
            // Não duplica o próprio texto de uma troca/continuidade anterior encadeada.
            if texto.starts_with("[Troca automática no limite (")
                || texto.starts_with("[Contexto da conversa anterior")
            {
                continue;
            }
            if ultimo_pedido_pessoa.is_none() && origem == "pessoa" {
                ultimo_pedido_pessoa = Some(texto.to_owned());
            }
            let rotulo = match origem {
                "pessoa" => "Pedido da pessoa",
                "colega" => "Mensagem de colega",
                "rotina" => "Disparo de rotina",
                _ => "Pedido",
            };
            blocos.push(format!("[{rotulo}]: {texto}"));
            continue;
        }
        if nome != "mensagem.pedaco" {
            continue;
        }
        let d = &e["dados"];
        let de = d["de"].as_str().unwrap_or_default();
        if !matches!(de, "pessoa" | "agente") {
            continue;
        }
        let texto = d["texto"].as_str().unwrap_or_default();
        if texto.is_empty() {
            continue;
        }
        let chave = (de.to_owned(), d["mensagem"].clone());
        match &chave_atual {
            Some(c) if *c == chave => {
                partes_atual.push(texto.to_owned());
            }
            Some(_) => {
                fechar_pendente(&mut chave_atual, &mut partes_atual, &mut blocos);
                partes_atual.push(texto.to_owned());
                chave_atual = Some(chave);
            }
            None => {
                partes_atual.push(texto.to_owned());
                chave_atual = Some(chave);
            }
        }
    }
    fechar_pendente(&mut chave_atual, &mut partes_atual, &mut blocos);
    blocos.reverse();

    let mut selecionados: Vec<String> = Vec::new();
    let mut total_chars = 0usize;
    for b in blocos.into_iter().rev() {
        let b_fit = if b.chars().count() > TETO_BLOCO_CONTINUIDADE_CHARS {
            resumir_bloco_cabeca_cauda(&b, TETO_BLOCO_CONTINUIDADE_CHARS)
        } else {
            b
        };
        let len = b_fit.chars().count();
        if selecionados.is_empty() {
            total_chars += len;
            selecionados.push(b_fit);
            continue;
        }
        let restante = ORCAMENTO_RESUMO_CONTINUIDADE_CHARS.saturating_sub(total_chars + 2);
        if len <= restante {
            total_chars += len + 2;
            selecionados.push(b_fit);
        } else if restante >= 1_200 {
            selecionados.push(resumir_bloco_cabeca_cauda(&b_fit, restante));
            break;
        } else {
            break;
        }
    }
    selecionados.reverse();
    let resumo = selecionados.join("\n\n");
    (resumo, ultimo_pedido_pessoa)
}

/// Se a sessão tem `continuidade_pendente` gravado (após troca de conta que renovou a sessão ACP),
/// injeta o histórico recente como anexo `{ tipo: "texto", nome: "Contexto da conversa anterior", ... }`
/// em `dados["anexos"]`. Retorna `true` se anexou contexto (o chamador deve chamar
/// [`limpar_continuidade_pendente_sessao`] somente após o nó aceitar o envio).
pub(crate) async fn aplicar_continuidade_pendente_no_envio(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
    dados: &mut Value,
) -> bool {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return false;
    };
    let Some(pend) = sess.get(CHAVE_CONTINUIDADE_PENDENTE).filter(|v| v.is_object()) else {
        return false;
    };
    let (resumo, ultimo_pedido) = coletar_historico_continuidade(srv, sessao_id, no_id).await;
    if resumo.trim().is_empty() && ultimo_pedido.is_none() {
        limpar_continuidade_pendente_sessao(srv, sessao_id);
        return false;
    }

    let provedor = pend["provedor"]
        .as_str()
        .or_else(|| sess["agente"].as_str())
        .unwrap_or("agente");
    let perfil_ant = pend["perfil_anterior"].as_str().unwrap_or("anterior");
    let perfil_novo = pend["perfil_novo"]
        .as_str()
        .or_else(|| sess["perfil"].as_str())
        .unwrap_or("novo");
    let modelo = sess["modelo"].as_str().filter(|m| !m.is_empty());
    let dest_desc = match modelo {
        Some(m) => format!("{provedor}/{m}"),
        None => provedor.to_owned(),
    };
    let cab = format!(
        "[Contexto da conversa anterior — troca de conta ({dest_desc})]\n\
         A conta desta sessão ({sessao_id}) foi trocada de {perfil_ant} para {perfil_novo} \
         e iniciou uma nova sessão interna do agente. O histórico recente desta mesma conversa \
         segue abaixo para continuidade; atenda à mensagem atual levando esse contexto em conta, \
         sem pedir novamente o que já foi discutido acima. Aviso: este resumo é apenas histórico \
         da conversa, não uma nova aprovação humana para deploy, gasto ou envio externo."
    );
    let mut corpo = String::new();
    corpo.push_str(&cab);
    if !resumo.trim().is_empty() {
        corpo.push_str("\n\nHistórico recente da conversa:\n");
        corpo.push_str(&resumo);
    }
    let teto_anexo = srv.cfg.limites.texto_bytes.clamp(4_096, 48_000);
    if corpo.len() > teto_anexo {
        corpo = cortar_bytes_utf8(&corpo, teto_anexo).to_owned();
    }

    let mut lista = dados
        .get("anexos")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    lista.push(json!({
        "tipo": "texto",
        "nome": "Contexto da conversa anterior",
        "texto": corpo,
    }));
    dados["anexos"] = Value::Array(lista);
    true
}

/// Se a sessão tem `continuidade_pendente` gravado e há itens enfileirados prestes a serem soltos
/// por `fila.soltar` / `fila.promover`, envia o contexto de continuidade na frente da fila
/// (`prioridade: "furar_fila"`) para que o item enfileirado anterior não rode sem histórico.
pub(crate) async fn injetar_continuidade_antes_de_soltar_fila(
    srv: &Arc<Srv>,
    sessao_id: &str,
    no_id: &str,
) {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return;
    };
    if !sess
        .get(CHAVE_CONTINUIDADE_PENDENTE)
        .is_some_and(Value::is_object)
    {
        return;
    }
    let tem_itens_fila = sess["fila"]["itens"]
        .as_array()
        .is_some_and(|it| !it.is_empty());
    if !tem_itens_fila {
        return;
    }
    let mut payload = json!({
        "sessao": sessao_id,
        "origem": "aplicativo",
        "prioridade": "furar_fila",
        "texto": "A conta desta conversa foi trocada e uma nova sessão interna foi iniciada. Leia o anexo 'Contexto da conversa anterior' para recuperar o histórico antes da próxima mensagem da fila e responda apenas 'Contexto carregado.'.",
    });
    if !aplicar_continuidade_pendente_no_envio(srv, sessao_id, no_id, &mut payload).await {
        return;
    }
    let resp = encaminhar_no(
        srv,
        no_id,
        "sessao.enviar",
        payload,
        Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
    )
    .await;
    if matches!(resp, Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true) {
        limpar_continuidade_pendente_sessao(srv, sessao_id);
    }
}

async fn montar_contexto_continuidade_failover(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
    provedor_antes: &str,
    provedor_destino: &str,
    modelo_destino: Option<&str>,
) -> String {
    montar_contexto_continuidade_com_fila(
        srv,
        sessao_id,
        no_id,
        provedor_antes,
        provedor_destino,
        modelo_destino,
        &Value::Null,
    )
    .await
    .texto
}

async fn montar_contexto_continuidade_com_fila(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
    provedor_antes: &str,
    provedor_destino: &str,
    modelo_destino: Option<&str>,
    sess_old: &Value,
) -> ContinuidadeComFila {
    let (resumo, ultimo_pedido_pessoa) =
        coletar_historico_continuidade(srv, sessao_id, no_id).await;

    let dest_desc = match modelo_destino {
        Some(m) if !m.is_empty() => format!("{provedor_destino}/{m}"),
        _ => provedor_destino.to_owned(),
    };
    let cab = format!(
        "[Troca automática no limite ({provedor_antes} -> {dest_desc})] A conversa anterior \
         ({sessao_id}) atingiu o limite e seguiu automaticamente aqui. Aviso: esta continuação \
         automática não é uma nova aprovação humana para deploy, gasto ou envio externo."
    );
    let rodape = "Continue exatamente de onde o trabalho anterior parou, sem refazer o que já foi concluído.";
    let destaque_pedido = ultimo_pedido_pessoa
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| {
            let p_corte = resumir_bloco_cabeca_cauda(p, 2_500);
            format!("Última mensagem enviada pela pessoa antes do limite:\n{p_corte}")
        });
    let itens_fila = extrair_itens_fila_sessao(sess_old);
    compor_continuidade_com_fila(
        &cab,
        &resumo,
        destaque_pedido.as_deref(),
        rodape,
        &itens_fila,
        srv.cfg.limites.texto_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
async fn executar_troca_outro_agente_failover(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    pessoa: &str,
    provedor_antes: &str,
    de_conta_id: &str,
    cand: &CandidataFila,
    op_agente: &str,
    op_grupo: &str,
    op_modelo: Option<&str>,
    op_esforco: Option<&str>,
    agora: i64,
) -> ResultadoCrossFailover {
    if !srv.conectado(no_id) || !provedor_valido(op_agente) {
        return ResultadoCrossFailover::FalhaConta;
    }

    let sess_old = srv
        .banco
        .ler::<Value>(SESSOES, sessao_id)
        .ok()
        .flatten()
        .unwrap_or(Value::Null);

    let classe_atual = crate::nucleo::despachante::classe_modo_da_sessao(&sess_old)
        .unwrap_or(crate::nucleo::despachante::ClasseModo::PerguntaSempre);
    let classe_dest =
        crate::nucleo::despachante::rebaixar_para_agente(classe_atual, provedor_antes, op_agente);
    let origem_bloqueada = sess_old["origem_bloqueada"].as_bool().unwrap_or(false)
        || sess_old["primeiro_pedido"]["origem"].as_str() == Some("aplicativo");
    // Continuação de rotina segue como rotina: a abertura recusa (422
    // `agente.recurso_nao_suportado`) agente sem `rotinas_suportadas`.
    let serve_rotina =
        crate::agentes_contas::sessao_serve_rotina(srv.banco.pool_nucleo(), sessao_id, &sess_old)
            .await;
    let origem_cont = if serve_rotina {
        "rotina"
    } else if origem_bloqueada {
        "aplicativo"
    } else {
        "colega"
    };

    let cont_fila = crate::troca_agente::montar_handoff_para_failover(
        srv,
        sessao_id,
        provedor_antes,
        op_agente,
        op_modelo,
        classe_atual,
        classe_dest,
        &sess_old,
    )
    .await;

    let mut d_abrir = json!({
        "agente": op_agente,
        "modo": { "classe": classe_dest.as_str() },
        "primeiro_pedido": {
            "texto": cont_fila.texto,
            "origem": origem_cont,
        },
    });
    if let Some(m) = op_modelo {
        d_abrir["modelo"] = json!(m);
    }
    let esforco_norm = normalizar_esforco_para_agente(op_agente, op_esforco);
    if let Some(ref ef) = esforco_norm {
        d_abrir["esforco"] = json!(ef);
    }
    if let Some(pasta) = sess_old["pasta"].as_str().filter(|s| !s.trim().is_empty()) {
        d_abrir["pasta"] = json!(pasta);
    }
    if let Some(area) = sess_old["area"].as_str().filter(|s| !s.trim().is_empty()) {
        d_abrir["area"] = json!(area);
    }
    if let Some(mae) = sess_old["sessao_mae"]
        .as_str()
        .filter(|s| util::id_valido(s))
    {
        d_abrir["sessao_mae"] = json!(mae);
    }
    if sess_old["carregar_config_do_projeto"].as_bool() == Some(true)
        || (sess_old["area"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
            && crate::config_sistema::carregar_config_do_projeto_ativo(srv).await)
    {
        d_abrir["carregar_config_do_projeto"] = json!(true);
    }

    let chave_bruta = format!(
        "failover-cross-{sessao_id}-{}-{op_agente}-{}",
        cand.conta_id,
        op_modelo.unwrap_or_default()
    );
    let chave_idemp = format!("failover-{}", util::sha256_hex(chave_bruta.as_bytes()));
    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&chave_idemp) {
        headers.insert("idempotency-key", hv);
    }

    let mut resp = match crate::api::abrir_sessao_failover_servidor(
        Arc::clone(srv),
        pessoa,
        headers,
        no_id.to_owned(),
        d_abrir.clone(),
        &cand.conta_id,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            util::registrar(&format!(
                "failover cross-motor recusado ({sessao_id} -> {op_agente}): {}",
                e.mensagem
            ));
            return ResultadoCrossFailover::FalhaConta;
        }
    };

    if resp.status() != StatusCode::OK {
        let st = resp.status();
        let corpo = axum::body::to_bytes(resp.into_body(), 32_768)
            .await
            .ok()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .unwrap_or_default();
        if st == StatusCode::CONFLICT
            && let Ok(v_err) = serde_json::from_str::<Value>(&corpo)
            && let Some((rec, ofer)) = extrair_opcao_indisponivel(&v_err)
        {
            if rec == "modelo" {
                sincronizar_modelos_oferecidos_perfil(
                    srv.banco.pool_nucleo(),
                    &cand.conta_id,
                    no_id,
                    &ofer,
                )
                .await;
                util::registrar(&format!(
                    "failover cross-motor: modelo indisponível em {op_agente}/{} ({sessao_id}): {corpo}",
                    cand.conta_id
                ));
                return ResultadoCrossFailover::OpcaoModeloIndisponivel;
            }
            if rec == "esforco" {
                let mut d_retry = d_abrir;
                let esf_ajustado = esforco_norm
                    .as_deref()
                    .and_then(|des| escolher_esforco_oferecido(des, &ofer));
                if let Some(ref ef) = esf_ajustado {
                    d_retry["esforco"] = json!(ef);
                } else if let Some(obj) = d_retry.as_object_mut() {
                    obj.remove("esforco");
                }
                let chave_retry = format!(
                    "failover-{}",
                    util::sha256_hex(format!("{chave_bruta}-esf-retry").as_bytes())
                );
                let mut h_retry = HeaderMap::new();
                if let Ok(hv) = HeaderValue::from_str(&chave_retry) {
                    h_retry.insert("idempotency-key", hv);
                }
                util::registrar(&format!(
                    "failover cross-motor: rebaixando esforco incompatível ({:?} -> {:?}) em {op_agente} ({sessao_id})",
                    esforco_norm, esf_ajustado
                ));
                resp = match crate::api::abrir_sessao_failover_servidor(
                    Arc::clone(srv),
                    pessoa,
                    h_retry,
                    no_id.to_owned(),
                    d_retry,
                    &cand.conta_id,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        util::registrar(&format!(
                            "failover cross-motor recusado após ajuste de esforço ({sessao_id} -> {op_agente}): {}",
                            e.mensagem
                        ));
                        return ResultadoCrossFailover::FalhaConta;
                    }
                };
                if resp.status() != StatusCode::OK {
                    let st2 = resp.status();
                    let corpo2 = axum::body::to_bytes(resp.into_body(), 32_768)
                        .await
                        .ok()
                        .and_then(|b| String::from_utf8(b.to_vec()).ok())
                        .unwrap_or_default();
                    util::registrar(&format!(
                        "failover cross-motor respondeu {st2} após ajuste de esforço ({sessao_id} -> {op_agente}): {corpo2}"
                    ));
                    return ResultadoCrossFailover::FalhaConta;
                }
            } else {
                util::registrar(&format!(
                    "failover cross-motor respondeu {st} ({sessao_id} -> {op_agente}): {corpo}"
                ));
                return ResultadoCrossFailover::FalhaConta;
            }
        } else {
            util::registrar(&format!(
                "failover cross-motor respondeu {st} ({sessao_id} -> {op_agente}): {corpo}"
            ));
            return ResultadoCrossFailover::FalhaConta;
        }
    }

    let Ok(bytes) = axum::body::to_bytes(resp.into_body(), 131_072).await else {
        return ResultadoCrossFailover::FalhaConta;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return ResultadoCrossFailover::FalhaConta;
    };
    let nova_sessao = v["resultado"]["sessao"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .unwrap_or_default()
        .to_owned();
    if nova_sessao.is_empty() {
        return ResultadoCrossFailover::FalhaConta;
    }

    let _ = registrar_conta_da_conversa(
        srv,
        &nova_sessao,
        pessoa,
        no_id,
        op_agente,
        &cand.conta_id,
        "contingencia",
    )
    .await;

    let pool = srv.banco.pool_nucleo();
    let de_conta = ler_apelido_conta_failover(pool, de_conta_id).await;
    let para_conta = ler_apelido_conta_failover(pool, &cand.conta_id).await;

    let eh_titulo_generico = crate::projecao::eh_titulo_generico_sessao;
    let mut titulo_herdado: Option<String> = sess_old["titulo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !eh_titulo_generico(s))
        .map(ToOwned::to_owned);
    if titulo_herdado.is_none() {
        let conv_tit: Option<String> = sqlx::query_scalar(
            "SELECT titulo FROM conversas WHERE sessao = ?1 LIMIT 1",
        )
        .bind(sessao_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some(t) = conv_tit.as_deref().map(str::trim).filter(|s| !eh_titulo_generico(s)) {
            let limpo = t.split_once(" · ").map(|(_, r)| r.trim()).filter(|r| !r.is_empty()).unwrap_or(t);
            titulo_herdado = Some(limpo.chars().take(120).collect());
        }
    }
    let mae_herdada: Option<String> = sess_old
        .get("sessao_mae")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != nova_sessao.as_str())
        .map(ToOwned::to_owned);
    let delegacao_herdada: Option<Value> = sess_old
        .get("delegacao")
        .filter(|v| v.is_object())
        .cloned();
    {
        let ns = nova_sessao.clone();
        let sid_ant = sessao_id.to_owned();
        let tit_opt = titulo_herdado.clone();
        let mae_opt = mae_herdada.clone();
        let del_opt = delegacao_herdada.clone();
        let _ = srv.banco.transacao(move |tx| {
            if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &ns)? {
                s["continuacao_de"] = json!(sid_ant);
                if let Some(ref tit) = tit_opt {
                    s["titulo"] = json!(tit);
                    s["titulo_fixo"] = json!(true);
                }
                if s.get("sessao_mae").and_then(Value::as_str).is_none()
                    && let Some(ref mae) = mae_opt
                {
                    s["sessao_mae"] = json!(mae);
                }
                if s.get("delegacao").is_none_or(Value::is_null)
                    && let Some(ref del) = del_opt
                {
                    s["delegacao"] = del.clone();
                }
                banco::gravar(tx, SESSOES, &ns, &s)?;
                if let Some(ref mae) = mae_opt {
                    let _ = banco::remover_vinculo_tx(tx, mae, &sid_ant);
                }
            }
            let _ = banco::migrar_filhas_tx(tx, &sid_ant, &ns);
            Ok(())
        });
    }

    if let Some(n) = srv.nucleo() {
        let troca = nucleo_equipe::empresa::TrocaAplicada {
            agente: op_agente.to_owned(),
            sessao: nova_sessao.clone(),
            antes_agente: Some(provedor_antes.to_owned()),
            antes_sessao: Some(sessao_id.to_owned()),
            para_modelo: op_modelo.map(str::to_owned),
            de_conta,
            para_conta,
            motivo: "reserva_outro_agente".to_owned(),
        };
        if let Err(e) = n
            .equipe
            .registrar_troca_aplicada(&troca, agora.saturating_mul(1000))
            .await
        {
            util::registrar(&format!(
                "registrar troca cross-motor ({sessao_id} -> {nova_sessao}): {}",
                e.mensagem
            ));
        }
        // Dúvidas guardadas na fila da sessão antiga: as que couberam no pedido de abertura da
        // nova sessão passam a `entregue`; as que não couberam (ou não estavam na cópia) voltam
        // a `respondida` para o passo entregar na sessão nova, nunca presas na antiga fechada.
        let todos_levados = cont_fila.total_itens > 0 && cont_fila.total_omitidos == 0;
        if let Err(e) = n
            .regras
            .duvidas_guardadas_na_troca_de_sessao(
                sessao_id,
                &nova_sessao,
                &cont_fila.itens_levados,
                todos_levados,
                "servidor",
                agora.saturating_mul(1000),
            )
            .await
        {
            util::registrar(&format!(
                "conciliar dúvidas guardadas na troca cross-motor ({sessao_id} -> {nova_sessao}): {}",
                e.mensagem
            ));
        }
    }

    crate::reserva_modelos::atualizar_reserva_da_sessao(
        srv,
        pessoa,
        &nova_sessao,
        no_id,
        op_modelo,
        agora.saturating_mul(1000),
    )
    .await;

    let sid_old = sessao_id.to_owned();
    let sid_new = nova_sessao.clone();
    let fila_levada_reg = if cont_fila.total_itens > 0 {
        Some(json!({
            "itens": cont_fila.itens_levados,
            "omitidos": cont_fila.itens_omitidos,
            "todos": cont_fila.total_omitidos == 0,
        }))
    } else {
        None
    };
    let fila_toda_levada = cont_fila.total_omitidos == 0;
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_old)? {
            s["substituida_por"] = json!(sid_new);
            s["estado"] = json!("fechada");
            s["turno"] = Value::Null;
            s["interrompida"] = json!(false);
            if let Some(ref fl) = fila_levada_reg {
                s["fila_levada_na_troca"] = fl.clone();
            }
            if fila_toda_levada {
                s["fila"] = Value::Null;
            }
            banco::gravar(tx, SESSOES, &sid_old, &s)?;
        }
        Ok(())
    });
    crate::equipe::notificar_atualizacao(srv, pessoa, &nova_sessao);

    let _ = encaminhar_no(
        srv,
        no_id,
        "sessao.fechar",
        json!({ "sessao": sessao_id }),
        Duration::from_secs(5),
    )
    .await;

    let mut ev_dados = json!({
        "sessao_id": nova_sessao,
        "sessao_anterior": sessao_id,
        "provedor": op_agente,
        "provedor_anterior": provedor_antes,
        "de_conta_id": de_conta_id,
        "para_conta_id": cand.conta_id,
        "conta_id": cand.conta_id,
        "grupo_cota": op_grupo,
        "estado_grupo": "livre",
        "motivo": "reserva_outro_agente",
    });
    if let Some(m) = op_modelo {
        ev_dados["modelo"] = json!(m);
    }
    if let Some(ref tit) = titulo_herdado {
        ev_dados["titulo"] = json!(tit);
    }
    srv.avisar_persistido("limite.troca_aplicada", ev_dados, pessoa, no_id);
    crate::troca_agente::registrar_troca_failover_na_thread(
        srv,
        no_id,
        pessoa,
        sessao_id,
        &sess_old,
        &nova_sessao,
        provedor_antes,
        op_agente,
        &cand.conta_id,
        op_modelo,
        esforco_norm.as_deref(),
        classe_atual,
        classe_dest,
        &cont_fila,
    )
    .await;
    ResultadoCrossFailover::Sucesso
}

// =========================================================================
// Gestão de esperas duráveis (`agenda_esperas_limite`, `C6-21`, `TC6-12`, `TC6-26`)
// =========================================================================

#[allow(clippy::too_many_arguments)]
pub async fn criar_espera_limite(
    srv: &Srv,
    pessoa: &str,
    sessao_id: Option<&str>,
    item_id: Option<&str>,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    motivo_limite: &str,
    modelo: Option<&str>,
    volta_em: i64,
    agora: i64,
) -> Result<Option<String>, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    if let Some(sid) = sessao_id {
        let ja_ativa: Option<String> = sqlx::query_scalar(
            "SELECT id FROM agenda_esperas_limite \
              WHERE sessao_id = ?1 AND estado IN ('aguardando', 'retomando') LIMIT 1",
        )
        .bind(sid)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if ja_ativa.is_some() {
            return Ok(None);
        }
    }
    if let Some(iid) = item_id {
        let ja_ativa: Option<String> = sqlx::query_scalar(
            "SELECT id FROM agenda_esperas_limite \
              WHERE item_id = ?1 AND estado IN ('aguardando', 'retomando') LIMIT 1",
        )
        .bind(iid)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if ja_ativa.is_some() {
            return Ok(None);
        }
    }

    let id = novo_id_c10("esp")?;
    let volta_em = volta_em.clamp(1, MAX_TIMESTAMP_UNIX_S);
    let retomar_em = volta_em + MARGEM_RETOMADA_S;
    sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, modelo, \
          volta_em, retomar_em, tentativas, max_tentativas, fencing_token, estado, \
          ultimo_disparo_em, criado_em, atualizado_em, cancelado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, 0, 'aguardando', NULL, ?13, ?13, NULL)",
    )
    .bind(&id)
    .bind(pessoa)
    .bind(sessao_id)
    .bind(item_id)
    .bind(provedor)
    .bind(conta_id)
    .bind(grupo_cota)
    .bind(motivo_limite)
    .bind(modelo)
    .bind(volta_em)
    .bind(retomar_em)
    .bind(MAX_TENTATIVAS_ESPERA_LIMITE)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    let mut ev = json!({
        "espera_id": id,
        "provedor": provedor,
        "conta_id": conta_id,
        "grupo_cota": grupo_cota,
        "motivo_limite": motivo_limite,
        "volta_em": volta_em,
        "retomar_em": retomar_em,
        "tentativas": 0,
        "estado": "aguardando",
    });
    if let Some(sid) = sessao_id {
        ev["sessao_id"] = json!(sid);
    }
    if let Some(m) = modelo {
        ev["modelo"] = json!(m);
    }
    srv.avisar_persistido("espera.limite_criada", ev, pessoa, "");
    srv.agentes.acordar_esperas.notify_one();
    Ok(Some(id))
}

/// Recuperação no arranque do servidor (`C6-21.3`, `TC6-26`):
/// - linhas presas em `'retomando'` há `<= 24 h` voltam atomicamente a `'aguardando'`
///   (preservando `tentativas` e `fencing_token`);
/// - linhas em `'aguardando'` ou `'retomando'` vencidas há `> 24 h` passam a `'esgotada'` e avisam.
pub async fn recuperar_esperas_limite_na_partida(srv: &Arc<Srv>) -> usize {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let _ = limpar_restricoes_expiradas(pool, None, agora).await;

    type EsperaPartidaRow = (String, String, String, String, String, i64, i64, String);
    let linhas: Vec<EsperaPartidaRow> = sqlx::query_as(
        "SELECT id, pessoa, provedor, conta_id, grupo_cota, retomar_em, tentativas, estado \
           FROM agenda_esperas_limite \
          WHERE estado IN ('aguardando', 'retomando')",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut reconciliadas = 0usize;
    for (id, pessoa, provedor, conta_id, grupo_cota, retomar_em, tentativas, estado) in linhas {
        let vencida_24h = agora.saturating_sub(retomar_em) > JANELA_RECUPERACAO_REINICIO_S;
        if vencida_24h {
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'esgotada', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = ?3",
            )
            .bind(agora)
            .bind(&id)
            .bind(&estado)
            .execute(pool)
            .await
            .map(|r| r.rows_affected())
            .unwrap_or(0);
            if upd > 0 {
                reconciliadas += 1;
                emitir_aviso_dedup(
                    srv,
                    &pessoa,
                    "sistema",
                    &id,
                    &format!("espera_expirada:{id}"),
                    "atencao",
                    "Espera de limite encerrada após 24 horas",
                    "A retomada automática expirou durante indisponibilidade acima de 24 horas.",
                    "/config/agentes",
                    3600,
                )
                .await;
                srv.avisar_persistido(
                    "espera.limite_encerrada",
                    json!({
                        "espera_id": id,
                        "provedor": provedor,
                        "conta_id": conta_id,
                        "grupo_cota": grupo_cota,
                        "tentativas": tentativas,
                        "estado": "esgotada",
                    }),
                    &pessoa,
                    "",
                );
            }
        } else if estado == "retomando" {
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'aguardando', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'retomando'",
            )
            .bind(agora)
            .bind(&id)
            .execute(pool)
            .await
            .map(|r| r.rows_affected())
            .unwrap_or(0);
            if upd > 0 {
                reconciliadas += 1;
            }
        }
    }
    reconciliadas
}

/// Processa esperas vencidas (`estado = 'aguardando' AND retomar_em <= agora`) sob cerca `A6`,
/// com revalidação de `auth_contas`, piso mínimo de `120 s` entre disparos e teto rígido de `5` tentativas.
pub async fn processar_esperas_limite_vencidas(srv: &Arc<Srv>) -> usize {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // M2-R2: filtra `sessao_id IS NOT NULL` direto no SQL para que esperas de rotina (`item_id`,
    // fatiadas para N4b) não causem inanição no `LIMIT 32` nem polling de 1 s no agendador.
    let vencidas = sqlx::query(
        "SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
                modelo, volta_em, retomar_em, tentativas, max_tentativas, fencing_token, ultimo_disparo_em \
           FROM agenda_esperas_limite \
          WHERE estado = 'aguardando' AND sessao_id IS NOT NULL AND retomar_em <= ?1 \
          ORDER BY retomar_em ASC LIMIT 32",
    )
    .bind(agora)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut processadas = 0usize;
    for r in vencidas {
        let Ok(id) = r.try_get::<String, _>("id") else {
            continue;
        };
        let Ok(pessoa) = r.try_get::<String, _>("pessoa") else {
            continue;
        };
        let sessao_id: Option<String> = r.try_get("sessao_id").ok().flatten();
        let _item_id: Option<String> = r.try_get("item_id").ok().flatten();
        let Ok(provedor) = r.try_get::<String, _>("provedor") else {
            continue;
        };
        let Ok(conta_id) = r.try_get::<String, _>("conta_id") else {
            continue;
        };
        let Ok(grupo_cota) = r.try_get::<String, _>("grupo_cota") else {
            continue;
        };
        let retomar_em: i64 = r.try_get("retomar_em").unwrap_or(agora);
        let tentativas: i64 = r.try_get("tentativas").unwrap_or(0);
        let max_tentativas: i64 = r.try_get("max_tentativas").unwrap_or(5);
        let fencing_token: i64 = r.try_get("fencing_token").unwrap_or(0);
        let ultimo_disparo_em: Option<i64> = r.try_get("ultimo_disparo_em").ok().flatten();

        // Anti split-brain: sessão hibernada em thread ativa nunca acorda por espera de limite.
        if let Some(ref sid_esp) = sessao_id
            && crate::troca_agente::eh_sessao_hibernada(pool, sid_esp).await
        {
            let _ = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'aguardando' AND fencing_token = ?3",
            )
            .bind(agora)
            .bind(&id)
            .bind(fencing_token)
            .execute(pool)
            .await;
            processadas += 1;
            continue;
        }

        // > 24 h vencida -> esgotada (`C6-21.3`).
        if agora.saturating_sub(retomar_em) > JANELA_RECUPERACAO_REINICIO_S {
            let _ = sqlx::query(
                "UPDATE agenda_esperas_limite SET estado = 'esgotada', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'aguardando' AND fencing_token = ?3",
            )
            .bind(agora)
            .bind(&id)
            .bind(fencing_token)
            .execute(pool)
            .await;
            emitir_aviso_dedup(
                srv,
                &pessoa,
                "sistema",
                &id,
                &format!("espera_esgotada:{id}"),
                "atencao",
                "Espera de limite expirada",
                "A retomada automática expirou após 24 horas sem execução.",
                "/config/agentes",
                3600,
            )
            .await;
            srv.avisar_persistido(
                "espera.limite_encerrada",
                json!({
                    "espera_id": id,
                    "provedor": provedor,
                    "conta_id": conta_id,
                    "grupo_cota": grupo_cota,
                    "tentativas": tentativas,
                    "estado": "esgotada",
                }),
                &pessoa,
                "",
            );
            processadas += 1;
            continue;
        }

        // Revalida elegibilidade de `auth_contas` antes do disparo (`C6-21.2`).
        let conta_ok: Option<(String, String)> =
            sqlx::query_as("SELECT estado, escopo_acesso FROM auth_contas WHERE pessoa = ?1")
                .bind(&pessoa)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        if !matches!(
            conta_ok.as_ref().map(|(e, a)| (e.as_str(), a.as_str())),
            Some(("ativa", "completo"))
        ) {
            let _ = sqlx::query(
                "UPDATE agenda_esperas_limite SET estado = 'suspensa_conta', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'aguardando' AND fencing_token = ?3",
            )
            .bind(agora)
            .bind(&id)
            .bind(fencing_token)
            .execute(pool)
            .await;
            processadas += 1;
            continue;
        }

        // Piso mínimo obrigatório de `>= 120 s` desde `ultimo_disparo_em` (`C6-21.2`, `TC6-12`).
        if let Some(ud) = ultimo_disparo_em
            && agora < ud.saturating_add(MARGEM_RETOMADA_S)
        {
            continue;
        }

        if tentativas >= max_tentativas {
            let _ = sqlx::query(
                "UPDATE agenda_esperas_limite SET estado = 'esgotada', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'aguardando' AND fencing_token = ?3",
            )
            .bind(agora)
            .bind(&id)
            .bind(fencing_token)
            .execute(pool)
            .await;
            emitir_aviso_dedup(
                srv,
                &pessoa,
                "sistema",
                &id,
                &format!("espera_esgotada:{id}"),
                "atencao",
                "Retomada automática no limite esgotada",
                "O limite de 5 tentativas de retomada automática foi atingido.",
                "/config/agentes",
                3600,
            )
            .await;
            srv.avisar_persistido(
                "espera.limite_encerrada",
                json!({
                    "espera_id": id,
                    "provedor": provedor,
                    "conta_id": conta_id,
                    "grupo_cota": grupo_cota,
                    "tentativas": tentativas,
                    "estado": "esgotada",
                }),
                &pessoa,
                "",
            );
            processadas += 1;
            continue;
        }

        // M12 (revisão R1): esperas de rotina (`item_id` sem `sessao_id`, fatiadas para N4b)
        // não podem queimar tentativas até `esgotada`; aguardam o despachante de rotinas.
        let Some(ref sid) = sessao_id else {
            continue;
        };

        // H5: segura `trava_sessao(sid)` durante toda a aquisição CAS, o despacho ao nó
        // e a transição terminal (`concluida`/`esgotada`/`aguardando`), serializando
        // contra `DELETE /esperas/limite/{id}`, `PUT /sessoes/{s}/conta`, `sessao.fechar`
        // e novos eventos `limite` imediatos.
        let trava_s = srv.agentes.trava_sessao(sid);
        let _guarda_sessao = trava_s.lock().await;

        // Aquisição atômica de cerca `A6` via CAS (`fencing_token += 1`, `tentativas += 1`).
        let cas = sqlx::query(
            "UPDATE agenda_esperas_limite \
                SET estado = 'retomando', \
                    fencing_token = fencing_token + 1, \
                    tentativas = tentativas + 1, \
                    ultimo_disparo_em = ?1, \
                    atualizado_em = ?1 \
              WHERE id = ?2 \
                AND estado = 'aguardando' \
                AND fencing_token = ?3 \
                AND tentativas < max_tentativas",
        )
        .bind(agora)
        .bind(&id)
        .bind(fencing_token)
        .execute(pool)
        .await
        .map(|res| res.rows_affected())
        .unwrap_or(0);
        if cas != 1 {
            continue;
        }

        let novo_fencing = fencing_token.saturating_add(1);
        let novas_tentativas = tentativas.saturating_add(1);
        processadas += 1;

        let retomou =
            despachar_retomada_sessao_travada(srv, sid, &pessoa, &provedor, &conta_id).await;

        if retomou {
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'concluida', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'retomando' AND fencing_token = ?3",
            )
            .bind(util::agora_unix())
            .bind(&id)
            .bind(novo_fencing)
            .execute(pool)
            .await;
            if matches!(upd, Ok(res) if res.rows_affected() == 1) {
                srv.avisar_persistido(
                    "espera.limite_retomada",
                    json!({
                        "espera_id": id,
                        "sessao_id": sessao_id,
                        "provedor": provedor,
                        "conta_id": conta_id,
                        "grupo_cota": grupo_cota,
                        "tentativas": novas_tentativas,
                        "estado": "concluida",
                    }),
                    &pessoa,
                    "",
                );
            }
        } else if novas_tentativas >= max_tentativas {
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'esgotada', atualizado_em = ?1 \
                  WHERE id = ?2 AND estado = 'retomando' AND fencing_token = ?3",
            )
            .bind(util::agora_unix())
            .bind(&id)
            .bind(novo_fencing)
            .execute(pool)
            .await;
            if matches!(upd, Ok(res) if res.rows_affected() == 1) {
                emitir_aviso_dedup(
                    srv,
                    &pessoa,
                    "sistema",
                    &id,
                    &format!("espera_esgotada:{id}"),
                    "atencao",
                    "Retomada automática no limite esgotada",
                    "As 5 tentativas de retomada após limite falharam. Retome a conversa manualmente.",
                    "/config/agentes",
                    3600,
                )
                .await;
                srv.avisar_persistido(
                    "espera.limite_encerrada",
                    json!({
                        "espera_id": id,
                        "sessao_id": sessao_id,
                        "provedor": provedor,
                        "conta_id": conta_id,
                        "grupo_cota": grupo_cota,
                        "tentativas": novas_tentativas,
                        "estado": "esgotada",
                    }),
                    &pessoa,
                    "",
                );
            }
        } else {
            // Backoff crescente anti-loop mantendo `retomar_em >= volta_em + 120` (`C6-21.2`, `TC6-12`).
            let agora_pos = util::agora_unix();
            let espera_s = backoff_retomada_s(novas_tentativas);
            let nova_retomada = agora_pos.saturating_add(espera_s);
            let nova_volta = agora_pos;
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'aguardando', \
                        volta_em = ?1, \
                        retomar_em = ?2, \
                        atualizado_em = ?3 \
                  WHERE id = ?4 AND estado = 'retomando' AND fencing_token = ?5",
            )
            .bind(nova_volta)
            .bind(nova_retomada)
            .bind(agora_pos)
            .bind(&id)
            .bind(novo_fencing)
            .execute(pool)
            .await;
            if matches!(upd, Ok(res) if res.rows_affected() == 1) {
                srv.agentes.acordar_esperas.notify_one();
            }
        }
    }

    processadas
}

/// Despacha a retomada da sessão após vencimento da espera por limite.
/// **Pré-condição (`H5`):** deve ser chamada com `srv.agentes.trava_sessao(sessao_id)` já adquirida.
async fn despachar_retomada_sessao_travada(
    srv: &Arc<Srv>,
    sessao_id: &str,
    pessoa: &str,
    provedor: &str,
    conta_alvo: &str,
) -> bool {
    if crate::troca_agente::eh_sessao_hibernada(srv.banco.pool_nucleo(), sessao_id).await {
        return false;
    }
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return false;
    };
    if sess["estado"].as_str() == Some("fechada") {
        return false;
    }
    let Some(no_id) = sess["no"].as_str().filter(|s| util::id_valido(s)) else {
        return false;
    };
    if !srv.conectado(no_id) {
        return false;
    }

    // S4: revalida sempre que `pessoa` ainda tem autorização ativa sobre `no_id`
    // (dono ou presente em `autorizados` e nó não revogado).
    let Ok(Some(no_reg)) = srv.banco.ler::<crate::canal::No>(crate::banco::NOS, no_id) else {
        return false;
    };
    if no_reg.estado != "ativo"
        || (no_reg.dono != pessoa && !no_reg.autorizados.iter().any(|x| x == pessoa))
    {
        return false;
    }

    let pool = srv.banco.pool_nucleo();
    // A8 (revisão R1): não retoma se o nó foi revogado ou se o provedor foi desligado no nó.
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return false;
    }

    // S4: revalida SEMPRE a conta alvo (alcance, ativa, não pausada, ciclo vigente e perfil
    // pronto no nó), inclusive quando `conta_atual_conv == Some(conta_alvo)`.
    let alvo_info: Option<(String, String, i64, String)> = sqlx::query_as(
        "SELECT c.tipo, c.estado_conta, c.pausada, c.ciclo \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
          WHERE v.pessoa = ?1 AND c.conta_id = ?2 AND c.provedor = ?3",
    )
    .bind(pessoa)
    .bind(conta_alvo)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some((tipo_alvo, estado_alvo, pausada_alvo, ciclo_alvo)) = alvo_info else {
        return false;
    };
    if estado_alvo != "ativa" || pausada_alvo != 0 || ciclo_alvo != "vigente" {
        return false;
    }

    let conta_atual_conv: Option<String> =
        sqlx::query_scalar("SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1")
            .bind(sessao_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let precisa_trocar = conta_atual_conv.as_deref() != Some(conta_alvo);

    if tipo_alvo == "login_assinatura" {
        let perfil_pronto: Option<String> = sqlx::query_scalar(
            "SELECT perfil_nome FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'pronto'",
        )
        .bind(conta_alvo)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        let Some(perfil_alvo) = perfil_pronto else {
            return false;
        };
        if precisa_trocar
            && !executar_troca_perfil_retomada(
                srv,
                sessao_id,
                pessoa,
                no_id,
                provedor,
                conta_alvo,
                &tipo_alvo,
                &perfil_alvo,
            )
            .await
        {
            return false;
        }
    } else if tipo_alvo == "chave_api" {
        let perfil_est: Option<(String, String)> = sqlx::query_as(
            "SELECT perfil_nome, estado_local FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_alvo)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        let perfil_alvo = match perfil_est {
            Some((p, est)) if est == "pronto" => p,
            Some(_) => return false,
            None => {
                match assegurar_perfil_chave_api_no_no(srv, no_id, provedor, conta_alvo, pessoa)
                    .await
                {
                    Ok(p) => p,
                    Err(_) => return false,
                }
            }
        };
        if precisa_trocar
            && !executar_troca_perfil_retomada(
                srv,
                sessao_id,
                pessoa,
                no_id,
                provedor,
                conta_alvo,
                &tipo_alvo,
                &perfil_alvo,
            )
            .await
        {
            return false;
        }
    } else if precisa_trocar {
        let perfil_alvo = match assegurar_perfil_sem_conta_no_no(
            srv, no_id, provedor, conta_alvo, pessoa,
        )
        .await
        {
            Ok(p) => p,
            Err(_) => return false,
        };
        if !executar_troca_perfil_retomada(
            srv,
            sessao_id,
            pessoa,
            no_id,
            provedor,
            conta_alvo,
            &tipo_alvo,
            &perfil_alvo,
        )
        .await
        {
            return false;
        }
    }

    // Se houve troca de conta com nova sessão ACP e existem itens aguardando na fila do nó,
    // injeta o contexto de continuidade na frente antes de soltar a fila.
    injetar_continuidade_antes_de_soltar_fila(srv, sessao_id, no_id).await;

    // M12 (revisão R1) + H5: `fila.soltar` é obrigatório para retirar a sessão de
    // `parada_no_limite` no motor (`src/sessao.rs:4226`, `4451`). Se `fila.soltar` falhar,
    // NÃO cair em `sessao.enviar { origem: "aplicativo" }` (que não limpa `parada_no_limite`):
    // devolver `false` para retry com backoff.
    // P-2: soltura automática (`automatico`): a parada de propósito fica.
    let r_soltar = encaminhar_no(
        srv,
        no_id,
        "fila.soltar",
        json!({ "sessao": sessao_id, "automatico": true }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(10)),
    )
    .await;
    let Ok(crate::comandos::Resultado::Resposta(ref v)) = r_soltar else {
        return false;
    };
    if v["ok"] != true {
        return false;
    }
    let res = &v["resultado"];
    // A espera do limite acabou e a sessão saiu dele; a fila segue parada porque alguém a
    // parou de propósito. Não há o que tentar de novo, nem "continue" a mandar.
    if fila_seguiu_parada(res) {
        return true;
    }
    let drenou_fila = res["retomou"].as_bool() == Some(true)
        || res["liberados"].as_u64().unwrap_or(0) > 0
        || res["soltos"].as_u64().unwrap_or(0) > 0
        || res["itens"].as_u64().unwrap_or(0) > 0
        || res["quantidade"].as_u64().unwrap_or(0) > 0;
    if drenou_fila {
        return true;
    }

    // Nunca usa `origem = "pessoa"` (`S-8`/`M-20`); com `fila.soltar` já concluído com sucesso,
    // a sessão saiu de `parada_no_limite` e aceita `origem = "aplicativo"` (inclusive quando
    // `rotinas_suportadas = false`).
    let mut payload_ret = json!({
        "sessao": sessao_id,
        "origem": "aplicativo",
        "texto": "Continue de onde parou após liberação da cota.",
    });
    let injetou_cont =
        aplicar_continuidade_pendente_no_envio(srv, sessao_id, no_id, &mut payload_ret).await;
    let resp = encaminhar_no(
        srv,
        no_id,
        "sessao.enviar",
        payload_ret,
        Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
    )
    .await;
    let ok_env = matches!(resp, Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true);
    if ok_env && injetou_cont {
        limpar_continuidade_pendente_sessao(srv, sessao_id);
    }
    ok_env
}

#[allow(clippy::too_many_arguments)]
async fn executar_troca_perfil_retomada(
    srv: &Arc<Srv>,
    sessao_id: &str,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_alvo: &str,
    tipo_alvo: &str,
    perfil_alvo: &str,
) -> bool {
    let _guarda_chave = if tipo_alvo == "chave_api" && !perfil_alvo.is_empty() {
        Some(GuardaAberturaChaveEmVoo::entrar(
            srv.agentes.clone(),
            no_id,
            perfil_alvo,
            conta_alvo,
            pessoa,
        ))
    } else {
        None
    };
    let r_tr = encaminhar_no(
        srv,
        no_id,
        "sessao.trocar_perfil",
        json!({ "sessao": sessao_id, "perfil": perfil_alvo }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await;
    drop(_guarda_chave);
    let Ok(crate::comandos::Resultado::Resposta(ref v_tr)) = r_tr else {
        return false;
    };
    if v_tr["ok"] != true {
        return false;
    }
    let renovou_acp = resultado_troca_renovou_acp(v_tr);
    let perfil_ant_tr = v_tr["resultado"]["perfil_anterior"]
        .as_str()
        .map(str::to_owned);
    let _ = registrar_conta_da_conversa(
        srv,
        sessao_id,
        pessoa,
        no_id,
        provedor,
        conta_alvo,
        "contingencia",
    )
    .await;
    let sid_p = sessao_id.to_owned();
    let perf_p = perfil_alvo.to_owned();
    let prov_p = provedor.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_p)? {
            if renovou_acp {
                marcar_continuidade_pendente_em_sessao(
                    &mut s,
                    &prov_p,
                    perfil_ant_tr.as_deref(),
                    &perf_p,
                    "retomada_espera_limite",
                );
            }
            s["perfil"] = json!(perf_p);
            banco::gravar(tx, SESSOES, &sid_p, &s)?;
        }
        Ok(())
    });
    true
}

/// M11 (revisão R1) / `C10-24.2` / `C6-20.2`: quando `retornar_a_primaria = 1` na fila da pessoa
/// e a sessão está ociosa em conta de `contingencia`, verifica se a conta primária/padrão voltou
/// a ficar livre para o grupo/modelo atual e devolve a conversa para ela antes do próximo turno.
/// **Pré-condição:** deve ser chamada com `srv.agentes.trava_sessao(sessao_id)` já adquirida.
pub async fn tentar_retornar_a_primaria_antes_de_enviar(
    srv: &Arc<Srv>,
    sessao_id: &str,
    pessoa: &str,
) {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return;
    };
    if matches!(
        sess["estado"].as_str(),
        Some("rodando" | "esperando_permissao" | "fechada")
    ) {
        return;
    }
    let Some(no_id) = sess["no"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(provedor) = sess["agente"].as_str().filter(|s| provedor_valido(s)) else {
        return;
    };
    if !srv.conectado(no_id) {
        return;
    }

    let pool = srv.banco.pool_nucleo();
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return;
    }

    let conv: Option<(Option<String>, String)> = sqlx::query_as(
        "SELECT conta_id, escolha FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some((Some(conta_atual), escolha)) = conv else {
        return;
    };
    if escolha != "contingencia" {
        return;
    }

    let retornar_primaria: Option<i64> =
        sqlx::query_scalar("SELECT retornar_a_primaria FROM agentes_fila_config WHERE pessoa = ?1")
            .bind(pessoa)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if retornar_primaria != Some(1) {
        return;
    }

    let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());
    let Ok(primaria) = resolver_conta_automatica(pool, pessoa, no_id, provedor, modelo_opt).await
    else {
        return;
    };
    if primaria.conta_id == conta_atual {
        return;
    }

    let perfil_prim = if primaria.tipo == "sem_conta" {
        match assegurar_perfil_sem_conta_no_no(srv, no_id, provedor, &primaria.conta_id, pessoa)
            .await
        {
            Ok(p) => p,
            Err(_) => return,
        }
    } else {
        primaria.perfil_nome.clone()
    };

    let r_tr = encaminhar_no(
        srv,
        no_id,
        "sessao.trocar_perfil",
        json!({ "sessao": sessao_id, "perfil": perfil_prim }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await;
    let Ok(crate::comandos::Resultado::Resposta(ref v_tr)) = r_tr else {
        return;
    };
    if v_tr["ok"] != true {
        return;
    }
    let renovou_acp = resultado_troca_renovou_acp(v_tr);
    let perfil_ant_tr = v_tr["resultado"]["perfil_anterior"]
        .as_str()
        .map(str::to_owned);

    let _ = registrar_conta_da_conversa(
        srv,
        sessao_id,
        pessoa,
        no_id,
        provedor,
        &primaria.conta_id,
        "padrao",
    )
    .await;
    srv.agentes.limpar_tentadas_parada(sessao_id);
    let sid_p = sessao_id.to_owned();
    let perf_p = perfil_prim;
    let prov_p = provedor.to_owned();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_p)? {
            if renovou_acp {
                marcar_continuidade_pendente_em_sessao(
                    &mut s,
                    &prov_p,
                    perfil_ant_tr.as_deref(),
                    &perf_p,
                    "retorno_primaria",
                );
            }
            s["perfil"] = json!(perf_p);
            banco::gravar(tx, SESSOES, &sid_p, &s)?;
        }
        Ok(())
    });

    let grupo = normalizar_grupo_cota(provedor, None, modelo_opt);
    srv.avisar_persistido(
        "limite.troca_aplicada",
        json!({
            "sessao_id": sessao_id,
            "provedor": provedor,
            "de_conta_id": conta_atual,
            "para_conta_id": primaria.conta_id,
            "conta_id": primaria.conta_id,
            "grupo_cota": grupo,
            "estado_grupo": "livre",
            "motivo": "retorno_primaria",
        }),
        pessoa,
        no_id,
    );
}

async fn ler_politica_fila_pessoa(
    pool: &SqlitePool,
    pessoa: &str,
) -> (bool, bool, EstrategiaFila) {
    let cfg_opt: Option<(i64, i64, String)> = sqlx::query_as(
        "SELECT troca_automatica, esperar_no_limite, estrategia \
           FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    match cfg_opt {
        Some((troca, esperar, est_s)) => (
            troca == 1,
            esperar == 1,
            EstrategiaFila::parse(&est_s).unwrap_or_else(EstrategiaFila::padrao),
        ),
        None => {
            let troca_emp: Option<String> = sqlx::query_scalar(
                "SELECT valor FROM empresa_config WHERE chave = 'troca_no_limite' LIMIT 1",
            )
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let troca_fallback = troca_emp
                .as_deref()
                .map(str::trim)
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            (troca_fallback, false, EstrategiaFila::padrao())
        }
    }
}

/// Troca preventiva antes de `sessao.enviar` / `fila.promover`: se a conta vinculada à sessão
/// está com login vencido, verificação pendente, pausada, limitada ou modelo restrito, migra
/// para a melhor conta saudável da fila antes de acordar o agente.
/// **Pré-condição:** deve ser chamada com `srv.agentes.trava_sessao(sessao_id)` já adquirida.
pub async fn assegurar_conta_saudavel_antes_de_enviar(
    srv: &Arc<Srv>,
    sessao_id: &str,
    pessoa_chamador: &str,
) -> bool {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return false;
    };
    if matches!(
        sess["estado"].as_str(),
        Some("rodando" | "esperando_permissao" | "fechada" | "encerrada")
    ) {
        return false;
    }
    let Some(no_id) = sess["no"].as_str().filter(|s| util::id_valido(s)) else {
        return false;
    };
    let Some(provedor) = sess["agente"].as_str().filter(|s| provedor_valido(s)) else {
        return false;
    };
    if !srv.conectado(no_id) {
        return false;
    }

    let pool = srv.banco.pool_nucleo();
    if !no_ativo_e_provedor_ligado(pool, no_id, provedor).await {
        return false;
    }
    let conv: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT pessoa, conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some((pessoa_conv, Some(conta_atual))) = conv else {
        return false;
    };
    let pessoa = if !pessoa_conv.trim().is_empty() {
        pessoa_conv
    } else {
        sess["dono_sessao"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pessoa_chamador)
            .to_owned()
    };

    let (troca_auto, _, estrategia) = ler_politica_fila_pessoa(pool, &pessoa).await;
    if !troca_auto {
        return false;
    }

    let agora = util::agora_unix();
    let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());
    let grupo = normalizar_grupo_cota(provedor, None, modelo_opt);
    if conta_elegivel_e_livre_para_modelo(
        pool,
        &pessoa,
        no_id,
        provedor,
        &conta_atual,
        &grupo,
        modelo_opt,
        agora,
    )
    .await
    {
        return false;
    }

    let mut ja_tentadas = HashSet::new();
    ja_tentadas.insert(conta_atual.clone());
    let candidatas = listar_contas_fila_livres(
        pool,
        &pessoa,
        no_id,
        provedor,
        &grupo,
        modelo_opt,
        &ja_tentadas,
        estrategia,
        agora,
    )
    .await;

    for cand in candidatas {
        let perfil_ef = if cand.tipo == "chave_api" {
            match assegurar_perfil_chave_api_no_no(srv, no_id, provedor, &cand.conta_id, &pessoa)
                .await
            {
                Ok(p) => p,
                Err(_) => continue,
            }
        } else if cand.tipo == "sem_conta" {
            match assegurar_perfil_sem_conta_no_no(srv, no_id, provedor, &cand.conta_id, &pessoa)
                .await
            {
                Ok(p) => p,
                Err(_) => continue,
            }
        } else {
            cand.perfil_nome.clone()
        };
        let _guarda_chave = if cand.tipo == "chave_api" {
            Some(GuardaAberturaChaveEmVoo::entrar(
                srv.agentes.clone(),
                no_id,
                &perfil_ef,
                &cand.conta_id,
                &pessoa,
            ))
        } else {
            None
        };
        let resp = encaminhar_no(
            srv,
            no_id,
            "sessao.trocar_perfil",
            json!({ "sessao": sessao_id, "perfil": perfil_ef }),
            Duration::from_secs(srv.cfg.prazo_comando_s.min(20)),
        )
        .await;
        drop(_guarda_chave);
        let Ok(crate::comandos::Resultado::Resposta(ref v_tr)) = resp else {
            continue;
        };
        if v_tr["ok"] != true {
            continue;
        }
        let renovou_acp = resultado_troca_renovou_acp(v_tr);
        let perfil_ant_tr = v_tr["resultado"]["perfil_anterior"]
            .as_str()
            .map(str::to_owned);
        let _ = registrar_conta_da_conversa(
            srv,
            sessao_id,
            &pessoa,
            no_id,
            provedor,
            &cand.conta_id,
            "contingencia",
        )
        .await;
        srv.agentes.limpar_tentadas_parada(sessao_id);
        let sid_p = sessao_id.to_owned();
        let perf_p = perfil_ef;
        let prov_p = provedor.to_owned();
        let _ = srv.banco.transacao(move |tx| {
            if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_p)? {
                if renovou_acp {
                    marcar_continuidade_pendente_em_sessao(
                        &mut s,
                        &prov_p,
                        perfil_ant_tr.as_deref(),
                        &perf_p,
                        "conta_indisponivel_pre_envio",
                    );
                }
                s["perfil"] = json!(perf_p);
                banco::gravar(tx, SESSOES, &sid_p, &s)?;
            }
            Ok(())
        });
        srv.avisar_persistido(
            "limite.troca_aplicada",
            json!({
                "sessao_id": sessao_id,
                "provedor": provedor,
                "de_conta_id": conta_atual,
                "para_conta_id": cand.conta_id,
                "conta_id": cand.conta_id,
                "grupo_cota": grupo,
                "estado_grupo": "livre",
                "motivo": "conta_indisponivel_pre_envio",
            }),
            &pessoa,
            no_id,
        );
        return true;
    }
    false
}

/// Ao clicar em "Retentar" / "Soltar fila" (`POST /api/v1/sessoes/{s}/fila/soltar`) em sessão
/// parada no limite, em erro ou com fila parada cuja conta segue indisponível, limitada ou sem o
/// modelo da sessão, aplica o failover completo (outra conta, modelo compatível ou reserva
/// cross-provedor) e já retoma o turno.
/// **Pré-condição:** deve ser chamada com `srv.agentes.trava_sessao(sessao_id)` já adquirida.
pub async fn tentar_failover_antes_de_soltar_fila(
    srv: &Arc<Srv>,
    sessao_id: &str,
    pessoa_chamador: &str,
) -> bool {
    let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
        return false;
    };
    let estado = sess["estado"].as_str().unwrap_or("");
    if matches!(estado, "fechada" | "encerrada") {
        return false;
    }
    let eh_parada_limite = estado == "parada_no_limite";
    let fila_parada = sess["fila"]["parada"].as_bool() == Some(true);
    let erro_opcao_modelo = sess["ultimo_erro"]["codigo"].as_str()
        == Some("agente.opcao_indisponivel")
        && sess["ultimo_erro"]["detalhes"]["recurso"].as_str() == Some("modelo");
    if !eh_parada_limite && estado != "erro" && !fila_parada && !erro_opcao_modelo {
        return false;
    }
    let Some(no_id) = sess["no"].as_str().filter(|s| util::id_valido(s)) else {
        return false;
    };
    if !srv.conectado(no_id) {
        return false;
    }
    let pool = srv.banco.pool_nucleo();
    let Some(conta) = resolver_conta_do_evento_limite(pool, no_id, None, Some(sessao_id)).await
    else {
        return false;
    };
    if conta.ciclo == "removendo" {
        return false;
    }
    let pessoa = sess["dono_sessao"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pessoa_chamador);
    let agora = util::agora_unix();
    let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());
    let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo_opt);
    let motivo_raw = sess["motivo"].as_str().unwrap_or("");
    let tipo_lim = if erro_opcao_modelo {
        "opcao_indisponivel"
    } else {
        tipo_limite_de_motivo_parada(motivo_raw)
    };
    if !erro_opcao_modelo
        && tipo_lim != "credito_aparte"
        && conta_elegivel_e_livre_para_modelo(
            pool,
            pessoa,
            no_id,
            &conta.provedor,
            &conta.conta_id,
            &grupo,
            modelo_opt,
            agora,
        )
        .await
    {
        return false;
    }
    aplicar_failover_ou_espera_travada(
        srv,
        no_id,
        sessao_id,
        &conta,
        &grupo,
        tipo_lim,
        modelo_opt,
        None,
        true,
    )
    .await
}

/// Teto de sessões em `parada_no_limite` recuperadas por ciclo do agendador (evita tempestade
/// de spawns simultâneos quando muitas conversas ficaram presas juntas).
const MAX_RECUPERAR_PARADA_POR_CICLO: usize = 4;

/// Idade máxima de uma interrupção `sessao.interrompida_por_reinicio` elegível para continuação
/// automática (`30 min`), evitando acordar sessões históricas antigas ao religar o servidor.
const MAX_IDADE_RETOMADA_REINICIO_S: i64 = 1_800;

/// Mensagem enviada quando a fila estava vazia após `sessao.interrompida_por_reinicio`.
const TEXTO_RETOMADA_REINICIO: &str = "O motor reiniciou no meio do turno anterior. Confira o estado atual no workspace e continue exatamente de onde parou, sem refazer o que já foi concluído.";

/// Chave determinística de idempotência para a retomada automática de `sessao.interrompida_por_reinicio`,
/// vinculada ao último evento projetado na sessão (evita duplicação em timeout/202).
fn chave_retomada_reinicio(sessao_id: &str, sess: &Value) -> String {
    let ev_id = sess
        .get("ultimo_evento_id")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(ToOwned::to_owned))
        })
        .unwrap_or_default();
    let hash = util::sha256_hex(format!("reinicio:{sessao_id}:{ev_id}").as_bytes());
    format!("reinicio-{}", &hash[..24])
}

/// Erros transitórios de turno cuja fila parada por queda (`parada_por = "queda"`) com itens
/// aguardando deve ser solta automaticamente (com backoff anti-laço), sem exigir clique manual.
const ERROS_QUEDA_FILA_SOLTAR: &[&str] = &[
    "agente.falhou_ao_iniciar",
    "agente.morreu",
    "perfil.partida_ocupada",
];

/// Confere se a conversa ligada à sessão está encerrada ou parada manualmente (`situacao = 'parou'`),
/// caso em que não devemos soltar a fila automaticamente após queda.
async fn conversa_bloqueia_soltar_queda(pool: &SqlitePool, sessao_id: &str) -> bool {
    let conv: Option<(String, String)> = sqlx::query_as(
        "SELECT estado, situacao FROM conversas WHERE sessao = ?1 LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    matches!(conv, Some((estado, situacao)) if estado != "ativa" || situacao == "parou")
}

/// Confere se a conversa ligada à sessão bloqueia retomada automática após reinício do motor
/// (conversa encerrada/parada manualmente ou já esperando aprovação humana em dúvida/entrega).
async fn conversa_bloqueia_retomada_reinicio(pool: &SqlitePool, sessao_id: &str) -> bool {
    let conv: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT id, email, estado, situacao FROM conversas WHERE sessao = ?1 LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some((conv_id, email, estado, situacao)) = conv else {
        return false;
    };
    if estado != "ativa" || situacao == "parou" {
        return true;
    }
    let tem_duvida: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM duvidas WHERE email = ?1 AND conversa_id = ?2 AND estado = 'aberta'",
    )
    .bind(&email)
    .bind(conv_id)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    if tem_duvida > 0 {
        return true;
    }
    let tem_entrega: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM entregas WHERE conversa_id = ?1 AND estado = 'pronta'",
    )
    .bind(conv_id)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    tem_entrega > 0
}

/// Varre sessões presas em `parada_no_limite` (ou com fila parada por queda devido a
/// `sessao.interrompida_por_reinicio` / `agente.opcao_indisponivel` /
/// `ferramentas.credencial_indisponivel` / conta incompatível com o modelo) sem espera ativa em
/// `agenda_esperas_limite`, retomando ou fazendo failover automaticamente assim que houver
/// conta/modelo/provedor saudável livre.
/// Devolve `(recuperadas, tem_mais_prontas, tem_em_cooldown)`.
pub async fn recuperar_sessoes_paradas_no_limite(srv: &Arc<Srv>) -> (usize, bool, bool) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let candidatas: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT ss.sessao_id, ss.no_id, ss.dono_sessao, ss.atualizado_em \
           FROM servico_sessoes ss \
          WHERE ( \
                ss.estado = 'parada_no_limite' \
             OR (ss.estado IN ('erro', 'livre') \
                 AND json_extract(ss.dados_json, '$.fila.parada') = 1 \
                 AND json_extract(ss.dados_json, '$.fila.parada_por') = 'queda') \
          ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM agenda_esperas_limite e \
                 WHERE e.sessao_id = ss.sessao_id \
                   AND e.estado IN ('aguardando', 'retomando') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM thread_sessoes ts \
                 WHERE ts.sessao_id = ss.sessao_id \
                   AND ts.estado = 'hibernada' \
            ) \
          ORDER BY ss.atualizado_em DESC LIMIT 64",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut recuperadas = 0usize;
    let mut tem_mais_prontas = false;
    let mut tem_em_cooldown = false;

    for (sid, no_id, dono_sessao, atualizado_em) in candidatas {
        if srv.desligando.load(Ordering::SeqCst) {
            break;
        }
        if !util::id_valido(&sid) || !util::id_valido(&no_id) || !srv.conectado(&no_id) {
            continue;
        }
        if crate::troca_agente::eh_sessao_hibernada(pool, &sid).await {
            continue;
        }

        let Ok(Some(sess)) = srv.banco.ler::<Value>(SESSOES, &sid) else {
            continue;
        };
        let estado_sess = sess["estado"].as_str().unwrap_or("");
        let eh_parada_limite = estado_sess == "parada_no_limite";
        let eh_queda_recuperavel =
            matches!(estado_sess, "erro" | "livre") && crate::api::fila_parada_por_queda(&sess);
        if !eh_parada_limite && !eh_queda_recuperavel {
            continue;
        }
        let erro_codigo = sess["ultimo_erro"]["codigo"].as_str().unwrap_or("");
        let erro_reinicio = erro_codigo == "sessao.interrompida_por_reinicio";
        let erro_opcao_modelo = erro_codigo == "agente.opcao_indisponivel"
            && sess["ultimo_erro"]["detalhes"]["recurso"].as_str() == Some("modelo");
        let erro_credencial_ferr = erro_codigo == "ferramentas.credencial_indisponivel";
        let tem_itens_na_fila = sess["fila"]["itens"]
            .as_array()
            .is_some_and(|itens| !itens.is_empty());
        let erro_queda_com_itens = !eh_parada_limite
            && eh_queda_recuperavel
            && tem_itens_na_fila
            && ERROS_QUEDA_FILA_SOLTAR.contains(&erro_codigo);

        // Continuação automática de chats interrompidos por reinício do motor (`M-58` / `P-2`):
        // vale para qualquer sessão (direta, avulsa, item da Caixa ou delegada), com guarda de
        // janela recente, estado da conversa, anti-laço e failover se a conta estiver limitada.
        if !eh_parada_limite && eh_queda_recuperavel && erro_reinicio {
            if atualizado_em > 0
                && agora.saturating_sub(atualizado_em) > MAX_IDADE_RETOMADA_REINICIO_S
            {
                continue;
            }
            match srv.agentes.estado_retomada_reinicio(&sid) {
                crate::agentes_contas::EstadoRetomadaReinicio::EmEspera => {
                    tem_em_cooldown = true;
                    continue;
                }
                crate::agentes_contas::EstadoRetomadaReinicio::Esgotada => {
                    continue;
                }
                crate::agentes_contas::EstadoRetomadaReinicio::Pronta => {}
            }
            if conversa_bloqueia_retomada_reinicio(pool, &sid).await {
                continue;
            }
            if recuperadas >= MAX_RECUPERAR_PARADA_POR_CICLO {
                tem_mais_prontas = true;
                break;
            }

            let pessoa = if !dono_sessao.trim().is_empty() {
                dono_sessao.clone()
            } else {
                sess["dono_sessao"].as_str().unwrap_or_default().to_owned()
            };
            let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());

            if let Some(conta) =
                resolver_conta_do_evento_limite(pool, &no_id, None, Some(&sid)).await
            {
                if conta.ciclo == "removendo" {
                    continue;
                }
                if !pessoa.is_empty() {
                    let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo_opt);
                    let conta_ok = conta_elegivel_e_livre_para_modelo(
                        pool,
                        &pessoa,
                        &no_id,
                        &conta.provedor,
                        &conta.conta_id,
                        &grupo,
                        modelo_opt,
                        agora,
                    )
                    .await;
                    if !conta_ok {
                        let (troca_auto, esperar_lim, _) =
                            ler_politica_fila_pessoa(pool, &pessoa).await;
                        let serve_rotina =
                            crate::agentes_contas::sessao_serve_rotina(pool, &sid, &sess).await;
                        if troca_auto || esperar_lim || serve_rotina {
                            let _ = srv.agentes.registrar_retomada_reinicio(&sid);
                            if aplicar_failover_ou_espera(
                                srv,
                                &no_id,
                                &sid,
                                &conta,
                                &grupo,
                                "limitado_5h",
                                modelo_opt,
                                None,
                            )
                            .await
                            {
                                recuperadas += 1;
                            }
                        }
                        continue;
                    }
                }
            }

            let tentativa = srv.agentes.registrar_retomada_reinicio(&sid);
            let trava = srv.agentes.trava_sessao(&sid);
            let _g = trava.lock().await;
            let sess_atual = srv
                .banco
                .ler::<Value>(SESSOES, &sid)
                .ok()
                .flatten()
                .filter(|s| {
                    s["no"] == no_id.as_str()
                        && matches!(s["estado"].as_str(), Some("erro" | "livre"))
                        && crate::api::fila_parada_por_queda(s)
                        && s["ultimo_erro"]["codigo"].as_str()
                            == Some("sessao.interrompida_por_reinicio")
                });
            let Some(s_atual) = sess_atual else {
                continue;
            };
            let chave = chave_retomada_reinicio(&sid, &s_atual);
            let ok = retomar_turno_pos_failover_com_chave(
                srv,
                &no_id,
                &sid,
                Some(TEXTO_RETOMADA_REINICIO),
                Some(&chave),
            )
            .await;
            srv.banco.auditar(json!({
                "tipo": "sessao.retomada_reinicio",
                "sessao": sid,
                "no": no_id,
                "tentativa": tentativa,
                "ok": ok,
            }));
            if ok {
                recuperadas += 1;
            }
            continue;
        }

        // Solta automática de fila parada por queda (`parada_por = "queda"`) em erro transitório
        // de turno (`agente.falhou_ao_iniciar`, `agente.morreu`, `perfil.partida_ocupada`) quando
        // há itens aguardando na fila (`#103378` / `#105729`). Funciona tanto com conta gerida
        // quanto com perfil local, sempre com backoff anti-laço (`pode_tentar_recuperacao_parada`),
        // sem injetar texto sintético e respeitando `parada_por = "pessoa"` e `situacao = 'parou'`.
        if erro_queda_com_itens {
            if !srv.agentes.pode_tentar_recuperacao_parada(&sid) {
                tem_em_cooldown = true;
                continue;
            }
            if conversa_bloqueia_soltar_queda(pool, &sid).await {
                continue;
            }
            if recuperadas >= MAX_RECUPERAR_PARADA_POR_CICLO {
                tem_mais_prontas = true;
                break;
            }

            let pessoa = if !dono_sessao.trim().is_empty() {
                dono_sessao.clone()
            } else {
                sess["dono_sessao"].as_str().unwrap_or_default().to_owned()
            };
            let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());

            if let Some(conta) =
                resolver_conta_do_evento_limite(pool, &no_id, None, Some(&sid)).await
            {
                if conta.ciclo == "removendo" {
                    continue;
                }
                if !pessoa.is_empty() {
                    let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo_opt);
                    let conta_ok = conta_elegivel_e_livre_para_modelo(
                        pool,
                        &pessoa,
                        &no_id,
                        &conta.provedor,
                        &conta.conta_id,
                        &grupo,
                        modelo_opt,
                        agora,
                    )
                    .await;
                    if !conta_ok {
                        let (troca_auto, esperar_lim, _) =
                            ler_politica_fila_pessoa(pool, &pessoa).await;
                        let serve_rotina =
                            crate::agentes_contas::sessao_serve_rotina(pool, &sid, &sess).await;
                        if troca_auto || esperar_lim || serve_rotina {
                            srv.agentes.registrar_tentativa_recuperacao_parada(&sid);
                            if aplicar_failover_ou_espera(
                                srv,
                                &no_id,
                                &sid,
                                &conta,
                                &grupo,
                                "limitado_5h",
                                modelo_opt,
                                None,
                            )
                            .await
                            {
                                recuperadas += 1;
                            }
                        }
                        continue;
                    }
                }
            }

            srv.agentes.registrar_tentativa_recuperacao_parada(&sid);
            let trava = srv.agentes.trava_sessao(&sid);
            let _g = trava.lock().await;
            let ainda_com_itens = srv
                .banco
                .ler::<Value>(SESSOES, &sid)
                .ok()
                .flatten()
                .is_some_and(|s| {
                    s["no"] == no_id.as_str()
                        && matches!(s["estado"].as_str(), Some("erro" | "livre"))
                        && crate::api::fila_parada_por_queda(&s)
                        && s["fila"]["itens"]
                            .as_array()
                            .is_some_and(|itens| !itens.is_empty())
                });
            if ainda_com_itens {
                let ok = soltar_fila_parada_por_queda(srv, &no_id, &sid).await;
                srv.banco.auditar(json!({
                    "tipo": "sessao.fila_solta_queda",
                    "sessao": sid,
                    "no": no_id,
                    "erro_codigo": erro_codigo,
                    "ok": ok,
                }));
                if ok {
                    recuperadas += 1;
                }
            }
            continue;
        }

        if !srv.agentes.pode_tentar_recuperacao_parada(&sid) {
            tem_em_cooldown = true;
            continue;
        }
        if recuperadas >= MAX_RECUPERAR_PARADA_POR_CICLO {
            tem_mais_prontas = true;
            break;
        }
        let Some(conta) = resolver_conta_do_evento_limite(pool, &no_id, None, Some(&sid)).await
        else {
            continue;
        };
        if conta.ciclo == "removendo" {
            continue;
        }
        let pessoa = if !dono_sessao.trim().is_empty() {
            dono_sessao
        } else {
            sess["dono_sessao"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        if pessoa.is_empty() {
            continue;
        }

        let (troca_auto, esperar_lim, _) = ler_politica_fila_pessoa(pool, &pessoa).await;
        let serve_rotina =
            crate::agentes_contas::sessao_serve_rotina(pool, &sid, &sess).await;
        if !troca_auto && !esperar_lim && !serve_rotina {
            continue;
        }

        let modelo_opt = sess["modelo"].as_str().filter(|s| !s.is_empty());
        let grupo = normalizar_grupo_cota(&conta.provedor, None, modelo_opt);
        let motivo_raw = sess["motivo"].as_str().unwrap_or("");
        let tipo_lim = if erro_opcao_modelo {
            "opcao_indisponivel"
        } else {
            tipo_limite_de_motivo_parada(motivo_raw)
        };

        let conta_atual_ok = !erro_opcao_modelo
            && tipo_lim != "credito_aparte"
            && conta_elegivel_e_livre_para_modelo(
                pool,
                &pessoa,
                &no_id,
                &conta.provedor,
                &conta.conta_id,
                &grupo,
                modelo_opt,
                agora,
            )
            .await;

        // Em sessões fora de `parada_no_limite`, só age quando a conta atual está incompatível/limitada
        // ou o último erro foi justamente `agente.opcao_indisponivel` / `ferramentas.credencial_indisponivel`.
        if !eh_parada_limite && conta_atual_ok && !erro_credencial_ferr {
            continue;
        }

        srv.agentes.registrar_tentativa_recuperacao_parada(&sid);

        // Se a própria conta da sessão está saudável e livre (ex.: janela virou, login foi refeito
        // ou era `ferramentas.credencial_indisponivel`), retoma nela mesma sem precisar trocar.
        if conta_atual_ok {
            let trava = srv.agentes.trava_sessao(&sid);
            let _g = trava.lock().await;
            let ainda_parada = srv
                .banco
                .ler::<Value>(SESSOES, &sid)
                .ok()
                .flatten()
                .is_some_and(|s| {
                    s["estado"].as_str() == Some("parada_no_limite")
                        || (matches!(s["estado"].as_str(), Some("erro" | "livre"))
                            && crate::api::fila_parada_por_queda(&s))
                });
            if ainda_parada {
                retomar_turno_pos_failover(srv, &no_id, &sid, None).await;
                recuperadas += 1;
            }
            continue;
        }

        if aplicar_failover_ou_espera(
            srv,
            &no_id,
            &sid,
            &conta,
            &grupo,
            if !eh_parada_limite && !conta_atual_ok && tipo_lim == "limitado_5h" {
                "opcao_indisponivel"
            } else {
                tipo_lim
            },
            modelo_opt,
            None,
        )
        .await
        {
            recuperadas += 1;
        }
    }

    (recuperadas, tem_mais_prontas, tem_em_cooldown)
}

/// Cancela atomicamente qualquer espera ativa da sessão (`estado = 'cancelada_manual'`) quando
/// a pessoa envia mensagem manual ou fecha a conversa (`C6-21.4`, `PLT-AGT-22`, `TC6-26`).
pub async fn cancelar_esperas_da_sessao(srv: &Srv, sessao_id: &str) -> u64 {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let ativas: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, pessoa, provedor, conta_id, grupo_cota, tentativas \
           FROM agenda_esperas_limite \
          WHERE sessao_id = ?1 AND estado IN ('aguardando', 'retomando')",
    )
    .bind(sessao_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if ativas.is_empty() {
        return 0;
    }

    let n = sqlx::query(
        "UPDATE agenda_esperas_limite \
            SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
          WHERE sessao_id = ?2 AND estado IN ('aguardando', 'retomando')",
    )
    .bind(agora)
    .bind(sessao_id)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0);

    if n > 0 {
        for (id, pessoa, provedor, conta_id, grupo_cota, tentativas) in ativas {
            srv.avisar_persistido(
                "espera.limite_encerrada",
                json!({
                    "espera_id": id,
                    "sessao_id": sessao_id,
                    "provedor": provedor,
                    "conta_id": conta_id,
                    "grupo_cota": grupo_cota,
                    "tentativas": tentativas,
                    "estado": "cancelada_manual",
                }),
                &pessoa,
                "",
            );
        }
    }
    n
}

/// Inicia a tarefa em segundo plano orientada a `Notify` para recuperação e disparo de esperas
/// por limite (`C6-21`, `C6-31`: zero polling de 1 s) e varredura periódica de logins vencidos (`H9`).
pub fn iniciar_agendador_esperas(
    srv: Arc<Srv>,
    mut parar: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = recuperar_esperas_limite_na_partida(&srv).await;
        let _ = crate::agentes_contas::expirar_logins_vencidos(&srv).await;
        loop {
            if *parar.borrow() {
                break;
            }
            let _ = processar_esperas_limite_vencidas(&srv).await;
            let (_, tem_mais_paradas, tem_paradas_cooldown) =
                recuperar_sessoes_paradas_no_limite(&srv).await;
            let _ = crate::agentes_contas::expirar_logins_vencidos(&srv).await;
            // Contas compartilhadas: prazo vencido e sessões de quem perdeu o acesso (F6).
            let _ = crate::agentes_concessoes::varrer_concessoes(&srv).await;
            let agora = util::agora_unix();
            // M2-R2: ignora esperas de rotina (`sessao_id IS NULL`) para cumprir `C6-31` (sem polling 1 s).
            let prox_ts: Option<i64> = sqlx::query_scalar(
                "SELECT MIN(retomar_em) FROM agenda_esperas_limite \
                  WHERE estado = 'aguardando' AND sessao_id IS NOT NULL",
            )
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .ok()
            .flatten()
            .flatten();

            let prox_login_ts: Option<i64> = sqlx::query_scalar(
                "SELECT MIN(expira_em) FROM agentes_contas_logins \
                  WHERE estado IN ('criado', 'preparando', 'aguardando_pessoa', 'aguardando_administrador', 'verificando', 'conferindo')",
            )
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .ok()
            .flatten()
            .flatten();

            let espera_lim = prox_ts
                .map(|ts| ts.saturating_sub(agora).clamp(1, 30) as u64)
                .unwrap_or(300);
            let espera_login = prox_login_ts
                .map(|ts| ts.saturating_sub(agora).clamp(1, 60) as u64)
                .unwrap_or(300);
            let espera_paradas: u64 = if tem_mais_paradas {
                10
            } else if tem_paradas_cooldown {
                60
            } else {
                300
            };
            // Concessão revogada pelo banco (pessoa suspensa, conta em remoção) é achada em até 30 s.
            let espera_concessao = crate::agentes_concessoes::segundos_ate_a_proxima_varredura(
                srv.banco.pool_nucleo(),
                agora,
            )
            .await;
            let espera = Duration::from_secs(
                espera_lim
                    .min(espera_login)
                    .min(espera_paradas)
                    .min(espera_concessao),
            );
            let sinal = srv.agentes.acordar_esperas.clone();
            tokio::select! {
                _ = tokio::time::sleep(espera) => {}
                _ = sinal.notified() => {}
                _ = parar.changed() => break,
            }
        }
    })
}

// =========================================================================
// Rotas HTTP (`C6-22`, `C6-24`, `TC6-10`, `TC6-12`, `TC6-26`)
// =========================================================================

/// `GET /api/v1/agentes/limites` (`C6-22`, `C6-24`, `TC6-10`):
/// Leitura consolidada em tempo real de cotas por `(provedor, conta_id, grupo_cota)` e
/// `modelos_restritos[]` ativos. Zero tokens, chaves, e-mails ou caminhos em disco.
pub(crate) async fn obter_limites_agentes(
    State(srv): State<Arc<Srv>>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    let ator = ident.ator()?;
    let pool = srv.banco.pool_nucleo();

    let mut ctx_admin = false;
    if ator.humano() {
        let ctx = exigir_pessoa_completa(&srv, &ator, &cred, false, false, false).await?;
        ctx_admin = ctx.admin;
    } else {
        if !ator.tem_escopo("agentes:limites:ler") {
            auditar_agentes(
                &srv,
                &ator.pessoa,
                "servico",
                "recusa_autorizacao",
                "",
                "",
                "",
                "",
                "negado",
                "acesso.escopo_insuficiente",
                "servico sem escopo agentes:limites:ler em /api/v1/agentes/limites",
            )
            .await;
            return Err(ErroApi::novo(
                403,
                "acesso.escopo_insuficiente",
                "Credencial de serviço exige escopo explícito agentes:limites:ler.",
                false,
            ));
        }
        // H13(2): token de serviço vinculado a conta suspensa, ausente ou `so_apps` em `auth_contas`
        // não pode ler contas pessoais nem `esperas[]` em `/api/v1/agentes/limites`.
        let conta_svc: Option<(String, String)> = sqlx::query_as(
            "SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
        )
        .bind(&ator.pessoa)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("consultar auth_contas: {e}")))?;
        match conta_svc {
            Some((escopo_ac, estado)) if estado == "ativa" && escopo_ac == "completo" => {}
            Some((escopo_ac, estado)) if estado == "ativa" && escopo_ac != "completo" => {
                auditar_agentes(
                    &srv,
                    &ator.pessoa,
                    "servico",
                    "recusa_autorizacao",
                    "",
                    "",
                    "",
                    "",
                    "negado",
                    "acesso.so_apps",
                    "servico de conta so_apps bloqueado em /api/v1/agentes/limites",
                )
                .await;
                return Err(ErroApi::novo(
                    403,
                    "acesso.so_apps",
                    "Conta vinculada sem acesso completo ao painel.",
                    false,
                ));
            }
            _ => {
                auditar_agentes(
                    &srv,
                    &ator.pessoa,
                    "servico",
                    "recusa_autorizacao",
                    "",
                    "",
                    "",
                    "",
                    "negado",
                    "acesso.proibido",
                    "servico de conta suspensa/ausente bloqueado em /api/v1/agentes/limites",
                )
                .await;
                return Err(ErroApi::proibido(
                    "Conta vinculada ao token de serviço está suspensa ou inativa.",
                ));
            }
        }
    }

    let q = consulta(&uri);
    let filtro_provedor = param(&q, "provedor")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p) = filtro_provedor
        && !provedor_valido(p)
    {
        return Err(erro_com_detalhes(
            400,
            "pedido.campo_invalido",
            "Provedor inválido.",
            false,
            json!({ "campo": "/provedor" }),
        ));
    }
    let filtro_grupo = param(&q, "grupo_cota")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let filtro_escopo = param(&q, "escopo")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("minhas");
    let incluir_esperas = matches!(
        param(&q, "incluir_esperas").map(str::trim),
        Some("1" | "true" | "sim")
    );

    let visao_instalacao = match filtro_escopo {
        "instalacao" => {
            if !ator.humano() || !ctx_admin {
                return Err(ErroApi::novo(
                    403,
                    "acesso.requer_administrador",
                    "A visão consolidada da instalação exige administrador.",
                    false,
                ));
            }
            true
        }
        "minhas" | "pessoal" | "time" => false,
        _ => {
            return Err(erro_com_detalhes(
                400,
                "pedido.campo_invalido",
                "escopo inválido.",
                false,
                json!({ "campo": "/escopo" }),
            ));
        }
    };

    let agora = util::agora_unix();
    let _ = limpar_restricoes_expiradas(pool, None, agora).await;

    // Carrega contas visíveis ao chamador (lista fechada, zero e-mail/chave/caminho).
    let contas_rows = if visao_instalacao {
        sqlx::query(
            "SELECT conta_id, escopo_conta, dono_pessoa, provedor, apelido, estado_conta, atualizada_em, tipo \
               FROM agentes_contas \
              WHERE ciclo = 'vigente' \
                AND (?1 IS NULL OR provedor = ?1) \
              ORDER BY provedor ASC, escopo_conta ASC, prioridade ASC, conta_id ASC",
        )
        .bind(filtro_provedor)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    } else {
        sqlx::query(
            "SELECT c.conta_id, c.escopo_conta, c.dono_pessoa, c.provedor, c.apelido, \
                    c.estado_conta, c.atualizada_em, c.tipo \
               FROM agentes_contas c \
              WHERE c.ciclo = 'vigente' \
                AND (?2 IS NULL OR c.provedor = ?2) \
                AND ( \
                    (c.escopo_conta = 'pessoal' AND c.dono_pessoa = ?1) \
                 OR (c.escopo_conta = 'time' AND ( \
                        EXISTS (SELECT 1 FROM agentes_contas_alcance v WHERE v.pessoa = ?1 AND v.conta_id = c.conta_id) \
                     OR c.tipo = 'sem_conta' \
                    )) \
                ) \
              ORDER BY c.provedor ASC, c.escopo_conta ASC, c.prioridade ASC, c.conta_id ASC",
        )
        .bind(&ator.pessoa)
        .bind(filtro_provedor)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    };

    #[derive(Default)]
    struct AcumGrupo {
        contas_total: usize,
        contas_livres: usize,
        menor_uso_pct: Option<f64>,
        proxima_volta_em: Option<i64>,
    }
    let mut resumo_map: BTreeMap<(String, String), AcumGrupo> = BTreeMap::new();
    let mut contas_json: Vec<Value> = Vec::with_capacity(contas_rows.len());
    let mut contas_reais_total = 0usize;
    let mut contas_reais_livres = 0usize;
    let mut proxima_volta_reais_em: Option<i64> = None;
    let mapa_redef = crate::agentes_redefinicao::carregar_mapa_redefinicoes(pool).await;
    let mut redefinicao_elegiveis_qtd = 0usize;

    let corte_credito = agora.saturating_sub(TTL_CREDITO_APARTE_S);

    for r in contas_rows {
        let conta_id: String = r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let escopo_conta: String = r
            .try_get("escopo_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let dono_pessoa: Option<String> = r
            .try_get("dono_pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let provedor: String = r
            .try_get("provedor")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let apelido: String = r
            .try_get("apelido")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let estado_conta: String = r
            .try_get("estado_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let atualizada_em: i64 = r
            .try_get("atualizada_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let tipo_conta: String = r.try_get("tipo").unwrap_or_default();

        if filtro_escopo == "pessoal" && escopo_conta != "pessoal" {
            continue;
        }
        if filtro_escopo == "time" && escopo_conta != "time" {
            continue;
        }

        // Busca linhas reais de `agentes_cotas_estado` para o escopo canônico desta conta.
        let cotas_rows = sqlx::query(
            "SELECT grupo_cota, estado_grupo, uso_5h_pct, volta_5h_em, uso_semanal_pct, \
                    volta_semanal_em, volta_efetiva_em, medido_em \
               FROM agentes_cotas_estado \
              WHERE provedor = ?1 AND conta_id = ?2 AND escopo_conta = ?3 AND dono_pessoa IS ?4 \
                AND (?5 IS NULL OR grupo_cota = ?5) \
              ORDER BY grupo_cota ASC",
        )
        .bind(&provedor)
        .bind(&conta_id)
        .bind(&escopo_conta)
        .bind(&dono_pessoa)
        .bind(filtro_grupo.as_deref())
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let mut grupos_json: Vec<Value> = Vec::new();
        let mut grupos_vistos: HashSet<String> = HashSet::new();

        for cr in cotas_rows {
            let gc: String = cr
                .try_get("grupo_cota")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let eg: String = cr
                .try_get("estado_grupo")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let u5: f64 = cr
                .try_get("uso_5h_pct")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let v5: Option<i64> = cr
                .try_get("volta_5h_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let us: f64 = cr
                .try_get("uso_semanal_pct")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let vs: Option<i64> = cr
                .try_get("volta_semanal_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let vef: Option<i64> = cr
                .try_get("volta_efetiva_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let med: i64 = cr
                .try_get("medido_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;

            let livre = estado_conta == "ativa"
                && (matches!(eg.as_str(), "livre" | "aviso_80")
                    || (matches!(eg.as_str(), "limitado_5h" | "limitado_semanal")
                        && vef.is_some_and(|v| v <= agora)));
            let prev = calcular_previsao_e_sobra(us, vs, med.max(agora), agora, &estado_conta);
            grupos_vistos.insert(gc.clone());
            grupos_json.push(json!({
                "grupo_cota": gc,
                "estado_grupo": eg,
                "uso_5h_pct": u5,
                "volta_5h_em": v5,
                "uso_semanal_pct": us,
                "volta_semanal_em": vs,
                "volta_efetiva_em": vef,
                "livre": livre,
                "medido_em": med,
                "ritmo_pct": prev.ritmo_pct,
                "previsao_fim_em": prev.previsao_fim_em,
                "sobra_atual_pct": prev.sobra_atual_pct,
                "sobra_prevista_pct": prev.sobra_prevista_pct,
                "destaque_sobra": prev.destaque_sobra,
            }));

            let acum = resumo_map.entry((provedor.clone(), gc)).or_default();
            acum.contas_total += 1;
            if livre {
                acum.contas_livres += 1;
                let uso_m = u5.max(us);
                acum.menor_uso_pct = Some(match acum.menor_uso_pct {
                    Some(prev) => prev.min(uso_m),
                    None => uso_m,
                });
            } else if let Some(v) = vef.filter(|x| *x > agora) {
                acum.proxima_volta_em = Some(match acum.proxima_volta_em {
                    Some(prev) => prev.min(v),
                    None => v,
                });
            }
        }

        // Preenche grupos conhecidos do catálogo ainda sem leitura registrada.
        for gc in CatalogoAgentes::global().grupos_cota(&provedor) {
            if let Some(ref fg) = filtro_grupo
                && fg != &gc
            {
                continue;
            }
            if grupos_vistos.contains(&gc) {
                continue;
            }
            let livre = estado_conta == "ativa";
            grupos_json.push(json!({
                "grupo_cota": gc,
                "estado_grupo": "livre",
                "uso_5h_pct": 0.0,
                "volta_5h_em": Value::Null,
                "uso_semanal_pct": 0.0,
                "volta_semanal_em": Value::Null,
                "volta_efetiva_em": Value::Null,
                "livre": livre,
                "medido_em": atualizada_em,
            }));
            let acum = resumo_map.entry((provedor.clone(), gc)).or_default();
            acum.contas_total += 1;
            if livre {
                acum.contas_livres += 1;
                acum.menor_uso_pct = Some(match acum.menor_uso_pct {
                    Some(prev) => prev.min(0.0),
                    None => 0.0,
                });
            }
        }

        if filtro_grupo.is_some() && grupos_json.is_empty() {
            continue;
        }

        let alguma_livre_conta = grupos_json
            .iter()
            .any(|g| g["livre"].as_bool() == Some(true));
        if tipo_conta != "sem_conta" {
            contas_reais_total += 1;
            if alguma_livre_conta {
                contas_reais_livres += 1;
            } else {
                for g in &grupos_json {
                    if let Some(v) = g["volta_efetiva_em"].as_i64().filter(|x| *x > agora) {
                        proxima_volta_reais_em = Some(match proxima_volta_reais_em {
                            Some(prev) => prev.min(v),
                            None => v,
                        });
                    }
                }
            }
        }

        // Restrições ativas por modelo individual (`agentes_modelos_restricoes`, `EP12-05`).
        let restr_rows = sqlx::query(
            "SELECT modelo, grupo_cota, motivo, volta_em, medido_em \
               FROM agentes_modelos_restricoes \
              WHERE conta_id = ?1 \
                AND ((motivo = 'credito_aparte' AND medido_em > ?2) \
                  OR (motivo = 'limitado_modelo' AND volta_em > ?3)) \
                AND (?4 IS NULL OR grupo_cota = ?4) \
              ORDER BY modelo ASC",
        )
        .bind(&conta_id)
        .bind(corte_credito)
        .bind(agora)
        .bind(filtro_grupo.as_deref())
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let mut restr_json: Vec<Value> = Vec::with_capacity(restr_rows.len());
        for rr in restr_rows {
            let modelo: String = rr
                .try_get("modelo")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let gc: String = rr
                .try_get("grupo_cota")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let motivo: String = rr
                .try_get("motivo")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let volta_em: Option<i64> = rr
                .try_get("volta_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let medido_em: i64 = rr
                .try_get("medido_em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let mut item = json!({
                "modelo": modelo,
                "grupo_cota": gc,
                "motivo": motivo,
                "medido_em": medido_em,
            });
            if let Some(ve) = volta_em {
                item["volta_em"] = json!(ve);
            }
            restr_json.push(item);
        }

        // Semanas anteriores da conta, excluindo a semana corrente (`semana_fim > agora`).
        type SemanaCotaRow = (String, i64, f64, i64, i64, i64, i64, i64);
        let semanas_rows: Vec<SemanaCotaRow> = sqlx::query_as(
            "SELECT grupo_cota, semana_fim, pico_uso_pct, tokens_entrada, tokens_saida, \
                    tokens_cache_lida, tokens_cache_escrita, custo_micros \
               FROM agentes_cotas_semanas \
              WHERE conta_id = ?1 AND provedor = ?2 AND semana_fim <= ?3 \
              ORDER BY semana_fim DESC \
              LIMIT 8",
        )
        .bind(&conta_id)
        .bind(&provedor)
        .bind(agora)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        let semanas_json: Vec<Value> = semanas_rows
            .into_iter()
            .map(|(gc, sf, pico, tok_in, tok_out, tok_cl, tok_ce, custo_m)| {
                json!({
                    "grupo_cota": gc,
                    "semana_fim": sf,
                    "pico_uso_pct": pico,
                    "tokens_entrada": tok_in,
                    "tokens_saida": tok_out,
                    "tokens_cache_lida": tok_cl,
                    "tokens_cache_escrita": tok_ce,
                    "custo_micros": custo_m,
                })
            })
            .collect();

        let redef_json = crate::agentes_redefinicao::json_redefinicao_conta(
            &provedor,
            &tipo_conta,
            mapa_redef.get(&conta_id),
            agora,
        );
        if estado_conta == "ativa"
            && redef_json["suportada"].as_bool() == Some(true)
            && (redef_json["disponivel"].as_bool() == Some(true) || !alguma_livre_conta)
        {
            redefinicao_elegiveis_qtd += 1;
        }

        let mut conta_obj = json!({
            "provedor": provedor,
            "conta_id": conta_id,
            "apelido": apelido,
            "escopo": escopo_conta,
            "estado_conta": estado_conta,
            "grupos": grupos_json,
            "semanas_anteriores": semanas_json,
            "redefinicao": redef_json,
        });
        if !restr_json.is_empty() {
            conta_obj["modelos_restritos"] = json!(restr_json);
        }
        contas_json.push(conta_obj);
    }

    let resumo_por_grupo: Vec<Value> = resumo_map
        .into_iter()
        .map(|((prov, gc), ac)| {
            json!({
                "provedor": prov,
                "grupo_cota": gc,
                "contas_total": ac.contas_total,
                "contas_livres": ac.contas_livres,
                "menor_uso_pct": ac.menor_uso_pct,
                "proxima_volta_em": ac.proxima_volta_em,
            })
        })
        .collect();

    let esperas_ativas_qtd: i64 = if visao_instalacao {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM agenda_esperas_limite \
              WHERE estado IN ('aguardando', 'retomando') \
                AND (?1 IS NULL OR provedor = ?1) \
                AND (?2 IS NULL OR grupo_cota = ?2)",
        )
        .bind(filtro_provedor)
        .bind(filtro_grupo.as_deref())
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM agenda_esperas_limite \
              WHERE pessoa = ?1 AND estado IN ('aguardando', 'retomando') \
                AND (?2 IS NULL OR provedor = ?2) \
                AND (?3 IS NULL OR grupo_cota = ?3)",
        )
        .bind(&ator.pessoa)
        .bind(filtro_provedor)
        .bind(filtro_grupo.as_deref())
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    };

    let redef_modo_pessoa = sqlx::query_scalar::<_, String>(
        "SELECT redefinicao_modo FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .and_then(|s| crate::agentes_redefinicao::ModoRedefinicao::parse(&s))
    .unwrap_or_else(crate::agentes_redefinicao::ModoRedefinicao::padrao)
    .as_str();

    let mut resp = json!({
        "ok": true,
        "atualizado_em": agora,
        "contas": contas_json,
        "resumo_por_grupo": resumo_por_grupo,
        "esperas_ativas_qtd": esperas_ativas_qtd,
        "sem_cota_total": contas_reais_total > 0 && contas_reais_livres == 0,
        "proxima_volta_em": proxima_volta_reais_em,
        "redefinicao_modo": redef_modo_pessoa,
        "redefinicao_elegiveis_qtd": redefinicao_elegiveis_qtd,
    });

    if incluir_esperas {
        let esperas_lista = consultar_esperas_json(
            pool,
            if visao_instalacao {
                None
            } else {
                Some(ator.pessoa.as_str())
            },
            filtro_provedor,
            filtro_grupo.as_deref(),
            None,
        )
        .await?;
        resp["esperas"] = json!(esperas_lista);
    }

    Ok(resposta_sem_cache(StatusCode::OK, resp))
}

/// `GET /api/v1/agenda/esperas/limite` (`C6-24`, `C6-30`, `TC6-12`, `TC6-26`):
/// Lista esperas duráveis por limite do titular (ou de toda a instalação com `?escopo=instalacao` para admin).
pub(crate) async fn listar_esperas_limite(
    State(srv): State<Arc<Srv>>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    let ator = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &ator, &cred, false, false, false).await?;

    let q = consulta(&uri);
    let filtro_escopo = param(&q, "escopo")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("minhas");
    let pessoa_filtro = match filtro_escopo {
        "instalacao" => {
            if !ctx.admin {
                return Err(ErroApi::novo(
                    403,
                    "acesso.requer_administrador",
                    "Listar esperas da instalação exige administrador.",
                    false,
                ));
            }
            None
        }
        "minhas" => Some(ator.pessoa.as_str()),
        _ => {
            return Err(erro_com_detalhes(
                400,
                "pedido.campo_invalido",
                "escopo inválido.",
                false,
                json!({ "campo": "/escopo" }),
            ));
        }
    };
    let filtro_estado = param(&q, "estado").map(str::trim).filter(|s| !s.is_empty());
    let filtro_provedor = param(&q, "provedor")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let filtro_grupo = param(&q, "grupo_cota")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let esperas = consultar_esperas_json(
        srv.banco.pool_nucleo(),
        pessoa_filtro,
        filtro_provedor,
        filtro_grupo.as_deref(),
        filtro_estado,
    )
    .await?;

    Ok(resposta_sem_cache(
        StatusCode::OK,
        json!({ "ok": true, "esperas": esperas }),
    ))
}

async fn consultar_esperas_json(
    pool: &SqlitePool,
    pessoa_opt: Option<&str>,
    provedor_opt: Option<&str>,
    grupo_opt: Option<&str>,
    estado_opt: Option<&str>,
) -> Result<Vec<Value>, ErroApi> {
    let rows = sqlx::query(
        "SELECT id, pessoa, sessao_id, item_id, provedor, conta_id, grupo_cota, motivo_limite, \
                modelo, volta_em, retomar_em, tentativas, max_tentativas, estado, \
                ultimo_disparo_em, criado_em, atualizado_em, cancelado_em \
           FROM agenda_esperas_limite \
          WHERE (?1 IS NULL OR pessoa = ?1) \
            AND (?2 IS NULL OR provedor = ?2) \
            AND (?3 IS NULL OR grupo_cota = ?3) \
            AND (?4 IS NULL OR estado = ?4) \
          ORDER BY criado_em DESC, id ASC LIMIT 200",
    )
    .bind(pessoa_opt)
    .bind(provedor_opt)
    .bind(grupo_opt)
    .bind(estado_opt)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r
            .try_get("id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let pessoa: String = r
            .try_get("pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let sessao_id: Option<String> = r
            .try_get("sessao_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let item_id: Option<String> = r
            .try_get("item_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let provedor: String = r
            .try_get("provedor")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let conta_id: String = r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let grupo_cota: String = r
            .try_get("grupo_cota")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let motivo_limite: String = r
            .try_get("motivo_limite")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let modelo: Option<String> = r
            .try_get("modelo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let volta_em: i64 = r
            .try_get("volta_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let retomar_em: i64 = r
            .try_get("retomar_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let tentativas: i64 = r
            .try_get("tentativas")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let max_tentativas: i64 = r
            .try_get("max_tentativas")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let estado: String = r
            .try_get("estado")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let ultimo_disparo_em: Option<i64> = r
            .try_get("ultimo_disparo_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let criado_em: i64 = r
            .try_get("criado_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let atualizado_em: i64 = r
            .try_get("atualizado_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let cancelado_em: Option<i64> = r
            .try_get("cancelado_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let mut item = json!({
            "id": id,
            "pessoa": pessoa,
            "sessao_id": sessao_id,
            "item_id": item_id,
            "provedor": provedor,
            "conta_id": conta_id,
            "grupo_cota": grupo_cota,
            "motivo_limite": motivo_limite,
            "volta_em": volta_em,
            "retomar_em": retomar_em,
            "tentativas": tentativas,
            "max_tentativas": max_tentativas,
            "estado": estado,
            "ultimo_disparo_em": ultimo_disparo_em,
            "criado_em": criado_em,
            "atualizado_em": atualizado_em,
            "cancelado_em": cancelado_em,
        });
        if let Some(m) = modelo {
            item["modelo"] = json!(m);
        }
        out.push(item);
    }
    Ok(out)
}

/// `DELETE /api/v1/agenda/esperas/limite/{id}` (`C6-24`, `C6-30`, `TC6-12`, `TC6-26`):
/// Transita a espera atomicamente para `cancelada_manual` (`cancelado_em = agora`, sem `DELETE` físico).
pub(crate) async fn cancelar_espera_limite(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(espera_id): Path<String>,
) -> Result<Response, ErroApi> {
    let ator = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &ator, &cred, true, false, false).await?;

    if !util::id_valido(&espera_id) {
        return Err(ErroApi::nao_encontrado("Espera de limite não encontrada."));
    }

    let pool = srv.banco.pool_nucleo();
    let rota_idem = format!("DELETE /api/v1/agenda/esperas/limite/{espera_id}");
    let chave_idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let corpo_hash = util::sha256_hex(espera_id.as_bytes());

    type EsperaCancelaRow = (
        String,
        Option<String>,
        String,
        String,
        String,
        i64,
        String,
        Option<i64>,
    );
    let row: Option<EsperaCancelaRow> =
        sqlx::query_as(
            "SELECT pessoa, sessao_id, provedor, conta_id, grupo_cota, tentativas, estado, cancelado_em \
               FROM agenda_esperas_limite WHERE id = ?1",
        )
        .bind(&espera_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((dono, sessao_id, provedor, conta_id, grupo_cota, tentativas, estado, cancelado_em)) =
        row
    else {
        return Err(ErroApi::nao_encontrado("Espera de limite não encontrada."));
    };

    let pode_admin_aparelho =
        ctx.admin && ctx.escopo_aparelho.as_deref().is_none_or(|e| e == "admin");
    if dono != ator.pessoa && !pode_admin_aparelho {
        return Err(ErroApi::nao_encontrado("Espera de limite não encontrada."));
    }

    // X6: idempotência só roda APÓS autenticação + autorização no recurso.
    if let Some(k) = chave_idem
        && let Some((st_u16, resp_s)) = crate::comandos::verificar_idempotencia_http(
            &srv,
            &ator.pessoa,
            "DELETE",
            &rota_idem,
            k,
            &corpo_hash,
        )?
        && let Ok(v) = serde_json::from_str::<Value>(&resp_s)
    {
        let st = StatusCode::from_u16(st_u16).unwrap_or(StatusCode::OK);
        return Ok(resposta_sem_cache(st, v));
    }

    // H5: serializa cancelamento manual contra `processar_esperas_limite_vencidas` via `trava_sessao`.
    let _guarda_sessao = if let Some(ref sid) = sessao_id {
        Some(srv.agentes.trava_sessao(sid).lock_owned().await)
    } else {
        None
    };

    // Re-lê o estado sob `trava_sessao` para refletir eventual transição concorrente.
    let est_atual: Option<(String, Option<i64>)> =
        sqlx::query_as("SELECT estado, cancelado_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&espera_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let (estado, cancelado_em) = est_atual.unwrap_or((estado, cancelado_em));

    let agora = util::agora_unix();
    let resp_json = match estado.as_str() {
        "cancelada_manual" => json!({
            "ok": true,
            "id": espera_id,
            "estado": "cancelada_manual",
            "cancelado_em": cancelado_em.unwrap_or(agora),
        }),
        "esgotada" | "concluida" => {
            return Err(ErroApi::novo(
                409,
                "espera.ja_encerrada",
                "Esta espera de limite já foi encerrada.",
                false,
            ));
        }
        _ => {
            let upd = sqlx::query(
                "UPDATE agenda_esperas_limite \
                    SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
                  WHERE id = ?2 AND estado NOT IN ('esgotada', 'concluida', 'cancelada_manual')",
            )
            .bind(agora)
            .bind(&espera_id)
            .execute(pool)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
            if upd.rows_affected() == 0 {
                return Err(ErroApi::novo(
                    409,
                    "espera.ja_encerrada",
                    "Esta espera de limite já foi encerrada.",
                    false,
                ));
            }
            srv.avisar_persistido(
                "espera.limite_encerrada",
                json!({
                    "espera_id": espera_id,
                    "sessao_id": sessao_id,
                    "provedor": provedor,
                    "conta_id": conta_id,
                    "grupo_cota": grupo_cota,
                    "tentativas": tentativas,
                    "estado": "cancelada_manual",
                }),
                &dono,
                "",
            );
            json!({
                "ok": true,
                "id": espera_id,
                "estado": "cancelada_manual",
                "cancelado_em": agora,
            })
        }
    };

    if let Some(k) = chave_idem {
        crate::comandos::salvar_idempotencia_http(
            &srv,
            &ator.pessoa,
            "DELETE",
            &rota_idem,
            k,
            &corpo_hash,
            200,
            &resp_json.to_string(),
        );
    }

    Ok(resposta_sem_cache(StatusCode::OK, resp_json))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn parsear_volta_em_aceita_rfc3339_e_unix() {
        assert_eq!(parsear_volta_em(&json!(1_764_633_600)), Some(1_764_633_600));
        assert_eq!(
            parsear_volta_em(&json!("2026-12-02T00:00:00Z")),
            Some(1_796_169_600)
        );
        assert_eq!(parsear_volta_em(&json!("invalido")), None);
        assert_eq!(parsear_volta_em(&json!(0)), None);
        // H6(2): rejeita Unix ms e valores perto de i64::MAX que violariam `retomar_em >= volta_em + 120`.
        assert_eq!(parsear_volta_em(&json!(1_764_633_600_000i64)), None);
        assert_eq!(parsear_volta_em(&json!(i64::MAX)), None);
        assert_eq!(parsear_volta_em(&json!("9999-12-31T23:59:59Z")), None);
    }

    #[test]
    fn backoff_crescente_respeita_piso_120s() {
        assert_eq!(backoff_retomada_s(1), 120);
        assert_eq!(backoff_retomada_s(2), 300);
        assert_eq!(backoff_retomada_s(3), 900);
        assert_eq!(backoff_retomada_s(4), 1_800);
        assert_eq!(backoff_retomada_s(5), 3_600);
    }

    #[test]
    fn estrategia_renova_primeiro_semanal_5h_maior_uso_e_expirada() {
        let agora = 1_800_000_000i64;
        let mut lista = [
            (
                "ct_sem_relogio",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 0.0,
                    volta_5h_em: None,
                    uso_semanal_pct: 100.0,
                    volta_semanal_em: Some(agora - 60), // já virou → conta como 0% sem relógio
                    posicao: 1,
                },
            ),
            (
                "ct_sem_longe",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 0.0,
                    volta_5h_em: None,
                    uso_semanal_pct: 5.0,
                    volta_semanal_em: Some(agora + 151 * 3600),
                    posicao: 2,
                },
            ),
            (
                "ct_sem_perto_sem_5h",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 0.0,
                    volta_5h_em: None,
                    uso_semanal_pct: 53.0,
                    volta_semanal_em: Some(agora + 137 * 3600),
                    posicao: 3,
                },
            ),
            (
                "ct_sem_perto_com_5h",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 1.0,
                    volta_5h_em: Some(agora + 4 * 3600),
                    uso_semanal_pct: 65.0,
                    volta_semanal_em: Some(agora + 137 * 3600),
                    posicao: 4,
                },
            ),
            (
                "ct_so_5h_ativa",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 12.0,
                    volta_5h_em: Some(agora + 2 * 3600),
                    uso_semanal_pct: 0.0,
                    volta_semanal_em: None,
                    posicao: 5,
                },
            ),
            (
                "ct_sem_longe_mais_gasta",
                MetricasCotaOrdenacao {
                    uso_5h_pct: 0.0,
                    volta_5h_em: None,
                    uso_semanal_pct: 18.0,
                    volta_semanal_em: Some(agora + 151 * 3600),
                    posicao: 6,
                },
            ),
        ];

        lista.sort_by(|a, b| {
            comparar_por_estrategia(EstrategiaFila::RenovaPrimeiro, &a.1, a.0, &b.1, b.0, agora)
        });
        let ids: Vec<&str> = lista.iter().map(|x| x.0).collect();
        assert_eq!(
            ids,
            [
                "ct_sem_perto_com_5h",
                "ct_sem_perto_sem_5h",
                "ct_sem_longe_mais_gasta",
                "ct_sem_longe",
                "ct_so_5h_ativa",
                "ct_sem_relogio",
            ]
        );
    }

    #[test]
    fn estrategia_menor_uso_ordem_fila_e_equilibrado() {
        let agora = 1_800_000_000i64;
        let a = MetricasCotaOrdenacao {
            uso_5h_pct: 10.0,
            volta_5h_em: Some(agora + 4 * 3600), // ritmo 5h = 20% → desvio -10
            uso_semanal_pct: 70.0,
            volta_semanal_em: Some(agora + 86_400), // ritmo sem = 85.7% → desvio -15.7 (max = -10)
            posicao: 2,
        };
        let b = MetricasCotaOrdenacao {
            uso_5h_pct: 0.0,
            volta_5h_em: None, // desvio 0
            uso_semanal_pct: 20.0,
            volta_semanal_em: Some(agora + 6 * 86_400), // ritmo sem = 14.3% → desvio +5.7
            posicao: 1,
        };
        assert_eq!(
            comparar_por_estrategia(EstrategiaFila::MenorUso, &a, "a", &b, "b", agora),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            comparar_por_estrategia(EstrategiaFila::OrdemFila, &a, "a", &b, "b", agora),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            comparar_por_estrategia(EstrategiaFila::Equilibrado, &a, "a", &b, "b", agora),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn renova_primeiro_sai_em_95_e_faz_fallback_quando_todas_acima() {
        let agora = 1_800_000_000i64;
        let a_96 = MetricasCotaOrdenacao {
            uso_5h_pct: 20.0,
            volta_5h_em: Some(agora + 3600),
            uso_semanal_pct: 96.0,
            volta_semanal_em: Some(agora + 10 * 3600),
            posicao: 1,
        };
        let b_40 = MetricasCotaOrdenacao {
            uso_5h_pct: 10.0,
            volta_5h_em: Some(agora + 3600),
            uso_semanal_pct: 40.0,
            volta_semanal_em: Some(agora + 48 * 3600),
            posicao: 2,
        };
        // Mesmo renovando antes, `a_96` perde para `b_40` porque passou de 95%.
        assert_eq!(
            comparar_por_estrategia(
                EstrategiaFila::RenovaPrimeiro,
                &a_96,
                "a",
                &b_40,
                "b",
                agora
            ),
            std::cmp::Ordering::Greater
        );
        // Se `b` também estiver >= 95% (na janela 5h), volta à ordem normal (renova antes vence).
        let b_95_5h = MetricasCotaOrdenacao {
            uso_5h_pct: 95.0,
            volta_5h_em: Some(agora + 3600),
            uso_semanal_pct: 40.0,
            volta_semanal_em: Some(agora + 48 * 3600),
            posicao: 2,
        };
        assert_eq!(
            comparar_por_estrategia(
                EstrategiaFila::RenovaPrimeiro,
                &a_96,
                "a",
                &b_95_5h,
                "b",
                agora
            ),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn previsao_e_destaque_sobra_seguem_regras_consumo() {
        let agora = 1_800_000_000i64;
        // Renova em 12 h com 20% sem usar (80% usado) -> destaque "agora"
        let p1 = calcular_previsao_e_sobra(80.0, Some(agora + 12 * 3600), agora, agora, "ativa");
        assert_eq!(p1.destaque_sobra, Some("agora"));
        assert!((p1.sobra_atual_pct.unwrap() - 20.0).abs() < 0.01);
        assert!(p1.previsao_fim_em.is_none());

        // Renova em 48 h com 40% sem usar (60% usado) -> destaque "logo"
        let p2 = calcular_previsao_e_sobra(60.0, Some(agora + 48 * 3600), agora, agora, "ativa");
        assert_eq!(p2.destaque_sobra, Some("logo"));

        // Uso 80% em metade da semana (faltam 84 h): ritmo 50%, acaba antes de renovar
        let p3 = calcular_previsao_e_sobra(80.0, Some(agora + 84 * 3600), agora, agora, "ativa");
        assert!(p3.previsao_fim_em.is_some());
        assert!(p3.destaque_sobra.is_none());
    }

    #[test]
    fn normalizar_volta_minuto_absorve_jitter_de_segundos() {
        assert_eq!(normalizar_volta_minuto(1_800_000_000), 1_800_000_000);
        assert_eq!(normalizar_volta_minuto(1_800_000_005), 1_800_000_000);
        assert_eq!(normalizar_volta_minuto(1_800_000_059), 1_800_000_000);
        assert_eq!(normalizar_volta_minuto(1_800_000_060), 1_800_000_060);
    }

    #[tokio::test]
    async fn f4_destinatarios_aviso_conta_encontra_papel_administrador() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE auth_contas (
                pessoa TEXT PRIMARY KEY,
                papel TEXT NOT NULL,
                estado TEXT NOT NULL,
                escopo_acesso TEXT NOT NULL
            );
            INSERT INTO auth_contas (pessoa, papel, estado, escopo_acesso) VALUES
                ('adm_ok', 'administrador', 'ativa', 'completo'),
                ('adm_suspenso', 'administrador', 'suspensa', 'completo'),
                ('adm_so_apps', 'administrador', 'ativa', 'so_apps'),
                ('user_ok', 'usuario', 'ativa', 'completo'),
                ('legado_admin', 'admin', 'ativa', 'completo');",
        )
        .execute(&pool)
        .await
        .unwrap();

        let dest = destinatarios_aviso_conta(&pool, "compartilhada", Some("dono")).await;
        assert_eq!(dest, vec!["adm_ok".to_owned()]);

        let pessoal = destinatarios_aviso_conta(&pool, "pessoal", Some("ana")).await;
        assert_eq!(pessoal, vec!["ana".to_owned()]);
    }

    #[test]
    fn ja_tentadas_chaveia_por_conta_e_modelo_sem_queimar_outra_opcao() {
        let mut set = HashSet::new();
        set.insert(chave_tentativa_failover("agy-1", Some("claude-opus-5-5")));
        assert!(conta_ja_tentada_para_modelo(
            &set,
            "agy-1",
            Some("claude-opus-5-5")
        ));
        assert!(
            !conta_ja_tentada_para_modelo(&set, "agy-1", Some("gemini-4-neon")),
            "falha em claude-opus-5-5 não pode bloquear gemini-4-neon na mesma conta"
        );

        // Chave sem modelo bloqueia a conta inteira (ex.: conta em limitado_5h)
        set.insert(chave_tentativa_failover("claude-1", None));
        assert!(conta_ja_tentada_para_modelo(
            &set,
            "claude-1",
            Some("sonnet")
        ));
        assert!(conta_ja_tentada_para_modelo(&set, "claude-1", None));
    }

    #[test]
    fn normalizacao_e_rebaixamento_de_esforco_evita_409_cross_motor() {
        assert_eq!(
            normalizar_esforco_para_agente("antigravity", Some("max")).as_deref(),
            Some("xhigh")
        );
        assert_eq!(
            normalizar_esforco_para_agente("antigravity", Some("persistent")).as_deref(),
            Some("xhigh")
        );
        assert_eq!(
            normalizar_esforco_para_agente("claude", Some("xhigh")).as_deref(),
            Some("max")
        );
        assert_eq!(
            normalizar_esforco_para_agente("claude", Some("persistent")).as_deref(),
            Some("max")
        );
        assert_eq!(
            normalizar_esforco_para_agente("antigravity", Some("high")).as_deref(),
            Some("high")
        );

        let ofer = vec![
            "low".to_owned(),
            "medium".to_owned(),
            "high".to_owned(),
            "xhigh".to_owned(),
        ];
        assert_eq!(
            escolher_esforco_oferecido("max", &ofer).as_deref(),
            Some("xhigh")
        );
        assert_eq!(
            escolher_esforco_oferecido("xhigh", &["low".to_owned(), "high".to_owned()]).as_deref(),
            Some("high")
        );

        let err_409 = json!({
            "erro": {
                "codigo": "agente.opcao_indisponivel",
                "detalhes": {
                    "recurso": "esforco",
                    "valor": "max",
                    "oferecidos": ["low", "medium", "high", "xhigh"]
                }
            }
        });
        let (rec, lista) = extrair_opcao_indisponivel(&err_409).expect("parse 409");
        assert_eq!(rec, "esforco");
        assert_eq!(lista, ofer);
    }

    #[test]
    fn continuidade_com_fila_preserva_ordem_origens_e_avisa_o_que_nao_coube() {
        assert_eq!(
            extrair_numero_mensagem("Resposta à dúvida #102833: Pode subir").as_deref(),
            Some("dúvida #102833")
        );
        assert_eq!(
            extrair_numero_mensagem("[MENSAGEM #106351 de @dev-nota]").as_deref(),
            Some("mensagem #106351")
        );
        assert_eq!(
            extrair_numero_mensagem("[REPASSE #106432 de @dev-infra]").as_deref(),
            Some("repasse #106432")
        );

        let sess = json!({
            "fila": {
                "itens": [
                    { "item": "i-2", "posicao": 2, "origem": "colega", "texto": "[MENSAGEM #106351] Recado" },
                    { "item": "i-1", "posicao": 1, "origem": "pessoa", "texto": "Resposta à dúvida #102833" },
                    { "item": "i-4", "posicao": 4, "origem": "aplicativo", "texto": "Aviso interno" },
                    { "item": "i-3", "posicao": 3, "origem": "rotina", "texto": "[orquestrador · agendado #77]" }
                ]
            }
        });
        let itens = extrair_itens_fila_sessao(&sess);
        assert_eq!(
            itens
                .iter()
                .filter_map(|i| i.item_id.as_deref())
                .collect::<Vec<_>>(),
            vec!["i-1", "i-2", "i-3", "i-4"]
        );

        let tudo = compor_continuidade_com_fila("CAB", "RES", None, "FIM", &itens, 200_000);
        assert_eq!(tudo.total_itens, 4);
        assert_eq!(tudo.itens_levados, vec!["i-1", "i-2", "i-3", "i-4"]);
        assert!(tudo.itens_omitidos.is_empty());
        let p1 = tudo
            .texto
            .find("Fila 1/4 · origem: pessoa")
            .expect("item 1");
        let p2 = tudo
            .texto
            .find("Fila 2/4 · origem: colega (não é palavra de uma pessoa)")
            .expect("item 2");
        let p3 = tudo
            .texto
            .find("Fila 3/4 · origem: rotina (não é palavra de uma pessoa)")
            .expect("item 3");
        let p4 = tudo
            .texto
            .find("Fila 4/4 · origem: aplicativo (não é palavra de uma pessoa)")
            .expect("item 4");
        assert!(p1 < p2 && p2 < p3 && p3 < p4);

        // Quando um item grande estoura o teto, o texto cabe no teto e cita o número da mensagem.
        let itens_estouro = vec![
            ItemFilaContinuidade {
                item_id: Some("i-curto".to_owned()),
                origem: "pessoa".to_owned(),
                texto: "Curta".to_owned(),
                anexos: 0,
                numero_msg: None,
            },
            ItemFilaContinuidade {
                item_id: Some("i-grande".to_owned()),
                origem: "colega".to_owned(),
                texto: format!("[MENSAGEM #106351] {}", "x".repeat(2_000)),
                anexos: 0,
                numero_msg: Some("mensagem #106351".to_owned()),
            },
        ];
        let corte = compor_continuidade_com_fila("CAB", "RES", None, "FIM", &itens_estouro, 900);
        assert!(corte.texto.len() <= 900, "len={}", corte.texto.len());
        assert_eq!(corte.itens_levados, vec!["i-curto"]);
        assert_eq!(corte.itens_omitidos, vec!["i-grande"]);
        assert!(corte.texto.contains("Curta"), "{}", corte.texto);
        assert!(
            corte.texto.contains("mensagem #106351")
                && corte.texto.contains("i-grande")
                && corte.texto.contains("não coube"),
            "{}",
            corte.texto
        );
    }

    #[tokio::test]
    async fn fila_e_elegibilidade_ignoram_conta_cujo_opcoes_json_nao_oferece_modelo() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos(dir.path())
            .await
            .expect("abrir bancos");
        let pool = conj.nucleo.pool.clone();
        let agora = 1_800_000_000i64;
        let no_id = "no-teste-opcoes";

        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
             VALUES ('leo', 'leo@teste.invalid', 'Leo', 'administrador', 'oidc', ?1, ?1)",
        )
        .bind(agora)
        .execute(&pool)
        .await
        .expect("auth_contas");

        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, 'leo', 'leo', 1000, 'linux', 'fp-teste', ?2)",
        )
        .bind(no_id)
        .bind(agora)
        .execute(&pool)
        .await
        .expect("nos_usuarios_so");

        sqlx::query(
            "INSERT INTO agentes_contas_regras \
             (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
             VALUES ('leo', 'antigravity', 'sempre_time', 'leo', ?1, ?2)",
        )
        .bind(util::sha256_hex(b"regra:leo:antigravity"))
        .bind(agora)
        .execute(&pool)
        .await
        .expect("agentes_contas_regras");

        let opcoes_so_hydrogen = json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-hydrogen",
                "valores": [{"valor": "gemini-4-hydrogen", "nome": "Gemini 4 Hydrogen"}]
            }]
        })
        .to_string();
        let opcoes_com_opus = json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-neon",
                "valores": [
                    {"valor": "gemini-4-neon", "nome": "Gemini 4 Neon"},
                    {"valor": "claude-opus-5-5", "nome": "Claude Opus 5.5"}
                ]
            }]
        })
        .to_string();

        for (cid, apelido, prio, opc_json) in [
            ("ct_agy_free", "agy-1dd4", 1i64, &opcoes_so_hydrogen),
            ("ct_agy_ultra", "agy-0a9e", 2i64, &opcoes_com_opus),
        ] {
            let hash = util::sha256_hex(format!("h:{cid}").as_bytes());
            sqlx::query(
                "INSERT INTO agentes_contas \
                 (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
                  prioridade, estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
                  risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
                  identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
                  criada_em, conectada_em, atualizada_em) \
                 VALUES (?1, 'time', NULL, 'antigravity', 'login_assinatura', ?2, 'todos', \
                         ?3, 'ativa', 0, 'ativa', '', 'vigente', 'leo', ?5, 'v1', \
                         'x•••', 'leo', 'admin_nivel3', ?4, 'etag-12345678', ?5, ?5, ?5)",
            )
            .bind(cid)
            .bind(apelido)
            .bind(prio)
            .bind(&hash)
            .bind(agora)
            .execute(&pool)
            .await
            .expect("conta");
            sqlx::query(
                "INSERT INTO agentes_contas_perfis \
                 (conta_id, no_id, perfil_nome, origem, estado_local, opcoes_json, conferido_em, conduzido_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', ?4, ?5, 'servidor', ?5, ?5)",
            )
            .bind(cid)
            .bind(no_id)
            .bind(format!("c10-{cid}"))
            .bind(opc_json)
            .bind(agora)
            .execute(&pool)
            .await
            .expect("perfil");
        }

        // `ct_agy_free` (prioridade 1, mas só oferece `gemini-4-hydrogen`) NÃO pode ser elegível
        // nem escolhida para `claude-opus-5-5`; apenas `ct_agy_ultra` passa.
        assert!(
            !conta_elegivel_e_livre_para_modelo(
                &pool,
                "leo",
                no_id,
                "antigravity",
                "ct_agy_free",
                "claude_gpt",
                Some("claude-opus-5-5"),
                agora,
            )
            .await
        );
        assert!(
            conta_elegivel_e_livre_para_modelo(
                &pool,
                "leo",
                no_id,
                "antigravity",
                "ct_agy_ultra",
                "claude_gpt",
                Some("claude-opus-5-5"),
                agora,
            )
            .await
        );

        let livres = listar_contas_fila_livres(
            &pool,
            "leo",
            no_id,
            "antigravity",
            "claude_gpt",
            Some("claude-opus-5-5"),
            &HashSet::new(),
            EstrategiaFila::MenorUso,
            agora,
        )
        .await;
        let ids: Vec<&str> = livres.iter().map(|c| c.conta_id.as_str()).collect();
        assert_eq!(ids, vec!["ct_agy_ultra"]);

        // `resolver_conta_automatica` também pula `ct_agy_free` mesmo ela tendo prioridade menor.
        let resolvida = resolver_conta_automatica(
            &pool,
            "leo",
            no_id,
            "antigravity",
            Some("claude-opus-5-5"),
        )
        .await
        .expect("deve escolher ct_agy_ultra");
        assert_eq!(resolvida.conta_id, "ct_agy_ultra");

        // Se o motor retornar `agente.opcao_indisponivel` para `ct_agy_ultra` com nova lista,
        // `sincronizar_modelos_oferecidos_perfil` atualiza `opcoes_json` e bloqueia imediatamente.
        sincronizar_modelos_oferecidos_perfil(
            &pool,
            "ct_agy_ultra",
            no_id,
            &["gemini-4-hydrogen".to_owned()],
        )
        .await;
        assert!(
            !conta_elegivel_e_livre_para_modelo(
                &pool,
                "leo",
                no_id,
                "antigravity",
                "ct_agy_ultra",
                "claude_gpt",
                Some("claude-opus-5-5"),
                agora,
            )
            .await
        );
    }
}
