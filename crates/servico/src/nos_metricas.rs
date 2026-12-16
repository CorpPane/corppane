//! Telemetria ao vivo e histórico de 7 dias dos nós (Fatia 3).
//!
//! Cada nó (incluindo a VPS local) mede CPU %, RAM %, disco % e rede RX/TX em `/proc` e
//! `statvfs` e envia no bloco `carga` do `no.estado` periódico (30 s). O servidor grava até
//! 1 amostra por minuto em `nos_metricas`, mantém retenção de 7 dias e entrega a série
//! reduzida em `GET /api/v1/nos/{no}/metricas?janela=7d` para Conexões › Máquinas.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::api::ErroApi;
use crate::seguranca::Identidade;
use crate::{Srv, util};

/// Retenção do histórico de telemetria dos nós (7 dias).
pub const RETENCAO_METRICAS_S: i64 = 7 * 86_400;
/// Passo mínimo de gravação no banco por nó (1 minuto).
pub const PASSO_AMOSTRA_S: i64 = 60;
/// Teto de pontos devolvidos na série da API (redução de pontos).
pub const MAX_PONTOS_API: usize = 240;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PontoMetrica {
    pub em: i64,
    pub cpu_pct: Option<f64>,
    pub ram_pct: Option<f64>,
    pub disco_pct: Option<f64>,
    pub rede_rx_bps: Option<i64>,
    pub rede_tx_bps: Option<i64>,
}

fn arredondar2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn pct_de_bytes(total: Option<u64>, livre: Option<u64>) -> Option<f64> {
    let t = total.filter(|&x| x > 0)?;
    let l = livre?;
    let usado = t.saturating_sub(l);
    Some(arredondar2(
        (usado as f64 / t as f64 * 100.0).clamp(0.0, 100.0),
    ))
}

/// Extrai um [`PontoMetrica`] a partir do objeto `dados` de um evento/resposta `no.estado`.
pub fn extrair_de_no_estado(dados_estado: &Value, agora: i64) -> Option<PontoMetrica> {
    let carga = dados_estado.get("carga").filter(|v| v.is_object())?;
    let cpu_pct = carga
        .get("cpu_pct")
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .map(|x| arredondar2(x.clamp(0.0, 100.0)));
    let ram_pct = carga
        .get("ram_pct")
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .map(|x| arredondar2(x.clamp(0.0, 100.0)))
        .or_else(|| {
            pct_de_bytes(
                carga.get("mem_total_bytes").and_then(Value::as_u64),
                carga.get("mem_disponivel_bytes").and_then(Value::as_u64),
            )
        });
    let disco_pct = carga
        .get("disco_pct")
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .map(|x| arredondar2(x.clamp(0.0, 100.0)))
        .or_else(|| {
            pct_de_bytes(
                carga.get("disco_total_bytes").and_then(Value::as_u64),
                carga.get("disco_livre_bytes").and_then(Value::as_u64),
            )
        });
    let rede_rx_bps = carga
        .get("rede_rx_bps")
        .and_then(Value::as_i64)
        .filter(|&x| x >= 0);
    let rede_tx_bps = carga
        .get("rede_tx_bps")
        .and_then(Value::as_i64)
        .filter(|&x| x >= 0);

    if cpu_pct.is_none()
        && ram_pct.is_none()
        && disco_pct.is_none()
        && rede_rx_bps.is_none()
        && rede_tx_bps.is_none()
    {
        return None;
    }

    let em_bucket = (agora / PASSO_AMOSTRA_S) * PASSO_AMOSTRA_S;
    Some(PontoMetrica {
        em: em_bucket,
        cpu_pct,
        ram_pct,
        disco_pct,
        rede_rx_bps,
        rede_tx_bps,
    })
}

/// Grava a amostra extraída de `no.estado` em `nos_metricas` (até 1 amostra/min por nó).
pub async fn registrar_de_no_estado(srv: &Srv, no_id: &str, dados_estado: &Value) {
    let agora = util::agora_unix();
    let Some(p) = extrair_de_no_estado(dados_estado, agora) else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    let _ = sqlx::query(
        "INSERT INTO nos_metricas \
            (no_id, em, cpu_pct, ram_pct, disco_pct, rede_rx_bps, rede_tx_bps) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT (no_id, em) DO UPDATE SET \
            cpu_pct = COALESCE(excluded.cpu_pct, nos_metricas.cpu_pct), \
            ram_pct = COALESCE(excluded.ram_pct, nos_metricas.ram_pct), \
            disco_pct = COALESCE(excluded.disco_pct, nos_metricas.disco_pct), \
            rede_rx_bps = COALESCE(excluded.rede_rx_bps, nos_metricas.rede_rx_bps), \
            rede_tx_bps = COALESCE(excluded.rede_tx_bps, nos_metricas.rede_tx_bps)",
    )
    .bind(no_id)
    .bind(p.em)
    .bind(p.cpu_pct)
    .bind(p.ram_pct)
    .bind(p.disco_pct)
    .bind(p.rede_rx_bps)
    .bind(p.rede_tx_bps)
    .execute(pool)
    .await;
}

/// Remove amostras com mais de 7 dias (`RETENCAO_METRICAS_S`).
pub async fn podar_antigas(pool: &SqlitePool, agora: i64) -> u64 {
    let corte = agora.saturating_sub(RETENCAO_METRICAS_S);
    sqlx::query("DELETE FROM nos_metricas WHERE em < ?1")
        .bind(corte)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0)
}

fn media_opt_f64(vals: impl Iterator<Item = Option<f64>>) -> Option<f64> {
    let mut soma = 0.0;
    let mut n = 0usize;
    for v in vals.flatten() {
        soma += v;
        n += 1;
    }
    (n > 0).then(|| arredondar2(soma / n as f64))
}

fn media_opt_i64(vals: impl Iterator<Item = Option<i64>>) -> Option<i64> {
    let mut soma = 0i128;
    let mut n = 0i128;
    for v in vals.flatten() {
        soma += i128::from(v);
        n += 1;
    }
    (n > 0).then(|| (soma / n) as i64)
}

/// Reduz uma série ordenada para no máximo `max_pontos` agregando blocos consecutivos por média.
pub fn reduzir_pontos(pontos: Vec<PontoMetrica>, max_pontos: usize) -> Vec<PontoMetrica> {
    if max_pontos == 0 || pontos.len() <= max_pontos {
        return pontos;
    }
    let passo = pontos.len().div_ceil(max_pontos);
    let mut saida = Vec::with_capacity(max_pontos);
    for bloco in pontos.chunks(passo) {
        let Some(ultimo) = bloco.last() else {
            continue;
        };
        saida.push(PontoMetrica {
            em: ultimo.em,
            cpu_pct: media_opt_f64(bloco.iter().map(|p| p.cpu_pct)),
            ram_pct: media_opt_f64(bloco.iter().map(|p| p.ram_pct)),
            disco_pct: media_opt_f64(bloco.iter().map(|p| p.disco_pct)),
            rede_rx_bps: media_opt_i64(bloco.iter().map(|p| p.rede_rx_bps)),
            rede_tx_bps: media_opt_i64(bloco.iter().map(|p| p.rede_tx_bps)),
        });
    }
    saida
}

fn param_janela(uri: &Uri) -> &str {
    uri.query()
        .and_then(|q| {
            q.split('&')
                .find_map(|p| p.strip_prefix("janela="))
                .map(str::trim)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("7d")
}

/// `GET /api/v1/nos/{no}/metricas?janela=7d|24h` — histórico de CPU, RAM, disco e rede do nó.
pub async fn obter_metricas_no(
    State(srv): State<Arc<Srv>>,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
) -> Result<Response, ErroApi> {
    let a = ident.ator()?;
    let reg_no = crate::api::no_utilizavel(&srv, &a, &no)?;

    let janela = param_janela(&uri);
    let duracao_s = match janela {
        "24h" => 86_400,
        "7d" => RETENCAO_METRICAS_S,
        _ => return Err(ErroApi::invalido("janela: use 24h ou 7d.")),
    };

    let agora = util::agora_unix();
    let desde = agora.saturating_sub(duracao_s);
    let pool = srv.banco.pool_nucleo();

    let rows = sqlx::query(
        "SELECT em, cpu_pct, ram_pct, disco_pct, rede_rx_bps, rede_tx_bps \
           FROM nos_metricas \
          WHERE no_id = ?1 AND em >= ?2 \
          ORDER BY em ASC",
    )
    .bind(&no)
    .bind(desde)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut brutos = Vec::with_capacity(rows.len());
    for r in rows {
        brutos.push(PontoMetrica {
            em: r
                .try_get("em")
                .map_err(|e| ErroApi::interno(&e.to_string()))?,
            cpu_pct: r.try_get("cpu_pct").ok().flatten(),
            ram_pct: r.try_get("ram_pct").ok().flatten(),
            disco_pct: r.try_get("disco_pct").ok().flatten(),
            rede_rx_bps: r.try_get("rede_rx_bps").ok().flatten(),
            rede_tx_bps: r.try_get("rede_tx_bps").ok().flatten(),
        });
    }

    let atual = reg_no
        .ultimo_no_estado
        .as_ref()
        .and_then(|st| extrair_de_no_estado(st, agora))
        .or_else(|| brutos.last().cloned());
    let pontos = reduzir_pontos(brutos, MAX_PONTOS_API);

    let corpo = json!({
        "ok": true,
        "no": no,
        "janela": janela,
        "atual": atual,
        "pontos": pontos,
    });
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(corpo),
    )
        .into_response())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn extrai_metricas_com_fallback_de_bytes() {
        let dados = json!({
            "carga": {
                "cpu_pct": 42.5,
                "mem_total_bytes": 1000,
                "mem_disponivel_bytes": 250,
                "disco_total_bytes": 2000,
                "disco_livre_bytes": 1000,
                "rede_rx_bps": 4096,
                "rede_tx_bps": 2048
            }
        });
        let p = extrair_de_no_estado(&dados, 1_800_000_045).unwrap();
        assert_eq!(p.em, 1_800_000_000);
        assert_eq!(p.cpu_pct, Some(42.5));
        assert_eq!(p.ram_pct, Some(75.0));
        assert_eq!(p.disco_pct, Some(50.0));
        assert_eq!(p.rede_rx_bps, Some(4096));
        assert_eq!(p.rede_tx_bps, Some(2048));
    }

    #[test]
    fn reduz_pontos_para_teto_preservando_media() {
        let pts: Vec<PontoMetrica> = (0..1000)
            .map(|i| PontoMetrica {
                em: 1_800_000_000 + i * 60,
                cpu_pct: Some(50.0),
                ram_pct: Some(60.0),
                disco_pct: Some(30.0),
                rede_rx_bps: Some(1000),
                rede_tx_bps: Some(500),
            })
            .collect();
        let red = reduzir_pontos(pts, 200);
        assert!(red.len() <= 200);
        assert!(!red.is_empty());
        assert_eq!(red[0].cpu_pct, Some(50.0));
        assert_eq!(red[0].rede_rx_bps, Some(1000));
    }
}
