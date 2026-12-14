//! M1-WIRE-2a: catch-up delta em uma viagem (`CADERNO-9` `CM-29`, `CM-30`) e cursor `A4`
//! (`CM-28.3`). A regra mora em `nucleo_clientes_nativos::delta_e_a4`; aqui só a costura.
//!
//! `GET /api/v1/sincronizar/delta?desde_seq=g1:<n>&limite=<1..1000>` devolve, numa resposta:
//! - `modo`: `delta` ou `ressincronizar` (cursor sem versão, adiantado ou fora da retenção de
//!   7 dias; motivo em `motivo`), sempre com `seq_atual` (`g1:<n>`) para o cliente reabrir o SSE;
//! - `eventos` da pessoa (`eventos_consumo.pessoa`, índice `idx_ev_consumo_pessoa_seq`, `LIMIT`)
//!   em ordem de `seq_global`, sem perda nem duplicata, e `tem_mais` quando passou do `limite`;
//! - `contagens_por_ti` (`avisos_contadores`, contador da escrita, nunca `COUNT`), `leituras`
//!   (`estados_leitura`, as 200 mais recentes) e `versao_ativos`.
//!
//! **Isolamento.** Evento com `area_id` só sai se a pessoa for membro da área agora
//! (`areas_srv.eh_membro_sync`, relido a cada chamada, como o filtro do SSE); o cursor anda por
//! cima do que foi filtrado. **Cursor A4.** A crate grava o maior `seq` entregue por credencial
//! em `a4_entregas_cursor` (`dev:<aparelho>`, `web:<sessão>` ou `pessoa`), e o servidor soma o
//! mesmo `seq` ao `entregues_seq` em memória que a guarda do `visto_ate_evento_id` usa.
//!
//! `area` e `sessao_ativa` (`CM-30.1`) são aceitos e conferidos no formato, mas não recortam a
//! resposta: a crate pagina por pessoa (divergência declarada no relato da M1-WIRE-2).
//!
//! Assinaturas (lidas, sem compilar): `delta_e_a4.rs:228` `sincronizar_delta(&SqlitePool eventos,
//! &SqlitePool núcleo, PedidoSincronizarDelta<'_>) -> Result<RespostaSincronizarDelta, _>`;
//! `RespostaSincronizarDelta { modo, motivo_ressincronizar, proximo_cursor, tem_mais, eventos }`;
//! `EventoDeltaItem { seq_global, cursor, evento_id, sessao_id, no_id, area_id, nome, hora,
//! envelope_json, criado_em }`. `RepositorioC6::obter_contadores_avisos(&self, &str)` `:7795`.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nucleo_clientes_nativos::delta_e_a4::{
    MAX_LIMITE_DELTA, ModoDelta, MotivoRessincronizar, PedidoSincronizarDelta, sincronizar_delta,
};
use serde_json::{Value, json};
use sqlx::Row;

use crate::api::{ErroApi, R};
use crate::i2_comum::{erro_c6, exigir_humano};
use crate::m1_aparelhos::{AparelhoAutenticado, erro};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// `limite` quando o pedido não diz (`CM-30.1`).
pub const LIMITE_PADRAO_DELTA: u32 = 500;

/// Leituras devolvidas por chamada (as mais recentes).
const LEITURAS_MAX: i64 = 200;

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new().route("/api/v1/sincronizar/delta", get(delta))
}

fn id_curto_valido(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Referência da credencial para o cursor A4: o aparelho, a sessão de navegador ou a pessoa.
fn credencial_ref(cred: &Credencial, ap: Option<&AparelhoAutenticado>) -> String {
    if let Some(a) = ap {
        return format!("dev:{}", a.0.aparelho_id);
    }
    if let Some(h) = cred.sessao_web.as_deref() {
        return format!("web:{}", h.get(..32).unwrap_or(h));
    }
    "pessoa".to_owned()
}

fn motivo_str(m: MotivoRessincronizar) -> &'static str {
    match m {
        MotivoRessincronizar::CursorInvalidoOuAusente => "cursor_invalido_ou_ausente",
        MotivoRessincronizar::ForaDaRetencao => "fora_da_retencao",
        MotivoRessincronizar::CursorAdiantado => "cursor_adiantado",
    }
}

/// `GET /api/v1/sincronizar/delta` (`CM-30`).
async fn delta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    ap: Option<Extension<AparelhoAutenticado>>,
    Query(qs): Query<HashMap<String, String>>,
) -> Response {
    delta_interno(&srv, &ident, &cred, ap.as_ref().map(|Extension(a)| a), &qs)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn delta_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    ap: Option<&AparelhoAutenticado>,
    qs: &HashMap<String, String>,
) -> R {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let limite = match qs.get("limite") {
        None => LIMITE_PADRAO_DELTA,
        Some(t) => t
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=MAX_LIMITE_DELTA).contains(n))
            .ok_or_else(|| ErroApi::invalido("limite deve estar entre 1 e 1000."))?,
    };
    for k in ["area", "sessao_ativa"] {
        if let Some(v) = qs.get(k)
            && !id_curto_valido(v)
        {
            return Err(ErroApi::invalido(&format!("{k} inválido.")));
        }
    }
    let desde = qs.get("desde_seq").map(String::as_str);
    if desde.is_some_and(|d| d.len() > 32) {
        return Err(ErroApi::invalido("desde_seq inválido."));
    }
    let agora = util::agora_unix();
    let cref = credencial_ref(cred, ap);
    let r = sincronizar_delta(
        srv.banco.pool_eventos(),
        srv.banco.pool_nucleo(),
        PedidoSincronizarDelta {
            pessoa: &ator.pessoa,
            credencial_ref: &cref,
            cursor_str: desde,
            limite,
            agora_s: agora,
        },
    )
    .await
    .map_err(erro)?;
    // Só o que foi de fato entregue conta para a guarda A4 (no `ressincronizar` a crate também
    // não avança `a4_entregas_cursor`).
    if r.modo == ModoDelta::Delta {
        srv.registrar_seq_entregue(&ator.pessoa, r.proximo_cursor.seq());
    }

    let eventos: Vec<Value> = r
        .eventos
        .iter()
        .filter(|ev| {
            ev.area_id.is_empty() || nucleo.areas_srv.eh_membro_sync(&ator.pessoa, &ev.area_id)
        })
        .map(|ev| {
            let dados: Value = serde_json::from_str(&ev.envelope_json).unwrap_or(Value::Null);
            json!({
                "seq": ev.cursor.to_string(),
                "nome": ev.nome,
                "evento_id": ev.evento_id,
                "sessao_id": ev.sessao_id,
                "area_id": ev.area_id,
                "hora": ev.hora,
                "criado_em": ev.criado_em,
                "envelope": dados,
            })
        })
        .collect();

    let c = nucleo
        .c6
        .obter_contadores_avisos(&ator.pessoa)
        .await
        .map_err(erro_c6)?;
    let leituras: Vec<Value> = sqlx::query(
        "SELECT recurso_tipo, recurso_id, lido_ate_seq FROM estados_leitura \
          WHERE pessoa = ?1 ORDER BY atualizado_em DESC LIMIT ?2",
    )
    .bind(&ator.pessoa)
    .bind(LEITURAS_MAX)
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler estados_leitura: {e}")))?
    .into_iter()
    .map(|l| {
        let seq: i64 = l.try_get("lido_ate_seq").unwrap_or(0);
        json!({
            "recurso_tipo": l.try_get::<String, _>("recurso_tipo").unwrap_or_default(),
            "recurso_id": l.try_get::<String, _>("recurso_id").unwrap_or_default(),
            "lido_ate": format!("g1:{}", seq.max(0)),
        })
    })
    .collect();

    let modo = match r.modo {
        ModoDelta::Delta => "delta",
        ModoDelta::Ressincronizar => "ressincronizar",
    };
    let mut corpo = json!({
        "ok": true,
        "modo": modo,
        "seq_atual": r.proximo_cursor.to_string(),
        "tem_mais": r.tem_mais,
        "eventos": eventos,
        "contagens_por_ti": {
            "nao_lidos_total": c.nao_lidos_total,
            "nao_lidos_rotinas": c.nao_lidos_rotinas,
            "nao_lidos_criticos": c.nao_lidos_criticos,
            "atualizado_em": c.atualizado_em,
        },
        "leituras": leituras,
        "versao_ativos": srv.ativos.versao,
    });
    if let Some(m) = r.motivo_ressincronizar {
        corpo["motivo"] = Value::String(motivo_str(m).to_owned());
    }
    let mut resp = (StatusCode::OK, Json(corpo)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}
