//! Aparência padrão da empresa no login e no portal (`aparencia_instancia`, migração
//! `090-aparencia-instancia.sql`, CorpPane 0.17.1 Frente C).
//!
//! Decisão fechada (sem upload de arquivo de fonte, sem alterar Bricolage Grotesque nos títulos,
//! sem relaxar `CSP_WEB` nem adicionar estilos inline):
//! - `GET /api/v1/publico/aparencia` (`ROTAS_PUBLICAS`, `Cache-Control: no-cache` + `ETag` +
//!   `304 Not Modified`): devolve apenas `{ ok: true, paleta, matiz, versao }`, com zero metadado
//!   privado.
//! - `GET /api/v1/config/aparencia` (autenticado): devolve
//!   `{ ok: true, paleta, matiz, atualizado_em, versao }`.
//! - `PUT /api/v1/config/aparencia` (admin completo humano + `X-Nucleo-Acao: 1` +
//!   `Idempotency-Key`): valida `paleta` na lista fechada de 10 paletas verificadas e `matiz`
//!   (`0..=355`, múltiplo de 5 ou `268` na paleta `grade`; recusado em paletas nomeadas para
//!   preservar pisos AA/AAA).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use nucleo_equipe::c3::{EscopoAcesso, EstadoConta, PapelContaS4};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    agora_ms, com_idempotencia, erro_c3, exigir_acao, exigir_admin_pessoa, exigir_ator,
    exigir_chave_idempotencia, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Rotas `/api/v1` deste módulo (mesma ordem registrada em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/publico/aparencia"),
    ("GET", "/api/v1/config/aparencia"),
    ("PUT", "/api/v1/config/aparencia"),
];

/// Rotas públicas sem login no filtro.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[("GET", "/api/v1/publico/aparencia")];

/// Lista fechada das 10 paletas verificadas de `scripts/gerar-paletas.mjs`.
pub const PALETAS_VERIFICADAS: [&str; 10] = [
    "grade",
    "oldschool",
    "matrix",
    "ambar",
    "contraste",
    "neutro",
    "noturno",
    "solar",
    "sepia",
    "lavanda",
];

/// Paleta padrão quando `aparencia_instancia` ainda não tem linha gravada.
pub const PALETA_PADRAO: &str = "grade";

/// Matiz padrão ("Ultramar") da paleta `grade` (`scripts/gerar-aparencia.mjs`).
pub const MATIZ_PADRAO_GRADE: u16 = 268;

/// Sub-roteador com as rotas deste módulo.
pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/publico/aparencia", get(obter_publica))
        .route(
            "/api/v1/config/aparencia",
            get(obter_config).put(definir_config),
        )
}

/// Estado persistido da aparência padrão da instância.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AparenciaInstancia {
    pub paleta: String,
    pub matiz: Option<u16>,
    pub atualizado_em: i64,
    pub versao: String,
}

impl AparenciaInstancia {
    fn padrao() -> Self {
        Self::com_campos(PALETA_PADRAO.to_owned(), Some(MATIZ_PADRAO_GRADE), 0)
    }

    fn com_campos(paleta: String, matiz: Option<u16>, atualizado_em: i64) -> Self {
        let bruto = format!("{paleta}:{matiz:?}:{atualizado_em}");
        let hex = util::sha256_hex(bruto.as_bytes());
        let versao = hex.get(..16).unwrap_or(&hex).to_owned();
        Self {
            paleta,
            matiz,
            atualizado_em,
            versao,
        }
    }

    fn etag(&self) -> String {
        format!("\"ap-{}\"", self.versao)
    }
}

/// Confere se `paleta` pertence à lista fechada das 10 paletas verificadas.
pub fn paleta_valida(paleta: &str) -> bool {
    PALETAS_VERIFICADAS.contains(&paleta)
}

/// Confere se `matiz` está em `0..=355` (múltiplo de 5 ou `268`, padrão Ultramar da grade).
pub fn matiz_valida(matiz: u16) -> bool {
    matiz <= 355 && (matiz.is_multiple_of(5) || matiz == MATIZ_PADRAO_GRADE)
}

/// Carrega o singleton `aparencia_instancia` (devolvendo o padrão verificado se ainda vazio).
pub async fn ler_aparencia_instancia(srv: &Srv) -> Result<AparenciaInstancia, ErroApi> {
    let Some(n) = srv.nucleo() else {
        return Ok(AparenciaInstancia::padrao());
    };
    let row = sqlx::query(
        "SELECT paleta, matiz, atualizado_em FROM aparencia_instancia WHERE id = 1 LIMIT 1",
    )
    .fetch_optional(n.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c3_aparencia: falha ao ler banco: {e}")))?;

    let Some(r) = row else {
        return Ok(AparenciaInstancia::padrao());
    };
    let paleta_lida: String = r
        .try_get("paleta")
        .unwrap_or_else(|_| PALETA_PADRAO.to_owned());
    let paleta = if paleta_valida(&paleta_lida) {
        paleta_lida
    } else {
        PALETA_PADRAO.to_owned()
    };
    let matiz_raw: Option<i64> = r.try_get("matiz").ok().flatten();
    let matiz = if paleta == "grade" {
        matiz_raw
            .and_then(|v| u16::try_from(v).ok())
            .filter(|m| matiz_valida(*m))
    } else {
        None
    };
    let atualizado_em: i64 = r.try_get("atualizado_em").unwrap_or(0).max(0);
    Ok(AparenciaInstancia::com_campos(paleta, matiz, atualizado_em))
}

fn if_none_match_bate(cab: &HeaderMap, etag_atual: &str) -> bool {
    let Some(val) = cab.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let alvo = etag_atual.trim();
    val.split(',').any(|item| {
        let limpa = item.trim();
        let limpa = limpa.strip_prefix("W/").unwrap_or(limpa).trim();
        limpa == "*" || limpa == alvo
    })
}

async fn exigir_admin_completo(
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
) -> Result<(), ErroApi> {
    match cred.escopo_aparelho.as_deref() {
        None | Some("admin") => {}
        Some(_) => {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_requer_admin",
                "Alterar a aparência da empresa em aparelho exige escopo admin.",
                false,
            ));
        }
    }
    match nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)? {
        Some(c)
            if c.papel == PapelContaS4::Administrador
                && c.escopo_acesso == EscopoAcesso::Completo
                && c.estado == EstadoConta::Ativa =>
        {
            Ok(())
        }
        _ => Err(ErroApi::proibido(
            "Apenas administradores ativos com acesso completo podem alterar a aparência padrão da empresa.",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDefinirAparencia {
    paleta: String,
    #[serde(default)]
    matiz: Option<u16>,
}

// ------------------------------------------------------------ Handlers

pub(crate) async fn obter_publica(State(srv): State<Arc<Srv>>, cab: HeaderMap) -> Response {
    let ap = match ler_aparencia_instancia(&srv).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let etag = ap.etag();
    let etag_val = HeaderValue::from_str(&etag).ok();

    if if_none_match_bate(&cab, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        if let Some(ev) = etag_val {
            resp.headers_mut().insert(header::ETAG, ev);
        }
        return resp;
    }

    // Contrato estrito da rota pública: APENAS `ok`, `paleta`, `matiz` e `versao` (zero
    // metadado privado: nada de pessoas, áreas, versão do binário, instalacao_id nem flags de auth).
    let mut resp = (
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "paleta": ap.paleta,
            "matiz": ap.matiz,
            "versao": ap.versao,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Some(ev) = etag_val {
        resp.headers_mut().insert(header::ETAG, ev);
    }
    resp
}

pub(crate) async fn obter_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    if let Err(e) = exigir_ator(&srv, &ident) {
        return e.into_response();
    }
    match ler_aparencia_instancia(&srv).await {
        Ok(ap) => (
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "paleta": ap.paleta,
                "matiz": ap.matiz,
                "atualizado_em": ap.atualizado_em,
                "versao": ap.versao,
            })),
        )
            .into_response(),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn definir_config(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    corpo: Bytes,
) -> Response {
    match definir_config_impl(&srv, &cab, &ident, &cred, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn definir_config_impl(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    exigir_admin_completo(nucleo, &ator, cred).await?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let ent: CorpoDefinirAparencia = json_corpo(corpo)?;

    let paleta = ent.paleta.trim().to_owned();
    if !paleta_valida(&paleta) {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Paleta inválida. Use uma das 10 paletas oficiais verificadas.",
            false,
        ));
    }

    let matiz = if paleta == "grade" {
        if let Some(m) = ent.matiz
            && !matiz_valida(m)
        {
            return Err(ErroApi::novo(
                400,
                "contrato.campo_invalido",
                "Matiz inválida: use múltiplo de 5 entre 0 e 355 (ou 268, padrão da grade).",
                false,
            ));
        }
        ent.matiz
    } else if ent.matiz.is_some() {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Matiz só se aplica à paleta \"grade\"; paletas com nome preservam contraste fixo.",
            false,
        ));
    } else {
        None
    };

    let resumo = util::sha256_hex(corpo);
    let pessoa_grav = ator.pessoa.clone();

    com_idempotencia(
        srv,
        &ator.pessoa,
        "PUT",
        "/api/v1/config/aparencia",
        &chave,
        &resumo,
        || async move {
            let agora = agora_ms();
            sqlx::query(
                "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
                 VALUES (1, ?1, ?2, ?3, ?4) \
                 ON CONFLICT(id) DO UPDATE SET \
                     paleta = excluded.paleta, \
                     matiz = excluded.matiz, \
                     atualizado_por = excluded.atualizado_por, \
                     atualizado_em = excluded.atualizado_em",
            )
            .bind(&paleta)
            .bind(matiz.map(i64::from))
            .bind(&pessoa_grav)
            .bind(agora)
            .execute(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c3_aparencia: falha ao salvar: {e}")))?;

            let ap = AparenciaInstancia::com_campos(paleta, matiz, agora);
            Ok((
                StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "paleta": ap.paleta,
                    "matiz": ap.matiz,
                    "atualizado_em": ap.atualizado_em,
                    "versao": ap.versao,
                })),
            )
                .into_response())
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valida_paletas_e_matiz_fechados() {
        assert_eq!(PALETAS_VERIFICADAS.len(), 10);
        for p in PALETAS_VERIFICADAS {
            assert!(paleta_valida(p), "paleta oficial rejeitada: {p}");
        }
        assert!(!paleta_valida(""));
        assert!(!paleta_valida("custom"));
        assert!(!paleta_valida("GRADE"));

        assert!(matiz_valida(0));
        assert!(matiz_valida(5));
        assert!(matiz_valida(268));
        assert!(matiz_valida(355));
        assert!(!matiz_valida(1));
        assert!(!matiz_valida(267));
        assert!(!matiz_valida(360));
    }

    #[test]
    fn if_none_match_aceita_forte_fraco_e_lista() {
        let mut h = HeaderMap::new();
        h.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"ap-0123456789abcdef\""),
        );
        assert!(if_none_match_bate(&h, "\"ap-0123456789abcdef\""));
        assert!(!if_none_match_bate(&h, "\"ap-fedcba9876543210\""));
    }
}
