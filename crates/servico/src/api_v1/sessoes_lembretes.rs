//! Rotas `/api/v1/sessoes/{sessao}/lembretes*` e enriquecimento de lembretes em
//! `GET /api/v1/sessoes` e `GET /api/v1/sessoes/{sessao}` (CorpPane 0.17.1 Frente C).
//!
//! - Somente pessoa humana dona da sessão (com escrita na área ativa para mutações) +
//!   `X-Nucleo-Acao: 1` em POST/PATCH/DELETE.
//! - Aceita `texto` vazio ou ausente para criar lembrete sem texto (aviso puro sem acordar o
//!   motor de agente).
//! - `enriquecer_lembretes_sessoes` injeta `orq.lembrete`, `orq.lembrado_em` e `nao_lida` sem
//!   tocar `nucleo_situacao.rs`.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch};
use nucleo_agenda::agendados::{
    AgendadoLinha, EntradaCriarAgendado, EntradaMudarAgendado, PessoaAgenda,
    ProximoAgendadoConversa, corta_utf8, parsear_iso_com_fuso,
};
use nucleo_fundacao::Recusa;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::api::{self, ErroApi};
use crate::autenticacao::Ator;
use crate::i2_comum::{
    agora_ms, chave_idempotencia, com_idempotencia, exigir_acao, exigir_humano, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::Identidade;
use crate::{Srv, util};

/// Rotas `/api/v1` deste módulo (mesma ordem registrada em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/sessoes/{sessao}/lembretes"),
    ("POST", "/api/v1/sessoes/{sessao}/lembretes"),
    ("PATCH", "/api/v1/sessoes/{sessao}/lembretes/{id}"),
    ("DELETE", "/api/v1/sessoes/{sessao}/lembretes/{id}"),
];

/// Nenhuma rota de lembretes de sessão é pública.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador com as rotas deste módulo.
pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/sessoes/{sessao}/lembretes",
            get(listar).post(criar),
        )
        .route(
            "/api/v1/sessoes/{sessao}/lembretes/{id}",
            patch(mudar).delete(cancelar),
        )
}

/// Carimbos de lembrete/leitura da conversa ligada a uma sessão (usado em `api_v1::sessoes`
/// para ordenação por `max(ultima_atividade, lembrado_em)` e marcação de não lida).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MarcaLembreteSessao {
    pub conversa_id: i64,
    pub lembrado_em: Option<i64>,
    pub visto_em: Option<i64>,
}

impl MarcaLembreteSessao {
    /// Verdadeiro quando o lembrete disparou depois da última visualização registrada.
    pub(crate) fn nao_lida(&self) -> bool {
        self.lembrado_em
            .is_some_and(|l| l > self.visto_em.unwrap_or(0))
    }
}

/// Converte carimbo Unix em ms para RFC 3339 UTC.
pub(crate) fn ms_para_rfc3339(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ms.to_string())
}

/// Consulta em lote `(id, sessao, lembrado_em, visto_em)` das sessões informadas.
pub(crate) async fn marcas_lembrete_sessoes(
    srv: &Srv,
    pessoa: &str,
    sessoes: &[String],
) -> HashMap<String, MarcaLembreteSessao> {
    let mut out = HashMap::new();
    let Some(n) = srv.nucleo() else {
        return out;
    };
    if sessoes.is_empty() {
        return out;
    }
    let Ok(ident) = n.areas_srv.resolver_identidade_sync(pessoa) else {
        return out;
    };
    let linhas = match sqlx::query(
        "SELECT c.id, c.sessao, cl.lembrado_em, c.visto_em \
           FROM conversas c \
           LEFT JOIN conversas_lembretes cl ON cl.conversa_id = c.id \
          WHERE c.email = ?1 AND c.sessao IN (SELECT value FROM json_each(?2))",
    )
    .bind(&ident.email)
    .bind(json!(sessoes).to_string())
    .fetch_all(n.pool_nucleo())
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("sessoes_lembretes: leitura de marcas falhou: {e}"));
            return out;
        }
    };
    for r in linhas {
        let Some(sid) = r.try_get::<Option<String>, _>("sessao").ok().flatten() else {
            continue;
        };
        let conversa_id: i64 = r.try_get("id").unwrap_or(0);
        if sid.is_empty() || conversa_id <= 0 {
            continue;
        }
        let lembrado_em: Option<i64> = r.try_get("lembrado_em").ok().flatten();
        let visto_em: Option<i64> = r.try_get("visto_em").ok().flatten();
        out.insert(
            sid,
            MarcaLembreteSessao {
                conversa_id,
                lembrado_em,
                visto_em,
            },
        );
    }
    out
}

fn resumo_proximo_lembrete(p: &ProximoAgendadoConversa) -> Value {
    json!({
        "id": p.id,
        "quando": ms_para_rfc3339(p.quando),
        "quando_ms": p.quando,
        "sem_texto": p.sem_texto,
        "texto_previa": p.texto_previa,
    })
}

/// Injeta `orq.lembrete`, `orq.lembrado_em` e `nao_lida` em uma fatia de itens de sessão
/// (`GET /api/v1/sessoes` ou `GET /api/v1/sessoes/{sessao}`).
pub(crate) async fn enriquecer_lembretes_sessoes(
    srv: &Srv,
    pessoa: &str,
    marcas_pre: Option<&HashMap<String, MarcaLembreteSessao>>,
    itens: &mut [Value],
) {
    let Some(n) = srv.nucleo() else {
        return;
    };
    if itens.is_empty() {
        return;
    }
    let Ok(ident) = n.areas_srv.resolver_identidade_sync(pessoa) else {
        return;
    };
    let marcas_proprias;
    let marcas = match marcas_pre {
        Some(m) => m,
        None => {
            let ids: Vec<String> = itens
                .iter()
                .filter_map(|it| it["sessao"].as_str().map(str::to_owned))
                .collect();
            marcas_proprias = marcas_lembrete_sessoes(srv, pessoa, &ids).await;
            &marcas_proprias
        }
    };
    let proximos = match n.agendados.por_conversa(&ident.email).await {
        Ok(m) => m,
        Err(e) => {
            util::registrar(&format!(
                "sessoes_lembretes: por_conversa falhou: {}",
                e.mensagem
            ));
            return;
        }
    };

    for item in itens.iter_mut() {
        let Some(sid) = item["sessao"].as_str().map(str::to_owned) else {
            continue;
        };
        let marca = marcas.get(&sid).copied();
        let proximo = marca.and_then(|m| proximos.get(&m.conversa_id));
        let lembrado_em = marca.and_then(|m| m.lembrado_em);
        let nao_lida = marca.is_some_and(|m| m.nao_lida());

        if let Some(obj) = item.get_mut("orq").and_then(Value::as_object_mut) {
            obj.insert(
                "lembrete".to_owned(),
                proximo.map_or(Value::Null, resumo_proximo_lembrete),
            );
            obj.insert(
                "lembrado_em".to_owned(),
                lembrado_em.map_or(Value::Null, |v| json!(v)),
            );
            obj.insert("nao_lida".to_owned(), json!(nao_lida));
        } else if proximo.is_some() || lembrado_em.is_some() {
            item["orq"] = json!({
                "lembrete": proximo.map_or(Value::Null, resumo_proximo_lembrete),
                "lembrado_em": lembrado_em,
                "nao_lida": nao_lida,
            });
        }
        if nao_lida || item.get("orq").is_some_and(Value::is_object) {
            item["nao_lida"] = json!(nao_lida);
        }
    }
}

// ------------------------------------------------------------ DTOs e helpers internos

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum QuandoEntrada {
    Texto(String),
    Ms(i64),
}

impl QuandoEntrada {
    fn para_ms(&self) -> Result<i64, ErroApi> {
        match self {
            Self::Ms(ms) => Ok(*ms),
            Self::Texto(s) => parsear_iso_com_fuso(s).map_err(erro_recusa),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarLembrete {
    quando: QuandoEntrada,
    #[serde(default)]
    texto: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoMudarLembrete {
    #[serde(default)]
    quando: Option<QuandoEntrada>,
    #[serde(default)]
    texto: Option<String>,
}

fn erro_recusa(r: Recusa) -> ErroApi {
    let codigo = match r.status {
        400 => "contrato.campo_invalido",
        401 => "acesso.nao_autenticado",
        403 => "acesso.proibido",
        404 => "recurso.nao_encontrado",
        409 => "estado.conflito",
        422 => "contrato.regra_violada",
        _ if r.status >= 500 => "servidor.interno",
        _ => "pedido.invalido",
    };
    ErroApi::novo(r.status, codigo, &r.mensagem, r.status >= 500)
}

fn parsear_id_lembrete(raw: &str) -> Result<i64, ErroApi> {
    let id = raw.trim().parse::<i64>().map_err(|_| {
        ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Identificador de lembrete inválido.",
            false,
        )
    })?;
    if id <= 0 {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Identificador de lembrete inválido.",
            false,
        ));
    }
    Ok(id)
}

fn pessoa_agenda_humana(ator: &Ator, nucleo: &NucleoDominio) -> Result<PessoaAgenda, ErroApi> {
    let ident = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(erro_recusa)?;
    let usuario = ident
        .usuario_dominio()
        .map(str::to_owned)
        .unwrap_or_default();
    Ok(PessoaAgenda {
        email: ident.email,
        nome: ator.nome.clone(),
        via: "tela".to_owned(),
        usuario,
        eh_ponte: false,
    })
}

async fn buscar_conversa_id(
    nucleo: &NucleoDominio,
    email: &str,
    sessao: &str,
) -> Result<Option<i64>, ErroApi> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
    )
    .bind(email)
    .bind(sessao)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("sessoes_lembretes: buscar conversa: {e}")))
}

async fn garantir_conversa_da_sessao(
    nucleo: &NucleoDominio,
    email: &str,
    sessao: &str,
    sess_val: &Value,
    area_id: &str,
    agora: i64,
) -> Result<i64, ErroApi> {
    let agente = sess_val["agente"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("claude");
    let titulo = sess_val["titulo"].as_str().unwrap_or("");
    let cwd = sess_val["pasta"].as_str().unwrap_or("");
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO conversas \
         (email, agente, sessao, titulo, area, area_trabalho, cwd, estado, orquestrada, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, 'ativa', 0, ?7, ?7) \
         ON CONFLICT(email, sessao) DO UPDATE SET atualizado_em = conversas.atualizado_em \
         RETURNING id",
    )
    .bind(email)
    .bind(agente)
    .bind(sessao)
    .bind(titulo)
    .bind(area_id)
    .bind(cwd)
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("sessoes_lembretes: criar conversa: {e}")))
}

fn serializar_lembrete(a: &AgendadoLinha) -> Value {
    let limpo = a.texto.trim();
    let sem_texto = limpo.is_empty();
    let texto_previa = if sem_texto {
        String::new()
    } else {
        corta_utf8(limpo, 140)
    };
    json!({
        "id": a.id,
        "quando": ms_para_rfc3339(a.quando),
        "quando_ms": a.quando,
        "texto": a.texto,
        "sem_texto": sem_texto,
        "texto_previa": texto_previa,
        "estado": a.estado,
        "origem": a.origem,
        "de_agente": a.de_agente,
        "criado_em": a.criado_em,
        "atualizado_em": a.atualizado_em,
    })
}

// ------------------------------------------------------------ Handlers

pub(crate) async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(sessao): AxumPath<String>,
) -> Response {
    match listar_impl(&srv, &ident, &sessao).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn listar_impl(srv: &Srv, ident: &Identidade, sessao: &str) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let _sess = api::sessao_autorizada(srv, &ator, sessao, false).await?;
    let pessoa = pessoa_agenda_humana(&ator, nucleo)?;
    let Some(conv_id) = buscar_conversa_id(nucleo, &pessoa.email, sessao).await? else {
        return Ok((
            StatusCode::OK,
            axum::Json(json!({ "ok": true, "sessao": sessao, "lembretes": [] })),
        )
            .into_response());
    };
    let linhas = nucleo
        .agendados
        .listar_pendentes_conversa(&pessoa.email, conv_id)
        .await
        .map_err(erro_recusa)?;
    let itens: Vec<Value> = linhas.iter().map(serializar_lembrete).collect();
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "sessao": sessao, "lembretes": itens })),
    )
        .into_response())
}

pub(crate) async fn criar(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    AxumPath(sessao): AxumPath<String>,
    corpo: Bytes,
) -> Response {
    match criar_impl(&srv, &cab, &ident, &sessao, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn criar_impl(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    sessao: &str,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    let sess_val = api::sessao_autorizada(srv, &ator, sessao, true).await?;
    let ent: CorpoCriarLembrete = json_corpo(corpo)?;
    let quando_ms = ent.quando.para_ms()?;
    let texto = ent.texto.unwrap_or_default();
    let pessoa = pessoa_agenda_humana(&ator, nucleo)?;
    let area_id = nucleo.areas_srv.area_da_sessao_sync(&sess_val);
    let chave = chave_idempotencia(cab)?;
    let rota = format!("/api/v1/sessoes/{sessao}/lembretes");
    let resumo = util::sha256_hex(corpo);

    let executar = || async {
        let agora = agora_ms();
        let conv_id =
            garantir_conversa_da_sessao(nucleo, &pessoa.email, sessao, &sess_val, &area_id, agora)
                .await?;
        let entrada = EntradaCriarAgendado {
            texto: texto.clone(),
            quando: Some(quando_ms),
            conversa: Some(conv_id),
            ..Default::default()
        };
        let id = nucleo
            .agendados
            .agendar_pela_tela(&pessoa, &entrada, &area_id, agora)
            .await
            .map_err(erro_recusa)?;
        if let Ok(res) = sqlx::query("DELETE FROM conversas_lembretes WHERE conversa_id = ?1")
            .bind(conv_id)
            .execute(nucleo.pool_nucleo())
            .await
            && res.rows_affected() > 0
        {
            let _ = sqlx::query("UPDATE conversas SET atualizado_em = ?1 WHERE id = ?2")
                .bind(agora)
                .bind(conv_id)
                .execute(nucleo.pool_nucleo())
                .await;
        }
        let salvo = nucleo
            .agendados
            .um_agendado(&pessoa.email, id)
            .await
            .map_err(erro_recusa)?;
        Ok((
            StatusCode::CREATED,
            axum::Json(json!({ "ok": true, "lembrete": serializar_lembrete(&salvo) })),
        )
            .into_response())
    };

    match chave {
        Some(k) => com_idempotencia(srv, &ator.pessoa, "POST", &rota, &k, &resumo, executar).await,
        None => executar().await,
    }
}

pub(crate) async fn mudar(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    AxumPath((sessao, id_raw)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Response {
    match mudar_impl(&srv, &cab, &ident, &sessao, &id_raw, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn mudar_impl(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    sessao: &str,
    id_raw: &str,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    let _sess = api::sessao_autorizada(srv, &ator, sessao, true).await?;
    let lid = parsear_id_lembrete(id_raw)?;
    let ent: CorpoMudarLembrete = json_corpo(corpo)?;
    let quando_ms = match &ent.quando {
        Some(q) => Some(q.para_ms()?),
        None => None,
    };
    if quando_ms.is_none() && ent.texto.is_none() {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Informe \"quando\" e/ou \"texto\" para alterar o lembrete.",
            false,
        ));
    }
    let pessoa = pessoa_agenda_humana(&ator, nucleo)?;
    let chave = chave_idempotencia(cab)?;
    let rota = format!("/api/v1/sessoes/{sessao}/lembretes/{lid}");
    let resumo = util::sha256_hex(corpo);

    let executar = || async {
        let Some(conv_id) = buscar_conversa_id(nucleo, &pessoa.email, sessao).await? else {
            return Err(ErroApi::nao_encontrado("Lembrete não encontrado."));
        };
        let atual = nucleo
            .agendados
            .um_agendado(&pessoa.email, lid)
            .await
            .map_err(erro_recusa)?;
        if atual.conversa_id != Some(conv_id) {
            return Err(ErroApi::nao_encontrado(
                "Lembrete não pertence a esta sessão.",
            ));
        }
        let agora = agora_ms();
        nucleo
            .agendados
            .mudar_agendado(
                &pessoa,
                lid,
                &EntradaMudarAgendado {
                    quando: quando_ms,
                    texto: ent.texto.clone(),
                    ..Default::default()
                },
                agora,
            )
            .await
            .map_err(erro_recusa)?;
        let salvo = nucleo
            .agendados
            .um_agendado(&pessoa.email, lid)
            .await
            .map_err(erro_recusa)?;
        Ok((
            StatusCode::OK,
            axum::Json(json!({ "ok": true, "lembrete": serializar_lembrete(&salvo) })),
        )
            .into_response())
    };

    match chave {
        Some(k) => com_idempotencia(srv, &ator.pessoa, "PATCH", &rota, &k, &resumo, executar).await,
        None => executar().await,
    }
}

pub(crate) async fn cancelar(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    AxumPath((sessao, id_raw)): AxumPath<(String, String)>,
) -> Response {
    match cancelar_impl(&srv, &cab, &ident, &sessao, &id_raw).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn cancelar_impl(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    sessao: &str,
    id_raw: &str,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    let _sess = api::sessao_autorizada(srv, &ator, sessao, true).await?;
    let lid = parsear_id_lembrete(id_raw)?;
    let pessoa = pessoa_agenda_humana(&ator, nucleo)?;
    let chave = chave_idempotencia(cab)?;
    let rota = format!("/api/v1/sessoes/{sessao}/lembretes/{lid}");
    let resumo = util::sha256_hex(b"");

    let executar = || async {
        let Some(conv_id) = buscar_conversa_id(nucleo, &pessoa.email, sessao).await? else {
            return Err(ErroApi::nao_encontrado("Lembrete não encontrado."));
        };
        let atual = nucleo
            .agendados
            .um_agendado(&pessoa.email, lid)
            .await
            .map_err(erro_recusa)?;
        if atual.conversa_id != Some(conv_id) {
            return Err(ErroApi::nao_encontrado(
                "Lembrete não pertence a esta sessão.",
            ));
        }
        nucleo
            .agendados
            .cancelar_agendado(&pessoa, lid, agora_ms())
            .await
            .map_err(erro_recusa)?;
        Ok((
            StatusCode::OK,
            axum::Json(json!({ "ok": true, "cancelado": lid })),
        )
            .into_response())
    };

    match chave {
        Some(k) => {
            com_idempotencia(srv, &ator.pessoa, "DELETE", &rota, &k, &resumo, executar).await
        }
        None => executar().await,
    }
}
