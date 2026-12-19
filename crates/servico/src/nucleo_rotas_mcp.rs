//! Rotas `/mcp` (Streamable HTTP) e `/api/orq/mcp` — protocolo JSON-RPC 2.0 das ferramentas `orq_*`.
//!
//! Segurança estrita:
//! - Autenticação exclusiva via `Authorization: Bearer <token>` (nunca via query string ou
//!   cabeçalhos forjáveis), por um destes:
//!   - C2: credencial da sessão (`mcf_…`, M-80) -> `externo: None` (comportamento interno idêntico);
//!   - token MCP externo gerenciável (`cp_mcp_…`) -> `externo: Some(...)` com escopos granulares;
//!   - token efêmero de conversa -> `externo: None`.
//! - `GET` retorna `405` com `Allow: POST, DELETE`; `DELETE` autenticado retorna `204`.
//! - Toda resposta `401` inclui `WWW-Authenticate: Bearer realm="CorpPane MCP"`.
//! - Valida `MCP-Protocol-Version` (`2025-03-26`, `2025-06-18`, `2025-11-25`).
//! - Limite de corpo explícito de `512 KiB` (`DefaultBodyLimit::max(512 * 1024)`).

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use nucleo_mcp::mcp::{CatalogoMcp, ContextoChamadaMcp, agente_exige_catalogo_compacto};

use crate::api::ErroApi;
use crate::mcp_externo::{
    PREFIXO_TOKEN_MCP_EXTERNO, aplicar_cabecalho_protocolo, autenticar_contexto_externo,
    erro_nao_autenticado_mcp, validar_cabecalho_protocolo,
};
use crate::nucleo::{EstadoOrq, agora_ms, recusa_para_erro};
use crate::seguranca::Par;

pub const LIMITE_CORPO_MCP_BYTES: usize = 512 * 1024;

pub fn rotas() -> Router<EstadoOrq> {
    Router::new()
        .route("/mcp", post(post_mcp).get(get_mcp).delete(delete_mcp))
        .layer(DefaultBodyLimit::max(LIMITE_CORPO_MCP_BYTES))
}

fn extrair_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (esquema, token) = raw.split_once(' ')?;
    if !esquema.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let limpo = token.trim();
    if limpo.is_empty() { None } else { Some(limpo) }
}

async fn autenticar_chamador(
    st: &EstadoOrq,
    uri: &Uri,
    headers: &HeaderMap,
    par: &Par,
    corpo: &[u8],
) -> Result<(ContextoChamadaMcp, &'static str, Option<CatalogoMcp>), Box<Response>> {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(Box::new(erro_nao_autenticado_mcp(
            crate::autenticacao::TOKEN_NA_URL,
        )));
    }

    let versao_proto =
        validar_cabecalho_protocolo(headers).map_err(|e| Box::new(e.into_response()))?;

    let ip = crate::seguranca::chave_ip(
        crate::seguranca::resolver_ip_cliente(&st.srv, par, headers)
            .map_err(|e| Box::new(e.into_response()))?,
    );
    st.nucleo
        .permitir_requisicao_mcp(&ip, agora_ms())
        .map_err(|r| Box::new(recusa_para_erro(r).into_response()))?;

    let token = extrair_bearer(headers).ok_or_else(|| {
        Box::new(erro_nao_autenticado_mcp(
            "Authorization: Bearer obrigatório para MCP.",
        ))
    })?;

    let (ctx, catalogo_override) = if token.starts_with(crate::ferramentas::PREFIXO_CREDENCIAL) {
        contexto_da_sessao(st, token).await?
    } else if token.starts_with(PREFIXO_TOKEN_MCP_EXTERNO) {
        let ctx = autenticar_contexto_externo(st, token, &ip, corpo)
            .await
            .map_err(Box::new)?;
        (ctx, None)
    } else {
        let reg = st
            .nucleo
            .autenticar_token_mcp(token)
            .map_err(|r| Box::new(erro_nao_autenticado_mcp(&r.mensagem)))?;
        let conversa_agente: Option<String> = if reg.conversa_id > 0 {
            sqlx::query_scalar("SELECT agente FROM conversas WHERE id = ? LIMIT 1")
                .bind(reg.conversa_id)
                .fetch_optional(st.nucleo.pool_nucleo())
                .await
                .ok()
                .flatten()
                .flatten()
        } else {
            None
        };
        let cat_ov = (st.nucleo.mcp.catalogo() == CatalogoMcp::Completo
            && conversa_agente
                .as_deref()
                .is_some_and(agente_exige_catalogo_compacto))
        .then_some(CatalogoMcp::Compacto);
        (
            ContextoChamadaMcp {
                email: reg.email,
                nome: reg.nome,
                usuario: reg.usuario,
                conversa_id: reg.conversa_id,
                funcionario_id: reg.funcionario_id,
                externo: None,
                ferramentas_permitidas: None,
            },
            cat_ov,
        )
    };

    Ok((ctx, versao_proto, catalogo_override))
}

async fn get_mcp() -> Response {
    let mut r = ErroApi::novo(
        405,
        "pedido.metodo_nao_permitido",
        "Stream SSE em GET /mcp não é oferecido; use POST JSON-RPC ou DELETE.",
        false,
    )
    .into_response();
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    r
}

async fn delete_mcp(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let (_ctx, versao_proto, _cat) = match autenticar_chamador(&st, &uri, &headers, &par, b"").await
    {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let mut r = StatusCode::NO_CONTENT.into_response();
    aplicar_cabecalho_protocolo(&mut r, versao_proto);
    r
}

async fn post_mcp(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let (ctx, versao_proto, catalogo_override) =
        match autenticar_chamador(&st, &uri, &headers, &par, &corpo).await {
            Ok(v) => v,
            Err(r) => return *r,
        };

    let resp = st
        .nucleo
        .mcp
        .atender_bytes_com_catalogo(&ctx, &corpo, catalogo_override)
        .await;
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out = match resp.corpo {
        Some(v) => (status, axum::Json(v)).into_response(),
        None => status.into_response(),
    };
    aplicar_cabecalho_protocolo(&mut out, versao_proto);
    out
}

/// C2: o contexto da chamada pela credencial da sessão (ver o módulo).
async fn contexto_da_sessao(
    st: &EstadoOrq,
    credencial: &str,
) -> Result<(ContextoChamadaMcp, Option<CatalogoMcp>), Box<Response>> {
    let nao = || {
        Box::new(erro_nao_autenticado_mcp(
            "Credencial da sessão inválida, vencida ou revogada.",
        ))
    };
    let ch = crate::ferramentas::autenticar_credencial_orquestrador(&st.srv, credencial)
        .ok_or_else(nao)?;
    let ident = st
        .nucleo
        .areas_srv
        .resolver_identidade_sync(&ch.pessoa)
        .map_err(|_| nao())?;
    let conversa: Option<(i64, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT id, funcionario_id, agente FROM conversas WHERE email = ? AND sessao = ? \
         AND estado <> 'arquivada'",
    )
    .bind(&ident.email)
    .bind(&ch.sessao)
    .fetch_optional(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| {
        Box::new(ErroApi::interno(&format!("leitura da conversa da sessão: {e}")).into_response())
    })?;
    let (conversa_id, funcionario_id, conversa_agente) = conversa.unwrap_or((0, None, None));
    let agente_efetivo = if !ch.agente.trim().is_empty() {
        ch.agente.as_str()
    } else {
        conversa_agente.as_deref().unwrap_or("")
    };
    let catalogo_override = (st.nucleo.mcp.catalogo() == CatalogoMcp::Completo
        && agente_exige_catalogo_compacto(agente_efetivo))
    .then_some(CatalogoMcp::Compacto);
    let nome = if ident.usuario.is_empty() {
        ident.email.clone()
    } else {
        ident.usuario.clone()
    };
    let ferramentas_permitidas = (!ch.ferramentas.is_empty()).then_some(ch.ferramentas);
    Ok((
        ContextoChamadaMcp {
            email: ident.email,
            nome,
            usuario: ident.usuario,
            conversa_id,
            funcionario_id: funcionario_id.unwrap_or(0),
            externo: None,
            ferramentas_permitidas,
        },
        catalogo_override,
    ))
}
