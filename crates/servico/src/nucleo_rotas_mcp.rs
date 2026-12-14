//! Rota `POST /api/orq/mcp` — protocolo JSON-RPC 2.0 das 26 ferramentas `orq_*`.
//!
//! Segurança estrita:
//! - Autenticação exclusiva via `Authorization: Bearer <token>` (nunca via query string ou
//!   cabeçalhos forjáveis), por um destes:
//!   - C2: a credencial da sessão (`mcf_…`, M-80) que o motor põe na ponte MCP do agente:
//!     servidor `orquestrador`, não revogada, sessão aberta; a conversa é a do Orquestrador ligada
//!     à sessão, do mesmo dono (sem conversa, `initialize`/`tools/list` respondem e as chamadas
//!     de ferramenta são recusadas pela conferência da conversa chamadora);
//!   - token efêmero de conversa, comparado por SHA-256 em tempo constante contra
//!     `NucleoDominio::autenticar_token_mcp`.
//! - Força sempre `via = "chat"` e `tela_com_login = false`.
//! - `ValidadorConversaMcp` fail-closed verifica posse da conversa no SQLite a cada chamada.
//! - Limite de corpo explícito de `512 KiB` (`DefaultBodyLimit::max(512 * 1024)`).

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::post;
use nucleo_mcp::mcp::ContextoChamadaMcp;

use crate::api::ErroApi;
use crate::nucleo::{EstadoOrq, ResOrq, agora_ms, recusa_para_erro};
use crate::seguranca::Par;

pub const LIMITE_CORPO_MCP_BYTES: usize = 512 * 1024;

pub fn rotas() -> Router<EstadoOrq> {
    Router::new()
        .route("/mcp", post(post_mcp))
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

async fn post_mcp(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    uri: Uri,
    headers: HeaderMap,
    corpo: Bytes,
) -> ResOrq {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }

    let ip = crate::seguranca::chave_ip(crate::seguranca::resolver_ip_cliente(
        &st.srv, &par, &headers,
    )?);
    st.nucleo
        .permitir_requisicao_mcp(&ip, agora_ms())
        .map_err(recusa_para_erro)?;

    let token = extrair_bearer(&headers).ok_or_else(|| {
        ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Authorization: Bearer obrigatório para /api/orq/mcp.",
            false,
        )
    })?;

    let ctx = if token.starts_with(crate::ferramentas::PREFIXO_CREDENCIAL) {
        contexto_da_sessao(&st, token).await?
    } else {
        let reg = st
            .nucleo
            .autenticar_token_mcp(token)
            .map_err(recusa_para_erro)?;
        ContextoChamadaMcp {
            email: reg.email,
            nome: reg.nome,
            usuario: reg.usuario,
            conversa_id: reg.conversa_id,
            funcionario_id: reg.funcionario_id,
        }
    };

    let resp = st.nucleo.mcp.atender_bytes(&ctx, &corpo).await;
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    match resp.corpo {
        Some(v) => Ok((status, axum::Json(v)).into_response()),
        None => Ok(status.into_response()),
    }
}

///  C2: o contexto da chamada pela credencial da sessão (ver o módulo).
async fn contexto_da_sessao(
    st: &EstadoOrq,
    credencial: &str,
) -> Result<ContextoChamadaMcp, ErroApi> {
    let nao = || {
        ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Credencial da sessão inválida, vencida ou revogada.",
            false,
        )
    };
    let ch = crate::ferramentas::autenticar_credencial_orquestrador(&st.srv, credencial)
        .ok_or_else(nao)?;
    let ident = st
        .nucleo
        .areas_srv
        .resolver_identidade_sync(&ch.pessoa)
        .map_err(|_| nao())?;
    let conversa: Option<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT id, funcionario_id FROM conversas WHERE email = ? AND sessao = ? \
         AND estado <> 'arquivada'",
    )
    .bind(&ident.email)
    .bind(&ch.sessao)
    .fetch_optional(st.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("leitura da conversa da sessão: {e}")))?;
    //  R1 A3: sessão sem conversa do Orquestrador fica com `conversa_id` 0. A falha
    // fechada depende de `ContextoChamadaMcp::validar` (mcp.rs), que recusa `conversa_id <= 0`
    // em todo `tools/call` antes de despachar: `initialize` e `tools/list` respondem, nenhuma
    // ferramenta executa. Ferramenta que um dia não precisar de conversa tem de ter
    // autorização própria; nunca afrouxar o `validar` para ela.
    let (conversa_id, funcionario_id) = conversa.unwrap_or((0, None));
    let nome = if ident.usuario.is_empty() {
        ident.email.clone()
    } else {
        ident.usuario.clone()
    };
    Ok(ContextoChamadaMcp {
        email: ident.email,
        nome,
        usuario: ident.usuario,
        conversa_id,
        funcionario_id: funcionario_id.unwrap_or(0),
    })
}
