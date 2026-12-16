//! CorpPane MCP Externo — Fase 1:
//! - Tokens gerenciáveis `cp_mcp_<64 hex>` armazenados apenas por hash SHA-256 em `mcp_tokens_externos`;
//! - Escopos granulares (`leitura`, `conversas`, `conhecimento`, `entregas`, `agenda`, `execucao`);
//! - Recheck contínuo de conta `ativa`, acesso à `area_id` e rate limit por `token_id`;
//! - Conversa âncora por token (`titulo = "MCP externo · <nome>"`, `sessao = "mcp-ext:<token_id>"`)
//!   criada sob demanda quando uma ferramenta exige conversa, sempre com `via = "chat"` (nunca `pessoa`);
//! - Rotas `/api/v1/mcp/tokens` (`GET`, `POST`) e `/api/v1/mcp/tokens/{id}/revogar` (`POST`),
//!   exigindo prova de Nível 3 quando `execucao` é incluído;
//! - Miolo compartilhado com o operador local (`servico operar mcp-token criar|listar|revogar`).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_equipe::c3::{EscopoAcesso, EstadoConta, PapelContaS4};
use nucleo_mcp::mcp::{
    ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno, PROTOCOLO_MCP_PADRAO,
    escopo_exigido_externo, ferramenta_requer_conversa_externo,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor, validar_area_id};
use crate::i2_comum::{
    TipoProva, agora_ms, erro_c3, exigir_acao, exigir_humano, exigir_nivel3,
    exigir_travas_sem_desafio, json_corpo,
};
use crate::nucleo::estado::{comparar_hex_constante, sha256_hex};
use crate::nucleo::{EstadoOrq, NucleoDominio, ok_json, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};

pub const PREFIXO_TOKEN_MCP_EXTERNO: &str = "cp_mcp_";
pub const TAMANHO_TOKEN_MCP_EXTERNO: usize = PREFIXO_TOKEN_MCP_EXTERNO.len() + 64;
pub const ACAO_N3_CRIAR_TOKEN: &str = "mcp.tokens.criar";
pub const CABECALHO_MCP_PROTOCOLO: &str = "mcp-protocol-version";
pub const PROTOCOLOS_MCP_ACEITOS: &[&str] = &["2025-03-26", "2025-06-18", "2025-11-25"];
pub const REALM_MCP: &str = "Bearer realm=\"CorpPane MCP\"";

/// Rotas `/api/v1` deste módulo (mesma ordem do bloco em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/mcp/tokens"),
    ("POST", "/api/v1/mcp/tokens"),
    ("POST", "/api/v1/mcp/tokens/{id}/revogar"),
];

pub(crate) fn rotas_api_v1() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/mcp/tokens",
            get(listar_tokens_rota).post(criar_token_rota),
        )
        .route("/api/v1/mcp/tokens/{id}/revogar", post(revogar_token_rota))
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenMcpExternoResumo {
    pub id: String,
    pub nome: String,
    pub prefixo: String,
    pub escopos: Vec<EscopoMcpExterno>,
    pub area_id: String,
    pub conversa_ancora_id: Option<i64>,
    pub criado_em: i64,
    pub expira_em: Option<i64>,
    pub ultimo_uso_em: Option<i64>,
    pub ultimo_ip: Option<String>,
    pub revogado_em: Option<i64>,
    pub revogado_por: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenMcpExternoCriado {
    pub token: Zeroizing<String>,
    pub registro: TokenMcpExternoResumo,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarToken {
    nome: String,
    #[serde(default)]
    area_id: Option<String>,
    escopos: Vec<String>,
    #[serde(default)]
    expira_em: Option<i64>,
    #[serde(default)]
    desafio_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoRevogarToken {}

/// Resposta `401` padronizada para `/mcp` e `/api/orq/mcp` com `WWW-Authenticate`.
pub fn erro_nao_autenticado_mcp(msg: &str) -> Response {
    let mut r = ErroApi::novo(401, "acesso.nao_autenticado", msg, false).into_response();
    if let Ok(v) = HeaderValue::from_str(REALM_MCP) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// Valida o cabeçalho `MCP-Protocol-Version` quando enviado pelo cliente.
pub fn validar_cabecalho_protocolo(headers: &HeaderMap) -> Result<&'static str, ErroApi> {
    let Some(raw) = headers.get(CABECALHO_MCP_PROTOCOLO) else {
        return Ok(PROTOCOLO_MCP_PADRAO);
    };
    let s = raw
        .to_str()
        .map_err(|_| ErroApi::invalido("Cabeçalho MCP-Protocol-Version inválido."))?
        .trim();
    for &aceito in PROTOCOLOS_MCP_ACEITOS {
        if s == aceito {
            return Ok(aceito);
        }
    }
    Err(ErroApi::invalido(
        "Cabeçalho MCP-Protocol-Version não suportado (aceitos: 2025-03-26, 2025-06-18, 2025-11-25).",
    ))
}

pub fn aplicar_cabecalho_protocolo(resp: &mut Response, versao: &'static str) {
    if let Ok(v) = HeaderValue::from_str(versao) {
        resp.headers_mut().insert(CABECALHO_MCP_PROTOCOLO, v);
    }
}

fn hex_aleatorio(bytes_len: usize) -> Result<Zeroizing<String>, ErroApi> {
    let mut buf = Zeroizing::new(vec![0u8; bytes_len]);
    getrandom::fill(&mut buf)
        .map_err(|e| ErroApi::interno(&format!("Falha ao gerar aleatório CSPRNG: {e}")))?;
    let mut hex = Zeroizing::new(String::with_capacity(bytes_len * 2));
    for b in buf.iter() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn validar_e_normalizar_nome(nome: &str) -> Result<String, ErroApi> {
    let n = nome.trim();
    let chars = n.chars().count();
    if chars == 0 || chars > 80 {
        return Err(ErroApi::invalido("nome deve ter entre 1 e 80 caracteres."));
    }
    if n.chars().any(char::is_control) {
        return Err(ErroApi::invalido(
            "nome não pode conter caracteres de controle.",
        ));
    }
    Ok(n.to_owned())
}

pub fn parsear_escopos_externos(brutos: &[String]) -> Result<Vec<EscopoMcpExterno>, ErroApi> {
    let mut set = BTreeSet::new();
    for raw in brutos {
        let esc = EscopoMcpExterno::parse(raw).map_err(|e| ErroApi::invalido(&e.mensagem))?;
        set.insert(esc);
    }
    if set.is_empty() {
        return Err(ErroApi::invalido("Informe ao menos um escopo em escopos."));
    }
    Ok(set.into_iter().collect())
}

fn exigir_area_id_valida(area_id: &str) -> Result<String, ErroApi> {
    if !validar_area_id(area_id) {
        return Err(ErroApi::invalido("area_id inválido."));
    }
    Ok(area_id.to_owned())
}

fn alvo_nivel3_criar(nome: &str, area_id: &str, escopos: &[EscopoMcpExterno]) -> Value {
    let lista: Vec<&'static str> = escopos.iter().map(|e| e.como_str()).collect();
    json!({
        "nome": nome,
        "area_id": area_id,
        "escopos": lista,
    })
}

fn row_para_resumo(row: &sqlx::sqlite::SqliteRow) -> Result<TokenMcpExternoResumo, ErroApi> {
    let escopos_json: String = row
        .try_get("escopos_json")
        .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.escopos_json: {e}")))?;
    let escopos_raw: Vec<String> = serde_json::from_str(&escopos_json)
        .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.escopos_json JSON: {e}")))?;
    let mut escopos = Vec::with_capacity(escopos_raw.len());
    for raw in escopos_raw {
        if let Ok(esc) = EscopoMcpExterno::parse(&raw) {
            escopos.push(esc);
        }
    }
    Ok(TokenMcpExternoResumo {
        id: row
            .try_get("id")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.id: {e}")))?,
        nome: row
            .try_get("nome")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.nome: {e}")))?,
        prefixo: row
            .try_get("prefixo")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.prefixo: {e}")))?,
        escopos,
        area_id: row
            .try_get("area_id")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.area_id: {e}")))?,
        conversa_ancora_id: row
            .try_get::<Option<i64>, _>("conversa_ancora_id")
            .map_err(|e| {
                ErroApi::interno(&format!("mcp_tokens_externos.conversa_ancora_id: {e}"))
            })?,
        criado_em: row
            .try_get("criado_em")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.criado_em: {e}")))?,
        expira_em: row
            .try_get::<Option<i64>, _>("expira_em")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.expira_em: {e}")))?,
        ultimo_uso_em: row
            .try_get::<Option<i64>, _>("ultimo_uso_em")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.ultimo_uso_em: {e}")))?,
        ultimo_ip: row
            .try_get::<Option<String>, _>("ultimo_ip")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.ultimo_ip: {e}")))?,
        revogado_em: row
            .try_get::<Option<i64>, _>("revogado_em")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.revogado_em: {e}")))?,
        revogado_por: row
            .try_get::<Option<String>, _>("revogado_por")
            .map_err(|e| ErroApi::interno(&format!("mcp_tokens_externos.revogado_por: {e}")))?,
    })
}

fn validar_id_token(id: &str) -> Result<&str, ErroApi> {
    let limpo = id.trim();
    if limpo.is_empty()
        || limpo.len() > 64
        || !limpo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ErroApi::invalido("Identificador de token inválido."));
    }
    Ok(limpo)
}

fn forma_token_valida(token: &str) -> bool {
    if token.len() != TAMANHO_TOKEN_MCP_EXTERNO {
        return false;
    }
    let Some(hex) = token.strip_prefix(PREFIXO_TOKEN_MCP_EXTERNO) else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn pedido_requer_conversa_ancora(
    nucleo: &NucleoDominio,
    corpo: &[u8],
    escopos: &[EscopoMcpExterno],
    nome_token: &str,
    token_id: &str,
    area_id: &str,
) -> bool {
    if corpo.is_empty() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<Value>(corpo) else {
        return false;
    };
    if val.get("method").and_then(Value::as_str) != Some("tools/call") {
        return false;
    }
    let Some(params) = val.get("params").and_then(Value::as_object) else {
        return false;
    };
    let Some(nome_req) = params.get("name").and_then(Value::as_str) else {
        return false;
    };
    let args = params
        .get("arguments")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let prefixo = nucleo.mcp.config_prefixo();
    let ext = ContextoExternoMcp {
        token_id: token_id.to_owned(),
        nome_token: nome_token.to_owned(),
        area_id: area_id.to_owned(),
        escopos: escopos.to_vec(),
    };

    if nome_req.starts_with(nucleo_mcp::mcp::PREFIXO_CONECTOR_DIRETO) {
        return ext.tem_escopo(EscopoMcpExterno::Execucao);
    }
    let Some(canonico) = (if prefixo.is_empty() {
        Some(nome_req)
    } else {
        nome_req.strip_prefix(prefixo)
    }) else {
        return false;
    };
    let Some(escopo_req) = escopo_exigido_externo(canonico, &args) else {
        return false;
    };
    if !ext.tem_escopo(escopo_req) {
        return false;
    }
    ferramenta_requer_conversa_externo(canonico, &args)
}

async fn garantir_conversa_ancora(
    nucleo: &NucleoDominio,
    token_id: &str,
    nome_token: &str,
    email_norm: &str,
    area_id: &str,
    ancora_atual: Option<i64>,
    agora: i64,
) -> Result<i64, ErroApi> {
    let pool = nucleo.pool_nucleo();
    if let Some(cid) = ancora_atual
        && cid > 0
    {
        let existente: Option<(String, String)> = sqlx::query_as(
            "SELECT area_trabalho, estado FROM conversas WHERE id = ?1 AND lower(email) = ?2 LIMIT 1",
        )
        .bind(cid)
        .bind(email_norm)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao conferir conversa âncora: {e}")))?;
        if let Some((area_conv, estado)) = existente {
            if area_conv != area_id {
                return Err(ErroApi::novo(
                    403,
                    "acesso.proibido",
                    "Conversa âncora fora da área autorizada do token.",
                    false,
                ));
            }
            if estado == "arquivada" {
                return Err(ErroApi::novo(
                    409,
                    "recurso.conflito",
                    "Conversa âncora deste token foi arquivada.",
                    false,
                ));
            }
            return Ok(cid);
        }
    }

    let sessao_ancora = format!("mcp-ext:{token_id}");
    let titulo_ancora = format!("MCP externo · {nome_token}");

    sqlx::query(
        "INSERT OR IGNORE INTO conversas \
         (email, agente, sessao, titulo, area, area_trabalho, estado, orquestrada, criado_em, atualizado_em) \
         VALUES (?1, 'externo', ?2, ?3, ?4, ?4, 'ativa', 0, ?5, ?5)",
    )
    .bind(email_norm)
    .bind(&sessao_ancora)
    .bind(&titulo_ancora)
    .bind(area_id)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao criar conversa âncora MCP externo: {e}")))?;

    let row = sqlx::query(
        "SELECT id, area_trabalho, estado FROM conversas WHERE lower(email) = ?1 AND sessao = ?2 LIMIT 1",
    )
    .bind(email_norm)
    .bind(&sessao_ancora)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao ler conversa âncora MCP externo: {e}")))?
    .ok_or_else(|| ErroApi::interno("Conversa âncora MCP externo ausente após criação."))?;

    let cid: i64 = row
        .try_get("id")
        .map_err(|e| ErroApi::interno(&format!("conversa âncora id: {e}")))?;
    let area_conv: String = row
        .try_get("area_trabalho")
        .map_err(|e| ErroApi::interno(&format!("conversa âncora area_trabalho: {e}")))?;
    let estado: String = row
        .try_get("estado")
        .map_err(|e| ErroApi::interno(&format!("conversa âncora estado: {e}")))?;

    if area_conv != area_id {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conversa âncora em área divergente da autorização do token.",
            false,
        ));
    }
    if estado == "arquivada" {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "Conversa âncora deste token foi arquivada.",
            false,
        ));
    }

    sqlx::query(
        "UPDATE mcp_tokens_externos SET conversa_ancora_id = ?1 \
         WHERE id = ?2 AND revogado_em IS NULL AND conversa_ancora_id IS NULL",
    )
    .bind(cid)
    .bind(token_id)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao vincular conversa âncora no token: {e}")))?;

    Ok(cid)
}

/// Autentica uma requisição HTTP `/mcp` ou `/api/orq/mcp` com token `cp_mcp_<64 hex>`.
pub async fn autenticar_contexto_externo(
    st: &EstadoOrq,
    token_cru: &str,
    ip: &str,
    corpo: &[u8],
) -> Result<ContextoChamadaMcp, Response> {
    let limpo = token_cru.trim();
    if !forma_token_valida(limpo) {
        return Err(erro_nao_autenticado_mcp(
            "Token MCP externo em formato inválido.",
        ));
    }

    let hash = sha256_hex(limpo);
    let pool = st.nucleo.pool_nucleo();
    let row = sqlx::query(
        "SELECT id, pessoa, email, nome, hash_sha256, escopos_json, area_id, \
                conversa_ancora_id, expira_em, revogado_em \
         FROM mcp_tokens_externos \
         WHERE hash_sha256 = ?1 \
         LIMIT 1",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        ErroApi::interno(&format!("Falha ao consultar token MCP externo: {e}")).into_response()
    })?;

    let Some(row) = row else {
        return Err(erro_nao_autenticado_mcp(
            "Token MCP externo não reconhecido.",
        ));
    };

    let hash_db: String = row.try_get("hash_sha256").unwrap_or_default();
    if !comparar_hex_constante(&hash_db, &hash) {
        return Err(erro_nao_autenticado_mcp(
            "Token MCP externo não reconhecido.",
        ));
    }

    let revogado_em: Option<i64> = row.try_get("revogado_em").ok().flatten();
    if revogado_em.is_some() {
        return Err(erro_nao_autenticado_mcp("Token MCP externo revogado."));
    }

    let agora = agora_ms();
    let expira_em: Option<i64> = row.try_get("expira_em").ok().flatten();
    if expira_em.is_some_and(|exp| exp <= agora) {
        return Err(erro_nao_autenticado_mcp("Token MCP externo expirado."));
    }

    let token_id: String = row.try_get("id").unwrap_or_default();
    let pessoa: String = row.try_get("pessoa").unwrap_or_default();
    let nome_token: String = row.try_get("nome").unwrap_or_default();
    let area_id: String = row.try_get("area_id").unwrap_or_default();
    let conversa_ancora_id: Option<i64> = row.try_get("conversa_ancora_id").ok().flatten();
    let escopos_json: String = row.try_get("escopos_json").unwrap_or_else(|_| "[]".into());

    let escopos_raw: Vec<String> = serde_json::from_str(&escopos_json).unwrap_or_default();
    let escopos = parsear_escopos_externos(&escopos_raw).map_err(IntoResponse::into_response)?;

    // Recheck contínuo: conta precisa estar ativa e não ser `so_apps`.
    let conta = st
        .nucleo
        .c3
        .obter_conta(&pessoa)
        .await
        .map_err(|e| erro_c3(e).into_response())?;
    let Some(conta) = conta else {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta titular do token não encontrada.",
            false,
        )
        .into_response());
    };
    if conta.estado != EstadoConta::Ativa || conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta sem acesso ativo ao CorpPane para token MCP externo.",
            false,
        )
        .into_response());
    }

    let ator = Ator {
        pessoa: conta.pessoa.clone(),
        nome: conta.nome.clone(),
        papel: match conta.papel {
            PapelContaS4::Administrador => Papel::Administrador,
            PapelContaS4::Usuario => Papel::Usuario,
        },
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };
    let tem_escrita = escopos.iter().any(|e| e.eh_escrita());
    st.nucleo
        .areas_srv
        .autorizar_ativa(&ator, &area_id, tem_escrita)
        .await
        .map_err(IntoResponse::into_response)?;

    // Rate limit por token_id (além do rate limit por IP).
    st.nucleo
        .permitir_requisicao_mcp_token(&token_id, agora)
        .map_err(|r| recusa_para_erro(r).into_response())?;

    // Atualiza ultimo_uso_em e ultimo_ip (somente se não revogado).
    sqlx::query(
        "UPDATE mcp_tokens_externos SET ultimo_uso_em = ?1, ultimo_ip = ?2 \
         WHERE id = ?3 AND revogado_em IS NULL",
    )
    .bind(agora)
    .bind(ip)
    .bind(&token_id)
    .execute(pool)
    .await
    .map_err(|e| {
        ErroApi::interno(&format!("Falha ao registrar uso do token MCP externo: {e}"))
            .into_response()
    })?;

    let ident = st
        .nucleo
        .areas_srv
        .resolver_identidade_sync(&pessoa)
        .map_err(|r| recusa_para_erro(r).into_response())?;

    let precisa_ancora = pedido_requer_conversa_ancora(
        &st.nucleo,
        corpo,
        &escopos,
        &nome_token,
        &token_id,
        &area_id,
    );
    let conversa_id = if precisa_ancora {
        garantir_conversa_ancora(
            &st.nucleo,
            &token_id,
            &nome_token,
            &ident.email,
            &area_id,
            conversa_ancora_id,
            agora,
        )
        .await
        .map_err(IntoResponse::into_response)?
    } else if let Some(cid) = conversa_ancora_id.filter(|&c| c > 0) {
        // Se já existe âncora e continua válida, repassa para `tools/list` (conectores diretos).
        let ok: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM conversas WHERE id = ?1 AND lower(email) = ?2 AND area_trabalho = ?3 AND estado <> 'arquivada' LIMIT 1",
        )
        .bind(cid)
        .bind(&ident.email)
        .bind(&area_id)
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
        ok.unwrap_or(0)
    } else {
        0
    };

    Ok(ContextoChamadaMcp {
        email: ident.email,
        nome: format!("MCP externo · {nome_token}"),
        usuario: ident.usuario,
        conversa_id,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id,
            nome_token,
            area_id,
            escopos,
        }),
    })
}

struct NovoTokenExterno<'a> {
    pessoa: &'a str,
    email: &'a str,
    nome: &'a str,
    area_id: &'a str,
    escopos: &'a [EscopoMcpExterno],
    expira_em: Option<i64>,
    origem: &'a str,
}

async fn inserir_token_no_banco(
    srv: &Srv,
    nucleo: &NucleoDominio,
    novo: NovoTokenExterno<'_>,
) -> Result<TokenMcpExternoCriado, ErroApi> {
    let agora = agora_ms();
    if let Some(exp) = novo.expira_em
        && exp <= agora
    {
        return Err(ErroApi::invalido("expira_em deve ser no futuro."));
    }

    let id_hex = hex_aleatorio(12)?;
    let id = format!("mcptok_{}", id_hex.as_str());
    let segredo_hex = hex_aleatorio(32)?;
    let token_cru = Zeroizing::new(format!(
        "{PREFIXO_TOKEN_MCP_EXTERNO}{}",
        segredo_hex.as_str()
    ));
    let prefixo = token_cru.chars().take(15).collect::<String>();
    let hash_sha256 = sha256_hex(token_cru.as_str());
    let escopos_str: Vec<&'static str> = novo.escopos.iter().map(|e| e.como_str()).collect();
    let escopos_json = serde_json::to_string(&escopos_str)
        .map_err(|e| ErroApi::interno(&format!("Falha ao serializar escopos: {e}")))?;

    sqlx::query(
        "INSERT INTO mcp_tokens_externos \
         (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, \
          conversa_ancora_id, criado_em, expira_em, ultimo_uso_em, ultimo_ip, revogado_em, revogado_por) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, NULL, NULL, NULL, NULL)",
    )
    .bind(&id)
    .bind(novo.pessoa)
    .bind(novo.email)
    .bind(novo.nome)
    .bind(&prefixo)
    .bind(&hash_sha256)
    .bind(&escopos_json)
    .bind(novo.area_id)
    .bind(agora)
    .bind(novo.expira_em)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao gravar token MCP externo: {e}")))?;

    srv.banco.auditar(json!({
        "tipo": "mcp_externo.token_criado",
        "origem": novo.origem,
        "pessoa": novo.pessoa,
        "token_id": id,
        "prefixo": prefixo,
        "area_id": novo.area_id,
        "escopos": escopos_str,
    }));

    Ok(TokenMcpExternoCriado {
        token: token_cru,
        registro: TokenMcpExternoResumo {
            id,
            nome: novo.nome.to_owned(),
            prefixo,
            escopos: novo.escopos.to_vec(),
            area_id: novo.area_id.to_owned(),
            conversa_ancora_id: None,
            criado_em: agora,
            expira_em: novo.expira_em,
            ultimo_uso_em: None,
            ultimo_ip: None,
            revogado_em: None,
            revogado_por: None,
        },
    })
}

async fn listar_tokens_da_pessoa(
    nucleo: &NucleoDominio,
    pessoa: &str,
) -> Result<Vec<TokenMcpExternoResumo>, ErroApi> {
    let rows = sqlx::query(
        "SELECT id, nome, prefixo, escopos_json, area_id, conversa_ancora_id, \
                criado_em, expira_em, ultimo_uso_em, ultimo_ip, revogado_em, revogado_por \
         FROM mcp_tokens_externos \
         WHERE pessoa = ?1 \
         ORDER BY criado_em DESC, id DESC \
         LIMIT 200",
    )
    .bind(pessoa)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao listar tokens MCP externos: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(row_para_resumo(row)?);
    }
    Ok(out)
}

async fn revogar_token_interno(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator_pessoa: &str,
    eh_admin: bool,
    token_id: &str,
    origem: &str,
) -> Result<Value, ErroApi> {
    let id = validar_id_token(token_id)?;
    let pool = nucleo.pool_nucleo();
    let row = sqlx::query(
        "SELECT id, pessoa, prefixo, revogado_em FROM mcp_tokens_externos WHERE id = ?1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao buscar token MCP externo: {e}")))?
    .ok_or_else(|| ErroApi::nao_encontrado("Token MCP externo não encontrado."))?;

    let dono: String = row.try_get("pessoa").unwrap_or_default();
    if dono != ator_pessoa && !eh_admin {
        return Err(ErroApi::nao_encontrado("Token MCP externo não encontrado."));
    }
    let prefixo: String = row.try_get("prefixo").unwrap_or_default();
    if let Ok(Some(ja)) = row.try_get::<Option<i64>, _>("revogado_em") {
        return Ok(json!({
            "ok": true,
            "id": id,
            "revogado_em": ja,
            "ja_revogado": true,
        }));
    }

    let agora = agora_ms();
    sqlx::query(
        "UPDATE mcp_tokens_externos SET revogado_em = ?1, revogado_por = ?2 \
         WHERE id = ?3 AND revogado_em IS NULL",
    )
    .bind(agora)
    .bind(ator_pessoa)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao revogar token MCP externo: {e}")))?;

    srv.banco.auditar(json!({
        "tipo": "mcp_externo.token_revogado",
        "origem": origem,
        "pessoa": ator_pessoa,
        "dono": dono,
        "token_id": id,
        "prefixo": prefixo,
    }));

    Ok(json!({
        "ok": true,
        "id": id,
        "revogado_em": agora,
        "ja_revogado": false,
    }))
}

/// `GET /api/v1/mcp/tokens`
async fn listar_tokens_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        let conta = nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)?;
        let Some(conta) = conta else {
            return Err(ErroApi::novo(
                403,
                "auth.conta_inativa",
                "Conta inativa ou ausente.",
                false,
            ));
        };
        if conta.estado != EstadoConta::Ativa || conta.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Conta sem permissão para tokens MCP externos.",
                false,
            ));
        }
        let tokens = listar_tokens_da_pessoa(nucleo, &ator.pessoa).await?;
        ok_json(json!({
            "ok": true,
            "endpoint": "/mcp",
            "tokens": tokens,
        }))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/mcp/tokens`
async fn criar_token_rota(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    bytes: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        let corpo: CorpoCriarToken = json_corpo(&bytes)?;

        let nome = validar_e_normalizar_nome(&corpo.nome)?;
        let escopos = parsear_escopos_externos(&corpo.escopos)?;

        let conta = nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)?;
        let Some(conta) = conta else {
            return Err(ErroApi::novo(
                403,
                "auth.conta_inativa",
                "Conta inativa ou ausente.",
                false,
            ));
        };
        if conta.estado != EstadoConta::Ativa || conta.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                "Conta sem permissão para criar tokens MCP externos.",
                false,
            ));
        }

        let area_id = match corpo
            .area_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(a) => exigir_area_id_valida(a)?,
            None => nucleo.areas_srv.area_ativa_efetiva(&ator).await?.0,
        };
        let tem_escrita = escopos.iter().any(|e| e.eh_escrita());
        nucleo
            .areas_srv
            .autorizar_ativa(&ator, &area_id, tem_escrita)
            .await?;

        let precisa_nivel3 = escopos.iter().any(|e| e.exige_nivel3());
        if precisa_nivel3 {
            let alvo = alvo_nivel3_criar(&nome, &area_id, &escopos);
            exigir_nivel3(
                &srv,
                nucleo,
                &ator,
                &cred,
                ACAO_N3_CRIAR_TOKEN,
                &alvo,
                corpo.desafio_id.as_deref(),
            )
            .await?;
        } else {
            exigir_travas_sem_desafio(nucleo, TipoProva::Titular, &ator, &cred).await?;
        }

        let criado = inserir_token_no_banco(
            &srv,
            nucleo,
            NovoTokenExterno {
                pessoa: &ator.pessoa,
                email: &conta.email,
                nome: &nome,
                area_id: &area_id,
                escopos: &escopos,
                expira_em: corpo.expira_em,
                origem: "api_v1",
            },
        )
        .await?;

        Ok((
            StatusCode::CREATED,
            axum::Json(json!({
                "ok": true,
                "token": criado.token.as_str(),
                "registro": criado.registro,
            })),
        )
            .into_response())
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/mcp/tokens/{id}/revogar`
async fn revogar_token_rota(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    bytes: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        if !bytes.is_empty() {
            let _corpo: CorpoRevogarToken = json_corpo(&bytes)?;
        }
        exigir_travas_sem_desafio(nucleo, TipoProva::Titular, &ator, &cred).await?;
        let out =
            revogar_token_interno(&srv, nucleo, &ator.pessoa, ator.admin(), &id, "api_v1").await?;
        ok_json(out)
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

// =========================================================================
// Operador local (`servico operar mcp-token criar|listar|revogar`)
// =========================================================================

pub(crate) async fn criar_token_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nome_raw = dados["nome"]
        .as_str()
        .ok_or_else(|| ErroApi::invalido("Informe --nome <nome>."))?;
    let nome = validar_e_normalizar_nome(nome_raw)?;

    let escopos_raw: Vec<String> = match &dados["escopos"] {
        Value::String(s) => s
            .split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => {
            return Err(ErroApi::invalido(
                "Informe --escopos <lista,separada,por,virgula>.",
            ));
        }
    };
    let escopos = parsear_escopos_externos(&escopos_raw)?;

    let conta = nucleo
        .c3
        .obter_conta(pessoa)
        .await
        .map_err(erro_c3)?
        .ok_or_else(|| ErroApi::nao_encontrado("Conta não encontrada."))?;
    if conta.estado != EstadoConta::Ativa || conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta sem acesso ativo ao CorpPane.",
            false,
        ));
    }

    let ator = Ator {
        pessoa: conta.pessoa.clone(),
        nome: conta.nome.clone(),
        papel: match conta.papel {
            PapelContaS4::Administrador => Papel::Administrador,
            PapelContaS4::Usuario => Papel::Usuario,
        },
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };
    let area_id = match dados["area"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(a) => exigir_area_id_valida(a)?,
        None => nucleo.areas_srv.area_ativa_efetiva(&ator).await?.0,
    };
    let tem_escrita = escopos.iter().any(|e| e.eh_escrita());
    nucleo
        .areas_srv
        .autorizar_ativa(&ator, &area_id, tem_escrita)
        .await?;

    let expira_em = match &dados["expira_em"] {
        Value::Null => None,
        Value::Number(n) => n.as_i64(),
        Value::String(s) => Some(
            s.trim()
                .parse::<i64>()
                .map_err(|_| ErroApi::invalido("--expira-em deve ser inteiro Unix ms."))?,
        ),
        _ => return Err(ErroApi::invalido("--expira-em inválido.")),
    };

    if ensaiar {
        let escopos_str: Vec<&'static str> = escopos.iter().map(|e| e.como_str()).collect();
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "nome": nome,
            "area_id": area_id,
            "escopos": escopos_str,
            "exige_nivel3": escopos.iter().any(|e| e.exige_nivel3()),
            "expira_em": expira_em,
        }));
    }

    if escopos.iter().any(|e| e.exige_nivel3()) {
        let alvo = alvo_nivel3_criar(&nome, &area_id, &escopos);
        let _ = crate::c3_pessoas::prova_nivel3_operador_local(
            srv,
            nucleo,
            pessoa,
            ACAO_N3_CRIAR_TOKEN,
            &alvo,
        )
        .await?;
    }

    let criado = inserir_token_no_banco(
        srv,
        nucleo,
        NovoTokenExterno {
            pessoa: &conta.pessoa,
            email: &conta.email,
            nome: &nome,
            area_id: &area_id,
            escopos: &escopos,
            expira_em,
            origem: crate::operador_local::ORIGEM,
        },
    )
    .await?;

    Ok(json!({
        "ok": true,
        "token": criado.token.as_str(),
        "registro": criado.registro,
    }))
}

pub(crate) async fn listar_tokens_pelo_operador(
    nucleo: &NucleoDominio,
    pessoa: &str,
) -> Result<Value, ErroApi> {
    let tokens = listar_tokens_da_pessoa(nucleo, pessoa).await?;
    Ok(json!({
        "ok": true,
        "tokens": tokens,
    }))
}

pub(crate) async fn revogar_token_pelo_operador(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let id = dados["id"]
        .as_str()
        .ok_or_else(|| ErroApi::invalido("Informe --id <token_id>."))?;
    let id = validar_id_token(id)?;
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "id": id,
        }));
    }
    revogar_token_interno(srv, nucleo, pessoa, true, id, crate::operador_local::ORIGEM).await
}
