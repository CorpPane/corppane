//! Roteador externo de IA sem ferramenta (`POST /api/v1/roteador/texto`) e gestão de tokens
//! `cp_rot_<64 hex>` para clientes fora da VPS (ex.: Cloudflare Workers atrás de Cloudflare Access
//! com Service Token):
//!
//! - Tokens armazenados apenas por hash SHA-256 em `roteador_tokens_externos` (migração 128),
//!   com `permite_imagens`, `max_concorrencia` (`1..=8`), `max_chamadas_hora` (`1..=2000`) e
//!   revogação irreversível (trigger SQLite).
//! - Na borda pública (domínio do portal), `POST /api/v1/roteador/texto` NÃO entra em
//!   `borda_access::caminho_isento`: exige dupla defesa (Cloudflare Access Service Token na borda
//!   + `Authorization: Bearer cp_rot_<64 hex>` validado aqui).
//! - Cada chamada revalida que a conta titular segue `ativa`, aplica rate limit por IP/global,
//!   limite por hora do token, guarda de concorrência em voo e validação estrita de `imagens`
//!   (`motor_contrato::contrato::validar_imagens_revisor`: até 5 imagens, 3 MiB/imagem, 8 MiB totais),
//!   delegando para `script_texto::executar_texto_sem_ferramenta` (sem ferramenta nenhuma).
//! - Gestão humana via `/api/v1/roteador/tokens` (`GET`, `POST`) e
//!   `/api/v1/roteador/tokens/{id}/revogar` (`POST`), além do operador local
//!   (`servico operar roteador-token criar|listar|revogar`).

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
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_equipe::c3::{EscopoAcesso, EstadoConta};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::i2_comum::{
    TipoProva, agora_ms, erro_c3, exigir_acao, exigir_humano, exigir_travas_sem_desafio, json_corpo,
};
use crate::nucleo::estado::{comparar_hex_constante, sha256_hex};
use crate::nucleo::{NucleoDominio, ok_json};
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};

pub const ROTA_TEXTO: &str = "/api/v1/roteador/texto";
pub const PREFIXO_TOKEN: &str = "cp_rot_";
pub const TAMANHO_TOKEN: usize = PREFIXO_TOKEN.len() + 64;
const REALM_ROTEADOR: &str = "Bearer realm=\"CorpPane Roteador\"";
const PRAZO_PADRAO_S: u64 = 45;
const MAX_CONCORRENCIA_PADRAO: u8 = 2;
const MAX_CONCORRENCIA_TETO: u8 = 8;
const MAX_CHAMADAS_HORA_PADRAO: u32 = 120;
const MAX_CHAMADAS_HORA_TETO: u32 = 2000;
const TENTATIVAS_POR_IP_MINUTO: usize = 120;
const TENTATIVAS_GLOBAL_MINUTO: usize = 600;
const CHAVE_GLOBAL: &str = "global:roteador_externo";

/// Rotas `/api/v1` deste módulo (mesma ordem em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/roteador/tokens"),
    ("POST", "/api/v1/roteador/tokens"),
    ("POST", "/api/v1/roteador/tokens/{id}/revogar"),
    ("POST", "/api/v1/roteador/texto"),
];

/// Rotas públicas no filtro de sessão (autenticadas por `Authorization: Bearer cp_rot_...`).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[("POST", "/api/v1/roteador/texto")];

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/roteador/tokens",
            get(listar_tokens_rota).post(criar_token_rota),
        )
        .route(
            "/api/v1/roteador/tokens/{id}/revogar",
            post(revogar_token_rota),
        )
        .route("/api/v1/roteador/texto", post(texto_externo_rota))
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenRoteadorResumo {
    pub id: String,
    pub nome: String,
    pub prefixo: String,
    pub permite_imagens: bool,
    pub max_concorrencia: u8,
    pub max_chamadas_hora: u32,
    pub criado_em: i64,
    pub expira_em: Option<i64>,
    pub ultimo_uso_em: Option<i64>,
    pub ultimo_ip: Option<String>,
    pub revogado_em: Option<i64>,
    pub revogado_por: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenRoteadorCriado {
    pub token: Zeroizing<String>,
    pub registro: TokenRoteadorResumo,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarToken {
    nome: String,
    #[serde(default)]
    permite_imagens: bool,
    #[serde(default)]
    max_concorrencia: Option<u8>,
    #[serde(default)]
    max_chamadas_hora: Option<u32>,
    #[serde(default)]
    expira_em: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoRevogarToken {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImagemEntrada {
    #[serde(default)]
    mime: Option<String>,
    dados_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTextoExterno {
    pedido: String,
    #[serde(default)]
    prazo_s: Option<u64>,
    #[serde(default)]
    agente: Option<String>,
    #[serde(default)]
    modelo: Option<String>,
    #[serde(default)]
    imagens: Vec<ImagemEntrada>,
}

/// Concorrência em voo por `token_id`.
static EM_VOO: LazyLock<Mutex<HashMap<String, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Janela deslizante de 1 hora por `token_id` (instantes das chamadas aceitas).
static CHAMADAS_HORA: LazyLock<Mutex<HashMap<String, Vec<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct GuardaEmVoo {
    token_id: String,
}

impl GuardaEmVoo {
    fn adquirir(token_id: &str, teto: u8) -> Result<Self, ErroApi> {
        let max = usize::from(teto.max(1));
        let mut mapa = EM_VOO
            .lock()
            .map_err(|_| ErroApi::interno("trava de concorrência do roteador externo envenenada"))?;
        let atual = mapa.get(token_id).copied().unwrap_or(0);
        if atual >= max {
            return Err(ErroApi::novo(
                429,
                "roteador.limite_concorrencia",
                "Limite de chamadas simultâneas deste token atingido; aguarde uma concluir.",
                true,
            ));
        }
        mapa.insert(token_id.to_owned(), atual + 1);
        Ok(Self {
            token_id: token_id.to_owned(),
        })
    }
}

impl Drop for GuardaEmVoo {
    fn drop(&mut self) {
        if let Ok(mut mapa) = EM_VOO.lock() {
            if let Some(n) = mapa.get_mut(&self.token_id) {
                if *n <= 1 {
                    mapa.remove(&self.token_id);
                } else {
                    *n -= 1;
                }
            }
        }
    }
}

fn contar_chamada_hora(token_id: &str, teto: u32) -> Result<(), ErroApi> {
    let agora = Instant::now();
    let janela = Duration::from_secs(3600);
    let mut mapa = CHAMADAS_HORA
        .lock()
        .map_err(|_| ErroApi::interno("trava de taxa do roteador externo envenenada"))?;
    let lista = mapa.entry(token_id.to_owned()).or_default();
    lista.retain(|t| agora.saturating_duration_since(*t) < janela);
    if lista.len() >= teto as usize {
        return Err(ErroApi::novo(
            429,
            "roteador.limite_hora",
            "Limite de chamadas por hora deste token atingido.",
            true,
        ));
    }
    lista.push(agora);
    Ok(())
}

/// Adquire a vaga de concorrência antes de consumir a cota por hora: recusas de concorrência
/// não queimam a cota horária e, se o limite por hora recusar, o `Drop` libera a vaga.
fn reservar_execucao(
    token_id: &str,
    max_concorrencia: u8,
    max_chamadas_hora: u32,
) -> Result<GuardaEmVoo, ErroApi> {
    let guarda = GuardaEmVoo::adquirir(token_id, max_concorrencia)?;
    contar_chamada_hora(token_id, max_chamadas_hora)?;
    Ok(guarda)
}

fn resposta_privada(st: StatusCode, corpo: Value) -> Response {
    let mut r = (st, axum::Json(corpo)).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    r
}

fn erro_nao_autenticado(msg: &str) -> Response {
    let mut r = ErroApi::novo(401, "acesso.nao_autenticado", msg, false).into_response();
    if let Ok(v) = HeaderValue::from_str(REALM_ROTEADOR) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    r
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

fn validar_concorrencia(v: Option<u8>) -> Result<u8, ErroApi> {
    let n = v.unwrap_or(MAX_CONCORRENCIA_PADRAO);
    if !(1..=MAX_CONCORRENCIA_TETO).contains(&n) {
        return Err(ErroApi::invalido(&format!(
            "max_concorrencia deve ficar entre 1 e {MAX_CONCORRENCIA_TETO}."
        )));
    }
    Ok(n)
}

fn validar_chamadas_hora(v: Option<u32>) -> Result<u32, ErroApi> {
    let n = v.unwrap_or(MAX_CHAMADAS_HORA_PADRAO);
    if !(1..=MAX_CHAMADAS_HORA_TETO).contains(&n) {
        return Err(ErroApi::invalido(&format!(
            "max_chamadas_hora deve ficar entre 1 e {MAX_CHAMADAS_HORA_TETO}."
        )));
    }
    Ok(n)
}

/// Verifica se o cabeçalho `Authorization` traz um Bearer com prefixo `cp_rot_` em forma sintática
/// válida (usado também em `seguranca.rs` para liberar o teto de corpo de 12 MiB só para chamadas
/// que carregam token do roteador).
pub fn tem_bearer_roteador(headers: &HeaderMap) -> bool {
    extrair_bearer_roteador(headers).is_some()
}

fn extrair_bearer_roteador(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    forma_token_valida(token).then_some(token)
}

fn forma_token_valida(token: &str) -> bool {
    if token.len() != TAMANHO_TOKEN {
        return false;
    }
    let Some(hex) = token.strip_prefix(PREFIXO_TOKEN) else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn row_para_resumo(row: &sqlx::sqlite::SqliteRow) -> Result<TokenRoteadorResumo, ErroApi> {
    let perm_i: i64 = row
        .try_get("permite_imagens")
        .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.permite_imagens: {e}")))?;
    let conc_i: i64 = row
        .try_get("max_concorrencia")
        .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.max_concorrencia: {e}")))?;
    let hora_i: i64 = row
        .try_get("max_chamadas_hora")
        .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.max_chamadas_hora: {e}")))?;
    Ok(TokenRoteadorResumo {
        id: row
            .try_get("id")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.id: {e}")))?,
        nome: row
            .try_get("nome")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.nome: {e}")))?,
        prefixo: row
            .try_get("prefixo")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.prefixo: {e}")))?,
        permite_imagens: perm_i != 0,
        max_concorrencia: u8::try_from(conc_i).unwrap_or(MAX_CONCORRENCIA_PADRAO),
        max_chamadas_hora: u32::try_from(hora_i).unwrap_or(MAX_CHAMADAS_HORA_PADRAO),
        criado_em: row
            .try_get("criado_em")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.criado_em: {e}")))?,
        expira_em: row
            .try_get::<Option<i64>, _>("expira_em")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.expira_em: {e}")))?,
        ultimo_uso_em: row
            .try_get::<Option<i64>, _>("ultimo_uso_em")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.ultimo_uso_em: {e}")))?,
        ultimo_ip: row
            .try_get::<Option<String>, _>("ultimo_ip")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.ultimo_ip: {e}")))?,
        revogado_em: row
            .try_get::<Option<i64>, _>("revogado_em")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.revogado_em: {e}")))?,
        revogado_por: row
            .try_get::<Option<String>, _>("revogado_por")
            .map_err(|e| ErroApi::interno(&format!("roteador_tokens_externos.revogado_por: {e}")))?,
    })
}

struct NovoTokenRoteador<'a> {
    pessoa: &'a str,
    email: &'a str,
    nome: &'a str,
    permite_imagens: bool,
    max_concorrencia: u8,
    max_chamadas_hora: u32,
    expira_em: Option<i64>,
    origem: &'a str,
}

async fn inserir_token_no_banco(
    srv: &Srv,
    nucleo: &NucleoDominio,
    novo: NovoTokenRoteador<'_>,
) -> Result<TokenRoteadorCriado, ErroApi> {
    let agora = agora_ms();
    if let Some(exp) = novo.expira_em
        && exp <= agora
    {
        return Err(ErroApi::invalido("expira_em deve ser no futuro."));
    }

    let id_hex = hex_aleatorio(12)?;
    let id = format!("rottok_{}", id_hex.as_str());
    let segredo_hex = hex_aleatorio(32)?;
    let token_cru = Zeroizing::new(format!("{PREFIXO_TOKEN}{}", segredo_hex.as_str()));
    let prefixo = token_cru.chars().take(15).collect::<String>();
    let hash_sha256 = sha256_hex(token_cru.as_str());

    sqlx::query(
        "INSERT INTO roteador_tokens_externos \
         (id, pessoa, email, nome, prefixo, hash_sha256, permite_imagens, max_concorrencia, \
          max_chamadas_hora, criado_em, expira_em, ultimo_uso_em, ultimo_ip, revogado_em, revogado_por) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, NULL, NULL)",
    )
    .bind(&id)
    .bind(novo.pessoa)
    .bind(novo.email)
    .bind(novo.nome)
    .bind(&prefixo)
    .bind(&hash_sha256)
    .bind(i64::from(novo.permite_imagens))
    .bind(i64::from(novo.max_concorrencia))
    .bind(i64::from(novo.max_chamadas_hora))
    .bind(agora)
    .bind(novo.expira_em)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao gravar token do roteador externo: {e}")))?;

    srv.banco.auditar(json!({
        "tipo": "roteador_externo.token_criado",
        "origem": novo.origem,
        "pessoa": novo.pessoa,
        "token_id": id,
        "prefixo": prefixo,
        "permite_imagens": novo.permite_imagens,
        "max_concorrencia": novo.max_concorrencia,
        "max_chamadas_hora": novo.max_chamadas_hora,
    }));

    Ok(TokenRoteadorCriado {
        token: token_cru,
        registro: TokenRoteadorResumo {
            id,
            nome: novo.nome.to_owned(),
            prefixo,
            permite_imagens: novo.permite_imagens,
            max_concorrencia: novo.max_concorrencia,
            max_chamadas_hora: novo.max_chamadas_hora,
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
) -> Result<Vec<TokenRoteadorResumo>, ErroApi> {
    let rows = sqlx::query(
        "SELECT id, nome, prefixo, permite_imagens, max_concorrencia, max_chamadas_hora, \
                criado_em, expira_em, ultimo_uso_em, ultimo_ip, revogado_em, revogado_por \
         FROM roteador_tokens_externos \
         WHERE pessoa = ?1 \
         ORDER BY criado_em DESC, id DESC \
         LIMIT 200",
    )
    .bind(pessoa)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao listar tokens do roteador externo: {e}")))?;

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
        "SELECT id, pessoa, prefixo, revogado_em FROM roteador_tokens_externos WHERE id = ?1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao buscar token do roteador externo: {e}")))?
    .ok_or_else(|| ErroApi::nao_encontrado("Token do roteador externo não encontrado."))?;

    let dono: String = row.try_get("pessoa").unwrap_or_default();
    if dono != ator_pessoa && !eh_admin {
        return Err(ErroApi::nao_encontrado(
            "Token do roteador externo não encontrado.",
        ));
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
        "UPDATE roteador_tokens_externos SET revogado_em = ?1, revogado_por = ?2 \
         WHERE id = ?3 AND revogado_em IS NULL",
    )
    .bind(agora)
    .bind(ator_pessoa)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("Falha ao revogar token do roteador externo: {e}")))?;

    srv.banco.auditar(json!({
        "tipo": "roteador_externo.token_revogado",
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

struct TokenAutenticado {
    id: String,
    pessoa: String,
    nome: String,
    permite_imagens: bool,
    max_concorrencia: u8,
    max_chamadas_hora: u32,
}

async fn autenticar_token(
    nucleo: &NucleoDominio,
    token_cru: &str,
    ip: &str,
) -> Result<TokenAutenticado, Response> {
    let limpo = token_cru.trim();
    if !forma_token_valida(limpo) {
        return Err(erro_nao_autenticado(
            "Token do roteador externo em formato inválido.",
        ));
    }
    let hash = sha256_hex(limpo);
    let pool = nucleo.pool_nucleo();
    let row = sqlx::query(
        "SELECT id, pessoa, nome, hash_sha256, permite_imagens, max_concorrencia, \
                max_chamadas_hora, expira_em, revogado_em \
         FROM roteador_tokens_externos \
         WHERE hash_sha256 = ?1 \
         LIMIT 1",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        ErroApi::interno(&format!("Falha ao consultar token do roteador externo: {e}"))
            .into_response()
    })?;
    let Some(row) = row else {
        return Err(erro_nao_autenticado("Token do roteador externo inválido."));
    };
    let hash_banco: String = row.try_get("hash_sha256").unwrap_or_default();
    if !comparar_hex_constante(&hash, &hash_banco) {
        return Err(erro_nao_autenticado("Token do roteador externo inválido."));
    }
    if row
        .try_get::<Option<i64>, _>("revogado_em")
        .ok()
        .flatten()
        .is_some()
    {
        return Err(erro_nao_autenticado("Token do roteador externo revogado."));
    }
    let agora = agora_ms();
    if let Some(exp) = row.try_get::<Option<i64>, _>("expira_em").ok().flatten()
        && agora >= exp
    {
        return Err(erro_nao_autenticado("Token do roteador externo expirado."));
    }

    let id: String = row.try_get("id").unwrap_or_default();
    let pessoa: String = row.try_get("pessoa").unwrap_or_default();
    let nome: String = row.try_get("nome").unwrap_or_default();
    let permite_imagens = row.try_get::<i64, _>("permite_imagens").unwrap_or(0) != 0;
    let max_concorrencia =
        u8::try_from(row.try_get::<i64, _>("max_concorrencia").unwrap_or(2)).unwrap_or(2);
    let max_chamadas_hora =
        u32::try_from(row.try_get::<i64, _>("max_chamadas_hora").unwrap_or(120)).unwrap_or(120);

    // Recheck contínuo: conta titular precisa continuar ativa com acesso ao CorpPane.
    let conta = nucleo
        .c3
        .obter_conta(&pessoa)
        .await
        .map_err(|e| erro_c3(e).into_response())?;
    let Some(conta) = conta else {
        return Err(erro_nao_autenticado("Conta titular não encontrada."));
    };
    if conta.estado != EstadoConta::Ativa || conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta titular sem acesso ativo ao CorpPane.",
            false,
        )
        .into_response());
    }

    let _ = sqlx::query(
        "UPDATE roteador_tokens_externos SET ultimo_uso_em = ?1, ultimo_ip = ?2 WHERE id = ?3",
    )
    .bind(agora)
    .bind(ip)
    .bind(&id)
    .execute(pool)
    .await;

    Ok(TokenAutenticado {
        id,
        pessoa,
        nome,
        permite_imagens,
        max_concorrencia,
        max_chamadas_hora,
    })
}

// =========================================================================
// Rotas HTTP `/api/v1/roteador/*`
// =========================================================================

/// `GET /api/v1/roteador/tokens`
async fn listar_tokens_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        exigir_travas_sem_desafio(nucleo, TipoProva::Titular, &ator, &cred).await?;
        let tokens = listar_tokens_da_pessoa(nucleo, &ator.pessoa).await?;
        ok_json(json!({
            "ok": true,
            "endpoint": ROTA_TEXTO,
            "tokens": tokens,
        }))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/roteador/tokens`
async fn criar_token_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        exigir_travas_sem_desafio(nucleo, TipoProva::Titular, &ator, &cred).await?;
        let entrada: CorpoCriarToken = json_corpo(&corpo)?;
        let nome = validar_e_normalizar_nome(&entrada.nome)?;
        let max_concorrencia = validar_concorrencia(entrada.max_concorrencia)?;
        let max_chamadas_hora = validar_chamadas_hora(entrada.max_chamadas_hora)?;

        let conta = nucleo
            .c3
            .obter_conta(&ator.pessoa)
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

        let criado = inserir_token_no_banco(
            &srv,
            nucleo,
            NovoTokenRoteador {
                pessoa: &conta.pessoa,
                email: &conta.email,
                nome: &nome,
                permite_imagens: entrada.permite_imagens,
                max_concorrencia,
                max_chamadas_hora,
                expira_em: entrada.expira_em,
                origem: "api_v1",
            },
        )
        .await?;

        Ok(resposta_privada(
            StatusCode::CREATED,
            json!({
                "ok": true,
                "endpoint": ROTA_TEXTO,
                "token": criado.token.as_str(),
                "registro": criado.registro,
            }),
        ))
    }
    .await;
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `POST /api/v1/roteador/tokens/{id}/revogar`
async fn revogar_token_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        exigir_acao(&headers)?;
        let (ator, nucleo) = exigir_humano(&srv, &ident)?;
        exigir_travas_sem_desafio(nucleo, TipoProva::Titular, &ator, &cred).await?;
        if !corpo.is_empty() {
            let _: CorpoRevogarToken = json_corpo(&corpo)?;
        }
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

/// `POST /api/v1/roteador/texto`
async fn texto_externo_rota(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    headers: HeaderMap,
    corpo: Bytes,
) -> Response {
    if let Err(espera) =
        srv.taxa
            .contar_anonimo(&chave_ip(ip), "roteador_ext_ip", TENTATIVAS_POR_IP_MINUTO)
    {
        return muitos_em(
            "Muitas chamadas ao roteador externo deste endereço; aguarde.",
            espera,
        )
        .into_response();
    }
    if let Err(espera) = srv.taxa.contar_com_espera(
        CHAVE_GLOBAL,
        "roteador_ext_global",
        TENTATIVAS_GLOBAL_MINUTO,
    ) {
        return muitos_em(
            "Roteador externo com muitas chamadas agora; tente novamente.",
            espera,
        )
        .into_response();
    }

    let Some(token_cru) = extrair_bearer_roteador(&headers) else {
        return erro_nao_autenticado("Informe Authorization: Bearer cp_rot_<64 hex>.");
    };
    let Some(nucleo) = srv.nucleo() else {
        return ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
        .into_response();
    };

    let tok = match autenticar_token(nucleo, token_cru, &ip.to_string()).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let res: Result<Response, ErroApi> = async {
        let entrada: CorpoTextoExterno = serde_json::from_slice(&corpo)
            .map_err(|_| ErroApi::invalido("Payload JSON inválido ou com campos desconhecidos."))?;
        if !entrada.imagens.is_empty() && !tok.permite_imagens {
            return Err(ErroApi::novo(
                403,
                "roteador.imagens_nao_permitidas",
                "Este token do roteador externo não tem permissão para enviar imagens.",
                false,
            ));
        }
        let imagens = if entrada.imagens.is_empty() {
            Vec::new()
        } else {
            motor_contrato::contrato::validar_imagens_revisor(
                entrada
                    .imagens
                    .iter()
                    .map(|im| (im.mime.as_deref(), im.dados_b64.as_str())),
            )
            .map_err(|e| ErroApi::invalido(&e.to_string()))?
        };

        let agente_preferido =
            crate::script_texto::PreferenciaAgenteTexto::parsear(entrada.agente.as_deref())?;
        let modelo_preferido =
            crate::script_texto::validar_modelo_seguro_app(entrada.modelo.as_deref())?;

        let _guarda = reservar_execucao(&tok.id, tok.max_concorrencia, tok.max_chamadas_hora)?;

        let origem_log = format!("roteador-externo/{}", tok.nome);
        let resp = crate::script_texto::executar_texto_sem_ferramenta(
            &srv,
            nucleo,
            &crate::script_texto::PedidoTextoSemFerramenta {
                pessoa: &tok.pessoa,
                pedido: &entrada.pedido,
                prazo_s: entrada.prazo_s.unwrap_or(PRAZO_PADRAO_S),
                imagens: &imagens,
                origem_log: &origem_log,
                agente_preferido,
                modelo_preferido,
                rotacionar_antigravity: true,
            },
        )
        .await?;

        Ok(resposta_privada(
            StatusCode::OK,
            json!({
                "ok": true,
                "cliente": tok.nome,
                "texto": resp.texto,
                "agente": resp.agente,
                "conta": resp.conta,
                "modelo": resp.modelo,
                "tokens_entrada": resp.tokens_entrada,
                "tokens_saida": resp.tokens_saida,
                "duracao_ms": resp.duracao_ms,
                "imagens_entregues": resp.imagens_entregues,
            }),
        ))
    }
    .await;

    let mut resp = match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    resp.extensions_mut()
        .insert(crate::seguranca::AutenticadoEscudoL7);
    resp
}

// =========================================================================
// Operador local (`servico operar roteador-token criar|listar|revogar`)
// =========================================================================

fn ler_bool_flag(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "sim" | "s" | "yes"
        ),
        Value::Number(n) => n.as_i64().is_some_and(|x| x != 0),
        _ => false,
    }
}

fn ler_u32_opt(v: &Value, flag: &str) -> Result<Option<u32>, ErroApi> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .and_then(|x| u32::try_from(x).ok())
            .map(Some)
            .ok_or_else(|| ErroApi::invalido(&format!("{flag} inválido."))),
        Value::String(s) if !s.trim().is_empty() => s
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_| ErroApi::invalido(&format!("{flag} deve ser inteiro positivo."))),
        _ => Ok(None),
    }
}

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
    let permite_imagens = ler_bool_flag(&dados["imagens"]) || ler_bool_flag(&dados["permite_imagens"]);
    let conc_u32 = ler_u32_opt(&dados["concorrencia"], "--concorrencia")?;
    let conc_u8 = match conc_u32 {
        Some(n) => Some(u8::try_from(n).map_err(|_| ErroApi::invalido("--concorrencia inválido."))?),
        None => None,
    };
    let max_concorrencia = validar_concorrencia(conc_u8)?;
    let max_chamadas_hora = validar_chamadas_hora(ler_u32_opt(&dados["limite_hora"], "--limite-hora")?)?;

    let expira_em = match &dados["expira_em"] {
        Value::Null => None,
        Value::Number(n) => n.as_i64(),
        Value::String(s) if !s.trim().is_empty() => Some(
            s.trim()
                .parse::<i64>()
                .map_err(|_| ErroApi::invalido("--expira-em deve ser inteiro Unix ms."))?,
        ),
        _ => None,
    };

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

    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "nome": nome,
            "permite_imagens": permite_imagens,
            "max_concorrencia": max_concorrencia,
            "max_chamadas_hora": max_chamadas_hora,
            "expira_em": expira_em,
        }));
    }

    let criado = inserir_token_no_banco(
        srv,
        nucleo,
        NovoTokenRoteador {
            pessoa: &conta.pessoa,
            email: &conta.email,
            nome: &nome,
            permite_imagens,
            max_concorrencia,
            max_chamadas_hora,
            expira_em,
            origem: crate::operador_local::ORIGEM,
        },
    )
    .await?;

    Ok(json!({
        "ok": true,
        "endpoint": ROTA_TEXTO,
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
        "endpoint": ROTA_TEXTO,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn concorrencia_recusada_nao_consome_cota_hora_e_limite_hora_libera_voo() {
        let tid = "tok_teste_ordem_voo_hora_r2";
        if let Ok(mut m) = EM_VOO.lock() {
            m.remove(tid);
        }
        if let Ok(mut m) = CHAMADAS_HORA.lock() {
            m.remove(tid);
        }

        let g1 = GuardaEmVoo::adquirir(tid, 1).expect("primeira vaga");
        for _ in 0..5 {
            let err = reservar_execucao(tid, 1, 1).err().expect("recusa concorrencia");
            assert_eq!(err.status, 429);
            assert_eq!(err.codigo, "roteador.limite_concorrencia");
        }
        drop(g1);

        let g2 = reservar_execucao(tid, 1, 1).expect("cota horaria intacta");
        drop(g2);

        let err = reservar_execucao(tid, 1, 1).err().expect("recusa limite hora");
        assert_eq!(err.status, 429);
        assert_eq!(err.codigo, "roteador.limite_hora");
        assert_eq!(EM_VOO.lock().unwrap().get(tid).copied().unwrap_or(0), 0);
    }

    #[test]
    fn taxa_pre_auth_ip_usa_mapa_anonimo_sem_afetar_janelas_autenticadas() {
        let taxa = crate::seguranca::Taxa::default();
        assert!(taxa.contar_anonimo("ip:203.0.113.10", "roteador_ext_ip", 2).is_ok());
        assert!(taxa.contar_anonimo("ip:203.0.113.10", "roteador_ext_ip", 2).is_ok());
        assert!(taxa.contar_anonimo("ip:203.0.113.10", "roteador_ext_ip", 2).is_err());
        assert!(taxa.contar_com_espera("ip:203.0.113.10", "roteador_ext_ip", 2).is_ok());
    }
}
