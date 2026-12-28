//! Configurações globais de sistema e ajuda (`empresa_config` em `nucleo.db`):
//! - `GET/PUT /api/v1/config/roteador` (W-69.2 Roteador e permissões)
//! - `GET/PUT /api/v1/config/empresa` (W-70.1 Identidade, fuso, projetos e primeiros passos)
//! - `GET/POST /api/v1/ajuda/sugestoes` e `POST /api/v1/ajuda/relatos` (W-71 Ajuda)
//!
//! Armazena o estado estruturado como JSON em `empresa_config` (`046-esquema-nucleo.sql`) e
//! sincroniza chaves legadas (`troca_no_limite`, `fuso`) na mesma tabela para manter
//! compatibilidade entre o portal e as demais crates.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::{CONTAS, NOS};
use crate::canal::No;
use crate::i2_comum::{exigir_acao, exigir_admin_pessoa, exigir_ator, exigir_humano, json_corpo};
use crate::seguranca::Identidade;
use crate::util;

const CHAVE_ROTEADOR: &str = "config_roteador_json";
const CHAVE_EMPRESA: &str = "config_empresa_json";
const CHAVE_SUGESTOES: &str = "ajuda_sugestoes_json";
const CHAVE_RELATOS: &str = "ajuda_relatos_json";

const TETO_CORPO_ROTEADOR: usize = 16 * 1024;
const TETO_CORPO_EMPRESA: usize = 128 * 1024;
const TETO_CORPO_SUGESTOES: usize = 8 * 1024;
const TETO_CORPO_RELATOS: usize = 32 * 1024;
const TETO_SIMBOLO_BYTES: usize = 64 * 1024;
const TETO_ITENS_AJUDA: usize = 200;

const MODOS_VALIDOS: [&str; 4] = [
    "pergunta_sempre",
    "aceita_edicoes",
    "planejamento",
    "sem_permissao",
];
const IDIOMAS_VALIDOS: [&str; 3] = ["pt-BR", "en-US", "es"];
const PRIMEIROS_DIAS_VALIDOS: [&str; 2] = ["domingo", "segunda"];
const MODELOS_PADRAO_TRIAGEM: [&str; 4] = ["haiku", "sonnet", "gemini-2.5-flash", "gpt-5-mini"];

/// Rotas `/api/v1` deste módulo (devem coincidir com `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/roteador"),
    ("PUT", "/api/v1/config/roteador"),
    ("GET", "/api/v1/config/empresa"),
    ("PUT", "/api/v1/config/empresa"),
    ("GET", "/api/v1/ajuda/sugestoes"),
    ("POST", "/api/v1/ajuda/sugestoes"),
    ("POST", "/api/v1/ajuda/relatos"),
];

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/config/roteador",
            get(ler_roteador).put(gravar_roteador),
        )
        .route(
            "/api/v1/config/empresa",
            get(ler_empresa).put(gravar_empresa),
        )
        .route(
            "/api/v1/ajuda/sugestoes",
            get(listar_sugestoes).post(postar_sugestao),
        )
        .route("/api/v1/ajuda/relatos", post(postar_relato))
}

type R = Result<Response, ErroApi>;

fn responder(r: R) -> Response {
    match r {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

fn privada(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn corpo_limitado(b: &Bytes, teto: usize) -> Result<(), ErroApi> {
    if b.len() > teto {
        return Err(ErroApi::novo(
            413,
            "contrato.corpo_grande",
            "Corpo acima do limite permitido.",
            false,
        ));
    }
    Ok(())
}

fn campo_invalido(msg: &str) -> ErroApi {
    ErroApi::novo(400, "contrato.campo_invalido", msg, false)
}

fn exigir_nao_so_apps(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam esta configuração.",
        ));
    }
    if let Ok(Some(c)) = srv.banco.ler::<Value>(CONTAS, &ator.pessoa)
        && c.get("escopo_acesso").and_then(Value::as_str) == Some("so_apps")
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam esta configuração.",
        ));
    }
    Ok(())
}

pub(crate) async fn ler_empresa_config(srv: &Srv, chave: &str) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar::<_, String>("SELECT valor FROM empresa_config WHERE chave = ?1 LIMIT 1")
        .bind(chave)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler empresa_config ({chave}): {e}")))
}

pub(crate) async fn ler_empresa_config_tx(
    conn: &mut SqliteConnection,
    chave: &str,
) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar::<_, String>("SELECT valor FROM empresa_config WHERE chave = ?1 LIMIT 1")
        .bind(chave)
        .fetch_optional(conn)
        .await
        .map_err(|e| ErroApi::interno(&format!("ler empresa_config ({chave}): {e}")))
}

pub(crate) async fn gravar_empresa_config_tx(
    conn: &mut SqliteConnection,
    chave: &str,
    valor: &str,
) -> Result<(), ErroApi> {
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO empresa_config (chave, valor, atualizado_em) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(chave) DO UPDATE SET \
           valor = excluded.valor, \
           atualizado_em = excluded.atualizado_em",
    )
    .bind(chave)
    .bind(valor)
    .bind(agora)
    .execute(conn)
    .await
    .map_err(|e| ErroApi::interno(&format!("gravar empresa_config ({chave}): {e}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Roteador e permissões (/api/v1/config/roteador)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoteadorEstado {
    #[serde(default = "modelo_padrao")]
    modelo: String,
    #[serde(default)]
    incluir_fora_caixa: bool,
    #[serde(default = "padrao_true")]
    segundo_plano: bool,
    #[serde(default)]
    carregar_config_do_projeto: bool,
    #[serde(default)]
    admin_chat_direto: bool,
    #[serde(default = "classe_modo_padrao")]
    classe_modo: String,
    #[serde(default = "retomar_padrao")]
    retomar_apos_min: i64,
    #[serde(default = "padrao_true")]
    lembrete_fechamento: bool,
    #[serde(default = "padrao_true")]
    contingencia_cota: bool,
    #[serde(default)]
    limites_maquina: BTreeMap<String, i64>,
    #[serde(default = "versao_inicial")]
    versao: u64,
}

impl Default for RoteadorEstado {
    fn default() -> Self {
        Self {
            modelo: modelo_padrao(),
            incluir_fora_caixa: false,
            segundo_plano: true,
            carregar_config_do_projeto: false,
            admin_chat_direto: false,
            classe_modo: classe_modo_padrao(),
            retomar_apos_min: retomar_padrao(),
            lembrete_fechamento: true,
            contingencia_cota: true,
            limites_maquina: BTreeMap::new(),
            versao: 1,
        }
    }
}

fn modelo_padrao() -> String {
    "haiku".to_owned()
}
fn classe_modo_padrao() -> String {
    "pergunta_sempre".to_owned()
}
fn retomar_padrao() -> i64 {
    30
}
fn padrao_true() -> bool {
    true
}
fn versao_inicial() -> u64 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutRoteador {
    roteador: CorpoRoteadorInterno,
    classe_modo: String,
    recuperacao: CorpoRecuperacao,
    #[serde(default)]
    limites_maquina: Vec<CorpoLimiteMaquina>,
    #[serde(default)]
    etag_base: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRoteadorInterno {
    modelo: String,
    incluir_fora_caixa: bool,
    segundo_plano: bool,
    #[serde(default)]
    carregar_config_do_projeto: bool,
    #[serde(default)]
    admin_chat_direto: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRecuperacao {
    retomar_apos_min: i64,
    lembrete_fechamento: bool,
    contingencia_cota: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLimiteMaquina {
    no_id: String,
    max_sessoes: i64,
}

pub(crate) fn permissao_pessoa_para_classe_modo(classe_modo: &str) -> &'static str {
    match classe_modo.trim() {
        "aceita_edicoes" => "edicoes",
        "planejamento" => "plano",
        "automatico" => "auto",
        "sem_permissao" => "bypass",
        _ => "manual",
    }
}

/// Classe de modo padrão configurada na empresa (`config_roteador_json`), somente quando a chave já existe gravada no banco.
pub async fn classe_modo_padrao_empresa(srv: &Srv) -> Option<String> {
    let bruto = ler_empresa_config(srv, CHAVE_ROTEADOR)
        .await
        .ok()
        .flatten()?;
    let est: RoteadorEstado = serde_json::from_str(&bruto).ok()?;
    let cls = est.classe_modo.trim();
    if MODOS_VALIDOS.contains(&cls) || cls == "automatico" {
        Some(cls.to_owned())
    } else {
        None
    }
}

/// Opt-in global M-55/P-7: lê se a empresa habilitou `carregar_config_do_projeto`.
pub async fn carregar_config_do_projeto_ativo(srv: &Srv) -> bool {
    carregar_roteador_estado(srv)
        .await
        .map(|e| e.carregar_config_do_projeto)
        .unwrap_or(false)
}

/// Opt-in global Fase 1 (controle admin pelo chat/Caixa): quando `true`, conversas de
/// administrador podem executar mutações administrativas direto, sem passar por Por ti › Envios.
/// Rotinas e MCP externo continuam sempre bloqueados/retidos.
pub(crate) async fn admin_chat_direto_ativo(srv: &Srv) -> bool {
    carregar_roteador_estado(srv)
        .await
        .map(|e| e.admin_chat_direto)
        .unwrap_or(false)
}

async fn carregar_roteador_estado(srv: &Srv) -> Result<RoteadorEstado, ErroApi> {
    let Some(bruto) = ler_empresa_config(srv, CHAVE_ROTEADOR).await? else {
        return Ok(RoteadorEstado::default());
    };
    let mut est: RoteadorEstado = serde_json::from_str(&bruto).unwrap_or_default();
    if est.versao == 0 {
        est.versao = 1;
    }
    if let Ok(Some(troca)) = ler_empresa_config(srv, "troca_no_limite").await {
        let t = troca.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") {
            est.contingencia_cota = false;
        } else if t == "1" || t.eq_ignore_ascii_case("true") {
            est.contingencia_cota = true;
        }
    }
    Ok(est)
}

async fn carregar_roteador_estado_tx(
    conn: &mut SqliteConnection,
) -> Result<RoteadorEstado, ErroApi> {
    let Some(bruto) = ler_empresa_config_tx(conn, CHAVE_ROTEADOR).await? else {
        return Ok(RoteadorEstado::default());
    };
    let mut est: RoteadorEstado = serde_json::from_str(&bruto).unwrap_or_default();
    if est.versao == 0 {
        est.versao = 1;
    }
    if let Ok(Some(troca)) = ler_empresa_config_tx(conn, "troca_no_limite").await {
        let t = troca.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") {
            est.contingencia_cota = false;
        } else if t == "1" || t.eq_ignore_ascii_case("true") {
            est.contingencia_cota = true;
        }
    }
    Ok(est)
}

async fn montar_roteador_json(srv: &Srv, est: &RoteadorEstado) -> Result<Value, ErroApi> {
    let mut nos: Vec<(String, No)> = srv
        .banco
        .listar(NOS)
        .map_err(|e| ErroApi::interno(&format!("listar nós: {e}")))?;
    nos.sort_by(|a, b| a.0.cmp(&b.0));

    let mut modelos_disponiveis = Vec::new();
    let mut modelos_vistos = HashSet::new();
    let mut inserir_modelo = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && modelos_vistos.insert(trimmed.to_owned()) {
            modelos_disponiveis.push(trimmed.to_owned());
        }
    };

    inserir_modelo("jev");
    for m in MODELOS_PADRAO_TRIAGEM {
        inserir_modelo(m);
    }

    let opcoes_rot = nucleo_regras::fluxo::opcoes_roteador_padrao();
    for item in opcoes_rot
        .modelos_roteador
        .iter()
        .chain(opcoes_rot.modelos_tarefa.iter())
    {
        inserir_modelo(&item.valor);
    }

    if let Ok(linhas) = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT harness, modelo FROM funcionarios WHERE modelo != '' ORDER BY harness ASC, modelo ASC LIMIT 50",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    {
        for (h, m) in linhas {
            let h_clean = h.trim().to_ascii_lowercase();
            let m_clean = m.trim();
            if m_clean.is_empty() {
                continue;
            }
            if !m_clean.contains('/') && !h_clean.is_empty() && h_clean != "claude" {
                inserir_modelo(&format!("{h_clean}/{m_clean}"));
            } else {
                inserir_modelo(m_clean);
            }
        }
    }

    for (_, no) in &nos {
        if no.estado != "ativo" {
            continue;
        }
        let Some(agentes) = no
            .ultimo_no_estado
            .as_ref()
            .and_then(|st| st.get("agentes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for ag in agentes {
            let agente = ag
                .get("agente")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if agente.is_empty() {
                continue;
            }
            let Some(modelos) = ag.get("modelos").and_then(Value::as_array) else {
                continue;
            };
            for m in modelos {
                let id = m
                    .as_str()
                    .or_else(|| {
                        m.get("id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                    })
                    .or_else(|| {
                        m.get("modelo")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                    })
                    .or_else(|| {
                        m.get("nome")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                    })
                    .map(str::trim)
                    .unwrap_or("");
                if id.is_empty() {
                    continue;
                }
                if agente != "claude" && !id.contains('/') {
                    inserir_modelo(&format!("{agente}/{id}"));
                } else {
                    inserir_modelo(id);
                }
            }
        }
    }

    for m in crate::modelos_descoberta::listar_modelos_lyber_sync_ou_cache(srv).await {
        inserir_modelo(&m.id);
    }

    inserir_modelo(&est.modelo);

    let mut limites = Vec::new();
    for (id, no) in nos {
        if no.estado == "revogado" {
            continue;
        }
        let rotulo = no
            .nome
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&no.maquina);
        let max_sessoes = est
            .limites_maquina
            .get(&id)
            .copied()
            .unwrap_or(4)
            .clamp(1, 64);
        limites.push(json!({
            "no_id": id,
            "maquina": rotulo,
            "max_sessoes": max_sessoes,
            "min": 1,
            "max": 64,
        }));
    }

    Ok(json!({
        "ok": true,
        "roteador": {
            "modelo": est.modelo,
            "modelos_disponiveis": modelos_disponiveis,
            "incluir_fora_caixa": est.incluir_fora_caixa,
            "segundo_plano": est.segundo_plano,
            "carregar_config_do_projeto": est.carregar_config_do_projeto,
            "admin_chat_direto": est.admin_chat_direto,
        },
        "classe_modo": est.classe_modo,
        "recuperacao": {
            "retomar_apos_min": est.retomar_apos_min,
            "lembrete_fechamento": est.lembrete_fechamento,
            "contingencia_cota": est.contingencia_cota,
        },
        "limites_maquina": limites,
        "etag": format!("ro{}", est.versao),
    }))
}

async fn ler_roteador(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_roteador_interno(&srv, &ident).await)
}

async fn ler_roteador_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    let est = carregar_roteador_estado(srv).await?;
    Ok(privada(
        StatusCode::OK,
        montar_roteador_json(srv, &est).await?,
    ))
}

async fn gravar_roteador(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(gravar_roteador_interno(&srv, &ident, &cab, &corpo).await)
}

async fn gravar_roteador_interno(
    srv: &Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> R {
    let _ = exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_ROTEADOR)?;
    let req: CorpoPutRoteador = json_corpo(corpo)?;

    let modelo = req.roteador.modelo.trim().to_owned();
    if modelo.len() > 120 || modelo.chars().any(char::is_control) {
        return Err(campo_invalido("Modelo de triagem inválido."));
    }
    if !MODOS_VALIDOS.contains(&req.classe_modo.as_str()) {
        return Err(campo_invalido("classe_modo inválido."));
    }
    if !(5..=1440).contains(&req.recuperacao.retomar_apos_min) {
        return Err(campo_invalido(
            "retomar_apos_min deve ficar entre 5 e 1440 minutos.",
        ));
    }

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx roteador: {e}")))?;

    let atual = carregar_roteador_estado_tx(&mut tx).await?;
    let etag_atual = format!("ro{}", atual.versao);
    if let Some(ref base) = req.etag_base
        && base.trim() != etag_atual
    {
        return Err(ErroApi::novo(
            409,
            "conflito.versao",
            "Configuração do roteador foi alterada antes desta gravação.",
            false,
        ));
    }

    let mut novos_limites = atual.limites_maquina.clone();
    for item in req.limites_maquina {
        let no_id = item.no_id.trim();
        if no_id.is_empty() || no_id.len() > 120 || no_id.chars().any(char::is_control) {
            return Err(campo_invalido("Identificador de máquina inválido."));
        }
        if !(1..=64).contains(&item.max_sessoes) {
            return Err(campo_invalido("max_sessoes deve ficar entre 1 e 64."));
        }
        novos_limites.insert(no_id.to_owned(), item.max_sessoes);
    }

    let novo = RoteadorEstado {
        modelo,
        incluir_fora_caixa: req.roteador.incluir_fora_caixa,
        segundo_plano: req.roteador.segundo_plano,
        carregar_config_do_projeto: req.roteador.carregar_config_do_projeto,
        admin_chat_direto: req.roteador.admin_chat_direto,
        classe_modo: req.classe_modo,
        retomar_apos_min: req.recuperacao.retomar_apos_min,
        lembrete_fechamento: req.recuperacao.lembrete_fechamento,
        contingencia_cota: req.recuperacao.contingencia_cota,
        limites_maquina: novos_limites,
        versao: atual.versao.saturating_add(1),
    };

    let json_txt = serde_json::to_string(&novo)
        .map_err(|e| ErroApi::interno(&format!("serializar roteador: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_ROTEADOR, &json_txt).await?;
    gravar_empresa_config_tx(
        &mut tx,
        "troca_no_limite",
        if novo.contingencia_cota { "1" } else { "0" },
    )
    .await?;
    sqlx::query("UPDATE pessoas SET permissao = ?1")
        .bind(permissao_pessoa_para_classe_modo(&novo.classe_modo))
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("sincronizar pessoas.permissao: {e}")))?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("confirmar tx roteador: {e}")))?;

    Ok(privada(
        StatusCode::OK,
        montar_roteador_json(srv, &novo).await?,
    ))
}

// ---------------------------------------------------------------------------
// 2. Empresa (/api/v1/config/empresa)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmpresaEstado {
    #[serde(default)]
    nome: String,
    #[serde(default = "fuso_padrao")]
    fuso: String,
    #[serde(default = "idioma_padrao")]
    idioma: String,
    #[serde(default = "primeiro_dia_padrao")]
    primeiro_dia: String,
    #[serde(default)]
    simbolo_url: Option<String>,
    #[serde(default = "versao_inicial")]
    versao: u64,
}

impl Default for EmpresaEstado {
    fn default() -> Self {
        Self {
            nome: String::new(),
            fuso: fuso_padrao(),
            idioma: idioma_padrao(),
            primeiro_dia: primeiro_dia_padrao(),
            simbolo_url: None,
            versao: 1,
        }
    }
}

fn fuso_padrao() -> String {
    "America/Sao_Paulo".to_owned()
}
fn idioma_padrao() -> String {
    "pt-BR".to_owned()
}
fn primeiro_dia_padrao() -> String {
    "domingo".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutEmpresa {
    nome: String,
    fuso: String,
    idioma: String,
    primeiro_dia: String,
    #[serde(default)]
    simbolo: Option<CorpoSimboloEmpresa>,
    #[serde(default)]
    etag_base: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSimboloEmpresa {
    tipo: String,
    conteudo_b64: String,
}

fn svg_seguro(texto: &str) -> bool {
    let low = texto.to_ascii_lowercase();
    if !low.contains("<svg") {
        return false;
    }
    for proibido in [
        "<script",
        "</script",
        "<style",
        "<foreignobject",
        "javascript:",
        "vbscript:",
        "data:text/html",
    ] {
        if low.contains(proibido) {
            return false;
        }
    }
    // Recusa atributos manipuladores de eventos `on*=` (ex.: onload=, onclick=).
    let bytes = low.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        let antes_sep = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<');
        if antes_sep && bytes[i] == b'o' && bytes[i + 1] == b'n' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j > i + 2 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return false;
                }
            }
        }
    }
    true
}

fn validar_e_codificar_simbolo(s: &CorpoSimboloEmpresa) -> Result<String, ErroApi> {
    let tipo = s.tipo.trim().to_ascii_lowercase();
    if tipo != "png" && tipo != "svg" {
        return Err(campo_invalido("Tipo de símbolo deve ser png ou svg."));
    }
    let decoded = STANDARD
        .decode(s.conteudo_b64.trim().as_bytes())
        .map_err(|_| campo_invalido("Símbolo em base64 inválido."))?;
    if decoded.is_empty() || decoded.len() > TETO_SIMBOLO_BYTES {
        return Err(campo_invalido("Símbolo deve ter entre 1 B e 64 KiB."));
    }
    if tipo == "png" {
        const MAGIC_PNG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        if !decoded.starts_with(&MAGIC_PNG) {
            return Err(campo_invalido("Arquivo PNG inválido."));
        }
        Ok(format!(
            "data:image/png;base64,{}",
            STANDARD.encode(&decoded)
        ))
    } else {
        let svg_txt =
            std::str::from_utf8(&decoded).map_err(|_| campo_invalido("SVG não é UTF-8 válido."))?;
        if !svg_seguro(svg_txt) {
            return Err(campo_invalido(
                "SVG rejeitado na sanitização (conteúdo ativo ou estrutura inválida).",
            ));
        }
        Ok(format!(
            "data:image/svg+xml;base64,{}",
            STANDARD.encode(&decoded)
        ))
    }
}

fn nome_empresa_padrao(nome_publico: &str) -> String {
    let t = nome_publico.trim();
    let low = t.to_ascii_lowercase();
    if t.is_empty()
        || low == "localhost"
        || low.ends_with(".localhost")
        || low == "127.0.0.1"
        || low == "::1"
        || low == "0.0.0.0"
    {
        "CorpPane".to_owned()
    } else {
        t.to_owned()
    }
}

async fn carregar_empresa_estado(srv: &Srv) -> Result<(EmpresaEstado, bool), ErroApi> {
    let bruto = ler_empresa_config(srv, CHAVE_EMPRESA).await?;
    let mut est = match &bruto {
        Some(raw) => serde_json::from_str::<EmpresaEstado>(raw).unwrap_or_default(),
        None => EmpresaEstado::default(),
    };
    if est.versao == 0 {
        est.versao = 1;
    }
    if est.nome.trim().is_empty() {
        est.nome = nome_empresa_padrao(&srv.cfg.nome_publico);
    }
    if est.fuso.trim().is_empty() {
        est.fuso = fuso_padrao();
    }
    if bruto.is_none()
        && let Ok(Some(f)) = sqlx::query_scalar::<_, String>(
            "SELECT valor FROM empresa_config WHERE chave IN ('fuso', 'fuso_horario') LIMIT 1",
        )
        .fetch_optional(srv.banco.pool_nucleo())
        .await
    {
        let f_trim = f.trim();
        if !f_trim.is_empty() {
            est.fuso = f_trim.to_owned();
        }
    }
    Ok((est, bruto.is_some()))
}

async fn carregar_empresa_estado_tx(
    conn: &mut SqliteConnection,
    nome_publico: &str,
) -> Result<(EmpresaEstado, bool), ErroApi> {
    let bruto = ler_empresa_config_tx(conn, CHAVE_EMPRESA).await?;
    let mut est = match &bruto {
        Some(raw) => serde_json::from_str::<EmpresaEstado>(raw).unwrap_or_default(),
        None => EmpresaEstado::default(),
    };
    if est.versao == 0 {
        est.versao = 1;
    }
    if est.nome.trim().is_empty() {
        est.nome = nome_empresa_padrao(nome_publico);
    }
    if est.fuso.trim().is_empty() {
        est.fuso = fuso_padrao();
    }
    if bruto.is_none()
        && let Ok(Some(f)) = sqlx::query_scalar::<_, String>(
            "SELECT valor FROM empresa_config WHERE chave IN ('fuso', 'fuso_horario') LIMIT 1",
        )
        .fetch_optional(conn)
        .await
    {
        let f_trim = f.trim();
        if !f_trim.is_empty() {
            est.fuso = f_trim.to_owned();
        }
    }
    Ok((est, bruto.is_some()))
}

async fn montar_empresa_json(
    srv: &Srv,
    est: &EmpresaEstado,
    salvo: bool,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();

    let mut contagens: HashMap<String, i64> = HashMap::new();
    if let Ok(linhas) =
        sqlx::query("SELECT area_id, COUNT(*) AS total FROM areas_membros GROUP BY area_id")
            .fetch_all(pool)
            .await
    {
        for r in linhas {
            if let (Ok(area_id), Ok(total)) = (
                r.try_get::<String, _>("area_id"),
                r.try_get::<i64, _>("total"),
            ) {
                contagens.insert(area_id, total);
            }
        }
    }

    let mut projetos = Vec::new();
    if let Ok(areas) =
        sqlx::query("SELECT id, nome, raiz_rel FROM areas WHERE arquivada = 0 ORDER BY nome ASC")
            .fetch_all(pool)
            .await
    {
        for r in areas {
            let id = r.try_get::<String, _>("id").unwrap_or_default();
            let nome = r.try_get::<String, _>("nome").unwrap_or_default();
            let pasta = r.try_get::<String, _>("raiz_rel").unwrap_or_default();
            let integrantes = contagens.get(&id).copied().unwrap_or(0);
            projetos.push(json!({
                "id": id,
                "nome": nome,
                "integrantes": integrantes,
                "pasta": pasta,
            }));
        }
    }

    let mut feitos = Vec::new();
    if salvo {
        feitos.push("empresa");
    }
    if sqlx::query_scalar::<_, i64>("SELECT 1 FROM agentes_contas LIMIT 1")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        feitos.push("agentes");
    }
    if sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM auth_contas")
        .fetch_one(pool)
        .await
        .unwrap_or(0)
        > 1
    {
        feitos.push("pessoas");
    }
    if !projetos.is_empty() {
        feitos.push("areas");
    }
    if carregar_config_do_projeto_ativo(srv).await {
        feitos.push("config_projeto");
    }
    if !srv.banco.listar::<No>(NOS).unwrap_or_default().is_empty() {
        feitos.push("maquinas");
    }
    let tem_aviso_pareado = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM push_inscricoes LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
        || sqlx::query_scalar::<_, i64>("SELECT 1 FROM aparelhos_tokens_avisos LIMIT 1")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .is_some();
    if tem_aviso_pareado {
        feitos.push("avisos");
    }
    let c8 = &srv.cfg.cadernos.c8_instalacao;
    let tem_instalacao_ok = !c8.repo_dir.trim().is_empty()
        || !c8.feed_url.trim().is_empty()
        || sqlx::query_scalar::<_, i64>("SELECT 1 FROM backup_config LIMIT 1")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .is_some()
        || sqlx::query_scalar::<_, i64>("SELECT 1 FROM backup_execucoes LIMIT 1")
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .is_some();
    if tem_instalacao_ok {
        feitos.push("instalacao");
    }

    Ok(json!({
        "ok": true,
        "nome": est.nome,
        "fuso": est.fuso,
        "idioma": est.idioma,
        "primeiro_dia": est.primeiro_dia,
        "simbolo_url": est.simbolo_url,
        "projetos": projetos,
        "primeiros_passos": { "feitos": feitos },
        "etag": format!("em{}", est.versao),
    }))
}

async fn ler_empresa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_empresa_interno(&srv, &ident).await)
}

async fn ler_empresa_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    let (est, salvo) = carregar_empresa_estado(srv).await?;
    Ok(privada(
        StatusCode::OK,
        montar_empresa_json(srv, &est, salvo).await?,
    ))
}

async fn gravar_empresa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(gravar_empresa_interno(&srv, &ident, &cab, &corpo).await)
}

async fn gravar_empresa_interno(
    srv: &Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> R {
    let _ = exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_EMPRESA)?;
    let req: CorpoPutEmpresa = json_corpo(corpo)?;

    let nome = req.nome.trim().to_owned();
    if nome.is_empty() || nome.chars().count() > 80 || nome.chars().any(char::is_control) {
        return Err(campo_invalido(
            "Nome da empresa deve ter entre 1 e 80 caracteres.",
        ));
    }
    let fuso = req.fuso.trim().to_owned();
    if fuso.is_empty() || fuso.chars().count() > 64 || fuso.chars().any(char::is_control) {
        return Err(campo_invalido("Fuso horário inválido."));
    }
    if !IDIOMAS_VALIDOS.contains(&req.idioma.as_str()) {
        return Err(campo_invalido("Idioma inválido."));
    }
    if !PRIMEIROS_DIAS_VALIDOS.contains(&req.primeiro_dia.as_str()) {
        return Err(campo_invalido("Primeiro dia deve ser domingo ou segunda."));
    }

    let simbolo_novo = match req.simbolo {
        Some(ref s) => Some(validar_e_codificar_simbolo(s)?),
        None => None,
    };

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx empresa: {e}")))?;

    let (atual, _) = carregar_empresa_estado_tx(&mut tx, &srv.cfg.nome_publico).await?;
    let etag_atual = format!("em{}", atual.versao);
    if let Some(ref base) = req.etag_base
        && base.trim() != etag_atual
    {
        return Err(ErroApi::novo(
            409,
            "conflito.versao",
            "Configuração da empresa foi alterada antes desta gravação.",
            false,
        ));
    }

    let simbolo_url = match simbolo_novo {
        Some(s) => Some(s),
        None => atual.simbolo_url,
    };

    let novo = EmpresaEstado {
        nome,
        fuso: fuso.clone(),
        idioma: req.idioma,
        primeiro_dia: req.primeiro_dia,
        simbolo_url,
        versao: atual.versao.saturating_add(1),
    };
    let json_txt = serde_json::to_string(&novo)
        .map_err(|e| ErroApi::interno(&format!("serializar empresa: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_EMPRESA, &json_txt).await?;
    gravar_empresa_config_tx(&mut tx, "fuso", &fuso).await?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("confirmar tx empresa: {e}")))?;

    Ok(privada(
        StatusCode::OK,
        montar_empresa_json(srv, &novo, true).await?,
    ))
}

// ---------------------------------------------------------------------------
// 3. Ajuda (/api/v1/ajuda/sugestoes, /api/v1/ajuda/relatos)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ListaSugestoes {
    #[serde(default)]
    proximo_seq: u64,
    #[serde(default)]
    itens: Vec<SugestaoArmazenada>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SugestaoArmazenada {
    id: String,
    texto: String,
    autor: String,
    criado_em: i64,
    #[serde(default)]
    votos_pessoas: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ListaRelatos {
    #[serde(default)]
    proximo_seq: u64,
    #[serde(default)]
    itens: Vec<RelatoArmazenado>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelatoArmazenado {
    id: String,
    autor: String,
    texto_revisado: String,
    anexar_captura: bool,
    anexar_logs: bool,
    criado_em: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPostSugestao {
    #[serde(default)]
    texto: Option<String>,
    #[serde(default)]
    voto: Option<String>,
    #[serde(default)]
    votar: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPostRelato {
    texto_revisado: String,
    #[serde(default)]
    anexar_captura: bool,
    #[serde(default)]
    anexar_logs: bool,
}

async fn carregar_sugestoes_tx(conn: &mut SqliteConnection) -> Result<ListaSugestoes, ErroApi> {
    let Some(raw) = ler_empresa_config_tx(conn, CHAVE_SUGESTOES).await? else {
        return Ok(ListaSugestoes::default());
    };
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

async fn carregar_sugestoes(srv: &Srv) -> Result<ListaSugestoes, ErroApi> {
    let Some(raw) = ler_empresa_config(srv, CHAVE_SUGESTOES).await? else {
        return Ok(ListaSugestoes::default());
    };
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn sugestao_json(s: &SugestaoArmazenada, pessoa: &str) -> Value {
    json!({
        "id": s.id,
        "texto": s.texto,
        "votos": s.votos_pessoas.len(),
        "votei": s.votos_pessoas.iter().any(|p| p == pessoa),
    })
}

async fn listar_sugestoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(listar_sugestoes_interno(&srv, &ident).await)
}

async fn listar_sugestoes_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    let lista = carregar_sugestoes(srv).await?;
    let sugestoes: Vec<Value> = lista
        .itens
        .iter()
        .map(|s| sugestao_json(s, &ator.pessoa))
        .collect();
    Ok(privada(
        StatusCode::OK,
        json!({ "ok": true, "sugestoes": sugestoes }),
    ))
}

async fn postar_sugestao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(postar_sugestao_interno(&srv, &ident, &cab, &corpo).await)
}

async fn postar_sugestao_interno(
    srv: &Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_SUGESTOES)?;
    let req: CorpoPostSugestao = json_corpo(corpo)?;

    if let Some(texto_bruto) = req.texto {
        let texto = texto_bruto.trim().to_owned();
        if texto.is_empty()
            || texto.chars().count() > 500
            || texto.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(campo_invalido(
                "A sugestão deve ter entre 1 e 500 caracteres.",
            ));
        }
        let mut tx = srv
            .banco
            .pool_nucleo()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| ErroApi::interno(&format!("iniciar tx sugestao: {e}")))?;
        let mut lista = carregar_sugestoes_tx(&mut tx).await?;
        lista.proximo_seq = lista.proximo_seq.saturating_add(1);
        let item = SugestaoArmazenada {
            id: format!("sg{}", lista.proximo_seq),
            texto,
            autor: ator.pessoa.clone(),
            criado_em: util::agora_unix(),
            votos_pessoas: vec![ator.pessoa.clone()],
        };
        let resp_item = sugestao_json(&item, &ator.pessoa);
        lista.itens.insert(0, item);
        if lista.itens.len() > TETO_ITENS_AJUDA {
            lista.itens.truncate(TETO_ITENS_AJUDA);
        }
        let raw = serde_json::to_string(&lista)
            .map_err(|e| ErroApi::interno(&format!("serializar sugestões: {e}")))?;
        gravar_empresa_config_tx(&mut tx, CHAVE_SUGESTOES, &raw).await?;
        tx.commit()
            .await
            .map_err(|e| ErroApi::interno(&format!("confirmar tx sugestao: {e}")))?;
        return Ok(privada(
            StatusCode::CREATED,
            json!({ "ok": true, "sugestao": resp_item }),
        ));
    }

    if let Some(alvo_id) = req.voto {
        let id = alvo_id.trim();
        let votar = req.votar.unwrap_or(true);
        let mut tx = srv
            .banco
            .pool_nucleo()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| ErroApi::interno(&format!("iniciar tx voto: {e}")))?;
        let mut lista = carregar_sugestoes_tx(&mut tx).await?;
        let Some(pos) = lista.itens.iter().position(|s| s.id == id) else {
            return Err(ErroApi::novo(
                404,
                "recurso.nao_encontrado",
                "Sugestão não encontrada.",
                false,
            ));
        };
        let item = &mut lista.itens[pos];
        if votar {
            if !item.votos_pessoas.iter().any(|p| p == &ator.pessoa) {
                item.votos_pessoas.push(ator.pessoa.clone());
            }
        } else {
            item.votos_pessoas.retain(|p| p != &ator.pessoa);
        }
        let resp_item = sugestao_json(item, &ator.pessoa);
        let raw = serde_json::to_string(&lista)
            .map_err(|e| ErroApi::interno(&format!("serializar sugestões: {e}")))?;
        gravar_empresa_config_tx(&mut tx, CHAVE_SUGESTOES, &raw).await?;
        tx.commit()
            .await
            .map_err(|e| ErroApi::interno(&format!("confirmar tx voto: {e}")))?;
        return Ok(privada(
            StatusCode::OK,
            json!({ "ok": true, "sugestao": resp_item }),
        ));
    }

    Err(campo_invalido("Informe `texto` ou `voto`."))
}

async fn postar_relato(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(postar_relato_interno(&srv, &ident, &cab, &corpo).await)
}

async fn postar_relato_interno(srv: &Srv, ident: &Identidade, cab: &HeaderMap, corpo: &Bytes) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_RELATOS)?;
    let req: CorpoPostRelato = json_corpo(corpo)?;

    let texto = req.texto_revisado.trim().to_owned();
    if texto.is_empty() || texto.chars().count() > 8000 {
        return Err(campo_invalido(
            "texto_revisado deve ter entre 1 e 8000 caracteres.",
        ));
    }

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx relato: {e}")))?;

    let mut lista = match ler_empresa_config_tx(&mut tx, CHAVE_RELATOS).await? {
        Some(raw) => serde_json::from_str::<ListaRelatos>(&raw).unwrap_or_default(),
        None => ListaRelatos::default(),
    };
    lista.proximo_seq = lista.proximo_seq.saturating_add(1);
    let id = format!("rl{}", lista.proximo_seq);
    lista.itens.insert(
        0,
        RelatoArmazenado {
            id: id.clone(),
            autor: ator.pessoa,
            texto_revisado: texto,
            anexar_captura: req.anexar_captura,
            anexar_logs: req.anexar_logs,
            criado_em: util::agora_unix(),
        },
    );
    if lista.itens.len() > TETO_ITENS_AJUDA {
        lista.itens.truncate(TETO_ITENS_AJUDA);
    }
    let raw = serde_json::to_string(&lista)
        .map_err(|e| ErroApi::interno(&format!("serializar relatos: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_RELATOS, &raw).await?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("confirmar tx relato: {e}")))?;

    Ok(privada(
        StatusCode::CREATED,
        json!({ "ok": true, "id": id }),
    ))
}
