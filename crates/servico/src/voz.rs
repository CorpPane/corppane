//! Voz do CorpPane (STT + TTS):
//! - Renomeia e unifica Ditado -> Voz (modelo local, AssemblyAI, ElevenLabs, OpenAI, Groq, Deepgram, Gemini)
//! - Leitura em voz alta (navegador ou APIs ElevenLabs / OpenAI / Gemini)
//! - Chaves de API cifradas em repouso via `srv.agentes.cofre` (`config_voz_json` em `empresa_config`)
//! - Transporte externo com guarda SSRF R12 (`nucleo_fundacao::ssrf`) e gancho de teste injetável.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use motor_contrato::contrato as ct;
use nucleo_arquivos_eventos::c5::{DecisaoTaxaLru, LimitadorTaxaLru};
use nucleo_fundacao::EscopoCofre;
use nucleo_fundacao::ssrf::{OpcoesPostHttp, ResolvedorSistema, requisitar_http_seguro_com};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::api::{ErroApi, pode_usar_no};
use crate::autenticacao::Ator;
use crate::banco::{CONTAS, NOS};
use crate::c5_ditado::{
    AudioRecebido, SEGUNDOS_VAGA_OCUPADA, com_retry_after, conferir_taxa, hash_pedido,
    ler_pedido_audio, vaga_de_leitura, validar_audio,
};
use crate::canal::No;
use crate::comandos::{self, Resultado};
use crate::config_sistema::{gravar_empresa_config_tx, ler_empresa_config, ler_empresa_config_tx};
use crate::i2_comum::{
    agora_ms, exigir_acao, exigir_admin_pessoa, exigir_ator, exigir_humano, json_corpo,
};
use crate::nucleo::estado::ConectorTlsPinado;
use crate::seguranca::Identidade;
use crate::{Srv, travar, util};

const CHAVE_VOZ: &str = "config_voz_json";

fn escopo_stt() -> EscopoCofre {
    EscopoCofre::Time("voz.stt.chave".to_owned())
}
fn escopo_tts() -> EscopoCofre {
    EscopoCofre::Time("voz.tts.chave".to_owned())
}

const TETO_CORPO_CONFIG: usize = 128 * 1024;
const MAX_METODOS_VOZ: usize = 12;
const TETO_CORPO_FALAR: usize = 32 * 1024;
const TETO_TEXTO_FALAR: usize = 4000;
const TETO_RESPOSTA_API_BYTES: usize = 16 * 1024 * 1024;
const MAX_AUDIO_NO_BYTES: usize = 10 * 1024 * 1024;
const TIMEOUT_REDE_MS: u64 = 45_000;
const PRAZO_VOZ_NO: Duration = Duration::from_secs(45);

const CABECALHO_VOZ_PROVEDOR: HeaderName = HeaderName::from_static("x-voz-provedor");
const CABECALHO_VOZ_FALLBACK: HeaderName = HeaderName::from_static("x-voz-fallback");

const STT_MODOS: [&str; 3] = ["local", "api", "auto"];
const STT_PROVEDORES: [&str; 8] = [
    "local",
    "no_corppane",
    "assemblyai",
    "elevenlabs",
    "openai",
    "groq",
    "deepgram",
    "gemini",
];
const TTS_MODOS: [&str; 3] = ["navegador", "api", "desligado"];
const TTS_PROVEDORES: [&str; 5] = ["navegador", "no_corppane", "elevenlabs", "openai", "gemini"];

const HOSTS_VOZ_PERMITIDOS: [&str; 6] = [
    "api.assemblyai.com",
    "api.elevenlabs.io",
    "api.openai.com",
    "api.groq.com",
    "api.deepgram.com",
    "generativelanguage.googleapis.com",
];

/// Rotas `/api/v1` deste módulo (mesma lista de `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/voz"),
    ("PUT", "/api/v1/config/voz"),
    ("POST", "/api/v1/voz/transcrever"),
    ("POST", "/api/v1/voz/falar"),
];

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/config/voz", get(ler_config).put(gravar_config))
        .route("/api/v1/voz/transcrever", post(transcrever))
        .route("/api/v1/voz/falar", post(falar))
}

#[derive(Debug, Clone)]
pub struct RespostaVozHttp {
    pub status: u16,
    pub content_type: String,
    pub corpo: Vec<u8>,
}

pub trait TransporteVoz: Send + Sync {
    fn enviar<'a>(
        &'a self,
        metodo: &'a str,
        url: &'a str,
        content_type: &'a str,
        cabecalhos: Vec<(String, String)>,
        corpo: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<RespostaVozHttp, ErroApi>> + Send + 'a>>;
}

struct TransporteVozSsrf;

impl TransporteVoz for TransporteVozSsrf {
    fn enviar<'a>(
        &'a self,
        metodo: &'a str,
        url: &'a str,
        content_type: &'a str,
        cabecalhos: Vec<(String, String)>,
        corpo: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<RespostaVozHttp, ErroApi>> + Send + 'a>> {
        let metodo = metodo.to_owned();
        let url = url.to_owned();
        let content_type = content_type.to_owned();
        Box::pin(async move {
            validar_url_voz(&url)?;
            let opc = OpcoesPostHttp {
                max_bytes_resposta: TETO_RESPOSTA_API_BYTES,
                timeout_ms: TIMEOUT_REDE_MS,
                content_type,
                user_agent: "CorpPane-Voz/1.0".to_owned(),
                cabecalhos_extras: cabecalhos,
                exigir_porta_padrao: true,
            };
            let conector = ConectorTlsPinado::sistema();
            let resp = requisitar_http_seguro_com(
                &metodo,
                &url,
                &corpo,
                &opc,
                &ResolvedorSistema,
                &conector,
            )
            .await
            .map_err(|e| {
                ErroApi::novo(
                    if e.status >= 400 { e.status } else { 502 },
                    "voz.provedor_falhou",
                    &e.mensagem,
                    true,
                )
            })?;
            Ok(RespostaVozHttp {
                status: resp.status,
                content_type: resp.content_type,
                corpo: resp.corpo,
            })
        })
    }
}

static TRANSPORTE_TESTE: OnceLock<Arc<dyn TransporteVoz>> = OnceLock::new();

/// Injeta transporte de teste para chamadas externas de voz (nunca usar em produção).
pub fn injetar_transporte_teste(t: Arc<dyn TransporteVoz>) -> bool {
    TRANSPORTE_TESTE.set(t).is_ok()
}

fn obter_transporte() -> Arc<dyn TransporteVoz> {
    if let Some(t) = TRANSPORTE_TESTE.get() {
        return Arc::clone(t);
    }
    Arc::new(TransporteVozSsrf)
}

fn validar_url_voz(url: &str) -> Result<(), ErroApi> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        ErroApi::novo(
            400,
            "voz.url_invalida",
            "URL externa de voz precisa de HTTPS.",
            false,
        )
    })?;
    let host_port = rest.split('/').next().unwrap_or_default();
    let host = host_port
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !HOSTS_VOZ_PERMITIDOS.contains(&host.as_str()) {
        return Err(ErroApi::novo(
            403,
            "voz.host_proibido",
            "Host externo fora da lista permitida de voz.",
            false,
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetodoSttEstado {
    id: String,
    #[serde(default)]
    rotulo: String,
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    no_id: String,
    #[serde(default = "padrao_true")]
    ativo: bool,
    #[serde(default)]
    chave_enc: String,
    #[serde(default)]
    chave_sufixo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetodoTtsEstado {
    id: String,
    #[serde(default)]
    rotulo: String,
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    voz: String,
    #[serde(default)]
    no_id: String,
    #[serde(default = "vel_padrao")]
    velocidade: f64,
    #[serde(default = "padrao_true")]
    ativo: bool,
    #[serde(default)]
    chave_enc: String,
    #[serde(default)]
    chave_sufixo: String,
    #[serde(default)]
    ignorar_chave_stt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VozEstado {
    #[serde(default = "stt_modo_padrao")]
    stt_modo: String,
    #[serde(default = "stt_provedor_padrao")]
    stt_provedor: String,
    #[serde(default)]
    stt_modelo: String,
    #[serde(default)]
    stt_no_id: String,
    #[serde(default)]
    stt_chave_enc: String,
    #[serde(default)]
    stt_chave_sufixo: String,
    #[serde(default)]
    stt_metodos: Vec<MetodoSttEstado>,
    #[serde(default = "tts_modo_padrao")]
    tts_modo: String,
    #[serde(default = "tts_provedor_padrao")]
    tts_provedor: String,
    #[serde(default)]
    tts_modelo: String,
    #[serde(default)]
    tts_voz: String,
    #[serde(default)]
    tts_no_id: String,
    #[serde(default = "vel_padrao")]
    tts_velocidade: f64,
    #[serde(default)]
    tts_chave_enc: String,
    #[serde(default)]
    tts_chave_sufixo: String,
    #[serde(default)]
    tts_ignorar_chave_stt: bool,
    #[serde(default)]
    tts_metodos: Vec<MetodoTtsEstado>,
    #[serde(default = "idioma_padrao")]
    idioma: String,
    #[serde(default = "padrao_true")]
    pontuacao: bool,
    #[serde(default = "padrao_true")]
    vocabulario: bool,
    #[serde(default = "atalho_padrao")]
    atalho: String,
    #[serde(default)]
    auto_ler_respostas: bool,
    #[serde(default = "versao_inicial")]
    versao: u64,
}

impl Default for VozEstado {
    fn default() -> Self {
        Self {
            stt_modo: stt_modo_padrao(),
            stt_provedor: stt_provedor_padrao(),
            stt_modelo: String::new(),
            stt_no_id: String::new(),
            stt_chave_enc: String::new(),
            stt_chave_sufixo: String::new(),
            stt_metodos: Vec::new(),
            tts_modo: tts_modo_padrao(),
            tts_provedor: tts_provedor_padrao(),
            tts_modelo: String::new(),
            tts_voz: String::new(),
            tts_no_id: String::new(),
            tts_velocidade: vel_padrao(),
            tts_chave_enc: String::new(),
            tts_chave_sufixo: String::new(),
            tts_ignorar_chave_stt: false,
            tts_metodos: Vec::new(),
            idioma: idioma_padrao(),
            pontuacao: true,
            vocabulario: true,
            atalho: atalho_padrao(),
            auto_ler_respostas: false,
            versao: 1,
        }
    }
}

fn stt_modo_padrao() -> String {
    "auto".to_owned()
}
fn stt_provedor_padrao() -> String {
    "local".to_owned()
}
fn tts_modo_padrao() -> String {
    "navegador".to_owned()
}
fn tts_provedor_padrao() -> String {
    "navegador".to_owned()
}
fn vel_padrao() -> f64 {
    1.0
}
fn idioma_padrao() -> String {
    "pt-BR".to_owned()
}
fn padrao_true() -> bool {
    true
}
fn atalho_padrao() -> String {
    "Alt+D".to_owned()
}
fn versao_inicial() -> u64 {
    1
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
            "Contas com escopo somente apps não acessam configurações de voz.",
        ));
    }
    if let Ok(Some(c)) = srv.banco.ler::<Value>(CONTAS, &ator.pessoa)
        && c.get("escopo_acesso").and_then(Value::as_str) == Some("so_apps")
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam configurações de voz.",
        ));
    }
    Ok(())
}

fn sufixo_chave(chave: &str) -> String {
    let chars: Vec<char> = chave.chars().collect();
    if chars.len() >= 8 {
        let cauda: String = chars[chars.len() - 4..].iter().collect();
        format!("…{cauda}")
    } else {
        "••••".to_owned()
    }
}

fn tem_stt_api_configurado(est: &VozEstado) -> bool {
    if !est.stt_metodos.is_empty() {
        est.stt_metodos.iter().any(|m| {
            m.ativo
                && (m.provedor == "no_corppane"
                    || (m.provedor != "local" && !m.chave_enc.is_empty()))
        })
    } else {
        est.stt_provedor == "no_corppane"
            || (!est.stt_chave_enc.is_empty() && est.stt_provedor != "local")
    }
}

fn atualizar_flag_voz_srv(srv: &Srv, est: &VozEstado, existe_config: bool) {
    let tem_stt_api = tem_stt_api_configurado(est);
    let tem_local_metodo = est
        .stt_metodos
        .iter()
        .any(|m| m.ativo && m.provedor == "local");
    let ativo = existe_config
        && (tem_stt_api
            || est.stt_modo == "local"
            || (tem_local_metodo && srv.cfg.cadernos.c5_ditado.ligado)
            || srv.cfg.cadernos.c5_ditado.ligado);
    srv.voz_ativa.store(ativo, Ordering::Relaxed);
}

async fn carregar_voz_estado(srv: &Srv) -> Result<(VozEstado, bool), ErroApi> {
    let bruto = ler_empresa_config(srv, CHAVE_VOZ).await?;
    let existe = bruto.is_some();
    let mut est = match bruto {
        Some(raw) => serde_json::from_str::<VozEstado>(&raw).unwrap_or_default(),
        None => VozEstado::default(),
    };
    if est.versao == 0 {
        est.versao = 1;
    }
    atualizar_flag_voz_srv(srv, &est, existe);
    Ok((est, existe))
}

async fn carregar_voz_estado_tx(conn: &mut SqliteConnection) -> Result<(VozEstado, bool), ErroApi> {
    let bruto = ler_empresa_config_tx(conn, CHAVE_VOZ).await?;
    let existe = bruto.is_some();
    let mut est = match bruto {
        Some(raw) => serde_json::from_str::<VozEstado>(&raw).unwrap_or_default(),
        None => VozEstado::default(),
    };
    if est.versao == 0 {
        est.versao = 1;
    }
    Ok((est, existe))
}

/// True se há configuração de voz em API ativa em `empresa_config` (usado por `c5_ditado::transcrever`).
pub async fn stt_api_ativo(srv: &Srv) -> bool {
    let Ok((est, existe)) = carregar_voz_estado(srv).await else {
        return false;
    };
    existe && tem_stt_api_configurado(&est) && matches!(est.stt_modo.as_str(), "api" | "auto")
}

/// True se o admin escolheu `stt.modo == "api"` explicitamente e há chave configurada.
pub async fn stt_api_preferido(srv: &Srv) -> bool {
    let Ok((est, existe)) = carregar_voz_estado(srv).await else {
        return false;
    };
    existe && est.stt_modo == "api" && tem_stt_api_configurado(&est)
}

fn catalogo_provedores_stt() -> Value {
    json!([
        { "id": "local", "nome": "Modelo local no servidor", "precisa_chave": false, "modelo_padrao": "local" },
        { "id": "no_corppane", "nome": "Nó do CorpPane (máquina / GPU local)", "precisa_chave": false, "usa_no": true, "modelo_padrao": "Systran/faster-whisper-large-v3" },
        { "id": "assemblyai", "nome": "AssemblyAI", "precisa_chave": true, "modelo_padrao": "best", "url_convite": "https://assemblyai.cello.so/b73f5cpgioa" },
        { "id": "elevenlabs", "nome": "ElevenLabs (Scribe)", "precisa_chave": true, "modelo_padrao": "scribe_v1" },
        { "id": "openai", "nome": "OpenAI (Whisper / GPT-4o)", "precisa_chave": true, "modelo_padrao": "whisper-1" },
        { "id": "groq", "nome": "Groq (Whisper Turbo)", "precisa_chave": true, "modelo_padrao": "whisper-large-v3-turbo" },
        { "id": "deepgram", "nome": "Deepgram (Nova)", "precisa_chave": true, "modelo_padrao": "nova-2" },
        { "id": "gemini", "nome": "Google Gemini (Áudio)", "precisa_chave": true, "modelo_padrao": "gemini-2.5-flash" },
    ])
}

fn catalogo_provedores_tts() -> Value {
    json!([
        { "id": "navegador", "nome": "Voz do navegador", "precisa_chave": false, "modelo_padrao": "", "voz_padrao": "" },
        { "id": "no_corppane", "nome": "Nó do CorpPane (máquina / GPU local)", "precisa_chave": false, "usa_no": true, "modelo_padrao": "speaches-ai/Kokoro-82M-v1.0-ONNX", "voz_padrao": "pf_dora" },
        { "id": "elevenlabs", "nome": "ElevenLabs (Flash PT-BR)", "precisa_chave": true, "modelo_padrao": "eleven_flash_v2_5", "voz_padrao": "EXAVITQu4vr4xnSDxMaL" },
        { "id": "openai", "nome": "OpenAI (TTS)", "precisa_chave": true, "modelo_padrao": "gpt-4o-mini-tts", "voz_padrao": "alloy" },
        { "id": "gemini", "nome": "Google Gemini (TTS)", "precisa_chave": true, "modelo_padrao": "gemini-2.5-flash-preview-tts", "voz_padrao": "Kore" },
    ])
}

fn chave_stt_para_provedor<'a>(est: &'a VozEstado, provedor: &str) -> Option<(&'a str, &'a str)> {
    if provedor.is_empty()
        || provedor == "local"
        || provedor == "navegador"
        || provedor == "no_corppane"
    {
        return None;
    }
    if let Some(m) = est
        .stt_metodos
        .iter()
        .find(|m| m.ativo && m.provedor == provedor && !m.chave_enc.is_empty())
    {
        return Some((m.chave_enc.as_str(), m.chave_sufixo.as_str()));
    }
    if !est.stt_chave_enc.is_empty() && est.stt_provedor == provedor {
        return Some((est.stt_chave_enc.as_str(), est.stt_chave_sufixo.as_str()));
    }
    None
}

fn nome_exibicao_no(n: &No) -> String {
    n.nome
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&n.maquina)
        .to_owned()
}

fn bytes_para_gb_arredondado(bytes: u64) -> f64 {
    ((bytes as f64 / 1_073_741_824.0) * 10.0).round() / 10.0
}

fn no_anuncia_voz(st: &Value) -> bool {
    st.get("recursos")
        .and_then(Value::as_array)
        .is_some_and(|r| r.iter().any(|x| x == ct::RECURSO_VOZ_NO))
}

fn nos_disponiveis_para_voz(srv: &Srv, ator: &Ator) -> Vec<Value> {
    let Ok(nos) = srv.banco.listar::<No>(NOS) else {
        return Vec::new();
    };
    let mut itens: Vec<(u8, String, Value)> = Vec::new();
    for (_, n) in nos {
        if n.estado != "ativo" {
            continue;
        }
        if !pode_usar_no(ator, &n) && !ator.admin() {
            continue;
        }
        let conectado = srv
            .conexao(&n.no)
            .is_some_and(|c| c.compativel && !*c.fechada.borrow());
        let st = n.ultimo_no_estado.as_ref().unwrap_or(&Value::Null);
        let sistema = st
            .pointer("/sistema/nome")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let cpus = st.pointer("/carga/cpus").and_then(Value::as_u64);
        let ram_total_gb = st
            .pointer("/carga/mem_total_bytes")
            .and_then(Value::as_u64)
            .map(bytes_para_gb_arredondado);
        let ram_livre_gb = st
            .pointer("/carga/mem_disponivel_bytes")
            .and_then(Value::as_u64)
            .map(bytes_para_gb_arredondado);
        let gpu = st
            .pointer("/voz/gpu")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let suporta_voz = no_anuncia_voz(st);
        let voz_stt_pronto = st
            .pointer("/voz/stt_pronto")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let voz_tts_pronto = st
            .pointer("/voz/tts_pronto")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let motor_stt = st
            .pointer("/voz/motor_stt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let motor_tts = st
            .pointer("/voz/motor_tts")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let nome = nome_exibicao_no(&n);
        let peso: u8 = if conectado && (voz_stt_pronto || voz_tts_pronto) {
            0
        } else if conectado && gpu.is_some() {
            1
        } else if conectado {
            2
        } else {
            3
        };
        itens.push((
            peso,
            nome.to_ascii_lowercase(),
            json!({
                "no_id": n.no,
                "nome": nome,
                "maquina": n.maquina,
                "conectado": conectado,
                "sistema": sistema,
                "cpus": cpus,
                "ram_total_gb": ram_total_gb,
                "ram_livre_gb": ram_livre_gb,
                "gpu": gpu,
                "suporta_voz": suporta_voz,
                "voz_stt_pronto": voz_stt_pronto,
                "voz_tts_pronto": voz_tts_pronto,
                "motor_stt": motor_stt,
                "motor_tts": motor_tts,
            }),
        ));
    }
    itens.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    itens.into_iter().map(|(_, _, v)| v).collect()
}

fn config_voz_json(srv: &Srv, ator: &Ator, est: &VozEstado) -> Value {
    let stt_herdado = if est.tts_chave_enc.is_empty() && !est.tts_ignorar_chave_stt {
        chave_stt_para_provedor(est, &est.tts_provedor)
    } else {
        None
    };
    let herda_stt = stt_herdado.is_some();
    let tts_chave_propria = !est.tts_chave_enc.is_empty();
    let tts_sufixo = if !est.tts_chave_sufixo.is_empty() {
        est.tts_chave_sufixo.clone()
    } else if let Some((_, suf)) = stt_herdado {
        suf.to_owned()
    } else {
        String::new()
    };

    let stt_metodos_json: Vec<Value> = est
        .stt_metodos
        .iter()
        .map(|m| {
            json!({
                "id": m.id,
                "rotulo": m.rotulo,
                "provedor": m.provedor,
                "modelo": m.modelo,
                "no_id": m.no_id,
                "ativo": m.ativo,
                "chave_configurada": !m.chave_enc.is_empty(),
                "chave_sufixo": m.chave_sufixo,
            })
        })
        .collect();

    let tts_metodos_json: Vec<Value> = est
        .tts_metodos
        .iter()
        .map(|m| {
            let herdada = if m.chave_enc.is_empty() && !m.ignorar_chave_stt {
                chave_stt_para_provedor(est, &m.provedor)
            } else {
                None
            };
            let chave_propria = !m.chave_enc.is_empty();
            let chave_herdada_stt = !chave_propria && herdada.is_some();
            let chave_configurada = chave_propria || chave_herdada_stt;
            let chave_sufixo = if !m.chave_sufixo.is_empty() {
                m.chave_sufixo.clone()
            } else if let Some((_, suf)) = herdada {
                suf.to_owned()
            } else {
                String::new()
            };
            json!({
                "id": m.id,
                "rotulo": m.rotulo,
                "provedor": m.provedor,
                "modelo": m.modelo,
                "voz": m.voz,
                "no_id": m.no_id,
                "velocidade": m.velocidade,
                "ativo": m.ativo,
                "chave_configurada": chave_configurada,
                "chave_propria_configurada": chave_propria,
                "chave_herdada_stt": chave_herdada_stt,
                "chave_sufixo": chave_sufixo,
            })
        })
        .collect();

    json!({
        "ok": true,
        "stt": {
            "modo": est.stt_modo,
            "provedor": est.stt_provedor,
            "modelo": est.stt_modelo,
            "no_id": est.stt_no_id,
            "chave_configurada": !est.stt_chave_enc.is_empty(),
            "chave_sufixo": est.stt_chave_sufixo,
            "modelo_local_disponivel": srv.cfg.cadernos.c5_ditado.ligado,
            "metodos": stt_metodos_json,
        },
        "tts": {
            "modo": est.tts_modo,
            "provedor": est.tts_provedor,
            "modelo": est.tts_modelo,
            "voz": est.tts_voz,
            "no_id": est.tts_no_id,
            "velocidade": est.tts_velocidade,
            "chave_configurada": tts_chave_propria || herda_stt,
            "chave_propria_configurada": tts_chave_propria,
            "chave_herdada_stt": herda_stt,
            "chave_sufixo": tts_sufixo,
            "metodos": tts_metodos_json,
        },
        "idioma": est.idioma,
        "pontuacao": est.pontuacao,
        "vocabulario": est.vocabulario,
        "atalho": est.atalho,
        "auto_ler_respostas": est.auto_ler_respostas,
        "provedores_stt": catalogo_provedores_stt(),
        "provedores_tts": catalogo_provedores_tts(),
        "nos_disponiveis": nos_disponiveis_para_voz(srv, ator),
        "etag": format!("vz{}", est.versao),
    })
}

#[derive(Debug, Default, Deserialize)]
struct QueryLerVoz {
    #[serde(default)]
    conferir_no: Option<String>,
}

async fn ler_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<QueryLerVoz>,
) -> Response {
    responder(ler_config_interno(&srv, &ident, q.conferir_no.as_deref()).await)
}

async fn ler_config_interno(srv: &Arc<Srv>, ident: &Identidade, conferir_no: Option<&str>) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    if let Some(no_id) = conferir_no.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(Some(mut no)) = srv.banco.ler::<No>(NOS, no_id)
        && no.estado == "ativo"
        && (pode_usar_no(&ator, &no) || ator.admin())
        && let Ok(Resultado::Resposta(v)) =
            comandos::encaminhar(srv, no_id, "voz.conferir", json!({}), None, PRAZO_VOZ_NO).await
        && v["ok"] == true
    {
        let mut st = no.ultimo_no_estado.clone().unwrap_or_else(|| json!({}));
        if let Some(obj) = st.as_object_mut() {
            obj.insert("voz".to_owned(), v["resultado"].clone());
            no.ultimo_no_estado = Some(st);
            let _ = srv.banco.gravar(NOS, no_id, &no);
        }
    }
    let (est, _) = carregar_voz_estado(srv).await?;
    Ok(privada(StatusCode::OK, config_voz_json(srv, &ator, &est)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutMetodoStt {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    rotulo: String,
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    no_id: String,
    #[serde(default = "padrao_true")]
    ativo: bool,
    // Aceito sob deny_unknown_fields para compatibilidade com n4t-config-voz.js.
    #[allow(dead_code)]
    #[serde(default)]
    pub prioridade: Option<u32>,
    #[serde(default)]
    nova_chave: Option<String>,
    #[serde(default)]
    remover_chave: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutMetodoTts {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    rotulo: String,
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    voz: String,
    #[serde(default)]
    no_id: String,
    #[serde(default = "vel_padrao")]
    velocidade: f64,
    #[serde(default = "padrao_true")]
    ativo: bool,
    // Aceito sob deny_unknown_fields para compatibilidade com n4t-config-voz.js.
    #[allow(dead_code)]
    #[serde(default)]
    pub prioridade: Option<u32>,
    #[serde(default)]
    nova_chave: Option<String>,
    #[serde(default)]
    remover_chave: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutStt {
    modo: String,
    #[serde(default)]
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    no_id: String,
    #[serde(default)]
    nova_chave: Option<String>,
    #[serde(default)]
    remover_chave: bool,
    #[serde(default)]
    metodos: Option<Vec<CorpoPutMetodoStt>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutTts {
    modo: String,
    #[serde(default)]
    provedor: String,
    #[serde(default)]
    modelo: String,
    #[serde(default)]
    voz: String,
    #[serde(default)]
    no_id: String,
    #[serde(default = "vel_padrao")]
    velocidade: f64,
    #[serde(default)]
    nova_chave: Option<String>,
    #[serde(default)]
    remover_chave: bool,
    #[serde(default)]
    metodos: Option<Vec<CorpoPutMetodoTts>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutVoz {
    stt: CorpoPutStt,
    tts: CorpoPutTts,
    idioma: String,
    #[serde(default = "padrao_true")]
    pontuacao: bool,
    #[serde(default = "padrao_true")]
    vocabulario: bool,
    #[serde(default = "atalho_padrao")]
    atalho: String,
    #[serde(default)]
    auto_ler_respostas: bool,
    #[serde(default)]
    etag_base: Option<String>,
}

fn validar_texto_curto(v: &str, max_chars: usize, campo: &str) -> Result<String, ErroApi> {
    let s = v.trim();
    if s.chars().count() > max_chars || s.chars().any(char::is_control) {
        return Err(campo_invalido(&format!("{campo} inválido.")));
    }
    Ok(s.to_owned())
}

fn resolver_chave_put(
    srv: &Srv,
    escopo: &EscopoCofre,
    remover: bool,
    nova_chave: Option<&str>,
    existente: Option<(&str, &str)>,
    campo_erro: &str,
) -> Result<(String, String), ErroApi> {
    if remover {
        return Ok((String::new(), String::new()));
    }
    if let Some(k_raw) = nova_chave {
        let k = k_raw.trim();
        if k.is_empty() || k.len() > 512 || k.chars().any(char::is_control) {
            return Err(campo_invalido(&format!("{campo_erro} inválida.")));
        }
        let enc = srv
            .agentes
            .cofre
            .cifrar_no_escopo(escopo, k)
            .map_err(|e| ErroApi::interno(&format!("cifrar chave voz: {}", e.mensagem)))?;
        return Ok((enc, sufixo_chave(k)));
    }
    if let Some((enc, suf)) = existente {
        Ok((enc.to_owned(), suf.to_owned()))
    } else {
        Ok((String::new(), String::new()))
    }
}

async fn gravar_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(gravar_config_interno(&srv, &ident, &cab, &corpo).await)
}

async fn gravar_config_interno(srv: &Srv, ident: &Identidade, cab: &HeaderMap, corpo: &Bytes) -> R {
    let (ator, _) = exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_CONFIG)?;
    let req: CorpoPutVoz = json_corpo(corpo)?;

    if !STT_MODOS.contains(&req.stt.modo.as_str()) {
        return Err(campo_invalido("stt.modo inválido."));
    }
    if !TTS_MODOS.contains(&req.tts.modo.as_str()) {
        return Err(campo_invalido("tts.modo inválido."));
    }

    let stt_tem_metodos = req.stt.metodos.as_ref().is_some_and(|v| !v.is_empty());
    if let Some(ref lista) = req.stt.metodos
        && lista.len() > MAX_METODOS_VOZ
    {
        return Err(campo_invalido("Máximo de 12 métodos STT permitidos."));
    }
    if (!stt_tem_metodos || !req.stt.provedor.is_empty())
        && !STT_PROVEDORES.contains(&req.stt.provedor.as_str())
    {
        return Err(campo_invalido("stt.provedor inválido."));
    }

    let tts_tem_metodos = req.tts.metodos.as_ref().is_some_and(|v| !v.is_empty());
    if let Some(ref lista) = req.tts.metodos
        && lista.len() > MAX_METODOS_VOZ
    {
        return Err(campo_invalido("Máximo de 12 métodos TTS permitidos."));
    }
    if (!tts_tem_metodos || !req.tts.provedor.is_empty())
        && !TTS_PROVEDORES.contains(&req.tts.provedor.as_str())
    {
        return Err(campo_invalido("tts.provedor inválido."));
    }
    if !req.tts.velocidade.is_finite() || !(0.5..=2.0).contains(&req.tts.velocidade) {
        return Err(campo_invalido("tts.velocidade deve ficar entre 0.5 e 2.0."));
    }

    let stt_modelo_req = validar_texto_curto(&req.stt.modelo, 120, "stt.modelo")?;
    let stt_no_id_req = validar_texto_curto(&req.stt.no_id, 64, "stt.no_id")?;
    let tts_modelo_req = validar_texto_curto(&req.tts.modelo, 120, "tts.modelo")?;
    let tts_voz_req = validar_texto_curto(&req.tts.voz, 120, "tts.voz")?;
    let tts_no_id_req = validar_texto_curto(&req.tts.no_id, 64, "tts.no_id")?;
    let idioma = validar_texto_curto(&req.idioma, 16, "idioma")?;
    if idioma.is_empty() {
        return Err(campo_invalido("idioma obrigatório."));
    }
    let atalho = validar_texto_curto(&req.atalho, 24, "atalho")?;

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("iniciar tx voz: {e}")))?;

    let (atual, _) = carregar_voz_estado_tx(&mut tx).await?;
    let etag_atual = format!("vz{}", atual.versao);
    if let Some(ref base) = req.etag_base
        && !base.trim().is_empty()
        && base.trim() != etag_atual
    {
        return Err(ErroApi::novo(
            409,
            "conflito.versao",
            "Configuração de voz foi alterada antes desta gravação.",
            false,
        ));
    }

    let esc_stt = escopo_stt();
    let (stt_metodos, stt_provedor, stt_modelo, stt_no_id, stt_chave_enc, stt_chave_sufixo) =
        if let Some(ref lista) = req.stt.metodos {
            if lista.is_empty() {
                let (enc, suf) = resolver_chave_put(
                    srv,
                    &esc_stt,
                    req.stt.remover_chave,
                    req.stt.nova_chave.as_deref(),
                    Some((
                        atual.stt_chave_enc.as_str(),
                        atual.stt_chave_sufixo.as_str(),
                    )),
                    "stt.nova_chave",
                )?;
                (
                    Vec::new(),
                    req.stt.provedor,
                    stt_modelo_req,
                    stt_no_id_req,
                    enc,
                    suf,
                )
            } else {
                let prev_map: HashMap<&str, &MetodoSttEstado> = atual
                    .stt_metodos
                    .iter()
                    .map(|m| (m.id.as_str(), m))
                    .collect();
                let mut ids_vistos = HashSet::with_capacity(lista.len());
                let mut novos = Vec::with_capacity(lista.len());
                for (idx, m) in lista.iter().enumerate() {
                    let id_bruto = validar_texto_curto(&m.id, 64, "stt.metodos.id")?;
                    let id = if id_bruto.is_empty() {
                        format!("stt-{}", idx + 1)
                    } else {
                        id_bruto
                    };
                    if !ids_vistos.insert(id.clone()) {
                        return Err(campo_invalido("stt.metodos[].id inválido ou duplicado."));
                    }
                    let rotulo = validar_texto_curto(&m.rotulo, 80, "stt.metodos.rotulo")?;
                    let provedor = m.provedor.trim();
                    if !STT_PROVEDORES.contains(&provedor) {
                        return Err(campo_invalido("stt.metodos[].provedor inválido."));
                    }
                    let modelo = validar_texto_curto(&m.modelo, 120, "stt.metodos.modelo")?;
                    let no_id = validar_texto_curto(&m.no_id, 64, "stt.metodos.no_id")?;
                    let existente = prev_map
                        .get(id.as_str())
                        .map(|p| (p.chave_enc.as_str(), p.chave_sufixo.as_str()));
                    let (chave_enc, chave_sufixo) = resolver_chave_put(
                        srv,
                        &esc_stt,
                        m.remover_chave,
                        m.nova_chave.as_deref(),
                        existente,
                        &format!("stt.metodos[{idx}].nova_chave"),
                    )?;
                    novos.push(MetodoSttEstado {
                        id,
                        rotulo,
                        provedor: provedor.to_owned(),
                        modelo,
                        no_id,
                        ativo: m.ativo,
                        chave_enc,
                        chave_sufixo,
                    });
                }
                let (prim_prov, prim_mod, prim_no, prim_enc, prim_suf) = novos
                    .iter()
                    .find(|m| m.ativo)
                    .or_else(|| novos.first())
                    .map(|p| {
                        (
                            p.provedor.clone(),
                            p.modelo.clone(),
                            p.no_id.clone(),
                            p.chave_enc.clone(),
                            p.chave_sufixo.clone(),
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            req.stt.provedor.clone(),
                            stt_modelo_req.clone(),
                            stt_no_id_req.clone(),
                            String::new(),
                            String::new(),
                        )
                    });
                (novos, prim_prov, prim_mod, prim_no, prim_enc, prim_suf)
            }
        } else {
            let (enc, suf) = resolver_chave_put(
                srv,
                &esc_stt,
                req.stt.remover_chave,
                req.stt.nova_chave.as_deref(),
                Some((
                    atual.stt_chave_enc.as_str(),
                    atual.stt_chave_sufixo.as_str(),
                )),
                "stt.nova_chave",
            )?;
            let mut lista = atual.stt_metodos.clone();
            let primeiro = MetodoSttEstado {
                id: lista
                    .first()
                    .map(|m| m.id.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "stt-1".to_owned()),
                rotulo: lista
                    .first()
                    .filter(|m| m.provedor == req.stt.provedor && !m.rotulo.is_empty())
                    .map(|m| m.rotulo.clone())
                    .unwrap_or_else(|| req.stt.provedor.clone()),
                provedor: req.stt.provedor.clone(),
                modelo: stt_modelo_req.clone(),
                no_id: stt_no_id_req.clone(),
                ativo: true,
                chave_enc: enc.clone(),
                chave_sufixo: suf.clone(),
            };
            if lista.is_empty() {
                lista.push(primeiro);
            } else {
                lista[0] = primeiro;
            }
            (
                lista,
                req.stt.provedor,
                stt_modelo_req,
                stt_no_id_req,
                enc,
                suf,
            )
        };

    let esc_tts = escopo_tts();
    let (
        tts_metodos,
        tts_provedor,
        tts_modelo,
        tts_voz,
        tts_no_id,
        tts_velocidade,
        tts_chave_enc,
        tts_chave_sufixo,
        tts_ignorar_chave_stt,
    ) = if let Some(ref lista) = req.tts.metodos {
        if lista.is_empty() {
            let (enc, suf) = resolver_chave_put(
                srv,
                &esc_tts,
                req.tts.remover_chave,
                req.tts.nova_chave.as_deref(),
                Some((
                    atual.tts_chave_enc.as_str(),
                    atual.tts_chave_sufixo.as_str(),
                )),
                "tts.nova_chave",
            )?;
            let nova_nao_vazia = req
                .tts
                .nova_chave
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty());
            let trocou_prov = atual.tts_provedor != req.tts.provedor;
            let ignorar_stt = if req.tts.remover_chave {
                true
            } else if nova_nao_vazia || trocou_prov {
                false
            } else {
                atual.tts_ignorar_chave_stt
            };
            (
                Vec::new(),
                req.tts.provedor,
                tts_modelo_req,
                tts_voz_req,
                tts_no_id_req,
                req.tts.velocidade,
                enc,
                suf,
                ignorar_stt,
            )
        } else {
            let prev_map: HashMap<&str, &MetodoTtsEstado> = atual
                .tts_metodos
                .iter()
                .map(|m| (m.id.as_str(), m))
                .collect();
            let mut ids_vistos = HashSet::with_capacity(lista.len());
            let mut novos = Vec::with_capacity(lista.len());
            for (idx, m) in lista.iter().enumerate() {
                let id_bruto = validar_texto_curto(&m.id, 64, "tts.metodos.id")?;
                let id = if id_bruto.is_empty() {
                    format!("tts-{}", idx + 1)
                } else {
                    id_bruto
                };
                if !ids_vistos.insert(id.clone()) {
                    return Err(campo_invalido("tts.metodos[].id inválido ou duplicado."));
                }
                let rotulo = validar_texto_curto(&m.rotulo, 80, "tts.metodos.rotulo")?;
                let provedor = m.provedor.trim();
                if !TTS_PROVEDORES.contains(&provedor) {
                    return Err(campo_invalido("tts.metodos[].provedor inválido."));
                }
                let modelo = validar_texto_curto(&m.modelo, 120, "tts.metodos.modelo")?;
                let voz = validar_texto_curto(&m.voz, 120, "tts.metodos.voz")?;
                let no_id = validar_texto_curto(&m.no_id, 64, "tts.metodos.no_id")?;
                if !m.velocidade.is_finite() || !(0.5..=2.0).contains(&m.velocidade) {
                    return Err(campo_invalido(
                        "tts.metodos[].velocidade deve ficar entre 0.5 e 2.0.",
                    ));
                }
                let prev = prev_map.get(id.as_str()).copied();
                let existente = prev.map(|p| (p.chave_enc.as_str(), p.chave_sufixo.as_str()));
                let (chave_enc, chave_sufixo) = resolver_chave_put(
                    srv,
                    &esc_tts,
                    m.remover_chave,
                    m.nova_chave.as_deref(),
                    existente,
                    &format!("tts.metodos[{idx}].nova_chave"),
                )?;
                let nova_nao_vazia = m
                    .nova_chave
                    .as_deref()
                    .is_some_and(|k| !k.trim().is_empty());
                let trocou_prov = prev.is_some_and(|p| p.provedor != provedor);
                let ignorar_chave_stt = if m.remover_chave {
                    true
                } else if nova_nao_vazia || trocou_prov {
                    false
                } else {
                    prev.is_some_and(|p| p.ignorar_chave_stt)
                };
                novos.push(MetodoTtsEstado {
                    id,
                    rotulo,
                    provedor: provedor.to_owned(),
                    modelo,
                    voz,
                    no_id,
                    velocidade: m.velocidade,
                    ativo: m.ativo,
                    chave_enc,
                    chave_sufixo,
                    ignorar_chave_stt,
                });
            }
            let (prim_prov, prim_mod, prim_voz, prim_no, prim_vel, prim_enc, prim_suf, prim_ign) =
                novos
                    .iter()
                    .find(|m| m.ativo)
                    .or_else(|| novos.first())
                    .map(|p| {
                        (
                            p.provedor.clone(),
                            p.modelo.clone(),
                            p.voz.clone(),
                            p.no_id.clone(),
                            p.velocidade,
                            p.chave_enc.clone(),
                            p.chave_sufixo.clone(),
                            p.ignorar_chave_stt,
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            req.tts.provedor.clone(),
                            tts_modelo_req.clone(),
                            tts_voz_req.clone(),
                            tts_no_id_req.clone(),
                            req.tts.velocidade,
                            String::new(),
                            String::new(),
                            false,
                        )
                    });
            (
                novos, prim_prov, prim_mod, prim_voz, prim_no, prim_vel, prim_enc, prim_suf,
                prim_ign,
            )
        }
    } else {
        let (enc, suf) = resolver_chave_put(
            srv,
            &esc_tts,
            req.tts.remover_chave,
            req.tts.nova_chave.as_deref(),
            Some((
                atual.tts_chave_enc.as_str(),
                atual.tts_chave_sufixo.as_str(),
            )),
            "tts.nova_chave",
        )?;
        let nova_nao_vazia = req
            .tts
            .nova_chave
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        let trocou_prov = atual.tts_provedor != req.tts.provedor;
        let ignorar_stt = if req.tts.remover_chave {
            true
        } else if nova_nao_vazia || trocou_prov {
            false
        } else {
            atual.tts_ignorar_chave_stt
        };
        let mut lista = atual.tts_metodos.clone();
        let primeiro = MetodoTtsEstado {
            id: lista
                .first()
                .map(|m| m.id.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "tts-1".to_owned()),
            rotulo: lista
                .first()
                .filter(|m| m.provedor == req.tts.provedor && !m.rotulo.is_empty())
                .map(|m| m.rotulo.clone())
                .unwrap_or_else(|| req.tts.provedor.clone()),
            provedor: req.tts.provedor.clone(),
            modelo: tts_modelo_req.clone(),
            voz: tts_voz_req.clone(),
            no_id: tts_no_id_req.clone(),
            velocidade: req.tts.velocidade,
            ativo: true,
            chave_enc: enc.clone(),
            chave_sufixo: suf.clone(),
            ignorar_chave_stt: ignorar_stt,
        };
        if lista.is_empty() {
            lista.push(primeiro);
        } else {
            lista[0] = primeiro;
        }
        (
            lista,
            req.tts.provedor,
            tts_modelo_req,
            tts_voz_req,
            tts_no_id_req,
            req.tts.velocidade,
            enc,
            suf,
            ignorar_stt,
        )
    };

    let novo = VozEstado {
        stt_modo: req.stt.modo,
        stt_provedor,
        stt_modelo,
        stt_no_id,
        stt_chave_enc,
        stt_chave_sufixo,
        stt_metodos,
        tts_modo: req.tts.modo,
        tts_provedor,
        tts_modelo,
        tts_voz,
        tts_no_id,
        tts_velocidade,
        tts_chave_enc,
        tts_chave_sufixo,
        tts_ignorar_chave_stt,
        tts_metodos,
        idioma,
        pontuacao: req.pontuacao,
        vocabulario: req.vocabulario,
        atalho,
        auto_ler_respostas: req.auto_ler_respostas,
        versao: atual.versao.saturating_add(1),
    };

    let json_txt = serde_json::to_string(&novo)
        .map_err(|e| ErroApi::interno(&format!("serializar voz: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_VOZ, &json_txt).await?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("confirmar tx voz: {e}")))?;
    atualizar_flag_voz_srv(srv, &novo, true);

    Ok(privada(StatusCode::OK, config_voz_json(srv, &ator, &novo)))
}

fn abrir_chave_cofre(srv: &Srv, escopo: &EscopoCofre, enc: &str) -> Result<String, ErroApi> {
    if enc.is_empty() {
        return Err(ErroApi::novo(
            409,
            "voz.chave_ausente",
            "Nenhuma chave de API configurada para este provedor de voz.",
            false,
        ));
    }
    srv.agentes
        .cofre
        .abrir_no_escopo(escopo, enc)
        .ok_or_else(|| ErroApi::interno("Falha ao abrir chave de voz no cofre."))
}

// ---------------------------------------------------------------------------
// STT (/api/v1/voz/transcrever + delegação de /api/v1/ditado/transcrever)
// ---------------------------------------------------------------------------

async fn transcrever(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(transcrever_http_interno(&srv, &ident, &cab, &qs, corpo).await)
}

#[derive(Debug, Clone, Serialize)]
struct TentativaVoz {
    id: String,
    provedor: String,
    erro: String,
}

struct CandidatoStt {
    id: String,
    provedor: String,
    modelo: String,
    no_id: String,
    chave_enc: String,
}

fn erro_permite_fallback(e: &ErroApi) -> bool {
    e.codigo == "voz.chave_ausente"
        || e.codigo == "ditado.sem_fala"
        || e.codigo == "voz.provedor_falhou"
        || e.codigo == "voz.provedor_recusou"
        || e.codigo == "voz.resposta_invalida"
        || e.codigo == "voz.tempo_esgotado"
        || e.codigo == "voz.local_falhou"
        || e.codigo == "voz.motor_nao_configurado"
        || e.codigo == "voz.no_indisponivel"
        || e.codigo == "voz.no_sem_suporte"
        || e.codigo == "no.desconectado"
        || matches!(e.status, 429 | 500 | 502 | 503 | 504)
        || e.pode_repetir
}

fn resumir_erro_tentativa(err: &ErroApi, segredos: &[&str]) -> String {
    let mut msg = format!("{}: {}", err.codigo, err.mensagem);
    for s in segredos {
        if !s.is_empty() {
            msg = msg.replace(s, "[redigido]");
        }
    }
    msg
}

fn montar_cadeia_stt(est: &VozEstado, local_ligado: bool) -> Vec<CandidatoStt> {
    let mut cadeia = Vec::new();
    let mut tem_local = false;

    if !est.stt_metodos.is_empty() {
        for m in est.stt_metodos.iter().filter(|m| m.ativo) {
            if m.provedor == "local" {
                if matches!(est.stt_modo.as_str(), "local" | "auto") {
                    tem_local = true;
                    cadeia.push(CandidatoStt {
                        id: m.id.clone(),
                        provedor: "local".to_owned(),
                        modelo: m.modelo.clone(),
                        no_id: String::new(),
                        chave_enc: String::new(),
                    });
                }
            } else if matches!(est.stt_modo.as_str(), "api" | "auto") {
                cadeia.push(CandidatoStt {
                    id: m.id.clone(),
                    provedor: m.provedor.clone(),
                    modelo: m.modelo.clone(),
                    no_id: m.no_id.clone(),
                    chave_enc: m.chave_enc.clone(),
                });
            }
        }
        if matches!(est.stt_modo.as_str(), "local" | "auto") && !tem_local && local_ligado {
            cadeia.push(CandidatoStt {
                id: "local".to_owned(),
                provedor: "local".to_owned(),
                modelo: "local".to_owned(),
                no_id: String::new(),
                chave_enc: String::new(),
            });
        }
    } else {
        if matches!(est.stt_modo.as_str(), "api" | "auto")
            && (est.stt_provedor == "no_corppane"
                || (est.stt_provedor != "local" && !est.stt_chave_enc.is_empty()))
        {
            cadeia.push(CandidatoStt {
                id: "padrao".to_owned(),
                provedor: est.stt_provedor.clone(),
                modelo: est.stt_modelo.clone(),
                no_id: est.stt_no_id.clone(),
                chave_enc: est.stt_chave_enc.clone(),
            });
        }
        if matches!(est.stt_modo.as_str(), "local" | "auto") && local_ligado {
            cadeia.push(CandidatoStt {
                id: "local".to_owned(),
                provedor: "local".to_owned(),
                modelo: "local".to_owned(),
                no_id: String::new(),
                chave_enc: String::new(),
            });
        }
    }

    cadeia
}

fn resolver_no_voz(
    srv: &Srv,
    ator: &Ator,
    no_id_cfg: &str,
    eh_tts: bool,
) -> Result<(String, String), ErroApi> {
    let desejado = no_id_cfg.trim();
    if !desejado.is_empty() && desejado != "auto" {
        let Some(n) = srv.banco.ler::<No>(NOS, desejado).ok().flatten() else {
            return Err(ErroApi::novo(
                503,
                "voz.no_indisponivel",
                "O nó do CorpPane selecionado para voz não foi encontrado.",
                true,
            ));
        };
        if n.estado != "ativo" {
            return Err(ErroApi::novo(
                503,
                "voz.no_indisponivel",
                "O nó do CorpPane selecionado para voz foi revogado.",
                true,
            ));
        }
        let nome = nome_exibicao_no(&n);
        let conectado = srv
            .conexao(&n.no)
            .is_some_and(|c| c.compativel && !*c.fechada.borrow());
        if !conectado {
            return Err(ErroApi::novo(
                503,
                "voz.no_indisponivel",
                &format!("O nó '{nome}' está desconectado agora."),
                true,
            ));
        }
        if let Some(st) = n.ultimo_no_estado.as_ref()
            && st.get("recursos").is_some()
            && !no_anuncia_voz(st)
        {
            return Err(ErroApi::novo(
                503,
                "voz.no_sem_suporte",
                &format!(
                    "O nó '{nome}' ainda não anuncia processamento local de voz (atualize o motor do nó)."
                ),
                true,
            ));
        }
        return Ok((n.no, nome));
    }

    let Ok(nos) = srv.banco.listar::<No>(NOS) else {
        return Err(ErroApi::novo(
            503,
            "voz.no_indisponivel",
            "Não foi possível consultar os nós conectados.",
            true,
        ));
    };
    let mut candidatos: Vec<(u8, u8, u64, String, String)> = Vec::new();
    for (_, n) in nos {
        if n.estado != "ativo" {
            continue;
        }
        if !pode_usar_no(ator, &n) && !ator.admin() {
            continue;
        }
        let conectado = srv
            .conexao(&n.no)
            .is_some_and(|c| c.compativel && !*c.fechada.borrow());
        if !conectado {
            continue;
        }
        let st = n.ultimo_no_estado.as_ref().unwrap_or(&Value::Null);
        if !no_anuncia_voz(st) {
            continue;
        }
        let pronto = if eh_tts {
            st.pointer("/voz/tts_pronto")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        } else {
            st.pointer("/voz/stt_pronto")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        let tem_gpu = st
            .pointer("/voz/gpu")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let cpu_ord = st
            .pointer("/carga/cpu_pct")
            .and_then(Value::as_f64)
            .map(|v| (v.clamp(0.0, 100.0) * 100.0) as u64)
            .unwrap_or(5_000);
        let nome = nome_exibicao_no(&n);
        candidatos.push((
            if pronto { 0 } else { 1 },
            if tem_gpu { 0 } else { 1 },
            cpu_ord,
            n.no,
            nome,
        ));
    }
    candidatos.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.4.cmp(&b.4))
    });
    if let Some((_, _, _, no_id, nome)) = candidatos.into_iter().next() {
        Ok((no_id, nome))
    } else {
        Err(ErroApi::novo(
            503,
            "voz.no_indisponivel",
            "Nenhum nó do CorpPane conectado com suporte a voz local agora.",
            true,
        ))
    }
}

async fn transcrever_via_no(
    srv: &Arc<Srv>,
    ator: &Ator,
    no_id_cfg: &str,
    modelo: &str,
    idioma: &str,
    pontuacao: bool,
    pedido: &AudioRecebido,
) -> Result<(String, String), ErroApi> {
    if pedido.audio.len() > MAX_AUDIO_NO_BYTES {
        return Err(ErroApi::novo(
            413,
            "voz.no_indisponivel",
            "Áudio acima de 10 MiB para transcrição no nó do CorpPane.",
            true,
        ));
    }
    let (no_id, nome_no) = resolver_no_voz(srv, ator, no_id_cfg, false)?;
    let dados = json!({
        "audio_b64": STANDARD.encode(&pedido.audio),
        "mime": pedido.mime,
        "idioma": idioma,
        "modelo": modelo,
        "pontuacao": pontuacao,
    });
    match comandos::encaminhar(srv, &no_id, "voz.transcrever", dados, None, PRAZO_VOZ_NO).await? {
        Resultado::Resposta(v) if v["ok"] == true => {
            let texto = v["resultado"]["texto"]
                .as_str()
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            Ok((texto, nome_no))
        }
        Resultado::Resposta(v) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("no.interno");
            let msg = v["erro"]["mensagem"]
                .as_str()
                .unwrap_or("O nó não conseguiu transcrever o áudio.");
            if cod == ct::COMANDO_DESCONHECIDO.codigo {
                return Err(ErroApi::novo(
                    503,
                    "voz.no_sem_suporte",
                    &format!(
                        "O nó '{nome_no}' precisa de atualização do motor para transcrever voz."
                    ),
                    true,
                ));
            }
            Err(ErroApi::novo(
                502,
                "voz.provedor_falhou",
                &format!("Nó {nome_no}: {msg}"),
                true,
            ))
        }
        Resultado::EmAndamento { .. } => Err(ErroApi::novo(
            504,
            "voz.tempo_esgotado",
            &format!("Tempo esgotado aguardando transcrição no nó '{nome_no}'."),
            true,
        )),
    }
}

async fn falar_via_no(
    srv: &Arc<Srv>,
    ator: &Ator,
    no_id_cfg: &str,
    modelo: &str,
    voz: &str,
    velocidade: f64,
    idioma: &str,
    texto: &str,
) -> Result<(&'static str, Vec<u8>, String), ErroApi> {
    let (no_id, nome_no) = resolver_no_voz(srv, ator, no_id_cfg, true)?;
    let dados = json!({
        "texto": texto,
        "modelo": modelo,
        "voz": voz,
        "velocidade": velocidade,
        "idioma": idioma,
    });
    match comandos::encaminhar(srv, &no_id, "voz.falar", dados, None, PRAZO_VOZ_NO).await? {
        Resultado::Resposta(v) if v["ok"] == true => {
            let b64 = v["resultado"]["audio_b64"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ErroApi::novo(
                        502,
                        "voz.resposta_invalida",
                        &format!("Nó {nome_no} não devolveu áudio."),
                        true,
                    )
                })?;
            let bytes = STANDARD.decode(b64.as_bytes()).map_err(|_| {
                ErroApi::novo(
                    502,
                    "voz.resposta_invalida",
                    &format!("Nó {nome_no} devolveu áudio inválido."),
                    true,
                )
            })?;
            let mime_raw = v["resultado"]["mime"]
                .as_str()
                .unwrap_or("audio/mpeg")
                .to_ascii_lowercase();
            let mime_saida = if mime_raw.contains("wav") {
                "audio/wav"
            } else if mime_raw.contains("ogg") {
                "audio/ogg"
            } else {
                "audio/mpeg"
            };
            Ok((mime_saida, bytes, nome_no))
        }
        Resultado::Resposta(v) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("no.interno");
            let msg = v["erro"]["mensagem"]
                .as_str()
                .unwrap_or("O nó não conseguiu gerar a voz narrada.");
            if cod == ct::COMANDO_DESCONHECIDO.codigo {
                return Err(ErroApi::novo(
                    503,
                    "voz.no_sem_suporte",
                    &format!(
                        "O nó '{nome_no}' precisa de atualização do motor para gerar voz narrada."
                    ),
                    true,
                ));
            }
            Err(ErroApi::novo(
                502,
                "voz.provedor_falhou",
                &format!("Nó {nome_no}: {msg}"),
                true,
            ))
        }
        Resultado::EmAndamento { .. } => Err(ErroApi::novo(
            504,
            "voz.tempo_esgotado",
            &format!("Tempo esgotado aguardando narração no nó '{nome_no}'."),
            true,
        )),
    }
}

async fn transcrever_via_local(
    nucleo: &crate::nucleo::estado::NucleoDominio,
    pessoa: &str,
    idioma: &str,
    pedido: &AudioRecebido,
) -> Result<(String, u64), ErroApi> {
    let entrada = nucleo_navegadores::ditado::EntradaTranscricao {
        email: pessoa.to_owned(),
        audio: pedido.audio.to_vec(),
        mime: pedido.mime.clone(),
        nome: None,
        idioma: Some(idioma.to_owned()),
        duracao_ms: pedido.duracao_ms.and_then(|d| i64::try_from(d).ok()),
    };
    let mut res = nucleo
        .ditado
        .transcrever(entrada)
        .await
        .map_err(|e| ErroApi::novo(e.status, "voz.local_falhou", &e.mensagem, true))?;
    let prazo = tokio::time::Instant::now() + Duration::from_secs(25);
    while res.estado == nucleo_navegadores::ditado::EstadoFala::Transcrevendo
        && tokio::time::Instant::now() < prazo
    {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Ok(r) = nucleo.ditado.consultar(pessoa, &res.id) {
            res = r;
        }
    }
    let texto_limpo = res.texto.as_deref().unwrap_or_default().trim().to_owned();
    if texto_limpo.is_empty() {
        return Err(ErroApi::novo(
            422,
            "ditado.sem_fala",
            "Não foi detectada fala no áudio enviado.",
            false,
        ));
    }
    Ok((
        texto_limpo,
        u64::try_from(res.duracao_ms.unwrap_or(0).max(0)).unwrap_or(0),
    ))
}

const TTL_CACHE_VOZ_S: i64 = 600;
const CAPACIDADE_CACHE_VOZ: usize = 4096;

struct EntradaCacheTranscricaoVoz {
    resposta: Value,
    expira_em: i64,
}

static CACHE_TRANSCRICOES_VOZ: LazyLock<
    Mutex<HashMap<(String, String), EntradaCacheTranscricaoVoz>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn novo_pedido_id_voz() -> String {
    let bytes = util::aleatorio::<16>().unwrap_or([0x5a; 16]);
    let mut s = String::from("vz_");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn salvar_cache_transcricao_ram(pessoa: &str, pedido_id: &str, resposta: Value, agora_s: i64) {
    let mut mapa = travar(&*CACHE_TRANSCRICOES_VOZ);
    mapa.retain(|_, v| v.expira_em > agora_s);
    if mapa.len() >= CAPACIDADE_CACHE_VOZ
        && let Some(k) = mapa.keys().next().cloned()
    {
        mapa.remove(&k);
    }
    mapa.insert(
        (pessoa.to_owned(), pedido_id.to_owned()),
        EntradaCacheTranscricaoVoz {
            resposta,
            expira_em: agora_s + TTL_CACHE_VOZ_S,
        },
    );
}

fn consultar_cache_transcricao_ram(pessoa: &str, pedido_id: &str, agora_s: i64) -> Option<Value> {
    let mut mapa = travar(&*CACHE_TRANSCRICOES_VOZ);
    mapa.retain(|_, v| v.expira_em > agora_s);
    mapa.get(&(pessoa.to_owned(), pedido_id.to_owned()))
        .map(|e| e.resposta.clone())
}

/// Executa transcrição usando provedor de API configurado em Voz, nó do CorpPane ou motor local.
pub async fn transcrever_http_interno(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cab: &HeaderMap,
    qs: &HashMap<String, String>,
    corpo: Bytes,
) -> R {
    transcrever_http_com_rota(srv, ident, cab, qs, corpo, "/api/v1/voz/transcrever").await
}

/// Versão interna parametrizada pela rota para idempotência isolada entre `/voz/transcrever`
/// e delegações de `/ditado/transcrever`.
pub(crate) async fn transcrever_http_com_rota(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cab: &HeaderMap,
    qs: &HashMap<String, String>,
    corpo: Bytes,
    rota: &str,
) -> R {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    exigir_acao(cab)?;

    let chave_idem = cab
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| crate::comandos::validar_chave_http(c).map(str::to_owned))
        .transpose()?;

    let cfg = &srv.cfg.cadernos.c5_ditado;
    let agora_s = agora_ms() / 1000;
    if let Err(retry) = conferir_taxa(srv, &ator.pessoa, cfg.transcrever_por_minuto, agora_s) {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "voz.muitos_pedidos",
                "Muitos pedidos de transcrição em pouco tempo. Aguarde um pouco.",
                true,
            ),
            retry,
        ));
    }
    let Some(vaga) = vaga_de_leitura(srv, cfg.transcrever_simultaneos) else {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "voz.ocupado",
                "Muitas transcrições ao mesmo tempo neste servidor. Aguarde um pouco.",
                true,
            ),
            SEGUNDOS_VAGA_OCUPADA,
        ));
    };

    let content_type = cab
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let qs_c = qs.clone();
    let (pedido, hash) = tokio::task::spawn_blocking(move || {
        let a = ler_pedido_audio(&content_type, &corpo, &qs_c)?;
        validar_audio(&a)?;
        let h = hash_pedido(&a);
        Ok::<_, ErroApi>((a, h))
    })
    .await
    .map_err(|_| ErroApi::interno("voz: tarefa de leitura do áudio interrompida"))??;
    drop(vaga);

    if let Some(ref chave) = chave_idem
        && let Some((_, recibo)) = crate::comandos::verificar_idempotencia_http(
            srv,
            &ator.pessoa,
            "POST",
            rota,
            chave,
            &hash,
        )?
    {
        drop(pedido);
        let r_val: Value = serde_json::from_str(&recibo)
            .map_err(|_| ErroApi::interno("voz: recibo de idempotência ilegível"))?;
        let Some(pedido_id) = r_val.get("pedido_id").and_then(Value::as_str) else {
            return Err(ErroApi::novo(
                410,
                "ditado.resultado_expirado",
                "O resultado desta transcrição não está mais guardado. Envie o áudio de novo com outra Idempotency-Key.",
                false,
            ));
        };
        let agora_replay = agora_ms() / 1000;
        let Some(cached) = consultar_cache_transcricao_ram(&ator.pessoa, pedido_id, agora_replay)
        else {
            return Err(ErroApi::novo(
                410,
                "ditado.resultado_expirado",
                "O resultado desta transcrição não está mais guardado. Envie o áudio de novo com outra Idempotency-Key.",
                false,
            ));
        };
        return Ok(privada(StatusCode::OK, cached));
    }

    let (est, _) = carregar_voz_estado(srv).await?;
    let idioma = pedido
        .idioma
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(est.idioma.as_str())
        .to_owned();
    let duracao_ms_padrao = pedido.duracao_ms.unwrap_or(0);
    let local_ligado = srv.cfg.cadernos.c5_ditado.ligado;
    let cadeia = montar_cadeia_stt(&est, local_ligado);

    if cadeia.is_empty() {
        return Err(ErroApi::novo(
            503,
            "voz.motor_nao_configurado",
            "Configure um provedor de voz em Configurações › Voz ou ligue o motor local.",
            false,
        ));
    }

    let esc = escopo_stt();
    let mut tentativas: Vec<TentativaVoz> = Vec::new();
    let mut ultimo_erro: Option<ErroApi> = None;

    for cand in cadeia {
        if cand.provedor == "local" {
            if !local_ligado {
                let err = ErroApi::novo(
                    503,
                    "voz.motor_nao_configurado",
                    "Motor local de voz está desligado.",
                    false,
                );
                tentativas.push(TentativaVoz {
                    id: cand.id,
                    provedor: cand.provedor,
                    erro: resumir_erro_tentativa(&err, &[]),
                });
                ultimo_erro = Some(err);
                continue;
            }
            match transcrever_via_local(nucleo, &ator.pessoa, &idioma, &pedido).await {
                Ok((texto_limpo, dur_local)) => {
                    let pedido_id = novo_pedido_id_voz();
                    let resp = json!({
                        "ok": true,
                        "pedido_id": pedido_id,
                        "texto": texto_limpo,
                        "duracao_ms": dur_local,
                        "motor_usado": "local",
                        "metodo_id": cand.id,
                        "idioma": idioma,
                        "fallback_usado": !tentativas.is_empty(),
                        "tentativas": tentativas,
                    });
                    if let Some(ref chave) = chave_idem {
                        let agora_fim = agora_ms() / 1000;
                        salvar_cache_transcricao_ram(
                            &ator.pessoa,
                            &pedido_id,
                            resp.clone(),
                            agora_fim,
                        );
                        let recibo = json!({
                            "ok": true,
                            "recibo": true,
                            "pedido_id": pedido_id,
                            "duracao_ms": dur_local,
                            "motor_usado": "local",
                            "metodo_id": cand.id,
                            "idioma": idioma,
                        });
                        crate::comandos::salvar_idempotencia_http(
                            srv,
                            &ator.pessoa,
                            "POST",
                            rota,
                            chave,
                            &hash,
                            StatusCode::OK.as_u16(),
                            &recibo.to_string(),
                        );
                    }
                    return Ok(privada(StatusCode::OK, resp));
                }
                Err(err) => {
                    if !erro_permite_fallback(&err) {
                        return Err(err);
                    }
                    tentativas.push(TentativaVoz {
                        id: cand.id,
                        provedor: cand.provedor,
                        erro: resumir_erro_tentativa(&err, &[]),
                    });
                    ultimo_erro = Some(err);
                    continue;
                }
            }
        }

        if cand.provedor == "no_corppane" {
            match transcrever_via_no(
                srv,
                &ator,
                &cand.no_id,
                &cand.modelo,
                &idioma,
                est.pontuacao,
                &pedido,
            )
            .await
            {
                Ok((texto_no, nome_no)) => {
                    let texto_limpo = texto_no.trim();
                    if texto_limpo.is_empty() {
                        let err = ErroApi::novo(
                            422,
                            "ditado.sem_fala",
                            "Não foi detectada fala no áudio enviado.",
                            false,
                        );
                        tentativas.push(TentativaVoz {
                            id: cand.id,
                            provedor: format!("no_corppane:{nome_no}"),
                            erro: resumir_erro_tentativa(&err, &[]),
                        });
                        ultimo_erro = Some(err);
                        continue;
                    }
                    let motor_usado = format!("no_corppane:{nome_no}");
                    let pedido_id = novo_pedido_id_voz();
                    let resp = json!({
                        "ok": true,
                        "pedido_id": pedido_id,
                        "texto": texto_limpo,
                        "duracao_ms": duracao_ms_padrao,
                        "motor_usado": motor_usado,
                        "metodo_id": cand.id,
                        "idioma": idioma,
                        "fallback_usado": !tentativas.is_empty(),
                        "tentativas": tentativas,
                    });
                    if let Some(ref chave) = chave_idem {
                        let agora_fim = agora_ms() / 1000;
                        salvar_cache_transcricao_ram(
                            &ator.pessoa,
                            &pedido_id,
                            resp.clone(),
                            agora_fim,
                        );
                        let recibo = json!({
                            "ok": true,
                            "recibo": true,
                            "pedido_id": pedido_id,
                            "duracao_ms": duracao_ms_padrao,
                            "motor_usado": motor_usado,
                            "metodo_id": cand.id,
                            "idioma": idioma,
                        });
                        crate::comandos::salvar_idempotencia_http(
                            srv,
                            &ator.pessoa,
                            "POST",
                            rota,
                            chave,
                            &hash,
                            StatusCode::OK.as_u16(),
                            &recibo.to_string(),
                        );
                    }
                    return Ok(privada(StatusCode::OK, resp));
                }
                Err(err) => {
                    if !erro_permite_fallback(&err) {
                        return Err(err);
                    }
                    tentativas.push(TentativaVoz {
                        id: cand.id,
                        provedor: cand.provedor,
                        erro: resumir_erro_tentativa(&err, &[]),
                    });
                    ultimo_erro = Some(err);
                    continue;
                }
            }
        }

        let chave = match abrir_chave_cofre(srv, &esc, &cand.chave_enc) {
            Ok(k) => k,
            Err(err) => {
                if !erro_permite_fallback(&err) {
                    return Err(err);
                }
                tentativas.push(TentativaVoz {
                    id: cand.id,
                    provedor: cand.provedor,
                    erro: resumir_erro_tentativa(&err, &[]),
                });
                ultimo_erro = Some(err);
                continue;
            }
        };

        let texto = match transcrever_via_provedor(
            &cand.provedor,
            &cand.modelo,
            &chave,
            &idioma,
            est.pontuacao,
            &pedido,
        )
        .await
        {
            Ok(t) => t,
            Err(err) => {
                if !erro_permite_fallback(&err) {
                    return Err(err);
                }
                tentativas.push(TentativaVoz {
                    id: cand.id,
                    provedor: cand.provedor,
                    erro: resumir_erro_tentativa(&err, &[&chave]),
                });
                ultimo_erro = Some(err);
                continue;
            }
        };

        let texto_limpo = texto.trim();
        if texto_limpo.is_empty() {
            let err = ErroApi::novo(
                422,
                "ditado.sem_fala",
                "Não foi detectada fala no áudio enviado.",
                false,
            );
            tentativas.push(TentativaVoz {
                id: cand.id,
                provedor: cand.provedor,
                erro: resumir_erro_tentativa(&err, &[&chave]),
            });
            ultimo_erro = Some(err);
            continue;
        }

        let pedido_id = novo_pedido_id_voz();
        let resp = json!({
            "ok": true,
            "pedido_id": pedido_id,
            "texto": texto_limpo,
            "duracao_ms": duracao_ms_padrao,
            "motor_usado": cand.provedor,
            "metodo_id": cand.id,
            "idioma": idioma,
            "fallback_usado": !tentativas.is_empty(),
            "tentativas": tentativas,
        });
        if let Some(ref chave) = chave_idem {
            let agora_fim = agora_ms() / 1000;
            salvar_cache_transcricao_ram(&ator.pessoa, &pedido_id, resp.clone(), agora_fim);
            let recibo = json!({
                "ok": true,
                "recibo": true,
                "pedido_id": pedido_id,
                "duracao_ms": duracao_ms_padrao,
                "motor_usado": cand.provedor,
                "metodo_id": cand.id,
                "idioma": idioma,
            });
            crate::comandos::salvar_idempotencia_http(
                srv,
                &ator.pessoa,
                "POST",
                rota,
                chave,
                &hash,
                StatusCode::OK.as_u16(),
                &recibo.to_string(),
            );
        }
        return Ok(privada(StatusCode::OK, resp));
    }

    Err(ultimo_erro.unwrap_or_else(|| {
        ErroApi::novo(
            503,
            "voz.motor_nao_configurado",
            "Configure um provedor de voz em Configurações › Voz ou ligue o motor local.",
            false,
        )
    }))
}

fn extensao_mime(mime: &str) -> &'static str {
    let m = mime.to_ascii_lowercase();
    if m.contains("mp4") || m.contains("m4a") || m.contains("aac") {
        "m4a"
    } else if m.contains("mpeg") || m.contains("mp3") {
        "mp3"
    } else if m.contains("ogg") {
        "ogg"
    } else if m.contains("wav") {
        "wav"
    } else if m.contains("flac") {
        "flac"
    } else {
        "webm"
    }
}

fn idioma_curto_2(idioma: &str) -> String {
    idioma
        .split(['-', '_'])
        .next()
        .unwrap_or("pt")
        .to_ascii_lowercase()
}

fn montar_multipart_audio(
    campos: &[(&str, &str)],
    nome_campo_arquivo: &str,
    audio: &[u8],
    mime: &str,
) -> (String, Vec<u8>) {
    let aleatorio = util::aleatorio::<12>().unwrap_or([0x42; 12]);
    let hex: String = aleatorio.iter().map(|b| format!("{b:02x}")).collect();
    let boundary = format!("----CorpPaneVoz{hex}");
    let mut corpo = Vec::with_capacity(audio.len() + 512);
    for (k, v) in campos {
        if v.is_empty() {
            continue;
        }
        corpo.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    let ext = extensao_mime(mime);
    corpo.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{nome_campo_arquivo}\"; filename=\"audio.{ext}\"\r\nContent-Type: {mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    corpo.extend_from_slice(audio);
    corpo.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), corpo)
}

fn parse_json_ou_erro(resp: &RespostaVozHttp, provedor: &str) -> Result<Value, ErroApi> {
    let v: Value = serde_json::from_slice(&resp.corpo).unwrap_or(Value::Null);
    if !(200..300).contains(&resp.status) {
        let msg = v
            .get("error")
            .and_then(|e| {
                e.as_str()
                    .or_else(|| e.get("message").and_then(Value::as_str))
            })
            .or_else(|| v.get("detail").and_then(Value::as_str))
            .or_else(|| v.get("message").and_then(Value::as_str))
            .unwrap_or("Provedor recusou o pedido de voz.");
        return Err(ErroApi::novo(
            502,
            "voz.provedor_recusou",
            &format!("{provedor} ({}): {msg}", resp.status),
            resp.status >= 500 || resp.status == 429,
        ));
    }
    Ok(v)
}

async fn transcrever_via_provedor(
    provedor: &str,
    modelo: &str,
    chave: &str,
    idioma: &str,
    pontuacao: bool,
    pedido: &AudioRecebido,
) -> Result<String, ErroApi> {
    let tr = obter_transporte();
    match provedor {
        "assemblyai" => {
            let up = tr
                .enviar(
                    "POST",
                    "https://api.assemblyai.com/v2/upload",
                    "application/octet-stream",
                    vec![("Authorization".to_owned(), chave.to_owned())],
                    pedido.audio.to_vec(),
                )
                .await?;
            let up_json = parse_json_ou_erro(&up, "AssemblyAI")?;
            let audio_url = up_json
                .get("upload_url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErroApi::novo(
                        502,
                        "voz.resposta_invalida",
                        "AssemblyAI não devolveu upload_url.",
                        true,
                    )
                })?;

            let req_tr = json!({
                "audio_url": audio_url,
                "language_code": idioma_curto_2(idioma),
                "punctuate": pontuacao,
            });
            let cr = tr
                .enviar(
                    "POST",
                    "https://api.assemblyai.com/v2/transcript",
                    "application/json",
                    vec![("Authorization".to_owned(), chave.to_owned())],
                    req_tr.to_string().into_bytes(),
                )
                .await?;
            let cr_json = parse_json_ou_erro(&cr, "AssemblyAI")?;
            let id = cr_json.get("id").and_then(Value::as_str).ok_or_else(|| {
                ErroApi::novo(
                    502,
                    "voz.resposta_invalida",
                    "AssemblyAI não devolveu id da transcrição.",
                    true,
                )
            })?;
            let poll_url = format!("https://api.assemblyai.com/v2/transcript/{id}");
            for tentativa in 0..30 {
                if tentativa > 0 {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }
                let st_resp = tr
                    .enviar(
                        "GET",
                        &poll_url,
                        "application/json",
                        vec![("Authorization".to_owned(), chave.to_owned())],
                        Vec::new(),
                    )
                    .await?;
                let st_json = parse_json_ou_erro(&st_resp, "AssemblyAI")?;
                match st_json.get("status").and_then(Value::as_str) {
                    Some("completed") => {
                        return Ok(st_json
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned());
                    }
                    Some("error") => {
                        let msg = st_json
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("Erro na transcrição do AssemblyAI.");
                        return Err(ErroApi::novo(502, "voz.provedor_recusou", msg, false));
                    }
                    _ => {}
                }
            }
            Err(ErroApi::novo(
                504,
                "voz.tempo_esgotado",
                "Tempo esgotado aguardando transcrição no AssemblyAI.",
                true,
            ))
        }
        "elevenlabs" => {
            let mod_id = if modelo.trim().is_empty() {
                "scribe_v1"
            } else {
                modelo.trim()
            };
            let lang = idioma_curto_2(idioma);
            let (ct, body) = montar_multipart_audio(
                &[
                    ("model_id", mod_id),
                    ("language_code", &lang),
                    ("tag_audio_events", "false"),
                ],
                "file",
                &pedido.audio,
                &pedido.mime,
            );
            let resp = tr
                .enviar(
                    "POST",
                    "https://api.elevenlabs.io/v1/speech-to-text",
                    &ct,
                    vec![("xi-api-key".to_owned(), chave.to_owned())],
                    body,
                )
                .await?;
            let j = parse_json_ou_erro(&resp, "ElevenLabs")?;
            Ok(j.get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        }
        "openai" | "groq" => {
            let (url, nome, mod_def) = if provedor == "groq" {
                (
                    "https://api.groq.com/openai/v1/audio/transcriptions",
                    "Groq",
                    "whisper-large-v3-turbo",
                )
            } else {
                (
                    "https://api.openai.com/v1/audio/transcriptions",
                    "OpenAI",
                    "whisper-1",
                )
            };
            let mod_id = if modelo.trim().is_empty() {
                mod_def
            } else {
                modelo.trim()
            };
            let lang = idioma_curto_2(idioma);
            let (ct, body) = montar_multipart_audio(
                &[("model", mod_id), ("language", &lang)],
                "file",
                &pedido.audio,
                &pedido.mime,
            );
            let resp = tr
                .enviar(
                    "POST",
                    url,
                    &ct,
                    vec![("Authorization".to_owned(), format!("Bearer {chave}"))],
                    body,
                )
                .await?;
            let j = parse_json_ou_erro(&resp, nome)?;
            Ok(j.get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        }
        "deepgram" => {
            let mod_id = if modelo.trim().is_empty() {
                "nova-2"
            } else {
                modelo.trim()
            };
            let lang = idioma_curto_2(idioma);
            let smart = if pontuacao { "true" } else { "false" };
            let url = format!(
                "https://api.deepgram.com/v1/listen?model={mod_id}&language={lang}&smart_format={smart}"
            );
            let resp = tr
                .enviar(
                    "POST",
                    &url,
                    &pedido.mime,
                    vec![("Authorization".to_owned(), format!("Token {chave}"))],
                    pedido.audio.to_vec(),
                )
                .await?;
            let j = parse_json_ou_erro(&resp, "Deepgram")?;
            let texto = j
                .pointer("/results/channels/0/alternatives/0/transcript")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(texto)
        }
        "gemini" => {
            let mod_id = if modelo.trim().is_empty() {
                "gemini-2.5-flash"
            } else {
                modelo.trim()
            };
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{mod_id}:generateContent"
            );
            let carga = json!({
                "contents": [{
                    "parts": [
                        { "text": format!("Transcreva fielmente a fala deste áudio no idioma {idioma}. Responda apenas com o texto transcrito.") },
                        { "inline_data": { "mime_type": pedido.mime, "data": STANDARD.encode(&pedido.audio) } }
                    ]
                }]
            });
            let resp = tr
                .enviar(
                    "POST",
                    &url,
                    "application/json",
                    vec![("x-goog-api-key".to_owned(), chave.to_owned())],
                    carga.to_string().into_bytes(),
                )
                .await?;
            let j = parse_json_ou_erro(&resp, "Gemini")?;
            let texto = j
                .pointer("/candidates/0/content/parts/0/text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(texto)
        }
        _ => Err(campo_invalido("Provedor de transcrição não suportado.")),
    }
}

// ---------------------------------------------------------------------------
// TTS (/api/v1/voz/falar)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoFalar {
    texto: String,
    #[serde(default)]
    voz: Option<String>,
    #[serde(default)]
    velocidade: Option<f64>,
}

async fn falar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(falar_interno(&srv, &ident, &cab, &corpo).await)
}

fn resposta_tts_navegador(
    texto: &str,
    idioma: &str,
    velocidade: f64,
    voz: &str,
    tentativas: &[TentativaVoz],
) -> Response {
    let mut resp = privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "modo": "navegador",
            "texto": texto,
            "idioma": idioma,
            "velocidade": velocidade,
            "voz": voz,
            "fallback_usado": !tentativas.is_empty(),
            "tentativas": tentativas,
        }),
    );
    let h = resp.headers_mut();
    h.insert(
        CABECALHO_VOZ_PROVEDOR,
        HeaderValue::from_static("navegador"),
    );
    h.insert(
        CABECALHO_VOZ_FALLBACK,
        HeaderValue::from_static(if tentativas.is_empty() { "0" } else { "1" }),
    );
    resp
}

fn resposta_tts_binaria(
    mime_saida: &str,
    bytes_audio: Vec<u8>,
    provedor: &str,
    fallback_usado: bool,
) -> Response {
    let mut resp = (StatusCode::OK, bytes_audio).into_response();
    let h = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(mime_saida) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(pv) = HeaderValue::from_str(provedor) {
        h.insert(CABECALHO_VOZ_PROVEDOR, pv);
    }
    h.insert(
        CABECALHO_VOZ_FALLBACK,
        HeaderValue::from_static(if fallback_usado { "1" } else { "0" }),
    );
    resp
}

const FALAR_POR_MINUTO_PADRAO: usize = 30;
const FALAR_SIMULTANEOS_MAX: usize = 6;
const CAPACIDADE_LIMITADOR_VOZ: usize = 4096;

static LIMITADORES_FALAR: LazyLock<Mutex<HashMap<usize, LimitadorTaxaLru>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static VAGAS_FALAR: LazyLock<Mutex<HashMap<usize, Arc<Semaphore>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn conferir_taxa_falar(srv: &Srv, pessoa: &str, agora_s: i64) -> Result<(), i64> {
    let chave_srv = std::ptr::from_ref(srv).addr();
    let mut mapa = travar(&*LIMITADORES_FALAR);
    let lim = mapa.entry(chave_srv).or_insert_with(|| {
        LimitadorTaxaLru::novo(CAPACIDADE_LIMITADOR_VOZ, 60, FALAR_POR_MINUTO_PADRAO)
    });
    match lim.registrar(pessoa, agora_s) {
        DecisaoTaxaLru::Permitido { .. } => Ok(()),
        DecisaoTaxaLru::Limitado { retry_after_s } => Err(retry_after_s),
    }
}

fn vaga_falar(srv: &Srv) -> Option<OwnedSemaphorePermit> {
    let chave_srv = std::ptr::from_ref(srv).addr();
    let sem = {
        let mut mapa = travar(&*VAGAS_FALAR);
        Arc::clone(
            mapa.entry(chave_srv)
                .or_insert_with(|| Arc::new(Semaphore::new(FALAR_SIMULTANEOS_MAX))),
        )
    };
    sem.try_acquire_owned().ok()
}

fn resolver_chave_tts_para_metodo<'a>(
    est: &'a VozEstado,
    provedor: &str,
    chave_propria: &'a str,
    ignorar_chave_stt: bool,
) -> Option<(EscopoCofre, &'a str)> {
    if !chave_propria.is_empty() {
        return Some((escopo_tts(), chave_propria));
    }
    if est.tts_metodos.is_empty() && !est.tts_chave_enc.is_empty() && est.tts_provedor == provedor {
        return Some((escopo_tts(), est.tts_chave_enc.as_str()));
    }
    if !ignorar_chave_stt && let Some((enc, _)) = chave_stt_para_provedor(est, provedor) {
        return Some((escopo_stt(), enc));
    }
    None
}

async fn falar_interno(srv: &Arc<Srv>, ident: &Identidade, cab: &HeaderMap, corpo: &Bytes) -> R {
    let (ator, _) = exigir_humano(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_FALAR)?;
    let req: CorpoFalar = json_corpo(corpo)?;

    let texto = req.texto.trim().to_owned();
    if texto.is_empty() || texto.chars().count() > TETO_TEXTO_FALAR {
        return Err(campo_invalido(
            "O texto para leitura deve ter entre 1 e 4000 caracteres.",
        ));
    }

    let (est, _) = carregar_voz_estado(srv).await?;
    if est.tts_modo == "desligado" {
        return Err(ErroApi::novo(
            409,
            "voz.tts_desligado",
            "Leitura em voz alta está desligada em Configurações › Voz.",
            false,
        ));
    }

    let vel = req.velocidade.unwrap_or(est.tts_velocidade).clamp(0.5, 2.0);
    let voz = req
        .voz
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(est.tts_voz.as_str())
        .to_owned();

    if est.tts_modo != "api" {
        return Ok(resposta_tts_navegador(&texto, &est.idioma, vel, &voz, &[]));
    }

    let agora_s = agora_ms() / 1000;
    if let Err(retry) = conferir_taxa_falar(srv, &ator.pessoa, agora_s) {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "voz.muitos_pedidos",
                "Muitos pedidos de leitura em voz alta em pouco tempo. Aguarde um pouco.",
                true,
            ),
            retry,
        ));
    }
    let Some(_vaga_tts) = vaga_falar(srv) else {
        return Ok(com_retry_after(
            ErroApi::novo(
                429,
                "voz.ocupado",
                "Muitas leituras em voz alta simultâneas neste servidor. Aguarde um pouco.",
                true,
            ),
            SEGUNDOS_VAGA_OCUPADA,
        ));
    };

    if !est.tts_metodos.is_empty() {
        let mut tentativas: Vec<TentativaVoz> = Vec::new();
        let mut ultimo_erro: Option<ErroApi> = None;

        for m in est.tts_metodos.iter().filter(|m| m.ativo) {
            let vel_m = req.velocidade.unwrap_or(m.velocidade).clamp(0.5, 2.0);
            let voz_m = req
                .voz
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(m.voz.as_str());

            if m.provedor == "navegador" {
                return Ok(resposta_tts_navegador(
                    &texto,
                    &est.idioma,
                    vel_m,
                    voz_m,
                    &tentativas,
                ));
            }

            if m.provedor == "no_corppane" {
                match falar_via_no(
                    srv,
                    &ator,
                    &m.no_id,
                    &m.modelo,
                    voz_m,
                    vel_m,
                    &est.idioma,
                    &texto,
                )
                .await
                {
                    Ok((mime_saida, bytes_audio, nome_no)) => {
                        return Ok(resposta_tts_binaria(
                            mime_saida,
                            bytes_audio,
                            &format!("no_corppane:{nome_no}"),
                            !tentativas.is_empty(),
                        ));
                    }
                    Err(err) => {
                        if !erro_permite_fallback(&err) {
                            return Err(err);
                        }
                        tentativas.push(TentativaVoz {
                            id: m.id.clone(),
                            provedor: m.provedor.clone(),
                            erro: resumir_erro_tentativa(&err, &[]),
                        });
                        ultimo_erro = Some(err);
                        continue;
                    }
                }
            }

            let Some((escopo, enc)) = resolver_chave_tts_para_metodo(
                &est,
                &m.provedor,
                &m.chave_enc,
                m.ignorar_chave_stt,
            ) else {
                let err = ErroApi::novo(
                    409,
                    "voz.chave_ausente",
                    "Configure uma chave de API para o provedor de voz de saída.",
                    false,
                );
                tentativas.push(TentativaVoz {
                    id: m.id.clone(),
                    provedor: m.provedor.clone(),
                    erro: resumir_erro_tentativa(&err, &[]),
                });
                ultimo_erro = Some(err);
                continue;
            };

            let chave = match abrir_chave_cofre(srv, &escopo, enc) {
                Ok(k) => k,
                Err(err) => {
                    if !erro_permite_fallback(&err) {
                        return Err(err);
                    }
                    tentativas.push(TentativaVoz {
                        id: m.id.clone(),
                        provedor: m.provedor.clone(),
                        erro: resumir_erro_tentativa(&err, &[]),
                    });
                    ultimo_erro = Some(err);
                    continue;
                }
            };

            match falar_via_provedor(&m.provedor, &m.modelo, &chave, &texto, voz_m, vel_m).await {
                Ok((mime_saida, bytes_audio)) => {
                    return Ok(resposta_tts_binaria(
                        mime_saida,
                        bytes_audio,
                        &m.provedor,
                        !tentativas.is_empty(),
                    ));
                }
                Err(err) => {
                    if !erro_permite_fallback(&err) {
                        return Err(err);
                    }
                    tentativas.push(TentativaVoz {
                        id: m.id.clone(),
                        provedor: m.provedor.clone(),
                        erro: resumir_erro_tentativa(&err, &[&chave]),
                    });
                    ultimo_erro = Some(err);
                }
            }
        }

        return Err(ultimo_erro.unwrap_or_else(|| {
            ErroApi::novo(
                409,
                "voz.chave_ausente",
                "Configure uma chave de API para o provedor de voz de saída.",
                false,
            )
        }));
    }

    if est.tts_provedor == "navegador" {
        return Ok(resposta_tts_navegador(&texto, &est.idioma, vel, &voz, &[]));
    }

    if est.tts_provedor == "no_corppane" {
        let (mime_saida, bytes_audio, nome_no) = falar_via_no(
            srv,
            &ator,
            &est.tts_no_id,
            &est.tts_modelo,
            &voz,
            vel,
            &est.idioma,
            &texto,
        )
        .await?;
        return Ok(resposta_tts_binaria(
            mime_saida,
            bytes_audio,
            &format!("no_corppane:{nome_no}"),
            false,
        ));
    }

    let Some((escopo, enc)) = resolver_chave_tts_para_metodo(
        &est,
        &est.tts_provedor,
        &est.tts_chave_enc,
        est.tts_ignorar_chave_stt,
    ) else {
        return Err(ErroApi::novo(
            409,
            "voz.chave_ausente",
            "Configure uma chave de API para o provedor de voz de saída.",
            false,
        ));
    };
    let chave = abrir_chave_cofre(srv, &escopo, enc)?;
    let (mime_saida, bytes_audio) = falar_via_provedor(
        &est.tts_provedor,
        &est.tts_modelo,
        &chave,
        &texto,
        &voz,
        vel,
    )
    .await?;

    Ok(resposta_tts_binaria(
        mime_saida,
        bytes_audio,
        &est.tts_provedor,
        false,
    ))
}

async fn falar_via_provedor(
    provedor: &str,
    modelo: &str,
    chave: &str,
    texto: &str,
    voz: &str,
    velocidade: f64,
) -> Result<(&'static str, Vec<u8>), ErroApi> {
    let tr = obter_transporte();
    match provedor {
        "elevenlabs" => {
            let voice_id = if voz.is_empty() {
                "EXAVITQu4vr4xnSDxMaL"
            } else {
                voz
            };
            let mod_id = if modelo.trim().is_empty() {
                "eleven_flash_v2_5"
            } else {
                modelo.trim()
            };
            let url = format!("https://api.elevenlabs.io/v1/text-to-speech/{voice_id}");
            let carga = json!({
                "text": texto,
                "model_id": mod_id,
                "voice_settings": {
                    "stability": 0.5,
                    "similarity_boost": 0.75,
                    "speed": velocidade
                }
            });
            let resp = tr
                .enviar(
                    "POST",
                    &url,
                    "application/json",
                    vec![
                        ("xi-api-key".to_owned(), chave.to_owned()),
                        ("Accept".to_owned(), "audio/mpeg".to_owned()),
                    ],
                    carga.to_string().into_bytes(),
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                let _ = parse_json_ou_erro(&resp, "ElevenLabs TTS")?;
            }
            Ok(("audio/mpeg", resp.corpo))
        }
        "openai" => {
            let mod_id = if modelo.trim().is_empty() {
                "gpt-4o-mini-tts"
            } else {
                modelo.trim()
            };
            let voice = if voz.is_empty() { "alloy" } else { voz };
            let carga = json!({
                "model": mod_id,
                "input": texto,
                "voice": voice,
                "speed": velocidade,
                "response_format": "mp3"
            });
            let resp = tr
                .enviar(
                    "POST",
                    "https://api.openai.com/v1/audio/speech",
                    "application/json",
                    vec![("Authorization".to_owned(), format!("Bearer {chave}"))],
                    carga.to_string().into_bytes(),
                )
                .await?;
            if !(200..300).contains(&resp.status) {
                let _ = parse_json_ou_erro(&resp, "OpenAI TTS")?;
            }
            Ok(("audio/mpeg", resp.corpo))
        }
        "gemini" => {
            let mod_id = if modelo.trim().is_empty() {
                "gemini-2.5-flash-preview-tts"
            } else {
                modelo.trim()
            };
            let voice = if voz.is_empty() { "Kore" } else { voz };
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{mod_id}:generateContent"
            );
            let carga = json!({
                "contents": [{ "parts": [{ "text": texto }] }],
                "generationConfig": {
                    "responseModalities": ["AUDIO"],
                    "speechConfig": {
                        "voiceConfig": {
                            "prebuiltVoiceConfig": { "voiceName": voice }
                        }
                    }
                }
            });
            let resp = tr
                .enviar(
                    "POST",
                    &url,
                    "application/json",
                    vec![("x-goog-api-key".to_owned(), chave.to_owned())],
                    carga.to_string().into_bytes(),
                )
                .await?;
            let j = parse_json_ou_erro(&resp, "Gemini TTS")?;
            let b64 = j
                .pointer("/candidates/0/content/parts/0/inlineData/data")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErroApi::novo(
                        502,
                        "voz.resposta_invalida",
                        "Gemini não devolveu áudio inlineData.",
                        true,
                    )
                })?;
            let mime = j
                .pointer("/candidates/0/content/parts/0/inlineData/mimeType")
                .and_then(Value::as_str)
                .unwrap_or("audio/wav");
            let mime_saida = if mime.contains("mpeg") || mime.contains("mp3") {
                "audio/mpeg"
            } else if mime.contains("ogg") {
                "audio/ogg"
            } else {
                "audio/wav"
            };
            let audio_bytes = STANDARD.decode(b64.as_bytes()).map_err(|_| {
                ErroApi::novo(
                    502,
                    "voz.resposta_invalida",
                    "Base64 de áudio inválido.",
                    true,
                )
            })?;
            Ok((mime_saida, audio_bytes))
        }
        _ => Err(campo_invalido("Provedor de leitura não suportado.")),
    }
}
