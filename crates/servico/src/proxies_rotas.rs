//! Gerenciamento de proxies conectados, sondas de saúde/IP e uso pelos agentes.
//!
//! - Persistência SQLite em `nucleo.db` (`proxies_conectados` + `proxies_usos_hist`, migração 112).
//! - Senha de autenticação do proxy cifrada no Cofre v2 (`EscopoCofre::Personalizado("proxies")`),
//!   jamais retornada pelas rotas HTTP nem exposta aos agentes.
//! - Protocolos suportados para saída: `socks5h`, `socks5`, `http` e `https` (TLS via `rustls`).
//! - Toda requisição de destino e toda abertura de túnel pelo agente passa por validação SSRF R12
//!   (`nucleo_fundacao::ssrf`), bloqueando loopback, privados, CGNAT, link-local e metadados.
//! - Túnel loopback efêmero (`127.0.0.1:0`) expõe HTTP proxy local sem senha para processos/CLIs
//!   dos agentes, injetando credenciais upstream apenas em memória no `servico`.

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
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use base64::Engine as _;
use futures_util::future::join_all;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_fundacao::ssrf::{
    EsquemaHttp, ResolvedorDns, ResolvedorSistema, host_interno, ip_privado_ou_reservado,
    validar_url_sintaxe,
};
use nucleo_navegadores::c7::repositorio::AtorC7;
use nucleo_segredo::{Segredo, tapar};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::api::ErroApi;
use crate::banco::NOS;
use crate::c7_conexoes::{quem, quem_mutacao};
use crate::canal::No;
use crate::i2_comum::{agora_ms, exigir_chave_idempotencia, json_corpo};
use crate::nucleo::{NucleoDominio, ok_json, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar};

/// Lista fechada das 14 rotas `/api/v1/conexoes/proxies*`.
pub const ROTAS_PROXIES: &[(&str, &str)] = &[
    ("GET", "/api/v1/conexoes/proxies"),
    ("POST", "/api/v1/conexoes/proxies"),
    ("POST", "/api/v1/conexoes/proxies/exportar"),
    ("PATCH", "/api/v1/conexoes/proxies/{id}"),
    ("DELETE", "/api/v1/conexoes/proxies/{id}"),
    ("POST", "/api/v1/conexoes/proxies/{id}/credenciais"),
    ("POST", "/api/v1/conexoes/proxies/{id}/testar"),
    ("POST", "/api/v1/conexoes/proxies/testar-todos"),
    ("DELETE", "/api/v1/conexoes/proxies/tuneis/{tunel_id}"),
    ("GET", "/api/v1/conexoes/proxies/provedores"),
    ("POST", "/api/v1/conexoes/proxies/provedores"),
    ("PATCH", "/api/v1/conexoes/proxies/provedores/{id}"),
    ("DELETE", "/api/v1/conexoes/proxies/provedores/{id}"),
    ("POST", "/api/v1/conexoes/proxies/provedores/{id}/sincronizar"),
];

const ESCOPO_COFRE_PROXIES: &str = "proxies";
const URL_SONDA_PADRAO: &str = "https://api.ipify.org?format=json";
const USER_AGENT_PROXY: &str = "CorpPane-Proxy/1.0";
const TIMEOUT_CONECTAR_PROXY_MS: u64 = 10_000;
/// Quantos IPs já validados do destino uma abertura de túnel tenta, no máximo.
const MAX_IPS_DESTINO_POR_TUNEL: usize = 3;
/// Com menos prazo restante do que isto, não vale abrir outra conexão ao proxy para tentar outro IP.
const PRAZO_MIN_OUTRO_IP_MS: u64 = 500;
const TIMEOUT_SONDA_MANUAL_MS: u64 = 12_000;
const TIMEOUT_SONDA_AUTO_MS: u64 = 4_000;
const TIMEOUT_REQ_PADRAO_MS: u64 = 15_000;
const TIMEOUT_REQ_MAX_MS: u64 = 30_000;
const MAX_BYTES_REQ_PADRAO: usize = 128 * 1024;
const MAX_BYTES_REQ_TETO: usize = 256 * 1024;
const MAX_BYTES_SONDA: usize = 16 * 1024;
const MAX_CABECALHOS_HTTP: usize = 64 * 1024;
const MAX_REDIRECTS_PROXY: usize = 3;
const INTERVALO_SONDA_AUTO_S: i64 = 300;
const MAX_SONDAS_POR_VOLTA: usize = 4;
const MAX_TUNEIS_ATIVOS: usize = 8;
const TTL_TUNEL_MIN_S: i64 = 60;
const TTL_TUNEL_MAX_S: i64 = 1_800;
const TTL_TUNEL_PADRAO_S: i64 = 300;
const RETENC_HIST_MAX_LINHAS: i64 = 500;
const RETENC_HIST_DIAS_S: i64 = 30 * 24 * 3600;
const MAX_CONEXOES_POR_TUNEL: usize = 16;

/// Vínculo tardio ao `Srv` (preenchido uma vez em `montar_app`).
pub type VinculoSrv = Arc<OnceLock<Weak<Srv>>>;

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/conexoes/proxies",
            get(listar_rota).post(criar_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/exportar",
            post(exportar_proxies_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/testar-todos",
            post(testar_todos_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/provedores",
            get(crate::proxies_provedores::listar_provedores_rota)
                .post(crate::proxies_provedores::criar_provedor_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/provedores/{id}",
            patch(crate::proxies_provedores::atualizar_provedor_rota)
                .delete(crate::proxies_provedores::remover_provedor_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/provedores/{id}/sincronizar",
            post(crate::proxies_provedores::sincronizar_provedor_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/tuneis/{tunel_id}",
            delete(fechar_tunel_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/{id}",
            patch(atualizar_rota).delete(remover_rota),
        )
        .route(
            "/api/v1/conexoes/proxies/{id}/credenciais",
            post(credenciais_proxy_rota),
        )
        .route("/api/v1/conexoes/proxies/{id}/testar", post(testar_um_rota))
}

// ------------------------------------------------------------------ tipos & validação

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocoloProxy {
    Socks5h,
    Socks5,
    Http,
    Https,
}

impl ProtocoloProxy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Socks5h => "socks5h",
            Self::Socks5 => "socks5",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "socks5h" => Some(Self::Socks5h),
            "socks5" => Some(Self::Socks5),
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemProxy {
    Manual,
    Vps,
    Warp,
    NoPc,
    Provedor,
}

impl OrigemProxy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Vps => "vps",
            Self::Warp => "warp",
            Self::NoPc => "no_pc",
            Self::Provedor => "provedor",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Some(Self::Manual),
            "vps" => Some(Self::Vps),
            "warp" => Some(Self::Warp),
            "no_pc" => Some(Self::NoPc),
            "provedor" => Some(Self::Provedor),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RegistroProxy {
    pub(crate) id: String,
    pub(crate) slug: String,
    nome: String,
    protocolo: ProtocoloProxy,
    host: String,
    porta: u16,
    usuario: Option<String>,
    senha_cifrada: Option<String>,
    origem: OrigemProxy,
    regiao: Option<String>,
    pais: Option<String>,
    notas: Option<String>,
    pub(crate) habilitado: bool,
    permitir_agentes: bool,
    padrao: bool,
    estado: String,
    ultimo_ip_saida: Option<String>,
    ultima_latencia_ms: Option<i64>,
    ultimo_erro: Option<String>,
    falhas_seguidas: i64,
    total_usos: i64,
    total_falhas: i64,
    ultima_sonda_em: Option<i64>,
    ultimo_uso_em: Option<i64>,
    criado_por: String,
    criado_em: i64,
    atualizado_em: i64,
}

impl RegistroProxy {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Result<Self, ErroApi> {
        let col = |n: &str| {
            r.try_get::<String, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_conectados.{n}: {e}")))
        };
        let col_opt = |n: &str| {
            r.try_get::<Option<String>, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_conectados.{n}: {e}")))
        };
        let col_i64 = |n: &str| {
            r.try_get::<i64, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_conectados.{n}: {e}")))
        };
        let col_i64_opt = |n: &str| {
            r.try_get::<Option<i64>, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_conectados.{n}: {e}")))
        };
        let proto_raw = col("protocolo")?;
        let protocolo = ProtocoloProxy::parse(&proto_raw).unwrap_or(ProtocoloProxy::Socks5h);
        let orig_raw = col("origem")?;
        let origem = OrigemProxy::parse(&orig_raw).unwrap_or(OrigemProxy::Manual);
        let porta_i64 = col_i64("porta")?;
        let porta = u16::try_from(porta_i64).unwrap_or(1080);
        Ok(Self {
            id: col("id")?,
            slug: col("slug")?,
            nome: col("nome")?,
            protocolo,
            host: col("host")?,
            porta,
            usuario: col_opt("usuario")?,
            senha_cifrada: col_opt("senha_cifrada")?,
            origem,
            regiao: col_opt("regiao")?,
            pais: col_opt("pais")?,
            notas: col_opt("notas")?,
            habilitado: col_i64("habilitado")? != 0,
            permitir_agentes: col_i64("permitir_agentes")? != 0,
            padrao: col_i64("padrao")? != 0,
            estado: col("estado")?,
            ultimo_ip_saida: col_opt("ultimo_ip_saida")?,
            ultima_latencia_ms: col_i64_opt("ultima_latencia_ms")?,
            ultimo_erro: col_opt("ultimo_erro")?,
            falhas_seguidas: col_i64("falhas_seguidas")?,
            total_usos: col_i64("total_usos")?,
            total_falhas: col_i64("total_falhas")?,
            ultima_sonda_em: col_i64_opt("ultima_sonda_em")?,
            ultimo_uso_em: col_i64_opt("ultimo_uso_em")?,
            criado_por: col("criado_por")?,
            criado_em: col_i64("criado_em")?,
            atualizado_em: col_i64("atualizado_em")?,
        })
    }

    fn json_tela(&self, admin: bool) -> Value {
        let ultimo_erro = if admin {
            self.ultimo_erro.clone()
        } else {
            self.ultimo_erro.as_deref().map(|e| {
                sanitizar_erro_externo(e, Some((&self.host, self.porta)), self.usuario.as_deref())
            })
        };
        let mut o = json!({
            "id": self.id,
            "slug": self.slug,
            "nome": self.nome,
            "protocolo": self.protocolo.as_str(),
            "origem": self.origem.as_str(),
            "regiao": self.regiao,
            "pais": self.pais,
            "notas": self.notas,
            "habilitado": self.habilitado,
            "permitir_agentes": self.permitir_agentes,
            "padrao": self.padrao,
            "estado": self.estado,
            "tem_auth": self.usuario.is_some() || self.senha_cifrada.is_some(),
            "tem_senha": self.senha_cifrada.is_some(),
            "ultimo_ip_saida": self.ultimo_ip_saida,
            "ultima_latencia_ms": self.ultima_latencia_ms,
            "ultimo_erro": ultimo_erro,
            "falhas_seguidas": self.falhas_seguidas,
            "total_usos": self.total_usos,
            "total_falhas": self.total_falhas,
            "ultima_sonda_em": self.ultima_sonda_em,
            "ultimo_uso_em": self.ultimo_uso_em,
            "criado_por": self.criado_por,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
        });
        if admin {
            if let Some(m) = o.as_object_mut() {
                m.insert("host".to_owned(), json!(self.host));
                m.insert("porta".to_owned(), json!(self.porta));
                m.insert("usuario".to_owned(), json!(self.usuario));
            }
        } else if let Some(m) = o.as_object_mut() {
            m.insert("host".to_owned(), Value::Null);
            m.insert("porta".to_owned(), Value::Null);
            m.insert("usuario".to_owned(), Value::Null);
        }
        o
    }

    fn json_agente(&self) -> Value {
        let ultimo_erro = self.ultimo_erro.as_deref().map(|e| {
            sanitizar_erro_externo(e, Some((&self.host, self.porta)), self.usuario.as_deref())
        });
        json!({
            "id": self.id,
            "slug": self.slug,
            "nome": self.nome,
            "protocolo": self.protocolo.as_str(),
            "origem": self.origem.as_str(),
            "regiao": self.regiao,
            "pais": self.pais,
            "habilitado": self.habilitado,
            "permitir_agentes": self.permitir_agentes,
            "padrao": self.padrao,
            "estado": self.estado,
            "tem_auth": self.usuario.is_some() || self.senha_cifrada.is_some(),
            "ultimo_ip_saida": self.ultimo_ip_saida,
            "ultima_latencia_ms": self.ultima_latencia_ms,
            "ultimo_erro": ultimo_erro,
            "falhas_seguidas": self.falhas_seguidas,
            "total_usos": self.total_usos,
            "ultima_sonda_em": self.ultima_sonda_em,
            "notas": self.notas,
        })
    }

    fn decifrar_auth(&self, nucleo: &NucleoDominio) -> Result<Option<(String, Segredo)>, String> {
        match (&self.usuario, &self.senha_cifrada) {
            (None, None) => Ok(None),
            (Some(u), None) => Ok(Some((u.clone(), Segredo::default()))),
            (u_opt, Some(cifrada)) => {
                let aberto = nucleo
                    .cofre
                    .abrir_no_escopo(&escopo_proxies(), cifrada)
                    .ok_or_else(|| {
                        "Credencial cifrada do proxy indisponível no cofre (verifique a chave mestra)."
                            .to_owned()
                    })?;
                Ok(Some((
                    u_opt.clone().unwrap_or_default(),
                    Segredo::from(aberto),
                )))
            }
        }
    }
}

pub(crate) fn escopo_proxies() -> EscopoCofre {
    EscopoCofre::Personalizado {
        escopo: ESCOPO_COFRE_PROXIES.to_owned(),
        id: "global".to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlProxyParseada {
    pub protocolo: ProtocoloProxy,
    pub host: String,
    pub porta: u16,
    pub usuario: Option<String>,
    pub senha: Option<String>,
}

/// Faz o parse estrito de `protocolo://[usuario[:senha]@]host:porta` (suporta IPv6 `[::1]:porta`).
pub fn parsear_url_proxy(bruta: &str) -> Result<UrlProxyParseada, String> {
    let limpa = bruta.trim();
    if limpa.is_empty() || limpa.len() > 512 {
        return Err("URL do proxy vazia ou longa demais.".to_owned());
    }
    if limpa.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL do proxy contém caracteres de controle.".to_owned());
    }
    let (esquema, resto) = limpa.split_once("://").ok_or_else(|| {
        "URL do proxy precisa começar com socks5h://, socks5://, http:// ou https://.".to_owned()
    })?;
    let protocolo = ProtocoloProxy::parse(esquema)
        .ok_or_else(|| "Protocolo do proxy deve ser socks5h, socks5, http ou https.".to_owned())?;
    let sem_caminho = resto.split(['/', '?', '#']).next().unwrap_or(resto);
    let (auth_opt, host_porta) = match sem_caminho.rsplit_once('@') {
        Some((auth, hp)) => (Some(auth), hp),
        None => (None, sem_caminho),
    };
    let (usuario, senha) = match auth_opt {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (
                Some(u.trim().to_owned()).filter(|x| !x.is_empty()),
                Some(p.to_owned()).filter(|x| !x.is_empty()),
            ),
            None => (Some(a.trim().to_owned()).filter(|x| !x.is_empty()), None),
        },
        None => (None, None),
    };
    let (host, porta) = if let Some(sem_colchete) = host_porta.strip_prefix('[') {
        let (h, depois) = sem_colchete
            .split_once(']')
            .ok_or_else(|| "Host IPv6 do proxy malformado.".to_owned())?;
        let p = depois
            .strip_prefix(':')
            .ok_or_else(|| "Informe a porta após o host IPv6 (ex.: [::1]:1080).".to_owned())?
            .parse::<u16>()
            .map_err(|_| "Porta do proxy inválida (1..=65535).".to_owned())?;
        (h.to_owned(), p)
    } else {
        let (h, p_str) = host_porta
            .rsplit_once(':')
            .ok_or_else(|| "Informe host:porta no proxy (ex.: 198.51.100.10:1080).".to_owned())?;
        let p = p_str
            .parse::<u16>()
            .map_err(|_| "Porta do proxy inválida (1..=65535).".to_owned())?;
        (h.to_owned(), p)
    };
    let host_limpo = validar_host_proxy(&host)?;
    if porta == 0 {
        return Err("Porta do proxy deve ficar entre 1 e 65535.".to_owned());
    }
    Ok(UrlProxyParseada {
        protocolo,
        host: host_limpo,
        porta,
        usuario,
        senha,
    })
}

pub(crate) fn validar_slug_proxy(s: &str) -> Result<String, ErroApi> {
    let limpo = s.trim().to_ascii_lowercase();
    let len = limpo.len();
    if !(2..=48).contains(&len) {
        return Err(ErroApi::invalido(
            "Slug do proxy deve ter entre 2 e 48 caracteres.",
        ));
    }
    let bytes = limpo.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(ErroApi::invalido(
            "Slug do proxy deve começar com letra minúscula ou dígito.",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(ErroApi::invalido("Slug do proxy aceita apenas [a-z0-9-_]."));
    }
    Ok(limpo)
}

fn gerar_slug_de_nome(nome: &str) -> String {
    let mut out = String::new();
    let mut traco = false;
    for c in nome.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            traco = false;
        } else if !out.is_empty() && !traco {
            out.push('-');
            traco = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() < 2 {
        "proxy".to_owned()
    } else {
        out
    }
}

pub(crate) fn validar_host_proxy(h: &str) -> Result<String, String> {
    let limpo = h.trim().trim_start_matches('[').trim_end_matches(']');
    if limpo.is_empty() || limpo.len() > 253 {
        return Err("Host do proxy inválido (1..253 caracteres).".to_owned());
    }
    if limpo
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err("Host do proxy contém caracteres inválidos.".to_owned());
    }
    Ok(limpo.to_ascii_lowercase())
}

fn validar_texto_opc(
    v: Option<String>,
    max: usize,
    campo: &str,
) -> Result<Option<String>, ErroApi> {
    let Some(t) = v else {
        return Ok(None);
    };
    let limpo = t.trim().to_owned();
    if limpo.is_empty() {
        return Ok(None);
    }
    if limpo.chars().any(|c| c < ' ' && c != '\n') {
        return Err(ErroApi::invalido(&format!(
            "{campo} contém caracteres de controle inválidos."
        )));
    }
    if limpo.chars().count() > max {
        return Err(ErroApi::invalido(&format!(
            "{campo} excede {max} caracteres."
        )));
    }
    Ok(Some(limpo))
}

fn validar_pais_opc(v: Option<String>) -> Result<Option<String>, ErroApi> {
    let Some(t) = v else {
        return Ok(None);
    };
    let limpo = t.trim().to_ascii_uppercase();
    if limpo.is_empty() {
        return Ok(None);
    }
    if limpo.len() != 2 || !limpo.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ErroApi::invalido(
            "País deve ser um código ISO-2 com 2 letras (ex.: BR, US).",
        ));
    }
    Ok(Some(limpo))
}

pub(crate) fn gerar_id_hex(prefixo: &str, bytes_aleat: usize) -> Result<String, ErroApi> {
    let mut buf = vec![0u8; bytes_aleat];
    getrandom::fill(&mut buf)
        .map_err(|e| ErroApi::interno(&format!("Falha de entropia ao gerar id de proxy: {e}")))?;
    let mut hex = String::with_capacity(prefixo.len() + bytes_aleat * 2);
    hex.push_str(prefixo);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub(crate) fn agora_s() -> i64 {
    agora_ms() / 1000
}

pub(crate) fn url_sonda_efetiva() -> String {
    if let Ok(v) = std::env::var("CORPPANE_PROXY_URL_SONDA") {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_owned();
        }
    }
    URL_SONDA_PADRAO.to_owned()
}

// ------------------------------------------------------------------ túneis & estado em RAM

trait FluxoTcp: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FluxoTcp for T {}
type FluxoBox = Box<dyn FluxoTcp>;

struct TunelProxyAtivo {
    id: String,
    proxy_id: String,
    proxy_slug: String,
    protocolo: ProtocoloProxy,
    porta_local: u16,
    ator: String,
    conversa_id: Option<i64>,
    token_externo_id: Option<String>,
    criado_em: i64,
    expira_em: i64,
    fechar_tx: watch::Sender<bool>,
    tarefa: JoinHandle<()>,
}

impl TunelProxyAtivo {
    fn json_info(&self) -> Value {
        let addr = format!("http://127.0.0.1:{}", self.porta_local);
        json!({
            "tunel_id": self.id,
            "proxy_id": self.proxy_id,
            "proxy_slug": self.proxy_slug,
            "protocolo_upstream": self.protocolo.as_str(),
            "porta_local": self.porta_local,
            "proxy_url": addr,
            "env": {
                "HTTP_PROXY": addr,
                "HTTPS_PROXY": addr,
                "ALL_PROXY": addr,
            },
            "conversa_id": self.conversa_id,
            "criado_em": self.criado_em,
            "expira_em": self.expira_em,
        })
    }

    fn encerrar(&self) {
        let _ = self.fechar_tx.send(true);
        self.tarefa.abort();
    }
}

pub(crate) struct EstadoProxies {
    tuneis: Mutex<HashMap<String, TunelProxyAtivo>>,
    pub(crate) semaforo_sonda: Arc<Semaphore>,
    ultima_manutencao_s: AtomicI64,
}

impl Default for EstadoProxies {
    fn default() -> Self {
        Self {
            tuneis: Mutex::new(HashMap::new()),
            semaforo_sonda: Arc::new(Semaphore::new(MAX_SONDAS_POR_VOLTA)),
            ultima_manutencao_s: AtomicI64::new(0),
        }
    }
}

static ESTADOS: LazyLock<Mutex<HashMap<usize, Arc<EstadoProxies>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn chave_srv(srv: &Srv) -> usize {
    std::ptr::from_ref(srv) as usize
}

pub(crate) fn estado_proxies(srv: &Srv) -> Arc<EstadoProxies> {
    let mut mapa = travar(&ESTADOS);
    Arc::clone(
        mapa.entry(chave_srv(srv))
            .or_insert_with(|| Arc::new(EstadoProxies::default())),
    )
}

/// Inicializa o gerenciador de proxies em `montar_app` (idempotente).
pub fn iniciar(srv: &Arc<Srv>) {
    let _ = estado_proxies(srv);
}

fn encerrar_tuneis_expirados(est: &EstadoProxies, agora: i64) {
    let vencidos: Vec<TunelProxyAtivo> = {
        let mut mapa = travar(&est.tuneis);
        let ids: Vec<String> = mapa
            .iter()
            .filter(|(_, t)| t.expira_em <= agora || *t.fechar_tx.borrow())
            .map(|(k, _)| k.clone())
            .collect();
        ids.into_iter().filter_map(|id| mapa.remove(&id)).collect()
    };
    for t in vencidos {
        t.encerrar();
    }
}

pub(crate) fn encerrar_tuneis_do_proxy(est: &EstadoProxies, proxy_id: &str) {
    let removidos: Vec<TunelProxyAtivo> = {
        let mut mapa = travar(&est.tuneis);
        let ids: Vec<String> = mapa
            .iter()
            .filter(|(_, t)| t.proxy_id == proxy_id)
            .map(|(k, _)| k.clone())
            .collect();
        ids.into_iter().filter_map(|id| mapa.remove(&id)).collect()
    };
    for t in removidos {
        t.encerrar();
    }
}

// ------------------------------------------------------------------ SSRF R12 + cliente TLS

#[derive(Debug, Clone)]
struct DestinoValidado {
    esquema: EsquemaHttp,
    host: String,
    porta: u16,
    caminho_e_query: String,
    ips_resolvidos: Vec<IpAddr>,
    url_exibicao: String,
}

fn validar_destino_tunel_ou_req(
    esquema: EsquemaHttp,
    host_raw: &str,
    porta: u16,
    caminho_e_query: String,
    url_exibicao: String,
    permitir_loopback_teste: bool,
) -> Pin<Box<dyn Future<Output = Result<DestinoValidado, String>> + Send + '_>> {
    Box::pin(async move {
        let host = host_raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.is_empty() || host.len() > 253 {
            return Err("Host de destino inválido.".to_owned());
        }
        if porta == 0 {
            return Err("Porta de destino 0 não é permitida.".to_owned());
        }
        let host_norm = host.to_ascii_lowercase();
        let eh_ip_literal = host_norm.parse::<IpAddr>().ok();

        if !permitir_loopback_teste {
            if host_interno(&host_norm) {
                return Err("Destino interno bloqueado pela política SSRF R12.".to_owned());
            }
            if let Some(ip) = eh_ip_literal {
                if ip_privado_ou_reservado(ip) {
                    return Err(
                        "IP privado ou reservado bloqueado pela política SSRF R12.".to_owned()
                    );
                }
                return Ok(DestinoValidado {
                    esquema,
                    host: host_norm,
                    porta,
                    caminho_e_query,
                    ips_resolvidos: vec![ip],
                    url_exibicao,
                });
            }
            let addrs = ResolvedorSistema
                .resolver(&host_norm, porta)
                .await
                .map_err(|r| r.mensagem)?;
            if addrs.is_empty() {
                return Err(format!(
                    "Não foi possível resolver DNS para \"{host_norm}\"."
                ));
            }
            let mut ips = Vec::new();
            let mut vistos = HashSet::new();
            for sa in addrs {
                if ip_privado_ou_reservado(sa.ip()) {
                    return Err(
                        "O host de destino resolve para endereço privado/bloqueado (SSRF R12)."
                            .to_owned(),
                    );
                }
                if vistos.insert(sa.ip()) {
                    ips.push(sa.ip());
                }
            }
            return Ok(DestinoValidado {
                esquema,
                host: host_norm,
                porta,
                caminho_e_query,
                ips_resolvidos: ips,
                url_exibicao,
            });
        }

        // Modo de teste unitário local (apenas dentro de `#[cfg(test)]`): exige explicitamente loopback.
        let ips = if let Some(ip) = eh_ip_literal {
            vec![ip]
        } else {
            let iter = lookup_host((host_norm.as_str(), porta))
                .await
                .map_err(|e| format!("DNS teste falhou: {e}"))?;
            iter.map(|s| s.ip()).collect()
        };
        Ok(DestinoValidado {
            esquema,
            host: host_norm,
            porta,
            caminho_e_query,
            ips_resolvidos: ips,
            url_exibicao,
        })
    })
}

async fn validar_url_destino_proxy(
    url_str: &str,
    permitir_loopback_teste: bool,
) -> Result<DestinoValidado, String> {
    if !permitir_loopback_teste {
        let v = validar_url_sintaxe(url_str).map_err(|r| r.mensagem)?;
        let caminho = v.url.path();
        let caminho_e_query = match v.url.query() {
            Some(q) => format!("{caminho}?{q}"),
            None => caminho.to_owned(),
        };
        return validar_destino_tunel_ou_req(
            v.esquema,
            &v.host,
            v.porta,
            if caminho_e_query.is_empty() {
                "/".to_owned()
            } else {
                caminho_e_query
            },
            v.url.as_str().to_owned(),
            false,
        )
        .await;
    }

    // Parse simplificado apenas para testes unitários locais em 127.0.0.1.
    let (esq, resto) = url_str
        .trim()
        .split_once("://")
        .ok_or_else(|| "URL inválida".to_owned())?;
    let esquema = match esq.to_ascii_lowercase().as_str() {
        "http" => EsquemaHttp::Http,
        "https" => EsquemaHttp::Https,
        _ => return Err("Esquema inválido".to_owned()),
    };
    let (hp, path) = match resto.find('/') {
        Some(idx) => (&resto[..idx], &resto[idx..]),
        None => (resto, "/"),
    };
    let (host, porta) = if let Some((h, p)) = hp.rsplit_once(':') {
        (
            h,
            p.parse::<u16>().map_err(|_| "Porta inválida".to_owned())?,
        )
    } else {
        (hp, esquema.porta_padrao())
    };
    validar_destino_tunel_ou_req(
        esquema,
        host,
        porta,
        path.to_owned(),
        url_str.trim().to_owned(),
        true,
    )
    .await
}

fn construir_tls_config_sistema() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut raizes = rustls::RootCertStore::empty();
    let mut candidatos: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("SSL_CERT_FILE")
        && !p.trim().is_empty()
    {
        candidatos.push(PathBuf::from(p));
    }
    candidatos.push(PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));
    candidatos.push(PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt"));
    candidatos.push(PathBuf::from("/etc/ssl/cert.pem"));
    let mut carregados = 0usize;
    for arq in candidatos {
        if let Ok(iter) =
            <rustls_pki_types::CertificateDer<'static> as rustls_pki_types::pem::PemObject>::pem_file_iter(&arq)
        {
            for cert in iter.flatten() {
                if raizes.add(cert).is_ok() {
                    carregados += 1;
                }
            }
            if carregados > 0 {
                break;
            }
        }
    }
    if carregados == 0 {
        return Err("Bundle de CAs raiz do sistema indisponível para TLS via proxy.".to_owned());
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| format!("Falha ao configurar TLS cliente: {e}"))?
    .with_root_certificates(raizes)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

static TLS_PADRAO: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

fn tls_config_padrao() -> Result<Arc<rustls::ClientConfig>, String> {
    TLS_PADRAO.get_or_init(construir_tls_config_sistema).clone()
}

// ------------------------------------------------------------------ transporte proxy (SOCKS5/HTTP)

#[derive(Clone)]
struct SpecProxyDial {
    protocolo: ProtocoloProxy,
    host: String,
    porta: u16,
    auth: Option<(String, Segredo)>,
}

/// Por que uma tentativa de túnel até um IP do destino não saiu.
enum FalhaTunel {
    /// O proxy não atendeu, não autenticou ou respondeu torto: outro IP do destino não muda nada.
    Proxy(String),
    /// O proxy atendeu e não chegou a este IP (recusou, caiu ou deixou o prazo passar no CONNECT):
    /// outro IP do mesmo destino pode servir.
    Destino(String),
}

fn cabecalho_proxy_auth(auth: Option<&(String, Segredo)>) -> Option<String> {
    let (user, pass) = auth?;
    if user.is_empty() && pass.is_empty() {
        return None;
    }
    let bruto = format!("{user}:{}", pass.expor());
    let encoded = base64::engine::general_purpose::STANDARD.encode(bruto.as_bytes());
    Some(format!("Basic {encoded}"))
}

async fn conectar_socket_proxy(
    spec: &SpecProxyDial,
    timeout: Duration,
) -> Result<FluxoBox, String> {
    let tcp = tokio::time::timeout(
        timeout,
        TcpStream::connect((spec.host.as_str(), spec.porta)),
    )
    .await
    .map_err(|_| "Timeout ao conectar no proxy.".to_owned())?
    .map_err(|_| "Falha TCP ao conectar no proxy.".to_owned())?;
    let _ = tcp.set_nodelay(true);
    if spec.protocolo == ProtocoloProxy::Https {
        let cfg = tls_config_padrao()?;
        let sni = rustls_pki_types::ServerName::try_from(spec.host.clone())
            .map_err(|_| "Host do proxy HTTPS inválido para SNI.".to_owned())?;
        let tls = tokio::time::timeout(timeout, TlsConnector::from(cfg).connect(sni, tcp))
            .await
            .map_err(|_| "Timeout no handshake TLS com proxy HTTPS.".to_owned())?
            .map_err(|_| "Falha TLS ao conectar no proxy HTTPS.".to_owned())?;
        Ok(Box::new(tls) as FluxoBox)
    } else {
        Ok(Box::new(tcp) as FluxoBox)
    }
}

/// Saudação, autenticação e pedido CONNECT do SOCKS5, as duas fases sob um prazo só. A fase em que
/// a falha acontece diz de quem ela é: até a autenticação, do proxy; do pedido CONNECT em diante,
/// do endereço pedido.
async fn handshake_socks5(
    stream: &mut FluxoBox,
    spec: &SpecProxyDial,
    dest_host: &str,
    dest_ip_opcional: Option<IpAddr>,
    dest_porta: u16,
    timeout: Duration,
) -> Result<(), FalhaTunel> {
    const PRAZO_ESTOURADO: &str = "Timeout durante handshake SOCKS5 com o proxy.";
    let inicio = Instant::now();
    tokio::time::timeout(timeout, async {
        let tem_auth = spec
            .auth
            .as_ref()
            .is_some_and(|(u, p)| !u.is_empty() || !p.is_empty());
        let saudacao: &[u8] = if tem_auth {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        stream
            .write_all(saudacao)
            .await
            .map_err(|e| format!("SOCKS5 envio saudação: {e}"))?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|e| format!("SOCKS5 leitura método: {e}"))?;
        if resp[0] != 0x05 {
            return Err(format!("Resposta SOCKS inválida (versão {}).", resp[0]));
        }
        match resp[1] {
            0x00 => {}
            0x02 => {
                let Some((user, pass)) = &spec.auth else {
                    return Err("Proxy SOCKS5 exige usuário/senha.".to_owned());
                };
                let ub = user.as_bytes();
                let pb = pass.expor().as_bytes();
                if ub.len() > 255 || pb.len() > 255 {
                    return Err("Usuário/senha SOCKS5 excedem 255 bytes.".to_owned());
                }
                let mut pkt = Vec::with_capacity(3 + ub.len() + pb.len());
                pkt.push(0x01);
                pkt.push(ub.len() as u8);
                pkt.extend_from_slice(ub);
                pkt.push(pb.len() as u8);
                pkt.extend_from_slice(pb);
                stream
                    .write_all(&pkt)
                    .await
                    .map_err(|e| format!("SOCKS5 envio auth: {e}"))?;
                let mut r_auth = [0u8; 2];
                stream
                    .read_exact(&mut r_auth)
                    .await
                    .map_err(|e| format!("SOCKS5 leitura auth: {e}"))?;
                if r_auth[1] != 0x00 {
                    return Err("Proxy SOCKS5 recusou usuário/senha.".to_owned());
                }
            }
            0xFF => {
                return Err("Proxy SOCKS5 não aceitou nenhum método de autenticação.".to_owned());
            }
            m => return Err(format!("Proxy SOCKS5 pediu método não suportado ({m:#x}).")),
        }
        Ok(())
    })
    .await
    .map_err(|_| FalhaTunel::Proxy(PRAZO_ESTOURADO.to_owned()))?
    .map_err(FalhaTunel::Proxy)?;

    tokio::time::timeout(timeout.saturating_sub(inicio.elapsed()), async {
        // CONNECT request
        let mut req = Vec::with_capacity(262);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        if let Some(ip) = dest_ip_opcional {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else if let Ok(ip) = dest_host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let db = dest_host.as_bytes();
            if db.is_empty() || db.len() > 255 {
                return Err("Domínio de destino inválido para SOCKS5.".to_owned());
            }
            req.push(0x03);
            req.push(db.len() as u8);
            req.extend_from_slice(db);
        }
        req.extend_from_slice(&dest_porta.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|e| format!("SOCKS5 envio CONNECT: {e}"))?;

        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| format!("SOCKS5 leitura resposta CONNECT: {e}"))?;
        if head[0] != 0x05 {
            return Err("Resposta SOCKS5 CONNECT inválida.".to_owned());
        }
        if head[1] != 0x00 {
            let desc = match head[1] {
                0x01 => "falha geral do proxy",
                0x02 => "conexão bloqueada por regra no proxy",
                0x03 => "rede inacessível pelo proxy",
                0x04 => "destino inacessível pelo proxy",
                0x05 => "conexão recusada pelo destino",
                0x06 => "TTL expirado",
                0x07 => "comando não suportado",
                0x08 => "tipo de endereço não suportado",
                _ => "erro desconhecido",
            };
            return Err(format!("SOCKS5 CONNECT falhou ({desc}, rep={}).", head[1]));
        }
        match head[3] {
            0x01 => {
                let mut b = [0u8; 6];
                stream
                    .read_exact(&mut b)
                    .await
                    .map_err(|e| format!("SOCKS5 BND.ADDR v4: {e}"))?;
            }
            0x04 => {
                let mut b = [0u8; 18];
                stream
                    .read_exact(&mut b)
                    .await
                    .map_err(|e| format!("SOCKS5 BND.ADDR v6: {e}"))?;
            }
            0x03 => {
                let mut len_b = [0u8; 1];
                stream
                    .read_exact(&mut len_b)
                    .await
                    .map_err(|e| format!("SOCKS5 BND.ADDR len: {e}"))?;
                let mut skip = vec![0u8; usize::from(len_b[0]) + 2];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("SOCKS5 BND.ADDR dom: {e}"))?;
            }
            t => return Err(format!("SOCKS5 ATYP de resposta inválido ({t:#x}).")),
        }
        Ok(())
    })
    .await
    .map_err(|_| FalhaTunel::Destino(PRAZO_ESTOURADO.to_owned()))?
    .map_err(FalhaTunel::Destino)
}

async fn ler_ate_fim_cabecalhos(stream: &mut FluxoBox) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let cab = buf[..pos].to_vec();
            let sobra = buf[pos + 4..].to_vec();
            return Ok((cab, sobra));
        }
        if buf.len() >= MAX_CABECALHOS_HTTP {
            return Err("Cabeçalhos HTTP acima de 64 KiB.".to_owned());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("Erro ao ler resposta HTTP: {e}"))?;
        if n == 0 {
            return Err("Conexão encerrada antes do fim dos cabeçalhos HTTP.".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Pede o túnel a um proxy HTTP/HTTPS (`CONNECT ip:porta`). Status fora de 2xx é o proxy recusando
/// o endereço pedido, salvo 401, 407 e 429, em que a recusa é a quem pede.
async fn http_proxy_connect(
    stream: &mut FluxoBox,
    spec: &SpecProxyDial,
    dest_host: &str,
    dest_porta: u16,
    timeout: Duration,
) -> Result<(), FalhaTunel> {
    tokio::time::timeout(timeout, async {
        let autoridade = if dest_host.contains(':') && !dest_host.starts_with('[') {
            format!("[{dest_host}]:{dest_porta}")
        } else {
            format!("{dest_host}:{dest_porta}")
        };
        let mut req = format!(
            "CONNECT {autoridade} HTTP/1.1\r\nHost: {autoridade}\r\nProxy-Connection: Keep-Alive\r\nUser-Agent: {USER_AGENT_PROXY}\r\n"
        );
        if let Some(auth_val) = cabecalho_proxy_auth(spec.auth.as_ref()) {
            req.push_str("Proxy-Authorization: ");
            req.push_str(&auth_val);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.map_err(|e| {
            FalhaTunel::Proxy(format!("Falha ao enviar CONNECT ao proxy HTTP: {e}"))
        })?;
        let (cab, _sobra) = ler_ate_fim_cabecalhos(stream)
            .await
            .map_err(FalhaTunel::Proxy)?;
        let texto = String::from_utf8_lossy(&cab);
        let primeira = texto.split("\r\n").next().unwrap_or("");
        let mut partes = primeira.split_whitespace();
        let _proto = partes.next().unwrap_or("");
        let status: u16 = partes
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                FalhaTunel::Proxy(
                    "Proxy HTTP devolveu linha de status inválida no CONNECT.".to_owned(),
                )
            })?;
        if !(200..300).contains(&status) {
            let msg = format!("Proxy HTTP recusou túnel CONNECT (HTTP {status}).");
            return Err(if matches!(status, 401 | 407 | 429) {
                FalhaTunel::Proxy(msg)
            } else {
                FalhaTunel::Destino(msg)
            });
        }
        Ok(())
    })
    .await
    .map_err(|_| FalhaTunel::Destino("Timeout no CONNECT via proxy HTTP.".to_owned()))?
}

fn formatar_ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn formatar_ip_hp(ip: IpAddr, porta: u16, esquema: EsquemaHttp) -> String {
    let h = formatar_ip_host(ip);
    if porta == esquema.porta_padrao() {
        h
    } else {
        format!("{h}:{porta}")
    }
}

/// Ordem em que os IPs já validados do destino são tentados, até `MAX_IPS_DESTINO_POR_TUNEL`: o
/// primeiro que o resolvedor entregou; depois o primeiro da outra família (proxy sem saída IPv6,
/// ou sem IPv4, falha na família inteira); e, das duas famílias em diante, os IPv4 antes dos IPv6,
/// porque saída IPv4 quase todo proxy tem.
fn ordem_ips_destino(dest_ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut ordem: Vec<IpAddr> = Vec::with_capacity(MAX_IPS_DESTINO_POR_TUNEL);
    let Some(primeiro) = dest_ips.first().copied() else {
        return ordem;
    };
    let outra_familia = dest_ips
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4() != primeiro.is_ipv4());
    let so_v4 = dest_ips.iter().copied().filter(IpAddr::is_ipv4);
    let so_v6 = dest_ips.iter().copied().filter(IpAddr::is_ipv6);
    let candidatos = std::iter::once(primeiro)
        .chain(outra_familia)
        .chain(so_v4)
        .chain(so_v6);
    for ip in candidatos {
        if ordem.len() >= MAX_IPS_DESTINO_POR_TUNEL {
            break;
        }
        if !ordem.contains(&ip) {
            ordem.push(ip);
        }
    }
    ordem
}

/// Uma conexão nova ao proxy e o pedido de túnel até um IP do destino.
async fn tentar_tunel_ate_ip(
    spec: &SpecProxyDial,
    dest_host: &str,
    ip: IpAddr,
    dest_porta: u16,
    timeout: Duration,
) -> Result<FluxoBox, FalhaTunel> {
    let mut stream = conectar_socket_proxy(spec, timeout)
        .await
        .map_err(FalhaTunel::Proxy)?;
    match spec.protocolo {
        ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5 => {
            handshake_socks5(&mut stream, spec, dest_host, Some(ip), dest_porta, timeout).await?;
        }
        ProtocoloProxy::Http | ProtocoloProxy::Https => {
            let ip_fmt = formatar_ip_host(ip);
            http_proxy_connect(&mut stream, spec, &ip_fmt, dest_porta, timeout).await?;
        }
    }
    Ok(stream)
}

/// Abre o túnel até o destino pelo proxy, sempre por IP já validado (o proxy nunca resolve nome).
///
/// Quando o proxy responde que não chegou ao primeiro IP, tenta os outros que o resolvedor deu,
/// na ordem de `ordem_ips_destino`: é o caso do destino com IPv6 pedido a um proxy sem saída IPv6.
/// Falha do próprio proxy (conexão, TLS, senha) encerra na hora, sem repetir. A primeira tentativa
/// tem o prazo inteiro, como sempre teve; as seguintes gastam só o que sobrou dele, para o pior
/// caso de uma abertura de túnel não crescer.
///
/// HTTP em claro por proxy HTTP/HTTPS não passa por aqui (vai em URI absoluta com o primeiro IP):
/// lá a falha do proxy em alcançar o IP chega como resposta HTTP, igual à de um destino com erro,
/// e por isso não há segunda tentativa.
async fn conectar_tunel_via_proxy(
    spec: &SpecProxyDial,
    dest_host: &str,
    dest_ips: &[IpAddr],
    dest_porta: u16,
    timeout: Duration,
) -> Result<FluxoBox, String> {
    let inicio = Instant::now();
    let mut ultima_recusa: Option<String> = None;
    let mut recusados = 0usize;
    for ip in ordem_ips_destino(dest_ips) {
        let prazo = if recusados == 0 {
            timeout
        } else {
            timeout.saturating_sub(inicio.elapsed())
        };
        if recusados > 0 && prazo < Duration::from_millis(PRAZO_MIN_OUTRO_IP_MS) {
            break;
        }
        match tentar_tunel_ate_ip(spec, dest_host, ip, dest_porta, prazo).await {
            Ok(stream) => return Ok(stream),
            Err(FalhaTunel::Destino(e)) => {
                ultima_recusa = Some(e);
                recusados += 1;
            }
            // Se um IP já foi recusado, o erro dele explica mais do que a queda do proxy numa
            // tentativa extra de prazo curto.
            Err(FalhaTunel::Proxy(e)) if ultima_recusa.is_none() => return Err(e),
            Err(FalhaTunel::Proxy(_)) => break,
        }
    }
    match ultima_recusa {
        None => Err("Sem IP resolvido para destino do proxy.".to_owned()),
        Some(e) if recusados > 1 => Err(format!(
            "{e} Foram tentados {recusados} endereços do destino."
        )),
        Some(e) => Err(e),
    }
}

#[derive(Debug, Clone)]
struct RespostaHttpProxy {
    url_final: String,
    status: u16,
    content_type: String,
    corpo: Vec<u8>,
    truncado: bool,
}

struct EnvHttp1<'a> {
    metodo: &'a str,
    target_uri: &'a str,
    host_header: &'a str,
    proxy_auth_hdr: Option<&'a str>,
    cabecalhos: &'a [(String, String)],
    corpo: Option<&'a str>,
    max_bytes: usize,
    timeout: Duration,
}

async fn enviar_e_ler_http1(
    stream: &mut FluxoBox,
    env: EnvHttp1<'_>,
) -> Result<(u16, Option<String>, String, Vec<u8>, bool), String> {
    let EnvHttp1 {
        metodo,
        target_uri,
        host_header,
        proxy_auth_hdr,
        cabecalhos,
        corpo,
        max_bytes,
        timeout,
    } = env;
    tokio::time::timeout(timeout, async {
        let mut req = format!("{metodo} {target_uri} HTTP/1.1\r\nHost: {host_header}\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: {USER_AGENT_PROXY}\r\n");
        if let Some(auth) = proxy_auth_hdr {
            req.push_str("Proxy-Authorization: ");
            req.push_str(auth);
            req.push_str("\r\n");
        }
        let mut tem_ct = false;
        for (k, v) in cabecalhos {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host"
                    | "connection"
                    | "proxy-connection"
                    | "proxy-authorization"
                    | "content-length"
                    | "transfer-encoding"
                    | "accept-encoding"
            ) {
                continue;
            }
            if kl == "content-type" {
                tem_ct = true;
            }
            if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
                continue;
            }
            req.push_str(k.trim());
            req.push_str(": ");
            req.push_str(v.trim());
            req.push_str("\r\n");
        }
        if let Some(c) = corpo {
            if !tem_ct {
                req.push_str("Content-Type: application/json\r\n");
            }
            req.push_str(&format!("Content-Length: {}\r\n", c.len()));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Erro ao enviar requisição via proxy: {e}"))?;
        if let Some(c) = corpo {
            stream
                .write_all(c.as_bytes())
                .await
                .map_err(|e| format!("Erro ao enviar corpo via proxy: {e}"))?;
        }

        let (cab_bytes, mut sobra) = ler_ate_fim_cabecalhos(stream).await?;
        let cab_txt = std::str::from_utf8(&cab_bytes)
            .map_err(|_| "Cabeçalhos HTTP de resposta inválidos (não UTF-8).".to_owned())?;
        let mut linhas = cab_txt.split("\r\n");
        let status_line = linhas.next().unwrap_or("");
        let mut partes = status_line.split_whitespace();
        let _ver = partes
            .next()
            .filter(|v| v.starts_with("HTTP/1."))
            .ok_or_else(|| "Resposta com protocolo HTTP inválido.".to_owned())?;
        let status: u16 = partes
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "Código de status HTTP inválido.".to_owned())?;

        let mut location = None;
        let mut content_type = "text/plain".to_owned();
        let mut chunked = false;
        let mut content_length: Option<usize> = None;

        for l in linhas {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "location" => location = Some(val.to_owned()),
                "content-type" => {
                    if let Some(m) = val.split(';').next()
                        && !m.trim().is_empty()
                    {
                        content_type = m.trim().to_ascii_lowercase();
                    }
                }
                "content-length" => {
                    content_length = val.parse::<usize>().ok();
                }
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }

        if metodo.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            return Ok((status, location, content_type, Vec::new(), false));
        }

        let mut raw_body = Vec::new();
        let mut truncado = false;
        let teto_bruto = max_bytes.saturating_add(1);
        let pegar = sobra.len().min(teto_bruto);
        raw_body.extend_from_slice(&sobra[..pegar]);
        drop(std::mem::take(&mut sobra));

        let mut buf = [0u8; 4096];
        let alvo_leitura = match (chunked, content_length) {
            (false, Some(cl)) => cl.min(teto_bruto),
            _ => teto_bruto,
        };
        while raw_body.len() < alvo_leitura {
            let falta = alvo_leitura - raw_body.len();
            let limite_buf = falta.min(buf.len());
            let n = stream
                .read(&mut buf[..limite_buf])
                .await
                .map_err(|e| format!("Erro ao ler corpo via proxy: {e}"))?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&buf[..n]);
        }

        let mut decodificado = if chunked {
            decodificar_chunked_tolerante(&raw_body, max_bytes)
        } else {
            raw_body
        };
        if decodificado.len() > max_bytes {
            decodificado.truncate(max_bytes);
            truncado = true;
        }
        Ok((status, location, content_type, decodificado, truncado))
    })
    .await
    .map_err(|_| "Timeout aguardando resposta via proxy.".to_owned())?
}

fn decodificar_chunked_tolerante(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() && out.len() < max_bytes {
        let Some(rel_end) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[idx..idx + rel_end]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(tam) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        idx += rel_end + 2;
        if tam == 0 {
            break;
        }
        let disp = raw.len().saturating_sub(idx);
        let pegar = tam.min(disp).min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&raw[idx..idx + pegar]);
        idx = idx.saturating_add(tam).saturating_add(2);
    }
    out
}

struct PedidoProxy<'a> {
    url_inicial: &'a str,
    metodo: &'a str,
    cabecalhos: &'a [(String, String)],
    corpo: Option<&'a str>,
    max_bytes: usize,
    timeout: Duration,
    permitir_loopback_teste: bool,
}

async fn requisitar_via_proxy(
    spec: &SpecProxyDial,
    pedido: PedidoProxy<'_>,
) -> Result<RespostaHttpProxy, String> {
    let PedidoProxy {
        url_inicial,
        metodo,
        cabecalhos,
        corpo,
        max_bytes,
        timeout,
        permitir_loopback_teste,
    } = pedido;
    let mut atual_url = url_inicial.to_owned();
    let mut metodo_atual = metodo.to_ascii_uppercase();
    let mut corpo_atual = corpo.map(str::to_owned);

    for salto in 0..=MAX_REDIRECTS_PROXY {
        let dest = validar_url_destino_proxy(&atual_url, permitir_loopback_teste).await?;
        let host_hdr = if dest.porta == dest.esquema.porta_padrao() {
            if dest.host.contains(':') {
                format!("[{}]", dest.host)
            } else {
                dest.host.clone()
            }
        } else if dest.host.contains(':') {
            format!("[{}]:{}", dest.host, dest.porta)
        } else {
            format!("{}:{}", dest.host, dest.porta)
        };

        let (mut stream, target_uri, auth_hdr) = match (spec.protocolo, dest.esquema) {
            // Para HTTP simples em proxy HTTP/HTTPS, envia absolute-URI com IP pinado no proxy
            // mantendo o header `Host: <host_hdr>` original para evitar double-resolve / DNS rebinding.
            (ProtocoloProxy::Http | ProtocoloProxy::Https, EsquemaHttp::Http) => {
                let ip = dest
                    .ips_resolvidos
                    .first()
                    .copied()
                    .ok_or_else(|| "Sem IP resolvido para destino do proxy.".to_owned())?;
                let ip_hp = formatar_ip_hp(ip, dest.porta, dest.esquema);
                let st =
                    conectar_socket_proxy(spec, Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS))
                        .await?;
                let abs = format!("http://{ip_hp}{}", dest.caminho_e_query);
                (st, abs, cabecalho_proxy_auth(spec.auth.as_ref()))
            }
            (_, EsquemaHttp::Http) => {
                let st = conectar_tunel_via_proxy(
                    spec,
                    &dest.host,
                    &dest.ips_resolvidos,
                    dest.porta,
                    Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS),
                )
                .await?;
                (st, dest.caminho_e_query.clone(), None)
            }
            (_, EsquemaHttp::Https) => {
                let st = conectar_tunel_via_proxy(
                    spec,
                    &dest.host,
                    &dest.ips_resolvidos,
                    dest.porta,
                    Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS),
                )
                .await?;
                let tls_cfg = tls_config_padrao()?;
                let sni = rustls_pki_types::ServerName::try_from(dest.host.clone())
                    .map_err(|_| "Host de destino HTTPS inválido para SNI.".to_owned())?;
                let tls =
                    tokio::time::timeout(timeout, TlsConnector::from(tls_cfg).connect(sni, st))
                        .await
                        .map_err(|_| "Timeout no handshake TLS de destino via proxy.".to_owned())?
                        .map_err(|e| format!("Falha TLS com destino via proxy: {e}"))?;
                (
                    Box::new(tls) as FluxoBox,
                    dest.caminho_e_query.clone(),
                    None,
                )
            }
        };

        let (status, location, content_type, body, truncado) = enviar_e_ler_http1(
            &mut stream,
            EnvHttp1 {
                metodo: &metodo_atual,
                target_uri: &target_uri,
                host_header: &host_hdr,
                proxy_auth_hdr: auth_hdr.as_deref(),
                cabecalhos,
                corpo: corpo_atual.as_deref(),
                max_bytes,
                timeout,
            },
        )
        .await?;

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = location
        {
            if salto == MAX_REDIRECTS_PROXY {
                return Err("Excedido limite de redirecionamentos via proxy.".to_owned());
            }
            let loc_trim = loc.trim();
            atual_url = if loc_trim.starts_with("http://") || loc_trim.starts_with("https://") {
                loc_trim.to_owned()
            } else if loc_trim.starts_with('/') {
                let esq = match dest.esquema {
                    EsquemaHttp::Http => "http",
                    EsquemaHttp::Https => "https",
                };
                format!("{esq}://{host_hdr}{loc_trim}")
            } else {
                return Err("Redirecionamento relativo não suportado via proxy.".to_owned());
            };
            if matches!(status, 301..=303) {
                metodo_atual = "GET".to_owned();
                corpo_atual = None;
            }
            continue;
        }

        return Ok(RespostaHttpProxy {
            url_final: dest.url_exibicao,
            status,
            content_type,
            corpo: body,
            truncado,
        });
    }
    Err("Falha inesperada ao concluir requisição via proxy.".to_owned())
}

// ------------------------------------------------------------------ sonda e histórico

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ResultadoSonda {
    proxy_id: String,
    slug: String,
    pub(crate) ok: bool,
    estado: String,
    ip_saida: Option<String>,
    latencia_ms: i64,
    erro: Option<String>,
}

fn substituir_sem_caso(texto: &str, alvo: &str, por: &str) -> String {
    if alvo.is_empty() {
        return texto.to_owned();
    }
    let texto_low = texto.to_ascii_lowercase();
    let alvo_low = alvo.to_ascii_lowercase();
    let mut out = String::with_capacity(texto.len());
    let mut pos = 0usize;
    while let Some(rel) = texto_low[pos..].find(&alvo_low) {
        let ini = pos + rel;
        let fim = ini + alvo_low.len();
        if texto.is_char_boundary(ini) && texto.is_char_boundary(fim) {
            out.push_str(&texto[pos..ini]);
            out.push_str(por);
            pos = fim;
        } else {
            let Some(ch) = texto[pos..].chars().next() else {
                break;
            };
            let next = pos + ch.len_utf8();
            out.push_str(&texto[pos..next]);
            pos = next;
        }
    }
    out.push_str(&texto[pos..]);
    out
}

fn remover_detalhes_os(texto: &str) -> String {
    let mut cur = texto.to_owned();
    loop {
        let low = cur.to_ascii_lowercase();
        let Some(idx) = low.find(" (os error ").or_else(|| low.find("(os error ")) else {
            break;
        };
        let Some(rel_fim) = cur[idx..].find(')') else {
            cur.truncate(idx);
            break;
        };
        let fim = idx + rel_fim + 1;
        let mut novo = String::with_capacity(cur.len());
        novo.push_str(&cur[..idx]);
        novo.push_str(&cur[fim..]);
        cur = novo;
    }
    cur.trim().to_owned()
}

fn sanitizar_erro_externo(
    msg: &str,
    host_porta: Option<(&str, u16)>,
    usuario: Option<&str>,
) -> String {
    let mut alvos: Vec<String> = Vec::new();
    if let Some((host, porta)) = host_porta {
        let h = host.trim();
        if !h.is_empty() {
            alvos.push(format!("[{h}]:{porta}"));
            alvos.push(format!("{h}:{porta}"));
            alvos.push(h.to_owned());
        }
    }
    if let Some(u) = usuario.map(str::trim).filter(|u| !u.is_empty()) {
        alvos.push(u.to_owned());
    }
    alvos.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut limpo = msg.to_owned();
    for alvo in alvos {
        limpo = substituir_sem_caso(&limpo, &alvo, "[proxy]");
    }
    limpo = remover_detalhes_os(&limpo);
    limpo.chars().take(240).collect()
}

fn mascarar_erro_proxy(
    msg: &str,
    host_porta: Option<(&str, u16)>,
    auth: Option<&(String, Segredo)>,
) -> String {
    let mut limpo = msg.to_owned();
    if let Some((_, pass)) = auth
        && !pass.is_empty()
    {
        limpo = tapar(&limpo, &[pass]);
    }
    let usuario = auth.map(|(u, _)| u.as_str());
    sanitizar_erro_externo(&limpo, host_porta, usuario)
}

fn extrair_ip_saida(corpo: &[u8]) -> Option<String> {
    let txt = std::str::from_utf8(corpo).ok()?.trim();
    if let Ok(v) = serde_json::from_str::<Value>(txt)
        && let Some(ip_s) = v.get("ip").and_then(Value::as_str)
        && ip_s.trim().parse::<IpAddr>().is_ok()
    {
        return Some(ip_s.trim().to_owned());
    }
    if txt.parse::<IpAddr>().is_ok() {
        return Some(txt.to_owned());
    }
    None
}

pub(crate) async fn executar_sonda_proxy(
    pool: &SqlitePool,
    nucleo: &NucleoDominio,
    reg: &RegistroProxy,
    ator: &str,
    timeout: Duration,
    url_sonda: &str,
    permitir_loopback_teste: bool,
) -> ResultadoSonda {
    let auth = match reg.decifrar_auth(nucleo) {
        Ok(a) => a,
        Err(e) => {
            return ResultadoSonda {
                proxy_id: reg.id.clone(),
                slug: reg.slug.clone(),
                ok: false,
                estado: "indisponivel".to_owned(),
                ip_saida: None,
                latencia_ms: 0,
                erro: Some(e),
            };
        }
    };
    let spec = SpecProxyDial {
        protocolo: reg.protocolo,
        host: reg.host.clone(),
        porta: reg.porta,
        auth: auth.clone(),
    };
    let inicio = Instant::now();
    let res = requisitar_via_proxy(
        &spec,
        PedidoProxy {
            url_inicial: url_sonda,
            metodo: "GET",
            cabecalhos: &[(
                "Accept".to_owned(),
                "application/json, text/plain".to_owned(),
            )],
            corpo: None,
            max_bytes: MAX_BYTES_SONDA,
            timeout,
            permitir_loopback_teste,
        },
    )
    .await;
    let latencia_ms = i64::try_from(inicio.elapsed().as_millis()).unwrap_or(i64::MAX);
    let agora = agora_s();

    let (ok, ip_saida, erro_opt) = match res {
        Ok(r) if (200..300).contains(&r.status) => match extrair_ip_saida(&r.corpo) {
            Some(ip) => (true, Some(ip), None),
            None => (
                true,
                None,
                Some("Sonda respondeu 200 sem campo de IP válido.".to_owned()),
            ),
        },
        Ok(r) => (
            false,
            None,
            Some(format!("Sonda via proxy retornou HTTP {}.", r.status)),
        ),
        Err(e) => (
            false,
            None,
            Some(mascarar_erro_proxy(
                &e,
                Some((&spec.host, spec.porta)),
                auth.as_ref(),
            )),
        ),
    };

    let novo_estado = if !reg.habilitado {
        "desligado".to_owned()
    } else if ok {
        "conectado".to_owned()
    } else if reg.falhas_seguidas == 0 && reg.estado == "conectado" {
        "degradado".to_owned()
    } else {
        "indisponivel".to_owned()
    };
    let novas_falhas = if ok {
        0
    } else {
        reg.falhas_seguidas.saturating_add(1)
    };
    let _ = sqlx::query(
        "UPDATE proxies_conectados \
         SET estado = ?1, \
             ultimo_ip_saida = COALESCE(?2, ultimo_ip_saida), \
             ultima_latencia_ms = ?3, \
             ultimo_erro = ?4, \
             falhas_seguidas = ?5, \
             ultima_sonda_em = ?6, \
             atualizado_em = ?6 \
         WHERE id = ?7",
    )
    .bind(&novo_estado)
    .bind(&ip_saida)
    .bind(latencia_ms)
    .bind(&erro_opt)
    .bind(novas_falhas)
    .bind(agora)
    .bind(&reg.id)
    .execute(pool)
    .await;

    let destino_host = validar_url_sintaxe(url_sonda).ok().map(|v| v.host);
    let _ = registrar_uso_hist(
        pool,
        &reg.id,
        &reg.slug,
        "sonda",
        ator,
        None,
        destino_host.as_deref(),
        ok.then_some(200),
        Some(latencia_ms),
        ok,
        erro_opt.as_deref(),
        agora,
    )
    .await;

    ResultadoSonda {
        proxy_id: reg.id.clone(),
        slug: reg.slug.clone(),
        ok,
        estado: novo_estado,
        ip_saida,
        latencia_ms,
        erro: erro_opt,
    }
}

/// Sonda direta para um endpoint SOCKS5h loopback local (como o WARP configurado no nó).
pub(crate) async fn sondar_socks5h_local(host: &str, porta: u16, url_sonda: &str) -> Value {
    let url = if url_sonda.trim().is_empty() {
        URL_SONDA_PADRAO
    } else {
        url_sonda.trim()
    };
    let spec = SpecProxyDial {
        protocolo: ProtocoloProxy::Socks5h,
        host: host.to_owned(),
        porta,
        auth: None,
    };
    let inicio = Instant::now();
    let res = requisitar_via_proxy(
        &spec,
        PedidoProxy {
            url_inicial: url,
            metodo: "GET",
            cabecalhos: &[(
                "Accept".to_owned(),
                "application/json, text/plain".to_owned(),
            )],
            corpo: None,
            max_bytes: MAX_BYTES_SONDA,
            timeout: Duration::from_secs(5),
            permitir_loopback_teste: false,
        },
    )
    .await;
    let latencia_ms = i64::try_from(inicio.elapsed().as_millis()).unwrap_or(i64::MAX);
    let (ok, ip_saida, erro_opt) = match res {
        Ok(r) if (200..300).contains(&r.status) => (true, extrair_ip_saida(&r.corpo), None),
        Ok(r) => (
            false,
            None,
            Some(format!("Sonda WARP retornou HTTP {}.", r.status)),
        ),
        Err(e) => (false, None, Some(e)),
    };
    json!({
        "ok": ok,
        "conectado": ok,
        "bind_host": host,
        "bind_porta": porta,
        "ip_saida": ip_saida,
        "latencia_ms": latencia_ms,
        "erro": erro_opt,
    })
}

#[allow(clippy::too_many_arguments)]
async fn registrar_uso_hist(
    pool: &SqlitePool,
    proxy_id: &str,
    proxy_slug: &str,
    acao: &str,
    ator: &str,
    conversa_id: Option<i64>,
    destino_host: Option<&str>,
    status_http: Option<u16>,
    latencia_ms: Option<i64>,
    ok: bool,
    erro: Option<&str>,
    em: i64,
) -> Result<(), sqlx::Error> {
    let status_i = status_http.map(i64::from);
    let err_curto = erro.map(|e| e.chars().take(240).collect::<String>());
    sqlx::query(
        "INSERT INTO proxies_usos_hist \
         (proxy_id, proxy_slug, acao, ator, conversa_id, destino_host, status_http, latencia_ms, ok, erro, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(proxy_id)
    .bind(proxy_slug)
    .bind(acao)
    .bind(ator)
    .bind(conversa_id)
    .bind(destino_host)
    .bind(status_i)
    .bind(latencia_ms)
    .bind(i64::from(ok))
    .bind(err_curto)
    .bind(em)
    .execute(pool)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ queries auxiliares DB

const SELECT_PROXIES: &str = "SELECT id, slug, nome, protocolo, host, porta, usuario, senha_cifrada, origem, regiao, pais, notas, habilitado, permitir_agentes, padrao, estado, ultimo_ip_saida, ultima_latencia_ms, ultimo_erro, falhas_seguidas, total_usos, total_falhas, ultima_sonda_em, ultimo_uso_em, criado_por, criado_em, atualizado_em FROM proxies_conectados";

async fn listar_todos_db(pool: &SqlitePool) -> Result<Vec<RegistroProxy>, ErroApi> {
    let linhas = sqlx::query(&format!(
        "{SELECT_PROXIES} ORDER BY padrao DESC, habilitado DESC, COALESCE(ultima_latencia_ms, 999999) ASC, slug ASC"
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_conectados listar: {e}")))?;
    linhas.iter().map(RegistroProxy::from_row).collect()
}

pub(crate) async fn obter_proxy_por_id_ou_slug(
    pool: &SqlitePool,
    chave: &str,
) -> Result<Option<RegistroProxy>, ErroApi> {
    let k = chave.trim();
    if k.is_empty() {
        return Ok(None);
    }
    let linha = sqlx::query(&format!(
        "{SELECT_PROXIES} WHERE id = ?1 OR lower(slug) = lower(?1) LIMIT 1"
    ))
    .bind(k)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_conectados obter: {e}")))?;
    match linha {
        Some(r) => Ok(Some(RegistroProxy::from_row(&r)?)),
        None => Ok(None),
    }
}

struct FiltroUsosHist<'a> {
    proxy_id: Option<&'a str>,
    atores: Option<(&'a str, &'a str)>,
    conversa: Option<Option<i64>>,
    admin: bool,
    limite: i64,
}

async fn listar_usos_recentes_db(
    pool: &SqlitePool,
    filtro: FiltroUsosHist<'_>,
) -> Result<Vec<Value>, ErroApi> {
    let (filtrar_ator, ator_a, ator_b) = match filtro.atores {
        Some((a, b)) => (1i64, a, b),
        None => (0i64, "", ""),
    };
    let (filtrar_conv, conv_val) = match filtro.conversa {
        Some(c) => (1i64, c),
        None => (0i64, None),
    };
    let rows = sqlx::query(
        "SELECT h.id, h.proxy_id, h.proxy_slug, h.acao, h.ator, h.conversa_id, h.destino_host, \
                h.status_http, h.latencia_ms, h.ok, h.erro, h.em, \
                p.host AS p_host, p.porta AS p_porta, p.usuario AS p_usuario \
         FROM proxies_usos_hist h \
         LEFT JOIN proxies_conectados p ON p.id = h.proxy_id \
         WHERE (?1 IS NULL OR h.proxy_id = ?1) \
           AND (?2 = 0 OR lower(h.ator) = lower(?3) OR lower(h.ator) = lower(?4)) \
           AND (?5 = 0 OR (?6 IS NOT NULL AND h.conversa_id = ?6) OR (?6 IS NULL AND h.conversa_id IS NULL)) \
         ORDER BY h.id DESC LIMIT ?7",
    )
    .bind(filtro.proxy_id)
    .bind(filtrar_ator)
    .bind(ator_a)
    .bind(ator_b)
    .bind(filtrar_conv)
    .bind(conv_val)
    .bind(filtro.limite)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_usos_hist listar: {e}")))?;

    rows.into_iter()
        .map(|r| {
            let get_s = |c: &str| {
                r.try_get::<String, _>(c)
                    .map_err(|e| ErroApi::interno(&format!("proxies_usos_hist.{c}: {e}")))
            };
            let get_so = |c: &str| {
                r.try_get::<Option<String>, _>(c)
                    .map_err(|e| ErroApi::interno(&format!("proxies_usos_hist.{c}: {e}")))
            };
            let get_i = |c: &str| {
                r.try_get::<i64, _>(c)
                    .map_err(|e| ErroApi::interno(&format!("proxies_usos_hist.{c}: {e}")))
            };
            let get_io = |c: &str| {
                r.try_get::<Option<i64>, _>(c)
                    .map_err(|e| ErroApi::interno(&format!("proxies_usos_hist.{c}: {e}")))
            };
            let erro_raw = get_so("erro")?;
            let erro = if filtro.admin {
                erro_raw
            } else {
                let p_host = get_so("p_host")?;
                let p_porta = get_io("p_porta")?.and_then(|v| u16::try_from(v).ok());
                let p_usuario = get_so("p_usuario")?;
                let hp = p_host.as_deref().zip(p_porta);
                erro_raw
                    .as_deref()
                    .map(|e| sanitizar_erro_externo(e, hp, p_usuario.as_deref()))
            };
            Ok(json!({
                "id": get_i("id")?,
                "proxy_id": get_s("proxy_id")?,
                "proxy_slug": get_s("proxy_slug")?,
                "acao": get_s("acao")?,
                "ator": get_s("ator")?,
                "conversa_id": get_io("conversa_id")?,
                "destino_host": get_so("destino_host")?,
                "status_http": get_io("status_http")?,
                "latencia_ms": get_io("latencia_ms")?,
                "ok": get_i("ok")? != 0,
                "erro": erro,
                "em": get_i("em")?,
            }))
        })
        .collect()
}

fn calcular_resumo(proxies: &[RegistroProxy], tuneis_ativos: usize) -> Value {
    let total = proxies.len();
    let conectados = proxies
        .iter()
        .filter(|p| p.habilitado && p.estado == "conectado")
        .count();
    let degradados = proxies
        .iter()
        .filter(|p| p.habilitado && p.estado == "degradado")
        .count();
    let indisponiveis = proxies
        .iter()
        .filter(|p| p.habilitado && p.estado == "indisponivel")
        .count();
    let desligados = proxies
        .iter()
        .filter(|p| !p.habilitado || p.estado == "desligado")
        .count();
    let liberados_agentes = proxies
        .iter()
        .filter(|p| p.habilitado && p.permitir_agentes)
        .count();
    let total_usos: i64 = proxies.iter().map(|p| p.total_usos).sum();
    json!({
        "total": total,
        "conectados": conectados,
        "degradados": degradados,
        "indisponiveis": indisponiveis,
        "desligados": desligados,
        "liberados_agentes": liberados_agentes,
        "tuneis_ativos": tuneis_ativos,
        "total_usos": total_usos,
    })
}

async fn resumir_saidas_nativas(
    srv: &Srv,
    nucleo: &NucleoDominio,
    a7: &AtorC7,
    admin: bool,
) -> (Value, Vec<Value>) {
    let warp = if admin {
        match nucleo.c7.obter_config_warp_admin(a7).await {
            Ok(cfg) => json!({
                "habilitado": cfg.habilitado,
                "estado": serde_json::to_value(cfg.estado).unwrap_or_else(|_| json!("indisponivel")),
                "bind": format!("socks5h://{}:{}", cfg.bind_host, cfg.bind_porta),
                "ip_saida": cfg.ultimo_ip_saida,
                "latencia_ms": cfg.latencia_ms,
                "ultima_sonda_em": cfg.ultima_sonda_em,
            }),
            Err(_) => json!({ "habilitado": false, "estado": "nao_configurado" }),
        }
    } else {
        match nucleo.c7.obter_resumo_warp_membro(a7).await {
            Ok(r) => serde_json::to_value(&r).unwrap_or_else(|_| json!({ "habilitado": false })),
            Err(_) => json!({ "habilitado": false, "estado": "nao_configurado" }),
        }
    };

    let mut nos_proxy = Vec::new();
    if let Ok(linhas) = sqlx::query(
        "SELECT no_id, proxy_habilitado_no_pc, atualizado_em FROM no_proxy_preferencias \
         WHERE proxy_habilitado_no_pc = 1 ORDER BY no_id ASC LIMIT 50",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    {
        let nos_reg: HashMap<String, No> = srv
            .banco
            .listar::<No>(NOS)
            .unwrap_or_default()
            .into_iter()
            .map(|(_k, n)| (n.no.clone(), n))
            .collect();
        let ativos: HashSet<String> = travar(&srv.conexoes).keys().cloned().collect();
        for l in linhas {
            let Ok(no_id) = l.try_get::<String, _>("no_id") else {
                continue;
            };
            let atualizado_em = l.try_get::<i64, _>("atualizado_em").unwrap_or(0);
            let meta = nos_reg.get(&no_id);
            let rotulo = meta
                .and_then(|n| n.nome.as_deref())
                .filter(|s| !s.is_empty())
                .or_else(|| meta.map(|n| n.maquina.as_str()))
                .unwrap_or(&no_id);
            nos_proxy.push(json!({
                "no_id": no_id,
                "nome": rotulo,
                "online": ativos.contains(&no_id),
                "proxy_habilitado_no_pc": true,
                "atualizado_em": atualizado_em,
            }));
        }
    }
    (warp, nos_proxy)
}

// ------------------------------------------------------------------ rotas HTTP /api/v1/conexoes/proxies*

async fn listar_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem(&srv, &ident, &cred).await?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let est = estado_proxies(&srv);
        encerrar_tuneis_expirados(&est, agora_s());
        let proxies = listar_todos_db(&pool).await?;
        let admin = q.admin();
        let pessoa = q.pessoa();
        let email = q.email();
        let tuneis_ativos: Vec<Value> = {
            let m = travar(&est.tuneis);
            m.values()
                .filter(|t| admin || t.ator == pessoa || t.ator.eq_ignore_ascii_case(email))
                .map(TunelProxyAtivo::json_info)
                .collect()
        };
        let resumo = calcular_resumo(&proxies, tuneis_ativos.len());
        let usos_recentes = listar_usos_recentes_db(
            &pool,
            FiltroUsosHist {
                proxy_id: None,
                atores: (!admin).then_some((pessoa, email)),
                conversa: None,
                admin,
                limite: 25,
            },
        )
        .await?;
        let (warp, nos_proxy) = resumir_saidas_nativas(&srv, q.nucleo, &q.a7, admin).await;
        let provedores = if admin {
            crate::proxies_provedores::listar_provedores_json(&pool).await?
        } else {
            Vec::new()
        };
        let mapa_meta = crate::proxies_provedores::mapa_meta_provedor_por_proxy(&pool).await?;
        let lista_json: Vec<Value> = proxies
            .iter()
            .map(|p| {
                let mut v = p.json_tela(admin);
                if let Some(meta) = mapa_meta.get(&p.id)
                    && let Some(m) = v.as_object_mut()
                {
                    m.insert("provedor_meta".to_owned(), json!(meta));
                }
                v
            })
            .collect();
        ok_json(json!({
            "ok": true,
            "proxies": lista_json,
            "provedores": provedores,
            "provedores_suportados": crate::proxies_provedores::catalogo_provedores_suportados_json(),
            "resumo": resumo,
            "warp": warp,
            "nos_proxy": nos_proxy,
            "tuneis_ativos": tuneis_ativos,
            "usos_recentes": usos_recentes,
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarProxy {
    #[serde(default)]
    url_atalho: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    nome: String,
    #[serde(default)]
    protocolo: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    porta: Option<u16>,
    #[serde(default)]
    usuario: Option<String>,
    #[serde(default)]
    senha: Option<String>,
    #[serde(default)]
    origem: Option<String>,
    #[serde(default)]
    regiao: Option<String>,
    #[serde(default)]
    pais: Option<String>,
    #[serde(default)]
    notas: Option<String>,
    #[serde(default)]
    habilitado: Option<bool>,
    #[serde(default)]
    permitir_agentes: Option<bool>,
    #[serde(default)]
    padrao: Option<bool>,
    #[serde(default)]
    testar_agora: Option<bool>,
}

async fn criar_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let chave = exigir_chave_idempotencia(&cab)?;
        let resumo = crate::i2_comum::resumo_corpo_idempotencia(&srv, &corpo)?;
        crate::i2_comum::com_idempotencia(
            &srv,
            q.pessoa(),
            "POST",
            "/api/v1/conexoes/proxies",
            &chave,
            &resumo,
            || async {
                let mut c: CorpoCriarProxy = json_corpo(&corpo)?;

                let nome = c.nome.trim().to_owned();
                if nome.is_empty() || nome.chars().count() > 80 {
                    return Err(ErroApi::invalido(
                        "Nome do proxy deve ter entre 1 e 80 caracteres.",
                    ));
                }
                if let Some(ref atalho) = c.url_atalho
                    && !atalho.trim().is_empty()
                {
                    let p = parsear_url_proxy(atalho).map_err(|m| ErroApi::invalido(&m))?;
                    if c.protocolo.as_deref().is_none_or(|x| x.trim().is_empty()) {
                        c.protocolo = Some(p.protocolo.as_str().to_owned());
                    }
                    if c.host.as_deref().is_none_or(|x| x.trim().is_empty()) {
                        c.host = Some(p.host);
                    }
                    if c.porta.is_none() {
                        c.porta = Some(p.porta);
                    }
                    if c.usuario.as_deref().is_none_or(|x| x.trim().is_empty()) {
                        c.usuario = p.usuario;
                    }
                    if c.senha.as_deref().is_none_or(str::is_empty) {
                        c.senha = p.senha;
                    }
                }

                let slug = match c.slug.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(s) => validar_slug_proxy(s)?,
                    None => validar_slug_proxy(&gerar_slug_de_nome(&nome))?,
                };
                let protocolo =
                    ProtocoloProxy::parse(c.protocolo.as_deref().unwrap_or("socks5h"))
                        .ok_or_else(|| {
                            ErroApi::invalido(
                                "Protocolo do proxy deve ser socks5h, socks5, http ou https.",
                            )
                        })?;
                let host = validar_host_proxy(c.host.as_deref().unwrap_or(""))
                    .map_err(|m| ErroApi::invalido(&m))?;
                let porta = c.porta.filter(|p| *p >= 1).ok_or_else(|| {
                    ErroApi::invalido("Porta do proxy deve estar entre 1 e 65535.")
                })?;
                let usuario = validar_texto_opc(c.usuario, 128, "usuario")?;
                let senha_cifrada = match c.senha.filter(|s| !s.is_empty()) {
                    Some(s) => Some(
                        q.nucleo
                            .cofre
                            .cifrar_no_escopo(&escopo_proxies(), &s)
                            .map_err(recusa_para_erro)?,
                    ),
                    None => None,
                };
                let origem = match c.origem.as_deref() {
                    Some(o) if !o.trim().is_empty() => OrigemProxy::parse(o)
                        .ok_or_else(|| ErroApi::invalido("Origem do proxy inválida."))?,
                    _ => OrigemProxy::Manual,
                };
                let regiao = validar_texto_opc(c.regiao, 80, "regiao")?;
                let pais = validar_pais_opc(c.pais)?;
                let notas = validar_texto_opc(c.notas, 400, "notas")?;
                let habilitado = c.habilitado.unwrap_or(true);
                let permitir_agentes = c.permitir_agentes.unwrap_or(true);
                let padrao = c.padrao.unwrap_or(false);
                let estado_inicial = if habilitado {
                    "nao_conferido"
                } else {
                    "desligado"
                };

                let pool = q.nucleo.bancos.nucleo.pool.clone();
                let id = gerar_id_hex("px_", 12)?;
                let agora = agora_s();

                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|e| ErroApi::interno(&format!("proxies tx: {e}")))?;
                if padrao {
                    sqlx::query("UPDATE proxies_conectados SET padrao = 0 WHERE padrao != 0")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| ErroApi::interno(&format!("proxies limpar padrao: {e}")))?;
                }
                let ins = sqlx::query(
                    "INSERT INTO proxies_conectados \
                     (id, slug, nome, protocolo, host, porta, usuario, senha_cifrada, origem, regiao, pais, notas, habilitado, permitir_agentes, padrao, estado, criado_por, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?18)",
                )
                .bind(&id)
                .bind(&slug)
                .bind(&nome)
                .bind(protocolo.as_str())
                .bind(&host)
                .bind(i64::from(porta))
                .bind(&usuario)
                .bind(&senha_cifrada)
                .bind(origem.as_str())
                .bind(&regiao)
                .bind(&pais)
                .bind(&notas)
                .bind(i64::from(habilitado))
                .bind(i64::from(permitir_agentes))
                .bind(i64::from(padrao))
                .bind(estado_inicial)
                .bind(q.pessoa())
                .bind(agora)
                .execute(&mut *tx)
                .await;
                if let Err(e) = ins {
                    let txt = e.to_string();
                    if txt.contains("UNIQUE") {
                        return Err(ErroApi::novo(
                            409,
                            "proxy.slug_em_uso",
                            "Já existe um proxy conectado com esse slug.",
                            false,
                        ));
                    }
                    return Err(ErroApi::interno(&format!("proxies inserir: {e}")));
                }
                tx.commit()
                    .await
                    .map_err(|e| ErroApi::interno(&format!("proxies commit: {e}")))?;

                let mut reg = obter_proxy_por_id_ou_slug(&pool, &id)
                    .await?
                    .ok_or_else(|| ErroApi::interno("Proxy recém-criado não encontrado."))?;
                let mut sonda = None;
                if habilitado && c.testar_agora == Some(true) {
                    let s = executar_sonda_proxy(
                        &pool,
                        q.nucleo,
                        &reg,
                        q.pessoa(),
                        Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                        &url_sonda_efetiva(),
                        false,
                    )
                    .await;
                    sonda = Some(s);
                    if let Ok(Some(atualizado)) = obter_proxy_por_id_ou_slug(&pool, &id).await {
                        reg = atualizado;
                    }
                }
                let body = json!({
                    "ok": true,
                    "proxy": reg.json_tela(true),
                    "sonda": sonda,
                });
                Ok((StatusCode::CREATED, axum::Json(body)).into_response())
            },
        )
        .await
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAtualizarProxy {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    protocolo: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    porta: Option<u16>,
    #[serde(default)]
    usuario: Option<String>,
    #[serde(default)]
    senha: Option<String>,
    #[serde(default)]
    limpar_senha: Option<bool>,
    #[serde(default)]
    origem: Option<String>,
    #[serde(default)]
    regiao: Option<String>,
    #[serde(default)]
    pais: Option<String>,
    #[serde(default)]
    notas: Option<String>,
    #[serde(default)]
    habilitado: Option<bool>,
    #[serde(default)]
    permitir_agentes: Option<bool>,
    #[serde(default)]
    padrao: Option<bool>,
}

async fn atualizar_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let c: CorpoAtualizarProxy = json_corpo(&corpo)?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let atual = obter_proxy_por_id_ou_slug(&pool, &id)
            .await?
            .ok_or_else(|| ErroApi::nao_encontrado("Proxy não encontrado."))?;

        let nome = match c.nome {
            Some(n) => {
                let t = n.trim().to_owned();
                if t.is_empty() || t.chars().count() > 80 {
                    return Err(ErroApi::invalido(
                        "Nome do proxy deve ter entre 1 e 80 caracteres.",
                    ));
                }
                t
            }
            None => atual.nome.clone(),
        };
        let protocolo = match c.protocolo {
            Some(p) => ProtocoloProxy::parse(&p).ok_or_else(|| {
                ErroApi::invalido("Protocolo do proxy deve ser socks5h, socks5, http ou https.")
            })?,
            None => atual.protocolo,
        };
        let host = match c.host {
            Some(h) => validar_host_proxy(&h).map_err(|m| ErroApi::invalido(&m))?,
            None => atual.host.clone(),
        };
        let porta = match c.porta {
            Some(p) if p >= 1 => p,
            Some(_) => {
                return Err(ErroApi::invalido(
                    "Porta do proxy deve estar entre 1 e 65535.",
                ));
            }
            None => atual.porta,
        };
        let usuario = if let Some(u) = c.usuario {
            validar_texto_opc(Some(u), 128, "usuario")?
        } else {
            atual.usuario.clone()
        };
        let senha_cifrada = if c.limpar_senha == Some(true) {
            None
        } else if let Some(s) = c.senha.filter(|x| !x.is_empty()) {
            Some(
                q.nucleo
                    .cofre
                    .cifrar_no_escopo(&escopo_proxies(), &s)
                    .map_err(recusa_para_erro)?,
            )
        } else {
            atual.senha_cifrada.clone()
        };
        let origem = match c.origem {
            Some(o) => OrigemProxy::parse(&o)
                .ok_or_else(|| ErroApi::invalido("Origem do proxy inválida."))?,
            None => atual.origem,
        };
        let regiao = match c.regiao {
            Some(r) => validar_texto_opc(Some(r), 80, "regiao")?,
            None => atual.regiao.clone(),
        };
        let pais = match c.pais {
            Some(p) => validar_pais_opc(Some(p))?,
            None => atual.pais.clone(),
        };
        let notas = match c.notas {
            Some(n) => validar_texto_opc(Some(n), 400, "notas")?,
            None => atual.notas.clone(),
        };
        let habilitado = c.habilitado.unwrap_or(atual.habilitado);
        let permitir_agentes = c.permitir_agentes.unwrap_or(atual.permitir_agentes);
        let padrao = c.padrao.unwrap_or(atual.padrao);
        let estado = if !habilitado {
            "desligado".to_owned()
        } else if atual.estado == "desligado" {
            "nao_conferido".to_owned()
        } else {
            atual.estado.clone()
        };

        let agora = agora_s();
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies patch tx: {e}")))?;
        if padrao {
            sqlx::query("UPDATE proxies_conectados SET padrao = 0 WHERE id != ?1 AND padrao != 0")
                .bind(&atual.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&format!("proxies padrao: {e}")))?;
        }
        sqlx::query(
            "UPDATE proxies_conectados \
             SET nome = ?1, protocolo = ?2, host = ?3, porta = ?4, usuario = ?5, senha_cifrada = ?6, \
                 origem = ?7, regiao = ?8, pais = ?9, notas = ?10, habilitado = ?11, permitir_agentes = ?12, \
                 padrao = ?13, estado = ?14, atualizado_em = ?15 \
             WHERE id = ?16",
        )
        .bind(&nome)
        .bind(protocolo.as_str())
        .bind(&host)
        .bind(i64::from(porta))
        .bind(&usuario)
        .bind(&senha_cifrada)
        .bind(origem.as_str())
        .bind(&regiao)
        .bind(&pais)
        .bind(&notas)
        .bind(i64::from(habilitado))
        .bind(i64::from(permitir_agentes))
        .bind(i64::from(padrao))
        .bind(&estado)
        .bind(agora)
        .bind(&atual.id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies update: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies patch commit: {e}")))?;

        if !habilitado || !permitir_agentes {
            let est = estado_proxies(&srv);
            encerrar_tuneis_do_proxy(&est, &atual.id);
        }

        let reg = obter_proxy_por_id_ou_slug(&pool, &atual.id)
            .await?
            .ok_or_else(|| ErroApi::interno("Proxy atualizado desapareceu."))?;
        ok_json(json!({ "ok": true, "proxy": reg.json_tela(true) }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

async fn remover_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let atual = obter_proxy_por_id_ou_slug(&pool, &id)
            .await?
            .ok_or_else(|| ErroApi::nao_encontrado("Proxy não encontrado."))?;
        let est = estado_proxies(&srv);
        encerrar_tuneis_do_proxy(&est, &atual.id);
        crate::proxies_provedores::limpar_meta_proxy(&pool, &atual.id).await;
        sqlx::query("DELETE FROM proxies_conectados WHERE id = ?1")
            .bind(&atual.id)
            .execute(&pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies delete: {e}")))?;
        ok_json(json!({ "ok": true, "id": atual.id }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

async fn testar_um_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let reg = obter_proxy_por_id_ou_slug(&pool, &id)
            .await?
            .ok_or_else(|| ErroApi::nao_encontrado("Proxy não encontrado."))?;
        let resultado = executar_sonda_proxy(
            &pool,
            q.nucleo,
            &reg,
            q.pessoa(),
            Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
            &url_sonda_efetiva(),
            false,
        )
        .await;
        let atualizado = obter_proxy_por_id_ou_slug(&pool, &reg.id)
            .await?
            .unwrap_or(reg);
        ok_json(json!({
            "ok": true,
            "resultado": resultado,
            "proxy": atualizado.json_tela(true),
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

async fn testar_todos_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let proxies = listar_todos_db(&pool).await?;
        let est = estado_proxies(&srv);
        let url_sonda = url_sonda_efetiva();

        let futs = proxies.iter().filter(|p| p.habilitado).map(|p| {
            let sem = Arc::clone(&est.semaforo_sonda);
            let pool_c = pool.clone();
            let nucleo_c = Arc::clone(q.nucleo);
            let pessoa = q.pessoa().to_owned();
            let u = url_sonda.clone();
            let reg = p.clone();
            async move {
                let _p = sem.acquire().await.ok()?;
                Some(
                    executar_sonda_proxy(
                        &pool_c,
                        &nucleo_c,
                        &reg,
                        &pessoa,
                        Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                        &u,
                        false,
                    )
                    .await,
                )
            }
        });
        let resultados: Vec<ResultadoSonda> = join_all(futs).await.into_iter().flatten().collect();
        let atualizados = listar_todos_db(&pool).await?;
        let n_tuneis = travar(&est.tuneis).len();
        ok_json(json!({
            "ok": true,
            "resultados": resultados,
            "resumo": calcular_resumo(&atualizados, n_tuneis),
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

async fn fechar_tunel_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(tunel_id): AxumPath<String>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let est = estado_proxies(&srv);
        let removido = travar(&est.tuneis).remove(tunel_id.trim());
        match removido {
            Some(t) => {
                t.encerrar();
                ok_json(json!({ "ok": true, "tunel_id": tunel_id.trim() }))
            }
            None => Err(ErroApi::nao_encontrado("Túnel de proxy não encontrado.")),
        }
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

// ------------------------------------------------------------------ credenciais e exportação (admin)

fn ok_json_sem_cache(v: Value) -> Result<Response, ErroApi> {
    let mut r = ok_json(v)?;
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Cookie, Authorization"),
    );
    Ok(r)
}

fn formatar_host_porta(host: &str, porta: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{porta}")
    } else {
        format!("{host}:{porta}")
    }
}

/// Percent-encoding RFC 3986 para `userinfo` em URL de proxy (preserva unreserved).
fn codificar_userinfo(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn montar_url_proxy(
    protocolo: &str,
    host: &str,
    porta: u16,
    usuario: Option<&str>,
    senha: Option<&str>,
) -> String {
    let hp = formatar_host_porta(host, porta);
    let u = usuario.filter(|s| !s.is_empty());
    let s = senha.filter(|s| !s.is_empty());
    match (u, s) {
        (Some(usr), Some(pwd)) => format!(
            "{protocolo}://{}:{}@{hp}",
            codificar_userinfo(usr),
            codificar_userinfo(pwd)
        ),
        (Some(usr), None) => format!("{protocolo}://{}@{hp}", codificar_userinfo(usr)),
        (None, Some(pwd)) => format!("{protocolo}://:{}@{hp}", codificar_userinfo(pwd)),
        (None, None) => format!("{protocolo}://{hp}"),
    }
}

fn montar_host_porta_auth(
    host: &str,
    porta: u16,
    usuario: Option<&str>,
    senha: Option<&str>,
) -> String {
    let hp = formatar_host_porta(host, porta);
    let u = usuario
        .map(|s| s.replace(['\r', '\n'], ""))
        .filter(|s| !s.is_empty());
    let s = senha
        .map(|s| s.replace(['\r', '\n'], ""))
        .filter(|s| !s.is_empty());
    match (u.as_deref(), s.as_deref()) {
        (Some(usr), Some(pwd)) => format!("{hp}:{usr}:{pwd}"),
        (Some(usr), None) => format!("{hp}:{usr}"),
        (None, Some(pwd)) => format!("{hp}::{pwd}"),
        (None, None) => hp,
    }
}

fn montar_auth_host_porta(
    host: &str,
    porta: u16,
    usuario: Option<&str>,
    senha: Option<&str>,
) -> String {
    let hp = formatar_host_porta(host, porta);
    let u = usuario
        .map(|s| s.replace(['\r', '\n'], ""))
        .filter(|s| !s.is_empty());
    let s = senha
        .map(|s| s.replace(['\r', '\n'], ""))
        .filter(|s| !s.is_empty());
    match (u.as_deref(), s.as_deref()) {
        (Some(usr), Some(pwd)) => format!("{usr}:{pwd}@{hp}"),
        (Some(usr), None) => format!("{usr}@{hp}"),
        (None, Some(pwd)) => format!(":{pwd}@{hp}"),
        (None, None) => hp,
    }
}

fn escapar_shell_simples(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn escapar_csv_celula(s: &str, neutralizar_formula: bool) -> String {
    let limpo = s.replace(['\r', '\n'], " ");
    let seguro = if neutralizar_formula
        && matches!(
            limpo.as_bytes().first().copied(),
            Some(b'=' | b'+' | b'-' | b'@' | b'\t')
        ) {
        format!("'{limpo}")
    } else {
        limpo
    };
    format!("\"{}\"", seguro.replace('"', "\"\""))
}

fn chave_env_proxy(slug: &str) -> String {
    let mut out = String::from("PROXY_");
    let mut prev_sep = true;
    for ch in slug.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') && out.len() > 6 {
        out.pop();
    }
    if out.len() == 6 {
        out.push_str("ITEM");
    }
    out
}

fn valor_env_seguro(val: &str) -> String {
    if val
        .bytes()
        .any(|b| b <= 0x20 || matches!(b, b'#' | b'"' | b'\'' | b'$' | b'\\' | b'`'))
    {
        format!("'{}'", escapar_shell_simples(val))
    } else {
        val.to_owned()
    }
}

fn resolver_proto_e_porta_export(
    p: &RegistroProxy,
    meta: Option<&crate::proxies_provedores::MetaProvedorProxy>,
    pref: &str,
) -> (&'static str, u16) {
    let ph = meta.and_then(|m| m.porta_http);
    let ps = meta.and_then(|m| m.porta_socks);
    match pref {
        "http" => {
            if let Some(porta) = ph {
                ("http", porta)
            } else if matches!(p.protocolo, ProtocoloProxy::Http | ProtocoloProxy::Https) {
                (p.protocolo.as_str(), p.porta)
            } else {
                ("http", p.porta)
            }
        }
        "socks5" => {
            if let Some(porta) = ps {
                ("socks5h", porta)
            } else if matches!(
                p.protocolo,
                ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5
            ) {
                (p.protocolo.as_str(), p.porta)
            } else {
                ("socks5h", p.porta)
            }
        }
        _ => (p.protocolo.as_str(), p.porta),
    }
}

async fn credenciais_proxy_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let reg = obter_proxy_por_id_ou_slug(&pool, &id)
            .await?
            .ok_or_else(|| ErroApi::nao_encontrado("Proxy não encontrado."))?;
        let mapa_meta = crate::proxies_provedores::mapa_meta_provedor_por_proxy(&pool).await?;
        let meta = mapa_meta.get(&reg.id);
        let auth = reg
            .decifrar_auth(q.nucleo)
            .map_err(|m| ErroApi::novo(503, "proxy.cofre_indisponivel", &m, false))?;
        let usuario = auth
            .as_ref()
            .map(|(u, _)| u.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| reg.usuario.as_deref().filter(|s| !s.is_empty()));
        let senha = auth
            .as_ref()
            .map(|(_, s)| s.expor())
            .filter(|s| !s.is_empty());

        let porta_http = meta.and_then(|m| m.porta_http).or_else(|| {
            matches!(reg.protocolo, ProtocoloProxy::Http | ProtocoloProxy::Https)
                .then_some(reg.porta)
        });
        let porta_socks = meta.and_then(|m| m.porta_socks).or_else(|| {
            matches!(
                reg.protocolo,
                ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5
            )
            .then_some(reg.porta)
        });

        let url_padrao = montar_url_proxy(
            reg.protocolo.as_str(),
            &reg.host,
            reg.porta,
            usuario,
            senha,
        );
        let url_http = porta_http.map(|ph| {
            let proto = if reg.protocolo == ProtocoloProxy::Https && ph == reg.porta {
                "https"
            } else {
                "http"
            };
            montar_url_proxy(proto, &reg.host, ph, usuario, senha)
        });
        let url_socks5 = porta_socks.map(|ps| {
            let proto = if reg.protocolo == ProtocoloProxy::Socks5 && ps == reg.porta {
                "socks5"
            } else {
                "socks5h"
            };
            montar_url_proxy(proto, &reg.host, ps, usuario, senha)
        });
        let host_porta = formatar_host_porta(&reg.host, reg.porta);
        let host_porta_auth = montar_host_porta_auth(&reg.host, reg.porta, usuario, senha);
        let auth_host_porta = montar_auth_host_porta(&reg.host, reg.porta, usuario, senha);
        let curl = format!(
            "curl -x '{}' https://api.ipify.org",
            escapar_shell_simples(&url_padrao)
        );

        let audit = json!({
            "tipo": "proxies.credenciais.revelar",
            "pessoa": q.pessoa(),
            "proxy_id": reg.id,
            "slug": reg.slug,
            "tem_senha": reg.senha_cifrada.is_some(),
        });
        let s2 = srv.clone();
        let _ = tokio::task::spawn_blocking(move || s2.banco.auditar(audit)).await;

        ok_json_sem_cache(json!({
            "ok": true,
            "proxy": {
                "id": reg.id,
                "slug": reg.slug,
                "nome": reg.nome,
                "protocolo": reg.protocolo.as_str(),
                "host": reg.host,
                "porta": reg.porta,
                "porta_http": porta_http,
                "porta_socks": porta_socks,
                "usuario": usuario,
                "senha": senha,
                "tem_senha": reg.senha_cifrada.is_some(),
                "ultimo_ip_saida": reg.ultimo_ip_saida,
                "pais": reg.pais,
                "regiao": reg.regiao,
                "origem": reg.origem.as_str(),
                "formatos": {
                    "url": url_padrao,
                    "url_http": url_http,
                    "url_socks5": url_socks5,
                    "host_porta": host_porta,
                    "host_porta_auth": host_porta_auth,
                    "auth_host_porta": auth_host_porta,
                    "curl": curl,
                },
            },
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoExportarProxies {
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    formato: Option<String>,
    #[serde(default)]
    protocolo: Option<String>,
    #[serde(default)]
    incluir_senhas: Option<bool>,
    #[serde(default)]
    apenas_habilitados: Option<bool>,
    #[serde(default)]
    apenas_conectados: Option<bool>,
}

#[derive(Clone, Copy)]
enum FormatoExportProxy {
    HostPortaAuth,
    Url,
    AuthHostPorta,
    Csv,
    Json,
    Env,
}

impl FormatoExportProxy {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "host_porta_auth" => Some(Self::HostPortaAuth),
            "url" => Some(Self::Url),
            "auth_host_porta" => Some(Self::AuthHostPorta),
            "csv" => Some(Self::Csv),
            "json" => Some(Self::Json),
            "env" => Some(Self::Env),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::HostPortaAuth => "host_porta_auth",
            Self::Url => "url",
            Self::AuthHostPorta => "auth_host_porta",
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Env => "env",
        }
    }
}

async fn exportar_proxies_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let req: CorpoExportarProxies = if corpo.iter().all(u8::is_ascii_whitespace) {
            CorpoExportarProxies::default()
        } else {
            json_corpo(&corpo)?
        };
        let formato_raw = req
            .formato
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("host_porta_auth")
            .to_ascii_lowercase();
        let formato = FormatoExportProxy::parse(&formato_raw).ok_or_else(|| {
            ErroApi::invalido(
                "Formato inválido. Use: host_porta_auth, url, auth_host_porta, csv, json ou env.",
            )
        })?;
        let protocolo_pref = req
            .protocolo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("padrao")
            .to_ascii_lowercase();
        if !matches!(protocolo_pref.as_str(), "padrao" | "http" | "socks5") {
            return Err(ErroApi::invalido(
                "Protocolo de exportação inválido. Use: padrao, http ou socks5.",
            ));
        }
        if let Some(ref ids) = req.ids
            && ids.len() > 500
        {
            return Err(ErroApi::invalido(
                "Máximo de 500 proxies por exportação.",
            ));
        }
        let incluir_senhas = req.incluir_senhas.unwrap_or(false);
        let apenas_habilitados = req.apenas_habilitados.unwrap_or(false);
        let apenas_conectados = req.apenas_conectados.unwrap_or(false);

        let filtro_ids: Option<HashSet<String>> = req.ids.map(|v| {
            v.into_iter()
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect()
        });

        let pool = q.nucleo.bancos.nucleo.pool.clone();
        let todos = listar_todos_db(&pool).await?;
        let mapa_meta = crate::proxies_provedores::mapa_meta_provedor_por_proxy(&pool).await?;

        let selecionados: Vec<&RegistroProxy> = todos
            .iter()
            .filter(|p| {
                if apenas_habilitados && !p.habilitado {
                    return false;
                }
                if apenas_conectados && !(p.habilitado && p.estado == "conectado") {
                    return false;
                }
                if let Some(ref alvos) = filtro_ids {
                    return alvos.contains(&p.id.to_ascii_lowercase())
                        || alvos.contains(&p.slug.to_ascii_lowercase());
                }
                true
            })
            .collect();

        struct LinhaExport {
            slug: String,
            nome: String,
            protocolo: String,
            host: String,
            porta: u16,
            porta_http: Option<u16>,
            porta_socks: Option<u16>,
            usuario: Option<String>,
            senha: Option<Segredo>,
            ip_saida: Option<String>,
            pais: Option<String>,
            regiao: Option<String>,
            estado: String,
            origem: String,
            url: String,
            host_porta_auth: String,
            auth_host_porta: String,
        }

        let mut linhas: Vec<LinhaExport> = Vec::with_capacity(selecionados.len());
        for p in selecionados {
            let meta = mapa_meta.get(&p.id);
            let (proto_ef, porta_ef) = resolver_proto_e_porta_export(p, meta, &protocolo_pref);
            let (usr_opt, pwd_opt) = if incluir_senhas {
                let auth = p
                    .decifrar_auth(q.nucleo)
                    .map_err(|m| ErroApi::novo(503, "proxy.cofre_indisponivel", &m, false))?;
                match auth {
                    Some((u, s)) => (
                        (!u.is_empty()).then_some(u).or_else(|| p.usuario.clone()),
                        (!s.expor().is_empty()).then_some(s),
                    ),
                    None => (p.usuario.clone(), None),
                }
            } else {
                (p.usuario.clone(), None)
            };
            let usr_ref = usr_opt.as_deref();
            let pwd_ref = pwd_opt.as_ref().map(Segredo::expor);
            let url = montar_url_proxy(proto_ef, &p.host, porta_ef, usr_ref, pwd_ref);
            let host_porta_auth = montar_host_porta_auth(&p.host, porta_ef, usr_ref, pwd_ref);
            let auth_host_porta = montar_auth_host_porta(&p.host, porta_ef, usr_ref, pwd_ref);
            let porta_http = meta.and_then(|m| m.porta_http).or_else(|| {
                matches!(p.protocolo, ProtocoloProxy::Http | ProtocoloProxy::Https)
                    .then_some(p.porta)
            });
            let porta_socks = meta.and_then(|m| m.porta_socks).or_else(|| {
                matches!(
                    p.protocolo,
                    ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5
                )
                .then_some(p.porta)
            });
            linhas.push(LinhaExport {
                slug: p.slug.clone(),
                nome: p.nome.clone(),
                protocolo: proto_ef.to_owned(),
                host: p.host.clone(),
                porta: porta_ef,
                porta_http,
                porta_socks,
                usuario: usr_opt,
                senha: pwd_opt,
                ip_saida: p.ultimo_ip_saida.clone(),
                pais: p.pais.clone(),
                regiao: p.regiao.clone(),
                estado: p.estado.clone(),
                origem: p.origem.as_str().to_owned(),
                url,
                host_porta_auth,
                auth_host_porta,
            });
        }

        let sufixo_sec = if incluir_senhas { "-com-senhas" } else { "" };
        let (ext, mime, conteudo) = match formato {
            FormatoExportProxy::HostPortaAuth => (
                "txt",
                "text/plain; charset=utf-8",
                linhas
                    .iter()
                    .map(|l| l.host_porta_auth.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            FormatoExportProxy::Url => (
                "txt",
                "text/plain; charset=utf-8",
                linhas
                    .iter()
                    .map(|l| l.url.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            FormatoExportProxy::AuthHostPorta => (
                "txt",
                "text/plain; charset=utf-8",
                linhas
                    .iter()
                    .map(|l| l.auth_host_porta.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            FormatoExportProxy::Csv => {
                let mut buf = String::from(
                    "slug,nome,protocolo,host,porta,porta_http,porta_socks,usuario,senha,ip_saida,pais,regiao,estado,origem,url\n",
                );
                for l in &linhas {
                    let campos = [
                        escapar_csv_celula(&l.slug, false),
                        escapar_csv_celula(&l.nome, true),
                        escapar_csv_celula(&l.protocolo, false),
                        escapar_csv_celula(&l.host, false),
                        l.porta.to_string(),
                        l.porta_http.map(|v| v.to_string()).unwrap_or_default(),
                        l.porta_socks.map(|v| v.to_string()).unwrap_or_default(),
                        escapar_csv_celula(l.usuario.as_deref().unwrap_or(""), false),
                        escapar_csv_celula(
                            l.senha.as_ref().map(Segredo::expor).unwrap_or(""),
                            false,
                        ),
                        escapar_csv_celula(l.ip_saida.as_deref().unwrap_or(""), false),
                        escapar_csv_celula(l.pais.as_deref().unwrap_or(""), true),
                        escapar_csv_celula(l.regiao.as_deref().unwrap_or(""), true),
                        escapar_csv_celula(&l.estado, false),
                        escapar_csv_celula(&l.origem, false),
                        escapar_csv_celula(&l.url, false),
                    ];
                    buf.push_str(&campos.join(","));
                    buf.push('\n');
                }
                ("csv", "text/csv; charset=utf-8", buf)
            }
            FormatoExportProxy::Json => {
                let arr: Vec<Value> = linhas
                    .iter()
                    .map(|l| {
                        json!({
                            "slug": l.slug,
                            "nome": l.nome,
                            "protocolo": l.protocolo,
                            "host": l.host,
                            "porta": l.porta,
                            "porta_http": l.porta_http,
                            "porta_socks": l.porta_socks,
                            "usuario": l.usuario,
                            "senha": l.senha.as_ref().map(Segredo::expor),
                            "ip_saida": l.ip_saida,
                            "pais": l.pais,
                            "regiao": l.regiao,
                            "estado": l.estado,
                            "origem": l.origem,
                            "url": l.url,
                            "host_porta_auth": l.host_porta_auth,
                        })
                    })
                    .collect();
                let txt = serde_json::to_string_pretty(&arr)
                    .map_err(|e| ErroApi::interno(&format!("proxies exportar json: {e}")))?;
                ("json", "application/json; charset=utf-8", txt)
            }
            FormatoExportProxy::Env => {
                let mut vistos: HashMap<String, usize> = HashMap::new();
                let mut out_linhas = Vec::with_capacity(linhas.len());
                for l in &linhas {
                    let base = chave_env_proxy(&l.slug);
                    let cnt = vistos
                        .entry(base.clone())
                        .and_modify(|c| *c += 1)
                        .or_insert(1);
                    let chave = if *cnt == 1 {
                        base
                    } else {
                        format!("{base}_{cnt}")
                    };
                    out_linhas.push(format!("{chave}={}", valor_env_seguro(&l.url)));
                }
                ("env", "text/plain; charset=utf-8", out_linhas.join("\n"))
            }
        };

        let nome_arquivo = format!("proxies-corppane{sufixo_sec}.{ext}");
        let total = linhas.len();

        let audit = json!({
            "tipo": "proxies.exportar",
            "pessoa": q.pessoa(),
            "formato": formato.as_str(),
            "protocolo": protocolo_pref,
            "inclui_senhas": incluir_senhas,
            "total": total,
        });
        let s2 = srv.clone();
        let _ = tokio::task::spawn_blocking(move || s2.banco.auditar(audit)).await;

        ok_json_sem_cache(json!({
            "ok": true,
            "formato": formato.as_str(),
            "protocolo": protocolo_pref,
            "inclui_senhas": incluir_senhas,
            "total": total,
            "nome_arquivo": nome_arquivo,
            "mime": mime,
            "conteudo": conteudo,
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

// ------------------------------------------------------------------ túnel loopback para agentes

#[allow(clippy::too_many_arguments)]
async fn abrir_tunel_para_agente(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    reg: &RegistroProxy,
    ator: &str,
    conversa_id: Option<i64>,
    token_externo_id: Option<&str>,
    ttl_s: i64,
    permitir_loopback_teste: bool,
) -> Result<Value, ErroApi> {
    let est = estado_proxies(srv);
    let agora = agora_s();
    encerrar_tuneis_expirados(&est, agora);
    if travar(&est.tuneis).len() >= MAX_TUNEIS_ATIVOS {
        return Err(ErroApi::novo(
            429,
            "proxy.limite_tuneis",
            "Limite de túneis de proxy simultâneos atingido (feche um ou aguarde expirar).",
            true,
        ));
    }
    let auth = reg
        .decifrar_auth(nucleo)
        .map_err(|m| ErroApi::novo(503, "proxy.cofre_indisponivel", &m, false))?;
    let spec = Arc::new(SpecProxyDial {
        protocolo: reg.protocolo,
        host: reg.host.clone(),
        porta: reg.porta,
        auth,
    });

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(|e| ErroApi::interno(&format!("Falha ao abrir túnel loopback de proxy: {e}")))?;
    let porta_local = listener
        .local_addr()
        .map_err(|e| ErroApi::interno(&format!("Falha ao ler porta do túnel de proxy: {e}")))?
        .port();
    let tunel_id = gerar_id_hex("pxt_", 8)?;
    let ttl = ttl_s.clamp(TTL_TUNEL_MIN_S, TTL_TUNEL_MAX_S);
    let expira_em = agora.saturating_add(ttl);
    let (fechar_tx, mut fechar_rx) = watch::channel(false);
    let spec_c = Arc::clone(&spec);

    let tarefa = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(MAX_CONEXOES_POR_TUNEL));
        let prazo = Duration::from_secs(u64::try_from(ttl).unwrap_or(300));
        let deadline = tokio::time::Instant::now() + prazo;
        loop {
            tokio::select! {
                _ = fechar_rx.changed() => break,
                _ = tokio::time::sleep_until(deadline) => break,
                aceito = listener.accept() => {
                    let Ok((cliente, _)) = aceito else { break; };
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        continue;
                    };
                    let s = Arc::clone(&spec_c);
                    tokio::spawn(async move {
                        let _p = permit;
                        let _ = atender_conexao_tunel_local(cliente, &s, permitir_loopback_teste).await;
                    });
                }
            }
        }
    });

    let ativo = TunelProxyAtivo {
        id: tunel_id,
        proxy_id: reg.id.clone(),
        proxy_slug: reg.slug.clone(),
        protocolo: reg.protocolo,
        porta_local,
        ator: ator.to_owned(),
        conversa_id,
        token_externo_id: token_externo_id.map(str::to_owned),
        criado_em: agora,
        expira_em,
        fechar_tx,
        tarefa,
    };
    let info = ativo.json_info();
    travar(&est.tuneis).insert(ativo.id.clone(), ativo);

    let pool = &nucleo.bancos.nucleo.pool;
    let _ = sqlx::query(
        "UPDATE proxies_conectados SET total_usos = total_usos + 1, ultimo_uso_em = ?1 WHERE id = ?2",
    )
    .bind(agora)
    .bind(&reg.id)
    .execute(pool)
    .await;
    let _ = registrar_uso_hist(
        pool,
        &reg.id,
        &reg.slug,
        "tunel",
        ator,
        conversa_id,
        None,
        Some(200),
        None,
        true,
        None,
        agora,
    )
    .await;

    Ok(info)
}

fn tunel_pertence_ao_chamador(
    t: &TunelProxyAtivo,
    ator: &str,
    conv_id: Option<i64>,
    token_ext: Option<&str>,
) -> bool {
    if !t.ator.eq_ignore_ascii_case(ator) {
        return false;
    }
    match (conv_id, token_ext) {
        (Some(c), None) => t.conversa_id == Some(c) && t.token_externo_id.is_none(),
        (None, Some(tid)) => t.conversa_id.is_none() && t.token_externo_id.as_deref() == Some(tid),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DelimitacaoCorpoReq {
    Nenhum,
    ContentLength(usize),
    Chunked,
}

enum FaseChunkedReq {
    Tamanho {
        linha: Vec<u8>,
    },
    Dados {
        restante: usize,
    },
    DadosCr,
    DadosLf,
    Trailers {
        linha: Vec<u8>,
        bytes_trailers: usize,
    },
    Concluido,
}

struct ParserChunkedReq {
    fase: FaseChunkedReq,
}

impl ParserChunkedReq {
    fn novo() -> Self {
        Self {
            fase: FaseChunkedReq::Tamanho { linha: Vec::new() },
        }
    }

    fn avancar(&mut self, dados: &[u8]) -> Result<Option<usize>, String> {
        let mut pos = 0usize;
        while pos < dados.len() {
            match &mut self.fase {
                FaseChunkedReq::Tamanho { linha } => {
                    let b = dados[pos];
                    pos += 1;
                    if b == b'\n' {
                        let sem_cr = linha
                            .strip_suffix(b"\r")
                            .ok_or_else(|| "Linha de tamanho chunked sem CR.".to_owned())?;
                        let txt = std::str::from_utf8(sem_cr)
                            .map_err(|_| "Linha de tamanho chunked inválida.".to_owned())?;
                        let hex_part = txt.split(';').next().unwrap_or("").trim();
                        if hex_part.is_empty() || !hex_part.bytes().all(|c| c.is_ascii_hexdigit()) {
                            return Err("Tamanho de chunk inválido.".to_owned());
                        }
                        let tam = usize::from_str_radix(hex_part, 16)
                            .map_err(|_| "Tamanho de chunk excede limite.".to_owned())?;
                        if tam == 0 {
                            self.fase = FaseChunkedReq::Trailers {
                                linha: Vec::new(),
                                bytes_trailers: 0,
                            };
                        } else {
                            self.fase = FaseChunkedReq::Dados { restante: tam };
                        }
                    } else {
                        if linha.len() >= 4096 {
                            return Err("Linha de tamanho chunked muito longa.".to_owned());
                        }
                        linha.push(b);
                    }
                }
                FaseChunkedReq::Dados { restante } => {
                    let disp = dados.len() - pos;
                    let tomar = (*restante).min(disp);
                    pos += tomar;
                    *restante -= tomar;
                    if *restante == 0 {
                        self.fase = FaseChunkedReq::DadosCr;
                    }
                }
                FaseChunkedReq::DadosCr => {
                    if dados[pos] != b'\r' {
                        return Err("Chunk sem CR final.".to_owned());
                    }
                    pos += 1;
                    self.fase = FaseChunkedReq::DadosLf;
                }
                FaseChunkedReq::DadosLf => {
                    if dados[pos] != b'\n' {
                        return Err("Chunk sem LF final.".to_owned());
                    }
                    pos += 1;
                    self.fase = FaseChunkedReq::Tamanho { linha: Vec::new() };
                }
                FaseChunkedReq::Trailers {
                    linha,
                    bytes_trailers,
                } => {
                    let b = dados[pos];
                    pos += 1;
                    *bytes_trailers += 1;
                    if *bytes_trailers > 16 * 1024 {
                        return Err("Trailers chunked excedem o limite.".to_owned());
                    }
                    if b == b'\n' {
                        let sem_cr = linha
                            .strip_suffix(b"\r")
                            .ok_or_else(|| "Trailer chunked sem CR.".to_owned())?;
                        if sem_cr.is_empty() {
                            self.fase = FaseChunkedReq::Concluido;
                            return Ok(Some(pos));
                        }
                        let txt = std::str::from_utf8(sem_cr)
                            .map_err(|_| "Trailer chunked não UTF-8.".to_owned())?;
                        let Some((tk, _)) = txt.split_once(':') else {
                            return Err("Trailer chunked malformado.".to_owned());
                        };
                        if tk.is_empty() || tk.bytes().any(|c| c.is_ascii_whitespace()) {
                            return Err("Nome de trailer chunked inválido.".to_owned());
                        }
                        linha.clear();
                    } else {
                        if linha.len() >= 4096 {
                            return Err("Linha de trailer chunked muito longa.".to_owned());
                        }
                        linha.push(b);
                    }
                }
                FaseChunkedReq::Concluido => {
                    return Ok(Some(pos));
                }
            }
        }
        Ok(None)
    }
}

async fn responder_erro_http_local(cliente: &mut TcpStream, status_linha: &str) {
    let msg = format!("{status_linha}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = cliente.write_all(msg.as_bytes()).await;
}

async fn atender_conexao_tunel_local(
    mut cliente: TcpStream,
    spec: &SpecProxyDial,
    permitir_loopback_teste: bool,
) -> Result<(), String> {
    let _ = cliente.set_nodelay(true);
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let head_end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, String>(pos);
            }
            if buf.len() >= MAX_CABECALHOS_HTTP {
                return Err("Cabeçalho HTTP do túnel excedeu 64 KiB.".to_owned());
            }
            let n = cliente
                .read(&mut tmp)
                .await
                .map_err(|e| format!("Leitura do cliente no túnel: {e}"))?;
            if n == 0 {
                return Err("Cliente fechou túnel antes da linha de requisição.".to_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| "Timeout lendo requisição no túnel local.".to_owned())??;

    let cab_raw = &buf[..head_end];
    let sobra = &buf[head_end + 4..];
    let cab_txt = std::str::from_utf8(cab_raw).map_err(|_| "Cabeçalho não UTF-8.".to_owned())?;
    let mut linhas = cab_txt.split("\r\n");
    let req_line = linhas
        .next()
        .ok_or_else(|| "Linha HTTP ausente no túnel.".to_owned())?;
    let mut partes = req_line.split_whitespace();
    let metodo = partes.next().unwrap_or("");
    let alvo = partes.next().unwrap_or("");
    let versao = partes.next().unwrap_or("HTTP/1.1");

    if metodo.eq_ignore_ascii_case("CONNECT") {
        let (host, porta) = if let Some(sem_col) = alvo.strip_prefix('[') {
            let (h, dep) = sem_col
                .split_once(']')
                .ok_or_else(|| "CONNECT IPv6 inválido.".to_owned())?;
            let p = dep
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(443);
            (h.to_owned(), p)
        } else if let Some((h, p)) = alvo.rsplit_once(':') {
            (h.to_owned(), p.parse::<u16>().unwrap_or(443))
        } else {
            (alvo.to_owned(), 443)
        };
        let dest = validar_destino_tunel_ou_req(
            EsquemaHttp::Https,
            &host,
            porta,
            String::new(),
            alvo.to_owned(),
            permitir_loopback_teste,
        )
        .await;
        let dest = match dest {
            Ok(d) => d,
            Err(_) => {
                let _ = cliente
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err("Destino recusado por SSRF R12.".to_owned());
            }
        };
        let mut upstream = match conectar_tunel_via_proxy(
            spec,
            &dest.host,
            &dest.ips_resolvidos,
            dest.porta,
            Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS),
        )
        .await
        {
            Ok(u) => u,
            Err(e) => {
                let _ = cliente
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };
        cliente
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("Falha ao confirmar CONNECT local: {e}"))?;
        if !sobra.is_empty() {
            let _ = upstream.write_all(sobra).await;
        }
        let _ = copy_bidirectional(&mut cliente, &mut upstream).await;
        return Ok(());
    }

    // HTTP em claro: valida URL absoluta (`http://...`), delimita estritamente a 1ª requisição,
    // pina IP no upstream HTTP/HTTPS e fecha escrita antes de devolver a resposta.
    if metodo.is_empty()
        || !metodo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || alvo.is_empty()
        || !versao.starts_with("HTTP/1.")
        || partes.next().is_some()
    {
        responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
        return Err("Linha de requisição HTTP inválida no túnel.".to_owned());
    }

    let dest = match validar_url_destino_proxy(alvo, permitir_loopback_teste).await {
        Ok(d) => d,
        Err(_) => {
            responder_erro_http_local(&mut cliente, "HTTP/1.1 403 Forbidden").await;
            return Err("URL HTTP recusada por SSRF R12.".to_owned());
        }
    };
    if dest.esquema != EsquemaHttp::Http {
        responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
        return Err("Somente URLs http:// são permitidas fora de CONNECT no túnel.".to_owned());
    }
    let Some(ip) = dest.ips_resolvidos.first().copied() else {
        responder_erro_http_local(&mut cliente, "HTTP/1.1 502 Bad Gateway").await;
        return Err("Sem IP resolvido para destino do túnel.".to_owned());
    };
    let ip_hp = formatar_ip_hp(ip, dest.porta, dest.esquema);
    let host_hdr = if dest.porta == dest.esquema.porta_padrao() {
        if dest.host.contains(':') {
            format!("[{}]", dest.host)
        } else {
            dest.host.clone()
        }
    } else if dest.host.contains(':') {
        format!("[{}]:{}", dest.host, dest.porta)
    } else {
        format!("{}:{}", dest.host, dest.porta)
    };

    let mut cab_limpos = String::new();
    let mut cl_visto: Option<usize> = None;
    let mut tem_te = false;
    let mut tem_host = false;
    for l in linhas {
        let Some((k, v)) = l.split_once(':') else {
            responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
            return Err("Cabeçalho HTTP malformado no túnel.".to_owned());
        };
        if k.is_empty()
            || k.bytes()
                .any(|b| b.is_ascii_whitespace() || b < 0x21 || b == 0x7f)
            || v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
            return Err("Cabeçalho HTTP inválido no túnel.".to_owned());
        }
        let kl = k.trim().to_ascii_lowercase();
        let vt = v.trim();
        match kl.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "proxy-authorization" => {
                continue;
            }
            "content-length" => {
                if vt.is_empty() || !vt.bytes().all(|b| b.is_ascii_digit()) {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Content-Length inválido no túnel.".to_owned());
                }
                let Ok(n) = vt.parse::<usize>() else {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Content-Length fora de faixa no túnel.".to_owned());
                };
                if let Some(prev) = cl_visto {
                    if prev != n {
                        responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                        return Err("Content-Length múltiplo divergente no túnel.".to_owned());
                    }
                    continue;
                }
                cl_visto = Some(n);
                cab_limpos.push_str(&format!("Content-Length: {n}\r\n"));
            }
            "transfer-encoding" => {
                if tem_te || !vt.eq_ignore_ascii_case("chunked") {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Transfer-Encoding inválido no túnel.".to_owned());
                }
                tem_te = true;
                cab_limpos.push_str("Transfer-Encoding: chunked\r\n");
            }
            "host" => {
                tem_host = true;
                cab_limpos.push_str(l);
                cab_limpos.push_str("\r\n");
            }
            _ => {
                cab_limpos.push_str(l);
                cab_limpos.push_str("\r\n");
            }
        }
    }
    if cl_visto.is_some() && tem_te {
        responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
        return Err("Content-Length e Transfer-Encoding simultâneos no túnel.".to_owned());
    }

    let delimitacao = if tem_te {
        DelimitacaoCorpoReq::Chunked
    } else if let Some(n) = cl_visto {
        DelimitacaoCorpoReq::ContentLength(n)
    } else {
        DelimitacaoCorpoReq::Nenhum
    };

    let mut parser_ch = ParserChunkedReq::novo();
    let mut ch_concluido = false;
    match delimitacao {
        DelimitacaoCorpoReq::Nenhum | DelimitacaoCorpoReq::ContentLength(0) => {
            if !sobra.is_empty() {
                responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                return Err("Bytes excedentes/pipelined rejeitados no túnel.".to_owned());
            }
        }
        DelimitacaoCorpoReq::ContentLength(n) => {
            if sobra.len() > n {
                responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                return Err("Corpo excede Content-Length (pipeline rejeitado) no túnel.".to_owned());
            }
        }
        DelimitacaoCorpoReq::Chunked => match parser_ch.avancar(sobra) {
            Ok(Some(usados)) => {
                if usados < sobra.len() {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Bytes extras após terminador chunked no túnel.".to_owned());
                }
                ch_concluido = true;
            }
            Ok(None) => {}
            Err(e) => {
                responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                return Err(e);
            }
        },
    }

    let mut upstream = match spec.protocolo {
        ProtocoloProxy::Http | ProtocoloProxy::Https => {
            conectar_socket_proxy(spec, Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS)).await?
        }
        ProtocoloProxy::Socks5 | ProtocoloProxy::Socks5h => {
            conectar_tunel_via_proxy(
                spec,
                &dest.host,
                &dest.ips_resolvidos,
                dest.porta,
                Duration::from_millis(TIMEOUT_CONECTAR_PROXY_MS),
            )
            .await?
        }
    };

    let req_target = match spec.protocolo {
        ProtocoloProxy::Http | ProtocoloProxy::Https => {
            format!("http://{ip_hp}{}", dest.caminho_e_query)
        }
        ProtocoloProxy::Socks5 | ProtocoloProxy::Socks5h => dest.caminho_e_query.clone(),
    };
    let mut enviado = format!("{metodo} {req_target} {versao}\r\n");
    if !tem_host {
        enviado.push_str("Host: ");
        enviado.push_str(&host_hdr);
        enviado.push_str("\r\n");
    }
    enviado.push_str(&cab_limpos);
    enviado.push_str("Connection: close\r\n");
    if matches!(spec.protocolo, ProtocoloProxy::Http | ProtocoloProxy::Https)
        && let Some(auth) = cabecalho_proxy_auth(spec.auth.as_ref())
    {
        enviado.push_str("Proxy-Authorization: ");
        enviado.push_str(&auth);
        enviado.push_str("\r\n");
    }
    enviado.push_str("\r\n");
    upstream
        .write_all(enviado.as_bytes())
        .await
        .map_err(|e| format!("Falha ao escrever no upstream do túnel: {e}"))?;
    if !sobra.is_empty() {
        upstream
            .write_all(sobra)
            .await
            .map_err(|e| format!("Falha ao escrever corpo inicial no upstream do túnel: {e}"))?;
    }

    match delimitacao {
        DelimitacaoCorpoReq::Nenhum | DelimitacaoCorpoReq::ContentLength(0) => {}
        DelimitacaoCorpoReq::ContentLength(n) => {
            let mut restante = n - sobra.len();
            let mut body_tmp = [0u8; 4096];
            while restante > 0 {
                let lim = restante.min(body_tmp.len());
                let lido = tokio::time::timeout(
                    Duration::from_secs(30),
                    cliente.read(&mut body_tmp[..lim]),
                )
                .await
                .map_err(|_| "Timeout lendo corpo no túnel local.".to_owned())?
                .map_err(|e| format!("Falha ao ler corpo no túnel local: {e}"))?;
                if lido == 0 {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Corpo HTTP truncado antes de Content-Length.".to_owned());
                }
                upstream
                    .write_all(&body_tmp[..lido])
                    .await
                    .map_err(|e| format!("Falha ao escrever corpo no upstream do túnel: {e}"))?;
                restante -= lido;
            }
        }
        DelimitacaoCorpoReq::Chunked => {
            let mut body_tmp = [0u8; 4096];
            while !ch_concluido {
                let lido =
                    tokio::time::timeout(Duration::from_secs(30), cliente.read(&mut body_tmp))
                        .await
                        .map_err(|_| "Timeout lendo chunked no túnel local.".to_owned())?
                        .map_err(|e| format!("Falha ao ler chunked no túnel local: {e}"))?;
                if lido == 0 {
                    responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                    return Err("Corpo chunked truncado antes do terminador.".to_owned());
                }
                match parser_ch.avancar(&body_tmp[..lido]) {
                    Ok(Some(usados)) => {
                        if usados < lido {
                            responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request")
                                .await;
                            return Err("Bytes extras após terminador chunked no túnel.".to_owned());
                        }
                        upstream
                            .write_all(&body_tmp[..usados])
                            .await
                            .map_err(|e| format!("Falha ao escrever chunked no upstream: {e}"))?;
                        ch_concluido = true;
                    }
                    Ok(None) => {
                        upstream
                            .write_all(&body_tmp[..lido])
                            .await
                            .map_err(|e| format!("Falha ao escrever chunked no upstream: {e}"))?;
                    }
                    Err(e) => {
                        responder_erro_http_local(&mut cliente, "HTTP/1.1 400 Bad Request").await;
                        return Err(e);
                    }
                }
            }
        }
    }

    let _ = upstream.shutdown().await;
    let _ = copy(&mut upstream, &mut cliente).await;
    Ok(())
}

// ------------------------------------------------------------------ porta MCP `orq_proxies`

fn limpar_para_cerca(bruto: &str) -> String {
    let mut s = String::with_capacity(bruto.len());
    for c in bruto.chars() {
        if matches!(c, '\n' | '\r' | '\t') || c >= ' ' {
            s.push(c);
        }
    }
    let mut out = s;
    for tag in ["<resposta-via-proxy", "</resposta-via-proxy"] {
        let lower = out.to_ascii_lowercase();
        if lower.contains(tag) {
            out = out.replace(tag, &tag.replacen('<', "‹", 1));
            out = out.replace(
                &tag.to_ascii_uppercase(),
                &tag.to_ascii_uppercase().replacen('<', "‹", 1),
            );
        }
    }
    out
}

fn escolher_proxy_para_agente(
    proxies: Vec<RegistroProxy>,
    alvo: Option<&str>,
    pais: Option<&str>,
) -> Result<RegistroProxy, Recusa> {
    if let Some(ref k) = alvo.map(str::trim).filter(|s| !s.is_empty()) {
        let encontrado = proxies
            .into_iter()
            .find(|p| p.id == *k || p.slug.eq_ignore_ascii_case(k))
            .ok_or_else(|| Recusa::nao_encontrado(format!("Proxy \"{k}\" não encontrado.")))?;
        if !encontrado.habilitado || !encontrado.permitir_agentes {
            return Err(Recusa::proibido(format!(
                "proxy.uso_agente_bloqueado: O proxy \"{}\" está desligado ou bloqueado para agentes.",
                encontrado.slug
            )));
        }
        return Ok(encontrado);
    }

    let pais_norm = pais.map(|s| s.trim().to_ascii_uppercase());
    let mut candidatos: Vec<RegistroProxy> = proxies
        .into_iter()
        .filter(|p| p.habilitado && p.permitir_agentes)
        .filter(|p| {
            pais_norm
                .as_deref()
                .is_none_or(|pn| p.pais.as_deref() == Some(pn))
        })
        .collect();
    if candidatos.is_empty() {
        return Err(Recusa::indisponivel(
            "Nenhum proxy habilitado e liberado para agentes atende aos critérios.",
        ));
    }
    candidatos.sort_by_key(|p| {
        let nao_padrao = usize::from(!(p.padrao && p.estado != "indisponivel"));
        let rank_estado = match p.estado.as_str() {
            "conectado" => 0usize,
            "nao_conferido" => 1,
            "degradado" => 2,
            _ => 3,
        };
        let lat = p.ultima_latencia_ms.unwrap_or(999_999);
        (nao_padrao, rank_estado, lat, p.slug.clone())
    });
    if candidatos[0].estado == "indisponivel" {
        return Err(Recusa::indisponivel(format!(
            "O proxy \"{}\" está indisponível no momento.",
            candidatos[0].slug
        )));
    }
    Ok(candidatos.remove(0))
}

fn srv_do_vinculo(v: &VinculoSrv) -> Result<Arc<Srv>, Recusa> {
    v.get().and_then(Weak::upgrade).ok_or_else(|| {
        Recusa::indisponivel("Servidor ainda não conectado ao gerenciador de proxies.")
    })
}

/// Porta MCP da ferramenta `orq_proxies` (`orq.proxies.*` no Code Mode).
pub struct PortaProxiesMcp {
    pub vinculo: VinculoSrv,
}

impl nucleo_mcp::mcp::PortaFerramentaMcp for PortaProxiesMcp {
    fn chamar<'a>(
        &'a self,
        _nome_canonico: &'a str,
        ctx: &'a nucleo_mcp::mcp::ContextoChamadaMcp,
        args: Value,
    ) -> nucleo_mcp::mcp::FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let srv = srv_do_vinculo(&self.vinculo)?;
            let nucleo = srv
                .nucleo()
                .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
            let Some(obj) = args.as_object() else {
                return Err(Recusa::entrada_invalida(
                    "Argumentos de orq_proxies devem ser um objeto JSON.",
                ));
            };
            let acao = obj
                .get("acao")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let pool = &nucleo.bancos.nucleo.pool;
            let ator = if ctx.email.trim().is_empty() {
                "agente"
            } else {
                ctx.email.trim()
            };
            let conv_id = (ctx.conversa_id > 0).then_some(ctx.conversa_id);
            let token_ext = ctx.externo.as_ref().map(|e| e.token_id.as_str());
            let est = estado_proxies(&srv);
            encerrar_tuneis_expirados(&est, agora_s());

            let saida = match acao {
                "listar" => {
                    let pais = obj.get("pais").and_then(Value::as_str);
                    let incluir_indisp = obj
                        .get("incluir_indisponiveis")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let todos = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
                    let visiveis: Vec<Value> = todos
                        .iter()
                        .filter(|p| p.habilitado && p.permitir_agentes)
                        .filter(|p| incluir_indisp || p.estado != "indisponivel")
                        .filter(|p| {
                            pais.is_none_or(|c| {
                                p.pais
                                    .as_deref()
                                    .is_some_and(|pc| pc.eq_ignore_ascii_case(c.trim()))
                            })
                        })
                        .map(RegistroProxy::json_agente)
                        .collect();
                    let tuneis_ativos: Vec<Value> = travar(&est.tuneis)
                        .values()
                        .filter(|t| tunel_pertence_ao_chamador(t, ator, conv_id, token_ext))
                        .map(TunelProxyAtivo::json_info)
                        .collect();
                    json!({
                        "ok": true,
                        "proxies": visiveis,
                        "resumo": calcular_resumo(&todos, tuneis_ativos.len()),
                        "tuneis_ativos": tuneis_ativos,
                    })
                }
                "status" => {
                    let alvo = obj.get("proxy").and_then(Value::as_str);
                    let pais = obj.get("pais").and_then(Value::as_str);
                    let todos = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
                    let reg = escolher_proxy_para_agente(todos, alvo, pais)?;
                    let usos = listar_usos_recentes_db(
                        pool,
                        FiltroUsosHist {
                            proxy_id: Some(&reg.id),
                            atores: Some((ator, ator)),
                            conversa: Some(conv_id),
                            admin: false,
                            limite: 5,
                        },
                    )
                    .await
                    .map_err(erro_api_para_recusa)?;
                    json!({
                        "ok": true,
                        "proxy": reg.json_agente(),
                        "usos_recentes": usos,
                    })
                }
                "testar" => {
                    let alvo = obj.get("proxy").and_then(Value::as_str);
                    let pais = obj.get("pais").and_then(Value::as_str);
                    let todos = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
                    let reg = escolher_proxy_para_agente(todos, alvo, pais)?;
                    let r = executar_sonda_proxy(
                        pool,
                        nucleo,
                        &reg,
                        ator,
                        Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                        &url_sonda_efetiva(),
                        false,
                    )
                    .await;
                    serde_json::to_value(&r).unwrap_or_else(|_| json!({ "ok": r.ok }))
                }
                "requisitar" => {
                    let url_str = obj
                        .get("url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Recusa::entrada_invalida(
                                "Informe \"url\" (http:// ou https://) para orq_proxies(acao=\"requisitar\").",
                            )
                        })?;
                    let metodo = obj
                        .get("metodo")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("GET")
                        .to_ascii_uppercase();
                    if !matches!(
                        metodo.as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
                    ) {
                        return Err(Recusa::entrada_invalida(
                            "Método HTTP inválido (use GET, HEAD, POST, PUT, PATCH ou DELETE).",
                        ));
                    }
                    let timeout_ms = obj
                        .get("timeout_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(TIMEOUT_REQ_PADRAO_MS)
                        .clamp(1_000, TIMEOUT_REQ_MAX_MS);
                    let max_bytes = obj
                        .get("max_bytes")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(MAX_BYTES_REQ_PADRAO)
                        .clamp(1_024, MAX_BYTES_REQ_TETO);
                    let corpo = obj.get("corpo").and_then(Value::as_str);
                    let mut cabecalhos = Vec::new();
                    if let Some(m) = obj.get("cabecalhos").and_then(Value::as_object) {
                        for (k, v) in m {
                            if let Some(vs) = v.as_str() {
                                cabecalhos.push((k.clone(), vs.to_owned()));
                            }
                        }
                    }
                    let alvo = obj.get("proxy").and_then(Value::as_str);
                    let pais = obj.get("pais").and_then(Value::as_str);
                    let todos = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
                    let reg = escolher_proxy_para_agente(todos, alvo, pais)?;
                    let auth = reg.decifrar_auth(nucleo).map_err(Recusa::indisponivel)?;
                    let spec = SpecProxyDial {
                        protocolo: reg.protocolo,
                        host: reg.host.clone(),
                        porta: reg.porta,
                        auth: auth.clone(),
                    };
                    let ini = Instant::now();
                    let resp = requisitar_via_proxy(
                        &spec,
                        PedidoProxy {
                            url_inicial: url_str,
                            metodo: &metodo,
                            cabecalhos: &cabecalhos,
                            corpo,
                            max_bytes,
                            timeout: Duration::from_millis(timeout_ms),
                            permitir_loopback_teste: false,
                        },
                    )
                    .await;
                    let lat_ms = i64::try_from(ini.elapsed().as_millis()).unwrap_or(i64::MAX);
                    let agora = agora_s();
                    let dest_host = validar_url_sintaxe(url_str).ok().map(|v| v.host);

                    match resp {
                        Ok(r) => {
                            let _ = sqlx::query(
                                "UPDATE proxies_conectados SET total_usos = total_usos + 1, ultimo_uso_em = ?1 WHERE id = ?2",
                            )
                            .bind(agora)
                            .bind(&reg.id)
                            .execute(pool)
                            .await;
                            let _ = registrar_uso_hist(
                                pool,
                                &reg.id,
                                &reg.slug,
                                "requisicao",
                                ator,
                                conv_id,
                                dest_host.as_deref(),
                                Some(r.status),
                                Some(lat_ms),
                                true,
                                None,
                                agora,
                            )
                            .await;
                            if ctx.conversa_id > 0 {
                                nucleo
                                    .codemode
                                    .registrar_contaminacao_externa(
                                        ator,
                                        ctx.conversa_id,
                                        &r.url_final,
                                        agora_ms(),
                                    )
                                    .await;
                            }
                            let texto_bruto = String::from_utf8_lossy(&r.corpo);
                            let cercado = format!(
                                "<resposta-via-proxy proxy=\"{}\" status=\"{}\" url=\"{}\">\n{}\n</resposta-via-proxy>",
                                reg.slug,
                                r.status,
                                r.url_final.replace('"', ""),
                                limpar_para_cerca(&texto_bruto)
                            );
                            json!({
                                "ok": true,
                                "proxy": reg.slug,
                                "protocolo": reg.protocolo.as_str(),
                                "ip_saida": reg.ultimo_ip_saida,
                                "url_final": r.url_final,
                                "status": r.status,
                                "content_type": r.content_type,
                                "truncado": r.truncado,
                                "latencia_ms": lat_ms,
                                "conteudo": cercado,
                            })
                        }
                        Err(e) => {
                            let msg = mascarar_erro_proxy(
                                &e,
                                Some((&spec.host, spec.porta)),
                                auth.as_ref(),
                            );
                            let _ = sqlx::query(
                                "UPDATE proxies_conectados SET total_usos = total_usos + 1, total_falhas = total_falhas + 1, ultimo_uso_em = ?1 WHERE id = ?2",
                            )
                            .bind(agora)
                            .bind(&reg.id)
                            .execute(pool)
                            .await;
                            let _ = registrar_uso_hist(
                                pool,
                                &reg.id,
                                &reg.slug,
                                "requisicao",
                                ator,
                                conv_id,
                                dest_host.as_deref(),
                                None,
                                Some(lat_ms),
                                false,
                                Some(&msg),
                                agora,
                            )
                            .await;
                            return Err(Recusa::nova(502, msg));
                        }
                    }
                }
                "abrir_tunel" => {
                    let alvo = obj.get("proxy").and_then(Value::as_str);
                    let pais = obj.get("pais").and_then(Value::as_str);
                    let ttl_s = obj
                        .get("ttl_s")
                        .and_then(Value::as_i64)
                        .unwrap_or(TTL_TUNEL_PADRAO_S);
                    let todos = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
                    let reg = escolher_proxy_para_agente(todos, alvo, pais)?;
                    let info = abrir_tunel_para_agente(
                        &srv, nucleo, &reg, ator, conv_id, token_ext, ttl_s, false,
                    )
                    .await
                    .map_err(erro_api_para_recusa)?;
                    json!({ "ok": true, "tunel": info })
                }
                "listar_tuneis" => {
                    let lista: Vec<Value> = travar(&est.tuneis)
                        .values()
                        .filter(|t| tunel_pertence_ao_chamador(t, ator, conv_id, token_ext))
                        .map(TunelProxyAtivo::json_info)
                        .collect();
                    json!({ "ok": true, "tuneis": lista })
                }
                "fechar_tunel" => {
                    let tid = obj
                        .get("tunel_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Recusa::entrada_invalida(
                                "Informe \"tunel_id\" ao chamar orq_proxies(acao=\"fechar_tunel\").",
                            )
                        })?;
                    let rem = {
                        let mut mapa = travar(&est.tuneis);
                        match mapa.get(tid) {
                            Some(t) if !tunel_pertence_ao_chamador(t, ator, conv_id, token_ext) => {
                                return Err(Recusa::proibido(
                                    "Este túnel pertence a outro usuário ou conversa.",
                                ));
                            }
                            Some(_) => mapa.remove(tid),
                            None => None,
                        }
                    };
                    match rem {
                        Some(t) => {
                            t.encerrar();
                            json!({ "ok": true, "tunel_id": tid })
                        }
                        None => return Err(Recusa::nao_encontrado("Túnel não encontrado.")),
                    }
                }
                "listar_provedores" => {
                    let _chamador =
                        crate::admin_chat::verificar_chamador_admin_chat(&srv, ctx).await?;
                    let provedores = crate::proxies_provedores::listar_provedores_json(pool)
                        .await
                        .map_err(erro_api_para_recusa)?;
                    json!({
                        "ok": true,
                        "provedores": provedores,
                        "provedores_suportados": crate::proxies_provedores::catalogo_provedores_suportados_json(),
                    })
                }
                "criar"
                | "atualizar"
                | "remover"
                | "testar_todos"
                | "conectar_provedor"
                | "sincronizar_provedor"
                | "remover_provedor" => {
                    let chamador =
                        crate::admin_chat::verificar_chamador_admin_chat(&srv, ctx).await?;
                    let (titulo, previa, params_san, carga) = if matches!(
                        acao,
                        "conectar_provedor" | "sincronizar_provedor" | "remover_provedor"
                    ) {
                        crate::proxies_provedores::preparar_mutacao_admin_chat_provedor(
                            &srv, &chamador, acao, obj,
                        )
                        .await?
                    } else {
                        preparar_mutacao_admin_chat_proxy(&srv, &chamador, acao, obj).await?
                    };
                    crate::admin_chat::despachar_mutacao_admin(
                        &srv,
                        &chamador,
                        "proxies",
                        acao,
                        &titulo,
                        &previa,
                        &params_san,
                        &carga,
                    )
                    .await?
                }
                outro => {
                    return Err(Recusa::entrada_invalida(format!(
                        "Ação de orq_proxies inválida: \"{outro}\"."
                    )));
                }
            };

            Ok(serde_json::to_string_pretty(&saida).unwrap_or_else(|_| "{}".to_owned()))
        })
    }
}

// ------------------------------------------------------------------ controle admin pelo chat/Caixa (Fase 1)

fn obj_str_opc(obj: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    obj.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

async fn extrair_fonte_segredo_proxy(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<(zeroize::Zeroizing<String>, String)>, Recusa> {
    let lit = obj
        .get("senha")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let cofre = obj_str_opc(obj, "senha_cofre");
    let env_arq = obj_str_opc(obj, "senha_env_arquivo");
    let env_ch = obj_str_opc(obj, "senha_env_chave");

    let mut fontes = 0usize;
    if lit.is_some() {
        fontes += 1;
    }
    if cofre.is_some() {
        fontes += 1;
    }
    if env_arq.is_some() || env_ch.is_some() {
        fontes += 1;
    }
    if fontes > 1 {
        return Err(Recusa::entrada_invalida(
            "Informe apenas uma fonte de senha (senha, senha_cofre ou senha_env_arquivo+senha_env_chave).",
        ));
    }
    if let Some(s) = lit {
        let f = crate::admin_chat::FonteSegredoChat::Literal(zeroize::Zeroizing::new(s.to_owned()));
        return Ok(Some(
            crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?,
        ));
    }
    if let Some(nome) = cofre {
        let f = crate::admin_chat::FonteSegredoChat::Cofre(nome);
        return Ok(Some(
            crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?,
        ));
    }
    if env_arq.is_some() || env_ch.is_some() {
        let (Some(caminho), Some(chave)) = (env_arq, env_ch) else {
            return Err(Recusa::entrada_invalida(
                "Para usar arquivo .env, informe senha_env_arquivo e senha_env_chave juntos.",
            ));
        };
        let f = crate::admin_chat::FonteSegredoChat::EnvArquivo { caminho, chave };
        return Ok(Some(
            crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?,
        ));
    }
    Ok(None)
}

async fn preparar_mutacao_admin_chat_proxy(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    acao: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<(String, String, Value, Value), Recusa> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    let pool = &nucleo.bancos.nucleo.pool;

    match acao {
        "testar_todos" => Ok((
            "Testar todos os proxies".to_owned(),
            "Executa sonda de saída em todos os proxies habilitados.".to_owned(),
            json!({ "acao": "testar_todos" }),
            json!({ "acao": "testar_todos" }),
        )),
        "remover" => {
            let alvo = obj_str_opc(obj, "proxy")
                .or_else(|| obj_str_opc(obj, "slug"))
                .ok_or_else(|| {
                    Recusa::entrada_invalida("Informe \"proxy\" (id ou slug) para remover.")
                })?;
            let atual = obter_proxy_por_id_ou_slug(pool, &alvo)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| {
                    Recusa::nao_encontrado(format!("Proxy \"{alvo}\" não encontrado."))
                })?;
            Ok((
                format!("Remover proxy {}", atual.slug),
                format!(
                    "Remove o proxy \"{}\" ({}://{}:{}) e encerra túneis abertos.",
                    atual.slug,
                    atual.protocolo.as_str(),
                    atual.host,
                    atual.porta
                ),
                json!({ "proxy": atual.slug, "id": atual.id }),
                json!({ "proxy": atual.id }),
            ))
        }
        "criar" => {
            let nome = obj_str_opc(obj, "nome")
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"nome\" para criar o proxy."))?;
            let protocolo = obj_str_opc(obj, "protocolo").unwrap_or_else(|| "socks5h".to_owned());
            if ProtocoloProxy::parse(&protocolo).is_none() {
                return Err(Recusa::entrada_invalida(
                    "Protocolo deve ser socks5h, socks5, http ou https.",
                ));
            }
            let host = obj_str_opc(obj, "host")
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"host\" para criar o proxy."))?;
            let host_val = validar_host_proxy(&host).map_err(Recusa::entrada_invalida)?;
            let porta = obj
                .get("porta")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p >= 1)
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"porta\" entre 1 e 65535."))?;
            let seg = extrair_fonte_segredo_proxy(srv, chamador, obj).await?;
            let senha_rotulo = seg.as_ref().map(|(_, r)| r.clone());
            let mut carga = json!({
                "nome": nome,
                "protocolo": protocolo,
                "host": host_val,
                "porta": porta,
                "testar_apos": obj.get("testar_apos").and_then(Value::as_bool).unwrap_or(true),
            });
            let mut params = json!({
                "nome": nome,
                "protocolo": protocolo,
                "host": host_val,
                "porta": porta,
                "testar_apos": obj.get("testar_apos").and_then(Value::as_bool).unwrap_or(true),
            });
            for k in ["slug", "usuario", "origem", "regiao", "pais", "notas"] {
                if let Some(v) = obj_str_opc(obj, k) {
                    carga[k] = json!(v);
                    params[k] = json!(v);
                }
            }
            for k in ["habilitado", "permitir_agentes", "padrao"] {
                if let Some(v) = obj.get(k).and_then(Value::as_bool) {
                    carga[k] = json!(v);
                    params[k] = json!(v);
                }
            }
            if let Some((val, rot)) = seg {
                carga["senha"] = json!(val.as_str());
                params["senha_fonte"] = json!(rot);
            }
            let previa = format!(
                "Criar proxy \"{nome}\": {protocolo}://{host_val}:{porta} (senha: {})",
                senha_rotulo.as_deref().unwrap_or("sem senha")
            );
            Ok((format!("Criar proxy {nome}"), previa, params, carga))
        }
        "atualizar" => {
            let alvo = obj_str_opc(obj, "proxy")
                .or_else(|| obj_str_opc(obj, "slug"))
                .ok_or_else(|| {
                    Recusa::entrada_invalida("Informe \"proxy\" (id ou slug) para atualizar.")
                })?;
            let atual = obter_proxy_por_id_ou_slug(pool, &alvo)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| {
                    Recusa::nao_encontrado(format!("Proxy \"{alvo}\" não encontrado."))
                })?;
            if let Some(p) = obj_str_opc(obj, "protocolo")
                && ProtocoloProxy::parse(&p).is_none()
            {
                return Err(Recusa::entrada_invalida(
                    "Protocolo deve ser socks5h, socks5, http ou https.",
                ));
            }
            if let Some(h) = obj_str_opc(obj, "host") {
                validar_host_proxy(&h).map_err(Recusa::entrada_invalida)?;
            }
            let seg = extrair_fonte_segredo_proxy(srv, chamador, obj).await?;
            let mut carga = json!({
                "proxy": atual.id,
                "testar_apos": obj.get("testar_apos").and_then(Value::as_bool).unwrap_or(true),
            });
            let mut params = json!({
                "proxy": atual.slug,
                "testar_apos": obj.get("testar_apos").and_then(Value::as_bool).unwrap_or(true),
            });
            for k in [
                "nome",
                "protocolo",
                "host",
                "usuario",
                "origem",
                "regiao",
                "pais",
                "notas",
            ] {
                if let Some(v) = obj_str_opc(obj, k) {
                    carga[k] = json!(v);
                    params[k] = json!(v);
                }
            }
            if let Some(p) = obj.get("porta").and_then(Value::as_u64) {
                let porta = u16::try_from(p)
                    .ok()
                    .filter(|x| *x >= 1)
                    .ok_or_else(|| Recusa::entrada_invalida("Porta deve estar entre 1 e 65535."))?;
                carga["porta"] = json!(porta);
                params["porta"] = json!(porta);
            }
            for k in ["habilitado", "permitir_agentes", "padrao", "limpar_senha"] {
                if let Some(v) = obj.get(k).and_then(Value::as_bool) {
                    carga[k] = json!(v);
                    params[k] = json!(v);
                }
            }
            if let Some((val, rot)) = seg {
                carga["senha"] = json!(val.as_str());
                params["senha_fonte"] = json!(rot);
            }
            let previa = format!(
                "Atualizar proxy \"{}\": {}",
                atual.slug,
                serde_json::to_string(&params).unwrap_or_else(|_| "{}".to_owned())
            );
            Ok((
                format!("Atualizar proxy {}", atual.slug),
                previa,
                params,
                carga,
            ))
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação de proxy inválida: \"{outro}\"."
        ))),
    }
}

pub(crate) async fn executar_mutacao_admin_chat(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    let pool = &nucleo.bancos.nucleo.pool;
    let obj = carga
        .as_object()
        .ok_or_else(|| Recusa::entrada_invalida("Carga de mutação de proxy inválida."))?;
    let testar_apos = obj
        .get("testar_apos")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    match acao {
        "criar" => {
            let nome = obj_str_opc(obj, "nome")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"nome\" ausente."))?;
            let slug = match obj_str_opc(obj, "slug") {
                Some(s) => validar_slug_proxy(&s).map_err(erro_api_para_recusa)?,
                None => {
                    validar_slug_proxy(&gerar_slug_de_nome(&nome)).map_err(erro_api_para_recusa)?
                }
            };
            let protocolo = ProtocoloProxy::parse(
                obj.get("protocolo")
                    .and_then(Value::as_str)
                    .unwrap_or("socks5h"),
            )
            .ok_or_else(|| {
                Recusa::entrada_invalida("Protocolo deve ser socks5h, socks5, http ou https.")
            })?;
            let host = validar_host_proxy(obj.get("host").and_then(Value::as_str).unwrap_or(""))
                .map_err(Recusa::entrada_invalida)?;
            let porta = obj
                .get("porta")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p >= 1)
                .ok_or_else(|| Recusa::entrada_invalida("Porta deve estar entre 1 e 65535."))?;
            let usuario = validar_texto_opc(obj_str_opc(obj, "usuario"), 128, "usuario")
                .map_err(erro_api_para_recusa)?;
            let senha_cifrada = match obj
                .get("senha")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(s) => Some(nucleo.cofre.cifrar_no_escopo(&escopo_proxies(), s)?),
                None => None,
            };
            let origem = match obj_str_opc(obj, "origem") {
                Some(o) => OrigemProxy::parse(&o)
                    .ok_or_else(|| Recusa::entrada_invalida("Origem do proxy inválida."))?,
                None => OrigemProxy::Manual,
            };
            let regiao = validar_texto_opc(obj_str_opc(obj, "regiao"), 80, "regiao")
                .map_err(erro_api_para_recusa)?;
            let pais = validar_pais_opc(obj_str_opc(obj, "pais")).map_err(erro_api_para_recusa)?;
            let notas = validar_texto_opc(obj_str_opc(obj, "notas"), 400, "notas")
                .map_err(erro_api_para_recusa)?;
            let habilitado = obj
                .get("habilitado")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let permitir_agentes = obj
                .get("permitir_agentes")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let padrao = obj.get("padrao").and_then(Value::as_bool).unwrap_or(false);
            let estado_inicial = if habilitado {
                "nao_conferido"
            } else {
                "desligado"
            };
            let id = gerar_id_hex("px_", 12).map_err(erro_api_para_recusa)?;
            let agora = agora_s();

            let mut tx = pool
                .begin()
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies tx: {e}")))?;
            if padrao {
                sqlx::query("UPDATE proxies_conectados SET padrao = 0 WHERE padrao != 0")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| Recusa::erro_interno(format!("proxies limpar padrao: {e}")))?;
            }
            sqlx::query(
                "INSERT INTO proxies_conectados \
                 (id, slug, nome, protocolo, host, porta, usuario, senha_cifrada, origem, regiao, pais, notas, habilitado, permitir_agentes, padrao, estado, criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?18)",
            )
            .bind(&id)
            .bind(&slug)
            .bind(&nome)
            .bind(protocolo.as_str())
            .bind(&host)
            .bind(i64::from(porta))
            .bind(&usuario)
            .bind(&senha_cifrada)
            .bind(origem.as_str())
            .bind(&regiao)
            .bind(&pais)
            .bind(&notas)
            .bind(i64::from(habilitado))
            .bind(i64::from(permitir_agentes))
            .bind(i64::from(padrao))
            .bind(estado_inicial)
            .bind(&chamador.pessoa)
            .bind(agora)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                let txt = e.to_string();
                if txt.contains("UNIQUE") {
                    Recusa::conflito("Já existe um proxy conectado com esse slug.")
                } else {
                    Recusa::erro_interno(format!("proxies inserir: {e}"))
                }
            })?;
            tx.commit()
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies commit: {e}")))?;

            let mut reg = obter_proxy_por_id_ou_slug(pool, &id)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::erro_interno("Proxy recém-criado não encontrado."))?;
            let sonda = if habilitado && testar_apos {
                let s = executar_sonda_proxy(
                    pool,
                    nucleo,
                    &reg,
                    &chamador.pessoa,
                    Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                    &url_sonda_efetiva(),
                    false,
                )
                .await;
                if let Ok(Some(atualizado)) = obter_proxy_por_id_ou_slug(pool, &id).await {
                    reg = atualizado;
                }
                Some(s)
            } else {
                None
            };
            Ok(json!({ "proxy": reg.json_tela(true), "sonda": sonda }))
        }
        "atualizar" => {
            let alvo = obj_str_opc(obj, "proxy")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"proxy\" ausente."))?;
            let atual = obter_proxy_por_id_ou_slug(pool, &alvo)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::nao_encontrado("Proxy não encontrado."))?;
            let nome = obj_str_opc(obj, "nome").unwrap_or_else(|| atual.nome.clone());
            let protocolo = match obj_str_opc(obj, "protocolo") {
                Some(p) => ProtocoloProxy::parse(&p).ok_or_else(|| {
                    Recusa::entrada_invalida("Protocolo deve ser socks5h, socks5, http ou https.")
                })?,
                None => atual.protocolo,
            };
            let host = match obj_str_opc(obj, "host") {
                Some(h) => validar_host_proxy(&h).map_err(Recusa::entrada_invalida)?,
                None => atual.host.clone(),
            };
            let porta = match obj.get("porta").and_then(Value::as_u64) {
                Some(p) => u16::try_from(p)
                    .ok()
                    .filter(|x| *x >= 1)
                    .ok_or_else(|| Recusa::entrada_invalida("Porta deve estar entre 1 e 65535."))?,
                None => atual.porta,
            };
            let usuario = if obj.contains_key("usuario") {
                validar_texto_opc(obj_str_opc(obj, "usuario"), 128, "usuario")
                    .map_err(erro_api_para_recusa)?
            } else {
                atual.usuario.clone()
            };
            let limpar_senha = obj
                .get("limpar_senha")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let senha_cifrada = if limpar_senha {
                None
            } else if let Some(s) = obj
                .get("senha")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
            {
                Some(nucleo.cofre.cifrar_no_escopo(&escopo_proxies(), s)?)
            } else {
                atual.senha_cifrada.clone()
            };
            let origem = match obj_str_opc(obj, "origem") {
                Some(o) => OrigemProxy::parse(&o)
                    .ok_or_else(|| Recusa::entrada_invalida("Origem do proxy inválida."))?,
                None => atual.origem,
            };
            let regiao = if obj.contains_key("regiao") {
                validar_texto_opc(obj_str_opc(obj, "regiao"), 80, "regiao")
                    .map_err(erro_api_para_recusa)?
            } else {
                atual.regiao.clone()
            };
            let pais = if obj.contains_key("pais") {
                validar_pais_opc(obj_str_opc(obj, "pais")).map_err(erro_api_para_recusa)?
            } else {
                atual.pais.clone()
            };
            let notas = if obj.contains_key("notas") {
                validar_texto_opc(obj_str_opc(obj, "notas"), 400, "notas")
                    .map_err(erro_api_para_recusa)?
            } else {
                atual.notas.clone()
            };
            let habilitado = obj
                .get("habilitado")
                .and_then(Value::as_bool)
                .unwrap_or(atual.habilitado);
            let permitir_agentes = obj
                .get("permitir_agentes")
                .and_then(Value::as_bool)
                .unwrap_or(atual.permitir_agentes);
            let padrao = obj
                .get("padrao")
                .and_then(Value::as_bool)
                .unwrap_or(atual.padrao);
            let mudou_endpoint = protocolo != atual.protocolo
                || host != atual.host
                || porta != atual.porta
                || usuario != atual.usuario
                || limpar_senha
                || obj
                    .get("senha")
                    .and_then(Value::as_str)
                    .is_some_and(|x| !x.is_empty());
            let estado = if !habilitado {
                "desligado".to_owned()
            } else if mudou_endpoint || atual.estado == "desligado" {
                "nao_conferido".to_owned()
            } else {
                atual.estado.clone()
            };
            let agora = agora_s();

            let mut tx = pool
                .begin()
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies patch tx: {e}")))?;
            if padrao {
                sqlx::query(
                    "UPDATE proxies_conectados SET padrao = 0 WHERE id != ?1 AND padrao != 0",
                )
                .bind(&atual.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies limpar padrao: {e}")))?;
            }
            sqlx::query(
                "UPDATE proxies_conectados SET \
                 nome = ?1, protocolo = ?2, host = ?3, porta = ?4, usuario = ?5, senha_cifrada = ?6, \
                 origem = ?7, regiao = ?8, pais = ?9, notas = ?10, habilitado = ?11, \
                 permitir_agentes = ?12, padrao = ?13, estado = ?14, atualizado_em = ?15 \
                 WHERE id = ?16",
            )
            .bind(&nome)
            .bind(protocolo.as_str())
            .bind(&host)
            .bind(i64::from(porta))
            .bind(&usuario)
            .bind(&senha_cifrada)
            .bind(origem.as_str())
            .bind(&regiao)
            .bind(&pais)
            .bind(&notas)
            .bind(i64::from(habilitado))
            .bind(i64::from(permitir_agentes))
            .bind(i64::from(padrao))
            .bind(&estado)
            .bind(agora)
            .bind(&atual.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(format!("proxies update: {e}")))?;
            tx.commit()
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies patch commit: {e}")))?;

            if !habilitado || !permitir_agentes {
                let est = estado_proxies(srv);
                encerrar_tuneis_do_proxy(&est, &atual.id);
            }

            let mut reg = obter_proxy_por_id_ou_slug(pool, &atual.id)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::erro_interno("Proxy atualizado desapareceu."))?;
            let sonda = if habilitado && testar_apos {
                let s = executar_sonda_proxy(
                    pool,
                    nucleo,
                    &reg,
                    &chamador.pessoa,
                    Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                    &url_sonda_efetiva(),
                    false,
                )
                .await;
                if let Ok(Some(atualizado)) = obter_proxy_por_id_ou_slug(pool, &atual.id).await {
                    reg = atualizado;
                }
                Some(s)
            } else {
                None
            };
            Ok(json!({ "proxy": reg.json_tela(true), "sonda": sonda }))
        }
        "remover" => {
            let alvo = obj_str_opc(obj, "proxy")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"proxy\" ausente."))?;
            let atual = obter_proxy_por_id_ou_slug(pool, &alvo)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::nao_encontrado("Proxy não encontrado."))?;
            let est = estado_proxies(srv);
            encerrar_tuneis_do_proxy(&est, &atual.id);
            crate::proxies_provedores::limpar_meta_proxy(pool, &atual.id).await;
            sqlx::query("DELETE FROM proxies_conectados WHERE id = ?1")
                .bind(&atual.id)
                .execute(pool)
                .await
                .map_err(|e| Recusa::erro_interno(format!("proxies delete: {e}")))?;
            Ok(json!({ "removido": true, "id": atual.id, "slug": atual.slug }))
        }
        "testar_todos" => {
            let proxies = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
            let est = estado_proxies(srv);
            let url_sonda = url_sonda_efetiva();
            let futs = proxies.iter().filter(|p| p.habilitado).map(|p| {
                let pool_c = pool.clone();
                let sem = est.semaforo_sonda.clone();
                let pessoa = chamador.pessoa.clone();
                let u = url_sonda.clone();
                let reg = p.clone();
                async move {
                    let _p = sem.acquire().await.ok()?;
                    Some(
                        executar_sonda_proxy(
                            &pool_c,
                            nucleo,
                            &reg,
                            &pessoa,
                            Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                            &u,
                            false,
                        )
                        .await,
                    )
                }
            });
            let resultados: Vec<ResultadoSonda> =
                join_all(futs).await.into_iter().flatten().collect();
            let atualizados = listar_todos_db(pool).await.map_err(erro_api_para_recusa)?;
            let n_tuneis = travar(&est.tuneis).len();
            Ok(json!({
                "resultados": resultados,
                "resumo": calcular_resumo(&atualizados, n_tuneis),
            }))
        }
        "conectar_provedor" | "sincronizar_provedor" | "remover_provedor" => {
            crate::proxies_provedores::executar_mutacao_admin_chat_provedor(
                srv, chamador, acao, carga,
            )
            .await
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação de proxy inválida: \"{outro}\"."
        ))),
    }
}

pub(crate) fn erro_api_para_recusa(e: ErroApi) -> Recusa {
    Recusa::nova(e.status, e.mensagem)
}

// ------------------------------------------------------------------ laço I-2 (sonda periódica e poda)

pub(crate) async fn ao_subir(_srv: &Arc<Srv>, _nucleo: &Arc<NucleoDominio>) -> Result<(), Recusa> {
    Ok(())
}

pub(crate) async fn manutencao(
    srv: &Arc<Srv>,
    nucleo: &Arc<NucleoDominio>,
    agora_ms_val: i64,
) -> Vec<(String, u64)> {
    let est = estado_proxies(srv);
    let agora = agora_ms_val / 1000;
    encerrar_tuneis_expirados(&est, agora);

    let ult = est.ultima_manutencao_s.load(Ordering::Relaxed);
    if agora.saturating_sub(ult) < INTERVALO_SONDA_AUTO_S {
        return Vec::new();
    }
    est.ultima_manutencao_s.store(agora, Ordering::Relaxed);

    let pool = &nucleo.bancos.nucleo.pool;
    let Ok(todos) = listar_todos_db(pool).await else {
        return Vec::new();
    };
    let vencidos: Vec<RegistroProxy> = todos
        .into_iter()
        .filter(|p| {
            p.habilitado
                && p.ultima_sonda_em
                    .is_none_or(|t| agora.saturating_sub(t) >= INTERVALO_SONDA_AUTO_S)
        })
        .take(MAX_SONDAS_POR_VOLTA)
        .collect();
    let url_sonda = url_sonda_efetiva();
    let mut sondadas = 0u64;
    for p in &vencidos {
        let _r = executar_sonda_proxy(
            pool,
            nucleo,
            p,
            "manutencao",
            Duration::from_millis(TIMEOUT_SONDA_AUTO_MS),
            &url_sonda,
            false,
        )
        .await;
        sondadas += 1;
    }

    // Poda retenção de histórico (> 30 dias ou excedente acima de 500 linhas)
    let limite_em = agora.saturating_sub(RETENC_HIST_DIAS_S);
    let mut podadas = 0u64;
    if let Ok(r) = sqlx::query("DELETE FROM proxies_usos_hist WHERE em < ?1")
        .bind(limite_em)
        .execute(pool)
        .await
    {
        podadas += r.rows_affected();
    }
    if let Ok(r) = sqlx::query(
        "DELETE FROM proxies_usos_hist WHERE id NOT IN \
         (SELECT id FROM proxies_usos_hist ORDER BY id DESC LIMIT ?1)",
    )
    .bind(RETENC_HIST_MAX_LINHAS)
    .execute(pool)
    .await
    {
        podadas += r.rows_affected();
    }
    let mut cont = Vec::new();
    if sondadas > 0 {
        cont.push(("proxies.sondas".to_owned(), sondadas));
    }
    if podadas > 0 {
        cont.push(("proxies.hist_podado".to_owned(), podadas));
    }
    cont
}

// ------------------------------------------------------------------ testes unitários

fn recusa_para_erro_api(r: Recusa) -> ErroApi {
    ErroApi::novo(r.status, "proxy.operacao_recusada", &r.mensagem, false)
}

fn px_norm_bool(obj: &serde_json::Map<String, Value>, k: &str) -> Option<bool> {
    match obj.get(k)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "sim" => Some(true),
            "false" | "0" | "nao" | "não" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) async fn operar_proxy(
    srv: &Srv,
    pessoa: &str,
    email: &str,
    acao: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "nucleo.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let pool = nucleo.bancos.nucleo.pool.clone();
    let est = estado_proxies(srv);
    let obj_in = dados.as_object().ok_or_else(|| {
        ErroApi::novo(
            400,
            "proxy.campo_invalido",
            "Dados devem ser objeto.",
            false,
        )
    })?;

    match acao {
        "listar" => {
            encerrar_tuneis_expirados(&est, agora_s());
            let proxies = listar_todos_db(&pool).await?;
            let tuneis_ativos = travar(&est.tuneis).len();
            let resumo = calcular_resumo(&proxies, tuneis_ativos);
            let lista: Vec<Value> = proxies.iter().map(|p| p.json_tela(true)).collect();
            Ok(json!({ "ok": true, "proxies": lista, "resumo": resumo }))
        }
        "testar" => {
            let alvo = obj_str_opc(obj_in, "proxy")
                .or_else(|| obj_str_opc(obj_in, "slug"))
                .ok_or_else(|| {
                    ErroApi::novo(
                        400,
                        "proxy.campo_invalido",
                        "Informe --proxy (id ou slug).",
                        false,
                    )
                })?;
            let reg = obter_proxy_por_id_ou_slug(&pool, &alvo)
                .await?
                .ok_or_else(|| ErroApi::nao_encontrado("Proxy não encontrado."))?;
            let resultado = executar_sonda_proxy(
                &pool,
                nucleo,
                &reg,
                pessoa,
                Duration::from_millis(TIMEOUT_SONDA_MANUAL_MS),
                &url_sonda_efetiva(),
                false,
            )
            .await;
            let atualizado = obter_proxy_por_id_ou_slug(&pool, &reg.id)
                .await?
                .unwrap_or(reg);
            Ok(json!({
                "ok": true,
                "resultado": resultado,
                "proxy": atualizado.json_tela(true),
            }))
        }
        "criar" | "atualizar" | "remover" | "testar-todos" => {
            let acao_mcp = if acao == "testar-todos" {
                "testar_todos"
            } else {
                acao
            };
            let mut norm = obj_in.clone();
            if let Some(Value::String(ps)) = norm.get("porta").cloned() {
                let p: u64 = ps.trim().parse().map_err(|_| {
                    ErroApi::novo(
                        400,
                        "proxy.campo_invalido",
                        "porta deve ser inteiro entre 1 e 65535.",
                        false,
                    )
                })?;
                norm.insert("porta".to_owned(), json!(p));
            }
            for k in [
                "habilitado",
                "permitir_agentes",
                "padrao",
                "limpar_senha",
                "testar_apos",
            ] {
                if let Some(b) = px_norm_bool(obj_in, k) {
                    norm.insert(k.to_owned(), json!(b));
                }
            }
            if px_norm_bool(obj_in, "desabilitar") == Some(true) {
                norm.insert("habilitado".to_owned(), json!(false));
                norm.remove("desabilitar");
            }
            if px_norm_bool(obj_in, "bloquear_agentes") == Some(true) {
                norm.insert("permitir_agentes".to_owned(), json!(false));
                norm.remove("bloquear_agentes");
            }
            let chamador = crate::admin_chat::ChamadorAdminChat {
                pessoa: pessoa.to_owned(),
                email: email.to_owned(),
                conversa_id: 0,
                agente: "operador_local".to_owned(),
                area_trabalho: nucleo.area_casa.clone(),
                eh_rotina: false,
            };
            let (titulo, previa, params_san, carga) =
                preparar_mutacao_admin_chat_proxy(srv, &chamador, acao_mcp, &norm)
                    .await
                    .map_err(recusa_para_erro_api)?;
            if ensaiar {
                return Ok(json!({
                    "ok": true,
                    "ensaio": true,
                    "acao": acao_mcp,
                    "titulo": titulo,
                    "previa": previa,
                    "parametros": params_san,
                }));
            }
            executar_mutacao_admin_chat(srv, &chamador, acao_mcp, &carga)
                .await
                .map_err(recusa_para_erro_api)
        }
        "listar-provedores" | "provedores" => {
            let provedores = crate::proxies_provedores::listar_provedores_json(&pool).await?;
            Ok(json!({
                "ok": true,
                "provedores": provedores,
                "provedores_suportados": crate::proxies_provedores::catalogo_provedores_suportados_json(),
            }))
        }
        "conectar-provedor" | "sincronizar-provedor" | "remover-provedor" => {
            let acao_mcp = match acao {
                "conectar-provedor" => "conectar_provedor",
                "sincronizar-provedor" => "sincronizar_provedor",
                _ => "remover_provedor",
            };
            let mut norm = obj_in.clone();
            for k in [
                "permitir_agentes_padrao",
                "desligar_ausentes",
                "sincronizar_agora",
                "testar_apos",
                "remover_proxies",
            ] {
                if let Some(b) = px_norm_bool(obj_in, k) {
                    norm.insert(k.to_owned(), json!(b));
                }
            }
            let chamador = crate::admin_chat::ChamadorAdminChat {
                pessoa: pessoa.to_owned(),
                email: email.to_owned(),
                conversa_id: 0,
                agente: "operador_local".to_owned(),
                area_trabalho: nucleo.area_casa.clone(),
                eh_rotina: false,
            };
            let prep = crate::proxies_provedores::preparar_mutacao_admin_chat_provedor(
                srv, &chamador, acao_mcp, &norm,
            )
            .await;
            if let Some(Value::String(s)) = norm.get_mut("api_key") {
                use zeroize::Zeroize as _;
                s.zeroize();
            }
            let (titulo, previa, params_san, mut carga) = prep.map_err(recusa_para_erro_api)?;
            if ensaiar {
                if let Some(Value::String(s)) = carga.get_mut("api_key") {
                    use zeroize::Zeroize as _;
                    s.zeroize();
                }
                return Ok(json!({
                    "ok": true,
                    "ensaio": true,
                    "acao": acao_mcp,
                    "titulo": titulo,
                    "previa": previa,
                    "parametros": params_san,
                }));
            }
            let res = crate::proxies_provedores::executar_mutacao_admin_chat_provedor(
                srv, &chamador, acao_mcp, &carga,
            )
            .await;
            if let Some(Value::String(s)) = carga.get_mut("api_key") {
                use zeroize::Zeroize as _;
                s.zeroize();
            }
            res.map_err(recusa_para_erro_api)
        }
        outro => Err(ErroApi::novo(
            400,
            "operador.acao_desconhecida",
            &format!("Ação de proxy desconhecida: {outro}."),
            false,
        )),
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn parsear_url_proxy_aceita_formatos_com_e_sem_auth_e_ipv6() {
        let url_a = format!("socks5h://{}:{}@198.51.100.10:1080", "usuario", "s3nh4");
        let a = parsear_url_proxy(&url_a).unwrap();
        assert_eq!(a.protocolo, ProtocoloProxy::Socks5h);
        assert_eq!(a.host, "198.51.100.10");
        assert_eq!(a.porta, 1080);
        assert_eq!(a.usuario.as_deref(), Some("usuario"));
        assert_eq!(a.senha.as_deref(), Some("s3nh4"));

        let b = parsear_url_proxy("http://[::1]:3128").unwrap();
        assert_eq!(b.protocolo, ProtocoloProxy::Http);
        assert_eq!(b.host, "::1");
        assert_eq!(b.porta, 3128);
        assert_eq!(b.usuario, None);

        assert!(parsear_url_proxy("ftp://1.1.1.1:21").is_err());
        assert!(parsear_url_proxy("socks5h://1.1.1.1").is_err());
    }

    #[test]
    fn formatadores_credenciais_e_exportacao_escapam_userinfo_ipv6_csv_e_env() {
        assert_eq!(codificar_userinfo("u@a:b/c#1"), "u%40a%3Ab%2Fc%231");
        let esp_url = format!("socks5h://{}:{}@79.127.208.74:50101", "u%401", "p%3A2%2F3");
        assert_eq!(
            montar_url_proxy("socks5h", "79.127.208.74", 50101, Some("u@1"), Some("p:2/3")),
            esp_url
        );
        assert_eq!(
            montar_url_proxy("http", "2001:db8::1", 8080, Some("usr"), None),
            "http://usr@[2001:db8::1]:8080"
        );
        assert_eq!(
            montar_host_porta_auth("79.127.208.74", 50101, Some("u1"), Some("p1")),
            "79.127.208.74:50101:u1:p1"
        );
        assert_eq!(
            montar_auth_host_porta("79.127.208.74", 50101, Some("u1"), Some("p1")),
            "u1:p1@79.127.208.74:50101"
        );
        assert_eq!(escapar_csv_celula("=CMD|x", true), "\"'=CMD|x\"");
        assert_eq!(escapar_csv_celula("=senha+1", false), "\"=senha+1\"");
        assert_eq!(chave_env_proxy("ps-isp-br-464dc1f7"), "PROXY_PS_ISP_BR_464DC1F7");
        let url_env = format!("socks5h://{}:{}@1.2.3.4:1080", "u", "p#1");
        assert_eq!(valor_env_seguro(&url_env), format!("'{url_env}'"));
    }

    #[tokio::test]
    async fn ssrf_r12_bloqueia_loopback_privado_e_metadados_em_destino() {
        for ruim in [
            "http://127.0.0.1:8080/teste",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1/admin",
            "http://localhost/segredo",
        ] {
            let err = validar_url_destino_proxy(ruim, false).await;
            assert!(err.is_err(), "{ruim} devia bloquear SSRF");
        }
    }

    async fn subir_target_http_mock() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let corpo = r#"{"ip":"198.51.100.10"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        corpo.len(),
                        corpo
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (porta, h)
    }

    async fn subir_proxy_socks5_mock(
        exigir_user: Option<(&'static str, &'static str)>,
    ) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut cli, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if cli.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(head[1])];
                    if cli.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if let Some((u_exp, p_exp)) = exigir_user {
                        let _ = cli.write_all(&[0x05, 0x02]).await;
                        let mut ver_u = [0u8; 2];
                        if cli.read_exact(&mut ver_u).await.is_err() {
                            return;
                        }
                        let mut ub = vec![0u8; usize::from(ver_u[1])];
                        let _ = cli.read_exact(&mut ub).await;
                        let mut pl = [0u8; 1];
                        let _ = cli.read_exact(&mut pl).await;
                        let mut pb = vec![0u8; usize::from(pl[0])];
                        let _ = cli.read_exact(&mut pb).await;
                        if ub != u_exp.as_bytes() || pb != p_exp.as_bytes() {
                            let _ = cli.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        let _ = cli.write_all(&[0x01, 0x00]).await;
                    } else {
                        let _ = cli.write_all(&[0x05, 0x00]).await;
                    }

                    let mut req = [0u8; 4];
                    if cli.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let host = match req[3] {
                        0x01 => {
                            let mut ip4 = [0u8; 4];
                            let _ = cli.read_exact(&mut ip4).await;
                            Ipv4Addr::from(ip4).to_string()
                        }
                        0x03 => {
                            let mut lb = [0u8; 1];
                            let _ = cli.read_exact(&mut lb).await;
                            let mut db = vec![0u8; usize::from(lb[0])];
                            let _ = cli.read_exact(&mut db).await;
                            String::from_utf8_lossy(&db).into_owned()
                        }
                        _ => return,
                    };
                    let mut port_b = [0u8; 2];
                    let _ = cli.read_exact(&mut port_b).await;
                    let dport = u16::from_be_bytes(port_b);

                    let Ok(mut dest) = TcpStream::connect((host.as_str(), dport)).await else {
                        let _ = cli
                            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    };
                    let _ = cli
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = copy_bidirectional(&mut cli, &mut dest).await;
                });
            }
        });
        (porta, h)
    }

    async fn subir_proxy_http_mock(basic_exp: Option<&'static str>) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut cli, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                        let Ok(n) = cli.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let txt = String::from_utf8_lossy(&buf[..end]).into_owned();
                    let mut lines = txt.split("\r\n");
                    let first = lines.next().unwrap_or("");
                    let headers: Vec<String> = lines.map(str::to_owned).collect();
                    if let Some(exp) = basic_exp {
                        let ok_auth = headers.iter().any(|l| {
                            l.to_ascii_lowercase().starts_with("proxy-authorization:")
                                && l.contains(exp)
                        });
                        if !ok_auth {
                            let _ = cli
                                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                                .await;
                            return;
                        }
                    }
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    if method.eq_ignore_ascii_case("CONNECT") {
                        let (h, p) = target.rsplit_once(':').unwrap();
                        let h_clean = h.trim_start_matches('[').trim_end_matches(']');
                        let mut dest = TcpStream::connect((h_clean, p.parse::<u16>().unwrap()))
                            .await
                            .unwrap();
                        let _ = cli
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = copy_bidirectional(&mut cli, &mut dest).await;
                    } else if let Some(rest) = target.strip_prefix("http://") {
                        let (hp, path) = rest.split_once('/').unwrap_or((rest, ""));
                        let (h, p) = if let Some(sem_c) = hp.strip_prefix('[') {
                            let (hi, dep) = sem_c.split_once(']').unwrap();
                            let po = dep.strip_prefix(':').unwrap_or("80");
                            (hi, po)
                        } else {
                            hp.rsplit_once(':').unwrap_or((hp, "80"))
                        };
                        let mut dest = TcpStream::connect((h, p.parse::<u16>().unwrap()))
                            .await
                            .unwrap();
                        let mut fwd = format!("{method} /{path} HTTP/1.1\r\n");
                        let mut tem_host = false;
                        for hdr in &headers {
                            let low = hdr.to_ascii_lowercase();
                            if low.starts_with("proxy-connection:")
                                || low.starts_with("proxy-authorization:")
                            {
                                continue;
                            }
                            if low.starts_with("host:") {
                                tem_host = true;
                            }
                            fwd.push_str(hdr);
                            fwd.push_str("\r\n");
                        }
                        if !tem_host {
                            fwd.push_str(&format!("Host: {hp}\r\n"));
                        }
                        fwd.push_str("\r\n");
                        let _ = dest.write_all(fwd.as_bytes()).await;
                        if buf.len() > end + 4 {
                            let _ = dest.write_all(&buf[end + 4..]).await;
                        }
                        let _ = copy_bidirectional(&mut cli, &mut dest).await;
                    }
                });
            }
        });
        (porta, h)
    }

    #[tokio::test]
    async fn socks5h_e_http_proxy_reais_com_auth_entregam_resposta() {
        let (t_port, _t_task) = subir_target_http_mock().await;
        let (s_port, _s_task) = subir_proxy_socks5_mock(Some(("agente", "segredo-123"))).await;
        let (h_port, _h_task) = subir_proxy_http_mock(Some("YWdlbnRlOnNlZ3JlZG8tMTIz")).await;

        let url = format!("http://127.0.0.1:{t_port}/ip");
        let spec_socks = SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta: s_port,
            auth: Some(("agente".to_owned(), Segredo::novo("segredo-123"))),
        };
        let r_socks = requisitar_via_proxy(
            &spec_socks,
            PedidoProxy {
                url_inicial: &url,
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 16384,
                timeout: Duration::from_secs(5),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(r_socks.status, 200);
        assert_eq!(
            extrair_ip_saida(&r_socks.corpo).as_deref(),
            Some("198.51.100.10")
        );

        // Senha errada é recusada e nunca vaza na mensagem de erro
        let spec_ruim = SpecProxyDial {
            auth: Some(("agente".to_owned(), Segredo::novo("SENHA_SECRETA_XYZ"))),
            ..spec_socks.clone()
        };
        let err = requisitar_via_proxy(
            &spec_ruim,
            PedidoProxy {
                url_inicial: &url,
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 16384,
                timeout: Duration::from_secs(5),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap_err();
        let mascarado = mascarar_erro_proxy(
            &err,
            Some((&spec_ruim.host, spec_ruim.porta)),
            spec_ruim.auth.as_ref(),
        );
        assert!(!mascarado.contains("SENHA_SECRETA_XYZ"));

        // Proxy HTTP com Basic auth
        let spec_http = SpecProxyDial {
            protocolo: ProtocoloProxy::Http,
            host: "127.0.0.1".to_owned(),
            porta: h_port,
            auth: Some(("agente".to_owned(), Segredo::novo("segredo-123"))),
        };
        let r_http = requisitar_via_proxy(
            &spec_http,
            PedidoProxy {
                url_inicial: &url,
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 16384,
                timeout: Duration::from_secs(5),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(r_http.status, 200);
        assert_eq!(
            extrair_ip_saida(&r_http.corpo).as_deref(),
            Some("198.51.100.10")
        );
    }

    #[tokio::test]
    async fn tunel_loopback_encaminha_para_proxy_socks5_com_auth_e_bloqueia_ssrf() {
        let (t_port, _t_task) = subir_target_http_mock().await;
        let (s_port, _s_task) = subir_proxy_socks5_mock(Some(("usuario", "p4ss"))).await;
        let spec = Arc::new(SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta: s_port,
            auth: Some(("usuario".to_owned(), Segredo::novo("p4ss"))),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunel_port = listener.local_addr().unwrap().port();
        let spec_c = Arc::clone(&spec);
        let _srv_t = tokio::spawn(async move {
            loop {
                let Ok((cli, _)) = listener.accept().await else {
                    break;
                };
                let sc = Arc::clone(&spec_c);
                tokio::spawn(async move {
                    let _ = atender_conexao_tunel_local(cli, &sc, true).await;
                });
            }
        });

        // Cliente HTTP falando com o túnel loopback (sem auth local!)
        let tunel_spec = SpecProxyDial {
            protocolo: ProtocoloProxy::Http,
            host: "127.0.0.1".to_owned(),
            porta: tunel_port,
            auth: None,
        };
        let url = format!("http://127.0.0.1:{t_port}/ip");
        let resp = requisitar_via_proxy(
            &tunel_spec,
            PedidoProxy {
                url_inicial: &url,
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 16384,
                timeout: Duration::from_secs(5),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            extrair_ip_saida(&resp.corpo).as_deref(),
            Some("198.51.100.10")
        );

        // Quando SSRF R12 está ativo (permitir_loopback_teste=false), CONNECT no túnel para 127.0.0.1 volta 403
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = l2.local_addr().unwrap().port();
        let spec_c2 = Arc::clone(&spec);
        let _srv_t2 = tokio::spawn(async move {
            let Ok((cli, _)) = l2.accept().await else {
                return;
            };
            let _ = atender_conexao_tunel_local(cli, &spec_c2, false).await;
        });
        let mut s = TcpStream::connect(("127.0.0.1", p2)).await.unwrap();
        s.write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
            .await
            .unwrap();
        let mut resp_b = [0u8; 64];
        let n = s.read(&mut resp_b).await.unwrap();
        let txt = String::from_utf8_lossy(&resp_b[..n]);
        assert!(txt.contains("403 Forbidden"), "txt={txt}");
    }

    async fn abrir_tunel_local_teste(
        spec: Arc<SpecProxyDial>,
        permitir_loopback_teste: bool,
    ) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((cli, _)) = listener.accept().await else {
                    break;
                };
                let sc = Arc::clone(&spec);
                tokio::spawn(async move {
                    let _ = atender_conexao_tunel_local(cli, &sc, permitir_loopback_teste).await;
                });
            }
        });
        (port, h)
    }

    #[tokio::test]
    async fn tunel_http_claro_rejeita_pipeline_e_smuggling_n_s04() {
        use std::sync::atomic::AtomicUsize;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let capturas = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_c = Arc::clone(&capturas);
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t_port = target_listener.local_addr().unwrap().port();
        let _t_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                hits_c.fetch_add(1, Ordering::SeqCst);
                let cap = Arc::clone(&cap_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let _ = tokio::time::timeout(Duration::from_millis(500), async {
                        loop {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                    })
                    .await;
                    travar(&cap).push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let (s_port, _s_task) = subir_proxy_socks5_mock(None).await;
        let spec = Arc::new(SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta: s_port,
            auth: None,
        });
        let (tunel_port, _tunel_task) = abrir_tunel_local_teste(spec, true).await;

        // 1. 2ª requisição pipelined no mesmo write após GET -> 400 e zero hits no target
        let mut s1 = TcpStream::connect(("127.0.0.1", tunel_port)).await.unwrap();
        let req_pipe = format!(
            "GET http://127.0.0.1:{t_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\nGET http://127.0.0.1:{t_port}/b HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n"
        );
        s1.write_all(req_pipe.as_bytes()).await.unwrap();
        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert!(
            String::from_utf8_lossy(&out1).starts_with("HTTP/1.1 400 Bad Request"),
            "resp={}",
            String::from_utf8_lossy(&out1)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2. Content-Length + Transfer-Encoding simultâneos -> 400
        let mut s2 = TcpStream::connect(("127.0.0.1", tunel_port)).await.unwrap();
        let req_cl_te = format!(
            "POST http://127.0.0.1:{t_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        s2.write_all(req_cl_te.as_bytes()).await.unwrap();
        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert!(String::from_utf8_lossy(&out2).starts_with("HTTP/1.1 400 Bad Request"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 3. Content-Length múltiplo divergente -> 400
        let mut s3 = TcpStream::connect(("127.0.0.1", tunel_port)).await.unwrap();
        let req_cl_div = format!(
            "POST http://127.0.0.1:{t_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nabcd"
        );
        s3.write_all(req_cl_div.as_bytes()).await.unwrap();
        let mut out3 = Vec::new();
        s3.read_to_end(&mut out3).await.unwrap();
        assert!(String::from_utf8_lossy(&out3).starts_with("HTTP/1.1 400 Bad Request"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 4. Chunked com bytes extras de pipeline após 0\r\n\r\n -> 400
        let mut s4 = TcpStream::connect(("127.0.0.1", tunel_port)).await.unwrap();
        let req_ch_pipe = format!(
            "POST http://127.0.0.1:{t_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET http://127.0.0.1:{t_port}/smuggled HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n"
        );
        s4.write_all(req_ch_pipe.as_bytes()).await.unwrap();
        let mut out4 = Vec::new();
        s4.read_to_end(&mut out4).await.unwrap();
        assert!(String::from_utf8_lossy(&out4).starts_with("HTTP/1.1 400 Bad Request"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 5. Requisição válida remove Connection/Keep-Alive, injeta Connection: close e ignora 2ª req tardia
        let mut s5 = TcpStream::connect(("127.0.0.1", tunel_port)).await.unwrap();
        let req_ok = format!(
            "POST http://127.0.0.1:{t_port}/um HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 5\r\n\r\nhello"
        );
        s5.write_all(req_ok.as_bytes()).await.unwrap();
        let mut out5 = Vec::new();
        s5.read_to_end(&mut out5).await.unwrap();
        assert!(String::from_utf8_lossy(&out5).starts_with("HTTP/1.1 200 OK"));
        let _ = s5
            .write_all(
                format!("GET http://127.0.0.1:{t_port}/dois HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let cap_um = travar(&capturas)[0].clone();
        assert!(!cap_um.to_ascii_lowercase().contains("keep-alive"));
        assert!(cap_um.contains("Connection: close\r\n"));
        assert!(cap_um.ends_with("hello"));
    }

    #[tokio::test]
    async fn dns_pinning_socks5h_e_http_connect_e_absolute_uri_n_s05() {
        // 1. SOCKS5h recebe ATYP=0x01 (IP pinado), nunca ATYP=0x03 (domínio)
        let atyp_visto = Arc::new(Mutex::new(Vec::<u8>::new()));
        let atyp_c = Arc::clone(&atyp_visto);
        let s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s_port = s_listener.local_addr().unwrap().port();
        let _s_task = tokio::spawn(async move {
            let Ok((mut cli, _)) = s_listener.accept().await else {
                return;
            };
            let mut h = [0u8; 3];
            let _ = cli.read_exact(&mut h).await;
            let _ = cli.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 4];
            let _ = cli.read_exact(&mut req).await;
            travar(&atyp_c).push(req[3]);
            if req[3] == 0x01 {
                let mut b = [0u8; 6];
                let _ = cli.read_exact(&mut b).await;
            }
            let _ = cli
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await;
        });

        let spec_s5h = SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta: s_port,
            auth: None,
        };
        let ip_pin = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let _ = conectar_tunel_via_proxy(
            &spec_s5h,
            "exemplo.invalid",
            &[ip_pin],
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(travar(&atyp_visto).as_slice(), &[0x01]);

        // Falha fechado quando lista de IPs está vazia
        let err_vazio = conectar_tunel_via_proxy(
            &spec_s5h,
            "exemplo.invalid",
            &[],
            443,
            Duration::from_secs(2),
        )
        .await;
        assert!(err_vazio.is_err());

        // 2. Proxy HTTP CONNECT recebe CONNECT <ip>:<porta> (IPv4 e IPv6 com colchetes únicos)
        let connects = Arc::new(Mutex::new(Vec::<String>::new()));
        let conn_c = Arc::clone(&connects);
        let h_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h_port = h_listener.local_addr().unwrap().port();
        let _h_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut cli, _)) = h_listener.accept().await else {
                    break;
                };
                let cc = Arc::clone(&conn_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = cli.read(&mut buf).await.unwrap_or(0);
                    let linha = String::from_utf8_lossy(&buf[..n])
                        .split("\r\n")
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    travar(&cc).push(linha);
                    let _ = cli
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                });
            }
        });
        let spec_http = SpecProxyDial {
            protocolo: ProtocoloProxy::Http,
            host: "127.0.0.1".to_owned(),
            porta: h_port,
            auth: None,
        };
        let _ = conectar_tunel_via_proxy(
            &spec_http,
            "exemplo.invalid",
            &[ip_pin],
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let ip6 = "::1".parse::<IpAddr>().unwrap();
        let _ = conectar_tunel_via_proxy(
            &spec_http,
            "exemplo.invalid",
            &[ip6],
            8443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let vista = travar(&connects).clone();
        assert!(
            vista
                .iter()
                .any(|l| l.starts_with("CONNECT 198.51.100.42:443 "))
        );
        assert!(vista.iter().any(|l| l.starts_with("CONNECT [::1]:8443 ")));

        // 3. HTTP em claro via proxy HTTP usa absolute-URI com IP pinado mantendo Host original
        let req_recebida = Arc::new(Mutex::new(String::new()));
        let req_c = Arc::clone(&req_recebida);
        let p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_port = p_listener.local_addr().unwrap().port();
        let _p_task = tokio::spawn(async move {
            let Ok((mut cli, _)) = p_listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let n = cli.read(&mut buf).await.unwrap_or(0);
            *travar(&req_c) = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        let spec_pin_http = SpecProxyDial {
            protocolo: ProtocoloProxy::Http,
            host: "127.0.0.1".to_owned(),
            porta: p_port,
            auth: None,
        };
        let r = requisitar_via_proxy(
            &spec_pin_http,
            PedidoProxy {
                url_inicial: "http://localhost:8080/caminho?x=1",
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 4096,
                timeout: Duration::from_secs(3),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        let bruto = travar(&req_recebida).clone();
        assert!(
            bruto.starts_with("GET http://127.0.0.1:8080/caminho?x=1 HTTP/1.1\r\n")
                || bruto.starts_with("GET http://[::1]:8080/caminho?x=1 HTTP/1.1\r\n"),
            "bruto={bruto}"
        );
        assert!(bruto.contains("Host: localhost:8080\r\n"), "bruto={bruto}");
    }

    fn ip_teste(texto: &str) -> IpAddr {
        texto.parse::<IpAddr>().unwrap()
    }

    /// Proxy SOCKS5 de teste sem saída IPv6: a pedido com ATYP=0x04 responde `rep_v6`; a pedido
    /// IPv4 responde `rep_v4` (0x00 liga de verdade no destino). Anota o ATYP de cada CONNECT.
    async fn subir_socks5_sem_saida_ipv6(
        rep_v6: u8,
        rep_v4: u8,
    ) -> (u16, Arc<Mutex<Vec<u8>>>, JoinHandle<()>) {
        let atyps = Arc::new(Mutex::new(Vec::<u8>::new()));
        let atyps_c = Arc::clone(&atyps);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = listener.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut cli, _)) = listener.accept().await else {
                    break;
                };
                let atyps_t = Arc::clone(&atyps_c);
                tokio::spawn(async move {
                    let mut saudacao = [0u8; 3];
                    if cli.read_exact(&mut saudacao).await.is_err() {
                        return;
                    }
                    let _ = cli.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 4];
                    if cli.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    travar(&atyps_t).push(req[3]);
                    match req[3] {
                        0x04 => {
                            let mut resto = [0u8; 18];
                            let _ = cli.read_exact(&mut resto).await;
                            let _ = cli
                                .write_all(&[0x05, rep_v6, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                        }
                        0x01 => {
                            let mut resto = [0u8; 6];
                            if cli.read_exact(&mut resto).await.is_err() {
                                return;
                            }
                            if rep_v4 != 0x00 {
                                let _ = cli
                                    .write_all(&[0x05, rep_v4, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                    .await;
                                return;
                            }
                            let ip = Ipv4Addr::new(resto[0], resto[1], resto[2], resto[3]);
                            let porta_dest = u16::from_be_bytes([resto[4], resto[5]]);
                            let Ok(mut dest) = TcpStream::connect((ip, porta_dest)).await else {
                                let _ = cli
                                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                    .await;
                                return;
                            };
                            let _ = cli
                                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                .await;
                            let _ = copy_bidirectional(&mut cli, &mut dest).await;
                        }
                        _ => {}
                    }
                });
            }
        });
        (porta, atyps, h)
    }

    fn spec_socks5_local(porta: u16) -> SpecProxyDial {
        SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta,
            auth: None,
        }
    }

    #[test]
    fn ordem_ips_destino_troca_de_familia_prefere_ipv4_e_respeita_o_teto() {
        let (v6a, v6b, v6c) = (
            ip_teste("2001:db8::1"),
            ip_teste("2001:db8::2"),
            ip_teste("2001:db8::3"),
        );
        let (v4a, v4b, v4c, v4d) = (
            ip_teste("198.51.100.1"),
            ip_teste("198.51.100.2"),
            ip_teste("198.51.100.3"),
            ip_teste("198.51.100.4"),
        );
        // AAAA antes do A, como o resolvedor entrega numa máquina com IPv6: a segunda tentativa
        // já é na outra família, e a terceira fica no IPv4 em vez de voltar ao outro IPv6.
        assert_eq!(
            ordem_ips_destino(&[v6a, v6b, v4a, v4b]),
            vec![v6a, v4a, v4b]
        );
        // A antes do AAAA: troca de família na segunda e volta ao IPv4 na terceira.
        assert_eq!(
            ordem_ips_destino(&[v4a, v4b, v6a, v6b]),
            vec![v4a, v6a, v4b]
        );
        // Uma família só: a ordem do resolvedor, até o teto.
        assert_eq!(
            ordem_ips_destino(&[v4a, v4b, v4c, v4d]),
            vec![v4a, v4b, v4c]
        );
        assert_eq!(ordem_ips_destino(&[v6a, v6b, v6c]), vec![v6a, v6b, v6c]);
        // IP repetido não gasta tentativa.
        assert_eq!(ordem_ips_destino(&[v4a, v4a, v4b]), vec![v4a, v4b]);
        assert_eq!(ordem_ips_destino(&[v6a]), vec![v6a]);
        assert!(ordem_ips_destino(&[]).is_empty());
    }

    #[tokio::test]
    async fn tunel_socks5_passa_ao_ipv4_quando_o_proxy_nao_alcanca_o_ipv6() {
        let (t_port, _t_task) = subir_target_http_mock().await;
        let (s_port, atyps, _s_task) = subir_socks5_sem_saida_ipv6(0x04, 0x00).await;
        let ips = [
            ip_teste("2001:db8::1"),
            ip_teste("2001:db8::2"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let mut tunel = conectar_tunel_via_proxy(
            &spec_socks5_local(s_port),
            "exemplo.invalid",
            &ips,
            t_port,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        // Recusado o IPv6, o pedido seguinte já foi ao IPv4, sem gastar tentativa no outro IPv6.
        assert_eq!(travar(&atyps).as_slice(), &[0x04, 0x01]);

        // E o túnel devolvido é o que chega ao destino.
        tunel
            .write_all(b"GET /ip HTTP/1.1\r\nHost: exemplo.invalid\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut bruto = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tunel.read_to_end(&mut bruto))
            .await
            .unwrap()
            .unwrap();
        let resp = String::from_utf8_lossy(&bruto);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains(r#"{"ip":"198.51.100.10"}"#), "resp={resp}");
    }

    #[tokio::test]
    async fn requisicao_por_socks5_sem_ipv6_chega_ao_destino_que_resolve_nas_duas_familias() {
        let (t_port, _t_task) = subir_target_http_mock().await;
        let (s_port, atyps, _s_task) = subir_socks5_sem_saida_ipv6(0x04, 0x00).await;
        // `localhost` resolve em `::1` e `127.0.0.1` (a ordem é da máquina); o destino só escuta
        // em IPv4 e o proxy só sai por IPv4.
        let url = format!("http://localhost:{t_port}/ip");
        let r = requisitar_via_proxy(
            &spec_socks5_local(s_port),
            PedidoProxy {
                url_inicial: &url,
                metodo: "GET",
                cabecalhos: &[],
                corpo: None,
                max_bytes: 4096,
                timeout: Duration::from_secs(3),
                permitir_loopback_teste: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(extrair_ip_saida(&r.corpo).as_deref(), Some("198.51.100.10"));
        assert_eq!(travar(&atyps).last().copied(), Some(0x01));
    }

    #[tokio::test]
    async fn tunel_socks5_devolve_a_ultima_recusa_e_quantos_enderecos_tentou() {
        let (s_port, atyps, _s_task) = subir_socks5_sem_saida_ipv6(0x04, 0x05).await;
        let spec = spec_socks5_local(s_port);
        let ips = [ip_teste("2001:db8::1"), ip_teste("198.51.100.42")];
        let err =
            conectar_tunel_via_proxy(&spec, "exemplo.invalid", &ips, 443, Duration::from_secs(2))
                .await
                .err()
                .unwrap();
        assert_eq!(travar(&atyps).as_slice(), &[0x04, 0x01]);
        assert_eq!(
            err,
            "SOCKS5 CONNECT falhou (conexão recusada pelo destino, rep=5). \
             Foram tentados 2 endereços do destino."
        );

        // Com um IP só, a mensagem é a de sempre.
        let err_um = conectar_tunel_via_proxy(
            &spec,
            "exemplo.invalid",
            &ips[..1],
            443,
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            err_um,
            "SOCKS5 CONNECT falhou (destino inacessível pelo proxy, rep=4)."
        );

        // Destino com muitos IPs, todos recusados: para no teto de tentativas.
        travar(&atyps).clear();
        let muitos = [
            ip_teste("2001:db8::1"),
            ip_teste("2001:db8::2"),
            ip_teste("2001:db8::3"),
            ip_teste("2001:db8::4"),
        ];
        let err_teto = conectar_tunel_via_proxy(
            &spec,
            "exemplo.invalid",
            &muitos,
            443,
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(travar(&atyps).len(), MAX_IPS_DESTINO_POR_TUNEL);
        assert!(
            err_teto.ends_with("Foram tentados 3 endereços do destino."),
            "err={err_teto}"
        );
    }

    #[tokio::test]
    async fn tunel_http_connect_tenta_outro_ip_no_502_e_nao_repete_no_407() {
        // Proxy HTTP de teste: anota a linha de cada CONNECT; a alvo IPv6 (entre colchetes)
        // responde o primeiro status, aos demais o segundo.
        async fn subir(
            status_v6: u16,
            status_v4: u16,
        ) -> (u16, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
            let linhas = Arc::new(Mutex::new(Vec::<String>::new()));
            let linhas_c = Arc::clone(&linhas);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let porta = listener.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut cli, _)) = listener.accept().await else {
                        break;
                    };
                    let linhas_t = Arc::clone(&linhas_c);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let n = cli.read(&mut buf).await.unwrap_or(0);
                        let linha = String::from_utf8_lossy(&buf[..n])
                            .split("\r\n")
                            .next()
                            .unwrap_or("")
                            .to_owned();
                        let status = if linha.starts_with("CONNECT [") {
                            status_v6
                        } else {
                            status_v4
                        };
                        travar(&linhas_t).push(linha);
                        let _ = cli
                            .write_all(format!("HTTP/1.1 {status} Teste\r\n\r\n").as_bytes())
                            .await;
                    });
                }
            });
            (porta, linhas, h)
        }
        let spec_http = |porta: u16| SpecProxyDial {
            protocolo: ProtocoloProxy::Http,
            host: "127.0.0.1".to_owned(),
            porta,
            auth: None,
        };
        let ips = [ip_teste("2001:db8::1"), ip_teste("198.51.100.42")];

        // 502 no IPv6: o proxy não chegou naquele endereço, o IPv4 serve.
        let (p_502, linhas_502, _t_502) = subir(502, 200).await;
        let _ = conectar_tunel_via_proxy(
            &spec_http(p_502),
            "exemplo.invalid",
            &ips,
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(
            travar(&linhas_502).as_slice(),
            &[
                "CONNECT [2001:db8::1]:443 HTTP/1.1".to_owned(),
                "CONNECT 198.51.100.42:443 HTTP/1.1".to_owned(),
            ]
        );

        // 407 é o proxy recusando quem pede: outro IP não muda nada, uma conexão só.
        let (p_407, linhas_407, _t_407) = subir(407, 407).await;
        let err = conectar_tunel_via_proxy(
            &spec_http(p_407),
            "exemplo.invalid",
            &ips,
            443,
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, "Proxy HTTP recusou túnel CONNECT (HTTP 407).");
        assert_eq!(travar(&linhas_407).len(), 1);
    }

    #[tokio::test]
    async fn tunel_nao_troca_de_ip_quando_a_falha_e_do_proxy_ou_o_prazo_acabou() {
        // Proxy SOCKS5 de teste: conta as conexões; com `aceita` falso recusa a autenticação,
        // com `aceita` verdadeiro aceita a saudação e nunca responde ao CONNECT.
        async fn subir(aceita: bool) -> (u16, Arc<Mutex<usize>>, JoinHandle<()>) {
            let conexoes = Arc::new(Mutex::new(0usize));
            let conexoes_c = Arc::clone(&conexoes);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let porta = listener.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut cli, _)) = listener.accept().await else {
                        break;
                    };
                    *travar(&conexoes_c) += 1;
                    tokio::spawn(async move {
                        let mut saudacao = [0u8; 3];
                        if cli.read_exact(&mut saudacao).await.is_err() {
                            return;
                        }
                        if !aceita {
                            let _ = cli.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        let _ = cli.write_all(&[0x05, 0x00]).await;
                        let mut pedido = [0u8; 64];
                        let _ = cli.read(&mut pedido).await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    });
                }
            });
            (porta, conexoes, h)
        }
        let ips = [ip_teste("2001:db8::1"), ip_teste("198.51.100.42")];

        let (p_auth, conexoes_auth, _t_auth) = subir(false).await;
        let err_auth = conectar_tunel_via_proxy(
            &spec_socks5_local(p_auth),
            "exemplo.invalid",
            &ips,
            443,
            Duration::from_secs(2),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            err_auth,
            "Proxy SOCKS5 não aceitou nenhum método de autenticação."
        );
        assert_eq!(*travar(&conexoes_auth), 1);

        // O CONNECT que estoura o prazo gastou o prazo inteiro: não sobra tempo para outro IP.
        let (p_mudo, conexoes_mudo, _t_mudo) = subir(true).await;
        let err_prazo = conectar_tunel_via_proxy(
            &spec_socks5_local(p_mudo),
            "exemplo.invalid",
            &ips,
            443,
            Duration::from_millis(800),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_prazo, "Timeout durante handshake SOCKS5 com o proxy.");
        assert_eq!(*travar(&conexoes_mudo), 1);
    }

    #[tokio::test]
    async fn mascaramento_erros_proxy_nao_expoe_host_porta_usuario_ou_os_n_s16() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta_fechada = l.local_addr().unwrap().port();
        drop(l);
        let spec = SpecProxyDial {
            protocolo: ProtocoloProxy::Socks5h,
            host: "127.0.0.1".to_owned(),
            porta: porta_fechada,
            auth: Some(("usuario_privado".to_owned(), Segredo::novo("SEG_XYZ"))),
        };
        let err = conectar_socket_proxy(&spec, Duration::from_secs(1))
            .await
            .err()
            .unwrap();
        assert!(!err.contains("127.0.0.1"), "err={err}");
        assert!(!err.contains(&porta_fechada.to_string()), "err={err}");
        assert!(!err.contains("os error"), "err={err}");

        let msg_bruta = "Falha TCP ao conectar no proxy [198.51.100.10]:1080 usuario_privado SEG_XYZ (os error 111)";
        let limpo = mascarar_erro_proxy(
            msg_bruta,
            Some(("198.51.100.10", 1080)),
            Some(&("usuario_privado".to_owned(), Segredo::novo("SEG_XYZ"))),
        );
        assert!(!limpo.contains("198.51.100.10"), "limpo={limpo}");
        assert!(!limpo.contains("1080"), "limpo={limpo}");
        assert!(!limpo.contains("usuario_privado"), "limpo={limpo}");
        assert!(!limpo.contains("SEG_XYZ"), "limpo={limpo}");
        assert!(!limpo.contains("os error"), "limpo={limpo}");
        assert!(limpo.contains("[proxy]"), "limpo={limpo}");
    }
}
