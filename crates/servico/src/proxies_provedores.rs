//! Integração nativa de provedores externos de proxies (Proxy-Seller API v2).
//!
//! - Persistência SQLite satélite em `nucleo.db` (`proxies_provedores` + `proxies_provedor_itens`,
//!   migração 125 — Classe A aditiva, sem alterar `proxies_conectados`).
//! - A chave de API do provedor jamais é gravada em `proxies_provedores` nem ecoada em respostas ou
//!   erros: ela vive cifrada no Cofre v2 (`chaves_cofre`, vinculada por `chave_cofre_id`).
//! - Todas as chamadas HTTP à API externa passam por `nucleo_fundacao::ssrf::requisitar_http_seguro_com`
//!   com DNS pinado, TLS via `ConectorTlsPinado` e sem seguir redirecionamentos.
//! - Deduplicação estrita por `item_externo_id` (suporta múltiplos proxies ISP no mesmo gateway
//!   `host:porta` com logins distintos) e adoção idempotente por slug determinístico.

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
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::future::join_all;
use nucleo_arquivos_eventos::c5::repositorio::RepositorioC5;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, OpcoesPostHttp, ResolvedorDns, ResolvedorSistema,
    requisitar_http_seguro_com,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::c7_conexoes::{quem, quem_mutacao};
use crate::i2_comum::{exigir_chave_idempotencia, json_corpo};
use crate::nucleo::{NucleoDominio, ok_json, recusa_para_erro};
use crate::nucleo::estado::ConectorTlsPinado;
use crate::proxies_rotas::{
    ProtocoloProxy, ResultadoSonda, agora_s, encerrar_tuneis_do_proxy, erro_api_para_recusa,
    escopo_proxies, estado_proxies, executar_sonda_proxy, gerar_id_hex, obter_proxy_por_id_ou_slug,
    url_sonda_efetiva, validar_host_proxy, validar_slug_proxy,
};
use crate::seguranca::{Credencial, Identidade};

const BASE_URL_PROXY_SELLER: &str = "https://proxy-seller.com/personal/api/v2";
pub const PROXY_SELLER_INDICACAO_URL: &str = "https://proxy-seller.com/?partner=5A2D908380C3456E";
pub const PROXY_SELLER_INDICACAO_CUPOM: &str = "ZYHFZA_589755";
const USER_AGENT_PROVEDOR: &str = "CorpPane-ProxySync/1.0";
const TIMEOUT_SYNC_HTTP_MS: u64 = 15_000;
const MAX_BYTES_SYNC_HTTP: usize = 2 * 1024 * 1024;
const TIMEOUT_SONDA_SYNC_MS: u64 = 10_000;
const MAX_API_KEY_CHARS: usize = 256;
const TIPOS_PROXY_SELLER_VALIDOS: [&str; 5] = ["isp", "ipv4", "ipv6", "mobile", "mix"];
const TIPOS_PROXY_SELLER_PADRAO: [&str; 2] = ["isp", "ipv4"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoProvedorProxy {
    ProxySeller,
}

impl TipoProvedorProxy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProxySeller => "proxy_seller",
        }
    }

    pub const fn rotulo(self) -> &'static str {
        match self {
            Self::ProxySeller => "Proxy-Seller",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy_seller" | "proxy-seller" | "proxyseller" => Some(Self::ProxySeller),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegistroProvedorProxy {
    pub id: String,
    pub provedor: TipoProvedorProxy,
    pub nome: String,
    pub chave_cofre_id: String,
    pub chave_cofre_nome: Option<String>,
    pub chave_cofre_sufixo: Option<String>,
    pub protocolo_padrao: ProtocoloProxy,
    pub tipos: Vec<String>,
    pub permitir_agentes_padrao: bool,
    pub desligar_ausentes: bool,
    pub habilitado: bool,
    pub ultima_sync_em: Option<i64>,
    pub ultima_sync_ok: Option<bool>,
    pub ultima_sync_total: i64,
    pub ultimo_erro: Option<String>,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

impl RegistroProvedorProxy {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Result<Self, ErroApi> {
        let col = |n: &str| {
            r.try_get::<String, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_provedores.{n}: {e}")))
        };
        let col_opt = |n: &str| {
            r.try_get::<Option<String>, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_provedores.{n}: {e}")))
        };
        let col_i64 = |n: &str| {
            r.try_get::<i64, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_provedores.{n}: {e}")))
        };
        let col_i64_opt = |n: &str| {
            r.try_get::<Option<i64>, _>(n)
                .map_err(|e| ErroApi::interno(&format!("proxies_provedores.{n}: {e}")))
        };
        let prov_raw = col("provedor")?;
        let provedor =
            TipoProvedorProxy::parse(&prov_raw).unwrap_or(TipoProvedorProxy::ProxySeller);
        let proto_raw = col("protocolo_padrao")?;
        let protocolo_padrao = ProtocoloProxy::parse(&proto_raw).unwrap_or(ProtocoloProxy::Socks5h);
        let tipos_raw = col("tipos_json")?;
        let tipos: Vec<String> = serde_json::from_str(&tipos_raw).unwrap_or_else(|_| {
            TIPOS_PROXY_SELLER_PADRAO
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        });
        Ok(Self {
            id: col("id")?,
            provedor,
            nome: col("nome")?,
            chave_cofre_id: col("chave_cofre_id")?,
            chave_cofre_nome: col_opt("chave_cofre_nome")?,
            chave_cofre_sufixo: col_opt("chave_cofre_sufixo")?,
            protocolo_padrao,
            tipos,
            permitir_agentes_padrao: col_i64("permitir_agentes_padrao")? != 0,
            desligar_ausentes: col_i64("desligar_ausentes")? != 0,
            habilitado: col_i64("habilitado")? != 0,
            ultima_sync_em: col_i64_opt("ultima_sync_em")?,
            ultima_sync_ok: col_i64_opt("ultima_sync_ok")?.map(|v| v != 0),
            ultima_sync_total: col_i64("ultima_sync_total")?,
            ultimo_erro: col_opt("ultimo_erro")?,
            criado_por: col("criado_por")?,
            criado_em: col_i64("criado_em")?,
            atualizado_em: col_i64("atualizado_em")?,
        })
    }

    pub(crate) fn json_tela(&self) -> Value {
        json!({
            "id": self.id,
            "provedor": self.provedor.as_str(),
            "provedor_rotulo": self.provedor.rotulo(),
            "nome": self.nome,
            "chave_cofre_id": self.chave_cofre_id,
            "chave_cofre_nome": self.chave_cofre_nome,
            "chave_cofre_sufixo": self.chave_cofre_sufixo,
            "protocolo_padrao": self.protocolo_padrao.as_str(),
            "tipos": self.tipos,
            "permitir_agentes_padrao": self.permitir_agentes_padrao,
            "desligar_ausentes": self.desligar_ausentes,
            "habilitado": self.habilitado,
            "ultima_sync_em": self.ultima_sync_em,
            "ultima_sync_ok": self.ultima_sync_ok,
            "ultima_sync_total": self.ultima_sync_total,
            "ultimo_erro": self.ultimo_erro,
            "criado_por": self.criado_por,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MetaProvedorProxy {
    pub provedor_id: String,
    pub provedor: String,
    pub provedor_nome: String,
    pub item_externo_id: String,
    pub tipo_externo: String,
    pub pedido_externo: Option<String>,
    pub vence_texto: Option<String>,
    pub porta_http: Option<u16>,
    pub porta_socks: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct ItemProxySeller {
    pub item_externo_id: String,
    pub tipo_externo: String,
    pub pedido_externo: Option<String>,
    pub host: String,
    pub porta_http: Option<u16>,
    pub porta_socks: Option<u16>,
    pub usuario: Option<String>,
    pub senha: Option<Zeroizing<String>>,
    pub pais_bruto: Option<String>,
    pub pais_iso2: Option<String>,
    pub vence_texto: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResumoSyncProvedor {
    pub total_remoto: usize,
    pub criados: usize,
    pub atualizados: usize,
    pub desligados: usize,
    pub sondados_ok: usize,
    pub sondados_erro: usize,
}

const SELECT_PROVEDORES: &str = "\
SELECT p.id, p.provedor, p.nome, p.chave_cofre_id, \
       c.nome AS chave_cofre_nome, c.sufixo_mascarado AS chave_cofre_sufixo, \
       p.protocolo_padrao, p.tipos_json, p.permitir_agentes_padrao, p.desligar_ausentes, \
       p.habilitado, p.ultima_sync_em, p.ultima_sync_ok, p.ultima_sync_total, \
       p.ultimo_erro, p.criado_por, p.criado_em, p.atualizado_em \
FROM proxies_provedores p \
LEFT JOIN chaves_cofre c ON c.id = p.chave_cofre_id";

// ------------------------------------------------------------------ helpers puros & validação

fn validar_nome_provedor(nome: &str) -> Result<String, ErroApi> {
    let limpo = nome.trim().to_owned();
    if limpo.is_empty() || limpo.chars().count() > 80 {
        return Err(ErroApi::invalido(
            "Nome do provedor de proxy deve ter entre 1 e 80 caracteres.",
        ));
    }
    Ok(limpo)
}

fn validar_protocolo_provedor(raw: Option<&str>) -> Result<ProtocoloProxy, ErroApi> {
    let p = ProtocoloProxy::parse(raw.unwrap_or("socks5h")).ok_or_else(|| {
        ErroApi::invalido("Protocolo do provedor deve ser socks5h, socks5 ou http.")
    })?;
    if !matches!(
        p,
        ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5 | ProtocoloProxy::Http
    ) {
        return Err(ErroApi::invalido(
            "Protocolo do provedor deve ser socks5h, socks5 ou http.",
        ));
    }
    Ok(p)
}

fn normalizar_tipos_provedor(entrada: Option<&[String]>) -> Result<Vec<String>, ErroApi> {
    let Some(lista) = entrada else {
        return Ok(TIPOS_PROXY_SELLER_PADRAO
            .iter()
            .map(|s| (*s).to_owned())
            .collect());
    };
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for raw in lista {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if !TIPOS_PROXY_SELLER_VALIDOS.contains(&t.as_str()) {
            return Err(ErroApi::invalido(&format!(
                "Tipo de proxy inválido: \"{t}\". Use isp, ipv4, ipv6, mobile ou mix."
            )));
        }
        if vistos.insert(t.clone()) {
            out.push(t);
        }
    }
    if out.is_empty() {
        return Err(ErroApi::invalido(
            "Selecione ao menos um tipo de proxy para sincronizar (isp, ipv4, ipv6, mobile ou mix).",
        ));
    }
    Ok(out)
}

fn validar_api_key_bruta(v: &str) -> Result<Zeroizing<String>, ErroApi> {
    let limpo = v.trim();
    if limpo.is_empty() || limpo.chars().count() > MAX_API_KEY_CHARS {
        return Err(ErroApi::invalido(
            "Chave de API do provedor deve ter entre 1 e 256 caracteres.",
        ));
    }
    if limpo
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(ErroApi::invalido(
            "Chave de API contém caracteres inválidos.",
        ));
    }
    Ok(Zeroizing::new(limpo.to_owned()))
}

fn mascara_sufixo_api_key(v: &str) -> String {
    let chars: Vec<char> = v.chars().collect();
    if chars.len() >= 8 {
        let ult: String = chars[chars.len() - 4..].iter().collect();
        format!("…{ult}")
    } else {
        "…****".to_owned()
    }
}

fn url_encode_segmento(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Remove a chave de API (em claro e percent-encoded) de qualquer mensagem de erro.
pub(crate) fn sanitizar_erro_provedor(msg: &str, api_key: &str) -> String {
    let mut out = msg.to_owned();
    let k = api_key.trim();
    if !k.is_empty() {
        out = out.replace(k, "[redigido]");
        let enc = url_encode_segmento(k);
        if enc != k {
            out = out.replace(&enc, "[redigido]");
        }
    }
    if out.chars().count() > 280 {
        let trunc: String = out.chars().take(277).collect();
        format!("{trunc}…")
    } else {
        out
    }
}

pub(crate) fn pais_para_iso2(bruto: &str) -> Option<String> {
    let t = bruto.trim();
    if t.is_empty() {
        return None;
    }
    if t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Some(t.to_ascii_uppercase());
    }
    let low = t.to_ascii_lowercase();
    let code = match low.as_str() {
        "brazil" | "brasil" | "bra" => "BR",
        "united states" | "usa" | "united states of america" => "US",
        "united kingdom" | "uk" | "great britain" | "gbr" => "GB",
        "germany" | "deutschland" | "deu" => "DE",
        "netherlands" | "holland" | "nld" => "NL",
        "france" | "fra" => "FR",
        "canada" | "can" => "CA",
        "singapore" | "sgp" => "SG",
        "japan" | "jpn" => "JP",
        "portugal" | "prt" => "PT",
        "spain" | "espana" | "españa" | "esp" => "ES",
        "argentina" | "arg" => "AR",
        "mexico" | "méxico" | "mex" => "MX",
        "chile" | "chl" => "CL",
        "colombia" | "col" => "CO",
        "italy" | "italia" | "ita" => "IT",
        "poland" | "pol" => "PL",
        "india" | "ind" => "IN",
        "australia" | "aus" => "AU",
        "ireland" | "irl" => "IE",
        "sweden" | "swe" => "SE",
        "switzerland" | "che" => "CH",
        "turkey" | "turkiye" | "türkiye" | "tur" => "TR",
        "ukraine" | "ukr" => "UA",
        "romania" | "rou" => "RO",
        "czech republic" | "czechia" | "cze" => "CZ",
        _ => return None,
    };
    Some(code.to_owned())
}

pub(crate) fn slug_deterministico_proxy_seller(
    tipo: &str,
    pais_iso2: Option<&str>,
    item_id: &str,
) -> String {
    let tipo_ok: String = tipo
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let tipo_final = if tipo_ok.is_empty() {
        "px".to_owned()
    } else {
        tipo_ok
    };
    let pais_final = pais_iso2
        .map(str::to_ascii_lowercase)
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_lowercase()))
        .unwrap_or_else(|| "xx".to_owned());
    let alnum: String = item_id
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let sufixo = if alnum.len() >= 8 {
        alnum[alnum.len() - 8..].to_owned()
    } else {
        let h = crate::util::sha256_hex(item_id.as_bytes());
        h.get(..8).unwrap_or("00000000").to_owned()
    };
    format!("ps-{tipo_final}-{pais_final}-{sufixo}")
}

fn rotulo_tipo_externo(tipo: &str) -> &'static str {
    match tipo {
        "isp" => "ISP",
        "ipv4" => "IPv4",
        "ipv6" => "IPv6",
        "mobile" => "Mobile",
        "mix" => "Mix",
        _ => "Proxy",
    }
}

fn parsear_porta_json(v: Option<&Value>) -> Option<u16> {
    match v? {
        Value::Number(n) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .filter(|p| *p >= 1),
        Value::String(s) => s.trim().parse::<u16>().ok().filter(|p| *p >= 1),
        _ => None,
    }
}

fn str_json(obj: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    obj.get(k)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty())
}

/// Faz o parse da resposta JSON de `GET /personal/api/v2/{key}/proxy/list/{tipo}`.
pub fn parsear_resposta_proxy_seller(
    tipo: &str,
    corpo: &[u8],
) -> Result<Vec<ItemProxySeller>, String> {
    let val: Value = serde_json::from_slice(corpo)
        .map_err(|_| "Resposta JSON inválida da API da Proxy-Seller.".to_owned())?;
    let status = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if status != "success" {
        let mut msgs = Vec::new();
        if let Some(errs) = val.get("errors").and_then(Value::as_array) {
            for e in errs {
                if let Some(m) = e.get("message").and_then(Value::as_str) {
                    let m = m.trim();
                    if !m.is_empty() {
                        msgs.push(m.to_owned());
                    }
                }
            }
        }
        let detalhe = if msgs.is_empty() {
            format!("Proxy-Seller retornou status \"{status}\" para tipo {tipo}.")
        } else {
            format!("Proxy-Seller ({tipo}): {}", msgs.join("; "))
        };
        return Err(detalhe);
    }
    let items_arr = val
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for raw in items_arr {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let st = str_json(obj, "status")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if st != "active" {
            continue;
        }
        let Some(host_raw) = str_json(obj, "ip").or_else(|| str_json(obj, "ip_only")) else {
            continue;
        };
        let Ok(host) = validar_host_proxy(&host_raw) else {
            continue;
        };
        let porta_http = parsear_porta_json(obj.get("port_http"));
        let porta_socks = parsear_porta_json(obj.get("port_socks"));
        if porta_http.is_none() && porta_socks.is_none() {
            continue;
        }
        let usuario = str_json(obj, "login");
        let senha = obj
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_owned()));
        let item_externo_id = str_json(obj, "id").unwrap_or_else(|| {
            format!(
                "{tipo}:{host}:{}:{}",
                porta_socks.or(porta_http).unwrap_or(0),
                usuario.as_deref().unwrap_or("")
            )
        });
        if !vistos.insert(item_externo_id.clone()) {
            continue;
        }
        let pais_bruto = str_json(obj, "country");
        let pais_iso2 = pais_bruto.as_deref().and_then(pais_para_iso2);
        let pedido_externo = str_json(obj, "order_number");
        let vence_texto = str_json(obj, "date_end");
        out.push(ItemProxySeller {
            item_externo_id,
            tipo_externo: tipo.to_owned(),
            pedido_externo,
            host,
            porta_http,
            porta_socks,
            usuario,
            senha,
            pais_bruto,
            pais_iso2,
            vence_texto,
        });
    }
    Ok(out)
}

pub async fn buscar_proxy_seller_com(
    base_url: &str,
    api_key: &str,
    tipos: &[String],
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
    exigir_porta_padrao: bool,
) -> Result<Vec<ItemProxySeller>, String> {
    let base = base_url.trim_end_matches('/');
    let key_enc = url_encode_segmento(api_key.trim());
    let opc = OpcoesPostHttp {
        timeout_ms: TIMEOUT_SYNC_HTTP_MS,
        max_bytes_resposta: MAX_BYTES_SYNC_HTTP,
        user_agent: USER_AGENT_PROVEDOR.to_owned(),
        exigir_porta_padrao,
        ..OpcoesPostHttp::default()
    };

    let mut todos = Vec::new();
    let mut ids_globais = HashSet::new();
    for tipo in tipos {
        let url = format!("{base}/{key_enc}/proxy/list/{tipo}");
        let resp = requisitar_http_seguro_com("GET", &url, b"", &opc, dns, conector)
            .await
            .map_err(|e| sanitizar_erro_provedor(&e.mensagem, api_key))?;
        if !(200..300).contains(&resp.status) {
            let trecho = String::from_utf8_lossy(&resp.corpo);
            let msg = format!(
                "Proxy-Seller ({tipo}) respondeu HTTP {}: {}",
                resp.status,
                trecho.chars().take(120).collect::<String>()
            );
            return Err(sanitizar_erro_provedor(&msg, api_key));
        }
        let itens = parsear_resposta_proxy_seller(tipo, &resp.corpo)
            .map_err(|e| sanitizar_erro_provedor(&e, api_key))?;
        for it in itens {
            if ids_globais.insert(it.item_externo_id.clone()) {
                todos.push(it);
            }
        }
    }
    Ok(todos)
}

// ------------------------------------------------------------------ Cofre v2

async fn garantir_cofre_time_local(pool: &SqlitePool, pessoa: &str) -> Result<String, ErroApi> {
    let existente: Option<String> = sqlx::query_scalar(
        "SELECT id FROM cofres_externos \
         WHERE provedor = 'local_hkdf' AND escopo = 'time' \
         ORDER BY rowid ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("cofres_externos listar: {e}")))?;
    if let Some(id) = existente {
        return Ok(id);
    }
    let id = "cofre-local-time".to_owned();
    let agora = agora_s();
    let etag = gerar_id_hex("et_", 8)?;
    sqlx::query(
        "INSERT OR IGNORE INTO cofres_externos \
         (id, nome, provedor, escopo, dono_pessoa, prioridade, estado, criado_por, criado_em, atualizado_em, etag) \
         VALUES (?1, 'Cofre do Time', 'local_hkdf', 'time', NULL, 100, 'ativo', ?2, ?3, ?3, ?4)",
    )
    .bind(&id)
    .bind(pessoa)
    .bind(agora)
    .bind(&etag)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("cofres_externos criar: {e}")))?;
    Ok(id)
}

async fn gravar_api_key_no_cofre(
    nucleo: &NucleoDominio,
    pessoa: &str,
    nome_provedor: &str,
    cofre_destino_id: Option<&str>,
    api_key: &str,
) -> Result<String, ErroApi> {
    let pool = &nucleo.bancos.nucleo.pool;
    let (cofre_id, escopo, dono) = if let Some(cid) = cofre_destino_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "time")
    {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT escopo, provedor FROM cofres_externos WHERE id = ?1")
                .bind(cid)
                .fetch_optional(pool)
                .await
                .map_err(|e| ErroApi::interno(&format!("cofres_externos buscar: {e}")))?;
        match row {
            Some((esc, prov)) if prov == "local_hkdf" && esc == "time" => {
                (cid.to_owned(), "time".to_owned(), "_".to_owned())
            }
            Some((esc, prov)) if prov == "local_hkdf" && esc == "restrito" => {
                (cid.to_owned(), "restrito".to_owned(), cid.to_owned())
            }
            _ => {
                return Err(ErroApi::invalido(
                    "Cofre de destino deve ser um cofre local de escopo time ou restrito.",
                ));
            }
        }
    } else {
        let cid = garantir_cofre_time_local(pool, pessoa).await?;
        (cid, "time".to_owned(), "_".to_owned())
    };

    let id = gerar_id_hex("chv_", 12)?;
    let ec = crate::agentes_contas::escopo_cofre_chave(&escopo, &dono);
    let valor_enc = nucleo
        .cofre
        .cifrar_no_escopo(&ec, api_key)
        .map_err(recusa_para_erro)?;
    let sufixo = mascara_sufixo_api_key(api_key);
    let limpo: String = nome_provedor
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .take(20)
        .collect();
    let limpo = limpo.trim_matches('_');
    let id_suf = id.get(4..12).unwrap_or("00000000").to_ascii_uppercase();
    let nome_chave = if limpo.is_empty() {
        format!("PROXY_SELLER_{id_suf}")
    } else {
        format!("PROXY_SELLER_{limpo}_{id_suf}")
    };
    let agora = agora_s();
    let etag = gerar_id_hex("et_", 8)?;
    sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, \
          servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'secreto_local', ?6, ?7, 'proxy_seller', 'proxies_provedor', ?8, ?9, ?9, ?10)",
    )
    .bind(&id)
    .bind(&nome_chave)
    .bind(&escopo)
    .bind(&dono)
    .bind(&cofre_id)
    .bind(&valor_enc)
    .bind(&sufixo)
    .bind(pessoa)
    .bind(agora)
    .bind(&etag)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("chaves_cofre inserir proxy_seller: {e}")))?;
    Ok(id)
}

async fn localizar_chave_cofre_por_id_ou_nome(
    pool: &SqlitePool,
    pessoa: &str,
    chave_id: Option<&str>,
    chave_nome: Option<&str>,
) -> Result<String, ErroApi> {
    let agora = agora_s();
    if let Some(id) = chave_id.map(str::trim).filter(|s| !s.is_empty()) {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT id, escopo FROM chaves_cofre \
             WHERE id = ?1 \
               AND (expira_em IS NULL OR expira_em > ?3) \
               AND (escopo IN ('time', 'restrito') OR (escopo = 'pessoal' AND lower(dono_ou_app_id) = lower(?2))) \
             LIMIT 1",
        )
        .bind(id)
        .bind(pessoa)
        .bind(agora)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("chaves_cofre obter id: {e}")))?;
        return row
            .map(|(cid, _)| cid)
            .ok_or_else(|| ErroApi::invalido("Chave do Cofre não encontrada ou inacessível."));
    }
    if let Some(nome) = chave_nome.map(str::trim).filter(|s| !s.is_empty()) {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT id FROM chaves_cofre \
             WHERE nome = ?1 \
               AND (expira_em IS NULL OR expira_em > ?3) \
               AND (escopo IN ('time', 'restrito') OR (escopo = 'pessoal' AND lower(dono_ou_app_id) = lower(?2))) \
             ORDER BY CASE escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 ELSE 2 END ASC LIMIT 1",
        )
        .bind(nome)
        .bind(pessoa)
        .bind(agora)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("chaves_cofre obter nome: {e}")))?;
        return row.ok_or_else(|| {
            ErroApi::invalido(&format!("Chave \"{nome}\" não encontrada no Cofre."))
        });
    }
    Err(ErroApi::invalido(
        "Informe chave_cofre_id, chave_cofre_nome ou api_key.",
    ))
}

pub async fn abrir_api_key_cofre_com(
    c5: &RepositorioC5,
    cofre: &Cofre,
    pessoa: &str,
    chave_cofre_id: &str,
) -> Result<Zeroizing<String>, ErroApi> {
    let valor = c5
        .abrir_chave_por_id_para_integracao(
            cofre,
            chave_cofre_id,
            pessoa,
            "proxies:provedor",
            agora_s(),
        )
        .await
        .map_err(|e| match e.codigo.as_str() {
            "chave.nao_encontrada" => ErroApi::novo(
                422,
                "proxy.chave_cofre_ausente",
                "Chave de API vinculada ao provedor não existe mais ou expirou no Cofre.",
                false,
            ),
            "chave.acesso_negado" => {
                ErroApi::novo(403, "proxy.chave_cofre_proibida", &e.mensagem, false)
            }
            "chave.decifragem_falhou" => ErroApi::novo(
                503,
                "proxy.chave_cofre_ilegivel",
                "Chave de API no Cofre não pôde ser aberta (verifique a chave mestra).",
                false,
            ),
            "chave.referencia_externa" => ErroApi::novo(
                501,
                "proxy.chave_cofre_externa_nao_suportada",
                &e.mensagem,
                false,
            ),
            _ => ErroApi::novo(
                502,
                "proxy.chave_cofre_externa_erro",
                &format!(
                    "Não foi possível abrir a chave no Cofre externo: {}",
                    e.mensagem
                ),
                e.pode_repetir,
            ),
        })?;
    validar_api_key_bruta(valor.as_str())
}

async fn listar_chaves_cofre_elegiveis(
    pool: &SqlitePool,
    pessoa: &str,
) -> Result<Vec<Value>, ErroApi> {
    let agora = agora_s();
    let rows = sqlx::query(
        "SELECT id, nome, escopo, servico, sufixo_mascarado, tipo_valor \
         FROM chaves_cofre \
         WHERE (expira_em IS NULL OR expira_em > ?2) \
           AND (escopo IN ('time', 'restrito') \
                OR (escopo = 'pessoal' AND lower(dono_ou_app_id) = lower(?1))) \
         ORDER BY CASE WHEN lower(servico) = 'proxy_seller' OR lower(nome) LIKE '%proxy%' THEN 0 ELSE 1 END ASC, nome ASC \
         LIMIT 200",
    )
    .bind(pessoa)
    .bind(agora)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("chaves_cofre listar provedor: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.try_get("id").unwrap_or_default();
        let nome: String = r.try_get("nome").unwrap_or_default();
        let escopo: String = r.try_get("escopo").unwrap_or_default();
        let servico: String = r.try_get("servico").unwrap_or_default();
        let sufixo: String = r.try_get("sufixo_mascarado").unwrap_or_default();
        let tipo_valor: String = r.try_get("tipo_valor").unwrap_or_default();
        out.push(json!({
            "id": id,
            "nome": nome,
            "escopo": escopo,
            "servico": servico,
            "sufixo_mascarado": sufixo,
            "tipo_valor": tipo_valor,
        }));
    }
    Ok(out)
}

// ------------------------------------------------------------------ persistência & consultas

pub(crate) async fn listar_provedores_db(
    pool: &SqlitePool,
) -> Result<Vec<RegistroProvedorProxy>, ErroApi> {
    let rows = sqlx::query(&format!(
        "{SELECT_PROVEDORES} ORDER BY p.habilitado DESC, p.criado_em DESC"
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_provedores listar: {e}")))?;
    rows.iter().map(RegistroProvedorProxy::from_row).collect()
}

pub(crate) async fn obter_provedor_db(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<RegistroProvedorProxy>, ErroApi> {
    let k = id.trim();
    if k.is_empty() {
        return Ok(None);
    }
    let row = sqlx::query(&format!("{SELECT_PROVEDORES} WHERE p.id = ?1 LIMIT 1"))
        .bind(k)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedores obter: {e}")))?;
    match row {
        Some(r) => Ok(Some(RegistroProvedorProxy::from_row(&r)?)),
        None => Ok(None),
    }
}

pub(crate) async fn listar_provedores_json(pool: &SqlitePool) -> Result<Vec<Value>, ErroApi> {
    let lista = listar_provedores_db(pool).await?;
    Ok(lista.iter().map(RegistroProvedorProxy::json_tela).collect())
}

pub(crate) async fn mapa_meta_provedor_por_proxy(
    pool: &SqlitePool,
) -> Result<HashMap<String, MetaProvedorProxy>, ErroApi> {
    let rows = sqlx::query(
        "SELECT i.proxy_id, i.provedor_id, i.item_externo_id, i.tipo_externo, \
                i.pedido_externo, i.vence_texto, i.porta_http, i.porta_socks, \
                p.provedor AS provedor, p.nome AS provedor_nome \
         FROM proxies_provedor_itens i \
         LEFT JOIN proxies_provedores p ON p.id = i.provedor_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_provedor_itens mapa: {e}")))?;
    let mut mapa = HashMap::with_capacity(rows.len());
    for r in rows {
        let Ok(proxy_id) = r.try_get::<String, _>("proxy_id") else {
            continue;
        };
        let Ok(provedor_id) = r.try_get::<String, _>("provedor_id") else {
            continue;
        };
        let Ok(item_externo_id) = r.try_get::<String, _>("item_externo_id") else {
            continue;
        };
        let Ok(tipo_externo) = r.try_get::<String, _>("tipo_externo") else {
            continue;
        };
        let provedor = r
            .try_get::<Option<String>, _>("provedor")
            .ok()
            .flatten()
            .unwrap_or_else(|| "proxy_seller".to_owned());
        let provedor_nome = r
            .try_get::<Option<String>, _>("provedor_nome")
            .ok()
            .flatten()
            .unwrap_or_else(|| "Proxy-Seller".to_owned());
        let pedido_externo = r
            .try_get::<Option<String>, _>("pedido_externo")
            .ok()
            .flatten();
        let vence_texto = r
            .try_get::<Option<String>, _>("vence_texto")
            .ok()
            .flatten();
        let porta_http = r
            .try_get::<Option<i64>, _>("porta_http")
            .ok()
            .flatten()
            .and_then(|v| u16::try_from(v).ok());
        let porta_socks = r
            .try_get::<Option<i64>, _>("porta_socks")
            .ok()
            .flatten()
            .and_then(|v| u16::try_from(v).ok());
        mapa.insert(
            proxy_id,
            MetaProvedorProxy {
                provedor_id,
                provedor,
                provedor_nome,
                item_externo_id,
                tipo_externo,
                pedido_externo,
                vence_texto,
                porta_http,
                porta_socks,
            },
        );
    }
    Ok(mapa)
}

pub(crate) async fn limpar_meta_proxy(pool: &SqlitePool, proxy_id: &str) {
    let _ = sqlx::query("DELETE FROM proxies_provedor_itens WHERE proxy_id = ?1")
        .bind(proxy_id)
        .execute(pool)
        .await;
}

// ------------------------------------------------------------------ motor de sincronização

async fn escolher_slug_livre(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    base_slug: &str,
) -> Result<String, ErroApi> {
    let candidato = validar_slug_proxy(base_slug)?;
    let existe: Option<String> =
        sqlx::query_scalar("SELECT id FROM proxies_conectados WHERE lower(slug) = lower(?1) LIMIT 1")
            .bind(&candidato)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies slug checar: {e}")))?;
    if existe.is_none() {
        return Ok(candidato);
    }
    for n in 2..=99u32 {
        let sufixo = format!("-{n}");
        let max_base = 48usize.saturating_sub(sufixo.len());
        let corte: String = candidato.chars().take(max_base).collect();
        let alt = format!("{corte}{sufixo}");
        let ex: Option<String> = sqlx::query_scalar(
            "SELECT id FROM proxies_conectados WHERE lower(slug) = lower(?1) LIMIT 1",
        )
        .bind(&alt)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies slug alt: {e}")))?;
        if ex.is_none() {
            return validar_slug_proxy(&alt);
        }
    }
    let rand_suf = gerar_id_hex("ps-", 6)?;
    validar_slug_proxy(&rand_suf)
}

fn formatar_metadados_item(
    item: &ItemProxySeller,
    indice_por_tipo: usize,
) -> (String, String, String) {
    let tipo_rot = rotulo_tipo_externo(&item.tipo_externo);
    let pais_rot = item.pais_iso2.as_deref().unwrap_or("XX");
    let nome = if item.tipo_externo == "isp" {
        format!("Proxy-Seller {tipo_rot} {pais_rot} #{indice_por_tipo:02}")
    } else {
        let base = format!(
            "Proxy-Seller {tipo_rot} {pais_rot} #{indice_por_tipo:02} ({})",
            item.host
        );
        base.chars().take(80).collect()
    };
    let regiao = format!("{pais_rot} · Proxy-Seller {tipo_rot}");
    let mut partes = vec![format!("Proxy-Seller {tipo_rot}")];
    if let Some(ref ped) = item.pedido_externo {
        partes.push(format!("pedido {ped}"));
    }
    partes.push(format!("id {}", item.item_externo_id));
    if let Some(ref vence) = item.vence_texto {
        partes.push(format!("válido até {vence}"));
    }
    let mut portas = Vec::new();
    if let Some(ph) = item.porta_http {
        portas.push(format!("HTTP :{ph}"));
    }
    if let Some(ps) = item.porta_socks {
        portas.push(format!("SOCKS5 :{ps}"));
    }
    if !portas.is_empty() {
        partes.push(portas.join(" / "));
    }
    let notas: String = partes.join(" · ").chars().take(400).collect();
    (nome, regiao, notas)
}

/// Resolve o par `(protocolo_efetivo, porta)` mantendo sempre o protocolo compatível
/// com a porta realmente disponível no item remoto (evita gravar `socks5h` numa porta HTTP
/// ou `http` numa porta SOCKS5).
fn resolver_protocolo_e_porta(
    protocolo_padrao: ProtocoloProxy,
    porta_http: Option<u16>,
    porta_socks: Option<u16>,
) -> Option<(ProtocoloProxy, u16)> {
    match protocolo_padrao {
        ProtocoloProxy::Http | ProtocoloProxy::Https => {
            if let Some(p) = porta_http {
                Some((protocolo_padrao, p))
            } else {
                porta_socks.map(|p| (ProtocoloProxy::Socks5h, p))
            }
        }
        ProtocoloProxy::Socks5h | ProtocoloProxy::Socks5 => {
            if let Some(p) = porta_socks {
                Some((protocolo_padrao, p))
            } else {
                porta_http.map(|p| (ProtocoloProxy::Http, p))
            }
        }
    }
}

/// Sincroniza um provedor conectado (injetável para testes offline determinísticos).
#[allow(clippy::too_many_arguments)]
pub async fn sincronizar_provedor_com(
    srv: &Srv,
    nucleo: &NucleoDominio,
    provedor_id: &str,
    pessoa: &str,
    testar_apos: bool,
    base_url: &str,
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
    exigir_porta_padrao: bool,
) -> Result<(RegistroProvedorProxy, ResumoSyncProvedor), ErroApi> {
    sincronizar_provedor_com_c5(
        srv,
        nucleo,
        &nucleo.c5,
        provedor_id,
        pessoa,
        testar_apos,
        base_url,
        dns,
        conector,
        exigir_porta_padrao,
    )
    .await
}

/// Variante com `RepositorioC5` injetável (permite testar resolução de chaves externas
/// do Proton Pass ponta a ponta sem `pass-cli` real).
#[allow(clippy::too_many_arguments)]
pub async fn sincronizar_provedor_com_c5(
    srv: &Srv,
    nucleo: &NucleoDominio,
    c5: &RepositorioC5,
    provedor_id: &str,
    pessoa: &str,
    testar_apos: bool,
    base_url: &str,
    dns: &dyn ResolvedorDns,
    conector: &dyn ConectorTransporte,
    exigir_porta_padrao: bool,
) -> Result<(RegistroProvedorProxy, ResumoSyncProvedor), ErroApi> {
    let pool = &nucleo.bancos.nucleo.pool;
    let prov = obter_provedor_db(pool, provedor_id)
        .await?
        .ok_or_else(|| ErroApi::nao_encontrado("Provedor de proxy não encontrado."))?;
    let api_key = abrir_api_key_cofre_com(c5, &nucleo.cofre, pessoa, &prov.chave_cofre_id).await?;

    let busca = buscar_proxy_seller_com(
        base_url,
        api_key.as_str(),
        &prov.tipos,
        dns,
        conector,
        exigir_porta_padrao,
    )
    .await;
    let agora = agora_s();
    let itens = match busca {
        Ok(it) => it,
        Err(erro_san) => {
            let _ = sqlx::query(
                "UPDATE proxies_provedores \
                 SET ultima_sync_em = ?1, ultima_sync_ok = 0, ultimo_erro = ?2, atualizado_em = ?1 \
                 WHERE id = ?3",
            )
            .bind(agora)
            .bind(&erro_san)
            .bind(&prov.id)
            .execute(pool)
            .await;
            return Err(ErroApi::novo(502, "proxy.provedor_erro", &erro_san, true));
        }
    };
    drop(api_key);

    let mut criados = 0usize;
    let mut atualizados = 0usize;
    let mut desligados = 0usize;
    let mut ids_para_sondar: Vec<String> = Vec::new();
    let mut ids_desligados: Vec<String> = Vec::new();

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies sync tx: {e}")))?;

    let ainda_existe: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM proxies_provedores WHERE id = ?1 LIMIT 1")
            .bind(&prov.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies_provedores conferir tx: {e}")))?;
    if ainda_existe.is_none() {
        return Err(ErroApi::nao_encontrado(
            "Provedor de proxy foi removido durante a sincronização.",
        ));
    }

    // Carrega vínculos já existentes deste provedor (item_externo_id -> proxy_id).
    let prev_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT item_externo_id, proxy_id FROM proxies_provedor_itens WHERE provedor_id = ?1",
    )
    .bind(&prov.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_provedor_itens ler: {e}")))?;
    let mapa_prev: HashMap<String, String> = prev_rows.into_iter().collect();

    let mut vistos_externos: HashSet<String> = HashSet::new();
    let mut proxies_tratados_no_lote: HashSet<String> = HashSet::new();
    let mut contador_tipo: HashMap<String, usize> = HashMap::new();

    for it in &itens {
        vistos_externos.insert(it.item_externo_id.clone());
        let idx = contador_tipo
            .entry(it.tipo_externo.clone())
            .and_modify(|c| *c += 1)
            .or_insert(1);
        let idx_atual = *idx;

        let Some((protocolo_efetivo, porta)) =
            resolver_protocolo_e_porta(prov.protocolo_padrao, it.porta_http, it.porta_socks)
        else {
            continue;
        };
        let (nome, regiao, notas) = formatar_metadados_item(it, idx_atual);
        let slug_det = slug_deterministico_proxy_seller(
            &it.tipo_externo,
            it.pais_iso2.as_deref(),
            &it.item_externo_id,
        );
        let senha_cifrada = match it.senha.as_ref() {
            Some(s) if !s.is_empty() => Some(
                nucleo
                    .cofre
                    .cifrar_no_escopo(&escopo_proxies(), s.as_str())
                    .map_err(recusa_para_erro)?,
            ),
            _ => None,
        };

        // 1) Tenta achar pelo vínculo existente em `proxies_provedor_itens`.
        let mut existente_id: Option<String> = None;
        if let Some(pid) = mapa_prev.get(&it.item_externo_id)
            && !proxies_tratados_no_lote.contains(pid)
        {
            let vivo: Option<String> =
                sqlx::query_scalar("SELECT id FROM proxies_conectados WHERE id = ?1 LIMIT 1")
                    .bind(pid)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| ErroApi::interno(&format!("proxies sync check id: {e}")))?;
            existente_id = vivo;
        }
        // 2) Se ainda não vinculado, adota por slug determinístico APENAS se o proxy ainda não
        //    pertencer a nenhum vínculo em `proxies_provedor_itens` (nem de outro provedor nem
        //    já criado/adotado neste lote), evitando roubo de vínculo ou sobrescrita em colisão.
        if existente_id.is_none() {
            let por_slug: Option<String> = sqlx::query_scalar(
                "SELECT p.id \
                 FROM proxies_conectados p \
                 WHERE lower(p.slug) = lower(?1) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM proxies_provedor_itens i WHERE i.proxy_id = p.id \
                   ) \
                 LIMIT 1",
            )
            .bind(&slug_det)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies sync check slug: {e}")))?;
            if let Some(pid) = por_slug
                && !proxies_tratados_no_lote.contains(&pid)
            {
                existente_id = Some(pid);
            }
        }

        let proxy_id = if let Some(pid) = existente_id {
            sqlx::query(
                "UPDATE proxies_conectados SET \
                 nome = ?1, protocolo = ?2, host = ?3, porta = ?4, usuario = ?5, senha_cifrada = ?6, \
                 origem = 'provedor', regiao = ?7, pais = ?8, notas = ?9, habilitado = 1, \
                 estado = CASE WHEN estado = 'desligado' THEN 'nao_conferido' ELSE estado END, \
                 atualizado_em = ?10 \
                 WHERE id = ?11",
            )
            .bind(&nome)
            .bind(protocolo_efetivo.as_str())
            .bind(&it.host)
            .bind(i64::from(porta))
            .bind(&it.usuario)
            .bind(&senha_cifrada)
            .bind(&regiao)
            .bind(&it.pais_iso2)
            .bind(&notas)
            .bind(agora)
            .bind(&pid)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies sync update: {e}")))?;
            atualizados += 1;
            pid
        } else {
            let pid = gerar_id_hex("px_", 12)?;
            let slug_livre = escolher_slug_livre(&mut tx, &slug_det).await?;
            sqlx::query(
                "INSERT INTO proxies_conectados \
                 (id, slug, nome, protocolo, host, porta, usuario, senha_cifrada, origem, regiao, pais, notas, \
                  habilitado, permitir_agentes, padrao, estado, criado_por, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'provedor', ?9, ?10, ?11, 1, ?12, 0, 'nao_conferido', ?13, ?14, ?14)",
            )
            .bind(&pid)
            .bind(&slug_livre)
            .bind(&nome)
            .bind(protocolo_efetivo.as_str())
            .bind(&it.host)
            .bind(i64::from(porta))
            .bind(&it.usuario)
            .bind(&senha_cifrada)
            .bind(&regiao)
            .bind(&it.pais_iso2)
            .bind(&notas)
            .bind(i64::from(prov.permitir_agentes_padrao))
            .bind(pessoa)
            .bind(agora)
            .execute(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies sync insert: {e}")))?;
            criados += 1;
            pid
        };

        proxies_tratados_no_lote.insert(proxy_id.clone());

        sqlx::query(
            "INSERT INTO proxies_provedor_itens \
             (proxy_id, provedor_id, item_externo_id, tipo_externo, pedido_externo, vence_texto, \
              porta_http, porta_socks, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(proxy_id) DO UPDATE SET \
               provedor_id = excluded.provedor_id, \
               item_externo_id = excluded.item_externo_id, \
               tipo_externo = excluded.tipo_externo, \
               pedido_externo = excluded.pedido_externo, \
               vence_texto = excluded.vence_texto, \
               porta_http = excluded.porta_http, \
               porta_socks = excluded.porta_socks, \
               atualizado_em = excluded.atualizado_em",
        )
        .bind(&proxy_id)
        .bind(&prov.id)
        .bind(&it.item_externo_id)
        .bind(&it.tipo_externo)
        .bind(&it.pedido_externo)
        .bind(&it.vence_texto)
        .bind(it.porta_http.map(i64::from))
        .bind(it.porta_socks.map(i64::from))
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedor_itens upsert: {e}")))?;

        ids_para_sondar.push(proxy_id);
    }

    if prov.desligar_ausentes {
        for (ext_id, pid) in &mapa_prev {
            if !vistos_externos.contains(ext_id) {
                let r = sqlx::query(
                    "UPDATE proxies_conectados \
                     SET habilitado = 0, estado = 'desligado', atualizado_em = ?1 \
                     WHERE id = ?2 AND habilitado != 0",
                )
                .bind(agora)
                .bind(pid)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&format!("proxies sync desligar: {e}")))?;
                if r.rows_affected() > 0 {
                    desligados += 1;
                    ids_desligados.push(pid.clone());
                }
            }
        }
    }

    let total_remoto_i64 = i64::try_from(itens.len()).unwrap_or(i64::MAX);
    sqlx::query(
        "UPDATE proxies_provedores \
         SET ultima_sync_em = ?1, ultima_sync_ok = 1, ultima_sync_total = ?2, \
             ultimo_erro = NULL, atualizado_em = ?1 \
         WHERE id = ?3",
    )
    .bind(agora)
    .bind(total_remoto_i64)
    .bind(&prov.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_provedores atualizar sync: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies sync commit: {e}")))?;

    let est = estado_proxies(srv);
    for pid in &ids_desligados {
        encerrar_tuneis_do_proxy(&est, pid);
    }

    let mut sondados_ok = 0usize;
    let mut sondados_erro = 0usize;
    if testar_apos && !ids_para_sondar.is_empty() {
        let url_sonda = url_sonda_efetiva();
        let mut regs = Vec::with_capacity(ids_para_sondar.len());
        for pid in &ids_para_sondar {
            if let Ok(Some(reg)) = obter_proxy_por_id_ou_slug(pool, pid).await
                && reg.habilitado
            {
                regs.push(reg);
            }
        }
        let futs = regs.into_iter().map(|reg| {
            let pool_c = pool.clone();
            let sem = est.semaforo_sonda.clone();
            let ator = pessoa.to_owned();
            let u = url_sonda.clone();
            async move {
                let _p = sem.acquire().await.ok()?;
                Some(
                    executar_sonda_proxy(
                        &pool_c,
                        nucleo,
                        &reg,
                        &ator,
                        Duration::from_millis(TIMEOUT_SONDA_SYNC_MS),
                        &u,
                        false,
                    )
                    .await,
                )
            }
        });
        let res_sondas: Vec<ResultadoSonda> = join_all(futs).await.into_iter().flatten().collect();
        for s in res_sondas {
            if s.ok {
                sondados_ok += 1;
            } else {
                sondados_erro += 1;
            }
        }
    }

    let prov_atualizado = obter_provedor_db(pool, &prov.id)
        .await?
        .unwrap_or(prov);
    let resumo = ResumoSyncProvedor {
        total_remoto: itens.len(),
        criados,
        atualizados,
        desligados,
        sondados_ok,
        sondados_erro,
    };
    Ok((prov_atualizado, resumo))
}

pub(crate) async fn sincronizar_provedor_padrao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    provedor_id: &str,
    pessoa: &str,
    testar_apos: bool,
) -> Result<(RegistroProvedorProxy, ResumoSyncProvedor), ErroApi> {
    let conector = ConectorTlsPinado::sistema();
    sincronizar_provedor_com(
        srv,
        nucleo,
        provedor_id,
        pessoa,
        testar_apos,
        BASE_URL_PROXY_SELLER,
        &ResolvedorSistema,
        &conector,
        true,
    )
    .await
}

// ------------------------------------------------------------------ rotas HTTP

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarProvedor {
    #[serde(default)]
    provedor: Option<String>,
    nome: String,
    #[serde(default)]
    chave_cofre_id: Option<String>,
    #[serde(default)]
    chave_cofre_nome: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    cofre_destino_id: Option<String>,
    #[serde(default)]
    protocolo_padrao: Option<String>,
    #[serde(default)]
    tipos: Option<Vec<String>>,
    #[serde(default)]
    permitir_agentes_padrao: Option<bool>,
    #[serde(default)]
    desligar_ausentes: Option<bool>,
    #[serde(default)]
    sincronizar_agora: Option<bool>,
    #[serde(default)]
    testar_apos: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAtualizarProvedor {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    chave_cofre_id: Option<String>,
    #[serde(default)]
    chave_cofre_nome: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    cofre_destino_id: Option<String>,
    #[serde(default)]
    protocolo_padrao: Option<String>,
    #[serde(default)]
    tipos: Option<Vec<String>>,
    #[serde(default)]
    permitir_agentes_padrao: Option<bool>,
    #[serde(default)]
    desligar_ausentes: Option<bool>,
    #[serde(default)]
    habilitado: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoSincronizarProvedor {
    #[serde(default)]
    testar_apos: Option<bool>,
}

#[derive(Deserialize, Default)]
pub(crate) struct QueryRemoverProvedor {
    #[serde(default)]
    remover_proxies: Option<bool>,
}

pub(crate) fn catalogo_provedores_suportados_json() -> Value {
    json!([
        {
            "provedor": TipoProvedorProxy::ProxySeller.as_str(),
            "rotulo": TipoProvedorProxy::ProxySeller.rotulo(),
            "indicacao_url": PROXY_SELLER_INDICACAO_URL,
            "indicacao_cupom": PROXY_SELLER_INDICACAO_CUPOM,
        }
    ])
}

pub(crate) async fn listar_provedores_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem(&srv, &ident, &cred).await?;
        let pool = &q.nucleo.bancos.nucleo.pool;
        let admin = q.admin();
        let suportados = catalogo_provedores_suportados_json();
        if !admin {
            return ok_json(json!({
                "ok": true,
                "provedores": [],
                "provedores_suportados": suportados,
                "chaves_cofre": [],
            }));
        }
        let provedores = listar_provedores_json(pool).await?;
        let chaves_cofre = listar_chaves_cofre_elegiveis(pool, q.pessoa()).await?;
        ok_json(json!({
            "ok": true,
            "provedores": provedores,
            "provedores_suportados": suportados,
            "chaves_cofre": chaves_cofre,
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

pub(crate) async fn criar_provedor_rota(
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
            "/api/v1/conexoes/proxies/provedores",
            &chave,
            &resumo,
            || async {
                let c: CorpoCriarProvedor = json_corpo(&corpo)?;
                let (prov, sync_res, sync_erro) = criar_provedor_interno(
                    &srv,
                    q.nucleo,
                    q.pessoa(),
                    ParamCriarProvedor {
                        provedor: c.provedor.as_deref(),
                        nome: &c.nome,
                        chave_cofre_id: c.chave_cofre_id.as_deref(),
                        chave_cofre_nome: c.chave_cofre_nome.as_deref(),
                        api_key: c.api_key.as_deref(),
                        cofre_destino_id: c.cofre_destino_id.as_deref(),
                        protocolo_padrao: c.protocolo_padrao.as_deref(),
                        tipos: c.tipos.as_deref(),
                        permitir_agentes_padrao: c.permitir_agentes_padrao.unwrap_or(true),
                        desligar_ausentes: c.desligar_ausentes.unwrap_or(true),
                        sincronizar_agora: c.sincronizar_agora.unwrap_or(false),
                        testar_apos: c.testar_apos.unwrap_or(true),
                    },
                )
                .await?;
                let body = json!({
                    "ok": true,
                    "provedor": prov.json_tela(),
                    "sync": sync_res,
                    "sync_erro": sync_erro,
                });
                Ok((StatusCode::CREATED, axum::Json(body)).into_response())
            },
        )
        .await
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

pub(crate) async fn atualizar_provedor_rota(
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
        let c: CorpoAtualizarProvedor = json_corpo(&corpo)?;
        let pool = &q.nucleo.bancos.nucleo.pool;
        let atual = obter_provedor_db(pool, &id)
            .await?
            .ok_or_else(|| ErroApi::nao_encontrado("Provedor de proxy não encontrado."))?;

        let nome = match c.nome.as_deref() {
            Some(n) => validar_nome_provedor(n)?,
            None => atual.nome.clone(),
        };
        let protocolo_padrao = match c.protocolo_padrao.as_deref() {
            Some(p) => validar_protocolo_provedor(Some(p))?,
            None => atual.protocolo_padrao,
        };
        let tipos = match c.tipos.as_deref() {
            Some(t) => normalizar_tipos_provedor(Some(t))?,
            None => atual.tipos.clone(),
        };
        let permitir_agentes_padrao = c
            .permitir_agentes_padrao
            .unwrap_or(atual.permitir_agentes_padrao);
        let desligar_ausentes = c.desligar_ausentes.unwrap_or(atual.desligar_ausentes);
        let habilitado = c.habilitado.unwrap_or(atual.habilitado);

        let fontes_chave = usize::from(c.chave_cofre_id.as_deref().is_some_and(|s| !s.trim().is_empty()))
            + usize::from(c.chave_cofre_nome.as_deref().is_some_and(|s| !s.trim().is_empty()))
            + usize::from(c.api_key.as_deref().is_some_and(|s| !s.trim().is_empty()));
        if fontes_chave > 1 {
            return Err(ErroApi::invalido(
                "Informe apenas uma fonte de credencial (chave_cofre_id, chave_cofre_nome ou api_key).",
            ));
        }
        let chave_cofre_id = if let Some(raw_key) = c.api_key.as_deref().filter(|s| !s.trim().is_empty()) {
            let validada = validar_api_key_bruta(raw_key)?;
            gravar_api_key_no_cofre(
                q.nucleo,
                q.pessoa(),
                &nome,
                c.cofre_destino_id.as_deref(),
                validada.as_str(),
            )
            .await?
        } else if fontes_chave == 1 {
            localizar_chave_cofre_por_id_ou_nome(
                pool,
                q.pessoa(),
                c.chave_cofre_id.as_deref(),
                c.chave_cofre_nome.as_deref(),
            )
            .await?
        } else {
            atual.chave_cofre_id.clone()
        };

        let tipos_json = serde_json::to_string(&tipos)
            .map_err(|e| ErroApi::interno(&format!("tipos_json: {e}")))?;
        let agora = agora_s();
        sqlx::query(
            "UPDATE proxies_provedores SET \
             nome = ?1, chave_cofre_id = ?2, protocolo_padrao = ?3, tipos_json = ?4, \
             permitir_agentes_padrao = ?5, desligar_ausentes = ?6, habilitado = ?7, \
             atualizado_em = ?8 \
             WHERE id = ?9",
        )
        .bind(&nome)
        .bind(&chave_cofre_id)
        .bind(protocolo_padrao.as_str())
        .bind(&tipos_json)
        .bind(i64::from(permitir_agentes_padrao))
        .bind(i64::from(desligar_ausentes))
        .bind(i64::from(habilitado))
        .bind(agora)
        .bind(&atual.id)
        .execute(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedores update: {e}")))?;

        let novo = obter_provedor_db(pool, &atual.id)
            .await?
            .ok_or_else(|| ErroApi::interno("Provedor atualizado desapareceu."))?;
        ok_json(json!({ "ok": true, "provedor": novo.json_tela() }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

pub(crate) async fn remover_provedor_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    Query(q_rem): Query<QueryRemoverProvedor>,
    cab: HeaderMap,
) -> Response {
    let res: Result<Response, ErroApi> = async {
        let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
        q.exigir_admin_aparelho()?;
        let removidos = remover_provedor_interno(
            &srv,
            q.nucleo,
            &id,
            q_rem.remover_proxies.unwrap_or(false),
        )
        .await?;
        ok_json(json!({
            "ok": true,
            "id": id,
            "proxies_removidos": removidos,
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

pub(crate) async fn sincronizar_provedor_rota(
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
        let body_opt: CorpoSincronizarProvedor = if corpo.is_empty() {
            CorpoSincronizarProvedor::default()
        } else {
            json_corpo(&corpo)?
        };
        let testar_apos = body_opt.testar_apos.unwrap_or(true);
        let (prov, resumo) =
            sincronizar_provedor_padrao(&srv, q.nucleo, &id, q.pessoa(), testar_apos).await?;
        ok_json(json!({
            "ok": true,
            "provedor": prov.json_tela(),
            "sync": resumo,
        }))
    }
    .await;
    res.unwrap_or_else(|e| e.into_response())
}

// ------------------------------------------------------------------ núcleo interno & admin_chat

struct ParamCriarProvedor<'a> {
    provedor: Option<&'a str>,
    nome: &'a str,
    chave_cofre_id: Option<&'a str>,
    chave_cofre_nome: Option<&'a str>,
    api_key: Option<&'a str>,
    cofre_destino_id: Option<&'a str>,
    protocolo_padrao: Option<&'a str>,
    tipos: Option<&'a [String]>,
    permitir_agentes_padrao: bool,
    desligar_ausentes: bool,
    sincronizar_agora: bool,
    testar_apos: bool,
}

async fn criar_provedor_interno(
    srv: &Srv,
    nucleo: &NucleoDominio,
    pessoa: &str,
    p: ParamCriarProvedor<'_>,
) -> Result<
    (
        RegistroProvedorProxy,
        Option<ResumoSyncProvedor>,
        Option<String>,
    ),
    ErroApi,
> {
    let provedor = TipoProvedorProxy::parse(p.provedor.unwrap_or("proxy_seller"))
        .ok_or_else(|| ErroApi::invalido("Provedor suportado: proxy_seller."))?;
    let nome = validar_nome_provedor(p.nome)?;
    let protocolo_padrao = validar_protocolo_provedor(p.protocolo_padrao)?;
    let tipos = normalizar_tipos_provedor(p.tipos)?;

    let fontes = usize::from(p.chave_cofre_id.is_some_and(|s| !s.trim().is_empty()))
        + usize::from(p.chave_cofre_nome.is_some_and(|s| !s.trim().is_empty()))
        + usize::from(p.api_key.is_some_and(|s| !s.trim().is_empty()));
    if fontes != 1 {
        return Err(ErroApi::invalido(
            "Informe exatamente uma credencial: chave_cofre_id, chave_cofre_nome ou api_key.",
        ));
    }

    let pool = &nucleo.bancos.nucleo.pool;
    let chave_cofre_id = if let Some(raw_key) = p.api_key.filter(|s| !s.trim().is_empty()) {
        let validada = validar_api_key_bruta(raw_key)?;
        gravar_api_key_no_cofre(nucleo, pessoa, &nome, p.cofre_destino_id, validada.as_str())
            .await?
    } else {
        localizar_chave_cofre_por_id_ou_nome(pool, pessoa, p.chave_cofre_id, p.chave_cofre_nome)
            .await?
    };

    let id = gerar_id_hex("pxp_", 12)?;
    let tipos_json = serde_json::to_string(&tipos)
        .map_err(|e| ErroApi::interno(&format!("tipos_json: {e}")))?;
    let agora = agora_s();
    sqlx::query(
        "INSERT INTO proxies_provedores \
         (id, provedor, nome, chave_cofre_id, protocolo_padrao, tipos_json, \
          permitir_agentes_padrao, desligar_ausentes, habilitado, criado_por, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?10)",
    )
    .bind(&id)
    .bind(provedor.as_str())
    .bind(&nome)
    .bind(&chave_cofre_id)
    .bind(protocolo_padrao.as_str())
    .bind(&tipos_json)
    .bind(i64::from(p.permitir_agentes_padrao))
    .bind(i64::from(p.desligar_ausentes))
    .bind(pessoa)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("proxies_provedores inserir: {e}")))?;

    let mut reg = obter_provedor_db(pool, &id)
        .await?
        .ok_or_else(|| ErroApi::interno("Provedor recém-criado não encontrado."))?;
    let mut sync_res = None;
    let mut sync_erro = None;
    if p.sincronizar_agora {
        match sincronizar_provedor_padrao(srv, nucleo, &id, pessoa, p.testar_apos).await {
            Ok((atualizado, r)) => {
                reg = atualizado;
                sync_res = Some(r);
            }
            Err(e) => {
                sync_erro = Some(e.mensagem);
                if let Ok(Some(atualizado)) = obter_provedor_db(pool, &id).await {
                    reg = atualizado;
                }
            }
        }
    }
    Ok((reg, sync_res, sync_erro))
}

async fn remover_provedor_interno(
    srv: &Srv,
    nucleo: &NucleoDominio,
    id: &str,
    remover_proxies: bool,
) -> Result<usize, ErroApi> {
    let pool = &nucleo.bancos.nucleo.pool;
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedores del tx: {e}")))?;

    let prov_id: String =
        sqlx::query_scalar("SELECT id FROM proxies_provedores WHERE id = ?1 LIMIT 1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies_provedores obter rem: {e}")))?
            .ok_or_else(|| ErroApi::nao_encontrado("Provedor de proxy não encontrado."))?;

    let proxy_ids: Vec<String> =
        sqlx::query_scalar("SELECT proxy_id FROM proxies_provedor_itens WHERE provedor_id = ?1")
            .bind(&prov_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| ErroApi::interno(&format!("proxies_provedor_itens listar rem: {e}")))?;

    sqlx::query("DELETE FROM proxies_provedor_itens WHERE provedor_id = ?1")
        .bind(&prov_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedor_itens del: {e}")))?;

    let mut removidos = 0usize;
    if remover_proxies {
        for pid in &proxy_ids {
            let r = sqlx::query("DELETE FROM proxies_conectados WHERE id = ?1")
                .bind(pid)
                .execute(&mut *tx)
                .await
                .map_err(|e| ErroApi::interno(&format!("proxies_conectados del prov: {e}")))?;
            if r.rows_affected() > 0 {
                removidos += 1;
            }
        }
    }
    sqlx::query("DELETE FROM proxies_provedores WHERE id = ?1")
        .bind(&prov_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedores del: {e}")))?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("proxies_provedores del commit: {e}")))?;

    if remover_proxies {
        let est = estado_proxies(srv);
        for pid in &proxy_ids {
            encerrar_tuneis_do_proxy(&est, pid);
        }
    }
    Ok(removidos)
}

fn obj_str(obj: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    obj.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn obj_tipos(obj: &serde_json::Map<String, Value>) -> Option<Vec<String>> {
    match obj.get("tipos")? {
        Value::Array(arr) => Some(
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect(),
        ),
        Value::String(s) => Some(
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
        ),
        _ => None,
    }
}

pub(crate) async fn preparar_mutacao_admin_chat_provedor(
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
        "conectar_provedor" => {
            let provedor = obj_str(obj, "provedor").unwrap_or_else(|| "proxy_seller".to_owned());
            if TipoProvedorProxy::parse(&provedor).is_none() {
                return Err(Recusa::entrada_invalida(
                    "Provedor suportado: proxy_seller.",
                ));
            }
            let nome = obj_str(obj, "nome").unwrap_or_else(|| "Proxy-Seller".to_owned());
            let _ = validar_nome_provedor(&nome).map_err(erro_api_para_recusa)?;
            let proto = obj_str(obj, "protocolo_padrao").unwrap_or_else(|| "socks5h".to_owned());
            let _ = validar_protocolo_provedor(Some(&proto)).map_err(erro_api_para_recusa)?;
            let tipos_opt = obj_tipos(obj);
            let tipos =
                normalizar_tipos_provedor(tipos_opt.as_deref()).map_err(erro_api_para_recusa)?;

            let cofre_id = obj_str(obj, "chave_cofre_id");
            let cofre_nome = obj_str(obj, "chave_cofre_nome");
            let lit = obj_str(obj, "api_key");
            let env_arq = obj_str(obj, "api_key_env_arquivo");
            let env_ch = obj_str(obj, "api_key_env_chave");

            let fontes = usize::from(cofre_id.is_some())
                + usize::from(cofre_nome.is_some())
                + usize::from(lit.is_some())
                + usize::from(env_arq.is_some() || env_ch.is_some());
            if fontes != 1 {
                return Err(Recusa::entrada_invalida(
                    "Informe exatamente uma credencial: chave_cofre_id, chave_cofre_nome, api_key ou api_key_env_arquivo+api_key_env_chave.",
                ));
            }

            let permitir_agentes_padrao = obj
                .get("permitir_agentes_padrao")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let desligar_ausentes = obj
                .get("desligar_ausentes")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let sincronizar_agora = obj
                .get("sincronizar_agora")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let testar_apos = obj
                .get("testar_apos")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let mut carga = json!({
                "provedor": provedor,
                "nome": nome,
                "protocolo_padrao": proto,
                "tipos": tipos,
                "permitir_agentes_padrao": permitir_agentes_padrao,
                "desligar_ausentes": desligar_ausentes,
                "sincronizar_agora": sincronizar_agora,
                "testar_apos": testar_apos,
            });
            let mut params = json!({
                "provedor": provedor,
                "nome": nome,
                "protocolo_padrao": proto,
                "tipos": tipos,
                "permitir_agentes_padrao": permitir_agentes_padrao,
                "desligar_ausentes": desligar_ausentes,
                "sincronizar_agora": sincronizar_agora,
                "testar_apos": testar_apos,
            });
            let fonte_rotulo = if let Some(cid) = cofre_id {
                carga["chave_cofre_id"] = json!(cid);
                params["chave_cofre_id"] = json!(cid);
                format!("cofre:{cid}")
            } else if let Some(cnome) = cofre_nome {
                carga["chave_cofre_nome"] = json!(cnome);
                params["chave_cofre_nome"] = json!(cnome);
                format!("cofre:{cnome}")
            } else if let Some(raw) = lit {
                let f = crate::admin_chat::FonteSegredoChat::Literal(Zeroizing::new(raw));
                let (val, rot) =
                    crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?;
                carga["api_key"] = json!(val.as_str());
                params["api_key_fonte"] = json!(rot);
                rot
            } else {
                let (Some(caminho), Some(chave)) = (env_arq, env_ch) else {
                    return Err(Recusa::entrada_invalida(
                        "Para usar arquivo .env, informe api_key_env_arquivo e api_key_env_chave juntos.",
                    ));
                };
                let f = crate::admin_chat::FonteSegredoChat::EnvArquivo { caminho, chave };
                let (val, rot) =
                    crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?;
                carga["api_key"] = json!(val.as_str());
                params["api_key_fonte"] = json!(rot);
                rot
            };

            let previa = format!(
                "Conectar provedor \"{nome}\" ({provedor}, protocolo {proto}, tipos {:?}, credencial: {fonte_rotulo})",
                tipos
            );
            Ok((format!("Conectar provedor {nome}"), previa, params, carga))
        }
        "sincronizar_provedor" => {
            let pid = obj_str(obj, "provedor_id").ok_or_else(|| {
                Recusa::entrada_invalida("Informe \"provedor_id\" para sincronizar.")
            })?;
            let atual = obter_provedor_db(pool, &pid)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::nao_encontrado("Provedor de proxy não encontrado."))?;
            let testar_apos = obj
                .get("testar_apos")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let carga = json!({ "provedor_id": atual.id, "testar_apos": testar_apos });
            let params = json!({
                "provedor_id": atual.id,
                "nome": atual.nome,
                "testar_apos": testar_apos,
            });
            let previa = format!(
                "Sincronizar proxies de \"{}\" ({}, tipos {:?}).",
                atual.nome,
                atual.provedor.rotulo(),
                atual.tipos
            );
            Ok((
                format!("Sincronizar provedor {}", atual.nome),
                previa,
                params,
                carga,
            ))
        }
        "remover_provedor" => {
            let pid = obj_str(obj, "provedor_id").ok_or_else(|| {
                Recusa::entrada_invalida("Informe \"provedor_id\" para remover.")
            })?;
            let atual = obter_provedor_db(pool, &pid)
                .await
                .map_err(erro_api_para_recusa)?
                .ok_or_else(|| Recusa::nao_encontrado("Provedor de proxy não encontrado."))?;
            let remover_proxies = obj
                .get("remover_proxies")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let carga = json!({ "provedor_id": atual.id, "remover_proxies": remover_proxies });
            let params = json!({
                "provedor_id": atual.id,
                "nome": atual.nome,
                "remover_proxies": remover_proxies,
            });
            let previa = format!(
                "Remover conexão de provedor \"{}\" (remover proxies vinculados: {}).",
                atual.nome,
                if remover_proxies { "sim" } else { "não" }
            );
            Ok((
                format!("Remover provedor {}", atual.nome),
                previa,
                params,
                carga,
            ))
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação de provedor de proxy inválida: \"{outro}\"."
        ))),
    }
}

pub(crate) async fn executar_mutacao_admin_chat_provedor(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    let nucleo = srv
        .nucleo()
        .ok_or_else(|| Recusa::indisponivel("Domínio do núcleo indisponível."))?;
    let obj = carga
        .as_object()
        .ok_or_else(|| Recusa::entrada_invalida("Carga de provedor de proxy inválida."))?;

    match acao {
        "conectar_provedor" => {
            let nome = obj_str(obj, "nome").unwrap_or_else(|| "Proxy-Seller".to_owned());
            let tipos_opt = obj_tipos(obj);
            let (prov, sync_res, sync_erro) = criar_provedor_interno(
                srv,
                nucleo,
                &chamador.pessoa,
                ParamCriarProvedor {
                    provedor: obj.get("provedor").and_then(Value::as_str),
                    nome: &nome,
                    chave_cofre_id: obj.get("chave_cofre_id").and_then(Value::as_str),
                    chave_cofre_nome: obj.get("chave_cofre_nome").and_then(Value::as_str),
                    api_key: obj.get("api_key").and_then(Value::as_str),
                    cofre_destino_id: obj.get("cofre_destino_id").and_then(Value::as_str),
                    protocolo_padrao: obj.get("protocolo_padrao").and_then(Value::as_str),
                    tipos: tipos_opt.as_deref(),
                    permitir_agentes_padrao: obj
                        .get("permitir_agentes_padrao")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    desligar_ausentes: obj
                        .get("desligar_ausentes")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    sincronizar_agora: obj
                        .get("sincronizar_agora")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    testar_apos: obj
                        .get("testar_apos")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                },
            )
            .await
            .map_err(erro_api_para_recusa)?;
            Ok(json!({
                "provedor": prov.json_tela(),
                "sync": sync_res,
                "sync_erro": sync_erro,
            }))
        }
        "sincronizar_provedor" => {
            let pid = obj_str(obj, "provedor_id")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"provedor_id\" ausente."))?;
            let testar_apos = obj
                .get("testar_apos")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let (prov, resumo) =
                sincronizar_provedor_padrao(srv, nucleo, &pid, &chamador.pessoa, testar_apos)
                    .await
                    .map_err(erro_api_para_recusa)?;
            Ok(json!({
                "provedor": prov.json_tela(),
                "sync": resumo,
            }))
        }
        "remover_provedor" => {
            let pid = obj_str(obj, "provedor_id")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"provedor_id\" ausente."))?;
            let rem_px = obj
                .get("remover_proxies")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let removidos = remover_provedor_interno(srv, nucleo, &pid, rem_px)
                .await
                .map_err(erro_api_para_recusa)?;
            Ok(json!({
                "removido": true,
                "id": pid,
                "proxies_removidos": removidos,
            }))
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação de provedor de proxy inválida: \"{outro}\"."
        ))),
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn parsear_proxy_seller_preserva_multiplos_isp_mesmo_gateway_e_portas_string_ou_int() {
        let corpo = br#"{
          "status": "success",
          "data": {
            "items": [
              {
                "id": "6b1c722da0671376464dc1f7",
                "order_number": "NS_1",
                "ip": "79.127.208.74",
                "port_http": "50100",
                "port_socks": "50101",
                "login": "user_isp_1",
                "password": "pw1",
                "country": "Brazil",
                "status": "Active",
                "date_end": "06.12.2027"
              },
              {
                "id": "6b1c722da0671376464dc1f8",
                "order_number": "NS_1",
                "ip": "79.127.208.74",
                "port_http": 50100,
                "port_socks": 50101,
                "login": "user_isp_2",
                "password": "pw2",
                "country": "Brazil",
                "status": "Active",
                "date_end": "06.12.2027"
              },
              {
                "id": "6b1c722da0671376464dc1f9",
                "order_number": "NS_1",
                "ip": "79.127.208.74",
                "port_http": "50100",
                "port_socks": "50101",
                "login": "user_isp_3",
                "password": "pw3",
                "country": "Brazil",
                "status": "Expired",
                "date_end": "01.01.2025"
              }
            ]
          },
          "errors": []
        }"#;
        let itens = parsear_resposta_proxy_seller("isp", corpo).unwrap();
        assert_eq!(itens.len(), 2, "deve ignorar Expired e manter ambos os ISP ativos no mesmo IP");
        assert_eq!(itens[0].host, "79.127.208.74");
        assert_eq!(itens[0].porta_http, Some(50100));
        assert_eq!(itens[0].porta_socks, Some(50101));
        assert_eq!(itens[0].pais_iso2.as_deref(), Some("BR"));
        assert_ne!(
            slug_deterministico_proxy_seller("isp", itens[0].pais_iso2.as_deref(), &itens[0].item_externo_id),
            slug_deterministico_proxy_seller("isp", itens[1].pais_iso2.as_deref(), &itens[1].item_externo_id),
        );
        assert_eq!(
            slug_deterministico_proxy_seller("isp", Some("BR"), "6b1c722da0671376464dc1f7"),
            "ps-isp-br-464dc1f7"
        );
    }

    #[test]
    fn sanitizar_erro_provedor_redige_chave_api() {
        let key = "SecretaKey99";
        let err = format!(
            "Falha ao acessar https://proxy-seller.com/personal/api/v2/{key}/proxy/list/isp (HTTP 503)"
        );
        let limpo = sanitizar_erro_provedor(&err, key);
        assert!(!limpo.contains(key));
        assert!(limpo.contains("[redigido]"));
    }

    #[test]
    fn parsear_erro_proxy_seller_extrai_mensagens() {
        let corpo = br#"{"status":"error","errors":[{"message":"Error api key","code":503}]}"#;
        let err = parsear_resposta_proxy_seller("ipv4", corpo).unwrap_err();
        assert!(err.contains("Error api key"));
    }

    #[test]
    fn resolver_protocolo_e_porta_alinha_fallback_ao_protocolo_real() {
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Socks5h, Some(50100), Some(50101)),
            Some((ProtocoloProxy::Socks5h, 50101))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Socks5h, Some(8080), None),
            Some((ProtocoloProxy::Http, 8080))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Socks5, Some(8080), None),
            Some((ProtocoloProxy::Http, 8080))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Http, Some(50100), Some(50101)),
            Some((ProtocoloProxy::Http, 50100))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Http, None, Some(1080)),
            Some((ProtocoloProxy::Socks5h, 1080))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Https, Some(8443), Some(1080)),
            Some((ProtocoloProxy::Https, 8443))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Https, None, Some(1080)),
            Some((ProtocoloProxy::Socks5h, 1080))
        );
        assert_eq!(
            resolver_protocolo_e_porta(ProtocoloProxy::Socks5h, None, None),
            None
        );
    }
}
