//! Descoberta dinâmica de modelos por provedor (`no.estado`) e API da Lyber (`GET /v1/models`).
//!
//! - `modelos_conhecidos_v1_json` em `empresa_config`: mapa `{ "<provedor>": ["modelo_a", ...] }`.
//!   Na primeira vez que um provedor é visto (sem baseline), grava todos os modelos como baseline
//!   inicial sem disparar notificação (zero flood). Em chamadas seguintes, identifica modelos
//!   genuinamente novos e emite notificação deduplicada em `avisos_central` + `avisos_contadores`
//!   para as contas humanas ativas (`estado = 'ativa' AND escopo_acesso = 'completo'`).
//! - `modelos_lyber_v1_json` em `empresa_config`: lista de modelos `lyber/<id>` descobertos via
//!   `https://api.lyber.ai/v1/models` (`{ id, nome, contexto, atualizado_em }`), com cache em
//!   memória (TTL 15 min) por instância do servidor (`pasta_dados`) e transporte injetável para
//!   testes. Credenciais nunca são logadas ou expostas em erros.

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
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_fundacao::ssrf::{OpcoesPostHttp, ResolvedorSistema, requisitar_http_seguro_com};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Srv;
use crate::agentes_contas::{emitir_aviso_dedup, escopo_cofre_chave, escopo_cofre_conta};
use crate::api::ErroApi;
use crate::config_sistema::{gravar_empresa_config_tx, ler_empresa_config, ler_empresa_config_tx};
use crate::nucleo::estado::ConectorTlsPinado;
use crate::util;

pub const CHAVE_MODELOS_CONHECIDOS: &str = "modelos_conhecidos_v1_json";
pub const CHAVE_MODELOS_LYBER: &str = "modelos_lyber_v1_json";
pub const URL_LYBER_MODELOS: &str = "https://api.lyber.ai/v1/models";

const TTL_CACHE_LYBER: Duration = Duration::from_secs(15 * 60);
const TTL_CACHE_LYBER_S: i64 = 15 * 60;
const TIMEOUT_LYBER_MS: u64 = 8_000;
const MAX_CORPO_LYBER_BYTES: usize = 512 * 1024;
const MAX_MODELOS_POR_PROVEDOR: usize = 256;
const MAX_MODELOS_HISTORICO_PROVEDOR: usize = 512;
const MAX_LEN_MODELO_ID: usize = 160;
const JANELA_DEDUPE_MODELO_NOVO_S: i64 = 365 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeloLyber {
    pub id: String,
    pub nome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contexto: Option<u64>,
    pub atualizado_em: i64,
}

#[derive(Clone)]
struct CacheLyber {
    atualizado_em: Instant,
    modelos: Vec<ModeloLyber>,
}

fn cache_lyber() -> &'static Mutex<HashMap<PathBuf, CacheLyber>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CacheLyber>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn trava_escrita_modelos() -> &'static tokio::sync::Mutex<()> {
    static TRAVA: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    TRAVA.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn limpar_modelo_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_LEN_MODELO_ID
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn limpar_provedor(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some(trimmed)
}

fn normalizar_lista_modelos_ids(modelos: &[String]) -> Vec<String> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for raw in modelos {
        let Some(limpo) = limpar_modelo_id(raw) else {
            continue;
        };
        if vistos.insert(limpo.clone()) {
            out.push(limpo);
            if out.len() >= MAX_MODELOS_POR_PROVEDOR {
                break;
            }
        }
    }
    out
}

fn chave_dedupe_modelo_novo(provedor: &str, modelo_id: &str) -> String {
    let direta = format!("modelo_novo:{provedor}:{modelo_id}");
    if direta.len() <= 128 {
        return direta;
    }
    let h = util::sha256_hex(direta.as_bytes());
    let mut out = format!("modelo_novo:{provedor}:");
    let rest = 128usize.saturating_sub(out.len());
    out.push_str(&h[..rest.min(h.len())]);
    out
}

/// Extrai pares `(provedor, modelos)` a partir do array `dados.agentes` de um evento `no.estado`.
pub fn extrair_modelos_de_agentes_estado(agentes: &[Value]) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for ag in agentes {
        let Some(prov_raw) = ag
            .get("agente")
            .or_else(|| ag.get("provedor"))
            .or_else(|| ag.get("id"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(provedor) = limpar_provedor(prov_raw) else {
            continue;
        };
        let Some(modelos_arr) = ag.get("modelos").and_then(Value::as_array) else {
            continue;
        };
        let mut modelos = Vec::new();
        for m in modelos_arr {
            let id_opt = m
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
                });
            if let Some(id_str) = id_opt
                && let Some(limpo) = limpar_modelo_id(id_str)
            {
                modelos.push(limpo);
            }
        }
        let limpos = normalizar_lista_modelos_ids(&modelos);
        if !limpos.is_empty() {
            out.push((provedor, limpos));
        }
    }
    out
}

/// Registra os modelos atuais de um provedor em `modelos_conhecidos_v1_json`.
///
/// - Se o provedor ainda não tem linha de base gravada, grava os modelos atuais como linha de base
///   inicial **sem disparar notificação**.
/// - Se já existe linha de base, identifica modelos genuinamente novos, atualiza o registro e
///   emite notificação deduplicada via `emitir_aviso_dedup` para todas as pessoas ativas com
///   escopo completo (`auth_contas` onde `estado = 'ativa' AND escopo_acesso = 'completo'`).
///
/// Retorna a lista de modelos genuinamente novos detectados (vazia na primeira execução).
pub async fn registrar_modelos_provedor(
    srv: &Srv,
    provedor: &str,
    modelos: &[String],
) -> Result<Vec<String>, ErroApi> {
    let Some(prov) = limpar_provedor(provedor) else {
        return Ok(Vec::new());
    };
    let limpos = normalizar_lista_modelos_ids(modelos);
    if limpos.is_empty() {
        return Ok(Vec::new());
    }

    let novos = {
        let _guard = trava_escrita_modelos().lock().await;
        let pool = srv.banco.pool_nucleo();
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| ErroApi::interno(&format!("iniciar tx modelos: {e}")))?;

        let bruto = ler_empresa_config_tx(&mut tx, CHAVE_MODELOS_CONHECIDOS).await?;
        let mut mapa: BTreeMap<String, Vec<String>> = bruto
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();

        match mapa.get_mut(&prov) {
            None => {
                mapa.insert(prov.clone(), limpos);
                let json_str = serde_json::to_string(&mapa)
                    .map_err(|e| ErroApi::interno(&format!("serializar modelos: {e}")))?;
                gravar_empresa_config_tx(&mut tx, CHAVE_MODELOS_CONHECIDOS, &json_str).await?;
                tx.commit()
                    .await
                    .map_err(|e| ErroApi::interno(&format!("commit baseline modelos: {e}")))?;
                Vec::new()
            }
            Some(existentes) => {
                let mut ja: HashSet<String> = existentes.iter().cloned().collect();
                let mut descobertos = Vec::new();
                for m in limpos {
                    if ja.insert(m.clone()) {
                        descobertos.push(m);
                    }
                }
                if descobertos.is_empty() {
                    tx.rollback().await.ok();
                    return Ok(Vec::new());
                }
                for m in &descobertos {
                    if existentes.len() >= MAX_MODELOS_HISTORICO_PROVEDOR {
                        existentes.remove(0);
                    }
                    existentes.push(m.clone());
                }
                let json_str = serde_json::to_string(&mapa)
                    .map_err(|e| ErroApi::interno(&format!("serializar modelos: {e}")))?;
                gravar_empresa_config_tx(&mut tx, CHAVE_MODELOS_CONHECIDOS, &json_str).await?;
                tx.commit()
                    .await
                    .map_err(|e| ErroApi::interno(&format!("commit novos modelos: {e}")))?;
                descobertos
            }
        }
    };

    if novos.is_empty() {
        return Ok(Vec::new());
    }

    let pessoas: Vec<String> = sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas \
          WHERE estado = 'ativa' AND escopo_acesso = 'completo' \
          ORDER BY pessoa ASC",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar pessoas para aviso de modelo: {e}")))?;

    for modelo_id in &novos {
        let chave_dedupe = chave_dedupe_modelo_novo(&prov, modelo_id);
        let titulo = format!("Novo modelo detectado em {prov}: {modelo_id}");
        let detalhe = format!(
            "O modelo {modelo_id} foi detectado em {prov} e está disponível para seleção na equipe."
        );
        for pessoa in &pessoas {
            emitir_aviso_dedup(
                srv,
                pessoa,
                "sistema",
                &prov,
                &chave_dedupe,
                "info",
                &titulo,
                &detalhe,
                "/equipe/modelos",
                JANELA_DEDUPE_MODELO_NOVO_S,
            )
            .await;
        }
    }

    Ok(novos)
}

fn normalizar_id_lyber(raw_id: &str) -> Option<String> {
    let limpo = limpar_modelo_id(raw_id)?;
    let sufixo = if limpo.len() > 6 && limpo[..6].eq_ignore_ascii_case("lyber/") {
        &limpo[6..]
    } else {
        limpo.as_str()
    };
    if sufixo.is_empty() || sufixo.len() + 6 > MAX_LEN_MODELO_ID {
        return None;
    }
    Some(format!("lyber/{sufixo}"))
}

fn nome_limpo_modelo(raw_nome: Option<&str>, fallback_id: &str) -> String {
    if let Some(n) = raw_nome.map(str::trim).filter(|s| !s.is_empty()) {
        return n.chars().take(120).collect();
    }
    fallback_id
        .strip_prefix("lyber/")
        .unwrap_or(fallback_id)
        .to_owned()
}

pub(crate) fn normalizar_lista_modelos_lyber(payload: &Value, agora: i64) -> Vec<ModeloLyber> {
    let Some(itens) = payload.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for item in itens {
        let Some(raw_id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(id) = normalizar_id_lyber(raw_id) else {
            continue;
        };
        if !vistos.insert(id.clone()) {
            continue;
        }
        let nome_opt = item
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| item.get("nome").and_then(Value::as_str));
        let nome = nome_limpo_modelo(nome_opt, &id);
        let contexto = item
            .get("context_length")
            .and_then(Value::as_u64)
            .or_else(|| item.get("context_window").and_then(Value::as_u64))
            .or_else(|| item.get("context").and_then(Value::as_u64))
            .or_else(|| {
                item.get("limit")
                    .and_then(|l| l.get("context"))
                    .and_then(Value::as_u64)
            });
        out.push(ModeloLyber {
            id,
            nome,
            contexto,
            atualizado_em: agora,
        });
        if out.len() >= MAX_MODELOS_POR_PROVEDOR {
            break;
        }
    }
    out
}

fn abrir_valor_cofre_candidatos(
    srv: &Srv,
    valor_enc: &str,
    candidatos: &[EscopoCofre],
) -> Option<Zeroizing<String>> {
    if valor_enc.is_empty() {
        return None;
    }
    for esc in candidatos {
        if let Some(aberto) = srv.agentes.cofre.abrir_no_escopo(esc, valor_enc) {
            let limpo = aberto.trim().to_owned();
            if !limpo.is_empty() {
                return Some(Zeroizing::new(limpo));
            }
        }
    }
    None
}

fn candidatos_escopo_chave(
    escopo: &str,
    dono_ou_app_id: &str,
    cofre_id: &str,
    cofre_escopo: Option<&str>,
    cofre_dono: Option<&str>,
) -> Vec<EscopoCofre> {
    let mut out = Vec::new();
    match escopo {
        "time" => {
            if !cofre_id.is_empty() {
                out.push(EscopoCofre::Time(cofre_id.to_owned()));
            }
            out.push(EscopoCofre::Time("_".to_owned()));
            if !dono_ou_app_id.is_empty() && dono_ou_app_id != "_" {
                out.push(EscopoCofre::Time(dono_ou_app_id.to_owned()));
            }
        }
        "pessoal" => {
            if !dono_ou_app_id.is_empty() {
                out.push(EscopoCofre::Pessoa(dono_ou_app_id.to_owned()));
                out.push(EscopoCofre::Pessoa(dono_ou_app_id.to_ascii_lowercase()));
            }
            if let Some(cd) = cofre_dono.filter(|s| !s.is_empty()) {
                out.push(EscopoCofre::Pessoa(cd.to_owned()));
                out.push(EscopoCofre::Pessoa(cd.to_ascii_lowercase()));
            }
        }
        "restrito" => {
            if !cofre_id.is_empty() {
                out.push(EscopoCofre::Personalizado {
                    escopo: "cofre_restrito".to_owned(),
                    id: cofre_id.to_owned(),
                });
            }
            out.push(escopo_cofre_chave(escopo, dono_ou_app_id));
        }
        "app" => {
            out.push(EscopoCofre::Personalizado {
                escopo: "app".to_owned(),
                id: dono_ou_app_id.to_owned(),
            });
            if !cofre_id.is_empty() {
                out.push(EscopoCofre::Time(cofre_id.to_owned()));
            }
        }
        _ => {
            out.push(escopo_cofre_chave(escopo, dono_ou_app_id));
        }
    }
    if let Some(ce) = cofre_escopo {
        match ce {
            "time" if !cofre_id.is_empty() => {
                out.push(EscopoCofre::Time(cofre_id.to_owned()));
            }
            "restrito" if !cofre_id.is_empty() => {
                out.push(EscopoCofre::Personalizado {
                    escopo: "cofre_restrito".to_owned(),
                    id: cofre_id.to_owned(),
                });
            }
            _ => {}
        }
    }
    out.push(EscopoCofre::Global);
    out
}

async fn buscar_chave_lyber_no_cofre(srv: &Srv) -> Option<Zeroizing<String>> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // 1. Conta conectada `opencode` variante `lyber` (`chave_api`, `ciclo = 'vigente'`).
    if let Ok(rows) = sqlx::query(
        "SELECT c.escopo_conta, COALESCE(c.dono_pessoa, '') AS dono_pessoa, \
                k.valor_enc, COALESCE(k.escopo, '') AS chave_escopo, \
                COALESCE(k.dono_ou_app_id, '') AS chave_dono, \
                COALESCE(k.cofre_id, '') AS cofre_id \
           FROM agentes_contas c \
           JOIN chaves_cofre k ON k.id = c.chave_cofre_id \
          WHERE c.provedor = 'opencode' AND c.variante = 'lyber' \
            AND c.tipo = 'chave_api' AND c.ciclo = 'vigente' AND c.pausada = 0 \
            AND k.tipo_valor = 'secreto_local' \
            AND (k.expira_em IS NULL OR k.expira_em > ?1) \
          ORDER BY CASE c.escopo_conta WHEN 'time' THEN 0 ELSE 1 END, \
                   c.prioridade ASC, c.criada_em ASC",
    )
    .bind(agora)
    .fetch_all(pool)
    .await
    {
        for r in rows {
            let esc_conta: String = r.try_get("escopo_conta").unwrap_or_default();
            let dono_conta: String = r.try_get("dono_pessoa").unwrap_or_default();
            let valor_enc: String = r.try_get("valor_enc").unwrap_or_default();
            let ch_esc: String = r.try_get("chave_escopo").unwrap_or_default();
            let ch_dono: String = r.try_get("chave_dono").unwrap_or_default();
            let cofre_id: String = r.try_get("cofre_id").unwrap_or_default();

            let mut cands = vec![escopo_cofre_conta(&esc_conta, Some(&dono_conta))];
            cands.extend(candidatos_escopo_chave(
                &ch_esc, &ch_dono, &cofre_id, None, None,
            ));
            if let Some(chave) = abrir_valor_cofre_candidatos(srv, &valor_enc, &cands) {
                return Some(chave);
            }
        }
    }

    // 2. Fallback: chave nomeada `LYBER_API_KEY` em `chaves_cofre`.
    if let Ok(rows) = sqlx::query(
        "SELECT k.valor_enc, k.escopo, k.dono_ou_app_id, k.cofre_id, \
                ce.escopo AS cofre_escopo, ce.dono_pessoa AS cofre_dono \
           FROM chaves_cofre k \
           LEFT JOIN cofres_externos ce ON ce.id = k.cofre_id \
          WHERE k.nome = 'LYBER_API_KEY' \
            AND k.tipo_valor = 'secreto_local' \
            AND (k.expira_em IS NULL OR k.expira_em > ?1) \
          ORDER BY CASE k.escopo WHEN 'time' THEN 0 WHEN 'pessoal' THEN 1 ELSE 2 END, \
                   k.rotacionado_em DESC",
    )
    .bind(agora)
    .fetch_all(pool)
    .await
    {
        for r in rows {
            let valor_enc: String = r.try_get("valor_enc").unwrap_or_default();
            let ch_esc: String = r.try_get("escopo").unwrap_or_default();
            let ch_dono: String = r.try_get("dono_ou_app_id").unwrap_or_default();
            let cofre_id: String = r.try_get("cofre_id").unwrap_or_default();
            let cofre_escopo: Option<String> = r.try_get("cofre_escopo").ok().flatten();
            let cofre_dono: Option<String> = r.try_get("cofre_dono").ok().flatten();

            let cands = candidatos_escopo_chave(
                &ch_esc,
                &ch_dono,
                &cofre_id,
                cofre_escopo.as_deref(),
                cofre_dono.as_deref(),
            );
            if let Some(chave) = abrir_valor_cofre_candidatos(srv, &valor_enc, &cands) {
                return Some(chave);
            }
        }
    }

    None
}

async fn fetch_modelos_lyber_https(chave: Zeroizing<String>) -> Result<Value, String> {
    if !URL_LYBER_MODELOS.starts_with("https://") {
        return Err("Esquema inválido para endpoint Lyber.".to_owned());
    }
    let auth = Zeroizing::new(format!("Bearer {}", chave.as_str()));
    let opc = OpcoesPostHttp {
        timeout_ms: TIMEOUT_LYBER_MS,
        max_bytes_resposta: MAX_CORPO_LYBER_BYTES,
        user_agent: "CorpPane-Modelos/1.0".to_owned(),
        cabecalhos_extras: vec![
            ("authorization".to_owned(), auth.as_str().to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
        ],
        ..OpcoesPostHttp::default()
    };
    let conector = ConectorTlsPinado::sistema();
    let resp = requisitar_http_seguro_com(
        "GET",
        URL_LYBER_MODELOS,
        &[],
        &opc,
        &ResolvedorSistema,
        &conector,
    )
    .await
    .map_err(|e| format!("falha ao consultar API Lyber: {}", e.mensagem))?;

    if !(200..300).contains(&resp.status) {
        return Err(format!("API Lyber retornou HTTP {}", resp.status));
    }
    serde_json::from_slice::<Value>(&resp.corpo)
        .map_err(|e| format!("JSON inválido da API Lyber: {e}"))
}

async fn ler_modelos_lyber_db(srv: &Srv) -> Vec<ModeloLyber> {
    let Ok(Some(bruto)) = ler_empresa_config(srv, CHAVE_MODELOS_LYBER).await else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<ModeloLyber>>(&bruto).unwrap_or_default()
}

fn ler_cache_lyber_memoria(srv: &Srv) -> Option<Vec<ModeloLyber>> {
    let mapa = cache_lyber().lock().ok()?;
    let entry = mapa.get(&srv.cfg.pasta_dados)?;
    if entry.atualizado_em.elapsed() < TTL_CACHE_LYBER {
        Some(entry.modelos.clone())
    } else {
        None
    }
}

fn gravar_cache_lyber_memoria(srv: &Srv, modelos: &[ModeloLyber]) {
    if let Ok(mut mapa) = cache_lyber().lock() {
        mapa.insert(
            srv.cfg.pasta_dados.clone(),
            CacheLyber {
                atualizado_em: Instant::now(),
                modelos: modelos.to_vec(),
            },
        );
    }
}

/// Lista os modelos Lyber já conhecidos em cache em memória ou em `empresa_config` (sem rede).
pub async fn listar_modelos_lyber_cache(srv: &Srv) -> Vec<ModeloLyber> {
    if let Some(cached) = ler_cache_lyber_memoria(srv) {
        return cached;
    }
    ler_modelos_lyber_db(srv).await
}

enum ErroSyncLyber {
    Indisponivel(String),
    Interno(ErroApi),
}

async fn sincronizar_modelos_lyber_interno<F, Fut>(
    srv: &Srv,
    forcar: bool,
    fetcher: F,
) -> Result<Vec<ModeloLyber>, ErroSyncLyber>
where
    F: FnOnce(Zeroizing<String>) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    if !forcar && let Some(cached) = ler_cache_lyber_memoria(srv) {
        return Ok(cached);
    }

    let Some(chave) = buscar_chave_lyber_no_cofre(srv).await else {
        return Ok(ler_modelos_lyber_db(srv).await);
    };

    let payload = fetcher(chave).await.map_err(ErroSyncLyber::Indisponivel)?;

    let agora = util::agora_unix();
    let modelos = normalizar_lista_modelos_lyber(&payload, agora);
    let ids: Vec<String> = modelos.iter().map(|m| m.id.clone()).collect();

    {
        let _guard = trava_escrita_modelos().lock().await;
        let pool = srv.banco.pool_nucleo();
        let mut tx = pool.begin().await.map_err(|e| {
            ErroSyncLyber::Interno(ErroApi::interno(&format!("iniciar tx modelos lyber: {e}")))
        })?;
        let json_str = serde_json::to_string(&modelos).map_err(|e| {
            ErroSyncLyber::Interno(ErroApi::interno(&format!("serializar modelos lyber: {e}")))
        })?;
        gravar_empresa_config_tx(&mut tx, CHAVE_MODELOS_LYBER, &json_str)
            .await
            .map_err(ErroSyncLyber::Interno)?;
        tx.commit().await.map_err(|e| {
            ErroSyncLyber::Interno(ErroApi::interno(&format!("commit modelos lyber: {e}")))
        })?;
    }

    gravar_cache_lyber_memoria(srv, &modelos);

    if !ids.is_empty() {
        let _ = registrar_modelos_provedor(srv, "lyber", &ids)
            .await
            .map_err(ErroSyncLyber::Interno)?;
    }

    Ok(modelos)
}

/// Sincroniza os modelos da Lyber (`https://api.lyber.ai/v1/models`) usando um transport/fetcher
/// injetável (usado tanto em produção quanto nos testes). Respeita o cache em memória de 15 min
/// quando `!forcar`.
pub async fn sincronizar_modelos_lyber_com_fetcher<F, Fut>(
    srv: &Srv,
    forcar: bool,
    fetcher: F,
) -> Result<Vec<ModeloLyber>, ErroApi>
where
    F: FnOnce(Zeroizing<String>) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    sincronizar_modelos_lyber_interno(srv, forcar, fetcher)
        .await
        .map_err(|e| match e {
            ErroSyncLyber::Indisponivel(msg) => ErroApi::novo(
                502,
                "lyber.indisponivel",
                &format!("Não foi possível sincronizar modelos da Lyber: {msg}"),
                true,
            ),
            ErroSyncLyber::Interno(err) => err,
        })
}

/// Sincroniza os modelos disponíveis em `https://api.lyber.ai/v1/models` usando a chave do cofre
/// (`agentes_contas` variante `lyber` ou `chaves_cofre` `LYBER_API_KEY`).
pub async fn sincronizar_modelos_lyber(
    srv: &Srv,
    forcar: bool,
) -> Result<Vec<ModeloLyber>, ErroApi> {
    sincronizar_modelos_lyber_com_fetcher(srv, forcar, fetch_modelos_lyber_https).await
}

/// Retorna os modelos da Lyber respeitando cache em memória (15 min) ou disparando sincronização
/// quando `!forcar` e o cache expirou (se houver chave no cofre); sempre degrada para o último
/// estado salvo em `empresa_config` se a sincronização falhar.
pub async fn listar_modelos_lyber_sync_ou_cache(srv: &Srv) -> Vec<ModeloLyber> {
    if let Some(cached) = ler_cache_lyber_memoria(srv) {
        return cached;
    }
    let db = ler_modelos_lyber_db(srv).await;
    let agora = util::agora_unix();
    let db_fresco = !db.is_empty()
        && db
            .iter()
            .map(|m| m.atualizado_em)
            .max()
            .is_some_and(|ts| agora.saturating_sub(ts) < TTL_CACHE_LYBER_S);
    if db_fresco {
        gravar_cache_lyber_memoria(srv, &db);
        return db;
    }
    if buscar_chave_lyber_no_cofre(srv).await.is_none() {
        return db;
    }
    match sincronizar_modelos_lyber_interno(srv, false, fetch_modelos_lyber_https).await {
        Ok(lista) if !lista.is_empty() => lista,
        Ok(_) => db,
        Err(ErroSyncLyber::Indisponivel(msg)) => {
            util::registrar(&format!("lyber: sincronização ignorada ({msg})"));
            db
        }
        Err(ErroSyncLyber::Interno(e)) => {
            util::registrar(&format!(
                "lyber: erro interno na sincronização ({})",
                e.mensagem
            ));
            db
        }
    }
}

/// Usado por `GET /api/v1/equipe/modelos`: respeita cache 15 min quando `!forcar` e força consulta
/// à API quando `forcar` é true (degradando para o cache em banco se não houver chave configurada).
pub async fn listar_modelos_lyber_com_sync(
    srv: &Srv,
    forcar: bool,
) -> Result<Vec<ModeloLyber>, ErroApi> {
    if !forcar {
        return Ok(listar_modelos_lyber_sync_ou_cache(srv).await);
    }
    match sincronizar_modelos_lyber(srv, true).await {
        Ok(lista) => Ok(lista),
        Err(e) => {
            let db = ler_modelos_lyber_db(srv).await;
            if db.is_empty() {
                Err(e)
            } else {
                util::registrar(&format!(
                    "lyber: falha ao forçar sync, devolvendo cache ({})",
                    e.mensagem
                ));
                Ok(db)
            }
        }
    }
}
