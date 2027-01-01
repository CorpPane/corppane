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

use nucleo_equipe::benchmarks::{MAX_LINHAS_KAGGLE, mapear_nome_kaggle};
use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_fundacao::ssrf::{
    OpcoesBuscaHttp, OpcoesPostHttp, ResolvedorSistema, buscar_http_seguro_com,
    requisitar_http_seguro_com,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use zeroize::Zeroizing;

use crate::Srv;
use crate::agentes_catalogo::CatalogoAgentes;
use crate::agentes_contas::{emitir_aviso_dedup, escopo_cofre_chave, escopo_cofre_conta};
use crate::api::ErroApi;
use crate::config_sistema::{gravar_empresa_config_tx, ler_empresa_config, ler_empresa_config_tx};
use crate::nucleo::estado::ConectorTlsPinado;
use crate::util;

pub const CHAVE_MODELOS_CONHECIDOS: &str = "modelos_conhecidos_v1_json";
pub const CHAVE_MODELOS_LYBER: &str = "modelos_lyber_v1_json";
pub const CHAVE_VERSOES_ADAPTADORES: &str = "versoes_adaptadores_v1_json";
pub const URL_LYBER_MODELOS: &str = "https://api.lyber.ai/v1/models";

const TTL_CACHE_LYBER: Duration = Duration::from_secs(15 * 60);
const TTL_CACHE_LYBER_S: i64 = 15 * 60;
const INTERVALO_CHECK_VERSOES_S: i64 = 6 * 3_600;
const TIMEOUT_LYBER_MS: u64 = 8_000;
const TIMEOUT_REGISTRO_MS: u64 = 8_000;
const MAX_CORPO_LYBER_BYTES: usize = 512 * 1024;
const MAX_CORPO_REGISTRO_BYTES: usize = 512 * 1024;
const MAX_MODELOS_POR_PROVEDOR: usize = 256;
const MAX_MODELOS_HISTORICO_PROVEDOR: usize = 512;
const MAX_LEN_MODELO_ID: usize = 160;
const JANELA_DEDUPE_MODELO_NOVO_S: i64 = 365 * 86_400;
const JANELA_DEDUPE_VERSAO_NOVA_S: i64 = 30 * 86_400;
const PROVEDOR_BENCHMARKS_KAGGLE: &str = "benchmarks_kaggle";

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
        let (titulo, detalhe) = if prov == PROVEDOR_BENCHMARKS_KAGGLE {
            (
                format!("Novo modelo nos benchmarks: {modelo_id}"),
                format!(
                    "O modelo {modelo_id} apareceu nos placares do Kaggle Benchmarks e ainda não está mapeado no catálogo do CorpPane."
                ),
            )
        } else {
            (
                format!("Novo modelo detectado em {prov}: {modelo_id}"),
                format!(
                    "O modelo {modelo_id} foi detectado em {prov} e está disponível para seleção na equipe."
                ),
            )
        };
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

pub(crate) fn abrir_valor_cofre_candidatos(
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

pub(crate) fn candidatos_escopo_chave(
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

// =========================================================================
// Radar de novas versões de adaptadores/CLIs e novos modelos (ACP + Kaggle)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlvoVersaoAdaptador {
    pub componente: String,
    pub provedor: String,
    pub rotulo: String,
    pub fonte: String,
    pub url_consulta: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao_referencia: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao_maxima_exclusiva: Option<String>,
    #[serde(default)]
    pub sempre_requer_tabela: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EstadoVersaoAdaptador {
    pub componente: String,
    pub provedor: String,
    pub rotulo: String,
    pub fonte: String,
    pub versao_disponivel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao_referencia: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao_maxima_exclusiva: Option<String>,
    #[serde(default)]
    pub requer_tabela: bool,
    pub verificado_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ultima_avisada: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AtualizacaoDisponivel {
    pub componente: String,
    pub provedor: String,
    pub rotulo: String,
    pub fonte: String,
    pub versao_atual: String,
    pub versao_disponivel: String,
    pub requer_tabela: bool,
    pub verificado_em: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumoRadarVersoes {
    pub consultados: usize,
    pub com_sucesso: usize,
    pub novas_avisadas: Vec<AtualizacaoDisponivel>,
    pub disponiveis: Vec<AtualizacaoDisponivel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemverSimples {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parsear_semver(bruto: &str) -> Option<SemverSimples> {
    let limpo = bruto.trim();
    if limpo.is_empty() || limpo.len() > 64 || limpo.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let sem_v = limpo
        .strip_prefix('v')
        .or_else(|| limpo.strip_prefix('V'))
        .unwrap_or(limpo);
    let sem_build = sem_v.split('+').next().unwrap_or(sem_v);
    let (core, pre) = match sem_build.split_once('-') {
        Some((c, p)) => {
            let p = p.trim();
            (c, (!p.is_empty()).then(|| p.to_owned()))
        }
        None => (sem_build, None),
    };
    let mut partes = core.split('.');
    let major = partes.next()?.parse::<u64>().ok()?;
    let minor = partes.next()?.parse::<u64>().ok()?;
    let patch = partes.next()?.parse::<u64>().ok()?;
    if partes.next().is_some() {
        return None;
    }
    Some(SemverSimples {
        major,
        minor,
        patch,
        pre,
    })
}

fn comparar_pre(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<&str> = a.split('.').collect();
    let pb: Vec<&str> = b.split('.').collect();
    for (sa, sb) in pa.iter().zip(pb.iter()) {
        let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => sa.cmp(sb),
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    pa.len().cmp(&pb.len())
}

fn comparar_semver(a: &SemverSimples, b: &SemverSimples) -> std::cmp::Ordering {
    let core = (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch));
    if core != std::cmp::Ordering::Equal {
        return core;
    }
    match (&a.pre, &b.pre) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(pa), Some(pb)) => comparar_pre(pa, pb),
    }
}

/// Retorna `true` se `candidata` for estritamente mais nova que `referencia`.
/// Quando a referência é estável, ignora pré-lançamentos (`-alpha`, `-beta`, `-rc`) para evitar ruído.
pub fn versao_eh_mais_nova(candidata: &str, referencia: &str) -> bool {
    let (Some(cand), Some(ref_v)) = (parsear_semver(candidata), parsear_semver(referencia)) else {
        return false;
    };
    if ref_v.pre.is_none() && cand.pre.is_some() {
        return false;
    }
    comparar_semver(&cand, &ref_v) == std::cmp::Ordering::Greater
}

/// Retorna `true` se `candidata` atingir ou ultrapassar `limite_exclusivo` (`dados/agentes.toml`).
pub fn versao_atinge_ou_passa(candidata: &str, limite_exclusivo: &str) -> bool {
    let (Some(cand), Some(lim)) = (parsear_semver(candidata), parsear_semver(limite_exclusivo))
    else {
        return false;
    };
    (cand.major, cand.minor, cand.patch) >= (lim.major, lim.minor, lim.patch)
}

fn chave_dedupe_versao_nova(componente: &str, versao: &str) -> String {
    let direta = format!("versao_nova:{componente}:{versao}");
    if direta.len() <= 128 {
        return direta;
    }
    let h = util::sha256_hex(direta.as_bytes());
    let mut out = format!("versao_nova:{componente}:");
    let rest = 128usize.saturating_sub(out.len());
    out.push_str(&h[..rest.min(h.len())]);
    out
}

/// Monta a lista de adaptadores/CLIs verificáveis em registros oficiais públicos (npm / GitHub)
/// a partir de `dados/agentes.toml`. Se `provedores_ativos` for `Some` e não vazio, filtra aos
/// provedores com conta ativa (mantendo `claude` sempre monitorado).
pub fn alvos_versoes_do_catalogo(
    provedores_ativos: Option<&HashSet<String>>,
) -> Vec<AlvoVersaoAdaptador> {
    let cat = CatalogoAgentes::global();
    let incluir = |prov: &str| -> bool {
        match provedores_ativos {
            Some(set) if !set.is_empty() => prov == "claude" || set.contains(prov),
            _ => true,
        }
    };
    let mut alvos = Vec::new();

    if incluir("claude")
        && let Some(cl) = cat.entrada("claude")
        && cl.desligada.is_none()
    {
        if let Some(pkg) = cl.pacote_npm() {
            alvos.push(AlvoVersaoAdaptador {
                componente: "claude-agent-acp".to_owned(),
                provedor: "claude".to_owned(),
                rotulo: "Adaptador Claude (claude-agent-acp)".to_owned(),
                fonte: format!("npm:{pkg}"),
                url_consulta: format!("https://registry.npmjs.org/{pkg}/latest"),
                versao_referencia: cl.versao_referencia_adaptador().map(str::to_owned),
                versao_maxima_exclusiva: (!cl.versao_maxima_exclusiva.trim().is_empty())
                    .then(|| cl.versao_maxima_exclusiva.trim().to_owned()),
                sempre_requer_tabela: false,
            });
        }
        if let Some(rev_ver) = cl.versao_referencia_revisor() {
            alvos.push(AlvoVersaoAdaptador {
                componente: "claude-code".to_owned(),
                provedor: "claude".to_owned(),
                rotulo: "CLI Claude Code".to_owned(),
                fonte: "npm:@anthropic-ai/claude-code".to_owned(),
                url_consulta: "https://registry.npmjs.org/@anthropic-ai/claude-code/latest"
                    .to_owned(),
                versao_referencia: Some(rev_ver.to_owned()),
                versao_maxima_exclusiva: None,
                sempre_requer_tabela: true,
            });
        }
    }

    if incluir("opencode")
        && let Some(oc) = cat.entrada("opencode")
        && oc.desligada.is_none()
    {
        alvos.push(AlvoVersaoAdaptador {
            componente: "opencode".to_owned(),
            provedor: "opencode".to_owned(),
            rotulo: "OpenCode".to_owned(),
            fonte: "github:anomalyco/opencode".to_owned(),
            url_consulta: "https://api.github.com/repos/anomalyco/opencode/releases/latest"
                .to_owned(),
            versao_referencia: oc.versao_referencia_adaptador().map(str::to_owned),
            versao_maxima_exclusiva: (!oc.versao_maxima_exclusiva.trim().is_empty())
                .then(|| oc.versao_maxima_exclusiva.trim().to_owned()),
            sempre_requer_tabela: false,
        });
    }

    if incluir("codex")
        && let Some(cx) = cat.entrada("codex")
        && cx.desligada.is_none()
        && let Some(pkg) = cx.pacote_npm()
    {
        alvos.push(AlvoVersaoAdaptador {
            componente: "codex-acp".to_owned(),
            provedor: "codex".to_owned(),
            rotulo: "Adaptador Codex (codex-acp)".to_owned(),
            fonte: format!("npm:{pkg}"),
            url_consulta: format!("https://registry.npmjs.org/{pkg}/latest"),
            versao_referencia: cx.versao_referencia_adaptador().map(str::to_owned),
            versao_maxima_exclusiva: (!cx.versao_maxima_exclusiva.trim().is_empty())
                .then(|| cx.versao_maxima_exclusiva.trim().to_owned()),
            sempre_requer_tabela: false,
        });
    }

    if incluir("gemini")
        && let Some(gm) = cat.entrada("gemini")
        && gm.desligada.is_none()
        && let Some(pkg) = gm.pacote_npm()
    {
        alvos.push(AlvoVersaoAdaptador {
            componente: "gemini-cli".to_owned(),
            provedor: "gemini".to_owned(),
            rotulo: "Gemini CLI".to_owned(),
            fonte: format!("npm:{pkg}"),
            url_consulta: format!("https://registry.npmjs.org/{pkg}/latest"),
            versao_referencia: gm.versao_referencia_adaptador().map(str::to_owned),
            versao_maxima_exclusiva: (!gm.versao_maxima_exclusiva.trim().is_empty())
                .then(|| gm.versao_maxima_exclusiva.trim().to_owned()),
            sempre_requer_tabela: false,
        });
    }

    if incluir("deepseek")
        && let Some(ds) = cat.entrada("deepseek")
        && ds.desligada.is_none()
        && let Some(pkg) = ds.pacote_npm()
    {
        // `dsh` anuncia `0.0.1` no ACP independente da versão do pacote npm (`0.3.0-rc.4`),
        // por isso usa linha de base própria na primeira consulta (`versao_referencia = None`).
        alvos.push(AlvoVersaoAdaptador {
            componente: "dsh".to_owned(),
            provedor: "deepseek".to_owned(),
            rotulo: "DeepSeek Harness (dsh)".to_owned(),
            fonte: format!("npm:{pkg}"),
            url_consulta: format!("https://registry.npmjs.org/{pkg}/latest"),
            versao_referencia: None,
            versao_maxima_exclusiva: None,
            sempre_requer_tabela: false,
        });
    }

    if incluir("antigravity")
        && let Some(ag) = cat.entrada("antigravity")
        && ag.desligada.is_none()
    {
        alvos.push(AlvoVersaoAdaptador {
            componente: "antigravity-cli".to_owned(),
            provedor: "antigravity".to_owned(),
            rotulo: "CLI Antigravity".to_owned(),
            fonte: "antigravity:cli".to_owned(),
            url_consulta: "https://antigravity.google/api/releases.json".to_owned(),
            versao_referencia: ag.versao_referencia_adaptador().map(str::to_owned),
            versao_maxima_exclusiva: (!ag.versao_maxima_exclusiva.trim().is_empty())
                .then(|| ag.versao_maxima_exclusiva.trim().to_owned()),
            sempre_requer_tabela: false,
        });
    }

    alvos
}

/// Extrai uma versão semver limpa do JSON oficial retornado pelo npm, GitHub Releases
/// ou `antigravity.google/api/releases.json`.
pub fn extrair_versao_de_payload(fonte: &str, payload: &Value) -> Option<String> {
    let bruto = if fonte == "antigravity:cli" {
        payload
            .get("latest")
            .and_then(|l| l.get("cli"))
            .and_then(|c| c.get("version"))
            .and_then(Value::as_str)?
    } else if fonte.starts_with("github:") {
        if payload
            .get("draft")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || payload
                .get("prerelease")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return None;
        }
        payload.get("tag_name").and_then(Value::as_str)?
    } else {
        payload
            .get("version")
            .and_then(Value::as_str)
            .or_else(|| {
                payload
                    .get("dist-tags")
                    .and_then(|d| d.get("latest"))
                    .and_then(Value::as_str)
            })?
    };
    let limpo = bruto
        .trim()
        .strip_prefix('v')
        .or_else(|| bruto.trim().strip_prefix('V'))
        .unwrap_or(bruto.trim());
    parsear_semver(limpo)?;
    Some(limpo.to_owned())
}

async fn fetch_json_registro_https(url: String) -> Result<Value, String> {
    if !url.starts_with("https://") {
        return Err("URL de registro deve usar HTTPS.".to_owned());
    }
    let opc = OpcoesBuscaHttp {
        max_redirects: 3,
        max_bytes: MAX_CORPO_REGISTRO_BYTES,
        timeout_ms: TIMEOUT_REGISTRO_MS,
        accept: "application/json".to_owned(),
        user_agent: "CorpPane-Radar/1.0".to_owned(),
    };
    let conector = ConectorTlsPinado::sistema();
    let resp = buscar_http_seguro_com(&url, &opc, &ResolvedorSistema, &conector)
        .await
        .map_err(|e| format!("falha ao consultar {url}: {}", e.mensagem))?;
    serde_json::from_slice::<Value>(&resp.corpo)
        .map_err(|e| format!("JSON inválido de {url}: {e}"))
}

async fn provedores_com_conta_vigente(srv: &Srv) -> HashSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT provedor FROM agentes_contas WHERE ciclo = 'vigente'",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .unwrap_or_default()
    .into_iter()
    .filter_map(|p| limpar_provedor(&p))
    .collect()
}

fn montar_atualizacoes_disponiveis(
    mapa: &BTreeMap<String, EstadoVersaoAdaptador>,
    alvos_vivos: &[AlvoVersaoAdaptador],
) -> Vec<AtualizacaoDisponivel> {
    let mut por_comp: HashMap<&str, &AlvoVersaoAdaptador> = HashMap::new();
    for a in alvos_vivos {
        por_comp.insert(a.componente.as_str(), a);
    }
    let mut out = Vec::new();
    for est in mapa.values() {
        let alvo_vivo = por_comp.get(est.componente.as_str()).copied();
        let ref_atual = alvo_vivo
            .and_then(|a| a.versao_referencia.as_deref())
            .or(est.versao_referencia.as_deref());
        let Some(ref_ver) = ref_atual else {
            continue;
        };
        if !versao_eh_mais_nova(&est.versao_disponivel, ref_ver) {
            continue;
        }
        let max_excl = alvo_vivo
            .and_then(|a| a.versao_maxima_exclusiva.as_deref())
            .or(est.versao_maxima_exclusiva.as_deref());
        let requer_tabela = alvo_vivo.is_some_and(|a| a.sempre_requer_tabela)
            || est.componente == "claude-code"
            || max_excl.is_some_and(|lim| versao_atinge_ou_passa(&est.versao_disponivel, lim));
        out.push(AtualizacaoDisponivel {
            componente: est.componente.clone(),
            provedor: est.provedor.clone(),
            rotulo: est.rotulo.clone(),
            fonte: est.fonte.clone(),
            versao_atual: ref_ver.to_owned(),
            versao_disponivel: est.versao_disponivel.clone(),
            requer_tabela,
            verificado_em: est.verificado_em,
        });
    }
    out.sort_by(|a, b| a.componente.cmp(&b.componente));
    out
}

/// Lê as atualizações disponíveis já descobertas em `empresa_config` (zero rede),
/// filtrando em tempo real contra o `dados/agentes.toml` compilado no servidor.
pub async fn listar_versoes_disponiveis_cache(srv: &Srv) -> Vec<AtualizacaoDisponivel> {
    let Ok(Some(bruto)) = ler_empresa_config(srv, CHAVE_VERSOES_ADAPTADORES).await else {
        return Vec::new();
    };
    let mapa: BTreeMap<String, EstadoVersaoAdaptador> =
        serde_json::from_str(&bruto).unwrap_or_default();
    if mapa.is_empty() {
        return Vec::new();
    }
    let ativos = provedores_com_conta_vigente(srv).await;
    let alvos = alvos_versoes_do_catalogo(Some(&ativos));
    let comps_ativos: HashSet<&str> = alvos.iter().map(|a| a.componente.as_str()).collect();
    let filtrado: BTreeMap<String, EstadoVersaoAdaptador> = mapa
        .into_iter()
        .filter(|(k, _)| comps_ativos.contains(k.as_str()))
        .collect();
    montar_atualizacoes_disponiveis(&filtrado, &alvos)
}

/// Retorna `true` se o radar de versões ainda não rodou recentemente (mais de 6 h ou vazio).
pub async fn precisa_verificar_versoes(srv: &Srv) -> bool {
    let Ok(Some(bruto)) = ler_empresa_config(srv, CHAVE_VERSOES_ADAPTADORES).await else {
        return true;
    };
    let mapa: BTreeMap<String, EstadoVersaoAdaptador> =
        serde_json::from_str(&bruto).unwrap_or_default();
    let ativos = provedores_com_conta_vigente(srv).await;
    let alvos = alvos_versoes_do_catalogo(Some(&ativos));
    if alvos.is_empty() {
        return false;
    }
    let agora = util::agora_unix();
    alvos.iter().any(|a| {
        mapa.get(&a.componente)
            .is_none_or(|e| agora.saturating_sub(e.verificado_em) >= INTERVALO_CHECK_VERSOES_S)
    })
}

/// Verifica novas versões disponíveis dos adaptadores/CLIs usando um fetcher injetável.
/// Emite aviso deduplicado em `avisos_central` quando uma versão mais nova que a suportada
/// é descoberta pela primeira vez.
pub async fn verificar_versoes_adaptadores_com_fetcher<F, Fut>(
    srv: &Srv,
    forcar: bool,
    alvos_custom: Option<Vec<AlvoVersaoAdaptador>>,
    fetcher: F,
) -> Result<ResumoRadarVersoes, ErroApi>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    let alvos = match alvos_custom {
        Some(a) => a,
        None => {
            let ativos = provedores_com_conta_vigente(srv).await;
            alvos_versoes_do_catalogo(Some(&ativos))
        }
    };
    if alvos.is_empty() {
        return Ok(ResumoRadarVersoes::default());
    }

    let agora = util::agora_unix();
    let existente_bruto = ler_empresa_config(srv, CHAVE_VERSOES_ADAPTADORES)
        .await
        .ok()
        .flatten();
    let mapa_atual: BTreeMap<String, EstadoVersaoAdaptador> = existente_bruto
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    if !forcar {
        let todos_frescos = alvos.iter().all(|a| {
            mapa_atual
                .get(&a.componente)
                .is_some_and(|e| agora.saturating_sub(e.verificado_em) < INTERVALO_CHECK_VERSOES_S)
        });
        if todos_frescos {
            return Ok(ResumoRadarVersoes {
                consultados: 0,
                com_sucesso: 0,
                novas_avisadas: Vec::new(),
                disponiveis: montar_atualizacoes_disponiveis(&mapa_atual, &alvos),
            });
        }
    }

    let mut respostas: Vec<(&AlvoVersaoAdaptador, String)> = Vec::new();
    for alvo in &alvos {
        match fetcher(alvo.url_consulta.clone()).await {
            Ok(payload) => {
                if let Some(ver) = extrair_versao_de_payload(&alvo.fonte, &payload) {
                    respostas.push((alvo, ver));
                }
            }
            Err(msg) => {
                util::registrar(&format!(
                    "radar-versoes: falha ao consultar {} ({msg})",
                    alvo.componente
                ));
            }
        }
    }

    let com_sucesso = respostas.len();
    if respostas.is_empty() {
        return Ok(ResumoRadarVersoes {
            consultados: alvos.len(),
            com_sucesso: 0,
            novas_avisadas: Vec::new(),
            disponiveis: montar_atualizacoes_disponiveis(&mapa_atual, &alvos),
        });
    }

    let (novas_avisadas, disponiveis) = {
        let _guard = trava_escrita_modelos().lock().await;
        let pool = srv.banco.pool_nucleo();
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| ErroApi::interno(&format!("iniciar tx radar versoes: {e}")))?;

        let bruto = ler_empresa_config_tx(&mut tx, CHAVE_VERSOES_ADAPTADORES).await?;
        let mut mapa: BTreeMap<String, EstadoVersaoAdaptador> = bruto
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();

        let mut novas = Vec::new();
        for (alvo, ver_disp) in &respostas {
            let prev = mapa.get(&alvo.componente).cloned();
            let (ref_efetiva, eh_baseline) = match alvo.versao_referencia.as_deref() {
                Some(r) => (r.to_owned(), false),
                None => match prev.as_ref().and_then(|p| p.versao_referencia.clone()) {
                    Some(r) => (r, false),
                    None => (ver_disp.clone(), true),
                },
            };

            let tem_nova = !eh_baseline && versao_eh_mais_nova(ver_disp, &ref_efetiva);
            let requer_tabela = alvo.sempre_requer_tabela
                || alvo
                    .versao_maxima_exclusiva
                    .as_deref()
                    .is_some_and(|lim| versao_atinge_ou_passa(ver_disp, lim));

            let mut ultima_avisada = prev.as_ref().and_then(|p| p.ultima_avisada.clone());
            if tem_nova && ultima_avisada.as_deref() != Some(ver_disp.as_str()) {
                ultima_avisada = Some(ver_disp.clone());
                novas.push(AtualizacaoDisponivel {
                    componente: alvo.componente.clone(),
                    provedor: alvo.provedor.clone(),
                    rotulo: alvo.rotulo.clone(),
                    fonte: alvo.fonte.clone(),
                    versao_atual: ref_efetiva.clone(),
                    versao_disponivel: ver_disp.clone(),
                    requer_tabela,
                    verificado_em: agora,
                });
            }

            mapa.insert(
                alvo.componente.clone(),
                EstadoVersaoAdaptador {
                    componente: alvo.componente.clone(),
                    provedor: alvo.provedor.clone(),
                    rotulo: alvo.rotulo.clone(),
                    fonte: alvo.fonte.clone(),
                    versao_disponivel: ver_disp.clone(),
                    versao_referencia: Some(ref_efetiva),
                    versao_maxima_exclusiva: alvo.versao_maxima_exclusiva.clone(),
                    requer_tabela,
                    verificado_em: agora,
                    ultima_avisada,
                },
            );
        }

        let json_str = serde_json::to_string(&mapa)
            .map_err(|e| ErroApi::interno(&format!("serializar radar versoes: {e}")))?;
        gravar_empresa_config_tx(&mut tx, CHAVE_VERSOES_ADAPTADORES, &json_str).await?;
        tx.commit()
            .await
            .map_err(|e| ErroApi::interno(&format!("commit radar versoes: {e}")))?;

        let disp = montar_atualizacoes_disponiveis(&mapa, &alvos);
        (novas, disp)
    };

    if !novas_avisadas.is_empty() {
        let pessoas: Vec<String> = sqlx::query_scalar(
            "SELECT pessoa FROM auth_contas \
              WHERE estado = 'ativa' AND escopo_acesso = 'completo' \
              ORDER BY pessoa ASC",
        )
        .fetch_all(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("listar pessoas para aviso de versao: {e}")))?;

        for item in &novas_avisadas {
            let chave_dedupe = chave_dedupe_versao_nova(&item.componente, &item.versao_disponivel);
            let titulo = format!(
                "Nova versão disponível: {} {} (atual: {})",
                item.rotulo, item.versao_disponivel, item.versao_atual
            );
            let detalhe = if item.requer_tabela {
                format!(
                    "{} publicou a versão {} (suportada hoje no CorpPane: {}). Pode habilitar novos modelos; exige atualizar o binário no nó e liberar a versão em dados/agentes.toml.",
                    item.fonte, item.versao_disponivel, item.versao_atual
                )
            } else {
                format!(
                    "{} publicou a versão {} (suportada hoje no CorpPane: {}). Já cabe na faixa atual de dados/agentes.toml; basta atualizar o binário no nó.",
                    item.fonte, item.versao_disponivel, item.versao_atual
                )
            };
            for pessoa in &pessoas {
                emitir_aviso_dedup(
                    srv,
                    pessoa,
                    "sistema",
                    &item.provedor,
                    &chave_dedupe,
                    "info",
                    &titulo,
                    &detalhe,
                    "/equipe/modelos",
                    JANELA_DEDUPE_VERSAO_NOVA_S,
                )
                .await;
            }
        }
    }

    Ok(ResumoRadarVersoes {
        consultados: alvos.len(),
        com_sucesso,
        novas_avisadas,
        disponiveis,
    })
}

/// Consulta os registros oficiais (npm / GitHub) e notifica em `Por ti › Avisos` quando há
/// nova versão de adaptador ou CLI disponível.
pub async fn verificar_versoes_adaptadores(
    srv: &Srv,
    forcar: bool,
) -> Result<ResumoRadarVersoes, ErroApi> {
    verificar_versoes_adaptadores_com_fetcher(srv, forcar, None, fetch_json_registro_https).await
}

/// Extrai IDs de modelos a partir do `opcoes_json` medido via ACP numa conta conectada.
/// Suporta os três formatos gravados em `agentes_contas_perfis.opcoes_json`:
/// 1. `opcoes` (ACP normalizado pelo motor: `categoria == "model" || id == "model"` → `valores[].valor`);
/// 2. `config` (ACP bruto: `category == "model" || id == "model"` → `options[].value`);
/// 3. `modelos` (formato legado: strings ou `{ id | modelo | nome }`).
pub fn extrair_modelos_de_opcoes_json(opcoes: &Value) -> Vec<String> {
    let mut brutos = Vec::new();

    if let Some(arr) = opcoes.get("opcoes").and_then(Value::as_array) {
        for item in arr {
            let eh_modelo = item
                .get("categoria")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if !eh_modelo {
                continue;
            }
            if let Some(valores) = item.get("valores").and_then(Value::as_array) {
                for v in valores {
                    let id_opt = v
                        .as_str()
                        .or_else(|| {
                            v.get("valor")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            v.get("value")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            v.get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        });
                    if let Some(s) = id_opt {
                        brutos.push(s.to_owned());
                    }
                }
            }
            if let Some(atual) = item
                .get("atual")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                brutos.push(atual.to_owned());
            }
        }
    }

    if let Some(arr) = opcoes.get("config").and_then(Value::as_array) {
        for item in arr {
            let eh_modelo = item
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if !eh_modelo {
                continue;
            }
            if let Some(opts) = item.get("options").and_then(Value::as_array) {
                for opt in opts {
                    let id_opt = opt
                        .as_str()
                        .or_else(|| {
                            opt.get("value")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            opt.get("valor")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| {
                            opt.get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        });
                    if let Some(s) = id_opt {
                        brutos.push(s.to_owned());
                    }
                }
            }
            if let Some(atual) = item
                .get("currentValue")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                brutos.push(atual.to_owned());
            }
        }
    }

    if let Some(arr) = opcoes.get("modelos").and_then(Value::as_array) {
        for m in arr {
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
            if let Some(s) = id_opt {
                brutos.push(s.to_owned());
            }
        }
    }

    normalizar_lista_modelos_ids(&brutos)
}

/// Confere se um perfil com `opcoes_json` medido oferece `modelo_alvo`.
/// - Quando `opcoes_json` está ausente, vazio ou não contém lista de modelos medida (ex.: `{}` em
///   provedores que não anunciam lista ACP), devolve `true` para não gerar falso negativo.
/// - Quando a lista de modelos foi medida, devolve `true` apenas se `modelo_alvo` (ignorando caixa
///   e eventual prefixo `<provedor>/`, ou apelido curto `opus`/`sonnet`/`haiku` no Claude) constar
///   na lista anunciada por aquela conta.
pub fn perfil_oferece_modelo(
    opcoes_json: Option<&str>,
    provedor: &str,
    modelo_alvo: &str,
) -> bool {
    let alvo_trim = modelo_alvo.trim();
    if alvo_trim.is_empty() {
        return true;
    }
    let Some(raw) = opcoes_json.map(str::trim).filter(|s| s.len() > 2) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return true;
    };
    let oferecidos = extrair_modelos_de_opcoes_json(&val);
    if oferecidos.is_empty() {
        return true;
    }
    let sem_pref = alvo_trim
        .strip_prefix(&format!("{provedor}/"))
        .unwrap_or(alvo_trim)
        .trim();
    if oferecidos.iter().any(|m| {
        m.eq_ignore_ascii_case(alvo_trim)
            || m.eq_ignore_ascii_case(sem_pref)
            || m.strip_prefix(&format!("{provedor}/"))
                .is_some_and(|ms| ms.eq_ignore_ascii_case(sem_pref))
    }) {
        return true;
    }
    if provedor.eq_ignore_ascii_case("claude") {
        let low = sem_pref.to_ascii_lowercase();
        if matches!(low.as_str(), "opus" | "sonnet" | "haiku" | "fable") {
            let pref = format!("claude-{low}");
            return oferecidos
                .iter()
                .any(|m| m.to_ascii_lowercase().starts_with(&pref));
        }
    }
    false
}

/// Verdadeiro quando o conjunto normalizado de modelos oferecidos difere do que já está salvo em
/// `opcoes_json_atual` (comparação insensível a caixa e independente de ordem). Evita gravações
/// redundantes em `agentes_contas_perfis` a cada `sessao.aberta` sem mudança real.
pub fn modelos_oferecidos_mudaram(
    opcoes_json_atual: Option<&str>,
    novos_oferecidos: &[String],
) -> bool {
    let novos = normalizar_lista_modelos_ids(novos_oferecidos);
    if novos.is_empty() {
        return false;
    }
    let novos_set: std::collections::BTreeSet<String> =
        novos.into_iter().map(|m| m.to_ascii_lowercase()).collect();
    let atuais_set: std::collections::BTreeSet<String> = opcoes_json_atual
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| extrair_modelos_de_opcoes_json(&v))
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.to_ascii_lowercase())
        .collect();
    atuais_set != novos_set
}

/// Atualiza o bloco de modelos dentro de `opcoes_json` a partir da lista `oferecidos` devolvida
/// pelo motor em `agente.opcao_indisponivel` (`recurso == "modelo"`), preservando modos e demais
/// opções medidas (`thought_level`, `mode`, etc.).
pub fn mesclar_modelos_oferecidos_em_opcoes_json(
    opcoes_json_atual: Option<&str>,
    oferecidos: &[String],
) -> Option<String> {
    use serde_json::json;
    let limpos = normalizar_lista_modelos_ids(oferecidos);
    if limpos.is_empty() {
        return None;
    }
    let mut raiz = opcoes_json_atual
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let Some(obj) = raiz.as_object_mut() else {
        return None;
    };
    let valores_opcoes: Vec<Value> = limpos
        .iter()
        .map(|m| json!({ "valor": m, "nome": m, "descricao": Value::Null }))
        .collect();
    let options_cfg: Vec<Value> = limpos
        .iter()
        .map(|m| json!({ "value": m, "name": m }))
        .collect();
    let atual_padrao = limpos.first().cloned().unwrap_or_default();

    let mut atualizou_opcoes = false;
    if let Some(arr) = obj.get_mut("opcoes").and_then(Value::as_array_mut) {
        for item in arr.iter_mut() {
            let eh_modelo = item
                .get("categoria")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if eh_modelo {
                item["valores"] = Value::Array(valores_opcoes.clone());
                item["atual"] = json!(atual_padrao);
                atualizou_opcoes = true;
            }
        }
    }
    if !atualizou_opcoes {
        let mut arr = obj
            .get("opcoes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        arr.push(json!({
            "id": "model",
            "categoria": "model",
            "atual": atual_padrao,
            "valores": valores_opcoes,
        }));
        obj.insert("opcoes".to_owned(), Value::Array(arr));
    }

    if let Some(arr) = obj.get_mut("config").and_then(Value::as_array_mut) {
        for item in arr.iter_mut() {
            let eh_modelo = item
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("model"))
                || item
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case("model"));
            if eh_modelo {
                item["options"] = Value::Array(options_cfg.clone());
                item["currentValue"] = json!(atual_padrao);
            }
        }
    }

    obj.remove("modelos");
    serde_json::to_string(&raiz).ok()
}

/// Varre os `opcoes_json` medidos nas contas vigentes (`agentes_contas_perfis`) e registra os
/// modelos descobertos por provedor (baseline na primeira vez; aviso em modelos genuinamente novos).
pub async fn sincronizar_modelos_das_contas_medidas(srv: &Srv) -> Result<usize, ErroApi> {
    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.provedor, p.opcoes_json \
           FROM agentes_contas_perfis p \
           JOIN agentes_contas c ON c.conta_id = p.conta_id \
          WHERE c.ciclo = 'vigente' \
            AND p.opcoes_json IS NOT NULL \
            AND length(p.opcoes_json) > 2",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler opcoes_json das contas: {e}")))?;

    let mut por_prov: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (prov, raw) in linhas {
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let ids = extrair_modelos_de_opcoes_json(&val);
        if !ids.is_empty() {
            por_prov.entry(prov).or_default().extend(ids);
        }
    }

    let mut total_novos = 0usize;
    for (prov, ids) in por_prov {
        let novos = registrar_modelos_provedor(srv, &prov, &ids).await?;
        total_novos = total_novos.saturating_add(novos.len());
    }
    Ok(total_novos)
}

fn eh_familia_monitorada_benchmark(texto_lower: &str) -> bool {
    let tem_tok = |alvo: &str| {
        texto_lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
            .any(|t| t == alvo)
    };
    tem_tok("claude")
        || tem_tok("gemini")
        || tem_tok("grok")
        || texto_lower.contains("gpt-")
        || tem_tok("gpt")
}

fn normalizar_chave_benchmark(slug: &str, nome: &str) -> Option<String> {
    let base = if !slug.trim().is_empty() {
        slug.trim()
    } else {
        nome.trim()
    };
    if base.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(base.len().min(MAX_LEN_MODELO_ID));
    let mut ultimo_hifen = false;
    for ch in base.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/') {
            out.push(c);
            ultimo_hifen = false;
        } else if !ultimo_hifen && !out.is_empty() {
            out.push('-');
            ultimo_hifen = true;
        }
        if out.len() >= MAX_LEN_MODELO_ID {
            break;
        }
    }
    let limpo = out.trim_matches('-').to_owned();
    limpar_modelo_id(&limpo)
}

/// Extrai modelos das famílias acompanhadas (`claude`, `gemini`, `gpt`, `grok`) que apareceram nos
/// placares do Kaggle Benchmarks e ainda não estão mapeados em `mapear_nome_kaggle`.
pub fn extrair_modelos_nao_mapeados_kaggle(boards: &HashMap<String, Value>) -> Vec<String> {
    let mut vistos = HashSet::new();
    let mut out = Vec::new();
    for payload in boards.values() {
        let Some(rows) = payload.get("rows").and_then(Value::as_array) else {
            continue;
        };
        for linha in rows.iter().take(MAX_LINHAS_KAGGLE) {
            let slug = linha
                .get("modelVersionSlug")
                .and_then(Value::as_str)
                .unwrap_or("");
            let nome = linha
                .get("modelVersionName")
                .and_then(Value::as_str)
                .unwrap_or(slug);
            let cfg = linha
                .get("modelVersionConfigName")
                .and_then(Value::as_str)
                .or_else(|| linha.get("agentName").and_then(Value::as_str))
                .unwrap_or("");
            if mapear_nome_kaggle(slug, nome, cfg).is_some() {
                continue;
            }
            let low = format!("{slug} {nome}").to_ascii_lowercase();
            if !eh_familia_monitorada_benchmark(&low) {
                continue;
            }
            if let Some(chave) = normalizar_chave_benchmark(slug, nome)
                && vistos.insert(chave.clone())
            {
                out.push(chave);
                if out.len() >= MAX_MODELOS_POR_PROVEDOR {
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

/// Registra modelos ainda não mapeados encontrados no Kaggle Benchmarks:
/// primeira execução grava linha de base silenciosa (sem flood de legados); qualquer modelo
/// genuinamente novo nas execuções seguintes gera aviso deduplicado em `Por ti › Avisos`.
pub async fn registrar_modelos_novos_benchmarks(
    srv: &Srv,
    boards: &HashMap<String, Value>,
) -> Result<Vec<String>, ErroApi> {
    let nao_mapeados = extrair_modelos_nao_mapeados_kaggle(boards);
    if nao_mapeados.is_empty() {
        return Ok(Vec::new());
    }
    registrar_modelos_provedor(srv, PROVEDOR_BENCHMARKS_KAGGLE, &nao_mapeados).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes_radar {
    use super::*;
    use serde_json::json;

    #[test]
    fn semver_compara_estavel_e_ignora_prerelease_contra_estavel() {
        assert!(versao_eh_mais_nova("0.120.0", "0.119.2"));
        assert!(versao_eh_mais_nova("2.6.7", "2.5.1"));
        assert!(versao_eh_mais_nova("2.1.358", "2.1.357"));
        assert!(!versao_eh_mais_nova("0.119.2", "0.119.2"));
        assert!(!versao_eh_mais_nova("0.112.0", "0.119.2"));
        assert!(!versao_eh_mais_nova("2.7.0-alpha.1", "2.6.0"));
        assert!(versao_eh_mais_nova("0.3.0-rc.5", "0.3.0-rc.4"));
        assert!(versao_eh_mais_nova("0.3.0", "0.3.0-rc.4"));
        assert!(versao_atinge_ou_passa("0.120.0", "0.120.0"));
        assert!(versao_atinge_ou_passa("0.121.0", "0.120.0"));
        assert!(!versao_atinge_ou_passa("0.119.3", "0.120.0"));
    }

    #[test]
    fn extrai_versao_npm_e_github_ignorando_draft_e_prerelease() {
        assert_eq!(
            extrair_versao_de_payload(
                "npm:@agentclientprotocol/claude-agent-acp",
                &json!({"version": "0.120.0"})
            ),
            Some("0.120.0".to_owned())
        );
        assert_eq!(
            extrair_versao_de_payload(
                "github:anomalyco/opencode",
                &json!({"tag_name": "v2.6.7", "draft": false, "prerelease": false})
            ),
            Some("2.6.7".to_owned())
        );
        assert_eq!(
            extrair_versao_de_payload(
                "github:anomalyco/opencode",
                &json!({"tag_name": "v2.7.0-rc.1", "draft": false, "prerelease": true})
            ),
            None
        );
        assert_eq!(
            extrair_versao_de_payload(
                "antigravity:cli",
                &json!({"latest": {"cli": {"version": "1.5.30"}}})
            ),
            Some("1.5.30".to_owned())
        );
        let alvos_agy = alvos_versoes_do_catalogo(Some(&HashSet::from(["antigravity".to_owned()])));
        assert!(
            alvos_agy.iter().any(|a| a.componente == "antigravity-cli"
                && a.url_consulta == "https://antigravity.google/api/releases.json"),
            "deve incluir CLI Antigravity no radar de versões"
        );
    }

    #[test]
    fn extrai_modelos_de_opcoes_json_e_nao_mapeados_do_kaggle() {
        let opc = json!({
            "modelos": [
                {"id": "claude-opus-5-6", "nome": "Claude Opus 5.6"},
                {"id": "claude-sonnet-5-6", "nome": "Claude Sonnet 5.6"}
            ]
        });
        assert_eq!(
            extrair_modelos_de_opcoes_json(&opc),
            vec!["claude-opus-5-6", "claude-sonnet-5-6"]
        );

        let mut boards = HashMap::new();
        boards.insert(
            "livebench".to_owned(),
            json!({
                "rows": [
                    {"modelVersionSlug": "claude-opus-5.5", "modelVersionName": "Claude Opus 5.5", "modelVersionConfigName": "max"},
                    {"modelVersionSlug": "claude-opus-5.7", "modelVersionName": "Claude Opus 5.7", "modelVersionConfigName": "high"},
                    {"modelVersionSlug": "claude-opus-5.7", "modelVersionName": "Claude Opus 5.7", "modelVersionConfigName": "max"},
                    {"modelVersionSlug": "llama-4-maverick", "modelVersionName": "Llama 4 Maverick", "modelVersionConfigName": ""}
                ]
            }),
        );
        // `claude-opus-5.5` já é mapeado; `llama-4` não é família monitorada; `claude-opus-5.7` deduplica em 1.
        assert_eq!(
            extrair_modelos_nao_mapeados_kaggle(&boards),
            vec!["claude-opus-5.7"]
        );
    }

    #[test]
    fn extrai_modelos_acp_opcoes_config_e_verifica_perfil_oferece_modelo() {
        let agy_free = json!({
            "modos": [{"id": "default", "nome": "Default"}],
            "config": [{
                "id": "model",
                "category": "model",
                "currentValue": "gemini-4-hydrogen",
                "options": [{"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}]
            }],
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-hydrogen",
                "valores": [{"valor": "gemini-4-hydrogen", "nome": "Gemini 4 Hydrogen"}]
            }]
        });
        let agy_ultra = json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-neon",
                "valores": [
                    {"valor": "gemini-4-neon", "nome": "Gemini 4 Neon"},
                    {"valor": "claude-opus-5-5", "nome": "Claude Opus 5.5"},
                    {"valor": "claude-sonnet-5-5", "nome": "Claude Sonnet 5.5"}
                ]
            }]
        });
        assert_eq!(
            extrair_modelos_de_opcoes_json(&agy_free),
            vec!["gemini-4-hydrogen"]
        );
        assert_eq!(
            extrair_modelos_de_opcoes_json(&agy_ultra),
            vec!["gemini-4-neon", "claude-opus-5-5", "claude-sonnet-5-5"]
        );

        let free_str = agy_free.to_string();
        let ultra_str = agy_ultra.to_string();
        assert!(!perfil_oferece_modelo(
            Some(&free_str),
            "antigravity",
            "claude-opus-5-5"
        ));
        assert!(!perfil_oferece_modelo(
            Some(&free_str),
            "antigravity",
            "antigravity/claude-opus-5-5"
        ));
        assert!(perfil_oferece_modelo(
            Some(&free_str),
            "antigravity",
            "gemini-4-hydrogen"
        ));
        assert!(perfil_oferece_modelo(
            Some(&ultra_str),
            "antigravity",
            "claude-opus-5-5"
        ));
        // Conta ainda não sondada (`{}` / `None`): não gera falso negativo.
        assert!(perfil_oferece_modelo(Some("{}"), "claude", "opus"));
        assert!(perfil_oferece_modelo(None, "antigravity", "claude-opus-5-5"));

        // Mescla de `oferecidos` devolvidos em `agente.opcao_indisponivel` preserva modos e atualiza lista.
        let mesclado = mesclar_modelos_oferecidos_em_opcoes_json(
            Some(&free_str),
            &["gemini-helium".to_owned(), "gemini-4-hydrogen".to_owned()],
        )
        .expect("mescla válida");
        assert!(perfil_oferece_modelo(
            Some(&mesclado),
            "antigravity",
            "gemini-helium"
        ));
        assert!(perfil_oferece_modelo(
            Some(&mesclado),
            "antigravity",
            "gemini-4-hydrogen"
        ));
        assert!(!perfil_oferece_modelo(
            Some(&mesclado),
            "antigravity",
            "claude-opus-5-5"
        ));
        let v_mesc: Value = serde_json::from_str(&mesclado).expect("json válido");
        assert_eq!(v_mesc["modos"][0]["id"], "default");

        // Apelido curto `fable` no Claude casa `claude-fable-*`.
        let claude_fable = json!({
            "opcoes": [{
                "id": "model",
                "categoria": "model",
                "atual": "claude-fable-5-2",
                "valores": [{"valor": "claude-fable-5-2", "nome": "Claude Fable 5.2"}]
            }]
        })
        .to_string();
        assert!(perfil_oferece_modelo(
            Some(&claude_fable),
            "claude",
            "fable"
        ));

        // `modelos_oferecidos_mudaram`: ignora ordem/caixa e detecta modelo novo ou `{}`.
        assert!(!modelos_oferecidos_mudaram(
            Some(&mesclado),
            &["GEMINI-4-HYDROGEN".to_owned(), "gemini-helium".to_owned(),],
        ));
        assert!(modelos_oferecidos_mudaram(
            Some(&free_str),
            &["gemini-4-hydrogen".to_owned(), "gemini-helium".to_owned(),],
        ));
        assert!(modelos_oferecidos_mudaram(
            Some("{}"),
            &["gemini-helium".to_owned()],
        ));
        assert!(!modelos_oferecidos_mudaram(Some(&free_str), &[]));
    }
}
