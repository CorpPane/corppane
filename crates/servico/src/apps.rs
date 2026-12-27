//! Rotas HTTP de Apps no Palco & Ponte (`CM-20.5`, `CM-22.4`–`22.6`, `CTM-42`, `CTM-43`, `P13`):
//! - `GET  /api/v1/apps?area=...`
//! - `PUT  /api/v1/apps/fixados`
//! - `GET  /api/v1/apps/telas`
//! - `POST /api/v1/apps/{app}/bilhete`
//! - `POST /api/v1/conversas/rascunhos/{id}/abrir`
//!
//! Reaproveita integralmente [`RepositorioC4`] (`nucleo-subir`) sobre `nucleo.db` e `eventos.db`,
//! sem migração duplicada e sem `row.get(` (100% consultas tipadas via `FromRow` / `query_scalar`).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use nucleo_navegadores::chrome::PREFIXO_RASCUNHO_CHROME;
use nucleo_subir::c4::ErroC4;
use nucleo_subir::c4::ciclo_vida_e_ponte::ERRO_APP_RASCUNHO_NAO_ENCONTRADO;
use nucleo_subir::c4::dominios_e_proxy::TipoAlvoBilhete;
use nucleo_subir::c4::manifesto_e_acesso::EscopoAparelho;
use nucleo_subir::c4::repositorio::{
    AppHospedadoLinha, AppManualLinha, EntradaEmitirBilhete, OrigemBilhete,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::comandos;
use crate::navegador::validar_cabecalho_acao;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Lista fechada de rotas de Apps no Palco & Ponte (pronta para `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/apps"),
    ("PUT", "/api/v1/apps/fixados"),
    ("GET", "/api/v1/apps/telas"),
    ("POST", "/api/v1/apps/{app}/bilhete"),
    ("POST", "/api/v1/conversas/rascunhos/{id}/abrir"),
];

/// Monta o sub-roteador de Apps & Ponte, pronto para `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/apps", get(listar_apps))
        .route("/api/v1/apps/fixados", put(salvar_fixados))
        .route("/api/v1/apps/telas", get(listar_telas))
        .route("/api/v1/apps/{app}/bilhete", post(emitir_bilhete))
        .route(
            "/api/v1/conversas/rascunhos/{id}/abrir",
            post(abrir_rascunho),
        )
}

// ------------------------------------------------------------ helpers

fn erro_c4_para_api(e: ErroC4) -> ErroApi {
    let mut err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    if let Some(r) = e.regra {
        err.regra = Some(Box::new(Value::String(r)));
    }
    err
}

fn erro_rascunho_sem_oraculo() -> ErroApi {
    ErroApi::novo(
        404,
        ERRO_APP_RASCUNHO_NAO_ENCONTRADO,
        "Rascunho não encontrado.",
        false,
    )
}

fn unix_para_iso(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(util::hora_de)
        .unwrap_or_else(|_| util::agora())
}

fn parsear_json_corpo<T: serde::de::DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    if corpo.is_empty() {
        return serde_json::from_slice(b"{}")
            .map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")));
    }
    serde_json::from_slice(corpo).map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")))
}

fn parsear_escopo_aparelho(raw: Option<&str>) -> Option<EscopoAparelho> {
    match raw.map(str::trim) {
        Some("leitura") => Some(EscopoAparelho::Leitura),
        Some("operacao") => Some(EscopoAparelho::Operacao),
        Some("admin") => Some(EscopoAparelho::Admin),
        _ => None,
    }
}

#[allow(clippy::result_large_err)]
fn exigir_humano_e_nucleo<'a>(
    srv: &'a Srv,
    ident: &Identidade,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let ator = ident.ator()?;
    if !ator.humano() {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Rotas de apps exigem sessão humana.",
            false,
        ));
    }
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio de apps indisponível.",
            true,
        ));
    };
    Ok((ator, nucleo))
}

/// Resolve o domínio base de apps (`hospedagem_config.dominio_apps` → `cfg.apps.dominio_apps`).
async fn dominio_apps_efetivo(srv: &Srv, nucleo: &NucleoDominio) -> Option<String> {
    if let Ok(Some(hc)) = nucleo.c4.obter_hospedagem_config().await {
        // Modo caminho: não há subdomínio de app, nem o do `[apps]` da configuração.
        if hc.host_hospedagem.is_some() {
            return None;
        }
        let d = hc.dominio_apps.trim().to_ascii_lowercase();
        if !d.is_empty() {
            return Some(d);
        }
    }
    srv.cfg
        .apps
        .dominio_apps
        .as_deref()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
}

/// : host da hospedagem por caminho gravada (`None` no modo subdomínio).
async fn host_caminho(nucleo: &NucleoDominio) -> Option<String> {
    nucleo
        .c4
        .obter_hospedagem_config()
        .await
        .ok()
        .flatten()
        .and_then(|hc| hc.host_hospedagem)
}

/// : no modo caminho, o app abre em `https://<host>/<slug>/` (origem `https://<host>`).
/// Apps hospedados liberam o palco embutido ("Abrir ao lado") com sessão CHIPS por caminho;
/// apps manuais continuam abrindo em janela externa.
fn endereco_no_caminho(v: &mut Value, host: &str, eh_hospedado: bool) {
    if let Some(slug) = v["slug"].as_str().map(str::to_owned) {
        let url = format!("https://{host}/{slug}/");
        v["url"] = json!(url);
        v["url_isolada"] = json!(url);
        v["origem_app"] = json!(format!("https://{host}"));
        v["palco_liberado"] = json!(eh_hospedado);
        v["modo_abertura"] = json!(if eh_hospedado {
            "aba_isolada"
        } else {
            "janela_externa"
        });
    }
}

/// Extrai o host (sem porta) de uma origem `http(s)://host[:porta]`.
fn host_de_origem(origem: &str) -> Option<String> {
    let sem_esq = origem
        .strip_prefix("https://")
        .or_else(|| origem.strip_prefix("http://"))?;
    let autoridade = sem_esq.split('/').next().unwrap_or("");
    if autoridade.is_empty() {
        return None;
    }
    let host = if autoridade.starts_with('[') {
        autoridade.split(']').next()?.trim_start_matches('[')
    } else {
        autoridade.split(':').next().unwrap_or("")
    };
    let norm = host.trim().to_ascii_lowercase();
    (!norm.is_empty()).then_some(norm)
}

/// Calcula `(host_fqdn, origem_app, url_isolada)` para um slug de app.
fn resolver_destino_app(
    slug: &str,
    dominio_apps: Option<&str>,
    origens_permitidas: &[String],
) -> Option<(String, String, String)> {
    if let Some(dom) = dominio_apps {
        let host = format!("{slug}.{dom}");
        // Se alguma origem permitida já contém este host (ex.: com porta customizada em TLS de teste), usa-a.
        if let Some(orig) = origens_permitidas
            .iter()
            .find(|o| host_de_origem(o).as_deref() == Some(host.as_str()))
        {
            let orig_limpa = orig.trim_end_matches('/').to_owned();
            return Some((host, orig_limpa.clone(), orig_limpa));
        }
        let orig = format!("https://{host}");
        return Some((host, orig.clone(), orig));
    }
    // Fallback controlado: busca na lista fechada `origens_apps_permitidas` uma origem com subdomínio `<slug>.` ou única configurada.
    if let Some(orig) = origens_permitidas.iter().find(|o| {
        host_de_origem(o).is_some_and(|h| h == slug || h.starts_with(&format!("{slug}.")))
    }) {
        let host = host_de_origem(orig)?;
        let orig_limpa = orig.trim_end_matches('/').to_owned();
        return Some((host, orig_limpa.clone(), orig_limpa));
    }
    if origens_permitidas.len() == 1
        && let Some(orig) = origens_permitidas.first()
        && let Some(host) = host_de_origem(orig)
    {
        let orig_limpa = orig.trim_end_matches('/').to_owned();
        let url_isolada = format!("{orig_limpa}/{slug}");
        return Some((host, orig_limpa, url_isolada));
    }
    None
}

/// Z7 (K8): `apps_manuais` não é STRICT e a PK aceita `slug` NULL; o filtro explícito deixa a
/// linha assim de fora (ela não decodifica em [`AppManualLinha`]).
async fn carregar_app_manual(
    nucleo: &NucleoDominio,
    slug: &str,
) -> Result<Option<AppManualLinha>, ErroApi> {
    sqlx::query_as::<_, AppManualLinha>(
        "SELECT slug, titulo, descricao, upstream_url, strip_prefix, acesso_padrao, \
         websocket_habilitado, ativo, atualizado_em \
         FROM apps_manuais WHERE slug IS NOT NULL AND slug = ?1 AND ativo = 1",
    )
    .bind(slug)
    .fetch_optional(nucleo.c4.nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler app manual {slug}: {e}")))
}

fn origens_permitidas_resposta(
    srv: &Srv,
    dominio_apps: Option<&str>,
    host_caminho: Option<&str>,
    slugs: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for o in &srv.cfg.origens_apps_permitidas {
        let limpa = o.trim_end_matches('/').to_owned();
        if !limpa.is_empty() && !out.contains(&limpa) {
            out.push(limpa);
        }
    }
    if let Some(host) = host_caminho.map(str::trim).filter(|s| !s.is_empty()) {
        let orig = format!("https://{}", host.to_ascii_lowercase());
        if !out.contains(&orig) {
            out.push(orig);
        }
    }
    if let Some(dom) = dominio_apps {
        for s in slugs {
            let orig = format!("https://{s}.{dom}");
            if !out.contains(&orig) {
                out.push(orig);
            }
        }
    }
    out
}

fn formatar_app_hospedado(
    app: &AppHospedadoLinha,
    dominio_apps: Option<&str>,
    origens_cfg: &[String],
) -> Value {
    let (origem_app, url_isolada) = match resolver_destino_app(&app.slug, dominio_apps, origens_cfg)
    {
        Some((_, o, u)) => (o, u),
        None => (String::new(), format!("/apps/{}/abrir", app.slug)),
    };
    let modo_abertura = if app.palco_liberado != 0 {
        "aba_isolada"
    } else {
        "janela_externa"
    };
    json!({
        "slug": app.slug,
        "id": app.slug,
        "nome": app.titulo,
        "titulo": app.titulo,
        "descricao": app.descricao,
        "estado": app.estado,
        "area_id": app.area_id,
        "visibilidade_areas": app.visibilidade_areas,
        "palco_liberado": app.palco_liberado != 0,
        "modo_abertura": modo_abertura,
        "url_isolada": url_isolada,
        "url": url_isolada,
        "origem_app": origem_app,
        "origem": "instalado",
    })
}

fn formatar_app_manual(
    app: &AppManualLinha,
    dominio_apps: Option<&str>,
    origens_cfg: &[String],
) -> Value {
    let (origem_app, url_isolada) = match resolver_destino_app(&app.slug, dominio_apps, origens_cfg)
    {
        Some((_, o, u)) => (o, u),
        None => (String::new(), format!("/apps/{}/abrir", app.slug)),
    };
    json!({
        "slug": app.slug,
        "id": app.slug,
        "nome": app.titulo,
        "titulo": app.titulo,
        "descricao": app.descricao,
        "estado": "no_ar",
        "area_id": Value::Null,
        "visibilidade_areas": "todas",
        "palco_liberado": false,
        "modo_abertura": "janela_externa",
        "url_isolada": url_isolada,
        "url": url_isolada,
        "origem_app": origem_app,
        "origem": "instalado",
    })
}

// ------------------------------------------------------------ handlers HTTP

#[derive(Deserialize)]
struct QueryApps {
    #[serde(default)]
    area: Option<String>,
}

async fn listar_apps(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Query(q): Query<QueryApps>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano_e_nucleo(&srv, &ident)?;
    let area_filtro = q.area.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let slugs = nucleo
        .c4
        .listar_apps_autorizados_pessoa(&ator.pessoa)
        .await
        .map_err(erro_c4_para_api)?;
    let fixados_todos = nucleo
        .c4
        .listar_fixados_pessoa(&ator.pessoa)
        .await
        .map_err(erro_c4_para_api)?;
    let fixados: Vec<String> = fixados_todos
        .into_iter()
        .filter(|s| slugs.iter().any(|a| a == s))
        .collect();

    let dominio_apps = dominio_apps_efetivo(&srv, nucleo).await;
    let host_cam = host_caminho(nucleo).await;
    let mut apps = Vec::with_capacity(slugs.len());
    for slug in &slugs {
        if let Some(hosp) = nucleo.c4.obter_app(slug).await.map_err(erro_c4_para_api)? {
            if hosp.estado != "no_ar" {
                continue;
            }
            if let Some(af) = area_filtro
                && matches!(
                    hosp.visibilidade_areas.as_str(),
                    "area_origem" | "somente_area"
                )
                && hosp.area_id.as_deref() != Some(af)
            {
                continue;
            }
            let mut item = formatar_app_hospedado(
                &hosp,
                dominio_apps.as_deref(),
                &srv.cfg.origens_apps_permitidas,
            );
            if let Some(ref host) = host_cam {
                endereco_no_caminho(&mut item, host, true);
            }
            apps.push(item);
        } else if let Some(man) = carregar_app_manual(nucleo, slug).await? {
            let mut item = formatar_app_manual(
                &man,
                dominio_apps.as_deref(),
                &srv.cfg.origens_apps_permitidas,
            );
            if let Some(ref host) = host_cam {
                endereco_no_caminho(&mut item, host, false);
            }
            apps.push(item);
        }
    }

    let origens_permitidas =
        origens_permitidas_resposta(&srv, dominio_apps.as_deref(), host_cam.as_deref(), &slugs);

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "apps": apps,
            "fixados": fixados,
            "origens_permitidas": origens_permitidas,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoFixados {
    fixados: Vec<String>,
}

async fn salvar_fixados(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    // Anti-CSRF em camada: as 3 mutações exigem `X-Nucleo-Acao: 1` (mesma regra do navegador e do terminal).
    validar_cabecalho_acao(&cab)?;
    let (ator, nucleo) = exigir_humano_e_nucleo(&srv, &ident)?;

    let rota_idem = "/api/v1/apps/fixados";
    let chave_idem = cab
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let corpo_sha256 = util::sha256_hex(&corpo);
    if let Some(k) = chave_idem
        && let Some((st, resp_json)) = comandos::verificar_idempotencia_http(
            &srv,
            &ator.pessoa,
            "PUT",
            rota_idem,
            k,
            &corpo_sha256,
        )?
        && let Ok(val) = serde_json::from_str::<Value>(&resp_json)
    {
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok((status, axum::Json(val)).into_response());
    }

    let req: CorpoFixados = parsear_json_corpo(&corpo)?;
    let escopo_ap = parsear_escopo_aparelho(cred.escopo_aparelho.as_deref());
    let salvos = nucleo
        .c4
        .salvar_fixados_pessoa(&ator.pessoa, escopo_ap, &req.fixados, util::agora_unix())
        .await
        .map_err(erro_c4_para_api)?;

    let resp_val = json!({
        "ok": true,
        "fixados": salvos,
    });
    if let Some(k) = chave_idem {
        comandos::salvar_idempotencia_http(
            &srv,
            &ator.pessoa,
            "PUT",
            rota_idem,
            k,
            &corpo_sha256,
            200,
            &resp_val.to_string(),
        );
    }
    Ok((StatusCode::OK, axum::Json(resp_val)).into_response())
}

async fn listar_telas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano_e_nucleo(&srv, &ident)?;
    let agora_s = util::agora_unix();
    let ativas = nucleo.listar_telas_app(&ator.pessoa, agora_s);

    let mut telas = Vec::with_capacity(ativas.len());
    for ctx in ativas {
        let app_nome = match nucleo.c4.obter_app(&ctx.app_slug).await {
            Ok(Some(a)) => a.titulo,
            _ => ctx.app_slug.clone(),
        };
        telas.push(json!({
            "app_slug": ctx.app_slug,
            "app_nome": app_nome,
            "titulo": ctx.titulo,
            "detalhe": ctx.detalhe,
            "sinais_m73": ctx.sinais_m73,
            "atualizado_em": unix_para_iso(ctx.atualizado_em),
            "atualizado_em_unix": ctx.atualizado_em,
            "dado_externo_nao_privilegiado": ctx.dado_externo_nao_privilegiado,
            "conta_como_prova_cm28": ctx.conta_como_prova_cm28,
        }));
    }

    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "telas": telas })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEmitirBilhete {
    #[serde(default)]
    modo_embutido: bool,
    #[serde(default)]
    caminho: Option<String>,
    #[serde(default)]
    caminho_relativo: Option<String>,
    #[serde(default)]
    ttl_s: Option<u16>,
}

async fn emitir_bilhete(
    srv: State<Arc<Srv>>,
    ident: Extension<Identidade>,
    cred: Extension<Credencial>,
    app_slug: AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let alvo = app_slug.0.clone();
    let r = emitir_bilhete_dentro(srv, ident, cred, app_slug, cab, corpo).await;
    if let Err(e) = &r {
        crate::api::registrar_recusa_bilhete("app", &alvo, e);
    }
    r
}

async fn emitir_bilhete_dentro(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(app_slug): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    // Anti-CSRF em camada: as 3 mutações exigem `X-Nucleo-Acao: 1` (mesma regra do navegador e do terminal).
    validar_cabecalho_acao(&cab)?;
    let (ator, nucleo) = exigir_humano_e_nucleo(&srv, &ident)?;
    let req: CorpoEmitirBilhete = parsear_json_corpo(&corpo)?;

    let slug = app_slug.trim().to_ascii_lowercase();
    // : no modo caminho o destino é `https://<host>/<app>/` e a troca é em
    // `/<app>/_nucleo/entrar` (tanto topo quanto embutido no palco do portal).
    let caminho = host_caminho(nucleo).await;
    let dominio_apps = dominio_apps_efetivo(&srv, nucleo).await;
    let destino = match caminho.as_deref() {
        Some(h) => Some((
            h.to_owned(),
            format!("https://{h}"),
            format!("https://{h}/{slug}/"),
        )),
        None => resolver_destino_app(
            &slug,
            dominio_apps.as_deref(),
            &srv.cfg.origens_apps_permitidas,
        ),
    };
    let Some((host_fqdn, origem_app, base_url)) = destino else {
        return Err(ErroApi::novo(
            503,
            "hospedagem.dominio_apps_ausente",
            "Domínio de apps não configurado para emissão de bilhete.",
            false,
        ));
    };

    let (origem_tipo, sessao_origem_ref) = match cred.sessao_web.as_deref() {
        Some(hash) if hash.len() >= 16 => (OrigemBilhete::Web, hash.to_owned()),
        _ => (
            OrigemBilhete::Aparelho,
            format!("bearer:{}", util::sha256_hex(ator.pessoa.as_bytes())),
        ),
    };
    let caminho_relativo = req.caminho_relativo.or(req.caminho);
    let epoca_global = srv.banco.epoca_seguranca_global().unwrap_or(1).max(1);

    let entrada = EntradaEmitirBilhete {
        tipo_alvo: TipoAlvoBilhete::App,
        alvo_slug: slug.clone(),
        host_exato_destino: host_fqdn,
        caminho_relativo,
        pessoa: ator.pessoa.clone(),
        origem_tipo,
        sessao_origem_ref,
        modo_embutido: req.modo_embutido,
        origem_fragmento: false,
        area_previa_id: None,
        pasta_previa_rel: None,
        epoca_seguranca_global: epoca_global,
        ttl_s: req.ttl_s,
    };

    let emitido = nucleo
        .c4
        .emitir_bilhete(&entrada, util::agora_unix())
        .await
        .map_err(erro_c4_para_api)?;

    let url_troca = match caminho.as_deref() {
        Some(h) => format!("https://{h}/{slug}/_nucleo/entrar"),
        None => format!("https://{}/_nucleo/entrar", emitido.host_destino),
    };
    let destino_url = if emitido.caminho_relativo == "/" {
        base_url
    } else {
        format!(
            "{}{}",
            base_url.trim_end_matches('/'),
            emitido.caminho_relativo
        )
    };

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "bilhete": emitido.bilhete_claro.expor(),
            "destino_url": destino_url,
            "url_troca": url_troca,
            "origem_app": origem_app,
            "host_destino": emitido.host_destino,
            "caminho_relativo": emitido.caminho_relativo,
            "expira_em": unix_para_iso(emitido.expira_em),
            "expira_em_unix": emitido.expira_em,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAbrirRascunho {
    #[serde(default)]
    sessao_id: Option<String>,
    #[serde(default)]
    origem_app: Option<String>,
    #[serde(default)]
    origem_iframe_app: Option<String>,
}

/// Resolve `origem_app` / `origem_iframe_app` para conferência sem oráculo (`C4-21.3`):
/// - Ausente → `Ok(None)` (rascunho aberto via `/conversas/nova#rascunho=<id>`).
/// - Slug nu `[a-z0-9-]` → `Ok(Some(slug))` (conferido atomicamente no CAS do SQLite).
/// - Origem `http(s)://host[:porta]`:
///   1. Exige que conste na lista fechada de origens de apps (ou `<slug>.<dominio_apps>`);
///      se fora da lista → `Err(())` (vira `404` uniforme sem oráculo).
///   2. Se casar com `<slug>.<dominio_apps>`, devolve `Ok(Some(slug))` para travar também o app!
///   3. Se for uma origem compartilhada de teste em `origens_apps_permitidas`, devolve `Ok(None)`.
fn resolver_origem_rascunho(
    origem_raw: Option<&str>,
    dominio_apps: Option<&str>,
    origens_permitidas: &[String],
) -> Result<Option<String>, ()> {
    let Some(raw) = origem_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !raw.contains("://") {
        let slug = raw.to_ascii_lowercase();
        let valido = !slug.is_empty()
            && slug.len() <= 32
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        return if valido { Ok(Some(slug)) } else { Err(()) };
    }
    let limpa = raw.trim_end_matches('/');
    let host = host_de_origem(limpa).ok_or(())?;
    if let Some(dom) = dominio_apps {
        let sufixo = format!(".{dom}");
        if let Some(sub) = host.strip_suffix(&sufixo)
            && !sub.is_empty()
            && !sub.contains('.')
            && sub.len() <= 32
            && sub
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Ok(Some(sub.to_owned()));
        }
    }
    let permitida = origens_permitidas
        .iter()
        .any(|o| o.trim_end_matches('/') == limpa);
    if permitida { Ok(None) } else { Err(()) }
}

async fn abrir_rascunho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(rascunho_id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    // Anti-CSRF em camada: as 3 mutações exigem `X-Nucleo-Acao: 1` (mesma regra do navegador e do terminal).
    validar_cabecalho_acao(&cab)?;
    let (ator, nucleo) = exigir_humano_e_nucleo(&srv, &ident)?;
    let req: CorpoAbrirRascunho = parsear_json_corpo(&corpo)?;

    let dominio_apps = dominio_apps_efetivo(&srv, nucleo).await;
    let host_cam = host_caminho(nucleo).await;
    let mut origens_eff = srv.cfg.origens_apps_permitidas.clone();
    if let Some(ref host) = host_cam {
        let orig = format!("https://{}", host.trim().to_ascii_lowercase());
        if !origens_eff.contains(&orig) {
            origens_eff.push(orig);
        }
    }
    let origem_pedida = req
        .origem_iframe_app
        .as_deref()
        .or(req.origem_app.as_deref());
    let Ok(origem_slug) =
        resolver_origem_rascunho(origem_pedida, dominio_apps.as_deref(), &origens_eff)
    else {
        return Err(erro_rascunho_sem_oraculo());
    };

    // Rascunho da extensão do Chrome: id próprio, aberto só pela rota do portal (nunca
    // por iframe de app). Inexistente, alheio, vencido ou já aberto: o mesmo 404 sem oráculo.
    if rascunho_id.trim().starts_with(PREFIXO_RASCUNHO_CHROME) {
        if origem_slug.is_some() {
            return Err(erro_rascunho_sem_oraculo());
        }
        let texto = nucleo
            .chrome
            .consumir_rascunho_caixa(&rascunho_id, &ator.pessoa)
            .await
            .map_err(crate::nucleo::recusa_para_erro)?
            .ok_or_else(erro_rascunho_sem_oraculo)?;
        let sinais_m73 = nucleo_agenda::c6::redacao::detectar_sinais_m73(&texto);
        return Ok((
            StatusCode::OK,
            axum::Json(json!({
                "ok": true,
                "app_slug": "chrome",
                "app_nome": "extensão do Chrome",
                "origem": "extensao_chrome",
                "texto": texto,
                "sinais_m73": sinais_m73,
                "origem_entrada": "compartilhar",
                "requer_clique_humano": true,
                "conta_como_prova_cm28": false,
            })),
        )
            .into_response());
    }

    let consumido = nucleo
        .c4
        .consumir_rascunho_ponte(
            rascunho_id.trim(),
            &ator.pessoa,
            origem_slug.as_deref(),
            req.sessao_id.as_deref(),
            util::agora_unix(),
        )
        .await
        .map_err(|e| {
            if e.status == 404 {
                erro_rascunho_sem_oraculo()
            } else {
                erro_c4_para_api(e)
            }
        })?;

    let app_nome = match nucleo.c4.obter_app(&consumido.app_slug).await {
        Ok(Some(a)) => a.titulo,
        _ => consumido.app_slug.clone(),
    };

    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "app_slug": consumido.app_slug,
            "app_nome": app_nome,
            "texto": consumido.texto,
            "sinais_m73": consumido.sinais_m73,
            "origem_entrada": consumido.origem_entrada,
            "requer_clique_humano": consumido.requer_clique_humano,
            "conta_como_prova_cm28": consumido.conta_como_prova_cm28,
        })),
    )
        .into_response())
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn resolve_origem_rascunho_sem_escapar() {
        let perm = vec!["https://achados.apps.exemplo".to_owned()];
        assert_eq!(
            resolver_origem_rascunho(
                Some("https://achados.apps.exemplo"),
                Some("apps.exemplo"),
                &perm
            ),
            Ok(Some("achados".to_owned()))
        );
        assert_eq!(
            resolver_origem_rascunho(
                Some("https://malicioso.fora.exemplo"),
                Some("apps.exemplo"),
                &perm
            ),
            Err(())
        );
        assert_eq!(
            resolver_origem_rascunho(Some("achados"), Some("apps.exemplo"), &perm),
            Ok(Some("achados".to_owned()))
        );
        assert_eq!(
            resolver_origem_rascunho(None, Some("apps.exemplo"), &perm),
            Ok(None)
        );
    }

    #[test]
    fn extrai_host_de_origem_com_e_sem_porta() {
        assert_eq!(
            host_de_origem("https://achados.apps.exemplo:8443"),
            Some("achados.apps.exemplo".to_owned())
        );
        assert_eq!(
            host_de_origem("http://127.0.0.1:4100"),
            Some("127.0.0.1".to_owned())
        );
        assert_eq!(host_de_origem("javascript:alert(1)"), None);
    }

    #[test]
    fn bf26_modo_caminho_libera_palco_em_app_hospedado_e_mantem_manual_fora() {
        let mut hosp = json!({
            "slug": "achados",
            "palco_liberado": false,
            "modo_abertura": "janela_externa",
            "url": "https://achados.apps.exemplo",
            "url_isolada": "https://achados.apps.exemplo",
            "origem_app": "https://achados.apps.exemplo",
        });
        endereco_no_caminho(&mut hosp, "app.exemplo.invalid", true);
        assert_eq!(hosp["palco_liberado"], json!(true));
        assert_eq!(hosp["modo_abertura"], json!("aba_isolada"));
        assert_eq!(hosp["origem_app"], json!("https://app.exemplo.invalid"));
        assert_eq!(hosp["url"], json!("https://app.exemplo.invalid/achados/"));

        let mut manual = json!({
            "slug": "externo",
            "palco_liberado": false,
            "modo_abertura": "janela_externa",
            "url": "https://externo.apps.exemplo",
            "url_isolada": "https://externo.apps.exemplo",
            "origem_app": "https://externo.apps.exemplo",
        });
        endereco_no_caminho(&mut manual, "app.exemplo.invalid", false);
        assert_eq!(manual["palco_liberado"], json!(false));
        assert_eq!(manual["modo_abertura"], json!("janela_externa"));

        let perm = vec!["https://app.exemplo.invalid".to_owned()];
        assert_eq!(
            resolver_origem_rascunho(Some("https://app.exemplo.invalid"), None, &perm),
            Ok(None)
        );
    }
}
