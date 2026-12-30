//! Rotas `/api/v1/config/filtros-revisao*` e auto-aprovação de permissões de sessão.
//!
//! Armazenamento: `empresa_config` (`nucleo.db`) sob [`CHAVE_FILTROS_REVISAO`].
//! - `GET /api/v1/config/filtros-revisao`: lista regras atuais, `etag` e opções de escopo
//!   (servidores SSH, conectores MCP, funcionários e agentes conhecidos).
//! - `PUT /api/v1/config/filtros-revisao`: substitui o conjunto de regras (admin pessoa,
//!   controle otimista `etag_base`, e **Nível 3** obrigatório quando a alteração cria ou modifica
//!   qualquer regra ativa com `permitir_privilegiado = true` ou `permitir_fora_da_pasta = true`).
//! - `POST /api/v1/config/filtros-revisao/regras`: atalho 1-clique (Por ti › Envios e cartões de
//!   permissão) para acrescentar uma regra sem sobrescrever o restante; idempotente por assinatura
//!   funcional e exige **Nível 3** se a regra marcar `permitir_privilegiado` ou `permitir_fora_da_pasta`.
//! - `POST /api/v1/config/filtros-revisao/testar`: simula uma operação contra as regras salvas
//!   (ou uma lista candidata) sem mutar estado, revelando se o Portão 2 bloqueia ou qual regra casa.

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
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_fundacao::filtros_revisao::{
    CHAVE_FILTROS_REVISAO, ConfigFiltrosRevisao, EntradaAvaliacaoFiltro, EscopoFluxoFiltro,
    MAX_REGRAS_FILTRO, RegraFiltroRevisao, assinatura_funcional_regra, avaliar_filtro,
    carregar_config_filtros_pool, extrair_alvo_texto_permissao_sessao, mudanca_exige_nivel3,
    normalizar_e_validar_lista, normalizar_e_validar_regra,
};
use nucleo_servidores::dominio::politica_comandos::detectar_portao2_privilegiado;
use nucleo_servidores::dominio::sftp_e_tuneis::eh_caminho_sensivel_remoto;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::{CONTAS, NOS, PERMISSOES, SESSOES};
use crate::canal::No;
use crate::config::Papel;
use crate::config_sistema::{gravar_empresa_config_tx, ler_empresa_config_tx};
use crate::i2_comum::{exigir_acao, exigir_admin_pessoa, exigir_ator, json_corpo};
use crate::nucleo::recusa_para_erro;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, comandos, projecao, util};

const TETO_CORPO_FILTROS: usize = 128 * 1024;
const TETO_CORPO_REGRA_UNICA: usize = 16 * 1024;
const CABECALHO_DESAFIO_N3: &str = "x-nucleo-desafio-n3";
pub const ACAO_N3_FILTROS_PRIVILEGIADO: &str = "config.filtros_revisao.privilegiado";

/// Rotas `/api/v1` deste módulo (devem coincidir com `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/config/filtros-revisao"),
    ("PUT", "/api/v1/config/filtros-revisao"),
    ("POST", "/api/v1/config/filtros-revisao/regras"),
    ("POST", "/api/v1/config/filtros-revisao/testar"),
];

pub fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/config/filtros-revisao",
            get(ler_filtros).put(gravar_filtros),
        )
        .route("/api/v1/config/filtros-revisao/regras", post(criar_regra))
        .route("/api/v1/config/filtros-revisao/testar", post(testar_filtro))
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

fn exigir_nao_so_apps(srv: &Srv, ator: &Ator) -> Result<(), ErroApi> {
    if ator.tem_escopo("so_apps") {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam filtros de revisão.",
        ));
    }
    if let Ok(Some(c)) = srv.banco.ler::<Value>(CONTAS, &ator.pessoa)
        && c.get("escopo_acesso").and_then(Value::as_str) == Some("so_apps")
    {
        return Err(ErroApi::proibido(
            "Contas com escopo somente apps não acessam filtros de revisão.",
        ));
    }
    Ok(())
}

fn id_desafio_n3(cab: &HeaderMap, corpo: Option<&str>) -> Result<Option<String>, ErroApi> {
    let do_cab = cab
        .get(CABECALHO_DESAFIO_N3)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let do_corpo = corpo.map(str::trim).filter(|s| !s.is_empty());
    match (do_cab, do_corpo) {
        (Some(a), Some(b)) if a != b => Err(ErroApi::novo(
            400,
            "filtro.desafio_divergente",
            "desafio_nivel3_id e X-Nucleo-Desafio-N3 divergem.",
            false,
        )),
        (Some(a), _) => Ok(Some(a.to_owned())),
        (None, Some(b)) => Ok(Some(b.to_owned())),
        (None, None) => Ok(None),
    }
}

fn corpo_sha256_n3(corpo: &[u8]) -> String {
    let mut v: Value = serde_json::from_slice(corpo).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("desafio_nivel3_id");
    }
    util::sha256_hex(crate::agentes_contas::json_canonico(&v).as_bytes())
}

async fn exigir_nivel3_filtro(
    srv: &Srv,
    ator: &Ator,
    cred: &Credencial,
    cab: &HeaderMap,
    desafio_corpo: Option<&str>,
    corpo: &[u8],
) -> Result<(), ErroApi> {
    let id = id_desafio_n3(cab, desafio_corpo)?;
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "nucleo.indisponivel",
            "Domínio do núcleo indisponível.",
            false,
        ));
    };
    let alvo = json!({
        "operacao": ACAO_N3_FILTROS_PRIVILEGIADO,
        "corpo_sha256": corpo_sha256_n3(corpo),
    });
    crate::i2_comum::exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        ACAO_N3_FILTROS_PRIVILEGIADO,
        &alvo,
        id.as_deref(),
    )
    .await
    .map(|_| ())
}

async fn carregar_config_tx(conn: &mut SqliteConnection) -> Result<ConfigFiltrosRevisao, ErroApi> {
    let Some(bruto) = ler_empresa_config_tx(conn, CHAVE_FILTROS_REVISAO).await? else {
        return Ok(ConfigFiltrosRevisao::default());
    };
    let mut cfg: ConfigFiltrosRevisao = serde_json::from_str(&bruto).unwrap_or_default();
    if cfg.versao == 0 {
        cfg.versao = 1;
    }
    Ok(cfg)
}

async fn coletar_opcoes_escopo(srv: &Srv) -> Value {
    let pool = srv.banco.pool_nucleo();
    let servidores: Vec<Value> = sqlx::query(
        "SELECT id, slug, nome, ambiente FROM servidores_ssh ORDER BY nome ASC LIMIT 256",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        json!({
            "id": r.try_get::<String, _>("id").unwrap_or_default(),
            "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
            "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
            "ambiente": r.try_get::<String, _>("ambiente").unwrap_or_default(),
        })
    })
    .collect();

    let conectores: Vec<Value> = sqlx::query(
        "SELECT id, slug, nome, ferramentas FROM conectores ORDER BY nome ASC LIMIT 200",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        let ferr_raw: String = r.try_get("ferramentas").unwrap_or_default();
        let ferramentas: Vec<String> = serde_json::from_str::<Vec<Value>>(&ferr_raw)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.get("nome").and_then(Value::as_str).map(str::to_owned))
            .collect();
        json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
            "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
            "ferramentas": ferramentas,
        })
    })
    .collect();

    let funcionarios: Vec<Value> = sqlx::query(
        "SELECT id, slug, nome FROM funcionarios WHERE ativo = 1 ORDER BY nome ASC LIMIT 200",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
            "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
        })
    })
    .collect();

    let mut agentes_set: BTreeSet<String> =
        ["claude", "codex", "gemini", "opencode", "antigravity"]
            .into_iter()
            .map(str::to_owned)
            .collect();
    if let Ok(nos) = srv.banco.listar::<No>(NOS) {
        for (_, no) in nos {
            if no.estado == "revogado" {
                continue;
            }
            if let Some(ags) = no
                .ultimo_no_estado
                .as_ref()
                .and_then(|st| st.get("agentes"))
                .and_then(Value::as_array)
            {
                for ag in ags {
                    if let Some(nome) = ag
                        .get("agente")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        agentes_set.insert(nome.to_owned());
                    }
                }
            }
        }
    }
    let agentes: Vec<String> = agentes_set.into_iter().collect();

    json!({
        "servidores": servidores,
        "conectores": conectores,
        "funcionarios": funcionarios,
        "agentes": agentes,
    })
}

/// Verifica se um comando/caminho no fluxo indicado aciona o Portão 2.
pub(crate) fn avaliar_privilegiado_entrada(
    fluxo: EscopoFluxoFiltro,
    operacao: &str,
    texto: &str,
    caminhos_extra: &[String],
) -> bool {
    let op = operacao.trim().to_ascii_lowercase();
    match fluxo {
        EscopoFluxoFiltro::Ssh => match op.as_str() {
            "executar" | "tarefa_iniciar" | "" => detectar_portao2_privilegiado(texto),
            "sftp_escrever" => eh_caminho_sensivel_remoto(texto),
            _ => false,
        },
        EscopoFluxoFiltro::Sessao => match op.as_str() {
            "executar" | "" => detectar_portao2_privilegiado(texto),
            "editar" => {
                eh_caminho_sensivel_remoto(texto)
                    || caminhos_extra.iter().any(|c| eh_caminho_sensivel_remoto(c))
            }
            _ => false,
        },
        EscopoFluxoFiltro::Conector => false,
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/config/filtros-revisao
// ---------------------------------------------------------------------------

async fn ler_filtros(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ler_filtros_interno(&srv, &ident).await)
}

async fn ler_filtros_interno(srv: &Srv, ident: &Identidade) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    let cfg = carregar_config_filtros_pool(srv.banco.pool_nucleo()).await;
    let opcoes = coletar_opcoes_escopo(srv).await;
    let pode_editar = ator.humano() && ator.papel == Papel::Administrador;
    Ok(privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "versao": cfg.versao,
            "etag": cfg.etag(),
            "regras": cfg.regras,
            "opcoes": opcoes,
            "pode_editar": pode_editar,
        }),
    ))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/config/filtros-revisao
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPutFiltros {
    regras: Vec<RegraFiltroRevisao>,
    #[serde(default)]
    etag_base: Option<String>,
    #[serde(default)]
    desafio_nivel3_id: Option<String>,
}

async fn gravar_filtros(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(gravar_filtros_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn gravar_filtros_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> R {
    let (ator, _) = exigir_admin_pessoa(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_FILTROS)?;
    let req: CorpoPutFiltros = json_corpo(corpo)?;

    let atual = carregar_config_filtros_pool(srv.banco.pool_nucleo()).await;
    let agora = util::agora_unix();
    let validadas =
        normalizar_e_validar_lista(req.regras, agora, &atual.regras).map_err(recusa_para_erro)?;

    let exige_n3 = mudanca_exige_nivel3(&atual.regras, &validadas);
    if exige_n3 {
        exigir_nivel3_filtro(
            srv,
            &ator,
            cred,
            cab,
            req.desafio_nivel3_id.as_deref(),
            corpo,
        )
        .await?;
    }

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("filtros_revisao begin: {e}")))?;

    let atual_tx = carregar_config_tx(&mut tx).await?;
    if let Some(ref base) = req.etag_base {
        let base_t = base.trim();
        if !base_t.is_empty() && base_t != atual_tx.etag() {
            return Err(ErroApi::novo(
                409,
                "filtro.etag_divergente",
                "Os filtros foram alterados por outro administrador: recarregue antes de salvar.",
                false,
            ));
        }
    }
    // Se durante a corrida alguém mudou o estado de forma a exigir N3, garante fail-closed.
    if !exige_n3 && mudanca_exige_nivel3(&atual_tx.regras, &validadas) {
        return Err(ErroApi::novo(
            409,
            "filtro.etag_divergente",
            "Os filtros mudaram concorrentemente; recarregue e tente de novo.",
            false,
        ));
    }

    let novo = ConfigFiltrosRevisao {
        versao: atual_tx.versao.saturating_add(1),
        regras: validadas,
    };
    let json_txt = serde_json::to_string(&novo)
        .map_err(|e| ErroApi::interno(&format!("serializar filtros_revisao: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_FILTROS_REVISAO, &json_txt).await?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("filtros_revisao commit: {e}")))?;

    let qtd_priv = novo
        .regras
        .iter()
        .filter(|r| r.ativa && (r.permitir_privilegiado || r.permitir_fora_da_pasta))
        .count();
    srv.banco.auditar(json!({
        "tipo": "config.filtros_revisao.atualizado",
        "por": ator.pessoa,
        "versao": novo.versao,
        "total_regras": novo.regras.len(),
        "privilegiadas_ativas": qtd_priv,
        "exigiu_nivel3": exige_n3,
    }));

    Ok(privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "versao": novo.versao,
            "etag": novo.etag(),
            "regras": novo.regras,
        }),
    ))
}

// ---------------------------------------------------------------------------
// POST /api/v1/config/filtros-revisao/regras (atalho 1-clique do Por ti)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarRegra {
    regra: RegraFiltroRevisao,
    #[serde(default)]
    desafio_nivel3_id: Option<String>,
}

async fn criar_regra(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(criar_regra_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn criar_regra_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> R {
    let (ator, _) = exigir_admin_pessoa(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_REGRA_UNICA)?;
    let req: CorpoCriarRegra = json_corpo(corpo)?;

    let agora = util::agora_unix();
    let regra = normalizar_e_validar_regra(req.regra, agora, None).map_err(recusa_para_erro)?;
    let exige_n3 = regra.ativa && (regra.permitir_privilegiado || regra.permitir_fora_da_pasta);
    if exige_n3 {
        exigir_nivel3_filtro(
            srv,
            &ator,
            cred,
            cab,
            req.desafio_nivel3_id.as_deref(),
            corpo,
        )
        .await?;
    }

    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&format!("filtros_revisao criar begin: {e}")))?;

    let mut cfg = carregar_config_tx(&mut tx).await?;
    let assinatura = assinatura_funcional_regra(&regra);
    if let Some(existente) = cfg
        .regras
        .iter_mut()
        .find(|r| assinatura_funcional_regra(r) == assinatura)
    {
        if !existente.ativa && regra.ativa {
            existente.ativa = true;
            existente.atualizado_em = agora;
            let sal = existente.clone();
            cfg.versao = cfg.versao.saturating_add(1);
            let json_txt = serde_json::to_string(&cfg)
                .map_err(|e| ErroApi::interno(&format!("serializar filtros_revisao: {e}")))?;
            gravar_empresa_config_tx(&mut tx, CHAVE_FILTROS_REVISAO, &json_txt).await?;
            tx.commit()
                .await
                .map_err(|e| ErroApi::interno(&format!("filtros_revisao commit: {e}")))?;
            return Ok(privada(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "criada": false,
                    "reativada": true,
                    "regra": sal,
                    "versao": cfg.versao,
                    "etag": cfg.etag(),
                }),
            ));
        }
        let sal = existente.clone();
        tx.rollback().await.ok();
        return Ok(privada(
            StatusCode::OK,
            json!({
                "ok": true,
                "criada": false,
                "reativada": false,
                "regra": sal,
                "versao": cfg.versao,
                "etag": cfg.etag(),
            }),
        ));
    }

    if cfg.regras.len() >= MAX_REGRAS_FILTRO {
        return Err(ErroApi::novo(
            400,
            "filtro.limite_regras",
            &format!("Limite máximo de {MAX_REGRAS_FILTRO} regras de filtro atingido."),
            false,
        ));
    }
    if cfg.regras.iter().any(|r| r.id == regra.id) {
        return Err(ErroApi::novo(
            409,
            "filtro.id_duplicado",
            "Já existe uma regra com esse identificador.",
            false,
        ));
    }
    cfg.regras.push(regra.clone());
    cfg.versao = cfg.versao.saturating_add(1);
    let json_txt = serde_json::to_string(&cfg)
        .map_err(|e| ErroApi::interno(&format!("serializar filtros_revisao: {e}")))?;
    gravar_empresa_config_tx(&mut tx, CHAVE_FILTROS_REVISAO, &json_txt).await?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("filtros_revisao commit: {e}")))?;

    srv.banco.auditar(json!({
        "tipo": "config.filtros_revisao.regra_criada",
        "por": ator.pessoa,
        "regra_id": regra.id,
        "fluxo": regra.fluxo.as_str(),
        "alvo": regra.alvo,
        "funcionario_id": regra.funcionario_id,
        "modo": regra.modo.as_str(),
        "permitir_privilegiado": regra.permitir_privilegiado,
        "permitir_fora_da_pasta": regra.permitir_fora_da_pasta,
        "exigiu_nivel3": exige_n3,
    }));

    Ok(privada(
        StatusCode::CREATED,
        json!({
            "ok": true,
            "criada": true,
            "reativada": false,
            "regra": regra,
            "versao": cfg.versao,
            "etag": cfg.etag(),
        }),
    ))
}

// ---------------------------------------------------------------------------
// POST /api/v1/config/filtros-revisao/testar
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTestarFiltro {
    fluxo: EscopoFluxoFiltro,
    #[serde(default)]
    operacao: String,
    #[serde(default)]
    alvo: Option<String>,
    #[serde(default)]
    funcionario_id: Option<i64>,
    texto: String,
    #[serde(default)]
    fora_da_pasta: bool,
    #[serde(default)]
    regras: Option<Vec<RegraFiltroRevisao>>,
}

async fn testar_filtro(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(testar_filtro_interno(&srv, &ident, &cab, &corpo).await)
}

async fn testar_filtro_interno(srv: &Srv, ident: &Identidade, cab: &HeaderMap, corpo: &Bytes) -> R {
    let (ator, _) = exigir_ator(srv, ident)?;
    exigir_nao_so_apps(srv, &ator)?;
    exigir_acao(cab)?;
    corpo_limitado(corpo, TETO_CORPO_FILTROS)?;
    let req: CorpoTestarFiltro = json_corpo(corpo)?;

    let texto = req.texto.trim();
    if texto.is_empty() || texto.chars().count() > 4096 {
        return Err(ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "texto de teste deve ter entre 1 e 4096 caracteres.",
            false,
        ));
    }

    let regras = match req.regras {
        Some(lista) => {
            normalizar_e_validar_lista(lista, util::agora_unix(), &[]).map_err(recusa_para_erro)?
        }
        None => {
            carregar_config_filtros_pool(srv.banco.pool_nucleo())
                .await
                .regras
        }
    };

    // Em SSH, se o usuário informou slug ou id do servidor, resolve ambos os candidatos.
    let mut alvos_donos: Vec<String> = Vec::new();
    if let Some(ref a) = req.alvo {
        let a_t = a.trim();
        if !a_t.is_empty() {
            alvos_donos.push(a_t.to_owned());
            if req.fluxo == EscopoFluxoFiltro::Ssh
                && let Ok(Some((id, slug))) = sqlx::query_as::<_, (String, String)>(
                    "SELECT id, slug FROM servidores_ssh WHERE id = ?1 OR lower(slug) = lower(?1) LIMIT 1",
                )
                .bind(a_t)
                .fetch_optional(srv.banco.pool_nucleo())
                .await
            {
                if !alvos_donos.iter().any(|x| x == &id) {
                    alvos_donos.push(id);
                }
                if !alvos_donos.iter().any(|x| x.eq_ignore_ascii_case(&slug)) {
                    alvos_donos.push(slug);
                }
            }
        }
    }
    let alvos_ref: Vec<&str> = alvos_donos.iter().map(String::as_str).collect();
    let op = if req.operacao.trim().is_empty() {
        match req.fluxo {
            EscopoFluxoFiltro::Ssh => "executar",
            EscopoFluxoFiltro::Sessao => "executar",
            EscopoFluxoFiltro::Conector => "",
        }
    } else {
        req.operacao.trim()
    };
    let privilegiado = avaliar_privilegiado_entrada(req.fluxo, op, texto, &[]);
    let res = avaliar_filtro(
        &regras,
        &EntradaAvaliacaoFiltro {
            fluxo: req.fluxo,
            operacao: op,
            alvos: &alvos_ref,
            funcionario_id: req.funcionario_id,
            texto,
            privilegiado,
            fora_da_pasta: req.fora_da_pasta,
        },
    );

    let motivo = if res.dispensado {
        "Dispensado de revisão por regra de filtro."
    } else if res.bloqueado_fora_da_pasta {
        "Casou padrão, mas exige revisão porque envolve caminho fora da pasta da sessão."
    } else if res.bloqueado_portao2 {
        "Casou padrão, mas foi retido pelo Portão 2 (comando privilegiado/destrutivo exige regra marcada como privilegiada com Nível 3)."
    } else {
        "Nenhuma regra ativa casou: seguirá pedindo revisão."
    };

    Ok(privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "dispensado": res.dispensado,
            "privilegiado": privilegiado,
            "bloqueado_portao2": res.bloqueado_portao2,
            "bloqueado_fora_da_pasta": res.bloqueado_fora_da_pasta,
            "regra_casada": res.regra,
            "motivo": motivo,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Auto-aprovação de `permissao.pedida` de sessões locais (disparado em canal.rs)
// ---------------------------------------------------------------------------

/// Avalia um evento `permissao.pedida` recém-recebido de um nó e, caso alguma regra ativa de
/// `EscopoFluxoFiltro::Sessao` dispense a revisão (respeitando Portão 2 e `fora_da_pasta`),
/// envia `permissao.responder` (`permitir_uma_vez`) ao nó em segundo plano com trilha de auditoria.
#[doc(hidden)]
pub fn tentar_auto_aprovar_permissao_sessao(
    srv: Arc<Srv>,
    no: String,
    sessao: String,
    dados: Value,
) {
    // Pedidos de servidor SSH já têm fluxo próprio (S-24); troca de modo nunca se auto-aprova.
    if dados.get("origem").and_then(Value::as_str) == Some("servidor_ssh") {
        return;
    }
    let tipo = dados
        .get("tipo_ferramenta")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if tipo == "trocar_modo" {
        return;
    }
    let pedido = dados
        .get("pedido")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let turno = dados
        .get("turno")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let resumo = dados
        .get("resumo")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if pedido.is_empty() || turno.is_empty() || resumo.is_empty() {
        return;
    }
    // Só usa `permitir_uma_vez` (nunca `permitir_sempre`).
    let opcao_id = dados
        .get("opcoes")
        .and_then(Value::as_array)
        .and_then(|ops| {
            ops.iter().find_map(|o| {
                (o.get("tipo").and_then(Value::as_str) == Some("permitir_uma_vez"))
                    .then(|| o.get("opcao").and_then(Value::as_str).map(str::to_owned))
                    .flatten()
            })
        });
    let Some(opcao_id) = opcao_id else {
        return;
    };

    tokio::spawn(async move {
        let cfg = carregar_config_filtros_pool(srv.banco.pool_nucleo()).await;
        if !cfg
            .regras
            .iter()
            .any(|r| r.ativa && r.fluxo == EscopoFluxoFiltro::Sessao)
        {
            return;
        }
        // Confere se ainda está pendente (pode já ter sido encerrado pelo próprio motor no mesmo lote).
        let chave_perm = projecao::chave_permissao(&sessao, &pedido);
        let pendente = srv
            .banco
            .ler::<Value>(PERMISSOES, &chave_perm)
            .ok()
            .flatten()
            .is_some_and(|p| p.get("pendente").and_then(Value::as_bool) == Some(true));
        if !pendente {
            return;
        }

        let agente = srv
            .banco
            .ler::<Value>(SESSOES, &sessao)
            .ok()
            .flatten()
            .and_then(|s| s.get("agente").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        let funcionario_id: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT funcionario_id FROM conversas WHERE sessao = ?1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&sessao)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .ok()
        .flatten()
        .flatten()
        .filter(|&fid| fid > 0);

        let titulo = dados
            .get("titulo")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let conteudo_cru = dados
            .get("conteudo_cru")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let fora_da_pasta = dados
            .get("fora_da_pasta")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let caminhos: Vec<String> = dados
            .get("caminhos")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        c.as_str()
                            .or_else(|| c.get("caminho").and_then(Value::as_str))
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let texto = extrair_alvo_texto_permissao_sessao(&tipo, titulo, conteudo_cru, &caminhos);
        if texto.is_empty() {
            return;
        }
        let privilegiado =
            avaliar_privilegiado_entrada(EscopoFluxoFiltro::Sessao, &tipo, &texto, &caminhos);
        let alvos = [agente.as_str(), no.as_str()];
        let res = avaliar_filtro(
            &cfg.regras,
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Sessao,
                operacao: &tipo,
                alvos: &alvos,
                funcionario_id,
                texto: &texto,
                privilegiado,
                fora_da_pasta,
            },
        );
        let Some(regra) = res.regra.filter(|_| res.dispensado) else {
            return;
        };

        let chave_idem = match comandos::chave(
            &srv,
            "filtro_revisao",
            "permissao.responder",
            Some(&format!("fr:{sessao}:{pedido}")),
            &no,
            "permissao.responder",
        ) {
            Ok(k) => k,
            Err(_) => return,
        };
        let rotulo_regra = if regra.nome.is_empty() {
            regra.id.as_str()
        } else {
            regra.nome.as_str()
        };
        let payload = json!({
            "sessao": sessao,
            "turno": turno,
            "pedido": pedido,
            "resumo": resumo,
            "opcao": opcao_id,
            "quem": {
                "pessoa": "filtro_revisao",
                "nome": format!("Filtro ({rotulo_regra})"),
            },
        });
        let resultado = comandos::encaminhar(
            &srv,
            &no,
            "permissao.responder",
            payload,
            Some(chave_idem),
            Duration::from_secs(15),
        )
        .await;
        let texto_aud: String = texto.chars().take(240).collect();
        srv.banco.auditar(json!({
            "tipo": "permissao.auto_aprovada_filtro",
            "regra_id": regra.id,
            "regra_nome": regra.nome,
            "sessao": sessao,
            "no": no,
            "pedido": pedido,
            "tipo_ferramenta": tipo,
            "alvo_texto": texto_aud,
            "privilegiado": privilegiado,
            "fora_da_pasta": fora_da_pasta,
            "ok": resultado.is_ok(),
        }));
    });
}
