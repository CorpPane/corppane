//! M-rotas: `/api/v1/equipe/*` finas sobre o `ServicoEquipe`, no contrato que a tela N3B já usa
//! (snake_case, `Idempotency-Key`, `X-Nucleo-Acao`, `versao_base` com 409). Inclui a lista de
//! modelos do funcionário (M4) e a aplicação em massa pelo benchmark (M5), para a tela ter um
//! lugar só.
//!
//! As travas são as das `/api/orq/equipe/*` (administrador pessoa, identidade do domínio
//! resolvida, área e pasta da startup): o chamador vem de [`crate::nucleo::chamador_do_ator`].
//! Toda mutação: `X-Nucleo-Acao: 1`, `Idempotency-Key` obrigatória e `com_idempotencia`
//! (resumo = `sha256` do corpo cru, sem segredo). A saída do domínio (camelCase) sai em
//! snake_case ([`snake`]).
//!
//! | Método | Caminho | Entrada → saída |
//! |---|---|---|
//! | GET | `/api/v1/equipe/agentes` | → `{ok, agentes:[{id (slug), nome}]}` (compositor, `@colega`) |
//! | POST | `/api/v1/equipe/funcionarios` | ficha + `identificador` → 201 `{ok, funcionario}` |
//! | PATCH | `/api/v1/equipe/funcionarios/{id}` | ficha + `versao_base` → `{ok, funcionario}`; 409 com `detalhes.atual` |
//! | GET/PUT | `/api/v1/equipe/funcionarios/{id}/reserva` | `{itens:[{agente, modelo, esforco?}], versao_base?}` → `{ok, funcionario_id, reserva}` |
//! | POST | `/api/v1/equipe/funcionarios/{id}/reserva/recalcular` | `{perfil?, versao_base?}` → `{ok, funcionario_id, reserva}` |
//! | POST/PATCH | `/api/v1/equipe/setores[/{id}]` | `{nome, slug, descricao?, startup_id?}` → `{ok, setor}` |
//! | POST/PATCH | `/api/v1/equipe/projetos[/{id}]` | `{nome, slug, descricao?, pasta?, repos?, regras?}` → `{ok, projeto}` |
//! | PUT | `/api/v1/equipe/modelos` | `{perfil?, reserva_no_limite?, atualizacao_automatica?}` → `{ok, config}` |
//! | PUT | `/api/v1/equipe/modelos/{slug}` | `{fixar:{harness, modelo}}` ou `{soltar:true}` → `{ok, especialidade, benchmark}` |
//! | POST | `/api/v1/equipe/modelos/{slug}/proposta` | `{decisao: aplicar\|ignorar}` → `{ok, especialidade, benchmark}` |
//! | POST | `/api/v1/equipe/reservas/previa` | `{perfil?, especialidades?, funcionario_ids?, sobrescrever_manual?}` → `{ok, previa}` |
//! | POST | `/api/v1/equipe/reservas/aplicar` | `{previa_id}` → `{ok, aplicacao}`; 409 prévia vencida/usada/mexida |
//! | GET | `/api/v1/equipe/aplicacoes` | → `{ok, aplicacoes}` (só as de quem chama) |
//! | POST | `/api/v1/equipe/aplicacoes/{id}/desfazer` | → `{ok, aplicacao}`; 409 mexido depois |
//!
//! Campos da tela sem coluna no domínio (nada de coluna inventada):
//! - `projeto_id` → `startup_id` (a tela monta "projetos" de `startups`);
//! - `modo_padrao`: aceito só ausente, vazio ou `pergunta_sempre` (o padrão que a tela mostra
//!   quando o servidor não manda o campo); outro valor → 400 nomeando o campo. O domínio não guarda
//!   modo de permissão por funcionário (`nivel_aprovacao` é outra coisa);
//! - `modelo_catalogo_id`: 400 nomeando o campo (o domínio não guarda de que modelo pronto o
//!   funcionário veio; a tela já copia nome, cargo e instruções dele para a ficha);
//! - `perfil` `economia` → `custo_beneficio`; `esforco` `baixo`/`medio`/`alto` → `low`/`medium`/
//!   `high` (vazio: não muda);
//! - `aparencia` vai inteira ao domínio (`EntradaAparencia`: campo ausente mantém o gravado, `null`
//!   limpa o campo, valor troca; o domínio valida cada campo), sem filtrar campo aqui.

#![allow(clippy::result_large_err)]

use std::future::Future;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use nucleo_equipe::benchmarks::{
    EntradaBenchmarkManual, ItemReserva, OpcoesAgentes, PerfilBenchmark,
};
use nucleo_equipe::empresa::{
    EntradaAparencia, EntradaConfigEmpresa, EntradaFuncionario, EntradaSetor, EntradaStartup,
    MSG_VERSAO_DIVERGENTE,
};
use nucleo_equipe::reservas::{FiltroAplicacao, motivo_do_conflito};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value, json};
use sqlx::Row;

use crate::api::ErroApi;
use crate::i2_comum::{
    agora_ms, com_idempotencia, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia,
    exigir_humano, json_corpo,
};
use crate::nucleo::{ChamadorOrq, EstadoOrq, recusa_para_erro};
use crate::seguranca::Identidade;
use crate::{Srv, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco M-rotas de
/// `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/equipe/agentes"),
    ("POST", "/api/v1/equipe/funcionarios"),
    ("PATCH", "/api/v1/equipe/funcionarios/{id}"),
    ("GET", "/api/v1/equipe/funcionarios/{id}/reserva"),
    ("PUT", "/api/v1/equipe/funcionarios/{id}/reserva"),
    (
        "POST",
        "/api/v1/equipe/funcionarios/{id}/reserva/recalcular",
    ),
    ("POST", "/api/v1/equipe/setores"),
    ("PATCH", "/api/v1/equipe/setores/{id}"),
    ("POST", "/api/v1/equipe/projetos"),
    ("PATCH", "/api/v1/equipe/projetos/{id}"),
    ("PUT", "/api/v1/equipe/modelos"),
    ("PUT", "/api/v1/equipe/modelos/{slug}"),
    ("POST", "/api/v1/equipe/modelos/{slug}/proposta"),
    ("POST", "/api/v1/equipe/reservas/previa"),
    ("POST", "/api/v1/equipe/reservas/aplicar"),
    ("GET", "/api/v1/equipe/aplicacoes"),
    ("POST", "/api/v1/equipe/aplicacoes/{id}/desfazer"),
];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/equipe/agentes", get(listar_agentes))
        .route("/api/v1/equipe/funcionarios", post(criar_funcionario))
        .route(
            "/api/v1/equipe/funcionarios/{id}",
            patch(editar_funcionario),
        )
        .route(
            "/api/v1/equipe/funcionarios/{id}/reserva",
            get(ler_reserva).put(definir_reserva),
        )
        .route(
            "/api/v1/equipe/funcionarios/{id}/reserva/recalcular",
            post(recalcular_reserva),
        )
        .route("/api/v1/equipe/setores", post(criar_setor))
        .route("/api/v1/equipe/setores/{id}", patch(editar_setor))
        .route("/api/v1/equipe/projetos", post(criar_projeto))
        .route("/api/v1/equipe/projetos/{id}", patch(editar_projeto))
        .route("/api/v1/equipe/modelos", put(preferencias_modelos))
        .route("/api/v1/equipe/modelos/{slug}", put(fixar_modelo))
        .route(
            "/api/v1/equipe/modelos/{slug}/proposta",
            post(decidir_proposta),
        )
        .route("/api/v1/equipe/reservas/previa", post(previa_reservas))
        .route("/api/v1/equipe/reservas/aplicar", post(aplicar_previa))
        .route("/api/v1/equipe/aplicacoes", get(listar_aplicacoes))
        .route(
            "/api/v1/equipe/aplicacoes/{id}/desfazer",
            post(desfazer_aplicacao),
        )
}

/// Teto da lista de agentes citáveis.
const TETO_AGENTES: i64 = 500;

// ------------------------------------------------------------ apoio

/// Quem chama, com o estado e o chamador de `/api/orq` (as mesmas travas).
struct Ctx {
    st: EstadoOrq,
    ch: ChamadorOrq,
}

fn ctx_admin(srv: &Arc<Srv>, ident: &Identidade) -> Result<Ctx, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    let st = EstadoOrq {
        srv: Arc::clone(srv),
        nucleo: Arc::clone(nucleo),
    };
    let ch = crate::nucleo::chamador_do_ator(&st, ator)?;
    Ok(Ctx { st, ch })
}

/// Mutação de administrador: `X-Nucleo-Acao`, `Idempotency-Key` e `com_idempotencia`.
async fn mutar<F, Fut>(
    srv: &Arc<Srv>,
    ident: &Identidade,
    cab: &HeaderMap,
    corpo: &Bytes,
    metodo: &str,
    rota: &str,
    f: F,
) -> Result<Response, ErroApi>
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<Response, ErroApi>>,
{
    let ctx = ctx_admin(srv, ident)?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let resumo = util::sha256_hex(corpo);
    let pessoa = ctx.ch.pessoa_casca.clone();
    com_idempotencia(srv, &pessoa, metodo, rota, &chave, &resumo, || f(ctx)).await
}

/// Recusa do domínio no formato S-44, com código próprio para 404 e 409: a tela lê 404 com
/// `nao_encontrad`/`inexistente` no código como rota que falta (`ehFaltando`, n3b-base.js).
fn erro(r: Recusa) -> ErroApi {
    // : 409 das reservas com motivo da lista fechada (o texto vem sem o prefixo).
    if let Some((m, texto)) = motivo_do_conflito(&r) {
        return ErroApi::novo(r.status, "equipe.conflito", texto, false)
            .com_detalhes(json!({ "motivo": m, "atual": null }));
    }
    let codigo = match r.status {
        404 => "equipe.ausente",
        409 => "equipe.conflito",
        _ => return recusa_para_erro(r),
    };
    ErroApi::novo(r.status, codigo, &r.mensagem, false)
}

/// 409 de `PUT`/recalcular a reserva: `detalhes {motivo, atual}`, com `atual` = a reserva como
/// está no banco agora (para "Usar a do servidor").
async fn erro_reserva(ctx: &Ctx, id: i64, r: Recusa) -> ErroApi {
    let Some((m, texto)) = motivo_do_conflito(&r) else {
        return erro(r);
    };
    let atual = match ctx.st.nucleo.equipe.ler_reserva(id).await {
        Ok(e) => json_texto(&e).map(snake).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    ErroApi::novo(409, "equipe.conflito", texto, false)
        .com_detalhes(json!({ "motivo": m, "atual": atual }))
}

/// 409 de aplicar e desfazer: `detalhes {motivo, atual}`, com `atual` = a aplicação como está.
async fn erro_aplicacao(ctx: &Ctx, id: i64, r: Recusa) -> ErroApi {
    let Some((m, texto)) = motivo_do_conflito(&r) else {
        return erro(r);
    };
    let atual = match ctx.st.nucleo.equipe.ler_aplicacao(&ctx.ch.email, id).await {
        Ok(a) => json_texto(&a).map(snake).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    ErroApi::novo(409, "equipe.conflito", texto, false)
        .com_detalhes(json!({ "motivo": m, "atual": atual }))
}

fn invalido(campo: &str, msg: &str) -> ErroApi {
    ErroApi::novo(
        400,
        "contrato.campo_invalido",
        &format!("{campo}: {msg}"),
        false,
    )
    .com_detalhes(json!({ "campo": campo }))
}

fn nao_encontrado(msg: &str) -> ErroApi {
    ErroApi::novo(404, "equipe.ausente", msg, false)
}

/// camelCase → snake_case nas chaves (a saída do domínio é camelCase; o contrato v1, snake).
pub fn snake(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| (chave_snake(&k), snake(v)))
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(snake).collect()),
        outro => outro,
    }
}

fn chave_snake(k: &str) -> String {
    let mut s = String::with_capacity(k.len() + 4);
    for c in k.chars() {
        if c.is_ascii_uppercase() {
            s.push('_');
            s.push(c.to_ascii_lowercase());
        } else {
            s.push(c);
        }
    }
    s
}

fn resposta(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(snake(v))).into_response()
}

/// Campo presente (mesmo `null`) vira `Some`; ausente fica `None` (com `#[serde(default)]`).
fn presente<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

fn json_texto<T: serde::Serialize>(v: &T) -> Result<Value, ErroApi> {
    serde_json::to_value(v).map_err(|e| ErroApi::interno(&format!("equipe_v1: serializar: {e}")))
}

/// Perfil do contrato da tela (`economia` é o nome que ela mostra para custo-benefício).
fn perfil(s: &str) -> Result<PerfilBenchmark, ErroApi> {
    match s.trim() {
        "economia" | "custo_beneficio" => Ok(PerfilBenchmark::CustoBeneficio),
        "desempenho" => Ok(PerfilBenchmark::Desempenho),
        _ => Err(invalido(
            "perfil",
            "use desempenho, economia ou custo_beneficio.",
        )),
    }
}

/// `{id}` do caminho: o slug (a tela manda o slug) ou o id numérico da tabela.
async fn id_por_slug(srv: &Arc<Srv>, tabela: &str, chave: &str) -> Result<Option<i64>, ErroApi> {
    let sql = match tabela {
        "funcionarios" => "SELECT id FROM funcionarios WHERE slug = ?1",
        "setores" => "SELECT id FROM setores WHERE slug = ?1",
        "startups" => "SELECT id FROM startups WHERE slug = ?1",
        "equipe_aplicacoes" => return Ok(chave.trim().parse::<i64>().ok()),
        _ => return Ok(None),
    };
    let por_slug: Option<i64> = sqlx::query_scalar(sql)
        .bind(chave.trim())
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("equipe_v1: procurar {tabela}: {e}")))?;
    Ok(por_slug.or_else(|| chave.trim().parse::<i64>().ok()))
}

async fn id_ou_404(srv: &Arc<Srv>, tabela: &str, chave: &str, msg: &str) -> Result<i64, ErroApi> {
    id_por_slug(srv, tabela, chave)
        .await?
        .ok_or_else(|| nao_encontrado(msg))
}

/// `setor_id` / `projeto_id` da ficha: `null` tira, número ou slug põe.
async fn vinculo(
    srv: &Arc<Srv>,
    campo: &str,
    tabela: &str,
    v: Option<Value>,
) -> Result<Option<Option<i64>>, ErroApi> {
    let Some(v) = v else {
        return Ok(None);
    };
    let chave = match v {
        Value::Null => return Ok(Some(None)),
        Value::Number(n) => n.to_string(),
        Value::String(s) if s.trim().is_empty() => return Ok(Some(None)),
        Value::String(s) => s,
        _ => return Err(invalido(campo, "use número, slug ou null.")),
    };
    match id_por_slug(srv, tabela, &chave).await? {
        Some(id) => Ok(Some(Some(id))),
        None => Err(invalido(campo, "não encontrado.")),
    }
}

fn esforco(s: &str) -> Result<Option<String>, ErroApi> {
    let e = match s.trim() {
        "" => return Ok(None),
        "baixo" => "low",
        "medio" | "médio" => "medium",
        "alto" => "high",
        outro @ ("low" | "medium" | "high" | "xhigh" | "max") => outro,
        _ => return Err(invalido("esforco", "use baixo, medio ou alto.")),
    };
    Ok(Some(e.to_owned()))
}

// ------------------------------------------------------------ agentes citáveis

/// `GET /api/v1/equipe/agentes`: os funcionários ativos, para citar com `@` no compositor.
async fn listar_agentes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    exigir_humano(&srv, &ident)?;
    let linhas = sqlx::query(
        "SELECT slug, nome FROM funcionarios WHERE ativo = 1 ORDER BY nome, slug LIMIT ?1",
    )
    .bind(TETO_AGENTES)
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("equipe_v1: listar agentes: {e}")))?;
    let agentes: Vec<Value> = linhas
        .iter()
        .map(|l| {
            json!({
                "id": l.try_get::<String, _>("slug").unwrap_or_default(),
                "nome": l.try_get::<String, _>("nome").unwrap_or_default(),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "agentes": agentes }),
    ))
}

// ------------------------------------------------------------ funcionários

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoFuncionario {
    #[serde(default)]
    identificador: Option<String>,
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    cargo: Option<String>,
    #[serde(default, deserialize_with = "presente")]
    setor_id: Option<Value>,
    #[serde(default, deserialize_with = "presente")]
    projeto_id: Option<Value>,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    modelo: Option<String>,
    #[serde(default)]
    esforco: Option<String>,
    #[serde(default)]
    modo_padrao: Option<String>,
    #[serde(default)]
    instrucoes: Option<String>,
    #[serde(default, deserialize_with = "presente")]
    aparencia: Option<Value>,
    #[serde(default)]
    versao_base: Option<i64>,
    #[serde(default)]
    modelo_agente: Option<String>,
    #[serde(default, deserialize_with = "presente")]
    modelo_catalogo_id: Option<Value>,
}

/// A ficha da tela na entrada do domínio (ver o topo para os campos sem coluna).
async fn entrada_funcionario(
    srv: &Arc<Srv>,
    c: CorpoFuncionario,
) -> Result<EntradaFuncionario, ErroApi> {
    if c.modelo_catalogo_id.as_ref().is_some_and(|v| !v.is_null()) {
        return Err(invalido(
            "modelo_catalogo_id",
            "o servidor não guarda de que modelo pronto o funcionário veio; mande só os campos da ficha.",
        ));
    }
    if let Some(m) = c.modo_padrao.as_deref().map(str::trim)
        && !m.is_empty()
        && m != "pergunta_sempre"
    {
        return Err(invalido(
            "modo_padrao",
            "o servidor ainda não guarda modo de permissão por funcionário (só pergunta_sempre).",
        ));
    }
    let (modo_modelo, harness, modelo) = match (c.harness, c.modelo) {
        (None, None) => (None, None, None),
        (Some(h), Some(m)) if h.trim().is_empty() && m.trim().is_empty() => {
            (Some("benchmark".to_owned()), None, None)
        }
        (Some(h), Some(m)) if !h.trim().is_empty() && !m.trim().is_empty() => (
            Some("fixo".to_owned()),
            Some(h.trim().to_owned()),
            Some(m.trim().to_owned()),
        ),
        _ => {
            return Err(invalido(
                "harness",
                "harness e modelo vão juntos (os dois vazios: o roteador escolhe).",
            ));
        }
    };
    let esforco = match c.esforco.as_deref() {
        Some(e) => esforco(e)?,
        None => None,
    };
    let aparencia = match c.aparencia {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => Some(Some(
            serde_json::from_value::<EntradaAparencia>(v)
                .map_err(|e| invalido("aparencia", &e.to_string()))?,
        )),
    };
    let modelo_agente = c
        .modelo_agente
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok(EntradaFuncionario {
        slug: c
            .identificador
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        nome: c
            .nome
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        cargo: c.cargo,
        setor_id: vinculo(srv, "setor_id", "setores", c.setor_id).await?,
        startup_id: vinculo(srv, "projeto_id", "startups", c.projeto_id).await?,
        modo_modelo,
        harness,
        modelo,
        esforco,
        instrucoes: c.instrucoes,
        aparencia,
        modelo_agente,
        ..EntradaFuncionario::default()
    })
}

/// `POST /api/v1/equipe/funcionarios`.
async fn criar_funcionario(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoFuncionario = json_corpo(&corpo)?;
    let modelo_id = c
        .modelo_agente
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if modelo_id.is_none()
        && c.identificador
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(invalido("identificador", "obrigatório."));
    }
    let srv2 = Arc::clone(&srv);
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        "/api/v1/equipe/funcionarios",
        |ctx| async move {
            let sem_overrides = c
                .identificador
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                && c.nome.is_none()
                && c.cargo.is_none()
                && c.setor_id.is_none()
                && c.projeto_id.is_none()
                && c.harness.is_none()
                && c.modelo.is_none()
                && c.esforco.is_none()
                && c.modo_padrao.is_none()
                && c.instrucoes.is_none()
                && c.aparencia.is_none();
            if let (Some(mid), true) = (modelo_id.as_deref(), sem_overrides) {
                if c.modelo_catalogo_id.as_ref().is_some_and(|v| !v.is_null()) {
                    return Err(invalido(
                        "modelo_catalogo_id",
                        "o servidor não guarda de que modelo pronto o funcionário veio; mande só os campos da ficha.",
                    ));
                }
                let (f, criado) = ctx
                    .st
                    .nucleo
                    .equipe
                    .garantir_agente_dedicado(
                        &ctx.ch.como_pessoa_equipe(),
                        mid,
                        &OpcoesAgentes::default(),
                        agora_ms(),
                    )
                    .await
                    .map_err(erro)?;
                let st = if criado {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                return Ok(resposta(
                    st,
                    json!({ "ok": true, "criado": criado, "funcionario": json_texto(&f)? }),
                ));
            }
            let ent = entrada_funcionario(&srv2, c).await?;
            let f = ctx
                .st
                .nucleo
                .equipe
                .salvar_funcionario(
                    &ctx.ch.como_pessoa_equipe(),
                    &ent,
                    &OpcoesAgentes::default(),
                    agora_ms(),
                )
                .await
                .map_err(erro)?;
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "funcionario": json_texto(&f)? }),
            ))
        },
    )
    .await
}

/// `PATCH /api/v1/equipe/funcionarios/{id}`: `versao_base` diferente da atual → 409 com a ficha do
/// servidor em `detalhes.atual` (a tela mantém o que se digitou).
async fn editar_funcionario(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoFuncionario = json_corpo(&corpo)?;
    if c.identificador.is_some() {
        return Err(invalido("identificador", "não muda depois de criado."));
    }
    if c.modelo_agente
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(invalido(
            "modelo_agente",
            "modelo_agente só se aplica na criação.",
        ));
    }
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/funcionarios/{chave}");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "PATCH",
        &rota,
        |ctx| async move {
            let id =
                id_ou_404(&srv2, "funcionarios", &chave, "Funcionário não encontrado.").await?;
            let eq = &ctx.st.nucleo.equipe;
            let versao_base = c.versao_base;
            let mut ent = entrada_funcionario(&srv2, c).await?;
            ent.id = Some(id);
            // Gravação condicionada (UPDATE ... AND atualizado_em = versao_base): 0 linhas → 409
            // com a ficha que está no banco agora.
            let f = match eq
                .salvar_funcionario_na_versao(
                    &ctx.ch.como_pessoa_equipe(),
                    &ent,
                    &OpcoesAgentes::default(),
                    agora_ms(),
                    versao_base,
                )
                .await
            {
                Ok(f) => f,
                Err(r) if r.status == 409 && r.mensagem == MSG_VERSAO_DIVERGENTE => {
                    let atual = eq.ler_funcionario(id).await.map_err(erro)?;
                    return Err(ErroApi::novo(
                        409,
                        "equipe.versao_divergente",
                        MSG_VERSAO_DIVERGENTE,
                        false,
                    )
                    .com_detalhes(json!({ "atual": snake(json_texto(&atual)?) })));
                }
                Err(r) => return Err(erro(r)),
            };
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "funcionario": json_texto(&f)? }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ M4: lista de modelos

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoReserva {
    #[serde(default)]
    itens: Vec<ItemReserva>,
    #[serde(default)]
    versao_base: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRecalcular {
    #[serde(default)]
    perfil: Option<String>,
    #[serde(default)]
    versao_base: Option<i64>,
}

async fn conta_de(ctx: &Ctx) -> Result<nucleo_equipe::benchmarks::ContaDaPessoa, ErroApi> {
    crate::reserva_modelos::conta_da_pessoa(ctx.st.nucleo.pool_nucleo(), &ctx.ch.pessoa_casca, None)
        .await
        .map_err(erro)
}

/// `GET /api/v1/equipe/funcionarios/{id}/reserva`.
async fn ler_reserva(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
) -> Result<Response, ErroApi> {
    let ctx = ctx_admin(&srv, &ident)?;
    let id = id_ou_404(&srv, "funcionarios", &chave, "Funcionário não encontrado.").await?;
    let e = ctx.st.nucleo.equipe.ler_reserva(id).await.map_err(erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "funcionario_id": id, "reserva": json_texto(&e)? }),
    ))
}

/// `PUT /api/v1/equipe/funcionarios/{id}/reserva`: a lista à mão (vazia: volta ao benchmark).
async fn definir_reserva(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoReserva = json_corpo(&corpo)?;
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/funcionarios/{chave}/reserva");
    mutar(&srv, &ident, &cab, &corpo, "PUT", &rota, |ctx| async move {
        let id = id_ou_404(&srv2, "funcionarios", &chave, "Funcionário não encontrado.").await?;
        let conta = conta_de(&ctx).await?;
        let r = ctx
            .st
            .nucleo
            .equipe
            .definir_reserva(
                &ctx.ch.como_pessoa_equipe(),
                id,
                &c.itens,
                c.versao_base,
                &conta,
                agora_ms(),
            )
            .await;
        let e = match r {
            Ok(e) => e,
            Err(r) => return Err(erro_reserva(&ctx, id, r).await),
        };
        Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "funcionario_id": id, "reserva": json_texto(&e)? }),
        ))
    })
    .await
}

/// `POST /api/v1/equipe/funcionarios/{id}/reserva/recalcular`: "Recalcular pelo benchmark".
async fn recalcular_reserva(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoRecalcular = json_corpo(&corpo)?;
    let p = c.perfil.as_deref().map(perfil).transpose()?;
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/funcionarios/{chave}/reserva/recalcular");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        &rota,
        |ctx| async move {
            let id =
                id_ou_404(&srv2, "funcionarios", &chave, "Funcionário não encontrado.").await?;
            let conta = conta_de(&ctx).await?;
            let r = ctx
                .st
                .nucleo
                .equipe
                .recalcular_reserva(
                    &ctx.ch.como_pessoa_equipe(),
                    id,
                    p,
                    c.versao_base,
                    &conta,
                    agora_ms(),
                )
                .await;
            let e = match r {
                Ok(e) => e,
                Err(r) => return Err(erro_reserva(&ctx, id, r).await),
            };
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "funcionario_id": id, "reserva": json_texto(&e)? }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ setores e projetos

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSetor {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    #[serde(default, deserialize_with = "presente")]
    startup_id: Option<Value>,
}

async fn salvar_setor(
    srv: &Arc<Srv>,
    ctx: Ctx,
    id: Option<i64>,
    c: CorpoSetor,
    status: StatusCode,
) -> Result<Response, ErroApi> {
    let ent = EntradaSetor {
        id,
        startup_id: vinculo(srv, "startup_id", "startups", c.startup_id).await?,
        slug: c.slug.map(|s| s.trim().to_owned()),
        nome: c.nome.map(|s| s.trim().to_owned()),
        descricao: c.descricao,
        ..EntradaSetor::default()
    };
    let s = ctx
        .st
        .nucleo
        .equipe
        .salvar_setor(&ctx.ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(erro)?;
    Ok(resposta(
        status,
        json!({ "ok": true, "setor": json_texto(&s)? }),
    ))
}

/// `POST /api/v1/equipe/setores`.
async fn criar_setor(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoSetor = json_corpo(&corpo)?;
    let srv2 = Arc::clone(&srv);
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        "/api/v1/equipe/setores",
        |ctx| async move { salvar_setor(&srv2, ctx, None, c, StatusCode::CREATED).await },
    )
    .await
}

/// `PATCH /api/v1/equipe/setores/{id}`.
async fn editar_setor(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoSetor = json_corpo(&corpo)?;
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/setores/{chave}");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "PATCH",
        &rota,
        |ctx| async move {
            let id = id_ou_404(&srv2, "setores", &chave, "Setor não encontrado.").await?;
            salvar_setor(&srv2, ctx, Some(id), c, StatusCode::OK).await
        },
    )
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoProjeto {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    #[serde(default)]
    pasta: Option<String>,
    #[serde(default)]
    repos: Option<Vec<String>>,
    #[serde(default)]
    regras: Option<String>,
}

/// O projeto (startup) como está, para a edição parcial não apagar o que a tela não mandou.
async fn startup_atual(srv: &Arc<Srv>, id: i64) -> Result<EntradaStartup, ErroApi> {
    let l = sqlx::query(
        "SELECT slug, nome, descricao, area_trabalho, cwd_padrao, repos, cor, regras, \
                subida_auto, ativa FROM startups WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("equipe_v1: ler projeto: {e}")))?
    .ok_or_else(|| nao_encontrado("Projeto não encontrado."))?;
    let txt = |k: &str| l.try_get::<String, _>(k).unwrap_or_default();
    Ok(EntradaStartup {
        id: Some(id),
        slug: txt("slug"),
        nome: txt("nome"),
        descricao: txt("descricao"),
        area_trabalho: txt("area_trabalho"),
        cwd_padrao: txt("cwd_padrao"),
        repos: serde_json::from_str(&txt("repos")).unwrap_or_default(),
        cor: Some(txt("cor")),
        regras: txt("regras"),
        subida_auto: txt("subida_auto"),
        ativa: Some(l.try_get::<i64, _>("ativa").unwrap_or(1) != 0),
    })
}

async fn salvar_projeto(
    ctx: Ctx,
    mut ent: EntradaStartup,
    c: CorpoProjeto,
    status: StatusCode,
) -> Result<Response, ErroApi> {
    if let Some(v) = c.nome {
        ent.nome = v.trim().to_owned();
    }
    if let Some(v) = c.slug {
        ent.slug = v.trim().to_owned();
    }
    if let Some(v) = c.descricao {
        ent.descricao = v;
    }
    if let Some(v) = c.pasta {
        ent.cwd_padrao = v.trim().to_owned();
    }
    if let Some(v) = c.repos {
        ent.repos = v;
    }
    if let Some(v) = c.regras {
        ent.regras = v;
    }
    crate::nucleo::rotas_api::conferir_area_da_startup(&ctx.st, &ctx.ch, &ent).await?;
    let s = ctx
        .st
        .nucleo
        .equipe
        .salvar_startup(&ctx.ch.como_pessoa_equipe(), &ent, agora_ms())
        .await
        .map_err(erro)?;
    Ok(resposta(
        status,
        json!({ "ok": true, "projeto": json_texto(&s)? }),
    ))
}

/// `POST /api/v1/equipe/projetos` (no domínio, uma startup).
async fn criar_projeto(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoProjeto = json_corpo(&corpo)?;
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        "/api/v1/equipe/projetos",
        |ctx| async move {
            salvar_projeto(ctx, EntradaStartup::default(), c, StatusCode::CREATED).await
        },
    )
    .await
}

/// `PATCH /api/v1/equipe/projetos/{id}`.
async fn editar_projeto(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoProjeto = json_corpo(&corpo)?;
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/projetos/{chave}");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "PATCH",
        &rota,
        |ctx| async move {
            let id = id_ou_404(&srv2, "startups", &chave, "Projeto não encontrado.").await?;
            let ent = startup_atual(&srv2, id).await?;
            salvar_projeto(ctx, ent, c, StatusCode::OK).await
        },
    )
    .await
}

// ------------------------------------------------------------ modelos (preferências)

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPreferencias {
    #[serde(default)]
    perfil: Option<String>,
    #[serde(default)]
    reserva_no_limite: Option<bool>,
    #[serde(default)]
    atualizacao_automatica: Option<bool>,
}

/// `PUT /api/v1/equipe/modelos`: perfil global, reserva automática no limite e troca automática pela medição.
async fn preferencias_modelos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoPreferencias = json_corpo(&corpo)?;
    let ent = EntradaConfigEmpresa {
        perfil_benchmark: c.perfil.as_deref().map(perfil).transpose()?,
        troca_no_limite: c.reserva_no_limite,
        troca_automatica_benchmark: c.atualizacao_automatica,
        ..EntradaConfigEmpresa::default()
    };
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "PUT",
        "/api/v1/equipe/modelos",
        |ctx| async move {
            let cfg = ctx
                .st
                .nucleo
                .equipe
                .configurar_empresa(&ctx.ch.como_pessoa_equipe(), &ent, agora_ms())
                .await
                .map_err(erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "config": json_texto(&cfg)? }),
            ))
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixar {
    harness: String,
    modelo: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoFixar {
    #[serde(default)]
    fixar: Option<Fixar>,
    #[serde(default)]
    soltar: bool,
}

/// `PUT /api/v1/equipe/modelos/{slug}`: `fixar` põe o modelo em 1º na especialidade; `soltar`
/// volta ao ranking medido embarcado.
async fn fixar_modelo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(esp): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoFixar = json_corpo(&corpo)?;
    let ent = match (c.fixar, c.soltar) {
        (Some(f), false) => EntradaBenchmarkManual {
            harness: Some(f.harness),
            modelo: Some(f.modelo),
            promover: true,
            ..EntradaBenchmarkManual::default()
        },
        (None, true) => EntradaBenchmarkManual {
            restaurar: true,
            ..EntradaBenchmarkManual::default()
        },
        _ => return Err(invalido("fixar", "mande fixar ou soltar (um dos dois).")),
    };
    let rota = format!("/api/v1/equipe/modelos/{esp}");
    mutar(&srv, &ident, &cab, &corpo, "PUT", &rota, |ctx| async move {
        let b = ctx
            .st
            .nucleo
            .equipe
            .definir_benchmark_manual(
                &ctx.ch.como_pessoa_equipe(),
                &esp,
                &ent,
                &OpcoesAgentes::default(),
                agora_ms(),
            )
            .await
            .map_err(erro)?;
        Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "especialidade": esp, "benchmark": json_texto(&b)? }),
        ))
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoProposta {
    decisao: String,
}

/// `POST /api/v1/equipe/modelos/{slug}/proposta`: aplicar ou ignorar a proposta da medição.
async fn decidir_proposta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(esp): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoProposta = json_corpo(&corpo)?;
    let aceitar = match c.decisao.trim() {
        "aplicar" => true,
        "ignorar" => false,
        _ => return Err(invalido("decisao", "use aplicar ou ignorar.")),
    };
    let rota = format!("/api/v1/equipe/modelos/{esp}/proposta");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        &rota,
        |ctx| async move {
            let b = ctx
                .st
                .nucleo
                .equipe
                .resolver_proposta_benchmark(
                    &ctx.ch.como_pessoa_equipe(),
                    &esp,
                    aceitar,
                    agora_ms(),
                )
                .await
                .map_err(erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "especialidade": esp, "benchmark": json_texto(&b)? }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ M5: aplicação em massa

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPrevia {
    #[serde(default)]
    perfil: Option<String>,
    #[serde(default)]
    especialidades: Vec<String>,
    #[serde(default)]
    funcionario_ids: Vec<i64>,
    /// : id ou slug de cada setor.
    #[serde(default)]
    setor_ids: Vec<Value>,
    /// : id ou slug de cada projeto (startup).
    #[serde(default)]
    projeto_ids: Vec<Value>,
    #[serde(default)]
    sobrescrever_manual: bool,
}

/// Lista de ids ou slugs → ids (`400` nomeando o campo se algum não existe).
async fn ids_de(
    srv: &Arc<Srv>,
    campo: &str,
    tabela: &str,
    lista: Vec<Value>,
) -> Result<Vec<i64>, ErroApi> {
    let mut out = Vec::with_capacity(lista.len());
    for v in lista {
        match vinculo(srv, campo, tabela, Some(v)).await? {
            Some(Some(id)) => out.push(id),
            _ => return Err(invalido(campo, "use ids ou slugs, sem null.")),
        }
    }
    Ok(out)
}

/// `POST /api/v1/equipe/reservas/previa`: o que cada funcionário do filtro ganharia (nada gravado
/// nele); a prévia vale 10 minutos e só quem a fez aplica.
async fn previa_reservas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoPrevia = json_corpo(&corpo)?;
    let p = c.perfil.as_deref().map(perfil).transpose()?;
    let srv2 = Arc::clone(&srv);
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        "/api/v1/equipe/reservas/previa",
        |ctx| async move {
            // Slugs resolvidos depois da trava de administrador (não revela o que existe).
            let filtro = FiltroAplicacao {
                perfil: p,
                especialidades: c.especialidades,
                funcionario_ids: c.funcionario_ids,
                setor_ids: ids_de(&srv2, "setor_ids", "setores", c.setor_ids).await?,
                projeto_ids: ids_de(&srv2, "projeto_ids", "startups", c.projeto_ids).await?,
                sobrescrever_manual: c.sobrescrever_manual,
            };
            let conta = conta_de(&ctx).await?;
            let ap = ctx
                .st
                .nucleo
                .equipe
                .previa_reservas(&ctx.ch.como_pessoa_equipe(), &filtro, &conta, agora_ms())
                .await
                .map_err(erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "previa": json_texto(&ap)? }),
            ))
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAplicar {
    previa_id: i64,
}

/// `POST /api/v1/equipe/reservas/aplicar`: numa transação; prévia vencida, usada ou com
/// funcionário mexido depois → 409; de outra pessoa → 404.
async fn aplicar_previa(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let c: CorpoAplicar = json_corpo(&corpo)?;
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        "/api/v1/equipe/reservas/aplicar",
        |ctx| async move {
            let r = ctx
                .st
                .nucleo
                .equipe
                .aplicar_previa(&ctx.ch.como_pessoa_equipe(), c.previa_id, agora_ms())
                .await;
            let ap = match r {
                Ok(ap) => ap,
                Err(r) => return Err(erro_aplicacao(&ctx, c.previa_id, r).await),
            };
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "aplicacao": json_texto(&ap)? }),
            ))
        },
    )
    .await
}

/// `GET /api/v1/equipe/aplicacoes`: as aplicações de todos os administradores (com `dono_nome`
/// e `desfeita_por`) e as prévias de quem chama.
async fn listar_aplicacoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let ctx = ctx_admin(&srv, &ident)?;
    let lista = ctx
        .st
        .nucleo
        .equipe
        .listar_aplicacoes(&ctx.ch.email)
        .await
        .map_err(erro)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "aplicacoes": json_texto(&lista)? }),
    ))
}

/// `POST /api/v1/equipe/aplicacoes/{id}/desfazer`: qualquer administrador; 409 se um
/// funcionário mudou depois.
async fn desfazer_aplicacao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxPath(chave): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let srv2 = Arc::clone(&srv);
    let rota = format!("/api/v1/equipe/aplicacoes/{chave}/desfazer");
    mutar(
        &srv,
        &ident,
        &cab,
        &corpo,
        "POST",
        &rota,
        |ctx| async move {
            let id = id_ou_404(
                &srv2,
                "equipe_aplicacoes",
                &chave,
                "Aplicação não encontrada.",
            )
            .await?;
            let r = ctx
                .st
                .nucleo
                .equipe
                .desfazer_aplicacao(&ctx.ch.como_pessoa_equipe(), id, agora_ms())
                .await;
            let ap = match r {
                Ok(ap) => ap,
                Err(r) => return Err(erro_aplicacao(&ctx, id, r).await),
            };
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "aplicacao": json_texto(&ap)? }),
            ))
        },
    )
    .await
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn snake_troca_so_as_chaves() {
        let v = snake(
            json!({"modoModelo": "fixo", "lista": [{"aplicacaoId": 1, "perfil": "custoBeneficio"}]}),
        );
        assert_eq!(
            v,
            json!({"modo_modelo": "fixo", "lista": [{"aplicacao_id": 1, "perfil": "custoBeneficio"}]})
        );
    }

    #[test]
    fn rotas_da_fatia_estao_em_api_v1() {
        for r in ROTAS {
            assert!(crate::api_v1::ROTAS.contains(r), "{r:?}");
        }
    }

    #[test]
    fn esforco_e_perfil_da_tela() {
        assert_eq!(esforco("medio").ok().flatten().as_deref(), Some("medium"));
        assert_eq!(esforco("").ok().flatten(), None);
        assert!(esforco("turbo").is_err());
        assert_eq!(
            perfil("economia").ok(),
            Some(PerfilBenchmark::CustoBeneficio)
        );
        assert!(perfil("barato").is_err());
    }
}
