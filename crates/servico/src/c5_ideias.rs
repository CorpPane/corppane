//! Rotas HTTP `/api/v1/ideias/*`: Ideias, Rotinas Prontas e Brainstorming Personalizado
//! (/ Dúvida).
//!
//! - Catálogo de fábrica 100% embarcado (`D6`, 40 ideias PT-BR: 26 `empresa` + 14 `pessoal`).
//! - Isolamento estrito: `pessoal` visível/mutável só pelo titular (`404` sem oráculo para
//!   terceiros); `empresa` vinculado à `area_id`; `so_apps` e `tipo_ator == servico` recebem `403`.
//! - Trava humana absoluta (`A4` / `S-24`): instalar ou fazer brainstorming nunca envia pedido,
//!   liga rotina nem dispara ação externa sem revisão e clique humano explícito.
//! - Mutações exigem `X-Nucleo-Acao: 1`, suportam `Idempotency-Key` e emitem `ideia.alterada` /
//!   `ideia.brainstorming` no SSE (`/api/v1/fluxo`) + `eventos_outbox` (`cutucar_dreno`).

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

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use nucleo_arquivos_eventos::c5::ideias::{
    DestinoVinculoIdeia, EsferaBrainstorming, EsferaIdeia, EstadoIdeia, FiltroIdeias, OrigemIdeia,
    PedidoAtualizarIdeia, PedidoCriarIdeia, PedidoInstalarIdeia, PedidoVincularIdeia, TipoIdeia,
    buscar_ideia_fabrica, eh_id_ideia_fabrica, montar_prompt_brainstorming,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::NOS;
use crate::c5_conteudo::{
    Quem, bool_param, enum_param, etag_do_pedido, id_do_caminho, idem_fim, idem_inicio, quem,
    resposta, texto_param,
};
use crate::canal::No;
use crate::i2_comum::{agora_ms, erro_c5, exigir_acao, json_corpo};
use crate::i2_manutencao::cutucar_dreno;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Rotas `/api/v1/ideias/*` (método, caminho no formato OpenAPI).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/ideias"),
    ("POST", "/api/v1/ideias"),
    ("GET", "/api/v1/ideias/brainstorming/rodadas"),
    ("POST", "/api/v1/ideias/brainstorming"),
    ("GET", "/api/v1/ideias/{id}"),
    ("PATCH", "/api/v1/ideias/{id}"),
    ("DELETE", "/api/v1/ideias/{id}"),
    ("POST", "/api/v1/ideias/{id}/instalar"),
    ("POST", "/api/v1/ideias/{id}/desinstalar"),
    ("POST", "/api/v1/ideias/{id}/dispensar"),
    ("POST", "/api/v1/ideias/{id}/restaurar"),
    ("POST", "/api/v1/ideias/{id}/vincular"),
    ("DELETE", "/api/v1/ideias/{id}/vincular"),
];

/// Nenhuma rota de Ideias é pública: todas exigem login humano.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/ideias", get(listar_ideias).post(criar_ideia))
        .route(
            "/api/v1/ideias/brainstorming/rodadas",
            get(listar_rodadas_brainstorming),
        )
        .route("/api/v1/ideias/brainstorming", post(iniciar_brainstorming))
        .route(
            "/api/v1/ideias/{id}",
            get(obter_ideia)
                .patch(atualizar_ideia)
                .delete(remover_ideia),
        )
        .route("/api/v1/ideias/{id}/instalar", post(instalar_ideia))
        .route("/api/v1/ideias/{id}/desinstalar", post(desinstalar_ideia))
        .route("/api/v1/ideias/{id}/dispensar", post(dispensar_ideia))
        .route("/api/v1/ideias/{id}/restaurar", post(restaurar_ideia))
        .route(
            "/api/v1/ideias/{id}/vincular",
            post(vincular_ideia).delete(desvincular_ideia),
        )
}

fn ideia_nao_encontrada() -> ErroApi {
    ErroApi::novo(404, "ideias.nao_encontrada", "Ideia não encontrada.", false)
}

/// Emite aviso em tempo real no canal SSE (`/api/v1/fluxo`, filtrado por `aviso_visivel` que
/// bloqueia `so_apps` e `servico`) e acorda o dreno central do `eventos_outbox`.
pub(crate) fn emitir_sse_ideia(
    srv: &Srv,
    nome: &str,
    esfera: EsferaIdeia,
    area_id: Option<&str>,
    pessoa: &str,
    dados: Value,
) {
    let publico = match esfera {
        EsferaIdeia::Pessoal => crate::Publico::Pessoa(pessoa.to_owned()),
        EsferaIdeia::Empresa => match area_id.filter(|a| !a.is_empty()) {
            Some(a) => crate::Publico::Area {
                area: a.to_owned(),
                pessoa: None,
            },
            None => crate::Publico::Pessoa(pessoa.to_owned()),
        },
    };
    let _ = srv.avisos.send(crate::Aviso {
        seq_global: None,
        nome: nome.to_owned(),
        dados,
        publico,
    });
    cutucar_dreno(srv);
}

/// Resolve o `Quem` com área explícita ou, quando `area` foi omitida e `resolver_ativa` é `true`,
/// tenta obter a área ativa efetiva do ator após validar que a conta não é `so_apps`.
async fn quem_com_area_efetiva<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    area_explicita: Option<&str>,
    resolver_ativa: bool,
    escrita: bool,
) -> Result<(Quem<'a>, Option<String>), ErroApi> {
    if let Some(a) = area_explicita {
        let q = quem(srv, ident, cred, cab, Some(a), escrita).await?;
        return Ok((q, Some(a.to_owned())));
    }
    let q0 = quem(srv, ident, cred, cab, None, escrita).await?;
    if !resolver_ativa {
        return Ok((q0, None));
    }
    if matches!(
        q0.ctx.escopo_acesso,
        nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta::SoApps
    ) {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Contas somente apps não têm acesso à área de Ideias.",
            false,
        ));
    }
    let ativa = q0
        .nucleo
        .areas_srv
        .area_ativa_efetiva(&q0.ator)
        .await
        .ok()
        .map(|(id, _)| id);
    match ativa {
        Some(a) => match quem(srv, ident, cred, cab, Some(&a), escrita).await {
            Ok(q1) => Ok((q1, Some(a))),
            Err(_) if !escrita => Ok((q0, None)),
            Err(e) => Err(e),
        },
        None => Ok((q0, None)),
    }
}

fn eh_fabrica_empresa(id: &str) -> bool {
    eh_id_ideia_fabrica(id)
        && buscar_ideia_fabrica(id)
            .ok()
            .flatten()
            .is_some_and(|f| f.esfera == EsferaIdeia::Empresa)
}

fn json_corpo_ou_vazio<T: serde::de::DeserializeOwned + Default>(
    corpo: &Bytes,
) -> Result<T, ErroApi> {
    if corpo.is_empty() || corpo.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    json_corpo(corpo)
}

fn parse_esfera_filtro(qs: &HashMap<String, String>) -> Result<Option<EsferaIdeia>, ErroApi> {
    match texto_param(qs, "esfera") {
        None | Some("todas") | Some("ambas") => Ok(None),
        Some("empresa") => Ok(Some(EsferaIdeia::Empresa)),
        Some("pessoal") => Ok(Some(EsferaIdeia::Pessoal)),
        Some(_) => Err(ErroApi::invalido("Parâmetro 'esfera' inválido.")),
    }
}

// ------------------------------------------------------------ GET /api/v1/ideias

async fn listar_ideias(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let esfera = parse_esfera_filtro(&qs)?;
    let tipo: Option<TipoIdeia> = enum_param(&qs, "tipo")?;
    let origem: Option<OrigemIdeia> = enum_param(&qs, "origem")?;
    let estado: Option<EstadoIdeia> = enum_param(&qs, "estado")?;
    let incluir_dispensadas = bool_param(&qs, "incluir_dispensadas")?.unwrap_or(false)
        || estado == Some(EstadoIdeia::Dispensada);
    let limite = match texto_param(&qs, "limite") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=200).contains(&n) => Some(n),
            _ => {
                return Err(ErroApi::invalido(
                    "Parâmetro 'limite' deve estar entre 1 e 200.",
                ));
            }
        },
    };
    let area_param = texto_param(&qs, "area");
    let resolver_ativa = area_param.is_none() && esfera != Some(EsferaIdeia::Pessoal);
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_param, resolver_ativa, false).await?;

    let filtro = FiltroIdeias {
        esfera,
        tipo,
        categoria: texto_param(&qs, "categoria").map(str::to_owned),
        origem,
        estado,
        incluir_dispensadas,
        area_id: area_efetiva,
        rodada_id: texto_param(&qs, "rodada_id").map(str::to_owned),
        q: texto_param(&qs, "q").map(str::to_owned),
        cursor: texto_param(&qs, "cursor").map(str::to_owned),
        limite,
    };

    let resp = q
        .nucleo
        .c5
        .listar_ideias(&q.ctx, &q.ator.pessoa, &filtro)
        .await
        .map_err(erro_c5)?;

    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "versao_catalogo": resp.versao_catalogo,
            "area": resp.area,
            "categorias": resp.categorias,
            "contadores": resp.contadores,
            "itens": resp.itens,
            "ultima_rodada": resp.ultima_rodada,
            "proximo_cursor": resp.proximo_cursor,
        }),
    ))
}

// ------------------------------------------------------------ GET /api/v1/ideias/{id}

async fn obter_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let area_param = texto_param(&qs, "area");
    let resolver_ativa = area_param.is_none() && eh_fabrica_empresa(&id);
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_param, resolver_ativa, false).await?;
    let item = q
        .nucleo
        .c5
        .obter_ideia(&q.ctx, &q.ator.pessoa, &id, area_efetiva.as_deref())
        .await
        .map_err(erro_c5)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "item": item }),
    ))
}

// ------------------------------------------------------------ POST /api/v1/ideias

async fn criar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let pedido: PedidoCriarIdeia = json_corpo(&corpo)?;
    let area = match pedido.esfera {
        EsferaIdeia::Empresa => pedido.area_id.as_deref(),
        EsferaIdeia::Pessoal => None,
    };
    let q = quem(&srv, &ident, &cred, &cab, area, true).await?;
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        "/api/v1/ideias".to_owned(),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .criar_ideia_customizada(&q.ctx, &q.ator.pessoa, &pedido, agora_ms() / 1000)
        .await
        .map_err(erro_c5)?;
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area,
        &q.ator.pessoa,
        json!({ "acao": "criar", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "ideia": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::CREATED, v))
}

// ------------------------------------------------------------ PATCH /api/v1/ideias/{id}

async fn atualizar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let pedido: PedidoAtualizarIdeia = json_corpo(&corpo)?;
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "PATCH",
        format!("/api/v1/ideias/{id}"),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .atualizar_ideia(&q.ctx, &q.ator.pessoa, &id, &pedido, agora_ms() / 1000)
        .await
        .map_err(erro_c5)?;
    let area_ev = area_da_ideia_persistida(&q, &id).await;
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "atualizar", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "item": item, "ideia": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ DELETE /api/v1/ideias/{id}

async fn remover_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let etag = etag_do_pedido(&qs, &cab);
    let q = quem(&srv, &ident, &cred, &cab, None, true).await?;
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "DELETE",
        format!("/api/v1/ideias/{id}"),
        etag.as_deref().unwrap_or("").as_bytes(),
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let (esfera, area_ev) = q
        .nucleo
        .c5
        .remover_ideia(
            &q.ctx,
            &q.ator.pessoa,
            &id,
            etag.as_deref(),
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c5)?;
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "remover", "id": id, "esfera": esfera.como_str() }),
    );
    let v = json!({ "ok": true, "id": id });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ POST /api/v1/ideias/{id}/instalar

async fn instalar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let mut pedido: PedidoInstalarIdeia = json_corpo_ou_vazio(&corpo)?;
    // M4: só exige escrita na área no nível da rota quando for ideia de fábrica `empresa`;
    // ideias `pessoal` (fábrica ou persistida) não podem falhar em área somente_leitura/arquivada,
    // e ideias `empresa` persistidas validam `atual.area_id` dentro de `ideias_repo`.
    let eh_fab_emp = eh_fabrica_empresa(&id);
    let area_req = if eh_fab_emp {
        pedido.area_id.as_deref()
    } else {
        None
    };
    let resolver_ativa = eh_fab_emp && area_req.is_none();
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;
    if eh_fab_emp {
        if pedido.area_id.is_none() {
            pedido.area_id = area_efetiva.clone();
        }
    } else if eh_id_ideia_fabrica(&id) {
        pedido.area_id = None;
    }
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        format!("/api/v1/ideias/{id}/instalar"),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .instalar_ideia(&q.ctx, &q.ator.pessoa, &id, &pedido, agora_ms() / 1000)
        .await
        .map_err(erro_c5)?;
    let area_ev = area_efetiva.or(area_da_ideia_persistida(&q, &id).await);
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "instalar", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "item": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ POST /api/v1/ideias/{id}/desinstalar

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAreaOpcional {
    #[serde(default, alias = "area")]
    area_id: Option<String>,
}

async fn desinstalar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let c: CorpoAreaOpcional = json_corpo_ou_vazio(&corpo)?;
    let eh_fab_emp = eh_fabrica_empresa(&id);
    let area_req = if eh_fab_emp {
        c.area_id.as_deref()
    } else {
        None
    };
    let resolver_ativa = eh_fab_emp && area_req.is_none();
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        format!("/api/v1/ideias/{id}/desinstalar"),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let (item, vinculos_removidos) = q
        .nucleo
        .c5
        .desinstalar_ideia(
            &q.ctx,
            &q.ator.pessoa,
            &id,
            area_efetiva.as_deref(),
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c5)?;
    let area_ev = area_efetiva.or(area_da_ideia_persistida(&q, &id).await);
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "desinstalar", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({
        "ok": true,
        "item": item,
        "vinculos_removidos": vinculos_removidos,
    });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ POST /dispensar e /restaurar

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDispensarRestaurar {
    #[serde(default, alias = "area")]
    area_id: Option<String>,
    #[serde(default)]
    etag_base: Option<String>,
}

async fn dispensar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    executar_dispensar_ou_restaurar(srv, ident, cred, id, cab, corpo, true).await
}

async fn restaurar_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    executar_dispensar_ou_restaurar(srv, ident, cred, id, cab, corpo, false).await
}

async fn executar_dispensar_ou_restaurar(
    srv: Arc<Srv>,
    ident: Identidade,
    cred: Credencial,
    id: String,
    cab: HeaderMap,
    corpo: Bytes,
    dispensar: bool,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let c: CorpoDispensarRestaurar = json_corpo_ou_vazio(&corpo)?;
    let eh_fab_emp = eh_fabrica_empresa(&id);
    let area_req = if eh_fab_emp {
        c.area_id.as_deref()
    } else {
        None
    };
    let resolver_ativa = eh_fab_emp && area_req.is_none();
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;
    let sufixo = if dispensar { "dispensar" } else { "restaurar" };
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        format!("/api/v1/ideias/{id}/{sufixo}"),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .dispensar_ou_restaurar_ideia(
            &q.ctx,
            &q.ator.pessoa,
            &id,
            area_efetiva.as_deref(),
            c.etag_base.as_deref(),
            dispensar,
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c5)?;
    let area_ev = area_efetiva.or(area_da_ideia_persistida(&q, &id).await);
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": sufixo, "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "item": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ POST|DELETE /api/v1/ideias/{id}/vincular

async fn vincular_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let mut pedido: PedidoVincularIdeia = json_corpo(&corpo)?;
    let eh_fab_emp = eh_fabrica_empresa(&id);
    let area_req = if eh_fab_emp {
        pedido.area_id.as_deref()
    } else {
        None
    };
    let resolver_ativa = eh_fab_emp && area_req.is_none();
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;
    if eh_fab_emp {
        if pedido.area_id.is_none() {
            pedido.area_id = area_efetiva.clone();
        }
    } else if eh_id_ideia_fabrica(&id) {
        pedido.area_id = None;
    }
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        format!("/api/v1/ideias/{id}/vincular"),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .vincular_ideia(&q.ctx, &q.ator.pessoa, &id, &pedido, agora_ms() / 1000)
        .await
        .map_err(erro_c5)?;
    let area_ev = area_efetiva.or(area_da_ideia_persistida(&q, &id).await);
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "vincular", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "item": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

async fn desvincular_ideia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    id_do_caminho(&id, ideia_nao_encontrada)?;
    let destino_tipo: Option<DestinoVinculoIdeia> = enum_param(&qs, "destino_tipo")?;
    let area_param = texto_param(&qs, "area");
    let eh_fab_emp = eh_fabrica_empresa(&id);
    let area_req = if eh_fab_emp { area_param } else { None };
    let resolver_ativa = eh_fab_emp && area_req.is_none();
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;
    let chave_corpo = format!(
        "{}:{}",
        area_efetiva.as_deref().unwrap_or(""),
        destino_tipo
            .map(DestinoVinculoIdeia::como_str)
            .unwrap_or("")
    );
    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "DELETE",
        format!("/api/v1/ideias/{id}/vincular"),
        chave_corpo.as_bytes(),
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }
    let item = q
        .nucleo
        .c5
        .desvincular_ideia(
            &q.ctx,
            &q.ator.pessoa,
            &id,
            area_efetiva.as_deref(),
            destino_tipo,
            agora_ms() / 1000,
        )
        .await
        .map_err(erro_c5)?;
    let area_ev = area_efetiva.or(area_da_ideia_persistida(&q, &id).await);
    emitir_sse_ideia(
        &srv,
        "ideia.alterada",
        item.esfera,
        area_ev.as_deref(),
        &q.ator.pessoa,
        json!({ "acao": "desvincular", "id": item.id, "esfera": item.esfera.como_str() }),
    );
    let v = json!({ "ok": true, "item": item });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::OK, v))
}

// ------------------------------------------------------------ Brainstorming

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoBrainstorming {
    esfera: String,
    #[serde(default, alias = "area")]
    area_id: Option<String>,
    #[serde(default)]
    foco: Option<String>,
    #[serde(default)]
    no: Option<String>,
    #[serde(default)]
    agente: Option<String>,
    #[serde(default)]
    modelo: Option<String>,
    #[serde(default)]
    funcionario_slug: Option<String>,
    #[serde(default)]
    quantidade: Option<u8>,
}

const PRIORIDADE_AGENTES_BRAINSTORMING: &[&str] = &[
    "claude",
    "antigravity",
    "codex",
    "gemini",
    "grok",
    "opencode",
];
const MAX_TENTATIVAS_ABERTURA_BRAINSTORMING: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NivelCandidatoBrainstorming {
    ContaReal = 0,
    LegadoComPerfil = 1,
    LegadoSemInfo = 2,
    SemConta = 3,
}

fn resolver_agente_e_modelo_pedidos(
    agente_req: Option<&str>,
    modelo_req: Option<&str>,
) -> (Option<String>, Option<String>) {
    let ag = agente_req
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let md = modelo_req
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if ag.is_some() {
        return (ag, md);
    }
    if let Some(ref m) = md
        && let Some((pref, resto)) = m.split_once('/')
    {
        let pref_l = pref.trim().to_ascii_lowercase();
        let resto_l = resto.trim();
        if !resto_l.is_empty() && crate::agentes_catalogo::provedor_valido(&pref_l) {
            if pref_l == "opencode" {
                return (Some(pref_l), Some(m.clone()));
            }
            return (Some(pref_l), Some(resto_l.to_owned()));
        }
    }
    (None, md)
}

async fn listar_nos_brainstorming(
    srv: &Srv,
    ator: &Ator,
    area_sessao: Option<&str>,
    no_pedido: Option<&str>,
) -> Result<Vec<No>, ErroApi> {
    if let Some(n) = no_pedido.map(str::trim).filter(|s| !s.is_empty()) {
        if !util::id_valido(n) {
            return Err(ErroApi::invalido("Parâmetro 'no' inválido."));
        }
        let reg: Option<No> = srv
            .banco
            .ler(NOS, n)
            .map_err(|e| ErroApi::interno(&format!("ler nó: {e}")))?;
        let Some(reg) = reg else {
            return Err(ErroApi::novo(
                404,
                "no.nao_encontrado",
                "Nó não encontrado.",
                false,
            ));
        };
        if !crate::api::pode_usar_no(ator, &reg) {
            return Err(ErroApi::proibido("Sem acesso a este nó."));
        }
        if reg.estado != "ativo" {
            return Err(ErroApi::novo(409, "no.revogado", "Nó revogado.", false));
        }
        if !srv.conectado(&reg.no) {
            return Err(ErroApi::novo(
                503,
                "servidor.indisponivel",
                "O nó escolhido não está conectado no momento.",
                true,
            ));
        }
        return Ok(vec![reg]);
    }

    let nos: Vec<(String, No)> = srv
        .banco
        .listar(NOS)
        .map_err(|e| ErroApi::interno(&format!("listar nós: {e}")))?;
    let mut candidatos: Vec<No> = nos
        .into_iter()
        .map(|(_, reg)| reg)
        .filter(|reg| {
            reg.estado == "ativo" && crate::api::pode_usar_no(ator, reg) && srv.conectado(&reg.no)
        })
        .collect();
    if candidatos.is_empty() {
        return Err(ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Nenhum nó conectado para iniciar o brainstorming. Conecte um servidor ou PC e tente novamente.",
            true,
        ));
    }

    let pool = srv.banco.pool_nucleo();
    let (modo_dist, no_fixo, no_casa, nos_da_area) = if let Some(area) = area_sessao {
        let pref: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT modo, no_fixo, no_casa FROM distribuicao_preferencias \
              WHERE pessoa = ?1 AND area_id = ?2",
        )
        .bind(&ator.pessoa)
        .bind(area)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        let ligados: HashSet<String> =
            sqlx::query_scalar::<_, String>("SELECT no_id FROM nos_areas WHERE area_id = ?1")
                .bind(area)
                .fetch_all(pool)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
        match pref {
            Some((m, fixo, casa)) => (
                m,
                fixo.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                casa.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                ligados,
            ),
            None => (String::new(), None, None, ligados),
        }
    } else {
        (String::new(), None, None, HashSet::new())
    };

    if modo_dist == "so_este"
        && let Some(ref fixo) = no_fixo
        && candidatos.iter().any(|r| r.no == *fixo)
    {
        candidatos.retain(|r| r.no == *fixo);
    }

    candidatos.sort_by(|a, b| {
        let a_fixo = no_fixo.as_deref() == Some(a.no.as_str());
        let b_fixo = no_fixo.as_deref() == Some(b.no.as_str());
        let a_casa = no_casa.as_deref() == Some(a.no.as_str());
        let b_casa = no_casa.as_deref() == Some(b.no.as_str());
        let a_area = nos_da_area.contains(&a.no);
        let b_area = nos_da_area.contains(&b.no);
        let a_dono = a.dono == ator.pessoa;
        let b_dono = b.dono == ator.pessoa;
        b_fixo
            .cmp(&a_fixo)
            .then_with(|| b_casa.cmp(&a_casa))
            .then_with(|| b_area.cmp(&a_area))
            .then_with(|| b_dono.cmp(&a_dono))
            .then_with(|| a.no.cmp(&b.no))
    });
    Ok(candidatos)
}

/// C-B3: para brainstorming de esfera `pessoal`, encontra uma área ativa editável para hospedar
/// a sessão do agente sem vazar essa área para `rodada.area_id` (que permanece `None`):
/// 1. Área sugerida no corpo (ex.: `areaEditavelParaAcao()` da UI), se permitir escrita;
/// 2. `area_ativa_efetiva` do ator, se permitir escrita;
/// 3. Outra área ativa editável do ator via `ServicoAreas::listar_para_ator` (preferindo `area_casa`).
///
/// Se nenhuma área permitir escrita, recusa `403` ANTES de criar `ideias_rodadas` ou consumir cota.
async fn resolver_area_sessao_brainstorming_pessoal(
    q: &Quem<'_>,
    area_sugerida: Option<&str>,
) -> Result<String, ErroApi> {
    if let Some(a) = area_sugerida.map(str::trim).filter(|s| !s.is_empty())
        && let Ok((reg, _)) = q.nucleo.areas_srv.autorizar_ativa(&q.ator, a, true).await
    {
        return Ok(reg.id);
    }
    if let Ok((ativa, _)) = q.nucleo.areas_srv.area_ativa_efetiva(&q.ator).await
        && let Ok((reg, _)) = q
            .nucleo
            .areas_srv
            .autorizar_ativa(&q.ator, &ativa, true)
            .await
    {
        return Ok(reg.id);
    }
    let lista = q.nucleo.areas_srv.listar_para_ator(&q.ator, false).await?;
    let mut editaveis: Vec<String> = lista
        .into_iter()
        .filter(|(area, papel, _)| {
            !area.arquivada && papel.as_deref().is_some_and(|p| p != "somente_leitura")
        })
        .map(|(area, _, _)| area.id)
        .collect();
    let area_casa = q.nucleo.area_casa.as_str();
    editaveis.sort_by(|a, b| {
        (b == area_casa)
            .cmp(&(a == area_casa))
            .then_with(|| a.cmp(b))
    });
    for cand in editaveis {
        if let Ok((reg, _)) = q
            .nucleo
            .areas_srv
            .autorizar_ativa(&q.ator, &cand, true)
            .await
        {
            return Ok(reg.id);
        }
    }
    Err(ErroApi::novo(
        403,
        "acesso.proibido",
        "Nenhuma área com permissão de escrita disponível para abrir a sessão de brainstorming.",
        false,
    ))
}

fn agente_disponivel_no_retrato(reg: &No, agente: &str) -> bool {
    let Some(ref est) = reg.ultimo_no_estado else {
        return true;
    };
    if est["politica"].is_object() && est["politica"]["valida"] == false {
        return false;
    }
    if let Some(arr) = est["agentes"].as_array()
        && !arr.is_empty()
    {
        let achou = arr.iter().any(|x| {
            let nome = x["agente"]
                .as_str()
                .or_else(|| x["id"].as_str())
                .map(str::trim);
            nome == Some(agente)
                && x["instalado"].as_bool() != Some(false)
                && x["disponivel"].as_bool() != Some(false)
                && x["estado"].as_str() != Some("ausente")
        });
        if !achou {
            return false;
        }
    }
    if let Some(perm) = est["politica"]["agentes_permitidos"].as_array()
        && !perm.iter().any(|x| x.as_str() == Some(agente))
    {
        return false;
    }
    true
}

fn agentes_do_retrato(reg: &No) -> Vec<String> {
    reg.ultimo_no_estado
        .as_ref()
        .and_then(|u| u["agentes"].as_array())
        .map(|arr| {
            arr.iter()
                .filter(|x| {
                    x["instalado"].as_bool() != Some(false)
                        && x["disponivel"].as_bool() != Some(false)
                        && x["estado"].as_str() != Some("ausente")
                })
                .filter_map(|x| {
                    x["agente"]
                        .as_str()
                        .or_else(|| x["id"].as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Avalia se o par `(nó, agente)` passa nas mesmas portas de elegibilidade que
/// `api::abrir_sessao_da_rota` vai aplicar (`resolver_conta_automatica`, `estado_provedor_no_no`,
/// concessão de área, teto por pessoa e retrato do nó).
async fn classificar_par_brainstorming(
    srv: &Srv,
    ator: &Ator,
    reg: &No,
    agente: &str,
    modelo_opt: Option<&str>,
    area_sessao: Option<&str>,
) -> Option<NivelCandidatoBrainstorming> {
    if !agente_disponivel_no_retrato(reg, agente) {
        return None;
    }
    let pool = srv.banco.pool_nucleo();
    if crate::agentes_contas::estado_provedor_no_no(pool, &reg.no, agente)
        .await
        .map(|(desligado, _, _)| desligado)
        .unwrap_or(false)
    {
        return None;
    }
    if !crate::agentes_catalogo::provedor_valido(agente) {
        return Some(NivelCandidatoBrainstorming::LegadoSemInfo);
    }
    let modulo_ativo = crate::agentes_contas::modulo_contas_ativo_para_provedor(pool, agente)
        .await
        .ok()?;
    if modulo_ativo {
        let cr = crate::agentes_contas::resolver_conta_automatica(
            pool,
            &ator.pessoa,
            &reg.no,
            agente,
            modelo_opt,
        )
        .await
        .ok()?;
        if !cr.conta_id.is_empty() {
            if crate::agentes_concessoes::verificar_area_concessao(
                srv,
                &ator.pessoa,
                &cr.conta_id,
                area_sessao.unwrap_or(""),
            )
            .await
            .is_err()
            {
                return None;
            }
            if crate::agentes_concessoes::verificar_teto_pessoa(srv, &ator.pessoa, &cr.conta_id)
                .await
                .is_err()
            {
                return None;
            }
        }
        return Some(if cr.tipo == "sem_conta" {
            NivelCandidatoBrainstorming::SemConta
        } else {
            NivelCandidatoBrainstorming::ContaReal
        });
    }

    if let Some(perfis) = reg
        .ultimo_no_estado
        .as_ref()
        .and_then(|u| u["perfis"].as_array())
        && !perfis.is_empty()
    {
        let tem_perfil = perfis.iter().any(|p| {
            p["agente"]
                .as_str()
                .map(str::trim)
                .is_none_or(|a| a.is_empty() || a == agente)
        });
        return if tem_perfil {
            Some(NivelCandidatoBrainstorming::LegadoComPerfil)
        } else {
            None
        };
    }
    Some(NivelCandidatoBrainstorming::LegadoSemInfo)
}

/// Monta a fila ordenada de pares `(no_id, agente)` elegíveis para abrir o brainstorming.
/// Prioriza contas reais ativas no nó preferido da área antes de pular para outro nó ou fallback.
async fn planejar_tentativas_brainstorming(
    srv: &Srv,
    ator: &Ator,
    nos: &[No],
    agente_pedido: Option<&str>,
    modelo_opt: Option<&str>,
    area_sessao: Option<&str>,
) -> Vec<(String, String)> {
    let mut agentes: Vec<String> = Vec::new();
    if let Some(ag) = agente_pedido {
        agentes.push(ag.to_owned());
    } else {
        for cand in PRIORIDADE_AGENTES_BRAINSTORMING {
            agentes.push((*cand).to_owned());
        }
        for reg in nos {
            for extra in agentes_do_retrato(reg) {
                if !agentes.iter().any(|a| a == &extra) {
                    agentes.push(extra);
                }
            }
        }
    }

    let mut ranqueados: Vec<(NivelCandidatoBrainstorming, usize, usize, String, String)> =
        Vec::new();
    for (idx_no, reg) in nos.iter().enumerate() {
        for (idx_ag, ag) in agentes.iter().enumerate() {
            if let Some(nivel) =
                classificar_par_brainstorming(srv, ator, reg, ag, modelo_opt, area_sessao).await
            {
                ranqueados.push((nivel, idx_no, idx_ag, reg.no.clone(), ag.clone()));
            }
        }
    }
    ranqueados.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut saida: Vec<(String, String)> = ranqueados
        .into_iter()
        .take(MAX_TENTATIVAS_ABERTURA_BRAINSTORMING)
        .map(|(_, _, _, no, ag)| (no, ag))
        .collect();

    if saida.is_empty()
        && let Some(primeiro_no) = nos.first()
    {
        let ag_fallback = agente_pedido
            .map(str::to_owned)
            .or_else(|| {
                let disp = agentes_do_retrato(primeiro_no);
                PRIORIDADE_AGENTES_BRAINSTORMING
                    .iter()
                    .find(|c| disp.iter().any(|d| d == *c))
                    .map(|c| (*c).to_owned())
                    .or_else(|| disp.into_iter().next())
            })
            .unwrap_or_else(|| "claude".to_owned());
        saida.push((primeiro_no.no.clone(), ag_fallback));
    }
    saida
}

fn eh_recusa_tentar_proximo_brainstorming(cod: &str) -> bool {
    matches!(
        cod,
        "conta.nenhuma_elegivel"
            | "agentes.sem_conta_elegivel"
            | "conta.area_nao_concedida"
            | "conta.teto_atingido"
            | "conta.pausada"
            | "conta.login_vencido"
            | "conta.indisponivel"
            | "provedor.desligado_no_no"
            | "agente.opcao_indisponivel"
            | "agente.nao_instalado"
            | "agente.proibido"
            | "agente.versao_desconhecida"
            | "agente.falhou_ao_iniciar"
            | "perfil.nao_encontrado"
            | "perfil.tipo_nao_aceito"
            | "perfil.em_manutencao"
            | "perfil.credencial_indisponivel"
            | "sessao.pasta_inexistente"
    )
}

async fn iniciar_brainstorming(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    exigir_acao(&cab)?;
    let c: CorpoBrainstorming = json_corpo(&corpo)?;
    let esfera = EsferaBrainstorming::de_str(&c.esfera).ok_or_else(|| {
        ErroApi::invalido("Parâmetro 'esfera' deve ser empresa, pessoal ou ambas.")
    })?;
    if let Some(qtd) = c.quantidade
        && !(1..=12).contains(&qtd)
    {
        return Err(ErroApi::invalido(
            "Parâmetro 'quantidade' deve estar entre 1 e 12.",
        ));
    }
    // M4: quando `esfera == Pessoal`, `rodada.area_id` permanece `None` (não vincula a rodada à
    // área da empresa), mas ainda resolvemos uma `area_sessao` editável (C-B3) ANTES de gravar
    // `ideias_rodadas` ou consumir cota 5/h.
    let area_req = if esfera == EsferaBrainstorming::Pessoal {
        None
    } else {
        c.area_id.as_deref()
    };
    let resolver_ativa = area_req.is_none() && esfera != EsferaBrainstorming::Pessoal;
    let (q, area_efetiva) =
        quem_com_area_efetiva(&srv, &ident, &cred, &cab, area_req, resolver_ativa, true).await?;

    if matches!(
        q.ctx.escopo_acesso,
        nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta::SoApps
    ) {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Contas somente apps não têm acesso à área de Ideias.",
            false,
        ));
    }

    let area_sessao = if esfera == EsferaBrainstorming::Pessoal {
        Some(resolver_area_sessao_brainstorming_pessoal(&q, c.area_id.as_deref()).await?)
    } else {
        area_efetiva.clone()
    };

    let (idem, replay) = idem_inicio(
        &srv,
        &q.ator.pessoa,
        &cab,
        "POST",
        "/api/v1/ideias/brainstorming".to_owned(),
        &corpo,
    )?;
    if let Some(r) = replay {
        return Ok(r);
    }

    let agora_s = agora_ms() / 1000;
    let foco_base = c.foco.as_deref().unwrap_or("");
    let rodada = q
        .nucleo
        .c5
        .criar_rodada_brainstorming(
            &q.ctx,
            &q.ator.pessoa,
            esfera,
            area_efetiva.as_deref(),
            foco_base,
            agora_s,
        )
        .await
        .map_err(erro_c5)?;

    let nos_candidatos = match listar_nos_brainstorming(
        &srv,
        &q.ator,
        area_sessao.as_deref(),
        c.no.as_deref(),
    )
    .await
    {
        Ok(n) => n,
        Err(e) => {
            let _ = q
                .nucleo
                .c5
                .atualizar_sessao_rodada_brainstorming(&rodada.id, None, "", "falhou", agora_s)
                .await;
            return Err(e);
        }
    };

    let area_rodada = rodada.area_id.as_deref();
    let qtd_alvo = usize::from(c.quantidade.unwrap_or(6));
    let prompt = montar_prompt_brainstorming(
        esfera,
        &rodada.foco,
        "orq_ideias",
        "orq_",
        &rodada.id,
        area_rodada,
        qtd_alvo,
    );

    // M6: abre a sessão SEM `primeiro_pedido`, persiste `conversas` + `ideias_rodadas` antes de
    // despachar o prompt inicial, eliminando a janela de corrida `conversa_id = 0` no MCP.
    // C-B3: envia `area_sessao` (editável) para `abrir_sessao_da_rota` sem alterar `rodada.area_id`.
    let (agente_pedido, modelo_efetivo) =
        resolver_agente_e_modelo_pedidos(c.agente.as_deref(), c.modelo.as_deref());
    let tentativas = planejar_tentativas_brainstorming(
        &srv,
        &q.ator,
        &nos_candidatos,
        agente_pedido.as_deref(),
        modelo_efetivo.as_deref(),
        area_sessao.as_deref(),
    )
    .await;

    let mut aberto: Option<(String, String)> = None;
    let mut ultimo_erro: Option<ErroApi> = None;
    let total_tentativas = tentativas.len();
    for (idx, (no_tent, ag_tent)) in tentativas.into_iter().enumerate() {
        let mut payload_abrir = json!({ "agente": ag_tent });
        if let Some(a) = area_sessao.as_deref() {
            payload_abrir["area"] = json!(a);
        }
        if let Some(md) = modelo_efetivo.as_deref() {
            payload_abrir["modelo"] = json!(md);
        }
        let tem_proximo = idx + 1 < total_tentativas;
        match crate::api::abrir_sessao_da_rota(
            Arc::clone(&srv),
            q.ator.clone(),
            HeaderMap::new(),
            no_tent,
            payload_abrir,
        )
        .await
        {
            Ok(resp_ok) => {
                let status_abrir = resp_ok.status();
                let bytes_abrir = axum::body::to_bytes(resp_ok.into_body(), 4 * 1024 * 1024)
                    .await
                    .unwrap_or_default();
                let v_abrir: Value = serde_json::from_slice(&bytes_abrir).unwrap_or(Value::Null);
                if status_abrir == StatusCode::OK {
                    let sessao_id = v_abrir["resultado"]["sessao"]
                        .as_str()
                        .filter(|s| util::id_valido(s))
                        .unwrap_or_default()
                        .to_owned();
                    if sessao_id.is_empty() {
                        let _ = q
                            .nucleo
                            .c5
                            .atualizar_sessao_rodada_brainstorming(
                                &rodada.id, None, "", "falhou", agora_s,
                            )
                            .await;
                        return Err(ErroApi::interno(
                            "c5_ideias: sessão de brainstorming aberta sem identificador",
                        ));
                    }
                    aberto = Some((sessao_id, ag_tent));
                    break;
                }
                let cod = v_abrir["erro"]["codigo"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("ideias.brainstorming_abertura_falhou");
                let msg = v_abrir["erro"]["mensagem"]
                    .as_str()
                    .unwrap_or("Falha ao abrir sessão de brainstorming no nó.");
                let status_code = if status_abrir.as_u16() >= 400 {
                    status_abrir.as_u16()
                } else {
                    502
                };
                let err = ErroApi::novo(status_code, cod, msg, status_code >= 500);
                if tem_proximo && eh_recusa_tentar_proximo_brainstorming(cod) {
                    ultimo_erro = Some(err);
                    continue;
                }
                ultimo_erro = Some(err);
                break;
            }
            Err(e) => {
                if tem_proximo && eh_recusa_tentar_proximo_brainstorming(&e.codigo) {
                    ultimo_erro = Some(e);
                    continue;
                }
                ultimo_erro = Some(e);
                break;
            }
        }
    }

    let (sessao_id, agente_efetivo) = match aberto {
        Some(par) => par,
        None => {
            let _ = q
                .nucleo
                .c5
                .atualizar_sessao_rodada_brainstorming(&rodada.id, None, "", "falhou", agora_s)
                .await;
            return Err(ultimo_erro.unwrap_or_else(|| {
                ErroApi::novo(
                    422,
                    "conta.nenhuma_elegivel",
                    "Nenhuma conta elegível disponível para iniciar o brainstorming nos nós conectados.",
                    false,
                )
            }));
        }
    };

    // M6: registra linha em `conversas` propagando erro (sem `.ok()` silencioso) ANTES de enviar o prompt.
    let conversa_id = match criar_conversa_brainstorming(
        &q,
        &sessao_id,
        area_rodada,
        Some(&agente_efetivo),
        modelo_efetivo.as_deref(),
        c.funcionario_slug.as_deref(),
        agora_ms(),
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            let _ = q
                .nucleo
                .c5
                .atualizar_sessao_rodada_brainstorming(
                    &rodada.id, None, &sessao_id, "falhou", agora_s,
                )
                .await;
            return Err(e);
        }
    };

    let rodada_final = match q
        .nucleo
        .c5
        .atualizar_sessao_rodada_brainstorming(
            &rodada.id,
            Some(conversa_id),
            &sessao_id,
            "aberta",
            agora_s,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = q
                .nucleo
                .c5
                .atualizar_sessao_rodada_brainstorming(
                    &rodada.id,
                    Some(conversa_id),
                    &sessao_id,
                    "falhou",
                    agora_s,
                )
                .await;
            return Err(erro_c5(e));
        }
    };

    // M6: só agora envia o prompt inicial na sessão, com `conversas` e `ideias_rodadas` já gravados.
    let pedido_inicial = json!({
        "texto": prompt,
        "origem": "pessoa",
    });
    if let Err(resp_envio) = crate::api::enviar_na_sessao(
        &srv,
        &q.ator,
        &sessao_id,
        &pedido_inicial,
        &HeaderMap::new(),
    )
    .await
    {
        let _ = q
            .nucleo
            .c5
            .atualizar_sessao_rodada_brainstorming(
                &rodada.id,
                Some(conversa_id),
                &sessao_id,
                "falhou",
                agora_s,
            )
            .await;
        let status_envio = resp_envio.status();
        let bytes_envio = axum::body::to_bytes((*resp_envio).into_body(), 256 * 1024)
            .await
            .unwrap_or_default();
        let v_envio: Value = serde_json::from_slice(&bytes_envio).unwrap_or(Value::Null);
        let msg = v_envio["erro"]["mensagem"]
            .as_str()
            .unwrap_or("Falha ao enviar prompt inicial na sessão de brainstorming.");
        return Err(ErroApi::novo(
            status_envio.as_u16().max(400),
            "ideias.brainstorming_envio_falhou",
            msg,
            status_envio.is_server_error() || status_envio == StatusCode::TOO_MANY_REQUESTS,
        ));
    }

    // A2: `ideia.brainstorming` contém `sessao_id`/`conversa_id`/`rodada_id` privados do iniciador
    // e deve ir estritamente para `Publico::Pessoa(pessoa)`.
    emitir_sse_ideia(
        &srv,
        "ideia.brainstorming",
        EsferaIdeia::Pessoal,
        None,
        &q.ator.pessoa,
        json!({
            "acao": "iniciada",
            "rodada_id": rodada_final.id,
            "sessao_id": sessao_id,
            "conversa_id": conversa_id,
            "esfera": esfera.como_str(),
        }),
    );

    let v = json!({
        "ok": true,
        "rodada": rodada_final,
        "sessao_id": sessao_id,
        "conversa_id": conversa_id,
    });
    Ok(idem_fim(&srv, &q.ator.pessoa, idem, StatusCode::CREATED, v))
}

async fn listar_rodadas_brainstorming(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(qs): Query<HashMap<String, String>>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let esfera = match texto_param(&qs, "esfera") {
        None => None,
        Some(v) => Some(
            EsferaBrainstorming::de_str(v)
                .ok_or_else(|| ErroApi::invalido("Parâmetro 'esfera' inválido."))?,
        ),
    };
    let limite = match texto_param(&qs, "limite") {
        None => 20usize,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=50).contains(&n) => n,
            _ => {
                return Err(ErroApi::invalido(
                    "Parâmetro 'limite' deve estar entre 1 e 50.",
                ));
            }
        },
    };
    let area_param = texto_param(&qs, "area");
    let q = quem(&srv, &ident, &cred, &cab, area_param, false).await?;
    let rodadas = q
        .nucleo
        .c5
        .listar_rodadas_brainstorming(&q.ctx, &q.ator.pessoa, esfera, area_param, limite)
        .await
        .map_err(erro_c5)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "rodadas": rodadas }),
    ))
}

// ------------------------------------------------------------ auxiliares

async fn area_da_ideia_persistida(q: &Quem<'_>, id: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>("SELECT area_id FROM ideias WHERE id = ?1")
        .bind(id)
        .fetch_optional(q.nucleo.pool_nucleo())
        .await
        .ok()
        .flatten()
        .flatten()
}

async fn criar_conversa_brainstorming(
    q: &Quem<'_>,
    sessao_id: &str,
    area_id: Option<&str>,
    agente: Option<&str>,
    modelo: Option<&str>,
    funcionario_slug: Option<&str>,
    agora: i64,
) -> Result<i64, ErroApi> {
    let email = q
        .nucleo
        .areas_srv
        .resolver_identidade_sync(&q.ator.pessoa)
        .map(|i| i.email)
        .unwrap_or_else(|_| q.ator.pessoa.clone());
    // M4: quando `rodada.area_id` é `None` (pessoal), não associa área de empresa à conversa.
    let area_trab = area_id.unwrap_or("");
    let func_id: Option<i64> = if let Some(slug) = funcionario_slug
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 80)
    {
        sqlx::query_scalar(
            "SELECT id FROM funcionarios WHERE lower(slug) = lower(?1) AND ativo = 1 LIMIT 1",
        )
        .bind(slug)
        .fetch_optional(q.nucleo.pool_nucleo())
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    let ag = agente.map(str::trim).unwrap_or("");
    let md = modelo.map(str::trim).unwrap_or("");
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO conversas \
         (email, agente, sessao, titulo, area, area_trabalho, estado, orquestrada, \
          situacao, situacao_em, situacao_de, funcionario_id, modelo_atual, \
          ultima_atividade, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'Brainstorming de ideias', ?4, ?4, 'ativa', 1, \
                 'trabalhando', ?5, 'app', ?6, ?7, ?5, ?5, ?5) \
         RETURNING id",
    )
    .bind(&email)
    .bind(ag)
    .bind(sessao_id)
    .bind(area_trab)
    .bind(agora)
    .bind(func_id)
    .bind(md)
    .fetch_one(q.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c5_ideias: criar conversa de brainstorming: {e}")))
}
