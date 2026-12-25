//! Fatia D3 da distribuição entre nós (`docs/distribuicao-entre-nos.md` 3.3, 3.6, 3.7 e 4):
//! vínculo nó ↔ área (`nos_areas`, migração 067) e preferência "Onde roda" de cada pessoa em cada
//! área (`distribuicao_preferencias`, migração 068).
//!
//! - `GET /api/v1/nos/{no}/areas`: dono ou autorizado do nó. O dono vê todos os vínculos; o
//!   autorizado, só os das áreas em que ele mesmo tem acesso.
//! - `PUT /api/v1/nos/{no}/areas/{area}` `{ raiz_no, teto_sessoes?, desafio_id? }`: liga (ou
//!   atualiza) o nó na área. Só o **dono** do nó, com escrita na área e prova de **Nível 3**
//!   (`acao = nos.area.ligar`, `alvo = { no, area, raiz_no, teto_sessoes }` montado aqui).
//! - `DELETE /api/v1/nos/{no}/areas/{area}` `{ desafio_id? }`: desliga. Mesmas travas
//!   (`acao = nos.area.desligar`, `alvo = { no, area }`).
//! - `GET /api/v1/distribuicao/preferencias/{area}`: a preferência da própria pessoa (sem linha,
//!   o padrão `auto`).
//! - `PUT /api/v1/distribuicao/preferencias/{area}` `{ modo, no_fixo?, no_casa?,
//!   incluir_autorizados? }`: grava a da própria pessoa. Sem Nível 3: é escolha dela sobre o
//!   próprio trabalho, e o gatilho da 068 só aceita nó ligado à área que ela pode usar.
//!
//! Ordem das travas (falha fechada, nada toca o banco antes delas): pessoa, `X-Nucleo-Acao` nas
//! mutações, identificadores e corpo validados (`deny_unknown_fields`), dono do nó (registro do
//! nó, só leitura), acesso à área (`ServicoAreas::autorizar*`), Nível 3 (a prova é queimada só
//! depois das recusas baratas) e então a escrita, numa transação com a linha de auditoria
//! (`servico_auditoria_outbox`, via `dist:no_area` ou `dist:preferencia`). Os gatilhos das
//! migrações repetem as regras de dono, nó ativo e área ativa.
//!
//! O Nível 3 do C3 exige administrador (`auth.nivel3_requer_administrador`): dono que não é
//! administrador não liga nó a área nesta fatia (pergunta aberta 9 do desenho).

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::Srv;
use crate::api::{ErroApi, ler_no};
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor, validar_area_id};
use crate::i2_comum::{exigir_acao, exigir_humano, exigir_nivel3, json_corpo};
use crate::seguranca::{Credencial, Identidade};
use crate::util;

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/nos/{no}/areas"),
    ("PUT", "/api/v1/nos/{no}/areas/{area}"),
    ("DELETE", "/api/v1/nos/{no}/areas/{area}"),
    ("GET", "/api/v1/distribuicao/preferencias/{area}"),
    ("PUT", "/api/v1/distribuicao/preferencias/{area}"),
];

/// Nenhuma rota desta fatia dispensa login.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Código da ação de Nível 3 para ligar (ou mudar) um nó numa área.
pub const ACAO_N3_LIGAR_NO_AREA: &str = "nos.area.ligar";
/// Código da ação de Nível 3 para desligar um nó de uma área.
pub const ACAO_N3_DESLIGAR_NO_AREA: &str = "nos.area.desligar";

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/nos/{no}/areas", get(listar_areas_do_no))
        .route(
            "/api/v1/nos/{no}/areas/{area}",
            axum::routing::put(ligar_no_area).delete(desligar_no_area),
        )
        .route(
            "/api/v1/distribuicao/preferencias/{area}",
            get(ler_preferencia).put(gravar_preferencia),
        )
}

type Res = Result<Response, ErroApi>;

fn responder(r: Res) -> Response {
    match r {
        Ok(x) => x,
        Err(e) => e.into_response(),
    }
}

fn ok(v: Value) -> Res {
    Ok(axum::Json(v).into_response())
}

// ------------------------------------------------------------ validação

/// `{no}`: o mesmo formato dos identificadores de nó (`util::id_valido`).
fn validar_no(no: &str) -> Result<(), ErroApi> {
    if util::id_valido(no) {
        Ok(())
    } else {
        Err(ErroApi::invalido("Identificador de nó inválido."))
    }
}

fn validar_area(area: &str) -> Result<(), ErroApi> {
    if validar_area_id(area) {
        Ok(())
    } else {
        Err(ErroApi::invalido("Identificador de área inválido."))
    }
}

/// Raiz da área no nó: caminho absoluto do nó (`/…` ou `X:\…`/`X:/…`), 2 a 1024 bytes, sem
/// componente `..`, sem caractere de controle. Mais estrita que o `CHECK` da 067 (que é a rede).
pub fn raiz_no_valida(r: &str) -> bool {
    let b = r.as_bytes();
    if !(2..=1024).contains(&b.len()) || r.chars().any(char::is_control) {
        return false;
    }
    let absoluto = b[0] == b'/'
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\'));
    absoluto && !r.split(['/', '\\']).any(|c| c == "..")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLigar {
    raiz_no: String,
    #[serde(default)]
    teto_sessoes: Option<i64>,
    #[serde(default)]
    desafio_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDesligar {
    #[serde(default)]
    desafio_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPreferencia {
    modo: String,
    #[serde(default)]
    no_fixo: Option<String>,
    #[serde(default)]
    no_casa: Option<String>,
    #[serde(default)]
    incluir_autorizados: bool,
}

/// Preferência validada (antes do banco): `modo` conhecido, `no_fixo` presente só fora do `auto`.
fn validar_preferencia(c: &CorpoPreferencia) -> Result<(), ErroApi> {
    if !matches!(c.modo.as_str(), "auto" | "fixo" | "so_este") {
        return Err(ErroApi::invalido("modo deve ser auto, fixo ou so_este."));
    }
    if (c.modo == "auto") != c.no_fixo.is_none() {
        return Err(ErroApi::invalido(
            "no_fixo é obrigatório em fixo e so_este, e proibido em auto.",
        ));
    }
    for n in [&c.no_fixo, &c.no_casa].into_iter().flatten() {
        validar_no(n)?;
    }
    Ok(())
}

// ------------------------------------------------------------ travas

/// Só o dono do nó, nó ativo. Nó desconhecido dá o mesmo `403` de nó alheio (sem oráculo).
fn exigir_dono_ativo(srv: &Srv, ator: &Ator, no: &str) -> Result<(), ErroApi> {
    let n = match ler_no(srv, no) {
        Ok(n) => n,
        Err(e) if e.status == 404 => return Err(nao_dono()),
        Err(e) => return Err(e),
    };
    if n.dono != ator.pessoa {
        return Err(nao_dono());
    }
    if n.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó está revogado.",
            false,
        ));
    }
    Ok(())
}

fn nao_dono() -> ErroApi {
    ErroApi::novo(
        403,
        "no_area.so_dono",
        "Só o dono do nó liga ou desliga o nó numa área.",
        false,
    )
}

/// Erro do banco sem recusa de gatilho esperada (leituras, `BEGIN`/`COMMIT`, auditoria): interno.
fn erro_sql(e: &sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("distribuição: {e}"))
}

fn mensagem_gatilho(e: &sqlx::Error) -> String {
    e.as_database_error()
        .map(|d| d.message().to_owned())
        .unwrap_or_default()
}

/// Recusas dos gatilhos da 067 ao ligar: código estável; o resto é interno.
fn erro_ligar(e: &sqlx::Error) -> ErroApi {
    match mensagem_gatilho(e).as_str() {
        "no_area.so_dono_de_no_ativo" => ErroApi::novo(
            409,
            "no_area.no_inativo",
            "O nó não está ativo ou mudou de dono.",
            false,
        ),
        "no_area.area_inativa" => ErroApi::novo(
            409,
            "no_area.area_inativa",
            "A área não existe ou está arquivada.",
            false,
        ),
        _ => erro_sql(e),
    }
}

/// Recusa do gatilho da 068 ao gravar a preferência: código estável; o resto é interno.
fn erro_preferencia(e: &sqlx::Error) -> ErroApi {
    if mensagem_gatilho(e) == "dist_pref.no_invalido" {
        return ErroApi::novo(
            422,
            "distribuicao.no_invalido",
            "O nó escolhido não está ligado a esta área ou não pode ser usado por você.",
            false,
        );
    }
    erro_sql(e)
}

// ------------------------------------------------------------ nó ↔ área

/// `GET /api/v1/nos/{no}/areas`
pub async fn listar_areas_do_no(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(no): Path<String>,
) -> Response {
    responder(listar_areas_do_no_interno(&srv, &ident, &no).await)
}

async fn listar_areas_do_no_interno(srv: &Srv, ident: &Identidade, no: &str) -> Res {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    validar_no(no)?;
    let n = ler_no(srv, no)?;
    let dono = n.dono == ator.pessoa;
    if !dono && !crate::api::pode_usar_no(&ator, &n) {
        return Err(ErroApi::proibido(
            "Só o dono ou um autorizado do nó vê as áreas dele.",
        ));
    }
    let linhas = sqlx::query(
        "SELECT area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em \
         FROM nos_areas WHERE no_id = ?1 ORDER BY area_id",
    )
    .bind(no)
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| erro_sql(&e))?;
    let mut areas = Vec::with_capacity(linhas.len());
    for r in linhas {
        let area_id: String = r.try_get("area_id").map_err(|e| erro_sql(&e))?;
        // Autorizado: só o vínculo das áreas em que ele mesmo entra (sem revelar as outras).
        if !dono && nucleo.areas_srv.autorizar(&ator, &area_id).await.is_err() {
            continue;
        }
        areas.push(json!({
            "area": area_id,
            "raiz_no": r.try_get::<String, _>("raiz_no").map_err(|e| erro_sql(&e))?,
            "teto_sessoes": r.try_get::<Option<i64>, _>("teto_sessoes").map_err(|e| erro_sql(&e))?,
            "ligado_por": r.try_get::<String, _>("ligado_por").map_err(|e| erro_sql(&e))?,
            "ligado_em": r.try_get::<i64, _>("ligado_em").map_err(|e| erro_sql(&e))?,
            "atualizado_em": r.try_get::<i64, _>("atualizado_em").map_err(|e| erro_sql(&e))?,
        }));
    }
    ok(json!({ "ok": true, "no": no, "areas": areas }))
}

/// `PUT /api/v1/nos/{no}/areas/{area}`
pub async fn ligar_no_area(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((no, area)): Path<(String, String)>,
    corpo: Bytes,
) -> Response {
    responder(ligar_no_area_interno(&srv, &cab, &ident, &cred, &no, &area, &corpo).await)
}

async fn ligar_no_area_interno(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    no: &str,
    area: &str,
    corpo: &Bytes,
) -> Res {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    validar_no(no)?;
    validar_area(area)?;
    let c: CorpoLigar = json_corpo(corpo)?;
    let raiz = c.raiz_no.trim();
    if !raiz_no_valida(raiz) || raiz != c.raiz_no {
        return Err(ErroApi::invalido(
            "raiz_no deve ser caminho absoluto do nó, sem '..', de 2 a 1024 bytes.",
        ));
    }
    if c.teto_sessoes.is_some_and(|t| !(1..=1000).contains(&t)) {
        return Err(ErroApi::invalido("teto_sessoes deve estar entre 1 e 1000."));
    }
    exigir_dono_ativo(srv, &ator, no)?;
    nucleo.areas_srv.autorizar_ativa(&ator, area, true).await?;
    let alvo = json!({ "no": no, "area": area, "raiz_no": raiz, "teto_sessoes": c.teto_sessoes });
    exigir_nivel3(
        srv,
        nucleo,
        &ator,
        cred,
        ACAO_N3_LIGAR_NO_AREA,
        &alvo,
        c.desafio_id.as_deref(),
    )
    .await?;
    // Espelho do nó em `nos_usuarios_so` (dono e estado), que os gatilhos da 067 leem.
    crate::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no).await?;

    let agora = util::agora_unix();
    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin()
        .await
        .map_err(|e| erro_sql(&e))?;
    // UPSERT, nunca REPLACE: o REPLACE apagaria a linha (e a "casa" das preferências, pelo
    // gatilho da 068). O BEFORE INSERT da 067 roda também no caminho do conflito.
    sqlx::query(
        "INSERT INTO nos_areas \
         (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) \
         ON CONFLICT(no_id, area_id) DO UPDATE SET \
             raiz_no = excluded.raiz_no, \
             teto_sessoes = excluded.teto_sessoes, \
             atualizado_em = max(excluded.atualizado_em, nos_areas.ligado_em)",
    )
    .bind(no)
    .bind(area)
    .bind(raiz)
    .bind(c.teto_sessoes)
    .bind(&ator.pessoa)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_ligar(&e))?;
    auditar(
        &mut tx,
        &ator.pessoa,
        "dist:no_area",
        "nos.area.ligado",
        &format!("{no}@{area}"),
        &json!({ "no": no, "area": area, "teto_sessoes": c.teto_sessoes }),
    )
    .await?;
    tx.commit().await.map_err(|e| erro_sql(&e))?;
    ok(json!({
        "ok": true,
        "no": no,
        "area": area,
        "raiz_no": raiz,
        "teto_sessoes": c.teto_sessoes,
    }))
}

/// `DELETE /api/v1/nos/{no}/areas/{area}`
pub async fn desligar_no_area(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((no, area)): Path<(String, String)>,
    corpo: Bytes,
) -> Response {
    responder(desligar_no_area_interno(&srv, &cab, &ident, &cred, &no, &area, &corpo).await)
}

async fn desligar_no_area_interno(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    cred: &Credencial,
    no: &str,
    area: &str,
    corpo: &Bytes,
) -> Res {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    validar_no(no)?;
    validar_area(area)?;
    let c: CorpoDesligar = json_corpo(corpo)?;
    exigir_dono_ativo(srv, &ator, no)?;
    // Desligar não exige área ativa (a arquivada já desliga sozinha), mas exige acesso a ela.
    nucleo.areas_srv.autorizar(&ator, area).await?;
    let alvo = json!({ "no": no, "area": area });
    exigir_nivel3(
        srv,
        nucleo,
        &ator,
        cred,
        ACAO_N3_DESLIGAR_NO_AREA,
        &alvo,
        c.desafio_id.as_deref(),
    )
    .await?;
    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin()
        .await
        .map_err(|e| erro_sql(&e))?;
    let feito = sqlx::query("DELETE FROM nos_areas WHERE no_id = ?1 AND area_id = ?2")
        .bind(no)
        .bind(area)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sql(&e))?
        .rows_affected();
    if feito > 0 {
        auditar(
            &mut tx,
            &ator.pessoa,
            "dist:no_area",
            "nos.area.desligado",
            &format!("{no}@{area}"),
            &json!({ "no": no, "area": area }),
        )
        .await?;
    }
    tx.commit().await.map_err(|e| erro_sql(&e))?;
    ok(json!({ "ok": true, "no": no, "area": area, "desligado": feito > 0 }))
}

// ------------------------------------------------------------ preferência "Onde roda"

/// `GET /api/v1/distribuicao/preferencias/{area}`
pub async fn ler_preferencia(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Path(area): Path<String>,
) -> Response {
    responder(ler_preferencia_interno(&srv, &ident, &area).await)
}

async fn ler_preferencia_interno(srv: &Srv, ident: &Identidade, area: &str) -> Res {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    validar_area(area)?;
    nucleo.areas_srv.autorizar(&ator, area).await?;
    let linha = sqlx::query(
        "SELECT modo, no_fixo, no_casa, incluir_autorizados, atualizado_em \
         FROM distribuicao_preferencias WHERE pessoa = ?1 AND area_id = ?2",
    )
    .bind(&ator.pessoa)
    .bind(area)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| erro_sql(&e))?;
    let Some(r) = linha else {
        return ok(json!({
            "ok": true, "area": area, "modo": "auto", "no_fixo": null, "no_casa": null,
            "incluir_autorizados": false, "atualizado_em": null, "padrao": true,
        }));
    };
    ok(json!({
        "ok": true,
        "area": area,
        "modo": r.try_get::<String, _>("modo").map_err(|e| erro_sql(&e))?,
        "no_fixo": r.try_get::<Option<String>, _>("no_fixo").map_err(|e| erro_sql(&e))?,
        "no_casa": r.try_get::<Option<String>, _>("no_casa").map_err(|e| erro_sql(&e))?,
        "incluir_autorizados": r.try_get::<i64, _>("incluir_autorizados").map_err(|e| erro_sql(&e))? == 1,
        "atualizado_em": r.try_get::<i64, _>("atualizado_em").map_err(|e| erro_sql(&e))?,
        "padrao": false,
    }))
}

/// `PUT /api/v1/distribuicao/preferencias/{area}`
pub async fn gravar_preferencia(
    State(srv): State<Arc<Srv>>,
    cab: HeaderMap,
    Extension(ident): Extension<Identidade>,
    Path(area): Path<String>,
    corpo: Bytes,
) -> Response {
    responder(gravar_preferencia_interno(&srv, &cab, &ident, &area, &corpo).await)
}

async fn gravar_preferencia_interno(
    srv: &Srv,
    cab: &HeaderMap,
    ident: &Identidade,
    area: &str,
    corpo: &Bytes,
) -> Res {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_acao(cab)?;
    validar_area(area)?;
    let c: CorpoPreferencia = json_corpo(corpo)?;
    validar_preferencia(&c)?;
    nucleo.areas_srv.autorizar_ativa(&ator, area, true).await?;
    let agora = util::agora_unix();
    let mut tx = srv
        .banco
        .pool_nucleo()
        .begin()
        .await
        .map_err(|e| erro_sql(&e))?;
    sqlx::query(
        "INSERT INTO distribuicao_preferencias \
         (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(pessoa, area_id) DO UPDATE SET \
             modo = excluded.modo, no_fixo = excluded.no_fixo, no_casa = excluded.no_casa, \
             incluir_autorizados = excluded.incluir_autorizados, \
             atualizado_em = excluded.atualizado_em",
    )
    .bind(&ator.pessoa)
    .bind(area)
    .bind(&c.modo)
    .bind(c.no_fixo.as_deref())
    .bind(c.no_casa.as_deref())
    .bind(i64::from(c.incluir_autorizados))
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_preferencia(&e))?;
    auditar(
        &mut tx,
        &ator.pessoa,
        "dist:preferencia",
        "distribuicao.preferencia_gravada",
        area,
        &json!({
            "area": area, "modo": c.modo, "no_fixo": c.no_fixo, "no_casa": c.no_casa,
            "incluir_autorizados": c.incluir_autorizados,
        }),
    )
    .await?;
    tx.commit().await.map_err(|e| erro_sql(&e))?;
    ok(json!({
        "ok": true,
        "area": area,
        "modo": c.modo,
        "no_fixo": c.no_fixo,
        "no_casa": c.no_casa,
        "incluir_autorizados": c.incluir_autorizados,
        "atualizado_em": agora,
        "padrao": false,
    }))
}

// ------------------------------------------------------------ auditoria

/// Linha de auditoria na mesma transação da mudança (`servico_auditoria_outbox`, drenada para
/// `eventos.db::registro` pelos drenos de sempre). Nada de caminho do nó no detalhe.
async fn auditar(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    pessoa: &str,
    via: &str,
    acao: &str,
    alvo: &str,
    detalhe: &Value,
) -> Result<(), ErroApi> {
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(pessoa)
    .bind(via)
    .bind(acao)
    .bind(alvo)
    .bind(detalhe.to_string())
    .bind(util::agora_unix().saturating_mul(1000))
    .execute(&mut **tx)
    .await
    .map_err(|e| erro_sql(&e))?;
    Ok(())
}

/// Último componente de um caminho absoluto Linux ou Windows (ignorando barras finais).
fn ultimo_segmento_pasta(caminho: &str) -> Option<&str> {
    let limpo = caminho.trim().trim_end_matches(['/', '\\']);
    if limpo.is_empty() {
        return None;
    }
    let seg = limpo.rsplit(['/', '\\']).next().unwrap_or(limpo);
    if seg.is_empty() || seg.ends_with(':') {
        None
    } else {
        Some(seg)
    }
}

/// Extrai caminhos absolutos válidos de `retrato["politica"]["pastas_permitidas"]`.
pub(crate) fn extrair_pastas_permitidas(retrato: &Value) -> Vec<String> {
    let Some(arr) = retrato
        .get("politica")
        .and_then(|p| p.get("pastas_permitidas"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let t = s.trim();
            if raiz_no_valida(t) && !out.iter().any(|x| x == t) {
                out.push(t.to_owned());
            }
        }
    }
    out
}

/// Escolhe vínculos automáticos `(area_id, raiz_no)` para um nó recém-pareado sem nenhum vínculo
/// ainda em `nos_areas`:
/// 1) Cada área ativa cujo `id` casa com o último segmento de uma pasta permitida
///    (ex.: `/home/ana/corppane/areas/trabalho` ou `/workspaces/trabalho` → `trabalho`).
/// 2) Se nenhuma casou pelo nome e há exatamente uma pasta permitida, vincula essa pasta à área
///    `trabalho` (ou à única área ativa), cobrindo quem escolheu uma pasta existente com outro nome.
pub(crate) fn escolher_vinculos_padrao(
    pastas_permitidas: &[String],
    areas_ids: &[String],
) -> Vec<(String, String)> {
    let validas: Vec<&String> = pastas_permitidas
        .iter()
        .filter(|p| raiz_no_valida(p))
        .collect();
    if validas.is_empty() || areas_ids.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for area in areas_ids {
        if !validar_area_id(area) {
            continue;
        }
        if let Some(pasta) = validas.iter().find(|p| {
            ultimo_segmento_pasta(p)
                .is_some_and(|seg| seg.eq_ignore_ascii_case(area))
        }) {
            out.push((area.clone(), (*pasta).clone()));
        }
    }
    if out.is_empty() && validas.len() == 1 {
        let alvo = areas_ids
            .iter()
            .find(|a| a.as_str() == "trabalho")
            .or_else(|| (areas_ids.len() == 1).then(|| &areas_ids[0]));
        if let Some(area) = alvo
            && validar_area_id(area)
        {
            out.push((area.clone(), validas[0].clone()));
        }
    }
    out
}

/// Vincula automaticamente um nó ativo recém-pareado às áreas correspondentes às suas
/// `pastas_permitidas` quando o nó ainda não possui nenhuma entrada em `nos_areas`.
///
/// Sem efeito (0 consultas SQL) no sinal de vida reduzido de 30 s (que não traz `politica`),
/// e sem sobrescrever nada quando o nó já tem vínculos manuais.
pub(crate) async fn vincular_areas_padrao_do_no(srv: &Srv, no_id: &str, retrato: &Value) {
    let pastas = extrair_pastas_permitidas(retrato);
    if pastas.is_empty() || !util::id_valido(no_id) {
        return;
    }
    let Some(nucleo) = srv.nucleo.get() else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    let ja_tem: Option<i64> = sqlx::query_scalar("SELECT 1 FROM nos_areas WHERE no_id = ?1 LIMIT 1")
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    if ja_tem.is_some() {
        return;
    }
    let Ok(no) = ler_no(srv, no_id) else {
        return;
    };
    if no.estado != "ativo" {
        return;
    }
    let conta: Option<(String, String, String)> = sqlx::query_as(
        "SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(&no.dono)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let papel = match conta {
        Some((p, escopo, estado)) => {
            if estado != "ativa" || escopo == "so_apps" {
                return;
            }
            if p == "administrador" {
                Papel::Administrador
            } else {
                Papel::Usuario
            }
        }
        None => Papel::Administrador,
    };
    let ator = Ator {
        pessoa: no.dono.clone(),
        nome: no.dono.clone(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    };
    let Ok(areas_lista) = nucleo.areas_srv.listar_para_ator(&ator, false).await else {
        return;
    };
    let areas_ids: Vec<String> = areas_lista
        .into_iter()
        .filter(|(_, p, _)| p.as_deref() != Some("somente_leitura"))
        .map(|(a, _, _)| a.id)
        .collect();
    let vinculos = escolher_vinculos_padrao(&pastas, &areas_ids);
    if vinculos.is_empty() {
        return;
    }
    if crate::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
        .await
        .is_err()
    {
        return;
    }
    let agora = util::agora_unix();
    let Ok(mut tx) = pool.begin().await else {
        return;
    };
    let mut inseridos = 0usize;
    for (area_id, raiz_no) in &vinculos {
        let Ok(r) = sqlx::query(
            "INSERT OR IGNORE INTO nos_areas \
             (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5)",
        )
        .bind(no_id)
        .bind(area_id)
        .bind(raiz_no)
        .bind(&no.dono)
        .bind(agora)
        .execute(&mut *tx)
        .await
        else {
            continue;
        };
        if r.rows_affected() > 0 {
            inseridos += 1;
            let _ = auditar(
                &mut tx,
                &no.dono,
                "dist:no_area",
                "nos.area.ligado_auto",
                &format!("{no_id}@{area_id}"),
                &json!({ "no": no_id, "area": area_id, "raiz_no": raiz_no, "automatico": true }),
            )
            .await;
        }
    }
    if inseridos > 0 && tx.commit().await.is_ok() {
        util::registrar(&format!(
            "nó {no_id}: {inseridos} área(s) padrão vinculada(s) automaticamente pela política do nó"
        ));
    }
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn raiz_no_so_absoluta_e_sem_subida() {
        for ok in ["/srv/areas/trabalho", "C:\\Areas\\trabalho", "d:/x", "/a"] {
            assert!(raiz_no_valida(ok), "{ok}");
        }
        for ruim in [
            "",
            "/",
            "rel/a",
            "./a",
            "/a/../b",
            "/a/..",
            "C:\\a\\..\\b",
            "C:",
            "/a\u{0}b",
            "/a\nb",
            "\\\\srv\\c",
        ] {
            assert!(!raiz_no_valida(ruim), "{ruim:?}");
        }
        assert!(!raiz_no_valida(&format!("/{}", "a".repeat(1024))));
    }

    #[test]
    fn preferencia_valida_modo_e_no_fixo() {
        let p = |modo: &str, fixo: Option<&str>| CorpoPreferencia {
            modo: modo.to_owned(),
            no_fixo: fixo.map(str::to_owned),
            no_casa: None,
            incluir_autorizados: false,
        };
        assert!(validar_preferencia(&p("auto", None)).is_ok());
        assert!(validar_preferencia(&p("fixo", Some("n1"))).is_ok());
        assert!(validar_preferencia(&p("so_este", Some("n1"))).is_ok());
        for (m, f) in [
            ("auto", Some("n1")),
            ("fixo", None),
            ("outro", None),
            ("fixo", Some("n 1")),
        ] {
            assert_eq!(
                validar_preferencia(&p(m, f)).unwrap_err().status,
                400,
                "{m} {f:?}"
            );
        }
    }

    #[test]
    fn corpo_recusa_campo_desconhecido() {
        let e = json_corpo::<CorpoLigar>(&Bytes::from_static(
            br#"{"raiz_no":"/a","ligado_por":"outra"}"#,
        ))
        .unwrap_err();
        assert_eq!(e.status, 400);
        let e = json_corpo::<CorpoPreferencia>(&Bytes::from_static(
            br#"{"modo":"auto","pessoa":"outra"}"#,
        ))
        .unwrap_err();
        assert_eq!(e.status, 400);
    }

    #[test]
    fn escolher_vinculos_padrao_casa_por_slug_e_fallback_pasta_unica() {
        let areas = vec!["trabalho".to_owned(), "marketing".to_owned()];

        // Pasta padrão Linux (~corppane/areas/trabalho) e Windows container (/workspaces/trabalho)
        assert_eq!(
            escolher_vinculos_padrao(
                &["/home/ana/corppane/areas/trabalho".to_owned()],
                &areas,
            ),
            vec![(
                "trabalho".to_owned(),
                "/home/ana/corppane/areas/trabalho".to_owned()
            )]
        );
        assert_eq!(
            escolher_vinculos_padrao(
                &[
                    "/workspaces/trabalho".to_owned(),
                    "/workspaces/marketing".to_owned()
                ],
                &areas,
            ),
            vec![
                ("trabalho".to_owned(), "/workspaces/trabalho".to_owned()),
                ("marketing".to_owned(), "/workspaces/marketing".to_owned()),
            ]
        );

        // Pasta existente única com outro nome (ex.: /home/ana/meu-repo) cai no fallback da área trabalho
        assert_eq!(
            escolher_vinculos_padrao(&["/home/ana/meu-repo".to_owned()], &areas),
            vec![("trabalho".to_owned(), "/home/ana/meu-repo".to_owned())]
        );

        // Múltiplas pastas sem match de slug não adivinham área errada
        assert!(
            escolher_vinculos_padrao(
                &["/home/ana/a".to_owned(), "/home/ana/b".to_owned()],
                &areas,
            )
            .is_empty()
        );

        // Caminhos inválidos são ignorados
        assert!(
            escolher_vinculos_padrao(&["relativo/trabalho".to_owned()], &areas).is_empty()
        );
    }
}
