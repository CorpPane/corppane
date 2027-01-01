//! S1 (rotas do núcleo para a N3-A): Por ti › Dúvidas e Envios em `/api/v1`.
//!
//! A tela (`web/ativos/js/lazy/n3a-porti.js`) lê `GET /api/v1/por-ti/{duvidas,avisos,envios}`;
//! só `avisos` existia (`c6_avisos.rs`). Este módulo liga as outras duas, sem armazenamento
//! novo e sem migração:
//!
//! - **Dúvidas** são as linhas de `duvidas` (as mesmas do legado `/api/orq/duvidas/*` e do
//!   contador `GET /api/orq/por-ti/resumo`), e responder chama o mesmo domínio
//!   (`ServicoRegras::responder_duvida`), que entrega a resposta à conversa do agente.
//! - **Envios** são as ações externas que um agente preparou e esperam a confirmação da pessoa:
//!   no servidor, os pedidos de conector em `pendente` (`conector_chamadas`, os mesmos de
//!   `c7_conectores.rs` e do `pedidos_conector` do resumo). Confirmar = `aprovar` (roda a
//!   ferramenta); cancelar = `negar`. O `resumo` S-24 é o mesmo do c7 (`Pedido::resumo`).
//!
//! ## Contrato (`ROTAS-FALTANDO-N3A.md` §12; nenhum caderno de backend define estas rotas)
//!
//! | Método | Caminho | Entrada → saída |
//! |---|---|---|
//! | GET | `/api/v1/por-ti/duvidas?area=` | → 200 `{ok, duvidas:[{id, titulo, pergunta, opcoes, contexto, origem, agente, sessao, conversa_id, area, criada_em, criado_em, respondida, resumo, pode_responder}]}` |
//! | POST | `/api/v1/por-ti/duvidas/{id}/responder` | `{texto \| opcao \| opcoes:[1], resumo, visto_ate_evento_id?, origem_entrada}` → 200 `{ok, duvida:{id, respondida, respondida_em, executor, item}}`; `409 duvida.ja_respondida` |
//! | GET | `/api/v1/por-ti/envios?area=` | → 200 `{ok, envios:[{id, titulo, canal, destino, acao, previa, parametros, agente, conversa_id, area, criado_em, situacao, resumo, pode_responder}]}` |
//! | POST | `/api/v1/por-ti/envios/{id}/responder` | `{decisao:"confirmar"\|"cancelar", resumo, origem_entrada, motivo?}` → 200 `{ok, envio:{id, situacao, estado, entregue}}`; `409 envio.ja_decidido` |
//!
//! - **Quem:** só pessoa (`tipo_ator == pessoa`, S-24); serviço → `403`. Conta `so_apps` ou sem
//!   linha em `auth_contas` não tem dúvida nem envio: o `GET` devolve lista vazia (como o
//!   `GET /por-ti/avisos` faz para conta sem linha) e o `POST` dá `403 acesso.somente_apps` /
//!   `401`. Aparelho `leitura` lê e não responde (`403 auth.aparelho_somente_leitura`).
//! - **Isolamento:** o item é da pessoa (`email` = identidade resolvida, a chave do legado) e da
//!   área do item (dúvida: `duvidas.area_trabalho`, senão a da conversa, senão a da mãe; envio: a
//!   da conversa, senão a da mãe; vazia = área da casa). A lista mostra só as áreas ativas que a
//!   pessoa vê (`?area=` restringe a uma delas; área que ela não vê dá lista vazia, sem oráculo).
//!   Responder exige escrita na área (`somente_leitura` → `403 acesso.somente_leitura`).
//!   Inexistente, alheio ou de área que ela não vê: o mesmo `404`.
//! - **S-24:** `resumo` é montado pelo servidor e tem de voltar **exato** no `POST` (comparação
//!   em tempo constante; outro → `409 …resumo_divergente`). Na dúvida, prende id, título,
//!   pergunta, opções e contexto; no envio, o do c7 (id, conector, ferramenta, argumentos).
//! - **Mutação:** `X-Nucleo-Acao: 1` e `Idempotency-Key` obrigatórios; conferências e domínio
//!   dentro de `com_idempotencia` (o replay devolve a resposta guardada; chave nova depois de
//!   decidido → `409`). Na dúvida, `visto_ate_evento_id` passa por `api::validar_visto_ate`
//!   (cursor `g1:<n>`; `origem_entrada = fila_offline` o exige, com TTL de 24 h). No envio,
//!   `fila_offline` é recusada (`422 envio.fila_offline_recusada`): confirmar roda ação externa.
//! - **Eventos:** SSE `por_ti.duvida` / `por_ti.envio` só para a pessoa, com `{tipo, id}` (sem
//!   texto); o envio também emite `conector.pedido_decidido` (o mesmo do legado e do c7).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_conectores::conectores::PessoaConector;
use nucleo_fundacao::Recusa;
use nucleo_regras::regras::EntradaResponderDuvida;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use subtle::ConstantTimeEq;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::c7_conectores::{Pedido, SQL_COLUNAS, area_efetiva, parametros, pedido_da_linha};
use crate::i2_comum::{
    agora_ms, com_idempotencia, exigir_acao, exigir_chave_idempotencia, exigir_humano,
};
use crate::nucleo::{NucleoDominio, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};
use crate::{Publico, Srv, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco S1 de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/por-ti/duvidas"),
    ("POST", "/api/v1/por-ti/duvidas/{id}/responder"),
    ("POST", "/api/v1/por-ti/duvidas/{id}/descartar"),
    ("GET", "/api/v1/por-ti/envios"),
    ("POST", "/api/v1/por-ti/envios/{id}/responder"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login: nenhum.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/por-ti/duvidas", get(listar_duvidas))
        .route(
            "/api/v1/por-ti/duvidas/{id}/responder",
            post(responder_duvida),
        )
        .route(
            "/api/v1/por-ti/duvidas/{id}/descartar",
            post(descartar_duvida),
        )
        .route("/api/v1/por-ti/envios", get(listar_envios))
        .route(
            "/api/v1/por-ti/envios/{id}/responder",
            post(responder_envio),
        )
}

/// Teto de itens devolvidos por lista (os mais novos primeiro).
const TETO_LISTA: i64 = 200;
/// Teto da resposta em texto (o mesmo do domínio, `regras.rs` `responder_duvida`).
const MAX_RESPOSTA: usize = 8_000;
/// Teto do `resumo` aceito no corpo (o do servidor tem bem menos).
const MAX_RESUMO: usize = 1_024;
/// Teto do `motivo` do cancelamento (o mesmo do domínio de conectores).
const MAX_MOTIVO: usize = 500;
/// Teto da prévia do envio (a tela corta em 20.000).
const MAX_PREVIA: usize = 20_000;
/// Rótulo do resumo da dúvida (S-24).
const ROTULO_RESUMO_DUVIDA: &str = "n3a-por-ti-duvida-v1";
/// Valores aceitos de `origem_entrada` (a tela manda `app`; a fila offline, `fila_offline`).
const ORIGENS_ENTRADA: &[&str] = &["app", "fila_offline"];

// ------------------------------------------------------------ quem chama

/// Pessoa, domínio, e-mail e `usuario` da identidade (a chave de `duvidas` e
/// `conector_chamadas`). `completo` é falso para `so_apps` e para conta sem linha.
struct Quem<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    email: String,
    usuario: String,
    escopo: Option<String>,
    aparelho_leitura: bool,
}

impl Quem<'_> {
    fn completo(&self) -> bool {
        self.escopo.as_deref() == Some("completo")
    }

    /// Para o `POST`: conta `completo` e aparelho que não é só de leitura.
    fn exigir_resposta(&self) -> Result<(), ErroApi> {
        match self.escopo.as_deref() {
            Some("completo") => {}
            Some(_) => {
                return Err(ErroApi::novo(
                    403,
                    "acesso.somente_apps",
                    "Conta com acesso só a apps não responde dúvida nem envio.",
                    false,
                ));
            }
            None => {
                return Err(ErroApi::novo(
                    401,
                    "acesso.nao_autenticado",
                    "Conta ausente.",
                    false,
                ));
            }
        }
        if self.aparelho_leitura {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Aparelho com escopo leitura não responde dúvida nem envio.",
                false,
            ));
        }
        Ok(())
    }
}

async fn quem<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<Quem<'a>, ErroApi> {
    // S-24: serviço (ponte, token de máquina) nunca lê nem responde o Por ti.
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let escopo: Option<String> =
        sqlx::query_scalar("SELECT escopo_acesso FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: consultar conta: {e}")))?;
    let aparelho_leitura = match cred.escopo_aparelho.as_deref() {
        None | Some("operacao" | "admin") => false,
        Some("leitura") => true,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
    };
    // C-B1: a mesma chave que o legado grava em `duvidas.email` e `conector_chamadas.email`.
    let ident_res = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    Ok(Quem {
        ator,
        nucleo,
        email: ident_res.email,
        usuario: ident_res.usuario,
        escopo,
        aparelho_leitura,
    })
}

/// Áreas ativas que a pessoa vê, com `true` onde ela escreve (papel diferente de `somente_leitura`).
async fn areas_da_pessoa(q: &Quem<'_>) -> Result<HashMap<String, bool>, ErroApi> {
    let lista = q.nucleo.areas_srv.listar_para_ator(&q.ator, false).await?;
    Ok(lista
        .into_iter()
        .filter(|(a, papel, _)| !a.arquivada && papel.is_some())
        .map(|(a, papel, _)| {
            let escreve = papel.as_deref().is_some_and(|p| p != "somente_leitura");
            (a.id, escreve)
        })
        .collect())
}

/// `?area=`: ausente ou vazio = todas as que a pessoa vê; senão um id curto e ASCII seguro.
fn area_da_consulta(q: &HashMap<String, String>) -> Result<Option<String>, ErroApi> {
    match q.get("area").map(|a| a.trim()) {
        None | Some("") => Ok(None),
        Some(a)
            if a.len() <= 64
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
        {
            Ok(Some(a.to_owned()))
        }
        Some(_) => Err(ErroApi::invalido("area inválida.")),
    }
}

/// Escrita na área do item: não vê → o `404` do item; só lê → `403`.
fn conferir_escrita(
    areas: &HashMap<String, bool>,
    area: &str,
    nao_encontrado: fn() -> ErroApi,
) -> Result<(), ErroApi> {
    match areas.get(area) {
        None => Err(nao_encontrado()),
        Some(false) => Err(ErroApi::novo(
            403,
            "acesso.somente_leitura",
            "Nesta área tu só lê: quem escreve nela é que responde.",
            false,
        )),
        Some(true) => Ok(()),
    }
}

// ------------------------------------------------------------ apoio

/// Por ti é dado pessoal: nunca em cache.
fn resposta_privada(status: StatusCode, corpo: Value) -> Response {
    let mut r = (status, axum::Json(corpo)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn duvida_nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "duvida.nao_encontrada",
        "Dúvida não encontrada.",
        false,
    )
}

fn envio_nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "envio.nao_encontrado", "Envio não encontrado.", false)
}

fn corpo_invalido(m: &str) -> ErroApi {
    ErroApi::novo(400, "pedido.invalido", m, false)
}

fn iguais_ct(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Id do caminho: só dígitos ASCII (1..=19) e positivo; fora disso, o `404` do item.
fn id_do_caminho(id: &str, nao_encontrado: fn() -> ErroApi) -> Result<i64, ErroApi> {
    if id.is_empty() || id.len() > 19 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(nao_encontrado());
    }
    match id.parse::<i64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(nao_encontrado()),
    }
}

/// Objeto JSON do corpo; `quem` → `422` (S-24: quem responde vem da sessão).
fn mapa_do_corpo(corpo: &Bytes) -> Result<Map<String, Value>, ErroApi> {
    let mapa: Map<String, Value> = serde_json::from_slice(corpo)
        .map_err(|_| corpo_invalido("Corpo JSON inválido: esperado um objeto."))?;
    if mapa.contains_key("quem") {
        return Err(ErroApi::novo(
            422,
            "contrato.campo_proibido",
            "Quem responde vem da sessão: o corpo não leva 'quem'.",
            false,
        ));
    }
    Ok(mapa)
}

fn conferir_resumo_e_origem(resumo: &str, origem: &str) -> Result<(), ErroApi> {
    if resumo.is_empty() || resumo.chars().count() > MAX_RESUMO {
        return Err(corpo_invalido("resumo obrigatório (até 1024 caracteres)."));
    }
    if !ORIGENS_ENTRADA.contains(&origem) {
        return Err(corpo_invalido(
            "origem_entrada inválida (use app ou fila_offline).",
        ));
    }
    Ok(())
}

/// `Vec<String>` de um texto JSON de lista (o formato de `duvidas.opcoes`); outra coisa = vazio.
fn lista_de_textos(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<Value>>(s)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect()
}

// ------------------------------------------------------------ Dúvidas

/// Área da dúvida como o legado a situa (`nucleo_rotas_api::area_do_objeto`, `get_por_ti_resumo`).
const SQL_DUVIDAS: &str = "SELECT d.id, d.titulo, d.pergunta, d.opcoes, d.contexto, d.origem, \
            d.estado, d.criado_em, d.conversa_id, COALESCE(c.agente, '') AS agente, c.sessao, \
            CASE WHEN d.area_trabalho != '' THEN d.area_trabalho \
                 ELSE COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') END AS area \
     FROM duvidas d \
     LEFT JOIN conversas c ON c.id = d.conversa_id AND c.email = d.email \
     LEFT JOIN conversas mae ON mae.id = c.mae_id";

/// Linha de `duvidas` que estas rotas leem.
struct Duvida {
    id: i64,
    titulo: String,
    pergunta: String,
    opcoes: String,
    contexto: String,
    origem: String,
    estado: String,
    criado_em: i64,
    conversa_id: i64,
    agente: String,
    sessao: Option<String>,
    area: String,
}

fn duvida_da_linha(r: &sqlx::sqlite::SqliteRow) -> Duvida {
    Duvida {
        id: r.try_get("id").unwrap_or(0),
        titulo: r.try_get("titulo").unwrap_or_default(),
        pergunta: r.try_get("pergunta").unwrap_or_default(),
        opcoes: r.try_get("opcoes").unwrap_or_default(),
        contexto: r.try_get("contexto").unwrap_or_default(),
        origem: r.try_get("origem").unwrap_or_default(),
        estado: r.try_get("estado").unwrap_or_default(),
        criado_em: r.try_get("criado_em").unwrap_or(0),
        conversa_id: r.try_get("conversa_id").unwrap_or(0),
        agente: r.try_get("agente").unwrap_or_default(),
        sessao: r.try_get::<Option<String>, _>("sessao").ok().flatten(),
        area: r.try_get("area").unwrap_or_default(),
    }
}

/// Resumo da dúvida (S-24), montado só pelo servidor: `"duvida <id> · <16 hex>"`, com os 16 hex
/// do `sha256(rótulo \0 id \0 titulo \0 pergunta \0 opcoes \0 contexto)`.
fn resumo_duvida(id: i64, titulo: &str, pergunta: &str, opcoes: &str, contexto: &str) -> String {
    let base = format!("{ROTULO_RESUMO_DUVIDA}\0{id}\0{titulo}\0{pergunta}\0{opcoes}\0{contexto}");
    let h = util::sha256_hex(base.as_bytes());
    let curto = h.get(..16).unwrap_or(h.as_str());
    format!("duvida {id} · {curto}")
}

impl Duvida {
    fn resumo(&self) -> String {
        resumo_duvida(
            self.id,
            &self.titulo,
            &self.pergunta,
            &self.opcoes,
            &self.contexto,
        )
    }
}

/// `GET /api/v1/por-ti/duvidas`: as dúvidas abertas (e as respondidas que ainda não chegaram ao
/// agente) da pessoa, nas áreas que ela vê.
async fn listar_duvidas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(consulta): Query<HashMap<String, String>>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let filtro_area = area_da_consulta(&consulta)?;
    if !q.completo() {
        return Ok(resposta_privada(
            StatusCode::OK,
            json!({ "ok": true, "duvidas": [] }),
        ));
    }
    let areas = areas_da_pessoa(&q).await?;
    let corte_respondida_ms = agora_ms().saturating_sub(300_000);
    let sql = format!(
        "{SQL_DUVIDAS} WHERE d.email = ?1 \
          AND (d.estado = 'aberta' OR (d.estado = 'respondida' AND d.conversa_id > 0 AND COALESCE(d.respondida_em, d.criado_em) >= ?3)) \
         ORDER BY d.id DESC LIMIT ?2"
    );
    let linhas = sqlx::query(&sql)
        .bind(&q.email)
        .bind(TETO_LISTA)
        .bind(corte_respondida_ms)
        .fetch_all(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: listar duvidas: {e}")))?;
    let mut duvidas = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let d = duvida_da_linha(r);
        let area = area_efetiva(q.nucleo, &d.area);
        let Some(&escreve) = areas.get(&area) else {
            continue;
        };
        if filtro_area.as_deref().is_some_and(|f| f != area) {
            continue;
        }
        let aberta = d.estado == "aberta";
        duvidas.push(json!({
            "id": d.id.to_string(),
            "titulo": &d.titulo,
            "pergunta": &d.pergunta,
            "opcoes": lista_de_textos(&d.opcoes),
            "contexto": &d.contexto,
            "origem": &d.origem,
            "agente": &d.agente,
            "sessao": &d.sessao,
            "conversa_id": if d.conversa_id > 0 { json!(d.conversa_id) } else { Value::Null },
            "area": area,
            "criada_em": d.criado_em,
            "criado_em": d.criado_em,
            "respondida": !aberta,
            "resumo": d.resumo(),
            "pode_responder": aberta && escreve && !q.aparelho_leitura,
            "pode_descartar": escreve && !q.aparelho_leitura,
        }));
    }
    enriquecer_duvidas_com_permissoes(
        q.nucleo,
        &q.ator.pessoa,
        &q.email,
        q.ator.papel == crate::config::Papel::Administrador,
        q.aparelho_leitura,
        &areas,
        &mut duvidas,
    )
    .await;
    Ok(resposta_privada(
        StatusCode::OK,
        json!({ "ok": true, "duvidas": duvidas }),
    ))
}

/// Extrai IDs prefixados (ex.: `sp24_...`, `ac_...`) citados num texto livre, sem duplicatas.
fn extrair_ids_prefixo(texto: &str, prefixo: &str, min_len: usize, out: &mut Vec<String>) {
    let bytes = texto.as_bytes();
    let pbytes = prefixo.as_bytes();
    if bytes.len() < min_len || pbytes.is_empty() {
        return;
    }
    let mut i = 0usize;
    while i + pbytes.len() <= bytes.len() {
        if &bytes[i..i + pbytes.len()] == pbytes {
            let antes_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
            if antes_ok {
                let mut j = i + pbytes.len();
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                let len = j - i;
                if len >= min_len && len <= 64 {
                    let cand = &texto[i..j];
                    if !out.iter().any(|x| x == cand) {
                        out.push(cand.to_owned());
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

fn id_duvida_de_valor(v: &Value) -> Option<i64> {
    match v.get("id") {
        Some(Value::Number(n)) => n.as_i64().filter(|id| *id > 0),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok().filter(|id| *id > 0),
        _ => None,
    }
}

fn conversa_id_de_valor(v: &Value) -> i64 {
    match v.get("conversa_id") {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0).max(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0).max(0),
        _ => 0,
    }
}

fn textos_da_duvida(v: &Value, sp24: &mut Vec<String>, ac: &mut Vec<String>) {
    for campo in ["titulo", "pergunta", "texto", "contexto"] {
        if let Some(s) = v.get(campo).and_then(Value::as_str) {
            extrair_ids_prefixo(s, "sp24_", 10, sp24);
            extrair_ids_prefixo(s, "ac_", 6, ac);
        }
    }
    match v.get("opcoes") {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    extrair_ids_prefixo(s, "sp24_", 10, sp24);
                    extrair_ids_prefixo(s, "ac_", 6, ac);
                } else if let Some(s) = item.get("rotulo").and_then(Value::as_str) {
                    extrair_ids_prefixo(s, "sp24_", 10, sp24);
                    extrair_ids_prefixo(s, "ac_", 6, ac);
                }
            }
        }
        Some(Value::String(raw)) => {
            extrair_ids_prefixo(raw, "sp24_", 10, sp24);
            extrair_ids_prefixo(raw, "ac_", 6, ac);
        }
        _ => {}
    }
}

fn prioridade_permissao_vinculada(v: &Value) -> (u8, u8, i64) {
    let estado = v.get("estado").and_then(Value::as_str).unwrap_or("");
    let reexec = v
        .get("pode_reexecutar_expirado")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let faixa = match estado {
        "pendente" => 0,
        "expirado" if reexec => 1,
        "aprovado" => 2,
        _ => 3,
    };
    let mencionado = u8::from(
        !v.get("mencionado_na_duvida")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let criado = v.get("criado_em").and_then(Value::as_i64).unwrap_or(0);
    (faixa, mencionado, -criado)
}

/// Dobra acentos PT-BR para ASCII minúsculo (outros chars não-ASCII viram espaço) para busca
/// segura de palavras e janelas sem risco de quebrar fronteiras UTF-8.
fn normalizar_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = match ch {
            'A'..='Z' => ch.to_ascii_lowercase(),
            'a'..='z' | '0'..='9' | '@' | '_' | '-' | '/' | '.' | ' ' | '\n' | '\t' => ch,
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
            'ç' | 'Ç' => 'c',
            _ => ' ',
        };
        out.push(c);
    }
    out
}

fn texto_completo_duvida(v: &Value) -> String {
    let mut partes = Vec::new();
    for campo in ["titulo", "pergunta", "texto", "contexto"] {
        if let Some(s) = v.get(campo).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            partes.push(s.to_owned());
        }
    }
    match v.get("opcoes") {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    partes.push(s.to_owned());
                } else if let Some(s) = item.get("rotulo").and_then(Value::as_str) {
                    partes.push(s.to_owned());
                }
            }
        }
        Some(Value::String(raw)) => partes.push(raw.to_owned()),
        _ => {}
    }
    partes.join("\n")
}

fn eh_char_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn contem_palavra(texto_norm: &str, termo_norm: &str) -> bool {
    let tb = texto_norm.as_bytes();
    let nb = termo_norm.as_bytes();
    if nb.len() < 2 || tb.len() < nb.len() {
        return false;
    }
    let mut i = 0usize;
    while let Some(rel) = texto_norm[i..].find(termo_norm) {
        let pos = i + rel;
        let antes_ok = pos == 0 || !eh_char_ident(tb[pos - 1]);
        let fim = pos + nb.len();
        let depois_ok = fim == tb.len() || !eh_char_ident(tb[fim]);
        if antes_ok && depois_ok {
            return true;
        }
        i = pos + 1;
    }
    false
}

/// Extrai menções `@slug` ignorando endereços de e-mail (`user@dominio.com`).
fn extrair_mencoes_arroba(texto_norm: &str) -> Vec<(String, usize)> {
    let tb = texto_norm.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tb.len() {
        if tb[i] == b'@' {
            let antes_ok = i == 0
                || (!tb[i - 1].is_ascii_alphanumeric()
                    && !matches!(tb[i - 1], b'.' | b'_' | b'-' | b'+'));
            if antes_ok {
                let ini = i + 1;
                let mut j = ini;
                while j < tb.len() && eh_char_ident(tb[j]) {
                    j += 1;
                }
                if j > ini + 1 && j - ini <= 64 {
                    out.push((texto_norm[ini..j].to_owned(), i));
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn tem_intencao_acesso_servidor(texto_norm: &str) -> bool {
    const PISTAS: &[&str] = &[
        "operar_com_aprovacao",
        "operar com aprovacao",
        "somente_leitura",
        "somente leitura",
        "servidores_ssh_permissoes",
        "orq.servidor",
        "conexoes/servidores",
        "acesso ssh",
        "acesso ao servidor",
        "dar acesso",
        "permiss",
        "liberar",
        "libere",
        "liberado",
        "liberei",
        "conceder",
        "nao aparece",
        "sem acesso",
        "habilitar",
        "autorizar",
    ];
    PISTAS.iter().any(|p| texto_norm.contains(p))
}

fn tem_intencao_acesso_conector(texto_norm: &str) -> bool {
    const PISTAS_CON: &[&str] = &[
        "conector",
        "pede_aprovacao",
        "leitura_escrita",
        "orq.conector",
    ];
    const PISTAS_ACAO: &[&str] = &[
        "permiss",
        "liberar",
        "liberado",
        "liberei",
        "conceder",
        "sem acesso",
        "habilitar",
        "nao aparece",
        "autorizar",
        "pede_aprovacao",
        "leitura_escrita",
    ];
    PISTAS_CON.iter().any(|p| texto_norm.contains(p))
        && PISTAS_ACAO.iter().any(|p| texto_norm.contains(p))
}

fn nivel_ssh_sugerido(texto_norm: &str) -> &'static str {
    if texto_norm.contains("operar_com_aprovacao") || texto_norm.contains("operar com aprovacao") {
        "operar_com_aprovacao"
    } else if texto_norm.contains("somente_leitura")
        || texto_norm.contains("somente leitura")
        || texto_norm.contains("read only")
        || texto_norm.contains("read-only")
    {
        "somente_leitura"
    } else if texto_norm.contains("operar direto") {
        "operar"
    } else {
        "operar_com_aprovacao"
    }
}

fn ordem_nivel_ssh(nivel: &str) -> u8 {
    match nivel {
        "somente_leitura" => 1,
        "operar_com_aprovacao" => 2,
        "operar" => 3,
        _ => 0,
    }
}

fn nivel_conector_tela(nivel_db: &str) -> &'static str {
    match nivel_db {
        "leitura" => "leitura",
        "aprovar" => "pede_aprovacao",
        "livre" => "leitura_escrita",
        _ => "nao",
    }
}

fn nivel_conector_sugerido(texto_norm: &str) -> &'static str {
    if texto_norm.contains("leitura_escrita") || texto_norm.contains("leitura e escrita") {
        "leitura_escrita"
    } else if (texto_norm.contains("somente leitura") || texto_norm.contains("read only"))
        && !texto_norm.contains("escrita")
    {
        "leitura"
    } else {
        "pede_aprovacao"
    }
}

fn ordem_nivel_conector(nivel_tela: &str) -> u8 {
    match nivel_tela {
        "leitura" => 1,
        "pede_aprovacao" => 2,
        "leitura_escrita" => 3,
        _ => 0,
    }
}

#[derive(Clone)]
struct FuncLinha {
    id: i64,
    slug: String,
    slug_norm: String,
    nome: String,
}

fn escolher_funcionario_alvo<'a>(
    texto_norm: &str,
    alvos_mencionados: &[&str],
    funcs: &'a [FuncLinha],
    func_conversa: Option<i64>,
    agente_str: &str,
) -> Option<&'a FuncLinha> {
    let por_slug: HashMap<&str, &FuncLinha> =
        funcs.iter().map(|f| (f.slug_norm.as_str(), f)).collect();
    let da_conversa = func_conversa
        .and_then(|fid| funcs.iter().find(|f| f.id == fid))
        .or_else(|| {
            let norm = normalizar_ascii(agente_str).trim().to_owned();
            if norm.is_empty() {
                None
            } else {
                por_slug.get(norm.as_str()).copied().or_else(|| {
                    funcs
                        .iter()
                        .find(|f| normalizar_ascii(&f.nome).trim() == norm)
                })
            }
        });

    let mencoes = extrair_mencoes_arroba(texto_norm);
    let mut melhor: Option<(&FuncLinha, i32, usize)> = None;
    const PALAVRAS_PERTO: &[&str] = &[
        "operar_com_aprovacao",
        "operar com aprovacao",
        "somente_leitura",
        "somente leitura",
        "orq.servidor",
        "servidores_ssh",
        "permiss",
        "liberar",
        "liberado",
        "liberei",
        "salvei",
        "salvar",
        "mude",
        "conceder",
        "habilitar",
        "pede_aprovacao",
        "leitura_escrita",
        "conector",
    ];

    for (slug_m, pos) in mencoes {
        let Some(&func) = por_slug.get(slug_m.as_str()) else {
            continue;
        };
        let ini = pos.saturating_sub(140);
        let fim = (pos + slug_m.len() + 140).min(texto_norm.len());
        let janela = &texto_norm[ini..fim];
        let mut pontos = 0i32;
        if alvos_mencionados
            .iter()
            .any(|alvo| contem_palavra(janela, alvo))
        {
            pontos += 4;
        }
        if PALAVRAS_PERTO.iter().any(|p| janela.contains(p)) {
            pontos += 3;
        }
        let antes = &texto_norm[pos.saturating_sub(12)..pos];
        if antes.ends_with("para o ")
            || antes.ends_with("para ")
            || antes.ends_with("pro ")
            || antes.ends_with("mude ")
            || antes.ends_with("salvei ")
        {
            pontos += 2;
        }
        if da_conversa.is_some_and(|c| c.id == func.id) {
            pontos += 1;
        }
        if pontos >= 2 {
            let substituir = match melhor {
                None => true,
                Some((_, p_atual, pos_atual)) => {
                    pontos > p_atual || (pontos == p_atual && pos < pos_atual)
                }
            };
            if substituir {
                melhor = Some((func, pontos, pos));
            }
        }
    }
    melhor.map(|(f, _, _)| f).or(da_conversa)
}

/// Anexa `permissoes_vinculadas` (`servidor_s24`, `admin_chat`, `conector`) a cada dúvida do slice.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn enriquecer_duvidas_com_permissoes(
    nucleo: &Arc<NucleoDominio>,
    pessoa_casca: &str,
    email: &str,
    eh_admin: bool,
    aparelho_leitura: bool,
    areas: &HashMap<String, bool>,
    duvidas: &mut [Value],
) {
    if duvidas.is_empty() {
        return;
    }
    let mut refs_s24: Vec<crate::servidores_rotas::RefDuvidaS24> =
        Vec::with_capacity(duvidas.len());
    let mut meta_duvidas: Vec<(i64, bool, i64, Vec<String>, String, String)> =
        Vec::with_capacity(duvidas.len());

    for d in duvidas.iter() {
        let Some(did) = id_duvida_de_valor(d) else {
            continue;
        };
        let area_raw = d
            .get("area")
            .or_else(|| d.get("area_trabalho"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let area = area_efetiva(nucleo, area_raw);
        let escreve = areas.get(&area).copied().unwrap_or(false);
        let cid = conversa_id_de_valor(d);
        let sessao = d
            .get("sessao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let agente_txt = d
            .get("funcionario")
            .or_else(|| d.get("agente"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let texto_norm = normalizar_ascii(&texto_completo_duvida(d));
        let mut sp24 = Vec::new();
        let mut ac = Vec::new();
        textos_da_duvida(d, &mut sp24, &mut ac);
        refs_s24.push(crate::servidores_rotas::RefDuvidaS24 {
            duvida_id: did,
            escreve,
            conversa_id: cid,
            sessao,
            sp24_mencionados: sp24,
        });
        meta_duvidas.push((did, escreve, cid, ac, texto_norm, agente_txt));
    }
    if refs_s24.is_empty() {
        return;
    }

    let mut por_duvida = crate::servidores_rotas::listar_pedidos_s24_para_duvidas(
        nucleo,
        pessoa_casca,
        email,
        aparelho_leitura,
        &refs_s24,
    )
    .await
    .unwrap_or_default();

    let pool = nucleo.pool_nucleo();
    let agora_s = util::agora_unix();

    // Pedidos administrativos (`admin_chat_pedidos`) pendentes ou citados na dúvida.
    if eh_admin
        && let Ok(rows_ac) = sqlx::query(
            "SELECT id, dominio, acao, titulo, previa, resumo_hmac, conversa_id, estado, \
                    criado_em, vence_em, resultado_json \
               FROM admin_chat_pedidos \
              WHERE solicitante_email = ?1 \
              ORDER BY criado_em DESC LIMIT 200",
        )
        .bind(email)
        .fetch_all(pool)
        .await
    {
        for (did, escreve, cid, ac_mencionados, _, _) in &meta_duvidas {
            for r in &rows_ac {
                let id: String = r.try_get("id").unwrap_or_default();
                let r_cid: Option<i64> = r.try_get("conversa_id").ok().flatten();
                let estado_raw: String = r.try_get("estado").unwrap_or_default();
                let vence_em: i64 = r.try_get("vence_em").unwrap_or(0);
                let mencionado = ac_mencionados.iter().any(|m| m == &id);
                let mesma_conv = *cid > 0 && r_cid == Some(*cid);
                let pendente_valido = estado_raw == "pendente" && vence_em >= agora_s;
                if !mencionado && !(mesma_conv && pendente_valido) {
                    continue;
                }
                let estado_efetivo = if estado_raw == "pendente" && vence_em < agora_s {
                    "expirado"
                } else if estado_raw == "aprovado" {
                    "executado"
                } else {
                    estado_raw.as_str()
                };
                let titulo: String = r.try_get("titulo").unwrap_or_default();
                let dominio: String = r.try_get("dominio").unwrap_or_default();
                let acao: String = r.try_get("acao").unwrap_or_default();
                let previa: String = r.try_get("previa").unwrap_or_default();
                let resumo: String = r.try_get("resumo_hmac").unwrap_or_default();
                let criado_em: i64 = r.try_get("criado_em").unwrap_or(0);
                let res_json: Option<String> = r.try_get("resultado_json").ok().flatten();
                por_duvida.entry(*did).or_default().push(json!({
                    "tipo": "admin_chat",
                    "id": id,
                    "titulo": titulo,
                    "destino": dominio,
                    "acao": acao,
                    "conteudo_cru": previa,
                    "nivel_acao": 2,
                    "estado": estado_efetivo,
                    "expirado": estado_efetivo == "expirado",
                    "criado_em": criado_em,
                    "vence_em": vence_em,
                    "resumo": resumo,
                    "pode_aprovar": pendente_valido && *escreve && !aparelho_leitura,
                    "pode_reexecutar_expirado": false,
                    "mencionado_na_duvida": mencionado,
                    "resultado_resumo": res_json,
                }));
            }
        }
    }

    // Pedidos de conector pendentes (`conector_chamadas`) da mesma conversa.
    let tem_conversa = meta_duvidas.iter().any(|(_, _, cid, _, _, _)| *cid > 0);
    if tem_conversa {
        let sql_con = format!(
            "{SQL_COLUNAS} WHERE p.email = ?1 AND p.estado = 'pendente' ORDER BY p.id DESC LIMIT 200"
        );
        if let Ok(rows_con) = sqlx::query(&sql_con).bind(email).fetch_all(pool).await {
            for (did, escreve, cid, _, _, _) in &meta_duvidas {
                if *cid <= 0 {
                    continue;
                }
                for r in &rows_con {
                    let r_cid: Option<i64> = r.try_get("conversa_id").ok().flatten();
                    if r_cid != Some(*cid) {
                        continue;
                    }
                    let p = pedido_da_linha(r);
                    let nome: String = r.try_get("conector_nome").unwrap_or_default();
                    let conector = if nome.is_empty() {
                        if p.slug.is_empty() {
                            "conector".to_owned()
                        } else {
                            p.slug.clone()
                        }
                    } else {
                        nome
                    };
                    let criado_em: i64 = r.try_get("criado_em").unwrap_or(0);
                    por_duvida.entry(*did).or_default().push(json!({
                        "tipo": "conector",
                        "id": p.id.to_string(),
                        "titulo": format!("{} em {conector}", p.ferramenta),
                        "destino": conector,
                        "acao": p.ferramenta,
                        "conteudo_cru": previa_envio(&p.argumentos),
                        "nivel_acao": 2,
                        "estado": "pendente",
                        "expirado": false,
                        "criado_em": criado_em,
                        "resumo": p.resumo(),
                        "pode_aprovar": *escreve && !aparelho_leitura,
                        "pode_reexecutar_expirado": false,
                        "mencionado_na_duvida": false,
                        "resultado_resumo": Value::Null,
                    }));
                }
            }
        }
    }

    // Concessões de acesso a Servidor SSH (`servidor_acesso`) e Conector (`conector_acesso`)
    // citadas na dúvida (somente administrador humano pode salvar em PUT /permissoes).
    let quer_srv = eh_admin
        && meta_duvidas
            .iter()
            .any(|(_, _, _, _, t, _)| tem_intencao_acesso_servidor(t));
    let quer_con = eh_admin
        && meta_duvidas
            .iter()
            .any(|(_, _, _, _, t, _)| tem_intencao_acesso_conector(t));
    if quer_srv || quer_con {
        let funcs: Vec<FuncLinha> = sqlx::query(
            "SELECT id, slug, nome FROM funcionarios WHERE ativo = 1 ORDER BY id ASC LIMIT 500",
        )
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let id: i64 = r.try_get("id").ok()?;
            let slug: String = r.try_get("slug").ok()?;
            let nome: String = r.try_get("nome").unwrap_or_default();
            let slug_norm = normalizar_ascii(&slug).trim().to_owned();
            if slug_norm.is_empty() {
                None
            } else {
                Some(FuncLinha {
                    id,
                    slug,
                    slug_norm,
                    nome,
                })
            }
        })
        .collect();

        if !funcs.is_empty() {
            let mut conv_func: HashMap<i64, i64> = HashMap::new();
            for (_, _, cid, _, _, _) in &meta_duvidas {
                if *cid > 0
                    && !conv_func.contains_key(cid)
                    && let Ok(Some(Some(fid))) = sqlx::query_scalar::<_, Option<i64>>(
                        "SELECT funcionario_id FROM conversas WHERE id = ?1 AND email = ?2 LIMIT 1",
                    )
                    .bind(*cid)
                    .bind(email)
                    .fetch_optional(pool)
                    .await
                    && fid > 0
                {
                    conv_func.insert(*cid, fid);
                }
            }

            if quer_srv {
                struct SrvLinha {
                    id: String,
                    slug: String,
                    slug_norm: String,
                    nome: String,
                    nome_norm: String,
                    ambiente: String,
                    etag: String,
                    acesso_livre: bool,
                }
                let srvs: Vec<SrvLinha> = sqlx::query(
                    "SELECT id, slug, nome, ambiente, etag, tags_json FROM servidores_ssh ORDER BY nome ASC LIMIT 256",
                )
                .fetch_all(pool)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| {
                    let id: String = r.try_get("id").ok()?;
                    let slug: String = r.try_get("slug").ok()?;
                    let slug_norm = normalizar_ascii(&slug).trim().to_owned();
                    if slug_norm.len() < 2 {
                        return None;
                    }
                    let nome: String = r.try_get("nome").unwrap_or_default();
                    let nome_norm = normalizar_ascii(&nome).trim().to_owned();
                    let tags_raw: String = r.try_get("tags_json").unwrap_or_default();
                    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                    let acesso_livre = tags
                        .iter()
                        .any(|t| crate::servidores_rotas::eh_tag_acesso_livre(t));
                    Some(SrvLinha {
                        id,
                        slug,
                        slug_norm,
                        nome,
                        nome_norm,
                        ambiente: r.try_get("ambiente").unwrap_or_default(),
                        etag: r.try_get("etag").unwrap_or_default(),
                        acesso_livre,
                    })
                })
                .collect();

                if !srvs.is_empty() {
                    struct PermSrvAtual {
                        nivel: String,
                        pastas: Vec<String>,
                        negados: Vec<String>,
                    }
                    let mut perm_srv: HashMap<(String, i64), PermSrvAtual> = HashMap::new();
                    if let Ok(rows_ps) = sqlx::query(
                        "SELECT servidor_id, funcionario_id, nivel_permissao, \
                                pastas_permitidas_json, comandos_negados_extra_json \
                           FROM servidores_ssh_permissoes",
                    )
                    .fetch_all(pool)
                    .await
                    {
                        for r in rows_ps {
                            if let (Ok(sid), Ok(fid), Ok(niv)) = (
                                r.try_get::<String, _>("servidor_id"),
                                r.try_get::<i64, _>("funcionario_id"),
                                r.try_get::<String, _>("nivel_permissao"),
                            ) {
                                let pastas_raw: String =
                                    r.try_get("pastas_permitidas_json").unwrap_or_default();
                                let neg_raw: String =
                                    r.try_get("comandos_negados_extra_json").unwrap_or_default();
                                let pastas: Vec<String> =
                                    serde_json::from_str(&pastas_raw).unwrap_or_default();
                                let neg: Vec<String> =
                                    serde_json::from_str(&neg_raw).unwrap_or_default();
                                perm_srv.insert(
                                    (sid, fid),
                                    PermSrvAtual {
                                        nivel: niv,
                                        pastas,
                                        negados: neg,
                                    },
                                );
                            }
                        }
                    }

                    for (did, escreve, cid, _, texto_norm, agente_txt) in &meta_duvidas {
                        if !tem_intencao_acesso_servidor(texto_norm) {
                            continue;
                        }
                        let citados: Vec<&SrvLinha> = srvs
                            .iter()
                            .filter(|s| {
                                contem_palavra(texto_norm, &s.slug_norm)
                                    || (s.nome_norm.len() >= 4
                                        && contem_palavra(texto_norm, &s.nome_norm))
                            })
                            .collect();
                        if citados.is_empty() {
                            continue;
                        }
                        let nomes_citados: Vec<&str> =
                            citados.iter().map(|s| s.slug_norm.as_str()).collect();
                        let Some(alvo_func) = escolher_funcionario_alvo(
                            texto_norm,
                            &nomes_citados,
                            &funcs,
                            conv_func.get(cid).copied(),
                            agente_txt,
                        ) else {
                            continue;
                        };
                        let sugerido = nivel_ssh_sugerido(texto_norm);
                        for s in citados {
                            let (atual, pastas, negados) = perm_srv
                                .get(&(s.id.clone(), alvo_func.id))
                                .map(|p| (p.nivel.clone(), p.pastas.clone(), p.negados.clone()))
                                .unwrap_or_else(|| {
                                    let base = if s.acesso_livre { "operar" } else { "nenhum" };
                                    (base.to_owned(), Vec::new(), Vec::new())
                                });
                            if ordem_nivel_ssh(&atual) >= ordem_nivel_ssh(sugerido) {
                                continue;
                            }
                            let critico = matches!(s.ambiente.as_str(), "producao" | "banco");
                            let nivel_n3 =
                                sugerido == "operar" || (critico && ordem_nivel_ssh(sugerido) >= 2);
                            por_duvida.entry(*did).or_default().push(json!({
                                "tipo": "servidor_acesso",
                                "id": format!("srv_acesso:{}:{}", s.id, alvo_func.id),
                                "titulo": format!("Liberar acesso em {} para @{}", s.slug, alvo_func.slug),
                                "servidor_id": s.id,
                                "servidor_slug": s.slug,
                                "servidor_nome": s.nome,
                                "destino": s.slug,
                                "ambiente": s.ambiente,
                                "etag": s.etag,
                                "funcionario_id": alvo_func.id,
                                "funcionario_slug": alvo_func.slug,
                                "funcionario_nome": alvo_func.nome,
                                "nivel_atual": atual,
                                "nivel_sugerido": sugerido,
                                "pastas_permitidas": pastas,
                                "comandos_negados_extra": negados,
                                "nivel_acao": if nivel_n3 { 3 } else { 2 },
                                "estado": "pendente",
                                "expirado": false,
                                "criado_em": agora_s,
                                "pode_aprovar": *escreve && !aparelho_leitura,
                                "pode_reexecutar_expirado": false,
                                "mencionado_na_duvida": true,
                            }));
                        }
                    }
                }
            }

            if quer_con {
                struct ConLinha {
                    id: i64,
                    slug: String,
                    slug_norm: String,
                    nome: String,
                    nome_norm: String,
                }
                let cons: Vec<ConLinha> = sqlx::query(
                    "SELECT id, slug, nome FROM conectores ORDER BY nome ASC LIMIT 200",
                )
                .fetch_all(pool)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| {
                    let id: i64 = r.try_get("id").ok()?;
                    let slug: String = r.try_get("slug").ok()?;
                    let slug_norm = normalizar_ascii(&slug).trim().to_owned();
                    if slug_norm.len() < 2 {
                        return None;
                    }
                    let nome: String = r.try_get("nome").unwrap_or_default();
                    let nome_norm = normalizar_ascii(&nome).trim().to_owned();
                    Some(ConLinha {
                        id,
                        slug,
                        slug_norm,
                        nome,
                        nome_norm,
                    })
                })
                .collect();

                if !cons.is_empty() {
                    let mut perm_con: HashMap<(i64, i64), String> = HashMap::new();
                    if let Ok(rows_cf) = sqlx::query(
                        "SELECT conector_id, funcionario_id, nivel FROM conectores_funcionario",
                    )
                    .fetch_all(pool)
                    .await
                    {
                        for r in rows_cf {
                            if let (Ok(cid_c), Ok(fid), Ok(niv)) = (
                                r.try_get::<i64, _>("conector_id"),
                                r.try_get::<i64, _>("funcionario_id"),
                                r.try_get::<String, _>("nivel"),
                            ) {
                                perm_con.insert((cid_c, fid), nivel_conector_tela(&niv).to_owned());
                            }
                        }
                    }

                    for (did, escreve, cid, _, texto_norm, agente_txt) in &meta_duvidas {
                        if !tem_intencao_acesso_conector(texto_norm) {
                            continue;
                        }
                        let citados: Vec<&ConLinha> = cons
                            .iter()
                            .filter(|c| {
                                contem_palavra(texto_norm, &c.slug_norm)
                                    || (c.nome_norm.len() >= 4
                                        && contem_palavra(texto_norm, &c.nome_norm))
                            })
                            .collect();
                        if citados.is_empty() {
                            continue;
                        }
                        let nomes_citados: Vec<&str> =
                            citados.iter().map(|c| c.slug_norm.as_str()).collect();
                        let Some(alvo_func) = escolher_funcionario_alvo(
                            texto_norm,
                            &nomes_citados,
                            &funcs,
                            conv_func.get(cid).copied(),
                            agente_txt,
                        ) else {
                            continue;
                        };
                        let sugerido = nivel_conector_sugerido(texto_norm);
                        for c in citados {
                            let atual = perm_con
                                .get(&(c.id, alvo_func.id))
                                .cloned()
                                .unwrap_or_else(|| "nao".to_owned());
                            if ordem_nivel_conector(&atual) >= ordem_nivel_conector(sugerido) {
                                continue;
                            }
                            por_duvida.entry(*did).or_default().push(json!({
                                "tipo": "conector_acesso",
                                "id": format!("con_acesso:{}:{}", c.id, alvo_func.id),
                                "titulo": format!("Liberar conector {} para @{}", c.slug, alvo_func.slug),
                                "conector_id": c.id,
                                "conector_slug": c.slug,
                                "conector_nome": c.nome,
                                "destino": c.slug,
                                "funcionario_id": alvo_func.id,
                                "funcionario_slug": alvo_func.slug,
                                "funcionario_nome": alvo_func.nome,
                                "nivel_atual": atual,
                                "nivel_sugerido": sugerido,
                                "nivel_acao": 2,
                                "estado": "pendente",
                                "expirado": false,
                                "criado_em": agora_s,
                                "pode_aprovar": *escreve && !aparelho_leitura,
                                "pode_reexecutar_expirado": false,
                                "mencionado_na_duvida": true,
                            }));
                        }
                    }
                }
            }
        }
    }

    for d in duvidas.iter_mut() {
        let Some(did) = id_duvida_de_valor(d) else {
            continue;
        };
        if let Some(mut lista) = por_duvida.remove(&did) {
            lista.sort_by_key(prioridade_permissao_vinculada);
            if let Some(obj) = d.as_object_mut() {
                obj.insert("permissoes_vinculadas".to_owned(), Value::Array(lista));
            }
        }
    }

    anexar_acoes_subidas_nas_duvidas(pool, email, aparelho_leitura, &meta_duvidas, duvidas).await;
}

fn texto_tem_contexto_subida(texto_norm: &str) -> bool {
    const PISTAS: &[&str] = &[
        "aba subir",
        "mandar subir",
        "mandar de novo",
        "subir de novo",
        "voltar lote",
        "subida",
        "subidas",
        "lote #",
        "lotes #",
        "entrega #",
        "entregas #",
        "release",
        "retirar #",
        "marcar no ar",
    ];
    PISTAS.iter().any(|p| texto_norm.contains(p))
}

fn eh_digito_ascii(b: u8) -> bool {
    b.is_ascii_digit()
}

/// Extrai IDs de lotes (`lote #796`, `lotes #796 e #807`) e IDs gerais `#NNNN` (entregas/lotes)
/// citados em uma dúvida de subida, ignorando o próprio `duvida_id`, `conversa_id` e menções
/// explícitas a `duvida #...` / `conversa #...` / `chat #...`.
fn extrair_refs_subidas_duvida(texto_norm: &str, did: i64, cid: i64) -> (Vec<i64>, Vec<i64>) {
    if !texto_tem_contexto_subida(texto_norm) {
        return (Vec::new(), Vec::new());
    }
    let bytes = texto_norm.as_bytes();
    let mut lotes: Vec<i64> = Vec::new();
    let mut gerais: Vec<i64> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let ini = i + 1;
            let mut fim = ini;
            while fim < bytes.len() && eh_digito_ascii(bytes[fim]) {
                fim += 1;
            }
            let len = fim - ini;
            if (2..=7).contains(&len)
                && let Ok(num) = texto_norm[ini..fim].parse::<i64>()
                && num > 0
                && num != did
                && num != cid
            {
                let antes_ini = i.saturating_sub(28);
                let antes = texto_norm[antes_ini..i].trim_end();
                let eh_meta = [
                    "duvida",
                    "duvidas",
                    "conversa",
                    "chat",
                    "sessao",
                    "substitui a",
                    "substitui",
                ]
                .iter()
                .any(|kw| antes.ends_with(kw));
                if !eh_meta {
                    let eh_lote = antes.ends_with("lote")
                        || antes.ends_with("lotes")
                        || antes.contains("lotes #")
                        || antes.contains("lote #");
                    if eh_lote {
                        if !lotes.contains(&num) {
                            lotes.push(num);
                        }
                    } else if !gerais.contains(&num) {
                        gerais.push(num);
                    }
                }
            }
            i = fim;
        } else {
            i += 1;
        }
    }
    (lotes, gerais)
}

/// Avalia se a dúvida traz aviso explícito de cautela ou "não mexa" na mesma sentença de `#<id>`.
fn avaliar_cautela_ref(texto_norm: &str, id: i64) -> (bool, bool, Option<&'static str>) {
    let agulha = format!("#{id}");
    let mut nao_mexer = false;
    let mut cautela = false;
    for sent in texto_norm.split(['.', '!', '?', '\n']) {
        let mut pos = 0usize;
        let mut achou = false;
        while let Some(idx) = sent[pos..].find(&agulha) {
            let abs = pos + idx;
            let dep = abs + agulha.len();
            let prox_dig = sent.as_bytes().get(dep).copied().is_some_and(eh_digito_ascii);
            if !prox_dig {
                achou = true;
                break;
            }
            pos = dep;
        }
        if !achou {
            continue;
        }
        if [
            "nao mexa",
            "nao mexe",
            "nao toque",
            "nao tocar",
            "deixe intacto",
            "deixa intacto",
        ]
        .iter()
        .any(|p| sent.contains(p))
        {
            nao_mexer = true;
            cautela = true;
        }
        if [
            "nao mande",
            "nao suba",
            "antes de conferir",
            "nao enviar",
            "nao aprove",
            "nao reenvie",
        ]
        .iter()
        .any(|p| sent.contains(p))
        {
            cautela = true;
        }
    }
    let motivo = if nao_mexer {
        Some("A dúvida orienta a não mexer neste item")
    } else if cautela {
        Some("Cautela citada na dúvida — confira antes de enviar")
    } else {
        None
    };
    (nao_mexer, cautela, motivo)
}

async fn anexar_acoes_subidas_nas_duvidas(
    pool: &sqlx::SqlitePool,
    email: &str,
    aparelho_leitura: bool,
    meta_duvidas: &[(i64, bool, i64, Vec<String>, String, String)],
    duvidas: &mut [Value],
) {
    let mut refs_por_duvida: HashMap<i64, (bool, String, Vec<i64>, Vec<i64>)> = HashMap::new();
    let mut todos_lotes: Vec<i64> = Vec::new();
    let mut todos_ids: Vec<i64> = Vec::new();

    for (did, escreve, cid, _, texto_norm, _) in meta_duvidas {
        let (lotes, gerais) = extrair_refs_subidas_duvida(texto_norm, *did, *cid);
        if lotes.is_empty() && gerais.is_empty() {
            continue;
        }
        for id in &lotes {
            if !todos_lotes.contains(id) {
                todos_lotes.push(*id);
            }
        }
        for id in &gerais {
            if !todos_ids.contains(id) {
                todos_ids.push(*id);
            }
            // IDs curtos citados sem a palavra "lote" (ex.: "Não mexa no #867") também podem ser lote.
            if !todos_lotes.contains(id) {
                todos_lotes.push(*id);
            }
        }
        refs_por_duvida.insert(*did, (*escreve, texto_norm.clone(), lotes, gerais));
    }

    if refs_por_duvida.is_empty() {
        return;
    }

    #[derive(Clone)]
    struct EntLinha {
        id: i64,
        produto: String,
        repo: String,
        branch: String,
        sha: String,
        muda: String,
        estado: String,
        migracao: String,
        lote: Option<i64>,
        sobe: String,
    }

    let mut ent_por_id: HashMap<i64, EntLinha> = HashMap::new();
    let mut ents_por_lote: HashMap<i64, Vec<EntLinha>> = HashMap::new();
    let mut lotes_info: HashMap<i64, (String, Option<i64>)> = HashMap::new();

    if !todos_ids.is_empty() || !todos_lotes.is_empty() {
        let mut conds: Vec<String> = Vec::new();
        let mut idx = 2usize;
        let ids_ph = if !todos_ids.is_empty() {
            let ph = (0..todos_ids.len())
                .map(|k| format!("?{}", idx + k))
                .collect::<Vec<_>>()
                .join(", ");
            idx += todos_ids.len();
            conds.push(format!("id IN ({ph})"));
            Some(ph)
        } else {
            None
        };
        let _ = ids_ph;
        if !todos_lotes.is_empty() {
            let ph = (0..todos_lotes.len())
                .map(|k| format!("?{}", idx + k))
                .collect::<Vec<_>>()
                .join(", ");
            conds.push(format!("lote IN ({ph})"));
        }
        let sql = format!(
            "SELECT id, produto, repo, branch, sha, muda, estado, migracao, lote, sobe \
               FROM entregas \
              WHERE email = ?1 AND ({}) \
              ORDER BY id ASC",
            conds.join(" OR ")
        );
        let mut q = sqlx::query(&sql).bind(email);
        for id in &todos_ids {
            q = q.bind(*id);
        }
        for lid in &todos_lotes {
            q = q.bind(*lid);
        }
        if let Ok(rows) = q.fetch_all(pool).await {
            for r in rows {
                let ent = EntLinha {
                    id: r.try_get("id").unwrap_or(0),
                    produto: r.try_get("produto").unwrap_or_default(),
                    repo: r.try_get("repo").unwrap_or_default(),
                    branch: r.try_get("branch").unwrap_or_default(),
                    sha: r.try_get("sha").unwrap_or_default(),
                    muda: r.try_get("muda").unwrap_or_default(),
                    estado: r.try_get("estado").unwrap_or_default(),
                    migracao: r.try_get("migracao").unwrap_or_default(),
                    lote: r.try_get("lote").ok().flatten(),
                    sobe: r.try_get("sobe").unwrap_or_default(),
                };
                if ent.id > 0 {
                    if let Some(lid) = ent.lote {
                        ents_por_lote.entry(lid).or_default().push(ent.clone());
                    }
                    ent_por_id.insert(ent.id, ent);
                }
            }
        }
    }

    if !todos_lotes.is_empty() {
        let ph = (0..todos_lotes.len())
            .map(|k| format!("?{}", k + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, produto, mandado_em FROM lotes WHERE email = ?1 AND id IN ({ph})"
        );
        let mut q = sqlx::query(&sql).bind(email);
        for lid in &todos_lotes {
            q = q.bind(*lid);
        }
        if let Ok(rows) = q.fetch_all(pool).await {
            for r in rows {
                let lid: i64 = r.try_get("id").unwrap_or(0);
                let prod: String = r.try_get("produto").unwrap_or_default();
                let mandado_em: Option<i64> = r.try_get("mandado_em").ok().flatten();
                if lid > 0 {
                    lotes_info.insert(lid, (prod, mandado_em));
                }
            }
        }
    }

    let entrega_aberta = |e: &EntLinha| matches!(e.estado.as_str(), "pronta" | "aprovada" | "subindo" | "falhou");

    for d in duvidas.iter_mut() {
        let Some(did) = id_duvida_de_valor(d) else {
            continue;
        };
        let Some((escreve, texto_norm, lotes_citados, gerais_citados)) = refs_por_duvida.get(&did) else {
            continue;
        };
        let pode_executar = *escreve && !aparelho_leitura;
        let mut itens: Vec<Value> = Vec::new();
        let mut vistos: std::collections::HashSet<(String, i64)> = std::collections::HashSet::new();

        let montar_lote = |lid: i64, texto: &str| -> Option<Value> {
            let (prod_lote, mandado_em) = lotes_info.get(&lid)?;
            let ents = ents_por_lote.get(&lid).cloned().unwrap_or_default();
            let (nao_mexer, cautela, motivo_cautela) = avaliar_cautela_ref(texto, lid);
            let tem_aprovada = ents.iter().any(|e| e.estado == "aprovada");
            let tem_subindo = ents.iter().any(|e| e.estado == "subindo");
            let estado = if tem_aprovada {
                "aprovada"
            } else if tem_subindo {
                "subindo"
            } else if !ents.is_empty() && ents.iter().all(|e| e.estado == "no_ar") {
                "no_ar"
            } else if mandado_em.is_none() && ents.is_empty() {
                "expirado"
            } else {
                ents.first().map(|e| e.estado.as_str()).unwrap_or("fechado")
            };
            let mut acoes: Vec<&str> = Vec::new();
            if !nao_mexer {
                if tem_aprovada {
                    acoes.push("mandar_lote");
                    acoes.push("voltar_lote");
                } else if tem_subindo {
                    acoes.push("voltar_lote");
                }
            }
            Some(json!({
                "tipo": "lote",
                "id": lid,
                "produto": prod_lote,
                "estado": estado,
                "entregas": ents.iter().map(|e| json!({
                    "id": e.id,
                    "branch": e.branch,
                    "sha": e.sha,
                    "estado": e.estado,
                })).collect::<Vec<_>>(),
                "acoes": acoes,
                "cautela": cautela,
                "nao_mexer": nao_mexer,
                "motivo_cautela": motivo_cautela,
                "pode_executar": pode_executar,
            }))
        };

        for &lid in lotes_citados {
            if vistos.insert(("lote".to_owned(), lid))
                && let Some(v) = montar_lote(lid, texto_norm)
            {
                itens.push(v);
            }
        }

        for &id in gerais_citados {
            let ent = ent_por_id.get(&id);
            let lote_ativo = lotes_info.contains_key(&id)
                && ents_por_lote
                    .get(&id)
                    .is_some_and(|es| es.iter().any(|e| matches!(e.estado.as_str(), "aprovada" | "subindo")));
            let prefere_lote = lote_ativo && !ent.is_some_and(entrega_aberta);
            if prefere_lote {
                if vistos.insert(("lote".to_owned(), id))
                    && let Some(v) = montar_lote(id, texto_norm)
                {
                    itens.push(v);
                }
                continue;
            }
            if let Some(e) = ent {
                if !vistos.insert(("entrega".to_owned(), e.id)) {
                    continue;
                }
                let (nao_mexer, cautela, motivo_cautela) = avaliar_cautela_ref(texto_norm, e.id);
                let mut acoes: Vec<&str> = Vec::new();
                if !nao_mexer {
                    match e.estado.as_str() {
                        "pronta" | "falhou" => {
                            if e.sobe != "manual" {
                                acoes.push("subir_entrega");
                            }
                            acoes.push("retirar_entrega");
                        }
                        "aprovada" => {
                            if e.lote.is_some() {
                                acoes.push("mandar_lote");
                                acoes.push("voltar_lote");
                            }
                        }
                        _ => {}
                    }
                }
                itens.push(json!({
                    "tipo": "entrega",
                    "id": e.id,
                    "produto": e.produto,
                    "repo": e.repo,
                    "branch": e.branch,
                    "sha": e.sha,
                    "muda": e.muda,
                    "estado": e.estado,
                    "migracao": e.migracao,
                    "lote": e.lote,
                    "acoes": acoes,
                    "cautela": cautela,
                    "nao_mexer": nao_mexer,
                    "motivo_cautela": motivo_cautela,
                    "pode_executar": pode_executar,
                }));
            } else if lotes_info.contains_key(&id)
                && vistos.insert(("lote".to_owned(), id))
                && let Some(v) = montar_lote(id, texto_norm)
            {
                itens.push(v);
            }
        }

        if !itens.is_empty()
            && let Some(obj) = d.as_object_mut()
        {
            obj.insert("acoes_subidas".to_owned(), Value::Array(itens));
        }
    }
}

/// Enriquece `val["duvidas"]` de `GET /api/orq/estado` com `sessao` (UUID real da conversa,
/// evitando fallback para `conversa_id` numérico) e `permissoes_vinculadas`.
pub(crate) async fn enriquecer_estado_orq_duvidas(
    nucleo: &Arc<NucleoDominio>,
    ator: &Ator,
    email: &str,
    eh_admin: bool,
    val: &mut Value,
) {
    // 1) Mapeia `conversa_id -> sessao` a partir de `val["conversas"]` (já em memória) e busca no
    // banco em lote apenas os `conversa_id > 0` ausentes da janela de 400 conversas.
    let mut sessao_por_cid: HashMap<i64, String> = HashMap::new();
    if let Some(convs) = val.get("conversas").and_then(Value::as_array) {
        for c in convs {
            if let Some(cid) = c.get("id").and_then(Value::as_i64).filter(|&x| x > 0)
                && let Some(s) = c
                    .get("sessao")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                sessao_por_cid.insert(cid, s.to_owned());
            }
        }
    }
    let faltam_cids: Vec<i64> = val
        .get("duvidas")
        .and_then(Value::as_array)
        .map(|arr| {
            let mut set = std::collections::BTreeSet::new();
            for d in arr {
                let tem_sessao = d
                    .get("sessao")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !tem_sessao
                    && let Some(cid) = d.get("conversa_id").and_then(Value::as_i64)
                    && cid > 0
                    && !sessao_por_cid.contains_key(&cid)
                {
                    set.insert(cid);
                }
            }
            set.into_iter().collect()
        })
        .unwrap_or_default();
    if !faltam_cids.is_empty() {
        let ph = (0..faltam_cids.len())
            .map(|i| format!("?{}", i + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT id, sessao FROM conversas WHERE email = ?1 AND id IN ({ph}) AND sessao IS NOT NULL AND sessao != ''"
        );
        let mut q = sqlx::query(&sql).bind(email);
        for cid in &faltam_cids {
            q = q.bind(*cid);
        }
        if let Ok(rows) = q.fetch_all(nucleo.pool_nucleo()).await {
            for r in rows {
                if let (Ok(cid), Ok(s)) = (r.try_get::<i64, _>("id"), r.try_get::<String, _>("sessao")) {
                    let s = s.trim();
                    if !s.is_empty() {
                        sessao_por_cid.insert(cid, s.to_owned());
                    }
                }
            }
        }
    }

    let Some(arr) = val.get_mut("duvidas").and_then(Value::as_array_mut) else {
        return;
    };
    if arr.is_empty() {
        return;
    }
    for d in arr.iter_mut() {
        let Some(obj) = d.as_object_mut() else {
            continue;
        };
        let tem_sessao = obj
            .get("sessao")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !tem_sessao
            && let Some(cid) = obj.get("conversa_id").and_then(Value::as_i64)
            && let Some(s) = sessao_por_cid.get(&cid)
        {
            obj.insert("sessao".to_owned(), Value::String(s.clone()));
        }
    }
    let Ok(lista_areas) = nucleo.areas_srv.listar_para_ator(ator, false).await else {
        return;
    };
    let areas: HashMap<String, bool> = lista_areas
        .into_iter()
        .filter(|(a, papel, _)| !a.arquivada && papel.is_some())
        .map(|(a, papel, _)| {
            let escreve = papel.as_deref().is_some_and(|p| p != "somente_leitura");
            (a.id, escreve)
        })
        .collect();
    enriquecer_duvidas_com_permissoes(nucleo, &ator.pessoa, email, eh_admin, false, &areas, arr)
        .await;
}

/// Procura a dúvida aberta mais recente desta pessoa que cita explicitamente `pedido_id`
/// (ex.: `sp24_...` ou `ac_...`) no título, pergunta, contexto ou opções. Só fecha automaticamente
/// dúvidas cujo texto pede explicitamente esse pedido (evita fechar dúvidas de múltipla escolha
/// não relacionadas da mesma conversa). Quando `somente_se_unico` é `true` (usado na negação
/// implícita), ignora dúvidas que também mencionam outro pedido distinto (ex.: "aprove sp24_novo
/// e recuse sp24_antigo").
pub(crate) async fn buscar_duvida_aberta_mencionando_pedido(
    srv: &Srv,
    ator: &Ator,
    pedido_id: &str,
    somente_se_unico: bool,
) -> Option<i64> {
    let alvo = pedido_id.trim();
    if alvo.len() < 8 {
        return None;
    }
    let nucleo = srv.nucleo()?;
    let ident_res = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .ok()?;
    let rows = sqlx::query(
        "SELECT id, COALESCE(titulo, '') AS titulo, COALESCE(pergunta, '') AS pergunta, \
                COALESCE(contexto, '') AS contexto, COALESCE(opcoes, '') AS opcoes \
           FROM duvidas \
          WHERE email = ?1 AND estado = 'aberta' \
          ORDER BY id DESC LIMIT 100",
    )
    .bind(&ident_res.email)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .ok()?;
    for r in rows {
        let id: i64 = r.try_get("id").ok()?;
        let mut sp24 = Vec::new();
        let mut ac = Vec::new();
        for campo in ["titulo", "pergunta", "contexto", "opcoes"] {
            let txt: String = r.try_get(campo).unwrap_or_default();
            if txt.is_empty() {
                continue;
            }
            extrair_ids_prefixo(&txt, "sp24_", 10, &mut sp24);
            extrair_ids_prefixo(&txt, "ac_", 6, &mut ac);
        }
        let citou_alvo = sp24.iter().any(|x| x == alvo) || ac.iter().any(|x| x == alvo);
        if citou_alvo {
            let citou_outro = sp24.iter().any(|x| x != alvo) || ac.iter().any(|x| x != alvo);
            if somente_se_unico && citou_outro {
                continue;
            }
            return Some(id);
        }
    }
    None
}

/// Responde uma dúvida aberta como consequência direta de uma aprovação/negação `S-24` feita
/// pelo humano no cartão da dúvida, reutilizando as mesmas verificações de posse e escrita.
pub(crate) async fn responder_duvida_de_permissao(
    srv: &Srv,
    ator: &Ator,
    aparelho_leitura: bool,
    duvida_id: i64,
    texto: &str,
) -> Result<(), ErroApi> {
    if !ator.humano() {
        return Err(ErroApi::proibido(
            "Só uma pessoa responde dúvidas a partir de permissão.",
        ));
    }
    if aparelho_leitura {
        return Err(ErroApi::novo(
            403,
            "auth.aparelho_somente_leitura",
            "Aparelho com escopo leitura não responde dúvida.",
            false,
        ));
    }
    let Some(nucleo) = srv.nucleo() else {
        return Err(ErroApi::novo(
            503,
            "nucleo.indisponivel",
            "Domínio do núcleo indisponível.",
            false,
        ));
    };
    let ident_res = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    let sql = format!("{SQL_DUVIDAS} WHERE d.id = ?1 AND d.email = ?2");
    let linha = sqlx::query(&sql)
        .bind(duvida_id)
        .bind(&ident_res.email)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: ler duvida s24: {e}")))?
        .ok_or_else(duvida_nao_encontrada)?;
    let d = duvida_da_linha(&linha);
    let lista_areas = nucleo.areas_srv.listar_para_ator(ator, false).await?;
    let areas: HashMap<String, bool> = lista_areas
        .into_iter()
        .filter(|(a, papel, _)| !a.arquivada && papel.is_some())
        .map(|(a, papel, _)| {
            let escreve = papel.as_deref().is_some_and(|p| p != "somente_leitura");
            (a.id, escreve)
        })
        .collect();
    conferir_escrita(
        &areas,
        &area_efetiva(nucleo, &d.area),
        duvida_nao_encontrada,
    )?;
    if d.estado != "aberta" {
        return Err(ErroApi::novo(
            409,
            "duvida.ja_respondida",
            "Essa dúvida já foi respondida ou encerrada.",
            false,
        ));
    }
    let resposta = if texto.chars().count() > MAX_RESPOSTA {
        texto.chars().take(MAX_RESPOSTA).collect()
    } else {
        texto.to_owned()
    };
    let p = PessoaAgenda {
        email: ident_res.email,
        nome: ator.nome.clone(),
        via: "tela".to_owned(),
        usuario: ident_res.usuario,
        eh_ponte: false,
    };
    let ent = EntradaResponderDuvida {
        resposta,
        opcao: None,
        jeito: None,
    };
    let res = nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?
        .responder_duvida(&p, d.id, &ent, agora_ms())
        .await
        .map_err(erro_duvida)?;
    if res.executor {
        crate::c6_despacho_duvidas::acordar(srv);
    } else {
        nucleo.cutucar_caixa();
    }
    srv.avisar(
        "por_ti.duvida",
        json!({ "tipo": "respondida", "id": d.id.to_string() }),
        Publico::Pessoa(ator.pessoa.clone()),
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoResponderDuvida {
    #[serde(default)]
    texto: Option<String>,
    /// Índice (0..) da opção em `opcoes`, ou o próprio texto da opção.
    #[serde(default)]
    opcao: Option<Value>,
    /// O que a tela N3-A manda no botão de opção: `{ opcoes: [<texto da opção>] }` (exatamente uma).
    #[serde(default)]
    opcoes: Option<Vec<String>>,
    resumo: String,
    #[serde(default)]
    visto_ate_evento_id: Option<Value>,
    origem_entrada: String,
}

impl CorpoResponderDuvida {
    /// Os dois campos que `api::validar_visto_ate` lê, tirados do corpo já tipado.
    fn cursor_para_validar(&self) -> Value {
        json!({
            "visto_ate_evento_id": self.visto_ate_evento_id,
            "origem_entrada": self.origem_entrada,
        })
    }
}

/// Resposta já resolvida contra as opções da dúvida: o texto que vai ao agente e o índice.
#[derive(Debug, PartialEq, Eq)]
struct RespostaEscolhida {
    resposta: String,
    opcao: Option<usize>,
}

/// Uma, e só uma, das três formas: `texto`, `opcao` ou `opcoes:[x]`. Opção fora da lista → `400`.
fn escolher_resposta(
    c: &CorpoResponderDuvida,
    opcoes: &[String],
) -> Result<RespostaEscolhida, ErroApi> {
    let formas = usize::from(c.texto.is_some())
        + usize::from(c.opcao.is_some())
        + usize::from(c.opcoes.is_some());
    if formas != 1 {
        return Err(corpo_invalido(
            "Mande texto, opcao ou opcoes (só um deles).",
        ));
    }
    if let Some(t) = c.texto.as_deref() {
        let t = t.trim();
        if t.is_empty() || t.chars().count() > MAX_RESPOSTA {
            return Err(corpo_invalido("texto deve ter de 1 a 8000 caracteres."));
        }
        return Ok(RespostaEscolhida {
            resposta: t.to_owned(),
            opcao: None,
        });
    }
    let fora = || corpo_invalido("Opção fora das opções da dúvida.");
    let idx = match (&c.opcao, &c.opcoes) {
        (Some(Value::Number(n)), _) => n
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .filter(|i| *i < opcoes.len())
            .ok_or_else(fora)?,
        (Some(Value::String(s)), _) => opcoes.iter().position(|o| o == s).ok_or_else(fora)?,
        (Some(_), _) => return Err(fora()),
        (None, Some(lista)) => match lista.as_slice() {
            [uma] => opcoes.iter().position(|o| o == uma).ok_or_else(fora)?,
            _ => return Err(corpo_invalido("opcoes leva exatamente uma opção.")),
        },
        (None, None) => return Err(fora()),
    };
    let resposta = opcoes.get(idx).cloned().ok_or_else(fora)?;
    Ok(RespostaEscolhida {
        resposta,
        opcao: Some(idx),
    })
}

/// `Recusa` do domínio para o S-44 desta rota.
fn erro_duvida(r: Recusa) -> ErroApi {
    match r.status {
        403 | 404 => duvida_nao_encontrada(),
        409 => ErroApi::novo(409, "duvida.conflito", &r.mensagem, false),
        _ => recusa_para_erro(r),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDescartarDuvida {
    resumo: String,
    #[serde(default)]
    visto_ate_evento_id: Option<Value>,
    #[serde(default)]
    origem_entrada: Option<String>,
}

/// Conferências baratas, nesta ordem: existe e é da pessoa (`404`), área visível (`404`) e com
/// escrita (`403`), estado compatível (`409`) e o `resumo` exato (`409`, tempo constante).
async fn conferir_duvida_com_estados(
    q: &Quem<'_>,
    id: i64,
    resumo: &str,
    aceita_respondida: bool,
) -> Result<Duvida, ErroApi> {
    let sql = format!("{SQL_DUVIDAS} WHERE d.id = ?1 AND d.email = ?2");
    let linha = sqlx::query(&sql)
        .bind(id)
        .bind(&q.email)
        .fetch_optional(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: ler duvida: {e}")))?
        .ok_or_else(duvida_nao_encontrada)?;
    let d = duvida_da_linha(&linha);
    let areas = areas_da_pessoa(q).await?;
    conferir_escrita(
        &areas,
        &area_efetiva(q.nucleo, &d.area),
        duvida_nao_encontrada,
    )?;
    match d.estado.as_str() {
        "aberta" => {}
        "respondida" if aceita_respondida => {}
        "respondida" | "entregue" => {
            return Err(ErroApi::novo(
                409,
                "duvida.ja_respondida",
                "Essa dúvida já foi respondida.",
                false,
            ));
        }
        _ => {
            return Err(ErroApi::novo(
                409,
                "duvida.encerrada",
                "Essa dúvida foi encerrada.",
                false,
            ));
        }
    }
    if !iguais_ct(&d.resumo(), resumo) {
        return Err(ErroApi::novo(
            409,
            "duvida.resumo_divergente",
            "A dúvida não é mais a que a tela mostrou: recarregue e confira antes de responder.",
            false,
        ));
    }
    Ok(d)
}

async fn conferir_duvida(q: &Quem<'_>, id: i64, resumo: &str) -> Result<Duvida, ErroApi> {
    conferir_duvida_com_estados(q, id, resumo, false).await
}

/// `POST /api/v1/por-ti/duvidas/{id}/responder`: a resposta vai à conversa do agente pelo domínio.
async fn responder_duvida(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    exigir_acao(&cab)?;
    q.exigir_resposta()?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_do_caminho(&id, duvida_nao_encontrada)?;
    let mapa = mapa_do_corpo(&corpo)?;
    let c: CorpoResponderDuvida = serde_json::from_value(Value::Object(mapa))
        .map_err(|_| corpo_invalido("Corpo JSON com tipo errado ou campo desconhecido."))?;
    conferir_resumo_e_origem(&c.resumo, &c.origem_entrada)?;
    // Cursor `g1:<n>` já entregue a esta pessoa; `fila_offline` exige e confere o TTL. Uma fonte
    // só: o struct tipado (o `validar_visto_ate` lê os dois campos deste objeto).
    crate::api::validar_visto_ate(&srv, &q.ator, &c.cursor_para_validar())?;
    // Corpo sem segredo: sha256 do corpo cru.
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/por-ti/duvidas/{id}/responder");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let d = conferir_duvida(&q, id, &c.resumo).await?;
            let escolha = escolher_resposta(&c, &lista_de_textos(&d.opcoes))?;
            let p = PessoaAgenda {
                email: q.email.clone(),
                nome: q.ator.nome.clone(),
                via: "tela".to_owned(),
                usuario: q.usuario.clone(),
                eh_ponte: false,
            };
            let ent = EntradaResponderDuvida {
                resposta: escolha.resposta,
                opcao: escolha.opcao,
                jeito: None,
            };
            let res = q
                .nucleo
                .regras_vivas()
                .await
                .map_err(recusa_para_erro)?
                .responder_duvida(&p, d.id, &ent, agora_ms())
                .await
                .map_err(erro_duvida)?;
            if res.executor {
                // C6-26.1: a resposta é para o executor da rotina; o despacho acorda na hora.
                crate::c6_despacho_duvidas::acordar(srv_r);
            } else {
                q.nucleo.cutucar_caixa();
            }
            marcar_aviso_duvida_lido(srv_r, q.nucleo, &q.ator.pessoa, d.id).await;
            srv_r.avisar(
                "por_ti.duvida",
                json!({ "tipo": "respondida", "id": d.id.to_string() }),
                Publico::Pessoa(q.ator.pessoa.clone()),
            );
            Ok(resposta_privada(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "duvida": {
                        "id": d.id.to_string(),
                        "respondida": true,
                        "respondida_em": res.respondida_em,
                        "executor": res.executor,
                        "item": res.item,
                    },
                }),
            ))
        },
    )
    .await
}

/// Marca como lido o aviso `duvida-<id>` (e `fiscal-acao-<id>`) no sino central ao responder ou descartar a dúvida.
async fn marcar_aviso_duvida_lido(srv: &Srv, nucleo: &NucleoDominio, pessoa: &str, duvida_id: i64) {
    let orig = vec![
        format!("duvida-{duvida_id}"),
        format!("fiscal-acao-{duvida_id}"),
    ];
    match nucleo
        .c6
        .marcar_avisos_lidos_por_origem(pessoa, &orig, &[], util::agora_unix())
        .await
    {
        Ok(r) if r.marcados_qtd > 0 => {
            crate::i2_manutencao::cutucar_dreno(srv);
            srv.avisar(
                "por_ti.aviso",
                json!({
                    "tipo": "lidos",
                    "marcados": r.marcados_qtd,
                    "nao_lidos_total": r.contadores.nao_lidos_total,
                }),
                Publico::Pessoa(pessoa.to_owned()),
            );
        }
        Ok(_) => {}
        Err(e) => util::registrar(&format!(
            "n3a_por_ti: falha ao marcar aviso duvida-{duvida_id} como lido ({})",
            e.codigo
        )),
    }
}

/// `POST /api/v1/por-ti/duvidas/{id}/descartar`: descarta uma dúvida aberta ou já respondida antiga.
async fn descartar_duvida(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    exigir_acao(&cab)?;
    q.exigir_resposta()?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_do_caminho(&id, duvida_nao_encontrada)?;
    let mapa = mapa_do_corpo(&corpo)?;
    let c: CorpoDescartarDuvida = serde_json::from_value(Value::Object(mapa))
        .map_err(|_| corpo_invalido("Corpo JSON com tipo errado ou campo desconhecido."))?;
    let origem = c.origem_entrada.as_deref().unwrap_or("app");
    conferir_resumo_e_origem(&c.resumo, origem)?;
    let cursor = json!({
        "visto_ate_evento_id": c.visto_ate_evento_id,
        "origem_entrada": origem,
    });
    crate::api::validar_visto_ate(&srv, &q.ator, &cursor)?;
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/por-ti/duvidas/{id}/descartar");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let d = conferir_duvida_com_estados(&q, id, &c.resumo, true).await?;
            let p = PessoaAgenda {
                email: q.email.clone(),
                nome: q.ator.nome.clone(),
                via: "tela".to_owned(),
                usuario: q.usuario.clone(),
                eh_ponte: false,
            };
            q.nucleo
                .regras_vivas()
                .await
                .map_err(recusa_para_erro)?
                .descartar_duvida(&p, d.id, agora_ms())
                .await
                .map_err(erro_duvida)?;
            marcar_aviso_duvida_lido(srv_r, q.nucleo, &q.ator.pessoa, d.id).await;
            srv_r.avisar(
                "por_ti.duvida",
                json!({ "tipo": "descartada", "id": d.id.to_string() }),
                Publico::Pessoa(q.ator.pessoa.clone()),
            );
            Ok(resposta_privada(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "duvida": {
                        "id": d.id.to_string(),
                        "descartada": true,
                    },
                }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ Envios

/// Prévia do envio: os argumentos da chamada em JSON legível, cortada no teto da tela.
fn previa_envio(argumentos: &str) -> String {
    let v = parametros(argumentos);
    let txt = serde_json::to_string_pretty(&v).unwrap_or_default();
    if txt.chars().count() > MAX_PREVIA {
        txt.chars().take(MAX_PREVIA).collect()
    } else {
        txt
    }
}

/// `GET /api/v1/por-ti/envios`: as ações externas e propostas de rotinas pendentes da pessoa,
/// nas áreas que ela vê.
async fn listar_envios(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(consulta): Query<HashMap<String, String>>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let filtro_area = area_da_consulta(&consulta)?;
    let rotinas_teto = nucleo_agenda::rotinas_so::MAX_PROPOSTAS_PENDENTES;
    if !q.completo() {
        return Ok(resposta_privada(
            StatusCode::OK,
            json!({
                "ok": true,
                "envios": [],
                "rotinas": [],
                "rotinas_teto": rotinas_teto,
                "rotinas_total_pendentes": 0,
            }),
        ));
    }
    let areas = areas_da_pessoa(&q).await?;
    let sql = format!(
        "{SQL_COLUNAS} WHERE p.email = ?1 AND p.estado = 'pendente' ORDER BY p.id DESC LIMIT ?2"
    );
    let linhas = sqlx::query(&sql)
        .bind(&q.email)
        .bind(TETO_LISTA)
        .fetch_all(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: listar envios: {e}")))?;
    let mut envios = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let p = pedido_da_linha(r);
        let area = area_efetiva(q.nucleo, &p.area);
        let Some(&escreve) = areas.get(&area) else {
            continue;
        };
        if filtro_area.as_deref().is_some_and(|f| f != area) {
            continue;
        }
        let nome: String = r.try_get("conector_nome").unwrap_or_default();
        let conector = if nome.is_empty() {
            if p.slug.is_empty() {
                "conector apagado".to_owned()
            } else {
                p.slug.clone()
            }
        } else {
            nome
        };
        envios.push(json!({
            "id": p.id.to_string(),
            "titulo": format!("{} em {conector}", p.ferramenta),
            "canal": "conector",
            "destino": &conector,
            "conector_slug": &p.slug,
            "acao": &p.ferramenta,
            "previa": previa_envio(&p.argumentos),
            "parametros": parametros(&p.argumentos),
            "agente": r.try_get::<String, _>("agente").unwrap_or_default(),
            "conversa_id": r.try_get::<Option<i64>, _>("conversa_id").ok().flatten(),
            "area": area,
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
            "situacao": "pendente",
            "resumo": p.resumo(),
            "pode_responder": escreve && !q.aparelho_leitura,
        }));
    }
    let extras = crate::admin_chat::listar_envios_admin_chat(
        q.nucleo,
        &q.email,
        match q.ator.papel {
            crate::config::Papel::Administrador => "administrador",
            crate::config::Papel::Usuario => "usuario",
        },
        q.aparelho_leitura,
        &areas,
        filtro_area.as_deref(),
    )
    .await?;
    envios.extend(extras);
    let extras_s24 = crate::servidores_rotas::listar_envios_s24(
        q.nucleo,
        &q.ator.pessoa,
        &q.email,
        q.aparelho_leitura,
        &areas,
        filtro_area.as_deref(),
    )
    .await?;
    envios.extend(extras_s24);
    envios.sort_by(|a, b| {
        let tb = b.get("criado_em").and_then(Value::as_i64).unwrap_or(0);
        let ta = a.get("criado_em").and_then(Value::as_i64).unwrap_or(0);
        tb.cmp(&ta)
    });

    // Propostas e pendências de aprovação de rotinas (`rotinas_so`) nas áreas visíveis.
    let pessoa_agenda = PessoaAgenda {
        email: q.email.clone(),
        nome: q.ator.nome.clone(),
        via: "tela".to_owned(),
        usuario: q.usuario.clone(),
        eh_ponte: false,
    };
    let eh_admin = matches!(q.ator.papel, crate::config::Papel::Administrador);
    let mut rotinas = Vec::new();
    let mut rotinas_total_pendentes = 0usize;
    if let Ok(res_rot) = q.nucleo.rotinas_so.resumo(&pessoa_agenda, agora_ms()).await {
        for r in res_rot.pendentes_aprovacao {
            let area = area_efetiva(q.nucleo, &r.area_trabalho);
            let Some(&escreve) = areas.get(&area) else {
                continue;
            };
            rotinas_total_pendentes += 1;
            if filtro_area.as_deref().is_some_and(|f| f != area) {
                continue;
            }
            let exige_admin = r.modo.trim().eq_ignore_ascii_case("script")
                || !r.comando.trim().is_empty()
                || !r.gate_cmd.trim().is_empty();
            let pode_escrever = escreve && !q.aparelho_leitura;
            let pode_responder = pode_escrever && (!exige_admin || eh_admin);
            if let Ok(mut v) = serde_json::to_value(&r)
                && let Some(obj) = v.as_object_mut()
            {
                obj.insert("area".to_owned(), json!(area));
                obj.insert("pode_escrever".to_owned(), json!(pode_escrever));
                obj.insert("exige_admin".to_owned(), json!(exige_admin));
                obj.insert("pode_responder".to_owned(), json!(pode_responder));
                rotinas.push(v);
            }
        }
    }

    Ok(resposta_privada(
        StatusCode::OK,
        json!({
            "ok": true,
            "envios": envios,
            "rotinas": rotinas,
            "rotinas_teto": rotinas_teto,
            "rotinas_total_pendentes": rotinas_total_pendentes,
        }),
    ))
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum DecisaoEnvio {
    Confirmar,
    Cancelar,
}

impl DecisaoEnvio {
    fn situacao(self) -> &'static str {
        match self {
            DecisaoEnvio::Confirmar => "confirmado",
            DecisaoEnvio::Cancelar => "cancelado",
        }
    }

    /// Rótulo do evento `conector.pedido_decidido` (o mesmo vocabulário do c7).
    fn rotulo_conector(self) -> &'static str {
        match self {
            DecisaoEnvio::Confirmar => "permitir",
            DecisaoEnvio::Cancelar => "negar",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoResponderEnvio {
    decisao: DecisaoEnvio,
    resumo: String,
    origem_entrada: String,
    /// Motivo do cancelamento (o domínio leva à conversa do agente). Só com `cancelar`.
    #[serde(default)]
    motivo: Option<String>,
}

fn ler_corpo_envio(corpo: &Bytes) -> Result<CorpoResponderEnvio, ErroApi> {
    let mapa = mapa_do_corpo(corpo)?;
    let c: CorpoResponderEnvio = serde_json::from_value(Value::Object(mapa))
        .map_err(|_| corpo_invalido("Corpo JSON com tipo errado ou campo desconhecido."))?;
    conferir_resumo_e_origem(&c.resumo, &c.origem_entrada)?;
    // Confirmar um envio roda uma ação externa sem volta: não sai de fila offline. O envio não
    // tem cursor `g1:<n>` próprio que prove o que a pessoa viu (a trava é o `resumo`), então a
    // fila é recusada em vez de aceita sem a trava do TTL.
    if c.origem_entrada == "fila_offline" {
        return Err(ErroApi::novo(
            422,
            "envio.fila_offline_recusada",
            "Envio não se decide pela fila offline: confirme com a tela aberta.",
            false,
        ));
    }
    if let Some(m) = c.motivo.as_deref()
        && (c.decisao != DecisaoEnvio::Cancelar
            || m.chars().count() > MAX_MOTIVO
            || m.chars().any(|ch| ch.is_control() && ch != '\n'))
    {
        return Err(corpo_invalido(
            "Motivo só com 'cancelar', até 500 caracteres e sem caracteres de controle.",
        ));
    }
    Ok(c)
}

/// `Recusa` do domínio de conectores para o S-44 desta rota.
fn erro_envio(r: Recusa) -> ErroApi {
    match r.status {
        403 | 404 => envio_nao_encontrado(),
        409 => ErroApi::novo(409, "envio.conflito", &r.mensagem, false),
        _ => recusa_para_erro(r),
    }
}

/// Conferências baratas, nesta ordem: existe e é da pessoa (`404`), área visível (`404`) e com
/// escrita (`403`), ainda pendente (`409`) e o `resumo` exato (`409`, tempo constante).
async fn conferir_envio(q: &Quem<'_>, id: i64, resumo: &str) -> Result<Pedido, ErroApi> {
    let sql = format!("{SQL_COLUNAS} WHERE p.id = ?1 AND p.email = ?2");
    let linha = sqlx::query(&sql)
        .bind(id)
        .bind(&q.email)
        .fetch_optional(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("n3a_por_ti: ler envio: {e}")))?
        .ok_or_else(envio_nao_encontrado)?;
    let p = pedido_da_linha(&linha);
    let areas = areas_da_pessoa(q).await?;
    conferir_escrita(
        &areas,
        &area_efetiva(q.nucleo, &p.area),
        envio_nao_encontrado,
    )?;
    match p.estado.as_str() {
        "pendente" => {}
        "vencido" => {
            return Err(ErroApi::novo(
                409,
                "envio.vencido",
                "Esse envio venceu (ficou mais de 24 h sem decisão).",
                false,
            ));
        }
        _ => {
            return Err(ErroApi::novo(
                409,
                "envio.ja_decidido",
                "Esse envio já foi decidido.",
                false,
            ));
        }
    }
    if !iguais_ct(&p.resumo(), resumo) {
        return Err(ErroApi::novo(
            409,
            "envio.resumo_divergente",
            "O envio não é mais o que a tela mostrou: recarregue e confira antes de responder.",
            false,
        ));
    }
    Ok(p)
}

/// `POST /api/v1/por-ti/envios/{id}/responder`: confirmar (roda a ferramenta) ou cancelar.
async fn responder_envio(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    exigir_acao(&cab)?;
    q.exigir_resposta()?;
    let chave = exigir_chave_idempotencia(&cab)?;
    if crate::admin_chat::eh_pedido_admin_chat(&id) {
        let c = ler_corpo_envio(&corpo)?;
        let resumo_idem = util::sha256_hex(&corpo);
        let rota = format!("/api/v1/por-ti/envios/{id}/responder");
        let pessoa = q.ator.pessoa.clone();
        let pessoa_idem = pessoa.clone();
        let email = q.email.clone();
        let nome = q.ator.nome.clone();
        let papel = match q.ator.papel {
            crate::config::Papel::Administrador => "administrador",
            crate::config::Papel::Usuario => "usuario",
        }
        .to_owned();
        let srv_r: &Srv = &srv;
        let nucleo = q.nucleo;
        let id_owned = id.clone();
        return com_idempotencia(
            srv_r,
            &pessoa_idem,
            "POST",
            &rota,
            &chave,
            &resumo_idem,
            || async move {
                let body = crate::admin_chat::responder_pedido_admin_chat(
                    srv_r,
                    nucleo,
                    &pessoa,
                    &email,
                    &nome,
                    &papel,
                    &id_owned,
                    c.decisao == DecisaoEnvio::Confirmar,
                    &c.resumo,
                    c.motivo.as_deref(),
                )
                .await?;
                Ok(resposta_privada(StatusCode::OK, body))
            },
        )
        .await;
    }
    let id = id_do_caminho(&id, envio_nao_encontrado)?;
    let c = ler_corpo_envio(&corpo)?;
    // Corpo sem segredo: sha256 do corpo cru.
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/por-ti/envios/{id}/responder");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let p = conferir_envio(&q, id, &c.resumo).await?;
            let pc = PessoaConector {
                email: q.email.clone(),
                nome: q.ator.nome.clone(),
                via: "tela".to_owned(),
            };
            let t = agora_ms();
            let res = match c.decisao {
                DecisaoEnvio::Confirmar => q.nucleo.conectores.aprovar(&pc, p.id, t).await,
                DecisaoEnvio::Cancelar => {
                    q.nucleo
                        .conectores
                        .negar(&pc, p.id, c.motivo.as_deref(), t)
                        .await
                }
            }
            .map_err(erro_envio)?;
            q.nucleo.emitir_aviso_orq(
                "conector.pedido_decidido",
                &area_efetiva(q.nucleo, &p.area),
                Some(q.email.clone()),
                json!({ "id": p.id, "decisao": c.decisao.rotulo_conector() }),
            );
            srv_r.avisar(
                "por_ti.envio",
                json!({ "tipo": c.decisao.situacao(), "id": p.id.to_string() }),
                Publico::Pessoa(q.ator.pessoa.clone()),
            );
            Ok(resposta_privada(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "envio": {
                        "id": p.id.to_string(),
                        "situacao": c.decisao.situacao(),
                        "estado": res.estado,
                        "entregue": res.entregue,
                    },
                }),
            ))
        },
    )
    .await
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn corpo_duvida(v: Value) -> CorpoResponderDuvida {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn id_do_caminho_so_aceita_positivo_em_digitos() {
        assert_eq!(id_do_caminho("42", duvida_nao_encontrada).ok(), Some(42));
        for ruim in ["", "0", "-1", "1a", " 1", "99999999999999999999", "x1"] {
            let e = id_do_caminho(ruim, envio_nao_encontrado).err().unwrap();
            assert_eq!((e.status, e.codigo.as_str()), (404, "envio.nao_encontrado"));
        }
    }

    #[test]
    fn resumo_da_duvida_prende_o_que_a_pessoa_viu() {
        let a = resumo_duvida(1, "t", "p?", r#"["a","b"]"#, "ctx");
        assert!(a.starts_with("duvida 1 · "));
        assert_eq!(a, resumo_duvida(1, "t", "p?", r#"["a","b"]"#, "ctx"));
        assert_ne!(a, resumo_duvida(2, "t", "p?", r#"["a","b"]"#, "ctx"));
        assert_ne!(a, resumo_duvida(1, "t", "p!", r#"["a","b"]"#, "ctx"));
        assert_ne!(a, resumo_duvida(1, "t", "p?", r#"["a"]"#, "ctx"));
        assert_ne!(a, resumo_duvida(1, "t", "p?", r#"["a","b"]"#, "outro"));
    }

    #[test]
    fn resposta_aceita_uma_forma_so_e_opcao_da_lista() {
        let ops = vec!["sim".to_owned(), "não".to_owned()];
        let base = |extra: Value| {
            let mut m = json!({ "resumo": "r", "origem_entrada": "app" });
            if let (Value::Object(a), Value::Object(b)) = (&mut m, extra) {
                a.extend(b);
            }
            corpo_duvida(m)
        };
        let r = escolher_resposta(&base(json!({ "texto": "  ok  " })), &ops).unwrap();
        assert_eq!(
            r,
            RespostaEscolhida {
                resposta: "ok".into(),
                opcao: None
            }
        );
        let r = escolher_resposta(&base(json!({ "opcao": 1 })), &ops).unwrap();
        assert_eq!(
            r,
            RespostaEscolhida {
                resposta: "não".into(),
                opcao: Some(1)
            }
        );
        let r = escolher_resposta(&base(json!({ "opcao": "sim" })), &ops).unwrap();
        assert_eq!(r.opcao, Some(0));
        let r = escolher_resposta(&base(json!({ "opcoes": ["não"] })), &ops).unwrap();
        assert_eq!(r.opcao, Some(1));
        for ruim in [
            json!({}),
            json!({ "texto": "a", "opcao": 0 }),
            json!({ "texto": "   " }),
            json!({ "opcao": 2 }),
            json!({ "opcao": -1 }),
            json!({ "opcao": "talvez" }),
            json!({ "opcao": true }),
            json!({ "opcoes": [] }),
            json!({ "opcoes": ["sim", "não"] }),
            json!({ "opcoes": ["talvez"] }),
        ] {
            let e = escolher_resposta(&base(ruim.clone()), &ops).err();
            assert_eq!(e.map(|e| e.status), Some(400), "{ruim}");
        }
    }

    #[test]
    fn corpo_da_duvida_recusa_campo_desconhecido_e_quem() {
        let b = |s: &str| Bytes::from(s.to_owned());
        let e = mapa_do_corpo(&b(
            r#"{"texto":"a","resumo":"r","origem_entrada":"app","quem":"x"}"#,
        ));
        assert_eq!(e.err().map(|e| e.status), Some(422));
        let v: Value = serde_json::from_str(
            r#"{"texto":"a","resumo":"r","origem_entrada":"app","jeito":"executar"}"#,
        )
        .unwrap();
        assert!(serde_json::from_value::<CorpoResponderDuvida>(v).is_err());
        assert_eq!(
            conferir_resumo_e_origem("r", "teclado")
                .err()
                .map(|e| e.status),
            Some(400)
        );
        assert_eq!(
            conferir_resumo_e_origem("", "app").err().map(|e| e.status),
            Some(400)
        );
        assert!(conferir_resumo_e_origem("r", "fila_offline").is_ok());
    }

    #[test]
    fn corpo_do_envio_confere_decisao_e_motivo() {
        let b = |s: &str| Bytes::from(s.to_owned());
        let ok = ler_corpo_envio(&b(
            r#"{"decisao":"cancelar","resumo":"r","origem_entrada":"app","motivo":"não"}"#,
        ))
        .unwrap();
        assert_eq!(ok.decisao, DecisaoEnvio::Cancelar);
        for ruim in [
            r#"{"decisao":"permitir","resumo":"r","origem_entrada":"app"}"#,
            r#"{"decisao":"confirmar","resumo":"r","origem_entrada":"app","motivo":"m"}"#,
            r#"{"decisao":"confirmar","resumo":"","origem_entrada":"app"}"#,
            r#"{"decisao":"confirmar","resumo":"r"}"#,
            r#"{"decisao":"confirmar","resumo":"r","origem_entrada":"app","pedido_id":"1"}"#,
        ] {
            assert_eq!(
                ler_corpo_envio(&b(ruim)).err().map(|e| e.status),
                Some(400),
                "{ruim}"
            );
        }
        let e = ler_corpo_envio(&b(
            r#"{"decisao":"confirmar","resumo":"r","origem_entrada":"app","quem":"x"}"#,
        ));
        assert_eq!(e.err().map(|e| e.status), Some(422));
        for decisao in ["confirmar", "cancelar"] {
            let e = ler_corpo_envio(&b(&format!(
                r#"{{"decisao":"{decisao}","resumo":"r","origem_entrada":"fila_offline"}}"#
            )))
            .err()
            .unwrap();
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (422, "envio.fila_offline_recusada")
            );
        }
    }

    #[test]
    fn previa_e_lista_de_opcoes_toleram_lixo() {
        assert_eq!(lista_de_textos("nao json"), Vec::<String>::new());
        assert_eq!(lista_de_textos(r#"["a",1,"b"]"#), vec!["a", "b"]);
        assert_eq!(previa_envio("[1,2]"), "{}");
        assert!(previa_envio(r#"{"para":"x"}"#).contains("\"para\""));
    }

    #[test]
    fn extrai_lotes_entregas_e_cautelas_de_duvidas_de_subida() {
        let txt1 = normalizar_ascii(
            "Seis subidas falharam porque a conversa de release não abriu: #2056 (historico-precos), \
             #2083 (conta), #2276 (cupons), #2278 (nerdofertas-mcp), #2280 (qualeletrica) e #2285 (encurtaki). \
             Isso substitui a #102880: os lotes #796 e #807 expiraram. \
             Sugiro mandar subir de novo na aba Subir, um de cada vez: #2278, #2280, #2285; depois #2056 e #2083. \
             No #2276 o código já está na main, mas não confirmei o deploy: não mande de novo antes de conferir.",
        );
        let (lotes1, gerais1) = extrair_refs_subidas_duvida(&txt1, 102900, 104939);
        assert_eq!(lotes1, vec![796, 807]);
        assert_eq!(gerais1, vec![2056, 2083, 2276, 2278, 2280, 2285]);
        assert_eq!(avaliar_cautela_ref(&txt1, 2278), (false, false, None));
        let (nm2276, caut2276, mot2276) = avaliar_cautela_ref(&txt1, 2276);
        assert!(!nm2276 && caut2276 && mot2276.is_some());

        let txt2 = normalizar_ascii(
            "Subida automática parada: os lotes #796 (historico-precos, entrega #2056) e #807 \
             (conta-do-afiliado, #2083) estão aprovados. Não mexa no #867 (CorpPane), que ainda está andando.",
        );
        let (lotes2, gerais2) = extrair_refs_subidas_duvida(&txt2, 102880, 104939);
        assert!(lotes2.contains(&796));
        assert!(gerais2.contains(&867));
        let (nm867, caut867, _) = avaliar_cautela_ref(&txt2, 867);
        assert!(nm867 && caut867);
    }
}
