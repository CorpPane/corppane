//! N3B Subir (W-61): "Sem entrega declarada" sob `/api/v1/subir/sem-declaracao`.
//!
//! Sem armazenamento novo: a lista é a mesma regra S07 (`nucleo_regras::fluxo::
//! calcular_sem_declarar`) que a aba Subir do `/api/orq/estado` já mostra (`aba = "subir"`),
//! lida pelo mesmo `ServicoRegras::estado` sobre a área autorizada aqui; pedir é o
//! `ServicoSubida::pedir_declaracao` do caderno (tela com login, cooldown por CAS em
//! `conversas.declarar_em`, trilha `pedir-declaracao`) mais a entrega do texto
//! `TEXTO_DECLARAR` à sessão da conversa pela mesma `api::enviar_na_sessao` da rota de
//! mensagens; dispensar é o `marcar_conversas_vistas` do caderno de regras (`visto_em = agora`),
//! que é o que tira a conversa da S07 na fase `pede`.
//!
//! - `GET /api/v1/subir/sem-declaracao[?area=]`: `200 { ok, area, itens: [{ conversa_id,
//!   titulo, pedido, fase, ramos, em, pedida_em }] }`, só conversas da própria pessoa.
//! - `POST /api/v1/subir/sem-declaracao/{conversa}/pedir`: manda o pedido de declaração à
//!   conversa e não sobe nada. `200 { ok, conversa_id, entrega: "aceita" | "pendente" }`.
//!   Se a entrega à sessão falhar, a marca deste pedido volta (`declaracao_voltou_da_marca`,
//!   só se `declarar_em` ainda for a dela) e o erro do envio
//!   sai como veio; sessão que não é da casca dá `409 subir.conversa_sem_sessao`. Repetir em
//!   menos de 60 s dá `409` do caderno. Com `Idempotency-Key`, a repetição devolve a resposta
//!   guardada; a entrega à sessão leva a sua própria chave (`pedir-declaracao-<id>-<em>`).
//!   `entrega = "pendente"` quando o nó recebeu e ainda não respondeu (`202` do envio).
//! - `DELETE /api/v1/subir/sem-declaracao/{conversa}`: `200 { ok, conversa_id }`; conversa
//!   que não é da pessoa dá `404 subir.conversa_nao_encontrada`. Dispensar marca a conversa
//!   vista (`visto_em = agora`): por isso ela sai também do "Por ti" e do "conferir" até haver
//!   atividade nova, e não há desfazer dedicado.
//!
//! Mutações: `X-Nucleo-Acao: 1`, pessoa com tela com login (aparelho `leitura` não muda) e
//! escrita na área da conversa (C-B2). Cada mutação avisa a área (`orq.atualizado`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_regras::regras::OpcoesEstado;
use serde_json::{Value, json};

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{agora_ms, chave_idempotencia, com_idempotencia, exigir_acao, exigir_humano};
use crate::nucleo::rotas_api::{ObjetoOrq, area_do_objeto, resolver_area_orq};
use crate::nucleo::{ChamadorOrq, EstadoOrq, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/subir/sem-declaracao"),
    ("POST", "/api/v1/subir/sem-declaracao/{conversa}/pedir"),
    ("DELETE", "/api/v1/subir/sem-declaracao/{conversa}"),
];

/// Nenhuma rota desta fatia dispensa login.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/subir/sem-declaracao", get(listar))
        .route("/api/v1/subir/sem-declaracao/{conversa}/pedir", post(pedir))
        .route("/api/v1/subir/sem-declaracao/{conversa}", delete(dispensar))
}

type Res = Result<Response, ErroApi>;

/// Pessoa autenticada, reconciliada com a identidade do domínio N2 (C-B1), no formato que o
/// caderno de subidas espera; o mesmo critério de `c6_agenda::quem_humano` para o escopo de
/// aparelho (`C3-08`): aparelho `leitura` não conta como tela com login.
struct Quem {
    ator: Ator,
    ch: ChamadorOrq,
    st: EstadoOrq,
}

fn quem_humano(srv: &Arc<Srv>, ident: &Identidade, cred: &Credencial) -> Result<Quem, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let idt = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?;
    let aparelho = cred.escopo_aparelho.as_deref();
    let ch = ChamadorOrq {
        pessoa_casca: ator.pessoa.clone(),
        email: idt.email,
        nome: ator.nome.clone(),
        usuario: idt.usuario,
        papel: ator.papel,
        eh_admin: ator.admin() && matches!(aparelho, None | Some("admin")),
        eh_ponte: false,
        tela_com_login: matches!(aparelho, None | Some("operacao" | "admin")),
        via: "tela".to_owned(),
    };
    let st = EstadoOrq {
        srv: Arc::clone(srv),
        nucleo: Arc::clone(nucleo),
    };
    Ok(Quem { ator, ch, st })
}

/// `{conversa}`: id numérico positivo (`conversas.id`), conferido antes do banco.
fn id_conversa(bruto: &str) -> Result<i64, ErroApi> {
    let t = bruto.trim();
    let ok = !t.is_empty() && t.len() <= 18 && t.bytes().all(|b| b.is_ascii_digit());
    match t.parse::<i64>() {
        Ok(n) if ok && n > 0 => Ok(n),
        _ => Err(ErroApi::invalido("Identificador de conversa inválido.")),
    }
}

fn conversa_nao_encontrada() -> ErroApi {
    ErroApi::novo(
        404,
        "subir.conversa_nao_encontrada",
        "Essa conversa não está mais ao alcance.",
        false,
    )
}

/// Área da conversa, com escrita autorizada nela (C-B2). Conversa que não é da pessoa: `404`,
/// sem dizer se existe.
async fn area_com_escrita(quem: &Quem, id: i64) -> Result<String, ErroApi> {
    let area = area_do_objeto(&quem.st, &quem.ch, ObjetoOrq::Conversa, id)
        .await?
        .ok_or_else(conversa_nao_encontrada)?;
    resolver_area_orq(&quem.st, &quem.ch, Some(&area), true).await?;
    Ok(area)
}

fn resposta(status: StatusCode, corpo: Value) -> Response {
    (status, axum::Json(corpo)).into_response()
}

// ------------------------------------------------------------ GET

async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(q): Query<HashMap<String, String>>,
) -> Res {
    let quem = quem_humano(&srv, &ident, &cred)?;
    let pedida = q.get("area").map(|s| s.trim()).filter(|s| !s.is_empty());
    let area = resolver_area_orq(&quem.st, &quem.ch, pedida, false).await?;
    let op = OpcoesEstado {
        area_pedida: Some(area.id.clone()),
        aba: "subir".to_owned(),
        busca: None,
        envios_subida: HashMap::new(),
        area_autorizada: true,
        ..Default::default()
    };
    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let est = regras
        .estado(&quem.ch.como_pessoa_agenda(), &op, agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    let itens: Vec<Value> = est
        .conversas
        .iter()
        .filter(|c| c.minha)
        .filter_map(|c| {
            let sd = c.sem_declarar.as_ref()?;
            let titulo = if c.titulo.trim().is_empty() {
                format!("Conversa #{}", c.id)
            } else {
                c.titulo.clone()
            };
            Some(json!({
                "conversa_id": c.id,
                "titulo": titulo,
                "pedido": sd.texto,
                "fase": sd.fase,
                "ramos": sd.ramos,
                "em": sd.em,
                "pedida_em": sd.pedida_em,
            }))
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "area": est.area, "itens": itens }),
    ))
}

// ------------------------------------------------------------ POST pedir

async fn pedir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conversa): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_acao(&headers)?;
    let chave = chave_idempotencia(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_conversa(&conversa)?;
    match chave {
        Some(k) => {
            let rota = format!("/api/v1/subir/sem-declaracao/{id}/pedir");
            let resumo = crate::util::sha256_hex(format!("pedir-declaracao\0{id}").as_bytes());
            let (srv_r, quem_r) = (&srv, &quem);
            com_idempotencia(
                &srv,
                &quem.ator.pessoa,
                "POST",
                &rota,
                &k,
                &resumo,
                || async move { pedir_agora(srv_r, quem_r, id).await },
            )
            .await
        }
        None => pedir_agora(&srv, &quem, id).await,
    }
}

async fn pedir_agora(srv: &Arc<Srv>, quem: &Quem, id: i64) -> Res {
    if !quem.ch.tela_com_login {
        return Err(ErroApi::proibido(
            "Pedir a declaração exige a tela com login da pessoa.",
        ));
    }
    let area = area_com_escrita(quem, id).await?;
    let n = &quem.st.nucleo;
    let p = quem.ch.como_pessoa_agenda();
    let t = agora_ms();
    // CAS de `declarar_em = t` (cooldown de 60 s), trilha e registro do envio, no caderno.
    // Limitação: se o processo cair entre este CAS e o envio abaixo, a marca fica sem texto
    // entregue; novo pedido só passa depois do cooldown (até 60 s), sem reparo automático.
    let ordem = n
        .subida
        .pedir_declaracao(&p, id, t)
        .await
        .map_err(recusa_para_erro)?;
    if !crate::util::id_valido(&ordem.sessao) {
        let _ = n
            .subida
            .declaracao_voltou_da_marca(&p, id, t, agora_ms())
            .await;
        return Err(sem_sessao());
    }
    let mut cab = HeaderMap::new();
    // Chave da entrega: a mesma marcação (`declarar_em = t`) nunca chega duas vezes à conversa.
    if let Ok(v) = HeaderValue::from_str(&format!("pedir-declaracao-{id}-{t}")) {
        cab.insert("idempotency-key", v);
    }
    let corpo = json!({ "texto": ordem.texto });
    let entrega =
        match crate::api::enviar_na_sessao(srv, &quem.ator, &ordem.sessao, &corpo, &cab).await {
            Ok(_) => "aceita",
            // O nó recebeu e ainda não respondeu: o pedido segue marcado e chega quando ele responder.
            Err(r) if r.status() == StatusCode::ACCEPTED => "pendente",
            Err(r) => {
                let _ = n
                    .subida
                    .declaracao_voltou_da_marca(&p, id, t, agora_ms())
                    .await;
                if r.status() == StatusCode::NOT_FOUND {
                    return Err(sem_sessao());
                }
                return Ok(*r);
            }
        };
    n.emitir_aviso_orq(
        "subir.declaracao_pedida",
        &area,
        Some(quem.ch.email.clone()),
        json!({ "conversa_id": id }),
    );
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "conversa_id": id, "entrega": entrega }),
    ))
}

fn sem_sessao() -> ErroApi {
    ErroApi::novo(
        409,
        "subir.conversa_sem_sessao",
        "Essa conversa não tem sessão aberta neste servidor; o pedido não foi mandado.",
        false,
    )
}

// ------------------------------------------------------------ DELETE

/// Dispensa a conversa da lista marcando-a vista (`marcar_conversas_vistas`, `visto_em =
/// agora`). Efeito além da Subir: a conversa sai também do "Por ti" e do "conferir" até haver
/// atividade nova; não há desfazer dedicado.
async fn dispensar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conversa): Path<String>,
    headers: HeaderMap,
) -> Res {
    exigir_acao(&headers)?;
    chave_idempotencia(&headers)?;
    let quem = quem_humano(&srv, &ident, &cred)?;
    let id = id_conversa(&conversa)?;
    if !quem.ch.tela_com_login {
        return Err(ErroApi::proibido(
            "Dispensar exige a tela com login da pessoa.",
        ));
    }
    let area = area_com_escrita(&quem, id).await?;
    let regras = quem
        .st
        .nucleo
        .regras_vivas()
        .await
        .map_err(recusa_para_erro)?;
    let feitas = regras
        .marcar_conversas_vistas(&quem.ch.como_pessoa_agenda(), &[id], agora_ms())
        .await
        .map_err(recusa_para_erro)?;
    if feitas == 0 {
        return Err(conversa_nao_encontrada());
    }
    quem.st.nucleo.emitir_aviso_orq(
        "subir.sem_declaracao_dispensada",
        &area,
        Some(quem.ch.email.clone()),
        json!({ "conversa_id": id }),
    );
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "conversa_id": id }),
    ))
}

#[cfg(test)]
mod testes {
    use super::id_conversa;

    #[test]
    fn id_de_conversa_so_numerico_positivo() {
        assert_eq!(id_conversa("42").ok(), Some(42));
        for ruim in [
            "",
            "0",
            "-1",
            "abc",
            "1e3",
            " 7x",
            "+5",
            "9999999999999999999",
        ] {
            assert!(id_conversa(ruim).is_err(), "{ruim:?} devia ser recusado");
        }
    }
}
