//! N3B Subir W-61 (`subir_v1.rs`): "Sem entrega declarada" no servidor de pé.
//!
//! - `GET /api/v1/subir/sem-declaracao`: sem login 401; a conversa da Ana que pediu subir sem
//!   entrega aparece para ela (S07, fase `pede`, com o `pedido`) e não para o Bob; serviço 403;
//! - `POST …/{conversa}/pedir`: sem `X-Nucleo-Acao` 403; id não numérico 400; conversa alheia
//!   404 sem mexer em `declarar_em`; sessão que não existe na casca dá
//!   `409 subir.conversa_sem_sessao` e `declarar_em` volta a `NULL` (nada fica marcado nem sobe);
//! - `DELETE …/{conversa}`: alheia 404; da Ana 200, `visto_em` gravado e a conversa sai da lista;
//!   repetir dá 200 de novo.
//!
//! Testes escritos e não rodados (regra): a fila do chefe roda.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::*;
use serde_json::Value;

const LISTA: &str = "/api/v1/subir/sem-declaracao";

fn mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn leitura(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

fn agora() -> i64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    i64::try_from(ms).unwrap()
}

fn email_de(amb: &Ambiente, pessoa: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .unwrap()
        .email
}

/// Conversa ativa da pessoa que parou há um minuto pedindo subir (`pede_subir`), sem entrega.
async fn conversa_pedindo_subir(amb: &Ambiente, email: &str, sessao: &str, titulo: &str) -> i64 {
    let t = agora();
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, cwd, pede_subir, pessoa_em, parou_em, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, ?3, 'trabalho', 'trabalho', 'ativa', 1, 'esperando', '/tmp', \
         ?4, ?5, ?6, ?5, ?6) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(titulo)
    .bind(r#"{"texto":"Pode subir o ramo feat/x?","ramos":["feat/x"]}"#)
    .bind(t - 120_000)
    .bind(t - 60_000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn declarar_em(amb: &Ambiente, id: i64) -> Option<i64> {
    sqlx::query_scalar("SELECT declarar_em FROM conversas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn visto_em(amb: &Ambiente, id: i64) -> Option<i64> {
    sqlx::query_scalar("SELECT visto_em FROM conversas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

fn ids_da_lista(r: &Resp) -> Vec<i64> {
    r.json()["itens"]
        .as_array()
        .unwrap_or_else(|| panic!("sem itens: {:?}", r.json()))
        .iter()
        .filter_map(|i| i["conversa_id"].as_i64())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lista_so_da_pessoa_e_com_o_pedido() {
    let amb = subir().await;
    let ana = email_de(&amb, "ana");
    let id = conversa_pedindo_subir(&amb, &ana, "s-ana-subir-1", "Ramo X").await;

    let r = pedir(amb.porta, "GET", LISTA, &[origem()], None).await;
    assert_eq!(r.status, 401, "{:?}", r.json());

    let r = pedir(amb.porta, "GET", LISTA, &leitura(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let corpo = r.json();
    assert_eq!(corpo["ok"], Value::Bool(true));
    assert_eq!(corpo["area"], "trabalho");
    let item = corpo["itens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["conversa_id"].as_i64() == Some(id))
        .unwrap_or_else(|| panic!("conversa {id} fora da lista: {corpo}"))
        .clone();
    assert_eq!(item["titulo"], "Ramo X");
    assert_eq!(item["pedido"], "Pode subir o ramo feat/x?");
    assert_eq!(item["fase"], "pede");
    assert_eq!(item["ramos"][0], "feat/x");

    let r = pedir(amb.porta, "GET", LISTA, &leitura(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(!ids_da_lista(&r).contains(&id), "Bob viu a conversa da Ana");

    let r = pedir(amb.porta, "GET", LISTA, &leitura(TOK_SVC), None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pedir_confere_antes_e_nao_deixa_marca_quando_nao_entrega() {
    let amb = subir().await;
    let ana = email_de(&amb, "ana");
    let id = conversa_pedindo_subir(&amb, &ana, "s-ana-subir-2", "Ramo Y").await;
    let caminho = format!("{LISTA}/{id}/pedir");

    let r = pedir(amb.porta, "POST", &caminho, &leitura(TOK_ANA), Some("{}")).await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao: {:?}", r.json());

    let r = pedir(
        amb.porta,
        "POST",
        &format!("{LISTA}/abc/pedir"),
        &mutacao(TOK_ANA),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    let r = pedir(amb.porta, "POST", &caminho, &mutacao(TOK_BOB), Some("{}")).await;
    assert_eq!(r.status, 404, "alheia: {:?}", r.json());
    assert_eq!(r.codigo(), "subir.conversa_nao_encontrada");
    assert_eq!(declarar_em(&amb, id).await, None);

    // A sessão `s-ana-subir-2` não existe na casca: o pedido não chega à conversa e a marcação
    // do caderno (`declarar_em`) é desfeita, para a pessoa poder pedir de novo.
    let r = pedir(amb.porta, "POST", &caminho, &mutacao(TOK_ANA), Some("{}")).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "subir.conversa_sem_sessao");
    assert_eq!(declarar_em(&amb, id).await, None);
    let entregas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM entregas WHERE conversa_id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(entregas, 0, "pedir não cria nem sobe entrega");

    // Desfeito, o mesmo pedido dá o mesmo 409 (e não o 409 de "pedido há pouco").
    let r = pedir(amb.porta, "POST", &caminho, &mutacao(TOK_ANA), Some("{}")).await;
    assert_eq!(r.codigo(), "subir.conversa_sem_sessao", "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispensar_marca_vista_e_tira_da_lista() {
    let amb = subir().await;
    let ana = email_de(&amb, "ana");
    let id = conversa_pedindo_subir(&amb, &ana, "s-ana-subir-3", "Ramo Z").await;
    let caminho = format!("{LISTA}/{id}");

    let r = pedir(amb.porta, "DELETE", &caminho, &mutacao(TOK_BOB), None).await;
    assert_eq!(r.status, 404, "alheia: {:?}", r.json());
    assert_eq!(visto_em(&amb, id).await, None);

    let r = pedir(amb.porta, "DELETE", &caminho, &leitura(TOK_ANA), None).await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao: {:?}", r.json());

    let r = pedir(amb.porta, "DELETE", &caminho, &mutacao(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["conversa_id"].as_i64(), Some(id));
    assert!(visto_em(&amb, id).await.is_some());

    let r = pedir(amb.porta, "GET", LISTA, &leitura(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(!ids_da_lista(&r).contains(&id), "dispensada segue na lista");

    let r = pedir(amb.porta, "DELETE", &caminho, &mutacao(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "repetir: {:?}", r.json());
}
