//! Z12b: `Idempotency-Key` fora de 16..128 bytes não é recusada; vira chave
//! derivada (`k256:<48 hex>`) dentro de `comandos::{verificar,salvar}_idempotencia_http`, então
//! `com_idempotencia` guarda e repete também chave curta e longa.
//!
//! **Escritos e não rodados** (sem cargo até a I-2·Z).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::response::IntoResponse;
use i2_comum::{Ambiente, subir};
use serde_json::{Value, json};

const ROTA: &str = "/api/v1/teste/z12b-idem";

fn resumo(corpo: &str) -> String {
    servico::util::sha256_hex(corpo.as_bytes())
}

/// Roda `com_idempotencia` com um efeito que conta quantas vezes rodou.
async fn mutar(
    amb: &Ambiente,
    chave: &str,
    corpo: &str,
    contador: &Arc<AtomicUsize>,
) -> Result<(u16, Value), u16> {
    let c = Arc::clone(contador);
    let r = servico::i2_comum::com_idempotencia(
        &amb.srv,
        "bob",
        "POST",
        ROTA,
        chave,
        &resumo(corpo),
        move || async move {
            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
            Ok((
                axum::http::StatusCode::CREATED,
                axum::Json(json!({ "ok": true, "n": n })),
            )
                .into_response())
        },
    )
    .await
    .map_err(|e| e.status)?;
    let status = r.status().as_u16();
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    Ok((status, serde_json::from_slice(&bytes).unwrap()))
}

async fn chaves_gravadas(amb: &Ambiente) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT idempotency_key FROM idempotencia_http WHERE rota = ?1 ORDER BY idempotency_key",
    )
    .bind(ROTA)
    .fetch_all(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

#[tokio::test]
async fn z12b_chave_curta_guarda_e_repete_sem_rodar_o_efeito_de_novo() {
    let amb = subir().await;
    let n = Arc::new(AtomicUsize::new(0));
    let (s1, v1) = mutar(&amb, "leque-c1", "{\"a\":1}", &n).await.unwrap();
    assert_eq!(s1, 201);
    let (_, v2) = mutar(&amb, "leque-c1", "{\"a\":1}", &n).await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 1, "o efeito rodou duas vezes");
    assert_eq!(v2["n"], v1["n"]);
    // Corpo diferente com a mesma chave curta: 409.
    assert_eq!(
        mutar(&amb, "leque-c1", "{\"a\":2}", &n).await.err(),
        Some(409)
    );
    assert_eq!(n.load(Ordering::SeqCst), 1);
    let gravadas = chaves_gravadas(&amb).await;
    assert_eq!(gravadas.len(), 1);
    assert!(gravadas[0].starts_with("k256:") && gravadas[0].len() == 53);
}

#[tokio::test]
async fn z12b_chave_de_200_guarda_e_repete() {
    let amb = subir().await;
    let n = Arc::new(AtomicUsize::new(0));
    let longa = "L".repeat(200);
    mutar(&amb, &longa, "{}", &n).await.unwrap();
    mutar(&amb, &longa, "{}", &n).await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 1);
    // 257 bytes continua fora do contrato (400), como antes.
    assert_eq!(
        mutar(&amb, &"L".repeat(257), "{}", &n).await.err(),
        Some(400)
    );
}

#[tokio::test]
async fn z12b_chaves_curtas_diferentes_nao_colidem_e_chave_que_cabe_fica_intacta() {
    let amb = subir().await;
    let n = Arc::new(AtomicUsize::new(0));
    mutar(&amb, "leque-c1", "{}", &n).await.unwrap();
    mutar(&amb, "leque-c2", "{}", &n).await.unwrap();
    assert_eq!(
        n.load(Ordering::SeqCst),
        2,
        "chaves curtas diferentes colidiram"
    );
    let cabe = "z12b-0123456789abcdef";
    mutar(&amb, cabe, "{}", &n).await.unwrap();
    mutar(&amb, cabe, "{}", &n).await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 3);
    let gravadas = chaves_gravadas(&amb).await;
    assert_eq!(gravadas.len(), 3);
    assert!(gravadas.iter().any(|k| k == cabe), "{gravadas:?}");
}
