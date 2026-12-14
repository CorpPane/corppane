//! Contratos HTTP das rotas de sincronização de benchmarks Kaggle + AA
//! (`POST /api/v1/equipe/modelos/sincronizar` e `POST /api/orq/equipe/benchmarks/sync`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::*;

#[tokio::test]
async fn rotas_sync_benchmarks_exigem_auth_admin_humano_acao_e_idempotencia() {
    let a = subir().await;

    // 1. Sem autenticação → 401
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/equipe/modelos/sincronizar",
        &[origem(), acao(), ("Idempotency-Key", "k-anon".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401);

    let r = pedir(
        a.porta,
        "POST",
        "/api/orq/equipe/benchmarks/sync",
        &[origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401);

    // 2. Sem X-Nucleo-Acao → 403 na v1 (acesso.cabecalho_acao_obrigatorio)
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/equipe/modelos/sincronizar",
        &[
            bearer(TOK_ADM),
            origem(),
            ("Idempotency-Key", "k-sem-acao".to_owned()),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    // 3. Token de serviço → 403 (S-4/S-24: só humano)
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/equipe/modelos/sincronizar",
        &[
            bearer(TOK_SVC),
            origem(),
            acao(),
            ("Idempotency-Key", "k-svc".to_owned()),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    // 4. Usuário comum (não-admin) → 403 nas duas rotas
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/equipe/modelos/sincronizar",
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            ("Idempotency-Key", "k-ana".to_owned()),
        ],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    let r = pedir(
        a.porta,
        "POST",
        "/api/orq/equipe/benchmarks/sync",
        &[bearer(TOK_ANA), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403);

    // 5. Admin sem Idempotency-Key → 400 na v1
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/equipe/modelos/sincronizar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 400);
}
