#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use nucleo_fundacao::esquema::{
    VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO, abrir_conjunto_bancos,
};
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};

#[tokio::test]
async fn migracao_126_cria_tabelas_e_garante_uma_sessao_ativa_por_thread()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("bancos");
    let conj = abrir_conjunto_bancos(&dir).await?;
    let pool = conj.nucleo.pool.clone();

    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&pool)
        .await?;
    assert_eq!(uv as u32, VERSAO_ESQUEMA_NUCLEO);
    assert_eq!(VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO);

    let agora = 1_767_225_600_i64;
    sqlx::query(
        "INSERT INTO thread_estado \
         (thread_id, conversa_id, dono_pessoa, modo_canonico, troca_pendente_json, epoca_troca, criada_em, atualizado_em) \
         VALUES ('ses:s-1', NULL, 'leo', 'aceita_edicoes', '', 0, ?1, ?1)",
    )
    .bind(agora)
    .execute(&pool)
    .await?;

    sqlx::query(
        "INSERT INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES ('ses:s-1', 's-1', 'claude', 'cta-1', 'claude-sonnet-4-6', 'high', 'ativa', 10, ?1, ?1)",
    )
    .bind(agora)
    .execute(&pool)
    .await?;

    let dup_ativa = sqlx::query(
        "INSERT INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES ('ses:s-1', 's-2', 'codex', 'cta-2', 'gpt-5.4', 'high', 'ativa', 0, ?1, ?1)",
    )
    .bind(agora)
    .execute(&pool)
    .await;
    assert!(
        dup_ativa.is_err(),
        "idx_thread_sess_uma_ativa deve recusar duas sessões ativas na mesma thread"
    );

    sqlx::query(
        "UPDATE thread_sessoes SET estado = 'hibernada', ultimo_evento_id = 42 WHERE sessao_id = 's-1'",
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        "INSERT INTO thread_sessoes \
         (thread_id, sessao_id, provedor, conta_id, modelo_ultimo, esforco_ultimo, estado, ultimo_evento_id, criada_em, ultima_vez_em) \
         VALUES ('ses:s-1', 's-2', 'codex', 'cta-2', 'gpt-5.4', 'high', 'ativa', 43, ?1, ?1)",
    )
    .bind(agora + 1)
    .execute(&pool)
    .await?;

    let retorno: Option<String> = sqlx::query_scalar(
        "SELECT sessao_id FROM thread_sessoes \
          WHERE thread_id = 'ses:s-1' AND provedor = 'claude' AND conta_id = 'cta-1' AND estado = 'hibernada' \
          ORDER BY ultima_vez_em DESC LIMIT 1",
    )
    .fetch_optional(&pool)
    .await?;
    assert_eq!(retorno.as_deref(), Some("s-1"));

    let estado_invalido =
        sqlx::query("UPDATE thread_sessoes SET estado = 'zumbi' WHERE sessao_id = 's-2'")
            .execute(&pool)
            .await;
    assert!(
        estado_invalido.is_err(),
        "CHECK de estado em thread_sessoes deve recusar valor fora de ativa/hibernada/fechada"
    );

    conj.fechar().await;

    // Regressão controlada 126 -> 125 e reabertura (upgrade idempotente).
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(dir.join("nucleo.db"))
            .foreign_keys(false),
    )
    .await?;
    sqlx::Executor::execute(
        &mut conn,
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS thread_sessoes;
             DROP TABLE IF EXISTS thread_estado;
             PRAGMA user_version = 125;",
        ),
    )
    .await?;
    conn.close().await?;

    let conj2 = abrir_conjunto_bancos(&dir).await?;
    let uv2: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj2.nucleo.pool)
        .await?;
    assert_eq!(uv2 as u32, VERSAO_MIGRACAO_TROCA_INLINE_NUCLEO);
    conj2.fechar().await;
    Ok(())
}
