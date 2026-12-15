//! : calibração do semanal 20x no fim de turno, contra SQLite de verdade.
//! Só as colunas que `gasto_semanal.rs` lê; o esquema inteiro é o das migrações 049/050.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::json;
use servico::gasto_semanal::{
    CHAVE_META_CALIBRACAO, CHAVE_META_DESDE, base_semanal_20x, custo_conta_na_janela,
};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

const DIA: i64 = 86_400;
const AGORA: i64 = 2_000_000_000;

async fn banco(pasta: &tempfile::TempDir) -> SqlitePool {
    let opts = SqliteConnectOptions::new()
        .filename(pasta.path().join("nucleo.db"))
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("pool");
    for ddl in [
        "CREATE TABLE servico_meta (chave TEXT PRIMARY KEY, valor_json TEXT NOT NULL, atualizado_em INTEGER NOT NULL)",
        "CREATE TABLE servico_sessoes (sessao_id TEXT PRIMARY KEY, dados_json TEXT NOT NULL, atualizado_em INTEGER NOT NULL)",
        "CREATE TABLE agentes_contas (conta_id TEXT PRIMARY KEY, provedor TEXT NOT NULL, variante TEXT NOT NULL DEFAULT '', ciclo TEXT NOT NULL DEFAULT 'vigente')",
        "CREATE TABLE agentes_cotas_estado (id INTEGER PRIMARY KEY AUTOINCREMENT, provedor TEXT NOT NULL, conta_id TEXT NOT NULL, grupo_cota TEXT NOT NULL DEFAULT 'padrao', uso_semanal_pct REAL NOT NULL DEFAULT 0.0, volta_semanal_em INTEGER, medido_semanal_em INTEGER)",
        "CREATE TABLE agentes_contas_conversas (sessao_id TEXT PRIMARY KEY, conta_id TEXT NOT NULL)",
    ] {
        sqlx::query(ddl).execute(&pool).await.expect(ddl);
    }
    pool
}

async fn conta(pool: &SqlitePool, id: &str, variante: &str, pct: f64, medido: i64) {
    sqlx::query(
        "INSERT INTO agentes_contas (conta_id, provedor, variante) VALUES (?1, 'claude', ?2)",
    )
    .bind(id)
    .bind(variante)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_cotas_estado (provedor, conta_id, uso_semanal_pct, volta_semanal_em, medido_semanal_em) \
         VALUES ('claude', ?1, ?2, ?3, ?4)",
    )
    .bind(id)
    .bind(pct)
    .bind(medido + 3 * DIA)
    .bind(medido)
    .execute(pool)
    .await
    .unwrap();
}

async fn mudar_leitura(pool: &SqlitePool, id: &str, pct: f64, medido: i64) {
    sqlx::query("UPDATE agentes_cotas_estado SET uso_semanal_pct = ?2, medido_semanal_em = ?3 WHERE conta_id = ?1")
        .bind(id)
        .bind(pct)
        .bind(medido)
        .execute(pool)
        .await
        .unwrap();
}

async fn sessao(pool: &SqlitePool, sid: &str, conta_id: &str, turnos: serde_json::Value) {
    let dados = json!({ "gasto_estado": { "versao": 1, "turnos_recentes": turnos } });
    sqlx::query(
        "INSERT INTO servico_sessoes (sessao_id, dados_json, atualizado_em) VALUES (?1, ?2, ?3)",
    )
    .bind(sid)
    .bind(dados.to_string())
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO agentes_contas_conversas (sessao_id, conta_id) VALUES (?1, ?2)")
        .bind(sid)
        .bind(conta_id)
        .execute(pool)
        .await
        .unwrap();
}

async fn desde(pool: &SqlitePool, quando: i64) {
    sqlx::query("INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?2)")
        .bind(CHAVE_META_DESDE)
        .bind(quando.to_string())
        .execute(pool)
        .await
        .unwrap();
}

async fn meta(pool: &SqlitePool, chave: &str) -> Option<String> {
    sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
        .bind(chave)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn calibra_pela_conta_20x_e_recalcula_quando_a_leitura_muda() {
    let pasta = tempfile::tempdir().unwrap();
    let pool = banco(&pasta).await;
    desde(&pool, AGORA - 30 * DIA).await;
    // Conta pro (sem variante 20x) com uso alto: não entra.
    conta(&pool, "conta-pro-0001", "", 80.0, AGORA).await;
    sessao(
        &pool,
        "s-pro",
        "conta-pro-0001",
        json!([{ "turno": "p", "custo_micros": 9_000_000, "fim_em": AGORA - DIA }]),
    )
    .await;
    conta(&pool, "conta-20x-0001", "max_20x", 10.0, AGORA).await;
    sessao(
        &pool,
        "s-20x",
        "conta-20x-0001",
        json!([
            { "turno": "a", "custo_micros": 15_000_000, "fim_em": AGORA - DIA },
            { "turno": "b", "custo_micros": 5_000_000, "fim_em": AGORA - 2 * DIA },
            { "turno": "velho", "custo_micros": 99_000_000, "fim_em": AGORA - 20 * DIA },
            { "turno": "sem-hora", "custo_micros": 77_000_000 },
        ]),
    )
    .await;

    assert_eq!(
        custo_conta_na_janela(&pool, "conta-20x-0001", AGORA - 4 * DIA, AGORA).await,
        Some(20_000_000)
    );
    // US$ 20 a 10% = US$ 200 por semana.
    let b = base_semanal_20x(&pool, Some(1_500.0), AGORA)
        .await
        .expect("base");
    assert_eq!(
        (b.usd, b.fonte, b.calibrado_em),
        (200.0, "calibrado", Some(AGORA))
    );
    assert!(meta(&pool, CHAVE_META_CALIBRACAO).await.is_some());

    // Mesma leitura: não recalcula (a calibração guardada segue, mesmo com turno novo).
    sqlx::query("UPDATE servico_sessoes SET dados_json = ?1 WHERE sessao_id = 's-20x'")
        .bind(json!({ "gasto_estado": { "turnos_recentes": [{ "turno": "a", "custo_micros": 60_000_000, "fim_em": AGORA - DIA }] } }).to_string())
        .execute(&pool)
        .await
        .unwrap();
    let b = base_semanal_20x(&pool, None, AGORA + 60)
        .await
        .expect("base");
    assert_eq!((b.usd, b.calibrado_em), (200.0, Some(AGORA)));

    // Leitura nova (20%): recalcula com US$ 60 → US$ 300.
    mudar_leitura(&pool, "conta-20x-0001", 20.0, AGORA + 120).await;
    let b = base_semanal_20x(&pool, None, AGORA + 180)
        .await
        .expect("base");
    assert_eq!(
        (b.usd, b.fonte, b.calibrado_em),
        (300.0, "calibrado", Some(AGORA + 180))
    );

    // Leitura abaixo de 5% (semana virou): fica a calibração guardada, não divide ruído.
    mudar_leitura(&pool, "conta-20x-0001", 2.0, AGORA + 240).await;
    let b = base_semanal_20x(&pool, None, AGORA + 300)
        .await
        .expect("base");
    assert_eq!(b.usd, 300.0);
}

#[tokio::test]
async fn abaixo_de_cinco_por_cento_cai_para_a_config_e_sem_config_some() {
    let pasta = tempfile::tempdir().unwrap();
    let pool = banco(&pasta).await;
    desde(&pool, AGORA - 30 * DIA).await;
    conta(&pool, "conta-20x-0002", "20x", 4.9, AGORA).await;
    sessao(
        &pool,
        "s-1",
        "conta-20x-0002",
        json!([{ "turno": "a", "custo_micros": 5_000_000, "fim_em": AGORA - DIA }]),
    )
    .await;

    let b = base_semanal_20x(&pool, Some(1_500.0), AGORA)
        .await
        .expect("config");
    assert_eq!((b.usd, b.fonte, b.calibrado_em), (1_500.0, "config", None));
    assert!(meta(&pool, CHAVE_META_CALIBRACAO).await.is_none());
    assert_eq!(base_semanal_20x(&pool, None, AGORA).await, None);
}

#[tokio::test]
async fn so_calibra_com_a_semana_inteira_depois_do_fim_em() {
    let pasta = tempfile::tempdir().unwrap();
    let pool = banco(&pasta).await;
    // Primeira consulta grava "desde" = agora: a janela começa antes, então não calibra ainda.
    conta(&pool, "conta-20x-0003", "max20x", 50.0, AGORA).await;
    sessao(
        &pool,
        "s-1",
        "conta-20x-0003",
        json!([{ "turno": "a", "custo_micros": 50_000_000, "fim_em": AGORA - DIA }]),
    )
    .await;
    let b = base_semanal_20x(&pool, Some(900.0), AGORA)
        .await
        .expect("config");
    assert_eq!(b.fonte, "config");
    assert_eq!(meta(&pool, CHAVE_META_DESDE).await, Some(AGORA.to_string()));
    // Sem conta 20x nenhuma e sem config: some.
    let pasta2 = tempfile::tempdir().unwrap();
    let vazio = banco(&pasta2).await;
    assert_eq!(base_semanal_20x(&vazio, None, AGORA).await, None);
}
