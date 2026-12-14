//! Provas da migração 056: só os índices `agendados_vencidos` (vencidos do
//! agendador, `nucleo_passo.rs`) e `rotinas_execucoes_conversa` (rotina rodando numa conversa,
//! `servidores_rotas.rs`, achado R2-2 da S2-WIRE). Está na lista oficial logo antes da 057 da M1-WIRE
//! (depois vêm a 058 da atestação, a 059 da instalação e a 060 das séries da cadeia), cria os dois índices e nada mais, sobe de 055 para 056 com os índices em uso pelas consultas reais, reaplica
//! sem efeito, e a guarda de forma recusa índice de mesmo nome em forma divergente sem gravar nada.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_INDICES_NUCLEO, SENTINELAS_NUCLEO, SQL_NUCLEO_INDICES,
    VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO, VERSAO_MIGRACAO_INDICES_NUCLEO,
    eh_migracao_consolidada_cadernos, ler_versao_esquema, objetos_da_migracao, sentinela_presente,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::{Row, SqlitePool};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const V: u32 = VERSAO_MIGRACAO_INDICES_NUCLEO;

/// Consulta de vencidos do passo do agendador, como está em `crates/servico/src/nucleo_passo.rs`.
const SQL_VENCIDOS: &str = "SELECT id, email, quando, conversa_id IS NOT NULL AS de_conversa FROM agendados \
     WHERE estado = 'agendado' AND quando <= ?1 \
       AND (conversa_id IS NULL OR atualizado_em <= quando OR atualizado_em <= ?3 \
            OR id IN (SELECT value FROM json_each(?4))) \
     ORDER BY (conversa_id IS NOT NULL) ASC, quando ASC, id ASC \
     LIMIT ?2";

/// Consulta de `rotina_da_conversa`, como está em `crates/servico/src/servidores_rotas.rs`.
const SQL_ROTINA_DA_CONVERSA: &str = "SELECT rotina_id FROM rotinas_execucoes \
     WHERE conversa_id = ?1 AND estado = 'rodando' ORDER BY id DESC LIMIT 1";

fn ate(versao_exclusiva: u32) -> Vec<MigracaoSql<'static>> {
    MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao < versao_exclusiva)
        .collect()
}

fn detalhes(linhas: Vec<sqlx::sqlite::SqliteRow>) -> Res<String> {
    let mut v = Vec::with_capacity(linhas.len());
    for r in linhas {
        v.push(r.try_get::<String, _>("detail")?);
    }
    Ok(v.join(" | "))
}

async fn plano(pool: &SqlitePool, sql: &str) -> Res<String> {
    let linhas = sqlx::query(&format!("EXPLAIN QUERY PLAN {sql}"))
        .bind(1_765_000_000_000_i64)
        .bind(50_i64)
        .bind(1_764_999_000_000_i64)
        .bind("[]")
        .fetch_all(pool)
        .await?;
    detalhes(linhas)
}

async fn plano_rotina(pool: &SqlitePool) -> Res<String> {
    let linhas = sqlx::query(&format!("EXPLAIN QUERY PLAN {SQL_ROTINA_DA_CONVERSA}"))
        .bind(7_i64)
        .fetch_all(pool)
        .await?;
    detalhes(linhas)
}

async fn indices(pool: &SqlitePool) -> Res<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' \
           AND name IN ('agendados_vencidos', 'rotinas_execucoes_conversa') ORDER BY name",
    )
    .fetch_all(pool)
    .await?)
}

/// A sentinela da 056 (as listas têm uma por migração, na mesma ordem).
fn sentinela_056() -> Res<&'static nucleo_fundacao::esquema::SentinelaMigracao> {
    Ok(SENTINELAS_NUCLEO
        .iter()
        .find(|s| s.versao == V)
        .ok_or("sem sentinela da 056")?)
}

#[tokio::test]
async fn migracao_056_vem_antes_da_057_e_so_cria_os_dois_indices() -> Res {
    let ultima = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == V)
        .ok_or("056 fora da lista")?;
    // Logo depois dela, a 057 dos Clientes Nativos (M1-WIRE); a 058 (atestação, M1-WIRE-1b-b1),
    // a 059 (instalação e atualização, B3) e a 060 (séries da cadeia, M1(b)) vêm depois desta.
    const { assert!(VERSAO_ESQUEMA_NUCLEO > V) };
    assert_eq!(
        ate(VERSAO_MIGRACAO_CLIENTES_NATIVOS_NUCLEO)
            .last()
            .map(|m| m.versao),
        Some(V)
    );
    assert_eq!(ultima.nome, NOME_MIGRACAO_INDICES_NUCLEO);
    assert!(ultima.nome.starts_with(&format!("{V:03}-")));
    assert_eq!(ultima.sql, SQL_NUCLEO_INDICES);
    assert!(eh_migracao_consolidada_cadernos(
        NOME_MIGRACAO_INDICES_NUCLEO
    ));
    let sentinela = sentinela_056()?;
    assert_eq!((sentinela.versao, sentinela.tipo), (V, "index"));
    assert_eq!(sentinela.nome, "agendados_vencidos");

    // Só `CREATE INDEX IF NOT EXISTS` nas linhas de SQL.
    for l in SQL_NUCLEO_INDICES
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
    {
        assert!(l.starts_with("CREATE INDEX IF NOT EXISTS "), "{l}");
    }

    let objetos = objetos_da_migracao(MIGRACOES_NUCLEO, ultima).await?;
    let criados: Vec<&str> = objetos.criados.keys().map(String::as_str).collect();
    assert_eq!(
        criados,
        vec![
            "index:agendados_vencidos",
            "index:rotinas_execucoes_conversa"
        ]
    );
    assert!(
        objetos.alterados.is_empty(),
        "{:?}",
        objetos.alterados.keys()
    );
    Ok(())
}

#[tokio::test]
async fn upgrade_de_055_poe_os_indices_nas_consultas_reais() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let arq = arq.to_str().ok_or("caminho")?;
    let antes = abrir_banco_com_migracoes(arq, 1, &ate(V)).await?;
    let v_antes = ate(V).last().map_or(0, |m| m.versao);
    assert_eq!(ler_versao_esquema(&antes.pool).await?, v_antes);
    assert!(indices(&antes.pool).await?.is_empty());
    let p_venc = plano(&antes.pool, SQL_VENCIDOS).await?;
    assert!(!p_venc.contains("agendados_vencidos"), "{p_venc}");
    let p_rot = plano_rotina(&antes.pool).await?;
    assert!(p_rot.contains("SCAN rotinas_execucoes"), "{p_rot}");
    antes.pool.close().await;

    // Sobe só até a 056 (a 057 vem depois e não é desta prova).
    let depois = abrir_banco_com_migracoes(arq, 1, &ate(V + 1)).await?;
    assert_eq!(ler_versao_esquema(&depois.pool).await?, V);
    assert_eq!(
        indices(&depois.pool).await?,
        vec!["agendados_vencidos", "rotinas_execucoes_conversa"]
    );
    let s = sentinela_056()?;
    assert!(sentinela_presente(&depois.pool, s).await?);
    let p_venc = plano(&depois.pool, SQL_VENCIDOS).await?;
    assert!(
        p_venc.contains("SEARCH agendados USING INDEX agendados_vencidos"),
        "{p_venc}"
    );
    let p_rot = plano_rotina(&depois.pool).await?;
    assert!(
        p_rot.contains("SEARCH rotinas_execucoes USING INDEX rotinas_execucoes_conversa"),
        "{p_rot}"
    );
    // O `id` (rowid) vem no fim da entrada do índice: sem B-tree temporária para o ORDER BY.
    assert!(!p_rot.contains("TEMP B-TREE"), "{p_rot}");
    depois.pool.close().await;

    // Reabrir na versão atual não muda nada.
    let de_novo = abrir_banco_com_migracoes(arq, 1, &ate(V + 1)).await?;
    assert_eq!(ler_versao_esquema(&de_novo.pool).await?, V);
    assert_eq!(indices(&de_novo.pool).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn indice_de_mesmo_nome_em_forma_divergente_aborta_sem_gravar() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let arq = arq.to_str().ok_or("caminho")?;
    let antes = abrir_banco_com_migracoes(arq, 1, &ate(V)).await?;
    let v_antes = ler_versao_esquema(&antes.pool).await?;
    sqlx::query("CREATE INDEX agendados_vencidos ON agendados(email)")
        .execute(&antes.pool)
        .await?;
    antes.pool.close().await;

    assert!(
        abrir_banco_com_migracoes(arq, 1, MIGRACOES_NUCLEO)
            .await
            .is_err()
    );

    let ainda = abrir_banco_com_migracoes(arq, 1, &ate(V)).await?;
    assert_eq!(ler_versao_esquema(&ainda.pool).await?, v_antes);
    assert_eq!(indices(&ainda.pool).await?, vec!["agendados_vencidos"]);
    Ok(())
}
