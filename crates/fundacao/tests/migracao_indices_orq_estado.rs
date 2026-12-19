//! Provas das migrações 015 (`eventos.db`) e 117 (`nucleo.db`):
//! índices puramente aditivos que eliminam varreduras completas e B-trees temporárias
//! nas consultas de `GET /api/orq/estado` e no enriquecimento de gasto (`gasto.rs`).

use nucleo_fundacao::esquema::{
    MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
    NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS, SENTINELAS_EVENTOS, SENTINELAS_NUCLEO,
    VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
    VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS, abrir_conjunto_bancos,
    eh_migracao_consolidada_cadernos, ler_versao_esquema, objetos_da_migracao, sentinela_presente,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::{Row, SqlitePool};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn ate(lista: &[MigracaoSql<'static>], versao_exclusiva: u32) -> Vec<MigracaoSql<'static>> {
    lista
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

async fn plano_registro(pool: &SqlitePool) -> Res<String> {
    let linhas = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT alvo, em FROM registro \
         WHERE email = ?1 AND acao = ?2 AND em >= ?3 \
         ORDER BY em DESC, id DESC LIMIT 300",
    )
    .bind("leo@nerdofertas.com")
    .bind("aviso-concluida")
    .bind(1_797_000_000_000_i64)
    .fetch_all(pool)
    .await?;
    detalhes(linhas)
}

async fn plano_itens_manual(pool: &SqlitePool) -> Res<String> {
    let linhas = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT DISTINCT conversa_id FROM itens \
         WHERE email = ?1 AND conversa_id IN (?2, ?3) AND origem != 'rotina'",
    )
    .bind("leo@nerdofertas.com")
    .bind(10_i64)
    .bind(20_i64)
    .fetch_all(pool)
    .await?;
    detalhes(linhas)
}

async fn plano_entregas(pool: &SqlitePool) -> Res<String> {
    let linhas = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT * FROM entregas WHERE email = ?1 ORDER BY id DESC LIMIT 2000",
    )
    .bind("leo@nerdofertas.com")
    .fetch_all(pool)
    .await?;
    detalhes(linhas)
}

async fn plano_conversas_mae(pool: &SqlitePool) -> Res<String> {
    let linhas = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT id, sessao, sessoes_antes, mae_id FROM conversas WHERE mae_id = ?1",
    )
    .bind(42_i64)
    .fetch_all(pool)
    .await?;
    detalhes(linhas)
}

#[tokio::test]
async fn migracoes_015_e_117_so_criam_indices_e_entram_na_guarda_de_forma() -> Res {
    assert!(eh_migracao_consolidada_cadernos(
        NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS
    ));
    assert!(eh_migracao_consolidada_cadernos(
        NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO
    ));

    let m_ev = MIGRACOES_EVENTOS
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS)
        .ok_or("migração 015 ausente em MIGRACOES_EVENTOS")?;
    assert_eq!(m_ev.nome, NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS);
    let objs_ev = objetos_da_migracao(MIGRACOES_EVENTOS, m_ev).await?;
    assert!(objs_ev.alterados.is_empty(), "{:?}", objs_ev.alterados);
    assert_eq!(
        objs_ev.criados.keys().cloned().collect::<Vec<_>>(),
        vec!["index:idx_registro_email_acao_em".to_owned()]
    );

    let m_nu = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO)
        .ok_or("migração 117 ausente em MIGRACOES_NUCLEO")?;
    assert_eq!(m_nu.nome, NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO);
    let objs_nu = objetos_da_migracao(MIGRACOES_NUCLEO, m_nu).await?;
    assert!(objs_nu.alterados.is_empty(), "{:?}", objs_nu.alterados);
    assert_eq!(
        objs_nu.criados.keys().cloned().collect::<Vec<_>>(),
        vec![
            "index:idx_conversas_mae_id".to_owned(),
            "index:idx_entregas_email_id".to_owned(),
            "index:idx_itens_email_conversa_origem".to_owned(),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn upgrade_014_para_015_e_116_para_117_ativa_indices_nos_planos_de_orq_estado() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;

    let arq_nucleo = dir.join("nucleo.db");
    let arq_eventos = dir.join("eventos.db");
    let s_nucleo = arq_nucleo.to_str().ok_or("caminho nucleo")?;
    let s_eventos = arq_eventos.to_str().ok_or("caminho eventos")?;

    // Sobe até as versões imediatamente anteriores (116 no núcleo, 014 nos eventos).
    let n_antes = abrir_banco_com_migracoes(
        s_nucleo,
        2,
        &ate(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO),
    )
    .await?;
    let e_antes = abrir_banco_com_migracoes(
        s_eventos,
        2,
        &ate(MIGRACOES_EVENTOS, VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS),
    )
    .await?;

    let pl_reg_antes = plano_registro(&e_antes.pool).await?;
    assert!(
        !pl_reg_antes.contains("idx_registro_email_acao_em"),
        "índice 015 não deveria existir antes do upgrade: {pl_reg_antes}"
    );
    n_antes.pool.close().await;
    e_antes.pool.close().await;

    // Abre o conjunto oficial: aplica 117 e 015 com snapshot pré-migração.
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        ler_versao_esquema(&conj.eventos.pool).await?,
        VERSAO_ESQUEMA_EVENTOS
    );

    let sent_ev = SENTINELAS_EVENTOS
        .iter()
        .find(|s| s.versao == VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS)
        .ok_or("sentinela 015 ausente")?;
    assert!(sentinela_presente(&conj.eventos.pool, sent_ev).await?);

    let sent_nu = SENTINELAS_NUCLEO
        .iter()
        .find(|s| s.versao == VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO)
        .ok_or("sentinela 117 ausente")?;
    assert!(sentinela_presente(&conj.nucleo.pool, sent_nu).await?);

    // Confere EXPLAIN QUERY PLAN com os índices novos em ação (sem B-tree temporária).
    let pl_reg = plano_registro(&conj.eventos.pool).await?;
    assert!(
        pl_reg.contains("idx_registro_email_acao_em"),
        "registro deveria usar idx_registro_email_acao_em: {pl_reg}"
    );
    assert!(
        !pl_reg.contains("USE TEMP B-TREE FOR ORDER BY"),
        "registro não deve ordenar em B-tree temporária: {pl_reg}"
    );

    let pl_it = plano_itens_manual(&conj.nucleo.pool).await?;
    assert!(
        pl_it.contains("COVERING INDEX idx_itens_email_conversa_origem"),
        "itens manuais deveria usar índice coberto idx_itens_email_conversa_origem: {pl_it}"
    );

    let pl_ent = plano_entregas(&conj.nucleo.pool).await?;
    assert!(
        pl_ent.contains("idx_entregas_email_id"),
        "entregas deveria usar idx_entregas_email_id: {pl_ent}"
    );
    assert!(
        !pl_ent.contains("USE TEMP B-TREE FOR ORDER BY"),
        "entregas não deve ordenar em B-tree temporária: {pl_ent}"
    );

    let pl_mae = plano_conversas_mae(&conj.nucleo.pool).await?;
    assert!(
        pl_mae.contains("idx_conversas_mae_id"),
        "conversas por mae_id deveria usar idx_conversas_mae_id: {pl_mae}"
    );

    // Reabertura idempotente não gera novos snapshots.
    drop(conj);
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.nucleo.snapshots.is_empty());
    assert!(conj2.eventos.snapshots.is_empty());

    Ok(())
}
