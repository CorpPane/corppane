//! Provas das migrações 015 (`eventos.db`) e 117 (`nucleo.db`):
//! índices puramente aditivos que eliminam varreduras completas e B-trees temporárias
//! nas consultas de `GET /api/orq/estado` e no enriquecimento de gasto (`gasto.rs`).

use nucleo_fundacao::esquema::{
    MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, NOME_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO,
    NOME_MIGRACAO_INDICES_REGISTRO_EVENTOS, NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO,
    SENTINELAS_EVENTOS, SENTINELAS_NUCLEO, VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_INDICES_ORQ_ESTADO_NUCLEO, VERSAO_MIGRACAO_INDICES_REGISTRO_EVENTOS,
    VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO, abrir_conjunto_bancos, eh_migracao_consolidada_cadernos,
    ler_versao_esquema, objetos_da_migracao, sentinela_presente,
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

#[tokio::test]
async fn migracao_127_orq_estado_rev_triggers_e_planos_sem_temp_btree() -> Res {
    assert!(eh_migracao_consolidada_cadernos(
        NOME_MIGRACAO_ORQ_ESTADO_REV_NUCLEO
    ));

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados127");
    std::fs::create_dir_all(&dir)?;

    let arq_nucleo = dir.join("nucleo.db");
    let s_nucleo = arq_nucleo.to_str().ok_or("caminho nucleo")?;
    let n_antes = abrir_banco_com_migracoes(
        s_nucleo,
        2,
        &ate(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO),
    )
    .await?;
    n_antes.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let pool = &conj.nucleo.pool;
    assert_eq!(ler_versao_esquema(pool).await?, VERSAO_ESQUEMA_NUCLEO);

    let sent = SENTINELAS_NUCLEO
        .iter()
        .find(|s| s.versao == VERSAO_MIGRACAO_ORQ_ESTADO_REV_NUCLEO)
        .ok_or("sentinela 127 ausente")?;
    assert!(sentinela_presente(pool, sent).await?);

    // 1) Planos de consulta reais de `regras.rs` (inclusive com 2 e-mails no filtro de área)
    //    sem B-tree temporária em `conversas` e `duvidas`.
    let pl_conv = detalhes(
        sqlx::query(
            "EXPLAIN QUERY PLAN \
             SELECT c.* FROM conversas c \
             WHERE c.email = 'leo@exemplo.test' \
               AND NOT EXISTS ( \
                   SELECT 1 FROM conversas_origem_app coa \
                    WHERE coa.conversa_id = c.id AND coa.oculta != 0 \
               ) \
               AND (CASE WHEN c.area_trabalho = '' THEN 'trabalho' ELSE c.area_trabalho END) = 'trabalho' \
               AND (c.email = 'leo@exemplo.test' OR (c.orquestrada != 0 AND c.estado != 'arquivada')) \
             ORDER BY coalesce(c.ultima_atividade, c.criado_em) DESC LIMIT 400",
        )
        .fetch_all(pool)
        .await?,
    )?;
    assert!(
        pl_conv.contains("idx_conversas_email_ativ"),
        "conversas deveria usar idx_conversas_email_ativ: {pl_conv}"
    );
    assert!(
        !pl_conv.contains("USE TEMP B-TREE FOR ORDER BY"),
        "conversas não deve usar TEMP B-TREE: {pl_conv}"
    );

    let pl_duv_at = detalhes(
        sqlx::query(
            "EXPLAIN QUERY PLAN \
             SELECT d.* FROM duvidas d \
             WHERE d.email = 'leo@exemplo.test' AND d.estado = 'aberta' \
               AND ( \
                   (d.origem != '' AND (CASE WHEN d.area_trabalho = '' THEN 'trabalho' ELSE d.area_trabalho END) = 'trabalho') \
                   OR (d.origem = '' AND EXISTS ( \
                       SELECT 1 FROM conversas c \
                        WHERE c.id = d.conversa_id \
                          AND c.email IN ('leo@exemplo.test', 'bia@exemplo.test') \
                          AND (CASE WHEN c.area_trabalho = '' THEN 'trabalho' ELSE c.area_trabalho END) = 'trabalho' \
                          AND (c.email = 'leo@exemplo.test' OR (c.orquestrada != 0 AND c.estado != 'arquivada')) \
                   )) \
               ) \
             ORDER BY d.id DESC LIMIT 300",
        )
        .fetch_all(pool)
        .await?,
    )?;
    assert!(
        pl_duv_at.contains("idx_duvidas_email_estado_id"),
        "duvidas ativas deveria usar idx_duvidas_email_estado_id: {pl_duv_at}"
    );
    assert!(
        !pl_duv_at.contains("USE TEMP B-TREE FOR ORDER BY"),
        "duvidas ativas não deve usar TEMP B-TREE: {pl_duv_at}"
    );

    let pl_duv_enc = detalhes(
        sqlx::query(
            "EXPLAIN QUERY PLAN \
             SELECT d.* FROM duvidas d \
             WHERE d.email = 'leo@exemplo.test' AND d.estado NOT IN ('aberta', 'respondida') \
               AND ( \
                   (d.origem != '' AND (CASE WHEN d.area_trabalho = '' THEN 'trabalho' ELSE d.area_trabalho END) = 'trabalho') \
                   OR (d.origem = '' AND EXISTS ( \
                       SELECT 1 FROM conversas c \
                        WHERE c.id = d.conversa_id \
                          AND c.email IN ('leo@exemplo.test', 'bia@exemplo.test') \
                          AND (CASE WHEN c.area_trabalho = '' THEN 'trabalho' ELSE c.area_trabalho END) = 'trabalho' \
                          AND (c.email = 'leo@exemplo.test' OR (c.orquestrada != 0 AND c.estado != 'arquivada')) \
                   )) \
               ) \
             ORDER BY d.id DESC LIMIT 120",
        )
        .fetch_all(pool)
        .await?,
    )?;
    assert!(
        pl_duv_enc.contains("idx_duvidas_email_id"),
        "duvidas encerradas deveria usar idx_duvidas_email_id: {pl_duv_enc}"
    );
    assert!(
        !pl_duv_enc.contains("USE TEMP B-TREE FOR ORDER BY"),
        "duvidas encerradas não deve usar TEMP B-TREE: {pl_duv_enc}"
    );

    // 2) Triggers: tabelas de domínio incrementam; tabelas ruidosas/streaming não incrementam.
    let ler_revs = || async {
        let orq: i64 = sqlx::query_scalar("SELECT rev FROM orq_estado_rev WHERE escopo = 'orq'")
            .fetch_one(pool)
            .await?;
        let gasto: i64 =
            sqlx::query_scalar("SELECT rev FROM orq_estado_rev WHERE escopo = 'gasto'")
                .fetch_one(pool)
                .await?;
        Ok::<(i64, i64), sqlx::Error>((orq, gasto))
    };

    let (orq0, gasto0) = ler_revs().await?;
    assert!(orq0 >= 1 && gasto0 >= 1);

    // Ruído em `nos_metricas`, `servico_ferramentas_credenciais` e cursores de `servico_meta`
    // (`ultimo_evento_id`, `eventos_registro_cursor`) NÃO mexe em `orq_estado_rev`.
    sqlx::query(
        "INSERT INTO nos_metricas (no_id, em, cpu_pct, ram_pct, disco_pct, rede_rx_bps, rede_tx_bps) \
         VALUES ('no-1', 1000, 10.0, 20.0, 30.0, 100, 200)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO servico_ferramentas_credenciais (resumo, sessao_id, expira_unix, dados_json) \
         VALUES ('hash-ruido-1', 'ses-1', 9999999999, '{}')",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
         VALUES ('ultimo_evento_id', '42', 1000), ('eventos_registro_cursor', '{\"ultimo_id\":99}', 1000) \
         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE servico_meta SET valor_json = '43', atualizado_em = 1001 WHERE chave = 'ultimo_evento_id'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE servico_meta SET valor_json = '{\"ultimo_id\":100}', atualizado_em = 1001 WHERE chave = 'eventos_registro_cursor'",
    )
    .execute(pool)
    .await?;
    assert_eq!(
        ler_revs().await?,
        (orq0, gasto0),
        "cursores operacionais em servico_meta não podem invalidar orq_estado_rev"
    );

    // Calibração de gasto em `servico_meta` (`gasto_semanal_20x`) DEVE incrementar `gasto`.
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
         VALUES ('gasto_semanal_20x', '{\"semanal_usd\":2100.0}', 1002) \
         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
    )
    .execute(pool)
    .await?;
    let (orq0b, gasto0b) = ler_revs().await?;
    assert_eq!(orq0b, orq0);
    assert!(
        gasto0b > gasto0,
        "escrita em servico_meta['gasto_semanal_20x'] deve incrementar rev_gasto"
    );
    // UPDATE no-op no mesmo `valor_json` de `gasto_semanal_20x` não dispara invalidação à toa.
    sqlx::query("UPDATE servico_meta SET atualizado_em = 1003 WHERE chave = 'gasto_semanal_20x'")
        .execute(pool)
        .await?;
    assert_eq!(ler_revs().await?, (orq0b, gasto0b));
    let gasto0 = gasto0b;

    // Heartbeat em `servico_nos` (mesmo `dono` e mesmos `autorizados`) NÃO mexe em `orq_estado_rev`.
    sqlx::query(
        "INSERT INTO servico_nos (no_id, dono, estado, ultimo_seq, epoca, dados_json, criado_em, atualizado_em) \
         VALUES ('no-1', 'leo', 'online', 1, 1, '{\"autorizados\":[]}', '2027-01-01', 1000)",
    )
    .execute(pool)
    .await?;
    let (orq1, gasto1) = ler_revs().await?;
    assert_eq!(orq1, orq0);
    assert!(
        gasto1 > gasto0,
        "INSERT em servico_nos deve incrementar gasto"
    );

    sqlx::query(
        "UPDATE servico_nos SET ultimo_seq = 99, atualizado_em = 1005, \
         dados_json = '{\"autorizados\":[],\"carga\":{\"cpu\":0.5}}' WHERE no_id = 'no-1'",
    )
    .execute(pool)
    .await?;
    assert_eq!(
        ler_revs().await?,
        (orq1, gasto1),
        "heartbeat em servico_nos não pode invalidar cache"
    );

    // Streaming em `servico_sessoes` sem alterar `gasto_estado` NÃO incrementa `gasto`.
    sqlx::query(
        "INSERT INTO servico_sessoes (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
         VALUES ('s-1', 'no-1', 'leo', 'trabalho', 'rodando', \
         '{\"dono_sessao\":\"leo\",\"no\":\"no-1\",\"area\":\"trabalho\",\"gasto_estado\":{\"versao\":1}}', 1000)",
    )
    .execute(pool)
    .await?;
    let (orq2, gasto2) = ler_revs().await?;
    assert_eq!(orq2, orq1);
    assert!(gasto2 > gasto1);

    sqlx::query(
        "UPDATE servico_sessoes SET atualizado_em = 1002, \
         dados_json = '{\"dono_sessao\":\"leo\",\"no\":\"no-1\",\"area\":\"trabalho\",\"ultima_msg\":\"oi\",\"gasto_estado\":{\"versao\":1}}' \
         WHERE sessao_id = 's-1'",
    )
    .execute(pool)
    .await?;
    assert_eq!(
        ler_revs().await?,
        (orq2, gasto2),
        "streaming sem mudar gasto_estado não pode invalidar gasto"
    );

    // Mudança real de `gasto_estado` incrementa `gasto` e `servico_sessoes_gasto_rev`.
    sqlx::query(
        "UPDATE servico_sessoes SET atualizado_em = 1003, \
         dados_json = '{\"dono_sessao\":\"leo\",\"no\":\"no-1\",\"area\":\"trabalho\",\"gasto_estado\":{\"versao\":1,\"custo\":10}}' \
         WHERE sessao_id = 's-1'",
    )
    .execute(pool)
    .await?;
    let (orq3, gasto3) = ler_revs().await?;
    assert_eq!(orq3, orq2);
    assert!(gasto3 > gasto2);
    let srev: i64 =
        sqlx::query_scalar("SELECT rev FROM servico_sessoes_gasto_rev WHERE sessao_id = 's-1'")
            .fetch_one(pool)
            .await?;
    assert_eq!(srev, gasto3);

    // UPDATE direto em `conversas` sem tocar `atualizado_em` incrementa `orq`.
    sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('leo@exemplo.test', 'claude', 's-1', 'T1', 'dev', 'trabalho', 'ativa', 'trabalhando', 1000, 1000)",
    )
    .execute(pool)
    .await?;
    let (orq4, _) = ler_revs().await?;
    assert!(orq4 > orq3);
    sqlx::query("UPDATE conversas SET titulo = 'T2' WHERE sessao = 's-1'")
        .execute(pool)
        .await?;
    let (orq5, _) = ler_revs().await?;
    assert!(orq5 > orq4);

    // Reabertura idempotente.
    drop(conj);
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.nucleo.snapshots.is_empty());

    Ok(())
}
