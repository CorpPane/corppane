//! Migração 116 (`116-agentes-provedor-deepseek.sql`, aplicada por código): o provedor `deepseek`
//! (DeepSeek Harness) entra no `CHECK (provedor IN (...))` das sete tabelas de contas de agentes da
//! 050 sem reconstruir tabela, gatilho, índice nem visão, e sem tocar nas linhas que já existem.
//! O mesmo SQL do arquivo é o que a guarda de forma roda no banco rascunho: por isso há provas de
//! que o banco migrado de verdade e o esquema oficial montado só pelo SQL ficam iguais.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO, abrir_conjunto_bancos,
    eh_migracao_consolidada_cadernos, objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::{Row, SqlitePool};

type Res = Result<(), Box<dyn std::error::Error>>;

const TABELAS: [&str; 7] = [
    "agentes_contas",
    "agentes_provedores_nos",
    "agentes_contas_regras",
    "agentes_contas_padrao",
    "agentes_contas_conversas",
    "agentes_contas_logins",
    "agentes_consumo_diario",
];
const HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CHECK_NOVO: &str =
    "provedor IN ('claude', 'codex', 'grok', 'opencode', 'antigravity', 'gemini', 'deepseek')";

/// A regra de conta exige que quem a define seja administrador ativo de acesso completo
/// (`trg_ag_regras_so_admin_ins`); a pessoa do teste define a própria regra.
async fn inserir_pessoa(pool: &SqlitePool, pessoa: &str) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
          versao_seguranca, epoca_aparelhos, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'administrador', 'completo', 'ativa', 'local', \
                 '$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890', \
                 1, 1, 1700000000, 1700000000)",
    )
    .bind(pessoa)
    .bind(format!("{pessoa}@exemplo.invalid"))
    .bind(pessoa)
    .execute(pool)
    .await?;
    Ok(())
}

/// (tabelas, gatilhos, índices, visões) do esquema.
async fn objetos(pool: &SqlitePool) -> Result<Vec<(String, i64)>, sqlx::Error> {
    let linhas = sqlx::query(
        "SELECT type, count(*) AS n FROM sqlite_master \
          WHERE name NOT LIKE 'sqlite_%' GROUP BY type ORDER BY type",
    )
    .fetch_all(pool)
    .await?;
    linhas
        .iter()
        .map(|r| Ok((r.try_get::<String, _>("type")?, r.try_get::<i64, _>("n")?)))
        .collect()
}

async fn user_version(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await
}

/// Tudo o que há em `sqlite_master`, com o texto de cada objeto.
async fn mestre(pool: &SqlitePool) -> Result<Vec<(String, String, Option<String>)>, sqlx::Error> {
    sqlx::query_as("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
        .fetch_all(pool)
        .await
}

fn anteriores(alvo: u32) -> Vec<MigracaoSql<'static>> {
    MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao < alvo)
        .collect()
}

async fn ddl(pool: &SqlitePool, tabela: &str) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1")
        .bind(tabela)
        .fetch_one(pool)
        .await
}

async fn inserir_regra(pool: &SqlitePool, pessoa: &str, provedor: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO agentes_contas_regras \
         (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES (?1, ?2, 'so_propria', ?1, ?3, 1700000000)",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(HASH)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn inserir_consumo(
    pool: &SqlitePool,
    pessoa: &str,
    provedor: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO agentes_consumo_diario (dia, pessoa, provedor, atualizado_em) \
         VALUES ('2026-12-18', ?1, ?2, 1700000000)",
    )
    .bind(pessoa)
    .bind(provedor)
    .execute(pool)
    .await
    .map(|_| ())
}

fn recusado_pelo_check(r: Result<(), sqlx::Error>) -> bool {
    r.err()
        .is_some_and(|e| e.to_string().contains("CHECK constraint failed"))
}

async fn integro(pool: &SqlitePool) -> Res {
    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(pool)
        .await?;
    assert_eq!(ic, "ok");
    let fk = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await?;
    assert!(fk.is_empty(), "foreign_key_check: {} violações", fk.len());
    Ok(())
}

#[tokio::test]
async fn banco_novo_ja_nasce_aceitando_deepseek() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let b = abrir_banco_com_migracoes(arq.to_str().ok_or("caminho")?, 1, MIGRACOES_NUCLEO).await?;
    assert_eq!(
        user_version(&b.pool).await?,
        i64::from(VERSAO_ESQUEMA_NUCLEO)
    );
    const {
        assert!(VERSAO_ESQUEMA_NUCLEO >= VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO);
    };
    for t in TABELAS {
        assert!(ddl(&b.pool, t).await?.contains(CHECK_NOVO), "{t}");
    }
    inserir_pessoa(&b.pool, "ana").await?;
    inserir_regra(&b.pool, "ana", "deepseek").await?;
    inserir_consumo(&b.pool, "ana", "deepseek").await?;
    integro(&b.pool).await
}

#[tokio::test]
async fn banco_da_115_sobe_para_116_sem_perder_nada() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let arq = arq.to_str().ok_or("caminho")?;
    let ate_115 = anteriores(VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO);
    let ate_116 = anteriores(VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO + 1);
    assert_eq!(
        ate_115.last().map(|m| m.versao),
        Some(VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO - 1)
    );

    // Banco como está em produção: na 115, sem `deepseek`, com linhas de contas e de consumo.
    let antes = {
        let b = abrir_banco_com_migracoes(arq, 1, &ate_115).await?;
        assert_eq!(user_version(&b.pool).await?, 115);
        for t in TABELAS {
            assert!(!ddl(&b.pool, t).await?.contains("'deepseek'"), "{t}");
        }
        inserir_pessoa(&b.pool, "ana").await?;
        inserir_regra(&b.pool, "ana", "claude").await?;
        inserir_consumo(&b.pool, "ana", "grok").await?;
        assert!(
            recusado_pelo_check(inserir_regra(&b.pool, "ana", "deepseek").await),
            "a 115 não aceita deepseek"
        );
        let objs = objetos(&b.pool).await?;
        b.pool.close().await;
        objs
    };

    // Sobe para a 116.
    let b = abrir_banco_com_migracoes(arq, 1, &ate_116).await?;
    assert_eq!(user_version(&b.pool).await?, 116);
    // Nada foi derrubado nem recriado: mesmas tabelas, gatilhos, índices e visões.
    assert_eq!(objetos(&b.pool).await?, antes);
    for t in TABELAS {
        let d = ddl(&b.pool, t).await?;
        assert!(d.contains(CHECK_NOVO), "{t}");
        assert!(!d.contains("'gemini'))"), "{t}: sobrou o CHECK antigo");
    }
    // As linhas de antes seguem lá.
    let regras: i64 = sqlx::query_scalar("SELECT count(*) FROM agentes_contas_regras")
        .fetch_one(&b.pool)
        .await?;
    let consumo: i64 = sqlx::query_scalar("SELECT count(*) FROM agentes_consumo_diario")
        .fetch_one(&b.pool)
        .await?;
    assert_eq!((regras, consumo), (1, 1));
    // `deepseek` entra; provedor fora da lista segue recusado.
    inserir_regra(&b.pool, "ana", "deepseek").await?;
    inserir_consumo(&b.pool, "ana", "deepseek").await?;
    assert!(recusado_pelo_check(
        inserir_regra(&b.pool, "ana", "nao-existe").await
    ));
    assert!(recusado_pelo_check(
        inserir_consumo(&b.pool, "ana", "nao-existe").await
    ));
    integro(&b.pool).await?;
    b.pool.close().await;

    // Reabrir não refaz nada (idempotente) e não muda o esquema.
    let b = abrir_banco_com_migracoes(arq, 1, &ate_116).await?;
    assert_eq!(user_version(&b.pool).await?, 116);
    assert_eq!(objetos(&b.pool).await?, antes);
    integro(&b.pool).await
}

/// A guarda de forma recusa antes de gravar qualquer coisa quando a tabela não tem o CHECK que a
/// 050 criou (o executor da 116 tem a própria conferência, que não chega a rodar neste caminho).
#[tokio::test]
async fn tabela_com_check_diferente_recusa_a_migracao() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let arq = arq.to_str().ok_or("caminho")?;
    let ate_115 = anteriores(VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO);
    let b = abrir_banco_com_migracoes(arq, 1, &ate_115).await?;
    b.pool.close().await;

    // Um CHECK de outra forma na tabela de regras (esquema que a 050 nunca criou).
    let conn = sqlx::sqlite::SqliteConnectOptions::new().filename(arq);
    let pool = sqlx::SqlitePool::connect_with(conn).await?;
    sqlx::query("DROP TABLE agentes_contas_regras")
        .execute(&pool)
        .await?;
    sqlx::query(
        "CREATE TABLE agentes_contas_regras (pessoa TEXT, provedor TEXT CHECK (provedor IN ('x')))",
    )
    .execute(&pool)
    .await?;
    pool.close().await;

    let Err(e) = abrir_banco_com_migracoes(arq, 1, MIGRACOES_NUCLEO).await else {
        return Err("a migração devia recusar".into());
    };
    assert!(e.to_string().contains("agentes_contas_regras"), "{e}");
    // A transação voltou: continua na 115 e nenhuma outra tabela mudou.
    let conn = sqlx::sqlite::SqliteConnectOptions::new().filename(arq);
    let pool = sqlx::SqlitePool::connect_with(conn).await?;
    assert_eq!(user_version(&pool).await?, 115);
    assert!(!ddl(&pool, "agentes_contas").await?.contains("'deepseek'"));
    Ok(())
}

/// O que a 116 faz, visto pelo SQL do arquivo no banco rascunho da guarda: não cria nada e só
/// troca o CHECK de provedor das sete tabelas (o esquema oficial depende disso).
#[tokio::test]
async fn migracao_116_so_afrouxa_o_check_de_provedor_das_sete_tabelas() -> Res {
    let mn = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO)
        .ok_or("a 116 sumiu da lista oficial")?;
    assert_eq!(mn.nome, NOME_MIGRACAO_AGENTES_DEEPSEEK_NUCLEO);
    assert_eq!(mn.nome, "116-agentes-provedor-deepseek.sql");
    assert!(eh_migracao_consolidada_cadernos(mn.nome));
    let on = objetos_da_migracao(MIGRACOES_NUCLEO, mn).await?;
    assert!(on.criados.is_empty(), "{:?}", on.criados.keys());
    let mut esperadas: Vec<String> = TABELAS.iter().map(|t| format!("table:{t}")).collect();
    esperadas.sort();
    assert_eq!(on.alterados.keys().cloned().collect::<Vec<_>>(), esperadas);
    for (chave, (antes, depois)) in &on.alterados {
        assert!(!antes.contains("deepseek"), "{chave} antes: {antes}");
        assert!(depois.contains("deepseek"), "{chave} depois: {depois}");
    }
    Ok(())
}

/// Regressão: banco na forma final com `user_version` rebaixado para a 112. A 113 faz
/// `ALTER TABLE agentes_contas`, e a guarda de forma compara a tabela do banco (já com o CHECK novo)
/// com a forma final oficial montada só com o SQL das migrações: sem o SQL da 116 trocando o CHECK,
/// ela recusava com "agentes_contas está em forma divergente da oficial".
#[tokio::test]
async fn banco_na_forma_final_rebaixado_para_112_reabre_sem_forma_divergente() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    let antes = mestre(&conj.nucleo.pool).await?;
    sqlx::query("PRAGMA user_version = 112")
        .execute(&conj.nucleo.pool)
        .await?;
    conj.fechar().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.nucleo.pool;
    assert_eq!(user_version(p).await?, i64::from(VERSAO_ESQUEMA_NUCLEO));
    assert_eq!(mestre(p).await?, antes);
    for t in TABELAS {
        assert!(ddl(p, t).await?.contains(CHECK_NOVO), "{t}");
    }
    inserir_pessoa(p, "ana").await?;
    inserir_regra(p, "ana", "deepseek").await?;
    integro(p).await
}

/// Banco que ficou na 112 (com dados) sobe de uma vez pela 113, 114, 115 e 116: a guarda de forma
/// avalia a 116 com a versão de partida bem atrás, e as linhas de antes seguem lá.
#[tokio::test]
async fn banco_da_112_sobe_para_116_de_uma_vez_e_aceita_deepseek() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(113);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(user_version(&n.pool).await?, 112);
    for t in TABELAS {
        assert!(!ddl(&n.pool, t).await?.contains("'deepseek'"), "{t}");
    }
    inserir_pessoa(&n.pool, "ana").await?;
    inserir_regra(&n.pool, "ana", "claude").await?;
    inserir_consumo(&n.pool, "ana", "codex").await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.nucleo.pool;
    assert_eq!(user_version(p).await?, i64::from(VERSAO_ESQUEMA_NUCLEO));
    for t in TABELAS {
        assert!(ddl(p, t).await?.contains(CHECK_NOVO), "{t}");
    }
    let regras: i64 = sqlx::query_scalar("SELECT count(*) FROM agentes_contas_regras")
        .fetch_one(p)
        .await?;
    let consumo: i64 = sqlx::query_scalar("SELECT count(*) FROM agentes_consumo_diario")
        .fetch_one(p)
        .await?;
    assert_eq!((regras, consumo), (1, 1));
    inserir_regra(p, "ana", "deepseek").await?;
    inserir_consumo(p, "ana", "deepseek").await?;
    integro(p).await
}
