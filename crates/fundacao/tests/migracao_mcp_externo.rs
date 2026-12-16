//! Provas da migração 110 (`mcp_tokens_externos`) em `nucleo.db`:
//! criação da tabela, índices e gatilho, CHECK constraints, impossibilidade de
//! reverter revogação (`revogado_em` -> NULL) e compatibilidade com a guarda de forma.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_MCP_EXTERNO_NUCLEO, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO, abrir_conjunto_bancos, conferir_esquema_oficial,
    eh_migracao_consolidada_cadernos, objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::Row;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SHA_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SHA_2: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

#[tokio::test]
async fn migracao_110_cria_tabela_indices_e_gatilho() -> Res {
    const {
        assert!(VERSAO_ESQUEMA_NUCLEO >= VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO);
    }
    assert_eq!(VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO, 110);

    let m = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_MCP_EXTERNO_NUCLEO)
        .ok_or("migração 110 ausente")?;
    assert_eq!(m.nome, NOME_MIGRACAO_MCP_EXTERNO_NUCLEO);
    assert!(eh_migracao_consolidada_cadernos(m.nome));

    let objs = objetos_da_migracao(MIGRACOES_NUCLEO, m).await?;
    let tabelas: Vec<&String> = objs
        .criados
        .keys()
        .filter(|k| k.starts_with("table:"))
        .collect();
    let indices: Vec<&String> = objs
        .criados
        .keys()
        .filter(|k| k.starts_with("index:"))
        .collect();
    let gatilhos: Vec<&String> = objs
        .criados
        .keys()
        .filter(|k| k.starts_with("trigger:"))
        .collect();

    assert_eq!(tabelas, vec!["table:mcp_tokens_externos"]);
    assert_eq!(
        indices,
        vec![
            "index:idx_mcp_tokens_externos_area",
            "index:idx_mcp_tokens_externos_pessoa",
        ]
    );
    assert_eq!(
        gatilhos,
        vec!["trigger:trg_mcp_tokens_externos_nao_desrevogar"]
    );
    assert!(objs.alterados.is_empty());
    Ok(())
}

#[tokio::test]
async fn migracao_110_impoe_checks_e_bloqueia_desrevogacao() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let pool = &conj.nucleo.pool;
    conferir_esquema_oficial(pool, Some(&conj.eventos.pool)).await?;

    // Inserção válida
    sqlx::query(
        "INSERT INTO mcp_tokens_externos \
         (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em) \
         VALUES ('tok_1', 'ana', 'ana@exemplo.com', 'Claude Code', 'cp_mcp_01234567', ?1, \
                 '[\"leitura\",\"conversas\"]', 'trabalho', 1000)",
    )
    .bind(SHA_1)
    .execute(pool)
    .await?;

    // CHECK: nome vazio ou > 80 chars falha
    assert!(
        sqlx::query(
            "INSERT INTO mcp_tokens_externos \
             (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em) \
             VALUES ('tok_bad_1', 'ana', 'ana@exemplo.com', '', 'cp_mcp_0000', ?1, '[]', 'trabalho', 1000)",
        )
        .bind(SHA_2)
        .execute(pool)
        .await
        .is_err()
    );
    let nome_longo = "x".repeat(81);
    assert!(
        sqlx::query(
            "INSERT INTO mcp_tokens_externos \
             (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em) \
             VALUES ('tok_bad_2', 'ana', 'ana@exemplo.com', ?1, 'cp_mcp_0000', ?2, '[]', 'trabalho', 1000)",
        )
        .bind(&nome_longo)
        .bind(SHA_2)
        .execute(pool)
        .await
        .is_err()
    );

    // CHECK: escopos_json inválido ou não-array falha
    for invalido in ["nao_json", "{}", "\"leitura\"", "123"] {
        assert!(
            sqlx::query(
                "INSERT INTO mcp_tokens_externos \
                 (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em) \
                 VALUES ('tok_bad_json', 'ana', 'ana@exemplo.com', 'Valido', 'cp_mcp_0000', ?1, ?2, 'trabalho', 1000)",
            )
            .bind(SHA_2)
            .bind(invalido)
            .execute(pool)
            .await
            .is_err(),
            "escopos_json={invalido} deveria falhar"
        );
    }

    // CHECK: revogado_em <= 0 falha
    assert!(
        sqlx::query(
            "INSERT INTO mcp_tokens_externos \
             (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em, revogado_em) \
             VALUES ('tok_bad_rev', 'ana', 'ana@exemplo.com', 'Valido', 'cp_mcp_0000', ?1, '[]', 'trabalho', 1000, 0)",
        )
        .bind(SHA_2)
        .execute(pool)
        .await
        .is_err()
    );

    // UNIQUE: hash duplicado falha
    assert!(
        sqlx::query(
            "INSERT INTO mcp_tokens_externos \
             (id, pessoa, email, nome, prefixo, hash_sha256, escopos_json, area_id, criado_em) \
             VALUES ('tok_dup', 'ana', 'ana@exemplo.com', 'Outro', 'cp_mcp_01234567', ?1, '[]', 'trabalho', 1000)",
        )
        .bind(SHA_1)
        .execute(pool)
        .await
        .is_err()
    );

    // Revogação válida
    sqlx::query(
        "UPDATE mcp_tokens_externos SET revogado_em = 2000, revogado_por = 'ana' WHERE id = 'tok_1'",
    )
    .execute(pool)
    .await?;

    // Trigger impede reverter revogado_em para NULL ou outro timestamp
    let desrev = sqlx::query(
        "UPDATE mcp_tokens_externos SET revogado_em = NULL, revogado_por = NULL WHERE id = 'tok_1'",
    )
    .execute(pool)
    .await;
    assert!(desrev.is_err());

    let alterar_rev =
        sqlx::query("UPDATE mcp_tokens_externos SET revogado_em = 3000 WHERE id = 'tok_1'")
            .execute(pool)
            .await;
    assert!(alterar_rev.is_err());

    let row =
        sqlx::query("SELECT revogado_em, revogado_por FROM mcp_tokens_externos WHERE id = 'tok_1'")
            .fetch_one(pool)
            .await?;
    assert_eq!(row.try_get::<Option<i64>, _>("revogado_em")?, Some(2000));
    assert_eq!(
        row.try_get::<Option<String>, _>("revogado_por")?,
        Some("ana".to_owned())
    );
    Ok(())
}

#[tokio::test]
async fn migracao_110_sobe_de_109_para_110() -> Res {
    let tmp = tempfile::tempdir()?;
    let arq = tmp.path().join("nucleo.db");
    let caminho = arq.to_str().ok_or("caminho não UTF-8")?;

    let ate_109: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 109)
        .collect();
    let b_109 = abrir_banco_com_migracoes(caminho, 2, &ate_109).await?;
    b_109.pool.close().await;

    let b_110 = abrir_banco_com_migracoes(caminho, 2, MIGRACOES_NUCLEO).await?;
    let versao: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b_110.pool)
        .await?;
    assert_eq!(versao, i64::from(VERSAO_ESQUEMA_NUCLEO));
    Ok(())
}
