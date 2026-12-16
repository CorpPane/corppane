//! Provas da migração 092 (`nuvem_destinos`, `nuvem_vinculos`, `nuvem_politicas`, `nuvem_trabalhos`)
//! em `nucleo.db`: criação de objetos, constraints CHECK/FK/UNIQUE, gatilhos de auditoria no outbox
//! sem vazar `cofre_ref` e adoção pela guarda de forma.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO,
    VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO, abrir_conjunto_bancos,
    eh_migracao_consolidada_cadernos, objetos_da_migracao,
};
use sqlx::Row;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SHA_TESTE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn migracao_092_cria_quatro_tabelas_e_tres_gatilhos() -> Res {
    let m = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO)
        .ok_or("migração 092 ausente")?;
    assert_eq!(m.nome, NOME_MIGRACAO_SINCRONIZACAO_NUVEM_NUCLEO);
    assert!(eh_migracao_consolidada_cadernos(m.nome));

    let objs = objetos_da_migracao(MIGRACOES_NUCLEO, m).await?;
    let tabelas: Vec<&String> = objs
        .criados
        .keys()
        .filter(|k| k.starts_with("table:"))
        .collect();
    let gatilhos: Vec<&String> = objs
        .criados
        .keys()
        .filter(|k| k.starts_with("trigger:"))
        .collect();
    assert_eq!(
        tabelas,
        vec![
            "table:nuvem_destinos",
            "table:nuvem_politicas",
            "table:nuvem_trabalhos",
            "table:nuvem_vinculos",
        ]
    );
    assert_eq!(
        gatilhos,
        vec![
            "trigger:trg_nuvem_destinos_auditoria_del",
            "trigger:trg_nuvem_destinos_auditoria_ins",
            "trigger:trg_nuvem_vinculos_estado_auditoria",
        ]
    );
    assert!(objs.alterados.is_empty());
    Ok(())
}

#[tokio::test]
async fn migracao_092_impoe_travas_e_projeta_auditoria_sem_cofre_ref() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let pool = &conj.nucleo.pool;

    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'areas/trabalho', 1000, 1000)",
    )
    .execute(pool)
    .await?;

    // Destino válido
    sqlx::query(
        "INSERT INTO nuvem_destinos \
         (id, area_id, nome, provedor, config_json, cofre_ref, criado_por, criado_em, atualizado_em) \
         VALUES ('r2-arq', 'trabalho', 'R2 Arquivo', 'r2', '{\"bucket\":\"midia\"}', \
                 'cofre://r2_arq', 'ana', 1000, 1000)",
    )
    .execute(pool)
    .await?;

    // Recusa cofre_ref sem prefixo de cofre (segredo cru nunca entra)
    let bad_cofre = sqlx::query(
        "INSERT INTO nuvem_destinos \
         (id, area_id, nome, provedor, config_json, cofre_ref, criado_por, criado_em, atualizado_em) \
         VALUES ('r2-ruin', 'trabalho', 'Ruim', 'r2', '{}', 'chave_crua_123456', 'ana', 1000, 1000)",
    )
    .execute(pool)
    .await;
    assert!(bad_cofre.is_err());

    // Vínculo válido com dois pontos no nome (não é traversal)
    sqlx::query(
        "INSERT INTO nuvem_vinculos \
         (id, origem, area_id, caminho_rel, pasta_pai, destino_id, chave_remota, sha256, \
          tamanho_bytes, mime_seguro, mtime_ms, estado_local, sincronizado_em, criado_em, atualizado_em) \
         VALUES ('v1', 'area', 'trabalho', 'videos/demo..v1.mp4', 'videos', 'r2-arq', \
                 'videos/demo..v1.mp4', ?1, 4096, 'video/mp4', 1000, 'local_e_nuvem', 1000, 1000, 1000)",
    )
    .bind(SHA_TESTE)
    .execute(pool)
    .await?;

    // Recusa traversal `../` e caminho absoluto
    for ruim in ["../fora.mp4", "a/../b.mp4", "/abs.mp4", "a\\b.mp4"] {
        let r = sqlx::query(
            "INSERT INTO nuvem_vinculos \
             (id, origem, area_id, caminho_rel, pasta_pai, destino_id, chave_remota, sha256, \
              tamanho_bytes, mime_seguro, mtime_ms, estado_local, sincronizado_em, criado_em, atualizado_em) \
             VALUES ('vx', 'area', 'trabalho', ?1, '', 'r2-arq', 'k', ?2, 1, 'video/mp4', \
                     1000, 'somente_nuvem', 1000, 1000, 1000)",
        )
        .bind(ruim)
        .bind(SHA_TESTE)
        .execute(pool)
        .await;
        assert!(r.is_err(), "devia recusar caminho_rel={ruim}");
    }

    // ON DELETE RESTRICT impede apagar destino com vínculo ativo
    let del_dest = sqlx::query("DELETE FROM nuvem_destinos WHERE id = 'r2-arq'")
        .execute(pool)
        .await;
    assert!(del_dest.is_err());

    // Troca de estado_local grava auditoria sem vazar cofre_ref
    sqlx::query(
        "UPDATE nuvem_vinculos SET estado_local = 'somente_nuvem', atualizado_em = 2000 WHERE id = 'v1'",
    )
    .execute(pool)
    .await?;

    let rows = sqlx::query(
        "SELECT via, acao, alvo, detalhe FROM servico_auditoria_outbox \
         WHERE via LIKE 'nuvem:%' ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].try_get::<String, _>("acao")?,
        "nuvem.destino.criado"
    );
    let det0: String = rows[0].try_get("detalhe")?;
    assert!(!det0.contains("cofre://"));
    assert_eq!(
        rows[1].try_get::<String, _>("acao")?,
        "nuvem.vinculo.estado"
    );
    let det1: String = rows[1].try_get("detalhe")?;
    assert!(det1.contains("somente_nuvem"));
    Ok(())
}

#[tokio::test]
async fn migracao_109_deduplica_conflitos_historicos_e_impoe_chave_unica() -> Res {
    use nucleo_fundacao::abrir_banco_com_migracoes;
    use nucleo_fundacao::esquema::{
        NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO, VERSAO_ESQUEMA_NUCLEO,
        VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO, conferir_esquema_oficial, ler_versao_esquema,
    };

    let m109 = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO)
        .ok_or("migração 109 ausente")?;
    assert_eq!(m109.nome, NOME_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO);
    assert!(eh_migracao_consolidada_cadernos(m109.nome));
    let objs = objetos_da_migracao(MIGRACOES_NUCLEO, m109).await?;
    assert_eq!(
        objs.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["index:idx_nuvem_vinculos_destino_chave"]
    );
    assert!(objs.alterados.is_empty());

    // Simula banco parado na v108 com duas áreas colidindo em `(destino_id, chave_remota)`.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;
    let arq_nucleo = dir.join("nucleo.db");
    let s_nucleo = arq_nucleo.to_str().ok_or("caminho")?;
    let antes_109: Vec<_> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao < VERSAO_MIGRACAO_NUVEM_CHAVE_UNICA_NUCLEO)
        .collect();
    let b108 = abrir_banco_com_migracoes(s_nucleo, 2, &antes_109).await?;
    for area in ["area-a", "area-b"] {
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?1, 1000, 1000)",
        )
        .bind(area)
        .execute(&b108.pool)
        .await?;
    }
    sqlx::query(
        "INSERT INTO nuvem_destinos \
         (id, area_id, nome, provedor, config_json, cofre_ref, criado_por, criado_em, atualizado_em) \
         VALUES ('r2-comp', NULL, 'Compartilhado', 'r2', '{\"account_id\":\"a\",\"bucket\":\"bkt\"}', \
                 'cofre://r2_comp', 'ana', 1000, 1000)",
    )
    .execute(&b108.pool)
    .await?;
    sqlx::query(
        "INSERT INTO nuvem_vinculos \
         (id, origem, area_id, caminho_rel, pasta_pai, destino_id, chave_remota, sha256, \
          tamanho_bytes, mime_seguro, mtime_ms, estado_local, sincronizado_em, criado_em, atualizado_em) \
         VALUES ('v-antigo', 'area', 'area-a', 'relatorio.pdf', '', 'r2-comp', \
                 'arq/relatorio.pdf', ?1, 100, 'application/pdf', 1000, 'somente_nuvem', 1000, 1000, 1000)",
    )
    .bind(SHA_TESTE)
    .execute(&b108.pool)
    .await?;
    sqlx::query(
        "INSERT INTO nuvem_vinculos \
         (id, origem, area_id, caminho_rel, pasta_pai, destino_id, chave_remota, sha256, \
          tamanho_bytes, mime_seguro, mtime_ms, estado_local, sincronizado_em, criado_em, atualizado_em) \
         VALUES ('v-novo', 'area', 'area-b', 'relatorio.pdf', '', 'r2-comp', \
                 'arq/relatorio.pdf', ?1, 200, 'application/pdf', 2000, 'somente_nuvem', 2000, 2000, 2000)",
    )
    .bind(SHA_TESTE)
    .execute(&b108.pool)
    .await?;
    b108.pool.close().await;

    // Sobe para 109 via `abrir_conjunto_bancos`: deduplica sem apagar e cria índice único.
    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;

    let chave_novo: String =
        sqlx::query_scalar("SELECT chave_remota FROM nuvem_vinculos WHERE id = 'v-novo'")
            .fetch_one(&conj.nucleo.pool)
            .await?;
    assert_eq!(chave_novo, "arq/relatorio.pdf");

    let (chave_antigo, estado_antigo): (String, String) = sqlx::query_as(
        "SELECT chave_remota, estado_local FROM nuvem_vinculos WHERE id = 'v-antigo'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert!(chave_antigo.starts_with("__conflito_109/v-antigo/"));
    assert_eq!(estado_antigo, "erro");

    // Índice único recusa inserção duplicada de `(destino_id, chave_remota)`.
    let dup = sqlx::query(
        "INSERT INTO nuvem_vinculos \
         (id, origem, area_id, caminho_rel, pasta_pai, destino_id, chave_remota, sha256, \
          tamanho_bytes, mime_seguro, mtime_ms, estado_local, sincronizado_em, criado_em, atualizado_em) \
         VALUES ('v-dup', 'area', 'area-a', 'outro.pdf', '', 'r2-comp', \
                 'arq/relatorio.pdf', ?1, 50, 'application/pdf', 3000, 'local_e_nuvem', 3000, 3000, 3000)",
    )
    .bind(SHA_TESTE)
    .execute(&conj.nucleo.pool)
    .await;
    assert!(dup.is_err());

    // Rebaixamento para 108 reabre de forma idempotente mantendo dados e índice.
    sqlx::query("PRAGMA user_version = 108")
        .execute(&conj.nucleo.pool)
        .await?;
    conj.fechar().await;
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj2.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    Ok(())
}
