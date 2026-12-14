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
