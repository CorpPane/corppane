//! Migrações da leva 0.17.1 Frente C: `088-sessoes-lembretes.sql`,
//! `089-instalacao-passos.sql` e `090-aparencia-instancia.sql`.
//! Cobre objetos criados/alterados, guarda de forma (adoção e divergência), subida a partir da
//! v86 e restrições CHECK das tabelas novas.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
    NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO, NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
    VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO,
    VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO, VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO,
    abrir_conjunto_bancos, eh_migracao_consolidada_cadernos, ler_versao_esquema,
    objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn anteriores(lista: &[MigracaoSql<'static>], alvo: u32) -> Vec<MigracaoSql<'static>> {
    lista.iter().copied().filter(|m| m.versao < alvo).collect()
}

fn alvo(versao: u32) -> Res<MigracaoSql<'static>> {
    Ok(*MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == versao)
        .ok_or("migração ausente da lista oficial")?)
}

#[tokio::test]
async fn migracoes_088_089_090_criam_so_o_esperado_e_estao_na_guarda_de_forma() -> Res {
    const {
        assert!(VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO == 88);
        assert!(VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO == 89);
        assert!(VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO == 90);
        assert!(VERSAO_ESQUEMA_NUCLEO >= VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO);
    };

    let m88 = alvo(VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO)?;
    assert_eq!(m88.nome, NOME_MIGRACAO_SESSOES_LEMBRETES_NUCLEO);
    assert_eq!(m88.nome, "088-sessoes-lembretes.sql");
    assert!(eh_migracao_consolidada_cadernos(m88.nome));
    let o88 = objetos_da_migracao(MIGRACOES_NUCLEO, &m88).await?;
    assert_eq!(
        o88.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_agendados_email_conv_estado",
            "table:conversas_lembretes"
        ]
    );
    assert!(o88.alterados.is_empty(), "{:?}", o88.alterados.keys());

    let m89 = alvo(VERSAO_MIGRACAO_INSTALACAO_PASSOS_NUCLEO)?;
    assert_eq!(m89.nome, NOME_MIGRACAO_INSTALACAO_PASSOS_NUCLEO);
    assert_eq!(m89.nome, "089-instalacao-passos.sql");
    assert!(eh_migracao_consolidada_cadernos(m89.nome));
    let o89 = objetos_da_migracao(MIGRACOES_NUCLEO, &m89).await?;
    assert_eq!(
        o89.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:instalacao_passos_aplicados"]
    );
    assert!(o89.alterados.is_empty(), "{:?}", o89.alterados.keys());

    let m90 = alvo(VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO)?;
    assert_eq!(m90.nome, NOME_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO);
    assert_eq!(m90.nome, "090-aparencia-instancia.sql");
    assert!(eh_migracao_consolidada_cadernos(m90.nome));
    let o90 = objetos_da_migracao(MIGRACOES_NUCLEO, &m90).await?;
    assert_eq!(
        o90.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["table:aparencia_instancia"]
    );
    assert!(o90.alterados.is_empty(), "{:?}", o90.alterados.keys());
    Ok(())
}

#[tokio::test]
async fn banco_em_086_sobe_para_090_e_rebaixado_adota_sem_erro() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO);
    let versao_anterior = an.last().map(|m| m.versao).ok_or("sem migração anterior")?;
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(ler_versao_esquema(&n.pool).await?, versao_anterior);
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.nucleo.pool;
    assert_eq!(ler_versao_esquema(p).await?, VERSAO_ESQUEMA_NUCLEO);

    // Tabela satélite `conversas_lembretes` + tabelas novas presentes.
    let tem_lembrado: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('conversas_lembretes') WHERE name = 'lembrado_em'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(tem_lembrado, 1);

    // Insere uma linha em cada tabela nova e rebaixa user_version para versao_anterior: a guarda de
    // forma deve adotar 088..090 preservando os dados.
    sqlx::query(
        "INSERT INTO instalacao_passos_aplicados (passo_id, aplicado_em, versao) \
         VALUES ('passo.teste', 1700000000000, '0.17.1')",
    )
    .execute(p)
    .await?;
    sqlx::query(
        "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
         VALUES (1, 'grade', 268, 'admin@exemplo.invalid', 1700000000000)",
    )
    .execute(p)
    .await?;
    sqlx::query(&format!("PRAGMA user_version = {versao_anterior}"))
        .execute(p)
        .await?;
    conj.fechar().await;

    let conj2 = abrir_conjunto_bancos(&dir).await?;
    let p2 = &conj2.nucleo.pool;
    assert_eq!(ler_versao_esquema(p2).await?, VERSAO_ESQUEMA_NUCLEO);
    let passos: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM instalacao_passos_aplicados")
        .fetch_one(p2)
        .await?;
    assert_eq!(passos, 1);
    let paleta: String = sqlx::query_scalar("SELECT paleta FROM aparencia_instancia WHERE id = 1")
        .fetch_one(p2)
        .await?;
    assert_eq!(paleta, "grade");
    conj2.fechar().await;
    Ok(())
}

#[tokio::test]
async fn guarda_de_forma_aborta_quando_aparencia_instancia_diverge() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_APARENCIA_INSTANCIA_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    sqlx::query("CREATE TABLE aparencia_instancia (id INTEGER PRIMARY KEY, paleta TEXT)")
        .execute(&n.pool)
        .await?;
    n.pool.close().await;

    let Err(err) = abrir_conjunto_bancos(&dir).await else {
        return Err("tabela aparencia_instancia divergente deve abortar".into());
    };
    assert!(
        err.to_string().contains("aparencia_instancia")
            || err.to_string().contains("guarda")
            || err.to_string().contains("forma"),
        "erro inesperado: {err}"
    );
    Ok(())
}

#[tokio::test]
async fn aparencia_instancia_impoe_singleton_paletas_e_matiz() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let p = &conj.nucleo.pool;

    // Singleton id = 1
    assert!(
        sqlx::query(
            "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
             VALUES (2, 'grade', 268, 'a', 1)"
        )
        .execute(p)
        .await
        .is_err()
    );
    // Paleta desconhecida
    assert!(
        sqlx::query(
            "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
             VALUES (1, 'neon', NULL, 'a', 1)"
        )
        .execute(p)
        .await
        .is_err()
    );
    // Matiz fora de passo 5 (exceto 268) ou fora de 0..=355
    assert!(
        sqlx::query(
            "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
             VALUES (1, 'grade', 123, 'a', 1)"
        )
        .execute(p)
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
             VALUES (1, 'grade', 360, 'a', 1)"
        )
        .execute(p)
        .await
        .is_err()
    );
    // Paleta nomeada não aceita matiz
    assert!(
        sqlx::query(
            "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
             VALUES (1, 'solar', 120, 'a', 1)"
        )
        .execute(p)
        .await
        .is_err()
    );
    // Válidos: grade com 268, grade com múltiplo de 5, paleta nomeada com NULL
    sqlx::query(
        "INSERT INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
         VALUES (1, 'grade', 268, 'a', 1)",
    )
    .execute(p)
    .await?;
    sqlx::query("UPDATE aparencia_instancia SET matiz = 215 WHERE id = 1")
        .execute(p)
        .await?;
    sqlx::query("UPDATE aparencia_instancia SET paleta = 'noturno', matiz = NULL WHERE id = 1")
        .execute(p)
        .await?;
    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn banco_migrado_legado_com_coluna_extra_em_conversas_sobe_088_a_090() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_SESSOES_LEMBRETES_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    // Simula banco real migrado do Orquestrador legado (`conversas` já com coluna extra legada).
    sqlx::query("ALTER TABLE conversas ADD COLUMN espera_opcoes TEXT NOT NULL DEFAULT '[]'")
        .execute(&n.pool)
        .await?;
    n.pool.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    conj.fechar().await;
    Ok(())
}
