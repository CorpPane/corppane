//! Provas da migração 112 (`proxies_conectados`, `proxies_usos_hist`) em `nucleo.db`:
//! criação das tabelas e índices, CHECK constraints e compatibilidade com a guarda de forma.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_PROXIES_NUCLEO, NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO,
    VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_PROXIES_NUCLEO,
    VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO, abrir_conjunto_bancos, conferir_esquema_oficial,
    eh_migracao_consolidada_cadernos, objetos_da_migracao,
};
use sqlx::Row;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn migracao_112_cria_tabelas_indices_e_regras() -> Res {
    assert!(VERSAO_ESQUEMA_NUCLEO >= 112);
    assert_eq!(VERSAO_MIGRACAO_PROXIES_NUCLEO, 112);

    let m = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_PROXIES_NUCLEO)
        .ok_or("migração 112 ausente")?;
    assert_eq!(m.nome, NOME_MIGRACAO_PROXIES_NUCLEO);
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
    assert!(
        tabelas.iter().any(|t| *t == "table:proxies_conectados"),
        "tabelas={tabelas:?}"
    );
    assert!(
        tabelas.iter().any(|t| *t == "table:proxies_usos_hist"),
        "tabelas={tabelas:?}"
    );
    assert!(
        indices
            .iter()
            .any(|i| *i == "index:idx_proxies_conectados_estado"),
        "indices={indices:?}"
    );
    assert!(
        indices
            .iter()
            .any(|i| *i == "index:idx_proxies_usos_hist_proxy"),
        "indices={indices:?}"
    );
    assert!(
        indices
            .iter()
            .any(|i| *i == "index:idx_proxies_usos_hist_em"),
        "indices={indices:?}"
    );

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;

    // Inserção válida e UNIQUE em slug
    sqlx::query(
        "INSERT INTO proxies_conectados \
         (id, slug, nome, protocolo, host, porta, criado_por, criado_em, atualizado_em) \
         VALUES ('px_01', 'farm-a1', 'Oracle SP', 'socks5h', '147.15.69.225', 1080, 'ana', 1700000000, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    let err_proto = sqlx::query(
        "INSERT INTO proxies_conectados \
         (id, slug, nome, protocolo, host, porta, criado_por, criado_em, atualizado_em) \
         VALUES ('px_02', 'bad-proto', 'Bad', 'ftp', '1.1.1.1', 21, 'ana', 1700000000, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await;
    assert!(err_proto.is_err(), "protocolo inválido deve ser rejeitado");

    let err_porta = sqlx::query(
        "INSERT INTO proxies_conectados \
         (id, slug, nome, protocolo, host, porta, criado_por, criado_em, atualizado_em) \
         VALUES ('px_03', 'bad-port', 'Bad', 'http', '1.1.1.1', 70000, 'ana', 1700000000, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await;
    assert!(err_porta.is_err(), "porta fora da faixa deve ser rejeitada");

    sqlx::query(
        "INSERT INTO proxies_usos_hist \
         (proxy_id, proxy_slug, acao, ator, destino_host, status_http, latencia_ms, ok, em) \
         VALUES ('px_01', 'farm-a1', 'sonda', 'sistema', 'api.ipify.org', 200, 32, 1, 1700000001)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    let total: i64 = sqlx::query("SELECT COUNT(*) AS n FROM proxies_usos_hist")
        .fetch_one(&conj.nucleo.pool)
        .await?
        .get("n");
    assert_eq!(total, 1);
    Ok(())
}

#[tokio::test]
async fn migracao_125_cria_tabelas_proxies_provedores() -> Res {
    assert!(VERSAO_ESQUEMA_NUCLEO >= VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO);
    assert_eq!(VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO, 125);

    let m = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_PROXIES_PROVEDORES_NUCLEO)
        .ok_or("migração 125 ausente")?;
    assert_eq!(m.nome, NOME_MIGRACAO_PROXIES_PROVEDORES_NUCLEO);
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
    assert!(
        tabelas.iter().any(|t| *t == "table:proxies_provedores"),
        "tabelas={tabelas:?}"
    );
    assert!(
        tabelas.iter().any(|t| *t == "table:proxies_provedor_itens"),
        "tabelas={tabelas:?}"
    );
    assert!(
        indices
            .iter()
            .any(|i| *i == "index:idx_proxies_provedores_tipo"),
        "indices={indices:?}"
    );
    assert!(
        indices
            .iter()
            .any(|i| *i == "index:idx_proxies_provedor_itens_prov"),
        "indices={indices:?}"
    );

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool)).await?;

    sqlx::query(
        "INSERT INTO proxies_provedores \
         (id, provedor, nome, chave_cofre_id, criado_por, criado_em, atualizado_em) \
         VALUES ('pxp_01', 'proxy_seller', 'Proxy-Seller BR', 'chv_01', 'ana', 1700000000, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    let err_prov = sqlx::query(
        "INSERT INTO proxies_provedores \
         (id, provedor, nome, chave_cofre_id, criado_por, criado_em, atualizado_em) \
         VALUES ('pxp_02', 'desconhecido', 'Bad', 'chv_01', 'ana', 1700000000, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await;
    assert!(err_prov.is_err(), "provedor inválido deve ser rejeitado");

    sqlx::query(
        "INSERT INTO proxies_provedor_itens \
         (proxy_id, provedor_id, item_externo_id, tipo_externo, pedido_externo, vence_texto, porta_http, porta_socks, atualizado_em) \
         VALUES ('px_01', 'pxp_01', '6b1c722da0671376464dc1f7', 'isp', 'NS_1', '06.12.2027', 50100, 50101, 1700000000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM proxies_provedor_itens")
        .fetch_one(&conj.nucleo.pool)
        .await?
        .get("n");
    assert_eq!(n, 1);
    Ok(())
}
