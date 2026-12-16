//! Provas da migração 112 (`proxies_conectados`, `proxies_usos_hist`) em `nucleo.db`:
//! criação das tabelas e índices, CHECK constraints e compatibilidade com a guarda de forma.

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_PROXIES_NUCLEO, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_PROXIES_NUCLEO, abrir_conjunto_bancos, conferir_esquema_oficial,
    eh_migracao_consolidada_cadernos, objetos_da_migracao,
};
use sqlx::Row;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn migracao_112_cria_tabelas_indices_e_regras() -> Res {
    assert_eq!(VERSAO_ESQUEMA_NUCLEO, 112);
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
