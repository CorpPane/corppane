#![forbid(unsafe_code)]
//! Integração I-1: o repositório do CADERNO-7 sobre o esquema oficial da fundação.
//!
//! (a) em banco aberto pelo caminho oficial (`abrir_conjunto_bancos`), construir o repositório e
//!     tentar o DDL embutido não muda o `sqlite_master` de `nucleo.db` nem de `eventos.db`, e o
//!     construtor de produção falha fechado fora da versão oficial;
//! (b) todo objeto que o DDL embutido (caminho de teste isolado) cria existe no esquema oficial com a
//!     mesma assinatura estrutural (colunas, tipos, `NOT NULL`, default, PK, FK, `CHECK`, índices e
//!     gatilhos);
//! (c) a suíte de integração `c7_repositorio_sqlite.rs` roda inteira de novo, agora sobre o esquema
//!     oficial (módulo `suite_sobre_esquema_oficial`, que troca o ambiente pelo `module_path!`).

use std::error::Error;

use nucleo_fundacao::esquema::{
    VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO, abrir_conjunto_bancos, assinatura_esquema_pool,
    ler_versao_esquema,
};
use nucleo_navegadores::c7::repositorio::{
    RepositorioC7, abrir_pool_sqlite_c7, aplicar_esquema_c7_eventos, aplicar_esquema_c7_nucleo,
};
use sqlx::SqlitePool;
use tempfile::TempDir;

#[path = "c7_repositorio_sqlite.rs"]
mod suite_sobre_esquema_oficial;

type Res<T = ()> = Result<T, Box<dyn Error>>;

async fn mestre(pool: &SqlitePool) -> Res<Vec<(String, String, String, Option<String>)>> {
    Ok(
        sqlx::query_as("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
            .fetch_all(pool)
            .await?,
    )
}

#[tokio::test]
async fn construtor_oficial_nao_muda_o_esquema_e_ddl_embutido_recusa_banco_oficial() -> Res {
    let dir = TempDir::new()?;
    let conj = abrir_conjunto_bancos(dir.path()).await?;
    let n = conj.nucleo.pool.clone();
    let ev = conj.eventos.pool.clone();
    assert_eq!(ler_versao_esquema(&n).await?, VERSAO_ESQUEMA_NUCLEO);
    assert_eq!(ler_versao_esquema(&ev).await?, VERSAO_ESQUEMA_EVENTOS);
    let antes_n = mestre(&n).await?;
    let antes_e = mestre(&ev).await?;

    let repo = RepositorioC7::abrir_sobre_esquema_oficial(n.clone(), ev.clone()).await?;
    let _ = &repo;
    let e = aplicar_esquema_c7_nucleo(&n)
        .await
        .err()
        .ok_or("aplicar_esquema_c7_nucleo deveria recusar banco oficial")?;
    assert_eq!(e.codigo, "esquema.oficial_sem_ddl_embutido");
    let e = aplicar_esquema_c7_eventos(&ev)
        .await
        .err()
        .ok_or("aplicar_esquema_c7_eventos deveria recusar banco oficial")?;
    assert_eq!(e.codigo, "esquema.oficial_sem_ddl_embutido");

    assert_eq!(
        mestre(&n).await?,
        antes_n,
        "sqlite_master de nucleo.db mudou"
    );
    assert_eq!(
        mestre(&ev).await?,
        antes_e,
        "sqlite_master de eventos.db mudou"
    );

    // Fora da versão oficial o construtor de produção falha fechado (núcleo e eventos).
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_ESQUEMA_NUCLEO - 1
    ))
    .execute(&n)
    .await?;
    let e = RepositorioC7::abrir_sobre_esquema_oficial(n.clone(), ev.clone())
        .await
        .err()
        .ok_or("construtor deveria recusar nucleo.db fora da versão")?;
    assert_eq!(e.codigo, "esquema.versao_inesperada");
    sqlx::query(&format!("PRAGMA user_version = {VERSAO_ESQUEMA_NUCLEO}"))
        .execute(&n)
        .await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {}",
        VERSAO_ESQUEMA_EVENTOS - 1
    ))
    .execute(&ev)
    .await?;
    let e = RepositorioC7::abrir_sobre_esquema_oficial(n.clone(), ev.clone())
        .await
        .err()
        .ok_or("construtor deveria recusar eventos.db fora da versão")?;
    assert_eq!(e.codigo, "esquema.versao_inesperada");
    Ok(())
}

#[tokio::test]
async fn ddl_embutido_e_estruturalmente_igual_ao_oficial() -> Res {
    let dir = TempDir::new()?;
    let conj = abrir_conjunto_bancos(&dir.path().join("oficial")).await?;
    let oficial_n = assinatura_esquema_pool(&conj.nucleo.pool).await?;
    let oficial_e = assinatura_esquema_pool(&conj.eventos.pool).await?;

    let n = abrir_pool_sqlite_c7(&dir.path().join("isolado-nucleo.db"), 2).await?;
    let ev = abrir_pool_sqlite_c7(&dir.path().join("isolado-eventos.db"), 2).await?;
    aplicar_esquema_c7_nucleo(&n).await?;
    aplicar_esquema_c7_eventos(&ev).await?;
    let embutido_n = assinatura_esquema_pool(&n).await?;
    let embutido_e = assinatura_esquema_pool(&ev).await?;
    assert!(!embutido_n.is_empty() && !embutido_e.is_empty());

    let mut divergencias = Vec::new();
    for (banco, embutido, oficial) in [
        ("nucleo.db", &embutido_n, &oficial_n),
        ("eventos.db", &embutido_e, &oficial_e),
    ] {
        for (chave, forma) in embutido {
            match oficial.get(chave) {
                None => divergencias.push(format!("{banco} {chave}: ausente no esquema oficial")),
                Some(o) if o != forma => divergencias.push(format!(
                    "{banco} {chave}:\n  oficial:  {o}\n  embutido: {forma}"
                )),
                Some(_) => {}
            }
        }
    }
    assert!(divergencias.is_empty(), "{}", divergencias.join("\n"));
    Ok(())
}
