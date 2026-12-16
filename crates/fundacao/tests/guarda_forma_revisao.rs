//! Achados da revisão cross-model da guarda de forma (I-1, sobre 59be04c):
//! 1. nome de objeto com outra caixa (o SQLite compara nomes sem caixa) aborta antes do snapshot;
//! 2. upgrade de mais de um passo confere a tabela que a consolidada altera;
//! 3. `user_version = 0` com objeto de caderno não é adotado em silêncio, e a tabela sentinela do
//!    caminho oficial marca banco oficial mesmo em `user_version = 0`;
//! 4. as migrações oficiais não têm o que a assinatura de tabela não enxerga (coluna `GENERATED`,
//!    `ON CONFLICT` em restrição).

use std::path::Path;

use nucleo_fundacao::esquema::{
    MIGRACOES_BUSCA, MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_CADERNOS_NUCLEO, abrir_conjunto_bancos, assinatura_esquema_pool,
    ler_versao_esquema, motivo_banco_oficial, normalizar_sql_assinatura, objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::SqlitePool;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn ate(lista: &[MigracaoSql<'static>], versao: u32) -> Vec<MigracaoSql<'static>> {
    lista
        .iter()
        .copied()
        .filter(|m| m.versao <= versao)
        .collect()
}

fn caminho(dir: &Path) -> Res<String> {
    Ok(dir
        .join("nucleo.db")
        .to_str()
        .ok_or("caminho não UTF-8")?
        .to_owned())
}

/// `nucleo.db` em `dir` na versão `versao` (migrações oficiais até ela).
async fn nucleo_na_versao(dir: &Path, versao: u32) -> Res<SqlitePool> {
    let banco =
        abrir_banco_com_migracoes(&caminho(dir)?, 2, &ate(MIGRACOES_NUCLEO, versao)).await?;
    assert_eq!(ler_versao_esquema(&banco.pool).await?, versao);
    Ok(banco.pool)
}

/// `nucleo.db` em `dir` sem migração nenhuma (`user_version = 0`).
async fn nucleo_vazio(dir: &Path) -> Res<SqlitePool> {
    let banco = abrir_banco_com_migracoes(&caminho(dir)?, 2, &[]).await?;
    assert_eq!(ler_versao_esquema(&banco.pool).await?, 0);
    Ok(banco.pool)
}

async fn mestre(pool: &SqlitePool) -> Res<Vec<(String, String, Option<String>)>> {
    Ok(
        sqlx::query_as("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
            .fetch_all(pool)
            .await?,
    )
}

fn arquivos_em(dir: &Path) -> Res<Vec<String>> {
    let mut v = Vec::new();
    if dir.exists() {
        for ent in std::fs::read_dir(dir)? {
            v.push(ent?.file_name().to_string_lossy().into_owned());
        }
    }
    v.sort();
    Ok(v)
}

/// `hospedagem_config` -> `Hospedagem_Config`.
fn outra_caixa(nome: &str) -> String {
    nome.split('_')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => format!("{}{}", f.to_ascii_uppercase(), c.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("_")
}

/// Abre a lista oficial completa do núcleo sobre `dir` e confere que abortou antes de qualquer
/// escrita: mensagem com `trecho`, nenhum snapshot novo, `user_version` e `sqlite_master` intactos.
async fn confere_aborta_sem_gravar(dir: &Path, pool: SqlitePool, trecho: &str) -> Res {
    let versao = ler_versao_esquema(&pool).await?;
    let antes = mestre(&pool).await?;
    pool.close().await;
    let backups = arquivos_em(&dir.join("backups"))?;
    let erro = abrir_banco_com_migracoes(&caminho(dir)?, 2, MIGRACOES_NUCLEO)
        .await
        .err()
        .ok_or_else(|| format!("deveria abortar ({trecho})"))?;
    assert!(
        erro.mensagem.contains(trecho) && erro.mensagem.contains("abortada sem gravar nada"),
        "mensagem inesperada para {trecho}: {}",
        erro.mensagem
    );
    assert_eq!(
        arquivos_em(&dir.join("backups"))?,
        backups,
        "{trecho}: não pode gravar snapshot"
    );
    let depois = abrir_banco_com_migracoes(&caminho(dir)?, 1, &[]).await?;
    assert_eq!(ler_versao_esquema(&depois.pool).await?, versao, "{trecho}");
    assert_eq!(mestre(&depois.pool).await?, antes, "{trecho}");
    depois.pool.close().await;
    Ok(())
}

fn primeiro_criado<'a>(
    criados: &'a std::collections::BTreeMap<String, String>,
    prefixo: &str,
) -> Res<&'a str> {
    Ok(criados
        .keys()
        .find_map(|k| k.strip_prefix(prefixo))
        .ok_or_else(|| format!("a consolidada não cria nenhum {prefixo}"))?)
}

// ---------------------------------------------------------------------------------------------
// Achado 1: caixa do nome.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn nome_com_outra_caixa_aborta_antes_do_snapshot_tabela_indice_gatilho_e_visao() -> Res {
    let alvo = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == VERSAO_MIGRACAO_CADERNOS_NUCLEO)
        .ok_or("consolidada ausente")?;
    let objetos = objetos_da_migracao(MIGRACOES_NUCLEO, alvo).await?;
    let indice = outra_caixa(primeiro_criado(&objetos.criados, "index:")?);
    let gatilho = outra_caixa(primeiro_criado(&objetos.criados, "trigger:")?);
    let anterior = VERSAO_MIGRACAO_CADERNOS_NUCLEO - 1;

    let casos: [(&str, String, String); 4] = [
        (
            "tabela",
            "CREATE TABLE Hospedagem_Config (id INTEGER PRIMARY KEY)".to_owned(),
            "table:hospedagem_config".to_owned(),
        ),
        (
            "índice",
            format!("CREATE INDEX {indice} ON auth_contas(email)"),
            format!("index:{}", indice.to_ascii_lowercase()),
        ),
        (
            "gatilho",
            format!("CREATE TRIGGER {gatilho} BEFORE UPDATE ON auth_contas BEGIN SELECT 1; END;"),
            format!("trigger:{}", gatilho.to_ascii_lowercase()),
        ),
        (
            "visão",
            "CREATE VIEW Hospedagem_Config AS SELECT 1 AS id".to_owned(),
            "table:hospedagem_config".to_owned(),
        ),
    ];
    for (rotulo, ddl, trecho) in casos {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("dados");
        let pool = nucleo_na_versao(&dir, anterior).await?;
        sqlx::raw_sql(&ddl).execute(&pool).await?;
        confere_aborta_sem_gravar(&dir, pool, &trecho)
            .await
            .map_err(|e| format!("{rotulo}: {e}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn assinatura_dobra_a_caixa_de_colunas_e_nomes() -> Res {
    let tmp = tempfile::tempdir()?;
    let a = nucleo_vazio(&tmp.path().join("a")).await?;
    let b = nucleo_vazio(&tmp.path().join("b")).await?;
    sqlx::raw_sql(
        "CREATE TABLE pai (id INTEGER PRIMARY KEY); \
         CREATE TABLE filho (id INTEGER PRIMARY KEY, pai_id INTEGER REFERENCES pai(id), nome TEXT UNIQUE); \
         CREATE INDEX idx_filho_nome ON filho(nome);",
    )
    .execute(&a)
    .await?;
    sqlx::raw_sql(
        "CREATE TABLE Pai (ID INTEGER PRIMARY KEY); \
         CREATE TABLE FILHO (Id INTEGER PRIMARY KEY, Pai_Id INTEGER REFERENCES PAI(Id), Nome TEXT UNIQUE); \
         CREATE INDEX Idx_Filho_Nome ON FILHO(Nome);",
    )
    .execute(&b)
    .await?;
    assert_eq!(
        assinatura_esquema_pool(&a).await?,
        assinatura_esquema_pool(&b).await?
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Achado 2: upgrade de mais de um passo.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn upgrade_de_dois_passos_com_alterada_ja_alterada_ou_divergente_aborta_sem_gravar() -> Res {
    let dois_antes = VERSAO_MIGRACAO_CADERNOS_NUCLEO - 2;
    for (rotulo, ddl, trecho) in [
        (
            "já alterada",
            "ALTER TABLE uploads_sessoes ADD COLUMN ultimo_patch_em INTEGER",
            "forma mista",
        ),
        (
            "divergente",
            "ALTER TABLE uploads_sessoes ADD COLUMN coluna_estranha TEXT",
            "table:uploads_sessoes está em forma divergente",
        ),
    ] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("dados");
        let pool = nucleo_na_versao(&dir, dois_antes).await?;
        sqlx::raw_sql(ddl).execute(&pool).await?;
        confere_aborta_sem_gravar(&dir, pool, trecho)
            .await
            .map_err(|e| format!("{rotulo}: {e}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn upgrade_de_dois_passos_em_banco_limpo_chega_na_forma_oficial() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let pool = nucleo_na_versao(&dir, VERSAO_MIGRACAO_CADERNOS_NUCLEO - 2).await?;
    pool.close().await;
    let migrado = abrir_banco_com_migracoes(&caminho(&dir)?, 2, MIGRACOES_NUCLEO).await?;
    assert_eq!(
        ler_versao_esquema(&migrado.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    assert_eq!(
        assinatura_esquema_pool(&migrado.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Achado 3: `user_version = 0` com banco não vazio.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn versao_zero_com_objeto_de_caderno_divergente_aborta_sem_gravar() -> Res {
    for (rotulo, ddl, trecho) in [
        (
            "criada divergente",
            "CREATE TABLE hospedagem_config (id INTEGER PRIMARY KEY)",
            "table:hospedagem_config já existe em forma divergente",
        ),
        (
            "alterada antes de existir",
            "CREATE TABLE uploads_sessoes (upload_id TEXT PRIMARY KEY)",
            "table:uploads_sessoes já existe em user_version=0",
        ),
    ] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("dados");
        let pool = nucleo_vazio(&dir).await?;
        sqlx::raw_sql(ddl).execute(&pool).await?;
        confere_aborta_sem_gravar(&dir, pool, trecho)
            .await
            .map_err(|e| format!("{rotulo}: {e}"))?;
    }
    Ok(())
}

#[tokio::test]
async fn versao_zero_com_objeto_de_caderno_na_forma_oficial_e_adotado() -> Res {
    let tmp = tempfile::tempdir()?;
    let nova = abrir_conjunto_bancos(&tmp.path().join("nova")).await?;
    let cons = nucleo_na_versao(&tmp.path().join("cons"), VERSAO_MIGRACAO_CADERNOS_NUCLEO).await?;
    let ddl: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'hospedagem_config'",
    )
    .fetch_one(&cons)
    .await?;
    cons.close().await;
    let dir = tmp.path().join("dados");
    let pool = nucleo_vazio(&dir).await?;
    sqlx::raw_sql(&ddl).execute(&pool).await?;
    pool.close().await;
    let migrado = abrir_banco_com_migracoes(&caminho(&dir)?, 2, MIGRACOES_NUCLEO).await?;
    assert_eq!(
        ler_versao_esquema(&migrado.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert_eq!(
        assinatura_esquema_pool(&migrado.pool).await?,
        assinatura_esquema_pool(&nova.nucleo.pool).await?
    );
    Ok(())
}

#[tokio::test]
async fn sentinela_marca_banco_oficial_mesmo_em_versao_zero() -> Res {
    let tmp = tempfile::tempdir()?;
    // Banco vazio: não é oficial (o DDL embutido de teste isolado pode rodar).
    let vazio = nucleo_vazio(&tmp.path().join("vazio")).await?;
    assert_eq!(motivo_banco_oficial(&vazio).await?, None);
    // Instalação oficial com `user_version` zerado: a sentinela ainda marca.
    let conj = abrir_conjunto_bancos(&tmp.path().join("oficial")).await?;
    for pool in [&conj.nucleo.pool, &conj.eventos.pool] {
        assert!(motivo_banco_oficial(pool).await?.is_some());
        sqlx::query("PRAGMA user_version = 0").execute(pool).await?;
        let motivo = motivo_banco_oficial(pool)
            .await?
            .ok_or("sentinela não marcou banco oficial em user_version=0")?;
        assert!(motivo.contains("tabela oficial"), "{motivo}");
    }
    // Sentinela com outra caixa também marca.
    let caixa = nucleo_vazio(&tmp.path().join("caixa")).await?;
    sqlx::raw_sql("CREATE TABLE Conversas (id INTEGER PRIMARY KEY)")
        .execute(&caixa)
        .await?;
    assert!(motivo_banco_oficial(&caixa).await?.is_some());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Achado 4: o que a assinatura de tabela não enxerga.
// ---------------------------------------------------------------------------------------------

/// A assinatura de tabela não vê a expressão de coluna `GENERATED` nem `ON CONFLICT` em
/// `UNIQUE`/`PRIMARY KEY`/`NOT NULL` (ver o comentário de `assinatura_tabela`). Se este teste
/// falhar, alguém introduziu uma das duas numa migração oficial: inclua esse trecho do SQL na
/// assinatura antes de aceitar.
#[tokio::test]
async fn migracoes_oficiais_sem_coluna_gerada_nem_on_conflict_em_restricao() -> Res {
    let tmp = tempfile::tempdir()?;
    let mut vistas = 0usize;
    for (rotulo, lista) in [
        ("nucleo", MIGRACOES_NUCLEO),
        ("eventos", MIGRACOES_EVENTOS),
        ("busca", MIGRACOES_BUSCA),
    ] {
        let banco = abrir_banco_com_migracoes(
            tmp.path()
                .join(format!("{rotulo}.db"))
                .to_str()
                .ok_or("caminho")?,
            2,
            lista,
        )
        .await?;
        let tabelas: Vec<(String, String)> = sqlx::query_as(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL \
               AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&banco.pool)
        .await?;
        for (nome, sql) in tabelas {
            vistas += 1;
            let norm = normalizar_sql_assinatura(&sql);
            assert!(
                !norm.contains("on conflict"),
                "{rotulo}.{nome}: ON CONFLICT em restrição não entra na assinatura"
            );
            assert!(
                !norm.contains("generated always"),
                "{rotulo}.{nome}: coluna GENERATED não entra na assinatura"
            );
            let geradas: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pragma_table_xinfo(?1) WHERE hidden IN (2, 3)",
            )
            .bind(&nome)
            .fetch_one(&banco.pool)
            .await?;
            assert_eq!(
                geradas, 0,
                "{rotulo}.{nome}: coluna gerada não entra na assinatura"
            );
        }
        banco.pool.close().await;
    }
    assert!(vistas > 100, "poucas tabelas vistas: {vistas}");
    Ok(())
}
