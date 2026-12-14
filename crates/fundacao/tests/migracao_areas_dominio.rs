//! Provas da migração 054 (área no domínio de Drive, Wiki e Memórias, A-3a; o número é o da ordem de
//! pouso, `V_AREAS`, depois da 052 de prompts prontos): upgrade da versão anterior para ela com
//! dados leva o dado antigo para a área padrão (`trabalho` ativa, senão a ativa mais antiga, senão
//! nenhuma), com snapshot e em uma transação; forma mista aborta antes do snapshot sem gravar nada;
//! banco já inteiro na forma da 054 é adotado sem DDL e o dado sem área ganha a área padrão; a 054
//! cria só índices e altera só as três tabelas de dado. E a conferência do esquema oficial exige a sentinela de cada migração oficial:
//! banco de lista congelada com o mesmo número de versão (a do redesenho) é recusado.

use std::collections::BTreeMap;
use std::path::Path;

use nucleo_fundacao::esquema::{
    MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO, SENTINELAS_EVENTOS,
    SENTINELAS_NUCLEO, SQL_NUCLEO_AREAS_DOMINIO, SQL_NUCLEO_AREAS_DOMINIO_BACKFILL,
    SentinelaMigracao, VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO,
    VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO, abrir_conjunto_bancos, conferir_esquema_oficial,
    eh_migracao_consolidada_cadernos, ler_versao_esquema, objetos_da_migracao, sentinela_presente,
    sql_de_adocao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::SqlitePool;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const V_AREAS: u32 = VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO;

fn ate(versao_exclusiva: u32) -> Vec<MigracaoSql<'static>> {
    MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao < versao_exclusiva)
        .collect()
}

/// Versão oficial imediatamente anterior à migração de áreas, lida da lista (não `V_AREAS - 1`: a
/// cadeia pode ter buraco, como 052 -> 054 enquanto a 053 da M1-WIRE não pousa na main).
fn v_antes() -> u32 {
    ate(V_AREAS).last().map_or(0, |m| m.versao)
}

/// `nucleo.db` em `dir` na versão imediatamente anterior à migração de áreas.
async fn nucleo_antes_das_areas(dir: &Path) -> Res<SqlitePool> {
    let n = abrir_banco_com_migracoes(
        dir.join("nucleo.db").to_str().ok_or("caminho")?,
        2,
        &ate(V_AREAS),
    )
    .await?;
    assert_eq!(ler_versao_esquema(&n.pool).await?, v_antes());
    Ok(n.pool)
}

/// A área arquivada nasce arquivada no `INSERT`: arquivar por `UPDATE` a única área ativa é
/// recusado pelo gatilho `trg_areas_ultima_ativa_upd` da 049 (`area.ultima_ativa`), e o banco sem
/// área ativa nenhuma (importado ou legado) é justamente o caso que a adoção tem que aguentar.
async fn criar_area(n: &SqlitePool, id: &str, criado_em: i64, arquivada: bool) -> Res {
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, arquivada_em, criado_em, atualizado_em) \
         VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?5)",
    )
    .bind(id)
    .bind(format!("areas/{id}"))
    .bind(i64::from(arquivada))
    .bind(arquivada.then_some(criado_em + 1))
    .bind(criado_em)
    .execute(n)
    .await?;
    Ok(())
}

/// Um arquivo do Drive, um projeto da Wiki e duas memórias, como estavam antes da migração de áreas.
async fn semear_dados(n: &SqlitePool) -> Res {
    sqlx::raw_sql(
        "INSERT INTO drive_arquivos (caminho, versao, criado_em, atualizado_em) VALUES ('notas/a.md', 1, 1000, 1000);\n\
         INSERT INTO wiki_projetos (slug, nome, criado_em, atualizado_em) VALUES ('principal', 'Principal', 1000, 1000);\n\
         INSERT INTO memorias (titulo, conteudo, criado_em, atualizado_em) VALUES ('Regra A', 'conteúdo A', 1000, 1000);\n\
         INSERT INTO memorias (titulo, conteudo, estado, criado_em, atualizado_em) VALUES ('Regra B', 'conteúdo B', 'arquivada', 1000, 1000);",
    )
    .execute(n)
    .await?;
    Ok(())
}

async fn areas_dos_dados(n: &SqlitePool) -> Res<Vec<(String, Option<String>)>> {
    Ok(sqlx::query_as(
        "SELECT 'drive:' || caminho, area_id FROM drive_arquivos \
         UNION ALL SELECT 'wiki:' || slug, area_id FROM wiki_projetos \
         UNION ALL SELECT 'mem:' || titulo, area_id FROM memorias \
         ORDER BY 1",
    )
    .fetch_all(n)
    .await?)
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

async fn contar(pool: &SqlitePool, tipo: &str) -> Res<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name NOT LIKE 'sqlite_%'",
    )
    .bind(tipo)
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
async fn migracao_de_areas_esta_na_lista_e_so_cria_indices() -> Res {
    // O número da migração de áreas mora num ponto só (`VERSAO_MIGRACAO_AREAS_DOMINIO_NUCLEO`,
    // nome do arquivo e entrada da lista): renumerar no rebase (ordem de pouso) é mecânico.
    let ultima = MIGRACOES_NUCLEO.last().ok_or("lista vazia")?;
    assert_eq!(VERSAO_ESQUEMA_NUCLEO, ultima.versao);
    let ultima = MIGRACOES_NUCLEO
        .iter()
        .find(|m| m.versao == V_AREAS)
        .ok_or("migração de áreas fora da lista oficial")?;
    assert_eq!(ultima.nome, NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO);
    assert!(ultima.nome.starts_with(&format!("{V_AREAS:03}-")));
    assert_eq!(ultima.sql, SQL_NUCLEO_AREAS_DOMINIO);
    // Números únicos e crescentes.
    for par in MIGRACOES_NUCLEO.windows(2) {
        assert!(
            par[0].versao < par[1].versao,
            "{} >= {}",
            par[0].nome,
            par[1].nome
        );
    }
    // Sem `IF NOT EXISTS` que esconda divergência; a guarda de forma vale para a migração de áreas.
    // (Só nas linhas de SQL: o cabeçalho de comentário cita a regra.)
    assert!(
        SQL_NUCLEO_AREAS_DOMINIO
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .all(|l| !l.to_uppercase().contains("IF NOT EXISTS"))
    );
    assert!(eh_migracao_consolidada_cadernos(
        NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO
    ));

    let objetos = objetos_da_migracao(MIGRACOES_NUCLEO, ultima).await?;
    let criados: Vec<&str> = objetos.criados.keys().map(String::as_str).collect();
    assert_eq!(
        criados,
        vec![
            "index:idx_drive_arquivos_area",
            "index:idx_memorias_area",
            "index:idx_wiki_projetos_area"
        ]
    );
    let alterados: Vec<&str> = objetos.alterados.keys().map(String::as_str).collect();
    assert_eq!(
        alterados,
        vec![
            "table:drive_arquivos",
            "table:memorias",
            "table:wiki_projetos"
        ]
    );

    // Instalação até esta migração: mesmas tabelas e gatilhos da anterior, três índices a mais.
    let tmp = tempfile::tempdir()?;
    let sem_areas = nucleo_antes_das_areas(tmp.path()).await?;
    std::fs::create_dir_all(tmp.path().join("novo"))?;
    let novo = abrir_banco_com_migracoes(
        tmp.path()
            .join("novo")
            .join("nucleo.db")
            .to_str()
            .ok_or("caminho")?,
        2,
        &ate(V_AREAS + 1),
    )
    .await?;
    let com_areas = &novo.pool;
    assert_eq!(ler_versao_esquema(com_areas).await?, V_AREAS);
    assert_eq!(
        contar(com_areas, "table").await?,
        contar(&sem_areas, "table").await?
    );
    assert_eq!(
        contar(com_areas, "trigger").await?,
        contar(&sem_areas, "trigger").await?
    );
    assert_eq!(
        contar(com_areas, "index").await?,
        contar(&sem_areas, "index").await? + 3
    );
    for tabela in ["drive_arquivos", "wiki_projetos", "memorias"] {
        let n: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM pragma_table_info('{tabela}') WHERE name = 'area_id'"
        ))
        .fetch_one(com_areas)
        .await?;
        assert_eq!(n, 1, "{tabela}.area_id");
        let fk: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM pragma_foreign_key_list('{tabela}') \
             WHERE \"from\" = 'area_id' AND \"table\" = 'areas' AND on_delete = 'RESTRICT'"
        ))
        .fetch_one(com_areas)
        .await?;
        assert_eq!(fk, 1, "{tabela}.area_id → areas(id) RESTRICT");
    }
    sem_areas.close().await;
    Ok(())
}

#[tokio::test]
async fn upgrade_51_para_52_com_dados_vai_para_a_area_trabalho_com_snapshot() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;
    let n = nucleo_antes_das_areas(&dir).await?;
    // `trabalho` não é a mais antiga: ganha por ser a área da casa.
    criar_area(&n, "antiga", 500, false).await?;
    criar_area(&n, "trabalho", 1000, false).await?;
    semear_dados(&n).await?;
    n.close().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    let pool = &conj.nucleo.pool;
    assert_eq!(ler_versao_esquema(pool).await?, VERSAO_ESQUEMA_NUCLEO);
    assert_eq!(conj.nucleo.snapshots.len(), 1);
    let snap = &conj.nucleo.snapshots[0];
    assert_eq!(
        (snap.versao_origem, snap.versao_alvo),
        (v_antes(), VERSAO_ESQUEMA_NUCLEO)
    );
    assert!(snap.caminho.exists());
    let t = Some("trabalho".to_owned());
    assert_eq!(
        areas_dos_dados(pool).await?,
        vec![
            ("drive:notas/a.md".to_owned(), t.clone()),
            ("mem:Regra A".to_owned(), t.clone()),
            ("mem:Regra B".to_owned(), t.clone()),
            ("wiki:principal".to_owned(), t),
        ]
    );
    // A FK vale: área com dado não some (arquive a área).
    assert!(
        sqlx::query("DELETE FROM areas WHERE id = 'trabalho'")
            .execute(pool)
            .await
            .is_err()
    );
    // Reabrir não faz nada.
    conj.fechar().await;
    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert!(conj2.nucleo.snapshots.is_empty());
    assert_eq!(
        ler_versao_esquema(&conj2.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    Ok(())
}

#[tokio::test]
async fn sem_trabalho_ativa_vai_para_a_ativa_mais_antiga_e_sem_area_fica_nulo() -> Res {
    // `trabalho` arquivada e uma arquivada mais antiga: vence a ativa mais antiga (`beta`).
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;
    let n = nucleo_antes_das_areas(&dir).await?;
    criar_area(&n, "velha", 100, false).await?;
    criar_area(&n, "trabalho", 200, false).await?;
    criar_area(&n, "beta", 2000, false).await?;
    criar_area(&n, "alfa", 3000, false).await?;
    sqlx::query(
        "UPDATE areas SET arquivada = 1, arquivada_em = 5 WHERE id IN ('velha', 'trabalho')",
    )
    .execute(&n)
    .await?;
    semear_dados(&n).await?;
    n.close().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    let areas: BTreeMap<String, Option<String>> = areas_dos_dados(&conj.nucleo.pool)
        .await?
        .into_iter()
        .collect();
    assert!(
        areas.values().all(|a| a.as_deref() == Some("beta")),
        "{areas:?}"
    );
    conj.fechar().await;

    // Banco sem área nenhuma: a coluna fica nula (só admin vê até a adoção pela área padrão).
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("dados");
    std::fs::create_dir_all(&dir2)?;
    let n = nucleo_antes_das_areas(&dir2).await?;
    semear_dados(&n).await?;
    n.close().await;
    let conj = abrir_conjunto_bancos(&dir2).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert!(
        areas_dos_dados(&conj.nucleo.pool)
            .await?
            .iter()
            .all(|(_, a)| a.is_none())
    );
    Ok(())
}

#[tokio::test]
async fn forma_mista_aborta_antes_do_snapshot_sem_gravar_nada() -> Res {
    // Só uma das três colunas já existe: a guarda de forma recusa antes de qualquer snapshot.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    std::fs::create_dir_all(&dir)?;
    let n = nucleo_antes_das_areas(&dir).await?;
    criar_area(&n, "trabalho", 1000, false).await?;
    semear_dados(&n).await?;
    sqlx::raw_sql(
        "ALTER TABLE drive_arquivos ADD COLUMN area_id TEXT REFERENCES areas(id) ON DELETE RESTRICT",
    )
    .execute(&n)
    .await?;
    let antes = mestre(&n).await?;
    n.close().await;
    let backups_antes = arquivos_em(&dir.join("backups"))?;

    let erro = abrir_conjunto_bancos(&dir)
        .await
        .err()
        .ok_or("forma mista deveria abortar")?;
    assert!(
        erro.mensagem.contains("table:drive_arquivos") && erro.mensagem.contains("forma mista"),
        "{}",
        erro.mensagem
    );
    assert_eq!(
        arquivos_em(&dir.join("backups"))?,
        backups_antes,
        "sem snapshot"
    );
    let n2 =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 1, &[]).await?;
    assert_eq!(ler_versao_esquema(&n2.pool).await?, v_antes());
    assert_eq!(mestre(&n2.pool).await?, antes);
    let nulos: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM drive_arquivos WHERE area_id IS NULL")
            .fetch_one(&n2.pool)
            .await?;
    assert_eq!(nulos, 1, "nada gravado");
    n2.pool.close().await;

    // Coluna com o mesmo nome e forma diferente (sem a FK): também aborta.
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("dados");
    std::fs::create_dir_all(&dir2)?;
    let n = nucleo_antes_das_areas(&dir2).await?;
    sqlx::raw_sql(
        "ALTER TABLE drive_arquivos ADD COLUMN area_id TEXT;\n\
         ALTER TABLE wiki_projetos ADD COLUMN area_id TEXT;\n\
         ALTER TABLE memorias ADD COLUMN area_id TEXT;",
    )
    .execute(&n)
    .await?;
    n.close().await;
    assert!(abrir_conjunto_bancos(&dir2).await.is_err());
    let n2 = abrir_banco_com_migracoes(dir2.join("nucleo.db").to_str().ok_or("caminho")?, 1, &[])
        .await?;
    assert_eq!(ler_versao_esquema(&n2.pool).await?, v_antes());
    n2.pool.close().await;
    Ok(())
}

/// Revisão (a): banco que já estava inteiro na forma da migração de áreas (colunas e índices),
/// mas com a versão anterior e linhas sem área, é ADOTADO sem DDL (o `sqlite_master` não muda) e a
/// adoção roda a parte de dados: a linha sem área vai para a área padrão; a que já tinha área fica.
#[tokio::test]
async fn banco_ja_na_forma_das_areas_com_versao_rebaixada_e_adotado_com_backfill() -> Res {
    // A parte de dados da adoção é o fim da própria migração, texto idêntico.
    assert!(SQL_NUCLEO_AREAS_DOMINIO.contains(SQL_NUCLEO_AREAS_DOMINIO_BACKFILL));
    assert_eq!(
        sql_de_adocao(NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO),
        SQL_NUCLEO_AREAS_DOMINIO_BACKFILL
    );
    assert!(
        MIGRACOES_NUCLEO
            .iter()
            .filter(|m| m.nome != NOME_MIGRACAO_AREAS_DOMINIO_NUCLEO)
            .all(|m| sql_de_adocao(m.nome).is_empty())
    );

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    criar_area(&conj.nucleo.pool, "antiga", 500, false).await?;
    criar_area(&conj.nucleo.pool, "trabalho", 1000, false).await?;
    semear_dados(&conj.nucleo.pool).await?;
    // Uma memória que já tinha área (gravada por quem já conhecia a coluna): fica onde está.
    sqlx::query(
        "INSERT INTO memorias (titulo, conteudo, area_id, criado_em, atualizado_em) \
         VALUES ('Regra C', 'conteúdo C', 'antiga', 1000, 1000)",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    sqlx::query(&format!("PRAGMA user_version = {}", v_antes()))
        .execute(&conj.nucleo.pool)
        .await?;
    let antes = mestre(&conj.nucleo.pool).await?;
    conj.fechar().await;

    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj2.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    // Adoção: nenhum objeto novo nem alterado.
    assert_eq!(mestre(&conj2.nucleo.pool).await?, antes);
    let t = Some("trabalho".to_owned());
    assert_eq!(
        areas_dos_dados(&conj2.nucleo.pool).await?,
        vec![
            ("drive:notas/a.md".to_owned(), t.clone()),
            ("mem:Regra A".to_owned(), t.clone()),
            ("mem:Regra B".to_owned(), t.clone()),
            ("mem:Regra C".to_owned(), Some("antiga".to_owned())),
            ("wiki:principal".to_owned(), t),
        ]
    );
    conj2.fechar().await;
    Ok(())
}

/// Adoção sem área ativa nenhuma: a parte de dados não inventa área; a linha segue sem área (só
/// administrador enxerga até o serviço semear as áreas e chamar `adotar_sem_area`, A-3b).
#[tokio::test]
async fn adocao_sem_area_ativa_deixa_a_linha_sem_area() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    criar_area(&conj.nucleo.pool, "velha", 500, true).await?;
    semear_dados(&conj.nucleo.pool).await?;
    sqlx::query(&format!("PRAGMA user_version = {}", v_antes()))
        .execute(&conj.nucleo.pool)
        .await?;
    conj.fechar().await;

    let conj2 = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj2.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    assert!(
        areas_dos_dados(&conj2.nucleo.pool)
            .await?
            .iter()
            .all(|(_, a)| a.is_none())
    );
    conj2.fechar().await;
    Ok(())
}

/// Toda migração oficial tem exatamente uma sentinela, na mesma ordem, e é a própria migração que
/// cria o objeto (ausente no banco até a anterior, presente depois dela, pelo executor real).
/// Acrescentar migração sem sentinela quebra aqui.
#[tokio::test]
async fn toda_migracao_oficial_tem_sentinela_criada_por_ela() -> Res {
    let tmp = tempfile::tempdir()?;
    for (rotulo, lista, sentinelas) in [
        ("nucleo", MIGRACOES_NUCLEO, SENTINELAS_NUCLEO),
        ("eventos", MIGRACOES_EVENTOS, SENTINELAS_EVENTOS),
    ] {
        let versoes: Vec<u32> = lista.iter().map(|m| m.versao).collect();
        let cobertas: Vec<u32> = sentinelas.iter().map(|s| s.versao).collect();
        assert_eq!(
            cobertas, versoes,
            "{rotulo}: uma sentinela por migração oficial"
        );
        for (m, s) in lista.iter().zip(sentinelas) {
            let mut presente = Vec::new();
            for incluir in [false, true] {
                let sub: Vec<MigracaoSql<'static>> = lista
                    .iter()
                    .copied()
                    .filter(|x| x.versao < m.versao || (incluir && x.versao == m.versao))
                    .collect();
                let arq = tmp
                    .path()
                    .join(format!("{rotulo}-{}-{incluir}.db", m.versao));
                let b = abrir_banco_com_migracoes(arq.to_str().ok_or("caminho")?, 1, &sub).await?;
                presente.push(sentinela_presente(&b.pool, s).await?);
                b.pool.close().await;
            }
            assert_eq!(
                presente,
                vec![false, true],
                "{rotulo}: {} tem que nascer na {}",
                s.descricao(),
                m.nome
            );
        }
    }
    Ok(())
}

/// Fontes das listas congeladas (lidas, nunca editadas): a fundação não depende desses crates, então
/// o SQL das migrações `052`/`005` deles é extraído do código-fonte na compilação. Só o redesenho
/// guarda lista congelada: o `clientes-nativos` deixou a dele no M1-WIRE-0 (`333452a`, hoje a
/// `057`/`009` oficiais por `nucleo_fundacao::esquema`) e não tem mais `SQL_MIGRACAO_052_NUCLEO`.
const FONTES_CONGELADAS: [(&str, &str); 1] = [(
    "nucleo-redesenho",
    include_str!("../../nucleo-redesenho/src/clientes_nativos/migracoes_sql.rs"),
)];

fn sql_congelado<'a>(fonte: &'a str, constante: &str) -> Res<&'a str> {
    let marca = format!("pub const {constante}: &str = r#\"");
    let inicio = fonte
        .find(&marca)
        .ok_or_else(|| format!("{constante} não achada na lista congelada"))?
        + marca.len();
    let fim = fonte[inicio..]
        .find("\"#;")
        .ok_or_else(|| format!("{constante} sem fim na lista congelada"))?
        + inicio;
    Ok(&fonte[inicio..fim])
}

/// Banco montado pela lista congelada real (`046`–`049` + `052-clientes-nativos.sql` no núcleo,
/// `001`–`003` + `005-clientes-nativos-eventos.sql` nos eventos; chega a 52 / 5) e posto no mesmo
/// `user_version` do oficial: a igualdade de versão passaria; a sentinela recusa. O oficial passa.
/// Os construtores oficiais dos cadernos (C3, C4, C5, C6, C7, C11) delegam a
/// [`conferir_esquema_oficial`].
#[tokio::test]
async fn banco_de_lista_congelada_com_a_mesma_versao_e_recusado() -> Res {
    let tmp = tempfile::tempdir()?;
    let oficial = abrir_conjunto_bancos(&tmp.path().join("oficial")).await?;
    conferir_esquema_oficial(&oficial.nucleo.pool, Some(&oficial.eventos.pool)).await?;

    for (origem, fonte) in FONTES_CONGELADAS {
        let mut lista_n: Vec<MigracaoSql<'_>> = ate(50);
        lista_n.push(MigracaoSql {
            versao: 52,
            nome: "052-clientes-nativos.sql",
            sql: sql_congelado(fonte, "SQL_MIGRACAO_052_NUCLEO")?,
        });
        let mut lista_e: Vec<MigracaoSql<'_>> = MIGRACOES_EVENTOS
            .iter()
            .copied()
            .filter(|m| m.versao <= 3)
            .collect();
        lista_e.push(MigracaoSql {
            versao: 5,
            nome: "005-clientes-nativos-eventos.sql",
            sql: sql_congelado(fonte, "SQL_MIGRACAO_005_EVENTOS")?,
        });
        let n = abrir_banco_com_migracoes(
            tmp.path()
                .join(format!("{origem}-nucleo.db"))
                .to_str()
                .ok_or("caminho")?,
            2,
            &lista_n,
        )
        .await?;
        let e = abrir_banco_com_migracoes(
            tmp.path()
                .join(format!("{origem}-eventos.db"))
                .to_str()
                .ok_or("caminho")?,
            2,
            &lista_e,
        )
        .await?;
        assert_eq!(ler_versao_esquema(&n.pool).await?, 52);
        assert_eq!(ler_versao_esquema(&e.pool).await?, 5);
        // Mesmo número de versão do oficial (hoje já é; e o redesenho tem rótulos até 054, então
        // qualquer renumeração pode voltar a coincidir): só a sentinela separa.
        for (pool, versao) in [
            (&n.pool, VERSAO_ESQUEMA_NUCLEO),
            (&e.pool, VERSAO_ESQUEMA_EVENTOS),
        ] {
            sqlx::query(&format!("PRAGMA user_version = {versao}"))
                .execute(pool)
                .await?;
        }

        let erro = conferir_esquema_oficial(&n.pool, None)
            .await
            .err()
            .ok_or_else(|| format!("{origem}: núcleo congelado em 52 deveria ser recusado"))?;
        assert_eq!(erro.status, 409);
        assert!(
            erro.mensagem.contains("nucleo.db") && erro.mensagem.contains("table:cofres_externos"),
            "{origem}: {}",
            erro.mensagem
        );
        let erro = conferir_esquema_oficial(&oficial.nucleo.pool, Some(&e.pool))
            .await
            .err()
            .ok_or_else(|| format!("{origem}: eventos congelado em 5 deveria ser recusado"))?;
        assert!(
            erro.mensagem.contains("eventos.db")
                && erro.mensagem.contains("table:agentes_contas_auditoria"),
            "{origem}: {}",
            erro.mensagem
        );
        // Mesmo com as sentinelas-tabela das outras oficiais enxertadas (050, 051, 052, 055; nome em
        // maiúsculas, que conta como presente), falta a da migração de áreas e o banco segue
        // recusado: cada migração oficial conta.
        for s in SENTINELAS_NUCLEO
            .iter()
            .filter(|s| s.versao > 49 && s.versao != V_AREAS && s.tipo == "table")
        {
            sqlx::raw_sql(&format!(
                "CREATE TABLE IF NOT EXISTS {} (id INTEGER PRIMARY KEY)",
                s.nome.to_uppercase()
            ))
            .execute(&n.pool)
            .await?;
        }
        let erro = conferir_esquema_oficial(&n.pool, None)
            .await
            .err()
            .ok_or_else(|| {
                format!("{origem}: sem a sentinela da migração de áreas deveria ser recusado")
            })?;
        assert!(
            erro.mensagem.contains("index:idx_drive_arquivos_area"),
            "{origem} (caixa diferente conta como presente): {}",
            erro.mensagem
        );
        n.pool.close().await;
        e.pool.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn falta_so_a_sentinela_da_migracao_de_areas_e_recusado() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("dados")).await?;
    let SentinelaMigracao {
        versao, tipo, nome, ..
    } = *SENTINELAS_NUCLEO
        .iter()
        .find(|s| s.versao == V_AREAS)
        .ok_or("sem a sentinela da migração de áreas")?;
    assert_eq!((versao, tipo), (V_AREAS, "index"));
    sqlx::query(&format!("DROP INDEX {nome}"))
        .execute(&conj.nucleo.pool)
        .await?;
    let erro = conferir_esquema_oficial(&conj.nucleo.pool, Some(&conj.eventos.pool))
        .await
        .err()
        .ok_or("sem a sentinela da migração de áreas deveria ser recusado")?;
    assert!(
        erro.mensagem.contains("index:idx_drive_arquivos_area")
            && erro.mensagem.contains(&format!("{V_AREAS:03}")),
        "{}",
        erro.mensagem
    );
    Ok(())
}
