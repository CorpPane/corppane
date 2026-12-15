//! Provas da sincronização do legado num banco de origem sintético (o DDL real das 7 tabelas do
//! `orquestrador.db` antigo, em `ddl_antigo_teste.sql`) contra um núcleo no esquema oficial:
//! 1ª rodada (ensaio que não grava, depois a de verdade), 2ª sem mudança (nenhuma escrita) e
//! 3ª com delta e conflito; depois a do corte com `--incluir-vivos`.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, SqlitePool};

use super::{DESLOCAMENTO_ID, OpcoesSincronizar, sincronizar};

const DDL_ANTIGO: &str = include_str!("ddl_antigo_teste.sql");
const D: i64 = DESLOCAMENTO_ID;

struct Amb {
    _dir: tempfile::TempDir,
    origem: PathBuf,
    nucleo: SqlitePool,
    eventos: SqlitePool,
    busca: SqlitePool,
    raiz: PathBuf,
}

async fn executar_na_origem(origem: &Path, sqls: &[&str]) {
    let op = SqliteConnectOptions::new()
        .filename(origem)
        .create_if_missing(true);
    let mut c = SqliteConnection::connect_with(&op).await.unwrap();
    for s in sqls {
        sqlx::raw_sql(s).execute(&mut c).await.unwrap();
    }
    c.close().await.unwrap();
}

async fn executar_no_nucleo(p: &SqlitePool, sqls: &[&str]) {
    for s in sqls {
        sqlx::raw_sql(s).execute(p).await.unwrap();
    }
}

/// Estado de 10/12: o antigo e o CorpPane com as mesmas linhas (o `migrar-legado`), mais as do
/// CorpPane que nasceram depois com os mesmos números (conversa 3 e item 2) e as do antigo que
/// seguiram (conversa 3, itens 2 e 3, entrega, troca, dúvidas, agendados, retomada).
async fn ambiente() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let origem = dir.path().join("antigo-snap.db");
    executar_na_origem(&origem, &[DDL_ANTIGO]).await;
    executar_na_origem(
        &origem,
        &[
            // As do 10/12 (iguais nos dois).
            "INSERT INTO conversas (id, email, titulo, resumo, sessao, area_ratoeira, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 'um', 'r1', 's-1', 'trabalho', 100, 100), \
             (2, 'leo@x', 'dois', 'r2', 's-2', 'trabalho', 200, 200)",
            "INSERT INTO itens (id, email, texto, estado, conversa_id, criado_em, entregue_em) VALUES \
             (1, 'leo@x', 'pedido um', 'entregue', 1, 110, 120)",
            // Depois de 10/12, só no antigo: o antigo mexeu nas duas conversas (a 2 o CorpPane mexeu
            // depois) e criou a conversa 3, filha da 1, com os itens 2 e 3.
            "UPDATE conversas SET resumo = 'r1 do antigo', atualizado_em = 1000 WHERE id = 1",
            "UPDATE conversas SET titulo = 'dois do antigo', atualizado_em = 1000 WHERE id = 2",
            "INSERT INTO conversas (id, email, titulo, sessao, mae_id, item_origem, rodando, rodando_desde, \
             area_ratoeira, espera_opcoes, criado_em, atualizado_em) VALUES \
             (3, 'leo@x', 'tres do antigo', 's-3', 1, 2, 1, 900, 'trabalho', '[\"a\"]', 900, 900)",
            "INSERT INTO itens (id, email, texto, estado, conversa_id, criado_em, entregue_em) VALUES \
             (2, 'leo@x', 'pedido dois', 'entregue', 3, 910, 920), \
             (3, 'leo@x', 'pedido tres', 'entregando', 3, 930, NULL)",
            "INSERT INTO entregas (id, email, conversa_id, produto, repo, branch, sha, muda, estado, \
             migracao_classe, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 3, 'nucleo', 'r', 'b', 'abc', 'm', 'no_ar', 'aditiva', 940, 940)",
            "INSERT INTO trocas (id, email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
             entrega_id, cadeia, mensagem, estado, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 'subchat', 1, 7, 3, 1, '[\"conv-1\",\"conv-3\"]', 'oi', 'devolvida', 950, 950)",
            "INSERT INTO duvidas (id, email, conversa_id, pergunta, estado, item_id, area_ratoeira, criado_em) VALUES \
             (1, 'leo@x', 3, 'sobe?', 'entregue', 2, 'trabalho', 960), \
             (2, 'leo@x', 3, 'e agora?', 'aberta', NULL, 'trabalho', 961)",
            "INSERT INTO agendados (id, email, conversa_id, texto, quando, estado, evento, evento_filtro, \
             area_ratoeira, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 3, 'lembra', 5000, 'mandado', 'conversa.concluida', '{\"conversa\":3}', 'trabalho', 970, 970), \
             (2, 'leo@x', 3, 'depois', 9000, 'agendado', '', '{}', 'trabalho', 971, 971)",
            "INSERT INTO retomadas (id, email, item_id, conversa_id, estado, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 2, 3, 'ja_terminou', 980, 980)",
        ],
    )
    .await;
    let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos(&dir.path().join("dados"))
        .await
        .unwrap();
    let nucleo = conj.nucleo.pool.clone();
    executar_no_nucleo(
        &nucleo,
        &[
            "INSERT INTO conversas (id, email, titulo, resumo, sessao, area_trabalho, criado_em, atualizado_em) VALUES \
             (1, 'leo@x', 'um', 'r1', 's-1', 'trabalho', 100, 100), \
             (2, 'leo@x', 'dois', 'r2', 's-2', 'trabalho', 200, 200)",
            "INSERT INTO itens (id, email, texto, estado, conversa_id, criado_em, entregue_em) VALUES \
             (1, 'leo@x', 'pedido um', 'entregue', 1, 110, 120)",
            // O CorpPane mexeu na conversa 2 depois do antigo (2000 > 1000).
            "UPDATE conversas SET titulo = 'dois do corppane', atualizado_em = 2000 WHERE id = 2",
            // As próprias do CorpPane, com os números que o antigo também usou.
            "INSERT INTO conversas (id, email, titulo, criado_em, atualizado_em) VALUES \
             (3, 'leo@x', 'vigia do corppane', 1500, 1500)",
            "INSERT INTO itens (id, email, texto, estado, conversa_id, criado_em) VALUES \
             (2, 'leo@x', 'disparo do corppane', 'entregue', 3, 1500)",
        ],
    )
    .await;
    let raiz = dir.path().to_path_buf();
    Amb {
        _dir: dir,
        origem,
        nucleo,
        eventos: conj.eventos.pool.clone(),
        busca: conj.busca.pool.clone(),
        raiz,
    }
}

fn opcoes(amb: &Amb, ensaiar: bool, incluir_vivos: bool) -> OpcoesSincronizar {
    let mut op = OpcoesSincronizar::nova(amb.origem.clone(), "leo@x");
    op.ensaiar = ensaiar;
    op.incluir_vivos = incluir_vivos;
    op
}

async fn rodar(amb: &Amb, ensaiar: bool, incluir_vivos: bool) -> Value {
    let r = sincronizar(&amb.nucleo, &opcoes(amb, ensaiar, incluir_vivos), 77)
        .await
        .unwrap();
    assert_eq!(r["confere"], true, "{r:#}");
    r
}

async fn um<T>(p: &SqlitePool, sql: &str) -> T
where
    T: Send + Unpin + for<'r> sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    sqlx::query_scalar(sql).fetch_one(p).await.unwrap()
}

/// Todas as linhas das 7 tabelas, do mapa e das rodadas, para conferir que nada mudou.
async fn foto(p: &SqlitePool) -> Vec<String> {
    let mut c = p.acquire().await.unwrap();
    let mut v = Vec::new();
    for t in [
        "conversas",
        "itens",
        "entregas",
        "trocas",
        "duvidas",
        "agendados",
        "retomadas",
        "legado_sincronizacoes",
    ] {
        let cols = super::colunas(&mut c, t).await.unwrap();
        let linhas = super::ler_linhas(&mut c, t, "id", &cols, None)
            .await
            .unwrap();
        let mut linhas: Vec<(i64, String)> = linhas.into_iter().collect();
        linhas.sort();
        v.push(format!("{t}:{linhas:?}"));
    }
    let mapa: Vec<String> = sqlx::query_scalar(
        "SELECT json_object('t', tabela, 'a', id_antigo, 'n', id_novo, 'c', como, 'b', base, \
         'u', atualizado_em) FROM legado_mapa ORDER BY tabela, id_antigo",
    )
    .fetch_all(&mut *c)
    .await
    .unwrap();
    v.push(format!("legado_mapa:{mapa:?}"));
    v
}

fn tab<'a>(r: &'a Value, t: &str) -> &'a Value {
    &r["tabelas"][t]
}

#[tokio::test]
async fn primeira_rodada_ensaio_e_de_verdade() {
    let amb = ambiente().await;
    let antes: i64 = um(&amb.nucleo, "SELECT COUNT(*) FROM conversas").await;

    // Ensaio: o relatório da rodada inteira, e nada gravado.
    let r = rodar(&amb, true, false).await;
    assert_eq!(r["ensaio"], true);
    assert_eq!(tab(&r, "conversas")["importada"], 1);
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM conversas").await,
        antes
    );
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM legado_mapa").await,
        0
    );
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM legado_sincronizacoes").await,
        0
    );

    let r = rodar(&amb, false, false).await;
    let c = tab(&r, "conversas");
    assert_eq!(c["antigo"], 3);
    assert_eq!(c["adotada"], 2);
    assert_eq!(c["importada"], 1);
    assert_eq!(c["ids_deslocados"], serde_json::json!([[3, 3 + D]]));
    // Conversa 2: o CorpPane mexeu depois, fica o dele e o conflito aparece.
    assert_eq!(c["conflitos"]["linhas"], 1);
    assert_eq!(c["conflitos"]["por_coluna"]["titulo"], 1);
    assert_eq!(c["colunas_sem_destino"]["espera_opcoes"], 1);
    let t2: String = um(&amb.nucleo, "SELECT titulo FROM conversas WHERE id = 2").await;
    assert_eq!(t2, "dois do corppane");
    // Conversa 1: o antigo mexeu por último, o resumo vem.
    let r1: String = um(&amb.nucleo, "SELECT resumo FROM conversas WHERE id = 1").await;
    assert_eq!(r1, "r1 do antigo");
    // A conversa 3 do CorpPane ficou; a do antigo entrou deslocada, com as chaves remapeadas,
    // a área no nome novo e sem o turno do processo do antigo.
    let vigia: String = um(&amb.nucleo, "SELECT titulo FROM conversas WHERE id = 3").await;
    assert_eq!(vigia, "vigia do corppane");
    let (titulo, mae, origem_item, rodando, area): (String, i64, i64, i64, String) =
        sqlx::query_as(
            "SELECT titulo, mae_id, item_origem, rodando, area_trabalho FROM conversas WHERE id = ?1",
        )
        .bind(3 + D)
        .fetch_one(&amb.nucleo)
        .await
        .unwrap();
    assert_eq!(
        (titulo.as_str(), mae, origem_item, rodando, area.as_str()),
        ("tres do antigo", 1, 2 + D, 0, "trabalho")
    );

    let i = tab(&r, "itens");
    assert_eq!(
        (i["antigo"].as_i64(), i["adotada"].as_i64()),
        (Some(3), Some(1))
    );
    assert_eq!(i["importada"], 1);
    assert_eq!(i["pulada"], 1);
    assert_eq!(i["motivos"]["vivo_no_antigo"], 1);
    assert_eq!(i["vivos_por_estado"]["entregando"], 1);
    let conv_item: i64 = um(
        &amb.nucleo,
        &format!("SELECT conversa_id FROM itens WHERE id = {}", 2 + D),
    )
    .await;
    assert_eq!(conv_item, 3 + D);

    // Entrega, troca (com a cadeia), dúvida, agendado (com o filtro) e retomada.
    assert_eq!(tab(&r, "entregas")["importada"], 1);
    assert_eq!(
        tab(&r, "entregas")["colunas_sem_destino"]["migracao_classe"],
        1
    );
    let conv_entrega: i64 = um(&amb.nucleo, "SELECT conversa_id FROM entregas WHERE id = 1").await;
    assert_eq!(conv_entrega, 3 + D);
    let (orig, dest, ent, cadeia): (i64, i64, i64, String) = sqlx::query_as(
        "SELECT origem_conversa_id, destino_conversa_id, entrega_id, cadeia FROM trocas WHERE id = 1",
    )
    .fetch_one(&amb.nucleo)
    .await
    .unwrap();
    assert_eq!((orig, dest, ent), (1, 3 + D, 1));
    assert_eq!(cadeia, format!("[\"conv-1\",\"conv-{}\"]", 3 + D));
    let d = tab(&r, "duvidas");
    assert_eq!(
        (d["importada"].as_i64(), d["pulada"].as_i64()),
        (Some(1), Some(1))
    );
    let (dc, di): (i64, i64) =
        sqlx::query_as("SELECT conversa_id, item_id FROM duvidas WHERE id = 1")
            .fetch_one(&amb.nucleo)
            .await
            .unwrap();
    assert_eq!((dc, di), (3 + D, 2 + D));
    let filtro: String = um(
        &amb.nucleo,
        "SELECT evento_filtro FROM agendados WHERE id = 1",
    )
    .await;
    assert_eq!(filtro, format!("{{\"conversa\":{}}}", 3 + D));
    assert_eq!(tab(&r, "agendados")["motivos"]["vivo_no_antigo"], 1);
    let (ri, rc): (i64, i64) =
        sqlx::query_as("SELECT item_id, conversa_id FROM retomadas WHERE id = 1")
            .fetch_one(&amb.nucleo)
            .await
            .unwrap();
    assert_eq!((ri, rc), (2 + D, 3 + D));

    // Mapa e a rodada gravados.
    let mapa: i64 = um(&amb.nucleo, "SELECT COUNT(*) FROM legado_mapa").await;
    assert_eq!(mapa, 3 + 2 + 1 + 1 + 1 + 1 + 1);
    let adotadas: i64 = um(
        &amb.nucleo,
        "SELECT COUNT(*) FROM legado_mapa WHERE como = 'adotada'",
    )
    .await;
    assert_eq!(adotadas, 3);
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM legado_sincronizacoes").await,
        1
    );
}

#[tokio::test]
async fn segunda_sem_mudanca_terceira_com_delta_e_conflito_e_o_corte() {
    let amb = ambiente().await;
    rodar(&amb, false, false).await;

    // 2ª rodada sem mudança no antigo: nenhuma escrita (nem o mapa, nem a rodada).
    let antes = foto(&amb.nucleo).await;
    let r = rodar(&amb, false, false).await;
    assert_eq!(r["escritas"], 0, "{r:#}");
    for t in [
        "conversas",
        "itens",
        "entregas",
        "trocas",
        "duvidas",
        "agendados",
        "retomadas",
    ] {
        let x = tab(&r, t);
        assert_eq!(x["importada"], 0, "{t}");
        assert_eq!(x["adotada"], 0, "{t}");
        assert_eq!(x["atualizada"], 0, "{t}");
        assert_eq!(x["conflitos"]["linhas"], 0, "{t}");
    }
    assert_eq!(tab(&r, "conversas")["sem_mudanca"], 3);
    assert_eq!(foto(&amb.nucleo).await, antes);

    // Delta no antigo: resumo da conversa 3 (o CorpPane não mexeu), título da conversa 1 (o
    // CorpPane também mexeu: conflito), item 3 terminou, conversa 4 nova. No CorpPane, a dúvida
    // 1 foi apagada.
    executar_na_origem(
        &amb.origem,
        &[
            "UPDATE conversas SET resumo = 'tres resumido', atualizado_em = 3000 WHERE id = 3",
            "UPDATE conversas SET titulo = 'um do antigo', atualizado_em = 3000 WHERE id = 1",
            "UPDATE itens SET estado = 'entregue', entregue_em = 3100 WHERE id = 3",
            "INSERT INTO conversas (id, email, titulo, sessao, criado_em, atualizado_em) VALUES \
             (4, 'leo@x', 'quatro', 's-4', 3200, 3200)",
        ],
    )
    .await;
    executar_no_nucleo(
        &amb.nucleo,
        &[
            "UPDATE conversas SET titulo = 'um do corppane', atualizado_em = 2500 WHERE id = 1",
            "DELETE FROM duvidas WHERE id = 1",
        ],
    )
    .await;
    let r = rodar(&amb, false, false).await;
    let c = tab(&r, "conversas");
    assert_eq!(c["antigo"], 4);
    assert_eq!(c["importada"], 1);
    assert_eq!(c["atualizada"], 1);
    assert_eq!(c["conflitos"]["linhas"], 1);
    assert_eq!(c["conflitos"]["por_coluna"]["titulo"], 1);
    assert_eq!(c["conflitos"]["exemplos"][0]["id_antigo"], 1);
    // `atualizado_em` também mudou dos dois lados: conflito na mesma linha.
    let t1: String = um(&amb.nucleo, "SELECT titulo FROM conversas WHERE id = 1").await;
    assert_eq!(t1, "um do corppane");
    let r3: String = um(
        &amb.nucleo,
        &format!("SELECT resumo FROM conversas WHERE id = {}", 3 + D),
    )
    .await;
    assert_eq!(r3, "tres resumido");
    // A conversa 4 do antigo entrou no próprio número (livre no CorpPane).
    let t4: String = um(&amb.nucleo, "SELECT titulo FROM conversas WHERE id = 4").await;
    assert_eq!(t4, "quatro");
    // O item 3 terminou no antigo e entrou no próprio número.
    let i = tab(&r, "itens");
    assert_eq!(i["importada"], 1);
    assert_eq!(i["pulada"], 0);
    let e3: String = um(&amb.nucleo, "SELECT estado FROM itens WHERE id = 3").await;
    assert_eq!(e3, "entregue");
    // A dúvida apagada no CorpPane não volta.
    assert_eq!(tab(&r, "duvidas")["motivos"]["apagada_no_corppane"], 1);
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM duvidas WHERE id = 1").await,
        0
    );

    // Repetir sem mudança: o conflito não volta a aparecer e nada é escrito.
    let antes = foto(&amb.nucleo).await;
    let r = rodar(&amb, false, false).await;
    assert_eq!(r["escritas"], 0, "{r:#}");
    assert_eq!(tab(&r, "conversas")["conflitos"]["linhas"], 0);
    assert_eq!(foto(&amb.nucleo).await, antes);

    // Corte: com o antigo parado, as vivas entram como estão.
    let r = rodar(&amb, false, true).await;
    assert_eq!(tab(&r, "duvidas")["importada"], 1);
    assert_eq!(tab(&r, "agendados")["importada"], 1);
    let est: String = um(&amb.nucleo, "SELECT estado FROM agendados WHERE id = 2").await;
    assert_eq!(est, "agendado");
    for t in [
        "conversas",
        "itens",
        "entregas",
        "trocas",
        "agendados",
        "retomadas",
    ] {
        assert_eq!(tab(&r, t)["motivos"]["vivo_no_antigo"], Value::Null, "{t}");
    }
}

#[tokio::test]
async fn origem_viva_ou_link_e_recusada() {
    let amb = ambiente().await;
    let mut wal = amb.origem.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::write(&wal, b"").unwrap();
    let e = sincronizar(&amb.nucleo, &opcoes(&amb, true, false), 1)
        .await
        .unwrap_err();
    assert!(e.contains("-wal"), "{e}");
    std::fs::remove_file(&wal).unwrap();

    let link = amb.origem.with_file_name("link.db");
    std::os::unix::fs::symlink(&amb.origem, &link).unwrap();
    let mut op = opcoes(&amb, true, false);
    op.origem = link;
    let e = sincronizar(&amb.nucleo, &op, 1).await.unwrap_err();
    assert!(e.contains("não link"), "{e}");
}

// ---------------------------------------------------------------------------------------------
// Fatias 2 e 3: equipe, memórias, configuração, drive (com os arquivos), envios, registro no
// eventos.db, nó do PC (só leitura) e transcrições.
// ---------------------------------------------------------------------------------------------

fn escrever(p: &Path, conteudo: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, conteudo).unwrap();
}

/// O 10/12 (iguais nos dois lados) e o que cada lado fez depois, nas tabelas das fatias 2 e 3.
async fn ambiente_fatias_2_3() -> (Amb, PathBuf, PathBuf, PathBuf) {
    let amb = ambiente().await;
    executar_na_origem(
        &amb.origem,
        &[
            // 10/12.
            "INSERT INTO funcionarios (id, slug, nome, criado_em, atualizado_em) VALUES (1, 'dev', 'Dev', 10, 10)",
            "INSERT INTO memorias (id, titulo, conteudo, criado_em, atualizado_em) VALUES (1, 'm1', 'c1', 10, 10)",
            "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES ('a', '1', 10)",
            "INSERT INTO drive_arquivos (id, caminho, criado_em, atualizado_em) VALUES (1, 'x.txt', 10, 10)",
            "INSERT INTO registro (id, email, via, acao, em) VALUES (1, 'leo@x', 'tela', 'abrir', 10)",
            "INSERT INTO desktop_nos (id, email, slug, nome, token_hash, criado_em, atualizado_em) \
             VALUES (1, 'leo@x', 'pc1', 'PC 1', 'h1', 10, 10)",
            // Depois, só no antigo.
            "INSERT INTO funcionarios (id, slug, nome, criado_em, atualizado_em) VALUES (2, 'qa', 'QA', 900, 900)",
            "INSERT INTO memorias (id, titulo, conteudo, fonte_conversa_id, criado_em, atualizado_em) \
             VALUES (2, 'm2', 'c2', 3, 900, 900)",
            "UPDATE empresa_config SET valor = '2', atualizado_em = 900 WHERE chave = 'a'",
            "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES ('b', 'x', 900)",
            "INSERT INTO drive_arquivos (id, caminho, criado_em, atualizado_em) VALUES (2, 'y.txt', 900, 900)",
            "INSERT INTO drive_versoes (id, arquivo_id, n, sha, tamanho, criado_em) VALUES (1, 2, 1, 'abc', 3, 900)",
            "INSERT INTO envios (id, email, conversa_id, tipo, ref, marca, agente, sessao, texto, mandado_em, criado_em) \
             VALUES (1, 'leo@x', 3, 'item', 2, 'm', 'claude', 's-3', 't', 905, 905)",
            "INSERT INTO registro (id, email, via, acao, em) VALUES (2, 'leo@x', 'tela', 'fechar', 900)",
            // O antigo trocou o token do PC 1 e pareou o PC 2.
            "UPDATE desktop_nos SET token_hash = 'h9', nome = 'PC um', atualizado_em = 900 WHERE id = 1",
            "INSERT INTO desktop_nos (id, email, slug, nome, token_hash, criado_em, atualizado_em) \
             VALUES (2, 'leo@x', 'pc2', 'PC 2', 'h2', 900, 900)",
            "INSERT INTO desktop_tarefas (id, no_id, email, titulo, pedido, estado, criado_em) VALUES \
             (1, 2, 'leo@x', 'viva', 'p', 'pendente', 910), \
             (2, 2, 'leo@x', 'feita', 'p', 'concluida', 911)",
            "INSERT INTO rotinas_so (id, email, slug, nome, cron, criado_em, atualizado_em) \
             VALUES (1, 'leo@x', 'r', 'R', '* * * * *', 1, 1)",
            "INSERT INTO itens (id, email, texto, estado, conversa_id, anexos, criado_em, entregue_em) VALUES \
             (4, 'leo@x', 'com anexo', 'entregue', 3, \
              '[{\"nome\":\"a.png\",\"caminho\":\"/velho/anexos/leo/a.png\"}]', 990, 995)",
        ],
    )
    .await;
    executar_no_nucleo(
        &amb.nucleo,
        &[
            "INSERT INTO funcionarios (id, slug, nome, criado_em, atualizado_em) VALUES (1, 'dev', 'Dev', 10, 10)",
            "INSERT INTO memorias (id, titulo, conteudo, criado_em, atualizado_em) VALUES (1, 'm1', 'c1', 10, 10)",
            "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES ('a', '1', 10), ('c', 'do corppane', 500)",
            "INSERT INTO drive_arquivos (id, caminho, criado_em, atualizado_em) VALUES (1, 'x.txt', 10, 10)",
            "INSERT INTO desktop_nos (id, email, slug, nome, token_hash, criado_em, atualizado_em) \
             VALUES (1, 'leo@x', 'pc1', 'PC 1', 'h1', 10, 10)",
            // As próprias do CorpPane, com números que o antigo também usou.
            "INSERT INTO funcionarios (id, slug, nome, criado_em, atualizado_em) VALUES (2, 'ops', 'Ops', 600, 600)",
            "INSERT INTO drive_arquivos (id, caminho, criado_em, atualizado_em) VALUES (2, 'z.txt', 600, 600)",
        ],
    )
    .await;
    executar_no_nucleo(
        &amb.eventos,
        &[
            "INSERT INTO registro (id, email, via, acao, em) VALUES (1, 'leo@x', 'tela', 'abrir', 10)",
            "INSERT INTO registro (id, email, via, acao, em) VALUES (2, 'ana@x', 'servidor', 'outra', 600)",
        ],
    )
    .await;
    // Arquivos: a cópia da pasta do antigo e das transcrições.
    let midia = amb.raiz.join("midia");
    let trans = amb.raiz.join("trans");
    let dados = amb.raiz.join("nucleo-n2");
    escrever(&midia.join("anexos/leo/a.png"), b"png do antigo");
    escrever(&midia.join("anexos/.cache-mp3/x.mp3"), b"cache");
    // Um arquivo que o serviço não lê na cópia do antigo.
    let trancado = midia.join("anexos/leo/trancado.bin");
    escrever(&trancado, b"segredo");
    std::fs::set_permissions(
        &trancado,
        std::os::unix::fs::PermissionsExt::from_mode(0o000),
    )
    .unwrap();
    escrever(&midia.join("drive/atual/x.txt"), b"x");
    escrever(&midia.join("drive/atual/y.txt"), b"y");
    escrever(&midia.join("drive/versoes/2/1-abc"), b"y v1");
    escrever(&midia.join("wiki/principal/wiki/p.md"), b"# p");
    escrever(&dados.join("drive/atual/x.txt"), b"x");
    escrever(&trans.join("claude/proj/s-3.jsonl"), b"{\"a\":1}\n");
    escrever(&trans.join("claude/proj/outra-sessao.jsonl"), b"{}\n");
    escrever(&trans.join("claude/proj/s-3.txt"), b"nao");
    (amb, midia, trans, dados)
}

fn opcoes_completas(amb: &Amb, midia: &Path, trans: &Path, dados: &Path) -> OpcoesSincronizar {
    let mut op = opcoes(amb, false, false);
    op.eventos = Some(amb.eventos.clone());
    op.busca = Some(amb.busca.clone());
    op.pasta_dados = Some(dados.to_path_buf());
    op.midia = Some(midia.to_path_buf());
    op.transcricoes = Some(trans.to_path_buf());
    op.dados_antigo = Some("/velho".to_owned());
    op
}

#[tokio::test]
async fn fatias_2_e_3_tabelas_arquivos_e_transcricoes() {
    let (amb, midia, trans, dados) = ambiente_fatias_2_3().await;
    let mut op = opcoes_completas(&amb, &midia, &trans, &dados);

    // Ensaio: relatório inteiro, nada gravado nem copiado.
    op.ensaiar = true;
    let r = sincronizar(&amb.nucleo, &op, 77).await.unwrap();
    assert_eq!(r["confere"], true, "{r:#}");
    assert_eq!(r["arquivos"]["tipos"]["anexos"]["importada"], 1, "{r:#}");
    assert!(!dados.join("anexos/leo/a.png").exists());
    assert_eq!(
        um::<i64>(&amb.nucleo, "SELECT COUNT(*) FROM legado_anexos").await,
        0
    );

    op.ensaiar = false;
    let r = sincronizar(&amb.nucleo, &op, 78).await.unwrap();
    assert_eq!(r["confere"], true, "{r:#}");

    // Funcionário novo do antigo: o 2 é do CorpPane, ele vai para 2 + D.
    let f = tab(&r, "funcionarios");
    assert_eq!(
        (f["adotada"].as_i64(), f["importada"].as_i64()),
        (Some(1), Some(1))
    );
    assert_eq!(f["ids_deslocados"], serde_json::json!([[2, 2 + D]]));
    let qa: String = um(
        &amb.nucleo,
        &format!("SELECT slug FROM funcionarios WHERE id = {}", 2 + D),
    )
    .await;
    assert_eq!(qa, "qa");
    // Memória nova, com a conversa de origem no número novo.
    let fonte: i64 = um(
        &amb.nucleo,
        "SELECT fonte_conversa_id FROM memorias WHERE id = 2",
    )
    .await;
    assert_eq!(fonte, 3 + D);
    // Configuração: chave natural; 'a' adotada e atualizada (o antigo mexeu por último), 'b' nova,
    // 'c' do CorpPane intocada.
    let c = tab(&r, "empresa_config");
    assert_eq!(
        (c["adotada"].as_i64(), c["importada"].as_i64()),
        (Some(1), Some(1))
    );
    let a: String = um(
        &amb.nucleo,
        "SELECT valor FROM empresa_config WHERE chave = 'a'",
    )
    .await;
    assert_eq!(a, "2");
    let cc: String = um(
        &amb.nucleo,
        "SELECT valor FROM empresa_config WHERE chave = 'c'",
    )
    .await;
    assert_eq!(cc, "do corppane");
    // Drive: o arquivo 2 do antigo foi para 2 + D, e a versão e a pasta dela também.
    let dv: i64 = um(
        &amb.nucleo,
        "SELECT arquivo_id FROM drive_versoes WHERE id = 1",
    )
    .await;
    assert_eq!(dv, 2 + D);
    assert_eq!(
        std::fs::read(dados.join(format!("drive/versoes/{}/1-abc", 2 + D))).unwrap(),
        b"y v1"
    );
    // Envios: satélite só leitura, com a conversa no número novo.
    let ec: i64 = um(
        &amb.nucleo,
        "SELECT conversa_id FROM legado_envios WHERE id = 1",
    )
    .await;
    assert_eq!(ec, 3 + D);
    // Registro no eventos.db: o 1 adotado, o 2 do antigo deslocado (o 2 é de outra linha).
    let g = tab(&r, "registro");
    assert_eq!(
        (g["adotada"].as_i64(), g["importada"].as_i64()),
        (Some(1), Some(1))
    );
    let acao: String = um(
        &amb.eventos,
        &format!("SELECT acao FROM registro WHERE id = {}", 2 + D),
    )
    .await;
    assert_eq!(acao, "fechar");
    // PC 1: o nome vem, o token não; PC 2 entra revogado e sem token que autentique.
    let (nome, token): (String, String) =
        sqlx::query_as("SELECT nome, token_hash FROM desktop_nos WHERE id = 1")
            .fetch_one(&amb.nucleo)
            .await
            .unwrap();
    assert_eq!((nome.as_str(), token.as_str()), ("PC um", "h1"));
    let (estado, token2): (String, String) =
        sqlx::query_as("SELECT estado, token_hash FROM desktop_nos WHERE id = 2")
            .fetch_one(&amb.nucleo)
            .await
            .unwrap();
    assert_eq!(estado, "revogado");
    assert_eq!(token2, "legado-revogado-desktop_nos-2");
    // Tarefa do PC pendente no antigo não entra (o CorpPane a mandaria ao PC).
    let t = tab(&r, "desktop_tarefas");
    assert_eq!(t["motivos"]["vivo_no_antigo"], 1);
    assert_eq!(t["importada"], 1);
    // Tabelas fora, com motivo.
    assert_eq!(r["fora"]["rotinas_so"]["linhas"], 1);
    assert!(
        r["fora"]["nuvem_chaves"]["motivo"]
            .as_str()
            .unwrap()
            .contains("segredo")
    );

    // Arquivos: copiados, o do 10/12 adotado, o cache fora; o caminho do anexo reescrito.
    assert_eq!(
        std::fs::read(dados.join("anexos/leo/a.png")).unwrap(),
        b"png do antigo"
    );
    assert!(!dados.join("anexos/.cache-mp3/x.mp3").exists());
    assert_eq!(
        r["arquivos"]["tipos"]["anexos"]["motivos"]["ilegivel_na_origem"], 1,
        "{r:#}"
    );
    assert_eq!(
        std::fs::read(dados.join("wiki/principal/wiki/p.md")).unwrap(),
        b"# p"
    );
    let dr = &r["arquivos"]["tipos"]["drive"];
    assert_eq!(
        (dr["adotada"].as_i64(), dr["importada"].as_i64()),
        (Some(1), Some(2))
    );
    let anexos: String = um(&amb.nucleo, "SELECT anexos FROM itens WHERE id = 4").await;
    assert!(
        anexos.contains(&format!("{}/anexos/leo/a.png", dados.display())),
        "{anexos}"
    );
    // Transcrição: da conversa 3 (3 + D no CorpPane), a de outra sessão e o .txt fora.
    let tr = &r["arquivos"]["tipos"]["transcricao"];
    assert_eq!(
        (tr["importada"].as_i64(), tr["pulada"].as_i64()),
        (Some(1), Some(1))
    );
    assert_eq!(r["arquivos"]["transcricoes_outra_extensao"], 1);
    let caminho: String = um(
        &amb.nucleo,
        "SELECT caminho FROM legado_anexos WHERE tipo = 'transcricao'",
    )
    .await;
    assert_eq!(
        caminho,
        format!("legado/transcricoes/{}/claude/proj/s-3.jsonl", 3 + D)
    );
    assert!(dados.join(&caminho).is_file());
    let conv: i64 = um(
        &amb.nucleo,
        "SELECT conversa_id FROM legado_anexos WHERE tipo = 'transcricao'",
    )
    .await;
    assert_eq!(conv, 3 + D);
    // A busca se reconstruiu com as memórias novas.
    assert_eq!(r["busca"]["ok"], true, "{r:#}");

    // 2ª rodada sem mudança: nenhuma escrita, nada muda.
    let antes = foto(&amb.nucleo).await;
    let r = sincronizar(&amb.nucleo, &op, 79).await.unwrap();
    assert_eq!(r["confere"], true, "{r:#}");
    assert_eq!(r["escritas"], 0, "{r:#}");
    assert_eq!(foto(&amb.nucleo).await, antes);

    // Delta de arquivo: o antigo mudou o anexo (o CorpPane não): recopia. O antigo e o CorpPane
    // mudaram a página da wiki: fica a do CorpPane.
    escrever(&midia.join("anexos/leo/a.png"), b"png novo do antigo");
    escrever(&midia.join("wiki/principal/wiki/p.md"), b"# p do antigo");
    escrever(&dados.join("wiki/principal/wiki/p.md"), b"# p do corppane");
    let r = sincronizar(&amb.nucleo, &op, 80).await.unwrap();
    assert_eq!(r["confere"], true, "{r:#}");
    assert_eq!(r["arquivos"]["tipos"]["anexos"]["atualizada"], 1, "{r:#}");
    assert_eq!(
        std::fs::read(dados.join("anexos/leo/a.png")).unwrap(),
        b"png novo do antigo"
    );
    assert_eq!(r["arquivos"]["tipos"]["wiki"]["conflitos"], 1, "{r:#}");
    assert_eq!(
        std::fs::read(dados.join("wiki/principal/wiki/p.md")).unwrap(),
        b"# p do corppane"
    );
    // E de novo: o conflito não volta e nada é escrito.
    let r = sincronizar(&amb.nucleo, &op, 81).await.unwrap();
    assert_eq!(r["escritas"], 0, "{r:#}");
    assert_eq!(r["arquivos"]["tipos"]["wiki"]["conflitos"], 0, "{r:#}");
}

#[tokio::test]
async fn rodada_que_caiu_entre_os_dois_bancos_readota_o_registro() {
    let (amb, midia, trans, dados) = ambiente_fatias_2_3().await;
    let op = opcoes_completas(&amb, &midia, &trans, &dados);
    sincronizar(&amb.nucleo, &op, 78).await.unwrap();
    // Simula a queda: o eventos.db confirmou, o mapa do núcleo não.
    executar_no_nucleo(
        &amb.nucleo,
        &["DELETE FROM legado_mapa WHERE tabela = 'registro'"],
    )
    .await;
    let r = sincronizar(&amb.nucleo, &op, 79).await.unwrap();
    let g = tab(&r, "registro");
    assert_eq!(
        (g["adotada"].as_i64(), g["importada"].as_i64()),
        (Some(2), Some(0)),
        "{r:#}"
    );
    let n: i64 = um(&amb.eventos, "SELECT COUNT(*) FROM registro").await;
    assert_eq!(n, 3);
}
