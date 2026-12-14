//! Migrações da distribuição de trabalho entre nós (`docs/distribuicao-entre-nos.md`): 067
//! (`nos_areas`), 068 (`distribuicao_preferencias`) e 069 (`distribuicao_decisoes`). Objetos de
//! cada migração, subida a partir da 060 e testes de tabela dos gatilhos (os mesmos cenários
//! conferidos em `sqlite3` sobre 046..060 + 067..069).

use std::path::Path;

use nucleo_fundacao::esquema::{
    MIGRACOES_NUCLEO, NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO,
    NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO, NOME_MIGRACAO_NOS_AREAS_NUCLEO,
    VERSAO_ESQUEMA_NUCLEO, VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,
    VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO, VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO,
    VERSAO_MIGRACAO_NOS_AREAS_NUCLEO, abrir_conjunto_bancos, eh_migracao_consolidada_cadernos,
    ler_versao_esquema, objetos_da_migracao,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::SqlitePool;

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

/// Pessoas, áreas e nós de base (conferidos em `sqlite3`): `ana` dona de `n1`, `bia` dona de `n2`
/// e autorizada em `n1` (mesmo usuário do SO, regra A7), `caio` sem nó.
async fn semear(p: &SqlitePool) -> Res {
    for sql in [
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'administrador', 'oidc', 1, 1), \
                ('bia', 'bia@exemplo.invalid', 'Bia', 'usuario', 'oidc', 1, 1), \
                ('caio', 'caio@exemplo.invalid', 'Caio', 'usuario', 'oidc', 1, 1)",
        "UPDATE auth_contas SET usuario_so = 'ana' WHERE pessoa = 'bia'",
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('d-a1', 'A1', 'd-a1', 1, 1), ('d-a2', 'A2', 'd-a2', 1, 1)",
        "INSERT INTO nos_usuarios_so (no_id, dono_pessoa, usuario_so_fixado, sistema_op, \
         impressao_chave_no, pareado_em) VALUES ('n1', 'ana', 'ana', 'linux', 'k1', 1), \
                                                ('n2', 'bia', 'bia', 'linux', 'k2', 1)",
        "INSERT INTO nos_autorizados_so (no_id, pessoa, autorizado_por, autorizado_em) \
         VALUES ('n1', 'bia', 'ana', 1)",
    ] {
        sqlx::query(sql).execute(p).await?;
    }
    Ok(())
}

async fn banco_novo(dir: &Path) -> Res<SqlitePool> {
    let conj = abrir_conjunto_bancos(dir).await?;
    let p = conj.nucleo.pool.clone();
    semear(&p).await?;
    Ok(p)
}

/// Roda os passos em ordem: `Ok(())` tem de passar; `Err(trecho)` tem de falhar com o trecho.
async fn rodar_tabela(p: &SqlitePool, passos: &[(&str, Result<(), &str>)]) -> Res {
    for (i, (sql, esperado)) in passos.iter().enumerate() {
        let r = sqlx::query(sql).execute(p).await;
        match (esperado, &r) {
            (Ok(()), Ok(_)) => {}
            (Err(trecho), Err(e)) if e.to_string().contains(trecho) => {}
            _ => {
                return Err(format!("passo {i} `{sql}`: esperado {esperado:?}, veio {r:?}").into());
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn migracoes_067_e_068_criam_so_o_que_dizem_e_tem_guarda_de_forma() -> Res {
    const {
        assert!(VERSAO_MIGRACAO_NOS_AREAS_NUCLEO > VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO);
        assert!(
            VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO
                == VERSAO_MIGRACAO_NOS_AREAS_NUCLEO + 1
        );
    };
    let m67 = alvo(VERSAO_MIGRACAO_NOS_AREAS_NUCLEO)?;
    assert_eq!(m67.nome, NOME_MIGRACAO_NOS_AREAS_NUCLEO);
    assert_eq!(m67.nome, "067-nos-areas.sql");
    assert!(eh_migracao_consolidada_cadernos(m67.nome));
    let o = objetos_da_migracao(MIGRACOES_NUCLEO, &m67).await?;
    assert_eq!(
        o.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_nos_areas_area",
            "table:nos_areas",
            "trigger:trg_nos_areas_area_ativa_ins",
            "trigger:trg_nos_areas_desliga_area_arquivada",
            "trigger:trg_nos_areas_desliga_dono_trocado",
            "trigger:trg_nos_areas_desliga_no_revogado",
            "trigger:trg_nos_areas_dono_ativo_ins",
            "trigger:trg_nos_areas_imutavel_upd",
        ]
    );
    assert!(o.alterados.is_empty(), "{:?}", o.alterados.keys());

    let m68 = alvo(VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO)?;
    assert_eq!(m68.nome, NOME_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO);
    assert_eq!(m68.nome, "068-distribuicao-preferencias.sql");
    assert!(eh_migracao_consolidada_cadernos(m68.nome));
    let o = objetos_da_migracao(MIGRACOES_NUCLEO, &m68).await?;
    assert_eq!(
        o.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "table:distribuicao_preferencias",
            "trigger:trg_dist_pref_casa_desligada",
            "trigger:trg_dist_pref_nos_validos_ins",
            "trigger:trg_dist_pref_nos_validos_upd",
        ]
    );
    assert!(o.alterados.is_empty());
    // Nada de "Onda" em nome de objeto nem em texto (o nome do produto é "Onde roda").
    for m in [m67, m68] {
        assert!(
            !m.sql.contains("Onda") && !m.sql.contains("onda_"),
            "{}",
            m.nome
        );
    }
    Ok(())
}

#[tokio::test]
async fn banco_em_060_sobe_para_a_versao_atual_com_as_tabelas_vazias() -> Res {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let an = anteriores(MIGRACOES_NUCLEO, VERSAO_MIGRACAO_NOS_AREAS_NUCLEO);
    let n =
        abrir_banco_com_migracoes(dir.join("nucleo.db").to_str().ok_or("caminho")?, 2, &an).await?;
    assert_eq!(
        ler_versao_esquema(&n.pool).await?,
        VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO
    );
    semear(&n.pool).await?;
    n.pool.close().await;
    let conj = abrir_conjunto_bancos(&dir).await?;
    let p = &conj.nucleo.pool;
    assert_eq!(ler_versao_esquema(p).await?, VERSAO_ESQUEMA_NUCLEO);
    for t in [
        "nos_areas",
        "distribuicao_preferencias",
        "distribuicao_decisoes",
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {t}"))
            .fetch_one(p)
            .await?;
        assert_eq!(n, 0, "{t}: nenhum nó ligado sozinho na subida (3.8)");
    }
    Ok(())
}

#[tokio::test]
async fn nos_areas_so_o_dono_liga_no_ativo_em_area_ativa_e_nada_muda_de_dono() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = banco_novo(&tmp.path().join("dados")).await?;
    let ins = |no: &str, area: &str, raiz: &str, por: &str| {
        format!(
            "INSERT INTO nos_areas (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, \
             atualizado_em) VALUES ('{no}', '{area}', '{raiz}', NULL, '{por}', 1, 1)"
        )
    };
    let passos: Vec<(String, Result<(), &str>)> = vec![
        (ins("n1", "d-a1", "/srv/a1", "ana"), Ok(())),
        // Autorizado não liga nó de outra pessoa.
        (ins("n1", "d-a2", "/srv/a2", "bia"), Err("no_area.so_dono_de_no_ativo")),
        // Nó inexistente.
        (ins("n9", "d-a2", "/srv/a2", "ana"), Err("no_area.so_dono_de_no_ativo")),
        // Raiz: absoluta, sem `..`; Windows com letra de unidade.
        (ins("n2", "d-a1", "srv/a1", "bia"), Err("CHECK constraint failed")),
        (ins("n2", "d-a1", "/srv/../etc", "bia"), Err("CHECK constraint failed")),
        (ins("n2", "d-a1", "/srv/a1/..", "bia"), Err("CHECK constraint failed")),
        (ins("n2", "d-a1", "C:\\trabalho\\a1", "bia"), Ok(())),
        // Imutáveis.
        ("UPDATE nos_areas SET ligado_por = 'bia' WHERE no_id = 'n1'".into(), Err("no_area.imutavel")),
        ("UPDATE nos_areas SET area_id = 'd-a2' WHERE no_id = 'n1'".into(), Err("no_area.imutavel")),
        ("UPDATE nos_areas SET no_id = 'n2' WHERE no_id = 'n1'".into(), Err("no_area.imutavel")),
        ("UPDATE nos_areas SET ligado_em = 0 WHERE no_id = 'n1'".into(), Err("no_area.imutavel")),
        // Raiz e teto mudam.
        (
            "UPDATE nos_areas SET raiz_no = '/srv/a1b', teto_sessoes = 3, atualizado_em = 5 \
             WHERE no_id = 'n1'"
                .into(),
            Ok(()),
        ),
        ("UPDATE nos_areas SET teto_sessoes = 0 WHERE no_id = 'n1'".into(), Err("CHECK constraint failed")),
        // REPLACE por quem não é o dono passa pelo gatilho de inserção.
        (
            "REPLACE INTO nos_areas (no_id, area_id, raiz_no, ligado_por, ligado_em, atualizado_em) \
             VALUES ('n1', 'd-a1', '/x', 'bia', 1, 1)"
                .into(),
            Err("no_area.so_dono_de_no_ativo"),
        ),
        // Área arquivada não liga.
        ("UPDATE areas SET arquivada = 1, arquivada_em = 1 WHERE id = 'd-a2'".into(), Ok(())),
        (ins("n1", "d-a2", "/srv/a2", "ana"), Err("no_area.area_inativa")),
    ];
    let passos: Vec<(&str, Result<(), &str>)> =
        passos.iter().map(|(s, r)| (s.as_str(), *r)).collect();
    rodar_tabela(&p, &passos).await
}

#[tokio::test]
async fn nos_areas_some_com_no_revogado_dono_trocado_e_area_arquivada() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = banco_novo(&tmp.path().join("dados")).await?;
    rodar_tabela(
        &p,
        &[
            (
                "INSERT INTO nos_areas (no_id, area_id, raiz_no, ligado_por, ligado_em, atualizado_em) \
                 VALUES ('n1', 'd-a1', '/a1', 'ana', 1, 1), ('n1', 'd-a2', '/a2', 'ana', 1, 1), \
                        ('n2', 'd-a1', '/b1', 'bia', 1, 1)",
                Ok(()),
            ),
            ("UPDATE areas SET arquivada = 1, arquivada_em = 2 WHERE id = 'd-a2'", Ok(())),
        ],
    )
    .await?;
    let contar = |no: &'static str| {
        let p = p.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM nos_areas WHERE no_id = ?1")
                .bind(no)
                .fetch_one(&p)
                .await
        }
    };
    assert_eq!(contar("n1").await?, 1, "área arquivada desligou d-a2");
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = 9 WHERE no_id = 'n1'")
        .execute(&p)
        .await?;
    assert_eq!(contar("n1").await?, 0, "nó revogado desliga tudo");
    sqlx::query("UPDATE nos_usuarios_so SET dono_pessoa = 'caio' WHERE no_id = 'n2'")
        .execute(&p)
        .await?;
    assert_eq!(contar("n2").await?, 0, "nó que troca de dono desliga tudo");
    Ok(())
}

#[tokio::test]
async fn preferencias_so_com_no_ligado_a_area_e_utilizavel_pela_pessoa() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = banco_novo(&tmp.path().join("dados")).await?;
    let pref = |pessoa: &str, area: &str, modo: &str, fixo: &str, casa: &str| {
        format!(
            "INSERT INTO distribuicao_preferencias (pessoa, area_id, modo, no_fixo, no_casa, \
             incluir_autorizados, atualizado_em) VALUES ('{pessoa}', '{area}', '{modo}', {fixo}, \
             {casa}, 0, 1)"
        )
    };
    let passos: Vec<(String, Result<(), &str>)> = vec![
        (
            "INSERT INTO nos_areas (no_id, area_id, raiz_no, ligado_por, ligado_em, atualizado_em) \
             VALUES ('n1', 'd-a1', '/a1', 'ana', 1, 1), ('n2', 'd-a1', '/b1', 'bia', 1, 1)"
                .into(),
            Ok(()),
        ),
        // Bia: fixo no nó dela, casa no da Ana, em que é autorizada.
        (pref("bia", "d-a1", "fixo", "'n2'", "'n1'"), Ok(())),
        // Caio não pode usar n1.
        (pref("caio", "d-a1", "auto", "NULL", "'n1'"), Err("dist_pref.no_invalido")),
        // Modo e nó fixado andam juntos.
        (pref("ana", "d-a1", "fixo", "NULL", "NULL"), Err("CHECK constraint failed")),
        (pref("ana", "d-a1", "so_este", "NULL", "NULL"), Err("CHECK constraint failed")),
        (pref("ana", "d-a1", "auto", "'n1'", "NULL"), Err("CHECK constraint failed")),
        (pref("ana", "d-a1", "onde", "NULL", "NULL"), Err("CHECK constraint failed")),
        // Nó que não está ligado à área.
        (pref("ana", "d-a2", "auto", "NULL", "'n1'"), Err("dist_pref.no_invalido")),
        (pref("ana", "d-a2", "so_este", "'n1'", "NULL"), Err("dist_pref.no_invalido")),
        (pref("ana", "d-a1", "so_este", "'n1'", "NULL"), Ok(())),
        // UPDATE para nó inválido, ou trocando pessoa/área, recusa.
        (
            "UPDATE distribuicao_preferencias SET no_casa = 'n2' WHERE pessoa = 'ana'".into(),
            Err("dist_pref.no_invalido"),
        ),
        (
            "UPDATE distribuicao_preferencias SET pessoa = 'caio' WHERE pessoa = 'ana'".into(),
            Err("dist_pref.no_invalido"),
        ),
        (
            "UPDATE distribuicao_preferencias SET incluir_autorizados = 1, atualizado_em = 2 \
             WHERE pessoa = 'ana'"
                .into(),
            Ok(()),
        ),
    ];
    let passos: Vec<(&str, Result<(), &str>)> =
        passos.iter().map(|(s, r)| (s.as_str(), *r)).collect();
    rodar_tabela(&p, &passos).await?;

    // Desligar n1 da área tira o "casa" da Bia e deixa o "fixo" dela como estava.
    sqlx::query("DELETE FROM nos_areas WHERE no_id = 'n1' AND area_id = 'd-a1'")
        .execute(&p)
        .await?;
    let (modo, fixo, casa): (String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT modo, no_fixo, no_casa FROM distribuicao_preferencias WHERE pessoa = 'bia'",
    )
    .fetch_one(&p)
    .await?;
    assert_eq!(
        (modo.as_str(), fixo.as_deref(), casa),
        ("fixo", Some("n2"), None)
    );
    // O "so_este" da Ana em n1 fica (a decisão recusa com `fixado_inelegivel` até ela escolher).
    let fixo_ana: Option<String> =
        sqlx::query_scalar("SELECT no_fixo FROM distribuicao_preferencias WHERE pessoa = 'ana'")
            .fetch_one(&p)
            .await?;
    assert_eq!(fixo_ana.as_deref(), Some("n1"));
    Ok(())
}

/// Uma decisão válida (`criado_em` em ms), com `ref`, resultado, nó escolhido e candidatos.
fn decisao(criado_em: &str, refe: &str, resultado: &str, escolhido: &str, cand: &str) -> String {
    format!(
        "INSERT INTO distribuicao_decisoes (criado_em, pessoa, area_id, tipo, ref, modo, \
         no_preferido, no_escolhido, resultado, motivo, candidatos_json, versao_regra) \
         VALUES ({criado_em}, 'ana', 'd-a1', 'abertura', '{refe}', 'auto', 'n1', {escolhido}, \
         '{resultado}', 'preferido_saturado', '{cand}', 1)"
    )
}

const AGORA_MS: &str = "CAST(strftime('%s', 'now') AS INTEGER) * 1000";

#[tokio::test]
async fn migracao_069_cria_so_o_que_diz_e_tem_guarda_de_forma() -> Res {
    const {
        assert!(
            VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO
                == VERSAO_MIGRACAO_DISTRIBUICAO_PREFERENCIAS_NUCLEO + 1
        );
    };
    let m69 = alvo(VERSAO_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO)?;
    assert_eq!(m69.nome, NOME_MIGRACAO_DISTRIBUICAO_DECISOES_NUCLEO);
    assert_eq!(m69.nome, "069-distribuicao-decisoes.sql");
    assert!(eh_migracao_consolidada_cadernos(m69.nome));
    let o = objetos_da_migracao(MIGRACOES_NUCLEO, &m69).await?;
    assert_eq!(
        o.criados.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "index:idx_dist_decisoes_pessoa",
            "index:idx_dist_decisoes_ref",
            "table:distribuicao_decisoes",
            "trigger:trg_dist_decisoes_auditoria",
            "trigger:trg_dist_decisoes_delete_retencao",
            "trigger:trg_dist_decisoes_id_unico_ins",
            "trigger:trg_dist_decisoes_sem_update",
        ]
    );
    assert!(o.alterados.is_empty(), "{:?}", o.alterados.keys());
    assert!(!m69.sql.contains("Onda") && !m69.sql.contains("onda_"));
    Ok(())
}

#[tokio::test]
async fn decisoes_so_insercao_update_delete_e_replace_recusados() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = banco_novo(&tmp.path().join("dados")).await?;
    let cand =
        r#"[{"no":"n1","elegivel":false,"excluido_por":"saturado"},{"no":"n2","elegivel":true}]"#;
    let passos: Vec<(String, Result<(), &str>)> = vec![
        (
            decisao(AGORA_MS, "sessao:s1", "escolhido", "'n2'", cand),
            Ok(()),
        ),
        // Só inserção.
        (
            "UPDATE distribuicao_decisoes SET motivo = 'outro' WHERE ref = 'sessao:s1'".into(),
            Err("dist_decisao.so_insercao"),
        ),
        (
            "DELETE FROM distribuicao_decisoes WHERE ref = 'sessao:s1'".into(),
            Err("dist_decisao.delete_proibido"),
        ),
        (
            "INSERT OR REPLACE INTO distribuicao_decisoes (id, criado_em, pessoa, area_id, tipo, \
             ref, modo, resultado, motivo, versao_regra) VALUES (1, 1, 'bia', 'd-a1', \
             'abertura', 's', 'auto', 'recusado', 'x', 1)"
                .into(),
            Err("dist_decisao.so_insercao"),
        ),
        (
            "INSERT INTO distribuicao_decisoes (id, criado_em, pessoa, area_id, tipo, ref, modo, \
             resultado, motivo, versao_regra) VALUES (1, 1, 'bia', 'd-a1', 'abertura', 's', \
             'auto', 'recusado', 'x', 1) ON CONFLICT(id) DO UPDATE SET motivo = 'y'"
                .into(),
            Err("dist_decisao.so_insercao"),
        ),
        // Nada de caminho absoluto (`ref` e candidatos, Unix e Windows).
        (
            decisao("1", "/srv/a1", "recusado", "NULL", "[]"),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "C:\\a1", "recusado", "NULL", "[]"),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "s", "recusado", "NULL", r#"[{"pasta":"/home/a"}]"#),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "s", "recusado", "NULL", r#"[{"pasta":"C:\\a"}]"#),
            Err("CHECK constraint failed"),
        ),
        // Formato: escolhido tem nó, recusado não; candidatos é lista de até 32; motivo é código.
        (
            decisao("1", "s", "escolhido", "NULL", "[]"),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "s", "recusado", "'n1'", "[]"),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "s", "recusado", "NULL", "{}"),
            Err("CHECK constraint failed"),
        ),
        (
            decisao(
                "1",
                "s",
                "recusado",
                "NULL",
                &format!("[{}]", ["1"; 33].join(",")),
            ),
            Err("CHECK constraint failed"),
        ),
        (
            decisao("1", "s", "recusado", "NULL", "[]")
                .replace("'preferido_saturado'", "'Com espaço'"),
            Err("CHECK constraint failed"),
        ),
        (decisao("1", "s", "fila", "NULL", "[]"), Ok(())),
        (decisao("1", "s2", "fila", "'n1'", "[]"), Ok(())),
    ];
    let passos: Vec<(&str, Result<(), &str>)> =
        passos.iter().map(|(s, r)| (s.as_str(), *r)).collect();
    rodar_tabela(&p, &passos).await?;

    // A primeira linha ficou como foi gravada.
    let (pessoa, motivo): (String, String) =
        sqlx::query_as("SELECT pessoa, motivo FROM distribuicao_decisoes WHERE id = 1")
            .fetch_one(&p)
            .await?;
    assert_eq!(
        (pessoa.as_str(), motivo.as_str()),
        ("ana", "preferido_saturado")
    );

    // Projeção na auditoria: exatamente uma linha por decisão, na via `dist:decisao`, sem caminho.
    let linhas: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT email, acao, alvo, detalhe FROM servico_auditoria_outbox \
         WHERE via = 'dist:decisao' ORDER BY id",
    )
    .fetch_all(&p)
    .await?;
    let decisoes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM distribuicao_decisoes")
        .fetch_one(&p)
        .await?;
    assert_eq!(decisoes, 3);
    assert_eq!(linhas.len(), 3);
    let (email, acao, alvo, detalhe) = &linhas[0];
    assert_eq!(
        (email.as_str(), acao.as_str(), alvo.as_str()),
        ("ana", "distribuicao.decidida", "abertura:sessao:s1")
    );
    let d: serde_json::Value = serde_json::from_str(detalhe)?;
    assert_eq!(d["decisao"], 1);
    assert_eq!(d["no_escolhido"], "n2");
    assert_eq!(d["candidatos"], 2);
    assert!(linhas.iter().all(|(_, _, _, det)| !det.contains("\"/")));
    Ok(())
}

#[tokio::test]
async fn decisoes_com_mais_de_90_dias_saem_pela_retencao() -> Res {
    let tmp = tempfile::tempdir()?;
    let p = banco_novo(&tmp.path().join("dados")).await?;
    let velho = "(CAST(strftime('%s', 'now') AS INTEGER) - 91 * 86400) * 1000";
    let quase = "(CAST(strftime('%s', 'now') AS INTEGER) - 89 * 86400) * 1000";
    rodar_tabela(
        &p,
        &[
            (
                decisao(velho, "item:velho", "recusado", "NULL", "[]").as_str(),
                Ok(()),
            ),
            (
                decisao(quase, "item:quase", "recusado", "NULL", "[]").as_str(),
                Ok(()),
            ),
            (
                "DELETE FROM distribuicao_decisoes WHERE ref = 'item:quase'",
                Err("dist_decisao.delete_proibido"),
            ),
            (
                "DELETE FROM distribuicao_decisoes WHERE ref = 'item:velho'",
                Ok(()),
            ),
        ],
    )
    .await?;
    let restam: Vec<String> = sqlx::query_scalar("SELECT ref FROM distribuicao_decisoes")
        .fetch_all(&p)
        .await?;
    assert_eq!(restam, vec!["item:quase".to_owned()]);
    Ok(())
}

#[tokio::test]
async fn banco_atual_com_versao_rebaixada_para_060_sobe_de_novo_sem_erro() -> Res {
    // Regressão da suíte de a32dc1c: sem `IF NOT EXISTS`, a 067 abortava com "table nos_areas
    // already exists" ao reaplicar sobre o esquema atual (adoção, migrar-legado).
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("dados");
    let conj = abrir_conjunto_bancos(&dir).await?;
    semear(&conj.nucleo.pool).await?;
    sqlx::query(
        "INSERT INTO nos_areas (no_id, area_id, raiz_no, ligado_por, ligado_em, atualizado_em) \
         VALUES ('n1', 'd-a1', '/a1', 'ana', 1, 1)",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    sqlx::query(&format!(
        "PRAGMA user_version = {VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO}"
    ))
    .execute(&conj.nucleo.pool)
    .await?;
    conj.fechar().await;

    let conj = abrir_conjunto_bancos(&dir).await?;
    assert_eq!(
        ler_versao_esquema(&conj.nucleo.pool).await?,
        VERSAO_ESQUEMA_NUCLEO
    );
    let ligados: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nos_areas")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(ligados, 1, "a linha que já existia fica");
    Ok(())
}
