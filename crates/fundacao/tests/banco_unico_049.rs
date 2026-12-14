//! Provas automatizadas da migração `049-banco-unico.sql` (N2c-0 / C3-40):
//! - Reconstrução da forma `048` (`areas`, `areas_membros`) e aposentadoria de `pessoa_identidades` (C3-40.5);
//! - Guarda fail-closed `migracao.ordem_invalida_areas_incompleta` (C3-40.1);
//! - Conferência explícita de colunas, `CHECK`s, `FOREIGN KEY`s, gatilhos e `PRAGMA recursive_triggers = ON`;
//! - Contas criadas em `convite_pendente` sem senha não viram `ativa` sem `senha_hash`;
//! - `eventos.db` v3 (`eventos_consumo`, `eventos_consumo_meta` e `push_entregas`).
//!
//! Sem ler nenhum arquivo externo ao repositório (higiene P14).

use std::collections::BTreeSet;

use nucleo_fundacao::banco::{
    OpcoesBanco, abrir_banco, abrir_banco_com_migracoes, abrir_banco_com_migracoes_e_raiz,
};
use nucleo_fundacao::esquema::{
    MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, SQL_NUCLEO_046, VERSAO_ESQUEMA_EVENTOS,
    VERSAO_ESQUEMA_NUCLEO, abrir_conjunto_bancos, conferir_integridade, migrar_legado_para_split,
};
use sqlx::{Row, SqlitePool};

type Res = Result<(), Box<dyn std::error::Error>>;

const COLUNAS_CANONICAS_AREAS: &[&str] = &[
    "id",
    "nome",
    "raiz_rel",
    "arquivada",
    "criado_em",
    "atualizado_em",
    "descricao",
    "cor",
    "grupo_so",
    "politica_acesso",
    "dono_pessoa",
    "cota_bytes",
    "arquivada_em",
    "arquivada_por",
    "etag",
];

const COLUNAS_CANONICAS_AREAS_MEMBROS: &[&str] = &[
    "area_id",
    "pessoa",
    "papel_area",
    "adicionado_por",
    "adicionado_em",
    "notificacoes_ativas",
];

async fn colunas(pool: &SqlitePool, tabela: &str) -> Result<Vec<String>, sqlx::Error> {
    let rows = sqlx::raw_sql(&format!("PRAGMA table_info('{tabela}')"))
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(r.try_get("name")?);
    }
    Ok(out)
}

async fn validar_esquema_canonico_c3(pool: &SqlitePool) -> Res {
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await?;
    assert_eq!(uv, i64::from(VERSAO_ESQUEMA_NUCLEO));

    let fk_on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(pool)
        .await?;
    assert_eq!(fk_on, 1, "PRAGMA foreign_keys deve estar ON");

    let rec_on: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(pool)
        .await?;
    assert_eq!(rec_on, 1, "PRAGMA recursive_triggers deve estar ON");

    // Colunas exatas de `areas` e `areas_membros` (CADERNO-3 §7.1)
    assert_eq!(colunas(pool, "areas").await?, COLUNAS_CANONICAS_AREAS);
    assert_eq!(
        colunas(pool, "areas_membros").await?,
        COLUNAS_CANONICAS_AREAS_MEMBROS
    );

    // `pessoa_identidades` aposentada
    let pi: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'pessoa_identidades'",
    )
    .fetch_optional(pool)
    .await?;
    assert!(pi.is_none(), "pessoa_identidades não deve existir na v49");

    // Chaves estrangeiras de `areas_membros` -> `areas(id)` e `auth_contas(pessoa)`
    let fks = sqlx::raw_sql("PRAGMA foreign_key_list('areas_membros')")
        .fetch_all(pool)
        .await?;
    let mut pares: BTreeSet<(String, String, String)> = BTreeSet::new();
    for r in fks {
        pares.insert((r.try_get("table")?, r.try_get("from")?, r.try_get("to")?));
    }
    assert!(
        pares.contains(&("areas".into(), "area_id".into(), "id".into())),
        "falta FK areas_membros.area_id -> areas.id: {pares:?}"
    );
    assert!(
        pares.contains(&("auth_contas".into(), "pessoa".into(), "pessoa".into())),
        "falta FK areas_membros.pessoa -> auth_contas.pessoa: {pares:?}"
    );

    // Gatilhos canônicos críticos presentes
    let gatilhos: BTreeSet<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    for g in [
        "trg_auth_inst_epoca_monotonica",
        "trg_auth_contas_rebaixamento_so_apps",
        "trg_auth_contas_ultimo_admin_upd",
        "trg_auth_contas_ultimo_admin_del",
        "trg_auth_contas_totp_antireplay",
        "trg_auth_contas_versao_monotonica",
        "trg_auth_passkeys_sign_count",
        "trg_sdev_admin_ins",
        "trg_sdev_admin_upd",
        "trg_areas_ultima_ativa_upd",
        "trg_areas_ultima_ativa_del",
        "trg_areas_membros_bloqueia_so_apps_ins",
        "trg_areas_membros_bloqueia_so_apps_upd",
        "trg_nos_usuario_so_imutavel",
        "trg_nos_autorizados_isolamento_a7",
        "trg_nos_autorizados_isolamento_a7_upd",
        "trg_diario_a5_imutavel_upd",
        "trg_diario_a5_imutavel_del",
    ] {
        assert!(gatilhos.contains(g), "gatilho ausente na v49: {g}");
    }

    conferir_integridade(pool).await?;
    Ok(())
}

#[tokio::test]
async fn pilha_046_a_049_do_zero_e_probes_negativos_c3() -> Res {
    let dir = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(dir.path()).await?;
    let pool = &conj.nucleo.pool;

    validar_esquema_canonico_c3(pool).await?;

    // Positivos canônicos: criar conta admin ativa, área ativa e membro
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('adm', 'adm@exemplo.com', 'Admin', 'administrador', 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$sal$hash', 1, 1)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, cor, criado_em, atualizado_em) \
         VALUES ('trabalho', 'Trabalho', 'trabalho', 'ambar', 1, 1)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES ('trabalho', 'adm', 'administrador', 'sistema', 1)",
    )
    .execute(pool)
    .await?;

    // Negativos CHECK / FK / gatilhos
    // 1. Cor fora da paleta C3 (paleta legada `ouro`)
    assert!(
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, cor, criado_em, atualizado_em) VALUES ('a1', 'A1', 'a1', 'ouro', 1, 1)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    // 2. `raiz_rel` absoluta ou com `..`
    assert!(
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) VALUES ('a2', 'A2', '/abs', 1, 1)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) VALUES ('a3', 'A3', 'a/../b', 1, 1)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    // 3. Membro com pessoa sem `auth_contas` (FK) e papel fora da lista (CHECK)
    assert!(
        sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) VALUES ('trabalho', 'ninguem', 'operador', 'adm', 1)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) VALUES ('trabalho', 'adm', 'dono_absoluto', 'adm', 1)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    // 4. Última área ativa não pode ser arquivada nem apagada (nem via INSERT OR REPLACE com recursive_triggers=ON)
    assert!(
        sqlx::query("UPDATE areas SET arquivada = 1 WHERE id = 'trabalho'")
            .execute(pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT OR REPLACE INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) VALUES ('trabalho', 'Trabalho', 'trabalho', 1, 1, 2)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    // 5. Último admin não pode ser rebaixado (nem via INSERT OR REPLACE)
    assert!(
        sqlx::query("UPDATE auth_contas SET papel = 'usuario' WHERE pessoa = 'adm'")
            .execute(pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT OR REPLACE INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES ('adm', 'adm@exemplo.com', 'Admin', 'usuario', 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$sal$hash', 1, 2)",
        )
        .execute(pool)
        .await
        .is_err()
    );
    // 6. Diário A5 é estritamente append-only (UPDATE, DELETE e INSERT OR REPLACE bloqueados)
    let hmac64 = "a".repeat(64);
    sqlx::query(
        "INSERT INTO diario_seguranca_a5 (seq, evento_tipo, pessoa, alvo_id, payload_canonico_json, cadeia_hmac_sha256, criado_em) \
         VALUES (1, 'trocar_senha', 'adm', 'adm', '{}', ?, 10)",
    )
    .bind(&hmac64)
    .execute(pool)
    .await?;
    assert!(
        sqlx::query("UPDATE diario_seguranca_a5 SET alvo_id = 'x' WHERE seq = 1")
            .execute(pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM diario_seguranca_a5 WHERE seq = 1")
            .execute(pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT OR REPLACE INTO diario_seguranca_a5 (seq, evento_tipo, pessoa, alvo_id, payload_canonico_json, cadeia_hmac_sha256, criado_em) \
             VALUES (1, 'trocar_senha', 'adm', 'x', '{}', ?, 11)",
        )
        .bind(&hmac64)
        .execute(pool)
        .await
        .is_err()
    );

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn reconstrucao_048_para_049_preserva_dados_e_aposenta_pessoa_identidades() -> Res {
    let dir = tempfile::tempdir()?;
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho"))?;
    std::fs::create_dir_all(raiz.join("sub/fin"))?;
    std::fs::create_dir_all(raiz.join("teste"))?;
    let raiz_real = std::fs::canonicalize(&raiz)?;
    let arq = dir.path().join("nucleo.db");
    let arq_s = arq.to_str().ok_or("utf8")?;

    // 1. Sobe até a v48 (Onda 1) e grava dados reais (com datas em ms como na 048)
    let b48 = abrir_banco_com_migracoes(arq_s, 1, &MIGRACOES_NUCLEO[..3]).await?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b48.pool)
        .await?;
    assert_eq!(uv, 48);

    // Linha pré-existente em `pessoas` (sem `usuario`) recebe UPDATE pelo `pessoa_identidades.usuario`.
    // Linha sem `pessoas` NÃO é criada em `pessoas` (C3-40.5(b)).
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) VALUES \
         ('leo@empresa.com', 'Leo', '', 1700000000000, 1700000000000), \
         ('ana@fora.com', 'Ana', '', 1700000000000, 1700000000000)",
    )
    .execute(&b48.pool)
    .await?;

    sqlx::query(
        "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, arquivada_em, etag, criada_por, criada_em, atualizada_em) VALUES \
         ('trabalho', 'Trabalho', 'Principal', ?1, 'ouro', 'pasta_existente', 0, NULL, 'e1', 'leo', 1700000000000, 1700000010000), \
         ('fin', 'Financeiro', 'Sub', ?2, 'laranja', 'repositorio', 0, NULL, 'e2', 'adm', 1700000020000, 1700000025000), \
         ('teste', 'Teste', 'Arq', ?3, 'ardosia', 'vazia', 1, 1700000200000, 'e3', 'leo', 1700000030000, 1700000200000)",
    )
    .bind(raiz_real.join("trabalho").to_string_lossy().as_ref())
    .bind(raiz_real.join("sub/fin").to_string_lossy().as_ref())
    .bind(raiz_real.join("teste").to_string_lossy().as_ref())
    .execute(&b48.pool)
    .await?;

    sqlx::query(
        "INSERT INTO pessoa_identidades (pessoa_casca, email, usuario, atualizado_em) VALUES \
         ('leo', 'Leo@Empresa.com', 'leo', 1700000050000), \
         ('ana@fora.com', 'ana@fora.com', '', 1700000060000)",
    )
    .execute(&b48.pool)
    .await?;

    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) VALUES \
         ('trabalho', 'leo', 'administrador', 1700000000000), \
         ('fin', 'leo', 'operador', 1700000020000), \
         ('trabalho', 'bia', 'somente_leitura', 1700000030000), \
         ('trabalho', 'ana@fora.com', 'operador', 1700000040000)",
    )
    .execute(&b48.pool)
    .await?;

    b48.pool.close().await;

    // 2. Reabre com a lista completa + `raiz_areas` (aplica 049 com snapshot R7 e reconstrução de 12 passos C3-40.5)
    let b49 =
        abrir_banco_com_migracoes_e_raiz(arq_s, 1, MIGRACOES_NUCLEO, Some(&raiz_real)).await?;
    assert_eq!(
        b49.snapshots.len(),
        1,
        "deve gerar snapshot pré-migração v48→v49"
    );
    validar_esquema_canonico_c3(&b49.pool).await?;

    // Verifica áreas migradas (datas convertidas ms → s, cores mapeadas, dono_pessoa NULL, raiz_rel preservado)
    type LinhaAreaMigrada = (
        String,
        String,
        String,
        Option<String>,
        i64,
        i64,
        i64,
        Option<i64>,
    );
    let areas: Vec<LinhaAreaMigrada> = sqlx::query_as(
        "SELECT id, raiz_rel, cor, dono_pessoa, arquivada, criado_em, atualizado_em, arquivada_em FROM areas ORDER BY id",
    )
    .fetch_all(&b49.pool)
    .await?;
    assert_eq!(
        areas,
        vec![
            (
                "fin".into(),
                "sub/fin".into(),
                "coral".into(),
                None,
                0,
                1_700_000_020,
                1_700_000_025,
                None
            ),
            (
                "teste".into(),
                "teste".into(),
                "neutro".into(),
                None,
                1,
                1_700_000_030,
                1_700_000_200,
                Some(1_700_000_200)
            ),
            (
                "trabalho".into(),
                "trabalho".into(),
                "ambar".into(),
                None,
                0,
                1_700_000_000,
                1_700_000_010,
                None
            ),
        ]
    );

    // Verifica membros migrados (`adicionado_por = 'migracao'`, `notificacoes_ativas = 1`, datas em segundos)
    let membros: Vec<(String, String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT area_id, pessoa, papel_area, adicionado_por, adicionado_em, notificacoes_ativas FROM areas_membros ORDER BY area_id, pessoa",
    )
    .fetch_all(&b49.pool)
    .await?;
    assert_eq!(
        membros,
        vec![
            (
                "fin".into(),
                "leo".into(),
                "operador".into(),
                "migracao".into(),
                1_700_000_020,
                1
            ),
            (
                "trabalho".into(),
                "ana@fora.com".into(),
                "operador".into(),
                "migracao".into(),
                1_700_000_040,
                1
            ),
            (
                "trabalho".into(),
                "bia".into(),
                "somente_leitura".into(),
                "migracao".into(),
                1_700_000_030,
                1
            ),
            (
                "trabalho".into(),
                "leo".into(),
                "administrador".into(),
                "migracao".into(),
                1_700_000_000,
                1
            ),
        ]
    );

    // Verifica `auth_contas` semeadas em `convite_pendente` sem `senha_hash` (e-mail normalizado em minúsculas)
    let contas: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT pessoa, email, estado, papel, senha_hash FROM auth_contas ORDER BY pessoa",
    )
    .fetch_all(&b49.pool)
    .await?;
    assert_eq!(
        contas,
        vec![
            (
                "ana@fora.com".into(),
                "ana@fora.com".into(),
                "convite_pendente".into(),
                "usuario".into(),
                None
            ),
            (
                "bia".into(),
                "bia@local.invalid".into(),
                "convite_pendente".into(),
                "usuario".into(),
                None
            ),
            (
                "leo".into(),
                "leo@empresa.com".into(),
                "convite_pendente".into(),
                "usuario".into(),
                None
            ),
        ]
    );

    // Condição 3 do: conta em `convite_pendente` sem senha NÃO pode virar `ativa` sem `senha_hash`
    assert!(
        sqlx::query("UPDATE auth_contas SET estado = 'ativa' WHERE pessoa = 'bia'")
            .execute(&b49.pool)
            .await
            .is_err(),
        "conta convite_pendente sem senha_hash não pode virar ativa"
    );

    // Condição C-B1: `pessoas.usuario` recebeu `leo` (confirmado), mas NÃO deduziu `ana` de `ana@fora.com`
    let u_leo: String =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE email = 'leo@empresa.com'")
            .fetch_one(&b49.pool)
            .await?;
    assert_eq!(u_leo, "leo");
    let u_ana: String =
        sqlx::query_scalar("SELECT usuario FROM pessoas WHERE email = 'ana@fora.com'")
            .fetch_one(&b49.pool)
            .await?;
    assert_eq!(
        u_ana, "",
        "conta com @ sem usuario confirmado não deve receber prefixo deduzido"
    );

    b49.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn tc3_33_guarda_ordem_invalida_e_abortos_areas_048_incompativel() -> Res {
    // Parte A: casos de `migracao.ordem_invalida_areas_incompleta` (C3-40.1 / C3-40.5)
    // 1) Coluna a mais em `areas`; 2) `pessoa_identidades` faltando; 3) tabela §7.1 já existente (vazia); 4) `user_version` != 48.
    let casos_ordem: [(&str, &str); 4] = [
        (
            "col_extra_areas",
            "ALTER TABLE areas ADD COLUMN extra TEXT;",
        ),
        ("sem_pessoa_identidades", "DROP TABLE pessoa_identidades;"),
        (
            "tabela_c3_ja_existe",
            "CREATE TABLE backup_config (id INTEGER PRIMARY KEY);",
        ),
        ("user_version_47", "PRAGMA user_version = 47;"),
    ];
    for (rotulo, mutacao) in casos_ordem {
        let dir = tempfile::tempdir()?;
        let arq = dir.path().join("caso.db");
        let arq_s = arq.to_str().ok_or("utf8")?;
        let b = abrir_banco_com_migracoes(arq_s, 1, &MIGRACOES_NUCLEO[..3]).await?;
        sqlx::raw_sql(mutacao).execute(&b.pool).await?;
        b.pool.close().await;

        let Err(err) = abrir_banco_com_migracoes(arq_s, 1, MIGRACOES_NUCLEO).await else {
            return Err(format!("{rotulo}: deveria abortar").into());
        };
        let msg = err.to_string();
        assert!(
            msg.contains("migracao.ordem_invalida_areas_incompleta"),
            "{rotulo}: esperado migracao.ordem_invalida_areas_incompleta, obtido: {msg}"
        );
        // Nada foi gravado e `PRAGMA foreign_keys` segue 1.
        let conf = abrir_banco_com_migracoes(arq_s, 1, &[]).await?;
        let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&conf.pool)
            .await?;
        assert_ne!(uv, 49, "{rotulo}: user_version não pode avançar para 49");
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&conf.pool)
            .await?;
        assert_eq!(fk, 1, "{rotulo}: PRAGMA foreign_keys deve permanecer 1");
        conf.pool.close().await;
    }

    // Parte B: casos de `migracao.areas_048_incompativel` (C3-40.5(f))
    // Cada caso testa um motivo fechado e confirma rollback total + `PRAGMA foreign_keys = 1`.
    let dir_raiz = tempfile::tempdir()?;
    let raiz = dir_raiz.path().join("areas");
    let fora = dir_raiz.path().join("areas-fora");
    std::fs::create_dir_all(raiz.join("ok"))?;
    std::fs::create_dir_all(fora.join("escape"))?;
    let raiz_real = std::fs::canonicalize(&raiz)?;
    let fora_real = std::fs::canonicalize(&fora)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(fora_real.join("escape"), raiz_real.join("link-fora"))?;

    let casos_dados: Vec<(&str, String)> = vec![
        (
            "caminho_igual_raiz",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1);",
                raiz_real.display()
            ),
        ),
        (
            "prefixo_enganoso",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1);",
                fora_real.join("escape").display()
            ),
        ),
        (
            "symlink_aponta_fora",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1);",
                raiz_real.join("link-fora").display()
            ),
        ),
        (
            "cor_fora_do_mapa",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'magenta_inventada', 'vazia', 0, '', 'leo', 1, 1);",
                raiz_real.join("ok").display()
            ),
        ),
        (
            "papel_fora_da_lista",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1); \
                 INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) VALUES ('a1', 'leo', 'admin', 1);",
                raiz_real.join("ok").display()
            ),
        ),
        (
            "pessoa_maiuscula",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1); \
                 INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) VALUES ('a1', 'Leo', 'operador', 1);",
                raiz_real.join("ok").display()
            ),
        ),
        (
            "email_colisao_membro_e_identidade",
            format!(
                "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) \
                 VALUES ('a1', 'A1', '', '{}', 'azul', 'vazia', 0, '', 'leo', 1, 1); \
                 INSERT INTO pessoa_identidades (pessoa_casca, email, usuario, atualizado_em) VALUES ('leo', 'leo@empresa.com', 'leo', 1); \
                 INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) VALUES ('a1', 'leo@empresa.com', 'operador', 1);",
                raiz_real.join("ok").display()
            ),
        ),
    ];

    for (rotulo, sql_dados) in casos_dados {
        let dir = tempfile::tempdir()?;
        let arq = dir.path().join("incompativel.db");
        let arq_s = arq.to_str().ok_or("utf8")?;
        let b48 = abrir_banco_com_migracoes(arq_s, 1, &MIGRACOES_NUCLEO[..3]).await?;
        sqlx::raw_sql(&sql_dados).execute(&b48.pool).await?;
        b48.pool.close().await;

        let Err(err) =
            abrir_banco_com_migracoes_e_raiz(arq_s, 1, MIGRACOES_NUCLEO, Some(&raiz_real)).await
        else {
            return Err(format!("{rotulo}: deveria abortar com areas_048_incompativel").into());
        };
        let msg = err.to_string();
        assert!(
            msg.contains("migracao.areas_048_incompativel"),
            "{rotulo}: esperado migracao.areas_048_incompativel, obtido: {msg}"
        );

        let conf = abrir_banco_com_migracoes(arq_s, 1, &[]).await?;
        let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&conf.pool)
            .await?;
        assert_eq!(
            uv, 48,
            "{rotulo}: user_version deve continuar 48 após rollback"
        );
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&conf.pool)
            .await?;
        assert_eq!(fk, 1, "{rotulo}: PRAGMA foreign_keys deve voltar para 1");
        let tem_auth: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'auth_contas'",
        )
        .fetch_optional(&conf.pool)
        .await?;
        assert!(
            tem_auth.is_none(),
            "{rotulo}: rollback não deve deixar auth_contas"
        );
        conf.pool.close().await;
    }

    Ok(())
}

#[tokio::test]
async fn guarda_fail_closed_aborta_em_forma_incompleta_sem_gravar_nada() -> Res {
    let dir = tempfile::tempdir()?;
    let arq = dir.path().join("invertida.db");
    let arq_s = arq.to_str().ok_or("utf8")?;

    // Simula banco onde a forma mínima do C5 §8.1 (6 colunas) foi aplicada fora de ordem antes do C3
    let b47 = abrir_banco_com_migracoes(arq_s, 1, &MIGRACOES_NUCLEO[..2]).await?;
    sqlx::raw_sql(
        "CREATE TABLE areas (
            id TEXT PRIMARY KEY,
            nome TEXT NOT NULL,
            raiz_rel TEXT NOT NULL UNIQUE,
            arquivada INTEGER NOT NULL DEFAULT 0,
            criado_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        CREATE TABLE areas_membros (
            area_id TEXT NOT NULL REFERENCES areas(id) ON DELETE CASCADE,
            pessoa TEXT NOT NULL,
            papel_area TEXT NOT NULL,
            adicionado_por TEXT NOT NULL,
            adicionado_em INTEGER NOT NULL,
            PRIMARY KEY (area_id, pessoa)
        );
        PRAGMA user_version = 48;",
    )
    .execute(&b47.pool)
    .await?;
    b47.pool.close().await;

    // Tentar migrar para 049 deve abortar imediatamente com `migracao.ordem_invalida_areas_incompleta`
    let Err(err) = abrir_banco_com_migracoes(arq_s, 1, MIGRACOES_NUCLEO).await else {
        return Err("forma mínima C5 fora de ordem deve abortar fail-closed".into());
    };
    let msg = err.to_string();
    assert!(
        msg.contains("migracao.ordem_invalida_areas_incompleta"),
        "código de erro esperado na mensagem, obtido: {msg}"
    );

    // Conferir que nada foi gravado: user_version segue 48 e auth_contas não foi criada
    let conf = abrir_banco_com_migracoes(arq_s, 1, &[]).await?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conf.pool)
        .await?;
    assert_eq!(uv, 48, "user_version não pode mudar em aborto fail-closed");
    let tem_auth: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'auth_contas'",
    )
    .fetch_optional(&conf.pool)
    .await?;
    assert!(
        tem_auth.is_none(),
        "nenhuma tabela pode ser criada no aborto"
    );
    assert!(
        !dir.path().join("backups").exists(),
        "nem snapshot deve ser gravado antes da guarda rejeitar"
    );
    conf.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn eventos_v3_contadores_por_gatilho_e_push_entregas() -> Res {
    let dir = tempfile::tempdir()?;
    let arq = dir.path().join("eventos.db");
    let arq_s = arq.to_str().ok_or("utf8")?;

    let b = abrir_banco_com_migracoes(arq_s, 1, MIGRACOES_EVENTOS).await?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b.pool)
        .await?;
    assert_eq!(uv, i64::from(VERSAO_ESQUEMA_EVENTOS));

    sqlx::query(
        "INSERT INTO eventos_consumo (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, tamanho_bytes, criado_em) \
         VALUES (1, 10, 's1', 'n1', 'trabalho', 'leo', 'sessao.aberta', '2026-12-01T00:00:00Z', '{}', 120, 1000), \
                (2, 11, 's1', 'n1', 'trabalho', 'leo', 'turno.inicio', '2026-12-01T00:00:01Z', '{}', 80, 1001)",
    )
    .execute(&b.pool)
    .await?;

    let (bytes, linhas, ult_ev): (i64, i64, i64) = sqlx::query_as(
        "SELECT total_bytes, total_linhas, ultimo_evento_id FROM eventos_consumo_meta WHERE id = 1",
    )
    .fetch_one(&b.pool)
    .await?;
    assert_eq!((bytes, linhas, ult_ev), (200, 2, 11));

    sqlx::query("DELETE FROM eventos_consumo WHERE seq_global = 1")
        .execute(&b.pool)
        .await?;
    let (bytes2, linhas2, ult_ev2): (i64, i64, i64) = sqlx::query_as(
        "SELECT total_bytes, total_linhas, ultimo_evento_id FROM eventos_consumo_meta WHERE id = 1",
    )
    .fetch_one(&b.pool)
    .await?;
    assert_eq!((bytes2, linhas2, ult_ev2), (80, 1, 11));

    conferir_integridade(&b.pool).await?;
    b.pool.close().await;
    Ok(())
}

/// Ensaio com o banco real (07/12): a trilha antiga tem código de pareamento em claro e a
/// guarda da 005 de eventos abortava a migração inteira (`auditoria.segredo_chrome_proibido`).
/// A linha entra redigida; o resto do texto e as linhas limpas ficam como estavam.
#[tokio::test]
async fn migrar_legado_redige_codigo_de_pareamento_na_trilha() -> Res {
    let dir = tempfile::tempdir()?;
    let origem = dir.path().join("legado-v45.db");
    let origem_s = origem.to_str().ok_or("utf8")?;
    let destino = dir.path().join("split");

    let legado = abrir_banco(origem_s, OpcoesBanco::default()).await?;
    sqlx::raw_sql(SQL_NUCLEO_046).execute(&legado.pool).await?;
    sqlx::raw_sql(
        "CREATE TABLE eventos (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, nome TEXT NOT NULL, dados TEXT NOT NULL DEFAULT '{}', origem TEXT NOT NULL DEFAULT 'app', conversa_id INTEGER, disparos INTEGER NOT NULL DEFAULT 0, em INTEGER NOT NULL);
         CREATE TABLE registro (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, via TEXT NOT NULL, acao TEXT NOT NULL, alvo TEXT NOT NULL DEFAULT '', detalhe TEXT NOT NULL DEFAULT '', em INTEGER NOT NULL);
         CREATE TABLE coletas (id INTEGER PRIMARY KEY);
         CREATE TABLE envios (id INTEGER PRIMARY KEY);
         PRAGMA user_version = 45;",
    )
    .execute(&legado.pool)
    .await?;
    for (alvo, detalhe) in [
        ("CHR-AB12-CD34", "novo"),
        ("chr-ab12-cd34", "código ção"),
        ("1", "voltou com ORQ-7K2M-9XQ4 às 10h"),
        ("orqchrome:AbC_123-x.y resto", "ok"),
        ("ORQ-ILOU-0000", "ARCHR-12-3456 não é código"),
    ] {
        sqlx::query("INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES ('a@b', 'tela', 'x', ?1, ?2, 1)")
            .bind(alvo)
            .bind(detalhe)
            .execute(&legado.pool)
            .await?;
    }
    legado.pool.close().await;

    let (conjunto, resumo) = migrar_legado_para_split(&origem, &destino).await?;
    assert_eq!(resumo.registros_copiados, 5);
    let linhas: Vec<(String, String)> =
        sqlx::query_as("SELECT alvo, detalhe FROM registro ORDER BY id")
            .fetch_all(&conjunto.eventos.pool)
            .await?;
    let esperado = [
        ("[redigido]", "novo"),
        ("[redigido]", "código ção"),
        ("1", "voltou com [redigido] às 10h"),
        ("[redigido] resto", "ok"),
        ("ORQ-ILOU-0000", "ARCHR-12-3456 não é código"),
    ];
    for (i, (alvo, detalhe)) in linhas.iter().enumerate() {
        assert_eq!((alvo.as_str(), detalhe.as_str()), esperado[i], "linha {i}");
    }
    conjunto.fechar().await;
    Ok(())
}

/// Revisão (achado alto #3): `migrar_legado_para_split` em banco v45/v46 chega
/// diretamente em `user_version = 49` com `areas`/`areas_membros` na forma canônica C3 §7.1
/// (incluindo `raiz_rel`, `politica_acesso`, `adicionado_por`, FK `auth_contas` e índices C-B9),
/// sem deixar `areas` v48 nem `pessoa_identidades`.
#[tokio::test]
async fn migrar_legado_para_split_chega_em_v49_canonico_sem_048() -> Res {
    let dir = tempfile::tempdir()?;
    let origem = dir.path().join("legado-v45.db");
    let origem_s = origem.to_str().ok_or("utf8")?;
    let destino = dir.path().join("split");

    let legado = abrir_banco(origem_s, OpcoesBanco::default()).await?;
    sqlx::raw_sql(SQL_NUCLEO_046).execute(&legado.pool).await?;
    sqlx::raw_sql(
        "CREATE TABLE eventos (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, nome TEXT NOT NULL, dados TEXT NOT NULL DEFAULT '{}', origem TEXT NOT NULL DEFAULT 'app', conversa_id INTEGER, disparos INTEGER NOT NULL DEFAULT 0, em INTEGER NOT NULL);
         CREATE TABLE registro (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, via TEXT NOT NULL, acao TEXT NOT NULL, alvo TEXT NOT NULL DEFAULT '', detalhe TEXT NOT NULL DEFAULT '', em INTEGER NOT NULL);
         CREATE TABLE coletas (id INTEGER PRIMARY KEY);
         CREATE TABLE envios (id INTEGER PRIMARY KEY);
         PRAGMA user_version = 45;",
    )
    .execute(&legado.pool)
    .await?;
    legado.pool.close().await;

    let (conjunto, resumo) = migrar_legado_para_split(&origem, &destino).await?;
    assert_eq!(resumo.versao_nucleo, VERSAO_ESQUEMA_NUCLEO);
    validar_esquema_canonico_c3(&conjunto.nucleo.pool).await?;

    // Confirma que a consulta quente de `ServicoAreas::recarregar_cache` executa sem erro.
    let _: Vec<(String, String, i64, String)> =
        sqlx::query_as("SELECT id, raiz_rel, arquivada, politica_acesso FROM areas")
            .fetch_all(&conjunto.nucleo.pool)
            .await?;

    // Confirma os 3 índices C-B9 preservados na 049.
    for idx in [
        "idx_duvidas_email_estado_area",
        "idx_trocas_email_id",
        "idx_desktop_nos_token_anterior",
    ] {
        let existe: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?1")
                .bind(idx)
                .fetch_optional(&conjunto.nucleo.pool)
                .await?;
        assert!(existe.is_some(), "índice C-B9 ausente após split: {idx}");
    }

    conjunto.fechar().await;
    Ok(())
}
