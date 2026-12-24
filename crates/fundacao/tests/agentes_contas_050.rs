//! Provas automatizadas da migração `050-agentes-contas-e-limites.sql` e
//! `004-agentes-contas-auditoria.sql` (N2d C1 + C2: TC10-12, TC10-37, C8-26.4 / EP12-05).

use std::collections::BTreeSet;

use nucleo_fundacao::esquema::{
    MIGRACOES_EVENTOS, MIGRACOES_NUCLEO, SQL_EVENTOS_004, SQL_NUCLEO_050,
    SQL_NUCLEO_HABILITAR_GEMINI, VERSAO_ESQUEMA_EVENTOS, VERSAO_ESQUEMA_NUCLEO,
    abrir_conjunto_bancos, conferir_integridade,
};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use sqlx::{Row, SqlitePool};

type Res = Result<(), Box<dyn std::error::Error>>;

const HASH_ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HASH_UM: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HASH_DOIS: &str = "2222222222222222222222222222222222222222222222222222222222222222";

async fn inserir_pessoa(
    pool: &SqlitePool,
    pessoa: &str,
    papel: &str,
    escopo: &str,
    estado: &str,
) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
          versao_seguranca, epoca_aparelhos, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'local', '$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890', 1, 1, 1700000000, 1700000000)",
    )
    .bind(pessoa)
    .bind(format!("{pessoa}@exemplo.invalid"))
    .bind(pessoa)
    .bind(papel)
    .bind(escopo)
    .bind(estado)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_no(pool: &SqlitePool, no_id: &str, dono: &str) -> Res {
    sqlx::query(
        "INSERT INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES (?1, ?2, ?3, 'linux', ?4, 1700000000)",
    )
    .bind(no_id)
    .bind(dono)
    .bind(format!("u_{dono}"))
    .bind(HASH_UM)
    .execute(pool)
    .await?;
    Ok(())
}

fn contem_erro(res: Result<sqlx::sqlite::SqliteQueryResult, sqlx::Error>, codigo: &str) {
    let msg = match res {
        Err(err) => err.to_string(),
        Ok(_) => String::from("<ok inesperado>"),
    };
    assert!(
        msg.contains(codigo),
        "esperava erro {codigo:?}, veio {msg:?}"
    );
}

#[tokio::test]
async fn tc10_12_ddl_2x_idempotente_semente_visoes_e_negativos() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;

    // Execução 2x direta sobre nucleo.db e eventos.db: idempotente com 0 erro.
    sqlx::raw_sql(SQL_NUCLEO_050)
        .execute(&conj.nucleo.pool)
        .await?;
    sqlx::raw_sql(SQL_NUCLEO_HABILITAR_GEMINI)
        .execute(&conj.nucleo.pool)
        .await?;
    sqlx::raw_sql(SQL_EVENTOS_004)
        .execute(&conj.eventos.pool)
        .await?;

    let uv_n: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    let uv_e: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj.eventos.pool)
        .await?;
    assert_eq!(uv_n, i64::from(VERSAO_ESQUEMA_NUCLEO));
    assert_eq!(uv_e, i64::from(VERSAO_ESQUEMA_EVENTOS));

    // Semente idempotente ct_sem_conta_opencode presente exatamente uma vez.
    let semente_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas WHERE conta_id = 'ct_sem_conta_opencode' AND tipo = 'sem_conta'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(semente_qtd, 1);

    // 3 visões C10 + 4 gatilhos EP10-13 em agentes_cotas_estado + 2 índices únicos em agentes_modelos_restricoes.
    let visoes: BTreeSet<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'view'")
            .fetch_all(&conj.nucleo.pool)
            .await?
            .into_iter()
            .collect();
    for v in [
        "agentes_contas_permissao",
        "agentes_contas_alcance",
        "agentes_contas_mantenedores",
    ] {
        assert!(visoes.contains(v), "visão ausente: {v}");
    }

    let trgs_cotas: BTreeSet<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'agentes_cotas_estado'",
    )
    .fetch_all(&conj.nucleo.pool)
    .await?
    .into_iter()
    .collect();
    for g in [
        "trg_cotas_conta_registrada_ins",
        "trg_cotas_conta_registrada_upd",
        "trg_cotas_nasce_como_a_conta",
        "trg_cotas_estado_da_conta_upd",
    ] {
        assert!(trgs_cotas.contains(g), "gatilho EP10-13 ausente: {g}");
    }

    let pool = &conj.nucleo.pool;
    inserir_pessoa(pool, "admin", "administrador", "completo", "ativa").await?;
    inserir_pessoa(pool, "ana", "usuario", "completo", "ativa").await?;
    inserir_pessoa(pool, "bob", "usuario", "completo", "ativa").await?;
    inserir_pessoa(pool, "apps", "usuario", "so_apps", "ativa").await?;
    inserir_no(pool, "no_admin_1", "admin").await?;
    inserir_no(pool, "no_ana_1", "ana").await?;

    // Negativos de agentes_contas: token_longo, gemini, dono so_apps, time por membro.
    contem_erro(
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, criada_por, desafio_tipo, \
              desafio_hash, etag, criada_em, atualizada_em) \
             VALUES ('ct_token_longo_1', 'pessoal', 'ana', 'claude', 'token_longo', 'Token', 'dono', \
                     'indisponivel', 0, 'indisponivel', 'conectando', 'ana', 'titular_reauth', \
                     ?1, 'etag-1234', 1700000000, 1700000000)",
        )
        .bind(HASH_UM)
        .execute(pool)
        .await,
        "conta.tipo_desligado",
    );

    // Migração 111 habilitou `gemini`: inserção pessoal no esquema é aceita normalmente.
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, criada_por, desafio_tipo, \
          desafio_hash, etag, criada_em, atualizada_em) \
         VALUES ('ct_gemini_on_1', 'pessoal', 'ana', 'gemini', 'login_assinatura', 'Gem', 'dono', \
                 'indisponivel', 0, 'indisponivel', 'conectando', 'ana', 'titular_reauth', \
                 ?1, 'etag-1234', 1700000000, 1700000000)",
    )
    .bind(HASH_UM)
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM agentes_contas WHERE conta_id = 'ct_gemini_on_1'")
        .execute(pool)
        .await?;

    contem_erro(
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, criada_por, desafio_tipo, \
              desafio_hash, etag, criada_em, atualizada_em) \
             VALUES ('ct_apps_neg_1', 'pessoal', 'apps', 'claude', 'login_assinatura', 'Apps', 'dono', \
                     'indisponivel', 0, 'indisponivel', 'conectando', 'apps', 'titular_reauth', \
                     ?1, 'etag-1234', 1700000000, 1700000000)",
        )
        .bind(HASH_UM)
        .execute(pool)
        .await,
        "conta.dono_inelegivel",
    );

    contem_erro(
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, risco_aceito_por, risco_aceito_em, \
              risco_aviso_versao, criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
             VALUES ('ct_time_membro_1', 'time', NULL, 'claude', 'login_assinatura', 'Time', 'lista', \
                     'indisponivel', 0, 'indisponivel', 'conectando', 'ana', 1700000000, 'v1', \
                     'ana', 'admin_nivel3', ?1, 'etag-1234', 1700000000, 1700000000)",
        )
        .bind(HASH_UM)
        .execute(pool)
        .await,
        "conta.requer_administrador",
    );

    // Conta pessoal válida + projeção para agentes_cotas_estado + agentes_modelos_restricoes + ON DELETE CASCADE.
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, impressao_identidade, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_ana_ag_01', 'pessoal', 'ana', 'antigravity', 'login_assinatura', 'AG Ana', 'dono', \
                 'ativa', 0, 'ativa', 'vigente', ?1, \
                 'ana', 'titular_reauth', ?2, 'etag-1234', 1700000000, 1700000000, 1700000000)",
    )
    .bind(HASH_UM)
    .bind(HASH_DOIS)
    .execute(pool)
    .await?;

    // Cota de conta inexistente é barrada por trg_cotas_conta_registrada_ins.
    contem_erro(
        sqlx::query(
            "INSERT INTO agentes_cotas_estado \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, medido_em, atualizado_em) \
             VALUES ('pessoal', 'ana', 'antigravity', 'ct_inexistente', 'gemini', 1700000000, 1700000000)",
        )
        .execute(pool)
        .await,
        "cota.conta_inexistente",
    );

    // Inserção de cota para conta válida herda apelido/estado_conta via trg_cotas_nasce_como_a_conta.
    sqlx::query(
        "INSERT INTO agentes_cotas_estado \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, estado_conta, medido_em, atualizado_em) \
         VALUES ('pessoal', 'ana', 'antigravity', 'ct_ana_ag_01', 'claude_gpt', 'errado', 'indisponivel', 1700000000, 1700000000)",
    )
    .execute(pool)
    .await?;
    let (ap_cota, est_cota): (String, String) = sqlx::query_as(
        "SELECT apelido_conta, estado_conta FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_ag_01'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(ap_cota, "AG Ana");
    assert_eq!(est_cota, "ativa");

    // Divergir manualmente estado_conta em agentes_cotas_estado falha com cota.estado_divergente.
    contem_erro(
        sqlx::query(
            "UPDATE agentes_cotas_estado SET estado_conta = 'pausada' WHERE conta_id = 'ct_ana_ag_01'",
        )
        .execute(pool)
        .await,
        "cota.estado_divergente",
    );

    // Renomear e pausar na conta projeta automaticamente para agentes_cotas_estado.
    sqlx::query(
        "UPDATE agentes_contas SET apelido = 'AG Ana 2', pausada = 1, estado_conta = 'pausada', atualizada_em = 1700000010 WHERE conta_id = 'ct_ana_ag_01'",
    )
    .execute(pool)
    .await?;
    let (ap2, est2): (String, String) = sqlx::query_as(
        "SELECT apelido_conta, estado_conta FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_ag_01'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(ap2, "AG Ana 2");
    assert_eq!(est2, "pausada");

    // Restrição por modelo (EP12-05): credito_aparte (volta_em NULL) + limitado_modelo (volta_em NOT NULL).
    sqlx::query(
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
         VALUES ('pessoal', 'ana', 'antigravity', 'ct_ana_ag_01', 'claude_gpt', 'claude-opus-4-6-thinking', 'credito_aparte', NULL, 1700000010, 1700000010)",
    )
    .execute(pool)
    .await?;
    assert!(
        sqlx::query(
            "INSERT INTO agentes_modelos_restricoes \
             (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
             VALUES ('pessoal', 'ana', 'antigravity', 'ct_ana_ag_01', 'claude_gpt', 'gpt-oss-120b-medium', 'limitado_modelo', NULL, 1700000010, 1700000010)",
        )
        .execute(pool)
        .await
        .is_err(),
        "limitado_modelo sem volta_em deve falhar CHECK"
    );

    // Identidade cruzada (pessoal vs time) no mesmo provedor é recusada.
    contem_erro(
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, impressao_identidade, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
             VALUES ('ct_time_cruz_1', 'time', NULL, 'antigravity', 'login_assinatura', 'AG Time', 'lista', \
                     'indisponivel', 0, 'indisponivel', 'conectando', ?1, \
                     'admin', 1700000000, 'v1', \
                     'admin', 'admin_nivel3', ?2, 'etag-1234', 1700000000, 1700000000)",
        )
        .bind(HASH_UM)
        .bind(HASH_DOIS)
        .execute(pool)
        .await,
        "conta.identidade_em_outro_escopo",
    );

    // Remoção direta de conta vigente é recusada; em 2 fases limpa cotas (trg_ag_contas_limpa_cotas)
    // e limpa agentes_modelos_restricoes via ON DELETE CASCADE.
    contem_erro(
        sqlx::query("DELETE FROM agentes_contas WHERE conta_id = 'ct_ana_ag_01'")
            .execute(pool)
            .await,
        "conta.remocao_fora_de_ordem",
    );
    sqlx::query(
        "UPDATE agentes_contas SET ciclo = 'removendo', estado_tecnico = 'indisponivel', pausada = 0, estado_conta = 'indisponivel', atualizada_em = 1700000020 WHERE conta_id = 'ct_ana_ag_01'",
    )
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM agentes_contas WHERE conta_id = 'ct_ana_ag_01'")
        .execute(pool)
        .await?;
    let rest_cotas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_ana_ag_01'",
    )
    .fetch_one(pool)
    .await?;
    let rest_mod: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_modelos_restricoes WHERE conta_id = 'ct_ana_ag_01'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(rest_cotas, 0);
    assert_eq!(rest_mod, 0);

    // Auditoria append-only em eventos.db + CHECK de padrões secretos.
    let ev_pool = &conj.eventos.pool;
    sqlx::query(
        "INSERT INTO agentes_contas_auditoria \
         (pessoa, tipo_ator, acao, conta_id, provedor, resultado, detalhe, em) \
         VALUES ('ana', 'pessoa', 'conta_criada', 'ct_ana_ag_01', 'antigravity', 'ok', 'conta criada com sucesso', CAST(strftime('%s','now') AS INTEGER))",
    )
    .execute(ev_pool)
    .await?;
    contem_erro(
        sqlx::query("UPDATE agentes_contas_auditoria SET detalhe = 'adulterado' WHERE id = 1")
            .execute(ev_pool)
            .await,
        "auditoria_contas.append_only",
    );
    contem_erro(
        sqlx::query("DELETE FROM agentes_contas_auditoria WHERE id = 1")
            .execute(ev_pool)
            .await,
        "auditoria_contas.append_only",
    );
    assert!(
        sqlx::query(
            "INSERT INTO agentes_contas_auditoria \
             (pessoa, tipo_ator, acao, resultado, detalhe, em) \
             VALUES ('ana', 'pessoa', 'conta_criada', 'ok', 'vazou https://accounts.google.com/secret', 1700000000)",
        )
        .execute(ev_pool)
        .await
        .is_err(),
        "URL no detalhe da auditoria deve ser bloqueada por CHECK"
    );
    assert!(
        sqlx::query(
            "INSERT INTO agentes_contas_auditoria \
             (pessoa, tipo_ator, acao, resultado, detalhe, em) \
             VALUES ('ana', 'pessoa', 'conta_criada', 'ok', 'chave sk-ant123456', 1700000000)",
        )
        .execute(ev_pool)
        .await
        .is_err(),
        "chave sk-... no detalhe da auditoria deve ser bloqueada por CHECK"
    );

    conferir_integridade(&conj.nucleo.pool).await?;
    conferir_integridade(&conj.eventos.pool).await?;
    Ok(())
}

#[tokio::test]
async fn tc10_37_guarda_de_linhas_orfas_aborta_sem_apagar_nada() -> Res {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("nucleo-orfas.db");
    let db_str = db_path.to_str().ok_or("caminho inválido")?;

    // 1. Sobe até a v49 apenas.
    let ate_49: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 49)
        .collect();
    let b49 = abrir_banco_com_migracoes(db_str, 2, &ate_49).await?;
    inserir_pessoa(&b49.pool, "ana", "usuario", "completo", "ativa").await?;

    // Cria agentes_cotas_estado v1.4 pré-existente contendo 1 linha órfã (sem conta em agentes_contas).
    sqlx::raw_sql(
        "CREATE TABLE agentes_cotas_estado (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            escopo_conta TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
            dono_pessoa TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            provedor TEXT NOT NULL,
            conta_id TEXT NOT NULL,
            grupo_cota TEXT NOT NULL DEFAULT 'padrao',
            apelido_conta TEXT NOT NULL DEFAULT '',
            estado_conta TEXT NOT NULL DEFAULT 'ativa',
            estado_grupo TEXT NOT NULL DEFAULT 'livre',
            uso_5h_pct REAL NOT NULL DEFAULT 0.0,
            volta_5h_em INTEGER,
            uso_semanal_pct REAL NOT NULL DEFAULT 0.0,
            volta_semanal_em INTEGER,
            volta_efetiva_em INTEGER,
            ultimo_erro_codigo TEXT NOT NULL DEFAULT '',
            verificacao_reteste_em INTEGER,
            medido_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        INSERT INTO agentes_cotas_estado
            (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, medido_em, atualizado_em)
        VALUES ('pessoal', 'ana', 'claude', 'ct_orfa_legada', 'padrao', 1700000000, 1700000000);",
    )
    .execute(&b49.pool)
    .await?;
    b49.pool.close().await;

    // 2. Tentar aplicar a 050 deve abortar com `migracao.cotas_orfas`, listar a linha e NÃO apagar nada.
    let Err(err) = abrir_banco_com_migracoes(db_str, 2, MIGRACOES_NUCLEO).await else {
        return Err("050 deve abortar quando há linha órfã em agentes_cotas_estado".into());
    };
    assert!(
        err.mensagem.contains("migracao.cotas_orfas") && err.mensagem.contains("ct_orfa_legada"),
        "mensagem inesperada: {}",
        err.mensagem
    );

    // 3. Reabre sem migrar e confirma: user_version == 49 e linha órfã intacta.
    let conf = abrir_banco_com_migracoes(db_str, 2, &[]).await?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conf.pool)
        .await?;
    assert_eq!(uv, 49);
    let qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_orfa_legada'",
    )
    .fetch_one(&conf.pool)
    .await?;
    assert_eq!(qtd, 1, "guarda de órfãs nunca pode apagar linhas");
    Ok(())
}

#[tokio::test]
async fn ep12_05_upgrade_v14_para_v15_reconstrucao_c8_26_4_e_colunas_cotas() -> Res {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("nucleo-v14-v15.db");
    let db_str = db_path.to_str().ok_or("caminho inválido")?;

    let ate_49: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 49)
        .collect();
    let b49 = abrir_banco_com_migracoes(db_str, 2, &ate_49).await?;
    inserir_pessoa(&b49.pool, "ana", "usuario", "completo", "ativa").await?;

    // Simula banco pré-v1.5 com agenda_esperas_limite v1.4 (sem 'limitado_modelo' nem coluna modelo),
    // gatilho externo trg_auth_contas_rebaixamento_so_apps_agenda e agentes_cotas_estado v1.4.
    // `agenda_itens` usa o DDL oficial da 050 (como num banco v1.4 real) para passar na guarda de
    // forma da migração 120 que afrouxa o CHECK de `suspensa_por`.
    sqlx::raw_sql(
        "CREATE TABLE agenda_itens (
            id                      TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
            tipo                    TEXT NOT NULL CHECK (tipo IN (
                                        'rotina_agente',
                                        'agendado',
                                        'script',
                                        'app_timer',
                                        'gatilho_webhook'
                                    )),
            pessoa                  TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE RESTRICT,
            area_id                 TEXT REFERENCES areas(id) ON DELETE CASCADE,
            slug                    TEXT NOT NULL
                                    CHECK (length(slug) BETWEEN 1 AND 64 AND slug = lower(slug) AND instr(slug, '/') = 0 AND instr(slug, '..') = 0),
            nome                    TEXT NOT NULL CHECK (length(nome) BETWEEN 1 AND 80),
            descricao               TEXT NOT NULL DEFAULT '' CHECK (length(descricao) <= 500),
            rotina_so_id            INTEGER REFERENCES rotinas_so(id) ON DELETE CASCADE,
            agendado_id             INTEGER REFERENCES agendados(id) ON DELETE CASCADE,
            app_slug                TEXT CHECK (app_slug IS NULL OR (length(app_slug) BETWEEN 1 AND 32 AND app_slug = lower(app_slug))),
            no_id                   TEXT REFERENCES nos_usuarios_so(no_id) ON DELETE SET NULL,
            dono_motor              TEXT NOT NULL DEFAULT 'novo'
                                    CHECK (dono_motor IN ('novo', 'antigo', 'pausado')),
            ligada                  INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
            suspensa_por            TEXT NOT NULL DEFAULT ''
                                    CHECK (suspensa_por IN (
                                        '', 'conta_suspensa', 'conta_so_apps', 'manual',
                                        'erro_aprovacao', 'area_arquivada', 'sem_acesso_area'
                                    )),
            cron_expr               TEXT NOT NULL DEFAULT '',
            fuso                    TEXT NOT NULL DEFAULT 'UTC' CHECK (length(fuso) BETWEEN 1 AND 64),
            politica_misfire        TEXT NOT NULL DEFAULT 'pular'
                                    CHECK (politica_misfire IN ('pular', 'executar_uma_vez', 'falhar_e_avisar')),
            tolerancia_misfire_s    INTEGER NOT NULL DEFAULT 300 CHECK (tolerancia_misfire_s BETWEEN 30 AND 86400),
            concorrencia            TEXT NOT NULL DEFAULT 'pular_se_rodando'
                                    CHECK (concorrencia IN ('pular_se_rodando', 'enfileirar_um', 'cancelar_anterior')),
            teto_min                INTEGER NOT NULL DEFAULT 30 CHECK (teto_min BETWEEN 1 AND 240),
            politica_aviso          TEXT NOT NULL DEFAULT 'quando_precisar'
                                    CHECK (politica_aviso IN ('quando_precisar', 'sempre', 'so_erro')),
            autoridade              TEXT NOT NULL DEFAULT 'rotina'
                                    CHECK (autoridade IN ('rotina', 'app')),
            arquivo_md_rel          TEXT CHECK (
                                        arquivo_md_rel IS NULL OR (
                                            arquivo_md_rel != ''
                                            AND substr(arquivo_md_rel, 1, 1) != '/'
                                            AND instr(arquivo_md_rel, '..') = 0
                                            AND instr(arquivo_md_rel, '\\') = 0
                                        )
                                    ),
            arquivo_md_sha256       TEXT CHECK (arquivo_md_sha256 IS NULL OR length(arquivo_md_sha256) = 64),
            proxima_em              INTEGER,
            falhas_seguidas         INTEGER NOT NULL DEFAULT 0 CHECK (falhas_seguidas >= 0),
            etag                    TEXT NOT NULL DEFAULT '',
            criado_em               INTEGER NOT NULL,
            atualizado_em           INTEGER NOT NULL,
            UNIQUE (pessoa, tipo, slug),
            CHECK (tipo != 'app_timer' OR (app_slug IS NOT NULL AND teto_min <= 60)),
            CHECK (tipo != 'gatilho_webhook' OR autoridade = 'app'),
            CHECK (arquivo_md_rel IS NULL OR tipo = 'rotina_agente')
        );
        CREATE TABLE agenda_leases (
            item_id TEXT PRIMARY KEY REFERENCES agenda_itens(id) ON DELETE CASCADE,
            fencing_token INTEGER NOT NULL DEFAULT 0,
            estado TEXT NOT NULL DEFAULT 'livre',
            detentor_id TEXT NOT NULL DEFAULT '',
            execucao_id TEXT,
            adquirido_em INTEGER,
            heartbeat_em INTEGER,
            lease_expira_em INTEGER,
            disparo_enfileirado_em INTEGER,
            disparo_enfileirado_chave TEXT
        );
        CREATE TABLE agenda_esperas_no (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
            pessoa TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            no_id TEXT NOT NULL REFERENCES nos_usuarios_so(no_id) ON DELETE CASCADE,
            usuario_so_esperado TEXT NOT NULL,
            sessao_id TEXT,
            item_id TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
            motivo TEXT NOT NULL,
            fencing_token INTEGER NOT NULL DEFAULT 0,
            estado TEXT NOT NULL DEFAULT 'aguardando',
            criado_em INTEGER NOT NULL,
            expira_em INTEGER NOT NULL,
            acordada_em INTEGER,
            resolvida_em INTEGER
        );
        CREATE TABLE agentes_cotas_estado (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            escopo_conta TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
            dono_pessoa TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            provedor TEXT NOT NULL,
            conta_id TEXT NOT NULL,
            grupo_cota TEXT NOT NULL DEFAULT 'padrao',
            apelido_conta TEXT NOT NULL DEFAULT '',
            estado_conta TEXT NOT NULL DEFAULT 'ativa',
            estado_grupo TEXT NOT NULL DEFAULT 'livre',
            uso_5h_pct REAL NOT NULL DEFAULT 0.0,
            volta_5h_em INTEGER,
            uso_semanal_pct REAL NOT NULL DEFAULT 0.0,
            volta_semanal_em INTEGER,
            volta_efetiva_em INTEGER,
            ultimo_erro_codigo TEXT NOT NULL DEFAULT '',
            verificacao_reteste_em INTEGER,
            medido_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        CREATE TABLE agenda_esperas_limite (
            id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
            pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            sessao_id           TEXT,
            item_id             TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE,
            provedor            TEXT NOT NULL,
            conta_id            TEXT NOT NULL,
            grupo_cota          TEXT NOT NULL DEFAULT 'padrao',
            motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN ('limitado_5h', 'limitado_semanal', 'todos_grupos_limitados')),
            volta_em            INTEGER NOT NULL,
            retomar_em          INTEGER NOT NULL,
            tentativas          INTEGER NOT NULL DEFAULT 0,
            max_tentativas      INTEGER NOT NULL DEFAULT 5,
            fencing_token       INTEGER NOT NULL DEFAULT 0,
            estado              TEXT NOT NULL DEFAULT 'aguardando',
            ultimo_disparo_em   INTEGER,
            criado_em           INTEGER NOT NULL,
            atualizado_em       INTEGER NOT NULL,
            cancelado_em        INTEGER,
            CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
            CHECK (retomar_em >= volta_em + 120)
        );
        CREATE TRIGGER trg_auth_contas_rebaixamento_so_apps_agenda
        BEFORE UPDATE OF escopo_acesso ON auth_contas
        WHEN NEW.escopo_acesso = 'so_apps'
         AND (
             EXISTS (SELECT 1 FROM agenda_itens WHERE pessoa = NEW.pessoa AND ligada = 1 AND suspensa_por = '')
             OR EXISTS (SELECT 1 FROM agenda_leases l JOIN agenda_itens i ON i.id = l.item_id WHERE i.pessoa = NEW.pessoa AND l.estado = 'ativo')
             OR EXISTS (SELECT 1 FROM agenda_esperas_limite WHERE pessoa = NEW.pessoa AND estado IN ('aguardando', 'retomando'))
             OR EXISTS (SELECT 1 FROM agenda_esperas_no WHERE pessoa = NEW.pessoa AND estado = 'aguardando')
         )
        BEGIN
            SELECT RAISE(ABORT, 'conta.so_apps_agenda_ativa');
        END;
        INSERT INTO agenda_esperas_limite
            (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, criado_em, atualizado_em)
        VALUES
            ('esp_legada_01', 'ana', 'ses_leg_1', 'claude', 'ct_ana_1', 'padrao', 'limitado_5h', 1700001000, 1700001120, 1700000000, 1700000000);",
    )
    .execute(&b49.pool)
    .await?;
    b49.pool.close().await;

    // Aplica migração 050: deve reconstruir agenda_esperas_limite (C8-26.4) sem quebrar
    // trg_auth_contas_rebaixamento_so_apps_agenda, adicionar as 4 colunas em agentes_cotas_estado
    // e preservar esp_legada_01.
    // A lista oficial segue até a migração consolidada dos cadernos: um snapshot só (antes da
    // primeira pendente) e o banco termina na versão oficial corrente.
    let b50 = abrir_banco_com_migracoes(db_str, 2, MIGRACOES_NUCLEO).await?;
    assert_eq!(b50.snapshots.len(), 1);
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b50.pool)
        .await?;
    assert_eq!(uv, i64::from(VERSAO_ESQUEMA_NUCLEO));

    // Linha legada preservada com modelo = NULL.
    let (mot, modelo): (String, Option<String>) = sqlx::query_as(
        "SELECT motivo_limite, modelo FROM agenda_esperas_limite WHERE id = 'esp_legada_01'",
    )
    .fetch_one(&b50.pool)
    .await?;
    assert_eq!(mot, "limitado_5h");
    assert!(modelo.is_none());

    // Nova linha `limitado_modelo` aceita.
    sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, modelo, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esp_modelo_02', 'ana', 'ses_mod_2', 'antigravity', 'ct_ana_ag', 'claude_gpt', 'limitado_modelo', 'claude-sonnet-4-6', 1700002000, 1700002120, 1700000000, 1700000000)",
    )
    .execute(&b50.pool)
    .await?;

    // Gatilho externo preservado e funcional: rebaixar ana -> so_apps com espera ativa é bloqueado.
    contem_erro(
        sqlx::query("UPDATE auth_contas SET escopo_acesso = 'so_apps' WHERE pessoa = 'ana'")
            .execute(&b50.pool)
            .await,
        "conta.so_apps_agenda_ativa",
    );

    // As 4 colunas de reconciliação v1.5 existem em agentes_cotas_estado.
    let cols_rows = sqlx::raw_sql("PRAGMA table_info('agentes_cotas_estado')")
        .fetch_all(&b50.pool)
        .await?;
    let mut cols = BTreeSet::new();
    for r in cols_rows {
        cols.insert(r.try_get::<String, _>("name")?);
    }
    for esperada in [
        "fonte_ultima_marca",
        "marca_erro_em",
        "medido_5h_em",
        "medido_semanal_em",
    ] {
        assert!(
            cols.contains(esperada),
            "coluna v1.5 ausente em agentes_cotas_estado: {esperada}"
        );
    }

    // Reabrir na versão oficial + eventos é no-op limpo.
    let ev_path = tmp.path().join("eventos.db");
    let _ev =
        abrir_banco_com_migracoes(ev_path.to_str().ok_or("ev path")?, 2, MIGRACOES_EVENTOS).await?;
    let _ = HASH_ZERO;
    conferir_integridade(&b50.pool).await?;
    Ok(())
}

#[tokio::test]
async fn r2_m1_combinado_v14_e_orfas_aborta_sem_reconstruir_nada() -> Res {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("nucleo-m1-combinado.db");
    let db_str = db_path.to_str().ok_or("caminho inválido")?;

    let ate_49: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 49)
        .collect();
    let b49 = abrir_banco_com_migracoes(db_str, 2, &ate_49).await?;
    inserir_pessoa(&b49.pool, "ana", "usuario", "completo", "ativa").await?;

    // Cenário combinado `M1`: banco v49 contendo AMBOS:
    // (1) `agenda_esperas_limite` v1.4 (sem coluna `modelo` nem `'limitado_modelo'`); e
    // (2) 1 linha órfã em `agentes_cotas_estado` (`TC10-37`).
    sqlx::raw_sql(
        "CREATE TABLE agentes_cotas_estado (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            escopo_conta TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')),
            dono_pessoa TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            provedor TEXT NOT NULL,
            conta_id TEXT NOT NULL,
            grupo_cota TEXT NOT NULL DEFAULT 'padrao',
            apelido_conta TEXT NOT NULL DEFAULT '',
            estado_conta TEXT NOT NULL DEFAULT 'ativa',
            estado_grupo TEXT NOT NULL DEFAULT 'livre',
            uso_5h_pct REAL NOT NULL DEFAULT 0.0,
            volta_5h_em INTEGER,
            uso_semanal_pct REAL NOT NULL DEFAULT 0.0,
            volta_semanal_em INTEGER,
            volta_efetiva_em INTEGER,
            ultimo_erro_codigo TEXT NOT NULL DEFAULT '',
            verificacao_reteste_em INTEGER,
            medido_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        INSERT INTO agentes_cotas_estado
            (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, medido_em, atualizado_em)
        VALUES ('pessoal', 'ana', 'claude', 'ct_orfa_m1_comb', 'padrao', 1700000000, 1700000000);
        CREATE TABLE agenda_esperas_limite (
            id                  TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
            pessoa              TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE,
            sessao_id           TEXT,
            item_id             TEXT,
            provedor            TEXT NOT NULL,
            conta_id            TEXT NOT NULL,
            grupo_cota          TEXT NOT NULL DEFAULT 'padrao',
            motivo_limite       TEXT NOT NULL CHECK (motivo_limite IN ('limitado_5h', 'limitado_semanal', 'todos_grupos_limitados')),
            volta_em            INTEGER NOT NULL,
            retomar_em          INTEGER NOT NULL,
            tentativas          INTEGER NOT NULL DEFAULT 0,
            max_tentativas      INTEGER NOT NULL DEFAULT 5,
            fencing_token       INTEGER NOT NULL DEFAULT 0,
            estado              TEXT NOT NULL DEFAULT 'aguardando',
            ultimo_disparo_em   INTEGER,
            criado_em           INTEGER NOT NULL,
            atualizado_em       INTEGER NOT NULL,
            cancelado_em        INTEGER,
            CHECK (sessao_id IS NOT NULL OR item_id IS NOT NULL),
            CHECK (retomar_em >= volta_em + 120)
        );
        INSERT INTO agenda_esperas_limite
            (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, criado_em, atualizado_em)
        VALUES
            ('esp_m1_comb_01', 'ana', 'ses_m1_1', 'claude', 'ct_ana_1', 'padrao', 'limitado_5h', 1700001000, 1700001120, 1700000000, 1700000000);",
    )
    .execute(&b49.pool)
    .await?;
    b49.pool.close().await;

    // A migração 050 deve abortar ANTES de reconstruir `agenda_esperas_limite` (sem COMMIT parcial!).
    let Err(err) = abrir_banco_com_migracoes(db_str, 2, MIGRACOES_NUCLEO).await else {
        return Err("050 deveria abortar em cenário combinado v1.4 + órfãs".into());
    };
    assert!(
        err.mensagem.contains("migracao.cotas_orfas") && err.mensagem.contains("ct_orfa_m1_comb"),
        "erro inesperado: {}",
        err.mensagem
    );

    let conf = abrir_banco_com_migracoes(db_str, 2, &[]).await?;
    let uv: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conf.pool)
        .await?;
    assert_eq!(uv, 49, "user_version deve permanecer 49");

    // `agenda_esperas_limite` NÃO pode ter sido reconstruída (coluna `modelo` continua ausente!).
    let cols_esp: BTreeSet<String> = sqlx::raw_sql("PRAGMA table_info('agenda_esperas_limite')")
        .fetch_all(&conf.pool)
        .await?
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>("name").ok())
        .collect();
    assert!(
        !cols_esp.contains("modelo"),
        "M1: agenda_esperas_limite não pode ter sido reconstruída antes da guarda de órfãos!"
    );
    let qtd_orfa: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'ct_orfa_m1_comb'",
    )
    .fetch_one(&conf.pool)
    .await?;
    assert_eq!(qtd_orfa, 1);
    let qtd_esp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_esperas_limite WHERE id = 'esp_m1_comb_01'",
    )
    .fetch_one(&conf.pool)
    .await?;
    assert_eq!(qtd_esp, 1);
    Ok(())
}

#[tokio::test]
async fn x1_provedor_religar_segundo_ciclo_exige_novo_n3_e_desliga_cancela_aguardando_admin() -> Res
{
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let p = &conj.nucleo.pool;
    let agora = 1_765_000_000i64;

    inserir_pessoa(p, "adm@exemplo.com", "administrador", "completo", "ativa").await?;
    inserir_pessoa(p, "ana@exemplo.com", "usuario", "completo", "ativa").await?;
    inserir_no(p, "no-x1-ana", "ana@exemplo.com").await?;
    inserir_no(p, "no-x1-adm", "adm@exemplo.com").await?;

    // Ciclo 1: desliga provedor -> prova aprovada -> religa com N3 hash H1.
    sqlx::query(
        "INSERT INTO agentes_provedores_nos (no_id, provedor, estado, motivo, desligado_em, atualizado_em) \
         VALUES ('no-x1-ana', 'claude', 'desligado', 'isolamento_reprovado', ?1, ?1)",
    )
    .bind(agora)
    .execute(p)
    .await?;
    sqlx::query(
        "UPDATE agentes_provedores_nos SET prova_ok_em = ?1, atualizado_em = ?1 \
          WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .bind(agora + 5)
    .execute(p)
    .await?;
    let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    sqlx::query(
        "UPDATE agentes_provedores_nos \
            SET estado = 'ligado', motivo = '', liberado_por = 'adm@exemplo.com', \
                liberado_em = ?1, desafio_n3_hash = ?2, atualizado_em = ?1 \
          WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .bind(agora + 6)
    .bind(h1)
    .execute(p)
    .await?;

    // Cria conta do time + login pendente em `aguardando_administrador` em `no-x1-ana`.
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, ciclo, risco_aceito_por, risco_aceito_em, \
          risco_aviso_versao, criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_x1_time', 'time', NULL, 'claude', 'login_assinatura', 'Time X1', 'todos', \
                 'indisponivel', 0, 'indisponivel', 'vigente', 'adm@exemplo.com', ?1, 'risco-1', \
                 'adm@exemplo.com', 'admin_nivel3', ?2, 'etag_x1_0001', ?1, ?1, ?1)",
    )
    .bind(agora)
    .bind(h1)
    .execute(p)
    .await?;
    sqlx::query(
        "INSERT INTO agentes_contas_regras \
         (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES ('ana@exemplo.com', 'claude', 'propria_senao_time', 'adm@exemplo.com', ?1, ?2)",
    )
    .bind(h1)
    .bind(agora)
    .execute(p)
    .await?;
    sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, desafio_tipo, desafio_hash, criado_em, expira_em, atualizado_em) \
         VALUES ('lg_x1_aguard_adm', 'ct_x1_time', 'claude', 'no-x1-ana', 'materializar', '', \
                 'ana@exemplo.com', NULL, 'aguardando_administrador', 'titular_reauth', ?1, \
                 ?2, ?3, ?2)",
    )
    .bind(h1)
    .bind(agora + 8)
    .bind(agora + 908)
    .execute(p)
    .await?;

    // Ciclo 2: desliga novamente em `agora + 20`. Deve cancelar o login `aguardando_administrador`!
    sqlx::query(
        "UPDATE agentes_provedores_nos \
            SET estado = 'desligado', motivo = 'isolamento_reprovado', desligado_em = ?1, atualizado_em = ?1 \
          WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .bind(agora + 20)
    .execute(p)
    .await?;

    let (est_lg, mot_lg): (String, String) = sqlx::query_as(
        "SELECT estado, motivo_fim FROM agentes_contas_logins WHERE login_id = 'lg_x1_aguard_adm'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(
        est_lg, "cancelado",
        "X1: desligar provedor deve cancelar aguardando_administrador"
    );
    assert_eq!(mot_lg, "provedor_desligado");

    // Nova prova aprovada após desligamento do ciclo 2 (`agora + 25`).
    sqlx::query(
        "UPDATE agentes_provedores_nos SET prova_ok_em = ?1, atualizado_em = ?1 \
          WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .bind(agora + 25)
    .execute(p)
    .await?;

    // Tentativa 1 (ciclo 2): religar SEM atualizar `desafio_n3_hash`/`liberado_em` (reusando ciclo 1) -> ABORT!
    contem_erro(
        sqlx::query(
            "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', atualizado_em = ?1 \
              WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
        )
        .bind(agora + 26)
        .execute(p)
        .await,
        "provedor.liberacao_invalida",
    );

    // Tentativa 2 (ciclo 2): religar com `liberado_em > desligado_em` mas MESMO `desafio_n3_hash` -> ABORT!
    contem_erro(
        sqlx::query(
            "UPDATE agentes_provedores_nos \
                SET estado = 'ligado', motivo = '', liberado_em = ?1, atualizado_em = ?1 \
              WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
        )
        .bind(agora + 27)
        .execute(p)
        .await,
        "provedor.liberacao_invalida",
    );

    // Tentativa 3 (ciclo 2): novo hash H2 + `liberado_em > desligado_em` -> OK!
    let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    sqlx::query(
        "UPDATE agentes_provedores_nos \
            SET estado = 'ligado', motivo = '', liberado_por = 'adm@exemplo.com', \
                liberado_em = ?1, desafio_n3_hash = ?2, atualizado_em = ?1 \
          WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .bind(agora + 28)
    .bind(h2)
    .execute(p)
    .await?;

    let est_final: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-x1-ana' AND provedor = 'claude'",
    )
    .fetch_one(p)
    .await?;
    assert_eq!(est_final, "ligado");
    Ok(())
}

#[tokio::test]
async fn agentes_contas_auditoria_aceita_medicao_uso() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let pool = &bancos.eventos.pool;

    sqlx::query(
        "INSERT INTO agentes_contas_auditoria \
         (pessoa, tipo_ator, acao, conta_id, provedor, no_id, resultado, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind("sistema")
    .bind("sistema")
    .bind("medicao_uso")
    .bind("ct_medicao_1")
    .bind("claude")
    .bind("no-teste")
    .bind("ok")
    .bind("uso_5h_pct=12.5")
    .bind(1_765_900_000_i64)
    .execute(pool)
    .await?;

    let acao: String = sqlx::query_scalar(
        "SELECT acao FROM agentes_contas_auditoria WHERE conta_id = 'ct_medicao_1'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(acao, "medicao_uso");

    let Err(err) = sqlx::query(
        "INSERT INTO agentes_contas_auditoria \
         (pessoa, tipo_ator, acao, conta_id, provedor, no_id, resultado, detalhe, em) \
         VALUES ('sistema', 'sistema', 'invalida_xyz', 'ct_medicao_2', 'claude', 'no-teste', 'ok', 'uso_5h_pct=0', 1765900000)",
    )
    .execute(pool)
    .await
    else {
        return Err("acao fora da lista CHECK deve falhar".into());
    };
    assert!(err.to_string().contains("CHECK constraint"), "{err}");

    Ok(())
}
