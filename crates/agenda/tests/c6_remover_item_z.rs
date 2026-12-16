#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z5 (fechamento da I-2), R4: `RepositorioC6::remover_item` sobre as migrações oficiais
//! (`abrir_conjunto_bancos`). Item, lease ativo e execuções semeados por SQL direto; a remoção
//! tem que levar tudo junto (os gatilhos que barram apagar lease só valem com o item vivo),
//! deixar o outro item intacto e auditar sem segredo.

use nucleo_agenda::c6::repositorio::RepositorioC6;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const T0: i64 = 1_800_000_000;
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";

async fn semear(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
            senha_hash, usuario_so, uid_so, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.local', 'ana', 'usuario', 'completo', 'ativa', 'local', \
            ?1, NULL, NULL, ?2, ?2)",
    )
    .bind(HASH_SENHA_TESTE)
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
    for sql in [
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES ('item-z5-0001', 'agendado', 'ana', 'lembrete', 'Lembrete', '0 9 * * *', ?1, ?1)",
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES ('item-z5-0002', 'agendado', 'ana', 'outro', 'Outro', '0 9 * * *', ?1, ?1)",
        "INSERT INTO agenda_leases (item_id, fencing_token, estado, detentor_id, execucao_id, \
            adquirido_em, heartbeat_em, lease_expira_em) \
         VALUES ('item-z5-0001', 3, 'ativo', 'motor-1', 'exec-z5-0001', ?1, ?1, ?1 + 600)",
        "INSERT INTO agenda_execucoes_hist (id, item_id, chave_disparo, fencing_token, \
            origem_disparo, estado, inicio_em) \
         VALUES ('exec-z5-0001', 'item-z5-0001', 'cron:1800000000', 3, 'cron', 'rodando', ?1)",
        "INSERT INTO agenda_execucoes_hist (id, item_id, chave_disparo, fencing_token, \
            origem_disparo, estado, inicio_em, fim_em) \
         VALUES ('exec-z5-0000', 'item-z5-0001', 'cron:1799990000', 2, 'cron', 'ok', \
            ?1 - 10000, ?1 - 9990)",
        "INSERT INTO agenda_execucoes_hist (id, item_id, chave_disparo, fencing_token, \
            origem_disparo, estado, inicio_em, fim_em) \
         VALUES ('exec-z5-0002', 'item-z5-0002', 'cron:1799990000', 1, 'cron', 'ok', \
            ?1 - 10000, ?1 - 9990)",
    ] {
        sqlx::query(sql).bind(T0).execute(pool).await.unwrap();
    }
}

async fn contar(pool: &SqlitePool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn z5_r4_remover_item_cascateia_e_audita() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC6::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    semear(&n).await;

    // Com o item vivo, o esquema barra apagar o lease direto (prova de que a cascata é o caminho).
    assert!(
        sqlx::query("DELETE FROM agenda_leases WHERE item_id = 'item-z5-0001'")
            .execute(&n)
            .await
            .is_err()
    );

    // Caminho feliz.
    assert!(
        repo.remover_item("item-z5-0001", None, "ana", T0 + 5)
            .await
            .unwrap()
    );
    assert_eq!(
        contar(
            &n,
            "SELECT COUNT(*) FROM agenda_itens WHERE id = 'item-z5-0001'"
        )
        .await,
        0
    );
    assert_eq!(
        contar(
            &n,
            "SELECT COUNT(*) FROM agenda_leases WHERE item_id = 'item-z5-0001'"
        )
        .await,
        0
    );
    assert_eq!(
        contar(
            &n,
            "SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = 'item-z5-0001'"
        )
        .await,
        0
    );
    // O outro item e a execução dele ficam.
    assert!(repo.obter_item("item-z5-0002").await.unwrap().is_some());
    assert_eq!(
        contar(
            &n,
            "SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = 'item-z5-0002'"
        )
        .await,
        1
    );
    let fk: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&n)
        .await
        .unwrap();
    assert!(fk.is_empty());

    // Segunda vez (e inexistente): `false`, sem erro.
    assert!(
        !repo
            .remover_item("item-z5-0001", None, "ana", T0 + 6)
            .await
            .unwrap()
    );
    // CAS condicional por etag (BF-16): etag divergente devolve 409 sem apagar.
    let err_etag = repo
        .remover_item("item-z5-0002", Some("etag-desatualizada"), "ana", T0 + 6)
        .await
        .unwrap_err();
    assert_eq!(err_etag.status_http, 409);
    assert_eq!(err_etag.codigo, "agenda.etag_divergente");
    assert!(repo.obter_item("item-z5-0002").await.unwrap().is_some());

    // Entrada inválida.
    assert_eq!(
        repo.remover_item("curto", None, "ana", T0 + 6)
            .await
            .unwrap_err()
            .status_http,
        400
    );
    assert_eq!(
        repo.remover_item("item-z5-0002", None, "ana", -1)
            .await
            .unwrap_err()
            .status_http,
        400
    );
    assert!(repo.obter_item("item-z5-0002").await.unwrap().is_some());

    // Auditoria: uma entrada, com a execução que estava rodando contada e timestamp em ms (BF-10).
    let aud = repo.listar_auditoria(50).await.unwrap();
    let removidos: Vec<_> = aud
        .iter()
        .filter(|r| r.acao == "agenda.item_removido")
        .collect();
    assert_eq!(removidos.len(), 1);
    assert_eq!(removidos[0].email, "ana");
    assert_eq!(removidos[0].alvo, "item-z5-0001");
    assert_eq!(removidos[0].em, (T0 + 5) * 1_000);
    assert!(removidos[0].detalhe.contains("\"execucoes_rodando\":1"));
}
