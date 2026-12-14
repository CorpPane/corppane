#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z5 (fechamento da I-2), D5: `RepositorioC3::podar_desafios_e_convites_vencidos` sobre
//! as migrações oficiais (`abrir_conjunto_bancos`). Agora = T0 + 40 dias. Semeia desafios e
//! convites velhos, recentes e referenciados por SQL direto (o mesmo roteiro provado no sqlite3).
//! Esperado: some 1 convite (velho e livre) e 3 desafios (velho expirado, velho ainda `aberto` e o
//! do convite podado); ficam o convite preso a `ajudante_operacoes` (RESTRICT), o convite
//! recente, o desafio recente (< 24 h), o do convite recente e o citado pelo ajudante.

use nucleo_equipe::c3::repositorio::RepositorioC3;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const AGORA: i64 = 1_800_000_000 + 40 * 86_400;

const SEMENTE: &[&str] = &[
    r#"INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) VALUES ('leo','leo@exemplo.local','leo','administrador','completo','ativa','local','$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng',1800000000,1800000000)"#,
    r#"INSERT INTO auth_desafios (id, tipo, criado_em, expira_em, estado) VALUES ('d-velho-livre-00000000000000000001','pre_2fa_primeira_entrada',1800000000,1800000060,'expirado')"#,
    r#"INSERT INTO auth_desafios (id, tipo, criado_em, expira_em, estado) VALUES ('d-velho-aberto-0000000000000000001','pre_2fa_primeira_entrada',1800000000,1800000060,'aberto')"#,
    r#"INSERT INTO auth_desafios (id, tipo, criado_em, expira_em, estado) VALUES ('d-recente-000000000000000000000001','pre_2fa_primeira_entrada',1803455900,1803455950,'expirado')"#,
    r#"INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, criado_em, expira_em, estado, consumido_em) VALUES ('d-convite-vivo-0000000000000000001','admin_nivel3','leo','convite_criar','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1803455000,1803455100,'consumido',1803455010)"#,
    r#"INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, criado_em, expira_em, estado, consumido_em) VALUES ('d-convite-velho-000000000000000001','admin_nivel3','leo','convite_criar','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1800000000,1800000100,'consumido',1800000010)"#,
    r#"INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, criado_em, expira_em, estado, consumido_em) VALUES ('d-ajudante-00000000000000000000001','admin_nivel3','leo','usuario_criar','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1800000000,1800000100,'consumido',1800000010)"#,
    r#"INSERT INTO auth_convites (id, tipo, email, nome_sugerido, papel, token_hash, desafio_n3_id, desafio_n3_hash, criado_por, criado_em, expira_em) VALUES ('c-velho-livre','convite_pessoa','a@x.com','A','usuario','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','d-convite-velho-000000000000000001','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','leo',1800000000,1800086400)"#,
    r#"INSERT INTO auth_convites (id, tipo, email, nome_sugerido, papel, token_hash, desafio_n3_id, desafio_n3_hash, criado_por, criado_em, expira_em, aceito_em) VALUES ('c-velho-ajudante','convite_pessoa','b@x.com','B','usuario','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',NULL,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','leo',1800000000,1800086400,1800001000)"#,
    r#"INSERT INTO auth_convites (id, tipo, email, nome_sugerido, papel, token_hash, desafio_n3_id, desafio_n3_hash, criado_por, criado_em, expira_em) VALUES ('c-recente','convite_pessoa','c@x.com','C','usuario','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','d-convite-vivo-0000000000000000001','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','leo',1803455000,1803541400)"#,
    r#"INSERT INTO ajudante_operacoes (id_operacao, origem_autorizacao, convite_id, acao, solicitante_pessoa, desafio_n3_id, desafio_n3_hash, alvo, criado_em) VALUES ('op-convite-0000000001','convite','c-velho-ajudante','usuario_criar','leo','d-ajudante-00000000000000000000001','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','b',1800001000)"#,
];

async fn ids(pool: &SqlitePool, tabela: &str) -> Vec<String> {
    sqlx::query_scalar(&format!("SELECT id FROM {tabela} ORDER BY id"))
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn z5_d5_poda_respeita_prazos_referencias_e_lote() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC3::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    for sql in SEMENTE {
        sqlx::query(sql).execute(&n).await.unwrap();
    }

    // Entrada inválida e lote zero: nada muda.
    assert_eq!(
        repo.podar_desafios_e_convites_vencidos(-1, 10)
            .await
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        repo.podar_desafios_e_convites_vencidos(AGORA, 0)
            .await
            .unwrap(),
        0
    );

    // Lote 2: o convite velho e livre primeiro, depois 1 desafio.
    assert_eq!(
        repo.podar_desafios_e_convites_vencidos(AGORA, 2)
            .await
            .unwrap(),
        2
    );
    // O resto em seguida; depois, nada.
    assert_eq!(
        repo.podar_desafios_e_convites_vencidos(AGORA, 100)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        repo.podar_desafios_e_convites_vencidos(AGORA, 100)
            .await
            .unwrap(),
        0
    );

    assert_eq!(
        ids(&n, "auth_convites").await,
        vec!["c-recente".to_owned(), "c-velho-ajudante".to_owned()]
    );
    assert_eq!(
        ids(&n, "auth_desafios").await,
        vec![
            "d-ajudante-00000000000000000000001".to_owned(),
            "d-convite-vivo-0000000000000000001".to_owned(),
            "d-recente-000000000000000000000001".to_owned(),
        ]
    );
    let fk: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&n)
        .await
        .unwrap();
    assert!(fk.is_empty());
}
