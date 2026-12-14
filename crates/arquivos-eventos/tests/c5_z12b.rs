#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z12b (C5), item 6, sobre as migrações oficiais (`abrir_conjunto_bancos`): sessões de
//! upload semeadas por SQL direto (o teste é da conclusão, não da reserva).
//!
//! - `concluir_upload_cas_sem_evento` de `arquivo_area` conclui SEM `arquivo.alterado` no outbox
//!   e guarda a decisão de colocação em `arquivo_local_id`;
//! - `ler_colocacao_upload` devolve a decisão (titular errado: `404`);
//! - `publicar_upload_colocado` publica o evento uma vez só (repetição: `false`), com o caminho
//!   final, e marca `colocacao:feita`;
//! - a variante antiga continua pondo o evento no CAS e não grava marca.

use nucleo_arquivos_eventos::c5::arquivos_e_previas::AcaoConclusaoUpload;
use nucleo_arquivos_eventos::c5::repositorio::{ColocacaoUploadPersistida, RepositorioC5};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::Value;
use sqlx::SqlitePool;
use tempfile::TempDir;

const AGORA: i64 = 1_780_000_000;
const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HASH_SENHA: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";

async fn semear_base(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
             senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', ?1, ?2, ?2)",
    )
    .bind(HASH_SENHA)
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('docs', 'Docs', 'areas/docs', ?1, ?1)",
    )
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
}

async fn semear_upload(pool: &SqlitePool, id: &str, destino: &str, politica: &str) {
    let (area, caminho) = if destino == "arquivo_area" {
        (Some("docs"), Some(format!("pasta/{id}.txt")))
    } else {
        (None, None)
    };
    sqlx::query(
        "INSERT INTO uploads_sessoes ( \
             upload_id, pessoa, aparelho_id, destino, area_id, caminho_rel, mime, tamanho_bytes, \
             offset_bytes, sha256_cliente, politica_conflito, estado, criado_em, expira_em, \
             ultimo_patch_em \
         ) VALUES (?1, 'ana', NULL, ?2, ?3, ?4, 'text/plain', 10, 10, NULL, ?5, 'aberta', ?6, ?7, ?6)",
    )
    .bind(id)
    .bind(destino)
    .bind(area)
    .bind(caminho)
    .bind(politica)
    .bind(AGORA)
    .bind(AGORA + 3_600)
    .execute(pool)
    .await
    .unwrap();
}

async fn eventos_alterado(pool: &SqlitePool) -> Vec<Value> {
    let linhas: Vec<String> = sqlx::query_scalar(
        "SELECT envelope_json FROM eventos_outbox WHERE nome = 'arquivo.alterado' ORDER BY seq_global",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    linhas
        .iter()
        .map(|j| serde_json::from_str(j).unwrap())
        .collect()
}

async fn marca(pool: &SqlitePool, id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT arquivo_local_id FROM uploads_sessoes WHERE upload_id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn z12b_6_conclusao_sem_evento_guarda_colocacao_e_publica_uma_vez() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC5::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    semear_base(&n).await;
    semear_upload(&n, "up-area-1", "arquivo_area", "manter_ambos").await;

    // Destino já existe + manter_ambos: a decisão é ManterAmbosComSufixo e nada vai ao outbox.
    let res = repo
        .concluir_upload_cas_sem_evento("up-area-1", "ana", None, SHA, true, AGORA + 5, &[])
        .await
        .unwrap();
    assert_eq!(res.acao, AcaoConclusaoUpload::ManterAmbosComSufixo);
    assert!(eventos_alterado(&n).await.is_empty());
    assert_eq!(
        marca(&n, "up-area-1").await.as_deref(),
        Some("colocacao:manter_ambos")
    );

    // A repetição lê a decisão; outro titular não vê a sessão.
    assert_eq!(
        repo.ler_colocacao_upload("up-area-1", "ana", None)
            .await
            .unwrap(),
        Some(ColocacaoUploadPersistida::Pendente(
            AcaoConclusaoUpload::ManterAmbosComSufixo
        ))
    );
    assert_eq!(
        repo.ler_colocacao_upload("up-area-1", "bia", None)
            .await
            .unwrap_err()
            .status,
        404
    );

    // Caminho final com travas de C5-05.2.
    assert!(
        repo.publicar_upload_colocado("up-area-1", "ana", None, Some("../fora.txt"), AGORA + 6)
            .await
            .is_err()
    );
    assert!(eventos_alterado(&n).await.is_empty());

    // Publica uma vez, com o caminho final; a repetição não duplica.
    assert!(
        repo.publicar_upload_colocado(
            "up-area-1",
            "ana",
            None,
            Some("pasta/up-area-1 (2).txt"),
            AGORA + 6
        )
        .await
        .unwrap()
    );
    assert!(
        !repo
            .publicar_upload_colocado("up-area-1", "ana", None, None, AGORA + 7)
            .await
            .unwrap()
    );
    let ev = eventos_alterado(&n).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["area"], "docs");
    assert_eq!(ev[0]["caminho"], "pasta/up-area-1 (2).txt");
    assert_eq!(ev[0]["acao"], "upload");
    assert_eq!(
        repo.ler_colocacao_upload("up-area-1", "ana", None)
            .await
            .unwrap(),
        Some(ColocacaoUploadPersistida::Feita)
    );
}

#[tokio::test]
async fn z12b_6_publicar_recusa_sessao_aberta_ou_de_outro_destino_e_antiga_segue_igual() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC5::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    semear_base(&n).await;
    semear_upload(&n, "up-aberta", "arquivo_area", "falhar").await;
    semear_upload(&n, "up-anexo", "anexo", "falhar").await;
    semear_upload(&n, "up-antiga", "arquivo_area", "falhar").await;

    // Ainda aberta: 409.
    assert_eq!(
        repo.publicar_upload_colocado("up-aberta", "ana", None, None, AGORA + 1)
            .await
            .unwrap_err()
            .status,
        409
    );
    // Anexo concluído sem evento: nada a ler, e publicar recusa.
    repo.concluir_upload_cas_sem_evento("up-anexo", "ana", None, SHA, false, AGORA + 2, &[])
        .await
        .unwrap();
    assert_eq!(marca(&n, "up-anexo").await, None);
    assert_eq!(
        repo.ler_colocacao_upload("up-anexo", "ana", None)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        repo.publicar_upload_colocado("up-anexo", "ana", None, None, AGORA + 3)
            .await
            .unwrap_err()
            .status,
        409
    );
    // Outro titular: 404 (sem oráculo).
    assert_eq!(
        repo.publicar_upload_colocado("up-aberta", "bia", None, None, AGORA + 3)
            .await
            .unwrap_err()
            .status,
        404
    );

    // Variante antiga: evento no CAS, sem marca.
    let res = repo
        .concluir_upload_cas("up-antiga", "ana", None, SHA, false, AGORA + 4, &[])
        .await
        .unwrap();
    assert_eq!(res.acao, AcaoConclusaoUpload::GravarNovo);
    assert_eq!(marca(&n, "up-antiga").await, None);
    let ev = eventos_alterado(&n).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["caminho"], "pasta/up-antiga.txt");
}
