#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z5 (fechamento da I-2), K4: `RepositorioC5::marcar_teste_cofre` sobre as migrações
//! oficiais (`abrir_conjunto_bancos`). Cofres semeados por SQL direto (o teste é da marcação,
//! não da criação).

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{ContextoAutorizacaoC5, EscopoAparelho};
use nucleo_arquivos_eventos::c5::repositorio::RepositorioC5;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const AGORA: i64 = 1_780_000_000;

fn ctx_membro() -> ContextoAutorizacaoC5 {
    let mut c = ContextoAutorizacaoC5::admin_valido(false);
    c.papel_conta = PapelConta::Membro;
    c
}

async fn semear_cofre(pool: &SqlitePool, id: &str, escopo: &str, dono: Option<&str>) {
    sqlx::query(
        "INSERT INTO cofres_externos \
            (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
             cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES (?1, ?1, 'local_hkdf', ?2, ?3, 100, NULL, 'nao_testado', '[]', 'leo', ?4, ?4, \
                 '\"etag-fixo\"')",
    )
    .bind(id)
    .bind(escopo)
    .bind(dono)
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
}

async fn ler(pool: &SqlitePool, id: &str) -> (String, Option<i64>, Option<String>, String) {
    sqlx::query_as(
        "SELECT estado, ultimo_teste_em, ultimo_erro_sanitizado, etag \
           FROM cofres_externos WHERE id = ?1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn z5_k4_marcar_teste_cofre_grava_estado_autoriza_e_audita() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC5::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    semear_cofre(&n, "cfr-ana", "pessoal", Some("ana")).await;
    semear_cofre(&n, "cfr-time", "time", None).await;

    let membro = ctx_membro();
    let admin = ContextoAutorizacaoC5::admin_valido(false);

    // Caminho feliz: titular marca o próprio cofre pessoal (ok, depois falha).
    repo.marcar_teste_cofre(&membro, "ana", "cfr-ana", true, AGORA + 1)
        .await
        .unwrap();
    let (estado, em, erro, etag) = ler(&n, "cfr-ana").await;
    assert_eq!(estado, "ativo");
    assert_eq!(em, Some(AGORA + 1));
    assert!(erro.is_none());
    assert_eq!(etag, "\"etag-fixo\"", "testar não troca o etag");

    repo.marcar_teste_cofre(&membro, "ana", "cfr-ana", false, AGORA + 2)
        .await
        .unwrap();
    let (estado, em, erro, _) = ler(&n, "cfr-ana").await;
    assert_eq!(estado, "erro");
    assert_eq!(em, Some(AGORA + 2));
    assert_eq!(erro.as_deref(), Some("Falha no teste do cofre."));

    // Administrador marca cofre do time (sem Nível 3: testar não é edição).
    repo.marcar_teste_cofre(&admin, "leo", "cfr-time", true, AGORA + 3)
        .await
        .unwrap();
    assert_eq!(ler(&n, "cfr-time").await.0, "ativo");

    // Permissão negada: outra pessoa no cofre pessoal; membro no cofre do time.
    let e = repo
        .marcar_teste_cofre(&membro, "bia", "cfr-ana", true, AGORA + 4)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    let e = repo
        .marcar_teste_cofre(&membro, "ana", "cfr-time", false, AGORA + 4)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    // Nada mudou com as recusas.
    assert_eq!(ler(&n, "cfr-ana").await.1, Some(AGORA + 2));
    assert_eq!(ler(&n, "cfr-time").await.0, "ativo");

    // Aparelho em leitura não muta.
    let mut leitura = ctx_membro();
    leitura.escopo_aparelho = EscopoAparelho::Leitura;
    let e = repo
        .marcar_teste_cofre(&leitura, "ana", "cfr-ana", true, AGORA + 5)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);

    // Entrada inválida e inexistente.
    let e = repo
        .marcar_teste_cofre(&membro, "ana", "  ", true, AGORA + 6)
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
    let e = repo
        .marcar_teste_cofre(&membro, "ana", "cfr-nao-existe", true, AGORA + 6)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404);

    // Auditoria: três marcações aceitas, sem segredo, resultado = estado gravado.
    let linhas: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT alvo, resultado, detalhes_json FROM auditoria_c5 \
          WHERE categoria = 'cofre' AND acao = 'testar' ORDER BY id",
    )
    .fetch_all(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(linhas.len(), 3);
    assert_eq!(linhas[0].0, "cfr-ana");
    assert_eq!(linhas[0].1, "ativo");
    assert_eq!(linhas[1].1, "erro");
    assert_eq!(linhas[2].0, "cfr-time");
    assert!(linhas.iter().all(|l| l.2.contains("escopo")));
}
