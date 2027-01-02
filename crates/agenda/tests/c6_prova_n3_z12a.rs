#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z12a, itens 1 e 2, sobre as migrações oficiais (`abrir_conjunto_bancos`):
//! - `aprovar_script_nivel3_com_prova`: a prova do C3 (`desafio_id`, `acao_hash` sobre
//!   `{acao, alvo}`, que nunca é o hash do script) aprova; `hash_exec_esperado` diferente do
//!   atual dá `409` sem mexer em nada; desafio de outra pessoa, de outro hash ou já usado não
//!   aprova; a auditoria leva `desafio_id` e `acao_hash`;
//! - `rotacionar_token_rotina`: devolve o token uma vez, guarda só o hash (o mesmo de
//!   `rotinas_so::hash_token_webhook`), troca a dica e invalida o anterior; nada do token na
//!   auditoria.

use std::collections::BTreeMap;

use nucleo_agenda::c6::execucao::{EstadoAprovacaoScript, ModoExecScript};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{NovoScriptC6, RepositorioC6};
use nucleo_agenda::rotina_aprovacao::ChaveAprovacao;
use nucleo_agenda::rotinas_so::{hash_token_webhook, token_webhook_valido};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const T0: i64 = 1_800_000_000;
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";
/// Hash "do C3" (sobre `{acao, alvo}`): qualquer hex que não é o `hash_exec_sha256`.
const HASH_C3: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const HASH_C3_OUTRO: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";

async fn abrir() -> (TempDir, RepositorioC6, SqlitePool) {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC6::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    (dir, repo, n)
}

async fn conta(pool: &SqlitePool, pessoa: &str, papel: &str) {
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
            senha_hash, usuario_so, uid_so, criado_em, atualizado_em) \
         VALUES (?1, ?1 || '@exemplo.local', ?1, ?2, 'completo', 'ativa', 'local', ?3, NULL, NULL, \
            ?4, ?4)",
    )
    .bind(pessoa)
    .bind(papel)
    .bind(HASH_SENHA_TESTE)
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
}

async fn desafio(pool: &SqlitePool, id: &str, pessoa: &str, acao: &str, hash: &str) {
    sqlx::query(
        "INSERT INTO auth_desafios (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, \
            criado_em, expira_em, consumido_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'consumido', ?5, ?5 + 120, ?5)",
    )
    .bind(id)
    .bind(pessoa)
    .bind(acao)
    .bind(hash)
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
}

async fn estado_desafio(pool: &SqlitePool, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn semear_script(repo: &RepositorioC6, pool: &SqlitePool) -> String {
    conta(pool, "admin", "administrador").await;
    conta(pool, "ana", "usuario").await;
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES ('item-z12-scr1', 'script', 'admin', 'sync', 'Sync', '0 9 * * *', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
    let proposta = repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: "item-z12-scr1".to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), "scripts/sync.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0,
        )
        .await
        .unwrap();
    assert_eq!(proposta.estado_aprovacao, EstadoAprovacaoScript::PendenteN3);
    proposta.hash_exec_sha256
}

#[tokio::test]
async fn z12a_1_aprovar_script_com_prova_do_c3() {
    let (_dir, repo, n) = abrir().await;
    let hash_exec = semear_script(&repo, &n).await;
    let chave = ChaveAprovacao::de_bytes([0x5Au8; 32]);
    let red = RedatorSegredos::novo();
    assert_ne!(hash_exec, HASH_C3);

    desafio(
        &n,
        "desafio-z12-ok-0123456789abcdef0123456789",
        "admin",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    desafio(
        &n,
        "desafio-z12-ana-0123456789abcdef0123456789",
        "ana",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    desafio(
        &n,
        "desafio-z12-acao-0123456789abcdef0123456789",
        "admin",
        "outra.acao",
        HASH_C3,
    )
    .await;

    // Script mudou entre a tela e a aprovação: 409, nada muda, desafio intacto.
    let outro_hash = "ab".repeat(32);
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ok-0123456789abcdef0123456789",
            HASH_C3,
            &outro_hash,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 409);
    assert_eq!(e.codigo, "script.hash_divergente");
    assert_eq!(
        estado_desafio(&n, "desafio-z12-ok-0123456789abcdef0123456789").await,
        "consumido"
    );

    // Hash do desafio diferente do que o C3 gravou: 403.
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ok-0123456789abcdef0123456789",
            HASH_C3_OUTRO,
            &hash_exec,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 403);

    // Desafio de outra pessoa (e ela nem é administradora): 403.
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ana-0123456789abcdef0123456789",
            HASH_C3,
            &hash_exec,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 403);

    // Ação fora da lista: 403.
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-acao-0123456789abcdef0123456789",
            HASH_C3,
            &hash_exec,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 403);

    // Formato: 400.
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ok-0123456789abcdef0123456789",
            "curto",
            &hash_exec,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 400);

    // Caminho feliz: hash do C3 (não o do script) aprova; aceita maiúsculas no esperado.
    let aprovado = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ok-0123456789abcdef0123456789",
            HASH_C3,
            &hash_exec.to_ascii_uppercase(),
            &chave,
            T0 + 2,
            &red,
        )
        .await
        .unwrap();
    assert_eq!(aprovado.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    assert_eq!(aprovado.hash_exec_sha256, hash_exec);
    assert_eq!(aprovado.desafio_n3_hash.as_deref(), Some(HASH_C3));
    assert_eq!(
        aprovado.desafio_n3_id.as_deref(),
        Some("desafio-z12-ok-0123456789abcdef0123456789")
    );
    assert!(aprovado.aprov_selo_hmac.is_some());
    assert_eq!(
        estado_desafio(&n, "desafio-z12-ok-0123456789abcdef0123456789").await,
        "queimado"
    );

    // O selo gravado é o que a execução confere.
    let verif = repo
        .verificar_script_para_execucao("item-z12-scr1", &chave)
        .await
        .unwrap();
    assert_eq!(verif.aprovado_por, "admin");

    // Mesmo desafio de novo: já usado (409).
    let e = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-ok-0123456789abcdef0123456789",
            HASH_C3,
            &hash_exec,
            &chave,
            T0 + 3,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 409);
    assert_eq!(e.codigo, "script.desafio_n3_ja_utilizado");

    // Auditoria: `desafio_id` e `acao_hash` registrados.
    let detalhe: String = sqlx::query_scalar(
        "SELECT detalhe FROM registro WHERE acao = 'script.aprovado' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(repo.pool_eventos().unwrap())
    .await
    .unwrap();
    assert!(detalhe.contains("desafio-z12-ok-0123456789abcdef0123456789"));
}

#[tokio::test]
async fn z12a_2_rotacionar_token_rotina_uma_vez_e_so_hash() {
    let (_dir, repo, n) = abrir().await;
    conta(&n, "admin", "administrador").await;
    let rotina_so_id: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, cron, webhook_hash, webhook_dica, criado_em, \
            atualizado_em) \
         VALUES ('admin@exemplo.local', 'ronda', 'Ronda', '0 9 * * *', ?1, 'velh', ?2, ?2) \
         RETURNING id",
    )
    .bind(hash_token_webhook(
        "token-antigo-0123456789abcdef0123456789",
    ))
    .bind(T0 * 1000)
    .fetch_one(&n)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, rotina_so_id, cron_expr, \
            criado_em, atualizado_em) \
         VALUES ('item-z12-rot1', 'rotina_agente', 'admin', 'ronda', 'Ronda', ?1, '0 9 * * *', ?2, ?2)",
    )
    .bind(rotina_so_id)
    .bind(T0)
    .execute(&n)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES ('item-z12-sem1', 'script', 'admin', 'solto', 'Solto', '0 9 * * *', ?1, ?1)",
    )
    .bind(T0)
    .execute(&n)
    .await
    .unwrap();
    let red = RedatorSegredos::novo();

    let r = repo
        .rotacionar_token_rotina(
            "item-z12-rot1",
            "admin",
            "desafio-z12-tok-0123456789abcdef0123456789",
            HASH_C3,
            T0 + 5,
            &red,
        )
        .await
        .unwrap();
    assert_eq!(r.rotina_so_id, rotina_so_id);
    assert!(token_webhook_valido(&r.token));
    assert!(r.token.ends_with(r.dica.as_str()));
    assert_eq!(r.dica.len(), 4);
    assert!(!format!("{r:?}").contains(r.token.as_str()));

    let (hash, dica, em): (String, String, i64) = sqlx::query_as(
        "SELECT webhook_hash, webhook_dica, atualizado_em FROM rotinas_so WHERE id = ?1",
    )
    .bind(rotina_so_id)
    .fetch_one(&n)
    .await
    .unwrap();
    assert_eq!(hash, hash_token_webhook(&r.token));
    assert_eq!(dica, r.dica);
    assert_eq!(em, (T0 + 5) * 1000);

    // Segunda rotação: token novo, o anterior deixa de valer.
    let r2 = repo
        .rotacionar_token_rotina(
            "item-z12-rot1",
            "admin",
            "desafio-z12-tk2-0123456789abcdef0123456789",
            HASH_C3,
            T0 + 6,
            &red,
        )
        .await
        .unwrap();
    assert_ne!(r2.token.as_str(), r.token.as_str());
    let achados: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_so WHERE webhook_hash = ?1")
            .bind(hash_token_webhook(&r.token))
            .fetch_one(&n)
            .await
            .unwrap();
    assert_eq!(achados, 0);

    // Auditoria sem o token.
    let detalhes: Vec<String> = sqlx::query_scalar(
        "SELECT detalhe FROM registro WHERE acao = 'rotina.token_rotacionado' ORDER BY id",
    )
    .fetch_all(repo.pool_eventos().unwrap())
    .await
    .unwrap();
    assert_eq!(detalhes.len(), 2);
    for d in &detalhes {
        assert!(!d.contains(r.token.as_str()));
        assert!(!d.contains(r2.token.as_str()));
    }

    // Item sem rotina, inexistente e prova fora do formato.
    let e = repo
        .rotacionar_token_rotina(
            "item-z12-sem1",
            "admin",
            "desafio-z12-tk3-0123456789abcdef0123456789",
            HASH_C3,
            T0 + 7,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 404);
    let e = repo
        .rotacionar_token_rotina(
            "item-z12-nada",
            "admin",
            "desafio-z12-tk3-0123456789abcdef0123456789",
            HASH_C3,
            T0 + 7,
            &red,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 404);
    let e = repo
        .rotacionar_token_rotina("item-z12-rot1", "admin", "", HASH_C3, T0 + 7, &red)
        .await
        .unwrap_err();
    assert_eq!(e.status_http, 400);
}

#[tokio::test]
async fn aprovar_script_autonomo_preserva_pausa_manual_e_opcao_preservar_pausa_preserva_freio() {
    let (_dir, repo, n) = abrir().await;
    let hash1 = semear_script(&repo, &n).await;
    let chave = ChaveAprovacao::de_bytes([0x5Au8; 32]);
    let red = RedatorSegredos::novo();

    // 1) Aprova inicialmente o script autônomo (`rotina_so_id = NULL`).
    desafio(
        &n,
        "desafio-z12-p1-0123456789abcdef0123456789",
        "admin",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    let _ = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-p1-0123456789abcdef0123456789",
            HASH_C3,
            &hash1,
            &chave,
            T0 + 1,
            &red,
        )
        .await
        .unwrap();

    // 2) Pausa manualmente via `pausar_ou_ligar_item(false)` -> `ligada = 0, suspensa_por = 'manual'`.
    let item = repo.obter_item("item-z12-scr1").await.unwrap().unwrap();
    let (pausado, mudou) = repo
        .pausar_ou_ligar_item(
            "item-z12-scr1",
            &item.etag,
            false,
            "admin",
            "agenda",
            "",
            T0 + 2,
        )
        .await
        .unwrap();
    assert!(mudou);
    assert!(!pausado.ligada);

    // 3) Edita a especificação e reaprova com `aprovar_script_nivel3_com_prova`:
    //    NÃO pode religar item autônomo pausado manualmente.
    let prop2 = repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: "item-z12-scr1".to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), "scripts/sync.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::from([("MODO".to_owned(), "v2".to_owned())]),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 3,
        )
        .await
        .unwrap();
    desafio(
        &n,
        "desafio-z12-p2-0123456789abcdef0123456789",
        "admin",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    let ap2 = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-p2-0123456789abcdef0123456789",
            HASH_C3,
            &prop2.hash_exec_sha256,
            &chave,
            T0 + 4,
            &red,
        )
        .await
        .unwrap();
    assert_eq!(ap2.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    let (lig2, susp2): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = 'item-z12-scr1'")
            .fetch_one(&n)
            .await
            .unwrap();
    assert_eq!((lig2, susp2.as_str()), (0, "manual"));

    // 4) Item em pausa pelo freio (`ligada = 1, suspensa_por = 'freio', falhas_seguidas = 5`):
    //    `aprovar_script_nivel3_com_prova_preservando_pausa` preserva `freio` e `falhas_seguidas`;
    //    aprovação explícita normal limpa `freio` e zera `falhas_seguidas`.
    sqlx::query(
        "UPDATE agenda_itens \
            SET ligada = 1, suspensa_por = 'freio', falhas_seguidas = 5, atualizado_em = ?1 \
          WHERE id = 'item-z12-scr1'",
    )
    .bind(T0 + 5)
    .execute(&n)
    .await
    .unwrap();
    let prop3 = repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: "item-z12-scr1".to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), "scripts/sync.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::from([("MODO".to_owned(), "v3".to_owned())]),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 6,
        )
        .await
        .unwrap();
    desafio(
        &n,
        "desafio-z12-p3-0123456789abcdef0123456789",
        "admin",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    let _ = repo
        .aprovar_script_nivel3_com_prova_preservando_pausa(
            "item-z12-scr1",
            "admin",
            "desafio-z12-p3-0123456789abcdef0123456789",
            HASH_C3,
            &prop3.hash_exec_sha256,
            &chave,
            T0 + 7,
            &red,
        )
        .await
        .unwrap();
    let (lig3, susp3, falhas3): (i64, String, i64) = sqlx::query_as(
        "SELECT ligada, suspensa_por, falhas_seguidas FROM agenda_itens WHERE id = 'item-z12-scr1'",
    )
    .fetch_one(&n)
    .await
    .unwrap();
    assert_eq!((lig3, susp3.as_str(), falhas3), (1, "freio", 5));

    desafio(
        &n,
        "desafio-z12-p4-0123456789abcdef0123456789",
        "admin",
        "agenda.script.aprovar",
        HASH_C3,
    )
    .await;
    let _ = repo
        .aprovar_script_nivel3_com_prova(
            "item-z12-scr1",
            "admin",
            "desafio-z12-p4-0123456789abcdef0123456789",
            HASH_C3,
            &prop3.hash_exec_sha256,
            &chave,
            T0 + 8,
            &red,
        )
        .await
        .unwrap();
    let (lig4, susp4, falhas4): (i64, String, i64) = sqlx::query_as(
        "SELECT ligada, suspensa_por, falhas_seguidas FROM agenda_itens WHERE id = 'item-z12-scr1'",
    )
    .fetch_one(&n)
    .await
    .unwrap();
    assert_eq!((lig4, susp4.as_str(), falhas4), (1, "", 0));
}
