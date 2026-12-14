#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z12a, item 6, sobre as migrações oficiais (`abrir_conjunto_bancos`): as variantes
//! `atualizar_config_warp_com_prova` e `registrar_operacao_ajudante_warp_com_prova` aceitam a
//! prova do C3 (hash sobre `{acao, alvo}`, que nunca é o hash próprio do C7), queimam o desafio
//! (uso único), recusam desafio de outra ação, de outra pessoa ou com outro hash, e a auditoria
//! nunca recusa a mutação por causa do id do desafio.

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_navegadores::c7::ERRO_REQUER_ADMIN_N3;
use nucleo_navegadores::c7::obscura_warp::{
    ConfigWarp, ModoProxyWarpGerir, OperacaoAjudanteC7, OrigemAutorizacao,
};
use nucleo_navegadores::c7::repositorio::{
    ACAO_N3_WARP_AJUDANTE_OP, ACAO_N3_WARP_ATUALIZAR_CONFIG, AtorC7, EntradaAtualizarConfigWarp,
    EntradaOperacaoAjudanteC7, EscopoAcessoC7, EscopoAparelhoC7, PapelContaC7, ProvaNivel3C7,
    RepositorioC7, TipoAtorC7, hash_acao_n3_config_warp,
};
use sqlx::SqlitePool;
use tempfile::TempDir;

const ADMIN: &str = "adm@exemplo.invalid";
const OUTRO_ADMIN: &str = "adm2@exemplo.invalid";
const SENHA_HASH_TESTE: &str = "$argon2id$v=19$m=19456,t=2,p=1$abc$def";
/// "Hash do C3": qualquer hex de 64 que não é o hash canônico do C7.
const HASH_C3: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

fn ator(pessoa: &str) -> AtorC7 {
    AtorC7 {
        pessoa: pessoa.to_owned(),
        email: pessoa.to_owned(),
        papel: PapelContaC7::Administrador,
        escopo_acesso: EscopoAcessoC7::Completo,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho: EscopoAparelhoC7::Admin,
        dois_passos_ok: true,
    }
}

fn prova(id: &str, hash: &str) -> ProvaNivel3C7 {
    ProvaNivel3C7 {
        desafio_id: id.to_owned(),
        acao_hash: hash.to_owned(),
    }
}

async fn abrir() -> (TempDir, RepositorioC7) {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC7::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             usuario_so, uid_so, criado_em, atualizado_em, desativado_em) \
         VALUES \
            (?1, ?1, 'Admin', 'administrador', 'completo', 'ativa', 'local', ?3, NULL, NULL, 1000, 1000, NULL), \
            (?2, ?2, 'Admin2', 'administrador', 'completo', 'ativa', 'local', ?3, NULL, NULL, 1000, 1000, NULL)",
    )
    .bind(ADMIN)
    .bind(OUTRO_ADMIN)
    .bind(SENHA_HASH_TESTE)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    (dir, repo)
}

async fn desafio(pool: &SqlitePool, id: &str, pessoa: &str, acao: &str, hash: &str) {
    // `expira_em` já passou de propósito: o prazo da confirmação é do `servico`, não do C7.
    sqlx::query(
        "INSERT INTO auth_desafios \
            (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em, consumido_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'consumido', 1000, 1060, 1010)",
    )
    .bind(id)
    .bind(pessoa)
    .bind(acao)
    .bind(hash)
    .execute(pool)
    .await
    .unwrap();
}

async fn estado(pool: &SqlitePool, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn entrada_cfg() -> EntradaAtualizarConfigWarp {
    EntradaAtualizarConfigWarp {
        etag_base: None,
        desafio_n3_id: String::new(),
        config: ConfigWarp::default(),
    }
}

#[tokio::test]
async fn z12a_6_config_warp_com_prova_do_c3() {
    let (_dir, repo) = abrir().await;
    let n = repo.pool_nucleo().clone();
    assert_ne!(hash_acao_n3_config_warp(&ConfigWarp::default()), HASH_C3);
    // Id com cara de segredo do Chrome: a auditoria redige, não recusa.
    let id_ok = "desafio-CHR-ABCD-EFGH-0123456789abcdef";
    desafio(&n, id_ok, ADMIN, ACAO_N3_WARP_ATUALIZAR_CONFIG, HASH_C3).await;
    desafio(
        &n,
        "desafio-outra-acao-0001-0123456789abc",
        ADMIN,
        ACAO_N3_WARP_AJUDANTE_OP,
        HASH_C3,
    )
    .await;
    desafio(
        &n,
        "desafio-outra-pessoa-01-0123456789abc",
        OUTRO_ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        HASH_C3,
    )
    .await;

    let admin = ator(ADMIN);
    // Hash diferente do gravado pelo C3: 403 e o desafio fica.
    let e = repo
        .atualizar_config_warp_com_prova(
            &entrada_cfg(),
            &admin,
            &prova(id_ok, &"d".repeat(64)),
            2_000,
        )
        .await
        .unwrap_err();
    assert_eq!(e.codigo, ERRO_REQUER_ADMIN_N3);
    assert_eq!(estado(&n, id_ok).await, "consumido");
    // Outra ação e outra pessoa: 403.
    for id in [
        "desafio-outra-acao-0001-0123456789abc",
        "desafio-outra-pessoa-01-0123456789abc",
    ] {
        let e = repo
            .atualizar_config_warp_com_prova(&entrada_cfg(), &admin, &prova(id, HASH_C3), 2_000)
            .await
            .unwrap_err();
        assert_eq!(e.codigo, ERRO_REQUER_ADMIN_N3);
    }
    // Aparelho fora de admin: 403 antes do banco.
    let e = repo
        .atualizar_config_warp_com_prova(
            &entrada_cfg(),
            &AtorC7 {
                escopo_aparelho: EscopoAparelhoC7::Operacao,
                ..ator(ADMIN)
            },
            &prova(id_ok, HASH_C3),
            2_000,
        )
        .await
        .unwrap_err();
    assert_eq!(e.codigo, ERRO_REQUER_ADMIN_N3);

    // Caminho feliz (hash em maiúsculas também vale) e queima.
    let salvo = repo
        .atualizar_config_warp_com_prova(
            &entrada_cfg(),
            &admin,
            &prova(id_ok, &HASH_C3.to_ascii_uppercase()),
            2_001,
        )
        .await
        .unwrap();
    assert_eq!(salvo.atualizado_em, 2_001);
    assert_eq!(estado(&n, id_ok).await, "queimado");

    // Replay: 403.
    let e = repo
        .atualizar_config_warp_com_prova(&entrada_cfg(), &admin, &prova(id_ok, HASH_C3), 2_002)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, ERRO_REQUER_ADMIN_N3);
}

#[tokio::test]
async fn z12a_6_operacao_ajudante_com_prova_do_c3() {
    let (_dir, repo) = abrir().await;
    let n = repo.pool_nucleo().clone();
    let id = "desafio-ajudante-z12a-0001-0123456789";
    desafio(&n, id, ADMIN, ACAO_N3_WARP_AJUDANTE_OP, HASH_C3).await;
    let entrada = |origem: OrigemAutorizacao| EntradaOperacaoAjudanteC7 {
        id_operacao: "op-z12a-recadastro-01".to_owned(),
        operacao: OperacaoAjudanteC7::ProxyWarpGerir {
            modo: ModoProxyWarpGerir::Recadastrar,
            forcar_admin: false,
        },
        origem_autorizacao: origem,
        desafio_n3_id: None,
        desafio_n3_hash: None,
        resumo_sanitizado: "recadastro pedido pela tela".to_owned(),
    };

    // Origem do vigia não passa pela variante com prova.
    let e = repo
        .registrar_operacao_ajudante_warp_com_prova(
            &entrada(OrigemAutorizacao::VigiaSaudeWarp),
            &ator(ADMIN),
            &prova(id, HASH_C3),
            5_000,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
    assert_eq!(estado(&n, id).await, "consumido");

    let op = repo
        .registrar_operacao_ajudante_warp_com_prova(
            &entrada(OrigemAutorizacao::Nivel3Direto),
            &ator(ADMIN),
            &prova(id, HASH_C3),
            5_000,
        )
        .await
        .unwrap();
    assert_eq!(op.acao, "proxy_warp_recadastrar");
    assert_eq!(op.solicitante_pessoa.as_deref(), Some(ADMIN));
    assert_eq!(op.desafio_n3_id.as_deref(), Some(id));
    assert_eq!(op.desafio_n3_hash.as_deref(), Some(HASH_C3));
    assert_eq!(estado(&n, id).await, "queimado");

    // Mesma prova de novo (outra operação): 403.
    let mut outra = entrada(OrigemAutorizacao::Nivel3Direto);
    outra.id_operacao = "op-z12a-recadastro-02".to_owned();
    let e = repo
        .registrar_operacao_ajudante_warp_com_prova(
            &outra,
            &ator(ADMIN),
            &prova(id, HASH_C3),
            5_001,
        )
        .await
        .unwrap_err();
    assert_eq!(e.codigo, ERRO_REQUER_ADMIN_N3);
}
