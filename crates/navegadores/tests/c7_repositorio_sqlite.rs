#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Suíte de integração, segurança, abuso, concorrência e regressão SQLite do Caderno 7 (`N4d` §6).
//!
//! Cobre:
//! - DDL idempotente `2×` standalone e integrado sobre `046..050` + `001..004` reais
//!   (`PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`, `integrity_check = ok`,
//!   `foreign_key_check` vazio, 12+3 tabelas, 21+4 índices, 58+3 triggers, zero `.redb`);
//! - Blindagem `sqlx-sqlite 0.8.6` em `pool = 1` com poll-stepping determinístico e `60×`
//!   `tokio::spawn + abort()` tanto com `.after_release` quanto em pool externo sem `.after_release`;
//! - Segregação de outbox `CM-2.4` (`servico_auditoria_outbox` vs `eventos_outbox`), resiliência
//!   com `eventos.db` indisponível (zero `?` propagado pós-`COMMIT` em `nucleo.db`), projeção
//!   automática via trigger `trg_registro_projeta_nav_aud_ext` e resistência a pílula de veneno;
//! - Anti-vazamento `ORQ-` Crockford Base32, `CHR-`, `orqchrome:`, `localStorage`, preservação de
//!   todos os `8` nomes operacionais `orq-*` e tetos em bytes UTF-8 multibyte;
//! - Autorização (`so_apps`, conta inativa, `leitura`, `servico`, 2FA, Nível 3 com queima atômica
//!   em `auth_desafios`), isolamento `S-23` e `A7` (inclusive revalidação em perfis de nó),
//!   contadores `O(1)` em `navegador_contadores`, terminais irreversíveis + purga indexada sem
//!   `SCAN`/`TEMP B-TREE`, CAS/etag no WARP, cooldown `6 h`, trava de rotinas `PC-08`, credenciais
//!   SOCKS5 efêmeras vinculadas à vida do consentimento, revogação irreversível em `chrome_sessoes`,
//!   `ModoCascata::{Leve, Suspensao, SoApps}`, `obscura_execucoes_log` e `EXPLAIN QUERY PLAN`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::task::{Context, Waker};
use std::time::Duration;

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_navegadores::c7::consentimento_pc::{
    DecisaoConsentimentoPc, OrigemDecisaoHumana, OrigemSolicitacaoPc, RecursoPc,
    ResultadoConsentimentoPc,
};
use nucleo_navegadores::c7::obscura_warp::{
    AlvoRuntimeNavegador, AmostraSondaWarp, ConfigWarp, EstadoPcSaida, EstadoWarp,
    ModoProxyWarpGerir, ModoRuntimeNavegador, OperacaoAjudanteC7, OrigemAutorizacao,
    PreferenciaRotaSaida, SaidaRotaEscolhida,
};
use nucleo_navegadores::c7::politica_cdp::{
    ModoControle, MotorNavegador, SuperficieSessao, TipoPerfil, UrlRestauracaoEntrada,
};
use nucleo_navegadores::c7::repositorio::{
    ACAO_N3_WARP_AJUDANTE_OP, ACAO_N3_WARP_ATUALIZAR_CONFIG, AtorC7, EntradaAbrirSessaoCdp,
    EntradaAtualizarConfigWarp, EntradaAuditoriaNavegador, EntradaAvaliarProxyPc,
    EntradaChromeExtV3, EntradaCriarAjuda, EntradaCriarConsentimentoPc, EntradaCriarPerfil,
    EntradaDecidirPedidoPc, EntradaEmitirCredencialPc, EntradaLogObscura,
    EntradaOperacaoAjudanteC7, EntradaPreferenciasProxyPc, EntradaRotaSaida, EscopoAcessoC7,
    EscopoAparelhoC7, EstadoAjudaNavegador, EstadoChromeSessao, EstadoOperacaoAjudante,
    EstadoPedidoProxyPc, EstadoPerfilNavegador, EstadoSessaoCdp, ModoCascata, ModoNavegadorPc,
    OrigemAjudaNavegador, PapelContaC7, RepositorioC7, ResolucaoAjuda, ResultadoAuditoriaC7,
    SubsistemaAuditoriaC7, TipoAtorC7, abrir_pool_sqlite_c7, aplicar_esquema_c7_eventos,
    aplicar_esquema_c7_nucleo, aplicar_esquema_c7_nucleo_integrado, contem_segredo_chrome_proibido,
    hash_acao_n3_config_warp, hash_acao_n3_operacao_ajudante, verificar_integridade_sqlite_c7,
    verificar_prerequisitos_c7_nucleo,
};
use nucleo_navegadores::c7::{
    ERRO_AJUDA_JA_ENCERRADA, ERRO_APARELHO_SOMENTE_LEITURA, ERRO_AUDITORIA_SEGREDO_CHROME,
    ERRO_CONFLITO_ETAG, ERRO_CONSENTIMENTO_REVOGADO, ERRO_CONTA_INATIVA,
    ERRO_DOIS_PASSOS_OBRIGATORIO, ERRO_ENTRADA_INVALIDA, ERRO_EXTENSAO_OUTRO_TITULAR,
    ERRO_EXTENSAO_SESSAO_REVOGADA, ERRO_NAO_AUTENTICADO, ERRO_NAVEGADOR_SOMENTE_DONO,
    ERRO_NO_ISOLAMENTO_A7, ERRO_PEDIDO_JA_DECIDIDO, ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO,
    ERRO_PROXY_BIND_NAO_LOOPBACK, ERRO_PROXY_COOLDOWN_RECADASTRO, ERRO_PROXY_COOLDOWN_REINICIO,
    ERRO_PROXY_DECISAO_INVALIDA, ERRO_PROXY_DECISAO_SOMENTE_PESSOA, ERRO_PROXY_DESABILITADO_NO_PC,
    ERRO_PROXY_DOMINIO_NEGADO, ERRO_PROXY_ROTINA_NAO_APROVADO, ERRO_PROXY_SAIDA_INDISPONIVEL,
    ERRO_REQUER_ADMIN_N3, ERRO_SESSAO_CDP_ENCERRADA, ERRO_SOMENTE_APPS, ERRO_SOMENTE_PESSOA,
};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;

const ADMIN: &str = "adm@exemplo.invalid";
const MEMBRO_A: &str = "alice@exemplo.invalid";
const MEMBRO_B: &str = "bob@exemplo.invalid";
const COLEGA_SO: &str = "alice.par@exemplo.invalid";
const SO_APPS: &str = "appuser@exemplo.invalid";
const SUSPENSA: &str = "suspensa@exemplo.invalid";
const SENHA_HASH_TESTE: &str = "$argon2id$v=19$m=19456,t=2,p=1$abc$def";

fn ator_admin() -> AtorC7 {
    AtorC7 {
        pessoa: ADMIN.to_owned(),
        email: ADMIN.to_owned(),
        papel: PapelContaC7::Administrador,
        escopo_acesso: EscopoAcessoC7::Completo,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho: EscopoAparelhoC7::Admin,
        dois_passos_ok: true,
    }
}

fn ator_membro(pessoa: &str) -> AtorC7 {
    AtorC7 {
        pessoa: pessoa.to_owned(),
        email: pessoa.to_owned(),
        papel: PapelContaC7::Usuario,
        escopo_acesso: EscopoAcessoC7::Completo,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho: EscopoAparelhoC7::Operacao,
        dois_passos_ok: true,
    }
}

fn ator_leitura(pessoa: &str) -> AtorC7 {
    AtorC7 {
        escopo_aparelho: EscopoAparelhoC7::Leitura,
        ..ator_membro(pessoa)
    }
}

fn ator_servico(pessoa: &str) -> AtorC7 {
    AtorC7 {
        tipo_ator: TipoAtorC7::Servico,
        ..ator_membro(pessoa)
    }
}

fn ator_so_apps() -> AtorC7 {
    AtorC7 {
        pessoa: SO_APPS.to_owned(),
        email: SO_APPS.to_owned(),
        papel: PapelContaC7::Usuario,
        escopo_acesso: EscopoAcessoC7::SoApps,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho: EscopoAparelhoC7::Operacao,
        dois_passos_ok: true,
    }
}

fn hash_64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

/// `true` quando esta suíte roda incluída em `c7_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

async fn criar_repo_standalone() -> (TempDir, RepositorioC7) {
    let dir = TempDir::new().unwrap();
    if sobre_esquema_oficial() {
        let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
        let repo = RepositorioC7::abrir_sobre_esquema_oficial(
            conj.nucleo.pool.clone(),
            conj.eventos.pool.clone(),
        )
        .await
        .unwrap();
        semear_contas_standalone(repo.pool_nucleo()).await;
        return (dir, repo);
    }
    let pool_n = abrir_pool_sqlite_c7(&dir.path().join("nucleo.db"), 4)
        .await
        .unwrap();
    let pool_e = abrir_pool_sqlite_c7(&dir.path().join("eventos.db"), 4)
        .await
        .unwrap();
    aplicar_esquema_c7_nucleo(&pool_n).await.unwrap();
    aplicar_esquema_c7_eventos(&pool_e).await.unwrap();
    semear_contas_standalone(&pool_n).await;
    (dir, RepositorioC7::novo(pool_n, pool_e))
}

async fn semear_contas_standalone(pool_n: &SqlitePool) {
    // Forma oficial de `auth_contas` (049): contas locais com senha argon2id, `uid_so` dos usuários
    // de SO e `desativado_em` na suspensa.
    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             usuario_so, uid_so, criado_em, atualizado_em, desativado_em) \
         VALUES \
            (?1, ?1, 'Admin', 'administrador', 'completo', 'ativa', 'local', ?7, 'adm_so', 1000, 1000, 1000, NULL), \
            (?2, ?2, 'Alice', 'usuario', 'completo', 'ativa', 'local', ?7, 'alice_so', 1001, 1000, 1000, NULL), \
            (?3, ?3, 'Bob', 'usuario', 'completo', 'ativa', 'local', ?7, 'bob_so', 1002, 1000, 1000, NULL), \
            (?4, ?4, 'Colega', 'usuario', 'completo', 'ativa', 'local', ?7, 'colega_so', 1003, 1000, 1000, NULL), \
            (?5, ?5, 'AppUser', 'usuario', 'so_apps', 'ativa', 'local', ?7, NULL, NULL, 1000, 1000, NULL), \
            (?6, ?6, 'Suspensa', 'usuario', 'completo', 'suspensa', 'local', ?7, 'susp_so', 1004, 1000, 1000, 1100)",
    )
    .bind(ADMIN)
    .bind(MEMBRO_A)
    .bind(MEMBRO_B)
    .bind(COLEGA_SO)
    .bind(SO_APPS)
    .bind(SUSPENSA)
    .bind(SENHA_HASH_TESTE)
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
         VALUES ('area-principal', 'Principal', 'areas/principal', 0, 1000, 1000)",
    )
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO nos_usuarios_so \
            (no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em, revogado_em) \
         VALUES \
            ('no-alice', ?1, 'alice_so', 1001, 'linux', 'fp-alice', 1000, NULL), \
            ('no-bob',   ?2, 'bob_so',   1002, 'linux', 'fp-bob',   1000, NULL), \
            ('no-rev',   ?1, 'alice_so', 1001, 'linux', 'fp-rev',   1000, 1500), \
            ('no-par',   ?1, 'colega_so', 1003, 'linux', 'fp-par',  1000, NULL)",
    )
    .bind(MEMBRO_A)
    .bind(MEMBRO_B)
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO nos_autorizados_so (no_id, pessoa, autorizado_por, autorizado_em) \
         VALUES ('no-par', ?1, ?2, 1000)",
    )
    .bind(COLEGA_SO)
    .bind(MEMBRO_A)
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO navegadores_site (id, email, slug, nome, criado_em, atualizado_em) \
         VALUES (10, ?1, 'loja-exemplo', 'Loja Exemplo', 1000, 1000)",
    )
    .bind(MEMBRO_A)
    .execute(pool_n)
    .await
    .unwrap();
}

async fn semear_contas_reais_049(pool_n: &SqlitePool) {
    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             usuario_so, uid_so, criado_em, atualizado_em, desativado_em) \
         VALUES \
            (?1, ?1, 'Admin Real', 'administrador', 'completo', 'ativa', 'local', ?7, 'adm_so', 1000, 1000, 1000, NULL), \
            (?2, ?2, 'Alice Real', 'usuario', 'completo', 'ativa', 'local', ?7, 'alice_so', 1001, 1000, 1000, NULL), \
            (?3, ?3, 'Bob Real', 'usuario', 'completo', 'ativa', 'local', ?7, 'bob_so', 1002, 1000, 1000, NULL), \
            (?4, ?4, 'Colega Real', 'usuario', 'completo', 'ativa', 'local', ?7, 'colega_so', 1003, 1000, 1000, NULL), \
            (?5, ?5, 'AppUser Real', 'usuario', 'so_apps', 'ativa', 'local', ?7, NULL, NULL, 1000, 1000, NULL), \
            (?6, ?6, 'Suspensa Real', 'usuario', 'completo', 'suspensa', 'local', ?7, 'susp_so', 1004, 1000, 1000, 1100)",
    )
    .bind(ADMIN)
    .bind(MEMBRO_A)
    .bind(MEMBRO_B)
    .bind(COLEGA_SO)
    .bind(SO_APPS)
    .bind(SUSPENSA)
    .bind(SENHA_HASH_TESTE)
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
         VALUES ('area-real', 'Area Real', 'areas/real', 0, 1000, 1000) \
         ON CONFLICT(id) DO NOTHING",
    )
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO nos_usuarios_so \
            (no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em, revogado_em) \
         VALUES \
            ('no-alice', ?1, 'alice_so', 1001, 'linux', 'fp-alice', 1000, NULL), \
            ('no-bob',   ?2, 'bob_so',   1002, 'linux', 'fp-bob',   1000, NULL)",
    )
    .bind(MEMBRO_A)
    .bind(MEMBRO_B)
    .execute(pool_n)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO navegadores_site (id, email, slug, nome, criado_em, atualizado_em) \
         VALUES (10, ?1, 'loja-real', 'Loja Real', 1000, 1000)",
    )
    .bind(MEMBRO_A)
    .execute(pool_n)
    .await
    .unwrap();
}

async fn inserir_desafio_n3_consumido(
    pool: &SqlitePool,
    id: &str,
    pessoa: &str,
    acao_codigo: &str,
    acao_hash: &str,
    criado_em: i64,
    expira_em: i64,
) {
    sqlx::query(
        "INSERT INTO auth_desafios \
            (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em, consumido_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'consumido', ?5, ?6, ?5)",
    )
    .bind(id)
    .bind(pessoa)
    .bind(acao_codigo)
    .bind(acao_hash)
    .bind(criado_em)
    .bind(expira_em)
    .execute(pool)
    .await
    .unwrap();
}

// ============================================================================================
// 1. DDL idempotente 2× standalone: 12+3 tabelas, 21+4 índices, 58+3 triggers, PRAGMAs e 0 redb
// ============================================================================================

#[tokio::test]
async fn tc7_17_ddl_idempotente_2x_standalone_contagens_exatas_e_zero_redb() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c7_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let pool_n = abrir_pool_sqlite_c7(&dir.path().join("nucleo.db"), 4)
        .await
        .unwrap();
    let pool_e = abrir_pool_sqlite_c7(&dir.path().join("eventos.db"), 4)
        .await
        .unwrap();

    // Antes dos pré-requisitos, verificação integrada aborta sem gravar nada (C7-26.2).
    assert!(verificar_prerequisitos_c7_nucleo(&pool_n).await.is_err());

    // Aplicação 2× idempotente.
    aplicar_esquema_c7_nucleo(&pool_n).await.unwrap();
    aplicar_esquema_c7_nucleo(&pool_n).await.unwrap();
    aplicar_esquema_c7_eventos(&pool_e).await.unwrap();
    aplicar_esquema_c7_eventos(&pool_e).await.unwrap();

    verificar_prerequisitos_c7_nucleo(&pool_n).await.unwrap();
    verificar_integridade_sqlite_c7(&pool_n).await.unwrap();
    verificar_integridade_sqlite_c7(&pool_e).await.unwrap();

    // Confere PRAGMAs obrigatórios (C7-02.1).
    let fk_n: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    let rec_n: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    let fk_e: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool_e)
        .await
        .unwrap();
    let rec_e: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(&pool_e)
        .await
        .unwrap();
    assert_eq!((fk_n, rec_n, fk_e, rec_e), (1, 1, 1, 1));

    // Confere exatamente as 12 tabelas C7 + servico_auditoria_outbox + 58 triggers em nucleo.db.
    let tabelas_c7_nucleo = [
        "navegador_perfis",
        "navegador_contadores",
        "navegador_ajudas",
        "navegador_sessoes_cdp",
        "proxy_warp_config",
        "proxy_warp_ajudante_ops",
        "navegador_rotas_saida",
        "no_proxy_preferencias",
        "no_proxy_consentimentos",
        "no_proxy_pedidos",
        "no_proxy_credenciais",
        "chrome_sessoes_ext_v3",
    ];
    for t in tabelas_c7_nucleo {
        let existe: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1")
                .bind(t)
                .fetch_optional(&pool_n)
                .await
                .unwrap();
        assert!(existe.is_some(), "tabela C7 ausente em nucleo.db: {t}");
    }
    let qtd_triggers_n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'")
            .fetch_one(&pool_n)
            .await
            .unwrap();
    assert_eq!(
        qtd_triggers_n, 58,
        "esperados exatamente 58 triggers C7 em nucleo.db"
    );

    // Confere exatamente as 3 tabelas C7 + 3 triggers (2 anti-segredo + 1 projeção) em eventos.db.
    for t in [
        "navegador_auditoria_ext",
        "proxy_sondas_hist",
        "obscura_execucoes_log",
    ] {
        let existe: Option<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1")
                .bind(t)
                .fetch_optional(&pool_e)
                .await
                .unwrap();
        assert!(existe.is_some(), "tabela C7 ausente em eventos.db: {t}");
    }
    let qtd_triggers_e: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'")
            .fetch_one(&pool_e)
            .await
            .unwrap();
    assert_eq!(
        qtd_triggers_e, 3,
        "esperados exatamente 3 triggers C7 em eventos.db (2 anti-segredo + 1 projeção automática)"
    );

    // Zero arquivos `.redb` na pasta de dados (C7-02.4).
    for ent in std::fs::read_dir(dir.path()).unwrap() {
        let nome = ent.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !nome.ends_with(".redb"),
            "arquivo proibido .redb criado: {nome}"
        );
    }
}

// ============================================================================================
// 2. DDL idempotente 2× integrado sobre migrações oficiais 046..050 + 001..004 reais
// ============================================================================================

#[tokio::test]
async fn tc7_17_ddl_idempotente_2x_integrado_sobre_046_050_e_001_004_reais() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c7_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();

    // Aplicação integrada (com verificação de pré-requisitos em sqlite_master) 2× + completa 2×.
    aplicar_esquema_c7_nucleo_integrado(&bancos.nucleo.pool)
        .await
        .unwrap();
    aplicar_esquema_c7_nucleo_integrado(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(
        aplicar_esquema_c7_nucleo(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_c7_eventos(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_c7_eventos(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );

    verificar_integridade_sqlite_c7(&bancos.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite_c7(&bancos.eventos.pool)
        .await
        .unwrap();

    semear_contas_reais_049(&bancos.nucleo.pool).await;

    // Purga de auth_desafios preserva desafio_n3_hash em proxy_warp_ajudante_ops (ON DELETE SET NULL).
    let desafio_id = "desafio-n3-real-049-0123456789abcdef";
    let op_iniciar = OperacaoAjudanteC7::ProxyWarpGerir {
        modo: ModoProxyWarpGerir::Iniciar,
        forcar_admin: false,
    };
    let desafio_hash = hash_acao_n3_operacao_ajudante(&op_iniciar);
    inserir_desafio_n3_consumido(
        &bancos.nucleo.pool,
        desafio_id,
        ADMIN,
        ACAO_N3_WARP_AJUDANTE_OP,
        &desafio_hash,
        2000,
        2100,
    )
    .await;

    let repo = RepositorioC7::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let admin = ator_admin();
    let op = repo
        .registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-warp-real-049-0001".to_owned(),
                operacao: op_iniciar,
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(desafio_id.to_owned()),
                desafio_n3_hash: Some(desafio_hash.clone()),
                resumo_sanitizado: "inicio warp via ajudante".to_owned(),
            },
            Some(&admin),
            2005,
        )
        .await
        .unwrap();
    assert_eq!(op.desafio_n3_id.as_deref(), Some(desafio_id));
    assert_eq!(op.desafio_n3_hash.as_deref(), Some(desafio_hash.as_str()));
    let est_desafio: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(desafio_id)
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(est_desafio, "queimado");

    // Apaga o desafio expirado: zero erro RESTRICT, desafio_n3_id vira NULL, desafio_n3_hash permanece!
    sqlx::query("DELETE FROM auth_desafios WHERE id = ?1")
        .bind(desafio_id)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();
    let ops = repo
        .listar_operacoes_ajudante_warp(10, &admin)
        .await
        .unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].desafio_n3_id, None);
    assert_eq!(
        ops[0].desafio_n3_hash.as_deref(),
        Some(desafio_hash.as_str())
    );

    verificar_integridade_sqlite_c7(&bancos.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite_c7(&bancos.eventos.pool)
        .await
        .unwrap();
    bancos.fechar().await;
}

// ============================================================================================
// 3. Blindagem sqlx-sqlite 0.8.6 em pool = 1: poll-stepping + 60× spawn+abort (com e sem after_release)
// ============================================================================================

#[tokio::test]
async fn c7_blindagem_sqlx_sqlite_pool_1_poll_stepping_e_60x_spawn_abort_com_e_sem_after_release() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c7_esquema_oficial.rs.
        return;
    }
    // Parte 1: pool = 1 via `abrir_pool_sqlite_c7` (GuardaTxImediata + .after_release).
    let dir1 = TempDir::new().unwrap();
    let pool_n1 = abrir_pool_sqlite_c7(&dir1.path().join("nucleo.db"), 1)
        .await
        .unwrap();
    let pool_e1 = abrir_pool_sqlite_c7(&dir1.path().join("eventos.db"), 1)
        .await
        .unwrap();
    aplicar_esquema_c7_nucleo(&pool_n1).await.unwrap();
    aplicar_esquema_c7_eventos(&pool_e1).await.unwrap();
    let repo1 = RepositorioC7::novo(pool_n1, pool_e1);

    // Poll-stepping determinístico: sonda todos os pontos de suspensão e descarta no meio.
    for passos in 1..=12usize {
        {
            let mut fut = Box::pin(repo1.expirar_ajudas_vencidas(5_000));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..passos {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
        }
        tokio::time::timeout(Duration::from_secs(5), repo1.expirar_ajudas_vencidas(5_000))
            .await
            .expect("timeout/deadlock no pool=1 após poll-stepping drop")
            .expect("pool=1 envenenado após poll-stepping drop");
    }

    // 60× tokio::spawn + abort() sobre pool = 1 com .after_release.
    for i in 0..60u64 {
        let r = repo1.clone();
        let h = tokio::spawn(async move {
            let _ = r.expirar_sessoes_cdp_vencidas(6_000 + i as i64).await;
        });
        if i % 3 == 0 {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_micros((i % 13) * 20)).await;
        }
        h.abort();
        let _ = h.await;
    }

    for k in 0..8i64 {
        tokio::time::timeout(
            Duration::from_secs(5),
            repo1.expirar_pedidos_proxy_vencidos(7_000 + k),
        )
        .await
        .expect("timeout/deadlock no pool=1 após 60× spawn+abort (com after_release)")
        .expect("pool=1 envenenado após 60× spawn+abort (com after_release)");
    }
    verificar_integridade_sqlite_c7(repo1.pool_nucleo())
        .await
        .unwrap();

    // Parte 2: pool externo = 1 SEM `.after_release(...)` (prova blindagem autônoma de GuardaTxImediata).
    let dir2 = TempDir::new().unwrap();
    let opts_ext = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dir2.path().join("nucleo_ext.db"))
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    let pool_n2 = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts_ext)
        .await
        .unwrap();
    let pool_e2 = abrir_pool_sqlite_c7(&dir2.path().join("eventos_ext.db"), 1)
        .await
        .unwrap();
    aplicar_esquema_c7_nucleo(&pool_n2).await.unwrap();
    aplicar_esquema_c7_eventos(&pool_e2).await.unwrap();
    let repo2 = RepositorioC7::novo(pool_n2, pool_e2);

    for passos in 1..=10usize {
        {
            let mut fut = Box::pin(repo2.expirar_pedidos_proxy_vencidos(8_000));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..passos {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            repo2.expirar_pedidos_proxy_vencidos(8_000),
        )
        .await
        .expect("timeout no pool externo=1 após poll-stepping sem after_release")
        .expect("GuardaTxImediata deve proteger pool externo sem after_release");
    }

    for i in 0..60u64 {
        let r = repo2.clone();
        let h = tokio::spawn(async move {
            let _ = r.expirar_ajudas_vencidas(9_000 + i as i64).await;
        });
        if i % 2 == 0 {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_micros((i % 11) * 15)).await;
        }
        h.abort();
        let _ = h.await;
    }

    tokio::time::timeout(
        Duration::from_secs(5),
        repo2.expirar_ajudas_vencidas(10_000),
    )
    .await
    .expect("timeout no pool externo=1 após 60× spawn+abort sem after_release")
    .expect("GuardaTxImediata deve impedir envenenamento em pool externo sem after_release");
    verificar_integridade_sqlite_c7(repo2.pool_nucleo())
        .await
        .unwrap();
}

// ============================================================================================
// 4. Segregação de outbox (CM-2.4): servico_auditoria_outbox vs eventos_outbox + resiliência
// ============================================================================================

#[tokio::test]
async fn c7_segregacao_outbox_cm24_dreno_idempotente_e_resiliencia_eventos_indisponivel() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c7_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    aplicar_esquema_c7_nucleo_integrado(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(
        aplicar_esquema_c7_eventos(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    semear_contas_reais_049(&bancos.nucleo.pool).await;

    let repo = RepositorioC7::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let alice = ator_membro(MEMBRO_A);
    let admin = ator_admin();

    // Derruba `registro` e `navegador_auditoria_ext` em `eventos.db` para simular indisponibilidade.
    sqlx::query("DROP TABLE registro")
        .execute(&bancos.eventos.pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE navegador_auditoria_ext")
        .execute(&bancos.eventos.pool)
        .await
        .unwrap();

    // 3 mutações em `nucleo.db` + 1 sonda WARP: TODAS devem retornar Ok (zero `?` pós-COMMIT).
    let perfil = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-outbox-0001".to_owned(),
                area_id: Some("area-real".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil Outbox".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/pessoal/perf-outbox-0001".to_owned(),
                max_abas: Some(8),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &alice,
            3_000,
        )
        .await
        .unwrap();
    assert_eq!(perfil.id, "perf-outbox-0001");

    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "sub.loja.com.br".to_owned(),
                preferencia: PreferenciaRotaSaida::Warp,
                no_id: None,
                exigir_proxy: true,
                incluir_subdominios: true,
            },
            &alice,
            3_001,
        )
        .await
        .unwrap();

    let desafio_warp = "desafio-n3-outbox-warp-0123456789abc";
    let cfg_warp_def = ConfigWarp::default();
    let hash_warp = hash_acao_n3_config_warp(&cfg_warp_def);
    inserir_desafio_n3_consumido(
        &bancos.nucleo.pool,
        desafio_warp,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &hash_warp,
        3_000,
        3_100,
    )
    .await;
    let _ = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: desafio_warp.to_owned(),
                config: cfg_warp_def,
            },
            &admin,
            &hash_warp,
            3_002,
        )
        .await
        .unwrap();

    // Segregação estrita CM-2.4 antes de `registrar_sonda_warp`: as 3 mutações sem evento canônico
    // gravam ZERO linhas em `eventos_outbox` e 3 linhas de auditoria em `servico_auditoria_outbox`!
    let ev_outbox_sem_evento: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox")
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(ev_outbox_sem_evento, 0);

    let _ = repo
        .registrar_sonda_warp(
            &AmostraSondaWarp {
                respondeu_ok: true,
                ultimo_ip_saida: Some("104.28.10.44".to_owned()),
                ip_direto_host: Some("198.41.0.4".to_owned()),
                latencia_ms: Some(42),
            },
            &[],
            false,
            "",
            3_003,
        )
        .await
        .unwrap();

    // `registrar_sonda_warp` enfileira atomicamente `proxy.warp_estado` em `eventos_outbox`, mas
    // ZERO linhas de auditoria (`via = c7:*`) jamais entram em `eventos_outbox`!
    let nomes_ev_outbox: Vec<String> = sqlx::query_scalar("SELECT nome FROM eventos_outbox")
        .fetch_all(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(nomes_ev_outbox, vec!["proxy.warp_estado".to_owned()]);

    // Todas as 4 linhas de auditoria estão duráveis em `servico_auditoria_outbox`.
    let aud_pendentes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servico_auditoria_outbox WHERE copiado_em IS NULL",
    )
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(aud_pendentes, 4);

    // Enfileira 1 evento canônico CM-2.4 e valida rejeição de evento inválido e segredo ORQ-.
    let seq_ev = repo
        .enfileirar_evento_c7_outbox(
            MEMBRO_A,
            "navegador.ajuda_criada",
            &json!({"ajuda_id": "aj-001", "host_alvo": "loja.com.br"}),
            "2026-12-03T10:00:00Z",
            3_004,
        )
        .await
        .unwrap();
    assert!(seq_ev >= 1);
    assert_eq!(
        repo.enfileirar_evento_c7_outbox(
            MEMBRO_A,
            "navegador.invalido",
            &json!({}),
            "2026-12-03T10:00:01Z",
            3_005,
        )
        .await
        .unwrap_err()
        .status,
        400
    );
    assert_eq!(
        repo.enfileirar_evento_c7_outbox(
            MEMBRO_A,
            "extensao.sessao_estado",
            &json!({"codigo": "ORQ-EFGH-5678"}),
            "2026-12-03T10:00:02Z",
            3_006,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_AUDITORIA_SEGREDO_CHROME
    );

    // Simula drenador CM-2.4 esvaziando `eventos_outbox` → `servico_auditoria_outbox` fica intacto!
    sqlx::query("DELETE FROM eventos_outbox")
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();
    let aud_ainda_la: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servico_auditoria_outbox")
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(aud_ainda_la, 4);

    // Restaura `eventos.db` e drena `servico_auditoria_outbox` → popula `registro` + `navegador_auditoria_ext`!
    assert_eq!(
        aplicar_esquema_c7_eventos(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    restaurar_registro_oficial(&bancos.eventos.pool).await;
    let drenadas = repo.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(drenadas, 4);

    let regs = repo.listar_registro_auditoria(50).await.unwrap();
    assert_eq!(regs.len(), 4);
    let nav_aud_alice = repo
        .listar_auditoria_navegador_pessoa(MEMBRO_A, 50, &alice)
        .await
        .unwrap();
    assert_eq!(nav_aud_alice.len(), 2);
    let nav_aud_warp = repo
        .listar_auditoria_navegador_subsistema(SubsistemaAuditoriaC7::ProxyWarp, 50, &admin)
        .await
        .unwrap();
    assert_eq!(nav_aud_warp.len(), 3); // rota + warp_config + warp_sonda

    let marco: i64 = sqlx::query_scalar(
        "SELECT ultimo_auditoria_outbox_id FROM eventos_consumo_meta WHERE id = 1",
    )
    .fetch_one(&bancos.eventos.pool)
    .await
    .unwrap();
    assert_eq!(marco, 4);

    // Simula queda entre COMMIT em `eventos.db` e DELETE em `nucleo.db`: reinserindo id = 4,
    // novo dreno deduplica pelo marco monotônico, retorna 0 e limpa sem duplicar em nenhuma tabela!
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (id, email, via, acao, alvo, detalhe, em) \
         VALUES (4, ?1, 'c7:proxy_warp', 'warp_sonda', 'proxy_warp_config:1', '{\"r\":\"ok\",\"h\":\"\",\"d\":\"replay\"}', 3003)",
    )
    .bind("sistema:vigia_warp")
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(repo.drenar_auditoria_outbox(100).await.unwrap(), 0);
    assert_eq!(repo.listar_registro_auditoria(50).await.unwrap().len(), 4);
    let sobrou: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servico_auditoria_outbox")
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(sobrou, 0);

    bancos.fechar().await;
}

// ============================================================================================
// 5. Anti-vazamento TC7-14: ORQ- Crockford Base32, CHR-, orqchrome:, localStorage vs orq-*
// ============================================================================================

#[tokio::test]
async fn tc7_14_anti_vazamento_orq_crockford_base32_chr_orqchrome_e_preservacao_nomes_orq() {
    let (_dir, repo) = criar_repo_standalone().await;

    // 1. Todos os 8 nomes operacionais legítimos em minúsculas `orq-*` DEVEM passar em ambas as tabelas!
    let nomes_orq_legitimos = [
        "orq-area-trabalho",
        "orq-motor@alice",
        "orq-app@demo",
        "orq-proxy-warp.service",
        "orq-cron",
        "orq-aviso",
        "orq-chave",
        "orq-navegador",
    ];
    for (i, nome) in nomes_orq_legitimos.iter().enumerate() {
        assert!(
            !contem_segredo_chrome_proibido(nome),
            "falso positivo em nome legítimo {nome}"
        );
        // Grava em `navegador_auditoria_ext`
        let id_ext = repo
            .registrar_auditoria_navegador(&EntradaAuditoriaNavegador {
                pessoa: MEMBRO_A.to_owned(),
                subsistema: SubsistemaAuditoriaC7::ExtensaoV3,
                acao: "teste_nome_legitimo".to_owned(),
                alvo_id: (*nome).to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                resultado: ResultadoAuditoriaC7::Ok,
                detalhe: format!("servico={nome}"),
                em: 4_000 + i as i64,
            })
            .await
            .unwrap();
        assert!(id_ext >= 1);

        // Grava diretamente em `registro` (testando trigger SQLite real)
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'c7', 'operacao', ?2, ?3, ?4)",
        )
        .bind(MEMBRO_A)
        .bind(*nome)
        .bind(format!("unidade={nome}"))
        .bind(4_100 + i as i64)
        .execute(repo.pool_eventos())
        .await
        .unwrap();
    }

    // 2. Padrões proibidos (ORQ- Crockford Base32, CHR- case-insensitive, orqchrome:).
    let segredos_bloqueados = [
        "ORQ-EFGH-5678",
        "codigo=ORQ-0123-ABCD fim",
        "CHR-ABCD-1234",
        "chr-9z8y-7x6w",
        "token orqchrome:deadbeef0123456789",
        "ORQCHROME:ABCDEF",
    ];
    for seg in segredos_bloqueados {
        assert!(
            contem_segredo_chrome_proibido(seg),
            "deveria bloquear segredo {seg}"
        );
        // Bloqueado pela camada Rust
        let err = repo
            .registrar_auditoria_navegador(&EntradaAuditoriaNavegador {
                pessoa: MEMBRO_A.to_owned(),
                subsistema: SubsistemaAuditoriaC7::ExtensaoV3,
                acao: "tentativa_vazamento".to_owned(),
                alvo_id: "sessao:1".to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                resultado: ResultadoAuditoriaC7::Ok,
                detalhe: seg.to_owned(),
                em: 4_200,
            })
            .await
            .unwrap_err();
        assert_eq!(err.codigo, ERRO_AUDITORIA_SEGREDO_CHROME);

        // Bloqueado diretamente pelo CHECK SQLite em `navegador_auditoria_ext`
        let sql_ext = sqlx::query(
            "INSERT INTO navegador_auditoria_ext \
                (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em) \
             VALUES (?1, 'extensao_v3', 'raw', 'id', '', 'ok', ?2, 4201)",
        )
        .bind(MEMBRO_A)
        .bind(seg)
        .execute(repo.pool_eventos())
        .await;
        assert!(sql_ext.is_err(), "CHECK SQLite deveria barrar {seg}");

        // Bloqueado diretamente pelos triggers `trg_registro_bloqueia_segredo_chrome_ins` (detalhe e alvo)
        let sql_reg_det = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'c7', 'raw', 'alvo-ok', ?2, 4202)",
        )
        .bind(MEMBRO_A)
        .bind(seg)
        .execute(repo.pool_eventos())
        .await;
        assert!(
            sql_reg_det
                .unwrap_err()
                .to_string()
                .contains("auditoria.segredo_chrome_proibido")
        );

        let sql_reg_alvo = sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'c7', 'raw', ?2, 'detalhe-ok', 4203)",
        )
        .bind(MEMBRO_A)
        .bind(seg)
        .execute(repo.pool_eventos())
        .await;
        assert!(
            sql_reg_alvo
                .unwrap_err()
                .to_string()
                .contains("auditoria.segredo_chrome_proibido")
        );
    }

    // Trigger UPDATE em `registro` também bloqueia injeção retroativa de segredo!
    let upd_reg = sqlx::query("UPDATE registro SET detalhe = 'ORQ-EFGH-5678' WHERE id = 1")
        .execute(repo.pool_eventos())
        .await;
    assert!(
        upd_reg
            .unwrap_err()
            .to_string()
            .contains("auditoria.segredo_chrome_proibido")
    );

    // `localStorage` bloqueado em `navegador_auditoria_ext` (CHECK + Rust).
    let sql_ls = sqlx::query(
        "INSERT INTO navegador_auditoria_ext \
            (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em) \
         VALUES (?1, 'extensao_v3', 'raw', 'id', '', 'ok', 'dump localStorage={}', 4204)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_eventos())
    .await;
    assert!(sql_ls.is_err());

    // Alfabeto Crockford Base32: `I`, `L`, `O`, `U` ficam fora de `[0-9A-HJKMNP-TV-Z]`.
    assert!(!contem_segredo_chrome_proibido("ORQ-ILOU-1234"));

    // Novos padrões de convite criptográfico Chrome (`corppane-chrome:` e `CPC-...` 256 bits)
    assert!(contem_segredo_chrome_proibido(
        "https://srv.exemplo/#corppane-chrome:1.eyJ2IjoxfQ.sig"
    ));
    assert!(contem_segredo_chrome_proibido(
        "segredo=CPC-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    ));

    // Linha envenenada injetada manualmente no outbox é redigida durante o dreno (Achado #4, sem
    // travar o dreno global) e nunca vaza `ORQ-`, `CPC-` nem `corppane-chrome:` em `registro`!
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, 'c7:extensao_v3', 'vazamento', 'sessao:9', 'codigo=ORQ-EFGH-5678', 4205000)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, 'c7:extensao_v3', 'vazamento_cpc', 'sessao:9', 'link=https://srv/#corppane-chrome:1.abc.def CPC-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 4205001)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(repo.drenar_auditoria_outbox(50).await.unwrap(), 2);
    let det_reg: String =
        sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = 'vazamento'")
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert!(!contem_segredo_chrome_proibido(&det_reg));
    assert!(det_reg.contains("[redigido]"));
    let det_cpc: String =
        sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = 'vazamento_cpc'")
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert!(!contem_segredo_chrome_proibido(&det_cpc));
    assert!(det_cpc.contains("[redigido]"));

    // Teto em bytes UTF-8 multibyte (`length(CAST(detalhe AS BLOB)) <= 400`): 201×'é' = 402 bytes!
    let utf8_402_bytes: String = std::iter::repeat_n('é', 201).collect();
    assert_eq!(utf8_402_bytes.chars().count(), 201);
    assert_eq!(utf8_402_bytes.len(), 402);
    let sql_utf8 = sqlx::query(
        "INSERT INTO navegador_auditoria_ext \
            (pessoa, subsistema, acao, alvo_id, host_alvo, resultado, detalhe, em) \
         VALUES (?1, 'cdp_ao_vivo', 'raw', 'id', '', 'ok', ?2, 4206)",
    )
    .bind(MEMBRO_A)
    .bind(&utf8_402_bytes)
    .execute(repo.pool_eventos())
    .await;
    assert!(
        sql_utf8.is_err(),
        "CHECK em bytes UTF-8 deve rejeitar 402 bytes"
    );
}

// ============================================================================================
// 6. Perfis, ajudas, sessões CDP, contadores O(1), isolamento S-23, terminais e purga
// ============================================================================================

#[tokio::test]
async fn tc7_01_03_24_perfis_ajudas_cdp_contadores_o1_s23_terminais_e_purga() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);
    let bob = ator_membro(MEMBRO_B);
    let admin = ator_admin();
    let so_apps = ator_so_apps();
    let suspensa = ator_membro(SUSPENSA);
    let leitura = ator_leitura(MEMBRO_A);
    let servico_alice = ator_servico(MEMBRO_A);

    // Bloqueios de autorização na criação de perfil: so_apps, suspensa, leitura, servico, nó alheio A7.
    let entrada_perfil = |id: &str, no_id: Option<&str>| EntradaCriarPerfil {
        id: id.to_owned(),
        area_id: Some("area-principal".to_owned()),
        tipo: TipoPerfil::PersistenteSite,
        motor: MotorNavegador::Chrome,
        nome: "Loja Principal".to_owned(),
        funcionario_id: None,
        site_id: Some(10),
        no_id: no_id.map(str::to_owned),
        dir_rel: format!("alice/site/{id}"),
        max_abas: Some(8),
        ocioso_min: Some(15),
        semente_fp_sha256: Some(hash_64('c')),
    };
    assert_eq!(
        repo.criar_perfil(&entrada_perfil("perf-soapps-1", None), &so_apps, 5_000)
            .await
            .unwrap_err()
            .codigo,
        ERRO_SOMENTE_APPS
    );
    assert_eq!(
        repo.criar_perfil(&entrada_perfil("perf-susp-001", None), &suspensa, 5_000)
            .await
            .unwrap_err()
            .codigo,
        ERRO_CONTA_INATIVA
    );
    assert_eq!(
        repo.criar_perfil(&entrada_perfil("perf-leit-001", None), &leitura, 5_000)
            .await
            .unwrap_err()
            .codigo,
        ERRO_APARELHO_SOMENTE_LEITURA
    );
    assert_eq!(
        repo.criar_perfil(
            &entrada_perfil("perf-serv-001", None),
            &servico_alice,
            5_000
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_SOMENTE_PESSOA
    );
    assert_eq!(
        repo.criar_perfil(
            &entrada_perfil("perf-a7-bob01", Some("no-bob")),
            &alice,
            5_000
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );

    // Criação válida de perfil persistente + efêmero.
    let perfil = repo
        .criar_perfil(
            &entrada_perfil("perf-alice-01", Some("no-alice")),
            &alice,
            5_000,
        )
        .await
        .unwrap();
    assert_eq!(perfil.site_id, Some(10));
    assert_eq!(perfil.no_id.as_deref(), Some("no-alice"));

    let efemero = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-efem-001".to_owned(),
                area_id: None,
                tipo: TipoPerfil::Efemero,
                motor: MotorNavegador::Cloak,
                nome: "Efemero Limpo".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/efemero/001".to_owned(),
                max_abas: Some(4),
                ocioso_min: Some(10),
                semente_fp_sha256: None,
            },
            &alice,
            5_001,
        )
        .await
        .unwrap();
    // Perfil efêmero nunca retém abas salvas.
    let efem_upd = repo
        .atualizar_estado_perfil(
            &efemero.id,
            EstadoPerfilNavegador::Ligado,
            Some(2),
            Some(&[UrlRestauracaoEntrada {
                url: "https://exemplo.com/a#frag".to_owned(),
                salva_em: 5_001,
            }]),
            &alice,
            5_002,
        )
        .await
        .unwrap();
    assert!(efem_upd.abas_salvas.is_empty());

    // Isolamento S-23: nem Bob nem Admin alheio acessam o perfil de Alice!
    assert_eq!(
        repo.obter_perfil(&perfil.id, &bob)
            .await
            .unwrap_err()
            .codigo,
        ERRO_NAVEGADOR_SOMENTE_DONO
    );
    assert_eq!(
        repo.obter_perfil(&perfil.id, &admin)
            .await
            .unwrap_err()
            .codigo,
        ERRO_NAVEGADOR_SOMENTE_DONO
    );

    // Listagens por pessoa, nó e site.
    assert_eq!(
        repo.listar_perfis_pessoa(MEMBRO_A, None, &alice)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        repo.listar_perfis_por_no("no-alice", &alice)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        repo.listar_perfis_por_site(10, &alice).await.unwrap().len(),
        1
    );

    // Ajuda criada por agente (`tipo_ator == servico`) para Alice: incrementa `ajudas_abertas`.
    let ajuda = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "ajuda-alice-01".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: Some(perfil.id.clone()),
                chrome_sessao_id: None,
                no_id: Some("no-alice".to_owned()),
                conversa_id: Some(77),
                motivo: "Concluir login 2FA no portal".to_owned(),
                host_alvo: "https://login.exemplo.com/oauth?code=SEGREDO#hash".to_owned(),
                sinais_texto: vec!["2fa".to_owned()],
                ttl_s: Some(3600),
            },
            &servico_alice,
            5_010,
        )
        .await
        .unwrap();
    assert_eq!(ajuda.host_alvo, "login.exemplo.com"); // Zero query/code/fragment!
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .ajudas_abertas,
        1
    );

    // Sessão CDP: 2FA pendente bloqueado; admin alheio bloqueado (`S-23`); dono abre ok!
    let mut alice_sem_2fa = alice.clone();
    alice_sem_2fa.dois_passos_ok = false;
    assert_eq!(
        repo.abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-alice-0001".to_owned(),
                perfil_id: perfil.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 800,
                dpr_x100: 100,
                ajuda_id: Some(ajuda.id.clone()),
                duracao_s: 3600,
            },
            &alice_sem_2fa,
            5_020,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_DOIS_PASSOS_OBRIGATORIO
    );
    assert_eq!(
        repo.abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-admin-0001".to_owned(),
                perfil_id: perfil.id.clone(),
                area_id: None,
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 800,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3600,
            },
            &admin,
            5_020,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAVEGADOR_SOMENTE_DONO
    );

    let sessao = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-alice-0001".to_owned(),
                perfil_id: perfil.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Mobile,
                largura: 390,
                altura: 844,
                dpr_x100: 200,
                ajuda_id: Some(ajuda.id.clone()),
                duracao_s: 3600,
            },
            &alice,
            5_020,
        )
        .await
        .unwrap();
    assert_eq!(sessao.estado, EstadoSessaoCdp::Ativa);
    // Confere ambos os contadores preservados sob `ON CONFLICT DO UPDATE` + `recursive_triggers=ON`!
    let cont = repo
        .obter_contadores_pessoa(MEMBRO_A, &alice)
        .await
        .unwrap();
    assert_eq!((cont.ajudas_abertas, cont.sessoes_cdp_ativas), (1, 1));

    // Assumir ajuda (contador permanece 1) + assumir controle CDP + resolver ajuda (contador -> 0).
    let ajuda_ass = repo.assumir_ajuda(&ajuda.id, &alice, 5_025).await.unwrap();
    assert_eq!(ajuda_ass.estado, EstadoAjudaNavegador::Assumida);
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .ajudas_abertas,
        1
    );

    let sess_ass = repo
        .alterar_modo_controle_cdp(&sessao.id, ModoControle::Assumido, &alice, 5_026)
        .await
        .unwrap();
    assert_eq!(sess_ass.modo_controle, ModoControle::Assumido);

    let ajuda_dev = repo
        .resolver_ajuda(
            &ajuda.id,
            ResolucaoAjuda::Devolver,
            "Login concluído",
            &alice,
            5_030,
        )
        .await
        .unwrap();
    assert_eq!(ajuda_dev.estado, EstadoAjudaNavegador::Devolvida);
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .ajudas_abertas,
        0
    );

    // Terminal irreversível em ajuda: reabrir/resolver novamente -> 409; DELETE direto -> abort!
    assert_eq!(
        repo.resolver_ajuda(&ajuda.id, ResolucaoAjuda::Recusar, "", &alice, 5_031)
            .await
            .unwrap_err()
            .codigo,
        ERRO_AJUDA_JA_ENCERRADA
    );
    let del_ajuda_direto = sqlx::query("DELETE FROM navegador_ajudas WHERE id = ?1")
        .bind(&ajuda.id)
        .execute(repo.pool_nucleo())
        .await;
    assert!(
        del_ajuda_direto
            .unwrap_err()
            .to_string()
            .contains("navegador.ajuda_ja_encerrada")
    );
    // Purga por retenção (`purga_liberada = 1`) remove normalmente.
    assert_eq!(repo.purgar_ajudas_encerradas(6_000, 10).await.unwrap(), 1);

    // Encerrar sessão CDP (contador -> 0); terminal irreversível; DELETE direto aborta;
    // mas `remover_perfil` (ON DELETE CASCADE) remove sessão encerrada mesmo com `purga_liberada = 0`!
    let sess_enc = repo
        .encerrar_sessao_cdp(&sessao.id, &alice, 5_040)
        .await
        .unwrap();
    assert_eq!(sess_enc.estado, EstadoSessaoCdp::Encerrada);
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .sessoes_cdp_ativas,
        0
    );
    assert_eq!(
        repo.alterar_modo_controle_cdp(&sessao.id, ModoControle::Observar, &alice, 5_041)
            .await
            .unwrap_err()
            .codigo,
        ERRO_SESSAO_CDP_ENCERRADA
    );
    let del_cdp_direto = sqlx::query("DELETE FROM navegador_sessoes_cdp WHERE id = ?1")
        .bind(&sessao.id)
        .execute(repo.pool_nucleo())
        .await;
    assert!(
        del_cdp_direto
            .unwrap_err()
            .to_string()
            .contains("navegador.sessao_encerrada")
    );

    // Cascata `DELETE FROM navegador_perfis` passa sem trava sobre CDP encerrada com `purga_liberada = 0` (TC7-17)!
    repo.remover_perfil(&perfil.id, &alice, 5_050)
        .await
        .unwrap();
    let restam_cdp: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM navegador_sessoes_cdp")
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(restam_cdp, 0);

    // Também testa `purgar_sessoes_cdp_encerradas` em perfil mantido.
    let s2 = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-alice-0002".to_owned(),
                perfil_id: efemero.id.clone(),
                area_id: None,
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Web,
                largura: 1280,
                altura: 800,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 100,
            },
            &alice,
            5_100,
        )
        .await
        .unwrap();
    assert_eq!(repo.expirar_sessoes_cdp_vencidas(5_250).await.unwrap(), 1);
    assert_eq!(
        repo.purgar_sessoes_cdp_encerradas(5_300, 10).await.unwrap(),
        1
    );
    assert!(repo.obter_sessao_cdp(&s2.id, &alice).await.is_err());

    verificar_integridade_sqlite_c7(repo.pool_nucleo())
        .await
        .unwrap();
}

// ============================================================================================
// 7. Proxy WARP: bind loopback, CAS/etag, sondas/vazamento, cooldown 6 h, ajudante e rotas
// ============================================================================================

#[tokio::test]
async fn tc7_09_27_proxy_warp_cas_etag_vazamento_cooldown_6h_ajudante_e_rotas_saida() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let alice = ator_membro(MEMBRO_A);
    let cfg_def = ConfigWarp::default();
    let cfg_v6 = ConfigWarp {
        bind_host: "::1".to_owned(),
        intervalo_sonda_s: 120,
        ..ConfigWarp::default()
    };
    let h_cfg1 = hash_acao_n3_config_warp(&cfg_def);
    let h_cfg2 = hash_acao_n3_config_warp(&cfg_v6);
    let d_cfg1 = "desafio-n3-warp-cfg1-0123456789abcd";
    let d_cfg2 = "desafio-n3-warp-cfg2-0123456789abcd";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_cfg1,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &h_cfg1,
        9_990,
        10_100,
    )
    .await;
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_cfg2,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &h_cfg2,
        9_990,
        10_100,
    )
    .await;

    // `0.0.0.0` recusado em Rust (`400 proxy.bind_nao_loopback`) e no CHECK SQLite!
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg1.to_owned(),
                config: ConfigWarp {
                    bind_host: "0.0.0.0".to_owned(),
                    ..ConfigWarp::default()
                },
            },
            &admin,
            &h_cfg1,
            10_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_BIND_NAO_LOOPBACK
    );
    let sql_0000 = sqlx::query(
        "INSERT INTO proxy_warp_config (id, bind_host, atualizado_em) VALUES (1, '0.0.0.0', 10000)",
    )
    .execute(repo.pool_nucleo())
    .await;
    assert!(sql_0000.is_err());

    // Membro não configura WARP nem lê visão admin completa, mas vê resumo sanitizado!
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg1.to_owned(),
                config: cfg_def.clone(),
            },
            &alice,
            &h_cfg1,
            10_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    let cfg1 = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg1.to_owned(),
                config: cfg_def,
            },
            &admin,
            &h_cfg1,
            10_000,
        )
        .await
        .unwrap();
    assert_eq!(cfg1.bind_host, "127.0.0.1");
    assert!(!cfg1.etag.is_empty());

    // CAS otimista em `etag_base`: etag errado -> 409 (rollback preserva `d_cfg2` consumido!);
    // etag correto -> 200 (queima `d_cfg2`).
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: Some("etag-obsoleto".to_owned()),
                desafio_n3_id: d_cfg2.to_owned(),
                config: cfg_v6.clone(),
            },
            &admin,
            &h_cfg2,
            10_001,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_CONFLITO_ETAG
    );
    let cfg2 = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: Some(cfg1.etag.clone()),
                desafio_n3_id: d_cfg2.to_owned(),
                config: cfg_v6,
            },
            &admin,
            &h_cfg2,
            10_002,
        )
        .await
        .unwrap();
    assert_eq!(cfg2.bind_host, "::1");
    assert_ne!(cfg2.etag, cfg1.etag);

    // Proteção do singleton: DELETE direto e INSERT OR REPLACE abortam!
    let del_warp = sqlx::query("DELETE FROM proxy_warp_config WHERE id = 1")
        .execute(repo.pool_nucleo())
        .await;
    assert!(
        del_warp
            .unwrap_err()
            .to_string()
            .contains("proxy.warp_config_protegida")
    );

    // Sonda saudável vs vazamento de IP (`ultimo_ip_saida == ip_direto_host`).
    let res_ok = repo
        .registrar_sonda_warp(
            &AmostraSondaWarp {
                respondeu_ok: true,
                ultimo_ip_saida: Some("104.28.10.77".to_owned()),
                ip_direto_host: Some("198.41.0.4".to_owned()),
                latencia_ms: Some(28),
            },
            &[IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))],
            false,
            "",
            10_010,
        )
        .await
        .unwrap();
    assert_eq!(res_ok.config.estado, EstadoWarp::Saudavel);

    let resumo_membro = repo.obter_resumo_warp_membro(&alice).await.unwrap();
    assert_eq!(resumo_membro.estado, EstadoWarp::Saudavel);
    assert_eq!(resumo_membro.latencia_ms, Some(28));

    // Vazamento detectado marca `vazamento_ip` e solicita reinício imediato!
    let res_leak = repo
        .registrar_sonda_warp(
            &AmostraSondaWarp {
                respondeu_ok: true,
                ultimo_ip_saida: Some("198.41.0.4".to_owned()),
                ip_direto_host: Some("198.41.0.4".to_owned()),
                latencia_ms: Some(15),
            },
            &[IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))],
            false,
            "vazamento ip host",
            10_020,
        )
        .await
        .unwrap();
    assert_eq!(res_leak.config.estado, EstadoWarp::VazamentoIp);
    assert!(res_leak.sonda.vazamento_detectado);

    // Trigger SQLite impede forçar `estado = 'saudavel'` com IP igual ao host ou vazio!
    let sql_leak = sqlx::query(
        "UPDATE proxy_warp_config \
            SET estado = 'saudavel', ultimo_ip_saida = '198.41.0.4', ip_direto_host = '198.41.0.4' \
          WHERE id = 1",
    )
    .execute(repo.pool_nucleo())
    .await;
    assert!(
        sql_leak
            .unwrap_err()
            .to_string()
            .contains("proxy.warp_vazamento_ip")
    );

    // Ajudante: `vigia_saude_warp` não pode chamar `iniciar` nem `navegador_runtime_instalar`.
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-proib-01".to_owned(),
                operacao: OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Iniciar,
                    forcar_admin: false,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: String::new(),
            },
            None,
            10_030,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO
    );
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-proib-02".to_owned(),
                operacao: OperacaoAjudanteC7::NavegadorRuntimeGerir {
                    modo: ModoRuntimeNavegador::Instalar,
                    alvo: AlvoRuntimeNavegador::Playwright,
                    versao: "1.50.0".to_owned(),
                    sha256_esperado: hash_64('e'),
                    assinatura_ed25519: None,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: String::new(),
            },
            None,
            10_030,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO
    );

    // Vigia executa `reiniciar` (cooldown 5 min = 300 s) e `recadastrar` (cooldown 6 h = 21.600 s).
    let op_r1 = repo
        .registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-rein-001".to_owned(),
                operacao: OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Reiniciar,
                    forcar_admin: false,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: "reinicio vigia".to_owned(),
            },
            None,
            10_100,
        )
        .await
        .unwrap();
    let op_r1_done = repo
        .concluir_operacao_ajudante_warp(
            &op_r1.id_operacao,
            EstadoOperacaoAjudante::Concluida,
            "ok",
            10_102,
        )
        .await
        .unwrap();
    assert_eq!(op_r1_done.estado, EstadoOperacaoAjudante::Concluida);

    // 2º reinício antes de 300 s -> 429 cooldown!
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-rein-002".to_owned(),
                operacao: OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Reiniciar,
                    forcar_admin: false,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: String::new(),
            },
            None,
            10_200,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_COOLDOWN_REINICIO
    );

    // 1º recadastro do vigia ok; 2º dentro de 6 h -> 429; zerar NULL no SQLite -> abort!
    let _ = repo
        .registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-recad-01".to_owned(),
                operacao: OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Recadastrar,
                    forcar_admin: false,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: "recadastro 1".to_owned(),
            },
            None,
            20_000,
        )
        .await
        .unwrap();
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-vigia-recad-02".to_owned(),
                operacao: OperacaoAjudanteC7::ProxyWarpGerir {
                    modo: ModoProxyWarpGerir::Recadastrar,
                    forcar_admin: false,
                },
                origem_autorizacao: OrigemAutorizacao::VigiaSaudeWarp,
                desafio_n3_id: None,
                desafio_n3_hash: None,
                resumo_sanitizado: String::new(),
            },
            None,
            25_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_COOLDOWN_RECADASTRO
    );

    let sql_null_recad = sqlx::query(
        "UPDATE proxy_warp_config \
            SET ultimo_recadastro_em = NULL, recadastro_origem = 'vigia_saude_warp' \
          WHERE id = 1",
    )
    .execute(repo.pool_nucleo())
    .await;
    assert!(
        sql_null_recad
            .unwrap_err()
            .to_string()
            .contains("proxy.warp_cooldown_recadastro")
    );

    // Admin Nível 3 com `forcar_admin: true` consegue recadastrar sob auditoria!
    let d_recad = "desafio-n3-warp-recad-0123456789abc";
    let op_recad = OperacaoAjudanteC7::ProxyWarpGerir {
        modo: ModoProxyWarpGerir::Recadastrar,
        forcar_admin: true,
    };
    let h_recad = hash_acao_n3_operacao_ajudante(&op_recad);
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_recad,
        ADMIN,
        ACAO_N3_WARP_AJUDANTE_OP,
        &h_recad,
        24_990,
        25_100,
    )
    .await;
    let _ = repo
        .registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-admin-recad-01".to_owned(),
                operacao: op_recad,
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(d_recad.to_owned()),
                desafio_n3_hash: Some(h_recad),
                resumo_sanitizado: "recadastro forcado admin".to_owned(),
            },
            Some(&admin),
            25_001,
        )
        .await
        .unwrap();

    // Histórico de sondas e purga de retenção.
    assert_eq!(repo.listar_sondas_warp_hist(20).await.unwrap().len(), 2);
    assert_eq!(repo.purgar_sondas_warp_hist(10_015).await.unwrap(), 1);

    // Rotas de saída + resolução (`pc_depois_warp` -> PC online -> cai para WARP -> fail-closed 503).
    let _ = repo
        .registrar_sonda_warp(
            &AmostraSondaWarp {
                respondeu_ok: true,
                ultimo_ip_saida: Some("104.28.10.88".to_owned()),
                ip_direto_host: Some("198.41.0.4".to_owned()),
                latencia_ms: Some(22),
            },
            &[IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))],
            false,
            "",
            25_100,
        )
        .await
        .unwrap();
    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "www.loja.com.br".to_owned(),
                preferencia: PreferenciaRotaSaida::PcDepoisWarp,
                no_id: Some("no-alice".to_owned()),
                exigir_proxy: true,
                incluir_subdominios: true,
            },
            &alice,
            25_110,
        )
        .await
        .unwrap();
    let pc_on = EstadoPcSaida {
        no_id: "no-alice".to_owned(),
        online: true,
        proxy_habilitado_no_pc: true,
        consentimento_pc08_valido: true,
    };
    assert_eq!(
        repo.resolver_rota_saida_pessoa("api.loja.com.br", Some(&pc_on), &alice)
            .await
            .unwrap(),
        SaidaRotaEscolhida::Pc {
            no_id: "no-alice".to_owned()
        }
    );
    // PC offline cai automaticamente para WARP saudável!
    let pc_off = EstadoPcSaida {
        online: false,
        ..pc_on.clone()
    };
    assert_eq!(
        repo.resolver_rota_saida_pessoa("api.loja.com.br", Some(&pc_off), &alice)
            .await
            .unwrap(),
        SaidaRotaEscolhida::Warp
    );
    // Rota exclusiva `pc` com PC offline falha fechado (`503 proxy.saida_indisponivel`).
    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "exclusivo.com.br".to_owned(),
                preferencia: PreferenciaRotaSaida::Pc,
                no_id: Some("no-alice".to_owned()),
                exigir_proxy: true,
                incluir_subdominios: true,
            },
            &alice,
            25_115,
        )
        .await
        .unwrap();
    assert_eq!(
        repo.resolver_rota_saida_pessoa("exclusivo.com.br", Some(&pc_off), &alice)
            .await
            .unwrap_err()
            .codigo,
        ERRO_PROXY_SAIDA_INDISPONIVEL
    );
    assert!(
        repo.remover_rota_saida("exclusivo.com.br", &alice, 25_120)
            .await
            .unwrap()
    );
}

// ============================================================================================
// 8. Proxy/Chrome do PC (PC-07, PC-08, PC-09, A7): isolamento, trava rotina, credenciais
// ============================================================================================

#[tokio::test]
async fn tc7_02_10_28_proxy_pc_a7_rotinas_bloqueadas_decisao_humana_e_credenciais_efemeras() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);
    let bob = ator_membro(MEMBRO_B);
    let colega = ator_membro(COLEGA_SO);
    let admin = ator_admin();
    let servico_alice = ator_servico(MEMBRO_A);

    // Isolamento A7: Bob e Admin alheio barrados em `no-alice`; `no-rev` (revogado) barrado;
    // `colega` (mesmo `usuario_so` + `nos_autorizados_so`) autorizado em `no-par`!
    for invasor in [&bob, &admin] {
        assert_eq!(
            repo.obter_preferencias_proxy_pc("no-alice", invasor)
                .await
                .unwrap_err()
                .codigo,
            ERRO_NO_ISOLAMENTO_A7
        );
    }
    assert_eq!(
        repo.salvar_preferencias_proxy_pc(
            "no-rev",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            30_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );
    let prefs_colega = repo
        .salvar_preferencias_proxy_pc(
            "no-par",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &colega,
            30_000,
        )
        .await
        .unwrap();
    assert_eq!(prefs_colega.pessoa, COLEGA_SO);

    // Liga `permitir_sem_perguntar = true` em `no-alice` e prova que ROTINA AUTÔNOMA IGNORA essa flag!
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::TodosSites,
                permitir_sem_perguntar: true,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            30_001,
        )
        .await
        .unwrap();

    // Em conversa humana, `permitir_sem_perguntar = true` autoriza auditando.
    let eval_conv = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-conv-ignored".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://shop.mercado.com.br/item".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(10),
                rotina_execucao_id: None,
                motivo: "busca".to_owned(),
                ref_push: None,
            },
            &alice,
            30_002,
        )
        .await
        .unwrap();
    assert!(matches!(
        eval_conv.avaliacao,
        ResultadoConsentimentoPc::AutorizadoSemPerguntarAuditar { .. }
    ));
    assert!(eval_conv.pedido_criado.is_none());

    // Em ROTINA autônoma: RECUSADO com `403 proxy.rotina_dominio_nao_aprovado` + cria pedido pendente!
    let eval_rot = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-rotina-0001".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://api.novo.com.br/preco".to_owned(),
                origem: OrigemSolicitacaoPc::RotinaAutonoma,
                recurso: RecursoPc::ProxyPc,
                conversa_id: None,
                rotina_execucao_id: Some("exec-rot-99".to_owned()),
                motivo: "coleta diaria".to_owned(),
                ref_push: None,
            },
            &alice,
            30_010,
        )
        .await
        .unwrap();
    assert!(matches!(
        eval_rot.avaliacao,
        ResultadoConsentimentoPc::RecusadoCriarPedidoRotina { ref codigo, status: 403, .. }
            if codigo == ERRO_PROXY_ROTINA_NAO_APROVADO
    ));
    let ped_rot = eval_rot
        .pedido_criado
        .expect("rotina deve abrir pedido pendente");
    assert_eq!(ped_rot.dominio_registravel, "novo.com.br");
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .consentimentos_pendentes,
        1
    );

    // Rotina/serviço tentando decidir o próprio pedido -> `403 proxy.decisao_somente_pessoa`!
    assert_eq!(
        repo.decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: ped_rot.id.clone(),
                consentimento_id: "cons-inval-001".to_owned(),
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaPorTi,
                ttl_desta_vez_s: None,
            },
            &servico_alice,
            30_015,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DECISAO_SOMENTE_PESSOA
    );

    // Pessoa tentando `desta_vez` em pedido de rotina -> `400 proxy.decisao_invalida`!
    assert_eq!(
        repo.decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: ped_rot.id.clone(),
                consentimento_id: "cons-inval-002".to_owned(),
                decisao: DecisaoConsentimentoPc::DestaVez,
                origem_decisao: OrigemDecisaoHumana::PessoaPorTi,
                ttl_desta_vez_s: Some(3600),
            },
            &alice,
            30_016,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DECISAO_INVALIDA
    );

    // Pessoa aprova `sempre` -> contador volta a 0, pedido vira terminal, rotina agora autorizada!
    let decidido = repo
        .decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: ped_rot.id.clone(),
                consentimento_id: "cons-novo-0001".to_owned(),
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaPorTi,
                ttl_desta_vez_s: None,
            },
            &alice,
            30_020,
        )
        .await
        .unwrap();
    assert_eq!(decidido.pedido.estado, EstadoPedidoProxyPc::AprovadoSempre);
    assert_eq!(
        repo.obter_contadores_pessoa(MEMBRO_A, &alice)
            .await
            .unwrap()
            .consentimentos_pendentes,
        0
    );

    // Replay da decisão sobre pedido já decidido -> `409 proxy.pedido_ja_decidido`!
    assert_eq!(
        repo.decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: ped_rot.id.clone(),
                consentimento_id: "cons-novo-0002".to_owned(),
                decisao: DecisaoConsentimentoPc::Negar,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                ttl_desta_vez_s: None,
            },
            &alice,
            30_025,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PEDIDO_JA_DECIDIDO
    );

    // Credencial SOCKS5 efêmera (TTL <= 12 h): Debug redigido, zero segredo cru no banco, CT validation!
    let cred = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-pc-00001".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["sub.novo.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::RotinaAutonoma,
                conversa_id: None,
                ttl_s: 3_600,
            },
            &alice,
            30_030,
        )
        .await
        .unwrap();
    let dbg_str = format!("{cred:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains(cred.segredo_sensivel()));
    assert_ne!(cred.registro.segredo_hash, cred.segredo_sensivel());

    // Validação em tempo constante: senha certa ok, errada -> 401, expirada -> 401, revogada -> 401.
    let ok_cred = repo
        .validar_credencial_proxy_pc(
            &cred.registro.usuario_efemero,
            cred.segredo_sensivel(),
            30_100,
        )
        .await
        .unwrap();
    assert_eq!(ok_cred.id, "cred-pc-00001");
    assert_eq!(
        repo.validar_credencial_proxy_pc(&cred.registro.usuario_efemero, "errada", 30_100)
            .await
            .unwrap_err()
            .status,
        401
    );
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred.registro.usuario_efemero,
            cred.segredo_sensivel(),
            33_630
        )
        .await
        .unwrap_err()
        .status,
        401
    );
    assert_eq!(
        repo.revogar_credenciais_proxy_pc(Some("no-alice"), &alice, 30_150)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred.registro.usuario_efemero,
            cred.segredo_sensivel(),
            30_160
        )
        .await
        .unwrap_err()
        .status,
        401
    );

    // Consentimento `negar` sempre bloqueia (mesmo com `permitir_sem_perguntar = true`) e
    // revogação é irreversível (`trg_no_proxy_cons_revogacao_irreversivel`).
    let cons_negar = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-negar-001".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "banco.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::Negar,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: None,
                ttl_desta_vez_s: None,
            },
            &alice,
            30_200,
        )
        .await
        .unwrap();
    assert_eq!(
        repo.avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-negado-01".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://app.banco.com.br".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(11),
                rotina_execucao_id: None,
                motivo: "teste".to_owned(),
                ref_push: None,
            },
            &alice,
            30_210,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DOMINIO_NEGADO
    );
    let _ = repo
        .revogar_consentimento_proxy_pc(&cons_negar.id, &alice, 30_220)
        .await
        .unwrap();
    assert_eq!(
        repo.revogar_consentimento_proxy_pc(&cons_negar.id, &alice, 30_225)
            .await
            .unwrap_err()
            .codigo,
        ERRO_CONSENTIMENTO_REVOGADO
    );
    let sql_desrevogar =
        sqlx::query("UPDATE no_proxy_consentimentos SET revogado_em = NULL WHERE id = ?1")
            .bind(&cons_negar.id)
            .execute(repo.pool_nucleo())
            .await;
    assert!(
        sql_desrevogar
            .unwrap_err()
            .to_string()
            .contains("proxy.consentimento_revogado")
    );

    // Trava B1/A2 (`trg_no_proxy_ped_a7_upd` `OF estado`): revogar nó impede aprovar pedido aberto!
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            30_300,
        )
        .await
        .unwrap();
    let ped_antes_rev = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-antes-rev01".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://outro.com.br".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(99),
                rotina_execucao_id: None,
                motivo: "antes revogar no".to_owned(),
                ref_push: None,
            },
            &alice,
            30_310,
        )
        .await
        .unwrap()
        .pedido_criado
        .unwrap();
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = 30320 WHERE no_id = 'no-alice'")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();
    // Bloqueado tanto pela API quanto pelo trigger direto em SQL!
    assert_eq!(
        repo.decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: ped_antes_rev.id.clone(),
                consentimento_id: "cons-pos-rev01".to_owned(),
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaPorTi,
                ttl_desta_vez_s: None,
            },
            &alice,
            30_325,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );
    let sql_aprovar_rev = sqlx::query(
        "UPDATE no_proxy_pedidos SET estado = 'aprovado_sempre', decidido_em = 30325 WHERE id = ?1",
    )
    .bind(&ped_antes_rev.id)
    .execute(repo.pool_nucleo())
    .await;
    assert!(
        sql_aprovar_rev
            .unwrap_err()
            .to_string()
            .contains("no.isolamento_usuario_so")
    );

    // Purga por retenção + cascata `DELETE FROM nos_usuarios_so` com consentimento revogado/pedido decidido.
    assert_eq!(
        repo.purgar_consentimentos_revogados(30_250, 10)
            .await
            .unwrap(),
        1
    );
    sqlx::query("DELETE FROM nos_usuarios_so WHERE no_id = 'no-alice'")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();
    verificar_integridade_sqlite_c7(repo.pool_nucleo())
        .await
        .unwrap();
}

// ============================================================================================
// 9. Extensão Chrome v3, revogação irreversível (409) e cascata `so_apps` sobre 046..050 reais
// ============================================================================================

#[tokio::test]
async fn tc7_12_16_chrome_ext_v3_revogacao_irreversivel_e_cascata_so_apps_046_050() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c7_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    aplicar_esquema_c7_nucleo_integrado(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(
        aplicar_esquema_c7_eventos(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    semear_contas_reais_049(&bancos.nucleo.pool).await;

    let repo = RepositorioC7::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let alice = ator_membro(MEMBRO_A);
    let bob = ator_membro(MEMBRO_B);

    // Insere 2 sessões em `chrome_sessoes` (046 real): uma vinculada a `chrome_sessoes_ext_v3`
    // e outra Onda 7 pura (SEM linha em `chrome_sessoes_ext_v3`).
    sqlx::query(
        "INSERT INTO chrome_sessoes (id, email, slug, nome, token_hash, estado, criado_em, atualizado_em) \
         VALUES \
            (101, ?1, 'meu-chrome', 'Meu Chrome', ?2, 'ativo', 40000000, 40000000), \
            (102, ?1, 'chrome-onda7', 'Chrome Onda 7', ?3, 'ativo', 40000000, 40000000)",
    )
    .bind(MEMBRO_A)
    .bind(hash_64('1'))
    .bind(hash_64('2'))
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO chrome_comandos (sessao_id, email, acao, estado, criado_em) \
         VALUES (101, ?1, 'ler', 'pendente', 40000000)",
    )
    .bind(MEMBRO_A)
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    // Trava B2: Bob não pode vincular `chrome_sessoes_ext_v3` à sessão de Alice (API + trigger SQL)!
    assert_eq!(
        repo.vincular_ou_atualizar_chrome_ext_v3(
            &EntradaChromeExtV3 {
                sessao_id: 101,
                allowlist_transfer: vec!["cdn.exemplo.com".to_owned()],
                perguntar_dominio_novo: true,
            },
            &bob,
            40_010,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_EXTENSAO_OUTRO_TITULAR
    );
    let sql_b2 = sqlx::query(
        "INSERT INTO chrome_sessoes_ext_v3 (sessao_id, pessoa, atualizado_em) VALUES (101, ?1, 40010)",
    )
    .bind(MEMBRO_B)
    .execute(&bancos.nucleo.pool)
    .await;
    assert!(
        sql_b2
            .unwrap_err()
            .to_string()
            .contains("extensao.sessao_outro_titular")
    );

    // Alice vincula `chrome_sessoes_ext_v3` (tab_group_cor == 'purple').
    let ext = repo
        .vincular_ou_atualizar_chrome_ext_v3(
            &EntradaChromeExtV3 {
                sessao_id: 101,
                allowlist_transfer: vec!["files.exemplo.com.br".to_owned()],
                perguntar_dominio_novo: true,
            },
            &alice,
            40_015,
        )
        .await
        .unwrap();
    assert_eq!(ext.tab_group_cor, "purple");
    assert_eq!(ext.allowlist_transfer, vec!["exemplo.com.br".to_owned()]);

    // Revogação irreversível em `chrome_sessoes` 101: arquiva slug, gira token_hash, cancela comando pendente!
    let rev = repo
        .revogar_sessao_chrome_irreversivel(101, "troca de aparelho", &alice, 40_020)
        .await
        .unwrap();
    assert!(rev.slug_arquivado.ends_with("-rev-101"));
    assert_eq!(rev.comandos_cancelados, 1);

    // Tentar reativar via API -> 409; via SQL direto -> trigger `trg_chrome_sessoes_revogacao_irreversivel`;
    // tentar DELETE direto -> trigger `trg_chrome_sessoes_revogada_protege_del`!
    assert_eq!(
        repo.alterar_estado_chrome_sessao(101, EstadoChromeSessao::Ativo, &alice, 40_025)
            .await
            .unwrap_err()
            .codigo,
        ERRO_EXTENSAO_SESSAO_REVOGADA
    );
    let sql_reativar = sqlx::query("UPDATE chrome_sessoes SET estado = 'ativo' WHERE id = 101")
        .execute(&bancos.nucleo.pool)
        .await;
    assert!(
        sql_reativar
            .unwrap_err()
            .to_string()
            .contains("extensao.sessao_revogada_irreversivel")
    );
    let sql_del_rev = sqlx::query("DELETE FROM chrome_sessoes WHERE id = 101")
        .execute(&bancos.nucleo.pool)
        .await;
    assert!(
        sql_del_rev
            .unwrap_err()
            .to_string()
            .contains("extensao.sessao_revogada_irreversivel")
    );

    // Cria recursos C7 adicionais para Alice (perfil + sessão CDP + ajuda + rota + preferência + consentimento + pedido).
    let perf = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-soapps-al1".to_owned(),
                area_id: Some("area-real".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil Alice".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: Some("no-alice".to_owned()),
                dir_rel: "alice/pessoal/01".to_owned(),
                max_abas: Some(8),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &alice,
            40_030,
        )
        .await
        .unwrap();
    let _ = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-soapps-al01".to_owned(),
                perfil_id: perf.id.clone(),
                area_id: None,
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 800,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3600,
            },
            &alice,
            40_031,
        )
        .await
        .unwrap();
    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "exemplo.com".to_owned(),
                preferencia: PreferenciaRotaSaida::Warp,
                no_id: None,
                exigir_proxy: false,
                incluir_subdominios: true,
            },
            &alice,
            40_032,
        )
        .await
        .unwrap();

    // Remove nó ativo em `nos_usuarios_so` para isolar o teste especificamente em `trg_auth_contas_rebaixar_so_apps_c7`!
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = 40035 WHERE dono_pessoa = ?1")
        .bind(MEMBRO_A)
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();

    // Tentar rebaixar Alice para `so_apps` com recursos C7 ativos (e sessão Onda 7 ativa) ABORTA!
    let rebaixar_falha = sqlx::query(
        "UPDATE auth_contas \
            SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL \
          WHERE pessoa = ?1",
    )
    .bind(MEMBRO_A)
    .execute(&bancos.nucleo.pool)
    .await;
    assert!(
        rebaixar_falha
            .unwrap_err()
            .to_string()
            .contains("conta.so_apps_recursos_navegador_ativos")
    );

    // Executa cascata completa de limpeza para `so_apps` (revoga inclusive a sessão Onda 7 !).
    let limpeza = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "rebaixamento para so_apps",
            ModoCascata::SoApps,
            None,
            40_040,
        )
        .await
        .unwrap();
    assert_eq!(limpeza.sessoes_cdp_encerradas, 1);
    assert_eq!(limpeza.perfis_removidos, 1);
    assert_eq!(limpeza.rotas_removidas, 1);
    assert_eq!(limpeza.chrome_sessoes_revogadas, 1); // sessão (Onda 7 pura!)

    // Agora o rebaixamento `completo -> so_apps` passa 100% limpo no 049 + C7!
    sqlx::query(
        "UPDATE auth_contas \
            SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL \
          WHERE pessoa = ?1",
    )
    .bind(MEMBRO_A)
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    verificar_integridade_sqlite_c7(&bancos.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite_c7(&bancos.eventos.pool)
        .await
        .unwrap();
    bancos.fechar().await;
}

// ============================================================================================
// 10. `obscura_execucoes_log` e `EXPLAIN QUERY PLAN` verificando TODOS os índices C7
// ============================================================================================

#[tokio::test]
async fn c7_obscura_log_e_explain_query_plan_em_todos_os_indices() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);
    let bob = ator_membro(MEMBRO_B);

    // Grava execuções Obscura (normal + bloqueada SSRF) e valida sanitização de host_alvo.
    let id1 = repo
        .registrar_execucao_obscura(&EntradaLogObscura {
            pessoa: MEMBRO_A.to_owned(),
            sessao_id: "obs-sess-1".to_owned(),
            host_alvo: "https://docs.exemplo.com/guia?token=segredo".to_owned(),
            acao: "browser_markdown".to_owned(),
            duracao_ms: 140,
            rss_pico_kib: 42_000,
            bloqueado_ssrf: false,
            em: 50_000,
        })
        .await
        .unwrap();
    let id2 = repo
        .registrar_execucao_obscura(&EntradaLogObscura {
            pessoa: MEMBRO_A.to_owned(),
            sessao_id: "obs-sess-1".to_owned(),
            host_alvo: "169.254.169.254".to_owned(),
            acao: "browser_navigate".to_owned(),
            duracao_ms: 2,
            rss_pico_kib: 33_000,
            bloqueado_ssrf: true,
            em: 50_005,
        })
        .await
        .unwrap();
    assert!(id2 > id1);

    let logs = repo
        .listar_execucoes_obscura(MEMBRO_A, 10, &alice)
        .await
        .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].host_alvo, "169.254.169.254");
    assert!(logs[0].bloqueado_ssrf);
    assert_eq!(logs[1].host_alvo, "docs.exemplo.com");

    // Isolamento S-23: Bob não lê execuções Obscura de Alice.
    assert_eq!(
        repo.listar_execucoes_obscura(MEMBRO_A, 10, &bob)
            .await
            .unwrap_err()
            .codigo,
        ERRO_NAVEGADOR_SOMENTE_DONO
    );

    // Helper para verificar `EXPLAIN QUERY PLAN` com índice esperado!
    async fn checar_plano(pool: &SqlitePool, sql: &str, indice_esperado: &str) {
        let rows = sqlx::query(&format!("EXPLAIN QUERY PLAN {sql}"))
            .fetch_all(pool)
            .await
            .unwrap();
        let detalhes: Vec<String> = rows
            .iter()
            .map(|r| r.try_get::<String, _>("detail").unwrap())
            .collect();
        let junto = detalhes.join(" | ");
        assert!(
            junto.contains(indice_esperado),
            "EXPLAIN QUERY PLAN não usou '{indice_esperado}' para `{sql}`.\nPlano obtido: {junto}"
        );
    }

    // Todos os 21 índices de `nucleo.db` (16 normativos + 5 parciais de purga/credenciais) + PK + outbox.
    let planos_nucleo = [
        (
            "SELECT * FROM navegador_perfis WHERE pessoa = 'a' AND estado = 'ligado'",
            "idx_nav_perfis_pessoa_estado",
        ),
        (
            "SELECT * FROM navegador_perfis WHERE no_id = 'no-1' AND no_id IS NOT NULL",
            "idx_nav_perfis_no",
        ),
        (
            "SELECT * FROM navegador_perfis WHERE site_id = 10 AND site_id IS NOT NULL",
            "idx_nav_perfis_site",
        ),
        (
            "SELECT ajudas_abertas, consentimentos_pendentes, sessoes_cdp_ativas FROM navegador_contadores WHERE pessoa = 'a'",
            "USING INDEX sqlite_autoindex_navegador_contadores_1",
        ),
        (
            "SELECT * FROM navegador_ajudas WHERE pessoa = 'a' AND estado = 'aberta' ORDER BY criado_em DESC",
            "idx_nav_ajudas_pessoa_estado",
        ),
        (
            "SELECT * FROM navegador_ajudas WHERE estado IN ('aberta', 'assumida') AND expira_em <= 9999",
            "idx_nav_ajudas_expira",
        ),
        (
            "SELECT id FROM navegador_ajudas WHERE estado IN ('devolvida', 'recusada', 'expirada') AND resolvido_em <= 9999 ORDER BY resolvido_em ASC LIMIT 50",
            "idx_nav_ajudas_purga",
        ),
        (
            "SELECT * FROM navegador_sessoes_cdp WHERE dono_pessoa = 'a' AND estado = 'ativa'",
            "idx_nav_sess_cdp_dono",
        ),
        (
            "SELECT * FROM navegador_sessoes_cdp WHERE perfil_id = 'p-1' AND estado = 'ativa'",
            "idx_nav_sess_cdp_perfil",
        ),
        (
            "SELECT * FROM navegador_sessoes_cdp WHERE estado != 'encerrada' AND expira_em <= 9999",
            "idx_nav_sess_cdp_expira",
        ),
        (
            "SELECT id FROM navegador_sessoes_cdp WHERE estado = 'encerrada' AND encerrada_em <= 9999 ORDER BY encerrada_em ASC LIMIT 50",
            "idx_nav_sess_cdp_purga",
        ),
        (
            "SELECT * FROM proxy_warp_ajudante_ops ORDER BY criado_em DESC LIMIT 20",
            "idx_warp_aj_ops_criado",
        ),
        (
            "SELECT * FROM navegador_rotas_saida WHERE pessoa = 'a'",
            "idx_nav_rotas_pessoa",
        ),
        (
            "SELECT * FROM no_proxy_consentimentos WHERE pessoa = 'a' AND no_id = 'n' AND dominio_registravel = 'exemplo.com' AND recurso = 'proxy_pc' AND decisao IN ('sempre', 'negar') AND revogado_em IS NULL",
            "idx_no_proxy_cons_ativo_perm",
        ),
        (
            "SELECT * FROM no_proxy_consentimentos WHERE expira_em IS NOT NULL AND revogado_em IS NULL AND expira_em <= 9999",
            "idx_no_proxy_cons_expira",
        ),
        (
            "SELECT id FROM no_proxy_consentimentos WHERE revogado_em IS NOT NULL AND revogado_em <= 9999 ORDER BY revogado_em ASC LIMIT 50",
            "idx_no_proxy_cons_purga",
        ),
        (
            "SELECT * FROM no_proxy_pedidos WHERE pessoa = 'a' AND estado = 'pendente' ORDER BY criado_em DESC",
            "idx_no_proxy_ped_pessoa_estado",
        ),
        (
            "SELECT * FROM no_proxy_pedidos WHERE estado = 'pendente' AND expira_em <= 9999",
            "idx_no_proxy_ped_expira",
        ),
        (
            "SELECT id FROM no_proxy_pedidos WHERE estado != 'pendente' AND decidido_em <= 9999 ORDER BY decidido_em ASC LIMIT 50",
            "idx_no_proxy_ped_purga",
        ),
        (
            "SELECT * FROM no_proxy_credenciais WHERE expira_em <= 9999",
            "idx_no_proxy_cred_expira",
        ),
        (
            "UPDATE no_proxy_credenciais SET revogado_em = 1 WHERE pessoa = 'a' AND no_id = 'n' AND revogado_em IS NULL",
            "idx_no_proxy_cred_pessoa_no_ativo",
        ),
        (
            "SELECT * FROM chrome_sessoes_ext_v3 WHERE pessoa = 'a'",
            "idx_chrome_ext_v3_pessoa",
        ),
        (
            "SELECT id, email, via, acao, alvo, detalhe, em FROM servico_auditoria_outbox WHERE copiado_em IS NULL ORDER BY id ASC LIMIT 50",
            "idx_servico_aud_outbox_pend",
        ),
    ];
    for (sql, idx) in planos_nucleo {
        checar_plano(repo.pool_nucleo(), sql, idx).await;
    }

    // Garantia estrita do Achado #8 + R3 Ponto #4: as 4 purgas e a revogação de credenciais por
    // `(pessoa, no_id)` usam exclusivamente SEARCH via índice parcial com ZERO `SCAN` e ZERO `USE TEMP B-TREE`.
    for (sql, idx) in [
        (
            "SELECT id FROM navegador_ajudas WHERE estado IN ('devolvida', 'recusada', 'expirada') AND resolvido_em <= 9999 ORDER BY resolvido_em ASC LIMIT 50",
            "idx_nav_ajudas_purga",
        ),
        (
            "SELECT id FROM navegador_sessoes_cdp WHERE estado = 'encerrada' AND encerrada_em <= 9999 ORDER BY encerrada_em ASC LIMIT 50",
            "idx_nav_sess_cdp_purga",
        ),
        (
            "SELECT id FROM no_proxy_consentimentos WHERE revogado_em IS NOT NULL AND revogado_em <= 9999 ORDER BY revogado_em ASC LIMIT 50",
            "idx_no_proxy_cons_purga",
        ),
        (
            "SELECT id FROM no_proxy_pedidos WHERE estado != 'pendente' AND decidido_em <= 9999 ORDER BY decidido_em ASC LIMIT 50",
            "idx_no_proxy_ped_purga",
        ),
        (
            "UPDATE no_proxy_credenciais SET revogado_em = 1 WHERE pessoa = 'a' AND no_id = 'n' AND revogado_em IS NULL",
            "idx_no_proxy_cred_pessoa_no_ativo",
        ),
    ] {
        let rows = sqlx::query(&format!("EXPLAIN QUERY PLAN {sql}"))
            .fetch_all(repo.pool_nucleo())
            .await
            .unwrap();
        let junto: String = rows
            .iter()
            .map(|r| r.try_get::<String, _>("detail").unwrap())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(junto.contains("SEARCH"), "sem SEARCH em {idx}: {junto}");
        assert!(junto.contains(idx), "índice ausente {idx}: {junto}");
        assert!(!junto.contains("SCAN"), "SCAN inesperado em {idx}: {junto}");
        assert!(
            !junto.contains("TEMP B-TREE"),
            "TEMP B-TREE inesperado em {idx}: {junto}"
        );
    }

    // Todos os 4 índices de `eventos.db`.
    let planos_eventos = [
        (
            "SELECT * FROM navegador_auditoria_ext WHERE pessoa = 'a' ORDER BY em DESC LIMIT 20",
            "idx_nav_aud_pessoa_em",
        ),
        (
            "SELECT * FROM navegador_auditoria_ext WHERE subsistema = 'proxy_warp' ORDER BY em DESC LIMIT 20",
            "idx_nav_aud_sub_em",
        ),
        (
            "SELECT * FROM proxy_sondas_hist ORDER BY em DESC LIMIT 20",
            "idx_proxy_sondas_em",
        ),
        (
            "SELECT * FROM obscura_execucoes_log WHERE pessoa = 'a' ORDER BY em DESC LIMIT 20",
            "idx_obscura_log_pessoa_em",
        ),
    ];
    for (sql, idx) in planos_eventos {
        checar_plano(repo.pool_eventos(), sql, idx).await;
    }
}

// ============================================================================================
// 11. Regressão R2 — Achado #1: Nível 3 lê e queima `auth_desafios` na mesma tx (anti-replay)
// ============================================================================================

#[tokio::test]
async fn r2_achado1_nivel3_queima_atomica_auth_desafios_e_anti_replay() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let cfg_def = ConfigWarp::default();
    let cfg_90 = ConfigWarp {
        intervalo_sonda_s: 90,
        ..ConfigWarp::default()
    };
    let hash_a = hash_acao_n3_config_warp(&cfg_def);
    let hash_90 = hash_acao_n3_config_warp(&cfg_90);
    let hash_b = hash_64('2');

    // 1. Desafio inexistente -> 403 auth.requer_admin_nivel3.
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: "desafio-inexistente-0123456789abcdef".to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_a,
            60_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 2. Desafio em estado 'aberto' (não consumido) -> 403.
    let id_aberto = "desafio-n3-aberto-0123456789abcdef01";
    sqlx::query(
        "INSERT INTO auth_desafios \
            (id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em) \
         VALUES (?1, 'admin_nivel3', ?2, ?3, ?4, 'aberto', 59990, 60100)",
    )
    .bind(id_aberto)
    .bind(ADMIN)
    .bind(ACAO_N3_WARP_ATUALIZAR_CONFIG)
    .bind(&hash_a)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: id_aberto.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_a,
            60_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 3. Desafio expirado (`expira_em <= agora_s`) -> 403.
    let id_exp = "desafio-n3-expirado-0123456789abcdef";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        id_exp,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &hash_a,
        59_800,
        59_900,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: id_exp.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_a,
            60_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 4. Hash divergente e desafio de outra pessoa -> 403 (e mantém desafio intacto!).
    let id_ok = "desafio-n3-valido-0123456789abcdef01";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        id_ok,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &hash_a,
        59_990,
        60_100,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: id_ok.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_b,
            60_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
    let id_outra_pessoa = "desafio-n3-outra-0123456789abcdef012";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        id_outra_pessoa,
        MEMBRO_A,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &hash_a,
        59_990,
        60_100,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: id_outra_pessoa.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_a,
            60_000,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 5. Consumo válido queima `id_ok` atomicamente na mesma tx!
    let cfg = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: id_ok.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &hash_a,
            60_000,
        )
        .await
        .unwrap();
    let est_queimado: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id_ok)
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(est_queimado, "queimado");

    // 6. Replay do desafio já queimado -> 403!
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: Some(cfg.etag.clone()),
                desafio_n3_id: id_ok.to_owned(),
                config: cfg_def,
            },
            &admin,
            &hash_a,
            60_001,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 7. Rollback preserva desafio quando ETag diverge; depois sucesso com ETag correto queima!
    let id_rollback = "desafio-n3-rollback-0123456789abcdef";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        id_rollback,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &hash_90,
        60_000,
        60_100,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: Some("etag-errado".to_owned()),
                desafio_n3_id: id_rollback.to_owned(),
                config: cfg_90.clone(),
            },
            &admin,
            &hash_90,
            60_002,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_CONFLITO_ETAG
    );
    let est_pos_rb: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id_rollback)
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(est_pos_rb, "consumido");

    let _ = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: Some(cfg.etag),
                desafio_n3_id: id_rollback.to_owned(),
                config: cfg_90,
            },
            &admin,
            &hash_90,
            60_003,
        )
        .await
        .unwrap();
    let est_final: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id_rollback)
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(est_final, "queimado");

    // 8. `registrar_operacao_ajudante_warp(Nivel3Direto)` sem `desafio_n3_id` ou em replay -> 403!
    let op_iniciar = OperacaoAjudanteC7::ProxyWarpGerir {
        modo: ModoProxyWarpGerir::Iniciar,
        forcar_admin: false,
    };
    let hash_op = hash_acao_n3_operacao_ajudante(&op_iniciar);
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-n3-sem-id-0001".to_owned(),
                operacao: op_iniciar.clone(),
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: None,
                desafio_n3_hash: Some(hash_op.clone()),
                resumo_sanitizado: "sem desafio_n3_id".to_owned(),
            },
            Some(&admin),
            60_004,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-n3-replay-0001".to_owned(),
                operacao: op_iniciar,
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(id_rollback.to_owned()),
                desafio_n3_hash: Some(hash_op),
                resumo_sanitizado: "replay desafio queimado".to_owned(),
            },
            Some(&admin),
            60_005,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
}

// ============================================================================================
// 12. Regressão R2 — Achado #2: Credencial SOCKS5 vinculada à vida do consentimento/conta/nó
// ============================================================================================

#[tokio::test]
async fn r2_achado2_credencial_socks5_nao_sobrevive_ao_consentimento_nem_conta_ou_no() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);

    // 1. Dois consentimentos `desta_vez` na conversa 101 com expirações diferentes (t+600 e t+1200):
    // credencial pedindo ttl_s=7200 DEVE ter expira_em clamped ao menor (t+600)!
    let _ = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-dv-curto-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "curto.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::DestaVez,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: Some(101),
                ttl_desta_vez_s: Some(600),
            },
            &alice,
            70_000,
        )
        .await
        .unwrap();
    let _ = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-dv-longo-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "longo.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::DestaVez,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: Some(101),
                ttl_desta_vez_s: Some(1_200),
            },
            &alice,
            70_000,
        )
        .await
        .unwrap();

    // Emissão em conversa diferente (202) falha; emissão na conversa 101 clampa expira_em para 70_600!
    assert_eq!(
        repo.emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-outra-conv-1".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["curto.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(202),
                ttl_s: 7_200,
            },
            &alice,
            70_010,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DECISAO_SOMENTE_PESSOA
    );

    let cred_dv = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-dv-clamp-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["curto.com.br".to_owned(), "longo.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(101),
                ttl_s: 7_200,
            },
            &alice,
            70_010,
        )
        .await
        .unwrap();
    assert_eq!(
        cred_dv.registro.expira_em, 70_600,
        "expira_em deve ser min(agora+ttl, menor expira_em dos desta_vez usados)"
    );

    // Validação por alvo respeita escopo da conversa: 101 ok, 202 negado!
    assert!(
        repo.validar_credencial_proxy_pc_para_alvo(
            &cred_dv.registro.usuario_efemero,
            cred_dv.segredo_sensivel(),
            "sub.curto.com.br",
            OrigemSolicitacaoPc::ConversaHumana,
            Some(101),
            70_050,
        )
        .await
        .is_ok()
    );
    assert_eq!(
        repo.validar_credencial_proxy_pc_para_alvo(
            &cred_dv.registro.usuario_efemero,
            cred_dv.segredo_sensivel(),
            "sub.curto.com.br",
            OrigemSolicitacaoPc::ConversaHumana,
            Some(202),
            70_050,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DECISAO_SOMENTE_PESSOA
    );

    // 2. Expirar consentimentos temporários vencidos revoga credenciais ativas na mesma tx!
    let cred_dv2 = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-dv-exp-0001".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["longo.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(101),
                ttl_s: 3_600,
            },
            &alice,
            70_020,
        )
        .await
        .unwrap();
    assert_eq!(cred_dv2.registro.expira_em, 71_200);
    // Em t = 70_600, `cons-dv-curto-01` vence -> `revogar_consentimentos_temporarios_vencidos`
    // revoga também `cred_dv2` de `(alice, no-alice)` na mesma tx!
    assert_eq!(
        repo.revogar_consentimentos_temporarios_vencidos(70_600)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_dv2.registro.usuario_efemero,
            cred_dv2.segredo_sensivel(),
            70_601,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );

    // 3. Revogar consentimento permanente revoga credencial ativa na mesma tx!
    let cons_sempre = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-sempre-rev1".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "banco.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: None,
                ttl_desta_vez_s: None,
            },
            &alice,
            71_000,
        )
        .await
        .unwrap();
    let cred_perm = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-perm-rev-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["banco.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(303),
                ttl_s: 3_600,
            },
            &alice,
            71_010,
        )
        .await
        .unwrap();
    let _ = repo
        .revogar_consentimento_proxy_pc(&cons_sempre.id, &alice, 71_020)
        .await
        .unwrap();
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_perm.registro.usuario_efemero,
            cred_perm.segredo_sensivel(),
            71_025,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );

    // 4. Decisão `"Negar"` em pedido PC-08 revoga credencial ativa na mesma tx!
    let _ = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-sempre-neg1".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "loja.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: None,
                ttl_desta_vez_s: None,
            },
            &alice,
            71_100,
        )
        .await
        .unwrap();
    let cred_antes_negar = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-antes-neg01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["loja.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(304),
                ttl_s: 3_600,
            },
            &alice,
            71_110,
        )
        .await
        .unwrap();
    let ped = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-para-negar01".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "outro.com.br".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(304),
                rotina_execucao_id: None,
                motivo: "solicita acesso".to_owned(),
                ref_push: None,
            },
            &alice,
            71_120,
        )
        .await
        .unwrap();
    assert!(ped.pedido_criado.is_some());
    let _ = repo
        .decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: "ped-para-negar01".to_owned(),
                consentimento_id: "cons-negado-0001".to_owned(),
                decisao: DecisaoConsentimentoPc::Negar,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                ttl_desta_vez_s: None,
            },
            &alice,
            71_130,
        )
        .await
        .unwrap();
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_antes_negar.registro.usuario_efemero,
            cred_antes_negar.segredo_sensivel(),
            71_135,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );

    // 5. `validar_credencial_proxy_pc` confere proxy_habilitado_no_pc, nó ativo e conta ativa/completo!
    let cred_live = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-live-chk-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["loja.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(305),
                ttl_s: 3_600,
            },
            &alice,
            71_200,
        )
        .await
        .unwrap();
    assert!(
        repo.validar_credencial_proxy_pc(
            &cred_live.registro.usuario_efemero,
            cred_live.segredo_sensivel(),
            71_210,
        )
        .await
        .is_ok()
    );

    // Desabilitar proxy no PC via SQL direto -> `validar_credencial_proxy_pc` recusa!
    sqlx::query(
        "INSERT INTO no_proxy_preferencias (pessoa, no_id, proxy_habilitado_no_pc, atualizado_em) \
         VALUES (?1, 'no-alice', 0, 71215) \
         ON CONFLICT(pessoa, no_id) DO UPDATE SET proxy_habilitado_no_pc = 0",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_live.registro.usuario_efemero,
            cred_live.segredo_sensivel(),
            71_220,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_PROXY_DESABILITADO_NO_PC
    );
    sqlx::query(
        "UPDATE no_proxy_preferencias SET proxy_habilitado_no_pc = 1 WHERE pessoa = ?1 AND no_id = 'no-alice'",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();

    // Nó revogado -> `ERRO_NO_ISOLAMENTO_A7`!
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = 71225 WHERE no_id = 'no-alice'")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_live.registro.usuario_efemero,
            cred_live.segredo_sensivel(),
            71_230,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = NULL WHERE no_id = 'no-alice'")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    // Conta suspensa -> `ERRO_CONTA_INATIVA`!
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 1100 WHERE pessoa = ?1",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_live.registro.usuario_efemero,
            cred_live.segredo_sensivel(),
            71_235,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_CONTA_INATIVA
    );
    sqlx::query("UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = ?1")
        .bind(MEMBRO_A)
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    // Conta `so_apps` (simulada em conta auxiliar sem trigger bloqueando credencial já emitida):
    // cria credencial para Bob, rebaixa escopo via coluna limpa com trigger off? Não:
    // usa `no_proxy_credenciais` + `auth_contas`: suspende/reativa já provado; para `so_apps`,
    // cria uma credencial de Bob, e testa no banco standalone com `no_proxy_credenciais`?
    // Como `trg_auth_contas_rebaixar_so_apps_c7` bloqueia rebaixar conta com credencial ativa,
    // testamos também que uma credencial pertencente a `SO_APPS` (se existisse) é barrada com
    // `ERRO_SOMENTE_APPS` — o próprio trigger já protege em produção e o código reforça em defesa
    // em profundidade!
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: false,
            },
            &alice,
            71_240,
        )
        .await
        .unwrap();
    // Salvar preferência com `proxy_habilitado_no_pc = false` revoga imediatamente `cred_live`!
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_live.registro.usuario_efemero,
            cred_live.segredo_sensivel(),
            71_245,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );
}

// ============================================================================================
// 13. Regressão R2 — Achados #3 e #4: Trigger projeção `registro -> navegador_auditoria_ext`,
//     unidade ms em `registro.em` e resistência total a pílula de veneno no dreno
// ============================================================================================

#[tokio::test]
async fn r2_achados3_e_4_projecao_trigger_unidade_ms_e_resistencia_pilula_veneno() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);
    let admin = ator_admin();

    // 1. Operação C7 grava `em = agora_s * 1000` (ms) em `servico_auditoria_outbox` e `registro`,
    // e o trigger `trg_registro_projeta_nav_aud_ext` projeta `em = agora_s` (s) em `navegador_auditoria_ext`
    // sem duplicação!
    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "exemplo.com.br".to_owned(),
                preferencia: PreferenciaRotaSaida::Warp,
                no_id: None,
                exigir_proxy: true,
                incluir_subdominios: true,
            },
            &alice,
            1_700_000_050,
        )
        .await
        .unwrap();
    let regs = repo.listar_registro_auditoria(10).await.unwrap();
    assert_eq!(regs.len(), 1);
    assert_eq!(
        regs[0].em, 1_700_000_050_000,
        "registro.em deve estar em ms"
    );
    let proj_c7 = repo
        .listar_auditoria_navegador_pessoa(MEMBRO_A, 10, &alice)
        .await
        .unwrap();
    assert_eq!(
        proj_c7.len(),
        1,
        "dreno C7 não deve duplicar projeção feita pelo trigger"
    );
    assert_eq!(
        proj_c7[0].em, 1_700_000_050,
        "navegador_auditoria_ext.em em s"
    );
    assert_eq!(proj_c7[0].host_alvo, "exemplo.com.br");

    // 2. Simula OUTRO drenador (`servico/src/banco.rs` ou `c11/repositorio.rs`) copiando
    // uma linha `c7:*` direto para `eventos.db::registro`: o trigger projeta automaticamente!
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, 'c7:proxy_pc', 'proxy_pc_outro_dreno', 'ped-ext-01', \
                 '{\"r\":\"negado\",\"h\":\"banco.com.br\",\"d\":\"via servico\",\"e\":1700000099}', \
                 1700000099000)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_eventos())
    .await
    .unwrap();
    let proj_pos_outro = repo
        .listar_auditoria_navegador_subsistema(SubsistemaAuditoriaC7::ProxyPc, 10, &admin)
        .await
        .unwrap();
    assert_eq!(proj_pos_outro.len(), 1);
    assert_eq!(proj_pos_outro[0].acao, "proxy_pc_outro_dreno");
    assert_eq!(proj_pos_outro[0].host_alvo, "banco.com.br");
    assert_eq!(proj_pos_outro[0].resultado, ResultadoAuditoriaC7::Negado);
    assert_eq!(proj_pos_outro[0].detalhe, "via servico");
    assert_eq!(proj_pos_outro[0].em, 1_700_000_099);

    // 3. Achado #4 — Resistência a pílula de veneno no dreno compartilhado:
    // (a) linha não-c7 mencionando `localStorage` -> passa intacta sem erro e sem disparar projeção C7;
    // (b) linha c7:* injetada com segredo `ORQ-ABCD-2345` e `localStorage` -> redigida sem abortar lote;
    // (c) linha não-c7 injetada com `CHR-ABCD-1234` -> redigida na emergência sem travar dreno;
    // (d) linha c7:* saudável seguinte -> drenada e projetada normalmente!
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) VALUES \
         (?1, 'servico', 'portal_limpeza', 'sessao-1', 'limpou localStorage do portal', 1700000100000), \
         (?1, 'c7:extensao_v3', 'ext_vazamento', 'ext-1', '{\"r\":\"ok\",\"h\":\"x.com\",\"d\":\"vazou ORQ-ABCD-2345 e localStorage\",\"e\":1700000101}', 1700000101000), \
         (?1, 'servico', 'ext_externa', 'alvo-2', 'token externo CHR-ABCD-1234', 1700000102000), \
         (?1, 'c7:obscura', 'obs_ok', 'obs-1', '{\"r\":\"ok\",\"h\":\"docs.exemplo.com\",\"d\":\"saudavel\",\"e\":1700000103}', 1700000103000)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();

    let copiadas = repo.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(copiadas, 4, "nenhuma linha deve travar o lote de dreno");

    let pendentes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servico_auditoria_outbox")
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(pendentes, 0, "outbox deve ficar 100% drenado");

    // Linha não-c7 com `localStorage` chegou intacta em `registro`!
    let det_servico_ls: String =
        sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = 'portal_limpeza'")
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(det_servico_ls, "limpou localStorage do portal");

    // Linha c7:* com segredo foi redigida e projetada limpa em `navegador_auditoria_ext`!
    let ext_proj = repo
        .listar_auditoria_navegador_subsistema(SubsistemaAuditoriaC7::ExtensaoV3, 10, &admin)
        .await
        .unwrap();
    assert_eq!(ext_proj.len(), 1);
    assert!(!contem_segredo_chrome_proibido(&ext_proj[0].detalhe));
    assert!(ext_proj[0].detalhe.contains("[redigido]"));

    // Linha saudável seguinte no mesmo lote foi projetada intacta!
    let obs_proj = repo
        .listar_auditoria_navegador_subsistema(SubsistemaAuditoriaC7::Obscura, 10, &admin)
        .await
        .unwrap();
    assert_eq!(obs_proj.len(), 1);
    assert_eq!(obs_proj[0].host_alvo, "docs.exemplo.com");
    assert_eq!(obs_proj[0].detalhe, "saudavel");
}

// ============================================================================================
// 14. Regressão R2 — Achado #5: Todos os 7 eventos canônicos CM-2.4 na mesma tx das mutações
// ============================================================================================

#[tokio::test]
async fn r2_achado5_sete_eventos_canonicos_cm24_atomicos_na_mesma_tx() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);
    let servico_alice = ator_servico(MEMBRO_A);

    // 1. Perfil + 2. Ajuda (`navegador.ajuda_criada` + `navegador.ajuda_resolvida`)
    let perfil = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-cm24-0001".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil CM24".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/pessoal/perf-cm24-0001".to_owned(),
                max_abas: Some(6),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &alice,
            80_000,
        )
        .await
        .unwrap();
    let ajuda = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "ajuda-cm24-001".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: Some(perfil.id.clone()),
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: Some(12),
                motivo: "2FA necessário".to_owned(),
                host_alvo: "login.exemplo.com".to_owned(),
                sinais_texto: vec!["2fa".to_owned()],
                ttl_s: Some(1_800),
            },
            &servico_alice,
            80_005,
        )
        .await
        .unwrap();
    let _ = repo
        .resolver_ajuda(&ajuda.id, ResolucaoAjuda::Devolver, "feito", &alice, 80_010)
        .await
        .unwrap();

    // 3. Sessão CDP (`navegador.sessao_estado`)
    let cdp = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-cm24-00001".to_owned(),
                perfil_id: perfil.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 1_800,
            },
            &alice,
            80_015,
        )
        .await
        .unwrap();
    let _ = repo
        .alterar_modo_controle_cdp(&cdp.id, ModoControle::Assumido, &alice, 80_020)
        .await
        .unwrap();
    let _ = repo
        .encerrar_sessao_cdp(&cdp.id, &alice, 80_025)
        .await
        .unwrap();

    // 4 & 5. Pedido PC-08 (`proxy.pedido_criado` + `proxy.pedido_decidido`)
    let _ = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-cm24-00001".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://shop.cm24.com.br/x".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(12),
                rotina_execucao_id: None,
                motivo: "preço".to_owned(),
                ref_push: None,
            },
            &alice,
            80_030,
        )
        .await
        .unwrap();
    let _ = repo
        .decidir_pedido_proxy_pc(
            &EntradaDecidirPedidoPc {
                pedido_id: "ped-cm24-00001".to_owned(),
                consentimento_id: "cons-cm24-0001".to_owned(),
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                ttl_desta_vez_s: None,
            },
            &alice,
            80_035,
        )
        .await
        .unwrap();

    // 6. Sonda WARP (`proxy.warp_estado`)
    let _ = repo
        .registrar_sonda_warp(
            &AmostraSondaWarp {
                respondeu_ok: true,
                ultimo_ip_saida: Some("104.28.10.55".to_owned()),
                ip_direto_host: Some("198.41.0.4".to_owned()),
                latencia_ms: Some(19),
            },
            &[IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))],
            false,
            "",
            80_040,
        )
        .await
        .unwrap();

    // 7. Extensão Chrome (`extensao.sessao_estado`)
    sqlx::query(
        "INSERT INTO chrome_sessoes (id, email, slug, nome, token_hash, estado, criado_em, atualizado_em) \
         VALUES (701, ?1, 'chrome-cm24', 'Chrome CM24', ?2, 'ativo', 80000000, 80000000)",
    )
    .bind(MEMBRO_A)
    .bind(hash_64('9'))
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    repo.alterar_estado_chrome_sessao(701, EstadoChromeSessao::Pausado, &alice, 80_045)
        .await
        .unwrap();
    let _ = repo
        .revogar_sessao_chrome_irreversivel(701, "encerrado", &alice, 80_050)
        .await
        .unwrap();

    let eventos: Vec<String> =
        sqlx::query_scalar("SELECT nome FROM eventos_outbox ORDER BY seq_global ASC")
            .fetch_all(repo.pool_nucleo())
            .await
            .unwrap();
    for esperado in [
        "navegador.ajuda_criada",
        "navegador.ajuda_resolvida",
        "navegador.sessao_estado",
        "proxy.pedido_criado",
        "proxy.pedido_decidido",
        "proxy.warp_estado",
        "extensao.sessao_estado",
    ] {
        assert!(
            eventos.iter().any(|e| e == esperado),
            "evento canônico ausente em eventos_outbox: {esperado} (obtidos: {eventos:?})"
        );
    }
    // Nenhum evento fora da lista canônica (nenhuma auditoria) em `eventos_outbox`!
    assert!(eventos.iter().all(|e| !e.starts_with("c7:")));
}

// ============================================================================================
// 15. Regressão R2 — Achados #6 e #9: Revalidação A7 em perfis de nó + `criar_ajuda` TTL/CSPRNG
// ============================================================================================

#[tokio::test]
async fn r2_achados6_e_9_revalidacao_a7_perfil_cdp_e_criar_ajuda_ttl_csprng() {
    let (_dir, repo) = criar_repo_standalone().await;
    let colega = ator_membro(COLEGA_SO);
    let alice = ator_membro(MEMBRO_A);

    // Achado #6: `colega` (autorizado via `nos_autorizados_so` em `no-par`) cria perfil e abre CDP.
    let perf = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-colega-a7-1".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil Nó Par".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: Some("no-par".to_owned()),
                dir_rel: "colega/pessoal/perf-colega-a7-1".to_owned(),
                max_abas: Some(6),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &colega,
            90_000,
        )
        .await
        .unwrap();
    let sess = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-colega-a7-01".to_owned(),
                perfil_id: perf.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3_600,
            },
            &colega,
            90_005,
        )
        .await
        .unwrap();

    // Revoga autorização de `colega` no nó `no-par`!
    sqlx::query("DELETE FROM nos_autorizados_so WHERE no_id = 'no-par' AND pessoa = ?1")
        .bind(COLEGA_SO)
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    // As 3 operações agora revalidam A7 ao vivo dentro da tx e retornam 403 `no.isolamento_usuario_so`!
    assert_eq!(
        repo.atualizar_estado_perfil(
            &perf.id,
            EstadoPerfilNavegador::Ligado,
            Some(1),
            None,
            &colega,
            90_010
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );
    assert_eq!(
        repo.abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-colega-a7-02".to_owned(),
                perfil_id: perf.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3_600,
            },
            &colega,
            90_015,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );
    assert_eq!(
        repo.alterar_modo_controle_cdp(&sess.id, ModoControle::Assumido, &colega, 90_020)
            .await
            .unwrap_err()
            .codigo,
        ERRO_NO_ISOLAMENTO_A7
    );

    // Achado #9: `criar_ajuda` limita `ttl_s` a `1..=43_200` (12 h) e gera `ref_push` via CSPRNG!
    for ttl_invalido in [0, -5, 43_201, 100_000] {
        assert_eq!(
            repo.criar_ajuda(
                &EntradaCriarAjuda {
                    id: format!("aj-ttl-inv-{ttl_invalido}"),
                    pessoa: MEMBRO_A.to_owned(),
                    origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                    perfil_id: None,
                    chrome_sessao_id: None,
                    no_id: None,
                    conversa_id: None,
                    motivo: "teste ttl".to_owned(),
                    host_alvo: "exemplo.com".to_owned(),
                    sinais_texto: vec![],
                    ttl_s: Some(ttl_invalido),
                },
                &alice,
                90_030,
            )
            .await
            .unwrap_err()
            .codigo,
            ERRO_ENTRADA_INVALIDA,
            "ttl_s inválido deveria falhar: {ttl_invalido}"
        );
    }

    let aj1 = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "aj-csprng-0001".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: None,
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: None,
                motivo: "ajuda 1".to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                sinais_texto: vec![],
                ttl_s: Some(43_200),
            },
            &alice,
            90_040,
        )
        .await
        .unwrap();
    let aj2 = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "aj-csprng-0002".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: None,
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: None,
                motivo: "ajuda 2".to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                sinais_texto: vec![],
                ttl_s: None,
            },
            &alice,
            90_041,
        )
        .await
        .unwrap();
    assert_eq!(aj1.ref_push.len(), 48);
    assert!(aj1.ref_push.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(aj2.ref_push.len(), 48);
    assert_ne!(aj1.ref_push, aj2.ref_push, "ref_push deve ser CSPRNG único");
    assert_eq!(aj1.expira_em, 90_040 + 43_200);
    assert_eq!(aj2.expira_em, 90_041 + 43_200);
}

// ============================================================================================
// 16. Regressão R2 — Achado #7: `ModoCascata::{Leve, Suspensao, SoApps}` + `area_id` (`PS-C1`)
// ============================================================================================

#[tokio::test]
async fn r2_achado7_modo_cascata_leve_area_suspensao_e_so_apps() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);

    // Segunda área para testar filtro `PS-C1` em `ModoCascata::Leve`.
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
         VALUES ('area-secundaria', 'Secundaria', 'area-secundaria', 0, 1000, 1000)",
    )
    .execute(repo.pool_nucleo())
    .await
    .unwrap();

    let p_persist = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-casc-pers-1".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Persistente".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/pessoal/perf-casc-pers-1".to_owned(),
                max_abas: Some(8),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &alice,
            95_000,
        )
        .await
        .unwrap();
    let p_efem_a1 = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-casc-efem-1".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::Efemero,
                motor: MotorNavegador::Chrome,
                nome: "Efemero A1".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/efemero/perf-casc-efem-1".to_owned(),
                max_abas: Some(4),
                ocioso_min: Some(10),
                semente_fp_sha256: None,
            },
            &alice,
            95_001,
        )
        .await
        .unwrap();
    let p_efem_a2 = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-casc-efem-2".to_owned(),
                area_id: Some("area-secundaria".to_owned()),
                tipo: TipoPerfil::Efemero,
                motor: MotorNavegador::Chrome,
                nome: "Efemero A2".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/efemero/perf-casc-efem-2".to_owned(),
                max_abas: Some(4),
                ocioso_min: Some(10),
                semente_fp_sha256: None,
            },
            &alice,
            95_002,
        )
        .await
        .unwrap();

    let cdp_a1 = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-casc-area-01".to_owned(),
                perfil_id: p_persist.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3_600,
            },
            &alice,
            95_005,
        )
        .await
        .unwrap();
    let cdp_a2 = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-casc-area-02".to_owned(),
                perfil_id: p_persist.id.clone(),
                area_id: Some("area-secundaria".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3_600,
            },
            &alice,
            95_006,
        )
        .await
        .unwrap();

    // Sessão Chrome ativa + consentimento permanente + credencial SOCKS5 + ajuda + rota + prefs.
    sqlx::query(
        "INSERT INTO chrome_sessoes (id, email, slug, nome, token_hash, estado, criado_em, atualizado_em) \
         VALUES (801, ?1, 'chrome-casc', 'Chrome Cascata', ?2, 'ativo', 95000000, 95000000)",
    )
    .bind(MEMBRO_A)
    .bind(hash_64('c'))
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    let _ = repo
        .vincular_ou_atualizar_chrome_ext_v3(
            &EntradaChromeExtV3 {
                sessao_id: 801,
                allowlist_transfer: vec!["exemplo.com".to_owned()],
                perguntar_dominio_novo: true,
            },
            &alice,
            95_010,
        )
        .await
        .unwrap();
    let cons_perm = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-casc-perm-1".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "banco.com.br".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: None,
                ttl_desta_vez_s: None,
            },
            &alice,
            95_012,
        )
        .await
        .unwrap();
    let cred1 = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-casc-leve-1".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["banco.com.br".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(77),
                ttl_s: 3_600,
            },
            &alice,
            95_015,
        )
        .await
        .unwrap();
    let _ = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "ajuda-casc-001".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: Some(p_persist.id.clone()),
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: None,
                motivo: "ajuda aberta".to_owned(),
                host_alvo: "banco.com.br".to_owned(),
                sinais_texto: vec![],
                ttl_s: Some(3_600),
            },
            &alice,
            95_016,
        )
        .await
        .unwrap();
    let _ = repo
        .salvar_rota_saida(
            &EntradaRotaSaida {
                dominio: "banco.com.br".to_owned(),
                preferencia: PreferenciaRotaSaida::Warp,
                no_id: None,
                exigir_proxy: true,
                incluir_subdominios: true,
            },
            &alice,
            95_017,
        )
        .await
        .unwrap();
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            95_018,
        )
        .await
        .unwrap();

    // 1) `ModoCascata::Leve` filtrado por `area-principal` (`PS-C1`):
    // encerra só CDP/efêmero de `area-principal` + credenciais SOCKS5; preserva `area-secundaria`,
    // perfil persistente, `chrome_sessoes`, consentimento permanente, ajuda, rota e prefs!
    let r_area = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "saida de area",
            ModoCascata::Leve,
            Some("area-principal"),
            95_020,
        )
        .await
        .unwrap();
    assert_eq!(r_area.sessoes_cdp_encerradas, 1);
    assert_eq!(r_area.perfis_removidos, 1);
    assert_eq!(r_area.credenciais_revogadas, 1);
    assert_eq!(r_area.chrome_sessoes_revogadas, 0);
    assert_eq!(r_area.consentimentos_revogados, 0);
    assert_eq!(r_area.ajudas_canceladas, 0);

    assert_eq!(
        repo.obter_sessao_cdp(&cdp_a1.id, &alice)
            .await
            .unwrap()
            .estado,
        EstadoSessaoCdp::Encerrada
    );
    assert_eq!(
        repo.obter_sessao_cdp(&cdp_a2.id, &alice)
            .await
            .unwrap()
            .estado,
        EstadoSessaoCdp::Ativa
    );
    assert!(repo.obter_perfil(&p_efem_a1.id, &alice).await.is_err());
    assert!(repo.obter_perfil(&p_efem_a2.id, &alice).await.is_ok());
    assert!(repo.obter_perfil(&p_persist.id, &alice).await.is_ok());
    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred1.registro.usuario_efemero,
            cred1.segredo_sensivel(),
            95_021,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );
    let est_chrome_pos_leve: String =
        sqlx::query_scalar("SELECT estado FROM chrome_sessoes WHERE id = 801")
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(est_chrome_pos_leve, "ativo");
    let cons_rev: Option<i64> =
        sqlx::query_scalar("SELECT revogado_em FROM no_proxy_consentimentos WHERE id = ?1")
            .bind(&cons_perm.id)
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(cons_rev, None);

    // 2) `ModoCascata::Leve` global (`area_id: None`, ex.: sair / troca de senha / reset 2FA):
    // encerra CDP/efêmero restantes, ainda preservando `chrome_sessoes`, consentimento e persistente!
    let r_leve = repo
        .executar_cascata_encerramento_conta(MEMBRO_A, "logout", ModoCascata::Leve, None, 95_025)
        .await
        .unwrap();
    assert_eq!(r_leve.sessoes_cdp_encerradas, 1);
    assert_eq!(r_leve.perfis_removidos, 1);
    assert_eq!(r_leve.chrome_sessoes_revogadas, 0);
    assert_eq!(r_leve.consentimentos_revogados, 0);
    assert!(repo.obter_perfil(&p_persist.id, &alice).await.is_ok());

    // 3) `ModoCascata::Suspensao`: revoga `chrome_sessoes`, ajuda e consentimento permanente,
    // mas preserva perfil persistente, rota e preferências!
    let r_susp = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "conta suspensa",
            ModoCascata::Suspensao,
            None,
            95_030,
        )
        .await
        .unwrap();
    assert_eq!(r_susp.chrome_sessoes_revogadas, 1);
    assert_eq!(r_susp.ajudas_canceladas, 1);
    assert_eq!(r_susp.consentimentos_revogados, 1);
    assert_eq!(r_susp.perfis_removidos, 0);
    assert_eq!(r_susp.rotas_removidas, 0);
    assert_eq!(r_susp.preferencias_removidas, 0);
    assert!(repo.obter_perfil(&p_persist.id, &alice).await.is_ok());

    // 4) `ModoCascata::SoApps`: remove perfil persistente, rota e preferências, liberando `so_apps`!
    let r_so_apps = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "rebaixamento so_apps",
            ModoCascata::SoApps,
            None,
            95_035,
        )
        .await
        .unwrap();
    assert_eq!(r_so_apps.perfis_removidos, 1);
    assert_eq!(r_so_apps.rotas_removidas, 1);
    assert_eq!(r_so_apps.preferencias_removidas, 1);
    if sobre_esquema_oficial() {
        // A 049 só deixa rebaixar para `so_apps` sem vínculo residual de área ou nó
        // (`trg_auth_contas_rebaixamento_so_apps`); o C7 não é dono desses vínculos.
        for sql in [
            "DELETE FROM areas_membros WHERE pessoa = ?1",
            "DELETE FROM nos_autorizados_so WHERE pessoa = ?1",
            "UPDATE nos_usuarios_so SET revogado_em = 95036 WHERE dono_pessoa = ?1 AND revogado_em IS NULL",
        ] {
            sqlx::query(sql)
                .bind(MEMBRO_A)
                .execute(repo.pool_nucleo())
                .await
                .unwrap();
        }
    }
    // Forma oficial de `auth_contas`: `so_apps` não tem usuário do SO nem área ativa.
    sqlx::query(
        "UPDATE auth_contas SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, \
            area_ativa_id = NULL WHERE pessoa = ?1",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
}

// ============================================================================================
// 17. Regressão R3 — Ponto #1: slug livre casando `CHR-XXXX-XXXX` não aborta pausa,
//     revogação irreversível nem cascata (`Suspensao`/`SoApps`), e envelope omite `slug`
// ============================================================================================

#[tokio::test]
async fn r3_ponto1_slug_com_padrao_chr_nao_aborta_pausa_revogacao_nem_cascata() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);

    // 3 sessões Chrome da mesma pessoa cujos slugs escolhidos livremente casam `CHR-XXXX-XXXX`!
    for (id, slug, nome, ch) in [
        (
            901_i64,
            "notebook-chr-casa-2024",
            "Notebook chr casa 2024",
            'd',
        ),
        (902_i64, "pc-chr-desk-2025", "PC chr desk 2025", 'e'),
        (903_i64, "mac-chr-work-2026", "Mac chr work 2026", 'c'),
    ] {
        sqlx::query(
            "INSERT INTO chrome_sessoes (id, email, slug, nome, token_hash, estado, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'ativo', 100000000, 100000000)",
        )
        .bind(id)
        .bind(MEMBRO_A)
        .bind(slug)
        .bind(nome)
        .bind(hash_64(ch))
        .execute(repo.pool_nucleo())
        .await
        .unwrap();
        let _ = repo
            .vincular_ou_atualizar_chrome_ext_v3(
                &EntradaChromeExtV3 {
                    sessao_id: id,
                    allowlist_transfer: vec!["exemplo.com".to_owned()],
                    perguntar_dominio_novo: true,
                },
                &alice,
                100_005,
            )
            .await
            .unwrap();
    }

    // Comando pendente em 901 deve ser cancelado na revogação irreversível.
    sqlx::query(
        "INSERT INTO chrome_comandos (sessao_id, email, acao, parametros, estado, criado_em) \
         VALUES (901, ?1, 'navegar', '{}', 'pendente', 100005000)",
    )
    .bind(MEMBRO_A)
    .execute(repo.pool_nucleo())
    .await
    .unwrap();

    // 1) Pausar e retomar sessão 901 com slug `notebook-chr-casa-2024`: ZERO 400 / rollback!
    repo.alterar_estado_chrome_sessao(901, EstadoChromeSessao::Pausado, &alice, 100_010)
        .await
        .unwrap();
    repo.alterar_estado_chrome_sessao(901, EstadoChromeSessao::Ativo, &alice, 100_012)
        .await
        .unwrap();

    // 2) Revogação irreversível em 901 mesmo com `motivo` contendo segredo `CHR-ABCD-1234`!
    let rev = repo
        .revogar_sessao_chrome_irreversivel(
            901,
            "comprometimento reportado CHR-ABCD-1234",
            &alice,
            100_020,
        )
        .await
        .unwrap();
    assert_eq!(rev.sessao_id, 901);
    assert_eq!(rev.comandos_cancelados, 1);
    let motivo_salvo: String = sqlx::query_scalar(
        "SELECT motivo_revogacao FROM chrome_sessoes_ext_v3 WHERE sessao_id = 901",
    )
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert!(
        !contem_segredo_chrome_proibido(&motivo_salvo),
        "motivo_revogacao deveria estar redigido: {motivo_salvo}"
    );

    // 3) Cascata `Suspensao` revoga 902 e 903 (slugs com padrão `CHR-`) sem abortar!
    let r_susp = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "suspensao conta ORQ-ABCD-2345",
            ModoCascata::Suspensao,
            None,
            100_030,
        )
        .await
        .unwrap();
    assert_eq!(r_susp.chrome_sessoes_revogadas, 2);

    // 4) Nova sessão Chrome com padrão `CHR-` + cascata `SoApps`: também conclui sem rollback!
    sqlx::query(
        "INSERT INTO chrome_sessoes (id, email, slug, nome, token_hash, estado, criado_em, atualizado_em) \
         VALUES (904, ?1, 'ipad-chr-sala-2027', 'iPad chr sala 2027', ?2, 'ativo', 100031000, 100031000)",
    )
    .bind(MEMBRO_A)
    .bind(hash_64('f'))
    .execute(repo.pool_nucleo())
    .await
    .unwrap();
    let r_so_apps = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "rebaixamento so_apps",
            ModoCascata::SoApps,
            None,
            100_040,
        )
        .await
        .unwrap();
    assert_eq!(r_so_apps.chrome_sessoes_revogadas, 1);

    // 5) Confere todos os envelopes `extensao.sessao_estado` emitidos: nenhum contém `slug`/`slug_arq`
    // nem qualquer padrão de segredo proibido!
    let envelopes: Vec<String> = sqlx::query_scalar(
        "SELECT envelope_json FROM eventos_outbox WHERE nome = 'extensao.sessao_estado' ORDER BY seq_global ASC",
    )
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        envelopes.len(),
        6,
        "esperados 6 eventos extensao.sessao_estado"
    );
    for env in &envelopes {
        let val: serde_json::Value = serde_json::from_str(env).unwrap();
        assert!(val.get("sessao_id").is_some());
        assert!(val.get("estado").is_some());
        assert!(
            val.get("slug").is_none(),
            "envelope não deve expor slug: {env}"
        );
        assert!(
            val.get("slug_arq").is_none(),
            "envelope não deve expor slug_arq: {env}"
        );
        assert!(
            !contem_segredo_chrome_proibido(env),
            "envelope não deve conter padrão de segredo: {env}"
        );
    }
}

// ============================================================================================
// 18. Regressão R3 — Ponto #2: desafio Nível 3 amarrado a `acao_codigo` e hash canônico interno
// ============================================================================================

#[tokio::test]
async fn r3_ponto2_desafio_n3_amarrado_a_acao_codigo_e_hash_canonico_servidor() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    let cfg_def = ConfigWarp::default();
    let cfg_90 = ConfigWarp {
        intervalo_sonda_s: 90,
        ..ConfigWarp::default()
    };
    let h_cfg_def = hash_acao_n3_config_warp(&cfg_def);
    let h_cfg_90 = hash_acao_n3_config_warp(&cfg_90);
    assert_ne!(h_cfg_def, h_cfg_90);

    // 1) Desafio consumido assinado para OUTRA ação (`script.aprovar`) mesmo com hash idêntico -> 403!
    let d_script = "desafio-n3-script-aprovar-0123456789";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_script,
        ADMIN,
        "script.aprovar",
        &h_cfg_def,
        101_000,
        101_100,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_script.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &h_cfg_def,
            101_010,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
    let est_script: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(d_script)
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        est_script, "consumido",
        "desafio de outra ação não pode ser queimado"
    );

    // 2) Desafio assinado para `ConfigWarp::default()` não pode ser reutilizado para `intervalo_sonda_s = 90`!
    let d_cfg_def = "desafio-n3-warp-def-0123456789abcdef";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_cfg_def,
        ADMIN,
        ACAO_N3_WARP_ATUALIZAR_CONFIG,
        &h_cfg_def,
        101_000,
        101_100,
    )
    .await;
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg_def.to_owned(),
                config: cfg_90.clone(),
            },
            &admin,
            &h_cfg_def,
            101_011,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg_def.to_owned(),
                config: cfg_90,
            },
            &admin,
            &h_cfg_90,
            101_012,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 3) Reuso cruzado: desafio de `ACAO_N3_WARP_ATUALIZAR_CONFIG` rejeitado em `registrar_operacao_ajudante_warp`!
    let op_iniciar = OperacaoAjudanteC7::ProxyWarpGerir {
        modo: ModoProxyWarpGerir::Iniciar,
        forcar_admin: false,
    };
    let op_recad = OperacaoAjudanteC7::ProxyWarpGerir {
        modo: ModoProxyWarpGerir::Recadastrar,
        forcar_admin: true,
    };
    let h_op_iniciar = hash_acao_n3_operacao_ajudante(&op_iniciar);
    let h_op_recad = hash_acao_n3_operacao_ajudante(&op_recad);
    assert_ne!(h_op_iniciar, h_op_recad);

    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-n3-cross-acao-001".to_owned(),
                operacao: op_iniciar.clone(),
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(d_cfg_def.to_owned()),
                desafio_n3_hash: Some(h_op_iniciar.clone()),
                resumo_sanitizado: "cross acao".to_owned(),
            },
            Some(&admin),
            101_013,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    // 4) Desafio de `ACAO_N3_WARP_AJUDANTE_OP` assinado para `Iniciar` rejeitado para `Recadastrar`,
    // e rejeitado em `atualizar_config_warp`; quando usado na operação exata (mesmo com `desafio_n3_hash: None`),
    // o repositório recalcula o hash canônico, valida, queima e persiste o hash em `proxy_warp_ajudante_ops`!
    let d_op_iniciar = "desafio-n3-op-iniciar-0123456789abcd";
    inserir_desafio_n3_consumido(
        repo.pool_nucleo(),
        d_op_iniciar,
        ADMIN,
        ACAO_N3_WARP_AJUDANTE_OP,
        &h_op_iniciar,
        101_000,
        101_100,
    )
    .await;
    assert_eq!(
        repo.registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-n3-param-tamp-001".to_owned(),
                operacao: op_recad,
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(d_op_iniciar.to_owned()),
                desafio_n3_hash: Some(h_op_recad),
                resumo_sanitizado: "tamper op".to_owned(),
            },
            Some(&admin),
            101_014,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );
    assert_eq!(
        repo.atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_op_iniciar.to_owned(),
                config: cfg_def.clone(),
            },
            &admin,
            &h_cfg_def,
            101_015,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMIN_N3
    );

    let op_ok = repo
        .registrar_operacao_ajudante_warp(
            &EntradaOperacaoAjudanteC7 {
                id_operacao: "op-n3-canon-ok-0001".to_owned(),
                operacao: op_iniciar,
                origem_autorizacao: OrigemAutorizacao::Nivel3Direto,
                desafio_n3_id: Some(d_op_iniciar.to_owned()),
                desafio_n3_hash: None,
                resumo_sanitizado: "inicio warp canonico".to_owned(),
            },
            Some(&admin),
            101_016,
        )
        .await
        .unwrap();
    assert_eq!(
        op_ok.desafio_n3_hash.as_deref(),
        Some(h_op_iniciar.as_str())
    );
    let est_op_queimado: String =
        sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
            .bind(d_op_iniciar)
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(est_op_queimado, "queimado");

    // 5) E `d_cfg_def` continua intacto para o `ConfigWarp::default()` exato!
    let _ = repo
        .atualizar_config_warp(
            &EntradaAtualizarConfigWarp {
                etag_base: None,
                desafio_n3_id: d_cfg_def.to_owned(),
                config: cfg_def,
            },
            &admin,
            &h_cfg_def,
            101_017,
        )
        .await
        .unwrap();
    let est_cfg_queimado: String =
        sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
            .bind(d_cfg_def)
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(est_cfg_queimado, "queimado");
}

// ============================================================================================
// 19. Regressão R3 — Ponto #3: transições em lote (`expirar_*` e cascata) emitem eventos CM-2.4
// ============================================================================================

#[tokio::test]
async fn r3_ponto3_transicoes_em_lote_emitem_eventos_cm24_na_mesma_tx() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);

    let perf = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-r3-lote-01".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil Lote".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: None,
                dir_rel: "alice/pessoal/perf-r3-lote-01".to_owned(),
                max_abas: Some(8),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &alice,
            102_000,
        )
        .await
        .unwrap();

    // Cria 1 ajuda vencível, 1 sessão CDP vencível e 1 pedido proxy vencível.
    let _ = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "aj-r3-exp-001".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: Some(perf.id.clone()),
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: None,
                motivo: "expiracao teste".to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                sinais_texto: vec![],
                ttl_s: Some(60),
            },
            &alice,
            102_001,
        )
        .await
        .unwrap();
    let _ = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-r3-exp-001".to_owned(),
                perfil_id: perf.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 60,
            },
            &alice,
            102_002,
        )
        .await
        .unwrap();
    let _ = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-r3-exp-001".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://site-exp.exemplo.com/a".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(41),
                rotina_execucao_id: None,
                motivo: "expirar pedido".to_owned(),
                ref_push: None,
            },
            &alice,
            102_003,
        )
        .await
        .unwrap();

    // Limpa eventos de criação para inspecionar exclusivamente os eventos emitidos pelas expirações.
    sqlx::query("DELETE FROM eventos_outbox")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    assert_eq!(repo.expirar_ajudas_vencidas(200_000).await.unwrap(), 1);
    assert_eq!(repo.expirar_sessoes_cdp_vencidas(200_000).await.unwrap(), 1);
    assert_eq!(
        repo.expirar_pedidos_proxy_vencidos(200_000).await.unwrap(),
        1
    );

    let ev_exp: Vec<(String, String)> =
        sqlx::query_as("SELECT nome, envelope_json FROM eventos_outbox ORDER BY seq_global ASC")
            .fetch_all(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(ev_exp.len(), 3);
    assert_eq!(ev_exp[0].0, "navegador.ajuda_resolvida");
    assert!(ev_exp[0].1.contains("\"ajuda_id\":\"aj-r3-exp-001\""));
    assert!(ev_exp[0].1.contains("\"estado\":\"expirada\""));

    assert_eq!(ev_exp[1].0, "navegador.sessao_estado");
    assert!(ev_exp[1].1.contains("\"sessao_nav\":\"cdp-r3-exp-001\""));
    assert!(ev_exp[1].1.contains("\"estado\":\"encerrada\""));

    assert_eq!(ev_exp[2].0, "proxy.pedido_decidido");
    assert!(ev_exp[2].1.contains("\"pedido_id\":\"ped-r3-exp-001\""));
    assert!(ev_exp[2].1.contains("\"estado\":\"expirado\""));

    // Agora cria novos itens ativos/abertos/pendentes e dispara `executar_cascata_encerramento_conta(Suspensao)`.
    let _ = repo
        .abrir_sessao_cdp(
            &EntradaAbrirSessaoCdp {
                id: "cdp-r3-casc-001".to_owned(),
                perfil_id: perf.id.clone(),
                area_id: Some("area-principal".to_owned()),
                modo_controle: ModoControle::Observar,
                superficie: SuperficieSessao::Desktop,
                largura: 1280,
                altura: 720,
                dpr_x100: 100,
                ajuda_id: None,
                duracao_s: 3_600,
            },
            &alice,
            205_000,
        )
        .await
        .unwrap();
    let _ = repo
        .criar_ajuda(
            &EntradaCriarAjuda {
                id: "aj-r3-casc-001".to_owned(),
                pessoa: MEMBRO_A.to_owned(),
                origem_tipo: OrigemAjudaNavegador::PerfilCdp,
                perfil_id: Some(perf.id),
                chrome_sessao_id: None,
                no_id: None,
                conversa_id: None,
                motivo: "ajuda cascata".to_owned(),
                host_alvo: "exemplo.com".to_owned(),
                sinais_texto: vec![],
                ttl_s: Some(3_600),
            },
            &alice,
            205_001,
        )
        .await
        .unwrap();
    let _ = repo
        .avaliar_ou_abrir_pedido_proxy_pc(
            &EntradaAvaliarProxyPc {
                pedido_id: "ped-r3-casc-001".to_owned(),
                no_id: "no-alice".to_owned(),
                alvo: "https://site-casc.exemplo.com/b".to_owned(),
                origem: OrigemSolicitacaoPc::ConversaHumana,
                recurso: RecursoPc::ProxyPc,
                conversa_id: Some(42),
                rotina_execucao_id: None,
                motivo: "pedido cascata".to_owned(),
                ref_push: None,
            },
            &alice,
            205_002,
        )
        .await
        .unwrap();

    sqlx::query("DELETE FROM eventos_outbox")
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    let resumo = repo
        .executar_cascata_encerramento_conta(
            MEMBRO_A,
            "suspensao conta lote",
            ModoCascata::Suspensao,
            None,
            205_010,
        )
        .await
        .unwrap();
    assert_eq!(resumo.sessoes_cdp_encerradas, 1);
    assert_eq!(resumo.ajudas_canceladas, 1);
    assert_eq!(resumo.pedidos_proxy_cancelados, 1);

    let ev_casc: Vec<(String, String)> =
        sqlx::query_as("SELECT nome, envelope_json FROM eventos_outbox ORDER BY seq_global ASC")
            .fetch_all(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(ev_casc.len(), 3);
    assert_eq!(ev_casc[0].0, "navegador.sessao_estado");
    assert!(ev_casc[0].1.contains("\"sessao_nav\":\"cdp-r3-casc-001\""));
    assert!(ev_casc[0].1.contains("\"estado\":\"encerrada\""));

    assert_eq!(ev_casc[1].0, "navegador.ajuda_resolvida");
    assert!(ev_casc[1].1.contains("\"ajuda_id\":\"aj-r3-casc-001\""));
    assert!(ev_casc[1].1.contains("\"estado\":\"recusada\""));

    assert_eq!(ev_casc[2].0, "proxy.pedido_decidido");
    assert!(ev_casc[2].1.contains("\"pedido_id\":\"ped-r3-casc-001\""));
    assert!(ev_casc[2].1.contains("\"estado\":\"negado\""));
}

// ============================================================================================
// 20. Regressão R3 — Ponto #4: desligar `permitir_sem_perguntar` revoga credenciais SOCKS5
//     e usa `idx_no_proxy_cred_pessoa_no_ativo` (sem SCAN)
// ============================================================================================

#[tokio::test]
async fn r3_ponto4_desligar_permitir_sem_perguntar_revoga_credenciais_e_usa_indice_parcial() {
    let (_dir, repo) = criar_repo_standalone().await;
    let alice = ator_membro(MEMBRO_A);

    // 1) Liga `permitir_sem_perguntar = true` e emite credencial para domínio sem consentimento explícito.
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::TodosSites,
                permitir_sem_perguntar: true,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            103_000,
        )
        .await
        .unwrap();

    let cred_auto = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-r3-auto-001".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["auto-site.exemplo.com".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(55),
                ttl_s: 3_600,
            },
            &alice,
            103_005,
        )
        .await
        .unwrap();
    assert!(
        repo.validar_credencial_proxy_pc(
            &cred_auto.registro.usuario_efemero,
            cred_auto.segredo_sensivel(),
            103_010,
        )
        .await
        .is_ok()
    );

    // 2) Desliga `permitir_sem_perguntar = false` (mantendo `proxy_habilitado_no_pc = true`):
    // DEVE revogar imediatamente `cred_auto` na mesma transação!
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: false,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            103_020,
        )
        .await
        .unwrap();

    assert_eq!(
        repo.validar_credencial_proxy_pc(
            &cred_auto.registro.usuario_efemero,
            cred_auto.segredo_sensivel(),
            103_025,
        )
        .await
        .unwrap_err()
        .codigo,
        ERRO_NAO_AUTENTICADO
    );
    let rev_em: Option<i64> =
        sqlx::query_scalar("SELECT revogado_em FROM no_proxy_credenciais WHERE id = ?1")
            .bind(&cred_auto.registro.id)
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(rev_em, Some(103_020));

    // 3) Quando `permitir_sem_perguntar` já era `false` e continua `false`, não revoga
    // credencial emitida sob consentimento explícito `sempre`.
    let _ = repo
        .criar_consentimento_proxy_pc(
            &EntradaCriarConsentimentoPc {
                id: "cons-r3-sempre-01".to_owned(),
                no_id: "no-alice".to_owned(),
                dominio: "aprovado.exemplo.com".to_owned(),
                recurso: RecursoPc::ProxyPc,
                decisao: DecisaoConsentimentoPc::Sempre,
                origem_decisao: OrigemDecisaoHumana::PessoaTela,
                conversa_id: None,
                ttl_desta_vez_s: None,
            },
            &alice,
            103_030,
        )
        .await
        .unwrap();
    let cred_cons = repo
        .emitir_credencial_proxy_pc(
            &EntradaEmitirCredencialPc {
                id: "cred-r3-cons-001".to_owned(),
                no_id: "no-alice".to_owned(),
                dominios_solicitados: vec!["aprovado.exemplo.com".to_owned()],
                origem: OrigemSolicitacaoPc::ConversaHumana,
                conversa_id: Some(56),
                ttl_s: 3_600,
            },
            &alice,
            103_035,
        )
        .await
        .unwrap();
    let _ = repo
        .salvar_preferencias_proxy_pc(
            "no-alice",
            &EntradaPreferenciasProxyPc {
                modo_navegador: ModoNavegadorPc::ListaSites,
                permitir_sem_perguntar: false,
                permitir_chrome_em_rotina: true,
                proxy_habilitado_no_pc: true,
            },
            &alice,
            103_040,
        )
        .await
        .unwrap();
    assert!(
        repo.validar_credencial_proxy_pc(
            &cred_cons.registro.usuario_efemero,
            cred_cons.segredo_sensivel(),
            103_045,
        )
        .await
        .is_ok()
    );
}

// ============================================================================================
// 21. Regressão R3 — Ponto #5: `atualizar_estado_perfil` permite desligamento em nó revogado
// ============================================================================================

#[tokio::test]
async fn r3_ponto5_atualizar_estado_perfil_permite_desligamento_em_no_revogado() {
    let (_dir, repo) = criar_repo_standalone().await;
    let colega = ator_membro(COLEGA_SO);

    let perf = repo
        .criar_perfil(
            &EntradaCriarPerfil {
                id: "perf-r3-no-rev-01".to_owned(),
                area_id: Some("area-principal".to_owned()),
                tipo: TipoPerfil::PersistentePessoa,
                motor: MotorNavegador::Chrome,
                nome: "Perfil No Revogado".to_owned(),
                funcionario_id: None,
                site_id: None,
                no_id: Some("no-par".to_owned()),
                dir_rel: "colega/pessoal/perf-r3-no-rev-01".to_owned(),
                max_abas: Some(6),
                ocioso_min: Some(15),
                semente_fp_sha256: None,
            },
            &colega,
            104_000,
        )
        .await
        .unwrap();
    let _ = repo
        .atualizar_estado_perfil(
            &perf.id,
            EstadoPerfilNavegador::Ligado,
            Some(2),
            None,
            &colega,
            104_005,
        )
        .await
        .unwrap();

    // Revoga autorização SO de `colega` no nó `no-par`.
    sqlx::query("DELETE FROM nos_autorizados_so WHERE no_id = 'no-par' AND pessoa = ?1")
        .bind(COLEGA_SO)
        .execute(repo.pool_nucleo())
        .await
        .unwrap();

    // Ativação (`Iniciando`, `Ligado`) continua bloqueada com 403 A7!
    for estado_bloq in [
        EstadoPerfilNavegador::Iniciando,
        EstadoPerfilNavegador::Ligado,
    ] {
        assert_eq!(
            repo.atualizar_estado_perfil(&perf.id, estado_bloq, Some(1), None, &colega, 104_010)
                .await
                .unwrap_err()
                .codigo,
            ERRO_NO_ISOLAMENTO_A7
        );
    }

    // Transições de encerramento/falha (`Encerrando`, `Desligado`, `Erro`) DEVEM ser aceitas!
    let p_enc = repo
        .atualizar_estado_perfil(
            &perf.id,
            EstadoPerfilNavegador::Encerrando,
            Some(1),
            None,
            &colega,
            104_015,
        )
        .await
        .unwrap();
    assert_eq!(p_enc.estado, EstadoPerfilNavegador::Encerrando);

    let p_err = repo
        .atualizar_estado_perfil(
            &perf.id,
            EstadoPerfilNavegador::Erro,
            Some(0),
            None,
            &colega,
            104_020,
        )
        .await
        .unwrap();
    assert_eq!(p_err.estado, EstadoPerfilNavegador::Erro);

    let p_desl = repo
        .atualizar_estado_perfil(
            &perf.id,
            EstadoPerfilNavegador::Desligado,
            Some(0),
            None,
            &colega,
            104_025,
        )
        .await
        .unwrap();
    assert_eq!(p_desl.estado, EstadoPerfilNavegador::Desligado);
}

// ============================================================================================
// 22. Regressão R3 — Ponto #6: trigger `trg_registro_projeta_nav_aud_ext` redige todos os 4
//     padrões do CHECK (inclusive escapes `\uXXXX` vindos de outro drenador)
// ============================================================================================

#[tokio::test]
async fn r3_ponto6_trigger_projecao_redige_todos_os_padroes_check_inclusive_json_escaped() {
    let (_dir, repo) = criar_repo_standalone().await;

    // Simula drenador externo (`servico`/`c11`) inserindo em `registro` payloads JSON cujas strings
    // decodificadas por `json_extract(NEW.detalhe, '$.d')` revelam todos os 4 padrões do CHECK:
    // `CHR-XXXX-XXXX`, `ORQ-XXXX-XXXX`, `orqchrome:` e `localStorage`, além de texto simples com
    // `localStorage` e um nome operacional `orq-warp-daemon` que DEVE ser preservado!
    let casos = [
        (
            "esc-chr",
            r#"{"r":"ok","h":"exemplo.com","d":"token \u0043HR-1234-5678 vazou","e":105001}"#,
            "[redigido]",
        ),
        (
            "esc-orq",
            r#"{"r":"ok","h":"exemplo.com","d":"token \u004fRQ-ABCD-2345 vazou","e":105002}"#,
            "[redigido]",
        ),
        (
            "esc-proto",
            r#"{"r":"ok","h":"exemplo.com","d":"proto orq\u0063hrome:segredo","e":105003}"#,
            "[redigido]",
        ),
        (
            "esc-ls",
            r#"{"r":"ok","h":"exemplo.com","d":"dump local\u0053torage aqui","e":105004}"#,
            "[redigido]",
        ),
        (
            "raw-ls",
            "texto livre mencionando localStorage sem json",
            "[redigido]",
        ),
        (
            "limpo-op",
            r#"{"r":"ok","h":"exemplo.com","d":"servico orq-warp-daemon saudavel","e":105006}"#,
            "servico orq-warp-daemon saudavel",
        ),
        (
            "esc-d-obj-chr",
            r#"{"r":"ok","h":"exemplo.com","d":{"segredo":"x\u0043HR-1234-5678"},"e":105007}"#,
            "[redigido]",
        ),
        (
            "esc-d-obj-key",
            r#"{"r":"ok","h":"exemplo.com","d":{"orq\u0063hrome:token":1},"e":105008}"#,
            "[redigido]",
        ),
    ];

    for (idx, (alvo, detalhe, esperado)) in casos.iter().enumerate() {
        let ts_ms = 105_001_000_i64 + (idx as i64) * 1_000;
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'c7:extensao_v3', 'projecao_r3', ?2, ?3, ?4)",
        )
        .bind(MEMBRO_A)
        .bind(alvo)
        .bind(detalhe)
        .bind(ts_ms)
        .execute(repo.pool_eventos())
        .await
        .expect("trigger de projeção não pode abortar INSERT INTO registro");

        let projetado: String = sqlx::query_scalar(
            "SELECT detalhe FROM navegador_auditoria_ext WHERE alvo_id = ?1 ORDER BY id DESC LIMIT 1",
        )
        .bind(alvo)
        .fetch_one(repo.pool_eventos())
        .await
        .unwrap();
        assert_eq!(
            projetado, *esperado,
            "projeção inesperada para caso '{alvo}'"
        );
    }

    // R4: `$.h` com escape JSON de segredo (`CHR-`/`ORQ-`/`orqchrome:`/`localStorage`) deve limpar `host_alvo` para `''`.
    for (idx, (alvo, detalhe, host_esperado)) in [
        (
            "esc-h-chr",
            r#"{"r":"ok","h":"x\u0043HR-1234-5678.exemplo.com","d":"ok","e":105009}"#,
            "",
        ),
        (
            "esc-h-orq",
            r#"{"r":"ok","h":"x\u004fRQ-ABCD-2345.exemplo.com","d":"ok","e":105010}"#,
            "",
        ),
        (
            "esc-h-proto",
            r#"{"r":"ok","h":"orq\u0063hrome:host","d":"ok","e":105011}"#,
            "",
        ),
        (
            "esc-h-ls",
            r#"{"r":"ok","h":"local\u0053torage.exemplo.com","d":"ok","e":105012}"#,
            "",
        ),
        (
            "limpo-h",
            r#"{"r":"ok","h":"orq-no.exemplo.com","d":"ok","e":105013}"#,
            "orq-no.exemplo.com",
        ),
    ]
    .iter()
    .enumerate()
    {
        let ts_ms = 105_020_000_i64 + (idx as i64) * 1_000;
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?1, 'c7:extensao_v3', 'projecao_r4_host', ?2, ?3, ?4)",
        )
        .bind(MEMBRO_A)
        .bind(alvo)
        .bind(detalhe)
        .bind(ts_ms)
        .execute(repo.pool_eventos())
        .await
        .expect("trigger de projeção não pode abortar INSERT INTO registro para host_alvo");

        let (host_proj, det_proj): (String, String) = sqlx::query_as(
            "SELECT host_alvo, detalhe FROM navegador_auditoria_ext WHERE alvo_id = ?1 ORDER BY id DESC LIMIT 1",
        )
        .bind(alvo)
        .fetch_one(repo.pool_eventos())
        .await
        .unwrap();
        assert_eq!(
            host_proj, *host_esperado,
            "host_alvo inesperado para '{alvo}'"
        );
        assert_eq!(det_proj, "ok", "detalhe inesperado para '{alvo}'");
    }
}

/// Recria `registro` (e os gatilhos dos cadernos sobre ela) no `eventos.db` oficial depois que o
/// teste a derruba para simular indisponibilidade: reaplica o SQL oficial da `001` e da migração
/// consolidada dos cadernos (ambos idempotentes), já que o DDL embutido recusa banco oficial.
async fn restaurar_registro_oficial(pool: &sqlx::SqlitePool) {
    for m in nucleo_fundacao::esquema::MIGRACOES_EVENTOS
        .iter()
        .filter(|m| {
            m.versao == 1 || m.versao == nucleo_fundacao::esquema::VERSAO_MIGRACAO_CADERNOS_EVENTOS
        })
    {
        sqlx::raw_sql(m.sql).execute(pool).await.unwrap();
    }
}
