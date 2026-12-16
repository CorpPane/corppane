#![forbid(unsafe_code)]
//! Suíte de integração SQLite real da Frente 18 (`N4e` · `CADERNO-3` §7 `C3-40`):
//! - `tempfile` + `SqlitePool` real com `PRAGMA foreign_keys = ON`, `WAL`, `recursive_triggers = ON`,
//!   `PRAGMA integrity_check == "ok"`, `PRAGMA foreign_key_check` vazio e idempotência `2x` dos DDLs;
//! - Concorrência paralela real (`tokio::join!`) provando CAS único em `desafios_nivel3`, convites,
//!   códigos de recuperação, `desafios_webauthn`, TOTP anti-replay e proteção do último administrador;
//! - `oidc_estados` consumindo `state` em CAS mesmo em erro subsequente;
//! - Passkey `sign_count` monotônico CAS + detecção de clonagem + vínculo `desafio.pessoa`;
//! - Isolamento `A7` e áreas com política zero oráculo;
//! - Snapshot `VACUUM INTO` + Diário `A5` em SQLite real (incluindo `seq > seq_snapshot` com
//!   `criado_em < snapshot_criado_em`, invalidando senha/TOTP antigos -> `401`);
//! - Auditoria em `eventos.db` sem jamais gravar segredos;
//! - Regressão da nota baixa `N1` (`https://1.0.0.127.in-addr.arpa./emails` bloqueado em `ApiHttps`).

use std::error::Error;
use std::path::Path;
use std::time::Duration;

use nucleo_equipe::c3::autenticacao_2fa::{
    AssercaoWebAuthn, ClaimsIdTokenOidc, ConfigEmailEnvioEntrada, ConfigOidc, ConfigWebAuthn,
    FinalidadeMfaTrust, MetodoMfaSessao, MetodoPre2fa, ModoCookieWeb, ModoTlsSmtp,
    ParametrosAparelhoLembrado, ParametrosCriarSessaoWeb, PasskeyRegistrada,
    PedidoConfirmarDesafio, PoliticaDoisPassos, SegredoTexto, TTL_TOKEN_RECUPERACAO_SENHA_S,
    TipoDesafioPre2fa, TipoDesafioWebAuthn, TokenRecuperacaoSenha, cifrar_passkey_json,
    cifrar_segredo_totp, codificar_base32_rfc4648, gerar_lote_codigos_recuperacao, gerar_totp_c3,
    sha256_hex, validar_config_email_envio,
};
use nucleo_equipe::c3::backup_r2::{
    AcaoPosRestauracao, ChaveDiarioA5, ConfigBackupR2Entrada, EventoSegurancaA5,
    NovoEventoDiarioA5, PoliticaRetencaoBackup, avaliar_diario_a5_pos_restauracao,
    preparar_config_backup_r2, serializar_jsonl_diario_a5,
};
use nucleo_equipe::c3::middleware_e_ip::MetodoConfirmacao;
use nucleo_equipe::c3::pessoas_e_areas::{
    AreaConviteEntrada, CorArea, EntradaCriarArea, EntradaCriarConvite, EntradaPatchArea,
    OrigemCriacaoArea, PapelArea, PoliticaAcessoArea,
};
use nucleo_equipe::c3::repositorio::{
    ConclusaoExecucaoBackup, DDL_EVENTOS_C3, DDL_NUCLEO_C3, EntradaAuditoriaC3, NovaContaC3,
    NovaExecucaoBackup, NovaOperacaoAjudante, NovoAparelhoDispositivo, NovoConvitePersistir,
    NovoDesafioConfirmacaoDb, NovoDesafioPre2faDb, NovoDesafioWebAuthnDb, NovoEventoConsumoC3,
    NovoNoUsuarioSo, ParametrosConfirmarTotpDb, RepositorioC3, SubstituirMembrosArea, TipoConvite,
    abrir_pool_sqlite_c3, aplicar_esquema_eventos_c3, aplicar_esquema_nucleo_c3,
    verificar_integridade_pool,
};
use nucleo_equipe::c3::{
    EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoDesafioConfirmacao,
};
use nucleo_fundacao::cofre::Cofre;
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error>>;

const BASE_TS: i64 = 1_700_000_000;
const HASH_SENHA_1: &str = "$argon2id$v=19$m=19456,t=2,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI";
const HASH_SENHA_2: &str = "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVGR0hJSktMTU5PUA$QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU";
const PEPPER_MESTRE: [u8; 32] = [0x42; 32];
const SEGREDO_TOTP_1: [u8; 20] = [0x11; 20];
const SEGREDO_TOTP_2: [u8; 20] = [0x22; 20];
const HASH_DESAFIO_N3_VALIDO: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn cofre_teste() -> Res<Cofre> {
    Ok(Cofre::novo(
        "chave-mestra-teste-c3-sqlite-0123456789abcdef0123456789abcdef",
    ))
}

fn chave_a5_teste() -> Res<ChaveDiarioA5> {
    ChaveDiarioA5::nova(vec![0x9cu8; 32])
        .map_err(|e| format!("falha ao criar chave A5: {e}").into())
}

/// `true` quando esta suíte roda incluída em `c3_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

async fn abrir_repo_temp() -> Res<(TempDir, RepositorioC3)> {
    let dir = TempDir::new()?;
    let repo = if sobre_esquema_oficial() {
        let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos(dir.path()).await?;
        RepositorioC3::abrir_sobre_esquema_oficial(
            conj.nucleo.pool.clone(),
            conj.eventos.pool.clone(),
        )
        .await?
    } else {
        let nucleo = abrir_pool_sqlite_c3(&dir.path().join("nucleo.db"), 8).await?;
        let eventos = abrir_pool_sqlite_c3(&dir.path().join("eventos.db"), 4).await?;
        let repo = RepositorioC3::novo(nucleo, eventos);
        repo.inicializar_esquemas().await?;
        repo
    };
    repo.garantir_estado_instalacao("base", BASE_TS).await?;
    Ok((dir, repo))
}

async fn semear_conta(
    repo: &RepositorioC3,
    pessoa: &str,
    papel: PapelContaS4,
    escopo: EscopoAcesso,
    usuario_so: Option<&str>,
    uid_so: Option<u32>,
) -> Res<()> {
    repo.criar_conta(&NovaContaC3 {
        pessoa: pessoa.to_owned(),
        email: pessoa.to_owned(),
        nome: format!("Nome {pessoa}"),
        papel,
        escopo_acesso: escopo,
        estado: EstadoConta::Ativa,
        origem_auth: "local".to_owned(),
        senha_hash: Some(HASH_SENHA_1.to_owned()),
        usuario_so: usuario_so.map(str::to_owned),
        uid_so,
        area_ativa_id: None,
        agora_s: BASE_TS,
    })
    .await?;
    Ok(())
}

fn cfg_webauthn_teste() -> ConfigWebAuthn {
    ConfigWebAuthn {
        rp_id: "portal.exemplo.invalid".to_owned(),
        rp_origin: "https://portal.exemplo.invalid".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.invalid".to_owned()],
        origens_nativas: vec!["app://desktop".to_owned()],
        permitir_localhost_teste: false,
    }
}

// =========================================================================
// 1. Esquema canônico, idempotência 2x, WAL, integridade, triggers e guarda C3-40.1
// =========================================================================

#[tokio::test]
async fn esquema_idempotente_2x_integridade_wal_e_guarda_ordem_invertida() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c3_esquema_oficial.rs.
        return Ok(());
    }
    assert!(DDL_NUCLEO_C3.contains("CREATE TABLE IF NOT EXISTS auth_contas"));
    assert!(DDL_NUCLEO_C3.contains("CREATE TABLE IF NOT EXISTS diario_seguranca_a5"));
    assert!(DDL_NUCLEO_C3.contains("CREATE TABLE IF NOT EXISTS oidc_estados"));
    assert!(DDL_NUCLEO_C3.contains("CREATE TABLE IF NOT EXISTS eventos_outbox"));
    assert!(DDL_EVENTOS_C3.contains("CREATE TABLE IF NOT EXISTS registro"));
    assert!(DDL_EVENTOS_C3.contains("CREATE TABLE IF NOT EXISTS eventos_consumo"));

    let dir = TempDir::new()?;
    let nucleo = abrir_pool_sqlite_c3(&dir.path().join("nucleo.db"), 4).await?;
    let eventos = abrir_pool_sqlite_c3(&dir.path().join("eventos.db"), 4).await?;

    // Aplica 2x cada DDL (idempotência estrita).
    aplicar_esquema_nucleo_c3(&nucleo).await?;
    aplicar_esquema_nucleo_c3(&nucleo).await?;
    aplicar_esquema_eventos_c3(&eventos).await?;
    aplicar_esquema_eventos_c3(&eventos).await?;

    let rel_n = verificar_integridade_pool(&nucleo).await?;
    assert_eq!(rel_n.integrity_check, "ok");
    assert_eq!(rel_n.foreign_key_erros, 0);
    assert_eq!(rel_n.journal_mode, "wal");
    assert!(rel_n.foreign_keys_ativo);
    assert!(rel_n.recursive_triggers_ativo);

    let rel_e = verificar_integridade_pool(&eventos).await?;
    assert_eq!(rel_e.integrity_check, "ok");
    assert_eq!(rel_e.foreign_key_erros, 0);
    assert_eq!(rel_e.journal_mode, "wal");
    assert!(rel_e.foreign_keys_ativo);
    assert!(rel_e.recursive_triggers_ativo);

    // Confere todas as 27 tabelas em nucleo.db (25 de §7.1 + oidc_estados + eventos_outbox CM-2.4) e 4 em eventos.db.
    let qtd_tabelas_nucleo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&nucleo)
    .await?;
    assert_eq!(qtd_tabelas_nucleo, 27);

    let qtd_tabelas_eventos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&eventos)
    .await?;
    assert_eq!(qtd_tabelas_eventos, 4);

    // Guarda fail-closed C3-40.1: `areas` pré-existente com esquema mínimo incompleto aborta.
    let nucleo_inv = abrir_pool_sqlite_c3(&dir.path().join("invertido.db"), 2).await?;
    sqlx::raw_sql(
        "CREATE TABLE areas (id TEXT PRIMARY KEY, nome TEXT NOT NULL, raiz_rel TEXT NOT NULL, \
         arquivada INTEGER NOT NULL DEFAULT 0, criado_em INTEGER NOT NULL, atualizado_em INTEGER NOT NULL);",
    )
    .execute(&nucleo_inv)
    .await?;
    let err_inv = aplicar_esquema_nucleo_c3(&nucleo_inv)
        .await
        .err()
        .ok_or("deveria abortar na guarda de ordem invertida")?;
    assert_eq!(err_inv.status, 409);
    assert_eq!(err_inv.codigo, "migracao.ordem_invalida_areas_incompleta");

    Ok(())
}

// =========================================================================
// 2. Proteção do último administrador sob concorrência paralela (`BEGIN IMMEDIATE`)
// =========================================================================

#[tokio::test]
async fn concorrencia_ultimo_administrador_nunca_zera_admins() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "admin1@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("admin1"),
        Some(1001),
    )
    .await?;
    semear_conta(
        &repo,
        "admin2@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("admin2"),
        Some(1002),
    )
    .await?;

    // Em paralelo, admin1 tenta rebaixar admin2 enquanto admin2 tenta suspender admin1
    // e admin1 também tenta remover admin2.
    let (r1, r2, r3, r4) = tokio::join!(
        repo.alterar_papel_ou_estado_conta(
            "admin1@exemplo.invalid",
            "admin2@exemplo.invalid",
            PapelContaS4::Usuario,
            EstadoConta::Ativa,
            BASE_TS + 10,
        ),
        repo.alterar_papel_ou_estado_conta(
            "admin2@exemplo.invalid",
            "admin1@exemplo.invalid",
            PapelContaS4::Administrador,
            EstadoConta::Suspensa,
            BASE_TS + 10,
        ),
        repo.remover_conta("admin1@exemplo.invalid", "admin2@exemplo.invalid"),
        repo.remover_conta("admin2@exemplo.invalid", "admin1@exemplo.invalid"),
    );

    let sucessos = usize::from(r1.is_ok())
        + usize::from(r2.is_ok())
        + usize::from(r3.is_ok())
        + usize::from(r4.is_ok());
    assert!(
        sucessos >= 1,
        "ao menos 1 alteração sobre o par deve ter efeito"
    );

    // Invariante absoluta: sempre sobra >= 1 administrador ativo!
    let admins_restantes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_contas WHERE papel = 'administrador' AND estado = 'ativa'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(admins_restantes, 1);

    // Qualquer nova tentativa contra o único administrador remanescente DEVE falhar com 409 ultimo_administrador.
    let ultimo_admin: String = sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas WHERE papel = 'administrador' AND estado = 'ativa'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;

    let err_rebaixar = repo
        .alterar_papel_ou_estado_conta(
            "sistema@exemplo.invalid",
            &ultimo_admin,
            PapelContaS4::Usuario,
            EstadoConta::Ativa,
            BASE_TS + 20,
        )
        .await
        .err()
        .ok_or("deveria recusar rebaixamento do último admin")?;
    assert_eq!(err_rebaixar.status, 409);
    assert_eq!(err_rebaixar.codigo, "conta.ultimo_administrador");

    let err_remover = repo
        .remover_conta("sistema@exemplo.invalid", &ultimo_admin)
        .await
        .err()
        .ok_or("deveria recusar remoção do último admin")?;
    assert_eq!(err_remover.status, 409);
    assert_eq!(err_remover.codigo, "conta.ultimo_administrador");

    Ok(())
}

// =========================================================================
// 3. Concorrência CAS em convites (SHA-256 apenas + uso único + conta provisória)
// =========================================================================

#[tokio::test]
async fn concorrencia_cas_convite_e_armazenamento_somente_sha256() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "admin@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("admin_conv"),
        Some(1001),
    )
    .await?;

    repo.criar_area(
        &EntradaCriarArea {
            id: "engenharia".to_owned(),
            nome: "Engenharia".to_owned(),
            descricao: "Área principal".to_owned(),
            cor: CorArea::Azul,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("admin@exemplo.invalid"),
        "admin@exemplo.invalid",
        "etag-1",
        BASE_TS,
    )
    .await?;

    let token_cru = "tok_convite_super_secreto_com_mais_de_32_bytes_abcdef0123456789";
    let convite = repo
        .criar_convite(&NovoConvitePersistir {
            id: "conv_0001".to_owned(),
            tipo: TipoConvite::ConvitePessoa,
            entrada: EntradaCriarConvite {
                email: "novo@exemplo.invalid".to_owned(),
                nome_sugerido: "Novo Membro".to_owned(),
                papel: PapelContaS4::Usuario,
                escopo_acesso: EscopoAcesso::Completo,
                usuario_so_sugerido: Some("novomembro".to_owned()),
                areas: vec![AreaConviteEntrada {
                    area_id: "engenharia".to_owned(),
                    papel_area: PapelArea::Operador,
                }],
                apps: vec![],
                validade_horas: Some(24),
                desafio_n3_hash: HASH_DESAFIO_N3_VALIDO.to_owned(),
            },
            token_opaco: SegredoTexto::novo(token_cru),
            desafio_n3_id: None,
            criado_por: "admin@exemplo.invalid".to_owned(),
            agora_s: BASE_TS,
        })
        .await?;

    // Confirma que apenas SHA-256 foi gravado (jamais o token em claro).
    assert_eq!(convite.token_hash, sha256_hex(token_cru.as_bytes()));
    let armazenado: String =
        sqlx::query_scalar("SELECT token_hash FROM auth_convites WHERE id = 'conv_0001'")
            .fetch_one(repo.pool_nucleo())
            .await?;
    assert_eq!(armazenado, sha256_hex(token_cru.as_bytes()));
    assert_ne!(armazenado, token_cru);

    // Recuo de relógio (agora_s < criado_em) falha fechado.
    let err_recuo = repo
        .consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS - 1,
        )
        .await
        .err()
        .ok_or("recuo de relógio deveria ser recusado")?;
    assert_eq!(err_recuo.status, 401);

    // 6 tarefas concorrentes tentam consumir o mesmo convite simultaneamente.
    let (a, b, c, d, e, f) = tokio::join!(
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
        repo.consumir_convite_e_ativar_conta(
            token_cru,
            "novo@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 5
        ),
    );
    let ok_qtd = [
        a.is_ok(),
        b.is_ok(),
        c.is_ok(),
        d.is_ok(),
        e.is_ok(),
        f.is_ok(),
    ]
    .into_iter()
    .filter(|ok| *ok)
    .count();
    assert_eq!(
        ok_qtd, 1,
        "CAS deve permitir exatamente 1 consumo do convite"
    );

    // Vínculo de área foi gravado atomicamente.
    let areas_novo = repo
        .listar_areas_para_pessoa("novo@exemplo.invalid")
        .await?;
    assert_eq!(areas_novo.len(), 1);
    assert_eq!(areas_novo[0].id, "engenharia");

    Ok(())
}

// =========================================================================
// 4. Concorrência CAS em `desafios_nivel3` (+ titular/ação/isolamento `titular_reauth`)
// =========================================================================

#[tokio::test]
async fn concorrencia_cas_desafios_nivel3_e_isolamento_de_dominio() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "admin@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("admin_n3"),
        Some(1001),
    )
    .await?;
    semear_conta(
        &repo,
        "outro@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("outro"),
        Some(1002),
    )
    .await?;

    let conta_admin = repo
        .obter_conta("admin@exemplo.invalid")
        .await?
        .ok_or("admin deveria existir")?
        .como_estado_auth(1, true);
    let conta_outro = repo
        .obter_conta("outro@exemplo.invalid")
        .await?
        .ok_or("outro deveria existir")?
        .como_estado_auth(1, true);

    let desafio_id = "n3_desafio_opaco_128bits_0123456789abcdef";
    let resumo = r#"{"alvo":"prod","acao":"subir"}"#;
    let _criado = repo
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: desafio_id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "admin@exemplo.invalid",
            acao_codigo: "subir.producao",
            resumo_canonico_json: resumo,
            ttl_s: 120,
            agora_s: BASE_TS,
        })
        .await?;

    // Outro titular não pode nem ler resumo soberano.
    let err_leitura = repo
        .consultar_resumo_desafio_confirmacao(desafio_id, "outro@exemplo.invalid", BASE_TS + 1)
        .await
        .err()
        .ok_or("outro titular não pode consultar resumo")?;
    assert_eq!(err_leitura.status, 403);

    // TOTP sozinho é proibido em admin_nivel3.
    let err_totp = repo
        .confirmar_e_consumir_desafio_confirmacao(
            desafio_id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta_admin,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: "subir.producao",
                resumo_canonico_esperado: resumo,
                metodo: MetodoConfirmacao::SenhaETotpWeb {
                    conta_tem_passkey: false,
                },
                em_primeiro_plano: true,
                agora_s: BASE_TS + 2,
            },
        )
        .await
        .err()
        .ok_or("TOTP sozinho não pode confirmar Nível 3")?;
    assert_eq!(err_totp.status, 403);

    // Titular diferente é recusado.
    let err_titular = repo
        .confirmar_e_consumir_desafio_confirmacao(
            desafio_id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta_outro,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: "subir.producao",
                resumo_canonico_esperado: resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: BASE_TS + 2,
            },
        )
        .await
        .err()
        .ok_or("titular divergente deve falhar")?;
    assert_eq!(err_titular.status, 403);

    // Ação divergente é recusada.
    let err_acao = repo
        .confirmar_e_consumir_desafio_confirmacao(
            desafio_id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta_admin,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: "outra.acao",
                resumo_canonico_esperado: resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: BASE_TS + 2,
            },
        )
        .await
        .err()
        .ok_or("ação divergente deve falhar")?;
    assert_eq!(err_acao.status, 403);

    // 6 confirmações concorrentes válidas via tokio::join! -> exatamente 1 vence o CAS.
    let fazer_pedido = || PedidoConfirmarDesafio {
        tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
        conta: &conta_admin,
        eh_cookie_web: true,
        escopo_aparelho: None,
        acao_codigo_esperado: "subir.producao",
        resumo_canonico_esperado: resumo,
        metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
        em_primeiro_plano: true,
        agora_s: BASE_TS + 5,
    };

    let (p1, p2, p3, p4, p5, p6) = (
        fazer_pedido(),
        fazer_pedido(),
        fazer_pedido(),
        fazer_pedido(),
        fazer_pedido(),
        fazer_pedido(),
    );
    let (r1, r2, r3, r4, r5, r6) = tokio::join!(
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p1),
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p2),
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p3),
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p4),
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p5),
        repo.confirmar_e_consumir_desafio_confirmacao(desafio_id, &p6),
    );
    let ok_qtd = [
        r1.is_ok(),
        r2.is_ok(),
        r3.is_ok(),
        r4.is_ok(),
        r5.is_ok(),
        r6.is_ok(),
    ]
    .into_iter()
    .filter(|ok| *ok)
    .count();
    assert_eq!(ok_qtd, 1, "apenas 1 confirmação Nível 3 deve vencer o CAS");

    Ok(())
}

// =========================================================================
// 5. Concorrência CAS em códigos de recuperação + TOTP anti-replay persistido
// =========================================================================

#[tokio::test]
async fn concorrencia_cas_codigos_recuperacao_e_totp_anti_replay() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    semear_conta(
        &repo,
        "ana@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("ana"),
        Some(1010),
    )
    .await?;

    // Inicia e confirma TOTP (segredo sempre cifrado v2: no banco).
    let iniciado = repo
        .iniciar_totp_pendente(
            &cofre,
            "ana@exemplo.invalid",
            "Nucleo",
            &SEGREDO_TOTP_1,
            true,
            BASE_TS,
        )
        .await?;
    assert!(iniciado.totp_pendente_enc.starts_with("v2:"));

    let codigo_ativacao = gerar_totp_c3(iniciado.segredo_manual.expor(), BASE_TS + 30)?;
    let (efeito, lote) = repo
        .confirmar_totp_pendente(
            &cofre,
            &ParametrosConfirmarTotpDb {
                pessoa: "ana@exemplo.invalid",
                codigo_totp: &codigo_ativacao,
                lote_id: "lote_rec_001",
                quantidade_codigos: 10,
                pepper_mestre: &PEPPER_MESTRE,
                preservar_sessao_hash: None,
                agora_s: BASE_TS + 30,
            },
        )
        .await?;
    assert!(efeito.gravar_diario_a5_alterar_2fa);

    // Garante zero segredo Base32 em claro no banco.
    let seg_db: String = sqlx::query_scalar(
        "SELECT totp_segredo_enc FROM auth_contas WHERE pessoa = 'ana@exemplo.invalid'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert!(seg_db.starts_with("v2:"));
    assert!(!seg_db.contains(iniciado.segredo_manual.expor()));

    // Concorrência TOTP no próximo passo (+60 s): mesmo código submetido 6x -> só 1 passa!
    let codigo_login = gerar_totp_c3(iniciado.segredo_manual.expor(), BASE_TS + 60)?;
    let (t1, t2, t3, t4, t5, t6) = tokio::join!(
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
        repo.verificar_e_consumir_totp(&cofre, "ana@exemplo.invalid", &codigo_login, BASE_TS + 60),
    );
    let totp_oks = [
        t1.is_ok(),
        t2.is_ok(),
        t3.is_ok(),
        t4.is_ok(),
        t5.is_ok(),
        t6.is_ok(),
    ]
    .into_iter()
    .filter(|ok| *ok)
    .count();
    assert_eq!(
        totp_oks, 1,
        "anti-replay TOTP deve aceitar o passo exatamente 1 vez"
    );

    // Concorrência em código de recuperação descartável -> exatamente 1 vence o CAS.
    let primeiro_codigo = lote.codigos_exibir_uma_vez[0].expor().to_owned();
    let (c1, c2, c3, c4, c5, c6) = tokio::join!(
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
        repo.consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "ana@exemplo.invalid",
            &primeiro_codigo,
            BASE_TS + 90
        ),
    );
    let cod_oks = [c1, c2, c3, c4, c5, c6]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(
        cod_oks.len(),
        1,
        "código de recuperação deve ser uso único sob concorrência"
    );
    assert_eq!(cod_oks[0].restantes, 9);

    let ativos = repo
        .listar_codigos_recuperacao_ativos("ana@exemplo.invalid")
        .await?;
    assert_eq!(ativos.len(), 9);

    // Regenerar lote revoga o anterior.
    let lote2 = gerar_lote_codigos_recuperacao(
        "ana@exemplo.invalid",
        "lote_rec_002",
        8,
        &PEPPER_MESTRE,
        BASE_TS + 120,
    )?;
    let qtd2 = repo
        .salvar_lote_codigos_recuperacao("ana@exemplo.invalid", &lote2, true, BASE_TS + 120)
        .await?;
    assert_eq!(qtd2, 8);
    assert_eq!(
        repo.listar_codigos_recuperacao_ativos("ana@exemplo.invalid")
            .await?
            .len(),
        8
    );

    Ok(())
}

// =========================================================================
// 6. Passkeys WebAuthn: CAS em `desafios_webauthn`, `desafio.pessoa` e `sign_count`
// =========================================================================

#[tokio::test]
async fn concorrencia_cas_webauthn_desafio_pessoa_e_sign_count_clonagem() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    let cfg = cfg_webauthn_teste();

    semear_conta(
        &repo,
        "ana@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("ana"),
        Some(1010),
    )
    .await?;
    semear_conta(
        &repo,
        "bruno@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("bruno"),
        Some(1011),
    )
    .await?;

    // Registra passkey para Ana e Bruno.
    let reg_ana = "wa_reg_ana_0123456789abcdef0123456789";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: reg_ana,
        tipo: TipoDesafioWebAuthn::WebauthnRegistro,
        pessoa: Some("ana@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS,
    })
    .await?;

    let enc_ana = cifrar_passkey_json(&cofre, "ana@exemplo.invalid", r#"{"k":"ana"}"#)?;
    repo.registrar_passkey(
        reg_ana,
        &PasskeyRegistrada {
            id: "pky_ana_01".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            credencial_id_b64: "credencial_ana_0123456789abcdef".to_owned(),
            apelido: "YubiKey Ana".to_owned(),
            passkey_json_enc: enc_ana,
            aaguid: "00000000-0000-0000-0000-000000000001".to_owned(),
            sign_count: 0,
            suporta_uv: true,
            backup_eligivel: false,
            criado_em: BASE_TS,
            ultimo_uso_em: None,
            revogada_em: None,
        },
        BASE_TS + 1,
    )
    .await?;

    let reg_bruno = "wa_reg_bruno_0123456789abcdef0123456";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: reg_bruno,
        tipo: TipoDesafioWebAuthn::WebauthnRegistro,
        pessoa: Some("bruno@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS,
    })
    .await?;
    let enc_bruno = cifrar_passkey_json(&cofre, "bruno@exemplo.invalid", r#"{"k":"bruno"}"#)?;
    repo.registrar_passkey(
        reg_bruno,
        &PasskeyRegistrada {
            id: "pky_bruno_01".to_owned(),
            pessoa: "bruno@exemplo.invalid".to_owned(),
            credencial_id_b64: "credencial_bruno_0123456789abcd".to_owned(),
            apelido: "Chave Bruno".to_owned(),
            passkey_json_enc: enc_bruno,
            aaguid: "00000000-0000-0000-0000-000000000002".to_owned(),
            sign_count: 5,
            suporta_uv: true,
            backup_eligivel: false,
            criado_em: BASE_TS,
            ultimo_uso_em: None,
            revogada_em: None,
        },
        BASE_TS + 1,
    )
    .await?;

    // Desafio de login vinculado a Ana recusa Passkey de Bruno (`desafio.pessoa`).
    let login_ana = "wa_login_ana_0123456789abcdef0123456";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: login_ana,
        tipo: TipoDesafioWebAuthn::WebauthnLogin,
        pessoa: Some("ana@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS + 10,
    })
    .await?;
    let err_pessoa = repo
        .autenticar_passkey_webauthn(
            &cfg,
            &AssercaoWebAuthn {
                desafio_id: login_ana.to_owned(),
                origem_requisicao: cfg.rp_origin.clone(),
                rp_id_assercao: cfg.rp_id.clone(),
                origem_assercao: cfg.rp_origin.clone(),
                credencial_id_b64: "credencial_bruno_0123456789abcd".to_owned(),
                up: true,
                uv: true,
                sign_count: 6,
                assinatura_valida: true,
                acao_hash_no_challenge: None,
            },
            true,
            BASE_TS + 12,
        )
        .await
        .err()
        .ok_or("passkey de outra pessoa deveria ser recusada")?;
    assert_eq!(err_pessoa.status, 401);

    // 6 tentativas concorrentes sobre o mesmo desafio de login da Ana (sign_count 0 -> 10): só 1 passa!
    let assercao_ana = AssercaoWebAuthn {
        desafio_id: login_ana.to_owned(),
        origem_requisicao: cfg.rp_origin.clone(),
        rp_id_assercao: cfg.rp_id.clone(),
        origem_assercao: cfg.rp_origin.clone(),
        credencial_id_b64: "credencial_ana_0123456789abcdef".to_owned(),
        up: true,
        uv: true,
        sign_count: 10,
        assinatura_valida: true,
        acao_hash_no_challenge: None,
    };
    let (a1, a2, a3, a4, a5, a6) = tokio::join!(
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
        repo.autenticar_passkey_webauthn(&cfg, &assercao_ana, true, BASE_TS + 15),
    );
    let ok_qtd = [
        a1.is_ok(),
        a2.is_ok(),
        a3.is_ok(),
        a4.is_ok(),
        a5.is_ok(),
        a6.is_ok(),
    ]
    .into_iter()
    .filter(|ok| *ok)
    .count();
    assert_eq!(ok_qtd, 1, "desafio WebAuthn só pode ser consumido 1 vez");

    // Dois desafios distintos de Bruno apresentando o mesmo sign_count=7 em paralelo:
    // 1 avança 5 -> 7; o outro vê 7 <= 7 -> detecta clonagem e revoga a Passkey!
    let db1 = "wa_login_bruno_1_0123456789abcdef012";
    let db2 = "wa_login_bruno_2_0123456789abcdef012";
    for d in [db1, db2] {
        repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
            id_opaco: d,
            tipo: TipoDesafioWebAuthn::WebauthnLogin,
            pessoa: Some("bruno@exemplo.invalid"),
            origem_requisicao: &cfg.rp_origin,
            cfg: &cfg,
            estado_webauthn_enc: None,
            agora_s: BASE_TS + 20,
        })
        .await?;
    }
    let ass_b1 = AssercaoWebAuthn {
        desafio_id: db1.to_owned(),
        origem_requisicao: cfg.rp_origin.clone(),
        rp_id_assercao: cfg.rp_id.clone(),
        origem_assercao: cfg.rp_origin.clone(),
        credencial_id_b64: "credencial_bruno_0123456789abcd".to_owned(),
        up: true,
        uv: true,
        sign_count: 7,
        assinatura_valida: true,
        acao_hash_no_challenge: None,
    };
    let ass_b2 = AssercaoWebAuthn {
        desafio_id: db2.to_owned(),
        ..ass_b1.clone()
    };
    let (rb1, rb2) = tokio::join!(
        repo.autenticar_passkey_webauthn(&cfg, &ass_b1, true, BASE_TS + 25),
        repo.autenticar_passkey_webauthn(&cfg, &ass_b2, true, BASE_TS + 25),
    );
    let (venceu, clonou) = match (rb1, rb2) {
        (Ok(v), Err(e)) | (Err(e), Ok(v)) => (v, e),
        (Ok(_), Ok(_)) => {
            return Err("duas asserções com mesmo sign_count não podem ambas passar".into());
        }
        (Err(e1), Err(e2)) => return Err(format!("ambas falharam: {e1} / {e2}").into()),
    };
    assert_eq!(venceu.1.sign_count_atualizado, 7);
    assert_eq!(clonou.status, 401);
    assert_eq!(clonou.codigo, "passkey.clonagem_suspeita");

    // Passkey de Bruno agora está revogada no SQLite.
    let ativas_bruno = repo
        .listar_passkeys_publicas("bruno@exemplo.invalid")
        .await?;
    assert!(ativas_bruno.is_empty());

    Ok(())
}

// =========================================================================
// 7. `oidc_estados`: state consumido imediatamente em CAS mesmo em erro subsequente
// =========================================================================

#[tokio::test]
async fn oidc_estado_consumido_em_cas_mesmo_em_erro_subsequente() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "oidc-user@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("oidcuser"),
        Some(1020),
    )
    .await?;

    let cfg = ConfigOidc {
        issuer_esperado: "https://idp.exemplo.invalid".to_owned(),
        client_id: "cliente-nucleo".to_owned(),
        exigir_https_issuer: true,
    };
    let state_1 = "oidc_state_unico_erro_subsequente_0123456789";
    let nonce_1 = "oidc_nonce_unico_erro_subsequente_0123456789";
    let verifier_valido = "verificador_pkce_rfc7636_valido_com_mais_de_43_caracteres_0123456789";

    repo.criar_estado_oidc(state_1, nonce_1, verifier_valido, 180, BASE_TS)
        .await?;

    let claims_validos = ClaimsIdTokenOidc {
        iss: cfg.issuer_esperado.clone(),
        aud: vec![cfg.client_id.clone()],
        azp: None,
        sub: "sub-123".to_owned(),
        email: "oidc-user@exemplo.invalid".to_owned(),
        email_verified: true,
        nonce: nonce_1.to_owned(),
        exp: BASE_TS + 300,
        iat: BASE_TS,
        nbf: None,
    };

    // 1ª tentativa com code_verifier errado -> falha no PKCE, MAS state JÁ foi consumido em CAS!
    let err_pkce = repo
        .concluir_fluxo_oidc(
            &cfg,
            state_1,
            "verificador_pkce_errado_com_mais_de_43_caracteres_xxxxxxxxxxxxxxx",
            &claims_validos,
            BASE_TS + 10,
        )
        .await
        .err()
        .ok_or("PKCE errado deve falhar")?;
    assert_eq!(err_pkce.status, 401);
    assert_eq!(err_pkce.codigo, "auth.oidc_pkce_invalido");

    // 2ª tentativa com o MESMO state agora com verifier válido -> DEVE falhar por reuso!
    let err_replay = repo
        .concluir_fluxo_oidc(
            &cfg,
            state_1,
            verifier_valido,
            &claims_validos,
            BASE_TS + 11,
        )
        .await
        .err()
        .ok_or("state já consumido não pode ser reutilizado após erro")?;
    assert_eq!(err_replay.status, 401);
    assert_eq!(err_replay.codigo, "auth.oidc_estado_reutilizado");

    // Concorrência sobre um novo state válido -> apenas 1 vence o CAS.
    let state_2 = "oidc_state_unico_concorrencia_0123456789abcd";
    let nonce_2 = "oidc_nonce_unico_concorrencia_0123456789abcd";
    repo.criar_estado_oidc(state_2, nonce_2, verifier_valido, 180, BASE_TS + 20)
        .await?;
    let claims_2 = ClaimsIdTokenOidc {
        nonce: nonce_2.to_owned(),
        ..claims_validos
    };

    let (o1, o2, o3, o4) = tokio::join!(
        repo.concluir_fluxo_oidc(&cfg, state_2, verifier_valido, &claims_2, BASE_TS + 25),
        repo.concluir_fluxo_oidc(&cfg, state_2, verifier_valido, &claims_2, BASE_TS + 25),
        repo.concluir_fluxo_oidc(&cfg, state_2, verifier_valido, &claims_2, BASE_TS + 25),
        repo.concluir_fluxo_oidc(&cfg, state_2, verifier_valido, &claims_2, BASE_TS + 25),
    );
    let oks = [o1.is_ok(), o2.is_ok(), o3.is_ok(), o4.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(
        oks, 1,
        "OIDC state só pode ser concluído 1 vez sob concorrência"
    );

    Ok(())
}

// =========================================================================
// 8. Bloqueio `A7` (zero oráculo), Áreas, `so_apps`, E-mail/Alertas `ENT-05` e Nota `N1` `.arpa.`
// =========================================================================

#[tokio::test]
async fn isolamento_a7_zero_oraculo_areas_e_nota_n1_arpa() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;

    semear_conta(
        &repo,
        "admin@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("leo"),
        Some(1000),
    )
    .await?;
    semear_conta(
        &repo,
        "membro@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("maria"),
        Some(1001),
    )
    .await?;
    semear_conta(
        &repo,
        "apps@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::SoApps,
        None,
        None,
    )
    .await?;

    // Registra nó do admin (usuario_so = "leo", uid = 1000).
    repo.registrar_no_usuario_so(&NovoNoUsuarioSo {
        no_id: "no_leo_01".to_owned(),
        dono_pessoa: "admin@exemplo.invalid".to_owned(),
        usuario_so_fixado: "leo".to_owned(),
        uid_so_fixado: Some(1000),
        sistema_op: "linux".to_owned(),
        impressao_chave_no: "fp_abc123".to_owned(),
        pareado_em: BASE_TS,
    })
    .await?;

    // Bloqueio A7 zero oráculo: erro idêntico para outro usuário OS, so_apps, pessoa inexistente e nó inexistente.
    let e_outro_so = repo
        .definir_autorizados_no_a7(
            "admin@exemplo.invalid",
            "no_leo_01",
            &["membro@exemplo.invalid".to_owned()],
            BASE_TS + 1,
        )
        .await
        .err()
        .ok_or("membro de outro usuario_so deve ser bloqueado por A7")?;
    let e_so_apps = repo
        .definir_autorizados_no_a7(
            "admin@exemplo.invalid",
            "no_leo_01",
            &["apps@exemplo.invalid".to_owned()],
            BASE_TS + 1,
        )
        .await
        .err()
        .ok_or("so_apps deve ser bloqueado por A7")?;
    let e_pessoa_inex = repo
        .definir_autorizados_no_a7(
            "admin@exemplo.invalid",
            "no_leo_01",
            &["fantasma@exemplo.invalid".to_owned()],
            BASE_TS + 1,
        )
        .await
        .err()
        .ok_or("pessoa inexistente deve devolver erro A7 uniforme")?;
    let e_no_inex = repo
        .definir_autorizados_no_a7(
            "admin@exemplo.invalid",
            "no_inexistente_99",
            &["admin@exemplo.invalid".to_owned()],
            BASE_TS + 1,
        )
        .await
        .err()
        .ok_or("nó inexistente deve devolver erro A7 uniforme")?;

    assert_eq!(e_outro_so.status, 403);
    assert_eq!(e_outro_so.codigo, "no.isolamento_usuario_so");
    assert_eq!(e_outro_so, e_so_apps);
    assert_eq!(e_outro_so, e_pessoa_inex);
    assert_eq!(e_outro_so, e_no_inex);

    // Dono do mesmo usuario_so passa.
    let autorizados = repo
        .definir_autorizados_no_a7(
            "admin@exemplo.invalid",
            "no_leo_01",
            &["admin@exemplo.invalid".to_owned()],
            BASE_TS + 2,
        )
        .await?;
    assert_eq!(autorizados, vec!["admin@exemplo.invalid".to_owned()]);

    // Áreas: zero oráculo para membro entre área inexistente e área onde não é membro.
    repo.criar_area(
        &EntradaCriarArea {
            id: "restrita".to_owned(),
            nome: "Restrita".to_owned(),
            descricao: "Privada".to_owned(),
            cor: CorArea::Roxo,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("admin@exemplo.invalid"),
        "admin@exemplo.invalid",
        "e1",
        BASE_TS,
    )
    .await?;

    // Trava da última área ativa.
    let err_ult_area = repo
        .arquivar_area("restrita", "admin@exemplo.invalid", BASE_TS + 3)
        .await
        .err()
        .ok_or("última área ativa não pode ser arquivada")?;
    assert_eq!(err_ult_area.status, 409);
    assert_eq!(err_ult_area.codigo, "area.ultima_ativa");

    // Zero oráculo para membro.
    let e_area_nao_aut = repo
        .obter_area_para_pessoa("membro@exemplo.invalid", "restrita")
        .await
        .err()
        .ok_or("membro fora da lista deve receber 403")?;
    let e_area_inex = repo
        .obter_area_para_pessoa("membro@exemplo.invalid", "nao-existe")
        .await
        .err()
        .ok_or("área inexistente deve devolver 403 idêntico")?;
    assert_eq!(e_area_nao_aut.status, 403);
    assert_eq!(e_area_nao_aut, e_area_inex);

    // so_apps bloqueado em areas_membros.
    let e_membro_so_apps = repo
        .definir_membro_area(
            "restrita",
            "apps@exemplo.invalid",
            PapelArea::Operador,
            "admin@exemplo.invalid",
            BASE_TS + 4,
        )
        .await
        .err()
        .ok_or("so_apps não pode entrar em areas_membros")?;
    assert_eq!(e_membro_so_apps.status, 409);
    assert_eq!(e_membro_so_apps.codigo, "area.so_apps_proibido");

    // Nota baixa N1 da R2: bloquear `https://1.0.0.127.in-addr.arpa./emails` em ApiHttps!
    for url_bloqueada in [
        "https://1.0.0.127.in-addr.arpa./emails",
        "https://1.0.0.127.in-addr.ARPA./emails",
        "https://1.0.0.127.in-addr.arpa../emails",
        "https://arpa./emails",
    ] {
        let entrada_arpa = ConfigEmailEnvioEntrada::ApiHttps {
            endpoint_url: url_bloqueada.to_owned(),
            api_key: SegredoTexto::novo("rk_live_segredo_teste"),
            remetente: "noreply@exemplo.invalid".to_owned(),
        };
        let err_dom = validar_config_email_envio(&entrada_arpa)
            .err()
            .ok_or("URL .arpa. deveria ser bloqueada pela guarda SSRF")?;
        assert_eq!(err_dom.status, 400);
        assert_eq!(err_dom.codigo, "email.ssrf_bloqueado");

        let err_repo = repo
            .salvar_config_email_envio(&cofre, &entrada_arpa, true, BASE_TS + 5)
            .await
            .err()
            .ok_or("persistência com URL .arpa. deveria ser bloqueada")?;
        assert_eq!(err_repo.codigo, "email.ssrf_bloqueado");
    }

    // E-mail válido salva cifrado v2: e nunca devolve segredo na visão pública.
    let entrada_ok = ConfigEmailEnvioEntrada::ApiHttps {
        endpoint_url: "https://api.provedor-email.invalid/v1/emails".to_owned(),
        api_key: SegredoTexto::novo("rk_live_chave_super_secreta"),
        remetente: "noreply@exemplo.invalid".to_owned(),
    };
    let pub_email = repo
        .salvar_config_email_envio(&cofre, &entrada_ok, true, BASE_TS + 6)
        .await?;
    assert!(pub_email.habilitado);
    let pub_lida = repo.obter_config_email_envio_publica().await?;
    assert!(pub_lida.habilitado);
    assert_eq!(pub_lida.tipo.as_deref(), Some("api_https"));

    // Alertas de acesso ENT-05: 1º acesso sem alerta, 2ª origem inédita emite alerta.
    let o1 = repo
        .registrar_origem_acesso(
            "membro@exemplo.invalid",
            "198.51.100.10",
            "firefox-linux",
            Some("BR"),
            BASE_TS + 10,
        )
        .await?;
    assert!(o1.primeiro_acesso_historico);
    assert!(o1.alerta.is_none());

    let o2 = repo
        .registrar_origem_acesso(
            "membro@exemplo.invalid",
            "203.0.113.55",
            "chrome-win",
            Some("US"),
            BASE_TS + 20,
        )
        .await?;
    assert!(!o2.primeiro_acesso_historico);
    assert!(o2.origem_nova);
    assert!(o2.alerta.is_some());

    Ok(())
}

// =========================================================================
// 9. Diário `A5` em SQLite real + Snapshot `VACUUM INTO` + `seq > seq_snapshot` com recuo NTP
// =========================================================================

#[tokio::test]
async fn diario_a5_sqlite_real_reaplica_com_recuo_relogio_e_invalida_senha_e_totp_antigos() -> Res {
    let (dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    let chave_a5 = chave_a5_teste()?;

    semear_conta(
        &repo,
        "vitima@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("vitima"),
        Some(1050),
    )
    .await?;

    // Ativa TOTP v1 na conta antes do snapshot.
    let seg_v1_b32 = codificar_base32_rfc4648(&SEGREDO_TOTP_1);
    let totp_v1_enc = cifrar_segredo_totp(&cofre, "vitima@exemplo.invalid", &seg_v1_b32)?;
    sqlx::query(
        "UPDATE auth_contas SET totp_segredo_enc = ?1, totp_ativo = 1 WHERE pessoa = 'vitima@exemplo.invalid'",
    )
    .bind(&totp_v1_enc)
    .execute(repo.pool_nucleo())
    .await?;

    // Cria sessão web e aparelho antes do snapshot.
    let sessao_token = "sessao_web_antes_snapshot_com_mais_de_32_bytes_0123456789";
    let sessao = repo
        .criar_sessao_web(&ParametrosCriarSessaoWeb {
            id_opaco: SegredoTexto::novo(sessao_token),
            pessoa: "vitima@exemplo.invalid".to_owned(),
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
            ip_criacao: "198.51.100.1".to_owned(),
            ua_resumo: "Firefox".to_owned(),
            mfa_verificado_em: Some(BASE_TS),
            mfa_metodo: Some(MetodoMfaSessao::Totp),
            agora_s: BASE_TS,
        })
        .await?;

    repo.criar_sessao_dispositivo(&NovoAparelhoDispositivo {
        aparelho_id: "dev_antes_snap_01".to_owned(),
        pessoa: "vitima@exemplo.invalid".to_owned(),
        nome: "Celular".to_owned(),
        plataforma: "ios".to_owned(),
        chave_publica: "pk_dev_antes_snap_01".to_owned(),
        algoritmo_chave: "ed25519".to_owned(),
        escopo: EscopoAparelho::Operacao,
        versao_seguranca: 1,
        epoca_aparelhos: 1,
        epoca_seguranca_global: 1,
        ip: "198.51.100.1".to_owned(),
        agora_s: BASE_TS,
    })
    .await?;

    // Registra 1 entrada A5 ANTES do snapshot (seq = 1).
    let ent1 = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::RevogarSessaoWeb,
                pessoa: "vitima@exemplo.invalid".to_owned(),
                alvo_id: "sessao_antiga_anterior".to_owned(),
                nova_versao_seguranca: None,
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: None,
                novo_totp_ativo: None,
                criado_em: BASE_TS + 10,
            },
        )
        .await?;
    assert_eq!(ent1.seq, 1);

    // Configura Backup R2 (credenciais v2:, nunca expostas na leitura pública) e registra execução.
    let cfg_r2 = repo
        .salvar_config_backup_r2(
            &cofre,
            &ConfigBackupR2Entrada {
                endpoint_url: "https://conta123.r2.cloudflarestorage.com".to_owned(),
                bucket: "backups-nucleo".to_owned(),
                bucket_privado: true,
                prefixo: "nucleo/".to_owned(),
                access_key_id: SegredoTexto::novo("AKIA_TESTE_SECRETO"),
                secret_access_key: SegredoTexto::novo("SECRET_R2_TESTE"),
                retencao: PoliticaRetencaoBackup::default(),
            },
            true,
            "0 4 * * *",
            BASE_TS + 15,
        )
        .await?;
    assert!(cfg_r2.habilitado);
    assert!(repo.obter_config_backup_r2_publica().await?.is_some());

    repo.registrar_execucao_backup(&NovaExecucaoBackup {
        backup_id: "bkp_20261203_0001".to_owned(),
        tipo: "manual".to_owned(),
        iniciado_por: "admin@exemplo.invalid".to_owned(),
        iniciado_em: BASE_TS + 20,
    })
    .await?;

    // Tira snapshot consistente via VACUUM INTO em t_snapshot = BASE_TS + 5_000 (seq_snapshot = 1).
    let snapshot_criado_em = BASE_TS + 5_000;
    let caminho_snapshot = dir.path().join("snapshot_nucleo.db");
    let rel_snap = repo.criar_snapshot_vacuum_into(&caminho_snapshot).await?;
    assert_eq!(rel_snap.integrity_check, "ok");
    assert_eq!(rel_snap.foreign_key_violacoes, 0);
    assert_eq!(rel_snap.contagens_tabelas.get("auth_contas"), Some(&1));

    let concluido = repo
        .concluir_execucao_backup(&ConclusaoExecucaoBackup {
            backup_id: "bkp_20261203_0001".to_owned(),
            estado: "ok".to_owned(),
            manifesto_sha256: Some(HASH_DESAFIO_N3_VALIDO.to_owned()),
            manifesto_hmac: Some(HASH_DESAFIO_N3_VALIDO.to_owned()),
            tamanho_cifrado_bytes: Some(4096),
            bancos_qtd: 1,
            duracao_ms: 42,
            erro_sanitizado: None,
            concluido_em: snapshot_criado_em,
        })
        .await?;
    assert!(concluido);

    // APÓS o snapshot, ocorrem eventos com `seq > 1`, MAS com `criado_em < snapshot_criado_em`
    // (simulando recuo NTP entre a criação do snapshot e a rotação de senha/2FA/revogação!).
    let ent2 = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::TrocarSenha,
                pessoa: "vitima@exemplo.invalid".to_owned(),
                alvo_id: "troca_pos_snap".to_owned(),
                nova_versao_seguranca: Some(2),
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None, // força invalidação definitiva da senha antiga do snapshot!
                novo_totp_segredo_enc: None,
                novo_totp_ativo: None,
                criado_em: snapshot_criado_em - 600, // MENOR que snapshot_criado_em!
            },
        )
        .await?;
    assert_eq!(ent2.seq, 2);

    let seg_v2_b32 = codificar_base32_rfc4648(&SEGREDO_TOTP_2);
    let totp_v2_enc = cifrar_segredo_totp(&cofre, "vitima@exemplo.invalid", &seg_v2_b32)?;
    let ent3 = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::Alterar2fa,
                pessoa: "vitima@exemplo.invalid".to_owned(),
                alvo_id: "rotacao_totp".to_owned(),
                nova_versao_seguranca: Some(3),
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: Some(totp_v2_enc),
                novo_totp_ativo: Some(true),
                criado_em: snapshot_criado_em - 500, // MENOR que snapshot_criado_em!
            },
        )
        .await?;
    assert_eq!(ent3.seq, 3);

    let ent4 = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::RevogarAparelho,
                pessoa: "vitima@exemplo.invalid".to_owned(),
                alvo_id: "dev_antes_snap_01".to_owned(),
                nova_versao_seguranca: None,
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: None,
                novo_totp_ativo: None,
                criado_em: snapshot_criado_em - 400, // MENOR que snapshot_criado_em!
            },
        )
        .await?;
    assert_eq!(ent4.seq, 4);

    // Consulta SQL `WHERE seq > ?1 OR criado_em >= ?2 ORDER BY seq ASC` seleciona seqs 2, 3, 4 mesmo com criado_em < snapshot_criado_em!
    let para_reaplicar_sql = repo
        .listar_diario_a5_para_reaplicacao(1, snapshot_criado_em)
        .await?;
    let seqs: Vec<u64> = para_reaplicar_sql.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);

    // Exporta cadeia completa em JSONL e valida integridade HMAC-SHA256.
    let completo = repo.listar_diario_a5_completo().await?;
    let jsonl = serializar_jsonl_diario_a5(&completo)?;
    let acao =
        avaliar_diario_a5_pos_restauracao(&chave_a5, Some(&jsonl), true, snapshot_criado_em, 1, 1);
    assert!(matches!(acao, AcaoPosRestauracao::ReaplicarEntradas { .. }));

    // Abre o snapshot restaurado num pool SQLite independente e reaplica o Diário A5!
    let pool_restaurado = abrir_pool_sqlite_c3(&caminho_snapshot, 4).await?;
    let repo_restaurado = RepositorioC3::somente_nucleo(pool_restaurado);

    // Antes da reaplicação A5, senha antiga e TOTP antigo ainda estariam no snapshot.
    assert!(
        repo_restaurado
            .verificar_senha_hash_conta("vitima@exemplo.invalid", HASH_SENHA_1)
            .await
            .is_ok()
    );

    let resumo_a5 = repo_restaurado
        .aplicar_diario_a5_pos_restauracao(&acao, snapshot_criado_em + 100)
        .await?;
    assert_eq!(resumo_a5.entradas_aplicadas, 3);
    assert!(!resumo_a5.epoca_global_incrementada);

    // 1. Senha antiga do snapshot DEVE devolver 401!
    let err_senha_antiga = repo_restaurado
        .verificar_senha_hash_conta("vitima@exemplo.invalid", HASH_SENHA_1)
        .await
        .err()
        .ok_or("senha antiga do snapshot deveria devolver 401 após A5")?;
    assert_eq!(err_senha_antiga.status, 401);

    // 2. TOTP antigo (segredo v1) do snapshot DEVE devolver 401!
    let cod_totp_antigo = gerar_totp_c3(&seg_v1_b32, snapshot_criado_em + 120)?;
    let err_totp_antigo = repo_restaurado
        .verificar_e_consumir_totp(
            &cofre,
            "vitima@exemplo.invalid",
            &cod_totp_antigo,
            snapshot_criado_em + 120,
        )
        .await
        .err()
        .ok_or("TOTP antigo do snapshot deveria devolver 401 após A5")?;
    assert_eq!(err_totp_antigo.status, 401);

    // Novo TOTP (segredo v2 aplicado pelo A5) funciona normalmente.
    let cod_totp_novo = gerar_totp_c3(&seg_v2_b32, snapshot_criado_em + 120)?;
    assert!(
        repo_restaurado
            .verificar_e_consumir_totp(
                &cofre,
                "vitima@exemplo.invalid",
                &cod_totp_novo,
                snapshot_criado_em + 120,
            )
            .await
            .is_ok()
    );

    // 3. Sessão web antiga e aparelho antigo continuam revogados!
    let err_sessao = repo_restaurado
        .validar_e_tocar_sessao_web(sessao_token, "198.51.100.1", snapshot_criado_em + 130)
        .await
        .err()
        .ok_or("sessão web do snapshot deveria falhar com 401")?;
    assert_eq!(err_sessao.status, 401);
    assert!(!sessao.sessao_hash.is_empty());

    let disp_restaurado = repo_restaurado
        .obter_sessao_dispositivo("dev_antes_snap_01")
        .await?
        .ok_or("dispositivo deveria constar no snapshot")?;
    assert!(disp_restaurado.revogado_em.is_some());

    // 4. Diário A5 adulterado -> força incremento de epoca_seguranca_global e revogação total.
    let acao_adulterada = avaliar_diario_a5_pos_restauracao(
        &chave_a5,
        Some("{\"seq\":1,\"corrompido\":true}\n"),
        true,
        snapshot_criado_em,
        1,
        1,
    );
    let resumo_epoca = repo_restaurado
        .aplicar_diario_a5_pos_restauracao(&acao_adulterada, snapshot_criado_em + 200)
        .await?;
    assert!(resumo_epoca.epoca_global_incrementada);
    assert_eq!(resumo_epoca.nova_epoca_seguranca_global, Some(2));

    // Trigger de imutabilidade em diario_seguranca_a5 impede UPDATE e DELETE.
    let err_upd_a5 = sqlx::query("UPDATE diario_seguranca_a5 SET alvo_id = 'hack' WHERE seq = 1")
        .execute(repo.pool_nucleo())
        .await
        .err()
        .ok_or("UPDATE em diario_seguranca_a5 deveria abortar")?;
    assert!(
        err_upd_a5
            .to_string()
            .contains("diario_a5.somente_acrescimo")
    );

    let err_del_a5 = sqlx::query("DELETE FROM diario_seguranca_a5 WHERE seq = 1")
        .execute(repo.pool_nucleo())
        .await
        .err()
        .ok_or("DELETE em diario_seguranca_a5 deveria abortar")?;
    assert!(
        err_del_a5
            .to_string()
            .contains("diario_a5.somente_acrescimo")
    );

    Ok(())
}

// =========================================================================
// 10. Auditoria em `eventos.db` (zero segredos), sessões/lote, recuperação e ajudante
// =========================================================================

#[tokio::test]
async fn auditoria_eventos_db_zero_segredos_sessoes_e_ajudante() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let chave_a5 = chave_a5_teste()?;
    semear_conta(
        &repo,
        "admin@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("admin_aud"),
        Some(1000),
    )
    .await?;
    semear_conta(
        &repo,
        "user@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("user1"),
        Some(1001),
    )
    .await?;

    // Auditoria redige automaticamente senhas, tokens, segredos TOTP e chaves de backup.
    let _id_aud = repo
        .registrar_auditoria(&EntradaAuditoriaC3 {
            email: "admin@exemplo.invalid".to_owned(),
            via: "web".to_owned(),
            acao: "auth.login".to_owned(),
            alvo: "https://portal.invalid/redefinir#token=segredo_cru_123".to_owned(),
            detalhe: json!({
                "ip": "198.51.100.7",
                "senha": "MinhaSenhaSuperSecreta123!",
                "token_acesso": "tok_cru_vazamento",
                "totp_segredo": "JBSWY3DPEHPK3PXP",
                "chave_backup": "CHAVE-MESTRA-BACKUP-999",
                "uri_extra": "otpauth://totp/Nucleo:admin?secret=ABC",
                "hash_extra": HASH_SENHA_1,
            }),
            em: BASE_TS,
        })
        .await?;

    let linhas = repo.listar_auditoria(10).await?;
    assert_eq!(linhas.len(), 1);
    let reg = &linhas[0];
    assert_eq!(reg.em, BASE_TS * 1_000);
    assert_eq!(reg.alvo, "[REDACTED]");
    assert!(!reg.detalhe.contains("MinhaSenhaSuperSecreta123!"));
    assert!(!reg.detalhe.contains("tok_cru_vazamento"));
    assert!(!reg.detalhe.contains("JBSWY3DPEHPK3PXP"));
    assert!(!reg.detalhe.contains("CHAVE-MESTRA-BACKUP-999"));
    assert!(!reg.detalhe.contains("otpauth://"));
    assert!(!reg.detalhe.contains("$argon2id$"));
    assert!(reg.detalhe.contains("198.51.100.7"));

    // Trigger impede UPDATE na tabela `registro`.
    let pool_ev = repo.pool_eventos().ok_or("pool eventos ausente")?;
    let err_upd_reg = sqlx::query("UPDATE registro SET acao = 'adulterado' WHERE id = ?1")
        .bind(reg.id)
        .execute(pool_ev)
        .await
        .err()
        .ok_or("UPDATE em registro deveria falhar")?;
    assert!(
        err_upd_reg
            .to_string()
            .contains("auditoria.registro_somente_acrescimo")
    );

    // Publica evento no outbox transacional `nucleo.db::eventos_outbox` (`CM-2.4`), drena para
    // `eventos.db::eventos_consumo` e verifica contador O(1) `eventos_consumo_meta` + sanitização.
    let seq_ev = repo
        .publicar_evento_consumo(&NovoEventoConsumoC3 {
            sessao_id: String::new(),
            no_id: String::new(),
            area_id: String::new(),
            pessoa: "admin@exemplo.invalid".to_owned(),
            nome: "conta.seguranca_alterada".to_owned(),
            hora: "2026-12-03T03:00:00Z".to_owned(),
            envelope: json!({
                "acao": "senha",
                "senha_antiga": "NUNCA_GRAVAR",
            }),
            criado_em: BASE_TS,
        })
        .await?;
    assert_eq!(seq_ev, 1);
    let drenados = repo.drenar_eventos_outbox(50, BASE_TS + 1).await?;
    assert_eq!(drenados, 1);
    let total_linhas: i64 =
        sqlx::query_scalar("SELECT total_linhas FROM eventos_consumo_meta WHERE id = 1")
            .fetch_one(pool_ev)
            .await?;
    assert_eq!(total_linhas, 1);
    let env_gravado: String =
        sqlx::query_scalar("SELECT envelope_json FROM eventos_consumo WHERE seq_global = 1")
            .fetch_one(pool_ev)
            .await?;
    assert!(!env_gravado.contains("NUNCA_GRAVAR"));

    // Recuperação de senha com consumo CAS único sob concorrência + cascata + A5.
    let tok_rec = "tok_recuperacao_senha_com_mais_de_32_bytes_9876543210";
    repo.criar_token_recuperacao_senha(
        &TokenRecuperacaoSenha {
            id: "rec_001".to_owned(),
            pessoa: "user@exemplo.invalid".to_owned(),
            token_hash: sha256_hex(tok_rec.as_bytes()),
            origem: "email_proprio".to_owned(),
            ip_solicitante: "198.51.100.2".to_owned(),
            criado_em: BASE_TS,
            expira_em: BASE_TS + TTL_TOKEN_RECUPERACAO_SENHA_S,
            consumido_em: None,
            revogado_em: None,
        },
        None,
        true,
        BASE_TS,
    )
    .await?;

    let (rr1, rr2, rr3) = tokio::join!(
        repo.consumir_token_recuperacao_e_trocar_senha(
            tok_rec,
            HASH_SENHA_2,
            Some(&chave_a5),
            BASE_TS + 5
        ),
        repo.consumir_token_recuperacao_e_trocar_senha(
            tok_rec,
            HASH_SENHA_2,
            Some(&chave_a5),
            BASE_TS + 5
        ),
        repo.consumir_token_recuperacao_e_trocar_senha(
            tok_rec,
            HASH_SENHA_2,
            Some(&chave_a5),
            BASE_TS + 5
        ),
    );
    let rec_oks = [rr1.is_ok(), rr2.is_ok(), rr3.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(rec_oks, 1);

    // Aparelho lembrado: bloqueado para admin por padrão, permitido para membro (nunca em Nível 3).
    let err_trust_admin = repo
        .registrar_aparelho_confiavel(&ParametrosAparelhoLembrado {
            token_opaco: SegredoTexto::novo("mfa_trust_admin_token_com_mais_de_32_bytes_001"),
            pessoa: "admin@exemplo.invalid".to_owned(),
            papel: PapelContaS4::Administrador,
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
            ua_resumo: "Chrome".to_owned(),
            modo_cookie: ModoCookieWeb::ProducaoHttps,
            agora_s: BASE_TS + 10,
        })
        .await
        .err()
        .ok_or("admin não pode lembrar aparelho por padrão")?;
    assert_eq!(err_trust_admin.status, 403);

    let trust_user_tok = "mfa_trust_user_token_com_mais_de_32_bytes_0001";
    repo.registrar_aparelho_confiavel(&ParametrosAparelhoLembrado {
        token_opaco: SegredoTexto::novo(trust_user_tok),
        pessoa: "user@exemplo.invalid".to_owned(),
        papel: PapelContaS4::Usuario,
        versao_seguranca: 2,
        epoca_seguranca_global: 1,
        ua_resumo: "Chrome".to_owned(),
        modo_cookie: ModoCookieWeb::ProducaoHttps,
        agora_s: BASE_TS + 10,
    })
    .await?;
    repo.validar_aparelho_confiavel(
        trust_user_tok,
        "user@exemplo.invalid",
        FinalidadeMfaTrust::LoginWeb,
        BASE_TS + 20,
    )
    .await?;
    let err_trust_n3 = repo
        .validar_aparelho_confiavel(
            trust_user_tok,
            "user@exemplo.invalid",
            FinalidadeMfaTrust::AdminNivel3,
            BASE_TS + 20,
        )
        .await
        .err()
        .ok_or("aparelho lembrado jamais dispensa Nível 3")?;
    assert_eq!(err_trust_n3.status, 403);

    // Revogação em lote de dispositivos preserva sessão web (`C3-13.2`).
    let web_tok = "sessao_web_preservada_com_mais_de_32_bytes_abcdef";
    repo.criar_sessao_web(&ParametrosCriarSessaoWeb {
        id_opaco: SegredoTexto::novo(web_tok),
        pessoa: "user@exemplo.invalid".to_owned(),
        versao_seguranca: 2,
        epoca_seguranca_global: 1,
        ip_criacao: "198.51.100.3".to_owned(),
        ua_resumo: "Firefox".to_owned(),
        mfa_verificado_em: None,
        mfa_metodo: None,
        agora_s: BASE_TS + 30,
    })
    .await?;
    repo.criar_sessao_dispositivo(&NovoAparelhoDispositivo {
        aparelho_id: "dev_user_01".to_owned(),
        pessoa: "user@exemplo.invalid".to_owned(),
        nome: "Android".to_owned(),
        plataforma: "android".to_owned(),
        chave_publica: "pk_user_android_01".to_owned(),
        algoritmo_chave: "ed25519".to_owned(),
        escopo: EscopoAparelho::Operacao,
        versao_seguranca: 2,
        epoca_aparelhos: 1,
        epoca_seguranca_global: 1,
        ip: "198.51.100.3".to_owned(),
        agora_s: BASE_TS + 31,
    })
    .await?;
    let rev_aps = repo
        .revogar_todos_aparelhos_da_pessoa("user@exemplo.invalid", "perda", BASE_TS + 40)
        .await?;
    assert_eq!(rev_aps.nova_epoca_aparelhos, 2);
    assert_eq!(rev_aps.dispositivos_revogados, 1);
    assert!(
        repo.validar_e_tocar_sessao_web(web_tok, "198.51.100.3", BASE_TS + 110)
            .await
            .is_ok()
    );

    // Operação do Ajudante idempotente por `id_operacao`.
    let op = NovaOperacaoAjudante {
        id_operacao: "op_01J_idempotente_0001".to_owned(),
        origem_autorizacao: "nivel3_direto".to_owned(),
        convite_id: None,
        acao: "isolamento_conferir".to_owned(),
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_DESAFIO_N3_VALIDO.to_owned()),
        alvo: "host".to_owned(),
        parametros_sanitizados_json: r#"{"modo":"verificar"}"#.to_owned(),
        criado_em: BASE_TS + 50,
    };
    let (_, criada_1) = repo.registrar_operacao_ajudante(&op).await?;
    let (_, criada_2) = repo.registrar_operacao_ajudante(&op).await?;
    assert!(criada_1);
    assert!(!criada_2);

    // Pré-2FA: 5 falhas queimam atomicamente o desafio.
    let pre_id = "pre2fa_desafio_opaco_128bits_0123456789";
    repo.criar_desafio_pre_2fa_db(&NovoDesafioPre2faDb {
        id_opaco: pre_id.to_owned(),
        tipo: TipoDesafioPre2fa::Pre2faWeb,
        pessoa: Some("user@exemplo.invalid".to_owned()),
        origem_http: "https://portal.exemplo.invalid".to_owned(),
        ip_prefixo: "198.51.100.9".to_owned(),
        metodos: vec![MetodoPre2fa::Totp],
        agora_s: BASE_TS + 60,
    })
    .await?;
    for i in 1..=5 {
        let _ = repo
            .verificar_e_consumir_desafio_pre_2fa_db(
                pre_id,
                Some("user@exemplo.invalid"),
                "https://portal.exemplo.invalid",
                "198.51.100.9",
                false,
                BASE_TS + 60 + i,
            )
            .await;
    }
    let estado_pre: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(pre_id)
        .fetch_one(repo.pool_nucleo())
        .await?;
    assert_eq!(estado_pre, "queimado");

    // Edição de área por ETag otimista.
    repo.criar_area(
        &EntradaCriarArea {
            id: "ops".to_owned(),
            nome: "Operações".to_owned(),
            descricao: "Inicial".to_owned(),
            cor: CorArea::Verde,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("admin@exemplo.invalid"),
        "admin@exemplo.invalid",
        "etag-v1",
        BASE_TS + 70,
    )
    .await?;
    let editada = repo
        .editar_area_patch(
            "ops",
            &EntradaPatchArea {
                etag_base: "etag-v1".to_owned(),
                id_tentativa: None,
                raiz_rel_tentativa: None,
                nome: Some("Operações 24h".to_owned()),
                descricao: None,
                cor: Some(CorArea::Ciano),
                politica_acesso: None,
                cota_bytes: None,
            },
            "etag-v2",
            BASE_TS + 80,
        )
        .await?;
    assert_eq!(editada.nome, "Operações 24h");
    assert_eq!(editada.etag, "etag-v2");

    // Verificação final de integridade em ambos os bancos.
    let int_n = verificar_integridade_pool(repo.pool_nucleo()).await?;
    assert_eq!(int_n.integrity_check, "ok");
    assert_eq!(int_n.foreign_key_erros, 0);
    let int_e = verificar_integridade_pool(pool_ev).await?;
    assert_eq!(int_e.integrity_check, "ok");
    assert_eq!(int_e.foreign_key_erros, 0);

    Ok(())
}

// =========================================================================
// 11. Bootstrap `primeiro_admin`, conta provisória, rebaixamento `so_apps`,
//     política global 2FA e `Alterar2fa` (invalidação total sem novo segredo)
// =========================================================================

#[tokio::test]
async fn bootstrap_provisoria_so_apps_politica_2fa_e_a5_alterar_2fa_invalida_tudo() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    let chave_a5 = chave_a5_teste()?;

    // 1. Bootstrap primeiro_admin só funciona enquanto há 0 admins ativos.
    let tok_boot = "tok_bootstrap_primeiro_admin_com_mais_de_32_bytes_0123456";
    repo.criar_convite(&NovoConvitePersistir {
        id: "conv_boot_01".to_owned(),
        tipo: TipoConvite::PrimeiroAdmin,
        entrada: EntradaCriarConvite {
            email: "fundador@exemplo.invalid".to_owned(),
            nome_sugerido: "Fundador".to_owned(),
            papel: PapelContaS4::Administrador,
            escopo_acesso: EscopoAcesso::Completo,
            usuario_so_sugerido: Some("fundador".to_owned()),
            areas: vec![],
            apps: vec![],
            validade_horas: None,
            desafio_n3_hash: String::new(),
        },
        token_opaco: SegredoTexto::novo(tok_boot),
        desafio_n3_id: None,
        criado_por: "cli:bootstrap".to_owned(),
        agora_s: BASE_TS,
    })
    .await?;

    let aceito = repo
        .consumir_convite_e_ativar_conta(
            tok_boot,
            "fundador@exemplo.invalid",
            HASH_SENHA_1,
            BASE_TS + 10,
        )
        .await?;
    assert_eq!(aceito.conta.papel, PapelContaS4::Administrador);

    // 2º bootstrap deve ser recusado após existir admin ativo.
    let err_boot2 = repo
        .criar_convite(&NovoConvitePersistir {
            id: "conv_boot_02".to_owned(),
            tipo: TipoConvite::PrimeiroAdmin,
            entrada: EntradaCriarConvite {
                email: "segundo@exemplo.invalid".to_owned(),
                nome_sugerido: "Segundo".to_owned(),
                papel: PapelContaS4::Administrador,
                escopo_acesso: EscopoAcesso::Completo,
                usuario_so_sugerido: None,
                areas: vec![],
                apps: vec![],
                validade_horas: None,
                desafio_n3_hash: String::new(),
            },
            token_opaco: SegredoTexto::novo("tok_bootstrap_segundo_com_mais_de_32_bytes_000000"),
            desafio_n3_id: None,
            criado_por: "cli:bootstrap".to_owned(),
            agora_s: BASE_TS + 20,
        })
        .await
        .err()
        .ok_or("2º bootstrap deveria ser recusado")?;
    assert_eq!(err_boot2.status, 409);

    // 2. Conta provisória (C3-40.5): edita e-mail e ativa no lugar preservando vínculo de área.
    repo.criar_area(
        &EntradaCriarArea {
            id: "geral".to_owned(),
            nome: "Geral".to_owned(),
            descricao: "Área geral".to_owned(),
            cor: CorArea::Neutro,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("fundador@exemplo.invalid"),
        "fundador@exemplo.invalid",
        "e-geral",
        BASE_TS + 25,
    )
    .await?;
    repo.criar_conta(&NovaContaC3 {
        pessoa: "prov_carla".to_owned(),
        email: "prov_carla@local.invalid".to_owned(),
        nome: "Carla".to_owned(),
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::ConvitePendente,
        origem_auth: "local".to_owned(),
        senha_hash: None,
        usuario_so: Some("carla".to_owned()),
        uid_so: Some(1030),
        area_ativa_id: Some("geral".to_owned()),
        agora_s: BASE_TS + 26,
    })
    .await?;
    repo.definir_membro_area(
        "geral",
        "prov_carla",
        PapelArea::Operador,
        "fundador@exemplo.invalid",
        BASE_TS + 27,
    )
    .await?;

    let editada = repo
        .editar_email_conta_provisoria("prov_carla", "carla@exemplo.invalid", BASE_TS + 28)
        .await?;
    assert_eq!(editada.email, "carla@exemplo.invalid");

    // E-mail de conta ativa é imutável (409 conta.email_imutavel).
    let err_imut = repo
        .editar_email_conta_provisoria(
            "fundador@exemplo.invalid",
            "novo-fundador@exemplo.invalid",
            BASE_TS + 29,
        )
        .await
        .err()
        .ok_or("e-mail de conta ativa deve ser imutável")?;
    assert_eq!(err_imut.status, 409);
    assert_eq!(err_imut.codigo, "conta.email_imutavel");

    let tok_carla = "tok_convite_carla_provisoria_com_mais_de_32_bytes_abc";
    repo.criar_convite(&NovoConvitePersistir {
        id: "conv_carla_01".to_owned(),
        tipo: TipoConvite::ConvitePessoa,
        entrada: EntradaCriarConvite {
            email: "carla@exemplo.invalid".to_owned(),
            nome_sugerido: "Carla Silva".to_owned(),
            papel: PapelContaS4::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
            usuario_so_sugerido: Some("carla".to_owned()),
            areas: vec![],
            apps: vec![],
            validade_horas: Some(24),
            desafio_n3_hash: HASH_DESAFIO_N3_VALIDO.to_owned(),
        },
        token_opaco: SegredoTexto::novo(tok_carla),
        desafio_n3_id: None,
        criado_por: "fundador@exemplo.invalid".to_owned(),
        agora_s: BASE_TS + 30,
    })
    .await?;
    let res_carla = repo
        .consumir_convite_e_ativar_conta(tok_carla, "qualquer", HASH_SENHA_1, BASE_TS + 35)
        .await?;
    assert!(res_carla.atualizou_conta_provisoria);
    assert_eq!(res_carla.conta.pessoa, "prov_carla");
    assert_eq!(repo.listar_areas_para_pessoa("prov_carla").await?.len(), 1);

    // 3. Rebaixamento completo -> so_apps limpa áreas/nós/usuario_so atomicamente.
    let rebaixada = repo
        .rebaixar_conta_para_so_apps("prov_carla", BASE_TS + 40)
        .await?;
    assert_eq!(rebaixada.escopo_acesso, EscopoAcesso::SoApps);
    assert!(rebaixada.usuario_so.is_none());
    assert!(rebaixada.area_ativa_id.is_none());
    let err_areas_so_apps = repo
        .listar_areas_para_pessoa("prov_carla")
        .await
        .err()
        .ok_or("so_apps não pode listar áreas")?;
    assert_eq!(err_areas_so_apps.status, 403);
    assert_eq!(err_areas_so_apps.codigo, "acesso.somente_apps");

    // 4. Política exigir_2fa_equipe exige 2FA próprio do admin e derruba contas sem 2FA.
    let err_pol = repo
        .atualizar_politica_2fa(
            "fundador@exemplo.invalid",
            &PoliticaDoisPassos {
                exigir_2fa_admin: true,
                exigir_2fa_equipe: true,
                permitir_lembrar_aparelho_admin: false,
            },
            BASE_TS + 50,
        )
        .await
        .err()
        .ok_or("admin sem 2FA não pode ligar exigir_2fa_equipe")?;
    assert_eq!(err_pol.status, 409);

    let seg_f_b32 = codificar_base32_rfc4648(&SEGREDO_TOTP_1);
    let enc_f = cifrar_segredo_totp(&cofre, "fundador@exemplo.invalid", &seg_f_b32)?;
    sqlx::query(
        "UPDATE auth_contas SET totp_segredo_enc = ?1, totp_ativo = 1 WHERE pessoa = 'fundador@exemplo.invalid'",
    )
    .bind(&enc_f)
    .execute(repo.pool_nucleo())
    .await?;

    let derrubadas = repo
        .atualizar_politica_2fa(
            "fundador@exemplo.invalid",
            &PoliticaDoisPassos {
                exigir_2fa_admin: true,
                exigir_2fa_equipe: true,
                permitir_lembrar_aparelho_admin: false,
            },
            BASE_TS + 60,
        )
        .await?;
    assert!(derrubadas.contains(&"prov_carla".to_owned()));

    // 5. Alterar2fa no Diário A5 sem novo segredo limpa/invalida o TOTP antigo (-> 401).
    let ent_alt = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::Alterar2fa,
                pessoa: "fundador@exemplo.invalid".to_owned(),
                alvo_id: "reset_2fa".to_owned(),
                nova_versao_seguranca: Some(5),
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: None,
                novo_totp_ativo: Some(false),
                criado_em: BASE_TS + 70,
            },
        )
        .await?;
    repo.aplicar_diario_a5_pos_restauracao(
        &AcaoPosRestauracao::ReaplicarEntradas {
            entradas: vec![ent_alt],
            ultimo_seq_verificado: 1,
        },
        BASE_TS + 75,
    )
    .await?;

    let cod_f = gerar_totp_c3(&seg_f_b32, BASE_TS + 90)?;
    let err_totp_inv = repo
        .verificar_e_consumir_totp(&cofre, "fundador@exemplo.invalid", &cod_f, BASE_TS + 90)
        .await
        .err()
        .ok_or("TOTP invalidado pelo A5 deveria devolver 401")?;
    assert_eq!(err_totp_inv.status, 401);

    Ok(())
}

// =========================================================================
// R2 #1: IDOR na revogação de tokens de dispositivo preserva terceiro
// =========================================================================

#[tokio::test]
async fn r2_1_idor_revogacao_tokens_dispositivo_preserva_terceiro() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let chave_a5 = chave_a5_teste()?;
    semear_conta(
        &repo,
        "alice@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("alice_r2"),
        Some(2001),
    )
    .await?;
    semear_conta(
        &repo,
        "bob@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("bob_r2"),
        Some(2002),
    )
    .await?;

    repo.criar_sessao_dispositivo(&NovoAparelhoDispositivo {
        aparelho_id: "dev_alice_1".to_owned(),
        pessoa: "alice@exemplo.invalid".to_owned(),
        nome: "Notebook Alice".to_owned(),
        plataforma: "desktop_linux".to_owned(),
        chave_publica: "pk_alice_dev_1".to_owned(),
        algoritmo_chave: "ed25519".to_owned(),
        escopo: EscopoAparelho::Operacao,
        versao_seguranca: 1,
        epoca_aparelhos: 1,
        epoca_seguranca_global: 1,
        ip: "198.51.100.11".to_owned(),
        agora_s: BASE_TS,
    })
    .await?;

    let at_hash = sha256_hex(b"at_alice_dev_1");
    let rt_hash = sha256_hex(b"rt_alice_dev_1");
    let av_hash = sha256_hex(b"av_alice_dev_1");
    sqlx::query(
        "INSERT INTO aparelhos_tokens_acesso (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
         VALUES (?1, 'dev_alice_1', 'fam_1', ?2, ?3)",
    )
    .bind(&at_hash)
    .bind(BASE_TS)
    .bind(BASE_TS + 900)
    .execute(repo.pool_nucleo())
    .await?;
    sqlx::query(
        "INSERT INTO aparelhos_tokens_refresh \
         (token_hash, familia_id, aparelho_id, criado_em, expira_em, teto_absoluto_em) \
         VALUES (?1, 'fam_1', 'dev_alice_1', ?2, ?3, ?4)",
    )
    .bind(&rt_hash)
    .bind(BASE_TS)
    .bind(BASE_TS + 3_600)
    .bind(BASE_TS + 86_400)
    .execute(repo.pool_nucleo())
    .await?;
    sqlx::query(
        "INSERT INTO aparelhos_tokens_avisos (token_hash, aparelho_id, criado_em, expira_em) \
         VALUES (?1, 'dev_alice_1', ?2, ?3)",
    )
    .bind(&av_hash)
    .bind(BASE_TS)
    .bind(BASE_TS + 3_600)
    .execute(repo.pool_nucleo())
    .await?;

    const CONSULTAS_TOKENS_ALICE: &[(&str, &str)] = &[
        (
            "aparelhos_tokens_acesso",
            "SELECT COUNT(*) FROM aparelhos_tokens_acesso WHERE aparelho_id = 'dev_alice_1' AND revogado_em IS NOT NULL",
        ),
        (
            "aparelhos_tokens_refresh",
            "SELECT COUNT(*) FROM aparelhos_tokens_refresh WHERE aparelho_id = 'dev_alice_1' AND revogado_em IS NOT NULL",
        ),
        (
            "aparelhos_tokens_avisos",
            "SELECT COUNT(*) FROM aparelhos_tokens_avisos WHERE aparelho_id = 'dev_alice_1' AND revogado_em IS NOT NULL",
        ),
    ];

    // Bob tenta revogar dispositivo da Alice -> false e TODOS os tokens de Alice ficam intactos.
    let rev_bob = repo
        .revogar_aparelho_dispositivo(
            "bob@exemplo.invalid",
            "dev_alice_1",
            "tentativa_idor",
            BASE_TS + 10,
        )
        .await?;
    assert!(!rev_bob);

    for (tabela, consulta) in CONSULTAS_TOKENS_ALICE {
        let revogados: i64 = sqlx::query_scalar(consulta)
            .fetch_one(repo.pool_nucleo())
            .await?;
        assert_eq!(revogados, 0, "IDOR não pode revogar {tabela} de terceiro");
    }

    // Reaplicação A5 com entrada de Bob referenciando `dev_alice_1` também mantém tokens de Alice intactos.
    let ent_bob = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::RevogarAparelho,
                pessoa: "bob@exemplo.invalid".to_owned(),
                alvo_id: "dev_alice_1".to_owned(),
                nova_versao_seguranca: None,
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: None,
                novo_totp_ativo: None,
                criado_em: BASE_TS + 15,
            },
        )
        .await?;
    repo.aplicar_diario_a5_pos_restauracao(
        &AcaoPosRestauracao::ReaplicarEntradas {
            entradas: vec![ent_bob],
            ultimo_seq_verificado: 1,
        },
        BASE_TS + 16,
    )
    .await?;
    for (tabela, consulta) in CONSULTAS_TOKENS_ALICE {
        let revogados: i64 = sqlx::query_scalar(consulta)
            .fetch_one(repo.pool_nucleo())
            .await?;
        assert_eq!(
            revogados, 0,
            "Diário A5 de terceiro não pode revogar {tabela}"
        );
    }

    // Alice (dona) revoga seu próprio aparelho -> true e revoga as 3 tabelas de token.
    let rev_alice = repo
        .revogar_aparelho_dispositivo(
            "alice@exemplo.invalid",
            "dev_alice_1",
            "perda",
            BASE_TS + 20,
        )
        .await?;
    assert!(rev_alice);
    for (tabela, consulta) in CONSULTAS_TOKENS_ALICE {
        let revogados: i64 = sqlx::query_scalar(consulta)
            .fetch_one(repo.pool_nucleo())
            .await?;
        assert_eq!(revogados, 1, "Dona deve revogar {tabela}");
    }

    Ok(())
}

// =========================================================================
// R2 #2: Pool `max_connections(1)` sem self-deadlock
// =========================================================================

#[tokio::test]
async fn r2_2_pool_max_connections_1_sem_self_deadlock() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c3_esquema_oficial.rs.
        return Ok(());
    }
    let dir = TempDir::new()?;
    let caminho = dir.path().join("single_conn.db");
    let opcoes = SqliteConnectOptions::new()
        .filename(&caminho)
        .create_if_missing(true)
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(opcoes)
        .await?;

    let repo = RepositorioC3::somente_nucleo(pool);
    repo.inicializar_esquemas().await?;
    repo.garantir_estado_instalacao("base", BASE_TS).await?;

    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_r2"),
        Some(2010),
    )
    .await?;
    semear_conta(
        &repo,
        "membro@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("membro_r2"),
        Some(2011),
    )
    .await?;

    repo.criar_area(
        &EntradaCriarArea {
            id: "pool1".to_owned(),
            nome: "Pool Um".to_owned(),
            descricao: "Teste pool 1".to_owned(),
            cor: CorArea::Azul,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("adm@exemplo.invalid"),
        "adm@exemplo.invalid",
        "etag-p1",
        BASE_TS,
    )
    .await?;
    repo.definir_membro_area(
        "pool1",
        "membro@exemplo.invalid",
        PapelArea::Operador,
        "adm@exemplo.invalid",
        BASE_TS + 1,
    )
    .await?;

    let tok = "mfa_trust_pool_1_sem_deadlock_com_mais_de_32_bytes";
    repo.registrar_aparelho_confiavel(&ParametrosAparelhoLembrado {
        token_opaco: SegredoTexto::novo(tok),
        pessoa: "membro@exemplo.invalid".to_owned(),
        papel: PapelContaS4::Usuario,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        ua_resumo: "Firefox".to_owned(),
        modo_cookie: ModoCookieWeb::ProducaoHttps,
        agora_s: BASE_TS + 2,
    })
    .await?;

    // Executa validar_aparelho_confiavel, obter_area_para_pessoa, listar_areas_para_pessoa e
    // trocar_area_ativa sob timeout curto em pool com max_connections(1): zero deadlock.
    tokio::time::timeout(
        Duration::from_secs(3),
        repo.validar_aparelho_confiavel(
            tok,
            "membro@exemplo.invalid",
            FinalidadeMfaTrust::LoginWeb,
            BASE_TS + 5,
        ),
    )
    .await
    .map_err(|_| "self-deadlock em validar_aparelho_confiavel com max_connections(1)")??;

    let area = tokio::time::timeout(
        Duration::from_secs(3),
        repo.obter_area_para_pessoa("membro@exemplo.invalid", "pool1"),
    )
    .await
    .map_err(|_| "self-deadlock em obter_area_para_pessoa com max_connections(1)")??;
    assert_eq!(area.id, "pool1");

    let listadas = tokio::time::timeout(
        Duration::from_secs(3),
        repo.listar_areas_para_pessoa("membro@exemplo.invalid"),
    )
    .await
    .map_err(|_| "self-deadlock em listar_areas_para_pessoa com max_connections(1)")??;
    assert_eq!(listadas.len(), 1);

    let ativa = tokio::time::timeout(
        Duration::from_secs(3),
        repo.trocar_area_ativa("membro@exemplo.invalid", "pool1", BASE_TS + 6),
    )
    .await
    .map_err(|_| "self-deadlock em trocar_area_ativa com max_connections(1)")??;
    assert_eq!(ativa, "pool1");

    Ok(())
}

// =========================================================================
// R2 #3: `politica_acesso = 'somente_admins'` bloqueia membro residual + TOCTOU
// =========================================================================

#[tokio::test]
async fn r2_3_somente_admins_bloqueia_membro_residual_e_conta_inativa() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_r2_3"),
        Some(2020),
    )
    .await?;
    semear_conta(
        &repo,
        "membro@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("membro_r2_3"),
        Some(2021),
    )
    .await?;

    repo.criar_area(
        &EntradaCriarArea {
            id: "sigilosa".to_owned(),
            nome: "Sigilosa".to_owned(),
            descricao: "Inicial lista".to_owned(),
            cor: CorArea::Roxo,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("adm@exemplo.invalid"),
        "adm@exemplo.invalid",
        "etag-sig-1",
        BASE_TS,
    )
    .await?;
    repo.definir_membro_area(
        "sigilosa",
        "membro@exemplo.invalid",
        PapelArea::Operador,
        "adm@exemplo.invalid",
        BASE_TS + 1,
    )
    .await?;

    // Antes do patch: membro enxerga, lista e troca para a área.
    assert_eq!(
        repo.obter_area_para_pessoa("membro@exemplo.invalid", "sigilosa")
            .await?
            .id,
        "sigilosa"
    );
    assert_eq!(
        repo.listar_areas_para_pessoa("membro@exemplo.invalid")
            .await?
            .len(),
        1
    );
    assert_eq!(
        repo.trocar_area_ativa("membro@exemplo.invalid", "sigilosa", BASE_TS + 2)
            .await?,
        "sigilosa"
    );

    // Patch altera política para SomenteAdmins mantendo registro residual em `areas_membros`.
    let editada = repo
        .editar_area_patch(
            "sigilosa",
            &EntradaPatchArea {
                etag_base: "etag-sig-1".to_owned(),
                id_tentativa: None,
                raiz_rel_tentativa: None,
                nome: None,
                descricao: None,
                cor: None,
                politica_acesso: Some(PoliticaAcessoArea::SomenteAdmins),
                cota_bytes: None,
            },
            "etag-sig-2",
            BASE_TS + 5,
        )
        .await?;
    assert_eq!(editada.politica_acesso, PoliticaAcessoArea::SomenteAdmins);

    let residuais: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM areas_membros WHERE area_id = 'sigilosa' AND pessoa = 'membro@exemplo.invalid'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(residuais, 1);

    // Membro residual não vê, não lista e não troca para a área.
    let err_obter = repo
        .obter_area_para_pessoa("membro@exemplo.invalid", "sigilosa")
        .await
        .err()
        .ok_or("membro residual não pode obter área somente_admins")?;
    assert_eq!(err_obter.status, 403);
    assert_eq!(err_obter.codigo, "area.acesso_negado");

    let listadas = repo
        .listar_areas_para_pessoa("membro@exemplo.invalid")
        .await?;
    assert!(listadas.is_empty());

    let err_trocar = repo
        .trocar_area_ativa("membro@exemplo.invalid", "sigilosa", BASE_TS + 6)
        .await
        .err()
        .ok_or("membro residual não pode trocar para área somente_admins")?;
    assert_eq!(err_trocar.status, 403);

    // Admin continua acessando normalmente.
    assert_eq!(
        repo.obter_area_para_pessoa("adm@exemplo.invalid", "sigilosa")
            .await?
            .id,
        "sigilosa"
    );

    // Conta suspensa não pode obter, listar nem trocar mesmo área `todos_membros`.
    repo.criar_area(
        &EntradaCriarArea {
            id: "aberta".to_owned(),
            nome: "Aberta".to_owned(),
            descricao: "Todos membros".to_owned(),
            cor: CorArea::Verde,
            politica_acesso: PoliticaAcessoArea::TodosMembros,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("adm@exemplo.invalid"),
        "adm@exemplo.invalid",
        "etag-ab-1",
        BASE_TS + 7,
    )
    .await?;
    repo.alterar_papel_ou_estado_conta(
        "adm@exemplo.invalid",
        "membro@exemplo.invalid",
        PapelContaS4::Usuario,
        EstadoConta::Suspensa,
        BASE_TS + 8,
    )
    .await?;

    assert_eq!(
        repo.obter_area_para_pessoa("membro@exemplo.invalid", "aberta")
            .await
            .err()
            .ok_or("conta suspensa deve falhar em obter_area_para_pessoa")?
            .status,
        401
    );
    assert_eq!(
        repo.listar_areas_para_pessoa("membro@exemplo.invalid")
            .await
            .err()
            .ok_or("conta suspensa deve falhar em listar_areas_para_pessoa")?
            .status,
        401
    );
    assert_eq!(
        repo.trocar_area_ativa("membro@exemplo.invalid", "aberta", BASE_TS + 9)
            .await
            .err()
            .ok_or("conta suspensa deve falhar em trocar_area_ativa")?
            .status,
        401
    );

    Ok(())
}

// =========================================================================
// R2 #4: Conta suspensa/OIDC bloqueada em recuperação e Passkey + cascata completa
// =========================================================================

#[tokio::test]
async fn r2_4_conta_suspensa_bloqueia_recuperacao_passkey_e_cascata_completa() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    let cfg = cfg_webauthn_teste();

    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_r2_4"),
        Some(2030),
    )
    .await?;
    semear_conta(
        &repo,
        "alvo@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("alvo_r2_4"),
        Some(2031),
    )
    .await?;
    semear_conta(
        &repo,
        "ativa@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("ativa_r2_4"),
        Some(2032),
    )
    .await?;
    repo.criar_conta(&NovaContaC3 {
        pessoa: "oidc@exemplo.invalid".to_owned(),
        email: "oidc@exemplo.invalid".to_owned(),
        nome: "Conta OIDC".to_owned(),
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        origem_auth: "oidc".to_owned(),
        senha_hash: None,
        usuario_so: Some("oidc_r2_4".to_owned()),
        uid_so: Some(2033),
        area_ativa_id: None,
        agora_s: BASE_TS,
    })
    .await?;

    // Registra Passkey de `alvo`.
    let reg_alvo = "wa_reg_alvo_r2_4_0123456789abcdef0123";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: reg_alvo,
        tipo: TipoDesafioWebAuthn::WebauthnRegistro,
        pessoa: Some("alvo@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS,
    })
    .await?;
    let enc_pk = cifrar_passkey_json(&cofre, "alvo@exemplo.invalid", r#"{"k":"alvo"}"#)?;
    repo.registrar_passkey(
        reg_alvo,
        &PasskeyRegistrada {
            id: "pky_alvo_r2_4".to_owned(),
            pessoa: "alvo@exemplo.invalid".to_owned(),
            credencial_id_b64: "credencial_alvo_r2_4_0123456789ab".to_owned(),
            apelido: "Chave Alvo".to_owned(),
            passkey_json_enc: enc_pk,
            aaguid: "00000000-0000-0000-0000-000000000044".to_owned(),
            sign_count: 1,
            suporta_uv: true,
            backup_eligivel: false,
            criado_em: BASE_TS,
            ultimo_uso_em: None,
            revogada_em: None,
        },
        BASE_TS + 1,
    )
    .await?;

    // Planta token de recuperação, desafio aberto e convite pendente para `alvo`.
    let tok_antes_susp = "tok_rec_alvo_antes_suspensao_com_32_bytes_minimo";
    repo.criar_token_recuperacao_senha(
        &TokenRecuperacaoSenha {
            id: "rec_alvo_1".to_owned(),
            pessoa: "alvo@exemplo.invalid".to_owned(),
            token_hash: sha256_hex(tok_antes_susp.as_bytes()),
            origem: "email_proprio".to_owned(),
            ip_solicitante: "198.51.100.4".to_owned(),
            criado_em: BASE_TS + 2,
            expira_em: BASE_TS + 2 + TTL_TOKEN_RECUPERACAO_SENHA_S,
            consumido_em: None,
            revogado_em: None,
        },
        None,
        false,
        BASE_TS + 2,
    )
    .await?;
    let des_aberto = "wa_login_alvo_antes_susp_0123456789ab";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: des_aberto,
        tipo: TipoDesafioWebAuthn::WebauthnLogin,
        pessoa: Some("alvo@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS + 3,
    })
    .await?;
    sqlx::query(
        "INSERT INTO auth_convites ( \
            id, tipo, email, nome_sugerido, papel, escopo_acesso, \
            token_hash, desafio_n3_hash, criado_por, criado_em, expira_em \
         ) VALUES ( \
            'conv_alvo_r2_4', 'convite_pessoa', 'alvo@exemplo.invalid', 'Alvo', \
            'usuario', 'completo', ?1, ?2, 'adm@exemplo.invalid', ?3, ?4 \
         )",
    )
    .bind(sha256_hex(b"tok_convite_alvo_r2_4"))
    .bind(HASH_DESAFIO_N3_VALIDO)
    .bind(BASE_TS + 3)
    .bind(BASE_TS + 3_603)
    .execute(repo.pool_nucleo())
    .await?;

    // Suspensão dispara cascata completa: revoga recuperação, cancela convite e queima desafio.
    repo.alterar_papel_ou_estado_conta(
        "adm@exemplo.invalid",
        "alvo@exemplo.invalid",
        PapelContaS4::Usuario,
        EstadoConta::Suspensa,
        BASE_TS + 10,
    )
    .await?;

    let rec_rev: Option<i64> = sqlx::query_scalar(
        "SELECT revogado_em FROM auth_recuperacao_senha WHERE id = 'rec_alvo_1'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert!(
        rec_rev.is_some(),
        "suspensão deve revogar auth_recuperacao_senha"
    );

    let conv_canc: Option<i64> =
        sqlx::query_scalar("SELECT cancelado_em FROM auth_convites WHERE id = 'conv_alvo_r2_4'")
            .fetch_one(repo.pool_nucleo())
            .await?;
    assert!(
        conv_canc.is_some(),
        "suspensão deve cancelar auth_convites pendente"
    );

    let des_est: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(des_aberto)
        .fetch_one(repo.pool_nucleo())
        .await?;
    assert_eq!(des_est, "queimado", "suspensão deve queimar auth_desafios");

    // Mesmo com token de recuperação e desafio novos/abertos no banco, conta suspensa é recusada.
    let tok_susp = "tok_rec_alvo_conta_suspensa_com_mais_de_32_bytes";
    repo.criar_token_recuperacao_senha(
        &TokenRecuperacaoSenha {
            id: "rec_alvo_2".to_owned(),
            pessoa: "alvo@exemplo.invalid".to_owned(),
            token_hash: sha256_hex(tok_susp.as_bytes()),
            origem: "link_admin".to_owned(),
            ip_solicitante: "198.51.100.4".to_owned(),
            criado_em: BASE_TS + 11,
            expira_em: BASE_TS + 11 + TTL_TOKEN_RECUPERACAO_SENHA_S,
            consumido_em: None,
            revogado_em: None,
        },
        None,
        false,
        BASE_TS + 11,
    )
    .await?;
    let err_rec_susp = repo
        .consumir_token_recuperacao_e_trocar_senha(tok_susp, HASH_SENHA_2, None, BASE_TS + 12)
        .await
        .err()
        .ok_or("conta suspensa não pode consumir token de recuperação")?;
    assert_eq!(err_rec_susp.status, 401);

    let des_susp = "wa_login_alvo_susp_0123456789abcdef01";
    repo.criar_desafio_webauthn_db(&NovoDesafioWebAuthnDb {
        id_opaco: des_susp,
        tipo: TipoDesafioWebAuthn::WebauthnLogin,
        pessoa: Some("alvo@exemplo.invalid"),
        origem_requisicao: &cfg.rp_origin,
        cfg: &cfg,
        estado_webauthn_enc: None,
        agora_s: BASE_TS + 12,
    })
    .await?;
    let err_pk_susp = repo
        .autenticar_passkey_webauthn(
            &cfg,
            &AssercaoWebAuthn {
                desafio_id: des_susp.to_owned(),
                origem_requisicao: cfg.rp_origin.clone(),
                rp_id_assercao: cfg.rp_id.clone(),
                origem_assercao: cfg.rp_origin.clone(),
                credencial_id_b64: "credencial_alvo_r2_4_0123456789ab".to_owned(),
                up: true,
                uv: true,
                sign_count: 2,
                assinatura_valida: true,
                acao_hash_no_challenge: None,
            },
            true,
            BASE_TS + 13,
        )
        .await
        .err()
        .ok_or("conta suspensa não pode autenticar com Passkey")?;
    assert_eq!(err_pk_susp.status, 401);

    // Conta OIDC ativa também não pode trocar senha via token de recuperação local.
    let tok_oidc = "tok_rec_oidc_bloqueado_com_mais_de_32_bytes_0001";
    repo.criar_token_recuperacao_senha(
        &TokenRecuperacaoSenha {
            id: "rec_oidc_1".to_owned(),
            pessoa: "oidc@exemplo.invalid".to_owned(),
            token_hash: sha256_hex(tok_oidc.as_bytes()),
            origem: "email_proprio".to_owned(),
            ip_solicitante: "198.51.100.5".to_owned(),
            criado_em: BASE_TS + 14,
            expira_em: BASE_TS + 14 + TTL_TOKEN_RECUPERACAO_SENHA_S,
            consumido_em: None,
            revogado_em: None,
        },
        None,
        false,
        BASE_TS + 14,
    )
    .await?;
    let err_rec_oidc = repo
        .consumir_token_recuperacao_e_trocar_senha(tok_oidc, HASH_SENHA_2, None, BASE_TS + 15)
        .await
        .err()
        .ok_or("conta OIDC não pode redefinir senha local")?;
    assert_eq!(err_rec_oidc.status, 401);

    // Consumo normal de token de recuperação revoga tokens irmãos pendentes da mesma pessoa.
    let tok_a = "tok_rec_irmao_a_com_mais_de_32_bytes_0123456789";
    let tok_b = "tok_rec_irmao_b_com_mais_de_32_bytes_0123456789";
    for (id, tok) in [("rec_ativa_a", tok_a), ("rec_ativa_b", tok_b)] {
        repo.criar_token_recuperacao_senha(
            &TokenRecuperacaoSenha {
                id: id.to_owned(),
                pessoa: "ativa@exemplo.invalid".to_owned(),
                token_hash: sha256_hex(tok.as_bytes()),
                origem: "email_proprio".to_owned(),
                ip_solicitante: "198.51.100.6".to_owned(),
                criado_em: BASE_TS + 20,
                expira_em: BASE_TS + 20 + TTL_TOKEN_RECUPERACAO_SENHA_S,
                consumido_em: None,
                revogado_em: None,
            },
            None,
            false,
            BASE_TS + 20,
        )
        .await?;
    }
    repo.consumir_token_recuperacao_e_trocar_senha(tok_a, HASH_SENHA_2, None, BASE_TS + 21)
        .await?;
    let err_irmao = repo
        .consumir_token_recuperacao_e_trocar_senha(tok_b, HASH_SENHA_1, None, BASE_TS + 22)
        .await
        .err()
        .ok_or("token irmão deveria ter sido revogado no consumo do primeiro")?;
    assert_eq!(err_irmao.status, 401);

    Ok(())
}

// =========================================================================
// R2 #5: Diário A5 `Alterar2fa` com `novo_totp_segredo_enc: Some(...)` revoga códigos antigos
// =========================================================================

#[tokio::test]
async fn r2_5_diario_a5_alterar_2fa_rotacao_totp_revoga_codigos_recuperacao_antigos() -> Res {
    let (dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    let chave_a5 = chave_a5_teste()?;

    semear_conta(
        &repo,
        "vitima2fa@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("vitima_r2_5"),
        Some(2040),
    )
    .await?;

    // Ativa TOTP v1 e salva lote de códigos de recuperação ANTES do snapshot.
    let seg_v1_b32 = codificar_base32_rfc4648(&SEGREDO_TOTP_1);
    let totp_v1_enc = cifrar_segredo_totp(&cofre, "vitima2fa@exemplo.invalid", &seg_v1_b32)?;
    sqlx::query(
        "UPDATE auth_contas SET totp_segredo_enc = ?1, totp_ativo = 1 WHERE pessoa = 'vitima2fa@exemplo.invalid'",
    )
    .bind(&totp_v1_enc)
    .execute(repo.pool_nucleo())
    .await?;
    let lote_antigo = gerar_lote_codigos_recuperacao(
        "vitima2fa@exemplo.invalid",
        "lote_pre_snap_01",
        8,
        &PEPPER_MESTRE,
        BASE_TS,
    )?;
    repo.salvar_lote_codigos_recuperacao("vitima2fa@exemplo.invalid", &lote_antigo, true, BASE_TS)
        .await?;
    let codigo_antigo = lote_antigo.codigos_exibir_uma_vez[0].expor().to_owned();

    // Tira snapshot via VACUUM INTO contendo o lote antigo ativo.
    let snap_path = dir.path().join("snap_r2_5.db");
    repo.criar_snapshot_vacuum_into(&snap_path).await?;

    // Rotação TOTP pós-snapshot (`Alterar2fa` com `novo_totp_segredo_enc: Some(v2)`).
    let seg_v2_b32 = codificar_base32_rfc4648(&SEGREDO_TOTP_2);
    let totp_v2_enc = cifrar_segredo_totp(&cofre, "vitima2fa@exemplo.invalid", &seg_v2_b32)?;
    let ent = repo
        .acrescentar_diario_a5(
            &chave_a5,
            &NovoEventoDiarioA5 {
                evento_tipo: EventoSegurancaA5::Alterar2fa,
                pessoa: "vitima2fa@exemplo.invalid".to_owned(),
                alvo_id: "rotacao_v2".to_owned(),
                nova_versao_seguranca: Some(2),
                nova_epoca_aparelhos: None,
                novo_papel: None,
                novo_escopo_acesso: None,
                novo_senha_hash: None,
                novo_totp_segredo_enc: Some(totp_v2_enc),
                novo_totp_ativo: Some(true),
                criado_em: BASE_TS + 100,
            },
        )
        .await?;

    // Restaura o snapshot e reaplica A5.
    let pool_rest = abrir_pool_sqlite_c3(&snap_path, 4).await?;
    let repo_rest = RepositorioC3::somente_nucleo(pool_rest);
    assert_eq!(
        repo_rest
            .listar_codigos_recuperacao_ativos("vitima2fa@exemplo.invalid")
            .await?
            .len(),
        8
    );

    repo_rest
        .aplicar_diario_a5_pos_restauracao(
            &AcaoPosRestauracao::ReaplicarEntradas {
                entradas: vec![ent],
                ultimo_seq_verificado: 1,
            },
            BASE_TS + 200,
        )
        .await?;

    // Todos os códigos antigos do snapshot foram revogados e qualquer uso retorna 401.
    assert!(
        repo_rest
            .listar_codigos_recuperacao_ativos("vitima2fa@exemplo.invalid")
            .await?
            .is_empty()
    );
    let err_cod = repo_rest
        .consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "vitima2fa@exemplo.invalid",
            &codigo_antigo,
            BASE_TS + 210,
        )
        .await
        .err()
        .ok_or("código de recuperação antigo do snapshot não pode ressuscitar após Alterar2fa")?;
    assert_eq!(err_cod.status, 401);

    Ok(())
}

// =========================================================================
// R2 #6: `VACUUM INTO` rejeita caminhos inválidos / symlink em pai, aplica `0600` e limpa em erro
// =========================================================================

#[tokio::test]
async fn r2_6_vacuum_into_caminho_symlink_pai_modo_0600_e_limpeza_em_erro() -> Res {
    let (dir, repo) = abrir_repo_temp().await?;

    // Rejeita caminho vazio, relativo, `:memory:`, `file:` e com `..`.
    for invalido in [
        Path::new(""),
        Path::new("relativo.db"),
        Path::new(":memory:"),
        Path::new("file:/tmp/snapshot.db"),
    ] {
        let err = repo
            .criar_snapshot_vacuum_into(invalido)
            .await
            .err()
            .ok_or("caminho inválido deveria ser recusado")?;
        assert_eq!(err.status, 400);
        assert_eq!(err.codigo, "backup.destino_invalido");
    }
    let com_parent = dir.path().join("sub/../snap.db");
    let err_parent = repo
        .criar_snapshot_vacuum_into(&com_parent)
        .await
        .err()
        .ok_or("caminho com .. deveria ser recusado")?;
    assert_eq!(err_parent.status, 400);
    assert_eq!(err_parent.codigo, "backup.destino_invalido");

    // Em Unix: recusa symlink em diretório pai e aplica permissão `0600` no snapshot válido.
    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let real_dir = dir.path().join("real_sub");
        fs::create_dir(&real_dir)?;
        let link_pai = dir.path().join("link_pai");
        symlink(&real_dir, &link_pai)?;

        let err_sym = repo
            .criar_snapshot_vacuum_into(&link_pai.join("escapou.db"))
            .await
            .err()
            .ok_or("symlink em diretório pai deveria ser recusado")?;
        assert_eq!(err_sym.status, 409);
        assert_eq!(err_sym.codigo, "backup.destino_symlink_proibido");
        assert!(!real_dir.join("escapou.db").exists());

        let valido = dir.path().join("valido_0600.db");
        let rel = repo.criar_snapshot_vacuum_into(&valido).await?;
        assert_eq!(rel.integrity_check, "ok");
        let modo = fs::metadata(&valido)?.permissions().mode() & 0o777;
        assert_eq!(modo, 0o600, "snapshot deve ser criado com modo 0600");
    }

    // Erro pós-criação (FK violada detectada após VACUUM INTO) não deixa arquivo parcial no disco.
    let origem_fk = dir.path().join("origem_fk_quebrada.db");
    let opcoes_fk = SqliteConnectOptions::new()
        .filename(&origem_fk)
        .create_if_missing(true)
        .foreign_keys(false);
    let pool_fk = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opcoes_fk)
        .await?;
    sqlx::raw_sql(DDL_NUCLEO_C3).execute(&pool_fk).await?;
    sqlx::query(
        "INSERT INTO auth_passkeys ( \
            id, pessoa, credencial_id_b64, apelido, passkey_json_enc, \
            aaguid, sign_count, suporta_uv, backup_eligivel, criado_em \
         ) VALUES ( \
            'pk_orfa_r2_6', 'fantasma@exemplo.invalid', 'cred_orfa_0123456789abcdef', \
            'Orfa', 'v2:payload', '', 0, 1, 0, ?1 \
         )",
    )
    .bind(BASE_TS)
    .execute(&pool_fk)
    .await?;
    let repo_fk = RepositorioC3::somente_nucleo(pool_fk);
    let destino_fk = dir.path().join("nao_pode_sobrar_fk.db");
    let err_fk = repo_fk
        .criar_snapshot_vacuum_into(&destino_fk)
        .await
        .err()
        .ok_or("snapshot com FK violada deveria falhar")?;
    assert_eq!(err_fk.status, 422);
    assert_eq!(err_fk.codigo, "backup.integridade_falhou");
    assert!(
        !destino_fk.exists(),
        "erro pós-criação (FK) não pode deixar arquivo parcial no disco"
    );

    // Erro pós-criação (banco incompleto falhando na contagem de tabelas) também limpa destino.
    let origem_vazio = dir.path().join("origem_incompleto.db");
    let pool_vazio = abrir_pool_sqlite_c3(&origem_vazio, 1).await?;
    let repo_vazio = RepositorioC3::somente_nucleo(pool_vazio);
    let destino_vazio = dir.path().join("nao_pode_sobrar_incompleto.db");
    let _err_inc = repo_vazio
        .criar_snapshot_vacuum_into(&destino_vazio)
        .await
        .err()
        .ok_or("snapshot de banco sem esquema C3 deveria falhar na contagem")?;
    assert!(
        !destino_vazio.exists(),
        "erro pós-criação (contagem) não pode deixar arquivo parcial no disco"
    );

    Ok(())
}

// =========================================================================
// R2 #7: Redação de auditoria (`access_key`, `Bearer `, `Basic `, `&token=`, `v2:`)
// =========================================================================

#[tokio::test]
async fn r2_7_auditoria_redige_access_key_bearer_basic_amp_token_e_v2() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    repo.registrar_auditoria(&EntradaAuditoriaC3 {
        email: "adm@exemplo.invalid".to_owned(),
        via: "web".to_owned(),
        acao: "backup.configurar".to_owned(),
        alvo: "https://portal.invalid/cb?a=1&token=segredo_query_amp".to_owned(),
        detalhe: json!({
            "access_key_id": "AKIA_SEG_TESTE_999",
            "cabecalho_bearer": "Bearer eyJhbGciOiJFZERTQSJ9.payload.sig",
            "cabecalho_basic": "Basic dXNlcjpzZW5oYQ==",
            "url_amp": "https://portal.invalid/x?a=1&token=vazamento_amp",
            "envelope_v2": "enc=v2:nonce_e_cifrado_secreto",
            "campo_limpo": "ok_sem_segredo",
        }),
        em: BASE_TS,
    })
    .await?;

    let linhas = repo.listar_auditoria(5).await?;
    assert_eq!(linhas.len(), 1);
    let reg = &linhas[0];
    assert_eq!(reg.alvo, "[REDACTED]");
    assert!(!reg.detalhe.contains("AKIA_SEG_TESTE_999"));
    assert!(!reg.detalhe.contains("eyJhbGciOiJFZERTQSJ9"));
    assert!(!reg.detalhe.contains("dXNlcjpzZW5oYQ=="));
    assert!(!reg.detalhe.contains("vazamento_amp"));
    assert!(!reg.detalhe.contains("v2:nonce_e_cifrado_secreto"));
    assert!(reg.detalhe.contains("ok_sem_segredo"));

    Ok(())
}

// =========================================================================
// R2 #8: Bloqueio SSRF `.arpa.` bare em `SmtpTls` e `R2`
// =========================================================================

#[tokio::test]
async fn r2_8_ssrf_bloqueia_arpa_bare_em_smtp_tls_e_endpoint_r2() -> Res {
    let cofre = cofre_teste()?;

    for host_bloqueado in ["arpa.", "arpa", "ARPA.", "1.0.0.127.in-addr.arpa."] {
        let smtp = ConfigEmailEnvioEntrada::SmtpTls {
            host: host_bloqueado.to_owned(),
            porta: 587,
            modo_tls: ModoTlsSmtp::StarttlsObrigatorio,
            usuario: "user@exemplo.invalid".to_owned(),
            senha: SegredoTexto::novo("senha_smtp_teste"),
            remetente: "noreply@exemplo.invalid".to_owned(),
        };
        let err_smtp = validar_config_email_envio(&smtp)
            .err()
            .ok_or("host .arpa./arpa deveria ser bloqueado em SmtpTls")?;
        assert_eq!(err_smtp.status, 400);
        assert_eq!(err_smtp.codigo, "email.ssrf_bloqueado");
    }

    for endpoint_bloqueado in [
        "https://arpa./",
        "https://arpa",
        "https://ARPA./",
        "https://1.0.0.127.in-addr.arpa./",
    ] {
        let r2 = ConfigBackupR2Entrada {
            endpoint_url: endpoint_bloqueado.to_owned(),
            bucket: "backups-nucleo".to_owned(),
            bucket_privado: true,
            prefixo: "nucleo/".to_owned(),
            access_key_id: SegredoTexto::novo("AKIA_TESTE"),
            secret_access_key: SegredoTexto::novo("SECRET_TESTE"),
            retencao: PoliticaRetencaoBackup::default(),
        };
        let err_r2 = preparar_config_backup_r2(&cofre, &r2, true)
            .err()
            .ok_or("endpoint R2 .arpa./arpa deveria ser bloqueado")?;
        assert_eq!(err_r2.status, 400);
        assert_eq!(err_r2.codigo, "backup.endpoint_ssrf_bloqueado");
    }

    Ok(())
}

// =========================================================================
// R3 #1: `CM-2.4` `eventos_outbox` intercalado com inserção direta -> 0 colisão / 0 descarte
// =========================================================================

#[tokio::test]
async fn r3_1_eventos_outbox_intercalado_drena_sem_colisao_nem_descarte() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let pool_ev = repo.pool_eventos().ok_or("pool eventos ausente")?;

    // Evento 1 via `publicar_evento_consumo` (sanitiza segredo e gera seq_global = 1 em nucleo.db).
    let s1 = repo
        .publicar_evento_consumo(&NovoEventoConsumoC3 {
            sessao_id: "sess_1".to_owned(),
            no_id: String::new(),
            area_id: "area_a".to_owned(),
            pessoa: "alice@exemplo.invalid".to_owned(),
            nome: "ev.c3.1".to_owned(),
            hora: "2026-12-03T06:00:01Z".to_owned(),
            envelope: json!({ "passo": 1, "senha": "VAZAMENTO_OUTBOX_PROIBIDO" }),
            criado_em: BASE_TS + 1,
        })
        .await?;
    assert_eq!(s1, 1);

    // Evento 2 via inserção direta em `nucleo.db::eventos_outbox` (ex.: outro subsistema do núcleo).
    let s2: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox ( \
            evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em \
         ) VALUES (101, 'sess_1', '', 'area_a', 'alice@exemplo.invalid', 'ev.direto.2', \
                   '2026-12-03T06:00:02Z', '{\"passo\":2}', ?1) \
         RETURNING seq_global",
    )
    .bind(BASE_TS + 2)
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(s2, 2);

    // Evento 3 novamente via `publicar_evento_consumo`.
    let s3 = repo
        .publicar_evento_consumo(&NovoEventoConsumoC3 {
            sessao_id: "sess_1".to_owned(),
            no_id: "no_1".to_owned(),
            area_id: "area_a".to_owned(),
            pessoa: "alice@exemplo.invalid".to_owned(),
            nome: "ev.c3.3".to_owned(),
            hora: "2026-12-03T06:00:03Z".to_owned(),
            envelope: json!({ "passo": 3 }),
            criado_em: BASE_TS + 3,
        })
        .await?;
    assert_eq!(s3, 3);

    // Evento 4 novamente via inserção direta em `eventos_outbox`.
    let s4: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox ( \
            evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em \
         ) VALUES (102, 'sess_1', 'no_1', 'area_a', 'alice@exemplo.invalid', 'ev.direto.4', \
                   '2026-12-03T06:00:04Z', '{\"passo\":4}', ?1) \
         RETURNING seq_global",
    )
    .bind(BASE_TS + 4)
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(s4, 4);

    // Antes de drenar: `eventos.db::eventos_consumo` está vazio (zero escrita direta fora do outbox).
    let antes_ev: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(pool_ev)
        .await?;
    assert_eq!(antes_ev, 0);

    // Drena em dois lotes + 3ª chamada idempotente (0 novos).
    let lote_1 = repo.drenar_eventos_outbox(2, BASE_TS + 10).await?;
    assert_eq!(lote_1, 2);
    let lote_2 = repo.drenar_eventos_outbox(10, BASE_TS + 11).await?;
    assert_eq!(lote_2, 2);
    let lote_3 = repo.drenar_eventos_outbox(10, BASE_TS + 12).await?;
    assert_eq!(lote_3, 0);

    // Todos os 4 eventos chegaram em `eventos.db::eventos_consumo` em ordem estrita sem colisão nem descarte.
    let seqs: Vec<i64> =
        sqlx::query_scalar("SELECT seq_global FROM eventos_consumo ORDER BY seq_global ASC")
            .fetch_all(pool_ev)
            .await?;
    assert_eq!(seqs, vec![1, 2, 3, 4]);

    let nomes: Vec<String> =
        sqlx::query_scalar("SELECT nome FROM eventos_consumo ORDER BY seq_global ASC")
            .fetch_all(pool_ev)
            .await?;
    assert_eq!(
        nomes,
        vec![
            "ev.c3.1".to_owned(),
            "ev.direto.2".to_owned(),
            "ev.c3.3".to_owned(),
            "ev.direto.4".to_owned(),
        ]
    );

    let pendentes_restantes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
            .fetch_one(repo.pool_nucleo())
            .await?;
    assert_eq!(pendentes_restantes, 0);

    let total_meta: i64 =
        sqlx::query_scalar("SELECT total_linhas FROM eventos_consumo_meta WHERE id = 1")
            .fetch_one(pool_ev)
            .await?;
    assert_eq!(total_meta, 4);
    let ultimo_ev_id: i64 =
        sqlx::query_scalar("SELECT ultimo_evento_id FROM eventos_consumo_meta WHERE id = 1")
            .fetch_one(pool_ev)
            .await?;
    assert_eq!(ultimo_ev_id, 102);

    // Segredo nunca foi gravado no outbox nem no consumo.
    let env_1: String =
        sqlx::query_scalar("SELECT envelope_json FROM eventos_consumo WHERE seq_global = 1")
            .fetch_one(pool_ev)
            .await?;
    assert!(!env_1.contains("VAZAMENTO_OUTBOX_PROIBIDO"));

    Ok(())
}

// =========================================================================
// R3 #2: Suspensão queima `aparelhos_pareamento_desafios` em estado `'comprometido'`
// =========================================================================

#[tokio::test]
async fn r3_2_suspensao_queima_desafio_pareamento_comprometido() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_r3_2"),
        Some(3001),
    )
    .await?;
    semear_conta(
        &repo,
        "alvo@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("alvo_r3_2"),
        Some(3002),
    )
    .await?;

    // Semeia desafios de pareamento nos 3 estados ativos/transitórios, incluindo `'comprometido'`.
    for (desafio_id, seg_label, indice, estado) in [
        (
            "par_desafio_aberto_0123456789abcdef",
            "seg_aberto",
            "A001",
            "aberto",
        ),
        (
            "par_desafio_comprometido_0123456789",
            "seg_comprometido",
            "B002",
            "comprometido",
        ),
        (
            "par_desafio_aguardando_0123456789ab",
            "seg_aguardando",
            "C003",
            "aguardando_confirmacao",
        ),
    ] {
        sqlx::query(
            "INSERT INTO aparelhos_pareamento_desafios ( \
                desafio_id, pessoa, segredo_hash, indice_publico, codigo_curto_hash, \
                estado, criado_em, expira_em \
             ) VALUES (?1, 'alvo@exemplo.invalid', ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(desafio_id)
        .bind(sha256_hex(seg_label.as_bytes()))
        .bind(indice)
        .bind(sha256_hex(indice.as_bytes()))
        .bind(estado)
        .bind(BASE_TS)
        .bind(BASE_TS + 120)
        .execute(repo.pool_nucleo())
        .await?;
    }

    // Suspender a conta deve queimar todos os 3, inclusive `'comprometido'`.
    repo.alterar_papel_ou_estado_conta(
        "adm@exemplo.invalid",
        "alvo@exemplo.invalid",
        PapelContaS4::Usuario,
        EstadoConta::Suspensa,
        BASE_TS + 10,
    )
    .await?;

    let nao_queimados: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM aparelhos_pareamento_desafios \
          WHERE pessoa = 'alvo@exemplo.invalid' AND estado != 'queimado'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(
        nao_queimados, 0,
        "todos os desafios (aberto, comprometido, aguardando_confirmacao) devem ser queimados"
    );

    let est_comp: String = sqlx::query_scalar(
        "SELECT estado FROM aparelhos_pareamento_desafios \
          WHERE desafio_id = 'par_desafio_comprometido_0123456789'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(est_comp, "queimado");

    Ok(())
}

// =========================================================================
// R3 #3: `consumir_codigo_recuperacao_cas` recusa conta suspensa e conta com TOTP inativo
// =========================================================================

#[tokio::test]
async fn r3_3_consumir_codigo_recuperacao_recusa_conta_suspensa_e_totp_inativo() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c3_esquema_oficial.rs.
        return Ok(());
    }
    let (_dir, repo) = abrir_repo_temp().await?;
    let cofre = cofre_teste()?;
    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_r3_3"),
        Some(3010),
    )
    .await?;
    semear_conta(
        &repo,
        "susp@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("susp_r3_3"),
        Some(3011),
    )
    .await?;
    semear_conta(
        &repo,
        "semtotp@exemplo.invalid",
        PapelContaS4::Usuario,
        EscopoAcesso::Completo,
        Some("semtotp_r3_3"),
        Some(3012),
    )
    .await?;

    // 1. Conta com TOTP ativo e códigos de recuperação válidos, posteriormente suspensa -> 401.
    let ini = repo
        .iniciar_totp_pendente(
            &cofre,
            "susp@exemplo.invalid",
            "Nucleo",
            &SEGREDO_TOTP_1,
            true,
            BASE_TS,
        )
        .await?;
    let cod_totp = gerar_totp_c3(ini.segredo_manual.expor(), BASE_TS + 30)?;
    let (_, lote_susp) = repo
        .confirmar_totp_pendente(
            &cofre,
            &ParametrosConfirmarTotpDb {
                pessoa: "susp@exemplo.invalid",
                codigo_totp: &cod_totp,
                lote_id: "lote_susp_r3_3",
                quantidade_codigos: 8,
                pepper_mestre: &PEPPER_MESTRE,
                preservar_sessao_hash: None,
                agora_s: BASE_TS + 30,
            },
        )
        .await?;
    let cod_rec_susp = lote_susp.codigos_exibir_uma_vez[0].expor().to_owned();

    repo.alterar_papel_ou_estado_conta(
        "adm@exemplo.invalid",
        "susp@exemplo.invalid",
        PapelContaS4::Usuario,
        EstadoConta::Suspensa,
        BASE_TS + 40,
    )
    .await?;

    let err_susp = repo
        .consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "susp@exemplo.invalid",
            &cod_rec_susp,
            BASE_TS + 45,
        )
        .await
        .err()
        .ok_or("conta suspensa não pode consumir código de recuperação")?;
    assert_eq!(err_susp.status, 401);

    let usados_susp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_codigos_recuperacao \
          WHERE pessoa = 'susp@exemplo.invalid' AND usado_em IS NOT NULL",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(usados_susp, 0);

    // 2. Conta ativa com `totp_ativo = 0` mas com códigos de recuperação residuais -> 401.
    let lote_sem = gerar_lote_codigos_recuperacao(
        "semtotp@exemplo.invalid",
        "lote_semtotp_r3",
        8,
        &PEPPER_MESTRE,
        BASE_TS + 50,
    )?;
    repo.salvar_lote_codigos_recuperacao("semtotp@exemplo.invalid", &lote_sem, true, BASE_TS + 50)
        .await?;
    let cod_rec_sem = lote_sem.codigos_exibir_uma_vez[0].expor().to_owned();

    let err_sem_totp = repo
        .consumir_codigo_recuperacao_cas(
            &PEPPER_MESTRE,
            "semtotp@exemplo.invalid",
            &cod_rec_sem,
            BASE_TS + 55,
        )
        .await
        .err()
        .ok_or("conta com totp_ativo = 0 não pode consumir código de recuperação")?;
    assert_eq!(err_sem_totp.status, 401);

    let usados_sem: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_codigos_recuperacao \
          WHERE pessoa = 'semtotp@exemplo.invalid' AND usado_em IS NOT NULL",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(usados_sem, 0);

    Ok(())
}

// =========================================================================
// Frente 23: Blindagem `sqlx-sqlite 0.8.6` (`GuardaTxImediata` + `.after_release`)
//            Poll-stepping + 60× `tokio::spawn + abort()` em `pool=1` com e sem `.after_release`
// =========================================================================

async fn exercitar_cancelamento_c3_pool_1(com_after_release: bool) -> Res {
    use sqlx::sqlite::SqliteJournalMode;
    use std::task::{Context, Waker};

    let dir = TempDir::new()?;
    let caminho_nucleo = dir.path().join("f23_nucleo.db");
    let caminho_eventos = dir.path().join("f23_eventos.db");

    let (pool_nucleo, pool_eventos) = if com_after_release {
        (
            abrir_pool_sqlite_c3(&caminho_nucleo, 1).await?,
            abrir_pool_sqlite_c3(&caminho_eventos, 1).await?,
        )
    } else {
        // Pool externo cru propositalmente SEM `.after_release` e com `max_connections = 1`.
        let opts_n = SqliteConnectOptions::new()
            .filename(&caminho_nucleo)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .pragma("recursive_triggers", "ON")
            .busy_timeout(Duration::from_secs(5));
        let opts_e = SqliteConnectOptions::new()
            .filename(&caminho_eventos)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .pragma("recursive_triggers", "ON")
            .busy_timeout(Duration::from_secs(5));
        (
            SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts_n)
                .await?,
            SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts_e)
                .await?,
        )
    };

    let repo = RepositorioC3::novo(pool_nucleo.clone(), pool_eventos.clone());
    repo.inicializar_esquemas().await?;
    repo.garantir_estado_instalacao("base", BASE_TS).await?;
    semear_conta(
        &repo,
        "adm@exemplo.invalid",
        PapelContaS4::Administrador,
        EscopoAcesso::Completo,
        Some("adm_f23"),
        Some(3901),
    )
    .await?;

    // 1. Poll-stepping determinístico sobre `tx_imediata_c3!` (`criar_desafio_confirmacao`) e
    //    `tx_imediata_desfecho_c3!` (`verificar_e_consumir_desafio_pre_2fa_db`) em `pool = 1`.
    for passo_limite in 1..=8usize {
        let id_step = format!("f23_step_desafio_0123456789abcdef_{passo_limite:02}");
        {
            let req_step = NovoDesafioConfirmacaoDb {
                id_opaco: &id_step,
                tipo: TipoDesafioConfirmacao::AdminNivel3,
                pessoa_titular: "adm@exemplo.invalid",
                acao_codigo: "subir.producao",
                resumo_canonico_json: r#"{"alvo":"prod","step":true}"#,
                ttl_s: 120,
                agora_s: BASE_TS + i64::try_from(passo_limite).unwrap_or(1),
            };
            let mut fut = Box::pin(repo.criar_desafio_confirmacao(&req_step));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            for _ in 0..passo_limite {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(fut);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;

        // A operação real imediatamente seguinte no mesmo `pool=1` DEVE passar sem erro.
        let id_ok = format!("f23_ok_desafio_0123456789abcdef_{passo_limite:02}");
        repo.criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id_ok,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm@exemplo.invalid",
            acao_codigo: "subir.producao",
            resumo_canonico_json: r#"{"alvo":"prod","ok":true}"#,
            ttl_s: 120,
            agora_s: BASE_TS + 100 + i64::try_from(passo_limite).unwrap_or(1),
        })
        .await?;

        // Exercita também `tx_imediata_desfecho_c3!` com cancelamento mid-poll.
        let pre_id = format!("f23_pre2fa_opaco_0123456789abcdef_{passo_limite:02}");
        repo.criar_desafio_pre_2fa_db(&NovoDesafioPre2faDb {
            id_opaco: pre_id.clone(),
            tipo: TipoDesafioPre2fa::Pre2faWeb,
            pessoa: Some("adm@exemplo.invalid".to_owned()),
            origem_http: "https://portal.exemplo.invalid".to_owned(),
            ip_prefixo: "198.51.100.10".to_owned(),
            metodos: vec![MetodoPre2fa::Totp],
            agora_s: BASE_TS + 200 + i64::try_from(passo_limite).unwrap_or(1),
        })
        .await?;
        {
            let mut fut_pre = Box::pin(repo.verificar_e_consumir_desafio_pre_2fa_db(
                &pre_id,
                Some("adm@exemplo.invalid"),
                "https://portal.exemplo.invalid",
                "198.51.100.10",
                false,
                BASE_TS + 210 + i64::try_from(passo_limite).unwrap_or(1),
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            for _ in 0..passo_limite {
                if fut_pre.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(fut_pre);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;

        let _ = repo
            .registrar_origem_acesso(
                "adm@exemplo.invalid",
                &format!("198.51.100.{passo_limite}"),
                "Chrome",
                Some("BR"),
                BASE_TS + 300 + i64::try_from(passo_limite).unwrap_or(1),
            )
            .await?;
    }

    // 2. Rajada de 60× `tokio::spawn + abort()` sobre escritas do `RepositorioC3` em `pool = 1`.
    for rodada in 0..60i64 {
        let repo_abort = repo.clone();
        let handle = tokio::spawn(async move {
            let id_abort = format!("f23_abort_desafio_0123456789abc_{rodada:03}");
            let _ = repo_abort
                .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
                    id_opaco: &id_abort,
                    tipo: TipoDesafioConfirmacao::AdminNivel3,
                    pessoa_titular: "adm@exemplo.invalid",
                    acao_codigo: "subir.producao",
                    resumo_canonico_json: r#"{"alvo":"prod","abort":true}"#,
                    ttl_s: 120,
                    agora_s: BASE_TS + 500 + rodada,
                })
                .await;
        });
        tokio::time::sleep(Duration::from_micros(
            50 + u64::try_from(rodada % 7).unwrap_or(0) * 120,
        ))
        .await;
        handle.abort();
        let _ = handle.await;

        // Confirma escrita real imediatamente após cada `abort()` (zero `database is locked` / `non-zero transaction depth`).
        let id_pos = format!("f23_pos_abort_des_0123456789abc_{rodada:03}");
        repo.criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id_pos,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm@exemplo.invalid",
            acao_codigo: "subir.producao",
            resumo_canonico_json: r#"{"alvo":"prod","pos":true}"#,
            ttl_s: 120,
            agora_s: BASE_TS + 700 + rodada,
        })
        .await?;
    }

    // 3. Sonda direta do `.after_release` quando aberto por `abrir_pool_sqlite_c3`.
    if com_after_release {
        let mut conn_suja = pool_nucleo.acquire().await?;
        let mut entrou_em_tx = false;
        for passo_limite in 1..=8usize {
            let mut fut = Box::pin(sqlx::Connection::begin_with(
                &mut *conn_suja,
                "BEGIN IMMEDIATE",
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            for _ in 0..passo_limite {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(fut);
            if sqlx::Connection::is_in_transaction(&*conn_suja) {
                entrou_em_tx = true;
                break;
            }
        }
        assert!(
            entrou_em_tx,
            "sonda direta deve reproduzir conexão em transação antes de testar .after_release"
        );
        // Devolve ao pool de `abrir_pool_sqlite_c3`: `.after_release` DEVE descartá-la!
        drop(conn_suja);
        tokio::time::sleep(Duration::from_millis(10)).await;

        let conn_limpa = pool_nucleo.acquire().await?;
        assert!(
            !sqlx::Connection::is_in_transaction(&*conn_limpa),
            ".after_release em abrir_pool_sqlite_c3 deve descartar conexão devolvida em transação"
        );
        drop(conn_limpa);
    }

    // 4. Confirma conexão final limpa, PRAGMAs ativos e integridade SQLite completa.
    let conn_final = pool_nucleo.acquire().await?;
    assert!(
        !sqlx::Connection::is_in_transaction(&*conn_final),
        "única conexão do pool=1 (after_release={com_after_release}) não pode ficar em transação"
    );
    drop(conn_final);

    let rel = verificar_integridade_pool(&pool_nucleo).await?;
    assert_eq!(rel.integrity_check, "ok");
    assert_eq!(rel.foreign_key_erros, 0);
    assert!(rel.foreign_keys_ativo);
    assert!(rel.recursive_triggers_ativo);

    pool_nucleo.close().await;
    pool_eventos.close().await;
    Ok(())
}

#[tokio::test]
async fn f23_c3_tx_imediata_raii_pool_1_com_e_sem_after_release_poll_step_e_60_aborts() -> Res {
    exercitar_cancelamento_c3_pool_1(true).await?;
    exercitar_cancelamento_c3_pool_1(false).await?;
    Ok(())
}

// =========================================================================
// A4/A4b: CAS de membros DENTRO da transação (`substituir_membros_area_cas`)
// =========================================================================

async fn membros_gravados(repo: &RepositorioC3, area: &str) -> Res<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT pessoa, papel_area FROM areas_membros WHERE area_id = ?1 ORDER BY pessoa",
    )
    .bind(area)
    .fetch_all(repo.pool_nucleo())
    .await?)
}

/// Pedido de membros da área `cas-a4` sem nada a gravar; cada passo põe o que muda.
fn pedido_a4(etag: Option<&str>) -> SubstituirMembrosArea<'_> {
    SubstituirMembrosArea {
        area_id: "cas-a4",
        etag_esperada: etag,
        definir: &[],
        tirar: &[],
        adicionado_por: "adm-a4@exemplo.invalid",
        agora_s: BASE_TS + 1,
    }
}

/// Determinístico, sem corrida: a etag velha chega à transação (o CAS antecipado do `servico`
/// não roda aqui) e a recusa vem de dentro do `BEGIN IMMEDIATE`: `409 area.conflito_versao` com
/// `etag_atual`, nada gravado (nem o `definir` nem o `tirar`), lista intacta. Sem etag, a remoção
/// pontual passa.
#[tokio::test]
async fn a4_cas_membros_dentro_da_transacao_recusa_etag_velha_sem_gravar() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    for (p, papel) in [
        ("adm-a4@exemplo.invalid", PapelContaS4::Administrador),
        ("ana-a4@exemplo.invalid", PapelContaS4::Usuario),
        ("bob-a4@exemplo.invalid", PapelContaS4::Usuario),
    ] {
        semear_conta(&repo, p, papel, EscopoAcesso::Completo, None, None).await?;
    }
    repo.criar_area(
        &EntradaCriarArea {
            id: "cas-a4".to_owned(),
            nome: "CAS A4".to_owned(),
            descricao: String::new(),
            cor: CorArea::Azul,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Vazia,
            membros: vec![],
            cota_bytes: None,
        },
        Some("adm-a4@exemplo.invalid"),
        "adm-a4@exemplo.invalid",
        "etag-cas-a4-1",
        BASE_TS,
    )
    .await?;

    // Estado de partida: ana operadora. A etag lida aqui é a que vai ficar velha.
    let ana = [("ana-a4@exemplo.invalid".to_owned(), PapelArea::Operador)];
    let g0 = repo
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            definir: &ana,
            ..pedido_a4(None)
        })
        .await?;
    let e0 = g0.etag.as_str();

    // Outra gravação com a etag certa: bob entra, a etag gira.
    let bob = [(
        "bob-a4@exemplo.invalid".to_owned(),
        PapelArea::SomenteLeitura,
    )];
    let g1 = repo
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            definir: &bob,
            ..pedido_a4(Some(e0))
        })
        .await?;
    assert_ne!(g1.etag, g0.etag, "a etag gira quando a lista muda");
    let lista1 = membros_gravados(&repo, "cas-a4").await?;
    assert!(lista1.iter().any(|(p, _)| p == "bob-a4@exemplo.invalid"));
    assert!(lista1.iter().any(|(p, _)| p == "ana-a4@exemplo.invalid"));
    assert_eq!(
        g1.membros
            .iter()
            .map(|(p, papel, _)| (p.clone(), papel.clone()))
            .collect::<Vec<_>>(),
        lista1,
        "a lista devolvida é a gravada"
    );

    // Etag velha direto na transação: 409 tipado, nada gravado.
    let adm = [(
        "adm-a4@exemplo.invalid".to_owned(),
        PapelArea::Administrador,
    )];
    let tirar = [
        "ana-a4@exemplo.invalid".to_owned(),
        "bob-a4@exemplo.invalid".to_owned(),
    ];
    let err = repo
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            definir: &adm,
            tirar: &tirar,
            ..pedido_a4(Some(e0))
        })
        .await
        .err()
        .ok_or("etag velha tinha de dar 409")?;
    assert_eq!(err.status, 409);
    assert_eq!(err.codigo, "area.conflito_versao");
    assert_eq!(
        err.detalhes.as_deref(),
        Some(&json!({ "etag_atual": g1.etag })),
    );
    assert_eq!(
        membros_gravados(&repo, "cas-a4").await?,
        lista1,
        "409 de dentro da transação: lista intacta"
    );

    // Sem etag (o DELETE de um membro sem `etag_base`): remoção pontual, atômica, só de bob.
    let so_bob = ["bob-a4@exemplo.invalid".to_owned()];
    let g2 = repo
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            tirar: &so_bob,
            ..pedido_a4(None)
        })
        .await?;
    let lista2 = membros_gravados(&repo, "cas-a4").await?;
    assert!(!lista2.iter().any(|(p, _)| p == "bob-a4@exemplo.invalid"));
    assert!(lista2.iter().any(|(p, _)| p == "ana-a4@exemplo.invalid"));
    assert_ne!(g2.etag, g1.etag);
    Ok(())
}

#[tokio::test]
async fn bf05_editar_ficha_pessoa_atomica_sem_gravacao_parcial() -> Res {
    let (_dir, repo) = abrir_repo_temp().await?;
    let apps_v1 = vec![("app-a".to_owned(), "leitura".to_owned())];

    repo.criar_conta(&NovaContaC3 {
        pessoa: "adm@exemplo.invalid".to_owned(),
        email: "adm@exemplo.invalid".to_owned(),
        nome: "Admin".to_owned(),
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        origem_auth: "local".to_owned(),
        senha_hash: Some(HASH_SENHA_1.to_owned()),
        usuario_so: Some("adm".to_owned()),
        uid_so: Some(1001),
        area_ativa_id: None,
        agora_s: BASE_TS,
    })
    .await?;
    repo.criar_conta(&NovaContaC3 {
        pessoa: "prov@exemplo.invalid".to_owned(),
        email: "prov@exemplo.invalid".to_owned(),
        nome: "Provisório".to_owned(),
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::ConvitePendente,
        origem_auth: "local".to_owned(),
        senha_hash: None,
        usuario_so: Some("prov".to_owned()),
        uid_so: Some(1002),
        area_ativa_id: None,
        agora_s: BASE_TS,
    })
    .await?;
    repo.definir_acesso_app(
        "adm@exemplo.invalid",
        "app-a",
        "leitura",
        "adm@exemplo.invalid",
        BASE_TS,
    )
    .await?;

    // Tentativa de auto-rebaixamento (ou último admin) combinada com nome e apps:
    // falha fechada sem gravar nome nem apps.
    let erro_auto = repo
        .editar_ficha_pessoa(
            "adm@exemplo.invalid",
            "adm@exemplo.invalid",
            None,
            Some("Admin Mudado"),
            Some(PapelContaS4::Usuario),
            Some(&[("app-b".to_owned(), "operador".to_owned())]),
            BASE_TS + 10,
        )
        .await
        .err()
        .ok_or("auto-rebaixamento deveria falhar")?;
    assert_eq!(erro_auto.status, 409);

    let adm_apos = repo
        .obter_conta("adm@exemplo.invalid")
        .await?
        .ok_or("admin sumiu")?;
    assert_eq!(adm_apos.nome, "Admin");
    assert_eq!(adm_apos.papel, PapelContaS4::Administrador);
    let apps_adm = repo.listar_apps_autorizados("adm@exemplo.invalid").await?;
    assert_eq!(apps_adm.len(), 1);
    assert_eq!(apps_adm[0].app_slug, "app-a");

    // Pré-validação antes de Nível 3 bloqueia auto-alteração e último admin.
    let err_pre = repo
        .prevalidar_edicao_ficha_pessoa(
            "adm@exemplo.invalid",
            "adm@exemplo.invalid",
            None,
            Some(PapelContaS4::Usuario),
        )
        .await
        .err()
        .ok_or("prevalidar deveria bloquear")?;
    assert_eq!(err_pre.status, 409);

    // Edição combinada válida em conta provisória altera tudo numa única transação.
    let (prov_editado, papel_mudou, revogados) = repo
        .editar_ficha_pessoa(
            "adm@exemplo.invalid",
            "prov@exemplo.invalid",
            Some("novo-prov@exemplo.invalid"),
            Some("Provisório Editado"),
            Some(PapelContaS4::Administrador),
            Some(&apps_v1),
            BASE_TS + 20,
        )
        .await?;
    assert!(papel_mudou);
    assert!(revogados.is_empty());
    assert_eq!(prov_editado.email, "novo-prov@exemplo.invalid");
    assert_eq!(prov_editado.nome, "Provisório Editado");
    assert_eq!(prov_editado.papel, PapelContaS4::Administrador);
    let apps_prov = repo.listar_apps_autorizados("prov@exemplo.invalid").await?;
    assert_eq!(apps_prov.len(), 1);
    assert_eq!(apps_prov[0].app_slug, "app-a");
    Ok(())
}
