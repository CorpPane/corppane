#![forbid(unsafe_code)]

//! Testes SQLite reais (`tempfile` + `SqlitePool`, `WAL`, `PRAGMA foreign_keys = ON`,
//! `PRAGMA integrity_check == "ok"`, `PRAGMA foreign_key_check` vazio, idempotência `2x`),
//! provas de concorrência paralela (`tokio::join!`) de CAS atômico sem TOCTOU, fechamento
//! das 2 notas baixas da R2 e da janela deslizante em
//! `publicados_tentativas_senha`.

use std::error::Error;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    ConfigAppManual, CorpoRascunhoPonte, DecisaoPostMessage, DirecaoPostMessage, EntradaAtalhoApp,
    EstadoCartaoConfirmacao, MensagemPostMessage, RegistroCartoesConfirmacao,
    RequisicaoConfirmarExclusao, SuperficieIframe, TipoAtalhoApp, confirmar_exclusao_app,
    preparar_exclusao_app_com_desafio_n3, validar_post_message,
};
use nucleo_subir::c4::dominios_e_proxy::{
    ConfiguracaoDominiosHospedagem, TipoAlvoBilhete, validar_dominios_hospedagem,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, EscopoAparelho, ManifestoApp, McpApp, PapelBaseApp, RecursosApp,
    SaudeApp, TipoTransporteApp, TransporteApp, VisibilidadeAreas,
};
use nucleo_subir::c4::mcp_e_range::{
    ContextoEsperadoProvaHumana, EntradaMensagemHumana, OrigemEntradaMensagem,
    PREVIA_ESTADO_MAX_BYTES, TipoAtorMensagem, derivar_rotulo_previa_isolada, emitir_prova_humana,
};
use nucleo_subir::c4::publicados::{ItemSnapshotFoto, ModoPublicado, VisibilidadePublicado};
use nucleo_subir::c4::repositorio::{
    AlteracaoPublicado, ERRO_PUBLICADO_ETAG_CONFLITO, EntradaAppHospedado, EntradaConsumirBilhete,
    EntradaCriarPublicado, EntradaEmitirBilhete, EntradaHospedagemConfig,
    EntradaIniciarPublicacaoApp, EscopoRevogacaoSessoes, OrigemBilhete, RepositorioC4,
    abrir_pool_sqlite_c4, aplicar_esquema_eventos_c4, aplicar_esquema_nucleo_c4,
    verificar_integridade_sqlite,
};
use nucleo_subir::c4::{ErroC4, sha256_hex};
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const AGORA: i64 = 1_764_600_000;
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNDU2$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA";
const SEGREDO_APP_ENC: &str = "v2:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=";
const SEGREDO_PREVIA_BYTES: &[u8] = b"segredo-previa-isolada-32-bytes-0123456789";
const SEGREDO_HMAC_MCP: &[u8] = b"segredo-hmac-mcp-prova-humana-32-bytes-ok!";
const N3_PASSO_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const N3_PASSO_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct AmbienteC4 {
    _tmp: TempDir,
    repo: RepositorioC4,
}

/// `true` quando esta suíte roda incluída em `c4_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

async fn criar_ambiente(max_conexoes: u32) -> Res<AmbienteC4> {
    let tmp = TempDir::new()?;
    if sobre_esquema_oficial() {
        let conj = abrir_conjunto_bancos(tmp.path()).await?;
        let repo = RepositorioC4::abrir_sobre_esquema_oficial(
            conj.nucleo.pool.clone(),
            conj.eventos.pool.clone(),
        )
        .await?;
        return Ok(AmbienteC4 { _tmp: tmp, repo });
    }
    let nucleo = abrir_pool_sqlite_c4(&tmp.path().join("nucleo.db"), max_conexoes).await?;
    let eventos = abrir_pool_sqlite_c4(&tmp.path().join("eventos.db"), max_conexoes).await?;
    aplicar_esquema_nucleo_c4(&nucleo).await?;
    aplicar_esquema_eventos_c4(&eventos).await?;
    Ok(AmbienteC4 {
        _tmp: tmp,
        repo: RepositorioC4::novo(nucleo, eventos),
    })
}

async fn inserir_conta(pool: &SqlitePool, pessoa: &str, papel: &str, escopo: &str) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas ( \
             pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             versao_seguranca, epoca_aparelhos, criado_em, atualizado_em \
         ) VALUES (?1, ?1, ?2, ?3, ?4, 'ativa', 'local', ?5, 1, 1, ?6, ?6)",
    )
    .bind(pessoa)
    .bind(pessoa)
    .bind(papel)
    .bind(escopo)
    .bind(HASH_SENHA_TESTE)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_area(pool: &SqlitePool, area_id: &str, dono: &str) -> Res {
    sqlx::query(
        "INSERT INTO areas ( \
             id, nome, raiz_rel, arquivada, criado_em, atualizado_em, politica_acesso, dono_pessoa \
         ) VALUES (?1, ?2, ?3, 0, ?4, ?4, 'lista', ?5)",
    )
    .bind(area_id)
    .bind(format!("Área {area_id}"))
    .bind(format!("areas/{area_id}"))
    .bind(AGORA)
    .bind(dono)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_membro_area(pool: &SqlitePool, area_id: &str, pessoa: &str) -> Res {
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES (?1, ?2, 'operador', 'admin@exemplo.invalid', ?3)",
    )
    .bind(area_id)
    .bind(pessoa)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

fn manifesto_padrao(slug: &str, porta: u16, mcp_habilitado: bool) -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: slug.to_owned(),
        titulo: format!("App {slug}"),
        descricao: Some(format!("Descrição {slug}")),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::AreaOrigem,
        suporta_areas: false,
        acesso_padrao: AcessoPadraoApp::Area,
        papeis: vec![
            "administrador".to_owned(),
            "gestor".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(porta),
            socket_nome: None,
        },
        comandos: ComandosApp {
            preparar: None,
            iniciar: vec!["./servidor".to_owned()],
        },
        saude: SaudeApp {
            caminho: "/saude".to_owned(),
            timeout_inicial_s: 30,
            intervalo_s: 30,
        },
        rotas_publicas: vec![],
        websocket: true,
        palco_permitido: true,
        cartoes_prefixos: vec!["/cartoes/".to_owned()],
        coop_popups: false,
        cookies_proprios: vec![],
        pacotes_sistema: vec![],
        chaves: vec![],
        env_publico: Default::default(),
        recursos: RecursosApp::default(),
        tarefas_periodicas: vec![],
        mcp: if mcp_habilitado {
            Some(McpApp {
                habilitado: true,
                caminho: Some("/mcp".to_owned()),
                instrucoes_rel: Some("docs/instrucoes.md".to_owned()),
            })
        } else {
            None
        },
        dados_compartilhados_area: Some(true),
        roteador: None,
        privado: vec![],
    }
}

async fn configurar_hospedagem_padrao(repo: &RepositorioC4, previa_estado: bool) -> Res {
    repo.salvar_hospedagem_config(
        &EntradaHospedagemConfig {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
            modo_dev_loopback: false,
            bilhete_ttl_s: 45,
            previa_isolada_habilitada: true,
            previa_estado_habilitado: previa_estado,
            previa_segredo_enc: Some(SEGREDO_APP_ENC.to_owned()),
            etag: "cfg-v1".to_owned(),
            ator_pessoa: "admin@exemplo.invalid".to_owned(),
            mesmo_site_aceito: false,
            host_hospedagem: None,
        },
        AGORA,
    )
    .await?;
    Ok(())
}

async fn cadastrar_e_subir_app(
    repo: &RepositorioC4,
    slug: &str,
    porta: u16,
    area_id: &str,
    mcp_habilitado: bool,
) -> Res {
    let m = manifesto_padrao(slug, porta, mcp_habilitado);
    repo.registrar_ou_atualizar_app(
        &EntradaAppHospedado {
            manifesto: m.clone(),
            area_id: Some(area_id.to_owned()),
            pasta_rel: format!("apps/{slug}"),
            palco_liberado: true,
            segredo_hmac_enc: SEGREDO_APP_ENC.to_owned(),
            etag: format!("app-{slug}-1"),
        },
        AGORA,
    )
    .await?;
    let pub1 = repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: format!("pubapp_{slug}_1"),
                app_slug: slug.to_owned(),
                manifesto: m,
                chaves_faltantes: vec![],
                ajudante_op_id: Some(format!("op-{slug}-1")),
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA,
        )
        .await?;
    repo.concluir_publicacao_app(slug, &pub1.id, AGORA + 5)
        .await?;
    Ok(())
}

fn esperar_erro<T>(res: Result<T, ErroC4>) -> Res<ErroC4> {
    match res {
        Ok(_) => Err("esperado erro ErroC4, mas retornou Ok".into()),
        Err(e) => Ok(e),
    }
}

// ── 1. Idempotência 2x (standalone e sobre v49 completa), WAL, FK e integrity_check ─────────

#[tokio::test]
async fn c4_sqlite_esquema_idempotente_2x_standalone_e_sobre_v49() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c4_esquema_oficial.rs.
        return Ok(());
    }
    // (a) Standalone com aplicação 2x.
    let amb = criar_ambiente(4).await?;
    aplicar_esquema_nucleo_c4(amb.repo.nucleo()).await?;
    aplicar_esquema_eventos_c4(amb.repo.eventos()).await?;

    let modo_wal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(amb.repo.nucleo())
        .await?;
    assert_eq!(modo_wal.to_ascii_lowercase(), "wal");

    let fk_on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(amb.repo.nucleo())
        .await?;
    assert_eq!(fk_on, 1);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;

    let tabelas_esperadas = [
        "hospedagem_config",
        "apps_hospedados",
        "apps_publicacoes",
        "apps_despublicacao_confirmacoes",
        "apps_papeis_pessoa",
        "apps_atalhos",
        "apps_manuais",
        "apps_fixados_pessoa",
        "bilhetes_app",
        "apps_sessoes",
        "apps_rascunhos",
        "apps_mcp_vinculos",
        "apps_avisos_nonces",
        "publicados",
        "publicados_tentativas_senha",
        "arquivos_estado_previa",
        "apps_cartoes_confirmacao",
        "apps_mcp_provas_humanas",
        "eventos_outbox",
    ];
    for tabela in tabelas_esperadas {
        let existe: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tabela)
        .fetch_one(amb.repo.nucleo())
        .await?;
        assert_eq!(existe, 1, "tabela esperada ausente em nucleo.db: {tabela}");
    }

    for tabela_ev in ["registro", "eventos_consumo", "eventos_consumo_meta"] {
        let existe: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tabela_ev)
        .fetch_one(amb.repo.eventos())
        .await?;
        assert_eq!(
            existe, 1,
            "tabela esperada ausente em eventos.db: {tabela_ev}"
        );
    }

    // (b) Sobre banco completo migrado v49 (`nucleo_fundacao`) + v3 (`eventos.db`), 2x idempotente.
    let tmp_v49 = TempDir::new()?;
    let conj = abrir_conjunto_bancos(tmp_v49.path()).await?;
    assert_eq!(
        aplicar_esquema_nucleo_c4(&conj.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_nucleo_c4(&conj.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c4(&conj.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c4(&conj.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    verificar_integridade_sqlite(&conj.nucleo.pool).await?;
    verificar_integridade_sqlite(&conj.eventos.pool).await?;

    Ok(())
}

// ── 2. Apps, publicações, concorrência de publicação e rollback atômico ─────────────────────

#[tokio::test]
async fn c4_sqlite_publicacao_versoes_e_rollback_atomico() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    let m1 = manifesto_padrao("painel-vendas", 18101, false);
    amb.repo
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto: m1.clone(),
                area_id: Some("vendas".to_owned()),
                pasta_rel: "apps/painel-vendas".to_owned(),
                palco_liberado: true,
                segredo_hmac_enc: SEGREDO_APP_ENC.to_owned(),
                etag: "e1".to_owned(),
            },
            AGORA,
        )
        .await?;

    // Inicia v1; segunda tentativa simultânea deve falhar com 409 app.publicacao_em_curso.
    let pub1 = amb
        .repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pubapp_v1".to_owned(),
                app_slug: "painel-vendas".to_owned(),
                manifesto: m1.clone(),
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-1".to_owned()),
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA,
        )
        .await?;
    assert_eq!(pub1.versao_num, 1);
    assert_eq!(pub1.estado, "publicando");

    let err_dup = esperar_erro(
        amb.repo
            .iniciar_publicacao_app(
                &EntradaIniciarPublicacaoApp {
                    id: "pubapp_v1_dup".to_owned(),
                    app_slug: "painel-vendas".to_owned(),
                    manifesto: m1.clone(),
                    chaves_faltantes: vec![],
                    ajudante_op_id: None,
                    iniciado_por: "admin@exemplo.invalid".to_owned(),
                },
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err_dup.status, 409);
    assert_eq!(err_dup.codigo, "app.publicacao_em_curso");

    let ok1 = amb
        .repo
        .concluir_publicacao_app("painel-vendas", "pubapp_v1", AGORA + 4)
        .await?;
    assert_eq!(ok1.app.versao_ativa, 1);
    assert_eq!(ok1.app.estado, "no_ar");
    assert_eq!(ok1.versoes_mantidas, vec![1]);

    // v2 falha na sonda /saude -> rollback automático preserva versao_ativa = 1 e redige segredo.
    let pub2 = amb
        .repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pubapp_v2".to_owned(),
                app_slug: "painel-vendas".to_owned(),
                manifesto: m1.clone(),
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-2".to_owned()),
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA + 10,
        )
        .await?;
    assert_eq!(pub2.versao_num, 2);

    let mut redator = RedatorSegredos::novo();
    redator.registrar("STRIPE_SECRET", "sk_live_segredo_super_confidencial_999");
    let rb = amb
        .repo
        .reverter_publicacao_app(
            "painel-vendas",
            "pubapp_v2",
            "timeout /saude",
            "erro ao iniciar com chave sk_live_segredo_super_confidencial_999",
            &redator,
            AGORA + 15,
        )
        .await?;
    assert_eq!(rb.publicacao.estado, "rollback");
    assert_eq!(rb.versao_restaurada, Some(1));
    assert_eq!(rb.app.versao_ativa, 1);
    assert_eq!(rb.app.estado, "no_ar");
    assert!(
        !rb.publicacao
            .cauda_log_sanitizada
            .contains("sk_live_segredo_super_confidencial_999")
    );

    // Publica v3 com sucesso e executa rollback atômico explícito de v3 -> v1 preservando histórico.
    let pub3 = amb
        .repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pubapp_v3".to_owned(),
                app_slug: "painel-vendas".to_owned(),
                manifesto: m1,
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-3".to_owned()),
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA + 20,
        )
        .await?;
    assert_eq!(pub3.versao_num, 3);
    let ok3 = amb
        .repo
        .concluir_publicacao_app("painel-vendas", "pubapp_v3", AGORA + 25)
        .await?;
    assert_eq!(ok3.app.versao_ativa, 3);

    let app_voltou = amb
        .repo
        .alternar_versao_ativa_rollback(
            "painel-vendas",
            1,
            "regressao detectada na v3",
            "admin@exemplo.invalid",
            AGORA + 30,
        )
        .await?;
    assert_eq!(app_voltou.versao_ativa, 1);
    assert_eq!(app_voltou.estado, "no_ar");

    let historico = amb.repo.listar_publicacoes_app("painel-vendas", 10).await?;
    assert_eq!(historico.len(), 3);
    assert_eq!(historico[0].versao_num, 3);
    assert_eq!(historico[1].estado, "rollback");
    assert_eq!(historico[2].versao_num, 1);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;
    Ok(())
}

// ── 3. Permissões, `so_apps`, triggers de coerência, atalhos (teto 100), manuais e fixados ──

#[tokio::test]
async fn c4_sqlite_permissoes_so_apps_atalhos_manuais_e_fixados() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "externo@exemplo.invalid",
        "usuario",
        "so_apps",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "crm-app", 18201, "vendas", false).await?;
    cadastrar_e_subir_app(&amb.repo, "fin-app", 18202, "vendas", false).await?;

    // `so_apps` tem default-deny absoluto.
    let err_neg = esperar_erro(
        amb.repo
            .resolver_acesso_app_efetivo("crm-app", "externo@exemplo.invalid")
            .await,
    )?;
    assert_eq!(err_neg.status, 403);
    assert_eq!(err_neg.codigo, "acesso.somente_apps");

    // Concede acesso com papel customizado "gestor" para `so_apps` em `crm-app`.
    amb.repo
        .definir_acesso_app_pessoa(
            "crm-app",
            "externo@exemplo.invalid",
            PapelBaseApp::Operador,
            Some("gestor"),
            "admin@exemplo.invalid",
            AGORA,
        )
        .await?;
    let papel_ext = amb
        .repo
        .resolver_acesso_app_efetivo("crm-app", "externo@exemplo.invalid")
        .await?;
    assert_eq!(papel_ext, "gestor");

    // `so_apps` só pode fixar apps autorizados (`crm-app`), nunca `fin-app`.
    let err_fix_neg = esperar_erro(
        amb.repo
            .salvar_fixados_pessoa(
                "externo@exemplo.invalid",
                Some(EscopoAparelho::Operacao),
                &["crm-app".to_owned(), "fin-app".to_owned()],
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_fix_neg.status, 403);
    assert_eq!(err_fix_neg.codigo, "acesso.somente_apps");

    // Aparelho `leitura` bloqueado no PUT fixados.
    let err_leit = esperar_erro(
        amb.repo
            .salvar_fixados_pessoa(
                "externo@exemplo.invalid",
                Some(EscopoAparelho::Leitura),
                &["crm-app".to_owned()],
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_leit.status, 403);

    // Fixado válido para `so_apps`.
    let fix = amb
        .repo
        .salvar_fixados_pessoa(
            "externo@exemplo.invalid",
            Some(EscopoAparelho::Operacao),
            &["crm-app".to_owned()],
            AGORA,
        )
        .await?;
    assert_eq!(fix, vec!["crm-app".to_owned()]);
    assert_eq!(
        amb.repo
            .listar_fixados_pessoa("externo@exemplo.invalid")
            .await?,
        vec!["crm-app".to_owned()]
    );

    // App manual pode ser fixado junto com app hospedado e bloqueia colisão de porta.
    amb.repo
        .registrar_app_manual(
            &ConfigAppManual {
                slug: "grafana-local".to_owned(),
                titulo: "Grafana".to_owned(),
                descricao: "Observabilidade".to_owned(),
                upstream_url: "http://127.0.0.1:18250".to_owned(),
                strip_prefix: false,
                acesso_padrao: AcessoPadraoApp::TodosCompletos,
                possui_segredo_hmac: false,
                websocket_habilitado: false,
            },
            None,
            AGORA,
        )
        .await?;
    let fix_membro = amb
        .repo
        .salvar_fixados_pessoa(
            "membro@exemplo.invalid",
            Some(EscopoAparelho::Operacao),
            &["grafana-local".to_owned(), "crm-app".to_owned()],
            AGORA,
        )
        .await?;
    assert_eq!(
        fix_membro,
        vec!["grafana-local".to_owned(), "crm-app".to_owned()]
    );

    // Revogar acesso (`sem_acesso`) dispara trigger limpando `apps_papeis_pessoa`.
    amb.repo
        .definir_acesso_app_pessoa(
            "crm-app",
            "externo@exemplo.invalid",
            PapelBaseApp::SemAcesso,
            None,
            "admin@exemplo.invalid",
            AGORA + 10,
        )
        .await?;
    let qtd_custom: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM apps_papeis_pessoa WHERE app_slug = 'crm-app' AND pessoa = 'externo@exemplo.invalid'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(qtd_custom, 0);

    // Atalhos: teto 100 + ON CONFLICT DO UPDATE na 100ª linha + 101º retorna 422.
    let doms = validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
        },
        &[],
    )?;
    for idx in 1..=100i64 {
        amb.repo
            .salvar_atalho(
                &format!("atl_{idx:03}"),
                &EntradaAtalhoApp {
                    nome: format!("Atalho {idx}"),
                    descricao: "Desc".to_owned(),
                    tipo: TipoAtalhoApp::PaginaEstatica,
                    destino: format!("docs/pag-{idx}.html"),
                },
                None,
                idx,
                "admin@exemplo.invalid",
                &doms,
                None,
                AGORA,
            )
            .await?;
    }
    // Atualizar o 100º atalho existente continua permitido na linha-limite!
    let upd100 = amb
        .repo
        .salvar_atalho(
            "atl_100",
            &EntradaAtalhoApp {
                nome: "Atalho 100 Atualizado".to_owned(),
                descricao: "Novo".to_owned(),
                tipo: TipoAtalhoApp::PaginaEstatica,
                destino: "docs/pag-100-v2.html".to_owned(),
            },
            None,
            100,
            "admin@exemplo.invalid",
            &doms,
            None,
            AGORA + 5,
        )
        .await?;
    assert_eq!(upd100.nome, "Atalho 100 Atualizado");

    let err_101 = esperar_erro(
        amb.repo
            .salvar_atalho(
                "atl_101",
                &EntradaAtalhoApp {
                    nome: "Atalho 101".to_owned(),
                    descricao: String::new(),
                    tipo: TipoAtalhoApp::PaginaEstatica,
                    destino: "docs/pag-101.html".to_owned(),
                },
                None,
                101,
                "admin@exemplo.invalid",
                &doms,
                None,
                AGORA + 6,
            )
            .await,
    )?;
    assert_eq!(err_101.status, 422);
    assert_eq!(err_101.codigo, "app.limite_atalhos");

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 4. Concorrência paralela (`tokio::join!`) — Bilhetes One-Time POST (App e Prévia) + Revogação ──

#[tokio::test]
async fn c4_sqlite_concorrencia_bilhetes_app_previa_e_revogacao_lote() -> Res {
    let amb = criar_ambiente(16).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, true).await?;
    cadastrar_e_subir_app(&amb.repo, "painel-vendas", 18301, "vendas", false).await?;

    // (a) Bilhete de APP embutido (CHIPS): 8 consumos concorrentes via tokio::join! -> exatamente 1 vencedor!
    let bilhete_app = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::App,
                alvo_slug: "painel-vendas".to_owned(),
                host_exato_destino: "painel-vendas.apps.exemplo-apps.invalid".to_owned(),
                caminho_relativo: Some("/cartoes/aprovar".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_1234567890".to_owned(),
                modo_embutido: true,
                origem_fragmento: false,
                area_previa_id: None,
                pasta_previa_rel: None,
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA,
        )
        .await?;

    // Bilhete em claro jamais persistido no banco nem na auditoria.
    let claro_app = bilhete_app.bilhete_claro.expor().to_owned();
    let vaza_db: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM bilhetes_app WHERE bilhete_hash = ?1")
            .bind(&claro_app)
            .fetch_one(amb.repo.nucleo())
            .await?;
    assert_eq!(vaza_db, 0);

    let req_app = EntradaConsumirBilhete {
        bilhete_claro: claro_app.clone(),
        host_requisicao: "painel-vendas.apps.exemplo-apps.invalid".to_owned(),
        modo_embutido_esperado: true,
        epoca_seguranca_global_atual: 1,
        ttl_sessao_s: None,
    };

    let (r1, r2, r3, r4, r5, r6, r7, r8) = tokio::join!(
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_app, AGORA + 2),
    );
    let resultados_app = [r1, r2, r3, r4, r5, r6, r7, r8];
    let mut vencedores_app = Vec::new();
    let mut recusas_401 = 0usize;
    for r in resultados_app {
        match r {
            Ok(s) => vencedores_app.push(s),
            Err(e) => {
                assert_eq!(e.status, 401);
                recusas_401 += 1;
            }
        }
    }
    assert_eq!(
        vencedores_app.len(),
        1,
        "CAS deve eleger exatamente 1 vencedor"
    );
    assert_eq!(recusas_401, 7);
    assert!(
        vencedores_app[0]
            .set_cookie
            .contains("SameSite=None; Partitioned")
    );
    assert!(
        vencedores_app[0]
            .set_cookie
            .starts_with("__Host-app_emb_painel-vendas=")
    );

    // (b) Também emite sessão Lax na mesma sessao_origem_ref para testar revogação dupla CHIPS+Lax.
    let bilhete_lax = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::App,
                alvo_slug: "painel-vendas".to_owned(),
                host_exato_destino: "painel-vendas.apps.exemplo-apps.invalid".to_owned(),
                caminho_relativo: Some("/".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_1234567890".to_owned(),
                modo_embutido: false,
                origem_fragmento: false,
                area_previa_id: None,
                pasta_previa_rel: None,
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA + 3,
        )
        .await?;
    let sess_lax = amb
        .repo
        .consumir_bilhete_e_emitir_sessao(
            &EntradaConsumirBilhete {
                bilhete_claro: bilhete_lax.bilhete_claro.expor().to_owned(),
                host_requisicao: "painel-vendas.apps.exemplo-apps.invalid".to_owned(),
                modo_embutido_esperado: false,
                epoca_seguranca_global_atual: 1,
                ttl_sessao_s: None,
            },
            AGORA + 4,
        )
        .await?;
    assert!(sess_lax.set_cookie.contains("SameSite=Lax"));

    // (c) Bilhete de PRÉVIA ISOLADA (`C4-33`): 8 consumos concorrentes via tokio::join! -> 1 vencedor!
    let rotulo = derivar_rotulo_previa_isolada(
        SEGREDO_PREVIA_BYTES,
        "membro@exemplo.invalid",
        "vendas",
        "relatorios/q4",
    )?;
    let host_previa = format!("{rotulo}.pub.exemplo-pub.invalid");
    let bilhete_previa = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                alvo_slug: rotulo.clone(),
                host_exato_destino: host_previa.clone(),
                caminho_relativo: Some("/index.html".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_previa_999".to_owned(),
                modo_embutido: false,
                origem_fragmento: false,
                area_previa_id: Some("vendas".to_owned()),
                pasta_previa_rel: Some("relatorios/q4".to_owned()),
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA + 5,
        )
        .await?;
    let req_prev = EntradaConsumirBilhete {
        bilhete_claro: bilhete_previa.bilhete_claro.expor().to_owned(),
        host_requisicao: host_previa.clone(),
        modo_embutido_esperado: false,
        epoca_seguranca_global_atual: 1,
        ttl_sessao_s: Some(3_600),
    };
    let (p1, p2, p3, p4, p5, p6, p7, p8) = tokio::join!(
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
        amb.repo
            .consumir_bilhete_e_emitir_sessao(&req_prev, AGORA + 6),
    );
    let mut venc_prev = Vec::new();
    let mut rec_prev = 0usize;
    for r in [p1, p2, p3, p4, p5, p6, p7, p8] {
        match r {
            Ok(s) => venc_prev.push(s),
            Err(e) => {
                assert_eq!(e.status, 401);
                rec_prev += 1;
            }
        }
    }
    assert_eq!(venc_prev.len(), 1);
    assert_eq!(rec_prev, 7);
    assert!(
        venc_prev[0]
            .set_cookie
            .starts_with(&format!("__Host-previa_{rotulo}="))
    );

    // Validação de sessão prévia: válida em +100 s, falha sob recuo e ociosidade > 10 min.
    amb.repo
        .validar_sessao_isolada(venc_prev[0].sid_claro.expor(), &host_previa, 1, AGORA + 100)
        .await?;
    let err_recuo = esperar_erro(
        amb.repo
            .validar_sessao_isolada(venc_prev[0].sid_claro.expor(), &host_previa, 1, AGORA + 50)
            .await,
    )?;
    assert_eq!(err_recuo.status, 401);
    let err_ocioso = esperar_erro(
        amb.repo
            .validar_sessao_isolada(
                venc_prev[0].sid_claro.expor(),
                &host_previa,
                1,
                AGORA + 100 + 601,
            )
            .await,
    )?;
    assert_eq!(err_ocioso.status, 401);

    // Revogação em lote por sessão web derruba simultaneamente CHIPS e Lax!
    let rev = amb
        .repo
        .revogar_sessoes_e_bilhetes(
            &EscopoRevogacaoSessoes::PorSessaoOrigem {
                origem_tipo: "web".to_owned(),
                sessao_origem_ref: "sessao_web_ref_1234567890".to_owned(),
            },
            "membro@exemplo.invalid",
            AGORA + 120,
        )
        .await?;
    assert_eq!(rev.sessoes_revogadas, 2);

    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_sessao_isolada(
                    vencedores_app[0].sid_claro.expor(),
                    "painel-vendas.apps.exemplo-apps.invalid",
                    1,
                    AGORA + 121,
                )
                .await
        )?
        .status,
        401
    );
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_sessao_isolada(
                    sess_lax.sid_claro.expor(),
                    "painel-vendas.apps.exemplo-apps.invalid",
                    1,
                    AGORA + 121,
                )
                .await
        )?
        .status,
        401
    );

    // Auditoria nunca contém bilhete claro nem sid claro nem __Host-*.
    let aud = amb.repo.listar_auditoria(100).await?;
    for reg in &aud {
        assert!(!reg.detalhe.contains(&claro_app));
        assert!(!reg.detalhe.contains(vencedores_app[0].sid_claro.expor()));
        assert!(!reg.detalhe.contains("__Host-"));
    }

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;
    Ok(())
}

// ── 5. Exclusão 2 passos (CAS concorrente + Nota baixa #2 desafio_n3_hash_passo1) ───────────

#[tokio::test]
async fn c4_sqlite_exclusao_2_passos_concorrente_e_nota_baixa_n3_passo1() -> Res {
    // (a) API pura (`C4-16.2`): reuso do desafio N3 do passo 1 recusado no passo 2!
    let mut emit_puro = preparar_exclusao_app_com_desafio_n3(
        "app-puro",
        "admin@exemplo.invalid",
        true,
        1,
        true,
        N3_PASSO_1,
        AGORA,
    )?;
    assert_eq!(
        emit_puro.registro.desafio_n3_hash_passo1.as_deref(),
        Some(N3_PASSO_1)
    );
    // Debug redige o hash N3 do passo 1.
    assert!(!format!("{:?}", emit_puro.registro).contains(N3_PASSO_1));

    let err_reuso_puro = esperar_erro(confirmar_exclusao_app(
        &mut emit_puro.registro,
        "app-puro",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit_puro.codigo_claro.expor().to_owned(),
            confirmar_slug: "app-puro".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: N3_PASSO_1.to_owned(),
        },
        "op-puro-reuso",
        AGORA + 10,
    ))?;
    assert_eq!(err_reuso_puro.status, 403);
    assert_eq!(err_reuso_puro.codigo, "acesso.nivel3_obrigatorio");
    assert!(emit_puro.registro.consumido_em.is_none());

    // Novo desafio N3 (distinto do passo 1) é aceito na API pura.
    let plano_puro = confirmar_exclusao_app(
        &mut emit_puro.registro,
        "app-puro",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit_puro.codigo_claro.expor().to_owned(),
            confirmar_slug: "app-puro".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: N3_PASSO_2.to_owned(),
        },
        "op-puro-ok",
        AGORA + 11,
    )?;
    assert!(plano_puro.remover_dados_e_chaves);

    // (b) Camada SQLite real: reuso N3 bloqueado + concorrência `tokio::join!` CAS único!
    let amb = criar_ambiente(16).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "app-del", 18401, "vendas", false).await?;

    let prep = amb
        .repo
        .preparar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            false,
            2,
            true,
            N3_PASSO_1,
            AGORA,
        )
        .await?;
    let codigo_claro = prep.codigo_claro.expor().to_owned();

    // Código em claro jamais persiste em SQLite (apenas SHA-256).
    let hash_no_banco: String = sqlx::query_scalar(
        "SELECT codigo_hash FROM apps_despublicacao_confirmacoes WHERE app_slug = 'app-del'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(hash_no_banco, sha256_hex(codigo_claro.as_bytes()));
    assert_ne!(hash_no_banco, codigo_claro);

    // Passo 2 tentando reutilizar N3 do passo 1 -> 403 e não consome!
    let err_reuso_db = esperar_erro(
        amb.repo
            .confirmar_exclusao_app(
                "app-del",
                "admin@exemplo.invalid",
                &RequisicaoConfirmarExclusao {
                    confirmacao_codigo: codigo_claro.clone(),
                    confirmar_slug: "app-del".to_owned(),
                    apagar_dados: false,
                    confirmar_apagar_dados: false,
                    nivel3_validado: true,
                    desafio_n3_hash: N3_PASSO_1.to_owned(),
                },
                "op-del-reuso",
                AGORA + 20,
            )
            .await,
    )?;
    assert_eq!(err_reuso_db.status, 403);
    assert_eq!(err_reuso_db.codigo, "acesso.nivel3_obrigatorio");

    // 6 confirmações concorrentes com novo N3 -> exatamente 1 vence e 5 recebem 409!
    let req_ok = RequisicaoConfirmarExclusao {
        confirmacao_codigo: codigo_claro.clone(),
        confirmar_slug: "app-del".to_owned(),
        apagar_dados: false,
        confirmar_apagar_dados: false,
        nivel3_validado: true,
        desafio_n3_hash: N3_PASSO_2.to_owned(),
    };
    let (c1, c2, c3, c4, c5, c6) = tokio::join!(
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-1",
            AGORA + 30
        ),
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-2",
            AGORA + 30
        ),
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-3",
            AGORA + 30
        ),
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-4",
            AGORA + 30
        ),
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-5",
            AGORA + 30
        ),
        amb.repo.confirmar_exclusao_app(
            "app-del",
            "admin@exemplo.invalid",
            &req_ok,
            "op-6",
            AGORA + 30
        ),
    );
    let mut ok_qtd = 0usize;
    let mut conf_409 = 0usize;
    for r in [c1, c2, c3, c4, c5, c6] {
        match r {
            Ok(_) => ok_qtd += 1,
            Err(e) => {
                assert_eq!(e.status, 409);
                assert_eq!(e.codigo, "app.confirmacao_reutilizada");
                conf_409 += 1;
            }
        }
    }
    assert_eq!(ok_qtd, 1);
    assert_eq!(conf_409, 5);

    // Código em claro nunca aparece na auditoria.
    for reg in amb.repo.listar_auditoria(50).await? {
        assert!(!reg.detalhe.contains(&codigo_claro));
    }

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 6. Rascunhos, Cartões 2 Passos (concorrência) e Nota baixa #1 (M-73 extras) ─────────────

#[tokio::test]
async fn c4_sqlite_rascunhos_cartoes_concorrentes_e_nota_baixa_m73() -> Res {
    // (a) Nota baixa #1 (R2): `remover_invisiveis_m73_extras` em `validar_post_message` (`NucleoTela`).
    let payload_tela = serde_json::json!({
        "tipo": "nucleo:tela",
        "v": 1,
        "titulo": "Pedido\u{2028}1042\u{00AD}\u{3164}",
        "detalhe": "Cliente\u{2029}VIP\u{180E}\u{FFA0}\u{034F}"
    });
    let dec = validar_post_message(
        payload_tela.to_string().as_bytes(),
        DirecaoPostMessage::IframeParaPortal,
        SuperficieIframe::PalcoWeb,
        "https://crm.apps.exemplo-apps.invalid",
        "https://crm.apps.exemplo-apps.invalid",
        true,
        Some("https://crm.apps.exemplo-apps.invalid"),
    )?;
    match dec {
        DecisaoPostMessage::Aceita(MensagemPostMessage::NucleoTela {
            titulo, detalhe, ..
        }) => {
            assert_eq!(titulo.as_deref(), Some("Pedido1042"));
            assert_eq!(detalhe.as_deref(), Some("ClienteVIP"));
        }
        outro => return Err(format!("esperado NucleoTela sanitizado, obtido: {outro:?}").into()),
    }

    // (b) Nota baixa #1 (R2): `remover_invisiveis_m73_extras` em `RegistroCartoesConfirmacao::criar_cartao`.
    let mut reg_mem = RegistroCartoesConfirmacao::novo(16);
    let cartao_limpo = reg_mem.criar_cartao(
        "card-m73-1",
        "crm-app",
        "membro@exemplo.invalid",
        "conv-1",
        "Aprovar\u{2028}envio\u{00AD}\u{3164}\u{FFA0}",
        Some(600),
        AGORA,
    )?;
    assert_eq!(cartao_limpo.acao_resumo, "Aprovarenvio");

    // Texto composto apenas por invisíveis M-73 deve ser rejeitado (resumo vazio após sanitização).
    let err_vazio = esperar_erro(reg_mem.criar_cartao(
        "card-m73-vazio",
        "crm-app",
        "membro@exemplo.invalid",
        "conv-1",
        "\u{3164}\u{2028}\u{00AD} ",
        Some(600),
        AGORA,
    ))?;
    assert_eq!(err_vazio.status, 400);
    assert_eq!(err_vazio.codigo, "app.cartao_invalido");

    // (c) Persistência SQLite de rascunhos e cartões 2 passos sob `tokio::join!`.
    let amb = criar_ambiente(16).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "crm-app", 18501, "vendas", false).await?;

    // Rascunho: consumo CAS único com 404 uniforme sem oráculo.
    let rasc = amb
        .repo
        .criar_rascunho_ponte(
            "crm-app",
            "membro@exemplo.invalid",
            "https://portal.exemplo.invalid",
            &CorpoRascunhoPonte {
                texto: "Resumo do pedido 1042".to_owned(),
                enviar: Some(true),
                auto_enviar: Some(true),
            },
            AGORA,
        )
        .await
        .map_err(|(e, _)| e)?;

    let (d1, d2, d3, d4, d5, d6) = tokio::join!(
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
        amb.repo.consumir_rascunho_ponte(
            &rasc.id,
            "membro@exemplo.invalid",
            Some("crm-app"),
            Some("conv-1"),
            AGORA + 5
        ),
    );
    let mut rasc_ok = 0usize;
    let mut rasc_404 = 0usize;
    for r in [d1, d2, d3, d4, d5, d6] {
        match r {
            Ok(cons) => {
                assert_eq!(cons.origem_entrada, "compartilhar");
                assert!(!cons.conta_como_prova_cm28);
                rasc_ok += 1;
            }
            Err(e) => {
                assert_eq!(e.status, 404);
                rasc_404 += 1;
            }
        }
    }
    assert_eq!(rasc_ok, 1);
    assert_eq!(rasc_404, 5);

    // Cartão 2 passos no SQLite: idempotência + conflito + decisão paralela CAS único.
    let c_criado = amb
        .repo
        .criar_cartao_confirmacao(
            "card-sql-1",
            "crm-app",
            "membro@exemplo.invalid",
            "conv-1",
            "Emitir\u{2028}fatura\u{3164} #99",
            Some(600),
            AGORA,
        )
        .await?;
    assert_eq!(c_criado.acao_resumo, "Emitirfatura #99");
    let c_idem = amb
        .repo
        .criar_cartao_confirmacao(
            "card-sql-1",
            "crm-app",
            "membro@exemplo.invalid",
            "conv-1",
            "Emitirfatura #99",
            Some(600),
            AGORA + 1,
        )
        .await?;
    assert_eq!(c_idem.cartao_id, c_criado.cartao_id);

    let err_div = esperar_erro(
        amb.repo
            .criar_cartao_confirmacao(
                "card-sql-1",
                "crm-app",
                "membro@exemplo.invalid",
                "conv-1",
                "Outra ação diferente",
                Some(600),
                AGORA + 2,
            )
            .await,
    )?;
    assert_eq!(err_div.status, 409);

    let (k1, k2, k3, k4, k5, k6) = tokio::join!(
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            true,
            AGORA + 10
        ),
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            true,
            AGORA + 10
        ),
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            false,
            AGORA + 10
        ),
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            true,
            AGORA + 10
        ),
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            false,
            AGORA + 10
        ),
        amb.repo.decidir_cartao_confirmacao(
            "card-sql-1",
            "membro@exemplo.invalid",
            "crm-app",
            true,
            AGORA + 10
        ),
    );
    let mut card_ok = 0usize;
    let mut card_409 = 0usize;
    for r in [k1, k2, k3, k4, k5, k6] {
        match r {
            Ok(dec) => {
                assert!(matches!(
                    dec.estado,
                    EstadoCartaoConfirmacao::Confirmado | EstadoCartaoConfirmacao::Recusado
                ));
                card_ok += 1;
            }
            Err(e) => {
                assert_eq!(e.status, 409);
                assert_eq!(e.codigo, "app.cartao_conflito");
                card_409 += 1;
            }
        }
    }
    assert_eq!(card_ok, 1);
    assert_eq!(card_409, 5);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 7. Concorrência paralela — Teto atômico `5` MCP/conversa + Prova Humana `APP-32`/`APP-33` ──

#[tokio::test]
async fn c4_sqlite_concorrencia_mcp_teto_5_fail_closed_e_prova_humana_409() -> Res {
    let amb = criar_ambiente(16).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    let slugs = [
        "mcp-app-1",
        "mcp-app-2",
        "mcp-app-3",
        "mcp-app-4",
        "mcp-app-5",
        "mcp-app-6",
        "mcp-app-7",
        "mcp-app-8",
    ];
    for (i, slug) in slugs.iter().enumerate() {
        let porta = 18600u16 + u16::try_from(i).unwrap_or(0);
        cadastrar_e_subir_app(&amb.repo, slug, porta, "vendas", true).await?;
    }

    // 8 vinculações MCP concorrentes na mesma conversa -> exatamente 5 sucessos e 3 recusas 422!
    let (m1, m2, m3, m4, m5, m6, m7, m8) = tokio::join!(
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[0], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[1], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[2], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[3], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[4], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[5], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[6], "membro@exemplo.invalid", AGORA),
        amb.repo
            .vincular_ou_renovar_mcp("ses_conv_1", slugs[7], "membro@exemplo.invalid", AGORA),
    );
    let mut vinculados = Vec::new();
    let mut bloqueados_422 = 0usize;
    for r in [m1, m2, m3, m4, m5, m6, m7, m8] {
        match r {
            Ok(v) => {
                assert!(v.injetar_instrucoes_neste_turno);
                vinculados.push(v);
            }
            Err(e) => {
                assert_eq!(e.status, 422);
                assert_eq!(e.codigo, "app.limite_mcp_conversa");
                bloqueados_422 += 1;
            }
        }
    }
    assert_eq!(vinculados.len(), 5);
    assert_eq!(bloqueados_422, 3);

    // Fail-closed sob recuo de relógio (`AGORA - 600`):
    // - um 6º app (um dos que ficou fora) continua barrado em 422;
    // - renovação de um existente sob recuo falha fechado em 401;
    // - validação do token sob recuo falha fechado em 401.
    let primeiro = &vinculados[0];
    let nao_vinculado = slugs
        .iter()
        .find(|s| !vinculados.iter().any(|v| v.vinculo.app_slug == **s))
        .copied()
        .ok_or("esperado ao menos 1 app fora dos 5")?;

    let err_recuo_6 = esperar_erro(
        amb.repo
            .vincular_ou_renovar_mcp(
                "ses_conv_1",
                nao_vinculado,
                "membro@exemplo.invalid",
                AGORA - 600,
            )
            .await,
    )?;
    assert_eq!(err_recuo_6.status, 422);

    let err_recuo_ren = esperar_erro(
        amb.repo
            .vincular_ou_renovar_mcp(
                "ses_conv_1",
                &primeiro.vinculo.app_slug,
                "membro@exemplo.invalid",
                AGORA - 1,
            )
            .await,
    )?;
    assert_eq!(err_recuo_ren.status, 401);

    let err_recuo_val = esperar_erro(
        amb.repo
            .validar_vinculo_mcp(
                "ses_conv_1",
                &primeiro.vinculo.app_slug,
                "membro@exemplo.invalid",
                primeiro.token_sessao_claro.expor(),
                AGORA - 1,
            )
            .await,
    )?;
    assert_eq!(err_recuo_val.status, 401);

    // Renovação válida na 5ª vaga existente funciona e não reinjeta instruções.
    let renovado = amb
        .repo
        .vincular_ou_renovar_mcp(
            "ses_conv_1",
            &primeiro.vinculo.app_slug,
            "membro@exemplo.invalid",
            AGORA + 60,
        )
        .await?;
    assert!(!renovado.injetar_instrucoes_neste_turno);
    amb.repo
        .validar_vinculo_mcp(
            "ses_conv_1",
            &primeiro.vinculo.app_slug,
            "membro@exemplo.invalid",
            renovado.token_sessao_claro.expor(),
            AGORA + 61,
        )
        .await?;

    // Prova criptográfica da última mensagem humana (`C4-24` `APP-32`/`APP-33`):
    // 8 consumos concorrentes via `tokio::join!` -> exatamente 1 sucesso e 7 recusas 409!
    let entrada_msg = EntradaMensagemHumana {
        mensagem_humana_id: "msg_01J_HUMANA".to_owned(),
        evento_seq_global: "g1:48210".to_owned(),
        tipo_ator: TipoAtorMensagem::Pessoa,
        origem_entrada: OrigemEntradaMensagem::App,
        aparelho_online_desbloqueado: true,
        visto_ate_evento_id_validado: true,
        entrega_sincrona: true,
        criado_em: AGORA + 60,
        texto: "Pode confirmar o envio do pedido 1042.".to_owned(),
    };
    let prova = emitir_prova_humana(
        &entrada_msg,
        "ses_conv_1",
        "membro@exemplo.invalid",
        &primeiro.vinculo.app_slug,
        "confirmar_envio",
        SEGREDO_HMAC_MCP,
        AGORA + 62,
        Some(60),
    )?;
    let contexto_esp = ContextoEsperadoProvaHumana {
        conversa_id: "ses_conv_1".to_owned(),
        pessoa: "membro@exemplo.invalid".to_owned(),
        app_slug: primeiro.vinculo.app_slug.clone(),
        ferramenta: "confirmar_envio".to_owned(),
        mensagem_humana_id_esperada: Some("msg_01J_HUMANA".to_owned()),
        hash_texto_esperado: Some(prova.payload.hash_texto_humano.clone()),
    };
    let tok = prova.token.expor().to_owned();

    let (h1, h2, h3, h4, h5, h6, h7, h8) = tokio::join!(
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
        amb.repo.verificar_e_consumir_prova_humana(
            &tok,
            &contexto_esp,
            SEGREDO_HMAC_MCP,
            AGORA + 65
        ),
    );
    let mut ok_prova = 0usize;
    let mut replay_409 = 0usize;
    for r in [h1, h2, h3, h4, h5, h6, h7, h8] {
        match r {
            Ok(p) => {
                assert_eq!(p.evento_seq_global, "g1:48210");
                ok_prova += 1;
            }
            Err(e) => {
                assert_eq!(e.status, 409);
                assert_eq!(e.codigo, "app.mcp_prova_humana_replay");
                replay_409 += 1;
            }
        }
    }
    assert_eq!(ok_prova, 1);
    assert_eq!(replay_409, 7);

    // Nonce de aviso assinado (`C4-26`): anti-replay 409 + teto 60/h -> 61º retorna 429.
    for idx in 0..60u32 {
        let nh = sha256_hex(format!("nonce-aviso-{idx}").as_bytes());
        amb.repo
            .registrar_nonce_aviso_app(
                &primeiro.vinculo.app_slug,
                &nh,
                Some("assunto-1"),
                AGORA + 70,
            )
            .await
            .map_err(|(e, _)| e)?;
    }
    let nh_dup = sha256_hex(b"nonce-aviso-0");
    let err_av_rep = amb
        .repo
        .registrar_nonce_aviso_app(&primeiro.vinculo.app_slug, &nh_dup, None, AGORA + 71)
        .await;
    assert!(matches!(err_av_rep, Err((ref e, None)) if e.status == 409));

    let nh_61 = sha256_hex(b"nonce-aviso-61");
    let err_av_61 = amb
        .repo
        .registrar_nonce_aviso_app(&primeiro.vinculo.app_slug, &nh_61, None, AGORA + 72)
        .await;
    assert!(
        matches!(err_av_61, Err((ref e, Some(ra))) if e.status == 429 && (1..=3600).contains(&ra))
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;
    Ok(())
}

// ── 8. Publicados (4 modos + PUB-15), Janela Deslizante, Estado Prévia e Auditoria ──

#[tokio::test]
async fn c4_sqlite_publicados_janela_deslizante_estado_previa_e_auditoria() -> Res {
    let amb = criar_ambiente(8).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, true).await?;

    // (a) Publicados nos 4 modos: foto, aovivo, docker e porta (`EP11-03` força hibernar_inativo = 0).
    let pub_foto = amb
        .repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "relatorio-q4".to_owned(),
                titulo: "Relatório Q4".to_owned(),
                descricao: "Snapshot".to_owned(),
                modo: ModoPublicado::Foto,
                area_id: "vendas".to_owned(),
                origem_rel: "relatorios/q4.html".to_owned(),
                arquivos_permitidos: vec!["relatorios/q4.html".to_owned()],
                itens_snapshot_foto: vec![ItemSnapshotFoto {
                    caminho_rel: "relatorios/q4.html".to_owned(),
                    tamanho_bytes: 2_048,
                    eh_symlink: false,
                }],
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash: Some(HASH_SENHA_TESTE.to_owned()),
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "membro@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: false,
                origem_sha256: sha256_hex(b"<html>q4</html>"),
                etag: "pub-1".to_owned(),
            },
            AGORA,
        )
        .await?;
    // Membro cria pendente (`PUB-15`): `aprovacao_hash_sha256 == None`.
    assert!(pub_foto.aprovacao_hash_sha256.is_none());

    // Admin libera PUB-15 com hash exato.
    let pub_lib = amb
        .repo
        .liberar_publicado_pub15(
            "relatorio-q4",
            &pub_foto.config_hash_sha256,
            "admin@exemplo.invalid",
            AGORA + 5,
        )
        .await?;
    assert_eq!(
        pub_lib.aprovacao_hash_sha256.as_deref(),
        Some(pub_lib.config_hash_sha256.as_str())
    );

    // Emite sessão por senha, depois troca a senha -> versao_senha incrementa e revoga sessão!
    let sess_senha = amb
        .repo
        .emitir_sessao_senha_publicado(
            "relatorio-q4",
            "relatorio-q4.pub.exemplo-pub.invalid",
            Some(3_600),
            AGORA + 10,
        )
        .await?;
    amb.repo
        .validar_sessao_isolada(
            sess_senha.sid_claro.expor(),
            "relatorio-q4.pub.exemplo-pub.invalid",
            1,
            AGORA + 12,
        )
        .await?;

    let pub_trocou = amb
        .repo
        .atualizar_publicado(
            "relatorio-q4",
            &AlteracaoPublicado {
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash_nova: Some(HASH_SENHA_TESTE.to_owned()),
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                arquivos_permitidos: vec!["relatorios/q4.html".to_owned()],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                confirmar_servico_proprio_ou_publico: None,
                ator_pessoa: "membro@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: false,
                etag_base: "pub-1".to_owned(),
                etag: "pub-2".to_owned(),
            },
            AGORA + 20,
        )
        .await?;
    assert_eq!(pub_trocou.versao_senha, 2);
    assert!(pub_trocou.aprovacao_hash_sha256.is_none());
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_sessao_isolada(
                    sess_senha.sid_claro.expor(),
                    "relatorio-q4.pub.exemplo-pub.invalid",
                    1,
                    AGORA + 21,
                )
                .await
        )?
        .status,
        401
    );

    // Modos aovivo, docker e porta (`hibernar_inativo = 0` forçado, porta restrita recusada).
    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "site-aovivo".to_owned(),
                titulo: "Site Ao Vivo".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Aovivo,
                area_id: "vendas".to_owned(),
                origem_rel: "landing/index.html".to_owned(),
                arquivos_permitidos: vec!["landing/index.html".to_owned()],
                itens_snapshot_foto: vec![],
                visibilidade: VisibilidadePublicado::Time,
                senha_hash: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: String::new(),
                etag: "av-1".to_owned(),
            },
            AGORA,
        )
        .await?;

    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "metabase-bi".to_owned(),
                titulo: "Metabase".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Docker,
                area_id: "vendas".to_owned(),
                origem_rel: "docker/metabase".to_owned(),
                arquivos_permitidos: vec![],
                itens_snapshot_foto: vec![],
                visibilidade: VisibilidadePublicado::Time,
                senha_hash: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: Some(18701),
                container_nome: Some("orq_pub_metabase".to_owned()),
                memoria_max_mb: Some(1024),
                cpu_quota_pct: Some(100),
                hibernar_inativo: Some(true),
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: String::new(),
                etag: "dk-1".to_owned(),
            },
            AGORA,
        )
        .await?;

    let pub_porta = amb
        .repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "rota-livre-demo".to_owned(),
                titulo: "Rota Livre".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Porta,
                area_id: "vendas".to_owned(),
                origem_rel: "rota-livre".to_owned(),
                arquivos_permitidos: vec![],
                itens_snapshot_foto: vec![],
                visibilidade: VisibilidadePublicado::Publico,
                senha_hash: None,
                dominio_proprio: Some("demo.cliente-externo.org".to_owned()),
                ips_resolvidos_dominio: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                porta_local: Some(18702),
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: Some(true), // deve ser forçado para 0!
                confirmar_servico_proprio_ou_publico: Some(true),
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: true,
                permitir_embed_midia: true,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: String::new(),
                etag: "pt-1".to_owned(),
            },
            AGORA,
        )
        .await?;
    assert_eq!(pub_porta.hibernar_inativo, 0);
    assert_eq!(
        pub_porta.dominio_proprio.as_deref(),
        Some("demo.cliente-externo.org")
    );

    // (b) Janela deslizante `publicados_tentativas_senha` (/ `C4-29.2`):
    // 5 falhas em t=1000 no IPv6 ::1 + 5 falhas em t=1500 no mesmo /64 (::9999) => bloqueia!
    let ipv6_a = IpAddr::V6("2001:db8:abcd:1234::1".parse::<Ipv6Addr>()?);
    let ipv6_b = IpAddr::V6("2001:db8:abcd:1234::9999".parse::<Ipv6Addr>()?);
    for _ in 0..5 {
        amb.repo
            .registrar_falha_senha_publicado("relatorio-q4", ipv6_a, 1_000)
            .await?;
    }
    for _ in 0..5 {
        amb.repo
            .registrar_falha_senha_publicado("relatorio-q4", ipv6_b, 1_500)
            .await?;
    }

    // Em t=1500: 10 falhas ativas -> bloqueado com Retry-After = (1000 + 900) - 1500 = 400 s.
    let bloq_1500 = amb
        .repo
        .verificar_bloqueio_senha_publicado("relatorio-q4", ipv6_b, 1_500)
        .await
        .err()
        .ok_or("esperado bloqueio 429 em t=1500")?;
    assert_eq!(bloq_1500.erro.status, 429);
    assert_eq!(bloq_1500.retry_after_s, 400);

    // Recuo de relógio (t=1200 < 1500): permanece bloqueado fail-closed!
    let bloq_recuo = amb
        .repo
        .verificar_bloqueio_senha_publicado("relatorio-q4", ipv6_a, 1_200)
        .await
        .err()
        .ok_or("esperado bloqueio fail-closed em recuo de relogio")?;
    assert_eq!(bloq_recuo.erro.status, 429);
    assert!((1..=900).contains(&bloq_recuo.retry_after_s));

    // Em t=1900: as 5 falhas de t=1000 expiraram na janela deslizante (1900 - 1000 >= 900),
    // mas as 5 de t=1500 continuam ativas!
    amb.repo
        .verificar_bloqueio_senha_publicado("relatorio-q4", ipv6_a, 1_900)
        .await
        .map_err(|b| b.erro)?;

    // Bastam mais 5 falhas em t=1900 (não 10!) para atingir o limite de 10 na janela deslizante!
    for _ in 0..5 {
        amb.repo
            .registrar_falha_senha_publicado("relatorio-q4", ipv6_a, 1_900)
            .await?;
    }
    let bloq_1900 = amb
        .repo
        .verificar_bloqueio_senha_publicado("relatorio-q4", ipv6_b, 1_900)
        .await
        .err()
        .ok_or("esperado bloqueio na janela deslizante com 5 antigas + 5 novas")?;
    assert_eq!(bloq_1900.erro.status, 429);
    assert_eq!(bloq_1900.retry_after_s, 500); // (1500 + 900) - 1900 = 500 s!

    // Normalização `::ffff:198.51.100.7` compartilha chave com `198.51.100.7`.
    let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let v4_mapped = IpAddr::V6("::ffff:198.51.100.7".parse::<Ipv6Addr>()?);
    for _ in 0..5 {
        amb.repo
            .registrar_falha_senha_publicado("relatorio-q4", v4, 2_000)
            .await?;
    }
    for _ in 0..5 {
        amb.repo
            .registrar_falha_senha_publicado("relatorio-q4", v4_mapped, 2_010)
            .await?;
    }
    assert!(
        amb.repo
            .verificar_bloqueio_senha_publicado("relatorio-q4", v4, 2_020)
            .await
            .is_err()
    );

    // (c) `arquivos_estado_previa` (<= 1 MiB, recusa > 1 MiB com 413, fail-closed sob recuo).
    let blob_ok = vec![0x42u8; PREVIA_ESTADO_MAX_BYTES];
    amb.repo
        .salvar_estado_previa(
            "membro@exemplo.invalid",
            "vendas",
            "relatorios/q4",
            &blob_ok,
            3_600,
            AGORA,
        )
        .await?;
    let lido = amb
        .repo
        .obter_estado_previa(
            "membro@exemplo.invalid",
            "vendas",
            "relatorios/q4",
            AGORA + 10,
        )
        .await?;
    assert_eq!(lido.as_ref().map(Vec::len), Some(PREVIA_ESTADO_MAX_BYTES));

    // Recuo de relógio -> None (fail-closed).
    assert!(
        amb.repo
            .obter_estado_previa(
                "membro@exemplo.invalid",
                "vendas",
                "relatorios/q4",
                AGORA - 1,
            )
            .await?
            .is_none()
    );

    // > 1 MiB -> 413 previa.estado_grande_demais.
    let blob_grande = vec![0x42u8; PREVIA_ESTADO_MAX_BYTES + 1];
    let err_413 = esperar_erro(
        amb.repo
            .salvar_estado_previa(
                "membro@exemplo.invalid",
                "vendas",
                "relatorios/q4",
                &blob_grande,
                3_600,
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_413.status, 413);
    assert_eq!(err_413.codigo, "previa.estado_grande_demais");

    // (d) Auditoria em `eventos.db` redige cookies `__Host-*` e nunca grava segredos crus.
    amb.repo
        .registrar_auditoria(
            "admin@exemplo.invalid",
            "c4.teste",
            "teste.redacao",
            "app-x",
            "tentativa com __Host-app_demo=segredo_cookie_1234567890 e fim",
            AGORA + 50,
        )
        .await?;
    let ultimo = amb.repo.listar_auditoria(1).await?;
    assert_eq!(ultimo.len(), 1);
    assert!(!ultimo[0].detalhe.contains("segredo_cookie_1234567890"));
    assert!(ultimo[0].detalhe.contains("[COOKIE_REDACTED]"));

    let drenados = amb.repo.drenar_eventos_outbox(AGORA + 50).await?;
    assert!(drenados >= 5);
    let eventos = amb.repo.listar_eventos_consumo(20).await?;
    assert!(eventos.iter().any(|e| e.nome == "publicado.estado"));

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;
    Ok(())
}

// ── 9. R2 #1 — Cancelamento/drop de `BEGIN IMMEDIATE` com `pool=1` não vaza transação ───────

struct DespertadorTeste(Arc<tokio::sync::Notify>);

impl Wake for DespertadorTeste {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

#[tokio::test]
async fn r2_achado_1_cancelamento_drop_begin_immediate_nao_vaza_tx() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c4_esquema_oficial.rs.
        return Ok(());
    }
    let tmp = TempDir::new()?;
    let caminho_nucleo = tmp.path().join("nucleo.db");
    let caminho_eventos = tmp.path().join("eventos.db");

    let pool_1 = abrir_pool_sqlite_c4(&caminho_nucleo, 1).await?;
    let pool_ev = abrir_pool_sqlite_c4(&caminho_eventos, 1).await?;
    aplicar_esquema_nucleo_c4(&pool_1).await?;
    aplicar_esquema_eventos_c4(&pool_ev).await?;
    let repo = RepositorioC4::novo(pool_1.clone(), pool_ev);

    // Segunda conexão independente sobre o mesmo arquivo `nucleo.db`.
    let pool_2 = abrir_pool_sqlite_c4(&caminho_nucleo, 1).await?;

    // Aborta `salvar_hospedagem_config` em vários estágios parciais de polling (incluindo logo
    // após `BEGIN IMMEDIATE`), provando que `Drop` da `sqlx::Transaction` executa rollback limpo.
    for passos in 1..=8usize {
        let entrada = EntradaHospedagemConfig {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
            modo_dev_loopback: false,
            bilhete_ttl_s: 45,
            previa_isolada_habilitada: true,
            previa_estado_habilitado: false,
            previa_segredo_enc: Some(SEGREDO_APP_ENC.to_owned()),
            etag: format!("drop-{passos}"),
            ator_pessoa: "admin@exemplo.invalid".to_owned(),
            mesmo_site_aceito: false,
            host_hospedagem: None,
        };
        let notify = Arc::new(tokio::sync::Notify::new());
        let waker = Waker::from(Arc::new(DespertadorTeste(Arc::clone(&notify))));
        let mut cx = Context::from_waker(&waker);
        let mut fut = Box::pin(
            repo.salvar_hospedagem_config(&entrada, AGORA + i64::try_from(passos).unwrap_or(0)),
        );
        for _ in 0..passos {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(r) => {
                    let _ = r?;
                    break;
                }
                Poll::Pending => {
                    tokio::select! {
                        () = notify.notified() => {}
                        () = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                }
            }
        }
        drop(fut);

        // Próximo `BEGIN IMMEDIATE` no mesmo pool=1 não pode falhar com
        // `cannot start a transaction within a transaction`.
        let salvo = repo
            .salvar_hospedagem_config(
                &EntradaHospedagemConfig {
                    dominio_portal: "portal.exemplo.invalid".to_owned(),
                    dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
                    dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
                    modo_dev_loopback: false,
                    bilhete_ttl_s: 45,
                    previa_isolada_habilitada: true,
                    previa_estado_habilitado: false,
                    previa_segredo_enc: Some(SEGREDO_APP_ENC.to_owned()),
                    etag: format!("ok-apos-drop-{passos}"),
                    ator_pessoa: "admin@exemplo.invalid".to_owned(),
                    mesmo_site_aceito: false,
                    host_hospedagem: None,
                },
                AGORA + 100 + i64::try_from(passos).unwrap_or(0),
            )
            .await?;
        assert_eq!(salvo.etag, format!("ok-apos-drop-{passos}"));

        // Segunda conexão independente também consegue `BEGIN IMMEDIATE` sem `database is locked`.
        let mut c2 = pool_2.acquire().await?;
        let mut tx2 = sqlx::Connection::begin_with(&mut *c2, "BEGIN IMMEDIATE").await?;
        let etag_lido: String =
            sqlx::query_scalar("SELECT etag FROM hospedagem_config WHERE id = 1")
                .fetch_one(&mut *tx2)
                .await?;
        assert_eq!(etag_lido, format!("ok-apos-drop-{passos}"));
        tx2.commit().await?;
    }

    verificar_integridade_sqlite(repo.nucleo()).await?;
    Ok(())
}

// ── 10. R2 #2 — Outbox `CM-2.4` transacional intercalado drena sem colisão nem perda ────────

#[tokio::test]
async fn r2_achado_2_outbox_cm24_intercalado_drena_sem_colisao_nem_perda() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    let m = manifesto_padrao("app-outbox", 18801, false);
    amb.repo
        .registrar_ou_atualizar_app(
            &EntradaAppHospedado {
                manifesto: m.clone(),
                area_id: Some("vendas".to_owned()),
                pasta_rel: "apps/app-outbox".to_owned(),
                palco_liberado: true,
                segredo_hmac_enc: SEGREDO_APP_ENC.to_owned(),
                etag: "ob-1".to_owned(),
            },
            AGORA,
        )
        .await?;

    // Evento #1 vindo de outro subsistema diretamente em `eventos_outbox`.
    sqlx::query(
        "INSERT INTO eventos_outbox (area_id, pessoa, nome, envelope_json, criado_em) \
         VALUES ('vendas', 'admin@exemplo.invalid', 'conversa.mensagem', '{\"ordem\":1}', ?1)",
    )
    .bind(AGORA)
    .execute(amb.repo.nucleo())
    .await?;

    // Evento #2: `app.estado` ("publicando") gravado atomicamente na tx de `iniciar_publicacao_app`.
    let pub1 = amb
        .repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub_ob_1".to_owned(),
                app_slug: "app-outbox".to_owned(),
                manifesto: m.clone(),
                chaves_faltantes: vec![],
                ajudante_op_id: None,
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA + 1,
        )
        .await?;

    // Tentativa duplicada (409) faz rollback e NÃO grava nada no outbox.
    let _ = esperar_erro(
        amb.repo
            .iniciar_publicacao_app(
                &EntradaIniciarPublicacaoApp {
                    id: "pub_ob_dup".to_owned(),
                    app_slug: "app-outbox".to_owned(),
                    manifesto: m,
                    chaves_faltantes: vec![],
                    ajudante_op_id: None,
                    iniciado_por: "admin@exemplo.invalid".to_owned(),
                },
                AGORA + 2,
            )
            .await,
    )?;

    // Evento #3 vindo de outro subsistema intercalado.
    sqlx::query(
        "INSERT INTO eventos_outbox (area_id, pessoa, nome, envelope_json, criado_em) \
         VALUES ('vendas', 'admin@exemplo.invalid', 'conversa.mensagem', '{\"ordem\":3}', ?1)",
    )
    .bind(AGORA + 3)
    .execute(amb.repo.nucleo())
    .await?;

    // Evento #4: `app.estado` ("no_ar") em `concluir_publicacao_app`.
    amb.repo
        .concluir_publicacao_app("app-outbox", &pub1.id, AGORA + 4)
        .await?;

    // Evento #5: `publicado.estado` em `criar_publicado`.
    let pub_criado = amb
        .repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "outbox-pub".to_owned(),
                titulo: "Outbox Pub".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Foto,
                area_id: "vendas".to_owned(),
                origem_rel: "docs/index.html".to_owned(),
                arquivos_permitidos: vec!["docs/index.html".to_owned()],
                itens_snapshot_foto: vec![ItemSnapshotFoto {
                    caminho_rel: "docs/index.html".to_owned(),
                    tamanho_bytes: 512,
                    eh_symlink: false,
                }],
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash: Some(HASH_SENHA_TESTE.to_owned()),
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: false,
                origem_sha256: sha256_hex(b"<html>ok</html>"),
                etag: "ob-pub-1".to_owned(),
            },
            AGORA + 5,
        )
        .await?;

    // Evento #6 intercalado externo.
    sqlx::query(
        "INSERT INTO eventos_outbox (area_id, pessoa, nome, envelope_json, criado_em) \
         VALUES ('vendas', 'admin@exemplo.invalid', 'conversa.mensagem', '{\"ordem\":6}', ?1)",
    )
    .bind(AGORA + 6)
    .execute(amb.repo.nucleo())
    .await?;

    // Evento #7: `publicado.estado` em `liberar_publicado_pub15`.
    amb.repo
        .liberar_publicado_pub15(
            "outbox-pub",
            &pub_criado.config_hash_sha256,
            "admin@exemplo.invalid",
            AGORA + 7,
        )
        .await?;

    // Antes da drenagem: ZERO escrita direta em `eventos_consumo`, 7 linhas pendentes em `eventos_outbox`.
    let antes_ev: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(amb.repo.eventos())
        .await?;
    assert_eq!(antes_ev, 0);
    let pend_antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
            .fetch_one(amb.repo.nucleo())
            .await?;
    assert_eq!(pend_antes, 7);

    // Drenagem copia integralmente todos os 7 eventos intercalados sem colisão nem perda.
    let copiados = amb.repo.drenar_eventos_outbox(AGORA + 10).await?;
    assert_eq!(copiados, 7);
    assert_eq!(amb.repo.drenar_eventos_outbox(AGORA + 11).await?, 0);

    let seqs: Vec<i64> =
        sqlx::query_scalar("SELECT seq_global FROM eventos_consumo ORDER BY seq_global ASC")
            .fetch_all(amb.repo.eventos())
            .await?;
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6, 7]);

    let nomes: Vec<String> =
        sqlx::query_scalar("SELECT nome FROM eventos_consumo ORDER BY seq_global ASC")
            .fetch_all(amb.repo.eventos())
            .await?;
    assert_eq!(
        nomes,
        vec![
            "conversa.mensagem",
            "app.estado",
            "conversa.mensagem",
            "app.estado",
            "publicado.estado",
            "conversa.mensagem",
            "publicado.estado",
        ]
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    verificar_integridade_sqlite(amb.repo.eventos()).await?;
    Ok(())
}

// ── 11. R2 #3 — IDOR entre áreas, `pasta_previa_rel`, flag `previa_isolada` e `somente_admins` ─

#[tokio::test]
async fn r2_achado_3_idor_areas_previa_isolada_caminhos_flag_e_somente_admins() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_area(amb.repo.nucleo(), "financeiro", "admin@exemplo.invalid").await?;
    sqlx::query(
        "INSERT INTO areas ( \
             id, nome, raiz_rel, arquivada, criado_em, atualizado_em, politica_acesso, dono_pessoa \
         ) VALUES ('diretoria', 'Diretoria', 'areas/diretoria', 0, ?1, ?1, 'somente_admins', 'admin@exemplo.invalid')",
    )
    .bind(AGORA)
    .execute(amb.repo.nucleo())
    .await?;

    // `membro` só pertence a `vendas` e tem linha residual em `areas_membros` de `diretoria` (`somente_admins`).
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "diretoria", "membro@exemplo.invalid").await?;

    configurar_hospedagem_padrao(&amb.repo, true).await?;
    cadastrar_e_subir_app(&amb.repo, "app-diretoria", 18821, "diretoria", false).await?;

    // (a) Área `somente_admins`: não-admin negado mesmo com linha residual em `areas_membros`; admin permitido.
    let err_dir_app = esperar_erro(
        amb.repo
            .resolver_acesso_app_efetivo("app-diretoria", "membro@exemplo.invalid")
            .await,
    )?;
    assert_eq!(err_dir_app.status, 403);
    assert_eq!(
        amb.repo
            .resolver_acesso_app_efetivo("app-diretoria", "admin@exemplo.invalid")
            .await?,
        "administrador"
    );

    let rot_dir = derivar_rotulo_previa_isolada(
        SEGREDO_PREVIA_BYTES,
        "membro@exemplo.invalid",
        "diretoria",
        "ata/q4",
    )?;
    let err_dir_prev = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &EntradaEmitirBilhete {
                    tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                    alvo_slug: rot_dir.clone(),
                    host_exato_destino: format!("{rot_dir}.pub.exemplo-pub.invalid"),
                    caminho_relativo: Some("/index.html".to_owned()),
                    pessoa: "membro@exemplo.invalid".to_owned(),
                    origem_tipo: OrigemBilhete::Web,
                    sessao_origem_ref: "sessao_web_ref_diretoria_01".to_owned(),
                    modo_embutido: false,
                    origem_fragmento: false,
                    area_previa_id: Some("diretoria".to_owned()),
                    pasta_previa_rel: Some("ata/q4".to_owned()),
                    epoca_seguranca_global: 1,
                    ttl_s: Some(45),
                },
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_dir_prev.status, 403);

    // (b) IDOR entre áreas: membro só de `vendas` tentando emitir prévia ou gravar/ler estado em `financeiro`.
    let rot_fin = derivar_rotulo_previa_isolada(
        SEGREDO_PREVIA_BYTES,
        "membro@exemplo.invalid",
        "financeiro",
        "balanco",
    )?;
    let err_idor_bilh = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &EntradaEmitirBilhete {
                    tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                    alvo_slug: rot_fin.clone(),
                    host_exato_destino: format!("{rot_fin}.pub.exemplo-pub.invalid"),
                    caminho_relativo: Some("/index.html".to_owned()),
                    pessoa: "membro@exemplo.invalid".to_owned(),
                    origem_tipo: OrigemBilhete::Web,
                    sessao_origem_ref: "sessao_web_ref_financeiro_01".to_owned(),
                    modo_embutido: false,
                    origem_fragmento: false,
                    area_previa_id: Some("financeiro".to_owned()),
                    pasta_previa_rel: Some("balanco".to_owned()),
                    epoca_seguranca_global: 1,
                    ttl_s: Some(45),
                },
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_idor_bilh.status, 403);

    assert_eq!(
        esperar_erro(
            amb.repo
                .salvar_estado_previa(
                    "membro@exemplo.invalid",
                    "financeiro",
                    "balanco",
                    b"{}",
                    300,
                    AGORA
                )
                .await
        )?
        .status,
        403
    );
    assert_eq!(
        esperar_erro(
            amb.repo
                .obter_estado_previa("membro@exemplo.invalid", "financeiro", "balanco", AGORA)
                .await
        )?
        .status,
        403
    );

    // (c) Caminhos inválidos em `pasta_previa_rel`: "", "/etc", ".", "./a", "a/./b", "a/.", M-73.
    let rot_vnd = derivar_rotulo_previa_isolada(
        SEGREDO_PREVIA_BYTES,
        "membro@exemplo.invalid",
        "vendas",
        "relatorios/q4",
    )?;
    for pasta_ruim in ["", "/etc", ".", "./a", "a/./b", "a/.", "rel\u{2028}q4"] {
        assert_eq!(
            esperar_erro(
                amb.repo
                    .emitir_bilhete(
                        &EntradaEmitirBilhete {
                            tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                            alvo_slug: rot_vnd.clone(),
                            host_exato_destino: format!("{rot_vnd}.pub.exemplo-pub.invalid"),
                            caminho_relativo: Some("/index.html".to_owned()),
                            pessoa: "membro@exemplo.invalid".to_owned(),
                            origem_tipo: OrigemBilhete::Web,
                            sessao_origem_ref: "sessao_web_ref_badpath_01".to_owned(),
                            modo_embutido: false,
                            origem_fragmento: false,
                            area_previa_id: Some("vendas".to_owned()),
                            pasta_previa_rel: Some(pasta_ruim.to_owned()),
                            epoca_seguranca_global: 1,
                            ttl_s: Some(45),
                        },
                        AGORA,
                    )
                    .await
            )?
            .status,
            400,
            "pasta inválida deveria ser 400: {pasta_ruim:?}"
        );
        assert_eq!(
            esperar_erro(
                amb.repo
                    .salvar_estado_previa(
                        "membro@exemplo.invalid",
                        "vendas",
                        pasta_ruim,
                        b"{}",
                        300,
                        AGORA
                    )
                    .await
            )?
            .status,
            400
        );
    }

    // (d) Emite bilhete válido em `vendas`, depois desliga `previa_isolada_habilitada = 0` ->
    // consumo, emissão e estado falham fechados!
    let bilh_vnd = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                alvo_slug: rot_vnd.clone(),
                host_exato_destino: format!("{rot_vnd}.pub.exemplo-pub.invalid"),
                caminho_relativo: Some("/index.html".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_vendas_ok_01".to_owned(),
                modo_embutido: false,
                origem_fragmento: false,
                area_previa_id: Some("vendas".to_owned()),
                pasta_previa_rel: Some("relatorios/q4".to_owned()),
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA,
        )
        .await?;

    amb.repo
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
                dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: Some(SEGREDO_APP_ENC.to_owned()),
                etag: "cfg-off".to_owned(),
                ator_pessoa: "admin@exemplo.invalid".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: None,
            },
            AGORA + 1,
        )
        .await?;

    assert_eq!(
        esperar_erro(
            amb.repo
                .emitir_bilhete(
                    &EntradaEmitirBilhete {
                        tipo_alvo: TipoAlvoBilhete::PreviaIsolada,
                        alvo_slug: rot_vnd.clone(),
                        host_exato_destino: format!("{rot_vnd}.pub.exemplo-pub.invalid"),
                        caminho_relativo: Some("/index.html".to_owned()),
                        pessoa: "membro@exemplo.invalid".to_owned(),
                        origem_tipo: OrigemBilhete::Web,
                        sessao_origem_ref: "sessao_web_ref_vendas_off_01".to_owned(),
                        modo_embutido: false,
                        origem_fragmento: false,
                        area_previa_id: Some("vendas".to_owned()),
                        pasta_previa_rel: Some("relatorios/q4".to_owned()),
                        epoca_seguranca_global: 1,
                        ttl_s: Some(45),
                    },
                    AGORA + 2,
                )
                .await
        )?
        .status,
        404
    );

    assert_eq!(
        esperar_erro(
            amb.repo
                .consumir_bilhete_e_emitir_sessao(
                    &EntradaConsumirBilhete {
                        bilhete_claro: bilh_vnd.bilhete_claro.expor().to_owned(),
                        host_requisicao: format!("{rot_vnd}.pub.exemplo-pub.invalid"),
                        modo_embutido_esperado: false,
                        epoca_seguranca_global_atual: 1,
                        ttl_sessao_s: Some(300),
                    },
                    AGORA + 2,
                )
                .await
        )?
        .status,
        401
    );
    assert_eq!(
        esperar_erro(
            amb.repo
                .salvar_estado_previa(
                    "membro@exemplo.invalid",
                    "vendas",
                    "relatorios/q4",
                    b"{}",
                    300,
                    AGORA + 2
                )
                .await
        )?
        .status,
        404
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 12. R2 #4 — PUB-15 obrigatório em `senha_pub` + revogação em `senha -> time` e perda PUB-15

#[tokio::test]
async fn r2_achado_4_pub15_e_revogacao_sessao_senha_pub() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    let p = amb
        .repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "pub-senha-r2".to_owned(),
                titulo: "Pub Senha R2".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Foto,
                area_id: "vendas".to_owned(),
                origem_rel: "docs/p.html".to_owned(),
                arquivos_permitidos: vec!["docs/p.html".to_owned()],
                itens_snapshot_foto: vec![ItemSnapshotFoto {
                    caminho_rel: "docs/p.html".to_owned(),
                    tamanho_bytes: 256,
                    eh_symlink: false,
                }],
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash: Some(HASH_SENHA_TESTE.to_owned()),
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "membro@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: false,
                origem_sha256: sha256_hex(b"<html>p</html>"),
                etag: "ps-1".to_owned(),
            },
            AGORA,
        )
        .await?;

    // Pendente PUB-15 -> emitir sessão por senha deve falhar fechado (403)!
    let err_pend = esperar_erro(
        amb.repo
            .emitir_sessao_senha_publicado(
                "pub-senha-r2",
                "pub-senha-r2.pub.exemplo-pub.invalid",
                Some(3_600),
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err_pend.status, 403);
    assert_eq!(err_pend.codigo, "publicado.hash_divergente");

    // Aprova PUB-15 -> emissão e validação passam.
    amb.repo
        .liberar_publicado_pub15(
            "pub-senha-r2",
            &p.config_hash_sha256,
            "admin@exemplo.invalid",
            AGORA + 2,
        )
        .await?;
    let s1 = amb
        .repo
        .emitir_sessao_senha_publicado(
            "pub-senha-r2",
            "pub-senha-r2.pub.exemplo-pub.invalid",
            Some(3_600),
            AGORA + 3,
        )
        .await?;
    amb.repo
        .validar_sessao_isolada(
            s1.sid_claro.expor(),
            "pub-senha-r2.pub.exemplo-pub.invalid",
            1,
            AGORA + 4,
        )
        .await?;

    // Rebaixamento `senha -> time` revoga `senha_pub` imediatamente!
    amb.repo
        .atualizar_publicado(
            "pub-senha-r2",
            &AlteracaoPublicado {
                visibilidade: VisibilidadePublicado::Time,
                senha_hash_nova: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                arquivos_permitidos: vec!["docs/p.html".to_owned()],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                confirmar_servico_proprio_ou_publico: None,
                ator_pessoa: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                etag_base: "ps-1".to_owned(),
                etag: "ps-2".to_owned(),
            },
            AGORA + 5,
        )
        .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_sessao_isolada(
                    s1.sid_claro.expor(),
                    "pub-senha-r2.pub.exemplo-pub.invalid",
                    1,
                    AGORA + 6,
                )
                .await
        )?
        .status,
        401
    );

    // Volta para `senha` aprovado, emite nova sessão, depois zera `aprovacao_hash_sha256` -> 401 imediato!
    amb.repo
        .atualizar_publicado(
            "pub-senha-r2",
            &AlteracaoPublicado {
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash_nova: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                arquivos_permitidos: vec!["docs/p.html".to_owned()],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                confirmar_servico_proprio_ou_publico: None,
                ator_pessoa: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                etag_base: "ps-2".to_owned(),
                etag: "ps-3".to_owned(),
            },
            AGORA + 7,
        )
        .await?;
    let s2 = amb
        .repo
        .emitir_sessao_senha_publicado(
            "pub-senha-r2",
            "pub-senha-r2.pub.exemplo-pub.invalid",
            Some(3_600),
            AGORA + 8,
        )
        .await?;
    // Zera aprovação diretamente no banco (simulando perda de aprovação PUB-15 sem revogar linha em apps_sessoes).
    sqlx::query(
        "UPDATE publicados SET aprovacao_hash_sha256 = NULL, liberado_por = NULL, liberado_em = NULL \
          WHERE slug = 'pub-senha-r2'",
    )
    .execute(amb.repo.nucleo())
    .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_sessao_isolada(
                    s2.sid_claro.expor(),
                    "pub-senha-r2.pub.exemplo-pub.invalid",
                    1,
                    AGORA + 9,
                )
                .await
        )?
        .status,
        401
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 13. R2 #5 — 30 reservas concorrentes sem TOCTOU (10 ok / 20 429) + JSON corrompido fail-closed

#[tokio::test]
async fn r2_achado_5_concorrencia_30_reservas_senha_e_json_corrompido_fail_closed() -> Res {
    let amb = criar_ambiente(16).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "pub-rl-30".to_owned(),
                titulo: "Rate Limit 30".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Foto,
                area_id: "vendas".to_owned(),
                origem_rel: "docs/r.html".to_owned(),
                arquivos_permitidos: vec!["docs/r.html".to_owned()],
                itens_snapshot_foto: vec![ItemSnapshotFoto {
                    caminho_rel: "docs/r.html".to_owned(),
                    tamanho_bytes: 128,
                    eh_symlink: false,
                }],
                visibilidade: VisibilidadePublicado::Senha,
                senha_hash: Some(HASH_SENHA_TESTE.to_owned()),
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: sha256_hex(b"<html>r</html>"),
                etag: "rl-1".to_owned(),
            },
            AGORA,
        )
        .await?;

    let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40));
    let barreira = Arc::new(tokio::sync::Barrier::new(30));
    let mut handles = Vec::with_capacity(30);
    for _ in 0..30 {
        let repo = amb.repo.clone();
        let bar = Arc::clone(&barreira);
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            let res = repo
                .reservar_tentativa_senha_publicado("pub-rl-30", ip, AGORA + 10)
                .await;
            if res.is_ok() {
                // Simula custo do Argon2id pós-reserva atômica.
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            res
        }));
    }

    let mut reservadas = 0usize;
    let mut bloqueadas_429 = 0usize;
    for h in handles {
        match h.await? {
            Ok(_) => reservadas += 1,
            Err(b) => {
                assert_eq!(b.erro.status, 429);
                bloqueadas_429 += 1;
            }
        }
    }
    assert_eq!(reservadas, 10, "exatamente 10 reservas atômicas permitidas");
    assert_eq!(bloqueadas_429, 20, "exatamente 20 recusas 429 esperadas");

    // Limpeza após sucesso libera novamente.
    amb.repo
        .limpar_tentativas_senha_publicado("pub-rl-30", ip)
        .await?;
    amb.repo
        .reservar_tentativa_senha_publicado("pub-rl-30", ip, AGORA + 15)
        .await
        .map_err(|b| b.erro)?;

    // `falhas_em_json` corrompido (JSON válido pelo CHECK, porém fora do esquema Vec<i64>) -> fail-closed!
    sqlx::query(
        "UPDATE publicados_tentativas_senha SET falhas_em_json = '{\"invalido\":true}' \
          WHERE pub_slug = 'pub-rl-30'",
    )
    .execute(amb.repo.nucleo())
    .await?;

    assert!(
        amb.repo
            .verificar_bloqueio_senha_publicado("pub-rl-30", ip, AGORA + 20)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .reservar_tentativa_senha_publicado("pub-rl-30", ip, AGORA + 20)
            .await
            .is_err()
    );
    let err_reg = esperar_erro(
        amb.repo
            .registrar_falha_senha_publicado("pub-rl-30", ip, AGORA + 20)
            .await,
    )?;
    assert_eq!(err_reg.status, 500);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 14. R2 #6 — Oráculo `so_apps`, titular/revalidação MCP e revogação em lote MCP ──────────

#[tokio::test]
async fn r2_achado_6_oraculo_so_apps_mcp_validacao_titular_e_revogacao_lote() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "alice@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "bob@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "externo@exemplo.invalid",
        "usuario",
        "so_apps",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "alice@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "bob@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "mcp-r2", 18831, "vendas", true).await?;

    // (a) Oráculo `so_apps`: slug existente e inexistente devolvem exatamente `403 acesso.somente_apps`.
    let e_ex = esperar_erro(
        amb.repo
            .resolver_acesso_app_efetivo("mcp-r2", "externo@exemplo.invalid")
            .await,
    )?;
    let e_inex = esperar_erro(
        amb.repo
            .resolver_acesso_app_efetivo("slug-fantasma-999", "externo@exemplo.invalid")
            .await,
    )?;
    assert_eq!(e_ex.status, 403);
    assert_eq!(e_inex.status, 403);
    assert_eq!(e_ex.codigo, "acesso.somente_apps");
    assert_eq!(e_inex.codigo, "acesso.somente_apps");

    // (b) Vínculo MCP de `alice`: `bob` não pode sequestrar titularidade na mesma `(sessao_id, app_slug)`.
    let vinc_alice = amb
        .repo
        .vincular_ou_renovar_mcp("conv-r2", "mcp-r2", "alice@exemplo.invalid", AGORA)
        .await?;
    let err_sequestro = esperar_erro(
        amb.repo
            .vincular_ou_renovar_mcp("conv-r2", "mcp-r2", "bob@exemplo.invalid", AGORA + 5)
            .await,
    )?;
    assert_eq!(err_sequestro.status, 403);

    // (c) `validar_vinculo_mcp`: 401 uniforme sem oráculo (token errado ou pessoa errada).
    let err_tok_errado = esperar_erro(
        amb.repo
            .validar_vinculo_mcp(
                "conv-r2",
                "mcp-r2",
                "bob@exemplo.invalid",
                "token-falso",
                AGORA + 6,
            )
            .await,
    )?;
    let err_pessoa_errada = esperar_erro(
        amb.repo
            .validar_vinculo_mcp(
                "conv-r2",
                "mcp-r2",
                "bob@exemplo.invalid",
                vinc_alice.token_sessao_claro.expor(),
                AGORA + 6,
            )
            .await,
    )?;
    assert_eq!(err_tok_errado.status, 401);
    assert_eq!(err_pessoa_errada.status, 401);
    assert_eq!(err_tok_errado.codigo, err_pessoa_errada.codigo);

    // (d) `revogar_sessoes_e_bilhetes` (`PorAreaEPessoa`, `PorPessoa`, `PorApp`) revoga `apps_mcp_vinculos`!
    amb.repo
        .revogar_sessoes_e_bilhetes(
            &EscopoRevogacaoSessoes::PorAreaEPessoa {
                area_id: "vendas".to_owned(),
                pessoa: "alice@exemplo.invalid".to_owned(),
            },
            "admin@exemplo.invalid",
            AGORA + 10,
        )
        .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_vinculo_mcp(
                    "conv-r2",
                    "mcp-r2",
                    "alice@exemplo.invalid",
                    vinc_alice.token_sessao_claro.expor(),
                    AGORA + 11,
                )
                .await
        )?
        .status,
        401
    );

    // Renova vínculo para testar revalidação ao suspender conta.
    let vinc_alice2 = amb
        .repo
        .vincular_ou_renovar_mcp("conv-r2", "mcp-r2", "alice@exemplo.invalid", AGORA + 20)
        .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'alice@exemplo.invalid'",
    )
    .bind(AGORA + 21)
    .execute(amb.repo.nucleo())
    .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .validar_vinculo_mcp(
                    "conv-r2",
                    "mcp-r2",
                    "alice@exemplo.invalid",
                    vinc_alice2.token_sessao_claro.expor(),
                    AGORA + 22,
                )
                .await
        )?
        .status,
        401
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// ── 15. R2 #7 e #8 — Travas `C4-28.6`/`C4-27.3`, `rows_affected`, cartão expirado e bilhete ─

#[tokio::test]
async fn r2_achado_7_e_8_travas_publicado_cartao_expirado_comitado_e_bilhete_revalidado() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    inserir_area(amb.repo.nucleo(), "financeiro", "admin@exemplo.invalid").await?;
    inserir_membro_area(amb.repo.nucleo(), "vendas", "membro@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "app-r2-8", 18841, "vendas", false).await?;

    // (a) R2 #7: `atualizar_publicado` no modo `porta` exige `confirmar_servico_proprio_ou_publico = Some(true)` -> 422.
    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "porta-r2".to_owned(),
                titulo: "Porta R2".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Porta,
                area_id: "vendas".to_owned(),
                origem_rel: "svc-local".to_owned(),
                arquivos_permitidos: vec![],
                itens_snapshot_foto: vec![],
                visibilidade: VisibilidadePublicado::Time,
                senha_hash: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: Some(18842),
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: Some(false),
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: String::new(),
                etag: "pr2-1".to_owned(),
            },
            AGORA,
        )
        .await?;
    let err_422 = esperar_erro(
        amb.repo
            .atualizar_publicado(
                "porta-r2",
                &AlteracaoPublicado {
                    visibilidade: VisibilidadePublicado::Publico,
                    senha_hash_nova: None,
                    dominio_proprio: None,
                    ips_resolvidos_dominio: vec![],
                    arquivos_permitidos: vec![],
                    permitir_indexacao: false,
                    permitir_embed_midia: false,
                    confirmar_servico_proprio_ou_publico: None,
                    ator_pessoa: "admin@exemplo.invalid".to_owned(),
                    aprovado_por_admin_nivel3: true,
                    etag_base: "pr2-1".to_owned(),
                    etag: "pr2-2".to_owned(),
                },
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err_422.status, 422);
    assert_eq!(err_422.codigo, "publicado.confirmacao_servico_obrigatoria");

    // `atualizar_publicado` no modo `aovivo` valida `validar_origem_aovivo` (`C4-27.3`).
    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "aovivo-r2".to_owned(),
                titulo: "Ao Vivo R2".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Aovivo,
                area_id: "financeiro".to_owned(),
                origem_rel: "site/index.html".to_owned(),
                arquivos_permitidos: vec!["site/index.html".to_owned()],
                itens_snapshot_foto: vec![],
                visibilidade: VisibilidadePublicado::Time,
                senha_hash: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: String::new(),
                etag: "av2-1".to_owned(),
            },
            AGORA,
        )
        .await?;
    let err_aovivo = esperar_erro(
        amb.repo
            .atualizar_publicado(
                "aovivo-r2",
                &AlteracaoPublicado {
                    visibilidade: VisibilidadePublicado::Time,
                    senha_hash_nova: None,
                    dominio_proprio: None,
                    ips_resolvidos_dominio: vec![],
                    arquivos_permitidos: vec![".env".to_owned()],
                    permitir_indexacao: false,
                    permitir_embed_midia: false,
                    confirmar_servico_proprio_ou_publico: None,
                    ator_pessoa: "admin@exemplo.invalid".to_owned(),
                    aprovado_por_admin_nivel3: true,
                    etag_base: "av2-1".to_owned(),
                    etag: "av2-2".to_owned(),
                },
                AGORA + 2,
            )
            .await,
    )?;
    assert_eq!(err_aovivo.status, 400);

    // `liberar_publicado_pub15` com hash desatualizado (`rows_affected == 0`) devolve 409 sem gravar auditoria.
    let aud_antes = amb.repo.listar_auditoria(500).await?.len();
    let err_pub15 = esperar_erro(
        amb.repo
            .liberar_publicado_pub15(
                "porta-r2",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "admin@exemplo.invalid",
                AGORA + 3,
            )
            .await,
    )?;
    assert_eq!(err_pub15.status, 409);
    assert_eq!(err_pub15.codigo, "publicado.hash_divergente");
    let aud_depois = amb.repo.listar_auditoria(500).await?.len();
    assert_eq!(aud_antes, aud_depois);

    // (b) R2 #8: cartão 2 passos sob recuo (`agora < criado_em`) NÃO marca expirado; vencido (`agora >= expira_em`) COMITA `'expirado'`!
    amb.repo
        .criar_cartao_confirmacao(
            "card-exp-r2",
            "app-r2-8",
            "membro@exemplo.invalid",
            "conv-exp",
            "Enviar lote",
            Some(60),
            AGORA,
        )
        .await?;

    let err_recuo_card = esperar_erro(
        amb.repo
            .decidir_cartao_confirmacao(
                "card-exp-r2",
                "membro@exemplo.invalid",
                "app-r2-8",
                true,
                AGORA - 10,
            )
            .await,
    )?;
    assert_eq!(err_recuo_card.status, 410);
    let estado_pos_recuo: String = sqlx::query_scalar(
        "SELECT estado FROM apps_cartoes_confirmacao WHERE cartao_id = 'card-exp-r2'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(estado_pos_recuo, "pendente");

    let err_exp_card = esperar_erro(
        amb.repo
            .decidir_cartao_confirmacao(
                "card-exp-r2",
                "membro@exemplo.invalid",
                "app-r2-8",
                true,
                AGORA + 60,
            )
            .await,
    )?;
    assert_eq!(err_exp_card.status, 410);
    let estado_pos_exp: String = sqlx::query_scalar(
        "SELECT estado FROM apps_cartoes_confirmacao WHERE cartao_id = 'card-exp-r2'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(estado_pos_exp, "expirado");

    // (c) R2 #8: bilhete de publicado valida área na emissão e revalida estado/área no consumo;
    // bilhete de app revalida `estado == 'no_ar'` no consumo!
    let err_pub_idor = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &EntradaEmitirBilhete {
                    tipo_alvo: TipoAlvoBilhete::Publicado,
                    alvo_slug: "aovivo-r2".to_owned(),
                    host_exato_destino: "aovivo-r2.pub.exemplo-pub.invalid".to_owned(),
                    caminho_relativo: Some("/".to_owned()),
                    pessoa: "membro@exemplo.invalid".to_owned(),
                    origem_tipo: OrigemBilhete::Web,
                    sessao_origem_ref: "sessao_web_ref_pub_idor_01".to_owned(),
                    modo_embutido: false,
                    origem_fragmento: false,
                    area_previa_id: None,
                    pasta_previa_rel: None,
                    epoca_seguranca_global: 1,
                    ttl_s: Some(45),
                },
                AGORA,
            )
            .await,
    )?;
    assert_eq!(err_pub_idor.status, 403);

    // Emite bilhete para `porta-r2` (na área `vendas` onde `membro` tem acesso), depois desliga publicado -> consumo 401!
    let b_pub = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::Publicado,
                alvo_slug: "porta-r2".to_owned(),
                host_exato_destino: "porta-r2.pub.exemplo-pub.invalid".to_owned(),
                caminho_relativo: Some("/".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_pub_valido_01".to_owned(),
                modo_embutido: false,
                origem_fragmento: false,
                area_previa_id: None,
                pasta_previa_rel: None,
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA,
        )
        .await?;
    sqlx::query("UPDATE publicados SET estado = 'desligado' WHERE slug = 'porta-r2'")
        .execute(amb.repo.nucleo())
        .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .consumir_bilhete_e_emitir_sessao(
                    &EntradaConsumirBilhete {
                        bilhete_claro: b_pub.bilhete_claro.expor().to_owned(),
                        host_requisicao: "porta-r2.pub.exemplo-pub.invalid".to_owned(),
                        modo_embutido_esperado: false,
                        epoca_seguranca_global_atual: 1,
                        ttl_sessao_s: None,
                    },
                    AGORA + 5,
                )
                .await
        )?
        .status,
        401
    );

    // Emite bilhete de app `no_ar`, depois coloca app `parado` sem revogar bilhete -> consumo recheca `no_ar` e retorna 401!
    let b_app = amb
        .repo
        .emitir_bilhete(
            &EntradaEmitirBilhete {
                tipo_alvo: TipoAlvoBilhete::App,
                alvo_slug: "app-r2-8".to_owned(),
                host_exato_destino: "app-r2-8.apps.exemplo-apps.invalid".to_owned(),
                caminho_relativo: Some("/".to_owned()),
                pessoa: "membro@exemplo.invalid".to_owned(),
                origem_tipo: OrigemBilhete::Web,
                sessao_origem_ref: "sessao_web_ref_app_valido_01".to_owned(),
                modo_embutido: false,
                origem_fragmento: false,
                area_previa_id: None,
                pasta_previa_rel: None,
                epoca_seguranca_global: 1,
                ttl_s: Some(45),
            },
            AGORA,
        )
        .await?;
    sqlx::query("UPDATE apps_hospedados SET estado = 'parado' WHERE slug = 'app-r2-8'")
        .execute(amb.repo.nucleo())
        .await?;
    assert_eq!(
        esperar_erro(
            amb.repo
                .consumir_bilhete_e_emitir_sessao(
                    &EntradaConsumirBilhete {
                        bilhete_claro: b_app.bilhete_claro.expor().to_owned(),
                        host_requisicao: "app-r2-8.apps.exemplo-apps.invalid".to_owned(),
                        modo_embutido_esperado: false,
                        epoca_seguranca_global_atual: 1,
                        ttl_sessao_s: None,
                    },
                    AGORA + 5,
                )
                .await
        )?
        .status,
        401
    );

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// =================================================================================================
// Teste 16 (R3 #1 · Alto · Sondas A1/A2): Corrida `publicar × parar/excluir` e rollback `arquivado`
// =================================================================================================

#[tokio::test]
async fn r3_corrida_publicar_contra_parar_excluir_e_rollback_arquivado() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_conta(
        amb.repo.nucleo(),
        "membro@exemplo.invalid",
        "usuario",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "app-r3-corrida", 18601, "vendas", false).await?;

    // Inicia publicação v2 -> app entra em `publicando`.
    let pub_v2 = amb
        .repo
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-r3-v2".to_owned(),
                app_slug: "app-r3-corrida".to_owned(),
                manifesto: manifesto_padrao("app-r3-corrida", 18601, false),
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-r3-v2".to_owned()),
                iniciado_por: "admin@exemplo.invalid".to_owned(),
            },
            AGORA + 10,
        )
        .await?;
    assert_eq!(pub_v2.versao_num, 2);

    // (A1) `parar_app` durante `publicando` deve falhar com `409 app.publicacao_em_curso`.
    let err_parar = esperar_erro(
        amb.repo
            .parar_app("app-r3-corrida", "admin@exemplo.invalid", AGORA + 11)
            .await,
    )?;
    assert_eq!(err_parar.status, 409);
    assert_eq!(err_parar.codigo, "app.publicacao_em_curso");
    let app_pos_parar = amb
        .repo
        .obter_app("app-r3-corrida")
        .await?
        .ok_or("app deve existir")?;
    assert_eq!(app_pos_parar.estado, "publicando");

    // (A2) `confirmar_exclusao_app` durante `publicando` falha com `409 app.publicacao_em_curso`
    // SEM queimar o código de confirmação (`consumido_em IS NULL`).
    let prep = amb
        .repo
        .preparar_exclusao_app(
            "app-r3-corrida",
            "admin@exemplo.invalid",
            false,
            0,
            true,
            N3_PASSO_1,
            AGORA + 12,
        )
        .await?;
    let codigo_excl = prep.codigo_claro.expor().to_owned();
    let req_excl = RequisicaoConfirmarExclusao {
        confirmacao_codigo: codigo_excl.clone(),
        confirmar_slug: "app-r3-corrida".to_owned(),
        apagar_dados: false,
        confirmar_apagar_dados: false,
        nivel3_validado: true,
        desafio_n3_hash: N3_PASSO_2.to_owned(),
    };
    let err_excl = esperar_erro(
        amb.repo
            .confirmar_exclusao_app(
                "app-r3-corrida",
                "admin@exemplo.invalid",
                &req_excl,
                "op-r3-excl-1",
                AGORA + 13,
            )
            .await,
    )?;
    assert_eq!(err_excl.status, 409);
    assert_eq!(err_excl.codigo, "app.publicacao_em_curso");
    let consumido_em: Option<i64> = sqlx::query_scalar(
        "SELECT consumido_em FROM apps_despublicacao_confirmacoes WHERE codigo_hash = ?1",
    )
    .bind(sha256_hex(codigo_excl.as_bytes()))
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert!(consumido_em.is_none());

    // Defesa em profundidade (CAS em `concluir_publicacao_app`):
    // Simula corrida onde `apps_hospedados.estado` foi movido para `parado` enquanto `pub-r3-v2`
    // ainda estava `publicando` -> `concluir_publicacao_app` encerra a publicação como `erro`
    // (comitado no banco!), NÃO ressuscita o app para `no_ar` e retorna `409`.
    sqlx::query("UPDATE apps_hospedados SET estado = 'parado' WHERE slug = 'app-r3-corrida'")
        .execute(amb.repo.nucleo())
        .await?;
    let err_concluir = esperar_erro(
        amb.repo
            .concluir_publicacao_app("app-r3-corrida", "pub-r3-v2", AGORA + 14)
            .await,
    )?;
    assert_eq!(err_concluir.status, 409);
    assert_eq!(err_concluir.codigo, "app.publicacao_transicao_invalida");

    let app_apos_concluir = amb
        .repo
        .obter_app("app-r3-corrida")
        .await?
        .ok_or("app deve existir")?;
    assert_eq!(app_apos_concluir.estado, "parado");
    assert_eq!(app_apos_concluir.versao_ativa, 1);

    let (pub2_estado, pub2_motivo): (String, String) = sqlx::query_as(
        "SELECT estado, motivo_sanitizado FROM apps_publicacoes WHERE id = 'pub-r3-v2'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(pub2_estado, "erro");
    assert!(pub2_motivo.contains("conflito_estado_app"));
    assert!(pub2_motivo.contains("atual=parado"));

    // Emissão de bilhete continua bloqueada (503) mesmo para admin autorizado pois o app
    // permanece `parado` (não ressuscitado).
    let err_bilhete = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &EntradaEmitirBilhete {
                    tipo_alvo: TipoAlvoBilhete::App,
                    alvo_slug: "app-r3-corrida".to_owned(),
                    host_exato_destino: "app-r3-corrida.apps.exemplo-apps.invalid".to_owned(),
                    caminho_relativo: Some("/".to_owned()),
                    pessoa: "admin@exemplo.invalid".to_owned(),
                    origem_tipo: OrigemBilhete::Web,
                    sessao_origem_ref: "sessao_web_ref_r3_parado_01".to_owned(),
                    modo_embutido: false,
                    origem_fragmento: false,
                    area_previa_id: None,
                    pasta_previa_rel: None,
                    epoca_seguranca_global: 1,
                    ttl_s: Some(45),
                },
                AGORA + 15,
            )
            .await,
    )?;
    assert_eq!(err_bilhete.status, 503);
    assert_eq!(err_bilhete.codigo, "hospedagem.bilhete_invalido");

    // Agora o código de confirmação que não foi queimado antes consegue excluir o app (`arquivado`).
    let plano = amb
        .repo
        .confirmar_exclusao_app(
            "app-r3-corrida",
            "admin@exemplo.invalid",
            &req_excl,
            "op-r3-excl-2",
            AGORA + 16,
        )
        .await?;
    assert_eq!(plano.app_slug, "app-r3-corrida");
    assert!(plano.dados_retidos_ate.is_some());
    let app_arq = amb
        .repo
        .obter_app("app-r3-corrida")
        .await?
        .ok_or("app deve existir")?;
    assert_eq!(app_arq.estado, "arquivado");
    // DeepSeek 1214 #39: o `app.estado` do arquivamento leva a `versao_ativa` da linha (a v1 que
    // continua gravada), não `0`.
    assert_eq!(app_arq.versao_ativa, 1);
    let env_arq: String = sqlx::query_scalar(
        "SELECT envelope_json FROM eventos_outbox WHERE nome = 'app.estado' \
          ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    let env_arq: serde_json::Value = serde_json::from_str(&env_arq)?;
    assert_eq!(env_arq["estado"], "arquivado");
    assert_eq!(env_arq["versao_ativa"], 1);

    // (A2) Rollback manual sobre app `arquivado` é recusado (`409`) e não ressuscita o app.
    let err_rb_arq = esperar_erro(
        amb.repo
            .alternar_versao_ativa_rollback(
                "app-r3-corrida",
                1,
                "tentativa ressuscitar",
                "admin@exemplo.invalid",
                AGORA + 17,
            )
            .await,
    )?;
    assert_eq!(err_rb_arq.status, 409);
    assert_eq!(err_rb_arq.codigo, "app.publicacao_transicao_invalida");
    assert_eq!(
        amb.repo
            .obter_app("app-r3-corrida")
            .await?
            .ok_or("app deve existir")?
            .estado,
        "arquivado"
    );

    // `parar_app` sobre app `arquivado` também é recusado (`409`).
    let err_parar_arq = esperar_erro(
        amb.repo
            .parar_app("app-r3-corrida", "admin@exemplo.invalid", AGORA + 18)
            .await,
    )?;
    assert_eq!(err_parar_arq.status, 409);

    //  (caça DeepSeek 1214, achado 2): publicar app `arquivado` direto no repositório (a
    // exclusão caiu entre a conferência do serviço e a publicação) também é recusado e não grava.
    let err_pub_arq = esperar_erro(
        amb.repo
            .iniciar_publicacao_app(
                &EntradaIniciarPublicacaoApp {
                    id: "pub-r3-arquivado".to_owned(),
                    app_slug: "app-r3-corrida".to_owned(),
                    manifesto: manifesto_padrao("app-r3-corrida", 18601, false),
                    chaves_faltantes: vec![],
                    ajudante_op_id: None,
                    iniciado_por: "admin@exemplo.invalid".to_owned(),
                },
                AGORA + 18,
            )
            .await,
    )?;
    assert_eq!(err_pub_arq.status, 409);
    assert_eq!(err_pub_arq.codigo, "app.publicacao_transicao_invalida");
    let pub_arq: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM apps_publicacoes WHERE id = 'pub-r3-arquivado'")
            .fetch_one(amb.repo.nucleo())
            .await?;
    assert_eq!(pub_arq, 0);
    assert_eq!(
        amb.repo
            .obter_app("app-r3-corrida")
            .await?
            .ok_or("app deve existir")?
            .estado,
        "arquivado"
    );

    // Defesa em profundidade (CAS em `reverter_publicacao_app`):
    // Insere uma linha `publicando` órfã sobre o app já `arquivado` -> `reverter_publicacao_app`
    // encerra a publicação como `erro` (comitado!) sem ressuscitar o app para `no_ar` e retorna `409`.
    let manifesto_json = serde_json::to_string(&manifesto_padrao("app-r3-corrida", 18601, false))?;
    sqlx::query(
        "INSERT INTO apps_publicacoes ( \
             id, app_slug, versao_num, estado, manifesto_sha256, manifesto_json, \
             chaves_faltantes_json, ajudante_op_id, iniciado_por, iniciado_em \
         ) VALUES ('pub-r3-v3-orfa', 'app-r3-corrida', 3, 'publicando', ?1, ?2, '[]', 'op-r3-v3', 'admin@exemplo.invalid', ?3)",
    )
    .bind(sha256_hex(manifesto_json.as_bytes()))
    .bind(&manifesto_json)
    .bind(AGORA + 19)
    .execute(amb.repo.nucleo())
    .await?;

    let redator = RedatorSegredos::novo();
    let err_rev = esperar_erro(
        amb.repo
            .reverter_publicacao_app(
                "app-r3-corrida",
                "pub-r3-v3-orfa",
                "sonda /saude falhou",
                "timeout",
                &redator,
                AGORA + 20,
            )
            .await,
    )?;
    assert_eq!(err_rev.status, 409);
    assert_eq!(err_rev.codigo, "app.publicacao_transicao_invalida");

    let app_final = amb
        .repo
        .obter_app("app-r3-corrida")
        .await?
        .ok_or("app deve existir")?;
    assert_eq!(app_final.estado, "arquivado");

    let (pub3_estado, pub3_motivo): (String, String) = sqlx::query_as(
        "SELECT estado, motivo_sanitizado FROM apps_publicacoes WHERE id = 'pub-r3-v3-orfa'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(pub3_estado, "erro");
    assert!(pub3_motivo.contains("conflito_estado_app"));
    assert!(pub3_motivo.contains("atual=arquivado"));

    // Emissão de bilhete permanece bloqueada (503) mesmo para admin autorizado em app `arquivado`.
    let err_bilhete_arq = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &EntradaEmitirBilhete {
                    tipo_alvo: TipoAlvoBilhete::App,
                    alvo_slug: "app-r3-corrida".to_owned(),
                    host_exato_destino: "app-r3-corrida.apps.exemplo-apps.invalid".to_owned(),
                    caminho_relativo: Some("/".to_owned()),
                    pessoa: "admin@exemplo.invalid".to_owned(),
                    origem_tipo: OrigemBilhete::Web,
                    sessao_origem_ref: "sessao_web_ref_r3_arquivado_01".to_owned(),
                    modo_embutido: false,
                    origem_fragmento: false,
                    area_previa_id: None,
                    pasta_previa_rel: None,
                    epoca_seguranca_global: 1,
                    ttl_s: Some(45),
                },
                AGORA + 21,
            )
            .await,
    )?;
    assert_eq!(err_bilhete_arq.status, 503);
    assert_eq!(err_bilhete_arq.codigo, "hospedagem.bilhete_invalido");

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// =================================================================================================
// Teste 17 (R3 #2 · Médio): `atualizar_publicado` com CAS atômico via `etag_base`
// =================================================================================================

#[tokio::test]
async fn r3_atualizar_publicado_cas_etag_base_concorrente() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "financeiro", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;

    amb.repo
        .criar_publicado(
            &EntradaCriarPublicado {
                slug: "pub-cas-etag".to_owned(),
                titulo: "Publicado CAS ETag".to_owned(),
                descricao: String::new(),
                modo: ModoPublicado::Foto,
                area_id: "financeiro".to_owned(),
                origem_rel: "docs/cas.html".to_owned(),
                arquivos_permitidos: vec!["docs/cas.html".to_owned()],
                itens_snapshot_foto: vec![ItemSnapshotFoto {
                    caminho_rel: "docs/cas.html".to_owned(),
                    tamanho_bytes: 512,
                    eh_symlink: false,
                }],
                visibilidade: VisibilidadePublicado::Time,
                senha_hash: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                porta_local: None,
                container_nome: None,
                memoria_max_mb: None,
                cpu_quota_pct: None,
                hibernar_inativo: None,
                confirmar_servico_proprio_ou_publico: None,
                portas_nucleo_reservadas: vec![],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                criado_por: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                origem_sha256: sha256_hex(b"<html>cas</html>"),
                etag: "etag-v1".to_owned(),
            },
            AGORA,
        )
        .await?;

    // `etag_base` vazio falha com 400.
    let err_vazio = esperar_erro(
        amb.repo
            .atualizar_publicado(
                "pub-cas-etag",
                &AlteracaoPublicado {
                    visibilidade: VisibilidadePublicado::Publico,
                    senha_hash_nova: None,
                    dominio_proprio: None,
                    ips_resolvidos_dominio: vec![],
                    arquivos_permitidos: vec!["docs/cas.html".to_owned()],
                    permitir_indexacao: false,
                    permitir_embed_midia: false,
                    confirmar_servico_proprio_ou_publico: None,
                    ator_pessoa: "admin@exemplo.invalid".to_owned(),
                    aprovado_por_admin_nivel3: true,
                    etag_base: "   ".to_owned(),
                    etag: "etag-v2-invalido".to_owned(),
                },
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err_vazio.status, 400);
    assert_eq!(err_vazio.codigo, ERRO_PUBLICADO_ETAG_CONFLITO);

    // `etag_base` divergente falha com `409 publicado.etag_conflito` sem alterar nada.
    let err_stale = esperar_erro(
        amb.repo
            .atualizar_publicado(
                "pub-cas-etag",
                &AlteracaoPublicado {
                    visibilidade: VisibilidadePublicado::Publico,
                    senha_hash_nova: None,
                    dominio_proprio: None,
                    ips_resolvidos_dominio: vec![],
                    arquivos_permitidos: vec!["docs/cas.html".to_owned()],
                    permitir_indexacao: false,
                    permitir_embed_midia: false,
                    confirmar_servico_proprio_ou_publico: None,
                    ator_pessoa: "admin@exemplo.invalid".to_owned(),
                    aprovado_por_admin_nivel3: true,
                    etag_base: "etag-v0".to_owned(),
                    etag: "etag-v2-stale".to_owned(),
                },
                AGORA + 2,
            )
            .await,
    )?;
    assert_eq!(err_stale.status, 409);
    assert_eq!(err_stale.codigo, ERRO_PUBLICADO_ETAG_CONFLITO);

    // Dois PATCH concorrentes com o MESMO `etag_base = "etag-v1"`: exatamente 1 vence e 1 leva `409`!
    let alt_a = AlteracaoPublicado {
        visibilidade: VisibilidadePublicado::Publico,
        senha_hash_nova: None,
        dominio_proprio: None,
        ips_resolvidos_dominio: vec![],
        arquivos_permitidos: vec!["docs/cas.html".to_owned()],
        permitir_indexacao: true,
        permitir_embed_midia: false,
        confirmar_servico_proprio_ou_publico: None,
        ator_pessoa: "admin@exemplo.invalid".to_owned(),
        aprovado_por_admin_nivel3: true,
        etag_base: "etag-v1".to_owned(),
        etag: "etag-v2a".to_owned(),
    };
    let alt_b = AlteracaoPublicado {
        visibilidade: VisibilidadePublicado::Senha,
        senha_hash_nova: Some(HASH_SENHA_TESTE.to_owned()),
        dominio_proprio: None,
        ips_resolvidos_dominio: vec![],
        arquivos_permitidos: vec!["docs/cas.html".to_owned()],
        permitir_indexacao: false,
        permitir_embed_midia: false,
        confirmar_servico_proprio_ou_publico: None,
        ator_pessoa: "admin@exemplo.invalid".to_owned(),
        aprovado_por_admin_nivel3: true,
        etag_base: "etag-v1".to_owned(),
        etag: "etag-v2b".to_owned(),
    };

    let (r_a, r_b) = tokio::join!(
        amb.repo
            .atualizar_publicado("pub-cas-etag", &alt_a, AGORA + 3),
        amb.repo
            .atualizar_publicado("pub-cas-etag", &alt_b, AGORA + 3),
    );

    let (vencedor, erro_perdedor) = match (r_a, r_b) {
        (Ok(v), Err(e)) | (Err(e), Ok(v)) => (v, e),
        (Ok(_), Ok(_)) => return Err("dois PATCH concorrentes com mesmo etag_base venceram".into()),
        (Err(e1), Err(e2)) => {
            return Err(format!("ambos PATCH falharam: {e1:?} / {e2:?}").into());
        }
    };
    assert_eq!(erro_perdedor.status, 409);
    assert_eq!(erro_perdedor.codigo, ERRO_PUBLICADO_ETAG_CONFLITO);
    assert!(vencedor.etag == "etag-v2a" || vencedor.etag == "etag-v2b");

    // Estado persistido coincide integralmente com o vencedor (sem sobrescrita parcial).
    let persistido = amb
        .repo
        .obter_publicado("pub-cas-etag")
        .await?
        .ok_or("publicado deve existir")?;
    assert_eq!(persistido.etag, vencedor.etag);
    assert_eq!(persistido.visibilidade, vencedor.visibilidade);

    // Nova tentativa com `etag_base` antigo segue levando 409; com o `etag` vencedor passa.
    let err_replay = esperar_erro(
        amb.repo
            .atualizar_publicado("pub-cas-etag", &alt_a, AGORA + 4)
            .await,
    )?;
    assert_eq!(err_replay.status, 409);
    assert_eq!(err_replay.codigo, ERRO_PUBLICADO_ETAG_CONFLITO);

    let ok_v3 = amb
        .repo
        .atualizar_publicado(
            "pub-cas-etag",
            &AlteracaoPublicado {
                visibilidade: VisibilidadePublicado::Time,
                senha_hash_nova: None,
                dominio_proprio: None,
                ips_resolvidos_dominio: vec![],
                arquivos_permitidos: vec!["docs/cas.html".to_owned()],
                permitir_indexacao: false,
                permitir_embed_midia: false,
                confirmar_servico_proprio_ou_publico: None,
                ator_pessoa: "admin@exemplo.invalid".to_owned(),
                aprovado_por_admin_nivel3: true,
                etag_base: persistido.etag.clone(),
                etag: "etag-v3".to_owned(),
            },
            AGORA + 5,
        )
        .await?;
    assert_eq!(ok_v3.etag, "etag-v3");
    assert_eq!(ok_v3.visibilidade, "time");

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

// =================================================================================================
// Teste 18 (R3 #3 · Baixo · `C4-16.2`): `preparar_exclusao_app` com `nivel3_validado = false`
// =================================================================================================

#[tokio::test]
async fn r3_preparar_exclusao_app_nivel3_false_fail_closed() -> Res {
    let amb = criar_ambiente(2).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "vendas", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, false).await?;
    cadastrar_e_subir_app(&amb.repo, "app-r3-n3", 18602, "vendas", false).await?;

    let err_403 = esperar_erro(
        amb.repo
            .preparar_exclusao_app(
                "app-r3-n3",
                "admin@exemplo.invalid",
                true,
                1,
                false,
                N3_PASSO_1,
                AGORA + 10,
            )
            .await,
    )?;
    assert_eq!(err_403.status, 403);
    assert_eq!(err_403.codigo, "acesso.nivel3_obrigatorio");

    // Fail-closed: nenhuma confirmação gravada e nenhuma auditoria `'app.exclusao.preparar'`.
    let qtd_conf: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM apps_despublicacao_confirmacoes WHERE app_slug = 'app-r3-n3'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(qtd_conf, 0);

    let qtd_aud = amb
        .repo
        .listar_auditoria(100)
        .await?
        .into_iter()
        .filter(|a| a.acao == "app.exclusao.preparar" && a.alvo == "app-r3-n3")
        .count();
    assert_eq!(qtd_aud, 0);

    // Com `nivel3_validado = true`, persiste 1 confirmação e 1 auditoria.
    let ok = amb
        .repo
        .preparar_exclusao_app(
            "app-r3-n3",
            "admin@exemplo.invalid",
            true,
            1,
            true,
            N3_PASSO_1,
            AGORA + 11,
        )
        .await?;
    assert_eq!(ok.registro.app_slug, "app-r3-n3");

    let qtd_conf_ok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM apps_despublicacao_confirmacoes WHERE app_slug = 'app-r3-n3'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(qtd_conf_ok, 1);

    let qtd_aud_ok = amb
        .repo
        .listar_auditoria(100)
        .await?
        .into_iter()
        .filter(|a| a.acao == "app.exclusao.preparar" && a.alvo == "app-r3-n3")
        .count();
    assert_eq!(qtd_aud_ok, 1);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}

#[tokio::test]
async fn criar_publicado_valida_textos_senha_porta_e_origem_sem_500() -> Res {
    let amb = criar_ambiente(4).await?;
    inserir_conta(
        amb.repo.nucleo(),
        "admin@exemplo.invalid",
        "administrador",
        "completo",
    )
    .await?;
    inserir_area(amb.repo.nucleo(), "trabalho", "admin@exemplo.invalid").await?;
    configurar_hospedagem_padrao(&amb.repo, true).await?;

    let montar = |slug: &str, titulo: &str, descricao: &str| EntradaCriarPublicado {
        slug: slug.to_owned(),
        titulo: titulo.to_owned(),
        descricao: descricao.to_owned(),
        modo: ModoPublicado::Aovivo,
        area_id: "trabalho".to_owned(),
        origem_rel: "playground/demo".to_owned(),
        arquivos_permitidos: vec!["*".to_owned()],
        itens_snapshot_foto: vec![],
        visibilidade: VisibilidadePublicado::Time,
        senha_hash: None,
        dominio_proprio: None,
        ips_resolvidos_dominio: vec![],
        porta_local: None,
        container_nome: None,
        memoria_max_mb: None,
        cpu_quota_pct: None,
        hibernar_inativo: None,
        confirmar_servico_proprio_ou_publico: None,
        portas_nucleo_reservadas: vec![],
        permitir_indexacao: false,
        permitir_embed_midia: false,
        criado_por: "admin@exemplo.invalid".to_owned(),
        aprovado_por_admin_nivel3: false,
        origem_sha256: String::new(),
        etag: format!("et-{slug}"),
    };

    let t81 = "a".repeat(81);
    let d301 = "d".repeat(301);
    for (i, (titulo, descricao)) in [
        ("", ""),
        ("   ", ""),
        (t81.as_str(), ""),
        ("linha\nquebrada", ""),
        ("invi\u{200B}sivel", ""),
        ("Ok", d301.as_str()),
        ("Ok", "com\u{7}sino"),
    ]
    .into_iter()
    .enumerate()
    {
        let e = amb
            .repo
            .criar_publicado(&montar(&format!("pub-inv-{i}"), titulo, descricao), AGORA)
            .await
            .err()
            .ok_or("deveria recusar texto inválido com 400")?;
        assert_eq!(e.status, 400, "caso {i}: {e:?}");
        assert_eq!(e.codigo, "publicado.texto_invalido", "caso {i}");
    }

    // senha_hash inválida mesmo fora de visibilidade == senha não pode estourar CHECK (500).
    let mut com_hash_ruim = montar("pub-hash-ruim", "Título válido", "");
    com_hash_ruim.senha_hash = Some("hash-sem-prefixo".to_owned());
    let e_hash = amb
        .repo
        .criar_publicado(&com_hash_ruim, AGORA)
        .await
        .err()
        .ok_or("deveria recusar senha_hash inválida com 400")?;
    assert_eq!(e_hash.status, 400);
    assert_eq!(e_hash.codigo, "publicado.senha_invalida");

    // porta_local em modo aovivo não pode estourar CHECK/UNIQUE com 500.
    let mut com_porta_aovivo = montar("pub-porta-aovivo", "Título válido", "");
    com_porta_aovivo.porta_local = Some(80);
    let e_porta = amb
        .repo
        .criar_publicado(&com_porta_aovivo, AGORA)
        .await
        .err()
        .ok_or("deveria recusar porta_local em modo aovivo com 400")?;
    assert_eq!(e_porta.status, 400);
    assert_eq!(e_porta.codigo, "publicado.porta_invalida");

    // origem_rel inválida em modos docker e porta não pode estourar CHECK do SQLite com 500.
    for (slug, modo, container) in [
        ("pub-docker-orig", ModoPublicado::Docker, Some("app_demo")),
        ("pub-porta-orig", ModoPublicado::Porta, None),
    ] {
        let mut ent = montar(slug, "Título válido", "");
        ent.modo = modo;
        ent.origem_rel = "../fora".to_owned();
        ent.porta_local = Some(18910);
        ent.container_nome = container.map(str::to_owned);
        let e_orig = amb
            .repo
            .criar_publicado(&ent, AGORA)
            .await
            .err()
            .ok_or("deveria recusar origem_rel inválida com 400")?;
        assert_eq!(e_orig.status, 400, "{slug}: {e_orig:?}");
        assert_eq!(e_orig.codigo, "publicado.origem_invalida", "{slug}");
    }

    // Limites exatos (80 / 300) com espaços nas pontas são normalizados e gravados.
    let titulo_80 = "x".repeat(80);
    let desc_300 = "y".repeat(300);
    let criado = amb
        .repo
        .criar_publicado(
            &montar(
                "pub-limites-ok",
                &format!("  {titulo_80}  "),
                &format!("  {desc_300}  "),
            ),
            AGORA + 1,
        )
        .await?;
    assert_eq!(criado.titulo, titulo_80);
    assert_eq!(criado.descricao, desc_300);

    verificar_integridade_sqlite(amb.repo.nucleo()).await?;
    Ok(())
}
