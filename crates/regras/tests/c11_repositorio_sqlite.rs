#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_regras::c11::banda_e_contagem::{
    AcaoCota, AcaoCotaItem, AlvoLimiteTipo, AmostraBalde, ClasseBanda, ConfigClasseBanda,
    ContextoAlvosInterativos, DirecaoCota, EntradaLimiteItem, EstadoRedeNo, GraoUsoRede,
    InterfaceEstadoNo, ItemExposicao, MapaDonosEntidades, MarcoInterfaceWan, SituacaoExposicao,
    TipoEntidadeRede,
};
use nucleo_regras::c11::bloqueios_e_escudos::{
    CamadaBloqueio, EntradaNovoBloqueio, ModoEscudo, OrigemBloqueio,
};
use nucleo_regras::c11::firewall_e_emergencia::{
    AcaoPorta, BloqueioAmploDocumento, CamadaBloqueioPolitica, ClasseBandaDocumento,
    ConjuntosProvaKernel, DocumentoPoliticaAjudante, EntradaRegraPorta, EstadoAlteracaoRede,
    EstadoVigiaAjudante, GanchoPorta, ModoEscudoDocumento, ModoGestaoFirewall, MotivoPolitica,
    ProtocoloPorta, TipoAlteracaoRede, VigiaArmadoEstado,
};
use nucleo_regras::c11::repositorio::{
    ConsultaUsoRede, EntradaAbrirAlteracao, EntradaAlteracaoEmergencia,
    EntradaAtualizarClassesBanda, EntradaBloqueioDeltaRepo, EntradaConfigSimplesRede,
    EntradaConfirmarAlteracao, EntradaNovaRegraPorta, EntradaPersistirBloqueio, EstadoRegraPorta,
    ItemDeltaAdicionarRepo, RepositorioC11, ResultadoReconciliacaoPersistida,
    abrir_pool_sqlite_c11, aplicar_esquema_eventos_c11, aplicar_esquema_nucleo_c11,
    verificar_integridade_sqlite,
};
use nucleo_regras::c11::{
    AtorRede, CidrCanonico, ERRO_ALTERACAO_EM_ANDAMENTO, ERRO_ALTERACAO_VENCIDA,
    ERRO_APARELHO_SOMENTE_LEITURA, ERRO_APLICACAO_PENDENTE, ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO,
    ERRO_BLOQUEIO_COBRE_PROTEGIDO, ERRO_BLOQUEIO_FAIXA_RESERVADA, ERRO_DOIS_FATORES_PENDENTE,
    ERRO_EMERGENCIA_COBERTA_POR_FECHAR, ERRO_EMERGENCIA_DIVERGENTE, ERRO_EMERGENCIA_SEM_PROVA,
    ERRO_EXIGE_DUAS_FASES, ERRO_GARANTIAS_ACIMA_DE_100, ERRO_INTERATIVO_ABAIXO_DO_PISO,
    ERRO_ITEM_INTERATIVO, ERRO_JANELA_INVALIDA, ERRO_NAO_AUTENTICADO, ERRO_ORIGEM_BLOQUEADA,
    ERRO_ORIGEM_PROVA_INVALIDA, ERRO_PORTA_PROIBIDA, ERRO_PORTA_SO_ORIGEM_RESTRITA,
    ERRO_REQUER_ADMINISTRADOR, ERRO_REQUER_NIVEL3, ERRO_SOMENTE_APPS, ERRO_TOKEN_INVALIDO,
    ERRO_USAR_FLUXO_EMERGENCIA, EscopoAcessoRede, EscopoAparelhoRede, PapelContaRede,
    ProvaNivel3Rede, TipoAtorRede, TokenConfirmacao, sha256_hex,
};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;
use tokio::sync::Barrier;

const ADMIN: &str = "admin@exemplo.invalid";
const MEMBRO: &str = "membro-a@exemplo.invalid";
const SO_APPS: &str = "so-apps@exemplo.invalid";
const SUSPENSO: &str = "suspenso@exemplo.invalid";
const BOOT_ID_A: &str = "11111111-2222-3333-4444-555555555555";
const BOOT_ID_B: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn ator_admin() -> AtorRede {
    AtorRede {
        pessoa: ADMIN.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Administrador,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: true,
        dois_fatores_pendente: false,
    }
}

fn ator_leitura() -> AtorRede {
    AtorRede {
        escopo_aparelho: EscopoAparelhoRede::Leitura,
        ..ator_admin()
    }
}

fn ator_operacao() -> AtorRede {
    AtorRede {
        escopo_aparelho: EscopoAparelhoRede::Operacao,
        ..ator_admin()
    }
}

fn ator_membro() -> AtorRede {
    AtorRede {
        pessoa: MEMBRO.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Usuario,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: true,
        dois_fatores_pendente: false,
    }
}

fn ator_so_apps() -> AtorRede {
    AtorRede {
        pessoa: SO_APPS.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Administrador,
        escopo_acesso: EscopoAcessoRede::SoApps,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: true,
        dois_fatores_pendente: false,
    }
}

fn ator_suspenso() -> AtorRede {
    AtorRede {
        pessoa: SUSPENSO.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Administrador,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: false,
        dois_fatores_pendente: false,
    }
}

fn ator_suspenso_forjado_ativo() -> AtorRede {
    AtorRede {
        conta_ativa: true,
        ..ator_suspenso()
    }
}

fn ator_2fa_pendente() -> AtorRede {
    AtorRede {
        dois_fatores_pendente: true,
        ..ator_admin()
    }
}

fn prova_n3_valida(pessoa: &str, hash_acao: &str, agora_s: i64) -> ProvaNivel3Rede {
    ProvaNivel3Rede {
        desafio_id: format!("des-n3-{agora_s}"),
        pessoa: pessoa.to_owned(),
        hash_acao: hash_acao.to_owned(),
        tela_segura_cm43: true,
        emitido_em: agora_s - 5,
        expira_em: agora_s + 115,
        consumido: false,
        via_notificacao_ou_offline: false,
        via_ditado: false,
    }
}

fn hash_n3(tag: &str) -> String {
    sha256_hex(format!("desafio-n3-{tag}").as_bytes())
}

fn token_teste(tag: &str) -> TokenConfirmacao {
    TokenConfirmacao::novo_alta_entropia(format!("tok_{tag}_0123456789abcdef0123456789abcdef"))
        .unwrap()
}

fn doc_base(wan: &str, gestao: ModoGestaoFirewall) -> DocumentoPoliticaAjudante {
    DocumentoPoliticaAjudante {
        versao: 1,
        motivo: MotivoPolitica::Gestao,
        interface_wan: wan.to_owned(),
        gestao_firewall: gestao,
        porta_emergencia: 22,
        porta_emergencia_anterior: None,
        emergencia_origens: vec!["qualquer".to_owned()],
        protegidos: Vec::new(),
        portas: Vec::new(),
        bloqueios_amplos: Vec::new(),
        escudo_l4_modo: ModoEscudoDocumento::Desligado,
        escudo_l4_novas_por_min: 30,
        portas_com_gestor_banimento: Vec::new(),
        banda_ligada: false,
        link_subida_kbit: None,
        link_descida_kbit: None,
        classes_banda: None,
        limites_banda: Vec::new(),
        ufw_base: None,
        prazo_reversao_s: Some(90),
    }
}

/// `true` quando esta suíte roda incluída em `c11_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

async fn criar_repo_standalone() -> (TempDir, RepositorioC11) {
    let dir = TempDir::new().unwrap();
    let (pool_nucleo, pool_eventos) = if sobre_esquema_oficial() {
        let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
        (conj.nucleo.pool.clone(), conj.eventos.pool.clone())
    } else {
        let pool_nucleo = abrir_pool_sqlite_c11(&dir.path().join("nucleo.db"), 8)
            .await
            .unwrap();
        let pool_eventos = abrir_pool_sqlite_c11(&dir.path().join("eventos.db"), 4)
            .await
            .unwrap();
        aplicar_esquema_nucleo_c11(&pool_nucleo).await.unwrap();
        aplicar_esquema_eventos_c11(&pool_eventos).await.unwrap();
        (pool_nucleo, pool_eventos)
    };

    // Contas de teste em `auth_contas` na forma oficial (049): e-mail, nome, senha argon2id das
    // contas locais e `desativado_em` da suspensa. O papel `administrador` com escopo `so_apps`
    // viola a regra oficial `papel != 'administrador' OR escopo_acesso = 'completo'`, então a
    // conta só-apps é `usuario`.
    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             criado_em, atualizado_em, desativado_em) \
         VALUES (?1, ?1, 'Admin', 'administrador', 'completo', 'ativa', 'local', ?5, 1000, 1000, NULL), \
                (?2, ?2, 'Membro', 'usuario', 'completo', 'ativa', 'local', ?5, 1000, 1000, NULL), \
                (?3, ?3, 'So Apps', 'usuario', 'so_apps', 'ativa', 'local', ?5, 1000, 1000, NULL), \
                (?4, ?4, 'Suspenso', 'administrador', 'completo', 'suspensa', 'local', ?5, 1000, 1000, 1000)",
    )
    .bind(ADMIN)
    .bind(MEMBRO)
    .bind(SO_APPS)
    .bind(SUSPENSO)
    .bind("$argon2id$v=19$m=19456,t=2,p=1$abc$def")
    .execute(&pool_nucleo)
    .await
    .unwrap();

    (dir, RepositorioC11::novo(pool_nucleo, pool_eventos))
}

async fn contar_sqlite_master(pool: &SqlitePool, tipo: &str, prefixo: &str) -> i64 {
    let row =
        sqlx::query("SELECT COUNT(*) AS qtd FROM sqlite_master WHERE type = ?1 AND name LIKE ?2")
            .bind(tipo)
            .bind(prefixo)
            .fetch_one(pool)
            .await
            .unwrap();
    row.try_get("qtd").unwrap()
}

async fn ativar_firewall_ufw(repo: &RepositorioC11, agora_s: i64) {
    let admin = ator_admin();
    let h = hash_n3("ufw");
    let p = prova_n3_valida(ADMIN, &h, agora_s);
    let tok = token_teste("ativar_ufw");
    let aberta = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-ativar-ufw-0001",
            tipo: TipoAlteracaoRede::Gestao,
            motivo: MotivoPolitica::Gestao,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok,
            exige_prova_ssh: true,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p),
            desafio_n3_id: None,
            desafio_n3_hash: &h,
            ajudante_operacao_id: None,
            aplicada_em: agora_s,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&aberta.alteracao.id, None, agora_s + 1)
        .await
        .unwrap();
    let mut provas = ConjuntosProvaKernel::default();
    let origem = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    provas.registrar_prova_wan(origem);
    let conf = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: Some(origem),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: agora_s + 5,
        })
        .await
        .unwrap();
    assert_eq!(conf.linhas_afetadas, 1);
    assert_eq!(conf.alteracao.estado, EstadoAlteracaoRede::Confirmada);
}

async fn afirmar_token_ausente_nos_bancos(repo: &RepositorioC11, token_cru: &str) {
    let padrao = format!("%{token_cru}%");
    let em_alt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rede_alteracoes \
          WHERE token_confirmacao_hash LIKE ?1 OR erro_sanitizado LIKE ?1",
    )
    .bind(&padrao)
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        em_alt, 0,
        "Token cru jamais pode aparecer em rede_alteracoes"
    );

    let em_pol: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rede_politica_versoes WHERE documento_json LIKE ?1",
    )
    .bind(&padrao)
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        em_pol, 0,
        "Token cru jamais pode aparecer em rede_politica_versoes"
    );

    let em_reg: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro \
          WHERE alvo LIKE ?1 OR detalhe LIKE ?1 OR acao LIKE ?1",
    )
    .bind(&padrao)
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(em_reg, 0, "Token cru jamais pode aparecer em registro");
}

// ── 1. DDL idempotente 2× standalone + integridade + sementes + imutabilidade ───────────────

#[tokio::test]
async fn c11_40_ddl_idempotente_2x_standalone_contagens_sementes_e_integridade() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let pool_nucleo = abrir_pool_sqlite_c11(&dir.path().join("nucleo.db"), 4)
        .await
        .unwrap();
    let pool_eventos = abrir_pool_sqlite_c11(&dir.path().join("eventos.db"), 4)
        .await
        .unwrap();

    // Aplicação 2× seguida em ambos os bancos (C11-40 / TC11-34).
    aplicar_esquema_nucleo_c11(&pool_nucleo).await.unwrap();
    aplicar_esquema_nucleo_c11(&pool_nucleo).await.unwrap();
    aplicar_esquema_eventos_c11(&pool_eventos).await.unwrap();
    aplicar_esquema_eventos_c11(&pool_eventos).await.unwrap();

    verificar_integridade_sqlite(&pool_nucleo).await.unwrap();
    verificar_integridade_sqlite(&pool_eventos).await.unwrap();

    // PRAGMAs obrigatórios de C11-02.1.
    let jm: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool_nucleo)
        .await
        .unwrap();
    assert_eq!(jm.to_ascii_lowercase(), "wal");
    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool_nucleo)
        .await
        .unwrap();
    assert_eq!(fk, 1);
    let rt: i64 = sqlx::query_scalar("PRAGMA recursive_triggers")
        .fetch_one(&pool_nucleo)
        .await
        .unwrap();
    assert_eq!(rt, 1);

    // Contagens exatas da Seção 10 / 15.2 item 7 do CADERNO-11 v1.5 + extensão R7 (`rede_escudo_resumos_emitidos` e `idx_rede_bloqueios_origem_criado`).
    assert_eq!(
        contar_sqlite_master(&pool_nucleo, "table", "rede_%").await,
        13
    );
    assert_eq!(
        contar_sqlite_master(&pool_nucleo, "index", "idx_rede_%").await,
        7
    );
    assert_eq!(
        contar_sqlite_master(&pool_nucleo, "trigger", "trg_rede_%").await,
        42
    );
    assert_eq!(
        contar_sqlite_master(&pool_eventos, "table", "rede_%").await,
        4
    );
    assert_eq!(
        contar_sqlite_master(&pool_eventos, "index", "idx_rede_%").await,
        3
    );

    let repo = RepositorioC11::novo(pool_nucleo.clone(), pool_eventos.clone());
    let cfg = repo.obter_config().await.unwrap();
    assert_eq!(cfg.gestao_firewall, ModoGestaoFirewall::SomenteLeitura);
    assert_eq!(cfg.porta_emergencia, 22);
    assert_eq!(cfg.emergencia_origens, vec!["qualquer".to_owned()]);
    assert_eq!(cfg.prazo_reversao_s, 90);
    assert!(!cfg.banda_ligada);
    assert_eq!(cfg.politica_versao, 0);

    let restritas = repo.listar_portas_restritas().await.unwrap();
    assert_eq!(restritas.len(), 35);
    assert_eq!(restritas.iter().filter(|r| r.nivel == "nunca").count(), 5);
    assert_eq!(
        restritas
            .iter()
            .filter(|r| r.nivel == "so_origem_restrita")
            .count(),
        30
    );

    let reservadas = repo.listar_faixas_reservadas().await.unwrap();
    assert_eq!(reservadas.len(), 13);

    let classes = repo.listar_classes_banda().await.unwrap();
    assert_eq!(classes.len(), 5);
    let soma: u16 = classes.iter().map(|c| u16::from(c.garantia_pct)).sum();
    assert_eq!(soma, 100);
    let inter = classes
        .iter()
        .find(|c| c.classe == ClasseBanda::Interativo)
        .unwrap();
    assert_eq!(inter.garantia_pct, 20);
    assert_eq!(inter.teto_pct, 100);
    assert_eq!(inter.prioridade, 0);

    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 0);

    // Listas embutidas e classes fixas são imutáveis via gatilho.
    let err_del_porta = sqlx::query("DELETE FROM rede_portas_restritas WHERE porta_inicio = 2375")
        .execute(&pool_nucleo)
        .await
        .unwrap_err();
    assert!(err_del_porta.to_string().contains("rede.lista_embutida"));

    let err_del_faixa = sqlx::query("DELETE FROM rede_faixas_reservadas WHERE familia = 4")
        .execute(&pool_nucleo)
        .await
        .unwrap_err();
    assert!(err_del_faixa.to_string().contains("rede.lista_embutida"));

    let err_del_classe = sqlx::query("DELETE FROM rede_classes WHERE classe = 'pesado'")
        .execute(&pool_nucleo)
        .await
        .unwrap_err();
    assert!(err_del_classe.to_string().contains("rede.classe_fixa"));
}

// ── 2. DDL idempotente 2× sobre conjunto completo v49 + v3 (`abrir_conjunto_bancos`) ────────

#[tokio::test]
async fn c11_40_ddl_idempotente_2x_integrado_v49_e_v3_sem_colisao_outbox_cm24() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();

    // Aplicação 2× sobre o banco completo v49 + v3.
    assert_eq!(
        aplicar_esquema_nucleo_c11(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_nucleo_c11(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c11(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c11(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );

    verificar_integridade_sqlite(&bancos.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite(&bancos.eventos.pool)
        .await
        .unwrap();

    // Cria contas reais no esquema completo do CADERNO-3 (v49).
    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES \
            (?1, ?1, 'Admin Base', 'administrador', 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$abc$def', 1000, 1000), \
            (?2, ?2, 'Membro A', 'usuario', 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$abc$def', 1000, 1000)",
    )
    .bind(ADMIN)
    .bind(MEMBRO)
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    let repo = RepositorioC11::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());

    // Não-admin é barrado tanto pela guarda de autorização quanto pelo gatilho trg_rede_alteracoes_so_admin.
    let tok_nao_admin = token_teste("nao_admin");
    let membro = ator_membro();
    let h_membro = hash_n3("membro");
    let p_membro = prova_n3_valida(MEMBRO, &h_membro, 2000);
    let err = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-nao-admin-00001",
            tipo: TipoAlteracaoRede::Gestao,
            motivo: MotivoPolitica::Gestao,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok_nao_admin,
            exige_prova_ssh: true,
            prazo_reversao_s: Some(90),
            ator: &membro,
            prova_n3: Some(&p_membro),
            desafio_n3_id: None,
            desafio_n3_hash: &h_membro,
            ajudante_operacao_id: None,
            aplicada_em: 2000,
        })
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, ERRO_REQUER_ADMINISTRADOR);

    // Outbox CM-2.4: simula um evento prévio em `eventos_outbox` e garante alocação monotônica
    // sem colidir `seq_global` nem escrever diretamente em `eventos_consumo`.
    let seq_prev: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox \
            (evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES (NULL, '', '', '', ?1, 'sistema.ping', '2026-12-03T00:00:00Z', '{}', 2000) \
         RETURNING seq_global",
    )
    .bind(ADMIN)
    .fetch_one(&bancos.nucleo.pool)
    .await
    .unwrap();

    let seq_c11_1 = repo
        .enfileirar_evento_rede_outbox(
            ADMIN,
            "rede.alteracao",
            &json!({"id": "alt-1", "tipo": "gestao", "estado": "confirmada"}),
            "2026-12-03T00:00:01Z",
            2001,
        )
        .await
        .unwrap();
    let seq_c11_2 = repo
        .enfileirar_evento_rede_outbox(
            ADMIN,
            "rede.deriva",
            &json!({"hash": "abcd"}),
            "2026-12-03T00:00:02Z",
            2002,
        )
        .await
        .unwrap();
    assert!(seq_c11_1 > seq_prev);
    assert!(seq_c11_2 > seq_c11_1);

    // Nenhum registro escrito diretamente em `eventos_consumo` (propriedade exclusiva do drenador CM-2.4).
    let ev_consumo_qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(&bancos.eventos.pool)
        .await
        .unwrap();
    assert_eq!(ev_consumo_qtd, 0);

    // Evento fora da lista fechada C11-39.1 é recusado.
    let err_ev = repo
        .enfileirar_evento_rede_outbox(
            ADMIN,
            "rede.desconhecido",
            &json!({}),
            "2026-12-03T00:00:03Z",
            2003,
        )
        .await
        .unwrap_err();
    assert_eq!(err_ev.status, 400);

    verificar_integridade_sqlite(&bancos.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite(&bancos.eventos.pool)
        .await
        .unwrap();
    bancos.fechar().await;
}

// ── 3. Concorrência paralela: 8 tarefas abrindo alteração simultaneamente -> 1 ok + 7×409 ───

#[tokio::test]
async fn concorrencia_alteracoes_paralelas_apenas_uma_pendente_409() {
    let (_dir, repo) = criar_repo_standalone().await;
    let total = 8usize;
    let barreira = Arc::new(Barrier::new(total));
    let mut handles = Vec::with_capacity(total);
    let mut tokens_crus = Vec::with_capacity(total);

    for i in 0..total {
        let r = repo.clone();
        let b = Arc::clone(&barreira);
        let tok = token_teste(&format!("corrida_{i:02}"));
        tokens_crus.push(tok.como_str_sensivel().to_owned());
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let alt_id = format!("alt-concorrente-{i:04}");
            let n3 = hash_n3(&format!("conc-{i}"));
            let admin = ator_admin();
            let prova = prova_n3_valida(ADMIN, &n3, 5_000);
            r.abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
                alteracao_id: &alt_id,
                tipo: TipoAlteracaoRede::Gestao,
                motivo: MotivoPolitica::Gestao,
                documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
                token_confirmacao: &tok,
                exige_prova_ssh: true,
                prazo_reversao_s: Some(90),
                ator: &admin,
                prova_n3: Some(&prova),
                desafio_n3_id: None,
                desafio_n3_hash: &n3,
                ajudante_operacao_id: None,
                aplicada_em: 5_000,
            })
            .await
        }));
    }

    let mut sucessos = 0usize;
    let mut conflitos_409 = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => sucessos += 1,
            Err(e) => {
                assert_eq!(e.status, 409, "erro inesperado: {e}");
                assert_eq!(e.codigo, ERRO_ALTERACAO_EM_ANDAMENTO);
                conflitos_409 += 1;
            }
        }
    }

    assert_eq!(sucessos, 1, "estritamente 1 alteração pode ficar aberta");
    assert_eq!(conflitos_409, total - 1);

    let abertas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rede_alteracoes WHERE estado = 'aguardando_confirmacao'",
    )
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(abertas, 1);

    // Zero tokens crus persistidos em qualquer banco.
    for raw in &tokens_crus {
        afirmar_token_ausente_nos_bancos(&repo, raw).await;
    }
    verificar_integridade_sqlite(repo.pool_nucleo())
        .await
        .unwrap();
    verificar_integridade_sqlite(repo.pool_eventos())
        .await
        .unwrap();
}

// ── 4. Concorrência paralela na confirmação CAS única + relógio fail-closed + corrida cancel ─

#[tokio::test]
async fn concorrencia_confirmacao_2_fases_cas_unica_relogio_fail_closed_e_corrida_cancelar() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let tok = token_teste("cas_confirmar_01");
    let tok_cru = tok.como_str_sensivel().to_owned();
    let h_cas1 = hash_n3("cas1");
    let p_cas1 = prova_n3_valida(ADMIN, &h_cas1, 10_000);

    let aberta = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-cas-confirmacao-01",
            tipo: TipoAlteracaoRede::Gestao,
            motivo: MotivoPolitica::Gestao,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok,
            exige_prova_ssh: true,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_cas1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cas1,
            ajudante_operacao_id: None,
            aplicada_em: 10_000,
        })
        .await
        .unwrap();
    assert_eq!(
        aberta.alteracao.token_confirmacao_hash,
        tok.hash_sha256_hex()
    );

    let origem_wan = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 25));
    let mut provas = ConjuntosProvaKernel::default();
    provas.registrar_prova_wan(origem_wan);

    // 1. Antes de aplicacao_ok = 1 -> 409 rede.aplicacao_pendente.
    let err_pend = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: Some(origem_wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 10_010,
        })
        .await
        .unwrap_err();
    assert_eq!(err_pend.status, 409);
    assert_eq!(err_pend.codigo, ERRO_APLICACAO_PENDENTE);

    // 2. Marca aplicacao_ok = 1 (segunda vez -> 409).
    repo.marcar_aplicacao_ok(&aberta.alteracao.id, None, 10_005)
        .await
        .unwrap();
    let err_dup_ok = repo
        .marcar_aplicacao_ok(&aberta.alteracao.id, None, 10_006)
        .await
        .unwrap_err();
    assert_eq!(err_dup_ok.status, 409);

    // 3. Token errado -> 409 rede.token_invalido.
    let tok_errado = token_teste("token_errado_xxx");
    let err_tok = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok_errado,
            ator: &admin,
            origem_confirmacao: Some(origem_wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 10_010,
        })
        .await
        .unwrap_err();
    assert_eq!(err_tok.status, 409);
    assert_eq!(err_tok.codigo, ERRO_TOKEN_INVALIDO);

    // 4. Recuo de relógio (`agora_s < aplicada_em`) -> fail-closed (409, vigia permanece armado).
    let err_recuo = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: Some(origem_wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 9_999,
        })
        .await
        .unwrap_err();
    assert_eq!(err_recuo.status, 409);

    // 5. Após o prazo (`agora_s >= confirma_ate`) -> 410 rede.alteracao_vencida.
    let err_venc = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: Some(origem_wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 10_090,
        })
        .await
        .unwrap_err();
    assert_eq!(err_venc.status, 410);
    assert_eq!(err_venc.codigo, ERRO_ALTERACAO_VENCIDA);

    // 6. 8 tarefas concorrentes confirmando no mesmo instante: CAS estritamente única (1 transição)!
    let total = 8usize;
    let barreira = Arc::new(Barrier::new(total));
    let mut handles = Vec::with_capacity(total);
    for _ in 0..total {
        let r = repo.clone();
        let b = Arc::clone(&barreira);
        let t = tok.clone();
        let alt_id = aberta.alteracao.id.clone();
        let p = provas.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let adm = ator_admin();
            r.confirmar_alteracao(EntradaConfirmarAlteracao {
                alteracao_id: &alt_id,
                token: &t,
                ator: &adm,
                origem_confirmacao: Some(origem_wan),
                ips_locais_maquina: &[],
                provas_kernel: &p,
                porta_emergencia_anterior_transitoria: None,
                agora_s: 10_020,
            })
            .await
        }));
    }

    let mut transicoes_cas = 0u64;
    let mut repeticoes_idempotentes = 0usize;
    for h in handles {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res.alteracao.estado, EstadoAlteracaoRede::Confirmada);
        transicoes_cas += res.linhas_afetadas;
        if res.resultado_dominio.idempotente {
            assert_eq!(res.linhas_afetadas, 0);
            repeticoes_idempotentes += 1;
        } else {
            assert_eq!(res.linhas_afetadas, 1);
        }
    }
    assert_eq!(transicoes_cas, 1, "CAS deve afetar exatamente 1 linha");
    assert_eq!(repeticoes_idempotentes, total - 1);

    // Mesmo após confirmada, token errado continua recusado com 409 rede.token_invalido.
    let err_pos = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok_errado,
            ator: &admin,
            origem_confirmacao: Some(origem_wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 10_025,
        })
        .await
        .unwrap_err();
    assert_eq!(err_pos.codigo, ERRO_TOKEN_INVALIDO);

    afirmar_token_ausente_nos_bancos(&repo, &tok_cru).await;

    // 7. Corrida paralela `confirmar` vs `cancelar` via `tokio::join!`: exatamente 1 vence!
    let tok2 = token_teste("corrida_conf_cancel");
    let h_c2 = hash_n3("corrida2");
    let p_c2 = prova_n3_valida(ADMIN, &h_c2, 11_000);
    let aberta2 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-corrida-conf-cancel",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok2,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_c2),
            desafio_n3_id: None,
            desafio_n3_hash: &h_c2,
            ajudante_operacao_id: None,
            aplicada_em: 11_000,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&aberta2.alteracao.id, None, 11_002)
        .await
        .unwrap();

    let bar2 = Arc::new(Barrier::new(2));
    let r_conf = repo.clone();
    let r_canc = repo.clone();
    let b_conf = Arc::clone(&bar2);
    let b_canc = Arc::clone(&bar2);
    let id2 = aberta2.alteracao.id.clone();
    let id2_c = aberta2.alteracao.id.clone();
    let provas_vazio = ConjuntosProvaKernel::default();

    let (res_conf, res_canc) = tokio::join!(
        async move {
            b_conf.wait().await;
            let adm = ator_admin();
            r_conf
                .confirmar_alteracao(EntradaConfirmarAlteracao {
                    alteracao_id: &id2,
                    token: &tok2,
                    ator: &adm,
                    origem_confirmacao: None,
                    ips_locais_maquina: &[],
                    provas_kernel: &provas_vazio,
                    porta_emergencia_anterior_transitoria: None,
                    agora_s: 11_010,
                })
                .await
        },
        async move {
            b_canc.wait().await;
            let adm = ator_admin();
            r_canc
                .cancelar_alteracao(&id2_c, &adm, "cancelamento concorrente", 11_010)
                .await
        }
    );

    assert_ne!(
        res_conf.is_ok(),
        res_canc.is_ok(),
        "exatamente um lado da corrida confirmar vs cancelar deve vencer"
    );
    let estado_final = repo
        .obter_alteracao(&aberta2.alteracao.id)
        .await
        .unwrap()
        .unwrap()
        .estado;
    assert!(matches!(
        estado_final,
        EstadoAlteracaoRede::Confirmada | EstadoAlteracaoRede::Cancelada
    ));

    verificar_integridade_sqlite(repo.pool_nucleo())
        .await
        .unwrap();
    verificar_integridade_sqlite(repo.pool_eventos())
        .await
        .unwrap();
}

// ── 5. Rollback automático por timeout, recuo de relógio e reconciliação pós-religada ───────

#[tokio::test]
async fn timeout_rollback_reconciliacao_e_preservacao_bloqueios_especificos() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let tok = token_teste("amplo_timeout_01");
    let h_amp1 = hash_n3("amplo1");
    let p_amp1 = prova_n3_valida(ADMIN, &h_amp1, 20_000);

    let aberta = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-bloqueio-amplo-01",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok,
            exige_prova_ssh: true,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_amp1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_amp1,
            ajudante_operacao_id: None,
            aplicada_em: 20_000,
        })
        .await
        .unwrap();

    // Insere bloqueio amplo vinculado à alteração E um bloqueio específico criado na mesma janela.
    let p_amp_bloq = prova_n3_valida(ADMIN, &h_amp1, 20_002);
    let amplo = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-amplo-0001",
            entrada: &EntradaNovoBloqueio {
                cidr: "198.51.0.0/16".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "ataque amplo".to_owned(),
                expira_em: Some(20_000 + 3_600),
                confirmar_derrubar: false,
                alteracao_id: Some(aberta.alteracao.id.clone()),
            },
            ator: Some(&admin),
            prova_n3: Some(&p_amp_bloq),
            desafio_n3_hash: Some(&h_amp1),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 20_002,
        })
        .await
        .unwrap();
    let especifico = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-espec-0001",
            entrada: &EntradaNovoBloqueio {
                cidr: "203.0.113.7/32".to_owned(),
                camada: CamadaBloqueio::Ambas,
                origem: OrigemBloqueio::Manual,
                motivo: "scanner especifico durante janela".to_owned(),
                expira_em: Some(20_000 + 3_600),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 20_003,
        })
        .await
        .unwrap();
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 2);

    // Enquanto `aplicacao_ok == 0` dentro do prazo, reconciliação NÃO encerra (ainda nascendo, C11-19.5).
    let rec_nascendo = repo
        .reconciliar_alteracao_aberta(&EstadoVigiaAjudante::default(), 20_010)
        .await
        .unwrap();
    assert_eq!(
        rec_nascendo,
        ResultadoReconciliacaoPersistida::MantidaNascendo {
            alteracao_id: aberta.alteracao.id.clone()
        }
    );

    // Marca `aplicacao_ok = 1` -> `politica_versao` avança para 1.
    repo.marcar_aplicacao_ok(&aberta.alteracao.id, None, 20_015)
        .await
        .unwrap();
    assert_eq!(repo.obter_config().await.unwrap().politica_versao, 1);

    // Reversão não forçada dentro do prazo -> recusada com 409.
    let err_cedo = repo
        .reverter_alteracao_por_timeout(&aberta.alteracao.id, 20_050, false)
        .await
        .unwrap_err();
    assert_eq!(err_cedo.status, 409);

    // Com vigia ativo no ajudante dentro do prazo -> mantida válida.
    let est_armado = EstadoVigiaAjudante {
        vigia_armado: Some(VigiaArmadoEstado {
            alteracao_id: aberta.alteracao.id.clone(),
            confirma_ate: 20_090,
        }),
        voltas_feitas: Vec::new(),
    };
    let rec_valida = repo
        .reconciliar_alteracao_aberta(&est_armado, 20_040)
        .await
        .unwrap();
    assert_eq!(
        rec_valida,
        ResultadoReconciliacaoPersistida::MantidaAguardandoValida {
            alteracao_id: aberta.alteracao.id.clone()
        }
    );

    // Religada de 40s dentro de janela de 90s: ajudante subiu sem vigia armado -> reverte na hora!
    let rec_religada = repo
        .reconciliar_alteracao_aberta(
            &EstadoVigiaAjudante {
                vigia_armado: None,
                voltas_feitas: vec![aberta.alteracao.id.clone()],
            },
            20_045,
        )
        .await
        .unwrap();
    let ResultadoReconciliacaoPersistida::RevertidaTimeout(rev) = rec_religada else {
        panic!("esperava RevertidaTimeout após religada");
    };
    assert_eq!(rev.alteracao.estado, EstadoAlteracaoRede::RevertidaTimeout);
    assert_eq!(rev.versao_restaurada, 0);
    assert_eq!(rev.bloqueios_amplos_encerrados, 1);
    assert_eq!(repo.obter_config().await.unwrap().politica_versao, 0);

    // Bloqueio amplo foi encerrado; bloqueio específico criado durante a janela permanece ativo!
    let ativos = repo
        .listar_bloqueios_ativos(20_050, None, 100)
        .await
        .unwrap();
    assert_eq!(ativos.len(), 1);
    assert_eq!(ativos[0].id, especifico.id);
    assert_ne!(ativos[0].id, amplo.id);
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    // Token da alteração revertida não confirma mais (410 rede.alteracao_vencida).
    let mut provas = ConjuntosProvaKernel::default();
    let wan = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    provas.registrar_prova_wan(wan);
    let err_pos_rev = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: Some(wan),
            ips_locais_maquina: &[],
            provas_kernel: &provas,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 20_050,
        })
        .await
        .unwrap_err();
    assert_eq!(err_pos_rev.status, 410);
    assert_eq!(err_pos_rev.codigo, ERRO_ALTERACAO_VENCIDA);

    // Recuo de relógio em `reconciliar_alteracao_aberta` também dispara fail-closed `RevertidaTimeout`.
    let tok_recuo = token_teste("recuo_reconcilia");
    let h_rec1 = hash_n3("recuo1");
    let p_rec1 = prova_n3_valida(ADMIN, &h_rec1, 30_000);
    let alt_recuo = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-recuo-relogio-01",
            tipo: TipoAlteracaoRede::Gestao,
            motivo: MotivoPolitica::Gestao,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok_recuo,
            exige_prova_ssh: true,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_rec1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_rec1,
            ajudante_operacao_id: None,
            aplicada_em: 30_000,
        })
        .await
        .unwrap();
    let rec_clock = repo
        .reconciliar_alteracao_aberta(&EstadoVigiaAjudante::default(), 29_990)
        .await
        .unwrap();
    assert!(matches!(
        rec_clock,
        ResultadoReconciliacaoPersistida::RevertidaTimeout(r)
            if r.alteracao.id == alt_recuo.alteracao.id
    ));
}

// ── 6. Modo de emergência + portas (proibidas, restritas, 2 fases, cancelamento) ────────────

#[tokio::test]
async fn modo_emergencia_ativacao_desativacao_e_regras_de_portas() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    ativar_firewall_ufw(&repo, 1_000).await;

    // 1. Porta fora das descobertas -> 409 rede.emergencia_divergente.
    let tok_div = token_teste("emerg_divergente");
    let h_em_div = hash_n3("em_div");
    let p_em_div = prova_n3_valida(ADMIN, &h_em_div, 1_100);
    let err_div = repo
        .abrir_alteracao_emergencia(EntradaAlteracaoEmergencia {
            alteracao_id: "alt-emerg-diverg-01",
            porta_nova: 2222,
            origens_brutas: &["203.0.113.0/24".to_owned()],
            portas_emergencia_descobertas: &[22],
            token_confirmacao: &tok_div,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_em_div),
            desafio_n3_id: None,
            desafio_n3_hash: &h_em_div,
            aplicada_em: 1_100,
        })
        .await
        .unwrap_err();
    assert_eq!(err_div.status, 409);
    assert_eq!(err_div.codigo, ERRO_EMERGENCIA_DIVERGENTE);

    // 2. Ativação de emergência restrita na porta 2222 (escuta simultânea [22, 2222]).
    let tok_em = token_teste("emerg_ativar_2222");
    let h_em_at = hash_n3("em_at");
    let p_em_at = prova_n3_valida(ADMIN, &h_em_at, 1_200);
    let em = repo
        .abrir_alteracao_emergencia(EntradaAlteracaoEmergencia {
            alteracao_id: "alt-emerg-ativar-01",
            porta_nova: 2222,
            origens_brutas: &["203.0.113.0/24".to_owned()],
            portas_emergencia_descobertas: &[22, 2222],
            token_confirmacao: &tok_em,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_em_at),
            desafio_n3_id: None,
            desafio_n3_hash: &h_em_at,
            aplicada_em: 1_200,
        })
        .await
        .unwrap();
    assert!(em.plano.manter_porta_anterior_transitoria);
    assert!(em.plano.isencao_emergencia_antes_bloqueios);
    assert!(em.aberta.alteracao.exige_prova_ssh);

    repo.marcar_aplicacao_ok(&em.aberta.alteracao.id, None, 1_202)
        .await
        .unwrap();

    // Loopback 127.0.0.1 recusado como prova (400 rede.origem_prova_invalida).
    let provas_vazias = ConjuntosProvaKernel::default();
    let err_lo = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &em.aberta.alteracao.id,
            token: &tok_em,
            ator: &admin,
            origem_confirmacao: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ips_locais_maquina: &[],
            provas_kernel: &provas_vazias,
            porta_emergencia_anterior_transitoria: Some(22),
            agora_s: 1_210,
        })
        .await
        .unwrap_err();
    assert_eq!(err_lo.status, 400);
    assert_eq!(err_lo.codigo, ERRO_ORIGEM_PROVA_INVALIDA);

    // Origem pública sem prova registrada -> 409 rede.emergencia_sem_prova (alteração segue aberta!).
    let origem_ok = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let err_sem_prova = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &em.aberta.alteracao.id,
            token: &tok_em,
            ator: &admin,
            origem_confirmacao: Some(origem_ok),
            ips_locais_maquina: &[],
            provas_kernel: &provas_vazias,
            porta_emergencia_anterior_transitoria: Some(22),
            agora_s: 1_212,
        })
        .await
        .unwrap_err();
    assert_eq!(err_sem_prova.status, 409);
    assert_eq!(err_sem_prova.codigo, ERRO_EMERGENCIA_SEM_PROVA);
    assert!(repo.obter_alteracao_aberta().await.unwrap().is_some());

    // Registra prova WAN -> confirma e aplica porta_emergencia = 2222 + origens restritas!
    let mut provas_ok = ConjuntosProvaKernel::default();
    provas_ok.registrar_prova_wan(origem_ok);
    let conf_em = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &em.aberta.alteracao.id,
            token: &tok_em,
            ator: &admin,
            origem_confirmacao: Some(origem_ok),
            ips_locais_maquina: &[],
            provas_kernel: &provas_ok,
            porta_emergencia_anterior_transitoria: Some(22),
            agora_s: 1_215,
        })
        .await
        .unwrap();
    assert_eq!(conf_em.linhas_afetadas, 1);
    assert_eq!(
        conf_em
            .resultado_dominio
            .remover_regra_porta_emergencia_anterior,
        Some(22)
    );
    let cfg_em = repo.obter_config().await.unwrap();
    assert_eq!(cfg_em.porta_emergencia, 2222);
    assert_eq!(cfg_em.emergencia_origens, vec!["203.0.113.0/24".to_owned()]);

    // 3. Desativação auditável da restrição de emergência (volta a ["qualquer"]).
    let tok_des = token_teste("emerg_desativar");
    let h_em_des = hash_n3("em_des");
    let p_em_des = prova_n3_valida(ADMIN, &h_em_des, 1_300);
    let des = repo
        .desativar_restricao_emergencia(
            "alt-emerg-desativar-01",
            &[2222],
            &tok_des,
            Some(90),
            &admin,
            Some(&p_em_des),
            None,
            &h_em_des,
            1_300,
        )
        .await
        .unwrap();
    assert!(!des.plano.isencao_emergencia_antes_bloqueios);
    repo.marcar_aplicacao_ok(&des.aberta.alteracao.id, None, 1_302)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &des.aberta.alteracao.id,
        token: &tok_des,
        ator: &admin,
        origem_confirmacao: Some(origem_ok),
        ips_locais_maquina: &[],
        provas_kernel: &provas_ok,
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_310,
    })
    .await
    .unwrap();
    let cfg_des = repo.obter_config().await.unwrap();
    assert_eq!(cfg_des.emergencia_origens, vec!["qualquer".to_owned()]);

    // 4. Regras de portas (`rede_portas`): proibida, restrita, emergência, abrir/confirmar/remover.
    let tok_p = token_teste("porta_proibida");
    let h_2375 = hash_n3("p2375");
    let p_2375 = prova_n3_valida(ADMIN, &h_2375, 1_400);
    let err_2375 = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-2375-01",
            alteracao_id: "alt-porta-2375-0001",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 2375,
                porta_fim: None,
                origens: vec!["203.0.113.0/24".to_owned()],
                gancho: None,
                comentario: Some("docker".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_2375),
            desafio_n3_id: None,
            desafio_n3_hash: &h_2375,
            aplicada_em: 1_400,
        })
        .await
        .unwrap_err();
    assert_eq!(err_2375.status, 403);
    assert_eq!(err_2375.codigo, ERRO_PORTA_PROIBIDA);

    let h_5432 = hash_n3("p5432");
    let p_5432 = prova_n3_valida(ADMIN, &h_5432, 1_401);
    let err_5432 = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-5432-01",
            alteracao_id: "alt-porta-5432-0001",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 5432,
                porta_fim: None,
                origens: vec!["qualquer".to_owned()],
                gancho: None,
                comentario: Some("pg".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_5432),
            desafio_n3_id: None,
            desafio_n3_hash: &h_5432,
            aplicada_em: 1_401,
        })
        .await
        .unwrap_err();
    assert_eq!(err_5432.status, 409);
    assert_eq!(err_5432.codigo, ERRO_PORTA_SO_ORIGEM_RESTRITA);

    let h_pfem = hash_n3("pfem");
    let p_pfem = prova_n3_valida(ADMIN, &h_pfem, 1_402);
    let err_fechar_em = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-fechar-em",
            alteracao_id: "alt-fechar-em-0001",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Fechar,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 2222,
                porta_fim: None,
                origens: vec![],
                gancho: None,
                comentario: Some("nao pode".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_pfem),
            desafio_n3_id: None,
            desafio_n3_hash: &h_pfem,
            aplicada_em: 1_402,
        })
        .await
        .unwrap_err();
    assert_eq!(err_fechar_em.status, 409);
    assert_eq!(err_fechar_em.codigo, ERRO_USAR_FLUXO_EMERGENCIA);

    // Abrir 5432 com origem restrita -> pendente -> confirmar -> ativa.
    let tok_pg = token_teste("porta_5432_ok");
    let h_5432ok = hash_n3("p5432ok");
    let p_5432ok = prova_n3_valida(ADMIN, &h_5432ok, 1_410);
    let aberta_pg = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-5432-ok",
            alteracao_id: "alt-porta-5432-ok01",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 5432,
                porta_fim: None,
                origens: vec!["198.51.100.0/24".to_owned()],
                gancho: None,
                comentario: Some("pg restrito".to_owned()),
            },
            escuta_so_no_laco: true,
            token_confirmacao: &tok_pg,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_5432ok),
            desafio_n3_id: None,
            desafio_n3_hash: &h_5432ok,
            aplicada_em: 1_410,
        })
        .await
        .unwrap();
    assert_eq!(aberta_pg.regra.estado, EstadoRegraPorta::Pendente);
    repo.marcar_aplicacao_ok(&aberta_pg.aberta.alteracao.id, None, 1_412)
        .await
        .unwrap();
    let conf_pg = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta_pg.aberta.alteracao.id,
            token: &tok_pg,
            ator: &admin,
            origem_confirmacao: None,
            ips_locais_maquina: &[],
            provas_kernel: &provas_vazias,
            porta_emergencia_anterior_transitoria: None,
            agora_s: 1_415,
        })
        .await
        .unwrap();
    assert_eq!(conf_pg.portas_ativadas, 1);

    // Remover porta usada por nó pareado exige duas fases (`409 rede.exige_duas_fases`).
    let h_rem_no = hash_n3("rem_no");
    let p_rem_no = prova_n3_valida(ADMIN, &h_rem_no, 1_420);
    let err_no = repo
        .remover_regra_porta(
            "porta-5432-ok",
            &admin,
            Some(&p_rem_no),
            &h_rem_no,
            &[5432],
            1_420,
        )
        .await
        .unwrap_err();
    assert_eq!(err_no.status, 409);
    assert_eq!(err_no.codigo, ERRO_EXIGE_DUAS_FASES);

    let h_rem_ok = hash_n3("rem_ok");
    let p_rem_ok = prova_n3_valida(ADMIN, &h_rem_ok, 1_421);
    let rem_ok = repo
        .remover_regra_porta(
            "porta-5432-ok",
            &admin,
            Some(&p_rem_ok),
            &h_rem_ok,
            &[],
            1_421,
        )
        .await
        .unwrap();
    assert_eq!(rem_ok.estado, EstadoRegraPorta::Removida);

    // Fechar porta de contêiner 8443 (`antes_do_nat`) e tentar mover emergência para 8443 -> 409.
    let tok_nat = token_teste("fechar_nat_8443");
    let h_nat = hash_n3("nat8443");
    let p_nat = prova_n3_valida(ADMIN, &h_nat, 1_500);
    let fechada = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-nat-8443",
            alteracao_id: "alt-fechar-nat-8443",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Fechar,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8443,
                porta_fim: None,
                origens: vec![],
                gancho: Some(GanchoPorta::AntesDoNat),
                comentario: Some("fechar conteiner".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_nat,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_nat),
            desafio_n3_id: None,
            desafio_n3_hash: &h_nat,
            aplicada_em: 1_500,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&fechada.aberta.alteracao.id, None, 1_501)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &fechada.aberta.alteracao.id,
        token: &tok_nat,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &provas_vazias,
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_505,
    })
    .await
    .unwrap();

    let tok_em_8443 = token_teste("emerg_coberta");
    let h_em8443 = hash_n3("em8443");
    let p_em8443 = prova_n3_valida(ADMIN, &h_em8443, 1_510);
    let err_coberta = repo
        .abrir_alteracao_emergencia(EntradaAlteracaoEmergencia {
            alteracao_id: "alt-emerg-coberta-01",
            porta_nova: 8443,
            origens_brutas: &["qualquer".to_owned()],
            portas_emergencia_descobertas: &[2222, 8443],
            token_confirmacao: &tok_em_8443,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_em8443),
            desafio_n3_id: None,
            desafio_n3_hash: &h_em8443,
            aplicada_em: 1_510,
        })
        .await
        .unwrap_err();
    assert_eq!(err_coberta.status, 409);
    assert_eq!(err_coberta.codigo, ERRO_EMERGENCIA_COBERTA_POR_FECHAR);

    let auditorias = repo.listar_auditoria_rede(50).await.unwrap();
    assert!(
        auditorias
            .iter()
            .any(|a| a.acao == "desativar_restricao_emergencia")
    );
}

// ── 7. Bloqueios, protegidos, delta idempotente, expiração fail-closed e escudos L4/L7 ──────

#[tokio::test]
async fn bloqueios_protegidos_delta_idempotente_expiracao_fail_closed_e_escudos() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // 1. Faixa reservada `sempre` recusada; privada recusada sem N3 e aceita com N3.
    let h_lo = hash_n3("lo");
    let p_lo = prova_n3_valida(ADMIN, &h_lo, 1_000);
    let err_lo = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-lo-00001",
            entrada: &EntradaNovoBloqueio {
                cidr: "127.0.0.1/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "nao pode".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: Some(&p_lo),
            desafio_n3_hash: Some(&h_lo),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 1_000,
        })
        .await
        .unwrap_err();
    assert_eq!(err_lo.status, 409);
    assert_eq!(err_lo.codigo, ERRO_BLOQUEIO_FAIXA_RESERVADA);

    let err_priv = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-priv-semn3",
            entrada: &EntradaNovoBloqueio {
                cidr: "10.0.0.5/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "privada sem n3".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 1_000,
        })
        .await
        .unwrap_err();
    assert_eq!(err_priv.codigo, ERRO_BLOQUEIO_FAIXA_RESERVADA);

    // 2. Proteção encerra bloqueios sobrepostos atomicamente e atualiza contador via gatilho recursivo.
    for (id, cidr) in [
        ("bloq-prot-001", "203.0.113.10/32"),
        ("bloq-prot-002", "203.0.113.20/32"),
        ("bloq-fora-003", "198.51.100.55/32"),
    ] {
        repo.inserir_bloqueio(EntradaPersistirBloqueio {
            id,
            entrada: &EntradaNovoBloqueio {
                cidr: cidr.to_owned(),
                camada: CamadaBloqueio::Ambas,
                origem: OrigemBloqueio::Manual,
                motivo: "teste".to_owned(),
                expira_em: Some(5_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 1_000,
        })
        .await
        .unwrap();
    }
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 3);

    let prot = repo
        .inserir_protegido(
            "prot-escritorio-01",
            "203.0.113.0/24",
            "escritório admin",
            &admin,
            1_010,
        )
        .await
        .unwrap();
    assert_eq!(prot.bloqueios_encerrados_ids.len(), 2);
    assert_eq!(prot.bloqueios_ativos_restantes, 1);
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    // Tentar bloquear dentro do protegido -> 409 rede.bloqueio_cobre_protegido.
    let err_prot = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-em-prot-01",
            entrada: &EntradaNovoBloqueio {
                cidr: "203.0.113.99/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "nao pode".to_owned(),
                expira_em: Some(5_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 1_020,
        })
        .await
        .unwrap_err();
    assert_eq!(err_prot.status, 409);
    assert_eq!(err_prot.codigo, ERRO_BLOQUEIO_COBRE_PROTEGIDO);

    // 3. Bloqueio amplo fora de alteração `bloqueio_amplo` -> 409 rede.bloqueio_amplo_sem_alteracao.
    let h_solto = hash_n3("amplo_solto");
    let p_solto = prova_n3_valida(ADMIN, &h_solto, 1_025);
    let err_amplo = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-amplo-solto",
            entrada: &EntradaNovoBloqueio {
                cidr: "198.51.0.0/16".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "amplo solto".to_owned(),
                expira_em: Some(5_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            ator: Some(&admin),
            prova_n3: Some(&p_solto),
            desafio_n3_hash: Some(&h_solto),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 1_025,
        })
        .await
        .unwrap_err();
    assert_eq!(err_amplo.status, 409);
    assert_eq!(err_amplo.codigo, ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO);

    // 4. Bloqueio delta idempotente (2× seguidas com mesmos IDs e mesmo instante).
    let itens_delta = vec![
        ItemDeltaAdicionarRepo {
            id: "bloq-delta-0001".to_owned(),
            cidr: "192.0.2.10/32".to_owned(),
            camada: CamadaBloqueio::L4,
            origem: OrigemBloqueio::Manual,
            motivo: "delta 1".to_owned(),
            expira_em: Some(2_600),
            confirmar_derrubar: false,
        },
        ItemDeltaAdicionarRepo {
            id: "bloq-delta-0002".to_owned(),
            cidr: "192.0.2.0/24".to_owned(),
            camada: CamadaBloqueio::Ambas,
            origem: OrigemBloqueio::Manual,
            motivo: "delta 2".to_owned(),
            expira_em: Some(5_000),
            confirmar_derrubar: false,
        },
    ];
    let rem_delta = vec!["198.51.100.55/32".to_owned()];

    let d1 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &itens_delta,
            remover_cidrs: &rem_delta,
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 2_000,
        })
        .await
        .unwrap();
    assert_eq!(d1.adicionados, 2);
    assert_eq!(d1.ja_existentes, 0);
    assert_eq!(d1.removidos, 1);
    assert_eq!(d1.bloqueios_ativos_total, 2);

    let d2 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &itens_delta,
            remover_cidrs: &rem_delta,
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 2_000,
        })
        .await
        .unwrap();
    assert_eq!(d2.adicionados, 0);
    assert_eq!(d2.ja_existentes, 2);
    assert_eq!(d2.removidos, 0);
    assert_eq!(d2.bloqueios_ativos_total, 2);

    // 5. Expiração fail-closed sob recuo de relógio (`agora_s < criado_em` nunca expira!).
    assert_eq!(repo.expirar_bloqueios_vencidos(1_500).await.unwrap(), 0);
    assert_eq!(
        repo.listar_bloqueios_ativos(1_500, None, 100)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(repo.expirar_bloqueios_vencidos(2_599).await.unwrap(), 0);
    assert_eq!(repo.expirar_bloqueios_vencidos(2_600).await.unwrap(), 1);
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    // 6. Escudos L4/L7: configuração com guarda N3 + auto-bloqueios com TTL + índice trie L7.
    let err_escudo_n3 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                escudo_l7: Some(ModoEscudo::Ligado),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            3_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err_escudo_n3.status, 403);
    assert_eq!(err_escudo_n3.codigo, ERRO_REQUER_NIVEL3);

    let h_esc = hash_n3("escudos");
    let p_esc = prova_n3_valida(ADMIN, &h_esc, 3_001);
    repo.atualizar_config_simples(
        &EntradaConfigSimplesRede {
            escudo_l7: Some(ModoEscudo::Ligado),
            escudo_l7_por_min: Some(600),
            escudo_l7_por_hora: Some(6_000),
            escudo_l4: Some(ModoEscudo::Ligado),
            escudo_l4_novas_por_min: Some(25),
            ..EntradaConfigSimplesRede::default()
        },
        &admin,
        Some(&p_esc),
        Some(&h_esc),
        3_001,
    )
    .await
    .unwrap();

    let cidr_v4_auto = CidrCanonico::parse("198.51.100.77/32").unwrap();
    let cidr_v6_auto = CidrCanonico::parse("2001:db8:abcd::/64").unwrap();

    repo.registrar_bloqueio_automatico_escudo(
        "bloq-auto-l7-01",
        &cidr_v4_auto,
        OrigemBloqueio::AutoL7,
        "rajada http 401",
        900,
        &[],
        &[],
        &[],
        3_010,
    )
    .await
    .unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-auto-l4-01",
        &cidr_v6_auto,
        OrigemBloqueio::AutoL4,
        "rajada syn v6 /64",
        600,
        &[],
        &[],
        &[],
        3_010,
    )
    .await
    .unwrap();
    repo.registrar_evento_escudo_observado(
        CamadaBloqueio::L7,
        &cidr_v4_auto,
        "modo observar teste",
        3_015,
    )
    .await
    .unwrap();

    let resumo = repo.obter_resumo_escudos(3_020).await.unwrap();
    assert_eq!(resumo.escudo_l7.modo, ModoEscudo::Ligado);
    assert_eq!(resumo.escudo_l4.modo, ModoEscudo::Ligado);
    assert_eq!(resumo.ativos_auto_l7, 1);
    assert_eq!(resumo.ativos_auto_l4, 1);
    assert_eq!(resumo.ativos_manual, 1);
    assert_eq!(resumo.bloqueios_ativos_total, 3);
    assert!(resumo.eventos_escudo_24h >= 3);

    // Trie L7 carregada diretamente do SQLite barra IPv4 e IPv4-mapped `::ffff:`.
    let trie_l7 = repo.carregar_indice_bloqueios_l7(3_020).await.unwrap();
    let err_l7 = trie_l7
        .decidir_requisicao_http(Some(IpAddr::V6(
            "::ffff:198.51.100.77".parse::<Ipv6Addr>().unwrap(),
        )))
        .unwrap_err();
    assert_eq!(err_l7.status, 403);
    assert_eq!(err_l7.codigo, ERRO_ORIGEM_BLOQUEADA);
    assert!(
        trie_l7
            .decidir_requisicao_http(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78))))
            .is_ok()
    );

    // Desbloqueio de bloqueio amplo confirmado exige Nível 3 e cria versão nova em 1 fase (C11-21.2).
    let tok_amp = token_teste("amplo_desbloq");
    let h_ampd = hash_n3("ampd");
    let p_ampd = prova_n3_valida(ADMIN, &h_ampd, 3_100);
    let alt_amp = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-amplo-desbloq-01",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok_amp,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_ampd),
            desafio_n3_id: None,
            desafio_n3_hash: &h_ampd,
            ajudante_operacao_id: None,
            aplicada_em: 3_100,
        })
        .await
        .unwrap();
    let p_ampd_ins = prova_n3_valida(ADMIN, &h_ampd, 3_101);
    repo.inserir_bloqueio(EntradaPersistirBloqueio {
        id: "bloq-amplo-desb",
        entrada: &EntradaNovoBloqueio {
            cidr: "198.51.0.0/16".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "amplo L7".to_owned(),
            expira_em: Some(10_000),
            confirmar_derrubar: false,
            alteracao_id: Some(alt_amp.alteracao.id.clone()),
        },
        ator: Some(&admin),
        prova_n3: Some(&p_ampd_ins),
        desafio_n3_hash: Some(&h_ampd),
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 3_101,
    })
    .await
    .unwrap();
    repo.marcar_aplicacao_ok(&alt_amp.alteracao.id, None, 3_102)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_amp.alteracao.id,
        token: &tok_amp,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 3_105,
    })
    .await
    .unwrap();

    let err_desb_sem_n3 = repo
        .desbloquear_por_id("bloq-amplo-desb", &admin, None, None, None, 3_110)
        .await
        .unwrap_err();
    assert_eq!(err_desb_sem_n3.status, 403);
    assert_eq!(err_desb_sem_n3.codigo, ERRO_REQUER_NIVEL3);

    let h_desb = hash_n3("desb_amp");
    let p_desb = prova_n3_valida(ADMIN, &h_desb, 3_111);
    let desb_ok = repo
        .desbloquear_por_id(
            "bloq-amplo-desb",
            &admin,
            Some(&p_desb),
            Some(&h_desb),
            None,
            3_111,
        )
        .await
        .unwrap();
    assert!(desb_ok.era_amplo);
    assert!(desb_ok.nova_politica_versao.is_some());
}

// ── 8. Banda (classes/limites/piso interativo), marcos, séries, Windows/macOS e overflow ────

#[tokio::test]
async fn banda_marcos_series_windows_macos_retencao_overflow_e_exposicao() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // 1. Liga banda em 10 Mbit/s via 2 fases (`interativo = 20%` -> 2 Mbit/s efetivos OK!).
    let mut doc_banda = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
    doc_banda.banda_ligada = true;
    doc_banda.link_subida_kbit = Some(10_000);
    doc_banda.link_descida_kbit = Some(10_000);
    doc_banda.classes_banda = Some(vec![
        ClasseBandaDocumento {
            classe: "interativo".to_owned(),
            garantia_pct: 20,
            teto_pct: 100,
            prioridade: 0,
        },
        ClasseBandaDocumento {
            classe: "servicos".to_owned(),
            garantia_pct: 30,
            teto_pct: 100,
            prioridade: 2,
        },
        ClasseBandaDocumento {
            classe: "agentes".to_owned(),
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 3,
        },
        ClasseBandaDocumento {
            classe: "outros".to_owned(),
            garantia_pct: 15,
            teto_pct: 100,
            prioridade: 4,
        },
        ClasseBandaDocumento {
            classe: "pesado".to_owned(),
            garantia_pct: 10,
            teto_pct: 60,
            prioridade: 6,
        },
    ]);
    let tok_b = token_teste("banda_raiz_10m");
    let h_b1 = hash_n3("banda1");
    let p_b1 = prova_n3_valida(ADMIN, &h_b1, 5_000);
    let ab_b = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-banda-raiz-0001",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc_banda,
            token_confirmacao: &tok_b,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_b1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_b1,
            ajudante_operacao_id: None,
            aplicada_em: 5_000,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&ab_b.alteracao.id, None, 5_001)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &ab_b.alteracao.id,
        token: &tok_b,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_005,
    })
    .await
    .unwrap();
    assert!(repo.obter_config().await.unwrap().banda_ligada);

    // Reduzir `interativo` para 15% em 10 Mbit/s (1,5 Mbit/s < 2 Mbit/s) -> 409 piso interativo.
    let h_cls_10 = hash_n3("cls10");
    let p_cls_10 = prova_n3_valida(ADMIN, &h_cls_10, 5_010);
    let tok_cls_10 = token_teste("cls10");
    let err_piso = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-cls-piso-001",
            classes: &[
                ConfigClasseBanda {
                    classe: ClasseBanda::Interativo,
                    garantia_pct: 15,
                    teto_pct: 100,
                    prioridade: 0,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Servicos,
                    garantia_pct: 35,
                    teto_pct: 100,
                    prioridade: 2,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Agentes,
                    garantia_pct: 25,
                    teto_pct: 100,
                    prioridade: 3,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Outros,
                    garantia_pct: 15,
                    teto_pct: 100,
                    prioridade: 4,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Pesado,
                    garantia_pct: 10,
                    teto_pct: 60,
                    prioridade: 6,
                },
            ],
            token_confirmacao: &tok_cls_10,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_cls_10),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cls_10,
            aplicada_em: 5_010,
        })
        .await
        .unwrap_err();
    assert_eq!(err_piso.status, 409);
    assert_eq!(err_piso.codigo, ERRO_INTERATIVO_ABAIXO_DO_PISO);

    // Soma > 100% -> 400 rede.garantias_acima_de_100.
    let h_cls_11 = hash_n3("cls11");
    let p_cls_11 = prova_n3_valida(ADMIN, &h_cls_11, 5_011);
    let tok_cls_11 = token_teste("cls11");
    let err_soma = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-cls-soma-001",
            classes: &[
                ConfigClasseBanda {
                    classe: ClasseBanda::Interativo,
                    garantia_pct: 30,
                    teto_pct: 100,
                    prioridade: 0,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Servicos,
                    garantia_pct: 30,
                    teto_pct: 100,
                    prioridade: 2,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Agentes,
                    garantia_pct: 25,
                    teto_pct: 100,
                    prioridade: 3,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Outros,
                    garantia_pct: 15,
                    teto_pct: 100,
                    prioridade: 4,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Pesado,
                    garantia_pct: 10,
                    teto_pct: 60,
                    prioridade: 6,
                },
            ],
            token_confirmacao: &tok_cls_11,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_cls_11),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cls_11,
            aplicada_em: 5_011,
        })
        .await
        .unwrap_err();
    assert_eq!(err_soma.status, 400);
    assert_eq!(err_soma.codigo, ERRO_GARANTIAS_ACIMA_DE_100);

    // Redistribuição válida somando 100% em 2 fases (sobe `interativo` 20 -> 25 e desce `servicos`
    // 30 -> 25): Fase 1 preserva `rede_classes` atual; Fase 2 (`confirmar_alteracao`) aplica em
    // ordem reduções-primeiro sem disparo espúrio do gatilho FOR EACH ROW!
    let h_cls_12 = hash_n3("cls12");
    let p_cls_12 = prova_n3_valida(ADMIN, &h_cls_12, 5_012);
    let tok_cls_12 = token_teste("cls12");
    let alt_cls = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-cls-valid-01",
            classes: &[
                ConfigClasseBanda {
                    classe: ClasseBanda::Interativo,
                    garantia_pct: 25,
                    teto_pct: 100,
                    prioridade: 0,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Servicos,
                    garantia_pct: 25,
                    teto_pct: 100,
                    prioridade: 2,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Agentes,
                    garantia_pct: 25,
                    teto_pct: 100,
                    prioridade: 3,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Outros,
                    garantia_pct: 15,
                    teto_pct: 100,
                    prioridade: 4,
                },
                ConfigClasseBanda {
                    classe: ClasseBanda::Pesado,
                    garantia_pct: 10,
                    teto_pct: 60,
                    prioridade: 6,
                },
            ],
            token_confirmacao: &tok_cls_12,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_cls_12),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cls_12,
            aplicada_em: 5_012,
        })
        .await
        .unwrap();
    assert_eq!(alt_cls.alteracao.tipo, TipoAlteracaoRede::BandaRaiz);
    repo.marcar_aplicacao_ok(&alt_cls.alteracao.id, None, 5_013)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_cls.alteracao.id,
        token: &tok_cls_12,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_014,
    })
    .await
    .unwrap();
    let classes_novas = repo.listar_classes_banda().await.unwrap();
    assert_eq!(
        classes_novas
            .iter()
            .find(|c| c.classe == ClasseBanda::Interativo)
            .unwrap()
            .garantia_pct,
        25
    );

    // Limites por item (`rede_limites`): porta de emergência recusada, app aceito e atualizado.
    let ctx_int = ContextoAlvosInterativos {
        porta_emergencia: 22,
        unidade_tunel_borda: Some("orq-tunel.service".to_owned()),
        unidade_servico: "orq-servico.service".to_owned(),
        unidades_nos: vec![],
        portas_nos: vec![],
    };
    let err_lim_em = repo
        .inserir_limite_banda(
            "lim-em-00001",
            &EntradaLimiteItem {
                alvo_tipo: AlvoLimiteTipo::PortaLocal,
                alvo_ref: "tcp:22".to_owned(),
                classe: ClasseBanda::Pesado,
                teto_saida_kbit: Some(1_000),
                teto_entrada_kbit: None,
                cota_mensal_bytes: None,
                cota_acao: AcaoCotaItem::Avisar,
                cota_limitar_kbit: None,
            },
            &admin,
            &ctx_int,
            5_020,
        )
        .await
        .unwrap_err();
    assert_eq!(err_lim_em.status, 409);
    assert_eq!(err_lim_em.codigo, ERRO_ITEM_INTERATIVO);

    let lim_ok = repo
        .inserir_limite_banda(
            "lim-app-0001",
            &EntradaLimiteItem {
                alvo_tipo: AlvoLimiteTipo::PortaLocal,
                alvo_ref: "tcp:8080".to_owned(),
                classe: ClasseBanda::Servicos,
                teto_saida_kbit: Some(2_000),
                teto_entrada_kbit: Some(4_000),
                cota_mensal_bytes: Some(200_000_000),
                cota_acao: AcaoCotaItem::Limitar,
                cota_limitar_kbit: Some(512),
            },
            &admin,
            &ctx_int,
            5_021,
        )
        .await
        .unwrap();
    assert_eq!(lim_ok.teto_saida_kbit, Some(2_000));

    // Trocar porta de emergência para 8080 (já em `rede_limites`) -> 409 rede.item_interativo.
    let tok_em_lim = token_teste("emerg_em_limites");
    let h_emlim = hash_n3("emlim");
    let p_emlim = prova_n3_valida(ADMIN, &h_emlim, 5_025);
    let err_em_lim = repo
        .abrir_alteracao_emergencia(EntradaAlteracaoEmergencia {
            alteracao_id: "alt-emerg-lim-0001",
            porta_nova: 8080,
            origens_brutas: &["qualquer".to_owned()],
            portas_emergencia_descobertas: &[22, 8080],
            token_confirmacao: &tok_em_lim,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_emlim),
            desafio_n3_id: None,
            desafio_n3_hash: &h_emlim,
            aplicada_em: 5_025,
        })
        .await
        .unwrap_err();
    assert_eq!(err_em_lim.status, 409);
    assert_eq!(err_em_lim.codigo, ERRO_ITEM_INTERATIVO);

    // 2. Marcos WAN (`rede_marcos_interface`): upsert `ON CONFLICT` + guarda contra overflow `u64`.
    let m1 = repo
        .gravar_marco_interface(&MarcoInterfaceWan {
            interface: "eth0".to_owned(),
            boot_id: BOOT_ID_A.to_owned(),
            rx_bytes: 1_000_000,
            tx_bytes: 500_000,
            gravado_em: 5_100,
        })
        .await
        .unwrap();
    assert_eq!(m1.rx_bytes, 1_000_000);
    let m2 = repo
        .gravar_marco_interface(&MarcoInterfaceWan {
            interface: "eth0".to_owned(),
            boot_id: BOOT_ID_B.to_owned(),
            rx_bytes: 2_500_000,
            tx_bytes: 750_000,
            gravado_em: 5_400,
        })
        .await
        .unwrap();
    assert_eq!(m2.boot_id, BOOT_ID_B);
    assert_eq!(
        repo.obter_marco_interface("eth0")
            .await
            .unwrap()
            .unwrap()
            .tx_bytes,
        750_000
    );
    let err_ovf_marco = repo
        .gravar_marco_interface(&MarcoInterfaceWan {
            interface: "eth0".to_owned(),
            boot_id: BOOT_ID_B.to_owned(),
            rx_bytes: u64::MAX,
            tx_bytes: 1,
            gravado_em: 5_401,
        })
        .await
        .unwrap_err();
    assert_eq!(err_ovf_marco.status, 400);

    // 3. Interfaces de nós Windows/macOS (`C11-35.1`): aceita espaços ("Ethernet 2", "Wi-Fi", "en0").
    let base_ts = 1_700_006_400i64; // 19676 * 86400 (múltiplo exato de dia, hora e minuto UTC)
    let ifaces_no = repo
        .registrar_estado_rede_no(
            "pc-win-01",
            &EstadoRedeNo {
                interfaces: vec![
                    InterfaceEstadoNo {
                        nome: "Ethernet 2".to_owned(),
                        bytes_recebidos: 120_000,
                        bytes_enviados: 45_000,
                        rota_padrao: true,
                    },
                    InterfaceEstadoNo {
                        nome: "Wi-Fi".to_owned(),
                        bytes_recebidos: 30_000,
                        bytes_enviados: 10_000,
                        rota_padrao: false,
                    },
                    InterfaceEstadoNo {
                        nome: "en0".to_owned(),
                        bytes_recebidos: 8_000,
                        bytes_enviados: 2_000,
                        rota_padrao: false,
                    },
                ],
                lido_em: base_ts + 17,
            },
            GraoUsoRede::Minuto,
        )
        .await
        .unwrap();
    assert_eq!(ifaces_no.len(), 3);
    assert_eq!(ifaces_no[0].entidade_ref, "no:pc-win-01:Ethernet 2");

    // Nome com caractere de controle recusado.
    let err_ctrl = repo
        .registrar_estado_rede_no(
            "pc-win-01",
            &EstadoRedeNo {
                interfaces: vec![InterfaceEstadoNo {
                    nome: "Wi-Fi\nmalicioso".to_owned(),
                    bytes_recebidos: 1,
                    bytes_enviados: 1,
                    rota_padrao: false,
                }],
                lido_em: base_ts,
            },
            GraoUsoRede::Minuto,
        )
        .await
        .unwrap_err();
    assert_eq!(err_ctrl.status, 400);

    // 4. Cardinalidade (100 entidades -> WAN + 64 + outros) e aritmética saturada sem overflow!
    let mut lote_100 = Vec::with_capacity(101);
    lote_100.push(AmostraBalde {
        entidade_tipo: TipoEntidadeRede::Interface,
        entidade_ref: "eth0".to_owned(),
        bytes_entrada: (i64::MAX as u64) - 10,
        bytes_saida: 100,
        inclui_laco: false,
    });
    for i in 0..100u32 {
        lote_100.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: format!("app-{i:03}"),
            bytes_entrada: u64::from(1_000 + i * 10),
            bytes_saida: u64::from(500 + i),
            inclui_laco: true,
        });
    }
    let gravadas = repo
        .registrar_amostras_balde(GraoUsoRede::Minuto, base_ts + 120, Some("eth0"), lote_100)
        .await
        .unwrap();
    assert_eq!(gravadas, 66, "WAN + 64 maiores + 1 linha outros");

    // Segundo upsert no mesmo balde tentando estourar i64::MAX -> satura limpo em i64::MAX!
    repo.registrar_amostras_balde(
        GraoUsoRede::Minuto,
        base_ts + 125,
        Some("eth0"),
        vec![AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Interface,
            entidade_ref: "eth0".to_owned(),
            bytes_entrada: 5_000,
            bytes_saida: 250,
            inclui_laco: false,
        }],
    )
    .await
    .unwrap();

    // Agregação minuto -> hora -> dia + soma WAN saturada sem overflow.
    let agg_h = repo
        .agregar_minuto_para_hora(base_ts + 120, Some("eth0"))
        .await
        .unwrap();
    assert!(agg_h >= 66);
    let (wan_ent, wan_sai) = repo
        .somar_consumo_wan_horas("eth0", base_ts, base_ts + 3_600)
        .await
        .unwrap();
    assert_eq!(wan_ent, i64::MAX as u64);
    assert_eq!(wan_sai, 350);

    let agg_d = repo
        .agregar_hora_para_dia(base_ts, Some("eth0"))
        .await
        .unwrap();
    assert!(agg_d >= 66);

    // 5. Consulta com isolamento de membro (`C11-09.3`), bloqueio `so_apps` e janela máxima.
    let mut apps_por_dono = HashMap::new();
    apps_por_dono.insert("app-099".to_owned(), MEMBRO.to_owned());
    apps_por_dono.insert("app-098".to_owned(), ADMIN.to_owned());
    let donos = MapaDonosEntidades {
        apps_por_dono,
        ..MapaDonosEntidades::default()
    };

    let ator_so_apps = AtorRede {
        pessoa: MEMBRO.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Usuario,
        escopo_acesso: EscopoAcessoRede::SoApps,
        escopo_aparelho: EscopoAparelhoRede::Operacao,
        conta_ativa: true,
        dois_fatores_pendente: false,
    };
    let err_so_apps = repo
        .consultar_uso_rede(
            &ator_so_apps,
            &donos,
            &ConsultaUsoRede {
                de: base_ts,
                ate: base_ts + 3_600,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 50,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_so_apps.status, 403);
    assert_eq!(err_so_apps.codigo, ERRO_SOMENTE_APPS);

    let ator_membro = AtorRede {
        pessoa: MEMBRO.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Usuario,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Operacao,
        conta_ativa: true,
        dois_fatores_pendente: false,
    };
    let series_membro = repo
        .consultar_uso_rede(
            &ator_membro,
            &donos,
            &ConsultaUsoRede {
                de: base_ts,
                ate: base_ts + 3_600,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 50,
            },
        )
        .await
        .unwrap();
    assert_eq!(series_membro.len(), 1);
    assert_eq!(series_membro[0].entidade_ref, "app-099");

    // Janela acima de 48h para grão minuto -> 400 rede.janela_invalida.
    let ator_admin = AtorRede {
        pessoa: ADMIN.to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Administrador,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: true,
        dois_fatores_pendente: false,
    };
    let err_jan = repo
        .consultar_uso_rede(
            &ator_admin,
            &donos,
            &ConsultaUsoRede {
                de: base_ts,
                ate: base_ts + 48 * 3_600 + 60,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 10,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_jan.status, 400);
    assert_eq!(err_jan.codigo, ERRO_JANELA_INVALIDA);

    // 6. Limpeza de retenção limitada por lote (sem varredura ilimitada, C11-10.3).
    let agora_futuro = base_ts + 49 * 3_600;
    let apagadas_lote = repo
        .limpar_amostras_expiradas(GraoUsoRede::Minuto, agora_futuro, 5)
        .await
        .unwrap();
    assert_eq!(apagadas_lote, 5);
    let apagadas_resto = repo
        .limpar_amostras_expiradas(GraoUsoRede::Minuto, agora_futuro, 5_000)
        .await
        .unwrap();
    assert!(apagadas_resto > 0);
    assert_eq!(
        repo.limpar_amostras_expiradas(GraoUsoRede::Minuto, agora_futuro, 5_000)
            .await
            .unwrap(),
        0
    );

    // 7. Histórico de exposição (`rede_exposicao_hist`) com diff incremental (`C11-34`).
    let diff1 = repo
        .registrar_auditoria_exposicao(
            6_000,
            &[
                ItemExposicao {
                    item_chave: "tcp:0.0.0.0:8080:servico".to_owned(),
                    situacao: SituacaoExposicao::Exposto,
                },
                ItemExposicao {
                    item_chave: "tcp:127.0.0.1:9000:interno".to_owned(),
                    situacao: SituacaoExposicao::SoLaco,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(diff1.itens_novos_expostos.len(), 1);
    assert_eq!(
        diff1.itens_novos_expostos[0].item_chave,
        "tcp:0.0.0.0:8080:servico"
    );

    let diff2 = repo
        .registrar_auditoria_exposicao(
            6_900,
            &[
                ItemExposicao {
                    item_chave: "tcp:0.0.0.0:8080:servico".to_owned(),
                    situacao: SituacaoExposicao::Exposto,
                },
                ItemExposicao {
                    item_chave: "tcp:0.0.0.0:5432:conteiner-pg".to_owned(),
                    situacao: SituacaoExposicao::ExpostoPorConteiner,
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(diff2.itens_novos_expostos.len(), 1);
    assert_eq!(
        diff2.itens_novos_expostos[0].item_chave,
        "tcp:0.0.0.0:5432:conteiner-pg"
    );

    let (ts_ult, ult_itens) = repo.listar_ultima_exposicao().await.unwrap();
    assert_eq!(ts_ult, Some(6_900));
    assert_eq!(ult_itens.len(), 2);
    assert!(
        ult_itens
            .iter()
            .any(|i| i.item_chave == "tcp:0.0.0.0:5432:conteiner-pg" && i.novo)
    );
    assert!(
        ult_itens
            .iter()
            .any(|i| i.item_chave == "tcp:0.0.0.0:8080:servico" && !i.novo)
    );

    // 8. Atualização de configuração simples com trava otimista `etag_base` + cota `limitar_pesado`.
    let cfg_atual = repo.obter_config().await.unwrap();
    let cfg_ok = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(cfg_atual.etag.clone()),
                cota_mensal_bytes: Some(Some(10 * 1_073_741_824)),
                cota_direcao: Some(DirecaoCota::Soma),
                cota_acao: Some(AcaoCota::LimitarPesado),
                cota_limitar_kbit: Some(5_000),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            7_000,
        )
        .await
        .unwrap();
    assert_ne!(cfg_ok.etag, cfg_atual.etag);
    let err_etag = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(cfg_atual.etag),
                intervalo_coleta_s: Some(15),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            7_001,
        )
        .await
        .unwrap_err();
    assert_eq!(err_etag.status, 409);

    verificar_integridade_sqlite(repo.pool_nucleo())
        .await
        .unwrap();
    verificar_integridade_sqlite(repo.pool_eventos())
        .await
        .unwrap();
}

// ── Regressões R2 (auditoria: #1..#4, M1..M3, B1) ─────────────────────────────────────

#[tokio::test]
async fn r2_achado_1_autorizacao_mutacoes_leitura_n3_e_consulta_uso() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let operacao = ator_operacao();
    ativar_firewall_ufw(&repo, 1_000).await;

    // Prepara recursos reais: porta ativa, protegido, bloqueio específico, bloqueio amplo, limite,
    // alteração aberta (para confirmar/cancelar) e amostras de tráfego.
    let tok_p = token_teste("r2_a1_porta");
    let h_p = hash_n3("r2_a1_p");
    let p_p = prova_n3_valida(ADMIN, &h_p, 1_100);
    let porta_ab = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-r2-a1-01",
            alteracao_id: "alt-r2-a1-porta01",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8081,
                porta_fim: None,
                origens: vec!["203.0.113.0/24".to_owned()],
                gancho: None,
                comentario: Some("r2".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_p),
            desafio_n3_id: None,
            desafio_n3_hash: &h_p,
            aplicada_em: 1_100,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&porta_ab.aberta.alteracao.id, None, 1_101)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &porta_ab.aberta.alteracao.id,
        token: &tok_p,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_105,
    })
    .await
    .unwrap();

    repo.inserir_protegido(
        "prot-r2-a1-01",
        "203.0.113.1/32",
        "escritorio",
        &admin,
        1_110,
    )
    .await
    .unwrap();

    repo.inserir_bloqueio(EntradaPersistirBloqueio {
        id: "bloq-r2-esp-01",
        entrada: &EntradaNovoBloqueio {
            cidr: "198.51.100.11/32".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "esp".to_owned(),
            expira_em: Some(9_000),
            confirmar_derrubar: false,
            alteracao_id: None,
        },
        ator: Some(&admin),
        prova_n3: None,
        desafio_n3_hash: None,
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 1_111,
    })
    .await
    .unwrap();

    let ctx_int = ContextoAlvosInterativos {
        porta_emergencia: 22,
        unidade_tunel_borda: None,
        unidade_servico: "orq-servico.service".to_owned(),
        unidades_nos: vec![],
        portas_nos: vec![],
    };
    let lim_item = EntradaLimiteItem {
        alvo_tipo: AlvoLimiteTipo::App,
        alvo_ref: "app-r2-a1".to_owned(),
        classe: ClasseBanda::Servicos,
        teto_saida_kbit: Some(2_000),
        teto_entrada_kbit: None,
        cota_mensal_bytes: None,
        cota_acao: AcaoCotaItem::Avisar,
        cota_limitar_kbit: None,
    };
    repo.inserir_limite_banda("lim-r2-a1-01", &lim_item, &admin, &ctx_int, 1_112)
        .await
        .unwrap();

    let classes_validas = [
        ConfigClasseBanda {
            classe: ClasseBanda::Interativo,
            garantia_pct: 20,
            teto_pct: 100,
            prioridade: 0,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Servicos,
            garantia_pct: 30,
            teto_pct: 100,
            prioridade: 2,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Agentes,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 3,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Outros,
            garantia_pct: 15,
            teto_pct: 100,
            prioridade: 4,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Pesado,
            garantia_pct: 10,
            teto_pct: 60,
            prioridade: 6,
        },
    ];

    let atores_negados: Vec<(AtorRede, u16, &str)> = vec![
        (ator_membro(), 403, ERRO_REQUER_ADMINISTRADOR),
        (ator_so_apps(), 403, ERRO_SOMENTE_APPS),
        (ator_suspenso(), 401, ERRO_NAO_AUTENTICADO),
        (ator_suspenso_forjado_ativo(), 401, ERRO_NAO_AUTENTICADO),
        (ator_2fa_pendente(), 403, ERRO_DOIS_FATORES_PENDENTE),
        (ator_leitura(), 403, ERRO_APARELHO_SOMENTE_LEITURA),
    ];

    let agora_mut = 1_200;
    for (ator, status_esp, cod_esp) in &atores_negados {
        let h_neg = hash_n3("neg");
        let p_n3 = prova_n3_valida(&ator.pessoa, &h_neg, agora_mut);
        let tok_neg = token_teste("cls_neg");

        let e_cfg = repo
            .atualizar_config_simples(
                &EntradaConfigSimplesRede {
                    intervalo_coleta_s: Some(15),
                    ..EntradaConfigSimplesRede::default()
                },
                ator,
                None,
                None,
                agora_mut,
            )
            .await
            .unwrap_err();
        assert_eq!(
            (e_cfg.status, e_cfg.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_rem_porta = repo
            .remover_regra_porta("porta-r2-a1-01", ator, Some(&p_n3), &h_neg, &[], agora_mut)
            .await
            .unwrap_err();
        assert_eq!(
            (e_rem_porta.status, e_rem_porta.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_rem_prot = repo
            .remover_protegido("prot-r2-a1-01", ator, agora_mut)
            .await
            .unwrap_err();
        assert_eq!(
            (e_rem_prot.status, e_rem_prot.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_desb = repo
            .desbloquear_por_id(
                "bloq-r2-esp-01",
                ator,
                Some(&p_n3),
                Some(&h_neg),
                None,
                agora_mut,
            )
            .await
            .unwrap_err();
        assert_eq!(
            (e_desb.status, e_desb.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let rem_vec = vec!["198.51.100.11/32".to_owned()];
        let e_delta = repo
            .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
                adicionar: &[],
                remover_cidrs: &rem_vec,
                camada_remocao: None,
                ator: Some(ator),
                prova_n3: None,
                desafio_n3_hash: None,
                protegidos_ajudante: &[],
                protecoes_dinamicas: &[],
                ips_locais_maquina: &[],
                agora_s: agora_mut,
            })
            .await
            .unwrap_err();
        assert_eq!(
            (e_delta.status, e_delta.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_cls = repo
            .atualizar_classes_banda(EntradaAtualizarClassesBanda {
                alteracao_id: "alt-cls-neg-0001",
                classes: &classes_validas,
                token_confirmacao: &tok_neg,
                prazo_reversao_s: Some(60),
                ator,
                prova_n3: Some(&p_n3),
                desafio_n3_id: None,
                desafio_n3_hash: &h_neg,
                aplicada_em: agora_mut,
            })
            .await
            .unwrap_err();
        assert_eq!(
            (e_cls.status, e_cls.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_upd_lim = repo
            .atualizar_limite_banda("lim-r2-a1-01", &lim_item, ator, &ctx_int, agora_mut)
            .await
            .unwrap_err();
        assert_eq!(
            (e_upd_lim.status, e_upd_lim.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_rem_lim = repo
            .remover_limite_banda("lim-r2-a1-01", ator, agora_mut)
            .await
            .unwrap_err();
        assert_eq!(
            (e_rem_lim.status, e_rem_lim.codigo.as_str()),
            (*status_esp, *cod_esp)
        );
    }

    // `bloqueio_delta::remover` com `ator: None` também é recusado (`401 acesso.nao_autenticado`).
    let e_delta_anon = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &[],
            remover_cidrs: &["198.51.100.11/32".to_owned()],
            camada_remocao: None,
            ator: None,
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: agora_mut,
        })
        .await
        .unwrap_err();
    assert_eq!(e_delta_anon.status, 401);
    assert_eq!(e_delta_anon.codigo, ERRO_NAO_AUTENTICADO);

    // `remover_regra_porta` e `atualizar_classes_banda` sem N3 (ou em aparelho `Operacao`) -> 403 N3.
    let h_sem = hash_n3("sem_n3");
    let e_porta_sem_n3 = repo
        .remover_regra_porta("porta-r2-a1-01", &admin, None, &h_sem, &[], agora_mut)
        .await
        .unwrap_err();
    assert_eq!(e_porta_sem_n3.status, 403);
    assert_eq!(e_porta_sem_n3.codigo, ERRO_REQUER_NIVEL3);

    let h_op = hash_n3("op");
    let p_op = prova_n3_valida(ADMIN, &h_op, agora_mut);
    let e_porta_op = repo
        .remover_regra_porta(
            "porta-r2-a1-01",
            &operacao,
            Some(&p_op),
            &h_op,
            &[],
            agora_mut,
        )
        .await
        .unwrap_err();
    assert_eq!(e_porta_op.status, 403);
    assert_eq!(e_porta_op.codigo, ERRO_REQUER_NIVEL3);

    let tok_sem_n3 = token_teste("cls_sem_n3");
    let e_cls_sem_n3 = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-cls-sem-n3-1",
            classes: &classes_validas,
            token_confirmacao: &tok_sem_n3,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: None,
            desafio_n3_id: None,
            desafio_n3_hash: &h_sem,
            aplicada_em: agora_mut,
        })
        .await
        .unwrap_err();
    assert_eq!(e_cls_sem_n3.status, 403);
    assert_eq!(e_cls_sem_n3.codigo, ERRO_REQUER_NIVEL3);

    // Abre alteração para testar `confirmar_alteracao` e `cancelar_alteracao` contra todos os perfis.
    let tok_cc = token_teste("r2_a1_cc");
    let h_cc = hash_n3("r2_a1_cc");
    let p_cc = prova_n3_valida(ADMIN, &h_cc, 1_300);
    let alt_cc = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-a1-cc0001",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok_cc,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(90),
            ator: &admin,
            prova_n3: Some(&p_cc),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cc,
            ajudante_operacao_id: None,
            aplicada_em: 1_300,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&alt_cc.alteracao.id, None, 1_301)
        .await
        .unwrap();

    for (ator, status_esp, cod_esp) in &atores_negados {
        let e_conf = repo
            .confirmar_alteracao(EntradaConfirmarAlteracao {
                alteracao_id: &alt_cc.alteracao.id,
                token: &tok_cc,
                ator,
                origem_confirmacao: None,
                ips_locais_maquina: &[],
                provas_kernel: &ConjuntosProvaKernel::default(),
                porta_emergencia_anterior_transitoria: None,
                agora_s: 1_310,
            })
            .await
            .unwrap_err();
        assert_eq!(
            (e_conf.status, e_conf.codigo.as_str()),
            (*status_esp, *cod_esp)
        );

        let e_canc = repo
            .cancelar_alteracao(&alt_cc.alteracao.id, ator, "tentativa negada", 1_310)
            .await
            .unwrap_err();
        assert_eq!(
            (e_canc.status, e_canc.codigo.as_str()),
            (*status_esp, *cod_esp)
        );
    }
    // Alteração segue aberta após todas as tentativas negadas.
    assert!(repo.obter_alteracao_aberta().await.unwrap().is_some());

    // `consultar_uso_rede` recusa `conta_ativa = false` (401) e `dois_fatores_pendente = true` (403).
    let consulta = ConsultaUsoRede {
        de: 1_700_006_400,
        ate: 1_700_010_000,
        grao: GraoUsoRede::Minuto,
        por: None,
        limite: 10,
    };
    let donos = MapaDonosEntidades::default();
    let e_inativa = repo
        .consultar_uso_rede(&ator_suspenso(), &donos, &consulta)
        .await
        .unwrap_err();
    assert_eq!(e_inativa.status, 401);
    assert_eq!(e_inativa.codigo, ERRO_NAO_AUTENTICADO);

    let e_2fa = repo
        .consultar_uso_rede(&ator_2fa_pendente(), &donos, &consulta)
        .await
        .unwrap_err();
    assert_eq!(e_2fa.status, 403);
    assert_eq!(e_2fa.codigo, ERRO_DOIS_FATORES_PENDENTE);
}

#[tokio::test]
async fn r2_achado_2_bypass_prova_ssh_bloqueio_amplo_l4_ambas() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // 1. `abrir_alteracao_duas_fases` com `BloqueioAmplo`, `exige_prova_ssh: false` e doc contendo
    //    L4 ou Ambas -> recusado com `409` (`C11-19.1`).
    for (tag, camada_pol) in [
        ("l4", CamadaBloqueioPolitica::L4),
        ("ambas", CamadaBloqueioPolitica::Ambas),
    ] {
        let mut doc = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
        doc.bloqueios_amplos.push(BloqueioAmploDocumento {
            cidr: "198.51.0.0/16".to_owned(),
            camada: camada_pol,
            expira_em: Some(20_000),
        });
        let tok = token_teste(&format!("bypass_open_{tag}"));
        let h = hash_n3(&format!("bypass_open_{tag}"));
        let p = prova_n3_valida(ADMIN, &h, 2_000);
        let err = repo
            .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
                alteracao_id: &format!("alt-bypass-open-{tag}"),
                tipo: TipoAlteracaoRede::BloqueioAmplo,
                motivo: MotivoPolitica::BloqueioAmplo,
                documento: doc,
                token_confirmacao: &tok,
                exige_prova_ssh: false,
                prazo_reversao_s: Some(60),
                ator: &admin,
                prova_n3: Some(&p),
                desafio_n3_id: None,
                desafio_n3_hash: &h,
                ajudante_operacao_id: None,
                aplicada_em: 2_000,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status, 409, "esperava 409 para {tag}");
        assert_eq!(err.regra.as_deref(), Some("C11-19.1"));
    }

    // 2. Abre `BloqueioAmplo` L7-only (`exige_prova_ssh: false`) e tenta inserir `198.51.0.0/16` em
    //    `L4` e `Ambas` -> ambos recusados com `409`; `L7` aceito!
    let tok_l7 = token_teste("amplo_so_l7");
    let h_l7 = hash_n3("amplo_so_l7");
    let p_l7 = prova_n3_valida(ADMIN, &h_l7, 2_100);
    let alt_l7 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-amplo-so-l7-001",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok_l7,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_l7),
            desafio_n3_id: None,
            desafio_n3_hash: &h_l7,
            ajudante_operacao_id: None,
            aplicada_em: 2_100,
        })
        .await
        .unwrap();

    for (id, camada) in [
        ("bloq-bypass-l4-01", CamadaBloqueio::L4),
        ("bloq-bypass-amb01", CamadaBloqueio::Ambas),
    ] {
        let p_ins = prova_n3_valida(ADMIN, &h_l7, 2_101);
        let err = repo
            .inserir_bloqueio(EntradaPersistirBloqueio {
                id,
                entrada: &EntradaNovoBloqueio {
                    cidr: "198.51.0.0/16".to_owned(),
                    camada,
                    origem: OrigemBloqueio::Manual,
                    motivo: "tentativa bypass ssh".to_owned(),
                    expira_em: Some(20_000),
                    confirmar_derrubar: false,
                    alteracao_id: Some(alt_l7.alteracao.id.clone()),
                },
                ator: Some(&admin),
                prova_n3: Some(&p_ins),
                desafio_n3_hash: Some(&h_l7),
                protegidos_ajudante: &[],
                protecoes_dinamicas: &[],
                ips_locais_maquina: &[],
                agora_s: 2_101,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status, 409, "bypass SSH deve ser bloqueado em {id}");
        assert_eq!(err.regra.as_deref(), Some("C11-19.1"));
    }

    // L7 continua permitido sob `exige_prova_ssh: false`.
    let p_ok_l7 = prova_n3_valida(ADMIN, &h_l7, 2_102);
    let ok_l7 = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-amplo-l7-ok",
            entrada: &EntradaNovoBloqueio {
                cidr: "198.51.0.0/16".to_owned(),
                camada: CamadaBloqueio::L7,
                origem: OrigemBloqueio::Manual,
                motivo: "amplo L7 valido".to_owned(),
                expira_em: Some(20_000),
                confirmar_derrubar: false,
                alteracao_id: Some(alt_l7.alteracao.id.clone()),
            },
            ator: Some(&admin),
            prova_n3: Some(&p_ok_l7),
            desafio_n3_hash: Some(&h_l7),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 2_102,
        })
        .await
        .unwrap();
    assert_eq!(ok_l7.camada, CamadaBloqueio::L7);
}

#[tokio::test]
async fn r2_achado_3_desbloquear_amplo_alteracao_aberta_etag_e_porta_pendente() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    ativar_firewall_ufw(&repo, 1_000).await;
    let v_base = repo.obter_config().await.unwrap().politica_versao;

    // Cria e confirma bloqueio amplo L7 (`v_base -> v_base + 1`).
    let tok_a1 = token_teste("r2_a3_amp");
    let h_a1 = hash_n3("r2_a3_amp");
    let p_a1 = prova_n3_valida(ADMIN, &h_a1, 2_000);
    let alt_a1 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-a3-amplo01",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok_a1,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_a1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_a1,
            ajudante_operacao_id: None,
            aplicada_em: 2_000,
        })
        .await
        .unwrap();
    let p_ins = prova_n3_valida(ADMIN, &h_a1, 2_001);
    repo.inserir_bloqueio(EntradaPersistirBloqueio {
        id: "bloq-r2-a3-amplo",
        entrada: &EntradaNovoBloqueio {
            cidr: "198.51.0.0/16".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "amplo L7".to_owned(),
            expira_em: Some(20_000),
            confirmar_derrubar: false,
            alteracao_id: Some(alt_a1.alteracao.id.clone()),
        },
        ator: Some(&admin),
        prova_n3: Some(&p_ins),
        desafio_n3_hash: Some(&h_a1),
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 2_001,
    })
    .await
    .unwrap();
    repo.marcar_aplicacao_ok(&alt_a1.alteracao.id, None, 2_002)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_a1.alteracao.id,
        token: &tok_a1,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 2_005,
    })
    .await
    .unwrap();
    let v_pos_a1 = repo.obter_config().await.unwrap().politica_versao;
    assert_eq!(v_pos_a1, v_base + 1);

    // Abre A2 (`v_pos_a1 -> v_pos_a1 + 1`, porta `pendente`) e marca `aplicacao_ok = 1`.
    let tok_a2 = token_teste("r2_a3_porta_a2");
    let h_a2 = hash_n3("r2_a3_a2");
    let p_a2 = prova_n3_valida(ADMIN, &h_a2, 2_100);
    let a2 = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-pendente-a2",
            alteracao_id: "alt-r2-a3-porta02",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8090,
                porta_fim: None,
                origens: vec!["203.0.113.0/24".to_owned()],
                gancho: None,
                comentario: Some("pendente".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_a2,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_a2),
            desafio_n3_id: None,
            desafio_n3_hash: &h_a2,
            aplicada_em: 2_100,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&a2.aberta.alteracao.id, None, 2_101)
        .await
        .unwrap();

    // Com A2 aberta, `desbloquear_por_id(amplo)` retorna `409 rede.alteracao_em_andamento`!
    let h_desb_neg = hash_n3("desb_neg");
    let p_desb_neg = prova_n3_valida(ADMIN, &h_desb_neg, 2_105);
    let err_ab = repo
        .desbloquear_por_id(
            "bloq-r2-a3-amplo",
            &admin,
            Some(&p_desb_neg),
            Some(&h_desb_neg),
            None,
            2_105,
        )
        .await
        .unwrap_err();
    assert_eq!(err_ab.status, 409);
    assert_eq!(err_ab.codigo, ERRO_ALTERACAO_EM_ANDAMENTO);

    // Cancelar A2 mantém `politica_versao == v_pos_a1` consistente e remove a porta pendente.
    let rev = repo
        .cancelar_alteracao(&a2.aberta.alteracao.id, &admin, "cancelar A2", 2_110)
        .await
        .unwrap();
    assert_eq!(rev.versao_restaurada, v_pos_a1);
    assert_eq!(rev.portas_pendentes_removidas, 1);
    let cfg_pos_canc = repo.obter_config().await.unwrap();
    assert_eq!(cfg_pos_canc.politica_versao, v_pos_a1);

    // `desbloquear_por_id(amplo)` valida `etag_base` divergente -> 409.
    let h_desb_et = hash_n3("desb_et");
    let p_desb_et = prova_n3_valida(ADMIN, &h_desb_et, 2_115);
    let err_et = repo
        .desbloquear_por_id(
            "bloq-r2-a3-amplo",
            &admin,
            Some(&p_desb_et),
            Some(&h_desb_et),
            Some("etag-velho-invalido"),
            2_115,
        )
        .await
        .unwrap_err();
    assert_eq!(err_et.status, 409);

    // Com `etag_base` correto, desbloqueia, gera nova versão sem portas pendentes e avança `etag`.
    let h_desb_ok = hash_n3("desb_ok");
    let p_desb_ok = prova_n3_valida(ADMIN, &h_desb_ok, 2_116);
    let res_desb = repo
        .desbloquear_por_id(
            "bloq-r2-a3-amplo",
            &admin,
            Some(&p_desb_ok),
            Some(&h_desb_ok),
            Some(&cfg_pos_canc.etag),
            2_116,
        )
        .await
        .unwrap();
    assert!(res_desb.era_amplo);
    let nova_v = res_desb.nova_politica_versao.unwrap();
    let cfg_final = repo.obter_config().await.unwrap();
    assert_eq!(cfg_final.politica_versao, nova_v);
    assert_ne!(cfg_final.etag, cfg_pos_canc.etag);

    let pol = repo.obter_versao_politica(nova_v).await.unwrap().unwrap();
    let doc_pol: DocumentoPoliticaAjudante = serde_json::from_str(&pol.documento_json).unwrap();
    assert!(doc_pol.portas.is_empty());
    assert!(doc_pol.bloqueios_amplos.is_empty());
}

#[tokio::test]
async fn r2_achado_4_rebloqueio_apos_expiracao_sem_varredura_previa() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let cidr_l7 = CidrCanonico::parse("198.51.100.88/32").unwrap();

    // 1. Insere `auto_l7` vencido em `t = 1060` (`criado_em = 1000`, `ttl = 60`).
    let antigo = repo
        .registrar_bloqueio_automatico_escudo(
            "bloq-auto-l7-ant",
            &cidr_l7,
            OrigemBloqueio::AutoL7,
            "rajada 1",
            60,
            &[],
            &[],
            &[],
            1_000,
        )
        .await
        .unwrap();
    assert_eq!(antigo.expira_em, Some(1_060));
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    // Sem chamar `expirar_bloqueios_vencidos`, novo disparo em `t = 2000` (`ttl = 1800`)
    // expira a linha vencida atomicamente e cria o bloqueio renovado ativo na trie L7!
    let novo = repo
        .registrar_bloqueio_automatico_escudo(
            "bloq-auto-l7-nov",
            &cidr_l7,
            OrigemBloqueio::AutoL7,
            "rajada 2",
            1_800,
            &[],
            &[],
            &[],
            2_000,
        )
        .await
        .unwrap();
    assert_eq!(novo.id, "bloq-auto-l7-nov");
    assert_eq!(novo.expira_em, Some(3_800));
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    let rem_antigo: Option<i64> =
        sqlx::query_scalar("SELECT removido_em FROM rede_bloqueios WHERE id = 'bloq-auto-l7-ant'")
            .fetch_one(repo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(rem_antigo, Some(1_060));

    let trie = repo.carregar_indice_bloqueios_l7(2_000).await.unwrap();
    let err = trie
        .decidir_requisicao_http(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))))
        .unwrap_err();
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, ERRO_ORIGEM_BLOQUEADA);

    // 2. Mesmo cenário em `bloqueio_delta`: bloqueio L4 vencido não varrido permite re-bloqueio!
    let item1 = [ItemDeltaAdicionarRepo {
        id: "bloq-delta-v1-01".to_owned(),
        cidr: "192.0.2.44/32".to_owned(),
        camada: CamadaBloqueio::L4,
        origem: OrigemBloqueio::Manual,
        motivo: "delta exp 1".to_owned(),
        expira_em: Some(2_060),
        confirmar_derrubar: false,
    }];
    let d1 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item1,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 2_000,
        })
        .await
        .unwrap();
    assert_eq!(d1.adicionados, 1);

    let item2 = [ItemDeltaAdicionarRepo {
        id: "bloq-delta-v2-01".to_owned(),
        cidr: "192.0.2.44/32".to_owned(),
        camada: CamadaBloqueio::L4,
        origem: OrigemBloqueio::Manual,
        motivo: "delta exp 2".to_owned(),
        expira_em: Some(4_500),
        confirmar_derrubar: false,
    }];
    let d2 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item2,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 3_000,
        })
        .await
        .unwrap();
    assert_eq!(d2.adicionados, 1);
    assert_eq!(d2.ja_existentes, 0);
    assert_eq!(d2.bloqueios_ativos_total, 2);
}

#[tokio::test]
async fn r2_achado_m1_banda_link_assimetrico_e_classes_incompletas() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    let classes_doc = |inter: u8, serv: u8| {
        vec![
            ClasseBandaDocumento {
                classe: "interativo".to_owned(),
                garantia_pct: inter,
                teto_pct: 100,
                prioridade: 0,
            },
            ClasseBandaDocumento {
                classe: "servicos".to_owned(),
                garantia_pct: serv,
                teto_pct: 100,
                prioridade: 2,
            },
            ClasseBandaDocumento {
                classe: "agentes".to_owned(),
                garantia_pct: 25,
                teto_pct: 100,
                prioridade: 3,
            },
            ClasseBandaDocumento {
                classe: "outros".to_owned(),
                garantia_pct: 15,
                teto_pct: 100,
                prioridade: 4,
            },
            ClasseBandaDocumento {
                classe: "pesado".to_owned(),
                garantia_pct: 10,
                teto_pct: 60,
                prioridade: 6,
            },
        ]
    };

    // 1. `classes_banda` com `len != 5` retorna erro explícito `400` (nunca silencia).
    let mut doc_incompleto = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
    doc_incompleto.banda_ligada = true;
    doc_incompleto.link_subida_kbit = Some(20_000);
    doc_incompleto.link_descida_kbit = Some(15_000);
    doc_incompleto.classes_banda = Some(classes_doc(20, 30)[..3].to_vec());
    let tok_inc = token_teste("r2_m1_inc");
    let h_inc = hash_n3("r2_m1_inc");
    let p_inc = prova_n3_valida(ADMIN, &h_inc, 5_000);
    let err_inc = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-m1-incomp1",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc_incompleto,
            token_confirmacao: &tok_inc,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_inc),
            desafio_n3_id: None,
            desafio_n3_hash: &h_inc,
            ajudante_operacao_id: None,
            aplicada_em: 5_000,
        })
        .await
        .unwrap_err();
    assert_eq!(err_inc.status, 400);

    // 2. Liga banda em `sub=20k, desc=15k, inter=15%` (20k*15=300k >= 200k; 15k*15=225k >= 200k).
    let mut doc1 = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
    doc1.banda_ligada = true;
    doc1.link_subida_kbit = Some(20_000);
    doc1.link_descida_kbit = Some(15_000);
    doc1.classes_banda = Some(classes_doc(15, 35));
    let tok1 = token_teste("r2_m1_b1");
    let h1 = hash_n3("r2_m1_b1");
    let p1 = prova_n3_valida(ADMIN, &h1, 5_100);
    let ab1 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-m1-banda01",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc1,
            token_confirmacao: &tok1,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p1),
            desafio_n3_id: None,
            desafio_n3_hash: &h1,
            ajudante_operacao_id: None,
            aplicada_em: 5_100,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&ab1.alteracao.id, None, 5_101)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &ab1.alteracao.id,
        token: &tok1,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_105,
    })
    .await
    .unwrap();

    // 3. Mudança assimétrica `sub: 20k -> 10k`, `desc: 15k -> 30k`, `inter: 15% -> 20%`:
    //    Passo 2 só sobe `desc` (30k), mantendo `sub` (20k) até Passo 3 elevar `inter` para 20%,
    //    sem falso `409 rede.interativo_abaixo_do_piso`!
    let mut doc2 = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
    doc2.banda_ligada = true;
    doc2.link_subida_kbit = Some(10_000);
    doc2.link_descida_kbit = Some(30_000);
    doc2.classes_banda = Some(classes_doc(20, 30));
    let tok2 = token_teste("r2_m1_b2");
    let h2 = hash_n3("r2_m1_b2");
    let p2 = prova_n3_valida(ADMIN, &h2, 5_200);
    let ab2 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-m1-banda02",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc2,
            token_confirmacao: &tok2,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p2),
            desafio_n3_id: None,
            desafio_n3_hash: &h2,
            ajudante_operacao_id: None,
            aplicada_em: 5_200,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&ab2.alteracao.id, None, 5_201)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &ab2.alteracao.id,
        token: &tok2,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_205,
    })
    .await
    .unwrap();

    let cfg_fin = repo.obter_config().await.unwrap();
    assert_eq!(cfg_fin.link_subida_kbit, Some(10_000));
    assert_eq!(cfg_fin.link_descida_kbit, Some(30_000));
    let cls_fin = repo.listar_classes_banda().await.unwrap();
    assert_eq!(
        cls_fin
            .iter()
            .find(|c| c.classe == ClasseBanda::Interativo)
            .unwrap()
            .garantia_pct,
        20
    );
}

#[tokio::test]
async fn r2_achado_m2_agregacao_idempotente_2x_e_cardinalidade_multi_tick() {
    let (_dir, repo) = criar_repo_standalone().await;
    let base_ts = 1_700_006_400i64; // múltiplo exato de dia, hora e minuto UTC

    // Tick 1 no minuto `base_ts + 60`: WAN + 50 entidades `app-a-*`.
    let mut tick1 = Vec::with_capacity(51);
    tick1.push(AmostraBalde {
        entidade_tipo: TipoEntidadeRede::Interface,
        entidade_ref: "eth0".to_owned(),
        bytes_entrada: 10_000,
        bytes_saida: 4_000,
        inclui_laco: false,
    });
    for i in 0..50u32 {
        tick1.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: format!("app-a-{i:02}"),
            bytes_entrada: u64::from(1_000 + i),
            bytes_saida: 100,
            inclui_laco: true,
        });
    }
    let n1 = repo
        .registrar_amostras_balde(GraoUsoRede::Minuto, base_ts + 60, Some("eth0"), tick1)
        .await
        .unwrap();
    assert_eq!(n1, 51);

    // Tick 2 no MESMO minuto (`base_ts + 75`): WAN + 50 NOVAS entidades `app-b-*` (100 distintas!).
    let mut tick2 = Vec::with_capacity(51);
    tick2.push(AmostraBalde {
        entidade_tipo: TipoEntidadeRede::Interface,
        entidade_ref: "eth0".to_owned(),
        bytes_entrada: 20_000,
        bytes_saida: 6_000,
        inclui_laco: false,
    });
    for i in 0..50u32 {
        tick2.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: format!("app-b-{i:02}"),
            bytes_entrada: u64::from(2_000 + i),
            bytes_saida: 200,
            inclui_laco: false,
        });
    }
    let n2 = repo
        .registrar_amostras_balde(GraoUsoRede::Minuto, base_ts + 75, Some("eth0"), tick2)
        .await
        .unwrap();
    assert_eq!(
        n2, 66,
        "poda global multi-tick deve manter exatamente 66 linhas (WAN + 64 + outros)"
    );

    let qtd_min_db: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rede_amostras_minuto WHERE inicio = ?1")
            .bind(base_ts + 60)
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(qtd_min_db, 66);

    let outros_ent: i64 = sqlx::query_scalar(
        "SELECT bytes_entrada FROM rede_amostras_minuto \
          WHERE inicio = ?1 AND entidade_tipo = 'outros' AND entidade_ref = 'outros'",
    )
    .bind(base_ts + 60)
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    // Os 36 menores (`app-a-00..app-a-35`) vão para `outros`: sum(1000..1036) = 36*1000 + 35*36/2 = 36_630.
    assert_eq!(outros_ent, 36_630);

    // Agregação minuto -> hora rodada 2×: substitui o balde destino (NUNCA dobra WAN!).
    let h1 = repo
        .agregar_minuto_para_hora(base_ts + 60, Some("eth0"))
        .await
        .unwrap();
    let h2 = repo
        .agregar_minuto_para_hora(base_ts + 60, Some("eth0"))
        .await
        .unwrap();
    assert_eq!(h1, 66);
    assert_eq!(h2, 66);
    let (wan_h_ent, wan_h_sai) = repo
        .somar_consumo_wan_horas("eth0", base_ts, base_ts + 3_600)
        .await
        .unwrap();
    assert_eq!(
        wan_h_ent, 30_000,
        "rodar agregar_minuto_para_hora 2x nao pode dobrar WAN"
    );
    assert_eq!(wan_h_sai, 10_000);

    // Agregação hora -> dia rodada 2×: substitui o balde destino (NUNCA dobra WAN!).
    let d1 = repo
        .agregar_hora_para_dia(base_ts, Some("eth0"))
        .await
        .unwrap();
    let d2 = repo
        .agregar_hora_para_dia(base_ts, Some("eth0"))
        .await
        .unwrap();
    assert_eq!(d1, 66);
    assert_eq!(d2, 66);
    let wan_dia_row = sqlx::query(
        "SELECT bytes_entrada, bytes_saida FROM rede_amostras_dia \
          WHERE inicio = ?1 AND entidade_tipo = 'interface' AND entidade_ref = 'eth0'",
    )
    .bind(base_ts)
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    let wan_d_ent: i64 = wan_dia_row.try_get("bytes_entrada").unwrap();
    let wan_d_sai: i64 = wan_dia_row.try_get("bytes_saida").unwrap();
    assert_eq!(
        wan_d_ent, 30_000,
        "rodar agregar_hora_para_dia 2x nao pode dobrar WAN"
    );
    assert_eq!(wan_d_sai, 10_000);
}

#[tokio::test]
async fn r2_achado_m3_remover_porta_pendente_politica_e_alteracao_id_especifico() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    ativar_firewall_ufw(&repo, 1_000).await;

    // 1. Porta `pendente` não pode ser removida via `remover_regra_porta` (409).
    let tok_p1 = token_teste("r2_m3_p1");
    let h_p1 = hash_n3("r2_m3_p1");
    let p_p1 = prova_n3_valida(ADMIN, &h_p1, 2_000);
    let ab_p1 = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-r2-m3-01",
            alteracao_id: "alt-r2-m3-porta01",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8082,
                porta_fim: None,
                origens: vec!["203.0.113.0/24".to_owned()],
                gancho: None,
                comentario: Some("m3".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p1,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_p1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_p1,
            aplicada_em: 2_000,
        })
        .await
        .unwrap();

    let h_rem_pend = hash_n3("rem_pend");
    let p_rem_pend = prova_n3_valida(ADMIN, &h_rem_pend, 2_001);
    let err_pend = repo
        .remover_regra_porta(
            "porta-r2-m3-01",
            &admin,
            Some(&p_rem_pend),
            &h_rem_pend,
            &[],
            2_001,
        )
        .await
        .unwrap_err();
    assert_eq!(err_pend.status, 409);

    // Confirma porta -> agora `ativa`.
    repo.marcar_aplicacao_ok(&ab_p1.aberta.alteracao.id, None, 2_002)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &ab_p1.aberta.alteracao.id,
        token: &tok_p1,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 2_005,
    })
    .await
    .unwrap();

    // 2. Abre outra alteração e tenta remover a porta ativa -> `409 rede.alteracao_em_andamento`.
    let tok_a2 = token_teste("r2_m3_a2");
    let h_a2 = hash_n3("r2_m3_a2");
    let p_a2 = prova_n3_valida(ADMIN, &h_a2, 2_100);
    let a2 = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-m3-bloq02",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_base("eth0", ModoGestaoFirewall::Ufw),
            token_confirmacao: &tok_a2,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_a2),
            desafio_n3_id: None,
            desafio_n3_hash: &h_a2,
            ajudante_operacao_id: None,
            aplicada_em: 2_100,
        })
        .await
        .unwrap();

    let h_rem_ab = hash_n3("rem_ab");
    let p_rem_ab = prova_n3_valida(ADMIN, &h_rem_ab, 2_105);
    let err_ab = repo
        .remover_regra_porta(
            "porta-r2-m3-01",
            &admin,
            Some(&p_rem_ab),
            &h_rem_ab,
            &[],
            2_105,
        )
        .await
        .unwrap_err();
    assert_eq!(err_ab.status, 409);
    assert_eq!(err_ab.codigo, ERRO_ALTERACAO_EM_ANDAMENTO);

    // 3. Bloqueio específico (`/32`) passando `alteracao_id: Some(...)` grava `alteracao_id = None`
    //    (`C11-19.6`), sobrevivendo intacto ao cancelamento de `a2`!
    let esp = repo
        .inserir_bloqueio(EntradaPersistirBloqueio {
            id: "bloq-r2-m3-esp01",
            entrada: &EntradaNovoBloqueio {
                cidr: "203.0.113.77/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "especifico com alteracao_id indevido".to_owned(),
                expira_em: Some(20_000),
                confirmar_derrubar: false,
                alteracao_id: Some(a2.alteracao.id.clone()),
            },
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 2_106,
        })
        .await
        .unwrap();
    assert_eq!(
        esp.alteracao_id, None,
        "bloqueio especifico nunca deve gravar alteracao_id (C11-19.6)"
    );

    let rev_a2 = repo
        .cancelar_alteracao(&a2.alteracao.id, &admin, "cancelar a2", 2_110)
        .await
        .unwrap();
    assert_eq!(rev_a2.bloqueios_amplos_encerrados, 0);
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 1);

    // 4. Remover porta ativa sem alteração aberta emite nova versão de política e avança `etag` (`C11-15.3`).
    let cfg_antes = repo.obter_config().await.unwrap();
    let h_rem_ok = hash_n3("rem_ok");
    let p_rem_ok = prova_n3_valida(ADMIN, &h_rem_ok, 2_120);
    let rem = repo
        .remover_regra_porta(
            "porta-r2-m3-01",
            &admin,
            Some(&p_rem_ok),
            &h_rem_ok,
            &[],
            2_120,
        )
        .await
        .unwrap();
    assert_eq!(rem.estado, EstadoRegraPorta::Removida);

    let cfg_depois = repo.obter_config().await.unwrap();
    assert!(cfg_depois.politica_versao > cfg_antes.politica_versao);
    assert_ne!(cfg_depois.etag, cfg_antes.etag);
    let pol = repo
        .obter_versao_politica(cfg_depois.politica_versao)
        .await
        .unwrap()
        .unwrap();
    let doc_pol: DocumentoPoliticaAjudante = serde_json::from_str(&pol.documento_json).unwrap();
    assert!(doc_pol.portas.is_empty());
}

#[tokio::test]
async fn r2_achado_b1_marcar_aplicacao_ok_janela_etag_e_auditoria_escudo_dedup() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    let tok = token_teste("r2_b1_alt");
    let h = hash_n3("r2_b1_alt");
    let p = prova_n3_valida(ADMIN, &h, 40_000);
    let ab = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r2-b1-janela1",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p),
            desafio_n3_id: None,
            desafio_n3_hash: &h,
            ajudante_operacao_id: None,
            aplicada_em: 40_000,
        })
        .await
        .unwrap();
    let cfg_antes = repo.obter_config().await.unwrap();

    // 1. Recuo de relógio (`agora_s < aplicada_em`) -> 409.
    let err_recuo = repo
        .marcar_aplicacao_ok(&ab.alteracao.id, None, 39_999)
        .await
        .unwrap_err();
    assert_eq!(err_recuo.status, 409);

    // 2. Janela vencida (`agora_s >= confirma_ate`) -> 410 `rede.alteracao_vencida`.
    let err_venc = repo
        .marcar_aplicacao_ok(&ab.alteracao.id, None, 40_060)
        .await
        .unwrap_err();
    assert_eq!(err_venc.status, 410);
    assert_eq!(err_venc.codigo, ERRO_ALTERACAO_VENCIDA);

    // 3. Dentro da janela -> marca `aplicacao_ok = 1` e atualiza `politica_versao` + `etag`!
    repo.marcar_aplicacao_ok(&ab.alteracao.id, None, 40_005)
        .await
        .unwrap();
    let cfg_depois = repo.obter_config().await.unwrap();
    assert_eq!(cfg_depois.politica_versao, ab.alteracao.versao_nova);
    assert_ne!(cfg_depois.etag, cfg_antes.etag);

    // 4. Escudo automático deduplica em `rede_bloqueios` sem gravar linha por IP no `registro`
    //    e consolida em resumo diário único por origem (`C11-26`).
    let cidr = CidrCanonico::parse("198.51.100.99/32").unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-b1-esc-0001",
        &cidr,
        OrigemBloqueio::AutoL7,
        "rajada dedup",
        1_800,
        &[],
        &[],
        &[],
        40_100,
    )
    .await
    .unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-b1-esc-0002",
        &cidr,
        OrigemBloqueio::AutoL7,
        "rajada dedup repetida",
        1_800,
        &[],
        &[],
        &[],
        40_110,
    )
    .await
    .unwrap();

    // Nenhuma linha individual por IP no `registro` (`C11-26`).
    let qtd_por_ip: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE via = 'rede.escudo' AND alvo = '198.51.100.99/32'",
    )
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(qtd_por_ip, 0);

    // Resumo diário por origem só emite após o fechamento do dia UTC (`>= 86_400`), gravando
    // exatamente 1 linha (idempotente em chamadas repetidas).
    assert!(
        repo.emitir_resumo_diario_escudo(40_100, 40_200)
            .await
            .unwrap()
            .is_empty(),
        "dia UTC ainda aberto nao pode congelar resumo parcial"
    );

    let res1 = repo
        .emitir_resumo_diario_escudo(40_100, 86_400)
        .await
        .unwrap();
    assert_eq!(res1.len(), 1);
    assert_eq!(res1[0].origem, OrigemBloqueio::AutoL7);
    assert_eq!(res1[0].total_bloqueios, 1);
    assert!(res1[0].emitido_agora);

    let res2 = repo
        .emitir_resumo_diario_escudo(40_100, 86_410)
        .await
        .unwrap();
    assert_eq!(res2.len(), 1);
    assert!(!res2[0].emitido_agora);

    let qtd_resumo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro \
          WHERE via = 'rede.escudo' AND acao = 'resumo_diario_escudo'",
    )
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        qtd_resumo, 1,
        "repeticao do resumo diario do escudo nao pode duplicar linha no registro (C11-26)"
    );
}

// ── Regressões R3 (rechecagem adversarial: R2-A1 e R2-M1) ─────────────────────────────

#[tokio::test]
async fn r3_achado_r2_a1_cancelamento_poll_stepping_e_abort_pool_1_sem_envenenar() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    use std::future::Future;
    use std::task::{Context, Waker};
    use std::time::Duration;

    // Parte 1: pool = 1 via `abrir_pool_sqlite_c11` (GuardaTxImediata + after_release).
    let dir = TempDir::new().unwrap();
    let pool_nucleo = abrir_pool_sqlite_c11(&dir.path().join("nucleo.db"), 1)
        .await
        .unwrap();
    let pool_eventos = abrir_pool_sqlite_c11(&dir.path().join("eventos.db"), 1)
        .await
        .unwrap();
    aplicar_esquema_nucleo_c11(&pool_nucleo).await.unwrap();
    aplicar_esquema_eventos_c11(&pool_eventos).await.unwrap();
    let repo = RepositorioC11::novo(pool_nucleo, pool_eventos);

    // Poll-stepping determinístico: sonda todos os pontos de suspensão possíveis e descarta no meio.
    for passos in 1..=12usize {
        {
            let mut fut = Box::pin(repo.expirar_bloqueios_vencidos(5_000));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..passos {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
        }
        // Pool=1 deve permanecer 100% saudável após cada drop intermediário!
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            repo.expirar_bloqueios_vencidos(5_000),
        )
        .await
        .expect("timeout/deadlock no pool=1 após poll-stepping drop")
        .expect("pool=1 envenenado após poll-stepping drop");
    }

    // Rajada adversarial: 100 tarefas concorrentes canceladas com `abort()` em tempos variados.
    for i in 0..100u64 {
        let r = repo.clone();
        let h = tokio::spawn(async move { r.expirar_bloqueios_vencidos(5_000 + i as i64).await });
        if i % 3 == 0 {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_micros((i % 17) * 20)).await;
        }
        h.abort();
        let _ = h.await;
    }

    // Verifica que o pool=1 continua limpo sem nenhum `non-zero transaction depth` nem deadlock.
    for k in 0..10i64 {
        tokio::time::timeout(
            Duration::from_secs(5),
            repo.expirar_bloqueios_vencidos(6_000 + k),
        )
        .await
        .expect("timeout/deadlock no pool=1 após rajada tokio::spawn+abort")
        .expect("pool=1 envenenado após rajada tokio::spawn+abort");
    }
    verificar_integridade_sqlite(repo.pool_nucleo())
        .await
        .unwrap();

    // Parte 2: pool externo = 1 SEM `.after_release(...)` (prova proteção autônoma de `GuardaTxImediata`).
    let dir_ext = TempDir::new().unwrap();
    let opts_ext = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dir_ext.path().join("nucleo_ext.db"))
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(15))
        .foreign_keys(true);
    let pool_ext_n = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts_ext)
        .await
        .unwrap();
    let pool_ext_e = abrir_pool_sqlite_c11(&dir_ext.path().join("eventos_ext.db"), 1)
        .await
        .unwrap();
    aplicar_esquema_nucleo_c11(&pool_ext_n).await.unwrap();
    aplicar_esquema_eventos_c11(&pool_ext_e).await.unwrap();
    let repo_ext = RepositorioC11::novo(pool_ext_n, pool_ext_e);

    for i in 0..40u64 {
        let r = repo_ext.clone();
        let h = tokio::spawn(async move { r.expirar_bloqueios_vencidos(7_000 + i as i64).await });
        tokio::time::sleep(Duration::from_micros((i % 11) * 15)).await;
        h.abort();
        let _ = h.await;
    }
    tokio::time::timeout(
        Duration::from_secs(5),
        repo_ext.expirar_bloqueios_vencidos(8_000),
    )
    .await
    .expect("timeout no pool externo=1 após rajada abort")
    .expect("GuardaTxImediata deve proteger até pools externos sem after_release");
}

#[tokio::test]
async fn r3_achado_r2_m1_registrar_estado_rede_no_preserva_interface_wan() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let base_ts = 1_700_006_400i64; // múltiplo exato de minuto/hora/dia UTC

    // Configura `interface_wan = "eth0"` em `rede_config`.
    repo.atualizar_config_simples(
        &EntradaConfigSimplesRede {
            interface_wan: Some("eth0".to_owned()),
            ..EntradaConfigSimplesRede::default()
        },
        &admin,
        None,
        None,
        base_ts,
    )
    .await
    .unwrap();

    // Tick 1 no minuto `base_ts + 60`: WAN `eth0` com volume pequeno (500 B) + 64 apps de 50 KB.
    let mut lote = Vec::with_capacity(65);
    lote.push(AmostraBalde {
        entidade_tipo: TipoEntidadeRede::Interface,
        entidade_ref: "eth0".to_owned(),
        bytes_entrada: 500,
        bytes_saida: 0,
        inclui_laco: false,
    });
    for i in 0..64u32 {
        lote.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: format!("app-pesado-{i:02}"),
            bytes_entrada: 50_000 + u64::from(i),
            bytes_saida: 0,
            inclui_laco: true,
        });
    }
    let grav1 = repo
        .registrar_amostras_balde(GraoUsoRede::Minuto, base_ts + 60, Some("eth0"), lote)
        .await
        .unwrap();
    assert_eq!(grav1, 65);

    // Mesmo minuto (`base_ts + 70`): `registrar_estado_rede_no` reporta 2 interfaces de nó maiores
    // que todos os apps; a poda de cardinalidade DEVE preservar `eth0` intacta (nunca cair em `outros`).
    repo.registrar_estado_rede_no(
        "pc-win-01",
        &EstadoRedeNo {
            interfaces: vec![
                InterfaceEstadoNo {
                    nome: "Ethernet 2".to_owned(),
                    bytes_recebidos: 100_000,
                    bytes_enviados: 0,
                    rota_padrao: true,
                },
                InterfaceEstadoNo {
                    nome: "Wi-Fi".to_owned(),
                    bytes_recebidos: 80_000,
                    bytes_enviados: 0,
                    rota_padrao: false,
                },
            ],
            lido_em: base_ts + 70,
        },
        GraoUsoRede::Minuto,
    )
    .await
    .unwrap();

    let total_linhas: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rede_amostras_minuto WHERE inicio = ?1")
            .bind(base_ts + 60)
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        total_linhas, 66,
        "balde de minuto deve ter exatamente WAN + 64 maiores + outros"
    );

    let wan_bytes: Option<i64> = sqlx::query_scalar(
        "SELECT bytes_entrada FROM rede_amostras_minuto \
          WHERE inicio = ?1 AND entidade_tipo = 'interface' AND entidade_ref = 'eth0'",
    )
    .bind(base_ts + 60)
    .fetch_optional(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        wan_bytes,
        Some(500),
        "interface WAN eth0 nao pode ser evictada para outros por registrar_estado_rede_no (C11-10.2)"
    );

    // Os 2 apps menores (`app-pesado-00` = 50.000B e `app-pesado-01` = 50.001B) devem ir para `outros`.
    let outros_bytes: i64 = sqlx::query_scalar(
        "SELECT bytes_entrada FROM rede_amostras_minuto \
          WHERE inicio = ?1 AND entidade_tipo = 'outros' AND entidade_ref = 'outros'",
    )
    .bind(base_ts + 60)
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(outros_bytes, 100_001);
}

// ── Regressões R4 (revisão entrega: sondas A, B, C, D, E, H) ──────────────────────────

#[tokio::test]
async fn r4_sonda_a_interface_wan_bloqueada_com_alteracao_aberta_e_preservada_na_confirmacao() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    ativar_firewall_ufw(&repo, 1_000).await;

    // Abre alteração de `portas` (com `doc.interface_wan` diferente para provar também defesa em profundidade).
    let tok_p = token_teste("r4_sonda_a_portas");
    let h_p = hash_n3("r4_sonda_a_portas");
    let p_p = prova_n3_valida(ADMIN, &h_p, 1_100);
    let mut doc_portas = doc_base("ens9", ModoGestaoFirewall::Ufw);
    doc_portas.motivo = MotivoPolitica::Portas;
    let alt_p = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r4-sonda-a-01",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_portas,
            token_confirmacao: &tok_p,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_p),
            desafio_n3_id: None,
            desafio_n3_hash: &h_p,
            ajudante_operacao_id: None,
            aplicada_em: 1_100,
        })
        .await
        .unwrap();

    // 1. Tentar trocar `interface_wan` via `atualizar_config_simples` com alteração aberta -> 409.
    let err_wan = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                interface_wan: Some("ens5".to_owned()),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            1_102,
        )
        .await
        .unwrap_err();
    assert_eq!(err_wan.status, 409);
    assert_eq!(err_wan.codigo, ERRO_ALTERACAO_EM_ANDAMENTO);

    // 2. Atualizar campo independente (sem mudar `interface_wan`) continua permitido.
    let cfg_ok = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                intervalo_coleta_s: Some(15),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            1_103,
        )
        .await
        .unwrap();
    assert_eq!(cfg_ok.interface_wan, "eth0");
    assert_eq!(cfg_ok.intervalo_coleta_s, 15);

    // 3. Defesa em profundidade: confirmar alteração `Portas` não sobrescreve `interface_wan`.
    repo.marcar_aplicacao_ok(&alt_p.alteracao.id, None, 1_104)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_p.alteracao.id,
        token: &tok_p,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_105,
    })
    .await
    .unwrap();
    assert_eq!(repo.obter_config().await.unwrap().interface_wan, "eth0");

    // 4. Alteração `BandaRaiz` pode legitimamente atualizar `interface_wan` na confirmação.
    let tok_b = token_teste("r4_sonda_a_banda");
    let h_b = hash_n3("r4_sonda_a_banda");
    let p_b = prova_n3_valida(ADMIN, &h_b, 1_200);
    let mut doc_b = doc_base("ens9", ModoGestaoFirewall::Ufw);
    doc_b.motivo = MotivoPolitica::BandaRaiz;
    let alt_b = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r4-sonda-a-02",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc_b,
            token_confirmacao: &tok_b,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_b),
            desafio_n3_id: None,
            desafio_n3_hash: &h_b,
            ajudante_operacao_id: None,
            aplicada_em: 1_200,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&alt_b.alteracao.id, None, 1_201)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_b.alteracao.id,
        token: &tok_b,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_202,
    })
    .await
    .unwrap();
    assert_eq!(repo.obter_config().await.unwrap().interface_wan, "ens9");
}

#[tokio::test]
async fn r4_sonda_b_consultar_uso_rede_48h_sem_truncar_horas_recentes() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let membro = ator_membro();
    let de = 1_700_006_400i64;
    let ate = de + 172_800; // janela máxima válida de 48 h (`2.881` baldes de minuto)

    repo.atualizar_config_simples(
        &EntradaConfigSimplesRede {
            interface_wan: Some("eth0".to_owned()),
            ..EntradaConfigSimplesRede::default()
        },
        &admin,
        None,
        None,
        de,
    )
    .await
    .unwrap();

    // Popula `2.881` minutos × `21` entidades = `60.501` linhas (> `50.000` legado e > `57.720`):
    // `interface:eth0` (WAN, baixo volume), `outros:outros` (baixo volume), `app:app-membro-b`
    // (dono `MEMBRO`, baixo volume) e `18` apps pesados de `ADMIN`.
    let mut tx = repo.pool_eventos().begin().await.unwrap();
    for m in 0..=2_880i64 {
        let ts = de + m * 60;
        sqlx::query(
            "INSERT INTO rede_amostras_minuto \
                (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
             VALUES (?1, 'interface', 'eth0', 10, 0, 0), \
                    (?1, 'outros', 'outros', 5, 0, 0), \
                    (?1, 'app', 'app-membro-b', 50, 0, 1)",
        )
        .bind(ts)
        .execute(&mut *tx)
        .await
        .unwrap();
        for i in 0..18i64 {
            let nome = format!("app-top-{i:02}");
            let bytes = 1_000 + i * 10;
            sqlx::query(
                "INSERT INTO rede_amostras_minuto \
                    (inicio, entidade_tipo, entidade_ref, bytes_entrada, bytes_saida, inclui_laco) \
                 VALUES (?1, 'app', ?2, ?3, 0, 1)",
            )
            .bind(ts)
            .bind(&nome)
            .bind(bytes)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
    }
    tx.commit().await.unwrap();

    let total_linhas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_amostras_minuto")
        .fetch_one(repo.pool_eventos())
        .await
        .unwrap();
    assert_eq!(total_linhas, 60_501);

    let mut donos = MapaDonosEntidades::default();
    donos
        .apps_por_dono
        .insert("app-membro-b".to_owned(), MEMBRO.to_owned());
    for i in 0..18u32 {
        donos
            .apps_por_dono
            .insert(format!("app-top-{i:02}"), ADMIN.to_owned());
    }

    // 1. Admin pedindo todas as 21 entidades na janela de 48 h: nenhuma hora recente truncada!
    let series_admin = repo
        .consultar_uso_rede(
            &admin,
            &donos,
            &ConsultaUsoRede {
                de,
                ate,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 25,
            },
        )
        .await
        .unwrap();
    assert_eq!(series_admin.len(), 21);
    for s in &series_admin {
        assert_eq!(s.pontos.len(), 2_881, "serie {} truncada", s.entidade_ref);
        assert_eq!(s.pontos.first().unwrap().0, de);
        assert_eq!(s.pontos.last().unwrap().0, ate);
    }

    // 2. Admin com `limite = 5`: preserva `interface:eth0` (WAN) e `outros` (`C11-10.2`) + top 3,
    //    todos chegando integralmente até a hora 48 (`ate`).
    let series_top5 = repo
        .consultar_uso_rede(
            &admin,
            &donos,
            &ConsultaUsoRede {
                de,
                ate,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 5,
            },
        )
        .await
        .unwrap();
    assert_eq!(series_top5.len(), 5);
    assert!(
        series_top5
            .iter()
            .any(|s| s.entidade_tipo == TipoEntidadeRede::Interface && s.entidade_ref == "eth0")
    );
    assert!(
        series_top5
            .iter()
            .any(|s| s.entidade_tipo == TipoEntidadeRede::Outros)
    );
    for s in &series_top5 {
        assert_eq!(s.pontos.len(), 2_881);
        assert_eq!(s.pontos.last().unwrap().0, ate);
    }

    // 3. Membro na janela de 48 h: filtrado no SQL antes do ranking, recebe `app-membro-b` completo
    //    até a hora 48 (`ate`) sem vazar nenhuma entidade de terceiros.
    let series_membro = repo
        .consultar_uso_rede(
            &membro,
            &donos,
            &ConsultaUsoRede {
                de,
                ate,
                grao: GraoUsoRede::Minuto,
                por: None,
                limite: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(series_membro.len(), 1);
    assert_eq!(series_membro[0].entidade_tipo, TipoEntidadeRede::App);
    assert_eq!(series_membro[0].entidade_ref, "app-membro-b");
    assert_eq!(series_membro[0].pontos.len(), 2_881);
    assert_eq!(series_membro[0].pontos.last().unwrap().0, ate);
}

#[tokio::test]
async fn r4_sonda_c_atualizar_classes_banda_em_duas_fases() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // Liga banda em 10 Mbit/s com `interativo = 20%`, `servicos = 30%`.
    let mut doc_b = doc_base("eth0", ModoGestaoFirewall::SomenteLeitura);
    doc_b.banda_ligada = true;
    doc_b.link_subida_kbit = Some(10_000);
    doc_b.link_descida_kbit = Some(10_000);
    doc_b.motivo = MotivoPolitica::BandaRaiz;
    let tok_b = token_teste("r4_sonda_c_banda");
    let h_b = hash_n3("r4_sonda_c_banda");
    let p_b = prova_n3_valida(ADMIN, &h_b, 5_000);
    let alt_b = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r4-sonda-c-01",
            tipo: TipoAlteracaoRede::BandaRaiz,
            motivo: MotivoPolitica::BandaRaiz,
            documento: doc_b,
            token_confirmacao: &tok_b,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_b),
            desafio_n3_id: None,
            desafio_n3_hash: &h_b,
            ajudante_operacao_id: None,
            aplicada_em: 5_000,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&alt_b.alteracao.id, None, 5_001)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_b.alteracao.id,
        token: &tok_b,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_002,
    })
    .await
    .unwrap();

    let classes_alvo = [
        ConfigClasseBanda {
            classe: ClasseBanda::Interativo,
            garantia_pct: 30,
            teto_pct: 100,
            prioridade: 0,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Servicos,
            garantia_pct: 20,
            teto_pct: 100,
            prioridade: 2,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Agentes,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 3,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Outros,
            garantia_pct: 15,
            teto_pct: 100,
            prioridade: 4,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Pesado,
            garantia_pct: 10,
            teto_pct: 60,
            prioridade: 6,
        },
    ];

    // Fase 1: abre alteração `banda_raiz` SEM alterar `rede_classes` ainda.
    let tok_c1 = token_teste("r4_sonda_c_cls1");
    let h_c1 = hash_n3("r4_sonda_c_cls1");
    let p_c1 = prova_n3_valida(ADMIN, &h_c1, 5_010);
    let alt_c1 = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-r4-sonda-c-02",
            classes: &classes_alvo,
            token_confirmacao: &tok_c1,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_c1),
            desafio_n3_id: None,
            desafio_n3_hash: &h_c1,
            aplicada_em: 5_010,
        })
        .await
        .unwrap();
    assert_eq!(alt_c1.alteracao.tipo, TipoAlteracaoRede::BandaRaiz);
    assert_eq!(
        alt_c1.alteracao.estado,
        EstadoAlteracaoRede::AguardandoConfirmacao
    );

    let cls_fase1 = repo.listar_classes_banda().await.unwrap();
    assert_eq!(
        cls_fase1
            .iter()
            .find(|c| c.classe == ClasseBanda::Interativo)
            .unwrap()
            .garantia_pct,
        20,
        "Fase 1 nao pode gravar rede_classes antes da confirmacao"
    );

    // Cancelar mantém `rede_classes` intacta.
    repo.cancelar_alteracao(&alt_c1.alteracao.id, &admin, "cancelar teste", 5_015)
        .await
        .unwrap();
    let cls_pos_canc = repo.listar_classes_banda().await.unwrap();
    assert_eq!(
        cls_pos_canc
            .iter()
            .find(|c| c.classe == ClasseBanda::Interativo)
            .unwrap()
            .garantia_pct,
        20
    );

    // Nova Fase 1 + Fase 2 (`confirmar_alteracao`): agora grava atomicamente em `rede_classes`!
    let tok_c2 = token_teste("r4_sonda_c_cls2");
    let h_c2 = hash_n3("r4_sonda_c_cls2");
    let p_c2 = prova_n3_valida(ADMIN, &h_c2, 5_020);
    let alt_c2 = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-r4-sonda-c-03",
            classes: &classes_alvo,
            token_confirmacao: &tok_c2,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_c2),
            desafio_n3_id: None,
            desafio_n3_hash: &h_c2,
            aplicada_em: 5_020,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&alt_c2.alteracao.id, None, 5_021)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_c2.alteracao.id,
        token: &tok_c2,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 5_022,
    })
    .await
    .unwrap();

    let cls_final = repo.listar_classes_banda().await.unwrap();
    assert_eq!(
        cls_final
            .iter()
            .find(|c| c.classe == ClasseBanda::Interativo)
            .unwrap()
            .garantia_pct,
        30
    );
    assert_eq!(
        cls_final
            .iter()
            .find(|c| c.classe == ClasseBanda::Servicos)
            .unwrap()
            .garantia_pct,
        20
    );
}

#[tokio::test]
async fn r4_sonda_d_hash_acao_esperado_rejeita_prova_n3_de_outra_acao() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    ativar_firewall_ufw(&repo, 1_000).await;

    // Cria porta ativa `porta-r4-d-01` e bloqueio amplo ativo `bloq-r4-d-amplo`.
    let tok_p = token_teste("r4_d_porta");
    let h_p = hash_n3("r4_d_porta");
    let p_p = prova_n3_valida(ADMIN, &h_p, 1_100);
    let ab_p = repo
        .abrir_ou_fechar_porta_em_duas_fases(EntradaNovaRegraPorta {
            porta_id: "porta-r4-d-01",
            alteracao_id: "alt-r4-d-porta01",
            entrada: &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                gancho: Some(GanchoPorta::Entrada),
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8444,
                porta_fim: Some(8444),
                origens: vec!["qualquer".to_owned()],
                comentario: Some("teste sonda D".to_owned()),
            },
            escuta_so_no_laco: false,
            token_confirmacao: &tok_p,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_p),
            desafio_n3_id: None,
            desafio_n3_hash: &h_p,
            aplicada_em: 1_100,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&ab_p.aberta.alteracao.id, None, 1_101)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &ab_p.aberta.alteracao.id,
        token: &tok_p,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_102,
    })
    .await
    .unwrap();

    let tok_a = token_teste("r4_d_amplo");
    let h_a = hash_n3("r4_d_amplo");
    let p_a = prova_n3_valida(ADMIN, &h_a, 1_200);
    let mut doc_a = doc_base("eth0", ModoGestaoFirewall::Ufw);
    doc_a.motivo = MotivoPolitica::BloqueioAmplo;
    doc_a.bloqueios_amplos.push(BloqueioAmploDocumento {
        cidr: "198.51.100.0/20".to_owned(),
        camada: CamadaBloqueioPolitica::L7,
        expira_em: None,
    });
    let alt_a = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r4-d-amplo01",
            tipo: TipoAlteracaoRede::BloqueioAmplo,
            motivo: MotivoPolitica::BloqueioAmplo,
            documento: doc_a,
            token_confirmacao: &tok_a,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_a),
            desafio_n3_id: None,
            desafio_n3_hash: &h_a,
            ajudante_operacao_id: None,
            aplicada_em: 1_200,
        })
        .await
        .unwrap();
    repo.inserir_bloqueio(EntradaPersistirBloqueio {
        id: "bloq-r4-d-amplo",
        entrada: &EntradaNovoBloqueio {
            cidr: "198.51.100.0/20".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "sonda D".to_owned(),
            expira_em: None,
            confirmar_derrubar: false,
            alteracao_id: Some(alt_a.alteracao.id.clone()),
        },
        ator: Some(&admin),
        prova_n3: Some(&p_a),
        desafio_n3_hash: Some(&h_a),
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 1_201,
    })
    .await
    .unwrap();
    repo.marcar_aplicacao_ok(&alt_a.alteracao.id, None, 1_202)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &alt_a.alteracao.id,
        token: &tok_a,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 1_203,
    })
    .await
    .unwrap();

    // Prova N3 válida emitida para OUTRA ação (`h_outra`).
    let h_outra = hash_n3("outra_acao_qualquer");
    let p_outra = prova_n3_valida(ADMIN, &h_outra, 1_300);

    // 1. `atualizar_config_simples` (escudo ligado): rejeita `hash_acao_esperado = None` e hash divergente.
    let e_cfg_none = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                escudo_l7: Some(ModoEscudo::Ligado),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            Some(&p_outra),
            None,
            1_300,
        )
        .await
        .unwrap_err();
    assert_eq!(e_cfg_none.status, 403);
    assert_eq!(e_cfg_none.codigo, ERRO_REQUER_NIVEL3);

    let h_esc = hash_n3("acao_escudo");
    let e_cfg_diff = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                escudo_l7: Some(ModoEscudo::Ligado),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            Some(&p_outra),
            Some(&h_esc),
            1_300,
        )
        .await
        .unwrap_err();
    assert_eq!(e_cfg_diff.status, 403);
    assert_eq!(e_cfg_diff.codigo, ERRO_REQUER_NIVEL3);

    // 2. `remover_regra_porta`: rejeita prova emitida para outra ação.
    let h_rem = hash_n3("acao_rem_porta");
    let e_rem_diff = repo
        .remover_regra_porta("porta-r4-d-01", &admin, Some(&p_outra), &h_rem, &[], 1_300)
        .await
        .unwrap_err();
    assert_eq!(e_rem_diff.status, 403);
    assert_eq!(e_rem_diff.codigo, ERRO_REQUER_NIVEL3);

    // 3. `desbloquear_por_id(amplo)`: rejeita `hash_acao_esperado = None` e hash divergente.
    let e_desb_none = repo
        .desbloquear_por_id("bloq-r4-d-amplo", &admin, Some(&p_outra), None, None, 1_300)
        .await
        .unwrap_err();
    assert_eq!(e_desb_none.status, 403);
    assert_eq!(e_desb_none.codigo, ERRO_REQUER_NIVEL3);

    let h_desb = hash_n3("acao_desb_amplo");
    let e_desb_diff = repo
        .desbloquear_por_id(
            "bloq-r4-d-amplo",
            &admin,
            Some(&p_outra),
            Some(&h_desb),
            None,
            1_300,
        )
        .await
        .unwrap_err();
    assert_eq!(e_desb_diff.status, 403);
    assert_eq!(e_desb_diff.codigo, ERRO_REQUER_NIVEL3);

    // 4. `atualizar_classes_banda`: rejeita prova emitida para outra ação.
    let h_cls = hash_n3("acao_classes");
    let tok_cls = token_teste("r4_d_cls");
    let classes_ok = [
        ConfigClasseBanda {
            classe: ClasseBanda::Interativo,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 0,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Servicos,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 2,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Agentes,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 3,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Outros,
            garantia_pct: 15,
            teto_pct: 100,
            prioridade: 4,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Pesado,
            garantia_pct: 10,
            teto_pct: 60,
            prioridade: 6,
        },
    ];
    let e_cls_diff = repo
        .atualizar_classes_banda(EntradaAtualizarClassesBanda {
            alteracao_id: "alt-r4-d-cls0001",
            classes: &classes_ok,
            token_confirmacao: &tok_cls,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p_outra),
            desafio_n3_id: None,
            desafio_n3_hash: &h_cls,
            aplicada_em: 1_300,
        })
        .await
        .unwrap_err();
    assert_eq!(e_cls_diff.status, 403);
    assert_eq!(e_cls_diff.codigo, ERRO_REQUER_NIVEL3);

    // Controle positivo: com a prova vinculada ao hash exato, a remoção de porta sucede!
    let p_rem_ok = prova_n3_valida(ADMIN, &h_rem, 1_301);
    let rem_ok = repo
        .remover_regra_porta("porta-r4-d-01", &admin, Some(&p_rem_ok), &h_rem, &[], 1_301)
        .await
        .unwrap();
    assert_eq!(rem_ok.estado, EstadoRegraPorta::Removida);
}

#[tokio::test]
async fn r4_sonda_e_auditoria_outbox_atomica_sem_500_pos_commit_e_dreno_idempotente() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // Simula indisponibilidade de escrita em `eventos.db::registro` derrubando a tabela.
    sqlx::query("DROP TABLE registro")
        .execute(repo.pool_eventos())
        .await
        .unwrap();

    // Executa 4 mutações reais enquanto `eventos.db::registro` está indisponível:
    // NENHUMA pode retornar `500` pós-`COMMIT`!
    let cfg = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                intervalo_coleta_s: Some(20),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            9_000,
        )
        .await
        .unwrap();
    assert_eq!(cfg.intervalo_coleta_s, 20);

    let tok_cru = "tok_r4_sonda_e_tok_0123456789abcdef0123456789abcdef";
    let tok = TokenConfirmacao::novo_alta_entropia(tok_cru.to_owned()).unwrap();
    let h = hash_n3("r4_sonda_e_alt");
    let p = prova_n3_valida(ADMIN, &h, 9_010);
    let aberta = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r4-sonda-e-01",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p),
            desafio_n3_id: None,
            desafio_n3_hash: &h,
            ajudante_operacao_id: None,
            aplicada_em: 9_010,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&aberta.alteracao.id, None, 9_011)
        .await
        .unwrap();
    let conf = repo
        .confirmar_alteracao(EntradaConfirmarAlteracao {
            alteracao_id: &aberta.alteracao.id,
            token: &tok,
            ator: &admin,
            origem_confirmacao: None,
            ips_locais_maquina: &[],
            provas_kernel: &ConjuntosProvaKernel::default(),
            porta_emergencia_anterior_transitoria: None,
            agora_s: 9_012,
        })
        .await
        .unwrap();
    assert_eq!(conf.linhas_afetadas, 1);

    // Todas as 4 entradas de auditoria estão duravelmente preservadas em
    // `nucleo.db::servico_auditoria_outbox` (`copiado_em IS NULL`) e sem nenhum token cru!
    let pendentes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servico_auditoria_outbox WHERE copiado_em IS NULL",
    )
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(pendentes, 4);

    let vazou_tok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servico_auditoria_outbox \
          WHERE alvo LIKE ?1 OR detalhe LIKE ?1 OR acao LIKE ?1",
    )
    .bind(format!("%{tok_cru}%"))
    .fetch_one(repo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(vazou_tok, 0);

    // Restaura `eventos.db::registro` e drena `servico_auditoria_outbox`:
    // 1ª chamada drena 4 e avança `eventos_consumo_meta.ultimo_auditoria_outbox_id`; 2ª é idempotente (0).
    aplicar_esquema_eventos_c11(repo.pool_eventos())
        .await
        .unwrap();
    let dren1 = repo.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren1, 4);
    let dren2 = repo.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren2, 0);

    let pendentes_pos: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servico_auditoria_outbox")
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(pendentes_pos, 0);

    let marco: i64 = sqlx::query_scalar(
        "SELECT ultimo_auditoria_outbox_id FROM eventos_consumo_meta WHERE id = 1",
    )
    .fetch_one(repo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(marco, 4);

    let auds = repo.listar_auditoria_rede(50).await.unwrap();
    assert_eq!(auds.len(), 4);
    let acoes: Vec<&str> = auds.iter().map(|a| a.acao.as_str()).collect();
    assert!(acoes.contains(&"atualizar_config"));
    assert!(acoes.contains(&"abrir_alteracao"));
    assert!(acoes.contains(&"aplicacao_ok"));
    assert!(acoes.contains(&"confirmar_alteracao"));
}

#[tokio::test]
async fn r4_sonda_h_etag_muda_no_mesmo_segundo_para_escudo_cota_pico_e_prazo() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let mesmo_ts = 10_000i64;

    let mut etags = std::collections::BTreeSet::new();

    // Base no timestamp `mesmo_ts`
    let c0 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                intervalo_coleta_s: Some(10),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(etags.insert(c0.etag.clone()));

    // 1. `prazo_reversao_s` no MESMO segundo
    let c1 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(c0.etag),
                prazo_reversao_s: Some(120),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(
        etags.insert(c1.etag.clone()),
        "etag deve mudar para prazo_reversao_s"
    );

    // 2. `escudo_l7` + limiares no MESMO segundo
    let c2 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(c1.etag),
                escudo_l7: Some(ModoEscudo::Observar),
                escudo_l7_por_min: Some(900),
                escudo_l7_por_hora: Some(15_000),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(
        etags.insert(c2.etag.clone()),
        "etag deve mudar para escudo_l7"
    );

    // 3. `escudo_l4` + limiar no MESMO segundo
    let c3 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(c2.etag),
                escudo_l4: Some(ModoEscudo::Observar),
                escudo_l4_novas_por_min: Some(45),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(
        etags.insert(c3.etag.clone()),
        "etag deve mudar para escudo_l4"
    );

    // 4. `cota_*` no MESMO segundo
    let c4 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(c3.etag),
                cota_mensal_bytes: Some(Some(5 * 1_073_741_824)),
                cota_direcao: Some(DirecaoCota::Soma),
                cota_dia_inicio: Some(10),
                cota_fuso: Some("America/Sao_Paulo".to_owned()),
                cota_limitar_kbit: Some(15_000),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(etags.insert(c4.etag.clone()), "etag deve mudar para cota_*");

    // 5. `pico_piso_kbit` no MESMO segundo
    let c5 = repo
        .atualizar_config_simples(
            &EntradaConfigSimplesRede {
                etag_base: Some(c4.etag),
                pico_piso_kbit: Some(75_000),
                ..EntradaConfigSimplesRede::default()
            },
            &admin,
            None,
            None,
            mesmo_ts,
        )
        .await
        .unwrap();
    assert!(
        etags.insert(c5.etag.clone()),
        "etag deve mudar para pico_piso_kbit"
    );

    assert_eq!(etags.len(), 6);
}

// ── Regressão R5 (r2/2): servico_auditoria_outbox sobre v49+v3 imune ao dreno CM-2.4 ──

#[tokio::test]
async fn r5_auditoria_servico_auditoria_outbox_sobre_v49_v3_imune_ao_dreno_cm24() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    assert_eq!(
        aplicar_esquema_nucleo_c11(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c11(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );

    sqlx::query(
        "INSERT INTO auth_contas \
            (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES \
            (?1, ?1, 'Admin R5', 'administrador', 'completo', 'ativa', 'local', '$argon2id$v=19$m=19456,t=2,p=1$abc$def', 1000, 1000)",
    )
    .bind(ADMIN)
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap();

    let repo = RepositorioC11::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let admin = ator_admin();

    // 1. Quebra `eventos.db::registro` durante as mutações para simular indisponibilidade.
    sqlx::query("DROP TABLE registro")
        .execute(&bancos.eventos.pool)
        .await
        .unwrap();

    // Executa 4 mutações C11 + 1 evento canônico CM-2.4 (`rede.alteracao`).
    repo.atualizar_config_simples(
        &EntradaConfigSimplesRede {
            intervalo_coleta_s: Some(25),
            ..EntradaConfigSimplesRede::default()
        },
        &admin,
        None,
        None,
        12_000,
    )
    .await
    .unwrap();

    let tok_cru = "tok_r5_v49_auditoria_0123456789abcdef0123456789abcdef";
    let tok = TokenConfirmacao::novo_alta_entropia(tok_cru.to_owned()).unwrap();
    let h = hash_n3("r5_v49_alt");
    let p = prova_n3_valida(ADMIN, &h, 12_010);
    let aberta = repo
        .abrir_alteracao_duas_fases(EntradaAbrirAlteracao {
            alteracao_id: "alt-r5-v49-out01",
            tipo: TipoAlteracaoRede::Portas,
            motivo: MotivoPolitica::Portas,
            documento: doc_base("eth0", ModoGestaoFirewall::SomenteLeitura),
            token_confirmacao: &tok,
            exige_prova_ssh: false,
            prazo_reversao_s: Some(60),
            ator: &admin,
            prova_n3: Some(&p),
            desafio_n3_id: None,
            desafio_n3_hash: &h,
            ajudante_operacao_id: None,
            aplicada_em: 12_010,
        })
        .await
        .unwrap();
    repo.marcar_aplicacao_ok(&aberta.alteracao.id, None, 12_011)
        .await
        .unwrap();
    repo.confirmar_alteracao(EntradaConfirmarAlteracao {
        alteracao_id: &aberta.alteracao.id,
        token: &tok,
        ator: &admin,
        origem_confirmacao: None,
        ips_locais_maquina: &[],
        provas_kernel: &ConjuntosProvaKernel::default(),
        porta_emergencia_anterior_transitoria: None,
        agora_s: 12_012,
    })
    .await
    .unwrap();

    let seq_ev = repo
        .enfileirar_evento_rede_outbox(
            ADMIN,
            "rede.alteracao",
            &json!({"id": "alt-r5-v49-out01", "estado": "confirmada"}),
            "2026-12-03T10:00:12Z",
            12_012,
        )
        .await
        .unwrap();
    assert!(seq_ev >= 1);

    // (a) `eventos_outbox` recebe ZERO linhas `rede.auditoria` (contém apenas o evento CM-2.4).
    let aud_em_eventos_outbox: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE nome = 'rede.auditoria'")
            .fetch_one(&bancos.nucleo.pool)
            .await
            .unwrap();
    assert_eq!(aud_em_eventos_outbox, 0);

    let total_eventos_outbox: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox")
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(total_eventos_outbox, 1);

    // (b) Simula o dreno completo do `servico` de `eventos_outbox` -> `eventos_consumo`
    //     (sem filtro por `nome`, idêntico a `crates/servico/src/banco.rs:1053-1131`) ANTES do
    //     dreno de auditoria.
    let ev_rows = sqlx::query(
        "SELECT seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                envelope_json, criado_em \
           FROM eventos_outbox WHERE copiado_em IS NULL ORDER BY seq_global ASC",
    )
    .fetch_all(&bancos.nucleo.pool)
    .await
    .unwrap();
    for r in &ev_rows {
        let seq_global: i64 = r.try_get("seq_global").unwrap();
        let evento_id: Option<i64> = r.try_get("evento_id").unwrap();
        let sessao_id: String = r.try_get("sessao_id").unwrap();
        let no_id: String = r.try_get("no_id").unwrap();
        let area_id: String = r.try_get("area_id").unwrap();
        let pessoa: String = r.try_get("pessoa").unwrap();
        let nome: String = r.try_get("nome").unwrap();
        let hora: String = r.try_get("hora").unwrap();
        let envelope_json: String = r.try_get("envelope_json").unwrap();
        let criado_em: i64 = r.try_get("criado_em").unwrap();
        let tam = envelope_json.len() as i64;
        sqlx::query(
            "INSERT INTO eventos_consumo \
                (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
                 envelope_json, tamanho_bytes, criado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(seq_global) DO NOTHING",
        )
        .bind(seq_global)
        .bind(evento_id)
        .bind(&sessao_id)
        .bind(&no_id)
        .bind(&area_id)
        .bind(&pessoa)
        .bind(&nome)
        .bind(&hora)
        .bind(&envelope_json)
        .bind(tam)
        .bind(criado_em)
        .execute(&bancos.eventos.pool)
        .await
        .unwrap();
    }
    sqlx::query("DELETE FROM eventos_outbox")
        .execute(&bancos.nucleo.pool)
        .await
        .unwrap();

    // Simula queda/reinício do processo fechando e reabrindo o conjunto de bancos no disco!
    bancos.fechar().await;
    let bancos2 = abrir_conjunto_bancos(dir.path()).await.unwrap();
    assert_eq!(
        aplicar_esquema_eventos_c11(&bancos2.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    restaurar_registro_oficial(&bancos2.eventos.pool).await;
    let repo2 = RepositorioC11::novo(bancos2.nucleo.pool.clone(), bancos2.eventos.pool.clone());

    // `eventos_consumo` contém apenas o evento `rede.alteracao` (zero vazamento de auditoria).
    let ev_consumo_qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(&bancos2.eventos.pool)
        .await
        .unwrap();
    assert_eq!(ev_consumo_qtd, 1);

    // Todas as 4 linhas de auditoria sobreviveram intactas em `servico_auditoria_outbox` após
    // o esvaziamento completo de `eventos_outbox` + reinício!
    let pend_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servico_auditoria_outbox WHERE copiado_em IS NULL",
    )
    .fetch_one(&bancos2.nucleo.pool)
    .await
    .unwrap();
    assert_eq!(pend_aud, 4);

    // Drena `servico_auditoria_outbox`: chegam exatamente 4 linhas em `eventos.db::registro`.
    let dren1 = repo2.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren1, 4);

    let marco: i64 = sqlx::query_scalar(
        "SELECT ultimo_auditoria_outbox_id FROM eventos_consumo_meta WHERE id = 1",
    )
    .fetch_one(&bancos2.eventos.pool)
    .await
    .unwrap();
    assert_eq!(marco, 4);

    // Simula queda entre `tx_ev.commit()` e `DELETE FROM servico_auditoria_outbox` reinserindo
    // a linha já copiada (`id = 4`): novo dreno deduplica via `ultimo_auditoria_outbox_id`,
    // retorna `0` e limpa a linha sem duplicar em `registro`!
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (id, email, via, acao, alvo, detalhe, em) \
         VALUES (4, ?1, 'rede.alteracao', 'confirmar_alteracao', 'alt-r5-v49-out01', 'replay', 12012)",
    )
    .bind(ADMIN)
    .execute(&bancos2.nucleo.pool)
    .await
    .unwrap();
    let dren_replay = repo2.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren_replay, 0);
    let dren_vazio = repo2.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren_vazio, 0);

    let sobrou: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servico_auditoria_outbox")
        .fetch_one(&bancos2.nucleo.pool)
        .await
        .unwrap();
    assert_eq!(sobrou, 0);

    let auds = repo2.listar_auditoria_rede(50).await.unwrap();
    assert_eq!(auds.len(), 4);
    let acoes: Vec<&str> = auds.iter().map(|a| a.acao.as_str()).collect();
    assert!(acoes.contains(&"atualizar_config"));
    assert!(acoes.contains(&"abrir_alteracao"));
    assert!(acoes.contains(&"aplicacao_ok"));
    assert!(acoes.contains(&"confirmar_alteracao"));
    afirmar_token_ausente_nos_bancos(&repo2, tok_cru).await;

    verificar_integridade_sqlite(&bancos2.nucleo.pool)
        .await
        .unwrap();
    verificar_integridade_sqlite(&bancos2.eventos.pool)
        .await
        .unwrap();
    bancos2.fechar().await;
}

// ── Regressões R6 (r1/2: S3, S4, auditoria faixas delta, eventos_outbox standalone) ───

#[tokio::test]
async fn r6_sonda_s3_600_escudos_nao_afogam_registro_e_resumo_diario_por_origem_idempotente() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let dia_utc = 1_700_006_400i64; // 00:00:00 UTC exato

    // 1 ação manual auditada no início do dia.
    repo.atualizar_config_simples(
        &EntradaConfigSimplesRede {
            intervalo_coleta_s: Some(15),
            ..EntradaConfigSimplesRede::default()
        },
        &admin,
        None,
        None,
        dia_utc + 10,
    )
    .await
    .unwrap();

    // Rajada de 600 bloqueios automáticos distintos (`400` auto_l7 + `200` auto_l4).
    for i in 0..600u32 {
        let oct3 = (i / 250) as u8;
        let oct4 = ((i % 250) + 1) as u8;
        let cidr = CidrCanonico::parse(&format!("198.51.{oct3}.{oct4}/32")).unwrap();
        let origem = if i < 400 {
            OrigemBloqueio::AutoL7
        } else {
            OrigemBloqueio::AutoL4
        };
        repo.registrar_bloqueio_automatico_escudo(
            &format!("bloq-s3-auto-{i:04}"),
            &cidr,
            origem,
            "rajada s3",
            3_600,
            &[],
            &[],
            &[],
            dia_utc + 100 + i64::from(i),
        )
        .await
        .unwrap();
    }

    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 600);

    // `listar_auditoria_rede(500)` NÃO foi afogado: preserva a ação manual com 0 linhas de escudo.
    let auds_antes = repo.listar_auditoria_rede(500).await.unwrap();
    assert_eq!(auds_antes.len(), 1);
    assert_eq!(auds_antes[0].acao, "atualizar_config");

    // Antes do fechamento do dia UTC (`< dia_utc + 86_400`): no-op seguro, não congela parcial.
    assert!(
        repo.emitir_resumo_diario_escudo(dia_utc + 500, dia_utc + 86_000)
            .await
            .unwrap()
            .is_empty()
    );

    // Após fechamento do dia UTC (`>= dia_utc + 86_400`): grava exatamente 1 linha para `auto_l4` e 1 para `auto_l7`.
    let resumos1 = repo
        .emitir_resumo_diario_escudo(dia_utc + 500, dia_utc + 86_400)
        .await
        .unwrap();
    assert_eq!(resumos1.len(), 2);
    let r_l4 = resumos1
        .iter()
        .find(|r| r.origem == OrigemBloqueio::AutoL4)
        .unwrap();
    let r_l7 = resumos1
        .iter()
        .find(|r| r.origem == OrigemBloqueio::AutoL7)
        .unwrap();
    assert_eq!(
        (
            r_l4.total_bloqueios,
            r_l4.origens_distintas,
            r_l4.emitido_agora
        ),
        (200, 200, true)
    );
    assert_eq!(
        (
            r_l7.total_bloqueios,
            r_l7.origens_distintas,
            r_l7.emitido_agora
        ),
        (400, 400, true)
    );

    // Repetição é 100% idempotente.
    let resumos2 = repo
        .emitir_resumo_diario_escudo(dia_utc + 500, dia_utc + 86_450)
        .await
        .unwrap();
    assert_eq!(resumos2.len(), 2);
    assert!(resumos2.iter().all(|r| !r.emitido_agora));

    let auds_depois = repo.listar_auditoria_rede(500).await.unwrap();
    assert_eq!(auds_depois.len(), 3);
    assert!(auds_depois.iter().any(|a| a.acao == "atualizar_config"));
    assert_eq!(
        auds_depois
            .iter()
            .filter(|a| a.via == "rede.escudo" && a.acao == "resumo_diario_escudo")
            .count(),
        2
    );
}

#[tokio::test]
async fn r6_sonda_s4_bloqueio_delta_manual_promove_automatico_e_prazo_menor() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let cidr = CidrCanonico::parse("198.51.100.7/32").unwrap();

    // 1. Escudo grava `auto_l7` de 15 min (`900 s`) em `t = 50_000`.
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-s4-auto-001",
        &cidr,
        OrigemBloqueio::AutoL7,
        "rajada 401",
        900,
        &[],
        &[],
        &[],
        50_000,
    )
    .await
    .unwrap();

    // 2. Admin envia delta `manual` de 7 dias (`604_800 s`) para o mesmo `/32` + `L7`:
    //    DEVE promover (`adicionados == 1`, `ja_existentes == 0`) em vez de engolir!
    let exp_7d = 50_010 + 604_800;
    let item_manual_7d = [ItemDeltaAdicionarRepo {
        id: "bloq-s4-man-7d01".to_owned(),
        cidr: "198.51.100.7/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "escalado pelo admin 7d".to_owned(),
        expira_em: Some(exp_7d),
        confirmar_derrubar: false,
    }];
    let d_prom = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item_manual_7d,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 50_010,
        })
        .await
        .unwrap();
    assert_eq!(d_prom.adicionados, 1);
    assert_eq!(d_prom.ja_existentes, 0);
    assert_eq!(d_prom.bloqueios_ativos_total, 1);

    // 3. Repetir o mesmo delta (ou prazo menor) é idempotente (`ja_existentes == 1`).
    let d_rep = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item_manual_7d,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 50_020,
        })
        .await
        .unwrap();
    assert_eq!(d_rep.adicionados, 0);
    assert_eq!(d_rep.ja_existentes, 1);

    // 4. Após `901 s` (quando o antigo `auto_l7` venceria), o bloqueio manual segue 100% ativo!
    assert_eq!(repo.expirar_bloqueios_vencidos(50_901).await.unwrap(), 0);
    let ativos = repo
        .listar_bloqueios_ativos(50_901, Some(CamadaBloqueio::L7), 50)
        .await
        .unwrap();
    assert_eq!(ativos.len(), 1);
    assert_eq!(ativos[0].id, "bloq-s4-man-7d01");
    assert_eq!(ativos[0].origem, OrigemBloqueio::Manual);
    assert_eq!(ativos[0].expira_em, Some(exp_7d));

    // 5. Promover manual de 7 dias para manual permanente (com N3) também substitui atomicamente.
    let h_perm = hash_n3("s4_perm");
    let p_perm = prova_n3_valida(ADMIN, &h_perm, 50_950);
    let item_perm = [ItemDeltaAdicionarRepo {
        id: "bloq-s4-man-perm".to_owned(),
        cidr: "198.51.100.7/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "promovido permanente".to_owned(),
        expira_em: None,
        confirmar_derrubar: false,
    }];
    let d_perm = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item_perm,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: Some(&p_perm),
            desafio_n3_hash: Some(&h_perm),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 50_950,
        })
        .await
        .unwrap();
    assert_eq!(d_perm.adicionados, 1);
    assert_eq!(d_perm.bloqueios_ativos_total, 1);
    let ativos_perm = repo
        .listar_bloqueios_ativos(exp_7d + 10_000, Some(CamadaBloqueio::L7), 50)
        .await
        .unwrap();
    assert_eq!(ativos_perm.len(), 1);
    assert_eq!(ativos_perm[0].id, "bloq-s4-man-perm");
    assert_eq!(ativos_perm[0].expira_em, None);
}

#[tokio::test]
async fn r6_auditoria_faixas_bloqueio_delta_e_eventos_outbox_standalone() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();

    // 1. Lote delta adicionando 2 faixas manuais.
    let lote_add = [
        ItemDeltaAdicionarRepo {
            id: "bloq-r6-aud-0001".to_owned(),
            cidr: "198.51.100.21/32".to_owned(),
            camada: CamadaBloqueio::L4,
            origem: OrigemBloqueio::Manual,
            motivo: "faixa 1".to_owned(),
            expira_em: Some(70_000),
            confirmar_derrubar: false,
        },
        ItemDeltaAdicionarRepo {
            id: "bloq-r6-aud-0002".to_owned(),
            cidr: "198.51.100.22/32".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "faixa 2".to_owned(),
            expira_em: Some(70_000),
            confirmar_derrubar: false,
        },
    ];
    repo.aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
        adicionar: &lote_add,
        remover_cidrs: &[],
        camada_remocao: None,
        ator: Some(&admin),
        prova_n3: None,
        desafio_n3_hash: None,
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 60_000,
    })
    .await
    .unwrap();

    // 2. Lote delta adicionando 1 faixa e removendo 1 faixa.
    let lote_mix = [ItemDeltaAdicionarRepo {
        id: "bloq-r6-aud-0003".to_owned(),
        cidr: "198.51.100.23/32".to_owned(),
        camada: CamadaBloqueio::L4,
        origem: OrigemBloqueio::Manual,
        motivo: "faixa 3".to_owned(),
        expira_em: Some(70_000),
        confirmar_derrubar: false,
    }];
    let rem_mix = vec!["198.51.100.21/32".to_owned()];
    repo.aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
        adicionar: &lote_mix,
        remover_cidrs: &rem_mix,
        camada_remocao: None,
        ator: Some(&admin),
        prova_n3: None,
        desafio_n3_hash: None,
        protegidos_ajudante: &[],
        protecoes_dinamicas: &[],
        ips_locais_maquina: &[],
        agora_s: 60_010,
    })
    .await
    .unwrap();

    // Todas as faixas manuais adicionadas e removidas aparecem explicitamente em `registro` (`C11-26`).
    let auds = repo.listar_auditoria_rede(50).await.unwrap();
    for cidr_esp in ["198.51.100.21/32", "198.51.100.22/32", "198.51.100.23/32"] {
        assert!(
            auds.iter()
                .any(|a| a.acao == "bloqueio_delta_adicionar" && a.alvo == cidr_esp),
            "faixa adicionada {cidr_esp} deve constar explicitamente no registro"
        );
    }
    assert!(
        auds.iter()
            .any(|a| a.acao == "bloqueio_delta_remover" && a.alvo == "198.51.100.21/32"),
        "faixa removida 198.51.100.21/32 deve constar explicitamente no registro"
    );

    // 3. Nota (c): `enfileirar_evento_rede_outbox` funciona também em `DDL_NUCLEO_C11` standalone.
    let seq = repo
        .enfileirar_evento_rede_outbox(
            ADMIN,
            "rede.bloqueio",
            &json!({"cidr": "198.51.100.23/32"}),
            "2026-12-03T11:00:00Z",
            60_020,
        )
        .await
        .unwrap();
    assert!(seq >= 1);
}

// ── Regressões R7 (r2/2: 4 pontos cirúrgicos) ───────────────────────────────────

#[tokio::test]
async fn r7_1_bloqueio_delta_mesmo_id_prazo_maior_sem_409() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let base_id = "bloq-r7-same-id01";

    // 1. Insere bloqueio manual de 1 h (`50_000 + 3_600`).
    let item1 = [ItemDeltaAdicionarRepo {
        id: base_id.to_owned(),
        cidr: "198.51.100.41/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "prazo 1h".to_owned(),
        expira_em: Some(50_000 + 3_600),
        confirmar_derrubar: false,
    }];
    let d1 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item1,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 50_000,
        })
        .await
        .unwrap();
    assert_eq!((d1.adicionados, d1.bloqueios_ativos_total), (1, 1));

    // 2. Repete o MESMO `id` com prazo maior dentro de `criado_em + 7d` (`50_010 + 86_400`):
    //    atualiza in-place sem `409` PK e mantém o mesmo `id`!
    let exp_24h = 50_010 + 86_400;
    let item2 = [ItemDeltaAdicionarRepo {
        id: base_id.to_owned(),
        cidr: "198.51.100.41/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "prazo estendido 24h".to_owned(),
        expira_em: Some(exp_24h),
        confirmar_derrubar: false,
    }];
    let d2 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item2,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 50_010,
        })
        .await
        .unwrap();
    assert_eq!(
        (d2.adicionados, d2.ja_existentes, d2.bloqueios_ativos_total),
        (1, 0, 1)
    );
    let ativos2 = repo
        .listar_bloqueios_ativos(50_015, Some(CamadaBloqueio::L7), 50)
        .await
        .unwrap();
    assert_eq!(ativos2.len(), 1);
    assert_eq!(ativos2[0].id, base_id);
    assert_eq!(ativos2[0].expira_em, Some(exp_24h));

    // 3. Mais tarde (`t = 150_000`), repete o MESMO `id` com `agora_s + 7d` (`> criado_em_original + 7d`):
    //    encerra a linha anterior e insere nova com ID derivado sem `409`!
    let exp_7d_novo = 150_000 + 604_800;
    let item3 = [ItemDeltaAdicionarRepo {
        id: base_id.to_owned(),
        cidr: "198.51.100.41/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "renovado 7d".to_owned(),
        expira_em: Some(exp_7d_novo),
        confirmar_derrubar: false,
    }];
    let d3 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item3,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 150_000,
        })
        .await
        .unwrap();
    assert_eq!((d3.adicionados, d3.bloqueios_ativos_total), (1, 1));
    let ativos3 = repo
        .listar_bloqueios_ativos(150_010, Some(CamadaBloqueio::L7), 50)
        .await
        .unwrap();
    assert_eq!(ativos3.len(), 1);
    assert_eq!(ativos3[0].expira_em, Some(exp_7d_novo));

    // 4. Promove para permanente com o MESMO `id` + N3: sem `409`!
    let h_perm = hash_n3("r7_same_id_perm");
    let p_perm = prova_n3_valida(ADMIN, &h_perm, 150_050);
    let item4 = [ItemDeltaAdicionarRepo {
        id: ativos3[0].id.clone(),
        cidr: "198.51.100.41/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "promovido permanente mesmo id".to_owned(),
        expira_em: None,
        confirmar_derrubar: false,
    }];
    let d4 = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &item4,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: Some(&p_perm),
            desafio_n3_hash: Some(&h_perm),
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: 150_050,
        })
        .await
        .unwrap();
    assert_eq!((d4.adicionados, d4.bloqueios_ativos_total), (1, 1));
    let ativos4 = repo
        .listar_bloqueios_ativos(exp_7d_novo + 50_000, Some(CamadaBloqueio::L7), 50)
        .await
        .unwrap();
    assert_eq!(ativos4.len(), 1);
    assert_eq!(ativos4[0].expira_em, None);
}

#[tokio::test]
async fn r7_2_emitir_resumo_diario_escudo_nao_congela_dia_aberto() {
    let (_dir, repo) = criar_repo_standalone().await;
    let dia_utc = 1_700_006_400i64; // 00:00:00 UTC

    // 2 bloqueios cedo no dia.
    for i in 0..2u8 {
        let cidr = CidrCanonico::parse(&format!("198.51.100.{}/32", 10 + i)).unwrap();
        repo.registrar_bloqueio_automatico_escudo(
            &format!("bloq-r7-cedo-00{i}"),
            &cidr,
            OrigemBloqueio::AutoL7,
            "cedo",
            3_600,
            &[],
            &[],
            &[],
            dia_utc + 100 + i64::from(i),
        )
        .await
        .unwrap();
    }

    // 1 segundo antes de fechar o dia UTC (`dia_utc + 86_399`): DEVE retornar vazio e não marcar emitido.
    let aberto = repo
        .emitir_resumo_diario_escudo(dia_utc + 500, dia_utc + 86_399)
        .await
        .unwrap();
    assert!(aberto.is_empty());

    let marcados: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rede_escudo_resumos_emitidos")
        .fetch_one(repo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(marcados, 0);

    // Mais 3 bloqueios tardios ainda dentro do mesmo dia UTC.
    for i in 0..3u8 {
        let cidr = CidrCanonico::parse(&format!("198.51.100.{}/32", 20 + i)).unwrap();
        repo.registrar_bloqueio_automatico_escudo(
            &format!("bloq-r7-tarde-0{i}"),
            &cidr,
            OrigemBloqueio::AutoL7,
            "tarde",
            3_600,
            &[],
            &[],
            &[],
            dia_utc + 86_390 + i64::from(i),
        )
        .await
        .unwrap();
    }

    // No fechamento exato do dia (`dia_utc + 86_400`): emite o total COMPLETO (`5` bloqueios)!
    let fechado = repo
        .emitir_resumo_diario_escudo(dia_utc + 500, dia_utc + 86_400)
        .await
        .unwrap();
    assert_eq!(fechado.len(), 1);
    assert_eq!(fechado[0].origem, OrigemBloqueio::AutoL7);
    assert_eq!(fechado[0].total_bloqueios, 5);
    assert_eq!(fechado[0].origens_distintas, 5);
    assert!(fechado[0].emitido_agora);

    let auds = repo.listar_auditoria_rede(50).await.unwrap();
    assert_eq!(auds.len(), 1);
    assert!(auds[0].detalhe.contains("total_bloqueios=5"));
}

#[tokio::test]
async fn r7_3_emitir_resumo_diario_escudo_atomico_concorrencia_e_eventos_db_fora() {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c11_esquema_oficial.rs.
        return;
    }
    let (_dir, repo) = criar_repo_standalone().await;
    let dia_utc = 1_700_006_400i64;

    let c_l7 = CidrCanonico::parse("198.51.100.61/32").unwrap();
    let c_l4 = CidrCanonico::parse("198.51.100.62/32").unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-r7-conc-l71",
        &c_l7,
        OrigemBloqueio::AutoL7,
        "conc l7",
        3_600,
        &[],
        &[],
        &[],
        dia_utc + 100,
    )
    .await
    .unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-r7-conc-l41",
        &c_l4,
        OrigemBloqueio::AutoL4,
        "conc l4",
        3_600,
        &[],
        &[],
        &[],
        dia_utc + 101,
    )
    .await
    .unwrap();

    // Derruba `eventos.db::registro` para simular indisponibilidade total do banco de eventos!
    sqlx::query("DROP TABLE registro")
        .execute(repo.pool_eventos())
        .await
        .unwrap();

    // Dispara 20 tarefas concorrentes sobre o mesmo dia fechado enquanto `eventos.db` está fora.
    let n = 20usize;
    let barreira = Arc::new(Barrier::new(n));
    let repo_arc = Arc::new(repo);
    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let b = Arc::clone(&barreira);
        let r = Arc::clone(&repo_arc);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            r.emitir_resumo_diario_escudo(dia_utc, dia_utc + 86_400)
                .await
                .unwrap()
        }));
    }

    let mut total_emitidos_agora = 0usize;
    for h in handles {
        let res = h.await.unwrap();
        assert_eq!(res.len(), 2);
        total_emitidos_agora += res.iter().filter(|item| item.emitido_agora).count();
    }
    assert_eq!(
        total_emitidos_agora, 2,
        "exatamente 1 emissao para auto_l4 e 1 para auto_l7 entre 20 tarefas concorrentes"
    );

    let outbox_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servico_auditoria_outbox \
          WHERE via = 'rede.escudo' AND acao = 'resumo_diario_escudo'",
    )
    .fetch_one(repo_arc.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        outbox_qtd, 2,
        "zero duplicatas em servico_auditoria_outbox com eventos.db fora"
    );

    // Restaura `eventos.db::registro`, drena e dispara mais 10 chamadas concorrentes: ainda 2 linhas exatas!
    aplicar_esquema_eventos_c11(repo_arc.pool_eventos())
        .await
        .unwrap();
    let dren = repo_arc.drenar_auditoria_outbox(100).await.unwrap();
    assert_eq!(dren, 2);

    let barreira2 = Arc::new(Barrier::new(10));
    let mut handles2 = Vec::with_capacity(10);
    for _ in 0..10 {
        let b = Arc::clone(&barreira2);
        let r = Arc::clone(&repo_arc);
        handles2.push(tokio::spawn(async move {
            b.wait().await;
            r.emitir_resumo_diario_escudo(dia_utc, dia_utc + 86_500)
                .await
                .unwrap()
        }));
    }
    for h in handles2 {
        let res = h.await.unwrap();
        assert!(res.iter().all(|item| !item.emitido_agora));
    }

    let reg_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro \
          WHERE via = 'rede.escudo' AND acao = 'resumo_diario_escudo'",
    )
    .fetch_one(repo_arc.pool_eventos())
    .await
    .unwrap();
    assert_eq!(reg_qtd, 2);
}

#[tokio::test]
async fn r7_4_explain_query_plan_usa_idx_rede_bloqueios_origem_criado() {
    let (_dir, repo) = criar_repo_standalone().await;

    let plano_diario: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT origem, COUNT(*) AS total_bloqueios, COUNT(DISTINCT cidr) AS origens_distintas \
           FROM rede_bloqueios \
          WHERE origem IN ('auto_l4', 'auto_l7') AND criado_em >= ?1 AND criado_em < ?2 \
          GROUP BY origem ORDER BY origem ASC",
    )
    .bind(1_700_006_400i64)
    .bind(1_700_092_800i64)
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").unwrap())
    .collect();
    let txt_diario = plano_diario.join(" | ");
    assert!(
        txt_diario.contains("idx_rede_bloqueios_origem_criado"),
        "emitir_resumo_diario_escudo deve usar idx_rede_bloqueios_origem_criado: {txt_diario}"
    );
    assert!(
        !txt_diario.contains("SCAN rede_bloqueios"),
        "emitir_resumo_diario_escudo nao pode fazer SCAN rede_bloqueios: {txt_diario}"
    );

    let plano_24h: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT COUNT(*) AS qtd FROM rede_bloqueios \
          WHERE origem IN ('auto_l4', 'auto_l7') AND criado_em >= ?1",
    )
    .bind(1_700_006_400i64)
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").unwrap())
    .collect();
    let txt_24h = plano_24h.join(" | ");
    assert!(
        txt_24h.contains("idx_rede_bloqueios_origem_criado"),
        "obter_resumo_escudos deve usar idx_rede_bloqueios_origem_criado: {txt_24h}"
    );
    assert!(
        !txt_24h.contains("SCAN rede_bloqueios"),
        "obter_resumo_escudos nao pode fazer SCAN rede_bloqueios: {txt_24h}"
    );
}

// ── Regressões R8 (r1/2: índice parcial, derivação PK multi-tentativa, totais selados) ─

#[tokio::test]
async fn r8_1_explain_query_plan_indice_parcial_ativos_expira_e_auto_origem_criado() {
    let (_dir, repo) = criar_repo_standalone().await;

    // 1. `obter_resumo_escudos` (ativos `removido_em IS NULL GROUP BY origem`):
    //    DEVE usar `idx_rede_bloqueios_expira`, NUNCA `idx_rede_bloqueios_origem_criado` nem SCAN cheio!
    let plano_ativos: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT origem, COUNT(*) AS qtd \
           FROM rede_bloqueios \
          WHERE removido_em IS NULL \
            AND (expira_em IS NULL OR expira_em > ?1 OR criado_em > ?1) \
          GROUP BY origem",
    )
    .bind(1_700_006_400i64)
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").unwrap())
    .collect();
    let txt_ativos = plano_ativos.join(" | ");
    assert!(
        txt_ativos.contains("idx_rede_bloqueios_expira"),
        "obter_resumo_escudos (ativos) deve usar idx_rede_bloqueios_expira: {txt_ativos}"
    );
    assert!(
        !txt_ativos.contains("idx_rede_bloqueios_origem_criado"),
        "obter_resumo_escudos (ativos) nao pode usar idx_rede_bloqueios_origem_criado: {txt_ativos}"
    );

    // 2. `obter_resumo_escudos` (`auto_24h`): usa índice parcial `idx_rede_bloqueios_origem_criado`.
    let plano_24h: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT COUNT(*) AS qtd FROM rede_bloqueios \
          WHERE origem IN ('auto_l4', 'auto_l7') AND criado_em >= ?1",
    )
    .bind(1_700_006_400i64)
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").unwrap())
    .collect();
    let txt_24h = plano_24h.join(" | ");
    assert!(
        txt_24h.contains("idx_rede_bloqueios_origem_criado"),
        "obter_resumo_escudos (auto_24h) deve usar idx_rede_bloqueios_origem_criado: {txt_24h}"
    );
    assert!(
        !txt_24h.contains("SCAN rede_bloqueios"),
        "obter_resumo_escudos (auto_24h) nao pode fazer SCAN: {txt_24h}"
    );

    // 3. `emitir_resumo_diario_escudo`: usa índice parcial `idx_rede_bloqueios_origem_criado`.
    let plano_diario: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN \
         SELECT origem, COUNT(*) AS total_bloqueios, COUNT(DISTINCT cidr) AS origens_distintas \
           FROM rede_bloqueios \
          WHERE origem IN ('auto_l4', 'auto_l7') AND criado_em >= ?1 AND criado_em < ?2 \
          GROUP BY origem ORDER BY origem ASC",
    )
    .bind(1_700_006_400i64)
    .bind(1_700_092_800i64)
    .fetch_all(repo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.try_get::<String, _>("detail").unwrap())
    .collect();
    let txt_diario = plano_diario.join(" | ");
    assert!(
        txt_diario.contains("idx_rede_bloqueios_origem_criado"),
        "emitir_resumo_diario_escudo deve usar idx_rede_bloqueios_origem_criado: {txt_diario}"
    );
    assert!(
        !txt_diario.contains("SCAN rede_bloqueios"),
        "emitir_resumo_diario_escudo nao pode fazer SCAN: {txt_diario}"
    );
}

#[tokio::test]
async fn r8_2_derivacao_id_livre_colisao_mesmo_segundo_camadas_e_rebloqueio_auto() {
    let (_dir, repo) = criar_repo_standalone().await;
    let admin = ator_admin();
    let t = 80_000i64;
    let mesmo_id = "bloq-r8-colisao1";

    // (a) Remover e re-adicionar com o MESMO `id`, `cidr`, `camada` e `expira_em` no MESMO segundo `t`
    //     múltiplas vezes seguidas -> laço de tentativas deriva PK livre sem jamais dar 409!
    let item_l7 = [ItemDeltaAdicionarRepo {
        id: mesmo_id.to_owned(),
        cidr: "198.51.100.81/32".to_owned(),
        camada: CamadaBloqueio::L7,
        origem: OrigemBloqueio::Manual,
        motivo: "mesmo segundo".to_owned(),
        expira_em: Some(t + 3_600),
        confirmar_derrubar: false,
    }];
    let rem_81 = vec!["198.51.100.81/32".to_owned()];

    for rodada in 0..3u8 {
        let add = repo
            .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
                adicionar: &item_l7,
                remover_cidrs: &[],
                camada_remocao: None,
                ator: Some(&admin),
                prova_n3: None,
                desafio_n3_hash: None,
                protegidos_ajudante: &[],
                protecoes_dinamicas: &[],
                ips_locais_maquina: &[],
                agora_s: t,
            })
            .await
            .unwrap();
        assert_eq!(add.adicionados, 1, "rodada {rodada} deve adicionar sem 409");
        if rodada < 2 {
            let rem = repo
                .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
                    adicionar: &[],
                    remover_cidrs: &rem_81,
                    camada_remocao: Some(CamadaBloqueio::L7),
                    ator: Some(&admin),
                    prova_n3: None,
                    desafio_n3_hash: None,
                    protegidos_ajudante: &[],
                    protecoes_dinamicas: &[],
                    ips_locais_maquina: &[],
                    agora_s: t,
                })
                .await
                .unwrap();
            assert_eq!(rem.removidos, 1);
        }
    }

    // (b) Mesmo `id` + mesmo CIDR em camadas `L4` e `L7` no MESMO lote e MESMO segundo `t` -> Ok!
    let lote_duas_camadas = [
        ItemDeltaAdicionarRepo {
            id: "bloq-r8-camadas1".to_owned(),
            cidr: "198.51.100.82/32".to_owned(),
            camada: CamadaBloqueio::L4,
            origem: OrigemBloqueio::Manual,
            motivo: "camada l4".to_owned(),
            expira_em: Some(t + 3_600),
            confirmar_derrubar: false,
        },
        ItemDeltaAdicionarRepo {
            id: "bloq-r8-camadas1".to_owned(),
            cidr: "198.51.100.82/32".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "camada l7".to_owned(),
            expira_em: Some(t + 3_600),
            confirmar_derrubar: false,
        },
    ];
    let d_cam = repo
        .aplicar_bloqueio_delta_idempotente(EntradaBloqueioDeltaRepo {
            adicionar: &lote_duas_camadas,
            remover_cidrs: &[],
            camada_remocao: None,
            ator: Some(&admin),
            prova_n3: None,
            desafio_n3_hash: None,
            protegidos_ajudante: &[],
            protecoes_dinamicas: &[],
            ips_locais_maquina: &[],
            agora_s: t,
        })
        .await
        .unwrap();
    assert_eq!(d_cam.adicionados, 2);

    // (c) Rebloqueio automático no MESMO segundo `t_auto` após desbloqueio manual, repetindo `id`!
    let t_auto = 80_100i64;
    let cidr_auto = CidrCanonico::parse("198.51.100.83/32").unwrap();
    for rodada in 0..3u8 {
        let salvo = repo
            .registrar_bloqueio_automatico_escudo(
                "bloq-r8-auto-id1",
                &cidr_auto,
                OrigemBloqueio::AutoL7,
                "rajada mesmo segundo",
                900,
                &[],
                &[],
                &[],
                t_auto,
            )
            .await
            .unwrap();
        if rodada < 2 {
            repo.desbloquear_por_id(&salvo.id, &admin, None, None, None, t_auto)
                .await
                .unwrap();
        }
    }
    assert_eq!(repo.obter_contador_bloqueios_ativos().await.unwrap(), 4);
}

#[tokio::test]
async fn r8_3_emitir_resumo_diario_escudo_devolve_totais_selados_apos_linha_tardia() {
    let (_dir, repo) = criar_repo_standalone().await;
    let dia_utc = 1_700_006_400i64;

    // 2 bloqueios `auto_l7` no dia fechado.
    for i in 0..2u8 {
        let cidr = CidrCanonico::parse(&format!("198.51.100.{}/32", 90 + i)).unwrap();
        repo.registrar_bloqueio_automatico_escudo(
            &format!("bloq-r8-sel-00{i}"),
            &cidr,
            OrigemBloqueio::AutoL7,
            "selado",
            3_600,
            &[],
            &[],
            &[],
            dia_utc + 100 + i64::from(i),
        )
        .await
        .unwrap();
    }

    // 1ª emissão após fechamento: sela `total_bloqueios = 2` em `rede_escudo_resumos_emitidos` e `registro`.
    let r1 = repo
        .emitir_resumo_diario_escudo(dia_utc, dia_utc + 86_400)
        .await
        .unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(
        (
            r1[0].origem,
            r1[0].total_bloqueios,
            r1[0].origens_distintas,
            r1[0].emitido_agora
        ),
        (OrigemBloqueio::AutoL7, 2, 2, true)
    );

    // Linha tardia chega com `criado_em = dia_utc + 86_399` (último segundo do dia já selado!).
    let cidr_tardio = CidrCanonico::parse("198.51.100.99/32").unwrap();
    repo.registrar_bloqueio_automatico_escudo(
        "bloq-r8-sel-tard",
        &cidr_tardio,
        OrigemBloqueio::AutoL7,
        "linha tardia",
        3_600,
        &[],
        &[],
        &[],
        dia_utc + 86_399,
    )
    .await
    .unwrap();

    // 2ª chamada DEVE devolver os totais selados (`2`, `emitido_agora = false`), idênticos ao `registro`!
    let r2 = repo
        .emitir_resumo_diario_escudo(dia_utc, dia_utc + 86_500)
        .await
        .unwrap();
    assert_eq!(r2.len(), 1);
    assert_eq!(
        (
            r2[0].origem,
            r2[0].total_bloqueios,
            r2[0].origens_distintas,
            r2[0].emitido_agora
        ),
        (OrigemBloqueio::AutoL7, 2, 2, false)
    );

    let auds = repo.listar_auditoria_rede(50).await.unwrap();
    assert_eq!(auds.len(), 1);
    assert!(auds[0].detalhe.contains("total_bloqueios=2"));
}

#[tokio::test]
async fn bf10_c11_registro_em_escrito_e_consultado_em_milissegundos() {
    let (_dir, repo) = criar_repo_standalone().await;
    let agora_s = 1_700_100_000i64;
    repo.registrar_auditoria(
        "adm@exemplo.invalid",
        "rede.escudo",
        "escudo_observar",
        "198.51.100.10/32",
        "teste ms",
        agora_s,
    )
    .await
    .unwrap();

    let auds = repo.listar_auditoria_rede(10).await.unwrap();
    assert_eq!(auds.len(), 1);
    assert_eq!(auds[0].em, agora_s * 1_000);

    let resumo = repo.obter_resumo_escudos(agora_s + 100).await.unwrap();
    assert_eq!(resumo.eventos_escudo_24h, 1);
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
