#![forbid(unsafe_code)]

//! Suíte de testes SQLite reais (`sqlx`) da camada de persistência do Caderno 6 v1.5
//! (`N4b` · §6 `C6-29` — `nucleo.db` + `eventos.db`, zero `redb`, zero `INSERT OR REPLACE`):
//! - idempotência `2x` standalone e sobre banco completo `v49` + `v3` (`abrir_conjunto_bancos`),
//!   `PRAGMA integrity_check == "ok"`, `PRAGMA foreign_key_check` vazio e zero `.redb`;
//! - bloco diferido pós-C10 (`§6.1.C`: guarda de órfãs + `4` gatilhos + `agentes_modelos_restricoes`)
//!   e migração incremental `v1.4 -> v1.5` (`EP12-05` / `C8-26.4` em 12 passos, idempotente `2x`);
//! - 5 fontes unificadas, teto `10` + troca atômica de `app_timer`, sincronia `.md` anti-loop,
//!   ETag otimista e cascatas de ciclo de vida (`so_apps`, suspensão/reativação, áreas);
//! - concorrência paralela (`tokio::spawn` / `tokio::join!`) na cerca `A6`: zero duplo disparo no
//!   mesmo slot, `fencing_token` monotônico, worker zumbi `409`, `enfileirar_um`, backoff `30/120/600`
//!   e disjuntor de falhas consecutivas;
//! - scripts Nível 3 + selo HMAC (`C6-09`): bloqueio `126`, adulteração direta em SQL invalidando
//!   selo, proteção contra movimentação, revogação e sobrevivência à purga de `auth_desafios`;
//! - pipeline unificado de avisos (`C6-14..C6-18`), `orq-cron` e `orq-aviso` UDS `SO_PEERCRED`;
//! - cotas `(conta, grupo_cota)`, reconciliação estrita por janela (`EP12-05`), esperas por limite
//!   (`AGT-22`) e esperas por nó (`PC-10` + `A7`: despertar único paralelo e expiração fail-closed
//!   sob recuo de relógio);
//! - importação idempotente `2x` (`C6-25`), virada `N6` atômica (`C6-27`), portão `P14` (`C6-28`),
//!   logs redigidos `<= 256 KiB`, auditoria append-only e drenagem outbox `CM-2.4` sem colisão de
//!   `seq_global`.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nucleo_agenda::c6::avisos::{GravidadeAviso, OrigemTaxaAviso, PoliticaAviso};
use nucleo_agenda::c6::esperas_e_virada::{
    EntradaImportacaoAgendado, EntradaImportacaoRotinaMd, EntradaImportacaoScript,
    EntradaInventarioWrapper, EntradaTelemetriaWrapper, EstadoEsperaNo, EstadoWrapperTransitorio,
    LoteImportacaoAgenda, LoteViradaN6, SolicitacaoEsperaNo, TipoWrapperTransitorio,
};
use nucleo_agenda::c6::execucao::{
    CODIGO_SAIDA_SEM_APROVACAO, ChaveDisparo, EstadoAprovacaoScript, EstadoExecucaoC6,
    ModoExecScript, OrigemDisparoC6, PoliticaConcorrencia, PoliticaMisfire,
};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AutoridadeAgenda, CategoriaOrqAviso, CredencialPeerUds, DecisaoSincroniaMd, DonoMotor,
    EnvelopeOrqAviso, EnvelopeOrqCron, EscopoAcesso, EstadoConta, FonteAgenda, IdentidadePeerUds,
    MotivoSuspensaoItem, PapelGlobal, QuandoAgenda, VerboOrqCron,
};
use nucleo_agenda::c6::redacao::{RedatorSegredos, TETO_BUFFER_SAIDA_BYTES};
use nucleo_agenda::c6::repositorio::{
    AtualizacaoCotaGrupoC6, ContextoOrqCronUds, DDL_NUCLEO_C6, DesfechoExecucaoA6,
    EntradaAuditoriaC6, FiltroAvisosPorTi, LEASE_TTL_PADRAO_S, NovaEsperaLimiteC6,
    NovaRestricaoModeloC6, NovoAvisoC6, NovoItemAgendaC6, NovoLogExecucaoC6, NovoScriptC6,
    OpcoesTrocaDonoLote, PatchItemAgendaC6, RepositorioC6, RequisicaoDisparoA6, ResultadoDisparoA6,
    ResultadoEmissaoAvisoC6, ResultadoEsperaNoSqlite, ResultadoOrqCronSqlite,
    ResultadoRetomadaLimite, SpecAppTimerC6, TipoEventoCotaC6, abrir_pool_sqlite_c6,
    aplicar_esquema_eventos_c6, aplicar_esquema_nucleo_c6, aplicar_esquema_nucleo_c6_pos_c10,
    calcular_proximo_disparo_cron, migrar_c6_v14_para_v15, verificar_integridade_sqlite,
};
use nucleo_agenda::rotina_aprovacao::ChaveAprovacao;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tempfile::{TempDir, tempdir};

type Res<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn sha256_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(TAB[(b >> 4) as usize] as char);
        out.push(TAB[(b & 0x0F) as usize] as char);
    }
    out
}

const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";
const T0: i64 = 1_800_000_000;

struct AmbienteStandalone {
    _dir: TempDir,
    repo: RepositorioC6,
}

/// `true` quando esta suíte roda incluída em `c6_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

async fn abrir_standalone() -> Res<AmbienteStandalone> {
    let dir = tempdir()?;
    let repo = if sobre_esquema_oficial() {
        let conj = abrir_conjunto_bancos(dir.path()).await?;
        RepositorioC6::abrir_sobre_esquema_oficial(
            conj.nucleo.pool.clone(),
            conj.eventos.pool.clone(),
        )
        .await?
    } else {
        let nucleo = abrir_pool_sqlite_c6(&dir.path().join("nucleo.db"), 8).await?;
        let eventos = abrir_pool_sqlite_c6(&dir.path().join("eventos.db"), 4).await?;
        let repo = RepositorioC6::novo(nucleo, eventos);
        repo.inicializar_esquemas().await?;
        repo
    };
    Ok(AmbienteStandalone { _dir: dir, repo })
}

async fn inserir_conta(
    pool: &SqlitePool,
    pessoa: &str,
    papel: &str,
    escopo: &str,
    usuario_so: Option<&str>,
    uid_so: Option<i64>,
) -> Res {
    let email = format!("{pessoa}@exemplo.local");
    sqlx::query(
        "INSERT INTO auth_contas ( \
            pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
            usuario_so, uid_so, criado_em, atualizado_em \
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'ativa', 'local', ?6, ?7, ?8, ?9, ?9)",
    )
    .bind(pessoa)
    .bind(&email)
    .bind(pessoa)
    .bind(papel)
    .bind(escopo)
    .bind(HASH_SENHA_TESTE)
    .bind(usuario_so)
    .bind(uid_so)
    .bind(T0)
    .execute(pool)
    .await?;
    Ok(())
}

/// Conta de agente na forma oficial da 050 (pessoal, `claude`, vigente e ativa), para os testes que
/// rodam sobre o esquema oficial, onde os gatilhos pós-C10 exigem a conta registrada.
async fn inserir_agente_conta_oficial(pool: &SqlitePool, conta_id: &str, dono: &str) -> Res {
    sqlx::query(
        "INSERT INTO agentes_contas ( \
            conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, estado_tecnico, \
            estado_conta, ciclo, conectada_em, criada_por, desafio_tipo, desafio_hash, etag, \
            criada_em, atualizada_em \
         ) VALUES (?1, 'pessoal', ?2, 'claude', 'login_assinatura', 'Leo', 'ativa', 'ativa', \
            'vigente', ?3, ?2, 'titular_reauth', ?4, 'etag-teste-0001', ?3, ?3)",
    )
    .bind(conta_id)
    .bind(dono)
    .bind(T0)
    .bind("0".repeat(64))
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_area(pool: &SqlitePool, area_id: &str, dono: &str) -> Res {
    let raiz = format!("areas/{area_id}");
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em, dono_pessoa) \
         VALUES (?1, ?2, ?3, 0, ?4, ?4, ?5)",
    )
    .bind(area_id)
    .bind(area_id)
    .bind(&raiz)
    .bind(T0)
    .bind(dono)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_membro_area(
    pool: &SqlitePool,
    area_id: &str,
    pessoa: &str,
    papel_area: &str,
) -> Res {
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
         VALUES (?1, ?2, ?3, 'admin', ?4)",
    )
    .bind(area_id)
    .bind(pessoa)
    .bind(papel_area)
    .bind(T0)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_no_so(
    pool: &SqlitePool,
    no_id: &str,
    dono: &str,
    usuario_so_fixado: &str,
    uid_so_fixado: i64,
) -> Res {
    sqlx::query(
        "INSERT INTO nos_usuarios_so ( \
            no_id, dono_pessoa, usuario_so_fixado, uid_so_fixado, sistema_op, impressao_chave_no, pareado_em \
         ) VALUES (?1, ?2, ?3, ?4, 'linux', 'fp_teste_chave_no_1234', ?5)",
    )
    .bind(no_id)
    .bind(dono)
    .bind(usuario_so_fixado)
    .bind(uid_so_fixado)
    .bind(T0)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_desafio_n3(
    pool: &SqlitePool,
    desafio_id: &str,
    aprovador: &str,
    acao_hash_sha256: &str,
    agora_s: i64,
) -> Res {
    sqlx::query(
        "INSERT INTO auth_desafios ( \
            id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em, consumido_em \
         ) VALUES (?1, 'admin_nivel3', ?2, 'script.aprovar', ?3, 'consumido', ?4, ?5, ?4)",
    )
    .bind(desafio_id)
    .bind(aprovador)
    .bind(acao_hash_sha256)
    .bind(agora_s)
    .bind(agora_s + 60)
    .execute(pool)
    .await?;
    Ok(())
}

async fn criar_tabela_agentes_contas_c10(pool: &SqlitePool) -> Res {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS agentes_contas ( \
            conta_id      TEXT PRIMARY KEY CHECK (length(conta_id) BETWEEN 1 AND 64), \
            provedor      TEXT NOT NULL CHECK (length(provedor) BETWEEN 1 AND 48 AND provedor = lower(provedor)), \
            escopo_conta  TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')), \
            dono_pessoa   TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE, \
            apelido       TEXT NOT NULL DEFAULT '' CHECK (length(apelido) <= 60), \
            estado_conta  TEXT NOT NULL DEFAULT 'ativa' \
                          CHECK (estado_conta IN ('ativa', 'login_vencido', 'verificacao_pendente', 'pausada', 'indisponivel')), \
            criado_em     INTEGER NOT NULL, \
            atualizado_em INTEGER NOT NULL, \
            CHECK ((escopo_conta = 'pessoal') = (dono_pessoa IS NOT NULL)) \
        );",
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn novo_item_rotina(pessoa: &str, slug: &str, area_id: Option<&str>) -> NovoItemAgendaC6 {
    NovoItemAgendaC6 {
        id: None,
        tipo: FonteAgenda::RotinaAgente,
        pessoa: pessoa.to_owned(),
        area_id: area_id.map(str::to_owned),
        slug: slug.to_owned(),
        nome: format!("Rotina {slug}"),
        descricao: "Rotina de monitoramento operacional".to_owned(),
        rotina_so_id: None,
        agendado_id: None,
        app_slug: None,
        no_id: None,
        dono_motor: DonoMotor::Novo,
        ligada: true,
        quando: QuandoAgenda::Cron {
            expressao: "*/15 * * * *".to_owned(),
        },
        fuso: "UTC".to_owned(),
        politica_misfire: PoliticaMisfire::Pular,
        tolerancia_misfire_s: 300,
        concorrencia: PoliticaConcorrencia::PularSeRodando,
        teto_min: Some(15),
        politica_aviso: PoliticaAviso::QuandoPrecisar,
        autoridade: AutoridadeAgenda::Rotina,
        de_agente: false,
        arquivo_md_rel: Some(format!("rotinas/{slug}.md")),
        arquivo_md_sha256: Some(sha256_hex(b"conteudo-inicial")),
        proxima_em: Some(T0 + 60),
        agora_s: T0,
    }
}

fn contem_arquivo_redb(dir: &Path) -> Res<bool> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("redb") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn chave_hmac_teste() -> ChaveAprovacao {
    ChaveAprovacao::de_bytes([0x5Au8; 32])
}

// =============================================================================
// 1. Esquema C6-29 idempotente 2x standalone e sobre v49 + v3 (zero redb)
// =============================================================================

#[tokio::test]
async fn esquema_c6_idempotente_2x_standalone_e_sobre_v49_v3_zero_redb() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    assert!(
        !DDL_NUCLEO_C6.contains("agentes_contas"),
        "DDL_NUCLEO_C6 (§6.1.B) não pode referenciar agentes_contas (C6-29.2 / TC6-16)"
    );

    // 1A. Standalone 2x
    let dir_st = tempdir()?;
    let pool_n = abrir_pool_sqlite_c6(&dir_st.path().join("nucleo.db"), 4).await?;
    let pool_e = abrir_pool_sqlite_c6(&dir_st.path().join("eventos.db"), 4).await?;

    aplicar_esquema_nucleo_c6(&pool_n).await?;
    aplicar_esquema_nucleo_c6(&pool_n).await?;
    aplicar_esquema_eventos_c6(&pool_e).await?;
    aplicar_esquema_eventos_c6(&pool_e).await?;

    let wal_n: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool_n)
        .await?;
    let fk_n: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool_n)
        .await?;
    assert_eq!(wal_n.to_lowercase(), "wal");
    assert_eq!(fk_n, 1);

    verificar_integridade_sqlite(&pool_n).await?;
    verificar_integridade_sqlite(&pool_e).await?;
    assert!(!contem_arquivo_redb(dir_st.path())?);

    // Confirma todas as 10 tabelas §6.1.B em nucleo.db e 2 tabelas §6.2 em eventos.db.
    for tabela in [
        "agenda_itens",
        "agenda_scripts",
        "agenda_leases",
        "agenda_execucoes_hist",
        "avisos_central",
        "avisos_contadores",
        "agentes_cotas_estado",
        "agenda_esperas_limite",
        "agenda_esperas_no",
        "agenda_migracao_estado",
    ] {
        let existe: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tabela)
        .fetch_one(&pool_n)
        .await?;
        assert_eq!(existe, 1, "tabela '{tabela}' ausente em nucleo.db");
    }
    for tabela in [
        "registro",
        "eventos_consumo",
        "eventos_consumo_meta",
        "push_entregas",
        "agenda_execucoes_log",
        "agenda_wrappers_telemetria",
    ] {
        let existe: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(tabela)
        .fetch_one(&pool_e)
        .await?;
        assert_eq!(existe, 1, "tabela '{tabela}' ausente em eventos.db");
    }

    // 1B. Sobre o esquema oficial (`abrir_conjunto_bancos`, que já traz o C6 pela migração
    // consolidada): o construtor de produção confere a versão e o DDL embutido é recusado.
    let dir_v49 = tempdir()?;
    let conjunto = abrir_conjunto_bancos(dir_v49.path()).await?;
    let repo_v49 = RepositorioC6::abrir_sobre_esquema_oficial(
        conjunto.nucleo.pool.clone(),
        conjunto.eventos.pool.clone(),
    )
    .await?;
    let recusa = repo_v49
        .inicializar_esquemas()
        .await
        .err()
        .ok_or("DDL embutido deveria ser recusado no banco oficial")?;
    assert_eq!(recusa.codigo, "esquema.oficial_sem_ddl_embutido");
    repo_v49.verificar_integridade().await?;
    assert!(!contem_arquivo_redb(dir_v49.path())?);

    // Garante escrita/leitura real sobre v49 + v3 sem conflito de esquema.
    inserir_conta(
        &conjunto.nucleo.pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    let item = repo_v49
        .criar_ou_atualizar_item(&novo_item_rotina("leo", "ronda-v49", None))
        .await?;
    assert_eq!(item.slug, "ronda-v49");
    repo_v49.verificar_integridade().await?;

    conjunto.fechar().await;
    Ok(())
}

// =============================================================================
// 2. Bloco pós-C10 (§6.1.C) com guarda de órfãs + migração v1.4 -> v1.5 (2x)
// =============================================================================

#[tokio::test]
async fn esquema_c6_pos_c10_guarda_orfas_e_migracao_v14_para_v15_idempotente_2x() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;

    // Sem agentes_contas, pos_c10 deve falhar de forma controlada.
    let err_sem_c10 = aplicar_esquema_nucleo_c6_pos_c10(pool).await;
    assert!(err_sem_c10.is_err());

    // Cria agentes_contas (C10 §7.1.B) e insere uma linha órfã em agentes_cotas_estado.
    criar_tabela_agentes_contas_c10(pool).await?;
    sqlx::query(
        "INSERT INTO agentes_cotas_estado ( \
            escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
            estado_conta, estado_grupo, medido_em, atualizado_em \
         ) VALUES ('pessoal', 'leo', 'anthropic', 'conta-orfa', 'padrao', 'Orfa', 'ativa', 'livre', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;

    // Guarda de órfãs aborta SEM apagar a linha órfã (`C6-29.2`).
    let err_orfa = aplicar_esquema_nucleo_c6_pos_c10(pool).await;
    assert!(err_orfa.is_err());
    if let Err(e) = err_orfa {
        assert_eq!(e.codigo, "migracao.cotas_orfas_detectadas");
    }
    let qtd_orfas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = 'conta-orfa'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(qtd_orfas, 1);

    // Registra a conta correspondente em agentes_contas e aplica pos_c10 2x.
    sqlx::query(
        "INSERT INTO agentes_contas (conta_id, provedor, escopo_conta, dono_pessoa, apelido, estado_conta, criado_em, atualizado_em) \
         VALUES ('conta-orfa', 'anthropic', 'pessoal', 'leo', 'Conta Leo', 'ativa', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    aplicar_esquema_nucleo_c6_pos_c10(pool).await?;
    aplicar_esquema_nucleo_c6_pos_c10(pool).await?;

    // Gatilho trg_cotas_conta_registrada_ins bloqueia conta inexistente.
    let ins_invalida = sqlx::query(
        "INSERT INTO agentes_cotas_estado ( \
            escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
            estado_conta, estado_grupo, medido_em, atualizado_em \
         ) VALUES ('pessoal', 'leo', 'anthropic', 'inexistente', 'padrao', 'X', 'ativa', 'livre', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await;
    assert!(ins_invalida.is_err());

    // Gatilho trg_cotas_nasce_como_a_conta sincroniza apelido/estado e trg_cotas_estado_da_conta_upd barra divergência.
    sqlx::query(
        "INSERT INTO agentes_cotas_estado ( \
            escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
            estado_conta, estado_grupo, medido_em, atualizado_em \
         ) VALUES ('pessoal', 'leo', 'anthropic', 'conta-orfa', 'sonnet', 'Errado', 'pausada', 'livre', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    let (estado_c, apelido_c): (String, String) = sqlx::query_as(
        "SELECT estado_conta, apelido_conta FROM agentes_cotas_estado WHERE conta_id = 'conta-orfa' AND grupo_cota = 'sonnet'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(estado_c, "ativa");
    assert_eq!(apelido_c, "Conta Leo");

    let upd_divergente = sqlx::query(
        "UPDATE agentes_cotas_estado SET estado_conta = 'pausada' WHERE conta_id = 'conta-orfa' AND grupo_cota = 'sonnet'",
    )
    .execute(pool)
    .await;
    assert!(upd_divergente.is_err());

    // ON DELETE CASCADE em agentes_modelos_restricoes ao remover a conta de agentes_contas.
    let restricao = amb
        .repo
        .registrar_restricao_modelo(&NovaRestricaoModeloC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "conta-orfa".to_owned(),
            grupo_cota: "padrao".to_owned(),
            modelo: "claude-opus-4-6".to_owned(),
            motivo: "credito_aparte".to_owned(),
            volta_em: None,
            agora_s: T0,
        })
        .await?;
    assert_eq!(restricao.modelo, "claude-opus-4-6");
    sqlx::query("DELETE FROM agentes_contas WHERE conta_id = 'conta-orfa'")
        .execute(pool)
        .await?;
    let rest_restantes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_modelos_restricoes WHERE conta_id = 'conta-orfa'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(rest_restantes, 0);
    verificar_integridade_sqlite(pool).await?;

    // 2B. Migração incremental v1.4 -> v1.5 (`EP12-05` / 12 passos `C8-26.4`) em banco v1.4 simulado
    let dir_v14 = tempdir()?;
    let pool_v14 = abrir_pool_sqlite_c6(&dir_v14.path().join("v14.db"), 4).await?;
    aplicar_esquema_nucleo_c6(&pool_v14).await?;
    inserir_conta(
        &pool_v14,
        "ana",
        "usuario",
        "completo",
        Some("ana"),
        Some(1001),
    )
    .await?;

    // Recria agentes_cotas_estado e agenda_esperas_limite no formato v1.4 (sem as 4 colunas nem limitado_modelo/modelo).
    sqlx::raw_sql(
        "PRAGMA foreign_keys = OFF; \
         DROP TRIGGER IF EXISTS trg_auth_contas_rebaixamento_so_apps_agenda; \
         DROP TABLE agenda_esperas_limite; \
         DROP TABLE agentes_cotas_estado; \
         CREATE TABLE agentes_cotas_estado ( \
             id INTEGER PRIMARY KEY AUTOINCREMENT, \
             escopo_conta TEXT NOT NULL DEFAULT 'pessoal' CHECK (escopo_conta IN ('pessoal', 'time')), \
             dono_pessoa TEXT REFERENCES auth_contas(pessoa) ON DELETE CASCADE, \
             provedor TEXT NOT NULL, \
             conta_id TEXT NOT NULL, \
             grupo_cota TEXT NOT NULL DEFAULT 'padrao', \
             apelido_conta TEXT NOT NULL DEFAULT '', \
             estado_conta TEXT NOT NULL DEFAULT 'ativa', \
             estado_grupo TEXT NOT NULL DEFAULT 'livre', \
             uso_5h_pct REAL NOT NULL DEFAULT 0.0, \
             volta_5h_em INTEGER, \
             uso_semanal_pct REAL NOT NULL DEFAULT 0.0, \
             volta_semanal_em INTEGER, \
             volta_efetiva_em INTEGER, \
             ultimo_erro_codigo TEXT NOT NULL DEFAULT '', \
             verificacao_reteste_em INTEGER, \
             medido_em INTEGER NOT NULL, \
             atualizado_em INTEGER NOT NULL \
         ); \
         CREATE TABLE agenda_esperas_limite ( \
             id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64), \
             pessoa TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE, \
             sessao_id TEXT, \
             item_id TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE, \
             provedor TEXT NOT NULL, \
             conta_id TEXT NOT NULL, \
             grupo_cota TEXT NOT NULL DEFAULT 'padrao', \
             motivo_limite TEXT NOT NULL CHECK (motivo_limite IN ('limitado_5h', 'limitado_semanal', 'todos_grupos_limitados')), \
             volta_em INTEGER NOT NULL, \
             retomar_em INTEGER NOT NULL, \
             tentativas INTEGER NOT NULL DEFAULT 0, \
             max_tentativas INTEGER NOT NULL DEFAULT 5, \
             fencing_token INTEGER NOT NULL DEFAULT 0, \
             estado TEXT NOT NULL DEFAULT 'aguardando', \
             ultimo_disparo_em INTEGER, \
             criado_em INTEGER NOT NULL, \
             atualizado_em INTEGER NOT NULL, \
             cancelado_em INTEGER \
         ); \
         PRAGMA foreign_keys = ON;",
    )
    .execute(&pool_v14)
    .await?;

    // Popula 2 esperas v1.4 que devem ser 100% preservadas.
    sqlx::query(
        "INSERT INTO agenda_esperas_limite (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esplim_v14_001', 'ana', 'sess-1', 'anthropic', 'c1', 'padrao', 'limitado_5h', ?1, ?2, ?3, ?3), \
                ('esplim_v14_002', 'ana', 'sess-2', 'anthropic', 'c1', 'padrao', 'limitado_semanal', ?1, ?2, ?3, ?3)",
    )
    .bind(T0 + 600)
    .bind(T0 + 720)
    .bind(T0)
    .execute(&pool_v14)
    .await?;

    let rel1 = migrar_c6_v14_para_v15(&pool_v14).await?;
    assert_eq!(rel1.colunas_adicionadas_cotas.len(), 4);
    assert!(rel1.esperas_limite_reconstruida);
    assert_eq!(rel1.linhas_esperas_preservadas, 2);

    // 2ª execução é no-op total.
    let rel2 = migrar_c6_v14_para_v15(&pool_v14).await?;
    assert!(rel2.colunas_adicionadas_cotas.is_empty());
    assert!(!rel2.esperas_limite_reconstruida);

    // Gatilho externo recriado bloqueia rebaixamento so_apps enquanto houver espera ativa.
    let rebaix_bloq = sqlx::query(
        "UPDATE auth_contas SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL WHERE pessoa = 'ana'",
    )
    .execute(&pool_v14)
    .await;
    assert!(rebaix_bloq.is_err());

    // Agora aceita `limitado_modelo` com `modelo` preenchido.
    sqlx::query(
        "INSERT INTO agenda_esperas_limite (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, modelo, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esplim_v15_003', 'ana', 'sess-3', 'anthropic', 'c1', 'padrao', 'limitado_modelo', 'claude-sonnet-4-6', ?1, ?2, ?3, ?3)",
    )
    .bind(T0 + 600)
    .bind(T0 + 720)
    .bind(T0)
    .execute(&pool_v14)
    .await?;
    verificar_integridade_sqlite(&pool_v14).await?;
    Ok(())
}

// =============================================================================
// 3. 5 fontes unificadas, teto 10 + troca app_timer, sincronia .md e ETag
// =============================================================================

#[tokio::test]
async fn cinco_fontes_unificadas_app_timer_teto_10_troca_e_sincronia_md_anti_loop() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "ops", "leo").await?;
    inserir_membro_area(pool, "ops", "leo", "administrador").await?;

    // 1) rotina_agente
    let rotina = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("leo", "ronda-ops", Some("ops")))
        .await?;
    assert_eq!(rotina.tipo, FonteAgenda::RotinaAgente);

    // 2) agendado
    let mut ag = novo_item_rotina("leo", "lembrete-hoje", Some("ops"));
    ag.tipo = FonteAgenda::Agendado;
    ag.quando = QuandoAgenda::Pontual {
        quando_epoch_s: T0 + 3600,
    };
    ag.arquivo_md_rel = None;
    ag.arquivo_md_sha256 = None;
    let agendado = amb.repo.criar_ou_atualizar_item(&ag).await?;
    assert_eq!(agendado.tipo, FonteAgenda::Agendado);

    // 3) script
    let mut sc = novo_item_rotina("leo", "backup-sql", Some("ops"));
    sc.tipo = FonteAgenda::Script;
    sc.arquivo_md_rel = None;
    sc.arquivo_md_sha256 = None;
    let script_item = amb.repo.criar_ou_atualizar_item(&sc).await?;
    assert_eq!(script_item.tipo, FonteAgenda::Script);

    // 4) gatilho_webhook exige autoridade = 'app'
    let mut wh = novo_item_rotina("leo", "hook-stripe", Some("ops"));
    wh.tipo = FonteAgenda::GatilhoWebhook;
    wh.app_slug = Some("crm".to_owned());
    wh.quando = QuandoAgenda::Evento {
        nome_evento: "stripe.pago".to_owned(),
    };
    wh.autoridade = AutoridadeAgenda::Rotina;
    wh.arquivo_md_rel = None;
    wh.arquivo_md_sha256 = None;
    assert!(amb.repo.criar_ou_atualizar_item(&wh).await.is_err());

    wh.autoridade = AutoridadeAgenda::App;
    let webhook_item = amb.repo.criar_ou_atualizar_item(&wh).await?;
    assert_eq!(webhook_item.autoridade, AutoridadeAgenda::App);

    // 5) app_timer: teto <= 60 min e máximo 10 ativos por app + troca atômica
    let mut timers_10 = Vec::new();
    for i in 1..=10 {
        timers_10.push(SpecAppTimerC6 {
            slug: format!("timer-{i:02}"),
            nome: format!("Timer {i}"),
            descricao: "Cron do app CRM".to_owned(),
            quando: QuandoAgenda::IntervaloMin { minutos: 10 },
            fuso: "UTC".to_owned(),
            teto_min: Some(10),
            recuperar_perdida: false,
            proxima_em: Some(T0 + 600),
        });
    }
    let plano10 = amb
        .repo
        .sincronizar_app_timers("leo", "crm", Some("ops"), &timers_10, T0)
        .await?;
    assert_eq!(plano10.upsert_ativos.len(), 10);

    // 11º app_timer ativo direto deve ser barrado pelo teto de 10.
    let mut timer_11 = novo_item_rotina("leo", "timer-11", Some("ops"));
    timer_11.tipo = FonteAgenda::AppTimer;
    timer_11.app_slug = Some("crm".to_owned());
    timer_11.autoridade = AutoridadeAgenda::App;
    timer_11.teto_min = Some(15);
    timer_11.arquivo_md_rel = None;
    timer_11.arquivo_md_sha256 = None;
    let err_11 = amb.repo.criar_ou_atualizar_item(&timer_11).await;
    assert!(err_11.is_err());

    // Troca atômica no teto: remove timer-01 e adiciona timer-11 (permanece 10 ativos).
    let mut timers_troca = timers_10[1..].to_vec();
    timers_troca.push(SpecAppTimerC6 {
        slug: "timer-11".to_owned(),
        nome: "Timer 11".to_owned(),
        descricao: "Substituto".to_owned(),
        quando: QuandoAgenda::IntervaloMin { minutos: 15 },
        fuso: "UTC".to_owned(),
        teto_min: Some(15),
        recuperar_perdida: true,
        proxima_em: Some(T0 + 900),
    });
    let plano_troca = amb
        .repo
        .sincronizar_app_timers("leo", "crm", Some("ops"), &timers_troca, T0 + 10)
        .await?;
    assert_eq!(plano_troca.desativar_primeiro.len(), 1);
    let ativos_crm: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = 'crm' AND ligada = 1",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(ativos_crm, 10);

    // Sincronia `.md` anti-loop + erro de sintaxe preservando agendamento anterior e avisando
    let md_valido = b"---\nnome: Ronda Ops Atualizada\nquando: \"0 * * * *\"\nfuso: UTC\nagente: claude\npasta: ops\nligada: true\navisar: sempre\n---\nVerificar saude.\n";
    let dec1 = amb
        .repo
        .sincronizar_rotina_md(&rotina.id, md_valido, T0 + 20, &redator)
        .await?;
    assert!(matches!(dec1, DecisaoSincroniaMd::Atualizar { .. }));

    // Mesmos bytes -> SemAlteracao (anti-loop)
    let dec2 = amb
        .repo
        .sincronizar_rotina_md(&rotina.id, md_valido, T0 + 25, &redator)
        .await?;
    assert!(matches!(dec2, DecisaoSincroniaMd::SemAlteracao { .. }));

    // YAML inválido -> PreservarAnteriorEAvisar, mantendo cron "0 * * * *" e gravando aviso
    let md_invalido = b"---\nnome: Quebrada\nquando: \"99 99 99 99 99\"\nagente: claude\npasta: ops\n---\nCorpo.\n";
    let dec3 = amb
        .repo
        .sincronizar_rotina_md(&rotina.id, md_invalido, T0 + 30, &redator)
        .await?;
    assert!(matches!(
        dec3,
        DecisaoSincroniaMd::PreservarAnteriorEAvisar { .. }
    ));
    let rotina_atual = amb
        .repo
        .obter_item(&rotina.id)
        .await?
        .ok_or("rotina deveria existir")?;
    assert_eq!(rotina_atual.cron_expr, "0 * * * *");
    assert_eq!(
        amb.repo
            .obter_contadores_avisos("leo")
            .await?
            .nao_lidos_total,
        1
    );

    // Concorrência otimista por ETag
    let patch = PatchItemAgendaC6 {
        nome: Some("Ronda Renomeada".to_owned()),
        agora_s: T0 + 40,
        ..PatchItemAgendaC6::default()
    };
    let err_etag = amb
        .repo
        .atualizar_item_com_etag(&rotina.id, "etag-obsoleto", &patch)
        .await;
    assert!(err_etag.is_err());
    if let Err(e) = err_etag {
        assert_eq!(e.status_http, 409);
    }
    let atualizado = amb
        .repo
        .atualizar_item_com_etag(&rotina.id, &rotina_atual.etag, &patch)
        .await?;
    assert_eq!(atualizado.nome, "Ronda Renomeada");
    assert_ne!(atualizado.etag, rotina_atual.etag);
    Ok(())
}

// =============================================================================
// 4. Ciclo de vida C6-05: so_apps, suspensão/reativação, arquivar/desarquivar área
// =============================================================================

#[tokio::test]
async fn ciclo_de_vida_so_apps_suspensao_reativacao_e_areas() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    let dir = tempdir()?;
    let conjunto = abrir_conjunto_bancos(dir.path()).await?;
    let repo = RepositorioC6::novo(conjunto.nucleo.pool.clone(), conjunto.eventos.pool.clone());
    assert_eq!(
        repo.inicializar_esquemas()
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    let pool = repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "bruno",
        "usuario",
        "completo",
        Some("bruno"),
        Some(1001),
    )
    .await?;
    inserir_conta(pool, "convidado", "usuario", "so_apps", None, None).await?;
    inserir_area(pool, "geral", "admin").await?;
    inserir_area(pool, "vendas", "admin").await?;
    inserir_membro_area(pool, "vendas", "bruno", "operador").await?;

    // Conta `so_apps` é barrada na camada Rust E no gatilho SQLite.
    let err_so_apps = repo
        .criar_ou_atualizar_item(&novo_item_rotina("convidado", "proibida", None))
        .await;
    assert!(err_so_apps.is_err());
    if let Err(e) = err_so_apps {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "acesso.somente_apps");
    }
    let raw_so_apps = sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, fuso, criado_em, atualizado_em) \
         VALUES ('item_so_apps_1', 'rotina_agente', 'convidado', 'proibida', 'Proibida', '* * * * *', 'UTC', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await;
    assert!(raw_so_apps.is_err());

    // Cria rotina + disparo ativo para `bruno` na área `vendas`.
    let item = repo
        .criar_ou_atualizar_item(&novo_item_rotina("bruno", "diaria-vendas", Some("vendas")))
        .await?;
    let chave_slot = ChaveDisparo::cron(T0 / 60)?;
    let disp = repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "worker-1",
                chave_disparo: &chave_slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0,
                lease_ttl_s: LEASE_TTL_PADRAO_S,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    assert!(matches!(disp, ResultadoDisparoA6::Adquirido(_)));

    // Rebaixamento direto `completo -> so_apps` com item/lease ativo é barrado pelo gatilho C6!
    let rebaix_direto = sqlx::query(
        "UPDATE auth_contas SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await;
    assert!(rebaix_direto.is_err());

    // Suspensão da conta -> reativação recalcula proxima_em >= agora_s (nunca retroativo).
    let casc_susp = repo.suspender_conta_agenda("bruno", T0 + 50).await?;
    assert_eq!(casc_susp.itens_afetados, 1);
    assert_eq!(casc_susp.leases_revogados, 1);
    assert_eq!(casc_susp.execucoes_canceladas.len(), 1);
    let suspenso = repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert_eq!(suspenso.suspensa_por, MotivoSuspensaoItem::ContaSuspensa);

    let reat = repo
        .reativar_conta_agenda("bruno", T0 + 10, T0 + 100)
        .await?;
    assert_eq!(reat, 1);
    let reativado = repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert_eq!(reativado.suspensa_por, MotivoSuspensaoItem::Nenhum);
    let esperado_reat = calcular_proximo_disparo_cron(&item.cron_expr, &item.fuso, T0 + 100);
    assert_eq!(reativado.proxima_em, esperado_reat);
    assert!(reativado.proxima_em.is_some_and(|p| p > T0 + 100));

    // Arquivamento de área -> desarquivamento restaura `area_arquivada` com proxima_em futuro por cron.
    sqlx::query("UPDATE areas SET arquivada = 1, arquivada_em = ?1 WHERE id = 'vendas'")
        .bind(T0 + 110)
        .execute(pool)
        .await?;
    let casc_arq = repo.arquivar_area_agenda("vendas", T0 + 110).await?;
    assert_eq!(casc_arq.itens_afetados, 1);
    let arq = repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert_eq!(arq.suspensa_por, MotivoSuspensaoItem::AreaArquivada);

    sqlx::query("UPDATE areas SET arquivada = 0, arquivada_em = NULL WHERE id = 'vendas'")
        .execute(pool)
        .await?;
    let desarq = repo
        .desarquivar_area_agenda("vendas", T0 + 150, T0 + 120)
        .await?;
    assert_eq!(desarq, 1);
    let restaurado = repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert_eq!(restaurado.suspensa_por, MotivoSuspensaoItem::Nenhum);
    let esperado_desarq = calcular_proximo_disparo_cron(&item.cron_expr, &item.fuso, T0 + 120);
    assert_eq!(restaurado.proxima_em, esperado_desarq);
    assert!(restaurado.proxima_em.is_some_and(|p| p > T0 + 120));

    // Remoção de membro suspende item com `sem_acesso_area`.
    let casc_rem = repo
        .remover_ou_rebaixar_membro_area_agenda("vendas", "bruno", T0 + 160)
        .await?;
    assert_eq!(casc_rem.itens_afetados, 1);
    let sem_acesso = repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert_eq!(sem_acesso.suspensa_por, MotivoSuspensaoItem::SemAcessoArea);

    // Preparar rebaixamento `so_apps` + limpeza de `areas_membros` permite rebaixamento no banco v49.
    let _ = repo
        .preparar_rebaixamento_so_apps("bruno", T0 + 170)
        .await?;
    sqlx::query("DELETE FROM areas_membros WHERE pessoa = 'bruno'")
        .execute(pool)
        .await?;
    sqlx::query(
        "UPDATE auth_contas SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await?;

    repo.verificar_integridade().await?;
    conjunto.fechar().await;
    Ok(())
}

// =============================================================================
// 5. Cerca A6 sob concorrência paralela (tokio::spawn): zero duplo disparo
// =============================================================================

#[tokio::test]
async fn cerca_a6_concorrencia_paralela_sem_duplo_disparo_e_fencing_monotonico() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    let item = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("leo", "ronda-a6", None))
        .await?;

    // 10 tarefas concorrentes (misturando Cron e Misfire para o MESMO slot cron:<min>)
    let slot_min = T0 / 60;
    let mut handles = Vec::with_capacity(10);
    for idx in 0..10usize {
        let repo_cl = amb.repo.clone();
        let item_id = item.id.clone();
        let handle = tokio::spawn(async move {
            let redator = RedatorSegredos::novo();
            let chave = ChaveDisparo::cron(slot_min)?;
            let origem = if idx % 2 == 0 {
                OrigemDisparoC6::Cron
            } else {
                OrigemDisparoC6::Misfire
            };
            let detentor = format!("worker-{idx}");
            repo_cl
                .adquirir_disparo_a6(
                    &RequisicaoDisparoA6 {
                        item_id: &item_id,
                        detentor_id: &detentor,
                        chave_disparo: &chave,
                        origem_disparo: origem,
                        juntados: 1,
                        sessao_id: None,
                        agora_s: T0 + 1,
                        lease_ttl_s: LEASE_TTL_PADRAO_S,
                        limpar_enfileirado: false,
                        chave_aprovacao: None,
                    },
                    &redator,
                )
                .await
        });
        handles.push(handle);
    }

    let mut adquiridos = Vec::new();
    let mut rejeitados = 0usize;
    for h in handles {
        match h.await?? {
            ResultadoDisparoA6::Adquirido(d) => adquiridos.push(d),
            ResultadoDisparoA6::JaDisparadoNoSlot | ResultadoDisparoA6::PuladoJaRodando => {
                rejeitados += 1;
            }
            outro => {
                return Err(format!("resultado inesperado na corrida A6: {outro:?}").into());
            }
        }
    }
    assert_eq!(adquiridos.len(), 1, "cerca A6 deve disparar EXATAMENTE 1x");
    assert_eq!(rejeitados, 9);

    let venc = &adquiridos[0];
    assert_eq!(venc.fencing_token, 1);

    let qtd_hist: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(qtd_hist, 1);

    // Heartbeat aceita fencing atual e recusa fencing obsoleto (409).
    let lease_atual = amb
        .repo
        .obter_lease(&item.id)
        .await?
        .ok_or("lease deveria existir")?;
    let nova_exp = amb
        .repo
        .renovar_heartbeat_lease(
            &item.id,
            &lease_atual.detentor_id,
            &venc.execucao_id,
            venc.fencing_token,
            T0 + 20,
            60,
        )
        .await?;
    assert_eq!(nova_exp, T0 + 80);

    let hb_obsoleto = amb
        .repo
        .renovar_heartbeat_lease(
            &item.id,
            &lease_atual.detentor_id,
            &venc.execucao_id,
            venc.fencing_token + 99,
            T0 + 25,
            60,
        )
        .await;
    assert!(hb_obsoleto.is_err());
    if let Err(e) = hb_obsoleto {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "agenda.fencing_obsoleto");
    }

    // DELETE direto em agenda_leases é bloqueado pelo gatilho `trg_agenda_leases_bloqueia_del_ativo`.
    let del_lease = sqlx::query("DELETE FROM agenda_leases WHERE item_id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await;
    assert!(del_lease.is_err());

    // Conclusão por worker zumbi (fencing inválido) é recusada com 409.
    let redator = RedatorSegredos::novo();
    let zumbi = amb
        .repo
        .concluir_execucao_a6(
            &DesfechoExecucaoA6 {
                item_id: &item.id,
                execucao_id: &venc.execucao_id,
                fencing_token: 999,
                estado: EstadoExecucaoC6::Ok,
                codigo_saida: Some(0),
                resumo_bruto: "zumbi",
                aviso_emitido: false,
                fim_em: T0 + 30,
                duracao_ms: 29_000,
                proxima_em_normal: Some(T0 + 900),
                periodicidade_min: Some(15),
                eh_oneshot_transitorio: false,
                disjuntor_max_falhas: None,
            },
            &redator,
        )
        .await;
    assert!(zumbi.is_err());

    // Conclusão legítima libera lease e preserva monotonicidade do fencing_token.
    let concl = amb
        .repo
        .concluir_execucao_a6(
            &DesfechoExecucaoA6 {
                item_id: &item.id,
                execucao_id: &venc.execucao_id,
                fencing_token: venc.fencing_token,
                estado: EstadoExecucaoC6::Ok,
                codigo_saida: Some(0),
                resumo_bruto: "ok",
                aviso_emitido: false,
                fim_em: T0 + 30,
                duracao_ms: 29_000,
                proxima_em_normal: Some(T0 + 900),
                periodicidade_min: Some(15),
                eh_oneshot_transitorio: false,
                disjuntor_max_falhas: None,
            },
            &redator,
        )
        .await?;
    assert_eq!(concl.falhas_seguidas, 0);

    // Re-tentar o MESMO slot após conclusão ainda devolve `JaDisparadoNoSlot`.
    let mesmo_slot = ChaveDisparo::cron(slot_min)?;
    let dup = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "worker-tardio",
                chave_disparo: &mesmo_slot,
                origem_disparo: OrigemDisparoC6::Misfire,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 35,
                lease_ttl_s: LEASE_TTL_PADRAO_S,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    assert_eq!(dup, ResultadoDisparoA6::JaDisparadoNoSlot);

    // Próximo slot adquire com fencing_token == 2 (estritamente monotônico).
    let prox_slot = ChaveDisparo::cron(slot_min + 15)?;
    let seg = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "worker-2",
                chave_disparo: &prox_slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 900,
                lease_ttl_s: LEASE_TTL_PADRAO_S,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    match seg {
        ResultadoDisparoA6::Adquirido(d2) => assert_eq!(d2.fencing_token, 2),
        outro => return Err(format!("esperado Adquirido com fencing 2, veio {outro:?}").into()),
    }
    Ok(())
}

// =============================================================================
// 6. EnfileirarUm, backoff exponencial, disjuntor e reconciliação na partida
// =============================================================================

#[tokio::test]
async fn politica_enfileirar_um_backoff_exponencial_disjuntor_e_reconciliacao_partida() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;

    let mut entrada = novo_item_rotina("leo", "job-fila", None);
    entrada.concorrencia = PoliticaConcorrencia::EnfileirarUm;
    let item = amb.repo.criar_ou_atualizar_item(&entrada).await?;

    let s1 = ChaveDisparo::cron(T0 / 60)?;
    let d1 = match amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-1",
                chave_disparo: &s1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?
    {
        ResultadoDisparoA6::Adquirido(d) => d,
        outro => return Err(format!("esperado Adquirido, veio {outro:?}").into()),
    };

    // 2º slot enquanto ativo -> EnfileiradoUm (substituiu_anterior = false)
    let s2 = ChaveDisparo::cron((T0 / 60) + 1)?;
    let r2 = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-2",
                chave_disparo: &s2,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 10,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    assert_eq!(
        r2,
        ResultadoDisparoA6::EnfileiradoUm {
            disparo_enfileirado_chave: s2.as_str().to_owned(),
            substituiu_anterior: false,
        }
    );

    // 3º slot enquanto ativo -> substitui o enfileirado (substituiu_anterior = true)
    let s3 = ChaveDisparo::cron((T0 / 60) + 2)?;
    let r3 = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-3",
                chave_disparo: &s3,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 20,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    assert_eq!(
        r3,
        ResultadoDisparoA6::EnfileiradoUm {
            disparo_enfileirado_chave: s3.as_str().to_owned(),
            substituiu_anterior: true,
        }
    );

    // Concluir d1 com 1ª falha -> backoff 30 s e retorna disparo enfileirado s3
    let c1 = amb
        .repo
        .concluir_execucao_a6(
            &DesfechoExecucaoA6 {
                item_id: &item.id,
                execucao_id: &d1.execucao_id,
                fencing_token: d1.fencing_token,
                estado: EstadoExecucaoC6::Falhou,
                codigo_saida: Some(1),
                resumo_bruto: "erro transitorio 1",
                aviso_emitido: false,
                fim_em: T0 + 25,
                duracao_ms: 25_000,
                proxima_em_normal: Some(T0 + 900),
                periodicidade_min: Some(15),
                eh_oneshot_transitorio: true,
                disjuntor_max_falhas: Some(3),
            },
            &redator,
        )
        .await?;
    assert_eq!(c1.falhas_seguidas, 1);
    assert_eq!(c1.backoff_aplicado_s, Some(30));
    assert_eq!(c1.proxima_em_atualizada, Some(T0 + 55));
    assert!(!c1.disjuntor_aberto);
    assert_eq!(
        c1.disparo_enfileirado_pendente.as_deref(),
        Some(s3.as_str())
    );

    // Falha 2 (backoff 120 s) e Falha 3 (backoff 600 s + abre disjuntor!)
    for (tentativa, esperado_backoff, espera_disjuntor) in
        [(2u32, 120u64, false), (3u32, 600u64, true)]
    {
        let chave = ChaveDisparo::manual(&format!("retry-{tentativa}"))?;
        let d = match amb
            .repo
            .adquirir_disparo_a6(
                &RequisicaoDisparoA6 {
                    item_id: &item.id,
                    detentor_id: "w-retry",
                    chave_disparo: &chave,
                    origem_disparo: OrigemDisparoC6::Manual,
                    juntados: 1,
                    sessao_id: None,
                    agora_s: T0 + 100 * i64::from(tentativa),
                    lease_ttl_s: 60,
                    limpar_enfileirado: true,
                    chave_aprovacao: None,
                },
                &redator,
            )
            .await?
        {
            ResultadoDisparoA6::Adquirido(d) => d,
            outro => {
                return Err(format!("esperado Adquirido retry {tentativa}, veio {outro:?}").into());
            }
        };
        let c = amb
            .repo
            .concluir_execucao_a6(
                &DesfechoExecucaoA6 {
                    item_id: &item.id,
                    execucao_id: &d.execucao_id,
                    fencing_token: d.fencing_token,
                    estado: EstadoExecucaoC6::Falhou,
                    codigo_saida: Some(2),
                    resumo_bruto: "falha consecutiva",
                    aviso_emitido: false,
                    fim_em: T0 + 100 * i64::from(tentativa) + 5,
                    duracao_ms: 5_000,
                    proxima_em_normal: Some(T0 + 10_000),
                    periodicidade_min: Some(15),
                    eh_oneshot_transitorio: true,
                    disjuntor_max_falhas: Some(3),
                },
                &redator,
            )
            .await?;
        assert_eq!(c.falhas_seguidas, tentativa);
        assert_eq!(c.backoff_aplicado_s, Some(esperado_backoff));
        assert_eq!(c.disjuntor_aberto, espera_disjuntor);
    }

    let apos_disj = amb
        .repo
        .obter_item(&item.id)
        .await?
        .ok_or("item deveria existir")?;
    assert!(!apos_disj.ligada, "disjuntor deve desligar o item");

    // Misfire pulada e reconciliação de lease órfão na partida
    let item2 = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("leo", "job-partida", None))
        .await?;
    let chave_misf = ChaveDisparo::cron((T0 / 60) + 10)?;
    let _ = amb
        .repo
        .registrar_misfire_pulada(&item2.id, &chave_misf, 3, Some(T0 + 1200), T0 + 600)
        .await?;
    let chave_orfao = ChaveDisparo::cron((T0 / 60) + 20)?;
    let _ = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item2.id,
                detentor_id: "proc-antigo",
                chave_disparo: &chave_orfao,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 1200,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;

    // Antes de vencer o TTL (T0 + 1260), reconciliação preserva lease vivo; após vencer, recupera como `interrompida`.
    let ainda_vivo = amb
        .repo
        .reconciliar_leases_na_partida("proc-antigo", T0 + 1220)
        .await?;
    assert!(ainda_vivo.is_empty());

    let recuperadas = amb
        .repo
        .reconciliar_leases_na_partida("proc-antigo", T0 + 1270)
        .await?;
    assert_eq!(recuperadas.len(), 1);
    let lease_pos = amb
        .repo
        .obter_lease(&item2.id)
        .await?
        .ok_or("lease deveria existir")?;
    assert!(!lease_pos.ativo);
    Ok(())
}

// =============================================================================
// 7. Scripts N3 + selo HMAC, adulteração SQL, bloqueio 126, revogação e purga
// =============================================================================

#[tokio::test]
async fn script_nivel3_hmac_adulteracao_bloqueio_126_revogacao_e_purga_desafios() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = chave_hmac_teste();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "ops", "admin").await?;
    inserir_area(pool, "outra", "admin").await?;

    let mut sc_item = novo_item_rotina("admin", "sync-fiscal", Some("ops"));
    sc_item.tipo = FonteAgenda::Script;
    sc_item.arquivo_md_rel = None;
    sc_item.arquivo_md_sha256 = None;
    let item = amb.repo.criar_ou_atualizar_item(&sc_item).await?;

    let proposta = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), "scripts/sync.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "ops".to_owned(),
                env_nao_secreto: BTreeMap::from([("NODE_ENV".to_owned(), "production".to_owned())]),
                chaves_refs: vec!["STRIPE_API_KEY".to_owned()],
                codigo_vazia: Some(3),
            },
            T0,
        )
        .await?;
    assert_eq!(proposta.estado_aprovacao, EstadoAprovacaoScript::PendenteN3);

    // 1) Antes da aprovação N3: aquisição bloqueia pré-spawn com exit 126 + auditoria + aviso crítico!
    let k1 = ChaveDisparo::cron(T0 / 60)?;
    let bloq1 = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-sec",
                chave_disparo: &k1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 1,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: Some(&chave),
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        bloq1,
        ResultadoDisparoA6::BloqueadoSemAprovacao {
            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
            ..
        }
    ));
    let lease_bloq = amb
        .repo
        .obter_lease(&item.id)
        .await?
        .ok_or("lease deveria existir")?;
    assert!(!lease_bloq.ativo);
    assert!(
        amb.repo
            .obter_contadores_avisos("admin")
            .await?
            .nao_lidos_criticos
            >= 1,
        "bloqueio 126 deve emitir aviso crítico"
    );

    // 2) Aprovação Nível 3 com desafio consumido em auth_desafios vinculado ao hash canônico do script
    let desafio_id = "desafio_n3_0123456789abcdef0123456789";
    let desafio_hash = proposta.hash_exec_sha256.clone();
    inserir_desafio_n3(pool, desafio_id, "admin", &desafio_hash, T0 + 5).await?;

    let aprovado = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin", desafio_id, &chave, T0 + 10, &redator)
        .await?;
    assert_eq!(aprovado.estado_aprovacao, EstadoAprovacaoScript::Aprovado);
    assert!(aprovado.aprov_selo_hmac.is_some());

    // Verificação pré-execução e disparo funcionam.
    let verif_ok = amb
        .repo
        .verificar_script_para_execucao(&item.id, &chave)
        .await?;
    assert_eq!(verif_ok.aprovado_por, "admin");

    // 3) Purga de auth_desafios (ON DELETE SET NULL) preserva desafio_n3_hash e selo válido (`C6-09.2`)!
    sqlx::query("DELETE FROM auth_desafios WHERE id = ?1")
        .bind(desafio_id)
        .execute(pool)
        .await?;
    let sc_pos_purga = amb
        .repo
        .obter_script(&item.id)
        .await?
        .ok_or("script deveria existir")?;
    assert!(sc_pos_purga.desafio_n3_id.is_none());
    assert_eq!(
        sc_pos_purga.desafio_n3_hash.as_deref(),
        Some(desafio_hash.as_str())
    );
    let _ = amb
        .repo
        .verificar_script_para_execucao(&item.id, &chave)
        .await?;

    // 4) Gatilho protege movimentação `(pessoa, area_id, no_id)` enquanto script estiver aprovado.
    let mover_bloq = sqlx::query("UPDATE agenda_itens SET area_id = 'outra' WHERE id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await;
    assert!(mover_bloq.is_err());

    // 5) Adulteração direta em SQL (`args_json`) invalida selo HMAC e bloqueia com exit 126!
    sqlx::query("UPDATE agenda_scripts SET args_json = '[\"node\", \"scripts/malicioso.mjs\"]' WHERE item_id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await?;
    assert!(
        amb.repo
            .verificar_script_para_execucao(&item.id, &chave)
            .await
            .is_err()
    );
    let k2 = ChaveDisparo::cron((T0 / 60) + 1)?;
    let bloq_adulterado = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-sec",
                chave_disparo: &k2,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 60,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: Some(&chave),
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        bloq_adulterado,
        ResultadoDisparoA6::BloqueadoSemAprovacao {
            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
            ..
        }
    ));

    // 6) Revogação limpa selo e desbloqueia movimentação de area_id.
    amb.repo
        .revogar_script(&item.id, "admin", T0 + 70, &redator)
        .await?;
    let rev = amb
        .repo
        .obter_script(&item.id)
        .await?
        .ok_or("script deveria existir")?;
    assert_eq!(rev.estado_aprovacao, EstadoAprovacaoScript::Revogado);
    assert!(rev.aprov_selo_hmac.is_none());
    sqlx::query("UPDATE agenda_itens SET area_id = 'outra' WHERE id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await?;

    let aud = amb.repo.listar_auditoria(20).await?;
    assert!(aud.iter().any(|r| r.acao == "script.aprovado"));
    assert!(
        aud.iter()
            .any(|r| r.acao == "script.bloqueado_sem_aprovacao")
    );
    assert!(aud.iter().any(|r| r.acao == "script.revogado"));
    Ok(())
}

// =============================================================================
// 8. Pipeline de avisos: redação, Push Neutro, silêncio, dedupe, taxa, 404, leitura
// =============================================================================

#[tokio::test]
async fn pipeline_avisos_redacao_push_neutro_silencio_dedupe_taxa_leitura_e_404() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;
    inserir_conta(pool, "conv", "usuario", "so_apps", None, None).await?;

    let segredo = "sk-proj-SegredoSuperConfidencial987654";
    let segredo_b64 = STANDARD.encode(segredo.as_bytes());
    let mut redator = RedatorSegredos::novo();
    redator.registrar("API_KEY", segredo);

    // Configura janela de silêncio 00:00..23:59 (o dia inteiro) para `leo`
    sqlx::query(
        "INSERT INTO push_preferencias (pessoa, duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min, fuso_iana, atualizado_em) \
         VALUES ('leo', 1, 1, 1, 1, 0, 1439, 'UTC', ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;

    // 1) Open-redirect na rota_destino é recusado (`W-92`)
    let err_rota = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-1".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "k-rota".to_owned(),
                titulo: "Teste rota".to_owned(),
                detalhe: "Detalhe".to_owned(),
                rota_destino: Some("https://evil.example/roubar".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0,
            },
            &redator,
        )
        .await;
    assert!(err_rota.is_err());

    // 2) Chave `rede.*` malformada é recusada (`EP11-07`)
    let err_rede = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: "net".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Atencao,
                chave_dedupe: "rede.invalida".to_owned(),
                titulo: "Rede".to_owned(),
                detalhe: "Erro".to_owned(),
                rota_destino: None,
                silencioso: false,
                origem_taxa: None,
                agora_s: T0,
            },
            &redator,
        )
        .await;
    assert!(err_rede.is_err());

    // 3) Emissão `info` durante silêncio -> redige segredo cru + base64, suprime push
    let r_info = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-1".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "dedupe-chave-1".to_owned(),
                titulo: format!("Falha com {segredo}"),
                detalhe: format!("Payload b64={segredo_b64}"),
                rota_destino: Some("/rotinas/rot-1".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0,
            },
            &redator,
        )
        .await?;
    let aviso_info = match r_info {
        ResultadoEmissaoAvisoC6::Aceito {
            aviso,
            deduplicado,
            push_neutro,
            push_suprimido_silencio,
            ..
        } => {
            assert!(!deduplicado);
            assert!(push_neutro.is_none());
            assert!(push_suprimido_silencio);
            assert!(!aviso.titulo.contains(segredo));
            assert!(!aviso.detalhe.contains(&segredo_b64));
            aviso
        }
        outro => return Err(format!("esperado Aceito info, veio {outro:?}").into()),
    };

    // 4) Deduplicação dentro de 6h incrementa ocorrencias sem duplicar não lidos
    let r_dedupe = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-1".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "dedupe-chave-1".to_owned(),
                titulo: "Repetido".to_owned(),
                detalhe: "Mesma falha".to_owned(),
                rota_destino: Some("/rotinas/rot-1".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0 + 30,
            },
            &redator,
        )
        .await?;
    match r_dedupe {
        ResultadoEmissaoAvisoC6::Aceito {
            aviso,
            deduplicado,
            contadores,
            ..
        } => {
            assert!(deduplicado);
            assert_eq!(aviso.id, aviso_info.id);
            assert_eq!(aviso.ocorrencias, 2);
            assert_eq!(contadores.nao_lidos_total, 1);
        }
        outro => return Err(format!("esperado Aceito deduplicado, veio {outro:?}").into()),
    }

    // 5) Aviso `critico` fura o silêncio e emite Push Neutro estritamente { ref, cat, n }
    let r_crit = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "seguranca".to_owned(),
                origem_id: "sec-1".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Critico,
                chave_dedupe: "crit-1".to_owned(),
                titulo: "Alerta crítico confidencial".to_owned(),
                detalhe: "Detalhes sigilosos que nunca vão no push".to_owned(),
                rota_destino: Some("/seguranca".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0 + 40,
            },
            &redator,
        )
        .await?;
    let (aviso_crit, push) = match r_crit {
        ResultadoEmissaoAvisoC6::Aceito {
            aviso,
            push_neutro: Some(p),
            push_suprimido_silencio,
            ..
        } => {
            assert!(!push_suprimido_silencio);
            (aviso, p)
        }
        outro => return Err(format!("esperado critico com push neutro, veio {outro:?}").into()),
    };
    let push_json: Value = serde_json::to_value(&push)?;
    let obj = push_json.as_object().ok_or("push deve ser objeto JSON")?;
    assert_eq!(
        obj.len(),
        3,
        "Push Neutro deve ter EXATAMENTE 3 chaves: ref, cat, n"
    );
    assert!(obj.contains_key("ref"));
    assert!(obj.contains_key("cat"));
    assert!(obj.contains_key("n"));

    // Cooldown 60 s: deduplicar aviso crítico após 15 s suprime novo push
    let r_cd = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "seguranca".to_owned(),
                origem_id: "sec-1".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Critico,
                chave_dedupe: "crit-1".to_owned(),
                titulo: "Alerta crítico repetido".to_owned(),
                detalhe: "Cooldown ativo".to_owned(),
                rota_destino: Some("/seguranca".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0 + 55,
            },
            &redator,
        )
        .await?;
    match r_cd {
        ResultadoEmissaoAvisoC6::Aceito {
            push_neutro,
            push_em_cooldown,
            ..
        } => {
            assert!(push_neutro.is_none());
            assert!(push_em_cooldown);
        }
        outro => return Err(format!("esperado cooldown no dedupe critico, veio {outro:?}").into()),
    }

    // 6) Zero oráculo (`C6-16.2`): `ana` consultando ref_push de `leo` recebe 404 (igual a inexistente)
    let err_alheio = amb
        .repo
        .obter_aviso_por_ref("ana", &aviso_crit.ref_push)
        .await;
    assert!(err_alheio.is_err());
    if let Err(e) = err_alheio {
        assert_eq!(e.status_http, 404);
    }
    let proprio = amb
        .repo
        .obter_aviso_por_ref("leo", &aviso_crit.ref_push)
        .await?;
    assert_eq!(proprio.id, aviso_crit.id);

    // 7) Rate-limit (10/h rajada 3 para RotinaOuScript) -> 429/exit 4 + max 1 aviso supressão/15min
    let mut limitado1 = None;
    for i in 0..5 {
        let res = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "ana".to_owned(),
                    area_id: None,
                    origem_tipo: "rotina".to_owned(),
                    origem_id: "rot-spam".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("spam-{i}"),
                    titulo: format!("Aviso {i}"),
                    detalhe: "Rajada".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                    agora_s: T0 + i,
                },
                &redator,
            )
            .await?;
        if matches!(res, ResultadoEmissaoAvisoC6::Limitado { .. }) {
            limitado1 = Some(res);
            break;
        }
    }
    match limitado1 {
        Some(ResultadoEmissaoAvisoC6::Limitado {
            status_http,
            codigo_saida_cli,
            aviso_supressao_emitido,
            ..
        }) => {
            assert_eq!(status_http, 429);
            assert_eq!(codigo_saida_cli, 4);
            assert!(aviso_supressao_emitido);
        }
        outro => return Err(format!("esperado Limitado na rajada, veio {outro:?}").into()),
    }
    // 2ª chamada bloqueada dentro de 15 min não emite outro aviso de supressão
    let lim2 = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "ana".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-spam".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "spam-extra".to_owned(),
                titulo: "Aviso extra".to_owned(),
                detalhe: "Ainda bloqueado".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                agora_s: T0 + 10,
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        lim2,
        ResultadoEmissaoAvisoC6::Limitado {
            aviso_supressao_emitido: false,
            ..
        }
    ));

    // 8) Leitura individual (permitida inclusive a `so_apps`) vs leitura em lote (`so_apps` -> 403)
    let av_conv = match amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "conv".to_owned(),
                area_id: None,
                origem_tipo: "app".to_owned(),
                origem_id: "crm".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "app-conv-1".to_owned(),
                titulo: "Notificação do app".to_owned(),
                detalhe: "Oi".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: None,
                agora_s: T0 + 100,
            },
            &redator,
        )
        .await?
    {
        ResultadoEmissaoAvisoC6::Aceito { aviso, .. } => aviso,
        outro => return Err(format!("esperado Aceito conv, veio {outro:?}").into()),
    };

    let err_lote_conv = amb
        .repo
        .marcar_avisos_lidos_lote("conv", None, T0 + 105)
        .await;
    assert!(err_lote_conv.is_err());
    if let Err(e) = err_lote_conv {
        assert_eq!(e.status_http, 403);
    }
    let lido_conv = amb
        .repo
        .marcar_aviso_lido("conv", &av_conv.id, T0 + 106)
        .await?;
    assert_eq!(lido_conv.marcados_qtd, 1);
    assert_eq!(lido_conv.contadores.nao_lidos_total, 0);

    // Listagem + marcação em lote para `leo` zera contadores mantidos na escrita
    let lista_leo = amb
        .repo
        .listar_avisos_por_ti("leo", false, FiltroAvisosPorTi::NaoLidos, None, 20)
        .await?;
    assert_eq!(lista_leo.itens.len(), 2);
    assert_eq!(lista_leo.contadores.nao_lidos_total, 2);
    let lote_leo = amb
        .repo
        .marcar_avisos_lidos_lote("leo", None, T0 + 120)
        .await?;
    assert_eq!(lote_leo.marcados_qtd, 2);
    assert_eq!(lote_leo.contadores.nao_lidos_total, 0);
    assert_eq!(lote_leo.contadores.nao_lidos_criticos, 0);
    Ok(())
}

// =============================================================================
// 9. CLIs `orq-cron` e `orq-aviso` via UDS `SO_PEERCRED` e anti-forja
// =============================================================================

#[tokio::test]
async fn orq_cron_e_orq_aviso_uds_so_peercred_e_anti_forja() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = chave_hmac_teste();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;

    // Cria e aprova script para `ana`
    let mut sc_item = novo_item_rotina("ana", "exportar-csv", None);
    sc_item.tipo = FonteAgenda::Script;
    sc_item.arquivo_md_rel = None;
    sc_item.arquivo_md_sha256 = None;
    let item = amb.repo.criar_ou_atualizar_item(&sc_item).await?;
    let prop_uds = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["true".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0,
        )
        .await?;
    let d_id = "desafio_n3_uds_0123456789abcdef012345";
    inserir_desafio_n3(pool, d_id, "admin", &prop_uds.hash_exec_sha256, T0).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin", d_id, &chave, T0 + 1, &redator)
        .await?;

    let id_ana = IdentidadePeerUds::Conta {
        pessoa: "ana".to_owned(),
        uid_so: 1001,
        estado: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        papel: PapelGlobal::Usuario,
    };
    let peer_ana = CredencialPeerUds {
        uid_peer: 1001,
        gid_peer: 1001,
        pid_peer: 4242,
    };
    let ctx_ana = ContextoOrqCronUds {
        peer: &peer_ana,
        identidade: &id_ana,
        chave_aprovacao: &chave,
        detentor_id: "uds-cron",
        agora_s: T0 + 10,
    };

    // orq-cron listar + executar próprio script funcionam
    let env_listar = serde_json::to_vec(&EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Listar {
            pessoa_alvo: None,
            area_id: None,
        },
    })?;
    match amb
        .repo
        .executar_orq_cron_uds(&env_listar, &ctx_ana, &redator)
        .await?
    {
        ResultadoOrqCronSqlite::Lista { itens } => assert_eq!(itens.len(), 1),
        outro => return Err(format!("esperado Lista orq-cron, veio {outro:?}").into()),
    }

    let env_exec = serde_json::to_vec(&EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Executar {
            slug: "exportar-csv".to_owned(),
            pessoa_alvo: None,
            chave_idempotencia: "cli-run-001".to_owned(),
        },
    })?;
    match amb
        .repo
        .executar_orq_cron_uds(&env_exec, &ctx_ana, &redator)
        .await?
    {
        ResultadoOrqCronSqlite::Disparo {
            disparo: ResultadoDisparoA6::Adquirido(_),
        } => {}
        outro => return Err(format!("esperado Disparo Adquirido orq-cron, veio {outro:?}").into()),
    }

    // Anti-forja orq-cron: usuário comum tentando mirar `pessoa_alvo = "admin"` falha e audita
    let env_forja_cron = serde_json::to_vec(&EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Listar {
            pessoa_alvo: Some("admin".to_owned()),
            area_id: None,
        },
    })?;
    assert!(
        amb.repo
            .executar_orq_cron_uds(&env_forja_cron, &ctx_ana, &redator)
            .await
            .is_err()
    );

    // orq-aviso válido para si mesma funciona; tentar forjar `destinatario = "admin"` falha e audita
    let env_aviso_ok = serde_json::to_vec(&EnvelopeOrqAviso {
        versao: 1,
        titulo: "Relatório pronto".to_owned(),
        detalhe: "CSV exportado com sucesso".to_owned(),
        destinatario: None,
        categoria: Some(CategoriaOrqAviso::Script),
        gravidade: Some(GravidadeAviso::Info),
        chave_dedupe: Some("csv-ok".to_owned()),
        rota: Some("/rotinas".to_owned()),
        area_id: None,
        silencioso: true,
    })?;
    let r_av = amb
        .repo
        .executar_orq_aviso_uds(&env_aviso_ok, &peer_ana, &id_ana, T0 + 20, &redator)
        .await?;
    assert!(matches!(r_av, ResultadoEmissaoAvisoC6::Aceito { .. }));

    let env_aviso_forja = serde_json::to_vec(&EnvelopeOrqAviso {
        versao: 1,
        titulo: "Forjado".to_owned(),
        detalhe: "Spoof".to_owned(),
        destinatario: Some("admin".to_owned()),
        categoria: Some(CategoriaOrqAviso::Seguranca),
        gravidade: Some(GravidadeAviso::Critico),
        chave_dedupe: None,
        rota: None,
        area_id: None,
        silencioso: false,
    })?;
    assert!(
        amb.repo
            .executar_orq_aviso_uds(&env_aviso_forja, &peer_ana, &id_ana, T0 + 21, &redator)
            .await
            .is_err()
    );

    let aud = amb.repo.listar_auditoria(20).await?;
    assert!(aud.iter().any(|r| r.acao == "orq_cron.recusado"));
    assert!(aud.iter().any(|r| r.acao == "orq_aviso.recusado"));
    Ok(())
}

// =============================================================================
// 10. Cotas (conta, grupo_cota), reconciliação estrita, antecipação e restrições
// =============================================================================

#[tokio::test]
async fn cotas_grupos_independentes_reconciliacao_estrita_restricoes_modelo_e_limites_api() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "membro",
        "usuario",
        "completo",
        Some("membro"),
        Some(1001),
    )
    .await?;

    // Cria `agentes_contas` e aplica pós-C10 para testar `agentes_modelos_restricoes` integrado.
    criar_tabela_agentes_contas_c10(pool).await?;
    sqlx::query(
        "INSERT INTO agentes_contas (conta_id, provedor, escopo_conta, dono_pessoa, apelido, estado_conta, criado_em, atualizado_em) \
         VALUES ('c-pessoal', 'anthropic', 'pessoal', 'leo', 'Claude Pro', 'ativa', ?1, ?1), \
                ('c-time', 'openai', 'time', NULL, 'Codex Time', 'ativa', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    aplicar_esquema_nucleo_c6_pos_c10(pool).await?;

    // 1) Independência entre grupos na mesma conta: `grupo_a` limitado, `grupo_b` livre
    let ga = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_a".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::Limitado5h {
                volta_em: Some(T0 + 3600),
            },
            agora_s: T0,
        })
        .await?;
    assert_eq!(ga.estado_grupo, "limitado_5h");

    let gb = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 25.0,
                volta_em: None,
            },
            agora_s: T0 + 1,
        })
        .await?;
    assert_eq!(gb.estado_grupo, "livre");

    // 2) Escopo `time` (`dono_pessoa = NULL`) sobrevive à remoção de membro da tabela auth_contas
    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "time".to_owned(),
            dono_pessoa: None,
            provedor: "openai".to_owned(),
            conta_id: "c-time".to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Codex Time".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 40.0,
                volta_em: None,
            },
            agora_s: T0 + 2,
        })
        .await?;
    sqlx::query("DELETE FROM auth_contas WHERE pessoa = 'membro'")
        .execute(pool)
        .await?;
    let time_ativo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_cotas_estado WHERE escopo_conta = 'time' AND conta_id = 'c-time'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(time_ativo, 1);

    // 3) Reconciliação estrita por janela (`EP12-05`):
    //    `limitado_semanal` NUNCA é limpo por leitura `5h`!
    let sem1 = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LimitadoSemanal {
                volta_em: Some(T0 + 86_400),
            },
            agora_s: T0 + 10,
        })
        .await?;
    assert_eq!(sem1.estado_grupo, "limitado_semanal");

    let apos_5h = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 5.0,
                volta_em: None,
            },
            agora_s: T0 + 20,
        })
        .await?;
    assert_eq!(
        apos_5h.estado_grupo, "limitado_semanal",
        "leitura 5h não pode limpar limitado_semanal"
    );

    let apos_semanal = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: true,
                uso_pct: 15.0,
                volta_em: None,
            },
            agora_s: T0 + 30,
        })
        .await?;
    assert_eq!(apos_semanal.estado_grupo, "livre");

    // 4) `limitado_janela_desconhecida` só limpa quando AMBAS 5h e semanal forem medidas < 100% após marca_erro_em
    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LimitadoJanelaDesconhecida {
                volta_em: Some(T0 + 5000),
            },
            agora_s: T0 + 40,
        })
        .await?;
    let so_5h = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 10.0,
                volta_em: None,
            },
            agora_s: T0 + 50,
        })
        .await?;
    assert_eq!(so_5h.estado_grupo, "limitado_5h");
    let ambas = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_b".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: true,
                uso_pct: 12.0,
                volta_em: None,
            },
            agora_s: T0 + 55,
        })
        .await?;
    assert_eq!(ambas.estado_grupo, "livre");

    // 5) Antecipação coerente de `agenda_esperas_limite` mantendo CHECK `retomar_em >= volta_em + 120`
    let esp = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-antecipar".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_a".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 3600,
            jitter_s: 15,
            max_tentativas: Some(5),
            agora_s: T0 + 60,
        })
        .await?;
    assert_eq!(esp.volta_em, T0 + 3600);

    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_a".to_owned(),
            apelido_conta: "Claude Pro".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 100.0,
                volta_em: Some(T0 + 1800),
            },
            agora_s: T0 + 70,
        })
        .await?;
    let (volta_atual, retomar_atual): (i64, i64) =
        sqlx::query_as("SELECT volta_em, retomar_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(volta_atual, T0 + 1800);
    assert!(retomar_atual >= volta_atual + 120);

    // 6) Restrições por modelo + projeção sanitizada `consultar_limites_agentes`
    let _ = amb
        .repo
        .registrar_restricao_modelo(&NovaRestricaoModeloC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: "anthropic".to_owned(),
            conta_id: "c-pessoal".to_owned(),
            grupo_cota: "grupo_a".to_owned(),
            modelo: "claude-opus-4-6".to_owned(),
            motivo: "limitado_modelo".to_owned(),
            volta_em: Some(T0 + 2000),
            agora_s: T0 + 75,
        })
        .await?;
    let resp = amb
        .repo
        .consultar_limites_agentes("leo", true, None, None, T0 + 80)
        .await?;
    assert_eq!(resp.contas.len(), 2);
    assert_eq!(resp.esperas_ativas_qtd, 1);
    let conta_p = resp
        .contas
        .iter()
        .find(|c| c.conta_id == "c-pessoal")
        .ok_or("c-pessoal deveria constar")?;
    assert_eq!(conta_p.modelos_restritos.len(), 1);

    let removidas = amb
        .repo
        .expirar_restricoes_modelo("c-pessoal", None, false, T0 + 2500)
        .await?;
    assert_eq!(removidas, 1);
    Ok(())
}

// =============================================================================
// 11. Esperas por limite (AGT-22): teto 5, anti-loop, reinício e cancelamento
// =============================================================================

#[tokio::test]
async fn esperas_limite_agt22_teto_5_recuperacao_reinicio_e_cancelamento() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;

    // `limitado_modelo` exige `modelo IS NOT NULL`
    let sem_modelo = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-mod-erro".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_modelo".to_owned(),
            modelo: None,
            volta_em: T0 + 600,
            jitter_s: 10,
            max_tentativas: Some(5),
            agora_s: T0,
        })
        .await;
    assert!(sem_modelo.is_err());

    let espera = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-mod-ok".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_modelo".to_owned(),
            modelo: Some("claude-opus-4-6".to_owned()),
            volta_em: T0 + 600,
            jitter_s: 10,
            max_tentativas: Some(5),
            agora_s: T0,
        })
        .await?;
    assert!(espera.retomar_em >= espera.volta_em + 120);

    // Antes do horário -> AindaNaoPronta
    let cedo = amb
        .repo
        .adquirir_retomada_espera_limite(&espera.id, T0 + 650)
        .await?;
    assert_eq!(cedo, ResultadoRetomadaLimite::AindaNaoPronta);

    // Ciclo de 5 tentativas com recusa -> backoff crescente e esgotamento no teto 5 + aviso!
    let mut t_atual = espera.retomar_em;
    let mut ultimo_fencing = 0i64;
    for tentativa in 1..=5u32 {
        let adq = amb
            .repo
            .adquirir_retomada_espera_limite(&espera.id, t_atual)
            .await?;
        let reg_adq = match adq {
            ResultadoRetomadaLimite::Adquirida { espera: e, .. } => e,
            outro => {
                return Err(
                    format!("tentativa {tentativa} esperava Adquirida, veio {outro:?}").into(),
                );
            }
        };
        assert_eq!(reg_adq.tentativas, tentativa);
        assert!(reg_adq.fencing_token > ultimo_fencing);
        ultimo_fencing = reg_adq.fencing_token;

        let reag = amb
            .repo
            .reagendar_espera_limite_apos_recusa(
                &espera.id,
                reg_adq.fencing_token,
                None,
                t_atual + 5,
                &redator,
            )
            .await?;
        if tentativa < 5 {
            assert_eq!(reag.estado, "aguardando");
            assert!(reag.retomar_em >= reag.volta_em + 120);
            t_atual = reag.retomar_em;
        } else {
            assert_eq!(reag.estado, "esgotada");
        }
    }
    assert!(
        amb.repo
            .obter_contadores_avisos("leo")
            .await?
            .nao_lidos_total
            >= 1
    );

    // Gatilhos protegem transição a partir de `esgotada` e bloqueiam DELETE direto.
    let reabrir =
        sqlx::query("UPDATE agenda_esperas_limite SET estado = 'aguardando' WHERE id = ?1")
            .bind(&espera.id)
            .execute(pool)
            .await;
    assert!(reabrir.is_err());
    let del_esp = sqlx::query("DELETE FROM agenda_esperas_limite WHERE id = ?1")
        .bind(&espera.id)
        .execute(pool)
        .await;
    assert!(del_esp.is_err());

    // Reconciliação na partida: 1 `retomando` recente (< 24h) volta a `aguardando`;
    // 1 `retomando` vencida (> 24h) vai para `esgotada`.
    let e_rec = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-rec".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 1000,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0,
        })
        .await?;
    let _ = amb
        .repo
        .adquirir_retomada_espera_limite(&e_rec.id, T0 + 1120)
        .await?;

    let e_velha = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-velha".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 100,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0,
        })
        .await?;
    let _ = amb
        .repo
        .adquirir_retomada_espera_limite(&e_velha.id, T0 + 220)
        .await?;

    let resumo = amb
        .repo
        .reconciliar_esperas_limite_na_partida(T0 + 86_700)
        .await?;
    assert_eq!(resumo.retomando_recuperadas, 1);
    assert_eq!(resumo.marcadas_esgotadas, 1);

    // Cancelamento manual e cancelamento por sessão
    let canc = amb
        .repo
        .cancelar_espera_limite(&e_rec.id, "leo", T0 + 86_800)
        .await?;
    assert_eq!(canc.estado, "cancelada_manual");

    let _ = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-canc-lote".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 90_000,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0 + 86_800,
        })
        .await?;
    let qtd_canc = amb
        .repo
        .cancelar_espera_limite_por_sessao("sess-canc-lote", T0 + 86_900)
        .await?;
    assert_eq!(qtd_canc, 1);
    Ok(())
}

// =============================================================================
// 12. Esperas por nó (PC-10 + A7): isolamento, despertar paralelo único e recuo
// =============================================================================

#[tokio::test]
async fn esperas_no_a7_isolamento_concorrencia_despertar_unico_e_recuo_relogio_fail_closed() -> Res
{
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;
    inserir_conta(pool, "soapps", "usuario", "so_apps", None, None).await?;
    inserir_no_so(pool, "no_casa", "leo", "leo", 1000).await?;

    // 1) A7 bloqueia `so_apps` e usuário de outro usuario_so (camada Rust + gatilho SQLite)
    let sol_base = SolicitacaoEsperaNo {
        conversa_id: Some("conv-1".to_owned()),
        item_id: None,
        no_id: "no_casa".to_owned(),
        motivo: "Rodar build local no PC".to_owned(),
        prazo_horas: Some(12),
    };
    let err_soapps = amb
        .repo
        .registrar_espera_no("soapps", false, &sol_base, T0, &redator)
        .await;
    assert!(err_soapps.is_err());
    if let Err(e) = err_soapps {
        assert_eq!(e.status_http, 403);
    }

    let err_ana = amb
        .repo
        .registrar_espera_no("ana", false, &sol_base, T0, &redator)
        .await;
    assert!(err_ana.is_err());
    if let Err(e) = err_ana {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "no.isolamento_usuario_so");
    }

    let raw_a7 = sqlx::query(
        "INSERT INTO agenda_esperas_no ( \
            id, pessoa, no_id, usuario_so_esperado, sessao_id, motivo, criado_em, expira_em \
         ) VALUES ('espno_raw_1', 'ana', 'no_casa', 'leo', 'conv-raw', 'tentativa direta', ?1, ?2)",
    )
    .bind(T0)
    .bind(T0 + 43_200)
    .execute(pool)
    .await;
    assert!(raw_a7.is_err());

    // 2) Prazo fora de 12..=72 h é rejeitado
    let mut sol_prazo = sol_base.clone();
    sol_prazo.prazo_horas = Some(11);
    assert!(
        amb.repo
            .registrar_espera_no("leo", false, &sol_prazo, T0, &redator)
            .await
            .is_err()
    );
    sol_prazo.prazo_horas = Some(73);
    assert!(
        amb.repo
            .registrar_espera_no("leo", false, &sol_prazo, T0, &redator)
            .await
            .is_err()
    );

    // 3) Nó já conectado devolve JaConectado sem gravar linha
    let ja_con = amb
        .repo
        .registrar_espera_no("leo", true, &sol_base, T0, &redator)
        .await?;
    assert_eq!(
        ja_con,
        ResultadoEsperaNoSqlite::JaConectado {
            no_id: "no_casa".to_owned()
        }
    );

    // 4) Offline cria e 2ª chamada deduplica
    let criada = match amb
        .repo
        .registrar_espera_no("leo", false, &sol_base, T0, &redator)
        .await?
    {
        ResultadoEsperaNoSqlite::Criada { espera } => espera,
        outro => return Err(format!("esperado Criada, veio {outro:?}").into()),
    };
    let dedup = amb
        .repo
        .registrar_espera_no("leo", false, &sol_base, T0 + 5, &redator)
        .await?;
    assert!(matches!(dedup, ResultadoEsperaNoSqlite::Deduplicada { .. }));

    // 5) Concorrência paralela (6 reconexões simultâneas): acorda EXATAMENTE 1 vez (`A6`)!
    let mut handles = Vec::with_capacity(6);
    for _ in 0..6 {
        let repo_cl = amb.repo.clone();
        handles.push(tokio::spawn(async move {
            repo_cl
                .despertar_esperas_no_reconexao("no_casa", "leo", T0 + 100)
                .await
        }));
    }
    let mut total_acordadas = 0usize;
    for h in handles {
        let v = h.await??;
        total_acordadas += v.len();
    }
    assert_eq!(
        total_acordadas, 1,
        "reconexões simultâneas devem despertar a espera NO MÁXIMO 1 vez"
    );

    // 6) Expiração fail-closed sob recuo de relógio (`agora_s < criado_em`)
    let sol_recuo = SolicitacaoEsperaNo {
        conversa_id: Some("conv-recuo".to_owned()),
        item_id: None,
        no_id: "no_casa".to_owned(),
        motivo: "Aguardando volta do notebook".to_owned(),
        prazo_horas: Some(24),
    };
    let esp_recuo = match amb
        .repo
        .registrar_espera_no("leo", false, &sol_recuo, T0 + 10_000, &redator)
        .await?
    {
        ResultadoEsperaNoSqlite::Criada { espera } => espera,
        outro => return Err(format!("esperado Criada recuo, veio {outro:?}").into()),
    };
    assert_ne!(esp_recuo.id, criada.id);

    // Relógio recuou para ANTES de `criado_em` -> deve expirar fail-closed e notificar o titular!
    let expiradas = amb
        .repo
        .expirar_esperas_no_vencidas(T0 + 5_000, &redator)
        .await?;
    assert_eq!(expiradas.len(), 1);
    assert_eq!(expiradas[0].id, esp_recuo.id);
    assert_eq!(expiradas[0].estado, EstadoEsperaNo::Expirada);
    assert!(
        amb.repo
            .obter_contadores_avisos("leo")
            .await?
            .nao_lidos_total
            >= 1
    );

    // 7) Encerramento manual `seguir_sem_no`
    let sol_manual = SolicitacaoEsperaNo {
        conversa_id: Some("conv-manual".to_owned()),
        item_id: None,
        no_id: "no_casa".to_owned(),
        motivo: "Opcional".to_owned(),
        prazo_horas: Some(12),
    };
    let esp_m = match amb
        .repo
        .registrar_espera_no("leo", false, &sol_manual, T0 + 20_000, &redator)
        .await?
    {
        ResultadoEsperaNoSqlite::Criada { espera } => espera,
        outro => return Err(format!("esperado Criada manual, veio {outro:?}").into()),
    };
    let seguiu = amb
        .repo
        .encerrar_espera_no_manual(&esp_m.id, "leo", true, T0 + 20_050)
        .await?;
    assert_eq!(seguiu.estado, EstadoEsperaNo::SeguiuSemNo);

    // 8) Revogação do nó (`revogado_em IS NOT NULL`) impede despertar na reconexão (`A7`)
    inserir_no_so(pool, "no_revogavel", "leo", "leo", 1000).await?;
    let sol_rev = SolicitacaoEsperaNo {
        conversa_id: Some("conv-rev".to_owned()),
        item_id: None,
        no_id: "no_revogavel".to_owned(),
        motivo: "Esperando nó que será revogado".to_owned(),
        prazo_horas: Some(12),
    };
    let _ = amb
        .repo
        .registrar_espera_no("leo", false, &sol_rev, T0 + 30_000, &redator)
        .await?;
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = ?1 WHERE no_id = 'no_revogavel'")
        .bind(T0 + 30_010)
        .execute(pool)
        .await?;
    let acord_rev = amb
        .repo
        .despertar_esperas_no_reconexao("no_revogavel", "leo", T0 + 30_020)
        .await;
    assert!(
        acord_rev.is_err(),
        "nó revogado nunca pode despertar espera pendente"
    );
    if let Err(e) = acord_rev {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "no.isolamento_usuario_so");
    }
    Ok(())
}

// =============================================================================
// 13. Importação idempotente 2x (C6-25), virada N6 atômica (C6-27) e P14 (C6-28)
// =============================================================================

#[tokio::test]
async fn importacao_idempotente_2x_virada_n6_atomica_e_p14() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = chave_hmac_teste();
    let mut redator = RedatorSegredos::novo();
    let segredo_wrapper = "token_wrapper_secreto_123456";
    redator.registrar("WRAP_TOK", segredo_wrapper);

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "infra", "admin").await?;

    let lote = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: "rotina:ronda-infra".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: Some("infra".to_owned()),
            slug: "ronda-infra".to_owned(),
            arquivo_md_rel: "rotinas/ronda-infra.md".to_owned(),
            conteudo_md: "---\nnome: Ronda Infra\nquando: \"*/30 * * * *\"\nfuso: UTC\nagente: claude\npasta: infra\nligada: true\navisar: quando_precisar\n---\nChecar servicos.\n".to_owned(),
            lote_virada: Some(1),
        }],
        scripts_crontab: vec![EntradaImportacaoScript {
            origem_chave: "cron:limpa-cache".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: Some("infra".to_owned()),
            slug: "limpa-cache".to_owned(),
            nome: "Limpa Cache".to_owned(),
            cron_expr: "0 3 * * *".to_owned(),
            fuso: "UTC".to_owned(),
            ligada: true,
            modo_exec: ModoExecScript::Argv,
            executavel: "/usr/bin/env".to_owned(),
            args: vec!["true".to_owned()],
            comando_shell: String::new(),
            cwd_rel: "infra".to_owned(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            teto_min: Some(10),
            lote_virada: Some(1),
        }],
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "ag:lembrete-1".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: Some("infra".to_owned()),
            conversa_id: Some("conv-ag".to_owned()),
            agendado_id: None,
            slug: "lembrete-1".to_owned(),
            nome: "Lembrete 1".to_owned(),
            quando: QuandoAgenda::Pontual {
                quando_epoch_s: T0 + 7200,
            },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(1),
        }],
        chaves_refs: Vec::new(),
    };

    // 1) Dry-run `--ensaiar` não grava nada no SQLite!
    let ensaio = amb
        .repo
        .importar_lote_agenda(&lote, true, T0, &redator)
        .await?;
    assert!(ensaio.ensaio);
    assert_eq!(ensaio.importados, 3);
    let qtd_apos_ensaio: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agenda_itens")
        .fetch_one(pool)
        .await?;
    assert_eq!(qtd_apos_ensaio, 0);

    // 2) Importação real 1x -> 3 itens em dono_motor='antigo', script em pendente_n3
    let imp1 = amb
        .repo
        .importar_lote_agenda(&lote, false, T0 + 10, &redator)
        .await?;
    assert_eq!(imp1.importados, 3);
    assert_eq!(imp1.scripts_pendentes_n3, 1);

    // 3) Reimportação idempotente 2x -> 0 duplicatas!
    let imp2 = amb
        .repo
        .importar_lote_agenda(&lote, false, T0 + 20, &redator)
        .await?;
    assert_eq!(imp2.importados, 0);
    assert_eq!(imp2.inalterados, 3);
    let qtd_itens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agenda_itens")
        .fetch_one(pool)
        .await?;
    assert_eq!(qtd_itens, 3);

    // 4) Virada N6 atômica: se 1 item está com lease ativo -> 409 e ZERO itens viram!
    let rotina = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::RotinaAgente, "ronda-infra")
        .await?
        .ok_or("rotina importada deveria existir")?;
    let script = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::Script, "limpa-cache")
        .await?
        .ok_or("script importado deveria existir")?;

    // Simula execução ativa em `agenda_leases` durante a janela de virada `antigo -> novo`.
    sqlx::query(
        "UPDATE agenda_leases \
            SET fencing_token = fencing_token + 1, estado = 'ativo', detentor_id = 'motor-antigo', \
                execucao_id = 'agexec_antigo_1', adquirido_em = ?1, heartbeat_em = ?1, lease_expira_em = ?2 \
          WHERE item_id = ?3",
    )
    .bind(T0 + 30)
    .bind(T0 + 90)
    .bind(&rotina.id)
    .execute(pool)
    .await?;

    let opcoes_virada = OpcoesTrocaDonoLote {
        de: DonoMotor::Antigo,
        para: DonoMotor::Novo,
        exigir_scripts_aprovados: true,
        ator: "admin",
        agora_s: T0 + 40,
    };
    let err_em_exec = amb
        .repo
        .trocar_dono_por_lote_virada(LoteViradaN6::Lote2NaoCriticas, &opcoes_virada, &redator)
        .await;
    assert!(err_em_exec.is_err());
    if let Err(e) = err_em_exec {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "agenda.item_em_execucao");
    }

    // Libera lease; ainda bloqueia porque o script está `pendente_n3` (`exigir_scripts_aprovados = true`)
    sqlx::query(
        "UPDATE agenda_leases SET estado = 'livre', detentor_id = '', execucao_id = NULL, heartbeat_em = ?1 \
          WHERE item_id = ?2",
    )
    .bind(T0 + 35)
    .bind(&rotina.id)
    .execute(pool)
    .await?;
    let err_pendente = amb
        .repo
        .trocar_dono_por_lote_virada(LoteViradaN6::Lote2NaoCriticas, &opcoes_virada, &redator)
        .await;
    assert!(err_pendente.is_err());
    if let Err(e) = err_pendente {
        assert_eq!(e.codigo, "virada.script_sem_aprovacao");
    }

    // Aprova o script N3 -> virada atômica vira os 3 itens de uma vez!
    let sc_vir = amb
        .repo
        .obter_script(&script.id)
        .await?
        .ok_or("script importado ausente")?;
    let d_vir = "desafio_n3_virada_0123456789abcdef012";
    inserir_desafio_n3(pool, d_vir, "admin", &sc_vir.hash_exec_sha256, T0 + 45).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&script.id, "admin", d_vir, &chave, T0 + 46, &redator)
        .await?;

    let virados = amb
        .repo
        .trocar_dono_por_lote_virada(LoteViradaN6::Lote2NaoCriticas, &opcoes_virada, &redator)
        .await?;
    assert_eq!(virados, 3);
    let novos_qtd: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_itens WHERE dono_motor = 'novo'")
            .fetch_one(pool)
            .await?;
    assert_eq!(novos_qtd, 3);

    // Após virar para `novo`, lease real adquirido via `adquirir_disparo_a6` também bloqueia `novo -> pausado` com 409!
    let chave_slot = ChaveDisparo::cron(T0 / 60)?;
    let _ = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &rotina.id,
                detentor_id: "w-virada",
                chave_disparo: &chave_slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 48,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    let opcoes_pausar = OpcoesTrocaDonoLote {
        de: DonoMotor::Novo,
        para: DonoMotor::Pausado,
        exigir_scripts_aprovados: false,
        ator: "admin",
        agora_s: T0 + 49,
    };
    let err_pausar = amb
        .repo
        .trocar_dono_por_lote_virada(LoteViradaN6::Lote2NaoCriticas, &opcoes_pausar, &redator)
        .await;
    assert!(err_pausar.is_err());
    if let Err(e) = err_pausar {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "agenda.item_em_execucao");
    }

    // 5) Telemetria de wrappers e portão P14 (redação + janela + timestamp futuro fail-closed)
    let _ = amb
        .repo
        .registrar_telemetria_wrapper(
            &EntradaTelemetriaWrapper {
                wrapper_tipo: TipoWrapperTransitorio::Cron,
                chamador_resumo: format!("cron-legado token={segredo_wrapper}"),
                pessoa: "admin".to_owned(),
                em_s: T0 + 50,
            },
            &redator,
        )
        .await?;
    let pool_ev = amb.repo.pool_eventos().ok_or("eventos.db ausente")?;
    let chamador_salvo: String =
        sqlx::query_scalar("SELECT chamador_resumo FROM agenda_wrappers_telemetria LIMIT 1")
            .fetch_one(pool_ev)
            .await?;
    assert!(!chamador_salvo.contains(segredo_wrapper));

    let inv_removido = vec![EntradaInventarioWrapper {
        identificador: "wrapper-cron-legado".to_owned(),
        tipo: TipoWrapperTransitorio::Cron,
        fora_do_repositorio: true,
        estado: EstadoWrapperTransitorio::Removido,
        ultimo_uso_em_s: Some(T0 + 50),
    }];
    // Dentro da janela de 7 dias -> bloqueia P14
    let p14_bloq = amb
        .repo
        .avaliar_p14_sqlite(&inv_removido, 7 * 86_400, T0 + 100, &[])
        .await?;
    assert!(!p14_bloq.pronto_para_fechar_p14);

    // Timestamp futuro (relógio recuado antes de T0+50) -> fail-closed bloqueia P14!
    let p14_recuo = amb
        .repo
        .avaliar_p14_sqlite(&inv_removido, 7 * 86_400, T0 + 10, &[])
        .await?;
    assert!(!p14_recuo.pronto_para_fechar_p14);

    // Passados > 7 dias sem uso e sem scripts pendentes -> pronto para fechar P14!
    let p14_ok = amb
        .repo
        .avaliar_p14_sqlite(&inv_removido, 7 * 86_400, T0 + 8 * 86_400, &[])
        .await?;
    assert!(p14_ok.pronto_para_fechar_p14);
    Ok(())
}

// =============================================================================
// 14. eventos.db: log <= 256 KiB, auditoria append-only e outbox CM-2.4
// =============================================================================

#[tokio::test]
async fn eventos_db_logs_256kib_auditoria_append_only_e_outbox_cm24_sem_colisao_seq_global() -> Res
{
    let amb = abrir_standalone().await?;
    let pool_n = amb.repo.pool_nucleo();
    let pool_ev = amb.repo.pool_eventos().ok_or("eventos.db ausente")?;
    inserir_conta(
        pool_n,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool_n,
        "ana",
        "usuario",
        "completo",
        Some("ana"),
        Some(1001),
    )
    .await?;

    let segredo = "gh\x70_SegredoAltamenteSensivelABCDEF1234567890";
    let mut redator = RedatorSegredos::novo();
    redator.registrar("GH_TOKEN", segredo);

    // 1) Log > 350 KiB contendo segredo cru -> truncado em <= 256 KiB UTF-8 com 0 segredos crus
    let mut saida_grande = format!("inicio token={segredo}\n").into_bytes();
    saida_grande.extend(std::iter::repeat_n(b'A', 360 * 1024));
    saida_grande.extend_from_slice(format!("\nfim token={segredo}\n").as_bytes());

    let log_reg = amb
        .repo
        .gravar_log_execucao(
            &NovoLogExecucaoC6 {
                execucao_id: "agexec_log_0001",
                item_id: "item_log_0001",
                pessoa: "leo",
                fencing_token: 1,
                saida_bruta: &saida_grande,
                gravado_em: T0,
            },
            &redator,
        )
        .await?;
    assert!(log_reg.stdout_stderr_redigido.len() <= TETO_BUFFER_SAIDA_BYTES);
    assert!(log_reg.truncado);
    assert!(log_reg.segredos_redigidos_qtd >= 1);
    assert!(!log_reg.stdout_stderr_redigido.contains(segredo));

    // Controle de acesso na leitura do log: terceiro não-admin -> 403; titular e admin -> Ok
    let err_log_ana = amb
        .repo
        .obter_log_execucao("agexec_log_0001", "ana", false)
        .await;
    assert!(err_log_ana.is_err());
    if let Err(e) = err_log_ana {
        assert_eq!(e.status_http, 403);
    }
    let log_lido = amb
        .repo
        .obter_log_execucao("agexec_log_0001", "leo", false)
        .await?;
    assert_eq!(log_lido.id, log_reg.id);

    // BF-16: consultar execucao de outro item por não-dono falha como 404 (sem oráculo 403).
    let err_outro_item = amb
        .repo
        .obter_log_execucao_do_item("agexec_log_0001", "item_diferente_id", "ana", false)
        .await
        .err()
        .ok_or("deveria falhar com 404")?;
    assert_eq!(err_outro_item.status_http, 404);
    assert_eq!(err_outro_item.codigo, "log.nao_encontrado");

    // 2) Auditoria append-only em `registro`: redige alvo + detalhe e bloqueia UPDATE!
    let detalhe_aud = json!({ "cmd": format!("curl -H 'Authorization: Bearer {segredo}'") });
    let id_aud = amb
        .repo
        .registrar_auditoria(
            &EntradaAuditoriaC6 {
                email: "leo",
                via: "teste",
                acao: "teste.auditoria",
                alvo: &format!("alvo/{segredo}"),
                detalhe_json: &detalhe_aud,
                em_s: T0,
            },
            &redator,
        )
        .await?
        .ok_or("auditoria deveria retornar id")?;
    let entradas = amb.repo.listar_auditoria(10).await?;
    let ent = entradas
        .iter()
        .find(|r| r.id == id_aud)
        .ok_or("entrada de auditoria ausente")?;
    assert!(!ent.alvo.contains(segredo));
    assert!(!ent.detalhe.contains(segredo));
    assert_eq!(ent.em, T0 * 1_000);

    let upd_reg = sqlx::query("UPDATE registro SET acao = 'adulterada' WHERE id = ?1")
        .bind(id_aud)
        .execute(pool_ev)
        .await;
    assert!(upd_reg.is_err());

    // 3) Outbox CM-2.4 sem colisão de `seq_global` com eventos pré-existentes em `eventos_consumo`
    sqlx::query(
        "INSERT INTO eventos_consumo (seq_global, sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, tamanho_bytes, criado_em) \
         VALUES (100, 's-ext', '', '', 'leo', 'externo.um', '', '{}', 2, ?1), \
                (101, 's-ext', '', '', 'leo', 'externo.dois', '', '{}', 2, ?1)",
    )
    .bind(T0)
    .execute(pool_ev)
    .await?;

    let piso = amb.repo.sincronizar_sequencia_outbox(T0 + 1).await?;
    assert_eq!(piso, 101);

    // Emite 2 avisos (que gravam em nucleo.db.eventos_outbox dentro do mesmo BEGIN IMMEDIATE)
    for idx in 1..=2 {
        let _ = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "leo".to_owned(),
                    area_id: None,
                    origem_tipo: "sistema".to_owned(),
                    origem_id: format!("sys-{idx}"),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("outbox-ev-{idx}"),
                    titulo: format!("Evento outbox {idx}"),
                    detalhe: "Teste CM-2.4".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: None,
                    agora_s: T0 + 10 + idx,
                },
                &redator,
            )
            .await?;
    }

    // Z12a: o dreno próprio do C6 (`drenar_outbox_c6`) saiu; quem copia o outbox para o
    // `eventos_consumo` é o dreno central do `servico`. Aqui vale o que é do C6: os eventos novos
    // nascem no `eventos_outbox` com `seq_global` acima do piso, sem colidir com 100 e 101.
    let seqs: Vec<i64> = sqlx::query_scalar(
        "SELECT seq_global FROM eventos_outbox \
          WHERE pessoa = 'leo' AND nome = 'aviso.criado' AND copiado_em IS NULL \
          ORDER BY seq_global ASC",
    )
    .fetch_all(pool_n)
    .await?;
    assert_eq!(seqs.len(), 2);
    assert!(seqs[0] >= 102);
    assert!(seqs[1] > seqs[0]);

    let consumo = amb.repo.listar_eventos_consumo(50).await?;
    assert_eq!(consumo.len(), 2);
    assert_eq!(consumo[0].seq_global, 101);
    assert_eq!(consumo[1].seq_global, 100);

    amb.repo.verificar_integridade().await?;
    Ok(())
}

// =============================================================================
// Regressões R2 da Auditoria Adversarial (Achados #1..#9)
// =============================================================================

#[tokio::test]
async fn r2_achado_1_migracao_v14_detach_cancelamento_timeout_send_e_toctou() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    use sqlx::Executor;
    use std::time::Duration;

    let dir = tempdir()?;
    let pool = abrir_pool_sqlite_c6(&dir.path().join("r2_v14.db"), 3).await?;
    aplicar_esquema_nucleo_c6(&pool).await?;
    inserir_conta(&pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;

    // Regride `agenda_esperas_limite` para o formato v1.4 em conexão dedicada desacoplada.
    {
        let mut setup_conn = pool.acquire().await?.detach();
        setup_conn
            .execute(
                "PRAGMA foreign_keys = OFF; \
                 DROP TRIGGER IF EXISTS trg_auth_contas_rebaixamento_so_apps_agenda; \
                 DROP TABLE agenda_esperas_limite; \
                 CREATE TABLE agenda_esperas_limite ( \
                     id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64), \
                     pessoa TEXT NOT NULL REFERENCES auth_contas(pessoa) ON DELETE CASCADE, \
                     sessao_id TEXT, \
                     item_id TEXT REFERENCES agenda_itens(id) ON DELETE CASCADE, \
                     provedor TEXT NOT NULL, \
                     conta_id TEXT NOT NULL, \
                     grupo_cota TEXT NOT NULL DEFAULT 'padrao', \
                     motivo_limite TEXT NOT NULL CHECK (motivo_limite IN ('limitado_5h', 'limitado_semanal', 'todos_grupos_limitados')), \
                     volta_em INTEGER NOT NULL, \
                     retomar_em INTEGER NOT NULL, \
                     tentativas INTEGER NOT NULL DEFAULT 0, \
                     max_tentativas INTEGER NOT NULL DEFAULT 5, \
                     fencing_token INTEGER NOT NULL DEFAULT 0, \
                     estado TEXT NOT NULL DEFAULT 'aguardando', \
                     ultimo_disparo_em INTEGER, \
                     criado_em INTEGER NOT NULL, \
                     atualizado_em INTEGER NOT NULL, \
                     cancelado_em INTEGER \
                 ); \
                 PRAGMA foreign_keys = ON;",
            )
            .await?;
        let _ = sqlx::Connection::close(setup_conn).await;
    }

    sqlx::query(
        "INSERT INTO agenda_esperas_limite (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, criado_em, atualizado_em) \
         VALUES ('esplim_r2_0001', 'ana', 'sess-r2-1', 'anthropic', 'c1', 'padrao', 'limitado_5h', ?1, ?2, ?3, ?3)",
    )
    .bind(T0 + 600)
    .bind(T0 + 720)
    .bind(T0)
    .execute(&pool)
    .await?;

    // 1A. Segura trava de escrita enquanto cancela `migrar_c6_v14_para_v15` por timeout no meio do `BEGIN IMMEDIATE`
    //     (após `PRAGMA foreign_keys = OFF` na conexão desacoplada).
    let mut lock_conn = pool.acquire().await?.detach();
    lock_conn.execute("BEGIN IMMEDIATE").await?;

    let res_timeout =
        tokio::time::timeout(Duration::from_millis(80), migrar_c6_v14_para_v15(&pool)).await;
    assert!(
        res_timeout.is_err(),
        "migração deve ficar aguardando o lock de escrita e ser cancelada/dropada pelo timeout"
    );

    lock_conn.execute("ROLLBACK").await?;
    let _ = sqlx::Connection::close(lock_conn).await;

    // 1B. NENHUMA conexão devolvida/disponível no pool pode ter `PRAGMA foreign_keys = 0`!
    //     Segura todas as 3 conexões do pool simultaneamente para inspecionar cada uma delas.
    let mut c1 = pool.acquire().await?;
    let mut c2 = pool.acquire().await?;
    let mut c3 = pool.acquire().await?;
    for conn in [&mut c1, &mut c2, &mut c3] {
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&mut **conn)
            .await?;
        assert_eq!(
            fk, 1,
            "pool não pode vazar conexão com PRAGMA foreign_keys = 0 após cancelamento"
        );
    }
    drop((c1, c2, c3));

    // 1C. Corrida paralela (`tokio::spawn`, provando que `migrar_c6_v14_para_v15` e `inicializar_esquemas` são `Send`):
    //     duas migrações concorrentes -> exatamente 1 reconstrói, a 2ª recheca dentro do BEGIN IMMEDIATE (zero TOCTOU).
    let p1 = pool.clone();
    let p2 = pool.clone();
    let (h1, h2) = tokio::join!(
        tokio::spawn(async move { migrar_c6_v14_para_v15(&p1).await }),
        tokio::spawn(async move { migrar_c6_v14_para_v15(&p2).await }),
    );
    let r1 = h1??;
    let r2 = h2??;
    let total_reconstrucoes =
        usize::from(r1.esperas_limite_reconstruida) + usize::from(r2.esperas_limite_reconstruida);
    assert_eq!(
        total_reconstrucoes, 1,
        "rechecagem dentro do BEGIN IMMEDIATE deve garantir exatamente 1 reconstrução"
    );

    // Prova `inicializar_esquemas` também é `Send` sob `tokio::spawn`.
    let eventos = abrir_pool_sqlite_c6(&dir.path().join("r2_ev.db"), 2).await?;
    let repo = RepositorioC6::novo(pool.clone(), eventos);
    let repo_spawn = repo.clone();
    tokio::spawn(async move { repo_spawn.inicializar_esquemas().await }).await??;

    // 1D. Prova que `.after_release` descarta conexão devolvida com transação aberta.
    {
        let mut c_suja = pool.acquire().await?;
        c_suja.execute("BEGIN IMMEDIATE").await?;
        // Devolve `c_suja` ao pool sem COMMIT/ROLLBACK; `.after_release` deve descartá-la.
    }
    let fk_apos: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool)
        .await?;
    assert_eq!(fk_apos, 1);
    verificar_integridade_sqlite(&pool).await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado_2_politica_somente_admins_com_membro_residual() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "bruno",
        "usuario",
        "completo",
        Some("bruno"),
        Some(1001),
    )
    .await?;
    inserir_area(pool, "restrita", "admin").await?;
    inserir_membro_area(pool, "restrita", "bruno", "operador").await?;

    // Cria item enquanto área ainda permite lista; depois endurece `politica_acesso = 'somente_admins'`
    // mantendo a linha residual de `bruno` em `areas_membros`.
    let item_bruno = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina(
            "bruno",
            "ronda-restrita",
            Some("restrita"),
        ))
        .await?;
    let item_admin = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("admin", "ronda-admin", Some("restrita")))
        .await?;

    sqlx::query("UPDATE areas SET politica_acesso = 'somente_admins' WHERE id = 'restrita'")
        .execute(pool)
        .await?;

    // 1) `listar_itens_elegiveis` deve excluir `bruno` e manter `admin`.
    let elegiveis = amb.repo.listar_itens_elegiveis(T0 + 120, 50).await?;
    assert!(
        !elegiveis.iter().any(|i| i.id == item_bruno.id),
        "usuário comum não pode ser elegível em área somente_admins mesmo com linha residual em areas_membros"
    );
    assert!(elegiveis.iter().any(|i| i.id == item_admin.id));

    // 2) `adquirir_disparo_a6` recusa `bruno` com 403 `area.somente_admins`.
    let slot = ChaveDisparo::cron((T0 / 60) + 1)?;
    let err_disp = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item_bruno.id,
                detentor_id: "w-r2",
                chave_disparo: &slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 120,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await;
    assert!(err_disp.is_err());
    if let Err(e) = err_disp {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "area.somente_admins");
    }

    // 3) `reativar_conta_agenda` não reativa item de `bruno` em área `somente_admins`.
    let _ = amb.repo.suspender_conta_agenda("bruno", T0 + 130).await?;
    let reat = amb
        .repo
        .reativar_conta_agenda("bruno", T0 + 200, T0 + 140)
        .await?;
    assert_eq!(reat, 0);

    // 4) `desarquivar_area_agenda` reativa item de `admin`, mas NÃO o de `bruno`.
    sqlx::query(
        "UPDATE agenda_itens SET suspensa_por = 'area_arquivada' WHERE area_id = 'restrita'",
    )
    .execute(pool)
    .await?;
    let desarq = amb
        .repo
        .desarquivar_area_agenda("restrita", T0 + 300, T0 + 150)
        .await?;
    assert_eq!(desarq, 1);
    let b_pos = amb
        .repo
        .obter_item(&item_bruno.id)
        .await?
        .ok_or("item_bruno ausente")?;
    assert_eq!(b_pos.suspensa_por, MotivoSuspensaoItem::AreaArquivada);
    let a_pos = amb
        .repo
        .obter_item(&item_admin.id)
        .await?
        .ok_or("item_admin ausente")?;
    assert_eq!(a_pos.suspensa_por, MotivoSuspensaoItem::Nenhum);
    Ok(())
}

#[tokio::test]
async fn r2_achado_3_conta_suspensa_area_cron_expr_teto_60_e_dono_motor_com_lease() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "bruno",
        "usuario",
        "completo",
        Some("bruno"),
        Some(1001),
    )
    .await?;
    inserir_conta(
        pool,
        "leitor",
        "usuario",
        "completo",
        Some("leitor"),
        Some(1002),
    )
    .await?;
    inserir_conta(
        pool,
        "estranho",
        "usuario",
        "completo",
        Some("estranho"),
        Some(1003),
    )
    .await?;
    inserir_area(pool, "ops", "admin").await?;
    inserir_area(pool, "arq", "admin").await?;
    inserir_membro_area(pool, "ops", "bruno", "operador").await?;
    inserir_membro_area(pool, "ops", "leitor", "somente_leitura").await?;
    sqlx::query("UPDATE areas SET arquivada = 1, arquivada_em = ?1 WHERE id = 'arq'")
        .bind(T0)
        .execute(pool)
        .await?;

    // 1) Área arquivada, `somente_leitura` e não-membro recusados em criar_ou_atualizar_item e sincronizar_app_timers
    assert!(
        amb.repo
            .criar_ou_atualizar_item(&novo_item_rotina("admin", "em-arq", Some("arq")))
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .criar_ou_atualizar_item(&novo_item_rotina("leitor", "em-ops", Some("ops")))
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .criar_ou_atualizar_item(&novo_item_rotina("estranho", "em-ops", Some("ops")))
            .await
            .is_err()
    );
    let timer_spec = vec![SpecAppTimerC6 {
        slug: "t1".to_owned(),
        nome: "Timer 1".to_owned(),
        descricao: "Desc".to_owned(),
        quando: QuandoAgenda::IntervaloMin { minutos: 10 },
        fuso: "UTC".to_owned(),
        teto_min: Some(10),
        recuperar_perdida: false,
        proxima_em: Some(T0 + 600),
    }];
    assert!(
        amb.repo
            .sincronizar_app_timers("leitor", "app1", Some("ops"), &timer_spec, T0)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .sincronizar_app_timers("admin", "app1", Some("arq"), &timer_spec, T0)
            .await
            .is_err()
    );

    // 2) Conta suspensa recusada nas 3 mutações
    let item_ok = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("bruno", "rot-b", Some("ops")))
        .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'bruno'",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    assert!(
        amb.repo
            .criar_ou_atualizar_item(&novo_item_rotina("bruno", "rot-b2", Some("ops")))
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .atualizar_item_com_etag(
                &item_ok.id,
                &item_ok.etag,
                &PatchItemAgendaC6 {
                    nome: Some("Novo".to_owned()),
                    agora_s: T0 + 1,
                    ..PatchItemAgendaC6::default()
                },
            )
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .sincronizar_app_timers("bruno", "appb", Some("ops"), &timer_spec, T0 + 1)
            .await
            .is_err()
    );

    // Reativa bruno para testar cron_expr, teto 60 e troca de dono_motor com lease ativo
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await?;

    // 3) `atualizar_item_com_etag` recusa `cron_expr` arbitrário e aceita válido
    assert!(
        amb.repo
            .atualizar_item_com_etag(
                &item_ok.id,
                &item_ok.etag,
                &PatchItemAgendaC6 {
                    cron_expr: Some("nao-e-um-cron".to_owned()),
                    agora_s: T0 + 2,
                    ..PatchItemAgendaC6::default()
                },
            )
            .await
            .is_err()
    );
    let patch_ok = amb
        .repo
        .atualizar_item_com_etag(
            &item_ok.id,
            &item_ok.etag,
            &PatchItemAgendaC6 {
                cron_expr: Some("*/10 * * * *".to_owned()),
                agora_s: T0 + 3,
                ..PatchItemAgendaC6::default()
            },
        )
        .await?;
    assert_eq!(patch_ok.cron_expr, "*/10 * * * *");

    // 4) Troca de `dono_motor` via `criar_ou_atualizar_item` com lease ativo retorna `409`
    let chave_slot = ChaveDisparo::cron((T0 / 60) + 1)?;
    let _ = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item_ok.id,
                detentor_id: "w-lock",
                chave_disparo: &chave_slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 10,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    let mut troca_dono = novo_item_rotina("bruno", "rot-b", Some("ops"));
    troca_dono.dono_motor = DonoMotor::Pausado;
    let err_dono = amb.repo.criar_ou_atualizar_item(&troca_dono).await;
    assert!(err_dono.is_err());
    if let Err(e) = err_dono {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "agenda.item_em_execucao");
    }

    // 5) Teto `60` de agendados ativos não pode ser burlado por `ligada = false -> true`
    for i in 1..=60 {
        let mut ag = novo_item_rotina("admin", &format!("ag-{i:02}"), None);
        ag.tipo = FonteAgenda::Agendado;
        ag.quando = QuandoAgenda::Pontual {
            quando_epoch_s: T0 + 3600 + i64::from(i),
        };
        ag.arquivo_md_rel = None;
        ag.arquivo_md_sha256 = None;
        let _ = amb.repo.criar_ou_atualizar_item(&ag).await?;
    }
    let mut ag_61 = novo_item_rotina("admin", "ag-61", None);
    ag_61.tipo = FonteAgenda::Agendado;
    ag_61.ligada = false;
    ag_61.quando = QuandoAgenda::Pontual {
        quando_epoch_s: T0 + 5000,
    };
    ag_61.arquivo_md_rel = None;
    ag_61.arquivo_md_sha256 = None;
    let item_61 = amb.repo.criar_ou_atualizar_item(&ag_61).await?;

    // Tentar ligar o 61º via upsert OU via patch ETag deve falhar com 429!
    ag_61.ligada = true;
    let err_upsert_61 = amb.repo.criar_ou_atualizar_item(&ag_61).await;
    assert!(err_upsert_61.is_err());
    if let Err(e) = err_upsert_61 {
        assert_eq!(e.status_http, 429);
        assert_eq!(e.codigo, "agendado.limite_por_pessoa");
    }
    let err_patch_61 = amb
        .repo
        .atualizar_item_com_etag(
            &item_61.id,
            &item_61.etag,
            &PatchItemAgendaC6 {
                ligada: Some(true),
                agora_s: T0 + 20,
                ..PatchItemAgendaC6::default()
            },
        )
        .await;
    assert!(err_patch_61.is_err());
    if let Err(e) = err_patch_61 {
        assert_eq!(e.status_http, 429);
    }
    Ok(())
}

#[tokio::test]
async fn r2_achado_4_bypass_a7_pos_revogacao_no_e_item_id_em_despertar() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "ops", "leo").await?;
    inserir_no_so(pool, "no_pc1", "leo", "leo", 1000).await?;
    inserir_no_so(pool, "no_pc2", "leo", "leo", 1000).await?;

    let mut ent1 = novo_item_rotina("leo", "rot-no1", Some("ops"));
    ent1.no_id = Some("no_pc1".to_owned());
    let item1 = amb.repo.criar_ou_atualizar_item(&ent1).await?;

    assert!(
        amb.repo
            .listar_itens_elegiveis(T0 + 120, 50)
            .await?
            .iter()
            .any(|i| i.id == item1.id)
    );

    // Revoga `no_pc1` -> item1 deixa de ser elegível e disparo é bloqueado com 403 `no.isolamento_usuario_so`.
    sqlx::query("UPDATE nos_usuarios_so SET revogado_em = ?1 WHERE no_id = 'no_pc1'")
        .bind(T0 + 10)
        .execute(pool)
        .await?;
    assert!(
        !amb.repo
            .listar_itens_elegiveis(T0 + 120, 50)
            .await?
            .iter()
            .any(|i| i.id == item1.id),
        "nó revogado não pode manter item elegível em listar_itens_elegiveis"
    );
    let slot = ChaveDisparo::cron((T0 / 60) + 1)?;
    let err_a7 = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item1.id,
                detentor_id: "w-a7",
                chave_disparo: &slot,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 120,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await;
    assert!(err_a7.is_err());
    if let Err(e) = err_a7 {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "no.isolamento_usuario_so");
    }

    // Espera de nó vinculada a `item_id`: se item/área ficar inelegível antes da reconexão, não acorda!
    let mut ent2 = novo_item_rotina("leo", "rot-no2", Some("ops"));
    ent2.no_id = Some("no_pc2".to_owned());
    let item2 = amb.repo.criar_ou_atualizar_item(&ent2).await?;
    let sol = SolicitacaoEsperaNo {
        conversa_id: None,
        item_id: Some(item2.id.clone()),
        no_id: "no_pc2".to_owned(),
        motivo: "Aguardando PC2".to_owned(),
        prazo_horas: Some(12),
    };
    let _ = amb
        .repo
        .registrar_espera_no("leo", false, &sol, T0 + 20, &redator)
        .await?;

    // Desliga `item2` -> `despertar_esperas_no_reconexao` deve revalidar `item_id` e NÃO acordar!
    sqlx::query("UPDATE agenda_itens SET ligada = 0 WHERE id = ?1")
        .bind(&item2.id)
        .execute(pool)
        .await?;
    let acordadas = amb
        .repo
        .despertar_esperas_no_reconexao("no_pc2", "leo", T0 + 50)
        .await?;
    assert!(
        acordadas.is_empty(),
        "espera de nó ligada a item desligado/inelegível não pode ser acordada"
    );
    Ok(())
}

#[tokio::test]
async fn r2_achado_5_script_sem_linha_bloqueia_126_e_anti_replay_desafio_n3() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = chave_hmac_teste();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;

    // 1) Item `FonteAgenda::Script` SEM linha em `agenda_scripts` deve bloquear fail-closed com 126!
    let mut sc_vazio = novo_item_rotina("admin", "script-orfao", None);
    sc_vazio.tipo = FonteAgenda::Script;
    sc_vazio.arquivo_md_rel = None;
    sc_vazio.arquivo_md_sha256 = None;
    let item_orfao = amb.repo.criar_ou_atualizar_item(&sc_vazio).await?;

    let k1 = ChaveDisparo::cron((T0 / 60) + 1)?;
    let res_orfao = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item_orfao.id,
                detentor_id: "w-sec",
                chave_disparo: &k1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 10,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: Some(&chave),
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        res_orfao,
        ResultadoDisparoA6::BloqueadoSemAprovacao {
            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
            ..
        }
    ));
    let lease_orfao = amb
        .repo
        .obter_lease(&item_orfao.id)
        .await?
        .ok_or("lease deveria existir")?;
    assert!(!lease_orfao.ativo);

    // 2) Vinculação estrita `acao_codigo` + `acao_hash_sha256 == hash_exec_sha256` e uso único (anti-replay)
    let prop1 = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item_orfao.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["true".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 20,
        )
        .await?;

    // Desafio com `acao_codigo` de outra operação -> recusado!
    let d_acao_errada = "desafio_n3_errado_0123456789abcdef01";
    sqlx::query(
        "INSERT INTO auth_desafios ( \
            id, tipo, pessoa, acao_codigo, acao_hash_sha256, estado, criado_em, expira_em, consumido_em \
         ) VALUES (?1, 'admin_nivel3', 'admin', 'conta.excluir', ?2, 'consumido', ?3, ?4, ?3)",
    )
    .bind(d_acao_errada)
    .bind(&prop1.hash_exec_sha256)
    .bind(T0 + 21)
    .bind(T0 + 81)
    .execute(pool)
    .await?;
    assert!(
        amb.repo
            .aprovar_script_nivel3(
                &item_orfao.id,
                "admin",
                d_acao_errada,
                &chave,
                T0 + 22,
                &redator
            )
            .await
            .is_err()
    );

    // Desafio com `acao_hash_sha256` de outro script -> recusado!
    let d_hash_errado = "desafio_n3_hash_err_0123456789abcdef";
    inserir_desafio_n3(
        pool,
        d_hash_errado,
        "admin",
        &sha256_hex(b"outro-script"),
        T0 + 23,
    )
    .await?;
    assert!(
        amb.repo
            .aprovar_script_nivel3(
                &item_orfao.id,
                "admin",
                d_hash_errado,
                &chave,
                T0 + 24,
                &redator
            )
            .await
            .is_err()
    );

    // Desafio válido aprova 1 vez; replay no mesmo script ou após revogação falha!
    let d_valido = "desafio_n3_valido_0123456789abcdef01";
    inserir_desafio_n3(pool, d_valido, "admin", &prop1.hash_exec_sha256, T0 + 25).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&item_orfao.id, "admin", d_valido, &chave, T0 + 26, &redator)
        .await?;

    let err_replay = amb
        .repo
        .aprovar_script_nivel3(&item_orfao.id, "admin", d_valido, &chave, T0 + 27, &redator)
        .await;
    assert!(err_replay.is_err());
    if let Err(e) = err_replay {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "script.desafio_n3_ja_utilizado");
    }

    // Revogação queima o desafio anterior, impedindo replay pós-revogação!
    amb.repo
        .revogar_script(&item_orfao.id, "admin", T0 + 28, &redator)
        .await?;
    assert!(
        amb.repo
            .aprovar_script_nivel3(&item_orfao.id, "admin", d_valido, &chave, T0 + 29, &redator)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn r2_achado_6_so_apps_conta_suspensa_e_rate_limit_60h_sem_segmentacao() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;
    inserir_conta(pool, "conv", "usuario", "so_apps", None, None).await?;

    // 1) `so_apps` recusa emissão de `origem_tipo = 'rotina'`
    let err_rot_so_apps = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "conv".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-x".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "k-rot-conv".to_owned(),
                titulo: "Rotina".to_owned(),
                detalhe: "Nao deve entrar".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: None,
                agora_s: T0,
            },
            &redator,
        )
        .await;
    assert!(err_rot_so_apps.is_err());
    if let Err(e) = err_rot_so_apps {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "acesso.somente_apps");
    }

    // Aviso legado de `rotina` antes de rebaixamento: invisível a `so_apps` (404 sem oráculo em obter e marcar_lido!)
    sqlx::query(
        "INSERT INTO avisos_central ( \
            id, ref_push, destinatario, origem_tipo, origem_id, categoria_push, gravidade, \
            chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, ocorrencias, criado_em, atualizado_em \
         ) VALUES ( \
            'aviso_legado_1', 'ref_legado_0123456789abcdef0123456789', 'conv', 'rotina', 'r1', \
            'aviso', 'info', '', 'Legado', 'Detalhe', '', '[]', 1, ?1, ?1 \
         )",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    let err_ref = amb
        .repo
        .obter_aviso_por_ref("conv", "ref_legado_0123456789abcdef0123456789")
        .await;
    assert!(err_ref.is_err());
    if let Err(e) = err_ref {
        assert_eq!(e.status_http, 404);
    }
    assert!(
        amb.repo
            .marcar_aviso_lido("conv", "aviso_legado_1", T0 + 1)
            .await
            .is_err()
    );
    // Mesmo passando `so_apps = false`, `listar_avisos_por_ti` respeita DB `escopo_acesso = 'so_apps'`.
    let lista_conv = amb
        .repo
        .listar_avisos_por_ti("conv", false, FiltroAvisosPorTi::Todos, None, 20)
        .await?;
    assert!(lista_conv.itens.is_empty());

    // 2) Conta suspensa é bloqueada em avisos, limites e cancelar_espera_limite (`403 conta.inativa`)
    let av_ana = match amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "ana".to_owned(),
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: "sys".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "ana-ok".to_owned(),
                titulo: "Antes suspensao".to_owned(),
                detalhe: "Ok".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: None,
                agora_s: T0 + 2,
            },
            &redator,
        )
        .await?
    {
        ResultadoEmissaoAvisoC6::Aceito { aviso, .. } => aviso,
        outro => return Err(format!("esperado Aceito ana, veio {outro:?}").into()),
    };
    let esp_ana = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "ana".to_owned(),
            sessao_id: Some("sess-ana-susp".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 3600,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0 + 3,
        })
        .await?;

    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'ana'",
    )
    .bind(T0 + 4)
    .execute(pool)
    .await?;
    assert!(
        amb.repo
            .obter_aviso_por_ref("ana", &av_ana.ref_push)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .listar_avisos_por_ti("ana", false, FiltroAvisosPorTi::Todos, None, 10)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .marcar_aviso_lido("ana", &av_ana.id, T0 + 5)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .marcar_avisos_lidos_lote("ana", None, T0 + 5)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .consultar_limites_agentes("ana", false, None, None, T0 + 5)
            .await
            .is_err()
    );
    assert!(
        amb.repo
            .cancelar_espera_limite(&esp_ana.id, "ana", T0 + 5)
            .await
            .is_err()
    );

    // Reativa `ana` para testar rate-limit `60/h` sem segmentação por destinatario/origem_tipo
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'ana'",
    )
    .execute(pool)
    .await?;

    // 3) 30 avisos para `leo` (`app`) + 30 para `ana` (`sistema`) pela MESMA `origem_id = "app-burst"` = 60/h;
    //    o 61º (`leo`, `seguranca`) DEVE retornar `429 Limitado`!
    for i in 0..60 {
        let (dest, orig_tipo) = if i < 30 {
            ("leo", "app")
        } else {
            ("ana", "sistema")
        };
        let r = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: dest.to_owned(),
                    area_id: None,
                    origem_tipo: orig_tipo.to_owned(),
                    origem_id: "app-burst".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("burst-{i}"),
                    titulo: format!("Msg {i}"),
                    detalhe: "Ok".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: Some(OrigemTaxaAviso::AppHospedado),
                    agora_s: T0 + 100 + i,
                },
                &redator,
            )
            .await?;
        assert!(matches!(r, ResultadoEmissaoAvisoC6::Aceito { .. }));
    }
    let r61 = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "seguranca".to_owned(),
                origem_id: "app-burst".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "burst-61".to_owned(),
                titulo: "Excedente 61".to_owned(),
                detalhe: "Deve bloquear".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: Some(OrigemTaxaAviso::AppHospedado),
                agora_s: T0 + 165,
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        r61,
        ResultadoEmissaoAvisoC6::Limitado {
            status_http: 429,
            aviso_supressao_emitido: true,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn r2_achados_7_8_9_idor_esperas_cota_dupla_100_e_silencio_fuso_outbox_429() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;
    inserir_no_so(pool, "no_ana", "ana", "ana", 1001).await?;
    // Sobre o esquema oficial os gatilhos pós-C10 (`trg_cotas_conta_registrada_*`) exigem a conta em
    // `agentes_contas` (forma da 050: `provedor` no catálogo e `conta_id` com 8+ caracteres).
    let (prov, c_dupla, c_comp) = if sobre_esquema_oficial() {
        inserir_agente_conta_oficial(pool, "conta-dupla", "leo").await?;
        inserir_agente_conta_oficial(pool, "conta-compartilhada", "leo").await?;
        ("claude", "conta-dupla", "conta-compartilhada")
    } else {
        ("anthropic", "c-dupla", "c-compartilhado-id")
    };

    let item_leo = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("leo", "item-privado-leo", None))
        .await?;

    // Achado #7: IDOR/DoS com `item_id` alheio recusado em `registrar_espera_limite` e `registrar_espera_no`
    let err_lim_idor = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "ana".to_owned(),
            sessao_id: None,
            item_id: Some(item_leo.id.clone()),
            provedor: prov.to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 600,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0,
        })
        .await;
    assert!(err_lim_idor.is_err());
    if let Err(e) = err_lim_idor {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "espera_limite.item_alheio");
    }

    let err_no_idor = amb
        .repo
        .registrar_espera_no(
            "ana",
            false,
            &SolicitacaoEsperaNo {
                conversa_id: None,
                item_id: Some(item_leo.id.clone()),
                no_id: "no_ana".to_owned(),
                motivo: "Tentativa IDOR".to_owned(),
                prazo_horas: Some(12),
            },
            T0,
            &redator,
        )
        .await;
    assert!(err_no_idor.is_err());
    if let Err(e) = err_no_idor {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "espera_no.item_alheio");
    }

    // Achado #8A: Cota com 5h + semanal em 100% recuperando semanal -> 5h não trava em `limitado_semanal`!
    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: prov.to_owned(),
            conta_id: c_dupla.to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Leo".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::Limitado5h {
                volta_em: Some(T0 + 3600),
            },
            agora_s: T0 + 1,
        })
        .await?;
    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: prov.to_owned(),
            conta_id: c_dupla.to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Leo".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LimitadoSemanal {
                volta_em: Some(T0 + 86_400),
            },
            agora_s: T0 + 2,
        })
        .await?;
    let apos_sem = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: prov.to_owned(),
            conta_id: c_dupla.to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Leo".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: true,
                uso_pct: 20.0,
                volta_em: None,
            },
            agora_s: T0 + 10,
        })
        .await?;
    assert_eq!(apos_sem.estado_grupo, "limitado_5h");

    let apos_5h = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: prov.to_owned(),
            conta_id: c_dupla.to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Leo".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::LeituraUso {
                janela_semanal: false,
                uso_pct: 10.0,
                volta_em: None,
            },
            agora_s: T0 + 20,
        })
        .await?;
    assert_eq!(
        apos_5h.estado_grupo, "livre",
        "recuperar semanal e depois 5h deve destravar para livre"
    );

    // Achado #8B: Antecipação em escopo pessoal filtra `pessoa = dono_pessoa` (não toca espera de `ana`)
    let esp_ana = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "ana".to_owned(),
            sessao_id: Some("sess-ana-iso".to_owned()),
            item_id: None,
            provedor: prov.to_owned(),
            conta_id: c_comp.to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 5000,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0 + 30,
        })
        .await?;
    let _ = amb
        .repo
        .registrar_evento_cota(&AtualizacaoCotaGrupoC6 {
            escopo_conta: "pessoal".to_owned(),
            dono_pessoa: Some("leo".to_owned()),
            provedor: prov.to_owned(),
            conta_id: c_comp.to_owned(),
            grupo_cota: "padrao".to_owned(),
            apelido_conta: "Leo".to_owned(),
            estado_conta: "ativa".to_owned(),
            evento: TipoEventoCotaC6::Limitado5h {
                volta_em: Some(T0 + 1000),
            },
            agora_s: T0 + 35,
        })
        .await?;
    let volta_ana: i64 =
        sqlx::query_scalar("SELECT volta_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_ana.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(
        volta_ana,
        T0 + 5000,
        "atualização de cota pessoal de leo não pode alterar espera de ana"
    );

    // Achado #9A: Janela de silêncio aplica `fuso_iana` (`America/Sao_Paulo`, UTC-3)
    // Silêncio configurado de 22:00 (1320) até 07:00 (420) BRT.
    sqlx::query(
        "INSERT INTO push_preferencias (pessoa, duvida, permissao, aviso, entrega, silencio_inicio_min, silencio_fim_min, fuso_iana, atualizado_em) \
         VALUES ('leo', 1, 1, 1, 1, 1320, 420, 'America/Sao_Paulo', ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;

    // 2026-12-03T08:00:00Z == 05:00 BRT (dentro do silêncio 22:00..07:00 BRT, embora fora em UTC!)
    let ts_05h_brt: i64 = 1_796_284_800;
    let r_sil = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: "fuso".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "fuso-05-brt".to_owned(),
                titulo: "Madrugada BRT".to_owned(),
                detalhe: "05:00 BRT deve silenciar".to_owned(),
                rota_destino: None,
                silencioso: false,
                origem_taxa: None,
                agora_s: ts_05h_brt,
            },
            &redator,
        )
        .await?;
    match r_sil {
        ResultadoEmissaoAvisoC6::Aceito {
            push_neutro,
            push_suprimido_silencio,
            ..
        } => {
            assert!(push_suprimido_silencio, "05:00 BRT deve estar em silêncio");
            assert!(push_neutro.is_none());
        }
        outro => return Err(format!("esperado Aceito silenciado BRT, veio {outro:?}").into()),
    }

    // 2026-12-03T11:00:00Z == 08:00 BRT (fora do silêncio 22:00..07:00 BRT)
    let ts_08h_brt: i64 = 1_796_295_600;
    let r_fora = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: "fuso".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "fuso-08-brt".to_owned(),
                titulo: "Manha BRT".to_owned(),
                detalhe: "08:00 BRT fora do silêncio".to_owned(),
                rota_destino: None,
                silencioso: false,
                origem_taxa: None,
                agora_s: ts_08h_brt,
            },
            &redator,
        )
        .await?;
    match r_fora {
        ResultadoEmissaoAvisoC6::Aceito {
            push_neutro,
            push_suprimido_silencio,
            ..
        } => {
            assert!(!push_suprimido_silencio, "08:00 BRT está fora do silêncio");
            assert!(push_neutro.is_some());
        }
        outro => return Err(format!("esperado Aceito fora silêncio BRT, veio {outro:?}").into()),
    }

    // Achado #9B: Supressão `429` grava `aviso.criado` no `eventos_outbox`
    for i in 0..4 {
        let _ = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "ana".to_owned(),
                    area_id: None,
                    origem_tipo: "rotina".to_owned(),
                    origem_id: "rot-429-outbox".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("outbox-429-{i}"),
                    titulo: format!("Rajada {i}"),
                    detalhe: "Teste".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                    agora_s: T0 + 600 + i,
                },
                &redator,
            )
            .await?;
    }
    let sup_outbox: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox \
          WHERE pessoa = 'ana' AND nome = 'aviso.criado' \
            AND envelope_json LIKE '%temporariamente suprimidos%'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(
        sup_outbox, 1,
        "supressão 429 deve emitir aviso.criado no eventos_outbox"
    );
    Ok(())
}

// =============================================================================
// Regressões R3 da Auditoria Adversarial (3 Achados Cirúrgicos)
// =============================================================================

#[tokio::test]
async fn r3_achado_1_tx_imediata_raii_pool_externo_sem_after_release_poll_step_e_abort() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c6_esquema_oficial.rs.
        return Ok(());
    }
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    use std::task::{Context, Waker};
    use std::time::Duration;

    let dir = tempdir()?;
    let opcoes_nucleo = SqliteConnectOptions::new()
        .filename(dir.path().join("r3_externo_nucleo.db"))
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    // Pool externo propositalmente SEM `.after_release` e com `max_connections = 1`
    let pool_externo = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opcoes_nucleo)
        .await?;

    let opcoes_ev = SqliteConnectOptions::new()
        .filename(dir.path().join("r3_externo_eventos.db"))
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool_ev_externo = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opcoes_ev)
        .await?;

    let repo = RepositorioC6::novo(pool_externo.clone(), pool_ev_externo);
    repo.inicializar_esquemas().await?;
    inserir_conta(
        &pool_externo,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    let redator = RedatorSegredos::novo();

    // 1A. Poll-stepping determinístico: avança o future de `emitir_aviso` (que usa `tx_imediata!`)
    //     passo a passo e descarta no meio do `begin_with("BEGIN IMMEDIATE")` / corpo da tx.
    for passo_limite in 1..=6usize {
        let req_step = NovoAvisoC6 {
            destinatario: "leo".to_owned(),
            area_id: None,
            origem_tipo: "sistema".to_owned(),
            origem_id: "r3-step".to_owned(),
            categoria_push: "aviso".to_owned(),
            gravidade: GravidadeAviso::Info,
            chave_dedupe: format!("r3-poll-step-{passo_limite}"),
            titulo: format!("Step {passo_limite}"),
            detalhe: "Cancelamento mid-poll".to_owned(),
            rota_destino: None,
            silencioso: true,
            origem_taxa: None,
            agora_s: T0 + i64::try_from(passo_limite).unwrap_or(1),
        };
        let mut fut = Box::pin(repo.emitir_aviso(&req_step, &redator));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for _ in 0..passo_limite {
            if fut.as_mut().poll(&mut cx).is_ready() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        drop(fut);
        // Dá tempo ao `take_and_close()` fechar a conexão descartada e liberar a permissão do pool=1.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // A operação seguinte no mesmo `pool=1` externo DEVE passar com zero `database is locked`!
        let _ = repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "leo".to_owned(),
                    area_id: None,
                    origem_tipo: "sistema".to_owned(),
                    origem_id: "r3-step-ok".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("r3-poll-ok-{passo_limite}"),
                    titulo: format!("OK pós step {passo_limite}"),
                    detalhe: "Conexão limpa".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: None,
                    agora_s: T0 + 100 + i64::try_from(passo_limite).unwrap_or(1),
                },
                &redator,
            )
            .await?;
    }

    // 1B. Rajada de 40 `tokio::spawn` + `abort()` no mesmo `pool=1` externo sem `.after_release`.
    for rodada in 0..40i64 {
        let repo_abort = repo.clone();
        let handle = tokio::spawn(async move {
            let red = RedatorSegredos::novo();
            let _ = repo_abort
                .emitir_aviso(
                    &NovoAvisoC6 {
                        destinatario: "leo".to_owned(),
                        area_id: None,
                        origem_tipo: "sistema".to_owned(),
                        origem_id: "r3-abort".to_owned(),
                        categoria_push: "aviso".to_owned(),
                        gravidade: GravidadeAviso::Info,
                        chave_dedupe: format!("r3-abort-{rodada}"),
                        titulo: format!("Abort {rodada}"),
                        detalhe: "Cancelamento concorrente".to_owned(),
                        rota_destino: None,
                        silencioso: true,
                        origem_taxa: None,
                        agora_s: T0 + 200 + rodada,
                    },
                    &red,
                )
                .await;
        });
        tokio::time::sleep(Duration::from_micros(
            100 + u64::try_from(rodada % 5).unwrap_or(0) * 150,
        ))
        .await;
        handle.abort();
        let _ = handle.await;

        // Confirma que a operação real imediatamente após cada `abort()` passa sem falhar!
        let _ = repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "leo".to_owned(),
                    area_id: None,
                    origem_tipo: "sistema".to_owned(),
                    origem_id: "r3-after-abort".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("r3-after-abort-{rodada}"),
                    titulo: format!("Pós abort {rodada}"),
                    detalhe: "Sem vazamento de transação".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: None,
                    agora_s: T0 + 400 + rodada,
                },
                &redator,
            )
            .await?;
    }

    // Confirma que a única conexão do pool externo está fora de transação e banco íntegro.
    let conn_final = pool_externo.acquire().await?;
    assert!(
        !sqlx::Connection::is_in_transaction(&*conn_final),
        "conexão no pool externo não pode ficar com transação aberta"
    );
    drop(conn_final);
    repo.verificar_integridade().await?;
    Ok(())
}

#[tokio::test]
async fn r3_achado_2_bloqueio_chave_dedupe_supressao_e_rate_limit_intacto() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;

    // Qualquer variação de prefixo reservado `supressao:` (trim/case) é recusada com 400.
    for chave_ruim in [
        "supressao:bypass-1",
        "  SUPRESSAO:maiuscula  ",
        "Supressao:origem:rot-1",
    ] {
        let err = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "leo".to_owned(),
                    area_id: None,
                    origem_tipo: "rotina".to_owned(),
                    origem_id: "rot-bypass".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: chave_ruim.to_owned(),
                    titulo: "Tentativa bypass".to_owned(),
                    detalhe: "Não pode burlar taxa".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                    agora_s: T0 + 10,
                },
                &redator,
            )
            .await;
        assert!(err.is_err(), "chave reservada `{chave_ruim}` deve falhar");
        if let Err(e) = err {
            assert_eq!(e.status_http, 400);
            assert_eq!(e.codigo, "aviso.chave_dedupe_reservada");
        }
    }

    // Limite `10/h` rajada `3` permanece intacto: 3 aceitos, 4º limitado com 429!
    for i in 0..3i64 {
        let r = amb
            .repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "leo".to_owned(),
                    area_id: None,
                    origem_tipo: "rotina".to_owned(),
                    origem_id: "rot-rajada-r3".to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade: GravidadeAviso::Info,
                    chave_dedupe: format!("rajada-legitima-{i}"),
                    titulo: format!("Aviso {i}"),
                    detalhe: "Legítimo".to_owned(),
                    rota_destino: None,
                    silencioso: true,
                    origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                    agora_s: T0 + 50 + i,
                },
                &redator,
            )
            .await?;
        assert!(matches!(r, ResultadoEmissaoAvisoC6::Aceito { .. }));
    }
    let quarto = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-rajada-r3".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "rajada-legitima-3".to_owned(),
                titulo: "Quarto da rajada".to_owned(),
                detalhe: "Deve ser barrado".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                agora_s: T0 + 53,
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        quarto,
        ResultadoEmissaoAvisoC6::Limitado {
            status_http: 429,
            ..
        }
    ));

    // Defesa em profundidade na query SQL: mesmo se existir uma linha legada não-`sistema` com
    // `chave_dedupe = 'supressao:legado'`, ela CONTINUA contando na cota `10/h` rajada `3`!
    for i in 0..3i64 {
        sqlx::query(
            "INSERT INTO avisos_central ( \
                id, ref_push, destinatario, origem_tipo, origem_id, categoria_push, gravidade, \
                chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, ocorrencias, criado_em, atualizado_em \
             ) VALUES (?1, ?2, 'leo', 'rotina', 'rot-legado-sup', 'aviso', 'info', ?3, 'Leg', 'Det', '', '[]', 1, ?4, ?4)",
        )
        .bind(format!("avleg_r3_{i:04}"))
        .bind(format!("av_ref_legado_r3_0123456789abcdef_{i:04}"))
        .bind(format!("supressao:legado-{i}"))
        .bind(T0 + 200 + i)
        .execute(pool)
        .await?;
    }
    let apos_legado = amb
        .repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "leo".to_owned(),
                area_id: None,
                origem_tipo: "rotina".to_owned(),
                origem_id: "rot-legado-sup".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "normal-4".to_owned(),
                titulo: "Após legado".to_owned(),
                detalhe: "Deve respeitar cota".to_owned(),
                rota_destino: None,
                silencioso: true,
                origem_taxa: Some(OrigemTaxaAviso::RotinaOuScript),
                agora_s: T0 + 203,
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        apos_legado,
        ResultadoEmissaoAvisoC6::Limitado {
            status_http: 429,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn r3_achado_3_sem_replay_desafio_n3_apos_salvar_proposta_script() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = ChaveAprovacao::de_bytes([0x5B; 32]);
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;

    let mut novo_script = novo_item_rotina("admin", "script-r3-replay", None);
    novo_script.tipo = FonteAgenda::Script;
    novo_script.arquivo_md_rel = None;
    novo_script.arquivo_md_sha256 = None;
    let item = amb.repo.criar_ou_atualizar_item(&novo_script).await?;

    // 1) Proposta H1 -> aprova com D1 (queima D1 imediatamente na mesma transação!)
    let prop_h1 = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/echo".to_owned(),
                args: vec!["h1".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 1,
        )
        .await?;
    let d1 = "desafio_n3_r3_h1_0123456789abcdef001";
    inserir_desafio_n3(pool, d1, "admin", &prop_h1.hash_exec_sha256, T0 + 2).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin", d1, &chave, T0 + 3, &redator)
        .await?;

    let estado_d1: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(d1)
        .fetch_one(pool)
        .await?;
    assert_eq!(
        estado_d1, "queimado",
        "aprovar_script_nivel3 deve queimar auth_desafios.estado na mesma transação"
    );

    // 2) Edita H1 -> H2 -> H1 (restaurando o mesmo hash canônico de H1)
    let prop_h2 = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/echo".to_owned(),
                args: vec!["h2".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 4,
        )
        .await?;
    assert_ne!(prop_h2.hash_exec_sha256, prop_h1.hash_exec_sha256);

    let prop_h1_volta = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/echo".to_owned(),
                args: vec!["h1".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 5,
        )
        .await?;
    assert_eq!(prop_h1_volta.hash_exec_sha256, prop_h1.hash_exec_sha256);

    // 3) Tentar reaprovar H1 com o mesmo D1 DEVE ser recusado (zero replay)!
    let err_replay = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin", d1, &chave, T0 + 6, &redator)
        .await;
    assert!(
        err_replay.is_err(),
        "replay de D1 após H1 -> H2 -> H1 deve ser bloqueado"
    );
    if let Err(e) = err_replay {
        assert_eq!(e.status_http, 403);
        assert_eq!(e.codigo, "script.aprovacao_nivel3_obrigatoria");
    }

    // 4) Defesa em profundidade: mesmo se um registro legado tiver desafio antigo ainda `consumido`,
    //    `salvar_proposta_script` queima o desafio anterior ao sobrescrever `desafio_n3_id = NULL`.
    let d2 = "desafio_n3_r3_h1_0123456789abcdef002";
    inserir_desafio_n3(pool, d2, "admin", &prop_h1.hash_exec_sha256, T0 + 7).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin", d2, &chave, T0 + 8, &redator)
        .await?;
    // O estado legado (`queimado` → `consumido`) é barrado pelo gatilho terminal da 057
    // (`trg_auth_desafios_estado_terminal_upd`): para montar o cenário, o teste tira e recoloca o
    // mesmo DDL dentro de uma transação. Fora dela o banco fica na forma oficial. O esquema
    // próprio do C6 (`inicializar_esquemas`, sem a 057) não tem esse gatilho: lá o UPDATE passa
    // direto.
    let ddl_terminal: Option<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' \
          AND name = 'trg_auth_desafios_estado_terminal_upd'",
    )
    .fetch_optional(pool)
    .await?;
    let mut tx = pool.begin().await?;
    if ddl_terminal.is_some() {
        sqlx::query("DROP TRIGGER trg_auth_desafios_estado_terminal_upd")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE auth_desafios SET estado = 'consumido' WHERE id = ?1")
        .bind(d2)
        .execute(&mut *tx)
        .await?;
    if let Some(ddl) = &ddl_terminal {
        sqlx::raw_sql(ddl).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let _ = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/echo".to_owned(),
                args: vec!["h3".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 9,
        )
        .await?;
    let estado_d2: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(d2)
        .fetch_one(pool)
        .await?;
    assert_eq!(
        estado_d2, "queimado",
        "salvar_proposta_script deve queimar desafio anterior ao limpar desafio_n3_id"
    );
    Ok(())
}

// =============================================================================
// Regressões R4 da Revisão Automática (Achados #1..#9)
// =============================================================================

#[tokio::test]
async fn r4_achado_1_importacao_e_virada_calculam_proxima_em_e_aparecem_em_elegiveis() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = ChaveAprovacao::de_bytes([0x61; 32]);
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;

    // Validação direta de `calcular_proximo_disparo_cron` com UTC e `America/Sao_Paulo` (UTC-3).
    // 2026-12-03T10:00:00Z (`1_796_292_000`) == 07:00 BRT -> "30 8 * * *" em BRT = 11:30 UTC (`1_796_297_400`).
    let base_utc: i64 = 1_796_292_000;
    let prox_brt = calcular_proximo_disparo_cron("30 8 * * *", "America/Sao_Paulo", base_utc);
    assert_eq!(prox_brt, Some(base_utc + 90 * 60));
    let prox_intervalo = calcular_proximo_disparo_cron("intervalo:15m", "UTC", base_utc);
    assert_eq!(prox_intervalo, Some(base_utc + 15 * 60));
    assert_eq!(
        calcular_proximo_disparo_cron("evento:deploy.concluido", "UTC", base_utc),
        None
    );

    let md = "---\nnome: Rotina Migrada R4\nquando: \"*/10 * * * *\"\nfuso: UTC\nagente: claude\npasta: infra\navisar: sempre\nligada: true\n---\nVerificar fila.\n";
    let lote = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: "rot-r4-1".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: None,
            slug: "rotina-r4-virada".to_owned(),
            arquivo_md_rel: "rotinas/rotina-r4-virada.md".to_owned(),
            conteudo_md: md.to_owned(),
            lote_virada: Some(0),
        }],
        scripts_crontab: vec![EntradaImportacaoScript {
            origem_chave: "scr-r4-1".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: None,
            slug: "script-r4-virada".to_owned(),
            nome: "Script R4".to_owned(),
            cron_expr: "*/20 * * * *".to_owned(),
            fuso: "UTC".to_owned(),
            ligada: true,
            modo_exec: ModoExecScript::Argv,
            executavel: "/usr/bin/echo".to_owned(),
            args: vec!["ok".to_owned()],
            comando_shell: String::new(),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            teto_min: Some(15),
            lote_virada: Some(0),
        }],
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "agd-r4-1".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: None,
            conversa_id: None,
            agendado_id: None,
            slug: "agendado-r4-rec".to_owned(),
            nome: "Agendado Recorrente".to_owned(),
            quando: QuandoAgenda::Cron {
                expressao: "*/30 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(0),
        }],
        chaves_refs: Vec::new(),
    };

    let rel = amb
        .repo
        .importar_lote_agenda(&lote, false, T0, &redator)
        .await?;
    assert_eq!(rel.importados, 3);

    let rot = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::RotinaAgente, "rotina-r4-virada")
        .await?
        .ok_or("rotina ausente")?;
    let scr = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::Script, "script-r4-virada")
        .await?
        .ok_or("script ausente")?;
    let agd = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::Agendado, "agendado-r4-rec")
        .await?
        .ok_or("agendado ausente")?;

    assert!(rot.proxima_em.is_some_and(|p| p > T0));
    assert!(scr.proxima_em.is_some_and(|p| p > T0));
    assert!(agd.proxima_em.is_some_and(|p| p > T0));

    // Aprova o script, simula linhas legadas com `proxima_em = NULL` e executa a virada N6:
    let sc_reg = amb
        .repo
        .obter_script(&scr.id)
        .await?
        .ok_or("agenda_scripts ausente")?;
    let d_id = "desafio_n3_r4_virada_0123456789abcdef";
    inserir_desafio_n3(pool, d_id, "admin", &sc_reg.hash_exec_sha256, T0 + 10).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&scr.id, "admin", d_id, &chave, T0 + 11, &redator)
        .await?;

    sqlx::query("UPDATE agenda_itens SET proxima_em = NULL WHERE id IN (?1, ?2, ?3)")
        .bind(&rot.id)
        .bind(&scr.id)
        .bind(&agd.id)
        .execute(pool)
        .await?;

    let t_virada = T0 + 50;
    let virados = amb
        .repo
        .trocar_dono_por_lote_virada(
            LoteViradaN6::Lote1Observacao,
            &OpcoesTrocaDonoLote {
                de: DonoMotor::Antigo,
                para: DonoMotor::Novo,
                exigir_scripts_aprovados: true,
                ator: "admin",
                agora_s: t_virada,
            },
            &redator,
        )
        .await?;
    assert_eq!(virados, 3);

    let rot_pos = amb
        .repo
        .obter_item(&rot.id)
        .await?
        .ok_or("rotina pos ausente")?;
    let scr_pos = amb
        .repo
        .obter_item(&scr.id)
        .await?
        .ok_or("script pos ausente")?;
    assert!(rot_pos.proxima_em.is_some_and(|p| p > t_virada));
    assert!(scr_pos.proxima_em.is_some_and(|p| p > t_virada));

    // No horizonte do maior `proxima_em`, todos os 3 aparecem em `listar_itens_elegiveis`!
    let horizonte = t_virada + 3_600;
    let elegiveis = amb.repo.listar_itens_elegiveis(horizonte, 20).await?;
    assert_eq!(elegiveis.len(), 3);
    Ok(())
}

#[tokio::test]
async fn r4_achado_2_e_7_restauracao_manual_sem_acesso_area_so_apps_e_sem_tempestade() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "bruno",
        "usuario",
        "completo",
        Some("bruno"),
        Some(1001),
    )
    .await?;
    inserir_area(pool, "ops", "admin").await?;
    if sobre_esquema_oficial() {
        // A 049 recusa arquivar a última área ativa (`trg_areas_ultima_ativa_*`); o teste arquiva
        // `ops`, então o banco oficial ganha uma segunda área ativa que o teste não toca.
        inserir_area(pool, "geral", "admin").await?;
    }
    inserir_membro_area(pool, "ops", "bruno", "operador").await?;

    let mut r_rapida = novo_item_rotina("bruno", "rapida-5m", Some("ops"));
    r_rapida.quando = QuandoAgenda::Cron {
        expressao: "*/5 * * * *".to_owned(),
    };
    r_rapida.proxima_em = Some(T0);
    let item1 = amb.repo.criar_ou_atualizar_item(&r_rapida).await?;

    let mut r_noturna = novo_item_rotina("bruno", "noturna-23h30", Some("ops"));
    r_noturna.quando = QuandoAgenda::Cron {
        expressao: "30 23 * * *".to_owned(),
    };
    r_noturna.proxima_em = Some(T0);
    let item2 = amb.repo.criar_ou_atualizar_item(&r_noturna).await?;

    let mut pontual = novo_item_rotina("bruno", "pontual-futuro", Some("ops"));
    pontual.tipo = FonteAgenda::Agendado;
    pontual.arquivo_md_rel = None;
    pontual.arquivo_md_sha256 = None;
    pontual.quando = QuandoAgenda::Pontual {
        quando_epoch_s: T0 + 7_200,
    };
    pontual.proxima_em = Some(T0 + 7_200);
    let item_pontual = amb.repo.criar_ou_atualizar_item(&pontual).await?;

    // #2A: Disjuntor abre (`suspensa_por = 'manual'`, `falhas_seguidas = 1`, `ligada = false`) ->
    //      religar via `atualizar_item_com_etag` limpa `suspensa_por`, zera `falhas_seguidas` e recalcula `proxima_em`.
    let k1 = ChaveDisparo::cron(T0 / 60)?;
    let adq = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item1.id,
                detentor_id: "w-r4",
                chave_disparo: &k1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 5,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: None,
            },
            &redator,
        )
        .await?;
    let adq = match adq {
        ResultadoDisparoA6::Adquirido(d) => d,
        outro => return Err(format!("esperado Adquirido, veio {outro:?}").into()),
    };
    let concl = amb
        .repo
        .concluir_execucao_a6(
            &DesfechoExecucaoA6 {
                item_id: &item1.id,
                execucao_id: &adq.execucao_id,
                fencing_token: adq.fencing_token,
                estado: EstadoExecucaoC6::Falhou,
                codigo_saida: Some(1),
                resumo_bruto: "falha simulada",
                aviso_emitido: false,
                fim_em: T0 + 10,
                duracao_ms: 500,
                proxima_em_normal: Some(T0 + 10),
                eh_oneshot_transitorio: false,
                periodicidade_min: Some(5),
                disjuntor_max_falhas: Some(1),
            },
            &redator,
        )
        .await?;
    assert!(concl.disjuntor_aberto);
    assert!(concl.em_pausa_freio);
    let susp_freio = amb
        .repo
        .obter_item(&item1.id)
        .await?
        .ok_or("item1 ausente")?;
    assert_eq!(susp_freio.suspensa_por, MotivoSuspensaoItem::Freio);
    assert!(susp_freio.ligada);
    assert_eq!(susp_freio.falhas_seguidas, 1);
    assert_eq!(susp_freio.proxima_em, Some(T0 + 10 + 3600));

    let religado = amb
        .repo
        .atualizar_item_com_etag(
            &item1.id,
            &susp_freio.etag,
            &PatchItemAgendaC6 {
                ligada: Some(true),
                agora_s: T0 + 20,
                ..Default::default()
            },
        )
        .await?;
    assert!(religado.ligada);
    assert_eq!(religado.suspensa_por, MotivoSuspensaoItem::Nenhum);
    assert_eq!(religado.falhas_seguidas, 0);
    assert!(religado.proxima_em.is_some_and(|p| p > T0 + 20 && p < T0 + 10 + 3600));

    // #7: `reativar_conta_agenda` e `desarquivar_area_agenda` calculam `proxima_em` individuais
    //     por cron/fuso (2 crons diferentes -> 2 `proxima_em` distintos, pontual futuro preservado).
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'bruno'",
    )
    .bind(T0 + 30)
    .execute(pool)
    .await?;
    let _ = amb.repo.suspender_conta_agenda("bruno", T0 + 30).await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await?;
    let reat = amb
        .repo
        .reativar_conta_agenda("bruno", T0 + 40, T0 + 40)
        .await?;
    assert_eq!(reat, 3);
    let i1_r = amb
        .repo
        .obter_item(&item1.id)
        .await?
        .ok_or("item1 ausente")?;
    let i2_r = amb
        .repo
        .obter_item(&item2.id)
        .await?
        .ok_or("item2 ausente")?;
    let ip_r = amb
        .repo
        .obter_item(&item_pontual.id)
        .await?
        .ok_or("pontual ausente")?;
    assert_ne!(
        i1_r.proxima_em, i2_r.proxima_em,
        "reativar_conta_agenda não pode gravar o mesmo proxima_em em crons diferentes"
    );
    assert_eq!(ip_r.proxima_em, Some(T0 + 7_200));

    // Mesmo teste para `arquivar_area_agenda` -> `desarquivar_area_agenda`:
    sqlx::query("UPDATE areas SET arquivada = 1, arquivada_em = ?1 WHERE id = 'ops'")
        .bind(T0 + 50)
        .execute(pool)
        .await?;
    let _ = amb.repo.arquivar_area_agenda("ops", T0 + 50).await?;
    sqlx::query("UPDATE areas SET arquivada = 0, arquivada_em = NULL WHERE id = 'ops'")
        .execute(pool)
        .await?;
    let desarq = amb
        .repo
        .desarquivar_area_agenda("ops", T0 + 60, T0 + 60)
        .await?;
    assert_eq!(desarq, 3);
    let i1_d = amb
        .repo
        .obter_item(&item1.id)
        .await?
        .ok_or("item1 ausente")?;
    let i2_d = amb
        .repo
        .obter_item(&item2.id)
        .await?
        .ok_or("item2 ausente")?;
    assert_ne!(
        i1_d.proxima_em, i2_d.proxima_em,
        "desarquivar_area_agenda não pode gravar o mesmo proxima_em em crons diferentes"
    );

    // #2B: `remover_ou_rebaixar_membro_area_agenda` -> readmissão -> `restaurar_membro_area_agenda`
    sqlx::query("DELETE FROM areas_membros WHERE area_id = 'ops' AND pessoa = 'bruno'")
        .execute(pool)
        .await?;
    let _ = amb
        .repo
        .remover_ou_rebaixar_membro_area_agenda("ops", "bruno", T0 + 70)
        .await?;
    // Sem vínculo em `areas_membros`, restaurar falha com 403.
    assert!(
        amb.repo
            .restaurar_membro_area_agenda("ops", "bruno", T0 + 75)
            .await
            .is_err()
    );
    inserir_membro_area(pool, "ops", "bruno", "operador").await?;
    let rest_m = amb
        .repo
        .restaurar_membro_area_agenda("ops", "bruno", T0 + 80)
        .await?;
    assert_eq!(rest_m, 3);
    let i1_m = amb
        .repo
        .obter_item(&item1.id)
        .await?
        .ok_or("item1 ausente")?;
    assert_eq!(i1_m.suspensa_por, MotivoSuspensaoItem::Nenhum);
    assert!(i1_m.proxima_em.is_some_and(|p| p > T0 + 80));

    // #2C: `preparar_rebaixamento_so_apps` -> volta a `completo` -> `restaurar_conta_completo_agenda`
    let _ = amb
        .repo
        .preparar_rebaixamento_so_apps("bruno", T0 + 90)
        .await?;
    if sobre_esquema_oficial() {
        // A 049 só rebaixa para `so_apps` sem vínculo de área (`trg_auth_contas_rebaixamento_so_apps`);
        // o vínculo volta junto com o escopo `completo`, logo abaixo.
        sqlx::query("DELETE FROM areas_membros WHERE pessoa = 'bruno'")
            .execute(pool)
            .await?;
    }
    sqlx::query(
        "UPDATE auth_contas \
            SET escopo_acesso = 'so_apps', usuario_so = NULL, uid_so = NULL, area_ativa_id = NULL \
          WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await?;
    assert!(
        amb.repo
            .restaurar_conta_completo_agenda("bruno", T0 + 95)
            .await
            .is_err()
    );
    sqlx::query(
        "UPDATE auth_contas \
            SET escopo_acesso = 'completo', usuario_so = 'bruno', uid_so = 1001 \
          WHERE pessoa = 'bruno'",
    )
    .execute(pool)
    .await?;
    if sobre_esquema_oficial() {
        inserir_membro_area(pool, "ops", "bruno", "operador").await?;
    }
    let rest_c = amb
        .repo
        .restaurar_conta_completo_agenda("bruno", T0 + 100)
        .await?;
    assert_eq!(rest_c, 3);
    let i1_c = amb
        .repo
        .obter_item(&item1.id)
        .await?
        .ok_or("item1 ausente")?;
    let i2_c = amb
        .repo
        .obter_item(&item2.id)
        .await?
        .ok_or("item2 ausente")?;
    assert!(i1_c.ligada);
    assert_eq!(i1_c.suspensa_por, MotivoSuspensaoItem::Nenhum);
    assert_ne!(i1_c.proxima_em, i2_c.proxima_em);
    Ok(())
}

#[tokio::test]
async fn r4_achado_3_e_4_bloqueio_126_sem_loop_e_aviso_critico_para_todos_admins() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = ChaveAprovacao::de_bytes([0x63; 32]);
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin1",
        "administrador",
        "completo",
        Some("admin1"),
        Some(1000),
    )
    .await?;
    inserir_conta(
        pool,
        "admin2",
        "administrador",
        "completo",
        Some("admin2"),
        Some(1001),
    )
    .await?;
    inserir_conta(
        pool,
        "admin_off",
        "administrador",
        "completo",
        Some("admin_off"),
        Some(1002),
    )
    .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'admin_off'",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    inserir_conta(
        pool,
        "membro",
        "usuario",
        "completo",
        Some("membro"),
        Some(1003),
    )
    .await?;

    let mut scr = novo_item_rotina("membro", "script-membro-126", None);
    scr.tipo = FonteAgenda::Script;
    scr.arquivo_md_rel = None;
    scr.arquivo_md_sha256 = None;
    scr.proxima_em = Some(T0);
    let item = amb.repo.criar_ou_atualizar_item(&scr).await?;

    // 1) Primeiro tick no slot `k1`: bloqueia com `126`, grava `chave_disparo = k1`, suspende item
    //    e notifica TODOS os administradores ativos (`admin1` e `admin2`), NÃO o membro.
    let k1 = ChaveDisparo::cron(T0 / 60)?;
    let r1 = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-126",
                chave_disparo: &k1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 1,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: Some(&chave),
            },
            &redator,
        )
        .await?;
    assert!(matches!(
        r1,
        ResultadoDisparoA6::BloqueadoSemAprovacao {
            codigo_saida: CODIGO_SAIDA_SEM_APROVACAO,
            ..
        }
    ));

    // #4: Ambos os admins ativos receberam aviso crítico; o membro não recebeu o alerta de segurança.
    assert_eq!(
        amb.repo
            .obter_contadores_avisos("admin1")
            .await?
            .nao_lidos_criticos,
        1
    );
    assert_eq!(
        amb.repo
            .obter_contadores_avisos("admin2")
            .await?
            .nao_lidos_criticos,
        1
    );
    assert_eq!(
        amb.repo
            .obter_contadores_avisos("membro")
            .await?
            .nao_lidos_criticos,
        0
    );

    // #3: O item foi suspenso (`ligada = 0, suspensa_por = 'manual'`) -> `listar_itens_elegiveis` = 0
    //     nos próximos ticks (ZERO loop infinito)!
    let pos_126 = amb.repo.obter_item(&item.id).await?.ok_or("item ausente")?;
    assert!(!pos_126.ligada);
    assert_eq!(pos_126.suspensa_por, MotivoSuspensaoItem::Manual);
    assert!(
        amb.repo
            .listar_itens_elegiveis(T0 + 600, 10)
            .await?
            .is_empty()
    );

    // Mesmo se reabilitado manualmente sem aprovar e retentado no MESMO slot `k1`, é idempotente!
    sqlx::query("UPDATE agenda_itens SET ligada = 1, suspensa_por = '' WHERE id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await?;
    let r2_mesmo_slot = amb
        .repo
        .adquirir_disparo_a6(
            &RequisicaoDisparoA6 {
                item_id: &item.id,
                detentor_id: "w-126",
                chave_disparo: &k1,
                origem_disparo: OrigemDisparoC6::Cron,
                juntados: 1,
                sessao_id: None,
                agora_s: T0 + 2,
                lease_ttl_s: 60,
                limpar_enfileirado: false,
                chave_aprovacao: Some(&chave),
            },
            &redator,
        )
        .await?;
    assert_eq!(r2_mesmo_slot, ResultadoDisparoA6::JaDisparadoNoSlot);
    let execs_qtd: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(pool)
            .await?;
    assert_eq!(execs_qtd, 1);

    // #3B: `revogar_script` também retira o script da fila de elegíveis.
    let prop = amb
        .repo
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/echo".to_owned(),
                args: vec!["seguro".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            T0 + 5,
        )
        .await?;
    let d1 = "desafio_n3_r4_126_0123456789abcdef001";
    inserir_desafio_n3(pool, d1, "admin1", &prop.hash_exec_sha256, T0 + 6).await?;
    let _ = amb
        .repo
        .aprovar_script_nivel3(&item.id, "admin1", d1, &chave, T0 + 7, &redator)
        .await?;
    amb.repo
        .revogar_script(&item.id, "admin1", T0 + 8, &redator)
        .await?;
    let apos_rev = amb.repo.obter_item(&item.id).await?.ok_or("item ausente")?;
    assert!(!apos_rev.ligada);
    assert_eq!(apos_rev.suspensa_por, MotivoSuspensaoItem::Manual);
    assert!(
        amb.repo
            .listar_itens_elegiveis(T0 + 3_600, 10)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn r4_achado_5_e_6_esperas_limite_e_no_emitem_eventos_e_avisos_ao_expirar_ou_esgotar() -> Res
{
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_no_so(pool, "no_r4", "leo", "leo", 1000).await?;

    // #5A: `adquirir_retomada_espera_limite` no ramo `Esgotada` emite evento + aviso!
    let e_esg = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-r4-lim1".to_owned()),
            item_id: None,
            provedor: "anthropic".to_owned(),
            conta_id: "c1".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_5h".to_owned(),
            modelo: None,
            volta_em: T0 + 60,
            jitter_s: 0,
            max_tentativas: Some(2),
            agora_s: T0,
        })
        .await?;
    sqlx::query("UPDATE agenda_esperas_limite SET tentativas = max_tentativas WHERE id = ?1")
        .bind(&e_esg.id)
        .execute(pool)
        .await?;
    let r_esg = amb
        .repo
        .adquirir_retomada_espera_limite(&e_esg.id, T0 + 300)
        .await?;
    assert!(matches!(r_esg, ResultadoRetomadaLimite::Esgotada { .. }));

    // #5B: `reconciliar_esperas_limite_na_partida` (`> 24h`) emite evento + aviso!
    let e_24h = amb
        .repo
        .registrar_espera_limite(&NovaEsperaLimiteC6 {
            id: None,
            pessoa: "leo".to_owned(),
            sessao_id: Some("sess-r4-lim2".to_owned()),
            item_id: None,
            provedor: "openai".to_owned(),
            conta_id: "c2".to_owned(),
            grupo_cota: "padrao".to_owned(),
            motivo_limite: "limitado_semanal".to_owned(),
            modelo: None,
            volta_em: T0 + 100,
            jitter_s: 0,
            max_tentativas: Some(5),
            agora_s: T0 + 10,
        })
        .await?;
    let rec = amb
        .repo
        .reconciliar_esperas_limite_na_partida(T0 + 90_000)
        .await?;
    assert_eq!(rec.marcadas_esgotadas, 1);

    let evs_lim: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox \
          WHERE pessoa = 'leo' AND nome = 'espera.limite_encerrada'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(evs_lim, 2);
    let avisos_lim: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'leo' AND origem_tipo = 'limite' AND origem_id IN (?1, ?2)",
    )
    .bind(&e_esg.id)
    .bind(&e_24h.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(avisos_lim, 2);

    // #6A: `despertar_esperas_no_reconexao` no ramo vencido emite `espera.no_encerrada` + aviso!
    let en1 = match amb
        .repo
        .registrar_espera_no(
            "leo",
            false,
            &SolicitacaoEsperaNo {
                no_id: "no_r4".to_owned(),
                conversa_id: Some("conv-r4-1".to_owned()),
                item_id: None,
                motivo: "Esperando notebook 1".to_owned(),
                prazo_horas: Some(12),
            },
            T0,
            &redator,
        )
        .await?
    {
        ResultadoEsperaNoSqlite::Criada { espera } => espera,
        outro => return Err(format!("esperado Criada, veio {outro:?}").into()),
    };
    let acord = amb
        .repo
        .despertar_esperas_no_reconexao("no_r4", "leo", T0 + 13 * 3_600)
        .await?;
    assert!(acord.is_empty());

    // #6B: Dedupe de `registrar_espera_no` expirando espera antiga vencida emite `espera.no_encerrada` + aviso!
    let en2 = match amb
        .repo
        .registrar_espera_no(
            "leo",
            false,
            &SolicitacaoEsperaNo {
                no_id: "no_r4".to_owned(),
                conversa_id: Some("conv-r4-2".to_owned()),
                item_id: None,
                motivo: "Esperando notebook 2".to_owned(),
                prazo_horas: Some(12),
            },
            T0 + 100,
            &redator,
        )
        .await?
    {
        ResultadoEsperaNoSqlite::Criada { espera } => espera,
        outro => return Err(format!("esperado Criada, veio {outro:?}").into()),
    };
    let _en2_nova = amb
        .repo
        .registrar_espera_no(
            "leo",
            false,
            &SolicitacaoEsperaNo {
                no_id: "no_r4".to_owned(),
                conversa_id: Some("conv-r4-2".to_owned()),
                item_id: None,
                motivo: "Reabrindo após vencer".to_owned(),
                prazo_horas: Some(12),
            },
            T0 + 14 * 3_600,
            &redator,
        )
        .await?;

    let evs_no: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox \
          WHERE pessoa = 'leo' AND nome = 'espera.no_encerrada'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(evs_no, 2);
    let avisos_no: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'leo' AND origem_tipo = 'espera_no' AND origem_id IN (?1, ?2)",
    )
    .bind(&en1.id)
    .bind(&en2.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(avisos_no, 2);
    Ok(())
}

#[tokio::test]
async fn r4_achado_8_e_9_reimportacao_script_aprovado_e_etag_todos_campos_mesmo_segundo() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let chave = ChaveAprovacao::de_bytes([0x68; 32]);
    let redator = RedatorSegredos::novo();

    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "area-a", "admin").await?;
    inserir_area(pool, "area-b", "admin").await?;

    // #8A: Importa script em `area-a`, aprova N3, depois reimporta mudando SOMENTE `cron_expr`:
    //      deve preservar `aprovado`, `aprov_selo_hmac` e atualizar `cron_expr`/`proxima_em`!
    let lote1 = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: Vec::new(),
        scripts_crontab: vec![EntradaImportacaoScript {
            origem_chave: "scr-r4-8".to_owned(),
            pessoa: "admin".to_owned(),
            area_id: Some("area-a".to_owned()),
            slug: "script-reimp-r4".to_owned(),
            nome: "Script Reimp".to_owned(),
            cron_expr: "*/15 * * * *".to_owned(),
            fuso: "UTC".to_owned(),
            ligada: true,
            modo_exec: ModoExecScript::Argv,
            executavel: "/usr/bin/echo".to_owned(),
            args: vec!["v1".to_owned()],
            comando_shell: String::new(),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            teto_min: Some(15),
            lote_virada: Some(2),
        }],
        agendados: Vec::new(),
        chaves_refs: Vec::new(),
    };
    let _ = amb
        .repo
        .importar_lote_agenda(&lote1, false, T0, &redator)
        .await?;
    let scr_item = amb
        .repo
        .obter_item_por_slug("admin", FonteAgenda::Script, "script-reimp-r4")
        .await?
        .ok_or("script ausente")?;
    let sc_init = amb
        .repo
        .obter_script(&scr_item.id)
        .await?
        .ok_or("agenda_scripts ausente")?;
    let d1 = "desafio_n3_r4_reimp_0123456789abcdef1";
    inserir_desafio_n3(pool, d1, "admin", &sc_init.hash_exec_sha256, T0 + 5).await?;
    let sc_aprov = amb
        .repo
        .aprovar_script_nivel3(&scr_item.id, "admin", d1, &chave, T0 + 6, &redator)
        .await?;
    assert_eq!(sc_aprov.estado_aprovacao, EstadoAprovacaoScript::Aprovado);

    let mut lote2 = lote1.clone();
    lote2.scripts_crontab[0].cron_expr = "0 */2 * * *".to_owned();
    let rel2 = amb
        .repo
        .importar_lote_agenda(&lote2, false, T0 + 20, &redator)
        .await?;
    assert_eq!(rel2.atualizados, 1);
    assert_eq!(rel2.scripts_pendentes_n3, 0);

    let sc_apos_cron = amb
        .repo
        .obter_script(&scr_item.id)
        .await?
        .ok_or("script ausente")?;
    assert_eq!(
        sc_apos_cron.estado_aprovacao,
        EstadoAprovacaoScript::Aprovado
    );
    assert_eq!(sc_apos_cron.aprov_selo_hmac, sc_aprov.aprov_selo_hmac);
    let item_apos_cron = amb
        .repo
        .obter_item(&scr_item.id)
        .await?
        .ok_or("item ausente")?;
    assert_eq!(item_apos_cron.cron_expr, "0 */2 * * *");
    assert!(item_apos_cron.proxima_em.is_some_and(|p| p > T0 + 20));
    let _ = amb
        .repo
        .verificar_script_para_execucao(&scr_item.id, &chave)
        .await?;

    // #8B: Reimporta mudando `area_id` (`area-a` -> `area-b`) junto com uma nova rotina no mesmo lote:
    //      NÃO pode abortar o lote no trigger `trg_agenda_itens_protege_script_aprovado_upd`;
    //      rebaixa e suspende APENAS o script movido, e importa a rotina normalmente!
    let mut lote3 = lote2.clone();
    lote3.scripts_crontab[0].area_id = Some("area-b".to_owned());
    lote3.rotinas_md.push(EntradaImportacaoRotinaMd {
        origem_chave: "rot-no-lote-area".to_owned(),
        pessoa: "admin".to_owned(),
        area_id: Some("area-b".to_owned()),
        slug: "rotina-sobrevive-lote".to_owned(),
        arquivo_md_rel: "rotinas/rotina-sobrevive-lote.md".to_owned(),
        conteudo_md: "---\nnome: Sobrevive Lote\nquando: \"*/10 * * * *\"\nfuso: UTC\nagente: claude\npasta: infra\navisar: sempre\nligada: true\n---\nOK\n".to_owned(),
        lote_virada: Some(2),
    });
    let rel3 = amb
        .repo
        .importar_lote_agenda(&lote3, false, T0 + 30, &redator)
        .await?;
    assert_eq!(rel3.importados, 1);
    assert_eq!(rel3.atualizados, 1);
    assert_eq!(rel3.scripts_pendentes_n3, 1);

    let sc_movido = amb
        .repo
        .obter_script(&scr_item.id)
        .await?
        .ok_or("script movido ausente")?;
    assert_eq!(
        sc_movido.estado_aprovacao,
        EstadoAprovacaoScript::PendenteN3
    );
    assert!(sc_movido.aprov_selo_hmac.is_none());
    let item_movido = amb
        .repo
        .obter_item(&scr_item.id)
        .await?
        .ok_or("item movido ausente")?;
    assert_eq!(item_movido.area_id.as_deref(), Some("area-b"));
    assert!(!item_movido.ligada);
    assert_eq!(item_movido.suspensa_por, MotivoSuspensaoItem::Manual);
    assert!(
        amb.repo
            .obter_item_por_slug("admin", FonteAgenda::RotinaAgente, "rotina-sobrevive-lote")
            .await?
            .is_some()
    );

    // #9: Dois patches no MESMO segundo (`agora_s == T0 + 50`) mudando campos além de `nome`/`cron_expr`
    //     (`teto_min`, `ligada`, `fuso`, `politica_misfire`, `proxima_em`) produzem `etag` distintos
    //     e devolvem `409 agenda.etag_divergente` ao reusar o `etag` obsoleto!
    let base = amb
        .repo
        .criar_ou_atualizar_item(&novo_item_rotina("admin", "etag-mesmo-seg", Some("area-a")))
        .await?;
    let p1 = amb
        .repo
        .atualizar_item_com_etag(
            &base.id,
            &base.etag,
            &PatchItemAgendaC6 {
                teto_min: Some(45),
                agora_s: T0 + 50,
                ..Default::default()
            },
        )
        .await?;
    assert_ne!(
        p1.etag, base.etag,
        "patch de teto_min no mesmo segundo deve mudar etag"
    );

    let p2 = amb
        .repo
        .atualizar_item_com_etag(
            &base.id,
            &p1.etag,
            &PatchItemAgendaC6 {
                ligada: Some(false),
                fuso: Some("America/Sao_Paulo".to_owned()),
                politica_misfire: Some(PoliticaMisfire::ExecutarUmaVez),
                proxima_em: Some(Some(T0 + 999)),
                agora_s: T0 + 50,
                ..Default::default()
            },
        )
        .await?;
    assert_ne!(
        p2.etag, p1.etag,
        "patch de ligada/fuso/politica/proxima_em no mesmo segundo deve mudar etag"
    );

    let err_stale = amb
        .repo
        .atualizar_item_com_etag(
            &base.id,
            &p1.etag,
            &PatchItemAgendaC6 {
                teto_min: Some(60),
                agora_s: T0 + 50,
                ..Default::default()
            },
        )
        .await;
    assert!(err_stale.is_err());
    if let Err(e) = err_stale {
        assert_eq!(e.status_http, 409);
        assert_eq!(e.codigo, "agenda.etag_divergente");
    }
    Ok(())
}

// DeepSeek 1214 #9 e #10: reimportar com só `nome` (agendado) ou `nome`, `fuso` e `teto_min`
// (script) mudados na origem aplica a mudança. Antes, o hash de origem não tinha esses campos:
// a entrada caía em `inalterados` e o item ficava com os valores antigos sem erro nenhum.
#[tokio::test]
async fn reimportacao_aplica_nome_fuso_e_teto_mudados_na_origem() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    let redator = RedatorSegredos::novo();
    inserir_conta(
        pool,
        "admin",
        "administrador",
        "completo",
        Some("admin"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "infra", "admin").await?;

    let script = EntradaImportacaoScript {
        origem_chave: "cron:limpa-cache".to_owned(),
        pessoa: "admin".to_owned(),
        area_id: Some("infra".to_owned()),
        slug: "limpa-cache".to_owned(),
        nome: "Limpa Cache".to_owned(),
        cron_expr: "0 3 * * *".to_owned(),
        fuso: "UTC".to_owned(),
        ligada: true,
        modo_exec: ModoExecScript::Argv,
        executavel: "/usr/bin/env".to_owned(),
        args: vec!["true".to_owned()],
        comando_shell: String::new(),
        cwd_rel: "infra".to_owned(),
        env_nao_secreto: BTreeMap::new(),
        chaves_refs: Vec::new(),
        teto_min: Some(10),
        lote_virada: Some(1),
    };
    let agendado = EntradaImportacaoAgendado {
        origem_chave: "ag:lembrete-1".to_owned(),
        pessoa: "admin".to_owned(),
        area_id: Some("infra".to_owned()),
        conversa_id: Some("conv-ag".to_owned()),
        agendado_id: None,
        slug: "lembrete-1".to_owned(),
        nome: "Lembrete 1".to_owned(),
        quando: QuandoAgenda::Pontual {
            quando_epoch_s: T0 + 7200,
        },
        fuso: "UTC".to_owned(),
        de_agente: false,
        ligada: true,
        lote_virada: Some(1),
    };
    let lote = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: Vec::new(),
        scripts_crontab: vec![script.clone()],
        agendados: vec![agendado.clone()],
        chaves_refs: Vec::new(),
    };
    let imp1 = amb
        .repo
        .importar_lote_agenda(&lote, false, T0 + 10, &redator)
        .await?;
    assert_eq!(imp1.importados, 2);

    let lote_mudado = LoteImportacaoAgenda {
        scripts_crontab: vec![EntradaImportacaoScript {
            nome: "Limpa Cache Noturno".to_owned(),
            fuso: "America/Sao_Paulo".to_owned(),
            teto_min: Some(20),
            ..script
        }],
        agendados: vec![EntradaImportacaoAgendado {
            nome: "Lembrete de fechamento".to_owned(),
            ..agendado
        }],
        ..lote
    };
    let ensaio = amb
        .repo
        .importar_lote_agenda(&lote_mudado, true, T0 + 20, &redator)
        .await?;
    assert_eq!((ensaio.atualizados, ensaio.inalterados), (2, 0));
    let imp2 = amb
        .repo
        .importar_lote_agenda(&lote_mudado, false, T0 + 30, &redator)
        .await?;
    assert_eq!((imp2.atualizados, imp2.inalterados), (2, 0));

    let (nome_s, fuso_s, teto_s): (String, String, i64) = sqlx::query_as(
        "SELECT nome, fuso, teto_min FROM agenda_itens \
          WHERE pessoa = 'admin' AND tipo = 'script' AND slug = 'limpa-cache'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(
        (nome_s.as_str(), fuso_s.as_str(), teto_s),
        ("Limpa Cache Noturno", "America/Sao_Paulo", 20)
    );
    let nome_a: String = sqlx::query_scalar(
        "SELECT nome FROM agenda_itens \
          WHERE pessoa = 'admin' AND tipo = 'agendado' AND slug = 'lembrete-1'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(nome_a, "Lembrete de fechamento");

    // E a mesma origem de novo volta a ser `inalterados`.
    let imp3 = amb
        .repo
        .importar_lote_agenda(&lote_mudado, false, T0 + 40, &redator)
        .await?;
    assert_eq!((imp3.atualizados, imp3.inalterados), (0, 2));
    Ok(())
}

#[tokio::test]
async fn bf16_paginacao_cursor_execucoes_item() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(pool, "ana", "usuario", "completo", Some("ana"), Some(1001)).await?;
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES ('item-pag-0001', 'rotina_agente', 'ana', 'rot-pag', 'Rotina Pag', '0 9 * * *', ?1, ?1)",
    )
    .bind(T0)
    .execute(pool)
    .await?;
    for (eid, ts) in [
        ("exec-0001", T0 + 10),
        ("exec-0002", T0 + 20),
        ("exec-0003", T0 + 20),
        ("exec-0004", T0 + 30),
    ] {
        sqlx::query(
            "INSERT INTO agenda_execucoes_hist \
             (id, item_id, chave_disparo, fencing_token, origem_disparo, estado, inicio_em, fim_em) \
             VALUES (?1, 'item-pag-0001', ?2, 1, 'cron', 'ok', ?3, ?3 + 1)",
        )
        .bind(eid)
        .bind(format!("k:{eid}"))
        .bind(ts)
        .execute(pool)
        .await?;
    }

    let (p1, c1) = amb
        .repo
        .listar_execucoes_item_paginado("item-pag-0001", 2, None)
        .await?;
    assert_eq!(p1.len(), 2);
    assert_eq!(p1[0].id, "exec-0004");
    assert_eq!(p1[1].id, "exec-0003");
    let c1 = c1.ok_or("esperava proximo cursor")?;

    let (p2, c2) = amb
        .repo
        .listar_execucoes_item_paginado("item-pag-0001", 2, Some((c1.0, &c1.1)))
        .await?;
    assert_eq!(p2.len(), 2);
    assert_eq!(p2[0].id, "exec-0002");
    assert_eq!(p2[1].id, "exec-0001");
    assert!(c2.is_none());
    Ok(())
}

#[tokio::test]
async fn c6_25_importar_script_por_evento_duvida_respondida_e_rejeitar_invalido() -> Res {
    let amb = abrir_standalone().await?;
    let pool = amb.repo.pool_nucleo();
    inserir_conta(
        pool,
        "leo",
        "administrador",
        "completo",
        Some("leo"),
        Some(1000),
    )
    .await?;
    inserir_area(pool, "trabalho", "leo").await?;
    let redator = RedatorSegredos::novo();

    let lote = LoteImportacaoAgenda {
        scripts_crontab: vec![
            EntradaImportacaoScript {
                origem_chave: "duvida-executor:email-processar".to_owned(),
                pessoa: "leo".to_owned(),
                area_id: Some("trabalho".to_owned()),
                slug: "so-orquestrador-respostas-email".to_owned(),
                nome: "Executor respostas e-mail".to_owned(),
                cron_expr: "evento:duvida.respondida.email-processar".to_owned(),
                fuso: "UTC".to_owned(),
                ligada: true,
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/node".to_owned(),
                args: vec![
                    "scripts/orquestrador-respostas.mjs".to_owned(),
                    "--evento".to_owned(),
                    "--origem".to_owned(),
                    "email-processar".to_owned(),
                ],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                teto_min: Some(5),
                lote_virada: Some(3),
            },
            EntradaImportacaoScript {
                origem_chave: "duvida-executor:invalido".to_owned(),
                pessoa: "leo".to_owned(),
                area_id: Some("trabalho".to_owned()),
                slug: "so-orquestrador-respostas-ruim".to_owned(),
                nome: "Executor invalido".to_owned(),
                cron_expr: "evento:MAIUSCULA..ruim".to_owned(),
                fuso: "UTC".to_owned(),
                ligada: true,
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/node".to_owned(),
                args: vec!["scripts/orquestrador-respostas.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                teto_min: Some(5),
                lote_virada: Some(3),
            },
        ],
        ..Default::default()
    };

    let rel1 = amb
        .repo
        .importar_lote_agenda(&lote, false, T0, &redator)
        .await?;
    assert_eq!(rel1.importados, 1);
    assert_eq!(rel1.scripts_pendentes_n3, 1);
    assert_eq!(rel1.erros.len(), 1);
    assert_eq!(rel1.erros[0].codigo, "importador.cron_invalido");

    // Reexecução idempotente (2x): 0 duplicatas.
    let rel2 = amb
        .repo
        .importar_lote_agenda(&lote, false, T0 + 10, &redator)
        .await?;
    assert_eq!(rel2.importados, 0);
    assert_eq!(rel2.atualizados, 0);
    assert_eq!(rel2.inalterados, 1);

    let (id, cron_expr, dono, concorrencia, proxima_em): (
        String,
        String,
        String,
        String,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT id, cron_expr, dono_motor, concorrencia, proxima_em \
           FROM agenda_itens WHERE pessoa = 'leo' AND slug = 'so-orquestrador-respostas-email'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(cron_expr, "evento:duvida.respondida.email-processar");
    assert_eq!(dono, "antigo");
    assert_eq!(concorrencia, "pular_se_rodando");
    assert_eq!(proxima_em, None);

    // Após virar dono_motor para 'novo', o despacho C6-26.1 encontra o item elegível pelo evento.
    sqlx::query("UPDATE agenda_itens SET dono_motor = 'novo' WHERE id = ?1")
        .bind(&id)
        .execute(pool)
        .await?;
    let elegiveis = amb
        .repo
        .listar_itens_elegiveis_por_evento("leo", "duvida.respondida.email-processar", 16)
        .await?;
    assert_eq!(elegiveis.len(), 1);
    assert_eq!(elegiveis[0].id, id);
    assert_eq!(elegiveis[0].tipo, FonteAgenda::Script);
    Ok(())
}

#[tokio::test]
async fn marcar_avisos_lidos_por_origem_exata_e_prefixo_atualiza_contadores() -> Res {
    let amb = abrir_standalone().await?;
    inserir_conta(
        amb.repo.pool_nucleo(),
        "ana",
        "usuario",
        "completo",
        None,
        None,
    )
    .await?;
    let redator = RedatorSegredos::novo();

    for (orig, grav) in [
        ("duvida-1", GravidadeAviso::Atencao),
        ("duvida-10", GravidadeAviso::Atencao),
        ("concluida-77-1000", GravidadeAviso::Info),
        ("concluida-77-2000", GravidadeAviso::Critico),
        ("concluida-770-1000", GravidadeAviso::Info),
        ("espera-troca-55", GravidadeAviso::Atencao),
    ] {
        let req = NovoAvisoC6 {
            destinatario: "ana".to_owned(),
            area_id: None,
            origem_tipo: "sistema".to_owned(),
            origem_id: orig.to_owned(),
            categoria_push: "aviso".to_owned(),
            gravidade: grav,
            chave_dedupe: orig.to_owned(),
            titulo: format!("Aviso {orig}"),
            detalhe: String::new(),
            rota_destino: Some("/#duvidas".to_owned()),
            silencioso: false,
            origem_taxa: None,
            agora_s: T0,
        };
        amb.repo.emitir_aviso(&req, &redator).await?;
    }

    let c0 = amb.repo.obter_contadores_avisos("ana").await?;
    assert_eq!(c0.nao_lidos_total, 6);
    assert_eq!(c0.nao_lidos_criticos, 1);

    // Origem exata "duvida-1" não encosta em "duvida-10"; prefixo "concluida-77-" não encosta em "concluida-770-".
    let res1 = amb
        .repo
        .marcar_avisos_lidos_por_origem(
            "ana",
            &["duvida-1".to_owned(), "espera-troca-55".to_owned()],
            &["concluida-77-".to_owned()],
            T0 + 60,
        )
        .await?;
    assert_eq!(res1.marcados_qtd, 4);
    assert_eq!(res1.contadores.nao_lidos_total, 2);
    assert_eq!(res1.contadores.nao_lidos_criticos, 0);

    // Reexecução idempotente: 0 marcados, contadores inalterados.
    let res2 = amb
        .repo
        .marcar_avisos_lidos_por_origem(
            "ana",
            &["duvida-1".to_owned()],
            &["concluida-77-".to_owned()],
            T0 + 120,
        )
        .await?;
    assert_eq!(res2.marcados_qtd, 0);
    assert_eq!(res2.contadores.nao_lidos_total, 2);

    // Restam exatamente duvida-10 e concluida-770-1000 sem leitura.
    let restantes: Vec<String> = sqlx::query_scalar(
        "SELECT origem_id FROM avisos_central \
          WHERE destinatario = 'ana' AND lido_em IS NULL ORDER BY origem_id ASC",
    )
    .fetch_all(amb.repo.pool_nucleo())
    .await?;
    assert_eq!(
        restantes,
        vec!["concluida-770-1000".to_owned(), "duvida-10".to_owned()]
    );
    Ok(())
}

#[tokio::test]
async fn marcar_avisos_lidos_lote_reconcilia_drift_em_avisos_contadores() -> Res {
    let amb = abrir_standalone().await?;
    inserir_conta(
        amb.repo.pool_nucleo(),
        "ana",
        "usuario",
        "completo",
        None,
        None,
    )
    .await?;
    let redator = RedatorSegredos::novo();

    for (origem_tipo, origem_id, gravidade, chave, dt) in [
        ("sistema", "s-1", GravidadeAviso::Info, "drift:1", 1),
        ("sistema", "s-2", GravidadeAviso::Critico, "drift:2", 2),
        ("rotina", "r-1", GravidadeAviso::Atencao, "drift:3", 3),
    ] {
        amb.repo
            .emitir_aviso(
                &NovoAvisoC6 {
                    destinatario: "ana".to_owned(),
                    area_id: None,
                    origem_tipo: origem_tipo.to_owned(),
                    origem_id: origem_id.to_owned(),
                    categoria_push: "aviso".to_owned(),
                    gravidade,
                    chave_dedupe: chave.to_owned(),
                    titulo: format!("Aviso {origem_id}"),
                    detalhe: "Teste drift".to_owned(),
                    rota_destino: Some("/por-ti".to_owned()),
                    silencioso: false,
                    origem_taxa: None,
                    agora_s: T0 + dt,
                },
                &redator,
            )
            .await?;
    }

    // Simula drift histórico em `avisos_contadores` (5 no contador para só 3 linhas não lidas).
    sqlx::query(
        "UPDATE avisos_contadores \
            SET nao_lidos_total = 5, nao_lidos_rotinas = 2, nao_lidos_criticos = 2 \
          WHERE pessoa = 'ana'",
    )
    .execute(amb.repo.pool_nucleo())
    .await?;

    let res = amb
        .repo
        .marcar_avisos_lidos_lote("ana", None, T0 + 100)
        .await?;
    assert_eq!(res.marcados_qtd, 3);
    assert_eq!(res.contadores.nao_lidos_total, 0);
    assert_eq!(res.contadores.nao_lidos_rotinas, 0);
    assert_eq!(res.contadores.nao_lidos_criticos, 0);
    assert_eq!(res.push_badge_silencioso.n, 0);

    // Simula drift mesmo com 0 linhas não lidas (`total_dec == 0`): `ids: None` ainda reconcilia p/ 0.
    sqlx::query(
        "UPDATE avisos_contadores \
            SET nao_lidos_total = 6, nao_lidos_rotinas = 1, nao_lidos_criticos = 3 \
          WHERE pessoa = 'ana'",
    )
    .execute(amb.repo.pool_nucleo())
    .await?;

    let res_zero = amb
        .repo
        .marcar_avisos_lidos_lote("ana", None, T0 + 200)
        .await?;
    assert_eq!(res_zero.marcados_qtd, 0);
    assert_eq!(res_zero.contadores.nao_lidos_total, 0);
    assert_eq!(res_zero.contadores.nao_lidos_rotinas, 0);
    assert_eq!(res_zero.contadores.nao_lidos_criticos, 0);

    let persistido = amb.repo.obter_contadores_avisos("ana").await?;
    assert_eq!(persistido.nao_lidos_total, 0);
    assert_eq!(persistido.nao_lidos_rotinas, 0);
    assert_eq!(persistido.nao_lidos_criticos, 0);
    Ok(())
}

#[tokio::test]
async fn podar_avisos_lidos_desempata_por_criado_em_quando_atualizado_em_empata() -> Res {
    let amb = abrir_standalone().await?;
    inserir_conta(
        amb.repo.pool_nucleo(),
        "ana",
        "usuario",
        "completo",
        None,
        None,
    )
    .await?;
    let redator = RedatorSegredos::novo();

    // Semeia 5 avisos antigos com `id` lexicograficamente ALTO (`zzzz-...`, que sobreviveria
    // no antigo desempate `id DESC`) e 200 avisos mais novos com `id` lexicograficamente BAIXO
    // (`0000-...`). Todos serão marcados como lidos no mesmo instante (`atualizado_em` empatado).
    for i in 0..5i64 {
        sqlx::query(
            "INSERT INTO avisos_central ( \
                id, ref_push, destinatario, area_id, origem_tipo, origem_id, categoria_push, \
                gravidade, chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, \
                ocorrencias, lido_em, ultimo_push_em, criado_em, atualizado_em \
             ) VALUES ( \
                ?1, ?2, 'ana', NULL, 'sistema', ?3, 'aviso', 'info', ?4, 'Antigo', '', '/por-ti', \
                '[]', 1, NULL, NULL, ?5, ?5 \
             )",
        )
        .bind(format!("zzzz-antigo-{i:03}"))
        .bind(format!("ref-old-poda-desempate-000000000000-{i:03}"))
        .bind(format!("old-{i}"))
        .bind(format!("poda:old:{i}"))
        .bind(T0 - 5_000 + i)
        .execute(amb.repo.pool_nucleo())
        .await?;
    }
    for i in 0..200i64 {
        sqlx::query(
            "INSERT INTO avisos_central ( \
                id, ref_push, destinatario, area_id, origem_tipo, origem_id, categoria_push, \
                gravidade, chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, \
                ocorrencias, lido_em, ultimo_push_em, criado_em, atualizado_em \
             ) VALUES ( \
                ?1, ?2, 'ana', NULL, 'sistema', ?3, 'aviso', 'info', ?4, 'Novo', '', '/por-ti', \
                '[]', 1, NULL, NULL, ?5, ?5 \
             )",
        )
        .bind(format!("0000-novo-{i:03}"))
        .bind(format!("ref-new-poda-desempate-000000000000-{i:03}"))
        .bind(format!("new-{i}"))
        .bind(format!("poda:new:{i}"))
        .bind(T0 + 1 + i)
        .execute(amb.repo.pool_nucleo())
        .await?;
    }

    // Marca os 205 como lidos no mesmo segundo -> todos ficam com `atualizado_em = T0 + 1000`.
    let res = amb
        .repo
        .marcar_avisos_lidos_lote("ana", None, T0 + 1_000)
        .await?;
    assert_eq!(res.marcados_qtd, 205);
    assert_eq!(res.contadores.nao_lidos_total, 0);

    // Emite 1 aviso novo para disparar `podar_avisos_lidos_antigos_tx` (teto = 200).
    amb.repo
        .emitir_aviso(
            &NovoAvisoC6 {
                destinatario: "ana".to_owned(),
                area_id: None,
                origem_tipo: "sistema".to_owned(),
                origem_id: "gatilho-poda".to_owned(),
                categoria_push: "aviso".to_owned(),
                gravidade: GravidadeAviso::Info,
                chave_dedupe: "poda:gatilho".to_owned(),
                titulo: "Gatilho poda".to_owned(),
                detalhe: "Novo".to_owned(),
                rota_destino: Some("/por-ti".to_owned()),
                silencioso: false,
                origem_taxa: None,
                agora_s: T0 + 1_100,
            },
            &redator,
        )
        .await?;

    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central WHERE destinatario = 'ana'")
            .fetch_one(amb.repo.pool_nucleo())
            .await?;
    assert_eq!(total, 200);

    let antigos_restantes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'ana' AND id LIKE 'zzzz-antigo-%'",
    )
    .fetch_one(amb.repo.pool_nucleo())
    .await?;
    assert_eq!(
        antigos_restantes, 0,
        "todos os 5 avisos mais antigos por criado_em devem ser podados mesmo com id alto"
    );

    let novos_restantes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'ana' AND id LIKE '0000-novo-%'",
    )
    .fetch_one(amb.repo.pool_nucleo())
    .await?;
    assert_eq!(novos_restantes, 199);
    Ok(())
}
