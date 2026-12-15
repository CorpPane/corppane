//! Testes de integração SQLite (`sqlx`) reais e concorrência paralela (`tokio::join!`)
//! da camada de persistência do `CADERNO-5` §8 (`crates/arquivos-eventos/src/c5/repositorio.rs`).

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    AcaoConclusaoUpload, ContextoAutorizacaoC5, DestinoUpload, EscopoAcessoConta, EscopoAparelho,
    EstadoSessaoUpload, FetchSite, PREVIA_ISOLADA_ESTADO_MAX_BYTES, PapelArea, PedidoInicioUpload,
    PoliticaConflitoUpload, RegrasCaminhoAditivas, TTL_ABSOLUTO_UPLOAD_S, TTL_OCIOSIDADE_UPLOAD_S,
};
use nucleo_arquivos_eventos::c5::habilidades::{
    CamadaHabilidade, ContextoInstalacaoHabilidade, EntradaArquivoPacote, EscopoAlvoHabilidade,
    FiltroCatalogoHabilidade, OrigemInstalacaoHabilidade, PedidoInspecaoHabilidade,
    PedidoInstalacaoHabilidade, SLUGS_FABRICA, TipoEntradaPacote,
};
use nucleo_arquivos_eventos::c5::instrucoes::{
    AppPublicadoInstrucao, EntradaInstrucoesFixas, TopologiaInstalacao,
};
use nucleo_arquivos_eventos::c5::repositorio::{
    ChaveResolvida, DDL_EVENTOS_C5, DDL_NUCLEO_C5, EntradaAuditoriaC5, EscopoChaveC5,
    EscopoCofreC5, EscopoInstrucoes, EstadoCofreC5, EstadoPedidoChave, EstadoTerminalPersistido,
    LOTE_MAX_PURGA_AUDITORIA_C5, NovoEventoConsumoC5, OpcoesReservaUploadRepo,
    PedidoAbrirTerminalRepo, PedidoCriarChaveSolicitacao, PedidoCriarCofre, PedidoSalvarChave,
    ProvedorCofre, RETENCAO_AUDITORIA_C5_S, RepositorioC5, ResultadoIdempotenciaHttp,
    TipoValorChave, abrir_pool_sqlite_c5, aplicar_esquema_eventos_c5, aplicar_esquema_nucleo_c5,
    aplicar_esquema_nucleo_c5_estrito, contexto_pessoal_operacao_valido,
};
use nucleo_arquivos_eventos::c5::terminal_e_ditado::{
    ContextoAcessoTerminal, EscopoGlossario, ModoDitado, MotivoEncerramentoTerminal,
    PedidoAtualizarConfigDitado, PoliticaTerminalNo,
};
use nucleo_arquivos_eventos::c5::versoes::{
    ConfigSyncArea, EstadoSync, MarcaArquivoTurno, ModoIntegracaoSync, OperacaoHistoricoGit,
};
use nucleo_arquivos_eventos::c5::{PapelConta, TipoAtor, sha256_hex};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::json;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tempfile::TempDir;
use tokio::sync::Barrier;
use tokio::task::LocalSet;

type Res = Result<(), Box<dyn std::error::Error>>;

const AGORA_BASE: i64 = 1_780_000_000;
const CHAVE_MESTRA_TESTE: &str = "chave-mestra-c5-sqlite-integracao-32-bytes-minimo-2026";
const AREA_PADRAO: &str = "trabalho";

async fn abrir_pool_sqlite(caminho: &Path) -> Result<SqlitePool, sqlx::Error> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15));
    SqlitePoolOptions::new()
        .max_connections(16)
        .connect_with(opcoes)
        .await
}

/// `true` quando esta suíte roda incluída em `c5_esquema_oficial.rs` (`#[path] mod`): aí o
/// ambiente dos testes nasce do caminho oficial da fundação (`abrir_conjunto_bancos`, migrações
/// `046..051` / `001..005`) e o repositório vem do construtor de produção, sem DDL embutido.
/// Relógio real em segundos (os gatilhos de retenção comparam com `strftime('%s', 'now')`).
fn agora_real_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn sobre_esquema_oficial() -> bool {
    module_path!().contains("esquema_oficial")
}

/// Hash argon2id sintético aceito pelo `CHECK` da forma oficial de `auth_contas` (049).
const SENHA_HASH_TESTE: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdGVzdGU$aGFzaHRlc3Rl";

/// Contas das pessoas usadas pela suíte, na forma oficial de `auth_contas` (049): `areas_membros`
/// e `arquivos_estado_previa` referenciam `auth_contas(pessoa)`.
async fn semear_contas_c5(pool: &SqlitePool) -> Res {
    for (pessoa, papel) in [
        ("leo", "administrador"),
        ("ana", "usuario"),
        ("bruno", "usuario"),
    ] {
        semear_conta_c5(pool, pessoa, papel).await?;
    }
    Ok(())
}

async fn semear_conta_c5(pool: &SqlitePool, pessoa: &str, papel: &str) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
             senha_hash, criado_em, atualizado_em) \
         VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'completo', 'ativa', 'local', ?3, ?4, ?4) \
         ON CONFLICT(pessoa) DO NOTHING",
    )
    .bind(pessoa)
    .bind(papel)
    .bind(SENHA_HASH_TESTE)
    .bind(AGORA_BASE)
    .execute(pool)
    .await?;
    Ok(())
}

async fn criar_ambiente_c5() -> Result<(TempDir, RepositorioC5), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let repo = if sobre_esquema_oficial() {
        let conj = abrir_conjunto_bancos(dir.path()).await?;
        RepositorioC5::abrir_sobre_esquema_oficial(
            conj.nucleo.pool.clone(),
            conj.eventos.pool.clone(),
        )
        .await?
    } else {
        let pool_nucleo = abrir_pool_sqlite(&dir.path().join("nucleo.db")).await?;
        let pool_eventos = abrir_pool_sqlite(&dir.path().join("eventos.db")).await?;
        let repo = RepositorioC5::novo(pool_nucleo, pool_eventos);
        repo.inicializar_esquemas().await?;
        repo
    };
    semear_contas_c5(repo.pool_nucleo()).await?;
    repo.garantir_area_minima(AREA_PADRAO, "Trabalho", "areas/trabalho", false, AGORA_BASE)
        .await?;
    Ok((dir, repo))
}

fn ctx_admin(nivel3: bool) -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: false,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: FetchSite::SameOrigin,
        tipo_ator: TipoAtor::Pessoa,
        papel_conta: PapelConta::Administrador,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Admin,
        nivel3_confirmado: nivel3,
        papel_area: Some(PapelArea::Administrador),
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

fn ctx_membro(papel_area: PapelArea) -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: false,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: FetchSite::SameOrigin,
        tipo_ator: TipoAtor::Pessoa,
        papel_conta: PapelConta::Membro,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_confirmado: false,
        papel_area: Some(papel_area),
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

fn ctx_terminal(
    pessoa: &str,
    papel_conta: PapelConta,
    papel_area: PapelArea,
) -> ContextoAcessoTerminal {
    let auth = match papel_conta {
        PapelConta::Administrador => ctx_admin(false),
        PapelConta::Membro | PapelConta::Usuario => ctx_membro(papel_area),
    };
    ContextoAcessoTerminal {
        auth,
        pessoa_atual: pessoa.to_owned(),
        dono_sessao: None,
        terminal_habilitado: true,
        dois_fatores_habilitado_instalacao: true,
        dois_fatores_ativo_conta: true,
    }
}

fn opcoes_upload_folga() -> OpcoesReservaUploadRepo {
    OpcoesReservaUploadRepo {
        capacidade_total_bytes: 200 * 1024 * 1024 * 1024,
        usado_atual_bytes: 20 * 1024 * 1024 * 1024,
        dois_paralelos_habilitados: false,
        teto_drive_custom: None,
        nome_arquivo: Some("relatorio.txt".to_owned()),
        arquivo_local_id: None,
        teto_ocupacao_volume_pct: None,
    }
}

fn pedido_upload_drive(
    pessoa: &str,
    aparelho: Option<&str>,
    caminho: &str,
    tamanho: u64,
) -> PedidoInicioUpload {
    PedidoInicioUpload {
        pessoa: pessoa.to_owned(),
        aparelho_id: aparelho.map(str::to_owned),
        destino: DestinoUpload::Drive,
        area_id: Some(AREA_PADRAO.to_owned()),
        caminho_rel: Some(caminho.to_owned()),
        mime: "text/plain".to_owned(),
        tamanho_bytes: tamanho,
        politica_conflito: PoliticaConflitoUpload::Substituir,
        sha256_esperado: None,
        permitir_execucao_automatica: false,
    }
}

fn pacote_habilidade_limpo(slug: &str, versao: &str) -> Vec<EntradaArquivoPacote> {
    let skill_md = format!(
        "---\nname: {slug}\ndescription: Habilidade de teste {slug}\nversion: {versao}\nlicense: MIT\n---\n\n# {slug}\n\nInstruções seguras para testes.\n"
    );
    vec![EntradaArquivoPacote {
        caminho_rel: "SKILL.md".to_owned(),
        tipo: TipoEntradaPacote::Arquivo,
        conteudo: skill_md.into_bytes(),
        tamanho_declarado: None,
    }]
}

// =========================================================================
// 1. Esquema idempotente (2x), integridade, TC5-15 e compatibilidade 049/003
// =========================================================================

#[tokio::test]
async fn esquema_idempotente_2x_integridade_e_compatibilidade_049() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c5_esquema_oficial.rs.
        return Ok(());
    }
    assert!(DDL_NUCLEO_C5.contains("CREATE TABLE IF NOT EXISTS cofres_externos"));
    assert!(DDL_EVENTOS_C5.contains("CREATE TABLE IF NOT EXISTS auditoria_c5"));

    // TC5-15: migração estrita aborta em banco vazio sem criar nenhuma tabela.
    let dir_vazio = TempDir::new()?;
    let pool_vazio = abrir_pool_sqlite(&dir_vazio.path().join("vazio.db")).await?;
    let err_estrito = aplicar_esquema_nucleo_c5_estrito(&pool_vazio).await;
    let err = match err_estrito {
        Ok(()) => return Err("migração estrita deveria abortar em banco vazio".into()),
        Err(e) => e,
    };
    assert_eq!(err.status, 409);
    assert_eq!(err.codigo, "esquema.prerequisito_ausente");

    let qtd_tabelas_vazio: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&pool_vazio)
    .await?;
    assert_eq!(qtd_tabelas_vazio, 0, "abortou sem gravar nada no banco");
    pool_vazio.close().await;

    // Standalone com WAL + foreign_keys = ON + idempotência 2x + zero redb.
    let (dir_standalone, repo) = criar_ambiente_c5().await?;
    aplicar_esquema_nucleo_c5(repo.pool_nucleo()).await?;
    aplicar_esquema_nucleo_c5(repo.pool_nucleo()).await?;
    aplicar_esquema_eventos_c5(repo.pool_eventos()).await?;
    aplicar_esquema_eventos_c5(repo.pool_eventos()).await?;
    repo.verificar_integridade_bancos().await?;

    let modo_journal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(repo.pool_nucleo())
        .await?;
    assert_eq!(modo_journal.to_ascii_lowercase(), "wal");

    let fk_ativo: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(repo.pool_nucleo())
        .await?;
    assert_eq!(fk_ativo, 1);

    for entrada in std::fs::read_dir(dir_standalone.path())? {
        let nome = entrada?.file_name().to_string_lossy().into_owned();
        assert!(!nome.ends_with(".redb"), "proibido arquivo redb: {nome}");
    }

    // Interoperabilidade sobre o banco real de `nucleo_fundacao` (`049-banco-unico.sql` + `003-eventos-consumo.sql`).
    let dir_fundacao = TempDir::new()?;
    let conjunto = abrir_conjunto_bancos(dir_fundacao.path()).await?;
    assert_eq!(
        aplicar_esquema_nucleo_c5_estrito(&conjunto.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_nucleo_c5_estrito(&conjunto.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c5(&conjunto.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c5(&conjunto.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );

    let repo_fundacao =
        RepositorioC5::novo(conjunto.nucleo.pool.clone(), conjunto.eventos.pool.clone());
    repo_fundacao.verificar_integridade_bancos().await?;

    let tem_ultimo_patch: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('uploads_sessoes') WHERE name = 'ultimo_patch_em'",
    )
    .fetch_one(&conjunto.nucleo.pool)
    .await?;
    assert_eq!(tem_ultimo_patch, 1);

    conjunto.fechar().await;
    Ok(())
}

// =========================================================================
// 2. CHECKs e triggers normativos em SQLite (TC5-15)
// =========================================================================

#[tokio::test]
async fn checks_e_triggers_normativos_sql_c5() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;

    // versoes_sync_config: `@` em remoto_url é rejeitado mesmo com habilitado = 0.
    let res_at = sqlx::query(
        "INSERT INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, estado, etag, atualizado_em) \
         VALUES (?1, 0, 0, 'https://tok@github.com/org/repo.git', 'main', 5, 'ff_only', 'inativo', '\"e1\"', ?2)",
    )
    .bind(AREA_PADRAO)
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    assert!(res_at.is_err(), "CHECK deve vetar '@' em remoto_url");

    // versoes_sync_config: habilitado = 1 com remoto_url vazio é rejeitado.
    let res_vazio = sqlx::query(
        "INSERT INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, estado, etag, atualizado_em) \
         VALUES (?1, 1, 0, '', 'main', 5, 'ff_only', 'ok', '\"e2\"', ?2)",
    )
    .bind(AREA_PADRAO)
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    assert!(res_vazio.is_err(), "CHECK deve vetar habilitado=1 sem URL");

    // cofres_externos: provedor externo sem credencial_enc é rejeitado.
    let res_ext_sem_cred = sqlx::query(
        "INSERT INTO cofres_externos \
         (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, etag, criado_por, criado_em, atualizado_em) \
         VALUES ('c-bad', 'Externo', 'proton_pass', 'time', NULL, 100, NULL, 'nao_testado', '\"e\"', 'leo', ?1, ?1)",
    )
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    assert!(
        res_ext_sem_cred.is_err(),
        "CHECK deve exigir credencial_enc em provedor externo"
    );

    // Trigger trg_chaves_coerencia_ins: chave pessoal em cofre time deve falhar.
    sqlx::query(
        "INSERT INTO cofres_externos \
         (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, etag, criado_por, criado_em, atualizado_em) \
         VALUES ('c-time', 'Time Local', 'local_hkdf', 'time', NULL, 100, NULL, 'ativo', '\"e\"', 'leo', ?1, ?1)",
    )
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await?;

    let res_chave_incoerente = sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
         VALUES ('k-bad', 'TOKEN_X', 'pessoal', 'ana', 'c-time', 'secreto_local', 'v2:abc', '****', 'svc', 'fin', 'ana', ?1, ?1, '\"e\"')",
    )
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    let msg_incoerente = match res_chave_incoerente {
        Ok(_) => return Err("trigger trg_chaves_coerencia_ins deveria bloquear".into()),
        Err(e) => e.to_string(),
    };
    assert!(msg_incoerente.contains("chave.cofre_incompativel"));

    // Trigger trg_chaves_coerencia_ins: referencia_externa em cofre local_hkdf deve falhar.
    let res_ref_em_local = sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
         VALUES ('k-bad2', 'TOKEN_Y', 'time', '', 'c-time', 'referencia_externa', 'op://v/i/f', '****', 'svc', 'fin', 'leo', ?1, ?1, '\"e\"')",
    )
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    let msg_ref = match res_ref_em_local {
        Ok(_) => return Err("trigger deveria vetar referencia_externa em local_hkdf".into()),
        Err(e) => e.to_string(),
    };
    assert!(msg_ref.contains("chave.cofre_incompativel"));

    // habilidades_instaladas: camada='pessoal' sem pessoa deve falhar.
    let res_hab = sqlx::query(
        "INSERT INTO habilidades_instaladas \
         (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, terceiro, ligada, manifesto_sha256, arquivos_sha256_json, instalada_por, instalada_em, atualizada_em) \
         VALUES ('h-bad', 'teste', 'pessoal', NULL, NULL, NULL, 'local', 'x', '1.0', 0, 1, '00', '{}', 'leo', ?1, ?1)",
    )
    .bind(AGORA_BASE)
    .execute(repo.pool_nucleo())
    .await;
    assert!(
        res_hab.is_err(),
        "CHECK deve exigir pessoa em habilidade pessoal"
    );

    // eventos_consumo: trigger bloqueia eventos efêmeros mesmo por INSERT direto.
    for nome_efemero in ["tela.abrir_arquivo", "tela.abrir_pasta"] {
        let res_ef = sqlx::query(
            "INSERT INTO eventos_consumo (sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, tamanho_bytes, criado_em) \
             VALUES ('s1', 'n1', ?1, 'leo', ?2, '2026-12-03T00:00:00Z', '{}', 2, ?3)",
        )
        .bind(AREA_PADRAO)
        .bind(nome_efemero)
        .bind(AGORA_BASE)
        .execute(repo.pool_eventos())
        .await;
        let msg = match res_ef {
            Ok(_) => {
                return Err(format!("evento efêmero {nome_efemero} deveria ser bloqueado").into());
            }
            Err(e) => e.to_string(),
        };
        assert!(msg.contains("evento.efemero_proibido"));
    }

    // auditoria_c5: append-only (bloqueia UPDATE e o DELETE de linha com menos de 365 dias via
    // triggers). A linha usa o relógio real: o gatilho de DELETE compara com `strftime('%s','now')`.
    let id_aud = repo
        .registrar_auditoria_caminho_trancado(
            "ana",
            AREA_PADRAO,
            ".env",
            "arquivo_trancado",
            agora_real_s(),
        )
        .await?;
    let res_upd = sqlx::query("UPDATE auditoria_c5 SET motivo = 'adulterado' WHERE id = ?1")
        .bind(id_aud)
        .execute(repo.pool_eventos())
        .await;
    assert!(res_upd.is_err(), "UPDATE em auditoria_c5 deve ser proibido");

    let res_del = sqlx::query("DELETE FROM auditoria_c5 WHERE id = ?1")
        .bind(id_aud)
        .execute(repo.pool_eventos())
        .await;
    assert!(res_del.is_err(), "DELETE em auditoria_c5 deve ser proibido");

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

/// `S-38` / `006-auditoria-c5-retencao.sql`: a purga apaga só a trilha com `365` dias ou mais, em
/// lote, e o gatilho segue barrando o DELETE direto de linha mais nova; as categorias `prompt` e
/// `catalogo` existem e categoria fora da lista é recusada.
#[tokio::test]
async fn auditoria_c5_purga_365_dias_em_lote_e_categorias_da_006() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let agora = agora_real_s();
    let ano = RETENCAO_AUDITORIA_C5_S;
    let mut ids_velhos = Vec::new();
    for (i, idade) in [ano + 10, ano + 5, ano].iter().enumerate() {
        ids_velhos.push(
            repo.registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "terminal".to_owned(),
                acao: format!("velha.{i}"),
                pessoa: "ana".to_owned(),
                area_id: AREA_PADRAO.to_owned(),
                alvo: String::new(),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: json!({}),
                criado_em: agora - idade,
            })
            .await?,
        );
    }
    let mut ids_novos = Vec::new();
    for (categoria, idade) in [("prompt", ano - 3600), ("catalogo", 0)] {
        ids_novos.push(
            repo.registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: categoria.to_owned(),
                acao: format!("{categoria}.teste"),
                pessoa: "ana".to_owned(),
                area_id: AREA_PADRAO.to_owned(),
                alvo: String::new(),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: json!({}),
                criado_em: agora - idade,
            })
            .await?,
        );
    }
    let fora = repo
        .registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: "inventada".to_owned(),
            acao: "x".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            alvo: String::new(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes: json!({}),
            criado_em: agora,
        })
        .await;
    assert!(fora.is_err(), "categoria fora do CHECK deve ser recusada");

    // DELETE direto de linha com menos de 365 dias: o gatilho barra.
    let res_del = sqlx::query("DELETE FROM auditoria_c5 WHERE id = ?1")
        .bind(ids_novos[0])
        .execute(repo.pool_eventos())
        .await;
    let msg = res_del
        .err()
        .ok_or("DELETE de linha recente deveria ser barrado")?
        .to_string();
    assert!(msg.contains("auditoria_c5.somente_acrescimo"), "{msg}");

    // Purga em lote: 2 por chamada, depois 1, depois 0; só as 3 velhas saem.
    assert_eq!(repo.purgar_auditoria_c5_antiga(agora, 2).await?, 2);
    assert_eq!(repo.purgar_auditoria_c5_antiga(agora, 2).await?, 1);
    assert_eq!(repo.purgar_auditoria_c5_antiga(agora, 2).await?, 0);
    let restantes: Vec<i64> = sqlx::query_scalar("SELECT id FROM auditoria_c5 ORDER BY id")
        .fetch_all(repo.pool_eventos())
        .await?;
    assert_eq!(restantes, ids_novos);
    // `agora_s` à frente do relógio do banco não faz a purga esbarrar no gatilho.
    assert_eq!(
        repo.purgar_auditoria_c5_antiga(agora + 10 * ano, LOTE_MAX_PURGA_AUDITORIA_C5)
            .await?,
        0
    );
    // A sequência segue depois da purga (AUTOINCREMENT nunca reusa id).
    let id_seguinte = repo
        .registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: "cofre".to_owned(),
            acao: "depois.da.purga".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            alvo: String::new(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes: json!({}),
            criado_em: agora,
        })
        .await?;
    assert!(id_seguinte > ids_novos[1]);
    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 3. Uploads: titularidade anti-oráculo 404, fatias <= 8 MiB, CAS, 507, TTL
// =========================================================================

#[tokio::test]
async fn uploads_fluxo_completo_seguranca_expiracao_e_teto_global_disco() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let ctx = ctx_membro(PapelArea::Operador);
    let aditivas = RegrasCaminhoAditivas::default();

    let conteudo = b"conteudo de teste para upload atomico c5";
    let sha = sha256_hex(conteudo);
    let mut pedido =
        pedido_upload_drive("ana", Some("dev-1"), "docs/nota.txt", conteudo.len() as u64);
    pedido.sha256_esperado = Some(sha.clone());

    let sessao = repo
        .iniciar_upload(&ctx, &pedido, &opcoes_upload_folga(), AGORA_BASE, &aditivas)
        .await?;
    assert_eq!(sessao.estado, EstadoSessaoUpload::Aberta);
    assert_eq!(sessao.offset_bytes, 0);

    // Anti-oráculo 404: outra pessoa ou outro aparelho recebe 404 (não 403).
    let err_outro_user = repo
        .consultar_upload_titular(&sessao.upload_id, "bruno", Some("dev-1"), AGORA_BASE + 1)
        .await;
    assert_eq!(err_outro_user.err().map(|e| e.status), Some(404));

    let err_outro_dev = repo
        .consultar_upload_titular(&sessao.upload_id, "ana", Some("dev-2"), AGORA_BASE + 1)
        .await;
    assert_eq!(err_outro_dev.err().map(|e| e.status), Some(404));

    // Fatia > 8 MiB rejeitada (413) e Content-Type errado rejeitado (415).
    let err_ct = repo
        .aplicar_fatia_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            "text/plain",
            0,
            10,
            AGORA_BASE + 2,
        )
        .await;
    assert_eq!(err_ct.err().map(|e| e.status), Some(415));

    let err_fatia_grande = repo
        .aplicar_fatia_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            0,
            8 * 1024 * 1024 + 1,
            AGORA_BASE + 2,
        )
        .await;
    assert_eq!(err_fatia_grande.err().map(|e| e.status), Some(413));

    // Offset errado devolve 409.
    let err_offset = repo
        .aplicar_fatia_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            5,
            10,
            AGORA_BASE + 2,
        )
        .await;
    assert_eq!(err_offset.err().map(|e| e.status), Some(409));

    // Aplicar duas fatias válidas.
    let metade = (conteudo.len() / 2) as u64;
    let resto = (conteudo.len() as u64) - metade;
    let s1 = repo
        .aplicar_fatia_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            0,
            metade,
            AGORA_BASE + 3,
        )
        .await?;
    assert_eq!(s1.offset_bytes, metade);

    // Concluir incompleto devolve 409.
    let err_incompleto = repo
        .concluir_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            &sha,
            false,
            AGORA_BASE + 4,
            &[],
        )
        .await;
    assert_eq!(err_incompleto.err().map(|e| e.status), Some(409));

    let s2 = repo
        .aplicar_fatia_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            metade,
            resto,
            AGORA_BASE + 5,
        )
        .await?;
    assert_eq!(s2.offset_bytes, conteudo.len() as u64);

    // SHA-256 divergente devolve 422 e mantém sessão aberta.
    let err_sha = repo
        .concluir_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            &sha256_hex(b"outro-conteudo"),
            false,
            AGORA_BASE + 6,
            &[],
        )
        .await;
    assert_eq!(err_sha.err().map(|e| e.status), Some(422));

    // Conclusão válida CAS aberta -> concluida.
    let concl = repo
        .concluir_upload_cas(
            &sessao.upload_id,
            "ana",
            Some("dev-1"),
            &sha,
            true,
            AGORA_BASE + 7,
            &[],
        )
        .await?;
    assert_eq!(concl.acao, AcaoConclusaoUpload::SubstituirExistente);
    assert_eq!(concl.sha256_final, sha);

    // Cancelar upload já concluído deve falhar com 409 (CAS exige estado='aberta').
    let err_cancel_concl = repo
        .cancelar_upload_cas(&sessao.upload_id, "ana", Some("dev-1"))
        .await;
    assert_eq!(err_cancel_concl.err().map(|e| e.status), Some(409));

    // Teto global prevalece sobre cota de pessoa (4 GiB com 2 paralelos -> 507 se disco >= 85% / < 10% livre).
    let opcoes_disco_cheio = OpcoesReservaUploadRepo {
        capacidade_total_bytes: 100 * 1024 * 1024 * 1024,
        usado_atual_bytes: 86 * 1024 * 1024 * 1024,
        dois_paralelos_habilitados: true,
        teto_drive_custom: None,
        nome_arquivo: Some("grande.bin".to_owned()),
        arquivo_local_id: None,
        teto_ocupacao_volume_pct: None,
    };
    let pedido_grande = pedido_upload_drive("ana", Some("dev-1"), "docs/grande.bin", 1024 * 1024);
    let err_507 = repo
        .iniciar_upload(
            &ctx,
            &pedido_grande,
            &opcoes_disco_cheio,
            AGORA_BASE + 10,
            &aditivas,
        )
        .await;
    let err_507 = err_507
        .err()
        .ok_or("disco a 86% recusa com o teto de 85%")?;
    assert_eq!(err_507.status, 507);
    assert_eq!(err_507.codigo, "armazenamento.espaco_insuficiente");
    assert!(err_507.mensagem.contains("85%"), "{}", err_507.mensagem);
    assert!(
        err_507.mensagem.contains("86% ocupado"),
        "{}",
        err_507.mensagem
    );
    let det = err_507.detalhes.as_deref().ok_or("detalhes da ocupação")?;
    assert_eq!(det["ocupado_pct"], 86);
    assert_eq!(det["teto_ocupacao_pct"], 85);

    // Leo: a instalação cujo volume é o disco inteiro da máquina sobe o teto; o mesmo
    // disco a 86% passa com 95%, e o teto acima de 98% fica em 98% (disco a 99% recusa).
    let mut opcoes_teto_95 = opcoes_disco_cheio.clone();
    opcoes_teto_95.teto_ocupacao_volume_pct = Some(95);
    let s_95 = repo
        .iniciar_upload(
            &ctx,
            &pedido_upload_drive("ana", Some("dev-1"), "docs/teto95.bin", 1024 * 1024),
            &opcoes_teto_95,
            AGORA_BASE + 11,
            &aditivas,
        )
        .await?;
    repo.cancelar_upload_cas(&s_95.upload_id, "ana", Some("dev-1"))
        .await?;
    let mut opcoes_99 = opcoes_disco_cheio.clone();
    opcoes_99.usado_atual_bytes = 99 * 1024 * 1024 * 1024 - 1;
    opcoes_99.teto_ocupacao_volume_pct = Some(100);
    let err_99 = repo
        .iniciar_upload(
            &ctx,
            &pedido_upload_drive("ana", Some("dev-1"), "docs/teto100.bin", 1024),
            &opcoes_99,
            AGORA_BASE + 12,
            &aditivas,
        )
        .await
        .err()
        .ok_or("teto acima de 98% fica em 98%")?;
    assert_eq!(err_99.status, 507);
    assert_eq!(
        err_99
            .detalhes
            .as_deref()
            .map(|d| d["teto_ocupacao_pct"].clone()),
        Some(serde_json::json!(98))
    );

    // Expiração por ociosidade (30 min sem PATCH) e recuo de relógio fail-closed.
    let p_ocioso = pedido_upload_drive("ana", Some("dev-1"), "docs/ocioso.txt", 100);
    let s_ocioso = repo
        .iniciar_upload(
            &ctx,
            &p_ocioso,
            &opcoes_upload_folga(),
            AGORA_BASE + 20,
            &aditivas,
        )
        .await?;
    // Recuo de relógio -> fail-closed expirada.
    let err_recuo = repo
        .aplicar_fatia_upload_cas(
            &s_ocioso.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            0,
            10,
            AGORA_BASE + 10,
        )
        .await;
    assert!(matches!(err_recuo.err().map(|e| e.status), Some(404 | 410)));

    // Expiração por 30 min sem PATCH + limpeza em lote.
    let p_ttl = pedido_upload_drive("ana", Some("dev-1"), "docs/ttl.txt", 100);
    let s_ttl = repo
        .iniciar_upload(
            &ctx,
            &p_ttl,
            &opcoes_upload_folga(),
            AGORA_BASE + 30,
            &aditivas,
        )
        .await?;
    let limpos = repo
        .limpar_uploads_expirados(AGORA_BASE + 30 + TTL_OCIOSIDADE_UPLOAD_S + 1)
        .await?;
    assert!(limpos >= 1);
    let err_exp = repo
        .consultar_upload_titular(
            &s_ttl.upload_id,
            "ana",
            Some("dev-1"),
            AGORA_BASE + 30 + TTL_OCIOSIDADE_UPLOAD_S + 2,
        )
        .await;
    assert!(matches!(err_exp.err().map(|e| e.status), Some(404 | 410)));

    // Expiração absoluta 24h mesmo com PATCH recente.
    let p_abs = pedido_upload_drive("ana", Some("dev-1"), "docs/abs.txt", 100);
    let s_abs = repo
        .iniciar_upload(
            &ctx,
            &p_abs,
            &opcoes_upload_folga(),
            AGORA_BASE + 100,
            &aditivas,
        )
        .await?;
    let err_abs = repo
        .aplicar_fatia_upload_cas(
            &s_abs.upload_id,
            "ana",
            Some("dev-1"),
            "application/offset+octet-stream",
            0,
            10,
            AGORA_BASE + 100 + TTL_ABSOLUTO_UPLOAD_S + 1,
        )
        .await;
    assert!(matches!(err_abs.err().map(|e| e.status), Some(404 | 410)));

    // Cancelar sessão aberta funciona uma única vez.
    let p_canc = pedido_upload_drive("ana", Some("dev-1"), "docs/canc.txt", 100);
    let s_canc = repo
        .iniciar_upload(
            &ctx,
            &p_canc,
            &opcoes_upload_folga(),
            AGORA_BASE + 200,
            &aditivas,
        )
        .await?;
    repo.cancelar_upload_cas(&s_canc.upload_id, "ana", Some("dev-1"))
        .await?;
    let err_canc2 = repo
        .cancelar_upload_cas(&s_canc.upload_id, "ana", Some("dev-1"))
        .await;
    assert_eq!(err_canc2.err().map(|e| e.status), Some(409));

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 4. Uploads: concorrência paralela (tokio::join!) — 8/pessoa, 64/global, PATCH & concluir/cancelar CAS
// =========================================================================

#[tokio::test]
async fn uploads_concorrencia_paralela_cotas_e_cas() -> Res {
    let (_dir1, repo_pessoa) = criar_ambiente_c5().await?;
    let ctx = ctx_membro(PapelArea::Operador);
    let aditivas = RegrasCaminhoAditivas::default();
    let opcoes = opcoes_upload_folga();

    // (a1) 16 reservas simultâneas para a mesma pessoa -> exatamente 8 Ok e 8 Err(429).
    let peds: Vec<_> = (0..16)
        .map(|i| pedido_upload_drive("ana", None, &format!("p/{i}.txt"), 1024))
        .collect();
    let (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15) = tokio::join!(
        repo_pessoa.iniciar_upload(&ctx, &peds[0], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[1], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[2], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[3], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[4], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[5], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[6], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[7], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[8], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[9], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[10], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[11], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[12], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[13], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[14], &opcoes, AGORA_BASE, &aditivas),
        repo_pessoa.iniciar_upload(&ctx, &peds[15], &opcoes, AGORA_BASE, &aditivas),
    );
    let lote_pessoa = [
        r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, r13, r14, r15,
    ];
    let ok_pessoa = lote_pessoa.iter().filter(|r| r.is_ok()).count();
    let err_429_pessoa = lote_pessoa
        .iter()
        .filter(|r| matches!(r, Err(e) if e.status == 429))
        .count();
    assert_eq!(ok_pessoa, 8, "teto atômico de 8 uploads por pessoa");
    assert_eq!(err_429_pessoa, 8, "excedentes devem receber 429");

    // (a2) PATCH offset CAS paralelo no mesmo upload (16 concorrentes no offset 0 -> 1 Ok + 15 Err 409).
    let primeiro_upload = match lote_pessoa.into_iter().find_map(Result::ok) {
        Some(s) => s,
        None => return Err("nenhum upload foi aberto".into()),
    };
    let uid = primeiro_upload.upload_id.as_str();
    let (p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15) = tokio::join!(
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
        repo_pessoa.aplicar_fatia_upload_cas(
            uid,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            1024,
            AGORA_BASE + 1
        ),
    );
    let patches = [
        p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15,
    ];
    assert_eq!(patches.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        patches
            .iter()
            .filter(|r| matches!(r, Err(e) if e.status == 409))
            .count(),
        15
    );

    // (d1) Corrida paralela concluir vs concluir (8 concorrentes) -> exatamente 1 Ok + 7 Err(409).
    let sha_fake = sha256_hex(b"qualquer");
    let (c0, c1, c2, c3, c4, c5, c6, c7) = tokio::join!(
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
        repo_pessoa.concluir_upload_cas(uid, "ana", None, &sha_fake, false, AGORA_BASE + 2, &[]),
    );
    let concls = [c0, c1, c2, c3, c4, c5, c6, c7];
    assert_eq!(concls.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        concls
            .iter()
            .filter(|r| matches!(r, Err(e) if e.status == 409))
            .count(),
        7
    );

    // (d2) Corrida paralela concluir vs cancelar no mesmo upload pronto -> exatamente 1 vencedor e 1 Err(409).
    let s_corrida = repo_pessoa
        .iniciar_upload(
            &ctx,
            &pedido_upload_drive("ana", None, "p/corrida.txt", 16),
            &opcoes,
            AGORA_BASE + 3,
            &aditivas,
        )
        .await?;
    repo_pessoa
        .aplicar_fatia_upload_cas(
            &s_corrida.upload_id,
            "ana",
            None,
            "application/offset+octet-stream",
            0,
            16,
            AGORA_BASE + 4,
        )
        .await?;
    let (res_concluir, res_cancelar) = tokio::join!(
        repo_pessoa.concluir_upload_cas(
            &s_corrida.upload_id,
            "ana",
            None,
            &sha_fake,
            false,
            AGORA_BASE + 5,
            &[],
        ),
        repo_pessoa.cancelar_upload_cas(&s_corrida.upload_id, "ana", None),
    );
    let vencedores = usize::from(res_concluir.is_ok()) + usize::from(res_cancelar.is_ok());
    assert_eq!(
        vencedores, 1,
        "concluir vs cancelar deve ter exatamente 1 vencedor"
    );
    let perdedor_409 = matches!(&res_concluir, Err(e) if e.status == 409)
        || matches!(&res_cancelar, Err(e) if e.status == 409);
    assert!(perdedor_409, "perdedor da corrida CAS deve receber 409");

    // (a3) Teto global atômico de 64 uploads simultâneos (80 concorrentes simultâneos entre 10 pessoas).
    let (_dir2, repo_global) = criar_ambiente_c5().await?;
    let (ok_global, err_429_global): (usize, usize) = LocalSet::new()
        .run_until(async {
            let barreira = Arc::new(Barrier::new(80));
            let mut handles = Vec::with_capacity(80);
            for pessoa_idx in 0..10 {
                for slot in 0..8 {
                    let repo_cl = repo_global.clone();
                    let ctx_cl = ctx.clone();
                    let op_cl = opcoes.clone();
                    let ad_cl = aditivas.clone();
                    let b_cl = Arc::clone(&barreira);
                    let pedido = pedido_upload_drive(
                        &format!("user-{pessoa_idx}"),
                        None,
                        &format!("g/{pessoa_idx}-{slot}.txt"),
                        512,
                    );
                    handles.push(tokio::task::spawn_local(async move {
                        b_cl.wait().await;
                        repo_cl
                            .iniciar_upload(&ctx_cl, &pedido, &op_cl, AGORA_BASE, &ad_cl)
                            .await
                    }));
                }
            }
            let mut ok = 0usize;
            let mut err_429 = 0usize;
            for h in handles {
                match h.await? {
                    Ok(_) => ok += 1,
                    Err(e) if e.status == 429 => err_429 += 1,
                    Err(e) => {
                        return Err::<_, Box<dyn std::error::Error>>(
                            format!("erro inesperado no teto global upload: {e:?}").into(),
                        );
                    }
                }
            }
            Ok((ok, err_429))
        })
        .await?;
    assert_eq!(ok_global, 64, "teto global atômico de 64 sessões de upload");
    assert_eq!(err_429_global, 16, "16 excedentes devem receber 429");

    repo_pessoa.verificar_integridade_bancos().await?;
    repo_global.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 5. arquivos_estado_previa (C5-15.2, <= 1 MiB, expiração fail-closed)
// =========================================================================

#[tokio::test]
async fn arquivos_estado_previa_teto_1mib_e_expiracao_fail_closed() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let ctx_ana = ctx_membro(PapelArea::Operador);
    let aditivas = RegrasCaminhoAditivas::default();

    // Teto exato de 1 MiB aceito; 1 MiB + 1 rejeitado (413).
    let blob_max = vec![0xABu8; PREVIA_ISOLADA_ESTADO_MAX_BYTES];
    let gravado = repo
        .gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/site",
            &blob_max,
            AGORA_BASE,
            600,
            &aditivas,
        )
        .await?;
    assert_eq!(gravado.dados_blob.len(), PREVIA_ISOLADA_ESTADO_MAX_BYTES);

    let blob_estourado = vec![0xCDu8; PREVIA_ISOLADA_ESTADO_MAX_BYTES + 1];
    let err_413 = repo
        .gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/site",
            &blob_estourado,
            AGORA_BASE,
            600,
            &aditivas,
        )
        .await;
    assert_eq!(err_413.err().map(|e| e.status), Some(413));

    // Leitura válida dentro da janela.
    let lido = repo
        .ler_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/site",
            AGORA_BASE + 100,
            &aditivas,
        )
        .await?;
    assert!(lido.is_some());

    // Recuo de relógio -> fail-closed (None e limpeza condicional dentro da tx).
    let lido_recuo = repo
        .ler_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/site",
            AGORA_BASE - 1,
            &aditivas,
        )
        .await?;
    assert!(lido_recuo.is_none());

    // Grava nova entrada e confirma limpeza em lote após TTL via limpar_estados_previa_expirados.
    let _g2 = repo
        .gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/outro",
            b"{}",
            AGORA_BASE,
            600,
            &aditivas,
        )
        .await?;
    let removidos = repo
        .limpar_estados_previa_expirados(AGORA_BASE + 601)
        .await?;
    assert_eq!(removidos, 1);

    let lido_exp = repo
        .ler_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/outro",
            AGORA_BASE + 602,
            &aditivas,
        )
        .await?;
    assert!(lido_exp.is_none());

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 6. Versões automáticas, sync GitHub (orq-envio) e proteção ARQ-34
// =========================================================================

#[tokio::test]
async fn versoes_marcas_turno_sync_github_e_protecao_arq34() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);

    // Marcas de turno (gravar / ler / remover).
    let marcas = vec![MarcaArquivoTurno {
        caminho: "src/main.rs".to_owned(),
        tamanho: 420,
        mtime_ns: 1_780_000_000_000_000_000,
        sha256_parcial: sha256_hex(b"fn main() {}"),
    }];
    let gravada = repo
        .gravar_marca_turno(AREA_PADRAO, "sess-1", "turno-1", "ana", &marcas, AGORA_BASE)
        .await?;
    assert_eq!(gravada.marcas.len(), 1);
    let lida = repo
        .ler_marca_turno(AREA_PADRAO, "sess-1", "turno-1")
        .await?;
    assert_eq!(lida.as_ref().map(|m| m.marcas.len()), Some(1));
    assert!(
        repo.remover_marca_turno(AREA_PADRAO, "sess-1", "turno-1")
            .await?
    );
    assert!(
        repo.ler_marca_turno(AREA_PADRAO, "sess-1", "turno-1")
            .await?
            .is_none()
    );

    // Sync config: rejeita membro comum (403) e URL com credencial '@'.
    let cfg_ok = ConfigSyncArea {
        habilitado: true,
        pausado: false,
        remoto_url: "https://github.com/org/trabalho.git".to_owned(),
        ramo: "main".to_owned(),
        intervalo_min: 5,
        modo_integracao: ModoIntegracaoSync::FfOnly,
        cofre_ref: None,
    };
    let err_membro = repo
        .salvar_sync_config(
            &ctx_membro(PapelArea::Operador),
            AREA_PADRAO,
            &cfg_ok,
            None,
            AGORA_BASE,
        )
        .await;
    assert_eq!(err_membro.err().map(|e| e.status), Some(403));

    let salvo = repo
        .salvar_sync_config(&admin, AREA_PADRAO, &cfg_ok, None, AGORA_BASE)
        .await?;
    assert_eq!(salvo.estado, EstadoSync::Ok);

    // ETag obsoleto devolve 409.
    let err_etag = repo
        .salvar_sync_config(
            &admin,
            AREA_PADRAO,
            &cfg_ok,
            Some("\"etag-errada\""),
            AGORA_BASE + 1,
        )
        .await;
    assert_eq!(err_etag.err().map(|e| e.status), Some(409));

    // Iniciar rodada CAS + rate-limit 1/15s + deduplicação de aviso de erro.
    let rodando = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 10)
        .await?;
    assert_eq!(rodando.estado, EstadoSync::Rodando);
    let token_r1 = rodando
        .rodada_token
        .as_deref()
        .ok_or("rodada_token deve estar preenchido ao iniciar rodada")?;
    assert_eq!(rodando.rodada_iniciada_em, Some(AGORA_BASE + 10));

    let err_ja_rodando = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 11)
        .await;
    assert_eq!(err_ja_rodando.err().map(|e| e.status), Some(409));

    let (pos_erro1, emitir1) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            token_r1,
            EstadoSync::PausadoErro,
            None,
            Some("erro de rede remoto"),
            AGORA_BASE + 12,
        )
        .await?;
    assert_eq!(pos_erro1.estado, EstadoSync::PausadoErro);
    assert_eq!(pos_erro1.rodada_token, None);
    assert_eq!(pos_erro1.rodada_iniciada_em, None);
    assert!(emitir1, "primeiro erro deve emitir aviso");

    // Reabilitar para rodar e confirmar rate-limit de 15 s.
    let mut cfg_ok2 = cfg_ok.clone();
    cfg_ok2.intervalo_min = 10;
    let reab = repo
        .salvar_sync_config(
            &admin,
            AREA_PADRAO,
            &cfg_ok2,
            Some(&pos_erro1.etag),
            AGORA_BASE + 13,
        )
        .await?;
    assert_eq!(reab.estado, EstadoSync::Ok);

    // Rate-limit 1/15 s: tentativa a +20 (apenas 8 s após +12) recebe 429; a +30 passa.
    let err_rate_cedo = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 20)
        .await;
    assert_eq!(err_rate_cedo.err().map(|e| e.status), Some(429));

    let r2 = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 30)
        .await?;
    let token_r2 = r2
        .rodada_token
        .as_deref()
        .ok_or("rodada_token deve estar preenchido na rodada 2")?;
    let (pos_ok, _) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            token_r2,
            EstadoSync::Ok,
            Some("abcdef1234567890"),
            None,
            AGORA_BASE + 31,
        )
        .await?;
    assert_eq!(pos_ok.ultimo_commit.as_deref(), Some("abcdef1234567890"));

    let err_rate = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 35)
        .await;
    assert_eq!(err_rate.err().map(|e| e.status), Some(429));

    // Pausa e retomada.
    let pausado = repo
        .alternar_pausa_sync(&admin, AREA_PADRAO, true, AGORA_BASE + 50)
        .await?;
    assert_eq!(pausado.estado, EstadoSync::Pausado);
    let retomado = repo
        .alternar_pausa_sync(&admin, AREA_PADRAO, false, AGORA_BASE + 51)
        .await?;
    assert_eq!(retomado.estado, EstadoSync::Ok);

    // ARQ-34: área só com admin não está protegida; ao adicionar membro operador, passa a ser protegida.
    repo.definir_membro_area(
        AREA_PADRAO,
        "leo",
        PapelArea::Administrador,
        "leo",
        AGORA_BASE,
    )
    .await?;
    assert!(!repo.area_tem_historico_protegido(AREA_PADRAO).await?);

    repo.definir_membro_area(
        AREA_PADRAO,
        "ana",
        PapelArea::Operador,
        "leo",
        AGORA_BASE + 1,
    )
    .await?;
    assert!(repo.area_tem_historico_protegido(AREA_PADRAO).await?);

    // Admin sem Nível 3 e membro são bloqueados (403) e auditados; admin humano com Nível 3 passa.
    let err_arq34_sem_n3 = repo
        .verificar_operacao_historico_area(
            &ctx_admin(false),
            AREA_PADRAO,
            "leo",
            OperacaoHistoricoGit::PushForce,
            AGORA_BASE + 60,
        )
        .await;
    assert_eq!(err_arq34_sem_n3.err().map(|e| e.status), Some(403));

    let err_arq34_membro = repo
        .verificar_operacao_historico_area(
            &ctx_membro(PapelArea::Operador),
            AREA_PADRAO,
            "ana",
            OperacaoHistoricoGit::ResetHard,
            AGORA_BASE + 61,
        )
        .await;
    assert_eq!(err_arq34_membro.err().map(|e| e.status), Some(403));

    repo.verificar_operacao_historico_area(
        &admin,
        AREA_PADRAO,
        "leo",
        OperacaoHistoricoGit::PushForce,
        AGORA_BASE + 62,
    )
    .await?;

    let auds = repo
        .listar_auditoria_c5(Some("historico_protegido"), Some(AREA_PADRAO), 10)
        .await?;
    assert_eq!(auds.len(), 2);
    assert!(auds.iter().any(|a| a.pessoa == "leo"));
    assert!(auds.iter().any(|a| a.pessoa == "ana"));

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 7. Terminal: dono estrito (403 inclusive admin alheio), revogação, auditoria sem teclas
// =========================================================================

#[tokio::test]
async fn terminal_sessoes_dono_estrito_revogacao_auditoria_sem_teclas() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();

    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let ctx_admin_leo = ctx_terminal("leo", PapelConta::Administrador, PapelArea::Administrador);

    let pedido = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-1".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: Some("projetos".to_owned()),
        cols: 120,
        rows: 36,
    };

    let sessao = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE, &aditivas)
        .await?;
    assert_eq!(sessao.estado, EstadoTerminalPersistido::Ativa);
    assert_eq!(sessao.pessoa, "ana");

    // Dono consegue consultar e redimensionar.
    let consultada = repo
        .consultar_sessao_terminal(
            &ctx_ana,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            AGORA_BASE + 4,
        )
        .await?;
    assert_eq!(consultada.cols, 120);

    let redim = repo
        .redimensionar_sessao_terminal(
            &ctx_ana,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            140,
            40,
            AGORA_BASE + 5,
        )
        .await?;
    assert_eq!((redim.cols, redim.rows), (140, 40));

    // Admin alheio (`leo`) NÃO pode consultar, redimensionar nem encerrar sessão de `ana` -> 403!
    assert_eq!(
        repo.consultar_sessao_terminal(
            &ctx_admin_leo,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            AGORA_BASE + 5,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.redimensionar_sessao_terminal(
            &ctx_admin_leo,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            80,
            24,
            AGORA_BASE + 6,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.encerrar_sessao_terminal(
            &ctx_admin_leo,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            Some(0),
            MotivoEncerramentoTerminal::FechadoPeloUsuario,
            AGORA_BASE + 7,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    // Dono encerra normalmente.
    let aud_fim = repo
        .encerrar_sessao_terminal(
            &ctx_ana,
            AREA_PADRAO,
            &sessao.sessao_term_id,
            Some(0),
            MotivoEncerramentoTerminal::FechadoPeloUsuario,
            AGORA_BASE + 10,
        )
        .await?;
    assert_eq!(aud_fim.codigo_saida, Some(0));

    // Revogação em lote por pessoa e por área + colheita de expiradas (inclusive recuo de relógio).
    let _s_p1 = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 20, &aditivas)
        .await?;
    let _s_p2 = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 21, &aditivas)
        .await?;
    let rev_pessoa = repo
        .revogar_sessoes_terminal_pessoa("ana", AGORA_BASE + 25)
        .await?;
    assert_eq!(rev_pessoa.len(), 2);

    let _s_a1 = repo
        .abrir_sessao_terminal(
            &ctx_admin_leo,
            &politica,
            &pedido,
            AGORA_BASE + 30,
            &aditivas,
        )
        .await?;
    let rev_area = repo
        .revogar_sessoes_terminal_area(AREA_PADRAO, AGORA_BASE + 35)
        .await?;
    assert_eq!(rev_area.len(), 1);

    // C5-27.4: sessão nasce com 0 clientes (só /fluxo ou /ws conta como cliente);
    // após conectar cliente, em T+1801 NÃO é colhida por ociosidade;
    // após desconectar e permanecer sem cliente por > ociosidade_s, É colhida.
    let s_exp = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 40, &aditivas)
        .await?;
    assert_eq!(s_exp.clientes_conectados, 0);
    assert_eq!(s_exp.sem_cliente_desde, Some(AGORA_BASE + 40));
    let s_exp_con = repo
        .conectar_cliente_terminal(
            &ctx_ana,
            AREA_PADRAO,
            &s_exp.sessao_term_id,
            AGORA_BASE + 41,
        )
        .await?;
    assert_eq!(s_exp_con.clientes_conectados, 1);
    assert_eq!(s_exp_con.sem_cliente_desde, None);
    let colhidas_com_cliente = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE + 40 + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(
        colhidas_com_cliente.len(),
        0,
        "sessão com cliente ativo não deve ser colhida por ociosidade"
    );
    let t_descon = AGORA_BASE + 40 + politica.ociosidade_s + 2;
    let apos_descon = repo
        .desconectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s_exp.sessao_term_id, t_descon)
        .await?;
    assert_eq!(apos_descon.clientes_conectados, 0);
    assert_eq!(apos_descon.sem_cliente_desde, Some(t_descon));
    let colhidas = repo
        .colher_sessoes_terminal_expiradas(&politica, t_descon + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colhidas.len(), 1);

    // Auditoria e eventos em `eventos.db` nunca contêm teclas ou saída bruta.
    let auds = repo
        .listar_auditoria_c5(Some("terminal"), Some(AREA_PADRAO), 50)
        .await?;
    assert!(!auds.is_empty());
    for a in &auds {
        assert!(!a.detalhes_json.contains("teclas"));
        assert!(!a.detalhes_json.contains("saida_bruta"));
    }

    let drenados = repo
        .drenar_eventos_outbox(AGORA_BASE + 40 + politica.ociosidade_s + 2)
        .await?;
    assert!(drenados > 0);
    let evs = repo
        .listar_eventos_consumo_c5(Some(AREA_PADRAO), None, 50)
        .await?;
    assert!(!evs.is_empty());
    for ev in &evs {
        assert!(!ev.envelope_json.contains("teclas"));
        assert!(!ev.envelope_json.contains("saida_bruta"));
    }

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 8. Terminal: concorrência paralela (tokio::join!) — tetos 8/pessoa, 16/área, 32/nó
// =========================================================================

#[tokio::test]
async fn terminal_sessoes_concorrencia_paralela_tetos_8_16_32() -> Res {
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();

    // (b1) 8 por pessoa: 16 aberturas concorrentes via tokio::join! -> 8 Ok + 8 Err(429).
    let (_d1, repo1) = criar_ambiente_c5().await?;
    repo1
        .definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let ped1 = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "no-1".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 80,
        rows: 24,
    };
    let (t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15) = tokio::join!(
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
        repo1.abrir_sessao_terminal(&ctx_ana, &politica, &ped1, AGORA_BASE, &aditivas),
    );
    let r_p = [
        t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15,
    ];
    assert_eq!(r_p.iter().filter(|r| r.is_ok()).count(), 8);
    assert_eq!(
        r_p.iter()
            .filter(
                |r| matches!(r, Err(e) if e.status == 429 && e.codigo == "terminal.limite_sessoes")
            )
            .count(),
        8
    );

    // (b2) 16 por área: 24 concorrentes entre 4 pessoas (6 cada) na mesma área -> 16 Ok + 8 Err(429).
    let (_d2, repo2) = criar_ambiente_c5().await?;
    for p_idx in 0..4 {
        semear_conta_c5(repo2.pool_nucleo(), &format!("u-area-{p_idx}"), "usuario").await?;
        repo2
            .definir_membro_area(
                AREA_PADRAO,
                &format!("u-area-{p_idx}"),
                PapelArea::Operador,
                "leo",
                AGORA_BASE,
            )
            .await?;
    }
    let (ok_area, err_area): (usize, usize) = LocalSet::new()
        .run_until(async {
            let barreira = Arc::new(Barrier::new(24));
            let mut handles_area = Vec::with_capacity(24);
            for p_idx in 0..4 {
                for _ in 0..6 {
                    let repo_cl = repo2.clone();
                    let ctx_p = ctx_terminal(
                        &format!("u-area-{p_idx}"),
                        PapelConta::Membro,
                        PapelArea::Operador,
                    );
                    let pol_cl = politica.clone();
                    let ped_cl = ped1.clone();
                    let ad_cl = aditivas.clone();
                    let b_cl = Arc::clone(&barreira);
                    handles_area.push(tokio::task::spawn_local(async move {
                        b_cl.wait().await;
                        repo_cl
                            .abrir_sessao_terminal(&ctx_p, &pol_cl, &ped_cl, AGORA_BASE, &ad_cl)
                            .await
                    }));
                }
            }
            let mut ok = 0usize;
            let mut err = 0usize;
            for h in handles_area {
                match h.await? {
                    Ok(_) => ok += 1,
                    Err(e) if e.status == 429 && e.codigo == "terminal.limite_sessoes" => err += 1,
                    Err(e) => {
                        return Err::<_, Box<dyn std::error::Error>>(
                            format!("erro inesperado teto área terminal: {e:?}").into(),
                        );
                    }
                }
            }
            Ok((ok, err))
        })
        .await?;
    assert_eq!(ok_area, 16);
    assert_eq!(err_area, 8);

    // (b3) 32 por nó: 44 concorrentes entre 6 pessoas e 4 áreas no mesmo nó -> 32 Ok + 12 Err(429).
    let (_d3, repo3) = criar_ambiente_c5().await?;
    for a_idx in 0..4 {
        let area_id = format!("area-{a_idx}");
        repo3
            .garantir_area_minima(
                &area_id,
                &format!("Área {a_idx}"),
                &format!("areas/area-{a_idx}"),
                false,
                AGORA_BASE,
            )
            .await?;
        for u_idx in 0..6 {
            semear_conta_c5(repo3.pool_nucleo(), &format!("u-no-{u_idx}"), "usuario").await?;
            repo3
                .definir_membro_area(
                    &area_id,
                    &format!("u-no-{u_idx}"),
                    PapelArea::Operador,
                    "leo",
                    AGORA_BASE,
                )
                .await?;
        }
    }
    let (ok_no, err_no): (usize, usize) = LocalSet::new()
        .run_until(async {
            let barreira = Arc::new(Barrier::new(44));
            let mut handles_no = Vec::with_capacity(44);
            for i in 0..44 {
                let repo_cl = repo3.clone();
                let pessoa = format!("u-no-{}", i % 6);
                let area = format!("area-{}", i % 4);
                let ctx_p = ctx_terminal(&pessoa, PapelConta::Membro, PapelArea::Operador);
                let pol_cl = politica.clone();
                let ped = PedidoAbrirTerminalRepo {
                    area_id: area.clone(),
                    no_id: "no-unico".to_owned(),
                    raiz_area: format!("/srv/areas/{area}"),
                    pasta_rel_bruta: None,
                    cols: 80,
                    rows: 24,
                };
                let ad_cl = aditivas.clone();
                let b_cl = Arc::clone(&barreira);
                handles_no.push(tokio::task::spawn_local(async move {
                    b_cl.wait().await;
                    repo_cl
                        .abrir_sessao_terminal(&ctx_p, &pol_cl, &ped, AGORA_BASE, &ad_cl)
                        .await
                }));
            }
            let mut ok = 0usize;
            let mut err = 0usize;
            for h in handles_no {
                match h.await? {
                    Ok(_) => ok += 1,
                    Err(e) if e.status == 429 && e.codigo == "terminal.limite_sessoes" => err += 1,
                    Err(e) => {
                        return Err::<_, Box<dyn std::error::Error>>(
                            format!("erro inesperado teto nó terminal: {e:?}").into(),
                        );
                    }
                }
            }
            Ok((ok, err))
        })
        .await?;
    assert_eq!(ok_no, 32);
    assert_eq!(err_no, 12);

    repo1.verificar_integridade_bancos().await?;
    repo2.verificar_integridade_bancos().await?;
    repo3.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 9. Instruções fixas (C5-30) e Habilidades / Quarentena CAS (C5-31..34)
// =========================================================================

#[tokio::test]
async fn instrucoes_fixas_e_habilidades_quarentena_cas() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;

    // C5-30: sincronização idempotente por SHA-256.
    let mut entrada = EntradaInstrucoesFixas {
        nome_instalacao: "Empresa Exemplo".to_owned(),
        topologia: TopologiaInstalacao::Base,
        fuso_horario: "America/Sao_Paulo".to_owned(),
        papel: PapelConta::Administrador,
        apps_publicados: vec![],
    };
    let (ger1, mudou1) = repo
        .sincronizar_instrucoes_fixas(EscopoInstrucoes::Area, AREA_PADRAO, &entrada, AGORA_BASE)
        .await?;
    assert!(mudou1);
    let (ger2, mudou2) = repo
        .sincronizar_instrucoes_fixas(
            EscopoInstrucoes::Area,
            AREA_PADRAO,
            &entrada,
            AGORA_BASE + 5,
        )
        .await?;
    assert!(!mudou2);
    assert_eq!(ger1.sha256, ger2.sha256);

    entrada.apps_publicados.push(AppPublicadoInstrucao {
        nome: "Achados".to_owned(),
        slug: "achados".to_owned(),
        caminho_codigo: "apps/achados".to_owned(),
        caminho_dados: "/dados/achados".to_owned(),
        somente_leitura: false,
    });
    let (ger3, mudou3) = repo
        .sincronizar_instrucoes_fixas(
            EscopoInstrucoes::Area,
            AREA_PADRAO,
            &entrada,
            AGORA_BASE + 10,
        )
        .await?;
    assert!(mudou3);
    assert_ne!(ger3.sha256, ger1.sha256);
    let estado_inst = repo
        .obter_estado_instrucoes(EscopoInstrucoes::Area, AREA_PADRAO)
        .await?;
    assert_eq!(estado_inst.map(|e| e.hash_sha256), Some(ger3.sha256));

    // C5-31..34: semeadura das 6 habilidades de fábrica (idempotente).
    assert_eq!(
        repo.semear_habilidades_fabrica(AGORA_BASE).await?,
        SLUGS_FABRICA.len()
    );
    assert_eq!(repo.semear_habilidades_fabrica(AGORA_BASE + 1).await?, 0);

    // Quarentena + corrida paralela de instalação CAS (uso único da quarentena).
    let ped_insp = PedidoInspecaoHabilidade {
        ator_pessoa: "ana".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        origem: OrigemInstalacaoHabilidade::Arquivo,
        origem_ref: "pacote-financas.zip".to_owned(),
        escopo_alvo: EscopoAlvoHabilidade::Pessoal,
        area_id: None,
        pasta_rel: None,
        autor_origem: None,
        origem_url: None,
        commit_sha: None,
    };
    let quar = repo
        .registrar_quarentena_habilidade(
            &ped_insp,
            &pacote_habilidade_limpo("financas-extra", "1.0.0"),
            "/tmp/quar-financas",
            AGORA_BASE + 20,
        )
        .await?;

    let ped_inst = PedidoInstalacaoHabilidade {
        inspecao_id: quar.inspecao_id.clone(),
        resumo_sha256: quar.resumo_sha256.clone(),
        sobrescrever: false,
        aceitar_licenca_bloqueada: false,
    };
    let ctx_inst = ContextoInstalacaoHabilidade {
        ator_pessoa: "ana".to_owned(),
        papel: PapelConta::Membro,
        tipo_ator: TipoAtor::Pessoa,
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_ok: false,
        pode_escrever_area: true,
        agora_s: AGORA_BASE + 25,
        instalacao_existente: None,
    };
    let (i0, i1, i2, i3) = tokio::join!(
        repo.instalar_habilidade_da_quarentena(&ped_inst, &ctx_inst),
        repo.instalar_habilidade_da_quarentena(&ped_inst, &ctx_inst),
        repo.instalar_habilidade_da_quarentena(&ped_inst, &ctx_inst),
        repo.instalar_habilidade_da_quarentena(&ped_inst, &ctx_inst),
    );
    let insts = [i0, i1, i2, i3];
    assert_eq!(insts.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        insts
            .iter()
            .filter(|r| matches!(r, Err(e) if e.status == 409))
            .count(),
        3
    );
    let (hab_pessoal, _plano) = match insts.into_iter().find_map(Result::ok) {
        Some(v) => v,
        None => return Err("instalação da quarentena deveria ter um vencedor".into()),
    };
    assert_eq!(hab_pessoal.camada, CamadaHabilidade::Pessoal);

    // HAB-16: pessoais_qtd só para admin (contando pessoais do titular, sem vazar pessoais alheias); membro vê None.
    let filtro_vazio = FiltroCatalogoHabilidade {
        area_id: None,
        q: None,
        camada: None,
        origem: None,
        ligada: None,
    };
    let ctx_adm = ctx_admin(false);
    let ctx_op = ctx_membro(PapelArea::Operador);
    let cat_leo_admin = repo
        .listar_habilidades(&ctx_adm, "leo", &filtro_vazio)
        .await?;
    assert_eq!(cat_leo_admin.pessoais_qtd, Some(0));
    assert!(
        !cat_leo_admin
            .itens
            .iter()
            .any(|h| h.slug == "financas-extra")
    );

    let cat_ana_admin = repo
        .listar_habilidades(&ctx_adm, "ana", &filtro_vazio)
        .await?;
    assert_eq!(cat_ana_admin.pessoais_qtd, Some(1));
    assert!(
        cat_ana_admin
            .itens
            .iter()
            .any(|h| h.slug == "financas-extra")
    );

    let cat_ana_membro = repo
        .listar_habilidades(&ctx_op, "ana", &filtro_vazio)
        .await?;
    assert_eq!(cat_ana_membro.pessoais_qtd, None);
    assert!(
        cat_ana_membro
            .itens
            .iter()
            .any(|h| h.slug == "financas-extra")
    );

    let cat_bruno = repo
        .listar_habilidades(&ctx_op, "bruno", &filtro_vazio)
        .await?;
    assert_eq!(cat_bruno.pessoais_qtd, None);
    assert!(!cat_bruno.itens.iter().any(|h| h.slug == "financas-extra"));

    // Alternar ligada e promover pessoal -> área (sem duplicar).
    let desligada = repo
        .alternar_habilidade_ligada(&ctx_op, &hab_pessoal.id, false, "ana", AGORA_BASE + 30)
        .await?;
    assert!(!desligada.ligada);

    // Admin alheio não pode promover habilidade pessoal de outro titular (403); titular admin pode.
    let err_prom_alheia = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_adm,
            &hab_pessoal.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 34,
        )
        .await;
    assert_eq!(err_prom_alheia.err().map(|e| e.status), Some(403));

    let promovida = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_adm,
            &hab_pessoal.id,
            AREA_PADRAO,
            "ana",
            false,
            AGORA_BASE + 35,
        )
        .await?;
    assert_eq!(promovida.camada, CamadaHabilidade::Area);
    assert_eq!(promovida.area_id.as_deref(), Some(AREA_PADRAO));
    assert!(promovida.pessoa.is_none());

    // Proibido remover habilidade de fábrica (403); remover promovida funciona.
    let id_fabrica = format!("hab_fab_{}", SLUGS_FABRICA[0]);
    let err_fab = repo
        .remover_habilidade(&ctx_adm, &id_fabrica, "leo", AGORA_BASE + 40)
        .await;
    assert_eq!(err_fab.err().map(|e| e.status), Some(403));

    repo.remover_habilidade(&ctx_adm, &promovida.id, "leo", AGORA_BASE + 41)
        .await?;

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 10. Ditado: ETag 409, zero vazamento de chave e glossário atômico (100/escopo)
// =========================================================================

#[tokio::test]
async fn ditado_config_etag_sem_vazar_chave_e_glossario_concorrencia_100() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);
    let membro = ctx_membro(PapelArea::Operador);

    let inicial = repo.obter_config_ditado(true, None).await?;
    assert_eq!(inicial.modo, ModoDitado::Auto);
    assert!(!inicial.chave_configurada);

    // Teste de chave falhou -> 502 sem salvar.
    let segredo_externo = "sk-ditado-secreto-nunca-expor-123456";
    let ped_falha = PedidoAtualizarConfigDitado {
        modo: ModoDitado::Externo,
        idioma_padrao: "pt-BR".to_owned(),
        provedor_externo: Some("openai".to_owned()),
        endpoint_externo: Some("https://api.openai.com/v1/audio/transcriptions".to_owned()),
        nova_chave_externa: Some(segredo_externo.to_owned()),
        remover_chave_externa: false,
        ociosidade_min: 15,
        etag_base: inicial.etag.clone(),
    };
    let err_502 = repo
        .atualizar_config_ditado(
            &admin,
            "leo",
            &ped_falha,
            Some(false),
            Some("cofre://chave-ditado"),
            None,
            true,
            AGORA_BASE + 1,
        )
        .await;
    assert_eq!(err_502.err().map(|e| e.status), Some(502));

    // Referência sem esquema de cofre (cofre://, pass:// ou op://) é recusada (400).
    let err_ref_invalida = repo
        .atualizar_config_ditado(
            &admin,
            "leo",
            &ped_falha,
            Some(true),
            Some("chave-em-claro-invalida"),
            None,
            true,
            AGORA_BASE + 1,
        )
        .await;
    assert_eq!(err_ref_invalida.err().map(|e| e.status), Some(400));

    // Atualização válida com teste OK e referência opaca cofre://.
    let atualizado = repo
        .atualizar_config_ditado(
            &admin,
            "leo",
            &ped_falha,
            Some(true),
            Some("cofre://chave-ditado"),
            Some("whisper-small"),
            true,
            AGORA_BASE + 2,
        )
        .await?;
    assert_eq!(atualizado.modo, ModoDitado::Externo);
    assert!(atualizado.chave_configurada);
    assert_ne!(atualizado.etag, inicial.etag);

    // GET jamais devolve chave externa em claro no JSON.
    let obtido = repo
        .obter_config_ditado(true, Some("https://api.openai.com/v1/audio/transcriptions"))
        .await?;
    let json_get = serde_json::to_string(&obtido)?;
    assert!(!json_get.contains(segredo_externo));

    // ETag obsoleto devolve 409.
    let err_409 = repo
        .atualizar_config_ditado(
            &admin,
            "leo",
            &ped_falha,
            Some(true),
            Some("cofre://chave-ditado"),
            None,
            true,
            AGORA_BASE + 3,
        )
        .await;
    assert_eq!(err_409.err().map(|e| e.status), Some(409));

    // (c) Glossário: concorrência paralela de 120 inserções no escopo pessoa -> exatamente 100 Ok + 20 Err(422).
    let (ok_gloss, err_cheio): (usize, usize) = LocalSet::new()
        .run_until(async {
            let barreira = Arc::new(Barrier::new(120));
            let mut handles = Vec::with_capacity(120);
            for i in 0..120 {
                let repo_cl = repo.clone();
                let ctx_cl = membro.clone();
                let termo = format!("TermoUnico{i:03}");
                let b_cl = Arc::clone(&barreira);
                handles.push(tokio::task::spawn_local(async move {
                    b_cl.wait().await;
                    repo_cl
                        .adicionar_termo_glossario(
                            &ctx_cl,
                            EscopoGlossario::Pessoa,
                            None,
                            "ana",
                            &termo,
                            &[],
                            AGORA_BASE + 10,
                        )
                        .await
                }));
            }
            let mut ok = 0usize;
            let mut err = 0usize;
            for h in handles {
                match h.await? {
                    Ok(_) => ok += 1,
                    Err(e) if e.status == 422 && e.codigo == "ditado.glossario_cheio" => {
                        err += 1;
                    }
                    Err(e) => {
                        return Err::<_, Box<dyn std::error::Error>>(
                            format!("erro inesperado no glossário: {e:?}").into(),
                        );
                    }
                }
            }
            Ok((ok, err))
        })
        .await?;
    assert_eq!(ok_gloss, 100, "teto atômico de 100 termos por escopo");
    assert_eq!(
        err_cheio, 20,
        "20 excedentes devem receber 422 ditado.glossario_cheio"
    );

    // Resolução cumulativa união pessoa -> area -> global com precedência e teto final 100.
    let t_global = repo
        .adicionar_termo_glossario(
            &admin,
            EscopoGlossario::Global,
            None,
            "leo",
            "TermoGlobalX",
            &["tgx".to_owned()],
            AGORA_BASE + 20,
        )
        .await?;
    let _t_area = repo
        .adicionar_termo_glossario(
            &admin,
            EscopoGlossario::Area,
            Some(AREA_PADRAO),
            "leo",
            "TermoAreaY",
            &[],
            AGORA_BASE + 21,
        )
        .await?;
    let _t_p_bruno = repo
        .adicionar_termo_glossario(
            &membro,
            EscopoGlossario::Pessoa,
            None,
            "bruno",
            "TermoGlobalX",
            &["override-pessoal".to_owned()],
            AGORA_BASE + 22,
        )
        .await?;

    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    repo.definir_membro_area(AREA_PADRAO, "bruno", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;

    // Para `ana` (já tem 100 pessoais + 1 área + 1 global), o efetivo corta em 100 priorizando `pessoa`.
    let efetivo_ana = repo
        .resolver_glossario_cumulativo(&membro, "ana", Some(AREA_PADRAO))
        .await?;
    assert_eq!(efetivo_ana.len(), 100);
    assert!(
        efetivo_ana
            .iter()
            .all(|t| t.escopo == EscopoGlossario::Pessoa)
    );

    // Para `bruno` (1 pessoal com mesmo nome do global + 1 área + 1 global), pessoal vence o global.
    let efetivo_bruno = repo
        .resolver_glossario_cumulativo(&membro, "bruno", Some(AREA_PADRAO))
        .await?;
    assert_eq!(efetivo_bruno.len(), 2);
    let resolvido_x = efetivo_bruno
        .iter()
        .find(|t| t.termo_canonico == "TermoGlobalX");
    assert_eq!(resolvido_x.map(|t| t.escopo), Some(EscopoGlossario::Pessoa));

    // Editar e remover termo global.
    let editado = repo
        .editar_termo_glossario(
            &admin,
            &t_global.id,
            "leo",
            "TermoGlobalEditado",
            &["edit".to_owned()],
            AGORA_BASE + 25,
        )
        .await?;
    assert_eq!(editado.termo_canonico, "TermoGlobalEditado");
    repo.remover_termo_glossario(&admin, &t_global.id, "leo")
        .await?;

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 11. Cofres, chaves, resolução orq-chave, pedidos_chave CAS e teto 20 restritos
// =========================================================================

#[tokio::test]
async fn cofres_chaves_pedidos_cas_concorrencia_e_zero_vazamento() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_TESTE);
    let admin_n3 = ctx_admin(true);
    let membro_ana = contexto_pessoal_operacao_valido();

    // Criar cofre pessoal (ana), restrito externo (prio 10, só ana) e time (local).
    let c_pessoal = repo
        .criar_cofre(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Meu Cofre".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE,
        )
        .await?;

    let credencial_externa = "proton-token-super-secreto-9999";
    let c_restrito = repo
        .criar_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Financeiro".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreC5::Restrito,
                prioridade: 10,
                credencial: Some(credencial_externa.to_owned()),
                cofres_visiveis: vec!["Financas".to_owned()],
                lista_acesso: vec!["ana".to_owned()],
            },
            Some(true),
            AGORA_BASE + 1,
        )
        .await?;
    assert_eq!(c_restrito.estado, EstadoCofreC5::Ativo);
    assert_eq!(c_restrito.lista_acesso, Some(vec!["ana".to_owned()]));

    let c_time = repo
        .criar_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Time".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 50,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE + 2,
        )
        .await?;

    // GET de cofres: nunca vaza credencial; lista_acesso só para admin; bruno não vê cofre restrito de ana.
    let vis_ana = repo.listar_cofres_visiveis(&membro_ana, "ana").await?;
    assert_eq!(vis_ana.len(), 3);
    assert!(vis_ana.iter().all(|c| c.lista_acesso.is_none()));
    assert!(!serde_json::to_string(&vis_ana)?.contains(credencial_externa));

    let vis_bruno = repo.listar_cofres_visiveis(&membro_ana, "bruno").await?;
    assert_eq!(vis_bruno.len(), 1);
    assert_eq!(vis_bruno[0].id, c_time.id);

    // Rotacionar credencial com ETag obsoleto -> 409; com teste falho -> 502; válido -> Ok.
    let nova_cred = "proton-token-rotacionado-8888";
    let err_rot_409 = repo
        .rotacionar_credencial_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &c_restrito.id,
            nova_cred,
            "\"etag-velha\"",
            true,
            AGORA_BASE + 3,
        )
        .await;
    assert_eq!(err_rot_409.err().map(|e| e.status), Some(409));

    let err_rot_502 = repo
        .rotacionar_credencial_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &c_restrito.id,
            nova_cred,
            &c_restrito.etag,
            false,
            AGORA_BASE + 3,
        )
        .await;
    assert_eq!(err_rot_502.err().map(|e| e.status), Some(502));

    let c_restrito_rot = repo
        .rotacionar_credencial_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &c_restrito.id,
            nova_cred,
            &c_restrito.etag,
            true,
            AGORA_BASE + 4,
        )
        .await?;
    assert_ne!(c_restrito_rot.etag, c_restrito.etag);

    // Atualizar acessos do cofre restrito.
    let c_restrito_acc = repo
        .atualizar_acessos_cofre(
            &admin_n3,
            "leo",
            &c_restrito.id,
            &["ana".to_owned()],
            Some(5),
            &c_restrito_rot.etag,
            AGORA_BASE + 5,
        )
        .await?;
    assert_eq!(c_restrito_acc.prioridade, 5);

    // Salvar chaves com mesmo nome em time, restrito e pessoal para testar precedência orq-chave.
    let seg_time = "segredo-time-valor-1111";
    let seg_pessoal = "segredo-pessoal-valor-3333";
    let ref_restrito = "pass://Financas/STRIPE_KEY/password";

    let k_time = repo
        .salvar_chave_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &PedidoSalvarChave {
                nome: "STRIPE_KEY".to_owned(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: c_time.id.clone(),
                valor: seg_time.to_owned(),
                servico: "Stripe".to_owned(),
                finalidade: "Cobrança".to_owned(),
                expira_em: None,
            },
            AGORA_BASE + 6,
        )
        .await?;

    let k_restrito = repo
        .salvar_chave_cofre(
            &admin_n3,
            "leo",
            true,
            &cofre_hkdf,
            &PedidoSalvarChave {
                nome: "SO_RESTRITA".to_owned(),
                escopo: EscopoChaveC5::Restrito,
                dono_ou_app_id: None,
                cofre_id: c_restrito.id.clone(),
                valor: ref_restrito.to_owned(),
                servico: "Banco".to_owned(),
                finalidade: "Pagamento".to_owned(),
                expira_em: None,
            },
            AGORA_BASE + 7,
        )
        .await?;

    let k_pessoal = repo
        .salvar_chave_cofre(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            &PedidoSalvarChave {
                nome: "STRIPE_KEY".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("ana".to_owned()),
                cofre_id: c_pessoal.id.clone(),
                valor: seg_pessoal.to_owned(),
                servico: "Stripe".to_owned(),
                finalidade: "Sandbox pessoal".to_owned(),
                expira_em: None,
            },
            AGORA_BASE + 8,
        )
        .await?;

    // Banco nunca grava valor secreto em claro; listar_chaves_visiveis nunca expõe segredo.
    let valor_enc_db: String =
        sqlx::query_scalar("SELECT valor_enc FROM chaves_cofre WHERE id = ?1")
            .bind(&k_pessoal.id)
            .fetch_one(repo.pool_nucleo())
            .await?;
    assert!(!valor_enc_db.contains(seg_pessoal));
    assert!(valor_enc_db.starts_with("v2:"));

    let chaves_ana = repo.listar_chaves_visiveis(&membro_ana, "ana").await?;
    let json_chaves = serde_json::to_string(&chaves_ana)?;
    assert!(!json_chaves.contains(seg_pessoal));
    assert!(!json_chaves.contains(seg_time));

    // Precedência orq-chave: pessoal vence time para ana; bruno pega time; bruno leva 403 na restrita.
    let res_ana: ChaveResolvida = repo
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "STRIPE_KEY",
            AGORA_BASE + 9,
        )
        .await?;
    assert_eq!(res_ana.escopo, EscopoChaveC5::Pessoal);
    assert_eq!(res_ana.valor_aberto, seg_pessoal);
    assert!(
        !format!("{res_ana:?}").contains(seg_pessoal),
        "Debug de ChaveResolvida deve mascarar segredo"
    );

    let res_bruno = repo
        .resolver_chave_por_nome(
            "bruno",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "STRIPE_KEY",
            AGORA_BASE + 9,
        )
        .await?;
    assert_eq!(res_bruno.escopo, EscopoChaveC5::Time);
    assert_eq!(res_bruno.valor_aberto, seg_time);

    let res_ana_rest = repo
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "SO_RESTRITA",
            AGORA_BASE + 9,
        )
        .await?;
    assert_eq!(res_ana_rest.tipo_valor, TipoValorChave::ReferenciaExterna);
    assert_eq!(res_ana_rest.valor_aberto, ref_restrito);

    let err_bruno_rest = repo
        .resolver_chave_por_nome(
            "bruno",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "SO_RESTRITA",
            AGORA_BASE + 9,
        )
        .await;
    assert_eq!(err_bruno_rest.err().map(|e| e.status), Some(403));

    // Remover cofre com chaves devolve 409 cofre.tem_chaves; após remover chaves, funciona.
    let err_cofre_cheio = repo
        .remover_cofre(&admin_n3, "leo", true, &c_time.id, AGORA_BASE + 10)
        .await;
    assert_eq!(err_cofre_cheio.as_ref().err().map(|e| e.status), Some(409));
    assert_eq!(
        err_cofre_cheio.err().map(|e| e.codigo),
        Some("cofre.tem_chaves".to_owned())
    );
    repo.remover_chave_cofre(&admin_n3, "leo", true, &k_time.id, AGORA_BASE + 11)
        .await?;
    repo.remover_cofre(&admin_n3, "leo", true, &c_time.id, AGORA_BASE + 12)
        .await?;

    // pedidos_chave: outra pessoa leva 403; recuo de relógio leva 410; CAS paralelo (guardar vs dispensar) tem 1 único vencedor.
    let pedido_ch = repo
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "ana".to_owned(),
                sessao_id: "sess-99".to_owned(),
                agente: "claude".to_owned(),
                nome: "OPENAI_KEY".to_owned(),
                servico: "OpenAI".to_owned(),
                pra: "Gerar resumos".to_owned(),
                onde: Some("https://platform.openai.com".to_owned()),
                app_slug: None,
            },
            AGORA_BASE + 20,
        )
        .await?;
    assert_eq!(pedido_ch.estado, EstadoPedidoChave::Pendente);

    let pend_ana = repo
        .listar_pedidos_chave_pendentes(&membro_ana, "ana", AGORA_BASE + 21)
        .await?;
    assert_eq!(pend_ana.len(), 1);

    // Outra pessoa leva 403.
    let err_outro_ped = repo
        .guardar_pedido_chave_cas(
            &membro_ana,
            "bruno",
            true,
            &cofre_hkdf,
            &pedido_ch.id,
            &c_pessoal.id,
            "sk-novo-segredo-5555",
            AGORA_BASE + 22,
        )
        .await;
    assert_eq!(err_outro_ped.err().map(|e| e.status), Some(403));

    // Recuo de relógio em pedido separado -> 410 fail-closed.
    let pedido_recuo = repo
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "ana".to_owned(),
                sessao_id: "sess-100".to_owned(),
                agente: "claude".to_owned(),
                nome: "ANTHROPIC_KEY".to_owned(),
                servico: "Anthropic".to_owned(),
                pra: "Testar recuo".to_owned(),
                onde: None,
                app_slug: None,
            },
            AGORA_BASE + 30,
        )
        .await?;
    let err_recuo_ped = repo
        .dispensar_pedido_chave_cas(&membro_ana, "ana", &pedido_recuo.id, AGORA_BASE + 25)
        .await;
    assert_eq!(err_recuo_ped.err().map(|e| e.status), Some(410));

    // Corrida paralela CAS no mesmo pedido_id: 4 guardar + 4 dispensar -> exatamente 1 Ok + 7 Err(409).
    let pid = pedido_ch.id.as_str();
    let cid = c_pessoal.id.as_str();
    let (g0, g1, g2, g3, d0, d1, d2, d3) = tokio::join!(
        repo.guardar_pedido_chave_cas(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            pid,
            cid,
            "sk-cas-111111",
            AGORA_BASE + 35
        ),
        repo.guardar_pedido_chave_cas(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            pid,
            cid,
            "sk-cas-222222",
            AGORA_BASE + 35
        ),
        repo.guardar_pedido_chave_cas(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            pid,
            cid,
            "sk-cas-333333",
            AGORA_BASE + 35
        ),
        repo.guardar_pedido_chave_cas(
            &membro_ana,
            "ana",
            true,
            &cofre_hkdf,
            pid,
            cid,
            "sk-cas-444444",
            AGORA_BASE + 35
        ),
        repo.dispensar_pedido_chave_cas(&membro_ana, "ana", pid, AGORA_BASE + 35),
        repo.dispensar_pedido_chave_cas(&membro_ana, "ana", pid, AGORA_BASE + 35),
        repo.dispensar_pedido_chave_cas(&membro_ana, "ana", pid, AGORA_BASE + 35),
        repo.dispensar_pedido_chave_cas(&membro_ana, "ana", pid, AGORA_BASE + 35),
    );
    let ok_cas = [
        g0.is_ok(),
        g1.is_ok(),
        g2.is_ok(),
        g3.is_ok(),
        d0.is_ok(),
        d1.is_ok(),
        d2.is_ok(),
        d3.is_ok(),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();
    let err_409_cas = [
        matches!(&g0, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&g1, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&g2, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&g3, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&d0, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&d1, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&d2, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
        matches!(&d3, Err(e) if e.status == 409 && e.codigo == "chave.pedido_ja_resolvido"),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();
    assert_eq!(
        ok_cas, 1,
        "pedido_chave CAS uso único deve ter exatamente 1 vencedor"
    );
    assert_eq!(
        err_409_cas, 7,
        "7 perdedores devem receber 409 chave.pedido_ja_resolvido"
    );

    // Teto atômico de 20 cofres restritos (já existe 1 -> 24 concorrentes -> exatamente 19 Ok + 5 Err 422).
    let (ok_rest, err_rest): (usize, usize) = LocalSet::new()
        .run_until(async {
            let barreira = Arc::new(Barrier::new(24));
            let mut handles_cofre = Vec::with_capacity(24);
            for i in 0..24 {
                let repo_cl = repo.clone();
                let ctx_cl = admin_n3.clone();
                let hkdf_cl = Cofre::novo(CHAVE_MESTRA_TESTE);
                let b_cl = Arc::clone(&barreira);
                let ped = PedidoCriarCofre {
                    nome: format!("Restrito {i:02}"),
                    provedor: ProvedorCofre::LocalHkdf,
                    escopo: EscopoCofreC5::Restrito,
                    prioridade: 100 + i,
                    credencial: None,
                    cofres_visiveis: vec![],
                    lista_acesso: vec!["ana".to_owned()],
                };
                handles_cofre.push(tokio::task::spawn_local(async move {
                    b_cl.wait().await;
                    repo_cl
                        .criar_cofre(&ctx_cl, "leo", true, &hkdf_cl, &ped, None, AGORA_BASE + 50)
                        .await
                }));
            }
            let mut ok = 0usize;
            let mut err = 0usize;
            for h in handles_cofre {
                match h.await? {
                    Ok(_) => ok += 1,
                    Err(e) if e.status == 422 && e.codigo == "cofre.limite_restritos" => {
                        err += 1;
                    }
                    Err(e) => {
                        return Err::<_, Box<dyn std::error::Error>>(
                            format!("erro inesperado no teto de cofres restritos: {e:?}").into(),
                        );
                    }
                }
            }
            Ok((ok, err))
        })
        .await?;
    assert_eq!(
        ok_rest, 19,
        "1 já existente + 19 novos = teto exato de 20 cofres restritos"
    );
    assert_eq!(err_rest, 5);

    // Garantir uso de k_restrito para zero warning.
    assert_eq!(k_restrito.escopo, EscopoChaveC5::Restrito);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 12. Idempotência HTTP, auditoria C5-07.3 e bloqueio de campos sensíveis em eventos.db
// =========================================================================

#[tokio::test]
async fn idempotencia_http_auditoria_caminho_trancado_e_eventos_consumo() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;

    // idempotencia_http: rejeita chave < 16 chars (400), grava, faz replay idêntico, rejeita corpo divergente (409) e limpa após 7d.
    let hash_a = sha256_hex(b"{\"nome\":\"a\"}");
    let hash_b = sha256_hex(b"{\"nome\":\"b\"}");
    let err_curta = repo
        .registrar_ou_replay_idempotencia(
            "ana",
            "POST",
            "/api/c5/arquivos",
            "curta",
            &hash_a,
            201,
            "{\"ok\":true}",
            AGORA_BASE,
        )
        .await;
    assert_eq!(err_curta.err().map(|e| e.status), Some(400));

    let chave_idem = "idem-key-teste-c5-0001";
    let r1 = repo
        .registrar_ou_replay_idempotencia(
            "ana",
            "POST",
            "/api/c5/arquivos",
            chave_idem,
            &hash_a,
            201,
            "{\"ok\":true}",
            AGORA_BASE,
        )
        .await?;
    assert!(matches!(r1, ResultadoIdempotenciaHttp::GravadoNovo(_)));

    let r2 = repo
        .registrar_ou_replay_idempotencia(
            "ana",
            "POST",
            "/api/c5/arquivos",
            chave_idem,
            &hash_a,
            201,
            "{\"ok\":true}",
            AGORA_BASE + 5,
        )
        .await?;
    assert!(matches!(r2, ResultadoIdempotenciaHttp::ReplayExistente(_)));

    let r3 = repo
        .registrar_ou_replay_idempotencia(
            "ana",
            "POST",
            "/api/c5/arquivos",
            chave_idem,
            &hash_b,
            201,
            "{\"ok\":true}",
            AGORA_BASE + 6,
        )
        .await;
    assert_eq!(r3.err().map(|e| e.status), Some(409));

    let limpos = repo
        .limpar_idempotencia_expirada(AGORA_BASE + 7 * 86_400 + 1)
        .await?;
    assert_eq!(limpos, 1);

    // Auditoria C5-07.3: registra pessoa, área, caminho relativo e motivo sem conteúdo.
    let aud_id = repo
        .registrar_auditoria_caminho_trancado(
            "ana",
            AREA_PADRAO,
            ".secrets/prod.env",
            "pasta_trancada_c5_07",
            AGORA_BASE + 10,
        )
        .await?;
    assert!(aud_id > 0);
    let trancados = repo
        .listar_auditoria_c5(Some("caminho_trancado"), Some(AREA_PADRAO), 10)
        .await?;
    assert_eq!(trancados.len(), 1);
    assert_eq!(trancados[0].pessoa, "ana");
    assert_eq!(trancados[0].area_id, AREA_PADRAO);
    assert_eq!(trancados[0].alvo, ".secrets/prod.env");
    assert_eq!(trancados[0].motivo, "pasta_trancada_c5_07");

    // Auditoria e eventos de consumo rejeitam payloads com campos sensíveis (`conteudo`, `token`, `teclas`).
    let err_aud_sensivel = repo
        .registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: "caminho_trancado".to_owned(),
            acao: "bloquear".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            alvo: ".env".to_owned(),
            motivo: "trancado".to_owned(),
            resultado: "bloqueado".to_owned(),
            detalhes: json!({ "conteudo": "DB_PASS=123" }),
            criado_em: AGORA_BASE + 11,
        })
        .await;
    assert_eq!(err_aud_sensivel.err().map(|e| e.status), Some(400));

    let err_ev_efemero = repo
        .registrar_evento_consumo_c5(&NovoEventoConsumoC5 {
            sessao_id: "s1".to_owned(),
            no_id: "n1".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            pessoa: "ana".to_owned(),
            nome: "tela.abrir_arquivo".to_owned(),
            hora: "2026-12-03T00:00:00Z".to_owned(),
            envelope: json!({ "caminho": "README.md" }),
            criado_em: AGORA_BASE + 12,
        })
        .await;
    assert_eq!(err_ev_efemero.err().map(|e| e.status), Some(400));

    let err_ev_sensivel = repo
        .registrar_evento_consumo_c5(&NovoEventoConsumoC5 {
            sessao_id: "s1".to_owned(),
            no_id: "n1".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            pessoa: "ana".to_owned(),
            nome: "chave.guardada".to_owned(),
            hora: "2026-12-03T00:00:00Z".to_owned(),
            envelope: json!({ "valor": "sk-vaza" }),
            criado_em: AGORA_BASE + 13,
        })
        .await;
    assert_eq!(err_ev_sensivel.err().map(|e| e.status), Some(400));

    let seq = repo
        .registrar_evento_consumo_c5(&NovoEventoConsumoC5 {
            sessao_id: "s1".to_owned(),
            no_id: "n1".to_owned(),
            area_id: AREA_PADRAO.to_owned(),
            pessoa: "ana".to_owned(),
            nome: "chave.guardada".to_owned(),
            hora: "2026-12-03T00:00:00Z".to_owned(),
            envelope: json!({ "nome": "OPENAI_KEY", "escopo": "pessoal" }),
            criado_em: AGORA_BASE + 14,
        })
        .await?;
    assert!(seq > 0);

    let drenados = repo.drenar_eventos_outbox(AGORA_BASE + 15).await?;
    assert_eq!(drenados, 1);

    let eventos = repo
        .listar_eventos_consumo_c5(Some(AREA_PADRAO), Some("chave.guardada"), 10)
        .await?;
    assert_eq!(eventos.len(), 1);
    assert_eq!(eventos[0].seq_global, seq);
    assert_eq!(eventos[0].nome, "chave.guardada");

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 13..20. Regressões R2 (auditoria adversarial — achados #1..#8)
// =========================================================================

fn ctx_so_apps() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        escopo_acesso: EscopoAcessoConta::SoApps,
        ..ctx_membro(PapelArea::Operador)
    }
}

fn ctx_servico() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        tipo_ator: TipoAtor::Servico,
        ..ctx_membro(PapelArea::Operador)
    }
}

fn ctx_nao_autenticado() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: false,
        ..ctx_membro(PapelArea::Operador)
    }
}

#[tokio::test]
async fn r2_achado1_outbox_cm24_seq_global_atomico_e_sem_colisao() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c5_esquema_oficial.rs.
        return Ok(());
    }
    // DDL_EVENTOS_C5 NÃO pode ter AUTOINCREMENT em eventos_consumo (compatível com 003-eventos-consumo.sql).
    assert!(
        !DDL_EVENTOS_C5.contains("seq_global          INTEGER PRIMARY KEY AUTOINCREMENT"),
        "eventos_consumo.seq_global não pode usar AUTOINCREMENT"
    );
    assert!(
        DDL_NUCLEO_C5.contains("CREATE TABLE IF NOT EXISTS eventos_outbox"),
        "DDL_NUCLEO_C5 deve expor eventos_outbox compatível com 049-banco-unico.sql"
    );

    // Integra sobre o conjunto real de migrações `049-banco-unico.sql` + `003-eventos-consumo.sql`.
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    assert_eq!(
        aplicar_esquema_nucleo_c5_estrito(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_nucleo_c5_estrito(&bancos.nucleo.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c5(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );
    assert_eq!(
        aplicar_esquema_eventos_c5(&bancos.eventos.pool)
            .await
            .err()
            .map(|e| e.codigo)
            .as_deref(),
        Some("esquema.oficial_sem_ddl_embutido"),
        "DDL embutido deveria ser recusado no banco oficial"
    );

    let repo = RepositorioC5::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    repo.garantir_area_minima(AREA_PADRAO, "Trabalho", "areas/trabalho", false, AGORA_BASE)
        .await?;

    // Evento prévio gravado diretamente no `eventos_outbox` do núcleo (simula Onda 1 / `049-banco-unico.sql`).
    let seq_nucleo_previo: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox \
         (sessao_id, no_id, area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES ('s0', 'n0', ?1, 'leo', 'nucleo.previo', '', '{\"ok\":true}', ?2) \
         RETURNING seq_global",
    )
    .bind(AREA_PADRAO)
    .bind(AGORA_BASE)
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(seq_nucleo_previo, 1);

    // Mutação C5 (criar cofre + criar pedido chave + abrir terminal) enfileira atomicamente em eventos_outbox
    // SEM gravar nada diretamente em eventos_consumo.
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_TESTE);
    let _c_time = repo
        .criar_cofre(
            &ctx_admin(true),
            "leo",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Time Outbox".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 10,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE + 1,
        )
        .await?;
    let _ped = repo
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "ana".to_owned(),
                sessao_id: "sess-o1".to_owned(),
                agente: "claude".to_owned(),
                nome: "OUTBOX_KEY".to_owned(),
                servico: "OpenAI".to_owned(),
                pra: "Teste".to_owned(),
                onde: None,
                app_slug: None,
            },
            AGORA_BASE + 2,
        )
        .await?;

    // Antes do dreno: 0 linhas em eventos_consumo e 3 pendentes em eventos_outbox com seq_global 1, 2, 3.
    let antes_dreno = repo.listar_eventos_consumo_c5(None, None, 20).await?;
    assert_eq!(antes_dreno.len(), 0);
    let pendentes = repo.listar_eventos_outbox_pendentes(20).await?;
    let seqs_outbox: Vec<i64> = pendentes.iter().map(|e| e.seq_global).collect();
    assert_eq!(seqs_outbox, vec![1, 2, 3]);

    // Trigger no SQLite também barra evento efêmero diretamente em eventos_outbox.
    let err_efemero_sql = sqlx::query(
        "INSERT INTO eventos_outbox (nome, envelope_json, criado_em) \
         VALUES ('tela.abrir_arquivo', '{}', ?1)",
    )
    .bind(AGORA_BASE + 3)
    .execute(repo.pool_nucleo())
    .await;
    assert!(err_efemero_sql.is_err());

    // Dreno projeta 1:1 preservando `seq_global` sem colisão; segunda chamada é no-op idempotente.
    let copiados1 = repo.drenar_eventos_outbox(AGORA_BASE + 10).await?;
    assert_eq!(copiados1, 3);
    let copiados2 = repo.drenar_eventos_outbox(AGORA_BASE + 11).await?;
    assert_eq!(copiados2, 0);

    let consumidos = repo.listar_eventos_consumo_c5(None, None, 20).await?;
    let seqs_consumo: Vec<i64> = consumidos.iter().map(|e| e.seq_global).collect();
    let nomes_consumo: Vec<&str> = consumidos.iter().map(|e| e.nome.as_str()).collect();
    assert_eq!(seqs_consumo, vec![1, 2, 3]);
    assert_eq!(
        nomes_consumo,
        vec!["nucleo.previo", "cofre.alterado", "chave.pedido"]
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado2_sonda2_cancelamento_drop_pool_1_sem_vazamento_tx() -> Res {
    if sobre_esquema_oficial() {
        // Teste do DDL embutido (caminho isolado); sobre o esquema oficial vale c5_esquema_oficial.rs.
        return Ok(());
    }
    let dir = TempDir::new()?;
    // Pool com estritamente 1 conexão (reprodução fiel da Sonda 2 do relatório).
    let pool_nucleo = abrir_pool_sqlite_c5(&dir.path().join("nucleo.db"), 1).await?;
    let pool_eventos = abrir_pool_sqlite_c5(&dir.path().join("eventos.db"), 1).await?;
    let repo = RepositorioC5::novo(pool_nucleo, pool_eventos);
    repo.inicializar_esquemas().await?;
    repo.garantir_area_minima(AREA_PADRAO, "Trabalho", "areas/trabalho", false, AGORA_BASE)
        .await?;

    let ctx = ctx_membro(PapelArea::Operador);
    let opcoes = opcoes_upload_folga();
    let aditivas = RegrasCaminhoAditivas::default();

    // Sonda 2: pollar `iniciar_upload` N vezes e dropar no meio (inclusive dentro de `begin_with`),
    // verificando em seguida que `garantir_area_minima` NUNCA falha com `500 banco.erro_sqlite`.
    for passos in 0..24usize {
        let ped = pedido_upload_drive(
            "ana",
            Some("dev-sonda2"),
            &format!("sonda2/item_{passos}.txt"),
            1024,
        );
        {
            let mut fut = Box::pin(repo.iniciar_upload(
                &ctx,
                &ped,
                &opcoes,
                AGORA_BASE + i64::try_from(passos).unwrap_or(0),
                &aditivas,
            ));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            for _ in 0..passos {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
            // Drop explícito da future potencialmente suspensa no meio de `BEGIN IMMEDIATE`.
        }

        // Próxima operação no MESMO pool=1 DEVE funcionar sem `InvalidSavePointStatement`.
        repo.garantir_area_minima(
            AREA_PADRAO,
            "Trabalho",
            "areas/trabalho",
            false,
            AGORA_BASE + 100 + i64::try_from(passos).unwrap_or(0),
        )
        .await?;
    }

    // Também testa erro precoce `?`/`return` dentro de `tx_imediata!` em pool=1 (cancelar inexistente)
    // seguido de operação válida.
    let err_404 = repo
        .cancelar_upload_cas("upl_inexistente", "ana", Some("dev-sonda2"))
        .await;
    assert_eq!(err_404.err().map(|e| e.status), Some(404));
    repo.garantir_area_minima(
        AREA_PADRAO,
        "Trabalho",
        "areas/trabalho",
        false,
        AGORA_BASE + 500,
    )
    .await?;

    // Confirma que futures principais continuam `Send` sob `tokio::spawn` em pool=1.
    let repo_sp = repo.clone();
    let h = tokio::spawn(async move {
        repo_sp
            .garantir_area_minima(
                "area-send",
                "Area Send",
                "areas/send",
                false,
                AGORA_BASE + 600,
            )
            .await
    });
    h.await??;

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado3_arquivos_estado_previa_auth_somente_admins_c507_e_toctou() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_membro(PapelArea::Operador);
    let ctx_adm = ctx_admin(false);

    // Sem vínculo em areas_membros -> 403.
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/a",
            b"{}",
            AGORA_BASE,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    // Adiciona ana como operador em AREA_PADRAO.
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;

    // so_apps e servico -> 403 (C5-04).
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_so_apps(),
            "ana",
            AREA_PADRAO,
            "demos/a",
            b"{}",
            AGORA_BASE,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.ler_estado_previa(
            &ctx_servico(),
            "ana",
            AREA_PADRAO,
            "demos/a",
            AGORA_BASE,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    // C5-07: `.secrets/app` -> 403; `.git/hooks` -> 404.
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            ".secrets/app",
            b"{}",
            AGORA_BASE,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            ".git/hooks",
            b"{}",
            AGORA_BASE,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    // politica_acesso = 'somente_admins' bloqueia membro MESMO com linha residual em areas_membros!
    repo.definir_politica_acesso_area(AREA_PADRAO, "somente_admins", AGORA_BASE + 1)
        .await?;
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/a",
            b"{}",
            AGORA_BASE + 2,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.ler_estado_previa(
            &ctx_ana,
            "ana",
            AREA_PADRAO,
            "demos/a",
            AGORA_BASE + 2,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    // Admin continua autorizado em `somente_admins`.
    let _ok_adm = repo
        .gravar_estado_previa(
            &ctx_adm,
            "leo",
            AREA_PADRAO,
            "demos/a",
            b"{\"v\":1}",
            AGORA_BASE + 2,
            60,
            &aditivas,
        )
        .await?;

    // Área arquivada no banco bloqueia mutação mesmo se contexto disser area_arquivada=false.
    // A forma oficial (049, `trg_areas_ultima_ativa_upd`) recusa arquivar a última área ativa.
    repo.garantir_area_minima("geral", "Geral", "areas/geral", false, AGORA_BASE)
        .await?;
    repo.garantir_area_minima(
        AREA_PADRAO,
        "Trabalho",
        "areas/trabalho",
        true,
        AGORA_BASE + 3,
    )
    .await?;
    assert_eq!(
        repo.gravar_estado_previa(
            &ctx_adm,
            "leo",
            AREA_PADRAO,
            "demos/a",
            b"{\"v\":2}",
            AGORA_BASE + 4,
            60,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado4_idor_entre_areas_habilidades_e_glossario() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let ctx_adm = ctx_admin(true);
    let ctx_ana = ctx_membro(PapelArea::Operador);

    repo.garantir_area_minima("area-a", "Area A", "areas/area-a", false, AGORA_BASE)
        .await?;
    repo.garantir_area_minima("area-b", "Area B", "areas/area-b", false, AGORA_BASE)
        .await?;
    repo.garantir_area_minima("area-adm", "Area Adm", "areas/area-adm", false, AGORA_BASE)
        .await?;
    repo.definir_politica_acesso_area("area-adm", "somente_admins", AGORA_BASE)
        .await?;

    // ana é operador em area-a e tem vínculo residual em area-adm (que é somente_admins); NÃO é membro de area-b.
    repo.definir_membro_area("area-a", "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    repo.definir_membro_area("area-adm", "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    repo.definir_membro_area("area-b", "bruno", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;

    // Instala uma habilidade em cada área (via admin).
    for (area, slug) in [
        ("area-a", "hab-area-a"),
        ("area-b", "hab-area-b"),
        ("area-adm", "hab-area-adm"),
    ] {
        let q = repo
            .registrar_quarentena_habilidade(
                &PedidoInspecaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    tipo_ator: TipoAtor::Pessoa,
                    origem: OrigemInstalacaoHabilidade::Pasta,
                    origem_ref: format!("local/{slug}"),
                    escopo_alvo: EscopoAlvoHabilidade::Equipe,
                    area_id: Some(area.to_owned()),
                    pasta_rel: None,
                    autor_origem: None,
                    origem_url: None,
                    commit_sha: None,
                },
                &pacote_habilidade_limpo(slug, "1.0.0"),
                &format!("/tmp/q-{slug}"),
                AGORA_BASE + 1,
            )
            .await?;
        let _ = repo
            .instalar_habilidade_da_quarentena(
                &PedidoInstalacaoHabilidade {
                    inspecao_id: q.inspecao_id,
                    resumo_sha256: q.resumo_sha256,
                    sobrescrever: false,
                    aceitar_licenca_bloqueada: false,
                },
                &ContextoInstalacaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    papel: PapelConta::Administrador,
                    tipo_ator: TipoAtor::Pessoa,
                    escopo_aparelho: EscopoAparelho::Admin,
                    nivel3_ok: true,
                    pode_escrever_area: true,
                    agora_s: AGORA_BASE + 2,
                    instalacao_existente: None,
                },
            )
            .await?;
    }

    // listar_habilidades: so_apps -> 403; ana filtrando area-b ou area-adm -> 403.
    let filtro_sem_area = FiltroCatalogoHabilidade {
        area_id: None,
        q: None,
        camada: None,
        origem: None,
        ligada: None,
    };
    assert_eq!(
        repo.listar_habilidades(&ctx_so_apps(), "ana", &filtro_sem_area)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.listar_habilidades(
            &ctx_ana,
            "ana",
            &FiltroCatalogoHabilidade {
                area_id: Some("area-b".to_owned()),
                ..filtro_sem_area.clone()
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.listar_habilidades(
            &ctx_ana,
            "ana",
            &FiltroCatalogoHabilidade {
                area_id: Some("area-adm".to_owned()),
                ..filtro_sem_area.clone()
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    // Sem filtro de área, ana vê apenas hab-area-a (NUNCA hab-area-b nem hab-area-adm).
    let cat_ana = repo
        .listar_habilidades(&ctx_ana, "ana", &filtro_sem_area)
        .await?;
    assert!(cat_ana.itens.iter().any(|i| i.slug == "hab-area-a"));
    assert!(!cat_ana.itens.iter().any(|i| i.slug == "hab-area-b"));
    assert!(!cat_ana.itens.iter().any(|i| i.slug == "hab-area-adm"));

    // Glossário IDOR entre áreas: bruno adiciona termo em area-b; ana (operador só em area-a) tenta
    // adicionar, editar, remover, listar e resolver em area-b e area-adm -> tudo 403!
    let termo_b = repo
        .adicionar_termo_glossario(
            &ctx_adm,
            EscopoGlossario::Area,
            Some("area-b"),
            "leo",
            "TermoSecretoAreaB",
            &[],
            AGORA_BASE + 5,
        )
        .await?;
    assert_eq!(
        repo.adicionar_termo_glossario(
            &ctx_ana,
            EscopoGlossario::Area,
            Some("area-b"),
            "ana",
            "Invasor",
            &[],
            AGORA_BASE + 6,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.editar_termo_glossario(
            &ctx_ana,
            &termo_b.id,
            "ana",
            "Hackeado",
            &[],
            AGORA_BASE + 7,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.remover_termo_glossario(&ctx_ana, &termo_b.id, "ana")
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.listar_glossario_escopo(&ctx_ana, EscopoGlossario::Area, Some("area-b"), "ana", None)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.resolver_glossario_cumulativo(&ctx_ana, "ana", Some("area-b"))
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.resolver_glossario_cumulativo(&ctx_ana, "ana", Some("area-adm"))
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado5_bypass_nivel3_promocao_arq34_e_pausa_sync() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let ctx_adm_sem_n3 = ctx_admin(false);
    let ctx_adm_n3 = ctx_admin(true);
    let ctx_adm_operacao = ContextoAutorizacaoC5 {
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_confirmado: true,
        ..ctx_admin(true)
    };
    let ctx_adm_fora_s22 = ContextoAutorizacaoC5 {
        autorizado_no_s22: false,
        ..ctx_admin(true)
    };

    // 1. Promoção de habilidade pessoal com script (detectado por quarentena + extensão) exige N3!
    let mut pacote_com_script = pacote_habilidade_limpo("skill-com-script", "1.0.0");
    let conteudo_sh = b"#!/bin/sh\necho ok\n".to_vec();
    pacote_com_script.push(EntradaArquivoPacote {
        caminho_rel: "bin/executar".to_owned(),
        tipo: TipoEntradaPacote::Arquivo,
        tamanho_declarado: Some(conteudo_sh.len() as u64),
        conteudo: conteudo_sh,
    });
    let q_script = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Pasta,
                origem_ref: "local/skill-com-script".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &pacote_com_script,
            "/tmp/q-skill-com-script",
            AGORA_BASE + 1,
        )
        .await?;
    assert!(q_script.tem_scripts);
    let (hab_script, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_script.inspecao_id,
                resumo_sha256: q_script.resumo_sha256,
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: false,
                pode_escrever_area: true,
                agora_s: AGORA_BASE + 2,
                instalacao_existente: None,
            },
        )
        .await?;

    // Mesmo declarando tem_scripts_declarado=false, banco detecta quarentena.tem_scripts=1 -> 403 sem N3!
    assert_eq!(
        repo.promover_habilidade_pessoal_para_area(
            &ctx_adm_sem_n3,
            &hab_script.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 3,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.promover_habilidade_pessoal_para_area(
            &ctx_adm_operacao,
            &hab_script.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 3,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    let prom_ok = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_adm_n3,
            &hab_script.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 4,
        )
        .await?;
    assert_eq!(prom_ok.camada, CamadaHabilidade::Area);

    // 2. ARQ-34: valida `so_apps`, `s22`, aparelho `admin` e área `arquivada` no banco!
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    assert_eq!(
        repo.verificar_operacao_historico_area(
            &ctx_so_apps(),
            AREA_PADRAO,
            "leo",
            OperacaoHistoricoGit::PushForce,
            AGORA_BASE + 10,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.verificar_operacao_historico_area(
            &ctx_adm_fora_s22,
            AREA_PADRAO,
            "leo",
            OperacaoHistoricoGit::PushForce,
            AGORA_BASE + 11,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.verificar_operacao_historico_area(
            &ctx_adm_operacao,
            AREA_PADRAO,
            "leo",
            OperacaoHistoricoGit::PushForce,
            AGORA_BASE + 12,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    // 3. alternar_pausa_sync: exige Nível 3 administrativo (`C5-46:L899`), barrando admin sem N3 ou aparelho `operacao`.
    let _cfg = repo
        .salvar_sync_config(
            &ctx_adm_n3,
            AREA_PADRAO,
            &ConfigSyncArea {
                habilitado: true,
                pausado: false,
                remoto_url: "https://github.com/org/trabalho.git".to_owned(),
                ramo: "main".to_owned(),
                intervalo_min: 10,
                modo_integracao: ModoIntegracaoSync::FfOnly,
                cofre_ref: None,
            },
            None,
            AGORA_BASE + 15,
        )
        .await?;
    assert_eq!(
        repo.alternar_pausa_sync(&ctx_adm_sem_n3, AREA_PADRAO, true, AGORA_BASE + 16)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.alternar_pausa_sync(&ctx_adm_operacao, AREA_PADRAO, true, AGORA_BASE + 16)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    let pausado = repo
        .alternar_pausa_sync(&ctx_adm_n3, AREA_PADRAO, true, AGORA_BASE + 17)
        .await?;
    assert!(pausado.config.pausado);

    // Área arquivada no banco bloqueia ARQ-34 mesmo com Nível 3.
    // A forma oficial (049, `trg_areas_ultima_ativa_upd`) recusa arquivar a última área ativa.
    repo.garantir_area_minima("geral", "Geral", "areas/geral", false, AGORA_BASE)
        .await?;
    repo.garantir_area_minima(
        AREA_PADRAO,
        "Trabalho",
        "areas/trabalho",
        true,
        AGORA_BASE + 18,
    )
    .await?;
    assert_eq!(
        repo.verificar_operacao_historico_area(
            &ctx_adm_n3,
            AREA_PADRAO,
            "leo",
            OperacaoHistoricoGit::PushForce,
            AGORA_BASE + 19,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado6_oraculos_404_pre_c504_cofre_pessoal_e_resolver_chave() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_TESTE);
    let so_apps = ctx_so_apps();
    let unauth = ctx_nao_autenticado();

    // Todos os 8 métodos retornam 403/401 ANTES de qualquer lookup (nunca 404 para ID inexistente).
    assert_eq!(
        repo.alternar_habilidade_ligada(&so_apps, "hab_nao_existe", true, "ana", AGORA_BASE)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.promover_habilidade_pessoal_para_area(
            &so_apps,
            "hab_nao_existe",
            AREA_PADRAO,
            "ana",
            false,
            AGORA_BASE
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.remover_habilidade(&unauth, "hab_nao_existe", "ana", AGORA_BASE)
            .await
            .err()
            .map(|e| e.status),
        Some(401)
    );
    assert_eq!(
        repo.editar_termo_glossario(&so_apps, "gls_nao_existe", "ana", "Novo", &[], AGORA_BASE)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.remover_termo_glossario(&unauth, "gls_nao_existe", "ana")
            .await
            .err()
            .map(|e| e.status),
        Some(401)
    );
    assert_eq!(
        repo.remover_cofre(&so_apps, "ana", true, "cfr_nao_existe", AGORA_BASE)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.rotacionar_credencial_cofre(
            &so_apps,
            "ana",
            true,
            &cofre_hkdf,
            "cfr_nao_existe",
            "nova-cred-valida",
            "\"etag\"",
            false, // Mesmo com teste_provedor_ok=false deve devolver 403 (C5-04), não 502!
            AGORA_BASE,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.remover_chave_cofre(&unauth, "ana", true, "chv_nao_existe", AGORA_BASE)
            .await
            .err()
            .map(|e| e.status),
        Some(401)
    );

    // Admin Nível 3 NÃO pode mutar acessos de cofre `pessoal` alheio (`C5-40.1`).
    let ctx_ana = contexto_pessoal_operacao_valido();
    let cofre_pessoal_ana = repo
        .criar_cofre(
            &ctx_ana,
            "ana",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Pessoal Ana".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 1,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE + 1,
        )
        .await?;
    let err_mutar_pessoal = repo
        .atualizar_acessos_cofre(
            &ctx_admin(true),
            "leo",
            &cofre_pessoal_ana.id,
            &["leo".to_owned()],
            Some(5),
            &cofre_pessoal_ana.etag,
            AGORA_BASE + 2,
        )
        .await;
    assert_eq!(
        err_mutar_pessoal.as_ref().err().map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        err_mutar_pessoal.err().map(|e| e.codigo),
        Some("cofre.pessoal_nao_compartilhavel".to_owned())
    );

    // resolver_chave_por_nome: nega so_apps (403); devolve 404 (não 403) para admin e membro
    // quando chave restrita existe apenas expirada.
    assert_eq!(
        repo.resolver_chave_por_nome(
            "ana",
            PapelConta::Membro,
            EscopoAcessoConta::SoApps,
            &cofre_hkdf,
            "ANY_KEY",
            AGORA_BASE + 3,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    let c_rest = repo
        .criar_cofre(
            &ctx_admin(true),
            "leo",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Restrito Exp".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Restrito,
                prioridade: 1,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE + 4,
        )
        .await?;
    let _k_exp = repo
        .salvar_chave_cofre(
            &ctx_admin(true),
            "leo",
            true,
            &cofre_hkdf,
            &PedidoSalvarChave {
                nome: "RESTRITA_EXPIRADA".to_owned(),
                escopo: EscopoChaveC5::Restrito,
                dono_ou_app_id: None,
                cofre_id: c_rest.id.clone(),
                valor: "valor-restrito-expirado-123456".to_owned(),
                servico: "Test".to_owned(),
                finalidade: "Test".to_owned(),
                expira_em: Some(AGORA_BASE + 5),
            },
            AGORA_BASE + 4,
        )
        .await?;

    // Após expirar (agora = AGORA_BASE + 10): admin recebe 404 (nunca 403!) e membro também recebe 404.
    assert_eq!(
        repo.resolver_chave_por_nome(
            "leo",
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "RESTRITA_EXPIRADA",
            AGORA_BASE + 10,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );
    assert_eq!(
        repo.resolver_chave_por_nome(
            "bruno",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "RESTRITA_EXPIRADA",
            AGORA_BASE + 10,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado7_sonda1_glossario_update_trigger_e_expira_em_reset() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let ctx_adm = ctx_admin(true);
    repo.garantir_area_minima("area-cheia", "Area Cheia", "areas/cheia", false, AGORA_BASE)
        .await?;
    repo.garantir_area_minima(
        "area-origem",
        "Area Origem",
        "areas/origem",
        false,
        AGORA_BASE,
    )
    .await?;

    // Enche `area-cheia` com 100 termos e cria 1 termo em `area-origem`.
    for i in 0..100 {
        let _ = repo
            .adicionar_termo_glossario(
                &ctx_adm,
                EscopoGlossario::Area,
                Some("area-cheia"),
                "leo",
                &format!("TermoCheio{i:03}"),
                &[],
                AGORA_BASE + 1,
            )
            .await?;
    }
    let termo_origem = repo
        .adicionar_termo_glossario(
            &ctx_adm,
            EscopoGlossario::Area,
            Some("area-origem"),
            "leo",
            "Termo101ViaUpdate",
            &[],
            AGORA_BASE + 2,
        )
        .await?;

    // Sonda 1: tentar mover o 101º termo via `UPDATE ditado_glossario SET escopo_id = 'area-cheia'`
    // DEVE ser abortado pelo trigger `trg_ditado_glossario_limite_upd` com `ditado.glossario_cheio`!
    let err_upd = sqlx::query("UPDATE ditado_glossario SET escopo_id = 'area-cheia' WHERE id = ?1")
        .bind(&termo_origem.id)
        .execute(repo.pool_nucleo())
        .await;
    assert!(err_upd.is_err());
    let msg_err = format!("{:?}", err_upd.err());
    assert!(
        msg_err.contains("ditado.glossario_cheio"),
        "trigger de UPDATE deveria abortar com ditado.glossario_cheio, veio: {msg_err}"
    );
    let qtd_cheia: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ditado_glossario WHERE escopo = 'area' AND escopo_id = 'area-cheia'",
    )
    .fetch_one(repo.pool_nucleo())
    .await?;
    assert_eq!(qtd_cheia, 100);

    // guardar_pedido_chave_cas: sobrescrever chave previamente expirada deve limpar `expira_em = NULL`.
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_TESTE);
    let ctx_ana = contexto_pessoal_operacao_valido();
    let c_pessoal = repo
        .criar_cofre(
            &ctx_ana,
            "ana",
            true,
            &cofre_hkdf,
            &PedidoCriarCofre {
                nome: "Pessoal Ana".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 1,
                credencial: None,
                cofres_visiveis: vec![],
                lista_acesso: vec![],
            },
            None,
            AGORA_BASE + 5,
        )
        .await?;
    let _k_exp = repo
        .salvar_chave_cofre(
            &ctx_ana,
            "ana",
            true,
            &cofre_hkdf,
            &PedidoSalvarChave {
                nome: "API_RENOVADA".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("ana".to_owned()),
                cofre_id: c_pessoal.id.clone(),
                valor: "sk-antiga-expirada-000000".to_owned(),
                servico: "OpenAI".to_owned(),
                finalidade: "Teste".to_owned(),
                expira_em: Some(AGORA_BASE + 6),
            },
            AGORA_BASE + 5,
        )
        .await?;
    // Confirmar que estava expirada em AGORA_BASE + 10.
    assert_eq!(
        repo.resolver_chave_por_nome(
            "ana",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "API_RENOVADA",
            AGORA_BASE + 10,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    let ped = repo
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "ana".to_owned(),
                sessao_id: "sess-exp".to_owned(),
                agente: "claude".to_owned(),
                nome: "API_RENOVADA".to_owned(),
                servico: "OpenAI".to_owned(),
                pra: "Renovar segredo".to_owned(),
                onde: None,
                app_slug: None,
            },
            AGORA_BASE + 11,
        )
        .await?;
    let (_ped_res, chave_renovada) = repo
        .guardar_pedido_chave_cas(
            &ctx_ana,
            "ana",
            true,
            &cofre_hkdf,
            &ped.id,
            &c_pessoal.id,
            "sk-nova-renovada-999999",
            AGORA_BASE + 12,
        )
        .await?;
    assert_eq!(
        chave_renovada.expira_em, None,
        "guardar_pedido_chave_cas deve zerar expira_em para NULL ao sobrescrever chave"
    );

    let resolvida = repo
        .resolver_chave_por_nome(
            "ana",
            PapelConta::Membro,
            EscopoAcessoConta::Completo,
            &cofre_hkdf,
            "API_RENOVADA",
            AGORA_BASE + 13,
        )
        .await?;
    assert_eq!(resolvida.valor_aberto, "sk-nova-renovada-999999");

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r2_achado8_debug_redatado_lista_sensivel_writes_tx_e_auditoria_terminal_403() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;

    // 1. Debug manual redatado em PedidoCriarCofre e PedidoSalvarChave.
    let cred_secreta = "proton-pass-token-ultra-secreto-XYZ";
    let ped_cofre = PedidoCriarCofre {
        nome: "Cofre Externo".to_owned(),
        provedor: ProvedorCofre::ProtonPass,
        escopo: EscopoCofreC5::Restrito,
        prioridade: 1,
        credencial: Some(cred_secreta.to_owned()),
        cofres_visiveis: vec!["Prod".to_owned()],
        lista_acesso: vec![],
    };
    let dbg_cofre = format!("{ped_cofre:?}");
    assert!(!dbg_cofre.contains(cred_secreta));
    assert!(dbg_cofre.contains("[REDACTED]"));

    let valor_secreto = "sk-live-valor-ultra-secreto-ABC";
    let ped_chave = PedidoSalvarChave {
        nome: "STRIPE_LIVE".to_owned(),
        escopo: EscopoChaveC5::Pessoal,
        dono_ou_app_id: Some("ana".to_owned()),
        cofre_id: "cfr_1".to_owned(),
        valor: valor_secreto.to_owned(),
        servico: "Stripe".to_owned(),
        finalidade: "Pagamentos".to_owned(),
        expira_em: None,
    };
    let dbg_chave = format!("{ped_chave:?}");
    assert!(!dbg_chave.contains(valor_secreto));
    assert!(dbg_chave.contains("[REDACTED]"));

    // 2. CAMPOS_SENSIVEIS_PROIBIDOS_LOG rejeita `secret`, `password`, `api_key`, `dados_b64`.
    for campo in [
        "secret",
        "password",
        "api_key",
        "dados_b64",
        "access_token",
        "private_key",
    ] {
        let mut obj = serde_json::Map::new();
        obj.insert(campo.to_owned(), json!("valor-proibido"));
        let err_aud = repo
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "cofre".to_owned(),
                acao: "teste".to_owned(),
                pessoa: "ana".to_owned(),
                area_id: String::new(),
                alvo: "x".to_owned(),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: serde_json::Value::Object(obj.clone()),
                criado_em: AGORA_BASE,
            })
            .await;
        assert_eq!(err_aud.err().map(|e| e.status), Some(400));

        let err_ev = repo
            .registrar_evento_consumo_c5(&NovoEventoConsumoC5 {
                sessao_id: String::new(),
                no_id: String::new(),
                area_id: String::new(),
                pessoa: "ana".to_owned(),
                nome: "cofre.alterado".to_owned(),
                hora: String::new(),
                envelope: serde_json::Value::Object(obj),
                criado_em: AGORA_BASE,
            })
            .await;
        assert_eq!(err_ev.err().map(|e| e.status), Some(400));
    }

    // 3. Terminal: toda recusa 403 é auditada em `auditoria_c5` (`C5-29.4`).
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let ctx_leo = ctx_terminal("leo", PapelConta::Administrador, PapelArea::Administrador);
    let ctx_so_apps_term = ContextoAcessoTerminal {
        auth: ctx_so_apps(),
        pessoa_atual: "appuser".to_owned(),
        dono_sessao: None,
        terminal_habilitado: true,
        dois_fatores_habilitado_instalacao: true,
        dois_fatores_ativo_conta: true,
    };
    let pedido_term = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-1".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 120,
        rows: 36,
    };

    // abrir + listar com so_apps -> 403 auditados.
    assert_eq!(
        repo.abrir_sessao_terminal(
            &ctx_so_apps_term,
            &politica,
            &pedido_term,
            AGORA_BASE + 1,
            &aditivas
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.listar_sessoes_terminal_ativas(&ctx_so_apps_term, AREA_PADRAO, AGORA_BASE + 2)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // Ana (membro operador da área) abre sessão; admin alheio `leo` tenta consultar, redimensionar e encerrar -> 3x 403 auditados!
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let sess = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido_term, AGORA_BASE + 3, &aditivas)
        .await?;
    assert_eq!(
        repo.consultar_sessao_terminal(&ctx_leo, AREA_PADRAO, &sess.sessao_term_id, AGORA_BASE + 4)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.redimensionar_sessao_terminal(
            &ctx_leo,
            AREA_PADRAO,
            &sess.sessao_term_id,
            100,
            30,
            AGORA_BASE + 5
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.encerrar_sessao_terminal(
            &ctx_leo,
            AREA_PADRAO,
            &sess.sessao_term_id,
            Some(0),
            MotivoEncerramentoTerminal::FechadoPeloUsuario,
            AGORA_BASE + 6,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    let auds_term = repo
        .listar_auditoria_c5(Some("terminal"), Some(AREA_PADRAO), 50)
        .await?;
    let bloqueios_403: Vec<&str> = auds_term
        .iter()
        .filter(|a| a.resultado == "bloqueado_403")
        .map(|a| a.acao.as_str())
        .collect();
    assert_eq!(bloqueios_403.len(), 5);
    for acao in ["abrir", "listar", "consultar", "redimensionar", "encerrar"] {
        assert!(
            bloqueios_403.contains(&acao),
            "recusa 403 de terminal '{acao}' deveria estar auditada em auditoria_c5"
        );
    }

    // 4. Todas as 6 escritas migradas para `tx_imediata!` operam normalmente sob PRAGMAs.
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    assert!(repo.remover_membro_area(AREA_PADRAO, "ana").await?);
    assert_eq!(
        repo.limpar_idempotencia_expirada(AGORA_BASE + 100).await?,
        0
    );
    assert_eq!(
        repo.limpar_estados_previa_expirados(AGORA_BASE + 100)
            .await?,
        0
    );
    assert!(!repo.remover_marca_turno(AREA_PADRAO, "s", "t").await?);
    assert_eq!(
        repo.limpar_quarentenas_expiradas(AGORA_BASE + 100).await?,
        0
    );
    assert_eq!(repo.expirar_pedidos_chave(AGORA_BASE + 100).await?, 0);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 21..25. Regressões R3 (revisão entrega — achados #1..#5)
// =========================================================================

#[tokio::test]
async fn r3_achado1_sonda1_terminal_cliente_ativo_nao_morre_e_teto_12h() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let pedido = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-r3".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 120,
        rows: 36,
    };

    // Sonda 1: sessão aberta inicia com 0 clientes (C5-26/C5-27.4); ao conectar cliente
    // (/fluxo ou /ws), NÃO morre em T+1801 nem T+3600.
    let s1 = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE, &aditivas)
        .await?;
    assert_eq!(s1.clientes_conectados, 0);
    assert_eq!(s1.sem_cliente_desde, Some(AGORA_BASE));

    // Conectar 1º e 2º clientes e registrar atividade.
    let s1_c1_ini = repo
        .conectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s1.sessao_term_id, AGORA_BASE + 5)
        .await?;
    assert_eq!(s1_c1_ini.clientes_conectados, 1);
    assert_eq!(s1_c1_ini.sem_cliente_desde, None);
    let s1_c2 = repo
        .conectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s1.sessao_term_id, AGORA_BASE + 10)
        .await?;
    assert_eq!(s1_c2.clientes_conectados, 2);
    let s1_at = repo
        .registrar_atividade_terminal(&ctx_ana, AREA_PADRAO, &s1.sessao_term_id, AGORA_BASE + 20)
        .await?;
    assert_eq!(s1_at.ultima_atividade_em, AGORA_BASE + 20);

    // Desconectar 1 cliente -> ainda resta 1 cliente conectado -> sem_cliente_desde permanece None.
    let s1_c1 = repo
        .desconectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s1.sessao_term_id, AGORA_BASE + 30)
        .await?;
    assert_eq!(s1_c1.clientes_conectados, 1);
    assert_eq!(s1_c1.sem_cliente_desde, None);

    // Em T + 1801 (> 30 min), com cliente ainda conectado, NÃO é colhida!
    let colh_ativo = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colh_ativo.len(), 0);

    // Desconectar último cliente -> sem_cliente_desde gravado; em +1799s ainda viva, em +1801s colhida por Ociosidade.
    let t_zero = AGORA_BASE + politica.ociosidade_s + 10;
    let s1_c0 = repo
        .desconectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s1.sessao_term_id, t_zero)
        .await?;
    assert_eq!(s1_c0.clientes_conectados, 0);
    assert_eq!(s1_c0.sem_cliente_desde, Some(t_zero));

    let colh_antes = repo
        .colher_sessoes_terminal_expiradas(&politica, t_zero + politica.ociosidade_s - 1)
        .await?;
    assert_eq!(colh_antes.len(), 0);

    let colh_ociosa = repo
        .colher_sessoes_terminal_expiradas(&politica, t_zero + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colh_ociosa.len(), 1);
    assert_eq!(
        colh_ociosa[0].motivo.as_deref(),
        Some(MotivoEncerramentoTerminal::Ociosidade.as_str())
    );

    // Teto absoluto 12 h: mesmo COM cliente conectado, colhe em T + vida_maxima_s!
    let s2 = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 100, &aditivas)
        .await?;
    assert_eq!(s2.clientes_conectados, 0);
    let s2_con = repo
        .conectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s2.sessao_term_id, AGORA_BASE + 101)
        .await?;
    assert_eq!(s2_con.clientes_conectados, 1);
    let colh_12h = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE + 100 + politica.vida_maxima_s)
        .await?;
    assert_eq!(colh_12h.len(), 1);
    assert_eq!(colh_12h[0].sessao_term_id, s2.sessao_term_id);
    assert_eq!(
        colh_12h[0].motivo.as_deref(),
        Some(MotivoEncerramentoTerminal::LimiteVidaAbsoluta.as_str())
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r3_achado2_sonda2_varreduras_globais_nao_expiram_terceiros_por_1s() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    repo.definir_membro_area(AREA_PADRAO, "bruno", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let ctx_op = ctx_membro(PapelArea::Operador);
    let opcoes = opcoes_upload_folga();
    let aditivas = RegrasCaminhoAditivas::default();

    // Sonda 2 (uploads): Ana inicia em T+1; Bruno inicia em T (1s atrás pré-lock) ->
    // upload da Ana NÃO pode ser expirado; próximo PATCH da Ana em T+2 deve passar!
    let ped_ana = pedido_upload_drive("ana", Some("dev-ana"), "docs/ana.bin", 2_048);
    let up_ana = repo
        .iniciar_upload(&ctx_op, &ped_ana, &opcoes, AGORA_BASE + 1, &aditivas)
        .await?;
    let ped_bruno = pedido_upload_drive("bruno", Some("dev-bruno"), "docs/bruno.bin", 2_048);
    let _up_bruno = repo
        .iniciar_upload(&ctx_op, &ped_bruno, &opcoes, AGORA_BASE, &aditivas)
        .await?;

    // Também testar limpar_uploads_expirados(T): não deve expirar up_ana (T+1).
    let exp_up = repo.limpar_uploads_expirados(AGORA_BASE).await?;
    assert_eq!(exp_up, 0);

    let apos_patch = repo
        .aplicar_fatia_upload_cas(
            &up_ana.upload_id,
            "ana",
            Some("dev-ana"),
            "application/offset+octet-stream",
            0,
            1_024,
            AGORA_BASE + 2,
        )
        .await?;
    assert_eq!(apos_patch.offset_bytes, 1_024);

    // Terminal: Ana abre em T+1; colhedor roda em T -> sessão da Ana permanece ativa!
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let ctx_ana_term = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let ped_term = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-s2".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 80,
        rows: 24,
    };
    let sess = repo
        .abrir_sessao_terminal(
            &ctx_ana_term,
            &politica,
            &ped_term,
            AGORA_BASE + 1,
            &aditivas,
        )
        .await?;
    let colh_t = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE)
        .await?;
    assert_eq!(colh_t.len(), 0);
    let consultada = repo
        .consultar_sessao_terminal(
            &ctx_ana_term,
            AREA_PADRAO,
            &sess.sessao_term_id,
            AGORA_BASE + 2,
        )
        .await?;
    assert_eq!(consultada.estado, EstadoTerminalPersistido::Ativa);

    // Quarentena: criada em T+1; limpar_quarentenas_expiradas(T) NÃO apaga!
    let q = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "ana".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Pasta,
                origem_ref: "local/sonda2-hab".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &pacote_habilidade_limpo("sonda2-hab", "1.0.0"),
            "/tmp/q-sonda2-hab",
            AGORA_BASE + 1,
        )
        .await?;
    assert_eq!(repo.limpar_quarentenas_expiradas(AGORA_BASE).await?, 0);
    let (inst, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q.inspecao_id,
                resumo_sha256: q.resumo_sha256,
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "ana".to_owned(),
                papel: PapelConta::Membro,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Operacao,
                nivel3_ok: false,
                pode_escrever_area: true,
                agora_s: AGORA_BASE + 2,
                instalacao_existente: None,
            },
        )
        .await?;
    assert_eq!(inst.slug, "sonda2-hab");

    // Pedidos chave: criado em T+1; expirar_pedidos_chave(T) NÃO expira!
    let ped_ch = repo
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "ana".to_owned(),
                sessao_id: "sess-s2".to_owned(),
                agente: "claude".to_owned(),
                nome: "SONDA2_KEY".to_owned(),
                servico: "OpenAI".to_owned(),
                pra: "Teste sonda 2".to_owned(),
                onde: None,
                app_slug: None,
            },
            AGORA_BASE + 1,
        )
        .await?;
    assert_eq!(repo.expirar_pedidos_chave(AGORA_BASE).await?, 0);
    let pendentes = repo
        .listar_pedidos_chave_pendentes(&ctx_op, "ana", AGORA_BASE + 2)
        .await?;
    assert!(pendentes.iter().any(|p| p.id == ped_ch.id));

    // Estado de prévia: gravado em T+1; limpar_estados_previa_expirados(T) NÃO apaga!
    let _prev = repo
        .gravar_estado_previa(
            &ctx_op,
            "ana",
            AREA_PADRAO,
            "demos/sonda2",
            b"{\"ok\":1}",
            AGORA_BASE + 1,
            600,
            &aditivas,
        )
        .await?;
    assert_eq!(repo.limpar_estados_previa_expirados(AGORA_BASE).await?, 0);
    assert!(
        repo.ler_estado_previa(
            &ctx_op,
            "ana",
            AREA_PADRAO,
            "demos/sonda2",
            AGORA_BASE + 2,
            &aditivas
        )
        .await?
        .is_some()
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r3_achado3_sonda3_tem_scripts_persistido_apos_limpar_quarentena() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;

    // Sonda 3: pacote com script shebang SEM extensão (`bin/executar`).
    let mut pacote = pacote_habilidade_limpo("skill-shebang-sem-ext", "1.0.0");
    let corpo_script = b"#!/bin/sh\necho executavel\n".to_vec();
    pacote.push(EntradaArquivoPacote {
        caminho_rel: "bin/executar".to_owned(),
        tipo: TipoEntradaPacote::Arquivo,
        tamanho_declarado: Some(corpo_script.len() as u64),
        conteudo: corpo_script,
    });

    let q = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Pasta,
                origem_ref: "local/skill-shebang-sem-ext".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &pacote,
            "/tmp/q-shebang-r3",
            AGORA_BASE + 1,
        )
        .await?;
    assert!(q.tem_scripts);

    let (hab, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q.inspecao_id,
                resumo_sha256: q.resumo_sha256,
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: false,
                pode_escrever_area: true,
                agora_s: AGORA_BASE + 2,
                instalacao_existente: None,
            },
        )
        .await?;
    assert!(
        hab.tem_scripts,
        "habilidades_instaladas deve persistir tem_scripts=true na instalação"
    );

    // Apaga quarentena consumida via limpar_quarentenas_expiradas!
    let removidas = repo.limpar_quarentenas_expiradas(AGORA_BASE + 3).await?;
    assert_eq!(removidas, 1);

    // Mesmo sem linha em `habilidades_quarentena` e com `tem_scripts_declarado = false`,
    // promover sem Nível 3 DEVE falhar com 403!
    let err_sem_n3 = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_admin(false),
            &hab.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 4,
        )
        .await;
    assert_eq!(err_sem_n3.as_ref().err().map(|e| e.status), Some(403));
    assert_eq!(
        err_sem_n3.err().map(|e| e.codigo),
        Some("habilidade.equipe_scripts_requer_nivel3".to_owned())
    );

    // Com Nível 3 administrativo, promove normalmente mantendo `tem_scripts = true`.
    let promovida = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_admin(true),
            &hab.id,
            AREA_PADRAO,
            "leo",
            false,
            AGORA_BASE + 5,
        )
        .await?;
    assert_eq!(promovida.camada, CamadaHabilidade::Area);
    assert!(promovida.tem_scripts);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r3_achado4_abrir_terminal_revalida_areas_membros_no_lock() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let pedido = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-r3-lock".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 100,
        rows: 30,
    };

    // Sem vínculo em areas_membros -> 403 mesmo com ctx_ana.papel_area = Some(Operador).
    assert_eq!(
        repo.abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE, &aditivas)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // Adiciona ana -> abre OK; remove ana -> tentativa seguinte com contexto antigo recebe 403!
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let _s_ok = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 1, &aditivas)
        .await?;

    assert!(repo.remover_membro_area(AREA_PADRAO, "ana").await?);
    assert_eq!(
        repo.abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 2, &aditivas)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // Re-adiciona como operador, mas muda área para `somente_admins` -> 403!
    repo.definir_membro_area(
        AREA_PADRAO,
        "ana",
        PapelArea::Operador,
        "leo",
        AGORA_BASE + 3,
    )
    .await?;
    repo.definir_politica_acesso_area(AREA_PADRAO, "somente_admins", AGORA_BASE + 4)
        .await?;
    assert_eq!(
        repo.abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 5, &aditivas)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // Recusas 403 registradas em auditoria_c5 (`C5-29.4`).
    let auds = repo
        .listar_auditoria_c5(Some("terminal"), Some(AREA_PADRAO), 20)
        .await?;
    assert_eq!(
        auds.iter()
            .filter(|a| a.acao == "abrir" && a.resultado == "bloqueado_403")
            .count(),
        3
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r3_achado5_sync_preserva_rodando_e_finalizar_cas_etag() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);
    let cfg = ConfigSyncArea {
        habilitado: true,
        pausado: false,
        remoto_url: "https://github.com/org/trabalho.git".to_owned(),
        ramo: "main".to_owned(),
        intervalo_min: 10,
        modo_integracao: ModoIntegracaoSync::FfOnly,
        cofre_ref: None,
    };

    let inicial = repo
        .salvar_sync_config(&admin, AREA_PADRAO, &cfg, None, AGORA_BASE)
        .await?;
    assert_eq!(inicial.estado, EstadoSync::Ok);

    // Inicia rodada -> estado = 'rodando', gera rodada_token próprio.
    let rodando = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 10)
        .await?;
    assert_eq!(rodando.estado, EstadoSync::Rodando);
    let rodada_token = rodando
        .rodada_token
        .as_deref()
        .ok_or("rodada_token deve estar preenchido ao iniciar")?;
    assert_eq!(rodando.rodada_iniciada_em, Some(AGORA_BASE + 10));

    // salvar_sync_config durante rodada em curso preserva estado = 'rodando', rodada_token
    // e rodada_iniciada_em (troca apenas etag; NÃO libera 2ª rodada!).
    let mut cfg2 = cfg.clone();
    cfg2.intervalo_min = 20;
    let apos_save = repo
        .salvar_sync_config(
            &admin,
            AREA_PADRAO,
            &cfg2,
            Some(&rodando.etag),
            AGORA_BASE + 11,
        )
        .await?;
    assert_eq!(apos_save.estado, EstadoSync::Rodando);
    assert_eq!(apos_save.config.intervalo_min, 20);
    assert_ne!(apos_save.etag, rodando.etag);
    assert_eq!(apos_save.rodada_token.as_deref(), Some(rodada_token));
    assert_eq!(apos_save.rodada_iniciada_em, Some(AGORA_BASE + 10));
    assert_eq!(
        repo.iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 12)
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // alternar_pausa_sync durante rodada em curso também preserva estado = 'rodando' e rodada_token!
    let apos_pausa = repo
        .alternar_pausa_sync(&admin, AREA_PADRAO, true, AGORA_BASE + 13)
        .await?;
    assert_eq!(apos_pausa.estado, EstadoSync::Rodando);
    assert!(apos_pausa.config.pausado);
    assert_ne!(apos_pausa.etag, apos_save.etag);
    assert_eq!(apos_pausa.rodada_token.as_deref(), Some(rodada_token));
    assert_eq!(apos_pausa.rodada_iniciada_em, Some(AGORA_BASE + 10));

    // finalizar_rodada_sync com token errado (ex.: passando etag no lugar de rodada_token) devolve 409!
    let err_token_errado = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            &apos_pausa.etag,
            EstadoSync::Ok,
            Some("deadbeef"),
            None,
            AGORA_BASE + 14,
        )
        .await;
    assert_eq!(err_token_errado.err().map(|e| e.status), Some(409));

    // finalizar_rodada_sync com o rodada_token original da rodada conclui normalmente mesmo
    // após salvar_sync_config e alternar_pausa_sync terem trocado o etag!
    let (finalizada, _) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            rodada_token,
            EstadoSync::Ok,
            Some("deadbeef"),
            None,
            AGORA_BASE + 15,
        )
        .await?;
    assert_eq!(finalizada.estado, EstadoSync::Pausado);
    assert_eq!(finalizada.rodada_token, None);
    assert_eq!(finalizada.rodada_iniciada_em, None);

    // Tentar finalizar novamente quando estado != 'rodando' devolve 409!
    let err_ja_finalizada = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            rodada_token,
            EstadoSync::Ok,
            None,
            None,
            AGORA_BASE + 16,
        )
        .await;
    assert_eq!(err_ja_finalizada.err().map(|e| e.status), Some(409));

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r4_defeito1_sync_rodada_token_pos_pausa_save_e_recuperacao_orfa() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);
    let cfg = ConfigSyncArea {
        habilitado: true,
        pausado: false,
        remoto_url: "https://github.com/org/trabalho.git".to_owned(),
        ramo: "main".to_owned(),
        intervalo_min: 10,
        modo_integracao: ModoIntegracaoSync::FfOnly,
        cofre_ref: None,
    };

    let _ = repo
        .salvar_sync_config(&admin, AREA_PADRAO, &cfg, None, AGORA_BASE)
        .await?;

    // Cenário 1: iniciar_rodada_sync_cas -> alternar_pausa_sync + salvar_sync_config no meio da
    // rodada (trocando etag duas vezes) -> finalizar_rodada_sync com rodada_token original PASSA!
    let r1 = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 10)
        .await?;
    let tok1 = r1
        .rodada_token
        .clone()
        .ok_or("r1 deve possuir rodada_token")?;
    assert_eq!(r1.rodada_iniciada_em, Some(AGORA_BASE + 10));

    let pausada = repo
        .alternar_pausa_sync(&admin, AREA_PADRAO, true, AGORA_BASE + 11)
        .await?;
    assert_eq!(pausada.estado, EstadoSync::Rodando);
    assert_eq!(pausada.rodada_token.as_deref(), Some(tok1.as_str()));
    assert_ne!(pausada.etag, r1.etag);

    let mut cfg_edit = cfg.clone();
    cfg_edit.intervalo_min = 30;
    cfg_edit.pausado = false;
    let salva = repo
        .salvar_sync_config(
            &admin,
            AREA_PADRAO,
            &cfg_edit,
            Some(&pausada.etag),
            AGORA_BASE + 12,
        )
        .await?;
    assert_eq!(salva.estado, EstadoSync::Rodando);
    assert_eq!(salva.rodada_token.as_deref(), Some(tok1.as_str()));
    assert_eq!(salva.rodada_iniciada_em, Some(AGORA_BASE + 10));
    assert_ne!(salva.etag, pausada.etag);

    let (fim1, _) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            &tok1,
            EstadoSync::Ok,
            Some("1111aaaa"),
            None,
            AGORA_BASE + 13,
        )
        .await?;
    assert_eq!(fim1.estado, EstadoSync::Ok);
    assert_eq!(fim1.ultimo_commit.as_deref(), Some("1111aaaa"));
    assert_eq!(fim1.rodada_token, None);
    assert_eq!(fim1.rodada_iniciada_em, None);

    // Cenário 2: queda simulada (processo morre sem finalizar) -> reconciliar_rodadas_sync_orfas
    // não expira por skew 1s nem antes do timeout, mas destrava ao atingir timeout_orfa_s!
    let t_queda = AGORA_BASE + 100;
    let r2 = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t_queda).await?;
    let tok2 = r2
        .rodada_token
        .clone()
        .ok_or("r2 deve possuir rodada_token")?;
    let timeout_orfa = 600;

    // Skew 1s no passado: NÃO pode expirar rodada recém-iniciada!
    let rec_skew = repo
        .reconciliar_rodadas_sync_orfas(t_queda - 1, timeout_orfa)
        .await?;
    assert_eq!(rec_skew.len(), 0);

    // Antes do timeout: NÃO reconcilia.
    let rec_cedo = repo
        .reconciliar_rodadas_sync_orfas(t_queda + timeout_orfa - 1, timeout_orfa)
        .await?;
    assert_eq!(rec_cedo.len(), 0);

    // No timeout: reconcilia para PausadoErro com motivo sanitizado e limpa rodada_token.
    let rec_ok = repo
        .reconciliar_rodadas_sync_orfas(t_queda + timeout_orfa, timeout_orfa)
        .await?;
    assert_eq!(rec_ok.len(), 1);
    assert!(rec_ok[0].1, "primeira rodada órfã deve emitir aviso");
    assert_eq!(rec_ok[0].0.area_id, AREA_PADRAO);
    assert_eq!(rec_ok[0].0.estado, EstadoSync::PausadoErro);
    assert_eq!(
        rec_ok[0].0.ultimo_erro_motivo.as_deref(),
        Some("rodada_orfa_expirada")
    );
    assert_eq!(rec_ok[0].0.rodada_token, None);
    assert_eq!(rec_ok[0].0.rodada_iniciada_em, None);

    // Finalizar com token da rodada morta devolve 409; iniciar nova rodada funciona limpo!
    assert_eq!(
        repo.finalizar_rodada_sync(
            AREA_PADRAO,
            &tok2,
            EstadoSync::Ok,
            None,
            None,
            t_queda + timeout_orfa + 1,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(409)
    );
    let t_retoma = t_queda + timeout_orfa + 5;
    let r3 = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t_retoma).await?;
    let tok3 = r3
        .rodada_token
        .clone()
        .ok_or("r3 deve possuir rodada_token")?;
    assert_ne!(tok3, tok2);

    // Cenário 3: queda simulada sem reconciliação explícita -> iniciar_rodada_sync_cas_com_timeout
    // bloqueia com 409 antes do timeout e destrava automaticamente ao atingir timeout_orfa_s!
    assert_eq!(
        repo.iniciar_rodada_sync_cas_com_timeout(
            AREA_PADRAO,
            t_retoma + timeout_orfa - 1,
            timeout_orfa
        )
        .await
        .err()
        .map(|e| e.status),
        Some(409)
    );
    let r4 = repo
        .iniciar_rodada_sync_cas_com_timeout(AREA_PADRAO, t_retoma + timeout_orfa, timeout_orfa)
        .await?;
    let tok4 = r4
        .rodada_token
        .clone()
        .ok_or("r4 deve possuir novo rodada_token")?;
    assert_ne!(tok4, tok3);
    assert_eq!(r4.rodada_iniciada_em, Some(t_retoma + timeout_orfa));

    // Token da rodada órfã r3 falha com 409; token da r4 conclui com Ok.
    assert_eq!(
        repo.finalizar_rodada_sync(
            AREA_PADRAO,
            &tok3,
            EstadoSync::Ok,
            None,
            None,
            t_retoma + timeout_orfa + 1,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(409)
    );
    let (fim4, _) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            &tok4,
            EstadoSync::Ok,
            Some("2222bbbb"),
            None,
            t_retoma + timeout_orfa + 2,
        )
        .await?;
    assert_eq!(fim4.estado, EstadoSync::Ok);
    assert_eq!(fim4.ultimo_commit.as_deref(), Some("2222bbbb"));
    assert_eq!(fim4.rodada_token, None);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r4_defeito2_terminal_abre_com_zero_clientes_e_ciclo_ws_pareado() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let pedido = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-r4".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 120,
        rows: 36,
    };

    // (a) Sessão aberta e abandonada sem conectar /ws inicia com clientes_conectados = 0
    // e morre após 30 min (T + 1801).
    let s_aband = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE, &aditivas)
        .await?;
    assert_eq!(s_aband.clientes_conectados, 0);
    assert_eq!(s_aband.sem_cliente_desde, Some(AGORA_BASE));

    let colh_antes = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE + politica.ociosidade_s - 1)
        .await?;
    assert_eq!(colh_antes.len(), 0);

    let colh_aband = repo
        .colher_sessoes_terminal_expiradas(&politica, AGORA_BASE + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colh_aband.len(), 1);
    assert_eq!(colh_aband[0].sessao_term_id, s_aband.sessao_term_id);
    assert_eq!(
        colh_aband[0].motivo.as_deref(),
        Some(MotivoEncerramentoTerminal::Ociosidade.as_str())
    );

    // (b) Sessão conectada via /ws (0 -> 1) NÃO é colhida em T+1801; só morre no teto 12 h.
    let t_b = AGORA_BASE + 3_000;
    let s_ws = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, t_b, &aditivas)
        .await?;
    assert_eq!(s_ws.clientes_conectados, 0);
    let s_ws_con = repo
        .conectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s_ws.sessao_term_id, t_b + 2)
        .await?;
    assert_eq!(s_ws_con.clientes_conectados, 1);
    assert_eq!(s_ws_con.sem_cliente_desde, None);

    let colh_b_ativo = repo
        .colher_sessoes_terminal_expiradas(&politica, t_b + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colh_b_ativo.len(), 0);

    // (c) Conectar + desconectar pareados (0 -> 1 -> 0) NÃO deixam cliente fantasma:
    // colhe em 30 min após desconexão (não fica presa 12 h!).
    let t_c = t_b + politica.ociosidade_s + 10;
    let s_par = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, t_c, &aditivas)
        .await?;
    assert_eq!(s_par.clientes_conectados, 0);
    let s_par_on = repo
        .conectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s_par.sessao_term_id, t_c + 1)
        .await?;
    assert_eq!(s_par_on.clientes_conectados, 1);
    let t_off = t_c + 20;
    let s_par_off = repo
        .desconectar_cliente_terminal(&ctx_ana, AREA_PADRAO, &s_par.sessao_term_id, t_off)
        .await?;
    assert_eq!(s_par_off.clientes_conectados, 0);
    assert_eq!(s_par_off.sem_cliente_desde, Some(t_off));

    let colh_c = repo
        .colher_sessoes_terminal_expiradas(&politica, t_off + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colh_c.len(), 1);
    assert_eq!(colh_c[0].sessao_term_id, s_par.sessao_term_id);
    assert_eq!(
        colh_c[0].motivo.as_deref(),
        Some(MotivoEncerramentoTerminal::Ociosidade.as_str())
    );

    // Sessão s_ws (ainda conectada) só é colhida no teto absoluto 12 h.
    let colh_12h = repo
        .colher_sessoes_terminal_expiradas(&politica, t_b + politica.vida_maxima_s)
        .await?;
    assert_eq!(colh_12h.len(), 1);
    assert_eq!(colh_12h[0].sessao_term_id, s_ws.sessao_term_id);
    assert_eq!(
        colh_12h[0].motivo.as_deref(),
        Some(MotivoEncerramentoTerminal::LimiteVidaAbsoluta.as_str())
    );

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r5_achado1_sonda_r4d_reconciliar_clientes_terminal_no_boot() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    repo.definir_membro_area(AREA_PADRAO, "bruno", PapelArea::Operador, "leo", AGORA_BASE)
        .await?;
    let politica = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx_ana = ctx_terminal("ana", PapelConta::Membro, PapelArea::Operador);
    let ctx_bruno = ctx_terminal("bruno", PapelConta::Membro, PapelArea::Operador);
    let pedido = PedidoAbrirTerminalRepo {
        area_id: AREA_PADRAO.to_owned(),
        no_id: "vps-r5".to_owned(),
        raiz_area: "/srv/areas/trabalho".to_owned(),
        pasta_rel_bruta: None,
        cols: 120,
        rows: 36,
    };

    // Bruno abre 1 sessão e nunca conecta (sem_cliente_desde = AGORA_BASE); o boot deve preservá-la.
    let s_bruno = repo
        .abrir_sessao_terminal(&ctx_bruno, &politica, &pedido, AGORA_BASE, &aditivas)
        .await?;
    assert_eq!(s_bruno.clientes_conectados, 0);
    assert_eq!(s_bruno.sem_cliente_desde, Some(AGORA_BASE));

    // Ana abre 8 sessões (teto por pessoa) e conecta 1 cliente WS em cada uma.
    let mut ids_ana = Vec::new();
    for i in 0..8_i64 {
        let s = repo
            .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + i, &aditivas)
            .await?;
        let s_on = repo
            .conectar_cliente_terminal(
                &ctx_ana,
                AREA_PADRAO,
                &s.sessao_term_id,
                AGORA_BASE + 10 + i,
            )
            .await?;
        assert_eq!(s_on.clientes_conectados, 1);
        assert_eq!(s_on.sem_cliente_desde, None);
        ids_ana.push(s.sessao_term_id);
    }

    // 9ª sessão da Ana bate no teto (429).
    let err_9a = repo
        .abrir_sessao_terminal(&ctx_ana, &politica, &pedido, AGORA_BASE + 50, &aditivas)
        .await;
    assert_eq!(err_9a.err().map(|e| e.status), Some(429));

    // Reinício do serviço entre conectar e desconectar -> reconciliar_clientes_terminal_no_boot!
    let t_boot = AGORA_BASE + 200;
    let reconciliadas = repo.reconciliar_clientes_terminal_no_boot(t_boot).await?;
    assert_eq!(
        reconciliadas, 8,
        "somente as 8 sessões com cliente fantasma devem ser reconciliadas"
    );

    // Chamar de novo é idempotente (0 linhas afetadas).
    assert_eq!(
        repo.reconciliar_clientes_terminal_no_boot(t_boot + 1)
            .await?,
        0
    );

    // Sessão do Bruno preserva sem_cliente_desde original (AGORA_BASE, não t_boot).
    let bruno_lida = repo
        .consultar_sessao_terminal(&ctx_bruno, AREA_PADRAO, &s_bruno.sessao_term_id, t_boot + 2)
        .await?;
    assert_eq!(bruno_lida.clientes_conectados, 0);
    assert_eq!(bruno_lida.sem_cliente_desde, Some(AGORA_BASE));

    // Sessões da Ana agora estão com clientes_conectados = 0 e sem_cliente_desde = Some(t_boot).
    let ana0 = repo
        .consultar_sessao_terminal(&ctx_ana, AREA_PADRAO, &ids_ana[0], t_boot + 2)
        .await?;
    assert_eq!(ana0.clientes_conectados, 0);
    assert_eq!(ana0.sem_cliente_desde, Some(t_boot));

    // Em t_boot + 1801 (> 30 min), todas as 8 da Ana (e a do Bruno) são colhidas normalmente!
    let colhidas = repo
        .colher_sessoes_terminal_expiradas(&politica, t_boot + politica.ociosidade_s + 1)
        .await?;
    assert_eq!(colhidas.len(), 9);

    // Agora a 9ª abertura da Ana passa limpo (não ficou travada 12 h em 429)!
    let s_nova = repo
        .abrir_sessao_terminal(
            &ctx_ana,
            &politica,
            &pedido,
            t_boot + politica.ociosidade_s + 5,
            &aditivas,
        )
        .await?;
    assert_eq!(s_nova.clientes_conectados, 0);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r5_achado2_sonda_r4a_r4b_heartbeat_rodada_longa_e_limpa_erro_no_ok() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);
    let cfg = ConfigSyncArea {
        habilitado: true,
        pausado: false,
        remoto_url: "https://github.com/org/trabalho.git".to_owned(),
        ramo: "main".to_owned(),
        intervalo_min: 10,
        modo_integracao: ModoIntegracaoSync::FfOnly,
        cofre_ref: None,
    };
    let _ = repo
        .salvar_sync_config(&admin, AREA_PADRAO, &cfg, None, AGORA_BASE)
        .await?;

    // Simula rodada órfã anterior que deixou ultimo_erro_motivo = "rodada_orfa_expirada".
    let _r_orfa = repo
        .iniciar_rodada_sync_cas(AREA_PADRAO, AGORA_BASE + 10)
        .await?;
    let rec = repo
        .reconciliar_rodadas_sync_orfas(AGORA_BASE + 10 + 1_800, 1_800)
        .await?;
    assert_eq!(rec.len(), 1);
    assert_eq!(
        rec[0].0.ultimo_erro_motivo.as_deref(),
        Some("rodada_orfa_expirada")
    );

    // Inicia rodada longa em T0.
    let t0 = AGORA_BASE + 2_000;
    let longa = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t0).await?;
    let tok = longa
        .rodada_token
        .clone()
        .ok_or("rodada longa deve possuir rodada_token")?;
    let etag_ini = longa.etag.clone();

    // Em +20 min (1200 s), renova heartbeat com sucesso sem mudar etag nem rodada_token.
    let hb = repo
        .renovar_heartbeat_rodada_sync(AREA_PADRAO, &tok, t0 + 1_200)
        .await?;
    assert_eq!(hb.rodada_iniciada_em, Some(t0 + 1_200));
    assert_eq!(hb.rodada_token.as_deref(), Some(tok.as_str()));
    assert_eq!(hb.etag, etag_ini);

    // Heartbeat com token errado devolve 409.
    assert_eq!(
        repo.renovar_heartbeat_rodada_sync(AREA_PADRAO, "syncrun_invalido", t0 + 1_201)
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // Em +31 min (1860 s > 30 min do início, porém apenas 11 min após heartbeat):
    // NÃO é tomada por nova rodada nem reconciliada como órfã!
    assert_eq!(
        repo.reconciliar_rodadas_sync_orfas(t0 + 1_860, 1_800)
            .await?
            .len(),
        0
    );
    assert_eq!(
        repo.iniciar_rodada_sync_cas(AREA_PADRAO, t0 + 1_860)
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // Finaliza rodada longa com Ok -> limpa ultimo_erro_motivo e ultimo_erro_avisado_em (R4-B)!
    let (fim, emitir) = repo
        .finalizar_rodada_sync(
            AREA_PADRAO,
            &tok,
            EstadoSync::Ok,
            Some("cafe1234"),
            Some("erro_residual_ignorado_no_ok"),
            t0 + 1_900,
        )
        .await?;
    assert!(!emitir);
    assert_eq!(fim.estado, EstadoSync::Ok);
    assert_eq!(fim.ultimo_commit.as_deref(), Some("cafe1234"));
    assert_eq!(fim.ultimo_erro_motivo, None);
    assert_eq!(fim.ultimo_erro_avisado_em, None);
    assert_eq!(fim.rodada_token, None);

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

#[tokio::test]
async fn r5_achado3_sonda_r4c_reconciliar_sync_orfas_deduplica_aviso_6h() -> Res {
    let (_dir, repo) = criar_ambiente_c5().await?;
    let admin = ctx_admin(true);
    let cfg = ConfigSyncArea {
        habilitado: true,
        pausado: false,
        remoto_url: "https://github.com/org/trabalho.git".to_owned(),
        ramo: "main".to_owned(),
        intervalo_min: 10,
        modo_integracao: ModoIntegracaoSync::FfOnly,
        cofre_ref: None,
    };
    let _ = repo
        .salvar_sync_config(&admin, AREA_PADRAO, &cfg, None, AGORA_BASE)
        .await?;

    // 1ª rodada órfã: reconciliada em T1 -> emitir_aviso == true e ultimo_erro_avisado_em == Some(T1).
    let t0 = AGORA_BASE + 100;
    let _ = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t0).await?;
    let t1 = t0 + 1_800;
    let rec1 = repo.reconciliar_rodadas_sync_orfas(t1, 1_800).await?;
    assert_eq!(rec1.len(), 1);
    assert!(rec1[0].1, "1ª rodada órfã deve emitir aviso (true)");
    assert_eq!(rec1[0].0.estado, EstadoSync::PausadoErro);
    assert_eq!(rec1[0].0.ultimo_erro_avisado_em, Some(t1));

    // 2ª rodada órfã 66 min depois (dentro da janela de 6 h): emitir_aviso == false,
    // preservando ultimo_erro_avisado_em == Some(T1)!
    let t2_ini = t1 + 2_160; // +36 min
    let _ = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t2_ini).await?;
    let t2 = t2_ini + 1_800; // +66 min após T1
    let rec2 = repo.reconciliar_rodadas_sync_orfas(t2, 1_800).await?;
    assert_eq!(rec2.len(), 1);
    assert!(
        !rec2[0].1,
        "2ª rodada órfã 66 min depois deve ser deduplicada (false)"
    );
    assert_eq!(rec2[0].0.ultimo_erro_avisado_em, Some(t1));

    // 3ª rodada órfã após a janela de 6 h (21_600 s): volta a emitir aviso (true)!
    let t3_ini = t1 + 21_600;
    let _ = repo.iniciar_rodada_sync_cas(AREA_PADRAO, t3_ini).await?;
    let t3 = t3_ini + 1_800;
    let rec3 = repo.reconciliar_rodadas_sync_orfas(t3, 1_800).await?;
    assert_eq!(rec3.len(), 1);
    assert!(
        rec3[0].1,
        "após janela de 6 h deve voltar a emitir aviso (true)"
    );
    assert_eq!(rec3[0].0.ultimo_erro_avisado_em, Some(t3));

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// Prompts prontos (C5-34.4, TC5-15 e TC5-33): tabela `prompts_prontos` (migração oficial 052)
// =========================================================================

mod prompts_prontos {
    use super::*;
    use nucleo_arquivos_eventos::c5::prompts::{
        EscopoPrompt, FiltroPrompts, OrigemPrompt, PedidoAtualizarPrompt, PedidoCriarPrompt,
    };

    fn pedido(escopo: EscopoPrompt, area: Option<&str>, slug: &str) -> PedidoCriarPrompt {
        PedidoCriarPrompt {
            escopo,
            area_id: area.map(str::to_owned),
            slug: slug.to_owned(),
            nome: "  Revisar PR  ".to_owned(),
            resumo: Some("Revisão objetiva".to_owned()),
            categoria: "qualidade-testes".to_owned(),
            corpo: "Revise {{arquivo}} com foco em {{tema}}.\nSem enviar nada.".to_owned(),
            variaveis: Some(vec!["arquivo".to_owned(), "tema".to_owned()]),
            origem: None,
        }
    }

    async fn inserir_cru(pool: &SqlitePool, valores: &str) -> Result<(), sqlx::Error> {
        sqlx::query(&format!(
            "INSERT INTO prompts_prontos (id, slug, escopo, origem, area_id, pessoa, categoria, nome, \
             resumo, corpo, variaveis_json, ligado, etag, criado_por, criado_em, atualizado_em) \
             VALUES ({valores})"
        ))
        .execute(pool)
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn ddl_recusa_formas_invalidas_tc5_15() -> Res {
        let (_dir, repo) = criar_ambiente_c5().await?;
        let pool = repo.pool_nucleo();
        let ok = "'prm_1', 'revisar', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'Nome', '', \
                  'corpo', '[]', 1, 'e1', 'ana', 1, 1";
        inserir_cru(pool, ok).await?;
        let recusas = [
            (
                "categoria fora das 9",
                "'prm_2', 'a', 'pessoal', 'customizado', NULL, 'ana', 'outra', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "slug com maiúscula",
                "'prm_3', 'Abc', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "slug começando por hífen",
                "'prm_4', '-a', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "slug com sublinhado",
                "'prm_5', 'a_b', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "pessoal sem pessoa",
                "'prm_6', 'a', 'pessoal', 'customizado', NULL, NULL, 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "pessoal com área",
                "'prm_7', 'a', 'pessoal', 'customizado', 'trabalho', 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "equipe sem área",
                "'prm_8', 'a', 'equipe', 'customizado', NULL, NULL, 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "equipe com pessoa",
                "'prm_9', 'a', 'equipe', 'customizado', 'trabalho', 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "variaveis_json objeto",
                "'prm_10', 'a', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '{}', 1, 'e', 'ana', 1, 1",
            ),
            (
                "variaveis_json inválido",
                "'prm_11', 'a', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', 'x', 1, 'e', 'ana', 1, 1",
            ),
            (
                "corpo só espaços",
                "'prm_12', 'a', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', '   ', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "escopo fabrica",
                "'prm_13', 'a', 'fabrica', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "etag vazio",
                "'prm_14', 'a', 'pessoal', 'customizado', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, ' ', 'ana', 1, 1",
            ),
            (
                "área inexistente",
                "'prm_15', 'a', 'equipe', 'customizado', 'nenhuma', NULL, 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
            (
                "mesmo slug e titular",
                "'prm_16', 'revisar', 'pessoal', 'catalogo', NULL, 'ana', 'rust', 'N', '', 'c', '[]', 1, 'e', 'ana', 1, 1",
            ),
        ];
        for (rotulo, valores) in recusas {
            assert!(
                inserir_cru(pool, valores).await.is_err(),
                "deveria recusar: {rotulo}"
            );
        }
        // Mesmo slug em outro titular e em equipe convivem.
        inserir_cru(pool, "'prm_17', 'revisar', 'pessoal', 'customizado', NULL, 'bruno', 'rust', 'N', '', 'c', '[]', 1, 'e', 'bruno', 1, 1").await?;
        inserir_cru(pool, "'prm_18', 'revisar', 'equipe', 'catalogo', 'trabalho', NULL, 'rust', 'N', '', 'c', '[\"a\"]', 1, 'e', 'leo', 1, 1").await?;
        Ok(())
    }

    #[tokio::test]
    async fn crud_escopos_etag_fabrica_e_404_sem_oraculo_tc5_33() -> Res {
        let (_dir, repo) = criar_ambiente_c5().await?;
        let admin = ctx_admin(false);
        let membro = ctx_membro(PapelArea::Operador);
        let t = AGORA_BASE;
        // A área padrão tem política `lista`: ana é membro, bruno não.
        repo.definir_membro_area(AREA_PADRAO, "ana", PapelArea::Operador, "leo", t)
            .await?;

        // Pessoal: titular é o ator; nome aparado; variáveis guardadas na ordem.
        let p_ana = repo
            .criar_prompt_pronto(
                &membro,
                "ana",
                &pedido(EscopoPrompt::Pessoal, None, "revisar"),
                t,
            )
            .await?;
        assert!(p_ana.id.starts_with("prm_") && p_ana.id.len() == 36);
        assert_eq!(p_ana.pessoa.as_deref(), Some("ana"));
        assert_eq!(p_ana.area_id, None);
        assert_eq!(p_ana.nome, "Revisar PR");
        assert_eq!(p_ana.variaveis, vec!["arquivo", "tema"]);
        assert_eq!(p_ana.origem, OrigemPrompt::Customizado);

        // Slug repetido no mesmo escopo e titular: 409; outro titular pode.
        let e = repo
            .criar_prompt_pronto(
                &membro,
                "ana",
                &pedido(EscopoPrompt::Pessoal, None, "revisar"),
                t,
            )
            .await
            .err()
            .ok_or("slug duplicado deveria falhar")?;
        assert_eq!(
            (e.status, e.codigo.as_str()),
            (409, "prompts.slug_duplicado")
        );
        let p_bruno = repo
            .criar_prompt_pronto(
                &membro,
                "bruno",
                &pedido(EscopoPrompt::Pessoal, None, "revisar"),
                t,
            )
            .await?;

        // Equipe: membro recebe 403; administrador cria na área.
        let e = repo
            .criar_prompt_pronto(
                &membro,
                "ana",
                &pedido(EscopoPrompt::Equipe, Some(AREA_PADRAO), "padrao-time"),
                t,
            )
            .await
            .err()
            .ok_or("membro não cria prompt de equipe")?;
        assert_eq!((e.status, e.codigo.as_str()), (403, "prompts.requer_admin"));
        let e = repo
            .criar_prompt_pronto(&admin, "leo", &pedido(EscopoPrompt::Equipe, None, "x"), t)
            .await
            .err()
            .ok_or("equipe sem área")?;
        assert_eq!(e.codigo, "prompts.area_obrigatoria");
        let p_time = repo
            .criar_prompt_pronto(
                &admin,
                "leo",
                &pedido(EscopoPrompt::Equipe, Some(AREA_PADRAO), "padrao-time"),
                t,
            )
            .await?;
        assert_eq!(p_time.area_id.as_deref(), Some(AREA_PADRAO));
        assert_eq!(p_time.pessoa, None);

        // Entrada inválida: categoria fora das 9, slug, variáveis, corpo com bidi.
        for (mexe, codigo) in [
            (
                Box::new(|p: &mut PedidoCriarPrompt| p.categoria = "outra".to_owned())
                    as Box<dyn Fn(&mut PedidoCriarPrompt)>,
                "prompts.categoria_invalido",
            ),
            (
                Box::new(|p: &mut PedidoCriarPrompt| p.slug = "Com_Maiuscula".to_owned()),
                "prompts.slug_invalido",
            ),
            (
                Box::new(|p: &mut PedidoCriarPrompt| {
                    p.variaveis = Some(vec!["a".to_owned(), "a".to_owned()]);
                }),
                "prompts.variaveis_invalido",
            ),
            (
                Box::new(|p: &mut PedidoCriarPrompt| {
                    p.corpo = "texto \u{202E}invertido".to_owned()
                }),
                "prompts.corpo_invalido",
            ),
            (
                Box::new(|p: &mut PedidoCriarPrompt| p.nome = "   ".to_owned()),
                "prompts.nome_invalido",
            ),
        ] {
            let mut p = pedido(EscopoPrompt::Pessoal, None, "outro");
            mexe(&mut p);
            let e = repo
                .criar_prompt_pronto(&membro, "ana", &p, t)
                .await
                .err()
                .ok_or(codigo)?;
            assert_eq!((e.status, e.codigo.as_str()), (400, codigo));
        }

        // Listagem: cada titular só vê os seus; equipe só com a área.
        let so_ana = repo
            .listar_prompts_prontos(&membro, "ana", &FiltroPrompts::default())
            .await?;
        assert_eq!(
            so_ana.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec![p_ana.id.as_str()]
        );
        let com_area = repo
            .listar_prompts_prontos(
                &membro,
                "ana",
                &FiltroPrompts {
                    area_id: Some(AREA_PADRAO.to_owned()),
                    ..FiltroPrompts::default()
                },
            )
            .await?;
        assert_eq!(com_area.len(), 2);
        assert!(com_area.iter().any(|p| p.id == p_time.id));
        assert!(!com_area.iter().any(|p| p.id == p_bruno.id));
        let filtrado = repo
            .listar_prompts_prontos(
                &membro,
                "ana",
                &FiltroPrompts {
                    area_id: Some(AREA_PADRAO.to_owned()),
                    escopo: Some(EscopoPrompt::Equipe),
                    q: Some("PADRAO".to_owned()),
                    categoria: Some("qualidade-testes".to_owned()),
                },
            )
            .await?;
        assert_eq!(filtrado.len(), 1);
        let e = repo
            .listar_prompts_prontos(
                &membro,
                "ana",
                &FiltroPrompts {
                    categoria: Some("outra".to_owned()),
                    ..FiltroPrompts::default()
                },
            )
            .await
            .err()
            .ok_or("filtro de categoria inválida")?;
        assert_eq!(e.status, 400);

        // 404 sem oráculo: prompt pessoal alheio e id inexistente dão a mesma resposta.
        let patch = |etag: &str| PedidoAtualizarPrompt {
            etag_base: etag.to_owned(),
            nome: Some("Novo nome".to_owned()),
            ..PedidoAtualizarPrompt::default()
        };
        let alheio = repo
            .atualizar_prompt_pronto(&membro, "bruno", &p_ana.id, &patch(&p_ana.etag), t + 1)
            .await
            .err()
            .ok_or("bruno não edita o prompt da ana")?;
        let inexistente = repo
            .atualizar_prompt_pronto(
                &membro,
                "bruno",
                "prm_00000000000000000000000000000000",
                &patch("x"),
                t + 1,
            )
            .await
            .err()
            .ok_or("id inexistente")?;
        assert_eq!(
            (alheio.status, alheio.codigo.as_str()),
            (404, "prompts.nao_encontrado")
        );
        assert_eq!(
            (alheio.status, &alheio.codigo, &alheio.mensagem),
            (
                inexistente.status,
                &inexistente.codigo,
                &inexistente.mensagem
            )
        );
        let e = repo
            .remover_prompt_pronto(&membro, "bruno", &p_ana.id, None, t + 1)
            .await
            .err()
            .ok_or("bruno não remove o prompt da ana")?;
        assert_eq!(e.status, 404);
        // Equipe de área fora do acesso (bruno não é membro): também 404, e listar a área dá 403.
        let e = repo
            .atualizar_prompt_pronto(&membro, "bruno", &p_time.id, &patch(&p_time.etag), t + 1)
            .await
            .err()
            .ok_or("bruno não enxerga o prompt de equipe")?;
        assert_eq!(
            (e.status, e.codigo.as_str()),
            (404, "prompts.nao_encontrado")
        );
        let e = repo
            .listar_prompts_prontos(
                &membro,
                "bruno",
                &FiltroPrompts {
                    area_id: Some(AREA_PADRAO.to_owned()),
                    ..FiltroPrompts::default()
                },
            )
            .await
            .err()
            .ok_or("bruno não lista a área")?;
        assert_eq!(e.status, 403);

        // Fábrica: somente leitura (403), antes de qualquer SELECT.
        for id in ["fab_revisar-pr", "fab_essencial"] {
            let e = repo
                .atualizar_prompt_pronto(&admin, "leo", id, &patch("x"), t + 1)
                .await
                .err()
                .ok_or("fábrica é imutável")?;
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (403, "prompts.fabrica_imutavel")
            );
            let e = repo
                .remover_prompt_pronto(&admin, "leo", id, None, t + 1)
                .await
                .err()
                .ok_or("fábrica é imutável")?;
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (403, "prompts.fabrica_imutavel")
            );
        }

        // Equipe: membro com acesso à área enxerga, mas não edita (403).
        let e = repo
            .atualizar_prompt_pronto(&membro, "ana", &p_time.id, &patch(&p_time.etag), t + 1)
            .await
            .err()
            .ok_or("membro não edita prompt de equipe")?;
        assert_eq!((e.status, e.codigo.as_str()), (403, "prompts.requer_admin"));

        // CAS por etag_base: divergente 409; certo troca o etag; o etag velho passa a dar 409.
        let e = repo
            .atualizar_prompt_pronto(&membro, "ana", &p_ana.id, &patch("errado"), t + 1)
            .await
            .err()
            .ok_or("etag divergente")?;
        assert_eq!(
            (e.status, e.codigo.as_str()),
            (409, "prompts.conflito_versao")
        );
        let novo = repo
            .atualizar_prompt_pronto(
                &membro,
                "ana",
                &p_ana.id,
                &PedidoAtualizarPrompt {
                    etag_base: p_ana.etag.clone(),
                    ligado: Some(false),
                    variaveis: Some(vec!["arquivo".to_owned()]),
                    ..PedidoAtualizarPrompt::default()
                },
                t + 2,
            )
            .await?;
        assert_ne!(novo.etag, p_ana.etag);
        assert!(!novo.ligado);
        assert_eq!(novo.variaveis, vec!["arquivo"]);
        assert_eq!(novo.nome, p_ana.nome);
        assert_eq!(novo.atualizado_em, t + 2);
        assert_eq!(novo.criado_em, t);
        let e = repo
            .atualizar_prompt_pronto(&membro, "ana", &p_ana.id, &patch(&p_ana.etag), t + 3)
            .await
            .err()
            .ok_or("etag velho")?;
        assert_eq!(e.status, 409);
        let e = repo
            .remover_prompt_pronto(&membro, "ana", &p_ana.id, Some(&p_ana.etag), t + 3)
            .await
            .err()
            .ok_or("remover com etag velho")?;
        assert_eq!(e.status, 409);

        // Administrador edita e remove o de equipe; titular remove o seu.
        let time2 = repo
            .atualizar_prompt_pronto(&admin, "leo", &p_time.id, &patch(&p_time.etag), t + 4)
            .await?;
        assert_eq!(time2.nome, "Novo nome");
        repo.remover_prompt_pronto(&admin, "leo", &p_time.id, Some(&time2.etag), t + 5)
            .await?;
        repo.remover_prompt_pronto(&membro, "ana", &p_ana.id, None, t + 5)
            .await?;
        assert!(
            repo.listar_prompts_prontos(&membro, "ana", &FiltroPrompts::default())
                .await?
                .is_empty()
        );

        // Auditoria sem o corpo do prompt, na categoria própria `prompt` (006).
        let detalhes: Vec<String> = sqlx::query_scalar(
            "SELECT detalhes_json FROM auditoria_c5 WHERE acao LIKE 'prompt.%' ORDER BY id",
        )
        .fetch_all(repo.pool_eventos())
        .await?;
        assert_eq!(detalhes.len(), 7, "3 criações, 2 edições e 2 remoções");
        let categorias: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT categoria FROM auditoria_c5 WHERE acao LIKE 'prompt.%'",
        )
        .fetch_all(repo.pool_eventos())
        .await?;
        assert_eq!(categorias, vec!["prompt".to_owned()]);
        assert_eq!(
            repo.listar_auditoria_c5(Some("prompt"), None, 50)
                .await?
                .len(),
            7
        );
        assert!(
            detalhes
                .iter()
                .all(|d| !d.contains("Revise") && !d.contains("corpo"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn atores_e_aparelhos_recusados_c5_04() -> Res {
        let (_dir, repo) = criar_ambiente_c5().await?;
        let p = pedido(EscopoPrompt::Pessoal, None, "revisar");
        let mut so_apps = ctx_membro(PapelArea::Operador);
        so_apps.escopo_acesso = EscopoAcessoConta::SoApps;
        let mut servico = ctx_membro(PapelArea::Operador);
        servico.tipo_ator = TipoAtor::Servico;
        let mut leitura = ctx_membro(PapelArea::Operador);
        leitura.escopo_aparelho = EscopoAparelho::Leitura;
        for (rotulo, ctx) in [
            ("so_apps", so_apps),
            ("servico", servico),
            ("aparelho leitura", leitura),
        ] {
            let e = repo
                .criar_prompt_pronto(&ctx, "ana", &p, AGORA_BASE)
                .await
                .err()
                .ok_or(rotulo)?;
            assert_eq!(e.status, 403, "{rotulo}: {}", e.codigo);
        }
        let mut so_apps = ctx_membro(PapelArea::Operador);
        so_apps.escopo_acesso = EscopoAcessoConta::SoApps;
        let e = repo
            .listar_prompts_prontos(&so_apps, "ana", &FiltroPrompts::default())
            .await
            .err()
            .ok_or("so_apps não lista")?;
        assert_eq!(e.status, 403);
        Ok(())
    }
}
