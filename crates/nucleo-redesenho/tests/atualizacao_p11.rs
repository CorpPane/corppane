use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::{ConjuntoBancos, MIGRACOES_NUCLEO, abrir_conjunto_bancos};
use nucleo_fundacao::zip::{EntradaZip, criar_zip};
use nucleo_fundacao::{MigracaoSql, abrir_banco_com_migracoes};
use nucleo_redesenho::atualizacao_p11::antidowngrade::{
    EstadoHistoricoAtualizacao, ModoHistoricoAtualizacao, NovoHistoricoAtualizacao,
    RepositorioAtualizacaoP11, VersaoResidenteDisco,
};
use nucleo_redesenho::atualizacao_p11::ca_interna::{
    EstadoSacWindows, MetadadosCertificadoX509, OID_EKU_ANY, OID_EKU_CODE_SIGNING,
    OID_EKU_SERVER_AUTH, ParserCertificadoX509, PoliticaAssinaturaWindows,
    STORE_RAIZ_WINDOWS_PERMITIDO, decidir_politica_assinatura_windows,
    validar_caminho_chave_privada_offline, validar_certificado_ca_interna,
    validar_certificado_ca_interna_der, validar_store_raiz_windows,
};
use nucleo_redesenho::atualizacao_p11::clis::{
    ANTIGRAVITY_FLAGS_ACP, ANTIGRAVITY_SHA256_LINUX_X86_64, ANTIGRAVITY_VERSAO_HOMOLOGADA, CliId,
    GuardaSpawnCli, MAX_ENTRADAS_CACHE_SPAWN_CLI, RegistroCliInstalada, RepositorioClis,
    TOTAL_CLIS_CATALOGO, catalogo_pinado_oficial, montar_args_instalacao_npm_tgz,
    sanitizar_ambiente_cli, validar_origem_url, validar_versao_cli_pinada,
};
use nucleo_redesenho::atualizacao_p11::diagnostico::{
    ARQUIVOS_DIAGNOSTICO_F20, EntradasDiagnosticoBruto, MAX_DIAGNOSTICO_DESCOMPRIMIDO_BYTES,
    descomprimir_deflate_cru, detectar_vazamentos_passagem2, exportar_diagnostico_f20,
    exportar_diagnostico_f20_com_gancho_pos_p1, ler_zip_seguro, redigir_conteudo_f20,
};
use nucleo_redesenho::atualizacao_p11::manifesto::{
    AlvoRelease, ArtefatoRelease, AssinaturaMinisignVerificada, CanalAtualizacao,
    ChavePublicaMinisignPinada, ChavesPublicasPinadas, CompatibilidadeHost, EntradaArquivoPlano,
    FormatoArtefato, MAX_MANIFESTO_BYTES, ManifestoRelease, TETO_BINARIO_LINUX_BYTES,
    TETO_BINARIO_WINDOWS_BYTES, TipoEntradaArquivo, TrustedCommentCanonica,
    VerificadorAssinaturaMinisign, parsear_manifesto_estrito, selecionar_artefato_compativel,
    validar_espaco_disco, validar_feed_url_e_url_rel, validar_janela_temporal,
    validar_plano_extracao_segura, validar_url_rel, verificar_manifesto_assinado_offline,
};
use nucleo_redesenho::atualizacao_p11::migracoes_sql::{
    aplicar_migracao_006, aplicar_migracao_053, aplicar_prerequisitos_c4_053, resumir_objetos_053,
    verificar_prerequisitos_053,
};
use nucleo_redesenho::atualizacao_p11::receitas_endereco::{
    NovaTrocaEndereco, PrimitivaAjudanteReceita, ReceitaId, RepositorioReceitasEndereco,
    ResolvedorPslPadrao, TOTAL_RECEITAS_CATALOGO, catalogo_receitas_fechado,
    validar_confirmacao_troca_endereco, validar_primitiva_para_receita,
    validar_tripla_dominios_psl,
};
use nucleo_redesenho::atualizacao_p11::troca_rollback::{
    DecisaoDrenagemComponente, ParametrosTroca, RespostaSondaSaude, SistemaTroca, SondaSaude,
    avaliar_drenagem_componente, calcular_prazo_drenagem_s, executar_troca_com_sonda_e_rollback,
};
use nucleo_redesenho::atualizacao_p11::{SegredoEmMemoria, sha256_hex};
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;

const AGORA_BASE: i64 = 1_796_040_000;
const KEY_PRIMARIA: &str = "a1b2c3d4e5f60718";
const KEY_ROTACAO: &str = "9876543210fedcba";
const KEY_EXTERNA: &str = "deadbeefcafebabe";
const HASH_N3_ADMIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct AmbienteP11 {
    _dir: TempDir,
    bancos: ConjuntoBancos,
}

impl AmbienteP11 {
    fn nucleo(&self) -> SqlitePool {
        self.bancos.nucleo.pool.clone()
    }

    fn eventos(&self) -> SqlitePool {
        self.bancos.eventos.pool.clone()
    }

    fn repo(&self) -> RepositorioAtualizacaoP11 {
        RepositorioAtualizacaoP11::novo(self.nucleo(), self.eventos())
    }
}

async fn criar_ambiente_p11() -> Result<AmbienteP11, Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    aplicar_prerequisitos_c4_053(&bancos.nucleo.pool).await?;
    aplicar_migracao_053(&bancos.nucleo.pool).await?;
    aplicar_migracao_006(&bancos.eventos.pool).await?;

    // Semeia contas reais compatíveis com 049-banco-unico.sql (admin ativo + usuário comum)
    sqlx::query(
        "INSERT INTO auth_contas (
            pessoa, email, nome, papel, escopo_acesso, estado, origem_auth,
            senha_hash, criado_em, atualizado_em
         ) VALUES
            ('admin_leo', 'leo@exemplo.com.br', 'Leo Admin', 'administrador', 'completo', 'ativa', 'local',
             '$argon2id$v=19$m=19456,t=2,p=1$saltsaltsalt$hashhashhash', ?1, ?1),
            ('membro_ana', 'ana@exemplo.com.br', 'Ana Membro', 'usuario', 'completo', 'ativa', 'local',
             '$argon2id$v=19$m=19456,t=2,p=1$saltsaltsalt$hashhashhash', ?1, ?1)",
    )
    .bind(AGORA_BASE)
    .execute(&bancos.nucleo.pool)
    .await?;

    Ok(AmbienteP11 { _dir: dir, bancos })
}

fn chaves_pinadas_teste() -> Result<ChavesPublicasPinadas, Recusa> {
    ChavesPublicasPinadas::novas(
        ChavePublicaMinisignPinada {
            key_id: KEY_PRIMARIA.to_owned(),
            chave_publica_b64: "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
                .to_owned(),
        },
        ChavePublicaMinisignPinada {
            key_id: KEY_ROTACAO.to_owned(),
            chave_publica_b64: "RWRm2LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO4"
                .to_owned(),
        },
    )
}

/// Verificador Minisign determinístico de teste: valida formato `KEY=<key_id>|SIG=<sha256(msg)>|TC=<trusted_comment>`.
struct VerificadorMinisignMock;

impl VerificadorMinisignMock {
    fn assinar(key_id: &str, mensagem: &[u8], trusted_comment: &str) -> String {
        let h = sha256_hex(mensagem);
        format!("KEY={key_id}|SIG={h}|TC={trusted_comment}")
    }
}

impl VerificadorAssinaturaMinisign for VerificadorMinisignMock {
    fn verificar(
        &self,
        mensagem: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
    ) -> Result<AssinaturaMinisignVerificada, Recusa> {
        let partes: Vec<&str> = assinatura_minisig.splitn(3, '|').collect();
        if partes.len() != 3 {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: formato minisig inválido",
            ));
        }
        let key_id = partes[0].strip_prefix("KEY=").ok_or_else(|| {
            Recusa::nova(422, "atualizacao.assinatura_invalida: prefixo KEY ausente")
        })?;
        let sig = partes[1].strip_prefix("SIG=").ok_or_else(|| {
            Recusa::nova(422, "atualizacao.assinatura_invalida: prefixo SIG ausente")
        })?;
        let tc = partes[2].strip_prefix("TC=").ok_or_else(|| {
            Recusa::nova(422, "atualizacao.assinatura_invalida: prefixo TC ausente")
        })?;

        if chaves_pinadas.buscar_por_key_id(key_id).is_none() {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: chave fora do par offline pinado",
            ));
        }
        if sig != sha256_hex(mensagem) {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: assinatura criptográfica inválida",
            ));
        }
        Ok(AssinaturaMinisignVerificada {
            key_id: key_id.to_owned(),
            trusted_comment: tc.to_owned(),
        })
    }
}

fn construir_manifesto_teste(
    versao: &str,
    versao_seq: i64,
    canal: CanalAtualizacao,
    artefato_bytes: &[u8],
    chaves_revogadas: Vec<String>,
) -> ManifestoRelease {
    let art_sha = sha256_hex(artefato_bytes);
    ManifestoRelease {
        formato_versao: 1,
        produto: "orquestrador-nucleo".to_owned(),
        versao: versao.to_owned(),
        versao_seq,
        canal,
        publicado_em: AGORA_BASE - 60,
        expira_em: AGORA_BASE + 86_400 * 30,
        min_versao_upgrade: "1.0.0".to_owned(),
        contrato_motor_min: 5,
        contrato_motor_max: 5,
        migracao_nucleo_max: 56,
        migracao_eventos_max: 10,
        notas_resumo: format!("Release {versao} estavel."),
        chaves_revogadas,
        artefatos: vec![
            ArtefatoRelease {
                alvo: AlvoRelease::LinuxX86_64Base,
                formato: FormatoArtefato::TarZst,
                arquivo: format!("orquestrador-{versao}-linux-x86_64.tar.zst"),
                url_rel: format!("releases/{versao}/orquestrador-{versao}-linux-x86_64.tar.zst"),
                tamanho_bytes: artefato_bytes.len() as u64,
                sha256: art_sha.clone(),
                binario_principal_bytes: 25 * 1024 * 1024,
                delta_de_versao: None,
                delta_arquivo: None,
                delta_sha256: None,
                delta_tamanho_bytes: None,
                papeis_incluidos: vec![
                    "servico".to_owned(),
                    "motor".to_owned(),
                    "executor".to_owned(),
                    "ajudante".to_owned(),
                ],
                authenticode_thumbprint_sha256: None,
            },
            ArtefatoRelease {
                alvo: AlvoRelease::WindowsX86_64Desktop,
                formato: FormatoArtefato::VelopackNupkg,
                arquivo: format!("orquestrador-{versao}-win-x64-full.nupkg"),
                url_rel: format!("releases/{versao}/orquestrador-{versao}-win-x64-full.nupkg"),
                tamanho_bytes: artefato_bytes.len() as u64,
                sha256: art_sha,
                binario_principal_bytes: 30 * 1024 * 1024,
                delta_de_versao: None,
                delta_arquivo: None,
                delta_sha256: None,
                delta_tamanho_bytes: None,
                papeis_incluidos: vec![
                    "servico".to_owned(),
                    "motor".to_owned(),
                    "executor".to_owned(),
                    "janela".to_owned(),
                ],
                authenticode_thumbprint_sha256: None,
            },
        ],
    }
}

fn host_linux_padrao() -> CompatibilidadeHost {
    CompatibilidadeHost {
        alvo_esperado: AlvoRelease::LinuxX86_64Base,
        canal_esperado: CanalAtualizacao::Estavel,
        contrato_motor_suportado_min: 5,
        contrato_motor_suportado_max: 5,
        migracao_nucleo_atual: 53,
        migracao_eventos_atual: 6,
    }
}

// =============================================================================
// 1. DDL 053 e 006 — idempotência 2x, pré-requisitos, triggers, B-1, purga SET NULL
// =============================================================================

#[tokio::test]
async fn ddl_053_e_006_idempotentes_b1_e_integridade_sobre_049()
-> Result<(), Box<dyn std::error::Error>> {
    // 1a. Sem pré-requisitos C4 (hospedagem_config / publicados) falha fechado com 409
    // O esquema oficial atual já traz as tabelas do C4 (migração consolidada dos cadernos), então o
    // banco "sem C4" é montado só com as migrações oficiais até a 050.
    let dir_sem_c4 = TempDir::new()?;
    let ate_50: Vec<MigracaoSql<'static>> = MIGRACOES_NUCLEO
        .iter()
        .copied()
        .filter(|m| m.versao <= 50)
        .collect();
    let arq_sem_c4 = dir_sem_c4.path().join("nucleo.db");
    let banco_sem_c4 =
        abrir_banco_com_migracoes(arq_sem_c4.to_str().ok_or("caminho utf8")?, 1, &ate_50).await?;
    let err_pre = verificar_prerequisitos_053(&banco_sem_c4.pool).await;
    assert!(err_pre.is_err());
    if let Err(r) = err_pre {
        assert_eq!(r.status, 409);
        assert!(r.mensagem.contains("hospedagem_config"));
    }

    // 1b. Com pré-requisitos C4, aplica 053 e 006 duas vezes (idempotência total)
    let amb = criar_ambiente_p11().await?;
    aplicar_migracao_053(&amb.nucleo()).await?;
    aplicar_migracao_006(&amb.eventos()).await?;

    let (tabs_053, trgs_053) = resumir_objetos_053(&amb.nucleo()).await?;
    assert_eq!(tabs_053, 10);
    assert_eq!(trgs_053, 33);

    let ic_nuc: String = sqlx::query("PRAGMA integrity_check")
        .fetch_one(&amb.nucleo())
        .await?
        .try_get(0)?;
    assert_eq!(ic_nuc, "ok");
    let fk_nuc = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&amb.nucleo())
        .await?;
    assert!(fk_nuc.is_empty());

    let ic_ev: String = sqlx::query("PRAGMA integrity_check")
        .fetch_one(&amb.eventos())
        .await?
        .try_get(0)?;
    assert_eq!(ic_ev, "ok");

    // 1c. Bloqueio de DELETE nas singletons e em atualizacao_chaves_revogadas
    let repo = amb.repo();
    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.0",
        10400,
        AGORA_BASE,
    )
    .await?;
    let del_estado = sqlx::query("DELETE FROM atualizacao_estado WHERE id = 1")
        .execute(&amb.nucleo())
        .await;
    assert!(del_estado.is_err());

    repo.registrar_chave_revogada(
        "0011223344556677",
        "comprometida",
        "admin_manual",
        AGORA_BASE,
    )
    .await?;
    let del_rev = sqlx::query("DELETE FROM atualizacao_chaves_revogadas")
        .execute(&amb.nucleo())
        .await;
    assert!(del_rev.is_err());

    // 1d. Append-only em atualizacao_auditoria_ext e bloqueio anti-segredo em registro (preservando orq-aviso/orq-cron)
    sqlx::query(
        "INSERT INTO atualizacao_auditoria_ext (subsistema, acao, ator, alvo, resultado, detalhe, em)
         VALUES ('atualizacao', 'verificar', 'admin_leo', '1.4.0', 'ok', 'orq-aviso pronto', ?1)",
    )
    .bind(AGORA_BASE)
    .execute(&amb.eventos())
    .await?;
    assert!(
        sqlx::query("UPDATE atualizacao_auditoria_ext SET detalhe = 'alterado'")
            .execute(&amb.eventos())
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM atualizacao_auditoria_ext")
            .execute(&amb.eventos())
            .await
            .is_err()
    );

    // `registro`: permite `orq-aviso` e `orq-cron`, recusa tokens/PEM/ORQ-/CHR-
    repo.registrar_evento_registro(
        "admin_leo",
        "orq-aviso",
        "rotina",
        "orq-cron",
        "orq-servico saudavel",
        AGORA_BASE,
    )
    .await?;
    for proibido in [
        "token orq_at_abc123",
        "ref orq_rt_xyz987",
        "ext orqchrome:0123456789abcdef",
        "codigo ORQ-ABCD-2345",
        "codigo chr-ab12-cd34",
        "-----begin private key-----",
        "chave sk-ant-1234567890123456",
        "token ghp_12345678901234567890",
        "aws AK\x49A1234567890ABCDEF",
    ] {
        let r = repo
            .registrar_evento_registro("admin_leo", "teste", "acao", "alvo", proibido, AGORA_BASE)
            .await;
        assert!(r.is_err(), "registro deveria recusar segredo: {proibido}");
    }

    // 1e. Endurecimento B-1 diretamente no SQLite (`clis_instaladas.origem_url`): bloqueia espaço, TAB, LF, CR, controles
    for url_invalida in [
        "https://dl.google.com/cli /bin",
        "https://dl.google.com/cli\t/bin",
        "https://dl.google.com/cli\n/bin",
        "https://dl.google.com/cli\r/bin",
        "https://dl.google.com/cli\x01/bin",
        "https://dl.google.com/cli\x7f/bin",
    ] {
        let res = sqlx::query(
            "INSERT INTO clis_instaladas (
                id, cli_id, alvo_plataforma, versao_exata, origem_url,
                sha256_artefato, sha256_binario_final, caminho_rel,
                autoupdate_desligado, somente_leitura_ok, ativa, estado,
                instalada_por, desafio_n3_hash, instalada_em, verificada_em
             ) VALUES (
                'cli_b1_test_0001', 'antigravity', 'linux-x86_64', '1.5.17', ?1,
                ?2, ?2, 'antigravity/1.5.17/antigravity',
                1, 1, 0, 'instalada',
                'admin_leo', ?3, ?4, ?4
             )",
        )
        .bind(url_invalida)
        .bind(ANTIGRAVITY_SHA256_LINUX_X86_64)
        .bind(HASH_N3_ADMIN)
        .bind(AGORA_BASE)
        .execute(&amb.nucleo())
        .await;
        assert!(
            res.is_err(),
            "CHECK B-1 deveria rejeitar URL: {url_invalida:?}"
        );
    }

    // 1f. Purga ON DELETE SET NULL em registro terminal (auth_desafios + backup_execucoes + ajudante_operacoes)
    let desafio_id = "desafio_n3_000000000000000000000001";
    let backup_id = "bkp_pre_00000001";
    let ajudante_id = "ajudante_op_00000001";
    sqlx::query(
        "INSERT INTO auth_desafios (
            id, tipo, pessoa, acao_codigo, acao_hash_sha256, criado_em, expira_em
         ) VALUES (?1, 'admin_nivel3', 'admin_leo', 'atualizacao.aplicar', ?2, ?3, ?4)",
    )
    .bind(desafio_id)
    .bind(HASH_N3_ADMIN)
    .bind(AGORA_BASE)
    .bind(AGORA_BASE + 120)
    .execute(&amb.nucleo())
    .await?;

    sqlx::query(
        "INSERT INTO backup_execucoes (backup_id, tipo, estado, iniciado_por, iniciado_em)
         VALUES (?1, 'pre_atualizacao', 'ok', 'admin_leo', ?2)",
    )
    .bind(backup_id)
    .bind(AGORA_BASE)
    .execute(&amb.nucleo())
    .await?;

    sqlx::query(
        "INSERT INTO ajudante_operacoes (
            id_operacao, origem_autorizacao, acao, solicitante_pessoa,
            desafio_n3_id, desafio_n3_hash, alvo, criado_em
         ) VALUES (?1, 'nivel3_direto', 'atualizacao_aplicar_assinada', 'admin_leo', ?2, ?3, '1.4.1', ?4)",
    )
    .bind(ajudante_id)
    .bind(desafio_id)
    .bind(HASH_N3_ADMIN)
    .bind(AGORA_BASE)
    .execute(&amb.nucleo())
    .await?;

    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_hist_purga_00001".to_owned(),
        modo: ModoHistoricoAtualizacao::Atualizar,
        versao_origem: "1.4.0".to_owned(),
        versao_seq_origem: 10400,
        versao_alvo: "1.4.1".to_owned(),
        versao_seq_alvo: 10401,
        manifesto_sha256: HASH_N3_ADMIN.to_owned(),
        minisign_key_id: KEY_PRIMARIA.to_owned(),
        artefato_sha256: HASH_N3_ADMIN.to_owned(),
        backup_pre_id: Some(backup_id.to_owned()),
        ajudante_operacao_id: Some(ajudante_id.to_owned()),
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: Some(desafio_id.to_owned()),
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE,
    })
    .await?;
    repo.avancar_historico_atualizacao(
        "atu_hist_purga_00001",
        EstadoHistoricoAtualizacao::Concluida,
        3,
        Some(2400),
        "",
        Some(AGORA_BASE + 5),
    )
    .await?;

    // Purga dos registros auxiliares não deve colidir com triggers de terminalidade/imutabilidade
    sqlx::query("DELETE FROM ajudante_operacoes WHERE id_operacao = ?1")
        .bind(ajudante_id)
        .execute(&amb.nucleo())
        .await?;
    sqlx::query("DELETE FROM backup_execucoes WHERE backup_id = ?1")
        .bind(backup_id)
        .execute(&amb.nucleo())
        .await?;
    sqlx::query("DELETE FROM auth_desafios WHERE id = ?1")
        .bind(desafio_id)
        .execute(&amb.nucleo())
        .await?;

    let row_hist = sqlx::query(
        "SELECT backup_pre_id, ajudante_operacao_id, desafio_n3_id, desafio_n3_hash
         FROM atualizacao_historico WHERE id = 'atu_hist_purga_00001'",
    )
    .fetch_one(&amb.nucleo())
    .await?;
    let bkp_col: Option<String> = row_hist.try_get("backup_pre_id")?;
    let aj_col: Option<String> = row_hist.try_get("ajudante_operacao_id")?;
    let des_col: Option<String> = row_hist.try_get("desafio_n3_id")?;
    let hash_col: Option<String> = row_hist.try_get("desafio_n3_hash")?;
    assert!(bkp_col.is_none());
    assert!(aj_col.is_none());
    assert!(des_col.is_none());
    assert_eq!(hash_col.as_deref(), Some(HASH_N3_ADMIN));

    Ok(())
}

// =============================================================================
// 2. Manifesto Minisign offline, trusted comment, expiração, revogação e SSRF R12
// =============================================================================

#[tokio::test]
async fn manifesto_minisign_offline_trusted_comment_expiracao_e_revogacao()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.0",
        10400,
        AGORA_BASE,
    )
    .await?;

    let chaves = chaves_pinadas_teste()?;
    let verif = VerificadorMinisignMock;
    let host = host_linux_padrao();
    let artefato = b"binario-orquestrador-1.4.1";

    // 2a. Validação ok com chave primária
    let man =
        construir_manifesto_teste("1.4.1", 10401, CanalAtualizacao::Estavel, artefato, vec![]);
    let man_bytes = serde_json::to_vec(&man)?;
    let tc = TrustedCommentCanonica::de_manifesto(&man, &man_bytes).formatar();
    let sig_ok = VerificadorMinisignMock::assinar(KEY_PRIMARIA, &man_bytes, &tc);
    let ok_res = repo
        .validar_manifesto_com_banco(&man_bytes, &sig_ok, &chaves, &verif, &host, AGORA_BASE)
        .await?;
    assert_eq!(ok_res.manifesto.versao, "1.4.1");
    assert_eq!(ok_res.minisign_key_id, KEY_PRIMARIA);

    // 2b. Chave externa (fora do par pinado) recusada com 422
    let sig_ext = VerificadorMinisignMock::assinar(KEY_EXTERNA, &man_bytes, &tc);
    let err_ext = verificar_manifesto_assinado_offline(&man_bytes, &sig_ext, &chaves, &verif);
    assert!(err_ext.is_err());
    if let Err(r) = err_ext {
        assert_eq!(r.status, 422);
        assert!(r.mensagem.contains("atualizacao.assinatura_invalida"));
    }

    // 2c. Trusted comment trocando canal (`previa` em manifesto `estavel`) recusado com 422
    let tc_trocado = tc.replace("canal=estavel", "canal=previa");
    let sig_trocado = VerificadorMinisignMock::assinar(KEY_PRIMARIA, &man_bytes, &tc_trocado);
    let err_tc = verificar_manifesto_assinado_offline(&man_bytes, &sig_trocado, &chaves, &verif);
    assert!(err_tc.is_err());

    // 2d. Campo desconhecido rejeitado por deny_unknown_fields + limite > 256 KiB
    let json_extra = format!(
        "{{\"campo_intruso\":true,{}}}",
        std::str::from_utf8(&man_bytes)?.trim_start_matches('{')
    );
    assert!(parsear_manifesto_estrito(json_extra.as_bytes()).is_err());
    let gigante = vec![b' '; MAX_MANIFESTO_BYTES + 1];
    let err_tam = parsear_manifesto_estrito(&gigante);
    assert!(err_tam.is_err());
    if let Err(r) = err_tam {
        assert_eq!(r.status, 422);
        assert!(r.mensagem.contains("atualizacao.tamanho_excedido"));
    }

    // 2e. Anti-freeze: expirado e publicado no futuro (> 300 s) -> 422 atualizacao.manifesto_expirado
    assert!(validar_janela_temporal(&man, man.expira_em + 1).is_err());
    let mut man_futuro = man.clone();
    man_futuro.publicado_em = AGORA_BASE + 301;
    assert!(validar_janela_temporal(&man_futuro, AGORA_BASE).is_err());

    // 2f. Revogação via manifesto assinado com chave_rotacao revogando chave_primaria
    let man_rot = construir_manifesto_teste(
        "1.4.2",
        10402,
        CanalAtualizacao::Estavel,
        artefato,
        vec![KEY_PRIMARIA.to_owned()],
    );
    let man_rot_bytes = serde_json::to_vec(&man_rot)?;
    let tc_rot = TrustedCommentCanonica::de_manifesto(&man_rot, &man_rot_bytes).formatar();
    let sig_rot = VerificadorMinisignMock::assinar(KEY_ROTACAO, &man_rot_bytes, &tc_rot);
    let res_rot = repo
        .validar_manifesto_com_banco(&man_rot_bytes, &sig_rot, &chaves, &verif, &host, AGORA_BASE)
        .await?;
    assert_eq!(
        res_rot.chaves_revogadas_gravadas,
        vec![KEY_PRIMARIA.to_owned()]
    );

    // Tentativa posterior assinada pela chave recém-revogada -> 422 atualizacao.chave_revogada
    let man_3 =
        construir_manifesto_teste("1.4.3", 10403, CanalAtualizacao::Estavel, artefato, vec![]);
    let man_3_bytes = serde_json::to_vec(&man_3)?;
    let tc_3 = TrustedCommentCanonica::de_manifesto(&man_3, &man_3_bytes).formatar();
    let sig_rev = VerificadorMinisignMock::assinar(KEY_PRIMARIA, &man_3_bytes, &tc_3);
    let err_rev = repo
        .validar_manifesto_com_banco(&man_3_bytes, &sig_rev, &chaves, &verif, &host, AGORA_BASE)
        .await;
    assert!(err_rev.is_err());
    if let Err(r) = err_rev {
        assert_eq!(r.status, 422);
        assert!(r.mensagem.contains("atualizacao.chave_revogada"));
    }

    // 2g. SSRF R12 em feed_url + url_rel
    let ip_pub = [IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))];
    // TEST-NET-2 é reservado pela RFC 6890 -> deve ser bloqueado!
    assert!(
        validar_feed_url_e_url_rel(
            "https://releases.orquestrador.exemplo.com",
            "releases/1.4.2/pkg.tar.zst",
            &ip_pub
        )
        .is_err()
    );
    let ip_real = [IpAddr::V4(Ipv4Addr::new(142, 250, 79, 78))];
    let url_ok = validar_feed_url_e_url_rel(
        "https://releases.orquestrador.exemplo.com",
        "releases/1.4.2/pkg.tar.zst",
        &ip_real,
    )?;
    assert_eq!(
        url_ok.as_str(),
        "https://releases.orquestrador.exemplo.com/releases/1.4.2/pkg.tar.zst"
    );
    for ip_proibido in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>()?),
        IpAddr::V6("64:ff9b::169.254.169.254".parse::<Ipv6Addr>()?),
    ] {
        assert!(
            validar_feed_url_e_url_rel(
                "https://releases.orquestrador.exemplo.com",
                "releases/1.4.2/pkg.tar.zst",
                &[ip_proibido]
            )
            .is_err()
        );
    }
    assert!(
        validar_feed_url_e_url_rel(
            "http://releases.orquestrador.exemplo.com",
            "releases/1.4.2/pkg.tar.zst",
            &ip_real
        )
        .is_err()
    );
    assert!(
        validar_feed_url_e_url_rel(
            "https://releases.orquestrador.exemplo.com",
            "../segredo/pkg.tar.zst",
            &ip_real
        )
        .is_err()
    );

    Ok(())
}

// =============================================================================
// 3. Extração segura, tetos de binário e espaço livre em disco
// =============================================================================

#[test]
fn manifesto_extracao_segura_tetos_binario_e_disco() -> Result<(), Box<dyn std::error::Error>> {
    let destino = Path::new("/tmp/staging-isolado");
    let plano_ok = vec![
        EntradaArquivoPlano {
            caminho: "bin/orquestrador".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 20 * 1024 * 1024,
            modo_unix: 0o755,
        },
        EntradaArquivoPlano {
            caminho: "bin/atual".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "orquestrador".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
    ];
    let total = validar_plano_extracao_segura(destino, &plano_ok)?;
    assert_eq!(total, 20 * 1024 * 1024);

    let casos_proibidos = vec![
        EntradaArquivoPlano {
            caminho: "../../etc/passwd".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 100,
            modo_unix: 0o644,
        },
        EntradaArquivoPlano {
            caminho: "/etc/shadow".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 100,
            modo_unix: 0o644,
        },
        EntradaArquivoPlano {
            caminho: "sub/link_fora".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "../../etc/passwd".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
        EntradaArquivoPlano {
            caminho: "bin/suid".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 100,
            modo_unix: 0o4755,
        },
        EntradaArquivoPlano {
            caminho: "dev/null".to_owned(),
            tipo: TipoEntradaArquivo::DispositivoEspecial,
            tamanho_descomprimido: 0,
            modo_unix: 0o666,
        },
        EntradaArquivoPlano {
            caminho: "bomba.bin".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 129 * 1024 * 1024,
            modo_unix: 0o644,
        },
    ];
    for ent in casos_proibidos {
        let r = validar_plano_extracao_segura(destino, &[ent]);
        assert!(r.is_err());
        if let Err(rec) = r {
            assert_eq!(rec.status, 422);
            assert!(rec.mensagem.contains("atualizacao.checksum_invalido"));
        }
    }

    // Tetos de binário Linux (> 30 MiB) e Windows (> 35 MiB)
    let mut man =
        construir_manifesto_teste("1.4.9", 10409, CanalAtualizacao::Estavel, b"abc", vec![]);
    man.artefatos[0].binario_principal_bytes = TETO_BINARIO_LINUX_BYTES + 1;
    let err_lin = selecionar_artefato_compativel(&man, &host_linux_padrao());
    assert!(err_lin.is_err());
    if let Err(r) = err_lin {
        assert_eq!(r.status, 422);
        assert!(r.mensagem.contains("atualizacao.tamanho_excedido"));
    }

    man.artefatos[1].binario_principal_bytes = TETO_BINARIO_WINDOWS_BYTES + 1;
    let mut host_win = host_linux_padrao();
    host_win.alvo_esperado = AlvoRelease::WindowsX86_64Desktop;
    assert!(selecionar_artefato_compativel(&man, &host_win).is_err());

    // Espaço livre em disco: >= max(512 MiB, 3 * descomprimido)
    assert!(validar_espaco_disco(512 * 1024 * 1024, 100 * 1024 * 1024).is_ok());
    let err_disco = validar_espaco_disco(511 * 1024 * 1024, 100 * 1024 * 1024);
    assert!(err_disco.is_err());
    if let Err(r) = err_disco {
        assert_eq!(r.status, 507);
        assert!(r.mensagem.contains("atualizacao.disco_insuficiente"));
    }

    Ok(())
}

// =============================================================================
// 4. Anti-downgrade monotônico (pós-rollback 10405 -> 10401 recusa 10402) + Quarentena N3
// =============================================================================

#[tokio::test]
async fn antidowngrade_monotonico_pos_rollback_e_quarentena_n3()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    let chaves = chaves_pinadas_teste()?;
    let verif = VerificadorMinisignMock;
    let host = host_linux_padrao();

    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.1",
        10401,
        AGORA_BASE,
    )
    .await?;

    // Promove até 1.4.5 (10405)
    let art_145 = b"bin-1.4.5";
    let man_145 =
        construir_manifesto_teste("1.4.5", 10405, CanalAtualizacao::Estavel, art_145, vec![]);
    let man_145_bytes = serde_json::to_vec(&man_145)?;
    let sig_145 = VerificadorMinisignMock::assinar(
        KEY_PRIMARIA,
        &man_145_bytes,
        &TrustedCommentCanonica::de_manifesto(&man_145, &man_145_bytes).formatar(),
    );
    repo.validar_manifesto_com_banco(&man_145_bytes, &sig_145, &chaves, &verif, &host, AGORA_BASE)
        .await?;
    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_promove_10405_001".to_owned(),
        modo: ModoHistoricoAtualizacao::Atualizar,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.5".to_owned(),
        versao_seq_alvo: 10405,
        manifesto_sha256: sha256_hex(&man_145_bytes),
        minisign_key_id: KEY_PRIMARIA.to_owned(),
        artefato_sha256: sha256_hex(art_145),
        backup_pre_id: None,
        ajudante_operacao_id: None,
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE,
    })
    .await?;
    repo.promover_estado_concluido_atomico(
        "atu_promove_10405_001",
        "1.4.5",
        10405,
        3,
        1800,
        AGORA_BASE + 5,
    )
    .await?;

    // Prepara 4 versões residentes em disco para provar retenção máxima das últimas 3 no rollback manual
    let mut residentes = Vec::new();
    for (v, seq) in [
        ("1.3.9", 10399),
        ("1.4.0", 10400),
        ("1.4.1", 10401),
        ("1.4.4", 10404),
    ] {
        let art = format!("bin-{v}").into_bytes();
        let m = construir_manifesto_teste(v, seq, CanalAtualizacao::Estavel, &art, vec![]);
        let mb = serde_json::to_vec(&m)?;
        let sig = VerificadorMinisignMock::assinar(
            KEY_PRIMARIA,
            &mb,
            &TrustedCommentCanonica::de_manifesto(&m, &mb).formatar(),
        );
        residentes.push(VersaoResidenteDisco {
            versao: v.to_owned(),
            versao_seq: seq,
            manifesto_bytes: mb,
            assinatura_minisig: sig,
            artefato_bytes: art,
        });
    }

    // 4ª versão mais antiga (1.3.9) recusada com 409 atualizacao.rollback_indisponivel
    let err_4a = repo
        .validar_candidato_rollback_manual("1.3.9", &residentes, &chaves, &verif, &host)
        .await;
    assert!(err_4a.is_err());
    if let Err(r) = err_4a {
        assert_eq!(r.status, 409);
        assert!(r.mensagem.contains("atualizacao.rollback_indisponivel"));
    }

    // Rollback manual válido para 1.4.1 (dentro das 3 mais recentes abaixo de 10405)
    let (m_rb, art_rb, key_rb, msha_rb) = repo
        .validar_candidato_rollback_manual("1.4.1", &residentes, &chaves, &verif, &host)
        .await?;
    assert_eq!(m_rb.versao_seq, 10401);

    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_rb_manual_10401_1".to_owned(),
        modo: ModoHistoricoAtualizacao::RollbackManual,
        versao_origem: "1.4.5".to_owned(),
        versao_seq_origem: 10405,
        versao_alvo: "1.4.1".to_owned(),
        versao_seq_alvo: 10401,
        manifesto_sha256: msha_rb,
        minisign_key_id: key_rb,
        artefato_sha256: art_rb.sha256,
        backup_pre_id: None,
        ajudante_operacao_id: None,
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE + 10,
    })
    .await?;
    repo.aplicar_recuo_estado_atomico(
        "atu_rb_manual_10401_1",
        "1.4.1",
        10401,
        Some(("1.4.0", 10400)),
        None,
        EstadoHistoricoAtualizacao::Concluida,
        Some(1500),
        "",
        AGORA_BASE + 15,
    )
    .await?;

    let estado = repo.obter_estado_atualizacao().await?;
    assert_eq!(estado.versao_seq_atual, 10401);
    assert_eq!(estado.maior_versao_seq_vista, 10405);
    assert_eq!(estado.versao_seq_anterior, Some(10400));

    // Mesmo após voltar a 10401, atualizar para 10402 (< maior_versao_seq_vista = 10405) é RECUSADO!
    let art_142 = b"bin-1.4.2";
    let man_142 =
        construir_manifesto_teste("1.4.2", 10402, CanalAtualizacao::Estavel, art_142, vec![]);
    let man_142_bytes = serde_json::to_vec(&man_142)?;
    let sig_142 = VerificadorMinisignMock::assinar(
        KEY_PRIMARIA,
        &man_142_bytes,
        &TrustedCommentCanonica::de_manifesto(&man_142, &man_142_bytes).formatar(),
    );
    let err_dg = repo
        .validar_manifesto_com_banco(
            &man_142_bytes,
            &sig_142,
            &chaves,
            &verif,
            &host,
            AGORA_BASE + 20,
        )
        .await;
    assert!(err_dg.is_err());
    if let Err(r) = err_dg {
        assert_eq!(r.status, 409);
        assert!(r.mensagem.contains("atualizacao.downgrade_recusado"));
    }

    // Triggers SQLite impedem regressão direta de maior_versao_seq_vista ou versao_seq_atual fora de 'revertendo'
    assert!(
        sqlx::query("UPDATE atualizacao_estado SET maior_versao_seq_vista = 10401 WHERE id = 1")
            .execute(&amb.nucleo())
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE atualizacao_estado SET versao_seq_atual = 10400 WHERE id = 1")
            .execute(&amb.nucleo())
            .await
            .is_err()
    );

    // Quarentena bloqueia 1.4.6 (10406); usuário comum recebe 403 ao tentar liberar; admin + N3 libera
    repo.colocar_em_quarentena(
        "1.4.6",
        10406,
        "saude_falhou_30s",
        "500 em /saude",
        AGORA_BASE + 25,
    )
    .await?;
    let art_146 = b"bin-1.4.6";
    let man_146 =
        construir_manifesto_teste("1.4.6", 10406, CanalAtualizacao::Estavel, art_146, vec![]);
    let man_146_bytes = serde_json::to_vec(&man_146)?;
    let sig_146 = VerificadorMinisignMock::assinar(
        KEY_PRIMARIA,
        &man_146_bytes,
        &TrustedCommentCanonica::de_manifesto(&man_146, &man_146_bytes).formatar(),
    );
    let err_q = repo
        .validar_manifesto_com_banco(
            &man_146_bytes,
            &sig_146,
            &chaves,
            &verif,
            &host,
            AGORA_BASE + 30,
        )
        .await;
    assert!(err_q.is_err());
    if let Err(r) = err_q {
        assert_eq!(r.status, 409);
        assert!(r.mensagem.contains("atualizacao.versao_em_quarentena"));
    }

    let err_membro = repo
        .liberar_quarentena("1.4.6", "membro_ana", None, HASH_N3_ADMIN, AGORA_BASE + 35)
        .await;
    assert!(err_membro.is_err());
    if let Err(r) = err_membro {
        assert_eq!(r.status, 403);
    }

    repo.liberar_quarentena("1.4.6", "admin_leo", None, HASH_N3_ADMIN, AGORA_BASE + 40)
        .await?;
    let ok_146 = repo
        .validar_manifesto_com_banco(
            &man_146_bytes,
            &sig_146,
            &chaves,
            &verif,
            &host,
            AGORA_BASE + 45,
        )
        .await?;
    assert_eq!(ok_146.manifesto.versao, "1.4.6");

    Ok(())
}

// =============================================================================
// 5. CA interna Windows D7 (EKU exclusivo CodeSigning, chave offline, CurrentUser\Root e SAC)
// =============================================================================

struct ParserX509Mock {
    cert: MetadadosCertificadoX509,
}

impl ParserCertificadoX509 for ParserX509Mock {
    fn parsear_der(&self, _der: &[u8]) -> Result<MetadadosCertificadoX509, Recusa> {
        Ok(self.cert.clone())
    }
}

#[test]
fn ca_interna_d7_eku_chave_offline_store_e_matriz_sac() -> Result<(), Box<dyn std::error::Error>> {
    let cert_ok = MetadadosCertificadoX509 {
        subject: "CN=Orquestrador Code Signing Interna".to_owned(),
        serial_hex: "01ab23cd".to_owned(),
        valido_de_unix_s: AGORA_BASE - 3600,
        valido_ate_unix_s: AGORA_BASE + 86_400 * 365,
        eku_oids: vec![OID_EKU_CODE_SIGNING.to_owned()],
        eh_ca: false,
    };
    let parser_ok = ParserX509Mock {
        cert: cert_ok.clone(),
    };
    assert!(validar_certificado_ca_interna_der(b"der-simulado", AGORA_BASE, &parser_ok).is_ok());

    // EKU proibidos: ServerAuth, anyExtendedKeyUsage, ausente ou extra
    for ekus_ruins in [
        vec![],
        vec![OID_EKU_SERVER_AUTH.to_owned()],
        vec![OID_EKU_ANY.to_owned()],
        vec![
            OID_EKU_CODE_SIGNING.to_owned(),
            OID_EKU_SERVER_AUTH.to_owned(),
        ],
        vec!["1.3.6.1.5.5.7.3.2".to_owned()],
    ] {
        let mut c = cert_ok.clone();
        c.eku_oids = ekus_ruins;
        assert!(validar_certificado_ca_interna(&c, AGORA_BASE).is_err());
    }

    // Chave privada offline: recusa VPS, .secrets e repo git; aprova mídia externa
    assert!(validar_caminho_chave_privada_offline(Path::new("/srv/app/ca.key")).is_err());
    assert!(
        validar_caminho_chave_privada_offline(Path::new("/var/lib/orquestrador/ca.key")).is_err()
    );
    assert!(
        validar_caminho_chave_privada_offline(Path::new("/home/pessoa/.secrets/ca.key")).is_err()
    );
    let dir_repo = TempDir::new()?;
    fs::create_dir(dir_repo.path().join(".git"))?;
    assert!(validar_caminho_chave_privada_offline(&dir_repo.path().join("ca.key")).is_err());
    let dir_offline = TempDir::new()?;
    assert!(validar_caminho_chave_privada_offline(&dir_offline.path().join("usb-ca.key")).is_ok());

    // Store Windows: somente CurrentUser\Root
    assert!(validar_store_raiz_windows(STORE_RAIZ_WINDOWS_PERMITIDO).is_ok());
    assert!(validar_store_raiz_windows(r"LocalMachine\Root").is_err());

    // Matriz SAC
    let pol_sac0 = decidir_politica_assinatura_windows(
        EstadoSacWindows::Desligado,
        true,
        Some(&cert_ok),
        Some(STORE_RAIZ_WINDOWS_PERMITIDO),
        None,
        false,
        AGORA_BASE,
    )?;
    assert_eq!(
        pol_sac0,
        PoliticaAssinaturaWindows::MinisignObrigatorioComCaInternaOpcional {
            ca_interna_ativa: true,
            ca_interna_eku_validado: true,
        }
    );

    // SAC != 0 sem thumbprint ou sem RFC 3161 falha fechado
    assert!(
        decidir_politica_assinatura_windows(
            EstadoSacWindows::Ligado,
            false,
            None,
            None,
            None,
            false,
            AGORA_BASE
        )
        .is_err()
    );
    assert!(
        decidir_politica_assinatura_windows(
            EstadoSacWindows::Avaliacao,
            false,
            None,
            None,
            Some(HASH_N3_ADMIN),
            false,
            AGORA_BASE
        )
        .is_err()
    );
    let pol_sac2 = decidir_politica_assinatura_windows(
        EstadoSacWindows::Ligado,
        false,
        None,
        None,
        Some(HASH_N3_ADMIN),
        true,
        AGORA_BASE,
    )?;
    assert_eq!(
        pol_sac2,
        PoliticaAssinaturaWindows::MinisignMaisAuthenticodePublicTrustRfc3161 {
            authenticode_thumbprint_sha256: HASH_N3_ADMIN.to_owned(),
        }
    );

    Ok(())
}

// =============================================================================
// 6. Catálogo 8 CLIs, antigravity EP12-06(a), B-1 e GuardaSpawnCli O_NOFOLLOW
// =============================================================================

#[tokio::test]
async fn catalogo_8_clis_antigravity_b1_e_spawn_guard() -> Result<(), Box<dyn std::error::Error>> {
    let catalogo = catalogo_pinado_oficial();
    assert_eq!(catalogo.len(), TOTAL_CLIS_CATALOGO);

    let ag = validar_versao_cli_pinada(
        &catalogo,
        CliId::Antigravity,
        ANTIGRAVITY_VERSAO_HOMOLOGADA,
        "linux-x86_64",
    )?;
    assert_eq!(ag.sha256_binario_final, ANTIGRAVITY_SHA256_LINUX_X86_64);
    assert_eq!(
        ag.args_invocacao_pinados
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ANTIGRAVITY_FLAGS_ACP
    );
    assert_eq!(
        ag.env_desabilitar_autoupdate
            .get("DISABLE_AUTOUPDATER")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        ag.env_desabilitar_autoupdate
            .get("GEMINI_CLI_DISABLE_AUTO_UPDATE")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        ag.env_desabilitar_autoupdate
            .get("GEMINI_TELEMETRY_ENABLED")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        ag.env_desabilitar_autoupdate
            .get("NO_UPDATE_NOTIFIER")
            .map(String::as_str),
        Some("1")
    );

    // Recusa versões não pinadas -> 400 cli.versao_nao_pinada
    for v_ruim in [
        "latest",
        "^1.5.17",
        "~1.5.17",
        ">=1.0.0",
        "../../evil",
        "9.9.9",
    ] {
        let err = validar_versao_cli_pinada(&catalogo, CliId::Antigravity, v_ruim, "linux-x86_64");
        assert!(err.is_err());
        if let Err(r) = err {
            assert_eq!(r.status, 400);
            assert!(r.mensagem.contains("cli.versao_nao_pinada"));
        }
    }

    // Endurecimento B-1 + SSRF R12 em origem_url
    let ip_pub = [IpAddr::V4(Ipv4Addr::new(142, 250, 79, 78))];
    assert!(validar_origem_url(&ag.origem_url, &ip_pub).is_ok());

    for url_ruim in [
        "https://dl.google.com/antigravity/1.5.17 /bin",
        "https://dl.google.com/antigravity/1.5.17\t/bin",
        "https://dl.google.com/antigravity/1.5.17\n/bin",
        "https://dl.google.com/antigravity/1.5.17\r/bin",
        "https://dl.google.com/antigravity/\x01bin",
        "https://dl.google.com/antigravity/\x7fbin",
        "https://dl.google.com/antigravity/\u{202E}bin",
        "https://user:pass@dl.google.com/antigravity/bin",
        "https://dl.google.com/antigravity/bin?x=1",
        "https://dl.google.com/antigravity/bin#frag",
        "https://dl.google.com\\antigravity/bin",
        "http://dl.google.com/antigravity/bin",
        "https://evil.exemplo.com/antigravity/bin",
        "https://localhost/antigravity/bin",
    ] {
        assert!(
            validar_origem_url(url_ruim, &ip_pub).is_err(),
            "B-1 deveria rejeitar {url_ruim:?}"
        );
    }
    for ip_priv in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>()?),
        IpAddr::V6("64:ff9b::169.254.169.254".parse::<Ipv6Addr>()?),
    ] {
        assert!(validar_origem_url(&ag.origem_url, &[ip_priv]).is_err());
    }

    // Sanitização de ambiente + --ignore-scripts
    let mut env_sujo = BTreeMap::new();
    env_sujo.insert("PATH".to_owned(), "/usr/bin".to_owned());
    env_sujo.insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
    env_sujo.insert(
        "NODE_OPTIONS".to_owned(),
        "--require=/tmp/evil.js".to_owned(),
    );
    env_sujo.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:8080".to_owned());
    let env_limpo = sanitizar_ambiente_cli(&env_sujo, ag);
    assert!(!env_limpo.contains_key("LD_PRELOAD"));
    assert!(!env_limpo.contains_key("NODE_OPTIONS"));
    assert!(!env_limpo.contains_key("HTTP_PROXY"));
    assert_eq!(
        env_limpo.get("DISABLE_AUTOUPDATER").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        env_limpo
            .get("npm_config_update_notifier")
            .map(String::as_str),
        Some("false")
    );

    let args_npm =
        montar_args_instalacao_npm_tgz(Path::new("/tmp/pkg.tgz"), Path::new("/tmp/pref"))?;
    assert!(args_npm.contains(&"--ignore-scripts".to_owned()));

    // GuardaSpawnCli em disco real (0555 -> cache hit -> adulteração 1 byte / chmod 0644 -> 500 cli.integridade_violada)
    let dir = TempDir::new()?;
    let bin_path = dir.path().join("antigravity");
    let conteudo_ok = b"#!/bin/sh\necho ok\n";
    let hash_ok = sha256_hex(conteudo_ok);
    fs::write(&bin_path, conteudo_ok)?;
    #[cfg(unix)]
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o555))?;

    let guarda = GuardaSpawnCli::nova();
    let r1 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(!r1.veio_do_cache);
    let r2 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(r2.veio_do_cache);

    // Permissão gravável (0644) -> 500 cli.integridade_violada
    #[cfg(unix)]
    {
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644))?;
        let err_perm = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false);
        assert!(err_perm.is_err());
        if let Err(r) = err_perm {
            assert_eq!(r.status, 500);
            assert!(r.mensagem.contains("cli.integridade_violada"));
        }

        // Adulteração de 1 byte + volta a 0555 -> recusa com 500 cli.integridade_violada
        fs::write(&bin_path, b"#!/bin/sh\necho Xk\n")?;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o555))?;
        let err_hash = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false);
        assert!(err_hash.is_err());
        if let Err(r) = err_hash {
            assert_eq!(r.status, 500);
            assert!(r.mensagem.contains("cli.integridade_violada"));
        }

        // Symlink recusado (O_NOFOLLOW)
        let sym_path = dir.path().join("antigravity-link");
        std::os::unix::fs::symlink(&bin_path, &sym_path)?;
        assert!(
            guarda
                .verificar_antes_de_executar(&sym_path, &hash_ok, false)
                .is_err()
        );
    }

    // Persistência em clis_instaladas + proteção contra remoção de CLI ativa + marcar corrompida
    let amb = criar_ambiente_p11().await?;
    let repo_clis = RepositorioClis::novo(amb.nucleo());
    repo_clis
        .registrar_cli_instalada(&RegistroCliInstalada {
            id: "cli_ag_1517_base".to_owned(),
            cli_id: CliId::Antigravity,
            no_id: None,
            alvo_plataforma: "linux-x86_64".to_owned(),
            versao_exata: ANTIGRAVITY_VERSAO_HOMOLOGADA.to_owned(),
            origem_url: ag.origem_url.clone(),
            sha256_artefato: ag.sha256_artefato.clone(),
            sha256_binario_final: ag.sha256_binario_final.clone(),
            caminho_rel: "antigravity/1.5.17/antigravity".to_owned(),
            ativa: true,
            instalada_por: "admin_leo".to_owned(),
            desafio_n3_id: None,
            desafio_n3_hash: HASH_N3_ADMIN.to_owned(),
            agora_s: AGORA_BASE,
        })
        .await?;

    let err_rm_ativa = repo_clis
        .remover_versao_inativa("cli_ag_1517_base", AGORA_BASE + 5)
        .await;
    assert!(err_rm_ativa.is_err());
    if let Err(r) = err_rm_ativa {
        assert_eq!(r.status, 409);
    }
    repo_clis
        .marcar_corrompida("cli_ag_1517_base", AGORA_BASE + 10)
        .await?;
    repo_clis
        .remover_versao_inativa("cli_ag_1517_base", AGORA_BASE + 15)
        .await?;

    Ok(())
}

// =============================================================================
// 7. Diagnóstico F20 em 2 passagens (18+ canários, ZIP 0600, RFC 1951 + prova negativa TC8-16)
// =============================================================================

#[tokio::test]
async fn diagnostico_f20_duas_passagens_zip_0600_e_prova_negativa_tc8_16()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    let pasta_diag = TempDir::new()?;

    let segredo_vivo = SegredoEmMemoria::de_texto("SegredoVivoUltra/2026+Chave!");
    // Debug do segredo nunca imprime o valor real
    assert_eq!(format!("{segredo_vivo:?}"), "[REDACTED]");

    let canarios_logs = "linha1 ok orq-aviso orq-cron orq-servico\n\
         vivo_claro=SegredoVivoUltra/2026+Chave!\n\
         vivo_b64=U2VncmVkb1Zpdm9VbHRyYS8yMDI2K0NoYXZlIQ==\n\
         vivo_pct=SegredoVivoUltra%2F2026%2BChave%21\n\
         pareamento ORQ-ABCD-2345 e extensao CHR-9876-WXYZ\n\
         chrome orqchrome:0123456789abcdef0123456789abcdef\n\
         tokens orq_at_abc12345 orq_rt_def67890 mst_mestre123 bb_bilhete456 bu_unico789\n\
         __Host-orq_sess=valor_cookie_host_secreto\n\
         Authorization: Bearer meu_bearer_super_secreto_12345\n\
         Cookie: sessao=abc123; outra=xyz789\n\
         Set-Cookie: __Host-sid=secreto999; HttpOnly\n\
         x-nucleo-identidade: usuario_secreto_42\n\
         anthropic sk-ant-api03-abcdefghijklmnopqrstuvwx\n\
         github gh\x70_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n\
         aws AK\x49AIOSFODNN7EXAMPLE\n\
         jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n\
         url_redis redis://:MinhaSenhaRedis@10.0.0.5:6379/0\n\
         kv db_password=SenhaSuperSecreta123 api-key:ChaveApiPrivada999\n\
         -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n\
         ip_v4=203.0.113.42 ip_v6=2001:db8:85a3:1234:5678:8a2e:370:7334 bidi=\u{202E}ok\n\
         -----begin rsa private key-----\nTRUNCADO_SEM_END_PEM_12345\n"
        .to_owned();

    let entradas = EntradasDiagnosticoBruto {
        resumo_json:
            r#"{"versao":"1.4.2","cookies":["sid=123"],"localStorage":{"k":"segredo"},"ok":true}"#
                .to_owned(),
        metricas_p4_json: r#"{"rss_mb":82,"cpu_ociosa_pct":0.3}"#.to_owned(),
        atualizacoes_json: r#"{"versao_atual":"1.4.2","quarentena":[]}"#.to_owned(),
        receitas_e_clis_json: r#"{"receitas":6,"clis":8}"#.to_owned(),
        trocas_endereco_json: r#"{"ultimas":[]}"#.to_owned(),
        logs_servicos_txt: canarios_logs,
    };

    let diag_id_ok = "diag_f20_ok_000000000000000000000001";
    let res = exportar_diagnostico_f20(
        &repo,
        diag_id_ok,
        "admin_leo",
        pasta_diag.path(),
        &entradas,
        std::slice::from_ref(&segredo_vivo),
        AGORA_BASE,
    )
    .await?;

    assert_eq!(res.arquivos.len(), ARQUIVOS_DIAGNOSTICO_F20.len());
    assert!(res.total_redacoes >= 18);
    assert!(res.caminho_arquivo.exists());

    #[cfg(unix)]
    {
        let modo = fs::metadata(&res.caminho_arquivo)?.permissions().mode() & 0o777;
        assert_eq!(modo, 0o600);
    }

    // Reabre e descomprime 100% do ZIP usando o decodificador PKZIP + RFC 1951 DEFLATE puro Rust
    let zip_bytes = fs::read(&res.caminho_arquivo)?;
    let extraidos = ler_zip_seguro(&zip_bytes, MAX_DIAGNOSTICO_DESCOMPRIMIDO_BYTES)?;
    assert_eq!(extraidos.len(), 7);

    let logs_out = std::str::from_utf8(
        extraidos
            .get("logs_servicos.txt")
            .ok_or("logs_servicos.txt ausente")?,
    )?;
    assert!(logs_out.contains("orq-aviso"));
    assert!(logs_out.contains("orq-cron"));
    assert!(logs_out.contains("203.0.113.0/24"));
    assert!(logs_out.contains("2001:db8:85a3::/48"));
    assert!(!logs_out.contains("203.0.113.42"));
    assert!(!logs_out.contains("SegredoVivoUltra"));
    assert!(!logs_out.contains("ORQ-ABCD-2345"));
    assert!(!logs_out.contains("CHR-9876-WXYZ"));
    assert!(!logs_out.contains("MinhaSenhaRedis"));
    assert!(!logs_out.contains("TRUNCADO_SEM_END_PEM_12345"));
    assert!(!logs_out.contains('\u{202E}'));

    for (nome, dados) in &extraidos {
        let txt = std::str::from_utf8(dados)?;
        let achados = detectar_vazamentos_passagem2(txt, std::slice::from_ref(&segredo_vivo));
        assert!(
            achados.is_empty(),
            "arquivo {nome} teve vazamento após Passagem 1: {achados:?}"
        );
    }

    // Prova negativa TC8-16: injeta 1 canário após a Passagem 1 -> Passagem 2 faz unlink + bloqueado_vazamento + 500
    let diag_id_vaz = "diag_f20_vaz_00000000000000000000002";
    let gancho = |mapa: &mut BTreeMap<String, String>| {
        if let Some(logs) = mapa.get_mut("logs_servicos.txt") {
            logs.push_str("\nvazamento_proposital=orq_at_canario_tc8_16\n");
        }
    };
    let err_vaz = exportar_diagnostico_f20_com_gancho_pos_p1(
        &repo,
        diag_id_vaz,
        "admin_leo",
        pasta_diag.path(),
        &entradas,
        std::slice::from_ref(&segredo_vivo),
        AGORA_BASE + 10,
        Some(&gancho),
    )
    .await;
    assert!(err_vaz.is_err());
    if let Err(r) = err_vaz {
        assert_eq!(r.status, 500);
        assert!(r.mensagem.contains("diagnostico.vazamento_bloqueado"));
    }

    // Arquivo contaminado foi apagado do disco (`unlink`)
    assert!(
        !pasta_diag
            .path()
            .join(format!("{diag_id_vaz}.zip"))
            .exists()
    );

    // Registro SQLite ficou em `bloqueado_vazamento`, `passagem2_zero_vazamentos = 0` e não pode ir para `pronto`
    let row_vaz = sqlx::query(
        "SELECT estado, passagem2_zero_vazamentos FROM diagnostico_exportacoes WHERE id = ?1",
    )
    .bind(diag_id_vaz)
    .fetch_one(&amb.nucleo())
    .await?;
    let est: String = row_vaz.try_get("estado")?;
    let p2: i64 = row_vaz.try_get("passagem2_zero_vazamentos")?;
    assert_eq!(est, "bloqueado_vazamento");
    assert_eq!(p2, 0);

    assert!(
        sqlx::query(
            "UPDATE diagnostico_exportacoes SET estado = 'pronto', passagem2_zero_vazamentos = 1 WHERE id = ?1",
        )
        .bind(diag_id_vaz)
        .execute(&amb.nucleo())
        .await
        .is_err()
    );

    Ok(())
}

// =============================================================================
// 8. Receitas fechadas (6 + firewall_base 13ª/14ª), PSL e troca de endereço (<= 180 s)
// =============================================================================

#[tokio::test]
async fn receitas_fechadas_psl_e_troca_endereco_colisao_bidirecional()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(catalogo_receitas_fechado().len(), TOTAL_RECEITAS_CATALOGO);
    assert!(ReceitaId::de_str("shell_arbitrario").is_err());

    // firewall_base: somente rede_aplicar (13ª) e rede_confirmar (14ª), nunca receita_aplicar (11ª)
    assert!(
        validar_primitiva_para_receita(
            ReceitaId::FirewallBase,
            PrimitivaAjudanteReceita::RedeAplicar
        )
        .is_ok()
    );
    assert!(
        validar_primitiva_para_receita(
            ReceitaId::FirewallBase,
            PrimitivaAjudanteReceita::RedeConfirmar
        )
        .is_ok()
    );
    assert!(
        validar_primitiva_para_receita(
            ReceitaId::FirewallBase,
            PrimitivaAjudanteReceita::ReceitaAplicar
        )
        .is_err()
    );

    // PSL eTLD+1 (.com.br)
    let psl = ResolvedorPslPadrao;
    assert!(
        validar_tripla_dominios_psl(
            "portal.empresa.com.br",
            "apps.empresa.com.br",
            "pub.outra.org.br",
            &[],
            &psl
        )
        .is_err()
    );
    let tripla_ok = validar_tripla_dominios_psl(
        "portal.empresa-a.com.br",
        "apps.empresa-b.com.br",
        "pub.empresa-c.org.br",
        &[],
        &psl,
    )?;
    assert_eq!(tripla_ok.etld1_portal, "empresa-a.com.br");
    assert_eq!(tripla_ok.etld1_apps.as_deref(), Some("empresa-b.com.br"));
    assert_eq!(
        tripla_ok.etld1_publicados.as_deref(),
        Some("empresa-c.org.br")
    );

    // Fluxo SQLite de troca de endereço + colisão bidirecional + confirmação no novo host + timeout 180 s
    let amb = criar_ambiente_p11().await?;
    let repo_re = RepositorioReceitasEndereco::novo(amb.nucleo());

    inserir_publicado_c4(&amb.nucleo(), "site-a", "site.ja-usado.com.br").await?;

    let token_plano = "tok_confirmacao_256bits_exemplo_seguro";
    let token_hash = sha256_hex(token_plano.as_bytes());

    // Colisão com publicado existente -> 409
    let err_col1 = repo_re
        .iniciar_troca_endereco(
            &NovaTrocaEndereco {
                id: "troca_end_colisao_001".to_owned(),
                anterior_portal: "antigo.alfa.com.br".to_owned(),
                anterior_apps: "apps.beta.com.br".to_owned(),
                anterior_publicados: "pub.gama.com.br".to_owned(),
                novo_portal: "site.ja-usado.com.br".to_owned(),
                novo_apps: "apps.novo-b.com.br".to_owned(),
                novo_publicados: "pub.novo-c.org.br".to_owned(),
                token_confirmacao_hash: token_hash.clone(),
                solicitante_pessoa: "admin_leo".to_owned(),
                desafio_n3_id: None,
                desafio_n3_hash: HASH_N3_ADMIN.to_owned(),
                iniciada_em: AGORA_BASE,
                confirma_ate: AGORA_BASE + 180,
            },
            &psl,
        )
        .await;
    assert!(err_col1.is_err());
    if let Err(r) = err_col1 {
        assert_eq!(r.status, 409);
    }

    // Inicia troca válida
    repo_re
        .iniciar_troca_endereco(
            &NovaTrocaEndereco {
                id: "troca_end_ativa_00001".to_owned(),
                anterior_portal: "antigo.alfa.com.br".to_owned(),
                anterior_apps: "apps.beta.com.br".to_owned(),
                anterior_publicados: "pub.gama.com.br".to_owned(),
                novo_portal: "portal.novo-a.com.br".to_owned(),
                novo_apps: "apps.novo-b.com.br".to_owned(),
                novo_publicados: "pub.novo-c.org.br".to_owned(),
                token_confirmacao_hash: token_hash.clone(),
                solicitante_pessoa: "admin_leo".to_owned(),
                desafio_n3_id: None,
                desafio_n3_hash: HASH_N3_ADMIN.to_owned(),
                iniciada_em: AGORA_BASE,
                confirma_ate: AGORA_BASE + 180,
            },
            &psl,
        )
        .await?;

    // Colisão reversa: tentar cadastrar `publicados` com domínio reservado pela troca ativa é bloqueado pelo trigger!
    let colisao = inserir_publicado_c4(&amb.nucleo(), "site-b", "portal.novo-a.com.br")
        .await
        .err()
        .ok_or("domínio reservado pela troca ativa deveria ser recusado")?;
    assert!(
        colisao
            .to_string()
            .contains("hospedagem.colisao_dominio_publicado"),
        "{colisao}"
    );

    // Confirmação pelo host antigo -> 403 endereco.host_nao_corresponde
    let err_host = repo_re
        .confirmar_troca_endereco(
            "troca_end_ativa_00001",
            "antigo.alfa.com.br",
            "https://antigo.alfa.com.br",
            token_plano,
            AGORA_BASE + 30,
        )
        .await;
    assert!(err_host.is_err());
    if let Err(r) = err_host {
        assert_eq!(r.status, 403);
        assert!(r.mensagem.contains("endereco.host_nao_corresponde"));
    }

    // Confirmação após 180 s -> 410 endereco.troca_expirada_revertida; reconciliação reverte hospedagem_config
    let err_exp = repo_re
        .confirmar_troca_endereco(
            "troca_end_ativa_00001",
            "portal.novo-a.com.br",
            "https://portal.novo-a.com.br",
            token_plano,
            AGORA_BASE + 181,
        )
        .await;
    assert!(err_exp.is_err());
    if let Err(r) = err_exp {
        assert_eq!(r.status, 410);
        assert!(r.mensagem.contains("endereco.troca_expirada_revertida"));
    }

    let revertidas = repo_re
        .reconciliar_trocas_expiradas(AGORA_BASE + 181)
        .await?;
    assert_eq!(revertidas, 1);
    let portal_restaurado: String =
        sqlx::query("SELECT dominio_portal FROM hospedagem_config WHERE id = 1")
            .fetch_one(&amb.nucleo())
            .await?
            .try_get("dominio_portal")?;
    assert_eq!(portal_restaurado, "antigo.alfa.com.br");

    Ok(())
}

// =============================================================================
// 9. Troca atômica: ciclo feliz (TC8-21) e 3 modos de rollback <= 30 s (TC8-22)
// =============================================================================

struct SistemaTrocaMock {
    falhar_snapshot: bool,
    versao_ativa: Mutex<String>,
    snapshot_restaurado: AtomicBool,
    avisos_emitidos: AtomicUsize,
}

impl SistemaTrocaMock {
    fn novo(versao_inicial: &str) -> Self {
        Self {
            falhar_snapshot: false,
            versao_ativa: Mutex::new(versao_inicial.to_owned()),
            snapshot_restaurado: AtomicBool::new(false),
            avisos_emitidos: AtomicUsize::new(0),
        }
    }

    fn versao_corrente(&self) -> String {
        self.versao_ativa
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl SistemaTroca for SistemaTrocaMock {
    fn criar_snapshot_pre_atualizacao(
        &self,
        _versao_origem: &str,
        _versao_alvo: &str,
    ) -> Result<String, Recusa> {
        if self.falhar_snapshot {
            return Err(Recusa::erro_interno("VACUUM INTO falhou"));
        }
        Ok("bkp_pre_auto_0001".to_owned())
    }

    fn trocar_ponteiro_atomico_e_reiniciar(&self, versao_destino: &str) -> Result<(), Recusa> {
        if let Ok(mut g) = self.versao_ativa.lock() {
            *g = versao_destino.to_owned();
        }
        Ok(())
    }

    fn restaurar_snapshot_e_diario_a5(&self, _backup_pre_id: &str) -> Result<(), Recusa> {
        self.snapshot_restaurado.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn emitir_aviso_critico(&self, _titulo: &str, _detalhe: &str) {
        self.avisos_emitidos.fetch_add(1, Ordering::SeqCst);
    }
}

enum CenarioSonda {
    VerdeConsecutiva,
    CrashMudancaPid,
    Http500Ate30s,
    FalhaSqlite,
}

struct SondaSaudeMock {
    cenario: CenarioSonda,
    versao_origem: String,
    versao_seq_origem: i64,
    versao_alvo: String,
    versao_seq_alvo: i64,
}

impl SondaSaude for SondaSaudeMock {
    fn sondar(&self, tentativa_num: usize, versao_esperada: &str) -> RespostaSondaSaude {
        // Sonda de confirmação da versão anterior após rollback
        if versao_esperada == self.versao_origem {
            return RespostaSondaSaude {
                decorrido_ms: 1_500,
                processo_ativo: true,
                pid: Some(1001),
                http_status: Some(200),
                ok: true,
                versao: self.versao_origem.clone(),
                versao_seq: self.versao_seq_origem,
                sqlite_ok: true,
                motor_canal_ok: true,
                erro_sanitizado: String::new(),
                em_s: AGORA_BASE + 35,
            };
        }

        match self.cenario {
            CenarioSonda::VerdeConsecutiva => RespostaSondaSaude {
                decorrido_ms: (tentativa_num as i64) * 500,
                processo_ativo: true,
                pid: Some(2002),
                http_status: Some(200),
                ok: true,
                versao: self.versao_alvo.clone(),
                versao_seq: self.versao_seq_alvo,
                sqlite_ok: true,
                motor_canal_ok: true,
                erro_sanitizado: String::new(),
                em_s: AGORA_BASE + (tentativa_num as i64),
            },
            CenarioSonda::CrashMudancaPid => RespostaSondaSaude {
                decorrido_ms: (tentativa_num as i64) * 500,
                processo_ativo: true,
                pid: Some(2000 + tentativa_num as u32),
                http_status: Some(200),
                ok: true,
                versao: self.versao_alvo.clone(),
                versao_seq: self.versao_seq_alvo,
                sqlite_ok: true,
                motor_canal_ok: true,
                erro_sanitizado: String::new(),
                em_s: AGORA_BASE + (tentativa_num as i64),
            },
            CenarioSonda::Http500Ate30s => RespostaSondaSaude {
                decorrido_ms: (tentativa_num as i64) * 10_000,
                processo_ativo: true,
                pid: Some(3003),
                http_status: Some(500),
                ok: false,
                versao: self.versao_alvo.clone(),
                versao_seq: self.versao_seq_alvo,
                sqlite_ok: true,
                motor_canal_ok: false,
                erro_sanitizado: "GET /saude respondeu HTTP 500".to_owned(),
                em_s: AGORA_BASE + (tentativa_num as i64) * 10,
            },
            CenarioSonda::FalhaSqlite => RespostaSondaSaude {
                decorrido_ms: 500,
                processo_ativo: true,
                pid: Some(4004),
                http_status: Some(503),
                ok: false,
                versao: self.versao_alvo.clone(),
                versao_seq: self.versao_seq_alvo,
                sqlite_ok: false,
                motor_canal_ok: true,
                erro_sanitizado: "PRAGMA quick_check falhou".to_owned(),
                em_s: AGORA_BASE + 1,
            },
        }
    }
}

#[tokio::test]
async fn troca_atomica_ciclo_feliz_e_3_modos_rollback_30s() -> Result<(), Box<dyn std::error::Error>>
{
    // 9a. Ciclo feliz TC8-21
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.1",
        10401,
        AGORA_BASE,
    )
    .await?;

    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_tc8_21_feliz_0001".to_owned(),
        modo: ModoHistoricoAtualizacao::Atualizar,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.2".to_owned(),
        versao_seq_alvo: 10402,
        manifesto_sha256: HASH_N3_ADMIN.to_owned(),
        minisign_key_id: KEY_PRIMARIA.to_owned(),
        artefato_sha256: HASH_N3_ADMIN.to_owned(),
        backup_pre_id: None,
        ajudante_operacao_id: None,
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE,
    })
    .await?;

    let sis_ok = Arc::new(SistemaTrocaMock::novo("1.4.1"));
    let sonda_ok = SondaSaudeMock {
        cenario: CenarioSonda::VerdeConsecutiva,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.2".to_owned(),
        versao_seq_alvo: 10402,
    };
    let desfecho_ok = executar_troca_com_sonda_e_rollback(
        &repo,
        &ParametrosTroca {
            atualizacao_id: "atu_tc8_21_feliz_0001".to_owned(),
            versao_origem: "1.4.1".to_owned(),
            versao_seq_origem: 10401,
            versao_alvo: "1.4.2".to_owned(),
            versao_seq_alvo: 10402,
            proxima_versao_anterior_em_disco: None,
            ator: "admin_leo".to_owned(),
            agora_s: AGORA_BASE + 5,
        },
        sis_ok.as_ref(),
        &sonda_ok,
    )
    .await?;

    assert!(desfecho_ok.promovida);
    assert!(desfecho_ok.exigir_promocao_ou_503().is_ok());
    assert_eq!(desfecho_ok.sondas_verdes_consecutivas, 3);
    assert_eq!(sis_ok.versao_corrente(), "1.4.2");
    let est = repo.obter_estado_atualizacao().await?;
    assert_eq!(est.versao_atual, "1.4.2");
    assert_eq!(est.versao_anterior.as_deref(), Some("1.4.1"));
    assert!(est.rollback_disponivel);

    // 9b. Os 3 modos de falha TC8-22: crash/PID, /saude 500 até 30 s, e falha SQLite (restaura snapshot)
    let modos = [
        (
            "atu_tc8_22_crash_0001",
            "1.4.3",
            10403,
            CenarioSonda::CrashMudancaPid,
            "crash_partida",
            false,
        ),
        (
            "atu_tc8_22_http500_02",
            "1.4.4",
            10404,
            CenarioSonda::Http500Ate30s,
            "saude_falhou_30s",
            false,
        ),
        (
            "atu_tc8_22_sqlite_003",
            "1.4.5",
            10405,
            CenarioSonda::FalhaSqlite,
            "migracao_falhou",
            true,
        ),
    ];

    for (hist_id, v_alvo, seq_alvo, cenario, motivo_esp, espera_restore) in modos {
        // Simula que o manifesto foi visto (marca d'água avança para seq_alvo antes da troca)
        sqlx::query("UPDATE atualizacao_estado SET maior_versao_seq_vista = ?1 WHERE id = 1")
            .bind(seq_alvo)
            .execute(&amb.nucleo())
            .await?;

        repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
            id: hist_id.to_owned(),
            modo: ModoHistoricoAtualizacao::Atualizar,
            versao_origem: "1.4.2".to_owned(),
            versao_seq_origem: 10402,
            versao_alvo: v_alvo.to_owned(),
            versao_seq_alvo: seq_alvo,
            manifesto_sha256: HASH_N3_ADMIN.to_owned(),
            minisign_key_id: KEY_PRIMARIA.to_owned(),
            artefato_sha256: HASH_N3_ADMIN.to_owned(),
            backup_pre_id: None,
            ajudante_operacao_id: None,
            solicitante_pessoa: Some("admin_leo".to_owned()),
            desafio_n3_id: None,
            desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
            iniciada_em: AGORA_BASE + 100,
        })
        .await?;

        let sis = Arc::new(SistemaTrocaMock::novo("1.4.2"));
        let sonda = SondaSaudeMock {
            cenario,
            versao_origem: "1.4.2".to_owned(),
            versao_seq_origem: 10402,
            versao_alvo: v_alvo.to_owned(),
            versao_seq_alvo: seq_alvo,
        };
        let d = executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: hist_id.to_owned(),
                versao_origem: "1.4.2".to_owned(),
                versao_seq_origem: 10402,
                versao_alvo: v_alvo.to_owned(),
                versao_seq_alvo: seq_alvo,
                proxima_versao_anterior_em_disco: Some(("1.4.1".to_owned(), 10401)),
                ator: "admin_leo".to_owned(),
                agora_s: AGORA_BASE + 130,
            },
            sis.as_ref(),
            &sonda,
        )
        .await?;

        assert!(!d.promovida);
        assert_eq!(d.versao_ativa_final, "1.4.2");
        assert_eq!(sis.versao_corrente(), "1.4.2");
        assert_eq!(d.snapshot_restaurado, espera_restore);
        assert_eq!(
            sis.snapshot_restaurado.load(Ordering::SeqCst),
            espera_restore
        );
        assert_eq!(d.motivo_quarentena.as_deref(), Some(motivo_esp));
        assert!(d.aviso_orq_emitido);
        assert_eq!(sis.avisos_emitidos.load(Ordering::SeqCst), 1);
        assert!(repo.versao_em_quarentena(v_alvo).await?);

        let err_503 = d.exigir_promocao_ou_503();
        assert!(err_503.is_err());
        if let Err(r) = err_503 {
            assert_eq!(r.status, 503);
            assert!(r.mensagem.contains("atualizacao.saude_falhou_revertida"));
        }

        // maior_versao_seq_vista permanece preservada em seq_alvo após rollback!
        let est_pos = repo.obter_estado_atualizacao().await?;
        assert_eq!(est_pos.versao_seq_atual, 10402);
        assert_eq!(est_pos.maior_versao_seq_vista, seq_alvo);
        assert_eq!(est_pos.versao_seq_anterior, Some(10401));
    }

    // 9c. Drenagem graciosa ADM-07 (não derruba terminal/turno ativo; avisa <= 15 min)
    let prazo = calcular_prazo_drenagem_s(AGORA_BASE, Some(6))?;
    assert_eq!(
        avaliar_drenagem_componente(1, 0, 0, prazo, AGORA_BASE + 100),
        DecisaoDrenagemComponente::AguardarDrenagem
    );
    assert_eq!(
        avaliar_drenagem_componente(0, 1, 0, prazo, prazo - 600),
        DecisaoDrenagemComponente::AvisarPreVencimento
    );
    assert_eq!(
        avaliar_drenagem_componente(0, 0, 0, prazo, AGORA_BASE + 100),
        DecisaoDrenagemComponente::ReiniciarAgora
    );
    assert_eq!(
        avaliar_drenagem_componente(0, 1, 0, prazo, prazo),
        DecisaoDrenagemComponente::ForcarNoVencimento
    );
    assert!(calcular_prazo_drenagem_s(AGORA_BASE, Some(25)).is_err());

    Ok(())
}

// =============================================================================
// 10. Regressão R2 — Achado #1 (tar-slip por cadeia de symlinks, duplicados, hardlink)
// =============================================================================

#[test]
fn r2_achado_1_tar_slip_cadeia_symlinks_duplicados_e_hardlink()
-> Result<(), Box<dyn std::error::Error>> {
    let destino = Path::new("/tmp/staging-r2");

    // Cadeia exata do parecer R1 #1: `a/dir -> ..`, `a/dir/esc -> ..`, `a/dir/esc/alvo`
    let cadeia_escape = vec![
        EntradaArquivoPlano {
            caminho: "a/dir".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "..".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
        EntradaArquivoPlano {
            caminho: "a/dir/esc".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "..".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
        EntradaArquivoPlano {
            caminho: "a/dir/esc/alvo".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 16,
            modo_unix: 0o644,
        },
    ];
    assert!(validar_plano_extracao_segura(destino, &cadeia_escape).is_err());

    // Travessia através de prefixo pai que é symlink mesmo sem `..`
    let travessia_prefixo = vec![
        EntradaArquivoPlano {
            caminho: "real".to_owned(),
            tipo: TipoEntradaArquivo::Diretorio,
            tamanho_descomprimido: 0,
            modo_unix: 0o755,
        },
        EntradaArquivoPlano {
            caminho: "link_dir".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "real".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
        EntradaArquivoPlano {
            caminho: "link_dir/dentro".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 10,
            modo_unix: 0o644,
        },
    ];
    assert!(validar_plano_extracao_segura(destino, &travessia_prefixo).is_err());

    // Caminho duplicado rejeitado
    let duplicado = vec![
        EntradaArquivoPlano {
            caminho: "bin/app".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 10,
            modo_unix: 0o755,
        },
        EntradaArquivoPlano {
            caminho: "bin/./app".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 10,
            modo_unix: 0o755,
        },
    ];
    assert!(validar_plano_extracao_segura(destino, &duplicado).is_err());

    // Hardlink para alvo inexistente ou symlink rejeitado; para ArquivoRegular existente aprovado
    let hl_inexistente = vec![EntradaArquivoPlano {
        caminho: "bin/hl".to_owned(),
        tipo: TipoEntradaArquivo::Hardlink {
            alvo: "bin/nao_existe".to_owned(),
        },
        tamanho_descomprimido: 0,
        modo_unix: 0o755,
    }];
    assert!(validar_plano_extracao_segura(destino, &hl_inexistente).is_err());

    let hl_para_symlink = vec![
        EntradaArquivoPlano {
            caminho: "bin/app".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 10,
            modo_unix: 0o755,
        },
        EntradaArquivoPlano {
            caminho: "bin/sym".to_owned(),
            tipo: TipoEntradaArquivo::Symlink {
                alvo: "app".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o777,
        },
        EntradaArquivoPlano {
            caminho: "bin/hl".to_owned(),
            tipo: TipoEntradaArquivo::Hardlink {
                alvo: "bin/sym".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o755,
        },
    ];
    assert!(validar_plano_extracao_segura(destino, &hl_para_symlink).is_err());

    let hl_valido = vec![
        EntradaArquivoPlano {
            caminho: "bin/app".to_owned(),
            tipo: TipoEntradaArquivo::ArquivoRegular,
            tamanho_descomprimido: 42,
            modo_unix: 0o755,
        },
        EntradaArquivoPlano {
            caminho: "bin/app2".to_owned(),
            tipo: TipoEntradaArquivo::Hardlink {
                alvo: "bin/app".to_owned(),
            },
            tamanho_descomprimido: 0,
            modo_unix: 0o755,
        },
    ];
    assert_eq!(validar_plano_extracao_segura(destino, &hl_valido)?, 42);

    Ok(())
}

// =============================================================================
// 11. Regressão R2 — Achados #2 e #6 (multi-headers na mesma linha, JSON, PGPASSWORD/PASSPHRASE,
//     PEM criptografado com \n\n, fronteira mst_/bb_/bu_, IPs com :porta/mapped, novos prefixos)
// =============================================================================

#[test]
fn r2_achado_2_e_6_diagnostico_multi_headers_pem_ips_e_fronteira()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Múltiplos Authorization e Cookie na mesma linha (JSONL) -> ambos redigidos na P1
    let linha_multi = r#"{"a":"Authorization: Bearer seg1","b":"Authorization: Bearer seg2_VAZOU","c":"Cookie: s1=1","d":"Cookie: s2=VAZOU","e":"x-nucleo-identidade: id1","f":"x-nucleo-identidade: id2_VAZOU"}"#;
    let r_multi = redigir_conteudo_f20(linha_multi, &[]);
    assert!(!r_multi.texto_redigido.contains("seg1"));
    assert!(!r_multi.texto_redigido.contains("seg2_VAZOU"));
    assert!(!r_multi.texto_redigido.contains("s2=VAZOU"));
    assert!(!r_multi.texto_redigido.contains("id2_VAZOU"));
    assert!(detectar_vazamentos_passagem2(&r_multi.texto_redigido, &[]).is_empty());

    // Passagem 2 detecta se o 2º header na mesma linha sobreviveu após o 1º já estar redigido!
    let vazou_segundo = r#"{"a":"Authorization: [SEGREDO_REDIGIDO:AUTH_HEADER]","b":"Authorization: Bearer seg2_VAZOU"}"#;
    assert!(!detectar_vazamentos_passagem2(vazou_segundo, &[]).is_empty());
    let vazou_cookie2 = r#"{"a":"Cookie: [SEGREDO_REDIGIDO:COOKIE]","b":"Cookie: s2=VAZOU"}"#;
    assert!(!detectar_vazamentos_passagem2(vazou_cookie2, &[]).is_empty());

    // 2. Headers em formato JSON com aspas na chave + PGPASSWORD / PASSPHRASE / SSH_PASSPHRASE / MYSQL_PWD
    let kv_sensiveis = r#"{"authorization": "Bearer seg_json", "set-cookie": "sid=seg_cookie", "x-nucleo-identidade": "id_seg"} PGPASSWORD=pg_seg PASSPHRASE=p_seg SSH_PASSPHRASE=ssh_seg MYSQL_PWD=my_seg"#;
    let r_kv = redigir_conteudo_f20(kv_sensiveis, &[]);
    for v in [
        "seg_json",
        "seg_cookie",
        "id_seg",
        "pg_seg",
        "p_seg",
        "ssh_seg",
        "my_seg",
    ] {
        assert!(!r_kv.texto_redigido.contains(v), "não deveria vazar {v}");
    }
    assert!(detectar_vazamentos_passagem2(&r_kv.texto_redigido, &[]).is_empty());

    // 3. PEM truncado criptografado com linha em branco (`Proc-Type`/`DEK-Info\n\n<base64>`) não para em `\n\n`
    let pem_enc = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,1234\n\nMIIE_CORPO_BASE64_SECRETO_APOS_LINHA_BRANCA";
    let r_pem = redigir_conteudo_f20(pem_enc, &[]);
    assert!(
        !r_pem
            .texto_redigido
            .contains("MIIE_CORPO_BASE64_SECRETO_APOS_LINHA_BRANCA")
    );
    assert_eq!(r_pem.texto_redigido, "[SEGREDO_REDIGIDO:PEM]");

    // PEM truncado em JSON com aspa escapada interna (`\"`) só fecha na aspa JSON real
    let pem_json = r#"{"k":"-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nCORPO_\"INTERNO\"_SECRETO","depois":"ok"}"#;
    let r_pem_json = redigir_conteudo_f20(pem_json, &[]);
    assert!(!r_pem_json.texto_redigido.contains("CORPO_"));
    assert!(r_pem_json.texto_redigido.contains(r#""depois":"ok""#));

    // 4. Alinhamento de fronteira Passagem 1 x Passagem 2 (#6): `github_bu_sync` e `web_bb_cache` sem falso positivo
    let benigno = "servico=github_bu_sync cache=web_bb_cache modulo=custom_mst_ok";
    let r_ben = redigir_conteudo_f20(benigno, &[]);
    assert_eq!(r_ben.texto_redigido, benigno);
    assert!(detectar_vazamentos_passagem2(&r_ben.texto_redigido, &[]).is_empty());

    // 5. IPs com :porta, precedidos por `:` e IPv4-mapped (#6)
    let ips = "a=203.0.113.42:8080 b=host:203.0.113.99 c=::ffff:192.168.1.50";
    let r_ips = redigir_conteudo_f20(ips, &[]);
    assert!(r_ips.texto_redigido.contains("203.0.113.0/24:8080"));
    assert!(r_ips.texto_redigido.contains("host:203.0.113.0/24"));
    assert!(r_ips.texto_redigido.contains("::ffff:192.168.1.0/120"));
    assert!(!r_ips.texto_redigido.contains("203.0.113.42"));
    assert!(!r_ips.texto_redigido.contains("203.0.113.99"));
    assert!(!r_ips.texto_redigido.contains("192.168.1.50"));

    // 6. Novos prefixos de provedores (#6): gho_/ghu_/ghs_/ghr_/AIza/xoxb-..xoxs-
    let prov = "gho_12345678901234567890 ghu_12345678901234567890 ghs_12345678901234567890 \
                ghr_12345678901234567890 AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz xoxb-123456789012-abcdef \
                xoxp-123456789012-abcdef xoxa-123456789012-abcdef xoxr-123456789012-abcdef xoxs-123456789012-abcdef";
    let r_prov = redigir_conteudo_f20(prov, &[]);
    assert_eq!(r_prov.total_redacoes, 10);
    assert!(detectar_vazamentos_passagem2(&r_prov.texto_redigido, &[]).is_empty());
    assert!(!detectar_vazamentos_passagem2("vazou gho_12345678901234567890", &[]).is_empty());
    assert!(
        !detectar_vazamentos_passagem2("vazou AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz", &[]).is_empty()
    );
    assert!(!detectar_vazamentos_passagem2("vazou xoxb-123456789012-abcdef", &[]).is_empty());

    Ok(())
}

// =============================================================================
// 12. Regressão R2 — Achado #3 (PKZIP smuggling, EOCD, ZIP64, Kraft < 0, CPU-DoS, lixo DEFLATE)
// =============================================================================

#[test]
fn r2_achado_3_pkzip_smuggling_eocd_zip64_kraft_e_deflate() -> Result<(), Box<dyn std::error::Error>>
{
    let zip_ok = criar_zip(&[
        EntradaZip {
            nome: "a.txt",
            dados: b"conteudo A repetido repetido repetido repetido repetido",
            mtime_ms: None,
        },
        EntradaZip {
            nome: "b.txt",
            dados: b"conteudo B",
            mtime_ms: None,
        },
    ])?;
    assert_eq!(ler_zip_seguro(&zip_ok, 1024 * 1024)?.len(), 2);

    // 1. ZIP smuggling: altera nome no Local File Header (`a.txt` -> `x.txt`) mantendo Central Directory
    let mut zip_smuggle = zip_ok.clone();
    zip_smuggle[30] = b'x';
    assert!(ler_zip_seguro(&zip_smuggle, 1024 * 1024).is_err());

    // 2. Lixo anexado após EOCD / EOCD falso no comentário
    let mut zip_lixo = zip_ok.clone();
    zip_lixo.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip_lixo.extend_from_slice(&[0u8; 20]);
    assert!(ler_zip_seguro(&zip_lixo, 1024 * 1024).is_err());

    // 3. Sentinela ZIP64 no EOCD (`entries_total = 0xFFFF`) ou `disk_num != 0`
    let eocd_pos = zip_ok.len() - 22;
    let mut zip_multidisk = zip_ok.clone();
    zip_multidisk[eocd_pos + 4] = 1;
    assert!(ler_zip_seguro(&zip_multidisk, 1024 * 1024).is_err());

    let mut zip_64 = zip_ok.clone();
    zip_64[eocd_pos + 8] = 0xFF;
    zip_64[eocd_pos + 9] = 0xFF;
    zip_64[eocd_pos + 10] = 0xFF;
    zip_64[eocd_pos + 11] = 0xFF;
    assert!(ler_zip_seguro(&zip_64, 1024 * 1024).is_err());

    // 4. Flag criptografia (`0x0001`) e data descriptor (`0x0008`) no Central + Local Header
    let cd_off = u32::from_le_bytes([
        zip_ok[eocd_pos + 16],
        zip_ok[eocd_pos + 17],
        zip_ok[eocd_pos + 18],
        zip_ok[eocd_pos + 19],
    ]) as usize;
    for flag in [0x0001u8, 0x0008u8] {
        let mut z = zip_ok.clone();
        z[6] |= flag;
        z[cd_off + 8] |= flag;
        assert!(ler_zip_seguro(&z, 1024 * 1024).is_err());
    }

    // 5. Faixas de dados sobrepostas: faz a 2ª entrada do CD apontar para o `local_off = 0` da 1ª
    let mut zip_overlap = zip_ok.clone();
    let cd2_off = cd_off + 46 + 5; // "a.txt" tem 5 bytes
    zip_overlap[cd2_off + 42..cd2_off + 46].copy_from_slice(&0u32.to_le_bytes());
    assert!(ler_zip_seguro(&zip_overlap, 1024 * 1024).is_err());

    // 6. DEFLATE: bytes residuais após bloco final `bfinal=1, btype=01, sym=256` (`[0x03, 0x00]`)
    assert_eq!(
        descomprimir_deflate_cru(&[0x03, 0x00], 1024)?,
        Vec::<u8>::new()
    );
    assert!(descomprimir_deflate_cru(&[0x03, 0x00, 0xFF], 1024).is_err());

    // 7. DEFLATE: árvore Huffman dinâmica super-inscrita (Kraft < 0: 3 símbolos de comprimento 1 no code-length alphabet!)
    // bfinal=1 (1), btype=10 (2), hlit=0 (5), hdist=0 (5), hclen=0 -> 4 símbolos (4),
    // code-lens de 3 bits: 1, 1, 1, 0 -> 3 códigos de tamanho 1 => Kraft left = 2 - 3 = -1 < 0!
    // Bits LSB-first:
    // b0: bfinal=1 (bit0), btype=0b10 (bits1..2 => 10 -> 0b100 | 1 = 0x05), hlit=0 (bits3..7) => 0x05
    // b1: hdist=0 (bits0..4), hclen=0 (bits5..7 -> 3 bits) => 0x00
    // b2: hclen bit3=0 (bit0), cl[0]=1 (bits1..3 = 001), cl[1]=1 (bits4..6 = 001), cl[2] bit0=1 (bit7) => 0b1_001_001_0 = 0x92
    // b3: cl[2] bits1..2=00 (bits0..1), cl[3]=0 (bits2..4 = 000), resto 0 => 0x00
    let kraft_invalido = [0x05u8, 0x00, 0x92, 0x00, 0x00];
    assert!(descomprimir_deflate_cru(&kraft_invalido, 1024).is_err());

    // 8. DEFLATE CPU-DoS: > 65_536 blocos vazios `btype=01` (`bfinal=0, btype=01, sym=256` = 10 bits: 0,1,0,0,0,0,0,0,0,0)
    // Empacotamos 66_000 blocos vazios (66_000 * 10 bits = 82_500 bytes) + bloco final
    let mut dos_bits: Vec<u8> = Vec::with_capacity(83_000);
    let mut acc: u32 = 0;
    let mut nbits: u8 = 0;
    let mut push_bits = |val: u32, count: u8, out: &mut Vec<u8>| {
        acc |= val << nbits;
        nbits += count;
        while nbits >= 8 {
            out.push((acc & 0xff) as u8);
            acc >>= 8;
            nbits -= 8;
        }
    };
    for _ in 0..66_000 {
        push_bits(0b010, 3, &mut dos_bits); // bfinal=0, btype=01
        push_bits(0, 7, &mut dos_bits); // sym=256 (0000000)
    }
    push_bits(0b011, 3, &mut dos_bits); // bfinal=1, btype=01
    push_bits(0, 7, &mut dos_bits);
    if nbits > 0 {
        dos_bits.push((acc & 0xff) as u8);
    }
    assert!(descomprimir_deflate_cru(&dos_bits, 1024).is_err());

    Ok(())
}

// =============================================================================
// 13. Regressão R2 — Achado #4 (CA interna caminho offline: .., //, relativo em Git e symlink)
// =============================================================================

#[test]
fn r2_achado_4_ca_interna_caminho_offline_traversal_relativo_e_symlink()
-> Result<(), Box<dyn std::error::Error>> {
    for proibido in [
        "/tmp/../srv/exemplo/ca.key",
        "//srv/exemplo/ca.key",
        "/./var/lib/orquestrador/ca.key",
        "/etc/orquestrador/ca.key",
        "ca.key", // relativo dentro do worktree Git atual -> deve recusar!
    ] {
        let r = validar_caminho_chave_privada_offline(Path::new(proibido));
        assert!(r.is_err(), "deveria recusar caminho {proibido}");
    }

    #[cfg(unix)]
    {
        let dir = TempDir::new()?;
        let segredos = dir.path().join(".secrets");
        fs::create_dir(&segredos)?;
        let link_usb = dir.path().join("usb");
        std::os::unix::fs::symlink(&segredos, &link_usb)?;
        assert!(validar_caminho_chave_privada_offline(&link_usb.join("ca.key")).is_err());
    }

    Ok(())
}

// =============================================================================
// 14. Regressão R2 — Achados #5, #13, #14 e #16 (CLIs: %xx, porta != 443, SUID, ancestral symlink,
//     cache teto 256, NodeLts .tar.gz, B-1 char(0) no SQLite)
// =============================================================================

#[tokio::test]
async fn r2_achado_5_13_14_16_clis_percent_porta_suid_ancestral_cache_e_b1_nul()
-> Result<(), Box<dyn std::error::Error>> {
    let ip_pub = [IpAddr::V4(Ipv4Addr::new(142, 250, 79, 78))];

    // #5: percent-encoding e porta != 443 rejeitados
    for url_ruim in [
        "https://github.com/org/repo/%2e%2e/evil.tgz",
        "https://github.com/org/repo/pkg%00.tgz",
        "https://github.com/org/repo/pkg%20.tgz",
        "https://github.com/org/repo/pkg%2f.tgz",
        "https://github.com:8443/org/repo/pkg.tgz",
    ] {
        assert!(
            validar_origem_url(url_ruim, &ip_pub).is_err(),
            "deveria recusar {url_ruim}"
        );
    }

    // #14: NodeLts alinhado com `.tar.gz`
    let cat = catalogo_pinado_oficial();
    let node_lts = cat
        .iter()
        .find(|e| e.cli_id == CliId::NodeLts)
        .ok_or("NodeLts ausente")?;
    assert!(node_lts.origem_url.ends_with(".tar.gz"));

    // #5: GuardaSpawnCli rejeita ancestral symlink e bit SUID (`0o4555` mesmo sem escrita!)
    #[cfg(unix)]
    {
        let dir = TempDir::new()?;
        let sub_real = dir.path().join("real");
        fs::create_dir(&sub_real)?;
        let bin_ok = sub_real.join("cli");
        let bytes = b"#!/bin/sh\necho ok\n";
        let hash = sha256_hex(bytes);
        fs::write(&bin_ok, bytes)?;
        fs::set_permissions(&bin_ok, fs::Permissions::from_mode(0o555))?;

        let sub_sym = dir.path().join("ancestral_sym");
        std::os::unix::fs::symlink(&sub_real, &sub_sym)?;
        let guarda = GuardaSpawnCli::nova();
        assert!(
            guarda
                .verificar_antes_de_executar(&sub_sym.join("cli"), &hash, false)
                .is_err()
        );

        let bin_suid = sub_real.join("cli_suid");
        fs::write(&bin_suid, bytes)?;
        fs::set_permissions(&bin_suid, fs::Permissions::from_mode(0o4555))?;
        assert!(
            guarda
                .verificar_antes_de_executar(&bin_suid, &hash, false)
                .is_err()
        );
    }

    // #16: teto de cache <= 256 entradas funciona sem erro ao verificar > 256 arquivos
    {
        let dir = TempDir::new()?;
        let guarda = GuardaSpawnCli::nova();
        for idx in 0..(MAX_ENTRADAS_CACHE_SPAWN_CLI + 5) {
            let p = dir.path().join(format!("bin_{idx}"));
            let body = format!("bin-{idx}");
            let h = sha256_hex(body.as_bytes());
            fs::write(&p, body.as_bytes())?;
            #[cfg(unix)]
            fs::set_permissions(&p, fs::Permissions::from_mode(0o555))?;
            let r = guarda.verificar_antes_de_executar(&p, &h, false)?;
            assert!(!r.veio_do_cache);
        }
    }

    // #5 (registrar_cli_instalada valida B-1/allowlist) e #13 (SQLite CHECK bloqueia char(0))
    let amb = criar_ambiente_p11().await?;
    let repo_clis = RepositorioClis::novo(amb.nucleo());
    let err_host = repo_clis
        .registrar_cli_instalada(&RegistroCliInstalada {
            id: "cli_host_fora_01".to_owned(),
            cli_id: CliId::Antigravity,
            no_id: None,
            alvo_plataforma: "linux-x86_64".to_owned(),
            versao_exata: ANTIGRAVITY_VERSAO_HOMOLOGADA.to_owned(),
            origem_url: "https://evil.exemplo.com/antigravity/bin".to_owned(),
            sha256_artefato: ANTIGRAVITY_SHA256_LINUX_X86_64.to_owned(),
            sha256_binario_final: ANTIGRAVITY_SHA256_LINUX_X86_64.to_owned(),
            caminho_rel: "antigravity/1.5.17/antigravity".to_owned(),
            ativa: false,
            instalada_por: "admin_leo".to_owned(),
            desafio_n3_id: None,
            desafio_n3_hash: HASH_N3_ADMIN.to_owned(),
            agora_s: AGORA_BASE,
        })
        .await;
    assert!(err_host.is_err());

    let res_nul = sqlx::query(
        "INSERT INTO clis_instaladas (
            id, cli_id, alvo_plataforma, versao_exata, origem_url,
            sha256_artefato, sha256_binario_final, caminho_rel,
            autoupdate_desligado, somente_leitura_ok, ativa, estado,
            instalada_por, desafio_n3_hash, instalada_em, verificada_em
         ) VALUES (
            'cli_nul_b1_00001', 'antigravity', 'linux-x86_64', '1.5.17',
            'https://dl.google.com/cli/' || char(0) || 'bin',
            ?1, ?1, 'antigravity/1.5.17/antigravity',
            1, 1, 0, 'instalada',
            'admin_leo', ?2, ?3, ?3
         )",
    )
    .bind(ANTIGRAVITY_SHA256_LINUX_X86_64)
    .bind(HASH_N3_ADMIN)
    .bind(AGORA_BASE)
    .execute(&amb.nucleo())
    .await;
    assert!(res_nul.is_err());

    Ok(())
}

// =============================================================================
// 15. Regressão R2 — Achados #7 e #16 (falha catastrófica de rollback libera lock + quarentena + aviso)
// =============================================================================

struct SistemaFalhaRollback {
    avisos: AtomicUsize,
}

impl SistemaTroca for SistemaFalhaRollback {
    fn criar_snapshot_pre_atualizacao(&self, _: &str, _: &str) -> Result<String, Recusa> {
        Ok("bkp_catastrofico_01".to_owned())
    }
    fn trocar_ponteiro_atomico_e_reiniciar(&self, _: &str) -> Result<(), Recusa> {
        Ok(())
    }
    fn restaurar_snapshot_e_diario_a5(&self, _: &str) -> Result<(), Recusa> {
        Err(Recusa::erro_interno("disco cheio ao restaurar snapshot"))
    }
    fn emitir_aviso_critico(&self, _: &str, _: &str) {
        self.avisos.fetch_add(1, Ordering::SeqCst);
    }
}

struct SondaVoltaDegradada {
    versao_alvo: String,
    versao_seq_alvo: i64,
    versao_origem: String,
    versao_seq_origem: i64,
}

impl SondaSaude for SondaVoltaDegradada {
    fn sondar(&self, _: usize, versao_esperada: &str) -> RespostaSondaSaude {
        if versao_esperada == self.versao_origem {
            // Responde 200 mas `motor_canal_ok = false` -> DEVE falhar validação de `sonda_volta` (#7)!
            return RespostaSondaSaude {
                decorrido_ms: 1000,
                processo_ativo: true,
                pid: Some(1001),
                http_status: Some(200),
                ok: true,
                versao: self.versao_origem.clone(),
                versao_seq: self.versao_seq_origem,
                sqlite_ok: true,
                motor_canal_ok: false,
                erro_sanitizado: String::new(),
                em_s: AGORA_BASE + 35,
            };
        }
        RespostaSondaSaude {
            decorrido_ms: 30_000,
            processo_ativo: true,
            pid: Some(2002),
            http_status: Some(500),
            ok: false,
            versao: self.versao_alvo.clone(),
            versao_seq: self.versao_seq_alvo,
            sqlite_ok: true,
            motor_canal_ok: false,
            erro_sanitizado: "500".to_owned(),
            em_s: AGORA_BASE + 30,
        }
    }
}

#[tokio::test]
async fn r2_achado_7_e_16_falha_catastrofica_rollback_libera_lock_e_quarentena()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.1",
        10401,
        AGORA_BASE,
    )
    .await?;

    // Caso A: falha em `restaurar_snapshot_e_diario_a5` -> fecha histórico como `falhou`, quarentena e avisa
    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_catastrofe_00001".to_owned(),
        modo: ModoHistoricoAtualizacao::Atualizar,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.2".to_owned(),
        versao_seq_alvo: 10402,
        manifesto_sha256: HASH_N3_ADMIN.to_owned(),
        minisign_key_id: KEY_PRIMARIA.to_owned(),
        artefato_sha256: HASH_N3_ADMIN.to_owned(),
        backup_pre_id: None,
        ajudante_operacao_id: None,
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE,
    })
    .await?;

    let sis_falha = SistemaFalhaRollback {
        avisos: AtomicUsize::new(0),
    };
    let sonda_sq = SondaSaudeMock {
        cenario: CenarioSonda::FalhaSqlite,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.2".to_owned(),
        versao_seq_alvo: 10402,
    };
    assert!(
        executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_catastrofe_00001".to_owned(),
                versao_origem: "1.4.1".to_owned(),
                versao_seq_origem: 10401,
                versao_alvo: "1.4.2".to_owned(),
                versao_seq_alvo: 10402,
                proxima_versao_anterior_em_disco: None,
                ator: "admin_leo".to_owned(),
                agora_s: AGORA_BASE + 10,
            },
            &sis_falha,
            &sonda_sq,
        )
        .await
        .is_err()
    );
    assert_eq!(sis_falha.avisos.load(Ordering::SeqCst), 1);
    assert!(repo.versao_em_quarentena("1.4.2").await?);
    assert_eq!(
        repo.obter_estado_atualizacao().await?.estado_ciclo,
        "erro_quarentena"
    );

    // Histórico foi fechado (`falhou`), logo `idx_atu_hist_unica_ativa` está LIVRE para nova tentativa (Caso B: sonda_volta sem motor_canal_ok)!
    repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
        id: "atu_catastrofe_00002".to_owned(),
        modo: ModoHistoricoAtualizacao::Atualizar,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
        versao_alvo: "1.4.3".to_owned(),
        versao_seq_alvo: 10403,
        manifesto_sha256: HASH_N3_ADMIN.to_owned(),
        minisign_key_id: KEY_PRIMARIA.to_owned(),
        artefato_sha256: HASH_N3_ADMIN.to_owned(),
        backup_pre_id: None,
        ajudante_operacao_id: None,
        solicitante_pessoa: Some("admin_leo".to_owned()),
        desafio_n3_id: None,
        desafio_n3_hash: Some(HASH_N3_ADMIN.to_owned()),
        iniciada_em: AGORA_BASE + 20,
    })
    .await?;

    let sis_ok = SistemaTrocaMock::novo("1.4.1");
    let sonda_deg = SondaVoltaDegradada {
        versao_alvo: "1.4.3".to_owned(),
        versao_seq_alvo: 10403,
        versao_origem: "1.4.1".to_owned(),
        versao_seq_origem: 10401,
    };
    assert!(
        executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_catastrofe_00002".to_owned(),
                versao_origem: "1.4.1".to_owned(),
                versao_seq_origem: 10401,
                versao_alvo: "1.4.3".to_owned(),
                versao_seq_alvo: 10403,
                proxima_versao_anterior_em_disco: None,
                ator: "admin_leo".to_owned(),
                agora_s: AGORA_BASE + 50,
            },
            &sis_ok,
            &sonda_deg,
        )
        .await
        .is_err()
    );
    assert_eq!(sis_ok.avisos_emitidos.load(Ordering::SeqCst), 1);
    assert!(repo.versao_em_quarentena("1.4.3").await?);
    let est_h2: String = sqlx::query("SELECT estado FROM atualizacao_historico WHERE id = ?1")
        .bind("atu_catastrofe_00002")
        .fetch_one(&amb.nucleo())
        .await?
        .try_get("estado")?;
    assert_eq!(est_h2, "falhou");

    Ok(())
}

// =============================================================================
// 16. Regressão R2 — Achados #8 e #12 (Host :porta arbitrária, eTLD+1 irmão com publicado, fronteira 180 s)
// =============================================================================

#[tokio::test]
async fn r2_achado_8_e_12_receitas_endereco_host_etld1_irmao_e_fronteira_180s()
-> Result<(), Box<dyn std::error::Error>> {
    let psl = ResolvedorPslPadrao;

    // #8: eTLD+1 irmão (`blog.empresa.com.br` publicado bloqueia `painel.empresa.com.br`)
    let err_irmao = validar_tripla_dominios_psl(
        "painel.empresa.com.br",
        "apps.outra-b.com.br",
        "pub.outra-c.org.br",
        &["blog.empresa.com.br".to_owned()],
        &psl,
    );
    assert!(err_irmao.is_err());
    if let Err(r) = err_irmao {
        assert_eq!(r.status, 409);
    }

    // #8: Host com porta arbitrária ou lixo após `:` recusado; `:443` aceito
    let tok = "tok_valido_r2_256bits";
    let tok_hash = sha256_hex(tok.as_bytes());
    assert!(
        validar_confirmacao_troca_endereco(
            "portal.novo-a.com.br",
            "portal.novo-a.com.br:9999",
            "https://portal.novo-a.com.br",
            tok,
            &tok_hash,
            AGORA_BASE + 180,
            AGORA_BASE + 10,
        )
        .is_err()
    );
    assert!(
        validar_confirmacao_troca_endereco(
            "portal.novo-a.com.br",
            "portal.novo-a.com.br:lixo@evil",
            "https://portal.novo-a.com.br",
            tok,
            &tok_hash,
            AGORA_BASE + 180,
            AGORA_BASE + 10,
        )
        .is_err()
    );
    assert!(
        validar_confirmacao_troca_endereco(
            "portal.novo-a.com.br",
            "portal.novo-a.com.br:443",
            "https://portal.novo-a.com.br",
            tok,
            &tok_hash,
            AGORA_BASE + 180,
            AGORA_BASE + 180, // fronteira exata `agora == confirma_ate` válida (`#12`)
        )
        .is_ok()
    );

    // #12: reconciliar_trocas_expiradas(confirma_ate) não reverte na fronteira exata; confirma normalmente
    let amb = criar_ambiente_p11().await?;
    let repo_re = RepositorioReceitasEndereco::novo(amb.nucleo());
    let confirma_ate = AGORA_BASE + 180;
    repo_re
        .iniciar_troca_endereco(
            &NovaTrocaEndereco {
                id: "troca_fronteira_180_01".to_owned(),
                anterior_portal: "antigo.alfa.com.br".to_owned(),
                anterior_apps: "apps.beta.com.br".to_owned(),
                anterior_publicados: "pub.gama.com.br".to_owned(),
                novo_portal: "portal.novo-a.com.br".to_owned(),
                novo_apps: "apps.novo-b.com.br".to_owned(),
                novo_publicados: "pub.novo-c.org.br".to_owned(),
                token_confirmacao_hash: tok_hash,
                solicitante_pessoa: "admin_leo".to_owned(),
                desafio_n3_id: None,
                desafio_n3_hash: HASH_N3_ADMIN.to_owned(),
                iniciada_em: AGORA_BASE,
                confirma_ate,
            },
            &psl,
        )
        .await?;
    assert_eq!(repo_re.reconciliar_trocas_expiradas(confirma_ate).await?, 0);
    repo_re
        .confirmar_troca_endereco(
            "troca_fronteira_180_01",
            "portal.novo-a.com.br:443",
            "https://portal.novo-a.com.br",
            tok,
            confirma_ate,
        )
        .await?;

    Ok(())
}

// =============================================================================
// 17. Regressão R2 — Achados #9, #10 e #11 (min_versao_upgrade, notas M-73, delta_*, alvo duplicado,
//     binario_principal_bytes == 0, rows_affected == 1, feed_url e TrustedComment estrito)
// =============================================================================

#[tokio::test]
async fn r2_achado_9_10_11_manifesto_antidowngrade_semver_delta_tc_e_rows_affected()
-> Result<(), Box<dyn std::error::Error>> {
    // #11: TrustedComment estrito (`split(' ')`, sem TAB/espaço duplo/+1/001)
    let tc_base = format!(
        "produto=orquestrador-nucleo versao=1.4.2 versao_seq=10402 canal=estavel sha256={HASH_N3_ADMIN}"
    );
    assert!(TrustedCommentCanonica::parsear(&tc_base).is_ok());
    assert!(TrustedCommentCanonica::parsear(&tc_base.replace(' ', "\t")).is_err());
    assert!(TrustedCommentCanonica::parsear(&tc_base.replace("versao=", " versao=")).is_err());
    assert!(TrustedCommentCanonica::parsear(&tc_base.replace("10402", "+10402")).is_err());
    assert!(TrustedCommentCanonica::parsear(&tc_base.replace("10402", "010402")).is_err());

    // #11: `:` em url_rel e query/fragmento em feed_url rejeitados
    assert!(validar_url_rel("releases/1.4.2/foo:bar.tar.zst").is_err());
    let ip_real = [IpAddr::V4(Ipv4Addr::new(142, 250, 79, 78))];
    assert!(
        validar_feed_url_e_url_rel(
            "https://releases.orquestrador.exemplo.com?a=1",
            "releases/1.4.2/pkg.tar.zst",
            &ip_real
        )
        .is_err()
    );
    assert!(
        validar_feed_url_e_url_rel(
            "https://releases.orquestrador.exemplo.com#frag",
            "releases/1.4.2/pkg.tar.zst",
            &ip_real
        )
        .is_err()
    );

    // #9: alvo duplicado, papeis_incluidos vazio/inválido, delta_* malformado e binario_principal_bytes == 0
    let mut m_dup =
        construir_manifesto_teste("1.4.2", 10402, CanalAtualizacao::Estavel, b"abc", vec![]);
    m_dup.artefatos[1].alvo = AlvoRelease::LinuxX86_64Base;
    assert!(parsear_manifesto_estrito(&serde_json::to_vec(&m_dup)?).is_err());

    let mut m_pap =
        construir_manifesto_teste("1.4.2", 10402, CanalAtualizacao::Estavel, b"abc", vec![]);
    m_pap.artefatos[0].papeis_incluidos = vec![];
    assert!(parsear_manifesto_estrito(&serde_json::to_vec(&m_pap)?).is_err());

    let mut m_delta =
        construir_manifesto_teste("1.4.2", 10402, CanalAtualizacao::Estavel, b"abc", vec![]);
    m_delta.artefatos[0].delta_de_versao = Some("1.4.1".to_owned());
    m_delta.artefatos[0].delta_arquivo = Some("../evil.nupkg".to_owned());
    m_delta.artefatos[0].delta_sha256 = Some(HASH_N3_ADMIN.to_owned());
    m_delta.artefatos[0].delta_tamanho_bytes = Some(1024);
    assert!(parsear_manifesto_estrito(&serde_json::to_vec(&m_delta)?).is_err());

    let mut m_zero =
        construir_manifesto_teste("1.4.2", 10402, CanalAtualizacao::Estavel, b"abc", vec![]);
    m_zero.artefatos[0].binario_principal_bytes = 0;
    assert!(selecionar_artefato_compativel(&m_zero, &host_linux_padrao()).is_err());

    // #10: inicializar_estado_atualizacao rejeita feed_url inválido (`http://` ou query)
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    assert!(
        repo.inicializar_estado_atualizacao(
            CanalAtualizacao::Estavel,
            "http://inseguro.exemplo.com",
            "1.4.0",
            10400,
            AGORA_BASE,
        )
        .await
        .is_err()
    );
    repo.inicializar_estado_atualizacao(
        CanalAtualizacao::Estavel,
        "https://releases.orquestrador.exemplo.com",
        "1.4.0",
        10400,
        AGORA_BASE,
    )
    .await?;

    // #9: min_versao_upgrade > versao_atual (1.5.0 > 1.4.0) recusado com 422
    let chaves = chaves_pinadas_teste()?;
    let verif = VerificadorMinisignMock;
    let host = host_linux_padrao();
    let mut m_min =
        construir_manifesto_teste("2.0.0", 20000, CanalAtualizacao::Estavel, b"bin", vec![]);
    m_min.min_versao_upgrade = "1.5.0".to_owned();
    let m_min_b = serde_json::to_vec(&m_min)?;
    let sig_min = VerificadorMinisignMock::assinar(
        KEY_PRIMARIA,
        &m_min_b,
        &TrustedCommentCanonica::de_manifesto(&m_min, &m_min_b).formatar(),
    );
    let err_min = repo
        .validar_manifesto_com_banco(&m_min_b, &sig_min, &chaves, &verif, &host, AGORA_BASE)
        .await;
    assert!(err_min.is_err());
    if let Err(r) = err_min {
        assert_eq!(r.status, 422);
        assert!(r.mensagem.contains("min_versao_upgrade"));
    }

    // #9: notas_resumo com caractere M-73 (U+202E) gravado sanitizado em changelog_disponivel_sanitizado
    let mut m_notas =
        construir_manifesto_teste("1.4.1", 10401, CanalAtualizacao::Estavel, b"bin", vec![]);
    m_notas.notas_resumo = "Nota\u{202E}limpa".to_owned();
    let m_notas_b = serde_json::to_vec(&m_notas)?;
    let sig_notas = VerificadorMinisignMock::assinar(
        KEY_PRIMARIA,
        &m_notas_b,
        &TrustedCommentCanonica::de_manifesto(&m_notas, &m_notas_b).formatar(),
    );
    repo.validar_manifesto_com_banco(&m_notas_b, &sig_notas, &chaves, &verif, &host, AGORA_BASE)
        .await?;
    let changelog: String =
        sqlx::query("SELECT changelog_disponivel_sanitizado FROM atualizacao_estado WHERE id = 1")
            .fetch_one(&amb.nucleo())
            .await?
            .try_get("changelog_disponivel_sanitizado")?;
    assert_eq!(changelog, "Notalimpa");

    // #10: promover/recuar com atualizacao_id inexistente retorna 404 e faz ROLLBACK (estado permanece 1.4.0!)
    let err_p = repo
        .promover_estado_concluido_atomico(
            "id_inexistente_00001",
            "1.4.1",
            10401,
            3,
            1200,
            AGORA_BASE + 5,
        )
        .await;
    assert!(err_p.is_err());
    if let Err(r) = err_p {
        assert_eq!(r.status, 404);
    }
    assert_eq!(repo.obter_estado_atualizacao().await?.versao_atual, "1.4.0");

    let err_r = repo
        .aplicar_recuo_estado_atomico(
            "id_inexistente_00002",
            "1.4.0",
            10400,
            None,
            None,
            EstadoHistoricoAtualizacao::RevertidaAuto,
            Some(1000),
            "err",
            AGORA_BASE + 10,
        )
        .await;
    assert!(err_r.is_err());
    if let Err(r) = err_r {
        assert_eq!(r.status, 404);
    }

    Ok(())
}

// =============================================================================
// 18. Regressão R3 — Achados R2-A, R2-B, R2-C e R2-D (escape `\"` em KV, fronteira `-` P1/P2,
//     idempotência de IPs ::ffff:/120 e IPv6 /48, gap CD->EOCD no ZIP e dot-segments brutos B-1)
// =============================================================================

#[test]
fn r3_achado_r2a_kv_aspa_escapada_p1_e_p2() -> Result<(), Box<dyn std::error::Error>> {
    // R2-A: aspas escapadas `\"` dentro de valor JSON sensível não interrompem a redação P1 nem corrompem o JSON
    let json_cookie = r#"{"set-cookie": "sid=\"COOKIE_SECRETO_999\"; HttpOnly"}"#;
    let r_cookie = redigir_conteudo_f20(json_cookie, &[]);
    assert!(!r_cookie.texto_redigido.contains("COOKIE_SECRETO_999"));
    assert!(!r_cookie.texto_redigido.contains("HttpOnly"));
    assert!(detectar_vazamentos_passagem2(&r_cookie.texto_redigido, &[]).is_empty());
    let parsed_cookie: serde_json::Value = serde_json::from_str(&r_cookie.texto_redigido)?;
    assert_eq!(
        parsed_cookie
            .get("set-cookie")
            .and_then(serde_json::Value::as_str),
        Some("[SEGREDO_REDIGIDO:KV]")
    );

    let json_pwd = r#"{"password": "abc\"SENHA_BANCO_999"}"#;
    let r_pwd = redigir_conteudo_f20(json_pwd, &[]);
    assert!(!r_pwd.texto_redigido.contains("SENHA_BANCO_999"));
    assert!(detectar_vazamentos_passagem2(&r_pwd.texto_redigido, &[]).is_empty());
    let parsed_pwd: serde_json::Value = serde_json::from_str(&r_pwd.texto_redigido)?;
    assert_eq!(
        parsed_pwd
            .get("password")
            .and_then(serde_json::Value::as_str),
        Some("[SEGREDO_REDIGIDO:KV]")
    );

    // Barra invertida escapada `\\` imediatamente antes da aspa de fechamento (número par de `\`) fecha corretamente
    let json_barra = r#"{"password": "segredo\\", "ok": true}"#;
    let r_barra = redigir_conteudo_f20(json_barra, &[]);
    assert!(!r_barra.texto_redigido.contains("segredo"));
    assert!(detectar_vazamentos_passagem2(&r_barra.texto_redigido, &[]).is_empty());
    let parsed_barra: serde_json::Value = serde_json::from_str(&r_barra.texto_redigido)?;
    assert_eq!(
        parsed_barra.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    // Aspas simples com escape `\'` em linha KV também redigem até o fechamento real
    let kv_simples = r"password='abc\'SENHA_SIMPLES_999' status=ok";
    let r_simples = redigir_conteudo_f20(kv_simples, &[]);
    assert!(!r_simples.texto_redigido.contains("SENHA_SIMPLES_999"));
    assert!(r_simples.texto_redigido.contains("status=ok"));
    assert!(detectar_vazamentos_passagem2(&r_simples.texto_redigido, &[]).is_empty());

    // Passagem 2 rejeita valor adulterado que apenas comece com `[SEGREDO_REDIGIDO:` seguido de resíduo vazado
    let contaminado_p2 =
        r#"{"set-cookie": "[SEGREDO_REDIGIDO:KV]\"COOKIE_SECRETO_999\"; HttpOnly"}"#;
    assert!(!detectar_vazamentos_passagem2(contaminado_p2, &[]).is_empty());
    let contaminado_pwd = r#"{"password": "[SEGREDO_REDIGIDO:KV]\"SENHA_BANCO_999"}"#;
    assert!(!detectar_vazamentos_passagem2(contaminado_pwd, &[]).is_empty());
    let contaminado_sem_aspa = "db_password=[SEGREDO_REDIGIDO:VIVO]_RESTO_SECRETO";
    assert!(!detectar_vazamentos_passagem2(contaminado_sem_aspa, &[]).is_empty());

    Ok(())
}

#[tokio::test]
async fn r3_achado_r2b_fronteira_hifen_p1_p2_e_exportacao_f20()
-> Result<(), Box<dyn std::error::Error>> {
    // R2-B: prefixos inequívocos precedidos por `-` são redigidos na P1 e aprovados na P2; `task-sk-...` intacto
    let texto = concat!(
        "token-ghp_12345678901234567890 ",
        "bot-xoxb-123456789012-abcdef ",
        "google-AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz ",
        "aws-AK\x49AIOSFODNN7EXAMPLE ",
        "stripe-sk_live_123456789012 ",
        "anthropic-sk-ant-api03-abcdefghijklmnopqrstuvwx ",
        "openai=sk-proj-12345678901234567890 ",
        "benigno1=task-sk-normal benigno2=task-sk-12345678901234567890"
    );
    let r = redigir_conteudo_f20(texto, &[]);
    assert_eq!(r.total_redacoes, 7);
    for vazado in [
        "ghp_12345678901234567890",
        "xoxb-123456789012-abcdef",
        "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz",
        "AK\x49AIOSFODNN7EXAMPLE",
        "sk_live_123456789012",
        "sk-ant-api03-abcdefghijklmnopqrstuvwx",
        "sk-proj-12345678901234567890",
    ] {
        assert!(!r.texto_redigido.contains(vazado), "vazou {vazado}");
    }
    assert!(r.texto_redigido.contains("benigno1=task-sk-normal"));
    assert!(
        r.texto_redigido
            .contains("benigno2=task-sk-12345678901234567890")
    );
    assert!(detectar_vazamentos_passagem2(&r.texto_redigido, &[]).is_empty());

    // Fluxo completo `exportar_diagnostico_f20` (P1 + ZIP + P2) sem 500 de falso desalinhamento
    let amb = criar_ambiente_p11().await?;
    let repo = amb.repo();
    let pasta_diag = TempDir::new()?;
    let entradas = EntradasDiagnosticoBruto {
        resumo_json: r#"{"set-cookie": "sid=\"COOKIE_SECRETO_999\"; HttpOnly", "password": "abc\"SENHA_BANCO_999"}"#
            .to_owned(),
        metricas_p4_json: r#"{"rss_mb":80}"#.to_owned(),
        atualizacoes_json: r#"{"versao_atual":"1.4.2"}"#.to_owned(),
        receitas_e_clis_json: r#"{"clis":8}"#.to_owned(),
        trocas_endereco_json: r#"{"ultimas":[]}"#.to_owned(),
        logs_servicos_txt: format!("{texto}\n"),
    };
    let export = exportar_diagnostico_f20(
        &repo,
        "diag_r3_r2ab_0000000000000000000001",
        "admin_leo",
        pasta_diag.path(),
        &entradas,
        &[],
        AGORA_BASE,
    )
    .await?;

    let zip_bytes = fs::read(&export.caminho_arquivo)?;
    let extraidos = ler_zip_seguro(&zip_bytes, MAX_DIAGNOSTICO_DESCOMPRIMIDO_BYTES)?;
    let logs = std::str::from_utf8(
        extraidos
            .get("logs_servicos.txt")
            .ok_or("logs_servicos.txt ausente")?,
    )?;
    assert!(logs.contains("benigno1=task-sk-normal"));
    assert!(!logs.contains("ghp_12345678901234567890"));
    assert!(!logs.contains("AK\x49AIOSFODNN7EXAMPLE"));
    let resumo = std::str::from_utf8(extraidos.get("resumo.json").ok_or("resumo.json ausente")?)?;
    assert!(!resumo.contains("COOKIE_SECRETO_999"));
    assert!(!resumo.contains("SENHA_BANCO_999"));
    let _: serde_json::Value = serde_json::from_str(resumo)?;

    Ok(())
}

#[test]
fn r3_achado_r2c_idempotencia_truncamento_ips() -> Result<(), Box<dyn std::error::Error>> {
    // R2-C: 2ª passada sobre saída de `redigir_conteudo_f20` é estritamente idempotente (0 alterações, sem `/24/120`)
    let ips = "a=::ffff:192.168.1.50 b=0:0:0:0:0:ffff:192.168.1.50 c=2001:db8:abcd::1 d=203.0.113.42:8080 e=host:203.0.113.99";
    let r1 = redigir_conteudo_f20(ips, &[]);
    assert_eq!(r1.total_redacoes, 5);
    assert!(r1.texto_redigido.contains("a=::ffff:192.168.1.0/120"));
    assert!(r1.texto_redigido.contains("b=::ffff:192.168.1.0/120"));
    assert!(r1.texto_redigido.contains("c=2001:db8:abcd::/48"));
    assert!(r1.texto_redigido.contains("d=203.0.113.0/24:8080"));
    assert!(r1.texto_redigido.contains("e=host:203.0.113.0/24"));
    assert!(!r1.texto_redigido.contains("/24/120"));

    let r2 = redigir_conteudo_f20(&r1.texto_redigido, &[]);
    assert_eq!(r2.texto_redigido, r1.texto_redigido);
    assert_eq!(r2.total_redacoes, 0);
    assert!(!r2.texto_redigido.contains("/24/120"));

    // Forma expandida já truncada `0:0:0:0:0:ffff:a.b.c.0/120` também é preservada intacta
    let ja_truncados = "x=0:0:0:0:0:ffff:192.168.1.0/120 y=::ffff:10.20.30.0/120 z=2001:db8:abcd::/48 w=203.0.113.0/24:8080";
    let r_ja = redigir_conteudo_f20(ja_truncados, &[]);
    assert_eq!(r_ja.texto_redigido, ja_truncados);
    assert_eq!(r_ja.total_redacoes, 0);

    Ok(())
}

#[test]
fn r3_achado_r2d_zip_gap_eocd_e_clis_dot_segments_brutos() -> Result<(), Box<dyn std::error::Error>>
{
    // R2-D (ZIP): gap entre `central_end` e EOCD (`central_end < eocd`) é rejeitado
    let zip_ok = criar_zip(&[EntradaZip {
        nome: "ok.txt",
        dados: b"conteudo",
        mtime_ms: None,
    }])?;
    assert_eq!(ler_zip_seguro(&zip_ok, 1024 * 1024)?.len(), 1);
    let eocd_pos = zip_ok.len() - 22;
    let mut zip_gap = Vec::with_capacity(zip_ok.len() + 8);
    zip_gap.extend_from_slice(&zip_ok[..eocd_pos]);
    zip_gap.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    zip_gap.extend_from_slice(&zip_ok[eocd_pos..]);
    let err_gap = ler_zip_seguro(&zip_gap, 1024 * 1024);
    assert!(err_gap.is_err());
    if let Err(r) = err_gap {
        assert!(r.mensagem.contains("não termina exatamente no EOCD"));
    }

    // R2-D (CLIs B-1): dot-segments brutos `.` e `..` rejeitados ANTES da normalização de `Url::parse`
    let ip_pub = [IpAddr::V4(Ipv4Addr::new(142, 250, 79, 78))];
    for url_ruim in [
        "https://nodejs.org/dist/../outro",
        "https://nodejs.org/./dist/node.tar.gz",
        "https://nodejs.org/dist/..",
        "https://nodejs.org/dist/.",
        "https://nodejs.org/",
        "https://nodejs.org",
    ] {
        assert!(
            validar_origem_url(url_ruim, &ip_pub).is_err(),
            "deveria recusar URL bruta {url_ruim}"
        );
    }
    assert!(
        validar_origem_url(
            "https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-x64.tar.gz",
            &ip_pub
        )
        .is_ok()
    );

    Ok(())
}

// =============================================================================
// 19. Regressão R4 — Achado R3-A (`GuardaSpawnCli` invalida cache em qualquer `Err`)
// =============================================================================

#[test]
fn r4_achado_r3a_spawn_guard_invalida_cache_em_qualquer_erro()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let bin_path = dir.path().join("cli-r3a");
    let conteudo_ok = b"#!/bin/sh\necho ok\n";
    let hash_ok = sha256_hex(conteudo_ok);
    fs::write(&bin_path, conteudo_ok)?;
    #[cfg(unix)]
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o555))?;

    let guarda = GuardaSpawnCli::nova();

    // 1. Popula cache e confirma cache hit
    let r1 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(!r1.veio_do_cache);
    let r2 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(r2.veio_do_cache);

    // 2. Erro de sha256 esperado inválido também limpa o cache
    assert!(
        guarda
            .verificar_antes_de_executar(&bin_path, "sha_invalido", false)
            .is_err()
    );
    let r_pos_sha_inv = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(!r_pos_sha_inv.veio_do_cache);
    let r_hit_novamente = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
    assert!(r_hit_novamente.veio_do_cache);

    #[cfg(unix)]
    {
        // 3. `chmod 0644` falha e DEVE invalidar o cache; voltar para `0555` com mesmo conteúdo/inode exige re-hash (`veio_do_cache == false`)
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644))?;
        let err_perm = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false);
        assert!(err_perm.is_err());
        if let Err(r) = err_perm {
            assert_eq!(r.status, 500);
            assert!(r.mensagem.contains("cli.integridade_violada"));
        }

        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o555))?;
        let r3 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
        assert!(
            !r3.veio_do_cache,
            "erro de permissão 0644 deve ter invalidado o cache deterministicamente"
        );
        let r4 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false)?;
        assert!(r4.veio_do_cache);

        // 4. `chmod 0644` + adulteração de 1 byte mantendo mesmo tamanho/inode + `chmod 0555` (mesmo tick coarse) -> Err(cli.integridade_violada)
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644))?;
        let err_perm2 = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false);
        assert!(err_perm2.is_err());

        fs::write(&bin_path, b"#!/bin/sh\necho Xk\n")?;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o555))?;
        let err_adulterado = guarda.verificar_antes_de_executar(&bin_path, &hash_ok, false);
        assert!(err_adulterado.is_err());
        if let Err(r) = err_adulterado {
            assert_eq!(r.status, 500);
            assert!(r.mensagem.contains("cli.integridade_violada"));
        }
    }

    Ok(())
}

/// Publicado na forma oficial do C4 (migração consolidada dos cadernos): área própria e as colunas
/// obrigatórias (`titulo`, `modo`, `area_id`, `origem_rel`, `config_hash_sha256`, `criado_por`,
/// `criado_em`, `atualizado_em`), com o domínio próprio pedido pelo teste.
async fn inserir_publicado_c4(
    pool: &SqlitePool,
    slug: &str,
    dominio: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) \
         VALUES ('pub', 'Publicados', 'pub', ?1, ?1) ON CONFLICT(id) DO NOTHING",
    )
    .bind(AGORA_BASE)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO publicados (slug, titulo, modo, area_id, origem_rel, dominio_proprio, estado, \
             config_hash_sha256, criado_por, criado_em, atualizado_em) \
         VALUES (?1, ?1, 'foto', 'pub', ?1, ?2, 'ativo', ?3, 'admin_leo', ?4, ?4)",
    )
    .bind(slug)
    .bind(dominio)
    .bind("0".repeat(64))
    .bind(AGORA_BASE)
    .execute(pool)
    .await?;
    Ok(())
}
