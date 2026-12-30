//! Testes unitários e de segurança adicionais em Rust (HKDF R13, rotação, R7 symlink/poda,
//! CRC-32 IEEE, política de dependências e caminhos de erro).

use std::fs;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use sqlx::Row;

use nucleo_fundacao::banco::{MAX_SNAPSHOTS_PRE_MIG, OpcoesBanco, abrir_banco};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::cron::{FusoCron, descrever_cron_pt, proxima_execucao_cron};
use nucleo_fundacao::deps::{POLITICA_DEPENDENCIAS, VERSAO_FUNDACAO};
use nucleo_fundacao::esquema::{
    DestinoBanco, INVENTARIO_TABELAS, SQL_NUCLEO_046, VERSAO_ESQUEMA_BUSCA, VERSAO_ESQUEMA_EVENTOS,
    VERSAO_ESQUEMA_NUCLEO, abrir_conjunto_bancos, conferir_integridade, migrar_legado_para_split,
    reconstruir_busca,
};
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, OpcoesBuscaHttp, ResolvedorDns,
    buscar_http_seguro_com, host_interno, ip_privado_ou_reservado, resolver_e_validar_url_com,
    validar_url_sintaxe,
};
use nucleo_fundacao::topicos::{
    TETO_NUCLEO, TETO_TOPICO, carregar_nucleo, carregar_topico, resolver_arquivo_topico,
};
use nucleo_fundacao::zip::{EntradaZip, crc32, criar_zip};

type Res = Result<(), Box<dyn std::error::Error>>;

#[test]
fn cofre_hkdf_isolamento_de_escopo_e_rotacao() -> Res {
    let k1 = "chave-mestra-versao-1-com-entropia-suficiente-0001";
    let k2 = "chave-mestra-versao-2-rotacionada-com-entropia-0002";

    let c1 = Cofre::com_rotacao((1, k1), &[])?;
    assert!(c1.pronto());
    assert_eq!(c1.versao_ativa(), Some(1));

    let escopo_ana = EscopoCofre::Pessoa("ana".into());
    let escopo_bia = EscopoCofre::Pessoa("bia".into());
    let escopo_time = EscopoCofre::Time("eng".into());

    let seg_ana = c1.cifrar_no_escopo(&escopo_ana, "tok_secreto_ana")?;
    let seg_ana_2 = c1.cifrar_no_escopo(&escopo_ana, "tok_secreto_ana")?;
    assert!(seg_ana.starts_with("v2:1:"));
    // Sal e IV aleatórios garantem ciphertexts distintos para o mesmo texto
    assert_ne!(seg_ana, seg_ana_2);

    // Abre no escopo certo e recusa qualquer outro escopo (AAD + HKDF info)
    assert_eq!(
        c1.abrir_no_escopo(&escopo_ana, &seg_ana).as_deref(),
        Some("tok_secreto_ana")
    );
    assert_eq!(c1.abrir_no_escopo(&escopo_bia, &seg_ana), None);
    assert_eq!(c1.abrir_no_escopo(&escopo_time, &seg_ana), None);
    assert_eq!(c1.abrir_no_escopo(&EscopoCofre::Global, &seg_ana), None);
    assert!(!c1.precisa_recifrar(&seg_ana));

    // Rotação para versão 2 mantendo versão 1 como anterior
    let c2 = Cofre::com_rotacao((2, k2), &[(1, k1)])?;
    assert_eq!(c2.versao_ativa(), Some(2));
    assert_eq!(
        c2.abrir_no_escopo(&escopo_ana, &seg_ana).as_deref(),
        Some("tok_secreto_ana")
    );
    assert!(c2.precisa_recifrar(&seg_ana));

    let recifrado = c2.cifrar_no_escopo(&escopo_ana, "tok_secreto_ana")?;
    assert!(recifrado.starts_with("v2:2:"));
    assert!(!c2.precisa_recifrar(&recifrado));
    assert_eq!(
        c2.abrir_no_escopo(&escopo_ana, &recifrado).as_deref(),
        Some("tok_secreto_ana")
    );
    // Cofre antigo (sem v2) não abre registro v2:2
    assert_eq!(c1.abrir_no_escopo(&escopo_ana, &recifrado), None);

    // Adulteração de versão no cabeçalho quebra o AAD
    let versao_adulterada = recifrado.replacen("v2:2:", "v2:1:", 1);
    assert_eq!(c2.abrir_no_escopo(&escopo_ana, &versao_adulterada), None);

    // Rejeita versão duplicada, versão 0 e chave curta
    assert!(Cofre::com_rotacao((0, k1), &[]).is_err());
    assert!(Cofre::com_rotacao((1, "curta"), &[]).is_err());
    assert!(Cofre::com_rotacao((2, k2), &[(2, k1)]).is_err());
    assert!(Cofre::com_rotacao((2, k2), &[(1, "curta")]).is_err());

    // Debug mascarado não vaza material da chave mestra
    let dbg_str = format!("{c2:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains(k1));
    assert!(!dbg_str.contains(k2));

    // Não-colisão de EscopoCofre::Personalizado contra variantes fixos e com ':' embutido
    let pers_pessoa = EscopoCofre::Personalizado {
        escopo: "pessoa".into(),
        id: "ana".into(),
    };
    let pers_global = EscopoCofre::Personalizado {
        escopo: "global".into(),
        id: "_".into(),
    };
    let pers_ab_c = EscopoCofre::Personalizado {
        escopo: "a:b".into(),
        id: "c".into(),
    };
    let pers_a_bc = EscopoCofre::Personalizado {
        escopo: "a".into(),
        id: "b:c".into(),
    };
    let cif_pers_pessoa = c1.cifrar_no_escopo(&pers_pessoa, "seg_pers")?;
    assert_eq!(c1.abrir_no_escopo(&escopo_ana, &cif_pers_pessoa), None);
    assert_eq!(
        c1.abrir_no_escopo(&pers_pessoa, &cif_pers_pessoa)
            .as_deref(),
        Some("seg_pers")
    );
    let cif_pers_global = c1.cifrar_no_escopo(&pers_global, "seg_g")?;
    assert_eq!(
        c1.abrir_no_escopo(&EscopoCofre::Global, &cif_pers_global),
        None
    );
    let cif_ab_c = c1.cifrar_no_escopo(&pers_ab_c, "seg_colon")?;
    assert_eq!(c1.abrir_no_escopo(&pers_a_bc, &cif_ab_c), None);
    assert_eq!(
        c1.abrir_no_escopo(&pers_ab_c, &cif_ab_c).as_deref(),
        Some("seg_colon")
    );

    // Recusa downgrade v1: em escopos isolados (v1: só abre em Global)
    let v1_cifrado = {
        use aes_gcm::aead::AeadInPlace;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest, Sha256};

        let digest = Sha256::digest(k1.as_bytes());
        let cipher = Aes256Gcm::new_from_slice(&digest).map_err(|_| "cipher")?;
        let iv = [7u8; 12];
        let mut buf = b"segredo_legado_v1".to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buf)
            .map_err(|_| "enc")?;
        format!(
            "v1:{}:{}:{}",
            URL_SAFE_NO_PAD.encode(iv),
            URL_SAFE_NO_PAD.encode(tag.as_slice()),
            URL_SAFE_NO_PAD.encode(&buf)
        )
    };
    assert_eq!(
        c1.abrir(&v1_cifrado).as_deref(),
        Some("segredo_legado_v1"),
        "v1: deve continuar abrindo em Global"
    );
    assert_eq!(c1.abrir_no_escopo(&escopo_ana, &v1_cifrado), None);
    assert_eq!(c1.abrir_no_escopo(&escopo_time, &v1_cifrado), None);
    assert_eq!(c1.abrir_no_escopo(&pers_pessoa, &v1_cifrado), None);
    Ok(())
}

#[test]
fn zip_crc32_vetor_ieee_e_normalizacao() -> Res {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0x0000_0000);

    let z = criar_zip(&[EntradaZip {
        nome: r"\\a\b/c.txt",
        dados: b"ok",
        mtime_ms: None,
    }])?;
    assert_eq!(&z[0..4], &[0x50, 0x4b, 0x03, 0x04]);

    // Proteção contra Zip-Slip e nomes inválidos
    for invalido in [
        "../fora.txt",
        "pasta/../fora.txt",
        "pasta/..",
        "..",
        "..\\fora.txt",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
        "/C:/etc/passwd",
        "a\0b.txt",
        "",
        "///",
    ] {
        let Err(err) = criar_zip(&[EntradaZip {
            nome: invalido,
            dados: b"x",
            mtime_ms: None,
        }]) else {
            return Err(format!("entrada zip-slip {invalido:?} devia ser recusada").into());
        };
        assert_eq!(
            err.status, 400,
            "entrada {invalido:?} deve falhar com entrada_invalida (400)"
        );
    }
    Ok(())
}

#[test]
fn cron_bissexto_data_impossivel_e_negativo() -> Res {
    // 31 de fevereiro nunca existe
    assert_eq!(
        proxima_execucao_cron("0 0 31 2 *", FusoCron::Utc, 1_763_895_600_000),
        None
    );
    // 0 1 * * 1-5 em UTC vira 22:00 BRT e cruza meia-noite -> não promete "seg a sex" errado
    assert_eq!(
        descrever_cron_pt("0 1 * * 1-5", FusoCron::Utc),
        "todo dia · 22:00 BRT"
    );
    // Timestamp negativo (1969-12-31T23:59:00Z -> próximo minuto é 1970-01-01T00:00:00Z = 0)
    assert_eq!(
        proxima_execucao_cron("* * * * *", FusoCron::Utc, -60_000),
        Some(0)
    );
    Ok(())
}

#[tokio::test]
async fn banco_memoria_poda_snapshots_e_recusa_symlink() -> Res {
    // 1. :memory: com migrações
    let tmp = tempfile::tempdir()?;
    let dir_mig = tmp.path().join("mig");
    fs::create_dir_all(&dir_mig)?;
    fs::write(
        dir_mig.join("001-init.sql"),
        "CREATE TABLE t (id INTEGER PRIMARY KEY);",
    )?;

    let mem = abrir_banco(
        ":memory:",
        OpcoesBanco {
            migracoes_dir: Some(dir_mig.clone()),
            ..OpcoesBanco::default()
        },
    )
    .await?;
    let uv: i64 = sqlx::query("PRAGMA user_version")
        .fetch_one(&mem.pool)
        .await?
        .try_get(0)?;
    assert_eq!(uv, 1);
    assert!(mem.snapshots.is_empty());
    mem.pool.close().await;

    // 2. Poda mantém os 10 snapshots automáticos mais recentes e preserva backup manual
    let db_arq = tmp.path().join("dados").join("app.db");
    let db_str = db_arq.to_str().ok_or("caminho inválido")?;
    let b0 = abrir_banco(
        db_str,
        OpcoesBanco {
            migracoes_dir: Some(dir_mig.clone()),
            ..OpcoesBanco::default()
        },
    )
    .await?;
    b0.pool.close().await;

    let dir_backups = tmp.path().join("dados").join("backups");
    fs::create_dir_all(&dir_backups)?;
    let manual = dir_backups.join("backup-manual-diario.db");
    fs::write(&manual, b"manual")?;
    for i in 1..=12u32 {
        let f = dir_backups.join(format!(
            "pre-mig-v001-para-v002-20261101T0000{i:02}Z-999.db"
        ));
        fs::write(&f, b"snap")?;
    }

    fs::write(
        dir_mig.join("002-mais.sql"),
        "ALTER TABLE t ADD COLUMN nome TEXT;",
    )?;
    let b1 = abrir_banco(
        db_str,
        OpcoesBanco {
            migracoes_dir: Some(dir_mig.clone()),
            ..OpcoesBanco::default()
        },
    )
    .await?;
    assert_eq!(b1.snapshots.len(), 1);
    #[cfg(unix)]
    {
        let modo = fs::metadata(&b1.snapshots[0].caminho)?.permissions().mode() & 0o777;
        assert_eq!(modo, 0o600);
    }
    b1.pool.close().await;

    let mut qtd_pre_mig = 0usize;
    for item in fs::read_dir(&dir_backups)? {
        let nome = item?.file_name().to_string_lossy().to_string();
        if nome.starts_with("pre-mig-") {
            qtd_pre_mig += 1;
        }
    }
    assert_eq!(qtd_pre_mig, MAX_SNAPSHOTS_PRE_MIG);
    assert!(
        manual.exists(),
        "backup manual nunca deve ser removido pela poda"
    );

    // 3. Symlink na pasta backups aborta migração sem alterar user_version
    #[cfg(unix)]
    {
        let tmp_sym = tempfile::tempdir()?;
        let db_sym = tmp_sym.path().join("d").join("x.db");
        let db_sym_str = db_sym.to_str().ok_or("caminho inválido")?;
        let m_sym = tmp_sym.path().join("m");
        fs::create_dir_all(&m_sym)?;
        fs::write(
            m_sym.join("001-a.sql"),
            "CREATE TABLE a (id INTEGER PRIMARY KEY);",
        )?;
        let bx = abrir_banco(
            db_sym_str,
            OpcoesBanco {
                migracoes_dir: Some(m_sym.clone()),
                ..OpcoesBanco::default()
            },
        )
        .await?;
        bx.pool.close().await;

        let alvo = tmp_sym.path().join("alvo-fora");
        fs::create_dir_all(&alvo)?;
        symlink(&alvo, tmp_sym.path().join("d").join("backups"))?;

        fs::write(
            m_sym.join("002-b.sql"),
            "CREATE TABLE b (id INTEGER PRIMARY KEY);",
        )?;
        let falhou = abrir_banco(
            db_sym_str,
            OpcoesBanco {
                migracoes_dir: Some(m_sym.clone()),
                ..OpcoesBanco::default()
            },
        )
        .await;
        assert!(falhou.is_err(), "symlink em backups deve abortar migração");
    }

    Ok(())
}

#[test]
fn politica_dependencias_e_recusa() -> Res {
    const _: () = {
        assert!(POLITICA_DEPENDENCIAS.somente_licencas_permissivas);
        assert!(POLITICA_DEPENDENCIAS.vnc_terceiro_abolido);
    };
    assert_eq!(POLITICA_DEPENDENCIAS.motor_sql, "sqlx-sqlite");
    assert!(!VERSAO_FUNDACAO.is_empty());

    let r = Recusa::conflito("já existe");
    let j = serde_json::to_string(&r)?;
    let volta: Recusa = serde_json::from_str(&j)?;
    assert_eq!(volta, r);
    assert_eq!(
        nucleo_fundacao::deps::resolver_raiz(None, Path::new("/base")),
        Path::new("/base")
    );
    Ok(())
}

#[tokio::test]
async fn esquema_criacao_zero_idempotencia_busca_e_permissoes() -> Res {
    // Conferência estática do inventário (46 tabelas TS v45 + 2 do split + 3 da Agenda v47 + 3 de áreas v48 = 54)
    let total_ts = INVENTARIO_TABELAS.iter().filter(|r| r.origem_ts).count();
    let n_nucleo = INVENTARIO_TABELAS
        .iter()
        .filter(|r| r.destino == DestinoBanco::Nucleo)
        .count();
    let n_eventos = INVENTARIO_TABELAS
        .iter()
        .filter(|r| r.destino == DestinoBanco::Eventos)
        .count();
    let n_busca = INVENTARIO_TABELAS
        .iter()
        .filter(|r| r.destino == DestinoBanco::Busca)
        .count();
    let n_desc = INVENTARIO_TABELAS
        .iter()
        .filter(|r| r.destino == DestinoBanco::DescartadaRoteador)
        .count();
    assert_eq!(total_ts, 46);
    // 110 até a v50 + 55 tabelas próprias dos cadernos na migração consolidada (C3 1, C4 17, C6 3,
    // C11 13, C7 12, C5 9) + `prompts_prontos` da v52 (C5-34.4) + 8 dos Servidores Remotos SSH da
    // v55 (CADERNO-13) + 11 dos Clientes Nativos da v57 (CADERNO-9); eventos: 9 até a v4 + 10 dos
    // cadernos (C6 2, C11 4, C7 3, C5 1); a v6 recria `auditoria_c5` (retenção e categorias), sem
    // tabela nova; a v8 soma as 2 trilhas do CADERNO-13 e a v9 `eventos_seguranca_aparelhos`. A v58
    // soma 3 da atestação e da origem do pareamento (CADERNO-9); a v10 só recria a trilha da v9. A v59
    // soma as 10 do CADERNO-8 (P11: instalação, atualização, receitas, endereço, CLIs, diagnóstico) e
    // a v11 as 2 trilhas dele (`atualizacao_auditoria_ext`, `atualizacao_sondas_saude`). A v67 soma
    // `nos_areas` e a v68 `distribuicao_preferencias` (distribuição entre nós, D3): 198 + 2 = 200; a
    // v69 soma `distribuicao_decisoes` (D4) = 201. A v75 soma as 2 do compartilhamento de conta de IA
    // (`agentes_contas_concessoes`, `agentes_contas_tetos_pessoa`) = 203. A v82 soma
    // `chrome_rascunhos` (Caixa da extensão do Chrome) = 204. O cofre soma 3:
    // `cofre_concessoes` (v84), `conector_chaves` (v85) e `conector_modos` (v86) = 207. A v87 soma
    // `agentes_contas_perfis_repasse` (repasse de conta compartilhada, F8) = 208. A v88 soma
    // `conversas_lembretes`, a v89 soma `instalacao_passos_aplicados` (P11) e a v90 soma
    // `aparencia_instancia` (C3) = 211. A v91 soma `ideias_rodadas`, `ideias` e
    // `ideias_fabrica_estados` = 214. A v92 soma 4 tabelas da sincronização em nuvem
    // (`nuvem_destinos`, `nuvem_vinculos`, `nuvem_politicas`, `nuvem_trabalhos`) = 218.
    // A v94 / eventos v13 (Google Colab GPU/TPU,, 093 reservada à Caixa Paridade) soma 4 em nucleo (`colab_contas`,
    // `colab_padroes_area`, `colab_logins`, `colab_execucoes`) = 222 e 1 em eventos
    // (`colab_auditoria`) = 25.
    // A v95 soma `itens_opcoes` (Caixa,; a 093 ficou buraco) = 223.
    // A 097 não cria tabela; a 098 (plugins, número dado pela coordenação, antes 064) soma 5:
    // `plugins_quarentena`, `plugins_instalados`, `plugins_concessoes`, `plugins_rascunhos` e
    // `plugins_config`; a 099 (nível 3) soma 3: `plugins_processo`, `plugins_processo_fila` e
    // `plugins_processo_dados`; a 100 (revisão de plugins, N2 e R3) soma 6:
    // `plugins_revisor`, `plugins_revisoes`, `plugins_revisao_instalada`, `plugins_revisao_config`,
    // `plugins_revisao_liberacoes` e `plugins_rascunhos_envio` = 237 (contado em `sqlite3` sobre
    // 046..100, com a 095 e sem a 048). A 101 (borda, R5) soma 2: `borda_config` e
    // `borda_mudancas` = 239 (contado em `sqlite3` sobre 046..101).
    // A v102 soma as 3 das reservas de modelo da equipe (`equipe_aplicacoes`,
    // `funcionarios_reserva`, `conversas_troca_limite`) = 242. A v104 soma as 2 da sincronização do
    // A v107 soma os 2 satélites do legado (`legado_envios`, `legado_anexos`) = 246.
    // A v108 soma as 6 tabelas do Consumo (`agentes_cotas_semanas`, `agentes_cotas_avisos`,
    // `agentes_consumo_origem_diario`, `nos_metricas`, `consumo_importado_diario`,
    // `consumo_historico_conversas`) = 252.
    assert_eq!(n_nucleo, 252);
    assert_eq!(n_eventos, 25);
    assert_eq!(n_busca, 3);
    assert_eq!(n_desc, 2);

    let tmp = tempfile::tempdir()?;
    let dir_dados = tmp.path().join("dados-split");

    // 1. Criação do zero
    let conj = abrir_conjunto_bancos(&dir_dados).await?;
    assert!(conj.nucleo.snapshots.is_empty());

    let uv_n: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj.nucleo.pool)
        .await?;
    let uv_e: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj.eventos.pool)
        .await?;
    let uv_b: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&conj.busca.pool)
        .await?;
    assert_eq!(uv_n, i64::from(VERSAO_ESQUEMA_NUCLEO));
    assert_eq!(uv_e, i64::from(VERSAO_ESQUEMA_EVENTOS));
    assert_eq!(uv_b, i64::from(VERSAO_ESQUEMA_BUSCA));

    let tabelas_nucleo: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&conj.nucleo.pool)
    .await?;
    // + 2 da v75 (`agentes_contas_concessoes`, `agentes_contas_tetos_pessoa`) + 1 da v82
    // (`chrome_rascunhos`) + 3 do cofre (`cofre_concessoes`, `conector_chaves`, `conector_modos`)
    // + 1 da v87 (`agentes_contas_perfis_repasse`) + 3 da v88/v89/v90
    // (`conversas_lembretes`, `instalacao_passos_aplicados`, `aparencia_instancia`)
    // + 3 da v91 (`ideias_*`) + 4 da v92 (`nuvem_*`) + 4 da v94 (`colab_*`) + 1 da v95
    // (`itens_opcoes`) + 14 dos plugins (5 da v98, 3 da v99 e 6 da v100) + 2 da borda da v101
    // + 3 das reservas de modelo da equipe da v102 (`equipe_aplicacoes`, `funcionarios_reserva`,
    // `conversas_troca_limite`; a v102 cria também 2 índices e nenhum gatilho) + 2 da v104
    // (`legado_mapa`, `legado_sincronizacoes`; mais 1 índice, nenhum gatilho) + 2 da v107
    // (`legado_envios`, `legado_anexos`; mais 2 índices, nenhum gatilho) + 6 da v108
    // (`agentes_cotas_semanas`, `agentes_cotas_avisos`, `agentes_consumo_origem_diario`,
    // `nos_metricas`, `consumo_importado_diario`, `consumo_historico_conversas`; mais 4 índices).
    assert_eq!(tabelas_nucleo.len(), 252);
    let inventario_nucleo: std::collections::BTreeSet<&str> = INVENTARIO_TABELAS
        .iter()
        .filter(|r| r.destino == DestinoBanco::Nucleo)
        .map(|r| r.nome)
        .collect();
    let reais_nucleo: std::collections::BTreeSet<&str> =
        tabelas_nucleo.iter().map(String::as_str).collect();
    assert_eq!(
        inventario_nucleo, reais_nucleo,
        "INVENTARIO_TABELAS diverge de nucleo.db"
    );
    for esperada in [
        "webhook_fontes",
        "eventos_chaves",
        "gatilho_regras",
        "areas",
        "areas_membros",
        "auth_contas",
        "sessoes_web",
        "idempotencia_http",
        "uploads_sessoes",
        "bilhetes_app",
        "eventos_outbox",
        "servico_nos",
        "servico_migracao_redb",
        "cofres_externos",
        "chaves_cofre",
        "agentes_contas",
        "agentes_contas_perfis",
        "agentes_contas_logins",
        "agentes_cotas_estado",
        "agentes_modelos_restricoes",
        "agenda_esperas_limite",
        "oidc_estados",
        "hospedagem_config",
        "publicados",
        "agenda_scripts",
        "rede_config",
        "navegador_perfis",
        "arquivos_estado_previa",
        "ditado_config",
    ] {
        assert!(
            tabelas_nucleo.iter().any(|t| t == esperada),
            "nucleo.db v51 deveria conter {esperada}"
        );
    }
    for proibida in [
        "pessoa_identidades",
        "coletas",
        "envios",
        "eventos",
        "registro",
        "memorias_fts",
        "wiki_paginas_fts",
    ] {
        assert!(
            !tabelas_nucleo.iter().any(|t| t == proibida),
            "nucleo.db não deve conter {proibida}"
        );
    }

    let tabelas_eventos: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&conj.eventos.pool)
    .await?;
    assert_eq!(
        tabelas_eventos,
        vec![
            "agenda_execucoes_log",
            "agenda_wrappers_telemetria",
            "agentes_contas_auditoria",
            "atualizacao_auditoria_ext",
            "atualizacao_sondas_saude",
            "auditoria_c5",
            "colab_auditoria",
            "eventos",
            "eventos_consumo",
            "eventos_consumo_meta",
            "eventos_seguranca_aparelhos",
            "navegador_auditoria_ext",
            "obscura_execucoes_log",
            "proxy_sondas_hist",
            "push_entregas",
            "rede_amostras_dia",
            "rede_amostras_hora",
            "rede_amostras_minuto",
            "rede_exposicao_hist",
            "registro",
            "servidores_ssh_auditoria",
            "servidores_ssh_sondas_hist",
            "sessao_eventos",
            "webhook_dedup",
            "webhook_entregas"
        ]
    );

    // Permissões 0o700 na pasta dos bancos (S-37 / TC3-02) e 0o600 nos três arquivos .db
    #[cfg(unix)]
    {
        assert_eq!(
            fs::symlink_metadata(&dir_dados)?.permissions().mode() & 0o777,
            0o700
        );
        for nome in ["nucleo.db", "eventos.db", "busca.db"] {
            let modo = fs::symlink_metadata(dir_dados.join(nome))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(modo, 0o600, "{nome} deve ter permissão 0600");
        }
    }

    // Inserção tipada nos 3 bancos + reconstrução de busca.db
    sqlx::query(
        "INSERT INTO pessoas (email, nome, area_trabalho, criado_em, visto_em) VALUES (?, ?, ?, ?, ?)",
    )
    .bind("ana@exemplo.com")
    .bind("Ana")
    .bind("principal")
    .bind(1_700_000_000_000i64)
    .bind(1_700_000_000_000i64)
    .execute(&conj.nucleo.pool)
    .await?;

    sqlx::query(
        "INSERT INTO memorias (escopo, escopo_id, tipo, titulo, conteudo, criado_em, atualizado_em) VALUES ('global', '', 'regra', 'Política de Snapshot', 'Sempre usar VACUUM INTO antes de migrar', 1, 1)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    sqlx::query(
        "INSERT INTO conversas (email, titulo, resumo, inicio, area_trabalho, criado_em, atualizado_em) VALUES ('ana@exemplo.com', 'Migração SQLite', 'Split em três arquivos', 'Separar eventos e busca', 'principal', 1, 1)",
    )
    .execute(&conj.nucleo.pool)
    .await?;

    sqlx::query(
        "INSERT INTO sessao_eventos (sessao_id, no_id, epoca, seq, tipo, dados, em) VALUES ('s-1', 'n-1', 1, 1, 'turno.inicio', '{}', 1)",
    )
    .execute(&conj.eventos.pool)
    .await?;

    let resumo_b = reconstruir_busca(&conj.nucleo.pool, &conj.busca.pool).await?;
    assert_eq!(resumo_b.memorias, 1);
    assert_eq!(resumo_b.wiki_paginas, 0);
    assert_eq!(resumo_b.conversas, 1);

    let hits_mem: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memorias_fts WHERE memorias_fts MATCH 'VACUUM'")
            .fetch_one(&conj.busca.pool)
            .await?;
    assert_eq!(hits_mem, 1);

    let hits_conv: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conversas_fts WHERE conversas_fts MATCH 'Migracao'",
    )
    .fetch_one(&conj.busca.pool)
    .await?;
    assert_eq!(
        hits_conv, 1,
        "unicode61 remove_diacritics deve encontrar Migracao"
    );

    conj.fechar().await;

    // 2. Reabertura idempotente: preserva dados e não gera snapshots extras
    let conj2 = abrir_conjunto_bancos(&dir_dados).await?;
    assert!(conj2.nucleo.snapshots.is_empty());
    let nome_pessoa: String =
        sqlx::query_scalar("SELECT nome FROM pessoas WHERE email = 'ana@exemplo.com'")
            .fetch_one(&conj2.nucleo.pool)
            .await?;
    assert_eq!(nome_pessoa, "Ana");
    let qtd_ev: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessao_eventos")
        .fetch_one(&conj2.eventos.pool)
        .await?;
    assert_eq!(qtd_ev, 1);
    conferir_integridade(&conj2.nucleo.pool).await?;
    conferir_integridade(&conj2.eventos.pool).await?;
    conferir_integridade(&conj2.busca.pool).await?;
    conj2.fechar().await;

    // 3. Symlink no diretório ou arquivo de banco é recusado
    #[cfg(unix)]
    {
        let dir_sym = tmp.path().join("link-dados");
        symlink(&dir_dados, &dir_sym)?;
        assert!(abrir_conjunto_bancos(&dir_sym).await.is_err());

        let dir_arq_sym = tmp.path().join("dados-arq-sym");
        fs::create_dir_all(&dir_arq_sym)?;
        symlink(tmp.path().join("fora.db"), dir_arq_sym.join("nucleo.db"))?;
        assert!(abrir_conjunto_bancos(&dir_arq_sym).await.is_err());
    }

    Ok(())
}

#[tokio::test]
async fn esquema_migracao_clone_sintetico_v45_para_split() -> Res {
    let tmp = tempfile::tempdir()?;
    let origem_v45 = tmp.path().join("legado-v45.db");
    let origem_str = origem_v45.to_str().ok_or("caminho inválido")?;

    // Monta um clone sintético fiel do esquema monolítico v45 (todas as 40 tabelas transacionais
    // com a coluna de área legada + 2 FTS5 acopladas + 6 triggers + eventos + registro + coletas + envios).
    let legado = abrir_banco(origem_str, OpcoesBanco::default()).await?;
    let ddl_base_v45 = SQL_NUCLEO_046.replace("area_trabalho", "area_legada");
    sqlx::raw_sql(&ddl_base_v45).execute(&legado.pool).await?;
    sqlx::raw_sql(
        r#"
        CREATE VIRTUAL TABLE memorias_fts USING fts5(titulo, conteudo, content='memorias', content_rowid='id');
        CREATE TRIGGER memorias_ai AFTER INSERT ON memorias BEGIN
            INSERT INTO memorias_fts(rowid, titulo, conteudo) VALUES (new.id, new.titulo, new.conteudo);
        END;
        CREATE TRIGGER memorias_ad AFTER DELETE ON memorias BEGIN
            INSERT INTO memorias_fts(memorias_fts, rowid, titulo, conteudo) VALUES ('delete', old.id, old.titulo, old.conteudo);
        END;
        CREATE TRIGGER memorias_au AFTER UPDATE ON memorias BEGIN
            INSERT INTO memorias_fts(memorias_fts, rowid, titulo, conteudo) VALUES ('delete', old.id, old.titulo, old.conteudo);
            INSERT INTO memorias_fts(rowid, titulo, conteudo) VALUES (new.id, new.titulo, new.conteudo);
        END;

        CREATE VIRTUAL TABLE wiki_paginas_fts USING fts5(
            titulo, resumo, tags_json, conteudo, content='wiki_paginas', content_rowid='id', tokenize='unicode61 remove_diacritics 2'
        );
        CREATE TRIGGER wiki_paginas_ai AFTER INSERT ON wiki_paginas BEGIN
            INSERT INTO wiki_paginas_fts(rowid, titulo, resumo, tags_json, conteudo)
            VALUES (new.id, new.titulo, new.resumo, new.tags_json, new.conteudo);
        END;
        CREATE TRIGGER wiki_paginas_ad AFTER DELETE ON wiki_paginas BEGIN
            INSERT INTO wiki_paginas_fts(wiki_paginas_fts, rowid, titulo, resumo, tags_json, conteudo)
            VALUES ('delete', old.id, old.titulo, old.resumo, old.tags_json, old.conteudo);
        END;
        CREATE TRIGGER wiki_paginas_au AFTER UPDATE ON wiki_paginas BEGIN
            INSERT INTO wiki_paginas_fts(wiki_paginas_fts, rowid, titulo, resumo, tags_json, conteudo)
            VALUES ('delete', old.id, old.titulo, old.resumo, old.tags_json, old.conteudo);
            INSERT INTO wiki_paginas_fts(rowid, titulo, resumo, tags_json, conteudo)
            VALUES (new.id, new.titulo, new.resumo, new.tags_json, new.conteudo);
        END;

        CREATE TABLE eventos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            nome TEXT NOT NULL,
            dados TEXT NOT NULL DEFAULT '{}',
            origem TEXT NOT NULL DEFAULT 'app',
            conversa_id INTEGER,
            disparos INTEGER NOT NULL DEFAULT 0,
            em INTEGER NOT NULL
        );
        CREATE TABLE registro (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            via TEXT NOT NULL,
            acao TEXT NOT NULL,
            alvo TEXT NOT NULL DEFAULT '',
            detalhe TEXT NOT NULL DEFAULT '',
            em INTEGER NOT NULL
        );
        CREATE TABLE coletas (
            usuario TEXT PRIMARY KEY,
            uid INTEGER NOT NULL,
            em INTEGER NOT NULL,
            recebido INTEGER NOT NULL,
            opcoes TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE envios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            conversa_id INTEGER NOT NULL,
            tipo TEXT NOT NULL,
            ref INTEGER NOT NULL,
            marca TEXT NOT NULL,
            agente TEXT NOT NULL,
            sessao TEXT NOT NULL,
            texto TEXT NOT NULL,
            mandado_em INTEGER NOT NULL,
            criado_em INTEGER NOT NULL
        );

        INSERT INTO pessoas (email, nome, area_legada, criado_em, visto_em)
            VALUES ('leo@exemplo.com', 'Leo', 'trabalho', 100, 200);
        INSERT INTO startups (slug, nome, area_legada, criado_em, atualizado_em)
            VALUES ('principal', 'Principal', 'trabalho', 100, 200);
        INSERT INTO conversas (email, titulo, area, area_legada, resumo, inicio, criado_em, atualizado_em)
            VALUES ('leo@exemplo.com', 'Porte Onda 0', 'infra/esquema', 'trabalho', 'Split de três bancos', 'Iniciar lote 2', 100, 200);
        INSERT INTO memorias (titulo, conteudo, criado_em, atualizado_em)
            VALUES ('Regra WAL', 'Copiar bancos vivos somente com VACUUM INTO', 100, 200);
        INSERT INTO wiki_projetos (slug, nome, criado_em, atualizado_em)
            VALUES ('geral', 'Geral', 100, 200);
        INSERT INTO wiki_paginas (projeto_id, caminho, slug, titulo, resumo, tags_json, conteudo, criado_em, atualizado_em)
            VALUES (1, 'wiki/arquitetura.md', 'arquitetura', 'Arquitetura Split', 'Três arquivos SQLite', '["sqlite","rust"]', 'Nucleo eventos e busca separados', 100, 200);
        INSERT INTO eventos (email, nome, dados, em)
            VALUES ('leo@exemplo.com', 'entrega.no_ar', '{"id":42}', 300);
        INSERT INTO registro (email, via, acao, alvo, detalhe, em)
            VALUES ('leo@exemplo.com', 'tela', 'aprovar', 'entrega:42', 'ok', 301);
        INSERT INTO coletas (usuario, uid, em, recebido)
            VALUES ('leo', 1000, 300, 300);
        INSERT INTO envios (email, conversa_id, tipo, ref, marca, agente, sessao, texto, mandado_em, criado_em)
            VALUES ('leo@exemplo.com', 1, 'item', 1, 'item:1', 'claude', 's1', 'oi', 300, 300);

        PRAGMA user_version = 45;
        "#,
    )
    .execute(&legado.pool)
    .await?;
    // Mantém WAL vivo sem fechar ainda? Fechar pool sem truncar testa VACUUM INTO limpo
    legado.pool.close().await;

    let dir_destino = tmp.path().join("destino-v46");
    let (conj, resumo) = migrar_legado_para_split(&origem_v45, &dir_destino).await?;

    assert_eq!(resumo.versao_origem, 45);
    assert_eq!(resumo.versao_nucleo, VERSAO_ESQUEMA_NUCLEO);
    assert_eq!(resumo.eventos_copiados, 1);
    assert_eq!(resumo.registros_copiados, 1);
    assert_eq!(resumo.busca.memorias, 1);
    assert_eq!(resumo.busca.wiki_paginas, 1);
    assert_eq!(resumo.busca.conversas, 1);
    assert!(resumo.snapshot_pre_mig.caminho.exists());

    // Coluna legada renomeada para area_trabalho com dado preservado
    let area_migrada: String =
        sqlx::query_scalar("SELECT area_trabalho FROM pessoas WHERE email = 'leo@exemplo.com'")
            .fetch_one(&conj.nucleo.pool)
            .await?;
    assert_eq!(area_migrada, "trabalho");

    // Tabelas de roteador, eventos, registro e FTS removidas de nucleo.db
    let sobrou: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('coletas','envios','eventos','registro','memorias_fts','wiki_paginas_fts')",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(sobrou, 0);

    let triggers_fts_sobrando: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND (name LIKE 'memorias_%' OR name LIKE 'wiki_paginas_%' OR name LIKE 'conversas_%')",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(triggers_fts_sobrando, 0);

    // Os gatilhos canônicos de nucleo.db: 106 até a v50 (18 C3/049 + 3 C5 + 14 C6 §6.1.B + 67 C10
    // §7.1.B + 4 C6 §6.1.C) + 131 da migração consolidada dos cadernos (C4 24, C6 3, C11 42, C7 58,
    // C5 4) = 237, + 35 dos Servidores Remotos SSH da v55 (CADERNO-13) + 12 dos Clientes Nativos
    // da v57 (CADERNO-9) = 284 (contado em `sqlite3` sobre 046..057), + 3 da atestação de aparelho
    // da v58 (M1-WIRE-1b-b1) = 287, + 33 do CADERNO-8 P11 da v59 (B3) = 320 (contado em `sqlite3`
    // sobre 046..059), + 1 das séries da cadeia da atestação da v60 (M1(b)) = 321, + 6 de `nos_areas`
    // da v67 e 3 do "Onde roda" da v68 (distribuição entre nós, D3) = 330, + 4 da auditoria de
    // decisões da v69 (D4) = 334 (contado em `sqlite3` sobre 046..060 + 067..069), + 9 do
    // compartilhamento de conta de IA da v75 (a v74 só recria 2 que já existiam) = 343, + 8 do
    // cofre da v84 (085 e 086 não têm gatilho) = 351, + 4 do repasse de conta compartilhada da v87
    // (a v87 também recria 2 da 050 com o mesmo nome) = 355, + 4 das tabelas de Ideias e
    // Brainstorming da v91 (`091-ideias-prontas.sql`) = 359, + 3 da auditoria da sincronização em
    // nuvem da v92 = 362, + 8 do Google Colab GPU/TPU da v93 = 370 (a 095 da Caixa
    // não cria gatilho), + 2 da forma
    // de `permitidas` da v97 (`trg_conectores_funcionario_permitidas_{ins,upd}`) + 5 dos plugins
    // da v98 (`trg_plugins_inst_identidade_imutavel`, `trg_plugins_conc_{declarada,imutavel}`,
    // `trg_plugins_rasc_{imutavel,final}`) = 377, + 7 do processo de nível 3 da v99
    // (`trg_plugins_proc_{so_admin_ins,so_admin_upd,identidade_imutavel,parando,desligado,
    // dono_sem_admin,apagado}`) + 3 do contador da cota dos dados (`trg_plugins_dados_uso_{ins,upd,
    // del}`, M2) + 2 que tornam o REPLACE impossível (`trg_plugins_dados_{sem_substituir,
    // chave_imutavel}`) = 389, + 5 da revisão de plugins da v100
    // (`trg_plugins_rev_{identidade_imutavel,final,sem_volta}`, `trg_plugins_rev_inst_aprovada{,_upd}`)
    // = 394 (contado em `sqlite3` sobre 046..100), + 4 da borda da v101
    // (`trg_borda_config_sem_apagar`, `trg_borda_mudancas_{sem_apagar,imutavel,estado}`) = 398
    // (contado em `sqlite3` sobre 046..101). A v102 (reservas de modelo da equipe) não cria
    // gatilho: só 3 tabelas e 2 índices (`idx_equipe_aplicacoes_dono`,
    // `idx_funcionarios_reserva_aplicacao`), contado em `sqlite3` sobre 046..102. + 2 da v120
    // (`trg_srv_cf_access_transporte_ins`, `trg_srv_cf_access_transporte_upd`) = 400.
    let triggers_nucleo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'trg_%'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(triggers_nucleo, 400);

    // Eventos e registro estão em eventos.db
    let ev_nome: String = sqlx::query_scalar("SELECT nome FROM eventos WHERE id = 1")
        .fetch_one(&conj.eventos.pool)
        .await?;
    assert_eq!(ev_nome, "entrega.no_ar");
    let reg_acao: String = sqlx::query_scalar("SELECT acao FROM registro WHERE id = 1")
        .fetch_one(&conj.eventos.pool)
        .await?;
    assert_eq!(reg_acao, "aprovar");

    // busca.db indexou os dados migrados
    let wiki_hit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas_fts WHERE wiki_paginas_fts MATCH 'Arquitetura'",
    )
    .fetch_one(&conj.busca.pool)
    .await?;
    assert_eq!(wiki_hit, 1);

    conferir_integridade(&conj.nucleo.pool).await?;
    conferir_integridade(&conj.eventos.pool).await?;
    conferir_integridade(&conj.busca.pool).await?;
    conj.fechar().await;

    // Banco com user_version < 45 deve ser recusado
    let antigo = tmp.path().join("antigo-v44.db");
    let antigo_str = antigo.to_str().ok_or("caminho inválido")?;
    let b44 = abrir_banco(antigo_str, OpcoesBanco::default()).await?;
    sqlx::raw_sql("PRAGMA user_version = 44;")
        .execute(&b44.pool)
        .await?;
    b44.pool.close().await;
    let err = migrar_legado_para_split(&antigo, &tmp.path().join("dest-44"))
        .await
        .err()
        .ok_or("v44 deveria ser recusada")?;
    assert_eq!(err.status, 400);

    Ok(())
}

#[test]
fn topicos_carregador_seguro_traversal_e_symlinks() -> Res {
    let tmp = tempfile::tempdir()?;
    let pasta_agente = tmp.path().join("agente");
    let pasta_topicos = pasta_agente.join("topicos");
    fs::create_dir_all(&pasta_topicos)?;

    fs::write(pasta_agente.join("AGENTS.md"), "# Núcleo curto\nRegras.\n")?;
    fs::write(
        pasta_topicos.join("subir.md"),
        "# Subir\nConteúdo do tópico.\n",
    )?;

    // Leitura válida
    let nucleo = carregar_nucleo(&pasta_agente)?;
    assert!(nucleo.contains("Núcleo curto"));
    let subir = carregar_topico(&pasta_agente, "subir")?;
    assert!(subir.contains("Conteúdo do tópico"));

    // Traversal, byte nulo, separadores e nomes inválidos
    for invalido in [
        "",
        "../AGENTS",
        "../../etc/passwd",
        "subir/../../x",
        r"subir\..\x",
        "subir\0.md",
        "desconhecido",
        "/etc/passwd",
    ] {
        assert!(
            resolver_arquivo_topico(&pasta_agente, invalido).is_err(),
            "nome de tópico inválido deveria falhar: {invalido:?}"
        );
    }

    // AGENTS.md acima do teto de 8.000 bytes é recusado
    let grande_dir = tmp.path().join("agente-grande");
    fs::create_dir_all(&grande_dir)?;
    fs::write(grande_dir.join("AGENTS.md"), "a".repeat(TETO_NUCLEO + 1))?;
    assert!(carregar_nucleo(&grande_dir).is_err());

    // Symlink no arquivo de tópico, no AGENTS.md e na pasta topicos/ são recusados
    #[cfg(unix)]
    {
        let segredo = tmp.path().join("segredo.txt");
        fs::write(&segredo, "SEGREDO_FORA")?;
        symlink(&segredo, pasta_topicos.join("drive.md"))?;
        assert!(carregar_topico(&pasta_agente, "drive").is_err());

        let agente_sym = tmp.path().join("agente-sym");
        fs::create_dir_all(&agente_sym)?;
        symlink(&segredo, agente_sym.join("AGENTS.md"))?;
        assert!(carregar_nucleo(&agente_sym).is_err());

        let agente_dir_sym = tmp.path().join("agente-dir-sym");
        fs::create_dir_all(&agente_dir_sym)?;
        symlink(&pasta_topicos, agente_dir_sym.join("topicos"))?;
        assert!(carregar_topico(&agente_dir_sym, "subir").is_err());
    }

    Ok(())
}

#[tokio::test]
async fn esquema_migracao_falha_parcial_limpa_destino_e_preserva_backup() -> Res {
    let tmp = tempfile::tempdir()?;
    let origem_fk = tmp.path().join("legado-v45-fk-quebrada.db");
    let origem_str = origem_fk.to_str().ok_or("caminho origem inválido")?;

    let legado = abrir_banco(origem_str, OpcoesBanco::default()).await?;
    let ddl_base_v45 = SQL_NUCLEO_046.replace("area_trabalho", "area_legada");
    let mut conn = legado.pool.acquire().await?;
    sqlx::raw_sql(&ddl_base_v45).execute(&mut *conn).await?;
    sqlx::raw_sql(
        r#"
        CREATE TABLE eventos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            nome TEXT NOT NULL,
            dados TEXT NOT NULL DEFAULT '{}',
            origem TEXT NOT NULL DEFAULT '',
            conversa_id INTEGER,
            disparos INTEGER NOT NULL DEFAULT 0,
            em INTEGER NOT NULL
        );
        CREATE TABLE vinculos_fk_teste (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL REFERENCES pessoas(email)
        );
        PRAGMA foreign_keys = OFF;
        INSERT INTO pessoas (email, nome, area_legada, criado_em, visto_em)
            VALUES ('leo@exemplo.com', 'Leo', 'trabalho', 100, 200);
        -- Violação proposital de FK (email inexistente): passa em quick_check,
        -- mas falha em conferir_integridade (PRAGMA foreign_key_check) no fim da migração.
        INSERT INTO vinculos_fk_teste (id, email)
            VALUES (1, 'inexistente@exemplo.com');
        INSERT INTO eventos (email, nome, dados, em)
            VALUES ('leo@exemplo.com', 'teste.fk', '{}', 300);
        PRAGMA user_version = 45;
        "#,
    )
    .execute(&mut *conn)
    .await?;
    drop(conn);
    legado.pool.close().await;

    let dir_destino = tmp.path().join("destino-falha-fk");
    let err = migrar_legado_para_split(&origem_fk, &dir_destino)
        .await
        .err()
        .ok_or("migração com FK quebrada deveria falhar")?;
    assert_eq!(err.status, 500);
    assert!(
        err.mensagem.contains("foreign_key_check"),
        "erro inesperado: {}",
        err.mensagem
    );

    // Todos os três bancos e respectivos sidecars -wal/-shm devem ter sido removidos
    for nome in ["nucleo.db", "eventos.db", "busca.db"] {
        for sufixo in ["", "-wal", "-shm"] {
            let arq = dir_destino.join(format!("{nome}{sufixo}"));
            assert!(
                fs::symlink_metadata(&arq).is_err(),
                "arquivo parcial não foi limpo após falha: {}",
                arq.display()
            );
        }
    }

    // Snapshot pré-migração em backups/ é preservado
    let dir_backups = dir_destino.join("backups");
    let backups: Vec<_> = fs::read_dir(&dir_backups)?
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("db"))
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "snapshot pré-migração deveria ser preservado"
    );

    // Após corrigir a origem, nova tentativa no mesmo dir_destino funciona sem conflito
    let legado_fix = abrir_banco(origem_str, OpcoesBanco::default()).await?;
    sqlx::raw_sql("DELETE FROM vinculos_fk_teste WHERE id = 1;")
        .execute(&legado_fix.pool)
        .await?;
    legado_fix.pool.close().await;

    let (conj, resumo) = migrar_legado_para_split(&origem_fk, &dir_destino).await?;
    assert_eq!(resumo.versao_nucleo, VERSAO_ESQUEMA_NUCLEO);
    #[cfg(unix)]
    {
        for nome in ["nucleo.db", "eventos.db", "busca.db"] {
            let base = dir_destino.join(nome);
            assert_eq!(fs::metadata(&base)?.permissions().mode() & 0o777, 0o600);
            for sufixo in ["-wal", "-shm"] {
                let sc = dir_destino.join(format!("{nome}{sufixo}"));
                if let Ok(m) = fs::symlink_metadata(&sc) {
                    assert_eq!(m.permissions().mode() & 0o777, 0o600);
                }
            }
        }
    }
    conj.fechar().await;

    Ok(())
}

#[test]
fn topicos_recusa_arquivos_acima_do_teto_sem_alocar_inteiro() -> Res {
    let tmp = tempfile::tempdir()?;
    let pasta_agente = tmp.path().join("agente-limites");
    let pasta_topicos = pasta_agente.join("topicos");
    fs::create_dir_all(&pasta_topicos)?;

    // Limites exatos devem ser aceitos
    fs::write(pasta_agente.join("AGENTS.md"), "n".repeat(TETO_NUCLEO))?;
    fs::write(pasta_topicos.join("subir.md"), "t".repeat(TETO_TOPICO))?;
    assert_eq!(carregar_nucleo(&pasta_agente)?.len(), TETO_NUCLEO);
    assert_eq!(carregar_topico(&pasta_agente, "subir")?.len(), TETO_TOPICO);

    // Tópico 1 byte acima de TETO_TOPICO é recusado com entrada_invalida (400)
    fs::write(pasta_topicos.join("drive.md"), "t".repeat(TETO_TOPICO + 1))?;
    let err_topico = carregar_topico(&pasta_agente, "drive")
        .err()
        .ok_or("tópico acima de TETO_TOPICO deveria ser recusado")?;
    assert_eq!(err_topico.status, 400);

    // Arquivo esparso gigante (64 MiB) como tópico é recusado pelo teto sem alocar inteiro
    let arq_gigante = pasta_topicos.join("wiki.md");
    let f = fs::File::create(&arq_gigante)?;
    f.set_len(64 * 1024 * 1024)?;
    drop(f);
    let err_gigante = carregar_topico(&pasta_agente, "wiki")
        .err()
        .ok_or("tópico gigante deveria ser recusado")?;
    assert_eq!(err_gigante.status, 400);

    // AGENTS.md acima de TETO_NUCLEO (inclusive arquivo esparso gigante) é recusado com 400
    let pasta_nucleo_grande = tmp.path().join("agente-nucleo-gigante");
    fs::create_dir_all(&pasta_nucleo_grande)?;
    let f_n = fs::File::create(pasta_nucleo_grande.join("AGENTS.md"))?;
    f_n.set_len((TETO_NUCLEO as u64) + 1)?;
    drop(f_n);
    let err_nucleo = carregar_nucleo(&pasta_nucleo_grande)
        .err()
        .ok_or("AGENTS.md acima de TETO_NUCLEO deveria ser recusado")?;
    assert_eq!(err_nucleo.status, 400);

    Ok(())
}

#[test]
fn ssrf_bloqueia_faixas_ipv4_ipv6_mapeados_credenciais_e_hosts_internos() -> Res {
    use std::net::IpAddr;

    // Todos os IPs privados/reservados obrigatórios (IPv4, IPv6 e IPv4-mapped IPv6)
    let bloqueados = [
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "192.0.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "febf::1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:100.64.0.1",
        "::ffff:198.18.0.1",
        "::ffff:0:127.0.0.1",
        "::ffff:0:93.184.216.34",
        "2001:db8::1",
        "2001::1",
        "64:ff9b::1",
        "ff02::1",
    ];
    for texto in bloqueados {
        let ip: IpAddr = texto.parse()?;
        assert!(
            ip_privado_ou_reservado(ip),
            "IP privado/reservado deveria ser bloqueado: {texto}"
        );
        let url = match ip {
            IpAddr::V4(_) => format!("http://{texto}/teste"),
            IpAddr::V6(_) => format!("http://[{texto}]/teste"),
        };
        let err = validar_url_sintaxe(&url)
            .err()
            .ok_or_else(|| format!("URL com IP {texto} deveria ser bloqueada"))?;
        assert_eq!(err.status, 400);
    }

    // IPs públicos legítimos são aceitos
    for texto in [
        "93.184.216.34",
        "1.1.1.1",
        "8.8.8.8",
        "2606:2800:220:1:248:1893:25c8:1946",
    ] {
        let ip: IpAddr = texto.parse()?;
        assert!(
            !ip_privado_ou_reservado(ip),
            "IP público não deveria ser bloqueado: {texto}"
        );
    }

    // Hosts internos, credenciais, esquemas proibidos e caracteres de controle
    for host in [
        "localhost",
        "sub.localhost",
        "impressora.local",
        "servico.internal",
        "metadata.google.internal",
        "roteador.home.arpa",
    ] {
        assert!(host_interno(host), "host interno deveria bloquear: {host}");
    }
    for url_ruim in [
        "http://user:pass@exemplo.com/a",
        "https://user@exemplo.com/a",
        "file:///etc/passwd",
        "ftp://exemplo.com/arquivo",
        "gopher://exemplo.com/1",
        "http://localhost/admin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://exemplo.com/a\0b",
        "http://exemplo.com/a\r\nX-Injected: 1",
        "http://93.184.216.34:0/teste",
        "http://exemplo.com:0/teste",
        "http://",
        "",
    ] {
        let err = validar_url_sintaxe(url_ruim)
            .err()
            .ok_or_else(|| format!("URL proibida deveria falhar: {url_ruim:?}"))?;
        assert_eq!(err.status, 400, "URL {url_ruim:?} deve devolver 400");
    }

    Ok(())
}

#[tokio::test]
async fn ssrf_dns_pinning_rebinding_redirects_e_teto_corpo_413() -> Res {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // 1. DNS misto (público + privado) deve ser recusado (todos os IPs precisam ser públicos)
    struct DnsMapa {
        mapa: HashMap<String, Vec<IpAddr>>,
        chamadas: Arc<AtomicUsize>,
    }
    impl ResolvedorDns for DnsMapa {
        fn resolver<'a>(
            &'a self,
            host: &'a str,
            porta: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            let ips = self.mapa.get(host).cloned();
            Box::pin(async move {
                let Some(lista) = ips else {
                    return Err(Recusa::entrada_invalida(format!(
                        "host desconhecido {host}"
                    )));
                };
                Ok(lista
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, porta))
                    .collect())
            })
        }
    }

    let ip_pub: IpAddr = "93.184.216.34".parse()?;
    let chamadas_misto = Arc::new(AtomicUsize::new(0));
    let dns_misto = DnsMapa {
        mapa: HashMap::from([
            (
                "misto-v4.exemplo".into(),
                vec![ip_pub, IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            (
                "misto-v6.exemplo".into(),
                vec![ip_pub, "::ffff:169.254.169.254".parse()?],
            ),
            ("publico.exemplo".into(), vec![ip_pub]),
        ]),
        chamadas: Arc::clone(&chamadas_misto),
    };

    assert_eq!(
        resolver_e_validar_url_com("http://misto-v4.exemplo/x", &dns_misto)
            .await
            .err()
            .ok_or("misto v4 deveria falhar")?
            .status,
        400
    );
    assert_eq!(
        resolver_e_validar_url_com("http://misto-v6.exemplo/x", &dns_misto)
            .await
            .err()
            .ok_or("misto v6 deveria falhar")?
            .status,
        400
    );

    // 2. DNS pinning + servidor TCP real local (conector redireciona apenas o transporte de teste
    // para o listener local depois que a guarda SSRF validou e pinou o IP público 93.184.216.34).
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let porta_local = listener.local_addr()?.port();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let linha = req.lines().next().unwrap_or("");
                let caminho = linha.split_whitespace().nth(1).unwrap_or("/");
                let resp: Vec<u8> = match caminho {
                    "/ok" => b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nola mundo!".to_vec(),
                    "/chunked" => b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n<h1>O\r\n6\r\nk</h1>\r\n0\r\n\r\n".to_vec(),
                    "/redir-loopback" => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{porta_local}/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ).into_bytes(),
                    "/redir-metadata" => b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-v6map" => b"HTTP/1.1 302 Found\r\nLocation: http://[::ffff:127.0.0.1]/segredo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/redir-publico" => b"HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/loop" => b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/grande-cl" => {
                        let corpo = "A".repeat(4096);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                            corpo.len()
                        ).into_bytes()
                    }
                    "/grande-chunked" => {
                        let chunk = "B".repeat(2048);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
                            chunk.len()
                        ).into_bytes()
                    }
                    _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                };
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    struct ConectorTesteLocal {
        porta_local: u16,
        ips_vistos: Arc<std::sync::Mutex<Vec<IpAddr>>>,
    }
    impl ConectorTransporte for ConectorTesteLocal {
        fn conectar<'a>(
            &'a self,
            destino: &'a DestinoPinado,
            _timeout: Duration,
        ) -> FutConectar<'a> {
            let ip_pinado = destino.ips_fixados[0].ip();
            if let Ok(mut g) = self.ips_vistos.lock() {
                g.push(ip_pinado);
            }
            let porta = self.porta_local;
            Box::pin(async move {
                let s = TcpStream::connect(("127.0.0.1", porta))
                    .await
                    .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
                Ok(Box::new(s) as Box<dyn FluxoHttp>)
            })
        }
    }

    // DNS rebinding: 1ª resolução devolve IP público, 2ª devolveria 127.0.0.1; a requisição simples
    // deve resolver 1 única vez e usar o IP pinado 93.184.216.34 sem segunda consulta DNS.
    struct DnsRebinding {
        chamadas: Arc<AtomicUsize>,
        ip_publico: IpAddr,
    }
    impl ResolvedorDns for DnsRebinding {
        fn resolver<'a>(
            &'a self,
            _host: &'a str,
            porta: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
            let n = self.chamadas.fetch_add(1, Ordering::SeqCst);
            let ip = if n == 0 {
                self.ip_publico
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
        }
    }

    let ips_vistos = Arc::new(std::sync::Mutex::new(Vec::new()));
    let conector = ConectorTesteLocal {
        porta_local,
        ips_vistos: Arc::clone(&ips_vistos),
    };
    let opc = OpcoesBuscaHttp {
        timeout_ms: 5_000,
        max_bytes: 1024,
        max_redirects: 3,
        ..OpcoesBuscaHttp::default()
    };

    // 2a. DNS rebinding em requisição direta (1 resolução, IP pinado usado)
    let calls_reb = Arc::new(AtomicUsize::new(0));
    let dns_reb = DnsRebinding {
        chamadas: Arc::clone(&calls_reb),
        ip_publico: ip_pub,
    };
    let r_ok =
        buscar_http_seguro_com("http://rebind.exemplo/ok", &opc, &dns_reb, &conector).await?;
    assert_eq!(r_ok.status, 200);
    assert_eq!(r_ok.corpo, b"ola mundo!");
    assert_eq!(
        calls_reb.load(Ordering::SeqCst),
        1,
        "DNS pinning deve resolver apenas uma vez por salto"
    );

    // 2b. DNS rebinding num redirect (2º salto revalida DNS e bloqueia 127.0.0.1!)
    let calls_reb2 = Arc::new(AtomicUsize::new(0));
    let dns_reb2 = DnsRebinding {
        chamadas: Arc::clone(&calls_reb2),
        ip_publico: ip_pub,
    };
    let err_reb_redir = buscar_http_seguro_com(
        "http://rebind.exemplo/redir-publico",
        &opc,
        &dns_reb2,
        &conector,
    )
    .await
    .err()
    .ok_or("rebinding no redirect deveria ser bloqueado")?;
    assert_eq!(err_reb_redir.status, 400);

    // 2c. Chunked OK e redirect público OK
    let r_chunked = buscar_http_seguro_com(
        "http://publico.exemplo/chunked",
        &opc,
        &dns_misto,
        &conector,
    )
    .await?;
    assert_eq!(r_chunked.corpo, b"<h1>Ok</h1>");
    let r_redir = buscar_http_seguro_com(
        "http://publico.exemplo/redir-publico",
        &opc,
        &dns_misto,
        &conector,
    )
    .await?;
    assert_eq!(r_redir.corpo, b"ola mundo!");

    // 2d. Redirect para loopback, metadata AWS e IPv4-mapped IPv6 bloqueados (400)
    for rota in ["/redir-loopback", "/redir-metadata", "/redir-v6map"] {
        let err = buscar_http_seguro_com(
            &format!("http://publico.exemplo{rota}"),
            &opc,
            &dns_misto,
            &conector,
        )
        .await
        .err()
        .ok_or_else(|| format!("redirect {rota} deveria ser bloqueado"))?;
        assert_eq!(err.status, 400, "redirect {rota} deve retornar 400");
    }

    // 2e. Loop acima de max_redirects -> 502
    let err_loop =
        buscar_http_seguro_com("http://publico.exemplo/loop", &opc, &dns_misto, &conector)
            .await
            .err()
            .ok_or("loop de redirect deveria falhar")?;
    assert_eq!(err_loop.status, 502);

    // 2f. Corpo acima de max_bytes (Content-Length e chunked streaming) -> 413
    for rota in ["/grande-cl", "/grande-chunked"] {
        let err = buscar_http_seguro_com(
            &format!("http://publico.exemplo{rota}"),
            &opc,
            &dns_misto,
            &conector,
        )
        .await
        .err()
        .ok_or_else(|| format!("corpo grande {rota} deveria devolver 413"))?;
        assert_eq!(err.status, 413, "{rota} deve devolver 413");
    }

    // Nenhum endereço privado jamais foi passado ao conector
    if let Ok(vistos) = ips_vistos.lock() {
        assert!(!vistos.is_empty());
        assert!(vistos.iter().all(|ip| !ip_privado_ou_reservado(*ip)));
    }

    srv.abort();
    Ok(())
}

#[tokio::test]
async fn ssrf_header_injection_framing_ambiguo_downgrade_https_e_status_300_304() -> Res {
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::pin::Pin;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct DnsPublico(IpAddr);
    impl ResolvedorDns for DnsPublico {
        fn resolver<'a>(
            &'a self,
            _host: &'a str,
            porta: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
            let ip = self.0;
            Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
        }
    }

    struct ConectorLocal(u16);
    impl ConectorTransporte for ConectorLocal {
        fn conectar<'a>(
            &'a self,
            _destino: &'a DestinoPinado,
            _timeout: Duration,
        ) -> FutConectar<'a> {
            let porta = self.0;
            Box::pin(async move {
                let s = TcpStream::connect(("127.0.0.1", porta))
                    .await
                    .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
                Ok(Box::new(s) as Box<dyn FluxoHttp>)
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let porta = listener.local_addr()?.port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let caminho = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp: &[u8] = match caminho {
                    "/te-e-cl" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    "/cl-conflito" => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
                    "/cl-invalido" => b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello",
                    "/te-gzip" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
                    "/chunk-sem-crlf" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
                    "/cl-sobra-extra" => b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloEXTRA_BYTES",
                    "/status-300" => b"HTTP/1.1 300 Multiple Choices\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n",
                    "/status-304" => b"HTTP/1.1 304 Not Modified\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n",
                    "/downgrade" => b"HTTP/1.1 302 Found\r\nLocation: http://publico.exemplo/ok\r\nContent-Length: 0\r\n\r\n",
                    _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                };
                let _ = sock.write_all(resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dns = DnsPublico("93.184.216.34".parse()?);
    let conector = ConectorLocal(porta);
    let opc_base = OpcoesBuscaHttp {
        timeout_ms: 5_000,
        max_bytes: 1024,
        max_redirects: 3,
        ..OpcoesBuscaHttp::default()
    };

    // 1. Header injection via CRLF ou NUL em User-Agent / Accept -> 400
    for ruim in ["Bot\r\nX-Evil: 1", "Bot\nX-Evil: 1", "Bot\0null"] {
        let mut o_ua = opc_base.clone();
        o_ua.user_agent = ruim.into();
        let err = buscar_http_seguro_com("http://publico.exemplo/ok", &o_ua, &dns, &conector)
            .await
            .err()
            .ok_or("user_agent malicioso deveria falhar")?;
        assert_eq!(err.status, 400);

        let mut o_ac = opc_base.clone();
        o_ac.accept = ruim.into();
        let err2 = buscar_http_seguro_com("http://publico.exemplo/ok", &o_ac, &dns, &conector)
            .await
            .err()
            .ok_or("accept malicioso deveria falhar")?;
        assert_eq!(err2.status, 400);
    }

    // 2. Framing HTTP ambíguo / inválido -> 502
    for rota in [
        "/te-e-cl",
        "/cl-conflito",
        "/cl-invalido",
        "/te-gzip",
        "/chunk-sem-crlf",
    ] {
        let err = buscar_http_seguro_com(
            &format!("http://publico.exemplo{rota}"),
            &opc_base,
            &dns,
            &conector,
        )
        .await
        .err()
        .ok_or_else(|| format!("framing inválido {rota} deveria falhar"))?;
        assert_eq!(err.status, 502, "{rota} deveria retornar 502");
    }

    // 3. Content-Length com sobra extra no mesmo pacote TCP trunca exatamente em Content-Length
    let r_trunc = buscar_http_seguro_com(
        "http://publico.exemplo/cl-sobra-extra",
        &opc_base,
        &dns,
        &conector,
    )
    .await?;
    assert_eq!(r_trunc.corpo, b"hello");

    // 4. Status 300 e 304 não são seguidos como redirect -> 502
    for rota in ["/status-300", "/status-304"] {
        let err = buscar_http_seguro_com(
            &format!("http://publico.exemplo{rota}"),
            &opc_base,
            &dns,
            &conector,
        )
        .await
        .err()
        .ok_or_else(|| format!("status {rota} não deveria seguir redirect"))?;
        assert_eq!(err.status, 502, "{rota} deveria retornar 502");
    }

    // 5. Downgrade https:// -> http:// em redirect bloqueado com 400
    let err_down = buscar_http_seguro_com(
        "https://publico.exemplo/downgrade",
        &opc_base,
        &dns,
        &conector,
    )
    .await
    .err()
    .ok_or("downgrade https -> http deveria ser bloqueado")?;
    assert_eq!(err_down.status, 400);

    srv.abort();
    Ok(())
}

#[tokio::test]
async fn ssrf_post_seguro_bloqueia_porta_arbitraria_crlf_e_entrega_payload_sem_redirect() -> Res {
    use nucleo_fundacao::ssrf::{
        ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, OpcoesPostHttp, ResolvedorDns,
        enviar_post_http_seguro_com,
    };
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct DnsFixoPost {
        ip: IpAddr,
    }
    impl ResolvedorDns for DnsFixoPost {
        fn resolver<'a>(
            &'a self,
            _host: &'a str,
            porta: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
            let ip = self.ip;
            Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
        }
    }

    struct ConectorPostLoopback {
        porta_real: u16,
    }
    impl ConectorTransporte for ConectorPostLoopback {
        fn conectar<'a>(
            &'a self,
            _destino: &'a DestinoPinado,
            _timeout: Duration,
        ) -> FutConectar<'a> {
            let porta = self.porta_real;
            Box::pin(async move {
                let s = TcpStream::connect(("127.0.0.1", porta))
                    .await
                    .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
                Ok(Box::new(s) as Box<dyn FluxoHttp>)
            })
        }
    }

    let ouvinte = TcpListener::bind("127.0.0.1:0").await?;
    let porta_real = ouvinte.local_addr()?.port();
    let recebido = Arc::new(Mutex::new(String::new()));
    let recebido_srv = Arc::clone(&recebido);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = ouvinte.accept().await else {
                break;
            };
            let reg = Arc::clone(&recebido_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let texto = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = if texto.starts_with("POST /redir ") {
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/interno\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    if let Ok(mut g) = reg.lock() {
                        *g = texto;
                    }
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec()
                };
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dns = DnsFixoPost {
        ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    };
    let conector = ConectorPostLoopback { porta_real };

    // 1. Porta arbitrária (8080) bloqueada por padrão
    let err_porta = enviar_post_http_seguro_com(
        "http://hook.publico.exemplo:8080/gancho",
        b"{}",
        &OpcoesPostHttp::default(),
        &dns,
        &conector,
    )
    .await
    .err()
    .ok_or("porta 8080 deveria ser bloqueada")?;
    assert_eq!(err_porta.status, 400);

    // 2. CRLF em cabeçalho extra bloqueado
    let opc_crlf = OpcoesPostHttp {
        cabecalhos_extras: vec![(
            "X-Webhook-Signature".to_owned(),
            "abc\r\nX-Evil: 1".to_owned(),
        )],
        ..OpcoesPostHttp::default()
    };
    let err_crlf = enviar_post_http_seguro_com(
        "http://hook.publico.exemplo/gancho",
        b"{}",
        &opc_crlf,
        &dns,
        &conector,
    )
    .await
    .err()
    .ok_or("CRLF deveria ser bloqueado")?;
    assert_eq!(err_crlf.status, 400);

    // 3. Redirect 302 não é seguido (retorna 302 direto sem vazar body)
    let r_redir = enviar_post_http_seguro_com(
        "http://hook.publico.exemplo/redir",
        b"{\"segredo\":1}",
        &OpcoesPostHttp::default(),
        &dns,
        &conector,
    )
    .await?;
    assert_eq!(r_redir.status, 302);

    // 4. POST válido com assinatura HMAC no cabeçalho entrega intacto
    let opc_ok = OpcoesPostHttp {
        cabecalhos_extras: vec![(
            "X-Webhook-Signature".to_owned(),
            "sha256=deadbeef".to_owned(),
        )],
        ..OpcoesPostHttp::default()
    };
    let r_ok = enviar_post_http_seguro_com(
        "http://hook.publico.exemplo/gancho",
        b"{\"evento\":\"externo.teste\"}",
        &opc_ok,
        &dns,
        &conector,
    )
    .await?;
    assert_eq!(r_ok.status, 200);
    assert_eq!(r_ok.corpo, b"{\"ok\":true}");
    let capturado = recebido.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(capturado.contains("X-Webhook-Signature: sha256=deadbeef"));
    assert!(capturado.contains("{\"evento\":\"externo.teste\"}"));

    srv.abort();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn bancos_preserva_0700_ao_abrir_reabrir_e_tirar_snapshot() -> Res {
    use nucleo_fundacao::banco::snapshot_antes_de_migrar;
    use nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz;

    let tmp = tempfile::tempdir()?;
    let dir_bancos = tmp.path().join("bancos");
    fs::create_dir_all(&dir_bancos)?;
    fs::set_permissions(&dir_bancos, fs::Permissions::from_mode(0o700))?;

    // 1. Abertura sobre bancos/ já 0700 nunca afrouxa para 0750.
    let conj = abrir_conjunto_bancos(&dir_bancos).await?;
    assert_eq!(
        fs::symlink_metadata(&dir_bancos)?.permissions().mode() & 0o777,
        0o700,
        "abrir_conjunto_bancos deve manter bancos/ em 0700"
    );

    // 2. Snapshot pré-migração cria bancos/backups/ preservando 0700 em ambos.
    let mut conn = conj.nucleo.pool.acquire().await?;
    let snap = snapshot_antes_de_migrar(
        &mut conn,
        &dir_bancos.join("nucleo.db"),
        VERSAO_ESQUEMA_NUCLEO,
        VERSAO_ESQUEMA_NUCLEO + 1,
    )
    .await?;
    drop(conn);
    assert!(snap.caminho.is_file());
    assert_eq!(
        fs::symlink_metadata(&dir_bancos)?.permissions().mode() & 0o777,
        0o700,
        "snapshot_antes_de_migrar deve manter bancos/ em 0700"
    );
    assert_eq!(
        fs::symlink_metadata(dir_bancos.join("backups"))?
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "bancos/backups/ deve permanecer 0700"
    );
    conj.fechar().await;

    // 3. Reabertura subsequente preserva 0700 (sem degradar para 0750).
    let conj2 = abrir_conjunto_bancos_com_raiz(&dir_bancos, None).await?;
    assert_eq!(
        fs::symlink_metadata(&dir_bancos)?.permissions().mode() & 0o777,
        0o700,
        "2ª abertura deve manter bancos/ em 0700"
    );
    conj2.fechar().await;

    // 4. Pasta criada mais aberta (0755) é endurecida para 0700.
    let dir_aberto = tmp.path().join("bancos-aberto");
    fs::create_dir_all(&dir_aberto)?;
    fs::set_permissions(&dir_aberto, fs::Permissions::from_mode(0o755))?;
    let conj3 = abrir_conjunto_bancos(&dir_aberto).await?;
    assert_eq!(
        fs::symlink_metadata(&dir_aberto)?.permissions().mode() & 0o777,
        0o700
    );
    conj3.fechar().await;
    Ok(())
}

#[tokio::test]
async fn migracao_somente_nucleo_nao_confere_eventos_no_boot_mas_confere_nucleo() -> Res {
    use nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz_e_integridade;
    use sqlx::Connection;
    use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

    // 1. Inicializa o conjunto completo no disco e fecha.
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("bancos");
    let conj = abrir_conjunto_bancos(&dir).await?;
    conj.fechar().await;

    // 2. Injeta uma violação de FK isolada em `eventos.db` (sem mexer no user_version de eventos).
    //    Se `conferir_integridade(&eventos.pool)` rodar no boot, falhará em `foreign_key_check`.
    let mut conn_ev = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(dir.join("eventos.db"))
            .foreign_keys(false),
    )
    .await?;
    sqlx::Executor::execute(
        &mut conn_ev,
        sqlx::raw_sql(
            "CREATE TABLE _teste_fk_pai (id INTEGER PRIMARY KEY);
             CREATE TABLE _teste_fk_filho (id INTEGER PRIMARY KEY, pai_id INTEGER NOT NULL REFERENCES _teste_fk_pai(id));
             INSERT INTO _teste_fk_filho (id, pai_id) VALUES (1, 999);",
        ),
    )
    .await?;
    conn_ev.close().await?;

    // 3. Regride apenas `nucleo.db` da última versão (125 -> 124) para forçar migração só em `nucleo.db`.
    let mut conn_n = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(dir.join("nucleo.db"))
            .foreign_keys(false),
    )
    .await?;
    sqlx::Executor::execute(
        &mut conn_n,
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS proxies_provedor_itens;
             DROP TABLE IF EXISTS proxies_provedores;
             PRAGMA user_version = 124;",
        ),
    )
    .await?;
    conn_n.close().await?;

    // 4. Com `conferir_no_boot = false`, apenas `nucleo.db` migrou e é conferido no boot;
    //    `eventos.db` (que não migrou) não bloqueia o boot (evita scan de multi-GiB / HTTP 524).
    let conj_mig = abrir_conjunto_bancos_com_raiz_e_integridade(&dir, None, false).await?;
    assert!(
        !conj_mig.nucleo.snapshots.is_empty(),
        "nucleo.db deve ter migrado (124 -> 125) com snapshot"
    );
    assert!(
        conj_mig.eventos.snapshots.is_empty(),
        "eventos.db não teve migração pendente"
    );
    conj_mig.fechar().await;

    // 5. Contraprova A: com `conferir_no_boot = true`, `eventos.db` é conferido no boot e falha.
    let err_ev = abrir_conjunto_bancos_com_raiz_e_integridade(&dir, None, true)
        .await
        .err()
        .ok_or("conferir_no_boot=true deveria falhar com violação de FK em eventos.db")?;
    assert!(
        err_ev.mensagem.contains("foreign_key_check"),
        "esperava falha em foreign_key_check, veio: {}",
        err_ev.mensagem
    );

    // 6. Contraprova B: se o próprio banco que migrou (`nucleo.db`) tiver violação de FK,
    //    mesmo com `conferir_no_boot = false` o boot falha fechado.
    let tmp2 = tempfile::tempdir()?;
    let dir2 = tmp2.path().join("bancos");
    let conj2 = abrir_conjunto_bancos(&dir2).await?;
    conj2.fechar().await;

    let mut conn_n2 = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(dir2.join("nucleo.db"))
            .foreign_keys(false),
    )
    .await?;
    sqlx::Executor::execute(
        &mut conn_n2,
        sqlx::raw_sql(
            "CREATE TABLE _teste_fk_pai_n (id INTEGER PRIMARY KEY);
             CREATE TABLE _teste_fk_filho_n (id INTEGER PRIMARY KEY, pai_id INTEGER NOT NULL REFERENCES _teste_fk_pai_n(id));
             INSERT INTO _teste_fk_filho_n (id, pai_id) VALUES (1, 999);
             DROP TABLE IF EXISTS proxies_provedor_itens;
             DROP TABLE IF EXISTS proxies_provedores;
             PRAGMA user_version = 124;",
        ),
    )
    .await?;
    conn_n2.close().await?;

    let err_n = abrir_conjunto_bancos_com_raiz_e_integridade(&dir2, None, false)
        .await
        .err()
        .ok_or("nucleo.db que acabou de migrar deve ser conferido no boot e falhar")?;
    assert!(
        err_n.mensagem.contains("foreign_key_check"),
        "esperava falha em foreign_key_check para nucleo.db, veio: {}",
        err_n.mensagem
    );
    Ok(())
}
