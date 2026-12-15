//! Testes de integração e domínio do Passo A do 1º corte do ECC (`CADERNO-5` v1.3 + `TESTES.md` v4
//! `P10-Habilidades` + Nota B1):
//! - `TC5-11`: licença SPDX por item (aprovadas, vedadas `AGPL`/`GPL` incl. compostas, bloqueadas
//!   `CC-BY-SA`/`LGPL`/`MPL`/`NOASSERTION` + aceite Nível 3 com aparelho `admin` em qualquer escopo),
//!   seleção explícita `C5-33.3`, tetos globais `<= 60 MiB`/`<= 2.000` antes da seleção e URL sem `@`;
//! - `TC5-29`: pacote misto (herança raiz `MIT` + override/conflito por item), atomicidade fail-closed
//!   no SQLite (`habilidades_quarentena` CAS + `habilidades_instaladas`), verificação de integridade
//!   somente leitura (`integra | alterada | incompleta | manifesto_invalido`) sem oráculo `C5-04`, e
//!   desinstalação limpa autoritativa ignorando `.nucleo-habilidade.json` adulterado, preservando
//!   órfãos e limpando projeções de adaptadores (`C5-31.2`);
//! - `TC5-15`: idempotência `2x` do DDL SQLite §8.1, migração legada e todos os `CHECK`s (incluindo
//!   Nota B1 `CHECK (terceiro = 0 OR trim(commit_sha) != '')`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea,
};
use nucleo_arquivos_eventos::c5::habilidades::{
    AlvoDiscoHabilidade, CamadaHabilidade, ClassificacaoItemPacote, ClassificacaoLicencaSpdx,
    ContextoInstalacaoHabilidade, ContextoInstalacaoPacoteHabilidades, EntradaArquivoPacote,
    EscopoAlvoHabilidade, EstadoIntegridadeHabilidade, InstalacaoExistenteHabilidade,
    LICENCA_SPDX_NOASSERTION, LICENCAS_SPDX_APROVADAS, LIMITE_ARQUIVOS_HABILIDADE,
    LIMITE_BYTES_HABILIDADE, MAX_PROFUNDIDADE_HABILIDADE, MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE,
    MOTIVO_BLOQUEIO_LICENCA_VEDADA, ManifestoHabilidadeLocal, ModoQuarentenaHabilidade,
    NOME_MANIFESTO_HABILIDADE, OrigemHabilidade, OrigemInstalacaoHabilidade,
    PedidoInspecaoHabilidade, PedidoInspecaoPacoteHabilidades, PedidoInstalacaoHabilidade,
    PedidoInstalacaoPacoteHabilidades, PlanoDesinstalacaoHabilidade,
    RegistroAutoritativoHabilidade, SLUGS_FABRICA, TipoDivergenciaIntegridade, TipoEntradaPacote,
    avaliar_instalacao_habilidade, calcular_resumo_sha256, classificar_licenca_spdx,
    detectar_licenca_de_texto_license, executar_desinstalacao_habilidade_disco,
    inspecionar_pacote_habilidade, inspecionar_pacote_seletivo_habilidades,
    ler_estado_disco_habilidade, parsear_skill_md, planejar_desinstalacao_habilidade,
    serializar_manifesto_habilidade_local, validar_lista_itens_rel, validar_origem_url_habilidade,
    validar_url_repositorio_habilidade,
};
use nucleo_arquivos_eventos::c5::repositorio::{
    RepositorioC5, aplicar_esquema_nucleo_c5, aplicar_esquema_nucleo_c5_estrito,
};
use nucleo_arquivos_eventos::c5::{PapelConta, TipoAtor, sha256_hex};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use tempfile::TempDir;

type Res = Result<(), Box<dyn std::error::Error>>;

const AGORA: i64 = 1_796_200_000;
const AREA_A: &str = "area-ecc-a";
const AREA_B: &str = "area-ecc-b";
const COMMIT_EXEMPLO: &str = "4adeee601234567890abcdef1234567890abcdef";
const REPO_URL_EXEMPLO: &str = "https://github.com/exemplo/colecao-habilidades";

async fn abrir_pool(caminho: &Path) -> Result<SqlitePool, sqlx::Error> {
    let opcoes = SqliteConnectOptions::new()
        .filename(caminho)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15));
    SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opcoes)
        .await
}

async fn criar_ambiente() -> Result<(TempDir, RepositorioC5, SqlitePool), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let pool_nucleo = abrir_pool(&dir.path().join("nucleo.db")).await?;
    let pool_eventos = abrir_pool(&dir.path().join("eventos.db")).await?;
    let repo = RepositorioC5::novo(pool_nucleo.clone(), pool_eventos);
    repo.inicializar_esquemas().await?;
    // `areas_membros` referencia `auth_contas(pessoa)` na forma oficial da 049.
    for (pessoa, papel) in [
        ("leo", "administrador"),
        ("ana", "usuario"),
        ("leitor", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
                 senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'completo', 'ativa', 'local', \
                 '$argon2id$v=19$m=19456,t=2,p=1$c2FsdGVzdGU$aGFzaHRlc3Rl', ?3, ?3) \
             ON CONFLICT(pessoa) DO NOTHING",
        )
        .bind(pessoa)
        .bind(papel)
        .bind(AGORA)
        .execute(&pool_nucleo)
        .await?;
    }
    repo.garantir_area_minima(AREA_A, "Área ECC A", "areas/ecc-a", false, AGORA)
        .await?;
    repo.garantir_area_minima(AREA_B, "Área ECC B", "areas/ecc-b", false, AGORA)
        .await?;
    sqlx::query(
        "INSERT OR REPLACE INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) VALUES (?1, ?2, ?3, 'leo', ?4)",
    )
    .bind(AREA_A)
    .bind("ana")
    .bind("operador")
    .bind(AGORA)
    .execute(&pool_nucleo)
    .await?;
    sqlx::query(
        "INSERT OR REPLACE INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) VALUES (?1, ?2, ?3, 'leo', ?4)",
    )
    .bind(AREA_A)
    .bind("leitor")
    .bind("somente_leitura")
    .bind(AGORA)
    .execute(&pool_nucleo)
    .await?;
    Ok((dir, repo, pool_nucleo))
}

fn ctx_auth(
    papel_conta: PapelConta,
    tipo_ator: TipoAtor,
    escopo_acesso: EscopoAcessoConta,
    escopo_aparelho: EscopoAparelho,
    nivel3: bool,
    papel_area: Option<PapelArea>,
) -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: false,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: FetchSite::SameOrigin,
        tipo_ator,
        papel_conta,
        escopo_acesso,
        escopo_aparelho,
        nivel3_confirmado: nivel3,
        papel_area,
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

fn skill_md(slug: &str, versao: &str, licenca: Option<&str>, autor: Option<&str>) -> Vec<u8> {
    let mut s = format!("---\nname: {slug}\ndescription: Habilidade {slug}\nversion: {versao}\n");
    if let Some(lic) = licenca {
        s.push_str(&format!("license: {lic}\n"));
    }
    if let Some(a) = autor {
        s.push_str(&format!("author: {a}\n"));
    }
    s.push_str("---\n\n# Instruções\n\nConteúdo controlado.\n");
    s.into_bytes()
}

fn entrada_arq(caminho_rel: &str, conteudo: Vec<u8>) -> EntradaArquivoPacote {
    EntradaArquivoPacote {
        caminho_rel: caminho_rel.to_owned(),
        tipo: TipoEntradaPacote::Arquivo,
        tamanho_declarado: Some(conteudo.len() as u64),
        conteudo,
    }
}

fn texto_mit() -> Vec<u8> {
    b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software.\n".to_vec()
}

fn texto_gpl3() -> Vec<u8> {
    b"GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n".to_vec()
}

fn texto_agpl3() -> Vec<u8> {
    b"GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n".to_vec()
}

fn texto_lgpl3_puro() -> Vec<u8> {
    b"GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n".to_vec()
}

// =========================================================================
// 1. TC5-11 — Classificação SPDX, texto LICENSE* e conflito item × manifesto
// =========================================================================

#[test]
fn tc5_11_spdx_classificacao_exaustiva_e_normalizacao() -> Res {
    // Todas as 7 permissivas aprovadas passam sem bloqueio.
    for lic in LICENCAS_SPDX_APROVADAS {
        let res = classificar_licenca_spdx(lic);
        assert_eq!(res.classificacao, ClassificacaoLicencaSpdx::Aprovada);
        assert_eq!(res.licenca_spdx, *lic);
        assert!(res.bloqueado_motivo.is_none());
    }

    // Copyleft forte (`AGPL-*` / `GPL-*`), inclusive em expressões compostas, tabs e quebras de linha.
    for vedada in [
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "MIT/GPL-3.0-only",
        "MIT+AGPL-3.0",
        "(MIT OR GPL-2.0-only)",
        "Apache-2.0 AND GPL-3.0-only",
        "LGPL-2.1-only OR GPL-3.0-only",
        "gpl-3.0-only",
        "\tGPL-3.0-only",
        "MIT\nGPL-3.0-only",
        "MIT\rAGPL-3.0",
    ] {
        let res = classificar_licenca_spdx(vedada);
        assert_eq!(
            res.classificacao,
            ClassificacaoLicencaSpdx::Vedada,
            "esperava Vedada para '{vedada}'"
        );
        assert_eq!(
            res.bloqueado_motivo.as_deref(),
            Some(MOTIVO_BLOQUEIO_LICENCA_VEDADA)
        );
    }

    // Controles / tab / newline / M-73 em licenças permissivas NUNCA são aprovados -> NOASSERTION.
    for suja in ["\tMIT", "MIT\n", "MIT\r", "MIT\u{200B}", "MIT\u{202E}"] {
        let res = classificar_licenca_spdx(suja);
        assert_eq!(res.classificacao, ClassificacaoLicencaSpdx::RequerAceite);
        assert_eq!(res.licenca_spdx, LICENCA_SPDX_NOASSERTION);
        assert_eq!(
            res.bloqueado_motivo.as_deref(),
            Some(MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE)
        );
    }

    // Não-permissivas, compostas permissivas, ausentes e desconhecidas exigem aceite N3.
    for bloqueada in [
        "CC-BY-SA-4.0",
        "LGPL-2.1-only",
        "LGPL-3.0-only",
        "MPL-2.0",
        "MIT OR Apache-2.0",
        "NOASSERTION",
        "",
        "   ",
        "Proprietary-Custom-1.0",
    ] {
        let res = classificar_licenca_spdx(bloqueada);
        assert_eq!(
            res.classificacao,
            ClassificacaoLicencaSpdx::RequerAceite,
            "esperava RequerAceite para '{bloqueada}'"
        );
        assert_eq!(
            res.bloqueado_motivo.as_deref(),
            Some(MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE)
        );
        assert!(!res.licenca_spdx.trim().is_empty());
    }
    assert_eq!(
        classificar_licenca_spdx("").licenca_spdx,
        LICENCA_SPDX_NOASSERTION
    );
    assert_eq!(
        classificar_licenca_spdx("   ").licenca_spdx,
        LICENCA_SPDX_NOASSERTION
    );

    // Detecção de arquivo LICENSE*: LGPL pura fica LGPL-3.0-only; texto que combina LGPL + GPL
    // falha fechado como GPL-3.0-only (Vedada).
    assert_eq!(
        detectar_licenca_de_texto_license(std::str::from_utf8(&texto_mit())?).as_deref(),
        Some("MIT")
    );
    assert_eq!(
        detectar_licenca_de_texto_license(std::str::from_utf8(&texto_agpl3())?).as_deref(),
        Some("AGPL-3.0-only")
    );
    assert_eq!(
        detectar_licenca_de_texto_license(std::str::from_utf8(&texto_gpl3())?).as_deref(),
        Some("GPL-3.0-only")
    );
    assert_eq!(
        detectar_licenca_de_texto_license(std::str::from_utf8(&texto_lgpl3_puro())?).as_deref(),
        Some("LGPL-3.0-only")
    );
    assert_eq!(
        detectar_licenca_de_texto_license("Apache License\nVersion 2.0, January 2004").as_deref(),
        Some("Apache-2.0")
    );
    assert_eq!(
        detectar_licenca_de_texto_license("Creative Commons Attribution-ShareAlike 4.0").as_deref(),
        Some("CC-BY-SA-4.0")
    );
    assert_eq!(
        detectar_licenca_de_texto_license("Mozilla Public License Version 2.0").as_deref(),
        Some("MPL-2.0")
    );
    assert_eq!(
        detectar_licenca_de_texto_license("Licenca proprietaria fechada sem SPDX"),
        None
    );

    // Conflito fail-closed entre frontmatter `MIT` e arquivo `LICENSE` do próprio item.
    let ped = PedidoInspecaoHabilidade {
        ator_pessoa: "leo".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        origem: OrigemInstalacaoHabilidade::Arquivo,
        origem_ref: "pacote-conflito.zip".to_owned(),
        escopo_alvo: EscopoAlvoHabilidade::Pessoal,
        area_id: None,
        pasta_rel: None,
        autor_origem: None,
        origem_url: None,
        commit_sha: None,
    };
    let q_conflito_gpl = inspecionar_pacote_habilidade(
        &ped,
        &[
            entrada_arq(
                "SKILL.md",
                skill_md("conflito-gpl", "1.0.0", Some("MIT"), None),
            ),
            entrada_arq("LICENSE", texto_gpl3()),
        ],
        AGORA,
    )?;
    assert_eq!(
        q_conflito_gpl.relatorio.classificacao_licenca,
        ClassificacaoLicencaSpdx::Vedada
    );
    assert_eq!(
        q_conflito_gpl.relatorio.classificacao,
        ClassificacaoItemPacote::BloqueadoVedada
    );

    let q_conflito_custom = inspecionar_pacote_habilidade(
        &ped,
        &[
            entrada_arq(
                "SKILL.md",
                skill_md("conflito-custom", "1.0.0", Some("MIT"), None),
            ),
            entrada_arq("LICENSE.txt", b"Termos proprietarios customizados".to_vec()),
        ],
        AGORA,
    )?;
    assert_eq!(q_conflito_custom.licenca_spdx, LICENCA_SPDX_NOASSERTION);
    assert_eq!(
        q_conflito_custom.relatorio.classificacao_licenca,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    Ok(())
}

// =========================================================================
// 2. TC5-11 — Matriz de aceite N3 + aparelho `admin` em todos os 3 escopos
// =========================================================================

#[tokio::test]
async fn tc5_11_aceite_licenca_bloqueada_matriz_n3_todos_escopos() -> Res {
    let (_dir, repo, _pool) = criar_ambiente().await?;

    // 2.1 Vedada (`GPL-3.0-only` e `MIT/GPL-3.0-only`): SEMPRE 422, mesmo com Admin + aparelho admin + N3.
    for (slug, lic) in [
        ("skill-gpl", "GPL-3.0-only"),
        ("skill-composta-gpl", "MIT/GPL-3.0-only"),
        ("skill-composta-agpl", "MIT+AGPL-3.0"),
    ] {
        let q = inspecionar_pacote_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: format!("{slug}.zip"),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md(slug, "1.0.0", Some(lic), Some("Terceiro")),
            )],
            AGORA,
        )?;
        assert_eq!(
            q.relatorio.classificacao_licenca,
            ClassificacaoLicencaSpdx::Vedada
        );

        let err = avaliar_instalacao_habilidade(
            &q,
            &PedidoInstalacaoHabilidade {
                inspecao_id: q.inspecao_id.clone(),
                resumo_sha256: q.resumo_sha256.clone(),
                sobrescrever: false,
                aceitar_licenca_bloqueada: true,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 5,
                instalacao_existente: None,
            },
        );
        let Err(e) = err else {
            return Err(format!("licença vedada '{lic}' deveria ter sido recusada").into());
        };
        assert_eq!(e.status, 422);
        assert_eq!(e.codigo, "habilidade.licenca_vedada");
    }

    // 2.2 Bloqueada (`CC-BY-SA-4.0` e `NOASSERTION` por ausência): matriz nos 3 escopos (`pessoal`, `equipe`, `pasta`).
    let cenarios = [
        (
            "cc-pessoal",
            Some("CC-BY-SA-4.0"),
            "CC-BY-SA-4.0",
            EscopoAlvoHabilidade::Pessoal,
            None,
            None,
        ),
        (
            "noass-equipe",
            None,
            LICENCA_SPDX_NOASSERTION,
            EscopoAlvoHabilidade::Equipe,
            Some(AREA_A.to_owned()),
            None,
        ),
        (
            "lgpl-pasta",
            Some("LGPL-3.0-only"),
            "LGPL-3.0-only",
            EscopoAlvoHabilidade::Pasta,
            Some(AREA_A.to_owned()),
            Some("sub/projeto".to_owned()),
        ),
    ];

    for (idx, (slug, lic_opt, lic_esperada, escopo, area_id, pasta_rel)) in
        cenarios.into_iter().enumerate()
    {
        let q = repo
            .registrar_quarentena_habilidade(
                &PedidoInspecaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    tipo_ator: TipoAtor::Pessoa,
                    origem: OrigemInstalacaoHabilidade::Arquivo,
                    origem_ref: format!("{slug}.zip"),
                    escopo_alvo: escopo,
                    area_id,
                    pasta_rel,
                    autor_origem: Some("Autor Externo".to_owned()),
                    origem_url: Some("https://github.com/exemplo/skill-unica".to_owned()),
                    commit_sha: None,
                },
                &[entrada_arq(
                    "SKILL.md",
                    skill_md(slug, "1.0.0", lic_opt, None),
                )],
                &format!("/tmp/q-{slug}"),
                AGORA + idx as i64,
            )
            .await?;
        assert_eq!(q.licenca_spdx, lic_esperada);
        assert_eq!(
            q.relatorio.classificacao_licenca,
            ClassificacaoLicencaSpdx::RequerAceite
        );

        // Sem aceite -> 422 licenca_requer_aceite.
        let err_sem_aceite = repo
            .instalar_habilidade_da_quarentena(
                &PedidoInstalacaoHabilidade {
                    inspecao_id: q.inspecao_id.clone(),
                    resumo_sha256: q.resumo_sha256.clone(),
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
                    agora_s: AGORA + 10,
                    instalacao_existente: None,
                },
            )
            .await;
        assert_eq!(err_sem_aceite.as_ref().err().map(|e| e.status), Some(422));

        // Com aceite, mas violando qualquer requisito de C5-04.1.5 -> 403!
        let contextos_invalidos = [
            // Membro mesmo com aparelho admin + N3
            ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Membro,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 11,
                instalacao_existente: None,
            },
            // Servico
            ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Servico,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 11,
                instalacao_existente: None,
            },
            // Aparelho operacao (CM-13 exige admin!)
            ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Operacao,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 11,
                instalacao_existente: None,
            },
            // Aparelho leitura
            ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Leitura,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 11,
                instalacao_existente: None,
            },
            // Sem N3 confirmado
            ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: false,
                pode_escrever_area: true,
                agora_s: AGORA + 11,
                instalacao_existente: None,
            },
        ];
        for ctx_ruim in &contextos_invalidos {
            let err_403 = repo
                .instalar_habilidade_da_quarentena(
                    &PedidoInstalacaoHabilidade {
                        inspecao_id: q.inspecao_id.clone(),
                        resumo_sha256: q.resumo_sha256.clone(),
                        sobrescrever: false,
                        aceitar_licenca_bloqueada: true,
                    },
                    ctx_ruim,
                )
                .await;
            assert_eq!(err_403.as_ref().err().map(|e| e.status), Some(403));
        }

        // Com Administrador + Pessoa + Aparelho Admin + N3 -> aceito, gravando carimbo em DB e manifesto.
        let ts_inst = AGORA + 20;
        let (hab, plano) = repo
            .instalar_habilidade_da_quarentena(
                &PedidoInstalacaoHabilidade {
                    inspecao_id: q.inspecao_id.clone(),
                    resumo_sha256: q.resumo_sha256.clone(),
                    sobrescrever: false,
                    aceitar_licenca_bloqueada: true,
                },
                &ContextoInstalacaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    papel: PapelConta::Administrador,
                    tipo_ator: TipoAtor::Pessoa,
                    escopo_aparelho: EscopoAparelho::Admin,
                    nivel3_ok: true,
                    pode_escrever_area: true,
                    agora_s: ts_inst,
                    instalacao_existente: None,
                },
            )
            .await?;
        assert!(hab.terceiro);
        assert_eq!(hab.licenca_spdx, lic_esperada);
        assert_eq!(hab.licenca_aceite_por.as_deref(), Some("leo"));
        assert_eq!(hab.licenca_aceite_em, Some(ts_inst));
        assert_eq!(plano.manifesto.licenca_aceite_por.as_deref(), Some("leo"));
        assert_eq!(plano.manifesto.licenca_aceite_em, Some(ts_inst));
        assert_eq!(hab.commit_sha.len(), 64);
    }

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 3. C5-33.3 — Validação de itens_rel, symlinks, tetos globais e URL sem `@`
// =========================================================================

#[test]
fn tc5_11_e_c5_33_3_pacote_seletivo_validacoes_tetos_e_url_arroba() -> Res {
    // `itens_rel` inválido: vazio, .., %2e%2e, absoluto, backslash, NUL, duplicado, sobreposto.
    assert!(validar_lista_itens_rel(&[]).is_err());
    for ruim in [
        "../fora",
        "skills/../fora",
        "skills/%2e%2e/fora",
        // C5-05 (DeepSeek 1214 #5): os quatro escapes no texto cru, e o duplo `%252f`.
        "skills/%2E%2E",
        "skills/a%2fb",
        "skills/a%2Fb",
        "skills/a%5cb",
        "skills/a%00b",
        "skills/a%252fb",
        "/etc/passwd",
        "skills\\win",
        "skills/a\0b",
        ".",
        "   ",
    ] {
        assert!(
            validar_lista_itens_rel(&[ruim.to_owned()]).is_err(),
            "deveria recusar item_rel '{ruim}'"
        );
    }
    assert!(validar_lista_itens_rel(&["skills/a".to_owned(), "SKILLS/A".to_owned()]).is_err());
    assert!(validar_lista_itens_rel(&["skills/a".to_owned(), "skills/a/sub".to_owned()]).is_err());

    // URL com `@`, HTTP puro ou SSRF recusados fail-closed.
    for url_ruim in [
        "https://user:pass@github.com/org/repo",
        "https://token@github.com/org/repo",
        "https://github.com/org/repo/@v1",
        "http://github.com/org/repo",
        "https://127.0.0.1/org/repo",
        "https://169.254.169.254/latest",
        "https://localhost/org/repo",
        "https://",
    ] {
        assert!(
            validar_origem_url_habilidade(url_ruim).is_err(),
            "origem_url deveria recusar '{url_ruim}'"
        );
        assert!(
            validar_url_repositorio_habilidade(url_ruim).is_err(),
            "repo_url deveria recusar '{url_ruim}'"
        );
    }
    assert!(validar_origem_url_habilidade(REPO_URL_EXEMPLO).is_ok());

    let ped_base = PedidoInspecaoPacoteHabilidades {
        ator_pessoa: "leo".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        origem: OrigemInstalacaoHabilidade::Repositorio,
        origem_ref: REPO_URL_EXEMPLO.to_owned(),
        itens_rel: vec!["skills/a".to_owned()],
        escopo_alvo: EscopoAlvoHabilidade::Pessoal,
        area_id: None,
        pasta_rel: None,
        autor_origem: None,
        origem_url: None,
        commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
    };

    // Origem `pasta` proibida no modo `pacote`.
    let mut ped_pasta = ped_base.clone();
    ped_pasta.origem = OrigemInstalacaoHabilidade::Pasta;
    ped_pasta.origem_ref = "local/pacote".to_owned();
    assert_eq!(
        inspecionar_pacote_seletivo_habilidades(&ped_pasta, &[], AGORA)
            .err()
            .map(|e| e.status),
        Some(400)
    );

    // Symlink no pacote (mesmo fora do item selecionado) recusado ANTES da seleção.
    let err_sym = inspecionar_pacote_seletivo_habilidades(
        &ped_base,
        &[
            entrada_arq(
                "skills/a/SKILL.md",
                skill_md("skill-a", "1.0.0", Some("MIT"), None),
            ),
            EntradaArquivoPacote {
                caminho_rel: "outro/escape".to_owned(),
                tipo: TipoEntradaPacote::Symlink,
                conteudo: Vec::new(),
                tamanho_declarado: None,
            },
        ],
        AGORA,
    );
    assert_eq!(err_sym.err().map(|e| e.status), Some(400));

    // Teto global `> 60 MiB` aplicado ao pacote ANTES da seleção (mesmo estando em pasta não selecionada).
    let err_60m = inspecionar_pacote_seletivo_habilidades(
        &ped_base,
        &[
            entrada_arq(
                "skills/a/SKILL.md",
                skill_md("skill-a", "1.0.0", Some("MIT"), None),
            ),
            EntradaArquivoPacote {
                caminho_rel: "nao-selecionado/pesado.bin".to_owned(),
                tipo: TipoEntradaPacote::Arquivo,
                conteudo: vec![1, 2, 3],
                tamanho_declarado: Some(LIMITE_BYTES_HABILIDADE + 1),
            },
        ],
        AGORA,
    );
    assert_eq!(err_60m.err().map(|e| e.status), Some(413));

    // Teto global `> 2.000` arquivos aplicado ao pacote ANTES da seleção.
    let mut muitas_entradas = vec![entrada_arq(
        "skills/a/SKILL.md",
        skill_md("skill-a", "1.0.0", Some("MIT"), None),
    )];
    for i in 0..LIMITE_ARQUIVOS_HABILIDADE {
        muitas_entradas.push(entrada_arq(&format!("extras/f{i}.txt"), b"x".to_vec()));
    }
    let err_2000 = inspecionar_pacote_seletivo_habilidades(&ped_base, &muitas_entradas, AGORA);
    assert_eq!(err_2000.err().map(|e| e.status), Some(413));

    Ok(())
}

// =========================================================================
// 4. TC5-11 & TC5-29 — Pacote misto, herança raiz, atomicidade SQLite e HAB-08
// =========================================================================

#[tokio::test]
async fn tc5_11_e_tc5_29_pacote_misto_heranca_e_atomicidade_sqlite() -> Res {
    let (_dir, repo, pool) = criar_ambiente().await?;

    let entradas_pacote = vec![
        // Raiz MIT
        entrada_arq("LICENSE", texto_mit()),
        // 1. Herda MIT da raiz
        entrada_arq(
            "skills/herda-mit/SKILL.md",
            skill_md("herda-mit", "1.0.0", None, None),
        ),
        entrada_arq("skills/herda-mit/guia.md", b"Guia v1\n".to_vec()),
        // 2. Própria Apache-2.0 e autor próprio
        entrada_arq(
            "skills/propria-apache/SKILL.md",
            skill_md(
                "propria-apache",
                "1.2.0",
                Some("Apache-2.0"),
                Some("Autor Apache"),
            ),
        ),
        // 3. Própria CC-BY-SA-4.0 (não herda raiz MIT!)
        entrada_arq(
            "skills/item-cc-by-sa/SKILL.md",
            skill_md("item-cc-by-sa", "1.0.0", Some("CC-BY-SA-4.0"), None),
        ),
        // 4. Própria LICENSE GPL-3.0 (vedada; não herda raiz MIT!)
        entrada_arq(
            "skills/item-gpl/SKILL.md",
            skill_md("item-gpl", "1.0.0", None, None),
        ),
        entrada_arq("skills/item-gpl/LICENSE", texto_gpl3()),
        // 5. Própria LICENSE custom não identificável -> NOASSERTION (não herda raiz MIT!)
        entrada_arq(
            "skills/item-custom/SKILL.md",
            skill_md("item-custom", "1.0.0", None, None),
        ),
        entrada_arq(
            "skills/item-custom/LICENSE",
            b"Licenca particular sem identificador conhecido".to_vec(),
        ),
        // 6. Item sem SKILL.md -> invalido
        entrada_arq("skills/item-sem-skill/README.md", b"Sem skill\n".to_vec()),
    ];

    let todos_itens = vec![
        "skills/herda-mit".to_owned(),
        "skills/propria-apache".to_owned(),
        "skills/item-cc-by-sa".to_owned(),
        "skills/item-gpl".to_owned(),
        "skills/item-custom".to_owned(),
        "skills/item-sem-skill".to_owned(),
    ];

    let q_pacote = repo
        .registrar_quarentena_pacote_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Repositorio,
                origem_ref: REPO_URL_EXEMPLO.to_owned(),
                itens_rel: todos_itens.clone(),
                escopo_alvo: EscopoAlvoHabilidade::Equipe,
                area_id: Some(AREA_A.to_owned()),
                pasta_rel: None,
                autor_origem: Some("Org Exemplo".to_owned()),
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &entradas_pacote,
            "/tmp/q-pacote-misto",
            AGORA,
        )
        .await?;

    assert_eq!(q_pacote.modo, ModoQuarentenaHabilidade::Pacote);
    assert_eq!(q_pacote.itens.len(), 6);

    let por_caminho: BTreeMap<&str, _> = q_pacote
        .itens
        .iter()
        .map(|i| (i.caminho_no_pacote.as_str(), i))
        .collect();

    assert_eq!(
        por_caminho
            .get("skills/herda-mit")
            .map(|i| (i.classificacao, i.licenca_spdx.as_str())),
        Some((ClassificacaoItemPacote::Aprovado, "MIT"))
    );
    assert_eq!(
        por_caminho.get("skills/propria-apache").map(|i| (
            i.classificacao,
            i.licenca_spdx.as_str(),
            i.autor_origem.as_str()
        )),
        Some((
            ClassificacaoItemPacote::Aprovado,
            "Apache-2.0",
            "Autor Apache"
        ))
    );
    assert_eq!(
        por_caminho
            .get("skills/item-cc-by-sa")
            .map(|i| (i.classificacao, i.licenca_spdx.as_str())),
        Some((ClassificacaoItemPacote::BloqueadoLicenca, "CC-BY-SA-4.0"))
    );
    assert_eq!(
        por_caminho
            .get("skills/item-gpl")
            .map(|i| (i.classificacao, i.licenca_spdx.as_str())),
        Some((ClassificacaoItemPacote::BloqueadoVedada, "GPL-3.0-only"))
    );
    assert_eq!(
        por_caminho
            .get("skills/item-custom")
            .map(|i| (i.classificacao, i.licenca_spdx.as_str())),
        Some((
            ClassificacaoItemPacote::BloqueadoLicenca,
            LICENCA_SPDX_NOASSERTION
        ))
    );
    assert_eq!(
        por_caminho
            .get("skills/item-sem-skill")
            .map(|i| i.classificacao),
        Some(ClassificacaoItemPacote::Invalido)
    );

    let ctx_admin_n3 = ContextoInstalacaoPacoteHabilidades {
        ator_pessoa: "leo".to_owned(),
        papel: PapelConta::Administrador,
        tipo_ator: TipoAtor::Pessoa,
        escopo_aparelho: EscopoAparelho::Admin,
        nivel3_ok: true,
        pode_escrever_area: true,
        agora_s: AGORA + 10,
        instalacoes_existentes: BTreeMap::new(),
    };

    // Rota única recusando quarentena de modo `pacote` (400).
    let err_modo_unico = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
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
                agora_s: AGORA + 10,
                instalacao_existente: None,
            },
        )
        .await;
    assert_eq!(err_modo_unico.err().map(|e| e.status), Some(400));

    // Lote contendo item vedado (GPL) -> falha 422, 0 gravados, quarentena intacta.
    let err_gpl = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec!["skills/herda-mit".to_owned(), "skills/item-gpl".to_owned()],
                sobrescrever: false,
                aceitar_licenca_bloqueada: true,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_gpl.err().map(|e| e.status), Some(422));

    // Lote contendo CC-BY-SA sem aceite -> 422; com aceite mas aparelho `operacao` -> 403.
    let err_cc_sem = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/item-cc-by-sa".to_owned(),
                ],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_cc_sem.err().map(|e| e.status), Some(422));

    let ctx_op_n3 = ContextoInstalacaoPacoteHabilidades {
        escopo_aparelho: EscopoAparelho::Operacao,
        ..ctx_admin_n3.clone()
    };
    let err_cc_op = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/item-cc-by-sa".to_owned(),
                ],
                sobrescrever: false,
                aceitar_licenca_bloqueada: true,
            },
            &ctx_op_n3,
        )
        .await;
    assert_eq!(err_cc_op.err().map(|e| e.status), Some(403));

    // Lote contendo item inválido ou item fora da inspeção -> 422; resumo adulterado -> 409.
    let err_inv = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/item-sem-skill".to_owned(),
                ],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_inv.err().map(|e| e.status), Some(422));

    let err_fora = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec!["skills/nao-inspecionado".to_owned()],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_fora.err().map(|e| e.status), Some(422));

    let err_hash = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: "0".repeat(64),
                itens_rel: vec!["skills/herda-mit".to_owned()],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_hash.err().map(|e| e.status), Some(409));

    // Confirma que NENHUMA habilidade foi gravada e quarentena segue aberta após todas as falhas.
    let qtd_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM habilidades_instaladas")
        .fetch_one(&pool)
        .await?;
    assert_eq!(qtd_antes, 0);

    // Instalação atômica válida de 3 itens (2 permissivos + 1 CC-BY-SA com aceite N3+admin).
    let (instaladas, plano_lote) = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/propria-apache".to_owned(),
                    "skills/item-cc-by-sa".to_owned(),
                ],
                sobrescrever: false,
                aceitar_licenca_bloqueada: true,
            },
            &ctx_admin_n3,
        )
        .await?;
    assert_eq!(instaladas.len(), 3);
    assert_eq!(plano_lote.itens.len(), 3);

    let inst_mit = instaladas
        .iter()
        .find(|h| h.slug == "herda-mit")
        .ok_or("herda-mit ausente")?;
    let inst_apache = instaladas
        .iter()
        .find(|h| h.slug == "propria-apache")
        .ok_or("propria-apache ausente")?;
    let inst_cc = instaladas
        .iter()
        .find(|h| h.slug == "item-cc-by-sa")
        .ok_or("item-cc-by-sa ausente")?;

    assert!(inst_mit.terceiro);
    assert_eq!(inst_mit.licenca_spdx, "MIT");
    assert!(inst_mit.licenca_aceite_por.is_none());
    assert_eq!(inst_mit.caminho_no_pacote, "skills/herda-mit");
    assert_eq!(inst_mit.commit_sha, COMMIT_EXEMPLO);
    assert_eq!(inst_mit.origem_url, REPO_URL_EXEMPLO);
    assert_eq!(inst_mit.autor_origem, "Org Exemplo");

    assert_eq!(inst_apache.licenca_spdx, "Apache-2.0");
    assert!(inst_apache.licenca_aceite_por.is_none());
    assert_eq!(inst_apache.autor_origem, "Autor Apache");

    assert_eq!(inst_cc.licenca_spdx, "CC-BY-SA-4.0");
    assert_eq!(inst_cc.licenca_aceite_por.as_deref(), Some("leo"));
    assert_eq!(inst_cc.licenca_aceite_em, Some(AGORA + 10));

    // Reuso da mesma quarentena falha por CAS (`409`).
    let err_replay = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_pacote.inspecao_id.clone(),
                resumo_sha256: q_pacote.resumo_sha256.clone(),
                itens_rel: vec!["skills/herda-mit".to_owned()],
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ctx_admin_n3,
        )
        .await;
    assert_eq!(err_replay.err().map(|e| e.status), Some(409));

    // Colisão no banco com `sobrescrever: false` falha TODO o lote sem gravar `nova-skill` nem consumir quarentena.
    let entradas_v2 = vec![
        entrada_arq("LICENSE", texto_mit()),
        entrada_arq(
            "skills/herda-mit/SKILL.md",
            skill_md("herda-mit", "2.0.0", None, None),
        ),
        entrada_arq("skills/herda-mit/guia.md", b"Guia v2 upstream\n".to_vec()),
        entrada_arq(
            "skills/nova-skill/SKILL.md",
            skill_md("nova-skill", "1.0.0", None, None),
        ),
    ];
    let q_v2 = repo
        .registrar_quarentena_pacote_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "pacote-v2.zip".to_owned(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/nova-skill".to_owned(),
                ],
                escopo_alvo: EscopoAlvoHabilidade::Equipe,
                area_id: Some(AREA_A.to_owned()),
                pasta_rel: None,
                autor_origem: Some("Org Exemplo".to_owned()),
                origem_url: Some(REPO_URL_EXEMPLO.to_owned()),
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &entradas_v2,
            "/tmp/q-pacote-v2",
            AGORA + 30,
        )
        .await?;

    let err_colisao = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_v2.inspecao_id.clone(),
                resumo_sha256: q_v2.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/nova-skill".to_owned(),
                ],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                agora_s: AGORA + 35,
                ..ctx_admin_n3.clone()
            },
        )
        .await;
    assert_eq!(err_colisao.err().map(|e| e.status), Some(409));

    let qtd_apos_colisao: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM habilidades_instaladas")
        .fetch_one(&pool)
        .await?;
    assert_eq!(qtd_apos_colisao, 3);

    // Atualização `sobrescrever: true` preservando edição manual `HAB-08` em `guia.md`.
    let plano_mit_v1 = plano_lote
        .itens
        .iter()
        .find(|p| p.slug == "herda-mit")
        .ok_or("plano herda-mit v1 ausente")?;
    let mut estado_disco_editado = plano_mit_v1.manifesto.sha256_arquivos.clone();
    estado_disco_editado.insert(
        "guia.md".to_owned(),
        sha256_hex(b"Guia editado manualmente pelo operador\n"),
    );
    let mut existentes = BTreeMap::new();
    existentes.insert(
        "herda-mit".to_owned(),
        InstalacaoExistenteHabilidade {
            manifesto_anterior: plano_mit_v1.manifesto.clone(),
            estado_disco_sha256: estado_disco_editado,
        },
    );
    let (instaladas_v2, plano_v2) = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_v2.inspecao_id.clone(),
                resumo_sha256: q_v2.resumo_sha256.clone(),
                itens_rel: vec![
                    "skills/herda-mit".to_owned(),
                    "skills/nova-skill".to_owned(),
                ],
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                agora_s: AGORA + 40,
                instalacoes_existentes: existentes,
                ..ctx_admin_n3.clone()
            },
        )
        .await?;
    assert_eq!(instaladas_v2.len(), 2);
    assert_eq!(plano_v2.divergencias_hab08.len(), 1);
    assert_eq!(plano_v2.divergencias_hab08[0].slug, "herda-mit");
    assert_eq!(
        plano_v2.divergencias_hab08[0].divergencias[0].caminho_rel,
        "guia.md"
    );

    // Rota pacote recusando quarentena de modo `unica` (400).
    let q_unica = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "unica.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md("so-unica", "1.0.0", Some("MIT"), None),
            )],
            "/tmp/q-so-unica",
            AGORA + 50,
        )
        .await?;
    let err_modo_pacote = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_unica.inspecao_id,
                resumo_sha256: q_unica.resumo_sha256,
                itens_rel: vec!["skills/herda-mit".to_owned()],
                sobrescrever: false,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                agora_s: AGORA + 55,
                ..ctx_admin_n3
            },
        )
        .await;
    assert_eq!(err_modo_pacote.err().map(|e| e.status), Some(400));

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 5. TC5-29 — Integridade somente leitura, anti-oráculo e desinstalação limpa
// =========================================================================

#[tokio::test]
async fn tc5_29_integridade_somente_leitura_e_desinstalacao_limpa() -> Res {
    let (dir, repo, _pool) = criar_ambiente().await?;
    repo.semear_habilidades_fabrica(AGORA).await?;

    let skill_bytes = skill_md("skill-disco", "1.0.0", Some("MIT"), Some("Equipe ECC"));
    let guia_bytes = b"# Guia de apoio\nConteudo original.\n".to_vec();

    // Instala habilidade em `pasta` na AREA_A (permite desinstalação por Operador, não SomenteLeitura).
    let q_pasta = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "ana".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "skill-disco.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pasta,
                area_id: Some(AREA_A.to_owned()),
                pasta_rel: Some("modulo-x".to_owned()),
                autor_origem: None,
                origem_url: Some("https://github.com/exemplo/skill-disco".to_owned()),
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq("SKILL.md", skill_bytes.clone()),
                entrada_arq("refs/guia.md", guia_bytes.clone()),
            ],
            "/tmp/q-skill-disco",
            AGORA,
        )
        .await?;
    let (hab_pasta, plano_pasta) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_pasta.inspecao_id,
                resumo_sha256: q_pasta.resumo_sha256,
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
                agora_s: AGORA + 5,
                instalacao_existente: None,
            },
        )
        .await?;

    // Instala habilidade pessoal do `leo` e habilidade em `AREA_B` para testar anti-oráculo.
    let q_leo = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "pessoal-leo.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md("privada-leo", "1.0.0", Some("MIT"), None),
            )],
            "/tmp/q-leo",
            AGORA,
        )
        .await?;
    let (hab_leo, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_leo.inspecao_id,
                resumo_sha256: q_leo.resumo_sha256,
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
                agora_s: AGORA + 6,
                instalacao_existente: None,
            },
        )
        .await?;

    let q_area_b = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "area-b.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Equipe,
                area_id: Some(AREA_B.to_owned()),
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: None,
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md("secreta-b", "1.0.0", Some("MIT"), None),
            )],
            "/tmp/q-area-b",
            AGORA,
        )
        .await?;
    let (hab_area_b, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_area_b.inspecao_id,
                resumo_sha256: q_area_b.resumo_sha256,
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
                agora_s: AGORA + 7,
                instalacao_existente: None,
            },
        )
        .await?;

    // Materializa no disco: raiz da habilidade, vizinha, arquivo vítima externo e 2 adaptadores.
    let raiz_skills = dir.path().join("skills");
    let raiz_hab = raiz_skills.join("skill-disco");
    let raiz_vizinha = raiz_skills.join("vizinha");
    let vitima_externa = raiz_skills.join("vitima.txt");
    let adapt_claude = dir.path().join("adaptadores/claude/skills");
    let adapt_codex = dir.path().join("adaptadores/codex/skills");
    fs::create_dir_all(raiz_hab.join("refs"))?;
    fs::create_dir_all(&raiz_vizinha)?;
    fs::create_dir_all(&adapt_claude)?;
    fs::create_dir_all(&adapt_codex)?;

    fs::write(raiz_hab.join("SKILL.md"), &skill_bytes)?;
    fs::write(raiz_hab.join("refs/guia.md"), &guia_bytes)?;
    let manifesto_bytes = serializar_manifesto_habilidade_local(&plano_pasta.manifesto)?;
    fs::write(raiz_hab.join(NOME_MANIFESTO_HABILIDADE), &manifesto_bytes)?;
    fs::write(raiz_vizinha.join("SKILL.md"), b"vizinha intacta")?;
    fs::write(&vitima_externa, b"NUNCA APAGAR")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&raiz_hab, adapt_claude.join("skill-disco"))?;
        symlink(&raiz_hab, adapt_codex.join("skill-disco"))?;
        symlink(&raiz_vizinha, adapt_claude.join("vizinha"))?;
        symlink(&raiz_vizinha, adapt_codex.join("vizinha"))?;
    }

    let ctx_ana = ctx_auth(
        PapelConta::Membro,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Operacao,
        false,
        Some(PapelArea::Operador),
    );
    let ctx_leitor = ctx_auth(
        PapelConta::Membro,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Operacao,
        false,
        Some(PapelArea::SomenteLeitura),
    );
    let ctx_so_apps = ctx_auth(
        PapelConta::Membro,
        TipoAtor::Pessoa,
        EscopoAcessoConta::SoApps,
        EscopoAparelho::Operacao,
        false,
        None,
    );
    let ctx_servico = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Servico,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        true,
        Some(PapelArea::Administrador),
    );
    let ctx_adm = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        true,
        Some(PapelArea::Administrador),
    );

    // Visibilidade C5-04 e anti-oráculo 404 na verificação de integridade.
    assert_eq!(
        repo.verificar_integridade_habilidades(&ctx_so_apps, "ana", None, None, |_| Ok(
            Default::default()
        ))
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.verificar_integridade_habilidades(&ctx_servico, "leo", None, None, |_| Ok(
            Default::default()
        ))
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.verificar_integridade_habilidades(&ctx_ana, "ana", Some(AREA_B), None, |_| Ok(
            Default::default()
        ))
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    for id_invisivel in [&hab_leo.id, &hab_area_b.id, &"hab_inexistente".to_owned()] {
        let err = repo
            .verificar_integridade_habilidades(
                &ctx_ana,
                "ana",
                None,
                Some(id_invisivel.as_str()),
                |_| Ok(Default::default()),
            )
            .await;
        assert_eq!(err.as_ref().err().map(|e| e.status), Some(404));
        assert_eq!(
            err.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.nao_encontrada")
        );
    }

    let alvo_skill_disco = AlvoDiscoHabilidade {
        raiz_confinamento: &raiz_skills,
        caminho_rel_habilidade: "skill-disco",
    };

    // 5.1 Estado `integra`.
    let rel_ok = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(rel_ok.len(), 1);
    assert_eq!(rel_ok[0].estado, EstadoIntegridadeHabilidade::Integra);
    assert!(rel_ok[0].divergencias.is_empty());

    // 5.2 Arquivo órfão -> `alterada` (`orfao`).
    let orfao_path = raiz_hab.join("nota-pessoal.md");
    fs::write(&orfao_path, b"Anotacao local da Ana")?;
    let rel_orfao = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(rel_orfao[0].estado, EstadoIntegridadeHabilidade::Alterada);
    assert!(rel_orfao[0].divergencias.iter().any(|d| {
        d.caminho == "nota-pessoal.md" && d.tipo == TipoDivergenciaIntegridade::Orfao
    }));

    // 5.3 Arquivo alterado -> `alterada` (`alterado`).
    fs::write(raiz_hab.join("refs/guia.md"), b"editado fora")?;
    let rel_alt = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(rel_alt[0].estado, EstadoIntegridadeHabilidade::Alterada);
    assert!(rel_alt[0].divergencias.iter().any(|d| {
        d.caminho == "refs/guia.md" && d.tipo == TipoDivergenciaIntegridade::Alterado
    }));

    // 5.4 Arquivo ausente -> `incompleta` (`ausente`).
    fs::remove_file(raiz_hab.join("refs/guia.md"))?;
    let rel_aus = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(rel_aus[0].estado, EstadoIntegridadeHabilidade::Incompleta);
    assert!(
        rel_aus[0].divergencias.iter().any(|d| {
            d.caminho == "refs/guia.md" && d.tipo == TipoDivergenciaIntegridade::Ausente
        })
    );
    fs::write(raiz_hab.join("refs/guia.md"), &guia_bytes)?;

    // 5.5 Manifesto adulterado em disco (tentando apontar para `../vitima.txt` e o órfão!) -> `manifesto_invalido`.
    let manifesto_adulterado = serde_json::json!({
        "slug": "skill-disco",
        "origem": "arquivo",
        "origem_ref": "skill-disco.zip",
        "versao": "1.0.0",
        "terceiro": true,
        "licenca_spdx": "MIT",
        "autor_origem": "Equipe ECC",
        "origem_url": "https://github.com/exemplo/skill-disco",
        "commit_sha": COMMIT_EXEMPLO,
        "sha256_arquivos": {
            "../vitima.txt": "aaaa",
            "nota-pessoal.md": "bbbb"
        },
        "resumo_sha256": "cccc",
        "instalada_em": AGORA
    });
    fs::write(
        raiz_hab.join(NOME_MANIFESTO_HABILIDADE),
        serde_json::to_vec_pretty(&manifesto_adulterado)?,
    )?;
    let rel_man_adult = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(
        rel_man_adult[0].estado,
        EstadoIntegridadeHabilidade::ManifestoInvalido
    );
    assert!(rel_man_adult[0].divergencias.iter().any(|d| {
        d.caminho == NOME_MANIFESTO_HABILIDADE
            && d.tipo == TipoDivergenciaIntegridade::ManifestoAdulterado
    }));

    // 5.6 Manifesto ausente -> `manifesto_invalido` (`manifesto_ausente`).
    fs::remove_file(raiz_hab.join(NOME_MANIFESTO_HABILIDADE))?;
    let rel_man_aus = repo
        .verificar_integridade_habilidades(&ctx_ana, "ana", None, Some(&hab_pasta.id), |_| {
            ler_estado_disco_habilidade(&raiz_skills, "skill-disco")
        })
        .await?;
    assert_eq!(
        rel_man_aus[0].estado,
        EstadoIntegridadeHabilidade::ManifestoInvalido
    );
    assert!(rel_man_aus[0].divergencias.iter().any(|d| {
        d.caminho == NOME_MANIFESTO_HABILIDADE
            && d.tipo == TipoDivergenciaIntegridade::ManifestoAusente
    }));
    // Recoloca o manifesto ADULTERADO para testar que a desinstalação o ignora por completo!
    fs::write(
        raiz_hab.join(NOME_MANIFESTO_HABILIDADE),
        serde_json::to_vec_pretty(&manifesto_adulterado)?,
    )?;

    // 5.7 Autorização na desinstalação: fábrica -> 403; `pasta` com somente_leitura -> 403;
    // `area` com membro/operador -> 403.
    let id_fab = format!("hab_fab_{}", SLUGS_FABRICA[0]);
    assert_eq!(
        repo.desinstalar_habilidade_limpa(&ctx_adm, &id_fab, "leo", None, &[], AGORA + 20)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.desinstalar_habilidade_limpa(
            &ctx_leitor,
            &hab_pasta.id,
            "leitor",
            Some(alvo_skill_disco),
            &[],
            AGORA + 21,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        repo.desinstalar_habilidade_limpa(&ctx_ana, &hab_area_b.id, "ana", None, &[], AGORA + 22)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // 5.8 Armadilha de symlink dentro da pasta da habilidade -> recusada ANTES de apagar qualquer arquivo!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(raiz_hab.join("refs/guia.md"))?;
        symlink(&vitima_externa, raiz_hab.join("refs/guia.md"))?;
        let err_trap = repo
            .desinstalar_habilidade_limpa(
                &ctx_ana,
                &hab_pasta.id,
                "ana",
                Some(alvo_skill_disco),
                &[adapt_claude.clone(), adapt_codex.clone()],
                AGORA + 23,
            )
            .await;
        assert_eq!(err_trap.as_ref().err().map(|e| e.status), Some(403));
        assert_eq!(
            err_trap.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.symlink_recusado")
        );
        // Nada foi apagado em disco nem no banco!
        assert!(raiz_hab.join("SKILL.md").exists());
        assert!(vitima_externa.exists());
        assert!(
            repo.obter_habilidade_visivel(&ctx_ana, "ana", &hab_pasta.id)
                .await
                .is_ok()
        );
        // Restaura arquivo regular.
        fs::remove_file(raiz_hab.join("refs/guia.md"))?;
        fs::write(raiz_hab.join("refs/guia.md"), &guia_bytes)?;
    }

    // 5.9 Desinstalação limpa por `ana` (Operador em `pasta`):
    // - ignora `.nucleo-habilidade.json` adulterado (`../vitima.txt` e `nota-pessoal.md`);
    // - apaga APENAS `SKILL.md`, `refs/guia.md` e `.nucleo-habilidade.json`;
    // - preserva `../vitima.txt` e o órfão `nota-pessoal.md` (mantendo a pasta por ter órfão);
    // - limpa projeções/enlaces dos adaptadores sem afetar `vizinha`.
    let adaptadores: Vec<PathBuf> = vec![adapt_claude.clone(), adapt_codex.clone()];
    let res_desinst = repo
        .desinstalar_habilidade_limpa(
            &ctx_ana,
            &hab_pasta.id,
            "ana",
            Some(alvo_skill_disco),
            &adaptadores,
            AGORA + 30,
        )
        .await?;
    let disco = res_desinst
        .disco
        .as_ref()
        .ok_or("resultado de disco esperado")?;
    assert_eq!(
        disco.arquivos_removidos,
        vec!["SKILL.md".to_owned(), "refs/guia.md".to_owned()]
    );
    assert!(disco.manifesto_removido);
    assert_eq!(disco.orfaos_preservados, vec!["nota-pessoal.md".to_owned()]);
    assert!(!disco.pasta_removida);
    assert!(!raiz_hab.join("SKILL.md").exists());
    assert!(!raiz_hab.join("refs/guia.md").exists());
    assert!(!raiz_hab.join(NOME_MANIFESTO_HABILIDADE).exists());
    assert!(orfao_path.exists());
    assert!(vitima_externa.exists());
    assert!(raiz_vizinha.join("SKILL.md").exists());
    #[cfg(unix)]
    {
        assert_eq!(disco.enlaces_adaptadores_removidos.len(), 2);
        assert!(fs::symlink_metadata(adapt_claude.join("skill-disco")).is_err());
        assert!(fs::symlink_metadata(adapt_codex.join("skill-disco")).is_err());
        assert!(fs::symlink_metadata(adapt_claude.join("vizinha")).is_ok());
        assert!(fs::symlink_metadata(adapt_codex.join("vizinha")).is_ok());
    }
    // Linha removida do `nucleo.db`.
    assert_eq!(
        repo.obter_habilidade_visivel(&ctx_ana, "ana", &hab_pasta.id)
            .await
            .err()
            .map(|e| e.status),
        Some(404)
    );

    // 5.10 Desinstalação sem órfãos remove inclusive o diretório da habilidade.
    let raiz_limpa = raiz_skills.join("privada-leo");
    fs::create_dir_all(&raiz_limpa)?;
    fs::write(
        raiz_limpa.join("SKILL.md"),
        skill_md("privada-leo", "1.0.0", Some("MIT"), None),
    )?;
    fs::write(raiz_limpa.join(NOME_MANIFESTO_HABILIDADE), b"{}")?;
    let res_limpa = repo
        .desinstalar_habilidade_limpa(
            &ctx_adm,
            &hab_leo.id,
            "leo",
            Some(AlvoDiscoHabilidade {
                raiz_confinamento: &raiz_skills,
                caminho_rel_habilidade: "privada-leo",
            }),
            &[],
            AGORA + 35,
        )
        .await?;
    let disco_limpo = res_limpa.disco.ok_or("resultado disco limpa esperado")?;
    assert!(disco_limpo.orfaos_preservados.is_empty());
    assert!(disco_limpo.pasta_removida);
    assert!(!raiz_limpa.exists());

    repo.verificar_integridade_bancos().await?;
    Ok(())
}

// =========================================================================
// 6. TC5-15 — Idempotência DDL 2x, migração legada e todos CHECKs (+ Nota B1)
// =========================================================================

#[tokio::test]
async fn tc5_15_ddl_idempotencia_migracao_legada_e_checks_nota_b1() -> Res {
    let dir = TempDir::new()?;

    // 6.1 Idempotência 2x em banco novo (completo + estrito) + PRAGMA foreign_keys / integrity_check.
    let pool = abrir_pool(&dir.path().join("nucleo-novo.db")).await?;
    aplicar_esquema_nucleo_c5(&pool).await?;
    aplicar_esquema_nucleo_c5(&pool).await?;
    aplicar_esquema_nucleo_c5_estrito(&pool).await?;
    aplicar_esquema_nucleo_c5_estrito(&pool).await?;

    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&pool)
        .await?;
    assert_eq!(fk, 1);
    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await?;
    assert_eq!(ic, "ok");

    // Cria área mínima para FKs.
    sqlx::query(
        "INSERT INTO areas (id, nome, raiz_rel, arquivada, politica_acesso, criado_em, atualizado_em) \
         VALUES ('area-1', 'Area 1', 'areas/a1', 0, 'lista', 1000, 1000)",
    )
    .execute(&pool)
    .await?;

    // Helper para tentar INSERT em `habilidades_instaladas`.
    #[allow(clippy::too_many_arguments)]
    async fn tentar_inserir_hab(
        pool: &SqlitePool,
        id: &str,
        slug: &str,
        camada: &str,
        area_id: Option<&str>,
        pasta_rel: Option<&str>,
        pessoa: Option<&str>,
        origem: &str,
        origem_ref: &str,
        terceiro: i64,
        licenca_spdx: &str,
        aceite_por: Option<&str>,
        aceite_em: Option<i64>,
        origem_url: &str,
        commit_sha: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO habilidades_instaladas \
             (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, terceiro, \
              licenca_spdx, licenca_aceite_por, licenca_aceite_em, autor_origem, origem_url, \
              commit_sha, caminho_no_pacote, ligada, tem_scripts, manifesto_sha256, \
              arquivos_sha256_json, instalada_por, instalada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '1.0.0', ?9, ?10, ?11, ?12, 'autor', ?13, \
                     ?14, '', 1, 0, 'deadbeef', '{}', 'leo', 1000, 1000)",
        )
        .bind(id)
        .bind(slug)
        .bind(camada)
        .bind(area_id)
        .bind(pasta_rel)
        .bind(pessoa)
        .bind(origem)
        .bind(origem_ref)
        .bind(terceiro)
        .bind(licenca_spdx)
        .bind(aceite_por)
        .bind(aceite_em)
        .bind(origem_url)
        .bind(commit_sha)
        .execute(pool)
        .await
        .map(|_| ())
    }

    // Caso válido: terceiro=1, MIT, commit_sha preenchido, origem repositorio https sem @.
    tentar_inserir_hab(
        &pool,
        "hab_ok_mit",
        "ok-mit",
        "pessoal",
        None,
        None,
        Some("leo"),
        "repositorio",
        REPO_URL_EXEMPLO,
        1,
        "MIT",
        None,
        None,
        REPO_URL_EXEMPLO,
        COMMIT_EXEMPLO,
    )
    .await?;

    // Caso válido: não-permissiva CC-BY-SA-4.0 / LGPL-3.0-only / NOASSERTION COM aceite.
    for (i, lic) in ["CC-BY-SA-4.0", "LGPL-3.0-only", "NOASSERTION"]
        .into_iter()
        .enumerate()
    {
        tentar_inserir_hab(
            &pool,
            &format!("hab_ok_aceite_{i}"),
            &format!("ok-aceite-{i}"),
            "pessoal",
            None,
            None,
            Some("leo"),
            "arquivo",
            "pacote.zip",
            1,
            lic,
            Some("leo"),
            Some(1000),
            "",
            COMMIT_EXEMPLO,
        )
        .await?;
    }

    // Violações obrigatórias de CHECK em `habilidades_instaladas`:
    // 1. fabrica com terceiro=1
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_fab",
            "bad-fab",
            "fabrica",
            None,
            None,
            None,
            "fabrica",
            "",
            1,
            "MIT",
            None,
            None,
            "",
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    // 2. arquivo/repositorio com terceiro=0
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_t0_a",
            "bad-t0-a",
            "pessoal",
            None,
            None,
            Some("leo"),
            "arquivo",
            "a.zip",
            0,
            "MIT",
            None,
            None,
            "",
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_t0_r",
            "bad-t0-r",
            "pessoal",
            None,
            None,
            Some("leo"),
            "repositorio",
            REPO_URL_EXEMPLO,
            0,
            "MIT",
            None,
            None,
            REPO_URL_EXEMPLO,
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    // 3. terceiro=1 com licenca_spdx vazia ou só espaços
    for lic_vazia in ["", "   "] {
        assert!(
            tentar_inserir_hab(
                &pool,
                "bad_lic_e",
                "bad-lic-e",
                "pessoal",
                None,
                None,
                Some("leo"),
                "arquivo",
                "a.zip",
                1,
                lic_vazia,
                Some("leo"),
                Some(1000),
                "",
                COMMIT_EXEMPLO
            )
            .await
            .is_err()
        );
    }
    // 4. NOTA B1: terceiro=1 com commit_sha vazio ou só espaços -> RECUSADO!
    for sha_vazio in ["", "   "] {
        assert!(
            tentar_inserir_hab(
                &pool,
                "bad_b1",
                "bad-b1",
                "pessoal",
                None,
                None,
                Some("leo"),
                "arquivo",
                "a.zip",
                1,
                "MIT",
                None,
                None,
                "",
                sha_vazio
            )
            .await
            .is_err(),
            "Nota B1 deveria recusar commit_sha='{sha_vazio}'"
        );
    }
    // 5. licenca_spdx vedada (AGPL/GPL/compostas) ou com espaços/tab/newline/CR -> RECUSADA mesmo com aceite!
    for lic_proibida in [
        "AGPL-3.0-only",
        "GPL-3.0-only",
        "MIT/GPL-3.0-only",
        "MIT+AGPL-3.0",
        "MIT\t",
        "MIT\n",
        "MIT\r",
        " MIT",
        "MIT ",
    ] {
        assert!(
            tentar_inserir_hab(
                &pool,
                "bad_ved",
                "bad-ved",
                "pessoal",
                None,
                None,
                Some("leo"),
                "arquivo",
                "a.zip",
                1,
                lic_proibida,
                Some("leo"),
                Some(1000),
                "",
                COMMIT_EXEMPLO
            )
            .await
            .is_err(),
            "CHECK licenca_spdx deveria recusar '{lic_proibida}'"
        );
    }
    // 6. Não-permissiva sem aceite -> RECUSADA!
    for lic_sem_aceite in [
        "CC-BY-SA-4.0",
        "LGPL-3.0-only",
        "NOASSERTION",
        "MIT OR Apache-2.0",
    ] {
        assert!(
            tentar_inserir_hab(
                &pool,
                "bad_no_ac",
                "bad-no-ac",
                "pessoal",
                None,
                None,
                Some("leo"),
                "arquivo",
                "a.zip",
                1,
                lic_sem_aceite,
                None,
                None,
                "",
                COMMIT_EXEMPLO
            )
            .await
            .is_err()
        );
    }
    // 7. Carimbo de aceite incompleto ou inválido (por sem em, em<=0, terceiro=0 com aceite)
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_ac1",
            "bad-ac1",
            "pessoal",
            None,
            None,
            Some("leo"),
            "arquivo",
            "a.zip",
            1,
            "CC-BY-SA-4.0",
            Some("leo"),
            None,
            "",
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_ac2",
            "bad-ac2",
            "pessoal",
            None,
            None,
            Some("leo"),
            "arquivo",
            "a.zip",
            1,
            "CC-BY-SA-4.0",
            Some("leo"),
            Some(0),
            "",
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_ac3",
            "bad-ac3",
            "pessoal",
            None,
            None,
            Some("leo"),
            "pasta",
            "local/x",
            0,
            "",
            Some("leo"),
            Some(1000),
            "",
            ""
        )
        .await
        .is_err()
    );
    // 8. origem_url inválida (`https://`, `@`, `http://`) e repositorio sem origem_url ou com `@`
    for url_ruim in [
        "https://",
        "https://u:p@github.com/a/b",
        "http://github.com/a/b",
    ] {
        assert!(
            tentar_inserir_hab(
                &pool,
                "bad_url",
                "bad-url",
                "pessoal",
                None,
                None,
                Some("leo"),
                "arquivo",
                "a.zip",
                1,
                "MIT",
                None,
                None,
                url_ruim,
                COMMIT_EXEMPLO
            )
            .await
            .is_err()
        );
    }
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_repo1",
            "bad-repo1",
            "pessoal",
            None,
            None,
            Some("leo"),
            "repositorio",
            "https://u:p@github.com/a/b",
            1,
            "MIT",
            None,
            None,
            REPO_URL_EXEMPLO,
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_hab(
            &pool,
            "bad_repo2",
            "bad-repo2",
            "pessoal",
            None,
            None,
            Some("leo"),
            "repositorio",
            REPO_URL_EXEMPLO,
            1,
            "MIT",
            None,
            None,
            "",
            COMMIT_EXEMPLO
        )
        .await
        .is_err()
    );

    // 6.2 Violações de CHECK em `habilidades_quarentena`:
    async fn tentar_inserir_quar(
        pool: &SqlitePool,
        id: &str,
        modo: &str,
        origem: &str,
        origem_ref: &str,
        itens_json: &str,
        expira_em: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO habilidades_quarentena \
             (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, escopo_alvo, \
              area_id, pasta_rel, resumo_sha256, tem_scripts, relatorio_json, caminho_temp, \
              criado_em, expira_em) \
             VALUES (?1, 'leo', ?2, ?3, ?4, ?5, 'pessoal', NULL, NULL, 'abcd', 0, '{}', '/tmp/q', 1000, ?6)",
        )
        .bind(id)
        .bind(modo)
        .bind(origem)
        .bind(origem_ref)
        .bind(itens_json)
        .bind(expira_em)
        .execute(pool)
        .await
        .map(|_| ())
    }

    // Válidos: unica + pacote
    tentar_inserir_quar(&pool, "q_ok_u", "unica", "arquivo", "a.zip", "[]", 2800).await?;
    tentar_inserir_quar(
        &pool,
        "q_ok_p",
        "pacote",
        "repositorio",
        REPO_URL_EXEMPLO,
        r#"["skills/a"]"#,
        2800,
    )
    .await?;
    // Inválidos
    assert!(
        tentar_inserir_quar(&pool, "q_b1", "pacote", "arquivo", "a.zip", "[]", 2800)
            .await
            .is_err()
    );
    assert!(
        tentar_inserir_quar(&pool, "q_b2", "pacote", "arquivo", "a.zip", "{}", 2800)
            .await
            .is_err()
    );
    assert!(
        tentar_inserir_quar(
            &pool, "q_b3", "pacote", "arquivo", "a.zip", "invalido", 2800
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_quar(
            &pool,
            "q_b4",
            "pacote",
            "pasta",
            "local/p",
            r#"["skills/a"]"#,
            2800
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_quar(
            &pool,
            "q_b5",
            "unica",
            "arquivo",
            "a.zip",
            r#"["skills/a"]"#,
            2800
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_quar(
            &pool,
            "q_b6",
            "unica",
            "repositorio",
            "https://u@github.com/a/b",
            "[]",
            2800
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_quar(
            &pool,
            "q_b7",
            "unica",
            "repositorio",
            "https://",
            "[]",
            2800
        )
        .await
        .is_err()
    );
    assert!(
        tentar_inserir_quar(&pool, "q_b8", "unica", "arquivo", "a.zip", "[]", 1000)
            .await
            .is_err()
    );

    // 6.3 Migração idempotente de banco legado v1.2 (sem colunas v1.3) para v1.3.
    let pool_leg = abrir_pool(&dir.path().join("nucleo-legado.db")).await?;
    sqlx::raw_sql(
        "CREATE TABLE areas (
            id TEXT PRIMARY KEY,
            nome TEXT NOT NULL,
            raiz_rel TEXT NOT NULL UNIQUE,
            arquivada INTEGER NOT NULL DEFAULT 0,
            criado_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        CREATE TABLE habilidades_instaladas (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL,
            camada TEXT NOT NULL,
            area_id TEXT,
            pasta_rel TEXT,
            pessoa TEXT,
            origem TEXT NOT NULL,
            origem_ref TEXT NOT NULL DEFAULT '',
            versao TEXT NOT NULL DEFAULT '1.0.0',
            terceiro INTEGER NOT NULL DEFAULT 0,
            ligada INTEGER NOT NULL DEFAULT 1,
            manifesto_sha256 TEXT NOT NULL,
            arquivos_sha256_json TEXT NOT NULL DEFAULT '{}',
            instalada_por TEXT NOT NULL,
            instalada_em INTEGER NOT NULL,
            atualizada_em INTEGER NOT NULL
        );
        CREATE TABLE habilidades_quarentena (
            inspecao_id TEXT PRIMARY KEY,
            pessoa TEXT NOT NULL,
            origem TEXT NOT NULL,
            origem_ref TEXT NOT NULL,
            escopo_alvo TEXT NOT NULL,
            area_id TEXT,
            pasta_rel TEXT,
            resumo_sha256 TEXT NOT NULL,
            tem_scripts INTEGER NOT NULL DEFAULT 0,
            relatorio_json TEXT NOT NULL,
            caminho_temp TEXT NOT NULL,
            criado_em INTEGER NOT NULL,
            expira_em INTEGER NOT NULL,
            consumido_em INTEGER
        );",
    )
    .execute(&pool_leg)
    .await?;

    aplicar_esquema_nucleo_c5(&pool_leg).await?;
    aplicar_esquema_nucleo_c5(&pool_leg).await?;

    let cols_hab: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('habilidades_instaladas')")
            .fetch_all(&pool_leg)
            .await?;
    for esperada in [
        "tem_scripts",
        "licenca_spdx",
        "licenca_aceite_por",
        "licenca_aceite_em",
        "autor_origem",
        "origem_url",
        "commit_sha",
        "caminho_no_pacote",
    ] {
        assert!(
            cols_hab.iter().any(|c| c == esperada),
            "coluna '{esperada}' ausente após migração legada"
        );
    }

    let cols_quar: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('habilidades_quarentena')")
            .fetch_all(&pool_leg)
            .await?;
    assert!(cols_quar.iter().any(|c| c == "modo"));
    assert!(cols_quar.iter().any(|c| c == "itens_selecionados_json"));

    let ic_leg: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool_leg)
        .await?;
    assert_eq!(ic_leg, "ok");

    Ok(())
}

// =========================================================================
// 7. Regressões R2 — Fechamento dos 7 achados da auditoria R1
// =========================================================================

#[test]
fn r2_achado1_c5_06_ancestral_symlink_fifo_nonblock_e_corrida_toctou() -> Res {
    let dir = TempDir::new()?;

    // 1.1 Escape determinístico por ancestral symlink (`area/.claude/skills` -> `home_ext/.claude/skills`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let area = dir.path().join("area");
        let home_ext = dir.path().join("home-externo/.claude/skills/minha-hab");
        fs::create_dir_all(area.join(".claude"))?;
        fs::create_dir_all(&home_ext)?;
        let vitima_ext = home_ext.join("SKILL.md");
        fs::write(&vitima_ext, b"CONTEUDO EXTERNO PROTEGIDO")?;
        symlink(
            dir.path().join("home-externo/.claude/skills"),
            area.join(".claude/skills"),
        )?;

        let err_leitura = ler_estado_disco_habilidade(&area, ".claude/skills/minha-hab");
        assert_eq!(err_leitura.as_ref().err().map(|e| e.status), Some(403));
        assert_eq!(
            err_leitura.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.symlink_recusado")
        );

        let plano = PlanoDesinstalacaoHabilidade {
            habilidade_id: "hab_anc".to_owned(),
            slug: "minha-hab".to_owned(),
            camada: CamadaHabilidade::Area,
            arquivos_autorizados_remover: vec!["SKILL.md".to_owned()],
            remover_manifesto_local: true,
            preservar_orfaos: true,
            remover_pasta_somente_se_vazia: true,
        };
        let err_desinst =
            executar_desinstalacao_habilidade_disco(&area, ".claude/skills/minha-hab", &plano, &[]);
        assert_eq!(err_desinst.as_ref().err().map(|e| e.status), Some(403));
        assert_eq!(
            err_desinst.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.symlink_recusado")
        );
        // Nada externo foi apagado!
        assert!(vitima_ext.exists());
    }

    // 1.2 FIFO (named pipe) dentro da pasta da habilidade e como `.nucleo-habilidade.json`:
    // `ler_estado_disco_habilidade` abre com `O_NONBLOCK` e NUNCA trava a thread.
    #[cfg(target_os = "linux")]
    {
        let raiz_fifo = dir.path().join("conf-fifo");
        let hab_fifo = raiz_fifo.join("hab-fifo");
        fs::create_dir_all(&hab_fifo)?;
        fs::write(hab_fifo.join("SKILL.md"), b"ok")?;
        let fifo_arq = hab_fifo.join("armadilha.pipe");
        let st1 = std::process::Command::new("mkfifo")
            .arg(&fifo_arq)
            .status()?;
        assert!(st1.success());
        let fifo_man = hab_fifo.join(NOME_MANIFESTO_HABILIDADE);
        let st2 = std::process::Command::new("mkfifo")
            .arg(&fifo_man)
            .status()?;
        assert!(st2.success());

        let inicio = std::time::Instant::now();
        let estado = ler_estado_disco_habilidade(&raiz_fifo, "hab-fifo")?;
        assert!(
            inicio.elapsed() < Duration::from_secs(3),
            "leitura com FIFO deveria retornar sem bloquear (O_NONBLOCK)"
        );
        assert!(estado.manifesto_invalido_tipo);
        assert!(
            estado
                .symlinks_encontrados
                .contains(&"armadilha.pipe".to_owned())
        );
    }

    // 1.3 Corrida TOCTOU na desinstalação: thread concorrente alterna `hab-race/cfg` entre
    // diretório real e symlink apontando para `fora` (com `vitima.txt`).
    // Com `dirfd` fixado em Pass 1, `fora/vitima.txt` JAMAIS é apagado.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        let raiz_race = dir.path().join("conf-race");
        let fora = dir.path().join("fora-race");
        fs::create_dir_all(&raiz_race)?;
        fs::create_dir_all(&fora)?;
        let vitima_fora = fora.join("vitima.txt");
        fs::write(&vitima_fora, b"VITIMA_EXTERNA_INTOCAVEL")?;

        let plano_race = PlanoDesinstalacaoHabilidade {
            habilidade_id: "hab_race".to_owned(),
            slug: "hab-race".to_owned(),
            camada: CamadaHabilidade::Pessoal,
            arquivos_autorizados_remover: vec!["SKILL.md".to_owned(), "cfg/vitima.txt".to_owned()],
            remover_manifesto_local: true,
            preservar_orfaos: true,
            remover_pasta_somente_se_vazia: true,
        };

        for rodada in 0..25 {
            let hab_dir = raiz_race.join("hab-race");
            let _ = fs::remove_dir_all(&hab_dir);
            fs::create_dir_all(hab_dir.join("cfg"))?;
            fs::write(hab_dir.join("SKILL.md"), b"ok")?;
            fs::write(hab_dir.join("cfg/vitima.txt"), b"interno")?;
            fs::write(hab_dir.join(NOME_MANIFESTO_HABILIDADE), b"{}")?;

            let parar = Arc::new(AtomicBool::new(false));
            let parar_th = Arc::clone(&parar);
            let hab_th = hab_dir.clone();
            let fora_th = fora.clone();
            let swap_dir = dir.path().join(format!("swap-tmp-{rodada}"));
            let swap_th = swap_dir.clone();
            let handle = std::thread::spawn(move || {
                let mut i = 0u64;
                while !parar_th.load(Ordering::Relaxed) {
                    let cfg = hab_th.join("cfg");
                    let sym_tmp = hab_th.join(format!("sym-{i}"));
                    if (i & 1) == 0 {
                        if fs::rename(&cfg, &swap_th).is_ok() {
                            let _ = symlink(&fora_th, &sym_tmp);
                            let _ = fs::rename(&sym_tmp, &cfg);
                        }
                    } else if fs::remove_file(&cfg).is_ok() {
                        let _ = fs::rename(&swap_th, &cfg);
                    }
                    i = i.saturating_add(1);
                }
            });

            let _ =
                executar_desinstalacao_habilidade_disco(&raiz_race, "hab-race", &plano_race, &[]);
            parar.store(true, Ordering::Relaxed);
            let _ = handle.join();
            let _ = fs::remove_dir_all(&swap_dir);

            assert!(
                vitima_fora.exists(),
                "TOCTOU violado na rodada {rodada}: arquivo externo 'fora/vitima.txt' foi apagado!"
            );
            assert_eq!(fs::read(&vitima_fora)?, b"VITIMA_EXTERNA_INTOCAVEL");
        }
    }

    Ok(())
}

#[test]
fn r2_achado2_spdx_bypasses_fail_open_todos_vetores() -> Res {
    // 2.1 Copyleft forte por extenso e quebrado por controle / M-73 -> SEMPRE Vedada.
    for vedada in [
        "GNU General Public License v3.0",
        "GNU Affero General Public License v3.0",
        "G\tPL-3.0-only",
        "A\nGPL-3.0-only",
        "G\u{200B}PL-3.0-only",
        "GNU\tGeneral\u{200B}Public License v2.0",
    ] {
        let res = classificar_licenca_spdx(vedada);
        assert_eq!(
            res.classificacao,
            ClassificacaoLicencaSpdx::Vedada,
            "esperava Vedada para '{vedada}'"
        );
        assert_eq!(
            res.bloqueado_motivo.as_deref(),
            Some(MOTIVO_BLOQUEIO_LICENCA_VEDADA)
        );
    }
    // Lesser / Library permanece RequerAceite (NÃO Vedada).
    assert_eq!(
        classificar_licenca_spdx("GNU Lesser General Public License v3.0").classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    // 2.2 `detectar_licenca_de_texto_license` sem curto-circuito em `SPDX-License-Identifier:`
    //     e sem promoção fail-open de GPL+MIT, BSL 1.1, Commons Clause, BSD-4-Clause, SSPL, NonCommercial.
    let spdx_mit_corpo_gpl =
        "SPDX-License-Identifier: MIT\n\nGNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n";
    let det_gpl_header = detectar_licenca_de_texto_license(spdx_mit_corpo_gpl)
        .ok_or("deveria detectar GPL sob header MIT")?;
    assert_eq!(
        classificar_licenca_spdx(&det_gpl_header).classificacao,
        ClassificacaoLicencaSpdx::Vedada
    );

    let gpl_com_mit = "Licensed under GPL-3.0-only.\nSome portions adapted from MIT License.\n";
    let det_gpl_mit = detectar_licenca_de_texto_license(gpl_com_mit)
        .ok_or("deveria detectar GPL-3.0-only em texto multi-linha com MIT")?;
    assert_eq!(
        classificar_licenca_spdx(&det_gpl_mit).classificacao,
        ClassificacaoLicencaSpdx::Vedada
    );

    let bsl_1_1 = "Business Source License 1.1\n\nLicensor: Exemplo Inc.\nChange Date: 2029-01-01\nChange License: Apache License, Version 2.0\n";
    let det_bsl = detectar_licenca_de_texto_license(bsl_1_1).ok_or("deveria detectar BSL 1.1")?;
    assert_eq!(
        classificar_licenca_spdx(&det_bsl).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    let commons_clause = "The Software is provided under the MIT License, subject to the Commons Clause License Condition v1.0.\n";
    let det_cc = detectar_licenca_de_texto_license(commons_clause)
        .ok_or("deveria detectar Commons Clause")?;
    assert_eq!(
        classificar_licenca_spdx(&det_cc).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    let bsd_4 = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n3. All advertising materials mentioning features or use of this software must display the following acknowledgement.\n4. Neither the name of the University may be used to endorse or promote products.\n";
    let det_bsd4 =
        detectar_licenca_de_texto_license(bsd_4).ok_or("deveria detectar BSD-4-Clause")?;
    assert_eq!(
        classificar_licenca_spdx(&det_bsd4).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    let sspl = "Server Side Public License (SSPL) v1\n";
    let det_sspl = detectar_licenca_de_texto_license(sspl).ok_or("deveria detectar SSPL")?;
    assert_eq!(
        classificar_licenca_spdx(&det_sspl).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    let non_comm = "MIT License — For Non-Commercial use only.\n";
    let det_nc = detectar_licenca_de_texto_license(non_comm).ok_or("deveria detectar NonComm")?;
    assert_eq!(
        classificar_licenca_spdx(&det_nc).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    // 2.3 Frontmatter `SKILL.md`: conflitos raiz × metadata, `license: ""`, duplicata em `metadata:`
    //     e escapes YAML não suportados (`\x`, `\u`, `\U`).
    let fm_conflito_meta = parsear_skill_md(
        "---\nname: s-conf\ndescription: Desc\nlicense: MIT\nmetadata:\n  license: AGPL-3.0-only\n---\n",
    )?;
    assert_eq!(
        classificar_licenca_spdx(fm_conflito_meta.licenca_spdx.as_deref().unwrap_or(""))
            .classificacao,
        ClassificacaoLicencaSpdx::Vedada
    );

    let fm_vazio_com_meta_agpl = parsear_skill_md(
        "---\nname: s-vazio-meta\ndescription: Desc\nlicense: \"\"\nmetadata:\n  license: AGPL-3.0-only\n---\n",
    )?;
    assert_eq!(
        classificar_licenca_spdx(fm_vazio_com_meta_agpl.licenca_spdx.as_deref().unwrap_or(""))
            .classificacao,
        ClassificacaoLicencaSpdx::Vedada
    );

    let fm_vazio_sozinho =
        parsear_skill_md("---\nname: s-vazio\ndescription: Desc\nlicense: \"\"\n---\n")?;
    assert_eq!(
        fm_vazio_sozinho.licenca_spdx.as_deref(),
        Some(LICENCA_SPDX_NOASSERTION)
    );

    // Subchave duplicada em `metadata:` recusada.
    assert!(
        parsear_skill_md(
            "---\nname: s-dup\ndescription: Desc\nmetadata:\n  license: MIT\n  license: AGPL-3.0-only\n---\n"
        )
        .is_err()
    );
    // Escapes YAML não suportados (`\x`, `\u`, `\U`) recusados.
    for esc_ruim in [
        "---\nname: s-esc\ndescription: Desc\nlicense: \"\\x47PL-3.0-only\"\n---\n",
        "---\nname: s-esc\ndescription: Desc\nlicense: \"\\u0047PL-3.0-only\"\n---\n",
        "---\nname: s-esc\ndescription: Desc\nlicense: \"\\U00000047PL-3.0-only\"\n---\n",
    ] {
        assert!(parsear_skill_md(esc_ruim).is_err());
    }

    // 2.4 Pacote com raiz `LICENSE` MIT:
    //     - item com `license: ""` NÃO herda MIT da raiz -> `BloqueadoLicenca` (`NOASSERTION`);
    //     - item com `SKILL.md` MIT + `vendor/lib/COPYING` GPL-3.0 aninhado -> `BloqueadoVedada`;
    //     - item com `license: ""` + `metadata.license: AGPL-3.0-only` -> `BloqueadoVedada`.
    let q_aninhado = inspecionar_pacote_seletivo_habilidades(
        &PedidoInspecaoPacoteHabilidades {
            ator_pessoa: "leo".to_owned(),
            tipo_ator: TipoAtor::Pessoa,
            origem: OrigemInstalacaoHabilidade::Arquivo,
            origem_ref: "bypasses.zip".to_owned(),
            itens_rel: vec![
                "skills/vazio".to_owned(),
                "skills/vendor-gpl".to_owned(),
                "skills/vazio-agpl".to_owned(),
            ],
            escopo_alvo: EscopoAlvoHabilidade::Pessoal,
            area_id: None,
            pasta_rel: None,
            autor_origem: None,
            origem_url: None,
            commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
        },
        &[
            entrada_arq("LICENSE", texto_mit()),
            entrada_arq(
                "skills/vazio/SKILL.md",
                b"---\nname: vazio\ndescription: Desc\nlicense: \"\"\n---\n".to_vec(),
            ),
            entrada_arq(
                "skills/vendor-gpl/SKILL.md",
                skill_md("vendor-gpl", "1.0.0", Some("MIT"), None),
            ),
            entrada_arq("skills/vendor-gpl/vendor/lib/COPYING", texto_gpl3()),
            entrada_arq(
                "skills/vazio-agpl/SKILL.md",
                b"---\nname: vazio-agpl\ndescription: Desc\nlicense: \"\"\nmetadata:\n  license: AGPL-3.0-only\n---\n"
                    .to_vec(),
            ),
        ],
        AGORA,
    )?;
    let mapa_b: BTreeMap<&str, _> = q_aninhado
        .itens
        .iter()
        .map(|i| (i.caminho_no_pacote.as_str(), i))
        .collect();
    assert_eq!(
        mapa_b
            .get("skills/vazio")
            .map(|i| (i.classificacao, i.licenca_spdx.as_str())),
        Some((
            ClassificacaoItemPacote::BloqueadoLicenca,
            LICENCA_SPDX_NOASSERTION
        ))
    );
    assert_eq!(
        mapa_b.get("skills/vendor-gpl").map(|i| i.classificacao),
        Some(ClassificacaoItemPacote::BloqueadoVedada)
    );
    assert_eq!(
        mapa_b.get("skills/vazio-agpl").map(|i| i.classificacao),
        Some(ClassificacaoItemPacote::BloqueadoVedada)
    );

    // 2.5 Raiz com `LICENSE` MIT + `package.json` `CC-BY-SA-4.0`: item sem licença própria
    //     NÃO herda `MIT` (`Aprovado`), mas sim `BloqueadoLicenca` (`CC-BY-SA-4.0`).
    let q_pkg_conflito = inspecionar_pacote_seletivo_habilidades(
        &PedidoInspecaoPacoteHabilidades {
            ator_pessoa: "leo".to_owned(),
            tipo_ator: TipoAtor::Pessoa,
            origem: OrigemInstalacaoHabilidade::Arquivo,
            origem_ref: "pkg-conflito.zip".to_owned(),
            itens_rel: vec!["skills/sem-lic".to_owned()],
            escopo_alvo: EscopoAlvoHabilidade::Pessoal,
            area_id: None,
            pasta_rel: None,
            autor_origem: None,
            origem_url: None,
            commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
        },
        &[
            entrada_arq("LICENSE", texto_mit()),
            entrada_arq(
                "package.json",
                br#"{"name": "pacote", "license": "CC-BY-SA-4.0"}"#.to_vec(),
            ),
            entrada_arq(
                "skills/sem-lic/SKILL.md",
                skill_md("sem-lic", "1.0.0", None, None),
            ),
        ],
        AGORA,
    )?;
    assert_eq!(
        q_pkg_conflito.itens[0].classificacao,
        ClassificacaoItemPacote::BloqueadoLicenca
    );
    assert_eq!(q_pkg_conflito.itens[0].licenca_spdx, "CC-BY-SA-4.0");

    Ok(())
}

#[tokio::test]
async fn r2_achado3_migracao_pre_v1_3_rebuild_backfill_e_10_checks_nota_b1() -> Res {
    let dir = TempDir::new()?;
    let pool = abrir_pool(&dir.path().join("nucleo-pre-v13.db")).await?;

    // Cria banco exatamente com o DDL pré-v1.3 (`main @ 6cc0f0b`) + linha legada `terceiro=1`.
    sqlx::raw_sql(
        "CREATE TABLE areas (
            id TEXT PRIMARY KEY,
            nome TEXT NOT NULL,
            raiz_rel TEXT NOT NULL UNIQUE,
            arquivada INTEGER NOT NULL DEFAULT 0,
            criado_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em)
        VALUES ('area-leg', 'Area Legada', 'areas/leg', 0, 1000, 1000);
        CREATE TABLE habilidades_instaladas (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL,
            camada TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
            area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
            pasta_rel TEXT,
            pessoa TEXT,
            origem TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
            origem_ref TEXT NOT NULL DEFAULT '',
            versao TEXT NOT NULL DEFAULT '1.0.0',
            terceiro INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
            ligada INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
            manifesto_sha256 TEXT NOT NULL,
            arquivos_sha256_json TEXT NOT NULL DEFAULT '{}',
            instalada_por TEXT NOT NULL,
            instalada_em INTEGER NOT NULL,
            atualizada_em INTEGER NOT NULL
        );
        INSERT INTO habilidades_instaladas
            (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, terceiro,
             ligada, manifesto_sha256, arquivos_sha256_json, instalada_por, instalada_em, atualizada_em)
        VALUES
            ('hab_leg_repo', 'legada-repo', 'pessoal', NULL, NULL, 'leo', 'repositorio',
             'https://github.com/exemplo/legada', '1.0.0', 1, 1,
             'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '{}', 'leo', 1500, 1500),
            ('hab_leg_fab', 'nucleo-navegador', 'fabrica', NULL, NULL, NULL, 'fabrica',
             '', '1.0.0', 0, 1,
             'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '{}', 'sistema', 1000, 1000);
        CREATE TABLE habilidades_quarentena (
            inspecao_id TEXT PRIMARY KEY,
            pessoa TEXT NOT NULL,
            origem TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
            origem_ref TEXT NOT NULL,
            escopo_alvo TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
            area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
            pasta_rel TEXT,
            resumo_sha256 TEXT NOT NULL,
            tem_scripts INTEGER NOT NULL DEFAULT 0,
            relatorio_json TEXT NOT NULL,
            caminho_temp TEXT NOT NULL,
            criado_em INTEGER NOT NULL,
            expira_em INTEGER NOT NULL,
            consumido_em INTEGER
        );
        INSERT INTO habilidades_quarentena
            (inspecao_id, pessoa, origem, origem_ref, escopo_alvo, area_id, pasta_rel,
             resumo_sha256, tem_scripts, relatorio_json, caminho_temp, criado_em, expira_em)
        VALUES
            ('ins_leg_incomp', 'leo', 'arquivo', 'leg-incomp.zip', 'pessoal', NULL, NULL,
             'cccc', 0, '{}', '/tmp/q-leg-incomp', 1000, 2800);",
    )
    .execute(&pool)
    .await?;

    // Insere também uma sessão de quarentena com envelope v1.3 válido para provar preservação.
    let q_valida_ref = inspecionar_pacote_habilidade(
        &PedidoInspecaoHabilidade {
            ator_pessoa: "leo".to_owned(),
            tipo_ator: TipoAtor::Pessoa,
            origem: OrigemInstalacaoHabilidade::Arquivo,
            origem_ref: "leg-ok.zip".to_owned(),
            escopo_alvo: EscopoAlvoHabilidade::Pessoal,
            area_id: None,
            pasta_rel: None,
            autor_origem: None,
            origem_url: None,
            commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
        },
        &[entrada_arq(
            "SKILL.md",
            skill_md("leg-ok", "1.0.0", Some("MIT"), None),
        )],
        1000,
    )?;
    let env_valido_json = serde_json::to_string(&serde_json::json!({
        "relatorio": q_valida_ref.relatorio,
        "arquivos_sha256": q_valida_ref.arquivos_sha256,
    }))?;
    sqlx::query(
        "INSERT INTO habilidades_quarentena \
         (inspecao_id, pessoa, origem, origem_ref, escopo_alvo, area_id, pasta_rel, \
          resumo_sha256, tem_scripts, relatorio_json, caminho_temp, criado_em, expira_em) \
         VALUES ('ins_leg_ok', 'leo', 'arquivo', 'leg-ok.zip', 'pessoal', NULL, NULL, \
                 ?1, 0, ?2, '/tmp/q-leg', 1000, 2800)",
    )
    .bind(&q_valida_ref.resumo_sha256)
    .bind(&env_valido_json)
    .execute(&pool)
    .await?;

    // Aplica migração 2x (idempotência).
    aplicar_esquema_nucleo_c5(&pool).await?;
    aplicar_esquema_nucleo_c5(&pool).await?;

    // Confere backfill auditável da linha legada `terceiro = 1`.
    let (lic, sha, url, ac_por, ac_em): (String, String, String, Option<String>, Option<i64>) =
        sqlx::query_as(
            "SELECT licenca_spdx, commit_sha, origem_url, licenca_aceite_por, licenca_aceite_em \
               FROM habilidades_instaladas WHERE id = 'hab_leg_repo'",
        )
        .fetch_one(&pool)
        .await?;
    assert_eq!(lic, LICENCA_SPDX_NOASSERTION);
    assert_eq!(
        sha,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(url, "https://github.com/exemplo/legada");
    assert_eq!(ac_por.as_deref(), Some("migracao_legada_v1_3"));
    assert_eq!(ac_em, Some(1500));

    // Confere que a quarentena v1.3 válida foi preservada com `modo='unica'` e `[]`, enquanto
    // a quarentena legada incompatível (`relatorio_json = '{}'`) foi descartada (evitando 500).
    let (modo_q, itens_q): (String, String) = sqlx::query_as(
        "SELECT modo, itens_selecionados_json FROM habilidades_quarentena WHERE inspecao_id = 'ins_leg_ok'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(modo_q, "unica");
    assert_eq!(itens_q, "[]");
    let qtd_incomp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM habilidades_quarentena WHERE inspecao_id = 'ins_leg_incomp'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(qtd_incomp, 0);

    // Prova que TODOS os 10/10 CHECKs de tabela §8.1 + Nota B1 estão ativos no banco MIGRADO!
    let violacoes_hab: [(&str, &str); 10] = [
        (
            "Nota B1: terceiro=1 com commit_sha=''",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m1', 'm1', 'pessoal', 'leo', 'arquivo', 'a.zip', 1, 'MIT', '', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "arquivo com terceiro=0",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m2', 'm2', 'pessoal', 'leo', 'arquivo', 'a.zip', 0, 'MIT', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "terceiro=1 com licenca_spdx=''",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m3', 'm3', 'pessoal', 'leo', 'arquivo', 'a.zip', 1, '', 'leo', 1000, '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "CC-BY-SA-4.0 sem aceite",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m4', 'm4', 'pessoal', 'leo', 'arquivo', 'a.zip', 1, 'CC-BY-SA-4.0', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "fabrica com terceiro=1",
            "INSERT INTO habilidades_instaladas (id, slug, camada, origem, origem_ref, terceiro, licenca_spdx, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m5', 'm5', 'fabrica', 'fabrica', '', 1, 'MIT', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "repositorio com origem_url=''",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, origem_url, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m6', 'm6', 'pessoal', 'leo', 'repositorio', 'https://github.com/a/b', 1, 'MIT', '', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "repositorio com @ em origem_ref",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, origem_url, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m7', 'm7', 'pessoal', 'leo', 'repositorio', 'https://u@github.com/a/b', 1, 'MIT', 'https://github.com/a/b', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "licenca_aceite_por sem licenca_aceite_em",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, licenca_aceite_por, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m8', 'm8', 'pessoal', 'leo', 'arquivo', 'a.zip', 1, 'CC-BY-SA-4.0', 'leo', '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "GNU General Public License por extenso vedada no banco",
            "INSERT INTO habilidades_instaladas (id, slug, camada, pessoa, origem, origem_ref, terceiro, licenca_spdx, licenca_aceite_por, licenca_aceite_em, commit_sha, manifesto_sha256, instalada_por, instalada_em, atualizada_em) VALUES ('m9', 'm9', 'pessoal', 'leo', 'arquivo', 'a.zip', 1, 'GNU General Public License v3.0', 'leo', 1000, '1234567', 'dead', 'leo', 1000, 1000)",
        ),
        (
            "quarentena pacote com pasta e []",
            "INSERT INTO habilidades_quarentena (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, escopo_alvo, resumo_sha256, relatorio_json, caminho_temp, criado_em, expira_em) VALUES ('mq1', 'leo', 'pacote', 'pasta', 'local/p', '[]', 'pessoal', 'ab', '{}', '/tmp/q', 1000, 2800)",
        ),
    ];
    for (nome, sql) in violacoes_hab {
        assert!(
            sqlx::raw_sql(sql).execute(&pool).await.is_err(),
            "banco migrado pré-v1.3 deveria rejeitar: {nome}"
        );
    }
    assert!(
        sqlx::raw_sql(
            "INSERT INTO habilidades_quarentena (inspecao_id, pessoa, modo, origem, origem_ref, itens_selecionados_json, escopo_alvo, resumo_sha256, relatorio_json, caminho_temp, criado_em, expira_em) VALUES ('mq2', 'leo', 'unica', 'repositorio', 'https://u@github.com/a/b', '[]', 'pessoal', 'ab', '{}', '/tmp/q', 1000, 2800)",
        )
        .execute(&pool)
        .await
        .is_err(),
        "banco migrado pré-v1.3 deveria rejeitar quarentena repositorio com @"
    );

    let ic: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await?;
    assert_eq!(ic, "ok");
    Ok(())
}

#[test]
fn r2_achado4_validar_lista_itens_rel_prefixos_nao_adjacentes() -> Res {
    // Em ASCII, `'-'` (0x2D) e `'.'` (0x2E) ficam entre o pai e `'/'` (0x2F).
    let err1 = validar_lista_itens_rel(&[
        "skills/a".to_owned(),
        "skills/a-b".to_owned(),
        "skills/a/sub".to_owned(),
    ]);
    assert_eq!(
        err1.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.item_rel_sobreposto")
    );

    let err2 = validar_lista_itens_rel(&[
        "skills/a.v1".to_owned(),
        "skills/a/sub/deep".to_owned(),
        "skills/a".to_owned(),
    ]);
    assert_eq!(
        err2.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.item_rel_sobreposto")
    );

    // Irmãos distintos sem ancestralidade continuam aceitos.
    let ok = validar_lista_itens_rel(&[
        "skills/a".to_owned(),
        "skills/a-b".to_owned(),
        "skills/a.v1".to_owned(),
    ])?;
    assert_eq!(ok.len(), 3);
    Ok(())
}

#[tokio::test]
async fn r2_achado5_promocao_pessoal_para_equipe_licenca_nao_permissiva_exige_n3() -> Res {
    let (_dir, repo, _pool) = criar_ambiente().await?;

    // Instala habilidade CC-BY-SA-4.0 (sem scripts) em `pessoal` com Admin + aparelho admin + N3.
    let q = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "cc-promover.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: Some("Terceiro".to_owned()),
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md("cc-promover", "1.0.0", Some("CC-BY-SA-4.0"), None),
            )],
            "/tmp/q-cc-promover",
            AGORA,
        )
        .await?;
    let (hab, _) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q.inspecao_id,
                resumo_sha256: q.resumo_sha256,
                sobrescrever: false,
                aceitar_licenca_bloqueada: true,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 5,
                instalacao_existente: None,
            },
        )
        .await?;
    assert!(!hab.tem_scripts);

    // Promoção sem N3 ou com aparelho `operacao` -> 403 `habilidade.licenca_aceite_requer_nivel3`.
    for ctx_invalido in [
        ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Operacao,
            false,
            Some(PapelArea::Administrador),
        ),
        ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Operacao,
            true,
            Some(PapelArea::Administrador),
        ),
        ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Admin,
            false,
            Some(PapelArea::Administrador),
        ),
    ] {
        let err = repo
            .promover_habilidade_pessoal_para_area(
                &ctx_invalido,
                &hab.id,
                AREA_A,
                "leo",
                false,
                AGORA + 10,
            )
            .await;
        assert_eq!(err.as_ref().err().map(|e| e.status), Some(403));
        assert_eq!(
            err.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.licenca_aceite_requer_nivel3")
        );
    }

    // Com Administrador + Pessoa + Aparelho Admin + N3 -> promoção permitida.
    let ctx_adm_n3 = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        true,
        Some(PapelArea::Administrador),
    );
    let promovida = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_adm_n3,
            &hab.id,
            AREA_A,
            "leo",
            false,
            AGORA + 15,
        )
        .await?;
    assert_eq!(promovida.camada, CamadaHabilidade::Area);
    assert_eq!(promovida.area_id.as_deref(), Some(AREA_A));
    Ok(())
}

#[tokio::test]
async fn r2_achado6_sobrescrever_exige_estado_existente_autoritativo_hab08_hab09() -> Res {
    let (_dir, repo, _pool) = criar_ambiente().await?;

    // 6.1 Fluxo único: instala v1 e tenta sobrescrever v2 sem `instalacao_existente` e com manifesto defasado.
    let q1 = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "hab-upd-v1.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq("SKILL.md", skill_md("hab-upd", "1.0.0", Some("MIT"), None)),
                entrada_arq("notas.md", b"v1".to_vec()),
            ],
            "/tmp/q-upd-v1",
            AGORA,
        )
        .await?;
    let (_h1, p1) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q1.inspecao_id,
                resumo_sha256: q1.resumo_sha256,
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
                agora_s: AGORA + 5,
                instalacao_existente: None,
            },
        )
        .await?;

    let q2 = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "hab-upd-v2.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq("SKILL.md", skill_md("hab-upd", "2.0.0", Some("MIT"), None)),
                entrada_arq("notas.md", b"v2".to_vec()),
            ],
            "/tmp/q-upd-v2",
            AGORA + 10,
        )
        .await?;

    // Sem `instalacao_existente` -> 409 `habilidade.estado_existente_obrigatorio`, quarentena preservada.
    let err_aus = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q2.inspecao_id.clone(),
                resumo_sha256: q2.resumo_sha256.clone(),
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 12,
                instalacao_existente: None,
            },
        )
        .await;
    assert_eq!(err_aus.as_ref().err().map(|e| e.status), Some(409));
    assert_eq!(
        err_aus.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.estado_existente_obrigatorio")
    );

    // Com `manifesto_anterior` defasado (versão divergente) -> 409 `habilidade.manifesto_existente_desatualizado`.
    let mut man_defasado = p1.manifesto.clone();
    man_defasado.versao = "0.9.9".to_owned();
    let err_def = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q2.inspecao_id.clone(),
                resumo_sha256: q2.resumo_sha256.clone(),
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 13,
                instalacao_existente: Some(InstalacaoExistenteHabilidade {
                    manifesto_anterior: man_defasado,
                    estado_disco_sha256: p1.manifesto.sha256_arquivos.clone(),
                }),
            },
        )
        .await;
    assert_eq!(err_def.as_ref().err().map(|e| e.status), Some(409));
    assert_eq!(
        err_def.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.manifesto_existente_desatualizado")
    );

    // Com manifesto autoritativo exato -> sucesso, backup HAB-09 ativo e edição manual HAB-08 preservada!
    let mut disco_edit = p1.manifesto.sha256_arquivos.clone();
    disco_edit.insert("notas.md".to_owned(), sha256_hex(b"editado manualmente"));
    let (h2, p2) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q2.inspecao_id,
                resumo_sha256: q2.resumo_sha256,
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 15,
                instalacao_existente: Some(InstalacaoExistenteHabilidade {
                    manifesto_anterior: p1.manifesto,
                    estado_disco_sha256: disco_edit,
                }),
            },
        )
        .await?;
    assert_eq!(h2.versao, "2.0.0");
    assert!(p2.criar_backup_anterior);
    assert_eq!(p2.divergencias_hab08.len(), 1);

    // 6.2 Fluxo pacote: `sobrescrever: true` sem entrada correspondente em `instalacoes_existentes` -> 409 fail-closed!
    let q_lote = repo
        .registrar_quarentena_pacote_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "lote-upd.zip".to_owned(),
                itens_rel: vec!["skills/hab-upd".to_owned()],
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq(
                "skills/hab-upd/SKILL.md",
                skill_md("hab-upd", "3.0.0", Some("MIT"), None),
            )],
            "/tmp/q-lote-upd",
            AGORA + 20,
        )
        .await?;
    let err_lote_aus = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_lote.inspecao_id,
                resumo_sha256: q_lote.resumo_sha256,
                itens_rel: vec!["skills/hab-upd".to_owned()],
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 22,
                instalacoes_existentes: BTreeMap::new(),
            },
        )
        .await;
    assert_eq!(err_lote_aus.as_ref().err().map(|e| e.status), Some(409));
    assert_eq!(
        err_lote_aus.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.estado_existente_obrigatorio")
    );

    Ok(())
}

#[test]
fn r2_achado7_enlace_adaptador_alias_pre_remove_dir_e_teto_orfaos() -> Res {
    let dir = TempDir::new()?;

    // 7.1 Enlace de adaptador apontando via alias de diretório (como `/var/run` vs `/run`):
    //     resolvido por `(dev, ino)` ANTES de `remove_dir`, sem deixar symlink quebrado!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let raiz_real = dir.path().join("real-skills");
        let hab_real = raiz_real.join("skill-alias");
        let alias_dir = dir.path().join("alias-skills");
        let adaptador = dir.path().join("adaptador-claude");
        fs::create_dir_all(&hab_real)?;
        fs::create_dir_all(&adaptador)?;
        fs::write(hab_real.join("SKILL.md"), b"ok")?;
        fs::write(hab_real.join(NOME_MANIFESTO_HABILIDADE), b"{}")?;

        symlink(&raiz_real, &alias_dir)?;
        // O adaptador aponta para `alias-skills/skill-alias` (caminho lexicalmente distinto!)
        symlink(alias_dir.join("skill-alias"), adaptador.join("skill-alias"))?;

        let plano = PlanoDesinstalacaoHabilidade {
            habilidade_id: "hab_alias".to_owned(),
            slug: "skill-alias".to_owned(),
            camada: CamadaHabilidade::Pessoal,
            arquivos_autorizados_remover: vec!["SKILL.md".to_owned()],
            remover_manifesto_local: true,
            preservar_orfaos: true,
            remover_pasta_somente_se_vazia: true,
        };
        let res = executar_desinstalacao_habilidade_disco(
            &raiz_real,
            "skill-alias",
            &plano,
            std::slice::from_ref(&adaptador),
        )?;
        assert!(res.pasta_removida);
        assert!(!hab_real.exists());
        assert_eq!(res.enlaces_adaptadores_removidos.len(), 1);
        assert!(fs::symlink_metadata(adaptador.join("skill-alias")).is_err());
    }

    // 7.2 Teto de profundidade em `coletar_orfaos_remanescentes` (> MAX_PROFUNDIDADE_HABILIDADE):
    //     corta a descida no teto e preserva a pasta órfã SEM retornar erro pós-Passo-2 (zero split-brain).
    let raiz_prof = dir.path().join("conf-prof");
    let mut cur = raiz_prof.join("skill-prof");
    fs::create_dir_all(&cur)?;
    fs::write(cur.join("SKILL.md"), b"ok")?;
    for i in 0..=(MAX_PROFUNDIDADE_HABILIDADE + 2) {
        cur = cur.join(format!("d{i}"));
        fs::create_dir_all(&cur)?;
    }
    fs::write(cur.join("orfao-fundo.txt"), b"x")?;

    let plano_prof = PlanoDesinstalacaoHabilidade {
        habilidade_id: "hab_prof".to_owned(),
        slug: "skill-prof".to_owned(),
        camada: CamadaHabilidade::Pessoal,
        arquivos_autorizados_remover: vec!["SKILL.md".to_owned()],
        remover_manifesto_local: false,
        preservar_orfaos: true,
        remover_pasta_somente_se_vazia: true,
    };
    let res_prof =
        executar_desinstalacao_habilidade_disco(&raiz_prof, "skill-prof", &plano_prof, &[])?;
    assert!(!raiz_prof.join("skill-prof/SKILL.md").exists());
    assert!(!res_prof.pasta_removida);
    assert!(!res_prof.orfaos_preservados.is_empty());
    assert!(
        !res_prof
            .orfaos_preservados
            .iter()
            .any(|p| p.ends_with("orfao-fundo.txt")),
        "travessia de órfãos deve interromper no teto MAX_PROFUNDIDADE_HABILIDADE sem descer até o fundo"
    );

    Ok(())
}

// =========================================================================
// REGRESSÕES R3 — Fechamento dos 3 achados residuais da auditoria R2
// =========================================================================

#[test]
fn r3_achado_r2_1_metadata_frontmatter_fail_closed() -> Res {
    // Todos os vetores de bypass no sub-bloco `metadata:` devem ser recusados com 422.
    let casos_invalidos: &[(&str, &str)] = &[
        (
            "flow_mapping_inline",
            "---\nname: s-meta-1\ndescription: Desc\nmetadata: { license: AGPL-3.0-only }\n---\n",
        ),
        (
            "bloco_escalar_no_metadata",
            "---\nname: s-meta-2\ndescription: Desc\nmetadata: |\n  license: AGPL-3.0-only\n---\n",
        ),
        (
            "subchave_aspas_duplas",
            "---\nname: s-meta-3\ndescription: Desc\nmetadata:\n  \"license\": AGPL-3.0-only\n---\n",
        ),
        (
            "subchave_aspas_simples",
            "---\nname: s-meta-4\ndescription: Desc\nmetadata:\n  'license': AGPL-3.0-only\n---\n",
        ),
        (
            "escalar_multilinha_pipe",
            "---\nname: s-meta-5\ndescription: Desc\nmetadata:\n  license: |\n    AGPL-3.0-only\n---\n",
        ),
        (
            "escalar_multilinha_pipe_menos",
            "---\nname: s-meta-6\ndescription: Desc\nmetadata:\n  license: |-\n    AGPL-3.0-only\n---\n",
        ),
        (
            "escalar_multilinha_dobrado",
            "---\nname: s-meta-7\ndescription: Desc\nmetadata:\n  license: >\n    AGPL-3.0-only\n---\n",
        ),
        (
            "escalar_multilinha_dobrado_menos",
            "---\nname: s-meta-8\ndescription: Desc\nmetadata:\n  license: >-\n    AGPL-3.0-only\n---\n",
        ),
        (
            "sub_bloco_vazio_indentado",
            "---\nname: s-meta-9\ndescription: Desc\nmetadata:\n  license:\n    AGPL-3.0-only\n---\n",
        ),
        (
            "linha_sem_dois_pontos",
            "---\nname: s-meta-10\ndescription: Desc\nmetadata:\n  linha_solta_sem_dois_pontos\n---\n",
        ),
        (
            "flow_mapping_em_subchave",
            "---\nname: s-meta-11\ndescription: Desc\nmetadata:\n  extra: { license: AGPL-3.0-only }\n---\n",
        ),
    ];

    for &(caso, md) in casos_invalidos {
        let err = parsear_skill_md(md);
        assert_eq!(
            err.as_ref().err().map(|e| e.status),
            Some(422),
            "caso R2-1 '{caso}' deve falhar fechado com 422"
        );
        assert_eq!(
            err.as_ref().err().map(|e| e.codigo.as_str()),
            Some("habilidade.skill_md_invalido"),
            "código de erro inesperado em '{caso}'"
        );
    }

    // End-to-end: pacote com LICENSE MIT na raiz NÃO pode herdar MIT nem instalar item com
    // `metadata: { license: AGPL-3.0-only }` ou `metadata:\n  license: |\n    AGPL-3.0-only`.
    for (slug, md) in [
        (
            "s-inline",
            "---\nname: s-inline\ndescription: Desc\nmetadata: { license: AGPL-3.0-only }\n---\n",
        ),
        (
            "s-quoted",
            "---\nname: s-quoted\ndescription: Desc\nmetadata:\n  \"license\": AGPL-3.0-only\n---\n",
        ),
        (
            "s-pipe",
            "---\nname: s-pipe\ndescription: Desc\nmetadata:\n  license: |\n    AGPL-3.0-only\n---\n",
        ),
    ] {
        let rel_pkg = inspecionar_pacote_seletivo_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Repositorio,
                origem_ref: "https://github.com/org/pacote".to_owned(),
                itens_rel: vec![format!("skills/{slug}")],
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: Some("Org".to_owned()),
                origem_url: Some("https://github.com/org/pacote".to_owned()),
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq("LICENSE", texto_mit()),
                entrada_arq(&format!("skills/{slug}/SKILL.md"), md.as_bytes().to_vec()),
            ],
            AGORA,
        )?;
        assert_eq!(
            rel_pkg.itens[0].classificacao,
            ClassificacaoItemPacote::Invalido,
            "pacote com bypass metadata '{slug}' deve classificar item como Invalido (nunca Aprovado/MIT)"
        );
        assert_eq!(
            rel_pkg.itens[0].bloqueado_motivo.as_deref(),
            Some("skill_md_invalido"),
            "motivo de bloqueio inesperado para '{slug}'"
        );

        let err_unica = inspecionar_pacote_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: format!("{slug}.zip"),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: Some("Org".to_owned()),
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq("LICENSE", texto_mit()),
                entrada_arq("SKILL.md", md.as_bytes().to_vec()),
            ],
            AGORA,
        );
        assert_eq!(
            err_unica.as_ref().err().map(|e| e.status),
            Some(422),
            "inspeção única com bypass metadata '{slug}' deve ser barrada com 422"
        );
    }

    // Controle positivo: `metadata:` válido com `license: ""` explicita NOASSERTION (não herda MIT).
    let meta_ok = parsear_skill_md(
        "---\nname: s-meta-ok\ndescription: Desc\nmetadata:\n  license: \"\"\n  author: Alice\n---\n",
    )?;
    assert_eq!(meta_ok.licenca_spdx.as_deref(), Some("NOASSERTION"));
    assert_eq!(meta_ok.autor_origem.as_deref(), Some("Alice"));

    Ok(())
}

#[tokio::test]
async fn r3_achado_r2_2_unix_socket_enxio_integridade_e_desinstalacao_limpa() -> Res {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;

        let (dir, repo, _pool) = criar_ambiente().await?;

        let md = skill_md("skill-sock", "1.0.0", Some("MIT"), None);
        let q = repo
            .registrar_quarentena_habilidade(
                &PedidoInspecaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    tipo_ator: TipoAtor::Pessoa,
                    origem: OrigemInstalacaoHabilidade::Arquivo,
                    origem_ref: "sock.zip".to_owned(),
                    escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                    area_id: None,
                    pasta_rel: None,
                    autor_origem: Some("Autor".to_owned()),
                    origem_url: None,
                    commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
                },
                &[entrada_arq("SKILL.md", md.clone())],
                "/tmp/q-sock",
                AGORA,
            )
            .await?;

        let (hab, plano) = repo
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
                    agora_s: AGORA + 2,
                    instalacao_existente: None,
                },
            )
            .await?;

        let raiz_conf = dir.path().join("skills-sock");
        let pasta_hab = raiz_conf.join("skill-sock");
        fs::create_dir_all(&pasta_hab)?;
        fs::write(pasta_hab.join("SKILL.md"), &md)?;
        let manifesto_bytes = serializar_manifesto_habilidade_local(&plano.manifesto)?;
        fs::write(pasta_hab.join(NOME_MANIFESTO_HABILIDADE), &manifesto_bytes)?;

        // Cria Unix domain socket real (`ENXIO` em `open()`) + arquivo órfão com `\` no nome (ext4).
        let sock_path = pasta_hab.join("debug.sock");
        let _listener = UnixListener::bind(&sock_path)?;
        let arq_barra = pasta_hab.join("estranho\\orfao.txt");
        fs::write(&arq_barra, b"orfao-barra")?;

        let ctx = ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Admin,
            true,
            None,
        );

        // 1. Leitura de integridade: NÃO pode falhar com 500/400; sinaliza `debug.sock` como órfão.
        let estado = ler_estado_disco_habilidade(&raiz_conf, "skill-sock")?;
        assert!(
            estado
                .symlinks_encontrados
                .iter()
                .any(|s| s == "debug.sock"),
            "socket deve ser registrado como entrada não regular sem HTTP 500"
        );
        assert!(
            estado
                .symlinks_encontrados
                .iter()
                .any(|s| s == "estranho\\orfao.txt"),
            "órfão com '\\' não deve abortar inspeção"
        );
        let rels = repo
            .verificar_integridade_habilidades(&ctx, "leo", None, Some(&hab.id), |_| {
                ler_estado_disco_habilidade(&raiz_conf, "skill-sock")
            })
            .await?;
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0].estado, EstadoIntegridadeHabilidade::Alterada);
        assert!(
            rels[0].divergencias.iter().any(|d| {
                d.caminho == "debug.sock" && d.tipo == TipoDivergenciaIntegridade::Orfao
            })
        );

        // 2. Desinstalação limpa: NÃO pode dar 500 nem rollback no banco; apaga autorizados +
        //    manifesto, remove linha do `nucleo.db` e preserva `debug.sock` e `estranho\orfao.txt`.
        let desinst = repo
            .desinstalar_habilidade_limpa(
                &ctx,
                &hab.id,
                "leo",
                Some(AlvoDiscoHabilidade {
                    raiz_confinamento: &raiz_conf,
                    caminho_rel_habilidade: "skill-sock",
                }),
                &[],
                AGORA + 50,
            )
            .await?;
        let disco = desinst
            .disco
            .as_ref()
            .ok_or("resultado de disco ausente na desinstalação")?;
        assert!(disco.manifesto_removido);
        assert!(!pasta_hab.join("SKILL.md").exists());
        assert!(!pasta_hab.join(NOME_MANIFESTO_HABILIDADE).exists());
        assert!(!disco.pasta_removida);
        assert!(disco.orfaos_preservados.iter().any(|o| o == "debug.sock"));
        assert!(
            disco
                .orfaos_preservados
                .iter()
                .any(|o| o == "estranho\\orfao.txt")
        );
        assert!(fs::symlink_metadata(&sock_path).is_ok());
        assert!(fs::symlink_metadata(&arq_barra).is_ok());

        // Linha removida do `nucleo.db` sem desincronização disco × banco.
        let pos = repo.obter_habilidade_visivel(&ctx, "leo", &hab.id).await;
        assert_eq!(pos.as_ref().err().map(|e| e.status), Some(404));
    }

    Ok(())
}

#[test]
fn r3_achado_r2_3_paridade_gnu_sqlite_e_package_json_objeto_legado() -> Res {
    // 1. Paridade Rust × CHECK SQLite (`%GNU GENERAL PUBLIC%` e `%GNU AFFERO%`).
    for vedada in [
        "GNU General Public v3",
        "GNU Affero v3",
        "GNU-General-Public-v2",
        "GNU Affero 3.0",
    ] {
        let cls = classificar_licenca_spdx(vedada);
        assert_eq!(
            cls.classificacao,
            ClassificacaoLicencaSpdx::Vedada,
            "'{vedada}' deve ser Vedada em Rust em paridade 1:1 com o CHECK do SQLite"
        );
    }
    for lgpl in [
        "GNU Lesser General Public v2.1",
        "GNU Library General Public v2",
    ] {
        let cls = classificar_licenca_spdx(lgpl);
        assert_eq!(
            cls.classificacao,
            ClassificacaoLicencaSpdx::RequerAceite,
            "'{lgpl}' é LGPL (RequerAceite), não Vedada"
        );
    }

    // 2. `package.json` com `"license"` em formato legado de objeto e lista `"licenses"`.
    let inspecionar_com_pkg = |pkg_json: &[u8], lic_raiz_mit: bool| {
        let mut arqs = vec![
            entrada_arq("package.json", pkg_json.to_vec()),
            entrada_arq(
                "skills/s-pkg/SKILL.md",
                skill_md("s-pkg", "1.0.0", None, None),
            ),
        ];
        if lic_raiz_mit {
            arqs.push(entrada_arq("LICENSE", texto_mit()));
        }
        inspecionar_pacote_seletivo_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Repositorio,
                origem_ref: "https://github.com/org/pacote".to_owned(),
                itens_rel: vec!["skills/s-pkg".to_owned()],
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: Some("Org".to_owned()),
                origem_url: Some("https://github.com/org/pacote".to_owned()),
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &arqs,
            AGORA,
        )
    };

    let rel_gpl_obj = inspecionar_com_pkg(
        br#"{"name":"pkg","license":{"type":"GPL-3.0-only","url":"https://example.org"}}"#,
        false,
    )?;
    assert_eq!(
        rel_gpl_obj.itens[0].classificacao,
        ClassificacaoItemPacote::BloqueadoVedada
    );

    let rel_gnu_obj = inspecionar_com_pkg(
        br#"{"name":"pkg","license":{"type":"GNU General Public v3"}}"#,
        false,
    )?;
    assert_eq!(
        rel_gnu_obj.itens[0].classificacao,
        ClassificacaoItemPacote::BloqueadoVedada
    );

    // Mesmo com `LICENSE` MIT na raiz, `package.json` com objeto GPL-3.0-only vence fail-closed.
    let rel_mit_mais_gpl =
        inspecionar_com_pkg(br#"{"name":"pkg","license":{"type":"GPL-3.0-only"}}"#, true)?;
    assert_eq!(
        rel_mit_mais_gpl.itens[0].classificacao,
        ClassificacaoItemPacote::BloqueadoVedada
    );

    // Array legado `licenses` contendo AGPL vence fail-closed sobre MIT.
    let rel_lista_agpl = inspecionar_com_pkg(
        br#"{"name":"pkg","licenses":[{"type":"MIT"},{"type":"AGPL-3.0-only"}]}"#,
        false,
    )?;
    assert_eq!(
        rel_lista_agpl.itens[0].classificacao,
        ClassificacaoItemPacote::BloqueadoVedada
    );

    // Objeto legado permissivo (`MIT`) classifica como Aprovado.
    let rel_mit_obj = inspecionar_com_pkg(br#"{"name":"pkg","license":{"type":"MIT"}}"#, false)?;
    assert_eq!(
        rel_mit_obj.itens[0].classificacao,
        ClassificacaoItemPacote::Aprovado
    );
    assert_eq!(rel_mit_obj.itens[0].licenca_spdx, "MIT");

    Ok(())
}

// =========================================================================
// REGRESSÕES R4 — Fechamento dos 7 achados da Revisão (Rodada 2/2)
// =========================================================================

#[tokio::test]
async fn r4_achado1_e_5_migracao_pre_v1_3_https_maiusculo_quarentena_e_sobrescrever_hab08() -> Res {
    let dir = TempDir::new()?;
    let pool_nucleo = abrir_pool(&dir.path().join("nucleo-r4-mig.db")).await?;
    let pool_eventos = abrir_pool(&dir.path().join("eventos-r4-mig.db")).await?;

    // Banco pré-v1.3 (`main @ 6cc0f0b`): `manifesto_sha256` guarda `resumo_sha256` dos arquivos,
    // `origem_ref` com esquema `HTTPS://` em maiúsculas e quarentena legada incompatível (`{}`).
    let skill_v1 = skill_md("legada-upd", "1.0.0", Some("MIT"), None);
    let guia_v1 = b"Guia v1 original\n".to_vec();
    let mut arqs_v1 = BTreeMap::new();
    arqs_v1.insert("SKILL.md".to_owned(), sha256_hex(&skill_v1));
    arqs_v1.insert("guia.md".to_owned(), sha256_hex(&guia_v1));
    let resumo_v1 = calcular_resumo_sha256(&arqs_v1);
    let arqs_v1_json = serde_json::to_string(&arqs_v1)?;

    let skill_pkg_v1 = skill_md("legada-lote", "1.0.0", Some("MIT"), None);
    let mut arqs_pkg_v1 = BTreeMap::new();
    arqs_pkg_v1.insert("SKILL.md".to_owned(), sha256_hex(&skill_pkg_v1));
    let resumo_pkg_v1 = calcular_resumo_sha256(&arqs_pkg_v1);
    let arqs_pkg_v1_json = serde_json::to_string(&arqs_pkg_v1)?;

    sqlx::raw_sql(
        "CREATE TABLE areas (
            id TEXT PRIMARY KEY,
            nome TEXT NOT NULL,
            raiz_rel TEXT NOT NULL UNIQUE,
            arquivada INTEGER NOT NULL DEFAULT 0,
            criado_em INTEGER NOT NULL,
            atualizado_em INTEGER NOT NULL
        );
        CREATE TABLE habilidades_instaladas (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL,
            camada TEXT NOT NULL CHECK (camada IN ('fabrica', 'area', 'pasta', 'pessoal')),
            area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
            pasta_rel TEXT,
            pessoa TEXT,
            origem TEXT NOT NULL CHECK (origem IN ('fabrica', 'local', 'pasta', 'arquivo', 'repositorio')),
            origem_ref TEXT NOT NULL DEFAULT '',
            versao TEXT NOT NULL DEFAULT '1.0.0',
            terceiro INTEGER NOT NULL DEFAULT 0 CHECK (terceiro IN (0, 1)),
            ligada INTEGER NOT NULL DEFAULT 1 CHECK (ligada IN (0, 1)),
            tem_scripts INTEGER NOT NULL DEFAULT 0 CHECK (tem_scripts IN (0, 1)),
            manifesto_sha256 TEXT NOT NULL,
            arquivos_sha256_json TEXT NOT NULL DEFAULT '{}',
            instalada_por TEXT NOT NULL,
            instalada_em INTEGER NOT NULL,
            atualizada_em INTEGER NOT NULL
        );
        CREATE TABLE habilidades_quarentena (
            inspecao_id TEXT PRIMARY KEY,
            pessoa TEXT NOT NULL,
            origem TEXT NOT NULL CHECK (origem IN ('pasta', 'arquivo', 'repositorio')),
            origem_ref TEXT NOT NULL,
            escopo_alvo TEXT NOT NULL CHECK (escopo_alvo IN ('pessoal', 'equipe', 'pasta')),
            area_id TEXT REFERENCES areas(id) ON DELETE CASCADE,
            pasta_rel TEXT,
            resumo_sha256 TEXT NOT NULL,
            tem_scripts INTEGER NOT NULL DEFAULT 0,
            relatorio_json TEXT NOT NULL,
            caminho_temp TEXT NOT NULL,
            criado_em INTEGER NOT NULL,
            expira_em INTEGER NOT NULL,
            consumido_em INTEGER
        );",
    )
    .execute(&pool_nucleo)
    .await?;

    sqlx::query(
        "INSERT INTO habilidades_instaladas \
         (id, slug, camada, area_id, pasta_rel, pessoa, origem, origem_ref, versao, terceiro, \
          ligada, tem_scripts, manifesto_sha256, arquivos_sha256_json, instalada_por, \
          instalada_em, atualizada_em) \
         VALUES \
         ('hab_leg_upd', 'legada-upd', 'pessoal', NULL, NULL, 'leo', 'repositorio', \
          'HTTPS://github.com/exemplo/legada-upd', '1.0.0', 1, 1, 0, ?1, ?2, 'leo', 1500, 1500), \
         ('hab_leg_lote', 'legada-lote', 'pessoal', NULL, NULL, 'leo', 'arquivo', \
          'legada-lote.zip', '1.0.0', 1, 1, 0, ?3, ?4, 'leo', 1500, 1500)",
    )
    .bind(&resumo_v1)
    .bind(&arqs_v1_json)
    .bind(&resumo_pkg_v1)
    .bind(&arqs_pkg_v1_json)
    .execute(&pool_nucleo)
    .await?;

    // Quarentena legada incompatível com HTTPS:// maiúsculo e relatorio_json '{}' (pré-v1.3).
    sqlx::query(
        "INSERT INTO habilidades_quarentena \
         (inspecao_id, pessoa, origem, origem_ref, escopo_alvo, area_id, pasta_rel, \
          resumo_sha256, tem_scripts, relatorio_json, caminho_temp, criado_em, expira_em) \
         VALUES ('ins_leg_velha', 'leo', 'repositorio', 'HTTPS://github.com/exemplo/q', \
                 'pessoal', NULL, NULL, 'dddd', 0, '{}', '/tmp/q-velha', 1000, 2800)",
    )
    .execute(&pool_nucleo)
    .await?;

    let repo = RepositorioC5::novo(pool_nucleo.clone(), pool_eventos);
    repo.inicializar_esquemas().await?;
    repo.inicializar_esquemas().await?;

    // Achado 5.1: `HTTPS://` normalizado para `https://` em `origem_ref` e `origem_url`.
    let (ref_norm, url_norm): (String, String) = sqlx::query_as(
        "SELECT origem_ref, origem_url FROM habilidades_instaladas WHERE id = 'hab_leg_upd'",
    )
    .fetch_one(&pool_nucleo)
    .await?;
    assert_eq!(ref_norm, "https://github.com/exemplo/legada-upd");
    assert_eq!(url_norm, "https://github.com/exemplo/legada-upd");

    // Achado 5.2: quarentena legada incompatível descartada na migração (sem ficar dando 500).
    let qtd_q_velha: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM habilidades_quarentena WHERE inspecao_id = 'ins_leg_velha'",
    )
    .fetch_one(&pool_nucleo)
    .await?;
    assert_eq!(qtd_q_velha, 0);

    // Achado 1: atualização `sobrescrever: true` + `HAB-08` sobre habilidade migrada pré-v1.3.
    // Manifesto desserializado do formato legado de 8 campos (sem campos v1.3 em disco).
    let manifesto_legado_json = serde_json::json!({
        "slug": "legada-upd",
        "origem": "repositorio",
        "origem_ref": "https://github.com/exemplo/legada-upd",
        "versao": "1.0.0",
        "terceiro": true,
        "sha256_arquivos": arqs_v1,
        "resumo_sha256": resumo_v1,
        "instalada_em": 1500
    });
    let manifesto_legado: ManifestoHabilidadeLocal = serde_json::from_value(manifesto_legado_json)?;

    let q_v2 = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Repositorio,
                origem_ref: "https://github.com/exemplo/legada-upd".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: Some("Autor".to_owned()),
                origem_url: Some("https://github.com/exemplo/legada-upd".to_owned()),
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq(
                    "SKILL.md",
                    skill_md("legada-upd", "2.0.0", Some("MIT"), None),
                ),
                entrada_arq("guia.md", b"Guia v2 upstream\n".to_vec()),
            ],
            "/tmp/q-leg-v2",
            AGORA,
        )
        .await?;

    // Tentativa com mapa de arquivos adulterado no manifesto legado AINDA deve falhar com 409!
    let mut man_adulterado = manifesto_legado.clone();
    man_adulterado
        .sha256_arquivos
        .insert("guia.md".to_owned(), sha256_hex(b"hash-falso"));
    let err_adult = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_v2.inspecao_id.clone(),
                resumo_sha256: q_v2.resumo_sha256.clone(),
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 5,
                instalacao_existente: Some(InstalacaoExistenteHabilidade {
                    manifesto_anterior: man_adulterado,
                    estado_disco_sha256: manifesto_legado.sha256_arquivos.clone(),
                }),
            },
        )
        .await;
    assert_eq!(err_adult.as_ref().err().map(|e| e.status), Some(409));

    // Atualização legítima com edição manual `HAB-08` em `guia.md` -> sucesso (sem 409)!
    let mut disco_editado = manifesto_legado.sha256_arquivos.clone();
    disco_editado.insert(
        "guia.md".to_owned(),
        sha256_hex(b"Guia editado pelo usuario\n"),
    );
    let (hab_v2, plano_v2) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q_v2.inspecao_id,
                resumo_sha256: q_v2.resumo_sha256,
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 10,
                instalacao_existente: Some(InstalacaoExistenteHabilidade {
                    manifesto_anterior: manifesto_legado,
                    estado_disco_sha256: disco_editado,
                }),
            },
        )
        .await?;
    assert_eq!(hab_v2.versao, "2.0.0");
    assert_eq!(plano_v2.divergencias_hab08.len(), 1);
    assert_eq!(plano_v2.divergencias_hab08[0].caminho_rel, "guia.md");

    // Também funciona no fluxo de pacote (`instalar_pacote_habilidades_da_quarentena`).
    let manifesto_lote_legado: ManifestoHabilidadeLocal =
        serde_json::from_value(serde_json::json!({
            "slug": "legada-lote",
            "origem": "arquivo",
            "origem_ref": "legada-lote.zip",
            "versao": "1.0.0",
            "terceiro": true,
            "sha256_arquivos": arqs_pkg_v1,
            "resumo_sha256": resumo_pkg_v1,
            "instalada_em": 1500
        }))?;
    let q_lote = repo
        .registrar_quarentena_pacote_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "legada-lote-v2.zip".to_owned(),
                itens_rel: vec!["skills/legada-lote".to_owned()],
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq(
                "skills/legada-lote/SKILL.md",
                skill_md("legada-lote", "2.0.0", Some("MIT"), None),
            )],
            "/tmp/q-leg-lote-v2",
            AGORA + 20,
        )
        .await?;
    let mut existentes = BTreeMap::new();
    existentes.insert(
        "legada-lote".to_owned(),
        InstalacaoExistenteHabilidade {
            estado_disco_sha256: manifesto_lote_legado.sha256_arquivos.clone(),
            manifesto_anterior: manifesto_lote_legado,
        },
    );
    let (instaladas_lote, _) = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_lote.inspecao_id,
                resumo_sha256: q_lote.resumo_sha256,
                itens_rel: vec!["skills/legada-lote".to_owned()],
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 25,
                instalacoes_existentes: existentes,
            },
        )
        .await?;
    assert_eq!(instaladas_lote.len(), 1);
    assert_eq!(instaladas_lote[0].versao, "2.0.0");

    Ok(())
}

#[tokio::test]
async fn r4_achado2_desinstalacao_orfao_chmod_000_e_profundidade_sem_split_brain() -> Res {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let (dir, repo, _pool) = criar_ambiente().await?;
        let md = skill_md("skill-sb", "1.0.0", Some("MIT"), None);
        let q = repo
            .registrar_quarentena_habilidade(
                &PedidoInspecaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    tipo_ator: TipoAtor::Pessoa,
                    origem: OrigemInstalacaoHabilidade::Arquivo,
                    origem_ref: "sb.zip".to_owned(),
                    escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                    area_id: None,
                    pasta_rel: None,
                    autor_origem: None,
                    origem_url: None,
                    commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
                },
                &[entrada_arq("SKILL.md", md.clone())],
                "/tmp/q-sb",
                AGORA,
            )
            .await?;
        let (hab, plano) = repo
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
                    agora_s: AGORA + 2,
                    instalacao_existente: None,
                },
            )
            .await?;

        let raiz_conf = dir.path().join("skills-sb");
        let pasta_hab = raiz_conf.join("skill-sb");
        let adaptador = dir.path().join("adaptador-claude");
        fs::create_dir_all(&pasta_hab)?;
        fs::create_dir_all(&adaptador)?;
        fs::write(pasta_hab.join("SKILL.md"), &md)?;
        let man_bytes = serializar_manifesto_habilidade_local(&plano.manifesto)?;
        fs::write(pasta_hab.join(NOME_MANIFESTO_HABILIDADE), &man_bytes)?;
        symlink(&pasta_hab, adaptador.join("skill-sb"))?;

        // 1. Órfão arquivo `chmod 000` (daria `EACCES` se aberto com `O_RDONLY`).
        let arq_000 = pasta_hab.join("segredo.txt");
        fs::write(&arq_000, b"privado")?;
        fs::set_permissions(&arq_000, fs::Permissions::from_mode(0o000))?;

        // 2. Subpasta órfã `chmod 000`.
        let dir_000 = pasta_hab.join("trancada");
        fs::create_dir_all(&dir_000)?;
        fs::set_permissions(&dir_000, fs::Permissions::from_mode(0o000))?;

        // 3. Subárvore órfã mais profunda que `MAX_PROFUNDIDADE_HABILIDADE`.
        let mut cur = pasta_hab.join("fundo");
        fs::create_dir_all(&cur)?;
        for i in 0..=(MAX_PROFUNDIDADE_HABILIDADE + 2) {
            cur = cur.join(format!("n{i}"));
            fs::create_dir_all(&cur)?;
        }
        fs::write(cur.join("folha.txt"), b"x")?;

        let ctx = ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Admin,
            true,
            None,
        );

        let desinst_res = repo
            .desinstalar_habilidade_limpa(
                &ctx,
                &hab.id,
                "leo",
                Some(AlvoDiscoHabilidade {
                    raiz_confinamento: &raiz_conf,
                    caminho_rel_habilidade: "skill-sb",
                }),
                std::slice::from_ref(&adaptador),
                AGORA + 50,
            )
            .await;

        // Restaura permissões antes de checar asserções para garantir limpeza do `TempDir`.
        let _ = fs::set_permissions(&dir_000, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&arq_000, fs::Permissions::from_mode(0o600));

        let desinst = desinst_res?;
        let disco = desinst
            .disco
            .as_ref()
            .ok_or("resultado de disco esperado")?;
        assert!(!pasta_hab.join("SKILL.md").exists());
        assert!(!pasta_hab.join(NOME_MANIFESTO_HABILIDADE).exists());
        assert!(disco.manifesto_removido);
        assert!(!disco.pasta_removida);
        assert!(disco.orfaos_preservados.iter().any(|o| o == "segredo.txt"));
        assert!(disco.orfaos_preservados.iter().any(|o| o == "trancada"));
        assert!(
            disco
                .orfaos_preservados
                .iter()
                .any(|o| o.starts_with("fundo/"))
        );
        // Passo 3 (enlaces de adaptadores) e DELETE no banco concluídos sem split-brain!
        assert_eq!(disco.enlaces_adaptadores_removidos.len(), 1);
        assert!(fs::symlink_metadata(adaptador.join("skill-sb")).is_err());
        let pos = repo.obter_habilidade_visivel(&ctx, "leo", &hab.id).await;
        assert_eq!(pos.as_ref().err().map(|e| e.status), Some(404));
    }

    Ok(())
}

#[test]
fn r4_achado3_license_multilinha_lgpl_mais_gpl_vedada() -> Res {
    let casos_vedados = [
        "Dual License: GNU Lesser General Public License v3.0 and GNU General Public License, version 3.",
        "Licensed under the GNU General Public License, version 3.\nUnlike LGPL, this work requires full source disclosure.",
        "GNU Lesser General Public License v3.0\nAdditional modules licensed under GPL.",
    ];
    for texto in casos_vedados {
        let det = detectar_licenca_de_texto_license(texto)
            .ok_or("deveria detectar licença em texto multi-linha LGPL+GPL")?;
        let cls = classificar_licenca_spdx(&det);
        assert_eq!(
            cls.classificacao,
            ClassificacaoLicencaSpdx::Vedada,
            "LICENSE mencionando LGPL e GPL deve ser Vedada (obtido '{det}'): {texto}"
        );
    }

    // Controle positivo: LGPL pura permanece `LGPL-3.0-only` (`RequerAceite`, não `Vedada`).
    let det_lgpl = detectar_licenca_de_texto_license(
        "GNU Lesser General Public License\nVersion 3, 29 June 2007\n",
    )
    .ok_or("deveria detectar LGPL-3.0-only")?;
    assert_eq!(det_lgpl, "LGPL-3.0-only");
    assert_eq!(
        classificar_licenca_spdx(&det_lgpl).classificacao,
        ClassificacaoLicencaSpdx::RequerAceite
    );

    Ok(())
}

#[tokio::test]
async fn r4_achado4_desinstalacao_pasta_execucao_automatica_exige_admin_n3() -> Res {
    let (dir, repo, _pool) = criar_ambiente().await?;

    // Instala habilidade em pasta de execução automática (`.codex/skills`, `C5-07.4` / `PS-A7`).
    let md = skill_md("skill-codex", "1.0.0", Some("MIT"), None);
    let q = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "codex.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pasta,
                area_id: Some(AREA_A.to_owned()),
                pasta_rel: Some(".codex/skills".to_owned()),
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq("SKILL.md", md.clone())],
            "/tmp/q-codex",
            AGORA,
        )
        .await?;
    let (hab, plano) = repo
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
                agora_s: AGORA + 2,
                instalacao_existente: None,
            },
        )
        .await?;

    let raiz_conf = dir.path().join("area-a");
    let pasta_hab = raiz_conf.join(".codex/skills/skill-codex");
    fs::create_dir_all(&pasta_hab)?;
    fs::write(pasta_hab.join("SKILL.md"), &md)?;
    fs::write(
        pasta_hab.join(NOME_MANIFESTO_HABILIDADE),
        serializar_manifesto_habilidade_local(&plano.manifesto)?,
    )?;
    let alvo = AlvoDiscoHabilidade {
        raiz_confinamento: &raiz_conf,
        caminho_rel_habilidade: ".codex/skills/skill-codex",
    };

    // 1. Operador da área (`ana`) -> 403 (`habilidade.execucao_automatica_requer_nivel3`)!
    let ctx_ana_op = ctx_auth(
        PapelConta::Membro,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Operacao,
        false,
        Some(PapelArea::Operador),
    );
    let err_op = repo
        .desinstalar_habilidade_limpa(&ctx_ana_op, &hab.id, "ana", Some(alvo), &[], AGORA + 10)
        .await;
    assert_eq!(err_op.as_ref().err().map(|e| e.status), Some(403));
    assert_eq!(
        err_op.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.execucao_automatica_requer_nivel3")
    );

    // 2. Admin sem Nível 3 -> 403!
    let ctx_adm_sem_n3 = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        false,
        Some(PapelArea::Administrador),
    );
    let err_sem_n3 = repo
        .desinstalar_habilidade_limpa(&ctx_adm_sem_n3, &hab.id, "leo", Some(alvo), &[], AGORA + 11)
        .await;
    assert_eq!(err_sem_n3.as_ref().err().map(|e| e.status), Some(403));
    assert_eq!(
        err_sem_n3.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.execucao_automatica_requer_nivel3")
    );

    // 3. Admin com Nível 3 mas aparelho Normal (não `Admin`, CM-13) -> 403!
    let ctx_adm_aparelho_normal = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Operacao,
        true,
        Some(PapelArea::Administrador),
    );
    let err_ap = repo
        .desinstalar_habilidade_limpa(
            &ctx_adm_aparelho_normal,
            &hab.id,
            "leo",
            Some(alvo),
            &[],
            AGORA + 12,
        )
        .await;
    assert_eq!(err_ap.as_ref().err().map(|e| e.status), Some(403));
    assert_eq!(
        err_ap.as_ref().err().map(|e| e.codigo.as_str()),
        Some("habilidade.execucao_automatica_requer_nivel3")
    );

    // Disco e banco seguem intactos após todas as tentativas recusadas.
    assert!(pasta_hab.join("SKILL.md").exists());

    // 4. Verificação direta de `planejar_desinstalacao_habilidade` em `.claude/hooks` e `.github/workflows`.
    for pasta_auto in [".claude/hooks", ".github/workflows"] {
        let aut = RegistroAutoritativoHabilidade {
            id: "hab_auto".to_owned(),
            slug: "auto-hook".to_owned(),
            camada: CamadaHabilidade::Pasta,
            origem: OrigemHabilidade::Arquivo,
            area_id: Some(AREA_A.to_owned()),
            pasta_rel: Some(pasta_auto.to_owned()),
            pessoa: None,
            terceiro: true,
            licenca_spdx: "MIT".to_owned(),
            licenca_aceite_por: None,
            licenca_aceite_em: None,
            autor_origem: String::new(),
            origem_url: String::new(),
            commit_sha: COMMIT_EXEMPLO.to_owned(),
            caminho_no_pacote: String::new(),
            manifesto_sha256: "a".repeat(64),
            arquivos_sha256: BTreeMap::new(),
        };
        let err_dom = planejar_desinstalacao_habilidade(
            &aut,
            "ana",
            PapelConta::Membro,
            TipoAtor::Pessoa,
            EscopoAparelho::Operacao,
            true,
            false,
        );
        assert_eq!(err_dom.as_ref().err().map(|e| e.status), Some(403));
        let ok_dom = planejar_desinstalacao_habilidade(
            &aut,
            "leo",
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAparelho::Admin,
            true,
            true,
        );
        assert!(ok_dom.is_ok());
    }

    // 5. Administrador humano + aparelho `Admin` + Nível 3 -> sucesso (200)!
    let ctx_adm_n3 = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        true,
        None,
    );
    let ok_desinst = repo
        .desinstalar_habilidade_limpa(&ctx_adm_n3, &hab.id, "leo", Some(alvo), &[], AGORA + 20)
        .await?;
    assert!(!pasta_hab.join("SKILL.md").exists());
    assert!(ok_desinst.disco.as_ref().is_some_and(|d| d.pasta_removida));
    assert_eq!(
        repo.obter_habilidade_visivel(&ctx_adm_n3, "leo", &hab.id)
            .await
            .err()
            .map(|e| e.status),
        Some(404)
    );

    Ok(())
}

#[tokio::test]
async fn r4_achado6_nome_nao_utf8_ext4_integridade_e_desinstalacao() -> Res {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let (dir, repo, _pool) = criar_ambiente().await?;
        let md = skill_md("skill-nonutf8", "1.0.0", Some("MIT"), None);
        let q = repo
            .registrar_quarentena_habilidade(
                &PedidoInspecaoHabilidade {
                    ator_pessoa: "leo".to_owned(),
                    tipo_ator: TipoAtor::Pessoa,
                    origem: OrigemInstalacaoHabilidade::Arquivo,
                    origem_ref: "nonutf8.zip".to_owned(),
                    escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                    area_id: None,
                    pasta_rel: None,
                    autor_origem: None,
                    origem_url: None,
                    commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
                },
                &[entrada_arq("SKILL.md", md.clone())],
                "/tmp/q-nonutf8",
                AGORA,
            )
            .await?;
        let (hab, plano) = repo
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
                    agora_s: AGORA + 2,
                    instalacao_existente: None,
                },
            )
            .await?;

        let raiz_conf = dir.path().join("skills-nonutf8");
        let pasta_hab = raiz_conf.join("skill-nonutf8");
        fs::create_dir_all(&pasta_hab)?;
        fs::write(pasta_hab.join("SKILL.md"), &md)?;
        fs::write(
            pasta_hab.join(NOME_MANIFESTO_HABILIDADE),
            serializar_manifesto_habilidade_local(&plano.manifesto)?,
        )?;

        // Cria arquivo real com nome não-UTF-8 (`b"oculto-\xff.sh"`) via `OsStrExt`.
        let nome_raw = OsStr::from_bytes(b"oculto-\xff.sh");
        let caminho_nao_utf8 = pasta_hab.join(nome_raw);
        fs::write(&caminho_nao_utf8, b"#!/bin/sh\nid\n")?;

        let ctx = ctx_auth(
            PapelConta::Administrador,
            TipoAtor::Pessoa,
            EscopoAcessoConta::Completo,
            EscopoAparelho::Admin,
            true,
            None,
        );

        // 1. Integridade: JAMAIS pode reportar `Integra`; deve registrar o arquivo não-UTF-8 como `Orfao` (`Alterada`).
        let rels = repo
            .verificar_integridade_habilidades(&ctx, "leo", None, Some(&hab.id), |_| {
                ler_estado_disco_habilidade(&raiz_conf, "skill-nonutf8")
            })
            .await?;
        assert_eq!(rels.len(), 1);
        assert_eq!(rels[0].estado, EstadoIntegridadeHabilidade::Alterada);
        assert!(rels[0].divergencias.iter().any(|d| {
            d.tipo == TipoDivergenciaIntegridade::Orfao && d.caminho.starts_with("oculto-")
        }));

        // 2. Desinstalação limpa: preserva `b"oculto-\xff.sh"`, mantém `pasta_removida = false` e remove do banco.
        let desinst = repo
            .desinstalar_habilidade_limpa(
                &ctx,
                &hab.id,
                "leo",
                Some(AlvoDiscoHabilidade {
                    raiz_confinamento: &raiz_conf,
                    caminho_rel_habilidade: "skill-nonutf8",
                }),
                &[],
                AGORA + 20,
            )
            .await?;
        let disco = desinst
            .disco
            .as_ref()
            .ok_or("resultado de disco esperado")?;
        assert!(!disco.pasta_removida);
        assert!(
            disco
                .orfaos_preservados
                .iter()
                .any(|o| o.starts_with("oculto-"))
        );
        assert!(fs::symlink_metadata(&caminho_nao_utf8).is_ok());
        assert!(!pasta_hab.join("SKILL.md").exists());
        assert_eq!(
            repo.obter_habilidade_visivel(&ctx, "leo", &hab.id)
                .await
                .err()
                .map(|e| e.status),
            Some(404)
        );
    }

    Ok(())
}

#[tokio::test]
async fn r4_achado7_sobrescrever_hab08_preserva_tem_scripts_sem_extensao() -> Res {
    let (_dir, repo, pool) = criar_ambiente().await?;

    // v1 pessoal contém executável sem extensão (`bin/hook` com shebang `#!/bin/sh`) -> `tem_scripts = 1`.
    let q1 = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "hook-v1.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[
                entrada_arq(
                    "SKILL.md",
                    skill_md("skill-hook", "1.0.0", Some("MIT"), None),
                ),
                entrada_arq("bin/hook", b"#!/bin/sh\necho v1\n".to_vec()),
            ],
            "/tmp/q-hook-v1",
            AGORA,
        )
        .await?;
    assert!(q1.tem_scripts);
    let (h1, p1) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q1.inspecao_id,
                resumo_sha256: q1.resumo_sha256,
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
                agora_s: AGORA + 2,
                instalacao_existente: None,
            },
        )
        .await?;
    assert!(h1.tem_scripts);

    // v2 remove `bin/hook` (`quarentena.tem_scripts == false`), mas usuário editou `bin/hook` em disco:
    // `HAB-08` preserva `bin/hook` -> `tem_scripts` DEVE permanecer `true` (`1`)!
    let q2 = repo
        .registrar_quarentena_habilidade(
            &PedidoInspecaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "hook-v2.zip".to_owned(),
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq(
                "SKILL.md",
                skill_md("skill-hook", "2.0.0", Some("MIT"), None),
            )],
            "/tmp/q-hook-v2",
            AGORA + 10,
        )
        .await?;
    assert!(!q2.tem_scripts);

    let mut disco_com_hook_editado = p1.manifesto.sha256_arquivos.clone();
    disco_com_hook_editado.insert(
        "bin/hook".to_owned(),
        sha256_hex(b"#!/bin/sh\necho editado\n"),
    );
    let (h2, p2) = repo
        .instalar_habilidade_da_quarentena(
            &PedidoInstalacaoHabilidade {
                inspecao_id: q2.inspecao_id,
                resumo_sha256: q2.resumo_sha256,
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoHabilidade {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 12,
                instalacao_existente: Some(InstalacaoExistenteHabilidade {
                    manifesto_anterior: p1.manifesto,
                    estado_disco_sha256: disco_com_hook_editado.clone(),
                }),
            },
        )
        .await?;
    assert!(!p2.divergencias_hab08.is_empty());
    assert!(
        h2.tem_scripts,
        "tem_scripts deve permanecer true quando HAB-08 preserva bin/hook"
    );
    let ts_db: i64 =
        sqlx::query_scalar("SELECT tem_scripts FROM habilidades_instaladas WHERE id = ?1")
            .bind(&h2.id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(ts_db, 1);

    // Promoção futura pessoal -> equipe SEM Nível 3 deve continuar bloqueada com 403!
    let ctx_adm_sem_n3 = ctx_auth(
        PapelConta::Administrador,
        TipoAtor::Pessoa,
        EscopoAcessoConta::Completo,
        EscopoAparelho::Admin,
        false,
        Some(PapelArea::Administrador),
    );
    let err_prom = repo
        .promover_habilidade_pessoal_para_area(
            &ctx_adm_sem_n3,
            &h2.id,
            AREA_A,
            "leo",
            false,
            AGORA + 20,
        )
        .await;
    assert_eq!(err_prom.as_ref().err().map(|e| e.status), Some(403));

    // Mesmo invariante no fluxo de pacote (`instalar_pacote_habilidades_da_quarentena`):
    let q_lote = repo
        .registrar_quarentena_pacote_habilidades(
            &PedidoInspecaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
                origem: OrigemInstalacaoHabilidade::Arquivo,
                origem_ref: "hook-v3-lote.zip".to_owned(),
                itens_rel: vec!["skills/skill-hook".to_owned()],
                escopo_alvo: EscopoAlvoHabilidade::Pessoal,
                area_id: None,
                pasta_rel: None,
                autor_origem: None,
                origem_url: None,
                commit_sha: Some(COMMIT_EXEMPLO.to_owned()),
            },
            &[entrada_arq(
                "skills/skill-hook/SKILL.md",
                skill_md("skill-hook", "3.0.0", Some("MIT"), None),
            )],
            "/tmp/q-hook-v3",
            AGORA + 30,
        )
        .await?;
    assert!(!q_lote.tem_scripts);
    let mut existentes = BTreeMap::new();
    existentes.insert(
        "skill-hook".to_owned(),
        InstalacaoExistenteHabilidade {
            manifesto_anterior: p2.manifesto,
            estado_disco_sha256: disco_com_hook_editado,
        },
    );
    let (h3_lote, _) = repo
        .instalar_pacote_habilidades_da_quarentena(
            &PedidoInstalacaoPacoteHabilidades {
                inspecao_id: q_lote.inspecao_id,
                resumo_sha256: q_lote.resumo_sha256,
                itens_rel: vec!["skills/skill-hook".to_owned()],
                sobrescrever: true,
                aceitar_licenca_bloqueada: false,
            },
            &ContextoInstalacaoPacoteHabilidades {
                ator_pessoa: "leo".to_owned(),
                papel: PapelConta::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopo_aparelho: EscopoAparelho::Admin,
                nivel3_ok: true,
                pode_escrever_area: true,
                agora_s: AGORA + 32,
                instalacoes_existentes: existentes,
            },
        )
        .await?;
    assert_eq!(h3_lote.len(), 1);
    assert!(
        h3_lote[0].tem_scripts,
        "fluxo pacote também deve preservar tem_scripts = true quando HAB-08 preserva bin/hook"
    );

    Ok(())
}
