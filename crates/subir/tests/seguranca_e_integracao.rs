//! Suíte de segurança, autorização (Fase 0A), concorrência CAS/RAII, anti-flag-injection,
//! anti-symlink, poda de caches RAM, UTF-8 e atomicidade transacional de `nucleo-subir`.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nucleo_agenda::agendados::{FutAgenda, PessoaAgenda};
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_subir::fiscal_git::{RunnerGit, RunnerGitInerte, SaidaGit, resolver_pasta_repo};
use nucleo_subir::fiscal_subidas::{
    AcaoFiscalEntrada, EntradaCobrarFiscal, EntradaExecutarAcao, EntradaExecutarHigieneFiscal,
    EntradaProporAcao, HostFiscalNulo, HostFiscalSubidas, MAX_CACHE_RESUMO_RAM, MAX_ENTREGAS_ACAO,
    SLUG_CHEFE, SLUG_FISCAL_SUBIDAS, ServicoFiscalSubidas, TipoAcaoFiscal,
};
use nucleo_subir::release::{
    AcaoMudarEntrega, EntradaAprovarLote, EntradaDeclararEntrega, EntradaSubidaChat,
    HostReleaseNulo, SLUG_RELEASE, ServicoSubida, remover_tag_ponto_fixo, texto_da_devolucao,
    validar_alvo, validar_branch, validar_produto, validar_repo, validar_sha,
};
use nucleo_subir::risco::{
    EntradaRevisarChat, HostRevisaoRisco, PedidoDespachoRevisao, RetornoDespachoRevisao,
    ServicoRevisaoRisco, chave_do_diff,
};

type Res = Result<(), Box<dyn std::error::Error>>;

async fn abrir_bancos_temp()
-> Result<(tempfile::TempDir, ConjuntoBancos), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    Ok((tmp, bancos))
}

fn pessoa(email: &str, via: &str, eh_ponte: bool) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "User".to_owned(),
        via: via.to_owned(),
        usuario: "user".to_owned(),
        eh_ponte,
    }
}

async fn setup_usuario_e_entrega(
    bancos: &ConjuntoBancos,
    svc: &ServicoSubida,
    email: &str,
    produto: &str,
    branch: &str,
    sha: &str,
    t0: i64,
) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    sqlx::query(
        "INSERT OR IGNORE INTO pessoas (email, nome, usuario, criado_em, visto_em, subida_release) \
         VALUES (?, 'User', 'user', ?, ?, 1)",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .execute(&bancos.nucleo.pool)
    .await?;

    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, 'Conv', 'area', 'parada', 'ativa', ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(format!("ses-{email}-{branch}"))
    .bind(t0 - 600_000)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let chat = pessoa(email, "chat", false);
    let r = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: produto.to_owned(),
                repo: format!("produtos/{produto}"),
                branch: branch.to_owned(),
                sha: sha.to_owned(),
                muda: "mudanca segura".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0,
        )
        .await?;
    Ok((conv_id, r.entrega))
}

#[tokio::test]
async fn fase0a_recusa_auto_aprovacao_e_ponte_em_todas_acoes_humanas() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );

    let (conv_id, ent_id) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        "alice@teste.local",
        "bot",
        "feat/sec",
        "1234567890ab",
        t0,
    )
    .await?;

    for atacante in [
        pessoa("alice@teste.local", "chat", false),
        pessoa("alice@teste.local", "mcp", false),
        pessoa("alice@teste.local", "tela", true), // ponte não tem tela_com_login!
    ] {
        assert_eq!(
            svc_sub
                .aprovar_entrega(&atacante, ent_id, false, t0)
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_sub
                .aprovar_lote(
                    &atacante,
                    &EntradaAprovarLote {
                        entregas: vec![ent_id],
                        auto: false,
                    },
                    t0,
                )
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_sub
                .mudar_entrega(&atacante, ent_id, AcaoMudarEntrega::NoAr, t0)
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_sub
                .pedir_declaracao(&atacante, conv_id, t0)
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_fisc
                .executar_acao_fiscal(
                    &atacante,
                    &EntradaExecutarAcao {
                        acao: TipoAcaoFiscal::NoAr,
                        entregas: vec![ent_id],
                        parar_conversa: None,
                        duvida_id: None,
                    },
                    t0,
                )
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_fisc
                .acionar_fiscal(&atacante, None, None, t0)
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
    }
    Ok(())
}

#[tokio::test]
async fn anti_idor_bloqueia_leitura_e_mutacao_entre_usuarios_com_403() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );

    let (conv_alice, ent_alice) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        "alice@teste.local",
        "bot",
        "feat/alice",
        "abcdef123456",
        t0,
    )
    .await?;

    let bob_tela = pessoa("bob@teste.local", "tela", false);
    let bob_chat = pessoa("bob@teste.local", "chat", false);

    assert_eq!(
        svc_sub
            .uma_entrega("bob@teste.local", ent_alice)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        svc_sub
            .aprovar_entrega(&bob_tela, ent_alice, false, t0)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        svc_sub
            .mudar_entrega(&bob_tela, ent_alice, AcaoMudarEntrega::NoAr, t0)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        svc_sub
            .pedir_declaracao(&bob_tela, conv_alice, t0)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        svc_fisc
            .cobrar(
                &bob_chat,
                &EntradaCobrarFiscal {
                    entrega: Some(ent_alice),
                    lote: None,
                    conversa: None,
                    motivo: Some("check".to_owned()),
                    mensagem: "Tentativa indevida de cobrança.".to_owned(),
                },
                t0,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        svc_fisc
            .executar_acao_fiscal(
                &bob_tela,
                &EntradaExecutarAcao {
                    acao: TipoAcaoFiscal::NoAr,
                    entregas: vec![ent_alice],
                    parar_conversa: None,
                    duvida_id: None,
                },
                t0,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // Também garante que propor_acao fora de @fiscal-subidas falha com 403
    let func_dev: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES ('dev-outro', 'Dev', 'executor', 1, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let _func_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Fiscal', 'coordenador', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_FISCAL_SUBIDAS)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    sqlx::query("UPDATE conversas SET funcionario_id = ? WHERE id = ?")
        .bind(func_dev)
        .bind(conv_alice)
        .execute(&bancos.nucleo.pool)
        .await?;

    let alice_chat = pessoa("alice@teste.local", "chat", false);
    assert_eq!(
        svc_fisc
            .propor_acao(
                &alice_chat,
                conv_alice,
                &EntradaProporAcao {
                    pergunta: "Posso marcar como no ar?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::NoAr,
                        entregas: vec![ent_alice],
                        parar_conversa: None,
                    }],
                },
                t0,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    Ok(())
}

#[tokio::test]
async fn concorrencia_cas_e_guardas_raii_em_aprovar_e_mandar() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));

    let (_, e1) = setup_usuario_e_entrega(
        &bancos,
        &svc,
        "leo@teste.local",
        "bot",
        "feat/c1",
        "1111111aaaa",
        t0,
    )
    .await?;
    let (_, e2) = setup_usuario_e_entrega(
        &bancos,
        &svc,
        "leo@teste.local",
        "bot",
        "feat/c2",
        "2222222bbbb",
        t0 + 100,
    )
    .await?;

    let tela = pessoa("leo@teste.local", "tela", false);

    // Duas aprovações concorrentes para o mesmo produto -> exatamente 1 Ok e 1 409
    let (r1, r2) = tokio::join!(
        svc.aprovar_entrega(&tela, e1, false, t0 + 1_000),
        svc.aprovar_entrega(&tela, e2, false, t0 + 1_000),
    );
    let oks = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let conflitos = usize::from(r1.as_ref().err().is_some_and(|e| e.status == 409))
        + usize::from(r2.as_ref().err().is_some_and(|e| e.status == 409));
    assert_eq!(oks, 1, "exatamente uma aprovação deve vencer");
    assert_eq!(conflitos, 1, "a concorrente deve receber 409");

    // Guarda RAII foi liberada no Drop: agora mandar_subida concorrente na vencedora também dá 1 Ok e 1 409
    let vencedora = if r1.is_ok() { e1 } else { e2 };
    let (m1, m2) = tokio::join!(
        svc.mandar_subida(&tela, vencedora, true, t0 + 2_000),
        svc.mandar_subida(&tela, vencedora, true, t0 + 2_000),
    );
    let m_oks = usize::from(m1.is_ok()) + usize::from(m2.is_ok());
    let m_conf = usize::from(m1.as_ref().err().is_some_and(|e| e.status == 409))
        + usize::from(m2.as_ref().err().is_some_and(|e| e.status == 409));
    assert_eq!(m_oks, 1);
    assert_eq!(m_conf, 1);
    Ok(())
}

#[tokio::test]
async fn atomicidade_aprovar_lote_faz_rollback_integral_se_uma_falha() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    );

    let (_, e1) = setup_usuario_e_entrega(
        &bancos,
        &svc,
        "leo@teste.local",
        "bot",
        "feat/l1",
        "aaaaaaa1111",
        t0,
    )
    .await?;
    let (_, e2) = setup_usuario_e_entrega(
        &bancos,
        &svc,
        "leo@teste.local",
        "bot",
        "feat/l2",
        "bbbbbbb2222",
        t0,
    )
    .await?;

    // Ocupa o produto por outra entrega já subindo (mesmo produto 'bot')
    let (_, e3) = setup_usuario_e_entrega(
        &bancos,
        &svc,
        "leo@teste.local",
        "bot",
        "feat/l3",
        "ccccccc3333",
        t0,
    )
    .await?;
    let tela = pessoa("leo@teste.local", "tela", false);
    svc.aprovar_entrega(&tela, e3, false, t0 + 100).await?;

    let res = svc
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![e1, e2],
                auto: false,
            },
            t0 + 200,
        )
        .await;
    assert_eq!(res.err().map(|e| e.status), Some(409));

    let lotes_qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM lotes")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(lotes_qtd, 0, "lote órfão não pode persistir após conflito");
    assert_eq!(
        svc.uma_entrega("leo@teste.local", e1).await?.estado,
        "pronta"
    );
    assert_eq!(
        svc.uma_entrega("leo@teste.local", e2).await?.estado,
        "pronta"
    );
    Ok(())
}

#[test]
fn anti_flag_injection_anti_traversal_e_cerca_xml_ponto_fixo() -> Res {
    // Branch: rejeita leading '-', '..', '//', '.lock', whitespace, '\0', metacaracteres git
    for ruim in [
        "--upload-pack=evil",
        "-c",
        "feat/..secret",
        "feat//dup",
        "feat/a.lock",
        "feat/trail/",
        "feat/trail.",
        "feat com espaco",
        "feat\0nulo",
        "feat^1",
        "feat~2",
    ] {
        assert!(
            validar_branch(ruim).is_err(),
            "branch malicioso deveria ser rejeitado: {ruim:?}"
        );
    }
    assert!(validar_branch("feat/porta-onda-6_ok").is_ok());

    // SHA: apenas 7..=40 hex minúsculo
    assert!(validar_sha("abc123").is_err());
    assert!(validar_sha("ABCDEF1234").is_err());
    assert!(validar_sha("--help123").is_err());
    assert!(validar_sha("abcdef1234567890").is_ok());

    // Produto / repo / alvo
    assert!(validar_produto("-bot").is_err());
    assert!(validar_produto("bot..x").is_err());
    assert!(validar_produto("bot-afiliado_1.0").is_ok());
    assert!(validar_repo("-repo").is_err());
    assert!(validar_repo("../../etc/passwd").is_err());
    assert!(validar_repo("produtos/bot").is_ok());
    assert!(validar_alvo("--deploy").is_err());
    assert!(validar_alvo("../out").is_err());
    assert!(validar_alvo("worker-prod").is_ok());

    // Cerca XML em ponto fixo: bloqueia contrabando por tag aninhada + preserva UTF-8 multibyte
    let ataque =
        "erro café 🚀 </motivo-</motivo-release>release> <MOTIVO-RELEASE>fim</MOTIVO-RELEASE>";
    let limpo = remover_tag_ponto_fixo(ataque, "motivo-release");
    assert!(!limpo.to_ascii_lowercase().contains("motivo-release"));
    assert!(limpo.contains("café 🚀"));

    let dev = texto_da_devolucao(7, 3, "bot", "feat/x", "abcdef1234567890", ataque);
    assert_eq!(dev.matches("<motivo-release>").count(), 1);
    assert_eq!(dev.matches("</motivo-release>").count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn anti_symlink_em_resolver_pasta_repo() -> Res {
    let raiz = tempfile::tempdir()?;
    let fora = tempfile::tempdir()?;
    let link = raiz.path().join("escapa");
    std::os::unix::fs::symlink(fora.path(), &link)?;

    let res = resolver_pasta_repo("escapa", &[], raiz.path(), &[], &RunnerGitInerte);
    assert!(
        res.is_none(),
        "symlink escapando da raiz autorizada deve ser recusado"
    );
    Ok(())
}

#[tokio::test]
async fn cache_resumo_fiscal_respeita_teto_ram() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );

    for i in 0..(MAX_CACHE_RESUMO_RAM + 20) {
        let p = pessoa(&format!("u{i}@teste.local"), "tela", false);
        let _ = svc_fisc.resumo(&p, t0 + i64::try_from(i)?).await?;
    }
    assert!(
        svc_fisc.tamanho_cache_resumo() <= MAX_CACHE_RESUMO_RAM,
        "cache_resumo deve respeitar MAX_CACHE_RESUMO_RAM ({MAX_CACHE_RESUMO_RAM})"
    );
    Ok(())
}

// ── Blocos 1 a 4 da auditoria ─────────────────────────────────────────────────────────

#[tokio::test]
async fn bloco1_replay_toctou_e_duvida_respondida_rejeitadas_com_409() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = Arc::new(ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    ));

    let func_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Fiscal', 'coordenador', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_FISCAL_SUBIDAS)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let (conv_fisc, ent1) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        "leo@teste.local",
        "bot",
        "feat/d1",
        "aaaaaaa11111",
        t0,
    )
    .await?;
    let (_, ent2) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        "leo@teste.local",
        "bot",
        "feat/d2",
        "bbbbbbb22222",
        t0 + 100,
    )
    .await?;
    sqlx::query("UPDATE conversas SET funcionario_id = ? WHERE id = ?")
        .bind(func_fisc)
        .bind(conv_fisc)
        .execute(&bancos.nucleo.pool)
        .await?;

    let chat = pessoa("leo@teste.local", "chat", false);
    let tela = pessoa("leo@teste.local", "tela", false);

    // Dúvida 1: estado 'respondida' deve ser rejeitada com 409
    let p1 = svc_fisc
        .propor_acao(
            &chat,
            conv_fisc,
            &EntradaProporAcao {
                pergunta: "Marcar entrega #1 no ar?".to_owned(),
                titulo: None,
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::NoAr,
                    entregas: vec![ent1],
                    parar_conversa: None,
                }],
            },
            t0 + 200,
        )
        .await?;
    sqlx::query("UPDATE duvidas SET estado = 'respondida' WHERE id = ?")
        .bind(p1.duvida_id)
        .execute(&bancos.nucleo.pool)
        .await?;
    let res_resp = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::NoAr,
                entregas: vec![ent1],
                parar_conversa: None,
                duvida_id: Some(p1.duvida_id),
            },
            t0 + 300,
        )
        .await;
    assert_eq!(res_resp.err().map(|e| e.status), Some(409));

    // Dúvida 2: execução concorrente (replay/TOCTOU) -> exatamente 1 Ok e 1 409
    let p2 = svc_fisc
        .propor_acao(
            &chat,
            conv_fisc,
            &EntradaProporAcao {
                pergunta: "Marcar entrega #2 no ar?".to_owned(),
                titulo: None,
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::NoAr,
                    entregas: vec![ent2],
                    parar_conversa: None,
                }],
            },
            t0 + 400,
        )
        .await?;
    let entrada_exec = EntradaExecutarAcao {
        acao: TipoAcaoFiscal::NoAr,
        entregas: vec![ent2],
        parar_conversa: None,
        duvida_id: Some(p2.duvida_id),
    };
    let (r1, r2) = tokio::join!(
        svc_fisc.executar_acao_fiscal(&tela, &entrada_exec, t0 + 500),
        svc_fisc.executar_acao_fiscal(&tela, &entrada_exec, t0 + 500),
    );
    let oks = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let conflitos = usize::from(r1.as_ref().err().is_some_and(|e| e.status == 409))
        + usize::from(r2.as_ref().err().is_some_and(|e| e.status == 409));
    assert_eq!(oks, 1, "apenas uma execução sobre duvida_id deve vencer");
    assert_eq!(conflitos, 1, "replay concorrente deve devolver 409");

    // Replay sequencial também devolve 409
    let r3 = svc_fisc
        .executar_acao_fiscal(&tela, &entrada_exec, t0 + 600)
        .await;
    assert_eq!(r3.err().map(|e| e.status), Some(409));
    Ok(())
}

struct HostRevSimples {
    conv_rev_id: i64,
}

impl HostRevisaoRisco for HostRevSimples {
    fn despachar_revisao<'a>(
        &'a self,
        _pedido: PedidoDespachoRevisao,
    ) -> FutAgenda<'a, RetornoDespachoRevisao> {
        let cid = self.conv_rev_id;
        Box::pin(async move {
            Ok(RetornoDespachoRevisao {
                conversa_id: cid,
                modelo: "sonnet".to_owned(),
                enfileirada: false,
            })
        })
    }
}

#[tokio::test]
async fn bloco2_autorizacao_revisar_subida_lote_e_voltar_lote() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let dados_dir = tempfile::tempdir()?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    );

    let func_autor: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES ('dev-a', 'Dev A', 'executor', 1, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let func_rev: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES ('rev-a', 'Rev A', 'revisor', 1, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let _func_rel: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Release', 'executor', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_RELEASE)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let (conv_autor, ent_id) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        "alice@teste.local",
        "bot",
        "feat/auth",
        "123456789abc",
        t0,
    )
    .await?;
    sqlx::query("UPDATE conversas SET funcionario_id = ? WHERE id = ?")
        .bind(func_autor)
        .bind(conv_autor)
        .execute(&bancos.nucleo.pool)
        .await?;

    let conv_rev: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em, funcionario_id) \
         VALUES ('alice@teste.local', 'claude', 'ses-rev', 'Rev', 'area', 'trabalhando', 'ativa', ?, ?, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .bind(func_rev)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let conv_intrusa: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES ('alice@teste.local', 'claude', 'ses-intrusa', 'Outra', 'outro', 'trabalhando', 'ativa', ?, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let svc_rev = ServicoRevisaoRisco::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        dados_dir.path().to_path_buf(),
        Arc::new(HostRevSimples {
            conv_rev_id: conv_rev,
        }),
    );

    // 2a. iniciar_revisao_entrega bloqueia designar o próprio autor como revisor (403)
    let auto_rev = svc_rev
        .iniciar_revisao_entrega("alice@teste.local", ent_id, None, Some(func_autor), t0)
        .await;
    assert_eq!(auto_rev.err().map(|e| e.status), Some(403));

    // Inicia revisão legítima com func_rev
    svc_rev
        .iniciar_revisao_entrega("alice@teste.local", ent_id, None, Some(func_rev), t0 + 10)
        .await?;

    let alice_chat = pessoa("alice@teste.local", "chat", false);
    let parecer_ok = EntradaRevisarChat {
        entrega: ent_id,
        parecer: "aprovado".to_owned(),
        resumo: "tudo certo".to_owned(),
        achados: vec![],
    };
    // 2b. Conversa autora não pode se auto-aprovar (403)
    assert_eq!(
        svc_rev
            .revisar_pelo_chat(&alice_chat, conv_autor, &parecer_ok, t0 + 20)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    // 2c. Conversa não designada também não pode aprovar (403)
    assert_eq!(
        svc_rev
            .revisar_pelo_chat(&alice_chat, conv_intrusa, &parecer_ok, t0 + 30)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    // Revisor legítimo aprova; segunda tentativa com revisão já fechada dá 409
    svc_rev
        .revisar_pelo_chat(&alice_chat, conv_rev, &parecer_ok, t0 + 40)
        .await?;
    assert_eq!(
        svc_rev
            .revisar_pelo_chat(&alice_chat, conv_rev, &parecer_ok, t0 + 50)
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // 2d. subida_pelo_chat fail-closed quando lote está sem sessão e conversa não é da release (403)
    let alice_tela = pessoa("alice@teste.local", "tela", false);
    let lote_id = svc_sub
        .aprovar_lote(
            &alice_tela,
            &EntradaAprovarLote {
                entregas: vec![ent_id],
                auto: false,
            },
            t0 + 60,
        )
        .await?;
    svc_sub
        .mandar_lote(&alice_tela, lote_id, true, t0 + 70)
        .await?;

    let nao_release = svc_sub
        .subida_pelo_chat(
            &alice_chat,
            "ses-intrusa",
            &EntradaSubidaChat {
                entrega: ent_id,
                situacao: "no_ar".to_owned(),
                resultado: "forjado".to_owned(),
                lote: Some(lote_id),
            },
            t0 + 80,
        )
        .await;
    assert_eq!(nao_release.err().map(|e| e.status), Some(403));

    // 2e. voltar_lote IDOR: outro usuário recebe 403 e NÃO grava 'voltar-lote' em eventos.db
    let bob_tela = pessoa("bob@teste.local", "tela", false);
    let idor_vl = svc_sub.voltar_lote(&bob_tela, lote_id, t0 + 90).await;
    assert_eq!(idor_vl.err().map(|e| e.status), Some(403));
    let reg_vl: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'voltar-lote'")
            .fetch_one(&bancos.eventos.pool)
            .await?;
    assert_eq!(reg_vl, 0, "voltar_lote IDOR não pode auditar evento");

    // 2f. subida_pelo_chat fail-closed (404) se linha do lote foi removida
    sqlx::query("DELETE FROM lotes WHERE id = ?")
        .bind(lote_id)
        .execute(&bancos.nucleo.pool)
        .await?;
    let lote_sumido = svc_sub
        .subida_pelo_chat(
            &alice_chat,
            "ses-intrusa",
            &EntradaSubidaChat {
                entrega: ent_id,
                situacao: "no_ar".to_owned(),
                resultado: "x".to_owned(),
                lote: Some(lote_id),
            },
            t0 + 100,
        )
        .await;
    assert_eq!(lote_sumido.err().map(|e| e.status), Some(404));
    Ok(())
}

struct RunnerContador {
    chamadas: AtomicUsize,
}

impl RunnerGit for RunnerContador {
    fn rodar(&self, _repo_dir: &Path, _args: &[&str], _timeout_ms: u64) -> SaidaGit {
        self.chamadas.fetch_add(1, Ordering::SeqCst);
        SaidaGit {
            status: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            timeout: false,
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn bloco3_symlinks_conv_cwds_raiz_dotgit_e_hardlink_diff_fila() -> Res {
    let base = tempfile::tempdir()?;
    let fora = tempfile::tempdir()?;
    fs::create_dir_all(fora.path().join(".git"))?;

    // 3a. Symlink em conv_cwds é barrado ANTES de chamar runner.rodar (chamadas == 0)
    let link_cwd = base.path().join("cwd-link");
    std::os::unix::fs::symlink(fora.path(), &link_cwd)?;
    let runner = RunnerContador {
        chamadas: AtomicUsize::new(0),
    };
    let r_cwd = resolver_pasta_repo(
        "inexistente",
        &[link_cwd.to_string_lossy().to_string()],
        base.path(),
        &[],
        &runner,
    );
    assert!(r_cwd.is_none());
    assert_eq!(
        runner.chamadas.load(Ordering::SeqCst),
        0,
        "symlink em conv_cwds não pode invocar runner.rodar"
    );

    // 3b. Própria raiz rz sendo symlink é barrada (chamadas == 0)
    let link_raiz = base.path().join("raiz-link");
    std::os::unix::fs::symlink(fora.path(), &link_raiz)?;
    let r_raiz = resolver_pasta_repo(
        "",
        &[link_raiz.to_string_lossy().to_string()],
        &link_raiz,
        &[],
        &runner,
    );
    assert!(r_raiz.is_none());
    assert_eq!(runner.chamadas.load(Ordering::SeqCst), 0);

    // 3c. Diretório regular com .git sendo symlink é barrado
    let repo_dotgit_sym = base.path().join("repo-symgit");
    fs::create_dir_all(&repo_dotgit_sym)?;
    std::os::unix::fs::symlink(fora.path().join(".git"), repo_dotgit_sym.join(".git"))?;
    let r_git = resolver_pasta_repo("repo-symgit", &[], base.path(), &[], &RunnerGitInerte);
    assert!(r_git.is_none(), ".git symlink deve ser recusado");

    // 3d. risco.rs::pedir_diff_fila rejeita dados_dir symlink e publica via hard_link sem .tmp sobrando
    let (_tmp_db, bancos) = abrir_bancos_temp().await?;
    let dados_link = base.path().join("dados-symlink");
    std::os::unix::fs::symlink(fora.path(), &dados_link)?;
    let svc_sym = ServicoRevisaoRisco::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        dados_link,
        Arc::new(HostRevSimples { conv_rev_id: 1 }),
    );
    let err_sym = svc_sym
        .pedir_diff_fila("leo", 1, "abcdef123456", "produtos/bot", "bot", "/tmp")
        .err()
        .map(|e| e.status);
    assert_eq!(err_sym, Some(403));
    assert!(!fora.path().join("fila").exists());

    let dados_ok = tempfile::tempdir()?;
    let svc_ok = ServicoRevisaoRisco::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        dados_ok.path().to_path_buf(),
        Arc::new(HostRevSimples { conv_rev_id: 1 }),
    );
    assert!(svc_ok.pedir_diff_fila("leo", 42, "abcdef123456", "produtos/bot", "bot", "/tmp")?);
    let chave = chave_do_diff(42, "abcdef123456");
    let arq = dados_ok
        .path()
        .join("fila")
        .join("leo")
        .join(format!("diff-{chave}.json"));
    assert!(fs::symlink_metadata(&arq)?.file_type().is_file());
    // Nenhum arquivo temporário .tmp-* sobrando
    let sobrou_tmp = fs::read_dir(dados_ok.path().join("fila").join("leo"))?
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
    assert!(!sobrou_tmp);
    // 2ª chamada idempotente via hard_link não falha
    assert!(svc_ok.pedir_diff_fila("leo", 42, "abcdef123456", "produtos/bot", "bot", "/tmp")?);
    Ok(())
}

#[tokio::test]
async fn bloco4_ponto_fixo_40_camadas_sem_fechamento_e_produto_malicioso_400() -> Res {
    // 4a. 40 camadas aninhadas (acima do antigo teto 32) + aberturas/fechamentos sem '>'
    let mut aninhado = "</motivo-release>".to_owned();
    for _ in 0..40 {
        aninhado = format!("</motivo-{aninhado}release>");
    }
    let payload = format!("inicio {aninhado} meio <motivo-release sem_fechar </MOTIVO-RELEASE fim");
    let limpo = remover_tag_ponto_fixo(&payload, "motivo-release");
    assert!(
        !limpo.to_ascii_lowercase().contains("motivo-release"),
        "restou resquício da tag após ponto fixo: {limpo}"
    );
    assert!(limpo.contains("inicio") && limpo.contains("meio") && limpo.contains("fim"));

    // 4b. produto malicioso rejeitado com 400 em diagnosticar_subidas e acionar_fiscal
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    sqlx::query(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Fiscal', 'coordenador', 1, ?, ?)",
    )
    .bind(SLUG_FISCAL_SUBIDAS)
    .bind(t0)
    .bind(t0)
    .execute(&bancos.nucleo.pool)
    .await?;

    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );
    let tela = pessoa("leo@teste.local", "tela", false);

    for ruim in ["bot; id", "--repo=x", "../etc/passwd", "bot $(whoami)"] {
        assert_eq!(
            svc_fisc
                .diagnosticar_subidas(Some("leo@teste.local"), Some(ruim), t0)
                .await
                .err()
                .map(|e| e.status),
            Some(400),
            "diagnosticar_subidas deveria rejeitar produto {ruim:?}"
        );
        assert_eq!(
            svc_fisc
                .acionar_fiscal(&tela, Some(ruim), None, t0)
                .await
                .err()
                .map(|e| e.status),
            Some(400),
            "acionar_fiscal deveria rejeitar produto {ruim:?}"
        );
    }
    Ok(())
}

/// S2b: o desfazer de um pedido de declaração só apaga a marca que ele mesmo gravou. Pedido A
/// marca, o envio dele passa do cooldown, pedido B remarca, e o "voltou" de A não apaga B.
#[tokio::test]
async fn declaracao_voltou_da_marca_nao_apaga_a_marca_de_outro_pedido() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    );
    let email = "ana@teste.local";
    let conv: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'ses-ana-decl', 'Conv', 'area', 'parada', 'ativa', ?, ?, ?) \
         RETURNING id",
    )
    .bind(email)
    .bind(t0 - 600_000)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let tela = pessoa(email, "tela", false);
    let marca = |pool: sqlx::SqlitePool| async move {
        sqlx::query_scalar::<_, Option<i64>>("SELECT declarar_em FROM conversas WHERE id = ?")
            .bind(conv)
            .fetch_one(&pool)
            .await
    };

    let t_a = t0;
    svc.pedir_declaracao(&tela, conv, t_a).await?;
    assert_eq!(marca(bancos.nucleo.pool.clone()).await?, Some(t_a));

    // B, depois do cooldown de 60 s, remarca.
    let t_b = t0 + 61_000;
    svc.pedir_declaracao(&tela, conv, t_b).await?;
    assert_eq!(marca(bancos.nucleo.pool.clone()).await?, Some(t_b));

    // O envio de A falha só agora: o desfazer de A não toca a marca de B.
    let desfez_a = svc
        .declaracao_voltou_da_marca(&tela, conv, t_a, t_b + 1_000)
        .await?;
    assert!(!desfez_a);
    assert_eq!(marca(bancos.nucleo.pool.clone()).await?, Some(t_b));

    // O desfazer de B (a marca vigente) desfaz.
    let desfez_b = svc
        .declaracao_voltou_da_marca(&tela, conv, t_b, t_b + 2_000)
        .await?;
    assert!(desfez_b);
    assert_eq!(marca(bancos.nucleo.pool.clone()).await?, None);

    // Conversa alheia: 403 do caderno, nada muda.
    svc.pedir_declaracao(&tela, conv, t_b + 120_000).await?;
    let bob = pessoa("bob@teste.local", "tela", false);
    assert_eq!(
        svc.declaracao_voltou_da_marca(&bob, conv, t_b + 120_000, t_b + 121_000)
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        marca(bancos.nucleo.pool.clone()).await?,
        Some(t_b + 120_000)
    );
    Ok(())
}

#[tokio::test]
async fn fiscal_subidas_executa_higiene_sem_deploy_e_bloqueia_lote_e_terceiros() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(Arc::clone(&svc_sub), Arc::new(HostFiscalNulo));

    let email = "alice@teste.local";
    let (conv_dev, ent_1) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        email,
        "bot",
        "feat/a1",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        t0,
    )
    .await?;
    let (_, ent_2) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        email,
        "bot",
        "feat/a2",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        t0 + 1,
    )
    .await?;

    let func_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Fiscal', 'coordenador', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_FISCAL_SUBIDAS)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let conv_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         funcionario_id, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-fiscal', 'Fiscal', 'area', 'trabalhando', 'ativa', ?, ?, ?, ?) \
         RETURNING id",
    )
    .bind(email)
    .bind(func_fisc)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let alice_chat = pessoa(email, "chat", false);

    // 1. Conversa que não é @fiscal-subidas: 403
    assert_eq!(
        svc_fisc
            .executar_higiene_fiscal(
                &alice_chat,
                conv_dev,
                &EntradaExecutarHigieneFiscal {
                    tipo: TipoAcaoFiscal::Retirar,
                    entregas: vec![ent_1],
                    parar_conversa: None,
                    motivo: None,
                },
                t0 + 10,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // 2. @fiscal-subidas tentando disparar deploy (voltar_e_subir_lote ou aprovar): SEMPRE 403
    for tipo_proibido in [TipoAcaoFiscal::VoltarESubirLote, TipoAcaoFiscal::Aprovar] {
        assert_eq!(
            svc_fisc
                .executar_higiene_fiscal(
                    &alice_chat,
                    conv_fisc,
                    &EntradaExecutarHigieneFiscal {
                        tipo: tipo_proibido,
                        entregas: vec![ent_1],
                        parar_conversa: None,
                        motivo: None,
                    },
                    t0 + 20,
                )
                .await
                .err()
                .map(|e| e.status),
            Some(403),
            "higiene autônoma jamais pode executar {:?}",
            tipo_proibido
        );
    }

    // 3. Anti-IDOR: outro usuário tentando usar a conversa do fiscal: 403
    let bob_chat = pessoa("bob@teste.local", "chat", false);
    assert_eq!(
        svc_fisc
            .executar_higiene_fiscal(
                &bob_chat,
                conv_fisc,
                &EntradaExecutarHigieneFiscal {
                    tipo: TipoAcaoFiscal::Retirar,
                    entregas: vec![ent_1],
                    parar_conversa: None,
                    motivo: None,
                },
                t0 + 25,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // 4. Cria uma dúvida fiscal-acao aberta para ent_1 e confirma que executar(retirar)
    //    pelo @fiscal-subidas retira ent_1 e fecha a dúvida obsoleta automaticamente.
    let prop = svc_fisc
        .propor_acao(
            &alice_chat,
            conv_fisc,
            &EntradaProporAcao {
                pergunta: "Retirar entrega antiga?".to_owned(),
                titulo: Some("Higiene".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::Retirar,
                    entregas: vec![ent_1],
                    parar_conversa: None,
                }],
            },
            t0 + 30,
        )
        .await?;

    let res_ret = svc_fisc
        .executar_higiene_fiscal(
            &alice_chat,
            conv_fisc,
            &EntradaExecutarHigieneFiscal {
                tipo: TipoAcaoFiscal::Retirar,
                entregas: vec![ent_1],
                parar_conversa: None,
                motivo: Some("Substituída por entrega mais nova".to_owned()),
            },
            t0 + 40,
        )
        .await?;
    assert!(res_ret.ok);
    assert!(
        res_ret.duvida_fechada,
        "dúvida fiscal-acao obsoleta deve fechar"
    );
    assert_eq!(svc_sub.uma_entrega(email, ent_1).await?.estado, "retirada");
    let duv_est: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(duv_est, "entregue");

    // 5. @fiscal-subidas também pode marcar no_ar autonomamente (sem tela_com_login).
    let res_noar = svc_fisc
        .executar_higiene_fiscal(
            &alice_chat,
            conv_fisc,
            &EntradaExecutarHigieneFiscal {
                tipo: TipoAcaoFiscal::NoAr,
                entregas: vec![ent_2],
                parar_conversa: None,
                motivo: Some("SHA provado na main via provar_git".to_owned()),
            },
            t0 + 50,
        )
        .await?;
    assert!(res_noar.ok);
    assert_eq!(svc_sub.uma_entrega(email, ent_2).await?.estado, "no_ar");

    // 6. @fiscal-subidas pode voltar entrega presa em 'aprovada' via higiene autônoma (sem deploy).
    let (_, ent_3) = setup_usuario_e_entrega(
        &bancos,
        &svc_sub,
        email,
        "bot",
        "feat/a3-aprovada",
        "cccccccccccccccccccccccccccccccccccccccc",
        t0 + 55,
    )
    .await?;
    let alice_tela = pessoa(email, "tela", false);
    let _lote_3 = svc_sub
        .aprovar_lote(
            &alice_tela,
            &EntradaAprovarLote {
                entregas: vec![ent_3],
                auto: false,
            },
            t0 + 60,
        )
        .await?;
    assert_eq!(svc_sub.uma_entrega(email, ent_3).await?.estado, "aprovada");
    let res_voltar = svc_fisc
        .executar_higiene_fiscal(
            &alice_chat,
            conv_fisc,
            &EntradaExecutarHigieneFiscal {
                tipo: TipoAcaoFiscal::Voltar,
                entregas: vec![ent_3],
                parar_conversa: None,
                motivo: Some("Lote preso em aprovada".to_owned()),
            },
            t0 + 70,
        )
        .await?;
    assert!(res_voltar.ok);
    let ent_3_depois = svc_sub.uma_entrega(email, ent_3).await?;
    assert_eq!(ent_3_depois.estado, "pronta");
    assert_eq!(ent_3_depois.lote, None);
    assert_eq!(ent_3_depois.aprovada_em, None);
    Ok(())
}

#[tokio::test]
async fn propor_acao_aceita_chefe_limites_32_e_mantem_tela_com_login() -> Res {
    assert_eq!(MAX_ENTREGAS_ACAO, 32);
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );

    let func_chefe: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Chefe', 'coordenador', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_CHEFE)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let func_outro: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES ('dev-comum', 'Dev', 'executor', 1, ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let conv_chefe: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         funcionario_id, criado_em, atualizado_em) \
         VALUES ('leo@teste.local', 'claude', 'ses-chefe', 'Chefe', 'area', 'trabalhando', 'ativa', ?, ?, ?) \
         RETURNING id",
    )
    .bind(func_chefe)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let conv_outro: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         funcionario_id, criado_em, atualizado_em) \
         VALUES ('leo@teste.local', 'claude', 'ses-outro', 'Outro', 'area', 'trabalhando', 'ativa', ?, ?, ?) \
         RETURNING id",
    )
    .bind(func_outro)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    // Cria 16 entregas abertas em 'pronta' (ultrapassa o antigo teto 8 e cabe no novo teto 32).
    let mut ids_16 = Vec::with_capacity(16);
    for i in 0..16i64 {
        let eid: i64 = sqlx::query_scalar(
            "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
             testes, migracao, estado, estado_de, sobe, criado_em, atualizado_em) \
             VALUES ('leo@teste.local', ?, 'corppane', 'projetos/orquestrador-nucleo', ?, ?, \
             'ajuste', 'vps', '', '', 'pronta', 'agente', 'release', ?, ?) RETURNING id",
        )
        .bind(conv_outro)
        .bind(format!("fix/saneamento-{i}"))
        .bind(format!("{i:012x}"))
        .bind(t0 + i)
        .bind(t0 + i)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
        ids_16.push(eid);
    }

    let chat = pessoa("leo@teste.local", "chat", false);
    let ponte = pessoa("leo@teste.local", "tela", true);
    let tela = pessoa("leo@teste.local", "tela", false);

    // 1. Funcionário comum continua bloqueado com 403.
    assert_eq!(
        svc_fisc
            .propor_acao(
                &chat,
                conv_outro,
                &EntradaProporAcao {
                    pergunta: "Retirar entregas obsoletas?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::Retirar,
                        entregas: vec![ids_16[0]],
                        parar_conversa: None,
                    }],
                },
                t0 + 100,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );

    // 2. Acima de MAX_ENTREGAS_ACAO (33) falha com 400; VoltarESubirLote acima de MAX_NO_LOTE (9) falha com 400.
    let ids_33: Vec<i64> = (1..=33).collect();
    assert_eq!(
        svc_fisc
            .propor_acao(
                &chat,
                conv_chefe,
                &EntradaProporAcao {
                    pergunta: "Retirar 33 entregas?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::Retirar,
                        entregas: ids_33,
                        parar_conversa: None,
                    }],
                },
                t0 + 110,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(400)
    );
    assert_eq!(
        svc_fisc
            .propor_acao(
                &chat,
                conv_chefe,
                &EntradaProporAcao {
                    pergunta: "Subir 9 entregas em um único lote?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::VoltarESubirLote,
                        entregas: ids_16[..9].to_vec(),
                        parar_conversa: None,
                    }],
                },
                t0 + 120,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(400)
    );

    // 3. @chefe consegue propor Retirar de 16 entregas em 1 clique.
    let prop = svc_fisc
        .propor_acao(
            &chat,
            conv_chefe,
            &EntradaProporAcao {
                pergunta: "Retirar as 16 entregas substituídas da fila?".to_owned(),
                titulo: Some("Saneamento corppane".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::Retirar,
                    entregas: ids_16.clone(),
                    parar_conversa: None,
                }],
            },
            t0 + 200,
        )
        .await?;
    assert!(!prop.duplicada);
    assert_eq!(prop.opcoes[0], "Retirar 16 entregas");

    // 4. Agente (chat) e ponte continuam barrados com 403 em executar_acao_fiscal (incluindo Aprovar).
    for ator in [&chat, &ponte] {
        assert_eq!(
            svc_fisc
                .executar_acao_fiscal(
                    ator,
                    &EntradaExecutarAcao {
                        acao: TipoAcaoFiscal::Retirar,
                        entregas: ids_16.clone(),
                        parar_conversa: None,
                        duvida_id: Some(prop.duvida_id),
                    },
                    t0 + 250,
                )
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
        assert_eq!(
            svc_fisc
                .executar_acao_fiscal(
                    ator,
                    &EntradaExecutarAcao {
                        acao: TipoAcaoFiscal::Aprovar,
                        entregas: vec![ids_16[0]],
                        parar_conversa: None,
                        duvida_id: None,
                    },
                    t0 + 260,
                )
                .await
                .err()
                .map(|e| e.status),
            Some(403)
        );
    }

    // 5. Titular em tela_com_login executa as 16 retiradas num único clique e fecha a dúvida.
    let exec = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::Retirar,
                entregas: ids_16.clone(),
                parar_conversa: None,
                duvida_id: Some(prop.duvida_id),
            },
            t0 + 300,
        )
        .await?;
    assert!(exec.ok);
    assert!(exec.duvida_fechada);
    assert_eq!(exec.entregas.len(), 16);
    for &eid in &ids_16 {
        assert_eq!(
            svc_sub.uma_entrega("leo@teste.local", eid).await?.estado,
            "retirada"
        );
    }

    // 6. @chefe NÃO pode chamar executar_higiene_fiscal (continua exclusivo do @fiscal-subidas: 403).
    assert_eq!(
        svc_fisc
            .executar_higiene_fiscal(
                &chat,
                conv_chefe,
                &EntradaExecutarHigieneFiscal {
                    tipo: TipoAcaoFiscal::Retirar,
                    entregas: vec![ids_16[0]],
                    parar_conversa: None,
                    motivo: None,
                },
                t0 + 350,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(403)
    );
    Ok(())
}

/// Regressão `#103381` / `#2669`: quando a conversa dona retira a entrega ou marca `no_ar` via
/// `subida_pelo_chat` (ou a pessoa usa `mudar_entrega`), dúvidas `fiscal-acao` abertas que
/// apontavam só para entregas já encerradas fecham automaticamente (`estado = 'entregue'`).
#[tokio::test]
async fn duvida_fiscal_obsoleta_fecha_quando_dona_retira_ou_sobe_entrega() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    ));
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::new(HostFiscalNulo) as Arc<dyn HostFiscalSubidas>,
    );
    let email = "leo@teste.local";
    let t0 = 1_798_600_000_000_i64;
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) VALUES (?, 'Leo', 'leo', ?, ?)",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .execute(&bancos.nucleo.pool)
    .await?;
    let func_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, ativo, criado_em, atualizado_em) \
         VALUES (?, 'Fiscal', 'fiscal', 1, ?, ?) RETURNING id",
    )
    .bind(SLUG_FISCAL_SUBIDAS)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let conv_dona: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-dona-2669', 'Bot', 'bot', 'trabalhando', 'ativa', ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    let conv_fisc: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         funcionario_id, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-fisc-103381', 'Fiscal', 'area', 'trabalhando', 'ativa', ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(func_fisc)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let mut ids = Vec::new();
    for i in 0..3 {
        let eid: i64 = sqlx::query_scalar(
            "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
             testes, migracao, estado, estado_de, sobe, criado_em, atualizado_em) \
             VALUES (?, ?, 'bot-do-afiliado', 'produtos/bot-do-afiliado', ?, ?, 'm', 'a', 't', '', \
                     'subindo', 'agente', 'release', ?, ?) RETURNING id",
        )
        .bind(email)
        .bind(conv_dona)
        .bind(format!("feat/b-{i}"))
        .bind(format!("deadbeef{i:04}"))
        .bind(t0)
        .bind(t0)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
        ids.push(eid);
    }
    let (ent_2669, ent_2671, ent_2672) = (ids[0], ids[1], ids[2]);
    let chat = pessoa(email, "chat", false);
    let tela = pessoa(email, "tela", false);

    // 1. Dúvida fiscal-acao para ent_2669 (caso #103381): fecha sozinha quando a dona retira ent_2669.
    let prop_single = svc_fisc
        .propor_acao(
            &chat,
            conv_fisc,
            &EntradaProporAcao {
                pergunta: "Voltar #2669 pra fila?".to_owned(),
                titulo: Some("Bot parada".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::Voltar,
                    entregas: vec![ent_2669],
                    parar_conversa: Some(true),
                }],
            },
            t0 + 10,
        )
        .await?;

    // 2. Dúvida fiscal-acao para lote [ent_2671, ent_2672]: só fecha quando AMBAS encerram.
    let prop_dupla = svc_fisc
        .propor_acao(
            &chat,
            conv_fisc,
            &EntradaProporAcao {
                pergunta: "Subir lote?".to_owned(),
                titulo: Some("Lote".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::VoltarESubirLote,
                    entregas: vec![ent_2671, ent_2672],
                    parar_conversa: None,
                }],
            },
            t0 + 20,
        )
        .await?;

    svc_sub
        .subida_pelo_chat(
            &chat,
            "sess-dona-2669",
            &EntradaSubidaChat {
                entrega: ent_2669,
                situacao: "retirada".to_owned(),
                resultado: "Substituída por commit mais novo".to_owned(),
                lote: None,
            },
            t0 + 30,
        )
        .await?;
    let est_single: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop_single.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_single, "entregue", "dúvida fiscal-acao de entrega retirada pela dona deve fechar");

    // Encerrar apenas a 1ª do lote não fecha a dúvida dupla.
    svc_sub
        .subida_pelo_chat(
            &chat,
            "sess-dona-2669",
            &EntradaSubidaChat {
                entrega: ent_2671,
                situacao: "no_ar".to_owned(),
                resultado: "No ar".to_owned(),
                lote: None,
            },
            t0 + 40,
        )
        .await?;
    let est_dupla_parcial: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop_dupla.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_dupla_parcial, "aberta", "dúvida com 1 entrega ainda aberta não deve fechar");

    // Encerrar a 2ª via mudar_entrega(NoAr) fecha a dúvida dupla.
    svc_sub
        .mudar_entrega(&tela, ent_2672, AcaoMudarEntrega::NoAr, t0 + 50)
        .await?;
    let est_dupla_fim: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop_dupla.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_dupla_fim, "entregue", "dúvida fiscal-acao deve fechar quando todas as entregas encerram");

    Ok(())
}

/// Regressão: quando uma entrega é aprovada (`aprovar_lote`/`aprovar_entrega`), a conversa dona
/// sai de `esperando` para `trabalhando` (limpando `espera` e `pede_subir`); quando encerra
/// (`no_ar` ou `retirada` via `subida_pelo_chat` ou `mudar_entrega`), conclui a conversa dona.
#[tokio::test]
async fn sincroniza_conversa_dona_ao_aprovar_e_concluir_entrega() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let svc = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::new(HostReleaseNulo),
    );
    let email = "leo@exemplo.com";
    let t0 = 1_800_000_000_000_i64;
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) VALUES (?, 'Leo', 'leo', ?, ?)",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .execute(&bancos.nucleo.pool)
    .await?;

    let conv_dona: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, situacao_em, \
         situacao_de, espera, pede_subir, estado, orquestrada, criado_em, atualizado_em) \
         VALUES (?, 'antigravity', 'sess-dona-sync', 'SEO Nota', 'nota', 'esperando', ?, \
         'agente', 'Aprovação/subida da entrega na aba Subir', '{\"texto\":\"subir\"}', \
         'ativa', 1, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let _conv_rel: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         orquestrada, criado_em, atualizado_em) \
         VALUES (?, 'antigravity', 'sess-rel-sync', 'Release', 'nota-do-afiliado/release', \
         'trabalhando', 'ativa', 1, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(t0)
    .bind(t0)
    .fetch_one(&bancos.nucleo.pool)
    .await?;

    let chat = PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        via: "chat".to_owned(),
        usuario: "leo".to_owned(),
        eh_ponte: false,
    };
    let tela = PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        via: "tela".to_owned(),
        usuario: "leo".to_owned(),
        eh_ponte: false,
    };

    let dec = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "nota-do-afiliado".to_owned(),
                repo: "CssEoCAO/nota-do-afiliado".to_owned(),
                branch: "feat/seo-cluster".to_owned(),
                sha: "68392dcd11111111111111111111111111111111".to_owned(),
                muda: "Consolida SEO".to_owned(),
                alvo: "prod".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 10,
        )
        .await?;

    // 1) Aprovar em lote já tira a conversa dona de `esperando` -> `trabalhando`.
    let lote_id = svc
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![dec.entrega],
                auto: false,
            },
            t0 + 20,
        )
        .await?;
    let (sit1, esp1, ps1): (String, String, String) = sqlx::query_as(
        "SELECT situacao, espera, pede_subir FROM conversas WHERE id = ?",
    )
    .bind(conv_dona)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    assert_eq!(sit1, "trabalhando");
    assert!(esp1.is_empty(), "espera deve limpar ao aprovar: {esp1}");
    assert!(ps1.is_empty(), "pede_subir deve limpar ao aprovar: {ps1}");

    let _ = svc.mandar_lote(&tela, lote_id, false, t0 + 30).await?;

    // 2) @release marca `no_ar`: conversa dona conclui e retorna `conversa_dona`.
    let r_ar = svc
        .subida_pelo_chat(
            &chat,
            "sess-rel-sync",
            &EntradaSubidaChat {
                entrega: dec.entrega,
                situacao: "no_ar".to_owned(),
                resultado: "Deploy concluído".to_owned(),
                lote: Some(lote_id),
            },
            t0 + 40,
        )
        .await?;
    assert_eq!(r_ar.estado, "no_ar");
    assert_eq!(r_ar.conversa_dona, conv_dona);
    let (sit2, esp2): (String, String) =
        sqlx::query_as("SELECT situacao, espera FROM conversas WHERE id = ?")
            .bind(conv_dona)
            .fetch_one(&bancos.nucleo.pool)
            .await?;
    assert_eq!(sit2, "concluida");
    assert!(esp2.is_empty());

    // 3) Entrega retirada via `mudar_entrega(Dispensar)` também conclui conversa dona em `esperando`.
    sqlx::query(
        "UPDATE conversas SET situacao = 'esperando', situacao_em = ?, situacao_de = 'agente', \
         espera = 'Aprovação/subida da entrega na aba Subir', atualizado_em = ? WHERE id = ?",
    )
    .bind(t0 + 50)
    .bind(t0 + 50)
    .bind(conv_dona)
    .execute(&bancos.nucleo.pool)
    .await?;
    let dec2 = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "nota-do-afiliado".to_owned(),
                repo: "CssEoCAO/nota-do-afiliado".to_owned(),
                branch: "feat/seo-cluster-2".to_owned(),
                sha: "78392dcd11111111111111111111111111111111".to_owned(),
                muda: "Ajuste 2".to_owned(),
                alvo: "prod".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "dona".to_owned(),
            },
            t0 + 55,
        )
        .await?;
    svc.mudar_entrega(&tela, dec2.entrega, AcaoMudarEntrega::Dispensar, t0 + 60)
        .await?;
    let sit3: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
        .bind(conv_dona)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(sit3, "concluida");

    Ok(())
}
