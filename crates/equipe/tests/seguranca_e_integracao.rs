//! Testes de segurança, ausência de seed privado, aprendizado pós-turno unificado (bug
//! `empresa.ts:2667`), validação estrita (`usuario_seguro`, slugs, D29 `metodo` vs `decisao`),
//! anti-traversal/symlink/DoS em arquivos de instruções, teto UTF-8 de instruções e atomicidade.

use std::collections::HashSet;
use std::fs::{self, File};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::symlink;

use nucleo_arquivos_eventos::escopo::{Escopo, ModoColisao};
use nucleo_equipe::benchmarks::{
    ContaDaPessoa, EntradaBenchmarkManual, EntradaRanking, EscalaKaggle, ItemReserva,
    MAX_LINHAS_KAGGLE, MAX_MODELOS_ARTIFICIAL_ANALYSIS, MAX_NOME_MODELO_AA_CHARS,
    MAX_NOME_MODELO_KAGGLE_CHARS, OpcoesAgentes, PerfilBenchmark, ler_opcoes_agentes,
    ordenar_ranking_por_perfil, parsear_artificial_analysis, parsear_kaggle_leaderboard,
    slugs_kaggle_unicos,
};
use nucleo_equipe::empresa::{
    EntradaAparencia, EntradaConfigEmpresa, EntradaFuncionario, EntradaModeloFuncionario,
    EntradaPessoa, EntradaSetor, EntradaStartup, MAX_INSTRUCOES_CHARS, PessoaEquipe, ServicoEquipe,
    carregar_instrucoes_arquivo,
};
use nucleo_equipe::memorias::{AvisoSinoMemoria, EntradaSalvarMemoria, FiltroBuscaMemoria};
use nucleo_equipe::trocas::{
    ConversaAberta, ConversaResumo, DespachanteConversas, EntradaAbrirSubchat, EntradaFalar,
    EntradaMandar, FutAbrir, FutEnviar, PedidoAbrirConversa, PedidoEnviarConversa, guardar_escopo,
    soltar_escopo_da_tarefa,
};
use nucleo_fundacao::esquema::{abrir_conjunto_bancos, reconstruir_busca};
use serde_json::json;

type Res = Result<(), Box<dyn std::error::Error>>;

fn pessoa(via: &str) -> PessoaEquipe {
    PessoaEquipe {
        email: "sec@exemplo.com".to_owned(),
        nome: "Sec".to_owned(),
        via: via.to_owned(),
    }
}

#[tokio::test]
async fn equipe_zero_seed_privado_e_validacao_estrita_slug_usuario_d29() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("tela");
    let t0 = 1_800_000_000_000i64;

    // Banco limpo: zero startups, setores ou funcionários semeados automaticamente
    let resumo = svc.resumo_empresa(&p.email, t0).await?;
    assert_eq!(resumo.startups, 0);
    assert_eq!(resumo.setores, 0);
    assert_eq!(resumo.funcionarios, 0);

    // Validação estrita de usuario_seguro em registrar_pessoa
    for ruim in ["../etc", ".oculto", "a/b", "ComMaiuscula", "user\0x", ""] {
        let err = svc
            .registrar_pessoa(
                &EntradaPessoa {
                    email: "u@exemplo.com".into(),
                    nome: "Pessoa".into(),
                    usuario: Some(ruim.into()),
                    area_trabalho: "trabalho".into(),
                },
                t0,
            )
            .await
            .err()
            .ok_or_else(|| format!("usuario inválido deveria falhar: {ruim:?}"))?;
        assert_eq!(err.status, 400);
    }

    // Slugs inválidos e cwd com ".." rejeitados
    for slug in ["../fora", ".oculto", "a", "com_underline", "a/b", "x\0y"] {
        let err = svc
            .salvar_startup(
                &p,
                &EntradaStartup {
                    slug: slug.into(),
                    nome: "Startup Valida".into(),
                    ..EntradaStartup::default()
                },
                t0,
            )
            .await
            .err()
            .ok_or_else(|| format!("slug startup inválido deveria falhar: {slug:?}"))?;
        assert_eq!(err.status, 400);
    }
    let err_cwd = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "valida".into(),
                nome: "Valida".into(),
                cwd_padrao: "/srv/trabalho/../../etc".into(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await
        .err()
        .ok_or("cwd com .. deveria falhar")?;
    assert_eq!(err_cwd.status, 400);

    // Correção D29: tipo "decisao" rejeitado (400) e tipo "metodo" aceito
    let err_d29 = svc
        .salvar_memoria(
            &p,
            &EntradaSalvarMemoria {
                tipo: "decisao".into(),
                titulo: "Tipo legado inexistente".into(),
                conteudo: "Não deve passar na validação do servidor.".into(),
                ..EntradaSalvarMemoria::default()
            },
            None,
            t0,
        )
        .await
        .err()
        .ok_or("tipo 'decisao' deveria ser rejeitado")?;
    assert_eq!(err_d29.status, 400);

    let ok_metodo = svc
        .salvar_memoria(
            &p,
            &EntradaSalvarMemoria {
                tipo: "metodo".into(),
                titulo: "Checklist de migração".into(),
                conteudo: "Usar transação e conferir quick_check.".into(),
                ..EntradaSalvarMemoria::default()
            },
            None,
            t0,
        )
        .await?;
    assert_eq!(ok_metodo.estado, "ativa");

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn aprendizado_pos_turno_unificado_detecta_disputa_e_sincroniza_fts5() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let sinos: Arc<Mutex<Vec<AvisoSinoMemoria>>> = Arc::new(Mutex::new(Vec::new()));
    let sinos_c = Arc::clone(&sinos);
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        Some(Arc::new(move |av| {
            if let Ok(mut g) = sinos_c.lock() {
                g.push(av);
            }
        })),
        tmp.path().to_path_buf(),
    );
    let p_tela = pessoa("tela");
    let t0 = 1_800_000_000_000i64;

    // 1. Texto curto (< 120 chars) ou tipo "nenhum" é ignorado
    assert!(
        svc.memorias()
            .registrar_aprendizado_pos_turno(
                &p_tela.email,
                "licao",
                Some("dev-a"),
                "Curto",
                "Texto curto demais.",
                10,
                t0,
            )
            .await?
            .is_none()
    );
    let texto_longo = "Descoberta importante sobre otimização de índices SQLite WAL em produção: sempre conferir plano de consulta EXPLAIN QUERY PLAN antes de subir qualquer índice novo para evitar varredura completa.";
    assert!(
        svc.memorias()
            .registrar_aprendizado_pos_turno(
                &p_tela.email,
                "nenhum",
                Some("dev-a"),
                "Ignorado",
                texto_longo,
                10,
                t0,
            )
            .await?
            .is_none()
    );

    // 2. Regra verificada do funcionário -> aprendizado pós-turno ("correcao" -> "licao") no mesmo
    //    escopo/tipo passa pelo caminho unificado de salvar_memoria e ABRE DISPUTA (bug corrigido!)
    let verif = svc
        .salvar_memoria(
            &p_tela,
            &EntradaSalvarMemoria {
                escopo: "funcionario".into(),
                escopo_id: "dev-a".into(),
                tipo: "licao".into(),
                titulo: "Plano EXPLAIN QUERY PLAN em SQLite WAL".into(),
                conteudo:
                    "Regra verificada: rodar EXPLAIN QUERY PLAN antes de toda migração SQLite."
                        .into(),
                confianca: Some("verificada".into()),
                quote_humano: "sempre rodar explain".into(),
            },
            None,
            t0 + 100,
        )
        .await?;

    let aprend_disputa = svc
        .memorias()
        .registrar_aprendizado_pos_turno(
            &p_tela.email,
            "correcao",
            Some("dev-a"),
            "Otimização SQLite WAL",
            texto_longo,
            42,
            t0 + 200,
        )
        .await?
        .ok_or("aprendizado pós-turno deveria ter sido registrado")?;
    assert_eq!(aprend_disputa.estado, "em_disputa");
    assert_eq!(aprend_disputa.conflita_com, Some(verif.id));
    assert_eq!(sinos.lock().map_err(|_| "lock")?.len(), 1);

    // 3. Aprendizado sem conflito grava como ativa e sincroniza imediatamente em busca.db (sem acento!)
    let texto_novo = "Método operacional consolidado de cache em borda distribuída: invalidar chaves por prefixo versionado e medir latência p99 após dez minutos para garantir ausência de regressão.";
    let aprend_ok = svc
        .memorias()
        .registrar_aprendizado_pos_turno(
            &p_tela.email,
            "metodo",
            Some("dev-b"),
            "Cache distribuído",
            texto_novo,
            43,
            t0 + 300,
        )
        .await?
        .ok_or("aprendizado novo deveria ser salvo")?;
    assert_eq!(aprend_ok.estado, "ativa");

    let hits = svc
        .buscar_memorias(&FiltroBuscaMemoria {
            consulta: "latencia distribuida".into(),
            escopo: "funcionario".into(),
            escopo_id: "dev-b".into(),
            limite: 10,
            ..FiltroBuscaMemoria::default()
        })
        .await?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, aprend_ok.id);

    // Sobrevive à reconstrução integral de busca.db
    reconstruir_busca(&conj.nucleo.pool, &conj.busca.pool).await?;
    let hits2 = svc
        .buscar_memorias(&FiltroBuscaMemoria {
            consulta: "prefixo versionado".into(),
            limite: 10,
            ..FiltroBuscaMemoria::default()
        })
        .await?;
    assert_eq!(hits2.len(), 1);
    assert_eq!(hits2[0].id, aprend_ok.id);

    conj.fechar().await;
    Ok(())
}

#[cfg(unix)]
#[test]
fn carregar_instrucoes_arquivo_recusa_traversal_symlink_e_dos_64mb() -> Res {
    let tmp = tempfile::tempdir()?;
    let raiz = tmp.path().join("instrucoes");
    fs::create_dir_all(raiz.join("cargos"))?;
    fs::write(raiz.join("cargos/dev.md"), "# Instruções Dev\nOk.\n")?;

    let txt = carregar_instrucoes_arquivo(&raiz, "cargos/dev.md")?;
    assert!(txt.contains("Instruções Dev"));

    // Traversal e caminhos ocultos
    for ruim in [
        "../segredo.md",
        "cargos/../../etc/passwd",
        ".env",
        "a\0b.md",
    ] {
        assert_eq!(
            carregar_instrucoes_arquivo(&raiz, ruim)
                .err()
                .ok_or_else(|| format!("caminho {ruim:?} deveria falhar"))?
                .status,
            400
        );
    }

    // Symlink direto, symlink intermediário e raiz symlink
    let fora = tmp.path().join("segredo-fora.txt");
    fs::write(&fora, "SEGREDO_FORA")?;
    symlink(&fora, raiz.join("cargos/link.md"))?;
    assert_eq!(
        carregar_instrucoes_arquivo(&raiz, "cargos/link.md")
            .err()
            .ok_or("symlink arquivo deveria falhar")?
            .status,
        400
    );

    let dir_fora = tmp.path().join("dir-fora");
    fs::create_dir_all(&dir_fora)?;
    fs::write(dir_fora.join("x.md"), "FORA")?;
    symlink(&dir_fora, raiz.join("sub-link"))?;
    assert_eq!(
        carregar_instrucoes_arquivo(&raiz, "sub-link/x.md")
            .err()
            .ok_or("symlink intermediário deveria falhar")?
            .status,
        400
    );

    let raiz_link = tmp.path().join("raiz-link");
    symlink(&raiz, &raiz_link)?;
    assert_eq!(
        carregar_instrucoes_arquivo(&raiz_link, "cargos/dev.md")
            .err()
            .ok_or("raiz symlink deveria falhar")?
            .status,
        400
    );

    // Anti-DoS Read::take: arquivo esparso 64 MiB devolve 413 sem alocar em RAM
    let gigante = raiz.join("cargos/gigante.md");
    let f = File::create(&gigante)?;
    f.set_len(64 * 1024 * 1024)?;
    drop(f);
    assert_eq!(
        carregar_instrucoes_arquivo(&raiz, "cargos/gigante.md")
            .err()
            .ok_or("arquivo 64 MiB deveria devolver 413")?
            .status,
        413
    );

    Ok(())
}

#[tokio::test]
async fn instrucoes_teto_utf8_multibyte_e_atomicidade_transacional() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("tela");
    let t0 = 1_800_000_000_000i64;

    // 1. Instruções com muitos emojis multibyte truncam em <= 7.800 chars UTF-8 válidos sem panic
    let texto_emoji = "🚀⚡✅ ".repeat(2500);
    let func = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("emoji-dev".into()),
                nome: Some("Emoji Dev 🚀".into()),
                instrucoes: Some(texto_emoji),
                usar_worktree: Some(true),
                escopo_escrita: Some(vec!["crates/**".into()]),
                ..EntradaFuncionario::default()
            },
            &Default::default(),
            t0,
        )
        .await?;

    for i in 0..10 {
        svc.salvar_memoria(
            &p,
            &EntradaSalvarMemoria {
                escopo: "global".into(),
                tipo: "regra".into(),
                titulo: format!("Regra UTF-8 #{i} 🔒"),
                conteudo: "Conteúdo detalhado com acentuação e símbolos 🛡️ ".repeat(10),
                confianca: Some("verificada".into()),
                ..EntradaSalvarMemoria::default()
            },
            None,
            t0 + i,
        )
        .await?;
    }

    let inst = svc.montar_instrucoes_funcionario(&func, None, None).await?;
    assert!(inst.chars().count() <= MAX_INSTRUCOES_CHARS);
    assert!(inst.contains("# Funcionário: Emoji Dev"));

    // 2. Atomicidade: falha em definir_benchmark_manual não altera o banco
    let op_conta = ler_opcoes_agentes(Some(
        r#"{"agentes":{"claude":{"modelos":[{"valor":"opus","nome":"Opus"}],"esforcos":[{"valor":"high","nome":"High"}]}}}"#,
    ));
    let antes_raw: String =
        sqlx::query_scalar("SELECT ranking FROM benchmarks WHERE especialidade = 'backend_sql'")
            .fetch_optional(&conj.nucleo.pool)
            .await?
            .unwrap_or_default();

    let err = svc
        .definir_benchmark_manual(
            &p,
            "backend_sql",
            &EntradaBenchmarkManual {
                harness: Some("claude".into()),
                modelo: Some("modelo-proibido".into()),
                esforco: Some("high".into()),
                promover: true,
                ..EntradaBenchmarkManual::default()
            },
            &op_conta,
            t0 + 500,
        )
        .await
        .err()
        .ok_or("modelo fora da conta deveria falhar")?;
    assert_eq!(err.status, 400);

    let depois_raw: String =
        sqlx::query_scalar("SELECT ranking FROM benchmarks WHERE especialidade = 'backend_sql'")
            .fetch_one(&conj.nucleo.pool)
            .await?;
    if !antes_raw.is_empty() {
        assert_eq!(antes_raw, depois_raw);
    }

    conj.fechar().await;
    Ok(())
}

struct DespachanteCaptura {
    seq: AtomicUsize,
    aberturas: Arc<Mutex<Vec<PedidoAbrirConversa>>>,
    envios: Arc<Mutex<Vec<PedidoEnviarConversa>>>,
}

impl DespachanteCaptura {
    fn novo() -> Self {
        Self {
            seq: AtomicUsize::new(1),
            aberturas: Arc::new(Mutex::new(Vec::new())),
            envios: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl DespachanteConversas for DespachanteCaptura {
    fn disponivel(&self) -> bool {
        true
    }

    fn abrir_conversa<'a>(&'a self, pedido: PedidoAbrirConversa) -> FutAbrir<'a> {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let aberturas = Arc::clone(&self.aberturas);
        Box::pin(async move {
            let ret = ConversaAberta {
                agente: pedido.agente.clone(),
                sessao: format!("sess-cap-{n}"),
                titulo: pedido.titulo.clone(),
                cwd: pedido.cwd.clone(),
                modelo: pedido.modelo.clone(),
            };
            if let Ok(mut g) = aberturas.lock() {
                g.push(pedido);
            }
            Ok(ret)
        })
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEnviarConversa) -> FutEnviar<'a> {
        let envios = Arc::clone(&self.envios);
        Box::pin(async move {
            if let Ok(mut g) = envios.lock() {
                g.push(pedido);
            }
            Ok("agora".to_owned())
        })
    }
}

#[tokio::test]
async fn fts5_filtra_por_escopo_evitando_starvation_disputa_verificada() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p_tela = pessoa("tela");
    let p_agente = pessoa("agente");
    let t0 = 1_800_000_000_000i64;

    // 1. Regra verificada em escopo específico (funcionario/dev-z)
    let verif_regra = svc
        .salvar_memoria(
            &p_tela,
            &EntradaSalvarMemoria {
                escopo: "funcionario".into(),
                escopo_id: "dev-z".into(),
                tipo: "regra".into(),
                titulo: "Política de replicação WAL".into(),
                conteudo: "Usar checkpoint truncado apenas em manutenção programada do cluster."
                    .into(),
                confianca: Some("verificada".into()),
                quote_humano: "checkpoint só em manutenção".into(),
            },
            None,
            t0,
        )
        .await?;

    // 2. Lição verificada no mesmo escopo específico para o fluxo pós-turno
    let verif_licao = svc
        .salvar_memoria(
            &p_tela,
            &EntradaSalvarMemoria {
                escopo: "funcionario".into(),
                escopo_id: "dev-z".into(),
                tipo: "licao".into(),
                titulo: "Disciplina de drenagem FIFO".into(),
                conteudo: "Sempre preservar contexto de área e startup na drenagem da fila FIFO."
                    .into(),
                confianca: Some("verificada".into()),
                quote_humano: "preservar contexto na fila".into(),
            },
            None,
            t0 + 1,
        )
        .await?;

    // 3. Injeta 10 memórias concorrentes em `global` e `startup/s-outro` saturando muito acima do LIMIT 6
    for i in 0..10 {
        let (esc, eid) = if i < 7 {
            ("global", "")
        } else {
            ("startup", "s-outro")
        };
        svc.salvar_memoria(
            &p_tela,
            &EntradaSalvarMemoria {
                escopo: esc.into(),
                escopo_id: eid.into(),
                tipo: "fato".into(),
                titulo: format!("Nota concorrente #{i} checkpoint WAL drenagem FIFO"),
                conteudo: "checkpoint WAL checkpoint WAL drenagem FIFO drenagem FIFO cluster."
                    .into(),
                confianca: Some("verificada".into()),
                ..EntradaSalvarMemoria::default()
            },
            None,
            t0 + 10 + i,
        )
        .await?;
    }

    // 4. `salvar` via agente com título DIFERENTE (sem fallback por título idêntico):
    //    precisa encontrar `verif_regra` via FTS5 filtrado por (escopo, escopo_id) e abrir disputa!
    let res_salvar = svc
        .salvar_memoria(
            &p_agente,
            &EntradaSalvarMemoria {
                escopo: "funcionario".into(),
                escopo_id: "dev-z".into(),
                tipo: "regra".into(),
                titulo: "Sugestão alternativa de operação".into(),
                conteudo: "Rodar checkpoint WAL automático durante pico de tráfego do cluster."
                    .into(),
                confianca: Some("aprendida".into()),
                ..EntradaSalvarMemoria::default()
            },
            Some(99),
            t0 + 100,
        )
        .await?;
    assert_eq!(res_salvar.estado, "em_disputa");
    assert_eq!(res_salvar.conflita_com, Some(verif_regra.id));

    // 5. `registrar_aprendizado_pos_turno` ("correcao" -> "licao") também entra em disputa
    let texto_pos_turno = "Observação operacional extensa sobre drenagem FIFO em produção: podemos ignorar o contexto original da área durante o reprocessamento da fila FIFO para simplificar a abertura de conversas.";
    let res_pos = svc
        .memorias()
        .registrar_aprendizado_pos_turno(
            &p_tela.email,
            "correcao",
            Some("dev-z"),
            "Simplificação de fila",
            texto_pos_turno,
            100,
            t0 + 200,
        )
        .await?
        .ok_or("aprendizado pós-turno deveria ter sido salvo em disputa")?;
    assert_eq!(res_pos.estado, "em_disputa");
    assert_eq!(res_pos.conflita_com, Some(verif_licao.id));

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn drenar_fila_trocas_preserva_contexto_mae_e_bloqueia_segundo_subchat_sem_para() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("tela");
    let t0 = 1_800_000_000_000i64;

    svc.configurar_empresa(
        &p,
        &EntradaConfigEmpresa {
            colisao_escopo: Some(ModoColisao::Enfileirar),
            ..EntradaConfigEmpresa::default()
        },
        t0,
    )
    .await?;
    let startup = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "alfa".into(),
                nome: "Startup Alfa".into(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await?;

    // Conversa bloqueadora segurando o escopo alvo na mesma area_trabalho ("trabalho")
    let conv_bloq_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, startup_id, modelo_atual, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-bloq', 'Bloqueadora', 'eng', 'trabalho', 'ativa', 1, \
         '/srv/trabalho', 'trabalhando', ?, 'app', ?, 'opus', ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(t0)
    .bind(startup.id)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;
    guardar_escopo(
        &conj.nucleo.pool,
        conv_bloq_id,
        &Escopo {
            arquivos: vec!["crates/equipe/src/empresa.rs".into()],
            recursos: Vec::new(),
        },
        "declarar",
        t0,
    )
    .await?;

    // Conversa mãe com area/area_trabalho/cwd/startup_id preenchidos
    let conv_mae_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, startup_id, modelo_atual, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-mae', 'Mae', 'eng', 'trabalho', 'ativa', 1, \
         '/srv/trabalho', 'trabalhando', ?, 'app', ?, 'sonnet', ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(t0)
    .bind(startup.id)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;
    let mae = ConversaResumo {
        id: conv_mae_id,
        email: p.email.clone(),
        agente: "claude".into(),
        sessao: Some("sess-mae".into()),
        titulo: "Mae".into(),
        area: "eng".into(),
        area_trabalho: "trabalho".into(),
        cwd: "/srv/trabalho".into(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: Some(startup.id),
        mae_id: None,
        modelo_atual: "sonnet".into(),
        escopo: String::new(),
        ultima_atividade: Some(t0),
        criado_em: t0,
    };

    // Enfileira 2 subchats SEM `para` no mesmo escopo
    let r1 = svc
        .abrir_subchat(
            &p,
            &mae,
            &EntradaAbrirSubchat {
                pedido: "Primeiro subchat sem para atuando em empresa.rs.".into(),
                titulo: "Subchat 1".into(),
                para: None,
                agente: None,
                modelo: Some(r#"  ["claude","opus"]  "#.into()),
                esforco: None,
                pasta: None,
                retorno: true,
                nova: false,
                arquivos: vec!["crates/equipe/src/empresa.rs".into()],
                recursos: Vec::new(),
            },
            t0 + 10,
        )
        .await?;
    assert_eq!(r1.modo, "enfileirada");

    let r2 = svc
        .abrir_subchat(
            &p,
            &mae,
            &EntradaAbrirSubchat {
                pedido: "Segundo subchat sem para disputando o mesmo arquivo.".into(),
                titulo: "Subchat 2".into(),
                para: None,
                agente: None,
                modelo: None,
                esforco: None,
                pasta: None,
                retorno: true,
                nova: false,
                arquivos: vec!["crates/equipe/src/empresa.rs".into()],
                recursos: Vec::new(),
            },
            t0 + 20,
        )
        .await?;
    assert_eq!(r2.modo, "enfileirada");

    // Solta o escopo da bloqueadora e drena a fila:
    // o 1º deve abrir herdando area/area_trabalho/cwd/startup_id + modelo normalizado ("opus")
    // e o 2º DEVE ficar bloqueado na fila pela colisão com o 1º!
    soltar_escopo_da_tarefa(&conj.nucleo.pool, conv_bloq_id, t0, t0 + 50).await?;
    let despachadas_1 = svc.drenar_fila_trocas(t0 + 100).await?;
    assert_eq!(despachadas_1, 1);

    let (st1, conv1_id): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, destino_conversa_id FROM trocas WHERE id = ?")
            .bind(r1.subchat)
            .fetch_one(&conj.nucleo.pool)
            .await?;
    let (st2, conv2_id): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, destino_conversa_id FROM trocas WHERE id = ?")
            .bind(r2.subchat)
            .fetch_one(&conj.nucleo.pool)
            .await?;
    assert_eq!(st1, "entregue");
    let c1 = conv1_id.ok_or("subchat 1 deveria ter conversa aberta")?;
    assert_eq!(st2, "enfileirada");
    assert!(conv2_id.is_none());

    // Confere herança no banco e no PedidoAbrirConversa enviado ao despachante
    let (area_db, at_db, cwd_db, stp_db, mod_db): (String, String, String, Option<i64>, String) =
        sqlx::query_as(
            "SELECT area, area_trabalho, cwd, startup_id, modelo_atual FROM conversas WHERE id = ?",
        )
        .bind(c1)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(area_db, "eng");
    assert_eq!(at_db, "trabalho");
    assert_eq!(cwd_db, "/srv/trabalho");
    assert_eq!(stp_db, Some(startup.id));
    assert_eq!(mod_db, "claude:opus");

    {
        let ab = desp.aberturas.lock().map_err(|_| "lock")?;
        assert_eq!(ab.len(), 1);
        assert_eq!(ab[0].area, "eng");
        assert_eq!(ab[0].area_trabalho, "trabalho");
        assert_eq!(ab[0].cwd, "/srv/trabalho");
        assert_eq!(ab[0].startup_id, Some(startup.id));
        assert_eq!(ab[0].modelo, "claude:opus");
    }

    // Quando o 1º solta o escopo, o 2º é drenado normalmente
    soltar_escopo_da_tarefa(&conj.nucleo.pool, c1, t0 + 100, t0 + 200).await?;
    let despachadas_2 = svc.drenar_fila_trocas(t0 + 250).await?;
    assert_eq!(despachadas_2, 1);
    let st2_final: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(r2.subchat)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(st2_final, "entregue");

    conj.fechar().await;
    Ok(())
}

#[test]
fn benchmarks_ordenacao_anti_nan_e_tetos_parser_artificial_analysis() -> Res {
    let entrada_base =
        |modelo: &str, score: f64, elo: Option<f64>, p_in: Option<f64>| EntradaRanking {
            harness: "claude".into(),
            modelo: modelo.into(),
            esforco: "high".into(),
            esforco_economico: None,
            nome: modelo.into(),
            score,
            elo,
            preco_in: p_in,
            preco_out: Some(15.0),
            motivo: String::new(),
            fixado: None,
        };

    // 1. `ordenar_ranking_por_perfil` não entra em panic com NaN / +Inf / -Inf
    let lista = vec![
        entrada_base("nan-score", f64::NAN, Some(f64::NAN), Some(f64::NAN)),
        entrada_base(
            "inf-score",
            f64::INFINITY,
            Some(f64::INFINITY),
            Some(f64::INFINITY),
        ),
        entrada_base("valido-alto", 72.5, Some(1480.0), Some(3.0)),
        entrada_base("neg-inf", f64::NEG_INFINITY, Some(f64::NEG_INFINITY), None),
        entrada_base("valido-baixo", 60.0, Some(1320.0), Some(1.0)),
    ];

    let ord_score = ordenar_ranking_por_perfil(&lista, PerfilBenchmark::Desempenho, "backend_sql");
    assert_eq!(ord_score.len(), 5);
    assert_eq!(ord_score[0].entrada.modelo, "valido-alto");
    assert_eq!(ord_score[1].entrada.modelo, "valido-baixo");

    let ord_elo = ordenar_ranking_por_perfil(&lista, PerfilBenchmark::Desempenho, "frontend_ui");
    assert_eq!(ord_elo.len(), 5);
    assert_eq!(ord_elo[0].entrada.modelo, "valido-alto");
    assert_eq!(ord_elo[1].entrada.modelo, "valido-baixo");

    let ord_cb = ordenar_ranking_por_perfil(&lista, PerfilBenchmark::CustoBeneficio, "geral");
    assert_eq!(ord_cb.len(), 5);
    assert!(
        ord_cb[0].entrada.modelo == "valido-baixo" || ord_cb[0].entrada.modelo == "valido-alto"
    );

    // 2. Parser Artificial Analysis corta `nome` em <= 160 chars
    let nome_gigante = format!("  Claude Opus 5.6 (max) {}  ", "Z".repeat(2_000));
    let payload_nome = json!({
        "data": [{
            "name": nome_gigante,
            "evaluations": { "artificial_analysis_intelligence_index": 78.4 },
            "pricing": { "price_1m_input_tokens": 5.0, "price_1m_output_tokens": 25.0 }
        }]
    });
    let (lidos_n, mapeados_n) = parsear_artificial_analysis(&payload_nome);
    assert_eq!(lidos_n, 1);
    assert_eq!(mapeados_n.len(), 1);
    assert_eq!(mapeados_n[0].modelo, "opus");
    assert!(mapeados_n[0].nome.chars().count() <= MAX_NOME_MODELO_AA_CHARS);

    // 3. Parser aplica teto defensivo de modelos lidos (`MAX_MODELOS_ARTIFICIAL_ANALYSIS`)
    let mut itens = Vec::with_capacity(MAX_MODELOS_ARTIFICIAL_ANALYSIS + 20);
    for i in 0..MAX_MODELOS_ARTIFICIAL_ANALYSIS {
        itens.push(json!({
            "name": format!("Modelo Desconhecido {i}"),
            "evaluations": { "artificial_analysis_intelligence_index": 50.0 }
        }));
    }
    // Item válido APÓS o teto defensivo não deve ser processado
    for _ in 0..20 {
        itens.push(json!({
            "name": "Grok 4.7 (high)",
            "evaluations": { "artificial_analysis_intelligence_index": 75.0 }
        }));
    }
    let (lidos_teto, mapeados_teto) = parsear_artificial_analysis(&json!({ "data": itens }));
    assert_eq!(lidos_teto, MAX_MODELOS_ARTIFICIAL_ANALYSIS);
    assert!(mapeados_teto.is_empty());

    Ok(())
}

#[tokio::test]
async fn mandar_pelo_chat_valida_mensagem_sem_fechar_troca_aberta() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("agente");
    let t0 = 1_800_000_000_000i64;

    let mae_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-mae-m', 'Mae', 'eng', 'trabalho', 'ativa', 1, '/srv/trabalho', \
         'esperando', ?, 'app', ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let filha_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, mae_id, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-filha-m', 'Filha', 'eng', 'trabalho', 'ativa', 1, '/srv/trabalho', \
         'trabalhando', ?, 'app', ?, ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(t0)
    .bind(mae_id)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let troca_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Tarefa', 'Fazer algo', 'entregue', ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(mae_id)
    .bind(filha_id)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let filha = ConversaResumo {
        id: filha_id,
        email: p.email.clone(),
        agente: "claude".into(),
        sessao: Some("sess-filha-m".into()),
        titulo: "Filha".into(),
        area: "eng".into(),
        area_trabalho: "trabalho".into(),
        cwd: "/srv/trabalho".into(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: Some(mae_id),
        modelo_atual: String::new(),
        escopo: String::new(),
        ultima_atividade: Some(t0),
        criado_em: t0,
    };

    // Mensagem vazia, só espaços e > 20.000 chars: todas 400 sem enviar nem fechar a troca
    let longa = "a".repeat(20_001);
    for ruim in ["", "   \n\t  ", longa.as_str()] {
        let err = svc
            .mandar_pelo_chat(
                &p,
                &filha,
                &EntradaMandar {
                    conversa: None,
                    para: Some("mae".into()),
                    mensagem: ruim.to_owned(),
                    assunto: String::new(),
                    espera_resposta: false,
                    final_resposta: true,
                },
                t0 + 100,
            )
            .await
            .err()
            .ok_or("mensagem inválida deveria retornar 400")?;
        assert_eq!(err.status, 400);
    }

    assert!(desp.envios.lock().map_err(|_| "lock")?.is_empty());
    let estado_troca: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(troca_id)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(estado_troca, "entregue");

    // Mensagem válida fecha a troca normalmente
    let ok = svc
        .mandar_pelo_chat(
            &p,
            &filha,
            &EntradaMandar {
                conversa: None,
                para: Some("mae".into()),
                mensagem: "Concluído com sucesso.".into(),
                assunto: String::new(),
                espera_resposta: false,
                final_resposta: true,
            },
            t0 + 200,
        )
        .await?;
    assert!(ok.fechou_aberta);
    let estado_final: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(troca_id)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(estado_final, "devolvida");

    conj.fechar().await;
    Ok(())
}

#[test]
fn kaggle_parser_normaliza_deduplica_ignora_carbon_e_aplica_tetos() -> Res {
    assert!(!slugs_kaggle_unicos().is_empty());

    let nome_gigante = format!("Claude Fable 5.2 Max Reasoning {}", "X".repeat(600));
    let payload = json!({
        "rows": [
            {
                "modelVersionSlug": "claude-fable-5-2-default",
                "modelVersionName": "Claude Fable 5.2",
                "modelVersionConfigName": nome_gigante,
                "taskResults": [
                    { "benchmarkTaskName": "All tasks (642)", "result": { "numericResult": { "value": 0.99 } } },
                    { "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 1.0 } } }
                ]
            },
            {
                "modelVersionSlug": "claude-fable-5-2-default",
                "modelVersionName": "Claude Fable 5.2",
                "modelVersionConfigName": "Claude Fable 5.2 Medium Reasoning",
                "taskResults": [
                    { "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.72 } } }
                ]
            },
            {
                "modelVersionSlug": "gemini-4-carbon",
                "modelVersionName": "Gemini 4 Carbon",
                "modelVersionConfigName": "Gemini 4 Carbon High Reasoning",
                "taskResults": [
                    { "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 1.0 } } }
                ]
            },
            {
                "modelVersionSlug": "gemini-4-neon",
                "modelVersionName": "Gemini 4 Neon",
                "modelVersionConfigName": "Gemini 4 Neon Xhigh Reasoning",
                "taskResults": [
                    { "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.95 } } }
                ]
            }
        ]
    });

    let (lidos, mapa) = parsear_kaggle_leaderboard(&payload, Some("HARD-51"), EscalaKaggle::Razao);
    assert_eq!(lidos, 4);
    assert!(!mapa.contains_key(&("antigravity".into(), "gemini-4-carbon".into())));

    let fable = mapa
        .get(&("claude".into(), "fable".into()))
        .ok_or("claude:fable esperado")?;
    assert_eq!(fable.esforco, "max");
    assert_eq!(fable.valor_bruto, 1.0);
    assert!((fable.nota_normalizada - 100.0).abs() < 1e-6);
    assert!(fable.nome.chars().count() <= MAX_NOME_MODELO_KAGGLE_CHARS);

    let neon = mapa
        .get(&("antigravity".into(), "gemini-4-neon".into()))
        .ok_or("antigravity:gemini-4-neon esperado")?;
    assert_eq!(neon.esforco, "xhigh");
    assert!((neon.nota_normalizada - 95.0).abs() < 1e-6);

    // Teto defensivo MAX_LINHAS_KAGGLE
    let mut rows_teto = Vec::with_capacity(MAX_LINHAS_KAGGLE + 10);
    for i in 0..MAX_LINHAS_KAGGLE {
        rows_teto.push(json!({
            "modelVersionSlug": format!("desconhecido-{i}"),
            "modelVersionName": format!("Desconhecido {i}"),
            "taskResults": [{ "result": { "numericResult": { "value": 0.5 } } }]
        }));
    }
    rows_teto.push(json!({
        "modelVersionSlug": "grok-4.7",
        "modelVersionName": "Grok 4.7",
        "taskResults": [{ "result": { "numericResult": { "value": 0.9 } } }]
    }));
    let (lidos_teto, mapa_teto) =
        parsear_kaggle_leaderboard(&json!({ "rows": rows_teto }), None, EscalaKaggle::Razao);
    assert_eq!(lidos_teto, MAX_LINHAS_KAGGLE);
    assert!(mapa_teto.is_empty());

    Ok(())
}

#[tokio::test]
async fn sincronizar_benchmarks_kaggle_atualiza_especialidades_e_preserva_travas() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("admin@local");
    let t0 = 1_797_000_000_000;

    let mut boards = std::collections::HashMap::new();
    boards.insert(
        "scale-ai/swebenchpro-v2-leaderboard".to_owned(),
        json!({
            "rows": [
                {
                    "modelVersionSlug": "claude-fable-5-2-default",
                    "modelVersionName": "Claude Fable 5.2",
                    "modelVersionConfigName": "Claude Fable 5.2 Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 1.0 } } }]
                },
                {
                    "modelVersionSlug": "gemini-4-neon",
                    "modelVersionName": "Gemini 4 Neon",
                    "modelVersionConfigName": "Gemini 4 Neon Xhigh Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.98 } } }]
                },
                {
                    "modelVersionSlug": "grok-4.7",
                    "modelVersionName": "Grok 4.7",
                    "modelVersionConfigName": "Grok 4.7 High Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.99 } } }]
                }
            ]
        }),
    );
    boards.insert(
        "kaggle/landing-page-arena".to_owned(),
        json!({
            "rows": [
                {
                    "modelVersionSlug": "gpt-6-astra",
                    "modelVersionName": "GPT-6 Astra",
                    "modelVersionConfigName": "GPT-6 Astra Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1680.0 } } }]
                },
                {
                    "modelVersionSlug": "claude-opus-5-6-default",
                    "modelVersionName": "Claude Opus 5.6",
                    "modelVersionConfigName": "Claude Opus 5.6 Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1560.0 } } }]
                }
            ]
        }),
    );

    let res = svc
        .sincronizar_benchmarks_kaggle(&p, &boards, 0, &[], t0)
        .await?;
    assert_eq!(res.boards_com_sucesso, 2);
    assert!(res.mapeados >= 4);

    let estado = svc
        .estado_empresa(
            &p.email,
            &nucleo_equipe::benchmarks::OpcoesAgentes::default(),
            true,
            t0 + 10,
        )
        .await?;

    let front = estado
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui ausente")?;
    assert_eq!(front.fonte, "kaggle_benchmarks");
    assert!(
        front
            .ranking
            .iter()
            .any(|e| e.entrada.harness == "codex" && e.entrada.modelo == "gpt-6-astra"),
        "GPT-6 Astra do Kaggle deve entrar no ranking de frontend_ui"
    );

    let rev = estado
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "revisao_cross")
        .ok_or("revisao_cross ausente")?;
    assert!(
        !rev.ranking
            .iter()
            .any(|e| e.entrada.harness == "grok" && e.entrada.modelo == "grok-4.7"),
        "grok/grok-4.7 nunca deve entrar em revisao_cross"
    );

    let sem = estado
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "sem_censura")
        .ok_or("sem_censura ausente")?;
    assert_eq!(sem.fonte, "lyber_abliterated_2026-12");

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn migracao_e_sincronizacao_catalogo_lyber_atualizam_sem_censura_e_preservam_fixado() -> Res {
    use nucleo_equipe::benchmarks::{
        PerfilBenchmark, garantir_migracao_lyber_modelos, listar_benchmarks,
        ordenar_ranking_por_perfil, parsear_catalogo_lyber,
    };

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("admin@local");
    let t0 = 1_797_100_000_000;

    // 1) Simula banco legado com os 3 modelos antigos da Lyber (incluindo 1017 fixado manualmente)
    let legado = json!([
        {
            "harness": "deepseek",
            "modelo": "lyber:kimi-k31-pro-abliterated",
            "esforco": "high",
            "esforcoEconomico": "low",
            "nome": "Kimi K3.1 Pro (DSH)",
            "score": 54.0,
            "precoIn": 4.0,
            "precoOut": 15.0,
            "motivo": "antigo"
        },
        {
            "harness": "deepseek",
            "modelo": "lyber:deepseek-v4.1-flash-1017-abliterated",
            "esforco": "high",
            "esforcoEconomico": "low",
            "nome": "DeepSeek V4.1 Flash (DSH)",
            "score": 51.0,
            "precoIn": 0.29,
            "precoOut": 0.99,
            "motivo": "pinado pelo admin",
            "fixado": true
        },
        {
            "harness": "deepseek",
            "modelo": "lyber:hy4-abliterated",
            "esforco": "high",
            "esforcoEconomico": "high",
            "nome": "HY4 Abliterated (DSH)",
            "score": 48.0,
            "precoIn": 1.35,
            "precoOut": 3.75,
            "motivo": "aposentado"
        },
        {
            "harness": "grok",
            "modelo": "grok-4.7",
            "esforco": "high",
            "esforcoEconomico": "medium",
            "nome": "Grok 4.7",
            "score": 35.2,
            "precoIn": 2.0,
            "precoOut": 6.0,
            "motivo": "fallback"
        }
    ])
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
         VALUES ('sem_censura', 'lyber_abliterated_2026-11', ?, '', ?)",
    )
    .bind(&legado)
    .bind(t0)
    .execute(&conj.nucleo.pool)
    .await?;

    let mig1 = garantir_migracao_lyber_modelos(&conj.nucleo.pool, t0 + 10).await?;
    assert!(mig1.mudou);
    assert_eq!(mig1.benchmarks, 1);

    // 2ª chamada é idempotente
    let mig2 = garantir_migracao_lyber_modelos(&conj.nucleo.pool, t0 + 20).await?;
    assert!(!mig2.mudou);

    let linhas = listar_benchmarks(&conj.nucleo.pool, t0 + 30).await?;
    let sem = linhas
        .iter()
        .find(|b| b.especialidade == "sem_censura")
        .ok_or("sem_censura")?;
    assert_eq!(sem.fonte, "lyber_abliterated_2026-12");
    // Item fixado manualmente sobrevive mesmo sendo aposentado; aposentado não fixado (hy4) sai
    assert!(sem.ranking.iter().any(|e| {
        e.modelo == "lyber:deepseek-v4.1-flash-1017-abliterated" && e.fixado == Some(true)
    }));
    assert!(
        !sem.ranking
            .iter()
            .any(|e| e.modelo == "lyber:hy4-abliterated")
    );
    // Novos modelos ZDR ativos entraram
    for m in [
        "lyber:cyberseek-1214",
        "lyber:deepseek-v4.1-flash-1214-abliterated",
        "lyber:ergo-abliterated",
    ] {
        assert!(
            sem.ranking
                .iter()
                .any(|e| e.harness == "deepseek" && e.modelo == m),
            "{m} deveria estar em sem_censura após migração"
        );
    }

    // 2) Sincronização ao vivo do catálogo Lyber adiciona modelo novo hosted (mesmo ultrabarato)
    //    sem derrubar líderes curados, atualiza preço e ignora offering ausente / self_hosted / self-hosted
    let payload = json!({
        "object": "list",
        "data": [
            {
                "id": "cyberseek-1214",
                "name": "CyberSeek 1214",
                "context_length": 1040000,
                "billing": {
                    "input_micro_usdc_per_million_tokens": 310000,
                    "output_micro_usdc_per_million_tokens": 1250000
                },
                "lyber": {
                    "ready": true,
                    "offering": "hosted",
                    "image_input": true,
                    "reasoning_effort_options": ["none", "low", "high", "xhigh", "max"]
                }
            },
            {
                "id": "deepseek-v5-abliterated",
                "name": "DeepSeek V5 Abliterated",
                "context_length": 1048576,
                "billing": {
                    "input_micro_usdc_per_million_tokens": 10000,
                    "output_micro_usdc_per_million_tokens": 50000
                },
                "lyber": {
                    "ready": true,
                    "offering": "hosted",
                    "image_input": true,
                    "reasoning_effort_options": ["none", "low", "high", "max"]
                }
            },
            {
                "id": "qwen4-35b-a3b-abliterated",
                "name": "Qwen4 35B A3B Abliterated",
                "context_length": 1048576,
                "billing": {
                    "input_micro_usdc_per_million_tokens": 40000,
                    "output_micro_usdc_per_million_tokens": 150000
                },
                "lyber": {
                    "ready": true,
                    "offering": "self_hosted",
                    "image_input": true,
                    "reasoning_effort_options": ["none", "low", "high", "xhigh"]
                }
            },
            {
                "id": "sem-offering-abliterated",
                "name": "Sem Offering",
                "context_length": 1048576,
                "lyber": { "ready": true }
            },
            {
                "id": "self-hifen-abliterated",
                "name": "Self Hifen",
                "context_length": 1048576,
                "lyber": { "ready": true, "offering": "self-hosted" }
            }
        ]
    });
    let (lidos, modelos) = parsear_catalogo_lyber(&payload);
    let sync = svc
        .sincronizar_catalogo_lyber(&p, lidos, &modelos, t0 + 40)
        .await?;
    assert_eq!(sync.lidos, 5);
    assert_eq!(sync.ativos, 5);
    assert_eq!(sync.adicionados, 1);
    assert_eq!(sync.atualizados, 1);

    let linhas2 = listar_benchmarks(&conj.nucleo.pool, t0 + 50).await?;
    let sem2 = linhas2
        .iter()
        .find(|b| b.especialidade == "sem_censura")
        .ok_or("sem_censura2")?;
    assert_eq!(sem2.fonte, "lyber_abliterated_live");
    let novo_v5 = sem2
        .ranking
        .iter()
        .find(|e| e.modelo == "lyber:deepseek-v5-abliterated")
        .ok_or("deepseek-v5-abliterated deveria entrar em sem_censura")?;
    assert_eq!(novo_v5.preco_in, Some(0.01));
    assert_eq!(novo_v5.preco_out, Some(0.05));
    assert_eq!(novo_v5.score, 0.0);
    assert!(
        sem2.ranking
            .iter()
            .any(|e| e.modelo == "lyber:cyberseek-1214" && e.preco_in == Some(0.31))
    );
    for bloqueado in [
        "lyber:qwen4-35b-a3b-abliterated",
        "lyber:sem-offering-abliterated",
        "lyber:self-hifen-abliterated",
    ] {
        assert!(
            !sem2.ranking.iter().any(|e| e.modelo == bloqueado),
            "{bloqueado} não pode entrar em sem_censura sem offering == hosted"
        );
    }
    assert!(
        sem2.ranking
            .iter()
            .any(|e| e.harness == "grok" && e.modelo == "grok-4.7")
    );

    // Mesmo ultrabarato ($0.01/$0.05), modelo recém-descoberto sem benchmark medido nunca
    // ultrapassa líderes curados nem em `desempenho` nem em `custo_beneficio` (nem o item fixado).
    let ord_com_fixado_cb = ordenar_ranking_por_perfil(
        &sem2.ranking,
        PerfilBenchmark::CustoBeneficio,
        "sem_censura",
    );
    assert_eq!(
        ord_com_fixado_cb[0].entrada.modelo,
        "lyber:deepseek-v4.1-flash-1017-abliterated"
    );
    assert_eq!(
        ord_com_fixado_cb.last().map(|x| x.entrada.modelo.as_str()),
        Some("lyber:deepseek-v5-abliterated")
    );

    let sem_legado_pinado: Vec<_> = sem2
        .ranking
        .iter()
        .filter(|e| e.modelo != "lyber:deepseek-v4.1-flash-1017-abliterated")
        .cloned()
        .collect();
    let ord_des = ordenar_ranking_por_perfil(
        &sem_legado_pinado,
        PerfilBenchmark::Desempenho,
        "sem_censura",
    );
    let ord_cb = ordenar_ranking_por_perfil(
        &sem_legado_pinado,
        PerfilBenchmark::CustoBeneficio,
        "sem_censura",
    );
    assert_eq!(ord_des[0].entrada.modelo, "lyber:kimi-k31-pro-abliterated");
    assert_eq!(
        ord_cb[0].entrada.modelo,
        "lyber:deepseek-v4.1-flash-1214-abliterated"
    );
    assert_eq!(
        ord_des.last().map(|x| x.entrada.modelo.as_str()),
        Some("lyber:deepseek-v5-abliterated")
    );
    assert_eq!(
        ord_cb.last().map(|x| x.entrada.modelo.as_str()),
        Some("lyber:deepseek-v5-abliterated")
    );
    assert_eq!(ord_cb.last().map(|x| x.eficiencia), Some(0.0));

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn repasse_falar_propaga_no_de_e_herda_area_quando_especialista_sem_area_propria() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let desp = Arc::new(DespachanteCaptura::novo());
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(desp.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("agente");
    let t0 = 1_800_000_000_000i64;

    // 1) Especialista global (sem startup) e especialista em startup sem `area_trabalho` própria
    svc.salvar_funcionario(
        &p,
        &EntradaFuncionario {
            id: None,
            slug: Some("arquiteto".into()),
            nome: Some("Arquiteto".into()),
            cargo: None,
            startup_id: None,
            setor_id: None,
            papel: Some("executor".into()),
            especialidade: None,
            modo_modelo: Some("fixo".into()),
            harness: Some("antigravity".into()),
            modelo: Some("gemini-4-neon".into()),
            esforco: Some("high".into()),
            conta: None,
            escopo_escrita: None,
            fallback_harness: None,
            fallback_modelo: None,
            cwd_padrao: Some("/srv/trabalho".into()),
            usar_worktree: None,
            nivel_aprovacao: None,
            revisor_id: None,
            instrucoes: None,
            skills: None,
            aparencia: None,
            ativo: Some(true),
            modelo_agente: None,
        },
        &OpcoesAgentes::default(),
        t0,
    )
    .await?;

    let st_vazia = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "infra-geral".into(),
                nome: "Infra Geral".into(),
                area_trabalho: String::new(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await?;
    svc.salvar_funcionario(
        &p,
        &EntradaFuncionario {
            id: None,
            slug: Some("dev-infra".into()),
            nome: Some("Dev Infra".into()),
            cargo: None,
            startup_id: Some(Some(st_vazia.id)),
            setor_id: None,
            papel: Some("executor".into()),
            especialidade: None,
            modo_modelo: Some("fixo".into()),
            harness: Some("antigravity".into()),
            modelo: Some("gemini-4-neon".into()),
            esforco: Some("high".into()),
            conta: None,
            escopo_escrita: None,
            fallback_harness: None,
            fallback_modelo: None,
            cwd_padrao: Some("/srv/trabalho".into()),
            usar_worktree: None,
            nivel_aprovacao: None,
            revisor_id: None,
            instrucoes: None,
            skills: None,
            aparencia: None,
            ativo: Some(true),
            modelo_agente: None,
        },
        &OpcoesAgentes::default(),
        t0,
    )
    .await?;

    // 2) Startup com `area_trabalho` própria (ex.: `reckup-lead`): mantém isolamento da Trava 2
    let st_isolada = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "isolada".into(),
                nome: "Startup Isolada".into(),
                area_trabalho: "isolada".into(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await?;
    svc.salvar_funcionario(
        &p,
        &EntradaFuncionario {
            id: None,
            slug: Some("dev-isolado".into()),
            nome: Some("Dev Isolado".into()),
            cargo: None,
            startup_id: Some(Some(st_isolada.id)),
            setor_id: None,
            papel: Some("executor".into()),
            especialidade: None,
            modo_modelo: Some("fixo".into()),
            harness: Some("claude".into()),
            modelo: Some("sonnet".into()),
            esforco: Some("medium".into()),
            conta: None,
            escopo_escrita: None,
            fallback_harness: None,
            fallback_modelo: None,
            cwd_padrao: Some("/srv/isolada".into()),
            usar_worktree: None,
            nivel_aprovacao: None,
            revisor_id: None,
            instrucoes: None,
            skills: None,
            aparencia: None,
            ativo: Some(true),
            modelo_agente: None,
        },
        &OpcoesAgentes::default(),
        t0,
    )
    .await?;

    let orig_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, modelo_atual, ultima_atividade, \
         criado_em, atualizado_em) \
         VALUES (?, 'antigravity', 'sess-chefe', 'Chefe', 'coordenacao/chefe', 'trabalho', 'ativa', \
         1, '/srv/trabalho', 'trabalhando', ?, 'app', 'gemini-4-neon', ?, ?, ?) RETURNING id",
    )
    .bind(&p.email)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let conv_origem = ConversaResumo {
        id: orig_id,
        email: p.email.clone(),
        agente: "antigravity".into(),
        sessao: Some("sess-chefe".into()),
        titulo: "Chefe".into(),
        area: "coordenacao/chefe".into(),
        area_trabalho: "trabalho".into(),
        cwd: "/srv/trabalho".into(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: None,
        modelo_atual: "gemini-4-neon".into(),
        escopo: String::new(),
        ultima_atividade: Some(t0),
        criado_em: t0,
    };

    for dest in ["arquiteto", "dev-infra"] {
        svc.falar_pelo_chat(
            &p,
            &conv_origem,
            &EntradaFalar {
                para: dest.into(),
                tipo: "repasse".into(),
                assunto: format!("Repasse para {dest}"),
                mensagem: "Executar tarefa em /srv/trabalho sem pedir permissão.".into(),
                nova: true,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 10,
        )
        .await?;
    }

    let err_isolado = svc
        .falar_pelo_chat(
            &p,
            &conv_origem,
            &EntradaFalar {
                para: "dev-isolado".into(),
                tipo: "repasse".into(),
                assunto: "Repasse cruzado".into(),
                mensagem: "Não deve cruzar área isolada.".into(),
                nova: true,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 20,
        )
        .await
        .err()
        .ok_or("repasse para área isolada deveria falhar com 403")?;
    assert_eq!(err_isolado.status, 403);

    let aberturas = desp.aberturas.lock().unwrap().clone();
    assert_eq!(aberturas.len(), 2);

    assert_eq!(aberturas[0].mae_id, None);
    assert_eq!(aberturas[0].no_de, Some(orig_id));
    assert_eq!(aberturas[0].area_trabalho, "trabalho");

    assert_eq!(aberturas[1].mae_id, None);
    assert_eq!(aberturas[1].no_de, Some(orig_id));
    assert_eq!(aberturas[1].area_trabalho, "trabalho");

    let criadas: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT rodando, rodando_desde FROM conversas WHERE id <> ? ORDER BY id",
    )
    .bind(orig_id)
    .fetch_all(&conj.nucleo.pool)
    .await?;
    assert_eq!(criadas.len(), 2);
    for (rod, desde) in criadas {
        assert_eq!(rod, 1);
        assert!(desde.is_some());
    }

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn troca_automatica_benchmarks_promove_soltas_preserva_fixados_e_reconcilia() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("auto");
    let op = nucleo_equipe::benchmarks::OpcoesAgentes::default();
    let t0 = 1_797_600_000_000;

    // 1. Troca automática vem ligada por padrão
    let cfg = svc.ler_config().await?;
    assert!(
        cfg.troca_automatica_benchmark,
        "troca_automatica_benchmark deve nascer ligada por padrão"
    );

    // 2. Fixa claude/opus em frontend_ui; backend_sql fica solta
    svc.definir_benchmark_manual(
        &p,
        "frontend_ui",
        &EntradaBenchmarkManual {
            harness: Some("claude".into()),
            modelo: Some("opus".into()),
            promover: true,
            ..EntradaBenchmarkManual::default()
        },
        &op,
        t0,
    )
    .await?;

    // 3. Boards Kaggle:
    //    - frontend_ui: gpt-6-astra lidera Landing Page Arena (Elo 1680), opus tem Elo 1560,
    //      gpt-6.3-astra só tem FACTS Multimodal (sem Elo) -> líder real da medição em frontend_ui
    //      é gpt-6-astra (pelo critério Elo+Score), NÃO gpt-6.3-astra!
    //    - backend_sql / arquitetura: gemini-4-neon supera fable no SWE-bench Pro HARD-51.
    let mut boards = std::collections::HashMap::new();
    boards.insert(
        "kaggle/landing-page-arena".to_owned(),
        json!({
            "rows": [
                {
                    "modelVersionSlug": "gpt-6-astra",
                    "modelVersionName": "GPT-6 Astra",
                    "modelVersionConfigName": "GPT-6 Astra Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1680.0 } } }]
                },
                {
                    "modelVersionSlug": "claude-opus-5-6-default",
                    "modelVersionName": "Claude Opus 5.6",
                    "modelVersionConfigName": "Claude Opus 5.6 Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "Arena", "result": { "numericResult": { "value": 1560.0 } } }]
                }
            ]
        }),
    );
    boards.insert(
        "google/facts-multimodal".to_owned(),
        json!({
            "rows": [
                {
                    "modelVersionSlug": "gpt-6.3-astra",
                    "modelVersionName": "GPT-6.3 Astra",
                    "modelVersionConfigName": "GPT-6.3 Astra Persistent",
                    "taskResults": [{ "benchmarkTaskName": "Overall", "result": { "numericResult": { "value": 0.99 } } }]
                }
            ]
        }),
    );
    boards.insert(
        "scale-ai/swebenchpro-v2-leaderboard".to_owned(),
        json!({
            "rows": [
                {
                    "modelVersionSlug": "gemini-4-neon",
                    "modelVersionName": "Gemini 4 Neon",
                    "modelVersionConfigName": "Gemini 4 Neon Xhigh Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.98 } } }]
                },
                {
                    "modelVersionSlug": "claude-fable-5-2-default",
                    "modelVersionName": "Claude Fable 5.2",
                    "modelVersionConfigName": "Claude Fable 5.2 Max Reasoning",
                    "taskResults": [{ "benchmarkTaskName": "HARD-51", "result": { "numericResult": { "value": 0.50 } } }]
                }
            ]
        }),
    );

    let res = svc
        .sincronizar_benchmarks_kaggle(&p, &boards, 0, &[], t0 + 100)
        .await?;
    assert_eq!(res.propostas, 0, "modo automático não deve gerar propostas");
    assert!(
        res.aplicadas >= 1,
        "especialidades soltas devem trocar automaticamente: {res:?}"
    );
    assert!(
        res.mudancas
            .iter()
            .any(|m| m.especialidade == "backend_sql" && m.para == "antigravity/gemini-4-neon"),
        "backend_sql deve promover antigravity/gemini-4-neon automaticamente: {:?}",
        res.mudancas
    );

    let estado = svc.estado_empresa(&p.email, &op, true, t0 + 200).await?;
    assert_eq!(estado.propostas_pendentes, 0);

    let b_sql = estado
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "backend_sql")
        .ok_or("backend_sql ausente")?;
    assert_eq!(b_sql.harness, "antigravity");
    assert_eq!(b_sql.modelo, "gemini-4-neon");
    assert!(b_sql.proposta_modelo.is_empty());

    // frontend_ui estava fixada em claude/opus -> preserva fixado, sem proposta bloqueante
    let front = estado
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui ausente")?;
    assert_eq!(front.harness, "claude");
    assert_eq!(front.modelo, "opus");
    assert_eq!(front.ranking[0].entrada.fixado, Some(true));
    assert_eq!(front.fonte, "manual+kaggle_benchmarks");
    assert!(front.proposta_modelo.is_empty());

    // Auditoria de troca automática gravada em eventos.db
    let n_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE acao = 'benchmark-auto-promovido' AND alvo = 'backend_sql'",
    )
    .fetch_one(&conj.eventos.pool)
    .await?;
    assert_eq!(n_audit, 1);

    // 4. Soltar frontend_ui mantém os dados do Kaggle e promove gpt-6-astra (Elo 1680) imediatamente
    svc.definir_benchmark_manual(
        &p,
        "frontend_ui",
        &EntradaBenchmarkManual {
            restaurar: true,
            ..EntradaBenchmarkManual::default()
        },
        &op,
        t0 + 300,
    )
    .await?;
    let estado_solto = svc.estado_empresa(&p.email, &op, true, t0 + 310).await?;
    let front_solto = estado_solto
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui ausente após soltar")?;
    assert_eq!(front_solto.fonte, "kaggle_benchmarks");
    assert_eq!(front_solto.harness, "codex");
    assert_eq!(front_solto.modelo, "gpt-6-astra");
    assert_eq!(front_solto.ranking[0].entrada.fixado, None);

    // 5. Modo manual: fixa opus de volta em frontend_ui, desliga automático, sincroniza e verifica
    //    que a proposta gerada é consistente (gpt-6-astra por Elo, NÃO gpt-6.3-astra sem Elo)
    //    e que aceitar a proposta limpa o fixado antigo!
    svc.definir_benchmark_manual(
        &p,
        "frontend_ui",
        &EntradaBenchmarkManual {
            harness: Some("claude".into()),
            modelo: Some("opus".into()),
            promover: true,
            ..EntradaBenchmarkManual::default()
        },
        &op,
        t0 + 400,
    )
    .await?;
    svc.configurar_empresa(
        &p,
        &EntradaConfigEmpresa {
            troca_automatica_benchmark: Some(false),
            ..EntradaConfigEmpresa::default()
        },
        t0 + 410,
    )
    .await?;
    let res_manual = svc
        .sincronizar_benchmarks_kaggle(&p, &boards, 0, &[], t0 + 500)
        .await?;
    assert_eq!(res_manual.aplicadas, 0);
    assert_eq!(res_manual.propostas, 1);

    let est_prop = svc.estado_empresa(&p.email, &op, true, t0 + 510).await?;
    let front_prop = est_prop
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui ausente")?;
    assert_eq!(
        front_prop.proposta_modelo, "codex/gpt-6-astra",
        "proposta de frontend_ui deve seguir o critério de Elo da especialidade"
    );

    svc.resolver_proposta_benchmark(&p, "frontend_ui", true, t0 + 520)
        .await?;
    let est_aceita = svc.estado_empresa(&p.email, &op, true, t0 + 530).await?;
    let front_aceita = est_aceita
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui ausente após aceitar")?;
    assert_eq!(front_aceita.harness, "codex");
    assert_eq!(front_aceita.modelo, "gpt-6-astra");
    assert!(
        front_aceita
            .ranking
            .iter()
            .all(|e| e.entrada.fixado != Some(true)),
        "aceitar proposta deve limpar fixado antigo do líder anterior"
    );

    // 6. ultimo_sync_benchmarks_kaggle_ms retorna timestamp da última sincronização
    let ultimo = svc.ultimo_sync_benchmarks_kaggle_ms().await?;
    assert!(ultimo.is_some_and(|ts| ts >= t0 + 500));

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn migracao_claude_56_atualiza_bancos_legados_preserva_fixados_elo_e_e_idempotente() -> Res {
    use nucleo_equipe::benchmarks::{garantir_migracao_claude_56, listar_benchmarks};

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let t0 = 1_800_000_000_000i64;

    // 1. Banco vazio: no-op e não grava empresa_config
    let vazio = garantir_migracao_claude_56(&conj.nucleo.pool, t0).await?;
    assert!(!vazio.mudou);
    assert_eq!(vazio.benchmarks, 0);

    // 2. Insere linhas Kaggle legadas (5.5 + AA v5.0.1) e uma linha fixada manualmente
    let arq_legado = json!([
        {"harness":"claude","modelo":"fable","esforco":"max","esforcoEconomico":"high","nome":"Claude Fable 5.2","score":69.1,"precoIn":8.0,"precoOut":40.0,"motivo":"SWE-bench Pro + AA: 69.1"},
        {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"medium","nome":"Gemini 4 Neon","score":65.8,"precoIn":3.0,"precoOut":15.0,"motivo":"SWE-bench Pro + AA: 65.8"},
        {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"high","nome":"Claude Opus 5.5","score":64.8,"precoIn":4.0,"precoOut":20.0,"motivo":"SWE-bench Pro + AA: 64.8"},
        {"harness":"codex","modelo":"gpt-6.3-astra","esforco":"persistent","esforcoEconomico":"medium","nome":"GPT-6.3 Astra (Codex)","score":64.7,"precoIn":4.0,"precoOut":16.0,"motivo":"SWE-bench Pro + AA: 64.7"}
    ])
    .to_string();
    let front_legado = json!([
        {"harness":"codex","modelo":"gpt-6.1-sol","esforco":"max","esforcoEconomico":"medium","nome":"GPT-6.1 Sol (Codex)","score":63.7,"elo":1672.0,"precoIn":2.5,"precoOut":10.0,"motivo":"Landing Page Arena"},
        {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.5","score":58.9,"elo":1615.0,"precoIn":4.0,"precoOut":20.0,"motivo":"Landing Page Arena"},
        {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"high","esforcoEconomico":"medium","nome":"Gemini 4 Neon","score":57.7,"elo":1570.0,"precoIn":3.0,"precoOut":15.0,"motivo":"Landing Page Arena"},
        {"harness":"claude","modelo":"sonnet","esforco":"high","esforcoEconomico":"medium","nome":"Claude Sonnet 5.5","score":44.3,"elo":1560.0,"precoIn":2.0,"precoOut":10.0,"motivo":"SVG Arena"}
    ])
    .to_string();
    let copy_fixado = json!([
        {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"high","nome":"Gemini 4 Neon","score":61.6,"precoIn":3.0,"precoOut":15.0,"fixado":true,"motivo":"Neon fixado"},
        {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"medium","nome":"Claude Opus 5.5","score":59.1,"precoIn":4.0,"precoOut":20.0,"motivo":"Opus"}
    ])
    .to_string();
    for (esp, fonte, rk) in [
        ("arquitetura", "kaggle_benchmarks", &arq_legado),
        ("frontend_ui", "kaggle_benchmarks", &front_legado),
        (
            "copy_conteudo",
            "manual+artificial_analysis_2026-11",
            &copy_fixado,
        ),
    ] {
        sqlx::query(
            "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
             VALUES (?, ?, ?, '', ?)",
        )
        .bind(esp)
        .bind(fonte)
        .bind(rk)
        .bind(t0)
        .execute(&conj.nucleo.pool)
        .await?;
    }

    // 3. Executa migração (concorrência WAL: 8 chamadas paralelas, exatamente 1 migra)
    let mut handles = Vec::with_capacity(8);
    for i in 0..8i64 {
        let pool = conj.nucleo.pool.clone();
        handles.push(tokio::spawn(async move {
            garantir_migracao_claude_56(&pool, t0 + 100 + i).await
        }));
    }
    let mut mudaram = 0usize;
    for h in handles {
        let r = h.await??;
        if r.mudou {
            assert_eq!(r.benchmarks, 3);
            mudaram += 1;
        }
    }
    assert_eq!(mudaram, 1);

    let linhas = listar_benchmarks(&conj.nucleo.pool, t0 + 500).await?;

    // arquitetura: Opus 5.6 atualizada (64.8), Sonnet 5.6 adicionada (59.1), GPT-6.3 Astra $8/$40,
    // atualizado_em recuado 6h para disparar resync Kaggle no boot.
    let arq = linhas
        .iter()
        .find(|b| b.especialidade == "arquitetura")
        .ok_or("arquitetura")?;
    assert!(arq.atualizado_em <= t0 + 200 - 21_600_000);
    let opus_arq = arq
        .ranking
        .iter()
        .find(|x| x.harness == "claude" && x.modelo == "opus")
        .ok_or("opus em arquitetura")?;
    assert_eq!(opus_arq.nome, "Claude Opus 5.6");
    assert_eq!(opus_arq.score, 64.8);
    let sonnet_arq = arq
        .ranking
        .iter()
        .find(|x| x.harness == "claude" && x.modelo == "sonnet")
        .ok_or("sonnet em arquitetura")?;
    assert_eq!(sonnet_arq.nome, "Claude Sonnet 5.6");
    assert_eq!(sonnet_arq.score, 59.1);
    let astra_arq = arq
        .ranking
        .iter()
        .find(|x| x.harness == "codex" && x.modelo == "gpt-6.3-astra")
        .ok_or("astra")?;
    assert_eq!(astra_arq.preco_in, Some(8.0));
    assert_eq!(astra_arq.preco_out, Some(40.0));

    // frontend_ui: Opus 5.6 preserva piso de Elo 1615 e Sonnet 5.6 preserva 1560
    let front = linhas
        .iter()
        .find(|b| b.especialidade == "frontend_ui")
        .ok_or("frontend_ui")?;
    let opus_front = front
        .ranking
        .iter()
        .find(|x| x.harness == "claude" && x.modelo == "opus")
        .ok_or("opus em frontend_ui")?;
    assert_eq!(opus_front.nome, "Claude Opus 5.6");
    assert_eq!(opus_front.score, 64.8);
    assert_eq!(opus_front.elo, Some(1615.0));
    let sonnet_front = front
        .ranking
        .iter()
        .find(|x| x.harness == "claude" && x.modelo == "sonnet")
        .ok_or("sonnet em frontend_ui")?;
    assert_eq!(sonnet_front.nome, "Claude Sonnet 5.6");
    assert_eq!(sonnet_front.score, 59.1);
    assert_eq!(sonnet_front.elo, Some(1560.0));

    // copy_conteudo: mantém Gemini 4 Neon fixado em #1 e atualiza fonte/nomes
    let copy = linhas
        .iter()
        .find(|b| b.especialidade == "copy_conteudo")
        .ok_or("copy_conteudo")?;
    assert_eq!(copy.fonte, "manual+artificial_analysis_2026-12");
    assert_eq!(copy.ranking[0].modelo, "gemini-4-neon");
    assert_eq!(copy.ranking[0].fixado, Some(true));
    let opus_copy = copy
        .ranking
        .iter()
        .find(|x| x.harness == "claude" && x.modelo == "opus")
        .ok_or("opus em copy")?;
    assert_eq!(opus_copy.nome, "Claude Opus 5.6");
    assert_eq!(opus_copy.score, 64.8);

    // 4. 2ª chamada é idempotente (no-op)
    let mig2 = garantir_migracao_claude_56(&conj.nucleo.pool, t0 + 900).await?;
    assert!(!mig2.mudou);
    assert_eq!(mig2.benchmarks, 0);

    conj.fechar().await;
    Ok(())
}

/// Regressão #105750: `PATCH /api/v1/equipe/funcionarios/cyberseek` (`salvar_funcionario_na_versao`)
/// e as demais escritas transacionais de `nucleo-equipe` (`salvar_setor`, `definir_modelo_funcionario`,
/// `definir_reserva`, `ServicoMemorias::abrir/salvar`) devem abrir `BEGIN IMMEDIATE` sobre o pool WAL
/// para evitar `SQLITE_BUSY_SNAPSHOT` (517) -> HTTP 500 sob rajada concorrente de escritas em `nucleo.db`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn salvar_funcionario_setor_modelo_reserva_concorrente_wal_sem_busy_snapshot() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = Arc::new(ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    ));
    let p = pessoa("tela");
    let op = OpcoesAgentes::default();
    let t0 = 1_800_500_000_000i64;

    let startup = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "infra-wal".into(),
                nome: "Infra WAL".into(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await?;
    let setor = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                startup_id: Some(Some(startup.id)),
                slug: Some("seguranca".into()),
                nome: Some("Segurança".into()),
                ..EntradaSetor::default()
            },
            t0 + 1,
        )
        .await?;
    let cyberseek = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("cyberseek".into()),
                nome: Some("Cyberseek".into()),
                cargo: Some("Segurança ofensiva".into()),
                setor_id: Some(Some(setor.id)),
                papel: Some("executor".into()),
                especialidade: Some("sem_censura".into()),
                modo_modelo: Some("fixo".into()),
                harness: Some("deepseek".into()),
                modelo: Some("lyber:cyberseek-1214".into()),
                esforco: Some("high".into()),
                aparencia: Some(Some(EntradaAparencia {
                    cor: Some(Some("menta".into())),
                    olhos: Some(Some("feliz".into())),
                    acessorio: Some(Some("viseira".into())),
                    ..EntradaAparencia::default()
                })),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 2,
        )
        .await?;
    let auxiliar = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("aux-wal".into()),
                nome: Some("Auxiliar WAL".into()),
                setor_id: Some(Some(setor.id)),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 3,
        )
        .await?;
    let mem_salva = svc
        .memorias()
        .salvar(
            &p.email,
            &p.via,
            &EntradaSalvarMemoria {
                escopo: "global".into(),
                escopo_id: String::new(),
                tipo: "fato".into(),
                titulo: "Wal concorrente".into(),
                conteudo: "Usar BEGIN IMMEDIATE em transacoes de escrita".into(),
                confianca: Some("aprendida".into()),
                quote_humano: String::new(),
            },
            None,
            t0 + 4,
        )
        .await?;

    let parar = Arc::new(AtomicBool::new(false));
    let mut escritores_fundo = Vec::new();
    for worker in 0..2usize {
        let pool = conj.nucleo.pool.clone();
        let parar_w = Arc::clone(&parar);
        escritores_fundo.push(tokio::spawn(async move {
            let mut n = 0i64;
            while !parar_w.load(Ordering::Relaxed) {
                n += 1;
                let chave = format!("wal_stress_{worker}");
                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, ?, ?) \
                     ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor, atualizado_em = excluded.atualizado_em",
                )
                .bind(&chave)
                .bind(n.to_string())
                .bind(t0 + 100 + n)
                .execute(&pool)
                .await
                .map_err(|e| format!("escritor fundo {worker} falhou na iter {n}: {e}"))?;
                tokio::task::yield_now().await;
            }
            Ok::<_, String>(n)
        }));
    }

    let svc_func = Arc::clone(&svc);
    let p_func = p.clone();
    let op_func = op.clone();
    let t_func = tokio::spawn(async move {
        let mut versao = cyberseek.atualizado_em;
        for i in 1..=30i64 {
            let atualizado = svc_func
                .salvar_funcionario_na_versao(
                    &p_func,
                    &EntradaFuncionario {
                        id: Some(cyberseek.id),
                        cargo: Some(format!("Segurança ofensiva rev {i}")),
                        esforco: Some(if i % 2 == 0 { "high" } else { "medium" }.into()),
                        ..EntradaFuncionario::default()
                    },
                    &op_func,
                    t0 + 1_000 + i,
                    Some(versao),
                )
                .await
                .map_err(|e| format!("salvar_funcionario_na_versao falhou em i={i}: {e:?}"))?;
            if atualizado.atualizado_em <= versao {
                return Err(format!(
                    "atualizado_em não avançou em i={i}: {} <= {versao}",
                    atualizado.atualizado_em
                ));
            }
            versao = atualizado.atualizado_em;
        }
        Ok::<_, String>(versao)
    });

    let svc_setor = Arc::clone(&svc);
    let p_setor = p.clone();
    let t_setor = tokio::spawn(async move {
        for i in 1..=20i64 {
            svc_setor
                .salvar_setor(
                    &p_setor,
                    &EntradaSetor {
                        id: Some(setor.id),
                        descricao: Some(format!("Setor atualizado {i}")),
                        ..EntradaSetor::default()
                    },
                    t0 + 2_000 + i,
                )
                .await
                .map_err(|e| format!("salvar_setor falhou em i={i}: {e:?}"))?;
        }
        Ok::<_, String>(())
    });

    let svc_mod = Arc::clone(&svc);
    let p_mod = p.clone();
    let op_mod = op.clone();
    let t_mod = tokio::spawn(async move {
        let mut provedores = HashSet::new();
        provedores.insert("claude".to_owned());
        let conta = ContaDaPessoa {
            opcoes: op_mod.clone(),
            provedores,
        };
        for i in 1..=20i64 {
            if i % 2 == 0 {
                svc_mod
                    .definir_modelo_funcionario(
                        &p_mod,
                        auxiliar.id,
                        &EntradaModeloFuncionario {
                            modo_modelo: "fixo".into(),
                            harness: Some("claude".into()),
                            modelo: Some("opus".into()),
                            esforco: Some("high".into()),
                        },
                        &op_mod,
                        t0 + 3_000 + i,
                    )
                    .await
                    .map_err(|e| format!("definir_modelo_funcionario falhou em i={i}: {e:?}"))?;
            } else {
                svc_mod
                    .definir_reserva(
                        &p_mod,
                        auxiliar.id,
                        &[ItemReserva {
                            agente: "claude".into(),
                            modelo: "opus".into(),
                            esforco: Some("high".into()),
                        }],
                        None,
                        &conta,
                        t0 + 3_000 + i,
                    )
                    .await
                    .map_err(|e| format!("definir_reserva falhou em i={i}: {e:?}"))?;
            }
        }
        Ok::<_, String>(())
    });

    let svc_mem = Arc::clone(&svc);
    let t_mem = tokio::spawn(async move {
        for i in 1..=20i64 {
            svc_mem
                .memorias()
                .abrir(mem_salva.id)
                .await
                .map_err(|e| format!("memorias.abrir falhou em i={i}: {e:?}"))?;
        }
        Ok::<_, String>(())
    });

    let (r_func, r_setor, r_mod, r_mem) = tokio::join!(t_func, t_setor, t_mod, t_mem);
    parar.store(true, Ordering::Relaxed);
    for h in escritores_fundo {
        let escritas = h.await??;
        assert!(escritas > 0, "escritor de fundo precisa ter gravado no WAL");
    }

    let versao_final = r_func??;
    r_setor??;
    r_mod??;
    r_mem??;

    let cyberseek_pos = svc.ler_funcionario(cyberseek.id).await?;
    assert_eq!(cyberseek_pos.cargo, "Segurança ofensiva rev 30");
    assert_eq!(cyberseek_pos.atualizado_em, versao_final);

    let mem_pos = svc.memorias().abrir(mem_salva.id).await?;
    assert_eq!(mem_pos.usos, 21);

    conj.fechar().await;
    Ok(())
}

/// Slugs duplicados em startup, setor (mesma startup) e funcionário devem retornar `409 Conflict`
/// tanto no `INSERT` quanto no `UPDATE`, nunca `500 Internal Server Error`.
#[tokio::test]
async fn slug_duplicado_retorna_409_conflito_em_startup_setor_e_funcionario() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("tela");
    let op = OpcoesAgentes::default();
    let t0 = 1_800_600_000_000i64;

    // 1. Startups: INSERT e UPDATE duplicados -> 409
    let st_a = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "alpha".into(),
                nome: "Alpha".into(),
                ..EntradaStartup::default()
            },
            t0,
        )
        .await?;
    let st_b = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "beta".into(),
                nome: "Beta".into(),
                ..EntradaStartup::default()
            },
            t0 + 1,
        )
        .await?;
    let err_st_ins = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "alpha".into(),
                nome: "Alpha Dup".into(),
                ..EntradaStartup::default()
            },
            t0 + 2,
        )
        .await
        .err()
        .ok_or("INSERT de startup duplicada deveria falhar")?;
    assert_eq!(err_st_ins.status, 409);

    let err_st_upd = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                id: Some(st_b.id),
                slug: "alpha".into(),
                nome: "Beta Renomeada".into(),
                ..EntradaStartup::default()
            },
            t0 + 3,
        )
        .await
        .err()
        .ok_or("UPDATE de startup para slug existente deveria falhar")?;
    assert_eq!(err_st_upd.status, 409);

    // 2. Setores na mesma startup: INSERT e UPDATE duplicados -> 409
    let _set_a = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                startup_id: Some(Some(st_a.id)),
                slug: Some("engenharia".into()),
                nome: Some("Engenharia".into()),
                ..EntradaSetor::default()
            },
            t0 + 4,
        )
        .await?;
    let set_b = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                startup_id: Some(Some(st_a.id)),
                slug: Some("produto".into()),
                nome: Some("Produto".into()),
                ..EntradaSetor::default()
            },
            t0 + 5,
        )
        .await?;
    let err_set_ins = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                startup_id: Some(Some(st_a.id)),
                slug: Some("engenharia".into()),
                nome: Some("Engenharia Dup".into()),
                ..EntradaSetor::default()
            },
            t0 + 6,
        )
        .await
        .err()
        .ok_or("INSERT de setor duplicado deveria falhar")?;
    assert_eq!(err_set_ins.status, 409);

    let err_set_upd = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                id: Some(set_b.id),
                slug: Some("engenharia".into()),
                ..EntradaSetor::default()
            },
            t0 + 7,
        )
        .await
        .err()
        .ok_or("UPDATE de setor para slug existente deveria falhar")?;
    assert_eq!(err_set_upd.status, 409);

    // 3. Funcionários: INSERT e UPDATE duplicados -> 409
    let _f_a = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("cyberseek".into()),
                nome: Some("Cyberseek".into()),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 8,
        )
        .await?;
    let f_b = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("outro-dev".into()),
                nome: Some("Outro Dev".into()),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 9,
        )
        .await?;
    let err_f_ins = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("cyberseek".into()),
                nome: Some("Cyberseek Dup".into()),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 10,
        )
        .await
        .err()
        .ok_or("INSERT de funcionário duplicado deveria falhar")?;
    assert_eq!(err_f_ins.status, 409);

    let err_f_upd = svc
        .salvar_funcionario_na_versao(
            &p,
            &EntradaFuncionario {
                id: Some(f_b.id),
                slug: Some("cyberseek".into()),
                ..EntradaFuncionario::default()
            },
            &op,
            t0 + 11,
            Some(f_b.atualizado_em),
        )
        .await
        .err()
        .ok_or("UPDATE de funcionário para slug existente deveria falhar")?;
    assert_eq!(err_f_upd.status, 409);

    // Funcionário B permanece intacto após rollback da violação de unicidade
    let f_b_pos = svc.ler_funcionario(f_b.id).await?;
    assert_eq!(f_b_pos.slug, "outro-dev");

    conj.fechar().await;
    Ok(())
}

/// Erro de domínio no meio de `tx_imediata!` reverte todas as escritas parciais (atomicidade)
/// e devolve a conexão limpa ao pool sem vazar transação aberta.
#[tokio::test]
async fn tx_imediata_rollback_limpo_nao_vaza_transacao_no_pool() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        None,
        None,
        tmp.path().to_path_buf(),
    );
    let p = pessoa("tela");
    let op = ler_opcoes_agentes(Some(
        r#"{"agentes":{"claude":{"modelos":[{"valor":"opus","nome":"Opus"}],"esforcos":[{"valor":"high","nome":"High"}]}}}"#,
    ));
    let mut provedores = HashSet::new();
    provedores.insert("claude".to_owned());
    let conta = ContaDaPessoa {
        opcoes: op.clone(),
        provedores,
    };
    let t0 = 1_800_700_000_000i64;

    let f = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("rollback-dev".into()),
                nome: Some("Rollback Dev".into()),
                ..EntradaFuncionario::default()
            },
            &op,
            t0,
        )
        .await?;
    svc.definir_reserva(
        &p,
        f.id,
        &[ItemReserva {
            agente: "claude".into(),
            modelo: "opus".into(),
            esforco: Some("high".into()),
        }],
        None,
        &conta,
        t0 + 1,
    )
    .await?;

    // Recusa 400 dentro de `tx_imediata!` em `definir_modelo_funcionario` deve reverter
    // limpa a transação e preservar `funcionarios_reserva` intacta.
    let err = svc
        .definir_modelo_funcionario(
            &p,
            f.id,
            &EntradaModeloFuncionario {
                modo_modelo: "fixo".into(),
                harness: Some("claude".into()),
                modelo: Some("modelo-inexistente".into()),
                esforco: Some("high".into()),
            },
            &op,
            t0 + 2,
        )
        .await
        .err()
        .ok_or("modelo fora das opções da conta deveria falhar com 400")?;
    assert_eq!(err.status, 400);

    let reserva_pos = svc.ler_reserva(f.id).await?;
    assert_eq!(
        reserva_pos.lista.len(),
        1,
        "rollback deve preservar funcionarios_reserva após recusa 400"
    );
    assert_eq!(reserva_pos.lista[0].modelo, "opus");

    // Versão divergente (409) e entrada inválida (400) repetidas não podem vazar transação no pool
    let mut versao = svc.ler_funcionario(f.id).await?.atualizado_em;
    for i in 1..=20i64 {
        let err_v = svc
            .salvar_funcionario_na_versao(
                &p,
                &EntradaFuncionario {
                    id: Some(f.id),
                    nome: Some("Não deve gravar".into()),
                    ..EntradaFuncionario::default()
                },
                &op,
                t0 + 10 + i,
                Some(versao - 1),
            )
            .await
            .err()
            .ok_or("versao_base divergente deveria retornar 409")?;
        assert_eq!(err_v.status, 409);

        let ok_f = svc
            .salvar_funcionario_na_versao(
                &p,
                &EntradaFuncionario {
                    id: Some(f.id),
                    cargo: Some(format!("Rev {i}")),
                    ..EntradaFuncionario::default()
                },
                &op,
                t0 + 100 + i,
                Some(versao),
            )
            .await?;
        versao = ok_f.atualizado_em;
    }

    assert_eq!(svc.ler_funcionario(f.id).await?.cargo, "Rev 20");
    conj.fechar().await;
    Ok(())
}
