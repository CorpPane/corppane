//! Suíte de equivalência TS N/N (99/99 oráculos gravados em Node 22: 84 benchmarks + 15 empresa)
//! e cenários comportamentais das 5 suítes da Onda 3 (`empresa`, `modelo`, `escopo-colisao`,
//! `fila-trocas`, `roteamento`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_arquivos_eventos::escopo::{Escopo, ModoColisao};
use nucleo_arquivos_eventos::eventos::ServicoEventos;
use nucleo_equipe::benchmarks::{
    ESPECIALIDADES, EntradaBenchmarkManual, EntradaRanking, EntradaRankingEnriquecida,
    FuncionarioModeloRef, ItemReserva, OpcoesAgentes, OpcoesResolverModelo, PerfilBenchmark,
    ResolucaoModelo, benchmark_padrao, com_agente_conhecido, custo_blended, dividir_modelo,
    esforco_que_cabe, familia_de, garantir_migracao_gemini_neon,
    garantir_migracao_revisao_sem_grok, indice_eficiencia, ler_limitados, ler_opcoes_agentes,
    listar_benchmarks, nivel_esforco, normalizar_id_modelo, ordenar_ranking_por_perfil,
    parsear_artificial_analysis, problema_na_escolha, reserva_do_funcionario, resolver_modelo,
    resolver_proposta_benchmark,
};
use nucleo_equipe::empresa::{
    EntradaConfigEmpresa, EntradaFuncionario, EntradaModeloFuncionario, EntradaPessoa,
    EntradaSetor, EntradaStartup, PessoaEquipe, ServicoEquipe,
};
use nucleo_equipe::memorias::{AvisoSinoMemoria, EntradaSalvarMemoria, FiltroBuscaMemoria};
use nucleo_equipe::trocas::{
    ConversaAberta, ConversaResumo, DespachanteConversas, EntradaAbrirSubchat, EntradaFalar,
    EntradaMandar, EventoTrocaModelo, FILA_TROCAS_TIMEOUT_MS, FutAbrir, FutEnviar,
    PedidoAbrirConversa, PedidoEnviarConversa, eh_erro_limite_filhas, extrair_entrega_citada,
    guardar_escopo, registrar_troca_de_modelo, soltar_escopo_da_tarefa,
};
use nucleo_fundacao::esquema::{abrir_conjunto_bancos, reconstruir_busca};
use nucleo_fundacao::recusa::Recusa;
use serde_json::Value;

type Res = Result<(), Box<dyn std::error::Error>>;

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_casos(nome: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut casos = Vec::new();
    for linha in raw.lines() {
        let t = linha.trim();
        if !t.is_empty() {
            casos.push(serde_json::from_str(t)?);
        }
    }
    Ok(casos)
}

fn pessoa(email: &str, nome: &str, via: &str) -> PessoaEquipe {
    PessoaEquipe {
        email: email.to_owned(),
        nome: nome.to_owned(),
        via: via.to_owned(),
    }
}

struct DespachanteMock {
    seq: AtomicUsize,
    limite_ativo: AtomicBool,
    enviados: Arc<Mutex<Vec<(i64, String)>>>,
    abertos: Arc<Mutex<Vec<String>>>,
}

impl DespachanteMock {
    fn novo() -> Self {
        Self {
            seq: AtomicUsize::new(1),
            limite_ativo: AtomicBool::new(false),
            enviados: Arc::new(Mutex::new(Vec::new())),
            abertos: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl DespachanteConversas for DespachanteMock {
    fn disponivel(&self) -> bool {
        true
    }

    fn abrir_conversa<'a>(&'a self, pedido: PedidoAbrirConversa) -> FutAbrir<'a> {
        let travado = self.limite_ativo.load(Ordering::SeqCst);
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let abertos = Arc::clone(&self.abertos);
        Box::pin(async move {
            if travado {
                return Err(Recusa::nova(
                    429,
                    "Já existem 6 conversas abertas por agente trabalhando agora.",
                ));
            }
            if let Ok(mut g) = abertos.lock() {
                g.push(pedido.pedido.clone());
            }
            Ok(ConversaAberta {
                agente: if pedido.agente.is_empty() {
                    "claude".to_owned()
                } else {
                    pedido.agente
                },
                sessao: format!("sess-{n}"),
                titulo: pedido.titulo,
                cwd: pedido.cwd,
                modelo: pedido.modelo,
            })
        })
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEnviarConversa) -> FutEnviar<'a> {
        let enviados = Arc::clone(&self.enviados);
        Box::pin(async move {
            if let Ok(mut g) = enviados.lock() {
                g.push((pedido.conversa_id, pedido.texto));
            }
            Ok("agora".to_owned())
        })
    }
}

#[test]
fn oraculos_ts_benchmarks_84_de_84() -> Res {
    let casos = ler_casos("benchmarks.cases.jsonl")?;
    assert_eq!(
        casos.len(),
        84,
        "esperados 84 casos em benchmarks.cases.jsonl"
    );

    let mut mapa_padrao: HashMap<String, Vec<EntradaRanking>> = HashMap::new();
    for &esp in ESPECIALIDADES {
        mapa_padrao.insert(esp.to_owned(), benchmark_padrao(esp).1);
    }

    for (idx, c) in casos.iter().enumerate() {
        let f = c["fn"].as_str().ok_or("fn")?;
        match f {
            "nivel_esforco" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_u64().ok_or("saida")? as u8;
                assert_eq!(nivel_esforco(Some(ent)), esp, "caso #{idx} nivel_esforco");
            }
            "normalizar_id_modelo" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    normalizar_id_modelo(Some(ent)),
                    esp,
                    "caso #{idx} normalizar_id_modelo"
                );
            }
            "dividir_modelo" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let (h, m) = dividir_modelo(Some(ent));
                assert_eq!(
                    h,
                    c["saida"]["harness"].as_str().ok_or("h")?,
                    "caso #{idx} h"
                );
                assert_eq!(
                    m,
                    c["saida"]["modelo"].as_str().ok_or("m")?,
                    "caso #{idx} m"
                );
            }
            "com_agente_conhecido" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                assert_eq!(
                    com_agente_conhecido(ent),
                    esp,
                    "caso #{idx} com_agente_conhecido"
                );
            }
            "ler_opcoes_agentes" => {
                let cru = c["cru"].as_str().ok_or("cru")?;
                let obt = ler_opcoes_agentes(Some(cru));
                let esp: OpcoesAgentes = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obt, esp, "caso #{idx} ler_opcoes_agentes");
            }
            "ler_limitados" => {
                let cru = c["cru"].as_str().ok_or("cru")?;
                let agora = c["agoraMs"].as_i64().ok_or("agoraMs")?;
                let mut obt: Vec<String> = ler_limitados(Some(cru), agora).into_iter().collect();
                obt.sort();
                let esp: Vec<String> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obt, esp, "caso #{idx} ler_limitados");
            }
            "esforco_que_cabe" => {
                let op: OpcoesAgentes = serde_json::from_value(c["opcoes"].clone())?;
                let h = c["harness"].as_str().ok_or("harness")?;
                let e = c["esforco"].as_str().ok_or("esforco")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    esforco_que_cabe(&op, h, e),
                    esp,
                    "caso #{idx} esforco_que_cabe"
                );
            }
            "problema_na_escolha" => {
                let op: OpcoesAgentes = serde_json::from_value(c["opcoes"].clone())?;
                let h = c["harness"].as_str().ok_or("harness")?;
                let m = c["modelo"].as_str().ok_or("modelo")?;
                let e = c["esforco"].as_str().ok_or("esforco")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    problema_na_escolha(&op, h, m, e),
                    esp,
                    "caso #{idx} problema_na_escolha"
                );
            }
            "custo_e_eficiencia" => {
                let pi = c["precoIn"].as_f64();
                let po = c["precoOut"].as_f64();
                let sc = c["score"].as_f64().ok_or("score")?;
                let esp_c = c["custo"].as_f64().ok_or("custo")?;
                let esp_e = c["eficiencia"].as_f64().ok_or("eficiencia")?;
                assert_eq!(custo_blended(pi, po), esp_c, "caso #{idx} custo_blended");
                assert_eq!(
                    indice_eficiencia(sc, pi, po),
                    esp_e,
                    "caso #{idx} indice_eficiencia"
                );
            }
            "ordenar_ranking" => {
                let esp_nome = c["especialidade"].as_str().ok_or("esp")?;
                let perfil = PerfilBenchmark::parsear(c["perfil"].as_str().ok_or("perfil")?)
                    .ok_or("perfil inválido")?;
                let lista: Vec<EntradaRanking> = serde_json::from_value(c["lista"].clone())?;
                let obt = ordenar_ranking_por_perfil(&lista, perfil, esp_nome);
                let esp: Vec<EntradaRankingEnriquecida> =
                    serde_json::from_value(c["saida"].clone())?;
                assert_eq!(
                    obt, esp,
                    "caso #{idx} ordenar_ranking({esp_nome}, {perfil:?})"
                );
            }
            "familia_de" => {
                let h = c["harness"].as_str().ok_or("harness")?;
                let m = c["modelo"].as_str().ok_or("modelo")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(familia_de(h, m), esp, "caso #{idx} familia_de");
            }
            "resolver_modelo" => {
                let func: FuncionarioModeloRef = serde_json::from_value(c["func"].clone())?;
                let perfil =
                    PerfilBenchmark::parsear(c["opts"]["perfil"].as_str().unwrap_or("desempenho"))
                        .ok_or("perfil")?;
                let lim_set: Option<HashSet<String>> = c["opts"]["limitados"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                });
                let obt = resolver_modelo(
                    &func,
                    &mapa_padrao,
                    &OpcoesResolverModelo {
                        autor_harness: c["opts"]["autorHarness"].as_str(),
                        autor_modelo: c["opts"]["autorModelo"].as_str(),
                        limitados: lim_set.as_ref(),
                        perfil,
                        ..OpcoesResolverModelo::default()
                    },
                );
                let esp: ResolucaoModelo = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obt, esp, "caso #{idx} resolver_modelo");
            }
            "reserva_do_funcionario" => {
                let func: FuncionarioModeloRef = serde_json::from_value(c["func"].clone())?;
                let perfil = PerfilBenchmark::parsear(c["perfil"].as_str().ok_or("perfil")?)
                    .ok_or("perfil")?;
                let op: OpcoesAgentes = serde_json::from_value(c["opcoes"].clone())?;
                let atual = c["atual"].as_object().map(|o| {
                    (
                        o.get("harness").and_then(|v| v.as_str()).unwrap_or(""),
                        o.get("modelo").and_then(|v| v.as_str()).unwrap_or(""),
                    )
                });
                let autor = c["autor"].as_object().map(|o| {
                    (
                        o.get("harness").and_then(|v| v.as_str()).unwrap_or(""),
                        o.get("modelo").and_then(|v| v.as_str()).unwrap_or(""),
                    )
                });
                let obt = reserva_do_funcionario(&func, &mapa_padrao, perfil, &op, atual, autor, 5);
                let esp: Vec<ItemReserva> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obt, esp, "caso #{idx} reserva_do_funcionario");
            }
            "parsear_artificial_analysis" => {
                let (total, mapeados) = parsear_artificial_analysis(&c["payload"]);
                assert_eq!(total, c["totalLidos"].as_u64().ok_or("total")? as usize);
                let esp: Vec<EntradaRanking> = serde_json::from_value(c["mapeados"].clone())?;
                assert_eq!(mapeados, esp, "caso #{idx} parsear_artificial_analysis");
            }
            outro => return Err(format!("fn inesperada: {outro}").into()),
        }
    }
    Ok(())
}

#[test]
fn oraculos_ts_empresa_helpers_15_de_15() -> Res {
    use nucleo_equipe::memorias::montar_consulta_fts_memoria;

    let casos = ler_casos("empresa.cases.jsonl")?;
    assert_eq!(casos.len(), 15);
    for (idx, c) in casos.iter().enumerate() {
        match c["fn"].as_str().ok_or("fn")? {
            "montar_consulta_fts_memoria" => {
                let q = c["q"].as_str().ok_or("q")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    montar_consulta_fts_memoria(q),
                    esp,
                    "caso #{idx} montar_consulta_fts_memoria"
                );
            }
            "extrair_entrega_citada" => {
                let txt = c["texto"].as_str().ok_or("texto")?;
                let esp = c["saida"].as_i64();
                assert_eq!(
                    extrair_entrega_citada(txt),
                    esp,
                    "caso #{idx} extrair_entrega_citada"
                );
            }
            "eh_erro_limite_filhas" => {
                let msg = c["msg"].as_str().ok_or("msg")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                assert_eq!(
                    eh_erro_limite_filhas(msg),
                    esp,
                    "caso #{idx} eh_erro_limite_filhas"
                );
            }
            outro => return Err(format!("fn inesperada: {outro}").into()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn empresa_crud_sem_seed_edicao_parcial_benchmarks_e_migracao_neon() -> Res {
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
    let p = pessoa("admin@exemplo.com", "Admin Teste", "tela");
    let t0 = 1_800_000_000_000i64;
    let opcoes_vazio = OpcoesAgentes::new();

    // 1. Nasce sem seed privado hardcoded
    let est0 = svc
        .estado_empresa(&p.email, &opcoes_vazio, false, t0)
        .await?;
    assert!(est0.startups.is_empty());
    assert!(est0.setores.is_empty());
    assert!(est0.funcionarios.is_empty());
    assert_eq!(est0.benchmarks.len(), ESPECIALIDADES.len());

    // 2. Cria startup + setor + edição parcial de setor preserva icone/startupId/ativo
    let st = svc
        .salvar_startup(
            &p,
            &EntradaStartup {
                slug: "produto-alfa".into(),
                nome: "Produto Alfa".into(),
                area_trabalho: "trabalho".into(),
                subida_auto: "sem-migracao".into(),
                repos: vec!["org/alfa".into()],
                ..EntradaStartup::default()
            },
            t0 + 100,
        )
        .await?;
    let set = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                startup_id: Some(Some(st.id)),
                slug: Some("engenharia".into()),
                nome: Some("Engenharia".into()),
                icone: Some("cpu".into()),
                ativo: Some(true),
                ..EntradaSetor::default()
            },
            t0 + 200,
        )
        .await?;
    let set_edit = svc
        .salvar_setor(
            &p,
            &EntradaSetor {
                id: Some(set.id),
                nome: Some("Engenharia Core".into()),
                ..EntradaSetor::default()
            },
            t0 + 300,
        )
        .await?;
    assert_eq!(set_edit.nome, "Engenharia Core");
    assert_eq!(set_edit.icone, "cpu");
    assert_eq!(set_edit.startup_id, Some(st.id));
    assert!(set_edit.ativo);

    // 3. Funcionário + edição parcial preserva conta/fallback/skills/revisor/nivel_aprovacao
    let rev = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("revisor-a".into()),
                nome: Some("Revisor A".into()),
                papel: Some("revisor".into()),
                especialidade: Some("revisao_cross".into()),
                ..EntradaFuncionario::default()
            },
            &opcoes_vazio,
            t0 + 400,
        )
        .await?;
    let dev = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                slug: Some("dev-backend".into()),
                nome: Some("Dev Backend".into()),
                startup_id: Some(Some(st.id)),
                setor_id: Some(Some(set.id)),
                especialidade: Some("backend_sql".into()),
                conta: Some("conta-1".into()),
                fallback_harness: Some("antigravity".into()),
                fallback_modelo: Some("gemini-4-neon".into()),
                revisor_id: Some(Some(rev.id)),
                nivel_aprovacao: Some("sempre".into()),
                skills: Some(vec!["deploy".into(), "sql".into()]),
                escopo_escrita: Some(vec!["crates/api/**".into()]),
                ..EntradaFuncionario::default()
            },
            &opcoes_vazio,
            t0 + 500,
        )
        .await?;
    let dev_edit = svc
        .salvar_funcionario(
            &p,
            &EntradaFuncionario {
                id: Some(dev.id),
                nome: Some("Dev Backend Senior".into()),
                ..EntradaFuncionario::default()
            },
            &opcoes_vazio,
            t0 + 600,
        )
        .await?;
    assert_eq!(dev_edit.nome, "Dev Backend Senior");
    assert_eq!(dev_edit.conta, "conta-1");
    assert_eq!(dev_edit.fallback_modelo, "gemini-4-neon");
    assert_eq!(dev_edit.revisor_id, Some(rev.id));
    assert_eq!(dev_edit.nivel_aprovacao, "sempre");
    assert_eq!(dev_edit.skills, vec!["deploy", "sql"]);

    // 4. Fixar modelo no funcionário conferindo conta + voltar pra benchmark
    let op_conta = ler_opcoes_agentes(Some(
        r#"{"agentes":{"claude":{"modelos":[{"valor":"opus","nome":"Opus"}],"esforcos":[{"valor":"high","nome":"High"}]}}}"#,
    ));
    let err_mod = svc
        .definir_modelo_funcionario(
            &p,
            dev.id,
            &EntradaModeloFuncionario {
                modo_modelo: "fixo".into(),
                harness: Some("claude".into()),
                modelo: Some("inexistente".into()),
                esforco: Some("high".into()),
            },
            &op_conta,
            t0 + 700,
        )
        .await
        .err()
        .ok_or("modelo fora da conta deveria falhar")?;
    assert_eq!(err_mod.status, 400);

    let fixado = svc
        .definir_modelo_funcionario(
            &p,
            dev.id,
            &EntradaModeloFuncionario {
                modo_modelo: "fixo".into(),
                harness: Some("claude".into()),
                modelo: Some("opus".into()),
                esforco: Some("high".into()),
            },
            &op_conta,
            t0 + 800,
        )
        .await?;
    assert_eq!(fixado.modo_modelo, "fixo");

    // 5. Benchmark manual: promover modelo em #1 nos dois perfis, depois restaurar
    svc.definir_benchmark_manual(
        &p,
        "backend_sql",
        &EntradaBenchmarkManual {
            harness: Some("claude".into()),
            modelo: Some("opus".into()),
            esforco: Some("high".into()),
            promover: true,
            ..EntradaBenchmarkManual::default()
        },
        &op_conta,
        t0 + 900,
    )
    .await?;
    let est_fix = svc
        .estado_empresa(&p.email, &op_conta, false, t0 + 950)
        .await?;
    let b_sql = est_fix
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "backend_sql")
        .ok_or("backend_sql")?;
    assert_eq!(b_sql.modelo, "opus");

    // Restaurar volta pro padrão (fable #1 em desempenho)
    svc.definir_benchmark_manual(
        &p,
        "backend_sql",
        &EntradaBenchmarkManual {
            restaurar: true,
            ..EntradaBenchmarkManual::default()
        },
        &op_conta,
        t0 + 1000,
    )
    .await?;

    // 6. Sincronizar benchmarks:
    //    6a) Com troca automática desligada, gera proposta >= +3 pts e promove em 1 clique
    let cfg_manual = svc
        .configurar_empresa(
            &p,
            &EntradaConfigEmpresa {
                troca_automatica_benchmark: Some(false),
                ..EntradaConfigEmpresa::default()
            },
            t0 + 1050,
        )
        .await?;
    assert!(!cfg_manual.troca_automatica_benchmark);

    let novo_lider = EntradaRanking {
        harness: "antigravity".into(),
        modelo: "gemini-4-neon".into(),
        esforco: "xhigh".into(),
        esforco_economico: Some("high".into()),
        nome: "Gemini 4 Neon".into(),
        score: 72.0,
        elo: None,
        preco_in: Some(3.0),
        preco_out: Some(15.0),
        motivo: "AA 72.0".into(),
        fixado: None,
    };
    let sync = svc
        .sincronizar_benchmarks(&p, 10, &[novo_lider], t0 + 1100)
        .await?;
    assert!(sync.propostas >= 2);
    assert_eq!(sync.aplicadas, 0);
    let promovido = svc
        .resolver_proposta_benchmark(&p, "backend_sql", true, t0 + 1200)
        .await?
        .ok_or("novo líder esperado")?;
    assert_eq!(promovido.modelo, "gemini-4-neon");

    //    6b) Religar troca automática reconcilia propostas pendentes (arquitetura) e promove sozinho
    let cfg_auto = svc
        .configurar_empresa(
            &p,
            &EntradaConfigEmpresa {
                troca_automatica_benchmark: Some(true),
                ..EntradaConfigEmpresa::default()
            },
            t0 + 1250,
        )
        .await?;
    assert!(cfg_auto.troca_automatica_benchmark);
    let est_pos_auto = svc
        .estado_empresa(&p.email, &op_conta, false, t0 + 1260)
        .await?;
    assert_eq!(est_pos_auto.propostas_pendentes, 0);
    let b_arq = est_pos_auto
        .benchmarks
        .iter()
        .find(|b| b.especialidade == "arquitetura")
        .ok_or("arquitetura")?;
    assert_eq!(b_arq.modelo, "gemini-4-neon");

    // 7. Migração única gemini-4-carbon -> gemini-4-neon
    sqlx::query("UPDATE funcionarios SET modelo = 'gemini-4-carbon' WHERE id = ?")
        .bind(dev.id)
        .execute(&conj.nucleo.pool)
        .await?;
    let mig1 = garantir_migracao_gemini_neon(&conj.nucleo.pool, t0 + 1300).await?;
    assert!(mig1.mudou);
    assert_eq!(mig1.funcionarios, 1);
    let mig2 = garantir_migracao_gemini_neon(&conj.nucleo.pool, t0 + 1400).await?;
    assert!(!mig2.mudou, "migração deve ser idempotente");

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn memorias_fts5_busca_disputa_resolucao_e_reconstrucao_busca() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let eventos = Arc::new(ServicoEventos::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    ));
    let sinos: Arc<Mutex<Vec<AvisoSinoMemoria>>> = Arc::new(Mutex::new(Vec::new()));
    let sinos_c = Arc::clone(&sinos);
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        Some(eventos),
        None,
        Some(Arc::new(move |av| {
            if let Ok(mut g) = sinos_c.lock() {
                g.push(av);
            }
        })),
        tmp.path().to_path_buf(),
    );
    let p_tela = pessoa("admin@exemplo.com", "Admin", "tela");
    let p_chat = pessoa("admin@exemplo.com", "Admin", "chat");
    let t0 = 1_800_000_000_000i64;

    // 1. Regra verificada salva pela tela sincroniza memorias_fts em busca.db
    let m1 = svc
        .salvar_memoria(
            &p_tela,
            &EntradaSalvarMemoria {
                escopo: "global".into(),
                escopo_id: String::new(),
                tipo: "regra".into(),
                titulo: "Política de Migração SQLite".into(),
                conteudo: "Sempre gerar snapshot VACUUM INTO antes de aplicar migração.".into(),
                confianca: Some("verificada".into()),
                quote_humano: "sempre snapshot antes".into(),
            },
            None,
            t0,
        )
        .await?;
    assert_eq!(m1.estado, "ativa");

    // Busca sem acento via FTS5 em busca.db
    let achados = svc
        .buscar_memorias(&FiltroBuscaMemoria {
            consulta: "Migracao VACUUM".into(),
            limite: 10,
            ..FiltroBuscaMemoria::default()
        })
        .await?;
    assert_eq!(achados.len(), 1);
    assert_eq!(achados[0].id, m1.id);

    // 2. Agente tenta salvar outra regra no mesmo tema -> abre disputa + sino + evento
    let m2 = svc
        .salvar_memoria(
            &p_chat,
            &EntradaSalvarMemoria {
                escopo: "global".into(),
                escopo_id: String::new(),
                tipo: "regra".into(),
                titulo: "Migração SQLite sem snapshot".into(),
                conteudo: "Pular snapshot VACUUM INTO na migração rápida.".into(),
                confianca: Some("verificada".into()), // deve rebaixar para aprendida!
                quote_humano: String::new(),
            },
            Some(99),
            t0 + 100,
        )
        .await?;
    assert_eq!(m2.estado, "em_disputa");
    assert_eq!(m2.conflita_com, Some(m1.id));
    assert_eq!(sinos.lock().map_err(|_| "lock")?.len(), 1);

    let aberta = svc.abrir_memoria(m2.id).await?;
    assert_eq!(aberta.confianca, "aprendida");
    assert_eq!(aberta.usos, 1);

    // Estado com sem_memorias=true ainda traz disputas com backfill de `antiga`
    let est = svc
        .estado_empresa(&p_tela.email, &OpcoesAgentes::new(), true, t0 + 200)
        .await?;
    assert!(est.memorias.is_empty());
    assert_eq!(est.disputas.len(), 1);
    assert_eq!(est.disputas[0].antiga.as_ref().map(|a| a.id), Some(m1.id));

    // DeepSeek 1214 #15: no modo normal, com mais de 120 memórias ativas mais novas que a antiga,
    // ela sai do SELECT e a disputa ainda tem de trazer `antiga`. A ordem é fixada à mão: antiga,
    // depois as 120 de recheio, depois a nova em disputa.
    sqlx::query("UPDATE memorias SET atualizado_em = CASE id WHEN ?1 THEN ?2 ELSE ?3 END WHERE id IN (?1, ?4)")
        .bind(m1.id)
        .bind(t0 - 1)
        .bind(t0 + 1_000)
        .bind(m2.id)
        .execute(&conj.nucleo.pool)
        .await?;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 120) \
         INSERT INTO memorias (escopo, escopo_id, tipo, titulo, conteudo, confianca, estado, \
                               criado_em, atualizado_em, area_id) \
         SELECT 'global', '', 'fato', 'Recheio ' || i, 'x', 'aprendida', 'ativa', ?1, ?1, \
                (SELECT area_id FROM memorias WHERE id = ?2) \
           FROM n",
    )
    .bind(t0 + 500)
    .bind(m1.id)
    .execute(&conj.nucleo.pool)
    .await?;
    let est = svc
        .estado_empresa(&p_tela.email, &OpcoesAgentes::new(), false, t0 + 200)
        .await?;
    assert!(
        !est.memorias.iter().any(|m| m.id == m1.id),
        "a antiga ainda cabe nas 120"
    );
    let disputa = est
        .disputas
        .iter()
        .find(|d| d.memoria.id == m2.id)
        .ok_or("a disputa sumiu do estado")?;
    assert_eq!(disputa.antiga.as_ref().map(|a| a.id), Some(m1.id));
    sqlx::query("DELETE FROM memorias WHERE titulo LIKE 'Recheio %'")
        .execute(&conj.nucleo.pool)
        .await?;

    // 3. Resolver disputa aceitando a nova substitui a antiga e atualiza FTS5
    svc.resolver_disputa_memoria(&p_tela, m2.id, "aceitar_nova", t0 + 300)
        .await?;
    let pos = svc
        .buscar_memorias(&FiltroBuscaMemoria {
            consulta: "VACUUM".into(),
            limite: 10,
            ..FiltroBuscaMemoria::default()
        })
        .await?;
    assert_eq!(pos.len(), 1);
    assert_eq!(pos[0].id, m2.id);
    assert_eq!(pos[0].confianca, "verificada");

    // Reconstrução completa de busca.db mantém paridade
    let rec = reconstruir_busca(&conj.nucleo.pool, &conj.busca.pool).await?;
    assert!(rec.memorias >= 1);
    let pos_rec = svc
        .buscar_memorias(&FiltroBuscaMemoria {
            consulta: "Migracao".into(),
            limite: 10,
            ..FiltroBuscaMemoria::default()
        })
        .await?;
    assert_eq!(pos_rec.len(), 1);
    assert_eq!(pos_rec[0].id, m2.id);

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn escopo_colisoes_redacao_ancestrais_trocas_fios_e_fila_fifo() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let mock = Arc::new(DespachanteMock::novo());
    let svc = ServicoEquipe::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        Some(mock.clone()),
        None,
        tmp.path().to_path_buf(),
    );
    let t0 = 1_800_000_000_000i64;
    let p1 = pessoa("ana@exemplo.com", "Ana Silva", "tela");
    let p2 = pessoa("bruno@exemplo.com", "Bruno Costa", "tela");

    svc.registrar_pessoa(
        &EntradaPessoa {
            email: p1.email.clone(),
            nome: p1.nome.clone(),
            usuario: Some("ana".into()),
            area_trabalho: "trabalho".into(),
        },
        t0,
    )
    .await?;
    svc.registrar_pessoa(
        &EntradaPessoa {
            email: p2.email.clone(),
            nome: p2.nome.clone(),
            usuario: Some("bruno".into()),
            area_trabalho: "trabalho".into(),
        },
        t0,
    )
    .await?;

    let f_dev = svc
        .salvar_funcionario(
            &p1,
            &EntradaFuncionario {
                slug: Some("dev-api".into()),
                nome: Some("Dev API".into()),
                escopo_escrita: Some(vec!["src/api/**".into()]),
                ..EntradaFuncionario::default()
            },
            &OpcoesAgentes::new(),
            t0,
        )
        .await?;
    let f_rev = svc
        .salvar_funcionario(
            &p1,
            &EntradaFuncionario {
                slug: Some("rev-seg".into()),
                nome: Some("Revisor Seg".into()),
                papel: Some("revisor".into()),
                especialidade: Some("revisao_cross".into()),
                ..EntradaFuncionario::default()
            },
            &OpcoesAgentes::new(),
            t0,
        )
        .await?;

    // Cria conversas: c_ana (mãe), c_bruno (outra pessoa, mesma área, título confidencial)
    let c_ana_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?, 'claude', 's-ana', 'Tarefa Ana', 'trabalho', 'ativa', 'trabalhando', ?, ?) RETURNING id",
    )
    .bind(&p1.email)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;
    let c_bruno_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?, 'claude', 's-bruno', 'SEGREDO_TITULO_BRUNO', 'trabalho', 'ativa', 'trabalhando', ?, ?) RETURNING id",
    )
    .bind(&p2.email)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    // Bruno declara escopo em src/api/pagamentos.rs
    guardar_escopo(
        &conj.nucleo.pool,
        c_bruno_id,
        &Escopo {
            arquivos: vec!["src/api/pagamentos.rs".into()],
            recursos: Vec::new(),
        },
        "conversa",
        t0 + 10,
    )
    .await?;

    let conv_ana = ConversaResumo {
        id: c_ana_id,
        email: p1.email.clone(),
        agente: "claude".into(),
        sessao: Some("s-ana".into()),
        titulo: "Tarefa Ana".into(),
        area: "geral".into(),
        area_trabalho: "trabalho".into(),
        cwd: String::new(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(1000),
        funcionario_id: None,
        startup_id: None,
        mae_id: None,
        modelo_atual: "opus".into(),
        escopo: String::new(),
        ultima_atividade: Some(t0),
        criado_em: t0,
    };

    // 1. Ana declara escopo sobre src/api/** -> colide com Bruno, mas título dele é redigido!
    let r_esc = svc
        .escopo_pelo_chat(&p1, &conv_ana, &["src/api/**".into()], &[], false, t0 + 20)
        .await?;
    assert_eq!(r_esc.colisoes.len(), 1);
    assert_eq!(r_esc.colisoes[0].conversa, c_bruno_id);
    assert_eq!(
        r_esc.colisoes[0].titulo, "",
        "título de outra pessoa deve ser redigido"
    );
    assert_eq!(r_esc.colisoes[0].pessoa.as_deref(), Some("Bruno"));
    assert!(r_esc.donos.iter().any(|d| d.slug == "dev-api"));

    // 2. Repasse com colisão no modo padrão (enfileirar) vai pra fila sem head-of-line:
    //    um 2º repasse em arquivo disjunto abre imediatamente!
    let rep_bloq = svc
        .falar_pelo_chat(
            &p1,
            &conv_ana,
            &EntradaFalar {
                para: "@dev-api".into(),
                tipo: "repasse".into(),
                assunto: "Ajustar pagamentos".into(),
                mensagem: "Mexer em src/api/pagamentos.rs".into(),
                nova: false,
                arquivos: vec!["src/api/pagamentos.rs".into()],
                recursos: Vec::new(),
            },
            t0 + 30,
        )
        .await?;
    assert_eq!(rep_bloq.modo, "enfileirada");

    let rep_livre = svc
        .falar_pelo_chat(
            &p1,
            &conv_ana,
            &EntradaFalar {
                para: "@rev-seg".into(),
                tipo: "consulta".into(),
                assunto: "Revisar entrega #77".into(),
                mensagem: "Por favor olhe entrega #77".into(),
                nova: false,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 40,
        )
        .await?;
    assert_eq!(rep_livre.modo, "nova");
    let conv_rev_id = rep_livre.conversa.ok_or("conversa revisor")?;

    // 2ª mensagem para @rev-seg segue o fio (existente)
    let rep_fio = svc
        .falar_pelo_chat(
            &p1,
            &conv_ana,
            &EntradaFalar {
                para: "@rev-seg".into(),
                tipo: "consulta".into(),
                assunto: "Detalhe extra".into(),
                mensagem: "Mais um detalhe".into(),
                nova: false,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 50,
        )
        .await?;
    assert_eq!(rep_fio.modo, "existente");
    assert_eq!(rep_fio.conversa, Some(conv_rev_id));

    // Loop bloqueado: @rev-seg tentando voltar pra quem o chamou na cadeia -> 409
    let conv_rev = ConversaResumo {
        id: conv_rev_id,
        email: p1.email.clone(),
        agente: "antigravity".into(),
        sessao: rep_livre.sessao.clone(),
        titulo: "Rev".into(),
        area: String::new(),
        area_trabalho: "trabalho".into(),
        cwd: String::new(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(100),
        funcionario_id: Some(f_rev.id),
        startup_id: None,
        mae_id: None,
        modelo_atual: "gemini-4-neon".into(),
        escopo: String::new(),
        ultima_atividade: Some(t0 + 50),
        criado_em: t0 + 40,
    };
    let err_auto = svc
        .falar_pelo_chat(
            &p1,
            &conv_rev,
            &EntradaFalar {
                para: "@rev-seg".into(),
                tipo: "consulta".into(),
                assunto: "Auto".into(),
                mensagem: "oi".into(),
                nova: false,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 60,
        )
        .await
        .err()
        .ok_or("auto-envio deveria falhar")?;
    assert_eq!(err_auto.status, 400);

    // 3. Bruno solta escopo -> drenar_fila_trocas despacha rep_bloq!
    assert!(!soltar_escopo_da_tarefa(&conj.nucleo.pool, c_bruno_id, t0 + 50, t0 + 70).await?);
    assert!(soltar_escopo_da_tarefa(&conj.nucleo.pool, c_bruno_id, t0 + 10, t0 + 70).await?);
    let desp = svc.drenar_fila_trocas(t0 + 80).await?;
    assert_eq!(desp, 1);

    // 4. Subchat enfileirado por limite de filhas expira após 2 h
    mock.limite_ativo.store(true, Ordering::SeqCst);
    let sub_fila = svc
        .abrir_subchat(
            &p1,
            &conv_ana,
            &EntradaAbrirSubchat {
                pedido: "Investigar consulta lenta no banco principal".into(),
                titulo: "Subchat limite".into(),
                para: Some("@dev-api".into()),
                agente: None,
                modelo: None,
                esforco: None,
                pasta: None,
                retorno: true,
                nova: true,
                arquivos: Vec::new(),
                recursos: Vec::new(),
            },
            t0 + 100,
        )
        .await?;
    assert_eq!(sub_fila.modo, "enfileirada");
    mock.limite_ativo.store(false, Ordering::SeqCst);
    let desp_exp = svc
        .drenar_fila_trocas(t0 + 100 + FILA_TROCAS_TIMEOUT_MS + 1000)
        .await?;
    assert_eq!(desp_exp, 0);
    let estado_exp: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(sub_fila.subchat)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert_eq!(estado_exp, "erro");

    // 5. mandar_pelo_chat com "mae" e final_resposta=true fecha troca aberta
    let r_mandar = svc
        .mandar_pelo_chat(
            &p1,
            &conv_rev,
            &EntradaMandar {
                conversa: None,
                para: Some("mae".into()),
                mensagem: "Revisão concluída com sucesso.".into(),
                assunto: "Retorno".into(),
                espera_resposta: false,
                final_resposta: true,
            },
            t0 + 200,
        )
        .await?;
    assert_eq!(r_mandar.conversa, c_ana_id);
    assert!(r_mandar.fechou_aberta);

    // 6. Troca de modelo preserva sessoes_antes (máx. 8)
    let r_tm = registrar_troca_de_modelo(
        &conj.nucleo.pool,
        &EventoTrocaModelo {
            agente: "antigravity".into(),
            sessao: "s-ana-v2".into(),
            antes_agente: Some("claude".into()),
            antes_sessao: Some("s-ana".into()),
            para_modelo: Some("gemini-4-neon".into()),
            cwd: None,
            titulo: None,
        },
        t0 + 300,
    )
    .await?;
    assert_eq!(r_tm.conversa, Some(c_ana_id));
    let antes_raw: String = sqlx::query_scalar("SELECT sessoes_antes FROM conversas WHERE id = ?")
        .bind(c_ana_id)
        .fetch_one(&conj.nucleo.pool)
        .await?;
    assert!(antes_raw.contains("s-ana"));

    // 7. Config empresa (colisao_escopo = avisar)
    let cfg = svc
        .configurar_empresa(
            &p1,
            &EntradaConfigEmpresa {
                colisao_escopo: Some(ModoColisao::Avisar),
                onboarding_concluido: Some(true),
                ..EntradaConfigEmpresa::default()
            },
            t0 + 400,
        )
        .await?;
    assert_eq!(cfg.colisao_escopo, ModoColisao::Avisar);
    assert!(cfg.onboarding_concluido);
    let _ = f_dev;

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn migracao_revisao_cross_sem_grok_idempotente_e_preserva_outras() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let t0 = 1_800_000_000_000i64;

    // 1. Banco vazio: não muda nada e não marca empresa_config
    let vazio = garantir_migracao_revisao_sem_grok(&conj.nucleo.pool, t0).await?;
    assert!(!vazio.mudou);
    assert_eq!(vazio.benchmarks, 0);

    // 2. Insere banco legado com revisao_cross contendo grok/grok-4.7 + customização + proposta de grok,
    //    além de pesquisa e sem_censura que devem preservar grok/grok-4.7
    let rev_legado = serde_json::json!([
        {"harness":"claude","modelo":"fable","esforco":"max","esforcoEconomico":"high","nome":"Claude Fable 5.2","score":65.0,"precoIn":8.0,"precoOut":40.0,"motivo":"Fable"},
        {"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"high","nome":"Claude Opus 5.5","score":59.0,"precoIn":4.0,"precoOut":20.0,"motivo":"Opus"},
        {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"high","nome":"Gemini 4 Neon","score":61.6,"precoIn":3.0,"precoOut":15.0,"fixado":true,"motivo":"Neon fixado"},
        {"harness":"grok","modelo":"grok-4.7","esforco":"high","esforcoEconomico":"medium","nome":"Grok 4.7","score":35.0,"precoIn":2.0,"precoOut":6.0,"motivo":"Grok"}
    ])
    .to_string();
    let prop_grok = serde_json::json!({
        "especialidade": "revisao_cross",
        "atual": {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","nome":"Gemini 4 Neon","score":61.6,"motivo":"Neon"},
        "sugerido": {"harness":"grok","modelo":"grok-4.7","esforco":"high","nome":"Grok 4.7","score":35.0,"motivo":"AA"},
        "fonte": "artificial_analysis_v2",
        "motivo": "Teste",
        "em": t0
    })
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES ('revisao_cross', 'artificial_analysis_v2', ?, ?, ?)",
    )
    .bind(&rev_legado)
    .bind(&prop_grok)
    .bind(t0)
    .execute(&conj.nucleo.pool)
    .await?;
    for esp in ["pesquisa", "sem_censura"] {
        let (fonte, rk) = benchmark_padrao(esp);
        sqlx::query(
            "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES (?, ?, ?, '', ?)",
        )
        .bind(esp)
        .bind(fonte)
        .bind(serde_json::to_string(&rk)?)
        .bind(t0)
        .execute(&conj.nucleo.pool)
        .await?;
    }

    // listar_benchmarks -> garantir_benchmarks dispara a migração automaticamente
    let linhas = listar_benchmarks(&conj.nucleo.pool, t0 + 100).await?;
    let rev = linhas
        .iter()
        .find(|b| b.especialidade == "revisao_cross")
        .ok_or("revisao_cross")?;
    assert!(
        !rev.ranking
            .iter()
            .any(|x| x.harness == "grok" && x.modelo == "grok-4.7")
    );
    let pares: Vec<(&str, &str)> = rev
        .ranking
        .iter()
        .map(|x| (x.harness.as_str(), x.modelo.as_str()))
        .collect();
    assert_eq!(
        pares,
        vec![
            ("claude", "fable"),
            ("claude", "opus"),
            ("antigravity", "gemini-4-neon"),
        ]
    );
    assert_eq!(
        rev.ranking
            .iter()
            .find(|x| x.modelo == "gemini-4-neon")
            .and_then(|x| x.fixado),
        Some(true)
    );
    assert!(rev.proposta.is_none());

    // pesquisa e sem_censura preservam grok/grok-4.7
    for esp in ["pesquisa", "sem_censura"] {
        let l = linhas
            .iter()
            .find(|b| b.especialidade == esp)
            .ok_or("especialidade ausente")?;
        assert!(
            l.ranking
                .iter()
                .any(|x| x.harness == "grok" && x.modelo == "grok-4.7"),
            "{esp} deve manter grok/grok-4.7"
        );
    }

    // 3. Idempotência: 2ª chamada é no-op e respeita reintrodução manual posterior
    let mig2 = garantir_migracao_revisao_sem_grok(&conj.nucleo.pool, t0 + 200).await?;
    assert!(!mig2.mudou);
    assert_eq!(mig2.benchmarks, 0);
    sqlx::query("UPDATE benchmarks SET ranking = ? WHERE especialidade = 'revisao_cross'")
        .bind(&rev_legado)
        .execute(&conj.nucleo.pool)
        .await?;
    let mig3 = garantir_migracao_revisao_sem_grok(&conj.nucleo.pool, t0 + 300).await?;
    assert!(!mig3.mudou);
    let linhas_pos = listar_benchmarks(&conj.nucleo.pool, t0 + 400).await?;
    let rev_pos = linhas_pos
        .iter()
        .find(|b| b.especialidade == "revisao_cross")
        .ok_or("revisao_cross")?;
    assert!(
        rev_pos
            .ranking
            .iter()
            .any(|x| x.harness == "grok" && x.modelo == "grok-4.7"),
        "reintrodução manual posterior não deve ser revertida"
    );

    // 4. Se revisao_cross só tinha grok/grok-4.7, restaura padrão em vez de ficar vazio
    let tmp2 = tempfile::tempdir()?;
    let conj2 = abrir_conjunto_bancos(&tmp2.path().join("bancos")).await?;
    let so_grok = serde_json::json!([
        {"harness":"grok","modelo":"grok-4.7","esforco":"high","nome":"Grok 4.7","score":35.2,"motivo":"Único"}
    ])
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES ('revisao_cross', 'manual', ?, '', ?)",
    )
    .bind(&so_grok)
    .bind(t0)
    .execute(&conj2.nucleo.pool)
    .await?;
    let mig_so = garantir_migracao_revisao_sem_grok(&conj2.nucleo.pool, t0 + 100).await?;
    assert!(mig_so.mudou);
    assert_eq!(mig_so.benchmarks, 1);
    let rev_so = listar_benchmarks(&conj2.nucleo.pool, t0 + 200)
        .await?
        .into_iter()
        .find(|b| b.especialidade == "revisao_cross")
        .ok_or("revisao_cross")?;
    let pares_so: Vec<(&str, &str)> = rev_so
        .ranking
        .iter()
        .map(|x| (x.harness.as_str(), x.modelo.as_str()))
        .collect();
    assert_eq!(
        pares_so,
        vec![
            ("antigravity", "gemini-4-neon"),
            ("claude", "opus"),
            ("claude", "fable"),
        ]
    );

    conj2.fechar().await;
    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn migracao_revisao_sem_grok_concorrencia_wal_proposta_e_json_ts() -> Res {
    let t0 = 1_800_000_000_000i64;

    // 1. Achado #2 (concorrência WAL): 16 chamadas paralelas simultâneas não podem falhar com
    //    SQLITE_BUSY_SNAPSHOT (517) e exatamente 1 deve reportar mudou=true.
    let tmp_conc = tempfile::tempdir()?;
    let conj_conc = abrir_conjunto_bancos(&tmp_conc.path().join("bancos")).await?;
    let rev_legado = serde_json::json!([
        {"harness":"claude","modelo":"fable","esforco":"max","esforcoEconomico":"high","nome":"Claude Fable 5.2","score":65.0,"precoIn":8.0,"precoOut":40.0,"motivo":"Fable"},
        {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"high","nome":"Gemini 4 Neon","score":61.6,"precoIn":3.0,"precoOut":15.0,"motivo":"Neon"},
        {"harness":"grok","modelo":"grok-4.7","esforco":"high","esforcoEconomico":"medium","nome":"Grok 4.7","score":35.2,"precoIn":2.0,"precoOut":6.0,"motivo":"Grok"}
    ])
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES ('revisao_cross', 'artificial_analysis_v2', ?, '', ?)",
    )
    .bind(&rev_legado)
    .bind(t0)
    .execute(&conj_conc.nucleo.pool)
    .await?;

    let mut handles = Vec::with_capacity(16);
    for i in 0..16i64 {
        let pool = conj_conc.nucleo.pool.clone();
        handles.push(tokio::spawn(async move {
            garantir_migracao_revisao_sem_grok(&pool, t0 + 100 + i).await
        }));
    }
    let mut mudaram = 0usize;
    for h in handles {
        let r = h.await??;
        if r.mudou {
            assert_eq!(r.benchmarks, 1);
            mudaram += 1;
        } else {
            assert_eq!(r.benchmarks, 0);
        }
    }
    assert_eq!(mudaram, 1, "exatamente 1 chamada concorrente deve migrar");
    conj_conc.fechar().await;

    // 2. Achado #3 (bypass em resolver_proposta_benchmark): proposta legada de grok/grok-4.7
    //    deve ser limpa antes de aceitar, retornando 404 em vez de promover grok/grok-4.7.
    let tmp_prop = tempfile::tempdir()?;
    let conj_prop = abrir_conjunto_bancos(&tmp_prop.path().join("bancos")).await?;
    let prop_grok = serde_json::json!({
        "especialidade": "revisao_cross",
        "atual": {"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","nome":"Gemini 4 Neon","score":61.6,"motivo":"Neon"},
        "sugerido": {"harness":"grok","modelo":"grok-4.7","esforco":"high","nome":"Grok 4.7","score":35.0,"motivo":"AA"},
        "fonte": "artificial_analysis_v2",
        "motivo": "Teste",
        "em": t0
    })
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES ('revisao_cross', 'artificial_analysis_v2', ?, ?, ?)",
    )
    .bind(&rev_legado)
    .bind(&prop_grok)
    .bind(t0)
    .execute(&conj_prop.nucleo.pool)
    .await?;
    let err_prop =
        resolver_proposta_benchmark(&conj_prop.nucleo.pool, "revisao_cross", true, t0 + 50)
            .await
            .err()
            .ok_or("proposta legada de grok deveria ser rejeitada com 404")?;
    assert_eq!(err_prop.status, 404);
    conj_prop.fechar().await;

    // 3. Achado #4 (JSON inteiro vindo do TS sem casa decimal): não pode gerar UPDATE cosmético
    //    nem retornar mudou=true quando revisao_cross já não tem grok/grok-4.7 nem proposta de grok.
    let tmp_ts = tempfile::tempdir()?;
    let conj_ts = abrir_conjunto_bancos(&tmp_ts.path().join("bancos")).await?;
    let json_ts_sem_grok = r#"[{"harness":"claude","modelo":"fable","esforco":"max","esforcoEconomico":"high","nome":"Claude Fable 5.2","score":65,"precoIn":8,"precoOut":40,"motivo":"Fable"},{"harness":"claude","modelo":"opus","esforco":"max","esforcoEconomico":"high","nome":"Claude Opus 5.5","score":59,"precoIn":4,"precoOut":20,"motivo":"Opus"},{"harness":"antigravity","modelo":"gemini-4-neon","esforco":"xhigh","esforcoEconomico":"high","nome":"Gemini 4 Neon","score":61.6,"precoIn":3,"precoOut":15,"motivo":"Neon"}]"#;
    let t_orig = 1_700_000_012_345i64;
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) VALUES ('revisao_cross', 'artificial_analysis_v2', ?, '', ?)",
    )
    .bind(json_ts_sem_grok)
    .bind(t_orig)
    .execute(&conj_ts.nucleo.pool)
    .await?;
    let res_ts = garantir_migracao_revisao_sem_grok(&conj_ts.nucleo.pool, t0 + 500).await?;
    assert!(
        !res_ts.mudou,
        "JSON sem grok vindo do TS não deve reportar mudou=true"
    );
    assert_eq!(res_ts.benchmarks, 0);
    let (ranking_apos, atualizado_apos): (String, i64) = sqlx::query_as(
        "SELECT ranking, atualizado_em FROM benchmarks WHERE especialidade = 'revisao_cross'",
    )
    .fetch_one(&conj_ts.nucleo.pool)
    .await?;
    assert_eq!(
        atualizado_apos, t_orig,
        "não deve fazer UPDATE cosmético em atualizado_em"
    );
    assert_eq!(
        ranking_apos, json_ts_sem_grok,
        "não deve reescrever JSON intacto vindo do TS"
    );
    conj_ts.fechar().await;
    Ok(())
}
