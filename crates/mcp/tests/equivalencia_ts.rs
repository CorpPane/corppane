#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::topicos::TOPICO_DA_FERRAMENTA;
use nucleo_mcp::jev_orq::{
    ClienteJev, ConversaJev, DisjuntorJev, EntradaRotearJev, FuncionarioJev, FutJev,
    eh_erro_teto_dia_jev, julgar_aprendizado_jev, precisa_acordar_colega, rotear_com_jev,
};
use nucleo_mcp::mcp::{
    ColisaoEscopoMcp, ConfigMcp, ContextoChamadaMcp, DonoEscopoMcp, EscopoDitoMcp, FutMcp,
    PortaFerramentaMcp, ServicosMcp, ServidorMcp, aviso_do_escopo, catalogo_26_ferramentas,
};
use nucleo_mcp::pedido::{
    colega_do_motivo, eh_cortesia_condicional, espera_eh_colega, extrair_pedido,
    extrair_pendencia_aprovacao, rotulo_de, sem_marca,
};
use nucleo_mcp::prompt::{
    EntradaMontarPedido, esquema_decisao, extrair_marcas, ler_decisao, modelo_ok, montar_pedido,
};
use nucleo_navegadores::chrome::{ConfigChrome, HostChromeNulo, ServicoChrome};
use serde_json::{Value, json};
use tempfile::TempDir;

// ── 1. Replay integral dos 95 oráculos TS (oraculos/mcp.cases.jsonl) ───────────────────────

#[tokio::test]
async fn replay_95_oraculos_ts_mcp_prompt_pedido_jev_e_r06() {
    let raiz = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let caminho = raiz.join("oraculos/mcp.cases.jsonl");
    let conteudo = fs::read_to_string(&caminho).expect("ler oraculos/mcp.cases.jsonl");
    let linhas: Vec<&str> = conteudo.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(linhas.len(), 95, "esperados 95 oráculos TS na Onda 8");

    struct MockAcordarSim;
    impl ClienteJev for MockAcordarSim {
        fn chamar<'a>(
            &'a self,
            _state: Value,
            _questions: Value,
            _rotina: &'a str,
        ) -> FutJev<'a, Result<Value, Recusa>> {
            Box::pin(async {
                Ok(json!({ "acordar": { "probabilities": { "sim": 0.9, "nao": 0.1 } } }))
            })
        }
    }

    for (idx, linha) in linhas.iter().enumerate() {
        let caso: Value = serde_json::from_str(linha)
            .unwrap_or_else(|e| panic!("JSON inválido na linha {}: {e}", idx + 1));
        let op = caso["op"].as_str().unwrap();
        match op {
            "prompt_modelo_ok" => {
                let got = modelo_ok(caso["entrada"].as_str().unwrap());
                assert_eq!(got, caso["out"].as_bool().unwrap(), "linha {}", idx + 1);
            }
            "prompt_marcas" => {
                let got = extrair_marcas(caso["entrada"].as_str().unwrap());
                let exp: Vec<u64> = caso["out"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap())
                    .collect();
                assert_eq!(got, exp, "linha {}", idx + 1);
            }
            "prompt_montar_pedido" => {
                let ent: EntradaMontarPedido =
                    serde_json::from_value(caso["entrada"].clone()).unwrap();
                let got = montar_pedido(&ent);
                let exp = caso["out"].as_str().unwrap();
                // Compara os blocos estruturais (JSON de objetos em BTreeMap pode diferir só na ordem de chaves)
                let blocos_got: Vec<&str> = got.split("\n\n").collect();
                let blocos_exp: Vec<&str> = exp.split("\n\n").collect();
                assert_eq!(blocos_got.len(), blocos_exp.len(), "linha {}", idx + 1);
                assert_eq!(blocos_got[0], blocos_exp[0], "Agora linha {}", idx + 1);
                assert_eq!(blocos_got[1], blocos_exp[1], "<areas> linha {}", idx + 1);
                for (bg, be) in blocos_got[2..].iter().zip(blocos_exp[2..].iter()) {
                    if bg.starts_with("<candidatas>\n") || bg.starts_with("<funcionarios>\n") {
                        let inner_g = bg.split_once('\n').unwrap().1.rsplit_once('\n').unwrap().0;
                        let inner_e = be.split_once('\n').unwrap().1.rsplit_once('\n').unwrap().0;
                        let vg: Value = serde_json::from_str(inner_g).unwrap();
                        let ve: Value = serde_json::from_str(inner_e).unwrap();
                        assert_eq!(vg, ve, "bloco JSON linha {}", idx + 1);
                    } else if bg.starts_with("<anexos>") {
                        let inner_g = bg
                            .trim_start_matches("<anexos>")
                            .trim_end_matches("</anexos>");
                        let inner_e = be
                            .trim_start_matches("<anexos>")
                            .trim_end_matches("</anexos>");
                        let vg: Value = serde_json::from_str(inner_g).unwrap();
                        let ve: Value = serde_json::from_str(inner_e).unwrap();
                        assert_eq!(vg, ve, "<anexos> linha {}", idx + 1);
                    } else {
                        assert_eq!(bg, be, "bloco texto linha {}", idx + 1);
                    }
                }
            }
            "prompt_ler_decisao" => {
                let res = ler_decisao(caso["entrada"].as_str().unwrap());
                if caso["ok"].as_bool().unwrap() {
                    let got = serde_json::to_value(res.unwrap()).unwrap();
                    assert_eq!(got, caso["out"], "linha {}", idx + 1);
                } else {
                    assert!(res.is_err(), "esperava erro linha {}", idx + 1);
                }
            }
            "pedido_sem_marca" => {
                let got = sem_marca(caso["entrada"].as_str().unwrap());
                assert_eq!(got, caso["out"].as_str().unwrap(), "linha {}", idx + 1);
            }
            "pedido_rotulo_de" => {
                let got = rotulo_de(caso["entrada"].as_str().unwrap());
                let got_val = match got {
                    Some(r) => serde_json::to_value(r).unwrap(),
                    None => Value::Null,
                };
                assert_eq!(got_val, caso["out"], "linha {}", idx + 1);
            }
            "pedido_extrair" => {
                let got = extrair_pedido(caso["entrada"].as_str().unwrap());
                let exp = caso["out"].as_str().map(ToOwned::to_owned);
                assert_eq!(got, exp, "linha {}", idx + 1);
            }
            "pedido_cortesia" => {
                let got = eh_cortesia_condicional(caso["entrada"].as_str().unwrap());
                assert_eq!(got, caso["out"].as_bool().unwrap(), "linha {}", idx + 1);
            }
            "pedido_espera_colega" => {
                let slugs: HashSet<String> = caso["slugs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                let got = espera_eh_colega(caso["entrada"].as_str().unwrap(), Some(&slugs));
                assert_eq!(got, caso["out"].as_bool().unwrap(), "linha {}", idx + 1);
            }
            "pedido_pendencia_aprovacao" => {
                let slugs: HashSet<String> = caso["slugs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                let got =
                    extrair_pendencia_aprovacao(caso["entrada"].as_str().unwrap(), Some(&slugs));
                let exp = caso["out"].as_str().map(ToOwned::to_owned);
                assert_eq!(got, exp, "linha {}", idx + 1);
            }
            "jev_eh_erro_teto" => {
                let got = eh_erro_teto_dia_jev(caso["entrada"].as_str().unwrap());
                assert_eq!(got, caso["out"].as_bool().unwrap(), "linha {}", idx + 1);
            }
            "jev_precisa_acordar" => {
                let got = precisa_acordar_colega(
                    "confere isso",
                    caso["entrada"].as_str().unwrap(),
                    Some(&MockAcordarSim),
                    None,
                )
                .await;
                assert_eq!(got, caso["out"].as_bool().unwrap(), "linha {}", idx + 1);
            }
            "r06_colega_do_motivo" => {
                let got = colega_do_motivo(caso["entrada"].as_str().unwrap());
                let exp = caso["out"].as_str().map(ToOwned::to_owned);
                assert_eq!(got, exp, "linha {}", idx + 1);
            }
            outra => panic!("op desconhecida: {outra}"),
        }
    }

    assert_eq!(
        esquema_decisao()["required"],
        json!(["destino", "conversa", "area", "titulo", "motivo"])
    );
}

// ── 2. JEV circuit-breaker diário — paridade integral com roteador.test.mjs ────────

struct MockJevTeto {
    chamadas: AtomicUsize,
}

impl ClienteJev for MockJevTeto {
    fn chamar<'a>(
        &'a self,
        _state: Value,
        _questions: Value,
        _rotina: &'a str,
    ) -> FutJev<'a, Result<Value, Recusa>> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            Err(Recusa::nova(
                429,
                "jev: teto do dia de US$ 0.1 atingido (gasto 0.097067 + reserva 0.004032)",
            ))
        })
    }
}

#[tokio::test]
async fn jev_circuit_breaker_diario_restauracao_e_virada_dia_utc() {
    let disjuntor = DisjuntorJev::novo();
    let mock = MockJevTeto {
        chamadas: AtomicUsize::new(0),
    };
    // 2026-11-28T13:00:00Z
    let t0 = 1_795_870_800_000i64;
    let funcs = vec![
        FuncionarioJev {
            slug: "lider".to_owned(),
            nome: "Líder".to_owned(),
            cargo: "Coordenador".to_owned(),
            papel: "coordenador".to_owned(),
            especialidade: "geral".to_owned(),
            startup_slug: Some("empresa".to_owned()),
            setor: None,
        },
        FuncionarioJev {
            slug: "infra".to_owned(),
            nome: "Infra".to_owned(),
            cargo: "Infra".to_owned(),
            papel: "executor".to_owned(),
            especialidade: "arquitetura".to_owned(),
            startup_slug: Some("so".to_owned()),
            setor: Some("infra".to_owned()),
        },
    ];
    let convs = vec![ConversaJev {
        id: 10,
        titulo: "X".to_owned(),
        area: "so/infra".to_owned(),
        funcionario_slug: Some("infra".to_owned()),
        inicio: "oi".to_owned(),
        contexto_mil: Some(10),
        ..Default::default()
    }];

    // 1ª chamada (3 perguntas) bate no teto e liga o disjuntor
    let r1 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "arruma o roteador".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            agora: Some(t0),
            usar_disjuntor: true,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await;
    assert!(r1.decisao.is_none());
    assert_eq!(r1.estado, "teto");
    assert_eq!(mock.chamadas.load(Ordering::SeqCst), 1);
    assert_eq!(disjuntor.estado().unwrap().min_perguntas, 3);

    // 2ª chamada no mesmo dia UTC não martela o JEV
    let r2 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "outro pedido".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            agora: Some(t0 + 1_000),
            usar_disjuntor: true,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await;
    assert!(r2.decisao.is_none());
    assert_eq!(mock.chamadas.load(Ordering::SeqCst), 1);

    // Chamada de 1 pergunta (fixo) ainda passa até bater no teto de 1 pergunta
    let rf1 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "@infra segue".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            fixo: Some("infra".to_owned()),
            agora: Some(t0 + 6_000),
            usar_disjuntor: true,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await;
    assert_eq!(rf1.decisao.unwrap().destino, "nova");
    assert_eq!(mock.chamadas.load(Ordering::SeqCst), 2);
    assert_eq!(disjuntor.estado().unwrap().min_perguntas, 1);

    // Persistência entre processos via restaurar() e abertura ao virar o dia UTC
    let salvo = disjuntor.estado();
    disjuntor.resetar();
    disjuntor.restaurar(salvo);
    let _ = rotear_com_jev(
        &EntradaRotearJev {
            texto: "ainda hoje".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            agora: Some(t0 + 60_000),
            usar_disjuntor: true,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await;
    assert_eq!(mock.chamadas.load(Ordering::SeqCst), 2);

    let _ = rotear_com_jev(
        &EntradaRotearJev {
            texto: "amanhã".to_owned(),
            candidatas: convs,
            funcionarios: funcs,
            agora: Some(t0 + 24 * 3_600_000),
            usar_disjuntor: true,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await;
    assert_eq!(mock.chamadas.load(Ordering::SeqCst), 3);
}

// ── 3. JEV regras 1..4 + R06 campo estruturado `colegas` + aprendizado pós-turno ───────────

struct MockJevFila {
    respostas: Mutex<VecDeque<Value>>,
}

impl MockJevFila {
    fn nova(v: Vec<Value>) -> Self {
        Self {
            respostas: Mutex::new(VecDeque::from(v)),
        }
    }
}

impl ClienteJev for MockJevFila {
    fn chamar<'a>(
        &'a self,
        _state: Value,
        _questions: Value,
        _rotina: &'a str,
    ) -> FutJev<'a, Result<Value, Recusa>> {
        Box::pin(async move {
            Ok(self
                .respostas
                .lock()
                .unwrap()
                .pop_front()
                .expect("fila JEV esgotada"))
        })
    }
}

#[tokio::test]
async fn jev_regras_continuacao_multisetor_dividido_r06_e_aprendizado() {
    let disjuntor = DisjuntorJev::novo();
    let funcs = vec![
        FuncionarioJev {
            slug: "lider".to_owned(),
            nome: "Líder".to_owned(),
            cargo: "Coord".to_owned(),
            papel: "coordenador".to_owned(),
            especialidade: "geral".to_owned(),
            startup_slug: Some("empresa".to_owned()),
            setor: None,
        },
        FuncionarioJev {
            slug: "dev-back".to_owned(),
            nome: "Back".to_owned(),
            cargo: "Backend".to_owned(),
            papel: "executor".to_owned(),
            especialidade: "backend_sql".to_owned(),
            startup_slug: Some("app".to_owned()),
            setor: Some("engenharia".to_owned()),
        },
        FuncionarioJev {
            slug: "design-ui".to_owned(),
            nome: "UI".to_owned(),
            cargo: "Design".to_owned(),
            papel: "executor".to_owned(),
            especialidade: "frontend_ui".to_owned(),
            startup_slug: Some("app".to_owned()),
            setor: Some("design".to_owned()),
        },
    ];
    let convs = vec![ConversaJev {
        id: 7,
        titulo: "Migracao D1".to_owned(),
        area: "app/db".to_owned(),
        funcionario_slug: Some("dev-back".to_owned()),
        contexto_mil: Some(50),
        ..Default::default()
    }];

    let mock = MockJevFila::nova(vec![
        // Regra 1: continuação clara na conversa c7
        json!({
            "destino": { "probabilities": { "c7": 0.94, "f_dev-back": 0.04 } },
            "especialidade": { "probabilities": { "backend_sql": 0.9 } },
            "escopo_setores": { "probabilities": { "unico": 0.95, "multiplos": 0.05 } }
        }),
        // Regra 2: multi-setor -> coordenador
        json!({
            "destino": { "probabilities": { "f_dev-back": 0.55, "f_design-ui": 0.40 } },
            "especialidade": { "probabilities": { "geral": 0.8 } },
            "escopo_setores": { "probabilities": { "unico": 0.05, "multiplos": 0.95 } }
        }),
        // Regra 3: dividido entre dois setores -> R06 colegas = ["design-ui"]
        json!({
            "destino": { "probabilities": { "f_dev-back": 0.48, "f_design-ui": 0.36, "c7": 0.05 } },
            "especialidade": { "probabilities": { "backend_sql": 0.6 } },
            "escopo_setores": { "probabilities": { "unico": 0.7, "multiplos": 0.3 } }
        }),
        // Aprendizado pós-turno -> metodo (0.88)
        json!({
            "aprendizado": { "probabilities": { "metodo": 0.88, "nenhum": 0.12 } }
        }),
    ]);

    let r1 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "aplica o índice na migração".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await
    .decisao
    .unwrap();
    assert_eq!(r1.destino, "existente");
    assert_eq!(r1.conversa, Some(7));

    let r2 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "refaz API e layout inteiro".to_owned(),
            candidatas: convs.clone(),
            funcionarios: funcs.clone(),
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await
    .decisao
    .unwrap();
    assert!(r2.multi_setor);
    assert_eq!(r2.funcionario_slug.as_deref(), Some("lider"));

    let r3 = rotear_com_jev(
        &EntradaRotearJev {
            texto: "ajusta formulário e API".to_owned(),
            candidatas: convs,
            funcionarios: funcs,
            ..Default::default()
        },
        Some(&mock),
        &disjuntor,
    )
    .await
    .decisao
    .unwrap();
    assert_eq!(r3.funcionario_slug.as_deref(), Some("dev-back"));
    assert_eq!(r3.colegas, vec!["design-ui".to_owned()]);

    // Aprendizado curto -> nenhum (sem chamar JEV)
    let curto = julgar_aprendizado_jev("ok feito", "", Some(&mock), None).await;
    assert_eq!(curto.tipo, "nenhum");

    // Aprendizado longo -> metodo
    let longo = julgar_aprendizado_jev(
        &"Descobrimos que usar PRAGMA busy_timeout=15000 evita lock SQLITE_BUSY sob carga pesada no split. ".repeat(2),
        "SQLite",
        Some(&mock),
        None,
    )
    .await;
    assert_eq!(longo.tipo, "metodo");
    assert!(longo.prob >= 0.85);
}

// ── 4. Servidor MCP JSON-RPC 2.0 + 26 ferramentas + integração real com ServicoChrome ──────

struct PortaEcho;
impl PortaFerramentaMcp for PortaEcho {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let nome = nome_canonico.to_owned();
        let cid = ctx.conversa_id;
        Box::pin(async move { Ok(format!("ok:{nome}:c{cid}:{args}")) })
    }
}

#[tokio::test]
async fn mcp_jsonrpc_ciclo_26_ferramentas_e_integracao_chrome_real() {
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let uploads = dir.path().join("uploads");
    fs::create_dir_all(&uploads).unwrap();

    // Confirma paridade exata das 26 ferramentas com TOPICO_DA_FERRAMENTA
    let cat = catalogo_26_ferramentas("");
    assert_eq!(cat.len(), 26);
    assert_eq!(cat.len(), TOPICO_DA_FERRAMENTA.len());
    for (tool, &(esperado, _)) in cat.iter().zip(TOPICO_DA_FERRAMENTA.iter()) {
        assert_eq!(tool.name, esperado);
        assert!(tool.description.contains("Regras: "));
    }

    // Pareia uma extensão Chrome real para testar tools/call -> ServicoChrome(acao="estado")
    let chr = Arc::new(ServicoChrome::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        ConfigChrome::novo(uploads, None),
        Arc::new(HostChromeNulo),
    ));
    let p_tela = PessoaAgenda {
        email: "leo@example.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    };
    let cod = chr
        .criar_codigo_pareamento(&p_tela, Some("Chrome Principal"), None)
        .await
        .unwrap();
    let _par = chr
        .concluir_pareamento(
            "203.0.113.9",
            &cod.codigo,
            None,
            Some("0.2.5"),
            Some("Chrome"),
        )
        .await
        .unwrap();

    let srv = ServidorMcp::novo(
        ConfigMcp {
            exigir_validador_conversa: false,
            ..ConfigMcp::default()
        },
        ServicosMcp {
            chrome: Some(chr),
            porta_generica: Some(Arc::new(PortaEcho)),
            ..Default::default()
        },
    );
    let ctx = ContextoChamadaMcp {
        email: "leo@example.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id: 42,
        funcionario_id: 7,
        externo: None,
        ferramentas_permitidas: None,
    };

    // initialize
    let init = srv
        .atender(
            &ctx,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
        )
        .await;
    assert_eq!(init.status, 200);
    assert_eq!(
        init.corpo.unwrap()["result"]["protocolVersion"],
        "2025-06-18"
    );

    // notification sem id -> 202 sem corpo
    let notif = srv
        .atender(
            &ctx,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
    assert_eq!(notif.status, 202);
    assert!(notif.corpo.is_none());

    // ping -> 200 {}
    let ping = srv
        .atender(&ctx, json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .await;
    assert_eq!(ping.status, 200);

    // tools/list -> 26 ferramentas + muse (chrome ligado)
    let list = srv
        .atender(
            &ctx,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        )
        .await;
    assert_eq!(
        list.corpo.unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        27
    );

    // tools/call -> chrome(acao="estado") bate no ServicoChrome real!
    let call_chr = srv
        .atender(
            &ctx,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "chrome", "arguments": { "acao": "estado" } }
            }),
        )
        .await;
    let body_chr = call_chr.corpo.unwrap();
    assert!(body_chr["result"].get("isError").is_none());
    let txt_chr = body_chr["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt_chr.contains("chrome-principal"));

    // aviso_do_escopo cobre colisão própria, alheia, dono e padrão recusado
    let aviso = aviso_do_escopo(
        Some(&EscopoDitoMcp {
            recusados: vec!["../fora".to_owned()],
            colisoes: vec![ColisaoEscopoMcp {
                conversa: 99,
                titulo: "Outra frente".to_owned(),
                funcionario: Some("backend".to_owned()),
                pessoa: None,
                arquivos: vec![("src/a.rs".to_owned(), "src/a.rs".to_owned())],
                recursos: vec!["porta:8080".to_owned()],
            }],
            donos: vec![DonoEscopoMcp {
                slug: "infra".to_owned(),
                padroes: vec!["crates/mcp/**".to_owned()],
            }],
        }),
        false,
    );
    assert!(aviso.contains("COLISÃO DE ESCOPO"));
    assert!(aviso.contains("@infra é o dono"));
    assert!(aviso.contains("../fora"));
}
