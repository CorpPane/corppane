#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nucleo_codemode::{
    ChamadaHostModulo, ChamadorHost, DespachanteCodeMode, EntradaCodigo, FuturoHost, MAX_LOGS,
    MAX_LOGS_CHARS, OpcoesSandbox, ServicoCodeMode, cercar_codigo, executar_no_sandbox,
    extrair_drive_ler, normalizar_args_rotinas, normalizar_args_wiki, preparar_codigo_js,
    resumir_excesso,
};
use nucleo_conectores::conectores::{ConversaConector, PessoaConector};
use nucleo_fundacao::Recusa;
use serde_json::{Map, Value, json};

fn caminho_oraculo(nome: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
        .join(nome)
}

fn ler_jsonl(nome: &str) -> Vec<Value> {
    let raw = fs::read_to_string(caminho_oraculo(nome)).expect("ler oraculo jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("parse linha jsonl"))
        .collect()
}

struct HostVazio;
impl ChamadorHost for HostVazio {
    fn chamar<'a>(
        &'a self,
        alvo: String,
        metodo: String,
        _args: Map<String, Value>,
    ) -> FuturoHost<'a> {
        Box::pin(async move {
            Err(Recusa::nao_encontrado(format!(
                "chamada inesperada {alvo}.{metodo}"
            )))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oraculos_sandbox_codigo_preparar_e_executar_equivalencia_ts() {
    let casos = ler_jsonl("sandbox_codigo.cases.jsonl");
    assert_eq!(
        casos.len(),
        26,
        "esperados 26 casos em sandbox_codigo.cases.jsonl"
    );

    let host: Arc<dyn ChamadorHost> = Arc::new(HostVazio);
    for caso in &casos {
        let id = caso["id"].as_str().expect("id");
        let codigo = match &caso["codigo"] {
            Value::String(s) => s.clone(),
            Value::Object(m) => {
                let rep = m["repetir"].as_str().expect("repetir");
                let vezes = m["vezes"].as_u64().expect("vezes") as usize;
                rep.repeat(vezes)
            }
            outro => panic!("codigo inesperado em {id}: {outro}"),
        };
        let esperado_ok = caso["ok"].as_bool().expect("ok");

        if esperado_ok {
            let js = preparar_codigo_js(&codigo)
                .unwrap_or_else(|e| panic!("caso {id} deveria preparar: {e}"));
            let modo_esperado = caso["modo"].as_str().expect("modo");
            let modo_real = if js.contains("__candidato__") {
                "expressao"
            } else {
                "corpo"
            };
            assert_eq!(modo_real, modo_esperado, "modo divergente em {id}: js={js}");

            let res = executar_no_sandbox(&codigo, Arc::clone(&host), OpcoesSandbox::default())
                .await
                .unwrap_or_else(|e| panic!("caso {id} deveria executar: {e}"));
            assert_eq!(res.valor, caso["valor"], "valor divergente em {id}");
        } else {
            let status_esperado = caso["status"].as_u64().expect("status") as u16;
            let err = preparar_codigo_js(&codigo)
                .expect_err(&format!("caso {id} deveria falhar com {status_esperado}"));
            assert_eq!(
                err.status, status_esperado,
                "status divergente em {id}: {err:?}"
            );
        }
    }
}

#[test]
fn oraculos_codemode_helpers_equivalencia_ts() {
    let casos = ler_jsonl("codemode.cases.jsonl");
    assert_eq!(
        casos.len(),
        25,
        "esperados 25 casos em codemode.cases.jsonl"
    );

    for (idx, caso) in casos.iter().enumerate() {
        let op = caso["op"].as_str().expect("op");
        match op {
            "cercar_codigo" => {
                let fontes: Vec<String> = caso["fontes"]
                    .as_array()
                    .expect("fontes")
                    .iter()
                    .map(|v| v.as_str().expect("fonte str").to_owned())
                    .collect();
                let conteudo = caso["conteudo"].as_str().expect("conteudo");
                let obtido = cercar_codigo(&fontes, conteudo);
                assert_eq!(obtido, caso["out"].as_str().expect("out"), "caso #{idx}");
            }
            "extrair_drive_ler" => {
                let caminho = caso["caminho"].as_str().expect("caminho");
                let resposta = caso["resposta"].as_str().expect("resposta");
                let obtido = serde_json::to_value(extrair_drive_ler(resposta, caminho)).unwrap();
                assert_eq!(obtido, caso["out"], "caso #{idx}");
            }
            "normalizar_args_wiki" => {
                let metodo = caso["metodo"].as_str().expect("metodo");
                let args = caso["args"].as_object().expect("args");
                let obtido = Value::Object(normalizar_args_wiki(metodo, args));
                assert_eq!(obtido, caso["out"], "caso #{idx}");
            }
            "normalizar_args_rotinas" => {
                let args = caso["args"].as_object().expect("args");
                let obtido = Value::Object(normalizar_args_rotinas(args));
                assert_eq!(obtido, caso["out"], "caso #{idx}");
            }
            "resumir_excesso" => {
                let valor = match &caso["valor"] {
                    Value::Object(m) if m.contains_key("repetir") && m.contains_key("vezes") => {
                        let rep = m["repetir"].as_str().unwrap();
                        let vezes = m["vezes"].as_u64().unwrap() as usize;
                        Value::String(rep.repeat(vezes))
                    }
                    outro => outro.clone(),
                };
                let bytes = caso["bytes"].as_u64().expect("bytes") as usize;
                let logs: Vec<String> = caso["logs"]
                    .as_array()
                    .expect("logs")
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                let teto_kb = caso["teto_kb"].as_u64().expect("teto_kb");
                let tipo = caso["tipo"].as_str().expect("tipo");

                let resumo = resumir_excesso(&valor, bytes, &logs);
                assert!(
                    resumo.contains(&format!("{teto_kb} KB ({bytes} bytes · {tipo})")),
                    "resumo inesperado caso #{idx}: {resumo}"
                );
                if !logs.is_empty() {
                    assert!(resumo.contains(&format!("Logs ({}):", logs.len())));
                }
            }
            outro => panic!("op desconhecida: {outro}"),
        }
    }
}

struct HostParalelo {
    atraso_ms: u64,
}

impl ChamadorHost for HostParalelo {
    fn chamar<'a>(
        &'a self,
        _alvo: String,
        metodo: String,
        args: Map<String, Value>,
    ) -> FuturoHost<'a> {
        let atraso = self.atraso_ms;
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(atraso)).await;
            let n = args.get("n").and_then(Value::as_i64).unwrap_or(0);
            Ok(json!({ "metodo": metodo, "dobro": n * 2 }))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sandbox_promise_all_paralelo_real_e_limites_console() {
    let host: Arc<dyn ChamadorHost> = Arc::new(HostParalelo { atraso_ms: 80 });
    let t0 = Instant::now();
    let res = executar_no_sandbox(
        r#"
        async () => {
          console.log("inicio", { ok: true });
          console.warn("atencao");
          console.error("falha leve");
          const [a, b, c] = await Promise.all([
            __rpc('teste', 'calc', JSON.stringify({ n: 2 })).then(JSON.parse),
            __rpc('teste', 'calc', JSON.stringify({ n: 5 })).then(JSON.parse),
            __rpc('teste', 'calc', JSON.stringify({ n: 9 })).then(JSON.parse),
          ]);
          return { soma: a.dobro + b.dobro + c.dobro };
        }
        "#,
        host,
        OpcoesSandbox::default(),
    )
    .await
    .expect("executar Promise.all");

    let ms = t0.elapsed().as_millis();
    // 3 chamadas de 80ms em paralelo devem terminar bem abaixo de 240ms sequenciais (com folga pra CI)
    assert!(
        ms < 220,
        "Promise.all deveria rodar em paralelo, levou {ms}ms"
    );
    assert_eq!(res.valor, json!({ "soma": 32 }));
    assert_eq!(res.chamadas, 3);
    assert_eq!(res.logs.len(), 3);
    assert_eq!(res.logs[0], "inicio {\"ok\":true}");
    assert_eq!(res.logs[1], "[warn] atencao");
    assert_eq!(res.logs[2], "[error] falha leve");

    // Testa teto de MAX_LOGS (80) e MAX_LOGS_CHARS (12_000) com UTF-8 multibyte
    let host2: Arc<dyn ChamadorHost> = Arc::new(HostVazio);
    let res_logs = executar_no_sandbox(
        r#"
        for (let i = 0; i < 200; i++) console.log("ação-" + i + "-" + "é".repeat(300));
        return "fim";
        "#,
        host2,
        OpcoesSandbox::default(),
    )
    .await
    .expect("logs limitados");
    assert!(res_logs.logs.len() <= MAX_LOGS);
    let total_chars: usize = res_logs.logs.iter().map(|s| s.chars().count()).sum();
    assert!(
        total_chars <= MAX_LOGS_CHARS,
        "chars={total_chars} passou de {MAX_LOGS_CHARS}"
    );
}

type RegistroMock = Arc<Mutex<Vec<(String, String, Map<String, Value>)>>>;

struct DespachanteMock {
    registro: RegistroMock,
}

impl DespachanteCodeMode for DespachanteMock {
    fn chamar_modulo<'a>(
        &'a self,
        _pessoa: &'a PessoaConector,
        _conversa: &'a ConversaConector,
        chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        let reg = Arc::clone(&self.registro);
        Box::pin(async move {
            reg.lock().unwrap().push((
                chamada.alvo.clone(),
                chamada.metodo.clone(),
                chamada.args.clone(),
            ));
            match (chamada.alvo.as_str(), chamada.metodo.as_str()) {
                ("wiki", "ler") => Ok(json!({ "caminho": "raw/sources/a.md", "conteudo": "segredo wiki" })),
                ("wiki", "ingerir") => Ok(json!({ "ok": true, "modo": chamada.args.get("modo") })),
                ("wiki", "capturar_url") => Ok(json!({ "fonte": { "titulo": "Artigo Exemplo" } })),
                ("wiki", "adicionar_fonte") => Ok(json!({ "ok": true })),
                ("desktop", "acao") => {
                    let acao = chamada.args.get("acao").and_then(Value::as_str).unwrap_or("");
                    match acao {
                        "estado" => Ok(Value::String(
                            json!({ "total": 1, "nos": [{ "slug": "pc1" }] }).to_string(),
                        )),
                        "sessoes" => Ok(Value::String(
                            json!({ "total": 1, "sessoes": [{ "id": 5, "sessaoLocalId": 77 }] })
                                .to_string(),
                        )),
                        "ler_sessao" => Ok(Value::String(
                            "Sessão local do PC @pc1\nrender pronto".to_owned(),
                        )),
                        _ => Ok(json!({ "ok": true })),
                    }
                }
                ("drive", "ler") => Ok(Value::String(
                    "docs/a.md · No disco: /dados/a.md\n<conteudo-de-arquivo>\noi mundo\n</conteudo-de-arquivo>".to_owned(),
                )),
                _ => Ok(json!({ "ok": true })),
            }
        })
    }
}

fn pessoa_teste() -> PessoaConector {
    PessoaConector {
        email: "dona@exemplo.com".to_owned(),
        nome: "Dona".to_owned(),
        via: "chat".to_owned(),
    }
}

fn conv_teste() -> ConversaConector {
    ConversaConector {
        id: 42,
        email: "dona@exemplo.com".to_owned(),
        funcionario_id: Some(1),
        agente: "claude".to_owned(),
        sessao: Some("s1".to_owned()),
        cwd: "/srv".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codemode_ajuda_wiki_e_desktop_encadeamento_paridade_ts() {
    let registro = Arc::new(Mutex::new(Vec::new()));
    let desp: Arc<dyn DespachanteCodeMode> = Arc::new(DespachanteMock {
        registro: Arc::clone(&registro),
    });
    let svc = ServicoCodeMode::novo(None, Some(desp), None);
    let p = pessoa_teste();
    let conv = conv_teste();

    // 1. orq.ajuda() e filtro por tópico
    let ajuda = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"return { tudo: orq.ajuda().includes("conectores.listar"), wiki: orq.ajuda("wiki") };"#.to_owned(),
            },
            1_700_000_000_000,
        )
        .await
        .expect("ajuda");
    assert!(ajuda.contains("\"tudo\": true"));
    assert!(ajuda.contains("orq.wiki.projetos"));

    // 2. Wiki: ler contamina -> ingerir estrutural passa, ingerir agente bloqueia com 403
    let r_wiki_ok = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                  await orq.wiki.ler("raw/sources/a.md", "lab");
                  const r = await orq.wiki.ingerir({ caminhoFonte: "raw/sources/a.md", modo: "estrutural" });
                  return r;
                "#.to_owned(),
            },
            1_700_000_000_001,
        )
        .await
        .expect("wiki estrutural ok");
    assert!(r_wiki_ok.starts_with("<resultado-de-codigo fontes=\"wiki:raw/sources/a.md\">"));

    let r_wiki_bloq = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                  await orq.wiki.ler("raw/sources/a.md", "lab");
                  await orq.wiki.ingerir({ caminho: "raw/sources/a.md" });
                "#
                .to_owned(),
            },
            1_700_000_000_002,
        )
        .await
        .expect_err("wiki ingerir agente deveria bloquear");
    assert_eq!(r_wiki_bloq.status, 403);
    assert!(r_wiki_bloq.mensagem.contains("injeção de prompt"));

    let r_url_bloq = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                  await orq.wiki.capturarUrl("https://exemplo.com/artigo", { projeto: "lab", ingerir: "nao" });
                  await orq.entregar({ produto: "p", repo: "r", branch: "b", sha: "12345678", muda: "x", alvo: "y", sobe: "dona" });
                "#.to_owned(),
            },
            1_700_000_000_003,
        )
        .await
        .expect_err("entregar após capturarUrl deveria bloquear");
    assert_eq!(r_url_bloq.status, 403);

    // 3. Desktop: estado -> sessoes -> lerSessao encadeiam sem 403; executar bloqueia com 403
    registro.lock().unwrap().clear();
    let r_desk = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                  const e = await orq.desktop.estado();
                  const s = await orq.desktop.sessoes("render");
                  const porId = await orq.desktop.lerSessao(s.sessoes[0].id);
                  const porLocal = await orq.desktop({ acao: "ler_sessao", sessaoLocalId: 77, no: "pc1" });
                  return { pcs: e.total, sessoes: s.total, leu: porId.mensagem.includes("render pronto"), leuLocal: porLocal.mensagem.includes("render pronto") };
                "#.to_owned(),
            },
            1_700_000_000_004,
        )
        .await
        .expect("desktop leitura encadeada");
    assert!(r_desk.starts_with("<resultado-de-codigo fontes=\"desktop\">"));
    assert!(r_desk.contains("\"leu\": true"));
    assert!(r_desk.contains("\"leuLocal\": true"));

    let r_desk_esc = svc
        .executar_pelo_chat(
            &p,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                  await orq.desktop.sessoes();
                  await orq.desktop.executar({ pedido: "apaga tudo" });
                "#
                .to_owned(),
            },
            1_700_000_000_005,
        )
        .await
        .expect_err("desktop executar após leitura deveria bloquear");
    assert_eq!(r_desk_esc.status, 403);
    assert!(
        !registro
            .lock()
            .unwrap()
            .iter()
            .any(|(a, _, args)| a == "desktop"
                && args.get("acao").and_then(Value::as_str) == Some("executar")),
        "executar nunca deveria atingir o host"
    );
}
