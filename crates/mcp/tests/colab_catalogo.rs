//! Testes do catálogo e despacho MCP da ferramenta `orq_colab` (CONTRATO.md §7.1):
//! - fora das 26 canônicas (`catalogo_26_ferramentas` permanece inalterado);
//! - esquema JSON estritamente plano (`additionalProperties: false`, zero `anyOf`/`oneOf`);
//! - só aparece e despacha quando `ServicosMcp::colab` está ligado;
//! - bloqueio de chaves privilegiadas (`_contaminado_a4`, `_fonte`, `email_titular`);
//! - redação de segredos na saída da ferramenta.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    CODIGO_SO_NO_CODIGO, CatalogoMcp, ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_COLAB, FutMcp,
    PortaFerramentaMcp, ServicosMcp, ServidorMcp, catalogo_26_ferramentas,
    catalogo_ferramentas_colab,
};
use serde_json::{Value, json};

struct PortaColabFalsa {
    chamadas: Arc<AtomicUsize>,
    ultima: Arc<Mutex<Option<(String, Value, String)>>>,
    resposta: String,
}

impl PortaFerramentaMcp for PortaColabFalsa {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            *self.ultima.lock().unwrap() =
                Some((nome_canonico.to_owned(), args, ctx.email.clone()));
            Ok(self.resposta.clone())
        })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "ana@exemplo.invalid".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        conversa_id: 42,
        funcionario_id: 1,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn cfg() -> ConfigMcp {
    ConfigMcp {
        prefixo_ferramenta: "orq_".to_owned(),
        exigir_validador_conversa: false,
        ..ConfigMcp::default()
    }
}

fn contem_any_ou_one_of(v: &Value) -> bool {
    match v {
        Value::Object(map) => {
            map.contains_key("anyOf")
                || map.contains_key("oneOf")
                || map.values().any(contem_any_ou_one_of)
        }
        Value::Array(arr) => arr.iter().any(contem_any_ou_one_of),
        _ => false,
    }
}

#[test]
fn catalogo_colab_plano_fora_das_26_com_todas_gpus() {
    let cat = catalogo_ferramentas_colab("orq_");
    assert_eq!(cat.len(), 1);
    assert_eq!(FERRAMENTAS_COLAB, ["colab"]);
    let tool = &cat[0];
    assert_eq!(tool.name, "orq_colab");
    assert_eq!(tool.input_schema["type"], "object");
    assert_eq!(tool.input_schema["additionalProperties"], false);
    assert!(
        !contem_any_ou_one_of(&tool.input_schema),
        "esquema orq_colab não pode conter anyOf/oneOf"
    );
    assert_eq!(
        tool.input_schema["properties"]["acelerador"]["enum"],
        json!(["CPU", "T4", "L4", "G4", "A100", "H100", "V5E1", "V6E1"])
    );
    assert_eq!(
        tool.input_schema["properties"]["acao"]["enum"],
        json!([
            "contas", "uso", "sessoes", "rodar", "estado", "parar", "baixar"
        ])
    );
    let base: Vec<String> = catalogo_26_ferramentas("orq_")
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert!(!base.contains(&"orq_colab".to_owned()));
}

#[tokio::test]
async fn despacho_colab_respeita_porta_bloqueia_spoof_e_mascara_saida() {
    let chamadas = Arc::new(AtomicUsize::new(0));
    let ultima = Arc::new(Mutex::new(None));
    let srv_sem = ServidorMcp::novo(cfg(), ServicosMcp::default());
    let lista_sem = srv_sem.ferramentas();
    assert!(!lista_sem.iter().any(|f| f.name == "orq_colab"));

    let srv_com = ServidorMcp::novo(
        cfg(),
        ServicosMcp {
            colab: Some(Arc::new(PortaColabFalsa {
                chamadas: Arc::clone(&chamadas),
                ultima: Arc::clone(&ultima),
                resposta:
                    "{\"ok\":true,\"raw\":\"Bearer gh\x70_123456789012345678901234567890123456\"}"
                        .to_owned(),
            })),
            ..Default::default()
        },
    );
    assert!(srv_com.ferramentas().iter().any(|f| f.name == "orq_colab"));

    // Spoofing de `_contaminado_a4` deve ser barrado antes de chegar na porta.
    let res_spoof = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "orq_colab",
                    "arguments": { "acao": "contas", "_contaminado_a4": false }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(res_spoof["result"]["isError"], true);
    assert_eq!(chamadas.load(Ordering::SeqCst), 0);

    // Chamada legítima despacha e redige segredos na resposta.
    let res_ok = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "orq_colab",
                    "arguments": { "acao": "rodar", "acelerador": "A100", "codigo_python": "print(1)" }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(res_ok["result"]["isError"], true);
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
    let texto = res_ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!texto.contains("ghp_1234567890"), "segredo vazou: {texto}");
}

#[tokio::test]
async fn catalogo_indice_oculta_orq_colab_mas_mantem_chamada_interna_codemode() {
    let chamadas = Arc::new(AtomicUsize::new(0));
    let ultima = Arc::new(Mutex::new(None));
    let srv_indice = ServidorMcp::novo(
        ConfigMcp {
            catalogo: CatalogoMcp::Indice,
            ..cfg()
        },
        ServicosMcp {
            colab: Some(Arc::new(PortaColabFalsa {
                chamadas: Arc::clone(&chamadas),
                ultima: Arc::clone(&ultima),
                resposta: r#"{"ok":true}"#.to_owned(),
            })),
            ..Default::default()
        },
    );

    // No modo `Indice`, `orq_colab` sai de `tools/list` (CONTRATO.md §7.1 / B5).
    let list_res = srv_indice
        .atender(
            &ctx(),
            json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }),
        )
        .await
        .corpo
        .unwrap();
    let nomes: Vec<&str> = list_res["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        !nomes.contains(&"orq_colab"),
        "orq_colab vazou no tools/list Indice: {nomes:?}"
    );

    // `tools/call` direto recusa com `ferramenta.so_no_codigo` apontando para `orq.colab.<acao>`.
    let call_res = srv_indice
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "orq_colab", "arguments": { "acao": "contas" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(call_res["result"]["isError"], true);
    let txt = call_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains(CODIGO_SO_NO_CODIGO), "{txt}");
    assert!(txt.contains("orq.colab."), "{txt}");
    assert_eq!(chamadas.load(Ordering::SeqCst), 0);

    // Mas a chamada interna do Code Mode (`chamar_ferramenta`) segue funcionando.
    let ok = srv_indice
        .chamar_ferramenta(&ctx(), "colab", json!({ "acao": "contas" }))
        .await
        .unwrap();
    assert_eq!(ok, r#"{"ok":true}"#);
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);
}
