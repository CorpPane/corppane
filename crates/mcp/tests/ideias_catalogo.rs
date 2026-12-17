//! Ideias, Rotinas Prontas e Brainstorming — contrato MCP (`orq_ideias`):
//! - Ferramenta `ideias` (`orq_ideias`) fora de `catalogo_26_ferramentas`.
//! - ZERO `anyOf`, ZERO `oneOf`, ZERO `allOf`, `additionalProperties: false` em todo o esquema.
//! - Só aparece e só despacha quando `ServicosMcp::ideias` está ligado.
//! - Bloqueia campos privilegiados de identidade e campos de escalonamento/execução (`A4`/`S-24`).
//! - Mascara segredos na saída.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{
    CatalogoMcp, ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_IDEIAS, FERRAMENTAS_SERVIDORES,
    FERRAMENTAS_SHELL_RAPIDO, FERRAMENTAS_SO_NO_CODIGO, FutMcp, PortaFerramentaMcp, ServicosMcp,
    ServidorMcp, catalogo_26_ferramentas, catalogo_ferramentas_ideias,
};
use serde_json::{Value, json};

struct PortaIdeiasFalsa {
    chamadas: Arc<AtomicUsize>,
    ultima: Arc<Mutex<Option<(String, Value, String)>>>,
    resposta: String,
}

impl PortaFerramentaMcp for PortaIdeiasFalsa {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let resp = self.resposta.clone();
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            *self.ultima.lock().unwrap() =
                Some((nome_canonico.to_owned(), args, ctx.email.clone()));
            Ok(resp)
        })
    }
}

fn ctx() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: "leo@exemplo.com".to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        conversa_id: 77,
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

fn contem_chave(v: &Value, chave: &str) -> bool {
    match v {
        Value::Object(m) => {
            if m.contains_key(chave) {
                return true;
            }
            m.values().any(|sub| contem_chave(sub, chave))
        }
        Value::Array(a) => a.iter().any(|sub| contem_chave(sub, chave)),
        _ => false,
    }
}

#[test]
fn catalogo_ideias_plano_sem_anyof_oneof_e_sem_colisao() {
    let base = catalogo_26_ferramentas("orq_");
    assert_eq!(base.len(), 26);

    let cat = catalogo_ferramentas_ideias("orq_");
    assert_eq!(cat.len(), 1);
    assert_eq!(FERRAMENTAS_IDEIAS, ["ideias"]);
    assert_eq!(cat[0].name, "orq_ideias");

    assert!(!FERRAMENTAS_SO_NO_CODIGO.contains(&"ideias"));
    assert!(!base.iter().any(|f| f.name == "orq_ideias"));
    for s in FERRAMENTAS_SERVIDORES {
        assert_ne!("orq_ideias", format!("orq_{s}"));
    }
    for s in FERRAMENTAS_SHELL_RAPIDO {
        assert_ne!("orq_ideias", format!("orq_{s}"));
    }

    let schema = &cat[0].input_schema;
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    assert!(!contem_chave(schema, "anyOf"), "schema contém anyOf");
    assert!(!contem_chave(schema, "oneOf"), "schema contém oneOf");
    assert!(!contem_chave(schema, "allOf"), "schema contém allOf");
}

#[tokio::test]
async fn ideias_so_aparece_com_porta_ligada_aplica_trava_a4_e_mascara_segredos() {
    let srv_sem = ServidorMcp::novo(cfg(), ServicosMcp::default());
    assert_eq!(srv_sem.ferramentas().len(), 26);
    let r_sem = srv_sem
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_sem["result"]["isError"], true);

    let chamadas = Arc::new(AtomicUsize::new(0));
    let ultima = Arc::new(Mutex::new(None));
    let srv_com = ServidorMcp::novo(
        cfg(),
        ServicosMcp {
            ideias: Some(Arc::new(PortaIdeiasFalsa {
                chamadas: Arc::clone(&chamadas),
                ultima: Arc::clone(&ultima),
                resposta: "ok api_key=sk-ant-api03-segredo_ideia_9876543210".to_owned(),
            })),
            ..Default::default()
        },
    );
    assert_eq!(srv_com.ferramentas().len(), 27);

    // 1. Chamada válida mascara segredos na saída
    let r_ok = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_ok["result"]["isError"], true);
    let txt = r_ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!txt.contains("segredo_ideia_9876543210"));
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // 2. Spoofing de identidade bloqueado antes da porta
    let r_spoof = srv_com
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "orq_ideias",
                    "arguments": { "acao": "listar", "email": "outro@exemplo.com" }
                }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_eq!(r_spoof["result"]["isError"], true);
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // 3. Campos proibidos em escrita (A4/S-24) bloqueados antes da porta
    for campo in [
        "estado",
        "instalada",
        "agendado_id",
        "rotina_so_id",
        "comando",
        "gate_cmd",
    ] {
        let mut item = json!({ "titulo": "Teste" });
        item[campo] = json!("tentativa");
        let r_a4 = srv_com
            .atender(
                &ctx(),
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "orq_ideias",
                        "arguments": { "acao": "propor", "ideias": [item] }
                    }
                }),
            )
            .await
            .corpo
            .unwrap();
        assert_eq!(
            r_a4["result"]["isError"], true,
            "campo proibido {campo} deveria ter sido recusado"
        );
    }
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // 4. Lote vazio ou > 12 em `propor` recusado antes da porta
    let treze: Vec<Value> = (0..13)
        .map(|i| json!({ "titulo": format!("Ideia {i}") }))
        .collect();
    for lote in [json!([]), Value::Array(treze)] {
        let r_lote = srv_com
            .atender(
                &ctx(),
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "orq_ideias",
                        "arguments": { "acao": "propor", "ideias": lote }
                    }
                }),
            )
            .await
            .corpo
            .unwrap();
        assert_eq!(r_lote["result"]["isError"], true);
    }
    assert_eq!(chamadas.load(Ordering::SeqCst), 1);

    // 5. No catálogo Indice (modo código), `orq_ideias` segue visível em tools/list e chamável direto
    let srv_indice = ServidorMcp::novo(
        ConfigMcp {
            catalogo: CatalogoMcp::Indice,
            ..cfg()
        },
        ServicosMcp {
            ideias: Some(Arc::new(PortaIdeiasFalsa {
                chamadas: Arc::clone(&chamadas),
                ultima: Arc::clone(&ultima),
                resposta: r#"{"ok":true}"#.to_owned(),
            })),
            ..ServicosMcp::default()
        },
    );
    let r_lista = srv_indice
        .atender(
            &ctx(),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
        )
        .await
        .corpo
        .unwrap();
    let nomes: Vec<&str> = r_lista["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(
        nomes.contains(&"orq_ideias"),
        "orq_ideias sumiu de tools/list em CatalogoMcp::Indice: {nomes:?}"
    );
    let r_dir = srv_indice
        .atender(
            &ctx(),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "orq_ideias", "arguments": { "acao": "contexto" } }
            }),
        )
        .await
        .corpo
        .unwrap();
    assert_ne!(r_dir["result"]["isError"], true, "{r_dir}");
    assert_eq!(chamadas.load(Ordering::SeqCst), 2);
}
