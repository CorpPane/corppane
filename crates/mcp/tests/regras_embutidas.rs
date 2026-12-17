//! Leo: as regras do agente vêm embutidas pela ferramenta `orq_regras`, sem
//! caminho de arquivo fora da pasta da sessão (o motor não lê a pasta de dados e a tela marcava
//! "Fora da pasta" em toda conversa nova).
//! - fora das 26 canônicas, só com `ConfigMcp::regras_embutidas`;
//! - `initialize` cita a ferramenta e nenhum caminho;
//! - sem `topico`, o núcleo; com tópico válido, o texto (ou o aviso de que falta); o resto recusa.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nucleo_fundacao::topicos::{NUCLEO_EMBUTIDO, TOPICOS};
use nucleo_mcp::mcp::{
    ConfigMcp, ContextoChamadaMcp, FERRAMENTAS_REGRAS, ServicosMcp, ServidorMcp,
    catalogo_ferramentas_regras,
};
use serde_json::{Value, json};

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

fn cfg(regras_embutidas: bool) -> ConfigMcp {
    ConfigMcp {
        prefixo_ferramenta: "orq_".to_owned(),
        exigir_validador_conversa: false,
        regras_embutidas,
        ..ConfigMcp::default()
    }
}

async fn chamar(srv: &ServidorMcp, args: Value) -> Value {
    srv.atender(
        &ctx(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "orq_regras", "arguments": args }
        }),
    )
    .await
    .corpo
    .unwrap()
}

#[test]
fn catalogo_da_ferramenta_de_regras() {
    assert_eq!(FERRAMENTAS_REGRAS, ["regras"]);
    let cat = catalogo_ferramentas_regras("orq_");
    assert_eq!(cat.len(), 1);
    let d = serde_json::to_value(&cat[0]).unwrap();
    assert_eq!(d["name"], "orq_regras");
    assert_eq!(d["inputSchema"]["additionalProperties"], false);
    let nomes = d["inputSchema"]["properties"]["topico"]["enum"]
        .as_array()
        .unwrap();
    assert_eq!(nomes.len(), 1 + TOPICOS.len());
    assert_eq!(nomes[0], "nucleo");

    let sem = ServidorMcp::novo(cfg(false), ServicosMcp::default());
    assert!(!sem.ferramentas().iter().any(|f| f.name == "orq_regras"));
    let com = ServidorMcp::novo(cfg(true), ServicosMcp::default());
    assert_eq!(com.ferramentas().len(), sem.ferramentas().len() + 1);
    assert!(com.ferramentas().iter().any(|f| f.name == "orq_regras"));
}

#[tokio::test]
async fn initialize_cita_a_ferramenta_sem_caminho() {
    let com = ServidorMcp::novo(cfg(true), ServicosMcp::default());
    let r = com
        .atender(
            &ctx(),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        )
        .await
        .corpo
        .unwrap();
    let instr = r["result"]["instructions"].as_str().unwrap();
    assert!(instr.contains("orq_regras"), "{instr}");
    assert!(
        !instr.contains("AGENTS.md") && !instr.contains("/srv/"),
        "{instr}"
    );
}

#[tokio::test]
async fn devolve_o_nucleo_e_os_topicos() {
    let com = ServidorMcp::novo(cfg(true), ServicosMcp::default());
    for args in [
        json!({}),
        json!({ "topico": "nucleo" }),
        json!({ "topico": null }),
    ] {
        let r = chamar(&com, args.clone()).await;
        assert_ne!(r["result"]["isError"], true, "{args}: {r}");
        assert_eq!(
            r["result"]["content"][0]["text"].as_str(),
            Some(NUCLEO_EMBUTIDO),
            "{args}"
        );
    }
    let r = chamar(&com, json!({ "topico": "subir" })).await;
    assert_ne!(r["result"]["isError"], true, "{r}");
    assert!(
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("subir")
    );

    for ruim in [
        json!({ "topico": "../AGENTS" }),
        json!({ "topico": "nao-existe" }),
        json!({ "topico": 3 }),
        json!({ "outro": 1 }),
    ] {
        let r = chamar(&com, ruim.clone()).await;
        assert_eq!(r["result"]["isError"], true, "{ruim}: {r}");
    }

    // Desligada (catálogo de teste), a ferramenta não existe.
    let sem = ServidorMcp::novo(cfg(false), ServicosMcp::default());
    let r = chamar(&sem, json!({})).await;
    assert!(
        r["result"]["isError"] == true || r.get("error").is_some(),
        "{r}"
    );
}
