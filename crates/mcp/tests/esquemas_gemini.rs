//! Leo: o Gemini recusa a lista inteira de ferramentas (`400 INVALID_ARGUMENT`,
//! `function_declarations[16].parameters.properties[anexos].items: missing field`) quando um
//! `array` vem sem `items`; sem ferramenta nenhuma, a sessão Gemini/Antigravity não anda.
//! Aqui todo catálogo do MCP passa pela regra: todo `array` tem `items`, e todo `object` que
//! descreve item de lista tem `properties` não vazias.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nucleo_mcp::mcp::{
    DefinicaoFerramentaMcp, catalogo_26_ferramentas, catalogo_ferramentas_banco_ler,
    catalogo_ferramentas_colab, catalogo_ferramentas_ideias, catalogo_ferramentas_muse,
    catalogo_ferramentas_operar_propor, catalogo_ferramentas_proxies,
    catalogo_ferramentas_publicados, catalogo_ferramentas_regras,
    catalogo_ferramentas_servidores, catalogo_ferramentas_shell_rapido,
};
use serde_json::Value;

fn conferir(no: &Value, caminho: &str, falhas: &mut Vec<String>) {
    match no {
        Value::Object(m) => {
            if m.get("type").and_then(Value::as_str) == Some("array") {
                match m.get("items") {
                    Some(Value::Object(i)) if !i.is_empty() => {
                        if i.get("type").and_then(Value::as_str) == Some("object")
                            && !i
                                .get("properties")
                                .and_then(Value::as_object)
                                .is_some_and(|p| !p.is_empty())
                        {
                            falhas.push(format!("{caminho}.items: object sem properties"));
                        }
                    }
                    _ => falhas.push(format!("{caminho}: array sem items")),
                }
            }
            for (k, v) in m {
                conferir(v, &format!("{caminho}.{k}"), falhas);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                conferir(v, &format!("{caminho}[{i}]"), falhas);
            }
        }
        _ => {}
    }
}

fn todas() -> Vec<DefinicaoFerramentaMcp> {
    let p = "orq_";
    let mut v = catalogo_26_ferramentas(p);
    v.extend(catalogo_ferramentas_regras(p));
    v.extend(catalogo_ferramentas_colab(p));
    v.extend(catalogo_ferramentas_shell_rapido(p));
    v.extend(catalogo_ferramentas_ideias(p));
    v.extend(catalogo_ferramentas_proxies(p));
    v.extend(catalogo_ferramentas_banco_ler(p));
    v.extend(catalogo_ferramentas_publicados(p));
    v.extend(catalogo_ferramentas_operar_propor(p));
    v.extend(catalogo_ferramentas_muse(p));
    v.extend(catalogo_ferramentas_servidores(p));
    v
}

#[test]
fn todo_array_dos_esquemas_tem_items_5844() {
    let ferramentas = todas();
    assert!(ferramentas.len() > 30, "achou o catálogo");
    let mut falhas = Vec::new();
    for f in &ferramentas {
        conferir(&f.input_schema, &f.name, &mut falhas);
    }
    assert!(
        falhas.is_empty(),
        "esquemas que o Gemini recusa:\n{}",
        falhas.join("\n")
    );
}

#[test]
fn os_tres_que_o_gemini_apontou_tem_o_item_certo_5844() {
    let ferramentas = todas();
    let esquema = |nome: &str| {
        ferramentas
            .iter()
            .find(|f| f.name == nome)
            .unwrap_or_else(|| panic!("{nome} no catálogo"))
            .input_schema
            .clone()
    };
    assert_eq!(
        esquema("orq_perguntar")["properties"]["anexos"]["items"]["type"],
        "string"
    );
    let achado = &esquema("orq_revisar")["properties"]["achados"]["items"];
    assert_eq!(achado["type"], "object");
    assert_eq!(
        achado["required"],
        serde_json::json!(["arquivo", "gravidade", "afirmacao"])
    );
    let desk = esquema("orq_desktop");
    assert_eq!(
        desk["properties"]["entradas"]["items"]["required"],
        serde_json::json!(["origem"])
    );
    assert_eq!(
        desk["properties"]["saidas"]["items"]["required"],
        serde_json::json!(["origem"])
    );
}
