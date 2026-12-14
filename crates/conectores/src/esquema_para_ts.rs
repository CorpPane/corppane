//! Converte um JSON Schema de ferramenta MCP numa assinatura TypeScript enxuta para descoberta
//! sob demanda no Code Mode, com guarda contra profundidade excessiva, escape seguro de chaves e
//! literais e corte UTF-8 seguro no teto de saída.

use std::collections::HashSet;

use serde_json::{Map, Value};

pub const MAX_PROFUNDIDADE: usize = 4;
pub const MAX_CAMPOS: usize = 40;
pub const MAX_ENUM: usize = 12;
pub const MAX_SAIDA: usize = 1_600;

fn eh_identificador_ts(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(primeiro) = bytes.next() else {
        return false;
    };
    let ok_inicio = primeiro.is_ascii_alphabetic() || primeiro == b'_' || primeiro == b'$';
    if !ok_inicio {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn chave_ts(k: &str) -> String {
    if eh_identificador_ts(k) {
        k.to_owned()
    } else {
        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned())
    }
}

fn literal_ts(v: &Value) -> String {
    match v {
        Value::String(s) => {
            let texto = if s.chars().count() > 60 {
                let prefixo: String = s.chars().take(59).collect();
                format!("{prefixo}…")
            } else {
                s.clone()
            };
            serde_json::to_string(&texto).unwrap_or_else(|_| "\"\"".to_owned())
        }
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        Value::Null => "null".to_owned(),
        _ => "unknown".to_owned(),
    }
}

fn dedup_preservando_ordem(itens: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    for item in itens {
        if vistos.insert(item.clone()) {
            saida.push(item);
        }
    }
    saida
}

/// Converte recursivamente um JSON Schema em uma expressão de tipo TypeScript,
/// respeitando `MAX_PROFUNDIDADE`, `MAX_CAMPOS` e `MAX_ENUM`.
pub fn tipo_ts_de_esquema(cru: &Value, nivel: usize) -> String {
    if nivel > MAX_PROFUNDIDADE {
        return "unknown".to_owned();
    }
    let Some(obj) = cru.as_object() else {
        return "unknown".to_owned();
    };

    if let Some(const_val) = obj.get("const") {
        return literal_ts(const_val);
    }

    if let Some(enum_arr) = obj.get("enum").and_then(Value::as_array)
        && !enum_arr.is_empty()
    {
        let itens = dedup_preservando_ordem(enum_arr.iter().take(MAX_ENUM).map(literal_ts));
        let uniao = itens.join(" | ");
        return if enum_arr.len() > MAX_ENUM {
            format!("{uniao} | string")
        } else {
            uniao
        };
    }

    let combinados = obj
        .get("anyOf")
        .and_then(Value::as_array)
        .or_else(|| obj.get("oneOf").and_then(Value::as_array));
    if let Some(arr) = combinados
        && !arr.is_empty()
    {
        let partes =
            dedup_preservando_ordem(arr.iter().take(8).map(|x| tipo_ts_de_esquema(x, nivel + 1)));
        return if partes.len() == 1 {
            partes
                .into_iter()
                .next()
                .unwrap_or_else(|| "unknown".to_owned())
        } else {
            partes.join(" | ")
        };
    }

    let tipos: Vec<&str> = match obj.get("type") {
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => vec![s.as_str()],
        _ if obj.get("properties").is_some_and(Value::is_object) => vec!["object"],
        _ => Vec::new(),
    };

    if tipos.is_empty() {
        return "unknown".to_owned();
    }
    if tipos.len() > 1 {
        let partes =
            dedup_preservando_ordem(tipos.into_iter().map(|t| tipo_simples(t, obj, nivel)));
        return partes.join(" | ");
    }
    match tipos.first() {
        Some(&t) => tipo_simples(t, obj, nivel),
        None => "unknown".to_owned(),
    }
}

fn tipo_simples(t: &str, obj: &Map<String, Value>, nivel: usize) -> String {
    match t {
        "string" => "string".to_owned(),
        "integer" | "number" => "number".to_owned(),
        "boolean" => "boolean".to_owned(),
        "null" => "null".to_owned(),
        "array" => {
            if nivel >= MAX_PROFUNDIDADE {
                return "unknown[]".to_owned();
            }
            let item = obj
                .get("items")
                .map(|it| tipo_ts_de_esquema(it, nivel + 1))
                .unwrap_or_else(|| "unknown".to_owned());
            if item.contains(" | ") {
                format!("Array<{item}>")
            } else {
                format!("{item}[]")
            }
        }
        "object" => {
            if nivel >= MAX_PROFUNDIDADE {
                return "Record<string, unknown>".to_owned();
            }
            let props = obj.get("properties").and_then(Value::as_object);
            let req: HashSet<&str> = obj
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            let Some(props_map) = props.filter(|m| !m.is_empty()) else {
                if obj.get("additionalProperties") == Some(&Value::Bool(false)) {
                    return "Record<string, never>".to_owned();
                }
                if let Some(add) = obj.get("additionalProperties").filter(|v| v.is_object()) {
                    return format!("Record<string, {}>", tipo_ts_de_esquema(add, nivel + 1));
                }
                return "Record<string, unknown>".to_owned();
            };

            let mut mostradas: Vec<String> = props_map
                .iter()
                .take(MAX_CAMPOS)
                .map(|(nome, sub)| {
                    let opcional = if req.contains(nome.as_str()) { "" } else { "?" };
                    format!(
                        "{}{opcional}: {}",
                        chave_ts(nome),
                        tipo_ts_de_esquema(sub, nivel + 1)
                    )
                })
                .collect();

            if props_map.len() > MAX_CAMPOS {
                mostradas.push(format!(
                    "[mais_{}_campos: string]: unknown",
                    props_map.len() - MAX_CAMPOS
                ));
            } else if let Some(add) = obj.get("additionalProperties").filter(|v| v.is_object()) {
                mostradas.push(format!(
                    "[chave: string]: {}",
                    tipo_ts_de_esquema(add, nivel + 1)
                ));
            }
            format!("{{ {} }}", mostradas.join("; "))
        }
        _ => "unknown".to_owned(),
    }
}

/// Devolve `"(args?: { ... }) => Promise<unknown>"` (ou sem `"?"` quando há campo obrigatório),
/// com corte UTF-8 seguro em `MAX_SAIDA` caracteres.
pub fn assinatura_ts_de_ferramenta(esquema: &Value) -> String {
    let Some(obj) = esquema.as_object() else {
        return "(args?: Record<string, unknown>) => Promise<unknown>".to_owned();
    };
    let sem_props = obj
        .get("properties")
        .and_then(Value::as_object)
        .is_none_or(Map::is_empty);
    if sem_props && obj.get("additionalProperties") == Some(&Value::Bool(false)) {
        return "() => Promise<unknown>".to_owned();
    }
    let tem_req = obj
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.is_string()));
    let corpo = tipo_ts_de_esquema(esquema, 0);
    let opcional = if tem_req { "" } else { "?" };
    let bruto = format!("(args{opcional}: {corpo}) => Promise<unknown>");
    if bruto.chars().count() <= MAX_SAIDA {
        bruto
    } else {
        let corte: String = bruto.chars().take(MAX_SAIDA.saturating_sub(23)).collect();
        format!("{corte}… }}) => Promise<unknown>")
    }
}
