//! O que o leitor Node faz "de graça" e o Rust precisa fazer igual pra sair o mesmo byte:
//! `String.prototype.trim`, tamanho em unidades UTF-16, `split(/\r?\n/)`, comparação de texto
//! por unidade UTF-16 e a ordem das chaves de um objeto (índices de array primeiro, em ordem
//! numérica; o resto na ordem de inserção), que o `JSON.stringify` aplica ao regravar o catálogo.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

/// Espaço para `trim` do JavaScript (WhiteSpace e LineTerminator do ECMAScript). Difere de
/// `char::is_whitespace` em dois pontos: inclui U+FEFF e não inclui U+0085.
pub(crate) fn eh_espaco(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{a}' | '\u{b}' | '\u{c}' | '\u{d}' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

pub(crate) fn trim(s: &str) -> &str {
    s.trim_matches(eh_espaco)
}

pub(crate) fn trim_inicio(s: &str) -> &str {
    s.trim_start_matches(eh_espaco)
}

/// `s.length` do JavaScript.
pub(crate) fn tamanho(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `texto.split(/\r?\n/)`.
pub(crate) fn linhas(texto: &str) -> Vec<&str> {
    texto
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// `a < b` entre textos no JavaScript (por unidade UTF-16).
pub(crate) fn comparar(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Chave que o JavaScript trata como índice de array (`"0"`..`"4294967294"`, sem zero à esquerda).
fn eh_indice(k: &str) -> bool {
    if k.is_empty() || k.len() > 10 || !k.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if k.len() > 1 && k.starts_with('0') {
        return false;
    }
    k.parse::<u64>().map(|n| n < 4_294_967_295).unwrap_or(false)
}

/// As chaves na ordem em que o JavaScript as enumera.
pub(crate) fn chaves(m: &Map<String, Value>) -> Vec<String> {
    let mut indices: Vec<(u64, String)> = m
        .keys()
        .filter(|k| eh_indice(k))
        .map(|k| (k.parse::<u64>().unwrap_or(0), k.clone()))
        .collect();
    indices.sort_by_key(|(n, _)| *n);
    let mut out: Vec<String> = indices.into_iter().map(|(_, k)| k).collect();
    out.extend(m.keys().filter(|k| !eh_indice(k)).cloned());
    out
}

/// Reordena o valor inteiro como o `JSON.parse` + `JSON.stringify` do Node deixaria: chaves na
/// ordem do JavaScript e número inteiro escrito sem `.0`.
pub(crate) fn normalizar(v: Value) -> Value {
    match v {
        Value::Object(mut m) => {
            let mut novo = Map::new();
            for k in chaves(&m) {
                if let Some(x) = m.remove(&k) {
                    novo.insert(k, normalizar(x));
                }
            }
            Value::Object(novo)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(normalizar).collect()),
        Value::Number(n) => Value::Number(numero(n)),
        outro => outro,
    }
}

fn numero(n: Number) -> Number {
    match n.as_f64() {
        Some(f) if n.is_f64() && f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e18 => {
            #[allow(clippy::cast_possible_truncation)]
            let i = f as i64;
            Number::from(i)
        }
        _ => n,
    }
}

/// `String(v)` do JavaScript para os valores que um catálogo costuma ter.
pub(crate) fn como_texto(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => numero(n.clone()).to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                outro => como_texto(outro),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// Verdadeiro do JavaScript (`!!v`).
pub(crate) fn verdadeiro(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

/// `Object.entries(v || {})` como objeto: texto e array viram índices (`"0"`, `"1"`...), texto por
/// unidade UTF-16; número e booleano não têm chaves.
pub(crate) fn como_objeto(v: Option<&Value>) -> Map<String, Value> {
    match v {
        Some(Value::Object(o)) => o.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, x)| (i.to_string(), x.clone()))
            .collect(),
        Some(Value::String(s)) => s
            .encode_utf16()
            .enumerate()
            .map(|(i, u)| (i.to_string(), Value::String(String::from_utf16_lossy(&[u]))))
            .collect(),
        _ => Map::new(),
    }
}
