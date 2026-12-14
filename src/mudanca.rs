//! Mudança comparada (M-35): a tela só desenha.
//!
//! Trechos com as linhas tiradas e postas, 3 linhas de contexto e o número
//! de cada linha no arquivo antigo e no novo. Arquivo binário (byte nulo nos
//! primeiros 8 KiB) não tem comparação de texto. Teto de 256 KiB por
//! mudança: passou, vão os trechos que cabem, `resumida: true` e os totais.
//! Formato: `docs/contrato.md`, seção 5.3.

use serde_json::{Value, json};
use similar::{ChangeTag, TextDiff};

use crate::padroes;

const CONTEXTO: usize = 3;

fn binario(t: &str) -> bool {
    t.as_bytes().iter().take(8192).any(|b| *b == 0)
}

pub fn comparar(caminho: &str, antigo: Option<&str>, novo: &str) -> Value {
    comparar_com_teto(caminho, antigo, novo, padroes::TETO_MUDANCA_BYTES as usize)
}

pub fn comparar_com_teto(caminho: &str, antigo: Option<&str>, novo: &str, teto: usize) -> Value {
    let arquivo_novo = antigo.is_none();
    let velho = antigo.unwrap_or("");
    if binario(velho) || binario(novo) {
        return json!({
            "caminho": caminho, "tipo": "binario", "arquivo_novo": arquivo_novo,
            "tamanho_antigo": antigo.map(str::len), "tamanho_novo": novo.len(), "resumida": false,
        });
    }
    let diff = TextDiff::from_lines(velho, novo);
    let (mut tiradas, mut postas) = (0u64, 0u64);
    for op in diff.ops() {
        for c in diff.iter_changes(op) {
            match c.tag() {
                ChangeTag::Delete => tiradas += 1,
                ChangeTag::Insert => postas += 1,
                ChangeTag::Equal => {}
            }
        }
    }
    let mut trechos = Vec::new();
    let mut tamanho = 0usize;
    let mut resumida = false;
    for grupo in diff.grouped_ops(CONTEXTO) {
        let (Some(primeiro), Some(ultimo)) = (grupo.first(), grupo.last()) else {
            continue;
        };
        let a0 = primeiro.old_range().start;
        let a1 = ultimo.old_range().end;
        let n0 = primeiro.new_range().start;
        let n1 = ultimo.new_range().end;
        let mut linhas = Vec::new();
        for op in &grupo {
            for c in diff.iter_changes(op) {
                let texto = c
                    .value()
                    .trim_end_matches('\n')
                    .trim_end_matches('\r')
                    .to_owned();
                let (op_nome, antiga, nova) = match c.tag() {
                    ChangeTag::Equal => (
                        "contexto",
                        c.old_index().map(|i| i + 1),
                        c.new_index().map(|i| i + 1),
                    ),
                    ChangeTag::Delete => ("tirada", c.old_index().map(|i| i + 1), None),
                    ChangeTag::Insert => ("posta", None, c.new_index().map(|i| i + 1)),
                };
                let mut l = json!({"op": op_nome, "texto": texto});
                if let Some(a) = antiga {
                    l["antiga"] = json!(a);
                }
                if let Some(n) = nova {
                    l["nova"] = json!(n);
                }
                linhas.push(l);
            }
        }
        let trecho = json!({
            "antigo_inicio": if a1 > a0 { a0 + 1 } else { a0 }, "antigo_linhas": a1 - a0,
            "novo_inicio": if n1 > n0 { n0 + 1 } else { n0 }, "novo_linhas": n1 - n0,
            "linhas": linhas,
        });
        let t = trecho.to_string().len();
        if tamanho + t > teto {
            resumida = true;
            break;
        }
        tamanho += t;
        trechos.push(trecho);
    }
    let mut m = json!({
        "caminho": caminho, "tipo": "texto", "arquivo_novo": arquivo_novo,
        "tamanho_antigo": antigo.map(str::len), "tamanho_novo": novo.len(),
        "linhas_tiradas": tiradas, "linhas_postas": postas, "resumida": resumida, "trechos": trechos,
    });
    if novo.is_empty() && !arquivo_novo && !velho.is_empty() {
        m["arquivo_apagado"] = json!(false);
    }
    m
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn duas_linhas_trocadas_dao_dois_trechos() {
        let antigo: String = (1..=10).map(|i| format!("linha {i}\n")).collect();
        let novo = antigo
            .replace("linha 3\n", "TRES\n")
            .replace("linha 7\n", "SETE\n");
        let m = comparar("/p/a.txt", Some(&antigo), &novo);
        let t = m["trechos"].as_array().unwrap();
        // 3 e 7 estão a 3 linhas de distância: os contextos se tocam, então
        // o similar junta num trecho só quando a distância é <= 2*3.
        let linhas: Vec<&Value> = t
            .iter()
            .flat_map(|x| x["linhas"].as_array().unwrap())
            .collect();
        let tirada3 = linhas.iter().find(|l| l["texto"] == "linha 3").unwrap();
        assert_eq!(tirada3["op"], "tirada");
        assert_eq!(tirada3["antiga"], 3);
        let posta = linhas.iter().find(|l| l["texto"] == "SETE").unwrap();
        assert_eq!(posta["nova"], 7);
        assert_eq!(m["linhas_tiradas"], 2);
        assert_eq!(m["linhas_postas"], 2);
        assert_eq!(m["resumida"], false);
    }

    #[test]
    fn longe_da_dois_trechos_com_contexto() {
        let antigo: String = (1..=30).map(|i| format!("l{i}\n")).collect();
        let novo = antigo.replace("l3\n", "x\n").replace("l25\n", "y\n");
        let m = comparar("/a", Some(&antigo), &novo);
        let t = m["trechos"].as_array().unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0]["antigo_inicio"], 1);
        assert_eq!(t[1]["antigo_inicio"], 22);
        assert_eq!(t[1]["antigo_linhas"], 7);
    }

    #[test]
    fn binario_novo_e_resumido() {
        let m = comparar("/b", Some("a\0b"), "c");
        assert_eq!(m["tipo"], "binario");
        assert!(m.get("trechos").is_none());
        let m = comparar("/n", None, "um\ndois\n");
        assert_eq!(m["arquivo_novo"], true);
        assert_eq!(m["linhas_postas"], 2);
        let grande: String = (0..20000).map(|i| format!("linha numero {i}\n")).collect();
        let outro: String = grande
            .lines()
            .enumerate()
            .map(|(i, l)| {
                if i % 50 == 0 {
                    "mudou\n".to_owned()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        let m = comparar_com_teto("/g", Some(&grande), &outro, 10 * 1024);
        assert_eq!(m["resumida"], true);
        assert_eq!(m["linhas_postas"], 400);
        assert!(m.to_string().len() < 12 * 1024);
    }
}
