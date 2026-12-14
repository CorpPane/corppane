#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Equivalência com o leitor Node de referência (`tests/referencia/montar-estrutura.mjs`, o mesmo
//! `scripts/montar-estrutura.mjs` do repositório de operação, commit `38b1cab0d`).
//!
//! Cada cenário prepara duas pastas iguais, roda cada passo no Node (sobre a pasta do modelo em
//! `dados/modelos-area/casa/`) e no Rust (sobre o modelo embutido) e compara a saída (o plano, o
//! erro ou o conferir) e a árvore inteira, byte a byte, com tipo e permissão de cada entrada.
//!
//! `MONTAR_ESTRUTURA_MJS=<arquivo>` troca o script de referência (pra conferir o do repositório de
//! operação direto). `NODE=<binário>` troca o Node. Sem Node o teste falha, a não ser com
//! `MODELOS_AREA_SEM_NODE=1`, que pula de propósito.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use nucleo_modelos_area::{Dados, Data, Modelo, aplicar, conferir, planejar};
use serde_json::{Value, json};
use tempfile::TempDir;

const DIA: Data = Data {
    dia: 4,
    mes: 12,
    ano: 2026,
};

fn manifesto() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn script() -> PathBuf {
    std::env::var_os("MONTAR_ESTRUTURA_MJS")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifesto().join("tests/referencia/montar-estrutura.mjs"))
}

fn pasta_modelo() -> PathBuf {
    fs::canonicalize(manifesto().join("../../dados/modelos-area/casa")).unwrap()
}

fn node() -> Option<String> {
    let bin = std::env::var("NODE").unwrap_or_else(|_| "node".to_string());
    match Command::new(&bin).arg("--version").output() {
        Ok(o) if o.status.success() => Some(bin),
        _ => {
            assert!(
                std::env::var("MODELOS_AREA_SEM_NODE").as_deref() == Ok("1"),
                "Node não encontrado ({bin}): a equivalência precisa dele (MODELOS_AREA_SEM_NODE=1 pula)"
            );
            eprintln!("equivalência com o Node pulada (MODELOS_AREA_SEM_NODE=1)");
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Entrada {
    Pasta(u32),
    Arquivo(u32, Vec<u8>),
    Atalho,
}

fn arvore(raiz: &Path) -> BTreeMap<String, Entrada> {
    fn andar(base: &Path, dir: &Path, out: &mut BTreeMap<String, Entrada>) {
        for ent in fs::read_dir(dir).unwrap() {
            let ent = ent.unwrap();
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&p).unwrap();
            let modo = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                out.insert(rel, Entrada::Atalho);
            } else if meta.is_dir() {
                out.insert(rel, Entrada::Pasta(modo));
                andar(base, &p, out);
            } else {
                out.insert(rel, Entrada::Arquivo(modo, fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    andar(raiz, raiz, &mut out);
    out
}

fn comparar_arvores(a: &Path, b: &Path, onde: &str) {
    let (ta, tb) = (arvore(a), arvore(b));
    let chaves: std::collections::BTreeSet<&String> = ta.keys().chain(tb.keys()).collect();
    for k in chaves {
        let (x, y) = (ta.get(k), tb.get(k));
        if x != y {
            let mostrar = |e: Option<&Entrada>| match e {
                Some(Entrada::Arquivo(m, b)) => {
                    format!("arquivo {m:o}:\n{}", String::from_utf8_lossy(b))
                }
                outro => format!("{outro:?}"),
            };
            panic!(
                "{onde}: árvore diverge em {k}\n--- node: {}\n--- rust: {}",
                mostrar(x),
                mostrar(y)
            );
        }
    }
}

/// Tira da saída o que legitimamente difere entre os dois leitores: a pasta temporária e o texto
/// da mensagem de erro do analisador de JSON (V8 × serde_json).
fn normalizar(mut v: Value) -> Value {
    if let Some(ok) = v.get_mut("ok") {
        if let Some(d) = ok.get_mut("destino") {
            *d = json!("<destino>");
        }
        if let Some(itens) = ok.get_mut("itens").and_then(Value::as_array_mut) {
            for it in itens {
                if let Some(Value::String(m)) = it.get_mut("motivo")
                    && m.starts_with("JSON inválido:")
                {
                    *m = "JSON inválido: …".to_string();
                }
            }
        }
        if let Some(erros) = ok.get_mut("erros").and_then(Value::as_array_mut) {
            for e in erros {
                if let Value::String(m) = e
                    && m.starts_with("produtos/catalogo.json inválido:")
                {
                    *m = "produtos/catalogo.json inválido: …".to_string();
                }
            }
        }
    }
    if v.get("erro_interno").is_some() {
        v = json!({ "erro_interno": "…" });
    }
    v
}

struct Par {
    node: String,
    nome: &'static str,
    _tmp: TempDir,
    raiz_node: PathBuf,
    raiz_rust: PathBuf,
    fora_node: PathBuf,
    fora_rust: PathBuf,
    passo: usize,
}

impl Par {
    fn novo(nome: &'static str) -> Option<Par> {
        let node = node()?;
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let mk = |n: &str| {
            let p = base.join(n);
            fs::create_dir(&p).unwrap();
            p
        };
        Some(Par {
            node,
            nome,
            raiz_node: mk("node"),
            raiz_rust: mk("rust"),
            fora_node: mk("fora-node"),
            fora_rust: mk("fora-rust"),
            _tmp: tmp,
            passo: 0,
        })
    }

    /// A mesma mudança nas duas pastas (e nas duas pastas "de fora", alvo dos atalhos).
    fn mexer(&self, f: impl Fn(&Path, &Path)) {
        f(&self.raiz_node, &self.fora_node);
        f(&self.raiz_rust, &self.fora_rust);
    }

    fn rodar_node(&self, op: &str, parte: &str, dados: &Dados) -> Value {
        let pedido = json!({
            "script": script(),
            "modelo": pasta_modelo(),
            "destino": self.raiz_node,
            "data": [DIA.ano, DIA.mes, DIA.dia],
            "op": op,
            "parte": parte,
            "dados": dados,
        });
        let out = Command::new(&self.node)
            .arg(manifesto().join("tests/referencia/driver.mjs"))
            .arg(pedido.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "node falhou: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn rodar_rust(&self, op: &str, parte: &str, dados: &Dados) -> Value {
        let modelo = Modelo::casa().unwrap();
        let raiz = &self.raiz_rust;
        let r = if op == "conferir" {
            conferir(&modelo, raiz).map(|c| c.para_json())
        } else {
            planejar(&modelo, parte, dados, raiz, DIA).and_then(|p| {
                if op == "aplicar" {
                    aplicar(p).map(|p| p.para_json())
                } else {
                    Ok(p.para_json())
                }
            })
        };
        match r {
            Ok(v) => json!({ "ok": v }),
            Err(e) if e.de_uso() => json!({ "erro": e.to_string() }),
            Err(e) => json!({ "erro_interno": e.to_string() }),
        }
    }

    /// Roda o passo nos dois e exige saída e árvore iguais. Devolve a saída do Rust.
    fn passo(&mut self, op: &str, parte: &str, dados: &[(&str, &str)]) -> Value {
        self.passo += 1;
        let dados: Dados = dados
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let n = normalizar(self.rodar_node(op, parte, &dados));
        let r = normalizar(self.rodar_rust(op, parte, &dados));
        let onde = format!(
            "{} passo {} ({op} {parte} {dados:?})",
            self.nome, self.passo
        );
        assert_eq!(n, r, "{onde}: saída diverge\nnode: {n:#}\nrust: {r:#}");
        comparar_arvores(&self.raiz_node, &self.raiz_rust, &onde);
        comparar_arvores(&self.fora_node, &self.fora_rust, &format!("{onde} (fora)"));
        r
    }
}

fn estados(v: &Value) -> Vec<String> {
    v["ok"]["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["estado"].as_str().unwrap().to_string())
        .collect()
}

fn escrever(raiz: &Path, rel: &str, texto: &str) {
    fs::write(raiz.join(rel), texto).unwrap();
}

#[test]
fn monta_base_produtos_e_marcas_igual() {
    let Some(mut p) = Par::novo("base-produtos-marcas") else {
        return;
    };
    let r = p.passo(
        "planejar",
        "base",
        &[("empresa", "Loja da Ana"), ("dono", "Ana")],
    );
    assert!(estados(&r).iter().all(|e| e == "criar"));
    let r = p.passo(
        "aplicar",
        "base",
        &[("empresa", "Loja da Ana"), ("dono", "Ana")],
    );
    assert_eq!(r["ok"]["aplicado"], json!(true));
    p.passo("aplicar", "produto", &[("slug", "zeta")]);
    p.passo(
        "aplicar",
        "produto",
        &[("slug", "alfa"), ("nome", "Alfa App"), ("tipo", "plan")],
    );
    let r = p.passo("aplicar", "produto", &[("slug", "alfa")]);
    assert!(!estados(&r).iter().any(|e| e == "criado"));
    // Chave que o JavaScript trata como índice de array vai pro começo do objeto.
    p.passo("aplicar", "produto", &[("slug", "123")]);
    p.passo(
        "aplicar",
        "produto",
        &[("slug", "7"), ("tipo", "component")],
    );
    p.passo(
        "aplicar",
        "produto",
        &[("slug", "b-2"), ("nome", "Bê Dois ☃")],
    );
    p.passo(
        "aplicar",
        "marca",
        &[("slug", "kids"), ("nome", "Linha Kids")],
    );
    p.passo("aplicar", "marca", &[("slug", "kids")]);
    let r = p.passo("planejar", "base", &[("empresa", "Outra")]);
    assert!(estados(&r).iter().all(|e| e == "ja_existe"));
    p.passo("conferir", "", &[]);
}

#[test]
fn nunca_sobrescreve_igual() {
    let Some(mut p) = Par::novo("nunca-sobrescreve") else {
        return;
    };
    p.passo("aplicar", "base", &[("empresa", "X")]);
    p.mexer(|r, _| escrever(r, "AGENTS.md", "meu"));
    p.mexer(|r, _| fs::remove_file(r.join("_contexto/agora.md")).unwrap());
    let r = p.passo("aplicar", "base", &[("empresa", "Y")]);
    assert_eq!(estados(&r).iter().filter(|e| *e == "criado").count(), 1);
    p.passo("conferir", "", &[]);
}

#[test]
fn conflito_nao_escreve_nada_igual() {
    let Some(mut p) = Par::novo("conflito-arquivo") else {
        return;
    };
    p.mexer(|r, _| escrever(r, "marca", "x"));
    let r = p.passo("aplicar", "base", &[("empresa", "X")]);
    assert_eq!(r["ok"]["aplicado"], json!(false));
    p.passo("conferir", "", &[]);

    let Some(mut p) = Par::novo("conflito-pasta") else {
        return;
    };
    p.mexer(|r, _| fs::create_dir_all(r.join("AGENTS.md/sub")).unwrap());
    p.mexer(|r, _| fs::create_dir_all(r.join("_contexto")).unwrap());
    p.mexer(|r, _| escrever(r, "_contexto/historico", "arquivo onde vai pasta"));
    let r = p.passo("aplicar", "base", &[("empresa", "X")]);
    assert_eq!(r["ok"]["aplicado"], json!(false));
}

#[test]
fn atalho_no_caminho_igual() {
    let Some(mut p) = Par::novo("atalho-produtos") else {
        return;
    };
    p.mexer(|r, fora| symlink(fora, r.join("produtos")).unwrap());
    let r = p.passo("aplicar", "base", &[("empresa", "X")]);
    assert_eq!(r["ok"]["aplicado"], json!(false));
    assert_eq!(fs::read_dir(&p.fora_rust).unwrap().count(), 0);
    p.passo("conferir", "", &[]);

    let Some(mut p) = Par::novo("atalho-depois") else {
        return;
    };
    p.passo("aplicar", "base", &[("empresa", "X")]);
    p.mexer(|r, fora| {
        fs::write(fora.join("catalogo.json"), "{\"itens\": {}}\n").unwrap();
        fs::remove_file(r.join("produtos/catalogo.json")).unwrap();
        symlink(fora.join("catalogo.json"), r.join("produtos/catalogo.json")).unwrap();
    });
    let r = p.passo("aplicar", "produto", &[("slug", "app")]);
    assert_eq!(r["ok"]["aplicado"], json!(false));
    p.mexer(|r, fora| {
        fs::write(
            fora.join("README.md"),
            "<!-- montar-estrutura: marcas -->\n",
        )
        .unwrap();
        fs::remove_file(r.join("marca/README.md")).unwrap();
        symlink(fora.join("README.md"), r.join("marca/README.md")).unwrap();
    });
    // Índice atrás de atalho é aviso (a pessoa põe a linha à mão); o resto da marca é criado.
    let r = p.passo("aplicar", "marca", &[("slug", "kids")]);
    assert_eq!(r["ok"]["aplicado"], json!(true));
    assert!(estados(&r).iter().any(|e| e == "aviso"));
    p.mexer(|r, fora| symlink(fora, r.join("marca/kids/logos/fora")).unwrap());
    p.passo("aplicar", "marca", &[("slug", "kids")]);
}

#[test]
fn catalogo_ilegivel_ou_sem_objeto_igual() {
    let Some(mut p) = Par::novo("catalogo-invalido") else {
        return;
    };
    p.passo("aplicar", "base", &[("empresa", "X")]);
    for ruim in [
        "{ruim",
        "null",
        "[]",
        "{\"itens\": []}",
        "{\"itens\": \"x\"}",
        "{\"itens\": [{\"kind\": 1}], \"_kinds\": \"ab\"}",
        "7",
        "\u{feff}{\"itens\": {}}",
        "",
    ] {
        p.mexer(|r, _| escrever(r, "produtos/catalogo.json", ruim));
        let r = p.passo("aplicar", "produto", &[("slug", "app")]);
        assert_eq!(r["ok"]["aplicado"], json!(false), "{ruim:?}");
        assert_eq!(
            fs::read_to_string(p.raiz_rust.join("produtos/catalogo.json")).unwrap(),
            ruim
        );
        p.passo("conferir", "", &[]);
    }
    p.mexer(|r, _| {
        escrever(
            r,
            "produtos/catalogo.json",
            "{\"itens\": {\"app\": {\"kind\": \"x\"}}}",
        )
    });
    let r = p.passo("aplicar", "produto", &[("slug", "app")]);
    assert!(estados(&r).iter().any(|e| e == "ja_existe"));
    p.passo("conferir", "", &[]);
}

#[test]
fn catalogo_ordem_e_numeros_igual() {
    let Some(mut p) = Par::novo("catalogo-ordem") else {
        return;
    };
    p.passo("aplicar", "base", &[("empresa", "X")]);
    // Fora de ordem: entra no fim.
    p.mexer(|r, _| {
        escrever(
            r,
            "produtos/catalogo.json",
            "{\"itens\": {\"b\": {}, \"a\": {}}}",
        )
    });
    p.passo("aplicar", "produto", &[("slug", "c")]);
    // Índices de array, número inteiro escrito como 1.0, texto com acento e emoji, aninhados.
    p.mexer(|r, _| {
        escrever(
            r,
            "produtos/catalogo.json",
            "{\r\n\"z\": 1.0, \"itens\": {\"10\": {\"kind\": \"product\", \"n\": 1.0, \"m\": -0.0},\
             \"2\": {\"x\": [1, 2.5, {\"9\": 1, \"a\": null}]}, \"b\": {\"u\": \"ação ☃ 😀 \\u0007 \\\" \\\\ /\"}},\
             \"_kinds\": {\"product\": \"p\"}, \"1\": true}",
        )
    });
    p.passo("aplicar", "produto", &[("slug", "a")]);
    // Em ordem (comparação de texto): a chave nova entra no lugar dela.
    p.mexer(|r, _| {
        escrever(
            r,
            "produtos/catalogo.json",
            "{\"itens\": {\"a\": {}, \"c\": {}, \"e\": {}}}",
        )
    });
    p.passo("aplicar", "produto", &[("slug", "d")]);
    p.passo("aplicar", "produto", &[("slug", "5")]);
    p.passo("aplicar", "produto", &[("slug", "zz")]);
    // Catálogo ausente nasce da base do modelo.
    p.mexer(|r, _| fs::remove_file(r.join("produtos/catalogo.json")).unwrap());
    p.passo("aplicar", "produto", &[("slug", "novo")]);
    p.passo("conferir", "", &[]);
}

#[test]
fn indice_crlf_marcador_e_primeira_celula_igual() {
    let Some(mut p) = Par::novo("indice") else {
        return;
    };
    p.passo("aplicar", "base", &[("empresa", "X")]);
    p.mexer(|r, _| {
        let t = fs::read_to_string(r.join("produtos/README.md")).unwrap();
        escrever(r, "produtos/README.md", &t.replace('\n', "\r\n"));
    });
    p.passo("aplicar", "produto", &[("slug", "crlf")]);
    // Mesma primeira célula com outro texto: já está.
    p.mexer(|r, _| {
        let t = fs::read_to_string(r.join("produtos/README.md")).unwrap();
        escrever(
            r,
            "produtos/README.md",
            &format!("{t}| `w/` | outro texto | x |\r\n"),
        );
    });
    let r = p.passo("aplicar", "produto", &[("slug", "w")]);
    assert!(estados(&r).iter().any(|e| e == "ja_existe"));
    // Sem marcador: aviso.
    p.mexer(|r, _| {
        let t = fs::read_to_string(r.join("marca/README.md")).unwrap();
        escrever(
            r,
            "marca/README.md",
            &t.replace("<!-- montar-estrutura: marcas -->", "  "),
        );
    });
    p.passo("aplicar", "marca", &[("slug", "y"), ("nome", "Ypsilon")]);
    // Marcador com espaço em volta e sem tabela depois.
    p.mexer(|r, _| {
        escrever(
            r,
            "marca/README.md",
            "a\n\u{feff} <!-- montar-estrutura: marcas --> \u{a0}\ntexto\n",
        )
    });
    p.passo("aplicar", "marca", &[("slug", "q")]);
    // Índice ausente: aviso.
    p.mexer(|r, _| fs::remove_file(r.join("produtos/README.md")).unwrap());
    p.passo("aplicar", "produto", &[("slug", "z")]);
    p.passo("conferir", "", &[]);
}

#[test]
fn conferir_divergencias_igual() {
    let Some(mut p) = Par::novo("conferir") else {
        return;
    };
    p.passo("conferir", "", &[]);
    p.passo("aplicar", "base", &[("empresa", "X")]);
    p.passo("aplicar", "produto", &[("slug", "ok")]);
    p.mexer(|r, fora| {
        for d in ["produtos/solto", "produtos/.oculto", "produtos/_arquivo", "produtos/p1", "produtos/p2"] {
            fs::create_dir(r.join(d)).unwrap();
        }
        escrever(r, "produtos/p2/AGENTS.md", "x");
        escrever(r, "produtos/p2.md", "x");
        escrever(r, "produtos/doc-solto.md", "x");
        escrever(r, "produtos/nota.txt", "x");
        symlink(fora, r.join("produtos/link")).unwrap();
        escrever(
            r,
            "produtos/catalogo.json",
            r#"{"_kinds": {"product": "", "component": "", "alias": "", "arquivado": "", "plan": ""},
               "itens": {"ok": {"kind": "product"}, "fantasma": {"kind": "product"},
                 "p1": {"kind": "product"}, "p2": {"kind": "component", "canonical": "ok"},
                 "al": {"kind": "alias"}, "ar": {"kind": "arquivado", "canonical": ""},
                 "eu": {"kind": "plan", "canonical": "eu"}, "nada": {"kind": "outro", "canonical": "sumiu"},
                 "n": {"kind": 5}, "s": "texto", "10": {"canonical": 3}, "link": {"kind": "doc"}}}"#,
        );
        escrever(r, "CLAUDE.md", "outra coisa");
        fs::remove_dir(r.join("marca/logos")).unwrap();
        fs::remove_file(r.join("dados/README.md")).unwrap();
    });
    let r = p.passo("conferir", "", &[]);
    let erros = r["ok"]["erros"].to_string();
    for esperado in [
        "pasta sem entrada no catálogo: produtos/solto/",
        "entrada fantasma",
        "CLAUDE.md da raiz",
    ] {
        assert!(erros.contains(esperado), "{esperado}: {erros}");
    }
    p.mexer(|r, _| escrever(r, "produtos/catalogo.json", "{ruim"));
    p.passo("conferir", "", &[]);
    p.mexer(|r, _| escrever(r, "produtos/catalogo.json", "0"));
    p.passo("conferir", "", &[]);
}

#[test]
fn entradas_recusadas_igual() {
    let Some(mut p) = Par::novo("entradas") else {
        return;
    };
    let longo = "x".repeat(64);
    let emoji80 = "😀".repeat(40);
    let emoji81 = format!("{}a", "😀".repeat(40));
    let casos: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("produto", vec![("slug", "../x")]),
        ("produto", vec![("slug", "README")]),
        ("produto", vec![("slug", "readme")]),
        ("produto", vec![("slug", "con")]),
        ("produto", vec![("slug", "com1")]),
        ("produto", vec![("slug", "lpt9")]),
        ("produto", vec![("slug", "-a")]),
        ("produto", vec![("slug", longo.as_str())]),
        ("produto", vec![("slug", &longo[..63])]),
        ("produto", vec![("slug", "ok"), ("tipo", "alias")]),
        ("produto", vec![("slug", "  ok\t")]),
        ("produto", vec![("slug", "o{{k}}")]),
        ("produto", vec![("slug", "ok"), ("nome", emoji80.as_str())]),
        ("produto", vec![("slug", "ok"), ("nome", emoji81.as_str())]),
        ("produto", vec![("slug", "ok"), ("nome", "   ")]),
        ("produto", vec![]),
        ("marca", vec![("slug", "logos")]),
        ("marca", vec![("slug", "_superado")]),
        ("marca", vec![("slug", "design-guide")]),
        ("base", vec![]),
        ("base", vec![("empresa", " \u{feff} ")]),
        ("base", vec![("empresa", "A {{dono}}\nB")]),
        (
            "base",
            vec![("empresa", "{{{x}}} \u{7f}y\u{85}"), ("dono", "")],
        ),
        ("xyz", vec![("slug", "a")]),
    ];
    for (parte, dados) in casos {
        p.passo("planejar", parte, &dados);
    }
    let r = p.passo("planejar", "base", &[("empresa", "A {{dono}}\nB")]);
    assert_eq!(r["ok"]["vars"]["empresa"], json!("A dono B"));
}
