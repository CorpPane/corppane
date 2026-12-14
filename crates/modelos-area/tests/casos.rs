#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Os casos de `scripts/montar-estrutura.test.mjs` (leitor Node de referência), no leitor Rust,
//! e o que só o núcleo precisa (modelo embutido, raiz canônica, disco que muda entre o plano e o
//! aplicar).

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use nucleo_modelos_area::{
    Dados, Data, Erro, Estado, Modelo, Plano, TipoItem, aplicar, conferir, inserir_no_indice,
    planejar, registrar, tem_linha, validar_caminho, validar_raiz,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const DIA: Data = Data {
    dia: 4,
    mes: 12,
    ano: 2026,
};

fn tmp() -> (TempDir, PathBuf) {
    let t = TempDir::new().unwrap();
    let p = fs::canonicalize(t.path()).unwrap();
    (t, p)
}

fn dados(pares: &[(&str, &str)]) -> Dados {
    pares
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn ler(d: &Path, c: &str) -> String {
    fs::read_to_string(d.join(c)).unwrap()
}

fn modelo() -> Modelo {
    Modelo::casa().unwrap()
}

fn plano(m: &Modelo, parte: &str, pares: &[(&str, &str)], d: &Path) -> Plano {
    planejar(m, parte, &dados(pares), d, DIA).unwrap()
}

fn montar(d: &Path) -> Plano {
    let m = modelo();
    aplicar(plano(
        &m,
        "base",
        &[("empresa", "Loja da Ana"), ("dono", "Ana")],
        d,
    ))
    .unwrap()
}

fn criados(p: &Plano) -> usize {
    p.itens
        .iter()
        .filter(|i| i.estado == Estado::Criado)
        .count()
}

#[test]
fn iniciar_monta_a_base_e_preenche_as_variaveis() {
    let (_t, d) = tmp();
    let r = montar(&d);
    assert_eq!(r.aplicado, Some(true));
    assert!(ler(&d, "AGENTS.md").starts_with("# Loja da Ana: instruções da pasta"));
    assert_eq!(ler(&d, "CLAUDE.md"), "@AGENTS.md\n");
    assert!(ler(&d, "_contexto/agora.md").contains("**04/12/2026:**"));
    assert!(ler(&d, "_contexto/empresa.md").contains("Quem toca:** Ana"));
    for c in [
        "marca/logos",
        "operacao/tarefas/prontas",
        "conteudo/publicacoes",
        ".claude/skills",
    ] {
        assert!(d.join(c).is_dir(), "{c}");
    }
    // O leitor do núcleo não copia o script nem o modelo pra pasta (isso é só do `iniciar` do Node).
    assert!(!d.join("scripts/montar-estrutura.mjs").exists());
    assert!(!d.join("templates/estrutura-casa").exists());
    for f in r.itens.iter().filter(|i| i.tipo == TipoItem::Arquivo) {
        assert!(!ler(&d, &f.caminho).contains("{{"), "{}", f.caminho);
    }
    let c = conferir(&modelo(), &d).unwrap();
    assert!(c.em_dia(), "{c:?}");
    assert!(c.contagem.is_empty());
}

#[test]
fn nunca_sobrescreve() {
    let (_t, d) = tmp();
    montar(&d);
    fs::write(d.join("AGENTS.md"), "meu").unwrap();
    let r = montar(&d);
    assert_eq!(criados(&r), 0);
    assert_eq!(ler(&d, "AGENTS.md"), "meu");
}

#[test]
fn produto_catalogo_em_ordem_e_linha_no_mapa_uma_vez_so() {
    let (_t, d) = tmp();
    let m = modelo();
    montar(&d);
    aplicar(plano(&m, "produto", &[("slug", "zeta")], &d)).unwrap();
    aplicar(plano(
        &m,
        "produto",
        &[("slug", "alfa"), ("nome", "Alfa App"), ("tipo", "plan")],
        &d,
    ))
    .unwrap();
    let r = aplicar(plano(&m, "produto", &[("slug", "alfa")], &d)).unwrap();
    assert_eq!(criados(&r), 0);
    let cat: Value = serde_json::from_str(&ler(&d, "produtos/catalogo.json")).unwrap();
    let chaves: Vec<&String> = cat["itens"].as_object().unwrap().keys().collect();
    assert_eq!(chaves, ["alfa", "zeta"]);
    assert_eq!(cat["itens"]["alfa"], json!({ "kind": "plan" }));
    assert_eq!(ler(&d, "produtos/alfa/CLAUDE.md"), "@AGENTS.md\n");
    assert!(ler(&d, "produtos/alfa.md").starts_with("# Alfa App"));
    assert_eq!(ler(&d, "produtos/README.md").split("`alfa/`").count(), 2);
    let c = conferir(&m, &d).unwrap();
    assert!(c.erros.is_empty(), "{:?}", c.erros);
    assert!(c.contagem.contains(&("product".to_string(), 1)));
}

#[test]
fn marca_separada_entra_nos_dois_indices() {
    let (_t, d) = tmp();
    montar(&d);
    aplicar(plano(
        &modelo(),
        "marca",
        &[("slug", "kids"), ("nome", "Linha Kids")],
        &d,
    ))
    .unwrap();
    let t = ler(&d, "marca/README.md");
    assert!(t.contains("| Identidade de Linha Kids | `kids/`"));
    assert!(t.contains("| `kids/` | marca separada: Linha Kids"));
    assert!(d.join("marca/kids/design-guide.md").is_file());
}

#[test]
fn conflito_nao_escreve_nada_arquivo_no_lugar_de_pasta_e_atalho() {
    let (_t, d) = tmp();
    fs::write(d.join("marca"), "x").unwrap();
    let r = aplicar(plano(&modelo(), "base", &[("empresa", "X")], &d)).unwrap();
    assert_eq!(r.aplicado, Some(false));
    assert!(!d.join("AGENTS.md").exists());

    let (_t2, d2) = tmp();
    let (_t3, fora) = tmp();
    symlink(&fora, d2.join("produtos")).unwrap();
    let r2 = aplicar(plano(&modelo(), "base", &[("empresa", "X")], &d2)).unwrap();
    assert_eq!(r2.aplicado, Some(false));
    assert!(r2.itens.iter().any(|i| i.estado == Estado::Conflito
        && i.motivo.as_deref().is_some_and(|m| m.contains("atalho"))));
    assert_eq!(fs::read_dir(&fora).unwrap().count(), 0);
}

#[test]
fn catalogo_invalido_e_conflito_e_fica_intacto() {
    let (_t, d) = tmp();
    montar(&d);
    fs::write(d.join("produtos/catalogo.json"), "{ruim").unwrap();
    let r = aplicar(plano(&modelo(), "produto", &[("slug", "app")], &d)).unwrap();
    assert_eq!(r.aplicado, Some(false));
    assert_eq!(ler(&d, "produtos/catalogo.json"), "{ruim");
    assert!(!d.join("produtos/app").exists());
}

#[test]
fn conferir_acusa_pasta_sem_entrada_entrada_fantasma_e_claude_torto() {
    let (_t, d) = tmp();
    montar(&d);
    fs::create_dir(d.join("produtos/solto")).unwrap();
    let mut cat: Value = serde_json::from_str(&ler(&d, "produtos/catalogo.json")).unwrap();
    cat["itens"]["fantasma"] = json!({ "kind": "product" });
    fs::write(d.join("produtos/catalogo.json"), cat.to_string()).unwrap();
    fs::write(d.join("CLAUDE.md"), "outra coisa").unwrap();
    let e = conferir(&modelo(), &d).unwrap().erros.join("\n");
    assert!(
        e.contains("pasta sem entrada no catálogo: produtos/solto/"),
        "{e}"
    );
    assert!(
        e.contains("entrada fantasma (sem pasta nem doc): fantasma"),
        "{e}"
    );
    assert!(e.contains("CLAUDE.md da raiz"), "{e}");
}

#[test]
fn entrada_recusada() {
    let (_t, d) = tmp();
    let m = modelo();
    for pares in [
        vec![("slug", "../x")],
        vec![("slug", "README")],
        vec![("slug", "readme")],
        vec![("slug", "con")],
        vec![("slug", "ok"), ("tipo", "alias")],
    ] {
        let r = planejar(&m, "produto", &dados(&pares), &d, DIA);
        assert!(matches!(r, Err(Erro::Uso(_))), "{pares:?}");
    }
    assert!(matches!(
        planejar(&m, "marca", &dados(&[("slug", "logos")]), &d, DIA),
        Err(Erro::Uso(_))
    ));
    match planejar(&m, "base", &Dados::new(), &d, DIA) {
        Err(Erro::Uso(msg)) => assert!(msg.contains("falta --empresa"), "{msg}"),
        outro => panic!("{outro:?}"),
    }
    let r = plano(&m, "base", &[("empresa", "A {{dono}}\nB")], &d);
    let agents = r.itens.iter().find(|i| i.caminho == "AGENTS.md").unwrap();
    assert_eq!(r.vars.get("empresa"), Some("A dono B"));
    assert_eq!(agents.estado, Estado::Criar);
    assert!(matches!(
        planejar(&m, "nada", &Dados::new(), &d, DIA),
        Err(Erro::Uso(_))
    ));
}

#[test]
fn validar_caminho_e_indice() {
    for c in [
        "../a", "/a", "a//b", "a\\b", "C:/a", "a/./b", "nul.txt", "a/b.", "a/b ", "", "a\u{1}b",
    ] {
        assert!(validar_caminho(c).is_err(), "{c:?}");
    }
    assert!(validar_caminho(&"a".repeat(241)).is_err());
    assert_eq!(validar_caminho(&"a".repeat(240)).unwrap().len(), 240);
    assert_eq!(validar_caminho(".claude/skills").unwrap(), ".claude/skills");
    let t = "x\n<!-- m -->\n| A | B |\n|---|---|\n| 1 | 2 |\n\nfim";
    assert_eq!(
        inserir_no_indice(t, "<!-- m -->", "| 3 | 4 |").unwrap(),
        "x\n<!-- m -->\n| A | B |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n\nfim"
    );
    assert_eq!(inserir_no_indice(t, "<!-- outro -->", "| 3 | 4 |"), None);
    assert!(tem_linha(t, "| 1 | outro texto |"));
    let mut o: Map<String, Value> = serde_json::from_str(r#"{"b": 1, "a": 2}"#).unwrap();
    registrar(&mut o, "c", json!(3));
    assert_eq!(o.keys().collect::<Vec<_>>(), ["b", "a", "c"]);
    let mut o: Map<String, Value> = serde_json::from_str(r#"{"a": 1, "c": 2}"#).unwrap();
    registrar(&mut o, "b", json!(3));
    registrar(&mut o, "a", json!(9));
    assert_eq!(o.keys().collect::<Vec<_>>(), ["a", "b", "c"]);
    assert_eq!(o["a"], json!(1));
}

/// Os arquivos embutidos no binário são exatamente os da pasta `dados/modelos-area/casa/`.
#[test]
fn modelo_embutido_igual_a_pasta() {
    let dir = fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dados/modelos-area/casa"),
    )
    .unwrap();
    let da_pasta = Modelo::ler_pasta(&dir).unwrap();
    let embutido = modelo();
    assert_eq!(
        format!("{:?}", da_pasta.base),
        format!("{:?}", embutido.base)
    );
    assert_eq!(
        format!("{:?}", da_pasta.partes),
        format!("{:?}", embutido.partes)
    );
    // Mesmo conteúdo, arquivo por arquivo: monta com os dois e compara.
    let (_a, da) = tmp();
    let (_b, db) = tmp();
    for (m, d) in [(&da_pasta, &da), (&embutido, &db)] {
        aplicar(planejar(m, "base", &dados(&[("empresa", "E")]), d, DIA).unwrap()).unwrap();
        aplicar(planejar(m, "produto", &dados(&[("slug", "p")]), d, DIA).unwrap()).unwrap();
        aplicar(planejar(m, "marca", &dados(&[("slug", "k")]), d, DIA).unwrap()).unwrap();
    }
    let mut na_pasta: Vec<String> = Vec::new();
    fn andar(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                andar(base, &p, out);
            } else {
                out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    andar(&dir, &dir, &mut na_pasta);
    na_pasta.sort();
    // Todo arquivo da pasta é citado pelo modelo (ou é o próprio modelo.json): nada embutido sobra
    // e nada da pasta fica de fora do binário.
    let modelo_json = fs::read_to_string(dir.join("modelo.json")).unwrap();
    for rel in &na_pasta {
        assert!(
            rel == "modelo.json" || modelo_json.contains(&format!("\"{rel}\"")),
            "{rel} não é citado pelo modelo"
        );
    }
    for rel in [
        "AGENTS.md",
        "produtos/catalogo.json",
        "produtos/p/AGENTS.md",
        "produtos/p.md",
        "marca/k/README.md",
        "marca/README.md",
    ] {
        assert_eq!(ler(&da, rel), ler(&db, rel), "{rel}");
    }
}

#[test]
fn raiz_tem_que_ser_canonica_e_real() {
    let (_t, d) = tmp();
    assert!(validar_raiz(&d).is_ok());
    assert!(matches!(
        validar_raiz(Path::new("relativa")),
        Err(Erro::Raiz(_))
    ));
    assert!(matches!(validar_raiz(&d.join("x/..")), Err(Erro::Raiz(_))));
    fs::create_dir(d.join("real")).unwrap();
    symlink(d.join("real"), d.join("link")).unwrap();
    assert!(matches!(validar_raiz(&d.join("link")), Err(Erro::Raiz(_))));
    assert!(matches!(
        conferir(&modelo(), &d.join("link")),
        Err(Erro::Raiz(_))
    ));
    assert!(matches!(
        planejar(
            &modelo(),
            "base",
            &dados(&[("empresa", "X")]),
            &d.join("link"),
            DIA
        ),
        Err(Erro::Raiz(_))
    ));
}

#[test]
fn arquivo_que_aparece_entre_o_plano_e_o_aplicar_fica_como_esta() {
    let (_t, d) = tmp();
    let p = plano(&modelo(), "base", &[("empresa", "X")], &d);
    fs::write(d.join("AGENTS.md"), "apareceu").unwrap();
    let r = aplicar(p).unwrap();
    assert_eq!(ler(&d, "AGENTS.md"), "apareceu");
    let it = r.itens.iter().find(|i| i.caminho == "AGENTS.md").unwrap();
    assert_eq!(it.estado, Estado::JaExiste);
}

#[test]
fn atalho_que_aparece_entre_o_plano_e_o_aplicar_nao_e_seguido() {
    let (_t, d) = tmp();
    let (_f, fora) = tmp();
    let p = plano(&modelo(), "base", &[("empresa", "X")], &d);
    symlink(&fora, d.join("marca")).unwrap();
    let r = aplicar(p);
    assert!(matches!(r, Err(Erro::Disco(_))), "{r:?}");
    assert_eq!(fs::read_dir(&fora).unwrap().count(), 0);

    // Atalho no lugar do arquivo final: O_EXCL não segue, conta como "já existe".
    let (_t2, d2) = tmp();
    let (_f2, fora2) = tmp();
    let p = plano(&modelo(), "base", &[("empresa", "X")], &d2);
    symlink(fora2.join("alvo"), d2.join("AGENTS.md")).unwrap();
    let r = aplicar(p).unwrap();
    assert!(!fora2.join("alvo").exists());
    assert_eq!(
        r.itens
            .iter()
            .find(|i| i.caminho == "AGENTS.md")
            .unwrap()
            .estado,
        Estado::JaExiste
    );
}

#[test]
fn registro_e_indice_gravam_atomico_sem_sobra() {
    let (_t, d) = tmp();
    montar(&d);
    aplicar(plano(&modelo(), "produto", &[("slug", "app")], &d)).unwrap();
    let sobra: Vec<_> = fs::read_dir(d.join("produtos"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect();
    assert!(sobra.is_empty(), "{sobra:?}");
    assert!(ler(&d, "produtos/catalogo.json").ends_with("}\n"));
}

#[test]
fn plano_em_json_sem_o_texto_dos_arquivos() {
    let (_t, d) = tmp();
    let v = plano(&modelo(), "base", &[("empresa", "X")], &d).para_json();
    assert_eq!(v["parte"], json!("base"));
    assert_eq!(v["vars"]["data"], json!("04/12/2026"));
    assert_eq!(v["vars"]["dono"], json!("(preencher)"));
    assert!(
        v["itens"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i.get("conteudo").is_none())
    );
    assert!(v["resumo"]["criar"].as_u64().unwrap() > 20);
}
