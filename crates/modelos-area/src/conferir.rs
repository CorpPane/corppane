use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::erro::Erro;
use crate::js;
use crate::modelo::{Modelo, validar_caminho};
use crate::plano::{NoDisco, ler_sem_atalho, no_disco, validar_raiz};

/// Resultado do conferir: `faltas` (o que falta da base) e `erros` (divergências) fazem o
/// conferir "não passar"; `contagem` é quantos itens de cada `kind` o catálogo tem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conferencia {
    pub destino: PathBuf,
    pub faltas: Vec<String>,
    pub erros: Vec<String>,
    /// Na ordem em que o catálogo cita cada `kind`.
    pub contagem: Vec<(String, u64)>,
}

impl Conferencia {
    pub fn em_dia(&self) -> bool {
        self.faltas.is_empty() && self.erros.is_empty()
    }

    pub fn para_json(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "destino".into(),
            self.destino.to_string_lossy().into_owned().into(),
        );
        m.insert("faltas".into(), self.faltas.clone().into());
        m.insert("erros".into(), self.erros.clone().into());
        m.insert(
            "contagem".into(),
            Value::Object(
                self.contagem
                    .iter()
                    .map(|(k, n)| (k.clone(), Value::from(*n)))
                    .collect(),
            ),
        );
        Value::Object(m)
    }
}

/// O `kind` de uma entrada como o JavaScript o escreve num texto (`String(e.kind)`), e se ele é
/// mesmo um texto (só texto casa com as chaves de `_kinds`).
fn kind_de(e: &Value) -> (String, Option<&str>) {
    match e.get("kind") {
        None => ("undefined".to_string(), None),
        Some(Value::String(s)) => (s.clone(), Some(s.as_str())),
        Some(outro) => (js::como_texto(outro), None),
    }
}

/// Confere a organização (só leitura): o que falta da base, `CLAUDE.md` da raiz e catálogo contra
/// o disco. Não segue atalho: arquivo atrás de atalho conta como ausente.
pub fn conferir(modelo: &Modelo, raiz: &Path) -> Result<Conferencia, Erro> {
    validar_raiz(raiz)?;
    let mut faltas = Vec::new();
    let mut erros = Vec::new();
    for pasta in &modelo.base.pastas {
        let c = validar_caminho(pasta)?;
        if no_disco(raiz, &c) != NoDisco::Pasta {
            faltas.push(format!("{pasta}/"));
        }
    }
    for a in &modelo.base.arquivos {
        let c = validar_caminho(&a.caminho)?;
        if no_disco(raiz, &c) != NoDisco::Arquivo {
            faltas.push(a.caminho.clone());
        }
    }

    let claude = ler_sem_atalho(raiz, "CLAUDE.md")?;
    if ler_sem_atalho(raiz, "AGENTS.md")?.is_some()
        && claude.as_deref().map(js::trim) != Some("@AGENTS.md")
    {
        erros.push("CLAUDE.md da raiz tem que conter só \"@AGENTS.md\"".to_string());
    }

    let mut contagem: Vec<(String, u64)> = Vec::new();
    let cat_texto = ler_sem_atalho(raiz, "produtos/catalogo.json")?;
    if let Some(cat_texto) = cat_texto
        && no_disco(raiz, "produtos") == NoDisco::Pasta
    {
        let cat = match serde_json::from_str::<Value>(&cat_texto) {
            Ok(v) => Some(js::normalizar(v)),
            Err(e) => {
                erros.push(format!("produtos/catalogo.json inválido: {e}"));
                None
            }
        };
        if let Some(cat) = cat.filter(|c| js::verdadeiro(Some(c))) {
            let itens_obj = js::como_objeto(cat.get("itens"));
            let itens = &itens_obj;
            let kinds: Vec<String> = js::chaves(&js::como_objeto(cat.get("_kinds")));
            let dir = raiz.join("produtos");
            let mut ents: Vec<(String, fs::FileType)> = Vec::new();
            for ent in fs::read_dir(&dir).map_err(|e| Erro::io(dir.to_string_lossy(), e))? {
                let ent = ent.map_err(|e| Erro::io(dir.to_string_lossy(), e))?;
                let tipo = ent
                    .file_type()
                    .map_err(|e| Erro::io(ent.path().to_string_lossy(), e))?;
                ents.push((ent.file_name().to_string_lossy().into_owned(), tipo));
            }
            ents.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let pastas: Vec<&str> = ents
                .iter()
                .filter(|(_, t)| t.is_dir() || t.is_symlink())
                .map(|(n, _)| n.as_str())
                .filter(|n| !n.starts_with('.') && !n.starts_with('_'))
                .collect();
            let docs: Vec<&str> = ents
                .iter()
                .filter(|(n, t)| t.is_file() && n.ends_with(".md") && n != "README.md")
                .filter_map(|(n, _)| n.strip_suffix(".md"))
                .collect();
            for d in &pastas {
                if !itens.contains_key(*d) {
                    erros.push(format!("pasta sem entrada no catálogo: produtos/{d}/"));
                }
            }
            for d in &docs {
                if !itens.contains_key(*d) {
                    erros.push(format!("doc sem entrada no catálogo: produtos/{d}.md"));
                }
            }
            let tem_pasta = |s: &str| pastas.contains(&s);
            let tem_doc = |s: &str| docs.contains(&s);
            for slug in js::chaves(itens) {
                let Some(e) = itens.get(&slug) else { continue };
                let (kind, kind_texto) = kind_de(e);
                match contagem.iter_mut().find(|(k, _)| *k == kind) {
                    Some(par) => par.1 += 1,
                    None => contagem.push((kind.clone(), 1)),
                }
                if !kinds.is_empty() && !kind_texto.is_some_and(|k| kinds.iter().any(|x| x == k)) {
                    erros.push(format!("{slug}: kind \"{kind}\" fora de _kinds"));
                }
                if !tem_pasta(&slug) && !tem_doc(&slug) {
                    erros.push(format!("entrada fantasma (sem pasta nem doc): {slug}"));
                }
                let canonical = e.get("canonical");
                if js::verdadeiro(canonical) {
                    let alvo = canonical.map(js::como_texto).unwrap_or_default();
                    if !itens.contains_key(&alvo) {
                        erros.push(format!(
                            "{slug}: canonical \"{alvo}\" não existe no catálogo"
                        ));
                    }
                }
                if matches!(canonical, Some(Value::String(s)) if *s == slug) {
                    erros.push(format!("{slug}: canonical aponta pra si mesmo"));
                }
                if matches!(kind_texto, Some("alias" | "arquivado")) && !js::verdadeiro(canonical) {
                    erros.push(format!("{slug}: kind {kind} exige canonical"));
                }
                if matches!(kind_texto, Some("product" | "component")) && tem_pasta(&slug) {
                    if !tem_doc(&slug) {
                        erros.push(format!(
                            "{slug}: falta produtos/{slug}.md (negócio e estado)"
                        ));
                    }
                    let prod = raiz.join("produtos");
                    if no_disco(&prod, &format!("{slug}/AGENTS.md")) == NoDisco::Arquivo
                        && no_disco(&prod, &format!("{slug}/CLAUDE.md")) != NoDisco::Arquivo
                    {
                        erros.push(format!(
                            "{slug}: tem AGENTS.md e falta CLAUDE.md (@AGENTS.md)"
                        ));
                    }
                }
            }
        }
    }
    Ok(Conferencia {
        destino: raiz.to_path_buf(),
        faltas,
        erros,
        contagem,
    })
}
