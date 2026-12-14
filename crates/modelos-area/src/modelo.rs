use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::erro::Erro;
use crate::js;

macro_rules! casa {
    ($($rel:literal),* $(,)?) => {
        &[$(($rel, include_str!(concat!("../../../dados/modelos-area/casa/", $rel)))),*]
    };
}

/// Os arquivos do modelo "casa" embutidos no binário (caminho relativo à pasta do modelo).
/// O teste `modelo_embutido_igual_a_pasta` falha se a pasta `dados/modelos-area/casa/` ganhar ou
/// perder arquivo sem esta lista acompanhar.
pub(crate) const CASA: &[(&str, &str)] = casa![
    "modelo.json",
    "base/AGENTS.md",
    "base/gitignore",
    "base/_contexto/empresa.md",
    "base/_contexto/preferencias.md",
    "base/_contexto/estrategia.md",
    "base/_contexto/agora.md",
    "base/_contexto/historico/README.md",
    "base/marca/README.md",
    "base/marca/design-guide.md",
    "base/marca/_superado/README.md",
    "base/produtos/README.md",
    "base/produtos/catalogo.json",
    "base/operacao/README.md",
    "base/operacao/regras-da-casa.md",
    "base/operacao/tarefas/README.md",
    "base/operacao/memoria/episodios/README.md",
    "base/conteudo/publicacoes/README.md",
    "base/dados/README.md",
    "base/scripts/README.md",
    "partes/produto/AGENTS.md",
    "partes/produto/produto.md",
    "partes/marca/README.md",
    "partes/marca/design-guide.md",
];

const FORMATO: &str = "estrutura-casa/1";
const RESERVADOS_SLUG: [&str; 4] = ["readme", "catalogo", "agents", "claude"];

/// Dia da montagem, para a variável `data` (DD/MM/AAAA). Quem chama decide o fuso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Data {
    pub dia: u8,
    pub mes: u8,
    pub ano: i32,
}

impl Data {
    pub fn br(&self) -> String {
        format!("{:02}/{:02}/{}", self.dia, self.mes, self.ano)
    }
}

/// Declaração de uma variável do modelo.
#[derive(Debug, Clone, Deserialize)]
pub struct Variavel {
    #[serde(default)]
    pub rotulo: String,
    #[serde(default)]
    pub obrigatoria: bool,
    #[serde(default)]
    pub padrao: Option<Value>,
    #[serde(default)]
    pub padrao_de: Option<String>,
    #[serde(default)]
    pub max: Option<u64>,
    #[serde(default)]
    pub formato: Option<String>,
    #[serde(default)]
    pub opcoes: Option<Vec<String>>,
    #[serde(default)]
    pub reservados: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ArquivoModelo {
    pub caminho: String,
    #[serde(default)]
    pub de: Option<String>,
    #[serde(default)]
    pub texto: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RegistroModelo {
    pub arquivo: String,
    pub base: String,
    pub objeto: String,
    pub chave: String,
    pub valor: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct IndiceModelo {
    pub arquivo: String,
    pub marcador: String,
    pub linha: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ParteJson {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    descricao: Option<String>,
    #[serde(default)]
    variaveis: Map<String, Value>,
    #[serde(default)]
    pastas: Vec<String>,
    #[serde(default)]
    arquivos: Vec<ArquivoModelo>,
    #[serde(default)]
    registros: Vec<RegistroModelo>,
    #[serde(default)]
    indices: Vec<IndiceModelo>,
}

#[derive(Debug, Clone, Deserialize)]
struct ModeloJson {
    formato: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(flatten)]
    base: ParteJson,
    #[serde(default)]
    partes: Map<String, Value>,
}

/// Uma parte do modelo: a base (a pasta inteira) ou uma peça que se acrescenta depois
/// (`produto`, `marca`).
#[derive(Debug, Clone)]
pub struct Parte {
    pub nome: Option<String>,
    pub descricao: Option<String>,
    /// Na ordem do arquivo: `padrao_de` só enxerga as declaradas antes.
    pub variaveis: Vec<(String, Variavel)>,
    pub(crate) pastas: Vec<String>,
    pub(crate) arquivos: Vec<ArquivoModelo>,
    pub(crate) registros: Vec<RegistroModelo>,
    pub(crate) indices: Vec<IndiceModelo>,
}

impl Parte {
    fn de_json(p: ParteJson) -> Result<Parte, Erro> {
        let mut variaveis = Vec::with_capacity(p.variaveis.len());
        for (nome, v) in p.variaveis {
            let d: Variavel = serde_json::from_value(v)
                .map_err(|e| Erro::Modelo(format!("variável {nome} ilegível: {e}")))?;
            variaveis.push((nome, d));
        }
        Ok(Parte {
            nome: p.nome,
            descricao: p.descricao,
            variaveis,
            pastas: p.pastas,
            arquivos: p.arquivos,
            registros: p.registros,
            indices: p.indices,
        })
    }
}

#[derive(Debug, Clone)]
enum Fonte {
    Embutida(&'static [(&'static str, &'static str)]),
    Pasta(PathBuf),
}

/// Um modelo de pastas lido (`modelo.json` e os textos que ele cita).
#[derive(Debug, Clone)]
pub struct Modelo {
    pub id: Option<String>,
    pub nome: Option<String>,
    pub descricao: Option<String>,
    pub base: Parte,
    /// Na ordem do arquivo.
    pub partes: Vec<(String, Parte)>,
    fonte: Fonte,
}

impl Modelo {
    /// O modelo "casa", embutido no binário.
    pub fn casa() -> Result<Modelo, Erro> {
        let texto = CASA
            .iter()
            .find(|(rel, _)| *rel == "modelo.json")
            .map(|(_, t)| *t)
            .ok_or_else(|| Erro::Modelo("modelo embutido sem modelo.json".to_string()))?;
        Modelo::de_texto(texto, Fonte::Embutida(CASA))
    }

    /// Um modelo numa pasta (`<dir>/modelo.json` e os textos relativos a ela).
    pub fn ler_pasta(dir: &Path) -> Result<Modelo, Erro> {
        let arq = dir.join("modelo.json");
        let texto = fs::read_to_string(&arq).map_err(|e| {
            Erro::Modelo(format!("modelo ilegível em {}: {e}", arq.to_string_lossy()))
        })?;
        Modelo::de_texto(&texto, Fonte::Pasta(dir.to_path_buf()))
    }

    fn de_texto(texto: &str, fonte: Fonte) -> Result<Modelo, Erro> {
        let m: ModeloJson = serde_json::from_str(texto)
            .map_err(|e| Erro::Modelo(format!("modelo ilegível: {e}")))?;
        let formato = m.formato.unwrap_or_default();
        if formato != FORMATO {
            return Err(Erro::Modelo(format!(
                "formato de modelo não suportado: {formato}"
            )));
        }
        let mut partes = Vec::with_capacity(m.partes.len());
        for (id, v) in m.partes {
            let p: ParteJson = serde_json::from_value(v)
                .map_err(|e| Erro::Modelo(format!("parte {id} ilegível: {e}")))?;
            partes.push((id, Parte::de_json(p)?));
        }
        let nome = m.base.nome.clone();
        let descricao = m.base.descricao.clone();
        Ok(Modelo {
            id: m.id,
            nome,
            descricao,
            base: Parte::de_json(m.base)?,
            partes,
            fonte,
        })
    }

    /// A parte pelo nome: `base` ou uma das `partes`.
    pub fn parte(&self, nome: &str) -> Result<&Parte, Erro> {
        if nome == "base" {
            return Ok(&self.base);
        }
        self.partes
            .iter()
            .find(|(id, _)| id == nome)
            .map(|(_, p)| p)
            .ok_or_else(|| Erro::Uso(format!("parte desconhecida: {nome}")))
    }

    /// O texto de um arquivo do modelo (campo `de` ou `base`).
    pub(crate) fn conteudo(&self, de: &str) -> Result<String, Erro> {
        let rel = validar_caminho(de)?;
        match &self.fonte {
            Fonte::Embutida(lista) => lista
                .iter()
                .find(|(r, _)| *r == rel)
                .map(|(_, t)| (*t).to_string())
                .ok_or_else(|| Erro::Modelo(format!("o modelo cita {rel}, que não está embutido"))),
            Fonte::Pasta(dir) => {
                let mut p = dir.clone();
                p.extend(rel.split('/'));
                fs::read_to_string(&p).map_err(|e| Erro::io(p.to_string_lossy(), e))
            }
        }
    }
}

/// `con`, `prn`, `aux`, `nul`, `com0..9`, `lpt0..9`, sem distinguir maiúscula (só ASCII).
pub(crate) fn reservado_windows(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    match l.as_str() {
        "con" | "prn" | "aux" | "nul" => true,
        _ => {
            let b = l.as_bytes();
            b.len() == 4 && (l.starts_with("com") || l.starts_with("lpt")) && b[3].is_ascii_digit()
        }
    }
}

/// Caminho relativo, com `/`, sem `..`, `.` ou parte vazia, sem `\ : * ? " < > |` nem controle,
/// sem parte terminada em ponto ou espaço, sem nome reservado do Windows, até 240 caracteres.
pub fn validar_caminho(c: &str) -> Result<String, Erro> {
    let invalido = || Erro::Uso(format!("caminho inválido: {c}"));
    if c.is_empty() || js::tamanho(c) > 240 {
        return Err(invalido());
    }
    if c.starts_with('/')
        || c.chars().any(|ch| {
            matches!(ch, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || (ch as u32) <= 0x1f
        })
    {
        return Err(invalido());
    }
    for p in c.split('/') {
        if p.is_empty() || p == "." || p == ".." || p.ends_with('.') || p.ends_with(' ') {
            return Err(invalido());
        }
        if reservado_windows(p.split('.').next().unwrap_or("")) {
            return Err(Erro::Uso(format!("nome reservado no Windows: {c}")));
        }
    }
    Ok(c.to_string())
}

fn eh_slug(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Tira `{{` e `}}` numa passada da esquerda pra direita (como `replace(/\{\{|\}\}/g, '')`).
fn sem_chaves_duplas(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut resto = s;
    while let Some(c) = resto.chars().next() {
        if resto.starts_with("{{") || resto.starts_with("}}") {
            resto = &resto[2..];
        } else {
            out.push(c);
            resto = &resto[c.len_utf8()..];
        }
    }
    out
}

/// As variáveis resolvidas, `data` primeiro, na ordem da declaração.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars(pub Vec<(String, String)>);

impl Vars {
    pub fn get(&self, nome: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == nome)
            .map(|(_, v)| v.as_str())
    }

    fn set(&mut self, nome: &str, valor: String) {
        if let Some(par) = self.0.iter_mut().find(|(n, _)| n == nome) {
            par.1 = valor;
        } else {
            self.0.push((nome.to_string(), valor));
        }
    }

    pub fn para_json(&self) -> Value {
        Value::Object(
            self.0
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect(),
        )
    }
}

/// Resolve as variáveis de uma parte a partir dos valores dados. Erro de uso com a mensagem pra
/// pessoa (a mesma do leitor Node).
pub(crate) fn resolver_variaveis(
    decl: &[(String, Variavel)],
    dados: &crate::Dados,
    data: Data,
) -> Result<Vars, Erro> {
    let mut v = Vars(vec![("data".to_string(), data.br())]);
    for (nome, d) in decl {
        let dado = dados.get(nome).filter(|s| !js::trim(s).is_empty());
        let bruto = match dado {
            Some(s) => s.clone(),
            None => {
                if let Some(pd) = &d.padrao_de {
                    match v.get(pd) {
                        Some(x) => x.to_string(),
                        None => dados
                            .get(pd)
                            .cloned()
                            .unwrap_or_else(|| "undefined".to_string()),
                    }
                } else if let Some(p) = &d.padrao {
                    js::como_texto(p)
                } else if d.obrigatoria {
                    return Err(Erro::Uso(format!("falta --{nome} ({})", d.rotulo)));
                } else {
                    String::new()
                }
            }
        };
        let limpo: String = bruto
            .chars()
            .map(|c| {
                if (c as u32) <= 0x1f || c == '\u{7f}' {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let val = js::trim(&sem_chaves_duplas(&limpo)).to_string();
        if let Some(max) = d.max
            && max > 0
            && js::tamanho(&val) as u64 > max
        {
            return Err(Erro::Uso(format!("--{nome} passa de {max} caracteres")));
        }
        if d.formato.as_deref() == Some("slug") {
            if !eh_slug(&val) {
                return Err(Erro::Uso(format!(
                    "--{nome} \"{val}\": use letras minúsculas, números e hífen (ex.: meu-produto)"
                )));
            }
            if RESERVADOS_SLUG.contains(&val.as_str())
                || d.reservados.contains(&val)
                || reservado_windows(&val)
            {
                return Err(Erro::Uso(format!("--{nome} \"{val}\" é reservado")));
            }
        }
        if let Some(opcoes) = &d.opcoes
            && !opcoes.contains(&val)
        {
            return Err(Erro::Uso(format!(
                "--{nome} \"{val}\": use {}",
                opcoes.join(", ")
            )));
        }
        v.set(nome, val);
    }
    Ok(v)
}

/// Troca `{{nome}}` pelo valor. Variável que a parte não declara é erro do modelo: nunca sai
/// `{{x}}` no arquivo.
pub(crate) fn preencher(texto: &str, vars: &Vars) -> Result<String, Erro> {
    let mut out = String::with_capacity(texto.len());
    let mut resto = texto;
    while let Some(c) = resto.chars().next() {
        if let Some(depois) = resto.strip_prefix("{{") {
            let fim = depois
                .bytes()
                .take_while(|b| b.is_ascii_lowercase() || *b == b'_')
                .count();
            if fim > 0 && depois[fim..].starts_with("}}") {
                let nome = &depois[..fim];
                let valor = vars.get(nome).ok_or_else(|| {
                    Erro::Uso(format!(
                        "modelo usa {{{{{nome}}}}}, que não é variável desta parte"
                    ))
                })?;
                out.push_str(valor);
                resto = &depois[fim + 2..];
                continue;
            }
        }
        out.push(c);
        resto = &resto[c.len_utf8()..];
    }
    Ok(out)
}
