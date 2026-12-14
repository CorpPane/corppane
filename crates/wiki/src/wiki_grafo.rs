//! Motor algorítmico puro do LLM Wiki nativo (`lib/wiki-grafo.ts`).
//!
//! Zero dependências externas extras, zero fatiamento UTF-8 por índice de byte, zero `unwrap`/`expect`/`panic!`.

use std::collections::{BTreeMap, HashMap, HashSet};

use nucleo_arquivos_eventos::texto::{cortar_chars, dia_iso_utc, sem_acento_minusculo};
use serde::{Deserialize, Serialize};

pub const TIPOS_PAGINA: &[&str] = &[
    "overview",
    "index",
    "log",
    "purpose",
    "schema",
    "entity",
    "concept",
    "source",
    "query",
    "synthesis",
    "comparison",
    "page",
];

pub const TEMPLATES_PROJETO: &[&str] = &["geral", "negocios", "pesquisa", "produto", "leitura"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ValorExtraYaml {
    Texto(String),
    Lista(Vec<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontmatterWiki {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub tags: Vec<String>,
    pub sources: Vec<String>,
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    pub extras: BTreeMap<String, ValorExtraYaml>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaginaParaGrafo {
    pub id: i64,
    pub caminho: String,
    pub slug: String,
    pub titulo: String,
    pub tipo: String,
    pub resumo: String,
    pub tags: Vec<String>,
    pub fontes: Vec<String>,
    pub links: Vec<String>,
    pub aliases: Vec<String>,
    pub palavras: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoGrafoWiki {
    pub id: String,
    pub pagina_id: i64,
    pub slug: String,
    pub titulo: String,
    pub tipo: String,
    pub palavras: i64,
    pub grau_entrada: usize,
    pub grau_saida: usize,
    pub grau: usize,
    pub comunidade: usize,
    pub fontes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SinaisAresta {
    pub link_direto: f64,
    pub sobreposicao_fontes: f64,
    pub adamic_adar: f64,
    pub afinidade_tipo: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArestaGrafoWiki {
    pub origem: String,
    pub destino: String,
    pub peso: f64,
    pub direta: bool,
    pub sinais: SinaisAresta,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComunidadeGrafoWiki {
    pub id: usize,
    pub total_nos: usize,
    pub coesao: f64,
    pub grau_interno_medio: f64,
    pub esparsa: bool,
    pub principais: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConexaoSurpreendente {
    pub origem: String,
    pub origem_titulo: String,
    pub destino: String,
    pub destino_titulo: String,
    pub peso: f64,
    pub surpresa: f64,
    pub motivos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LacunaConhecimento {
    pub categoria: String,
    pub titulo: String,
    pub detalhe: String,
    pub paginas: Vec<String>,
    pub consultas_sugeridas: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsightsGrafoWiki {
    pub conexoes_surpreendentes: Vec<ConexaoSurpreendente>,
    pub lacunas: Vec<LacunaConhecimento>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoGrafoWiki {
    pub nos: Vec<NoGrafoWiki>,
    pub arestas: Vec<ArestaGrafoWiki>,
    pub comunidades: Vec<ComunidadeGrafoWiki>,
    pub insights: InsightsGrafoWiki,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProblemaLintWiki {
    pub codigo: String,
    pub severidade: String,
    pub caminho: String,
    pub mensagem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detalhe: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HitBuscaWiki {
    pub caminho: String,
    pub titulo: String,
    pub tipo: String,
    pub resumo: String,
    pub score: f64,
    pub origem_hit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conectado_por: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trecho: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CitacaoContexto {
    pub numero: usize,
    pub caminho: String,
    pub titulo: String,
    pub tokens: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextoMontado {
    pub texto: String,
    pub citacoes: Vec<CitacaoContexto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HtmlConvertido {
    pub titulo: String,
    pub markdown: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemocaoWikilinks {
    pub texto: String,
    pub removidos: usize,
}

fn arredondar(v: f64, casas: u32) -> f64 {
    let prec = casas as usize;
    let r = format!("{v:.prec$}").parse::<f64>().unwrap_or(v);
    if r == 0.0 { 0.0 } else { r }
}

fn remover_ext_md(s: &str) -> &str {
    if s.len() >= 3 && s.as_bytes()[s.len() - 3..].eq_ignore_ascii_case(b".md") {
        &s[..s.len() - 3]
    } else {
        s
    }
}

fn dedup_preservando_ordem(itens: Vec<String>) -> Vec<String> {
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    for item in itens {
        let t = item.trim();
        if !t.is_empty() && vistos.insert(t.to_owned()) {
            saida.push(t.to_owned());
        }
    }
    saida
}

fn slugificar(texto: &str, max_len: usize) -> String {
    let norm = sem_acento_minusculo(texto);
    let mut out = String::new();
    let mut prev_hifen = true;
    for ch in norm.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_hifen = false;
        } else if !prev_hifen {
            out.push('-');
            prev_hifen = true;
        }
    }
    let trim = out.trim_matches('-');
    let cortado = cortar_chars(trim, max_len, false);
    cortado.trim_end_matches('-').to_owned()
}

// ── Normalização e slugs ────────────────────────────────────────────────────────────────────

pub fn sem_acento(s: &str) -> String {
    sem_acento_minusculo(s)
}

pub fn normalizar_slug(cru: &str) -> String {
    let sem_ext = remover_ext_md(cru);
    let base = match sem_ext.rfind('/') {
        Some(i) => &sem_ext[i + 1..],
        None => sem_ext,
    };
    let s = slugificar(base, 96);
    if s.is_empty() { "pagina".to_owned() } else { s }
}

pub fn slug_de_texto(cru: &str, fallback: &str, max_len: usize) -> String {
    let sem_ext = remover_ext_md(cru.trim());
    let s = slugificar(sem_ext, max_len.max(8));
    if s.is_empty() { fallback.to_owned() } else { s }
}

pub fn contar_palavras(texto: &str) -> i64 {
    let (_fm, corpo) = parsear_frontmatter(texto);
    corpo.split_whitespace().count() as i64
}

pub fn inferir_tipo_por_caminho(caminho: &str, tipo_frontmatter: Option<&str>) -> &'static str {
    if let Some(tf) = tipo_frontmatter {
        let norm = sem_acento(tf.trim());
        let aliased = match norm.as_str() {
            "overview" | "visao_geral" | "visao-geral" | "resumo_global" => Some("overview"),
            "index" | "indice" => Some("index"),
            "log" | "historico" => Some("log"),
            "purpose" | "proposito" => Some("purpose"),
            "schema" | "esquema" => Some("schema"),
            "entity" | "entidade" => Some("entity"),
            "concept" | "conceito" => Some("concept"),
            "source" | "fonte" => Some("source"),
            "query" | "consulta" | "pesquisa" => Some("query"),
            "synthesis" | "sintese" => Some("synthesis"),
            "comparison" | "comparacao" | "comparativo" => Some("comparison"),
            "page" | "pagina" => Some("page"),
            _ => None,
        };
        if let Some(t) = aliased {
            return t;
        }
    }
    let c = caminho.to_ascii_lowercase();
    if c == "purpose.md" {
        return "purpose";
    }
    if c == "schema.md" {
        return "schema";
    }
    if c == "wiki/overview.md" {
        return "overview";
    }
    if c == "wiki/index.md" {
        return "index";
    }
    if c == "wiki/log.md" {
        return "log";
    }
    if c.starts_with("wiki/entities/") {
        return "entity";
    }
    if c.starts_with("wiki/concepts/") {
        return "concept";
    }
    if c.starts_with("wiki/sources/") {
        return "source";
    }
    if c.starts_with("wiki/queries/") {
        return "query";
    }
    if c.starts_with("wiki/synthesis/") {
        return "synthesis";
    }
    if c.starts_with("wiki/comparisons/") {
        return "comparison";
    }
    "page"
}

// ── Frontmatter YAML ────────────────────────────────────────────────────────────────────────

fn limpar_valor_yaml(v: &str) -> String {
    let t = v.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        return t[1..t.len() - 1].replace("\\\"", "\"").replace("\\n", "\n");
    }
    t.to_owned()
}

fn parse_lista_inline_yaml(v: &str) -> Vec<String> {
    let t = v.trim();
    if t.len() < 2 || !t.starts_with('[') || !t.ends_with(']') {
        return Vec::new();
    }
    let interior = t[1..t.len() - 1].trim();
    if interior.is_empty() {
        return Vec::new();
    }
    let mut itens = Vec::new();
    let mut atual = String::new();
    let mut aspa: Option<char> = None;
    let chars: Vec<char> = interior.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(a) = aspa {
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                atual.push(chars[i]);
                i += 1;
                continue;
            }
            if ch == a {
                aspa = None;
                i += 1;
                continue;
            }
            atual.push(ch);
        } else if ch == '"' || ch == '\'' {
            aspa = Some(ch);
        } else if ch == ',' {
            let limpo = limpar_valor_yaml(&atual);
            if !limpo.is_empty() {
                itens.push(limpo);
            }
            atual.clear();
        } else {
            atual.push(ch);
        }
        i += 1;
    }
    let fim = limpar_valor_yaml(&atual);
    if !fim.is_empty() {
        itens.push(fim);
    }
    itens
}

fn separar_bloco_frontmatter(norm: &str) -> Option<(&str, &str)> {
    let resto = norm.strip_prefix("---\n")?;
    // Procura `\n---` seguido de `\n` ou fim de string
    let mut pos = 0;
    while let Some(rel) = resto[pos..].find("\n---") {
        let abs = pos + rel;
        let apos = abs + 4;
        if apos == resto.len() {
            return Some((&resto[..abs], ""));
        }
        if resto.as_bytes().get(apos) == Some(&b'\n') {
            return Some((&resto[..abs], &resto[apos + 1..]));
        }
        pos = abs + 1;
    }
    // Caso degenerado: frontmatter vazio `---\n---`
    if let Some(r2) = resto.strip_prefix("---") {
        if r2.is_empty() {
            return Some(("", ""));
        }
        if let Some(r3) = r2.strip_prefix('\n') {
            return Some(("", r3));
        }
    }
    None
}

fn chave_yaml_valida(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn parsear_frontmatter(conteudo: &str) -> (Option<FrontmatterWiki>, String) {
    let norm = conteudo.replace("\r\n", "\n");
    let Some((bloco, corpo)) = separar_bloco_frontmatter(&norm) else {
        return (None, norm);
    };

    let mut fm = FrontmatterWiki::default();
    let mut chave_lista: Option<String> = None;

    for linha in bloco.split('\n') {
        let trimmed = linha.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Item de lista: `^\s+-\s+(.+)$`
        let leading_ws = linha.len() - linha.trim_start().len();
        if leading_ws > 0
            && let Some(ref cl) = chave_lista
            && let Some(apos_traco) = linha.trim_start().strip_prefix('-')
            && !apos_traco.is_empty()
            && apos_traco.starts_with(char::is_whitespace)
        {
            let val = limpar_valor_yaml(apos_traco.trim_start());
            if !val.is_empty() {
                match cl.as_str() {
                    "tags" => fm.tags.push(val),
                    "sources" | "fontes" => fm.sources.push(val),
                    "aliases" => fm.aliases.push(val),
                    outro => {
                        let novo = match fm.extras.get(outro) {
                            Some(ValorExtraYaml::Lista(prev)) => {
                                let mut v = prev.clone();
                                v.push(val);
                                ValorExtraYaml::Lista(v)
                            }
                            _ => ValorExtraYaml::Lista(vec![val]),
                        };
                        fm.extras.insert(outro.to_owned(), novo);
                    }
                }
            }
            continue;
        }

        let Some((k_raw, v_raw)) = linha.split_once(':') else {
            chave_lista = None;
            continue;
        };
        let k_trim = k_raw.trim_end();
        if !chave_yaml_valida(k_trim) {
            chave_lista = None;
            continue;
        }
        let chave = k_trim.to_ascii_lowercase();
        let bruto = v_raw.trim();

        if bruto.is_empty() {
            chave_lista = Some(chave);
            continue;
        }
        chave_lista = None;

        if bruto.starts_with('[') && bruto.ends_with(']') {
            let lista = parse_lista_inline_yaml(bruto);
            match chave.as_str() {
                "tags" => fm.tags = lista,
                "sources" | "fontes" => fm.sources = lista,
                "aliases" => fm.aliases = lista,
                _ => {
                    fm.extras.insert(chave, ValorExtraYaml::Lista(lista));
                }
            }
        } else {
            let val = limpar_valor_yaml(bruto);
            match chave.as_str() {
                "title" | "titulo" => fm.title = Some(val),
                "type" | "tipo" => fm.r#type = Some(val),
                "summary" | "resumo" | "description" => fm.summary = Some(val),
                "updated" | "atualizado" => fm.updated = Some(val),
                "tags" => {
                    fm.tags = if val.is_empty() {
                        Vec::new()
                    } else {
                        vec![val]
                    }
                }
                "sources" | "fontes" => {
                    fm.sources = if val.is_empty() {
                        Vec::new()
                    } else {
                        vec![val]
                    }
                }
                "aliases" => {
                    fm.aliases = if val.is_empty() {
                        Vec::new()
                    } else {
                        vec![val]
                    }
                }
                _ => {
                    fm.extras.insert(chave, ValorExtraYaml::Texto(val));
                }
            }
        }
    }

    fm.tags = dedup_preservando_ordem(fm.tags);
    fm.sources = dedup_preservando_ordem(fm.sources);
    fm.aliases = dedup_preservando_ordem(fm.aliases);
    (Some(fm), corpo.to_owned())
}

pub fn escapar_yaml(s: &str) -> String {
    let precisa = s.is_empty()
        || s.trim() != s
        || s.chars().any(|c| {
            matches!(
                c,
                ':' | '#'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | '&'
                    | '*'
                    | '?'
                    | '|'
                    | '>'
                    | '!'
                    | '%'
                    | '@'
                    | '`'
                    | '\''
                    | '"'
                    | '\n'
            )
        });
    if precisa {
        let esc = s
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!("\"{esc}\"")
    } else {
        s.to_owned()
    }
}

pub fn serializar_frontmatter(fm: &FrontmatterWiki) -> String {
    let mut linhas = vec!["---".to_owned()];
    if let Some(ref t) = fm.title
        && !t.is_empty()
    {
        linhas.push(format!("title: {}", escapar_yaml(t)));
    }
    if let Some(ref ty) = fm.r#type
        && !ty.is_empty()
    {
        linhas.push(format!("type: {}", escapar_yaml(ty)));
    }
    if let Some(ref s) = fm.summary
        && !s.is_empty()
    {
        linhas.push(format!("summary: {}", escapar_yaml(s)));
    }
    if !fm.tags.is_empty() {
        let vals: Vec<String> = fm.tags.iter().map(|x| escapar_yaml(x)).collect();
        linhas.push(format!("tags: [{}]", vals.join(", ")));
    }
    if !fm.sources.is_empty() {
        linhas.push("sources:".to_owned());
        for s in &fm.sources {
            linhas.push(format!("  - {}", escapar_yaml(s)));
        }
    }
    if !fm.aliases.is_empty() {
        let vals: Vec<String> = fm.aliases.iter().map(|x| escapar_yaml(x)).collect();
        linhas.push(format!("aliases: [{}]", vals.join(", ")));
    }
    if let Some(ref u) = fm.updated
        && !u.is_empty()
    {
        linhas.push(format!("updated: {}", escapar_yaml(u)));
    }
    for (k, v) in &fm.extras {
        match v {
            ValorExtraYaml::Lista(arr) => {
                let vals: Vec<String> = arr.iter().map(|x| escapar_yaml(x)).collect();
                linhas.push(format!("{k}: [{}]", vals.join(", ")));
            }
            ValorExtraYaml::Texto(txt) => {
                linhas.push(format!("{k}: {}", escapar_yaml(txt)));
            }
        }
    }
    linhas.push("---".to_owned());
    linhas.join("\n")
}

pub fn atualizar_fontes_no_conteudo(
    conteudo: &str,
    novas_fontes: &[String],
    data_iso: &str,
) -> String {
    let (fm_opt, corpo) = parsear_frontmatter(conteudo);
    let mut fm = fm_opt.unwrap_or_default();
    fm.sources = dedup_preservando_ordem(novas_fontes.to_vec());
    fm.updated = Some(data_iso.to_owned());
    let sep = if corpo.starts_with('\n') { "" } else { "\n" };
    format!("{}\n{sep}{corpo}", serializar_frontmatter(&fm))
}

pub fn extrair_titulo_pagina(conteudo: &str, caminho: &str) -> String {
    let (fm, corpo) = parsear_frontmatter(conteudo);
    if let Some(ref t) = fm.and_then(|f| f.title)
        && !t.trim().is_empty()
    {
        return t.trim().to_owned();
    }
    for linha in corpo.lines() {
        if let Some(resto) = linha.strip_prefix('#')
            && !resto.starts_with('#')
            && resto.starts_with(char::is_whitespace)
        {
            let t = resto.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    let base = caminho.rsplit('/').next().unwrap_or(caminho);
    let sem_ext = remover_ext_md(base);
    let mut limpo = String::new();
    let mut prev_esp = false;
    for c in sem_ext.chars() {
        if c == '-' || c == '_' {
            if !prev_esp {
                limpo.push(' ');
                prev_esp = true;
            }
        } else {
            limpo.push(c);
            prev_esp = false;
        }
    }
    let t = limpo.trim();
    if t.is_empty() {
        caminho.to_owned()
    } else {
        t.to_owned()
    }
}

fn remover_marcacao_wikilink_para_resumo(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(ini) = rest.find("[[") {
        out.push_str(&rest[..ini]);
        let apos = &rest[ini + 2..];
        if let Some(fim) = apos.find("]]") {
            let miolo = &apos[..fim];
            if let Some((_esq, dir)) = miolo.split_once('|') {
                out.push_str(dir);
            } else {
                out.push_str(miolo);
            }
            rest = &apos[fim + 2..];
        } else {
            out.push_str("[[");
            rest = apos;
        }
    }
    out.push_str(rest);
    out.chars()
        .filter(|&c| !matches!(c, '*' | '_' | '`'))
        .collect()
}

pub fn extrair_resumo_pagina(conteudo: &str) -> String {
    let (fm, corpo) = parsear_frontmatter(conteudo);
    if let Some(ref s) = fm.and_then(|f| f.summary)
        && !s.trim().is_empty()
    {
        return cortar_chars(s.trim(), 280, false);
    }
    for linha in corpo.split('\n') {
        let t = linha.trim();
        if t.is_empty()
            || t.starts_with('#')
            || t.starts_with("```")
            || t.starts_with("---")
            || t.starts_with('|')
        {
            continue;
        }
        let limpo = remover_marcacao_wikilink_para_resumo(t);
        if limpo.chars().count() >= 12 {
            return cortar_chars(&limpo, 280, false);
        }
    }
    String::new()
}

// ── [[Wikilinks]] ───────────────────────────────────────────────────────────────────────────

fn eh_caminho_wiki(cru: &str) -> bool {
    let limpo_owned = cru.trim().replace('\\', "/");
    let limpo = limpo_owned.trim_start_matches('/');
    if !limpo.contains('/') || limpo.chars().any(char::is_whitespace) {
        return false;
    }
    let low = limpo.to_ascii_lowercase();
    let prefixo = [
        "wiki/",
        "raw/",
        "entities/",
        "concepts/",
        "sources/",
        "queries/",
        "synthesis/",
        "comparisons/",
    ]
    .iter()
    .any(|p| low.starts_with(p));
    prefixo || low.ends_with(".md")
}

fn caminho_canonico_wiki(cru: &str) -> String {
    let norm = cru.trim().replace('\\', "/");
    let sem_barra = norm.trim_start_matches('/');
    let low = sem_barra.to_ascii_lowercase();
    let sem_wiki = low.strip_prefix("wiki/").unwrap_or(&low);
    remover_ext_md(sem_wiki).to_owned()
}

fn remover_codigo_para_links(conteudo: &str) -> String {
    // 1. Remove blocos cercados ```...```
    let mut sem_blocos = String::with_capacity(conteudo.len());
    let mut rest = conteudo;
    while let Some(ini) = rest.find("```") {
        sem_blocos.push_str(&rest[..ini]);
        let apos = &rest[ini + 3..];
        if let Some(fim) = apos.find("```") {
            sem_blocos.push(' ');
            rest = &apos[fim + 3..];
        } else {
            sem_blocos.push_str("```");
            rest = apos;
            break;
        }
    }
    sem_blocos.push_str(rest);

    // 2. Remove código inline `...` na mesma linha
    let mut saida = String::with_capacity(sem_blocos.len());
    let mut cur = sem_blocos.as_str();
    while let Some(ini) = cur.find('`') {
        saida.push_str(&cur[..ini]);
        let apos = &cur[ini + 1..];
        if let Some(fim) = apos.find(['`', '\n']) {
            if apos.as_bytes()[fim] == b'`' && fim > 0 {
                saida.push(' ');
                cur = &apos[fim + 1..];
            } else {
                saida.push('`');
                cur = apos;
            }
        } else {
            saida.push('`');
            cur = apos;
        }
    }
    saida.push_str(cur);
    saida
}

fn parse_wikilink_no_inicio(s: &str) -> Option<(usize, &str, Option<&str>)> {
    let apos = s.strip_prefix("[[")?;
    let fim = apos.find("]]")?;
    let miolo = &apos[..fim];
    if miolo.is_empty() || miolo.contains('\n') || miolo.contains('[') {
        return None;
    }
    let (antes_pipe, rotulo) = match miolo.split_once('|') {
        Some((a, r)) => (a, Some(r)),
        None => (miolo, None),
    };
    let alvo = match antes_pipe.split_once('#') {
        Some((a, _)) => a,
        None => antes_pipe,
    };
    if alvo.is_empty() {
        return None;
    }
    Some((fim + 4, alvo, rotulo))
}

pub fn extrair_wikilinks(conteudo: &str) -> Vec<String> {
    let sem_cod = remover_codigo_para_links(conteudo);
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();
    let mut cur = sem_cod.as_str();
    while let Some(pos) = cur.find("[[") {
        let fatia = &cur[pos..];
        if let Some((consumido, alvo, _rot)) = parse_wikilink_no_inicio(fatia) {
            let t = alvo.trim();
            if !t.is_empty() && vistos.insert(t.to_owned()) {
                saida.push(t.to_owned());
            }
            cur = &fatia[consumido..];
        } else {
            cur = &fatia[2..];
        }
    }
    saida
}

pub fn remover_wikilinks_mortos(
    conteudo: &str,
    alvos_mortos: &HashSet<String>,
) -> RemocaoWikilinks {
    if alvos_mortos.is_empty() {
        return RemocaoWikilinks {
            texto: conteudo.to_owned(),
            removidos: 0,
        };
    }
    let mut mortos_exatos = HashSet::new();
    let mut mortos_slugs = HashSet::new();
    let mut mortos_caminhos = HashSet::new();
    for a in alvos_mortos {
        let limpo = a.trim();
        if limpo.is_empty() {
            continue;
        }
        mortos_exatos.insert(limpo.to_lowercase());
        if eh_caminho_wiki(limpo) {
            mortos_caminhos.insert(caminho_canonico_wiki(limpo));
            mortos_slugs.insert(normalizar_slug(limpo));
        } else {
            let s = slug_de_texto(limpo, "", 96);
            if !s.is_empty() {
                mortos_slugs.insert(s);
            }
        }
    }

    let mut removidos = 0usize;
    let mut saida = String::with_capacity(conteudo.len());
    let mut rest = conteudo;

    let processar_trecho = |trecho: &str, out: &mut String, rem: &mut usize| {
        let mut cur = trecho;
        while let Some(pos) = cur.find("[[") {
            out.push_str(&cur[..pos]);
            let fatia = &cur[pos..];
            if let Some((consumido, alvo, rotulo)) = parse_wikilink_no_inicio(fatia) {
                let limpo = alvo.trim();
                let mut morreu = mortos_exatos.contains(&limpo.to_lowercase());
                if !morreu {
                    if eh_caminho_wiki(limpo) {
                        morreu = if !mortos_caminhos.is_empty() {
                            mortos_caminhos.contains(&caminho_canonico_wiki(limpo))
                        } else {
                            mortos_slugs.contains(&normalizar_slug(limpo))
                        };
                    } else {
                        let s = slug_de_texto(limpo, "", 96);
                        morreu = !s.is_empty() && mortos_slugs.contains(&s);
                    }
                }
                if morreu {
                    *rem += 1;
                    out.push_str(rotulo.unwrap_or(alvo).trim());
                } else {
                    out.push_str(&fatia[..consumido]);
                }
                cur = &fatia[consumido..];
            } else {
                out.push_str("[[");
                cur = &fatia[2..];
            }
        }
        out.push_str(cur);
    };

    while let Some(ini) = rest.find("```") {
        processar_trecho(&rest[..ini], &mut saida, &mut removidos);
        let apos = &rest[ini + 3..];
        if let Some(fim) = apos.find("```") {
            saida.push_str(&rest[ini..ini + 3 + fim + 3]);
            rest = &apos[fim + 3..];
        } else {
            saida.push_str("```");
            rest = apos;
            break;
        }
    }
    processar_trecho(rest, &mut saida, &mut removidos);

    RemocaoWikilinks {
        texto: saida,
        removidos,
    }
}

// ── Resolvedor de [[wikilinks]] -> caminho real ─────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ResolvedorPaginas {
    por_caminho: HashMap<String, String>,
    por_slug: HashMap<String, String>,
    por_titulo: HashMap<String, String>,
}

impl ResolvedorPaginas {
    pub fn novo(paginas: &[PaginaParaGrafo]) -> Self {
        let mut por_caminho = HashMap::new();
        let mut por_slug = HashMap::new();
        let mut por_titulo = HashMap::new();

        for p in paginas {
            let c_low = p.caminho.to_lowercase();
            por_caminho.insert(c_low.clone(), p.caminho.clone());
            por_caminho.insert(remover_ext_md(&c_low).to_owned(), p.caminho.clone());
            if let Some(sem_wiki) = c_low.strip_prefix("wiki/") {
                por_caminho.insert(sem_wiki.to_owned(), p.caminho.clone());
                por_caminho.insert(remover_ext_md(sem_wiki).to_owned(), p.caminho.clone());
            }
            por_slug
                .entry(p.slug.clone())
                .or_insert_with(|| p.caminho.clone());
            let t_norm = sem_acento(p.titulo.trim());
            if !t_norm.is_empty() {
                por_titulo
                    .entry(t_norm)
                    .or_insert_with(|| p.caminho.clone());
            }
            for al in &p.aliases {
                let a_norm = sem_acento(al.trim());
                if !a_norm.is_empty() {
                    por_titulo
                        .entry(a_norm)
                        .or_insert_with(|| p.caminho.clone());
                }
                let a_slug = slug_de_texto(al, "", 96);
                if !a_slug.is_empty() {
                    por_slug.entry(a_slug).or_insert_with(|| p.caminho.clone());
                }
            }
        }

        Self {
            por_caminho,
            por_slug,
            por_titulo,
        }
    }

    pub fn resolver(&self, alvo: &str) -> Option<&str> {
        let norm = alvo.trim().replace('\\', "/");
        let limpo = norm.trim_start_matches('/');
        if limpo.is_empty() {
            return None;
        }
        let low = limpo.to_lowercase();
        let slug_alvo = if eh_caminho_wiki(limpo) {
            normalizar_slug(limpo)
        } else {
            slug_de_texto(limpo, "", 96)
        };
        self.por_caminho
            .get(&low)
            .or_else(|| self.por_caminho.get(remover_ext_md(&low)))
            .or_else(|| self.por_titulo.get(&sem_acento(limpo)))
            .or_else(|| {
                if slug_alvo.is_empty() {
                    None
                } else {
                    self.por_slug.get(&slug_alvo)
                }
            })
            .map(String::as_str)
    }
}

// ── Grafo de Conhecimento (4 sinais) + Louvain + Insights ───────────────────────────────────

const PESO_LINK_DIRETO: f64 = 3.0;
const PESO_SOBREPOSICAO_FONTES: f64 = 4.0;
const PESO_ADAMIC_ADAR: f64 = 1.5;
const BONUS_AFINIDADE_TIPO: f64 = 1.0;

pub fn detectar_comunidades_louvain(
    ids: &[String],
    arestas: &[ArestaGrafoWiki],
    graus_por_no: &HashMap<String, usize>,
    titulo_por_no: &HashMap<String, String>,
) -> (HashMap<String, usize>, Vec<ComunidadeGrafoWiki>) {
    let mut atribuicao = HashMap::new();
    if ids.is_empty() {
        return (atribuicao, Vec::new());
    }

    let mut adj: HashMap<&str, BTreeMap<&str, f64>> = HashMap::new();
    for id in ids {
        adj.insert(id.as_str(), BTreeMap::new());
    }
    let mut m2 = 0.0f64;
    for a in arestas {
        if a.origem == a.destino || a.peso <= 0.0 {
            continue;
        }
        if let Some(m) = adj.get_mut(a.origem.as_str()) {
            *m.entry(a.destino.as_str()).or_insert(0.0) += a.peso;
        }
        if let Some(m) = adj.get_mut(a.destino.as_str()) {
            *m.entry(a.origem.as_str()).or_insert(0.0) += a.peso;
        }
        m2 += 2.0 * a.peso;
    }

    let mut com: HashMap<&str, usize> = HashMap::new();
    let mut ki: HashMap<&str, f64> = HashMap::new();
    let mut tot: HashMap<usize, f64> = HashMap::new();
    for (idx, id) in ids.iter().enumerate() {
        com.insert(id.as_str(), idx);
        let soma: f64 = adj
            .get(id.as_str())
            .map(|v| v.values().copied().sum())
            .unwrap_or(0.0);
        ki.insert(id.as_str(), soma);
        tot.insert(idx, soma);
    }

    if m2 > 0.0 {
        for _passo in 0..18 {
            let mut mudou = false;
            for id in ids {
                let u = id.as_str();
                let Some(viz) = adj.get(u) else {
                    continue;
                };
                if viz.is_empty() {
                    continue;
                }
                let c_atual = com.get(u).copied().unwrap_or(0);
                let k_u = ki.get(u).copied().unwrap_or(0.0);
                *tot.entry(c_atual).or_insert(0.0) -= k_u;

                let mut peso_por_com: BTreeMap<usize, f64> = BTreeMap::new();
                for (&v, &w) in viz {
                    let cv = com.get(v).copied().unwrap_or(0);
                    *peso_por_com.entry(cv).or_insert(0.0) += w;
                }

                let mut melhor_c = c_atual;
                let mut melhor_ganho = 0.0f64;
                let k_in_atual = peso_por_com.get(&c_atual).copied().unwrap_or(0.0);
                let tot_atual = tot.get(&c_atual).copied().unwrap_or(0.0);
                let base_atual = k_in_atual - (tot_atual * k_u) / m2;

                for (&c_cand, &k_in) in &peso_por_com {
                    let tot_cand = tot.get(&c_cand).copied().unwrap_or(0.0);
                    let ganho = (k_in - (tot_cand * k_u) / m2) - base_atual;
                    if ganho > melhor_ganho + 1e-9
                        || ((ganho - melhor_ganho).abs() <= 1e-9
                            && c_cand < melhor_c
                            && ganho > 1e-9)
                    {
                        melhor_ganho = ganho;
                        melhor_c = c_cand;
                    }
                }

                com.insert(u, melhor_c);
                *tot.entry(melhor_c).or_insert(0.0) += k_u;
                if melhor_c != c_atual {
                    mudou = true;
                }
            }
            if !mudou {
                break;
            }
        }
    }

    let mut membros: HashMap<usize, Vec<String>> = HashMap::new();
    for id in ids {
        let c = com.get(id.as_str()).copied().unwrap_or(0);
        membros.entry(c).or_default().push(id.clone());
    }
    let mut ordenadas: Vec<(usize, Vec<String>)> = membros.into_iter().collect();
    ordenadas.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

    let mut comunidades = Vec::with_capacity(ordenadas.len());
    for (novo_id, (_, mut lista)) in ordenadas.into_iter().enumerate() {
        let conj: HashSet<&str> = lista.iter().map(String::as_str).collect();
        let mut arestas_internas = 0usize;
        for a in arestas {
            if conj.contains(a.origem.as_str())
                && conj.contains(a.destino.as_str())
                && a.origem != a.destino
            {
                arestas_internas += 1;
            }
        }
        let n = lista.len();
        let possiveis = if n > 1 { (n * (n - 1)) / 2 } else { 0 };
        let coesao = if possiveis > 0 {
            arredondar((arestas_internas as f64) / (possiveis as f64), 3)
        } else {
            0.0
        };
        let grau_interno_medio = if n > 0 {
            arredondar((2.0 * (arestas_internas as f64)) / (n as f64), 2)
        } else {
            0.0
        };
        lista.sort_by(|a, b| {
            let ga = graus_por_no.get(a).copied().unwrap_or(0);
            let gb = graus_por_no.get(b).copied().unwrap_or(0);
            gb.cmp(&ga).then_with(|| a.cmp(b))
        });
        let principais: Vec<String> = lista
            .iter()
            .take(3)
            .map(|id| titulo_por_no.get(id).cloned().unwrap_or_else(|| id.clone()))
            .collect();
        for id in &lista {
            atribuicao.insert(id.clone(), novo_id);
        }
        comunidades.push(ComunidadeGrafoWiki {
            id: novo_id,
            total_nos: n,
            coesao,
            grau_interno_medio,
            esparsa: n >= 3 && coesao < 0.15,
            principais,
        });
    }

    (atribuicao, comunidades)
}

fn eh_tipo_meta(tipo: &str) -> bool {
    matches!(tipo, "index" | "log" | "purpose" | "schema")
}

pub fn construir_grafo_wiki(
    paginas_todas: &[PaginaParaGrafo],
    incluir_meta: bool,
) -> ResultadoGrafoWiki {
    let paginas: Vec<&PaginaParaGrafo> = if incluir_meta {
        paginas_todas.iter().collect()
    } else {
        paginas_todas
            .iter()
            .filter(|p| !eh_tipo_meta(&p.tipo))
            .collect()
    };

    let resolver = ResolvedorPaginas::novo(paginas_todas);
    let conjunto: HashSet<&str> = paginas.iter().map(|p| p.caminho.as_str()).collect();
    let por_caminho: HashMap<&str, &PaginaParaGrafo> =
        paginas.iter().map(|p| (p.caminho.as_str(), *p)).collect();

    let mut saida: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut entrada: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut viz_nao_dir: HashMap<&str, HashSet<&str>> = HashMap::new();
    for p in &paginas {
        saida.insert(p.caminho.as_str(), HashSet::new());
        entrada.insert(p.caminho.as_str(), HashSet::new());
        viz_nao_dir.insert(p.caminho.as_str(), HashSet::new());
    }

    for p in &paginas {
        for raw_link in &p.links {
            if let Some(dest) = resolver.resolver(raw_link)
                && dest != p.caminho
                && conjunto.contains(dest)
            {
                let Some(dest_ref) = por_caminho.get(dest).map(|x| x.caminho.as_str()) else {
                    continue;
                };
                if let Some(s) = saida.get_mut(p.caminho.as_str()) {
                    s.insert(dest_ref);
                }
                if let Some(e) = entrada.get_mut(dest_ref) {
                    e.insert(p.caminho.as_str());
                }
                if let Some(v) = viz_nao_dir.get_mut(p.caminho.as_str()) {
                    v.insert(dest_ref);
                }
                if let Some(v) = viz_nao_dir.get_mut(dest_ref) {
                    v.insert(p.caminho.as_str());
                }
            }
        }
    }

    // Pares candidatos (ordenados deterministicamente via BTreeSet)
    let mut pares: std::collections::BTreeSet<(&str, &str)> = std::collections::BTreeSet::new();
    let par_ordenado = |a: &'static str, b: &'static str| if a < b { (a, b) } else { (b, a) };
    let _ = par_ordenado;

    for (&u, dests) in &saida {
        for &v in dests {
            pares.insert(if u < v { (u, v) } else { (v, u) });
        }
    }

    let mut por_fonte: HashMap<String, Vec<&str>> = HashMap::new();
    for p in &paginas {
        for f in &p.fontes {
            let k = f.trim().to_lowercase();
            if !k.is_empty() {
                por_fonte.entry(k).or_default().push(p.caminho.as_str());
            }
        }
    }
    for grupo in por_fonte.values() {
        let teto = grupo.len().min(40);
        for i in 0..teto {
            for j in (i + 1)..teto {
                let (a, b) = (grupo[i], grupo[j]);
                if a != b {
                    pares.insert(if a < b { (a, b) } else { (b, a) });
                }
            }
        }
    }

    for viz in viz_nao_dir.values() {
        if viz.len() < 2 || viz.len() > 50 {
            continue;
        }
        let lista: Vec<&str> = viz.iter().copied().collect();
        for i in 0..lista.len() {
            for j in (i + 1)..lista.len() {
                let (a, b) = (lista[i], lista[j]);
                if a != b {
                    pares.insert(if a < b { (a, b) } else { (b, a) });
                }
            }
        }
    }

    let mut arestas = Vec::new();
    for (a, b) in pares {
        let (Some(&pa), Some(&pb)) = (por_caminho.get(a), por_caminho.get(b)) else {
            continue;
        };
        let ab = saida.get(a).is_some_and(|s| s.contains(b));
        let ba = saida.get(b).is_some_and(|s| s.contains(a));
        let direta = ab || ba;
        let s_link = if ab || ba {
            PESO_LINK_DIRETO * if ab && ba { 1.25 } else { 1.0 }
        } else {
            0.0
        };

        let mut s_fontes = 0.0f64;
        if !pa.fontes.is_empty() && !pb.fontes.is_empty() {
            let fa: HashSet<String> = pa.fontes.iter().map(|x| x.to_lowercase()).collect();
            let comuns = pb
                .fontes
                .iter()
                .filter(|x| fa.contains(&x.to_lowercase()))
                .count();
            if comuns > 0 {
                let uniao = (fa.len() + pb.fontes.len()).saturating_sub(comuns).max(1);
                s_fontes = arredondar(
                    ((comuns as f64) / (uniao as f64)) * PESO_SOBREPOSICAO_FONTES,
                    3,
                );
            }
        }

        let mut aa = 0.0f64;
        if let (Some(va), Some(vb)) = (viz_nao_dir.get(a), viz_nao_dir.get(b))
            && !va.is_empty()
            && !vb.is_empty()
        {
            let (menor, maior) = if va.len() <= vb.len() {
                (va, vb)
            } else {
                (vb, va)
            };
            for &w in menor {
                if maior.contains(w) {
                    let deg = viz_nao_dir.get(w).map(|v| v.len()).unwrap_or(0).max(2);
                    aa += 1.0 / ((deg as f64) + 1.0).ln();
                }
            }
        }
        let s_adamic = arredondar(aa * PESO_ADAMIC_ADAR, 3);

        let s_tipo = if (s_link > 0.0 || s_fontes > 0.0 || s_adamic > 0.0)
            && pa.tipo == pb.tipo
            && pa.tipo != "page"
        {
            BONUS_AFINIDADE_TIPO
        } else {
            0.0
        };

        let peso = arredondar(s_link + s_fontes + s_adamic + s_tipo, 3);
        if peso <= 0.05 {
            continue;
        }
        let (origem, destino) = if ab || !ba { (a, b) } else { (b, a) };
        arestas.push(ArestaGrafoWiki {
            origem: origem.to_owned(),
            destino: destino.to_owned(),
            peso,
            direta,
            sinais: SinaisAresta {
                link_direto: arredondar(s_link, 3),
                sobreposicao_fontes: s_fontes,
                adamic_adar: s_adamic,
                afinidade_tipo: s_tipo,
            },
        });
    }

    arestas.sort_by(|x, y| {
        y.peso
            .total_cmp(&x.peso)
            .then_with(|| x.origem.cmp(&y.origem))
            .then_with(|| x.destino.cmp(&y.destino))
    });

    let mut grau_rel: HashMap<String, usize> = HashMap::new();
    for p in &paginas {
        grau_rel.insert(p.caminho.clone(), 0);
    }
    for a in &arestas {
        *grau_rel.entry(a.origem.clone()).or_insert(0) += 1;
        *grau_rel.entry(a.destino.clone()).or_insert(0) += 1;
    }
    let titulo_por_no: HashMap<String, String> = paginas
        .iter()
        .map(|p| (p.caminho.clone(), p.titulo.clone()))
        .collect();
    let ids: Vec<String> = paginas.iter().map(|p| p.caminho.clone()).collect();

    let (atribuicao, comunidades) =
        detectar_comunidades_louvain(&ids, &arestas, &grau_rel, &titulo_por_no);

    let nos: Vec<NoGrafoWiki> = paginas
        .iter()
        .map(|p| {
            let ge = entrada
                .get(p.caminho.as_str())
                .map(HashSet::len)
                .unwrap_or(0);
            let gs = saida.get(p.caminho.as_str()).map(HashSet::len).unwrap_or(0);
            NoGrafoWiki {
                id: p.caminho.clone(),
                pagina_id: p.id,
                slug: p.slug.clone(),
                titulo: p.titulo.clone(),
                tipo: p.tipo.clone(),
                palavras: p.palavras,
                grau_entrada: ge,
                grau_saida: gs,
                grau: grau_rel.get(&p.caminho).copied().unwrap_or(ge + gs),
                comunidade: atribuicao.get(&p.caminho).copied().unwrap_or(0),
                fontes: p.fontes.clone(),
            }
        })
        .collect();

    let no_map: HashMap<&str, &NoGrafoWiki> = nos.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut conexoes_surpreendentes = Vec::new();
    for a in &arestas {
        let (Some(&na), Some(&nb)) = (
            no_map.get(a.origem.as_str()),
            no_map.get(a.destino.as_str()),
        ) else {
            continue;
        };
        let mut motivos = Vec::new();
        let mut surpresa = 0.0f64;
        if na.comunidade != nb.comunidade {
            surpresa += 2.5;
            motivos.push("cruza comunidades distintas".to_owned());
        }
        if na.tipo != nb.tipo {
            surpresa += 1.2;
            motivos.push(format!("conecta {} ↔ {}", na.tipo, nb.tipo));
        }
        if !a.direta && a.sinais.sobreposicao_fontes > 0.0 {
            surpresa += 1.8;
            motivos.push("mesma fonte sem [[wikilink]] direto".to_owned());
        }
        let diff_grau = na.grau.abs_diff(nb.grau);
        if diff_grau >= 3 && na.grau.min(nb.grau) <= 2 {
            surpresa += 1.0;
            motivos.push("liga página periférica a hub central".to_owned());
        }
        if surpresa >= 2.2 {
            conexoes_surpreendentes.push(ConexaoSurpreendente {
                origem: na.id.clone(),
                origem_titulo: na.titulo.clone(),
                destino: nb.id.clone(),
                destino_titulo: nb.titulo.clone(),
                peso: a.peso,
                surpresa: arredondar(surpresa + (a.peso / 4.0).min(2.0), 2),
                motivos,
            });
        }
    }
    conexoes_surpreendentes.sort_by(|x, y| {
        y.surpresa
            .total_cmp(&x.surpresa)
            .then_with(|| x.origem.cmp(&y.origem))
    });
    conexoes_surpreendentes.truncate(12);

    let mut lacunas = Vec::new();
    let mut isoladas: Vec<&NoGrafoWiki> = nos.iter().filter(|n| n.grau <= 1).collect();
    isoladas.sort_by(|a, b| a.grau.cmp(&b.grau).then_with(|| a.titulo.cmp(&b.titulo)));
    for iso in isoladas.into_iter().take(8) {
        lacunas.push(LacunaConhecimento {
            categoria: "isolada".to_owned(),
            titulo: format!("Página isolada: {}", iso.titulo),
            detalhe: if iso.grau == 0 {
                "Nenhuma ligação com o restante do wiki (sem [[wikilinks]] nem fontes compartilhadas).".to_owned()
            } else {
                "Apenas 1 conexão no grafo: vale conectar a conceitos e sínteses relacionadas.".to_owned()
            },
            paginas: vec![iso.id.clone()],
            consultas_sugeridas: vec![
                format!("{} conceitos relacionados e referências", iso.titulo),
                format!("como {} se conecta ao escopo do projeto", iso.titulo),
            ],
        });
    }

    for c in comunidades.iter().filter(|x| x.esparsa).take(4) {
        let pags_com: Vec<String> = nos
            .iter()
            .filter(|n| n.comunidade == c.id)
            .take(8)
            .map(|n| n.id.clone())
            .collect();
        let titulo_base = c
            .principais
            .first()
            .cloned()
            .unwrap_or_else(|| format!("Grupo {}", c.id + 1));
        lacunas.push(LacunaConhecimento {
            categoria: "comunidade_esparsa".to_owned(),
            titulo: format!("Cluster pouco conectado: {titulo_base}"),
            detalhe: format!(
                "{} páginas agrupadas com coesão baixa ({}%): falta uma página de síntese ligando o tema.",
                c.total_nos,
                (c.coesao * 100.0).round() as i64
            ),
            paginas: pags_com,
            consultas_sugeridas: vec![format!("síntese conectando {}", c.principais.join(", "))],
        });
    }

    let mut com_viz_por_no: BTreeMap<&str, HashSet<usize>> = BTreeMap::new();
    for a in &arestas {
        let (Some(&na), Some(&nb)) = (
            no_map.get(a.origem.as_str()),
            no_map.get(a.destino.as_str()),
        ) else {
            continue;
        };
        if na.comunidade == nb.comunidade {
            continue;
        }
        let s1 = com_viz_por_no.entry(na.id.as_str()).or_default();
        s1.insert(na.comunidade);
        s1.insert(nb.comunidade);
        let s2 = com_viz_por_no.entry(nb.id.as_str()).or_default();
        s2.insert(nb.comunidade);
        s2.insert(na.comunidade);
    }
    for (id, conj) in com_viz_por_no {
        if conj.len() >= 3
            && let Some(&no) = no_map.get(id)
        {
            lacunas.push(LacunaConhecimento {
                categoria: "no_ponte".to_owned(),
                titulo: format!("Nó-ponte crítico: {}", no.titulo),
                detalhe: format!(
                    "Sustenta pontes entre {} comunidades diferentes. Aprofundar e documentar relações diretas reduz fragilidade.",
                    conj.len()
                ),
                paginas: vec![no.id.clone()],
                consultas_sugeridas: vec![format!("aprofundamento e comparativo em torno de {}", no.titulo)],
            });
        }
    }
    lacunas.truncate(15);

    ResultadoGrafoWiki {
        nos,
        arestas,
        comunidades,
        insights: InsightsGrafoWiki {
            conexoes_surpreendentes,
            lacunas,
        },
    }
}

// ── Expansão 2-hop no grafo + orçamento de contexto ─────────────────────────────────────────

pub fn expandir_busca_no_grafo(
    sementes: &[HitBuscaWiki],
    grafo: &ResultadoGrafoWiki,
    por_caminho: &HashMap<String, PaginaParaGrafo>,
    limite: usize,
) -> Vec<HitBuscaWiki> {
    let mut mapa: HashMap<String, HitBuscaWiki> = HashMap::new();
    for s in sementes {
        mapa.insert(s.caminho.clone(), s.clone());
    }

    let mut adj: HashMap<&str, Vec<(&str, f64)>> = HashMap::new();
    for a in &grafo.arestas {
        adj.entry(a.origem.as_str())
            .or_default()
            .push((a.destino.as_str(), a.peso));
        adj.entry(a.destino.as_str())
            .or_default()
            .push((a.origem.as_str(), a.peso));
    }

    let mut hop1: Vec<(String, f64, String)> = Vec::new();
    for s in sementes.iter().take(5) {
        if let Some(vizs) = adj.get(s.caminho.as_str()) {
            for &(para, peso) in vizs {
                let ganho = arredondar((peso / 6.0).min(1.0) * s.score * 0.45, 3);
                if ganho <= 0.05 {
                    continue;
                }
                if let Some(ja) = mapa.get_mut(para) {
                    ja.score = arredondar(ja.score + ganho * 0.35, 3);
                } else if let Some(pag) = por_caminho.get(para) {
                    mapa.insert(
                        para.to_owned(),
                        HitBuscaWiki {
                            caminho: pag.caminho.clone(),
                            titulo: pag.titulo.clone(),
                            tipo: pag.tipo.clone(),
                            resumo: pag.resumo.clone(),
                            score: ganho,
                            origem_hit: "grafo_1hop".to_owned(),
                            conectado_por: Some(s.titulo.clone()),
                            trecho: None,
                        },
                    );
                    hop1.push((para.to_owned(), ganho, pag.titulo.clone()));
                }
            }
        }
    }

    for (h_cam, h_score, h_pai) in hop1.iter().take(6) {
        if let Some(vizs) = adj.get(h_cam.as_str()) {
            for &(para, peso) in vizs {
                if mapa.contains_key(para) {
                    continue;
                }
                let ganho = arredondar((peso / 6.0).min(1.0) * h_score * 0.45, 3);
                if ganho <= 0.04 {
                    continue;
                }
                if let Some(pag) = por_caminho.get(para) {
                    mapa.insert(
                        para.to_owned(),
                        HitBuscaWiki {
                            caminho: pag.caminho.clone(),
                            titulo: pag.titulo.clone(),
                            tipo: pag.tipo.clone(),
                            resumo: pag.resumo.clone(),
                            score: ganho,
                            origem_hit: "grafo_2hop".to_owned(),
                            conectado_por: Some(h_pai.clone()),
                            trecho: None,
                        },
                    );
                }
            }
        }
    }

    let mut out: Vec<HitBuscaWiki> = mapa.into_values().collect();
    out.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.caminho.cmp(&b.caminho))
    });
    out.truncate(limite);
    out
}

pub fn montar_contexto_com_orcamento(
    hits: &[HitBuscaWiki],
    conteudo_por_caminho: &HashMap<String, String>,
    orcamento_tokens: usize,
) -> ContextoMontado {
    let max_chars =
        (((orcamento_tokens as f64) * 4.0 * 0.65).floor() as usize).clamp(2000, 200_000);
    let mut blocos = Vec::new();
    let mut citacoes = Vec::new();
    let mut usados = 0usize;

    for h in hits {
        let Some(corpo) = conteudo_por_caminho.get(&h.caminho) else {
            continue;
        };
        if corpo.is_empty() {
            continue;
        }
        let restante = max_chars.saturating_sub(usados);
        if restante < 240 {
            break;
        }
        let corpo_chars = corpo.chars().count();
        let fatia = if corpo_chars > restante {
            format!(
                "{}\n…[cortado pelo orçamento]",
                cortar_chars(corpo, restante.saturating_sub(24), false)
            )
        } else {
            corpo.clone()
        };
        let fatia_chars = fatia.chars().count();
        let num = citacoes.len() + 1;
        blocos.push(format!(
            "[{num}] {} ({} · {})\n{fatia}",
            h.titulo, h.caminho, h.origem_hit
        ));
        usados = usados.saturating_add(fatia_chars + 60);
        citacoes.push(CitacaoContexto {
            numero: num,
            caminho: h.caminho.clone(),
            titulo: h.titulo.clone(),
            tokens: fatia_chars.div_ceil(4),
        });
    }

    ContextoMontado {
        texto: blocos.join("\n\n---\n\n"),
        citacoes,
    }
}

// ── Reconstrução determinística de wiki/index.md e wiki/log.md ──────────────────────────────

const GRUPOS_INDEX: &[(&str, &str)] = &[
    ("overview", "Visão Geral"),
    ("synthesis", "Sínteses"),
    ("concept", "Conceitos"),
    ("entity", "Entidades"),
    ("comparison", "Comparativos"),
    ("source", "Resumos de Fontes"),
    ("query", "Consultas & Pesquisas"),
    ("page", "Outras Páginas"),
];

pub fn gerar_index_markdown(
    nome_projeto: &str,
    paginas: &[PaginaParaGrafo],
    data_iso: &str,
) -> String {
    let conteudo_paginas: Vec<&PaginaParaGrafo> =
        paginas.iter().filter(|p| !eh_tipo_meta(&p.tipo)).collect();
    let mut linhas = vec![
        "---".to_owned(),
        format!(
            "title: {}",
            escapar_yaml(&format!("Índice — {nome_projeto}"))
        ),
        "type: index".to_owned(),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        String::new(),
        format!("# Índice — {nome_projeto}"),
        String::new(),
        format!(
            "> Catálogo mantido automaticamente ({} {}). Leia `purpose.md` e `schema.md` antes de ingerir novas fontes.",
            conteudo_paginas.len(),
            if conteudo_paginas.len() == 1 {
                "página"
            } else {
                "páginas"
            }
        ),
        String::new(),
    ];

    for &(tipo, rotulo) in GRUPOS_INDEX {
        let mut lista: Vec<&PaginaParaGrafo> = conteudo_paginas
            .iter()
            .copied()
            .filter(|p| p.tipo == tipo)
            .collect();
        lista.sort_by(|a, b| {
            sem_acento(&a.titulo)
                .cmp(&sem_acento(&b.titulo))
                .then_with(|| a.titulo.cmp(&b.titulo))
        });
        if lista.is_empty() {
            continue;
        }
        linhas.push(format!("## {rotulo} ({})", lista.len()));
        linhas.push(String::new());
        for p in lista {
            let resumo = if p.resumo.is_empty() {
                String::new()
            } else {
                format!(" — {}", cortar_chars(&p.resumo, 140, false))
            };
            linhas.push(format!(
                "- [[{}|{}]] (`{}`){resumo}",
                p.slug, p.titulo, p.caminho
            ));
        }
        linhas.push(String::new());
    }

    if conteudo_paginas.is_empty() {
        linhas.push(
            "_Nenhuma página compilada ainda. Adicione fontes em `raw/sources/` e execute a ingestão._"
                .to_owned(),
        );
        linhas.push(String::new());
    }

    linhas.join("\n")
}

pub fn formatar_entrada_log(acao: &str, detalhe: &str, agora_ms: i64) -> String {
    let dia = dia_iso_utc(agora_ms);
    let segs_dia = agora_ms.div_euclid(1000).rem_euclid(86_400);
    let hh = segs_dia / 3600;
    let mm = (segs_dia % 3600) / 60;
    let detalhe_limpo: String = detalhe.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("- **{dia} {hh:02}:{mm:02} UTC** · `{acao}` — {detalhe_limpo}")
}

// ── Lint estrutural determinístico ──────────────────────────────────────────────────────────

fn normalizar_index_para_lint(s: &str) -> String {
    s.lines()
        .filter(|l| !l.starts_with("updated:"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

pub fn executar_lint_estrutural(
    paginas: &[PaginaParaGrafo],
    fontes_pendentes: &[(String, String)],
    index_atual: &str,
    index_esperado: &str,
    frontmatter_presente: &HashMap<String, bool>,
) -> Vec<ProblemaLintWiki> {
    let mut problemas = Vec::new();
    let resolver = ResolvedorPaginas::novo(paginas);
    let conteudo_paginas: Vec<&PaginaParaGrafo> =
        paginas.iter().filter(|p| !eh_tipo_meta(&p.tipo)).collect();

    let mut backlinks: HashMap<&str, usize> = HashMap::new();
    for p in &conteudo_paginas {
        backlinks.insert(p.caminho.as_str(), 0);
    }

    for p in &conteudo_paginas {
        for link in &p.links {
            match resolver.resolver(link) {
                None => {
                    problemas.push(ProblemaLintWiki {
                        codigo: "link_quebrado".to_owned(),
                        severidade: "erro".to_owned(),
                        caminho: p.caminho.clone(),
                        mensagem: format!("Link quebrado [[{link}]] em {}", p.titulo),
                        detalhe: Some(link.clone()),
                    });
                }
                Some(dest) if dest != p.caminho => {
                    if let Some(c) = backlinks.get_mut(dest) {
                        *c += 1;
                    }
                }
                Some(_) => {}
            }
        }
    }

    for p in &conteudo_paginas {
        if p.tipo == "overview" {
            continue;
        }
        let entradas = backlinks.get(p.caminho.as_str()).copied().unwrap_or(0);
        let saidas_resolvidas = p
            .links
            .iter()
            .filter(|l| resolver.resolver(l).is_some_and(|d| d != p.caminho))
            .count();
        if entradas == 0 && saidas_resolvidas == 0 {
            problemas.push(ProblemaLintWiki {
                codigo: "pagina_orfa".to_owned(),
                severidade: "aviso".to_owned(),
                caminho: p.caminho.clone(),
                mensagem: format!("Página órfã sem conexões: {}", p.titulo),
                detalhe: None,
            });
        }
    }

    for p in &conteudo_paginas {
        if !frontmatter_presente
            .get(&p.caminho)
            .copied()
            .unwrap_or(false)
        {
            problemas.push(ProblemaLintWiki {
                codigo: "sem_frontmatter".to_owned(),
                severidade: "aviso".to_owned(),
                caminho: p.caminho.clone(),
                mensagem: format!("Sem frontmatter YAML em {}", p.caminho),
                detalhe: None,
            });
        }
        if p.tipo != "overview" && p.tipo != "query" && p.fontes.is_empty() {
            problemas.push(ProblemaLintWiki {
                codigo: "sem_fontes".to_owned(),
                severidade: "info".to_owned(),
                caminho: p.caminho.clone(),
                mensagem: format!("Sem rastreabilidade sources[] em {}", p.titulo),
                detalhe: None,
            });
        }
    }

    let mut por_titulo: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for p in &conteudo_paginas {
        let k = sem_acento(p.titulo.trim());
        if !k.is_empty() {
            por_titulo.entry(k).or_default().push(p.caminho.as_str());
        }
    }
    for caminhos in por_titulo.values() {
        if caminhos.len() > 1 {
            problemas.push(ProblemaLintWiki {
                codigo: "titulo_duplicado".to_owned(),
                severidade: "aviso".to_owned(),
                caminho: caminhos[0].to_owned(),
                mensagem: format!(
                    "Título duplicado em {} páginas: {}",
                    caminhos.len(),
                    caminhos.join(", ")
                ),
                detalhe: None,
            });
        }
    }

    for (caminho, estado) in fontes_pendentes {
        if estado == "pendente" || estado == "erro" {
            problemas.push(ProblemaLintWiki {
                codigo: "fonte_pendente".to_owned(),
                severidade: if estado == "erro" {
                    "erro".to_owned()
                } else {
                    "info".to_owned()
                },
                caminho: format!("raw/sources/{caminho}"),
                mensagem: if estado == "erro" {
                    format!("Fonte com falha na ingestão: {caminho}")
                } else {
                    format!("Fonte ainda não ingerida no Wiki: {caminho}")
                },
                detalhe: None,
            });
        }
    }

    if normalizar_index_para_lint(index_atual) != normalizar_index_para_lint(index_esperado) {
        problemas.push(ProblemaLintWiki {
            codigo: "index_desatualizado".to_owned(),
            severidade: "aviso".to_owned(),
            caminho: "wiki/index.md".to_owned(),
            mensagem: "wiki/index.md está desatualizado em relação às páginas atuais (use \"Reconstruir index.md\").".to_owned(),
            detalhe: None,
        });
    }

    problemas
}

// ── Conversor HTML -> Markdown ──────────────────────────────────────────────────────────────

pub fn decodificar_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(rel_semi) = s[i..].find(';')
            && rel_semi <= 12
        {
            let ent = &s[i..=i + rel_semi];
            let low = ent.to_ascii_lowercase();
            let trocado: Option<String> = match low.as_str() {
                "&amp;" => Some("&".to_owned()),
                "&lt;" => Some("<".to_owned()),
                "&gt;" => Some(">".to_owned()),
                "&quot;" => Some("\"".to_owned()),
                "&#39;" | "&apos;" => Some("'".to_owned()),
                "&nbsp;" => Some(" ".to_owned()),
                "&mdash;" => Some("—".to_owned()),
                "&ndash;" => Some("–".to_owned()),
                "&hellip;" => Some("…".to_owned()),
                "&laquo;" => Some("«".to_owned()),
                "&raquo;" => Some("»".to_owned()),
                _ => {
                    if let Some(hex) = low.strip_prefix("&#x").and_then(|x| x.strip_suffix(';')) {
                        u32::from_str_radix(hex, 16)
                            .ok()
                            .filter(|&c| (32..0x110000).contains(&c))
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    } else if let Some(dec) =
                        low.strip_prefix("&#").and_then(|x| x.strip_suffix(';'))
                    {
                        dec.parse::<u32>()
                            .ok()
                            .filter(|&c| (32..0x110000).contains(&c))
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    } else {
                        None
                    }
                }
            };
            if let Some(sub) = trocado {
                out.push_str(&sub);
                i += rel_semi + 1;
                continue;
            }
        }
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn encontrar_tag_bloco<'a>(html: &'a str, tag: &str) -> Option<&'a str> {
    let low = html.to_ascii_lowercase();
    let abre = format!("<{tag}");
    let fecha = format!("</{tag}>");
    let mut pos = 0;
    while let Some(rel) = low[pos..].find(&abre) {
        let ini = pos + rel;
        let apos_nome = ini + abre.len();
        let delim_ok = low
            .as_bytes()
            .get(apos_nome)
            .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace() || b == b'/');
        if !delim_ok {
            pos = apos_nome;
            continue;
        }
        let fim_abre = low[apos_nome..].find('>')? + apos_nome + 1;
        let ini_fecha = low[fim_abre..].find(&fecha)? + fim_abre;
        return html.get(fim_abre..ini_fecha);
    }
    None
}

fn remover_comentarios_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut cur = s;
    while let Some(ini) = cur.find("<!--") {
        out.push_str(&cur[..ini]);
        let apos = &cur[ini + 4..];
        if let Some(fim) = apos.find("-->") {
            cur = &apos[fim + 3..];
        } else {
            cur = "";
            break;
        }
    }
    out.push_str(cur);
    out
}

fn remover_tags_ruido(html: &str) -> String {
    const RUIDO: &[&str] = &[
        "script", "style", "noscript", "svg", "iframe", "nav", "footer", "aside", "form", "button",
    ];
    let mut atual = html.to_owned();
    for tag in RUIDO {
        let abre = format!("<{tag}");
        let fecha = format!("</{tag}>");
        let low = atual.to_ascii_lowercase();
        let mut out: Option<String> = None;
        let mut cursor = 0usize;
        let mut pos = 0usize;
        while let Some(rel) = low[pos..].find(&abre) {
            let ini = pos + rel;
            let apos_nome = ini + abre.len();
            let ok = low
                .as_bytes()
                .get(apos_nome)
                .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace());
            if !ok {
                pos = apos_nome;
                continue;
            }
            let Some(rel_f) = low[apos_nome..].find(&fecha) else {
                break;
            };
            let fim = apos_nome + rel_f + fecha.len();
            let dst = out.get_or_insert_with(|| String::with_capacity(atual.len()));
            dst.push_str(&atual[cursor..ini]);
            dst.push('\n');
            cursor = fim;
            pos = fim;
        }
        if let Some(mut dst) = out {
            dst.push_str(&atual[cursor..]);
            atual = dst;
        }
    }
    atual
}

fn remover_tags_simples(s: &str, subst: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut em_tag = false;
    for ch in s.chars() {
        if ch == '<' {
            em_tag = true;
        } else if ch == '>' && em_tag {
            em_tag = false;
            out.push_str(subst);
        } else if !em_tag {
            out.push(ch);
        }
    }
    out
}

fn colapsar_espacos(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extrair_attr_href(tag_abertura: &str) -> Option<String> {
    let low = tag_abertura.to_ascii_lowercase();
    let idx = low.find("href=")?;
    let apos = &tag_abertura[idx + 5..];
    let aspa = apos.chars().next()?;
    if aspa != '"' && aspa != '\'' {
        return None;
    }
    let resto = &apos[1..];
    let fim = resto.find(aspa)?;
    let href = &resto[..fim];
    let href_low = href.to_ascii_lowercase();
    if href_low.starts_with("http://") || href_low.starts_with("https://") {
        Some(href.to_owned())
    } else {
        None
    }
}

fn substituir_tag_par<F>(html: &str, tag: &str, mut f: F) -> String
where
    F: FnMut(&str, &str) -> String,
{
    let abre = format!("<{tag}");
    let fecha = format!("</{tag}>");
    let low = html.to_ascii_lowercase();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find(&abre) {
        let ini = pos + rel;
        let apos_nome = ini + abre.len();
        let ok = low
            .as_bytes()
            .get(apos_nome)
            .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace());
        if !ok {
            pos = apos_nome;
            continue;
        }
        let Some(rel_gt) = low[apos_nome..].find('>') else {
            break;
        };
        let fim_abre = apos_nome + rel_gt + 1;
        let Some(rel_f) = low[fim_abre..].find(&fecha) else {
            break;
        };
        let ini_f = fim_abre + rel_f;
        let fim_total = ini_f + fecha.len();
        let rep = f(&html[ini..fim_abre], &html[fim_abre..ini_f]);
        let dst = out.get_or_insert_with(|| String::with_capacity(html.len() + rep.len()));
        dst.push_str(&html[cursor..ini]);
        dst.push_str(&rep);
        cursor = fim_total;
        pos = fim_total;
    }
    match out {
        Some(mut dst) => {
            dst.push_str(&html[cursor..]);
            dst
        }
        None => html.to_owned(),
    }
}

pub fn html_para_markdown_com_data(html: &str, url_origem: &str, data_iso: &str) -> HtmlConvertido {
    let titulo_raw = encontrar_tag_bloco(html, "title").unwrap_or("");
    let titulo_limpo = decodificar_html(&colapsar_espacos(titulo_raw));
    let titulo = if !titulo_limpo.is_empty() {
        titulo_limpo
    } else if !url_origem.is_empty() {
        url_origem.to_owned()
    } else {
        "Página capturada".to_owned()
    };

    let bloco = match encontrar_tag_bloco(html, "article") {
        Some(a) if a.chars().count() > 400 => a,
        _ => match encontrar_tag_bloco(html, "main") {
            Some(m) if m.chars().count() > 400 => m,
            _ => encontrar_tag_bloco(html, "body").unwrap_or(html),
        },
    };

    let mut md = remover_tags_ruido(&remover_comentarios_html(bloco));
    md = substituir_tag_par(&md, "pre", |_, miolo| {
        let interno = encontrar_tag_bloco(miolo, "code").unwrap_or(miolo);
        let limpo = decodificar_html(&remover_tags_simples(interno, ""))
            .trim()
            .to_owned();
        format!("\n\n```\n{limpo}\n```\n\n")
    });
    for n in 1..=6usize {
        let tag = format!("h{n}");
        let hashes = "#".repeat(n);
        md = substituir_tag_par(&md, &tag, |_, miolo| {
            let txt = colapsar_espacos(&decodificar_html(&remover_tags_simples(miolo, " ")));
            format!("\n\n{hashes} {txt}\n\n")
        });
    }
    md = substituir_tag_par(&md, "a", |abertura, miolo| {
        if let Some(href) = extrair_attr_href(abertura) {
            let limpo = colapsar_espacos(&decodificar_html(&remover_tags_simples(miolo, " ")));
            if limpo.is_empty() {
                href
            } else {
                format!("[{limpo}]({href})")
            }
        } else {
            miolo.to_owned()
        }
    });
    md = substituir_tag_par(&md, "li", |_, miolo| {
        let limpo = colapsar_espacos(&decodificar_html(&remover_tags_simples(miolo, " ")));
        format!("\n- {limpo}")
    });
    md = substituir_tag_par(&md, "blockquote", |_, miolo| {
        let limpo = colapsar_espacos(&decodificar_html(&remover_tags_simples(miolo, " ")));
        format!("\n> {limpo}\n")
    });
    for tag in ["strong", "b"] {
        md = substituir_tag_par(&md, tag, |_, miolo| {
            let limpo = decodificar_html(&remover_tags_simples(miolo, ""))
                .trim()
                .to_owned();
            format!("**{limpo}**")
        });
    }
    for tag in ["em", "i"] {
        md = substituir_tag_par(&md, tag, |_, miolo| {
            let limpo = decodificar_html(&remover_tags_simples(miolo, ""))
                .trim()
                .to_owned();
            format!("*{limpo}*")
        });
    }
    md = substituir_tag_par(&md, "code", |_, miolo| {
        let limpo = decodificar_html(&remover_tags_simples(miolo, ""))
            .trim()
            .to_owned();
        format!("`{limpo}`")
    });

    // <br> -> \n e fechamento de blocos -> \n\n
    for pat in ["<br>", "<br/>", "<br />", "<BR>", "<BR/>", "<BR />"] {
        md = md.replace(pat, "\n");
    }
    for bloco_tag in ["p", "div", "section", "tr", "table", "ul", "ol", "header"] {
        let f_low = format!("</{bloco_tag}>");
        let f_up = format!("</{}>", bloco_tag.to_ascii_uppercase());
        md = md.replace(&f_low, "\n\n").replace(&f_up, "\n\n");
    }
    md = decodificar_html(&remover_tags_simples(&md, " "));

    // Normaliza espaços no fim das linhas e múltiplas quebras de linha
    let linhas_limpas: Vec<&str> = md.split('\n').map(str::trim_end).collect();
    let junto = linhas_limpas.join("\n");
    let mut final_md = String::with_capacity(junto.len());
    let mut quebras = 0usize;
    for ch in junto.trim().chars() {
        if ch == '\n' {
            quebras += 1;
            if quebras <= 2 {
                final_md.push('\n');
            }
        } else {
            quebras = 0;
            final_md.push(ch);
        }
    }

    let cab = if url_origem.is_empty() {
        format!("# {titulo}\n\n")
    } else {
        format!(
            "---\ntitle: {}\nsource_url: {}\ncaptured: {data_iso}\n---\n\n# {titulo}\n\nFonte: {url_origem}\n\n",
            escapar_yaml(&titulo),
            escapar_yaml(url_origem)
        )
    };

    HtmlConvertido {
        titulo,
        markdown: format!("{cab}{final_md}\n"),
    }
}

// ── Templates de projeto (5 templates × 5 arquivos bootstrap) ───────────────────────────────

struct TextoTemplate {
    foco: &'static str,
    perguntas: [&'static str; 3],
    tipos_extra: &'static str,
}

fn texto_template(template: &str) -> TextoTemplate {
    match template {
        "negocios" => TextoTemplate {
            foco: "Inteligência de negócio: concorrentes, oferta, tráfego, funis, métricas reais, decisões comerciais e lições de operação.",
            perguntas: [
                "O que está convertendo e gerando receita com evidência real?",
                "Quais argumentos, ofertas e canais dos concorrentes funcionam melhor?",
                "Quais decisões estratégicas já foram validadas e quais ainda são hipótese?",
            ],
            tipos_extra: "Entidades (concorrentes, plataformas, parceiros), Conceitos (funis, playbooks), Comparativos de mercado e Sínteses.",
        },
        "pesquisa" => TextoTemplate {
            foco: "Pesquisa profunda contínua sobre artigos, papers, benchmarks, tecnologias e hipóteses em evolução.",
            perguntas: [
                "Qual é a tese atual sustentada pelas fontes primárias?",
                "Quais estudos ou medições contradizem a hipótese dominante?",
                "Que perguntas abertas exigem próxima rodada de pesquisa?",
            ],
            tipos_extra: "Conceitos técnicos, Entidades (autores, modelos, libs), Comparativos de benchmark e Sínteses entre fontes.",
        },
        "produto" => TextoTemplate {
            foco: "Documentação viva de produto e arquitetura: decisões técnicas, integrações, incidentes, limites medidos e roadmap.",
            perguntas: [
                "Como os componentes e APIs se conectam de verdade?",
                "Quais incidentes e gargalos já foram resolvidos e não podem regressar?",
                "Que trade-offs arquiteturais guiam as próximas entregas?",
            ],
            tipos_extra: "Entidades (serviços, Workers, bancos), Conceitos (contratos, invariantes), Comparativos e Sínteses.",
        },
        "leitura" => TextoTemplate {
            foco: "Companheiro estruturado de livros, cursos, entrevistas e artigos longos, conectando ideias e autores.",
            perguntas: [
                "Quais ideias centrais atravessam várias leituras?",
                "Onde dois autores discordam sobre o mesmo tema?",
                "Como aplicar cada modelo mental na prática?",
            ],
            tipos_extra: "Entidades (autores, obras), Conceitos (modelos mentais, técnicas), Resumos de fontes e Sínteses.",
        },
        _ => TextoTemplate {
            foco: "Base de conhecimento viva da empresa e dos projetos, construída incrementalmente a partir de documentos, pesquisas, decisões e notas.",
            perguntas: [
                "Quais conceitos, entidades e decisões se repetem nos nossos projetos?",
                "Onde existem contradições entre fontes antigas e evidências novas?",
                "Quais lacunas de conhecimento precisam de pesquisa aprofundada?",
            ],
            tipos_extra: "Entidades (pessoas, produtos, sistemas), Conceitos (métodos, padrões), Sínteses e Comparativos.",
        },
    }
}

pub fn arquivos_iniciais_projeto(
    nome: &str,
    descricao: &str,
    template: &str,
    agora_ms: i64,
) -> BTreeMap<String, String> {
    let t = texto_template(template);
    let data_iso = dia_iso_utc(agora_ms);
    let desc = if descricao.trim().is_empty() {
        t.foco
    } else {
        descricao.trim()
    };

    let purpose = [
        "---".to_owned(),
        format!("title: {}", escapar_yaml(&format!("Propósito — {nome}"))),
        "type: purpose".to_owned(),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        String::new(),
        format!("# Propósito — {nome}"),
        String::new(),
        "## Escopo e objetivo".to_owned(),
        desc.to_owned(),
        String::new(),
        "## Perguntas-chave".to_owned(),
        format!("- {}", t.perguntas[0]),
        format!("- {}", t.perguntas[1]),
        format!("- {}", t.perguntas[2]),
        String::new(),
        "## Tese viva".to_owned(),
        "_Atualize esta seção conforme novas fontes confirmarem ou desafiarem o entendimento atual._".to_owned(),
        String::new(),
    ]
    .join("\n");

    let schema = [
        "---".to_owned(),
        format!("title: {}", escapar_yaml(&format!("Esquema do Wiki — {nome}"))),
        "type: schema".to_owned(),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        String::new(),
        format!("# Esquema e Convenções — {nome}"),
        String::new(),
        "## Arquitetura em 3 camadas".to_owned(),
        "1. **`raw/sources/` (imutável):** fontes brutas originais. Nunca edite arquivos brutos; eles são a fonte de verdade.".to_owned(),
        "2. **`wiki/` (mantido por agentes + revisão humana):** páginas Markdown compiladas, cruzadas por `[[wikilinks]]`.".to_owned(),
        "3. **`purpose.md` e `schema.md`:** propósito e regras que guiam toda ingestão e consulta.".to_owned(),
        String::new(),
        "## Pastas e tipos de página".to_owned(),
        "- `wiki/overview.md` (`type: overview`): síntese global sempre atualizada.".to_owned(),
        "- `wiki/sources/<slug>.md` (`type: source`): resumo fiel de cada fonte em `raw/sources/`.".to_owned(),
        "- `wiki/entities/<slug>.md` (`type: entity`): pessoas, empresas, produtos, ferramentas.".to_owned(),
        "- `wiki/concepts/<slug>.md` (`type: concept`): conceitos, métodos, decisões, padrões.".to_owned(),
        "- `wiki/synthesis/<slug>.md` (`type: synthesis`): análises cruzadas entre múltiplas fontes.".to_owned(),
        "- `wiki/comparisons/<slug>.md` (`type: comparison`): comparativos lado a lado.".to_owned(),
        "- `wiki/queries/<slug>.md` (`type: query`): respostas valiosas e pesquisas arquivadas.".to_owned(),
        String::new(),
        format!("Foco sugerido ({template}): {}", t.tipos_extra),
        String::new(),
        "## Protocolo de ingestão em 2 passos".to_owned(),
        "1. **Análise:** leia `purpose.md`, `wiki/index.md` e a fonte bruta. Mapeie entidades, conceitos, conexões com páginas existentes, contradições e lacunas.".to_owned(),
        "2. **Geração:** crie/atualize o resumo em `wiki/sources/`, atualize ou crie páginas de entidades/conceitos/sínteses com `[[wikilinks]]` e `sources: [<caminho-da-fonte>]` no frontmatter YAML, atualize `wiki/overview.md` e registre contradições ou dúvidas na fila de Revisão.".to_owned(),
        String::new(),
        "## Frontmatter obrigatório".to_owned(),
        "```yaml".to_owned(),
        "---".to_owned(),
        "title: Nome legível da página".to_owned(),
        "type: concept".to_owned(),
        "summary: Resumo em 1 frase".to_owned(),
        "tags: [tema-a, tema-b]".to_owned(),
        "sources:".to_owned(),
        "  - exemplo.md".to_owned(),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        "```".to_owned(),
        String::new(),
    ]
    .join("\n");

    let overview = [
        "---".to_owned(),
        format!("title: {}", escapar_yaml(&format!("Visão Geral — {nome}"))),
        "type: overview".to_owned(),
        format!(
            "summary: {}",
            escapar_yaml(&format!("Síntese global da base de conhecimento {nome}."))
        ),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        String::new(),
        format!("# Visão Geral — {nome}"),
        String::new(),
        desc.to_owned(),
        String::new(),
        "## Estado atual".to_owned(),
        "- Base inicializada no padrão LLM Wiki (3 camadas, compatível com Obsidian).".to_owned(),
        "- Adicione fontes em **Fontes** (upload, texto colado, URL ou arquivo do Drive) e dispare a ingestão em 2 passos para compilar entidades, conceitos e conexões.".to_owned(),
        String::new(),
    ]
    .join("\n");

    let log = [
        "---".to_owned(),
        format!("title: {}", escapar_yaml(&format!("Log — {nome}"))),
        "type: log".to_owned(),
        format!("updated: {data_iso}"),
        "---".to_owned(),
        String::new(),
        format!("# Histórico do Wiki — {nome}"),
        String::new(),
        formatar_entrada_log(
            "criar_projeto",
            &format!("Projeto \"{nome}\" inicializado com template \"{template}\"."),
            agora_ms,
        ),
        String::new(),
    ]
    .join("\n");

    let pag_ov = PaginaParaGrafo {
        id: 0,
        caminho: "wiki/overview.md".to_owned(),
        slug: "overview".to_owned(),
        titulo: format!("Visão Geral — {nome}"),
        tipo: "overview".to_owned(),
        resumo: format!("Síntese global da base de conhecimento {nome}."),
        tags: Vec::new(),
        fontes: Vec::new(),
        links: Vec::new(),
        aliases: Vec::new(),
        palavras: contar_palavras(&overview),
        atualizado_em: agora_ms,
    };
    let index = gerar_index_markdown(nome, &[pag_ov], &data_iso);

    let mut mapa = BTreeMap::new();
    mapa.insert("purpose.md".to_owned(), purpose);
    mapa.insert("schema.md".to_owned(), schema);
    mapa.insert("wiki/overview.md".to_owned(), overview);
    mapa.insert("wiki/index.md".to_owned(), index);
    mapa.insert("wiki/log.md".to_owned(), log);
    mapa
}
