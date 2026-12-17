//! Built-ins em memória sem spawn de processo (cross-platform Linux + Windows).
//!
//! Todos os caminhos passam obrigatoriamente por `cerca::resolver_caminho` (`PoliticaShell`), e
//! toda abertura de arquivo ou pasta pelas funções da cerca que abrem debaixo da raiz
//! (`abrir_leitura`, `ler_pasta`, `metadados`), nunca por `std::fs` com o caminho solto.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use aho_corasick::AhoCorasickBuilder;
use regex::RegexBuilder;
use serde_json::Value;
use similar::TextDiff;

use crate::cerca::{
    ModoAcesso, PoliticaShell, TipoEntrada, abrir_leitura, ler_pasta, metadados, resolver_caminho,
};
use crate::metricas::MetricasShell;
use crate::saida::compactar_log;
use crate::web::{CacheWeb, executar_fetch, parsear_args_fetch};

const MAX_ARQUIVO_LEITURA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARQUIVOS_VARREDURA: usize = 25_000;

/// Saída de um built-in em memória.
#[derive(Debug, Clone)]
pub struct SaidaBuiltin {
    pub stdout: String,
    pub stderr: String,
    pub codigo: i32,
}

impl SaidaBuiltin {
    pub fn ok(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            codigo: 0,
        }
    }

    pub fn erro(codigo: i32, msg: impl Into<String>) -> Self {
        let mut s = msg.into();
        if !s.ends_with('\n') && !s.is_empty() {
            s.push('\n');
        }
        Self {
            stdout: String::new(),
            stderr: s,
            codigo,
        }
    }
}

/// Retorna `true` se o comando tem implementação em memória (zero-spawn).
pub fn eh_builtin(nome: &str) -> bool {
    matches!(
        nome,
        "rg" | "grep"
            | "fd"
            | "outline"
            | "slice"
            | "diff"
            | "compact"
            | "cat"
            | "head"
            | "tail"
            | "wc"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "ls"
            | "stat"
            | "jq"
            | "echo"
            | "printf"
            | "pwd"
            | "basename"
            | "dirname"
            | "true"
            | ":"
            | "false"
            | "fetch"
    )
}

/// Executa um built-in em memória com stdin opcional (suporta pipelines `cmd1 | cmd2`).
pub async fn executar_builtin(
    nome: &str,
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
    cache_web: &CacheWeb,
    metricas: &MetricasShell,
) -> SaidaBuiltin {
    metricas.registrar_builtin();
    match nome {
        "true" | ":" => SaidaBuiltin::ok(String::new()),
        "false" => SaidaBuiltin {
            stdout: String::new(),
            stderr: String::new(),
            codigo: 1,
        },
        "pwd" => SaidaBuiltin::ok(format!("{}\n", cwd.display())),
        "echo" => builtin_echo(args),
        "printf" => builtin_printf(args),
        "basename" => builtin_basename(args),
        "dirname" => builtin_dirname(args),
        "cat" => builtin_cat(args, stdin, cwd, politica),
        "head" => builtin_head(args, stdin, cwd, politica),
        "tail" => builtin_tail(args, stdin, cwd, politica),
        "wc" => builtin_wc(args, stdin, cwd, politica),
        "sort" => builtin_sort(args, stdin, cwd, politica),
        "uniq" => builtin_uniq(args, stdin, cwd, politica),
        "cut" => builtin_cut(args, stdin, cwd, politica),
        "tr" => builtin_tr(args, stdin),
        "ls" => builtin_ls(args, cwd, politica),
        "stat" => builtin_stat(args, cwd, politica),
        "jq" => builtin_jq(args, stdin, cwd, politica),
        "compact" => builtin_compact(args, stdin, cwd, politica),
        "slice" => builtin_slice(args, cwd, politica),
        "outline" => builtin_outline(args, cwd, politica),
        "diff" => builtin_diff(args, cwd, politica),
        "fd" => builtin_fd(args, cwd, politica),
        "rg" | "grep" => builtin_rg(args, stdin, cwd, politica),
        "fetch" => builtin_fetch(args, politica, cache_web, metricas).await,
        _ => SaidaBuiltin::erro(127, format!("Built-in desconhecido: {nome}")),
    }
}

fn eh_pasta_ignorada(nome: &str, incluir_ocultos: bool) -> bool {
    if matches!(
        nome,
        ".git" | "target" | "node_modules" | ".next" | ".turbo" | "__pycache__" | ".venv"
    ) {
        return true;
    }
    !incluir_ocultos && nome.starts_with('.')
}

fn coletar_arquivos(
    politica: &PoliticaShell,
    raiz: &Path,
    incluir_ocultos: bool,
    max_prof: Option<usize>,
    incluir_dirs: bool,
) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    let mut pilha: Vec<(PathBuf, usize)> = vec![(raiz.to_path_buf(), 0)];
    while let Some((dir, prof)) = pilha.pop() {
        if out.len() >= MAX_ARQUIVOS_VARREDURA {
            break;
        }
        if let Some(m) = max_prof
            && prof >= m
        {
            continue;
        }
        let Ok(entradas) = ler_pasta(politica, &dir) else {
            continue;
        };
        for (nome_os, tipo) in entradas {
            if out.len() >= MAX_ARQUIVOS_VARREDURA {
                break;
            }
            let nome = nome_os.to_string_lossy().into_owned();
            if eh_pasta_ignorada(&nome, incluir_ocultos) {
                continue;
            }
            let caminho = dir.join(&nome_os);
            match tipo {
                TipoEntrada::Pasta => {
                    if incluir_dirs {
                        out.push((caminho.clone(), true));
                    }
                    pilha.push((caminho, prof + 1));
                }
                TipoEntrada::Arquivo => out.push((caminho, false)),
                TipoEntrada::Link | TipoEntrada::Outro => {}
            }
        }
    }
    out
}

fn ler_arquivo_texto_seguro(
    politica: &PoliticaShell,
    caminho: &Path,
) -> Result<Option<String>, String> {
    let arq = abrir_leitura(politica, caminho)?;
    let meta = arq
        .metadata()
        .map_err(|e| format!("Falha ao ler metadados de '{}': {e}", caminho.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' não é um arquivo comum.", caminho.display()));
    }
    if meta.len() > MAX_ARQUIVO_LEITURA_BYTES {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    arq.take(MAX_ARQUIVO_LEITURA_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Falha ao ler '{}': {e}", caminho.display()))?;
    let amostra = &bytes[..bytes.len().min(8_192)];
    if memchr::memchr(0, amostra).is_some() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn relativo_bonito(caminho: &Path, base: &Path) -> String {
    let rel = caminho.strip_prefix(base).unwrap_or(caminho);
    rel.to_string_lossy().replace('\\', "/")
}

fn builtin_echo(args: &[String]) -> SaidaBuiltin {
    let (sem_nl, resto) = if args.first().map(String::as_str) == Some("-n") {
        (true, &args[1..])
    } else {
        (false, args)
    };
    let mut s = resto.join(" ");
    if !sem_nl {
        s.push('\n');
    }
    SaidaBuiltin::ok(s)
}

fn builtin_printf(args: &[String]) -> SaidaBuiltin {
    let Some(fmt) = args.first() else {
        return SaidaBuiltin::ok(String::new());
    };
    let mut out = String::new();
    let mut arg_idx = 1usize;
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '\\' => out.push('\\'),
                c => {
                    out.push('\\');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        if chars[i] == '%' && i + 1 < chars.len() {
            match chars[i + 1] {
                '%' => out.push('%'),
                's' | 'd' | 'i' => {
                    if let Some(a) = args.get(arg_idx) {
                        out.push_str(a);
                        arg_idx += 1;
                    }
                }
                c => {
                    out.push('%');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    SaidaBuiltin::ok(out)
}

fn builtin_basename(args: &[String]) -> SaidaBuiltin {
    let Some(raw) = args.first() else {
        return SaidaBuiltin::erro(1, "basename: argumento ausente");
    };
    let nome = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| raw.clone());
    let final_s = if let Some(suf) = args.get(1) {
        nome.strip_suffix(suf).unwrap_or(&nome).to_owned()
    } else {
        nome
    };
    SaidaBuiltin::ok(format!("{final_s}\n"))
}

fn builtin_dirname(args: &[String]) -> SaidaBuiltin {
    let Some(raw) = args.first() else {
        return SaidaBuiltin::erro(1, "dirname: argumento ausente");
    };
    let pai = Path::new(raw)
        .parent()
        .map(|p| {
            let s = p.to_string_lossy().into_owned();
            if s.is_empty() { ".".to_owned() } else { s }
        })
        .unwrap_or_else(|| ".".to_owned());
    SaidaBuiltin::ok(format!("{pai}\n"))
}

fn ler_entrada_ou_arquivos(
    arquivos: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> Result<String, String> {
    if arquivos.is_empty() {
        return Ok(stdin.to_owned());
    }
    let mut out = String::new();
    for raw in arquivos {
        let p = resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura)?;
        let txt = ler_arquivo_texto_seguro(politica, &p)?
            .ok_or_else(|| format!("Arquivo binário ou acima do limite (4 MiB): {raw}"))?;
        out.push_str(&txt);
    }
    Ok(out)
}

fn builtin_cat(args: &[String], stdin: &str, cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut numerar = false;
    let mut arquivos = Vec::new();
    for a in args {
        if a == "-n" {
            numerar = true;
        } else {
            arquivos.push(a.clone());
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    if !numerar {
        return SaidaBuiltin::ok(texto);
    }
    let mut out = String::new();
    for (i, l) in texto.lines().enumerate() {
        out.push_str(&format!("{:>6}\t{l}\n", i + 1));
    }
    SaidaBuiltin::ok(out)
}

fn builtin_head(
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let mut n = 10usize;
    let mut arquivos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-n" {
            if let Some(v) = args.get(i + 1)
                && let Ok(parsed) = v.parse::<usize>()
            {
                n = parsed;
            }
            i += 2;
        } else if let Some(rest) = args[i].strip_prefix("-n")
            && let Ok(parsed) = rest.parse::<usize>()
        {
            n = parsed;
            i += 1;
        } else if let Some(rest) = args[i].strip_prefix('-')
            && let Ok(parsed) = rest.parse::<usize>()
        {
            n = parsed;
            i += 1;
        } else {
            arquivos.push(args[i].clone());
            i += 1;
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let mut out = String::new();
    for l in texto.lines().take(n) {
        out.push_str(l);
        out.push('\n');
    }
    SaidaBuiltin::ok(out)
}

fn builtin_tail(
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let mut n = 10usize;
    let mut arquivos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-n" {
            if let Some(v) = args.get(i + 1)
                && let Ok(parsed) = v.parse::<usize>()
            {
                n = parsed;
            }
            i += 2;
        } else if let Some(rest) = args[i].strip_prefix("-n")
            && let Ok(parsed) = rest.parse::<usize>()
        {
            n = parsed;
            i += 1;
        } else if let Some(rest) = args[i].strip_prefix('-')
            && let Ok(parsed) = rest.parse::<usize>()
        {
            n = parsed;
            i += 1;
        } else {
            arquivos.push(args[i].clone());
            i += 1;
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let linhas: Vec<&str> = texto.lines().collect();
    let ini = linhas.len().saturating_sub(n);
    let mut out = String::new();
    for l in &linhas[ini..] {
        out.push_str(l);
        out.push('\n');
    }
    SaidaBuiltin::ok(out)
}

fn builtin_wc(args: &[String], stdin: &str, cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut so_linhas = false;
    let mut so_palavras = false;
    let mut so_bytes = false;
    let mut arquivos = Vec::new();
    for a in args {
        match a.as_str() {
            "-l" => so_linhas = true,
            "-w" => so_palavras = true,
            "-c" => so_bytes = true,
            _ => arquivos.push(a.clone()),
        }
    }
    let todas = !so_linhas && !so_palavras && !so_bytes;
    let formatar = |texto: &str, rotulo: Option<&str>| -> String {
        let l = texto.lines().count();
        let w = texto.split_whitespace().count();
        let c = texto.len();
        let mut partes = Vec::new();
        if todas || so_linhas {
            partes.push(format!("{l:>7}"));
        }
        if todas || so_palavras {
            partes.push(format!("{w:>7}"));
        }
        if todas || so_bytes {
            partes.push(format!("{c:>7}"));
        }
        match rotulo {
            Some(r) => format!("{} {r}\n", partes.join(" ")),
            None => format!("{}\n", partes.join(" ")),
        }
    };

    if arquivos.is_empty() {
        return SaidaBuiltin::ok(formatar(stdin, None));
    }
    let mut out = String::new();
    let mut total_l = 0usize;
    let mut total_w = 0usize;
    let mut total_c = 0usize;
    for raw in &arquivos {
        let p = match resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura) {
            Ok(p) => p,
            Err(e) => return SaidaBuiltin::erro(1, e),
        };
        let txt = match ler_arquivo_texto_seguro(politica, &p) {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err(e) => return SaidaBuiltin::erro(1, e),
        };
        total_l += txt.lines().count();
        total_w += txt.split_whitespace().count();
        total_c += txt.len();
        out.push_str(&formatar(&txt, Some(raw)));
    }
    if arquivos.len() > 1 {
        let mut partes = Vec::new();
        if todas || so_linhas {
            partes.push(format!("{total_l:>7}"));
        }
        if todas || so_palavras {
            partes.push(format!("{total_w:>7}"));
        }
        if todas || so_bytes {
            partes.push(format!("{total_c:>7}"));
        }
        out.push_str(&format!("{} total\n", partes.join(" ")));
    }
    SaidaBuiltin::ok(out)
}

fn builtin_sort(
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let mut reverso = false;
    let mut numerico = false;
    let mut unico = false;
    let mut arquivos = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' => reverso = true,
                    'n' => numerico = true,
                    'u' => unico = true,
                    _ => {}
                }
            }
        } else {
            arquivos.push(a.clone());
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let mut linhas: Vec<&str> = texto.lines().collect();
    linhas.sort_by(|a, b| {
        let ord = if numerico {
            let na = extrair_numero_inicial(a);
            let nb = extrair_numero_inicial(b);
            na.partial_cmp(&nb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        } else {
            a.cmp(b)
        };
        if reverso { ord.reverse() } else { ord }
    });
    if unico {
        linhas.dedup();
    }
    let mut out = linhas.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    SaidaBuiltin::ok(out)
}

fn extrair_numero_inicial(s: &str) -> f64 {
    let trim = s.trim_start();
    let token = trim
        .split(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .next()
        .unwrap_or("");
    token.parse::<f64>().unwrap_or(0.0)
}

fn builtin_uniq(
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let mut contar = false;
    let mut arquivos = Vec::new();
    for a in args {
        if a == "-c" {
            contar = true;
        } else {
            arquivos.push(a.clone());
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let mut out = String::new();
    let mut atual: Option<&str> = None;
    let mut qtd = 0usize;
    for l in texto.lines() {
        if atual == Some(l) {
            qtd += 1;
        } else {
            if let Some(a) = atual {
                if contar {
                    out.push_str(&format!("{qtd:>7} {a}\n"));
                } else {
                    out.push_str(&format!("{a}\n"));
                }
            }
            atual = Some(l);
            qtd = 1;
        }
    }
    if let Some(a) = atual {
        if contar {
            out.push_str(&format!("{qtd:>7} {a}\n"));
        } else {
            out.push_str(&format!("{a}\n"));
        }
    }
    SaidaBuiltin::ok(out)
}

fn builtin_cut(args: &[String], stdin: &str, cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut delim = '\t';
    let mut campos: Vec<usize> = Vec::new();
    let mut arquivos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-d" {
            if let Some(v) = args.get(i + 1)
                && let Some(c) = v.chars().next()
            {
                delim = c;
            }
            i += 2;
        } else if let Some(v) = args[i].strip_prefix("-d") {
            if let Some(c) = v.chars().next() {
                delim = c;
            }
            i += 1;
        } else if args[i] == "-f" {
            if let Some(v) = args.get(i + 1) {
                parsear_campos_cut(v, &mut campos);
            }
            i += 2;
        } else if let Some(v) = args[i].strip_prefix("-f") {
            parsear_campos_cut(v, &mut campos);
            i += 1;
        } else {
            arquivos.push(args[i].clone());
            i += 1;
        }
    }
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let mut out = String::new();
    for l in texto.lines() {
        let partes: Vec<&str> = l.split(delim).collect();
        let sel: Vec<&str> = campos
            .iter()
            .filter_map(|&idx| idx.checked_sub(1).and_then(|k| partes.get(k)).copied())
            .collect();
        out.push_str(&sel.join(&delim.to_string()));
        out.push('\n');
    }
    SaidaBuiltin::ok(out)
}

fn parsear_campos_cut(spec: &str, out: &mut Vec<usize>) {
    for parte in spec.split(',') {
        if let Some((a, b)) = parte.split_once('-') {
            if let (Ok(ini), Ok(fim)) = (a.parse::<usize>(), b.parse::<usize>()) {
                for k in ini..=fim {
                    out.push(k);
                }
            }
        } else if let Ok(k) = parte.parse::<usize>() {
            out.push(k);
        }
    }
}

fn builtin_tr(args: &[String], stdin: &str) -> SaidaBuiltin {
    if args.first().map(String::as_str) == Some("-d") {
        let Some(remover) = args.get(1) else {
            return SaidaBuiltin::erro(1, "tr -d exige conjunto de caracteres");
        };
        let conj: HashSet<char> = remover.chars().collect();
        let out: String = stdin.chars().filter(|c| !conj.contains(c)).collect();
        return SaidaBuiltin::ok(out);
    }
    if args.len() < 2 {
        return SaidaBuiltin::erro(1, "tr exige dois conjuntos");
    }
    let de: Vec<char> = args[0].chars().collect();
    let para: Vec<char> = args[1].chars().collect();
    if para.is_empty() {
        return SaidaBuiltin::ok(stdin.to_owned());
    }
    let mut out = String::with_capacity(stdin.len());
    for ch in stdin.chars() {
        if let Some(pos) = de.iter().position(|&c| c == ch) {
            let alvo = para.get(pos).copied().or_else(|| para.last().copied());
            if let Some(c) = alvo {
                out.push(c);
            }
        } else {
            out.push(ch);
        }
    }
    SaidaBuiltin::ok(out)
}

fn builtin_ls(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut detalhado = false;
    let mut ocultos = false;
    let mut alvo = ".".to_owned();
    for a in args {
        if a.starts_with('-') {
            if a.contains('l') {
                detalhado = true;
            }
            if a.contains('a') {
                ocultos = true;
            }
        } else {
            alvo = a.clone();
        }
    }
    let dir = match resolver_caminho(politica, cwd, &alvo, ModoAcesso::Leitura) {
        Ok(p) => p,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let Ok(itens) = ler_pasta(politica, &dir) else {
        return SaidaBuiltin::erro(1, format!("ls: não foi possível abrir '{}'", alvo));
    };
    let mut out = String::new();
    for (nome_os, tipo_ent) in itens {
        let nome = nome_os.to_string_lossy().into_owned();
        if !ocultos && nome.starts_with('.') {
            continue;
        }
        if detalhado {
            let tipo = match tipo_ent {
                TipoEntrada::Pasta => "d",
                TipoEntrada::Link => "l",
                TipoEntrada::Arquivo | TipoEntrada::Outro => "-",
            };
            let tam = if tipo_ent == TipoEntrada::Arquivo {
                metadados(politica, &dir.join(&nome_os))
                    .map(|m| m.len())
                    .unwrap_or(0)
            } else {
                0
            };
            out.push_str(&format!("{tipo} {tam:>10} {nome}\n"));
        } else {
            out.push_str(&format!("{nome}\n"));
        }
    }
    SaidaBuiltin::ok(out)
}

fn builtin_stat(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    if args.is_empty() {
        return SaidaBuiltin::erro(1, "stat: informe ao menos um caminho");
    }
    let mut out = String::new();
    for raw in args {
        let p = match resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura) {
            Ok(p) => p,
            Err(e) => return SaidaBuiltin::erro(1, e),
        };
        let meta = match metadados(politica, &p) {
            Ok(m) => m,
            Err(e) => return SaidaBuiltin::erro(1, format!("stat '{raw}': {e}")),
        };
        let tipo = if meta.is_dir() { "dir" } else { "file" };
        out.push_str(&format!("{raw}\t{tipo}\t{} B\n", meta.len()));
    }
    SaidaBuiltin::ok(out)
}

fn builtin_jq(args: &[String], stdin: &str, cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut raw_out = false;
    let mut pos: Vec<String> = Vec::new();
    for a in args {
        if a == "-r" || a == "--raw-output" {
            raw_out = true;
        } else {
            pos.push(a.clone());
        }
    }
    let filtro = pos.first().cloned().unwrap_or_else(|| ".".to_owned());
    let arquivos: Vec<String> = pos.into_iter().skip(1).collect();
    let texto = match ler_entrada_ou_arquivos(&arquivos, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let val: Value = match serde_json::from_str(texto.trim()) {
        Ok(v) => v,
        Err(e) => return SaidaBuiltin::erro(1, format!("jq: JSON inválido: {e}")),
    };
    let resultados = avaliar_filtro_jq(&val, &filtro);
    let mut out = String::new();
    for item in resultados {
        if raw_out && let Some(s) = item.as_str() {
            out.push_str(s);
            out.push('\n');
        } else {
            out.push_str(&serde_json::to_string_pretty(&item).unwrap_or_default());
            out.push('\n');
        }
    }
    SaidaBuiltin::ok(out)
}

fn avaliar_filtro_jq(val: &Value, filtro: &str) -> Vec<Value> {
    let f = filtro.trim();
    if f == "." || f.is_empty() {
        return vec![val.clone()];
    }
    if f == "keys" {
        if let Some(obj) = val.as_object() {
            let ks: Vec<Value> = obj.keys().map(|k| Value::String(k.clone())).collect();
            return vec![Value::Array(ks)];
        }
        return vec![Value::Null];
    }
    if f == "length" {
        let len = match val {
            Value::Array(a) => a.len(),
            Value::Object(o) => o.len(),
            Value::String(s) => s.chars().count(),
            _ => 0,
        };
        return vec![Value::from(len)];
    }
    // Navegação simples por caminho `.a.b[0].c` ou `.items[].name`
    let mut atuais = vec![val.clone()];
    for seg in f.trim_start_matches('.').split('.') {
        if seg.is_empty() {
            continue;
        }
        let mut proximos = Vec::new();
        for cur in atuais {
            if let Some((campo, resto)) = seg.split_once('[') {
                let base = if campo.is_empty() {
                    cur
                } else {
                    cur.get(campo).cloned().unwrap_or(Value::Null)
                };
                if resto == "]" {
                    if let Some(arr) = base.as_array() {
                        proximos.extend(arr.iter().cloned());
                    }
                } else if let Some(idx_s) = resto.strip_suffix(']')
                    && let Ok(idx) = idx_s.parse::<usize>()
                {
                    proximos.push(
                        base.as_array()
                            .and_then(|a| a.get(idx))
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                }
            } else {
                proximos.push(cur.get(seg).cloned().unwrap_or(Value::Null));
            }
        }
        atuais = proximos;
    }
    atuais
}

fn builtin_compact(
    args: &[String],
    stdin: &str,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let texto = match ler_entrada_ou_arquivos(args, stdin, cwd, politica) {
        Ok(t) => t,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let mut comp = compactar_log(&texto);
    if !comp.ends_with('\n') && !comp.is_empty() {
        comp.push('\n');
    }
    SaidaBuiltin::ok(comp)
}

/// `slice arquivo:A-B` ou `slice arquivo A B`
fn builtin_slice(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    if args.is_empty() {
        return SaidaBuiltin::erro(1, "slice: uso `slice arquivo:A-B` ou `slice arquivo A B`");
    }
    let (arq_raw, ini, fim) = if args.len() == 1 {
        let Some((path_part, range_part)) = args[0].rsplit_once(':') else {
            return SaidaBuiltin::erro(1, "slice: formato esperado `arquivo:A-B`");
        };
        let Some((a, b)) = range_part.split_once('-') else {
            return SaidaBuiltin::erro(1, "slice: faixa esperada `A-B`");
        };
        let Ok(ini) = a.parse::<usize>() else {
            return SaidaBuiltin::erro(1, "slice: linha inicial inválida");
        };
        let Ok(fim) = b.parse::<usize>() else {
            return SaidaBuiltin::erro(1, "slice: linha final inválida");
        };
        (path_part.to_owned(), ini, fim)
    } else {
        let Ok(ini) = args[1].parse::<usize>() else {
            return SaidaBuiltin::erro(1, "slice: linha inicial inválida");
        };
        let fim = args
            .get(2)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(ini + 60);
        (args[0].clone(), ini, fim)
    };

    let p = match resolver_caminho(politica, cwd, &arq_raw, ModoAcesso::Leitura) {
        Ok(p) => p,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let txt = match ler_arquivo_texto_seguro(politica, &p) {
        Ok(Some(t)) => t,
        Ok(None) => return SaidaBuiltin::erro(1, "slice: arquivo binário ou acima de 4 MiB"),
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let linhas: Vec<&str> = txt.lines().collect();
    let a = ini.max(1);
    let b = fim.max(a).min(linhas.len());
    if a > linhas.len() || linhas.is_empty() {
        return SaidaBuiltin::ok(format!(
            "[slice {arq_raw}: arquivo tem {} linhas]\n",
            linhas.len()
        ));
    }
    let mut out = format!("# {arq_raw} (L{a}-L{b} de {})\n", linhas.len());
    for (idx, l) in linhas[a - 1..b].iter().enumerate() {
        out.push_str(&format!("L{}: {l}\n", a + idx));
    }
    SaidaBuiltin::ok(out)
}

/// `outline <arquivo|pasta>` — mapa estrutural de símbolos com `L<n>` (20–40× menor que o bruto).
fn builtin_outline(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    if args.is_empty() {
        return SaidaBuiltin::erro(1, "outline: informe um ou mais arquivos");
    }
    let mut out = String::new();
    for raw in args {
        let p = match resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura) {
            Ok(p) => p,
            Err(e) => return SaidaBuiltin::erro(1, e),
        };
        let txt = match ler_arquivo_texto_seguro(politica, &p) {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err(e) => return SaidaBuiltin::erro(1, e),
        };
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let total = txt.lines().count();
        out.push_str(&format!("## {raw} ({total} L)\n"));
        let mut achados = 0usize;
        for (i, linha) in txt.lines().enumerate() {
            if eh_linha_outline(&ext, linha) {
                out.push_str(&format!("L{}: {}\n", i + 1, linha.trim_end()));
                achados += 1;
            }
        }
        if achados == 0 {
            out.push_str("(sem símbolos estruturais detectados)\n");
        }
    }
    SaidaBuiltin::ok(out)
}

pub fn eh_linha_outline(ext: &str, linha: &str) -> bool {
    let trim = linha.trim_start();
    if trim.is_empty() || trim.starts_with("//") || trim.starts_with("/*") {
        return false;
    }
    match ext {
        "rs" => {
            let sem_vis = remover_visibilidade_rust(trim);
            sem_vis.starts_with("fn ")
                || sem_vis.starts_with("async fn ")
                || sem_vis.starts_with("const fn ")
                || sem_vis.starts_with("struct ")
                || sem_vis.starts_with("enum ")
                || sem_vis.starts_with("trait ")
                || sem_vis.starts_with("impl ")
                || sem_vis.starts_with("impl<")
                || sem_vis.starts_with("mod ")
                || sem_vis.starts_with("type ")
                || (trim.starts_with("pub ") && sem_vis.starts_with("const "))
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            let sem_exp = trim
                .strip_prefix("export default ")
                .or_else(|| trim.strip_prefix("export "))
                .unwrap_or(trim);
            sem_exp.starts_with("function ")
                || sem_exp.starts_with("async function ")
                || sem_exp.starts_with("class ")
                || sem_exp.starts_with("interface ")
                || sem_exp.starts_with("type ")
                || sem_exp.starts_with("enum ")
        }
        "py" => {
            trim.starts_with("def ") || trim.starts_with("async def ") || trim.starts_with("class ")
        }
        "go" => trim.starts_with("func ") || trim.starts_with("type "),
        "md" | "markdown" => {
            let h = trim.bytes().take_while(|&b| b == b'#').count();
            (1..=4).contains(&h) && trim.as_bytes().get(h) == Some(&b' ')
        }
        "toml" => trim.starts_with('[') && trim.ends_with(']'),
        _ => false,
    }
}

fn remover_visibilidade_rust(s: &str) -> &str {
    if let Some(resto) = s.strip_prefix("pub(")
        && let Some((_, apos)) = resto.split_once(") ")
    {
        return apos;
    }
    s.strip_prefix("pub ").unwrap_or(s)
}

/// `diff [-u] <arquivo1> <arquivo2>` usando `similar::TextDiff` (zero dependências novas).
fn builtin_diff(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let arquivos: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if arquivos.len() < 2 {
        return SaidaBuiltin::erro(1, "diff: informe dois arquivos");
    }
    let p1 = match resolver_caminho(politica, cwd, arquivos[0], ModoAcesso::Leitura) {
        Ok(p) => p,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let p2 = match resolver_caminho(politica, cwd, arquivos[1], ModoAcesso::Leitura) {
        Ok(p) => p,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let t1 = match ler_arquivo_texto_seguro(politica, &p1) {
        Ok(Some(t)) => t,
        Ok(None) => return SaidaBuiltin::erro(1, "diff: arquivo 1 binário ou muito grande"),
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let t2 = match ler_arquivo_texto_seguro(politica, &p2) {
        Ok(Some(t)) => t,
        Ok(None) => return SaidaBuiltin::erro(1, "diff: arquivo 2 binário ou muito grande"),
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    if t1 == t2 {
        return SaidaBuiltin::ok(String::new());
    }
    let diff = TextDiff::from_lines(&t1, &t2);
    let unificado = diff
        .unified_diff()
        .context_radius(3)
        .header(arquivos[0], arquivos[1])
        .to_string();
    SaidaBuiltin {
        stdout: unificado,
        stderr: String::new(),
        codigo: 1,
    }
}

/// `fd [-t f|d] [-e ext] [-H] [--max-depth N] [padrao] [caminho]`
fn builtin_fd(args: &[String], cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut tipo_filtro: Option<char> = None;
    let mut exts: Vec<String> = Vec::new();
    let mut ocultos = false;
    let mut max_prof: Option<usize> = None;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--hidden" => {
                ocultos = true;
                i += 1;
            }
            "--no-ignore" => {
                i += 1;
            }
            "-t" | "--type" => {
                if let Some(v) = args.get(i + 1) {
                    tipo_filtro = v.chars().next();
                }
                i += 2;
            }
            "-e" | "--extension" => {
                if let Some(v) = args.get(i + 1) {
                    exts.push(v.trim_start_matches('.').to_ascii_lowercase());
                }
                i += 2;
            }
            "-d" | "--max-depth" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(n) = v.parse::<usize>()
                {
                    max_prof = Some(n);
                }
                i += 2;
            }
            outro if outro.starts_with('-') => {
                i += 1;
            }
            p => {
                pos.push(p.to_owned());
                i += 1;
            }
        }
    }

    let (padrao_opt, caminho_raw) = match pos.len() {
        0 => (None, ".".to_owned()),
        1 => {
            if pos[0] == "." || pos[0].contains('/') || cwd.join(&pos[0]).is_dir() {
                (None, pos[0].clone())
            } else {
                (Some(pos[0].clone()), ".".to_owned())
            }
        }
        _ => (Some(pos[0].clone()), pos[1].clone()),
    };

    let raiz = match resolver_caminho(politica, cwd, &caminho_raw, ModoAcesso::Leitura) {
        Ok(p) => p,
        Err(e) => return SaidaBuiltin::erro(1, e),
    };
    let re = match padrao_opt {
        Some(ref pat) if pat != "." => {
            match RegexBuilder::new(pat).case_insensitive(true).build() {
                Ok(r) => Some(r),
                Err(e) => return SaidaBuiltin::erro(2, format!("fd: regex inválido '{pat}': {e}")),
            }
        }
        _ => None,
    };

    let incluir_dirs = tipo_filtro != Some('f');
    let entradas = coletar_arquivos(politica, &raiz, ocultos, max_prof, incluir_dirs);
    let mut out = String::new();
    for (p, eh_dir) in entradas {
        if tipo_filtro == Some('f') && eh_dir {
            continue;
        }
        if tipo_filtro == Some('d') && !eh_dir {
            continue;
        }
        if !exts.is_empty() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !exts.iter().any(|e| e == &ext) {
                continue;
            }
        }
        let rel = relativo_bonito(&p, cwd);
        if let Some(ref r) = re
            && !r.is_match(&rel)
        {
            continue;
        }
        out.push_str(&rel);
        out.push('\n');
    }
    SaidaBuiltin::ok(out)
}

/// `rg` / `grep` com suporte a `-i`, `-F`, `-l`, `-c`, `-n`, `-v`, `-e pat`, `--counts`
/// (múltiplos padrões em uma única varredura usando `aho-corasick` ou `regex`).
fn builtin_rg(args: &[String], stdin: &str, cwd: &Path, politica: &PoliticaShell) -> SaidaBuiltin {
    let mut ignore_case = false;
    let mut literal = false;
    let mut so_arquivos = false;
    let mut so_contagem = false;
    let mut modo_counts = false;
    let mut inverter = false;
    let mut mostrar_numero = true;
    let mut padroes: Vec<String> = Vec::new();
    let mut caminhos: Vec<String> = Vec::new();
    let mut exts_glob: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--ignore-case" => {
                ignore_case = true;
                i += 1;
            }
            "-F" | "--fixed-strings" => {
                literal = true;
                i += 1;
            }
            "-l" | "--files-with-matches" => {
                so_arquivos = true;
                i += 1;
            }
            "-c" | "--count" => {
                so_contagem = true;
                i += 1;
            }
            "--counts" => {
                modo_counts = true;
                i += 1;
            }
            "-v" | "--invert-match" => {
                inverter = true;
                i += 1;
            }
            "-N" | "--no-line-number" => {
                mostrar_numero = false;
                i += 1;
            }
            "-n" | "--line-number" => {
                mostrar_numero = true;
                i += 1;
            }
            "-e" | "--regexp" => {
                if let Some(v) = args.get(i + 1) {
                    padroes.push(v.clone());
                }
                i += 2;
            }
            "-g" | "--glob" => {
                if let Some(v) = args.get(i + 1)
                    && let Some(ext) = v.strip_prefix("*.")
                {
                    exts_glob.push(ext.to_ascii_lowercase());
                }
                i += 2;
            }
            "--" => {
                for resto in &args[i + 1..] {
                    if padroes.is_empty() {
                        padroes.push(resto.clone());
                    } else {
                        caminhos.push(resto.clone());
                    }
                }
                break;
            }
            outro if outro.starts_with('-') && outro.len() > 1 => {
                for ch in outro[1..].chars() {
                    match ch {
                        'i' => ignore_case = true,
                        'F' => literal = true,
                        'l' => so_arquivos = true,
                        'c' => so_contagem = true,
                        'v' => inverter = true,
                        'n' => mostrar_numero = true,
                        'N' => mostrar_numero = false,
                        _ => {}
                    }
                }
                i += 1;
            }
            val => {
                if padroes.is_empty() {
                    padroes.push(val.to_owned());
                } else {
                    caminhos.push(val.to_owned());
                }
                i += 1;
            }
        }
    }

    if padroes.is_empty() {
        return SaidaBuiltin::erro(2, "rg: padrão obrigatório");
    }

    // Modo `--counts`: conta cada padrão em uma única varredura (zero passes repetidos).
    if modo_counts {
        return executar_rg_counts(
            &padroes,
            &caminhos,
            &exts_glob,
            ignore_case,
            literal,
            cwd,
            politica,
        );
    }

    let combinada = if literal {
        padroes
            .iter()
            .map(|p| regex::escape(p))
            .collect::<Vec<_>>()
            .join("|")
    } else {
        padroes.join("|")
    };
    let re = match RegexBuilder::new(&combinada)
        .case_insensitive(ignore_case)
        .build()
    {
        Ok(r) => r,
        Err(e) => return SaidaBuiltin::erro(2, format!("rg: regex inválido: {e}")),
    };

    // Caso stdin (pipeline `cmd | rg padrao`) sem caminhos explícitos e com stdin preenchido
    if caminhos.is_empty() && !stdin.is_empty() {
        let mut out = String::new();
        let mut qtd = 0usize;
        for (idx, linha) in stdin.lines().enumerate() {
            let casou = re.is_match(linha) ^ inverter;
            if casou {
                qtd += 1;
                if !so_contagem {
                    if mostrar_numero {
                        out.push_str(&format!("{}:{linha}\n", idx + 1));
                    } else {
                        out.push_str(&format!("{linha}\n"));
                    }
                }
            }
        }
        if so_contagem {
            out = format!("{qtd}\n");
        }
        return SaidaBuiltin {
            stdout: out,
            stderr: String::new(),
            codigo: if qtd > 0 { 0 } else { 1 },
        };
    }

    let alvos_raw = if caminhos.is_empty() {
        vec![".".to_owned()]
    } else {
        caminhos
    };

    let mut arquivos: Vec<PathBuf> = Vec::new();
    for raw in &alvos_raw {
        let p = match resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura) {
            Ok(p) => p,
            Err(e) => return SaidaBuiltin::erro(2, e),
        };
        let meta = metadados(politica, &p).ok();
        if meta.as_ref().is_some_and(|m| m.is_file()) {
            arquivos.push(p);
        } else if meta.as_ref().is_some_and(|m| m.is_dir()) {
            for (arq, _) in coletar_arquivos(politica, &p, false, None, false) {
                arquivos.push(arq);
            }
        }
    }

    let mut out = String::new();
    let mut total_casamentos = 0usize;

    for arq in arquivos {
        if !exts_glob.is_empty() {
            let ext = arq
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !exts_glob.iter().any(|e| e == &ext) {
                continue;
            }
        }
        let Ok(Some(txt)) = ler_arquivo_texto_seguro(politica, &arq) else {
            continue;
        };
        let rel = relativo_bonito(&arq, cwd);
        let mut qtd_arq = 0usize;
        for (idx, linha) in txt.lines().enumerate() {
            let casou = re.is_match(linha) ^ inverter;
            if casou {
                qtd_arq += 1;
                total_casamentos += 1;
                if so_arquivos {
                    out.push_str(&format!("{rel}\n"));
                    break;
                }
                if !so_contagem {
                    if mostrar_numero {
                        out.push_str(&format!("{rel}:{}:{linha}\n", idx + 1));
                    } else {
                        out.push_str(&format!("{rel}:{linha}\n"));
                    }
                }
            }
        }
        if so_contagem && qtd_arq > 0 {
            out.push_str(&format!("{rel}:{qtd_arq}\n"));
        }
    }

    SaidaBuiltin {
        stdout: out,
        stderr: String::new(),
        codigo: if total_casamentos > 0 { 0 } else { 1 },
    }
}

fn executar_rg_counts(
    padroes: &[String],
    caminhos: &[String],
    exts_glob: &[String],
    ignore_case: bool,
    literal: bool,
    cwd: &Path,
    politica: &PoliticaShell,
) -> SaidaBuiltin {
    let alvos_raw = if caminhos.is_empty() {
        vec![".".to_owned()]
    } else {
        caminhos.to_vec()
    };
    let mut arquivos = Vec::new();
    for raw in &alvos_raw {
        let p = match resolver_caminho(politica, cwd, raw, ModoAcesso::Leitura) {
            Ok(p) => p,
            Err(e) => return SaidaBuiltin::erro(2, e),
        };
        let meta = metadados(politica, &p).ok();
        if meta.as_ref().is_some_and(|m| m.is_file()) {
            arquivos.push(p);
        } else if meta.as_ref().is_some_and(|m| m.is_dir()) {
            for (arq, _) in coletar_arquivos(politica, &p, false, None, false) {
                arquivos.push(arq);
            }
        }
    }

    let mut contagens: BTreeMap<usize, usize> = BTreeMap::new();
    for idx in 0..padroes.len() {
        contagens.insert(idx, 0);
    }

    if literal {
        let ac = match AhoCorasickBuilder::new()
            .ascii_case_insensitive(ignore_case)
            .build(padroes)
        {
            Ok(a) => a,
            Err(e) => return SaidaBuiltin::erro(2, format!("rg --counts: {e}")),
        };
        for arq in arquivos {
            if !exts_glob.is_empty() {
                let ext = arq
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !exts_glob.iter().any(|e| e == &ext) {
                    continue;
                }
            }
            let Ok(Some(txt)) = ler_arquivo_texto_seguro(politica, &arq) else {
                continue;
            };
            for linha in txt.lines() {
                let mut vistos = vec![false; padroes.len()];
                for m in ac.find_iter(linha) {
                    let pid = m.pattern().as_usize();
                    if !vistos[pid] {
                        vistos[pid] = true;
                        if let Some(c) = contagens.get_mut(&pid) {
                            *c += 1;
                        }
                    }
                }
            }
        }
    } else {
        let mut regexes = Vec::with_capacity(padroes.len());
        for p in padroes {
            match RegexBuilder::new(p).case_insensitive(ignore_case).build() {
                Ok(r) => regexes.push(r),
                Err(e) => return SaidaBuiltin::erro(2, format!("rg --counts regex '{p}': {e}")),
            }
        }
        for arq in arquivos {
            if !exts_glob.is_empty() {
                let ext = arq
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !exts_glob.iter().any(|e| e == &ext) {
                    continue;
                }
            }
            let Ok(Some(txt)) = ler_arquivo_texto_seguro(politica, &arq) else {
                continue;
            };
            for linha in txt.lines() {
                for (pid, re) in regexes.iter().enumerate() {
                    if re.is_match(linha)
                        && let Some(c) = contagens.get_mut(&pid)
                    {
                        *c += 1;
                    }
                }
            }
        }
    }

    let mut out = String::new();
    let mut total = 0usize;
    for (pid, pat) in padroes.iter().enumerate() {
        let n = contagens.get(&pid).copied().unwrap_or(0);
        total += n;
        out.push_str(&format!("{pat}: {n}\n"));
    }
    SaidaBuiltin {
        stdout: out,
        stderr: String::new(),
        codigo: if total > 0 { 0 } else { 1 },
    }
}

async fn builtin_fetch(
    args: &[String],
    politica: &PoliticaShell,
    cache_web: &CacheWeb,
    metricas: &MetricasShell,
) -> SaidaBuiltin {
    let opc = match parsear_args_fetch(args) {
        Ok(o) => o,
        Err(e) => return SaidaBuiltin::erro(2, e),
    };
    match executar_fetch(&opc, cache_web, politica.permitir_rede).await {
        Ok(res) => {
            metricas.registrar_fetch(res.do_cache, res.bytes_originais, res.saida.len());
            let mut s = res.saida;
            if !s.ends_with('\n') {
                s.push('\n');
            }
            SaidaBuiltin::ok(s)
        }
        Err(e) => SaidaBuiltin::erro(1, e),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[tokio::test]
    async fn builtins_outline_slice_rg_counts_fd_diff_jq_funcionam_sem_spawn() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let ws = dir.path().join("ws");
        assert!(fs::create_dir_all(ws.join("src")).is_ok());
        assert!(
            fs::write(
                ws.join("src/lib.rs"),
                "pub struct Alfa;\npub fn soma(a: i32, b: i32) -> i32 {\n    a + b\n}\nfn interna() {}\n"
            )
            .is_ok()
        );
        assert!(
            fs::write(
                ws.join("src/lib2.rs"),
                "pub struct Alfa;\npub fn soma(a: i32, b: i32) -> i32 {\n    a + b + 1\n}\n"
            )
            .is_ok()
        );
        let pol = PoliticaShell::para_raiz(ws.clone(), dir.path().join("estado"));
        let cache = CacheWeb::novo(dir.path().join("cache"));
        let met = MetricasShell::novo();

        let out_o = executar_builtin(
            "outline",
            &["src/lib.rs".to_owned()],
            "",
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_o.codigo, 0);
        assert!(out_o.stdout.contains("L1: pub struct Alfa;"));
        assert!(out_o.stdout.contains("L2: pub fn soma"));

        let out_s = executar_builtin(
            "slice",
            &["src/lib.rs:2-4".to_owned()],
            "",
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_s.codigo, 0);
        assert!(out_s.stdout.contains("L3:     a + b"));

        let out_rg = executar_builtin(
            "rg",
            &[
                "--counts".to_owned(),
                "-F".to_owned(),
                "-e".to_owned(),
                "struct ".to_owned(),
                "-e".to_owned(),
                "fn ".to_owned(),
                "src".to_owned(),
            ],
            "",
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_rg.codigo, 0);
        assert!(out_rg.stdout.contains("struct : 2"));
        assert!(out_rg.stdout.contains("fn : 3"));

        let out_fd = executar_builtin(
            "fd",
            &[
                "-t".to_owned(),
                "f".to_owned(),
                "-e".to_owned(),
                "rs".to_owned(),
            ],
            "",
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_fd.codigo, 0);
        assert!(out_fd.stdout.contains("src/lib.rs"));

        let out_diff = executar_builtin(
            "diff",
            &["src/lib.rs".to_owned(), "src/lib2.rs".to_owned()],
            "",
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_diff.codigo, 1);
        assert!(out_diff.stdout.contains("+    a + b + 1"));

        let out_jq = executar_builtin(
            "jq",
            &["-r".to_owned(), ".a.b".to_owned()],
            r#"{"a":{"b":"ok"}}"#,
            &ws,
            &pol,
            &cache,
            &met,
        )
        .await;
        assert_eq!(out_jq.codigo, 0);
        assert_eq!(out_jq.stdout.trim(), "ok");
    }
}
