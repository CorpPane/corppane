//! Embute o portal web (`web/`) no executável (C-4; B-5; Base-3, item 1.2).
//!
//! Percorre `web/`, gera em `$OUT_DIR/ativos.rs` a tabela de ativos
//! (caminho, bytes, tipo, SHA-256 do arquivo de origem) e calcula a
//! `versao_ativos` determinística sobre o conteúdo (nomes ordenados +
//! tamanhos + bytes). No `index.html` e no `manifest.webmanifest`, as
//! referências absolutas a `/ativos/...` são reescritas aqui para
//! `/ativos/<versao>/...` (C-5), nunca a cada pedido. Sem dependência nova:
//! só `sha2`, que o `servico` já usa.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Arquivos cujas referências absolutas a `/ativos/` são reescritas.
const REESCRITOS: &[&str] = &["index.html", "manifest.webmanifest"];

fn hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn tipo_de(nome: &str) -> &'static str {
    match nome.rsplit_once('.').map(|(_, e)| e) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("webmanifest") => "application/manifest+json",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("png") => "image/png",
        _ => panic!("web/{nome}: tipo de arquivo sem mapeamento no build.rs"),
    }
}

fn percorrer(raiz: &Path, d: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut itens: Vec<_> = std::fs::read_dir(d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .map(|e| e.expect("entrada de web/").path())
        .collect();
    itens.sort();
    for p in itens {
        let nome = p.file_name().and_then(|n| n.to_str()).expect("nome UTF-8");
        assert!(!nome.starts_with('.'), "{}: oculto em web/", p.display());
        let meta = std::fs::symlink_metadata(&p).expect("metadados");
        assert!(
            !meta.file_type().is_symlink(),
            "{}: link simbólico em web/",
            p.display()
        );
        if meta.is_dir() {
            percorrer(raiz, &p, out);
        } else {
            let rel = p
                .strip_prefix(raiz)
                .expect("dentro de web/")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8"))
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, p));
        }
    }
}

fn resolver_build_sha(manifest_dir: &Path) -> String {
    println!("cargo:rerun-if-env-changed=CORPPANE_BUILD_SHA");
    if let Ok(v) = std::env::var("CORPPANE_BUILD_SHA") {
        let limpo = v.trim();
        if !limpo.is_empty()
            && limpo.len() <= 40
            && limpo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return limpo.to_owned();
        }
    }
    if let Ok(out) = std::process::Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .current_dir(manifest_dir)
        .output()
        && out.status.success()
    {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !sha.is_empty() {
            if let Ok(head) = std::process::Command::new("git")
                .args(["rev-parse", "--git-path", "HEAD"])
                .current_dir(manifest_dir)
                .output()
                && head.status.success()
            {
                let p = PathBuf::from(String::from_utf8_lossy(&head.stdout).trim());
                let abs = if p.is_absolute() {
                    p
                } else {
                    manifest_dir.join(p)
                };
                if abs.exists() {
                    println!("cargo:rerun-if-changed={}", abs.display());
                }
            }
            return sha;
        }
    }
    "dev".to_owned()
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let build_sha = resolver_build_sha(&manifest_dir);
    println!("cargo:rustc-env=CORPPANE_BUILD_SHA={build_sha}");

    let raiz = manifest_dir.join("web");
    let saida = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    // Qualquer mudança em web/ refaz a compilação (o Cargo varre a pasta).
    println!("cargo:rerun-if-changed=web");
    println!("cargo:rerun-if-changed=build.rs");

    let mut arquivos = Vec::new();
    percorrer(&raiz, &raiz, &mut arquivos);
    arquivos.sort_by(|a, b| a.0.cmp(&b.0));
    let conteudos: Vec<(String, PathBuf, Vec<u8>)> = arquivos
        .into_iter()
        .map(|(rel, p)| {
            println!("cargo:rerun-if-changed={}", p.display());
            let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (rel, p, b)
        })
        .collect();

    // Versão determinística: nomes ordenados, tamanho e bytes de origem.
    let mut tudo = Vec::new();
    for (rel, _, b) in &conteudos {
        tudo.extend_from_slice(rel.as_bytes());
        tudo.push(0);
        tudo.extend_from_slice(&(b.len() as u64).to_be_bytes());
        tudo.extend_from_slice(b);
    }
    let versao = hex(&tudo)[..16].to_owned();

    let reescritos = saida.join("web-reescrito");
    std::fs::create_dir_all(&reescritos).unwrap();
    let mut rs = String::new();
    let _ = writeln!(
        rs,
        "/// Gerado por `build.rs`: versão dos ativos embutidos (C-5)."
    );
    let _ = writeln!(rs, "pub const VERSAO_ATIVOS: &str = {versao:?};");
    let _ = writeln!(
        rs,
        "/// Gerado por `build.rs`: a tabela dos ativos de `web/` (C-4)."
    );
    let _ = writeln!(rs, "pub static EMBUTIDOS: &[Embutido] = &[");
    for (rel, p, b) in &conteudos {
        let tipo = tipo_de(rel);
        let fonte = if REESCRITOS.contains(&rel.as_str()) {
            let texto = std::str::from_utf8(b).expect("HTML/manifesto em UTF-8");
            // Só referências absolutas entre aspas: `"/ativos/...`.
            let novo = texto.replace("\"/ativos/", &format!("\"/ativos/{versao}/"));
            let alvo = reescritos.join(rel.replace('/', "__"));
            std::fs::write(&alvo, novo).unwrap();
            alvo
        } else {
            p.clone()
        };
        let _ = writeln!(
            rs,
            "    Embutido {{ caminho: {rel:?}, tipo: {tipo:?}, sha256_origem: {:?}, reescrito: {}, bytes: include_bytes!({:?}) }},",
            hex(b),
            REESCRITOS.contains(&rel.as_str()),
            fonte.display().to_string()
        );
    }
    let _ = writeln!(rs, "];");
    std::fs::write(saida.join("ativos.rs"), rs).unwrap();

    gerar_extensao_embutida(&manifest_dir, &saida);
}

fn extrair_versao_manifesto_extensao(json: &str) -> String {
    let chave = "\"version\"";
    let inicio = json
        .find(chave)
        .expect("extensao/manifest.json deve conter campo \"version\"");
    let resto = &json[inicio + chave.len()..];
    let apos_dois_pontos = resto
        .trim_start()
        .strip_prefix(':')
        .expect("extensao/manifest.json: esperado ':' apos \"version\"")
        .trim_start();
    let apos_aspas = apos_dois_pontos
        .strip_prefix('"')
        .expect("extensao/manifest.json: valor de \"version\" deve ser string");
    let fim = apos_aspas
        .find('"')
        .expect("extensao/manifest.json: string \"version\" sem fechamento");
    let versao = apos_aspas[..fim].trim();
    assert!(
        !versao.is_empty()
            && versao.len() <= 32
            && !versao.contains("..")
            && versao
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "extensao/manifest.json: versao invalida: {versao:?}"
    );
    versao.to_owned()
}

fn percorrer_extensao(raiz: &Path, d: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut itens: Vec<_> = std::fs::read_dir(d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .map(|e| e.expect("entrada de extensao/").path())
        .collect();
    itens.sort();
    for p in itens {
        let nome = p.file_name().and_then(|n| n.to_str()).expect("nome UTF-8");
        if nome.starts_with('.') || nome.ends_with('~') || nome.ends_with(".tmp") {
            continue;
        }
        let meta = std::fs::symlink_metadata(&p).expect("metadados extensao");
        assert!(
            !meta.file_type().is_symlink(),
            "{}: link simbólico em extensao/",
            p.display()
        );
        if meta.is_dir() {
            percorrer_extensao(raiz, &p, out);
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(raiz)
                .expect("dentro de extensao/")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8"))
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, p));
        }
    }
}

fn gerar_extensao_embutida(manifest_dir: &Path, saida: &Path) {
    let extensao_raiz = manifest_dir.join("../../extensao");
    assert!(
        extensao_raiz.is_dir(),
        "pasta extensao/ ausente em {}",
        extensao_raiz.display()
    );
    println!("cargo:rerun-if-changed={}", extensao_raiz.display());
    let mut arquivos = Vec::new();
    percorrer_extensao(&extensao_raiz, &extensao_raiz, &mut arquivos);
    arquivos.sort_by(|a, b| a.0.cmp(&b.0));

    let manifesto_path = extensao_raiz.join("manifest.json");
    let manifesto_txt = std::fs::read_to_string(&manifesto_path)
        .unwrap_or_else(|e| panic!("{}: {e}", manifesto_path.display()));
    let versao = extrair_versao_manifesto_extensao(&manifesto_txt);

    let mut rs = String::new();
    let _ = writeln!(
        rs,
        "/// Gerado por `build.rs`: versão da extensão Chrome embutida no binário."
    );
    let _ = writeln!(rs, "pub const VERSAO_EXTENSAO_EMBUTIDA: &str = {versao:?};");
    let _ = writeln!(
        rs,
        "/// Gerado por `build.rs`: arquivos da extensão Chrome embutidos em `extensao/`."
    );
    let _ = writeln!(
        rs,
        "pub static ARQUIVOS_EXTENSAO_EMBUTIDA: &[(&str, &[u8])] = &["
    );
    for (rel, p) in &arquivos {
        println!("cargo:rerun-if-changed={}", p.display());
        let _ = writeln!(
            rs,
            "    ({rel:?}, include_bytes!({:?})),",
            p.display().to_string()
        );
    }
    let _ = writeln!(rs, "];");
    std::fs::write(saida.join("extensao_embutida.rs"), rs).unwrap();
}
