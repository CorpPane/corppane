//! F0b da frente de plugins, guarda: instruções de app são conteúdo de terceiro. Hoje
//! nada consome `injetar_instrucoes_neste_turno` (o vínculo MCP só marca quando injetar). Este
//! teste falha no dia em que um fonte de `crates/*/src` passar a ler essa marca sem também usar
//! `cercar_conteudo_terceiro` (`nucleo_codemode`), a cerca com o aviso do Code Mode.
//!
//! Conta como "ler" qualquer `.injetar_instrucoes_neste_turno` que não seja `self.` (a
//! serialização da própria struct). A declaração do campo e o construtor
//! (`injetar_instrucoes_neste_turno: …`) não contam.

use std::path::{Path, PathBuf};

fn fontes(dir: &Path, saida: &mut Vec<PathBuf>) {
    let Ok(entradas) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entradas.flatten() {
        let p = e.path();
        let nome = e.file_name().to_string_lossy().into_owned();
        if nome.starts_with('.') || nome == "target" {
            continue;
        }
        if p.is_dir() {
            fontes(&p, saida);
        } else if nome.ends_with(".rs") {
            saida.push(p);
        }
    }
}

#[test]
fn quem_le_injetar_instrucoes_tambem_cerca_o_texto() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("pasta crates")
        .to_path_buf();
    let mut todos = Vec::new();
    for e in std::fs::read_dir(&crates).expect("ler crates").flatten() {
        let src = e.path().join("src");
        if src.is_dir() {
            fontes(&src, &mut todos);
        }
    }
    assert!(
        todos.iter().any(|p| p.ends_with("c4/mcp_e_range.rs")),
        "a varredura não achou mcp_e_range.rs: a guarda ficou cega"
    );
    let mut sem_cerca = Vec::new();
    for p in &todos {
        let texto = std::fs::read_to_string(p).unwrap_or_default();
        let le = texto
            .match_indices(".injetar_instrucoes_neste_turno")
            .any(|(i, _)| !texto[..i].ends_with("self"));
        if le && !texto.contains("cercar_conteudo_terceiro") {
            sem_cerca.push(p.display().to_string());
        }
    }
    assert!(
        sem_cerca.is_empty(),
        "leem injetar_instrucoes_neste_turno sem cercar_conteudo_terceiro: {sem_cerca:?}"
    );
}
