//! M-60: o protocolo dos agentes fica numa camada só (a crate `motor-acp`).
//! M-63: nenhum agente nem adaptador de fornecedor entra no projeto.

use std::path::Path;

fn arquivos_rs(dir: &Path, saida: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            arquivos_rs(&p, saida);
        } else if p.extension().is_some_and(|x| x == "rs") {
            saida.push(p);
        }
    }
}

#[test]
fn so_motor_acp_conhece_a_biblioteca_do_protocolo() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo = std::fs::read_to_string(raiz.join("Cargo.toml")).unwrap();
    assert!(
        !cargo.contains("agent-client-protocol"),
        "o pacote motor não pode depender da crate do ACP"
    );
    let mut fontes = Vec::new();
    arquivos_rs(&raiz.join("src"), &mut fontes);
    assert!(!fontes.is_empty());
    for f in fontes {
        let t = std::fs::read_to_string(&f).unwrap();
        assert!(
            !t.contains("agent_client_protocol"),
            "{} usa a crate do ACP fora da camada",
            f.display()
        );
    }
    let acp = std::fs::read_to_string(raiz.join("crates/motor-acp/Cargo.toml")).unwrap();
    assert!(
        acp.contains("agent-client-protocol = \"=5.6.1\""),
        "versão da biblioteca do protocolo fixada (M-60)"
    );
}

#[test]
fn nenhum_agente_empacotado() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Nada de Node no projeto: o adaptador é instalado pela pessoa.
    for proibido in ["package.json", "node_modules", "package-lock.json"] {
        assert!(
            !raiz.join(proibido).exists(),
            "{proibido} não pode existir no repositório (M-63)"
        );
    }
    let lock = std::fs::read_to_string(raiz.join("Cargo.lock")).unwrap();
    for nome in ["claude", "anthropic"] {
        assert!(
            !lock
                .lines()
                .any(|l| l.starts_with("name = ") && l.contains(nome)),
            "dependência com '{nome}' no Cargo.lock (M-63)"
        );
    }
}
