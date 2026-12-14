//! O motor instalável (terceira entrega, regra P-11): a unidade de serviço
//! de usuário do systemd, os scripts de instalação e de conferência da
//! delegação, e o guia `docs/instalar.md`.
//!
//! Esta máquina não tem `systemd-analyze`. O teste faz uma conferência
//! equivalente da unidade (seções e diretivas conhecidas, valores das que
//! importam, nenhum segredo) e, onde houver `systemd-analyze`, roda também
//! `systemd-analyze --user verify`. Nada é instalado e o serviço não é
//! ligado. Fonte consultada: `systemd.resource-control(5)` em man7.org
//! (Delegate=, DelegateSubgroup=). As demais diretivas são as de uso comum
//! do systemd, sem página relida nesta entrega (PROVENANCE.md).

use std::collections::BTreeMap;
use std::path::Path;

const RAIZ: &str = env!("CARGO_MANIFEST_DIR");

fn ler(p: &str) -> String {
    std::fs::read_to_string(Path::new(RAIZ).join(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// Seção -> lista de (diretiva, valor), na ordem do arquivo.
fn unidade(texto: &str) -> BTreeMap<String, Vec<(String, String)>> {
    let mut u: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut secao: Option<String> = None;
    for (n, l) in texto.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            secao = Some(s.to_owned());
            u.entry(s.to_owned()).or_default();
            continue;
        }
        let s = secao
            .clone()
            .unwrap_or_else(|| panic!("linha {} fora de seção", n + 1));
        let (k, v) = l
            .split_once('=')
            .unwrap_or_else(|| panic!("linha {} sem '=': {l}", n + 1));
        u.get_mut(&s)
            .unwrap()
            .push((k.trim().to_owned(), v.trim().to_owned()));
    }
    u
}

fn valor<'a>(u: &'a BTreeMap<String, Vec<(String, String)>>, s: &str, k: &str) -> Option<&'a str> {
    u.get(s)?
        .iter()
        .find(|(x, _)| x == k)
        .map(|(_, v)| v.as_str())
}

/// Algo com forma de chave ou de segredo (prefixos comuns de chave de API).
fn parece_segredo(t: &str) -> bool {
    let t = t.to_lowercase();
    [
        "sk-",
        "api_key",
        "apikey",
        "api-key",
        "token",
        "secret",
        "senha",
        "password",
        "anthropic_",
    ]
    .iter()
    .any(|p| t.contains(p))
}

#[test]
fn unidade_de_servico_valida() {
    let texto = ler("dist/systemd/motor.service");
    let u = unidade(&texto);
    let conhecidas: BTreeMap<&str, &[&str]> = BTreeMap::from([
        (
            "Unit",
            &["Description", "Documentation", "After", "Wants"][..],
        ),
        (
            "Service",
            &[
                "Type",
                "ExecStart",
                "Restart",
                "RestartSec",
                "Delegate",
                "DelegateSubgroup",
                "KillMode",
                "TimeoutStopSec",
                "UMask",
            ][..],
        ),
        ("Install", &["WantedBy"][..]),
    ]);
    assert_eq!(
        u.keys().map(String::as_str).collect::<Vec<_>>(),
        ["Install", "Service", "Unit"],
        "seções"
    );
    for (s, itens) in &u {
        for (k, _) in itens {
            assert!(
                conhecidas[s.as_str()].contains(&k.as_str()),
                "diretiva desconhecida ou não revista: [{s}] {k}"
            );
        }
    }
    // Valores que importam.
    assert_eq!(
        valor(&u, "Service", "Delegate"),
        Some("yes"),
        "P-11: Delegate=yes"
    );
    assert_eq!(valor(&u, "Service", "Type"), Some("exec"));
    assert_eq!(valor(&u, "Service", "KillMode"), Some("process"));
    assert_eq!(valor(&u, "Service", "UMask"), Some("0077"));
    assert_eq!(
        valor(&u, "Install", "WantedBy"),
        Some("default.target"),
        "unidade de usuário"
    );
    let exec = valor(&u, "Service", "ExecStart").unwrap();
    assert!(
        exec.starts_with("%h/") || exec.starts_with('/'),
        "ExecStart com caminho absoluto: {exec}"
    );
    assert!(exec.ends_with(" executar"), "{exec}");
    // Nunca como administrador nem com outro usuário (é unidade de usuário).
    for proibida in [
        "User",
        "Group",
        "Environment",
        "EnvironmentFile",
        "PassEnvironment",
        "LoadCredential",
        "SetCredential",
    ] {
        assert!(
            valor(&u, "Service", proibida).is_none(),
            "{proibida}= não vai na unidade"
        );
    }
    // Nenhum segredo em linha nenhuma (só comentários falam de chave).
    for (s, itens) in &u {
        for (k, v) in itens {
            assert!(!parece_segredo(v), "[{s}] {k} tem forma de segredo");
        }
    }
    // Restart e prazos com números válidos.
    assert!(
        valor(&u, "Service", "RestartSec")
            .unwrap()
            .parse::<u32>()
            .is_ok()
    );
    assert!(
        valor(&u, "Service", "TimeoutStopSec")
            .unwrap()
            .parse::<u32>()
            .is_ok()
    );
    assert!(["on-failure", "always"].contains(&valor(&u, "Service", "Restart").unwrap()));
}

/// Onde houver `systemd-analyze`, a verificação do próprio systemd.
#[test]
fn systemd_analyze_verify_quando_houver() {
    let tem = std::process::Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !tem {
        eprintln!(
            "systemd-analyze ausente nesta máquina: valeu a conferência equivalente de unidade_de_servico_valida"
        );
        return;
    }
    let pasta = Path::new(env!("CARGO_TARGET_TMPDIR")).join("unidade");
    let _ = std::fs::remove_dir_all(&pasta);
    std::fs::create_dir_all(&pasta).unwrap();
    // O executável do ExecStart precisa existir para o verify: aponta para o
    // motor compilado, só nesta cópia.
    let t = ler("dist/systemd/motor.service")
        .replace("%h/.local/bin/motor", env!("CARGO_BIN_EXE_motor"));
    let arq = pasta.join("motor.service");
    std::fs::write(&arq, t).unwrap();
    let o = std::process::Command::new("systemd-analyze")
        .args(["--user", "verify"])
        .arg(&arq)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "systemd-analyze verify: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn scripts_de_instalacao() {
    for s in [
        "scripts/instalar-servico.sh",
        "scripts/conferir-delegacao.sh",
    ] {
        let o = std::process::Command::new("sh")
            .arg("-n")
            .arg(Path::new(RAIZ).join(s))
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{s}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let t = ler(s);
        assert!(
            !t.contains("EnvironmentFile") && !t.contains("Environment="),
            "{s} não mexe em Environment"
        );
        assert!(
            !t.contains("sudo ") || s.ends_with("instalar-servico.sh"),
            "{s} não chama administrador"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(Path::new(RAIZ).join(s))
                .unwrap()
                .permissions(),
        );
        assert!(mode & 0o111 != 0, "{s} executável");
    }
    let inst = ler("scripts/instalar-servico.sh");
    // O enable-linger é só sugerido (echo), nunca executado pelo script.
    for l in inst
        .lines()
        .filter(|l| l.contains("enable-linger") && !l.trim_start().starts_with('#'))
    {
        assert!(
            l.trim_start().starts_with("echo"),
            "o script não executa enable-linger: {l}"
        );
    }
    assert!(inst.contains("systemctl --user enable --now motor.service"));
    assert!(
        inst.contains("id -u") && inst.contains("administrador"),
        "recusa rodar como administrador"
    );
    let conf = ler("scripts/conferir-delegacao.sh");
    assert!(
        conf.contains("-p Delegate")
            && conf.contains("cgroup.controllers")
            && conf.contains("subtree_control")
    );
}

#[test]
fn guia_de_instalacao() {
    let g = ler("docs/instalar.md");
    for tema in [
        "systemd",
        "cgroup v2",
        "Node.js",
        "--ignore-scripts",
        "politica.toml",
        "motor parear",
        "perfil criar",
        "systemctl --user status",
        "Delegate=yes",
    ] {
        assert!(g.contains(tema), "instalar.md não fala de {tema}");
    }
    assert!(
        g.contains("enable-linger") && g.contains("normalmente pede administrador"),
        "enable-linger e administrador"
    );
    // Nenhuma chave em Environment= ou EnvironmentFile=.
    for l in g.lines() {
        if l.contains("EnvironmentFile=") {
            assert!(
                l.contains("Não ponha") || l.contains("nem em"),
                "EnvironmentFile só na advertência: {l}"
            );
        }
        if let Some(i) = l.find("Environment=") {
            assert!(!parece_segredo(&l[i..]), "chave em Environment=: {l}");
        }
    }
    // A política do exemplo usa o nome novo do teto (P-16).
    assert!(g.contains("teto_sessoes_acordadas") && !g.contains("teto_sessoes_rodando"));
}
