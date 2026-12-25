//! `motor perfil login <perfil>` (nona entrega, P-26 (a); M-40 a M-45).
//!
//! Abre o fluxo de login do **agente oficial**, sem modificação (M-45), no
//! terminal da pessoa, já apontado para a pasta de configuração do perfil
//! (M-44). Não é tela de login do motor (M-42): o motor só sobe o
//! executável da tabela de agentes e espera ele sair. Travas:
//!
//! - só pela linha de comando local; não é comando do contrato, e nada que
//!   chega do servidor chama isto;
//! - o processo herda o terminal direto (entrada, saída e erro), sem pty nem
//!   cano do motor, e nada do que passa por ele é lido nem registrado;
//! - executável e argumentos vêm só da tabela (`credenciais.login`), sem
//!   shell;
//! - ambiente limpo: só as variáveis de terminal, idioma e tela de
//!   `PASSAR`, as fixadas pela tabela (`ambiente.fixar`), a pasta do perfil
//!   (`credenciais.pasta_config_variavel`) e o cache comum de pacotes do nó
//!   (`processo::cache_pacotes_para`, sem credencial). Nenhuma variável de credencial,
//!   e nenhuma das que a tabela manda tirar;
//! - `permitir_login_no_agente` da política local tem de estar ligado.
//!
//! O motor não abre, lê, copia nem move nada da pasta do perfil (M-41): quem
//! grava o login lá é o agente.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::agentes::Entrada;

/// Variáveis do ambiente da pessoa que passam ao fluxo de login: terminal,
/// idioma, pasta pessoal e o que o agente usa para abrir o navegador. Não
/// passa variável de credencial nem de proxy (o endereço de proxy pode levar
/// usuário e senha; ver P-50).
pub const PASSAR: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TMPDIR",
    "TZ",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "BROWSER",
];

/// O ambiente do fluxo de login, a partir do ambiente da pessoa.
pub fn ambiente(
    e: &Entrada,
    pasta_config: &Path,
    pasta_sessao: Option<&Path>,
    de: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let de: std::collections::BTreeMap<OsString, OsString> = de.collect();
    let cache_desligado = crate::processo::cache_pacotes_desligado(&de);
    let mut v: Vec<(OsString, OsString)> = de
        .into_iter()
        .filter(|(k, _)| PASSAR.iter().any(|p| k == p))
        .filter(|(k, _)| {
            !e.ambiente
                .remover
                .iter()
                .any(|r| crate::processo::casa_remocao_env(k, r))
        })
        .filter(|(k, _)| {
            e.credenciais
                .chave_api_variavel
                .as_deref()
                .is_none_or(|c| k != c)
                && !e
                    .credenciais
                    .chave_api_variaveis_por_variante
                    .values()
                    .any(|c| k == c.as_str())
        })
        .collect();
    for (k, val) in &e.ambiente.fixar {
        v.retain(|(x, _)| x != k.as_str());
        v.push((k.into(), val.into()));
    }
    for (k, val) in &e.credenciais.guarda_em_arquivo {
        v.retain(|(x, _)| x != k.as_str());
        v.push((k.into(), val.into()));
    }
    if let Some(var) = &e.credenciais.pasta_config_variavel {
        v.retain(|(x, _)| x != var.as_str());
        v.push((var.into(), pasta_config.as_os_str().to_owned()));
    }
    for (var, sub) in &e.credenciais.pastas_extras {
        v.retain(|(x, _)| x != var.as_str());
        let base = if e.credenciais.pastas_novas.iter().any(|n| n == var) {
            pasta_sessao
        } else {
            Some(pasta_config)
        };
        if let Some(b) = base {
            v.push((var.into(), b.join(sub).into_os_string()));
        }
    }
    // Tarefa 10: o login vê o mesmo cache comum de pacotes que as sessões do perfil.
    if !cache_desligado {
        let ja: std::collections::BTreeMap<OsString, OsString> = v.iter().cloned().collect();
        for (k, p) in crate::processo::cache_pacotes_para(e, &ja, pasta_config) {
            v.retain(|(x, _)| x != k);
            v.push((k.into(), p.into_os_string()));
        }
    }
    v
}

/// Prepara o processo do fluxo de login, sem subir. Recusa quando a tabela
/// não traz login para este agente, quando falta o executável, ou quando há
/// `pastas_novas` sem `pasta_sessao` isolada (M-47).
pub fn preparar(
    e: &Entrada,
    pasta_config: &Path,
    pasta_sessao: Option<&Path>,
) -> Result<Command, String> {
    let l = e
        .credenciais
        .login
        .as_ref()
        .filter(|_| e.credenciais.login_no_agente_permitido)
        .ok_or_else(|| {
            format!(
                "o agente {} não tem login no próprio agente na tabela",
                e.id
            )
        })?;
    let exe = crate::processo::achar_executavel(&l.executavel).ok_or_else(|| {
        format!(
            "o executável de login do agente ({}) não está instalado nesta máquina",
            l.executavel
        )
    })?;
    crate::processo::preparar_pastas_do_perfil(e, pasta_config)
        .map_err(|x| format!("a pasta do perfil não ficou pronta: {x}"))?;
    if !e.credenciais.pastas_novas.is_empty() {
        let ps = pasta_sessao.ok_or_else(|| {
            "a pasta isolada do login (pastas_novas) não foi informada".to_owned()
        })?;
        crate::processo::preparar_pastas_da_sessao(e, ps)
            .map_err(|x| format!("a pasta isolada do login não ficou pronta: {x}"))?;
    }
    let flags_pasta = crate::processo::argumentos_de_pasta_perfil(e, pasta_config)
        .map_err(|x| format!("as flags de pasta do perfil não ficaram prontas: {x}"))?;
    let mut c = Command::new(exe);
    c.args(&l.argumentos)
        .args(&flags_pasta)
        .env_clear()
        .envs(ambiente(e, pasta_config, pasta_sessao, std::env::vars_os()))
        .current_dir(pasta_config)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    #[cfg(target_os = "linux")]
    crate::sistema::processos::linux::aplicar_umask_077(&mut c);
    Ok(c)
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::agentes::Tabela;

    #[test]
    fn ambiente_do_login_leva_so_a_pasta_do_perfil() {
        let t = Tabela::embutida();
        let e = t.entrada("claude", "0.112.0").unwrap();
        let de = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/x"),
            ("TERM", "xterm"),
            ("ANTHROPIC_API_KEY", "sk-ant-api-falsa"),
            ("ANTHROPIC_AUTH_TOKEN", "falso"),
            ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-falso"),
            ("CLAUDE_CONFIG_DIR", "/outra/pasta"),
            ("HTTPS_PROXY", "http://u:senha@proxy:3128"),
            ("MOTOR_QUALQUER", "x"),
            ("SEGREDO_QUALQUER", "x"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let v = ambiente(e, Path::new("/perfis/p/config"), None, de.into_iter());
        let nomes: Vec<String> = v
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for proibida in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "HTTPS_PROXY",
            "MOTOR_QUALQUER",
            "SEGREDO_QUALQUER",
        ] {
            assert!(!nomes.iter().any(|n| n == proibida), "{proibida} passou");
        }
        let pasta: Vec<_> = v.iter().filter(|(k, _)| k == "CLAUDE_CONFIG_DIR").collect();
        assert_eq!(pasta.len(), 1);
        assert_eq!(pasta[0].1, "/perfis/p/config");
        assert!(nomes.iter().any(|n| n == "PATH") && nomes.iter().any(|n| n == "TERM"));
        assert!(nomes.iter().any(|n| n == "DISABLE_AUTOUPDATER"));
    }

    #[test]
    fn ambiente_do_login_isola_pastas_novas_fora_do_perfil() {
        let t = Tabela::embutida();
        let e = t.entrada("opencode", "1.19.6").unwrap();
        let de = [("PATH", "/usr/bin"), ("HOME", "/home/pessoa")]
            .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let v = ambiente(
            e,
            Path::new("/perfis/p/config"),
            Some(Path::new("/run/motor/a/login-1")),
            de.into_iter(),
        );
        let pegar = |k: &str| {
            v.iter()
                .find(|(x, _)| x == k)
                .map(|(_, val)| val.to_string_lossy().into_owned())
        };
        assert_eq!(pegar("XDG_DATA_HOME").as_deref(), Some("/perfis/p/config"));
        assert_eq!(
            pegar("XDG_STATE_HOME").as_deref(),
            Some("/perfis/p/config/estado")
        );
        assert_eq!(
            pegar("XDG_CACHE_HOME").as_deref(),
            Some("/perfis/p/config/cache")
        );
        assert_eq!(
            pegar("XDG_CONFIG_HOME").as_deref(),
            Some("/run/motor/a/login-1/configuracao")
        );
        assert_eq!(pegar("HOME").as_deref(), Some("/run/motor/a/login-1/casa"));
        // Sem pasta_sessao, pastas_novas não caem no perfil nem herdam o HOME da pessoa.
        let v_sem = ambiente(
            e,
            Path::new("/perfis/p/config"),
            None,
            [(OsString::from("HOME"), OsString::from("/home/pessoa"))].into_iter(),
        );
        assert!(
            !v_sem
                .iter()
                .any(|(k, _)| k == "HOME" || k == "XDG_CONFIG_HOME")
        );

        // `preparar` falha fechado sem pasta isolada quando há `pastas_novas`,
        // e com ela não cria `configuracao`/`casa` dentro do perfil compartilhado.
        let mut e_login = e.clone();
        e_login.credenciais.login_no_agente_permitido = true;
        e_login.credenciais.login = Some(crate::agentes::ComandoLogin {
            executavel: "/bin/sh".into(),
            argumentos: vec!["-c".into(), "true".into()],
        });
        let raiz = std::env::temp_dir().join(format!("motor-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let perfil = raiz.join("perfil");
        let sessao_login = raiz.join("exec/a/login-1");
        assert!(preparar(&e_login, &perfil, None).is_err());
        preparar(&e_login, &perfil, Some(&sessao_login)).expect("preparar com pasta isolada");
        assert!(perfil.join("estado").is_dir());
        assert!(perfil.join("cache").is_dir());
        assert!(!perfil.join("configuracao").exists());
        assert!(!perfil.join("casa").exists());
        assert!(sessao_login.join("configuracao").is_dir());
        assert!(sessao_login.join("casa").is_dir());
        let _ = std::fs::remove_dir_all(&raiz);
    }

    #[test]
    fn login_desliga_dbus_remove_wildcard_e_passa_flags_de_pasta() {
        let t = Tabela::embutida();
        let a = t.entrada("antigravity", "1.5.17").unwrap();
        let de = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/pessoa"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("CLOUDSDK_CONFIG", "/home/pessoa/.config/gcloud"),
            ("LD_PRELOAD", "/tmp/mal.so"),
            ("NODE_OPTIONS", "--require=/tmp/x.js"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let v = ambiente(a, Path::new("/perfis/ag/config"), None, de.into_iter());
        let pegar = |k: &str| {
            v.iter()
                .find(|(x, _)| x == k)
                .map(|(_, val)| val.to_string_lossy().into_owned())
        };
        assert_eq!(
            pegar("DBUS_SESSION_BUS_ADDRESS").as_deref(),
            Some("disabled:")
        );
        assert_eq!(pegar("HOME").as_deref(), Some("/perfis/ag/config"));
        assert!(pegar("CLOUDSDK_CONFIG").is_none());
        assert!(pegar("LD_PRELOAD").is_none());
        assert!(pegar("NODE_OPTIONS").is_none());

        // Flags de pasta do perfil são validadas e repassadas em `preparar`.
        let mut com_flags = a.clone();
        com_flags
            .credenciais
            .pasta_config_flags
            .insert("--gemini-dir".into(), "gemini".into());
        com_flags.credenciais.login = Some(crate::agentes::ComandoLogin {
            executavel: "/bin/sh".into(),
            argumentos: vec!["-c".into(), "true".into()],
        });
        let raiz = std::env::temp_dir().join(format!("motor-login-flags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let perfil = raiz.join("perfil");
        let cmd = preparar(&com_flags, &perfil, None).expect("preparar com flags");
        let args: Vec<String> = cmd
            .get_args()
            .map(|x| x.to_string_lossy().into_owned())
            .collect();
        assert!(args.windows(2).any(|w| {
            w[0] == "--gemini-dir" && w[1] == perfil.join("gemini").display().to_string()
        }));
        assert!(
            perfil
                .join(".gemini/antigravity-cli/settings.json")
                .is_file()
        );
        let cfg_txt =
            std::fs::read_to_string(perfil.join(".gemini/antigravity-cli/settings.json")).unwrap();
        assert!(
            cfg_txt.contains("\"useG1Credits\": false")
                || cfg_txt.contains("\"useG1Credits\":false")
        );
        let _ = std::fs::remove_dir_all(&raiz);
    }

    /// Tarefa 10: o login vê o mesmo cache comum de pacotes do nó, sem levar
    /// credencial; desligado pelo motor, nada muda.
    #[test]
    fn login_usa_cache_comum_de_pacotes() {
        let t = Tabela::embutida();
        let a = t.entrada("antigravity", "1.5.17").unwrap();
        let raiz = std::env::temp_dir().join(format!("motor-login-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let perfil = raiz.join("motor/perfis/c10-ct_p/config");
        crate::processo::preparar_pastas_do_perfil(a, &perfil).unwrap();
        let de = || {
            [
                ("PATH", "/usr/bin"),
                ("HOME", "/home/pessoa"),
                ("NPM_TOKEN", "npm_falso"),
            ]
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        };
        let v = ambiente(a, &perfil, None, de().into_iter());
        let pegar = |v: &[(OsString, OsString)], k: &str| {
            v.iter()
                .find(|(x, _)| x == k)
                .map(|(_, val)| std::path::PathBuf::from(val))
        };
        assert_eq!(
            pegar(&v, "npm_config_cache"),
            Some(raiz.join("motor/cache-pacotes/npm"))
        );
        assert_eq!(
            pegar(&v, "pnpm_config_store_dir"),
            Some(raiz.join("motor/cache-pacotes/pnpm/store"))
        );
        assert_eq!(pegar(&v, "HOME"), Some(perfil.clone()));
        assert!(pegar(&v, "NPM_TOKEN").is_none());
        let off = ambiente(
            a,
            &perfil,
            None,
            de().into_iter()
                .chain([(OsString::from("MOTOR_CACHE_PACOTES"), OsString::from("0"))]),
        );
        assert!(pegar(&off, "npm_config_cache").is_none());
        assert!(pegar(&off, "MOTOR_CACHE_PACOTES").is_none());
        let _ = std::fs::remove_dir_all(&raiz);
    }
}
