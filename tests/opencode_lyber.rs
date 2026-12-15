#![forbid(unsafe_code)]
//! Leo: conta `chave_api` do OpenCode com variante `lyber` (funcionário @buscador-bugs
//! em `lyber/deepseek-v4.1-flash-1214-abliterated`). A chave do perfil vai em LYBER_API_KEY nas
//! duas gerações (1.19.6 e 2.5.1), e a LYBER_API_KEY que vem do ambiente do motor nunca chega
//! ao agente, com ou sem chave no perfil.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use motor::agentes::Tabela;
use motor::processo::{self, AmbienteAgente};
use motor::segredos::Segredo;

type Res = Result<(), Box<dyn std::error::Error>>;

const DE_FORA: &str = "ly-de-fora-nunca-entra";
const DO_PERFIL: &str = "ly-do-perfil-teste-1234567890";
const OC_DE_FORA: &str = "oc-de-fora-nunca-entra";

fn ambiente_do_motor() -> Vec<(OsString, OsString)> {
    vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("LYBER_API_KEY".into(), DE_FORA.into()),
        ("OPENCODE_API_KEY".into(), OC_DE_FORA.into()),
    ]
}

fn pastas(rotulo: &str) -> (PathBuf, PathBuf, PathBuf) {
    let raiz = std::env::temp_dir().join(format!(
        "motor-oc-lyber-{rotulo}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    (raiz.join("perfil"), raiz.join("sessao"), raiz)
}

fn var(amb: &AmbienteAgente, chave: &str) -> Option<String> {
    amb.vars
        .get(&OsString::from(chave))
        .map(|v| v.to_string_lossy().into_owned())
}

#[test]
fn variante_lyber_poe_a_chave_do_perfil_em_lyber_api_key() -> Res {
    let tabela = Tabela::embutida();
    for versao in ["1.19.6", "2.5.1"] {
        let e = tabela
            .entrada("opencode", versao)
            .ok_or("entrada do opencode ausente")?;
        let (perfil, sessao, raiz) = pastas(versao);
        let chave = Segredo::novo(DO_PERFIL.to_owned());
        let amb = AmbienteAgente::montar_de_ambiente(
            e,
            ambiente_do_motor(),
            Some(&chave),
            Some("lyber"),
            &perfil,
            Some(&sessao),
            "sessao-lyber",
        );
        // A chave do perfil vai no segredo, na variável da variante.
        let (nome, valor) = amb.segredo.as_ref().ok_or("sem segredo")?;
        assert_eq!(nome, &OsString::from("LYBER_API_KEY"), "{versao}");
        assert_eq!(valor.expor(), DO_PERFIL, "{versao}");
        // Nada de fora sobra nas variáveis comuns.
        assert!(var(&amb, "LYBER_API_KEY").is_none(), "{versao}");
        assert!(var(&amb, "OPENCODE_API_KEY").is_none(), "{versao}");
        assert!(var(&amb, "OPENCODE_CONFIG_CONTENT").is_some(), "{versao}");
        let _ = std::fs::remove_dir_all(&raiz);
    }
    Ok(())
}

#[tokio::test]
async fn processo_do_agente_recebe_so_a_chave_do_perfil() -> Res {
    let tabela = Tabela::embutida();
    for versao in ["1.19.6", "2.5.1"] {
        let e = tabela
            .entrada("opencode", versao)
            .ok_or("entrada do opencode ausente")?;
        let (perfil, sessao, raiz) = pastas(versao);
        let chave = Segredo::novo(DO_PERFIL.to_owned());
        let amb = AmbienteAgente::montar_de_ambiente(
            e,
            ambiente_do_motor(),
            Some(&chave),
            Some("lyber"),
            &perfil,
            Some(&sessao),
            "sessao-lyber-filho",
        );
        let mut cmd = processo::preparar(
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 5".into()],
            Path::new("/"),
            amb,
            false,
        )?;
        let dbg = format!("{cmd:?} {cmd:#?}");
        assert!(
            !dbg.contains(DO_PERFIL),
            "{versao}: chave no Debug do Command"
        );
        let mut filho = cmd.spawn()?;
        let pid = filho.id().ok_or("filho sem pid")? as i32;
        let environ = std::fs::read(format!("/proc/{pid}/environ"))?;
        processo::matar_arvore(pid);
        let _ = filho.wait().await;
        let entradas: Vec<&[u8]> = environ.split(|b| *b == 0).collect();
        let tem = |k: &str, v: &str| {
            let esperado = format!("{k}={v}");
            entradas.contains(&esperado.as_bytes())
        };
        let tem_chave = |k: &str| {
            let pref = format!("{k}=");
            entradas.iter().any(|x| x.starts_with(pref.as_bytes()))
        };
        assert!(tem("LYBER_API_KEY", DO_PERFIL), "{versao}");
        assert!(!tem("LYBER_API_KEY", DE_FORA), "{versao}");
        assert!(
            !tem_chave("OPENCODE_API_KEY"),
            "{versao}: variante lyber não injeta OPENCODE_API_KEY"
        );
        let _ = std::fs::remove_dir_all(&raiz);
    }
    Ok(())
}

#[test]
fn lyber_api_key_de_fora_some_sem_chave_e_em_outra_variante() -> Res {
    let tabela = Tabela::embutida();
    for versao in ["1.19.6", "2.5.1"] {
        let e = tabela
            .entrada("opencode", versao)
            .ok_or("entrada do opencode ausente")?;
        let (perfil, sessao, raiz) = pastas(versao);

        // Perfil sem credencial (modelos gratuitos): nenhuma chave de fora passa.
        let amb = AmbienteAgente::montar_de_ambiente(
            e,
            ambiente_do_motor(),
            None,
            Some("lyber"),
            &perfil,
            Some(&sessao),
            "sessao-sem-chave",
        );
        assert!(amb.segredo.is_none(), "{versao}");
        assert!(var(&amb, "LYBER_API_KEY").is_none(), "{versao}");
        assert!(var(&amb, "OPENCODE_API_KEY").is_none(), "{versao}");

        // Variante padrão: a chave vai em OPENCODE_API_KEY e a Lyber de fora some.
        let chave = Segredo::novo("oc-do-perfil-1234567890".to_owned());
        let amb = AmbienteAgente::montar_de_ambiente(
            e,
            ambiente_do_motor(),
            Some(&chave),
            None,
            &perfil,
            Some(&sessao),
            "sessao-padrao",
        );
        let (nome, _) = amb.segredo.as_ref().ok_or("sem segredo")?;
        assert_eq!(nome, &OsString::from("OPENCODE_API_KEY"), "{versao}");
        assert!(var(&amb, "LYBER_API_KEY").is_none(), "{versao}");
        assert!(var(&amb, "OPENCODE_API_KEY").is_none(), "{versao}");
        let _ = std::fs::remove_dir_all(&raiz);
    }
    Ok(())
}
