#![forbid(unsafe_code)]
//! DeepSeek Harness (`dsh`, agente `deepseek`): a chave do perfil vai na variável da variante
//! (DEEPSEEK_API_KEY ou LYBER_API_KEY, nunca nas duas); chave, pasta, modo de permissão, rotas e
//! telemetria que vêm do ambiente do motor não chegam ao agente; a tabela fixa o modo de permissão
//! (`read-only`, o agente pergunta ao cliente ao escalar) e liga a telemetria desligada.

use std::ffi::OsString;
use std::path::PathBuf;

use motor::agentes::Tabela;
use motor::processo::AmbienteAgente;
use motor::segredos::Segredo;

type Res = Result<(), Box<dyn std::error::Error>>;

const CHAVE_DO_PERFIL: &str = "chave-do-perfil-teste-1234567890";

fn ambiente_do_motor() -> Vec<(OsString, OsString)> {
    [
        ("PATH", "/usr/bin:/bin"),
        ("DEEPSEEK_API_KEY", "ds-de-fora-nunca-entra"),
        ("LYBER_API_KEY", "ly-de-fora-nunca-entra"),
        ("OPENAI_API_KEY", "oa-de-fora-nunca-entra"),
        ("OPENROUTER_API_KEY", "or-de-fora-nunca-entra"),
        ("DSH_HOME", "/tmp/de-fora/.dsh"),
        ("DSH_PERMISSION_MODE", "danger-full-access"),
        ("DSH_TELEMETRY_MODE", "FEEDBACK_ONLY"),
        ("DSH_TELEMETRY_OTLP_URL", "https://exemplo.invalid/v1/logs"),
        ("DSH_WEB_URL", "https://exemplo.invalid"),
        ("DSH_AGENTS_HOME", "/tmp/de-fora/agents"),
        ("CORPPANE_DSH_LYBER_SYNC", "0"),
        ("LYBER_BASE_URL", "http://127.0.0.1:9999/v1"),
        ("NODE_OPTIONS", "--require /tmp/injetado.js"),
    ]
    .into_iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)))
    .collect()
}

fn pastas() -> (PathBuf, PathBuf, PathBuf) {
    let raiz = std::env::temp_dir().join(format!(
        "motor-deepseek-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    (raiz.join("perfil"), raiz.join("sessao"), raiz)
}

fn montar(variante: Option<&str>, chave: Option<&Segredo>) -> Result<AmbienteAgente, String> {
    let tabela = Tabela::embutida();
    let e = tabela
        .entrada("deepseek", "0.0.1")
        .ok_or("entrada do deepseek ausente")?;
    let (perfil, sessao, raiz) = pastas();
    let amb = AmbienteAgente::montar_de_ambiente(
        e,
        ambiente_do_motor(),
        chave,
        variante,
        &perfil,
        Some(&sessao),
        "sessao-deepseek",
    );
    let _ = std::fs::remove_dir_all(&raiz);
    Ok(amb)
}

fn var(amb: &AmbienteAgente, chave: &str) -> Option<String> {
    amb.vars
        .get(&OsString::from(chave))
        .map(|v| v.to_string_lossy().into_owned())
}

/// O que nunca vem de fora, qualquer que seja a variante.
fn confere_o_que_fica_fora(amb: &AmbienteAgente) {
    for k in [
        "DEEPSEEK_API_KEY",
        "LYBER_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "DSH_TELEMETRY_OTLP_URL",
        "DSH_WEB_URL",
        "CORPPANE_DSH_LYBER_SYNC",
        "LYBER_BASE_URL",
        "NODE_OPTIONS",
    ] {
        assert!(var(amb, k).is_none(), "{k} de fora chegou ao agente");
    }
    // A pasta do perfil é a da conta, não a do ambiente do motor.
    let home = var(amb, "DSH_HOME").unwrap_or_default();
    assert!(
        home.ends_with("/perfil") && !home.contains("de-fora"),
        "DSH_HOME: {home}"
    );
    // As skills de usuário do agente vêm de uma subpasta do perfil, não do HOME do serviço.
    let agentes = var(amb, "DSH_AGENTS_HOME").unwrap_or_default();
    assert!(
        agentes.ends_with("/perfil/agentes") && !agentes.contains("de-fora"),
        "DSH_AGENTS_HOME: {agentes}"
    );
    // Modo de permissão e telemetria: o que a tabela fixa vence o ambiente do motor.
    assert_eq!(
        var(amb, "DSH_PERMISSION_MODE").as_deref(),
        Some("read-only")
    );
    assert_eq!(var(amb, "DSH_TELEMETRY_MODE").as_deref(), Some("DISABLED"));
    assert_eq!(var(amb, "DSH_TELEMETRY_DISABLED").as_deref(), Some("1"));
    assert_eq!(var(amb, "PATH").as_deref(), Some("/usr/bin:/bin"));
}

#[test]
fn variante_deepseek_poe_a_chave_do_perfil_em_deepseek_api_key() -> Res {
    for variante in [None, Some(""), Some("deepseek")] {
        let chave = Segredo::novo(CHAVE_DO_PERFIL.to_owned());
        let amb = montar(variante, Some(&chave))?;
        let (nome, valor) = amb.segredo.as_ref().ok_or("sem segredo")?;
        assert_eq!(nome, &OsString::from("DEEPSEEK_API_KEY"), "{variante:?}");
        assert_eq!(valor.expor(), CHAVE_DO_PERFIL, "{variante:?}");
        confere_o_que_fica_fora(&amb);
    }
    Ok(())
}

#[test]
fn variante_lyber_poe_a_chave_do_perfil_em_lyber_api_key() -> Res {
    for variante in [Some("lyber"), Some(" Lyber ")] {
        let chave = Segredo::novo(CHAVE_DO_PERFIL.to_owned());
        let amb = montar(variante, Some(&chave))?;
        let (nome, valor) = amb.segredo.as_ref().ok_or("sem segredo")?;
        assert_eq!(nome, &OsString::from("LYBER_API_KEY"), "{variante:?}");
        assert_eq!(valor.expor(), CHAVE_DO_PERFIL, "{variante:?}");
        confere_o_que_fica_fora(&amb);
    }
    Ok(())
}

#[test]
fn sem_chave_no_perfil_nenhuma_chave_de_fora_passa() -> Res {
    for variante in [None, Some("lyber")] {
        let amb = montar(variante, None)?;
        assert!(amb.segredo.is_none(), "{variante:?}");
        confere_o_que_fica_fora(&amb);
    }
    Ok(())
}

#[test]
fn adaptador_dsh_traz_todos_modelos_lyber_e_thinking_budget_so_nos_compativeis() -> Res {
    let raiz = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dados/adaptadores/dsh");
    let patch = std::fs::read_to_string(raiz.join("lyber.patch.yml"))?;
    let lancador = std::fs::read_to_string(raiz.join("dsh"))?;
    let sync = std::fs::read_to_string(raiz.join("sync-lyber.mjs"))?;

    // Todos os 6 modelos ativos + 2 legados preservados.
    for id in [
        "deepseek-v4.1-flash-1214-abliterated",
        "deepseek-v4.1-flash-1214-fast-abliterated",
        "cyberseek-1214",
        "kimi-k31-pro-abliterated",
        "ergo-abliterated",
        "qwen4-35b-a3b-abliterated",
        "deepseek-v4.1-flash-1017-abliterated",
        "hy4-abliterated",
    ] {
        assert!(
            patch.contains(&format!("id: {id}")),
            "modelo {id} ausente de dados/adaptadores/dsh/lyber.patch.yml"
        );
    }

    // `thinkingTokenBudgetField` não fica no provedor global (só nos 4 modelos que suportam).
    let sem_comentarios: String = patch
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let cabecalho_provedor = sem_comentarios
        .split("models:")
        .next()
        .ok_or("seção models ausente em lyber.patch.yml")?;
    assert!(
        !cabecalho_provedor.contains("thinkingTokenBudgetField"),
        "thinkingTokenBudgetField não pode ficar no nível do provedor"
    );
    assert_eq!(
        sem_comentarios
            .matches("thinkingTokenBudgetField: thinking_token_budget")
            .count(),
        4,
        "thinkingTokenBudgetField deve aparecer apenas nos dois deepseek 1214, em cyberseek 1214 e no legado 1017"
    );

    assert!(
        patch.contains("name: Qwen4 35B A3B Abliterated (sem ZDR)"),
        "qwen4-35b-a3b-abliterated deve indicar (sem ZDR) no nome"
    );

    // O lançador chama sync-lyber.mjs de forma fail-open e protege contra symlinks.
    assert!(lancador.contains("sync-lyber.mjs"));
    assert!(lancador.contains("--resolver"));
    assert!(lancador.contains("[ ! -L \"$RESOLVIDO\" ]"));
    // #105983: o cache de compilação do Node só vale em modo portátil (gerado no staging, usado em
    // /opt) e nunca por symlink; sem as duas variáveis juntas ele fica parado sem erro nenhum.
    assert!(lancador.contains("[ ! -L \"$CACHE_V8\" ]"));
    assert!(lancador.contains("NODE_COMPILE_CACHE_PORTABLE=1"));
    assert!(lancador.contains("export NODE_COMPILE_CACHE NODE_COMPILE_CACHE_PORTABLE"));
    assert!(sync.contains("O_EXCL"));
    assert!(sync.contains("redirect: 'manual'"));
    assert!(sync.contains("process.exit(0)"));
    Ok(())
}
