//! Testes multiplataforma das flags de pasta adicional (`--add-dir`), bypass condicional
//! (`--dangerously-skip-permissions`) e liberação de caminhos irmãos em `pastas_permitidas`.

use std::path::PathBuf;

use motor::agentes::{ClasseModo, TABELA_EMBUTIDA, Tabela};
use motor::sessao::{caminho_dentro_da_sessao_ou_pastas, montar_argumentos_extras_sessao};

#[test]
fn tabela_embutida_declara_add_dir_e_bypass_somente_no_antigravity() {
    let t = Tabela::embutida();
    let ag = t
        .entrada("antigravity", "1.5.17")
        .expect("antigravity 1.5.17");
    assert_eq!(ag.argumentos, vec!["acp", "--stdio", "--disable-telemetry"]);
    assert!(
        !ag.argumentos
            .iter()
            .any(|x| x == "--dangerously-skip-permissions"),
        "argumentos estáticos da tabela nunca podem conter bypass"
    );
    assert_eq!(ag.sessao.flag_pasta_adicional.as_deref(), Some("--add-dir"));
    assert_eq!(
        ag.sessao.flag_sem_permissao.as_deref(),
        Some("--dangerously-skip-permissions")
    );

    let claude = t.entrada("claude", "0.112.0").expect("claude");
    assert!(claude.sessao.flag_pasta_adicional.is_none());
    assert!(claude.sessao.flag_sem_permissao.is_none());

    let grok = t.entrada("grok", "1.0.92").expect("grok");
    assert!(grok.sessao.flag_pasta_adicional.is_none());
    assert!(grok.sessao.flag_sem_permissao.is_none());
}

#[test]
fn validacao_rejeita_flags_invalidas_na_tabela() {
    for ruim_flag in [
        "flag_pasta_adicional = \"add-dir\"",
        "flag_pasta_adicional = \"--add dir\"",
        "flag_pasta_adicional = \"--dangerously-skip-permissions\"",
        "flag_pasta_adicional = \"--yolo\"",
        "flag_pasta_adicional = \"--trust\"",
    ] {
        let ruim = TABELA_EMBUTIDA.replace("flag_pasta_adicional = \"--add-dir\"", ruim_flag);
        assert!(Tabela::ler(&ruim).is_err(), "{ruim_flag}");
    }

    for ruim_flag in [
        "flag_sem_permissao = \"dangerously-skip-permissions\"",
        "flag_sem_permissao = \"--skip perm\"",
        "flag_sem_permissao = \"-\"",
    ] {
        let ruim = TABELA_EMBUTIDA.replace(
            "flag_sem_permissao = \"--dangerously-skip-permissions\"",
            ruim_flag,
        );
        assert!(Tabela::ler(&ruim).is_err(), "{ruim_flag}");
    }
}

#[test]
fn montar_argumentos_extras_respeita_modo_politica_e_subpasta() {
    let t = Tabela::embutida();
    let ag = t
        .entrada("antigravity", "1.5.17")
        .expect("antigravity 1.5.17");
    let raiz = PathBuf::from("/srv/corppane/areas/trabalho");
    let extra = PathBuf::from("/srv/corppane/outra");
    let subpasta = raiz.join("produtos/nota-do-afiliado");

    // 1) SemPermissao + liberado na política + subpasta -> `--add-dir` deduplicado + bypass.
    let (args, com_bypass) = montar_argumentos_extras_sessao(
        ag,
        &subpasta,
        &[raiz.clone(), raiz.clone(), extra.clone()],
        ClasseModo::SemPermissao,
        true,
    );
    assert!(com_bypass);
    assert_eq!(
        args,
        vec![
            "--add-dir",
            "/srv/corppane/areas/trabalho",
            "--add-dir",
            "/srv/corppane/outra",
            "--dangerously-skip-permissions",
        ]
    );

    // 2) Modos restritivos nunca recebem `--dangerously-skip-permissions`, mas mantêm `--add-dir`.
    for classe in [
        ClasseModo::Automatico,
        ClasseModo::AceitaEdicoes,
        ClasseModo::Planejamento,
        ClasseModo::PerguntaSempre,
    ] {
        let (args, com_bypass) = montar_argumentos_extras_sessao(
            ag,
            &subpasta,
            std::slice::from_ref(&raiz),
            classe,
            true,
        );
        assert!(!com_bypass, "{classe:?}");
        assert_eq!(args, vec!["--add-dir", "/srv/corppane/areas/trabalho"]);
    }

    // 3) Política sem `sem_permissao` nunca injeta bypass mesmo com classe == SemPermissao.
    let (args, com_bypass) = montar_argumentos_extras_sessao(
        ag,
        &subpasta,
        std::slice::from_ref(&raiz),
        ClasseModo::SemPermissao,
        false,
    );
    assert!(!com_bypass);
    assert_eq!(args, vec!["--add-dir", "/srv/corppane/areas/trabalho"]);

    // 4) Quando a sessão já abriu na própria raiz permitida, não duplica `--add-dir`.
    let (args, com_bypass) = montar_argumentos_extras_sessao(
        ag,
        &raiz,
        std::slice::from_ref(&raiz),
        ClasseModo::Automatico,
        true,
    );
    assert!(!com_bypass);
    assert!(args.is_empty());
}

#[test]
fn caminho_irmao_em_pastas_permitidas_nao_e_fora_da_pasta() {
    let base = std::env::temp_dir().join(format!("motor-teste-irmao-{}", uuid::Uuid::new_v4()));
    let raiz = base.join("trabalho");
    let nota = raiz.join("produtos/nota-do-afiliado");
    let hp = raiz.join("produtos/historico-precos/packages/shared/src");
    let fora = base.join("externo");
    std::fs::create_dir_all(&nota).unwrap();
    std::fs::create_dir_all(&hp).unwrap();
    std::fs::create_dir_all(&fora).unwrap();

    let arq_nota = nota.join("index.ts");
    let arq_hp = hp.join("openapi-zod.ts");
    let arq_fora = fora.join("segredo.txt");
    std::fs::write(&arq_nota, "").unwrap();
    std::fs::write(&arq_hp, "").unwrap();
    std::fs::write(&arq_fora, "").unwrap();

    let raiz_canon = std::fs::canonicalize(&raiz).unwrap();
    let nota_canon = std::fs::canonicalize(&nota).unwrap();
    let permitidas = vec![raiz_canon];

    assert!(caminho_dentro_da_sessao_ou_pastas(
        &nota_canon,
        &permitidas,
        &arq_nota.display().to_string()
    ));
    assert!(caminho_dentro_da_sessao_ou_pastas(
        &nota_canon,
        &permitidas,
        &arq_hp.display().to_string()
    ));
    assert!(caminho_dentro_da_sessao_ou_pastas(
        &nota_canon,
        &permitidas,
        "../historico-precos/packages/shared/src/openapi-zod.ts"
    ));
    assert!(!caminho_dentro_da_sessao_ou_pastas(
        &nota_canon,
        &permitidas,
        &arq_fora.display().to_string()
    ));
    assert!(!caminho_dentro_da_sessao_ou_pastas(
        &nota_canon,
        &permitidas,
        "../../../externo/segredo.txt"
    ));

    let _ = std::fs::remove_dir_all(&base);
}
