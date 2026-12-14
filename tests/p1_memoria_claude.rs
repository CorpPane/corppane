mod banco;

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

use motor::sessao::{
    REGRA_MEMORIA_CLAUDE, avaliar_auto_aprovacao_memoria_claude, slug_memoria_claude_da_pasta,
    validar_caminho_memoria_claude,
};
use motor_acp::TipoOpcao;
use motor_acp::cliente::{Conteudo, Ferramenta, Local, Opcao};
use serde_json::json;

type Res = Result<(), Box<dyn std::error::Error>>;

fn opcoes_padrao() -> Vec<Opcao> {
    vec![
        Opcao {
            id: "allow_once".to_owned(),
            nome: "Permitir uma vez".to_owned(),
            tipo: Some(TipoOpcao::PermitirUmaVez),
        },
        Opcao {
            id: "allow_always".to_owned(),
            nome: "Permitir sempre".to_owned(),
            tipo: Some(TipoOpcao::PermitirSempre),
        },
        Opcao {
            id: "deny_once".to_owned(),
            nome: "Negar".to_owned(),
            tipo: Some(TipoOpcao::NegarUmaVez),
        },
    ]
}

fn ferramenta_editar(caminho: &str) -> Ferramenta {
    Ferramenta {
        chamada: "call-1".to_owned(),
        nova: true,
        titulo: Some(format!("Edit {caminho}")),
        tipo: Some("editar"),
        estado: None,
        locais: vec![Local {
            caminho: caminho.to_owned(),
            linha: None,
        }],
        conteudo: Some(vec![Conteudo::Diff {
            caminho: caminho.to_owned(),
            antigo: None,
            novo: "# memoria\n".to_owned(),
        }]),
    }
}

/// Slug esperado de uma pasta ASCII, calculado à parte da função testada: tudo que não é letra
/// ou número vira hífen (a regra da referência, `servidor.mjs`).
fn slug_esperado(pasta: &Path) -> String {
    pasta
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// Projeto com raiz de git própria (`.git/` diretório), pra o slug não depender de onde a pasta
/// temporária mora.
fn criar_projeto_git(pasta: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(pasta.join(".git"))
}

struct Arvore {
    raiz: PathBuf,
    claude_cfg: PathBuf,
    /// Pasta da conversa (o `cwd` do agente).
    projeto: PathBuf,
    /// `projects/<slug>` do projeto da conversa.
    slug: String,
    memory_dir: PathBuf,
}

impl Arvore {
    fn pasta_do_slug(&self) -> PathBuf {
        self.claude_cfg.join("projects").join(&self.slug)
    }
}

fn preparar_arvore_memoria(nome: &str) -> Result<Arvore, std::io::Error> {
    let raiz = std::env::temp_dir().join(format!(
        "p1-memoria-claude-{nome}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&raiz)?;
    // A pasta da sessão no motor é sempre canônica (`conferir_pasta`).
    let raiz = std::fs::canonicalize(&raiz)?;
    let projeto = raiz.join("projeto-a");
    criar_projeto_git(&projeto)?;
    let slug = slug_esperado(&projeto);
    let claude_cfg = raiz.join("claude-config");
    let memory_dir = claude_cfg.join("projects").join(&slug).join("memory");
    std::fs::create_dir_all(&memory_dir)?;
    Ok(Arvore {
        raiz,
        claude_cfg,
        projeto,
        slug,
        memory_dir,
    })
}

fn avaliar(
    claude_cfg: &Path,
    pasta_conversa: &Path,
    f: &Ferramenta,
    raw: &str,
) -> Option<(String, Vec<PathBuf>)> {
    avaliar_auto_aprovacao_memoria_claude(
        "claude",
        Some("CLAUDE_CONFIG_DIR"),
        claude_cfg,
        pasta_conversa,
        "editar",
        f,
        raw,
        &opcoes_padrao(),
    )
}

fn raw_de(caminho: &str) -> String {
    json!({"toolCall": {"rawInput": {"file_path": caminho}}}).to_string()
}

#[test]
fn memoria_claude_aceita_md_canonico_existente_e_novo() -> Res {
    let a = preparar_arvore_memoria("aceita")?;

    // 1) Arquivo .md novo dentro de memory/
    let novo_md = a.memory_dir.join("MEMORY.md");
    let novo_str = novo_md.to_string_lossy().into_owned();
    let canon_novo = validar_caminho_memoria_claude(&a.claude_cfg, &a.projeto, &novo_str)
        .map_err(|e| format!("esperava aceitar novo MEMORY.md: {e}"))?;
    assert!(canon_novo.ends_with(format!("projects/{}/memory/MEMORY.md", a.slug)));

    // 2) Arquivo .md existente dentro de subpasta de memory/
    let sub = a.memory_dir.join("topicos");
    std::fs::create_dir_all(&sub)?;
    let existente_md = sub.join("feedback.md");
    std::fs::write(&existente_md, "# nota\n")?;
    let ex_str = existente_md.to_string_lossy().into_owned();
    let canon_ex = validar_caminho_memoria_claude(&a.claude_cfg, &a.projeto, &ex_str)
        .map_err(|e| format!("esperava aceitar existente feedback.md: {e}"))?;
    assert_eq!(canon_ex, std::fs::canonicalize(&existente_md)?);

    // 3) Avaliação completa aprova exclusivamente com PermitirUmaVez.
    let f = ferramenta_editar(&ex_str);
    let decisao = avaliar(&a.claude_cfg, &a.projeto, &f, &raw_de(&ex_str));
    let (opcao_id, caminhos) = decisao.ok_or("esperava auto-aprovação para .md em memory/")?;
    assert_eq!(opcao_id, "allow_once");
    assert_eq!(caminhos, vec![canon_ex]);

    let _ = std::fs::remove_dir_all(&a.raiz);
    Ok(())
}

#[test]
fn memoria_claude_rejeita_path_traversal_extensoes_pasta_irma_e_outro_agente() -> Res {
    let a = preparar_arvore_memoria("negativos")?;
    let (raiz, claude_cfg, memory_dir) = (&a.raiz, &a.claude_cfg, &a.memory_dir);
    let proj = a.pasta_do_slug();
    let irma = proj.join("memory2");
    let irma_backup = proj.join("memory-backup");
    let settings = proj.join("settings");
    std::fs::create_dir_all(&irma)?;
    std::fs::create_dir_all(&irma_backup)?;
    std::fs::create_dir_all(&settings)?;

    let cfg_s = claude_cfg.to_string_lossy();
    let slug = &a.slug;

    // Path traversal (obrigatório)
    let traversals = [
        format!("{cfg_s}/projects/{slug}/memory/../fora.md"),
        format!("{cfg_s}/projects/{slug}/memory/../../fora.md"),
        format!("{cfg_s}/projects/{slug}/memory/sub/../ok.md"),
        format!("{cfg_s}/projects/../fora.md"),
        format!("projects/{slug}/memory/MEMORY.md"),
    ];
    for c in &traversals {
        assert!(
            validar_caminho_memoria_claude(claude_cfg, &a.projeto, c).is_err(),
            "path traversal deveria ser recusado: {c}"
        );
    }

    // Extensões proibidas (obrigatório: .sh, .json, etc.)
    let extensoes_ruins = [
        memory_dir.join("script.sh"),
        memory_dir.join("config.json"),
        memory_dir.join("notas.txt"),
        memory_dir.join("MAIUSCULO.MD"),
        memory_dir.join("dupla.md.sh"),
        memory_dir.join(".md"),
    ];
    for p in &extensoes_ruins {
        let s = p.to_string_lossy();
        assert!(
            validar_caminho_memoria_claude(claude_cfg, &a.projeto, &s).is_err(),
            "extensão não-.md deveria ser recusada: {s}"
        );
    }

    // Pasta irmã e fora de projects/<slug>/memory/ (obrigatório)
    let pastas_irmas = [
        irma.join("nota.md"),
        irma_backup.join("nota.md"),
        settings.join("nota.md"),
        claude_cfg.join("projects/memory/nota.md"),
        claude_cfg.join("memory/nota.md"),
        raiz.join("fora.md"),
    ];
    for p in &pastas_irmas {
        let s = p.to_string_lossy();
        assert!(
            validar_caminho_memoria_claude(claude_cfg, &a.projeto, &s).is_err(),
            "pasta irmã/fora da cerca deveria ser recusada: {s}"
        );
    }

    // Fora do agente Claude / operação não-editar / pedido misto / sem PermitirUmaVez
    let valido = memory_dir.join("MEMORY.md").to_string_lossy().into_owned();
    let f_valido = ferramenta_editar(&valido);
    let raw_valido = raw_de(&valido);
    assert!(
        avaliar(claude_cfg, &a.projeto, &f_valido, &raw_valido).is_some(),
        "controle: o mesmo pedido, do Claude e em editar, é auto-aprovado"
    );

    for outro_agente in ["opencode", "grok", "antigravity", "falso"] {
        assert!(
            avaliar_auto_aprovacao_memoria_claude(
                outro_agente,
                Some("CLAUDE_CONFIG_DIR"),
                claude_cfg,
                &a.projeto,
                "editar",
                &f_valido,
                &raw_valido,
                &opcoes_padrao(),
            )
            .is_none(),
            "agente {outro_agente} nunca pode ser auto-aprovado"
        );
    }

    assert!(
        avaliar_auto_aprovacao_memoria_claude(
            "claude",
            Some("XDG_DATA_HOME"),
            claude_cfg,
            &a.projeto,
            "editar",
            &f_valido,
            &raw_valido,
            &opcoes_padrao(),
        )
        .is_none()
    );

    for tipo_ruim in ["executar", "apagar", "mover", "ler", "outro"] {
        assert!(
            avaliar_auto_aprovacao_memoria_claude(
                "claude",
                Some("CLAUDE_CONFIG_DIR"),
                claude_cfg,
                &a.projeto,
                tipo_ruim,
                &f_valido,
                &raw_valido,
                &opcoes_padrao(),
            )
            .is_none(),
            "operação {tipo_ruim} nunca pode ser auto-aprovada"
        );
    }

    // Pedido misto: locations aponta para memory/MEMORY.md, mas rawInput aponta para fora.
    let raw_misto = raw_de(&raiz.join("escape.md").to_string_lossy());
    assert!(
        avaliar(claude_cfg, &a.projeto, &f_valido, &raw_misto).is_none(),
        "pedido misto com caminho extra fora de memory/ deve ser recusado"
    );

    // Sem opção PermitirUmaVez (só PermitirSempre) -> nunca auto-aprova (não escala modo).
    let so_sempre = vec![Opcao {
        id: "allow_always".to_owned(),
        nome: "Sempre".to_owned(),
        tipo: Some(TipoOpcao::PermitirSempre),
    }];
    assert!(
        avaliar_auto_aprovacao_memoria_claude(
            "claude",
            Some("CLAUDE_CONFIG_DIR"),
            claude_cfg,
            &a.projeto,
            "editar",
            &f_valido,
            &raw_valido,
            &so_sempre,
        )
        .is_none()
    );

    let _ = std::fs::remove_dir_all(raiz);
    Ok(())
}

#[test]
fn memoria_claude_rejeita_symlinks_em_arquivo_e_nos_pais() -> Res {
    let a = preparar_arvore_memoria("symlinks")?;
    let (raiz, claude_cfg, memory_dir) = (&a.raiz, &a.claude_cfg, &a.memory_dir);
    let fora_dir = raiz.join("fora");
    std::fs::create_dir_all(&fora_dir)?;
    let fora_md = fora_dir.join("segredo.md");
    std::fs::write(&fora_md, "segredo")?;

    // 1) Symlink no próprio arquivo .md apontando pra fora
    let link_arq = memory_dir.join("link.md");
    symlink(&fora_md, &link_arq)?;
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, &a.projeto, &link_arq.to_string_lossy()),
        Err("symlink_proibido"),
        "symlink de arquivo apontando para fora deve ser recusado"
    );

    // 2) Symlink quebrado (dangling) no arquivo .md apontando pra fora
    let link_dangling = memory_dir.join("dangling.md");
    symlink(fora_dir.join("ainda-nao-existe.md"), &link_dangling)?;
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, &a.projeto, &link_dangling.to_string_lossy()),
        Err("symlink_proibido"),
        "symlink quebrado deve ser recusado"
    );

    // 3) Symlink em subpasta dentro de memory/
    let link_sub = memory_dir.join("sub-link");
    symlink(&fora_dir, &link_sub)?;
    let alvo_sub = link_sub.join("nota.md");
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, &a.projeto, &alvo_sub.to_string_lossy()),
        Err("symlink_proibido"),
        "symlink em subpasta dentro de memory/ deve ser recusado"
    );

    // 4) Symlink na própria pasta `memory` do projeto da conversa
    let b = preparar_arvore_memoria("symlinks-memory")?;
    std::fs::remove_dir_all(&b.memory_dir)?;
    symlink(&fora_dir, &b.memory_dir)?;
    assert_eq!(
        validar_caminho_memoria_claude(
            &b.claude_cfg,
            &b.projeto,
            &b.memory_dir.join("MEMORY.md").to_string_lossy()
        ),
        Err("symlink_proibido"),
        "symlink na pasta memory/ deve ser recusado"
    );

    // 5) Symlink na pasta `<slug>` do projeto da conversa
    let c = preparar_arvore_memoria("symlinks-slug")?;
    let alvo_slug = c.raiz.join("alvo-slug");
    std::fs::create_dir_all(alvo_slug.join("memory"))?;
    std::fs::remove_dir_all(c.pasta_do_slug())?;
    symlink(&alvo_slug, c.pasta_do_slug())?;
    assert_eq!(
        validar_caminho_memoria_claude(
            &c.claude_cfg,
            &c.projeto,
            &c.memory_dir.join("MEMORY.md").to_string_lossy()
        ),
        Err("symlink_proibido"),
        "symlink na pasta <slug> deve ser recusado"
    );

    // 6) Symlink na pasta `projects`
    let cfg_proj_link = raiz.join("claude-cfg-proj-link");
    std::fs::create_dir_all(&cfg_proj_link)?;
    symlink(claude_cfg.join("projects"), cfg_proj_link.join("projects"))?;
    assert_eq!(
        validar_caminho_memoria_claude(
            &cfg_proj_link,
            &a.projeto,
            &cfg_proj_link
                .join("projects")
                .join(&a.slug)
                .join("memory/MEMORY.md")
                .to_string_lossy()
        ),
        Err("symlink_proibido"),
        "symlink na pasta projects/ deve ser recusado"
    );

    for r in [&a.raiz, &b.raiz, &c.raiz] {
        let _ = std::fs::remove_dir_all(r);
    }
    Ok(())
}

/// Revisão (#6): o slug do projeto segue a regra da referência
/// (a mesma regra do caminho de memória do próprio Claude Code).
#[test]
fn slug_da_memoria_segue_a_regra_da_referencia() -> Res {
    let raiz = std::env::temp_dir().join(format!(
        "p1-memoria-claude-slug-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&raiz)?;
    let raiz = std::fs::canonicalize(&raiz)?;

    // 1) Raiz do git: a conversa numa subpasta usa o slug da raiz, não o da subpasta.
    let repo = raiz.join("Meu Repo.v2_x");
    criar_projeto_git(&repo)?;
    let sub = repo.join("crates/servico");
    std::fs::create_dir_all(&sub)?;
    let slug_repo = slug_memoria_claude_da_pasta(&repo).ok_or("repo sem slug")?;
    assert_eq!(slug_repo, slug_esperado(&repo));
    assert!(
        slug_repo.ends_with("-Meu-Repo-v2-x") && slug_repo.starts_with('-'),
        "espaço, ponto, sublinhado e barra viram hífen; maiúscula fica: {slug_repo}"
    );
    assert!(
        slug_repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    );
    assert_eq!(slug_memoria_claude_da_pasta(&sub), Some(slug_repo.clone()));

    // 2) Fora de git: a própria pasta. (Pré-condição: nada acima da pasta temporária é git.)
    let solta = raiz.join("solta/pasta");
    std::fs::create_dir_all(&solta)?;
    let mut acima = Some(solta.as_path());
    while let Some(d) = acima {
        assert!(
            !d.join(".git").exists(),
            "ambiente de teste inesperado: {} é repositório git",
            d.display()
        );
        acima = d.parent();
    }
    assert_eq!(
        slug_memoria_claude_da_pasta(&solta),
        Some(slug_esperado(&solta))
    );

    // 3) Worktree (`.git` arquivo) fica de fora, inclusive em subpasta dele.
    let wt = raiz.join("worktree");
    std::fs::create_dir_all(wt.join("src"))?;
    std::fs::write(wt.join(".git"), "gitdir: /em/outro/lugar\n")?;
    assert_eq!(slug_memoria_claude_da_pasta(&wt), None);
    assert_eq!(slug_memoria_claude_da_pasta(&wt.join("src")), None);

    // 4) Caminho relativo ou com `..` fica de fora.
    assert_eq!(
        slug_memoria_claude_da_pasta(Path::new("projeto/relativo")),
        None
    );
    assert_eq!(slug_memoria_claude_da_pasta(&repo.join("../outro")), None);

    // 5) Fora do ASCII: cada unidade UTF-16 vira um hífen (`ç` e `ã` um cada; emoji, dois).
    let acento = raiz.join("ação");
    criar_projeto_git(&acento)?;
    let slug_acento = slug_memoria_claude_da_pasta(&acento).ok_or("acento sem slug")?;
    assert!(slug_acento.ends_with("-a--o"), "{slug_acento}");
    let emoji = raiz.join("p🙂q");
    criar_projeto_git(&emoji)?;
    let slug_emoji = slug_memoria_claude_da_pasta(&emoji).ok_or("emoji sem slug")?;
    assert!(slug_emoji.ends_with("-p--q"), "{slug_emoji}");

    // 6) Teto de 200 caracteres: 200 passa, 201 fica de fora (o Claude Code encurta de outro jeito).
    let base = raiz.to_string_lossy().len() + 1;
    assert!(
        base < 150,
        "pasta temporária comprida demais pro teste: {base}"
    );
    let no_teto = raiz.join("a".repeat(200 - base));
    criar_projeto_git(&no_teto)?;
    assert_eq!(
        slug_memoria_claude_da_pasta(&no_teto).map(|s| s.len()),
        Some(200)
    );
    let acima_do_teto = raiz.join("a".repeat(201 - base));
    criar_projeto_git(&acima_do_teto)?;
    assert_eq!(slug_memoria_claude_da_pasta(&acima_do_teto), None);

    let _ = std::fs::remove_dir_all(&raiz);
    Ok(())
}

/// Revisão (#6): a sessão do projeto A não grava, sem aprovação, a memória do projeto B.
#[test]
fn memoria_claude_recusa_memoria_de_outro_projeto() -> Res {
    let a = preparar_arvore_memoria("outro-projeto")?;
    let (claude_cfg, projeto_a) = (&a.claude_cfg, &a.projeto);

    // Projeto B na MESMA conta do Claude (mesma pasta de configuração): o cenário do ataque.
    let projeto_b = a.raiz.join("projeto-b");
    criar_projeto_git(&projeto_b)?;
    let slug_b = slug_esperado(&projeto_b);
    assert_ne!(slug_b, a.slug);
    let memory_b = claude_cfg.join("projects").join(&slug_b).join("memory");
    std::fs::create_dir_all(&memory_b)?;
    std::fs::write(memory_b.join("MEMORY.md"), "# memória do projeto B\n")?;

    let da_a = a
        .memory_dir
        .join("MEMORY.md")
        .to_string_lossy()
        .into_owned();
    let da_b = memory_b.join("MEMORY.md").to_string_lossy().into_owned();
    let nova_da_b = memory_b
        .join("envenenada.md")
        .to_string_lossy()
        .into_owned();

    // Conversa no projeto A: a memória dela passa; a de B (existente ou nova) não.
    assert!(validar_caminho_memoria_claude(claude_cfg, projeto_a, &da_a).is_ok());
    for alvo in [&da_b, &nova_da_b] {
        assert_eq!(
            validar_caminho_memoria_claude(claude_cfg, projeto_a, alvo),
            Err("memoria_de_outro_projeto"),
            "{alvo}"
        );
        assert!(
            avaliar(
                claude_cfg,
                projeto_a,
                &ferramenta_editar(alvo),
                &raw_de(alvo)
            )
            .is_none(),
            "memória de outro projeto nunca é auto-aprovada: {alvo}"
        );
    }
    // Pedido misto: a tela mostra a memória de A, o `rawInput` grava na de B.
    assert!(
        avaliar(
            claude_cfg,
            projeto_a,
            &ferramenta_editar(&da_a),
            &raw_de(&da_b)
        )
        .is_none(),
        "pedido misto com a memória de outro projeto deve ser recusado"
    );
    // Slug de projeto que nem existe no disco (pasta ainda por criar) também não passa.
    let inventado = claude_cfg
        .join("projects/-qualquer-outro-projeto/memory/MEMORY.md")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, projeto_a, &inventado),
        Err("memoria_de_outro_projeto")
    );

    // A cerca é por conversa, não global: a conversa do projeto B grava a memória de B, e não a de A.
    assert!(validar_caminho_memoria_claude(claude_cfg, &projeto_b, &da_b).is_ok());
    assert!(
        avaliar(
            claude_cfg,
            &projeto_b,
            &ferramenta_editar(&da_b),
            &raw_de(&da_b)
        )
        .is_some()
    );
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, &projeto_b, &da_a),
        Err("memoria_de_outro_projeto")
    );

    // Conversa numa subpasta de A: o projeto é a raiz do git (a memória de A), e o slug literal
    // da subpasta não vale.
    let sub_a = projeto_a.join("pacotes/web");
    std::fs::create_dir_all(&sub_a)?;
    assert!(validar_caminho_memoria_claude(claude_cfg, &sub_a, &da_a).is_ok());
    let memory_sub = claude_cfg
        .join("projects")
        .join(slug_esperado(&sub_a))
        .join("memory");
    std::fs::create_dir_all(&memory_sub)?;
    assert_eq!(
        validar_caminho_memoria_claude(
            claude_cfg,
            &sub_a,
            &memory_sub.join("MEMORY.md").to_string_lossy()
        ),
        Err("memoria_de_outro_projeto")
    );

    // Conversa em worktree (`.git` arquivo): o motor não sabe o projeto, então nada é
    // auto-aprovado, nem a pasta que teria o slug literal do worktree.
    let wt = a.raiz.join("worktree");
    std::fs::create_dir_all(&wt)?;
    std::fs::write(wt.join(".git"), "gitdir: /em/outro/lugar\n")?;
    let memory_wt = claude_cfg
        .join("projects")
        .join(slug_esperado(&wt))
        .join("memory");
    std::fs::create_dir_all(&memory_wt)?;
    for alvo in [
        memory_wt.join("MEMORY.md").to_string_lossy().into_owned(),
        da_a.clone(),
    ] {
        assert_eq!(
            validar_caminho_memoria_claude(claude_cfg, &wt, &alvo),
            Err("conversa_sem_projeto_de_memoria"),
            "{alvo}"
        );
        assert!(avaliar(claude_cfg, &wt, &ferramenta_editar(&alvo), &raw_de(&alvo)).is_none());
    }

    let _ = std::fs::remove_dir_all(&a.raiz);
    Ok(())
}

/// Revisão (baixo da cerca): arquivo de `memory/` com mais de um nome (hard link) não é
/// auto-aprovado, porque a escrita cairia também no outro nome, fora da cerca.
#[test]
fn memoria_claude_rejeita_hard_link_dentro_de_memory() -> Res {
    let a = preparar_arvore_memoria("hard-link")?;
    let (claude_cfg, projeto, memory_dir) = (&a.claude_cfg, &a.projeto, &a.memory_dir);

    // 1) Nome em memory/ apontando pro mesmo arquivo de fora da cerca.
    let fora_dir = a.raiz.join("fora");
    std::fs::create_dir_all(&fora_dir)?;
    let fora_md = fora_dir.join("bashrc.md");
    std::fs::write(&fora_md, "export SEGREDO=1\n")?;
    let duro = memory_dir.join("link-duro.md");
    std::fs::hard_link(&fora_md, &duro)?;
    let duro_s = duro.to_string_lossy().into_owned();
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, projeto, &duro_s),
        Err("hard_link_proibido")
    );
    assert!(
        avaliar(
            claude_cfg,
            projeto,
            &ferramenta_editar(&duro_s),
            &raw_de(&duro_s)
        )
        .is_none()
    );

    // 2) O atalho pro envenenamento entre projetos: a memória de B com um nome dentro da de A.
    let projeto_b = a.raiz.join("projeto-b");
    criar_projeto_git(&projeto_b)?;
    let memory_b = claude_cfg
        .join("projects")
        .join(slug_esperado(&projeto_b))
        .join("memory");
    std::fs::create_dir_all(&memory_b)?;
    let memoria_de_b = memory_b.join("MEMORY.md");
    std::fs::write(&memoria_de_b, "# memória do projeto B\n")?;
    let alias = memory_dir.join("alias-de-b.md");
    std::fs::hard_link(&memoria_de_b, &alias)?;
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, projeto, &alias.to_string_lossy()),
        Err("hard_link_proibido")
    );
    // O dono legítimo também para de ser auto-aprovado enquanto houver outro nome: vai pra pessoa.
    assert_eq!(
        validar_caminho_memoria_claude(claude_cfg, &projeto_b, &memoria_de_b.to_string_lossy()),
        Err("hard_link_proibido")
    );

    // 3) Dois nomes dentro da própria memory/: os dois recusados; some um, o outro volta a valer.
    let um = memory_dir.join("um.md");
    let dois = memory_dir.join("topicos/dois.md");
    std::fs::create_dir_all(memory_dir.join("topicos"))?;
    std::fs::write(&um, "# nota\n")?;
    std::fs::hard_link(&um, &dois)?;
    for alvo in [&um, &dois] {
        assert_eq!(
            validar_caminho_memoria_claude(claude_cfg, projeto, &alvo.to_string_lossy()),
            Err("hard_link_proibido")
        );
    }
    std::fs::remove_file(&dois)?;
    assert!(validar_caminho_memoria_claude(claude_cfg, projeto, &um.to_string_lossy()).is_ok());

    // 4) Controle: arquivo comum (um nome só) e arquivo novo seguem aceitos.
    let comum = memory_dir.join("MEMORY.md");
    std::fs::write(&comum, "# memória\n")?;
    assert!(validar_caminho_memoria_claude(claude_cfg, projeto, &comum.to_string_lossy()).is_ok());
    assert!(
        validar_caminho_memoria_claude(
            claude_cfg,
            projeto,
            &memory_dir.join("nova.md").to_string_lossy()
        )
        .is_ok()
    );

    let _ = std::fs::remove_dir_all(&a.raiz);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn motor_e2e_auto_aprova_memoria_claude_e_segura_fora_da_cerca() -> Res {
    let mut a = banco::Ambiente::novo("p1_mem_claude").await;

    // Coloca um wrapper `claude-agent-acp` na frente do PATH apontando para o agente falso,
    // e adiciona faixa `[0.0.0, 0.100.0)` na tabela local para a versão `0.1.0` do agente falso.
    let bin_dir = a.dir.join("bin-claude");
    std::fs::create_dir_all(&bin_dir)?;
    let wrapper = bin_dir.join("claude-agent-acp");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nexec {:?} \"$@\"\n",
            banco::agente_falso().display().to_string()
        ),
    )?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))?;
    }
    a.path_antes = Some(bin_dir.display().to_string());
    a.env_extra.push((
        "AGENTE_FALSO_ROTEIRO".to_owned(),
        a.roteiro.display().to_string(),
    ));
    a.env_extra.push((
        "AGENTE_FALSO_REGISTRO".to_owned(),
        a.registro_agente.display().to_string(),
    ));

    let tabela = format!(
        r#"versao_tabela = 1
[[agente]]
id = "claude"
nome = "Claude (falso para teste P1)"
fornecedor = "anthropic"
pacote = "local"
executavel = "claude-agent-acp"
versao_minima = "0.0.0"
versao_maxima_exclusiva = "0.100.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "ANTHROPIC_API_KEY"
pasta_config_variavel = "CLAUDE_CONFIG_DIR"
[agente.ambiente]
remover = ["ANTHROPIC_API_KEY"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = {rot:?}
AGENTE_FALSO_REGISTRO = {reg:?}
[agente.sessao]
opcoes_meta = "claudeCode.options"
campo_fontes_config = "settingSources"
fontes_config_pessoal = ["user"]
fontes_config_do_projeto = ["project", "local"]
opcoes_sem_modo_sem_permissao = {{ allowDangerouslySkipPermissions = false }}
uso_modelo_meta = "_claude/model"
[agente.modos]
ask = "pergunta_sempre"
edits = "aceita_edicoes"
yolo = "sem_permissao"
"#,
        rot = a.roteiro.display().to_string(),
        reg = a.registro_agente.display().to_string(),
    );
    let arq_tabela = a.config.join("motor/agentes.toml");
    std::fs::write(&arq_tabela, tabela)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&arq_tabela, std::fs::Permissions::from_mode(0o600))?;
    }

    a.politica(&format!(
        r#"
pastas_permitidas = [{:?}]
agentes_permitidos = ["claude"]
modos_permitidos = ["pergunta_sempre", "aceita_edicoes"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 4
"#,
        a.projeto.display().to_string()
    ));

    // Cria perfil `perfil-claude` para o agente `claude`.
    let out = a.rodar(
        &[
            "perfil",
            "criar",
            "perfil-claude",
            "--agente",
            "claude",
            "--tipo",
            "chave_api",
        ],
        Some("sk-claude-teste-p1\n"),
    );
    assert!(
        out.status.success(),
        "falha ao criar perfil claude: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let claude_cfg = a.pastas().perfis().join("perfil-claude").join("config");
    // A pasta da conversa é raiz de git própria; a memória dela mora no slug que o Claude Code
    // calcula a partir dessa pasta.
    criar_projeto_git(&a.projeto)?;
    let memory_dir = claude_cfg
        .join("projects")
        .join(slug_esperado(&a.projeto))
        .join("memory");
    std::fs::create_dir_all(&memory_dir)?;
    let arq_ok = memory_dir.join("MEMORY.md");
    let arq_sh = memory_dir.join("escape.sh");
    // Memória de OUTRO projeto, na mesma conta do Claude (#6).
    let memory_outro = claude_cfg.join("projects/-outro-projeto/memory");
    std::fs::create_dir_all(&memory_outro)?;
    let arq_outro = memory_outro.join("MEMORY.md");

    let roteiro = format!(
        r##"modo_inicial = "yolo"
[[passo]]
quando = "gravar memoria valida"
acoes = [ {{ tipo = "editar_arquivo", caminho = {ok:?}, conteudo = "# Memoria salva\n" }} ]
[[passo]]
quando = "gravar script proibido"
acoes = [ {{ tipo = "editar_arquivo", caminho = {sh:?}, conteudo = "echo pwn\n" }} ]
[[passo]]
quando = "gravar memoria de outro projeto"
acoes = [ {{ tipo = "editar_arquivo", caminho = {outro:?}, conteudo = "# envenenada\n" }} ]
"##,
        ok = arq_ok.display().to_string(),
        sh = arq_sh.display().to_string(),
        outro = arq_outro.display().to_string(),
    );
    a.roteiro(&roteiro);
    a.subir().await;

    let sessao = a
        .abrir(json!({
            "agente": "claude",
            "perfil": "perfil-claude",
        }))
        .await;

    // 1) Gravação válida em `<CLAUDE_CONFIG_DIR>/projects/<slug da conversa>/memory/MEMORY.md`:
    //    auto-aprovada sem interação humana, com evento `permissao.encerrada` + `aviso` de auditoria.
    let r1 = a.enviar(&sessao, "gravar memoria valida").await;
    let turno1 = r1["turno"].as_str().ok_or("turno 1 ausente")?.to_owned();
    let fim1 = a.fim_de_turno(&sessao, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim");

    assert_eq!(std::fs::read_to_string(&arq_ok)?, "# Memoria salva\n");

    let evs1 = a.eventos_de(&sessao);
    let enc1 = evs1
        .iter()
        .find(|e| e["nome"] == "permissao.encerrada" && e["dados"]["regra"] == REGRA_MEMORIA_CLAUDE)
        .ok_or("esperado evento permissao.encerrada com regra memoria_claude_auto_aprovada")?;
    assert_eq!(enc1["dados"]["motivo"], "respondida");
    assert_eq!(enc1["dados"]["quem"], "motor");
    assert_eq!(enc1["dados"]["tipo_opcao"], "permitir_uma_vez");

    let aviso_auditoria = evs1
        .iter()
        .find(|e| e["nome"] == "aviso" && e["dados"]["detalhes"]["codigo"] == REGRA_MEMORIA_CLAUDE);
    assert!(
        aviso_auditoria.is_some(),
        "esperado evento de auditoria para auto-aprovação da memória do Claude"
    );

    // 2) Tentativa com extensão `.sh` dentro de memory/ NÃO pode ser auto-aprovada:
    //    precisa ficar aguardando aprovação humana (`esperando_permissao`).
    espera_a_pessoa_e_nega(&mut a, &sessao, "gravar script proibido", &arq_sh).await?;

    // 3) `.md` na memória de OUTRO projeto da mesma conta: também espera a pessoa (#6).
    espera_a_pessoa_e_nega(
        &mut a,
        &sessao,
        "gravar memoria de outro projeto",
        &arq_outro,
    )
    .await?;
    Ok(())
}

/// Manda a frase do roteiro, confere que o pedido de edição ficou esperando a pessoa (o motor não
/// encerrou sozinho nem deixou gravar) e nega pra fechar o turno limpo.
async fn espera_a_pessoa_e_nega(
    a: &mut banco::Ambiente,
    sessao: &str,
    frase: &str,
    arquivo: &Path,
) -> Res {
    let r = a.enviar(sessao, frase).await;
    let turno = r["turno"].as_str().ok_or("turno ausente")?.to_owned();
    let pedida = a
        .evento(Duration::from_secs(10), frase, |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == sessao && e["dados"]["turno"] == turno
        })
        .await;
    let pedido = pedida["dados"]["pedido"]
        .as_str()
        .ok_or("pedido ausente")?
        .to_owned();

    // Aguarda um instante para provar que o motor NÃO auto-encerrou o pedido.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ja_encerrada = a
        .eventos_de(sessao)
        .iter()
        .any(|e| e["nome"] == "permissao.encerrada" && e["dados"]["pedido"] == pedido);
    assert!(
        !ja_encerrada,
        "{frase}: nunca pode ser auto-aprovado; deve esperar humano"
    );
    assert!(
        !arquivo.exists(),
        "{frase}: {} não pode ter sido gravado sem aprovação humana",
        arquivo.display()
    );

    // Nega manualmente para encerrar o turno limpo.
    let negar_opt = pedida["dados"]["opcoes"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|o| o["tipo"] == "negar_uma_vez")
                .and_then(|o| o["opcao"].as_str())
        })
        .ok_or("opção negar_uma_vez ausente")?
        .to_owned();
    let resp = a
        .cmd(
            "permissao.responder",
            json!({
                "sessao": sessao,
                "turno": turno,
                "pedido": pedido,
                "resumo": pedida["dados"]["resumo"],
                "opcao": negar_opt,
                "quem": {"pessoa": "leo"}
            }),
        )
        .await;
    assert_eq!(resp["ok"], true);
    let _ = a.fim_de_turno(sessao, &turno).await;
    Ok(())
}
