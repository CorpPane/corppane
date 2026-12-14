//! Testes de segurança, anti-traversal, anti-symlink, permissões 0600/0750, anti-DoS Read::take,
//! SSRF R12 integrado no ServicoWiki e consistência transacional nucleo.db <-> busca.db.

use std::fs::{self, File};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_wiki::wiki::{
    EntradaBuscarWiki, EntradaCriarProjeto, EntradaFonteTexto, PessoaWiki, PonteWiki, ServicoWiki,
};

type Res = Result<(), Box<dyn std::error::Error>>;

fn pessoa() -> PessoaWiki {
    PessoaWiki {
        email: "sec@teste.local".to_owned(),
        via: "teste".to_owned(),
    }
}

#[tokio::test]
async fn wiki_bloqueia_traversal_slugs_invalidos_e_exclusao_de_paginas_estruturais() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        PonteWiki::default(),
    )?;
    let p = pessoa();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    // Slugs de projeto inválidos (com nome válido >= 2 chars para evitar falso positivo)
    for slug in ["../fora", ".oculto", "a", "Com_Maiuscula", "a/b", "proj\0x"] {
        assert_eq!(
            wiki.pasta_projeto(slug)
                .err()
                .ok_or_else(|| format!("pasta_projeto({slug:?}) deveria falhar"))?
                .status,
            400
        );
        let err = wiki
            .criar_projeto(
                &p,
                EntradaCriarProjeto {
                    nome: "Projeto Valido".into(),
                    slug: Some(slug.into()),
                    descricao: String::new(),
                    template: "geral".into(),
                    funcionario_slug: None,
                    auto_ingerir: false,
                },
                t0,
            )
            .await
            .err()
            .ok_or_else(|| format!("slug inválido deveria falhar: {slug:?}"))?;
        assert_eq!(err.status, 400);
        assert!(
            err.mensagem.to_lowercase().contains("slug"),
            "mensagem deveria indicar rejeição de slug, obtido: {}",
            err.mensagem
        );
        assert_eq!(
            wiki.ler_arquivo(&p, Some(slug), "purpose.md", t0)
                .await
                .err()
                .ok_or_else(|| format!("ler_arquivo com slug {slug:?} deveria falhar"))?
                .status,
            400
        );
        assert_eq!(
            wiki.salvar_pagina(&p, Some(slug), "wiki/concepts/a.md", "# a", "", t0)
                .await
                .err()
                .ok_or_else(|| format!("salvar_pagina com slug {slug:?} deveria falhar"))?
                .status,
            400
        );
    }

    // Traversal em página e fonte
    for cam in [
        "../fora.md",
        "wiki/../../fora.md",
        ".env",
        "wiki/.oculto.md",
        "wiki/a\0b.md",
    ] {
        assert_eq!(
            wiki.salvar_pagina(&p, Some("principal"), cam, "# x", "", t0)
                .await
                .err()
                .ok_or_else(|| format!("salvar_pagina {cam:?} deveria falhar"))?
                .status,
            400
        );
        assert_eq!(
            wiki.ler_arquivo(&p, Some("principal"), cam, t0)
                .await
                .err()
                .ok_or_else(|| format!("ler_arquivo {cam:?} deveria falhar"))?
                .status,
            400
        );
        assert_eq!(
            wiki.adicionar_fonte_texto(
                &p,
                Some("principal"),
                EntradaFonteTexto {
                    caminho: Some(cam.into()),
                    titulo: None,
                    conteudo: "x".into(),
                    origem: "texto".into(),
                    url_origem: String::new(),
                    ingerir: Some("nao".into()),
                },
                None,
                false,
                t0,
            )
            .await
            .err()
            .ok_or_else(|| format!("adicionar_fonte {cam:?} deveria falhar"))?
            .status,
            400
        );
    }

    // Exclusão de páginas estruturais recusada
    for estr in ["purpose.md", "schema.md", "wiki/index.md", "wiki/log.md"] {
        let err = wiki
            .apagar_pagina(&p, Some("principal"), estr, t0)
            .await
            .err()
            .ok_or_else(|| format!("apagar {estr} deveria falhar"))?;
        assert_eq!(err.status, 400);
    }

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn wiki_capturar_url_bloqueia_ssrf_r12_direto() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    // Sem buscador mockado: passa pelo buscar_url_padrao_ssrf (guarda SSRF única R12)
    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        PonteWiki::default(),
    )?;
    let p = pessoa();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    for url in [
        "http://127.0.0.1/segredo",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.0.1/admin",
        "http://100.64.0.1/cgnat",
        "http://198.18.0.1/bench",
        "http://[::1]/loopback",
        "http://[fe80::1]/link-local",
        "http://[fc00::1]/ula",
        "http://[::ffff:127.0.0.1]/v4map",
        "http://[::ffff:169.254.169.254]/v4map-meta",
        "http://user:pass@exemplo.com/privado",
        "http://localhost/painel",
        "file:///etc/passwd",
    ] {
        let err = wiki
            .capturar_url_fonte(&p, Some("principal"), url, "web", Some("nao".into()), t0)
            .await
            .err()
            .ok_or_else(|| format!("SSRF não bloqueou {url}"))?;
        assert_eq!(err.status, 400, "URL {url} deve ser bloqueada com 400");
    }

    conj.fechar().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn wiki_recusa_symlinks_garante_permissoes_0600_0750_e_anti_dos_64mb() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let pasta_drive = tmp.path().join("drive").join("atual");
    fs::create_dir_all(&pasta_drive)?;

    let segredo = tmp.path().join("segredo-fora.txt");
    fs::write(&segredo, "SEGREDO_CRITICO_FORA_DA_RAIZ")?;

    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        PonteWiki {
            pasta_drive_atual: Some(pasta_drive.clone()),
            ..PonteWiki::default()
        },
    )?;
    let p = pessoa();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    let pasta_proj = wiki.pasta_projeto("principal")?;
    let modo_dir = fs::symlink_metadata(&pasta_proj)?.permissions().mode() & 0o777;
    assert_eq!(
        modo_dir, 0o750,
        "diretório do projeto deve ter permissão 0750"
    );

    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/perm.md",
        "---\ntitle: Perm\ntype: concept\n---\n\nConteúdo seguro.\n",
        "teste perm",
        t0 + 100,
    )
    .await?;
    let modo_arq = fs::symlink_metadata(pasta_proj.join("wiki/concepts/perm.md"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(modo_arq, 0o600, "página criada deve ter permissão 0600");

    // 1. Symlink em wiki/ e raw/sources/ recusados em leitura/escrita e ignorados no ZIP
    symlink(&segredo, pasta_proj.join("wiki/concepts/link-fora.md"))?;
    symlink(&segredo, pasta_proj.join("raw/sources/link-fonte.md"))?;

    assert!(
        wiki.ler_arquivo(
            &p,
            Some("principal"),
            "wiki/concepts/link-fora.md",
            t0 + 200
        )
        .await
        .is_err()
    );
    assert!(
        wiki.salvar_pagina(
            &p,
            Some("principal"),
            "wiki/concepts/link-fora.md",
            "# overwrite",
            "",
            t0 + 200,
        )
        .await
        .is_err()
    );
    assert!(
        wiki.ler_arquivo(&p, Some("principal"), "raw/sources/link-fonte.md", t0 + 200)
            .await
            .is_err()
    );

    // Symlink no Drive recusado por importar_fonte_do_drive
    symlink(&segredo, pasta_drive.join("link-drive.md"))?;
    assert!(
        wiki.importar_fonte_do_drive(
            &p,
            Some("principal"),
            "link-drive.md",
            "drive",
            None,
            t0 + 250
        )
        .await
        .is_err()
    );

    // ZIP ignora symlinks (nunca vaza segredo de fora)
    let zip = wiki.exportar_zip(&p, Some("principal"), t0 + 300).await?;
    let zip_txt = String::from_utf8_lossy(&zip.bytes);
    assert!(
        !zip_txt.contains("SEGREDO_CRITICO_FORA_DA_RAIZ"),
        "symlink nunca pode vazar no ZIP"
    );

    // 2. Anti-DoS Read::take: arquivo esparso 64 MiB no Drive é recusado com 413 sem OOM
    let esparso_drive = pasta_drive.join("gigante.md");
    let fd = File::create(&esparso_drive)?;
    fd.set_len(64 * 1024 * 1024)?;
    drop(fd);
    let err_drive = wiki
        .importar_fonte_do_drive(&p, Some("principal"), "gigante.md", "drive", None, t0 + 400)
        .await
        .err()
        .ok_or("arquivo 64 MiB no Drive deveria devolver 413")?;
    assert_eq!(err_drive.status, 413);

    // 3. Anti-DoS no exportar_zip: arquivo esparso 64 MiB na pasta do projeto é ignorado sem OOM
    let esparso_proj = pasta_proj.join("raw/sources/gigante-proj.bin");
    let fp = File::create(&esparso_proj)?;
    fp.set_len(64 * 1024 * 1024)?;
    drop(fp);
    let zip_pos = wiki.exportar_zip(&p, Some("principal"), t0 + 500).await?;
    assert!(
        zip_pos.bytes.len() < 100 * 1024,
        "exportar_zip não deve carregar arquivo esparso de 64 MiB"
    );
    let zip_pos_txt = String::from_utf8_lossy(&zip_pos.bytes);
    assert!(
        !zip_pos_txt.contains("gigante-proj.bin"),
        "arquivo acima de MAX_FONTE_BYTES deve ser omitido do ZIP"
    );

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn wiki_atomicidade_transacional_nucleo_e_busca_fts5_sincronizados() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        PonteWiki::default(),
    )?;
    let p = pessoa();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    // Cria, atualiza e remove página conferindo sincronia exata entre nucleo.db e busca.db
    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/termo-unico.md",
        "---\ntitle: Termo Único Alfa\ntype: concept\n---\n\nTexto inicial exclusivo alfa987.\n",
        "cria",
        t0 + 100,
    )
    .await?;

    let b1 = wiki
        .buscar(
            &p,
            Some("principal"),
            EntradaBuscarWiki {
                q: "alfa987".into(),
                limite: 5,
                expandir_grafo: false,
                orcamento_tokens: 1000,
                incluir_fontes: false,
            },
            t0 + 200,
        )
        .await?;
    assert_eq!(b1.resultados.len(), 1);

    // Atualiza removendo o termo antigo e colocando novo
    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/termo-unico.md",
        "---\ntitle: Termo Único Beta\ntype: concept\n---\n\nTexto atualizado exclusivo beta654.\n",
        "atualiza",
        t0 + 300,
    )
    .await?;

    let b_antigo = wiki
        .buscar(
            &p,
            Some("principal"),
            EntradaBuscarWiki {
                q: "alfa987".into(),
                limite: 5,
                expandir_grafo: false,
                orcamento_tokens: 1000,
                incluir_fontes: false,
            },
            t0 + 400,
        )
        .await?;
    assert!(
        b_antigo.resultados.is_empty(),
        "termo antigo não pode sobrar no FTS5"
    );

    let b_novo = wiki
        .buscar(
            &p,
            Some("principal"),
            EntradaBuscarWiki {
                q: "beta654".into(),
                limite: 5,
                expandir_grafo: false,
                orcamento_tokens: 1000,
                incluir_fontes: false,
            },
            t0 + 500,
        )
        .await?;
    assert_eq!(b_novo.resultados.len(), 1);

    // Remove e confirma contagem em nucleo.db e ausência em busca.db
    wiki.apagar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/termo-unico.md",
        t0 + 600,
    )
    .await?;
    let fts_rest: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas_fts WHERE caminho = 'wiki/concepts/termo-unico.md'",
    )
    .fetch_one(&conj.busca.pool)
    .await?;
    assert_eq!(fts_rest, 0);

    let total_nucleo: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas WHERE caminho = 'wiki/concepts/termo-unico.md'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(total_nucleo, 0);

    conj.fechar().await;
    Ok(())
}

#[test]
fn html_para_markdown_grande_milhares_de_tags_em_tempo_linear() -> Res {
    use nucleo_wiki::wiki_grafo::html_para_markdown_com_data;
    use std::time::Instant;

    let mut html = String::with_capacity(512 * 1024);
    html.push_str("<html><head><title>Stress Linear</title></head><body><main>");
    for i in 0..2500 {
        html.push_str("<script>var x = 1;</script>");
        html.push_str(&format!(
            "<p>Parágrafo <strong>{i}</strong> com <a href=\"https://exemplo.com/{i}\">link</a>.</p>"
        ));
    }
    html.push_str("</main></body></html>");

    let ini = Instant::now();
    let conv = html_para_markdown_com_data(&html, "https://exemplo.com/stress", "2026-11-28");
    let decorrido = ini.elapsed();

    assert_eq!(conv.titulo, "Stress Linear");
    assert!(!conv.markdown.contains("var x = 1"));
    assert!(conv.markdown.contains("**2499**"));
    assert!(conv.markdown.contains("[link](https://exemplo.com/2499)"));
    assert!(
        decorrido.as_secs_f64() < 2.0,
        "conversão HTML→Markdown levou {:?} (deve ser O(N))",
        decorrido
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn wiki_recusa_symlink_na_raiz_em_exportar_zip_e_intermediario_em_remocao_e_leitura() -> Res {
    use nucleo_wiki::wiki::EntradaIngerir;

    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        PonteWiki::default(),
    )?;
    let p = pessoa();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    // Cria página e fonte legítimas primeiro
    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/alvo.md",
        "---\ntitle: Alvo\ntype: concept\n---\n\nTexto original.\n",
        "cria",
        t0 + 100,
    )
    .await?;
    let fonte = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: Some("sub/doc.md".into()),
                titulo: Some("Doc".into()),
                conteudo: "SEGREDO_ORIGINAL_INTERNO".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            None,
            false,
            t0 + 200,
        )
        .await?;

    // Diretório externo com arquivos-isca que NÃO podem ser lidos nem apagados
    let dir_fora = tmp.path().join("dir-fora");
    fs::create_dir_all(&dir_fora)?;
    let isca_pag = dir_fora.join("alvo.md");
    let isca_fonte = dir_fora.join("doc.md");
    fs::write(&isca_pag, "NAO_APAGAR_PAGINA_FORA")?;
    fs::write(&isca_fonte, "SEGREDO_FORA_NUNCA_LER_OU_APAGAR")?;

    let pasta_proj = wiki.pasta_projeto("principal")?;

    // 1. Troca diretório intermediário wiki/concepts por symlink para dir_fora -> apagar_pagina bloqueado
    fs::remove_dir_all(pasta_proj.join("wiki/concepts"))?;
    symlink(&dir_fora, pasta_proj.join("wiki/concepts"))?;
    let err_apag_pag = wiki
        .apagar_pagina(&p, Some("principal"), "wiki/concepts/alvo.md", t0 + 300)
        .await
        .err()
        .ok_or("apagar_pagina através de symlink intermediário deveria falhar")?;
    assert_eq!(err_apag_pag.status, 400);
    assert!(
        isca_pag.exists(),
        "arquivo externo NÃO pode ser apagado via symlink intermediário"
    );

    // 2. Troca diretório intermediário raw/sources/sub por symlink para dir_fora ->
    //    leitura na busca, ingestão estrutural e apagar_fonte bloqueados!
    fs::remove_dir_all(pasta_proj.join("raw/sources/sub"))?;
    symlink(&dir_fora, pasta_proj.join("raw/sources/sub"))?;

    // 2a. Busca incluir_fontes ignora a fonte sob symlink intermediário (não vaza segredo)
    let busca = wiki
        .buscar(
            &p,
            Some("principal"),
            EntradaBuscarWiki {
                q: "SEGREDO_FORA_NUNCA_LER_OU_APAGAR".into(),
                limite: 5,
                expandir_grafo: false,
                orcamento_tokens: 1000,
                incluir_fontes: true,
            },
            t0 + 350,
        )
        .await?;
    assert!(busca.fontes_encontradas.is_empty());

    // 2b. Ingestão estrutural recusa ler fonte atrás de symlink intermediário
    let err_ing = wiki
        .enfileirar_ingestao(
            &p,
            Some("principal"),
            EntradaIngerir {
                fonte_id: Some(fonte.fonte.id),
                caminho_fonte: None,
                modo: "estrutural".into(),
                funcionario: None,
                forcar: true,
            },
            t0 + 380,
        )
        .await
        .err()
        .ok_or("ingestão estrutural através de symlink intermediário deveria falhar")?;
    assert_eq!(err_ing.status, 400);

    // 2c. apagar_fonte recusa apagar atrás de symlink intermediário e preserva arquivo externo
    let err_apag_f = wiki
        .apagar_fonte(&p, Some("principal"), fonte.fonte.id, false, t0 + 400)
        .await
        .err()
        .ok_or("apagar_fonte através de symlink intermediário deveria falhar")?;
    assert_eq!(err_apag_f.status, 400);
    assert!(
        isca_fonte.exists(),
        "fonte externa NÃO pode ser apagada via symlink intermediário"
    );

    // 3. Pasta raiz do projeto trocada por symlink -> exportar_zip recusa com 400
    let pasta_backup = tmp.path().join("proj-real-movido");
    fs::rename(&pasta_proj, &pasta_backup)?;
    symlink(&pasta_backup, &pasta_proj)?;
    let err_zip_raiz = wiki
        .exportar_zip(&p, Some("principal"), t0 + 500)
        .await
        .err()
        .ok_or("exportar_zip com raiz symlink deveria falhar")?;
    assert_eq!(err_zip_raiz.status, 400);

    conj.fechar().await;
    Ok(())
}
