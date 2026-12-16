//! A-3a: área no domínio da Wiki. O projeto tem área; fontes, páginas, ingestões e revisões seguem
//! o projeto. Membro da área A não lê, não lista, não busca e não grava projeto da área B; conta sem
//! área é recusada; somente_leitura não grava; admin passa; projeto sem área só admin vê até ser
//! adotado pela área padrão; importar do Drive confere também a área do arquivo.

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::drive::{
    ChamadorArea, OpcoesDrive, QuemDrive, ServicoDrive, ViaDrive, adotar_dados_sem_area,
};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::recusa::Recusa;
use nucleo_wiki::wiki::{
    EntradaBuscarWiki, EntradaCriarProjeto, PessoaWiki, PonteWiki, ServicoWiki,
};
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SENHA: &str = "$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890";
const T0: i64 = 1_796_000_000_000;
const PAGINA_FIN: &str =
    "---\ntitle: Caixa\ntype: concept\n---\n\nSEGREDOWIKIFIN saldo do caixa.\n";

/// Contas `adm` (admin), `ana` (operadora de `fin`), `bia` (operadora de `trabalho`), `rui`
/// (somente leitura em `fin`) e `visitante` (conta ativa sem área nenhuma).
async fn semear_areas(n: &SqlitePool) -> Res {
    for (pessoa, papel) in [
        ("adm", "administrador"),
        ("ana", "usuario"),
        ("bia", "usuario"),
        ("rui", "usuario"),
        ("visitante", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
             senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'completo', 'ativa', 'local', ?3, 1000, 1000)",
        )
        .bind(pessoa)
        .bind(papel)
        .bind(SENHA)
        .execute(n)
        .await?;
    }
    for (id, nome, criado) in [("trabalho", "Trabalho", 1000), ("fin", "Financeiro", 2000)] {
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) VALUES (?1, ?2, ?3, ?4, ?4)",
        )
        .bind(id)
        .bind(nome)
        .bind(format!("areas/{id}"))
        .bind(criado)
        .execute(n)
        .await?;
    }
    for (area, pessoa, papel) in [
        ("trabalho", "bia", "operador"),
        ("fin", "ana", "operador"),
        ("fin", "rui", "somente_leitura"),
    ] {
        sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
             VALUES (?1, ?2, ?3, 'adm', 1000)",
        )
        .bind(area)
        .bind(pessoa)
        .bind(papel)
        .execute(n)
        .await?;
    }
    Ok(())
}

fn conta(pessoa: &str) -> ChamadorArea {
    let papel = if pessoa == "adm" {
        PapelConta::Administrador
    } else {
        PapelConta::Usuario
    };
    ChamadorArea::conta(pessoa, papel)
}

fn pessoa(nome: &str) -> PessoaWiki {
    PessoaWiki {
        email: format!("{nome}@exemplo.invalid"),
        via: "teste".to_owned(),
    }
}

fn quem_drive(nome: &str) -> QuemDrive {
    QuemDrive {
        email: format!("{nome}@exemplo.invalid"),
        via: ViaDrive::Tela,
        funcionario_id: None,
        conversa_id: None,
    }
}

fn projeto(slug: &str) -> EntradaCriarProjeto {
    EntradaCriarProjeto {
        nome: format!("Projeto {slug}"),
        slug: Some(slug.to_owned()),
        descricao: String::new(),
        template: "geral".to_owned(),
        funcionario_slug: None,
        auto_ingerir: false,
    }
}

fn busca(q: &str) -> EntradaBuscarWiki {
    EntradaBuscarWiki {
        q: q.to_owned(),
        limite: 10,
        expandir_grafo: false,
        orcamento_tokens: 2000,
        incluir_fontes: true,
    }
}

fn status<T>(r: Result<T, Recusa>, rotulo: &str) -> Res<u16> {
    match r {
        Ok(_) => Err(format!("{rotulo}: deveria recusar").into()),
        Err(e) => Ok(e.status),
    }
}

struct Cenario {
    _dir: TempDir,
    nucleo: SqlitePool,
    wiki: ServicoWiki,
}

/// `principal` (projeto padrão, área `trabalho`) e `financas` (área `fin`, com uma página e um
/// arquivo `fin/extrato.md` no Drive da área `fin`).
async fn cenario() -> Res<Cenario> {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(&dir.path().join("bancos")).await?;
    semear_areas(&bancos.nucleo.pool).await?;
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        None,
        OpcoesDrive::default(),
    )?;
    drive
        .salvar_bytes_na_area(
            &conta("ana"),
            "fin",
            &quem_drive("ana"),
            "fin/extrato.md",
            b"# Extrato\n\nSEGREDODRIVEFIN\n",
            "",
            None,
            T0,
        )
        .await?;
    let wiki = ServicoWiki::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        bancos.busca.pool.clone(),
        None,
        PonteWiki {
            pasta_drive_atual: Some(drive.raiz().to_path_buf()),
            ..PonteWiki::default()
        },
    )?;
    // Projeto padrão nasce na área padrão.
    wiki.listar_projetos(&pessoa("adm"), T0).await?;
    let ana = conta("ana");
    wiki.criar_projeto_na_area(&ana, "fin", &pessoa("ana"), projeto("financas"), T0 + 10)
        .await?;
    wiki.salvar_pagina_na_area(
        &ana,
        &pessoa("ana"),
        Some("financas"),
        "wiki/concepts/caixa.md",
        PAGINA_FIN,
        "",
        T0 + 20,
    )
    .await?;
    Ok(Cenario {
        _dir: dir,
        nucleo: bancos.nucleo.pool.clone(),
        wiki,
    })
}

async fn area_do_projeto(n: &SqlitePool, slug: &str) -> Res<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT area_id FROM wiki_projetos WHERE slug = ?")
            .bind(slug)
            .fetch_one(n)
            .await?,
    )
}

#[tokio::test]
async fn projeto_nasce_na_area_e_padrao_na_area_padrao() -> Res {
    let c = cenario().await?;
    assert_eq!(
        area_do_projeto(&c.nucleo, "principal").await?.as_deref(),
        Some("trabalho")
    );
    assert_eq!(
        area_do_projeto(&c.nucleo, "financas").await?.as_deref(),
        Some("fin")
    );
    // Invólucro antigo (PONTO DE LIGAÇÃO A-3b): projeto novo vai para a área padrão.
    c.wiki
        .criar_projeto(&pessoa("adm"), projeto("geral-novo"), T0 + 30)
        .await?;
    assert_eq!(
        area_do_projeto(&c.nucleo, "geral-novo").await?.as_deref(),
        Some("trabalho")
    );
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_le_nao_lista_nem_busca_projeto_da_outra() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");
    let p = pessoa("bia");

    let lista = c.wiki.listar_projetos_na_area(&bia, &p, T0 + 40).await?;
    let slugs: Vec<&str> = lista.iter().map(|x| x.slug.as_str()).collect();
    assert_eq!(slugs, vec!["principal"]);
    assert_eq!(c.wiki.resumo_na_area(&bia, T0 + 40).await?.projetos, 1);

    assert_eq!(
        status(
            c.wiki
                .ler_arquivo_na_area(&bia, &p, Some("financas"), "wiki/concepts/caixa.md", T0)
                .await,
            "ler"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .buscar_na_area(&bia, &p, Some("financas"), busca("SEGREDOWIKIFIN"), T0)
                .await,
            "buscar"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .obter_grafo_na_area(&bia, &p, Some("financas"), false, None, None, None, 1, T0)
                .await,
            "grafo"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .listar_revisoes_na_area(&bia, &p, Some("financas"), "aberta", None, 50, T0)
                .await,
            "revisões"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .exportar_zip_na_area(&bia, &p, Some("financas"), T0)
                .await,
            "zip"
        )?,
        404
    );
    // A busca no projeto dela não acha a página de `fin`.
    let r = c
        .wiki
        .buscar_na_area(&bia, &p, Some("principal"), busca("SEGREDOWIKIFIN"), T0)
        .await?;
    assert!(r.resultados.is_empty() && !r.contexto_numerado.contains("SEGREDOWIKIFIN"));
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_grava_na_outra() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");
    let p = pessoa("bia");
    assert_eq!(
        status(
            c.wiki
                .salvar_pagina_na_area(
                    &bia,
                    &p,
                    Some("financas"),
                    "wiki/concepts/caixa.md",
                    "# sobrescrita",
                    "",
                    T0 + 50
                )
                .await,
            "salvar"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .apagar_pagina_na_area(&bia, &p, Some("financas"), "wiki/concepts/caixa.md", T0)
                .await,
            "apagar"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .rodar_lint_na_area(&bia, &p, Some("financas"), false, false, T0)
                .await,
            "lint"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .criar_projeto_na_area(&bia, "fin", &p, projeto("invasao"), T0)
                .await,
            "criar projeto"
        )?,
        403
    );
    // Importar do Drive: projeto dela, arquivo da área `fin` → como se não existisse.
    assert_eq!(
        status(
            c.wiki
                .importar_fonte_do_drive_na_area(
                    &bia,
                    &p,
                    Some("principal"),
                    "fin/extrato.md",
                    "drive",
                    Some("nao".into()),
                    T0
                )
                .await,
            "importar do Drive"
        )?,
        404
    );
    // A página de `fin` continua intacta.
    let lida = c
        .wiki
        .ler_arquivo_na_area(
            &conta("ana"),
            &pessoa("ana"),
            Some("financas"),
            "wiki/concepts/caixa.md",
            T0,
        )
        .await?;
    let texto = lida
        .conteudo
        .clone()
        .or_else(|| lida.pagina.as_ref().map(|pg| pg.conteudo.clone()))
        .unwrap_or_default();
    assert!(texto.contains("SEGREDOWIKIFIN"), "{texto}");
    // Quem é de `fin` importa o arquivo de `fin` no projeto de `fin`.
    c.wiki
        .importar_fonte_do_drive_na_area(
            &conta("ana"),
            &pessoa("ana"),
            Some("financas"),
            "fin/extrato.md",
            "drive",
            Some("nao".into()),
            T0 + 60,
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn conta_sem_area_e_recusada() -> Res {
    let c = cenario().await?;
    let v = conta("visitante");
    let p = pessoa("visitante");
    assert_eq!(
        status(c.wiki.listar_projetos_na_area(&v, &p, T0).await, "listar")?,
        403
    );
    assert_eq!(status(c.wiki.resumo_na_area(&v, T0).await, "resumo")?, 403);
    for slug in ["principal", "financas"] {
        assert_eq!(
            status(
                c.wiki
                    .buscar_na_area(&v, &p, Some(slug), busca("caixa"), T0)
                    .await,
                "buscar"
            )?,
            404
        );
        assert_eq!(
            status(
                c.wiki
                    .salvar_pagina_na_area(&v, &p, Some(slug), "wiki/concepts/x.md", "# x", "", T0)
                    .await,
                "salvar"
            )?,
            404
        );
    }
    assert_eq!(
        status(
            c.wiki
                .criar_projeto_na_area(&v, "trabalho", &p, projeto("meu"), T0)
                .await,
            "criar projeto"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn admin_passa_e_somente_leitura_nao_grava() -> Res {
    let c = cenario().await?;
    let adm = conta("adm");
    let pa = pessoa("adm");
    let lista = c.wiki.listar_projetos_na_area(&adm, &pa, T0).await?;
    assert_eq!(lista.len(), 2);
    c.wiki
        .salvar_pagina_na_area(
            &adm,
            &pa,
            Some("financas"),
            "wiki/concepts/auditoria.md",
            "# Auditoria\n",
            "",
            T0 + 70,
        )
        .await?;
    let r = c
        .wiki
        .buscar_na_area(
            &adm,
            &pa,
            Some("financas"),
            busca("SEGREDOWIKIFIN"),
            T0 + 80,
        )
        .await?;
    assert!(!r.resultados.is_empty());

    let rui = conta("rui");
    let pr = pessoa("rui");
    c.wiki
        .ler_arquivo_na_area(&rui, &pr, Some("financas"), "wiki/concepts/caixa.md", T0)
        .await?;
    assert_eq!(
        status(
            c.wiki
                .salvar_pagina_na_area(
                    &rui,
                    &pr,
                    Some("financas"),
                    "wiki/concepts/caixa.md",
                    "# x",
                    "",
                    T0 + 90
                )
                .await,
            "salvar somente_leitura"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn projeto_sem_area_so_admin_ve_ate_ser_adotado() -> Res {
    let c = cenario().await?;
    sqlx::query("UPDATE wiki_projetos SET area_id = NULL WHERE slug = 'principal'")
        .execute(&c.nucleo)
        .await?;
    let bia = conta("bia");
    let p = pessoa("bia");
    assert_eq!(
        status(
            c.wiki
                .ler_arquivo_na_area(&bia, &p, Some("principal"), "index.md", T0)
                .await,
            "sem área"
        )?,
        404
    );
    let lista = c.wiki.listar_projetos_na_area(&bia, &p, T0).await?;
    assert!(lista.is_empty());
    let lista_adm = c
        .wiki
        .listar_projetos_na_area(&conta("adm"), &pessoa("adm"), T0)
        .await?;
    assert_eq!(lista_adm.len(), 2);
    assert_eq!(adotar_dados_sem_area(&c.nucleo).await?, 1);
    let lista = c.wiki.listar_projetos_na_area(&bia, &p, T0).await?;
    assert_eq!(lista.len(), 1);
    Ok(())
}

/// Recusa que tem de vir genérica: status e texto sem slug nem título de projeto nenhum.
fn recusa_generica<T>(r: Result<T, Recusa>, rotulo: &str, proibidos: &[&str]) -> Res {
    let e = match r {
        Ok(_) => return Err(format!("{rotulo}: deveria recusar").into()),
        Err(e) => e,
    };
    assert_eq!(e.status, 404, "{rotulo}: {e:?}");
    assert_eq!(e.mensagem, "Nenhum projeto Wiki encontrado.", "{rotulo}");
    let corpo = format!("{e:?}");
    for p in proibidos {
        assert!(!corpo.contains(p), "{rotulo}: a recusa cita {p:?}: {corpo}");
    }
    Ok(())
}

/// Sem slug e só com projeto de área alheia (os dois projetos passam para `fin`): a busca de
/// `bia` (só `trabalho`) volta vazia, leitura e escrita dão o 404 genérico, e nada do projeto
/// alheio (slug, título, conteúdo) aparece em corpo nenhum; nada é gravado.
#[tokio::test]
async fn sem_slug_so_projeto_alheio_busca_vazia_e_recusa_generica() -> Res {
    let c = cenario().await?;
    sqlx::query("UPDATE wiki_projetos SET area_id = 'fin' WHERE slug = 'principal'")
        .execute(&c.nucleo)
        .await?;
    let titulos: Vec<String> = sqlx::query_scalar("SELECT nome FROM wiki_projetos")
        .fetch_all(&c.nucleo)
        .await?;
    let mut proibidos = vec!["principal", "financas", "SEGREDOWIKIFIN"];
    proibidos.extend(titulos.iter().map(String::as_str));
    let bia = conta("bia");
    let p = pessoa("bia");

    for slug in [None, Some(""), Some("atual"), Some("current")] {
        let r = c
            .wiki
            // "caixa" bate com a página de `fin` (título e corpo, que traz SEGREDOWIKIFIN) e
            // não com os proibidos, que a `consulta` ecoaria.
            .buscar_na_area(&bia, &p, slug, busca("caixa"), T0)
            .await?;
        assert!(r.resultados.is_empty(), "{slug:?}: {r:?}");
        assert!(r.projeto.is_empty(), "{slug:?}: {r:?}");
        let corpo = format!("{r:?}");
        for x in &proibidos {
            assert!(!corpo.contains(x), "busca {slug:?} cita {x:?}: {corpo}");
        }
        recusa_generica(
            c.wiki
                .ler_arquivo_na_area(&bia, &p, slug, "wiki/concepts/caixa.md", T0)
                .await,
            "ler sem slug",
            &proibidos,
        )?;
        recusa_generica(
            c.wiki
                .salvar_pagina_na_area(
                    &bia,
                    &p,
                    slug,
                    "wiki/concepts/invasao.md",
                    "# invasão",
                    "",
                    T0 + 100,
                )
                .await,
            "salvar sem slug",
            &proibidos,
        )?;
    }
    let gravadas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas WHERE caminho = 'wiki/concepts/invasao.md'",
    )
    .fetch_one(&c.nucleo)
    .await?;
    assert_eq!(gravadas, 0);
    Ok(())
}

/// `principal` é de `trabalho` (alheio para `ana`) e `financas` é de `fin`: sem slug, o padrão
/// de `ana` é `financas` (busca, leitura e escrita caem nele), nunca o `principal` alheio.
#[tokio::test]
async fn sem_slug_padrao_e_o_projeto_legivel_nao_o_principal_alheio() -> Res {
    let c = cenario().await?;
    let ana = conta("ana");
    let p = pessoa("ana");

    let r = c
        .wiki
        .buscar_na_area(&ana, &p, None, busca("SEGREDOWIKIFIN"), T0)
        .await?;
    assert_eq!(r.projeto, "financas");
    assert!(!r.resultados.is_empty(), "{r:?}");

    let lida = c
        .wiki
        .ler_arquivo_na_area(&ana, &p, None, "wiki/concepts/caixa.md", T0)
        .await?;
    let texto = lida
        .conteudo
        .clone()
        .or_else(|| lida.pagina.as_ref().map(|pg| pg.conteudo.clone()))
        .unwrap_or_default();
    assert!(texto.contains("SEGREDOWIKIFIN"), "{texto}");

    c.wiki
        .salvar_pagina_na_area(
            &ana,
            &p,
            None,
            "wiki/concepts/padrao.md",
            "# Padrão\n",
            "",
            T0 + 110,
        )
        .await?;
    let onde: Vec<String> = sqlx::query_scalar(
        "SELECT pr.slug FROM wiki_paginas pg JOIN wiki_projetos pr ON pr.id = pg.projeto_id \
         WHERE pg.caminho = 'wiki/concepts/padrao.md'",
    )
    .fetch_all(&c.nucleo)
    .await?;
    assert_eq!(onde, vec!["financas".to_owned()]);
    Ok(())
}

/// `rui` só lê `fin`: sem slug, lê o padrão (`financas`), mas não escreve nele (403, a regra de
/// sempre de somente_leitura), e a página não é gravada.
#[tokio::test]
async fn sem_slug_somente_leitura_le_o_padrao_e_nao_escreve() -> Res {
    let c = cenario().await?;
    let rui = conta("rui");
    let p = pessoa("rui");
    c.wiki
        .ler_arquivo_na_area(&rui, &p, None, "wiki/concepts/caixa.md", T0)
        .await?;
    assert_eq!(
        status(
            c.wiki
                .salvar_pagina_na_area(&rui, &p, None, "wiki/concepts/rui.md", "# x", "", T0 + 120)
                .await,
            "salvar somente_leitura sem slug"
        )?,
        403
    );
    let gravadas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas WHERE caminho = 'wiki/concepts/rui.md'",
    )
    .fetch_one(&c.nucleo)
    .await?;
    assert_eq!(gravadas, 0);
    Ok(())
}

#[tokio::test]
async fn agente_de_conversa_wiki_fica_preso_a_area_dela_mesmo_com_dono_admin() -> Res {
    let c = cenario().await?;
    let adm_em_trab = ChamadorArea::Conversa {
        pessoa: "adm".to_owned(),
        papel_conta: PapelConta::Administrador,
        area_id: "trabalho".to_owned(),
    };
    let pa = pessoa("adm");

    // Só enxerga projetos de `trabalho` (`principal`), nunca `financas` (`fin`).
    let lista = c
        .wiki
        .listar_projetos_na_area(&adm_em_trab, &pa, T0 + 130)
        .await?;
    let slugs: Vec<&str> = lista.iter().map(|x| x.slug.as_str()).collect();
    assert_eq!(slugs, vec!["principal"]);

    assert_eq!(
        status(
            c.wiki
                .ler_arquivo_na_area(
                    &adm_em_trab,
                    &pa,
                    Some("financas"),
                    "wiki/concepts/caixa.md",
                    T0
                )
                .await,
            "conversa admin ler financas"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .buscar_na_area(
                    &adm_em_trab,
                    &pa,
                    Some("financas"),
                    busca("SEGREDOWIKIFIN"),
                    T0
                )
                .await,
            "conversa admin buscar financas"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .salvar_pagina_na_area(
                    &adm_em_trab,
                    &pa,
                    Some("financas"),
                    "wiki/concepts/invasao.md",
                    "# invasão",
                    "",
                    T0
                )
                .await,
            "conversa admin salvar financas"
        )?,
        404
    );
    assert_eq!(
        status(
            c.wiki
                .criar_projeto_na_area(&adm_em_trab, "fin", &pa, projeto("fin-proibido"), T0)
                .await,
            "conversa admin criar projeto em fin"
        )?,
        403
    );
    assert_eq!(
        status(
            c.wiki
                .importar_fonte_do_drive_na_area(
                    &adm_em_trab,
                    &pa,
                    Some("principal"),
                    "fin/extrato.md",
                    "drive",
                    Some("nao".into()),
                    T0
                )
                .await,
            "conversa admin importar arquivo Drive de fin"
        )?,
        404
    );

    // Na própria área (`trabalho`), opera normalmente.
    c.wiki
        .salvar_pagina_na_area(
            &adm_em_trab,
            &pa,
            Some("principal"),
            "wiki/concepts/conversa.md",
            "# Nota da conversa\n",
            "",
            T0 + 140,
        )
        .await?;
    let lida = c
        .wiki
        .ler_arquivo_na_area(
            &adm_em_trab,
            &pa,
            Some("principal"),
            "wiki/concepts/conversa.md",
            T0 + 141,
        )
        .await?;
    assert_eq!(lida.projeto, "principal");
    Ok(())
}
