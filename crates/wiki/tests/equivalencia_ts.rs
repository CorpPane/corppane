//! Suíte de equivalência TS N/N (57/57 oráculos gravados em Node 22) + cenários comportamentais
//! equivalentes à suíte original `teste/wiki.test.ts` sobre o split SQLite (`nucleo.db` +
//! `eventos.db` + `busca.db` com FTS5 `wiki_paginas_fts`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nucleo_arquivos_eventos::eventos::ServicoEventos;
use nucleo_fundacao::esquema::{abrir_conjunto_bancos, reconstruir_busca};
use nucleo_wiki::wiki::{
    EntradaAtualizarIngestao, EntradaBuscarWiki, EntradaCriarProjeto, EntradaCriarRevisao,
    EntradaFonteTexto, EntradaIngerir, PessoaWiki, PonteWiki, ServicoWiki, UrlCapturada,
    cercar_wiki, montar_consulta_fts,
};
use nucleo_wiki::wiki_grafo::{
    FrontmatterWiki, HitBuscaWiki, PaginaParaGrafo, ResolvedorPaginas, construir_grafo_wiki,
    contar_palavras, executar_lint_estrutural, expandir_busca_no_grafo, extrair_resumo_pagina,
    extrair_titulo_pagina, extrair_wikilinks, formatar_entrada_log, gerar_index_markdown,
    html_para_markdown_com_data, inferir_tipo_por_caminho, montar_contexto_com_orcamento,
    normalizar_slug, parsear_frontmatter, remover_wikilinks_mortos, serializar_frontmatter,
    slug_de_texto,
};
use serde_json::Value;

type Res = Result<(), Box<dyn std::error::Error>>;

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_casos(nome: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut casos = Vec::new();
    for linha in raw.lines() {
        let t = linha.trim();
        if !t.is_empty() {
            casos.push(serde_json::from_str(t)?);
        }
    }
    Ok(casos)
}

fn pessoa_padrao() -> PessoaWiki {
    PessoaWiki {
        email: "admin@teste.local".to_owned(),
        via: "teste".to_owned(),
    }
}

#[test]
fn oraculos_ts_wiki_grafo_50_de_50() -> Res {
    let casos = ler_casos("wiki_grafo.cases.jsonl")?;
    assert_eq!(
        casos.len(),
        50,
        "esperados 50 casos em wiki_grafo.cases.jsonl"
    );

    for (idx, c) in casos.iter().enumerate() {
        let f = c["fn"].as_str().ok_or("campo fn ausente")?;
        match f {
            "normalizar_slug" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(normalizar_slug(ent), esp, "caso #{idx} normalizar_slug");
            }
            "slug_de_texto" => {
                let cru = c["cru"].as_str().ok_or("cru")?;
                let fb = c["fallback"].as_str().ok_or("fallback")?;
                let max_len = c["maxLen"].as_u64().ok_or("maxLen")? as usize;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    slug_de_texto(cru, fb, max_len),
                    esp,
                    "caso #{idx} slug_de_texto"
                );
            }
            "inferir_tipo" => {
                let cam = c["caminho"].as_str().ok_or("caminho")?;
                let tf = c["tipoFm"].as_str();
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    inferir_tipo_por_caminho(cam, tf),
                    esp,
                    "caso #{idx} inferir_tipo"
                );
            }
            "frontmatter_e_extracao" => {
                let md = c["md"].as_str().ok_or("md")?;
                let cam = c["caminho"].as_str().ok_or("caminho")?;
                let (fm, corpo) = parsear_frontmatter(md);
                let fm_esp: Option<FrontmatterWiki> =
                    serde_json::from_value(c["frontmatter"].clone())?;
                assert_eq!(fm, fm_esp, "caso #{idx} frontmatter");
                assert_eq!(
                    corpo,
                    c["corpo"].as_str().ok_or("corpo")?,
                    "caso #{idx} corpo"
                );
                let ser = fm.as_ref().map(serializar_frontmatter);
                let ser_esp = c["serializado"].as_str().map(str::to_owned);
                assert_eq!(ser, ser_esp, "caso #{idx} serializado");
                assert_eq!(
                    extrair_titulo_pagina(md, cam),
                    c["titulo"].as_str().ok_or("titulo")?,
                    "caso #{idx} titulo"
                );
                assert_eq!(
                    extrair_resumo_pagina(md),
                    c["resumo"].as_str().ok_or("resumo")?,
                    "caso #{idx} resumo"
                );
                assert_eq!(
                    contar_palavras(md),
                    c["palavras"].as_i64().ok_or("palavras")?,
                    "caso #{idx} palavras"
                );
                let links_esp: Vec<String> = serde_json::from_value(c["links"].clone())?;
                assert_eq!(extrair_wikilinks(md), links_esp, "caso #{idx} links");
            }
            "remover_wikilinks_mortos" => {
                let texto = c["texto"].as_str().ok_or("texto")?;
                let mortos: HashSet<String> = serde_json::from_value(c["mortos"].clone())?;
                let obtido = remover_wikilinks_mortos(texto, &mortos);
                let obt_val = serde_json::to_value(&obtido)?;
                assert_eq!(obt_val, c["saida"], "caso #{idx} remover_wikilinks_mortos");
            }
            "resolver_pagina" => {
                let pags: Vec<PaginaParaGrafo> = serde_json::from_value(c["paginas"].clone())?;
                let alvo = c["alvo"].as_str().ok_or("alvo")?;
                let res = ResolvedorPaginas::novo(&pags);
                let obtido = res.resolver(alvo).map(str::to_owned);
                let esp: Option<String> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obtido, esp, "caso #{idx} resolver_pagina({alvo})");
            }
            "construir_grafo" => {
                let pags: Vec<PaginaParaGrafo> = serde_json::from_value(c["paginas"].clone())?;
                let grafo = construir_grafo_wiki(&pags, false);
                let esp: nucleo_wiki::wiki_grafo::ResultadoGrafoWiki =
                    serde_json::from_value(c["saida"].clone())?;
                assert_eq!(grafo, esp, "caso #{idx} construir_grafo");
            }
            "expandir_busca" => {
                let pags: Vec<PaginaParaGrafo> = serde_json::from_value(c["paginas"].clone())?;
                let sementes: Vec<HitBuscaWiki> = serde_json::from_value(c["sementes"].clone())?;
                let limite = c["limite"].as_u64().ok_or("limite")? as usize;
                let grafo = construir_grafo_wiki(&pags, false);
                let mapa: HashMap<String, PaginaParaGrafo> =
                    pags.into_iter().map(|p| (p.caminho.clone(), p)).collect();
                let obt = expandir_busca_no_grafo(&sementes, &grafo, &mapa, limite);
                let esp: Vec<HitBuscaWiki> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obt, esp, "caso #{idx} expandir_busca");
            }
            "montar_contexto" => {
                let hits: Vec<HitBuscaWiki> = serde_json::from_value(c["hits"].clone())?;
                let conteudos: HashMap<String, String> =
                    serde_json::from_value(c["conteudos"].clone())?;
                let orc = c["orcamentoTokens"].as_u64().ok_or("orc")? as usize;
                let obt = montar_contexto_com_orcamento(&hits, &conteudos, orc);
                let obt_val = serde_json::to_value(&obt)?;
                assert_eq!(obt_val, c["saida"], "caso #{idx} montar_contexto");
            }
            "gerar_index" => {
                let nome = c["nome"].as_str().ok_or("nome")?;
                let pags: Vec<PaginaParaGrafo> = serde_json::from_value(c["paginas"].clone())?;
                let data_iso = c["dataIso"].as_str().ok_or("dataIso")?;
                let obt = gerar_index_markdown(nome, &pags, data_iso);
                assert_eq!(
                    obt,
                    c["saida"].as_str().ok_or("saida")?,
                    "caso #{idx} gerar_index"
                );
            }
            "formatar_log" => {
                let acao = c["acao"].as_str().ok_or("acao")?;
                let det = c["detalhe"].as_str().ok_or("detalhe")?;
                let ms = c["agoraMs"].as_i64().ok_or("agoraMs")?;
                let obt = formatar_entrada_log(acao, det, ms);
                assert_eq!(
                    obt,
                    c["saida"].as_str().ok_or("saida")?,
                    "caso #{idx} formatar_log"
                );
            }
            "lint_estrutural" => {
                let pags: Vec<PaginaParaGrafo> = serde_json::from_value(c["paginas"].clone())?;
                let fontes: Vec<(String, String)> =
                    serde_json::from_value(c["fontesPendentes"].clone())?;
                let idx_atual = c["indexAtual"].as_str().ok_or("indexAtual")?;
                let idx_esp = c["indexEsperado"].as_str().ok_or("indexEsperado")?;
                let fm_pres: HashMap<String, bool> =
                    serde_json::from_value(c["fmPresente"].clone())?;
                let obt = executar_lint_estrutural(&pags, &fontes, idx_atual, idx_esp, &fm_pres);
                let obt_val = serde_json::to_value(&obt)?;
                assert_eq!(obt_val, c["saida"], "caso #{idx} lint_estrutural");
            }
            "html_para_markdown" => {
                let html = c["html"].as_str().ok_or("html")?;
                let url = c["urlOrigem"].as_str().ok_or("urlOrigem")?;
                let obt = html_para_markdown_com_data(html, url, "2026-11-28");
                let obt_val = serde_json::to_value(&obt)?;
                assert_eq!(obt_val, c["saida"], "caso #{idx} html_para_markdown");
            }
            outro => return Err(format!("função de oráculo inesperada: {outro}").into()),
        }
    }
    Ok(())
}

#[test]
fn oraculos_ts_wiki_helpers_7_de_7() -> Res {
    let casos = ler_casos("wiki.cases.jsonl")?;
    assert_eq!(casos.len(), 7, "esperados 7 casos em wiki.cases.jsonl");
    for (idx, c) in casos.iter().enumerate() {
        let f = c["fn"].as_str().ok_or("fn")?;
        match f {
            "montar_consulta_fts" => {
                let q = c["q"].as_str().ok_or("q")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(
                    montar_consulta_fts(q),
                    esp,
                    "caso #{idx} montar_consulta_fts"
                );
            }
            "cercar_wiki" => {
                let proj = c["projeto"].as_str().ok_or("projeto")?;
                let cam = c["caminho"].as_str().ok_or("caminho")?;
                let cont = c["conteudo"].as_str().ok_or("conteudo")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(cercar_wiki(proj, cam, cont), esp, "caso #{idx} cercar_wiki");
            }
            outro => return Err(format!("fn inesperada em wiki.cases.jsonl: {outro}").into()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn wiki_bootstrap_fontes_cache_sha256_ingestao_estrutural_e_agente_2_passos() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let eventos = Arc::new(ServicoEventos::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    ));
    let pedidos_caixa: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let pedidos_clone = Arc::clone(&pedidos_caixa);
    let ponte = PonteWiki {
        criar_item_caixa: Some(Arc::new(move |_p, texto| {
            let lista = Arc::clone(&pedidos_clone);
            Box::pin(async move {
                let mut g = lista
                    .lock()
                    .map_err(|_| nucleo_fundacao::recusa::Recusa::erro_interno("lock caixa"))?;
                g.push(texto);
                Ok(g.len() as i64)
            })
        })),
        ..PonteWiki::default()
    };

    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        Some(Arc::clone(&eventos)),
        ponte,
    )?;
    let p = pessoa_padrao();
    let t0 = 1_795_874_700_000i64;

    // 1. Bootstrap automático 3 camadas
    let projetos = wiki.listar_projetos(&p, t0).await?;
    assert_eq!(projetos.len(), 1);
    assert_eq!(projetos[0].slug, "principal");
    let pasta = wiki.pasta_projeto("principal")?;
    for arq in [
        "purpose.md",
        "schema.md",
        "wiki/overview.md",
        "wiki/index.md",
        "wiki/log.md",
        ".obsidian/app.json",
    ] {
        assert!(
            pasta.join(arq).exists(),
            "arquivo de bootstrap ausente: {arq}"
        );
    }

    // 2. Fonte texto + ingestão estrutural + cache hit SHA-256
    let texto_fonte = "# Arquitetura Edge\n\nCloudflare Workers reduz latência p99 para abaixo de 20ms.\n\n## Cache\n\nCache em borda evita round-trips ao banco.\n";
    let add1 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: Some("artigos/edge.md".into()),
                titulo: Some("Arquitetura Edge".into()),
                conteudo: texto_fonte.into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("estrutural".into()),
            },
            None,
            false,
            t0 + 1000,
        )
        .await?;
    assert!(!add1.cache_hit);
    let ing1 = add1
        .ingestao
        .as_ref()
        .ok_or("ingestão estrutural esperada")?;
    assert_eq!(ing1.ingestao.estado, "concluida");
    assert!(!ing1.paginas_geradas.is_empty());

    // Mesmo conteúdo → cache hit
    let add2 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: Some("artigos/edge.md".into()),
                titulo: Some("Arquitetura Edge".into()),
                conteudo: texto_fonte.into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("estrutural".into()),
            },
            None,
            false,
            t0 + 2000,
        )
        .await?;
    assert!(add2.cache_hit);

    // 3. Ingestão por agente em 2 passos (cria item na Caixa + atualiza conclusão + evento em eventos.db)
    let add_ag = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: Some("artigos/pesquisa.md".into()),
                titulo: Some("Pesquisa Profunda".into()),
                conteudo: "# Pesquisa\n\nConteúdo analítico para síntese.\n".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("agente".into()),
            },
            None,
            false,
            t0 + 3000,
        )
        .await?;
    let ing_ag = add_ag.ingestao.as_ref().ok_or("ingestão agente esperada")?;
    assert_eq!(ing_ag.ingestao.estado, "analisando");
    assert_eq!(ing_ag.item_caixa_id, Some(1));
    assert_eq!(pedidos_caixa.lock().map_err(|_| "lock")?.len(), 1);

    // Modo direto registra ingestão rodando sem duplicar item na Caixa
    let ing_dir = wiki
        .enfileirar_ingestao(
            &p,
            Some("principal"),
            EntradaIngerir {
                fonte_id: Some(add_ag.fonte.id),
                caminho_fonte: None,
                modo: "direto".into(),
                funcionario: None,
                forcar: true,
            },
            t0 + 4000,
        )
        .await?;
    assert_eq!(ing_dir.ingestao.estado, "analisando");
    assert_eq!(ing_dir.item_caixa_id, None);
    assert_eq!(pedidos_caixa.lock().map_err(|_| "lock")?.len(), 1);

    let concluida = wiki
        .atualizar_ingestao(
            &p,
            Some("principal"),
            ing_dir.ingestao.id,
            EntradaAtualizarIngestao {
                estado: "concluida".into(),
                analise_resumo: Some("Síntese gerada em 2 passos.".into()),
                paginas_geradas: Some(vec!["wiki/concepts/pesquisa.md".into()]),
                erro: None,
            },
            t0 + 5000,
        )
        .await?;
    assert_eq!(concluida.estado, "concluida");

    // Evento wiki.ingestao registrado em eventos.db
    let qtd_ev: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos WHERE nome = 'wiki.ingestao'")
            .fetch_one(&conj.eventos.pool)
            .await?;
    assert!(
        qtd_ev >= 2,
        "eventos wiki.ingestao devem estar em eventos.db"
    );

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn wiki_busca_hibrida_fts5_2hop_backlinks_cascata_e_reconstrucao_busca() -> Res {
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
    let p = pessoa_padrao();
    let t0 = 1_795_874_700_000i64;

    wiki.criar_projeto(
        &p,
        EntradaCriarProjeto {
            nome: "Infra".into(),
            slug: Some("infra".into()),
            descricao: "Base técnica".into(),
            template: "pesquisa".into(),
            funcionario_slug: None,
            auto_ingerir: false,
        },
        t0,
    )
    .await?;

    let f1 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("infra"),
            EntradaFonteTexto {
                caminho: Some("f1.md".into()),
                titulo: Some("Fonte 1".into()),
                conteudo: "Relatório de latência.".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            None,
            false,
            t0 + 100,
        )
        .await?;
    let f2 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("infra"),
            EntradaFonteTexto {
                caminho: Some("f2.md".into()),
                titulo: Some("Fonte 2".into()),
                conteudo: "Relatório de rede.".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            None,
            false,
            t0 + 200,
        )
        .await?;

    // Página A (tem "Latência P99", exclusiva de f1, linka para B)
    wiki.salvar_pagina(
        &p,
        Some("infra"),
        "wiki/concepts/latencia.md",
        "---\ntitle: Latência P99\ntype: concept\nsummary: Medição de cauda\nsources:\n  - f1.md\n---\n\n# Latência P99\n\nDepende de [[Cache Borda]] para reduzir cauda.\n",
        "cria latencia",
        t0 + 300,
    )
    .await?;

    // Página B (compartilhada entre f1 e f2, linka para C — sem a palavra "latencia")
    wiki.salvar_pagina(
        &p,
        Some("infra"),
        "wiki/concepts/cache-borda.md",
        "---\ntitle: Cache Borda\ntype: concept\nsummary: Camada intermediária\nsources:\n  - f1.md\n  - f2.md\n---\n\n# Cache Borda\n\nRoda sobre [[Cloudflare Workers]] e ajuda [[Latência P99]].\n",
        "cria cache",
        t0 + 400,
    )
    .await?;

    // Página C (2-hop de A, só em f2, não contém a palavra "latencia")
    wiki.salvar_pagina(
        &p,
        Some("infra"),
        "wiki/entities/cloudflare-workers.md",
        "---\ntitle: Cloudflare Workers\ntype: entity\nsummary: Runtime distribuído\nsources:\n  - f2.md\n---\n\n# Cloudflare Workers\n\nExecução em borda global.\n",
        "cria workers",
        t0 + 500,
    )
    .await?;

    // Busca sem acento "latencia" encontra A via FTS5 em busca.db e expande 1-hop/2-hop até C
    let res = wiki
        .buscar(
            &p,
            Some("infra"),
            EntradaBuscarWiki {
                q: "latencia".into(),
                limite: 10,
                expandir_grafo: true,
                orcamento_tokens: 4000,
                incluir_fontes: true,
            },
            t0 + 600,
        )
        .await?;
    assert_eq!(res.modo, "hibrido_fts5_grafo");
    assert!(res.total_diretos >= 1);
    assert!(
        res.resultados
            .iter()
            .any(|h| h.caminho == "wiki/concepts/latencia.md" && h.origem_hit == "direto")
    );
    assert!(
        res.resultados
            .iter()
            .any(|h| h.caminho == "wiki/entities/cloudflare-workers.md" && h.origem_hit != "direto"),
        "expansão 2-hop deveria alcançar Cloudflare Workers: {:?}",
        res.resultados
    );
    assert!(!res.citacoes.is_empty());
    assert!(res.contexto_numerado.contains("[1]"));

    // Backlinks em Cloudflare Workers apontam para Cache Borda
    let lido_c = wiki
        .ler_arquivo(
            &p,
            Some("infra"),
            "wiki/entities/cloudflare-workers.md",
            t0 + 700,
        )
        .await?;
    assert!(
        lido_c
            .backlinks
            .iter()
            .any(|b| b.caminho == "wiki/concepts/cache-borda.md")
    );

    // Apagar f1 em cascata: remove página exclusiva (latencia.md), preserva compartilhada
    // (cache-borda.md), removendo f1.md do sources[] e limpando wikilink morto [[Latência P99]]!
    let _ = f2;
    let casc = wiki
        .apagar_fonte(&p, Some("infra"), f1.fonte.id, true, t0 + 800)
        .await?;
    assert_eq!(casc.paginas_removidas, vec!["wiki/concepts/latencia.md"]);
    assert!(
        casc.paginas_atualizadas
            .contains(&"wiki/concepts/cache-borda.md".to_owned())
    );
    assert!(casc.links_limpos >= 1);

    let lido_b = wiki
        .ler_arquivo(&p, Some("infra"), "wiki/concepts/cache-borda.md", t0 + 900)
        .await?;
    let cont_b = lido_b.conteudo.as_deref().unwrap_or("");
    assert!(!cont_b.contains("f1.md"));
    assert!(cont_b.contains("f2.md"));
    assert!(!cont_b.contains("[[Latência P99]]"));

    // FTS5 em busca.db foi atualizado na deleção e sobrevive à reconstrução completa
    let res_pos = wiki
        .buscar(
            &p,
            Some("infra"),
            EntradaBuscarWiki {
                q: "latencia".into(),
                limite: 10,
                expandir_grafo: false,
                orcamento_tokens: 2000,
                incluir_fontes: false,
            },
            t0 + 1000,
        )
        .await?;
    assert!(
        !res_pos
            .resultados
            .iter()
            .any(|h| h.caminho == "wiki/concepts/latencia.md"),
        "página apagada em cascata não pode continuar no FTS5"
    );

    let rec = reconstruir_busca(&conj.nucleo.pool, &conj.busca.pool).await?;
    assert!(rec.wiki_paginas >= 2);
    let res_rec = wiki
        .buscar(
            &p,
            Some("infra"),
            EntradaBuscarWiki {
                q: "Cloudflare".into(),
                limite: 5,
                expandir_grafo: false,
                orcamento_tokens: 2000,
                incluir_fontes: false,
            },
            t0 + 1100,
        )
        .await?;
    assert!(
        res_rec
            .resultados
            .iter()
            .any(|h| h.caminho == "wiki/entities/cloudflare-workers.md")
    );

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn revarredura_nao_apaga_pagina_salva_com_muitos_bytes_por_caractere() -> Res {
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
    let p = pessoa_padrao();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    // 250.000 caracteres cabem no limite de gravação (300.000), mas com 3 bytes cada
    // passam dos 600.000 bytes que a coleta da revarredura lia.
    let conteudo = format!("# Grande\n\n{}\n", "€".repeat(250_000));
    assert!(conteudo.len() > 600_000);
    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/grande.md",
        &conteudo,
        "página grande",
        t0 + 100,
    )
    .await?;

    let rev = wiki
        .revarrer_projeto(&p, Some("principal"), t0 + 200)
        .await?;
    assert_eq!(rev.removidas, 0, "a página continua no disco");
    let no_banco: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM wiki_paginas WHERE caminho = 'wiki/concepts/grande.md'",
    )
    .fetch_one(&conj.nucleo.pool)
    .await?;
    assert_eq!(no_banco, 1);
    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn wiki_lint_revisoes_sino_revarredura_obsidian_zip_e_resumo() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let sinos: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sinos_clone = Arc::clone(&sinos);
    let ponte = PonteWiki {
        sino: Some(Arc::new(move |titulo, corpo, _rota| {
            if let Ok(mut g) = sinos_clone.lock() {
                g.push((titulo.to_owned(), corpo.to_owned()));
            }
        })),
        ..PonteWiki::default()
    };

    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        ponte,
    )?;
    let p = pessoa_padrao();
    let t0 = 1_795_874_700_000i64;

    wiki.listar_projetos(&p, t0).await?;

    // Salva página sem frontmatter e com link quebrado
    wiki.salvar_pagina(
        &p,
        Some("principal"),
        "wiki/concepts/quebrada.md",
        "# Quebrada\n\nAponta para [[Fantasma Inexistente]].\n",
        "cria quebrada",
        t0 + 100,
    )
    .await?;

    let lint = wiki
        .rodar_lint(&p, Some("principal"), true, true, t0 + 200)
        .await?;
    assert!(lint.problemas.iter().any(|x| x.codigo == "link_quebrado"));
    assert!(lint.problemas.iter().any(|x| x.codigo == "sem_frontmatter"));
    assert!(lint.revisoes_criadas >= 1);

    // Contradição dispara sino e pode ser resolvida
    let rev = wiki
        .criar_revisao(
            &p,
            Some("principal"),
            EntradaCriarRevisao {
                tipo: "contradicao".into(),
                titulo: "Preço divergente".into(),
                detalhe: "Fonte A diz 100, Fonte B diz 120.".into(),
                acao_sugerida: "Confirmar tabela vigente".into(),
                paginas: vec!["wiki/concepts/quebrada.md".into()],
                consultas: vec![],
                origem: "teste".into(),
            },
            t0 + 300,
        )
        .await?;
    assert_eq!(sinos.lock().map_err(|_| "lock")?.len(), 1);
    wiki.resolver_revisao(
        &p,
        Some("principal"),
        rev.id,
        "resolvida",
        "Confirmado valor 120.",
        t0 + 400,
    )
    .await?;
    let abertas = wiki
        .listar_revisoes(
            &p,
            Some("principal"),
            "aberta",
            Some("contradicao"),
            20,
            t0 + 500,
        )
        .await?;
    assert!(abertas.is_empty());

    // Edição externa no disco (como Obsidian) sincronizada por revarrer_projeto
    let pasta = wiki.pasta_projeto("principal")?;
    fs::write(
        pasta.join("wiki/concepts/obsidian.md"),
        "---\ntitle: Nota Obsidian\ntype: concept\n---\n\n# Nota Obsidian\n\nEditada direto no disco.\n",
    )?;
    fs::write(
        pasta.join("raw/sources/externa.md"),
        "# Fonte Externa\n\nColocada manualmente.\n",
    )?;
    let rev_disco = wiki
        .revarrer_projeto(&p, Some("principal"), t0 + 600)
        .await?;
    assert!(rev_disco.paginas_sincronizadas >= 1);
    assert!(rev_disco.fontes_novas >= 1);

    // Exportar ZIP válido com header PK\x03\x04 contendo .obsidian/app.json e principal/purpose.md
    let zip = wiki.exportar_zip(&p, Some("principal"), t0 + 700).await?;
    assert!(zip.bytes.starts_with(&[0x50, 0x4b, 0x03, 0x04]));
    assert!(zip.arquivos >= 6);
    let zip_lossy = String::from_utf8_lossy(&zip.bytes);
    assert!(zip_lossy.contains("principal/.obsidian/app.json"));
    assert!(zip_lossy.contains("principal/purpose.md"));

    // Grafo + Resumo (com cache)
    let (_proj_grafo, grafo) = wiki
        .obter_grafo(&p, Some("principal"), false, None, None, None, 1, t0 + 800)
        .await?;
    assert!(!grafo.nos.is_empty());
    let r1 = wiki.resumo(t0 + 900).await?;
    let r2 = wiki.resumo(t0 + 1000).await?;
    assert_eq!(r1, r2);
    assert_eq!(r1.projetos, 1);
    assert!(r1.paginas >= 2);

    conj.fechar().await;
    Ok(())
}

#[tokio::test]
async fn wiki_titulos_com_barra_desambiguacao_dedup_logica_url_e_drive() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let pasta_drive = tmp.path().join("drive").join("atual");
    fs::create_dir_all(pasta_drive.join("relatorios"))?;
    fs::write(
        pasta_drive.join("relatorios/nota-drive.md"),
        "# Relatório do Drive\n\nConteúdo importado com segurança.\n",
    )?;

    let ponte = PonteWiki {
        pasta_drive_atual: Some(pasta_drive.clone()),
        buscar_url: Some(Arc::new(|url, _ms| {
            Box::pin(async move {
                Ok(UrlCapturada {
                    titulo: "Guia 24/7 — Versão A/B".into(),
                    markdown: format!(
                        "<!-- wiki-coletor: coletado_em=2026-11-28 -->\n# Guia 24/7\n\nConteúdo da URL {url}\n"
                    ),
                    mime: "text/markdown".into(),
                })
            })
        })),
        ..PonteWiki::default()
    };

    let wiki = ServicoWiki::novo(
        tmp.path(),
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        conj.busca.pool.clone(),
        None,
        ponte,
    )?;
    let p = pessoa_padrao();
    let t0 = 1_795_874_700_000i64;
    wiki.listar_projetos(&p, t0).await?;

    // 1. Título com "/" (DD/MM/YYYY e 24/7) não vira subpasta acidental e desambigua (-2.md, -3.md)
    let r1 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: None,
                titulo: Some("Auditoria SaaS (25/11/2026) — Ops 24/7".into()),
                conteudo: "Conteúdo A".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            Some(true),
            false,
            t0 + 100,
        )
        .await?;
    assert!(
        !r1.fonte.caminho.contains('/'),
        "caminho não deve ter subpasta acidental: {}",
        r1.fonte.caminho
    );
    assert!(r1.fonte.caminho.ends_with(".md"));

    let r2 = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: None,
                titulo: Some("Auditoria SaaS (25/11/2026) — Ops 24/7".into()),
                conteudo: "Conteúdo B diferente".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            Some(true),
            false,
            t0 + 200,
        )
        .await?;
    assert!(
        r2.fonte.caminho.ends_with("-2.md"),
        "esperado -2.md, obtido {}",
        r2.fonte.caminho
    );

    // 2. Deduplicação lógica ignora cabeçalho <!-- wiki-coletor: ... -->
    let r_dup = wiki
        .adicionar_fonte_texto(
            &p,
            Some("principal"),
            EntradaFonteTexto {
                caminho: Some("outra/copia-coletor.md".into()),
                titulo: Some("Cópia com coletor".into()),
                conteudo: "<!-- wiki-coletor: run=999 -->\nConteúdo A".into(),
                origem: "texto".into(),
                url_origem: String::new(),
                ingerir: Some("nao".into()),
            },
            Some(true),
            false,
            t0 + 300,
        )
        .await?;
    assert_eq!(
        r_dup.duplicata_de.as_deref(),
        Some(r1.fonte.caminho.as_str())
    );
    assert!(r_dup.aviso.is_some());

    // 3. capturar_url_fonte: mesma URL reutiliza o mesmo caminho; URL distinta com mesmo título desambigua
    let u1 = wiki
        .capturar_url_fonte(
            &p,
            Some("principal"),
            "https://exemplo.com/guia-1",
            "web",
            Some("estrutural".into()),
            t0 + 400,
        )
        .await?;
    let u1_again = wiki
        .capturar_url_fonte(
            &p,
            Some("principal"),
            "https://exemplo.com/guia-1",
            "web",
            Some("estrutural".into()),
            t0 + 500,
        )
        .await?;
    assert_eq!(u1.fonte.caminho, u1_again.fonte.caminho);
    assert!(u1_again.cache_hit);

    let u2 = wiki
        .capturar_url_fonte(
            &p,
            Some("principal"),
            "https://exemplo.com/guia-2",
            "web",
            Some("nao".into()),
            t0 + 600,
        )
        .await?;
    assert_ne!(u1.fonte.caminho, u2.fonte.caminho);
    assert!(u2.fonte.caminho.ends_with("-2.md"));

    // 4. Importar fonte do Drive
    let imp = wiki
        .importar_fonte_do_drive(
            &p,
            Some("principal"),
            "relatorios/nota-drive.md",
            "drive",
            Some("nao".into()),
            t0 + 700,
        )
        .await?;
    assert_eq!(imp.fonte.origem, "drive");
    assert!(imp.fonte.caminho.starts_with("drive/"));

    conj.fechar().await;
    Ok(())
}
