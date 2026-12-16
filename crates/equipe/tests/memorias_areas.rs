//! A-3a: área no domínio das Memórias. Membro da área A não lê, não lista, não busca e não grava
//! memória da área B; deduplicação e disputa só dentro da mesma área; conta sem área é recusada;
//! somente_leitura não grava; admin passa; memória sem área só admin vê até ser adotada.

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::drive::{ChamadorArea, adotar_dados_sem_area};
use nucleo_equipe::benchmarks::OpcoesAgentes;
use nucleo_equipe::empresa::{EntradaFuncionario, PessoaEquipe, ServicoEquipe};
use nucleo_equipe::memorias::{EntradaSalvarMemoria, FiltroBuscaMemoria, ServicoMemorias};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::recusa::Recusa;
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SENHA: &str = "$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890";
const T0: i64 = 1_796_000_000_000;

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

fn email(pessoa: &str) -> String {
    format!("{pessoa}@exemplo.invalid")
}

fn memoria(titulo: &str, conteudo: &str) -> EntradaSalvarMemoria {
    EntradaSalvarMemoria {
        tipo: "regra".to_owned(),
        titulo: titulo.to_owned(),
        conteudo: conteudo.to_owned(),
        ..EntradaSalvarMemoria::default()
    }
}

fn filtro(consulta: &str) -> FiltroBuscaMemoria {
    FiltroBuscaMemoria {
        consulta: consulta.to_owned(),
        incluir_disputas: true,
        limite: 50,
        ..FiltroBuscaMemoria::default()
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
    mem: ServicoMemorias,
    id_fin: i64,
    id_trab: i64,
}

async fn cenario() -> Res<Cenario> {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(&dir.path().join("bancos")).await?;
    semear_areas(&bancos.nucleo.pool).await?;
    let mem = ServicoMemorias::novo(bancos.nucleo.pool.clone(), bancos.busca.pool.clone(), None);
    let fin = mem
        .salvar_na_area(
            &conta("ana"),
            "fin",
            &email("ana"),
            "tela",
            &memoria(
                "Política de reembolso",
                "SEGREDOMEMFIN reembolso só com nota fiscal.",
            ),
            None,
            T0,
        )
        .await?;
    let trab = mem
        .salvar_na_area(
            &conta("bia"),
            "trabalho",
            &email("bia"),
            "tela",
            &memoria("Plano trimestral", "Revisar o plano toda segunda."),
            None,
            T0 + 10,
        )
        .await?;
    Ok(Cenario {
        _dir: dir,
        nucleo: bancos.nucleo.pool.clone(),
        mem,
        id_fin: fin.id,
        id_trab: trab.id,
    })
}

async fn area_de(n: &SqlitePool, id: i64) -> Res<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT area_id FROM memorias WHERE id = ?")
            .bind(id)
            .fetch_one(n)
            .await?,
    )
}

fn ids(v: &[nucleo_equipe::memorias::Memoria]) -> Vec<i64> {
    let mut out: Vec<i64> = v.iter().map(|m| m.id).collect();
    out.sort_unstable();
    out
}

#[tokio::test]
async fn memoria_nasce_na_area_e_involucro_usa_a_area_padrao() -> Res {
    let c = cenario().await?;
    assert_eq!(area_de(&c.nucleo, c.id_fin).await?.as_deref(), Some("fin"));
    assert_eq!(
        area_de(&c.nucleo, c.id_trab).await?.as_deref(),
        Some("trabalho")
    );
    // Invólucro antigo (PONTO DE LIGAÇÃO A-3b): vai para a área padrão.
    let r = c
        .mem
        .salvar(
            &email("adm"),
            "tela",
            &memoria("Aviso geral", "Conteúdo geral."),
            None,
            T0 + 20,
        )
        .await?;
    assert_eq!(area_de(&c.nucleo, r.id).await?.as_deref(), Some("trabalho"));
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_le_nao_lista_nem_busca_a_outra() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");
    // Lista (sem consulta) e busca FTS: só o que é de `trabalho`.
    assert_eq!(
        ids(&c.mem.buscar_na_area(&bia, None, &filtro("")).await?),
        vec![c.id_trab]
    );
    assert!(
        c.mem
            .buscar_na_area(&bia, None, &filtro("reembolso"))
            .await?
            .is_empty()
    );
    assert!(
        c.mem
            .buscar_na_area(&bia, None, &filtro("SEGREDOMEMFIN"))
            .await?
            .is_empty()
    );
    // Pedir a área dos outros explicitamente: recusa.
    assert_eq!(
        status(
            c.mem.buscar_na_area(&bia, Some("fin"), &filtro("")).await,
            "buscar em fin"
        )?,
        403
    );
    assert_eq!(
        status(c.mem.abrir_na_area(&bia, c.id_fin).await, "abrir")?,
        404
    );
    // Quem é de `fin` acha a sua.
    assert_eq!(
        ids(&c
            .mem
            .buscar_na_area(&conta("ana"), None, &filtro("reembolso"))
            .await?),
        vec![c.id_fin]
    );
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_grava_na_outra_e_dedup_fica_na_area() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");
    assert_eq!(
        status(
            c.mem
                .salvar_na_area(
                    &bia,
                    "fin",
                    &email("bia"),
                    "tela",
                    &memoria("Invasão", "x x"),
                    None,
                    T0
                )
                .await,
            "salvar em fin"
        )?,
        403
    );
    assert_eq!(
        status(
            c.mem
                .resolver_disputa_na_area(&bia, c.id_fin, "arquivar", T0)
                .await,
            "resolver disputa"
        )?,
        404
    );
    // Mesmo título na área dela: memória nova, sem tocar a de `fin` (nem atualiza, nem disputa).
    let r = c
        .mem
        .salvar_na_area(
            &bia,
            "trabalho",
            &email("bia"),
            "tela",
            &memoria("Política de reembolso", "Reembolso livre no trabalho."),
            None,
            T0 + 30,
        )
        .await?;
    assert_ne!(r.id, c.id_fin);
    assert!(!r.atualizada && r.conflita_com.is_none());
    let r2 = c
        .mem
        .salvar_na_area(
            &bia,
            "trabalho",
            &email("bia"),
            "conversa",
            &memoria("Política de reembolso", "Reembolso por agente."),
            None,
            T0 + 40,
        )
        .await?;
    assert_ne!(r2.conflita_com, Some(c.id_fin));
    let fin = c.mem.abrir_na_area(&conta("ana"), c.id_fin).await?;
    assert!(fin.conteudo.contains("SEGREDOMEMFIN"));
    assert_eq!(fin.estado, "ativa");
    Ok(())
}

#[tokio::test]
async fn conta_sem_area_e_recusada() -> Res {
    let c = cenario().await?;
    let v = conta("visitante");
    assert_eq!(
        status(c.mem.buscar_na_area(&v, None, &filtro("")).await, "listar")?,
        403
    );
    assert_eq!(
        status(
            c.mem.buscar_na_area(&v, None, &filtro("plano")).await,
            "buscar"
        )?,
        403
    );
    for id in [c.id_fin, c.id_trab] {
        assert_eq!(status(c.mem.abrir_na_area(&v, id).await, "abrir")?, 404);
    }
    assert_eq!(
        status(
            c.mem
                .salvar_na_area(
                    &v,
                    "trabalho",
                    &email("visitante"),
                    "tela",
                    &memoria("Minha", "minha nota"),
                    None,
                    T0
                )
                .await,
            "salvar"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn admin_passa_e_somente_leitura_nao_grava() -> Res {
    let c = cenario().await?;
    let adm = conta("adm");
    assert_eq!(
        ids(&c.mem.buscar_na_area(&adm, None, &filtro("")).await?),
        vec![c.id_fin, c.id_trab]
    );
    c.mem.abrir_na_area(&adm, c.id_fin).await?;
    c.mem
        .salvar_na_area(
            &adm,
            "fin",
            &email("adm"),
            "tela",
            &memoria("Fechamento", "Fecha dia 5."),
            None,
            T0 + 50,
        )
        .await?;

    let rui = conta("rui");
    assert_eq!(c.mem.abrir_na_area(&rui, c.id_fin).await?.id, c.id_fin);
    assert_eq!(
        status(
            c.mem
                .salvar_na_area(
                    &rui,
                    "fin",
                    &email("rui"),
                    "tela",
                    &memoria("Leitor", "não pode"),
                    None,
                    T0
                )
                .await,
            "salvar somente_leitura"
        )?,
        403
    );
    assert_eq!(
        status(
            c.mem
                .resolver_disputa_na_area(&rui, c.id_fin, "arquivar", T0)
                .await,
            "disputa somente_leitura"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn memoria_sem_area_so_admin_ve_ate_ser_adotada() -> Res {
    let c = cenario().await?;
    sqlx::query("UPDATE memorias SET area_id = NULL WHERE id = ?")
        .bind(c.id_trab)
        .execute(&c.nucleo)
        .await?;
    let bia = conta("bia");
    assert_eq!(
        status(c.mem.abrir_na_area(&bia, c.id_trab).await, "sem área")?,
        404
    );
    assert!(
        c.mem
            .buscar_na_area(&bia, None, &filtro(""))
            .await?
            .is_empty()
    );
    c.mem.abrir_na_area(&conta("adm"), c.id_trab).await?;
    assert_eq!(adotar_dados_sem_area(&c.nucleo).await?, 1);
    assert_eq!(
        ids(&c.mem.buscar_na_area(&bia, None, &filtro("")).await?),
        vec![c.id_trab]
    );
    Ok(())
}

/// Revisão (b): na busca FTS o recorte por área vem ANTES do `LIMIT`. Com oito memórias de
/// `fin` que casam melhor (bm25) que as três de `trabalho`, a página de `bia` (limite 2) vem cheia,
/// só com memórias de `trabalho`; antes o FTS devolvia as 4 melhores (todas de `fin`), o corte por
/// área as tirava e a página vinha vazia.
#[tokio::test]
async fn busca_fts_recorta_a_area_antes_do_limite() -> Res {
    let c = cenario().await?;
    let mut de_fin = Vec::new();
    for i in 1..=8 {
        let r = c
            .mem
            .salvar_na_area(
                &conta("ana"),
                "fin",
                &email("ana"),
                "tela",
                &memoria(
                    &format!("Remessa urgente {i}"),
                    "Remessa remessa remessa urgente.",
                ),
                None,
                T0 + 100 + i,
            )
            .await?;
        de_fin.push(r.id);
    }
    let mut de_trab = Vec::new();
    for i in 1..=3 {
        let r = c
            .mem
            .salvar_na_area(
                &conta("bia"),
                "trabalho",
                &email("bia"),
                "tela",
                &memoria(
                    &format!("Nota do galpão {i}"),
                    &format!(
                        "Uma remessa chegou ontem e foi conferida pela equipe, sem pressa nenhuma, número {i}."
                    ),
                ),
                None,
                T0 + 200 + i,
            )
            .await?;
        de_trab.push(r.id);
    }
    let pagina = |limite: usize| FiltroBuscaMemoria {
        limite,
        ..filtro("remessa")
    };

    let bia = c
        .mem
        .buscar_na_area(&conta("bia"), None, &pagina(2))
        .await?;
    assert_eq!(bia.len(), 2, "página cheia mesmo com fin melhor ranqueada");
    assert!(bia.iter().all(|m| de_trab.contains(&m.id)));
    // Sem limite apertado: as três de `trabalho`, nenhuma de `fin` (nada vaza, nem na contagem).
    assert_eq!(
        ids(&c
            .mem
            .buscar_na_area(&conta("bia"), None, &pagina(50))
            .await?),
        de_trab
    );
    // Pedindo só `trabalho` explicitamente: o mesmo recorte.
    let so_trab = c
        .mem
        .buscar_na_area(&conta("bia"), Some("trabalho"), &pagina(2))
        .await?;
    assert_eq!(so_trab.len(), 2);
    assert!(so_trab.iter().all(|m| de_trab.contains(&m.id)));
    // `ana` (fin) vê a página dela cheia, só de `fin`.
    let ana = c
        .mem
        .buscar_na_area(&conta("ana"), None, &pagina(2))
        .await?;
    assert_eq!(ana.len(), 2);
    assert!(ana.iter().all(|m| de_fin.contains(&m.id)));
    // Admin (todas as áreas) acha as onze.
    assert_eq!(
        c.mem
            .buscar_na_area(&conta("adm"), None, &pagina(50))
            .await?
            .len(),
        11
    );
    Ok(())
}

/// Revisão (b), mesma regra na deduplicação/disputa ao salvar: as 6 vizinhas FTS saem só da
/// área da memória nova. Oito regras de `fin` que casam melhor não tomam as vagas: a regra
/// verificada de `trabalho` é achada e a memória de agente entra em disputa com ela.
#[tokio::test]
async fn vizinhas_da_deduplicacao_saem_so_da_mesma_area() -> Res {
    let c = cenario().await?;
    for i in 1..=8 {
        c.mem
            .salvar_na_area(
                &conta("ana"),
                "fin",
                &email("ana"),
                "tela",
                &memoria(
                    &format!("Prazo de entrega {i}"),
                    "Prazo de entrega: prazo, entrega, prazo, entrega em dez dias.",
                ),
                None,
                T0 + 100 + i,
            )
            .await?;
    }
    let verificada = c
        .mem
        .salvar_na_area(
            &conta("bia"),
            "trabalho",
            &email("bia"),
            "tela",
            &memoria(
                "Combinado logístico",
                "O prazo vale para todo cliente novo ou antigo, sem exceção alguma na casa.",
            ),
            None,
            T0 + 200,
        )
        .await?;
    let r = c
        .mem
        .salvar_na_area(
            &conta("bia"),
            "trabalho",
            &email("bia"),
            "conversa",
            &memoria("Prazo de entrega", "Entrega em prazo de dez dias."),
            None,
            T0 + 300,
        )
        .await?;
    assert_eq!(r.estado, "em_disputa");
    assert_eq!(r.conflita_com, Some(verificada.id));
    assert_eq!(area_de(&c.nucleo, r.id).await?.as_deref(), Some("trabalho"));
    Ok(())
}

/// Lyber 1214 #18: com o índice FTS quebrado, o `salvar` recusa em vez de
/// nascer sem olhar as vizinhas (duplicata), e a busca da tela segue sem 500, pelo filtro de
/// texto, registrando a falha.
#[tokio::test]
async fn fts_quebrado_faz_o_salvar_recusar_e_a_busca_da_tela_seguir_registrando() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(&dir.path().join("bancos")).await?;
    semear_areas(&bancos.nucleo.pool).await?;
    let mem = ServicoMemorias::novo(bancos.nucleo.pool.clone(), bancos.busca.pool.clone(), None);
    let bia = conta("bia");
    let antes = mem
        .salvar_na_area(
            &bia,
            "trabalho",
            &email("bia"),
            "tela",
            &memoria("Plano trimestral", "Revisar o plano toda segunda."),
            None,
            T0,
        )
        .await?;
    assert_eq!(mem.falhas_fts_busca(), 0);

    sqlx::query("DROP TABLE memorias_fts")
        .execute(&bancos.busca.pool)
        .await?;

    let total = |p: SqlitePool| async move {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM memorias")
            .fetch_one(&p)
            .await
    };
    let n_antes = total(bancos.nucleo.pool.clone()).await?;
    let r = mem
        .salvar_na_area(
            &bia,
            "trabalho",
            &email("bia"),
            "tela",
            &memoria("Plano trimestral", "Revisar o plano toda segunda."),
            None,
            T0 + 10,
        )
        .await;
    assert_eq!(status(r, "salvar com FTS quebrado")?, 500);
    assert_eq!(
        total(bancos.nucleo.pool.clone()).await?,
        n_antes,
        "nada gravado"
    );

    let achadas = mem
        .buscar_na_area(&bia, None, &filtro("trimestral"))
        .await?;
    assert_eq!(ids(&achadas), vec![antes.id], "segue pelo filtro de texto");
    assert_eq!(mem.falhas_fts_busca(), 1, "a falha fica registrada");
    Ok(())
}

#[tokio::test]
async fn agente_de_conversa_memorias_fica_preso_a_area_dela_mesmo_com_dono_admin() -> Res {
    let c = cenario().await?;
    let adm_em_trab = ChamadorArea::Conversa {
        pessoa: "adm".to_owned(),
        papel_conta: PapelConta::Administrador,
        area_id: "trabalho".to_owned(),
    };

    assert_eq!(
        ids(&c
            .mem
            .buscar_na_area(&adm_em_trab, None, &filtro(""))
            .await?),
        vec![c.id_trab]
    );
    assert!(
        c.mem
            .buscar_na_area(&adm_em_trab, None, &filtro("SEGREDOMEMFIN"))
            .await?
            .is_empty()
    );
    assert_eq!(
        status(
            c.mem
                .buscar_na_area(&adm_em_trab, Some("fin"), &filtro(""))
                .await,
            "conversa admin buscar fin"
        )?,
        403
    );
    assert_eq!(
        status(
            c.mem.abrir_na_area(&adm_em_trab, c.id_fin).await,
            "conversa admin abrir fin"
        )?,
        404
    );
    assert_eq!(
        status(
            c.mem
                .salvar_na_area(
                    &adm_em_trab,
                    "fin",
                    &email("adm"),
                    "conversa",
                    &memoria("Invasão", "tentativa na outra área"),
                    None,
                    T0 + 60
                )
                .await,
            "conversa admin salvar fin"
        )?,
        403
    );
    assert_eq!(
        status(
            c.mem
                .resolver_disputa_na_area(&adm_em_trab, c.id_fin, "arquivar", T0 + 61)
                .await,
            "conversa admin disputa fin"
        )?,
        404
    );

    let r = c
        .mem
        .salvar_na_area(
            &adm_em_trab,
            "trabalho",
            &email("adm"),
            "conversa",
            &memoria("Nota da conversa", "Aprendido apenas na área trabalho."),
            None,
            T0 + 62,
        )
        .await?;
    assert_eq!(area_de(&c.nucleo, r.id).await?.as_deref(), Some("trabalho"));
    Ok(())
}

#[tokio::test]
async fn servico_equipe_isola_memorias_instrucoes_wiki_e_disputas_entre_areas() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(&dir.path().join("bancos")).await?;
    semear_areas(&bancos.nucleo.pool).await?;
    let svc = ServicoEquipe::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        bancos.busca.pool.clone(),
        None,
        None,
        None,
        dir.path().to_path_buf(),
    );

    let pe_adm = PessoaEquipe {
        email: email("adm"),
        nome: "Admin".to_owned(),
        via: "tela".to_owned(),
    };
    let func = svc
        .salvar_funcionario(
            &pe_adm,
            &EntradaFuncionario {
                slug: Some("analista".into()),
                nome: Some("Analista".into()),
                cargo: Some("Operações".into()),
                especialidade: Some("arquitetura".into()),
                ..EntradaFuncionario::default()
            },
            &Default::default(),
            T0,
        )
        .await?;

    // Cria projetos Wiki em `fin` e em `trabalho`.
    for (slug, area, nome) in [
        ("wiki-fin", "fin", "Cofre Financeiro"),
        ("wiki-trab", "trabalho", "Manual Operacional"),
    ] {
        sqlx::query(
            "INSERT INTO wiki_projetos (slug, area_id, nome, descricao, template, idioma, criado_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, '', 'negocios', 'pt-BR', 'adm@exemplo.invalid', ?4, ?4)",
        )
        .bind(slug)
        .bind(area)
        .bind(nome)
        .bind(T0)
        .execute(&bancos.nucleo.pool)
        .await?;
    }

    let ana = conta("ana");
    let bia = conta("bia");
    let pe_ana = PessoaEquipe {
        email: email("ana"),
        nome: "Ana".to_owned(),
        via: "tela".to_owned(),
    };
    let pe_bia = PessoaEquipe {
        email: email("bia"),
        nome: "Bia".to_owned(),
        via: "tela".to_owned(),
    };

    // Memória verificada e memória aprendida em `fin`, além de disputa em `fin`.
    let m_fin = svc
        .salvar_memoria_na_area(
            &ana,
            "fin",
            &pe_ana,
            &memoria(
                "Regra fiscal secreta",
                "SEGREDOCONTEXTOFIN: chave bancária.",
            ),
            None,
            T0 + 10,
        )
        .await?;
    let pe_ana_conv = PessoaEquipe {
        via: "conversa".to_owned(),
        ..pe_ana.clone()
    };
    let disp_fin = svc
        .salvar_memoria_na_area(
            &ana,
            "fin",
            &pe_ana_conv,
            &memoria("Regra fiscal secreta", "SEGREDODISPUTAFIN alternativa."),
            None,
            T0 + 15,
        )
        .await?;
    assert_eq!(disp_fin.estado, "em_disputa");
    assert_eq!(disp_fin.conflita_com, Some(m_fin.id));

    let m_trab = svc
        .salvar_memoria_na_area(
            &bia,
            "trabalho",
            &pe_bia,
            &memoria("Regra do trabalho", "REGRAABERTATRABALHO: usar checklist."),
            None,
            T0 + 20,
        )
        .await?;

    // Busca e abertura via ServicoEquipe respeitam área.
    assert_eq!(
        ids(&svc.buscar_memorias_na_area(&bia, None, &filtro("")).await?),
        vec![m_trab.id]
    );
    assert_eq!(
        status(
            svc.abrir_memoria_na_area(&bia, m_fin.id).await,
            "abrir m_fin"
        )?,
        404
    );

    // Instruções do funcionário em `trabalho` NÃO recebem memórias nem projetos Wiki de `fin`.
    let inst_trab = svc
        .montar_instrucoes_funcionario_com_contexto_na_area(
            &bia,
            &func,
            None,
            None,
            "SEGREDOCONTEXTOFIN",
        )
        .await?;
    assert!(inst_trab.contains("REGRAABERTATRABALHO"));
    assert!(inst_trab.contains("wiki-trab"));
    assert!(!inst_trab.contains("SEGREDOCONTEXTOFIN"));
    assert!(!inst_trab.contains("wiki-fin"));
    assert!(!inst_trab.contains("Cofre Financeiro"));

    // Resumo e estado da empresa por área não vazam disputas nem memórias de outra área.
    let resumo_bia = svc
        .resumo_empresa_na_area(&bia, &email("bia"), T0 + 30)
        .await?;
    assert_eq!(resumo_bia.n_disputas, 0);
    let resumo_ana = svc
        .resumo_empresa_na_area(&ana, &email("ana"), T0 + 30)
        .await?;
    assert_eq!(resumo_ana.n_disputas, 1);

    let est_bia = svc
        .estado_empresa_na_area(
            &bia,
            &email("bia"),
            &OpcoesAgentes::default(),
            false,
            T0 + 30,
        )
        .await?;
    assert!(est_bia.disputas.is_empty());
    assert!(est_bia.memorias.iter().all(|m| m.id == m_trab.id));

    let est_ana = svc
        .estado_empresa_na_area(
            &ana,
            &email("ana"),
            &OpcoesAgentes::default(),
            true,
            T0 + 30,
        )
        .await?;
    assert_eq!(est_ana.disputas.len(), 1);
    assert_eq!(est_ana.disputas[0].memoria.id, disp_fin.id);
    assert_eq!(
        est_ana.disputas[0].antiga.as_ref().map(|m| m.id),
        Some(m_fin.id)
    );
    Ok(())
}
