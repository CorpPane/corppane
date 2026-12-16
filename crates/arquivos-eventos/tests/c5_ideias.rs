#![forbid(unsafe_code)]
//! Integração SQLite sobre esquema oficial (migração 091): Ideias, Rotinas Prontas e Brainstorming.

use std::error::Error;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea,
};
use nucleo_arquivos_eventos::c5::ideias::{
    BlocoIncluido, DestinoVinculoIdeia, EsferaBrainstorming, EsferaIdeia, EstadoIdeia,
    FiltroIdeias, FrequenciaSugerida, OrigemIdeia, PedidoAtualizarIdeia, PedidoCriarIdeia,
    PedidoInstalarIdeia, PedidoProporIdeiaMcp, TipoBlocoIncluido, TipoIdeia,
    VERSAO_CATALOGO_IDEIAS,
};
use nucleo_arquivos_eventos::c5::repositorio::RepositorioC5;
use nucleo_arquivos_eventos::c5::{PapelConta, TipoAtor};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error>>;

const AGORA: i64 = 1_796_900_000;

fn ctx_pessoa(papel_conta: PapelConta, papel_area: Option<PapelArea>) -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: false,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: FetchSite::SameOrigin,
        tipo_ator: TipoAtor::Pessoa,
        papel_conta,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: if papel_conta.eh_administrador() {
            EscopoAparelho::Admin
        } else {
            EscopoAparelho::Operacao
        },
        nivel3_confirmado: false,
        papel_area,
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

async fn preparar_banco() -> Res<(TempDir, SqlitePool, SqlitePool, RepositorioC5)> {
    let dir = TempDir::new()?;
    let conj = abrir_conjunto_bancos(dir.path()).await?;
    let n = conj.nucleo.pool.clone();
    let ev = conj.eventos.pool.clone();

    // Contas: alice (admin), bob (usuario), carol (so_apps), dave (somente_leitura na área eng)
    for (pessoa, email, papel, escopo) in [
        ("alice", "alice@ex.local", "administrador", "completo"),
        ("bob", "bob@ex.local", "usuario", "completo"),
        ("carol", "carol@ex.local", "usuario", "so_apps"),
        ("dave", "dave@ex.local", "usuario", "completo"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?1, ?3, ?4, 'ativa', 'local', '$argon2id$v=19$m=65536,t=3,p=1$teste$teste', ?5, ?5)",
        )
        .bind(pessoa)
        .bind(email)
        .bind(papel)
        .bind(escopo)
        .bind(AGORA)
        .execute(&n)
        .await?;
    }

    // Áreas: trabalho (alice admin, bob operador) e eng (alice admin, dave somente_leitura)
    for (id, nome, raiz_rel) in [
        ("trabalho", "Trabalho", "trabalho"),
        ("eng", "Engenharia", "eng"),
    ] {
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, arquivada, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 0, ?4, ?4)",
        )
        .bind(id)
        .bind(nome)
        .bind(raiz_rel)
        .bind(AGORA)
        .execute(&n)
        .await?;
    }
    for (area, pessoa, papel) in [
        ("trabalho", "alice", "administrador"),
        ("trabalho", "bob", "operador"),
        ("eng", "alice", "administrador"),
        ("eng", "dave", "somente_leitura"),
    ] {
        sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
             VALUES (?1, ?2, ?3, 'alice', ?4)",
        )
        .bind(area)
        .bind(pessoa)
        .bind(papel)
        .bind(AGORA)
        .execute(&n)
        .await?;
    }

    let repo = RepositorioC5::abrir_sobre_esquema_oficial(n.clone(), ev.clone()).await?;
    Ok((dir, n, ev, repo))
}

#[tokio::test]
async fn catalogo_fabrica_carrega_40_ideias_com_contadores_e_filtros() -> Res {
    let (_dir, _n, _ev, repo) = preparar_banco().await?;
    let ctx = ctx_pessoa(PapelConta::Administrador, Some(PapelArea::Administrador));

    let resp = repo
        .listar_ideias(
            &ctx,
            "alice",
            &FiltroIdeias {
                area_id: Some("trabalho".to_owned()),
                limite: Some(100),
                ..Default::default()
            },
        )
        .await?;

    assert_eq!(resp.versao_catalogo, VERSAO_CATALOGO_IDEIAS);
    assert_eq!(resp.area.as_deref(), Some("trabalho"));
    assert_eq!(resp.categorias.len(), 10);
    assert_eq!(resp.contadores.empresa, 26);
    assert_eq!(resp.contadores.pessoal, 14);
    assert_eq!(resp.contadores.para_voce, 0);
    assert_eq!(resp.contadores.instaladas, 0);
    assert_eq!(resp.itens.len(), 40);
    assert!(resp.itens.iter().all(|i| i.id.starts_with("fab_ideia_")));
    assert!(resp.itens.iter().all(|i| !i.editavel && !i.removivel));
    assert!(
        resp.itens
            .iter()
            .all(|i| (1..=4).contains(&i.incluido.len()))
    );
    assert!(
        resp.itens
            .iter()
            .all(|i| !i.como_funciona.trim().is_empty())
    );

    // Filtro por esfera pessoal
    let so_pessoal = repo
        .listar_ideias(
            &ctx,
            "alice",
            &FiltroIdeias {
                esfera: Some(EsferaIdeia::Pessoal),
                area_id: Some("trabalho".to_owned()),
                limite: Some(100),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(so_pessoal.itens.len(), 14);
    assert!(
        so_pessoal
            .itens
            .iter()
            .all(|i| i.esfera == EsferaIdeia::Pessoal)
    );

    // Paginação estável
    let pag1 = repo
        .listar_ideias(
            &ctx,
            "alice",
            &FiltroIdeias {
                area_id: Some("trabalho".to_owned()),
                limite: Some(15),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(pag1.itens.len(), 15);
    assert!(pag1.proximo_cursor.is_some());
    let pag2 = repo
        .listar_ideias(
            &ctx,
            "alice",
            &FiltroIdeias {
                area_id: Some("trabalho".to_owned()),
                cursor: pag1.proximo_cursor.clone(),
                limite: Some(15),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(pag2.itens.len(), 15);
    assert_ne!(pag1.itens[0].id, pag2.itens[0].id);

    Ok(())
}

#[tokio::test]
async fn isolamento_pessoal_empresa_so_apps_e_fabrica_imutavel() -> Res {
    let (_dir, _n, ev, repo) = preparar_banco().await?;

    // so_apps bloqueado com 403
    let mut ctx_so_apps = ctx_pessoa(PapelConta::Usuario, None);
    ctx_so_apps.escopo_acesso = EscopoAcessoConta::SoApps;
    let err = repo
        .listar_ideias(&ctx_so_apps, "carol", &FiltroIdeias::default())
        .await
        .err()
        .ok_or("so_apps deve receber 403")?;
    assert_eq!(err.status, 403);

    // tipo_ator == servico bloqueado com 403
    let mut ctx_svc = ctx_pessoa(PapelConta::Usuario, None);
    ctx_svc.tipo_ator = TipoAtor::Servico;
    let err = repo
        .listar_ideias(&ctx_svc, "bob", &FiltroIdeias::default())
        .await
        .err()
        .ok_or("servico deve receber 403")?;
    assert_eq!(err.status, 403);

    // Bob cria ideia pessoal (sem incluir `incluido`: backend sintetiza 1 bloco)
    let ctx_bob = ctx_pessoa(PapelConta::Usuario, None);
    let corpo_secreto = "RESUMO_CONFIDENCIAL_DO_BOB_NAO_PODE_IR_NA_AUDITORIA {{tema}}";
    let criada = repo
        .criar_ideia_customizada(
            &ctx_bob,
            "bob",
            &PedidoCriarIdeia {
                esfera: EsferaIdeia::Pessoal,
                area_id: None,
                slug: None,
                categoria: "rotina-produtividade".to_owned(),
                tipo: TipoIdeia::Pedido,
                icone: Some("raio".to_owned()),
                titulo: "Organizar minhas prioridades do dia".to_owned(),
                descricao: Some("Lista direta com 3 focos.".to_owned()),
                incluido: None,
                como_funciona: None,
                corpo_prompt: corpo_secreto.to_owned(),
                variaveis: Some(vec!["tema".to_owned()]),
                frequencia_sugerida: None,
                requisitos: None,
                motivo_personalizacao: None,
                slug_paleta: Some("meu-foco".to_owned()),
            },
            AGORA,
        )
        .await?;
    assert_eq!(criada.incluido.len(), 1);
    assert_eq!(criada.origem, OrigemIdeia::Customizada);
    assert_eq!(criada.esfera, EsferaIdeia::Pessoal);

    // Admin Alice tenta ler ideia pessoal de Bob -> 404 sem oráculo!
    let ctx_alice = ctx_pessoa(PapelConta::Administrador, Some(PapelArea::Administrador));
    let err = repo
        .obter_ideia(&ctx_alice, "alice", &criada.id, Some("trabalho"))
        .await
        .err()
        .ok_or("admin não pode ver ideia pessoal de terceiro")?;
    assert_eq!(err.status, 404);
    assert_eq!(err.codigo, "ideias.nao_encontrada");

    // Fábrica é imutável (403 ideias.fabrica_imutavel)
    let fab_id = "fab_ideia_briefing-executivo-diario";
    let err = repo
        .remover_ideia(&ctx_alice, "alice", fab_id, None, AGORA)
        .await
        .err()
        .ok_or("remover fábrica deve retornar 403")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "ideias.fabrica_imutavel");

    // Etag divergente -> 409
    let err = repo
        .atualizar_ideia(
            &ctx_bob,
            "bob",
            &criada.id,
            &PedidoAtualizarIdeia {
                etag_base: "etag-errado".to_owned(),
                titulo: Some("Novo título".to_owned()),
                descricao: None,
                categoria: None,
                tipo: None,
                icone: None,
                incluido: None,
                como_funciona: None,
                corpo_prompt: None,
                variaveis: None,
                frequencia_sugerida: None,
                requisitos: None,
                slug_paleta: None,
                motivo_personalizacao: None,
            },
            AGORA + 1,
        )
        .await
        .err()
        .ok_or("etag divergente deve retornar 409")?;
    assert_eq!(err.status, 409);

    // M-73: bloqueia caractere bidi / controle
    let err = repo
        .criar_ideia_customizada(
            &ctx_bob,
            "bob",
            &PedidoCriarIdeia {
                esfera: EsferaIdeia::Pessoal,
                area_id: None,
                slug: None,
                categoria: "rotina-produtividade".to_owned(),
                tipo: TipoIdeia::Pedido,
                icone: None,
                titulo: "Título com bidi \u{202E}oculto".to_owned(),
                descricao: None,
                incluido: None,
                como_funciona: None,
                corpo_prompt: "Prompt normal".to_owned(),
                variaveis: None,
                frequencia_sugerida: None,
                requisitos: None,
                motivo_personalizacao: None,
                slug_paleta: None,
            },
            AGORA + 2,
        )
        .await
        .err()
        .ok_or("M-73 deve recusar bidi")?;
    assert_eq!(err.status, 400);
    assert_eq!(err.codigo, "ideias.titulo_invalido");

    // Somente leitura na área `eng` não pode criar ideia de empresa nela
    let ctx_dave = ctx_pessoa(PapelConta::Usuario, Some(PapelArea::SomenteLeitura));
    let err = repo
        .criar_ideia_customizada(
            &ctx_dave,
            "dave",
            &PedidoCriarIdeia {
                esfera: EsferaIdeia::Empresa,
                area_id: Some("eng".to_owned()),
                slug: None,
                categoria: "operacao-processos".to_owned(),
                tipo: TipoIdeia::Pedido,
                icone: None,
                titulo: "Checklist de deploy".to_owned(),
                descricao: None,
                incluido: None,
                como_funciona: None,
                corpo_prompt: "Listar passos".to_owned(),
                variaveis: None,
                frequencia_sugerida: None,
                requisitos: None,
                motivo_personalizacao: None,
                slug_paleta: None,
            },
            AGORA + 3,
        )
        .await
        .err()
        .ok_or("somente_leitura não pode criar ideia de empresa")?;
    assert_eq!(err.status, 403);

    // Auditoria em eventos.db nunca grava `corpo_prompt`
    let payloads: Vec<String> =
        sqlx::query_scalar("SELECT detalhes_json FROM auditoria_c5 WHERE categoria = 'catalogo'")
            .fetch_all(&ev)
            .await?;
    assert!(!payloads.is_empty());
    assert!(
        payloads.iter().all(|p| !p.contains(corpo_secreto)),
        "auditoria vazou corpo_prompt: {payloads:?}"
    );

    Ok(())
}

#[tokio::test]
async fn instalacao_reconciliacao_left_join_e_desinstalacao() -> Res {
    let (_dir, n, _ev, repo) = preparar_banco().await?;
    let ctx_bob = ctx_pessoa(PapelConta::Usuario, Some(PapelArea::Operador));

    // 1. Instalar ideia `pedido` de fábrica com `salvar_na_paleta = true` cria prompt vinculado
    let lista = repo
        .listar_ideias(
            &ctx_bob,
            "bob",
            &FiltroIdeias {
                esfera: Some(EsferaIdeia::Pessoal),
                tipo: Some(TipoIdeia::Pedido),
                limite: Some(10),
                ..Default::default()
            },
        )
        .await?;
    let fab_pedido = lista.itens[0].id.clone();

    let instalada = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &fab_pedido,
            &PedidoInstalarIdeia {
                area_id: None,
                salvar_na_paleta: true,
                destino_tipo: None,
                destino_id: None,
            },
            AGORA,
        )
        .await?;
    assert!(instalada.instalada);
    assert_eq!(instalada.estado_efetivo, EstadoIdeia::Instalada);
    assert_eq!(instalada.vinculos.len(), 1);
    assert_eq!(instalada.vinculos[0].tipo, DestinoVinculoIdeia::Prompt);
    assert!(instalada.vinculos[0].ativo);

    // 2. Ideia de tipo `agendamento` não pode ser instalada sem `destino_id` real (trava A4/S-24)
    let fab_ag_lista = repo
        .listar_ideias(
            &ctx_bob,
            "bob",
            &FiltroIdeias {
                esfera: Some(EsferaIdeia::Pessoal),
                tipo: Some(TipoIdeia::Agendamento),
                limite: Some(10),
                ..Default::default()
            },
        )
        .await?;
    let fab_ag = fab_ag_lista.itens[0].id.clone();
    let err = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &fab_ag,
            &PedidoInstalarIdeia::default(),
            AGORA + 1,
        )
        .await
        .err()
        .ok_or("agendamento sem destino_id deve ser recusado")?;
    assert_eq!(err.status, 400);

    // Cria um agendado real de bob e um de alice
    let ag_bob: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, estado, criado_em, atualizado_em) \
         VALUES ('bob@ex.local', 'Fazer revisão', ?1, 'agendado', ?2, ?2) RETURNING id",
    )
    .bind(AGORA + 3600)
    .bind(AGORA)
    .fetch_one(&n)
    .await?;

    let ag_alice: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, estado, criado_em, atualizado_em) \
         VALUES ('alice@ex.local', 'Privado Alice', ?1, 'agendado', ?2, ?2) RETURNING id",
    )
    .bind(AGORA + 3600)
    .bind(AGORA)
    .fetch_one(&n)
    .await?;

    // Anti-IDOR: Bob não pode vincular agendado de Alice
    let err = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &fab_ag,
            &PedidoInstalarIdeia {
                area_id: None,
                salvar_na_paleta: false,
                destino_tipo: Some(DestinoVinculoIdeia::Agendado),
                destino_id: Some(ag_alice.to_string()),
            },
            AGORA + 2,
        )
        .await
        .err()
        .ok_or("vincular agendado de terceiro deve falhar com 404")?;
    assert_eq!(err.status, 404);

    // Vincular agendado do próprio Bob funciona
    let inst_ag = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &fab_ag,
            &PedidoInstalarIdeia {
                area_id: None,
                salvar_na_paleta: false,
                destino_tipo: Some(DestinoVinculoIdeia::Agendado),
                destino_id: Some(ag_bob.to_string()),
            },
            AGORA + 3,
        )
        .await?;
    assert!(inst_ag.instalada);
    assert_eq!(inst_ag.vinculos.len(), 1);
    assert_eq!(inst_ag.vinculos[0].id, ag_bob.to_string());
    assert!(inst_ag.vinculos[0].ativo);

    // Reconciliação LEFT JOIN: cancelar o agendado no banco reflete imediatamente `instalada = false`
    sqlx::query("UPDATE agendados SET estado = 'cancelado' WHERE id = ?1")
        .bind(ag_bob)
        .execute(&n)
        .await?;
    let relida = repo.obter_ideia(&ctx_bob, "bob", &fab_ag, None).await?;
    assert!(!relida.instalada);
    assert_eq!(relida.estado_efetivo, EstadoIdeia::Disponivel);

    // Volta agendado para agendado, depois desinstala pela rota -> limpa vínculo na ideia mas mantém agendado vivo
    sqlx::query("UPDATE agendados SET estado = 'agendado' WHERE id = ?1")
        .bind(ag_bob)
        .execute(&n)
        .await?;
    let (desinst, removidos) = repo
        .desinstalar_ideia(&ctx_bob, "bob", &fab_ag, None, AGORA + 4)
        .await?;
    assert!(!desinst.instalada);
    assert_eq!(removidos.len(), 1);
    let ag_ainda_existe: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agendados WHERE id = ?1")
        .bind(ag_bob)
        .fetch_one(&n)
        .await?;
    assert_eq!(ag_ainda_existe, 1);

    // Dispensar e restaurar
    let disp = repo
        .dispensar_ou_restaurar_ideia(&ctx_bob, "bob", &fab_ag, None, None, true, AGORA + 5)
        .await?;
    assert_eq!(disp.estado_efetivo, EstadoIdeia::Dispensada);
    let rest = repo
        .dispensar_ou_restaurar_ideia(&ctx_bob, "bob", &fab_ag, None, None, false, AGORA + 6)
        .await?;
    assert_eq!(rest.estado_efetivo, EstadoIdeia::Disponivel);

    Ok(())
}

#[tokio::test]
async fn brainstorming_limite_por_hora_e_mcp_propor_atualizar() -> Res {
    let (_dir, n, _ev, repo) = preparar_banco().await?;
    let ctx_alice = ctx_pessoa(PapelConta::Administrador, Some(PapelArea::Administrador));

    // Cria conversa ativa da Alice na área trabalho
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('alice@ex.local', 'Brainstorming', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(AGORA * 1000)
    .fetch_one(&n)
    .await?;

    // 5 rodadas na mesma hora passam; a 6ª retorna 429
    let mut primeira_rodada = String::new();
    for i in 0..5 {
        let rod = repo
            .criar_rodada_brainstorming(
                &ctx_alice,
                "alice",
                EsferaBrainstorming::Empresa,
                Some("trabalho"),
                &format!("Foco {i}"),
                AGORA + i,
            )
            .await?;
        if i == 0 {
            primeira_rodada = rod.id.clone();
        }
    }
    let err = repo
        .criar_rodada_brainstorming(
            &ctx_alice,
            "alice",
            EsferaBrainstorming::Empresa,
            Some("trabalho"),
            "Sexta rodada",
            AGORA + 10,
        )
        .await
        .err()
        .ok_or("6ª rodada na hora deve dar 429")?;
    assert_eq!(err.status, 429);

    // Vincula conversa na primeira rodada
    repo.atualizar_sessao_rodada_brainstorming(
        &primeira_rodada,
        Some(conv_id),
        "sess_brain_1",
        "aberta",
        AGORA + 11,
    )
    .await?;

    // MCP propor cria ideia em `disponivel`, ignora duplicata na mesma chamada
    let proposta = PedidoProporIdeiaMcp {
        slug: None,
        esfera: EsferaIdeia::Empresa,
        categoria: "briefing-gestao".to_owned(),
        tipo: TipoIdeia::Rotina,
        icone: Some("grafico".to_owned()),
        titulo: "Monitorar custo diário de campanhas".to_owned(),
        descricao: "Compara gasto real contra meta e destaca desvios.".to_owned(),
        incluido: vec![
            BlocoIncluido {
                tipo: TipoBlocoIncluido::Analise,
                titulo: "Analisar".to_owned(),
                descricao: "Cruza gasto do dia com o teto configurado.".to_owned(),
                pede_aprovacao: false,
            },
            BlocoIncluido {
                tipo: TipoBlocoIncluido::TarefaRecorrente,
                titulo: "Tarefa recorrente".to_owned(),
                descricao: "Roda todo dia às 8h30 e gera alerta no painel.".to_owned(),
                pede_aprovacao: true,
            },
        ],
        como_funciona:
            "Lê os gastos diários, compara com o teto e propõe ajustes sem pausar nada sozinho."
                .to_owned(),
        corpo_prompt:
            "Analise o gasto das campanhas ativas e destaque desvios acima de {{limite_pct}}%."
                .to_owned(),
        variaveis: vec!["limite_pct".to_owned()],
        frequencia_sugerida: Some(FrequenciaSugerida {
            rotulo: "Todos os dias às 8h30".to_owned(),
            cron: "30 8 * * *".to_owned(),
            intervalo_minutos: 1440,
            fuso: Some("America/Sao_Paulo".to_owned()),
        }),
        requisitos: vec!["financeiro".to_owned()],
        motivo_personalizacao:
            "Baseado nas campanhas ativas e no teto diário registrado na memória da área."
                .to_owned(),
        slug_paleta: None,
    };

    let res = repo
        .propor_ideias_mcp(
            &ctx_alice,
            "alice",
            Some("trabalho"),
            conv_id,
            Some(&primeira_rodada),
            &[proposta.clone(), proposta],
            AGORA + 12,
        )
        .await?;
    assert_eq!(res.criadas.len(), 1);
    assert_eq!(res.duplicadas_ignoradas.len(), 1);
    assert_eq!(res.criadas[0].origem, OrigemIdeia::Brainstorming);
    assert_eq!(res.criadas[0].estado_efetivo, EstadoIdeia::Disponivel);
    assert!(!res.criadas[0].instalada);

    let ideia_id = res.criadas[0].id.clone();

    // MCP atualizar na mesma conversa funciona enquanto `disponivel`
    let atualizada = repo
        .atualizar_ideia_mcp(
            &ctx_alice,
            "alice",
            conv_id,
            &ideia_id,
            &PedidoAtualizarIdeia {
                etag_base: String::new(),
                titulo: Some("Monitorar custo diário de campanhas e ROAS".to_owned()),
                descricao: None,
                categoria: None,
                tipo: None,
                icone: None,
                incluido: None,
                como_funciona: None,
                corpo_prompt: None,
                variaveis: None,
                frequencia_sugerida: None,
                requisitos: None,
                slug_paleta: None,
                motivo_personalizacao: None,
            },
            AGORA + 13,
        )
        .await?;
    assert_eq!(
        atualizada.titulo,
        "Monitorar custo diário de campanhas e ROAS"
    );

    // MCP atualizar de outra conversa falha!
    let err = repo
        .atualizar_ideia_mcp(
            &ctx_alice,
            "alice",
            conv_id + 999,
            &ideia_id,
            &PedidoAtualizarIdeia {
                etag_base: String::new(),
                titulo: Some("Tentativa externa".to_owned()),
                descricao: None,
                categoria: None,
                tipo: None,
                icone: None,
                incluido: None,
                como_funciona: None,
                corpo_prompt: None,
                variaveis: None,
                frequencia_sugerida: None,
                requisitos: None,
                slug_paleta: None,
                motivo_personalizacao: None,
            },
            AGORA + 14,
        )
        .await
        .err()
        .ok_or("MCP atualizar de outra conversa deve falhar")?;
    assert!(err.status == 403 || err.status == 404);

    Ok(())
}

#[tokio::test]
async fn regressoes_r1_a1_a2_m1_m3_m5_b4() -> Res {
    let (_tmp, n, ev, repo) = preparar_banco().await?;
    let ctx_alice = ctx_pessoa(PapelConta::Administrador, Some(PapelArea::Administrador));
    let ctx_bob = ctx_pessoa(PapelConta::Usuario, Some(PapelArea::Operador));

    // ---- A1: apps_hospedados exige estado='no_ar', área explícita (ou todas_areas) e ACL ----
    for (slug, titulo, area_id, vis, acesso, estado, porta) in [
        (
            "app-eng-email",
            "Email Secreto Eng",
            "eng",
            "area_origem",
            "area",
            "no_ar",
            31001i64,
        ),
        (
            "app-trab-rasc",
            "CRM Rascunho",
            "trabalho",
            "area_origem",
            "area",
            "rascunho",
            31002,
        ),
        (
            "app-trab-adm",
            "Financeiro Admin",
            "trabalho",
            "area_origem",
            "somente_admins",
            "no_ar",
            31003,
        ),
        (
            "app-trab-neg",
            "Slack Negado",
            "trabalho",
            "area_origem",
            "area",
            "no_ar",
            31004,
        ),
        (
            "app-global-cal",
            "Calendario Global",
            "eng",
            "todas_areas",
            "todos_completos",
            "no_ar",
            31005,
        ),
    ] {
        sqlx::query(
            "INSERT INTO apps_hospedados \
             (slug, titulo, descricao, area_id, pasta_rel, visibilidade_areas, acesso_padrao, \
              porta_local, segredo_hmac_enc, estado, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?2, ?3, ?1, ?4, ?5, ?6, 'v2:segredo', ?7, ?8, ?8)",
        )
        .bind(slug)
        .bind(titulo)
        .bind(area_id)
        .bind(vis)
        .bind(acesso)
        .bind(porta)
        .bind(estado)
        .bind(AGORA)
        .execute(&n)
        .await?;
    }
    sqlx::query(
        "INSERT INTO pessoas_apps_acesso (pessoa, app_slug, papel_app, concedido_por, concedido_em, atualizado_em) \
         VALUES ('bob', 'app-trab-neg', 'sem_acesso', 'alice', ?1, ?1)",
    )
    .bind(AGORA)
    .execute(&n)
    .await?;

    // Bob sem área (ex.: esfera=pessoal): vê apenas global `no_ar` permitido (`calendario`), nunca eng/rascunho/admin/negado
    let req_bob_none = repo
        .avaliar_requisitos_ativos_ideias("bob", false, None)
        .await?;
    assert!(req_bob_none.contains("calendario"), "{req_bob_none:?}");
    assert!(!req_bob_none.contains("email"), "{req_bob_none:?}");
    assert!(!req_bob_none.contains("crm"), "{req_bob_none:?}");
    assert!(!req_bob_none.contains("financeiro"), "{req_bob_none:?}");
    assert!(!req_bob_none.contains("mensagens"), "{req_bob_none:?}");

    // Bob na área trabalho: ainda não vê rascunho, somente_admins nem negado explicitamente
    let req_bob_trab = repo
        .avaliar_requisitos_ativos_ideias("bob", false, Some("trabalho"))
        .await?;
    assert!(!req_bob_trab.contains("crm"), "{req_bob_trab:?}");
    assert!(!req_bob_trab.contains("financeiro"), "{req_bob_trab:?}");
    assert!(!req_bob_trab.contains("mensagens"), "{req_bob_trab:?}");
    assert!(!req_bob_trab.contains("email"), "{req_bob_trab:?}");

    // Alice (admin) na área trabalho: vê `financeiro` (`somente_admins` no_ar), mas nunca rascunho nem app da área eng
    let req_alice_trab = repo
        .avaliar_requisitos_ativos_ideias("alice", true, Some("trabalho"))
        .await?;
    assert!(req_alice_trab.contains("financeiro"), "{req_alice_trab:?}");
    assert!(!req_alice_trab.contains("crm"), "{req_alice_trab:?}");
    assert!(!req_alice_trab.contains("email"), "{req_alice_trab:?}");

    // ---- M1: PATCH diferencia campo ausente de `null` explícito ----
    let ag_criada = repo
        .criar_ideia_customizada(
            &ctx_bob,
            "bob",
            &PedidoCriarIdeia {
                esfera: EsferaIdeia::Pessoal,
                area_id: None,
                slug: Some("m1-limpar-campos".to_owned()),
                categoria: "rotina-produtividade".to_owned(),
                tipo: TipoIdeia::Agendamento,
                icone: Some("relogio".to_owned()),
                titulo: "Revisar metas da semana".to_owned(),
                descricao: Some("Checklist pessoal.".to_owned()),
                incluido: None,
                como_funciona: Some("Abre revisão toda sexta.".to_owned()),
                corpo_prompt: "Revise minhas metas.".to_owned(),
                variaveis: Some(vec![]),
                frequencia_sugerida: Some(FrequenciaSugerida {
                    rotulo: "Toda sexta às 18h".to_owned(),
                    cron: "0 18 * * 5".to_owned(),
                    intervalo_minutos: 10080,
                    fuso: Some("America/Sao_Paulo".to_owned()),
                }),
                requisitos: Some(vec![]),
                motivo_personalizacao: None,
                slug_paleta: Some("metas-m1".to_owned()),
            },
            AGORA + 10,
        )
        .await?;
    assert_eq!(ag_criada.slug_paleta.as_deref(), Some("metas-m1"));
    assert!(ag_criada.frequencia_sugerida.is_some());

    // Omitir campos mantém intacto
    let patch_manter: PedidoAtualizarIdeia = serde_json::from_str(&format!(
        r#"{{"etag_base":"{}","titulo":"Revisar metas da semana (v2)"}}"#,
        ag_criada.etag
    ))?;
    let apos_manter = repo
        .atualizar_ideia(&ctx_bob, "bob", &ag_criada.id, &patch_manter, AGORA + 11)
        .await?;
    assert_eq!(apos_manter.slug_paleta.as_deref(), Some("metas-m1"));
    assert!(apos_manter.frequencia_sugerida.is_some());

    // Passar null explícito limpa ambos os campos
    let patch_limpar: PedidoAtualizarIdeia = serde_json::from_str(&format!(
        r#"{{"etag_base":"{}","slug_paleta":null,"frequencia_sugerida":null}}"#,
        apos_manter.etag
    ))?;
    let apos_limpar = repo
        .atualizar_ideia(&ctx_bob, "bob", &ag_criada.id, &patch_limpar, AGORA + 12)
        .await?;
    assert_eq!(apos_limpar.slug_paleta, None);
    assert_eq!(apos_limpar.frequencia_sugerida, None);

    // ---- M3: Operador instala ideia `empresa` -> prompt `equipe`; destinos pessoais/sem área recusados ----
    let emp_criada = repo
        .criar_ideia_customizada(
            &ctx_bob,
            "bob",
            &PedidoCriarIdeia {
                esfera: EsferaIdeia::Empresa,
                area_id: Some("trabalho".to_owned()),
                slug: Some("m3-briefing-equipe".to_owned()),
                categoria: "briefing-gestao".to_owned(),
                tipo: TipoIdeia::Pedido,
                icone: Some("grafico".to_owned()),
                titulo: "Consolidar resumo da equipe".to_owned(),
                descricao: Some("Resumo compartilhado da área.".to_owned()),
                incluido: None,
                como_funciona: Some("Entrega resumo compartilhado.".to_owned()),
                corpo_prompt: "Gere o resumo da área.".to_owned(),
                variaveis: Some(vec![]),
                frequencia_sugerida: None,
                requisitos: Some(vec![]),
                motivo_personalizacao: None,
                slug_paleta: Some("briefing-m3".to_owned()),
            },
            AGORA + 20,
        )
        .await?;

    let emp_inst = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &emp_criada.id,
            &PedidoInstalarIdeia {
                area_id: Some("trabalho".to_owned()),
                salvar_na_paleta: true,
                destino_tipo: None,
                destino_id: None,
            },
            AGORA + 21,
        )
        .await?;
    assert!(emp_inst.instalada);
    let prm_id = emp_inst
        .vinculos
        .iter()
        .find(|v| v.tipo == DestinoVinculoIdeia::Prompt)
        .map(|v| v.id.clone())
        .ok_or("prompt_id ausente após instalar na paleta")?;
    let (prm_escopo, prm_area, prm_pessoa): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT escopo, area_id, pessoa FROM prompts_prontos WHERE id = ?1")
            .bind(&prm_id)
            .fetch_one(&n)
            .await?;
    assert_eq!(prm_escopo, "equipe");
    assert_eq!(prm_area.as_deref(), Some("trabalho"));
    assert_eq!(prm_pessoa, None);

    // Vínculos pessoais ou sem área são recusados em ideia `empresa` (inclusive para admin)
    let prm_pessoal_id = "prm_0123456789abcdef0123456789abcdef";
    sqlx::query(
        "INSERT INTO prompts_prontos \
         (id, slug, escopo, origem, area_id, pessoa, categoria, nome, resumo, corpo, \
          variaveis_json, ligado, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, 'pessoal-m3', 'pessoal', 'customizado', NULL, 'bob', 'essencial', 'Pessoal', '', 'Corpo', '[]', 1, 'e1', 'bob', ?2, ?2)",
    )
    .bind(prm_pessoal_id)
    .bind(AGORA)
    .execute(&n)
    .await?;
    let ag_sem_area: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, texto, quando, estado, area_trabalho, criado_em, atualizado_em) \
         VALUES ('bob@ex.local', 'Sem area', ?1, 'agendado', '', ?2, ?2) RETURNING id",
    )
    .bind(AGORA + 3600)
    .bind(AGORA)
    .fetch_one(&n)
    .await?;
    let rot_sem_area: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, cron, area_trabalho, criado_em, atualizado_em) \
         VALUES ('bob@ex.local', 'rot-sem-area-m3', 'Rotina sem area', '0 9 * * *', '', ?1, ?1) RETURNING id",
    )
    .bind(AGORA)
    .fetch_one(&n)
    .await?;

    for (dt, did) in [
        (DestinoVinculoIdeia::Prompt, prm_pessoal_id.to_owned()),
        (DestinoVinculoIdeia::Agendado, ag_sem_area.to_string()),
        (DestinoVinculoIdeia::RotinaSo, rot_sem_area.to_string()),
    ] {
        let err = repo
            .instalar_ideia(
                &ctx_alice,
                "alice",
                &emp_criada.id,
                &PedidoInstalarIdeia {
                    area_id: Some("trabalho".to_owned()),
                    salvar_na_paleta: false,
                    destino_tipo: Some(dt),
                    destino_id: Some(did),
                },
                AGORA + 22,
            )
            .await
            .err()
            .ok_or("vínculo sem área / pessoal em ideia empresa deveria ser recusado")?;
        assert_eq!(err.status, 404);
        assert_eq!(err.codigo, "ideias.destino_nao_encontrado");
    }

    // ---- B4: desvincular_ideia reconcilia estado, grava outbox e auditoria ----
    sqlx::query("UPDATE prompts_prontos SET ligado = 0 WHERE id = ?1")
        .bind(&prm_id)
        .execute(&n)
        .await?;
    let desv = repo
        .desvincular_ideia(
            &ctx_bob,
            "bob",
            &emp_criada.id,
            Some("trabalho"),
            Some(DestinoVinculoIdeia::Prompt),
            AGORA + 23,
        )
        .await?;
    assert!(!desv.instalada);
    assert_eq!(desv.estado_efetivo, EstadoIdeia::Disponivel);
    let outbox_desv: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox \
          WHERE nome = 'ideia.alterada' AND envelope_json LIKE '%\"acao\":\"desvincular\"%'",
    )
    .fetch_one(&n)
    .await?;
    assert!(outbox_desv >= 1);
    let aud_desv: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auditoria_c5 WHERE acao = 'ideia.desvincular' AND alvo = ?1",
    )
    .bind(&emp_criada.id)
    .fetch_one(&ev)
    .await?;
    assert_eq!(aud_desv, 1);

    // ---- A2 (outbox pessoal) + M5 (anti-oráculo em atualizar_ideia_mcp) ----
    let conv_alice: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('alice@ex.local', 'Brainstorming Pessoal', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(AGORA)
    .fetch_one(&n)
    .await?;
    let prop_pessoal = PedidoProporIdeiaMcp {
        slug: Some("a2-pessoal-puro".to_owned()),
        esfera: EsferaIdeia::Pessoal,
        categoria: "rotina-produtividade".to_owned(),
        tipo: TipoIdeia::Pedido,
        icone: Some("alvo".to_owned()),
        titulo: "Planejar meus blocos de foco amanhã".to_owned(),
        descricao: "Monta 3 blocos protegidos no calendário.".to_owned(),
        incluido: vec![BlocoIncluido {
            tipo: TipoBlocoIncluido::Tarefa,
            titulo: "Tarefa".to_owned(),
            descricao: "Sugere blocos de foco sem editar compromissos sem ok.".to_owned(),
            pede_aprovacao: true,
        }],
        como_funciona: "Propõe a divisão de blocos para você revisar.".to_owned(),
        corpo_prompt: "Sugira 3 blocos de foco para amanhã.".to_owned(),
        variaveis: vec![],
        frequencia_sugerida: None,
        requisitos: vec![],
        motivo_personalizacao: "Você pediu organização pessoal de foco.".to_owned(),
        slug_paleta: None,
    };
    let res_p = repo
        .propor_ideias_mcp(
            &ctx_alice,
            "alice",
            Some("trabalho"),
            conv_alice,
            None,
            &[prop_pessoal],
            AGORA + 30,
        )
        .await?;
    assert_eq!(res_p.criadas.len(), 1);
    let area_outbox_pessoal: String = sqlx::query_scalar(
        "SELECT area_id FROM eventos_outbox \
          WHERE nome = 'ideia.brainstorming' AND pessoa = 'alice' \
          ORDER BY seq_global DESC LIMIT 1",
    )
    .fetch_one(&n)
    .await?;
    assert_eq!(
        area_outbox_pessoal, "",
        "lote 100% pessoal não deve gravar area_id da conversa no outbox"
    );

    // M5: Alice (mesmo sendo admin!) chamando atualizar_ideia_mcp na ideia customizada pessoal do Bob recebe 404 (sem oráculo 403)
    let err_m5 = repo
        .atualizar_ideia_mcp(
            &ctx_alice,
            "alice",
            conv_alice,
            &ag_criada.id,
            &PedidoAtualizarIdeia {
                titulo: Some("Tentativa sondagem".to_owned()),
                ..Default::default()
            },
            AGORA + 31,
        )
        .await
        .err()
        .ok_or("atualizar_ideia_mcp sobre ideia pessoal de terceiro deve retornar 404")?;
    assert_eq!(err_m5.status, 404);
    assert_eq!(err_m5.codigo, "ideias.nao_encontrada");

    // ---- B4: obter_ideia lê areas.arquivada do banco mesmo com ctx.area_arquivada=false ----
    sqlx::query("UPDATE areas SET arquivada = 1 WHERE id = 'trabalho'")
        .execute(&n)
        .await?;
    let obt_arq = repo
        .obter_ideia(&ctx_bob, "bob", &emp_criada.id, None)
        .await?;
    assert!(!obt_arq.editavel);
    assert!(!obt_arq.acoes_permitidas.instalar);
    assert!(!obt_arq.acoes_permitidas.editar);

    Ok(())
}

#[tokio::test]
async fn regressoes_revisao_1784_cota_falhou_slug_paleta_mcp_e_reativar_prompt() -> Res {
    let (_tmp, n, _ev, repo) = preparar_banco().await?;
    let ctx_bob = ctx_pessoa(PapelConta::Usuario, Some(PapelArea::Operador));

    // ---- Achado #4 (cota 5/h): rodadas marcadas como `falhou` NÃO queimam cota ----
    let mut ids_rodadas = Vec::new();
    for i in 0..5 {
        let r = repo
            .criar_rodada_brainstorming(
                &ctx_bob,
                "bob",
                EsferaBrainstorming::Pessoal,
                None,
                &format!("Foco {i}"),
                AGORA + i,
            )
            .await?;
        ids_rodadas.push(r.id);
    }
    // 6ª com 5 abertas dá 429
    let err_429 = repo
        .criar_rodada_brainstorming(
            &ctx_bob,
            "bob",
            EsferaBrainstorming::Pessoal,
            None,
            "Sexta bloqueada",
            AGORA + 10,
        )
        .await
        .err()
        .ok_or("esperava 429 com 5 rodadas abertas")?;
    assert_eq!(err_429.status, 429);
    assert_eq!(err_429.codigo, "ideias.brainstorming_limite_hora");

    // Marca 1 rodada como `falhou` -> libera vaga na cota 5/h
    repo.atualizar_sessao_rodada_brainstorming(&ids_rodadas[0], None, "", "falhou", AGORA + 11)
        .await?;
    let sexta_ok = repo
        .criar_rodada_brainstorming(
            &ctx_bob,
            "bob",
            EsferaBrainstorming::Pessoal,
            None,
            "Sexta liberada",
            AGORA + 12,
        )
        .await?;
    assert_eq!(sexta_ok.estado, "aberta");

    // ---- Achado #5: `atualizar_ideia_mcp` valida e persiste `slug_paleta` (incl. limpar e M-73) ----
    let conv_bob: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES ('bob@ex.local', 'Brainstorming 1784', 'trabalho', 'ativa', 'trabalhando', ?1, ?1) RETURNING id",
    )
    .bind(AGORA)
    .fetch_one(&n)
    .await?;
    let proposta = PedidoProporIdeiaMcp {
        slug: Some("ideia-mcp-1784".to_owned()),
        esfera: EsferaIdeia::Pessoal,
        categoria: "rotina-produtividade".to_owned(),
        tipo: TipoIdeia::Pedido,
        icone: Some("alvo".to_owned()),
        titulo: "Organizar prioridades da semana".to_owned(),
        descricao: "Resumo objetivo.".to_owned(),
        incluido: vec![BlocoIncluido {
            tipo: TipoBlocoIncluido::Tarefa,
            titulo: "Tarefa".to_owned(),
            descricao: "Gera lista priorizada.".to_owned(),
            pede_aprovacao: false,
        }],
        como_funciona: "Propõe a lista sem alterar agenda.".to_owned(),
        corpo_prompt: "Organize minhas prioridades.".to_owned(),
        variaveis: vec![],
        frequencia_sugerida: None,
        requisitos: vec![],
        motivo_personalizacao: "Foco pessoal da semana.".to_owned(),
        slug_paleta: Some("prioridades-ini".to_owned()),
    };
    let res_prop = repo
        .propor_ideias_mcp(
            &ctx_bob,
            "bob",
            Some("trabalho"),
            conv_bob,
            None,
            &[proposta],
            AGORA + 20,
        )
        .await?;
    let id_mcp = res_prop.criadas[0].id.clone();
    assert_eq!(
        res_prop.criadas[0].slug_paleta.as_deref(),
        Some("prioridades-ini")
    );

    // Atualiza slug_paleta para valor válido
    let upd_ok = repo
        .atualizar_ideia_mcp(
            &ctx_bob,
            "bob",
            conv_bob,
            &id_mcp,
            &PedidoAtualizarIdeia {
                slug_paleta: Some(Some("prioridades-r2".to_owned())),
                ..Default::default()
            },
            AGORA + 21,
        )
        .await?;
    assert_eq!(upd_ok.slug_paleta.as_deref(), Some("prioridades-r2"));
    let salvo_db: Option<String> =
        sqlx::query_scalar("SELECT slug_paleta FROM ideias WHERE id = ?1")
            .bind(&id_mcp)
            .fetch_one(&n)
            .await?;
    assert_eq!(salvo_db.as_deref(), Some("prioridades-r2"));

    // Omitir slug_paleta (None) preserva o valor atual
    let upd_keep = repo
        .atualizar_ideia_mcp(
            &ctx_bob,
            "bob",
            conv_bob,
            &id_mcp,
            &PedidoAtualizarIdeia {
                titulo: Some("Organizar prioridades da semana (v2)".to_owned()),
                ..Default::default()
            },
            AGORA + 22,
        )
        .await?;
    assert_eq!(upd_keep.slug_paleta.as_deref(), Some("prioridades-r2"));

    // Rejeita slug_paleta inválido e com controle Unicode M-73
    for ruim in ["INVALIDO!", "ok\u{202E}bidi", "-comeca-hifen"] {
        let err_slug = repo
            .atualizar_ideia_mcp(
                &ctx_bob,
                "bob",
                conv_bob,
                &id_mcp,
                &PedidoAtualizarIdeia {
                    slug_paleta: Some(Some(ruim.to_owned())),
                    ..Default::default()
                },
                AGORA + 23,
            )
            .await
            .err()
            .ok_or("slug_paleta inválido deveria falhar")?;
        assert_eq!(err_slug.status, 400, "para {ruim:?}");
    }

    // Limpar com Some(None) grava NULL no banco
    let upd_null = repo
        .atualizar_ideia_mcp(
            &ctx_bob,
            "bob",
            conv_bob,
            &id_mcp,
            &PedidoAtualizarIdeia {
                slug_paleta: Some(None),
                ..Default::default()
            },
            AGORA + 24,
        )
        .await?;
    assert_eq!(upd_null.slug_paleta, None);
    let salvo_null: Option<String> =
        sqlx::query_scalar("SELECT slug_paleta FROM ideias WHERE id = ?1")
            .bind(&id_mcp)
            .fetch_one(&n)
            .await?;
    assert_eq!(salvo_null, None);

    // ---- Achado #6: reusar prompt desativado (`ligado = 0`) reativa `ligado = 1` ----
    let inst1 = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &id_mcp,
            &PedidoInstalarIdeia {
                area_id: None,
                salvar_na_paleta: true,
                destino_tipo: None,
                destino_id: None,
            },
            AGORA + 30,
        )
        .await?;
    assert!(inst1.instalada);
    let prm_id = inst1
        .vinculos
        .iter()
        .find(|v| v.tipo == DestinoVinculoIdeia::Prompt)
        .map(|v| v.id.clone())
        .ok_or("prompt_id ausente na 1ª instalação")?;

    // Desativa o prompt na paleta (`ligado = 0`) -> reconciliação marca `instalada = false`
    sqlx::query("UPDATE prompts_prontos SET ligado = 0 WHERE id = ?1")
        .bind(&prm_id)
        .execute(&n)
        .await?;
    let obt_deslig = repo.obter_ideia(&ctx_bob, "bob", &id_mcp, None).await?;
    assert!(!obt_deslig.instalada);

    // Reinstala com `salvar_na_paleta: true` -> reusa o mesmo `prm_id`, reativa `ligado = 1` e devolve `instalada = true`
    let inst2 = repo
        .instalar_ideia(
            &ctx_bob,
            "bob",
            &id_mcp,
            &PedidoInstalarIdeia {
                area_id: None,
                salvar_na_paleta: true,
                destino_tipo: None,
                destino_id: None,
            },
            AGORA + 31,
        )
        .await?;
    assert!(
        inst2.instalada,
        "reinstalar com prompt desligado deve reativar e marcar instalada=true"
    );
    assert_eq!(inst2.estado_efetivo, EstadoIdeia::Instalada);
    let prm_id2 = inst2
        .vinculos
        .iter()
        .find(|v| v.tipo == DestinoVinculoIdeia::Prompt)
        .map(|v| v.id.clone())
        .ok_or("prompt_id ausente na reinstalação")?;
    assert_eq!(prm_id2, prm_id);
    let ligado_apos: i64 = sqlx::query_scalar("SELECT ligado FROM prompts_prontos WHERE id = ?1")
        .bind(&prm_id)
        .fetch_one(&n)
        .await?;
    assert_eq!(ligado_apos, 1);

    Ok(())
}
