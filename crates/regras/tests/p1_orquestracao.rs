//! Testes da Frente B (P1 orquestração principal→filhas) na crate `nucleo_regras`:
//! - `EstadoDelegado::Travada` (serializa `"travada"`), `LIMITE_COBRANCAS_TRAVADA = 4` e
//!   `calcular_estado_delegado_com_cobrancas`;
//! - Contrato JSON retrocompatível de `DelegadoSessao` (`plano_passo`, `plano_total`,
//!   `plano_titulo`, `agora_faz`, `cobrancas`, `mae_titulo`);
//! - `auto_concluir_filha_sem_pendencias` (conclui filha limpa e respeita bloqueios por
//!   dúvida aberta, entrega pendente, subfilha ativa e pergunta no texto);
//! - Achado 9: conversa raiz (sem `mae_id`) que um dia recebeu uma troca não é filha e
//!   não conclui sozinha;
//! - Achado 7: filha marcada `travada` que termina limpa conclui (o retorno dela sai).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use nucleo_regras::conclusao::{
    ConversaConclusao, JANELA_AUTO_CONCLUIR_FALAR_MS, auto_concluir_conversas_falar_ociosas,
    auto_concluir_filha_sem_pendencias, rebaixar_pendencia_no_turno_fim,
};
use nucleo_regras::fluxo::{
    ContextoEsperaPorTi, ConversaDados, DelegadoSessao, EstadoDelegado, LIMITE_COBRANCAS_TRAVADA,
    calcular_estado_delegado, calcular_estado_delegado_com_cobrancas, espera_por_ti,
};
use sqlx::SqlitePool;

async fn criar_banco_conclusao() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::query(
        "CREATE TABLE funcionarios (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE conversas ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            email TEXT NOT NULL, \
            agente TEXT NOT NULL DEFAULT 'claude', \
            titulo TEXT NOT NULL DEFAULT '', \
            area TEXT NOT NULL DEFAULT '', \
            resumo TEXT NOT NULL DEFAULT '', \
            situacao TEXT NOT NULL DEFAULT 'trabalhando', \
            situacao_em INTEGER, \
            situacao_de TEXT NOT NULL DEFAULT 'app', \
            estado TEXT NOT NULL DEFAULT 'ativa', \
            orquestrada INTEGER NOT NULL DEFAULT 1, \
            inicio TEXT NOT NULL DEFAULT '', \
            espera TEXT NOT NULL DEFAULT '', \
            escopo TEXT NOT NULL DEFAULT '', \
            pessoa_em INTEGER, \
            parou_em INTEGER, \
            visto_em INTEGER, \
            pede_subir TEXT NOT NULL DEFAULT '', \
            limite TEXT NOT NULL DEFAULT '', \
            rodando INTEGER NOT NULL DEFAULT 0, \
            funcionario_id INTEGER, \
            mae_id INTEGER, \
            resumo_em INTEGER, \
            sem_resumo_em INTEGER, \
            ultima_atividade INTEGER, \
            criado_em INTEGER NOT NULL DEFAULT 0, \
            atualizado_em INTEGER NOT NULL DEFAULT 0 \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE itens ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            email TEXT NOT NULL, \
            conversa_id INTEGER, \
            origem TEXT NOT NULL DEFAULT 'manual', \
            autoridade TEXT NOT NULL DEFAULT 'pessoa', \
            estado TEXT NOT NULL DEFAULT 'entregue', \
            criado_em INTEGER NOT NULL DEFAULT 0, \
            decidido_em INTEGER, \
            entregue_em INTEGER \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE agendados ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            email TEXT NOT NULL, \
            conversa_id INTEGER, \
            origem TEXT NOT NULL DEFAULT 'agente', \
            repetir INTEGER NOT NULL DEFAULT 0, \
            evento TEXT NOT NULL DEFAULT '', \
            estado TEXT NOT NULL DEFAULT 'agendado', \
            ultimo_em INTEGER \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE duvidas ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            email TEXT NOT NULL, \
            conversa_id INTEGER NOT NULL, \
            estado TEXT NOT NULL DEFAULT 'aberta', \
            resposta_via TEXT NOT NULL DEFAULT '', \
            respondida_em INTEGER, \
            entregue_em INTEGER \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE trocas ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            email TEXT NOT NULL, \
            tipo TEXT NOT NULL DEFAULT 'subchat', \
            origem_conversa_id INTEGER, \
            destino_conversa_id INTEGER, \
            estado TEXT NOT NULL DEFAULT 'aberta', \
            criado_em INTEGER NOT NULL DEFAULT 0, \
            atualizado_em INTEGER NOT NULL DEFAULT 0, \
            fim_em INTEGER \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE entregas ( \
            id INTEGER PRIMARY KEY AUTOINCREMENT, \
            conversa_id INTEGER NOT NULL, \
            produto TEXT NOT NULL DEFAULT 'corppane', \
            estado TEXT NOT NULL DEFAULT 'pronta', \
            fim_em INTEGER, \
            atualizado_em INTEGER NOT NULL DEFAULT 0, \
            mandada_em INTEGER \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool
}

fn conv_filha(id: i64, mae_id: Option<i64>) -> ConversaConclusao {
    ConversaConclusao {
        id,
        email: "ana@ex.com".to_owned(),
        agente: "claude".to_owned(),
        titulo: format!("Filha #{id}"),
        area: "trabalho".to_owned(),
        resumo: String::new(),
        situacao: "trabalhando".to_owned(),
        situacao_em: None,
        situacao_de: "app".to_owned(),
        estado: "ativa".to_owned(),
        orquestrada: true,
        inicio: String::new(),
        espera: String::new(),
        pessoa_em: None,
        parou_em: Some(1_000),
        visto_em: None,
        pede_subir: String::new(),
        limite: String::new(),
        rodando: 0,
        funcionario_id: None,
        mae_id,
        resumo_em: None,
        sem_resumo_em: None,
    }
}

#[test]
fn estado_delegado_travada_e_contrato_delegado_sessao_json() {
    assert_eq!(LIMITE_COBRANCAS_TRAVADA, 4);
    assert_eq!(
        serde_json::to_string(&EstadoDelegado::Travada).unwrap(),
        "\"travada\""
    );

    let agora = 10_000_000;
    let conv_parada = ConversaDados {
        id: 20,
        estado: "ativa".to_owned(),
        situacao: "trabalhando".to_owned(),
        ultima_atividade: Some(agora - 3_600_000),
        ..ConversaDados::default()
    };
    assert_eq!(
        calcular_estado_delegado_com_cobrancas(None, Some(&conv_parada), agora, false, 3),
        EstadoDelegado::Parou
    );
    assert_eq!(
        calcular_estado_delegado_com_cobrancas(None, Some(&conv_parada), agora, false, 4),
        EstadoDelegado::Travada
    );

    let conv_travada = ConversaDados {
        id: 21,
        estado: "ativa".to_owned(),
        situacao: "travada".to_owned(),
        ..ConversaDados::default()
    };
    assert_eq!(
        calcular_estado_delegado(None, Some(&conv_travada), agora, false),
        EstadoDelegado::Travada
    );

    // Contrato JSON retrocompatível: opcionais omitidos quando None, serializados com nomes exatos quando Some.
    let del_min = DelegadoSessao {
        troca_id: Some(1),
        tipo: "repasse".to_owned(),
        papel: "delegado".to_owned(),
        funcionario_id: Some(2),
        slug: Some("dev-infra".to_owned()),
        nome: "Dev Infra".to_owned(),
        estado: EstadoDelegado::Trabalhando,
        superada: false,
        parecer: String::new(),
        assunto: "Frente B".to_owned(),
        modelo: "claude-sonnet".to_owned(),
        agente: "claude".to_owned(),
        conversa_id: Some(20),
        nivel: 1,
        criado_em: 1_000,
        fim_em: None,
        atualizado_em: 2_000,
        plano_passo: None,
        plano_total: None,
        plano_titulo: None,
        agora_faz: None,
        cobrancas: None,
        mae_titulo: None,
        modo_classe: None,
        modo_herdado: None,
    };
    let v_min = serde_json::to_value(&del_min).unwrap();
    for campo in [
        "plano_passo",
        "plano_total",
        "plano_titulo",
        "agora_faz",
        "cobrancas",
        "mae_titulo",
        "modo_classe",
        "modo_herdado",
    ] {
        assert!(
            v_min.get(campo).is_none(),
            "campo opcional {campo} deve ser omitido quando None"
        );
    }

    let del_full = DelegadoSessao {
        estado: EstadoDelegado::Travada,
        plano_passo: Some(2),
        plano_total: Some(5),
        plano_titulo: Some("Rodar testes de integração".to_owned()),
        agora_faz: Some("Aguardando retorno do nó".to_owned()),
        cobrancas: Some(4),
        mae_titulo: Some("Orquestração principal".to_owned()),
        modo_classe: Some("sem_permissao".to_owned()),
        modo_herdado: Some(true),
        ..del_min
    };
    let v_full = serde_json::to_value(&del_full).unwrap();
    assert_eq!(v_full["estado"], "travada");
    assert_eq!(v_full["plano_passo"], 2);
    assert_eq!(v_full["plano_total"], 5);
    assert_eq!(v_full["plano_titulo"], "Rodar testes de integração");
    assert_eq!(v_full["agora_faz"], "Aguardando retorno do nó");
    assert_eq!(v_full["cobrancas"], 4);
    assert_eq!(v_full["mae_titulo"], "Orquestração principal");
    assert_eq!(v_full["modo_classe"], "sem_permissao");
    assert_eq!(v_full["modo_herdado"], true);

    // Retrocompatibilidade na desserialização sem os campos novos.
    let de_min: DelegadoSessao = serde_json::from_value(v_min).unwrap();
    assert_eq!(de_min.plano_passo, None);
    assert_eq!(de_min.cobrancas, None);
    assert_eq!(de_min.modo_classe, None);
    assert_eq!(de_min.modo_herdado, None);
}

#[tokio::test]
async fn auto_concluir_filha_sem_pendencias_respeita_duvidas_entregas_e_subfilhas() {
    let pool = criar_banco_conclusao().await;
    let t = 1_760_000_000_000i64;

    // Principal (#1) + 4 filhas (#2 limpa, #3 com dúvida, #4 com entrega pronta, #5 com subfilha ativa #6)
    for (id, mae_id, sit) in [
        (1i64, None, "trabalhando"),
        (2, Some(1), "trabalhando"),
        (3, Some(1), "trabalhando"),
        (4, Some(1), "trabalhando"),
        (5, Some(1), "trabalhando"),
        (6, Some(5), "trabalhando"),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, situacao, estado, orquestrada, mae_id, atualizado_em) \
             VALUES (?, 'ana@ex.com', ?, 'ativa', 1, ?, ?)",
        )
        .bind(id)
        .bind(sit)
        .bind(mae_id)
        .bind(t - 10_000)
        .execute(&pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, estado) VALUES ('ana@ex.com', 3, 'aberta')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO entregas (conversa_id, produto, estado, atualizado_em) VALUES (4, 'corppane', 'pronta', ?)",
    )
    .bind(t - 1_000)
    .execute(&pool)
    .await
    .unwrap();

    let texto_ok = "Implementação concluída com todos os testes verdes e contrato validado.";

    // Conversa principal (sem mae_id nem troca recebida) não é auto-concluída por esta regra.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(1, None), texto_ok, t)
            .await
            .unwrap()
    );
    // Filha com dúvida aberta não conclui.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(3, Some(1)), texto_ok, t)
            .await
            .unwrap()
    );
    // Filha com entrega pendente não conclui.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(4, Some(1)), texto_ok, t)
            .await
            .unwrap()
    );
    // Filha com subfilha aberta (#6) não conclui.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(5, Some(1)), texto_ok, t)
            .await
            .unwrap()
    );

    // Filha limpa (#2) auto-conclui sem prender a principal.
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(2, Some(1)), texto_ok, t)
            .await
            .unwrap()
    );
    let sit_2: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 2")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_2, "concluida");

    // Quando a subfilha #6 conclui, a filha #5 também pode auto-concluir.
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(6, Some(5)), texto_ok, t + 1_000)
            .await
            .unwrap()
    );
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(5, Some(1)), texto_ok, t + 2_000)
            .await
            .unwrap()
    );
    let sit_5: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 5")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_5, "concluida");
}

/// , achado 9: `eh_filha` era `mae_id.is_some || tem_ult_troca_dest`. Uma conversa RAIZ
/// da pessoa que um dia recebeu uma consulta de colega concluía sozinha no fim de um turno de
/// rotina ou de colega com resposta curta, e as trocas abertas destinadas a ela eram
/// respondidas com esse texto. Filha é só quem tem `mae_id`.
#[tokio::test]
async fn conversa_raiz_que_recebeu_troca_nao_e_filha_e_nao_conclui_sozinha() {
    let pool = criar_banco_conclusao().await;
    let t = 1_760_000_000_000i64;
    for (id, mae_id) in [(1i64, None), (7, None), (8, Some(1)), (9, None)] {
        sqlx::query(
            "INSERT INTO conversas (id, email, situacao, estado, orquestrada, mae_id, atualizado_em) \
             VALUES (?, 'ana@ex.com', 'trabalhando', 'ativa', 1, ?, ?)",
        )
        .bind(id)
        .bind(mae_id)
        .bind(t - 10_000)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A raiz #7 já recebeu uma consulta (fechada) e tem outra entregue agora, as duas da #9; a
    // filha #8 recebeu o repasse da mãe #1.
    for (tipo, origem, destino, estado, quando) in [
        ("consulta", 9i64, 7i64, "devolvida", t - 86_400_000),
        ("consulta", 9, 7, "entregue", t - 60_000),
        ("repasse", 1, 8, "entregue", t - 60_000),
    ] {
        sqlx::query(
            "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_conversa_id, estado, \
             criado_em, atualizado_em) VALUES ('ana@ex.com', ?, ?, ?, ?, ?, ?)",
        )
        .bind(tipo)
        .bind(origem)
        .bind(destino)
        .bind(estado)
        .bind(quando)
        .bind(quando)
        .execute(&pool)
        .await
        .unwrap();
    }

    let texto = "ok, anotado.";
    // Raiz com troca recebida: não é filha, não conclui.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(7, None), texto, t)
            .await
            .unwrap(),
        "conversa raiz não pode auto-concluir só por ter recebido uma troca"
    );
    let sit_7: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 7")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_7, "trabalhando");

    // A mesma situação com `mae_id` (filha de verdade) conclui: o que decide é a mãe.
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(8, Some(1)), texto, t)
            .await
            .unwrap()
    );
    let sit_8: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 8")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_8, "concluida");
}

/// , achado 7: `travada` (4 cobranças da principal sem avanço) não prende o retorno. A
/// filha marcada `travada` que termina o turno limpa conclui (e devolve); com subfilha aberta
/// segue sem concluir, como qualquer outra.
#[tokio::test]
async fn filha_travada_que_termina_limpa_conclui_e_com_subfilha_aberta_nao() {
    let pool = criar_banco_conclusao().await;
    let t = 1_760_000_000_000i64;
    for (id, mae_id, sit) in [
        (1i64, None, "trabalhando"),
        (2, Some(1), "travada"),
        (3, Some(1), "travada"),
        (4, Some(3), "trabalhando"),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, situacao, estado, orquestrada, mae_id, atualizado_em) \
             VALUES (?, 'ana@ex.com', ?, 'ativa', 1, ?, ?)",
        )
        .bind(id)
        .bind(sit)
        .bind(mae_id)
        .bind(t - 10_000)
        .execute(&pool)
        .await
        .unwrap();
    }
    let travada = |id: i64| ConversaConclusao {
        situacao: "travada".to_owned(),
        ..conv_filha(id, Some(1))
    };
    let texto = "Terminei a auditoria: relatório final pronto e conferido.";

    // Com subfilha aberta (#4), a travada #3 não conclui.
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &travada(3), texto, t)
            .await
            .unwrap()
    );
    let sit_3: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 3")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_3, "travada");

    // Sem pendência nenhuma, a travada #2 conclui: o retorno dela pode sair.
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &travada(2), texto, t)
            .await
            .unwrap(),
        "filha travada que terminou limpa tem de concluir para devolver"
    );
    let sit_2: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 2")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sit_2, "concluida");
}

/// Frente B (P0): filha que termina o turno esperando ok humano (texto de aprovação,
/// `pede_subir`, entrega `pronta` ou dúvida aberta) vira `esperando` (`situacao_de = 'app'`),
/// sem falso positivo para `espera_eh_colega` nem para relatório limpo; e `espera_por_ti`
/// abre exceção estreita para filha em `esperando` (humano), `travada` ou `pede_subir`,
/// sem ruído por `extrair_pedido` genérico.
#[tokio::test]
async fn filha_esperando_ok_no_turno_fim_e_espera_por_ti_sem_ruido() {
    let pool = criar_banco_conclusao().await;
    sqlx::query(
        "CREATE TABLE registro ( \
            email TEXT NOT NULL, via TEXT NOT NULL, acao TEXT NOT NULL, \
            alvo TEXT NOT NULL, detalhe TEXT NOT NULL, em INTEGER NOT NULL \
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO funcionarios (slug) VALUES ('revisor'), ('dev-infra')")
        .execute(&pool)
        .await
        .unwrap();

    let t = 1_760_000_000_000i64;
    for (id, mae_id) in [
        (1i64, None),
        (10, Some(1)),
        (11, Some(1)),
        (12, Some(1)),
        (13, Some(1)),
        (14, Some(1)),
        (15, Some(1)),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, situacao, estado, orquestrada, mae_id, atualizado_em) \
             VALUES (?, 'ana@ex.com', 'trabalhando', 'ativa', 1, ?, ?)",
        )
        .bind(id)
        .bind(mae_id)
        .bind(t - 5_000)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 1) Filha #10: texto explícito aguardando ok humano pra subir -> vira `esperando`.
    let c10 = conv_filha(10, Some(1));
    assert!(
        rebaixar_pendencia_no_turno_fim(
            &pool,
            &pool,
            &c10,
            "Branch pronto e testado. Aguardando teu ok para subir em produção.",
            t,
        )
        .await
        .unwrap()
    );
    let (s10, de10, esp10): (String, String, String) =
        sqlx::query_as("SELECT situacao, situacao_de, espera FROM conversas WHERE id = 10")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(s10, "esperando");
    assert_eq!(de10, "app");
    assert!(!esp10.is_empty());

    // 2) Filha #11: `pede_subir` preenchido -> vira `esperando`.
    let mut c11 = conv_filha(11, Some(1));
    c11.pede_subir = r#"{"texto":"Pronto para subir branch feat/x","ramos":["feat/x"]}"#.to_owned();
    assert!(
        rebaixar_pendencia_no_turno_fim(&pool, &pool, &c11, "Concluí as alterações locais.", t)
            .await
            .unwrap()
    );
    let (s11, esp11): (String, String) =
        sqlx::query_as("SELECT situacao, espera FROM conversas WHERE id = 11")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(s11, "esperando");
    assert!(esp11.contains("Pronto para subir"));

    // 3) Filha #12: entrega `pronta` -> vira `esperando`.
    sqlx::query(
        "INSERT INTO entregas (conversa_id, produto, estado, atualizado_em) VALUES (12, 'corppane', 'pronta', ?)",
    )
    .bind(t - 500)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        rebaixar_pendencia_no_turno_fim(
            &pool,
            &pool,
            &conv_filha(12, Some(1)),
            "Entrega declarada.",
            t
        )
        .await
        .unwrap()
    );
    let (s12, esp12): (String, String) =
        sqlx::query_as("SELECT situacao, espera FROM conversas WHERE id = 12")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(s12, "esperando");
    assert!(esp12.contains("corppane"));

    // 4) Filha #13: dúvida aberta -> vira `esperando` (mesmo sem coluna `pergunta` no schema).
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, estado) VALUES ('ana@ex.com', 13, 'aberta')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        rebaixar_pendencia_no_turno_fim(
            &pool,
            &pool,
            &conv_filha(13, Some(1)),
            "Abri uma dúvida.",
            t
        )
        .await
        .unwrap()
    );
    let s13: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 13")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(s13, "esperando");

    // 5) Negativo: filha #14 esperando colega (`@revisor`) -> NÃO vira `esperando` por humano.
    assert!(
        !rebaixar_pendencia_no_turno_fim(
            &pool,
            &pool,
            &conv_filha(14, Some(1)),
            "Aguardando aprovação de @revisor para subir o branch.",
            t,
        )
        .await
        .unwrap()
    );
    let s14: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 14")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(s14, "trabalhando");

    // 6) Negativo: filha #15 terminou limpa -> NÃO vira `esperando`.
    assert!(
        !rebaixar_pendencia_no_turno_fim(
            &pool,
            &pool,
            &conv_filha(15, Some(1)),
            "Terminei o relatório para a principal com todos os testes verdes.",
            t,
        )
        .await
        .unwrap()
    );

    // ── `espera_por_ti` com `eh_interna = true` ──
    let slugs = HashSet::from(["revisor".to_owned(), "dev-infra".to_owned()]);
    let mk_ctx = |esperando_colega: bool, subiu: bool| ContextoEsperaPorTi {
        email_pessoa: "ana@ex.com",
        agora: t,
        eh_release: false,
        eh_interna: true,
        subiu,
        esperando_colega,
        agendada: false,
        slugs_funcionarios: &slugs,
    };
    let base_filha = || ConversaDados {
        id: 10,
        email: "ana@ex.com".to_owned(),
        estado: "ativa".to_owned(),
        orquestrada: true,
        mae_id: Some(1),
        situacao: "trabalhando".to_owned(),
        situacao_em: Some(t - 1_000),
        parou_em: Some(t - 120_000),
        ..ConversaDados::default()
    };

    // Filha em `esperando` por humano com situacao_em >= visto -> sobe para "Precisam de ti".
    let mut f_esp = base_filha();
    f_esp.situacao = "esperando".to_owned();
    f_esp.espera = "Falta teu ok para subir em produção".to_owned();
    assert!(espera_por_ti(&f_esp, &mk_ctx(false, false)));

    // Já vista depois de situacao_em -> não sobe.
    f_esp.visto_em = Some(t);
    assert!(!espera_por_ti(&f_esp, &mk_ctx(false, false)));

    // Filha esperando colega (`@revisor` ou `esperando_colega`) -> NÃO sobe.
    let mut f_col = base_filha();
    f_col.situacao = "esperando".to_owned();
    f_col.espera = "Aguardando retorno de @revisor".to_owned();
    assert!(!espera_por_ti(&f_col, &mk_ctx(false, false)));
    f_col.espera = "Aguardando aprovação".to_owned();
    assert!(!espera_por_ti(&f_col, &mk_ctx(true, false)));

    // Filha `travada` -> sobe para "Precisam de ti".
    let mut f_trav = base_filha();
    f_trav.situacao = "travada".to_owned();
    assert!(espera_por_ti(&f_trav, &mk_ctx(false, false)));
    assert!(!espera_por_ti(&f_trav, &mk_ctx(false, true)));

    // Filha com `pede_subir` -> sobe para "Precisam de ti".
    let mut f_subir = base_filha();
    f_subir.pede_subir = r#"{"texto":"Pode subir?"}"#.to_owned();
    assert!(espera_por_ti(&f_subir, &mk_ctx(false, false)));

    // Trava anti-ruído: filha em `trabalhando` com pergunta/relatório genérico à mãe -> NÃO sobe!
    let mut f_ruido = base_filha();
    f_ruido.pede = "Quer que eu ajuste mais algum detalhe?".to_owned();
    f_ruido.ultima_resposta = "Terminei o relatório. Preciso de ti para revisar algo?".to_owned();
    assert!(!espera_por_ti(&f_ruido, &mk_ctx(false, false)));

    // Filha concluída -> NÃO sobe.
    let mut f_ok = base_filha();
    f_ok.situacao = "concluida".to_owned();
    assert!(!espera_por_ti(&f_ok, &mk_ctx(false, false)));
}

#[tokio::test]
async fn auto_concluir_orq_falar_devolvida_no_turno_e_apos_24h_solta_escopo() {
    let pool = criar_banco_conclusao().await;
    let t = 1_760_000_000_000i64;

    // #20: aberta via orq_falar (sem mae_id, sem mensagem humana), troca devolvida -> conclui no turno e solta escopo.
    // #21: aberta via orq_falar com troca devolvida, MAS com mensagem humana (pessoa_em) -> NÃO conclui.
    // #22: aberta via orq_falar com troca devolvida, parada há >24h -> conclui em auto_concluir_conversas_falar_ociosas.
    // #23: aberta via orq_falar com troca devolvida, mas atividade há <24h -> NÃO conclui na varredura periódica.
    // #24: aberta via orq_falar >24h com dúvida aberta -> NÃO conclui na varredura periódica.
    for (id, pessoa_em, ult_ativ) in [
        (20i64, None, t - 60_000),
        (21, Some(t - 120_000), t - 60_000),
        (22, None, t - JANELA_AUTO_CONCLUIR_FALAR_MS - 60_000),
        (23, None, t - JANELA_AUTO_CONCLUIR_FALAR_MS + 60_000),
        (24, None, t - JANELA_AUTO_CONCLUIR_FALAR_MS - 60_000),
    ] {
        sqlx::query(
            "INSERT INTO conversas \
             (id, email, situacao, estado, orquestrada, mae_id, pessoa_em, escopo, \
              ultima_atividade, criado_em, atualizado_em) \
             VALUES (?, 'ana@ex.com', 'trabalhando', 'ativa', 1, NULL, ?, \
                     '{\"arquivos\":[\"crates/x.rs\"]}', ?, ?, ?)",
        )
        .bind(id)
        .bind(pessoa_em)
        .bind(ult_ativ)
        .bind(ult_ativ)
        .bind(ult_ativ)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_conversa_id, estado, \
             criado_em, atualizado_em) VALUES ('ana@ex.com', 'repasse', 1, ?, 'devolvida', ?, ?)",
        )
        .bind(id)
        .bind(ult_ativ)
        .bind(ult_ativ)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, estado) VALUES ('ana@ex.com', 24, 'aberta')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let texto_ok = "Repasse finalizado e resposta devolvida ao colega.";
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(20, None), texto_ok, t)
            .await
            .unwrap()
    );
    let (sit_20, esc_20): (String, String) =
        sqlx::query_as("SELECT situacao, escopo FROM conversas WHERE id = 20")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sit_20, "concluida");
    assert_eq!(esc_20, "");

    let mut c21 = conv_filha(21, None);
    c21.pessoa_em = Some(t - 120_000);
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &c21, texto_ok, t)
            .await
            .unwrap()
    );

    // Varredura periódica >24h: conclui somente #22 (não #21 com pessoa, não #23 recente, não #24 com dúvida).
    let ociosas = auto_concluir_conversas_falar_ociosas(&pool, t)
        .await
        .unwrap();
    assert_eq!(ociosas, vec![22]);
    let (sit_22, esc_22): (String, String) =
        sqlx::query_as("SELECT situacao, escopo FROM conversas WHERE id = 22")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sit_22, "concluida");
    assert_eq!(esc_22, "");
}

#[tokio::test]
async fn filha_com_mensagem_entregue_pendente_nao_auto_conclui() {
    let pool = criar_banco_conclusao().await;
    let t = 1_780_000_000_000_i64;
    for (id, mae_id) in [(30, None), (31, Some(30)), (32, Some(30))] {
        sqlx::query(
            "INSERT INTO conversas (id, email, mae_id, situacao, situacao_de, estado, escopo, \
             ultima_atividade, criado_em, atualizado_em) \
             VALUES (?, 'ana@ex.com', ?, 'trabalhando', 'app', 'ativa', 'arquivos:x.rs', ?, ?, ?)",
        )
        .bind(id)
        .bind(mae_id)
        .bind(t - 60_000)
        .bind(t - 60_000)
        .bind(t - 60_000)
        .execute(&pool)
        .await
        .unwrap();
    }
    // #31 tem `orq_mandar` (`tipo = 'mensagem'`) ainda `entregue` -> não pode auto-concluir.
    sqlx::query(
        "INSERT INTO trocas (email, tipo, estado, origem_conversa_id, destino_conversa_id, criado_em) \
         VALUES ('ana@ex.com', 'mensagem', 'entregue', 30, 31, ?)",
    )
    .bind(t - 30_000)
    .execute(&pool)
    .await
    .unwrap();
    // #32 tem `subchat` `entregue` -> pode auto-concluir (retorno sai em `entregar_retorno_apos_auto_conclusao`).
    sqlx::query(
        "INSERT INTO trocas (email, tipo, estado, origem_conversa_id, destino_conversa_id, criado_em) \
         VALUES ('ana@ex.com', 'subchat', 'entregue', 30, 32, ?)",
    )
    .bind(t - 30_000)
    .execute(&pool)
    .await
    .unwrap();

    let texto_ok = "Resposta final do turno.";
    assert!(
        !auto_concluir_filha_sem_pendencias(&pool, &conv_filha(31, Some(30)), texto_ok, t)
            .await
            .unwrap(),
        "filha com mensagem `entregue` não deve auto-concluir"
    );
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(32, Some(30)), texto_ok, t)
            .await
            .unwrap(),
        "filha com subchat `entregue` continua auto-concluindo"
    );

    // Após a mensagem ser respondida, #31 já pode auto-concluir.
    sqlx::query(
        "UPDATE trocas SET estado = 'respondida' WHERE destino_conversa_id = 31 AND tipo = 'mensagem'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        auto_concluir_filha_sem_pendencias(&pool, &conv_filha(31, Some(30)), texto_ok, t)
            .await
            .unwrap()
    );
}
