//! Fatia R (resiliência da delegação): a sucessão de uma conversa (`reabrir_destino` via
//! `destino_sumiu`) leva os vínculos vivos para a sucessora e o `fluxo.coordenacao` mostra
//! mãe com erro, delegados vivos e retornos guardados.

#![allow(clippy::expect_used)]

use std::path::PathBuf;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_equipe::bastao::{
    ERRO_ESCOLHA_SERVIDOR, MAX_TENTATIVAS_RETORNO, gravar_tentativa_bastao, ler_checkpoint_bastao,
    limite_de_erro,
};
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_regras::fluxo::{
    ConversaDados, RetomadaDados, TrocaDados, calcular_coordenacao, ler_limite, voltou_limite,
};
use nucleo_regras::regras::{AreaDefinicao, ConfigRegras, ServicoRegras};
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

const BASE_T: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

fn pessoa(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    }
}

async fn criar_servico()
-> Result<(tempfile::TempDir, ConjuntoBancos, ServicoRegras), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let svc = ServicoRegras::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-fatia-r-agente"),
            opcoes_conta_json: None,
        },
        None,
    );
    Ok((tmp, bancos, svc))
}

async fn conversa(
    pool: &SqlitePool,
    email: &str,
    sessao: &str,
    mae_id: Option<i64>,
    t: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, mae_id, escopo, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'geral', 'trabalho', 'ativa', 1, 'trabalhando', ?, '', ?, ?, ?) \
         RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(format!("Conv {sessao}"))
    .bind(mae_id)
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
}

async fn troca(
    pool: &SqlitePool,
    email: &str,
    origem: i64,
    destino: i64,
    estado: &str,
    resposta: &str,
    t: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, resposta, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer parte', ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(origem)
    .bind(destino)
    .bind(estado)
    .bind(resposta)
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
}

async fn escalar(pool: &SqlitePool, sql: &str, id: i64) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await
}

/// Item 1: na sucessão, `trocas.origem_conversa_id`, `conversas.mae_id`, dúvidas, entregas,
/// agendados e retomadas abertos vão para a sucessora; o mapa vivo e o retorno guardado entram
/// no contexto dela; nenhum filho muda de estado.
#[tokio::test]
async fn fatia_r_sucessao_migra_vinculos_e_mapa_vivo_para_sucessora() -> Res {
    let (_tmp, bancos, svc) = criar_servico().await?;
    let pool = &bancos.nucleo.pool;
    let ana = pessoa("ana@exemplo.com");
    svc.tocar_pessoa(&ana, BASE_T).await?;
    let t0 = BASE_T - 30 * MIN;

    let mae = conversa(
        pool,
        &ana.email,
        "a1111111-1111-4111-8111-111111111111",
        None,
        t0,
    )
    .await?;
    let filha_viva = conversa(
        pool,
        &ana.email,
        "a2222222-2222-4222-8222-222222222222",
        Some(mae),
        t0,
    )
    .await?;
    let filha_pronta = conversa(
        pool,
        &ana.email,
        "a3333333-3333-4333-8333-333333333333",
        Some(mae),
        t0,
    )
    .await?;
    let tr_viva = troca(pool, &ana.email, mae, filha_viva, "entregue", "", t0).await?;
    let tr_pronta = troca(
        pool,
        &ana.email,
        mae,
        filha_pronta,
        "respondida",
        "RESULTADO-DA-FILHA-PRONTA",
        t0,
    )
    .await?;
    let item: i64 = sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Coordenar duas partes', 'geral', 'trabalho', 'entregue', 'existente', ?, \
         'manual', 'pessoa', ?, ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(mae)
    .bind(t0)
    .bind(t0)
    .bind(t0 + MIN)
    .fetch_one(pool)
    .await?;
    let duvida: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
         VALUES (?, ?, 'Qual caminho?', 'aberta', ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(mae)
    .bind(t0)
    .fetch_one(pool)
    .await?;
    let entrega: i64 = sqlx::query_scalar(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, sobe, \
         estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'p', 'r', 'b', '1234567', 'm', 'main', 'release', 'pronta', ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(mae)
    .bind(t0)
    .bind(t0)
    .fetch_one(pool)
    .await?;
    let agendado: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'Conferir amanhã', ?, 'agendado', ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(mae)
    .bind(BASE_T + 60 * MIN)
    .bind(t0)
    .bind(t0)
    .fetch_one(pool)
    .await?;
    let agendado_cancelado: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'Velho', ?, 'cancelado', ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(mae)
    .bind(BASE_T + 60 * MIN)
    .bind(t0)
    .bind(t0)
    .fetch_one(pool)
    .await?;

    let movidos = svc.destino_sumiu(&ana, item, true, BASE_T).await?;
    assert_eq!(movidos, vec![item]);
    let nova = escalar(pool, "SELECT conversa_id FROM itens WHERE id = ?", item)
        .await?
        .ok_or("item sem conversa")?;
    assert_ne!(nova, mae);

    // Vínculos vivos na sucessora.
    for (sql, id) in [
        (
            "SELECT origem_conversa_id FROM trocas WHERE id = ?",
            tr_viva,
        ),
        (
            "SELECT origem_conversa_id FROM trocas WHERE id = ?",
            tr_pronta,
        ),
        ("SELECT mae_id FROM conversas WHERE id = ?", filha_viva),
        ("SELECT mae_id FROM conversas WHERE id = ?", filha_pronta),
        ("SELECT conversa_id FROM duvidas WHERE id = ?", duvida),
        ("SELECT conversa_id FROM entregas WHERE id = ?", entrega),
        ("SELECT conversa_id FROM agendados WHERE id = ?", agendado),
    ] {
        assert_eq!(escalar(pool, sql, id).await?, Some(nova), "{sql} #{id}");
    }
    // Agendado cancelado fica onde estava.
    assert_eq!(
        escalar(
            pool,
            "SELECT conversa_id FROM agendados WHERE id = ?",
            agendado_cancelado
        )
        .await?,
        Some(mae)
    );
    // Filhos não mudam de estado: a troca viva segue entregue e a filha segue ativa.
    let est_viva: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr_viva)
        .fetch_one(pool)
        .await?;
    assert_eq!(est_viva, "entregue");
    let est_filha: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?")
        .bind(filha_viva)
        .fetch_one(pool)
        .await?;
    assert_eq!(est_filha, "ativa");
    // O retorno guardado foi embutido e consolidado.
    let est_pronta: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr_pronta)
        .fetch_one(pool)
        .await?;
    assert_eq!(est_pronta, "devolvida");
    let resumo: String = sqlx::query_scalar("SELECT resumo FROM conversas WHERE id = ?")
        .bind(nova)
        .fetch_one(pool)
        .await?;
    assert!(resumo.contains("RESULTADO-DA-FILHA-PRONTA"), "{resumo}");
    assert!(resumo.contains("Mapa vivo"), "{resumo}");
    assert!(resumo.contains(&format!("Troca #{tr_viva}")), "{resumo}");
    assert!(resumo.contains("Não re-delegue"), "{resumo}");

    // Rastro da sucessão nos dois lados.
    let cp_nova: String =
        sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ?")
            .bind(nova)
            .fetch_one(pool)
            .await?;
    assert_eq!(
        ler_checkpoint_bastao(&cp_nova).and_then(|c| c.recuperada_de_id),
        Some(mae)
    );
    let (cp_antiga, est_antiga, sessoes_nova): (String, String, String) = (
        sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ?")
            .bind(mae)
            .fetch_one(pool)
            .await?,
        sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?")
            .bind(mae)
            .fetch_one(pool)
            .await?,
        sqlx::query_scalar("SELECT sessoes_antes FROM conversas WHERE id = ?")
            .bind(nova)
            .fetch_one(pool)
            .await?,
    );
    assert_eq!(
        ler_checkpoint_bastao(&cp_antiga).and_then(|c| c.substituida_por_id),
        Some(nova)
    );
    assert_eq!(est_antiga, "arquivada");
    assert!(sessoes_nova.contains("a1111111-1111-4111-8111-111111111111"));

    bancos.fechar().await;
    Ok(())
}

/// Item 4: contrato `fluxo.coordenacao` (puro).
#[test]
fn fatia_r_coordenacao_mae_com_erro_delegados_e_retornos() {
    let tr = |id: i64, estado: &str| TrocaDados {
        id,
        tipo: "subchat".to_owned(),
        estado: estado.to_owned(),
        origem_conversa_id: Some(1),
        ..TrocaDados::default()
    };
    let mae_erro = ConversaDados {
        id: 1,
        estado: "ativa".to_owned(),
        limite: limite_de_erro("ECONNRESET socket hang up"),
        parou_em: Some(10),
        ..ConversaDados::default()
    };
    let trocas = [
        tr(1, "entregue"),
        tr(2, "enfileirada"),
        tr(3, "respondida"),
        tr(4, "devolvida"),
    ];

    let c = calcular_coordenacao(Some(&mae_erro), &trocas, None, None).expect("coordenação");
    assert!(c.mae_com_erro);
    assert_eq!(c.delegados_ativos, 2);
    assert_eq!(c.retornos_pendentes, 1);
    assert_eq!(c.recuperacao_estado, "tentando");
    assert!(
        c.motivo_mae
            .as_deref()
            .is_some_and(|m| m.contains("ECONNRESET"))
    );

    // Serializa no contrato combinado (camelCase).
    let v = serde_json::to_value(&c).unwrap_or_default();
    for k in [
        "maeComErro",
        "delegadosAtivos",
        "retornosPendentes",
        "motivoMae",
        "recuperadaDeId",
        "recuperacaoEstado",
    ] {
        assert!(v.get(k).is_some(), "falta {k} em {v}");
    }

    // Erro definitivo sem nada vivo: precisa da pessoa.
    let mae_morta = ConversaDados {
        limite: limite_de_erro("prompt is too long"),
        ..mae_erro.clone()
    };
    let so_devolvida = [tr(4, "devolvida")];
    let c2 =
        calcular_coordenacao(Some(&mae_morta), &so_devolvida, None, None).expect("coordenação");
    assert_eq!(c2.recuperacao_estado, "precisa_acao");

    // Retomada esgotada também pede ação.
    let esg = RetomadaDados {
        estado: "esgotada".to_owned(),
        ..RetomadaDados::default()
    };
    let c3 = calcular_coordenacao(Some(&mae_erro), &trocas, Some(&esg), None).expect("coordenação");
    assert_eq!(c3.recuperacao_estado, "precisa_acao");

    // Sucessora sã que recebeu o bastão: ok, com o id de onde veio.
    let sucessora = ConversaDados {
        id: 2,
        estado: "ativa".to_owned(),
        ..ConversaDados::default()
    };
    let c4 = calcular_coordenacao(Some(&sucessora), &trocas, None, Some(1)).expect("coordenação");
    assert!(!c4.mae_com_erro);
    assert_eq!(c4.recuperada_de_id, Some(1));
    assert_eq!(c4.recuperacao_estado, "ok");
    assert_eq!(c4.motivo_mae, None);

    // Nada a mostrar: None.
    assert!(calcular_coordenacao(Some(&sucessora), &[], None, None).is_none());
    // A pessoa falou depois da parada: o erro foi superado.
    let superada = ConversaDados {
        pessoa_em: Some(20),
        ..mae_erro
    };
    assert!(calcular_coordenacao(Some(&superada), &[], None, None).is_none());
}

/// Revisão B, item 3: o erro comum que o `TurnoFalhou` grava em `limite` é lido como
/// `tipo = "erro"` (cartão "Erro", texto do erro), nunca como limite de conta com volta.
#[test]
fn fatia_r_erro_comum_no_limite_nao_vira_limite_de_conta() {
    let gravado = limite_de_erro("ECONNRESET socket hang up");
    let lido = ler_limite(&gravado).expect("limite de erro legível pela projeção");
    assert_eq!(lido.tipo, "erro");
    assert_eq!(lido.texto, "ECONNRESET socket hang up");
    assert_eq!(lido.volta, None);
    // Só `conta` com volta futura segura como "esperando a conta voltar".
    assert!(voltou_limite(Some(&lido), 0));
    let conta = ler_limite(r#"{"tipo":"conta","texto":"limite","volta":99,"janela":null}"#)
        .expect("limite de conta");
    assert!(!voltou_limite(Some(&conta), 0));
}

/// R3 (B): retorno guardado que bateu o teto de tentativas aparece como `precisa_acao`, mesmo
/// com a mãe viva.
#[test]
fn r3_retorno_esgotado_vira_precisa_acao() {
    let mut fila = String::new();
    for i in 0..MAX_TENTATIVAS_RETORNO {
        fila = gravar_tentativa_bastao(&fila, i, "ECONNRESET");
    }
    let mae_viva = ConversaDados {
        id: 1,
        estado: "ativa".to_owned(),
        ..ConversaDados::default()
    };
    let guardado = |fila_dados: String| TrocaDados {
        id: 9,
        tipo: "subchat".to_owned(),
        estado: "respondida".to_owned(),
        origem_conversa_id: Some(1),
        fila_dados,
        ..TrocaDados::default()
    };
    let c = calcular_coordenacao(Some(&mae_viva), &[guardado(fila)], None, None)
        .expect("coordenação com retorno guardado");
    assert_eq!(c.recuperacao_estado, "precisa_acao");
    assert_eq!(c.retornos_pendentes, 1);
    let c2 = calcular_coordenacao(Some(&mae_viva), &[guardado(String::new())], None, None)
        .expect("coordenação com retorno guardado");
    assert_eq!(c2.recuperacao_estado, "ok");
    // O campo interno não vai para a tela.
    let json = serde_json::to_value(guardado("x".to_owned())).expect("json");
    assert!(json.get("fila_dados").is_none());
}

/// R-WIRE: retorno guardado que parou por falta de nó único mostra `precisa_acao` já na
/// primeira tentativa, com o motivo legível; erro comum de rede segue `ok` até o teto.
#[test]
fn rwire_sem_no_unico_vira_precisa_acao_com_escolha_o_servidor() {
    let mae_viva = ConversaDados {
        id: 1,
        estado: "ativa".to_owned(),
        ..ConversaDados::default()
    };
    let guardado = |fila_dados: String| TrocaDados {
        id: 9,
        tipo: "subchat".to_owned(),
        estado: "respondida".to_owned(),
        origem_conversa_id: Some(1),
        fila_dados,
        ..TrocaDados::default()
    };
    let fila = gravar_tentativa_bastao(
        "",
        1,
        &format!("{ERRO_ESCOLHA_SERVIDOR}: 2 servidores conectados servem a esta conversa"),
    );
    let c = calcular_coordenacao(Some(&mae_viva), &[guardado(fila)], None, None)
        .expect("coordenação com retorno guardado");
    assert_eq!(c.recuperacao_estado, "precisa_acao");
    assert_eq!(c.motivo_acao.as_deref(), Some(ERRO_ESCOLHA_SERVIDOR));
    let v = serde_json::to_value(&c).expect("json");
    assert_eq!(v["motivoAcao"], ERRO_ESCOLHA_SERVIDOR);

    let comum = gravar_tentativa_bastao("", 1, "ECONNRESET");
    let c2 = calcular_coordenacao(Some(&mae_viva), &[guardado(comum)], None, None)
        .expect("coordenação com retorno guardado");
    assert_eq!(c2.recuperacao_estado, "ok");
    assert!(c2.motivo_acao.is_none());
    assert!(
        serde_json::to_value(&c2)
            .expect("json")
            .get("motivoAcao")
            .is_none()
    );
}

#[test]
fn conversa_concluida_sem_delegados_vivos_nao_gera_card_fantasma_mesmo_com_limite_interrompido() {
    let conv_concluida = ConversaDados {
        id: 3717,
        estado: "ativa".to_owned(),
        situacao: "concluida".to_owned(),
        limite:
            r#"{"tipo":"interrompido","texto":"O turno parou no meio","volta":null,"janela":null}"#
                .to_owned(),
        ..ConversaDados::default()
    };
    assert!(
        calcular_coordenacao(Some(&conv_concluida), &[], None, None).is_none(),
        "conversa concluida sem delegados vivos nem retornos pendentes nao deve aparecer como fantasma"
    );
}
