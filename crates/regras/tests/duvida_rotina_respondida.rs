//! A rotina que reaplica as dúvidas não muda o que a pessoa já respondeu: o `UPDATE` de
//! `aplicar_duvidas_de_rotina` só vale para a dúvida ainda `aberta` (ou descartada como `fora`,
//! na reabertura). Senão o executor enviaria `dados` que a pessoa não viu ao aprovar.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_regras::regras::{
    AreaDefinicao, CasoDuvidaRotina, ConfigRegras, EntradaDuvidasRotina, ServicoRegras,
};
use serde_json::{Value, json};

const BASE_T: i64 = 1_800_000_000_000;

fn caso(chave: &str, dados: Value) -> CasoDuvidaRotina {
    CasoDuvidaRotina {
        chave: chave.to_owned(),
        titulo: format!("Caso {chave}"),
        pergunta: "Enviar ao cliente?".to_owned(),
        opcoes: vec!["Enviar".to_owned(), "Descartar".to_owned()],
        contexto: "Contexto".to_owned(),
        livre: String::new(),
        dados,
    }
}

fn entrada(abertas: Vec<CasoDuvidaRotina>) -> EntradaDuvidasRotina {
    EntradaDuvidasRotina {
        origem: "rotina-dados".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        executor: true,
        abertas,
    }
}

#[tokio::test]
async fn rotina_que_reaplica_nao_muda_dados_de_duvida_ja_respondida() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-duvida-dados"),
            opcoes_conta_json: None,
        },
        None,
    );
    let ana = PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    };
    let pes = svc.tocar_pessoa(&ana, BASE_T).await.expect("tocar_pessoa");

    svc.aplicar_duvidas_de_rotina(
        &pes,
        &entrada(vec![
            caso("outra", json!({})),
            caso("alvo", json!({ "destino": "cliente-A" })),
        ]),
        BASE_T + 1_000,
    )
    .await
    .expect("primeira aplicação");
    let id_de = |chave: &'static str| {
        let nucleo = nucleo.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM duvidas WHERE origem = 'rotina-dados' AND chave = ?1",
            )
            .bind(chave)
            .fetch_one(&nucleo)
            .await
            .expect("id")
        }
    };
    let outra = id_de("outra").await;
    let alvo = id_de("alvo").await;

    // A pessoa responde a dúvida-alvo depois de a rotina ler as dúvidas e antes do UPDATE dela:
    // o gatilho dispara quando a rotina marca a "outra" como fora, já no meio da reaplicação.
    sqlx::query(&format!(
        "CREATE TRIGGER t_responde_no_meio AFTER UPDATE OF estado ON duvidas \
         WHEN NEW.id = {outra} AND NEW.estado = 'descartada' \
         BEGIN UPDATE duvidas SET estado = 'respondida', resposta = 'Enviar', \
               respondida_em = {t}, resposta_via = 'tela' WHERE id = {alvo}; END",
        t = BASE_T + 2_000
    ))
    .execute(&nucleo)
    .await
    .expect("gatilho");

    svc.aplicar_duvidas_de_rotina(
        &pes,
        &entrada(vec![caso("alvo", json!({ "destino": "cliente-B" }))]),
        BASE_T + 3_000,
    )
    .await
    .expect("segunda aplicação");

    let (estado, dados, resposta): (String, String, String) =
        sqlx::query_as("SELECT estado, dados, resposta FROM duvidas WHERE id = ?1")
            .bind(alvo)
            .fetch_one(&nucleo)
            .await
            .expect("ler alvo");
    assert_eq!(estado, "respondida");
    assert_eq!(resposta, "Enviar");
    let dados: Value = serde_json::from_str(&dados).expect("dados json");
    assert_eq!(
        dados["destino"], "cliente-A",
        "a rotina trocou os dados de uma dúvida já respondida"
    );
    let estado_outra: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(outra)
        .fetch_one(&nucleo)
        .await
        .expect("ler outra");
    assert_eq!(estado_outra, "descartada");
}

#[tokio::test]
async fn descartar_duvida_executar_respondida_bloqueia_recente_e_permite_antiga_ou_concluida() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-descartar-respondida"),
            opcoes_conta_json: None,
        },
        None,
    );
    let ana = PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    };
    let pes = svc.tocar_pessoa(&ana, BASE_T).await.expect("tocar_pessoa");
    let cid_ativa: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, aberta, criado_em, atualizado_em) \
         VALUES (?1, 'Ativa', 'trabalho', 'ativa', 'trabalhando', 1, ?2, ?2) RETURNING id",
    )
    .bind(&pes.email)
    .bind(BASE_T)
    .fetch_one(&nucleo)
    .await
    .expect("conversa ativa");
    let cid_conc: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, aberta, criado_em, atualizado_em) \
         VALUES (?1, 'Concluida', 'trabalho', 'ativa', 'concluida', 1, ?2, ?2) RETURNING id",
    )
    .bind(&pes.email)
    .bind(BASE_T)
    .fetch_one(&nucleo)
    .await
    .expect("conversa concluida");

    let inserir_duv = |cid: i64, resp_em: i64| {
        let nucleo = nucleo.clone();
        let email = pes.email.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, resposta, criado_em, respondida_em, modo) \
                 VALUES (?1, ?2, 'Pode?', '[]', 'respondida', 'Sim', ?3, ?4, 'executar') RETURNING id",
            )
            .bind(email)
            .bind(cid)
            .bind(BASE_T)
            .bind(resp_em)
            .fetch_one(&nucleo)
            .await
            .expect("duvida")
        }
    };

    let d_recente = inserir_duv(cid_ativa, BASE_T + 10_000).await;
    let d_antiga = inserir_duv(cid_ativa, BASE_T + 10_000).await;
    let d_concluida = inserir_duv(cid_conc, BASE_T + 10_000).await;

    // Recente (<= 300s) com conversa ativa ainda protege contra corrida (409).
    let err = svc
        .descartar_duvida(&ana, d_recente, BASE_T + 60_000)
        .await
        .expect_err("dúvida recente em conversa ativa deveria dar 409");
    assert_eq!(err.status, 409);

    // Antiga (> 300s) pode ser descartada normalmente.
    svc.descartar_duvida(&ana, d_antiga, BASE_T + 320_000)
        .await
        .expect("dúvida antiga deve poder ser descartada");
    let st_antiga: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(d_antiga)
        .fetch_one(&nucleo)
        .await
        .expect("estado antiga");
    assert_eq!(st_antiga, "descartada");

    // Recente mas com conversa já concluída também pode ser descartada.
    svc.descartar_duvida(&ana, d_concluida, BASE_T + 60_000)
        .await
        .expect("dúvida de conversa concluída deve poder ser descartada");
    let st_conc: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(d_concluida)
        .fetch_one(&nucleo)
        .await
        .expect("estado concluida");
    assert_eq!(st_conc, "descartada");
}

#[tokio::test]
async fn duvida_entrega_recusada_encerra_respondida_em_sessao_morta() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-duvida-recusada"),
            opcoes_conta_json: None,
        },
        None,
    );
    let ana = PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    };
    let pes = svc.tocar_pessoa(&ana, BASE_T).await.expect("tocar_pessoa");
    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, aberta, criado_em, atualizado_em) \
         VALUES (?1, 'Morta', 'trabalho', 'ativa', 'em_andamento', 1, ?2, ?2) RETURNING id",
    )
    .bind(&pes.email)
    .bind(BASE_T)
    .fetch_one(&nucleo)
    .await
    .expect("conversa");
    let duv_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, resposta, criado_em, respondida_em, mandando_em) \
         VALUES (?1, ?2, 'Confirma?', '[]', 'respondida', 'Sim', ?3, ?4, ?4) RETURNING id",
    )
    .bind(&pes.email)
    .bind(cid)
    .bind(BASE_T)
    .bind(BASE_T + 1_000)
    .fetch_one(&nucleo)
    .await
    .expect("duvida respondida");

    svc.duvida_entrega_recusada(
        &ana,
        duv_id,
        "A sessão da conversa está fechada ou em erro.",
        BASE_T + 5_000,
    )
    .await
    .expect("duvida_entrega_recusada");

    let (estado, motivo, mandando_em, resultado): (String, String, Option<i64>, String) =
        sqlx::query_as(
            "SELECT estado, motivo, mandando_em, resultado FROM duvidas WHERE id = ?1",
        )
        .bind(duv_id)
        .fetch_one(&nucleo)
        .await
        .expect("ler duvida");
    assert_eq!(estado, "descartada");
    assert_eq!(motivo, "sessao_encerrada");
    assert_eq!(mandando_em, None);
    assert!(resultado.contains("fechada ou em erro"));

    // Idempotente quando já encerrada.
    svc.duvida_entrega_recusada(&ana, duv_id, "segunda chamada", BASE_T + 6_000)
        .await
        .expect("idempotente");
}

#[tokio::test]
async fn duvida_reencaminhar_sessao_encerrada_cria_item_de_continuacao() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-duvida-reenc"),
            opcoes_conta_json: None,
        },
        None,
    );
    let servidor = PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "servidor".to_owned(),
        eh_ponte: false,
    };
    let pes = svc
        .tocar_pessoa(&servidor, BASE_T)
        .await
        .expect("tocar_pessoa");
    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, aberta, criado_em, atualizado_em) \
         VALUES (?1, '@hp-lojas · Limpeza', 'trabalho', 'ativa', 'esperando', 1, ?2, ?2) RETURNING id",
    )
    .bind(&pes.email)
    .bind(BASE_T)
    .fetch_one(&nucleo)
    .await
    .expect("conversa");
    let duv_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, resposta, resposta_via, criado_em, respondida_em, mandando_em) \
         VALUES (?1, ?2, 'Limpar as 6 junto?', '[]', 'respondida', 'Limpar as 6 junto com o grupo 3', 'tela', ?3, ?4, ?4) RETURNING id",
    )
    .bind(&pes.email)
    .bind(cid)
    .bind(BASE_T)
    .bind(BASE_T + 1_000)
    .fetch_one(&nucleo)
    .await
    .expect("duvida respondida");

    let novo_item = svc
        .duvida_reencaminhar_sessao_encerrada(
            &servidor,
            duv_id,
            "A sessão da conversa está fechada ou em erro.",
            BASE_T + 5_000,
        )
        .await
        .expect("reencaminhar")
        .expect("deve criar pedido de continuação");

    let (estado, item_id, mandando_em, resultado): (String, Option<i64>, Option<i64>, String) =
        sqlx::query_as(
            "SELECT estado, item_id, mandando_em, resultado FROM duvidas WHERE id = ?1",
        )
        .bind(duv_id)
        .fetch_one(&nucleo)
        .await
        .expect("ler duvida");
    assert_eq!(estado, "entregue");
    assert_eq!(item_id, Some(novo_item));
    assert_eq!(mandando_em, None);
    assert!(resultado.contains(&format!("#{novo_item}")));

    let (texto_item, autoridade): (String, String) =
        sqlx::query_as("SELECT texto, autoridade FROM itens WHERE id = ?1")
            .bind(novo_item)
            .fetch_one(&nucleo)
            .await
            .expect("ler item");
    assert_eq!(autoridade, "pessoa");
    assert!(texto_item.contains("Limpar as 6 junto com o grupo 3"));
    assert!(texto_item.contains(&format!("[orquestrador · dúvida #{duv_id}]")));
}

#[tokio::test]
async fn encerrar_duvidas_respondidas_vencidas_fecha_somente_acima_de_24h() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        bancos.eventos.pool.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-duvida-vencida"),
            opcoes_conta_json: None,
        },
        None,
    );
    let servidor = PessoaAgenda {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "servidor".to_owned(),
        eh_ponte: false,
    };
    let pes = svc
        .tocar_pessoa(&servidor, BASE_T)
        .await
        .expect("tocar_pessoa");
    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, aberta, criado_em, atualizado_em) \
         VALUES (?1, 'Antiga', 'trabalho', 'ativa', 'trabalhando', 1, ?2, ?2) RETURNING id",
    )
    .bind(&pes.email)
    .bind(BASE_T)
    .fetch_one(&nucleo)
    .await
    .expect("conversa");
    let agora = BASE_T + 30 * 3_600_000;
    let duv_velha: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, resposta, criado_em, respondida_em, mandando_em) \
         VALUES (?1, ?2, 'Velha?', '[]', 'respondida', 'Sim', ?3, ?4, ?4) RETURNING id",
    )
    .bind(&pes.email)
    .bind(cid)
    .bind(BASE_T)
    .bind(BASE_T + 1_000)
    .fetch_one(&nucleo)
    .await
    .expect("duvida velha");
    let duv_nova: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, estado, resposta, criado_em, respondida_em) \
         VALUES (?1, ?2, 'Nova?', '[]', 'respondida', 'Sim', ?3, ?4) RETURNING id",
    )
    .bind(&pes.email)
    .bind(cid)
    .bind(agora - 60_000)
    .bind(agora - 30_000)
    .fetch_one(&nucleo)
    .await
    .expect("duvida nova");

    let fechadas = svc
        .encerrar_duvidas_respondidas_vencidas(&servidor, agora)
        .await
        .expect("encerrar vencidas");
    assert_eq!(fechadas, vec![duv_velha]);

    let st_velha: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv_velha)
        .fetch_one(&nucleo)
        .await
        .expect("estado velha");
    let st_nova: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv_nova)
        .fetch_one(&nucleo)
        .await
        .expect("estado nova");
    assert_eq!(st_velha, "descartada");
    assert_eq!(st_nova, "respondida");
}
