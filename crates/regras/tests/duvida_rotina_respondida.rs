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
