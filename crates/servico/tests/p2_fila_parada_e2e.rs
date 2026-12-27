//! P-2 do motor de ponta a ponta: o `servico` e o `motor` de verdade, com o agente falso.
//!
//! - a sessão cai com um pedido na fila; a cópia da sessão no servidor diz que a fila parou
//!   pela queda (`fila.parada_por: queda`); a mensagem seguinte, pela interface de consumo,
//!   reabre o agente e a fila anda na ordem, sem refazer o turno interrompido;
//! - a pessoa para a sessão; a cópia diz `parada_por: pessoa`; a mensagem seguinte fica
//!   guardada (`na_fila` com `motivo_espera: parada`) até `fila/soltar`.
//!
//! O que o serviço faz com cada resposta do nó (dúvida, lembrete, pedido da Caixa, conversa
//! entre agentes) está em `p2_fila_parada.rs`, com nó falso.

mod banco;

use banco::*;
use serde_json::{Value, json};

/// Um passo que morre quando o teste manda e um lento; o resto responde na hora.
const ROTEIRO: &str = r#"
[[passo]]
quando = "morra"
acoes = [ { tipo = "esperar_arquivo", caminho = "pode-morrer" }, { tipo = "morrer" } ]

[[passo]]
quando = "lento"
acoes = [ { tipo = "esperar", ms = 30000 } ]
"#;

/// A cópia da sessão no servidor, quando ela chegar ao que o teste espera.
async fn copia_quando(m: &Mesa, s: &str, oque: &str, f: impl Fn(&Value) -> bool) -> Value {
    let fim = std::time::Instant::now() + 20 * S;
    loop {
        let (st, det) = m
            .http("GET", &format!("/v1/sessoes/{s}"), Some("ana"), None)
            .await;
        assert_eq!(st, 200, "{det}");
        if f(&det["sessao"]) {
            return det["sessao"].clone();
        }
        assert!(
            std::time::Instant::now() < fim,
            "a cópia da sessão não chegou a: {oque}\n{det}\n--- motor ---\n{}",
            m.log()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn fila(m: &Mesa, s: &str) -> Value {
    let (st, r) = m
        .http("GET", &format!("/v1/sessoes/{s}/fila"), Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    r["resultado"]["fila"].clone()
}

fn inicio_do_item(item: &str) -> impl Fn(&Value) -> bool + '_ {
    move |e| e["nome"] == "turno.inicio" && e["dados"]["item"] == item
}

/// Caiu + mensagem: anda, na ordem, sem repetir o turno interrompido.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2e_sessao_que_caiu_volta_com_a_mensagem_seguinte() {
    let mut m = Mesa::nova("p2e-queda", "").await;
    m.roteiro(ROTEIRO);
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let t1 = m.enviar("ana", &s, "morra no meio").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let segundo = m.enviar("ana", &s, "segundo, na fila").await;
    assert_eq!(segundo["posicao"], 1, "{segundo}");
    let item2 = segundo["item"].as_str().unwrap().to_owned();
    std::fs::write(m.projeto.join("pode-morrer"), "").unwrap();
    m.esperar_evento("ana", &s, 20 * S, |e| {
        e["nome"] == "erro" && e["dados"]["codigo"] == "agente.morreu"
    })
    .await;
    m.esperar_evento("ana", &s, 20 * S, |e| {
        e["nome"] == "turno.fim" && e["turno"] == t1.as_str()
    })
    .await;

    // A cópia da sessão no servidor diz que a fila parou, e por quê.
    let c = copia_quando(&m, &s, "erro com a fila parada", |c| {
        c["estado"] == "erro" && c["fila"]["parada"] == true
    })
    .await;
    assert_eq!(c["fila"]["parada_por"], "queda", "{c}");
    assert_eq!(c["fila"]["itens"].as_array().map(Vec::len), Some(1), "{c}");
    let f = fila(&m, &s).await;
    assert_eq!(f["parada"], true, "{f}");
    assert_eq!(f["parada_por"], "queda", "{f}");
    // Sem mensagem nova, o que já estava na fila espera.
    tokio::time::sleep(2 * S).await;
    assert!(
        !m.historico("ana", &s)
            .await
            .iter()
            .any(inicio_do_item(&item2)),
        "a fila andou sozinha depois da queda"
    );

    // A mensagem seguinte reabre o agente, e a fila anda na ordem.
    let terceiro = m.enviar("ana", &s, "terceiro, depois da queda").await;
    assert_eq!(terceiro["situacao"], "na_fila", "{terceiro}");
    assert!(terceiro.get("motivo_espera").is_none(), "{terceiro}");
    let item3 = terceiro["item"].as_str().unwrap().to_owned();
    let ini2 = m
        .esperar_evento("ana", &s, 30 * S, inicio_do_item(&item2))
        .await;
    let ini3 = m
        .esperar_evento("ana", &s, 30 * S, inicio_do_item(&item3))
        .await;
    assert!(
        ini2["evento_id"].as_u64() < ini3["evento_id"].as_u64(),
        "a fila andou fora de ordem: {ini2} {ini3}"
    );
    let t3 = ini3["dados"]["turno"].as_str().unwrap().to_owned();
    let fim3 = m
        .esperar_evento("ana", &s, 20 * S, |e| {
            e["nome"] == "turno.fim" && e["turno"] == t3.as_str()
        })
        .await;
    assert_eq!(fim3["dados"]["motivo"], "fim", "{fim3}");

    // O turno interrompido não é refeito: três turnos ao todo.
    let inicios: Vec<Value> = m
        .historico("ana", &s)
        .await
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .collect();
    assert_eq!(inicios.len(), 3, "{inicios:?}");
    assert_eq!(
        inicios
            .iter()
            .filter(|e| e["dados"]["pedido"]["texto"] == "morra no meio")
            .count(),
        1,
        "o turno interrompido foi refeito"
    );
    let c = copia_quando(&m, &s, "livre com a fila andando", |c| {
        c["estado"] == "livre" && c["fila"]["parada"] == false
    })
    .await;
    assert!(c["fila"].get("parada_por").is_none(), "{c}");
    assert_eq!(c["fila"]["itens"].as_array().map(Vec::len), Some(0), "{c}");
}

/// Parar + mensagem: guardada, até a pessoa soltar a fila.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2e_sessao_que_a_pessoa_parou_guarda_a_mensagem_ate_soltar() {
    let mut m = Mesa::nova("p2e-parar", "").await;
    m.roteiro(ROTEIRO);
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let t1 = m.enviar("ana", &s, "lento primeiro").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, r) = m
        .http("POST", &format!("/v1/sessoes/{s}/parar"), Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    m.esperar_evento("ana", &s, 20 * S, |e| {
        e["nome"] == "turno.fim" && e["turno"] == t1.as_str()
    })
    .await;
    let c = copia_quando(&m, &s, "fila parada pela pessoa", |c| {
        c["fila"]["parada"] == true
    })
    .await;
    assert_eq!(c["fila"]["parada_por"], "pessoa", "{c}");

    let guardado = m.enviar("ana", &s, "depois do parar").await;
    assert_eq!(guardado["situacao"], "na_fila", "{guardado}");
    assert_eq!(guardado["motivo_espera"], "parada", "{guardado}");
    let item = guardado["item"].as_str().unwrap().to_owned();
    tokio::time::sleep(2 * S).await;
    assert!(
        !m.historico("ana", &s)
            .await
            .iter()
            .any(inicio_do_item(&item)),
        "a fila que a pessoa parou andou sozinha"
    );
    let f = fila(&m, &s).await;
    assert_eq!(f["parada"], true, "{f}");
    assert_eq!(f["parada_por"], "pessoa", "{f}");
    assert_eq!(f["itens"].as_array().map(Vec::len), Some(1), "{f}");

    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/fila/soltar"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["situacao"], "andando", "{r}");
    let ini = m
        .esperar_evento("ana", &s, 30 * S, inicio_do_item(&item))
        .await;
    let t = ini["dados"]["turno"].as_str().unwrap().to_owned();
    m.esperar_evento("ana", &s, 20 * S, |e| {
        e["nome"] == "turno.fim" && e["turno"] == t.as_str()
    })
    .await;
    let c = copia_quando(&m, &s, "fila andando", |c| c["fila"]["parada"] == false).await;
    assert!(c["fila"].get("parada_por").is_none(), "{c}");
}
