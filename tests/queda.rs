//! Testes de queda da gravação em lote (oitava entrega; M-15, M-17, M-30,
//! M-31, M-32). O motor é derrubado com `SIGKILL`, sem aviso, e volta.
//!
//! Limite: `SIGKILL` derruba o processo, mas não o sistema; o que o motor
//! escreveu sem `fsync` continua no cache do sistema. Estes testes conferem
//! a numeração e a idempotência através da queda do processo; a parte da
//! queda de energia fica com a garantia do redb (`Durability::Immediate`).

mod banco;

use std::time::{Duration, Instant};

use banco::*;
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

/// Manda um comando sem esperar a resposta e devolve o `id`.
fn mandar_cru(a: &Ambiente, nome: &str, chave: &str, dados: &Value, id: &str) {
    let msg =
        json!({"v": 1, "tipo": "comando", "id": id, "nome": nome, "chave": chave, "dados": dados});
    let tx = a.srv.estado().saida.clone().expect("conectado");
    tx.send(msg.to_string()).unwrap();
}

async fn esperar_recebido(a: &Ambiente, id: &str) {
    let fim = Instant::now() + 20 * S;
    while !a.srv.estado().recebidos.iter().any(|r| r == id) {
        assert!(Instant::now() < fim, "sem recebido para {id}\n{}", a.log());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn esperar_resposta(a: &Ambiente, id: &str) -> Value {
    let fim = Instant::now() + 20 * S;
    loop {
        if let Some(r) = a.srv.estado().respostas.get(id).cloned() {
            return r;
        }
        assert!(Instant::now() < fim, "sem resposta para {id}\n{}", a.log());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn sem_campos_de_envio(r: &Value) -> Value {
    json!({"ok": r["ok"], "resultado": r["resultado"], "erro": r["erro"]})
}

/// Item 3 da oitava entrega, primeira parte: derrubar o motor depois do
/// `recebido` e, no reinício, repetir o comando com a mesma chave. Volta o
/// mesmo resultado, e o efeito não se repete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queda_depois_do_recebido_repete_o_resultado() {
    let mut a = Ambiente::novo("queda-recebido").await;
    a.subir().await;

    // (1) Queda logo depois do `recebido` de um `sessao.abrir`, que demora
    // (sobe o agente): em geral cai antes da resposta.
    let k_abrir = a.chave();
    let d_abrir = json!({"agente": "falso", "perfil": "teste", "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}});
    mandar_cru(&a, "sessao.abrir", &k_abrir, &d_abrir, "queda-abrir-1");
    esperar_recebido(&a, "queda-abrir-1").await;
    a.matar_motor().await;
    let antes = a.srv.estado().respostas.get("queda-abrir-1").cloned();
    eprintln!(
        "queda: sessao.abrir com resposta antes da queda: {}",
        antes.is_some()
    );
    a.subir().await;
    let r2 = a
        .srv
        .comando("sessao.abrir", Some(&k_abrir), d_abrir.clone())
        .await;
    assert_eq!(
        r2["repetida"], true,
        "repetição depois da queda não veio do registro: {r2}"
    );
    if let Some(r1) = &antes {
        assert_eq!(
            sem_campos_de_envio(r1),
            sem_campos_de_envio(&r2),
            "resultado mudou na repetição"
        );
    }
    let l1 = a.ler("sessao.listar", json!({})).await;
    let n1 = l1["resultado"]["sessoes"].as_array().unwrap().len();
    let novas1 = a.agente_recebeu("session/new").len();
    // Repetir de novo dá o mesmo, e não abre outra sessão.
    let r3 = a
        .srv
        .comando("sessao.abrir", Some(&k_abrir), d_abrir.clone())
        .await;
    assert_eq!(sem_campos_de_envio(&r2), sem_campos_de_envio(&r3));
    assert_eq!(r3["repetida"], true);
    tokio::time::sleep(S).await;
    let l2 = a.ler("sessao.listar", json!({})).await;
    assert_eq!(
        l2["resultado"]["sessoes"].as_array().unwrap().len(),
        n1,
        "a repetição abriu outra sessão"
    );
    assert!(n1 <= 1, "uma abertura virou {n1} sessões");
    assert_eq!(
        a.agente_recebeu("session/new").len(),
        novas1,
        "a repetição criou outra sessão no agente"
    );
    assert!(novas1 <= 1);

    // (2) Queda logo depois do `recebido` e da resposta de um
    // `sessao.enviar`: a resposta só sai com o resultado durável.
    let s = a.abrir(json!({})).await;
    let k = a.chave();
    let d = json!({"sessao": s, "texto": "uma vez só, mesmo com queda", "origem": "pessoa"});
    mandar_cru(&a, "sessao.enviar", &k, &d, "queda-enviar-1");
    esperar_recebido(&a, "queda-enviar-1").await;
    let r1 = esperar_resposta(&a, "queda-enviar-1").await;
    a.matar_motor().await;
    assert_eq!(r1["ok"], true, "{r1}");
    a.subir().await;
    let r2 = a.srv.comando("sessao.enviar", Some(&k), d.clone()).await;
    assert_eq!(r2["repetida"], true, "{r2}");
    assert_eq!(
        r2["resultado"], r1["resultado"],
        "resultado mudou depois da queda"
    );
    tokio::time::sleep(S).await;
    let prompts = a
        .agente_recebeu("session/prompt")
        .into_iter()
        .filter(|p| p.to_string().contains("mesmo com queda"))
        .count();
    assert_eq!(
        prompts, 1,
        "o mesmo comando chegou {prompts} vezes ao agente"
    );
    a.sequencia_sem_buraco();
}

/// Item 3 da oitava entrega, segunda parte: derrubar o motor com o lote
/// aberto (no meio de uma rajada de pedaços), duas vezes, e conferir que o
/// servidor não vê número repetido nem pulado, e que tudo o que saiu antes
/// da queda está no disco depois dela, igual.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queda_com_lote_aberto_sem_repetir_nem_pular() {
    let mut a = Ambiente::novo("queda-lote").await;
    a.roteiro("modo_inicial = \"yolo\"\n[[passo]]\nquando = \"rajada\"\nacoes = [ { tipo = \"texto\", pedacos = 5000, intervalo_ms = 1 } ]\n");
    a.subir().await;
    let mut sessoes = Vec::new();
    for rodada in 0..2 {
        let s = a.abrir(json!({})).await;
        a.enviar(&s, &format!("rajada {rodada}")).await;
        let base = a.eventos().len();
        a.esperar(30 * S, "pedaços da rajada", || {
            a.eventos().len() >= base + 400
        })
        .await;
        a.matar_motor().await;
        let antes = a.eventos();
        let ultimo_antes = antes
            .last()
            .map(|e| e["seq"].as_u64().unwrap())
            .unwrap_or(0);
        a.subir().await;
        // Volta com a sessão interrompida (evento de estado novo).
        a.evento(10 * S, "sessão interrompida", |e| {
            e["sessao"] == s.as_str()
                && e["nome"] == "erro"
                && e["seq"].as_u64().unwrap() > ultimo_antes
        })
        .await;
        let depois = a.eventos();
        assert!(depois.len() > antes.len());
        eprintln!(
            "queda {rodada}: {} eventos antes da queda, último seq {ultimo_antes}; primeiro depois {}",
            antes.len(),
            depois[antes.len()]["seq"]
        );
        sessoes.push(s);
    }
    // Sem repetido e sem buraco em toda a sequência que o servidor viu.
    a.sequencia_sem_buraco();
    // O que saiu antes de cada queda está gravado igual (M-31).
    let recebidos = a.eventos();
    for s in &sessoes {
        let h = a
            .ler("sessao.historico", json!({"sessao": s, "limite": 5000}))
            .await;
        let gravados = h["resultado"]["eventos"].as_array().unwrap().clone();
        let meus: Vec<&Value> = recebidos
            .iter()
            .filter(|e| e["sessao"] == s.as_str())
            .collect();
        assert_eq!(
            gravados.len(),
            meus.len(),
            "sessão {s}: gravados e recebidos diferem em número"
        );
        for (g, r) in gravados.iter().zip(meus) {
            assert_eq!(g, r, "evento recebido difere do gravado");
        }
    }
}

/// Medição (não é critério): 20 sessões com 300 pedaços a cada 20 ms, a
/// carga do T-20 encurtada, contra o servidor falso, que confirma cada
/// evento na hora. Imprime eventos por segundo recebidos.
/// `cargo test --release --test queda -- --ignored vazao --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn vazao_do_motor_com_20_sessoes() {
    let mut a = Ambiente::novo("queda-vazao").await;
    let pedacos: u32 = std::env::var("VAZAO_PEDACOS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    a.roteiro(&format!("modo_inicial = \"yolo\"\n[[passo]]\nquando = \"carga\"\nacoes = [ {{ tipo = \"texto\", pedacos = {pedacos}, intervalo_ms = 20 }} ]\n"));
    a.politica(
        &std::fs::read_to_string(a.arquivo_politica())
            .unwrap()
            .replace("teto_sessoes_acordadas = 4", "teto_sessoes_acordadas = 20"),
    );
    a.subir().await;
    let mut ss = Vec::new();
    for _ in 0..20 {
        ss.push(a.abrir(json!({})).await);
    }
    let n0 = a.eventos().len();
    let t0 = Instant::now();
    for s in &ss {
        a.enviar(s, "carga").await;
    }
    let mut marcas = Vec::new();
    while a
        .eventos()
        .iter()
        .filter(|e| e["nome"] == "turno.fim")
        .count()
        < 20
        && t0.elapsed() < 120 * S
    {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        marcas.push(a.eventos().len() - n0);
    }
    let n = a.eventos().len() - n0;
    eprintln!(
        "vazão: {n} eventos em {:.1} s ({:.0}/s); por segundo: {marcas:?}",
        t0.elapsed().as_secs_f64(),
        n as f64 / t0.elapsed().as_secs_f64()
    );
}
