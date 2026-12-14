//! Medição de latência (não é critério): do comando à resposta durável, com um
//! turno aberto, e do pedaço que o agente emite até o evento do motor, no modo
//! direto ou com o anfitrião por sessão (ADR-001).
//!
//! `cargo test --test medir_latencia -- --ignored --nocapture` mede o modo direto;
//! com `MOTOR_TESTE_ANFITRIAO=1`, o modo anfitrião. `MEDIR_RODADAS` muda o número
//! de rodadas de comandos (padrão 20, com 5 comandos e 5 leituras cada).

mod banco;

use std::time::{Duration, Instant};

use banco::*;
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn resumo(nome: &str, mut v: Vec<f64>) {
    v.sort_by(f64::total_cmp);
    let p = |q: f64| {
        let i = ((v.len() as f64 * q).ceil() as usize).clamp(1, v.len()) - 1;
        v[i]
    };
    eprintln!(
        "{nome}: n={} p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, máx {:.1} ms",
        v.len(),
        p(0.50),
        p(0.95),
        p(0.99),
        p(1.0)
    );
}

/// Milissegundos do dia de um `AAAA-MM-DDTHH:MM:SS.mmmZ`.
fn ms_do_dia(hora: &str) -> i64 {
    let n = |a: usize, b: usize| {
        hora.get(a..b)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or(0)
    };
    ((n(11, 13) * 60 + n(14, 16)) * 60 + n(17, 19)) * 1000 + n(20, 23)
}

/// RSS e PSS (KiB) de um processo, se der para ler.
fn memoria(pid: i64) -> Option<(u64, u64)> {
    let t = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
    let campo = |n: &str| {
        t.lines()
            .find(|l| l.starts_with(n))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    };
    Some((campo("Rss:")?, campo("Pss:")?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn latencia_por_comando_e_por_pedaco() {
    let modo = if std::env::var("MOTOR_TESTE_ANFITRIAO").is_ok_and(|v| v == "1") {
        "anfitrião"
    } else {
        "direto"
    };
    let rodadas: usize = std::env::var("MEDIR_RODADAS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let mut a = Ambiente::novo("medir-lat").await;
    a.roteiro(
        "[[passo]]\nquando = \"lento\"\nacoes = [ { tipo = \"esperar\", ms = 600 }, { tipo = \"texto\", texto = \"fim-lento\" } ]\n[[passo]]\nquando = \"fala\"\nacoes = [ { tipo = \"texto\", pedacos = 600, intervalo_ms = 10 } ]\n",
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    // 1. Comandos e leituras com um turno aberto, como no conv16_17.
    let (mut enviar, mut listar, mut iniciar) = (Vec::new(), Vec::new(), Vec::new());
    for r in 0..rodadas {
        let t = Instant::now();
        a.enviar(&s, "lento").await;
        iniciar.push(ms(t));
        for i in 0..5 {
            let t = Instant::now();
            let x = a
                .cmd(
                    "sessao.enviar",
                    json!({"sessao": s, "texto": format!("item {i}"), "origem": "pessoa", "prioridade": "normal"}),
                )
                .await;
            enviar.push(ms(t));
            assert_eq!(x["ok"], true, "{x}");
            let t = Instant::now();
            let x = a.ler("fila.listar", json!({"sessao": s})).await;
            listar.push(ms(t));
            assert_eq!(x["ok"], true, "{x}");
        }
        a.esperar(60 * S, "turnos da rodada", || {
            a.eventos_de(&s)
                .iter()
                .filter(|e| e["nome"] == "turno.fim")
                .count()
                == 6 * (r + 1)
        })
        .await;
    }

    // 2. Pedaços: da hora em que o agente emite à hora do evento no motor.
    let turno = a.enviar(&s, "fala").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    a.evento(120 * S, "fim da fala", |e| {
        e["nome"] == "turno.fim" && e["turno"] == turno
    })
    .await;
    let emitidos: std::collections::HashMap<String, i64> = a
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "enviado")
        .filter_map(|r| {
            let t = r["dados"]["params"]["update"]["content"]["text"].as_str()?;
            t.starts_with('#')
                .then(|| (t.to_owned(), r["t"].as_i64().unwrap_or(0) % 86_400_000))
        })
        .collect();
    let pedacos: Vec<f64> = a
        .eventos_de(&s)
        .iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno)
        .filter_map(|e| {
            let t = emitidos.get(e["dados"]["texto"].as_str()?)?;
            Some((ms_do_dia(e["hora"].as_str()?) - t) as f64)
        })
        .collect();
    assert_eq!(pedacos.len(), 600, "pedaços sem par");

    let carga = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!("--- modo {modo}, load {}", carga.trim());
    resumo("sessao.enviar que abre turno", iniciar);
    resumo("sessao.enviar na fila", enviar);
    resumo("fila.listar", listar);
    resumo("pedaço agente→motor", pedacos);
    // 3. Memória do anfitrião da sessão, quando há.
    let descritores = a.dados.join("motor/anfitrioes");
    for e in std::fs::read_dir(descritores)
        .into_iter()
        .flatten()
        .flatten()
    {
        if e.path().extension().is_some_and(|x| x == "json")
            && let Ok(t) = std::fs::read_to_string(e.path())
            && let Ok(d) = serde_json::from_str::<Value>(&t)
            && let Some(pid) = d["pid_anfitriao"].as_i64()
            && let Some((rss, pss)) = memoria(pid)
        {
            eprintln!("anfitrião: RSS {} KiB, PSS {} KiB", rss, pss);
        }
    }
}
