//! Gravação por turno (perf/motor-redb-lote-20261223): o mesmo turno de
//! streaming, gravado do jeito antigo (uma transação por pedaço, lote
//! fechado com `fsync` a cada 5 ms, confirmação do servidor numa transação
//! própria) e com o lote em memória, mede os bytes que o processo entrega
//! ao sistema (`wchar` de `/proc/self/io`, as escritas do redb). Exige pelo
//! menos 5× menos bytes e os mesmos eventos lidos de volta, na mesma ordem.
//!
//! Sozinho neste arquivo de propósito: o `wchar` é do processo inteiro, e
//! outro teste rodando em paralelo no mesmo binário contaria junto.
//!
//! `cargo test --test redb_lote_bytes -- --nocapture`

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use motor::armazenamento::{Armazenamento, EventoNovo};
use motor::caminhos::Pastas;
use motor::mascara::Mascara;
use motor::politica::Config;
use serde_json::{Value, json};

const SESSAO: &str = "s-lote";
const PEDACOS: usize = 300;
/// ~50 pedaços por segundo, o ritmo de um modelo respondendo.
const INTERVALO: Duration = Duration::from_millis(20);

fn bytes_escritos() -> u64 {
    let s = std::fs::read_to_string("/proc/self/io").expect("ler /proc/self/io (Linux)");
    s.lines()
        .find_map(|l| l.strip_prefix("wchar:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("wchar em /proc/self/io")
}

fn abrir(nome: &str) -> (std::path::PathBuf, Arc<Armazenamento>) {
    let raiz = std::env::temp_dir().join(format!("motor-redb-lote-{nome}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&raiz);
    let p = Pastas {
        config: raiz.join("c"),
        dados: raiz.join("d"),
        execucao: raiz.join("x"),
    };
    let mut cfg = Config::carregar(std::path::Path::new("/nao/existe"));
    cfg.degrau1_eventos = 1_000_000;
    cfg.degrau2_eventos = 2_000_000;
    cfg.degrau1_bytes = u64::MAX / 4;
    cfg.degrau2_bytes = u64::MAX / 2;
    cfg.reserva_disco_bytes = 0;
    let a = Armazenamento::abrir(&p, Arc::new(Mascara::nova()), cfg).expect("abrir");
    (raiz, Arc::new(a))
}

/// Faz o papel de `Nucleo::fechar_lotes`: fecha o lote quando vence o prazo.
fn fechador(a: Arc<Armazenamento>, fim: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !fim.load(Ordering::SeqCst) {
            match a.lote_desde() {
                Some(t0) => {
                    let alvo = t0 + a.prazo_lote();
                    let agora = Instant::now();
                    if alvo > agora {
                        thread::sleep(alvo - agora);
                    }
                    a.fechar_lote().expect("fechar lote");
                }
                None => thread::sleep(Duration::from_millis(1)),
            }
        }
    })
}

/// Faz o papel do servidor: confirma o que ficou durável, logo que fica.
fn servidor(a: Arc<Armazenamento>, fim: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut ultimo = 0;
        while !fim.load(Ordering::SeqCst) {
            let d = a.seq_duravel();
            if d > ultimo {
                a.confirmar(d).expect("confirmar");
                ultimo = d;
            }
            thread::sleep(Duration::from_millis(2));
        }
    })
}

fn registro(i: usize) -> Value {
    // Registro da sessão de tamanho modesto (o de produção tem ainda fila,
    // servidores de ferramentas e contexto).
    json!({
        "sessao": SESSAO, "agente": "falso", "perfil": "teste", "tipo_perfil": "conta",
        "pasta": "/tmp/projeto", "estado": "rodando", "fila": [], "turno": "t1",
        "instrucoes": "x".repeat(800), "ultima_atividade": format!("pedaço {i}"),
        "ultimo_ev_host": i,
    })
}

/// Um turno: início (estado), `PEDACOS` pedaços de texto, fim (estado).
/// Devolve os bytes escritos do começo do turno até o último lote fechado.
fn turno(a: &Arc<Armazenamento>) -> u64 {
    let fim = Arc::new(AtomicBool::new(false));
    let f = fechador(a.clone(), fim.clone());
    let s = servidor(a.clone(), fim.clone());
    let antes = bytes_escritos();
    a.escrever(|t| {
        t.sessao(SESSAO, &registro(0))?;
        t.evento(EventoNovo::novo(
            "turno.inicio",
            Some(SESSAO),
            Some("t1"),
            json!({"turno": "t1"}),
        ))
        .map(|_| ())
    })
    .expect("início");
    for i in 0..PEDACOS {
        let ev = EventoNovo::novo(
            "mensagem.pedaco",
            Some(SESSAO),
            Some("t1"),
            json!({"de": "agente", "texto": format!("pedaço {i} de um texto de tamanho médio, ")}),
        );
        a.gravar_volume(Some((SESSAO, &registro(i))), vec![ev])
            .expect("pedaço");
        thread::sleep(INTERVALO);
    }
    a.escrever(|t| {
        t.sessao(SESSAO, &registro(PEDACOS))?;
        t.evento(EventoNovo::novo(
            "turno.fim",
            Some(SESSAO),
            Some("t1"),
            json!({"turno": "t1", "motivo": "fim"}),
        ))
        .map(|_| ())
    })
    .expect("fim");
    // O servidor confirma o fim e o lote dessa confirmação fecha.
    let alvo = a.seq_duravel();
    let t0 = Instant::now();
    while a.confirmado_ate() < alvo {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "servidor não confirmou"
        );
        thread::sleep(Duration::from_millis(2));
    }
    fim.store(true, Ordering::SeqCst);
    f.join().unwrap();
    s.join().unwrap();
    a.fechar_lote().expect("último lote");
    bytes_escritos() - antes
}

fn lidos(a: &Armazenamento) -> Vec<(String, String)> {
    let (evs, mais) = a.eventos_da_sessao(SESSAO, 0, 100_000).expect("ler");
    assert!(!mais);
    let mut ultimo = 0;
    evs.iter()
        .map(|e| {
            let seq = e["seq"].as_u64().unwrap();
            assert!(seq > ultimo, "seq fora de ordem: {seq} depois de {ultimo}");
            ultimo = seq;
            (
                e["nome"].as_str().unwrap().to_owned(),
                e["dados"]["texto"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[test]
fn gravacao_por_turno_escreve_5x_menos_com_os_mesmos_eventos() {
    let (raiz_antes, antigo) = abrir("antes");
    antigo.definir_lote_em_memoria(false);
    let b_antes = turno(&antigo);
    let ev_antes = lidos(&antigo);
    let reg_antes = antigo.sessao(SESSAO).unwrap().unwrap();
    drop(antigo);

    let (raiz_depois, novo) = abrir("depois");
    assert!(novo.lote_em_memoria(), "o lote em memória vem ligado");
    let b_depois = turno(&novo);
    let ev_depois = lidos(&novo);
    let reg_depois = novo.sessao(SESSAO).unwrap().unwrap();
    drop(novo);

    let fator = b_antes as f64 / b_depois.max(1) as f64;
    eprintln!(
        "gravação por turno ({PEDACOS} pedaços a cada {} ms): antes {b_antes} B, depois {b_depois} B, {fator:.1}× menos",
        INTERVALO.as_millis()
    );

    // Os mesmos eventos, na mesma ordem.
    assert_eq!(ev_antes.len(), PEDACOS + 2);
    assert_eq!(ev_antes, ev_depois, "eventos lidos diferem");
    assert_eq!(ev_depois[0].0, "turno.inicio");
    assert_eq!(ev_depois[PEDACOS + 1].0, "turno.fim");
    for (i, (nome, texto)) in ev_depois[1..=PEDACOS].iter().enumerate() {
        assert_eq!(nome, "mensagem.pedaco");
        assert!(
            texto.starts_with(&format!("pedaço {i} ")),
            "pedaço {i} fora de ordem: {texto}"
        );
    }
    // O registro da sessão termina igual.
    assert_eq!(reg_antes, reg_depois);

    assert!(
        fator >= 5.0,
        "esperado ≥ 5× menos bytes escritos: antes {b_antes} B, depois {b_depois} B ({fator:.2}×)"
    );
    let _ = std::fs::remove_dir_all(raiz_antes);
    let _ = std::fs::remove_dir_all(raiz_depois);
}
