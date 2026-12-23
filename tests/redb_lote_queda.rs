//! Queda não perde estado (perf/motor-redb-lote-20261223): um processo
//! filho grava turnos de streaming com o lote em memória e avisa, pela
//! saída, cada mudança de estado que `escrever` confirmou (início do turno;
//! fim do turno com pedido de permissão e comando). O teste o derruba com
//! `SIGKILL` no meio de uma rajada de pedaços, reabre o banco e confere:
//! toda mudança de estado avisada está lá; os turnos terminados têm todos
//! os pedaços, em ordem; do turno interrompido só pode faltar o fim da
//! rajada (o lote em memória), nunca um pedaço do meio; `seq` sem buraco.
//!
//! Limite: `SIGKILL` derruba o processo, não o sistema; o que foi gravado sem
//! `fsync` fica no cache do sistema (como em `tests/queda.rs`). O que este
//! teste prova é o lado novo: o lote em memória morre com o processo, e
//! nenhuma mudança de estado dependia dele.
//!
//! `cargo test --test redb_lote_queda -- --nocapture`

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use motor::armazenamento::{Armazenamento, EventoNovo, RegistroComando, RespostaGuardada};
use motor::caminhos::Pastas;
use motor::mascara::Mascara;
use motor::politica::Config;
use serde_json::json;

const SESSAO: &str = "s-queda";
const PEDACOS_POR_TURNO: usize = 40;
const VAR_FILHO: &str = "MOTOR_REDB_QUEDA_FILHO";
const NOME_TESTE: &str = "queda_nao_perde_estado";

fn pastas(raiz: &std::path::Path) -> Pastas {
    Pastas {
        config: raiz.join("c"),
        dados: raiz.join("d"),
        execucao: raiz.join("x"),
    }
}

fn abrir(raiz: &std::path::Path) -> Armazenamento {
    let mut cfg = Config::carregar(std::path::Path::new("/nao/existe"));
    cfg.degrau1_eventos = 1_000_000;
    cfg.degrau2_eventos = 2_000_000;
    cfg.degrau1_bytes = u64::MAX / 4;
    cfg.degrau2_bytes = u64::MAX / 2;
    cfg.reserva_disco_bytes = 0;
    Armazenamento::abrir(&pastas(raiz), Arc::new(Mascara::nova()), cfg).expect("abrir")
}

fn avisar(linha: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{linha}").expect("stdout");
    out.flush().expect("stdout");
}

/// O filho: turnos sem fim, até ser derrubado.
fn filho(raiz: &std::path::Path) -> ! {
    let a = Arc::new(abrir(raiz));
    // Faz o papel de `Nucleo::fechar_lotes`.
    {
        let a = a.clone();
        thread::spawn(move || {
            loop {
                match a.lote_desde() {
                    Some(t0) => {
                        let alvo = t0 + a.prazo_lote();
                        let agora = Instant::now();
                        if alvo > agora {
                            thread::sleep(alvo - agora);
                        }
                        let _ = a.fechar_lote();
                    }
                    None => thread::sleep(Duration::from_millis(1)),
                }
            }
        });
    }
    for k in 0.. {
        let turno = format!("t{k}");
        let reg = json!({"sessao": SESSAO, "estado": "rodando", "turno": turno});
        a.escrever(|t| {
            t.sessao(SESSAO, &reg)?;
            t.evento(EventoNovo::novo(
                "turno.inicio",
                Some(SESSAO),
                Some(&turno),
                json!({"k": k}),
            ))
            .map(|_| ())
        })
        .expect("início");
        avisar(&format!("ESTADO {k} inicio"));
        for i in 0..PEDACOS_POR_TURNO {
            let ev = EventoNovo::novo(
                "mensagem.pedaco",
                Some(SESSAO),
                Some(&turno),
                json!({"de": "agente", "texto": format!("k{k} p{i}")}),
            );
            a.gravar_volume(Some((SESSAO, &reg)), vec![ev])
                .expect("pedaço");
            thread::sleep(Duration::from_millis(3));
        }
        let fim = json!({"sessao": SESSAO, "estado": "livre", "turno": null, "ultimo_turno": k});
        a.escrever(|t| {
            t.sessao(SESSAO, &fim)?;
            t.pedido(
                &format!("p{k}"),
                &json!({"pedido": k, "estado": "aprovado"}),
            )?;
            t.comando(
                &format!("c{k}"),
                &RegistroComando {
                    nome: "sessao.enviar".into(),
                    conteudo: format!("{k}"),
                    hora_ms: 0,
                    resposta: Some(RespostaGuardada {
                        ok: true,
                        resultado: Some(json!({"k": k})),
                        erro: None,
                    }),
                },
            )?;
            t.evento(EventoNovo::novo(
                "turno.fim",
                Some(SESSAO),
                Some(&turno),
                json!({"k": k}),
            ))
            .map(|_| ())
        })
        .expect("fim");
        avisar(&format!("ESTADO {k} fim"));
    }
    unreachable!()
}

#[test]
fn queda_nao_perde_estado() {
    if let Some(raiz) = std::env::var_os(VAR_FILHO) {
        filho(std::path::Path::new(&raiz));
    }
    let raiz = std::env::temp_dir().join(format!("motor-redb-queda-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&raiz);
    std::fs::create_dir_all(&raiz).unwrap();

    let mut p = Command::new(std::env::current_exe().unwrap())
        .args([NOME_TESTE, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_FILHO, &raiz)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("subir o filho");
    let saida = BufReader::new(p.stdout.take().unwrap());
    // (turno, terminou)
    let mut avisados: Vec<(u64, bool)> = Vec::new();
    let t0 = Instant::now();
    for linha in saida.lines() {
        let linha = linha.expect("ler o filho");
        // O libtest do filho escreve `test queda_nao_perde_estado ... ` sem
        // quebrar a linha (`--nocapture`): o primeiro aviso vem colado nele.
        let Some(resto) = linha.find("ESTADO ").map(|i| &linha[i + "ESTADO ".len()..]) else {
            continue;
        };
        let mut partes = resto.split(' ');
        let k: u64 = partes.next().unwrap().parse().unwrap();
        let fim = partes.next() == Some("fim");
        avisados.push((k, fim));
        assert!(t0.elapsed() < Duration::from_secs(60), "o filho não andou");
        // Depois de 5 turnos completos, derruba no meio da rajada do sexto.
        if k == 5 && !fim {
            thread::sleep(Duration::from_millis(3 * PEDACOS_POR_TURNO as u64 / 2));
            p.kill().expect("SIGKILL"); // `Child::kill` é SIGKILL no Unix.
            break;
        }
    }
    let status = p.wait().expect("esperar o filho");
    eprintln!("filho derrubado: {status:?}; estados avisados antes da queda: {avisados:?}");
    assert!(!status.success(), "o filho tinha de morrer pelo sinal");
    assert_eq!(avisados.last(), Some(&(5, false)));

    // Reabre: a trava do morto saiu com ele.
    let a = abrir(&raiz);
    let (evs, mais) = a.eventos_da_sessao(SESSAO, 0, 100_000).unwrap();
    assert!(!mais);

    // `seq` contínuo: nada pela metade, nenhum buraco.
    for w in evs.windows(2) {
        assert_eq!(
            w[1]["seq"].as_u64().unwrap(),
            w[0]["seq"].as_u64().unwrap() + 1,
            "buraco na sequência"
        );
    }

    // Toda mudança de estado avisada está gravada, na ordem.
    let estados: Vec<(u64, bool)> = evs
        .iter()
        .filter(|e| e["nome"] != "mensagem.pedaco")
        .map(|e| (e["dados"]["k"].as_u64().unwrap(), e["nome"] == "turno.fim"))
        .collect();
    assert!(
        estados.starts_with(&avisados),
        "estado avisado e não gravado: avisados {avisados:?}, gravados {estados:?}"
    );
    for (k, fim) in &avisados {
        if *fim {
            assert!(
                a.pedido(&format!("p{k}")).unwrap().is_some(),
                "pedido p{k} perdido"
            );
            let c = a
                .comando(&format!("c{k}"))
                .unwrap()
                .expect("comando perdido");
            assert_eq!(c.resposta.unwrap().resultado, Some(json!({"k": k})));
        }
    }

    // Pedaços: turnos terminados completos e em ordem; o interrompido, um
    // prefixo (só pode faltar o fim da rajada).
    let mut por_turno: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    let mut atual = None;
    for e in &evs {
        match e["nome"].as_str().unwrap() {
            "turno.inicio" => atual = e["dados"]["k"].as_u64(),
            "mensagem.pedaco" => por_turno
                .entry(atual.expect("pedaço fora de turno"))
                .or_default()
                .push(e["dados"]["texto"].as_str().unwrap().to_owned()),
            _ => {}
        }
    }
    for k in 0..=5u64 {
        let tem = por_turno.remove(&k).unwrap_or_default();
        let esperado: Vec<String> = (0..PEDACOS_POR_TURNO)
            .map(|i| format!("k{k} p{i}"))
            .collect();
        if k < 5 {
            assert_eq!(
                tem, esperado,
                "turno {k} terminado com pedaço faltando ou fora de ordem"
            );
        } else {
            assert!(
                esperado.starts_with(&tem),
                "turno interrompido com pedaço do meio faltando: {tem:?}"
            );
            eprintln!(
                "turno interrompido: {} de {} pedaços gravados até a queda",
                tem.len(),
                PEDACOS_POR_TURNO
            );
        }
    }
    let registro = a.sessao(SESSAO).unwrap().unwrap();
    assert!(
        registro["estado"] == "rodando" && registro["turno"] == "t5",
        "registro da sessão perdeu o início do turno 5: {registro}"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(raiz);
}
