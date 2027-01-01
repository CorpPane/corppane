//! Volta rápida do motor após parada graciosa (SIGTERM) e forçada (SIGKILL)
//! em banco `armazenamento.redb` grande com gravação em andamento
//! (`nucleo-motor-volta-lenta-apos-parada-forcada-20261228`).
//!
//! Prova:
//! 1. `SIGTERM` com banco grande + 1.800 sessões + gravação ativa: fecha o
//!    último lote e o `Database` antes da limpeza, sai rápido e reabre em
//!    < 1 min sem disparar reparo completo nem perder eventos confirmados.
//! 2. `SIGKILL` logo após `Armazenamento::encerrar()` (simulando limpeza de
//!    sessões travada por >20 s), mesmo com `reparo_rapido = false`: reabre
//!    sem reparo completo (isola a guarda (a): soltar o banco antes de limpar).
//! 3. `SIGKILL` no meio de gravação ativa em banco grande com `reparo_rapido = true`:
//!    reabre em < 1 min sem disparar reparo completo e sem perder nenhum evento
//!    já confirmado (`seq` sem buraco).
//! 4. Binário real `motor` com banco grande + 1.800 sessões: `SIGTERM` e `SIGKILL`
//!    no meio de um turno em andamento, ambos reconectando rápido sem reparo e
//!    sem perda de eventos confirmados.
//! 5. `medicao_custo_reparo_rapido_e_reabertura_sigkill` (`#[ignore]`): mede
//!    custo por commit (`ms/commit`, p50/p95 e `wchar` KiB/commit) e tempo de
//!    reabertura após `SIGKILL` (com e sem `set_quick_repair`) em tamanho
//!    configurável por `MOTOR_VOLTA_TAM_MIB` (padrão 256 MiB; até 4096 MiB).

mod banco;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use banco::Ambiente;
use motor::armazenamento::{Armazenamento, EventoNovo};
use motor::caminhos::Pastas;
use motor::mascara::Mascara;
use motor::nucleo::Motor;
use motor::politica::Config;
use serde_json::json;

const VAR_MODO_FILHO: &str = "MOTOR_VOLTA_FILHO_MODO";
const VAR_RAIZ_FILHO: &str = "MOTOR_VOLTA_FILHO_RAIZ";
const VAR_REPARO_RAPIDO: &str = "MOTOR_VOLTA_REPARO_RAPIDO";
const VAR_TAM_MIB: &str = "MOTOR_VOLTA_TAM_MIB";
const SESSAO_ATIVA: &str = "s-ativa";
const TOTAL_SESSOES_DORMINDO: usize = 1_800;

static SINAL_SAIR: AtomicBool = AtomicBool::new(false);

#[allow(unsafe_code)]
extern "C" fn tratar_sigterm(_: libc::c_int) {
    SINAL_SAIR.store(true, Ordering::SeqCst);
}

#[allow(unsafe_code)]
fn instalar_sigterm() {
    SINAL_SAIR.store(false, Ordering::SeqCst);
    // SAFETY: handler minimalista que só grava um `AtomicBool` (async-signal-safe).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            tratar_sigterm as *const () as libc::sighandler_t,
        );
    }
}

#[allow(unsafe_code)]
fn enviar_sigterm(pid: u32) {
    // SAFETY: envia SIGTERM ao processo filho criado por este teste.
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
}

fn pastas(raiz: &Path) -> Pastas {
    Pastas {
        config: raiz.join("c"),
        dados: raiz.join("d"),
        execucao: raiz.join("x"),
    }
}

fn config_teste() -> Config {
    let mut cfg = Config::carregar(Path::new("/nao/existe"));
    cfg.degrau1_eventos = 10_000_000;
    cfg.degrau2_eventos = 20_000_000;
    cfg.degrau1_bytes = u64::MAX / 4;
    cfg.degrau2_bytes = u64::MAX / 2;
    cfg.teto_registro_bytes = u64::MAX / 2;
    cfg.teto_confirmados_bytes = u64::MAX / 2;
    cfg.teto_saidas_bytes = u64::MAX / 2;
    cfg.reserva_disco_bytes = 0;
    cfg
}

fn abrir_arm(p: &Pastas) -> Armazenamento {
    Armazenamento::abrir(p, Arc::new(Mascara::nova()), config_teste()).expect("abrir armazenamento")
}

fn tam_mib_env(padrao: usize) -> usize {
    std::env::var(VAR_TAM_MIB)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 16)
        .unwrap_or(padrao)
}

fn avisar(linha: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{linha}").expect("stdout");
    out.flush().expect("stdout");
}

fn bytes_escritos() -> u64 {
    let s = std::fs::read_to_string("/proc/self/io").expect("ler /proc/self/io (Linux)");
    s.lines()
        .find_map(|l| l.strip_prefix("wchar:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("wchar em /proc/self/io")
}

/// Preenche `armazenamento.redb` até pelo menos `alvo_mib` MiB com páginas reais
/// em `SAIDAS`, `EVENTOS` e `TOTAL_SESSOES_DORMINDO` sessões em `SESSOES`.
fn popular_banco_grande(p: &Pastas, alvo_mib: usize, com_pastas_diretas: bool) -> u64 {
    let a = abrir_arm(p);
    // 1.800 sessões fechadas/dormindo + 10 com host_ns + 2 diretas (opcional).
    a.escrever(|t| {
        for i in 0..TOTAL_SESSOES_DORMINDO {
            let id = format!("s-hist-{i:04}");
            let estado = if i % 15 == 0 { "fechada" } else { "dormindo" };
            t.sessao(
                &id,
                &json!({
                    "sessao": id,
                    "estado": estado,
                    "pid": null,
                    "host_ns": null,
                }),
            )?;
        }
        for i in 0..10 {
            let id = format!("s-host-{i:02}");
            t.sessao(
                &id,
                &json!({
                    "sessao": id,
                    "estado": "rodando",
                    "pid": null,
                    "host_ns": format!("ns-{i:02}"),
                }),
            )?;
        }
        if com_pastas_diretas {
            for i in 0..2 {
                let id = format!("s-dir-{i:02}");
                t.sessao(
                    &id,
                    &json!({
                        "sessao": id,
                        "estado": "livre",
                        "pid": null,
                        "host_ns": null,
                    }),
                )?;
            }
        }
        Ok(())
    })
    .expect("popular sessoes");

    if com_pastas_diretas {
        for i in 0..10 {
            let dir = p.pastas_da_sessao(&format!("s-host-{i:02}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("vivo.txt"), b"ok").unwrap();
        }
        for i in 0..2 {
            let dir = p.pastas_da_sessao(&format!("s-dir-{i:02}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("tmp.txt"), b"limpar").unwrap();
        }
    }

    // Preenche o banco com payloads de 256 KiB em `SAIDAS` (64 por tx = 16 MiB/tx)
    // para criar milhares de páginas reais de árvore B no redb.
    let alvo_bytes = (alvo_mib as u64) * 1024 * 1024;
    let bloco = "A".repeat(256 * 1024);
    let mut idx = 0u64;
    loop {
        let tam = std::fs::metadata(p.armazenamento())
            .map(|m| m.len())
            .unwrap_or(0);
        if tam >= alvo_bytes {
            break;
        }
        a.escrever(|t| {
            for _ in 0..64 {
                let chamada = format!("c-{idx:06}");
                t.saida("s-bulk", &chamada, &bloco, bloco.len())?;
                idx += 1;
            }
            Ok(())
        })
        .expect("popular bloco");
        a.fechar_lote().expect("fechar lote seed");
    }
    let saida = a.encerrar();
    assert!(saida.erro_lote.is_none());
    assert!(saida.erro_fechar.is_none());
    drop(a);
    std::fs::metadata(p.armazenamento())
        .map(|m| m.len())
        .unwrap_or(0)
}

fn filho_gravador(raiz: &Path, modo: &str) -> ! {
    instalar_sigterm();
    let p = pastas(raiz);
    let a = Arc::new(abrir_arm(&p));
    let reparo_rapido = std::env::var(VAR_REPARO_RAPIDO)
        .map(|v| v != "0")
        .unwrap_or(true);
    a.definir_reparo_rapido(reparo_rapido);

    // Simula `Motor::fechar_lotes`.
    let parar_lote = Arc::new(AtomicBool::new(false));
    let h_lote = {
        let a = a.clone();
        let parar = parar_lote.clone();
        thread::spawn(move || {
            while !parar.load(Ordering::SeqCst) && !SINAL_SAIR.load(Ordering::SeqCst) {
                match a.lote_desde() {
                    Some(t0) => {
                        let alvo = t0 + a.prazo_lote();
                        let agora = Instant::now();
                        if alvo > agora {
                            thread::sleep((alvo - agora).min(Duration::from_millis(10)));
                            continue;
                        }
                        if a.fechar_lote().is_err() {
                            break;
                        }
                    }
                    None => thread::sleep(Duration::from_millis(2)),
                }
            }
        })
    };

    let mut k = 0u64;
    while !SINAL_SAIR.load(Ordering::SeqCst) {
        let turno = format!("t-{k}");
        let reg = json!({"sessao": SESSAO_ATIVA, "estado": "rodando", "turno": turno, "k": k});
        let seq_ini = match a.escrever(|t| {
            t.sessao(SESSAO_ATIVA, &reg)?;
            t.evento(EventoNovo::novo(
                "turno.inicio",
                Some(SESSAO_ATIVA),
                Some(&turno),
                json!({"k": k, "fase": "inicio"}),
            ))
        }) {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(_) => break,
        };
        let _ = a.confirmar(seq_ini);
        avisar(&format!("CONFIRMADO {k} inicio {seq_ini}"));

        for i in 0..8 {
            if SINAL_SAIR.load(Ordering::SeqCst) {
                break;
            }
            let ev = EventoNovo::novo(
                "mensagem.pedaco",
                Some(SESSAO_ATIVA),
                Some(&turno),
                json!({"de": "agente", "texto": format!("k{k}-p{i} {}", "z".repeat(512))}),
            );
            if a.gravar_volume(Some((SESSAO_ATIVA, &reg)), vec![ev])
                .is_err()
            {
                break;
            }
            thread::sleep(Duration::from_millis(4));
        }

        if SINAL_SAIR.load(Ordering::SeqCst) {
            break;
        }
        let fim_reg = json!({"sessao": SESSAO_ATIVA, "estado": "livre", "turno": null, "k": k});
        let seq_fim = match a.escrever(|t| {
            t.sessao(SESSAO_ATIVA, &fim_reg)?;
            t.evento(EventoNovo::novo(
                "turno.fim",
                Some(SESSAO_ATIVA),
                Some(&turno),
                json!({"k": k, "fase": "fim"}),
            ))
        }) {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(_) => break,
        };
        let _ = a.confirmar(seq_fim);
        avisar(&format!("CONFIRMADO {k} fim {seq_fim}"));
        k += 1;
    }

    // Caminho de SIGTERM (igual ao `src/main.rs`): encerra o banco ANTES da limpeza.
    parar_lote.store(true, Ordering::SeqCst);
    let saida = a.encerrar();
    assert!(
        saida.erro_lote.is_none(),
        "erro_lote: {:?}",
        saida.erro_lote
    );
    assert!(
        saida.erro_fechar.is_none(),
        "erro_fechar: {:?}",
        saida.erro_fechar
    );
    let _ = h_lote.join();

    if modo == "sigterm_limpeza_travada" {
        // Simula limpeza demorada (>20s) DEPOIS de o banco já estar fechado limpo.
        avisar("BANCO_FECHADO");
        thread::sleep(Duration::from_secs(30));
    }

    let tratadas = Motor::encerrar_sessoes_diretas(&p, &saida.sessoes);
    avisar(&format!(
        "SAIDA_LIMPA sessoes={} tratadas={} lote_ms={} sessoes_ms={} fechar_db_ms={}",
        saida.sessoes.len(),
        tratadas,
        saida.lote_ms,
        saida.sessoes_ms,
        saida.fechar_db_ms
    ));
    std::process::exit(0);
}

fn spawn_filho(
    nome_teste: &str,
    raiz: &Path,
    modo: &str,
    reparo_rapido: bool,
) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            nome_teste,
            "--exact",
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(VAR_MODO_FILHO, modo)
        .env(VAR_RAIZ_FILHO, raiz)
        .env(VAR_REPARO_RAPIDO, if reparo_rapido { "1" } else { "0" })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("subir processo filho")
}

fn conferir_eventos_confirmados(a: &Armazenamento, confirmados: &[(u64, String, u64)]) {
    assert!(
        !confirmados.is_empty(),
        "nenhum evento confirmado antes da parada"
    );
    let (evs, mais) = a.eventos_da_sessao(SESSAO_ATIVA, 0, 200_000).unwrap();
    assert!(!mais, "esperava ler todos os eventos da sessão ativa");

    // `seq` estritamente crescente e sem buraco na janela da sessão ativa.
    let seq_primeiro = evs.first().expect("pelo menos 1 evento")["seq"]
        .as_u64()
        .unwrap();
    let seq_ultimo = evs.last().unwrap()["seq"].as_u64().unwrap();
    let todos = a
        .eventos_desde(seq_primeiro, (seq_ultimo - seq_primeiro + 10) as usize)
        .unwrap();
    for w in todos.windows(2) {
        assert_eq!(
            w[1].0,
            w[0].0 + 1,
            "buraco na sequência: {} -> {}",
            w[0].0,
            w[1].0
        );
    }

    // Todo evento de estado confirmado antes da parada tem de estar presente no mesmo `seq`.
    let por_seq: std::collections::HashMap<u64, (u64, String)> = evs
        .iter()
        .filter(|e| e["nome"] != "mensagem.pedaco")
        .map(|e| {
            (
                e["seq"].as_u64().unwrap(),
                (
                    e["dados"]["k"].as_u64().unwrap(),
                    e["dados"]["fase"].as_str().unwrap().to_owned(),
                ),
            )
        })
        .collect();
    for (k, fase, seq) in confirmados {
        let encontrado = por_seq.get(seq);
        assert_eq!(
            encontrado,
            Some(&(*k, fase.clone())),
            "evento confirmado perdido: k={k} fase={fase} seq={seq}"
        );
    }
}

fn pasta_temp(nome: &str) -> PathBuf {
    let raiz = std::env::temp_dir().join(format!("motor-volta-{nome}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&raiz);
    std::fs::create_dir_all(&raiz).unwrap();
    raiz
}

#[test]
fn sigterm_com_banco_grande_e_gravacao_ativa_abre_rapido_sem_perda() {
    if let (Ok(modo), Ok(raiz)) = (std::env::var(VAR_MODO_FILHO), std::env::var(VAR_RAIZ_FILHO)) {
        filho_gravador(Path::new(&raiz), &modo);
    }
    let tam_mib = tam_mib_env(128);
    let raiz = pasta_temp("sigterm");
    let p = pastas(&raiz);
    let tam_bytes = popular_banco_grande(&p, tam_mib, true);

    let mut filho = spawn_filho(
        "sigterm_com_banco_grande_e_gravacao_ativa_abre_rapido_sem_perda",
        &raiz,
        "sigterm",
        true,
    );
    let pid = filho.id();
    let saida = BufReader::new(filho.stdout.take().unwrap());
    let mut confirmados = Vec::new();
    let mut enviou_sigterm = false;
    let mut t_sigterm = Instant::now();
    let mut linha_saida = String::new();

    for linha in saida.lines() {
        let linha = linha.expect("ler stdout do filho");
        if let Some(resto) = linha
            .find("CONFIRMADO ")
            .map(|i| &linha[i + "CONFIRMADO ".len()..])
        {
            let mut it = resto.split_whitespace();
            let k: u64 = it.next().unwrap().parse().unwrap();
            let fase = it.next().unwrap().to_owned();
            let seq: u64 = it.next().unwrap().parse().unwrap();
            confirmados.push((k, fase, seq));
            if !enviou_sigterm && k >= 10 {
                t_sigterm = Instant::now();
                enviar_sigterm(pid);
                enviou_sigterm = true;
            }
        } else if let Some(pos) = linha.find("SAIDA_LIMPA ") {
            linha_saida = linha[pos..].to_owned();
        }
    }
    let status = filho.wait().expect("esperar filho");
    let dur_saida = t_sigterm.elapsed();
    assert!(enviou_sigterm, "filho não avançou até o envio do SIGTERM");
    assert!(
        status.success(),
        "filho deveria sair limpo no SIGTERM: {status:?}"
    );
    assert!(
        dur_saida < Duration::from_secs(10),
        "saída no SIGTERM demorou demais: {:?}",
        dur_saida
    );
    assert!(!linha_saida.is_empty(), "filho não registrou SAIDA_LIMPA");

    // Reabertura após SIGTERM.
    let t0 = Instant::now();
    let a = abrir_arm(&p);
    let dur_abrir = t0.elapsed();
    eprintln!(
        "[SIGTERM] tam={} MiB, confirmados={}, saida={}ms, reabrir={}ms, reparo={}, {}",
        tam_bytes >> 20,
        confirmados.len(),
        dur_saida.as_millis(),
        dur_abrir.as_millis(),
        a.reparou_na_abertura(),
        linha_saida
    );
    assert!(
        !a.reparou_na_abertura(),
        "saída limpa por SIGTERM não pode disparar reparo completo"
    );
    assert!(
        dur_abrir < Duration::from_secs(60),
        "reabertura após SIGTERM passou de 1 min: {:?}",
        dur_abrir
    );
    conferir_eventos_confirmados(&a, &confirmados);
    // Pastas diretas foram limpas e pastas de host_ns foram preservadas.
    assert!(!p.pastas_da_sessao("s-dir-00").exists());
    assert!(!p.pastas_da_sessao("s-dir-01").exists());
    assert!(p.pastas_da_sessao("s-host-00").join("vivo.txt").exists());
    drop(a);
    let _ = std::fs::remove_dir_all(raiz);
}

/// Isola a guarda (a): mesmo com `reparo_rapido = false`, se o motor recebe
/// `SIGKILL` durante uma limpeza lenta *depois* de `Armazenamento::encerrar()`,
/// o banco já foi fechado limpo e reabre sem reparo completo.
#[test]
fn sigkill_apos_encerrar_durante_limpeza_lenta_abre_limpo() {
    if let (Ok(modo), Ok(raiz)) = (std::env::var(VAR_MODO_FILHO), std::env::var(VAR_RAIZ_FILHO)) {
        filho_gravador(Path::new(&raiz), &modo);
    }
    let raiz = pasta_temp("sigkill-pos-encerrar");
    let p = pastas(&raiz);
    let tam_bytes = popular_banco_grande(&p, 64, false);

    let mut filho = spawn_filho(
        "sigkill_apos_encerrar_durante_limpeza_lenta_abre_limpo",
        &raiz,
        "sigterm_limpeza_travada",
        false,
    );
    let pid = filho.id();
    let saida = BufReader::new(filho.stdout.take().unwrap());
    let mut confirmados = Vec::new();
    let mut enviou_sigterm = false;
    let mut matou_apos_fechar = false;

    for linha in saida.lines() {
        let linha = linha.expect("ler stdout");
        if let Some(resto) = linha
            .find("CONFIRMADO ")
            .map(|i| &linha[i + "CONFIRMADO ".len()..])
        {
            let mut it = resto.split_whitespace();
            let k: u64 = it.next().unwrap().parse().unwrap();
            let fase = it.next().unwrap().to_owned();
            let seq: u64 = it.next().unwrap().parse().unwrap();
            confirmados.push((k, fase, seq));
            if !enviou_sigterm && k >= 6 {
                enviar_sigterm(pid);
                enviou_sigterm = true;
            }
        } else if linha.contains("BANCO_FECHADO") {
            filho.kill().expect("SIGKILL durante limpeza travada");
            matou_apos_fechar = true;
            break;
        }
    }
    let status = filho.wait().expect("esperar filho");
    assert!(matou_apos_fechar, "filho não chegou a BANCO_FECHADO");
    assert!(!status.success(), "filho deveria morrer por SIGKILL");

    let t0 = Instant::now();
    let a = abrir_arm(&p);
    let dur_abrir = t0.elapsed();
    eprintln!(
        "[SIGKILL pos-encerrar, reparo_rapido=false] tam={} MiB, confirmados={}, reabrir={}ms, reparo={}",
        tam_bytes >> 20,
        confirmados.len(),
        dur_abrir.as_millis(),
        a.reparou_na_abertura()
    );
    assert!(
        !a.reparou_na_abertura(),
        "banco fechado por encerrar() antes da limpeza não pode disparar reparo completo"
    );
    assert!(dur_abrir < Duration::from_secs(60));
    conferir_eventos_confirmados(&a, &confirmados);
    drop(a);
    let _ = std::fs::remove_dir_all(raiz);
}

#[test]
fn sigkill_com_banco_grande_e_gravacao_ativa_abre_rapido_com_reparo_rapido() {
    if let (Ok(modo), Ok(raiz)) = (std::env::var(VAR_MODO_FILHO), std::env::var(VAR_RAIZ_FILHO)) {
        filho_gravador(Path::new(&raiz), &modo);
    }
    let tam_mib = tam_mib_env(128);
    let raiz = pasta_temp("sigkill");
    let p = pastas(&raiz);
    let tam_bytes = popular_banco_grande(&p, tam_mib, false);

    let mut filho = spawn_filho(
        "sigkill_com_banco_grande_e_gravacao_ativa_abre_rapido_com_reparo_rapido",
        &raiz,
        "sigkill",
        true,
    );
    let saida = BufReader::new(filho.stdout.take().unwrap());
    let mut confirmados = Vec::new();
    let mut matou = false;

    for linha in saida.lines() {
        let linha = linha.expect("ler stdout");
        if let Some(resto) = linha
            .find("CONFIRMADO ")
            .map(|i| &linha[i + "CONFIRMADO ".len()..])
        {
            let mut it = resto.split_whitespace();
            let k: u64 = it.next().unwrap().parse().unwrap();
            let fase = it.next().unwrap().to_owned();
            let seq: u64 = it.next().unwrap().parse().unwrap();
            let e_inicio = fase == "inicio";
            confirmados.push((k, fase, seq));
            if k >= 10 && e_inicio {
                // Derruba no meio da rajada de gravações em andamento.
                thread::sleep(Duration::from_millis(12));
                filho.kill().expect("SIGKILL");
                matou = true;
                break;
            }
        }
    }
    let status = filho.wait().expect("esperar filho");
    assert!(matou, "filho não avançou até o SIGKILL");
    assert!(!status.success(), "filho deveria morrer por SIGKILL");

    let t0 = Instant::now();
    let a = abrir_arm(&p);
    let dur_abrir = t0.elapsed();
    eprintln!(
        "[SIGKILL reparo_rapido=true] tam={} MiB, confirmados={}, reabrir={}ms, reparo={}",
        tam_bytes >> 20,
        confirmados.len(),
        dur_abrir.as_millis(),
        a.reparou_na_abertura()
    );
    assert!(
        !a.reparou_na_abertura(),
        "SIGKILL com set_quick_repair(true) não pode disparar reparo completo"
    );
    assert!(
        dur_abrir < Duration::from_secs(60),
        "reabertura após SIGKILL passou de 1 min: {:?}",
        dur_abrir
    );
    conferir_eventos_confirmados(&a, &confirmados);
    drop(a);
    let _ = std::fs::remove_dir_all(raiz);
}

/// Binário real `motor` com banco grande (~80 MiB) e 1.800 sessões no `SESSOES`:
/// testa `SIGTERM` e `SIGKILL` no meio de um turno em streaming, verificando
/// saída limpa rápida, reconexão rápida sem reparo e zero perda de eventos.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn motor_real_banco_grande_e_mil_oitocentas_sessoes_sigterm_e_sigkill() {
    let mut a = Ambiente::novo("volta-real").await;
    a.config_local(
        "prazo_permissao_s = 30\n\
         prazo_parada_apos_cancelar_s = 1\n\
         reconexao_inicial_s = 0.2\n\
         reconexao_teto_s = 2\n\
         sinal_de_vida_s = 3600\n",
    );
    a.roteiro(
        r#"
[[passo]]
quando = "turno-sigterm"
acoes = [
  { tipo = "texto", texto = "antes-sigterm" },
  { tipo = "esperar", ms = 1400 },
  { tipo = "texto", texto = "depois-sigterm" }
]

[[passo]]
quando = "turno-sigkill"
acoes = [
  { tipo = "texto", texto = "antes-sigkill" },
  { tipo = "esperar", ms = 1400 },
  { tipo = "texto", texto = "depois-sigkill" }
]
"#,
    );

    // Pré-popula o banco do motor real com 80 MiB + 1.800 sessões fechadas.
    let tam_bytes = popular_banco_grande(&a.pastas(), 80, false);
    assert!(tam_bytes >= 80 * 1024 * 1024);

    a.subir().await;
    let s = a.abrir(json!({})).await;

    // 1. SIGTERM no meio de um turno em andamento.
    let r1 = a.enviar(&s, "turno-sigterm").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(Duration::from_secs(10), "antes-sigterm", |e| {
        e["nome"] == "mensagem.pedaco" && e["sessao"] == s && e["dados"]["texto"] == "antes-sigterm"
    })
    .await;

    let t_stop = Instant::now();
    a.parar_motor_gracioso().await;
    let dur_stop = t_stop.elapsed();
    let t_up1 = Instant::now();
    a.subir().await;
    let dur_up1 = t_up1.elapsed();
    let fim1 = a.fim_de_turno(&s, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");

    // 2. SIGKILL no meio de um segundo turno em andamento.
    let r2 = a.enviar(&s, "turno-sigkill").await;
    let turno2 = r2["turno"].as_str().unwrap().to_owned();
    a.evento(Duration::from_secs(10), "antes-sigkill", |e| {
        e["nome"] == "mensagem.pedaco" && e["sessao"] == s && e["dados"]["texto"] == "antes-sigkill"
    })
    .await;

    a.matar_motor().await;
    let t_up2 = Instant::now();
    a.subir().await;
    let dur_up2 = t_up2.elapsed();
    let fim2 = a.fim_de_turno(&s, &turno2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");

    let log = a.log();
    eprintln!(
        "[motor real] tam={} MiB, sigterm_stop={}ms, up_pos_sigterm={}ms, up_pos_sigkill={}ms",
        tam_bytes >> 20,
        dur_stop.as_millis(),
        dur_up1.as_millis(),
        dur_up2.as_millis()
    );
    assert!(
        log.contains("motor: saída limpa em "),
        "log do motor deveria registrar a saída limpa:\n{log}"
    );
    assert!(
        log.contains("reparo=false"),
        "log do motor deveria registrar a abertura sem reparo:\n{log}"
    );
    assert!(
        !log.contains("reparo=true"),
        "nenhuma das reaberturas (SIGTERM ou SIGKILL) deveria disparar reparo completo:\n{log}"
    );
    assert!(dur_stop < Duration::from_secs(10));
    assert!(dur_up1 < Duration::from_secs(60));
    assert!(dur_up2 < Duration::from_secs(60));
    a.sequencia_sem_buraco();
}

/// Medição completa (custo por commit + reabertura após SIGKILL com e sem
/// `set_quick_repair` + SIGTERM) em banco grande (`MOTOR_VOLTA_TAM_MIB`, padrão 256 MiB).
///
/// Rodar com:
/// `MOTOR_VOLTA_TAM_MIB=512 cargo test --release --test motor_volta_rapida medicao_custo_reparo_rapido_e_reabertura_sigkill -- --ignored --nocapture --exact`
#[test]
#[ignore]
fn medicao_custo_reparo_rapido_e_reabertura_sigkill() {
    if let (Ok(modo), Ok(raiz)) = (std::env::var(VAR_MODO_FILHO), std::env::var(VAR_RAIZ_FILHO)) {
        filho_gravador(Path::new(&raiz), &modo);
    }

    let tam_mib = tam_mib_env(256);
    let raiz = pasta_temp(&format!("bench-{tam_mib}m"));
    let p = pastas(&raiz);
    let t_seed = Instant::now();
    let tam_bytes = popular_banco_grande(&p, tam_mib, false);
    eprintln!(
        "=== MEDIÇÃO ({} MiB em {:.2}s) ===",
        tam_bytes >> 20,
        t_seed.elapsed().as_secs_f64()
    );

    // 1. Custo de gravação: 100 lotes de 10 pedaços (simulando 100ms de streaming)
    //    com `reparo_rapido = false` vs `reparo_rapido = true`.
    const LOTES: usize = 100;
    let medir_commits = |reparo_rapido: bool| -> (f64, u128, u128, u64) {
        let a = abrir_arm(&p);
        a.definir_reparo_rapido(reparo_rapido);
        let reg = json!({
            "sessao": SESSAO_ATIVA,
            "estado": "rodando",
            "turno": "t-bench",
            "instrucoes": "x".repeat(800),
        });
        let mut tempos_us = Vec::with_capacity(LOTES);
        let w_antes = bytes_escritos();
        for i in 0..LOTES {
            for j in 0..10 {
                a.gravar_volume(
                    Some((SESSAO_ATIVA, &reg)),
                    vec![EventoNovo::novo(
                        "mensagem.pedaco",
                        Some(SESSAO_ATIVA),
                        Some("t-bench"),
                        json!({"de": "agente", "texto": format!("lote-{i}-p-{j} texto medio")}),
                    )],
                )
                .unwrap();
            }
            let t0 = Instant::now();
            a.fechar_lote().unwrap();
            tempos_us.push(t0.elapsed().as_micros());
        }
        let w_delta = bytes_escritos().saturating_sub(w_antes);
        let saida = a.encerrar();
        assert!(saida.erro_fechar.is_none());
        drop(a);

        tempos_us.sort_unstable();
        let media_ms = (tempos_us.iter().sum::<u128>() as f64) / (LOTES as f64) / 1000.0;
        let p50_us = tempos_us[LOTES / 2];
        let p95_us = tempos_us[(LOTES * 95) / 100];
        let kib_por_commit = (w_delta / LOTES as u64) / 1024;
        (media_ms, p50_us, p95_us, kib_por_commit)
    };

    let (m_off, p50_off, p95_off, kib_off) = medir_commits(false);
    let (m_on, p50_on, p95_on, kib_on) = medir_commits(true);
    eprintln!(
        "COMMIT ({LOTES} lotes de 10 pedaços, banco {} MiB):\n  quick_repair=false: media={:.2}ms p50={:.2}ms p95={:.2}ms wchar={} KiB/commit\n  quick_repair=true : media={:.2}ms p50={:.2}ms p95={:.2}ms wchar={} KiB/commit (delta={:+.2}ms, {:+} KiB)",
        tam_bytes >> 20,
        m_off,
        p50_off as f64 / 1000.0,
        p95_off as f64 / 1000.0,
        kib_off,
        m_on,
        p50_on as f64 / 1000.0,
        p95_on as f64 / 1000.0,
        kib_on,
        m_on - m_off,
        kib_on as i64 - kib_off as i64
    );

    // 2. Reabertura após SIGKILL: `reparo_rapido = false` vs `true`.
    let rodar_sigkill = |reparo_rapido: bool| -> (Duration, bool, usize) {
        let mut filho = spawn_filho(
            "medicao_custo_reparo_rapido_e_reabertura_sigkill",
            &raiz,
            "sigkill",
            reparo_rapido,
        );
        let saida = BufReader::new(filho.stdout.take().unwrap());
        let mut confirmados = Vec::new();
        for linha in saida.lines() {
            let linha = linha.expect("stdout");
            if let Some(resto) = linha
                .find("CONFIRMADO ")
                .map(|i| &linha[i + "CONFIRMADO ".len()..])
            {
                let mut it = resto.split_whitespace();
                let k: u64 = it.next().unwrap().parse().unwrap();
                let fase = it.next().unwrap().to_owned();
                let seq: u64 = it.next().unwrap().parse().unwrap();
                let e_inicio = fase == "inicio";
                confirmados.push((k, fase, seq));
                if k >= 5 && e_inicio {
                    thread::sleep(Duration::from_millis(12));
                    filho.kill().expect("SIGKILL");
                    break;
                }
            }
        }
        let _ = filho.wait();
        let t0 = Instant::now();
        let a = abrir_arm(&p);
        let dt = t0.elapsed();
        let reparou = a.reparou_na_abertura();
        conferir_eventos_confirmados(&a, &confirmados);
        let _ = a.encerrar();
        drop(a);
        (dt, reparou, confirmados.len())
    };

    let (dt_off, rep_off, conf_off) = rodar_sigkill(false);
    let (dt_on, rep_on, conf_on) = rodar_sigkill(true);
    eprintln!(
        "SIGKILL REABRIR (banco {} MiB):\n  quick_repair=false: {}ms (reparo={}, confirmados={})\n  quick_repair=true : {}ms (reparo={}, confirmados={})",
        tam_bytes >> 20,
        dt_off.as_millis(),
        rep_off,
        conf_off,
        dt_on.as_millis(),
        rep_on,
        conf_on
    );
    assert!(
        rep_off,
        "sem quick_repair, SIGKILL deveria disparar reparo completo"
    );
    assert!(
        !rep_on,
        "com quick_repair, SIGKILL não pode disparar reparo completo"
    );
    assert!(dt_on < Duration::from_secs(60));

    let _ = std::fs::remove_dir_all(raiz);
}

/// Medição da primeira troca (`motor` antigo em produção -> `motor` novo):
/// 1. Sobe o binário antigo (`MOTOR_ANTIGO_BIN`, ex.: `857c79fa` em `--release`) com banco
///    grande (`MOTOR_VOLTA_TAM_MIB`) e 1.800 sessões, grava turno ativo (sem `quick_repair`)
///    e manda `SIGTERM` com prazo longo (180 s) medindo em quanto tempo sai limpo.
/// 2. Sobe o binário novo (`MOTOR_NOVO_BIN` ou `banco::MOTOR`) sobre esse banco fechado limpo
///    e mede em quanto tempo abre (`reparo=false`).
/// 3. Compara com o caso de o binário antigo levar `SIGKILL` (como nos 20 s atuais): mede o
///    tempo que o binário novo leva no reparo completo (`reparo=true`).
/// 4. Mostra a 2ª troca em diante: `SIGKILL` no binário novo -> reabre rápido (`reparo=false`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn medicao_primeira_troca_motor_antigo_para_novo() {
    let bin_antigo = PathBuf::from(
        std::env::var("MOTOR_ANTIGO_BIN")
            .expect("defina MOTOR_ANTIGO_BIN com o binário antigo (--release)"),
    );
    let bin_novo = std::env::var("MOTOR_NOVO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(banco::MOTOR));
    assert!(
        bin_antigo.exists(),
        "MOTOR_ANTIGO_BIN inexistente: {}",
        bin_antigo.display()
    );
    assert!(
        bin_novo.exists(),
        "MOTOR_NOVO_BIN inexistente: {}",
        bin_novo.display()
    );

    let tam_mib = tam_mib_env(256);
    let mut a = Ambiente::novo(&format!("primeira-troca-{tam_mib}m")).await;
    a.config_local(
        "prazo_permissao_s = 30\n\
         prazo_parada_apos_cancelar_s = 1\n\
         reconexao_inicial_s = 0.2\n\
         reconexao_teto_s = 2\n\
         sinal_de_vida_s = 3600\n",
    );
    a.roteiro(
        r#"
[[passo]]
quando = "turno-antigo-limpo"
acoes = [
  { tipo = "texto", texto = "inicio-antigo-limpo" },
  { tipo = "esperar", ms = 1500 },
  { tipo = "texto", texto = "fim-antigo-limpo" }
]

[[passo]]
quando = "turno-antigo-sigkill"
acoes = [
  { tipo = "texto", texto = "inicio-antigo-sigkill" },
  { tipo = "esperar", ms = 1500 },
  { tipo = "texto", texto = "fim-antigo-sigkill" }
]

[[passo]]
quando = "turno-novo-sigkill"
acoes = [
  { tipo = "texto", texto = "inicio-novo-sigkill" },
  { tipo = "esperar", ms = 1500 },
  { tipo = "texto", texto = "fim-novo-sigkill" }
]
"#,
    );

    let t_seed = Instant::now();
    let tam_bytes = popular_banco_grande(&a.pastas(), tam_mib, true);
    eprintln!(
        "=== PRIMEIRA TROCA (seed {} MiB em {:.2}s, 1.800+ sessões) ===",
        tam_bytes >> 20,
        t_seed.elapsed().as_secs_f64()
    );

    // 1. Sobe motor antigo, abre sessão e dispara turno em andamento (gravações sem quick_repair).
    a.subir_com_binario(&bin_antigo, Duration::from_secs(180))
        .await;
    let s = a.abrir(json!({})).await;
    let r1 = a.enviar(&s, "turno-antigo-limpo").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(Duration::from_secs(15), "inicio-antigo-limpo", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["sessao"] == s
            && e["dados"]["texto"] == "inicio-antigo-limpo"
    })
    .await;

    let tam_antes_stop = std::fs::metadata(a.pastas().armazenamento())
        .map(|m| m.len())
        .unwrap_or(0);
    let (dur_antigo_sigterm, antigo_saiu_limpo) = a
        .parar_motor_gracioso_com_prazo(Duration::from_secs(180))
        .await;
    let tam_apos_stop = std::fs::metadata(a.pastas().armazenamento())
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        antigo_saiu_limpo,
        "motor antigo deveria sair limpo no SIGTERM com prazo de 180 s"
    );

    // 2. Sobe motor novo sobre o banco fechado limpo pelo antigo.
    let log_off1 = a.log().len();
    let t_up1 = Instant::now();
    a.subir_com_binario(&bin_novo, Duration::from_secs(180))
        .await;
    let dur_novo_pos_limpo = t_up1.elapsed();
    let log1 = a.log()[log_off1..].to_owned();
    let fim1 = a.fim_de_turno(&s, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");
    assert!(
        log1.contains("reparo=false"),
        "motor novo pós saída limpa do antigo deveria abrir com reparo=false:\n{log1}"
    );
    assert!(
        !log1.contains("reparo=true"),
        "motor novo pós saída limpa do antigo não deveria disparar reparo:\n{log1}"
    );

    // 3. Comparação: motor antigo levando SIGKILL -> motor novo precisa reparar naquela 1ª troca.
    let (_, novo_saiu) = a
        .parar_motor_gracioso_com_prazo(Duration::from_secs(60))
        .await;
    assert!(novo_saiu);
    a.subir_com_binario(&bin_antigo, Duration::from_secs(180))
        .await;
    let r2 = a.enviar(&s, "turno-antigo-sigkill").await;
    let turno2 = r2["turno"].as_str().unwrap().to_owned();
    a.evento(Duration::from_secs(15), "inicio-antigo-sigkill", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["sessao"] == s
            && e["dados"]["texto"] == "inicio-antigo-sigkill"
    })
    .await;
    a.matar_motor().await;

    let log_off2 = a.log().len();
    let t_up2 = Instant::now();
    a.subir_com_binario(&bin_novo, Duration::from_secs(180))
        .await;
    let dur_novo_pos_antigo_sigkill = t_up2.elapsed();
    let log2 = a.log()[log_off2..].to_owned();
    let fim2 = a.fim_de_turno(&s, &turno2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");
    assert!(
        log2.contains("reparo=true"),
        "se o antigo leva SIGKILL, a 1ª abertura do novo deveria acusar reparo=true:\n{log2}"
    );

    // 4. Da 2ª troca em diante: SIGKILL no motor novo -> abre rápido sem reparo.
    let r3 = a.enviar(&s, "turno-novo-sigkill").await;
    let turno3 = r3["turno"].as_str().unwrap().to_owned();
    a.evento(Duration::from_secs(15), "inicio-novo-sigkill", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["sessao"] == s
            && e["dados"]["texto"] == "inicio-novo-sigkill"
    })
    .await;
    a.matar_motor().await;

    let log_off3 = a.log().len();
    let t_up3 = Instant::now();
    a.subir_com_binario(&bin_novo, Duration::from_secs(180))
        .await;
    let dur_novo_pos_novo_sigkill = t_up3.elapsed();
    let log3 = a.log()[log_off3..].to_owned();
    let fim3 = a.fim_de_turno(&s, &turno3).await;
    assert_eq!(fim3["dados"]["motivo"], "fim", "{fim3}");
    assert!(
        log3.contains("reparo=false"),
        "da 2ª troca em diante, SIGKILL no motor novo deve abrir com reparo=false:\n{log3}"
    );

    let linha_abertura = |trecho: &str| -> String {
        trecho
            .lines()
            .find(|l| l.contains("motor: armazenamento aberto em "))
            .unwrap_or("(sem linha de abertura)")
            .to_owned()
    };

    eprintln!(
        "PRIMEIRA TROCA RESUMO (banco {} MiB -> pós-stop {} MiB):\n  1) antigo SIGTERM (prazo 180s): {}ms (limpo={})\n  2) novo pós antigo limpo      : {}ms total | {}\n  3) novo pós antigo SIGKILL    : {}ms total | {}\n  4) novo pós novo SIGKILL      : {}ms total | {}",
        tam_antes_stop >> 20,
        tam_apos_stop >> 20,
        dur_antigo_sigterm.as_millis(),
        antigo_saiu_limpo,
        dur_novo_pos_limpo.as_millis(),
        linha_abertura(&log1),
        dur_novo_pos_antigo_sigkill.as_millis(),
        linha_abertura(&log2),
        dur_novo_pos_novo_sigkill.as_millis(),
        linha_abertura(&log3),
    );
    assert!(dur_novo_pos_limpo < Duration::from_secs(60));
    assert!(dur_novo_pos_novo_sigkill < Duration::from_secs(60));
    a.sequencia_sem_buraco();
}
