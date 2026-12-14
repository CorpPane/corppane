//! Z3 (PLANO-Z §1.3 D1/D2/D3): dreno central do `eventos_outbox`, cutucão do SSE e
//! `cutucar_dreno`. O laço `i2_manutencao` não sobe no `i2_comum` (só `montar_app`), então
//! cada teste o liga com `i2_manutencao::iniciar` e o para no fim.
//!
//! Os eventos "de caderno" são gravados direto no `eventos_outbox`, com as colunas que os
//! repositórios C3..C6 preenchem (`sessao_id` vazio, `area_id`, `pessoa`, `nome`,
//! `envelope_json`, `criado_em`): o que o teste prova é o caminho outbox → consumo → SSE, que é
//! o mesmo para qualquer caderno.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;
use std::time::{Duration, Instant};

use i2_comum::{Ambiente, ORIGEM_PORTAL, TOK_ANA, subir, subir_com};
use servico::i2_manutencao::{self, NOME_CUTUCAO, cutucar_dreno};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

// ------------------------------------------------------------ peças

struct Laco {
    parar: watch::Sender<bool>,
    tarefa: JoinHandle<()>,
}

fn ligar_laco(amb: &Ambiente) -> Laco {
    let (parar, rx) = watch::channel(false);
    let tarefa = i2_manutencao::iniciar(Arc::clone(&amb.srv), rx);
    Laco { parar, tarefa }
}

async fn desligar_laco(l: Laco) {
    let _ = l.parar.send(true);
    tokio::time::timeout(Duration::from_secs(15), l.tarefa)
        .await
        .expect("laço parou em 15 s")
        .expect("laço sem pânico");
}

/// Grava um evento como um repositório de caderno grava (sem broadcast nenhum).
async fn gravar_evento_caderno(amb: &Ambiente, pessoa: &str, nome: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO eventos_outbox (area_id, pessoa, nome, hora, envelope_json, criado_em) \
         VALUES ('trabalho', ?1, ?2, '2026-12-06T00:00:00.000Z', '{\"z3\":true}', ?3) \
         RETURNING seq_global",
    )
    .bind(pessoa)
    .bind(nome)
    .bind(servico::util::agora_unix())
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn no_consumo(amb: &Ambiente, nome: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo WHERE nome = ?1")
        .bind(nome)
        .fetch_one(amb.srv.banco.pool_eventos())
        .await
        .unwrap()
}

async fn pendentes(amb: &Ambiente) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// O dreno grava `eventos_consumo` (eventos.db) e só depois marca `copiado_em` no nucleo.db, em
/// outra transação: espera essa marcação até `prazo` em vez de ler no meio das duas.
async fn esperar_sem_pendentes(amb: &Ambiente, prazo: Duration) {
    let ini = Instant::now();
    loop {
        let n = pendentes(amb).await;
        if n == 0 {
            return;
        }
        assert!(
            ini.elapsed() < prazo,
            "{n} pendente(s) no eventos_outbox depois de {prazo:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Espera `nome` aparecer `n` vezes em `eventos_consumo` até `prazo`; devolve quanto levou.
async fn esperar_no_consumo(amb: &Ambiente, nome: &str, n: i64, prazo: Duration) -> Duration {
    let ini = Instant::now();
    loop {
        if no_consumo(amb, nome).await >= n {
            return ini.elapsed();
        }
        assert!(
            ini.elapsed() < prazo,
            "{nome} não chegou ao eventos_consumo em {prazo:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Liga o laço e espera o primeiro dreno (o `ao_subir` dos 15 módulos vem antes dele).
async fn laco_pronto(amb: &Ambiente) -> Laco {
    let l = ligar_laco(amb);
    gravar_evento_caderno(amb, "bob", "agenda.z3_aquecer").await;
    cutucar_dreno(&amb.srv);
    esperar_no_consumo(amb, "agenda.z3_aquecer", 1, Duration::from_secs(20)).await;
    l
}

async fn abrir_fluxo(porta: u16, tok: &str) -> TcpStream {
    let req = format!(
        "GET /api/v1/fluxo HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\n\
         Accept: text/event-stream\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_PORTAL}\r\n\r\n"
    );
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf: Vec<u8> = Vec::new();
    let mut pedaco = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let lidos = tokio::time::timeout(Duration::from_secs(10), s.read(&mut pedaco))
            .await
            .expect("cabeçalho do SSE em 10 s")
            .unwrap();
        assert!(lidos > 0, "conexão fechada antes do cabeçalho");
        buf.extend_from_slice(&pedaco[..lidos]);
    }
    let cab = String::from_utf8_lossy(&buf).into_owned();
    assert!(
        cab.starts_with("HTTP/1.1 200"),
        "fluxo não abriu: {}",
        cab.lines().next().unwrap_or_default()
    );
    s
}

/// Lê o fluxo até `agulha` aparecer ou `prazo` vencer; devolve tudo que leu e se achou.
async fn ler_ate(s: &mut TcpStream, agulha: &str, prazo: Duration) -> (String, bool) {
    let fim = Instant::now() + prazo;
    let mut buf: Vec<u8> = Vec::new();
    let mut pedaco = [0u8; 4096];
    loop {
        let txt = String::from_utf8_lossy(&buf).into_owned();
        if txt.contains(agulha) {
            return (txt, true);
        }
        let resta = fim.saturating_duration_since(Instant::now());
        if resta.is_zero() {
            return (txt, false);
        }
        match tokio::time::timeout(resta, s.read(&mut pedaco)).await {
            Ok(Ok(0)) | Err(_) => return (txt, false),
            Ok(Ok(n)) => buf.extend_from_slice(&pedaco[..n]),
            Ok(Err(e)) => panic!("leitura do SSE: {e}"),
        }
    }
}

// ------------------------------------------------------------ testes

/// D1 + `cutucar_dreno`: evento de caderno chega ao `eventos_consumo` em ≤ 1 s, sem esperar o
/// pulso de 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evento_de_caderno_chega_ao_consumo_em_1s_com_cutucao() {
    let amb = subir().await;
    let l = laco_pronto(&amb).await;

    gravar_evento_caderno(&amb, "ana", "agenda.z3_rapido").await;
    assert_eq!(no_consumo(&amb, "agenda.z3_rapido").await, 0);
    cutucar_dreno(&amb.srv);
    let levou = esperar_no_consumo(&amb, "agenda.z3_rapido", 1, Duration::from_secs(1)).await;
    assert!(levou <= Duration::from_secs(1), "levou {levou:?}");
    esperar_sem_pendentes(&amb, Duration::from_secs(1)).await;

    // O seq queimado do cutucão não vira evento em lugar nenhum.
    assert_eq!(no_consumo(&amb, NOME_CUTUCAO).await, 0);
    let sobra: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE nome = ?1")
        .bind(NOME_CUTUCAO)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(sobra, 0);

    desligar_laco(l).await;
}

/// D2: o SSE aberto recebe o evento de caderno sem nenhum outro evento depois, e o aviso do
/// cutucão não aparece no fluxo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_aberto_recebe_evento_de_caderno_sem_outro_evento_depois() {
    let amb = subir().await;
    let l = laco_pronto(&amb).await;

    let mut fluxo = abrir_fluxo(amb.porta, TOK_ANA).await;
    // Deixa a tarefa do fluxo terminar a releitura inicial e parar no `select!`.
    let _ = ler_ate(&mut fluxo, "\u{0}nunca", Duration::from_millis(500)).await;

    let seq = gravar_evento_caderno(&amb, "ana", "agenda.z3_sse").await;
    cutucar_dreno(&amb.srv);
    let (txt, achou) = ler_ate(&mut fluxo, "event: agenda.z3_sse", Duration::from_secs(5)).await;
    assert!(
        achou,
        "o fluxo não entregou o evento do caderno; leu: {txt}"
    );
    assert!(
        txt.contains(&format!("id: g1:{seq}")),
        "cursor do evento ausente; leu: {txt}"
    );
    assert!(
        !txt.contains(NOME_CUTUCAO),
        "o cutucão vazou para o fluxo: {txt}"
    );

    // E o próximo evento depois do cutucão ainda chega (o cursor parou no seq queimado, não
    // pulou número de evento real).
    let seq2 = gravar_evento_caderno(&amb, "ana", "agenda.z3_sse_2").await;
    assert!(
        seq2 > seq + 1,
        "o cutucão devia ter queimado um número entre os dois"
    );
    cutucar_dreno(&amb.srv);
    let (txt2, achou2) =
        ler_ate(&mut fluxo, "event: agenda.z3_sse_2", Duration::from_secs(5)).await;
    assert!(achou2, "o segundo evento não chegou; leu: {txt2}");

    drop(fluxo);
    desligar_laco(l).await;
}

/// O evento de outra pessoa não vai ao fluxo de Ana, mesmo com o cutucão.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cutucao_nao_entrega_evento_de_outra_pessoa() {
    let amb = subir().await;
    let l = laco_pronto(&amb).await;

    let mut fluxo = abrir_fluxo(amb.porta, TOK_ANA).await;
    let _ = ler_ate(&mut fluxo, "\u{0}nunca", Duration::from_millis(500)).await;

    gravar_evento_caderno(&amb, "bob", "agenda.z3_de_bob").await;
    gravar_evento_caderno(&amb, "ana", "agenda.z3_de_ana").await;
    cutucar_dreno(&amb.srv);
    let (txt, achou) = ler_ate(
        &mut fluxo,
        "event: agenda.z3_de_ana",
        Duration::from_secs(5),
    )
    .await;
    assert!(achou, "o evento de Ana não chegou; leu: {txt}");
    assert!(
        !txt.contains("agenda.z3_de_bob"),
        "vazou evento de Bob: {txt}"
    );

    drop(fluxo);
    desligar_laco(l).await;
}

/// D1 + D3: o dreno central (C4, via cutucão) e o do `banco.rs` (`repassar_outbox`, agora com
/// `BEGIN IMMEDIATE`) correndo juntos não duplicam nem perdem.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dois_drenos_concorrentes_nao_duplicam_nem_perdem() {
    let amb = subir().await;
    let l = laco_pronto(&amb).await;

    const N: i64 = 1_200;
    let mut seqs = Vec::with_capacity(N as usize);
    for _ in 0..N {
        seqs.push(gravar_evento_caderno(&amb, "bob", "agenda.z3_concorrente").await);
    }

    let mut tarefas = Vec::new();
    for _ in 0..3 {
        let srv = Arc::clone(&amb.srv);
        tarefas.push(tokio::task::spawn_blocking(move || {
            srv.banco.repassar_outbox().map(|_| ())
        }));
    }
    let nucleo = Arc::clone(&amb.nucleo);
    let c4 = tokio::spawn(async move {
        nucleo
            .c4
            .drenar_eventos_outbox(servico::util::agora_unix())
            .await
            .map(|_| ())
            .map_err(|e| e.codigo)
    });
    for _ in 0..5 {
        cutucar_dreno(&amb.srv);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for t in tarefas {
        t.await
            .unwrap()
            .expect("repassar_outbox sem erro (nada de SQLITE_BUSY)");
    }
    c4.await.unwrap().expect("dreno do C4 sem erro");

    esperar_no_consumo(&amb, "agenda.z3_concorrente", N, Duration::from_secs(10)).await;
    esperar_sem_pendentes(&amb, Duration::from_secs(1)).await;

    let (total, distintos, menor, maior): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT seq_global), MIN(seq_global), MAX(seq_global) \
           FROM eventos_consumo WHERE nome = 'agenda.z3_concorrente'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!((total, distintos), (N, N), "duplicou ou perdeu");
    assert_eq!(menor, *seqs.first().unwrap());
    assert_eq!(maior, *seqs.last().unwrap());

    desligar_laco(l).await;
}

/// `[cadernos.c4_apps] sem_dreno_outbox = true`: o cutucão não copia pelo C4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sem_dreno_outbox_o_cutucao_nao_copia() {
    let amb = subir_com(|cfg| cfg.cadernos.c4_apps.sem_dreno_outbox = true).await;
    let l = ligar_laco(&amb);
    // Dá tempo ao `ao_subir` dos módulos (que pode drenar pelo banco.rs ao gravar).
    tokio::time::sleep(Duration::from_secs(3)).await;

    gravar_evento_caderno(&amb, "ana", "agenda.z3_desligado").await;
    cutucar_dreno(&amb.srv);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(no_consumo(&amb, "agenda.z3_desligado").await, 0);
    let ainda: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL AND nome = 'agenda.z3_desligado'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(ainda, 1);

    desligar_laco(l).await;
}

/// `cutucar_dreno` sem laço ligado não bloqueia nem falha (nem em rajada), e o laço que sobe
/// depois drena o que ficou (pelo primeiro dreno da subida ou pela licença guardada no `Notify`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cutucao_antes_do_laco_fica_guardado() {
    let amb = subir().await;
    gravar_evento_caderno(&amb, "ana", "agenda.z3_antes").await;
    for _ in 0..10 {
        cutucar_dreno(&amb.srv);
    }
    let l = ligar_laco(&amb);
    esperar_no_consumo(&amb, "agenda.z3_antes", 1, Duration::from_secs(20)).await;
    desligar_laco(l).await;
}
