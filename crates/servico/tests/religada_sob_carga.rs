//! Religada sob carga (tarefa `nucleo-religada-sem-derrubar-portal-20261223`): com a porta da
//! API e o soquete do proxy da borda (por onde o portal entra em produção) seguros por quem faz
//! o papel do systemd (ativação por soquete, `LISTEN_FDS=2`, fds 3 e 4), o
//! servidor é religado duas vezes, como o `systemctl restart` faz (o velho sai por inteiro antes
//! de o novo começar a subir), enquanto 20 requisições por segundo vão a `GET /` e `GET /saude`,
//! cada uma numa conexão nova, metade pela porta TCP e metade pelo soquete do proxy.
//! Exigência: 0 erro de conexão e 0 resposta 5xx.
//!
//! A contraprova (`sem_soquete_herdado_a_religada_recusa_conexao`) mostra que o teste mede o que
//! diz: a mesma religada com `bind` normal leva "conexão recusada" no intervalo.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use banco::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Soquete do proxy da mesa: caminho curto (teto de 108 bytes do soquete Unix).
fn soquete_proxy_de(nome: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("orq-{nome}-{}.sock", std::process::id()))
}

fn ip_cliente_por_soquete(nome: &str) -> String {
    let uid = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata(env!("CARGO_TARGET_TMPDIR")).unwrap(),
    );
    format!(
        "[cadernos.ip_cliente]\nsoquete_proxy = {:?}\nuids_proxy = [{uid}]\ncabecalho = \"x-real-ip\"\n",
        soquete_proxy_de(nome).display().to_string()
    )
}

/// `GET` pelo soquete do proxy: o status (0 se a conexão fechou sem resposta).
async fn get_proxy(
    caminho_soquete: &std::path::Path,
    porta: u16,
    caminho: &str,
) -> std::io::Result<u16> {
    let (status, _) = http_proxy_bruto(caminho_soquete, porta, "GET", caminho).await?;
    Ok(status)
}

/// Requisição HTTP/1.1 pelo soquete Unix do proxy devolvendo `(status, resposta_bruta)`.
async fn http_proxy_bruto(
    caminho_soquete: &std::path::Path,
    porta: u16,
    metodo: &str,
    caminho: &str,
) -> std::io::Result<(u16, String)> {
    let mut s = tokio::net::UnixStream::connect(caminho_soquete).await?;
    let req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nX-Real-IP: 203.0.113.7\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    let t = String::from_utf8_lossy(&buf).into_owned();
    let status = t
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    Ok((status, t))
}

/// Requisição HTTP/1.1 crua em TCP devolvendo `(status, resposta_bruta)`.
async fn http_tcp_bruto(porta: u16, metodo: &str, caminho: &str) -> std::io::Result<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta)).await?;
    let req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    let t = String::from_utf8_lossy(&buf).into_owned();
    let status = t
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    Ok((status, t))
}

/// 20 requisições por segundo, alternando `/` e `/saude`.
const INTERVALO: Duration = Duration::from_millis(50);
/// Prazo de cada requisição, como o de um proxy (a conexão espera na fila do soquete).
const PRAZO_REQ: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Placar {
    total: AtomicU64,
    ok: AtomicU64,
    erro_conexao: AtomicU64,
    status_5xx: AtomicU64,
    outros: AtomicU64,
    lenta_ms: AtomicU64,
    via_proxy: AtomicU64,
}

/// Sobe `servico executar` com `ouvinte` no fd 3 e `LISTEN_PID`/`LISTEN_FDS` como o systemd
/// põe (o `sh` troca de programa com `exec`, então `$$` é o pid do servidor).
fn subir_herdando(
    m: &Mesa,
    ouvinte: &std::net::TcpListener,
    proxy: &std::os::unix::net::UnixListener,
    log: &str,
) -> tokio::process::Child {
    subir_herdando_env(m, ouvinte, proxy, log, &[])
}

fn subir_herdando_env(
    m: &Mesa,
    ouvinte: &std::net::TcpListener,
    proxy: &std::os::unix::net::UnixListener,
    log: &str,
    envs: &[(&str, &str)],
) -> tokio::process::Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(m.dir.join(log))
        .unwrap();
    let (fd, fd_proxy) = (ouvinte.as_raw_fd(), proxy.as_raw_fd());
    // Os dois longe de 3 e 4, para o dup2 de um não pisar no outro.
    assert!(fd > 4 && fd_proxy > 4, "fds baixos demais: {fd} {fd_proxy}");
    let mut c = std::process::Command::new("/bin/sh");
    c.arg("-c")
        .arg(r#"LISTEN_PID=$$ LISTEN_FDS=2 exec "$0" executar --config "$1""#)
        .arg(servico_exe())
        .arg(&m.srv.arquivo_cfg)
        .env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(std::process::Stdio::null());
    for (k, v) in envs {
        c.env(k, v);
    }
    // SAFETY: entre o fork e o exec só chamadas async-signal-safe (dup2/fcntl), sobre um fd que
    // este processo mantém aberto até depois do spawn.
    unsafe {
        c.pre_exec(move || {
            // dup2 deixa o fd novo sem FD_CLOEXEC: passa pelo exec.
            if libc::dup2(fd, 3) < 0 || libc::dup2(fd_proxy, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut c = tokio::process::Command::from(c);
    c.kill_on_drop(true);
    c.spawn().unwrap()
}

fn subir_normal(m: &Mesa, log: &str) -> tokio::process::Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(m.dir.join(log))
        .unwrap();
    let mut c = tokio::process::Command::new(servico_exe());
    c.env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args(["executar", "--config"])
        .arg(&m.srv.arquivo_cfg)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    c.spawn().unwrap()
}

async fn esperar_saude(porta: u16, filho: &mut tokio::process::Child) {
    let fim = Instant::now() + PRAZO_SUBIDA;
    loop {
        if let Ok(Ok((200, _))) = tokio::time::timeout(
            Duration::from_secs(2),
            http_bruto(porta, "GET", "/saude", &[], None),
        )
        .await
        {
            return;
        }
        if let Some(st) = filho.try_wait().unwrap() {
            panic!("o servidor saiu com {st} antes de responder /saude");
        }
        assert!(
            Instant::now() < fim,
            "o servidor não subiu em {PRAZO_SUBIDA:?}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// `SIGTERM` e espera sair (o `systemctl restart` espera o velho antes de subir o novo).
async fn parar(mut f: tokio::process::Child) -> Duration {
    let inicio = Instant::now();
    // SAFETY: kill num pid que é filho deste teste.
    unsafe {
        libc::kill(f.id().unwrap() as i32, libc::SIGTERM);
    }
    let st = tokio::time::timeout(30 * S, f.wait())
        .await
        .expect("o servidor não saiu em 30 s depois do SIGTERM")
        .unwrap();
    assert!(st.success(), "o servidor saiu com {st}");
    inicio.elapsed()
}

/// Gera a carga até `parar` virar; cada requisição numa tarefa própria (as lentas, presas na
/// fila do soquete durante a religada, não seguram o ritmo das outras).
fn carga(
    porta: u16,
    proxy: Option<std::path::PathBuf>,
    placar: Arc<Placar>,
    parar: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tic = tokio::time::interval(INTERVALO);
        tic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
        let mut tarefas = Vec::new();
        let mut i = 0u64;
        while !parar.load(Ordering::SeqCst) {
            tic.tick().await;
            let caminho = if i % 2 == 0 { "/" } else { "/saude" };
            // Metade pelo soquete do proxy (o caminho do portal), metade pela porta TCP.
            let via_proxy = proxy.clone().filter(|_| (i / 2) % 2 == 1);
            i += 1;
            let p = placar.clone();
            tarefas.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let r = tokio::time::timeout(PRAZO_REQ, async {
                    match &via_proxy {
                        Some(sock) => get_proxy(sock, porta, caminho).await.map(|s| (s, ())),
                        None => http_bruto(porta, "GET", caminho, &[], None)
                            .await
                            .map(|(s, _)| (s, ())),
                    }
                })
                .await;
                if via_proxy.is_some() {
                    p.via_proxy.fetch_add(1, Ordering::SeqCst);
                }
                let ms = t0.elapsed().as_millis() as u64;
                p.lenta_ms.fetch_max(ms, Ordering::SeqCst);
                p.total.fetch_add(1, Ordering::SeqCst);
                match r {
                    Ok(Ok((s, _))) if (200..400).contains(&s) => {
                        p.ok.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(Ok((s, _))) if s >= 500 => {
                        eprintln!("5xx: {caminho} -> {s}");
                        p.status_5xx.fetch_add(1, Ordering::SeqCst);
                    }
                    // Status 0: a conexão fechou sem resposta.
                    Ok(Ok((0, _))) | Ok(Err(_)) | Err(_) => {
                        eprintln!("erro de conexão: {caminho} -> {r:?}");
                        p.erro_conexao.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(Ok((s, _))) => {
                        eprintln!("status inesperado: {caminho} -> {s}");
                        p.outros.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }
        for t in tarefas {
            let _ = t.await;
        }
    })
}

fn relatar(rotulo: &str, p: &Placar, duracao: Duration, fora: &[Duration]) {
    let total = p.total.load(Ordering::SeqCst);
    eprintln!(
        "{rotulo}: {total} requisições ({} pelo soquete do proxy) em {:.1} s ({:.1} req/s) · ok {} · \
         erro de conexão {} · 5xx {} · outros {} · mais lenta {} ms · do SIGTERM ao /saude do \
         novo, por religada: {:?}",
        p.via_proxy.load(Ordering::SeqCst),
        duracao.as_secs_f64(),
        total as f64 / duracao.as_secs_f64(),
        p.ok.load(Ordering::SeqCst),
        p.erro_conexao.load(Ordering::SeqCst),
        p.status_5xx.load(Ordering::SeqCst),
        p.outros.load(Ordering::SeqCst),
        p.lenta_ms.load(Ordering::SeqCst),
        fora
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn religada_sob_carga_com_soquete_herdado_nao_da_erro_nem_5xx() {
    const NOME: &str = "religada-sob-carga";
    let sock = soquete_proxy_de(NOME);
    let mut m = Mesa::nova(NOME, &ip_cliente_por_soquete(NOME)).await;
    // A mesa sobe um servidor com bind normal; ele sai, e a porta e o soquete do proxy passam a
    // ser do "systemd" (que nunca os fecha).
    assert!(m.srv.sigterm().await.success());
    let porta = m.srv.porta_api;
    let _ = std::fs::remove_file(&sock);
    // Fds altos (como o systemd tem os dele), longe de 3 e 4.
    let mut reserva = Vec::new();
    while reserva.len() < 4 {
        reserva.push(std::fs::File::open("/dev/null").unwrap());
    }
    let systemd = std::net::TcpListener::bind(("127.0.0.1", porta)).unwrap();
    let systemd_proxy = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap());

    let mut atual = subir_herdando(&m, &systemd, &systemd_proxy, "servico-a.log");
    esperar_saude(porta, &mut atual).await;

    let placar = Arc::new(Placar::default());
    let fim_carga = Arc::new(AtomicBool::new(false));
    let inicio = Instant::now();
    let gerador = carga(porta, Some(sock.clone()), placar.clone(), fim_carga.clone());
    tokio::time::sleep(2 * S).await;

    let mut fora = Vec::new();
    for (i, log) in ["servico-b.log", "servico-c.log"].into_iter().enumerate() {
        // Religada como a do systemd: o velho sai por inteiro, só então o novo sobe.
        let t0 = Instant::now();
        parar(atual).await;
        atual = subir_herdando(&m, &systemd, &systemd_proxy, log);
        esperar_saude(porta, &mut atual).await;
        fora.push(t0.elapsed());
        eprintln!(
            "religada {}: {:?} do SIGTERM ao /saude do novo",
            i + 1,
            t0.elapsed()
        );
        tokio::time::sleep(2 * S).await;
    }
    fim_carga.store(true, Ordering::SeqCst);
    gerador.await.unwrap();
    let duracao = inicio.elapsed();
    relatar(
        "religada sob carga (soquete herdado)",
        &placar,
        duracao,
        &fora,
    );

    let log_b = std::fs::read_to_string(m.dir.join("servico-b.log")).unwrap_or_default();
    assert!(
        log_b.contains("interface de consumo: soquete herdado do systemd")
            && log_b.contains("proxy da borda: soquete herdado do systemd"),
        "o servidor não usou os soquetes herdados:\n{log_b}"
    );
    // O arquivo do soquete do proxy é o mesmo do começo (o servidor não o recriou).
    assert_eq!(
        ino,
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap())
    );
    assert!(placar.via_proxy.load(Ordering::SeqCst) > 0);
    let total = placar.total.load(Ordering::SeqCst);
    // ~20 req/s durante a janela toda (folga para máquina carregada).
    assert!(
        total as f64 >= 15.0 * duracao.as_secs_f64(),
        "carga abaixo de 20 req/s: {total} em {duracao:?}"
    );
    assert_eq!(
        placar.erro_conexao.load(Ordering::SeqCst),
        0,
        "erro de conexão na religada"
    );
    assert_eq!(
        placar.status_5xx.load(Ordering::SeqCst),
        0,
        "5xx na religada"
    );
    assert_eq!(placar.ok.load(Ordering::SeqCst), total);

    parar(atual).await;
    drop((systemd, systemd_proxy, reserva));
    let _ = std::fs::remove_file(&sock);
}

/// Contraprova: sem o soquete herdado, a mesma religada leva "conexão recusada".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sem_soquete_herdado_a_religada_recusa_conexao() {
    let mut m = Mesa::nova("religada-sem-soquete", "").await;
    let porta = m.srv.porta_api;
    let atual = m.srv.filho.take().unwrap();

    let placar = Arc::new(Placar::default());
    let fim_carga = Arc::new(AtomicBool::new(false));
    let inicio = Instant::now();
    let gerador = carga(porta, None, placar.clone(), fim_carga.clone());
    tokio::time::sleep(S).await;
    let t0 = Instant::now();
    parar(atual).await;
    let mut novo = subir_normal(&m, "servico-b.log");
    esperar_saude(porta, &mut novo).await;
    let fora = vec![t0.elapsed()];
    tokio::time::sleep(S).await;
    fim_carga.store(true, Ordering::SeqCst);
    gerador.await.unwrap();
    relatar(
        "contraprova (bind normal)",
        &placar,
        inicio.elapsed(),
        &fora,
    );
    assert!(
        placar.erro_conexao.load(Ordering::SeqCst) > 0,
        "a contraprova não viu a porta fechada: o teste não mede a religada"
    );
    parar(novo).await;
}

/// Regressão HTTP 524 em `GET /api/v1/nos/pareamentos` (#106439): quando uma subida com soquetes
/// herdados do systemd demora além da graça (ex.: migração de banco com `VACUUM INTO`), o
/// servidor responde rapidamente `503 servico.iniciando` + `Retry-After: 2` tanto pelo soquete
/// Unix do proxy quanto pela porta TCP (evitando o timeout de 100 s da borda / HTTP 524 e
/// permitindo retry transparente no portal) e, ao concluir, reassume os mesmos soquetes em `200 OK`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subida_lenta_com_soquete_herdado_responde_503_servico_iniciando_sem_timeout() {
    const NOME: &str = "religada-subida-lenta";
    let sock = soquete_proxy_de(NOME);
    let mut m = Mesa::nova(NOME, &ip_cliente_por_soquete(NOME)).await;
    assert!(m.srv.sigterm().await.success());
    let porta = m.srv.porta_api;
    let _ = std::fs::remove_file(&sock);

    let mut reserva = Vec::new();
    while reserva.len() < 4 {
        reserva.push(std::fs::File::open("/dev/null").unwrap());
    }
    let systemd = std::net::TcpListener::bind(("127.0.0.1", porta)).unwrap();
    let systemd_proxy = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap());

    // Simula boot lento (2,5 s) com graça curta (150 ms) para a guarda entrar em ação.
    let mut atual = subir_herdando_env(
        &m,
        &systemd,
        &systemd_proxy,
        "servico-lento.log",
        &[
            ("ORQ_INICIANDO_GRACA_MS", "150"),
            ("ORQ_TESTE_ATRASO_BOOT_MS", "2500"),
        ],
    );

    // 1. Pelo soquete Unix do proxy (caminho real do portal / Cloudflare): responde rápido 503
    //    `servico.iniciando` sem ficar pendurado esperando os 2,5 s do boot.
    let t_proxy = Instant::now();
    let (st_proxy, resp_proxy) = tokio::time::timeout(
        Duration::from_millis(1800),
        http_proxy_bruto(&sock, porta, "GET", "/api/v1/nos/pareamentos"),
    )
    .await
    .expect("GET /api/v1/nos/pareamentos pelo proxy pendurou durante subida lenta")
    .unwrap();
    assert_eq!(st_proxy, 503, "resposta pelo proxy:\n{resp_proxy}");
    assert!(
        t_proxy.elapsed() < Duration::from_millis(1800),
        "resposta 503 demorou demais: {:?}",
        t_proxy.elapsed()
    );
    assert!(
        resp_proxy.contains("Retry-After: 2")
            && resp_proxy.contains("Cache-Control: no-store")
            && resp_proxy.contains(r#""codigo":"servico.iniciando""#)
            && resp_proxy.contains(r#""pode_repetir":true"#),
        "cabeçalhos ou JSON inesperados pelo proxy:\n{resp_proxy}"
    );

    // 2. Pela porta TCP local: mesma resposta 503 `servico.iniciando`.
    let (st_tcp, resp_tcp) = tokio::time::timeout(
        Duration::from_millis(1500),
        http_tcp_bruto(porta, "GET", "/api/v1/nos/pareamentos"),
    )
    .await
    .expect("GET /api/v1/nos/pareamentos por TCP pendurou durante subida lenta")
    .unwrap();
    assert_eq!(st_tcp, 503, "resposta TCP:\n{resp_tcp}");
    assert!(
        resp_tcp.contains(r#""codigo":"servico.iniciando""#),
        "JSON inesperado por TCP:\n{resp_tcp}"
    );

    // 3. HEAD recebe 503 sem corpo (RFC 9110).
    let (st_head, resp_head) = tokio::time::timeout(
        Duration::from_millis(1500),
        http_tcp_bruto(porta, "HEAD", "/saude"),
    )
    .await
    .expect("HEAD /saude pendurou durante subida lenta")
    .unwrap();
    assert_eq!(st_head, 503, "resposta HEAD:\n{resp_head}");
    let corpo_head = resp_head.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    assert!(
        corpo_head.is_empty(),
        "HEAD não deve enviar corpo: {corpo_head:?}"
    );

    // 4. Quando o boot conclui, os mesmos soquetes passam a atender o servidor real (200 OK).
    esperar_saude(porta, &mut atual).await;
    let st_pos_proxy = get_proxy(&sock, porta, "/saude").await.unwrap();
    assert_eq!(st_pos_proxy, 200, "proxy deve voltar a 200 após o boot");
    let (st_pareamentos_pos, _) = http_proxy_bruto(&sock, porta, "GET", "/api/v1/nos/pareamentos")
        .await
        .unwrap();
    assert_eq!(
        st_pareamentos_pos, 401,
        "rota autenticada deve voltar a ser servida pelo axum real (401 sem credencial), não 503"
    );
    assert_eq!(
        ino,
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sock).unwrap()),
        "o soquete Unix herdado não pode ser recriado"
    );

    parar(atual).await;
    let log = std::fs::read_to_string(m.dir.join("servico-lento.log")).unwrap_or_default();
    assert!(
        log.contains("respondendo 503 servico.iniciando nos soquetes herdados")
            && log.contains("guarda de inicialização encerrada após"),
        "log de guarda ausente:\n{log}"
    );

    drop((systemd, systemd_proxy, reserva));
    let _ = std::fs::remove_file(&sock);
}
