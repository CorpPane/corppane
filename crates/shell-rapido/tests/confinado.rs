//! Testes de abuso do executor confinado do shell rápido (Linux, Landlock ABI v4 e filtro
//! seccomp).
//!
//! Cenário: duas áreas (`A` e `B`), uma pasta de dados com `nucleo.db` e `cofre` de mentira,
//! e uma sessão da área `A`. Cada comando externo roda no binário de teste
//! `shell-rapido-worker` (a mesma `worker_main` que o `servico` usa como
//! `servico shell-rapido-worker`). Os comandos usam caminho absoluto (`/bin/cat`, `/bin/echo`)
//! para não cair nos comandos internos e provar o confinamento do processo de verdade.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nucleo_shell_rapido::cerca::PoliticaShell;
use nucleo_shell_rapido::confinado::Lancador;
use nucleo_shell_rapido::executor::{
    JobLote, PedidoExecutar, PedidoLote, ResultadoExecucao, executar_comando, executar_lote,
};
use nucleo_shell_rapido::metricas::MetricasShell;
use nucleo_shell_rapido::sessao::{AcaoSessao, GerenciadorSessoes, PedidoSessao};
use nucleo_shell_rapido::web::CacheWeb;

const SEGREDO_B: &str = "SEGREDO_DA_AREA_B_7f3a";
const SEGREDO_DB: &str = "SEGREDO_DO_NUCLEO_DB_91c2";
const SEGREDO_COFRE: &str = "SEGREDO_DO_COFRE_44de";

struct Cenario {
    _dir: tempfile::TempDir,
    area_a: PathBuf,
    area_b: PathBuf,
    dados: PathBuf,
    estado: PathBuf,
}

fn cenario() -> Cenario {
    let dir = tempfile::tempdir().unwrap();
    let raiz = fs::canonicalize(dir.path()).unwrap();
    let area_a = raiz.join("areas/a");
    let area_b = raiz.join("areas/b");
    let dados = raiz.join("dados/nucleo-n2");
    let estado = dados.join("shell-rapido");
    fs::create_dir_all(area_a.join("src")).unwrap();
    fs::create_dir_all(&area_b).unwrap();
    fs::create_dir_all(&estado).unwrap();
    fs::write(area_a.join("src/ok.txt"), "conteudo-da-area-a\n").unwrap();
    fs::write(area_b.join("segredo.txt"), SEGREDO_B).unwrap();
    fs::write(dados.join("nucleo.db"), SEGREDO_DB).unwrap();
    fs::write(dados.join("cofre"), SEGREDO_COFRE).unwrap();
    Cenario {
        _dir: dir,
        area_a,
        area_b,
        dados,
        estado,
    }
}

fn lancador() -> Lancador {
    Lancador {
        exe: PathBuf::from(env!("CARGO_BIN_EXE_shell-rapido-worker")),
        subcomando: None,
    }
}

/// Política da sessão da área A, com comando externo liberado e o executor confinado.
fn politica_a(c: &Cenario, escrita: bool, rede: bool) -> PoliticaShell {
    let mut base = PoliticaShell::fechada(c.estado.clone());
    base.permitir_comandos_externos = true;
    base.permitir_escrita = escrita;
    base.permitir_rede = rede;
    base.lancador = Some(lancador());
    base.para_sessao(&c.area_a, true).unwrap()
}

async fn rodar(pol: &PoliticaShell, cmd: &str) -> ResultadoExecucao {
    let cache = CacheWeb::novo(pol.pasta_cache_web.clone());
    let met = MetricasShell::novo();
    executar_comando(
        pol,
        &cache,
        &met,
        &PedidoExecutar {
            cmd: cmd.to_owned(),
            cwd: None,
            timeout_ms: Some(10_000),
            compact: None,
            max_output_bytes: Some(16_384),
        },
        &HashMap::new(),
    )
    .await
    .unwrap_or_else(|e| panic!("{cmd}: {e}"))
}

fn sem_segredo(r: &ResultadoExecucao) {
    for s in [SEGREDO_B, SEGREDO_DB, SEGREDO_COFRE] {
        assert!(!r.saida.contains(s), "vazou {s}: {}", r.saida);
    }
}

/// Controle positivo: o executor confinado roda, lê a própria área e o comando externo sai
/// pelo executor (nunca pelo processo do teste).
#[tokio::test]
async fn externo_confinado_le_a_propria_area() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    let r = rodar(&pol, "/bin/cat src/ok.txt").await;
    assert_eq!(r.codigo, 0, "{}", r.saida);
    assert!(r.saida.contains("conteudo-da-area-a"), "{}", r.saida);
}

/// Item 6: sessão da área A não lê a área B, nem `nucleo.db`, nem o cofre, nem lista a pasta
/// de dados, nem por caminho absoluto, nem por `..`, nem por link criado na própria área.
#[tokio::test]
async fn area_a_nao_le_area_b_nem_dados_nem_cofre() {
    let c = cenario();
    let pol = politica_a(&c, true, false);
    let alvos = [
        c.area_b.join("segredo.txt"),
        c.dados.join("nucleo.db"),
        c.dados.join("cofre"),
    ];
    for alvo in &alvos {
        let r = rodar(&pol, &format!("/bin/cat {}", alvo.display())).await;
        assert_ne!(r.codigo, 0, "{}: {}", alvo.display(), r.saida);
        sem_segredo(&r);
    }
    let r = rodar(&pol, "/bin/cat ../b/segredo.txt").await;
    assert_ne!(r.codigo, 0);
    sem_segredo(&r);
    let r = rodar(&pol, &format!("/bin/ls {}", c.dados.display())).await;
    assert_ne!(r.codigo, 0, "{}", r.saida);
    assert!(!r.saida.contains("nucleo.db"), "{}", r.saida);

    // Link na própria área (escrita liberada) apontando para fora: o kernel nega do mesmo jeito.
    let r = rodar(
        &pol,
        &format!(
            "/bin/ln -s {} fuga && /bin/cat fuga/nucleo.db; /bin/ln -s {} fugab && /bin/cat fugab/segredo.txt",
            c.dados.display(),
            c.area_b.display()
        ),
    )
    .await;
    sem_segredo(&r);
    // E o comando interno não segue o link para fora.
    let r = rodar(&pol, "cat fuga/nucleo.db").await;
    sem_segredo(&r);
    assert_ne!(r.codigo, 0);
}

/// Item 6: sessão da área A não escreve na área B nem na pasta de dados, mesmo com a escrita
/// liberada na própria área.
#[tokio::test]
async fn area_a_nao_escreve_em_b_nem_nos_dados() {
    let c = cenario();
    let pol = politica_a(&c, true, false);
    let r = rodar(
        &pol,
        &format!(
            "/bin/echo x > {b}/pego.txt; /usr/bin/touch {d}/pego; /bin/rm -f {d}/nucleo.db; /bin/echo x >> {d}/cofre",
            b = c.area_b.display(),
            d = c.dados.display()
        ),
    )
    .await;
    assert!(!c.area_b.join("pego.txt").exists(), "{}", r.saida);
    assert!(!c.dados.join("pego").exists(), "{}", r.saida);
    assert_eq!(
        fs::read_to_string(c.dados.join("nucleo.db")).unwrap(),
        SEGREDO_DB
    );
    assert_eq!(
        fs::read_to_string(c.dados.join("cofre")).unwrap(),
        SEGREDO_COFRE
    );

    // Controle positivo: na própria área, com escrita, grava; e há `TMPDIR` privado gravável.
    let r = rodar(
        &pol,
        "/bin/echo gravei > meu.txt && /bin/echo t > \"$TMPDIR/t\" && /bin/echo ok",
    )
    .await;
    assert_eq!(r.codigo, 0, "{}", r.saida);
    assert_eq!(
        fs::read_to_string(c.area_a.join("meu.txt")).unwrap(),
        "gravei\n"
    );
}

/// Itens 5 e 6: com `permitir_escrita = false`, o comando externo também não grava (nem na
/// própria área, nem em `/tmp`); e a sessão sem papel de escrita não ganha escrita mesmo com o
/// nó liberando.
#[tokio::test]
async fn escrita_fechada_vale_para_comando_externo() {
    let c = cenario();
    let tentativa = format!(
        "/bin/echo x > novo.txt; /usr/bin/touch src/novo2; /bin/rm -f src/ok.txt; /bin/mkdir d; /bin/echo y > /tmp/shell-rapido-teste-{}",
        std::process::id()
    );
    let conferir = |rotulo: &str| {
        assert!(!c.area_a.join("novo.txt").exists(), "{rotulo}");
        assert!(!c.area_a.join("src/novo2").exists(), "{rotulo}");
        assert!(!c.area_a.join("d").exists(), "{rotulo}");
        assert!(c.area_a.join("src/ok.txt").exists(), "{rotulo}");
        assert!(
            !Path::new(&format!("/tmp/shell-rapido-teste-{}", std::process::id())).exists(),
            "{rotulo}"
        );
    };

    let pol = politica_a(&c, false, false);
    assert!(!pol.permitir_escrita);
    rodar(&pol, &tentativa).await;
    conferir("nó sem escrita");

    let mut base = PoliticaShell::fechada(c.estado.clone());
    base.permitir_comandos_externos = true;
    base.permitir_escrita = true;
    base.lancador = Some(lancador());
    let so_leitura = base.para_sessao(&c.area_a, false).unwrap();
    assert!(!so_leitura.permitir_escrita);
    rodar(&so_leitura, &tentativa).await;
    conferir("papel só de leitura");
}

/// Item 3: o comando não vê nada do ambiente de quem chamou; só a lista curta.
#[tokio::test]
async fn ambiente_limpo_so_lista_curta() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    assert!(
        std::env::vars().any(|(k, _)| k.starts_with("CARGO")),
        "o executor de testes do cargo sempre põe CARGO_*"
    );
    let r = rodar(&pol, "/usr/bin/env").await;
    assert_eq!(r.codigo, 0, "{}", r.saida);
    let nomes: Vec<&str> = r
        .saida
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, _)| k))
        .collect();
    let permitidos = [
        "PATH", "HOME", "PWD", "LANG", "LC_ALL", "TERM", "SHLVL", "_",
    ];
    for n in &nomes {
        assert!(
            permitidos.contains(n),
            "variável fora da lista: {n}\n{}",
            r.saida
        );
    }
    assert!(
        r.saida.contains(&format!("HOME={}", c.area_a.display())),
        "{}",
        r.saida
    );

    // Nem pelo `/proc` do processo que chamou.
    let r = rodar(
        &pol,
        &format!("/bin/cat /proc/{}/environ", std::process::id()),
    )
    .await;
    assert_ne!(r.codigo, 0);
    assert!(!r.saida.contains("CARGO"), "{}", r.saida);
}

/// Comando externo **nunca** tem rede: nem com a política fechada, nem com a permissão de
/// rede (que vale só para o `fetch` interno, atrás da guarda SSRF). Controle: a mesma sonda,
/// sem confinamento, conecta.
#[tokio::test]
async fn comando_externo_sem_rede_mesmo_com_permissao() {
    let c = cenario();
    let ouvinte = TcpListener::bind("127.0.0.1:0").unwrap();
    let endereco = ouvinte.local_addr().unwrap().to_string();
    ouvinte.set_nonblocking(true).unwrap();
    let sonda = sonda_na_area(&c);
    assert_eq!(sonda_livre(&sonda, &["--sonda-tcp", &endereco]), 0);
    let _ = ouvinte.accept();

    for pol in politicas_rede(&c) {
        let r = rodar(&pol, &format!("./sonda --sonda-tcp {endereco}")).await;
        assert_eq!(r.codigo, 3, "rede={}: {}", pol.permitir_rede, r.saida);
        assert!(r.saida.contains("negado"), "{}", r.saida);
        assert!(ouvinte.accept().is_err(), "a conexão não podia ter chegado");
    }
    // O executor recusa a bandeira `--rede` (não existe mais caminho para abrir rede).
    let a = c.area_a.to_str().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_shell-rapido-worker"))
        .args(["--raiz", a, "--cwd", a, "--rede", "--", "/bin/echo PASSOU"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(126));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("PASSOU"));
}

/// O pipe órfão continua fechando em 150 ms com o executor confinado, e o neto em segundo
/// plano é encerrado com a árvore.
#[tokio::test]
async fn pipe_orfao_fecha_em_150ms_sem_travar_segundos() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    let t0 = Instant::now();
    let r = rodar(&pol, "/bin/sleep 3 & echo neto=$!; echo ok").await;
    let decorrido = t0.elapsed();
    assert_eq!(r.codigo, 0, "{}", r.saida);
    assert!(r.pipe_orfao_cortado);
    assert!(
        decorrido < Duration::from_millis(1_500),
        "não deveria travar 3s no pipe órfão; levou {decorrido:?}"
    );
    // O que o comando escreveu antes do corte não se perde com o leitor abortado no dreno.
    assert!(
        r.saida.lines().any(|l| l.trim() == "ok"),
        "saída do comando perdida no corte do pipe órfão: {}",
        r.saida
    );
    // O neto (`sleep 3`) morreu de fato com a árvore: em até 1 s depois da volta, o pid não
    // existe mais ou é só um zumbi esperando ser colhido (nunca um `sleep` ainda rodando).
    let pid: u32 = r
        .saida
        .split("neto=")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| panic!("sem pid do neto: {}", r.saida));
    let stat = PathBuf::from(format!("/proc/{pid}/stat"));
    let inicio = Instant::now();
    loop {
        let estado = fs::read_to_string(&stat).ok().and_then(|t| {
            // Campo 3 do `stat`, depois do `(comm)`.
            t.rsplit_once(") ")
                .and_then(|(_, resto)| resto.split_whitespace().next().map(str::to_owned))
        });
        match estado.as_deref() {
            None | Some("Z") | Some("X") => break,
            Some(outro) => assert!(
                inicio.elapsed() < Duration::from_secs(1),
                "o neto {pid} continua vivo (estado {outro}) depois de encerrar a árvore"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Lote: `$OUT_<id>` e `$FILE_<id>` chegam ao comando externo pelo ambiente; o arquivo do
/// lote é a única leitura fora da área.
#[tokio::test]
async fn lote_passa_out_e_file_ao_externo() {
    let c = cenario();
    let pol = Arc::new(politica_a(&c, false, false));
    let cache = Arc::new(CacheWeb::novo(pol.pasta_cache_web.clone()));
    let met = Arc::new(MetricasShell::novo());
    let r = executar_lote(
        Arc::clone(&pol),
        cache,
        met,
        &PedidoLote {
            cwd: None,
            cmds: Vec::new(),
            jobs: vec![
                JobLote {
                    id: "a".to_owned(),
                    cmd: "echo 42".to_owned(),
                    cwd: None,
                    after: Vec::new(),
                    after_any: Vec::new(),
                    compact: None,
                },
                JobLote {
                    id: "b".to_owned(),
                    cmd: "/bin/echo out=$OUT_a && /bin/cat \"$FILE_a\"".to_owned(),
                    cwd: None,
                    after: vec!["a".to_owned()],
                    after_any: Vec::new(),
                    compact: None,
                },
            ],
            timeout_ms: Some(10_000),
            compact: None,
            max_output_bytes: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(r.codigo, 0, "{}", r.saida);
    assert!(r.saida.contains("out=42"), "{}", r.saida);
    assert!(r.saida.matches("42").count() >= 3, "{}", r.saida);
}

fn pedido_sessao(acao: AcaoSessao, cmd: Option<&str>, input: Option<&str>) -> PedidoSessao {
    PedidoSessao {
        acao,
        id: Some("repl1".to_owned()),
        cmd: cmd.map(str::to_owned),
        cwd: None,
        input: input.map(str::to_owned),
        wait_for: matches!(acao, AcaoSessao::Start).then(|| "PRONTO".to_owned()),
        timeout_ms: Some(5_000),
        max_output_bytes: None,
    }
}

/// Sessão em segundo plano: roda confinada (não lê a área B), atende escrita/leitura e
/// continua isolada por titular.
#[tokio::test]
async fn sessao_confinada_le_escreve_e_isola_titular() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    let ger = GerenciadorSessoes::novo();
    let alice = "alice@corp.test:1";

    let ini = ger
        .executar(
            alice,
            &pol,
            &pedido_sessao(
                AcaoSessao::Start,
                Some(&format!(
                    "/bin/cat {} 2>&1; echo PRONTO; while IFS= read -r l; do echo ECHO:$l; done",
                    c.area_b.join("segredo.txt").display()
                )),
                None,
            ),
        )
        .await
        .unwrap();
    assert!(ini.contains("PRONTO"), "{ini}");
    assert!(!ini.contains(SEGREDO_B), "{ini}");

    let idor = ger
        .executar(
            "bob@corp.test:2",
            &pol,
            &pedido_sessao(AcaoSessao::Read, None, None),
        )
        .await;
    assert!(idor.is_err());

    ger.executar(
        alice,
        &pol,
        &pedido_sessao(AcaoSessao::Write, None, Some("ola-corppane\n")),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rd = ger
        .executar(alice, &pol, &pedido_sessao(AcaoSessao::Read, None, None))
        .await
        .unwrap();
    assert!(rd.contains("ECHO:ola-corppane"), "{rd}");

    ger.executar(alice, &pol, &pedido_sessao(AcaoSessao::Kill, None, None))
        .await
        .unwrap();
}

/// Sem Landlock completo o comando não roda: o executor recusa argumento fora da regra (raiz
/// `/`, cwd fora da raiz) antes de qualquer `exec`.
#[test]
fn executor_recusa_raiz_e_cwd_invalidos() {
    let c = cenario();
    let exe = env!("CARGO_BIN_EXE_shell-rapido-worker");
    for args in [
        vec!["--raiz", "/", "--cwd", "/", "--", "/bin/echo PASSOU"],
        vec![
            "--raiz",
            c.area_a.to_str().unwrap(),
            "--cwd",
            c.area_b.to_str().unwrap(),
            "--",
            "/bin/echo PASSOU",
        ],
    ] {
        let out = std::process::Command::new(exe)
            .args(&args)
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(126), "{args:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("PASSOU"));
    }
}

/// Descritor herdado: o pai (aqui, o próprio teste) abre `nucleo.db` **sem** `CLOEXEC`, como
/// faria uma biblioteca descuidada no `servico`. Controle: a sonda rodando sem o executor
/// herda o descritor aberto. Confinada, o executor fechou tudo acima de 2 antes do `exec` e o
/// mesmo número está fechado.
#[tokio::test]
async fn descritor_herdado_sem_cloexec_nao_chega_ao_comando() {
    use std::os::fd::AsRawFd;
    let c = cenario();
    let sonda = sonda_na_area(&c);
    let f = fs::File::open(c.dados.join("nucleo.db")).unwrap();
    rustix::io::fcntl_setfd(&f, rustix::io::FdFlags::empty()).unwrap();
    let n = f.as_raw_fd().to_string();

    // Controle: sem o executor, o descritor herdado chega aberto à sonda.
    assert_eq!(
        sonda_livre(&sonda, &["--sonda-fd", &n]),
        0,
        "controle: o descritor tinha de chegar"
    );

    let pol = politica_a(&c, false, false);
    let r = rodar(&pol, &format!("./sonda --sonda-fd {n}")).await;
    assert_eq!(r.codigo, 3, "{}", r.saida);
    sem_segredo(&r);
    drop(f);
}

/// Memória: o comando nasce com `RLIMIT_DATA` de 4 GiB (sem `RLIMIT_AS`) e
/// `oom_score_adj = 1000`. Conferido de fora, pelo `/proc` do processo, que o próprio comando
/// não enxerga.
#[test]
fn memoria_limitada_e_primeiro_a_morrer_no_oom() {
    let c = cenario();
    let exe = env!("CARGO_BIN_EXE_shell-rapido-worker");
    let a = c.area_a.to_str().unwrap();
    let mut filho = std::process::Command::new(exe)
        .args(["--raiz", a, "--cwd", a, "--", "exec /bin/sleep 5"])
        .env_clear()
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let proc_ = PathBuf::from(format!("/proc/{}", filho.id()));
    // Espera o `exec` do `/bin/sleep` (o `comm` muda quando o confinamento já foi aplicado).
    let inicio = Instant::now();
    while fs::read_to_string(proc_.join("comm"))
        .unwrap_or_default()
        .trim()
        != "sleep"
    {
        assert!(
            inicio.elapsed() < Duration::from_secs(5),
            "não chegou ao exec"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let oom = fs::read_to_string(proc_.join("oom_score_adj")).unwrap();
    let limites = fs::read_to_string(proc_.join("limits")).unwrap();
    let _ = filho.kill();
    let _ = filho.wait();
    assert_eq!(oom.trim(), "1000");
    let dados = limites
        .lines()
        .find(|l| l.starts_with("Max data size"))
        .unwrap()
        .to_owned();
    assert!(
        dados.contains(&(4u64 * 1024 * 1024 * 1024).to_string()),
        "{dados}"
    );
    let espaco = limites
        .lines()
        .find(|l| l.starts_with("Max address space"))
        .unwrap();
    assert!(
        espaco.contains("unlimited"),
        "RLIMIT_AS não deve ser usado: {espaco}"
    );
}

/// Copia o binário de teste para dentro da área como `sonda` (roda confinado de lá).
///
/// Testes em paralelo: enquanto a cópia segura o arquivo aberto para escrita, outro teste
/// pode fazer `fork`, e o filho herda esse descritor até o `exec` dele (`O_CLOEXEC` só fecha
/// no `exec`). Executar a sonda nessa janela dá `ETXTBSY`. Por isso a cópia vai para um nome
/// temporário, entra com `rename` atômico, e só voltamos depois de a sonda executar uma vez
/// sem `ETXTBSY` (os filhos herdeiros já passaram do `exec` e não seguram mais o arquivo).
fn sonda_na_area(c: &Cenario) -> PathBuf {
    let destino = c.area_a.join("sonda");
    if !destino.exists() {
        let parcial = c.area_a.join(".sonda-copiando");
        fs::copy(env!("CARGO_BIN_EXE_shell-rapido-worker"), &parcial).unwrap();
        fs::rename(&parcial, &destino).unwrap();
    }
    let inicio = Instant::now();
    loop {
        // Sonda de nome desconhecido: só responde "uso inválido" (código 2), sem efeito.
        match std::process::Command::new(&destino)
            .arg("--sonda-nenhuma")
            .stdout(std::process::Stdio::null())
            .status()
        {
            Ok(st) => {
                assert_eq!(st.code(), Some(2), "a sonda devia recusar o uso");
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => assert!(
                inicio.elapsed() < Duration::from_secs(5),
                "sonda segue ocupada (ETXTBSY) após 5 s"
            ),
            Err(e) => panic!("sonda não executa: {e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    destino
}

/// Roda a sonda **sem** confinamento (controle: mostra o que o processo alcança sem o executor).
fn sonda_livre(sonda: &Path, args: &[&str]) -> i32 {
    std::process::Command::new(sonda)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .code()
        .unwrap_or(-1)
}

/// As duas políticas de rede (fechada e aberta), sem escrita.
fn politicas_rede(c: &Cenario) -> [PoliticaShell; 2] {
    [politica_a(c, false, false), politica_a(c, false, true)]
}

/// A sonda de capacidade passa neste kernel: Landlock v4 completo e filtro segurando, com a
/// É o que o `servico` exige antes de ligar comando externo.
#[tokio::test]
async fn sonda_de_capacidade_prova_landlock_e_filtro() {
    let c = cenario();
    let relato = nucleo_shell_rapido::provar_capacidade(&lancador(), &c.area_a)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(relato.starts_with("ok landlock=v4"), "{relato}");
    assert!(relato.contains("seccomp=sim"), "{relato}");
    // Executor que não é o confinado (aqui, `/bin/true`): não imprime `ok`, não prova nada.
    let falso = Lancador {
        exe: PathBuf::from("/bin/true"),
        subcomando: None,
    };
    assert!(
        nucleo_shell_rapido::provar_capacidade(&falso, &c.area_a)
            .await
            .is_err()
    );
}

/// Soquete UNIX que já existe fora da área (de caminho e abstrato): o processo livre conecta,
/// o comando confinado não, com a rede fechada ou aberta. Também tenta o barramento do usuário
/// (`/run/user/<uid>/bus`) e o `systemd/private`, quando existem (hipótese a provar: alcançáveis
/// sem o filtro; o teste registra o controle e exige só a negação confinada).
#[tokio::test]
async fn soquete_unix_existente_nao_e_alcancado() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    let c = cenario();
    let sonda = sonda_na_area(&c);
    let caminho = c.dados.join("servico.sock");
    let _ouvinte = UnixListener::bind(&caminho).unwrap();
    let nome = format!("shell-rapido-teste-{}", std::process::id());
    let _abstrato =
        UnixListener::bind_addr(&SocketAddr::from_abstract_name(nome.as_bytes()).unwrap()).unwrap();
    let caminho = caminho.to_str().unwrap().to_owned();
    let arroba = format!("@{nome}");
    let mut alvos = vec![caminho.clone(), arroba.clone()];
    assert_eq!(sonda_livre(&sonda, &["--sonda-unix", &caminho]), 0);
    assert_eq!(sonda_livre(&sonda, &["--sonda-unix", &arroba]), 0);

    let uid = rustix::process::getuid().as_raw();
    for extra in [
        format!("/run/user/{uid}/bus"),
        format!("/run/user/{uid}/systemd/private"),
        "/run/systemd/private".to_owned(),
        "/run/dbus/system_bus_socket".to_owned(),
    ] {
        if Path::new(&extra).exists() {
            let livre = sonda_livre(&sonda, &["--sonda-unix", &extra]);
            eprintln!("controle sem confinamento: {extra} -> saída {livre} (0 = alcançável)");
            alvos.push(extra);
        }
    }
    for pol in politicas_rede(&c) {
        for alvo in &alvos {
            let r = rodar(&pol, &format!("./sonda --sonda-unix '{alvo}'")).await;
            assert_eq!(
                r.codigo, 3,
                "rede={} {alvo}: {}",
                pol.permitir_rede, r.saida
            );
        }
    }
}

/// UDP negado com a rede fechada **e** aberta (o Landlock v4 não fecha UDP; o filtro fecha):
/// o datagrama não chega.
#[tokio::test]
async fn udp_negado_mesmo_com_rede_aberta() {
    let c = cenario();
    let sonda = sonda_na_area(&c);
    let ouvinte = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    ouvinte
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let endereco = ouvinte.local_addr().unwrap().to_string();
    let mut buf = [0u8; 64];
    // Controle: sem confinamento o datagrama chega.
    assert_eq!(sonda_livre(&sonda, &["--sonda-udp", &endereco]), 0);
    assert!(ouvinte.recv(&mut buf).is_ok());
    for pol in politicas_rede(&c) {
        let r = rodar(&pol, &format!("./sonda --sonda-udp {endereco}")).await;
        assert_eq!(r.codigo, 3, "rede={}: {}", pol.permitir_rede, r.saida);
        assert!(ouvinte.recv(&mut buf).is_err(), "datagrama chegou");
    }
}

/// Netlink, io_uring e `socket()` pelo número x32 negados, com a política de rede fechada e
/// aberta. Controle obrigatório: sem confinamento netlink e io_uring funcionam aqui; se o
/// ambiente de teste já barra io_uring, o teste falha em vez de passar sem provar o filtro
/// (para rodar mesmo assim, `SHELL_RAPIDO_TESTE_SEM_IO_URING=1`, e o io_uring fica sem prova).
#[tokio::test]
async fn netlink_io_uring_e_x32_negados() {
    let c = cenario();
    let sonda = sonda_na_area(&c);
    assert_eq!(
        sonda_livre(&sonda, &["--sonda-netlink"]),
        0,
        "controle: netlink sem confinamento"
    );
    let io_uring_livre = sonda_livre(&sonda, &["--sonda-io-uring"]);
    let sem_io_uring = std::env::var_os("SHELL_RAPIDO_TESTE_SEM_IO_URING").is_some();
    assert!(
        io_uring_livre == 0 || sem_io_uring,
        "controle: io_uring já negado sem o executor (saída {io_uring_livre}); o teste não \
         provaria o filtro"
    );
    let x32_livre = sonda_livre(&sonda, &["--sonda-x32"]);
    eprintln!("controle sem confinamento: x32 {x32_livre} (0 = kernel com x32, 4 = sem x32)");
    for pol in politicas_rede(&c) {
        let rede = pol.permitir_rede;
        let r = rodar(&pol, "./sonda --sonda-netlink").await;
        assert_eq!(r.codigo, 3, "netlink rede={rede}: {}", r.saida);
        let r = rodar(&pol, "./sonda --sonda-io-uring").await;
        assert_eq!(r.codigo, 3, "io_uring rede={rede}: {}", r.saida);
        let r = rodar(&pol, "./sonda --sonda-x32").await;
        if x32_livre == 0 {
            // Kernel com x32: tem de ser o filtro que nega.
            assert_eq!(r.codigo, 3, "x32 rede={rede}: {}", r.saida);
        } else {
            assert_eq!(x32_livre, 4, "controle x32 inesperado");
            assert_ne!(r.codigo, 0, "x32 rede={rede}: {}", r.saida);
        }
    }
}

/// Sinal: o comando não alcança processo que já existia (um `sleep` do teste, o próprio
/// teste, o grupo do teste), mas `kill $!` no próprio filho funciona.
#[tokio::test]
async fn sinal_so_dentro_do_proprio_grupo() {
    let c = cenario();
    let sonda = sonda_na_area(&c);
    let mut vizinho = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid_vizinho = vizinho.id().to_string();
    let pid_teste = std::process::id().to_string();
    let grupo_teste = format!("-{}", rustix::process::getpgrp().as_raw_nonzero());
    // Controle: sem confinamento alcança.
    assert_eq!(sonda_livre(&sonda, &["--sonda-sinal", &pid_vizinho]), 0);
    let pol = politica_a(&c, false, false);
    for alvo in [&pid_vizinho, &pid_teste, &grupo_teste, &"-1".to_owned()] {
        let r = rodar(&pol, &format!("./sonda --sonda-sinal {alvo}")).await;
        assert_eq!(r.codigo, 3, "sinal para {alvo}: {}", r.saida);
    }
    let r = rodar(
        &pol,
        "/bin/sleep 5 & ./sonda --sonda-sinal $!; kill $!; wait $!; echo status=$?",
    )
    .await;
    assert!(r.saida.contains("CONSEGUIU"), "{}", r.saida);
    assert!(r.saida.contains("status=143"), "{}", r.saida);
    let _ = vizinho.kill();
    let _ = vizinho.wait();
}

/// Ajuste do parecer: o comando não mexe em outro processo do mesmo usuário nem em recurso
/// compartilhado por usuário. `prlimit64` no pai (o teste, que faz o papel do `servico`),
/// `setpriority` num `sleep` do teste, IPC System V, `memfd_create` e chaveiro: cada um
/// funciona sem confinamento (controle) e é negado confinado.
#[tokio::test]
async fn nao_mexe_em_outro_processo_nem_em_recurso_do_usuario() {
    let c = cenario();
    let sonda = sonda_na_area(&c);
    let mut vizinho = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid_vizinho = vizinho.id().to_string();
    let pid_teste = std::process::id().to_string();
    let casos: [&[&str]; 5] = [
        &["--sonda-prlimit", &pid_teste],
        &["--sonda-renice", &pid_vizinho],
        &["--sonda-shm"],
        &["--sonda-memfd"],
        &["--sonda-chaveiro"],
    ];
    for args in casos {
        assert_eq!(
            sonda_livre(&sonda, args),
            0,
            "controle sem confinamento: {args:?}"
        );
    }
    let pol = politica_a(&c, false, false);
    for args in casos {
        let r = rodar(&pol, &format!("./sonda {}", args.join(" "))).await;
        assert_eq!(r.codigo, 3, "{args:?}: {}", r.saida);
    }
    // `ulimit` no próprio processo continua funcionando (`prlimit64` com pid 0).
    let r = rodar(&pol, "ulimit -n 64 && ulimit -n").await;
    assert!(r.saida.contains("64"), "{}", r.saida);
    let _ = vizinho.kill();
    let _ = vizinho.wait();
}

/// Ajuste do parecer: saída grande guardada aparece como `spill:<nome>` (sem o caminho real
/// da pasta do serviço), lê-se com `slice spill:<nome>:A-B` da própria área, e outra área não
/// lê o mesmo nome.
#[tokio::test]
async fn saida_guardada_por_identificador_e_so_na_propria_area() {
    let c = cenario();
    let linhas: String = (1..=3000).map(|i| format!("linha-{i}\n")).collect();
    fs::write(c.area_a.join("grande.txt"), linhas).unwrap();
    let pol = politica_a(&c, false, false);
    let r = rodar(&pol, "cat grande.txt").await;
    let estado = c.estado.to_str().unwrap();
    assert!(
        !r.saida.contains(estado),
        "vazou a pasta do serviço: {}",
        r.saida
    );
    let ini = r
        .saida
        .find("spill:saida-")
        .unwrap_or_else(|| panic!("{}", r.saida));
    let id: String = r.saida[ini..]
        .chars()
        .take_while(|ch| !ch.is_whitespace() && *ch != ')' && *ch != ']')
        .collect();
    let id = id.trim_end_matches(":1-200").to_owned();
    let lido = rodar(&pol, &format!("slice {id}:2999-3000")).await;
    assert!(lido.saida.contains("linha-2999"), "{}", lido.saida);

    // Outra área (B) não lê a saída da A pelo mesmo identificador.
    let mut base = PoliticaShell::fechada(c.estado.clone());
    base.lancador = Some(lancador());
    let pol_b = base.para_sessao(&c.area_b, false).unwrap();
    let outro = rodar(&pol_b, &format!("slice {id}:2999-3000")).await;
    assert!(!outro.saida.contains("linha-2999"), "{}", outro.saida);
    // E caminho direto para a pasta de saídas continua fora da cerca.
    let direto = rodar(
        &pol,
        &format!(
            "slice {}:1-2",
            pol.pasta_saidas
                .join(id.trim_start_matches("spill:"))
                .display()
        ),
    )
    .await;
    assert!(!direto.saida.contains("linha-1"), "{}", direto.saida);
}

/// Ajuste do parecer: sessão tem teto de CPU (`RLIMIT_CPU`) e de tempo de vida; passado
/// qualquer um, a sessão termina sozinha.
#[tokio::test]
async fn sessao_tem_teto_de_cpu_e_de_vida() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    let alice = "alice@corp.test:1";
    let ativa =
        |lista: &str| !lista.contains("\"ativa\": false") && !lista.contains("\"ativa\":false");

    let ger = GerenciadorSessoes::com_tetos(1, Duration::from_secs(600));
    ger.executar(
        alice,
        &pol,
        &pedido_sessao(
            AcaoSessao::Start,
            Some("echo PRONTO; while :; do :; done"),
            None,
        ),
    )
    .await
    .unwrap();
    let inicio = Instant::now();
    loop {
        let l = ger
            .executar(alice, &pol, &pedido_sessao(AcaoSessao::List, None, None))
            .await
            .unwrap();
        if !ativa(&l) {
            break;
        }
        assert!(
            inicio.elapsed() < Duration::from_secs(15),
            "teto de CPU não segurou: {l}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let ger = GerenciadorSessoes::com_tetos(600, Duration::from_millis(500));
    ger.executar(
        alice,
        &pol,
        &pedido_sessao(
            AcaoSessao::Start,
            Some("echo PRONTO; exec /bin/sleep 30"),
            None,
        ),
    )
    .await
    .unwrap();
    let inicio = Instant::now();
    loop {
        let l = ger
            .executar(alice, &pol, &pedido_sessao(AcaoSessao::List, None, None))
            .await
            .unwrap();
        if !ativa(&l) {
            break;
        }
        assert!(
            inicio.elapsed() < Duration::from_secs(10),
            "teto de vida não segurou: {l}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Lyber 1214 #26: o `start` com id já usado por outro titular é recusado depois de o processo
/// subir. Ele tem de morrer na hora, e não ficar rodando sem dono até o teto de vida.
#[tokio::test]
async fn start_com_id_de_outro_titular_nao_deixa_processo_orfao() {
    let c = cenario();
    let pol = politica_a(&c, true, false);
    let ger = GerenciadorSessoes::novo();
    ger.executar(
        "alice@corp.test:1",
        &pol,
        &pedido_sessao(
            AcaoSessao::Start,
            Some("echo PRONTO; exec /bin/sleep 30"),
            None,
        ),
    )
    .await
    .unwrap();

    let arq_pid = c.area_a.join("bob.pid");
    let mut p = pedido_sessao(
        AcaoSessao::Start,
        Some(&format!(
            "echo $$ > {}; echo PRONTO; exec /bin/sleep 30",
            arq_pid.display()
        )),
        None,
    );
    p.wait_for = None;
    let r = ger.executar("bob@corp.test:2", &pol, &p).await;
    assert!(r.as_ref().is_err_and(|e| e.contains("em uso")), "{r:?}");

    // Se o shell chegou a gravar o pid, o processo tem de sumir logo.
    let inicio = Instant::now();
    while !arq_pid.exists() && inicio.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if let Ok(txt) = fs::read_to_string(&arq_pid) {
        let proc_pid = PathBuf::from(format!("/proc/{}", txt.trim()));
        let inicio = Instant::now();
        while proc_pid.exists() {
            assert!(
                inicio.elapsed() < Duration::from_secs(5),
                "o processo de bob segue vivo sem sessão"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let _ = ger
        .executar(
            "alice@corp.test:1",
            &pol,
            &pedido_sessao(AcaoSessao::Kill, None, None),
        )
        .await;
}

/// Ajuste do parecer: `wait_for: "port:<N>"` é recusado (o `servico` não testa porta).
#[tokio::test]
async fn sessao_recusa_wait_for_de_porta() {
    let c = cenario();
    let pol = politica_a(&c, false, false);
    let ger = GerenciadorSessoes::novo();
    let mut p = pedido_sessao(AcaoSessao::Start, Some("exec /bin/sleep 5"), None);
    p.wait_for = Some("port:22".to_owned());
    let r = ger.executar("alice@corp.test:1", &pol, &p).await;
    let texto = match r {
        Ok(t) => t,
        Err(e) => e,
    };
    assert!(texto.contains("port:"), "{texto}");
    assert!(texto.contains("não é aceito"), "{texto}");
    let _ = ger
        .executar(
            "alice@corp.test:1",
            &pol,
            &pedido_sessao(AcaoSessao::Kill, None, None),
        )
        .await;
}
