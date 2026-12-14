//! Tarefa persistente desanexada (`TC13-19`): `> 20 MiB` de `stdout` sem `SIGPIPE` com log
//! limitado a `16 MiB`, sobrevive à queda do SSH, `parar` encerra o grupo em `<= 5 s`, e a
//! simulação de reuso de `PGID` não recebe `kill`.

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use nucleo_servidores::dominio::modelo::EstadoTarefa;
use nucleo_servidores::pool::LimitesPool;
use nucleo_servidores::tarefas::{self, TETO_LOG_REMOTO};

use super::comum::{Cenario, R, Res, falha};

fn grupo_vivo(pg: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", "--", &format!("-{pg}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

async fn esperar_arquivo(caminho: &std::path::Path, prazo: Duration) -> R<String> {
    let fim = Instant::now() + prazo;
    loop {
        if let Ok(t) = std::fs::read_to_string(caminho)
            && !t.trim().is_empty()
        {
            return Ok(t);
        }
        if Instant::now() > fim {
            return Err(format!("{} não apareceu", caminho.display()).into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_19_tarefa_desanexada_log_limitado_sobrevive_e_parar_seguro() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let rota = c.rota("srv_tsk1901");
    let emp = pool.emprestar(&rota).await?;

    let e = falha(tarefas::iniciar(&emp, "tarefa-ruim", "true", None).await)?;
    assert_eq!(e.status(), 400);
    let e = falha(tarefas::iniciar(&emp, "stf_relativo01", "true", Some("relativo")).await)?;
    assert_eq!(e.status(), 400);

    let comando =
        "head -c 22000000 /dev/zero | tr '\\0' 'x'; echo \"rc-tr=$?\" >&2; sleep 30 & sleep 30";
    let t = tarefas::iniciar(&emp, "stf_teste1901a", comando, None).await?;
    let base = format!("{}/.cache/orq-tarefas/", c.home()?);
    assert!(
        t.diretorio_remoto.starts_with(&base),
        "{}",
        t.diretorio_remoto
    );
    let dir = std::path::PathBuf::from(&t.diretorio_remoto);
    assert_eq!(std::fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::metadata(dir.join("cmd"))?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("cmd"))?,
        comando,
        "texto do agente só em arquivo"
    );

    // Derruba o SSH no meio da tarefa.
    drop(emp);
    assert_eq!(pool.derrubar("srv_tsk1901").await, 1);

    let meta = esperar_arquivo(&dir.join("meta"), Duration::from_secs(10)).await?;
    let pg = meta
        .split_whitespace()
        .next()
        .ok_or("meta sem pgid")?
        .to_owned();
    let err = esperar_arquivo(&dir.join("err.log"), Duration::from_secs(30)).await?;
    assert!(
        err.contains("rc-tr=0"),
        "o produtor não morreu por SIGPIPE: {err}"
    );
    let out = dir.join("out.log");
    let limite = Instant::now() + Duration::from_secs(10);
    while std::fs::metadata(&out)?.len() < TETO_LOG_REMOTO && Instant::now() < limite {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        std::fs::metadata(&out)?.len(),
        TETO_LOG_REMOTO,
        "log remoto limitado a 16 MiB"
    );
    assert!(grupo_vivo(&pg), "sobrevive à queda do SSH");

    let emp = pool.emprestar(&rota).await?;
    let v = tarefas::ver(&emp, &t.diretorio_remoto, &[]).await?;
    assert_eq!(v.estado, EstadoTarefa::Rodando);
    assert!(v.stdout.bytes_totais <= tarefas::CAUDA_LOG_BYTES);
    assert!(v.stderr.texto.contains("rc-tr=0"));

    // (a) parar a tarefa ativa: grupo inteiro em `<= 5 s`, zero órfãos.
    let t0 = Instant::now();
    let (estado, _) = tarefas::parar(&emp, &t.diretorio_remoto).await?;
    assert_eq!(estado, EstadoTarefa::Parada);
    assert!(t0.elapsed() <= Duration::from_secs(5), "{:?}", t0.elapsed());
    assert!(!grupo_vivo(&pg), "nenhum processo do grupo sobra");
    let v = tarefas::ver(&emp, &t.diretorio_remoto, &[]).await?;
    assert_eq!(v.estado, EstadoTarefa::Desconhecida);

    // (b) reuso de PGID simulado (outro `starttime`): `parar` não manda `kill`.
    let t2 = tarefas::iniciar(
        &emp,
        "stf_teste1901b",
        "sleep 3; echo terminou",
        Some(&c.home()?),
    )
    .await?;
    let dir2 = std::path::PathBuf::from(&t2.diretorio_remoto);
    let meta2 = esperar_arquivo(&dir2.join("meta"), Duration::from_secs(10)).await?;
    let pg2 = meta2
        .split_whitespace()
        .next()
        .ok_or("meta sem pgid")?
        .to_owned();
    std::fs::write(dir2.join("meta"), format!("{pg2} 1\n"))?;
    let (estado, _) = tarefas::parar(&emp, &t2.diretorio_remoto).await?;
    assert_eq!(estado, EstadoTarefa::Desconhecida);
    assert!(grupo_vivo(&pg2), "processo não relacionado intocado");
    let fim = Instant::now() + Duration::from_secs(15);
    let mut v = tarefas::ver(&emp, &t2.diretorio_remoto, &[]).await?;
    while v.estado != EstadoTarefa::Concluida && Instant::now() < fim {
        tokio::time::sleep(Duration::from_millis(200)).await;
        v = tarefas::ver(&emp, &t2.diretorio_remoto, &[]).await?;
    }
    assert_eq!(
        (v.estado, v.codigo_saida),
        (EstadoTarefa::Concluida, Some(0))
    );
    assert_eq!(v.stdout.texto.trim(), "terminou");

    // Código de saída diferente de zero vira `erro`; diretório fora do formato → 502.
    let t3 = tarefas::iniciar(&emp, "stf_teste1901c", "exit 7", None).await?;
    let fim = Instant::now() + Duration::from_secs(10);
    let mut v = tarefas::ver(&emp, &t3.diretorio_remoto, &[]).await?;
    while v.estado == EstadoTarefa::Rodando && Instant::now() < fim {
        tokio::time::sleep(Duration::from_millis(100)).await;
        v = tarefas::ver(&emp, &t3.diretorio_remoto, &[]).await?;
    }
    assert_eq!((v.estado, v.codigo_saida), (EstadoTarefa::Erro, Some(7)));
    let e = falha(tarefas::ver(&emp, "/tmp/x;rm -rf /", &[]).await)?;
    assert_eq!(e.status(), 502);
    Ok(())
}

async fn esperar_concluida(
    emp: &nucleo_servidores::pool::Emprestimo,
    dir: &str,
    segredos: &[(&str, &str)],
) -> R<tarefas::VisaoTarefa> {
    let fim = Instant::now() + Duration::from_secs(15);
    loop {
        let v = tarefas::ver(emp, dir, segredos).await?;
        if v.estado != EstadoTarefa::Rodando || Instant::now() > fim {
            return Ok(v);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// R2 `A2.2`: a cauda (`tail -c`) que começa no meio de um segredo não entrega o pedaço.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a2_cauda_da_tarefa_cortada_no_meio_do_segredo() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_tsk2r01")).await?;
    let cofre = "minha senha secreta do banco";
    let token = "sk_li\x76e_51HxQabcdefghijklmnopqrstuv";
    let segredos = [("DB_SENHA", cofre)];
    let cauda = tarefas::CAUDA_LOG_BYTES + 1;
    // (a) Cofre com espaço: a cauda começa nos últimos 10 bytes do segredo, depois espaço.
    let mut a = "x".repeat(2000);
    a.push_str("\npre ");
    a.push_str(cofre);
    a.push(' ');
    a.push_str(&"b".repeat(cauda - 11));
    // (b) token colado sem separador: a cauda começa nos últimos 12 bytes do token. O recheio
    // não é base64 (`#`): uma linha só de base64 no começo da cauda é descartada inteira como
    // possível corpo de PEM (R3 `N2`, `bytes_de_corpo_pem_no_inicio`), e a cauda útil sumiria.
    let mut b = "x".repeat(2000);
    b.push_str(token);
    b.push_str(&"#".repeat(cauda - 12));
    for (n, (nome, conteudo, pedacos)) in [
        ("cauda-a.txt", a, ["do banco", "banco"]),
        ("cauda-b.txt", b, ["mnopqrstuv", "qrstuv"]),
    ]
    .into_iter()
    .enumerate()
    {
        let arquivo = c.home.path().join(nome);
        std::fs::write(&arquivo, &conteudo)?;
        let t = tarefas::iniciar(
            &emp,
            &format!("stf_cauda2r0{n}"),
            &format!("cat '{}'", arquivo.display()),
            None,
        )
        .await?;
        let v = esperar_concluida(&emp, &t.diretorio_remoto, &segredos).await?;
        assert_eq!(v.estado, EstadoTarefa::Concluida, "{nome}");
        assert!(!v.stdout.texto.is_empty(), "{nome}");
        for p in pedacos {
            assert!(!v.stdout.texto.contains(p), "{nome}: vazou {p:?}");
        }
    }
    Ok(())
}

/// R2 `A5`: diretório sem `meta` só conta como "iniciando" logo depois do `run.sh`; depois
/// vira `desconhecida` (a tela não mente "rodando" para sempre).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a5_tarefa_sem_meta_nao_fica_rodando_para_sempre() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_tsk2r02")).await?;
    let dir = c.home.path().join(".cache/orq-tarefas/stf_semmeta01");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let run = dir.join("run.sh");
    std::fs::write(&run, tarefas::WRAPPER)?;
    let dir = std::fs::canonicalize(&dir)?.to_string_lossy().into_owned();
    let v = tarefas::ver(&emp, &dir, &[]).await?;
    assert_eq!(
        v.estado,
        EstadoTarefa::Rodando,
        "recém-disparada: iniciando"
    );
    std::fs::File::options()
        .write(true)
        .open(&run)?
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(60))?;
    let v = tarefas::ver(&emp, &dir, &[]).await?;
    assert_eq!(v.estado, EstadoTarefa::Desconhecida);
    let (estado, _) = tarefas::parar(&emp, &dir).await?;
    assert_eq!(estado, EstadoTarefa::Desconhecida);

    // Política `somente_leitura` também na tarefa: recusa antes de qualquer canal.
    let execs = c.mock.execs();
    let e = falha(
        tarefas::iniciar_somente_leitura(&emp, "stf_ro2r0001", "rm -rf /tmp/x", None, &[c.home()?])
            .await,
    )?;
    assert_eq!((e.status(), e.codigo()), (403, "servidor.somente_leitura"));
    assert_eq!(c.mock.execs(), execs);
    Ok(())
}

fn corpo_pem() -> Vec<String> {
    (0..6)
        .map(|i| {
            format!("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW{i:02}")
        })
        .collect()
}

/// R3 `N2`: cauda (`tail -c`) que começa no meio de uma chave PEM não entrega o corpo, com o
/// `-----END` na cauda (fim órfão) e sem ele (log que ainda não chegou ao fim da chave).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_n2_cauda_comeca_no_meio_da_chave_pem() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_tsk3n02")).await?;
    let cauda = tarefas::CAUDA_LOG_BYTES + 1;
    let corpo = corpo_pem();
    let lixo = "linha comum de log antes da chave\n".repeat(64);
    let mut com_end = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for l in &corpo {
        com_end.push_str(l);
        com_end.push('\n');
    }
    let sem_end = com_end.clone();
    com_end.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    for (n, (nome, pem)) in [("pem-com-end.txt", com_end), ("pem-sem-end.txt", sem_end)]
        .into_iter()
        .enumerate()
    {
        // O corte cai no meio da 3ª linha de corpo.
        let corte = pem.find(&corpo[2]).ok_or("corpo")? + 20;
        let sufixo = &pem[corte..];
        let mut conteudo = lixo.clone();
        conteudo.push_str(&pem);
        let mut resto = cauda - sufixo.len();
        while resto > 0 {
            let linha = "depois da chave, log segue normal\n";
            let pedaco = &linha[..linha.len().min(resto)];
            conteudo.push_str(pedaco);
            resto -= pedaco.len();
        }
        let arquivo = c.home.path().join(nome);
        std::fs::write(&arquivo, &conteudo)?;
        let t = tarefas::iniciar(
            &emp,
            &format!("stf_pem3n00{n}"),
            &format!("cat '{}'", arquivo.display()),
            None,
        )
        .await?;
        let v = esperar_concluida(&emp, &t.diretorio_remoto, &[]).await?;
        assert_eq!(v.estado, EstadoTarefa::Concluida, "{nome}");
        let texto = &v.stdout.texto;
        assert!(
            texto.contains("depois da chave"),
            "{nome}: a cauda útil fica"
        );
        for l in &corpo {
            assert!(!texto.contains(&l[..16]), "{nome}: vazou corpo {l}");
            assert!(!texto.contains(&l[l.len() - 16..]), "{nome}: vazou fim {l}");
        }
        assert!(
            !texto.contains("-----END OPENSSH PRIVATE KEY-----"),
            "{nome}: fim órfão mascarado"
        );
    }

    // O mesmo no redator, para saída de `exec` que começa no meio da chave (`tail -n`).
    let mut tail_n = String::from("ok\n");
    for l in &corpo[3..] {
        tail_n.push_str(l);
        tail_n.push('\n');
    }
    tail_n.push_str("-----END OPENSSH PRIVATE KEY-----\nfim do comando\n");
    let (redigido, mascarado) = nucleo_servidores::dominio::redator::redigir_segredos(&tail_n, &[]);
    assert!(mascarado);
    assert!(redigido.contains("fim do comando"));
    for l in &corpo[3..] {
        assert!(!redigido.contains(&l[..16]), "vazou {l}");
    }
    assert!(!redigido.contains("-----END OPENSSH"));
    Ok(())
}

/// R4 (`R3-1`): cauda que começa no meio de uma chave PEM **indentada** num YAML (cloud-init,
/// `kubectl get -o yaml`), com e sem o `END` na cauda, e com carimbo de hora em cada linha (com o
/// `END`). Sem `END` e com prefixo por linha fica como limite conhecido (PROVENANCE).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_cauda_com_pem_indentado_em_yaml_ou_com_hora_por_linha() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_tsk4r01")).await?;
    let cauda = tarefas::CAUDA_LOG_BYTES + 1;
    let corpo = corpo_pem();
    let lixo = "linha comum de log antes da chave\n".repeat(64);
    let mut yaml_com_end = String::from("ssh_keys:\n  rsa_private: |\n");
    yaml_com_end.push_str("    -----BEGIN RSA PRIVATE KEY-----\n");
    for l in &corpo {
        yaml_com_end.push_str(&format!("    {l}\n"));
    }
    let yaml_sem_end = yaml_com_end.clone();
    yaml_com_end.push_str("    -----END RSA PRIVATE KEY-----\n");
    let mut hora_com_end =
        String::from("2026-12-05T10:00:00Z -----BEGIN OPENSSH PRIVATE KEY-----\n");
    for (i, l) in corpo.iter().enumerate() {
        hora_com_end.push_str(&format!("2026-12-05T10:00:0{i}Z {l}\n"));
    }
    hora_com_end.push_str("2026-12-05T10:00:09Z -----END OPENSSH PRIVATE KEY-----\n");
    let casos = [
        ("yaml-com-end.txt", yaml_com_end),
        ("yaml-sem-end.txt", yaml_sem_end),
        ("hora-com-end.txt", hora_com_end),
    ];
    for (n, (nome, pem)) in casos.into_iter().enumerate() {
        // O corte cai no meio da 3ª linha de corpo.
        let corte = pem.find(&corpo[2]).ok_or("corpo")? + 20;
        let sufixo = &pem[corte..];
        let mut conteudo = lixo.clone();
        conteudo.push_str(&pem);
        let mut resto = cauda - sufixo.len();
        while resto > 0 {
            let linha = "depois da chave, log segue normal\n";
            let pedaco = &linha[..linha.len().min(resto)];
            conteudo.push_str(pedaco);
            resto -= pedaco.len();
        }
        let arquivo = c.home.path().join(nome);
        std::fs::write(&arquivo, &conteudo)?;
        let t = tarefas::iniciar(
            &emp,
            &format!("stf_pem4r00{n}"),
            &format!("cat '{}'", arquivo.display()),
            None,
        )
        .await?;
        let v = esperar_concluida(&emp, &t.diretorio_remoto, &[]).await?;
        assert_eq!(v.estado, EstadoTarefa::Concluida, "{nome}");
        let texto = &v.stdout.texto;
        assert!(
            texto.contains("depois da chave"),
            "{nome}: a cauda útil fica"
        );
        for l in &corpo {
            assert!(!texto.contains(&l[..16]), "{nome}: vazou corpo {l}");
            assert!(!texto.contains(&l[l.len() - 16..]), "{nome}: vazou fim {l}");
        }
        assert!(!texto.contains("-----END"), "{nome}: fim órfão mascarado");
    }
    Ok(())
}
