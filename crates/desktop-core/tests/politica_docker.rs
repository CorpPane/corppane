use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_PADRAO;
use nucleo_desktop_core::{
    TetosDockerNo, blindar_comando_docker_run, blindar_processamento_docker, comando_usa_docker_run,
};

type Res = Result<(), Box<dyn std::error::Error>>;

fn codificar_utf16le_b64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    BASE64_PADRAO.encode(bytes)
}

fn decodificar_utf16le_b64(b64: &str) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = BASE64_PADRAO.decode(b64.as_bytes())?;
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for &[lo, hi] in bytes.as_chunks::<2>().0 {
        u16s.push(u16::from_le_bytes([lo, hi]));
    }
    Ok(String::from_utf16(&u16s)?)
}

#[test]
fn docker_run_sem_limites_injeta_cpus_memory_e_cargo_jobs() -> Res {
    let cmd = "docker run --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo clippy --all-targets -- -D warnings";
    let res = blindar_comando_docker_run(cmd, TetosDockerNo::default())?;
    assert!(res.usa_docker_run);
    assert!(res.alterado);
    assert!(!res.gerencia_trava_externa);
    assert_eq!(
        res.comando,
        "docker run --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo clippy --all-targets -- -D warnings"
    );
    assert!(!res.comando.contains('"'), "zero aspas duplas para cmd.exe");
    Ok(())
}

#[test]
fn docker_run_sem_cargo_nao_injeta_cargo_build_jobs() -> Res {
    let cmd = "(dir /b E:\\foo 2>nul) & docker run --rm ponte-render:latest sh -c \"which node chromium\"";
    let res = blindar_comando_docker_run(cmd, TetosDockerNo::default())?;
    assert!(res.usa_docker_run);
    assert!(res.alterado);
    assert!(
        res.comando
            .contains("docker run --cpus=8 --memory=9g --rm ponte-render:latest")
    );
    assert!(!res.comando.contains("CARGO_BUILD_JOBS"));
    Ok(())
}

#[test]
fn docker_run_acima_do_teto_e_limitado_e_respeita_capacidade_do_no() -> Res {
    let cmd = "docker run --rm --cpus 16 --memory 16g --memory-swap=-1 -e CARGO_BUILD_JOBS=16 corppane-builder:ubuntu24-rust199 cargo test --locked";
    let res = blindar_comando_docker_run(cmd, TetosDockerNo::default())?;
    assert!(res.usa_docker_run);
    assert!(res.alterado);
    assert_eq!(
        res.comando,
        "docker run --rm --cpus=8 --memory=9g --memory-swap=9g -e CARGO_BUILD_JOBS=8 corppane-builder:ubuntu24-rust199 cargo test --locked"
    );

    // Nó menor (4 CPUs, 8 GiB RAM -> teto 4 CPUs, 4g, 4 jobs)
    let tetos_menor = TetosDockerNo::para_capacidades(Some(4), Some(8192));
    let cmd_menor =
        "docker run --rm --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 rust:1.99 cargo check";
    let res_menor = blindar_comando_docker_run(cmd_menor, tetos_menor)?;
    assert!(res_menor.alterado);
    assert_eq!(
        res_menor.comando,
        "docker run --rm --cpus=4 --memory=4g -e CARGO_BUILD_JOBS=4 rust:1.99 cargo check"
    );

    // --cpus=0 / --memory=0 (ilimitado no Docker) também é limitado ao teto.
    let res_zero = blindar_comando_docker_run(
        "docker run --rm --cpus=0 -m 0 alpine true",
        TetosDockerNo::default(),
    )?;
    assert!(res_zero.alterado);
    assert_eq!(
        res_zero.comando,
        "docker run --rm --cpus=8 --memory=9g alpine true"
    );
    Ok(())
}

#[test]
fn docker_run_valido_dentro_do_teto_como_pc_build_fica_intacto() -> Res {
    let cmd_pc_build = "(if exist C:\\wt\\_vez\\dono.txt (echo ERRO & exit /b 1)) && docker info >nul && (docker ps --filter ancestor=corppane-ci-local:1.99 --format {{.ID}} | findstr . && exit /b 1 || ver >nul) && (>C:\\wt\\_vez\\dono.txt echo:pc-build:fix:12345678) && (docker run --rm --cpus=8 --memory=9g -v C:\\wt\\nck-fix:/in:ro -e PC_BUILD_JOBS=8 -e CARGO_BUILD_JOBS=8 corppane-ci-local:1.99 sh /in/pc-cargo.sh test && del /f /q C:\\wt\\_vez\\dono.txt)";
    let res = blindar_comando_docker_run(cmd_pc_build, TetosDockerNo::default())?;
    assert!(res.usa_docker_run);
    assert!(
        !res.alterado,
        "pc-build válido não deve ser alterado: {}",
        res.comando
    );
    assert!(res.gerencia_trava_externa);
    assert_eq!(res.comando, cmd_pc_build);
    Ok(())
}

#[test]
fn docker_run_em_cmd_subshell_container_run_e_powershell_encoded_command() -> Res {
    // 1. cmd /c + docker container run
    let res_cmd = blindar_comando_docker_run(
        "cmd /d /s /c docker container run --rm alpine true",
        TetosDockerNo::default(),
    )?;
    assert!(res_cmd.usa_docker_run);
    assert!(res_cmd.alterado);
    assert_eq!(
        res_cmd.comando,
        "cmd /d /s /c docker container run --cpus=8 --memory=9g --rm alpine true"
    );

    // 2. bash -c com aspas simples
    let res_sh = blindar_comando_docker_run(
        "bash -c 'docker run --rm -m 32g rust:1.99 cargo build'",
        TetosDockerNo::default(),
    )?;
    assert!(res_sh.usa_docker_run);
    assert!(res_sh.alterado);
    assert_eq!(
        res_sh.comando,
        "bash -c 'docker run --cpus=8 -e CARGO_BUILD_JOBS=8 --rm --memory=9g rust:1.99 cargo build'"
    );

    // 3. powershell -EncodedCommand (UTF-16LE Base64)
    let script_ps = "docker run --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo test";
    let b64 = codificar_utf16le_b64(script_ps);
    let cmd_ps = format!("powershell -NoProfile -EncodedCommand {b64}");
    let res_ps = blindar_comando_docker_run(&cmd_ps, TetosDockerNo::default())?;
    assert!(res_ps.usa_docker_run);
    assert!(res_ps.alterado);
    let novo_b64 = res_ps
        .comando
        .split_whitespace()
        .last()
        .ok_or("sem token b64")?;
    let decod = decodificar_utf16le_b64(novo_b64)?;
    assert_eq!(
        decod,
        "docker run --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo test"
    );

    // 4. powershell -EncodedCommand sem docker run passa intocado!
    let ps_ok = "Get-Process | Select-Object -First 5";
    let cmd_ps_ok = format!(
        "powershell -NoProfile -Enc {}",
        codificar_utf16le_b64(ps_ok)
    );
    let res_ps_ok = blindar_comando_docker_run(&cmd_ps_ok, TetosDockerNo::default())?;
    assert!(!res_ps_ok.usa_docker_run);
    assert!(!res_ps_ok.alterado);
    assert_eq!(res_ps_ok.comando, cmd_ps_ok);
    Ok(())
}

#[test]
fn docker_imagem_aplica_tetos_e_limita_cargo_build_jobs_em_env() -> Res {
    let mut env = BTreeMap::new();
    env.insert("CARGO_BUILD_JOBS".to_owned(), "24".to_owned());
    let res = blindar_processamento_docker(
        "cargo clippy --all-targets",
        "quill-ci-linux:1.101",
        Some(env),
        TetosDockerNo::default(),
    )?;
    assert!(res.usa_docker_run);
    assert_eq!(res.docker_cpus.as_deref(), Some("8"));
    assert_eq!(res.docker_memory.as_deref(), Some("9g"));
    assert_eq!(
        res.env
            .as_ref()
            .and_then(|m| m.get("CARGO_BUILD_JOBS"))
            .map(String::as_str),
        Some("8")
    );

    // Sem env prévio, injeta CARGO_BUILD_JOBS quando o comando roda cargo.
    let res2 = blindar_processamento_docker(
        "cargo test",
        "quill-ci-linux:1.101",
        None,
        TetosDockerNo::default(),
    )?;
    assert_eq!(
        res2.env
            .as_ref()
            .and_then(|m| m.get("CARGO_BUILD_JOBS"))
            .map(String::as_str),
        Some("8")
    );
    Ok(())
}

#[test]
fn comandos_somente_leitura_do_docker_passam_sem_alteracao_e_sem_trava() -> Res {
    let leitura = [
        "docker ps --format {{.ID}}:{{.Names}}:{{.Status}}",
        "docker inspect ml-cupons-runner-ml-cupons-1",
        "docker logs --tail 50 saascupomshopeebot",
        "docker exec ml-cupons-runner-ml-cupons-1 curl -s http://127.0.0.1:8080/health",
        "docker info --format {{.ServerVersion}}",
        "docker images --format {{.Repository}}:{{.Tag}}",
        "echo docker run --rm alpine true",
    ];
    for cmd in leitura {
        let res = blindar_comando_docker_run(cmd, TetosDockerNo::default())?;
        assert!(
            !res.usa_docker_run,
            "não deveria marcar como docker run: {cmd}"
        );
        assert!(!res.alterado, "não deveria alterar: {cmd}");
        assert_eq!(res.comando, cmd);
        assert!(!comando_usa_docker_run(cmd));
    }
    Ok(())
}

#[test]
fn docker_run_dinamico_ou_ofuscado_falha_fechado() -> Res {
    let bloqueados = [
        "docker run --cpus $N --memory 9g alpine true",
        "docker run --cpus=8 --memory %MEM% alpine true",
        "powershell -NoProfile -Command \"Start-Process docker -ArgumentList 'run --rm alpine true'\"",
        "powershell -NoProfile -Command \"iex 'docker run --rm alpine true'\"",
        "doc^ker run --rm alpine true",
        "powershell -NoProfile -EncodedCommand !!!invalido!!!",
    ];
    for cmd in bloqueados {
        let err = blindar_comando_docker_run(cmd, TetosDockerNo::default());
        assert!(err.is_err(), "deveria recusar comando inseguro: {cmd}");
    }
    Ok(())
}
