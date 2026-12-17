#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use motor::agentes::Tabela;
use motor::processo::{
    self, AmbienteAgente, gerar_senha_servidor_sessao, gerar_usuario_servidor_sessao,
    preparar_pastas_da_sessao, preparar_pastas_do_perfil,
};
use motor::segredos::Segredo;
use motor_acp::cliente::Conexao;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type Res = Result<(), Box<dyn std::error::Error>>;

fn var_texto(amb: &AmbienteAgente, chave: &str) -> Option<String> {
    amb.vars
        .get(&OsString::from(chave))
        .map(|v| v.to_string_lossy().into_owned())
}

fn achar_opencode_binario() -> Option<PathBuf> {
    if let Some(fixo) = std::env::var_os("NUCLEO_OPENCODE_BIN").map(PathBuf::from)
        && fixo.is_file()
    {
        return Some(fixo);
    }
    processo::achar_executavel("opencode")
}

fn portas_escuta_da_sessao(lider: i32) -> Vec<u16> {
    let mut pids = processo::processos_da_sessao(lider);
    if !pids.contains(&lider) {
        pids.push(lider);
    }
    let mut inodes = HashSet::new();
    for pid in pids {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for ent in fds.flatten() {
            let Ok(alvo) = std::fs::read_link(ent.path()) else {
                continue;
            };
            let s = alvo.to_string_lossy();
            if let Some(resto) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                inodes.insert(resto.to_owned());
            }
        }
    }

    let mut portas = Vec::new();
    for tabela in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(txt) = std::fs::read_to_string(tabela) else {
            continue;
        };
        for linha in txt.lines().skip(1) {
            let campos: Vec<&str> = linha.split_whitespace().collect();
            if campos.len() < 10 {
                continue;
            }
            // Estado 0A = TCP_LISTEN
            if campos[3] != "0A" || !inodes.contains(campos[9]) {
                continue;
            }
            if let Some((_, porta_hex)) = campos[1].rsplit_once(':')
                && let Ok(porta) = u16::from_str_radix(porta_hex, 16)
                && !portas.contains(&porta)
            {
                portas.push(porta);
            }
        }
    }
    portas.sort_unstable();
    portas
}

async fn http_get_cru(
    porta: u16,
    caminho: &str,
    auth: Option<&str>,
) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect(("127.0.0.1", porta)).await?;
    let mut req =
        format!("GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp)).await;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[tokio::test]
async fn opencode_injeta_senha_e_usuario_unicos_por_sessao_e_fora_do_debug() -> Res {
    let tabela = Tabela::embutida();
    let opencode = tabela
        .entrada("opencode", "1.19.6")
        .ok_or("entrada opencode 1.19.6 ausente na tabela")?;
    let claude = tabela
        .entrada("claude", "0.112.0")
        .ok_or("entrada claude 0.112.0 ausente na tabela")?;

    let s_direta_1 = gerar_senha_servidor_sessao();
    let s_direta_2 = gerar_senha_servidor_sessao();
    assert_eq!(s_direta_1.len(), 43);
    assert_eq!(s_direta_2.len(), 43);
    assert_ne!(&*s_direta_1, &*s_direta_2);

    let u_direto_1 = gerar_usuario_servidor_sessao();
    let u_direto_2 = gerar_usuario_servidor_sessao();
    assert!(u_direto_1.starts_with("corppane-"));
    assert_ne!(&*u_direto_1, &*u_direto_2);

    let raiz = std::env::temp_dir().join(format!(
        "motor-p0-opencode-unit-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let perfil = raiz.join("perfil");
    let sessao1 = raiz.join("s1");
    let sessao2 = raiz.join("s2");

    let amb1 = AmbienteAgente::montar(
        opencode,
        Some(&Segredo::novo("sk-opencode-chave-teste".to_owned())),
        &perfil,
        Some(&sessao1),
        "sessao-opencode-1",
    );
    let amb2 = AmbienteAgente::montar(opencode, None, &perfil, Some(&sessao2), "sessao-opencode-2");
    let amb_claude = AmbienteAgente::montar(claude, None, &perfil, None, "sessao-claude");

    let senha1 = var_texto(&amb1, "OPENCODE_SERVER_PASSWORD")
        .ok_or("OPENCODE_SERVER_PASSWORD ausente na sessão 1")?;
    let senha2 = var_texto(&amb2, "OPENCODE_SERVER_PASSWORD")
        .ok_or("OPENCODE_SERVER_PASSWORD ausente na sessão 2")?;
    let user1 = var_texto(&amb1, "OPENCODE_SERVER_USERNAME")
        .ok_or("OPENCODE_SERVER_USERNAME ausente na sessão 1")?;
    let user2 = var_texto(&amb2, "OPENCODE_SERVER_USERNAME")
        .ok_or("OPENCODE_SERVER_USERNAME ausente na sessão 2")?;

    assert_eq!(senha1.len(), 43);
    assert_eq!(senha2.len(), 43);
    assert_ne!(senha1, senha2, "cada sessão precisa receber senha única");
    assert_ne!(user1, user2, "cada sessão precisa receber usuário único");
    assert!(user1.starts_with("corppane-"));

    // Outros agentes não recebem variáveis do servidor interno do OpenCode.
    assert!(var_texto(&amb_claude, "OPENCODE_SERVER_PASSWORD").is_none());
    assert!(var_texto(&amb_claude, "OPENCODE_SERVER_USERNAME").is_none());

    // A senha e a chave de API chegam ao filho via environ e nunca aparecem no Debug do Command.
    let mut cmd = processo::preparar(
        Path::new("/bin/sh"),
        &["-c".into(), "sleep 5".into()],
        Path::new("/"),
        amb1,
        false,
    )?;
    let dbg = format!("{cmd:?} {cmd:#?}");
    assert!(!dbg.contains(&senha1), "senha vazou no Debug do Command");
    assert!(
        !dbg.contains("sk-opencode-chave-teste"),
        "chave API vazou no Debug do Command"
    );

    let mut filho = cmd.spawn()?;
    let pid = filho.id().ok_or("filho sem pid")? as i32;
    let environ = std::fs::read(format!("/proc/{pid}/environ"))?;
    let tem_env = |k: &str, v: &str| {
        let esperado = format!("{k}={v}");
        environ.split(|b| *b == 0).any(|e| e == esperado.as_bytes())
    };
    assert!(tem_env("OPENCODE_SERVER_PASSWORD", &senha1));
    assert!(tem_env("OPENCODE_SERVER_USERNAME", &user1));
    assert!(tem_env("OPENCODE_API_KEY", "sk-opencode-chave-teste"));

    processo::matar_arvore(pid);
    let _ = filho.wait().await;
    let _ = std::fs::remove_dir_all(&raiz);
    Ok(())
}

#[tokio::test]
async fn opencode_acp_real_retorna_401_sem_senha_e_funciona_em_acp() -> Res {
    let Some(exe) = achar_opencode_binario() else {
        return Ok(());
    };
    let tabela = Tabela::embutida();
    let opencode = tabela
        .entrada("opencode", "1.19.6")
        .ok_or("entrada opencode 1.19.6 ausente na tabela")?;

    let raiz = std::env::temp_dir().join(format!(
        "motor-p0-opencode-real-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let perfil = raiz.join("perfil");
    let sessao = raiz.join("sessao");
    let projeto = raiz.join("projeto");
    std::fs::create_dir_all(&projeto)?;
    preparar_pastas_do_perfil(opencode, &perfil)?;
    preparar_pastas_da_sessao(opencode, &sessao)?;

    let amb = AmbienteAgente::montar(
        opencode,
        None,
        &perfil,
        Some(&sessao),
        "p0-sonda-opencode-real",
    );
    assert!(var_texto(&amb, "OPENCODE_SERVER_PASSWORD").is_some());
    assert!(var_texto(&amb, "OPENCODE_SERVER_USERNAME").is_some());

    let mut filho = processo::subir(&exe, &opencode.argumentos, &projeto, amb, false)?;
    let pid = filho.id().ok_or("opencode sem pid")? as i32;

    let resultado = async {
        let stdin = filho.stdin.take().ok_or("stdin indisponível")?;
        let stdout = filho.stdout.take().ok_or("stdout indisponível")?;
        let (con, _rx) = Conexao::nova(stdin, stdout);

        let anuncio = tokio::time::timeout(
            Duration::from_secs(15),
            con.inicializar("corppane-p0-teste", "0.1.0"),
        )
        .await
        .map_err(|_| "timeout no initialize ACP do opencode")?
        .map_err(|e| format!("falha no initialize ACP: {}", e.mensagem))?;
        assert_eq!(anuncio.protocolo, 1);
        assert_eq!(opencode.versao_de(&anuncio), "1.19.6");

        let mut portas = Vec::new();
        for _ in 0..20 {
            portas = portas_escuta_da_sessao(pid);
            if !portas.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(
            !portas.is_empty(),
            "opencode acp deveria abrir porta HTTP local"
        );

        for porta in portas {
            for ep in ["/global/health", "/session", "/config"] {
                let resp = http_get_cru(porta, ep, None).await?;
                let primeira_linha = resp.lines().next().unwrap_or("");
                assert!(
                    primeira_linha.starts_with("HTTP/1.1 401")
                        || primeira_linha.starts_with("HTTP/1.0 401"),
                    "esperado 401 sem senha em {ep} (porta {porta}), recebido: {primeira_linha}"
                );
                assert!(
                    resp.to_ascii_lowercase()
                        .contains("www-authenticate: basic"),
                    "esperado desafio WWW-Authenticate Basic em {ep}"
                );
            }

            // Credencial incorreta também deve retornar 401.
            let resp_errada =
                http_get_cru(porta, "/global/health", Some("Basic b3BlbmNvZGU6ZXJyYWRh")).await?;
            let primeira_linha = resp_errada.lines().next().unwrap_or("");
            assert!(
                primeira_linha.starts_with("HTTP/1.1 401")
                    || primeira_linha.starts_with("HTTP/1.0 401"),
                "esperado 401 com senha incorreta, recebido: {primeira_linha}"
            );
        }

        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;

    processo::matar_arvore(pid);
    let _ = tokio::time::timeout(Duration::from_secs(3), filho.wait()).await;
    let _ = std::fs::remove_dir_all(&raiz);
    resultado
}
