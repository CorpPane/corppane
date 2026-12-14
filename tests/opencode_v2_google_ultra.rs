#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use motor::agentes::Tabela;
use motor::login_conduzido::{
    AnalisadorSaidaLogin, SinalLogin, interpretar_lista_integracoes_json,
};
use motor::processo::{self, AmbienteAgente, preparar_pastas_da_sessao, preparar_pastas_do_perfil};
use motor::segredos::Segredo;
use motor::url_login;
use motor_acp::cliente::Conexao;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type Res = Result<(), Box<dyn std::error::Error>>;

fn var_texto(amb: &AmbienteAgente, chave: &str) -> Option<String> {
    amb.vars
        .get(&OsString::from(chave))
        .map(|v| v.to_string_lossy().into_owned())
}

fn achar_opencode_v2_binario() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OPENCODE_V2_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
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
            if campos.len() < 10 || campos[3] != "0A" || !inodes.contains(campos[9]) {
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

async fn http_get_cru(porta: u16, caminho: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect(("127.0.0.1", porta)).await?;
    let req =
        format!("GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp)).await;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[tokio::test]
async fn opencode_v2_injeta_gemini_api_key_por_variante_e_protege_segredo() -> Res {
    let tabela = Tabela::embutida();
    let v2 = tabela
        .entrada("opencode", "2.5.1")
        .ok_or("entrada opencode 2.5.1 ausente")?;
    let raiz = std::env::temp_dir().join(format!(
        "motor-oc-v2-var-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let perfil = raiz.join("perfil");
    let sessao = raiz.join("sessao");

    let chave_gemini = Segredo::novo("AIzaSyTestFakeKey1234567890abcdef".to_owned());
    let amb_gemini = AmbienteAgente::montar_com_variante(
        v2,
        Some(&chave_gemini),
        Some("gemini"),
        &perfil,
        Some(&sessao),
        "sessao-v2-gemini",
    );
    assert!(var_texto(&amb_gemini, "OPENCODE_SERVER_PASSWORD").is_some());
    assert!(var_texto(&amb_gemini, "OPENCODE_SERVER_USERNAME").is_some());

    let mut cmd = processo::preparar(
        Path::new("/bin/sh"),
        &["-c".into(), "sleep 5".into()],
        Path::new("/"),
        amb_gemini,
        false,
    )?;
    let dbg = format!("{cmd:?} {cmd:#?}");
    assert!(
        !dbg.contains("AIzaSyTestFakeKey1234567890abcdef"),
        "GEMINI_API_KEY vazou no Debug do Command"
    );

    let mut filho = cmd.spawn()?;
    let pid = filho.id().ok_or("filho sem pid")? as i32;
    let environ = std::fs::read(format!("/proc/{pid}/environ"))?;
    let tem_env = |k: &str, v: &str| {
        let esperado = format!("{k}={v}");
        environ.split(|b| *b == 0).any(|e| e == esperado.as_bytes())
    };
    let tem_chave = |k: &str| {
        let pref = format!("{k}=");
        environ
            .split(|b| *b == 0)
            .any(|e| e.starts_with(pref.as_bytes()))
    };
    assert!(tem_env(
        "GEMINI_API_KEY",
        "AIzaSyTestFakeKey1234567890abcdef"
    ));
    assert!(
        !tem_chave("OPENCODE_API_KEY"),
        "variante gemini não pode injetar OPENCODE_API_KEY"
    );
    processo::matar_arvore(pid);
    let _ = filho.wait().await;

    // Variante padrão/opencode injeta OPENCODE_API_KEY e não GEMINI_API_KEY.
    let chave_oc = Segredo::novo("oc-chave-teste-1234567890".to_owned());
    let amb_oc = AmbienteAgente::montar_com_variante(
        v2,
        Some(&chave_oc),
        Some("opencode"),
        &perfil,
        Some(&sessao),
        "sessao-v2-oc",
    );
    let mut cmd2 = processo::preparar(
        Path::new("/bin/sh"),
        &["-c".into(), "sleep 5".into()],
        Path::new("/"),
        amb_oc,
        false,
    )?;
    let mut filho2 = cmd2.spawn()?;
    let pid2 = filho2.id().ok_or("filho2 sem pid")? as i32;
    let environ2 = std::fs::read(format!("/proc/{pid2}/environ"))?;
    let tem_env2 = |k: &str, v: &str| {
        let esperado = format!("{k}={v}");
        environ2
            .split(|b| *b == 0)
            .any(|e| e == esperado.as_bytes())
    };
    let tem_chave2 = |k: &str| {
        let pref = format!("{k}=");
        environ2
            .split(|b| *b == 0)
            .any(|e| e.starts_with(pref.as_bytes()))
    };
    assert!(tem_env2("OPENCODE_API_KEY", "oc-chave-teste-1234567890"));
    assert!(!tem_chave2("GEMINI_API_KEY"));
    processo::matar_arvore(pid2);
    let _ = filho2.wait().await;

    let _ = std::fs::remove_dir_all(&raiz);
    Ok(())
}

/// Sonda real contra OpenCode V2.5.1 (ativada com `OPENCODE_V2_BIN=/caminho/opencode`):
/// 1) ACP `initialize` + `session/new` com `GEMINI_API_KEY` (variante `gemini`) anuncia
///    modelos `google/gemini-4-{carbon,neon,hydrogen}` e `/api/v2/health` retorna 401 sem senha;
/// 2) `opencode --standalone auth list --format json` em perfil vazio retorna `[]` (`autenticado: false`);
/// 3) `opencode --standalone auth login google-ai-plan --method google` em PTY 40x160 imprime URL
///    validada (`accounts.google.com`), pede URL de retorno e submete com `\r` (rejeitando retorno inválido).
#[tokio::test]
async fn opencode_v2_real_acp_gemini_key_e_pty_google_ultra() -> Res {
    let Some(exe) = achar_opencode_v2_binario() else {
        return Ok(());
    };
    let tabela = Tabela::embutida();
    let v2 = tabela
        .entrada("opencode", "2.5.1")
        .ok_or("entrada opencode 2.5.1 ausente")?;

    let raiz = std::env::temp_dir().join(format!(
        "motor-oc-v2-real-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let perfil = raiz.join("perfil");
    let sessao = raiz.join("sessao");
    let projeto = raiz.join("projeto");
    std::fs::create_dir_all(&projeto)?;
    preparar_pastas_do_perfil(v2, &perfil)?;
    preparar_pastas_da_sessao(v2, &sessao)?;

    // 1. ACP real + GEMINI_API_KEY + HTTP 401 em /api/v2/health
    let chave_gemini = Segredo::novo("AI\x7aaSyProbeRealV2Test1234567890abcdef".to_owned());
    let amb = AmbienteAgente::montar_com_variante(
        v2,
        Some(&chave_gemini),
        Some("gemini"),
        &perfil,
        Some(&sessao),
        "sonda-oc-v2-real",
    );
    let mut filho = processo::subir(&exe, &v2.argumentos, &projeto, amb, false)?;
    let pid = filho.id().ok_or("opencode v2 sem pid")? as i32;

    let res_acp = async {
        let stdin = filho.stdin.take().ok_or("stdin indisponível")?;
        let stdout = filho.stdout.take().ok_or("stdout indisponível")?;
        let (con, _rx) = Conexao::nova(stdin, stdout);

        let anuncio = tokio::time::timeout(
            Duration::from_secs(20),
            con.inicializar("corppane-v2-teste", "0.1.0"),
        )
        .await
        .map_err(|_| "timeout no initialize ACP V2")?
        .map_err(|e| format!("falha no initialize ACP V2: {}", e.mensagem))?;
        assert_eq!(anuncio.protocolo, 1);
        assert_eq!(v2.versao_de(&anuncio), "2.5.1");

        let sa = tokio::time::timeout(
            Duration::from_secs(20),
            con.nova_sessao(&projeto.display().to_string(), &[], &json!({}), None),
        )
        .await
        .map_err(|_| "timeout no session/new ACP V2")?
        .map_err(|e| format!("falha no session/new ACP V2: {}", e.mensagem))?;
        let opcoes_txt = sa.opcoes_config.to_string();
        for modelo_esperado in [
            "google/gemini-4-carbon",
            "google/gemini-4-neon",
            "google/gemini-4-hydrogen",
        ] {
            assert!(
                opcoes_txt.contains(modelo_esperado),
                "esperado modelo {modelo_esperado} com GEMINI_API_KEY; recebido: {opcoes_txt}"
            );
        }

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
            "opencode v2 deveria abrir porta HTTP local"
        );
        for porta in portas {
            let resp = http_get_cru(porta, "/api/v2/health").await?;
            let primeira = resp.lines().next().unwrap_or("");
            assert!(
                primeira.starts_with("HTTP/1.1 401") || primeira.starts_with("HTTP/1.0 401"),
                "esperado 401 sem senha em /api/v2/health (porta {porta}), recebido: {primeira}"
            );
        }
        drop(con);
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    processo::matar_arvore(pid);
    let _ = filho.wait().await;
    res_acp?;

    // 2. auth list --format json em perfil vazio -> autenticado = Some(false) (prova TC10-30)
    let cmd_est = v2.credenciais.estado.as_ref().ok_or("estado ausente")?;
    let perfil_vazio = raiz.join("perfil-vazio");
    let sessao_vazia = raiz.join("sessao-vazia");
    preparar_pastas_do_perfil(v2, &perfil_vazio)?;
    preparar_pastas_da_sessao(v2, &sessao_vazia)?;
    let amb_est = AmbienteAgente {
        vars: motor::login::ambiente(v2, &perfil_vazio, Some(&sessao_vazia), std::env::vars_os())
            .into_iter()
            .collect(),
        segredo: None,
    };
    let mut f_est = processo::subir(&exe, &cmd_est.argumentos, &projeto, amb_est, false)?;
    let mut out_est = Vec::new();
    if let Some(mut s) = f_est.stdout.take() {
        let _ = s.read_to_end(&mut out_est).await;
    }
    let st_est = f_est.wait().await?;
    assert!(st_est.success(), "auth list --format json falhou");
    let val_est: Value = serde_json::from_slice(&out_est)?;
    let conf = interpretar_lista_integracoes_json(&val_est, cmd_est)
        .ok_or("saída de auth list não é array JSON")?;
    assert_eq!(conf.autenticado, Some(false));
    assert_eq!(conf.falta_login, Some(true));

    // 3. PTY login google-ai-plan (40x160 + URL accounts.google.com + submit com \r)
    let cmd_login = v2.credenciais.login.as_ref().ok_or("login ausente")?;
    let sessao_pty = raiz.join("sessao-pty");
    preparar_pastas_da_sessao(v2, &sessao_pty)?;
    let mut vars_pty: std::collections::BTreeMap<OsString, OsString> =
        motor::login::ambiente(v2, &perfil_vazio, Some(&sessao_pty), std::env::vars_os())
            .into_iter()
            .collect();
    for k in ["DISPLAY", "WAYLAND_DISPLAY", "BROWSER"] {
        vars_pty.remove(&OsString::from(k));
    }
    vars_pty.insert(
        OsString::from("DBUS_SESSION_BUS_ADDRESS"),
        OsString::from("unix:path=/nonexistent"),
    );
    let amb_pty = AmbienteAgente {
        vars: vars_pty,
        segredo: None,
    };
    let (mut f_pty, mut master) =
        processo::subir_em_pty(&exe, &cmd_login.argumentos, &projeto, amb_pty, false)?;
    let pid_pty = f_pty.id().ok_or("pty sem pid")? as i32;
    let mut leitor = master.try_clone()?;

    let padroes = v2.credenciais.login_padroes.clone();
    let dominios = v2.credenciais.login_dominios.clone();
    let retornos = v2.credenciais.login_retornos.clone();
    let res_pty = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut analisador = AnalisadorSaidaLogin::novo(padroes.as_ref());
            let mut url_ok = false;
            let mut pediu_cod = false;
            let mut enviou = false;
            let mut recusou = false;
            let mut buf = [0u8; 4096];
            let inicio = Instant::now();
            while inicio.elapsed() < Duration::from_secs(12) {
                let n = leitor.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                for sinal in analisador.alimentar(&buf[..n]) {
                    match sinal {
                        SinalLogin::Endereco(u) => {
                            let val = url_login::validar_url_login(&u, &dominios, &retornos)
                                .map_err(|e| format!("URL reprovada em C10-14: {:?}", e.motivo))?;
                            if val.host == "accounts.google.com" {
                                url_ok = true;
                            }
                        }
                        SinalLogin::PedeCodigo => {
                            pediu_cod = true;
                        }
                        SinalLogin::CodigoRecusado => {
                            recusou = true;
                        }
                        SinalLogin::PerguntaInesperada => {
                            return Err("pergunta inesperada no fluxo google-ai-plan".into());
                        }
                        SinalLogin::CodigoDispositivo(_) => {}
                    }
                }
                if url_ok && pediu_cod && !enviou {
                    enviou = true;
                    master
                        .write_all(b"http://127.0.0.1:1/oauth2callback?code=fake&state=wrong\r")
                        .map_err(|e| e.to_string())?;
                    master.flush().map_err(|e| e.to_string())?;
                }
                if recusou {
                    break;
                }
            }
            if !url_ok {
                return Err("URL accounts.google.com não apareceu no PTY".into());
            }
            if !pediu_cod {
                return Err("prompt de colar URL não apareceu no PTY".into());
            }
            if !recusou {
                return Err("submissão com \\r não foi recebida/recusada pelo OpenCode V2".into());
            }
            Ok(())
        }),
    )
    .await;

    processo::matar_arvore(pid_pty);
    let _ = f_pty.wait().await;
    let _ = std::fs::remove_dir_all(&raiz);

    match res_pty {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(m))) => Err(m.into()),
        Ok(Err(e)) => Err(format!("join pty: {e}").into()),
        Err(_) => Err("timeout esperando saída PTY do OpenCode V2".into()),
    }
}
