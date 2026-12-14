//! I3 (`docs/multi-instalacao.md`): convite de nó, com o `servico` e o `motor` de verdade.
//!
//! - o código de pareamento sai também como convite, com a raiz TLS quando há
//!   `[instalacao] raiz_tls_nos`;
//! - `motor parear --convite -` pareia **sem** a autoridade de teste nas raízes do sistema (só
//!   pela raiz do convite), guarda a raiz no pareamento, e o `motor executar` seguinte conecta
//!   também sem ela no sistema;
//! - convite com a chave do servidor trocada: o motor recusa depois do `pareado` e **não guarda
//!   nada**; a confirmação humana da impressão segue igual;
//! - convite malformado: o motor sai antes de ir à rede (nenhuma tentativa aparece).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use banco::*;
use serde_json::json;

fn ca_de(nome: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("aceite-{nome}"))
        .join("tls")
        .join("ca.pem")
}

/// O ambiente do motor da mesa, com `SSL_CERT_FILE` escolhido pelo teste.
fn motor(m: &Mesa, ssl_cert_file: &Path) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(&*MOTOR);
    c.env_clear()
        .env("HOME", &m.home)
        .env("XDG_CONFIG_HOME", &m.config)
        .env("XDG_DATA_HOME", &m.dados)
        .env("XDG_RUNTIME_DIR", &m.execucao)
        .env("SSL_CERT_FILE", ssl_cert_file)
        .env("SSL_CERT_DIR", m.dir.join("sem-raizes"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("USER", "teste")
        .kill_on_drop(true);
    c
}

/// Arquivo de raízes vazio: com ele, as "raízes do sistema" do motor não têm a autoridade.
fn sem_raizes(m: &Mesa) -> PathBuf {
    let p = m.dir.join("raizes-vazias.pem");
    std::fs::write(&p, "").unwrap();
    std::fs::create_dir_all(m.dir.join("sem-raizes")).unwrap();
    p
}

fn pareamento_json(m: &Mesa) -> PathBuf {
    m.dados.join("motor").join("pareamento.json")
}

async fn convite(m: &Mesa) -> String {
    let (st, r) = m
        .http("POST", "/v1/pareamentos/codigo", Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    let c = r["convite"].as_str().unwrap().to_owned();
    assert!(c.starts_with("corppane-convite:1."), "{c}");
    assert!(
        c.contains(&format!(".{}.", r["codigo"].as_str().unwrap())),
        "{c}"
    );
    c
}

async fn confirmar_tentativa(m: &Mesa) {
    let t = m.tentativa("ana").await;
    let (st, r) = m
        .http(
            "POST",
            &format!(
                "/v1/pareamentos/{}/confirmar",
                t["tentativa"].as_str().unwrap()
            ),
            Some("ana"),
            Some(json!({"impressao_digital": t["impressao_digital"]})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
}

async fn esperar_saida(f: tokio::process::Child) -> (bool, String) {
    let s = tokio::time::timeout(20 * S, f.wait_with_output())
        .await
        .expect("motor parear não saiu em 20 s")
        .unwrap();
    (
        s.status.success(),
        String::from_utf8_lossy(&s.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convite_com_raiz_pareia_e_conecta_sem_a_autoridade_no_sistema() {
    let nome = "i3-raiz";
    let extra = format!(
        "[instalacao]\ninstancia = \"acme\"\nraiz_tls_nos = {:?}\n",
        ca_de(nome).display().to_string()
    );
    let m = Mesa::nova(nome, &extra).await;
    let c = convite(&m).await;
    // Com a raiz: cinco partes.
    assert_eq!(
        c.trim_start_matches("corppane-convite:").split('.').count(),
        5,
        "{c}"
    );
    let vazio = sem_raizes(&m);

    // Controle: sem convite e sem a autoridade no sistema, o TLS não fecha.
    let codigo_controle = {
        let (_, r) = m
            .http("POST", "/v1/pareamentos/codigo", Some("ana"), None)
            .await;
        r["codigo"].as_str().unwrap().to_owned()
    };
    let f = motor(&m, &vazio)
        .args([
            "parear",
            &format!("wss://localhost:{}", m.rep.porta),
            &codigo_controle,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (ok, err) = esperar_saida(f).await;
    assert!(!ok, "pareou sem a autoridade e sem convite: {err}");
    assert!(!pareamento_json(&m).exists());

    // Com o convite pela entrada padrão.
    let mut f = motor(&m, &vazio)
        .args(["parear", "--convite", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut e = f.stdin.take().unwrap();
        e.write_all(format!("{c}\n").as_bytes()).await.unwrap();
    }
    confirmar_tentativa(&m).await;
    let (ok, err) = esperar_saida(f).await;
    assert!(ok, "motor parear --convite: {err}");
    let p: serde_json::Value =
        serde_json::from_slice(&std::fs::read(pareamento_json(&m)).unwrap()).unwrap();
    let raiz = c.rsplit('.').next().unwrap();
    assert_eq!(p["raiz_tls"], raiz);

    // `motor executar` também só com a raiz guardada.
    let log = std::fs::File::create(m.dir.join("motor-i3.log")).unwrap();
    let _exec = motor(&m, &vazio)
        .arg("executar")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let fim = Instant::now() + 20 * S;
    loop {
        let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
        if l["nos"][0]["estado_conexao"] == "conectado" {
            break;
        }
        assert!(
            Instant::now() < fim,
            "o nó não conectou só com a raiz do pareamento: {l}\n{}",
            std::fs::read_to_string(m.dir.join("motor-i3.log")).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convite_com_chave_trocada_nao_guarda_nada() {
    let m = Mesa::nova("i3-chave", "").await;
    let c = convite(&m).await;
    // Sem raiz configurada: quatro partes; a última é a chave do servidor.
    let partes: Vec<&str> = c.split('.').collect();
    assert_eq!(partes.len(), 4, "{c}");
    let outra =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [9u8; 32]);
    let falso = format!("{}.{}.{}.{outra}", partes[0], partes[1], partes[2]);
    let f = motor(&m, &m.aut.ca)
        .args(["parear", "--convite", &falso])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A confirmação humana acontece antes de o servidor mandar a chave dele.
    confirmar_tentativa(&m).await;
    let (ok, err) = esperar_saida(f).await;
    assert!(!ok, "aceitou chave diferente da do convite: {err}");
    assert!(err.contains("não é a do convite"), "{err}");
    assert!(err.contains("nada foi guardado"), "{err}");
    assert!(!pareamento_json(&m).exists());

    // O convite certo, com outro código, pareia normalmente.
    let c2 = convite(&m).await;
    let f = motor(&m, &m.aut.ca)
        .args(["parear", "--convite", &c2])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    confirmar_tentativa(&m).await;
    let (ok, err) = esperar_saida(f).await;
    assert!(ok, "{err}");
    let p: serde_json::Value =
        serde_json::from_slice(&std::fs::read(pareamento_json(&m)).unwrap()).unwrap();
    // Sem raiz no convite, nada de raiz no pareamento (segue nas raízes do sistema).
    assert!(p.get("raiz_tls").is_none(), "{p}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convite_malformado_sai_sem_ir_a_rede() {
    let m = Mesa::nova("i3-malformado", "").await;
    let c = convite(&m).await;
    for ruim in [
        "isto-nao-e-convite".to_owned(),
        c.replacen("convite:1.", "convite:9.", 1),
        format!("{c}.***"),
    ] {
        let f = motor(&m, &m.aut.ca)
            .args(["parear", "--convite", &ruim])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (ok, err) = esperar_saida(f).await;
        assert!(!ok, "{ruim}: {err}");
        assert!(err.contains("convite"), "{ruim}: {err}");
    }
    let (_, l) = m.http("GET", "/v1/pareamentos", Some("ana"), None).await;
    assert_eq!(l["pareamentos"].as_array().map(Vec::len), Some(0), "{l}");
    assert!(!pareamento_json(&m).exists());
}
