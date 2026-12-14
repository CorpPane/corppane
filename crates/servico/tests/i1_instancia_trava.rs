//! I1 (`docs/multi-instalacao.md`): `[instalacao] instancia` e a trava exclusiva da pasta de
//! dados do `servico`.
//!
//! - um segundo `servico executar` com a **mesma pasta** e **outras portas** sai com erro claro
//!   (com o pid de quem segura), sem abrir porta nenhuma, e o primeiro segue de pé;
//! - a trava cai com o processo: depois de `SIGTERM` ou de `SIGKILL`, outro sobe na mesma pasta;
//! - o nome da instância vai para `enderecos.json` (a rota de instalação fica em `n4_instalacao.rs`);
//! - `servico conferir` recusa nome de instância inválido.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::path::{Path, PathBuf};
use std::time::Duration;

use banco::*;
use serde_json::Value;

const EXTRA: &str = "[instalacao]\ninstancia = \"acme\"\n";

fn gravar_0600(p: &Path, t: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A configuração da mesa com as duas portas trocadas (a pasta de dados continua a mesma).
fn config_com_portas(m: &Mesa, nome: &str, porta_nos: u16, porta_api: u16) -> PathBuf {
    let t = std::fs::read_to_string(&m.srv.arquivo_cfg).unwrap();
    let antes_nos = format!("endereco_nos = \"127.0.0.1:{}\"", m.srv.porta_nos);
    let antes_api = format!("endereco_api = \"127.0.0.1:{}\"", m.srv.porta_api);
    assert!(t.contains(&antes_nos) && t.contains(&antes_api), "{t}");
    let t = t
        .replace(
            &antes_nos,
            &format!("endereco_nos = \"127.0.0.1:{porta_nos}\""),
        )
        .replace(
            &antes_api,
            &format!("endereco_api = \"127.0.0.1:{porta_api}\""),
        );
    let p = m.dir.join(nome);
    gravar_0600(&p, &t);
    p
}

fn enderecos(dados: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dados.join("enderecos.json")).unwrap()).unwrap()
}

/// `servico executar` que tem de sair sozinho (sem subir): devolve o código e a saída de erro.
async fn executar_que_sai(cfg: &Path) -> (std::process::ExitStatus, String) {
    let mut c = tokio::process::Command::new(servico_exe());
    c.env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args(["executar", "--config"])
        .arg(cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let saida = tokio::time::timeout(Duration::from_secs(30), c.output())
        .await
        .expect("o segundo servico não saiu em 30 s: a trava não barrou")
        .unwrap();
    (
        saida.status,
        String::from_utf8_lossy(&saida.stderr).into_owned(),
    )
}

fn segundo(m: &Mesa, cfg: PathBuf, porta_nos: u16, porta_api: u16, log: &str) -> Servidor {
    Servidor {
        dados: m.srv.dados.clone(),
        ca_consumo: None,
        env_extra: Vec::new(),
        args_extra: Vec::new(),
        arquivo_cfg: cfg,
        log: m.dir.join(log),
        porta_nos,
        porta_api,
        filho: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn segundo_servico_na_mesma_pasta_sai_e_o_primeiro_segue() {
    let mut m = Mesa::nova("i1-trava", EXTRA).await;
    let pid1 = m.srv.filho.as_ref().and_then(|f| f.id()).unwrap();
    assert_eq!(enderecos(&m.srv.dados)["instancia"], "acme");
    assert_eq!(
        std::fs::read_to_string(m.srv.dados.join("trava"))
            .unwrap()
            .trim(),
        pid1.to_string()
    );

    let (pn, pa) = (porta_livre(), porta_livre());
    let cfg2 = config_com_portas(&m, "servico-2.toml", pn, pa);
    let (st, err) = executar_que_sai(&cfg2).await;
    assert!(!st.success(), "o segundo subiu na mesma pasta: {err}");
    assert!(err.contains("pasta de dados em uso"), "{err}");
    assert!(err.contains(&format!("pid {pid1}")), "{err}");
    // Saiu antes de abrir porta.
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", pa))
            .await
            .is_err()
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", pn))
            .await
            .is_err()
    );
    // O primeiro segue respondendo, e o `enderecos.json` ainda é o dele.
    let (s, _) = http_bruto(m.srv.porta_api, "GET", "/saude", &[], None)
        .await
        .unwrap();
    assert_eq!(s, 200);
    assert_eq!(
        enderecos(&m.srv.dados)["api"],
        format!("127.0.0.1:{}", m.srv.porta_api)
    );

    // SIGTERM solta a trava: o segundo sobe na mesma pasta.
    assert!(m.srv.sigterm().await.success());
    let mut s2 = segundo(&m, cfg2.clone(), pn, pa, "servico-2.log");
    s2.subir().await;
    assert_eq!(enderecos(&m.srv.dados)["api"], format!("127.0.0.1:{pa}"));
    assert_eq!(enderecos(&m.srv.dados)["instancia"], "acme");

    // Enquanto o segundo roda, o primeiro (portas originais) é quem fica de fora agora.
    let (st, err) = executar_que_sai(&m.srv.arquivo_cfg).await;
    assert!(
        !st.success() && err.contains("pasta de dados em uso"),
        "{err}"
    );

    // SIGKILL também solta (a trava é do processo, não um arquivo para apagar).
    s2.sigkill().await;
    m.srv.subir().await;
    let (s, _) = http_bruto(m.srv.porta_api, "GET", "/saude", &[], None)
        .await
        .unwrap();
    assert_eq!(s, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conferir_recusa_nome_de_instancia_invalido() {
    let m = Mesa::nova("i1-conferir", EXTRA).await;
    let t = std::fs::read_to_string(&m.srv.arquivo_cfg).unwrap();
    for ruim in ["Acme", "acme_2", "-acme", "acme-", "", &"a".repeat(33)] {
        let p = m.dir.join("ruim.toml");
        gravar_0600(
            &p,
            &t.replace("instancia = \"acme\"", &format!("instancia = {ruim:?}")),
        );
        let r = std::process::Command::new(servico_exe())
            .env("ORQ_TESTE_TOKEN_PESSOA", "1")
            .args(["conferir", "--config"])
            .arg(&p)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&r.stderr);
        assert!(!r.status.success(), "{ruim:?} passou");
        assert!(err.contains("instalacao.instancia"), "{ruim:?}: {err}");
    }
    let r = std::process::Command::new(servico_exe())
        .env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args(["conferir", "--config"])
        .arg(&m.srv.arquivo_cfg)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
}
