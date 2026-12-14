//! `motor orq-chave` de ponta a ponta, com o motor de verdade (F12): o binário do lado do agente
//! fala com o soquete da sessão, o motor confere o nome, pede o valor ao servidor (aqui o
//! falso), roda o filho e devolve a saída redigida.
//!
//! O que este arquivo prova é a regra do nome depois que o prefixo `ORQ_*` deixou de ser
//! recusado inteiro: as chaves `ORQ_*` do cofre chegam ao filho; as três internas do núcleo
//! (`ORQ_MOTOR`, `ORQ_CHAVE_SOQUETE`, `ORQ_RUNTIME`), o carregador (`LD_*`) e o ambiente dos
//! scripts (`NUCLEO_*`) são recusados pelo cliente e, para quem escreve direto no soquete, pelo
//! motor, antes de qualquer pedido ao servidor. As listas completas estão nos testes de
//! `src/orq_chave.rs`.

mod banco;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use banco::*;
use motor::orq_chave::{self, Pedido, Resposta};
use serde_json::{Value, json};

/// Valor de teste, sem forma de segredo real.
const VALOR: &str = "valor-falso-t6-0123456789";

/// Nomes que não podem virar variável do filho.
const RECUSADOS: [&str; 5] = [
    "ORQ_MOTOR",
    "ORQ_CHAVE_SOQUETE",
    "ORQ_RUNTIME",
    "LD_PRELOAD",
    "NUCLEO_URL",
];

/// Pasta de execução curta: o caminho do soquete da sessão tem de caber em `sun_path` (108
/// bytes) seja qual for a pasta de build. Some no fim do teste.
struct PastaCurta(PathBuf);

impl PastaCurta {
    fn nova() -> Self {
        let p = PathBuf::from(format!("/tmp/oqc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        PastaCurta(p)
    }
}

impl Drop for PastaCurta {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Os `chave.resolver` que chegaram ao servidor falso, na ordem.
fn resolucoes(a: &Ambiente) -> Vec<Value> {
    a.srv
        .estado()
        .pedidos
        .iter()
        .filter(|p| p["nome"] == "chave.resolver")
        .cloned()
        .collect()
}

/// Escreve o pedido direto no soquete da sessão, sem passar pelo cliente: qualquer processo do
/// dono consegue, então é aqui que a regra do motor aparece.
fn pedir_direto(soquete: &Path, nome: &str) -> Resposta {
    let pedido = Pedido {
        nome: nome.to_owned(),
        argv: vec!["sh".to_owned(), "-c".to_owned(), "echo rodou".to_owned()],
        cwd: "/".to_owned(),
        env: [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into(),
    };
    let mut s = UnixStream::connect(soquete).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let texto = serde_json::to_string(&pedido).unwrap();
    s.write_all(format!("{texto}\n").as_bytes()).unwrap();
    let mut linha = String::new();
    BufReader::new(s).read_line(&mut linha).unwrap();
    serde_json::from_str(&linha).unwrap_or_else(|e| panic!("resposta ilegível ({e}): {linha}"))
}

fn texto(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orq_do_cofre_chega_ao_filho_e_as_internas_sao_recusadas() {
    let curta = PastaCurta::nova();
    let mut a = Ambiente::novo("oqc1").await;
    a.execucao = curta.0.clone();
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let soquete = orq_chave::caminho_soquete(&a.pastas(), &s);
    a.esperar(Duration::from_secs(10), "soquete do orq-chave", || {
        soquete.exists()
    })
    .await;

    // O servidor falso tem valor para todos os nomes, inclusive os recusados: se o motor
    // deixasse um deles passar, o filho rodaria com o valor e o teste veria.
    {
        let mut e = a.srv.estado();
        e.chaves_processo
            .insert("ORQ_DESKTOP_ACCESS_ID".to_owned(), VALOR.to_owned());
        for nome in RECUSADOS {
            e.chaves_processo.insert(nome.to_owned(), VALOR.to_owned());
        }
    }
    // O agente recebe o soquete no ambiente; o cliente é o mesmo executável do motor.
    a.env_extra.push((
        orq_chave::VAR_SOQUETE.to_owned(),
        soquete.display().to_string(),
    ));

    // 1) Chave `ORQ_*` do cofre: o filho roda com o valor no ambiente dele, sem o soquete, e a
    //    saída volta redigida.
    let script = "printf 'n=%s v=%s s=%s m=%s' \"${#ORQ_DESKTOP_ACCESS_ID}\" \
                  \"$ORQ_DESKTOP_ACCESS_ID\" \"${ORQ_CHAVE_SOQUETE:-vazio}\" \"$MOTOR_SESSAO\"";
    let r = a.rodar(
        &[
            "orq-chave",
            "ORQ_DESKTOP_ACCESS_ID",
            "--",
            "sh",
            "-c",
            script,
        ],
        None,
    );
    let (saida, erro) = (texto(&r.stdout), texto(&r.stderr));
    assert_eq!(
        r.status.code(),
        Some(0),
        "saída: {saida}\nerro: {erro}\n--- log do motor ---\n{}",
        a.log()
    );
    assert!(saida.contains(&format!("n={} ", VALOR.len())), "{saida}");
    assert!(!saida.contains(VALOR), "{saida}");
    assert!(
        saida.contains(&format!("v={} ", motor::mascara::MARCA_CREDENCIAL)),
        "{saida}"
    );
    assert!(saida.contains("s=vazio "), "{saida}");
    assert!(saida.ends_with(&format!("m={s}")), "{saida}");
    assert!(erro.is_empty(), "{erro}");
    let vistos = resolucoes(&a);
    assert_eq!(vistos.len(), 1, "{vistos:?}");
    assert_eq!(
        vistos[0]["dados"],
        json!({"sessao": s, "nome": "ORQ_DESKTOP_ACCESS_ID", "executavel": "sh"})
    );

    // 2) Outra `ORQ_*` que o servidor não entrega: o nome passa pelo motor e a recusa é a do
    //    servidor, não a do nome.
    let r = a.rodar(&["orq-chave", "ORQ_BACKUP_CHAVE", "--", "true"], None);
    let erro = texto(&r.stderr);
    assert_eq!(r.status.code(), Some(orq_chave::CODIGO_RECUSA), "{erro}");
    assert!(erro.contains("item indisponível para processo"), "{erro}");
    assert!(!erro.contains("nome inválido"), "{erro}");
    let vistos = resolucoes(&a);
    assert_eq!(vistos.len(), 2, "{vistos:?}");
    assert_eq!(vistos[1]["dados"]["nome"], "ORQ_BACKUP_CHAVE");

    // 3) Pelo cliente, as internas e as demais proibidas param antes do soquete.
    for nome in RECUSADOS {
        let r = a.rodar(&["orq-chave", nome, "--", "sh", "-c", "echo rodou"], None);
        let erro = texto(&r.stderr);
        assert_eq!(
            r.status.code(),
            Some(orq_chave::CODIGO_RECUSA),
            "{nome}: {erro}"
        );
        assert!(
            erro.starts_with("orq-chave: nome inválido"),
            "{nome}: {erro}"
        );
        assert!(
            erro.trim_end().ends_with(&format!("recebido: {nome}")),
            "{nome}: {erro}"
        );
        assert!(r.stdout.is_empty(), "{nome}: {}", texto(&r.stdout));
    }
    assert_eq!(resolucoes(&a).len(), 2, "o cliente recusa antes do soquete");

    // 4) Direto no soquete, sem o cliente: quem recusa é o motor, antes de pedir o valor.
    for nome in RECUSADOS {
        let r = pedir_direto(&soquete, nome);
        assert_eq!(r.codigo, orq_chave::CODIGO_RECUSA, "{nome}: {r:?}");
        assert_eq!(
            r.recusa.as_deref(),
            Some(orq_chave::RECUSA_NOME),
            "{nome}: {r:?}"
        );
        assert!(r.saida.is_empty() && r.erro.is_empty(), "{nome}: {r:?}");
    }
    assert_eq!(
        resolucoes(&a).len(),
        2,
        "o motor recusa antes de pedir o valor"
    );

    // Controle do caminho direto: com um nome aceito, o mesmo pedido roda o filho.
    let r = pedir_direto(&soquete, "ORQ_DESKTOP_ACCESS_ID");
    assert_eq!(r.recusa, None, "{r:?}");
    assert_eq!(r.codigo, 0, "{r:?}");
    assert_eq!(r.saida, "rodou\n", "{r:?}");
    assert_eq!(resolucoes(&a).len(), 3);
}
