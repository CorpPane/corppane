//! : rotas reais com a queda do `openat2` forçada.
//!
//! Em produção, `RestrictSUIDSGID=yes` faz o filtro seccomp do systemd responder `ENOSYS` ao
//! `openat2`; o `nucleo_fundacao::confinado` cai para `openat` componente a componente. Aqui a
//! queda é ligada no começo de cada teste (o estado é do processo: este binário inteiro roda na
//! queda) e se confere, pela rota de verdade, que:
//!
//! - Arquivos (`arquivos.rs`): árvore, texto e conteúdo leem; link simbólico dá `403` sem vazar;
//! - publicado estático (`c4_estatico.rs`): a cópia `foto` sai da área sem os links e a página é
//!   servida pelo host por caminho; o ao vivo (`aovivo`) lê a pasta da área a cada pedido, sem
//!   seguir link (nem para dentro da pasta);
//! - `publicado criar --de-ratoeira` (`c4_apps.rs`, o erro da): lê o `ratoeira-play.json`
//!   e recusa o que passa por link.
//!
//! As suítes grandes também rodam inteiras na queda com `NUCLEO_TESTE_QUEDA_OPENAT2=1` (o
//! `Srv::novo` liga a queda em modo de teste no laço local).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::time::Duration;

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir};
use nucleo_subir::c4::repositorio::EntradaHospedagemConfig;
use serde_json::{Value, json};
use servico::operador_local as cli;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HOST_CAMINHO: &str = "app.exemplo-app.invalid";
const HEX_APROVADO: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
const INDEX: &str = "<!DOCTYPE html><p>queda-openat2</p>";

fn queda() {
    nucleo_fundacao::confinado::forcar_queda_openat2();
    assert!(nucleo_fundacao::confinado::queda_ativa());
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn escrever(caminho: &std::path::Path, conteudo: &str) {
    std::fs::create_dir_all(caminho.parent().unwrap()).unwrap();
    std::fs::write(caminho, conteudo).unwrap();
}

async fn ler(amb: &Ambiente, rota: &str, caminho: &str) -> Resp {
    pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/areas/trabalho/arquivos/{rota}?caminho={caminho}"),
        &[bearer(TOK_ADM)],
        None,
    )
    .await
}

// ------------------------------------------------------------ arquivos.rs

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arquivos_le_e_recusa_link_na_queda() {
    queda();
    let amb = subir().await;
    let r = &amb.raiz_trabalho;
    escrever(&r.join("docs/sub/fundo.txt"), "fundo-da-arvore");
    std::os::unix::fs::symlink("/etc", r.join("docs/fora")).unwrap();
    std::os::unix::fs::symlink("ok.txt", r.join("docs/atalho.txt")).unwrap();
    std::os::unix::fs::symlink(r.join("docs/sub"), r.join("docs/pasta-link")).unwrap();

    let a = ler(&amb, "arvore", "docs").await;
    assert_eq!(a.status, 200, "{}", texto(&a));
    let itens = a.json()["itens"].as_array().cloned().unwrap_or_default();
    assert!(itens.iter().any(|i| i["nome"] == "ok.txt"), "{itens:?}");
    assert!(itens.iter().any(|i| i["nome"] == "sub"), "{itens:?}");

    let c = ler(&amb, "conteudo", "docs/ok.txt").await;
    assert_eq!(c.status, 200, "{}", texto(&c));
    assert_eq!(texto(&c), "conteudo-i2");
    let c = ler(&amb, "conteudo", "docs/sub/fundo.txt").await;
    assert_eq!(c.status, 200, "{}", texto(&c));
    assert_eq!(texto(&c), "fundo-da-arvore");
    let t = ler(&amb, "texto", "docs/ok.txt").await;
    assert_eq!(t.status, 200, "{}", texto(&t));
    assert!(texto(&t).contains("conteudo-i2"), "{}", texto(&t));

    // Link no fim, link no meio e link para fora: 403, sem um byte do alvo.
    for lk in [
        "docs/atalho.txt",
        "docs/pasta-link/fundo.txt",
        "docs/fora/passwd",
    ] {
        for rota in ["conteudo", "texto"] {
            let x = ler(&amb, rota, lk).await;
            assert_eq!(x.status, 403, "{rota} {lk}: {}", texto(&x));
            assert!(!texto(&x).contains("root:"), "{rota} {lk}");
            assert!(!texto(&x).contains("fundo-da-arvore"), "{rota} {lk}");
        }
    }
    // Pasta por link na árvore: recusada, não listada.
    let x = ler(&amb, "arvore", "docs/pasta-link").await;
    assert_eq!(x.status, 403, "{}", texto(&x));
    // `..` e absoluto nunca abrem nada fora.
    for ruim in [
        "docs/../docs/ok.txt",
        "..%2Fetc%2Fpasswd",
        "%2Fetc%2Fpasswd",
    ] {
        let x = ler(&amb, "conteudo", ruim).await;
        assert!(
            matches!(x.status, 400 | 403 | 404),
            "{ruim}: {} {}",
            x.status,
            texto(&x)
        );
        assert!(!texto(&x).contains("root:"), "{ruim}");
    }
    // Inexistente: 404.
    assert_eq!(ler(&amb, "conteudo", "docs/nada.txt").await.status, 404);

    // Escrita confinada (pasta-mãe + temporário + troca) também pela queda.
    let criar = |caminho: &str, chave: &str| {
        let corpo = json!({"caminho": caminho, "tipo": "arquivo", "conteudo": "gravado-na-queda"});
        let chave = format!("queda-openat2-{chave}-0123456789");
        async move {
            pedir(
                amb.porta,
                "POST",
                "/api/v1/areas/trabalho/arquivos/criar",
                &[
                    bearer(TOK_ADM),
                    origem(),
                    acao(),
                    ("Idempotency-Key", chave),
                ],
                Some(&corpo.to_string()),
            )
            .await
        }
    };
    let w = criar("docs/sub/novo.txt", "criar").await;
    assert_eq!(w.status, 201, "{}", texto(&w));
    assert_eq!(
        std::fs::read_to_string(r.join("docs/sub/novo.txt")).unwrap(),
        "gravado-na-queda"
    );
    // Criar através de pasta por link: recusado, nada aparece no alvo.
    let w = criar("docs/pasta-link/outro.txt", "link").await;
    assert!(
        matches!(w.status, 400 | 403 | 404),
        "{} {}",
        w.status,
        texto(&w)
    );
    assert!(!r.join("docs/sub/outro.txt").exists());
}

// ------------------------------------------------------------ c4_estatico.rs

async fn hospedagem(amb: &Ambiente, host_caminho: Option<&str>) {
    amb.nucleo
        .c4
        .salvar_hospedagem_config(
            &EntradaHospedagemConfig {
                dominio_portal: "portal.exemplo.invalid".to_owned(),
                dominio_apps: if host_caminho.is_some() {
                    String::new()
                } else {
                    i2_comum::DOMINIO_APPS.to_owned()
                },
                dominio_publicados: if host_caminho.is_some() {
                    None
                } else {
                    Some("pub.exemplo-pub.invalid".to_owned())
                },
                modo_dev_loopback: false,
                bilhete_ttl_s: 45,
                previa_isolada_habilitada: false,
                previa_estado_habilitado: false,
                previa_segredo_enc: None,
                etag: format!("hc-queda-{}", host_caminho.is_some()),
                ator_pessoa: "adm".to_owned(),
                mesmo_site_aceito: false,
                host_hospedagem: host_caminho.map(str::to_owned),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar hospedagem_config");
    servico::c4_ponte::invalidar_dominios();
}

async fn pedir_host(porta: u16, caminho: &str, host: &str) -> Resp {
    let req = format!("GET {caminho} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 30 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let mut corpo = buf.get(i + 4..).unwrap_or_default().to_vec();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cab: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cab.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    if cab
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        let mut out = Vec::new();
        let mut r: &[u8] = &corpo;
        while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
            r = &r[i + 2..];
            if n == 0 || r.len() < n {
                break;
            }
            out.extend_from_slice(&r[..n]);
            r = &r[n..];
            r = r.strip_prefix(b"\r\n").unwrap_or(r);
        }
        corpo = out;
    }
    Resp { status, cab, corpo }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_estatico_copia_e_serve_na_queda() {
    queda();
    let amb = subir().await;
    hospedagem(&amb, None).await;
    let r = &amb.raiz_trabalho;
    escrever(&r.join("site/index.html"), INDEX);
    escrever(&r.join("site/css/a.css"), "p{color:red}");
    escrever(&r.join("fora.txt"), "fora-da-pasta");
    std::os::unix::fs::symlink("../../fora.txt", r.join("site/css/link.css")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", r.join("site/passwd")).unwrap();

    let corpo = json!({
        "slug": "relatorio",
        "titulo": "Relatório",
        "modo": "foto",
        "area_id": "trabalho",
        "origem_rel": "site/index.html",
        "arquivos_permitidos": ["css"],
        "visibilidade": "time",
    });
    let c = pedir(
        amb.porta,
        "POST",
        "/api/v1/publicados",
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            ("Idempotency-Key", "queda-openat2-pub-0123456789".to_owned()),
        ],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(c.status, 201, "{}", texto(&c));
    let j: Value = c.json();
    assert_eq!(j["foto"]["itens"], 2, "{j}");

    // Cópia fora da área, sem os links.
    let pasta = amb.srv.cfg.pasta_dados.join("publicados/relatorio");
    let copia = std::fs::read_dir(&pasta)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(copia.join("css/a.css").is_file());
    assert!(!copia.join("css/link.css").exists());
    assert!(!copia.join("passwd").exists());

    // Público e liberado, servido pelo host por caminho (abrir_na_foto).
    sqlx::query(
        "UPDATE publicados SET visibilidade = 'publico', config_hash_sha256 = ?1, \
         aprovacao_hash_sha256 = ?1, liberado_por = 'adm', liberado_em = ?2 WHERE slug = 'relatorio'",
    )
    .bind(HEX_APROVADO)
    .bind(servico::util::agora_unix())
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("expor publicado");
    servico::c4_ponte::invalidar_dominios();
    hospedagem(&amb, Some(HOST_CAMINHO)).await;

    let p = pedir_host(amb.porta, "/relatorio/", HOST_CAMINHO).await;
    assert_eq!(p.status, 200, "{}", texto(&p));
    assert_eq!(texto(&p), INDEX);
    let p = pedir_host(amb.porta, "/relatorio/css/a.css", HOST_CAMINHO).await;
    assert_eq!(p.status, 200, "{}", texto(&p));
    assert_eq!(texto(&p), "p{color:red}");
    for nada in [
        "/relatorio/css/link.css",
        "/relatorio/passwd",
        "/relatorio/fora.txt",
    ] {
        let p = pedir_host(amb.porta, nada, HOST_CAMINHO).await;
        assert_eq!(p.status, 404, "{nada}: {}", texto(&p));
        assert!(!texto(&p).contains("fora-da-pasta") && !texto(&p).contains("root:"));
    }
}

// ------------------------------------------------------------ c4_apps.rs (--de-ratoeira)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_de_ratoeira_pelo_operador_na_queda() {
    queda();
    let amb = subir().await;
    hospedagem(&amb, None).await;
    let r = &amb.raiz_trabalho;
    escrever(&r.join("playground/dramas/index.html"), "<h1>dramas</h1>");
    escrever(&r.join("playground/dramas/img/capa.svg"), "<svg/>");
    escrever(
        &r.join("playground/dramas/ratoeira-play.json"),
        "{\"nome\":\"dramas\",\"tipo\":\"pagina\",\"titulo\":\"Dramas\",\"descricao\":\"d\",\
          \"dono\":\"leo@exemplo.com\",\"acesso\":\"time\",\"entrada\":\"index.html\"}",
    );
    std::os::unix::fs::symlink(r.join("playground/dramas"), r.join("playground/link")).unwrap();

    let soquete = cli::caminho_soquete(&amb.srv.cfg.pasta_dados);
    let ouvinte = cli::abrir_soquete(&soquete).unwrap();
    let (_parar, parar_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(cli::servir(amb.srv.clone(), ouvinte, parar_rx));
    let s = soquete.to_str().unwrap().to_owned();
    let operar = |json_rel: &'static str| {
        let a: Vec<String> = [
            "publicado",
            "criar",
            "--soquete",
            s.as_str(),
            "--pessoa",
            "adm",
            "--json",
            "--area",
            "trabalho",
            "--de-ratoeira",
            json_rel,
        ]
        .iter()
        .map(|x| (*x).to_owned())
        .collect();
        let op = cli::parsear_args(&a).unwrap();
        let soq = soquete.clone();
        async move { cli::pedir(&soq, &cli::montar_pedido(&op)).await.unwrap() }
    };

    // Página sem `modo`: ao vivo da pasta inteira.
    let v = operar("playground/dramas/ratoeira-play.json").await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["resultado"]["publicado"]["modo"], "aovivo", "{v}");
    assert_eq!(
        v["resultado"]["publicado"]["arquivos_permitidos"],
        json!(["*"]),
        "{v}"
    );
    let v = operar("playground/link/ratoeira-play.json").await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(
        v["erro"]["codigo"], "publicado.ratoeira_symlink_proibido",
        "{v}"
    );
    let v = operar("playground/nada/ratoeira-play.json").await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(
        v["erro"]["codigo"], "publicado.ratoeira_nao_encontrado",
        "{v}"
    );
}

// ------------------------------------------------------------ c4_estatico.rs (aovivo)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_aovivo_le_a_pasta_na_queda() {
    queda();
    let amb = subir().await;
    hospedagem(&amb, None).await;
    let r = &amb.raiz_trabalho;
    escrever(&r.join("site/index.html"), INDEX);
    escrever(&r.join("site/css/a.css"), "p{color:red}");
    escrever(&r.join("fora.txt"), "fora-da-pasta");
    std::os::unix::fs::symlink("../../fora.txt", r.join("site/css/link.css")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", r.join("site/passwd")).unwrap();
    std::os::unix::fs::symlink("index.html", r.join("site/dentro.html")).unwrap();

    let corpo = json!({
        "slug": "relatorio",
        "titulo": "Relatório",
        "modo": "aovivo",
        "area_id": "trabalho",
        "origem_rel": "site",
        "arquivos_permitidos": ["*"],
        "visibilidade": "time",
    });
    let c = pedir(
        amb.porta,
        "POST",
        "/api/v1/publicados",
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            (
                "Idempotency-Key",
                "queda-openat2-vivo-0123456789".to_owned(),
            ),
        ],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(c.status, 201, "{}", texto(&c));
    // Ao vivo não copia nada.
    assert!(
        !amb.srv
            .cfg
            .pasta_dados
            .join("publicados/relatorio")
            .exists()
    );

    sqlx::query(
        "UPDATE publicados SET visibilidade = 'publico', config_hash_sha256 = ?1, \
         aprovacao_hash_sha256 = ?1, liberado_por = 'adm', liberado_em = ?2 WHERE slug = 'relatorio'",
    )
    .bind(HEX_APROVADO)
    .bind(servico::util::agora_unix())
    .execute(amb.nucleo.c4.nucleo())
    .await
    .expect("expor publicado");
    servico::c4_ponte::invalidar_dominios();
    hospedagem(&amb, Some(HOST_CAMINHO)).await;

    let p = pedir_host(amb.porta, "/relatorio/", HOST_CAMINHO).await;
    assert_eq!(p.status, 200, "{}", texto(&p));
    assert_eq!(texto(&p), INDEX);
    let p = pedir_host(amb.porta, "/relatorio/css/a.css", HOST_CAMINHO).await;
    assert_eq!(p.status, 200, "{}", texto(&p));
    // Lido a cada pedido: mudar a pasta muda o que sai.
    escrever(&r.join("site/css/a.css"), "p{color:blue}");
    let p = pedir_host(amb.porta, "/relatorio/css/a.css", HOST_CAMINHO).await;
    assert_eq!(texto(&p), "p{color:blue}");
    for nada in [
        "/relatorio/css/link.css",
        "/relatorio/passwd",
        "/relatorio/dentro.html",
        "/relatorio/fora.txt",
        "/relatorio/%2e%2e/fora.txt",
    ] {
        let p = pedir_host(amb.porta, nada, HOST_CAMINHO).await;
        assert_eq!(p.status, 404, "{nada}: {}", texto(&p));
        assert!(!texto(&p).contains("fora-da-pasta") && !texto(&p).contains("root:"));
    }
}
