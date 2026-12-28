//! Prévia HTML de Arquivos (`GET /api/v1/areas/{area}/arquivos/previa`) no serviço de verdade:
//! cabeçalhos de isolamento, documento autocontido em UTF-8, e nada disso nas outras rotas.
//!
//! O repasse do Desktop (`crates/desktop-core/src/midia_proxy.rs`) é testado no próprio módulo.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::collections::HashMap;
use std::path::Path;

use banco::*;
use serde_json::Value;
use servico::arquivos::MAX_PREVIA_BYTES;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ARQUIVOS: &str = "/api/v1/areas/trabalho/arquivos";
const BOM: &[u8] = b"\xEF\xBB\xBF";

struct Resp {
    status: u16,
    cab: HashMap<String, Vec<String>>,
    corpo: Vec<u8>,
}

impl Resp {
    /// O valor do cabeçalho, que tem de vir uma vez só.
    fn h(&self, nome: &str) -> Option<&str> {
        let v = self.cab.get(nome)?;
        assert_eq!(v.len(), 1, "{nome} repetido: {v:?}");
        Some(v[0].as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).expect("corpo em JSON")
    }
}

async fn pedir(m: &Mesa, metodo: &str, rota: &str, arquivo: &str, cab: &[(&str, &str)]) -> Resp {
    let porta = m.srv.porta_api;
    let mut req = format!(
        "{metodo} {ARQUIVOS}/{rota}?caminho={arquivo} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\n\
         Connection: close\r\nAuthorization: Bearer {}\r\n",
        m.token("ana")
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(60 * S, s.read_to_end(&mut buf))
        .await
        .expect("resposta em 60 s")
        .unwrap();
    let fim = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("cabeçalhos completos");
    let cabeca = String::from_utf8_lossy(&buf[..fim]).into_owned();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .expect("linha de status");
    let mut cab: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in linhas.filter_map(|l| l.split_once(':')) {
        cab.entry(k.trim().to_ascii_lowercase())
            .or_default()
            .push(v.trim().to_owned());
    }
    Resp {
        status,
        cab,
        corpo: buf[fim + 4..].to_vec(),
    }
}

/// Serviço de pé com uma área `trabalho` (Ana é membro) que aponta para `raiz/trabalho`.
async fn mesa(nome: &str, raiz: &Path) -> Mesa {
    let trabalho = raiz.join("trabalho");
    std::fs::create_dir_all(&trabalho).unwrap();
    Mesa::nova(
        nome,
        &format!(
            "raiz_areas = {:?}\narea_padrao = \"trabalho\"\n\n[[area]]\nid = \"trabalho\"\n\
             nome = \"Trabalho\"\ncaminho = {:?}\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
            raiz.display().to_string(),
            trabalho.display().to_string()
        ),
    )
    .await
}

const PAGINA: &str = "<!doctype html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\n\
    <LINK rel=\"stylesheet\" href=\"estilo.css\">\n<style>body > main{color:#123}</style></head>\n\
    <body><main><h1>Relatório: ação €</h1><iframe src=\"a.html\">sem quadro</iframe>\n\
    <Object data=\"b.pdf\"><p>sem objeto</p></object><embed src=\"c.pdf\"></main></body></html>\n";

const PAGINA_PREPARADA: &str = "<!doctype html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\n\
    <basefont rel=\"stylesheet\" href=\"estilo.css\">\n<style>body > main{color:#123}</style></head>\n\
    <body><main><h1>Relatório: ação €</h1><orq-iframe src=\"a.html\">sem quadro</orq-iframe>\n\
    <orq-object data=\"b.pdf\"><p>sem objeto</p></orq-object><basefont src=\"c.pdf\"></main></body></html>\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn previa_html_sai_isolada_e_as_outras_rotas_nao_mudam() {
    let raiz = tempfile::tempdir().unwrap();
    let m = mesa("f8previa", raiz.path()).await;
    let trabalho = raiz.path().join("trabalho");
    std::fs::write(trabalho.join("pagina.html"), PAGINA).unwrap();
    std::fs::write(trabalho.join("foto.svg"), "<svg/>").unwrap();

    let esperado = [BOM, PAGINA_PREPARADA.as_bytes()].concat();
    let tamanho = esperado.len().to_string();

    // GET e HEAD: os mesmos cabeçalhos, com o tamanho do documento preparado.
    for metodo in ["GET", "HEAD"] {
        let r = pedir(
            &m,
            metodo,
            "previa",
            "pagina.html",
            &[("Accept-Encoding", "gzip")],
        )
        .await;
        assert_eq!(r.status, 200, "{metodo}");
        for (nome, valor) in [
            ("connection-allowlist", "()"),
            ("content-security-policy", servico::seguranca::CSP_PREVIA),
            ("content-type", "text/html; charset=utf-8"),
            ("content-length", tamanho.as_str()),
            ("x-dns-prefetch-control", "off"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-resource-policy", "same-origin"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(r.h(nome), Some(valor), "{metodo} {nome}");
        }
        assert_eq!(r.h("content-encoding"), None, "{metodo}");
        assert_eq!(r.h("etag"), None, "{metodo}");
        if metodo == "GET" {
            assert_eq!(
                String::from_utf8_lossy(&r.corpo),
                String::from_utf8_lossy(&esperado)
            );
        } else {
            assert!(r.corpo.is_empty());
        }
    }

    // Baixar e ler como texto entregam o arquivo como está no disco, sem o cabeçalho da prévia.
    let baixado = pedir(&m, "GET", "conteudo", "pagina.html", &[]).await;
    assert_eq!(baixado.status, 200);
    assert_eq!(baixado.h("connection-allowlist"), None);
    assert_eq!(baixado.corpo, PAGINA.as_bytes());
    let texto = pedir(&m, "GET", "texto", "pagina.html", &[]).await;
    assert_eq!(texto.status, 200);
    assert_eq!(texto.h("connection-allowlist"), None);
    assert_eq!(texto.json()["conteudo"], PAGINA);
    assert_eq!(
        std::fs::read_to_string(trabalho.join("pagina.html")).unwrap(),
        PAGINA
    );

    // Os erros de sempre continuam com o mesmo código.
    for (arquivo, status, codigo) in [
        ("foto.svg", 415, "arquivo.tipo_invalido"),
        ("nao-existe.html", 404, "arquivo.nao_encontrado"),
    ] {
        let r = pedir(&m, "GET", "previa", arquivo, &[]).await;
        assert_eq!(r.status, status, "{arquivo}");
        assert_eq!(r.json()["erro"]["codigo"], codigo, "{arquivo}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn previa_html_confere_codificacao_e_tamanho() {
    let raiz = tempfile::tempdir().unwrap();
    let m = mesa("f8codif", raiz.path()).await;
    let trabalho = raiz.path().join("trabalho");

    let utf16 = |marca: &[u8], le: bool| -> Vec<u8> {
        let letras = "<p>olá</p>"
            .encode_utf16()
            .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() });
        marca.iter().copied().chain(letras).collect()
    };
    for (arquivo, corpo) in [
        ("utf16le.html", utf16(b"\xFF\xFE", true)),
        ("utf16be.html", utf16(b"\xFE\xFF", false)),
        ("utf32le.html", b"\xFF\xFE\x00\x00<\x00\x00\x00".to_vec()),
        ("utf32be.htm", b"\x00\x00\xFE\xFF\x00\x00\x00<".to_vec()),
    ] {
        std::fs::write(trabalho.join(arquivo), corpo).unwrap();
        let r = pedir(&m, "GET", "previa", arquivo, &[]).await;
        assert_eq!(r.status, 415, "{arquivo}");
        assert_eq!(
            r.json()["erro"]["codigo"],
            "arquivo.codificacao",
            "{arquivo}"
        );
    }

    // Com a marca de UTF-8 no arquivo, abre, e a marca não se repete.
    std::fs::write(trabalho.join("bom.html"), [BOM, b"<p>ol\xC3\xA1"].concat()).unwrap();
    let r = pedir(&m, "GET", "previa", "bom.html", &[]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo, [BOM, b"<p>ol\xC3\xA1"].concat());

    // O teto é do arquivo: no limite ele abre inteiro, mesmo saindo maior; um byte acima, 413.
    let mut cheio = b"<link>".repeat(MAX_PREVIA_BYTES / 6);
    let trocas = cheio.len() / 6;
    cheio.resize(MAX_PREVIA_BYTES, b'.');
    std::fs::write(trabalho.join("cheio.html"), &cheio).unwrap();
    let r = pedir(&m, "GET", "previa", "cheio.html", &[]).await;
    assert_eq!(r.status, 200);
    let n = BOM.len() + MAX_PREVIA_BYTES + trocas * ("basefont".len() - "link".len());
    assert_eq!(r.corpo.len(), n);
    assert_eq!(r.h("content-length"), Some(n.to_string().as_str()));
    cheio.push(b'.');
    std::fs::write(trabalho.join("cheio.html"), &cheio).unwrap();
    let r = pedir(&m, "GET", "previa", "cheio.html", &[]).await;
    assert_eq!(r.status, 413);
    assert_eq!(r.json()["erro"]["codigo"], "arquivo.grande_demais");
}
