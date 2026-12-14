//! M1-WIRE-2b: `PATCH /api/v1/uploads/{id}` em streaming (sem `.collect()`, `Content-Length`
//! obrigatório, SHA-256 incremental) e `GET/HEAD /api/v1/midias/{id}` com `Range` e o `404` único.
//!
//! Escritos sem rodar (regra do: sem cargo); quem roda é a integração.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::time::Duration;

use i2_comum::{Resp, TOK_ADM, TOK_BOB, acao, bearer, origem, pedir, subir};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CT_FATIA: &str = "application/offset+octet-stream";

/// Pedido cru: a cabeça vai como está (o teste escolhe `Content-Length` ou `chunked`).
async fn cru(porta: u16, cabeca: &str, corpo: &[u8]) -> Resp {
    let mut bytes = cabeca.as_bytes().to_vec();
    bytes.extend_from_slice(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(&bytes).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cab_txt = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default().to_vec();
    let mut linhas = cab_txt.lines();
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
    Resp {
        status,
        cab,
        corpo: resto,
    }
}

fn cabeca(porta: u16, metodo: &str, caminho: &str, extra: &[(&str, String)]) -> String {
    let mut c =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    for (k, v) in extra {
        c.push_str(&format!("{k}: {v}\r\n"));
    }
    c
}

fn mutar(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

/// `PATCH` de fatia com `Content-Length` certo.
async fn fatia(porta: u16, tok: &str, id: &str, offset: u64, dados: &[u8]) -> Resp {
    let mut extra = mutar(tok);
    extra.push(("Upload-Offset", offset.to_string()));
    extra.push(("Content-Type", CT_FATIA.to_owned()));
    extra.push(("Content-Length", dados.len().to_string()));
    let c = cabeca(porta, "PATCH", &format!("/api/v1/uploads/{id}"), &extra) + "\r\n";
    cru(porta, &c, dados).await
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

async fn abrir_upload(porta: u16, tok: &str, tamanho: u64, mime: &str) -> String {
    let corpo = json!({
        "destino": "anexo",
        "tamanho_bytes": tamanho,
        "mime": mime,
        "nome": "foto.png",
    })
    .to_string();
    let r = pedir(porta, "POST", "/api/v1/uploads", &mutar(tok), Some(&corpo)).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    r.json()["upload_id"].as_str().unwrap().to_owned()
}

async fn concluir(porta: u16, tok: &str, id: &str) -> Resp {
    pedir(
        porta,
        "POST",
        &format!("/api/v1/uploads/{id}/concluir"),
        &mutar(tok),
        None,
    )
    .await
}

async fn offset(porta: u16, tok: &str, id: &str) -> Option<String> {
    let r = pedir(
        porta,
        "HEAD",
        &format!("/api/v1/uploads/{id}"),
        &[bearer(tok), origem()],
        None,
    )
    .await;
    r.h("upload-offset").map(str::to_owned)
}

// ------------------------------------------------------------ PATCH em streaming

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn patch_em_streaming_exige_content_length_e_soma_o_sha_por_fatia() {
    let amb = subir().await;
    let p = amb.porta;
    let dados: Vec<u8> = (0u32..3000).map(|i| (i % 251) as u8).collect();
    let id = abrir_upload(p, TOK_ADM, 3000, "image/png").await;

    // Sem Content-Length (chunked): 411 antes de gravar, offset parado.
    let mut extra = mutar(TOK_ADM);
    extra.push(("Upload-Offset", "0".to_owned()));
    extra.push(("Content-Type", CT_FATIA.to_owned()));
    extra.push(("Transfer-Encoding", "chunked".to_owned()));
    let c = cabeca(p, "PATCH", &format!("/api/v1/uploads/{id}"), &extra) + "\r\n";
    let r = cru(p, &c, b"5\r\n01234\r\n0\r\n\r\n").await;
    assert_eq!(r.status, 411, "{:?}", r.json());
    assert_eq!(r.codigo(), "upload.tamanho_obrigatorio");
    assert_eq!(offset(p, TOK_ADM, &id).await.as_deref(), Some("0"));

    // Content-Length acima de 8 MiB: o filtro corta pelo declarado (sem ler o corpo).
    let mut extra = mutar(TOK_ADM);
    extra.push(("Upload-Offset", "0".to_owned()));
    extra.push(("Content-Type", CT_FATIA.to_owned()));
    extra.push(("Content-Length", (8 * 1024 * 1024 + 1).to_string()));
    let c = cabeca(p, "PATCH", &format!("/api/v1/uploads/{id}"), &extra) + "\r\n";
    let r = cru(p, &c, b"").await;
    assert_eq!(r.status, 413);

    // Três fatias, com uma recusa (415) no meio: o resumo incremental segue certo.
    let r = fatia(p, TOK_ADM, &id, 0, &dados[..1000]).await;
    assert_eq!(r.status, 204, "{:?}", r.json());
    assert_eq!(r.h("upload-offset"), Some("1000"));
    let mut extra = mutar(TOK_ADM);
    extra.push(("Upload-Offset", "1000".to_owned()));
    extra.push(("Content-Type", "application/json".to_owned()));
    extra.push(("Content-Length", "10".to_owned()));
    let c = cabeca(p, "PATCH", &format!("/api/v1/uploads/{id}"), &extra) + "\r\n";
    let r = cru(p, &c, b"0123456789").await;
    assert_eq!(r.status, 415);
    let r = fatia(p, TOK_ADM, &id, 1000, &dados[1000..2000]).await;
    assert_eq!(r.status, 204);
    // Repetir a fatia já aplicada: idempotente pelo offset (409 com o offset atual, nada grava).
    let r = fatia(p, TOK_ADM, &id, 1000, &dados[1000..2000]).await;
    assert_eq!(r.status, 409);
    assert_eq!(r.json()["erro"]["detalhes"]["offset_atual"], 2000);
    let r = fatia(p, TOK_ADM, &id, 2000, &dados[2000..]).await;
    assert_eq!(r.status, 204);

    // Upload de outra pessoa: 404 sem dizer que existe.
    let r = fatia(p, TOK_BOB, &id, 3000, b"x").await;
    assert_eq!(r.status, 404);
    assert_eq!(r.codigo(), "upload.nao_encontrado");

    let r = concluir(p, TOK_ADM, &id).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["sha256"], sha256_hex(&dados));
    assert_eq!(v["midia_id"], id.as_str());
    // Repetir o /concluir devolve o mesmo corpo.
    let r2 = concluir(p, TOK_ADM, &id).await;
    assert_eq!(r2.json(), v);
}

// ------------------------------------------------------------ mídias

/// Status, corpo e cabeçalhos que interessam de uma resposta.
type Assinatura = (u16, Vec<u8>, Vec<(String, Option<String>)>);

/// O que tem de ser igual entre dois `404` da mídia.
fn assinatura(r: &Resp) -> Assinatura {
    let chaves = [
        "content-type",
        "content-length",
        "content-security-policy",
        "cache-control",
        "x-content-type-options",
        "cross-origin-resource-policy",
        "etag",
        "accept-ranges",
        "content-range",
        "content-disposition",
    ];
    (
        r.status,
        r.corpo.clone(),
        chaves
            .iter()
            .map(|k| ((*k).to_owned(), r.h(k).map(str::to_owned)))
            .collect(),
    )
}

async fn ler_midia(
    porta: u16,
    metodo: &str,
    tok: &str,
    id: &str,
    extra: &[(&str, String)],
) -> Resp {
    let mut cab = vec![bearer(tok), origem()];
    cab.extend(extra.iter().cloned());
    pedir(porta, metodo, &format!("/api/v1/midias/{id}"), &cab, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn midia_do_anexo_com_range_e_o_mesmo_404_para_tudo() {
    let amb = subir().await;
    let p = amb.porta;
    // D6: o tipo só é servido se a assinatura do conteúdo bater com o `mime` declarado.
    let mut dados: Vec<u8> = b"\x89PNG\r\n\x1a\n".to_vec();
    dados.extend(8u8..30);
    let id = abrir_upload(p, TOK_ADM, 30, "image/png").await;
    assert_eq!(fatia(p, TOK_ADM, &id, 0, &dados).await.status, 204);
    let r = concluir(p, TOK_ADM, &id).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let etag = format!("\"{}\"", sha256_hex(&dados));

    // Dona: 200 inteiro, com ETag forte, CSP de conteúdo e inline (imagem).
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo, dados);
    assert_eq!(r.h("etag"), Some(etag.as_str()));
    assert_eq!(r.h("accept-ranges"), Some("bytes"));
    assert_eq!(r.h("content-type"), Some("image/png"));
    assert_eq!(r.h("content-disposition"), Some("inline"));
    assert!(
        r.h("content-security-policy")
            .unwrap()
            .starts_with("sandbox")
    );

    // Range, sufixo, If-Range certo e errado, multi-range e fora do tamanho.
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[("Range", "bytes=0-9".to_owned())]).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.h("content-range"), Some("bytes 0-9/30"));
    assert_eq!(r.corpo, &dados[..10]);
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[("Range", "bytes=-5".to_owned())]).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.corpo, &dados[25..]);
    let r = ler_midia(
        p,
        "GET",
        TOK_ADM,
        &id,
        &[
            ("Range", "bytes=0-1".to_owned()),
            ("If-Range", etag.clone()),
        ],
    )
    .await;
    assert_eq!(r.status, 206);
    let r = ler_midia(
        p,
        "GET",
        TOK_ADM,
        &id,
        &[
            ("Range", "bytes=0-1".to_owned()),
            ("If-Range", "\"outro\"".to_owned()),
        ],
    )
    .await;
    assert_eq!(r.status, 200);
    let r = ler_midia(
        p,
        "GET",
        TOK_ADM,
        &id,
        &[("Range", "bytes=0-1, 4-5".to_owned())],
    )
    .await;
    assert_eq!(r.status, 416);
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[("Range", "bytes=40-".to_owned())]).await;
    assert_eq!(r.status, 416);
    assert_eq!(r.h("content-range"), Some("bytes */30"));

    // If-None-Match: 304; HEAD: os cabeçalhos do 200, sem corpo.
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[("If-None-Match", etag.clone())]).await;
    assert_eq!(r.status, 304);
    let r = ler_midia(p, "HEAD", TOK_ADM, &id, &[]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-length"), Some("30"));
    assert!(r.corpo.is_empty());

    // O 404 único: inexistente, de outra pessoa, com Range, com If-None-Match, em HEAD.
    let inexistente = "0123456789abcdef0123456789abcdef";
    let base = ler_midia(p, "GET", TOK_BOB, inexistente, &[]).await;
    assert_eq!(base.status, 404);
    assert_eq!(base.codigo(), "midia.nao_encontrada");
    for (tok, alvo, extra) in [
        (TOK_BOB, id.as_str(), vec![]),
        (
            TOK_BOB,
            id.as_str(),
            vec![("Range", "bytes=0-1".to_owned())],
        ),
        (TOK_BOB, id.as_str(), vec![("If-None-Match", etag.clone())]),
        (
            TOK_BOB,
            id.as_str(),
            vec![("Range", "bytes=40-".to_owned())],
        ),
        (
            TOK_ADM,
            inexistente,
            vec![("Range", "bytes=0-1".to_owned())],
        ),
        (TOK_ADM, "nao-e-id", vec![]),
    ] {
        let r = ler_midia(p, "GET", tok, alvo, &extra).await;
        assert_eq!(assinatura(&r), assinatura(&base), "GET {alvo} {extra:?}");
    }
    let base_head = ler_midia(p, "HEAD", TOK_BOB, inexistente, &[]).await;
    assert_eq!(base_head.status, 404);
    for (tok, alvo) in [(TOK_BOB, id.as_str()), (TOK_ADM, inexistente)] {
        let r = ler_midia(p, "HEAD", tok, alvo, &[("Range", "bytes=0-1".to_owned())]).await;
        assert_eq!(assinatura(&r), assinatura(&base_head), "HEAD {alvo}");
    }

    // Vaga cheia: a ordem é autorizar → vaga → abrir. Quem não passa na
    // autorização recebe o mesmo 404; só a dona vê o `503 midia.ocupado`.
    let mut vagas = None;
    for _ in 0..200 {
        vagas = servico::m1_midias::ocupar_todas_as_vagas_para_teste();
        if vagas.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let vagas = vagas.expect("vagas de mídia livres");
    for (tok, alvo) in [(TOK_BOB, id.as_str()), (TOK_ADM, inexistente)] {
        let r = ler_midia(p, "GET", tok, alvo, &[("Range", "bytes=0-1".to_owned())]).await;
        assert_eq!(assinatura(&r), assinatura(&base), "vaga cheia: {alvo}");
    }
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.codigo(), "midia.ocupado");
    drop(vagas);

    // Arquivo que sumiu do disco: o mesmo 404 também para a dona.
    let anexo = amb
        .srv
        .cfg
        .pasta_dados
        .join("uploads-c5")
        .join(format!("{id}.anexo"));
    std::fs::remove_file(&anexo).unwrap();
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    assert_eq!(assinatura(&r), assinatura(&base));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn midia_que_nao_e_imagem_baixa_como_anexo() {
    let amb = subir().await;
    let p = amb.porta;
    let id = abrir_upload(p, TOK_ADM, 5, "text/html").await;
    assert_eq!(fatia(p, TOK_ADM, &id, 0, b"<b>x").await.status, 204);
    // 4 de 5 bytes: concluir antes da hora dá 409 e não cria mídia.
    let r = concluir(p, TOK_ADM, &id).await;
    assert_eq!(r.status, 409);
    let r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    assert_eq!(r.status, 404);
    assert_eq!(fatia(p, TOK_ADM, &id, 4, b"!").await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &id).await.status, 200);
    // O outro teste pode estar segurando todas as vagas por um instante: 503 repete.
    let mut r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    for _ in 0..100 {
        if r.status != 503 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    }
    assert_eq!(r.status, 200);
    assert_eq!(r.h("content-disposition"), Some("attachment"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert!(r.h("content-security-policy").unwrap().contains("sandbox"));
}

/// Visualizador de mídia: anexo de texto lido por faixa em JSON, com o mesmo `404` da mídia para
/// quem não é a dona (antes de olhar qualquer parâmetro) e `415` para conteúdo que não é texto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn texto_do_anexo_por_faixa_com_o_mesmo_404_e_415_para_binario() {
    let amb = subir().await;
    let p = amb.porta;
    let corpo = "# Título\nlinha dois com acentuação\nfim\n".as_bytes();
    let id = abrir_upload(p, TOK_ADM, corpo.len() as u64, "text/markdown").await;
    assert_eq!(fatia(p, TOK_ADM, &id, 0, corpo).await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &id).await.status, 200);
    let ler = |tok: &'static str, alvo: String, qs: &'static str| async move {
        let url = format!("/api/v1/midias/{alvo}/texto{qs}");
        let mut r = pedir(p, "GET", &url, &[bearer(tok), origem()], None).await;
        for _ in 0..100 {
            if r.status != 503 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            r = pedir(p, "GET", &url, &[bearer(tok), origem()], None).await;
        }
        r
    };

    let r = ler(TOK_ADM, id.clone(), "").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["conteudo"].as_str().unwrap().as_bytes(), corpo);
    assert_eq!(j["total"], corpo.len());
    assert_eq!(j["tem_mais"], false);
    assert_eq!(
        j["etag"].as_str().unwrap(),
        format!("\"{}\"", sha256_hex(corpo))
    );
    assert_eq!(r.h("cache-control"), Some("no-store"));
    // 12 bytes pedidos: só a primeira linha cabe ("# Título\n" tem 10 bytes).
    let r = ler(TOK_ADM, id.clone(), "?limite=12").await;
    assert_eq!(r.json()["conteudo"], "# Título\n");
    assert_eq!(r.json()["fim"], 10);
    assert_eq!(r.json()["tem_mais"], true);
    let r = ler(TOK_ADM, id.clone(), "?inicio=10").await;
    assert_eq!(r.json()["conteudo"], "linha dois com acentuação\nfim\n");
    // Parâmetros ruins, etag velha e início fora do arquivo, para a dona.
    assert_eq!(ler(TOK_ADM, id.clone(), "?limite=0").await.status, 400);
    assert_eq!(ler(TOK_ADM, id.clone(), "?inicio=x").await.status, 400);
    assert_eq!(
        ler(TOK_ADM, id.clone(), "?etag=%22velha%22").await.status,
        409
    );
    assert_eq!(ler(TOK_ADM, id.clone(), "?inicio=9999").await.status, 416);

    // O 404 único: inexistente e de outra pessoa, com parâmetros bons ou ruins.
    let inexistente = "0123456789abcdef0123456789abcdef".to_owned();
    let base = ler(TOK_BOB, inexistente, "").await;
    assert_eq!(base.status, 404);
    for qs in [
        "",
        "?limite=12",
        "?limite=0",
        "?inicio=x",
        "?etag=%22velha%22",
    ] {
        let r = ler(TOK_BOB, id.clone(), qs).await;
        assert_eq!(r.status, 404, "{qs}");
        assert_eq!(r.corpo, base.corpo, "{qs}");
    }

    // Conteúdo que não é texto UTF-8: 415, nunca texto "consertado".
    let bin: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\xff\xfe";
    let idb = abrir_upload(p, TOK_ADM, bin.len() as u64, "text/plain").await;
    assert_eq!(fatia(p, TOK_ADM, &idb, 0, bin).await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &idb).await.status, 200);
    let r = ler(TOK_ADM, idb, "").await;
    assert_eq!(r.status, 415);
    assert_eq!(r.json()["erro"]["codigo"], "arquivo.binario");
}

/// Visualizador de mídia: miniatura do anexo de imagem, com o mesmo `404` da mídia para quem não
/// é a dona (antes de olhar `lado` ou `If-None-Match`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn miniatura_do_anexo_com_o_mesmo_404_e_lista_fechada() {
    let amb = subir().await;
    let p = amb.porta;
    let mut png = Vec::new();
    image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(300, 600, |x, y| {
        image::Rgb([(x % 256) as u8, (y % 256) as u8, 77])
    }))
    .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
    .unwrap();
    let id = abrir_upload(p, TOK_ADM, png.len() as u64, "image/png").await;
    assert_eq!(fatia(p, TOK_ADM, &id, 0, &png).await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &id).await.status, 200);
    let ler = |tok: &'static str, alvo: String, qs: &'static str, inm: Option<String>| async move {
        let url = format!("/api/v1/midias/{alvo}/miniatura{qs}");
        let mut cab = vec![bearer(tok), origem()];
        if let Some(e) = inm {
            cab.push(("If-None-Match", e));
        }
        let mut r = pedir(p, "GET", &url, &cab, None).await;
        for _ in 0..100 {
            if r.status != 503 && r.status != 429 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            r = pedir(p, "GET", &url, &cab, None).await;
        }
        r
    };

    let r = ler(TOK_ADM, id.clone(), "?lado=256", None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.h("content-type"), Some("image/jpeg"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    assert!(
        r.h("content-security-policy")
            .unwrap()
            .starts_with("sandbox")
    );
    let mini = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((mini.width(), mini.height()), (128, 256));
    let etag = r.h("etag").unwrap().to_owned();
    let r = ler(TOK_ADM, id.clone(), "?lado=256", Some(etag.clone())).await;
    assert_eq!(r.status, 304);
    assert_eq!(ler(TOK_ADM, id.clone(), "?lado=9", None).await.status, 400);

    // O 404 único: inexistente e de outra pessoa, com lado bom, ruim e If-None-Match.
    let inexistente = "0123456789abcdef0123456789abcdef".to_owned();
    let base = ler(TOK_BOB, inexistente, "", None).await;
    assert_eq!(base.status, 404);
    for (qs, inm) in [
        ("", None),
        ("?lado=256", None),
        ("?lado=9", None),
        ("?lado=256", Some(etag.clone())),
    ] {
        let r = ler(TOK_BOB, id.clone(), qs, inm).await;
        assert_eq!(r.status, 404, "{qs}");
        assert_eq!(r.corpo, base.corpo, "{qs}");
        assert!(r.h("etag").is_none(), "{qs}");
    }

    // Anexo que não é PNG, JPEG nem WebP (mesmo declarado como imagem): 415, sem subprocesso.
    let falso: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>1</script></svg>";
    let idf = abrir_upload(p, TOK_ADM, falso.len() as u64, "image/png").await;
    assert_eq!(fatia(p, TOK_ADM, &idf, 0, falso).await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &idf).await.status, 200);
    let r = ler(TOK_ADM, idf, "", None).await;
    assert_eq!(r.status, 415);
    assert_eq!(r.json()["erro"]["codigo"], "imagem.sem_miniatura");
}

/// D6: `mime` declarado da lista fechada com conteúdo de outro tipo não abre: baixa como
/// `application/octet-stream`, com `nosniff`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn midia_declarada_imagem_com_conteudo_de_outro_tipo_baixa() {
    let amb = subir().await;
    let p = amb.porta;
    let corpo: &[u8] = b"<html><script>alert(1)</script>";
    let id = abrir_upload(p, TOK_ADM, corpo.len() as u64, "image/png").await;
    assert_eq!(fatia(p, TOK_ADM, &id, 0, corpo).await.status, 204);
    assert_eq!(concluir(p, TOK_ADM, &id).await.status, 200);
    let mut r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    for _ in 0..100 {
        if r.status != 503 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        r = ler_midia(p, "GET", TOK_ADM, &id, &[]).await;
    }
    assert_eq!(r.status, 200);
    assert_eq!(r.corpo, corpo);
    assert_eq!(r.h("content-type"), Some("application/octet-stream"));
    assert_eq!(r.h("content-disposition"), Some("attachment"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
}
