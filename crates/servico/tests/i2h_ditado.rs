//! I-2h: C5 ditado e glossário (`c5_ditado.rs`).
//!
//! Escritos sem rodar (regra): a I-2·Z roda quando o cargo for liberado. Cobrem o que o
//! PLANO-I2 lista para a fatia: acima de 15 MiB (`413`), sem fala (`422 ditado.sem_fala`), motor
//! ausente (`503`), a mesma `Idempotency-Key` devolvendo a mesma resposta (no glossário: o
//! `transcrever` só grava resposta `2xx`, que sem motor não existe aqui), mais o que o pedido da
//! fatia pede: glossário por pessoa com o mesmo `404` para inexistente e alheio, limite de taxa
//! por pessoa no `transcrever`, microfone do portal só com o ditado ligado, e permissão negada e
//! entrada inválida em cada grupo.
//!
//! Não coberto por HTTP: "o glossário da área se soma ao pessoal" na transcrição. O motor do
//! `NucleoDominio` é fixo (`MotorDitadoPadrao`, sempre `503`) e não há como pôr um motor de
//! teste por fora (pedido para a fatia Z).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::time::Duration;

use i2_comum::{
    Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir, subir_com,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const GLOSSARIO: &str = "/api/v1/ditado/glossario";
const TRANSCREVER: &str = "/api/v1/ditado/transcrever";
const AQUECER: &str = "/api/v1/ditado/aquecer";
const CONFIG: &str = "/api/v1/config/ditado";
const BOUNDARY: &str = "i2h-fronteira-0123456789";
/// Início de um WebM (EBML) mais um marcador que nunca pode aparecer em resposta nenhuma.
const MARCADOR: &[u8] = b"AUDIO-SECRETO-I2H";

// ------------------------------------------------------------ HTTP

async fn ler_resposta(mut s: TcpStream) -> Resp {
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(120), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 120 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default().to_vec();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Resp {
        status,
        cab: cabs,
        corpo: resto,
    }
}

/// Pedido com corpo binário e `Content-Type` à escolha (o `pedir` comum fixa JSON).
async fn pedir_bytes(
    porta: u16,
    caminho: &str,
    cab: &[(&str, String)],
    content_type: &str,
    corpo: &[u8],
) -> Resp {
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Content-Length: {}\r\nContent-Type: {content_type}\r\n",
        corpo.len()
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(&bytes).await.unwrap();
    ler_resposta(s).await
}

/// Só o cabeçalho, com um `Content-Length` declarado e nenhum byte de corpo: o filtro tem que
/// recusar pelo tamanho declarado, antes de ler o corpo.
async fn pedir_so_cabecalho(
    porta: u16,
    caminho: &str,
    cab: &[(&str, String)],
    content_type: &str,
    tamanho: u64,
) -> Resp {
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Content-Length: {tamanho}\r\nContent-Type: {content_type}\r\n"
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    ler_resposta(s).await
}

fn mutar(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn com_chave(tok: &str, chave: &str) -> Vec<(&'static str, String)> {
    let mut c = mutar(tok);
    c.push(("Idempotency-Key", chave.to_owned()));
    c
}

fn webm(extra: &[u8]) -> Vec<u8> {
    let mut v = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];
    v.extend_from_slice(MARCADOR);
    v.extend_from_slice(extra);
    v
}

/// `multipart/form-data` como a tela manda (`audio`, `idioma`, `area?`, `duracao_ms?`).
fn multipart(audio: &[u8], mime: &str, campos: &[(&str, &str)]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    v.extend_from_slice(
        b"Content-Disposition: form-data; name=\"audio\"; filename=\"fala.webm\"\r\n",
    );
    v.extend_from_slice(format!("Content-Type: {mime}\r\n\r\n").as_bytes());
    v.extend_from_slice(audio);
    v.extend_from_slice(b"\r\n");
    for (k, val) in campos {
        v.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        v.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{val}\r\n").as_bytes(),
        );
    }
    v.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    v
}

fn ct_multipart() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

async fn transcrever(porta: u16, tok: &str, chave: &str, corpo: &[u8]) -> Resp {
    pedir_bytes(
        porta,
        TRANSCREVER,
        &com_chave(tok, chave),
        &ct_multipart(),
        corpo,
    )
    .await
}

fn sem_marcador(r: &Resp) {
    let marcador = String::from_utf8_lossy(MARCADOR).into_owned();
    let corpo = String::from_utf8_lossy(&r.corpo).into_owned();
    assert!(!corpo.contains(&marcador), "áudio vazou na resposta");
    for vs in r.cab.values() {
        for v in vs {
            assert!(!v.contains(&marcador), "áudio vazou no cabeçalho");
        }
    }
}

async fn novo_termo(porta: u16, tok: &str, chave: &str, corpo: &Value) -> Resp {
    pedir(
        porta,
        "POST",
        GLOSSARIO,
        &com_chave(tok, chave),
        Some(&corpo.to_string()),
    )
    .await
}

async fn listar(porta: u16, tok: &str, consulta: &str) -> Resp {
    pedir(
        porta,
        "GET",
        &format!("{GLOSSARIO}{consulta}"),
        &[bearer(tok)],
        None,
    )
    .await
}

fn canonicos(r: &Resp) -> Vec<String> {
    r.json()["termos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["termo_canonico"].as_str().unwrap().to_owned())
        .collect()
}

// ------------------------------------------------------------ glossário

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_pessoal_caminho_feliz_e_so_da_propria_pessoa() {
    let amb = subir().await;
    let p = amb.porta;

    let r = novo_termo(
        p,
        TOK_BOB,
        "idem-i2h-bob-termo-0001",
        &json!({ "escopo": "pessoa", "termo_canonico": "CorpPane", "variacoes": ["corp pane"] }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["termo"]["escopo"], "pessoa");
    assert_eq!(v["termo"]["termo_canonico"], "CorpPane");
    assert!(v["termo"]["id"].as_str().unwrap().starts_with("gls_"));
    // O titular nunca sai na projeção do termo pessoal.
    assert!(!r.corpo.windows(3).any(|w| w == b"bob"));

    let r = listar(p, TOK_BOB, "?escopo=pessoa").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(canonicos(&r), vec!["CorpPane".to_owned()]);
    assert_eq!(r.json()["limite"], 100);
    assert_eq!(r.json()["total"], 1);
    // Sem `escopo`, vale o pessoal.
    assert_eq!(canonicos(&listar(p, TOK_BOB, "").await), vec!["CorpPane"]);

    // Outra pessoa (mesmo administradora) não vê o glossário pessoal de Bob.
    let r = listar(p, TOK_ADM, "?escopo=pessoa").await;
    assert_eq!(r.status, 200);
    assert!(canonicos(&r).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_delete_alheio_e_inexistente_dao_o_mesmo_404() {
    let amb = subir().await;
    let p = amb.porta;

    let r = novo_termo(
        p,
        TOK_BOB,
        "idem-i2h-bob-termo-0002",
        &json!({ "escopo": "pessoa", "termo_canonico": "Orquestrador" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id = r.json()["termo"]["id"].as_str().unwrap().to_owned();

    let alheio = pedir(
        p,
        "DELETE",
        &format!("{GLOSSARIO}/{id}"),
        &com_chave(TOK_ADM, "idem-i2h-adm-del-0001"),
        None,
    )
    .await;
    let inexistente = pedir(
        p,
        "DELETE",
        &format!("{GLOSSARIO}/gls_0123456789abcdef0123456789abcdef"),
        &com_chave(TOK_ADM, "idem-i2h-adm-del-0002"),
        None,
    )
    .await;
    let malformado = pedir(
        p,
        "DELETE",
        &format!("{GLOSSARIO}/nao-e-id"),
        &com_chave(TOK_ADM, "idem-i2h-adm-del-0003"),
        None,
    )
    .await;
    for r in [&alheio, &inexistente, &malformado] {
        assert_eq!(r.status, 404, "{:?}", r.json());
        assert_eq!(r.codigo(), "ditado.glossario_nao_encontrado");
    }
    // Corpo idêntico: nada distingue o termo alheio do que não existe.
    assert_eq!(alheio.json(), inexistente.json());
    assert_eq!(alheio.json(), malformado.json());
    // O termo de Bob continua lá.
    assert_eq!(
        canonicos(&listar(p, TOK_BOB, "?escopo=pessoa").await),
        vec!["Orquestrador"]
    );

    // O titular apaga; a mesma chave devolve a mesma resposta (sem reexecutar).
    let c = com_chave(TOK_BOB, "idem-i2h-bob-del-0001");
    let r1 = pedir(p, "DELETE", &format!("{GLOSSARIO}/{id}"), &c, None).await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    assert_eq!(r1.json()["id"], id.as_str());
    let r2 = pedir(p, "DELETE", &format!("{GLOSSARIO}/{id}"), &c, None).await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r1.json(), r2.json());
    assert!(canonicos(&listar(p, TOK_BOB, "?escopo=pessoa").await).is_empty());
    // Chave nova, termo já apagado: 404 igual aos outros.
    let r3 = pedir(
        p,
        "DELETE",
        &format!("{GLOSSARIO}/{id}"),
        &com_chave(TOK_BOB, "idem-i2h-bob-del-0002"),
        None,
    )
    .await;
    assert_eq!(r3.status, 404);
    assert_eq!(r3.json(), inexistente.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_mesma_chave_mesma_resposta_e_corpo_divergente_409() {
    let amb = subir().await;
    let p = amb.porta;
    let corpo = json!({ "escopo": "pessoa", "termo_canonico": "Caderno" });

    let r1 = novo_termo(p, TOK_BOB, "idem-i2h-bob-rep-0001", &corpo).await;
    assert_eq!(r1.status, 201, "{:?}", r1.json());
    let r2 = novo_termo(p, TOK_BOB, "idem-i2h-bob-rep-0001", &corpo).await;
    assert_eq!(r2.status, 201, "{:?}", r2.json());
    assert_eq!(r1.json(), r2.json());
    assert_eq!(
        canonicos(&listar(p, TOK_BOB, "?escopo=pessoa").await).len(),
        1
    );

    let outro = json!({ "escopo": "pessoa", "termo_canonico": "Outro" });
    let r3 = novo_termo(p, TOK_BOB, "idem-i2h-bob-rep-0001", &outro).await;
    assert_eq!(r3.status, 409, "{:?}", r3.json());

    // Termo equivalente com chave nova: conflito do caderno.
    let r4 = novo_termo(p, TOK_BOB, "idem-i2h-bob-rep-0002", &corpo).await;
    assert_eq!(r4.status, 409, "{:?}", r4.json());
    assert_eq!(r4.codigo(), "ditado.glossario_duplicado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_global_so_admin_e_area_por_papel() {
    let amb = subir().await;
    let p = amb.porta;

    let r = novo_termo(
        p,
        TOK_BOB,
        "idem-i2h-bob-glob-0001",
        &json!({ "escopo": "global", "termo_canonico": "Núcleo" }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    let r = novo_termo(
        p,
        TOK_ADM,
        "idem-i2h-adm-glob-0001",
        &json!({ "escopo": "global", "termo_canonico": "Núcleo" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let id_global = r.json()["termo"]["id"].as_str().unwrap().to_owned();
    // Todos leem o global.
    assert_eq!(
        canonicos(&listar(p, TOK_BOB, "?escopo=global").await),
        vec!["Núcleo"]
    );
    // Membro apagando termo global: o mesmo 404 de termo alheio.
    let r = pedir(
        p,
        "DELETE",
        &format!("{GLOSSARIO}/{id_global}"),
        &com_chave(TOK_BOB, "idem-i2h-bob-glob-del1"),
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());

    let r = novo_termo(
        p,
        TOK_ADM,
        "idem-i2h-adm-area-0001",
        &json!({ "escopo": "area", "area": "trabalho", "termo_canonico": "Queijeira" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    assert_eq!(r.json()["termo"]["area"], "trabalho");
    let r = listar(p, TOK_BOB, "?escopo=area&area=trabalho").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(canonicos(&r), vec!["Queijeira"]);

    // Área que não existe ou sem acesso: recusa, sem lista.
    let r = listar(p, TOK_BOB, "?escopo=area&area=outra-area").await;
    assert!(matches!(r.status, 403 | 404), "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn glossario_entrada_invalida() {
    let amb = subir().await;
    let p = amb.porta;
    let casos = [
        json!({ "escopo": "pessoa", "termo_canonico": "" }),
        json!({ "escopo": "pessoa", "termo_canonico": "x".repeat(81) }),
        json!({ "escopo": "pessoa", "termo_canonico": "ok\u{202e}" }),
        json!({ "escopo": "pessoa", "termo_canonico": "ok", "variacoes": vec!["v"; 11] }),
        json!({ "escopo": "galaxia", "termo_canonico": "ok" }),
        json!({ "escopo": "area", "termo_canonico": "ok" }),
        json!({ "escopo": "pessoa", "area": "trabalho", "termo_canonico": "ok" }),
        json!({ "escopo": "pessoa", "termo_canonico": "ok", "dono": "adm" }),
    ];
    for (i, c) in casos.iter().enumerate() {
        let r = novo_termo(p, TOK_BOB, &format!("idem-i2h-bob-inv-{i:04}"), c).await;
        assert_eq!(r.status, 400, "caso {i}: {:?}", r.json());
    }
    let r = listar(p, TOK_BOB, "?escopo=galaxia").await;
    assert_eq!(r.status, 400);
    let r = listar(p, TOK_BOB, "?escopo=area").await;
    assert_eq!(r.status, 400);
    assert!(canonicos(&listar(p, TOK_BOB, "?escopo=pessoa").await).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissao_negada_em_cada_grupo() {
    let amb = subir().await;
    let p = amb.porta;
    let termo = json!({ "escopo": "pessoa", "termo_canonico": "Teste" }).to_string();
    let audio = multipart(&webm(b""), "audio/webm", &[]);

    // Sem credencial: 401 em todas.
    for (m, c) in [
        ("GET", CONFIG),
        ("GET", GLOSSARIO),
        ("POST", GLOSSARIO),
        ("POST", TRANSCREVER),
        ("POST", AQUECER),
    ] {
        let r = pedir(p, m, c, &[origem(), acao()], None).await;
        assert_eq!(r.status, 401, "{m} {c}: {:?}", r.json());
    }

    // Sem `X-Nucleo-Acao`: 403 nas mutações.
    let sem_acao = vec![
        bearer(TOK_BOB),
        origem(),
        ("Idempotency-Key", "idem-i2h-sem-acao-0001".to_owned()),
    ];
    let r = pedir(p, "POST", GLOSSARIO, &sem_acao, Some(&termo)).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir_bytes(p, TRANSCREVER, &sem_acao, &ct_multipart(), &audio).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(p, "POST", AQUECER, &[bearer(TOK_BOB), origem()], None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Sem `Idempotency-Key`: 400.
    let r = pedir(p, "POST", GLOSSARIO, &mutar(TOK_BOB), Some(&termo)).await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    let r = pedir_bytes(p, TRANSCREVER, &mutar(TOK_BOB), &ct_multipart(), &audio).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // `so_apps` e serviço: 403 (C5-04).
    for tok in [TOK_SO_APPS, TOK_SVC] {
        let r = pedir(p, "GET", CONFIG, &[bearer(tok)], None).await;
        assert_eq!(r.status, 403, "{tok}: {:?}", r.json());
        let r = listar(p, tok, "?escopo=pessoa").await;
        assert_eq!(r.status, 403, "{tok}: {:?}", r.json());
        let r = novo_termo(
            p,
            tok,
            "idem-i2h-negado-00001",
            &json!({ "escopo": "pessoa", "termo_canonico": "x" }),
        )
        .await;
        assert_eq!(r.status, 403, "{tok}: {:?}", r.json());
        let r = transcrever(p, tok, "idem-i2h-negado-00002", &audio).await;
        assert_eq!(r.status, 403, "{tok}: {:?}", r.json());
        let r = pedir(p, "POST", AQUECER, &mutar(tok), None).await;
        assert_eq!(r.status, 403, "{tok}: {:?}", r.json());
    }
}

// ------------------------------------------------------------ config

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_le_sem_valor_de_chave_e_put_pede_nivel3() {
    let amb = subir().await;
    let p = amb.porta;

    let r = pedir(p, "GET", CONFIG, &[bearer(TOK_BOB)], None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["chave_configurada"], false);
    assert_eq!(v["modelo_local_disponivel"], false);
    assert!(v["etag"].as_str().is_some_and(|e| !e.is_empty()));
    assert!(v.get("chave_externa").is_none());
    assert!(v.get("chave").is_none());

    // Ditado ligado: o motor de hoje conta como disponível.
    let amb2 = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let r = pedir(amb2.porta, "GET", CONFIG, &[bearer(TOK_BOB)], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["modelo_local_disponivel"], true);

    // Z8: o PUT pede Nível 3; sem `desafio_id`, 403 com a prova exigida e nada gravado.
    let r = pedir(
        p,
        "PUT",
        CONFIG,
        &com_chave(TOK_ADM, "idem-i2h-adm-put-0001"),
        Some(&json!({ "modo": "auto", "idioma_padrao": "pt-BR", "etag_base": "x" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
}

// ------------------------------------------------------------ transcrever

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transcrever_acima_de_15_mib_da_413_sem_ler_o_corpo() {
    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let r = pedir_so_cabecalho(
        amb.porta,
        TRANSCREVER,
        &com_chave(TOK_BOB, "idem-i2h-bob-grande-01"),
        &ct_multipart(),
        15 * 1024 * 1024 + 1,
    )
    .await;
    assert_eq!(r.status, 413, "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transcrever_sem_fala_da_422() {
    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let p = amb.porta;
    // Abaixo de 0,5 s (C5-35.3).
    let corpo = multipart(&webm(b""), "audio/webm", &[("duracao_ms", "200")]);
    let r = transcrever(p, TOK_BOB, "idem-i2h-bob-curto-01", &corpo).await;
    assert_eq!(r.status, 422, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.sem_fala");
    sem_marcador(&r);
    // Áudio vazio.
    let corpo = multipart(b"", "audio/webm", &[]);
    let r = transcrever(p, TOK_BOB, "idem-i2h-bob-vazio-01", &corpo).await;
    assert_eq!(r.status, 422, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.sem_fala");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transcrever_entrada_invalida() {
    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let p = amb.porta;

    // MIME de WebM com bytes de Ogg: 415.
    let mut ogg = b"OggS\0\x02".to_vec();
    ogg.extend_from_slice(MARCADOR);
    let r = transcrever(
        p,
        TOK_BOB,
        "idem-i2h-bob-415-0001",
        &multipart(&ogg, "audio/webm", &[]),
    )
    .await;
    assert_eq!(r.status, 415, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.formato_invalido");
    sem_marcador(&r);

    // Corpo que não é áudio nem multipart: 415.
    let r = pedir_bytes(
        p,
        TRANSCREVER,
        &com_chave(TOK_BOB, "idem-i2h-bob-415-0002"),
        "application/json",
        b"{\"upload_id\":\"x\"}",
    )
    .await;
    assert_eq!(r.status, 415, "{:?}", r.json());

    // Multipart sem o campo `audio`, ou truncado: 400.
    let so_idioma = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"idioma\"\r\n\r\npt-BR\r\n--{BOUNDARY}--\r\n"
    );
    let r = transcrever(p, TOK_BOB, "idem-i2h-bob-400-0001", so_idioma.as_bytes()).await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    let corpo = multipart(&webm(b""), "audio/webm", &[]);
    let truncado = &corpo[..corpo.len() - 20];
    let r = transcrever(p, TOK_BOB, "idem-i2h-bob-400-0002", truncado).await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    sem_marcador(&r);

    // `multipart/form-data` sem boundary válido: 400 (não cai no 415 de corpo cru).
    for ct in [
        "multipart/form-data",
        "multipart/form-data; boundary=",
        "multipart/form-data; boundary=a<b",
    ] {
        let r = pedir_bytes(
            p,
            TRANSCREVER,
            &com_chave(TOK_BOB, &format!("idem-i2h-bob-bnd-{}", ct.len())),
            ct,
            &corpo,
        )
        .await;
        assert_eq!(r.status, 400, "{ct}: {:?}", r.json());
        assert_eq!(r.codigo(), "ditado.multipart_invalido");
    }

    // Campo de texto repetido: 400.
    let r = transcrever(
        p,
        TOK_BOB,
        "idem-i2h-bob-rep-campo",
        &multipart(
            &webm(b""),
            "audio/webm",
            &[("idioma", "pt-BR"), ("idioma", "en")],
        ),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.multipart_invalido");

    // Idioma inválido e duração inválida: 400.
    let r = transcrever(
        p,
        TOK_BOB,
        "idem-i2h-bob-400-0003",
        &multipart(&webm(b""), "audio/webm", &[("idioma", "pt BR;x")]),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    let r = transcrever(
        p,
        TOK_BOB,
        "idem-i2h-bob-400-0004",
        &multipart(&webm(b""), "audio/webm", &[("duracao_ms", "-3")]),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transcrever_sem_motor_da_503() {
    // Desligado na config: 503 antes de qualquer motor.
    let amb = subir().await;
    let corpo = multipart(&webm(b""), "audio/webm", &[("idioma", "pt-BR")]);
    let r = transcrever(amb.porta, TOK_BOB, "idem-i2h-bob-503-0001", &corpo).await;
    assert_eq!(r.status, 503, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.indisponivel");
    sem_marcador(&r);

    // Ligado, mas sem motor instalado nesta instância (`MotorDitadoPadrao`): 503 também, e
    // nada é gravado na idempotência (só `2xx` vai para lá).
    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let c = "idem-i2h-bob-503-0002";
    let r1 = transcrever(amb.porta, TOK_BOB, c, &corpo).await;
    assert_eq!(r1.status, 503, "{:?}", r1.json());
    assert_eq!(r1.codigo(), "ditado.indisponivel");
    assert_eq!(r1.json()["erro"]["pode_repetir"], true);
    sem_marcador(&r1);
    // A tela repete com a mesma chave: recebe o mesmo 503 (nada de resposta velha gravada).
    let r2 = transcrever(amb.porta, TOK_BOB, c, &corpo).await;
    assert_eq!(r2.status, 503, "{:?}", r2.json());
    let gravadas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM idempotencia_http WHERE rota = '/api/v1/ditado/transcrever'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(gravadas, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transcrever_limite_de_taxa_por_pessoa() {
    // O limite vem antes da leitura do corpo, mas depois do `ligado` (desligado é sempre 503).
    let amb = subir_com(|c| {
        c.cadernos.c5_ditado.ligado = true;
        c.cadernos.c5_ditado.transcrever_por_minuto = 2;
    })
    .await;
    let p = amb.porta;
    let corpo = multipart(&webm(b""), "audio/webm", &[]);
    for i in 0..2 {
        let r = transcrever(p, TOK_BOB, &format!("idem-i2h-bob-taxa-{i:04}"), &corpo).await;
        // Passa pelo limite e para no motor ausente (503).
        assert_eq!(r.status, 503, "pedido {i}: {:?}", r.json());
    }
    let r = transcrever(p, TOK_BOB, "idem-i2h-bob-taxa-0002", &corpo).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.muitos_pedidos");
    let retry: u64 = r.h("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    // O limite é por pessoa: a administradora segue livre.
    let r = transcrever(p, TOK_ADM, "idem-i2h-adm-taxa-0001", &corpo).await;
    assert_eq!(r.status, 503, "{:?}", r.json());
}

// ------------------------------------------------------------ aquecer e microfone

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aquecer_desligado_503_e_ligado_com_cooldown() {
    let amb = subir().await;
    let r = pedir(amb.porta, "POST", AQUECER, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 503, "{:?}", r.json());

    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let r = pedir(amb.porta, "POST", AQUECER, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    assert_eq!(r.json()["aquecendo"], true);
    let r = pedir(amb.porta, "POST", AQUECER, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "ditado.aquecer_cooldown");
    assert!(r.h("retry-after").is_some());
    // Cooldown por pessoa.
    let r = pedir(amb.porta, "POST", AQUECER, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 202, "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn microfone_do_portal_so_com_ditado_ligado() {
    let amb = subir().await;
    let r = pedir(amb.porta, "GET", "/", &[], None).await;
    let pp = r.h("permissions-policy").unwrap().to_owned();
    assert!(pp.contains("microphone=()"), "{pp}");

    let amb = subir_com(|c| c.cadernos.c5_ditado.ligado = true).await;
    let r = pedir(amb.porta, "GET", "/", &[], None).await;
    let pp = r.h("permissions-policy").unwrap().to_owned();
    assert!(pp.contains("microphone=(self)"), "{pp}");
    assert!(pp.contains("camera=()"), "{pp}");
}
