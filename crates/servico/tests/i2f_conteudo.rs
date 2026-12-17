//! I-2f: C5 uploads retomáveis, prompts e habilidades (`c5_conteudo.rs`).
//!
//! Escritos sem rodar (regra): a I-2·Z roda quando o cargo for liberado. Cobrem o que o
//! PLANO-I2 lista para a fatia: upload em 3 fatias com queda e retomada por `HEAD`, offset
//! divergente (`409`), acima de 100 MiB (`413`), prompt de fábrica no `PATCH` (`403`), habilidade
//! fora do catálogo instalado não liga (`404`; a quarentena e o `instalar` seguem em `501`) e
//! `?ligadas=1` filtra; mais permissão negada e entrada inválida em cada grupo.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::HashMap;
use std::time::Duration;

use i2_comum::{Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir};
use nucleo_arquivos_eventos::c5::habilidades::SLUGS_FABRICA;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CT_FATIA: &str = "application/offset+octet-stream";

/// Pedido com corpo binário e `Content-Type` à escolha (o `pedir` comum fixa JSON).
async fn pedir_bytes(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    content_type: &str,
    corpo: &[u8],
) -> Resp {
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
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
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 20 s")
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

fn mutar(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn fatia_cab(tok: &str, offset: u64) -> Vec<(&'static str, String)> {
    let mut c = mutar(tok);
    c.push(("Upload-Offset", offset.to_string()));
    c
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

async fn abrir_upload(porta: u16, tok: &str, tamanho: u64) -> Resp {
    let corpo = json!({
        "destino": "anexo",
        "tamanho_bytes": tamanho,
        "mime": "text/plain",
        "nome": "notas.txt",
    })
    .to_string();
    pedir(porta, "POST", "/api/v1/uploads", &mutar(tok), Some(&corpo)).await
}

// ------------------------------------------------------------ uploads

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_em_tres_fatias_cai_e_retoma_por_head() {
    let amb = subir().await;
    let p = amb.porta;
    let dados: Vec<u8> = (0u8..30).map(|i| b'a' + (i % 26)).collect();

    let r = abrir_upload(p, TOK_ADM, 30).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let v = r.json();
    let id = v["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(v["offset"], 0);
    assert_eq!(v["tamanho_fatia_max"], 8 * 1024 * 1024);
    let url = format!("/api/v1/uploads/{id}");

    // Fatia 1 e 2.
    for (de, ate) in [(0usize, 10usize), (10, 20)] {
        let r = pedir_bytes(
            p,
            "PATCH",
            &url,
            &fatia_cab(TOK_ADM, de as u64),
            CT_FATIA,
            &dados[de..ate],
        )
        .await;
        assert_eq!(r.status, 204, "fatia {de}..{ate}: {:?}", r.json());
        assert_eq!(r.h("upload-offset"), Some(ate.to_string().as_str()));
    }

    // "Caiu": a tela pergunta onde parou.
    let r = pedir(p, "HEAD", &url, &[bearer(TOK_ADM), origem()], None).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.h("upload-offset"), Some("20"));
    assert_eq!(r.h("upload-length"), Some("30"));
    assert_eq!(r.h("cache-control"), Some("no-store"));

    // Concluir antes da hora: 409 upload.incompleto.
    let concluir = format!("{url}/concluir");
    let r = pedir(p, "POST", &concluir, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "upload.incompleto");

    // Fatia 3, retomando do offset que o HEAD deu.
    let r = pedir_bytes(
        p,
        "PATCH",
        &url,
        &fatia_cab(TOK_ADM, 20),
        CT_FATIA,
        &dados[20..30],
    )
    .await;
    assert_eq!(r.status, 204);
    assert_eq!(r.h("upload-offset"), Some("30"));

    let r = pedir(p, "POST", &concluir, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let v = r.json();
    assert_eq!(v["anexo_id"], id.as_str());
    assert_eq!(v["tamanho_bytes"], 30);
    assert_eq!(v["mime"], "text/plain");
    assert_eq!(v["nome"], "notas.txt");
    assert_eq!(v["sha256"], sha256_hex(&dados).as_str());

    let anexo = amb
        .srv
        .cfg
        .pasta_dados
        .join("uploads-c5")
        .join(format!("{id}.anexo"));
    assert_eq!(std::fs::read(&anexo).unwrap(), dados);
    assert!(
        !amb.srv
            .cfg
            .pasta_dados
            .join("uploads-c5")
            .join(format!("{id}.parte"))
            .exists()
    );

    // Concluído: não aceita mais fatia nem HEAD (404 sem oráculo).
    let r = pedir(p, "HEAD", &url, &[bearer(TOK_ADM), origem()], None).await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_offset_divergente_da_409_e_nao_grava() {
    let amb = subir().await;
    let p = amb.porta;
    let r = abrir_upload(p, TOK_ADM, 20).await;
    let id = r.json()["upload_id"].as_str().unwrap().to_owned();
    let url = format!("/api/v1/uploads/{id}");

    let r = pedir_bytes(
        p,
        "PATCH",
        &url,
        &fatia_cab(TOK_ADM, 0),
        CT_FATIA,
        b"0123456789",
    )
    .await;
    assert_eq!(r.status, 204);

    // Repetir o offset 0 (fatia já aceita) e pular para 15: 409 com o offset atual.
    for errado in [0u64, 15] {
        let r = pedir_bytes(
            p,
            "PATCH",
            &url,
            &fatia_cab(TOK_ADM, errado),
            CT_FATIA,
            b"xxxxx",
        )
        .await;
        assert_eq!(r.status, 409, "offset {errado}");
        assert_eq!(r.codigo(), "upload.offset_divergente");
        assert_eq!(r.json()["erro"]["detalhes"]["offset_atual"], 10);
    }

    let r = pedir(p, "HEAD", &url, &[bearer(TOK_ADM), origem()], None).await;
    assert_eq!(r.h("upload-offset"), Some("10"));

    // Passar do tamanho declarado: 413.
    let r = pedir_bytes(
        p,
        "PATCH",
        &url,
        &fatia_cab(TOK_ADM, 10),
        CT_FATIA,
        b"0123456789-a-mais",
    )
    .await;
    assert_eq!(r.status, 413);

    // Content-Type errado: 415, e o offset não anda.
    let r = pedir_bytes(
        p,
        "PATCH",
        &url,
        &fatia_cab(TOK_ADM, 10),
        "application/json",
        b"0123456789",
    )
    .await;
    assert_eq!(r.status, 415);
    assert_eq!(r.codigo(), "upload.content_type_invalido");

    // Sem Upload-Offset: 400.
    let r = pedir_bytes(p, "PATCH", &url, &mutar(TOK_ADM), CT_FATIA, b"01234").await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "upload.offset_invalido");

    let r = pedir(p, "HEAD", &url, &[bearer(TOK_ADM), origem()], None).await;
    assert_eq!(r.h("upload-offset"), Some("10"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_acima_de_100_mib_da_413_e_entrada_invalida_da_400() {
    let amb = subir().await;
    let p = amb.porta;

    let r = abrir_upload(p, TOK_ADM, 100 * 1024 * 1024 + 1).await;
    assert_eq!(r.status, 413);
    assert_eq!(r.codigo(), "upload.grande_demais");

    // Destino fora da lista fechada, campo desconhecido, tamanho zero e nome com barra.
    for corpo in [
        json!({"destino": "outro", "tamanho_bytes": 10, "mime": "text/plain"}),
        json!({"destino": "anexo", "tamanho_bytes": 10, "mime": "text/plain", "x": 1}),
        json!({"destino": "anexo", "tamanho_bytes": 0, "mime": "text/plain"}),
        json!({"destino": "anexo", "tamanho_bytes": 10, "mime": "text/plain", "nome": "a/b"}),
    ] {
        let r = pedir(
            p,
            "POST",
            "/api/v1/uploads",
            &mutar(TOK_ADM),
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, 400, "{corpo}");
    }

    // `drive` depende de outra fatia: 501. `arquivo_area` foi ligado na Z8 (M17): abre a sessão
    // (o fluxo inteiro, com confinamento e conflito, está em `tests/z8_c5.rs`).
    for (destino, esperado) in [("drive", 501), ("arquivo_area", 201)] {
        let corpo = json!({
            "destino": destino, "tamanho_bytes": 10, "mime": "text/plain",
            "area": "trabalho", "caminho_rel": "docs/novo.txt",
        });
        let r = pedir(
            p,
            "POST",
            "/api/v1/uploads",
            &mutar(TOK_ADM),
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, esperado, "{destino}: {:?}", r.json());
        if esperado == 501 {
            assert_eq!(r.codigo(), "servidor.nao_ligado");
        }
    }

    // Id fora do formato do C5: 404 sem tocar em disco.
    let r = pedir(
        p,
        "HEAD",
        "/api/v1/uploads/zz-nao-hex",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_permissoes() {
    let amb = subir().await;
    let p = amb.porta;
    let corpo = json!({"destino": "anexo", "tamanho_bytes": 10, "mime": "text/plain"}).to_string();

    // Sem credencial: 401.
    let r = pedir(p, "POST", "/api/v1/uploads", &[origem()], Some(&corpo)).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.codigo(), "acesso.nao_autenticado");

    // Sem X-Nucleo-Acao: 403.
    let r = pedir(
        p,
        "POST",
        "/api/v1/uploads",
        &[bearer(TOK_ADM), origem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.cabecalho_acao_obrigatorio");

    // Serviço e so_apps: 403.
    let r = pedir(p, "POST", "/api/v1/uploads", &mutar(TOK_SVC), Some(&corpo)).await;
    assert_eq!(r.status, 403);
    let r = pedir(
        p,
        "POST",
        "/api/v1/uploads",
        &mutar(TOK_SO_APPS),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    // Upload de adm: Bob não vê, não grava, não conclui nem cancela (404 sem oráculo).
    let r = abrir_upload(p, TOK_ADM, 10).await;
    let id = r.json()["upload_id"].as_str().unwrap().to_owned();
    let url = format!("/api/v1/uploads/{id}");
    let r = pedir(p, "HEAD", &url, &[bearer(TOK_BOB), origem()], None).await;
    assert_eq!(r.status, 404);
    let r = pedir_bytes(
        p,
        "PATCH",
        &url,
        &fatia_cab(TOK_BOB, 0),
        CT_FATIA,
        b"0123456789",
    )
    .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.codigo(), "upload.nao_encontrado");
    let r = pedir(p, "POST", &format!("{url}/concluir"), &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 404);
    let r = pedir(p, "DELETE", &url, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 404);

    // O titular cancela: 204, bytes apagados e a sessão some.
    let r = pedir(p, "DELETE", &url, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 204);
    assert!(
        !amb.srv
            .cfg
            .pasta_dados
            .join("uploads-c5")
            .join(format!("{id}.parte"))
            .exists()
    );
    let r = pedir(p, "HEAD", &url, &[bearer(TOK_ADM), origem()], None).await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ prompts

fn prompt(slug: &str) -> Value {
    json!({
        "escopo": "pessoal",
        "slug": slug,
        "nome": "Revisar PR",
        "resumo": "Revisão curta",
        "categoria": "qualidade-testes",
        "corpo": "Revise o PR {{numero}} com atenção a {{foco}}.",
        "variaveis": ["numero", "foco"],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompts_criar_listar_editar_e_remover() {
    let amb = subir().await;
    let p = amb.porta;

    let mut cab = mutar(TOK_ADM);
    cab.push(("Idempotency-Key", "i2f-prompt-0123456789abcdef".to_owned()));
    let corpo = prompt("revisar-pr").to_string();
    let r = pedir(p, "POST", "/api/v1/prompts", &cab, Some(&corpo)).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let criado = r.json()["prompt"].clone();
    let id = criado["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("prm_"));

    // Mesma chave e mesmo corpo: replay, sem segundo prompt.
    let r = pedir(p, "POST", "/api/v1/prompts", &cab, Some(&corpo)).await;
    assert_eq!(r.status, 201);
    assert_eq!(r.json()["prompt"]["id"], id.as_str());
    // Mesma chave, corpo diferente: 409.
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &cab,
        Some(&prompt("outro").to_string()),
    )
    .await;
    assert_eq!(r.status, 409);

    let r = pedir(p, "GET", "/api/v1/prompts", &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["itens"].as_array().unwrap().len(), 1);
    assert_eq!(v["prompts"][0]["id"], id.as_str());
    assert_eq!(v["prompts"][0]["titulo"], "Revisar PR");
    assert!(
        v["prompts"][0]["texto"]
            .as_str()
            .unwrap()
            .contains("{{numero}}")
    );

    // Bob não vê o prompt pessoal de adm, nem edita (404 sem oráculo).
    let r = pedir(p, "GET", "/api/v1/prompts", &[bearer(TOK_BOB)], None).await;
    assert_eq!(r.json()["itens"].as_array().unwrap().len(), 0);
    let etag = criado["etag"].as_str().unwrap().to_owned();
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/prompts/{id}"),
        &mutar(TOK_BOB),
        Some(&json!({"etag_base": etag, "nome": "x"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 404);

    // etag divergente: 409; certo: 200 e etag novo.
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/prompts/{id}"),
        &mutar(TOK_ADM),
        Some(&json!({"etag_base": "0000", "nome": "Outro"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 409);
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/prompts/{id}"),
        &mutar(TOK_ADM),
        Some(&json!({"etag_base": etag, "nome": "Revisar PR com calma"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let novo_etag = r.json()["prompt"]["etag"].as_str().unwrap().to_owned();
    assert_ne!(novo_etag, etag);

    let r = pedir(
        p,
        "DELETE",
        &format!("/api/v1/prompts/{id}?etag_base={novo_etag}"),
        &mutar(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = pedir(p, "GET", "/api/v1/prompts", &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.json()["itens"].as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompts_fabrica_imutavel_permissao_e_entrada_invalida() {
    let amb = subir().await;
    let p = amb.porta;

    // Prompt de catálogo (fábrica): PATCH e DELETE dão 403.
    let r = pedir(
        p,
        "PATCH",
        "/api/v1/prompts/fab_revisar-pr",
        &mutar(TOK_ADM),
        Some(&json!({"etag_base": "x", "nome": "y"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "prompts.fabrica_imutavel");
    let r = pedir(
        p,
        "DELETE",
        "/api/v1/prompts/fab_revisar-pr",
        &mutar(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    // Equipe exige administrador: Bob (usuário, membro da área) recebe 403.
    let mut equipe = prompt("de-equipe");
    equipe["escopo"] = json!("equipe");
    equipe["area"] = json!("trabalho");
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &mutar(TOK_BOB),
        Some(&equipe.to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    // Adm cria o de equipe; Bob vê com ?area=trabalho.
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &mutar(TOK_ADM),
        Some(&equipe.to_string()),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let r = pedir(
        p,
        "GET",
        "/api/v1/prompts?area=trabalho",
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["itens"].as_array().unwrap().len(), 1);

    // so_apps e serviço: 403. Sem X-Nucleo-Acao: 403.
    let r = pedir(p, "GET", "/api/v1/prompts", &[bearer(TOK_SO_APPS)], None).await;
    assert_eq!(r.status, 403);
    let r = pedir(p, "GET", "/api/v1/prompts", &[bearer(TOK_SVC)], None).await;
    assert_eq!(r.status, 403);
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &[bearer(TOK_ADM), origem()],
        Some(&prompt("sem-acao").to_string()),
    )
    .await;
    assert_eq!(r.status, 403);

    // Entrada inválida: slug com maiúscula, categoria fora da lista, escopo desconhecido.
    let mut ruim = prompt("Maiuscula");
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &mutar(TOK_ADM),
        Some(&ruim.to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    ruim = prompt("ok-slug");
    ruim["categoria"] = json!("inexistente");
    let r = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &mutar(TOK_ADM),
        Some(&ruim.to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        p,
        "GET",
        "/api/v1/prompts?escopo=fabrica",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 400);
}

// ------------------------------------------------------------ habilidades

fn ids(v: &Value) -> Vec<String> {
    v["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn habilidades_ligadas_filtra_e_so_admin_desliga_fabrica() {
    let amb = subir().await;
    let p = amb.porta;
    // Em produção o `ao_subir` semeia; aqui o laço da I-2 não roda.
    amb.nucleo
        .c5
        .semear_habilidades_fabrica(servico::util::agora_unix())
        .await
        .unwrap();
    let alvo = format!("hab_fab_{}", SLUGS_FABRICA[0]);

    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades?ligadas=1",
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(ids(&v).len(), SLUGS_FABRICA.len());
    assert!(ids(&v).contains(&alvo));
    assert_eq!(
        v["habilidades"].as_array().unwrap().len(),
        SLUGS_FABRICA.len()
    );
    // `pessoais_qtd` só para administrador.
    assert!(v.get("pessoais_qtd").is_none());

    // Bob (usuário) não desliga habilidade de fábrica.
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/habilidades/{alvo}"),
        &mutar(TOK_BOB),
        Some(r#"{"ligada": false}"#),
    )
    .await;
    assert_eq!(r.status, 403);

    // Adm desliga.
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/habilidades/{alvo}"),
        &mutar(TOK_ADM),
        Some(r#"{"ligada": false}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["ligada"], false);

    // ?ligadas=1 deixa de trazer; ?ligada=0 traz só ela.
    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades?ligadas=1",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    let v = r.json();
    assert!(!ids(&v).contains(&alvo));
    assert_eq!(ids(&v).len(), SLUGS_FABRICA.len() - 1);
    assert!(v.get("pessoais_qtd").is_some());
    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades?ligada=0",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(ids(&r.json()), vec![alvo.clone()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn habilidade_fora_do_catalogo_nao_liga_e_entrada_invalida() {
    let amb = subir().await;
    let p = amb.porta;

    // Habilidade que só passou pela quarentena (ou nem isso) não está instalada: 404.
    let r = pedir(
        p,
        "PATCH",
        "/api/v1/habilidades/hab_em_quarentena",
        &mutar(TOK_ADM),
        Some(r#"{"ligada": true}"#),
    )
    .await;
    assert_eq!(r.status, 404);
    // E o caminho até lá (inspecionar/instalar) segue em 501 nesta fatia.
    let r = pedir(
        p,
        "POST",
        "/api/v1/habilidades/instalar",
        &mutar(TOK_ADM),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 501);

    // Entrada inválida.
    let r = pedir(
        p,
        "PATCH",
        "/api/v1/habilidades/hab_fab_x",
        &mutar(TOK_ADM),
        Some(r#"{"ligada": "sim"}"#),
    )
    .await;
    assert_eq!(r.status, 400);
    for q in ["ligadas=talvez", "camada=galaxia", "origem=loja"] {
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/habilidades?{q}"),
            &[bearer(TOK_ADM)],
            None,
        )
        .await;
        assert_eq!(r.status, 400, "{q}");
    }

    // Permissão: sem credencial 401, so_apps e serviço 403, sem X-Nucleo-Acao 403.
    let r = pedir(p, "GET", "/api/v1/habilidades", &[], None).await;
    assert_eq!(r.status, 401);
    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades",
        &[bearer(TOK_SO_APPS)],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(p, "GET", "/api/v1/habilidades", &[bearer(TOK_SVC)], None).await;
    assert_eq!(r.status, 403);
    let r = pedir(
        p,
        "PATCH",
        "/api/v1/habilidades/hab_fab_x",
        &[bearer(TOK_ADM), origem()],
        Some(r#"{"ligada": true}"#),
    )
    .await;
    assert_eq!(r.status, 403);
}

// ------------------------------------------------------------ o que segue em 501

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotas_nao_ligadas_seguem_em_501() {
    let amb = subir().await;
    let p = amb.porta;
    for (m, c) in [
        ("POST", "/api/v1/habilidades/x1/promover"),
        ("GET", "/api/v1/instrucoes/estado"),
        ("POST", "/api/v1/instrucoes/regenerar"),
        ("POST", "/api/v1/catalogo/aplicar"),
    ] {
        let corpo = if m == "GET" { None } else { Some("{}") };
        let r = pedir(p, m, c, &mutar(TOK_ADM), corpo).await;
        assert_eq!(r.status, 501, "{m} {c}");
        assert_eq!(r.codigo(), "servidor.nao_ligado", "{m} {c}");
        let r = pedir(p, m, c, &[origem()], corpo).await;
        assert_eq!(r.status, 401, "{m} {c}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roteiro_integridade_remocao_e_catalogo_embarcado() {
    let amb = subir().await;
    let p = amb.porta;

    // 401 sem credencial.
    for c in [
        "/api/v1/habilidades/integridade",
        "/api/v1/habilidades/nucleo-navegador/roteiro",
        "/api/v1/catalogo",
        "/api/v1/catalogo/itens/ag_fab_desenvolvedor",
        "/api/v1/catalogo/perfis",
    ] {
        assert_eq!(pedir(p, "GET", c, &[], None).await.status, 401, "{c}");
    }
    // `so_apps` e `servico` bloqueados pelo C5-04.
    assert_eq!(
        pedir(p, "GET", "/api/v1/catalogo", &[bearer(TOK_SVC)], None)
            .await
            .status,
        403
    );

    // Roteiro da habilidade de fábrica.
    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades/nucleo-navegador/roteiro",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let vj = r.json();
    assert_eq!(vj["slug"], "nucleo-navegador");
    assert!(vj["skill_md"].as_str().unwrap_or("").contains("Obscura"));

    // Integridade responde 200.
    let r = pedir(
        p,
        "GET",
        "/api/v1/habilidades/integridade?id=nucleo-navegador",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["habilidades"][0]["estado"], "integro");

    // Habilidade inexistente ao apagar retorna 404 (e fábrica retorna 403 se existir na tabela).
    let r = pedir(
        p,
        "DELETE",
        "/api/v1/habilidades/nao-existe-x1",
        &mutar(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 404, "{}", String::from_utf8_lossy(&r.corpo));

    // Catálogo de agentes (14), detalhe do item e 6 perfis.
    let r = pedir(
        p,
        "GET",
        "/api/v1/catalogo?tipo=agente&limite=50",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let vj = r.json();
    assert_eq!(vj["itens"].as_array().unwrap().len(), 14);
    assert!(
        vj["itens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["id"] == "ag_fab_muse" && it["slug"] == "muse")
    );

    let r = pedir(
        p,
        "GET",
        "/api/v1/catalogo/itens/ag_fab_desenvolvedor",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let item = &r.json()["item"];
    assert!(!item["conteudo"].as_str().unwrap_or("").is_empty());
    assert!(
        !item["bloco_defesa_prompt"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    let r = pedir(
        p,
        "GET",
        "/api/v1/catalogo/perfis",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["perfis"].as_array().unwrap().len(), 6);
}

// ------------------------------------------------------------ conclusão idempotente e manutenção

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concluir_repetido_e_manutencao_nunca_perdem_anexo_concluido() {
    use std::os::unix::fs::PermissionsExt;

    let amb = subir().await;
    let p = amb.porta;
    let pasta = amb.srv.cfg.pasta_dados.join("uploads-c5");
    let dados = b"anexo-i2f!";

    let r = abrir_upload(p, TOK_ADM, dados.len() as u64).await;
    let id = r.json()["upload_id"].as_str().unwrap().to_owned();
    let url = format!("/api/v1/uploads/{id}");
    let r = pedir_bytes(p, "PATCH", &url, &fatia_cab(TOK_ADM, 0), CT_FATIA, dados).await;
    assert_eq!(r.status, 204);
    let concluir = format!("{url}/concluir");
    let r = pedir(p, "POST", &concluir, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let primeira = r.json();
    let parte = pasta.join(format!("{id}.parte"));
    let anexo = pasta.join(format!("{id}.anexo"));

    // Resposta perdida: repetir devolve o mesmo corpo (nada de 404/409).
    let r = pedir(p, "POST", &concluir, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), primeira);
    // Outro titular: 404 sem oráculo, também na repetição.
    let r = pedir(p, "POST", &concluir, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 404);

    // CAS passou e o rename não: só o `.parte` no disco. Repetir o `/concluir` termina.
    std::fs::rename(&anexo, &parte).unwrap();
    let r = pedir(p, "POST", &concluir, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), primeira);
    assert!(anexo.exists() && !parte.exists());

    // De novo só o `.parte`, agora quem passa é a manutenção: promove, não apaga.
    std::fs::rename(&anexo, &parte).unwrap();
    let agora_ms = servico::util::agora_unix() * 1000;
    let contagens = servico::c5_conteudo::manutencao(&amb.srv, &amb.nucleo, agora_ms).await;
    assert!(!parte.exists());
    assert_eq!(std::fs::read(&anexo).unwrap(), dados);
    assert!(
        contagens
            .iter()
            .any(|(k, n)| k == "c5.uploads_anexos_promovidos" && *n == 1),
        "{contagens:?}"
    );

    // `.parte` sem sessão nenhuma é órfão de verdade: apagado.
    let orfa = pasta.join(format!("{}.parte", "ab".repeat(16)));
    std::fs::write(&orfa, b"lixo").unwrap();
    let _ = servico::c5_conteudo::manutencao(&amb.srv, &amb.nucleo, agora_ms).await;
    assert!(!orfa.exists());
    assert!(anexo.exists());

    // Pasta já existente com modo frouxo: o próximo upload devolve `0700`.
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = abrir_upload(p, TOK_ADM, 4).await;
    assert_eq!(r.status, 201);
    let modo = std::fs::metadata(&pasta).unwrap().permissions().mode() & 0o7777;
    assert_eq!(modo, 0o700);

    // Pasta trocada por symlink: recusa (nada é gravado do outro lado).
    let fora = amb.srv.cfg.pasta_dados.join("fora");
    std::fs::create_dir_all(&fora).unwrap();
    std::fs::rename(&pasta, amb.srv.cfg.pasta_dados.join("uploads-c5-velha")).unwrap();
    std::os::unix::fs::symlink(&fora, &pasta).unwrap();
    let r = abrir_upload(p, TOK_ADM, 4).await;
    assert_eq!(r.status, 503);
    assert_eq!(std::fs::read_dir(&fora).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catalogo_pagina_por_cursor_e_expoe_prompts_reais() {
    let amb = subir().await;
    let p = amb.porta;

    // Cria um prompt personalizado para somar aos de fábrica.
    let mut cab = mutar(TOK_ADM);
    cab.push(("Idempotency-Key", "i2f-cat-prompt-0123456789".to_owned()));
    let r_prm = pedir(
        p,
        "POST",
        "/api/v1/prompts",
        &cab,
        Some(&prompt("prompt-catalogo").to_string()),
    )
    .await;
    assert_eq!(
        r_prm.status,
        201,
        "{}",
        String::from_utf8_lossy(&r_prm.corpo)
    );
    let prm_id = r_prm.json()["prompt"]["id"].as_str().unwrap().to_owned();

    // cursor inválido -> 400.
    let r_inv = pedir(
        p,
        "GET",
        "/api/v1/catalogo?cursor=abc",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r_inv.status, 400);
    let r_neg = pedir(
        p,
        "GET",
        "/api/v1/catalogo?cursor=-1",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r_neg.status, 400);

    // tipo=prompt retorna prompts reais (personalizado + fábrica) e contadores.prompts > 0.
    let r_p1 = pedir(
        p,
        "GET",
        "/api/v1/catalogo?tipo=prompt&cursor=0&limite=5",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r_p1.status, 200, "{}", String::from_utf8_lossy(&r_p1.corpo));
    let j1 = r_p1.json();
    let total_prompts = j1["contadores"]["prompts"].as_u64().unwrap();
    let total_filtrado = j1["contadores"]["total"].as_u64().unwrap();
    assert!(
        total_prompts >= 2,
        "esperava prompts reais em contadores: {j1}"
    );
    assert_eq!(total_filtrado, total_prompts);
    assert_eq!(j1["itens"].as_array().unwrap().len(), 5);
    assert_eq!(j1["proximo_cursor"], "5");

    // Segunda página a partir do proximo_cursor retorna itens diferentes sem sobreposição.
    let r_p2 = pedir(
        p,
        "GET",
        "/api/v1/catalogo?tipo=prompt&cursor=5&limite=5",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r_p2.status, 200);
    let j2 = r_p2.json();
    assert_eq!(j2["contadores"]["total"], total_filtrado);
    assert!(!j2["itens"].as_array().unwrap().is_empty());
    let ids_p1: Vec<&str> = j1["itens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    for item in j2["itens"].as_array().unwrap() {
        assert!(!ids_p1.contains(&item["id"].as_str().unwrap()));
        assert_eq!(item["tipo"], "prompt");
    }

    // Detalhe individual de prompt no catálogo.
    let r_det = pedir(
        p,
        "GET",
        &format!("/api/v1/catalogo/itens/{prm_id}"),
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(
        r_det.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_det.corpo)
    );
    assert_eq!(r_det.json()["item"]["id"], prm_id);
    assert_eq!(r_det.json()["item"]["tipo"], "prompt");
    assert!(
        r_det.json()["item"]["conteudo"]
            .as_str()
            .unwrap()
            .contains("{{numero}}")
    );
}
