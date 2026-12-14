//! Portões obrigatórios da Fase 2 · Onda 2 Backend Rust: Arquivos da VPS.
//!
//! Cobertura completa:
//! - `PS-G1`: abuso de caminhos (`../`, `%2e%2e`, `%252e%252e`, `\`, `\0`, absoluto, symlinks),
//!   corrida 10.000× trocando pasta por symlink para `/etc` (0 escapes), FIFO (`404` sem travar),
//!   `.git`/`.secrets`/`.ENV`/`chaves.env`/`id_ed25519`/`storageState.json` em todas as rotas
//!   (`403`/`404`, 0 byte vazado, idêntico para admin e usuário), autorização `PS-A4` (`servico`,
//!   `so_apps`, não-membro, `somente_leitura`, sem oráculo de área).
//! - `PS-G2`: cabeçalhos fechados em toda `api_v1::ROTAS`, `PS-A9`/`PS-A10`/`PS-C3`, `.png` com
//!   HTML -> `application/octet-stream`, `Sec-Fetch-Site: cross-site/same-site` com cookie -> `403`,
//!   `CORP: same-origin`, só `/previa` com `frame-ancestors 'self'`.
//! - `PS-G3`: `bytes=0-1` (`206`, 2 bytes), `bytes=-500`, `bytes=0-`, multi (`416`), inválido (`200`),
//!   `If-Range` forte (`206` e `200`, fraco `W/` -> `200`), `If-None-Match` (`304`), arquivo
//!   encolhendo no meio (aborta sem zeros), 200 pedidos abortados no meio com `/proc/<pid>/fd`
//!   voltando à base, 9º stream da mesma pessoa -> `429` + `Retry-After`.
//! - `PS-G4`: PDF válido (`/pdf/meta`, `/pdf/pagina/1`, `/pdf/original`, cache `0700` fora da área
//!   com autorização antes do cache), PDF > 2.000/10.000 páginas, página gigante (> 16 MP), bomba
//!   zlib, objetos recursivos e malformado fechando em `<= 20 s` com erro genérico e `servico` de pé,
//!   mais prova de confinamento Landlock (não lê `/etc/hostname`, não escreve `/tmp`, não conecta TCP).
//! - `PS-G10` + CRUD/git: escrita atômica `0660`/`2770`, `409 Conflict` (`etag_atual`), `PS-A7`
//!   (execução automática exige admin humano + confirmação), `Idempotency-Key`, `/versoes` git
//!   somente leitura, e teste negativo da exceção cirúrgica `CSP_PREVIA` no `scripts/gate-p10.mjs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use banco::*;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PERMITIDA: &str = "https://tela.exemplo";
const SENHA_ANA: &str = "cavalo-correto-bateria";

#[derive(Debug)]
struct Resp {
    status: u16,
    cab: HashMap<String, Vec<String>>,
    corpo: Vec<u8>,
}

impl Resp {
    fn h(&self, k: &str) -> Option<&str> {
        self.cab
            .get(&k.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
}

fn desfazer_pedacos(mut r: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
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
    out
}

async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let corpo = corpo.unwrap_or_default();
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    if !corpo.is_empty() || matches!(metodo, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", corpo.len()));
    }
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(60 * S, s.read_to_end(&mut buf))
        .await
        .expect("resposta em 60 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default();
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
    let corpo = if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        desfazer_pedacos(resto)
    } else {
        resto.to_vec()
    };
    Resp {
        status,
        cab: cabs,
        corpo,
    }
}

fn bearer(m: &Mesa, quem: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {}", m.token(quem)))
}

fn origem(o: &str) -> (&'static str, String) {
    ("Origin", o.to_owned())
}

fn cookie_hdr(c: &str) -> (&'static str, String) {
    ("Cookie", c.to_owned())
}

fn pasta_fora(nome: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "nucleo-o2-{nome}-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn criar_conta(cfg: &Path, pessoa: &str, nome: &str, papel: &str, senha: &str) {
    let mut filho = Command::new(servico_exe())
        .env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args([
            "conta",
            "definir",
            "--config",
            cfg.to_str().unwrap(),
            "--pessoa",
            pessoa,
            "--nome",
            nome,
            "--papel",
            papel,
            "--senha-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    filho
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{senha}\n").as_bytes())
        .unwrap();
    let out = filho.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "conta definir {pessoa}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn logar_web(porta: u16, pessoa: &str, senha: &str) -> String {
    let r = pedir(
        porta,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(PERMITIDA)],
        Some(&json!({"pessoa": pessoa, "senha": senha}).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "login falhou: {}", r.texto());
    let sc = r.h("set-cookie").expect("set-cookie ausente");
    sc.split(';').next().unwrap().trim().to_owned()
}

fn contar_fds(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("ler /proc/<pid>/fd")
        .count()
}

/// Constrói um PDF 1.4 válido mínimo com `n` páginas reais renderizáveis pelo `hayro`.
fn construir_pdf_valido(paginas: usize, media_box: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];

    let mut add_obj = |out: &mut Vec<u8>, body: &[u8]| -> usize {
        let id = offsets.len();
        offsets.push(out.len());
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
        id
    };

    // 1: Catalog (aponta para 2: Pages)
    add_obj(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
    // 2: Pages (kids = 4, 6, ...; content stream = 5, 7, ...)
    let kids: Vec<String> = (0..paginas).map(|i| format!("{} 0 R", 4 + i * 2)).collect();
    let pages_body = format!(
        "<< /Type /Pages /Kids [ {} ] /Count {paginas} >>",
        kids.join(" ")
    );
    add_obj(&mut out, pages_body.as_bytes());
    // 3: Font Helvetica
    add_obj(
        &mut out,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );

    for i in 0..paginas {
        let page_id = 4 + i * 2;
        let cont_id = page_id + 1;
        let p_body = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox {media_box} /Resources << /Font << /F1 3 0 R >> >> /Contents {cont_id} 0 R >>"
        );
        add_obj(&mut out, p_body.as_bytes());
        let stream_txt = format!(
            "BT /F1 18 Tf 40 200 Td (Pagina {}) Tj ET\n0 0 1 rg 40 120 120 40 re f\n",
            i + 1
        );
        let c_body = format!(
            "<< /Length {} >>\nstream\n{}endstream",
            stream_txt.len(),
            stream_txt
        );
        add_obj(&mut out, c_body.as_bytes());
    }

    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", offsets.len()).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}

/// Constrói PDF adversarial com bomba zlib real (stream FlateDecode comprimindo 900 MiB de
/// espaços em ~900 KiB no disco, excedendo `RLIMIT_AS = 768 MiB` do subprocesso `pdf-raster-worker`).
fn construir_pdf_bomba_zlib() -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    let bloco = vec![b' '; 1024 * 1024];
    for _ in 0..900 {
        enc.write_all(&bloco).unwrap();
    }
    let comprimido = enc.finish().unwrap();

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut add_obj = |out: &mut Vec<u8>, body: &[u8]| {
        offsets.push(out.len());
        let id = offsets.len() - 1;
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    add_obj(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
    add_obj(&mut out, b"<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>");
    add_obj(
        &mut out,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R >>",
    );
    let mut s = format!(
        "<< /Length {} /Filter /FlateDecode >>\nstream\n",
        comprimido.len()
    )
    .into_bytes();
    s.extend_from_slice(&comprimido);
    s.extend_from_slice(b"\nendstream");
    add_obj(&mut out, &s);

    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}

/// Constrói PDF com árvore /Pages recursiva (ciclo infinito).
fn construir_pdf_recursivo() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut add_obj = |out: &mut Vec<u8>, body: &[u8]| {
        offsets.push(out.len());
        let id = offsets.len() - 1;
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    add_obj(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
    add_obj(&mut out, b"<< /Type /Pages /Kids [ 2 0 R ] /Count 1 >>");
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}

/// Constrói PDF real com 10.000 páginas distintas em árvore balanceada (100 nós × 100 folhas
/// únicas) para provar rejeição rápida de `> 2.000` páginas em `<= 20 s`.
fn construir_pdf_10000_paginas() -> Vec<u8> {
    let mut out = Vec::with_capacity(1_200_000);
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut add_obj = |out: &mut Vec<u8>, body: &[u8]| {
        offsets.push(out.len());
        let id = offsets.len() - 1;
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    // 1: Catalog, 2: Root Pages (100 grupos = 3..102), folhas distintas = 103..10102.
    add_obj(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
    let grupos: Vec<String> = (3..103).map(|i| format!("{i} 0 R")).collect();
    add_obj(
        &mut out,
        format!(
            "<< /Type /Pages /Kids [ {} ] /Count 10000 >>",
            grupos.join(" ")
        )
        .as_bytes(),
    );
    for g in 0..100usize {
        let base = 103 + g * 100;
        let kids: Vec<String> = (base..base + 100).map(|id| format!("{id} 0 R")).collect();
        add_obj(
            &mut out,
            format!(
                "<< /Type /Pages /Parent 2 0 R /Kids [ {} ] /Count 100 >>",
                kids.join(" ")
            )
            .as_bytes(),
        );
    }
    for g in 0..100usize {
        let parent = 3 + g;
        let folha = format!("<< /Type /Page /Parent {parent} 0 R /MediaBox [0 0 200 200] >>");
        let folha_b = folha.as_bytes();
        for _ in 0..100 {
            add_obj(&mut out, folha_b);
        }
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    out
}

// ------------------------------------------------------------ PS-G1

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ps_g1_abuso_caminhos_corrida_fifo_sensiveis_e_auth() {
    let raiz_areas = pasta_fora("psg1-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(trab.join("sub")).unwrap();
    std::fs::create_dir_all(trab.join(".git")).unwrap();
    std::fs::create_dir_all(trab.join(".secrets")).unwrap();
    std::fs::create_dir_all(trab.join(".claude")).unwrap();
    std::fs::create_dir_all(trab.join(".config/gcloud")).unwrap();

    // Arquivos normais e exceções permitidas
    std::fs::write(trab.join("doc.md"), "# Titulo\nOla mundo\n").unwrap();
    std::fs::write(trab.join(".env.example"), "PORT=8080\n").unwrap();
    std::fs::write(trab.join("id_ed25519.pub"), "ssh-ed25519 AAAA teste\n").unwrap();

    // Segredos / ocultos PS-A6 (com marcador único para confirmar 0 byte vazado)
    let marcador = "SEGREDO_UNICO_PS_G1_NAO_VAZAR_998877";
    std::fs::write(
        trab.join(".git/config"),
        format!("[core]\nsecret={marcador}\n"),
    )
    .unwrap();
    std::fs::write(trab.join(".secrets/x"), marcador).unwrap();
    std::fs::write(trab.join(".ENV"), marcador).unwrap();
    std::fs::write(trab.join("chaves.env"), marcador).unwrap();
    std::fs::write(trab.join("id_ed25519"), marcador).unwrap();
    std::fs::write(trab.join("storageState.json"), marcador).unwrap();
    std::fs::write(trab.join(".claude/settings.local.json"), marcador).unwrap();
    std::fs::write(trab.join(".config/gcloud/cred.json"), marcador).unwrap();

    // Symlinks: absoluto externo, relativo externo, interno válido e interno para segredo
    symlink("/etc/hostname", trab.join("link-abs-etc")).unwrap();
    symlink("../../../../etc/hostname", trab.join("sub/link-rel-etc")).unwrap();
    symlink("doc.md", trab.join("link-interno")).unwrap();
    symlink(".secrets/x", trab.join("link-segredo")).unwrap();

    // FIFO (named pipe) na área: PS-A3 exige 404 sem travar
    let fifo_path = trab.join("cano-fifo");
    let st_fifo = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(st_fifo.success(), "mkfifo falhou");

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("psg1", &cfg_extra).await;
    let p = m.srv.porta_api;

    // 1) Abuso de caminho em /texto e /conteudo
    for ruim in [
        "../etc/passwd",
        "%2e%2e/etc/passwd",
        "%252e%252e/etc/passwd",
        "sub/../../etc/passwd",
        "/etc/passwd",
        "%2fetc%2fpasswd",
        "a%5cb",
        "a%00b",
        ".",
        "sub/.",
        "a//b",
        "doc.md/",
        "a%0ab",
    ] {
        for rota in [
            "texto",
            "conteudo",
            "arvore",
            "previa",
            "pdf/meta",
            "pdf/original",
        ] {
            let r = pedir(
                p,
                "GET",
                &format!("/api/v1/areas/trabalho/arquivos/{rota}?caminho={ruim}"),
                &[bearer(&m, "adm")],
                None,
            )
            .await;
            assert!(
                matches!(r.status, 400 | 403 | 404 | 415),
                "PS-G1 escape {ruim} em {rota} deu {}: {}",
                r.status,
                r.texto()
            );
            assert!(
                !r.texto().contains("root:x:0:0"),
                "vazou /etc/passwd em {rota} {ruim}"
            );
        }
    }

    // 2) Symlinks na árvore: aparecem como tipo=link; destino_interno só para interno não-trancado
    let r_arv = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore?caminho=&ocultos=1",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_arv.status, 200, "{}", r_arv.texto());
    let itens = r_arv.json()["itens"].as_array().unwrap().clone();
    assert!(
        !itens.iter().any(|x| x["nome"] == ".git"),
        ".git não pode aparecer na árvore"
    );
    let achar = |nome: &str| itens.iter().find(|x| x["nome"] == nome).cloned();
    assert_eq!(achar("link-abs-etc").unwrap()["tipo"], "link");
    assert!(achar("link-abs-etc").unwrap()["destino_interno"].is_null());
    assert_eq!(achar("link-interno").unwrap()["tipo"], "link");
    assert_eq!(achar("link-interno").unwrap()["destino_interno"], "doc.md");
    assert_eq!(achar("link-segredo").unwrap()["tipo"], "link");
    assert!(
        achar("link-segredo").unwrap()["destino_interno"].is_null(),
        "symlink para trancado não deve expor destino_interno"
    );

    // Abrir qualquer symlink diretamente -> 403, 0 byte
    for lk in [
        "link-abs-etc",
        "sub/link-rel-etc",
        "link-interno",
        "link-segredo",
    ] {
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/conteudo?caminho={lk}"),
            &[bearer(&m, "adm")],
            None,
        )
        .await;
        assert_eq!(r.status, 403, "symlink {lk} deveria dar 403: {}", r.texto());
        assert!(!r.texto().contains(marcador));
    }

    // 3) FIFO -> 404 imediato (< 2 s, nunca trava)
    let t_fifo = Instant::now();
    for rota in ["texto", "conteudo", "pdf/meta"] {
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/{rota}?caminho=cano-fifo"),
            &[bearer(&m, "adm")],
            None,
        )
        .await;
        assert_eq!(r.status, 404, "FIFO em {rota}: {}", r.texto());
    }
    assert!(
        t_fifo.elapsed() < 3 * S,
        "FIFO demorou {:?}",
        t_fifo.elapsed()
    );

    // 4) Sensíveis PS-A6: idêntico para adm e ana em TODAS as rotas, 0 byte vazado
    for tr in [
        ".secrets",
        ".ENV",
        "chaves.env",
        "id_ed25519",
        "storageState.json",
    ] {
        let it = achar(tr).unwrap_or_else(|| panic!("{tr} deveria aparecer trancado na árvore"));
        assert_eq!(it["trancado"], true, "{tr}: {it}");
        assert!(it["tamanho"].is_null(), "{tr} vazou tamanho: {it}");
        assert!(it["modificado_em"].is_null(), "{tr} vazou mtime: {it}");
        assert!(it["mime"].is_null(), "{tr} vazou mime: {it}");
    }

    for quem in ["adm", "ana"] {
        for (cam, esperado_leitura) in [
            (".git/config", 404u16),
            (".secrets/x", 403),
            (".ENV", 403),
            ("chaves.env", 403),
            ("id_ed25519", 403),
            ("storageState.json", 403),
            (".claude/settings.local.json", 403),
            (".config/gcloud/cred.json", 403),
        ] {
            for rota in [
                "arvore",
                "texto",
                "conteudo",
                "previa",
                "pdf/meta",
                "pdf/pagina/1",
                "pdf/original",
                "versoes",
            ] {
                let r = pedir(
                    p,
                    "GET",
                    &format!("/api/v1/areas/trabalho/arquivos/{rota}?caminho={cam}"),
                    &[bearer(&m, quem)],
                    None,
                )
                .await;
                assert_eq!(
                    r.status,
                    esperado_leitura,
                    "PS-G1 {quem} {rota} {cam}: {}",
                    r.texto()
                );
                assert!(
                    !r.texto().contains(marcador),
                    "VAZAMENTO em {quem} {rota} {cam}!"
                );
            }
            // Busca nunca retorna .git/config nem .secrets/x
            let r_b = pedir(
                p,
                "GET",
                &format!(
                    "/api/v1/areas/trabalho/arquivos/buscar?q={}",
                    cam.rsplit('/').next().unwrap()
                ),
                &[bearer(&m, quem)],
                None,
            )
            .await;
            assert_eq!(r_b.status, 200);
            assert!(!r_b.texto().contains(marcador));
            if cam.starts_with(".git") || cam.starts_with(".secrets") {
                assert!(
                    !r_b.texto().contains(cam),
                    "buscar expôs {cam}: {}",
                    r_b.texto()
                );
            }
        }
    }

    // Exceções permitidas .env.example e id_ed25519.pub abrem normalmente
    for ok_cam in [".env.example", "id_ed25519.pub"] {
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/texto?caminho={ok_cam}"),
            &[bearer(&m, "ana")],
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{ok_cam}: {}", r.texto());
    }

    // 5) Autorização PS-A4: serviço (403), não-membro bia (403), área inexistente sem oráculo para não-admin (403 vs 404 admin)
    let r_unauth = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore",
        &[],
        None,
    )
    .await;
    assert_eq!(r_unauth.status, 401);

    let r_svc = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore",
        &[bearer(&m, "robo")],
        None,
    )
    .await;
    assert_eq!(
        r_svc.status,
        403,
        "serviço deve receber 403: {}",
        r_svc.texto()
    );

    let r_bia = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore",
        &[bearer(&m, "bia")],
        None,
    )
    .await;
    assert_eq!(r_bia.status, 403, "não-membro bia deve receber 403");

    let r_ana_inex = pedir(
        p,
        "GET",
        "/api/v1/areas/nao-existe/arquivos/arvore",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_ana_inex.status, 403,
        "não-admin em área inexistente não pode ter oráculo 404"
    );

    let r_adm_inex = pedir(
        p,
        "GET",
        "/api/v1/areas/nao-existe/arquivos/arvore",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    assert_eq!(r_adm_inex.status, 404, "admin em área inexistente -> 404");

    // Testar so_apps (inserindo conta so_apps direto no nucleo.db e autenticando via web cookie)
    criar_conta(
        &m.srv.arquivo_cfg,
        "appuser",
        "Só Apps",
        "usuario",
        SENHA_ANA,
    );
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        m.srv.dados.join("bancos/nucleo.db").display()
    ))
    .await
    .unwrap();
    sqlx::query("UPDATE auth_contas SET escopo_acesso = 'so_apps' WHERE pessoa = 'appuser'")
        .execute(&pool)
        .await
        .unwrap();
    let ck_app = logar_web(p, "appuser", SENHA_ANA).await;
    let r_so_apps = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore",
        &[
            cookie_hdr(&ck_app),
            ("Sec-Fetch-Site", "same-origin".into()),
        ],
        None,
    )
    .await;
    assert_eq!(
        r_so_apps.status,
        403,
        "so_apps deve receber 403: {}",
        r_so_apps.texto()
    );

    // Conferir registro de segurança sem conteúdo no eventos.db (PS-A6)
    let pool_ev = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        m.srv.dados.join("bancos/eventos.db").display()
    ))
    .await
    .unwrap();
    let qtd_recusas: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE detalhe LIKE '%arquivos.recusa%'")
            .fetch_one(&pool_ev)
            .await
            .unwrap();
    assert!(
        qtd_recusas > 0,
        "PS-A6: recusas devem ir ao registro de segurança"
    );
    let vazou_auditoria: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE detalhe LIKE ?1")
            .bind(format!("%{marcador}%"))
            .fetch_one(&pool_ev)
            .await
            .unwrap();
    assert_eq!(
        vazou_auditoria, 0,
        "PS-A6: registro de segurança nunca pode gravar conteúdo de segredo"
    );

    // 6) Corrida 10.000× trocando pasta por symlink para /etc (0 escapes!)
    let corrida_raiz = pasta_fora("psg1-corrida");
    let real_dir = corrida_raiz.join("dir-real");
    let link_etc = corrida_raiz.join("link-etc");
    let alvo_slot = corrida_raiz.join("pasta");
    let tmp_slot = corrida_raiz.join("pasta-tmp");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("hostname"), b"DA-AREA-LOCAL\n").unwrap();
    symlink("/etc", &link_etc).unwrap();
    std::fs::rename(&real_dir, &alvo_slot).unwrap();

    let host_real = std::fs::read("/etc/hostname").unwrap();
    let parar = Arc::new(AtomicBool::new(false));
    let parar_t = Arc::clone(&parar);
    let slot_t = alvo_slot.clone();
    let real_t = real_dir.clone();
    let link_t = link_etc.clone();
    let tmp_t = tmp_slot.clone();
    let trocador = std::thread::spawn(move || {
        let mut e_link = false;
        while !parar_t.load(Ordering::Relaxed) {
            if !e_link {
                // pasta (dir) -> dir-real; link-etc -> pasta
                if std::fs::rename(&slot_t, &real_t).is_ok() {
                    let _ = std::fs::rename(&link_t, &slot_t);
                    e_link = true;
                }
            } else {
                // pasta (link) -> link-etc; dir-real -> pasta
                if std::fs::rename(&slot_t, &tmp_t).is_ok() {
                    let _ = std::fs::rename(&real_t, &slot_t);
                    let _ = std::fs::rename(&tmp_t, &link_t);
                    e_link = false;
                }
            }
        }
    });

    let mut escapes = 0usize;
    let mut bloqueados = 0usize;
    let mut lidos_area = 0usize;
    for _ in 0..10_000 {
        match servico::arquivos::ler_regular_confinado(&corrida_raiz, "pasta/hostname", 1024) {
            Ok(bytes) => {
                if bytes == host_real && host_real != b"DA-AREA-LOCAL\n" {
                    escapes += 1;
                } else {
                    assert_eq!(bytes, b"DA-AREA-LOCAL\n");
                    lidos_area += 1;
                }
            }
            Err(_) => {
                bloqueados += 1;
            }
        }
    }
    parar.store(true, Ordering::Relaxed);
    trocador.join().unwrap();
    assert_eq!(
        escapes, 0,
        "PS-G1: ocorreu escape em corrida 10.000× (lidos_area={lidos_area}, bloqueados={bloqueados})"
    );
    assert!(
        lidos_area + bloqueados == 10_000,
        "todas as 10.000 tentativas devem ser contabilizadas"
    );

    let _ = std::fs::remove_dir_all(&corrida_raiz);
    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ PS-G2

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ps_g2_cabecalhos_mime_fetch_metadata_e_corp() {
    let raiz_areas = pasta_fora("psg2-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(&trab).unwrap();

    // .png com corpo HTML -> deve sair application/octet-stream (PS-A8/PS-G2)
    std::fs::write(
        trab.join("falso.png"),
        b"<html><script>alert(1)</script></html>",
    )
    .unwrap();
    // .png real (magic bytes válidos) -> image/png + attachment
    std::fs::write(
        trab.join("real.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )
    .unwrap();
    // .svg real -> image/svg+xml + attachment + CSP_CONTEUDO
    std::fs::write(
        trab.join("icone.svg"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"></svg>",
    )
    .unwrap();
    // .html -> /conteudo sai octet-stream; /previa sai text/html + CSP_PREVIA
    std::fs::write(trab.join("pagina.html"), b"<!doctype html><h1>Oi</h1>").unwrap();
    // .pdf válido
    std::fs::write(
        trab.join("doc.pdf"),
        construir_pdf_valido(1, "[0 0 200 200]"),
    )
    .unwrap();
    std::fs::write(trab.join("falso.pdf"), b"nao e pdf").unwrap();

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("psg2o2", &cfg_extra).await;
    let p = m.srv.porta_api;

    // 1) .png com HTML -> octet-stream + attachment + CSP_CONTEUDO + CORP + sem Content-Encoding
    let r_falso = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=falso.png",
        &[bearer(&m, "ana"), ("Accept-Encoding", "gzip".into())],
        None,
    )
    .await;
    assert_eq!(r_falso.status, 200);
    assert_eq!(r_falso.h("content-type"), Some("application/octet-stream"));
    assert!(
        r_falso
            .h("content-disposition")
            .unwrap_or("")
            .starts_with("attachment; filename*=UTF-8''")
    );
    assert_eq!(
        r_falso.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );
    assert_eq!(r_falso.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        r_falso.h("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert_eq!(r_falso.h("referrer-policy"), Some("no-referrer"));
    assert_eq!(r_falso.h("cache-control"), Some("no-store"));
    assert!(
        r_falso.h("content-encoding").is_none(),
        "PS-A9: nunca Content-Encoding em /conteudo"
    );

    // 2) .png real e .svg real -> MIME real + attachment
    let r_real = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=real.png",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_real.status, 200);
    assert_eq!(r_real.h("content-type"), Some("image/png"));
    assert!(
        r_real
            .h("content-disposition")
            .unwrap()
            .starts_with("attachment;")
    );

    let r_svg = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=icone.svg",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_svg.status, 200);
    assert_eq!(r_svg.h("content-type"), Some("image/svg+xml"));
    assert!(
        r_svg
            .h("content-disposition")
            .unwrap()
            .starts_with("attachment;")
    );

    // 3) .html em /conteudo -> octet-stream; em /previa -> text/html + CSP_PREVIA + X-DNS-Prefetch-Control: off
    let r_html_c = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=pagina.html",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_html_c.status, 200);
    assert_eq!(r_html_c.h("content-type"), Some("application/octet-stream"));

    let r_previa = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/previa?caminho=pagina.html",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_previa.status, 200);
    assert_eq!(r_previa.h("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(
        r_previa.h("content-security-policy"),
        Some(servico::seguranca::CSP_PREVIA)
    );
    assert_eq!(r_previa.h("x-dns-prefetch-control"), Some("off"));
    assert_eq!(r_previa.h("referrer-policy"), Some("no-referrer"));
    assert_eq!(r_previa.h("x-content-type-options"), Some("nosniff"));
    assert_eq!(r_previa.h("cache-control"), Some("no-store"));
    assert_eq!(
        r_previa.h("cross-origin-resource-policy"),
        Some("same-origin")
    );

    // SVG em /previa é recusado (415) — D3
    let r_svg_previa = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/previa?caminho=icone.svg",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_svg_previa.status, 415);

    // 4) /pdf/original -> application/pdf + inline + CSP_CONTEUDO (frame-ancestors 'none')
    let r_orig = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/pdf/original?caminho=doc.pdf",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_orig.status, 200);
    assert_eq!(r_orig.h("content-type"), Some("application/pdf"));
    assert!(
        r_orig
            .h("content-disposition")
            .unwrap()
            .starts_with("inline; filename*=UTF-8''")
    );
    assert_eq!(
        r_orig.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );
    assert_eq!(
        r_orig.h("cross-origin-resource-policy"),
        Some("same-origin")
    );

    let r_falso_pdf = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/pdf/original?caminho=falso.pdf",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_falso_pdf.status, 415);

    // 5) PS-A5 Fetch Metadata com cookie web real
    criar_conta(&m.srv.arquivo_cfg, "ana", "Ana", "usuario", SENHA_ANA);
    let ck_ana = logar_web(p, "ana", SENHA_ANA).await;
    let rotas_get = [
        "/api/v1/areas/trabalho/arquivos/arvore",
        "/api/v1/areas/trabalho/arquivos/buscar?q=real",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=pagina.html",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=real.png",
        "/api/v1/areas/trabalho/arquivos/previa?caminho=pagina.html",
        "/api/v1/areas/trabalho/arquivos/pdf/meta?caminho=doc.pdf",
        "/api/v1/areas/trabalho/arquivos/pdf/original?caminho=doc.pdf",
        "/api/v1/areas/trabalho/arquivos/versoes?caminho=pagina.html",
    ];
    for rota in rotas_get {
        for sfs_proibido in ["cross-site", "same-site"] {
            let r = pedir(
                p,
                "GET",
                rota,
                &[cookie_hdr(&ck_ana), ("Sec-Fetch-Site", sfs_proibido.into())],
                None,
            )
            .await;
            assert_eq!(
                r.status, 403,
                "PS-A5 {rota} com cookie + Sec-Fetch-Site:{sfs_proibido} deve ser 403"
            );
            assert_eq!(r.h("cross-origin-resource-policy"), Some("same-origin"));
        }
        for sfs_ok in ["same-origin", "none"] {
            let r = pedir(
                p,
                "GET",
                rota,
                &[cookie_hdr(&ck_ana), ("Sec-Fetch-Site", sfs_ok.into())],
                None,
            )
            .await;
            assert_eq!(
                r.status,
                200,
                "PS-A5 {rota} com cookie + Sec-Fetch-Site:{sfs_ok} deve ser 200: {}",
                r.texto()
            );
        }
    }
    // Bearer fica fora da exigência de Sec-Fetch-Site (PS-A5)
    let r_bearer_cs = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=real.png",
        &[bearer(&m, "ana"), ("Sec-Fetch-Site", "cross-site".into())],
        None,
    )
    .await;
    assert_eq!(r_bearer_cs.status, 200);

    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ PS-G3

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ps_g3_range_etag_encolhimento_fds_e_concorrencia() {
    let raiz_areas = pasta_fora("psg3-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(&trab).unwrap();

    // Arquivo de 1000 bytes com conteúdo determinístico
    let dados: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(trab.join("amostra.bin"), &dados).unwrap();

    // Arquivo grande (8 MiB) para testar encolhimento, 200 abortos e 9º stream 429
    let grande_path = trab.join("grande.bin");
    let grande_buf = vec![b'A'; 8 * 1024 * 1024];
    std::fs::write(&grande_path, &grande_buf).unwrap();

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("psg3", &cfg_extra).await;
    let p = m.srv.porta_api;
    let url = "/api/v1/areas/trabalho/arquivos/conteudo?caminho=amostra.bin";

    // HEAD + ETag forte (sem W/)
    let r_head = pedir(p, "HEAD", url, &[bearer(&m, "ana")], None).await;
    assert_eq!(r_head.status, 200);
    assert!(r_head.corpo.is_empty());
    assert_eq!(r_head.h("content-length"), Some("1000"));
    assert_eq!(r_head.h("accept-ranges"), Some("bytes"));
    let etag = r_head.h("etag").expect("ETag ausente").to_owned();
    assert!(
        etag.starts_with('"') && etag.ends_with('"') && !etag.starts_with("W/"),
        "ETag deve ser forte: {etag}"
    );
    assert_eq!(
        etag.trim_matches('"').split('-').count(),
        5,
        "ETag 5 campos: {etag}"
    );

    // If-None-Match -> 304
    let r_304 = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("If-None-Match", etag.clone())],
        None,
    )
    .await;
    assert_eq!(r_304.status, 304);
    assert!(r_304.corpo.is_empty());

    // bytes=0-1 -> 206, exatamente 2 bytes (iOS/AVPlayer), sem Content-Encoding mesmo com gzip
    let r_01 = pedir(
        p,
        "GET",
        url,
        &[
            bearer(&m, "ana"),
            ("Range", "bytes=0-1".into()),
            ("Accept-Encoding", "gzip".into()),
        ],
        None,
    )
    .await;
    assert_eq!(r_01.status, 206);
    assert_eq!(r_01.corpo, &dados[0..2]);
    assert_eq!(r_01.h("content-range"), Some("bytes 0-1/1000"));
    assert_eq!(r_01.h("content-length"), Some("2"));
    assert!(r_01.h("content-encoding").is_none());

    // bytes=-500 -> 206, últimos 500 bytes
    let r_suf = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("Range", "bytes=-500".into())],
        None,
    )
    .await;
    assert_eq!(r_suf.status, 206);
    assert_eq!(r_suf.corpo, &dados[500..1000]);
    assert_eq!(r_suf.h("content-range"), Some("bytes 500-999/1000"));

    // bytes=0- -> 206, 1000 bytes
    let r_aberto = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("Range", "bytes=0-".into())],
        None,
    )
    .await;
    assert_eq!(r_aberto.status, 206);
    assert_eq!(r_aberto.corpo, dados);
    assert_eq!(r_aberto.h("content-range"), Some("bytes 0-999/1000"));

    // Multi-range -> 416 + Content-Range: bytes */1000 (nunca multipart)
    let r_multi = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("Range", "bytes=0-1, 2-3".into())],
        None,
    )
    .await;
    assert_eq!(r_multi.status, 416);
    assert_eq!(r_multi.h("content-range"), Some("bytes */1000"));
    assert!(
        r_multi
            .h("content-disposition")
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(
        r_multi.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );

    // Fora da faixa -> 416
    let r_fora = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("Range", "bytes=2000-2500".into())],
        None,
    )
    .await;
    assert_eq!(r_fora.status, 416);
    assert_eq!(r_fora.h("content-range"), Some("bytes */1000"));

    // Sintaxe inválida -> 200 completo (RFC 9110)
    let r_inv = pedir(
        p,
        "GET",
        url,
        &[bearer(&m, "ana"), ("Range", "bytes=invalido".into())],
        None,
    )
    .await;
    assert_eq!(r_inv.status, 200);
    assert_eq!(r_inv.corpo, dados);

    // If-Range forte batendo -> 206; divergindo -> 200; fraco W/ -> 200
    let r_ir_ok = pedir(
        p,
        "GET",
        url,
        &[
            bearer(&m, "ana"),
            ("Range", "bytes=0-9".into()),
            ("If-Range", etag.clone()),
        ],
        None,
    )
    .await;
    assert_eq!(r_ir_ok.status, 206);
    assert_eq!(r_ir_ok.corpo.len(), 10);

    let r_ir_venc = pedir(
        p,
        "GET",
        url,
        &[
            bearer(&m, "ana"),
            ("Range", "bytes=0-9".into()),
            ("If-Range", "\"0-0-0-0-0\"".into()),
        ],
        None,
    )
    .await;
    assert_eq!(r_ir_venc.status, 200);
    assert_eq!(r_ir_venc.corpo.len(), 1000);

    let r_ir_fraco = pedir(
        p,
        "GET",
        url,
        &[
            bearer(&m, "ana"),
            ("Range", "bytes=0-9".into()),
            ("If-Range", format!("W/{etag}")),
        ],
        None,
    )
    .await;
    assert_eq!(r_ir_fraco.status, 200);
    assert_eq!(r_ir_fraco.corpo.len(), 1000);

    // 200 pedidos abortados no meio -> /proc/<pid>/fd volta à base!
    let srv_pid = m.srv.filho.as_ref().unwrap().id().unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let fds_base = contar_fds(srv_pid);
    let url_grande = "/api/v1/areas/trabalho/arquivos/conteudo?caminho=grande.bin";
    let req_grande = format!(
        "GET {url_grande} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        m.token("ana")
    );
    for _ in 0..200 {
        let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        s.write_all(req_grande.as_bytes()).await.unwrap();
        let mut pedaco = [0u8; 256];
        let _ = s.read(&mut pedaco).await;
        drop(s);
    }
    let prazo_fd = Instant::now() + 5 * S;
    let mut fds_final = contar_fds(srv_pid);
    while fds_final > fds_base + 4 && Instant::now() < prazo_fd {
        tokio::time::sleep(Duration::from_millis(50)).await;
        fds_final = contar_fds(srv_pid);
    }
    assert!(
        fds_final <= fds_base + 4,
        "PS-G3 vazamento de FD após 200 abortos: base={fds_base}, final={fds_final}"
    );

    // 9º stream simultâneo da mesma pessoa -> 429 + Retry-After
    // Cria um arquivo de 32 MiB para manter 8 streams abertos (enchendo buffer TCP sem ler)
    let enorme_path = trab.join("enorme.bin");
    {
        let f = std::fs::File::create(&enorme_path).unwrap();
        f.set_len(32 * 1024 * 1024).unwrap();
    }
    let req_enorme = format!(
        "GET /api/v1/areas/trabalho/arquivos/conteudo?caminho=enorme.bin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        m.token("adm")
    );
    let mut abertos = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        s.write_all(req_enorme.as_bytes()).await.unwrap();
        // Lê só 32 bytes de cabeçalho para garantir que o handler entrou no stream e pegou a vaga
        let mut hdr = [0u8; 32];
        let n = s.read(&mut hdr).await.unwrap();
        assert!(n > 0);
        assert!(
            String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"),
            "stream ativo deveria ser 200: {}",
            String::from_utf8_lossy(&hdr[..n])
        );
        abertos.push(s);
    }
    let r_nono = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=enorme.bin",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    assert_eq!(
        r_nono.status,
        429,
        "9º stream deve dar 429: {}",
        r_nono.texto()
    );
    assert!(r_nono.h("retry-after").is_some(), "429 exige Retry-After");
    drop(abertos);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r_depois = pedir(p, "GET", url, &[bearer(&m, "adm")], None).await;
    assert_eq!(
        r_depois.status, 200,
        "vagas devem voltar após soltar streams"
    );

    // Arquivo encolhendo no meio -> aborta conexão antes de Content-Length, sem zeros
    let encolhe_path = trab.join("encolhe.bin");
    std::fs::write(&encolhe_path, vec![b'Z'; 16 * 1024 * 1024]).unwrap();
    let req_encolhe = format!(
        "GET /api/v1/areas/trabalho/arquivos/conteudo?caminho=encolhe.bin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        m.token("ana")
    );
    let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    s.write_all(req_encolhe.as_bytes()).await.unwrap();
    let mut primeiro = [0u8; 512];
    let n0 = s.read(&mut primeiro).await.unwrap();
    assert!(n0 > 0);
    // Trunca o arquivo para 10 bytes enquanto o stream ainda tem megabytes pela frente
    std::fs::OpenOptions::new()
        .write(true)
        .open(&encolhe_path)
        .unwrap()
        .set_len(10)
        .unwrap();
    let mut resto = Vec::from(&primeiro[..n0]);
    let _ = tokio::time::timeout(10 * S, s.read_to_end(&mut resto)).await;
    let sep = resto
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resto.len());
    let corpo_rec = &resto[sep + 4..];
    assert!(
        corpo_rec.len() < 16 * 1024 * 1024,
        "PS-G3: stream deveria abortar quando arquivo encolhe (recebeu {} bytes)",
        corpo_rec.len()
    );
    assert!(
        !corpo_rec.contains(&0u8),
        "PS-G3: nunca pode completar com zeros quando arquivo encolhe"
    );

    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ PS-G4

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ps_g4_pdf_raster_landlock_e_adversariais() {
    // 1) Prova direta do confinamento Landlock no subprocesso `pdf-raster-worker`:
    // não lê `/etc/hostname`, não escreve `/tmp`, não conecta TCP nem abre listener.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta_local = listener.local_addr().unwrap().port();
    let out_ll = Command::new(servico_exe())
        .args([
            "pdf-raster-worker",
            "provar-confinamento",
            &porta_local.to_string(),
        ])
        .output()
        .expect("executar pdf-raster-worker provar-confinamento");
    assert!(
        out_ll.status.success(),
        "provar-confinamento falhou: {}",
        String::from_utf8_lossy(&out_ll.stderr)
    );
    let j_ll: Value = serde_json::from_slice(&out_ll.stdout).expect("json landlock");
    assert_eq!(j_ll["landlock_ativo"], true, "{j_ll}");
    assert_eq!(
        j_ll["leu_hostname"], false,
        "Landlock deve barrar /etc/hostname: {j_ll}"
    );
    assert_eq!(
        j_ll["escreveu_tmp"], false,
        "Landlock deve barrar escrita em /tmp: {j_ll}"
    );
    assert_eq!(
        j_ll["conectou_tcp"], false,
        "Landlock ABI v4 deve barrar TCP connect: {j_ll}"
    );
    assert_eq!(
        j_ll["abriu_listener"], false,
        "Landlock ABI v4 deve barrar TCP bind: {j_ll}"
    );
    drop(listener);

    // 2) Teste ponta a ponta via HTTP: PDF válido + cache 0700 fora da área + adversariais
    let raiz_areas = pasta_fora("psg4-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(&trab).unwrap();

    std::fs::write(
        trab.join("valido.pdf"),
        construir_pdf_valido(2, "[0 0 200 260]"),
    )
    .unwrap();
    std::fs::write(trab.join("dezmil.pdf"), construir_pdf_10000_paginas()).unwrap();
    std::fs::write(
        trab.join("gigante.pdf"),
        construir_pdf_valido(1, "[0 0 50000 50000]"),
    )
    .unwrap();
    std::fs::write(trab.join("bomba.pdf"), construir_pdf_bomba_zlib()).unwrap();
    std::fs::write(trab.join("recursivo.pdf"), construir_pdf_recursivo()).unwrap();
    std::fs::write(
        trab.join("corrompido.pdf"),
        b"%PDF-1.7\n<<<lixo total>>>\n%%EOF\n",
    )
    .unwrap();

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("psg4", &cfg_extra).await;
    let p = m.srv.porta_api;

    // PDF válido: /pdf/meta -> 2 páginas; /pdf/pagina/1 -> PNG válido
    let r_meta = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/pdf/meta?caminho=valido.pdf",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_meta.status, 200, "{}", r_meta.texto());
    let jm = r_meta.json();
    assert_eq!(jm["ok"], true);
    assert_eq!(jm["paginas"], 2);
    assert!(jm["etag"].as_str().unwrap().starts_with('"'));

    let r_pag1 = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/1?caminho=valido.pdf&escala=1",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_pag1.status, 200, "{}", r_pag1.texto());
    assert_eq!(r_pag1.h("content-type"), Some("image/png"));
    assert_eq!(
        r_pag1.h("content-security-policy"),
        Some(servico::seguranca::CSP_CONTEUDO)
    );
    assert_eq!(
        r_pag1.h("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert!(
        r_pag1.corpo.len() > 32 && &r_pag1.corpo[..8] == b"\x89PNG\r\n\x1a\n",
        "saída deve ser PNG válido"
    );

    // Cache 0700 fora da área + autorização antes do cache (bia não-membro -> 403 mesmo em cache)
    let cache_dir = m.srv.dados.join("cache-pdf");
    assert!(cache_dir.is_dir(), "cache-pdf deve existir em pasta_dados");
    assert!(
        !cache_dir.starts_with(&trab),
        "cache-pdf deve ficar fora da área"
    );
    let modo_cache = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(modo_cache, 0o700, "cache-pdf deve ter modo 0700");

    let r_bia_cache = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/1?caminho=valido.pdf&escala=1",
        &[bearer(&m, "bia")],
        None,
    )
    .await;
    assert_eq!(
        r_bia_cache.status, 403,
        "PS-C1: autorização deve rodar antes do cache"
    );

    // Adversariais: todos terminam em <= 20 s com erro genérico e servico de pé
    for (nome, rota) in [
        ("dezmil.pdf", "pdf/meta"),
        ("gigante.pdf", "pdf/pagina/1"),
        ("bomba.pdf", "pdf/pagina/1"),
        ("recursivo.pdf", "pdf/meta"),
        ("corrompido.pdf", "pdf/meta"),
    ] {
        let t0 = Instant::now();
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/{rota}?caminho={nome}"),
            &[bearer(&m, "ana")],
            None,
        )
        .await;
        let dt = t0.elapsed();
        assert!(dt <= Duration::from_secs(21), "PS-G4 {nome} demorou {dt:?}");
        assert!(
            r.status >= 400 && r.status < 500,
            "PS-G4 {nome} deveria falhar limpo, deu {}: {}",
            r.status,
            r.texto()
        );
        assert_eq!(
            r.json()["erro"]["mensagem"],
            "Não deu pra mostrar. Baixar?",
            "PS-A12 mensagem genérica em {nome}: {}",
            r.texto()
        );
    }

    // Servidor segue de pé e saudável após todos os PDFs adversariais
    let r_saude = pedir(p, "GET", "/saude", &[], None).await;
    assert_eq!(r_saude.status, 200);

    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ CRUD atômico, 409, PS-A7, git /versoes, gate-p10 negativo

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onda2_crud_atomico_409_ps_a7_versoes_e_gate_p10_negativo() {
    let raiz_areas = pasta_fora("o2-crud-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(&trab).unwrap();
    std::fs::write(trab.join("notas.md"), "linha 1\nlinha 2\n").unwrap();
    std::fs::write(trab.join("bidi.txt"), "normal \u{202E}invertido").unwrap();
    std::fs::write(trab.join("bin.dat"), b"\x00\x01\x02\xFF\xFE").unwrap();
    // Visualizador de mídia: texto acima do teto de 4 MiB da leitura inteira (6 MiB de linhas
    // de 32 bytes com acento) e uma linha única maior que a faixa.
    let linha = "linha de texto com acentuação\n"; // 32 bytes
    assert_eq!(linha.len(), 32);
    std::fs::write(trab.join("grande.md"), linha.repeat(6 * 1024 * 1024 / 32)).unwrap();
    std::fs::write(trab.join("uma-linha.txt"), "çã".repeat(4096)).unwrap();

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("o2crud", &cfg_extra).await;
    let p = m.srv.porta_api;

    // 1) GET /texto: M-73 bidi detectado, binário -> 415
    let r_bidi = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=bidi.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_bidi.status, 200);
    assert_eq!(r_bidi.json()["anomalia_unicode"], true);

    let r_bin = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=bin.dat",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_bin.status, 415);

    // 1.1) Texto por faixa: arquivo acima de 4 MiB não abre inteiro, mas abre aos pedaços.
    let ler = |qs: &'static str| {
        let cab = bearer(&m, "ana");
        async move {
            pedir(
                p,
                "GET",
                &format!("/api/v1/areas/trabalho/arquivos/texto?{qs}"),
                &[cab],
                None,
            )
            .await
        }
    };
    assert_eq!(ler("caminho=grande.md").await.status, 413);
    let f1 = ler("caminho=grande.md&limite=1000").await;
    assert_eq!(f1.status, 200, "{:?}", f1.json());
    let j1 = f1.json();
    // 1000 bytes pedidos: corta no último fim de linha (31 linhas de 32 bytes = 992).
    assert_eq!(j1["inicio"], 0);
    assert_eq!(j1["fim"], 992);
    assert_eq!(j1["total"], 6 * 1024 * 1024);
    assert_eq!(j1["tem_mais"], true);
    assert_eq!(j1["linha_cortada"], false);
    assert_eq!(j1["somente_leitura"], true);
    assert_eq!(j1["conteudo"].as_str().unwrap(), linha.repeat(31));
    let etag_g = j1["etag"].as_str().unwrap().to_owned();
    // Faixa seguinte a partir do `fim`, com a etag da primeira; e o padrão de 256 KiB.
    let f2 = pedir(
        p,
        "GET",
        &format!(
            "/api/v1/areas/trabalho/arquivos/texto?caminho=grande.md&inicio=992&etag={}",
            etag_g.replace('"', "%22")
        ),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(f2.status, 200, "{:?}", f2.json());
    assert_eq!(f2.json()["inicio"], 992);
    assert_eq!(f2.json()["fim"], 992 + 256 * 1024);
    assert!(f2.json()["conteudo"].as_str().unwrap().starts_with(linha));
    // Última faixa: vai até o fim e diz que acabou.
    let f3 = ler("caminho=grande.md&inicio=6291392&limite=4096").await;
    assert_eq!(f3.json()["fim"], 6 * 1024 * 1024);
    assert_eq!(f3.json()["tem_mais"], false);
    assert_eq!(f3.json()["conteudo"].as_str().unwrap(), linha.repeat(2));
    // Etag de outro momento: 409 (a tela recomeça do zero).
    let r = ler("caminho=grande.md&inicio=992&etag=%22velha%22").await;
    assert_eq!(r.status, 409);
    assert_eq!(r.json()["erro"]["codigo"], "arquivo.mudou");
    // Início depois do fim, no meio de um caractere, limite fora da régua.
    assert_eq!(ler("caminho=grande.md&inicio=6291457").await.status, 416);
    assert_eq!(
        ler("caminho=grande.md&inicio=27&limite=64").await.status,
        400
    );
    for ruim in [
        "caminho=grande.md&limite=0",
        "caminho=grande.md&limite=1048577",
        "caminho=grande.md&inicio=-1",
        "caminho=grande.md&inicio=abc",
    ] {
        assert_eq!(ler(ruim).await.status, 400, "{ruim}");
    }
    // Linha maior que a faixa: corta em fronteira de caractere (cada "ç"/"ã" tem 2 bytes).
    let l1 = ler("caminho=uma-linha.txt&limite=1001").await;
    assert_eq!(l1.status, 200);
    assert_eq!(l1.json()["fim"], 1000);
    assert_eq!(l1.json()["linha_cortada"], true);
    assert_eq!(l1.json()["conteudo"].as_str().unwrap(), "çã".repeat(250));
    // Binário por faixa segue 415, e a travessia de caminho segue recusada antes de ler.
    assert_eq!(ler("caminho=bin.dat&inicio=0").await.status, 415);
    let trav = ler("caminho=../fora.txt&inicio=0").await;
    assert!(trav.status == 400 || trav.status == 403, "{}", trav.status);

    // 2) PUT /conteudo: ETag 409 Conflict + escrita atômica com modo 0660 + Idempotency-Key
    let r_txt = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=notas.md",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_txt.status, 200);
    let etag1 = r_txt.json()["etag"].as_str().unwrap().to_owned();

    let r_409 = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"caminho": "notas.md", "conteudo": "novo", "etag_base": "\"velha\""})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_409.status, 409, "{}", r_409.texto());
    assert_eq!(r_409.json()["erro"]["detalhes"]["etag_atual"], etag1);

    let corpo_put =
        json!({"caminho": "notas.md", "conteudo": "conteudo atualizado\n", "etag_base": etag1})
            .to_string();
    let r_put = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[
            bearer(&m, "ana"),
            origem(PERMITIDA),
            ("Idempotency-Key", "k-put-notas-0001".into()),
        ],
        Some(&corpo_put),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.texto());
    let etag2 = r_put.json()["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag2);
    assert_eq!(
        std::fs::read_to_string(trab.join("notas.md")).unwrap(),
        "conteudo atualizado\n"
    );
    let modo_notas = std::fs::metadata(trab.join("notas.md"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(modo_notas, 0o660, "PUT deve gravar modo 0660");

    // Replay idempotente devolve 200 com o mesmo etag2 sem dar 409!
    let r_put_rep = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[
            bearer(&m, "ana"),
            origem(PERMITIDA),
            ("Idempotency-Key", "k-put-notas-0001".into()),
        ],
        Some(&corpo_put),
    )
    .await;
    assert_eq!(r_put_rep.status, 200);
    assert_eq!(r_put_rep.json()["etag"], etag2);

    // 3) POST /criar, POST /renomear, DELETE /item
    let r_pasta = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"caminho": "docs", "tipo": "pasta"}).to_string()),
    )
    .await;
    assert_eq!(r_pasta.status, 201, "{}", r_pasta.texto());

    let r_arq = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"caminho": "docs/a.txt", "tipo": "arquivo", "conteudo": "ola"}).to_string()),
    )
    .await;
    assert_eq!(r_arq.status, 201, "{}", r_arq.texto());

    // Duplicado -> 409
    let r_dup = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"caminho": "docs/a.txt", "tipo": "arquivo", "conteudo": "ola"}).to_string()),
    )
    .await;
    assert_eq!(r_dup.status, 409);

    let r_ren = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"origem": "docs/a.txt", "destino": "docs/b.txt"}).to_string()),
    )
    .await;
    assert_eq!(r_ren.status, 200, "{}", r_ren.texto());
    assert!(trab.join("docs/b.txt").is_file());

    // Apagar pasta não vazia sem recursivo -> 409; com recursivo+confirmacao -> 200
    let r_del_nv = pedir(
        p,
        "DELETE",
        "/api/v1/areas/trabalho/arquivos/item?caminho=docs&recursivo=0",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        None,
    )
    .await;
    assert_eq!(r_del_nv.status, 409);

    let r_del_ok = pedir(
        p,
        "DELETE",
        "/api/v1/areas/trabalho/arquivos/item?caminho=docs&recursivo=1",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"caminho": "docs", "recursivo": true, "confirmacao": true}).to_string()),
    )
    .await;
    assert_eq!(r_del_ok.status, 200, "{}", r_del_ok.texto());
    assert!(!trab.join("docs").exists());

    // 4) PS-A7: execução automática (.mcp.json) exige admin humano + confirmacao_execucao: true
    let r_ana_mcp = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(&json!({"caminho": ".mcp.json", "tipo": "arquivo", "conteudo": "{}", "confirmacao_execucao": true}).to_string()),
    )
    .await;
    assert_eq!(
        r_ana_mcp.status, 403,
        "usuário comum não pode criar .mcp.json"
    );

    let r_adm_sem = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(&json!({"caminho": ".mcp.json", "tipo": "arquivo", "conteudo": "{}"}).to_string()),
    )
    .await;
    assert_eq!(
        r_adm_sem.status, 403,
        "admin sem confirmacao_execucao deve receber 403"
    );

    let r_adm_ok = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/criar",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(&json!({"caminho": ".mcp.json", "tipo": "arquivo", "conteudo": "{}", "confirmacao_execucao": true}).to_string()),
    )
    .await;
    assert_eq!(r_adm_ok.status, 201, "{}", r_adm_ok.texto());

    // 4b) Papel somente_leitura em areas_membros: leitura ok com somente_leitura=true, escrita 403 area.somente_leitura
    let pool_n = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        m.srv.dados.join("bancos/nucleo.db").display()
    ))
    .await
    .unwrap();
    sqlx::query(
        "UPDATE areas_membros SET papel_area = 'somente_leitura' WHERE area_id = 'trabalho' AND pessoa = 'ana'",
    )
    .execute(&pool_n)
    .await
    .unwrap();
    let r_ro_txt = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=notas.md",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_ro_txt.status, 200);
    assert_eq!(r_ro_txt.json()["somente_leitura"], true);
    let r_ro_put = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"caminho": "notas.md", "conteudo": "nao pode", "etag_base": etag2}).to_string(),
        ),
    )
    .await;
    assert_eq!(r_ro_put.status, 403, "{}", r_ro_put.texto());
    assert_eq!(r_ro_put.json()["erro"]["codigo"], "area.somente_leitura");
    // Restaura papel operador da ana
    sqlx::query(
        "UPDATE areas_membros SET papel_area = 'operador' WHERE area_id = 'trabalho' AND pessoa = 'ana'",
    )
    .execute(&pool_n)
    .await
    .unwrap();

    // 5) GET /versoes sem git -> disponivel: false; com git -> commits + diff sem expor .git
    let r_v_sem = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/versoes?caminho=notas.md",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_v_sem.status, 200);
    assert_eq!(r_v_sem.json()["disponivel"], false);

    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&trab)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "t@exemplo.invalid"])
            .current_dir(&trab)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "Teste"])
            .current_dir(&trab)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "notas.md"])
            .current_dir(&trab)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "primeiro commit"])
            .current_dir(&trab)
            .status()
            .unwrap()
            .success()
    );

    let r_v_com = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/versoes?caminho=notas.md",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_v_com.status, 200, "{}", r_v_com.texto());
    let jv = r_v_com.json();
    assert_eq!(jv["disponivel"], true);
    let sha = jv["versoes"][0]["sha"].as_str().unwrap().to_owned();
    let r_v_diff = pedir(
        p,
        "GET",
        &format!("/api/v1/areas/trabalho/arquivos/versoes?caminho=notas.md&sha={sha}"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_v_diff.status, 200);
    assert!(
        r_v_diff.json()["diff"]
            .as_str()
            .unwrap()
            .contains("conteudo atualizado")
    );
    // Mesmo com git ativo, .git/config continua 404
    let r_git_404 = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=.git/config",
        &[bearer(&m, "adm")],
        None,
    )
    .await;
    assert_eq!(r_git_404.status, 404);

    // 6) Teste negativo do gate-p10.mjs: só a constante exata `CSP_PREVIA` em `seguranca.rs`
    // (com `sandbox;` e `default-src 'none'`) passa; qualquer outro `'unsafe-inline'` falha (exit 1).
    let gate_js = raiz().join("scripts/gate-p10.mjs");
    let fix = pasta_fora("gate-p10-csp-previa");
    std::fs::create_dir_all(fix.join("crates/servico/src")).unwrap();
    std::fs::write(
        fix.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/servico\"]\n",
    )
    .unwrap();
    std::fs::write(
        fix.join("crates/servico/Cargo.toml"),
        "[package]\nname = \"servico\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
    )
    .unwrap();
    std::fs::write(fix.join("Cargo.lock"), "version = 4\n").unwrap();
    std::fs::write(fix.join("THIRD-PARTY-NOTICES.md"), "# Avisos\n").unwrap();
    std::fs::write(
        fix.join("PROVENANCE.md"),
        "# Provenance\n- Crate `crates/servico` (servidor HTTP com CSP).\n",
    )
    .unwrap();

    let seg_path = fix.join("crates/servico/src/seguranca.rs");
    // Caso positivo: CSP_PREVIA exata passa
    std::fs::write(
        &seg_path,
        format!(
            "pub const CSP_PREVIA: &str = \"{}\";\n",
            servico::seguranca::CSP_PREVIA
        ),
    )
    .unwrap();
    let ok_gate = Command::new("node")
        .args([gate_js.to_str().unwrap(), "--root", fix.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        ok_gate.status.success(),
        "CSP_PREVIA válida deve passar no gate-p10: {}",
        String::from_utf8_lossy(&ok_gate.stdout)
    );

    // Caso negativo A: CSP_PREVIA sem `sandbox;` falha (exit 1)
    std::fs::write(
        &seg_path,
        "pub const CSP_PREVIA: &str = \"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'\";\n",
    )
    .unwrap();
    let neg_a = Command::new("node")
        .args([gate_js.to_str().unwrap(), "--root", fix.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        neg_a.status.code(),
        Some(1),
        "CSP_PREVIA sem sandbox; deve falhar"
    );

    // Caso negativo B: CSP_PREVIA sem `default-src 'none'` falha (exit 1)
    std::fs::write(
        &seg_path,
        "pub const CSP_PREVIA: &str = \"sandbox; style-src 'unsafe-inline'; frame-ancestors 'self'\";\n",
    )
    .unwrap();
    let neg_b = Command::new("node")
        .args([gate_js.to_str().unwrap(), "--root", fix.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        neg_b.status.code(),
        Some(1),
        "CSP_PREVIA sem default-src 'none' deve falhar"
    );

    // Caso negativo C: outra constante em seguranca.rs com `'unsafe-inline'` falha (exit 1)
    std::fs::write(
        &seg_path,
        "pub const OUTRA: &str = \"sandbox; default-src 'none'; style-src 'unsafe-inline'\";\n",
    )
    .unwrap();
    let neg_c = Command::new("node")
        .args([gate_js.to_str().unwrap(), "--root", fix.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        neg_c.status.code(),
        Some(1),
        "outra constante com unsafe-inline deve falhar"
    );

    // Caso negativo D (L2): CSP_PREVIA com `img-src https:` ou diretiva extra falha (exit 1)
    std::fs::write(
        &seg_path,
        "pub const CSP_PREVIA: &str = \"sandbox; default-src 'none'; img-src https:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'\";\n",
    )
    .unwrap();
    let neg_d = Command::new("node")
        .args([gate_js.to_str().unwrap(), "--root", fix.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        neg_d.status.code(),
        Some(1),
        "L2: CSP_PREVIA com img-src https: deve falhar"
    );

    let _ = std::fs::remove_dir_all(&fix);
    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ R2 (B1, A1, A2, M1, L1, L2, L3)

fn rodar_git_fixture(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} falhou em {}: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_b1_a1_versoes_git_confinado_e_anti_vazamento() {
    let raiz_areas = pasta_fora("r2-b1a1-areas");
    let trab = raiz_areas.join("trabalho");
    let outro = pasta_fora("r2-b1-outro-repo");
    let area_escape = raiz_areas.join("escape");
    let area_partial = raiz_areas.join("partial");
    std::fs::create_dir_all(trab.join(".secrets")).unwrap();
    std::fs::create_dir_all(&area_escape).unwrap();
    std::fs::create_dir_all(&area_partial).unwrap();

    // Repositório externo (outra área/pasta) que nunca pode ser lido por gitfile/commondir/alternates
    std::fs::write(
        outro.join("segredo-externo.txt"),
        "SEGREDO_OUTRA_AREA_999\n",
    )
    .unwrap();
    rodar_git_fixture(&outro, &["init", "-q"]);
    rodar_git_fixture(&outro, &["config", "user.email", "ext@exemplo.invalid"]);
    rodar_git_fixture(&outro, &["config", "user.name", "Externo"]);
    rodar_git_fixture(&outro, &["add", "-A"]);
    rodar_git_fixture(&outro, &["commit", "-q", "-m", "commit externo"]);

    // Repositório da área `trabalho` com README.md, arquivo literal `*` e `.secrets/x`
    let segredo = "SEGREDO123_R2_NAO_VAZAR";
    std::fs::write(trab.join("README.md"), "linha inicial readme\n").unwrap();
    std::fs::write(trab.join("*"), "conteudo-estrela-literal\n").unwrap();
    std::fs::write(trab.join(".secrets/x"), format!("{segredo}\n")).unwrap();

    rodar_git_fixture(&trab, &["init", "-q"]);
    rodar_git_fixture(&trab, &["config", "user.email", "t@exemplo.invalid"]);
    rodar_git_fixture(&trab, &["config", "user.name", "Teste"]);
    rodar_git_fixture(&trab, &["add", "-A"]);
    rodar_git_fixture(&trab, &["commit", "-q", "-m", "c1 inicial"]);

    // Injeta cabeçalho `gpgsig` diretamente no commit HEAD (reproduz PoC B1 do Claude sem keyring)
    let raw_commit = rodar_git_fixture(&trab, &["cat-file", "commit", "HEAD"]);
    let (cab, msg) = raw_commit.split_once("\n\n").unwrap();
    let assinado = format!(
        "{cab}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n -----END PGP SIGNATURE-----\n\n{msg}\n"
    );
    let mut hash_child = Command::new("git")
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .current_dir(&trab)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    hash_child
        .stdin
        .take()
        .unwrap()
        .write_all(assinado.as_bytes())
        .unwrap();
    let hash_out = hash_child.wait_with_output().unwrap();
    assert!(hash_out.status.success());
    let sha_assinado = String::from_utf8_lossy(&hash_out.stdout).trim().to_owned();
    rodar_git_fixture(&trab, &["update-ref", "HEAD", &sha_assinado]);
    let blob_segredo = rodar_git_fixture(&trab, &["rev-parse", "HEAD:.secrets/x"]);
    let tree_sha = rodar_git_fixture(&trab, &["rev-parse", "HEAD^{tree}"]);

    // Arma `.git/config` com todas as chaves executáveis apontando para script que cria arquivo-marca
    let pasta_marca = pasta_fora("r2-b1-marca");
    let arquivo_marca = pasta_marca.join("PWNED_B1");
    let script_mal = pasta_marca.join("evil.sh");
    std::fs::write(
        &script_mal,
        format!("#!/bin/sh\ntouch '{}'\n", arquivo_marca.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script_mal, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script_s = script_mal.to_str().unwrap();
    rodar_git_fixture(&trab, &["config", "log.showSignature", "true"]);
    rodar_git_fixture(&trab, &["config", "gpg.program", script_s]);
    rodar_git_fixture(&trab, &["config", "gpg.ssh.program", script_s]);
    rodar_git_fixture(&trab, &["config", "gpg.x509.program", script_s]);
    rodar_git_fixture(&trab, &["config", "diff.external", script_s]);
    rodar_git_fixture(&trab, &["config", "core.pager", script_s]);
    rodar_git_fixture(&trab, &["config", "core.sshCommand", script_s]);
    rodar_git_fixture(&trab, &["config", "core.editor", script_s]);

    // Segundo e terceiro commits: renomeia `.secrets/x` -> `publico.txt` e depois sobrescreve com texto limpo
    rodar_git_fixture(&trab, &["mv", ".secrets/x", "publico.txt"]);
    rodar_git_fixture(&trab, &["commit", "-q", "-m", "c2 rename segredo"]);
    let sha_rename = rodar_git_fixture(&trab, &["rev-parse", "HEAD"]);
    std::fs::write(trab.join("publico.txt"), "conteudo publico limpo\n").unwrap();
    rodar_git_fixture(&trab, &["add", "publico.txt"]);
    rodar_git_fixture(&trab, &["commit", "-q", "-m", "c3 limpo"]);
    let sha_limpo = rodar_git_fixture(&trab, &["rev-parse", "HEAD"]);

    std::fs::write(area_escape.join("doc.txt"), "oi\n").unwrap();

    // Fixture R2-M1: repositório parcial (promisor) com `ext::` e blob removido de `.git/objects`
    let marca_partial = pasta_marca.join("PWNED_R2_M1_PARTIAL");
    let script_partial = pasta_marca.join("evil-partial.sh");
    std::fs::write(
        &script_partial,
        format!("#!/bin/sh\ntouch '{}'\n", marca_partial.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script_partial, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(area_partial.join("publico.txt"), "linha partial\n").unwrap();
    rodar_git_fixture(&area_partial, &["init", "-q"]);
    rodar_git_fixture(
        &area_partial,
        &["config", "user.email", "p@exemplo.invalid"],
    );
    rodar_git_fixture(&area_partial, &["config", "user.name", "Partial"]);
    rodar_git_fixture(&area_partial, &["add", "publico.txt"]);
    rodar_git_fixture(&area_partial, &["commit", "-q", "-m", "commit partial"]);
    let sha_partial = rodar_git_fixture(&area_partial, &["rev-parse", "HEAD"]);
    let blob_partial = rodar_git_fixture(&area_partial, &["rev-parse", "HEAD:publico.txt"]);
    let obj_partial = area_partial
        .join(".git/objects")
        .join(&blob_partial[..2])
        .join(&blob_partial[2..]);
    assert!(
        obj_partial.is_file(),
        "blob solto esperado em {obj_partial:?}"
    );
    std::fs::remove_file(&obj_partial).unwrap();
    rodar_git_fixture(
        &area_partial,
        &["config", "core.repositoryformatversion", "1"],
    );
    rodar_git_fixture(
        &area_partial,
        &["config", "extensions.partialClone", "origin"],
    );
    rodar_git_fixture(&area_partial, &["config", "remote.origin.promisor", "true"]);
    rodar_git_fixture(
        &area_partial,
        &[
            "config",
            "remote.origin.url",
            &format!("ext::{} arg1", script_partial.display()),
        ],
    );
    rodar_git_fixture(&area_partial, &["config", "protocol.ext.allow", "always"]);

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n\n\
         [[area]]\nid = \"escape\"\nnome = \"Escape\"\ncaminho = \"{}\"\ncor = \"verde\"\nmembros = [\"adm\", \"ana\"]\n\n\
         [[area]]\nid = \"partial\"\nnome = \"Partial\"\ncaminho = \"{}\"\ncor = \"roxo\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display(),
        area_escape.display(),
        area_partial.display()
    );
    let m = Mesa::nova("r2b1a1", &cfg_extra).await;
    let p = m.srv.porta_api;

    // 1) B1: `/versoes` (log + show) em commit assinado com gpg.program malicioso -> 200 e arquivo-marca NÃO criado!
    let r_log = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/versoes?caminho=README.md",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_log.status, 200, "B1 log: {}", r_log.texto());
    assert_eq!(r_log.json()["disponivel"], true);
    assert_eq!(r_log.json()["versoes"][0]["sha"], sha_assinado);
    assert!(
        !arquivo_marca.exists(),
        "B1 BLOQUEADOR: gpg.program executou durante git log!"
    );

    let r_show = pedir(
        p,
        "GET",
        &format!("/api/v1/areas/trabalho/arquivos/versoes?caminho=README.md&sha={sha_assinado}"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_show.status, 200, "B1 show: {}", r_show.texto());
    assert!(
        r_show.json()["diff"]
            .as_str()
            .unwrap()
            .contains("linha inicial readme")
    );
    assert!(
        !arquivo_marca.exists(),
        "B1 BLOQUEADOR: gpg.program/diff.external executou durante git show!"
    );

    // Subcomando proibido no git-leitor-worker falha fechado
    let out_sub = Command::new(servico_exe())
        .args(["git-leitor-worker", trab.to_str().unwrap(), "--", "gc"])
        .output()
        .unwrap();
    assert!(
        !out_sub.status.success(),
        "git-leitor-worker deve recusar subcomando fora da allowlist"
    );

    // 2) A1 (pathspec `*`): arquivo literal `*` devolve só `*`, ZERO vazamento de `.secrets/x`
    let r_star = pedir(
        p,
        "GET",
        &format!("/api/v1/areas/trabalho/arquivos/versoes?caminho=*&sha={sha_assinado}"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_star.status, 200, "A1 *: {}", r_star.texto());
    assert!(
        r_star.json()["diff"]
            .as_str()
            .unwrap()
            .contains("conteudo-estrela-literal"),
        "diff de * deve conter o arquivo literal *"
    );
    assert!(
        !r_star.texto().contains(segredo),
        "A1 VAZAMENTO: caminho=* vazou segredo de .secrets/x!"
    );

    // 3) A1 (SHA de blob e SHA de tree): recusados com 404 e 0 byte vazado
    for (rotulo, sha_ruim) in [("blob", &blob_segredo), ("tree", &tree_sha)] {
        let r_bad = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/versoes?caminho=README.md&sha={sha_ruim}"),
            &[bearer(&m, "ana")],
            None,
        )
        .await;
        assert_eq!(
            r_bad.status,
            404,
            "A1 {rotulo} SHA deve ser recusado com 404: {}",
            r_bad.texto()
        );
        assert!(
            !r_bad.texto().contains(segredo),
            "A1 VAZAMENTO: {rotulo} SHA vazou segredo!"
        );
    }

    // 4) A1 (`--follow` sobre renomeação de `.secrets/x` -> `publico.txt`):
    // log para antes de c2 e show de c2 é recusado com 403 e 0 byte vazado
    let r_follow = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/versoes?caminho=publico.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_follow.status, 200, "{}", r_follow.texto());
    let vers_pub = r_follow.json()["versoes"].as_array().unwrap().clone();
    assert_eq!(
        vers_pub.len(),
        1,
        "A1: --follow não pode retornar commits de .secrets/x: {vers_pub:?}"
    );
    assert_eq!(vers_pub[0]["sha"], sha_limpo);
    assert!(!r_follow.texto().contains(segredo));

    let r_follow_diff = pedir(
        p,
        "GET",
        &format!("/api/v1/areas/trabalho/arquivos/versoes?caminho=publico.txt&sha={sha_rename}"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_follow_diff.status,
        403,
        "A1: show de commit que renomeou .secrets/x deve retornar 403: {}",
        r_follow_diff.texto()
    );
    assert!(!r_follow_diff.texto().contains(segredo));

    // 5) B1 vetores irmãos de escape em `escape`: gitfile, symlink, commondir, alternates e .git/objects symlink
    // (i) `.git` gitfile apontando para `outro/.git`
    std::fs::write(
        area_escape.join(".git"),
        format!("gitdir: {}\n", outro.join(".git").display()),
    )
    .unwrap();
    let r_gitfile = pedir(
        p,
        "GET",
        "/api/v1/areas/escape/arquivos/versoes?caminho=doc.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_gitfile.status,
        403,
        "B1 gitfile deve ser recusado com 403: {}",
        r_gitfile.texto()
    );
    assert!(!r_gitfile.texto().contains("SEGREDO_OUTRA_AREA"));
    std::fs::remove_file(area_escape.join(".git")).unwrap();

    // (ii) `.git` symlink apontando para `outro/.git`
    symlink(outro.join(".git"), area_escape.join(".git")).unwrap();
    let r_gitsym = pedir(
        p,
        "GET",
        "/api/v1/areas/escape/arquivos/versoes?caminho=doc.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_gitsym.status,
        403,
        "B1 .git symlink deve ser recusado com 403: {}",
        r_gitsym.texto()
    );
    std::fs::remove_file(area_escape.join(".git")).unwrap();

    // (iii) `.git/commondir`
    rodar_git_fixture(&area_escape, &["init", "-q"]);
    std::fs::write(
        area_escape.join(".git/commondir"),
        format!("{}\n", outro.join(".git").display()),
    )
    .unwrap();
    let r_commondir = pedir(
        p,
        "GET",
        "/api/v1/areas/escape/arquivos/versoes?caminho=doc.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_commondir.status,
        403,
        "B1 .git/commondir deve ser recusado com 403: {}",
        r_commondir.texto()
    );
    std::fs::remove_file(area_escape.join(".git/commondir")).unwrap();

    // (iv) `.git/objects/info/alternates`
    std::fs::create_dir_all(area_escape.join(".git/objects/info")).unwrap();
    std::fs::write(
        area_escape.join(".git/objects/info/alternates"),
        format!("{}\n", outro.join(".git/objects").display()),
    )
    .unwrap();
    let r_alt = pedir(
        p,
        "GET",
        "/api/v1/areas/escape/arquivos/versoes?caminho=doc.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_alt.status,
        403,
        "B1 .git/objects/info/alternates deve ser recusado com 403: {}",
        r_alt.texto()
    );
    std::fs::remove_file(area_escape.join(".git/objects/info/alternates")).unwrap();

    // (v) `.git/objects` symlink
    std::fs::remove_dir_all(area_escape.join(".git/objects")).unwrap();
    symlink(outro.join(".git/objects"), area_escape.join(".git/objects")).unwrap();
    let r_objsym = pedir(
        p,
        "GET",
        "/api/v1/areas/escape/arquivos/versoes?caminho=doc.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_objsym.status,
        403,
        "B1 .git/objects symlink deve ser recusado com 403: {}",
        r_objsym.texto()
    );

    // 6) R2-M1: partialClone + promisor + `remote.origin.url = ext::<script>` com blob ausente:
    // GET /versoes (log e show) devolve resposta limpa e NUNCA executa o script (`GIT_ALLOW_PROTOCOL=none`, `GIT_NO_LAZY_FETCH=1`, `protocol.ext.allow=never`).
    let r_part_log = pedir(
        p,
        "GET",
        "/api/v1/areas/partial/arquivos/versoes?caminho=publico.txt",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_part_log.status,
        200,
        "R2-M1 log deve responder limpo (200): {}",
        r_part_log.texto()
    );
    assert!(
        !marca_partial.exists(),
        "R2-M1: lazy fetch ext:: executou durante git log!"
    );

    let r_part_show = pedir(
        p,
        "GET",
        &format!("/api/v1/areas/partial/arquivos/versoes?caminho=publico.txt&sha={sha_partial}"),
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(
        r_part_show.status,
        200,
        "R2-M1 show deve responder limpo (200): {}",
        r_part_show.texto()
    );
    assert!(
        !marca_partial.exists(),
        "R2-M1: lazy fetch ext:: executou durante git show com blob removido!"
    );

    let _ = std::fs::remove_dir_all(&pasta_marca);
    let _ = std::fs::remove_dir_all(&outro);
    let _ = std::fs::remove_dir_all(&raiz_areas);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a2_m1_l1_l3_renomear_subarvore_freios_e_permissoes() {
    let raiz_areas = pasta_fora("r2-a2m1-areas");
    let trab = raiz_areas.join("trabalho");
    std::fs::create_dir_all(trab.join(".config/gcloud")).unwrap();
    std::fs::create_dir_all(trab.join("vazia")).unwrap();
    std::fs::create_dir_all(trab.join("ok_hooks/hooks")).unwrap();
    std::fs::create_dir_all(trab.join("sub_ok")).unwrap();

    std::fs::write(trab.join(".config/gcloud/x"), "SEG_GCLOUD\n").unwrap();
    std::fs::write(trab.join("ok_hooks/hooks/ok.sh"), "#!/bin/sh\necho ok\n").unwrap();

    // L3: script executável 0750
    let script_path = trab.join("exec.sh");
    std::fs::write(&script_path, "#!/bin/sh\necho v1\n").unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o750)).unwrap();

    // M1: 250 subdiretórios para verificar que `buscar` mantém FDs estáveis (1 fd de pasta por vez)
    for i in 0..250usize {
        let d = trab.join(format!("m1_arvore/d{i:03}"));
        std::fs::create_dir_all(&d).unwrap();
        if i == 249 {
            std::fs::write(d.join("alvo_m1_unico.txt"), "achado\n").unwrap();
        }
    }

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n",
        raiz_areas.display(),
        trab.display()
    );
    let m = Mesa::nova("r2a2m1", &cfg_extra).await;
    let p = m.srv.porta_api;

    // 1) A2 (a): não-admin `ana` cria `x/hooks/evil.sh` e `x/settings.json` e tenta renomear `x -> .claude` -> 403
    for (cam, tipo, cont) in [
        ("x", "pasta", None),
        ("x/hooks", "pasta", None),
        ("x/hooks/evil.sh", "arquivo", Some("#!/bin/sh\nid\n")),
        ("x/settings.json", "arquivo", Some("{}")),
    ] {
        let r = pedir(
            p,
            "POST",
            "/api/v1/areas/trabalho/arquivos/criar",
            &[bearer(&m, "ana"), origem(PERMITIDA)],
            Some(&json!({"caminho": cam, "tipo": tipo, "conteudo": cont}).to_string()),
        )
        .await;
        assert_eq!(r.status, 201, "criar {cam}: {}", r.texto());
    }
    let r_a2_a = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"origem": "x", "destino": ".claude", "confirmacao_execucao": true}).to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_a2_a.status,
        403,
        "A2(a): não-admin renomeando x -> .claude deve receber 403: {}",
        r_a2_a.texto()
    );
    assert!(trab.join("x/hooks/evil.sh").is_file());
    assert!(!trab.join(".claude").exists());

    // 2) A2 (b): não-admin `ana` cria `y/workflows/ci.yml` e tenta renomear `y -> .github` -> 403
    for (cam, tipo, cont) in [
        ("y", "pasta", None),
        ("y/workflows", "pasta", None),
        ("y/workflows/ci.yml", "arquivo", Some("name: ci\n")),
    ] {
        let r = pedir(
            p,
            "POST",
            "/api/v1/areas/trabalho/arquivos/criar",
            &[bearer(&m, "ana"), origem(PERMITIDA)],
            Some(&json!({"caminho": cam, "tipo": tipo, "conteudo": cont}).to_string()),
        )
        .await;
        assert_eq!(r.status, 201, "criar {cam}: {}", r.texto());
    }
    let r_a2_b = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"origem": "y", "destino": ".github", "confirmacao_execucao": true}).to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_a2_b.status,
        403,
        "A2(b): não-admin renomeando y -> .github deve receber 403: {}",
        r_a2_b.texto()
    );
    assert!(trab.join("y/workflows/ci.yml").is_file());
    assert!(!trab.join(".github").exists());

    // 3) A2 (c): `.config` (com `gcloud/x`) -> `cfg` recusado com 403 MESMO para admin com confirmação!
    let r_a2_c = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(
            &json!({"origem": ".config", "destino": "cfg", "confirmacao_execucao": true})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_a2_c.status,
        403,
        "A2(c): renomear .config (com gcloud/x) -> cfg deve retornar 403: {}",
        r_a2_c.texto()
    );
    assert_eq!(r_a2_c.json()["erro"]["codigo"], "arquivo.trancado");
    assert!(trab.join(".config/gcloud/x").is_file());
    assert!(!trab.join("cfg").exists());

    // 4) A2 (d): `.claude` (com `settings.local.json`) -> `x_cl` recusado com 403 MESMO para admin com confirmação!
    std::fs::create_dir_all(trab.join(".claude")).unwrap();
    std::fs::write(
        trab.join(".claude/settings.local.json"),
        "{\"tok\":\"SEG\"}\n",
    )
    .unwrap();
    let r_a2_d = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(
            &json!({"origem": ".claude", "destino": "x_cl", "confirmacao_execucao": true})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_a2_d.status,
        403,
        "A2(d): renomear .claude (com settings.local.json) -> x_cl deve retornar 403: {}",
        r_a2_d.texto()
    );
    assert_eq!(r_a2_d.json()["erro"]["codigo"], "arquivo.trancado");
    assert!(trab.join(".claude/settings.local.json").is_file());
    assert!(!trab.join("x_cl").exists());

    // 5) A2: ancestrais contextuais (.codex, .husky, .githooks, .config) recusados para não-admin
    for dest in [".codex", ".husky", ".githooks", "sub_ok/.config"] {
        let r = pedir(
            p,
            "POST",
            "/api/v1/areas/trabalho/arquivos/renomear",
            &[bearer(&m, "ana"), origem(PERMITIDA)],
            Some(
                &json!({"origem": "vazia", "destino": dest, "confirmacao_execucao": true})
                    .to_string(),
            ),
        )
        .await;
        assert_eq!(r.status, 403, "A2 ancestral {dest}: {}", r.texto());
    }
    // Admin humano com confirmacao_execucao: true consegue renomear pasta sem trancados para sub_ok/.claude
    let r_adm_ren = pedir(
        p,
        "POST",
        "/api/v1/areas/trabalho/arquivos/renomear",
        &[bearer(&m, "adm"), origem(PERMITIDA)],
        Some(&json!({"origem": "ok_hooks", "destino": "sub_ok/.claude", "confirmacao_execucao": true}).to_string()),
    )
    .await;
    assert_eq!(r_adm_ren.status, 200, "{}", r_adm_ren.texto());

    // 6) L3: PUT /conteudo preserva `+x` (0750 -> 0770) e limpa setuid/setgid (04750 -> 0770)
    let r_txt1 = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=exec.sh",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_txt1.status, 200);
    let etag1 = r_txt1.json()["etag"].as_str().unwrap().to_owned();
    let r_put1 = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"caminho": "exec.sh", "conteudo": "#!/bin/sh\necho v2\n", "etag_base": etag1})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_put1.status, 200, "L3 put1: {}", r_put1.texto());
    let modo1 = std::fs::metadata(&script_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        modo1, 0o770,
        "L3: PUT deve preservar +x como 0770, obtido {modo1:o}"
    );

    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o4750)).unwrap();
    let r_txt2 = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/texto?caminho=exec.sh",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    let etag2 = r_txt2.json()["etag"].as_str().unwrap().to_owned();
    let r_put2 = pedir(
        p,
        "PUT",
        "/api/v1/areas/trabalho/arquivos/conteudo",
        &[bearer(&m, "ana"), origem(PERMITIDA)],
        Some(
            &json!({"caminho": "exec.sh", "conteudo": "#!/bin/sh\necho v3\n", "etag_base": etag2})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_put2.status, 200, "L3 put2: {}", r_put2.texto());
    let modo2 = std::fs::metadata(&script_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        modo2, 0o770,
        "L3: PUT deve limpar setuid e preservar +x como 0770, obtido {modo2:o}"
    );

    // 7) L1: conta humana ausente em `auth_contas` fecha por padrão com 403 + auditoria `conta_sem_escopo_arquivos`
    let r_l1 = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/arvore",
        &[bearer(&m, "bia")],
        None,
    )
    .await;
    assert_eq!(
        r_l1.status, 403,
        "L1: conta fora de auth_contas deve ser 403"
    );
    let pool_ev = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        m.srv.dados.join("bancos/eventos.db").display()
    ))
    .await
    .unwrap();
    let aud_l1: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE detalhe LIKE '%conta_sem_escopo_arquivos%'",
    )
    .fetch_one(&pool_ev)
    .await
    .unwrap();
    assert!(aud_l1 > 0, "L1: recusa fail-closed deve ser auditada");

    // 8) M1: `buscar` em árvore larga (250 pastas) não acumula FDs e aplica taxa (429 + Retry-After)
    let pid = m.srv.filho.as_ref().unwrap().id().unwrap();
    let fds_antes = contar_fds(pid);
    let r_busca = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/buscar?q=alvo_m1_unico",
        &[bearer(&m, "ana")],
        None,
    )
    .await;
    assert_eq!(r_busca.status, 200, "M1 buscar: {}", r_busca.texto());
    assert!(r_busca.texto().contains("alvo_m1_unico.txt"));
    let fds_depois = contar_fds(pid);
    assert!(
        fds_depois <= fds_antes + 20,
        "M1: buscar não deve vazar nem empilhar FDs (antes={fds_antes}, depois={fds_depois})"
    );

    // Limite de taxa em /buscar (60/min -> 61º devolve 429 + Retry-After)
    let mut viu_429_buscar = false;
    for _ in 0..65 {
        let r = pedir(
            p,
            "GET",
            "/api/v1/areas/trabalho/arquivos/buscar?q=nada_nao_existe",
            &[bearer(&m, "ana")],
            None,
        )
        .await;
        if r.status == 429 {
            assert!(
                r.h("retry-after").is_some(),
                "M1 buscar 429 sem Retry-After"
            );
            viu_429_buscar = true;
            break;
        }
    }
    assert!(
        viu_429_buscar,
        "M1: /buscar deve aplicar limite de taxa 429"
    );

    // Limite de taxa em /versoes (60/min -> 61º devolve 429 + Retry-After)
    let mut viu_429_versoes = false;
    for _ in 0..65 {
        let r = pedir(
            p,
            "GET",
            "/api/v1/areas/trabalho/arquivos/versoes?caminho=exec.sh",
            &[bearer(&m, "adm")],
            None,
        )
        .await;
        if r.status == 429 {
            assert!(
                r.h("retry-after").is_some(),
                "M1 versoes 429 sem Retry-After"
            );
            viu_429_versoes = true;
            break;
        }
    }
    assert!(
        viu_429_versoes,
        "M1: /versoes deve aplicar limite de taxa 429"
    );

    let _ = std::fs::remove_dir_all(&raiz_areas);
}

// ------------------------------------------------------------ miniatura de imagem

/// Fluxo zlib de `n` bytes zero montado bit a bit, sem compressor: um único bloco deflate com
/// Huffman dinâmico em que o literal `0` vale 2 bits e a cópia de 258 bytes à distância 1 vale
/// 2 bits (comprimento 1 + distância 1). Razão fixa de ~1032:1, igual em qualquer máquina (o
/// `Compression::fast()` do flate2 muda de razão conforme o backend do ambiente).
fn zlib_de_zeros(n: u64) -> Vec<u8> {
    struct Bits {
        saida: Vec<u8>,
        acc: u64,
        qtd: u32,
    }
    impl Bits {
        /// Campo de `qtd` bits, menos significativo primeiro (cabeçalhos e bits extras).
        fn campo(&mut self, valor: u64, qtd: u32) {
            self.acc |= valor << self.qtd;
            self.qtd += qtd;
            while self.qtd >= 8 {
                self.saida.push(self.acc as u8);
                self.acc >>= 8;
                self.qtd -= 8;
            }
        }
        /// Código de Huffman: vai do bit mais significativo para o menos.
        fn codigo(&mut self, codigo: u64, qtd: u32) {
            for i in (0..qtd).rev() {
                self.campo((codigo >> i) & 1, 1);
            }
        }
    }
    let mut b = Bits {
        saida: vec![0x78, 0x01],
        acc: 0,
        qtd: 0,
    };
    b.campo(1, 1); // BFINAL
    b.campo(2, 2); // BTYPE = Huffman dinâmico
    b.campo(286 - 257, 5); // HLIT: literais/comprimentos 0..=285
    b.campo(2 - 1, 5); // HDIST: distâncias 0 e 1 (árvore completa)
    // Alfabeto dos comprimentos de código, na ordem do RFC 1951; só 18, 2 e 1 aparecem.
    let ordem = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
    b.campo(ordem.len() as u64 - 4, 4); // HCLEN
    for s in ordem {
        let bits = match s {
            18 => 1,
            1 | 2 => 2,
            _ => 0,
        };
        b.campo(bits, 3);
    }
    // Códigos canônicos desse alfabeto: 18 → `0`, 1 → `10`, 2 → `11`.
    let cl_um = |b: &mut Bits| b.codigo(0b10, 2);
    let cl_dois = |b: &mut Bits| b.codigo(0b11, 2);
    let zeros = |b: &mut Bits, qtd: u64| {
        b.codigo(0, 1);
        b.campo(qtd - 11, 7);
    };
    cl_dois(&mut b); // literal 0: 2 bits
    zeros(&mut b, 138); // literais 1..=255 ausentes
    zeros(&mut b, 117);
    cl_dois(&mut b); // 256 (fim de bloco): 2 bits
    zeros(&mut b, 28); // comprimentos 257..=284 ausentes
    cl_um(&mut b); // 285 (cópia de 258): 1 bit
    cl_um(&mut b); // distância 0 (= 1 byte atrás): 1 bit
    cl_um(&mut b); // distância 1: 1 bit (só completa a árvore)
    // Códigos canônicos: 285 → `0`, literal 0 → `10`, fim → `11`; distância 0 → `0`.
    let mut resta = n;
    if resta > 0 {
        b.codigo(0b10, 2);
        resta -= 1;
    }
    while resta >= 258 {
        b.codigo(0, 1);
        b.codigo(0, 1);
        resta -= 258;
    }
    for _ in 0..resta {
        b.codigo(0b10, 2);
    }
    b.codigo(0b11, 2);
    if b.qtd > 0 {
        b.saida.push(b.acc as u8);
    }
    // Adler-32 de `n` zeros: a = 1, b = n (mod 65521).
    let adler = (((n % 65_521) as u32) << 16) | 1;
    b.saida.extend_from_slice(&adler.to_be_bytes());
    b.saida
}

/// PNG montado à mão: cabeçalho `IHDR` com as dimensões pedidas (tons de cinza, 8 bits) e um
/// `IDAT` com `linhas` linhas de zeros comprimidas por [`zlib_de_zeros`] (tamanho fixo, sem
/// depender do compressor do ambiente). Com poucas linhas vira "cabeçalho enorme,
/// arquivo minúsculo"; com todas, uma bomba de descompressão de verdade.
fn construir_png_cinza(larg: u32, alt: u32, linhas: u32) -> Vec<u8> {
    fn bloco(saida: &mut Vec<u8>, tipo: &[u8; 4], dados: &[u8]) {
        saida.extend_from_slice(&(dados.len() as u32).to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(tipo);
        crc.update(dados);
        saida.extend_from_slice(tipo);
        saida.extend_from_slice(dados);
        saida.extend_from_slice(&crc.sum().to_be_bytes());
    }
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&larg.to_be_bytes());
    ihdr.extend_from_slice(&alt.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    bloco(&mut png, b"IHDR", &ihdr);
    // Cada linha é o byte de filtro (0) seguido de `larg` zeros: o IDAT inteiro é só zeros.
    let zeros = (u64::from(larg) + 1) * u64::from(linhas);
    bloco(&mut png, b"IDAT", &zlib_de_zeros(zeros));
    bloco(&mut png, b"IEND", &[]);
    png
}

/// JPEG de `larg`×`alt` com um bloco EXIF na frente: orientação 6 (girar 90°) e um texto que
/// faz as vezes de coordenada de GPS, para provar que nada do EXIF chega à miniatura.
fn construir_jpeg_com_exif(larg: u32, alt: u32) -> Vec<u8> {
    let img = image::RgbImage::from_fn(larg, alt, |x, y| {
        image::Rgb([(x % 256) as u8, (y % 256) as u8, 120])
    });
    let mut jpeg = Vec::new();
    image::DynamicImage::ImageRgb8(img)
        .write_to(
            &mut std::io::Cursor::new(&mut jpeg),
            image::ImageFormat::Jpeg,
        )
        .unwrap();
    assert_eq!(&jpeg[..2], b"\xFF\xD8");
    let mut exif = b"Exif\0\0MM\0\x2A\0\0\0\x08".to_vec();
    // IFD com 1 entrada: Orientation (0x0112), SHORT, 1 valor = 6; sem próximo IFD.
    exif.extend_from_slice(&[0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0]);
    exif.extend_from_slice(b"SEGREDO-GPS-23.5505S-46.6333W");
    let mut saida = b"\xFF\xD8\xFF\xE1".to_vec();
    saida.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
    saida.extend_from_slice(&exif);
    saida.extend_from_slice(&jpeg[2..]);
    saida
}

fn contem(palheiro: &[u8], agulha: &[u8]) -> bool {
    palheiro.windows(agulha.len()).any(|w| w == agulha)
}

/// Visualizador de mídia: miniatura em subprocesso confinado, com teto de pixels e de bytes,
/// formato por lista fechada, sem EXIF na saída, cache fora da área e separado por dono.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vis_miniatura_confinada_bomba_truncada_exif_formatos_e_cache() {
    // 1) O subprocesso `img-mini-worker` fica tão preso quanto o do PDF, e sem ler fontes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta_local = listener.local_addr().unwrap().port();
    let out_ll = Command::new(servico_exe())
        .args([
            "img-mini-worker",
            "provar-confinamento",
            &porta_local.to_string(),
        ])
        .output()
        .expect("executar img-mini-worker provar-confinamento");
    assert!(
        out_ll.status.success(),
        "provar-confinamento falhou: {}",
        String::from_utf8_lossy(&out_ll.stderr)
    );
    let j_ll: Value = serde_json::from_slice(&out_ll.stdout).expect("json landlock");
    assert_eq!(j_ll["landlock_ativo"], true, "{j_ll}");
    for chave in [
        "leu_hostname",
        "leu_fontes",
        "escreveu_tmp",
        "conectou_tcp",
        "abriu_listener",
    ] {
        assert_eq!(j_ll[chave], false, "{chave} deve ser barrado: {j_ll}");
    }
    drop(listener);
    // Lado fora da lista: o subprocesso recusa sem ler a entrada.
    let fora = Command::new(servico_exe())
        .args(["img-mini-worker", "512"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!fora.status.success());

    // 2) Arquivos da área.
    let raiz_areas = pasta_fora("vis-mini-areas");
    let trab = raiz_areas.join("trabalho");
    let fin = raiz_areas.join("financeiro");
    std::fs::create_dir_all(&trab).unwrap();
    std::fs::create_dir_all(&fin).unwrap();
    let gravar_img = |nome: &str, img: image::DynamicImage, fmt: image::ImageFormat| {
        let mut b = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut b), fmt)
            .unwrap();
        std::fs::write(trab.join(nome), &b).unwrap();
        b
    };
    let foto = construir_jpeg_com_exif(400, 200);
    assert!(contem(&foto, b"SEGREDO-GPS"));
    std::fs::write(trab.join("foto.jpg"), &foto).unwrap();
    gravar_img(
        "alfa.png",
        image::DynamicImage::ImageRgba8(image::RgbaImage::from_fn(300, 150, |x, _| {
            image::Rgba([200, 30, 30, (x % 256) as u8])
        })),
        image::ImageFormat::Png,
    );
    gravar_img(
        "pequena.png",
        image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(10, 6, image::Rgb([1, 2, 3]))),
        image::ImageFormat::Png,
    );
    gravar_img(
        "foto.webp",
        image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(500, 500, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, 0])
        })),
        image::ImageFormat::WebP,
    );
    let inteira = gravar_img(
        "inteira.png",
        image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(600, 600, |x, y| {
            image::Rgb([
                (x * 7 % 256) as u8,
                (y * 3 % 256) as u8,
                ((x + y) % 256) as u8,
            ])
        })),
        image::ImageFormat::Png,
    );
    // Truncada: a mesma imagem cortada no meio dos dados.
    std::fs::write(trab.join("truncada.png"), &inteira[..inteira.len() / 2]).unwrap();
    // Bomba de descompressão: 12000×12000 (144 milhões de pixels, ~137 MiB descomprimidos) em
    // ~137 KiB de arquivo, com o fluxo deflate montado à mão (mesmo tamanho em qualquer máquina).
    let bomba = construir_png_cinza(12_000, 12_000, 12_000);
    assert!(bomba.len() < 1024 * 1024, "bomba com {} bytes", bomba.len());
    std::fs::write(trab.join("bomba.png"), &bomba).unwrap();
    // Cabeçalho que promete 60000×60000 com quase nada dentro.
    std::fs::write(
        trab.join("gigante.png"),
        construir_png_cinza(60_000, 60_000, 1),
    )
    .unwrap();
    // Extensão de imagem com outro conteúdo, SVG, GIF, e JPEG acima de 20 MiB.
    std::fs::write(trab.join("falsa.png"), b"<html><script>alert(1)</script>").unwrap();
    std::fs::write(
        trab.join("desenho.svg"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
    )
    .unwrap();
    std::fs::write(trab.join("anim.gif"), b"GIF89a\x01\0\x01\0\0\0\0;").unwrap();
    let mut pesada = b"\xFF\xD8\xFF\xE0".to_vec();
    pesada.resize(20 * 1024 * 1024 + 1, 0);
    std::fs::write(trab.join("pesada.jpg"), &pesada).unwrap();
    std::fs::write(fin.join("foto.jpg"), &foto).unwrap();

    let cfg_extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\nraiz_areas = \"{}\"\narea_padrao = \"trabalho\"\n\n\
         [[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = \"{}\"\ncor = \"azul\"\nmembros = [\"adm\", \"ana\"]\n\n\
         [[area]]\nid = \"financeiro\"\nnome = \"Financeiro\"\ncaminho = \"{}\"\ncor = \"verde\"\nmembros = [\"adm\"]\n",
        raiz_areas.display(),
        trab.display(),
        fin.display()
    );
    let m = Mesa::nova("vismini", &cfg_extra).await;
    let p = m.srv.porta_api;
    let mini = |quem: &'static str, area: &'static str, qs: &'static str| {
        let cab = bearer(&m, quem);
        async move {
            let url = format!("/api/v1/areas/{area}/arquivos/miniatura?{qs}");
            let mut r = pedir(p, "GET", &url, std::slice::from_ref(&cab), None).await;
            // Um desenho por pessoa: 429 de fila repete.
            for _ in 0..40 {
                if r.status != 429 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                r = pedir(p, "GET", &url, std::slice::from_ref(&cab), None).await;
            }
            r
        }
    };

    // 3) JPEG com EXIF: sai JPEG novo, girado pela orientação, sem nenhum byte do EXIF.
    let r = mini("ana", "trabalho", "caminho=foto.jpg&lado=256").await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.h("content-type"), Some("image/jpeg"));
    assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
    // S-7: API sem cache nenhum (o desenho pedia `private, no-cache`; vale a regra do núcleo).
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert!(
        r.h("content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    assert!(
        r.h("content-security-policy")
            .unwrap()
            .starts_with("sandbox")
    );
    assert!(!contem(&r.corpo, b"SEGREDO-GPS"), "GPS vazou na miniatura");
    assert!(!contem(&r.corpo, b"Exif"), "EXIF vazou na miniatura");
    let saida = image::load_from_memory(&r.corpo).expect("miniatura decodifica");
    // 400×200 com orientação 6 vira 200×400; reduzida para caber em 256: 128×256.
    assert_eq!((saida.width(), saida.height()), (128, 256));
    let etag_256 = r.h("etag").unwrap().to_owned();
    assert!(etag_256.starts_with("\"mini-256-"));
    // Lado 1024: a imagem (200×400 depois de girar) é menor e não é ampliada.
    let r = mini("ana", "trabalho", "caminho=foto.jpg&lado=1024").await;
    assert_eq!(r.status, 200);
    let saida = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((saida.width(), saida.height()), (200, 400));
    assert!(!contem(&r.corpo, b"SEGREDO-GPS"));
    assert_ne!(r.h("etag"), Some(etag_256.as_str()));
    // If-None-Match com a ETag da miniatura: 304 sem corpo.
    let r = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/miniatura?caminho=foto.jpg&lado=256",
        &[bearer(&m, "ana"), ("If-None-Match", etag_256.clone())],
        None,
    )
    .await;
    assert_eq!(r.status, 304);
    assert!(r.corpo.is_empty());

    // 4) Transparência sai PNG; pequena não é ampliada; WebP entra e sai JPEG.
    let r = mini("ana", "trabalho", "caminho=alfa.png").await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.h("content-type"), Some("image/png"));
    let saida = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((saida.width(), saida.height()), (256, 128));
    let r = mini("ana", "trabalho", "caminho=pequena.png&lado=1024").await;
    assert_eq!(r.status, 200);
    let saida = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((saida.width(), saida.height()), (10, 6));
    let r = mini("ana", "trabalho", "caminho=foto.webp&lado=256").await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.h("content-type"), Some("image/jpeg"));
    let saida = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((saida.width(), saida.height()), (256, 256));

    // 5) Bomba de descompressão, cabeçalho gigante e arquivo truncado: 422 rápido, sem derrubar
    // o servidor e sem deixar nada no cache.
    for (nome, teto_s) in [("bomba.png", 6), ("gigante.png", 6), ("truncada.png", 10)] {
        let t0 = Instant::now();
        let r = pedir(
            p,
            "GET",
            &format!("/api/v1/areas/trabalho/arquivos/miniatura?caminho={nome}"),
            &[bearer(&m, "ana")],
            None,
        )
        .await;
        assert_eq!(r.status, 422, "{nome}: {}", r.texto());
        assert_eq!(
            r.json()["erro"]["codigo"],
            "imagem.erro_miniatura",
            "{nome}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(teto_s),
            "{nome} levou {:?}",
            t0.elapsed()
        );
    }
    // O servidor segue de pé e desenhando.
    let r = mini("ana", "trabalho", "caminho=inteira.png&lado=256").await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // 6) Formato fora da lista fechada (pela assinatura, não pela extensão) e teto de bytes.
    for nome in ["falsa.png", "desenho.svg", "anim.gif"] {
        let r = mini(
            "ana",
            "trabalho",
            match nome {
                "falsa.png" => "caminho=falsa.png",
                "desenho.svg" => "caminho=desenho.svg",
                _ => "caminho=anim.gif",
            },
        )
        .await;
        assert_eq!(r.status, 415, "{nome}: {}", r.texto());
        assert_eq!(r.json()["erro"]["codigo"], "imagem.sem_miniatura", "{nome}");
    }
    let r = mini("ana", "trabalho", "caminho=pesada.jpg").await;
    assert_eq!(r.status, 413);
    assert_eq!(r.json()["erro"]["codigo"], "imagem.grande_demais");
    for ruim in [
        "caminho=foto.jpg&lado=512",
        "caminho=foto.jpg&lado=0",
        "caminho=foto.jpg&lado=abc",
    ] {
        assert_eq!(mini("ana", "trabalho", ruim).await.status, 400, "{ruim}");
    }

    // 7) Autorização antes de tudo: não-membro, outra área, travessia e sem credencial não
    // chegam ao cache nem ao subprocesso, mesmo com a miniatura já guardada e com If-None-Match.
    let r = mini("bia", "trabalho", "caminho=foto.jpg&lado=256").await;
    assert_eq!(r.status, 403, "não-membro");
    let r = mini("ana", "financeiro", "caminho=foto.jpg&lado=256").await;
    assert!(
        r.status == 403 || r.status == 404,
        "outra área: {}",
        r.status
    );
    assert!(r.h("etag").is_none());
    let r = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/miniatura?caminho=foto.jpg&lado=256",
        &[bearer(&m, "bia"), ("If-None-Match", etag_256.clone())],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "If-None-Match não fura a autorização");
    for trav in [
        "caminho=../financeiro/foto.jpg",
        "caminho=%2e%2e/financeiro/foto.jpg",
        "caminho=/etc/passwd",
    ] {
        let r = mini("ana", "trabalho", trav).await;
        assert!(r.status == 400 || r.status == 403, "{trav}: {}", r.status);
    }
    symlink(fin.join("foto.jpg"), trab.join("atalho.jpg")).unwrap();
    let r = mini("ana", "trabalho", "caminho=atalho.jpg").await;
    assert!(
        r.status == 400 || r.status == 403 || r.status == 404,
        "link simbólico para outra área: {}",
        r.status
    );
    let r = pedir(
        p,
        "GET",
        "/api/v1/areas/trabalho/arquivos/miniatura?caminho=foto.jpg",
        &[],
        None,
    )
    .await;
    assert!(
        r.status == 401 || r.status == 403,
        "sem credencial: {}",
        r.status
    );
    // Quem é da outra área recebe a miniatura dela, com entrada própria no cache.
    let r = mini("adm", "financeiro", "caminho=foto.jpg&lado=256").await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // 8) Cache: fora das áreas, modo 0700, só miniaturas prontas (nenhum 422 guardado).
    let cache_dir = m.srv.dados.join("cache-mini");
    assert!(cache_dir.is_dir(), "cache-mini deve existir em pasta_dados");
    assert!(!cache_dir.starts_with(&raiz_areas));
    let modo = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(modo, 0o700);
    let entradas: Vec<_> = std::fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // foto 256 e 1024, alfa, pequena, webp, inteira (área trabalho) + foto 256 (financeiro).
    assert_eq!(entradas.len(), 7, "{entradas:?}");
    assert!(
        entradas
            .iter()
            .all(|n| n.starts_with("mi-") && n.ends_with(".bin"))
    );
    for n in &entradas {
        let b = std::fs::read(cache_dir.join(n)).unwrap();
        assert!(!contem(&b, b"SEGREDO-GPS"), "GPS no cache: {n}");
    }
    // Original que muda: ETag nova, miniatura nova (nunca a guardada).
    std::fs::write(trab.join("foto.jpg"), construir_jpeg_com_exif(200, 400)).unwrap();
    let r = mini("ana", "trabalho", "caminho=foto.jpg&lado=256").await;
    assert_eq!(r.status, 200);
    assert_ne!(r.h("etag"), Some(etag_256.as_str()));
    let saida = image::load_from_memory(&r.corpo).unwrap();
    assert_eq!((saida.width(), saida.height()), (256, 128));

    let _ = std::fs::remove_dir_all(&raiz_areas);
}
