#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nucleo_mcp::mcp::ContextoChamadaMcp;
use serde_json::{Value, json};
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const EMAIL: &str = "ana@exemplo.com";
const TOKEN_ANA: &str = "tok-humano-ana-0123456789abcdef";
const TOKEN_BIA: &str = "tok-humano-bia-0123456789abcdef";
const TOKEN_SERVICO: &str = "tok-servico-ponte-0123456789abcdef";
const TOKEN_NO_1: &str = "tok-no-principal1-0123456789abcdef";
const TOKEN_NO_2: &str = "tok-no-outro-0123456789abcdef01";

struct Resp {
    status: u16,
    cab: HashMap<String, String>,
    corpo: Vec<u8>,
}

impl Resp {
    fn h(&self, k: &str) -> Option<&str> {
        self.cab.get(&k.to_ascii_lowercase()).map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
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

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", porta))
        .await
        .expect("conectar servidor teste");
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = corpo {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    if let Some(b) = corpo {
        s.write_all(b).await.unwrap();
    }
    s.flush().await.unwrap();

    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("fim cabecalhos");
    let head = String::from_utf8_lossy(&raw[..sep]);
    let mut linhas = head.split("\r\n");
    let status_line = linhas.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut cab_map = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cab_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_raw = &raw[sep + 4..];
    let corpo_final = if cab_map
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        desfazer_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    Resp {
        status,
        cab: cab_map,
        corpo: corpo_final,
    }
}

fn sha256_bytes(dados: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(dados);
    let dig = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in dig.as_slice() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct Ambiente {
    _dir: tempfile::TempDir,
    nucleo: Arc<NucleoDominio>,
    ctx: ContextoChamadaMcp,
    porta: u16,
    no1_id: i64,
    no2_id: i64,
}

async fn subir() -> Ambiente {
    let dir = tempfile::tempdir().expect("tempdir");
    let pasta_n2 = dir.path().join("n2");
    let pasta_srv = dir.path().join("srv");
    fs::create_dir_all(&pasta_n2).unwrap();
    fs::create_dir_all(&pasta_srv).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pasta_srv, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let pasta_area = dir.path().join("area-trabalho");
    fs::create_dir_all(&pasta_area).unwrap();
    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2);
    cfg_n2.areas = vec![nucleo_regras::regras::AreaDefinicao {
        id: "trabalho".to_owned(),
        nome: "Trabalho".to_owned(),
        caminho: pasta_area.to_string_lossy().into_owned(),
        membros: Vec::new(),
    }];
    let nucleo = NucleoDominio::abrir(cfg_n2).await.expect("abrir dominio");

    let cfg_srv = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_ANA)),
                pessoa: EMAIL.to_owned(),
                nome: "Ana".to_owned(),
                papel: Papel::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_BIA)),
                pessoa: "bia@exemplo.com".to_owned(),
                nome: "Bia".to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_SERVICO)),
                pessoa: EMAIL.to_owned(),
                nome: "Ponte".to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Servico,
                escopos: Vec::new(),
            },
        ],
        origens_permitidas: vec!["https://tela.exemplo".to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: None,
        raizes_proibidas_extras: Vec::new(),
        area_padrao: None,
        area: Vec::new(),
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    let srv = Srv::novo(cfg_srv).expect("criar Srv");
    let app = montar_app(srv, Some(Arc::clone(&nucleo)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = listener.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener).expect("ouvinte claro");
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    let agora = servico::nucleo::agora_ms();
    nucleo
        .areas_srv
        .registrar_identidade(EMAIL, EMAIL, Some("ana"), agora)
        .await
        .unwrap();

    let conversa_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv Desktop', 'trabalho', 'aberta', 'trabalhando', ?2, ?2) RETURNING id",
    )
    .bind(EMAIL)
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .unwrap();

    let caps = json!({
        "modelos": ["claude"],
        "clis": ["ffmpeg"],
        "chrome": false,
        "docker": true,
        "ponte": { "ativa": true, "maxPesadas": 1, "maxLeves": 4 }
    })
    .to_string();

    let no1_id: i64 = sqlx::query_scalar(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, versao, so, arquitetura, capacidades, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'principal1', 'Principal 1', ?2, 'ativo', '0.3.80', 'linux', 'x64', ?3, ?4, ?4, ?4) RETURNING id",
    )
    .bind(EMAIL)
    .bind(sha256_hex(TOKEN_NO_1))
    .bind(&caps)
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .unwrap();

    let no2_id: i64 = sqlx::query_scalar(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, versao, so, arquitetura, capacidades, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'outro-pc', 'Outro PC', ?2, 'ativo', '0.3.80', 'linux', 'x64', ?3, ?4, ?4, ?4) RETURNING id",
    )
    .bind(EMAIL)
    .bind(sha256_hex(TOKEN_NO_2))
    .bind(&caps)
    .bind(agora)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .unwrap();

    Ambiente {
        _dir: dir,
        nucleo,
        ctx: ContextoChamadaMcp {
            email: EMAIL.to_owned(),
            nome: "Ana".to_owned(),
            usuario: "ana".to_owned(),
            conversa_id,
            funcionario_id: 1,
            externo: None,
            ferramentas_permitidas: None,
        },
        porta,
        no1_id,
        no2_id,
    }
}

async fn chamar_mcp_desktop(amb: &Ambiente, args: Value) -> Result<Value, String> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "orq_desktop",
            "arguments": args
        }
    });
    let r = amb.nucleo.mcp.atender(&amb.ctx, req).await;
    let resp = r.corpo.unwrap_or(Value::Null);
    if let Some(err) = resp.get("error") {
        return Err(err.to_string());
    }
    let result = resp.get("result").unwrap();
    let is_err = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let texto = result["content"][0]["text"].as_str().unwrap_or("");
    if is_err {
        return Err(texto.to_owned());
    }
    serde_json::from_str::<Value>(texto).map_err(|e| format!("JSON invalido ({e}): {texto}"))
}

#[tokio::test]
async fn estado_compacto_abaixo_de_16kb_mesmo_com_sessoes_e_tarefas_grandes() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let gigante = "X".repeat(80_000);

    for i in 1..=10 {
        sqlx::query(
            "INSERT INTO desktop_sessoes (no_id, email, sessao_local_id, titulo, motor, modelo, esforco, cwd, situacao, resumo, total_mensagens, criado_em, atualizado_em, sincronizado_em) \
             VALUES (?1, ?2, ?3, ?4, 'claude', 'sonnet', 'medium', '/tmp', 'ativa', ?5, 5, ?6, ?6, ?6)",
        )
        .bind(amb.no1_id)
        .bind(EMAIL)
        .bind(i)
        .bind(format!("Sessao {i}"))
        .bind(&gigante[..2000])
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO desktop_tarefas (no_id, email, titulo, pedido, modelo_local, esforco, contexto_json, cwd, estado, progresso, resultado, erro, criado_em) \
             VALUES (?1, ?2, ?3, 'pedido', 'sonnet', 'medium', ?4, '/tmp', 'concluida', 'ok', ?5, '', ?6)",
        )
        .bind(amb.no1_id)
        .bind(EMAIL)
        .bind(format!("Tarefa {i}"))
        .bind(&gigante[..15_000])
        .bind(&gigante)
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }

    let estado = chamar_mcp_desktop(&amb, json!({ "acao": "estado" }))
        .await
        .expect("estado ok");
    let serialized = estado.to_string();
    assert!(
        serialized.len() < 10_240,
        "estado deve ficar abaixo de 10 KB, veio {} bytes",
        serialized.len()
    );
    assert_eq!(estado["total"], 2);
    assert_eq!(estado["online"], 2);
    assert!(
        estado["pastaEntradas"]
            .as_str()
            .unwrap()
            .contains("entradas")
    );
    assert!(estado["pastaSaidas"].as_str().unwrap().contains("saidas"));
    assert!(estado.get("sessoes").is_none());
}

#[tokio::test]
async fn rodar_despacha_job_e_espera_conclusao() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo().clone();

    tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let tid: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM desktop_tarefas WHERE estado = 'pendente' ORDER BY id DESC LIMIT 1",
            )
            .fetch_optional(&pool)
            .await
            .unwrap();
            if let Some(id) = tid {
                let agora = servico::nucleo::agora_ms();
                sqlx::query(
                    "UPDATE desktop_tarefas SET estado = 'concluida', resultado = 'ok-do-pc', fim_em = ?1 WHERE id = ?2",
                )
                .bind(agora)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
                break;
            }
        }
    });

    let res = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": "echo ok-do-pc",
            "categoria": "leve",
            "esperarSeg": 5,
            "exigirOnline": true,
        }),
    )
    .await
    .expect("rodar ok");

    assert_eq!(res["ponteProcessamento"], true);
    assert_eq!(res["no"], "principal1");
    assert_eq!(res["estado"], "concluida");
    assert_eq!(res["resultado"], "ok-do-pc");
}

#[tokio::test]
async fn arquivos_ponte_download_range_upload_sha256_e_bloqueios() {
    let amb = subir().await;

    // 1. Preparar pastas da ponte e criar arquivo de entrada
    let prep = chamar_mcp_desktop(&amb, json!({ "acao": "arquivos", "operacao": "preparar" }))
        .await
        .expect("preparar ok");
    let pasta_entradas = prep["pastaEntradas"].as_str().unwrap();
    let conteudo_entrada = b"0123456789ABCDEF-conteudo-ponte";
    let sha_entrada = sha256_bytes(conteudo_entrada);
    let arq_entrada = std::path::Path::new(pasta_entradas).join("video.bin");
    fs::write(&arq_entrada, conteudo_entrada).unwrap();

    // 2. Bloquear path traversal `..`
    let err_trav = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "arquivos",
            "operacao": "enviar",
            "no": "principal1",
            "origem": "../../etc/passwd",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect_err("path traversal deve falhar");
    assert!(err_trav.contains("..") || err_trav.contains("fora") || err_trav.contains("400"));

    // 3. Enviar arquivo valido pro no 1
    let env_res = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "arquivos",
            "operacao": "enviar",
            "no": "principal1",
            "origem": "video.bin",
            "alvo": "entrada/video.bin",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("enviar ok");
    assert_eq!(env_res["ok"], true);
    assert_eq!(env_res["operacao"], "enviar");
    let tar_id = env_res["tarefa"]["id"].as_i64().unwrap();

    let ctx_json = env_res["tarefa"]["contexto_json"].as_str().unwrap();
    let ctx_val: Value = serde_json::from_str(ctx_json).unwrap();
    let entrada_id = ctx_val["entradas"][0]["id"].as_str().unwrap();

    // 4. Outro no (no2) NAO pode baixar arquivo do no1 (404)
    let resp_no2 = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/no/arquivos/{entrada_id}"),
        &[("x-orq-desktop-token", TOKEN_NO_2)],
        None,
    )
    .await;
    assert_eq!(resp_no2.status, 404);

    // 5. No1 baixa completo + com Range 206 + confere x-orq-sha256
    let resp_full = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/no/arquivos/{entrada_id}"),
        &[("x-orq-desktop-token", TOKEN_NO_1)],
        None,
    )
    .await;
    assert_eq!(resp_full.status, 200);
    assert_eq!(resp_full.h("x-orq-sha256"), Some(sha_entrada.as_str()));
    assert_eq!(resp_full.corpo, conteudo_entrada);

    let resp_range = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/no/arquivos/{entrada_id}"),
        &[("x-orq-desktop-token", TOKEN_NO_1), ("range", "bytes=0-9")],
        None,
    )
    .await;
    assert_eq!(resp_range.status, 206);
    assert_eq!(resp_range.corpo, b"0123456789");

    // 6. Baixar (despachar transfer:baixar) e testar upload em partes pelo no1
    let baixar_res = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "arquivos",
            "operacao": "baixar",
            "no": "principal1",
            "alvo": "saida/render.mp4",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("baixar ok");
    assert_eq!(baixar_res["ok"], true);
    assert_eq!(baixar_res["operacao"], "baixar");
    let tar_baixar_id = baixar_res["tarefa"]["id"].as_i64().unwrap();

    let saida_bytes = b"render-final-bytes-1234567890";
    let sha_saida = sha256_bytes(saida_bytes);

    let init_body = json!({
        "tarefaId": tar_baixar_id,
        "nome": "render.mp4",
        "tamanho": saida_bytes.len(),
        "sha256": sha_saida,
    })
    .to_string();
    let resp_init = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/arquivos/iniciar",
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(init_body.as_bytes()),
    )
    .await;
    assert_eq!(resp_init.status, 200);
    let upload_id = resp_init.json()["uploadId"].as_str().unwrap().to_owned();

    // No2 tentando enviar parte pro upload do No1 recebe 404
    let resp_parte_no2 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/arquivos/{upload_id}/parte?offset=0"),
        &[("x-orq-desktop-token", TOKEN_NO_2)],
        Some(&saida_bytes[..10]),
    )
    .await;
    assert_eq!(resp_parte_no2.status, 404);

    // No1 envia parte 1 e parte 2
    let p1 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/arquivos/{upload_id}/parte?offset=0"),
        &[("x-orq-desktop-token", TOKEN_NO_1)],
        Some(&saida_bytes[..10]),
    )
    .await;
    assert_eq!(p1.status, 200);
    assert_eq!(p1.json()["recebido"], 10);

    let p2 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/arquivos/{upload_id}/parte?offset=10"),
        &[("x-orq-desktop-token", TOKEN_NO_1)],
        Some(&saida_bytes[10..]),
    )
    .await;
    assert_eq!(p2.status, 200);
    assert_eq!(p2.json()["recebido"], saida_bytes.len() as u64);

    // Fechar upload e conferir SHA-256 + arquivo salvo no disco
    let fechar = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/arquivos/{upload_id}/fechar"),
        &[("x-orq-desktop-token", TOKEN_NO_1)],
        Some(b"{}"),
    )
    .await;
    assert_eq!(fechar.status, 200);
    let fj = fechar.json();
    assert_eq!(fj["ok"], true);
    assert_eq!(fj["sha256"], sha_saida);
    assert_eq!(fj["tarefaId"], tar_baixar_id);
    let cam_vps = fj["caminhoVps"].as_str().unwrap();
    assert_eq!(fs::read(cam_vps).unwrap(), saida_bytes);
    assert!(tar_id > 0 && amb.no2_id > 0);
}

#[tokio::test]
async fn tela_mcp_despacha_pc_tela_e_devolve_json() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo().clone();

    tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let row: Option<(i64, String)> = sqlx::query_as(
                "SELECT id, pedido FROM desktop_tarefas WHERE estado = 'pendente' ORDER BY id DESC LIMIT 1",
            )
            .fetch_optional(&pool)
            .await
            .unwrap();
            if let Some((id, pedido)) = row {
                assert!(
                    pedido.starts_with("pc_tela:"),
                    "esperado prefixo pc_tela:, veio: {pedido}"
                );
                let cmd: Value =
                    serde_json::from_str(pedido.trim_start_matches("pc_tela:")).unwrap();
                assert_eq!(cmd["operacao"], "capturar");
                assert_eq!(cmd["max_largura"], 640);
                let agora = servico::nucleo::agora_ms();
                let res_json = json!({
                    "ok": true,
                    "formato": "jpeg",
                    "largura": 640,
                    "altura": 360
                })
                .to_string();
                sqlx::query(
                    "UPDATE desktop_tarefas SET estado = 'concluida', resultado = ?1, fim_em = ?2 WHERE id = ?3",
                )
                .bind(res_json)
                .bind(agora)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
                break;
            }
        }
    });

    let res = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "tela",
            "no": "principal1",
            "operacao": "capturar",
            "max_largura": 640,
            "esperarSeg": 5,
        }),
    )
    .await
    .expect("desktop tela capturar ok");

    assert_eq!(res["ok"], true);
    assert_eq!(res["operacao"], "capturar");
    assert_eq!(res["estado"], "concluida");
    assert_eq!(res["resultado"]["ok"], true);
    assert_eq!(res["resultado"]["formato"], "jpeg");
    assert_eq!(res["resultado"]["largura"], 640);
}

/// Prazo do acesso e último sinal de um computador, como estariam no banco.
async fn por_no_banco(amb: &Ambiente, no_id: i64, prazo: i64, visto: i64) {
    sqlx::query("UPDATE desktop_nos SET token_expira_em = ?1, ultimo_visto_em = ?2 WHERE id = ?3")
        .bind(prazo)
        .bind(visto)
        .bind(no_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
}

async fn bater(amb: &Ambiente, token: &str) -> Resp {
    http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat",
        &[("x-orq-desktop-token", token)],
        Some(b"{}"),
    )
    .await
}

async fn reconectar(amb: &Ambiente, no_id: i64, cab: (&str, &str)) -> Resp {
    http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/desktop/nos/{no_id}/reconectar"),
        &[cab],
        Some(b"{}"),
    )
    .await
}

/// O computador que aparece na aba Computadores para a Ana.
async fn no_na_aba(amb: &Ambiente, no_id: i64) -> Value {
    let auth = format!("Bearer {TOKEN_ANA}");
    let r = http_req(
        amb.porta,
        "GET",
        "/api/orq/desktop/aba",
        &[("Authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    r.json()["resumo_desktop"]["nos"]
        .as_array()
        .and_then(|nos| nos.iter().find(|n| n["id"] == no_id).cloned())
        .expect("computador na aba")
}

/// (origem_id, lido, título, rota) dos avisos de computador fora no sino da Ana.
async fn sinos_de_computador(amb: &Ambiente) -> Vec<(String, bool, String, String)> {
    sqlx::query_as::<_, (String, Option<i64>, String, String)>(
        "SELECT origem_id, lido_em, titulo, rota_destino FROM avisos_central \
          WHERE destinatario = ?1 AND origem_id LIKE 'pc-%' ORDER BY criado_em, origem_id",
    )
    .bind(EMAIL)
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
    .into_iter()
    .map(|(id, lido, titulo, rota)| (id, lido.is_some(), titulo, rota))
    .collect()
}

#[tokio::test]
async fn acesso_vencido_recusa_o_pc_e_so_a_dona_na_tela_reconecta() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let hora = 3_600_000;
    let dia = 24 * hora;
    por_no_banco(&amb, amb.no1_id, agora - 5 * hora, agora - 5 * hora).await;

    // Vencido: o PC é recusado, a tela mostra o prazo e a ferramenta diz o motivo.
    let r = bater(&amb, TOKEN_NO_1).await;
    assert_eq!(r.status, 401, "{:?}", r.json());
    assert!(r.json().to_string().contains("venceu"), "{:?}", r.json());
    assert_eq!(
        no_na_aba(&amb, amb.no1_id).await["acesso_expira_em"],
        agora - 5 * hora
    );
    let estado = chamar_mcp_desktop(&amb, json!({ "acao": "estado" }))
        .await
        .expect("estado ok");
    let no1 = estado["nos"]
        .as_array()
        .and_then(|nos| nos.iter().find(|n| n["slug"] == "principal1"))
        .expect("principal1 no estado");
    assert_eq!(no1["online"], false);
    let motivo = no1["motivoFora"].as_str().unwrap_or_default();
    assert!(
        motivo.contains("venceu há 5 h") && motivo.contains("Reconectar"),
        "{motivo}"
    );
    let rodar = chamar_mcp_desktop(
        &amb,
        json!({ "acao": "rodar", "no": "principal1", "comando": "echo 1", "categoria": "leve" }),
    )
    .await
    .expect("rodar entra na fila");
    let aviso = rodar["aviso"].as_str().unwrap_or_default();
    assert!(
        aviso.contains("Reconectar") && aviso.contains("fila"),
        "{aviso}"
    );

    // O segredo do próprio PC, a credencial de serviço e outra pessoa não reconectam.
    let ana = format!("Bearer {TOKEN_ANA}");
    let bia = format!("Bearer {TOKEN_BIA}");
    let ponte = format!("Bearer {TOKEN_SERVICO}");
    for (quem, cab, esperado) in [
        ("o próprio PC", ("x-orq-desktop-token", TOKEN_NO_1), 401),
        ("a ponte", ("Authorization", ponte.as_str()), 403),
        ("outra pessoa", ("Authorization", bia.as_str()), 404),
    ] {
        let r = reconectar(&amb, amb.no1_id, cab).await;
        assert_eq!(r.status, esperado, "{quem}: {:?}", r.json());
    }
    assert_eq!(bater(&amb, TOKEN_NO_1).await.status, 401);

    // A dona clica: o mesmo segredo volta a valer por 30 dias.
    let r = reconectar(&amb, amb.no1_id, ("Authorization", &ana)).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(r.json().get("token_hash").is_none());
    let prazo = r.json()["acesso_expira_em"].as_i64().unwrap_or(0);
    assert!((agora + 30 * dia..=agora + 31 * dia).contains(&prazo));
    let volta = bater(&amb, TOKEN_NO_1).await;
    assert_eq!(volta.status, 200, "{:?}", volta.json());
    assert_eq!(
        volta.json()["pendentes"].as_array().map(Vec::len),
        Some(1),
        "o trabalho que esperava na fila sai na primeira batida"
    );
}

#[tokio::test]
async fn acesso_renova_sozinho_na_batida_e_revogado_nao_reconecta() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let dia = 24 * 3_600_000;
    por_no_banco(&amb, amb.no1_id, agora + 3 * dia, agora).await;

    assert_eq!(bater(&amb, TOKEN_NO_1).await.status, 200);
    let prazo = no_na_aba(&amb, amb.no1_id).await["acesso_expira_em"]
        .as_i64()
        .unwrap_or(0);
    assert!((agora + 30 * dia..=agora + 31 * dia).contains(&prazo));

    sqlx::query("UPDATE desktop_nos SET estado = 'revogado' WHERE id = ?1")
        .bind(amb.no2_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let ana = format!("Bearer {TOKEN_ANA}");
    let r = reconectar(&amb, amb.no2_id, ("Authorization", &ana)).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(bater(&amb, TOKEN_NO_2).await.status, 409);
}

#[tokio::test]
async fn computador_fora_avisa_uma_vez_por_queda_e_sai_do_sino_quando_volta() {
    use servico::nucleo::situacao::avisar_computadores_fora;

    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let min = 60_000;
    let dia = 24 * 60 * min;
    por_no_banco(&amb, amb.no1_id, agora - min, agora - min).await;
    por_no_banco(&amb, amb.no2_id, agora + 20 * dia, agora - 20 * min).await;

    // Dona com o convite ainda pendente: o sino não recebe, e isso não é erro que se repete no log
    // a cada passo.
    assert_eq!(
        avisar_computadores_fora(&amb.nucleo, agora).await.unwrap(),
        0
    );
    let agora_s = agora / 1_000;
    let ativada = sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', origem_auth = 'oidc', atualizado_em = ?2 \
          WHERE pessoa = ?1 AND estado = 'convite_pendente'",
    )
    .bind(EMAIL)
    .bind(agora_s)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(ativada.rows_affected(), 1);

    // Só o vencido avisa: o outro está desligado sem nada na fila.
    assert_eq!(
        avisar_computadores_fora(&amb.nucleo, agora).await.unwrap(),
        1
    );
    let chave_acesso = format!("pc-acesso-{}-{}", amb.no1_id, agora - min);
    let sinos = sinos_de_computador(&amb).await;
    assert_eq!(
        sinos,
        vec![(
            chave_acesso.clone(),
            false,
            "O acesso do computador \"Principal 1\" venceu".to_owned(),
            "/conexoes/computadores".to_owned(),
        )]
    );

    // A mesma queda não apita de novo: nem com o aviso aberto, nem depois de lido.
    assert_eq!(
        avisar_computadores_fora(&amb.nucleo, agora + min)
            .await
            .unwrap(),
        0
    );
    sqlx::query("UPDATE avisos_central SET lido_em = ?1 WHERE origem_id = ?2")
        .bind(agora_s)
        .bind(&chave_acesso)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        avisar_computadores_fora(&amb.nucleo, agora + 2 * min)
            .await
            .unwrap(),
        0
    );
    assert_eq!(sinos_de_computador(&amb).await.len(), 1);

    // Trabalho parado na fila do que está desligado: avisa, e o passo periódico é quem chama.
    sqlx::query(
        "INSERT INTO desktop_tarefas (no_id, email, titulo, pedido, estado, criado_em) \
         VALUES (?1, ?2, 'Job', 'echo 1', 'pendente', ?3)",
    )
    .bind(amb.no2_id)
    .bind(EMAIL)
    .bind(agora - 16 * min)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let rel = servico::nucleo::passo::executar_passo_unico(&amb.nucleo, agora).await;
    assert_eq!(rel.computadores_avisados, 1, "{:?}", rel.erros);
    let chave_fora = format!("pc-fora-{}-{}", amb.no2_id, agora - 20 * min);
    let aberto = |sinos: &[(String, bool, String, String)], chave: &str| {
        sinos
            .iter()
            .find(|s| s.0 == chave)
            .map(|s| (!s.1, s.2.clone()))
    };
    assert_eq!(
        aberto(&sinos_de_computador(&amb).await, &chave_fora),
        Some((
            true,
            "Computador \"Outro PC\" sem sinal há 20 min, com 1 trabalho na fila".to_owned()
        ))
    );

    // O PC volta: o aviso sai do sino sozinho e nenhum outro nasce.
    assert_eq!(bater(&amb, TOKEN_NO_2).await.status, 200);
    assert_eq!(
        avisar_computadores_fora(&amb.nucleo, servico::nucleo::agora_ms())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        aberto(&sinos_de_computador(&amb).await, &chave_fora).map(|s| s.0),
        Some(false)
    );
}

#[tokio::test]
async fn docker_run_blindagem_limites_encoded_command_docker_imagem_e_trava_concorrente() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_PADRAO;

    let amb = subir().await;

    // 1. docker run direto sem --cpus/--memory e enviado como "leve" -> injeta teto,
    //    CARGO_BUILD_JOBS=8 e promove para "pesado" com dockerTravaExclusiva=true.
    let t1 = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": "docker run --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo clippy --all-targets",
            "categoria": "leve",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("t1 enfileirada");
    assert_eq!(t1["categoria"], "pesado");
    let t1_id = t1["tarefa"].as_i64().unwrap();

    // 2. docker run acima do teto (--cpus 16 --memory 16g -e CARGO_BUILD_JOBS=16) -> limitado.
    let t2 = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": "docker run --rm --cpus 16 --memory 16g -e CARGO_BUILD_JOBS=16 corppane-builder:ubuntu24-rust199 cargo test --locked",
            "categoria": "pesado",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("t2 enfileirada");
    let t2_id = t2["tarefa"].as_i64().unwrap();

    // 3. docker run via powershell -EncodedCommand (UTF-16LE Base64) -> decodificado, blindado e re-encodado.
    let ps_cmd = "docker run --rm quill-ci-linux:1.101 cargo test";
    let ps_bytes: Vec<u8> = ps_cmd.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let ps_b64 = BASE64_PADRAO.encode(ps_bytes);
    let t3 = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": format!("powershell -NoProfile -EncodedCommand {ps_b64}"),
            "categoria": "leve",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("t3 enfileirada");
    assert_eq!(t3["categoria"], "pesado");
    let t3_id = t3["tarefa"].as_i64().unwrap();

    // 4. dockerImagem -> promove para pesado, grava dockerCpus/dockerMemory/dockerTravaExclusiva e limita CARGO_BUILD_JOBS.
    let t4 = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": "cargo build --release",
            "dockerImagem": "quill-ci-linux:1.101",
            "categoria": "leve",
            "env": { "CARGO_BUILD_JOBS": "32" },
            "esperarSeg": 0,
        }),
    )
    .await
    .expect("t4 enfileirada");
    assert_eq!(t4["categoria"], "pesado");
    assert_eq!(t4["tipo"], "docker");
    let t4_id = t4["tarefa"].as_i64().unwrap();

    // 5. docker run dinâmico/ofuscado é recusado (fail-closed) na entrada.
    let err_din = chamar_mcp_desktop(
        &amb,
        json!({
            "acao": "rodar",
            "no": "principal1",
            "comando": "docker run --cpus $CPUS --memory 9g alpine true",
            "categoria": "pesado",
            "esperarSeg": 0,
        }),
    )
    .await
    .expect_err("docker run com --cpus dinâmico deve ser recusado");
    assert!(
        err_din.contains("docker_run_bloqueado") || err_din.contains("--cpus"),
        "{err_din}"
    );

    // 6. Comandos somente leitura do Docker (ps/inspect/logs/exec) passam em "leve" sem alteração e sem trava.
    let mut ids_leitura = Vec::new();
    for cmd_leitura in [
        "docker ps --format {{.ID}}:{{.Names}}",
        "docker inspect ml-cupons-runner-ml-cupons-1",
        "docker logs --tail 20 saascupomshopeebot",
        "docker exec ml-cupons-runner-ml-cupons-1 curl -s http://127.0.0.1:8080/health",
    ] {
        let tl = chamar_mcp_desktop(
            &amb,
            json!({
                "acao": "rodar",
                "no": "principal1",
                "comando": cmd_leitura,
                "categoria": "leve",
                "esperarSeg": 0,
            }),
        )
        .await
        .expect("leitura docker enfileirada");
        assert_eq!(tl["categoria"], "leve");
        ids_leitura.push(tl["tarefa"].as_i64().unwrap());
    }

    // 7. Heartbeat 1: entrega APENAS t1 (1ª docker run) + os 4 comandos de leitura leve; t2/t3/t4 ficam na fila!
    let hb1 = bater(&amb, TOKEN_NO_1).await;
    assert_eq!(hb1.status, 200, "{:?}", hb1.json());
    let pend1 = hb1.json()["pendentes"].as_array().cloned().unwrap();
    let ids1: Vec<i64> = pend1.iter().filter_map(|t| t["id"].as_i64()).collect();
    assert!(ids1.contains(&t1_id), "hb1 deveria entregar t1: {ids1:?}");
    assert!(
        !ids1.contains(&t2_id),
        "hb1 não pode entregar t2 junto com t1: {ids1:?}"
    );
    assert!(
        !ids1.contains(&t3_id),
        "hb1 não pode entregar t3 junto com t1: {ids1:?}"
    );
    assert!(
        !ids1.contains(&t4_id),
        "hb1 não pode entregar t4 junto com t1: {ids1:?}"
    );
    for id_l in &ids_leitura {
        assert!(
            ids1.contains(id_l),
            "leitura docker #{id_l} não pode ser bloqueada: {ids1:?}"
        );
    }

    let item_t1 = pend1.iter().find(|t| t["id"] == t1_id).unwrap();
    assert_eq!(
        item_t1["pedido"].as_str().unwrap(),
        "docker run --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 --rm -v C:/wt/quill:/src quill-ci-linux:1.101 cargo clippy --all-targets"
    );
    let spec_t1: Value = serde_json::from_str(item_t1["contexto_json"].as_str().unwrap()).unwrap();
    assert_eq!(spec_t1["categoria"], "pesado");
    assert_eq!(spec_t1["dockerTravaExclusiva"], true);

    // 8. Enquanto t1 está em execução (rodando), Heartbeat 2 NÃO entrega t2/t3/t4!
    let upd_rod = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/tarefas/{t1_id}"),
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(br#"{"estado":"rodando","progresso":"compilando"}"#),
    )
    .await;
    assert_eq!(upd_rod.status, 200);

    let hb2 = http_req(
        amb.porta,
        "POST",
        "/api/orq/no/heartbeat",
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(json!({ "em_execucao": [t1_id] }).to_string().as_bytes()),
    )
    .await;
    assert_eq!(hb2.status, 200);
    let ids2: Vec<i64> = hb2.json()["pendentes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_i64())
        .collect();
    assert!(
        !ids2.contains(&t2_id) && !ids2.contains(&t3_id) && !ids2.contains(&t4_id),
        "{ids2:?}"
    );

    // 9. Quando t1 conclui, Heartbeat 3 entrega t2 (com teto limitado), e t3/t4 continuam aguardando.
    let upd_fim1 = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/tarefas/{t1_id}"),
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(br#"{"estado":"concluida","resultado":"ok","codigo_saida":0}"#),
    )
    .await;
    assert_eq!(upd_fim1.status, 200);

    let hb3 = bater(&amb, TOKEN_NO_1).await;
    assert_eq!(hb3.status, 200);
    let pend3 = hb3.json()["pendentes"].as_array().cloned().unwrap();
    let item_t2 = pend3
        .iter()
        .find(|t| t["id"] == t2_id)
        .expect("hb3 entrega t2");
    assert_eq!(
        item_t2["pedido"].as_str().unwrap(),
        "docker run --rm --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 corppane-builder:ubuntu24-rust199 cargo test --locked"
    );
    assert!(pend3.iter().all(|t| t["id"] != t3_id && t["id"] != t4_id));

    // Conclui t2 -> libera t3 (EncodedCommand blindado)
    let _ = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/tarefas/{t2_id}"),
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(br#"{"estado":"concluida","resultado":"ok","codigo_saida":0}"#),
    )
    .await;
    let hb4 = bater(&amb, TOKEN_NO_1).await;
    let pend4 = hb4.json()["pendentes"].as_array().cloned().unwrap();
    let item_t3 = pend4
        .iter()
        .find(|t| t["id"] == t3_id)
        .expect("hb4 entrega t3");
    let novo_b64 = item_t3["pedido"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();
    let dec_bytes = BASE64_PADRAO.decode(novo_b64.as_bytes()).unwrap();
    let dec_u16: Vec<u16> = dec_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    let dec_str = String::from_utf16(&dec_u16).unwrap();
    assert_eq!(
        dec_str,
        "docker run --cpus=8 --memory=9g -e CARGO_BUILD_JOBS=8 --rm quill-ci-linux:1.101 cargo test"
    );

    // Conclui t3 -> libera t4 (dockerImagem com dockerCpus/dockerMemory/CARGO_BUILD_JOBS=8)
    let _ = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/no/tarefas/{t3_id}"),
        &[
            ("x-orq-desktop-token", TOKEN_NO_1),
            ("content-type", "application/json"),
        ],
        Some(br#"{"estado":"concluida","resultado":"ok","codigo_saida":0}"#),
    )
    .await;
    let hb5 = bater(&amb, TOKEN_NO_1).await;
    let pend5 = hb5.json()["pendentes"].as_array().cloned().unwrap();
    let item_t4 = pend5
        .iter()
        .find(|t| t["id"] == t4_id)
        .expect("hb5 entrega t4");
    let spec_t4: Value = serde_json::from_str(item_t4["contexto_json"].as_str().unwrap()).unwrap();
    assert_eq!(spec_t4["dockerImagem"], "quill-ci-linux:1.101");
    assert_eq!(spec_t4["dockerCpus"], "8");
    assert_eq!(spec_t4["dockerMemory"], "9g");
    assert_eq!(spec_t4["dockerTravaExclusiva"], true);
    assert_eq!(spec_t4["env"]["CARGO_BUILD_JOBS"], "8");
}
