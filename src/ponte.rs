//! Ponte local dos servidores de ferramentas (M-49, M-50, M-51, M-52, M-80;
//! contrato, seção 7).
//!
//! O agente sobe `motor ponte-mcp --sessao S --servidor N` como servidor MCP
//! stdio. Esse processo só copia bytes entre a entrada e saída padrão e um
//! soquete Unix `0600` numa pasta `0700` (no Linux; o ponto local e a
//! conferência ficam em `sistema::ponte`). O motor, do outro lado do soquete,
//! confere o usuário de quem conecta (`SO_PEERCRED`), barra ferramenta fora
//! do escopo e repassa ao servidor de ferramentas por Streamable HTTP sobre
//! TLS estrito, acrescentando `Authorization: Bearer <credencial>`. A
//! credencial nunca sai do motor: nem endereço, nem ambiente, nem linha de
//! comando do agente.
//!
//! Fontes: MCP-http, MCP-aut (PROVENANCE.md).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::sistema::ponte::{Atual as Local, PonteLocal};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::task::AbortHandle;

use crate::armazenamento::agora_ms;
use crate::caminhos::{self, Pastas};
use crate::http;
use crate::nucleo::Motor;

fn tarefas() -> &'static Mutex<HashMap<String, Vec<AbortHandle>>> {
    static T: OnceLock<Mutex<HashMap<String, Vec<AbortHandle>>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn caminho_soquete(pastas: &Pastas, sessao: &str, servidor: &str) -> PathBuf {
    pastas.soquetes(sessao).join(format!("{servidor}.sock"))
}

/// Liga a ponte de um servidor de ferramentas de uma sessão.
pub fn iniciar(m: Arc<Motor>, sessao: &str, servidor: &str) -> std::io::Result<()> {
    caminhos::criar_pasta_privada(&m.pastas.execucao)?;
    caminhos::criar_pasta_privada(&m.pastas.execucao.join("s"))?;
    let pasta = m.pastas.soquetes(sessao);
    caminhos::criar_pasta_privada(&pasta)?;
    let p = caminho_soquete(&m.pastas, sessao, servidor);
    let ouvinte = Local::ouvir(&p)?;
    let chave = (sessao.to_owned(), servidor.to_owned());
    let m2 = m.clone();
    let c2 = chave.clone();
    let aceitar = tokio::spawn(async move {
        loop {
            let Ok(s) = Local::aceitar(&ouvinte).await else {
                break;
            };
            // Só o dono do nó alcança a ponte (M-50).
            if Local::conferir_par(&s).is_err() {
                continue;
            }
            tokio::spawn(atender(m2.clone(), c2.clone(), s));
        }
    });
    let m3 = m.clone();
    let renovar = tokio::spawn(renovar(m3, chave));
    tarefas()
        .lock()
        .expect("tarefas")
        .entry(sessao.to_owned())
        .or_default()
        .extend([aceitar.abort_handle(), renovar.abort_handle()]);
    Ok(())
}

/// Guarda uma tarefa da sessão para cair junto com as pontes (`parar`).
pub fn guardar_tarefa(sessao: &str, t: AbortHandle) {
    tarefas()
        .lock()
        .expect("tarefas")
        .entry(sessao.to_owned())
        .or_default()
        .push(t);
}

/// Desliga as pontes da sessão e apaga os soquetes.
pub fn parar(m: &Motor, sessao: &str) {
    if let Some(v) = tarefas().lock().expect("tarefas").remove(sessao) {
        for t in v {
            t.abort();
        }
    }
    let _ = std::fs::remove_dir_all(m.pastas.soquetes(sessao));
}

/// M-80: renova na metade da validade e revoga a anterior.
async fn renovar(m: Arc<Motor>, chave: (String, String)) {
    loop {
        let Some(c) = m.credenciais.lock().expect("cred").get(&chave).cloned() else {
            return;
        };
        let agora = agora_ms();
        let espera = c.expira_ms.saturating_sub(agora) / 2;
        tokio::time::sleep(Duration::from_millis(espera.max(1000))).await;
        let r = m
            .pedir_ao_servidor(
                "credencial.emitir",
                json!({"sessao": chave.0, "servidor_ferramentas": chave.1, "url": c.url, "ferramentas": c.ferramentas}),
                Duration::from_secs(15),
            )
            .await;
        match r {
            Ok(v) => {
                let (Some(valor), Some(id)) = (v["credencial"].as_str(), v["id"].as_str()) else {
                    continue;
                };
                m.mascara.registrar(valor);
                let expira_ms = v["expira_em"]
                    .as_str()
                    .and_then(|t| {
                        time::OffsetDateTime::parse(
                            t,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as u64)
                    .unwrap_or(agora_ms() + 600_000);
                {
                    let mut g = m.credenciais.lock().expect("cred");
                    let Some(atual) = g.get_mut(&chave) else {
                        return;
                    };
                    atual.valor = valor.to_owned();
                    atual.id = id.to_owned();
                    atual.expira_ms = expira_ms;
                }
                let _ = m
                    .pedir_ao_servidor(
                        "credencial.revogar",
                        json!({"sessao": chave.0, "ids": [c.id]}),
                        Duration::from_secs(10),
                    )
                    .await;
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
        }
    }
}

fn erro_mcp(id: &Value, codigo: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": codigo, "message": msg}})
}

async fn atender(m: Arc<Motor>, chave: (String, String), s: <Local as PonteLocal>::Fluxo) {
    let (r, mut w) = tokio::io::split(s);
    let mut linhas = BufReader::new(r).lines();
    let mut sessao_mcp: Option<String> = None;
    while let Ok(Some(linha)) = linhas.next_line().await {
        let Ok(msg) = serde_json::from_str::<Value>(&linha) else {
            continue;
        };
        let id = msg.get("id").cloned();
        let cred = m
            .credenciais
            .lock()
            .ok()
            .and_then(|g| g.get(&chave).cloned());
        let respostas: Vec<Value> = match cred {
            None => id
                .iter()
                .map(|i| {
                    erro_mcp(
                        i,
                        -32001,
                        "credencial do servidor de ferramentas indisponível",
                    )
                })
                .collect(),
            Some(c) if c.expira_ms <= agora_ms() => id
                .iter()
                .map(|i| erro_mcp(i, -32001, "credencial vencida e não renovada"))
                .collect(),
            Some(c) => {
                let fora = msg["method"] == "tools/call"
                    && !msg["params"]["name"]
                        .as_str()
                        .is_some_and(|n| c.ferramentas.iter().any(|f| f == n));
                if fora {
                    id.iter()
                        .map(|i| erro_mcp(i, -32602, "ferramenta fora do escopo desta sessão"))
                        .collect()
                } else {
                    let mut cab = vec![
                        ("Authorization".to_owned(), format!("Bearer {}", c.valor)),
                        (
                            "Accept".to_owned(),
                            "application/json, text/event-stream".to_owned(),
                        ),
                        ("Content-Type".to_owned(), "application/json".to_owned()),
                    ];
                    if let Some(sid) = &sessao_mcp {
                        cab.push(("Mcp-Session-Id".to_owned(), sid.clone()));
                    }
                    match http::post(&c.url, &cab, linha.as_bytes()).await {
                        Ok(resp) => {
                            if let Some(sid) = resp.cabecalho("mcp-session-id") {
                                sessao_mcp = Some(sid.to_owned());
                            }
                            if resp.status >= 400 {
                                id.iter()
                                    .map(|i| {
                                        erro_mcp(
                                            i,
                                            -32001,
                                            &format!(
                                                "servidor de ferramentas respondeu {}",
                                                resp.status
                                            ),
                                        )
                                    })
                                    .collect()
                            } else {
                                mensagens_da_resposta(&resp)
                            }
                        }
                        Err(e) => {
                            let e = m.mascara.texto(&e).unwrap_or(e);
                            id.iter()
                                .map(|i| {
                                    erro_mcp(
                                        i,
                                        -32002,
                                        &format!(
                                            "falha ao falar com o servidor de ferramentas: {e}"
                                        ),
                                    )
                                })
                                .collect()
                        }
                    }
                }
            }
        };
        for v in respostas {
            if w.write_all(format!("{v}\n").as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

fn mensagens_da_resposta(r: &http::Resposta) -> Vec<Value> {
    let tipo = r
        .cabecalho("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let corpo = String::from_utf8_lossy(&r.corpo);
    if tipo.starts_with("text/event-stream") {
        corpo
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
            .collect()
    } else if corpo.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str::<Value>(&corpo) {
            Ok(Value::Array(a)) => a,
            Ok(v) => vec![v],
            Err(_) => Vec::new(),
        }
    }
}

/// `motor ponte-mcp --sessao S --servidor N`: copia stdio ↔ ponto local.
pub fn rodar_cliente(pastas: &Pastas, sessao: &str, servidor: &str) -> std::io::Result<()> {
    Local::rodar_cliente(&caminho_soquete(pastas, sessao, servidor))
}
