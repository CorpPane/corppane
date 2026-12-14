//! Suíte de equivalência TS N/N (225/225 oráculos gravados em Node 22: 62 esquema_para_ts +
//! 30 conectores_catalogo + 94 mcp_cliente + 39 conectores) + testes comportamentais de
//! `mcp_cliente` (JSON, SSE, paginação, sessão, mascaramento) e `conectores` (níveis,
//! aprovação em 2 passos, entrega com retentativa, vencimento 24 h e Code Mode).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_arquivos_eventos::eventos::ServicoEventos;
use nucleo_conectores::conectores::{
    AvisoSinoConector, ConversaConector, EntradaDefinirUso, EntradaSalvarConector,
    EntradaSegredoConector, EntradaUsarConector, EntradaVerConectores, EntregadorConversaConector,
    FutEntrega, NivelConector, PedidoEntregaConversa, PessoaConector, ServicoConectores, VENCE_MS,
    argumentos_pra_registro, caber_utf8, cercar_conteudo_conector, ferramenta_permitida,
    tem_cara_de_segredo, validar_nome_ferramenta, validar_padrao_permitida, validar_slug_conector,
};
use nucleo_conectores::conectores_catalogo::{
    CATEGORIAS, CONFERIDO_EM, OndeSegredo, buscar_modelo_catalogo, catalogo,
};
use nucleo_conectores::esquema_para_ts::{assinatura_ts_de_ferramenta, tipo_ts_de_esquema};
use nucleo_conectores::mcp_cliente::{
    AlvoMcp, ClienteMcp, CodigoErroMcp, MAX_FERRAMENTAS, OpcoesClienteMcp, SegredoMcp,
    cabecalho_reservado, endereco_de_fora, examinar_url, ler_locais, nome_de_cabecalho_valido,
    texto_do_resultado, valor_de_cabecalho_valido,
};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Res = Result<(), Box<dyn std::error::Error>>;

const CHAVE_TESTE: &str = "chave-de-teste-com-mais-de-32-caracteres-aqui";
const TOKEN_TESTE: &str = "tok-super-secreto-123456";

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_casos(nome: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut casos = Vec::new();
    for linha in raw.lines() {
        let t = linha.trim();
        if !t.is_empty() {
            casos.push(serde_json::from_str(t)?);
        }
    }
    Ok(casos)
}

// ── 1. Oráculos TS N/N ──────────────────────────────────────────────────────────────────────

#[test]
fn oraculos_ts_esquema_para_ts_62_de_62() -> Res {
    let casos = ler_casos("esquema_para_ts.cases.jsonl")?;
    assert_eq!(casos.len(), 62);
    for c in &casos {
        let fn_nome = c["fn"].as_str().ok_or("fn ausente")?;
        let esperado = c["saida"].as_str().ok_or("saida ausente")?;
        let obtido = match fn_nome {
            "tipo_ts_de_esquema" => tipo_ts_de_esquema(&c["entrada"], 0),
            "assinatura_ts_de_ferramenta" => assinatura_ts_de_ferramenta(&c["entrada"]),
            outro => return Err(format!("fn desconhecida: {outro}").into()),
        };
        assert_eq!(obtido, esperado, "divergência em {fn_nome}: {c}");
    }
    Ok(())
}

#[test]
fn oraculos_ts_conectores_catalogo_30_de_30() -> Res {
    let casos = ler_casos("conectores_catalogo.cases.jsonl")?;
    assert_eq!(casos.len(), 30);
    for c in &casos {
        match c["fn"].as_str().ok_or("fn ausente")? {
            "conferido_em" => assert_eq!(CONFERIDO_EM, c["saida"].as_str().ok_or("str")?),
            "categorias" => {
                let esp: Vec<String> = serde_json::from_value(c["saida"].clone())?;
                let obt: Vec<String> = CATEGORIAS.iter().map(|s| (*s).to_owned()).collect();
                assert_eq!(obt, esp);
            }
            "catalogo_total" => {
                assert_eq!(catalogo().len() as u64, c["saida"].as_u64().ok_or("u64")?);
            }
            "modelo_catalogo" => {
                let id = c["id"].as_str().ok_or("id")?;
                let m =
                    buscar_modelo_catalogo(id).ok_or_else(|| format!("modelo ausente: {id}"))?;
                let obt = serde_json::to_value(&m)?;
                assert_eq!(obt, c["saida"], "divergência no modelo {id}");
            }
            outro => return Err(format!("fn desconhecida: {outro}").into()),
        }
    }
    Ok(())
}

#[test]
fn oraculos_ts_mcp_cliente_94_de_94() -> Res {
    let casos = ler_casos("mcp_cliente.cases.jsonl")?;
    assert_eq!(casos.len(), 94);
    for c in &casos {
        match c["fn"].as_str().ok_or("fn ausente")? {
            "endereco_de_fora" => {
                let ip = c["entrada"].as_str().ok_or("ip")?;
                let esp = c["saida"].as_bool().ok_or("bool")?;
                assert_eq!(endereco_de_fora(ip), esp, "endereco_de_fora({ip:?})");
            }
            "ler_locais" => {
                let ent = c["entrada"].as_str();
                let esp: Vec<String> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(ler_locais(ent), esp);
            }
            "examinar_url" => {
                let url = c["url"].as_str().ok_or("url")?;
                let locais: Vec<String> = serde_json::from_value(c["locais"].clone())?;
                let esp_ok = c["ok"].as_bool().ok_or("ok")?;
                match examinar_url(url, &locais) {
                    Ok(r) => {
                        assert!(esp_ok, "esperava erro para {url:?}");
                        assert_eq!(r.url.as_str(), c["href"].as_str().ok_or("href")?, "{url}");
                        assert_eq!(r.local, c["local"].as_bool().ok_or("local")?, "{url}");
                        assert_eq!(r.host, c["host"].as_str().ok_or("host")?, "{url}");
                    }
                    Err(e) => {
                        assert!(!esp_ok, "erro inesperado em {url:?}: {e}");
                        assert_eq!(e.codigo.as_str(), c["codigo"].as_str().ok_or("codigo")?);
                    }
                }
            }
            "cabecalho_reservado" => {
                let h = c["entrada"].as_str().ok_or("h")?;
                assert_eq!(
                    cabecalho_reservado(h),
                    c["saida"].as_bool().ok_or("bool")?,
                    "{h}"
                );
            }
            "nome_de_cabecalho_valido" => {
                let h = c["entrada"].as_str().ok_or("h")?;
                assert_eq!(
                    nome_de_cabecalho_valido(h),
                    c["saida"].as_bool().ok_or("bool")?,
                    "{h}"
                );
            }
            "valor_de_cabecalho_valido" => {
                let v = c["entrada"].as_str().ok_or("v")?;
                assert_eq!(
                    valor_de_cabecalho_valido(v),
                    c["saida"].as_bool().ok_or("bool")?,
                    "{v:?}"
                );
            }
            "texto_do_resultado" => {
                let obt = texto_do_resultado(&c["entrada"]);
                let esp = &c["saida"];
                assert_eq!(obt.texto, esp["texto"].as_str().ok_or("texto")?);
                assert_eq!(obt.erro, esp["erro"].as_bool().ok_or("erro")?);
                assert_eq!(obt.cortado, esp["cortado"].as_bool().ok_or("cortado")?);
            }
            outro => return Err(format!("fn desconhecida: {outro}").into()),
        }
    }
    Ok(())
}

#[test]
fn oraculos_ts_conectores_helpers_39_de_39() -> Res {
    let casos = ler_casos("conectores.cases.jsonl")?;
    assert_eq!(casos.len(), 39);
    for c in &casos {
        match c["fn"].as_str().ok_or("fn ausente")? {
            "validar_slug" => {
                let s = c["entrada"].as_str().ok_or("s")?;
                assert_eq!(
                    validar_slug_conector(s),
                    c["saida"].as_bool().ok_or("bool")?
                );
            }
            "validar_nome_ferramenta" => {
                let f = c["entrada"].as_str().ok_or("f")?;
                assert_eq!(
                    validar_nome_ferramenta(f),
                    c["saida"].as_bool().ok_or("bool")?
                );
            }
            "validar_padrao_permitida" => {
                let p = c["entrada"].as_str().ok_or("p")?;
                assert_eq!(
                    validar_padrao_permitida(p),
                    c["saida"].as_bool().ok_or("bool")?
                );
            }
            "tem_cara_de_segredo" => {
                let k = c["entrada"].as_str().ok_or("k")?;
                assert_eq!(tem_cara_de_segredo(k), c["saida"].as_bool().ok_or("bool")?);
            }
            "ferramenta_permitida" => {
                let lista: Vec<String> = serde_json::from_value(c["lista"].clone())?;
                let nome = c["nome"].as_str().ok_or("nome")?;
                assert_eq!(
                    ferramenta_permitida(&lista, nome),
                    c["saida"].as_bool().ok_or("bool")?
                );
            }
            "cercar" => {
                let marca = c["marca"].as_str().ok_or("marca")?;
                let atr = c["atr"].as_str().ok_or("atr")?;
                let cont = c["conteudo"].as_str().ok_or("conteudo")?;
                assert_eq!(
                    cercar_conteudo_conector(marca, atr, cont),
                    c["saida"].as_str().ok_or("saida")?
                );
            }
            "caber_utf8" => {
                let txt = c["texto"].as_str().ok_or("texto")?;
                let lim = c["limite"].as_u64().ok_or("limite")? as usize;
                assert_eq!(caber_utf8(txt, lim), c["saida"].as_str().ok_or("saida")?);
            }
            "argumentos_pra_registro" => {
                let j = c["entrada"].as_str().ok_or("entrada")?;
                assert_eq!(
                    argumentos_pra_registro(j),
                    c["saida"].as_str().ok_or("saida")?
                );
            }
            outro => return Err(format!("fn desconhecida: {outro}").into()),
        }
    }
    Ok(())
}

// ── Infraestrutura de mock MCP in-memory sobre `ConectorTransporte` (zero socket) ───────────

struct ResolvedorPublicoMock {
    ip: IpAddr,
}

impl ResolvedorDns for ResolvedorPublicoMock {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip = self.ip;
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

struct EstadoServidorMcpMock {
    modo_sse: bool,
    token_exigido: Option<String>,
    por_pagina: usize,
    sessao_valida: Option<String>,
    ferramentas: Vec<Value>,
    metodos_vistos: Vec<String>,
    notas: Vec<String>,
    ping_respondido: bool,
    chamadas_criar: usize,
}

impl EstadoServidorMcpMock {
    fn padrao() -> Self {
        Self {
            modo_sse: false,
            token_exigido: Some(TOKEN_TESTE.to_owned()),
            por_pagina: 2,
            sessao_valida: Some("sess-1".to_owned()),
            ferramentas: vec![
                json!({
                    "name": "ler_nota",
                    "description": "Lê uma nota pelo número.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "n": { "type": "integer" } },
                        "required": ["n"]
                    },
                    "annotations": { "readOnlyHint": true }
                }),
                json!({
                    "name": "criar_nota",
                    "description": "Cria uma nota nova.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "texto": { "type": "string" } },
                        "required": ["texto"]
                    },
                    "annotations": { "readOnlyHint": false }
                }),
                json!({
                    "name": "contar_notas",
                    "description": "Conta as notas.",
                    "inputSchema": { "type": "object" }
                }),
                json!({
                    "name": "eco_token",
                    "description": "Ecoa o cabeçalho de auth.",
                    "inputSchema": { "type": "object" },
                    "annotations": { "readOnlyHint": true }
                }),
                json!({
                    "name": "nome com espaco",
                    "description": "Inválida para ser descartada.",
                    "inputSchema": { "type": "object" }
                }),
            ],
            metodos_vistos: Vec::new(),
            notas: vec!["primeira nota".to_owned()],
            ping_respondido: false,
            chamadas_criar: 0,
        }
    }
}

struct TransporteMcpMock {
    estado: Arc<Mutex<EstadoServidorMcpMock>>,
}

impl TransporteMcpMock {
    fn novo(estado: Arc<Mutex<EstadoServidorMcpMock>>) -> Self {
        Self { estado }
    }
}

fn responder_http(
    status: &str,
    ctype: &str,
    sessao: Option<&str>,
    extra: &str,
    corpo: &str,
) -> Vec<u8> {
    let mut h = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n",
        corpo.len()
    );
    if let Some(s) = sessao {
        h.push_str(&format!("Mcp-Session-Id: {s}\r\n"));
    }
    h.push_str(extra);
    h.push_str("\r\n");
    let mut out = h.into_bytes();
    out.extend_from_slice(corpo.as_bytes());
    out
}

impl ConectorTransporte for TransporteMcpMock {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _timeout: Duration) -> FutConectar<'a> {
        let estado = Arc::clone(&self.estado);
        Box::pin(async move {
            let (cliente, mut srv) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut fim_cab = None;
                let mut cl = 0usize;
                while let Ok(n) = srv.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if fim_cab.is_none()
                        && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        fim_cab = Some(pos + 4);
                        let cab_txt = String::from_utf8_lossy(&req_buf[..pos]);
                        for ln in cab_txt.lines() {
                            if let Some((k, v)) = ln.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(fc) = fim_cab
                        && req_buf.len() >= fc + cl
                    {
                        break;
                    }
                }
                let Some(fc) = fim_cab else {
                    return;
                };
                let cab_txt = String::from_utf8_lossy(&req_buf[..fc - 4]).into_owned();
                let corpo_txt = String::from_utf8_lossy(&req_buf[fc..fc + cl]).into_owned();
                let primeira = cab_txt.lines().next().unwrap_or("");
                let mut p_it = primeira.split_whitespace();
                let metodo_http = p_it.next().unwrap_or("POST");
                let caminho = p_it.next().unwrap_or("/mcp");

                let mut headers = BTreeMap::new();
                for ln in cab_txt.lines().skip(1) {
                    if let Some((k, v)) = ln.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }

                let resp_bytes = {
                    let Ok(mut st) = estado.lock() else {
                        return;
                    };

                    if caminho.starts_with("/redir") {
                        let auth = headers.get("authorization").cloned().unwrap_or_default();
                        responder_http(
                            "302 Found",
                            "text/plain",
                            None,
                            &format!(
                                "Location: https://outro.exemplo/dest?t={}\r\n",
                                auth.replace(' ', "%20")
                            ),
                            "",
                        )
                    } else if let Some(ref tok) = st.token_exigido
                        && headers.get("authorization").map(String::as_str)
                            != Some(format!("Bearer {tok}").as_str())
                    {
                        let eco = headers.get("authorization").cloned().unwrap_or_default();
                        let body =
                            json!({ "error": format!("credencial recusada: {eco}") }).to_string();
                        responder_http("401 Unauthorized", "application/json", None, "", &body)
                    } else if metodo_http == "DELETE" {
                        st.metodos_vistos.push("DELETE".to_owned());
                        responder_http("204 No Content", "text/plain", None, "", "")
                    } else {
                        let j: Value = serde_json::from_str(&corpo_txt).unwrap_or(Value::Null);
                        let method = j.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = j.get("id").cloned();

                        if method.is_empty() && j.get("result").is_some() {
                            st.ping_respondido = true;
                            responder_http("202 Accepted", "text/plain", None, "", "")
                        } else if method == "notifications/initialized" {
                            st.metodos_vistos.push(method.to_owned());
                            responder_http("202 Accepted", "text/plain", None, "", "")
                        } else if method == "initialize" {
                            st.metodos_vistos.push(method.to_owned());
                            st.sessao_valida = Some("sess-1".to_owned());
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2025-06-18",
                                    "capabilities": { "tools": {} },
                                    "serverInfo": { "name": "notas-mock", "version": "0.1" }
                                }
                            });
                            if st.modo_sse {
                                let sse = format!(
                                    "data: {}\n\ndata: {}\n\n",
                                    json!({ "jsonrpc": "2.0", "id": "srv-1", "method": "ping" }),
                                    resp
                                );
                                responder_http(
                                    "200 OK",
                                    "text/event-stream",
                                    Some("sess-1"),
                                    "",
                                    &sse,
                                )
                            } else {
                                responder_http(
                                    "200 OK",
                                    "application/json",
                                    Some("sess-1"),
                                    "",
                                    &resp.to_string(),
                                )
                            }
                        } else if st.sessao_valida.as_deref()
                            != headers.get("mcp-session-id").map(String::as_str)
                        {
                            responder_http(
                                "404 Not Found",
                                "application/json",
                                None,
                                "",
                                r#"{"error":"sessão expirada"}"#,
                            )
                        } else if method == "tools/list" {
                            st.metodos_vistos.push(method.to_owned());
                            let ini: usize = j
                                .get("params")
                                .and_then(|p| p.get("cursor"))
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            let fim = (ini + st.por_pagina).min(st.ferramentas.len());
                            let fatia = st.ferramentas[ini..fim].to_vec();
                            let next = if fim < st.ferramentas.len() {
                                Some(fim.to_string())
                            } else {
                                None
                            };
                            let mut res_obj = json!({ "tools": fatia });
                            if let Some(nc) = next
                                && let Some(m) = res_obj.as_object_mut()
                            {
                                m.insert("nextCursor".to_owned(), Value::String(nc));
                            }
                            let resp = json!({ "jsonrpc": "2.0", "id": id, "result": res_obj });
                            if st.modo_sse {
                                let sse = format!("data: {resp}\n\n");
                                responder_http(
                                    "200 OK",
                                    "text/event-stream",
                                    Some("sess-1"),
                                    "",
                                    &sse,
                                )
                            } else {
                                responder_http(
                                    "200 OK",
                                    "application/json",
                                    Some("sess-1"),
                                    "",
                                    &resp.to_string(),
                                )
                            }
                        } else if method == "tools/call" {
                            st.metodos_vistos.push(method.to_owned());
                            let tname = j
                                .get("params")
                                .and_then(|p| p.get("name"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let targs = j.get("params").and_then(|p| p.get("arguments"));
                            let resp = match tname {
                                "ler_nota" => {
                                    let idx = targs
                                        .and_then(|a| a.get("n"))
                                        .and_then(Value::as_u64)
                                        .unwrap_or(1)
                                        .saturating_sub(1)
                                        as usize;
                                    let txt = st
                                        .notas
                                        .get(idx)
                                        .cloned()
                                        .unwrap_or_else(|| "nao achou".to_owned());
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": txt }] } })
                                }
                                "criar_nota" => {
                                    st.chamadas_criar += 1;
                                    let txt = targs
                                        .and_then(|a| a.get("texto"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    st.notas.push(txt.clone());
                                    let num = st.notas.len();
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": format!("nota {num} criada: {txt}") }] } })
                                }
                                "contar_notas" => {
                                    let n = st.notas.len();
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": format!("{{\"total\":{n}}}") }] } })
                                }
                                "eco_token" => {
                                    let auth =
                                        headers.get("authorization").cloned().unwrap_or_default();
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": format!("recebi: {auth} | {caminho}") }] } })
                                }
                                _ => {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": format!("Unknown tool: {tname}") } })
                                }
                            };
                            responder_http(
                                "200 OK",
                                "application/json",
                                Some("sess-1"),
                                "",
                                &resp.to_string(),
                            )
                        } else {
                            responder_http("400 Bad Request", "application/json", None, "", "{}")
                        }
                    }
                };
                let _ = srv.write_all(&resp_bytes).await;
                let _ = srv.shutdown().await;
            });
            Ok(Box::new(cliente) as Box<dyn FluxoHttp>)
        })
    }
}

fn cliente_com_mock(st: Arc<Mutex<EstadoServidorMcpMock>>) -> ClienteMcp {
    ClienteMcp::novo(OpcoesClienteMcp {
        resolvedor: Arc::new(ResolvedorPublicoMock {
            ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        }),
        transporte: Arc::new(TransporteMcpMock::novo(st)),
        ..OpcoesClienteMcp::default()
    })
}

// ── 2. Fluxo comportamental `mcp_cliente` ───────────────────────────────────────────────────

#[tokio::test]
async fn mcp_cliente_fluxo_json_sse_paginacao_sessao_e_mascaramento() -> Res {
    let st = Arc::new(Mutex::new(EstadoServidorMcpMock::padrao()));
    st.lock().map_err(|_| "lock")?.modo_sse = true;
    let cli = cliente_com_mock(Arc::clone(&st));

    let alvo = AlvoMcp {
        url: "https://mcp.exemplo.com/mcp?projeto=p1".to_owned(),
        cabecalhos: BTreeMap::new(),
        segredos: vec![
            SegredoMcp::novo(OndeSegredo::Cabecalho, "Authorization", TOKEN_TESTE),
            SegredoMcp::novo(OndeSegredo::Consulta, "chave", "segredo consulta/99"),
        ],
    };

    // 1. Listar paginado em SSE + resposta ao ping do servidor + fechamento DELETE
    let lista = cli.listar(&alvo).await?;
    assert_eq!(lista.servidor, "notas-mock");
    assert_eq!(lista.ferramentas.len(), 5);
    assert!(!lista.cortou);
    assert!(st.lock().map_err(|_| "lock")?.ping_respondido);
    assert!(
        st.lock()
            .map_err(|_| "lock")?
            .metodos_vistos
            .iter()
            .filter(|m| m.as_str() == "tools/list")
            .count()
            == 3
    );

    // 2. Mascaramento de segredo no retorno, no erro 401 e no 302
    let eco = cli
        .chamar(&alvo, "eco_token", &Map::new(), Some("1:1"))
        .await?;
    assert!(!eco.texto.contains(TOKEN_TESTE));
    assert!(!eco.texto.contains("segredo consulta/99"));
    assert!(eco.texto.contains("Bearer •••"));
    assert_eq!(cli.sessoes_guardadas().await, 1);

    // 3. Reuso de sessão + recuperação automática em 404 (sessão expirada no servidor)
    st.lock().map_err(|_| "lock")?.sessao_valida = None;
    let mut args = Map::new();
    args.insert("texto".to_owned(), Value::String("nova nota".to_owned()));
    let r = cli.chamar(&alvo, "criar_nota", &args, Some("1:1")).await?;
    assert_eq!(r.texto, "nota 2 criada: nova nota");
    assert_eq!(st.lock().map_err(|_| "lock")?.chamadas_criar, 1);

    // 4. Redirecionamento 302 não seguido e mascarado
    let mut alvo_redir = alvo.clone();
    alvo_redir.url = "https://mcp.exemplo.com/redir".to_owned();
    let err_redir = cli
        .listar(&alvo_redir)
        .await
        .err()
        .ok_or("302 deveria falhar")?;
    assert_eq!(err_redir.codigo, CodigoErroMcp::Redirecionamento);
    assert_eq!(err_redir.status, Some(302));
    assert!(!err_redir.mensagem.contains(TOKEN_TESTE));
    assert!(err_redir.mensagem.contains("•••"));

    // 5. Paginação para no teto MAX_FERRAMENTAS (500)
    {
        let mut g = st.lock().map_err(|_| "lock")?;
        g.modo_sse = false;
        g.por_pagina = 150;
        g.ferramentas = (0..620)
            .map(|i| json!({ "name": format!("f{i}"), "description": "d", "inputSchema": { "type": "object" } }))
            .collect();
    }
    let lim = cli.listar(&alvo).await?;
    assert_eq!(lim.ferramentas.len(), MAX_FERRAMENTAS);
    assert!(lim.cortou);

    Ok(())
}

// ── 3. Fluxo comportamental completo `ServicoConectores` ───────────────────────────────────

struct EntregadorMock {
    falhas_restantes: AtomicUsize,
    enviadas: Arc<Mutex<Vec<PedidoEntregaConversa>>>,
}

impl EntregadorMock {
    fn novo() -> Self {
        Self {
            falhas_restantes: AtomicUsize::new(0),
            enviadas: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl EntregadorConversaConector for EntregadorMock {
    fn disponivel(&self) -> bool {
        true
    }

    fn enviar_conversa<'a>(&'a self, pedido: PedidoEntregaConversa) -> FutEntrega<'a> {
        let env = Arc::clone(&self.enviadas);
        let falhar = self
            .falhas_restantes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 { Some(v - 1) } else { None }
            })
            .is_ok();
        Box::pin(async move {
            if falhar {
                return Err(Recusa::nova(400, "fila cheia"));
            }
            if let Ok(mut g) = env.lock() {
                g.push(pedido);
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn conectores_ciclo_completo_niveis_aprovacao_entrega_e_code_mode() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let st = Arc::new(Mutex::new(EstadoServidorMcpMock::padrao()));
    let cli = Arc::new(cliente_com_mock(Arc::clone(&st)));
    let entregador = Arc::new(EntregadorMock::novo());
    let sinos: Arc<Mutex<Vec<AvisoSinoConector>>> = Arc::new(Mutex::new(Vec::new()));
    let sinos_c = Arc::clone(&sinos);
    let ev = Arc::new(ServicoEventos::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    ));

    let svc = ServicoConectores::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        Some(ev),
        Arc::new(Cofre::novo(CHAVE_TESTE)),
        cli,
        Vec::new(),
        Some(entregador.clone()),
        Some(Arc::new(move |av| {
            if let Ok(mut g) = sinos_c.lock() {
                g.push(av);
            }
        })),
    );

    let leo = PessoaConector {
        email: "leo@exemplo.com".into(),
        nome: "Leo".into(),
        via: "tela".into(),
    };
    let ana = PessoaConector {
        email: "ana@exemplo.com".into(),
        nome: "Ana".into(),
        via: "tela".into(),
    };
    let t0 = 1_800_000_000_000i64;

    // Cria funcionário @dev e duas conversas (uma do @dev, uma sem funcionário)
    let dev_id: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, criado_em, atualizado_em) VALUES ('dev', 'Dev', ?, ?) RETURNING id",
    )
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let conv_dev_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, cwd, estado, situacao, funcionario_id, criado_em, atualizado_em) \
         VALUES (?, 'claude', 'sess-dev', 'Conv Dev', '/srv/x', 'ativa', 'esperando', ?, ?, ?) RETURNING id",
    )
    .bind(&leo.email)
    .bind(dev_id)
    .bind(t0)
    .bind(t0)
    .fetch_one(&conj.nucleo.pool)
    .await?;

    let conv_dev = ConversaConector {
        id: conv_dev_id,
        email: leo.email.clone(),
        funcionario_id: Some(dev_id),
        agente: "claude".into(),
        sessao: Some("sess-dev".into()),
        cwd: "/srv/x".into(),
    };
    let conv_sem = ConversaConector {
        id: conv_dev_id + 1,
        email: leo.email.clone(),
        funcionario_id: None,
        agente: "claude".into(),
        sessao: Some("sess-sem".into()),
        cwd: "/srv/x".into(),
    };

    // 1. Cadastra e testa conector (4 ferramentas válidas, 1 com espaço descartada)
    let salvo = svc
        .salvar(
            &leo,
            &EntradaSalvarConector {
                slug: "notas".into(),
                nome: "Notas".into(),
                descricao: "Bloco de notas".into(),
                modelo: "proprio".into(),
                url: "https://mcp.exemplo.com/mcp".into(),
                segredos: Some(vec![EntradaSegredoConector::novo(
                    "cabecalho",
                    "Authorization",
                    Some(TOKEN_TESTE.into()),
                )]),
                ..EntradaSalvarConector::default()
            },
            t0,
        )
        .await?;
    assert_eq!(salvo.estado, "novo");

    let teste = svc.testar(&leo, salvo.id, t0 + 10).await?;
    assert_eq!(teste.estado, "ok");
    assert_eq!(teste.ferramentas, 4);
    assert_eq!(teste.fora, 1);

    // 2. Marca contar_notas como só leitura e testa de novo (marca sobrevive)
    assert!(
        svc.marcar_ferramenta(&leo, salvo.id, "contar_notas", Some(true), t0 + 20)
            .await?
    );
    svc.testar(&leo, salvo.id, t0 + 30).await?;

    // 3. Vínculo nível `leitura` com glob `ler_*` + `contar_notas`
    svc.definir_uso(
        &leo,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: dev_id,
            nivel: "leitura".into(),
            permitidas: vec!["ler_*".into(), "contar_notas".into()],
        },
        t0 + 40,
    )
    .await?;

    // Sem funcionário (vínculo 0) não herda de @dev
    let err_sem = svc
        .usar_pelo_chat(
            &leo,
            &conv_sem,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("ler_nota".into()),
                ..EntradaUsarConector::default()
            },
            t0 + 50,
        )
        .await
        .err()
        .ok_or("sem vínculo deveria falhar")?;
    assert_eq!(err_sem.status, 403);

    // @dev lê `ler_nota` e `contar_notas`, mas é barrado em `eco_token` (fora de permitidas)
    let mut args_ler = Map::new();
    args_ler.insert("n".to_owned(), json!(1));
    let lida = svc
        .usar_pelo_chat(
            &leo,
            &conv_dev,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("ler_nota".into()),
                argumentos: Some(args_ler),
                pedido: None,
            },
            t0 + 60,
        )
        .await?;
    assert!(lida.contains("primeira nota"));

    let err_fora = svc
        .usar_pelo_chat(
            &leo,
            &conv_dev,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("eco_token".into()),
                ..EntradaUsarConector::default()
            },
            t0 + 70,
        )
        .await
        .err()
        .ok_or("fora de permitidas deveria dar 403")?;
    assert_eq!(err_fora.status, 403);

    // 4. Nível `aprovar`: cria pedido pendente, dedup repetido, aprova com retentativa de entrega
    svc.definir_uso(
        &leo,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: dev_id,
            nivel: "aprovar".into(),
            permitidas: vec!["*".to_owned()],
        },
        t0 + 80,
    )
    .await?;

    let mut args_criar = Map::new();
    args_criar.insert("texto".to_owned(), json!("aprovada"));
    let pend_txt = svc
        .usar_pelo_chat(
            &leo,
            &conv_dev,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("criar_nota".into()),
                argumentos: Some(args_criar.clone()),
                pedido: None,
            },
            t0 + 90,
        )
        .await?;
    assert!(pend_txt.contains("NÃO rodou ainda"));
    assert_eq!(st.lock().map_err(|_| "lock")?.chamadas_criar, 0);

    // Pedido repetido retorna o mesmo número sem duplicar linha
    let rep_txt = svc
        .usar_pelo_chat(
            &leo,
            &conv_dev,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("criar_nota".into()),
                argumentos: Some(args_criar),
                pedido: None,
            },
            t0 + 95,
        )
        .await?;
    assert!(rep_txt.contains("já espera o ok"));

    let tela_leo = svc.da_tela(&leo, t0 + 100).await?;
    assert_eq!(tela_leo.pendentes.len(), 1);
    let pid = tela_leo.pendentes[0].id;

    // 1ª entrega falha, `passo` retenta após 20 s e entrega!
    entregador.falhas_restantes.store(1, Ordering::SeqCst);
    let apr = svc.aprovar(&leo, pid, t0 + 110).await?;
    assert_eq!(apr.estado, "feito");
    assert!(!apr.entregue);
    assert_eq!(st.lock().map_err(|_| "lock")?.chamadas_criar, 1);

    svc.passo(t0 + 110 + 21_000).await?;
    assert_eq!(entregador.enviadas.lock().map_err(|_| "lock")?.len(), 1);

    // Outra pessoa não vê argumentos/resultado nos usos da tela
    let tela_ana = svc.da_tela(&ana, t0 + 200_000).await?;
    assert!(tela_ana.pendentes.is_empty());
    assert!(
        tela_ana
            .usos
            .iter()
            .all(|u| !u.de_minha && u.argumentos.is_none() && u.resultado.is_none())
    );

    // 5. Vencimento após 24 h via `passo`
    let mut args_venc = Map::new();
    args_venc.insert("texto".to_owned(), json!("vai vencer"));
    svc.usar_pelo_chat(
        &leo,
        &conv_dev,
        &EntradaUsarConector {
            conector: Some("notas".into()),
            ferramenta: Some("criar_nota".into()),
            argumentos: Some(args_venc),
            pedido: None,
        },
        t0 + 300_000,
    )
    .await?;
    svc.passo(t0 + 300_000 + VENCE_MS + 60_000).await?;
    assert_eq!(svc.resumo(&leo).await?.pendentes, 0);

    // 6. Code Mode APIs (`listar_para_codigo`, `buscar_para_codigo`, `usar_para_codigo`)
    let cm_lista = svc.listar_para_codigo(&conv_dev).await?;
    assert_eq!(cm_lista.len(), 1);
    assert_eq!(cm_lista[0].nivel, NivelConector::Aprovar);

    let cm_busca = svc
        .buscar_para_codigo(&conv_dev, Some("notas"), Some("contar"), Some(10))
        .await?;
    assert_eq!(cm_busca.total, 1);
    assert_eq!(cm_busca.ferramentas[0].acao, "roda_na_hora");
    assert!(
        cm_busca.ferramentas[0]
            .assinatura
            .contains("Promise<unknown>")
    );

    let cm_uso = svc
        .usar_para_codigo(
            &leo,
            &conv_dev,
            &EntradaUsarConector {
                conector: Some("notas".into()),
                ferramenta: Some("contar_notas".into()),
                ..EntradaUsarConector::default()
            },
            t0 + 400_000,
        )
        .await?;
    assert!(cm_uso.ok && !cm_uso.pendente);
    assert_eq!(cm_uso.dados, Some(json!({ "total": 2 })));

    // 7. `ver_pelo_chat` mostra esquema cercado
    let ver_esq = svc
        .ver_pelo_chat(
            &conv_dev,
            &EntradaVerConectores {
                conector: Some("notas".into()),
                busca: None,
                esquema: Some("ler_nota".into()),
            },
        )
        .await?;
    assert!(ver_esq.contains("<esquema-de-conector conector=\"notas\" ferramenta=\"ler_nota\">"));

    conj.fechar().await;
    Ok(())
}
