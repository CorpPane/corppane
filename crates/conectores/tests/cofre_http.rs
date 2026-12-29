#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `orq.http` intermediado e `orq.chave.pedir` (F9). O servidor de teste escuta em 127.0.0.1 e
//! devolve no corpo o cabeçalho `Authorization` que recebeu: a resposta que chega ao agente tem de
//! vir com o valor redigido. O valor de teste não tem relação com credencial alguma.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, ModeloItemCofre, PedidoSalvarChave, RepositorioC5, TipoItemCofre, UsoItemCofre,
};
use nucleo_conectores::conectores::{
    ConversaConector, PedidoChaveAgente, PedidoHttpCofre, PessoaConector, ServicoConectores,
};
use nucleo_conectores::mcp_cliente::{ClienteMcp, OpcoesClienteMcp};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use serde_json::json;
use sqlx::SqlitePool;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MESTRA: &str = "chave-mestra-de-teste-do-cofre-http-com-32-bytes-ou-mais";
const VALOR: &str = "valor-de-teste-cofre-http-0123456789abcdef";
const ANA: &str = "ana@exemplo.invalid";
/// Id da conta (`auth_contas.pessoa`), diferente do e-mail: o cofre grava este, a conversa o e-mail.
const PESSOA_ANA: &str = "ana";

struct DnsPublico;
impl ResolvedorDns for DnsPublico {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

/// Liga qualquer destino ao servidor local (o "TLS" do teste é TCP puro).
struct ConectorLocal(u16);
impl ConectorTransporte for ConectorLocal {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _t: Duration) -> FutConectar<'a> {
        let porta = self.0;
        Box::pin(async move {
            let s = TcpStream::connect(("127.0.0.1", porta))
                .await
                .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
            Ok(Box::new(s) as Box<dyn FluxoHttp>)
        })
    }
}

fn escapar_u00xx_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str(r"\u0022"),
            '\\' => out.push_str(r"\u005c"),
            _ => out.push(c),
        }
    }
    out
}

/// Servidor de teste: guarda cada requisição crua; `/volta` responde 302, rotas específicas
/// testam variantes de escape JSON / `text/plain`, e o resto devolve JSON com o `Authorization`
/// recebido.
async fn servidor() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let vistos = Arc::new(Mutex::new(Vec::new()));
    let v2 = Arc::clone(&vistos);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let v3 = Arc::clone(&v2);
            tokio::spawn(async move {
                let req = ler_requisicao(&mut s).await;
                let auth = req
                    .lines()
                    .find_map(|l| l.strip_prefix("Authorization: "))
                    .unwrap_or("")
                    .to_owned();
                let resp = if req.starts_with("GET /volta ") {
                    "HTTP/1.1 302 Found\r\nLocation: https://outro.exemplo.net/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else if req.starts_with("GET /json-u0022 ") {
                    let esc = escapar_u00xx_json(&auth);
                    let corpo = format!(r#"{{"ok":true,"eco":"{esc}"}}"#);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else if req.starts_with("GET /json-chave ") {
                    let corpo = json!({ auth.clone(): auth }).to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else if req.starts_with("GET /text-plain ") {
                    let corpo = format!("eco={auth}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else if req.starts_with("GET /text-json-escapado ") {
                    let json_literal = json!({ "eco": auth }).to_string();
                    let corpo = format!("log={json_literal}");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else if req.starts_with("GET /text-json-valido-u0022 ") {
                    let esc = escapar_u00xx_json(&auth);
                    let corpo = format!(r#"{{"ok":true,"eco":"{esc}"}}"#);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                } else {
                    let corpo = json!({ "ok": true, "eco": auth }).to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    )
                };
                v3.lock().unwrap().push(req);
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (porta, vistos)
}

/// Lê cabeçalho e corpo (pelo `Content-Length`), que podem chegar em escritas separadas.
async fn ler_requisicao(s: &mut TcpStream) -> String {
    let mut tudo = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        tudo.extend_from_slice(&buf[..n]);
        let texto = String::from_utf8_lossy(&tudo).into_owned();
        if let Some(fim) = texto.find("\r\n\r\n") {
            let tamanho = texto[..fim]
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if tudo.len() >= fim + 4 + tamanho {
                break;
            }
        }
    }
    String::from_utf8_lossy(&tudo).into_owned()
}

struct Amb {
    _dir: TempDir,
    svc: ServicoConectores,
    n: SqlitePool,
    ev: SqlitePool,
    vistos: Arc<Mutex<Vec<String>>>,
    conv: ConversaConector,
    ana: PessoaConector,
}

async fn amb(com_transporte: bool, alvos: &[&str]) -> Amb {
    amb_com_valor(com_transporte, VALOR, alvos).await
}

async fn amb_com_valor(com_transporte: bool, valor_chave: &str, alvos: &[&str]) -> Amb {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let n = conj.nucleo.pool.clone();
    let cofre = Arc::new(Cofre::novo(MESTRA));
    let (porta, vistos) = servidor().await;
    let mut svc = ServicoConectores::novo(
        n.clone(),
        conj.eventos.pool.clone(),
        None,
        Arc::clone(&cofre),
        Arc::new(ClienteMcp::novo(OpcoesClienteMcp::default())),
        Vec::new(),
        None,
        None,
    );
    if com_transporte {
        svc = svc.com_transporte_http(Arc::new(DnsPublico), Arc::new(ConectorLocal(porta)));
    }
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Ana', 'usuario', 'oidc', 1, 1)",
    )
    .bind(PESSOA_ANA)
    .bind(ANA)
    .execute(&n)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cofres_externos \
            (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
             cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cofre-ana', 'cofre-ana', 'local_hkdf', 'pessoal', ?1, 100, NULL, 'nao_testado', \
                 '[]', ?1, 1, 1, '\"etag-fixo\"')",
    )
    .bind(PESSOA_ANA)
    .execute(&n)
    .await
    .unwrap();
    let repo = RepositorioC5::novo(n.clone(), conj.eventos.pool.clone());
    let mut ctx = ContextoAutorizacaoC5::admin_valido(false);
    ctx.papel_conta = PapelConta::Membro;
    let k = repo
        .salvar_chave_cofre(
            &ctx,
            PESSOA_ANA,
            true,
            &cofre,
            &PedidoSalvarChave {
                nome: "API_EXEMPLO".into(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some(PESSOA_ANA.into()),
                cofre_id: "cofre-ana".into(),
                valor: valor_chave.into(),
                servico: "exemplo".into(),
                finalidade: "teste".into(),
                expira_em: None,
            },
            1,
        )
        .await
        .unwrap();
    repo.definir_modelo_item(
        PESSOA_ANA,
        PapelConta::Membro,
        &k.id,
        &ModeloItemCofre {
            tipo: TipoItemCofre::Api,
            uso: UsoItemCofre::Intermediado,
            alvos: alvos.iter().map(|a| (*a).to_owned()).collect(),
            area_id: None,
        },
        1,
    )
    .await
    .unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, estado, orquestrada, area_trabalho, \
         criado_em, atualizado_em) VALUES (?1, 'claude', 's-1', 'c', 'ativa', 0, 'trabalho', 1, 1) \
         RETURNING id",
    )
    .bind(ANA)
    .fetch_one(&n)
    .await
    .unwrap();
    Amb {
        _dir: dir,
        svc,
        n,
        ev: conj.eventos.pool.clone(),
        vistos,
        conv: ConversaConector {
            id,
            email: ANA.into(),
            funcionario_id: None,
            agente: "claude".into(),
            sessao: Some("s-1".into()),
            cwd: "/srv".into(),
        },
        ana: PessoaConector {
            email: ANA.into(),
            nome: "Ana".into(),
            via: "chat".into(),
        },
    }
}

fn pedido(url: &str) -> PedidoHttpCofre {
    serde_json::from_value(json!({ "url": url, "chave": "API_EXEMPLO" })).unwrap()
}

#[tokio::test]
async fn chave_vai_no_cabecalho_e_nunca_volta_ao_agente() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let r = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("https://api.exemplo.com/v1/eu"))
        .await
        .unwrap();
    assert_eq!(r["status"], 200);
    assert_eq!(r["_fonte"], "http:api.exemplo.com");
    assert_eq!(r["dados"]["ok"], true);
    let texto = r.to_string();
    assert!(!texto.contains(VALOR), "o valor voltou ao agente");
    let vistos = a.vistos.lock().unwrap().clone();
    assert_eq!(vistos.len(), 1);
    assert!(vistos[0].starts_with("GET /v1/eu HTTP/1.1\r\n"));
    assert!(vistos[0].contains(&format!("Authorization: Bearer {VALOR}\r\n")));
    assert!(
        !vistos[0].contains("Content-Type:"),
        "GET sem corpo não manda Content-Type"
    );

    // Uso auditado, sem valor no registro.
    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT resultado, detalhes_json FROM auditoria_c5 WHERE acao = 'usar_agente'",
    )
    .fetch_all(&a.ev)
    .await
    .unwrap();
    assert_eq!(linhas.len(), 1);
    assert_eq!(linhas[0].0, "resolvida");
    assert!(!linhas[0].1.contains(VALOR));
}

#[tokio::test]
async fn origem_fora_dos_alvos_e_recusada_sem_conectar() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let e = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("https://outro.exemplo.net/x"))
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    assert!(a.vistos.lock().unwrap().is_empty());
    assert!(!e.mensagem.contains(VALOR));
}

#[tokio::test]
async fn so_https_e_so_a_dona_da_conversa() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let e = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("http://api.exemplo.com/x"))
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
    let bia = PessoaConector {
        email: "bia@exemplo.invalid".into(),
        nome: "Bia".into(),
        via: "chat".into(),
    };
    let e = a
        .svc
        .http_intermediado(&bia, &a.conv, pedido("https://api.exemplo.com/x"))
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    assert!(a.vistos.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sem_transporte_responde_501() {
    let a = amb(false, &["https://api.exemplo.com"]).await;
    let e = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("https://api.exemplo.com/x"))
        .await
        .unwrap_err();
    assert_eq!(e.status, 501);
}

#[tokio::test]
async fn redirecionamento_nao_e_seguido() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let r = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("https://api.exemplo.com/volta"))
        .await
        .unwrap();
    assert_eq!(r["status"], 302);
    assert!(r["aviso"].is_string());
    assert_eq!(
        a.vistos.lock().unwrap().len(),
        1,
        "seguiu o redirecionamento"
    );
}

#[tokio::test]
async fn post_com_cabecalho_proprio_e_corpo_json() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let p: PedidoHttpCofre = serde_json::from_value(json!({
        "url": "https://api.exemplo.com/v1/itens",
        "chave": "API_EXEMPLO",
        "metodo": "post",
        "cabecalho": "X-Api-Key",
        "corpo": { "nome": "x" },
        "cabecalhos": { "X-Teste": "1" },
    }))
    .unwrap();
    let r = a.svc.http_intermediado(&a.ana, &a.conv, p).await.unwrap();
    assert_eq!(r["status"], 200);
    let req = a.vistos.lock().unwrap()[0].clone();
    assert!(req.starts_with("POST /v1/itens HTTP/1.1\r\n"));
    assert!(
        req.contains(&format!("X-Api-Key: {VALOR}\r\n")),
        "sem prefixo fora de Authorization"
    );
    assert!(req.contains("X-Teste: 1\r\n"));
    assert!(req.contains("Content-Type: application/json\r\n"));
    assert!(req.ends_with("{\"nome\":\"x\"}"));

    // O cabeçalho da chave não pode vir repetido nos extras.
    let p: PedidoHttpCofre = serde_json::from_value(json!({
        "url": "https://api.exemplo.com/v1/itens",
        "chave": "API_EXEMPLO",
        "cabecalhos": { "authorization": "Bearer outro" },
    }))
    .unwrap();
    let e = a
        .svc
        .http_intermediado(&a.ana, &a.conv, p)
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
}

#[tokio::test]
async fn item_sem_nome_liberado_e_404() {
    let a = amb(true, &["https://api.exemplo.com"]).await;
    let p: PedidoHttpCofre = serde_json::from_value(json!({
        "url": "https://api.exemplo.com/x",
        "chave": "OUTRA_CHAVE",
    }))
    .unwrap();
    let e = a
        .svc
        .http_intermediado(&a.ana, &a.conv, p)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404);
}

#[tokio::test]
async fn pedir_chave_cria_pedido_para_a_pessoa_da_conversa() {
    let a = amb(true, &[]).await;
    let r = a
        .svc
        .pedir_chave_pelo_agente(
            &a.ana,
            &a.conv,
            PedidoChaveAgente {
                nome: "NOVA_API".into(),
                servico: "exemplo".into(),
                pra: "listar pedidos".into(),
                onde: None,
                tipo: None,
                uso: None,
                alvos: None,
                campos: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(r["nome"], "NOVA_API");
    let pedido = r["pedido"].as_str().unwrap().to_owned();
    let (alvo, sessao): (String, String) =
        sqlx::query_as("SELECT pessoa_alvo, sessao_id FROM chaves_pedidos WHERE id = ?1")
            .bind(&pedido)
            .fetch_one(&a.n)
            .await
            .unwrap();
    assert_eq!(alvo, PESSOA_ANA);
    assert_eq!(sessao, format!("conversa:{}", a.conv.id));
}

/// F12 (`orq-chave`): item só intermediado não vai a processo; com `uso = processo` abre para o
/// nome do executável e a auditoria guarda `processo:<executável>`, sem valor.
#[tokio::test]
async fn processo_so_com_uso_processo_e_auditado() {
    let a = amb(false, &["https://api.exemplo.com"]).await;
    let e = a
        .svc
        .abrir_para_processo(&a.ana, &a.conv, "API_EXEMPLO", "gh")
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    assert!(!e.mensagem.contains(VALOR));

    let chave_id: String =
        sqlx::query_scalar("SELECT id FROM chaves_cofre WHERE nome = 'API_EXEMPLO'")
            .fetch_one(&a.n)
            .await
            .unwrap();
    RepositorioC5::novo(a.n.clone(), a.ev.clone())
        .definir_modelo_item(
            PESSOA_ANA,
            PapelConta::Membro,
            &chave_id,
            &ModeloItemCofre {
                tipo: TipoItemCofre::Env,
                uso: UsoItemCofre::Processo,
                alvos: Vec::new(),
                area_id: None,
            },
            2,
        )
        .await
        .unwrap();
    let valor = a
        .svc
        .abrir_para_processo(&a.ana, &a.conv, "API_EXEMPLO", "gh")
        .await
        .unwrap();
    assert_eq!(valor.as_str(), VALOR);

    // Caminho no lugar do nome do executável: recusado.
    let e = a
        .svc
        .abrir_para_processo(&a.ana, &a.conv, "API_EXEMPLO", "/usr/bin/gh")
        .await
        .unwrap_err();
    assert_eq!(e.status, 400);
    // Outra pessoa não abre pela conversa da Ana.
    let bia = PessoaConector {
        email: "bia@exemplo.invalid".into(),
        nome: "Bia".into(),
        via: "motor".into(),
    };
    assert_eq!(
        a.svc
            .abrir_para_processo(&bia, &a.conv, "API_EXEMPLO", "gh")
            .await
            .unwrap_err()
            .status,
        403
    );

    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT resultado, detalhes_json FROM auditoria_c5 WHERE acao = 'usar_agente' \
         ORDER BY rowid",
    )
    .fetch_all(&a.ev)
    .await
    .unwrap();
    let resultados: Vec<&str> = linhas.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(resultados, vec!["negada", "resolvida", "negada"]);
    assert!(linhas[1].1.contains("processo:gh"), "{}", linhas[1].1);
    assert!(linhas.iter().all(|l| !l.1.contains(VALOR)));
}

#[tokio::test]
async fn segredo_com_aspas_e_barra_nao_vaza_em_json_ou_text_plain() {
    let seg = r#"segredo-"com"-barra\e-aspas"#;
    let a = amb_com_valor(true, seg, &["https://api.exemplo.com"]).await;

    // 1. JSON padrão (`\"` e `\\` escapados no payload HTTP) não vaza em `dados` (valor e chave).
    let r_json = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/json-chave"),
        )
        .await
        .unwrap();
    let txt_json = r_json.to_string();
    assert!(!txt_json.contains(seg), "vazou em dados: {txt_json}");
    assert!(
        txt_json.contains("[SEGREDO_REDIGIDO:API_EXEMPLO]"),
        "{txt_json}"
    );

    // 2. JSON com escapes Unicode (`\u0022` e `\u005c`) não vaza em `dados`.
    let r_u = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/json-u0022"),
        )
        .await
        .unwrap();
    let txt_u = r_u.to_string();
    assert!(!txt_u.contains(seg), "vazou com \\u0022/\\u005c: {txt_u}");
    assert_eq!(r_u["dados"]["eco"], "Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]");

    // 3a. `text/plain` cru com `"` e `\` é redigido em `corpo`.
    let r_txt = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/text-plain"),
        )
        .await
        .unwrap();
    let corpo_txt = r_txt["corpo"].as_str().unwrap();
    assert!(!corpo_txt.contains(seg), "vazou em text/plain: {corpo_txt}");
    assert_eq!(corpo_txt, "eco=Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]");

    // 3b. `text/plain` não-JSON contendo trecho JSON-escapado é redigido em `corpo`.
    let r_txt_esc = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/text-json-escapado"),
        )
        .await
        .unwrap();
    let corpo_esc = r_txt_esc["corpo"].as_str().unwrap();
    assert!(!corpo_esc.contains(seg), "vazou cru: {corpo_esc}");
    assert!(
        !corpo_esc.contains(r#"segredo-\"com\"-barra\\e-aspas"#),
        "vazou JSON-escapado em text/plain: {corpo_esc}"
    );
    assert!(
        corpo_esc.contains("[SEGREDO_REDIGIDO:API_EXEMPLO]"),
        "{corpo_esc}"
    );

    // 3c. `text/plain` que na verdade é JSON válido com `\u0022`/`\u005c` também é redigido em `corpo`.
    let r_txt_u = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/text-json-valido-u0022"),
        )
        .await
        .unwrap();
    let corpo_u = r_txt_u["corpo"].as_str().unwrap();
    assert!(
        !corpo_u.contains(seg),
        "vazou em text/plain JSON: {corpo_u}"
    );
    assert!(
        corpo_u.contains("Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]"),
        "{corpo_u}"
    );
}

#[tokio::test]
async fn segredo_curto_5_bytes_em_orq_http_e_redigido_em_dados_e_corpo() {
    let seg_curto = r#"ab"cd"#;
    assert_eq!(seg_curto.len(), 5);
    let a = amb_com_valor(true, seg_curto, &["https://api.exemplo.com"]).await;

    // JSON (`application/json`) -> `dados`
    let r_dados = a
        .svc
        .http_intermediado(&a.ana, &a.conv, pedido("https://api.exemplo.com/v1/eco"))
        .await
        .unwrap();
    assert_eq!(
        r_dados["dados"]["eco"],
        "Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]"
    );
    assert!(!r_dados.to_string().contains(seg_curto));

    // JSON com `\u0022` -> `dados`
    let r_u = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/json-u0022"),
        )
        .await
        .unwrap();
    assert_eq!(r_u["dados"]["eco"], "Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]");
    assert!(!r_u.to_string().contains(seg_curto));

    // `text/plain` cru -> `corpo`
    let r_corpo = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/text-plain"),
        )
        .await
        .unwrap();
    assert_eq!(
        r_corpo["corpo"],
        "eco=Bearer [SEGREDO_REDIGIDO:API_EXEMPLO]"
    );

    // `text/plain` com JSON escapado -> `corpo`
    let r_corpo_esc = a
        .svc
        .http_intermediado(
            &a.ana,
            &a.conv,
            pedido("https://api.exemplo.com/text-json-escapado"),
        )
        .await
        .unwrap();
    let corpo_esc = r_corpo_esc["corpo"].as_str().unwrap();
    assert!(!corpo_esc.contains(seg_curto), "{corpo_esc}");
    assert!(!corpo_esc.contains(r#"ab\"cd"#), "{corpo_esc}");
    assert!(
        corpo_esc.contains("[SEGREDO_REDIGIDO:API_EXEMPLO]"),
        "{corpo_esc}"
    );
}

#[tokio::test]
async fn buscar_proton_e_pedir_chave_retornam_sugestoes_somente_metadados() {
    #[derive(Debug)]
    struct FakeProtonNatura;
    impl nucleo_arquivos_eventos::c5::cofre_externo::ResolvedorCofreExterno for FakeProtonNatura {
        fn testar_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton,
        > {
            Box::pin(async {
                Ok(
                    nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton {
                        ok: true,
                        cli_encontrado: true,
                        cli_versao: Some("1.0".to_owned()),
                        cofres: vec![
                            nucleo_arquivos_eventos::c5::cofre_externo::CofreProtonResumo {
                                share_id: "shr_p".to_owned(),
                                nome: "Personal".to_owned(),
                            },
                        ],
                        detalhe: "ok".to_owned(),
                    },
                )
            })
        }

        fn listar_itens_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            Vec<nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo>,
        > {
            Box::pin(async {
                Ok(vec![
                    nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                        item_id: "it_natura".to_owned(),
                        share_id: "shr_p".to_owned(),
                        cofre: "Personal".to_owned(),
                        titulo: "login.natura.net".to_owned(),
                        tipo: "login".to_owned(),
                        urls: vec![],
                        campos: vec![
                            "password".to_owned(),
                            "username".to_owned(),
                            "totp".to_owned(),
                        ],
                    },
                    nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                        item_id: "it_outro".to_owned(),
                        share_id: "shr_p".to_owned(),
                        cofre: "Personal".to_owned(),
                        titulo: "github.com".to_owned(),
                        tipo: "login".to_owned(),
                        urls: vec!["https://github.com".to_owned()],
                        campos: vec!["password".to_owned()],
                    },
                ])
            })
        }

        fn resolver_referencia_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
            _referencia: &'a nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<'a, zeroize::Zeroizing<String>>
        {
            Box::pin(async { Ok(zeroize::Zeroizing::new("NAO_EXPOR".to_owned())) })
        }

        fn criar_item_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
            _titulo: &'a str,
            _campo: &'a str,
            _valor: &'a str,
            _nota: &'a str,
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
        > {
            Box::pin(async {
                nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass::parsear(
                    "pass://Personal/fake/secret",
                )
            })
        }
    }

    let a = amb(true, &[]).await;
    let fake: Arc<dyn nucleo_arquivos_eventos::c5::cofre_externo::ResolvedorCofreExterno> =
        Arc::new(FakeProtonNatura);
    let repo =
        RepositorioC5::novo(a.n.clone(), a.ev.clone()).com_resolvedor_externo(Arc::clone(&fake));
    let cofre = Cofre::novo(MESTRA);
    repo.criar_cofre(
        &ContextoAutorizacaoC5::admin_valido(true),
        PESSOA_ANA,
        true,
        &cofre,
        &nucleo_arquivos_eventos::c5::repositorio::PedidoCriarCofre {
            nome: "Proton Pass".to_owned(),
            provedor: nucleo_arquivos_eventos::c5::repositorio::ProvedorCofre::ProtonPass,
            escopo: nucleo_arquivos_eventos::c5::repositorio::EscopoCofreC5::Time,
            prioridade: 50,
            credencial: Some(
                "pst_cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc::teste"
                    .to_owned(),
            ),
            cofres_visiveis: vec![],
            lista_acesso: vec![],
        },
        Some(true),
        10,
    )
    .await
    .unwrap();

    let svc = a.svc.com_resolvedor_externo(fake);

    let busca = svc
        .buscar_proton_para_agente(
            &a.ana,
            &a.conv,
            nucleo_conectores::conectores::PedidoBuscarProtonAgente {
                termo: "natura".to_owned(),
                limite: Some(5),
            },
        )
        .await
        .unwrap();
    assert_eq!(busca["total"], 1);
    assert_eq!(
        busca["itens"][0]["referencia_sugerida"],
        "pass://Personal/login.natura.net/password"
    );
    assert!(!busca.to_string().contains("NAO_EXPOR"));

    let pedido = svc
        .pedir_chave_pelo_agente(
            &a.ana,
            &a.conv,
            PedidoChaveAgente {
                nome: "NATURA_CONSULTORIA_SENHA".into(),
                servico: "Natura · Consultoria de Beleza (login.natura.net)".into(),
                pra: "Entrar no painel da consultora sem a senha passar pelo agente.".into(),
                onde: Some("Tipo Senha, com alvo https://login.natura.net.".into()),
                tipo: Some(TipoItemCofre::Senha),
                uso: Some(UsoItemCofre::Intermediado),
                alvos: Some(vec!["https://login.natura.net".into()]),
                campos: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(pedido["nome"], "NATURA_CONSULTORIA_SENHA");
    assert_eq!(pedido["tipo"], "senha");
    assert_eq!(pedido["alvos"], serde_json::json!(["https://login.natura.net"]));
    assert_eq!(pedido["campos"].as_array().unwrap().len(), 3);
    assert_eq!(
        pedido["sugestoes_proton"][0]["referencia_sugerida"],
        "pass://Personal/login.natura.net/password"
    );
    assert!(!pedido.to_string().contains("NAO_EXPOR"));
}
