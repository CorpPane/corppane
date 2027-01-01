//! Suíte de integração da troca inline de agente/modelo (Fase 1 + Fase 2, pedido #106567):
//! - `GET /api/v1/sessoes/{sessao}/agentes`
//! - `POST /api/v1/sessoes/{sessao}/trocar-agente` (mesmo provedor, troca livre, fila em turno,
//!   retomada hibernada com delta, fallback automático, `409 troca.segundo_plano_ativo`,
//!   `409 troca.modo_incompativel`, rejeição de campos desconhecidos como `orcamento`)
//! - `DELETE /api/v1/sessoes/{sessao}/trocar-agente` (cancelamento e `409 troca.ja_aplicada`)
//! - Timeline unificada em `/eventos` com eventos sintéticos `thread.troca_*`
//! - Anti split-brain: sessão hibernada nunca acorda por recuperação/espera/envio antigo.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod z14_comum;

use serde_json::{Value, json};
use servico::agentes_contas::processar_eventos_lote_no;
use servico::agentes_limites::{
    processar_esperas_limite_vencidas, recuperar_sessoes_paradas_no_limite,
};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use z14_comum::abrir_dominio;

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOK_ANA: &str = "tok-ti-ana-0123456789abcdef";
const TOK_SRV: &str = "tok-ti-srv-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn codigo(&self) -> String {
        self.json()["erro"]["codigo"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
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

async fn req_raw(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: &str,
    extra_hdrs: &[(&str, &str)],
    corpo: Option<&Value>,
) -> Resp {
    let corpo_str = corpo.map(|v| v.to_string()).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Authorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\nContent-Length: {}\r\n",
        dados.len()
    );
    for (k, v) in extra_hdrs {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if !dados.is_empty() {
        s.push_str("Content-Type: application/json\r\n");
    }
    s.push_str("\r\n");
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(dados).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cabeca.contains("transfer-encoding: chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

async fn req_acao_com(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: &str,
    corpo: Option<&Value>,
) -> Resp {
    let idem = util::novo_id("idk").unwrap();
    let mut hdrs = vec![("X-Nucleo-Acao", "1")];
    if metodo != "GET" {
        hdrs.push(("Idempotency-Key", idem.as_str()));
    }
    req_raw(porta, metodo, caminho, tok, &hdrs, corpo).await
}

async fn req_acao(porta: u16, metodo: &str, caminho: &str, corpo: Option<&Value>) -> Resp {
    req_acao_com(porta, metodo, caminho, TOK_ANA, corpo).await
}

struct Ambiente {
    porta: u16,
    srv: Arc<Srv>,
    _nucleo: Arc<NucleoDominio>,
    pasta_trabalho: String,
    _dir: tempfile::TempDir,
    seq_no: AtomicUsize,
}

impl Ambiente {
    async fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        let raiz = std::fs::canonicalize(&raiz).unwrap();
        let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();

        let cfg = Config {
            pasta_dados: pasta_srv.clone(),
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: pasta_srv.join("dummy.crt"),
            chave_tls: pasta_srv.join("dummy.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 15,
            prazo_abrir_s: 30,
            token: vec![
                Token {
                    resumo: format!("sha256:{}", sha256_hex(TOK_ANA)),
                    pessoa: "ana@exemplo.com".to_owned(),
                    nome: "Ana".to_owned(),
                    papel: Papel::Usuario,
                    tipo_ator: TipoAtor::Pessoa,
                    escopos: Vec::new(),
                },
                Token {
                    resumo: format!("sha256:{}", sha256_hex(TOK_SRV)),
                    pessoa: "ana@exemplo.com".to_owned(),
                    nome: "Servico Ana".to_owned(),
                    papel: Papel::Usuario,
                    tipo_ator: TipoAtor::Servico,
                    escopos: Vec::new(),
                },
            ],
            origens_permitidas: vec![ORIGEM_OK.to_owned()],
            limites: Limites {
                escritas_por_minuto: 500,
                aberturas_por_minuto: 200,
                ..Limites::default()
            },
            proxy_confiavel: None,
            tls_consumo: None,
            servidor_ferramentas: Vec::new(),
            introspeccao_resumo: None,
            validade_credencial_s: 600,
            retencao: Retencao::default(),
            pasta_ativos: None,
            raiz_areas: Some(raiz.clone()),
            raizes_proibidas_extras: Vec::new(),
            area_padrao: Some("trabalho".to_owned()),
            area: vec![AreaConfig {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("trabalho"),
                cor: "azul".to_owned(),
                arquivada: false,
                membros: vec!["ana@exemplo.com".to_owned()],
            }],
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

        let srv = Srv::novo(cfg).unwrap();
        let pool = srv.banco.pool_nucleo();
        let agora = util::agora_unix();
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
             VALUES ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'usuario', 'completo', 'local', 'ativa', ?1, ?2, ?2) \
             ON CONFLICT(pessoa) DO NOTHING",
        )
        .bind(HASH_SENHA_DEMO)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        let nucleo = abrir_dominio(&srv, &["ana@exemplo.com"]).await;
        let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = l.local_addr().unwrap().port();
        let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
        });

        Self {
            porta,
            srv,
            _nucleo: nucleo,
            pasta_trabalho,
            _dir: dir,
            seq_no: AtomicUsize::new(1),
        }
    }

    async fn registrar_no(
        &self,
        no_id: &str,
        agentes_estado: Value,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste-ti",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": "ana@exemplo.com",
            "autorizados": ["ana@exemplo.com"],
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "ana",
            "criado_em": util::agora(),
            "ultimo_no_estado": {
                "politica": { "valida": true },
                "agentes": agentes_estado,
            },
        });
        self.srv.banco.gravar(NOS, no_id, &reg).unwrap();
        servico::agentes_contas::garantir_no_em_nos_usuarios_so(&self.srv, no_id)
            .await
            .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let (_ftx, frx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: no_id.to_owned(),
            geracao: 1,
            saida: tx,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        });
        travar(&self.srv.conexoes).insert(no_id.to_owned(), con.clone());

        let log = Arc::new(Mutex::new(Vec::new()));
        let log_c = log.clone();
        let con_c = con.clone();
        tokio::spawn(async move {
            let _keep = _ftx;
            while let Some(msg) = rx.recv().await {
                if let Saida::Texto(txt) = msg
                    && let Ok(v) = serde_json::from_str::<Value>(&txt)
                {
                    log_c.lock().unwrap().push(v.clone());
                    let id = v["id"].as_str().unwrap_or_default().to_owned();
                    let nome = v["nome"].as_str().unwrap_or_default();
                    let resp_body = handler(nome, &v["dados"]);
                    let envelope = if resp_body.get("ok").is_some() {
                        let mut e = resp_body;
                        e["v"] = json!(1);
                        e["tipo"] = json!("resposta");
                        e["id"] = json!(id);
                        e
                    } else {
                        json!({
                            "v": 1,
                            "tipo": "resposta",
                            "id": id,
                            "ok": true,
                            "resultado": resp_body,
                        })
                    };
                    if let Some(p) = travar(&con_c.pendentes).remove(&id) {
                        let _ = p.resposta.send(envelope);
                    }
                }
            }
        });
        log
    }

    async fn emitir_evento(&self, no_id: &str, mut ev: Value) -> u64 {
        let seq = self.seq_no.fetch_add(1, Ordering::SeqCst) as u64;
        ev["epoca"] = json!("ep-ti");
        ev["seq"] = json!(seq);
        ev["hora"] = json!(util::agora());
        let no_s = no_id.to_owned();
        let gravados = self
            .srv
            .banco
            .gravar_lote_e_estado(no_id, &[ev], |tx, grav| {
                let mut no_reg: servico::canal::No = servico::banco::ler(tx, NOS, &no_s)?.unwrap();
                for g in grav {
                    let _ = servico::projecao::aplicar(
                        tx,
                        &mut no_reg,
                        &g.envelope,
                        Some(g.evento_id),
                        None,
                    )?;
                }
                servico::banco::gravar(tx, NOS, &no_s, &no_reg)?;
                Ok(())
            })
            .unwrap();
        let aceitos: Vec<Value> = gravados.iter().map(|g| g.envelope.clone()).collect();
        processar_eventos_lote_no(&self.srv, no_id, &aceitos).await;
        gravados.first().map_or(0, |g| g.evento_id)
    }

    fn semear_sessao(&self, sessao_id: &str, no_id: &str, agente: &str, modo_classe: &str) {
        let s = json!({
            "sessao": sessao_id,
            "no": no_id,
            "dono_sessao": "ana@exemplo.com",
            "area": "trabalho",
            "pasta": self.pasta_trabalho,
            "estado": "livre",
            "agente": agente,
            "modo": { "classe": modo_classe },
            "modelo": if agente == "claude" { "claude-sonnet-4-6" } else { "gpt-5.4" },
            "esforco": "high",
            "titulo": "Implementar troca inline",
            "turno": null,
            "fila": null,
            "criada_em": util::agora(),
            "ultima_atividade": util::agora(),
        });
        let mut ultimo_err = None;
        for _ in 0..10 {
            match self.srv.banco.gravar(SESSOES, sessao_id, &s) {
                Ok(()) => return,
                Err(e) if e.contains("database is locked") => {
                    ultimo_err = Some(e);
                    std::thread::sleep(Duration::from_millis(30));
                }
                Err(e) => panic!("semear_sessao falhou: {e}"),
            }
        }
        panic!("semear_sessao falhou após retentativas: {ultimo_err:?}");
    }
}

fn agentes_no_padrao() -> Value {
    json!([
        {
            "agente": "claude",
            "instalado": true,
            "versao": "2.4.1",
            "modelos": [
                { "id": "claude-sonnet-4-6", "nome": "Sonnet 4.6", "esforcos": ["low", "medium", "high", "max"] },
                { "id": "claude-opus-4-6", "nome": "Opus 4.6", "esforcos": ["medium", "high", "max"] }
            ]
        },
        {
            "agente": "codex",
            "instalado": true,
            "versao": "0.18.0",
            "modelos": [
                { "id": "gpt-5.4", "nome": "GPT-5.4", "esforcos": ["low", "medium", "high", "xhigh"] }
            ]
        },
        {
            "agente": "grok",
            "instalado": true,
            "versao": "1.0.0",
            "modelos": [{ "id": "grok-4", "nome": "Grok 4" }]
        },
        {
            "agente": "deepseek",
            "instalado": false
        }
    ])
}

#[tokio::test]
async fn catalogo_agentes_rejeita_campo_orcamento_e_delega_mesmo_provedor() {
    let amb = Ambiente::novo().await;
    let log = amb
        .registrar_no("no-ti-1", agentes_no_padrao(), |nome, dados| match nome {
            "sessao.definir" => json!({
                "sessao": dados["sessao"],
                "modelo": dados["modelo"],
                "esforco": dados["esforco"],
            }),
            _ => json!({}),
        })
        .await;
    amb.semear_sessao("s-ti-1", "no-ti-1", "claude", "aceita_edicoes");

    // 1. GET /agentes retorna catálogo contextual completo.
    let r_cat = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-ti-1/agentes",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(
        r_cat.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_cat.corpo)
    );
    let j = r_cat.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["agente_atual"], "claude");
    assert_eq!(j["modo_canonico"], "aceita_edicoes");
    assert_eq!(j["em_turno"], false);
    assert_eq!(j["segundo_plano_ativo"], false);
    let provs = j["provedores"].as_array().unwrap();
    let p_codex = provs.iter().find(|p| p["agente"] == "codex").unwrap();
    assert_eq!(p_codex["instalado"], true);
    assert_eq!(p_codex["disponivel"], true);
    assert_eq!(p_codex["retoma_sessao"], false);
    assert_eq!(p_codex["modelos"][0]["valor"], "gpt-5.4");
    let p_ds = provs.iter().find(|p| p["agente"] == "deepseek").unwrap();
    assert_eq!(p_ds["instalado"], false);
    assert_eq!(p_ds["disponivel"], false);
    assert_eq!(p_ds["motivo_indisponivel"], "nao_instalado");

    // 2. Campo desconhecido `orcamento` é rejeitado (400) — orçamento é 100% interno.
    let r_bad = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-ti-1/trocar-agente",
        Some(&json!({ "agente": "codex", "orcamento": 8000 })),
    )
    .await;
    assert_eq!(r_bad.status, 400);

    // 3. Sem X-Nucleo-Acao é recusado (403).
    let r_sem_acao = req_raw(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-ti-1/trocar-agente",
        TOK_ANA,
        &[],
        Some(&json!({ "agente": "claude", "modelo": "claude-opus-4-6" })),
    )
    .await;
    assert_eq!(r_sem_acao.status, 403);

    // 4. Mesmo agente delega para `sessao.definir`.
    let r_mesmo = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-ti-1/trocar-agente",
        Some(&json!({ "agente": "claude", "modelo": "claude-opus-4-6", "esforco": "max" })),
    )
    .await;
    assert_eq!(
        r_mesmo.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_mesmo.corpo)
    );
    let jm = r_mesmo.json();
    assert_eq!(jm["resultado"]["situacao"], "trocada");
    assert_eq!(jm["resultado"]["sessao_ativa"], "s-ti-1");
    assert_eq!(jm["resultado"]["modelo"], "claude-opus-4-6");
    assert_eq!(jm["resultado"]["handoff_tokens"], 0);
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.definir" && c["dados"]["modelo"] == "claude-opus-4-6")
    );
}

#[tokio::test]
async fn troca_cross_provider_retoma_hibernada_com_delta_e_restaura_modo_canonico() {
    let amb = Ambiente::novo().await;
    let contador = Arc::new(AtomicUsize::new(0));
    let cont_c = contador.clone();
    let log = amb
        .registrar_no(
            "no-ti-2",
            agentes_no_padrao(),
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = cont_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let ag = dados["agente"].as_str().unwrap_or("x");
                    json!({
                        "sessao": format!("s-nova-{ag}-{n}"),
                        "agente": ag,
                        "modelo": dados["modelo"],
                        "esforco": dados["esforco"],
                        "modo": dados["modo"],
                    })
                }
                "sessao.definir" => json!({
                    "sessao": dados["sessao"],
                    "modo": dados["modo"],
                    "modelo": dados["modelo"],
                    "esforco": dados["esforco"],
                }),
                "sessao.enviar" => json!({
                    "sessao": dados["sessao"],
                    "aceito": true,
                }),
                _ => json!({}),
            },
        )
        .await;

    // Sessão inicial em Claude com `modo_canonico = automatico` (Codex não tem `automatico`, rebaixa para `aceita_edicoes`).
    amb.semear_sessao("s-cl-1", "no-ti-2", "claude", "automatico");
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-cl-1",
            "nome": "turno.inicio",
            "dados": { "turno": "t1", "origem": "pessoa", "pedido": { "texto": "PEDIDO_INICIAL_CLAUDE_1" } }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-cl-1",
            "nome": "ferramenta",
            "dados": {
                "chamada": "cmd-1",
                "tipo": "executar",
                "titulo": "cargo test -p servico",
                "estado": "concluida",
                "exit_code": 0,
                "conteudo": [{ "tipo": "saida_comando", "cauda": "STDOUT_BRUTO_NAO_PODE_VAZAR" }]
            }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-cl-1",
            "nome": "mensagem.pedaco",
            "dados": { "de": "agente", "mensagem": "m1", "texto": "RESPOSTA_INICIAL_CLAUDE" }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-cl-1",
            "nome": "turno.fim",
            "dados": { "turno": "t1", "motivo": "fim" }
        }),
    )
    .await;

    // 1. Troca Claude -> Codex: rebaixa modo `automatico -> aceita_edicoes`, hiberna `s-cl-1`, envia handoff P0–P4.
    let r1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-cl-1/trocar-agente",
        Some(&json!({ "agente": "codex", "modelo": "gpt-5.4", "esforco": "max" })),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let j1 = r1.json();
    let res1 = &j1["resultado"];
    assert_eq!(res1["situacao"], "trocada");
    assert_eq!(res1["sessao_anterior"], "s-cl-1");
    assert_eq!(res1["sessao_ativa"], "s-nova-codex-1");
    assert_eq!(res1["modo_canonico"], "automatico");
    assert_eq!(res1["modo_efetivo"], "aceita_edicoes");
    assert_eq!(res1["rebaixou_modo"], true);
    assert_eq!(res1["retomou_sessao"], false);
    assert!(res1["handoff_tokens"].as_u64().unwrap_or(0) > 0);
    assert_eq!(res1["epoca_troca"], 1);

    {
        let cmds = log.lock().unwrap();
        let ab = cmds
            .iter()
            .find(|c| c["nome"] == "sessao.abrir" && c["dados"]["agente"] == "codex")
            .unwrap();
        let handoff_txt = ab["dados"]["primeiro_pedido"]["texto"].as_str().unwrap();
        assert!(handoff_txt.contains("<handoff-conversa versao=\"1\" tipo=\"nova\""));
        assert!(handoff_txt.contains("PEDIDO_INICIAL_CLAUDE_1"));
        assert!(handoff_txt.contains("cargo test -p servico"));
        assert!(!handoff_txt.contains("STDOUT_BRUTO_NAO_PODE_VAZAR"));
        assert_eq!(
            ab["dados"]["esforco"], "xhigh",
            "max em claude normaliza para xhigh no codex"
        );
        assert!(
            !cmds.iter().any(|c| c["nome"] == "sessao.fechar"),
            "troca inline hiberna sessão anterior em vez de fechar"
        );
    }

    // Barra lateral (`GET /api/v1/sessoes`) mostra apenas a sessão ativa da thread, escondendo a hibernada.
    let r_lista = req_raw(amb.porta, "GET", "/api/v1/sessoes", TOK_ANA, &[], None).await;
    assert_eq!(r_lista.status, 200);
    let sids_lista: Vec<String> = r_lista.json()["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["sessao"].as_str().map(str::to_owned))
        .collect();
    assert!(sids_lista.contains(&"s-nova-codex-1".to_owned()));
    assert!(!sids_lista.contains(&"s-cl-1".to_owned()));

    // Emite novo turno no Codex (delta posterior à hibernação de `s-cl-1`).
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-nova-codex-1",
            "nome": "turno.inicio",
            "dados": { "turno": "t2", "origem": "pessoa", "pedido": { "texto": "DELTA_EXCLUSIVO_CODEX" } }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-2",
        json!({
            "sessao": "s-nova-codex-1",
            "nome": "turno.fim",
            "dados": { "turno": "t2", "motivo": "fim" }
        }),
    )
    .await;

    // GET /agentes agora anuncia `retoma_sessao: true` para Claude apontando `s-cl-1`.
    let r_cat2 = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-nova-codex-1/agentes",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_cat2.status, 200);
    let p_cl = r_cat2.json()["provedores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agente"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(p_cl["retoma_sessao"], true);
    assert_eq!(p_cl["sessao_hibernada"], "s-cl-1");

    // 2. Volta Codex -> Claude: retoma `s-cl-1`, envia SOMENTE delta, e restaura `modo_canonico = automatico`!
    let r2 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-nova-codex-1/trocar-agente",
        Some(&json!({ "agente": "claude", "modelo": "claude-sonnet-4-6" })),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    let j2 = r2.json();
    let res2 = &j2["resultado"];
    assert_eq!(res2["retomou_sessao"], true);
    assert_eq!(res2["sessao_ativa"], "s-cl-1");
    assert_eq!(res2["modo_canonico"], "automatico");
    assert_eq!(res2["modo_efetivo"], "automatico");
    assert_eq!(res2["rebaixou_modo"], false);
    assert_eq!(res2["epoca_troca"], 2);

    {
        let cmds = log.lock().unwrap();
        let def_cl = cmds
            .iter()
            .find(|c| c["nome"] == "sessao.definir" && c["dados"]["sessao"] == "s-cl-1")
            .expect("deve restaurar modo via sessao.definir na retomada");
        assert_eq!(def_cl["dados"]["modo"]["classe"], "automatico");

        let env_cl = cmds
            .iter()
            .find(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-cl-1")
            .expect("deve enviar delta na sessão retomada");
        let delta_txt = env_cl["dados"]["texto"].as_str().unwrap();
        assert!(delta_txt.contains("<handoff-conversa versao=\"1\" tipo=\"delta\""));
        assert!(delta_txt.contains("DELTA_EXCLUSIVO_CODEX"));
        assert!(!delta_txt.contains("PEDIDO_INICIAL_CLAUDE_1"));
    }

    // 3. `/eventos` unifica eventos das duas sessões e inclui os dois `thread.troca_aplicada`.
    let r_ev = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-cl-1/eventos",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_ev.status, 200);
    let evs = r_ev.json()["eventos"].as_array().unwrap().clone();
    let trocas: Vec<&Value> = evs
        .iter()
        .filter(|e| e["nome"] == "thread.troca_aplicada")
        .collect();
    assert_eq!(trocas.len(), 2);
    assert_eq!(trocas[0]["dados"]["handoff"]["tipo"], "nova");
    assert_eq!(trocas[1]["dados"]["handoff"]["tipo"], "delta");
    assert_eq!(trocas[1]["dados"]["retomou_sessao"], true);
}

#[tokio::test]
async fn retomada_faz_fallback_para_nova_sessao_quando_resume_falha() {
    let amb = Ambiente::novo().await;
    let contador = Arc::new(AtomicUsize::new(0));
    let cont_c = contador.clone();
    let _log = amb
        .registrar_no("no-ti-3", agentes_no_padrao(), move |nome, dados| match nome {
            "sessao.abrir" => {
                let n = cont_c.fetch_add(1, Ordering::SeqCst) + 1;
                let ag = dados["agente"].as_str().unwrap_or("x");
                json!({ "sessao": format!("s-fb-{ag}-{n}"), "agente": ag })
            }
            "sessao.definir" if dados["sessao"] == "s-cl-fb" => json!({
                "ok": false,
                "erro": { "codigo": "sessao.nao_encontrada", "mensagem": "Sessão expirou no provedor." }
            }),
            _ => json!({}),
        })
        .await;

    amb.semear_sessao("s-cl-fb", "no-ti-3", "claude", "aceita_edicoes");
    let r1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-cl-fb/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r1.status, 200);
    let sid_codex = r1.json()["resultado"]["sessao_ativa"]
        .as_str()
        .unwrap()
        .to_owned();

    // Tenta voltar ao Claude -> `sessao.definir` falha com `sessao.nao_encontrada` -> fallback abre nova sessão!
    let r2 = req_acao(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_codex}/trocar-agente"),
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    let res2 = r2.json()["resultado"].clone();
    assert_eq!(res2["retomou_sessao"], false);
    assert_eq!(res2["motivo_fallback"], "sessao.nao_encontrada");
    assert_ne!(res2["sessao_ativa"], "s-cl-fb");

    let estado_antiga: String =
        sqlx::query_scalar("SELECT estado FROM thread_sessoes WHERE sessao_id = 's-cl-fb'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(estado_antiga, "fechada");
}

#[tokio::test]
async fn troca_enfileirada_em_turno_ativo_cancelamento_e_execucao_unica_no_turno_fim() {
    let amb = Ambiente::novo().await;
    let contador = Arc::new(AtomicUsize::new(0));
    let cont_c = contador.clone();
    let _log = amb
        .registrar_no(
            "no-ti-4",
            agentes_no_padrao(),
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = cont_c.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "sessao": format!("s-fila-codex-{n}"), "agente": dados["agente"] })
                }
                _ => json!({}),
            },
        )
        .await;

    amb.semear_sessao("s-cl-busy", "no-ti-4", "claude", "aceita_edicoes");
    amb.emitir_evento(
        "no-ti-4",
        json!({ "sessao": "s-cl-busy", "nome": "sessao.estado", "dados": { "estado": "rodando" } }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-4",
        json!({ "sessao": "s-cl-busy", "nome": "turno.inicio", "dados": { "turno": "t-busy", "origem": "pessoa", "pedido": { "texto": "Trabalhe nisso" } } }),
    )
    .await;

    // 1. Ocupada -> 202 enfileirada.
    let r_enq = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-cl-busy/trocar-agente",
        Some(&json!({ "agente": "codex", "modelo": "gpt-5.4" })),
    )
    .await;
    assert_eq!(
        r_enq.status,
        202,
        "{}",
        String::from_utf8_lossy(&r_enq.corpo)
    );
    assert_eq!(r_enq.json()["resultado"]["situacao"], "enfileirada");
    assert_eq!(
        r_enq.json()["resultado"]["troca_pendente"]["agente"],
        "codex"
    );

    // 2. DELETE cancela com 200; segunda chamada devolve 409 troca.ja_aplicada.
    let r_del = req_acao(
        amb.porta,
        "DELETE",
        "/api/v1/sessoes/s-cl-busy/trocar-agente",
        None,
    )
    .await;
    assert_eq!(r_del.status, 200);
    assert_eq!(r_del.json()["resultado"]["cancelada"], true);

    let r_del2 = req_acao(
        amb.porta,
        "DELETE",
        "/api/v1/sessoes/s-cl-busy/trocar-agente",
        None,
    )
    .await;
    assert_eq!(r_del2.status, 409);
    assert_eq!(r_del2.codigo(), "troca.ja_aplicada");

    // 3. Re-enfileira e dispara `turno.fim` (duas vezes para testar idempotência CAS).
    let r_enq2 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-cl-busy/trocar-agente",
        Some(&json!({ "agente": "codex", "modelo": "gpt-5.4" })),
    )
    .await;
    assert_eq!(r_enq2.status, 202);

    amb.emitir_evento(
        "no-ti-4",
        json!({ "sessao": "s-cl-busy", "nome": "turno.fim", "dados": { "turno": "t-busy", "motivo": "fim" } }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-4",
        json!({ "sessao": "s-cl-busy", "nome": "turno.fim", "dados": { "turno": "t-busy", "motivo": "fim" } }),
    )
    .await;

    assert_eq!(
        contador.load(Ordering::SeqCst),
        1,
        "troca enfileirada deve executar exatamente uma vez no turno.fim"
    );

    let r_det = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-cl-busy",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_det.status, 200);
    assert_eq!(r_det.json()["sessao"]["sessao_ativa"], "s-fila-codex-1");
    assert!(r_det.json()["sessao"]["troca_pendente"].is_null());
}

#[tokio::test]
async fn bloqueios_409_segundo_plano_ativo_e_modo_incompativel() {
    let amb = Ambiente::novo().await;
    let log = amb
        .registrar_no("no-ti-5", agentes_no_padrao(), |nome, dados| match nome {
            "sessao.abrir" => json!({ "sessao": "s-pos-sp-1", "agente": dados["agente"] }),
            "sessao.parar" => json!({ "parada": true }),
            _ => json!({}),
        })
        .await;

    // 1. Modo incompatível (`planejamento` -> `grok`, que só tem `pergunta_sempre` e `sem_permissao`).
    amb.semear_sessao("s-plan", "no-ti-5", "claude", "planejamento");
    let r_incomp = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-plan/trocar-agente",
        Some(&json!({ "agente": "grok" })),
    )
    .await;
    assert_eq!(
        r_incomp.status,
        409,
        "{}",
        String::from_utf8_lossy(&r_incomp.corpo)
    );
    assert_eq!(r_incomp.codigo(), "troca.modo_incompativel");

    // 2. Segundo plano interno ativo -> 409 sem `parar_segundo_plano: true`, sucesso com `true`.
    amb.semear_sessao("s-sp", "no-ti-5", "claude", "aceita_edicoes");
    amb.emitir_evento(
        "no-ti-5",
        json!({
            "sessao": "s-sp",
            "nome": "sessao.segundo_plano",
            "dados": {
                "ativo": true,
                "origem": "motor",
                "motivo": "comando_longo_em_fundo",
                "iniciado_em": util::agora(),
                "teto_s": 21600
            }
        }),
    )
    .await;

    let r_sp_blk = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-sp/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_sp_blk.status, 409);
    assert_eq!(r_sp_blk.codigo(), "troca.segundo_plano_ativo");
    assert!(
        r_sp_blk.json()["erro"]["detalhes"]["comandos"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    let r_sp_ok = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-sp/trocar-agente",
        Some(&json!({ "agente": "codex", "parar_segundo_plano": true })),
    )
    .await;
    assert_eq!(
        r_sp_ok.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_sp_ok.corpo)
    );
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.parar" && c["dados"]["sessao"] == "s-sp")
    );
}

#[tokio::test]
async fn anti_split_brain_hibernada_nunca_acorda_e_envio_roteia_para_ativa() {
    let amb = Ambiente::novo().await;
    let log = amb
        .registrar_no("no-ti-6", agentes_no_padrao(), |nome, dados| match nome {
            "sessao.abrir" => json!({ "sessao": "s-asb-codex", "agente": dados["agente"] }),
            "sessao.enviar" => json!({ "sessao": dados["sessao"], "aceito": true }),
            "fila.soltar" => json!({ "retomou": true }),
            _ => json!({}),
        })
        .await;

    amb.semear_sessao("s-asb-cl", "no-ti-6", "claude", "aceita_edicoes");
    let r = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-asb-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r.status, 200);
    log.lock().unwrap().clear();

    // Força sinais que normalmente acordariam a sessão antiga (`parada_no_limite`, fila parada por queda, espera vencida).
    let mut s_old = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-asb-cl")
        .unwrap()
        .unwrap();
    s_old["estado"] = json!("parada_no_limite");
    s_old["fila"] = json!({
        "parada": true,
        "parada_por": "queda",
        "itens": [{ "item": "it-1", "origem": "pessoa", "texto": "ping" }]
    });
    amb.srv.banco.gravar(SESSOES, "s-asb-cl", &s_old).unwrap();

    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_esperas_limite \
         (id, pessoa, sessao_id, provedor, conta_id, grupo_cota, motivo_limite, volta_em, retomar_em, \
          estado, tentativas, max_tentativas, fencing_token, criado_em, atualizado_em) \
         VALUES ('esp-hib-1', 'ana@exemplo.com', 's-asb-cl', 'claude', 'cta-x', 'padrao', 'limitado_5h', \
                 ?1, ?2, 'aguardando', 0, 5, 1, ?1, ?2)",
    )
    .bind(agora - 300)
    .bind(agora - 60)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let (rec, _, _) = recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(rec, 0, "sessão hibernada não pode ser recuperada");

    let _ = processar_esperas_limite_vencidas(&amb.srv).await;
    let est_esp: String =
        sqlx::query_scalar("SELECT estado FROM agenda_esperas_limite WHERE id = 'esp-hib-1'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(
        est_esp, "cancelada_manual",
        "espera em sessão hibernada deve ser cancelada"
    );

    assert!(
        log.lock().unwrap().is_empty(),
        "nenhum comando deve ir ao nó para sessão hibernada: {:?}",
        *log.lock().unwrap()
    );

    // Envio direcionado ao ID antigo (`s-asb-cl`) roteia automaticamente para a ativa (`s-asb-codex`).
    let r_msg = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-asb-cl/mensagens",
        Some(&json!({ "texto": "Mensagem vinda de aba/lembrete antigo" })),
    )
    .await;
    assert_eq!(
        r_msg.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_msg.corpo)
    );
    let cmds = log.lock().unwrap();
    assert!(
        cmds.iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-asb-codex"),
        "envio para ID hibernado deve ir para sessao_ativa: {cmds:?}"
    );
    assert!(
        !cmds
            .iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-asb-cl"),
        "nunca deve enviar para sessão hibernada: {cmds:?}"
    );
}

#[tokio::test]
async fn contrato_sse_http_expoe_ultimo_evento_id_e_handoff() {
    let amb = Ambiente::novo().await;
    let _log = amb
        .registrar_no("no-ti-7", agentes_no_padrao(), |nome, dados| match nome {
            "sessao.abrir" => json!({
                "sessao": "s-c1-codex",
                "agente": dados["agente"],
                "modelo": dados.get("modelo").cloned().unwrap_or(json!("gpt-5.4")),
                "esforco": dados.get("esforco").cloned().unwrap_or(json!("medium")),
            }),
            "sessao.definir" => json!({
                "sessao": dados["sessao"],
                "modelo": dados.get("modelo").cloned().unwrap_or(json!("claude-sonnet-4-6")),
                "esforco": dados.get("esforco").cloned().unwrap_or(json!("high")),
            }),
            "sessao.enviar" => json!({ "sessao": dados["sessao"], "aceito": true }),
            _ => json!({}),
        })
        .await;

    amb.semear_sessao("s-c1-cl", "no-ti-7", "claude", "aceita_edicoes");
    amb.emitir_evento(
        "no-ti-7",
        json!({
            "sessao": "s-c1-cl",
            "nome": "turno.inicio",
            "dados": { "turno": "t1", "origem": "pessoa", "pedido": { "texto": "PEDIDO_CONTRATO_SSE" } }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-7",
        json!({
            "sessao": "s-c1-cl",
            "nome": "turno.fim",
            "dados": { "turno": "t1", "motivo": "fim" }
        }),
    )
    .await;

    // 1. Troca para nova sessão: HTTP 200 e `thread.troca_aplicada` trazem `ultimo_evento_id` e `handoff`.
    let r1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-c1-cl/trocar-agente",
        Some(&json!({ "agente": "codex", "modelo": "gpt-5.4" })),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let res1 = r1.json()["resultado"].clone();
    let ult1 = res1["ultimo_evento_id"].as_u64().unwrap_or(0);
    assert!(
        ult1 > 0,
        "HTTP 200 deve retornar ultimo_evento_id > 0: {res1}"
    );
    assert_eq!(res1["handoff"]["tipo"], "nova");
    assert_eq!(res1["handoff"]["tokens"], res1["handoff_tokens"]);
    assert!(
        res1["handoff"]["resumo_curto"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        res1["handoff"]["camadas"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    let r_ev1 = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-c1-codex/eventos",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_ev1.status, 200);
    let evs1 = r_ev1.json()["eventos"].as_array().unwrap().clone();
    let ev_t1 = evs1
        .iter()
        .find(|e| e["nome"] == "thread.troca_aplicada")
        .expect("evento thread.troca_aplicada deve existir");
    assert_eq!(
        ev_t1["evento_id"].as_u64(),
        Some(ult1),
        "ultimo_evento_id HTTP 200 deve refletir ev_id monotônico de thread.troca_aplicada"
    );
    assert!(
        ev_t1["dados"]["ultimo_evento_id"].as_u64().unwrap_or(0) > 0,
        "dados de thread.troca_aplicada deve incluir ultimo_evento_id: {ev_t1}"
    );
    assert_eq!(ev_t1["dados"]["handoff"], res1["handoff"]);

    // 2. Emite evento no codex e volta para claude (retomada delta): cursor avança monotonicamente.
    amb.emitir_evento(
        "no-ti-7",
        json!({
            "sessao": "s-c1-codex",
            "nome": "turno.inicio",
            "dados": { "turno": "t2", "origem": "pessoa", "pedido": { "texto": "DELTA_CONTRATO_2" } }
        }),
    )
    .await;
    amb.emitir_evento(
        "no-ti-7",
        json!({
            "sessao": "s-c1-codex",
            "nome": "turno.fim",
            "dados": { "turno": "t2", "motivo": "fim" }
        }),
    )
    .await;

    let r2 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-c1-codex/trocar-agente",
        Some(&json!({ "agente": "claude", "modelo": "claude-sonnet-4-6" })),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    let res2 = r2.json()["resultado"].clone();
    let ult2 = res2["ultimo_evento_id"].as_u64().unwrap_or(0);
    assert!(
        ult2 > ult1,
        "cursor ultimo_evento_id deve avançar: {ult2} > {ult1}"
    );
    assert_eq!(res2["retomou_sessao"], true);
    assert_eq!(res2["handoff"]["tipo"], "delta");
    assert_eq!(res2["handoff"]["tokens"], res2["handoff_tokens"]);
}

#[tokio::test]
async fn retomada_hibernada_trata_parada_no_limite_fila_parada_e_erro() {
    let amb = Ambiente::novo().await;
    let contador = Arc::new(AtomicUsize::new(0));
    let cont_c = contador.clone();
    let srv_ref = Arc::clone(&amb.srv);
    let estado_durante_envio_erro = Arc::new(Mutex::new(Option::<String>::None));
    let estado_durante_c = estado_durante_envio_erro.clone();

    let log = amb
        .registrar_no(
            "no-ti-8",
            agentes_no_padrao(),
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = cont_c.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({
                        "sessao": format!("s-r8-{}-{n}", dados["agente"].as_str().unwrap_or("ag")),
                        "agente": dados["agente"],
                    })
                }
                "fila.soltar" => json!({ "retomou": true }),
                "sessao.definir" => json!({ "sessao": dados["sessao"] }),
                "sessao.enviar" => {
                    let sid = dados["sessao"].as_str().unwrap_or_default();
                    if sid == "s-r8-fila-cl" {
                        // Nó manteve o delta retido em fila parada -> deve acionar fallback.
                        json!({ "situacao": "na_fila", "motivo_espera": "parada" })
                    } else if sid == "s-r8-err-cl" {
                        // Confere que `estado = "erro"` já foi transicionado para `"livre"` antes do
                        // envio ao nó (permitindo `credencial.emitir` em `ferramentas.rs:313-315`).
                        let est = srv_ref
                            .banco
                            .ler::<Value>(SESSOES, sid)
                            .ok()
                            .flatten()
                            .and_then(|s| s["estado"].as_str().map(str::to_owned));
                        *estado_durante_c.lock().unwrap() = est;
                        json!({ "sessao": sid, "aceito": true })
                    } else if sid == "s-r8-err-park-cl" {
                        json!({ "situacao": "na_fila", "motivo_espera": "parada" })
                    } else {
                        json!({ "sessao": sid, "aceito": true })
                    }
                }
                _ => json!({}),
            },
        )
        .await;

    // --- Cenário A: hibernada em `parada_no_limite` não é retomada e cai no fallback limpo ---
    amb.semear_sessao("s-r8-lim-cl", "no-ti-8", "claude", "aceita_edicoes");
    let r_a1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r8-lim-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_a1.status, 200);
    let sid_a_cx = r_a1.json()["resultado"]["sessao_ativa"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut s_lim = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-r8-lim-cl")
        .unwrap()
        .unwrap();
    s_lim["estado"] = json!("parada_no_limite");
    amb.srv
        .banco
        .gravar(SESSOES, "s-r8-lim-cl", &s_lim)
        .unwrap();

    // Catálogo não anuncia retomada para hibernada em `parada_no_limite`.
    let r_cat = req_raw(
        amb.porta,
        "GET",
        &format!("/api/v1/sessoes/{sid_a_cx}/agentes"),
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_cat.status, 200);
    let p_cl = r_cat.json()["provedores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agente"] == "claude")
        .unwrap()
        .clone();
    assert_eq!(p_cl["retoma_sessao"], false);

    log.lock().unwrap().clear();
    let r_a2 = req_acao(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_a_cx}/trocar-agente"),
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(r_a2.status, 200, "{}", String::from_utf8_lossy(&r_a2.corpo));
    let res_a2 = r_a2.json()["resultado"].clone();
    assert_eq!(res_a2["retomou_sessao"], false);
    assert_eq!(
        res_a2["motivo_fallback"],
        "sessao_hibernada_parada_no_limite"
    );
    assert_ne!(res_a2["sessao_ativa"], "s-r8-lim-cl");
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-r8-lim-cl"),
        "não deve enviar delta para hibernada parada_no_limite"
    );

    // --- Cenário B: hibernada com `fila.parada=true` chama `fila.soltar` e detecta `guardado_em_fila_parada` ---
    amb.semear_sessao("s-r8-fila-cl", "no-ti-8", "claude", "aceita_edicoes");
    let r_b1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r8-fila-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_b1.status, 200);
    let sid_b_cx = r_b1.json()["resultado"]["sessao_ativa"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut s_fila = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-r8-fila-cl")
        .unwrap()
        .unwrap();
    s_fila["fila"] = json!({ "parada": true, "parada_por": "queda", "itens": [] });
    amb.srv
        .banco
        .gravar(SESSOES, "s-r8-fila-cl", &s_fila)
        .unwrap();

    log.lock().unwrap().clear();
    let r_b2 = req_acao(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_b_cx}/trocar-agente"),
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(r_b2.status, 200, "{}", String::from_utf8_lossy(&r_b2.corpo));
    let res_b2 = r_b2.json()["resultado"].clone();
    assert_eq!(res_b2["retomou_sessao"], false);
    assert_eq!(res_b2["motivo_fallback"], "sessao_hibernada_fila_parada");
    assert_ne!(res_b2["sessao_ativa"], "s-r8-fila-cl");
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-r8-fila-cl"),
        "deve chamar fila.soltar antes de enviar delta para hibernada com fila parada"
    );

    // --- Cenário C: hibernada em `estado == "erro"` limpa para `"livre"` antes de `sessao.enviar` ---
    amb.semear_sessao("s-r8-err-cl", "no-ti-8", "claude", "aceita_edicoes");
    let r_c1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r8-err-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_c1.status, 200);
    let sid_c_cx = r_c1.json()["resultado"]["sessao_ativa"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut s_err = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-r8-err-cl")
        .unwrap()
        .unwrap();
    s_err["estado"] = json!("erro");
    amb.srv
        .banco
        .gravar(SESSOES, "s-r8-err-cl", &s_err)
        .unwrap();

    let r_c2 = req_acao(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_c_cx}/trocar-agente"),
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(r_c2.status, 200, "{}", String::from_utf8_lossy(&r_c2.corpo));
    let res_c2 = r_c2.json()["resultado"].clone();
    assert_eq!(res_c2["retomou_sessao"], true);
    assert_eq!(res_c2["sessao_ativa"], "s-r8-err-cl");
    assert_eq!(
        estado_durante_envio_erro.lock().unwrap().as_deref(),
        Some("livre"),
        "SESSOES[sid].estado deve ser transicionado para livre antes de sessao.enviar para liberar credencial.emitir"
    );

    // --- Cenário D: se a retomada de hibernada em `erro` cair em `guardado_em_fila_parada`, reverte `estado` para `"erro"` ---
    amb.semear_sessao("s-r8-err-park-cl", "no-ti-8", "claude", "aceita_edicoes");
    let r_d1 = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-r8-err-park-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_d1.status, 200);
    let sid_d_cx = r_d1.json()["resultado"]["sessao_ativa"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut s_err_p = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-r8-err-park-cl")
        .unwrap()
        .unwrap();
    s_err_p["estado"] = json!("erro");
    amb.srv
        .banco
        .gravar(SESSOES, "s-r8-err-park-cl", &s_err_p)
        .unwrap();

    let r_d2 = req_acao(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_d_cx}/trocar-agente"),
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(r_d2.status, 200);
    assert_eq!(r_d2.json()["resultado"]["retomou_sessao"], false);
    assert_eq!(
        r_d2.json()["resultado"]["motivo_fallback"],
        "sessao_hibernada_fila_parada"
    );
    let s_pos = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-r8-err-park-cl")
        .unwrap()
        .unwrap();
    assert_eq!(
        s_pos["estado"], "erro",
        "estado da hibernada deve ser revertido para erro se retomada cair em fila parada"
    );
}

#[tokio::test]
async fn troca_humana_sessao_filha_preserva_ator_e_consistencia_de_modo() {
    let amb = Ambiente::novo().await;
    let contador = Arc::new(AtomicUsize::new(0));
    let cont_c = contador.clone();
    let log = amb
        .registrar_no(
            "no-ti-9",
            agentes_no_padrao(),
            move |nome, dados| match nome {
                "sessao.abrir" => {
                    let n = cont_c.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({
                        "sessao": format!("s-filha-nova-{n}"),
                        "agente": dados["agente"],
                        "modo": dados.get("modo").cloned().unwrap_or(Value::Null),
                    })
                }
                _ => json!({}),
            },
        )
        .await;

    // Mãe M em `pergunta_sempre`.
    amb.semear_sessao("s-mae-9", "no-ti-9", "claude", "pergunta_sempre");

    // Filha F1 com `sessao_mae = s-mae-9` + `origem_bloqueada = true`, elevada pela pessoa dona
    // para `aceita_edicoes`. Troca HUMANA não pode levar 403 nem sofrer rebaixamento silencioso da Trava 3.
    amb.semear_sessao("s-filha-hum-9", "no-ti-9", "claude", "aceita_edicoes");
    let mut s_f1 = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-filha-hum-9")
        .unwrap()
        .unwrap();
    s_f1["sessao_mae"] = json!("s-mae-9");
    s_f1["origem_bloqueada"] = json!(true);
    s_f1["primeiro_pedido"] = json!({ "origem": "aplicativo", "texto": "abertura inicial" });
    amb.srv
        .banco
        .gravar(SESSOES, "s-filha-hum-9", &s_f1)
        .unwrap();

    let r_hum = req_acao_com(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-filha-hum-9/trocar-agente",
        TOK_ANA,
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(
        r_hum.status,
        200,
        "troca humana em sessão filha elevada não deve receber 403: {}",
        String::from_utf8_lossy(&r_hum.corpo)
    );
    let res_hum = r_hum.json()["resultado"].clone();
    assert_eq!(res_hum["modo_canonico"], "aceita_edicoes");
    assert_eq!(res_hum["modo_efetivo"], "aceita_edicoes");
    assert_eq!(res_hum["rebaixou_modo"], false);
    let sid_hum_nova = res_hum["sessao_ativa"].as_str().unwrap().to_owned();
    {
        let cmds = log.lock().unwrap();
        let ab = cmds
            .iter()
            .find(|c| c["nome"] == "sessao.abrir" && c["dados"]["agente"] == "codex")
            .expect("deve abrir nova sessão codex");
        assert_eq!(ab["dados"]["modo"]["classe"], "aceita_edicoes");
        assert_eq!(ab["dados"]["primeiro_pedido"]["origem"], "pessoa");
    }
    let s_grav_hum = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, &sid_hum_nova)
        .unwrap()
        .unwrap();
    assert_eq!(s_grav_hum["modo"]["classe"], "aceita_edicoes");

    // Filha F2 com `sessao_mae = s-mae-9` + `origem_bloqueada = true`, trocada por ator de SERVIÇO:
    // Trava 3 rebaixa no nó para `pergunta_sempre`, e HTTP/SESSOES/evento devem refletir `pergunta_sempre`
    // (nunca mentir `aceita_edicoes`).
    log.lock().unwrap().clear();
    amb.semear_sessao("s-filha-srv-9", "no-ti-9", "claude", "aceita_edicoes");
    let mut s_f2 = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-filha-srv-9")
        .unwrap()
        .unwrap();
    s_f2["sessao_mae"] = json!("s-mae-9");
    s_f2["origem_bloqueada"] = json!(true);
    s_f2["primeiro_pedido"] = json!({ "origem": "aplicativo", "texto": "abertura app" });
    amb.srv
        .banco
        .gravar(SESSOES, "s-filha-srv-9", &s_f2)
        .unwrap();

    let r_srv = req_acao_com(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-filha-srv-9/trocar-agente",
        TOK_SRV,
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(
        r_srv.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_srv.corpo)
    );
    let res_srv = r_srv.json()["resultado"].clone();
    assert_eq!(res_srv["modo_canonico"], "aceita_edicoes");
    assert_eq!(
        res_srv["modo_efetivo"], "pergunta_sempre",
        "modo_efetivo deve espelhar o rebaixamento real aplicado pela Trava 3 no nó"
    );
    assert_eq!(res_srv["rebaixou_modo"], true);
    let sid_srv_nova = res_srv["sessao_ativa"].as_str().unwrap().to_owned();
    let s_grav_srv = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, &sid_srv_nova)
        .unwrap()
        .unwrap();
    assert_eq!(s_grav_srv["modo"]["classe"], "pergunta_sempre");

    // Filha F3 sem `origem_bloqueada`, elevada acima da mãe, trocada por ator de SERVIÇO:
    // Trava 1 continua barrando com 403 `acesso.escalada_modo`.
    amb.semear_sessao("s-filha-esc-9", "no-ti-9", "claude", "aceita_edicoes");
    let mut s_f3 = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-filha-esc-9")
        .unwrap()
        .unwrap();
    s_f3["sessao_mae"] = json!("s-mae-9");
    amb.srv
        .banco
        .gravar(SESSOES, "s-filha-esc-9", &s_f3)
        .unwrap();

    let r_esc = req_acao_com(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-filha-esc-9/trocar-agente",
        TOK_SRV,
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_esc.status, 403);
    assert_eq!(r_esc.codigo(), "acesso.escalada_modo");
}

#[tokio::test]
async fn busca_v1_oculta_sessao_hibernada_sem_duplicar_conversa() {
    let amb = Ambiente::novo().await;
    let _log = amb
        .registrar_no("no-ti-10", agentes_no_padrao(), |nome, dados| match nome {
            "sessao.abrir" => json!({ "sessao": "s-busca-codex", "agente": dados["agente"] }),
            _ => json!({}),
        })
        .await;

    amb.semear_sessao("s-busca-cl", "no-ti-10", "claude", "aceita_edicoes");
    let mut s_b = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-busca-cl")
        .unwrap()
        .unwrap();
    s_b["titulo"] = json!("Relatorio Exclusivo Hibernado Alpha");
    amb.srv.banco.gravar(SESSOES, "s-busca-cl", &s_b).unwrap();

    let r_tr = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-busca-cl/trocar-agente",
        Some(&json!({ "agente": "codex" })),
    )
    .await;
    assert_eq!(r_tr.status, 200, "{}", String::from_utf8_lossy(&r_tr.corpo));

    let r_busca = req_raw(
        amb.porta,
        "GET",
        "/api/v1/busca?q=Hibernado+Alpha",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(
        r_busca.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_busca.corpo)
    );
    let body = r_busca.json();
    let convs: Vec<&Value> = body["resultados"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it["tipo"] == "conversa")
        .collect();
    assert_eq!(
        convs.len(),
        1,
        "busca não deve duplicar conversa com sessão hibernada: {convs:?}"
    );
    assert_eq!(convs[0]["id"], "s-busca-codex");
}

#[tokio::test]
async fn catalogo_agentes_le_opcoes_json_acp_real_conta_ativa_e_anuncio() {
    let amb = Ambiente::novo().await;
    // Em produção, `ultimo_no_estado.agentes` só traz `{ agente, instalado }` sem `modelos`.
    let agentes_prod_real = json!([
        { "agente": "antigravity", "instalado": true },
        { "agente": "claude", "instalado": true },
        { "agente": "deepseek", "instalado": true },
        { "agente": "opencode", "instalado": true }
    ]);
    let _log = amb
        .registrar_no("no-ti-acp", agentes_prod_real, |_, _| json!({}))
        .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = 1_798_776_000i64;
    sqlx::query("UPDATE auth_contas SET papel = 'administrador' WHERE pessoa = 'ana@exemplo.com'")
        .execute(pool)
        .await
        .expect("promover ana admin");
    for prov in ["antigravity", "deepseek", "claude", "opencode"] {
        sqlx::query(
            "INSERT INTO agentes_contas_regras \
             (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
             VALUES ('ana@exemplo.com', ?1, 'sempre_time', 'ana@exemplo.com', ?2, ?3)",
        )
        .bind(prov)
        .bind(sha256_hex(&format!("regra:ana:{prov}")))
        .bind(agora)
        .execute(pool)
        .await
        .expect("inserir regra");
    }

    let opcoes_agy_pro = json!({
        "opcoes": [
            {
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-hydrogen",
                "valores": [
                    { "valor": "gemini-4-hydrogen", "nome": "Gemini Hydrogen" }
                ]
            }
        ]
    })
    .to_string();
    let opcoes_agy_ultra = json!({
        "modos": [{ "id": "default", "nome": "Default" }],
        "opcoes": [
            {
                "id": "model",
                "categoria": "model",
                "atual": "gemini-4-neon",
                "valores": [
                    { "valor": "gemini-4-neon", "nome": "Gemini Neon", "grupo_cota": "gemini" },
                    { "valor": "gemini-helium", "nome": "Gemini Helium", "grupo_cota": "gemini" },
                    { "valor": "claude-opus-5-5", "nome": "Claude Opus 5.5", "grupo_cota": "claude_gpt" }
                ]
            },
            {
                "id": "thought_level",
                "categoria": "thought_level",
                "atual": "high",
                "valores": [
                    { "valor": "low", "nome": "Low" },
                    { "valor": "medium", "nome": "Medium" },
                    { "valor": "high", "nome": "High" },
                    { "valor": "xhigh", "nome": "Extra" }
                ]
            }
        ]
    })
    .to_string();
    let opcoes_deepseek = json!({
        "config": [
            {
                "id": "model",
                "category": "model",
                "options": [
                    {
                        "group": "deepseek-official",
                        "options": [{ "value": "[\"deepseek-official\",\"deepseek-v4-flash\"]", "name": "deepseek-v4-flash" }]
                    }
                ]
            }
        ],
        "opcoes": [
            {
                "id": "model",
                "categoria": "model",
                "atual": "deepseek-official:deepseek-v4-flash",
                "valores": [
                    { "valor": "deepseek-official:deepseek-v4-flash", "nome": "deepseek-v4-flash" },
                    { "valor": "lyber:deepseek-v4.1-flash-1214-abliterated", "nome": "DeepSeek V4.1 Flash" }
                ]
            },
            {
                "id": "reasoning_effort",
                "categoria": "thought_level",
                "atual": "high",
                "valores": [
                    { "valor": "off", "nome": "Off" },
                    { "valor": "low", "nome": "Low" },
                    { "valor": "high", "nome": "High" }
                ]
            }
        ]
    })
    .to_string();
    let opcoes_claude_config_cru = json!({
        "config": [
            {
                "id": "model",
                "category": "model",
                "currentValue": "sonnet",
                "options": [
                    { "value": "opus", "name": "Opus" },
                    { "value": "sonnet", "name": "Sonnet" }
                ]
            }
        ]
    })
    .to_string();

    for (cid, prov, apelido, prio, opc_json) in [
        ("ct_agy_pro", "antigravity", "agy-pro", 1i64, &opcoes_agy_pro),
        ("ct_agy_ultra", "antigravity", "agy-ultra", 2i64, &opcoes_agy_ultra),
        ("ct_ds_0001", "deepseek", "deepseek 1", 1i64, &opcoes_deepseek),
        ("ct_cl_0001", "claude", "claude 1", 1i64, &opcoes_claude_config_cru),
        ("ct_oc_0001", "opencode", "Uso sem conta", 1i64, &"{}".to_owned()),
    ] {
        let hash = sha256_hex(&format!("h:{cid}"));
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              prioridade, estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'time', NULL, ?2, 'login_assinatura', ?3, 'todos', \
                     ?4, 'ativa', 0, 'ativa', '', 'vigente', 'ana@exemplo.com', ?6, 'v1', \
                     'x•••', 'ana@exemplo.com', 'admin_nivel3', ?5, 'etag-acp-01', ?6, ?6, ?6)",
        )
        .bind(cid)
        .bind(prov)
        .bind(apelido)
        .bind(prio)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .expect("inserir conta");
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, opcoes_json, conferido_em, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, 'no-ti-acp', ?2, 'login_conduzido', 'pronto', ?3, ?4, 'servidor', ?4, ?4)",
        )
        .bind(cid)
        .bind(format!("c10-{cid}"))
        .bind(opc_json)
        .bind(agora)
        .execute(pool)
        .await
        .expect("inserir perfil");
    }

    // Sessão ativa está na conta prio 2 (`ct_agy_ultra`), NÃO na prio 1 (`ct_agy_pro`).
    amb.semear_sessao("s-acp-agy", "no-ti-acp", "antigravity", "sem_permissao");
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, conta_anterior, trocas_qtd, etag, criado_em, atualizado_em) \
         VALUES ('s-acp-agy', 'ana@exemplo.com', 'no-ti-acp', 'antigravity', 'ct_agy_ultra', 'regra', 'ct_agy_ultra', 0, 'etag-conv-1', ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .expect("vincular conta");

    let r = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-acp-agy/agentes",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let j = r.json();
    let provs = j["provedores"].as_array().unwrap();

    // 1. Antigravity usa a conta ativa da sessão (`ct_agy_ultra`) e lê todos os modelos + esforços ACP.
    let p_agy = provs.iter().find(|p| p["agente"] == "antigravity").unwrap();
    assert_eq!(p_agy["conta_padrao_id"], "ct_agy_ultra");
    assert_eq!(p_agy["conta_apelido"], "agy-ultra");
    let agy_mods: Vec<&str> = p_agy["modelos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["valor"].as_str())
        .collect();
    assert_eq!(
        agy_mods,
        vec!["gemini-4-neon", "gemini-helium", "claude-opus-5-5"]
    );
    assert_eq!(p_agy["modelos"][0]["nome"], "Gemini Neon");
    assert_eq!(p_agy["modelos"][0]["esforco_padrao"], "high");
    assert_eq!(
        p_agy["modelos"][0]["esforcos"],
        json!(["low", "medium", "high", "xhigh"])
    );

    // 2. DeepSeek lê os IDs normalizados de `opcoes` (não o JSON cru de `config`) + `reasoning_effort`.
    let p_ds = provs.iter().find(|p| p["agente"] == "deepseek").unwrap();
    let ds_mods: Vec<&str> = p_ds["modelos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["valor"].as_str())
        .collect();
    assert_eq!(
        ds_mods,
        vec![
            "deepseek-official:deepseek-v4-flash",
            "lyber:deepseek-v4.1-flash-1214-abliterated"
        ]
    );
    assert_eq!(p_ds["modelos"][0]["esforco_padrao"], "high");

    // 3. Claude com apenas `config` cru ainda expõe os modelos.
    let p_cl = provs.iter().find(|p| p["agente"] == "claude").unwrap();
    let cl_mods: Vec<&str> = p_cl["modelos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["valor"].as_str())
        .collect();
    assert_eq!(cl_mods, vec!["opus", "sonnet"]);

    // 4. Sessão cujo `opcoes_json` é `{}` cai no fallback de `sess["anuncio"]["opcoes"]`.
    amb.semear_sessao("s-acp-oc", "no-ti-acp", "opencode", "aceita_edicoes");
    let mut s_oc = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-acp-oc")
        .unwrap()
        .unwrap();
    s_oc["anuncio"] = json!({
        "opcoes": [{
            "id": "model",
            "categoria": "model",
            "atual": "glm-5",
            "valores": [{ "valor": "glm-5", "nome": "GLM 5" }]
        }]
    });
    amb.srv.banco.gravar(SESSOES, "s-acp-oc", &s_oc).unwrap();

    let r_oc = req_raw(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s-acp-oc/agentes",
        TOK_ANA,
        &[],
        None,
    )
    .await;
    assert_eq!(r_oc.status, 200);
    let j_oc = r_oc.json();
    let p_oc = j_oc["provedores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["agente"] == "opencode")
        .unwrap();
    assert_eq!(p_oc["modelos"][0]["valor"], "glm-5");
}

#[tokio::test]
async fn mesmo_agente_sem_modelo_e_noop_e_patch_definir_valida_modo() {
    let amb = Ambiente::novo().await;
    let tentar_esforco_err = Arc::new(AtomicUsize::new(0));
    let te_c = tentar_esforco_err.clone();
    let log = amb
        .registrar_no("no-ti-modo", agentes_no_padrao(), move |nome, dados| match nome {
            // Espelha a validação real do motor (`src/sessao.rs:6736`):
            // `sessao.definir` sem modo/modelo/esforco devolve `contrato.campo_invalido` em `/modo`.
            "sessao.definir" => {
                let tem_modo = dados.get("modo").is_some_and(|v| !v.is_null());
                let tem_modelo = dados
                    .get("modelo")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                let tem_esforco = dados
                    .get("esforco")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !tem_modo && !tem_modelo && !tem_esforco {
                    return json!({
                        "__erro__": {
                            "codigo": "contrato.campo_invalido",
                            "mensagem": "Campo ausente ou inválido: /modo.",
                            "pode_repetir": false
                        }
                    });
                }
                if tem_modo && !dados["modo"].is_object() {
                    return json!({
                        "__erro__": {
                            "codigo": "contrato.campo_invalido",
                            "mensagem": "Campo ausente ou inválido: /modo.",
                            "pode_repetir": false
                        }
                    });
                }
                if dados.get("esforco").and_then(Value::as_str) == Some("incompativel") {
                    te_c.fetch_add(1, Ordering::SeqCst);
                    return json!({
                        "__erro__": {
                            "codigo": "agente.opcao_indisponivel",
                            "mensagem": "O agente não oferece o esforço pedido.",
                            "pode_repetir": false
                        }
                    });
                }
                json!({
                    "sessao": dados["sessao"],
                    "modo": dados.get("modo").cloned().unwrap_or_else(|| json!({ "classe": "aceita_edicoes", "id": "acceptEdits" })),
                    "modelo": dados.get("modelo").cloned().unwrap_or(Value::Null),
                    "esforco": dados.get("esforco").cloned().unwrap_or(Value::Null),
                })
            }
            _ => json!({}),
        })
        .await;

    amb.semear_sessao("s-modo-1", "no-ti-modo", "claude", "aceita_edicoes");

    // 1. POST /trocar-agente no mesmo agente SEM modelo e SEM esforço: no-op 200 sem chamar `sessao.definir`!
    let r_noop = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-modo-1/trocar-agente",
        Some(&json!({ "agente": "claude" })),
    )
    .await;
    assert_eq!(
        r_noop.status,
        200,
        "não deve falhar com /modo: {}",
        String::from_utf8_lossy(&r_noop.corpo)
    );
    let j_noop = r_noop.json();
    assert_eq!(j_noop["resultado"]["situacao"], "trocada");
    assert_eq!(j_noop["resultado"]["modelo"], "claude-sonnet-4-6");
    assert_eq!(
        log.lock().unwrap().len(),
        0,
        "no-op não deve enviar sessao.definir vazio ao motor"
    );

    // 2. Troca de modelo no mesmo agente com esforço incompatível faz fallback para só `modelo` e atualiza SESSOES.
    let r_mod = req_acao(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-modo-1/trocar-agente",
        Some(&json!({
            "agente": "claude",
            "modelo": "claude-opus-4-6",
            "esforco": "incompativel"
        })),
    )
    .await;
    assert_eq!(r_mod.status, 200, "{}", String::from_utf8_lossy(&r_mod.corpo));
    assert_eq!(tentar_esforco_err.load(Ordering::SeqCst), 1);
    let s_pos = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-modo-1")
        .unwrap()
        .unwrap();
    assert_eq!(
        s_pos["modelo"], "claude-opus-4-6",
        "SESSOES deve refletir o modelo novo logo após sessao.definir"
    );

    // 3. PATCH /api/v1/sessoes/{s} vazio devolve 400 limpo antes de ir ao motor.
    let antes_log = log.lock().unwrap().len();
    let r_vazio = req_acao(
        amb.porta,
        "PATCH",
        "/api/v1/sessoes/s-modo-1",
        Some(&json!({})),
    )
    .await;
    assert_eq!(r_vazio.status, 400);
    assert_eq!(r_vazio.codigo(), "pedido.invalido");
    assert_eq!(
        log.lock().unwrap().len(),
        antes_log,
        "PATCH vazio não deve ir ao motor"
    );

    // 4. PATCH /api/v1/sessoes/{s} com `modo` string crua normaliza para `{ classe: ... }`.
    let r_str = req_acao(
        amb.porta,
        "PATCH",
        "/api/v1/sessoes/s-modo-1",
        Some(&json!({ "modo": "aceita_edicoes" })),
    )
    .await;
    assert_eq!(
        r_str.status,
        200,
        "modo em string deve ser normalizado para objeto pedido_modo: {}",
        String::from_utf8_lossy(&r_str.corpo)
    );
    let ult = log.lock().unwrap().last().cloned().unwrap();
    assert_eq!(ult["dados"]["modo"], json!({ "classe": "aceita_edicoes" }));
}
