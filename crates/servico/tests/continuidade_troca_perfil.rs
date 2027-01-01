//! Testes de regressão da continuidade de conversa na troca de perfil/conta
//! (`assegurar_conta_saudavel_antes_de_enviar`, `tentar_retornar_a_primaria_antes_de_enviar`,
//! `PUT /api/v1/sessoes/{s}/conta` e preservação cabeça+cauda de respostas extensas em
//! `montar_contexto_continuidade_com_fila`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

mod z14_comum;

use serde_json::{Value, json};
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
const TOK_ANA: &str = "tok-cont-ana-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

fn hash_fixture(acao: &str, resumo: &Value) -> String {
    util::sha256_hex(format!("{acao}\0{resumo}").as_bytes())
}

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}

impl Resp {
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

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&Value>) -> Resp {
    let idem = util::novo_id("idk").unwrap();
    let corpo_str = corpo.map(|v| v.to_string()).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Authorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\nContent-Length: {}\r\n",
        dados.len()
    );
    if metodo != "GET" {
        s.push_str(&format!("Idempotency-Key: {idem}\r\n"));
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

fn mk_token(t: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

struct Ambiente {
    porta: u16,
    srv: Arc<Srv>,
    _nucleo: Arc<NucleoDominio>,
    pasta_trabalho: String,
    _dir: tempfile::TempDir,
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
            token: vec![mk_token(
                TOK_ANA,
                "ana@exemplo.com",
                Papel::Administrador,
                TipoAtor::Pessoa,
            )],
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
             VALUES ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'administrador', 'completo', 'local', 'ativa', ?1, ?2, ?2) \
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
        }
    }

    async fn registrar_no(
        &self,
        no_id: &str,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste-cont",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": "ana@exemplo.com",
            "autorizados": [],
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "ana",
            "criado_em": util::agora(),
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

    async fn inserir_conta_pronta(
        &self,
        conta_id: &str,
        provedor: &str,
        apelido: &str,
        no_id: &str,
        perfil_nome: &str,
    ) {
        let pool = self.srv.banco.pool_nucleo();
        let agora = util::agora_unix();
        let hash = hash_fixture("teste.conta", &json!({"conta_id": conta_id}));
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', 'ana@exemplo.com', ?2, 'login_assinatura', ?3, 'dono', \
                     'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', \
                     'ana@exemplo.com', 'titular_reauth', ?4, 'etag-cont-1234', ?5, ?5, ?5)",
        )
        .bind(conta_id)
        .bind(provedor)
        .bind(apelido)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', 'ana@exemplo.com', ?4, ?4)",
        )
        .bind(conta_id)
        .bind(no_id)
        .bind(perfil_nome)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, conta_id)
            .await
            .unwrap();
    }

    async fn inserir_evento_consumo(
        &self,
        seq_global: i64,
        evento_id: i64,
        sessao_id: &str,
        no_id: &str,
        nome: &str,
        envelope: &Value,
    ) {
        let s = envelope.to_string();
        sqlx::query(
            "INSERT INTO eventos_consumo \
             (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
              envelope_json, tamanho_bytes, criado_em) \
             VALUES (?1, ?2, ?3, ?4, 'trabalho', 'ana@exemplo.com', ?5, '2027-01-01T02:06:00Z', \
                     ?6, ?7, 1798769160)",
        )
        .bind(seq_global)
        .bind(evento_id)
        .bind(sessao_id)
        .bind(no_id)
        .bind(nome)
        .bind(&s)
        .bind(s.len() as i64)
        .execute(self.srv.banco.pool_eventos())
        .await
        .unwrap();
    }
}

/// Reproduz exatamente o incidente das sessões `#106289` (`6e2ac355`) e `#106327` (`ee8c674b`):
/// sessão hibernada em conta limitada troca de conta antes de enviar (`sessao_acp_renovada: true`),
/// e o histórico recente — inclusive o pedido anterior e a CAUDA com itens 1/2/3 de uma resposta
/// longa dividida em >420 chunks — é anexado no primeiro `sessao.enviar` e limpo após `ok: true`.
#[tokio::test]
async fn troca_preventiva_pre_envio_preserva_historico_e_cauda_de_resposta_longa() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-cont-1";
    let sid = "s-cont-pre-envio";

    let log_no = amb
        .registrar_no(no, move |nome, dados| match nome {
            "sessao.trocar_perfil" => json!({
                "ok": true,
                "resultado": {
                    "perfil_anterior": "c10-ct_agy_a",
                    "perfil_novo": dados["perfil"],
                    "reiniciou_processo": false,
                    "sessao_acp_renovada": true
                }
            }),
            "sessao.enviar" => json!({
                "ok": true,
                "resultado": { "situacao": "entregue_agora" }
            }),
            _ => json!({ "ok": true, "resultado": {} }),
        })
        .await;

    amb.inserir_conta_pronta("ct_agy_a", "antigravity", "alonso40 (Ultra 1)", no, "c10-ct_agy_a")
        .await;
    amb.inserir_conta_pronta("ct_agy_b", "antigravity", "alonso (Ultra 3)", no, "c10-ct_agy_b")
        .await;

    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'ordem_fila', 'v1', ?1, 'etag-fila-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_agy_a', 1, 1), ('ana@exemplo.com', 'ct_agy_b', 2, 1)",
    )
    .execute(pool)
    .await
    .unwrap();

    // Marca conta A como limitada no grupo default do Antigravity (como ocorreu enquanto dormia).
    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = 'limitado_5h', volta_efetiva_em = ?1, atualizado_em = ?2 \
          WHERE conta_id = 'ct_agy_a'",
    )
    .bind(agora + 3600)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    amb.srv
        .banco
        .gravar(
            SESSOES,
            sid,
            &json!({
                "sessao": sid,
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "area": "trabalho",
                "pasta": amb.pasta_trabalho,
                "estado": "dormindo",
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "perfil": "c10-ct_agy_a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        sid,
        "ana@exemplo.com",
        no,
        "antigravity",
        "ct_agy_a",
        "padrao",
    )
    .await
    .unwrap();

    // Popula histórico: pedido anterior + resposta de ~17.000 chars fatiada em 430 chunks (> antigo LIMIT 400!)
    // com os itens numerados 1, 2 e 3 no FINAL da mensagem.
    let mut seq = 1i64;
    amb.inserir_evento_consumo(
        seq,
        seq,
        sid,
        no,
        "turno.inicio",
        &json!({
            "no": no,
            "sessao": sid,
            "nome": "turno.inicio",
            "dados": {
                "origem": "pessoa",
                "pedido": { "texto": "Audite os tutoriais dos SaaS e proponha as 3 frentes prioritárias." }
            }
        }),
    )
    .await;
    seq += 1;

    let cabeca = "## Auditoria Consolidada de Tutoriais\n\nResumo do inventário inicial de 12 produtos.\n";
    let corpo_meio = "Detalhe intermediário de inventário de telas e rotas antigas por módulo. ";
    let cauda = "\n\n### Proposta das 3 frentes para sua aprovação:\n\
        1. Reformar app.nerdofertas.com/tutoriais como hub multi-SaaS.\n\
        2. Destravar o que já existe no Bot: revisar os 8 vídeos + 9 dicas parados e produzir #8-#10 da extensão.\n\
        3. Atacar a Onda P0 de suporte: priorizar Nota (PJ + /rpa), notas.dev, Pixel e Baixador.\n\
        Confirma quais itens devo executar?";

    let mut pedacos: Vec<String> = Vec::new();
    pedacos.push(cabeca.to_owned());
    for i in 0..425 {
        pedacos.push(format!("[bloco {i:03}] {corpo_meio}"));
    }
    pedacos.push(cauda.to_owned());

    for ped in pedacos {
        amb.inserir_evento_consumo(
            seq,
            seq,
            sid,
            no,
            "mensagem.pedaco",
            &json!({
                "no": no,
                "sessao": sid,
                "nome": "mensagem.pedaco",
                "dados": { "de": "agente", "mensagem": "msg-auditoria-1", "texto": ped }
            }),
        )
        .await;
        seq += 1;
    }

    // Pessoa responde curto referenciando os itens 1, 2 e 3.
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "sim faça\n1 não\n2 sim fazer\n3 sim" })),
    )
    .await;
    assert_eq!(r.status, 200, "envio falhou: {}", r.json());

    let cmds = log_no.lock().unwrap().clone();
    let troca = cmds
        .iter()
        .find(|c| c["nome"] == "sessao.trocar_perfil")
        .expect("deve ter disparado sessao.trocar_perfil");
    assert_eq!(troca["dados"]["perfil"], "c10-ct_agy_b");

    let envio = cmds
        .iter()
        .find(|c| c["nome"] == "sessao.enviar")
        .expect("deve ter enviado sessao.enviar");
    assert_eq!(
        envio["dados"]["texto"].as_str(),
        Some("sim faça\n1 não\n2 sim fazer\n3 sim"),
        "texto original da pessoa deve permanecer intacto no balão"
    );
    let anexos = envio["dados"]["anexos"]
        .as_array()
        .expect("sessao.enviar deve carregar anexo de continuidade");
    let anexo_cont = anexos
        .iter()
        .find(|a| a["tipo"] == "texto" && a["nome"] == "Contexto da conversa anterior")
        .expect("anexo Contexto da conversa anterior ausente");
    let txt_cont = anexo_cont["texto"].as_str().unwrap();

    assert!(
        txt_cont.contains("Audite os tutoriais dos SaaS"),
        "pedido anterior da pessoa não pode ser empurrado para fora do LIMIT (430+ chunks): {txt_cont}"
    );
    assert!(
        txt_cont.contains("Auditoria Consolidada de Tutoriais"),
        "cabeça da resposta longa deve estar presente"
    );
    assert!(
        txt_cont.contains("Destravar o que já existe no Bot"),
        "item 2 na cauda da resposta longa NÃO pode ser truncado: {txt_cont}"
    );
    assert!(
        txt_cont.contains("Atacar a Onda P0 de suporte"),
        "item 3 na cauda da resposta longa NÃO pode ser truncado: {txt_cont}"
    );

    // Após envio bem-sucedido, a marcação deve ter sido limpa: o segundo envio NÃO injeta de novo.
    let sess_depois: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
    assert!(
        sess_depois.get("continuidade_pendente").is_none(),
        "continuidade_pendente deve ser limpa após aceite do nó"
    );

    log_no.lock().unwrap().clear();
    let r2 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "seguindo" })),
    )
    .await;
    assert_eq!(r2.status, 200);
    let cmds2 = log_no.lock().unwrap().clone();
    let envio2 = cmds2
        .iter()
        .find(|c| c["nome"] == "sessao.enviar")
        .expect("segundo envio");
    assert!(
        envio2["dados"]
            .get("anexos")
            .and_then(Value::as_array)
            .is_none_or(|a| a.is_empty()),
        "segundo envio não deve re-injetar continuidade já entregue"
    );
}

/// Se a troca manual (`PUT /api/v1/sessoes/{s}/conta`) renovar a sessão ACP, e o primeiro
/// `sessao.enviar` falhar no nó, `continuidade_pendente` DEVE ser preservada até um envio
/// bem-sucedido.
#[tokio::test]
async fn troca_manual_marca_continuidade_e_preserva_se_envio_falhar() {
    let amb = Ambiente::novo().await;
    let no = "no-cont-2";
    let sid = "s-cont-manual";
    let falhar_envio = Arc::new(AtomicBool::new(true));
    let falhar_c = falhar_envio.clone();

    let log_no = amb
        .registrar_no(no, move |nome, dados| match nome {
            "sessao.trocar_perfil" => json!({
                "ok": true,
                "resultado": {
                    "perfil_anterior": "c10-ct_man_a",
                    "perfil_novo": dados["perfil"],
                    "reiniciou_processo": true,
                    "sessao_acp_renovada": true
                }
            }),
            "sessao.enviar" => {
                if falhar_c.load(Ordering::SeqCst) {
                    json!({
                        "ok": false,
                        "erro": { "codigo": "no.temporario", "mensagem": "falha simulada", "pode_repetir": true }
                    })
                } else {
                    json!({ "ok": true, "resultado": { "situacao": "entregue_agora" } })
                }
            }
            _ => json!({ "ok": true, "resultado": {} }),
        })
        .await;

    amb.inserir_conta_pronta("ct_man_a", "antigravity", "Conta A", no, "c10-ct_man_a")
        .await;
    amb.inserir_conta_pronta("ct_man_b", "antigravity", "Conta B", no, "c10-ct_man_b")
        .await;

    amb.srv
        .banco
        .gravar(
            SESSOES,
            sid,
            &json!({
                "sessao": sid,
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "area": "trabalho",
                "pasta": amb.pasta_trabalho,
                "estado": "livre",
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "perfil": "c10-ct_man_a",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        sid,
        "ana@exemplo.com",
        no,
        "antigravity",
        "ct_man_a",
        "padrao",
    )
    .await
    .unwrap();

    amb.inserir_evento_consumo(
        1,
        1,
        sid,
        no,
        "turno.inicio",
        &json!({
            "no": no,
            "sessao": sid,
            "nome": "turno.inicio",
            "dados": { "origem": "pessoa", "pedido": { "texto": "Remover o índice /indice/ e pausar a rotina so-publicados-indice." } }
        }),
    )
    .await;
    amb.inserir_evento_consumo(
        2,
        2,
        sid,
        no,
        "mensagem.pedaco",
        &json!({
            "no": no,
            "sessao": sid,
            "nome": "mensagem.pedaco",
            "dados": { "de": "agente", "mensagem": "m1", "texto": "Pronto, posso também remover a regra da Cloudflare agora?" }
        }),
    )
    .await;

    // Lê ETag atual da conta da conversa para trocar manualmente via PUT.
    let r_get = req(
        amb.porta,
        "GET",
        &format!("/api/v1/sessoes/{sid}/conta"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_get.status, 200, "GET conta: {}", r_get.json());
    let etag = r_get.json()["etag"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    let r_put = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/sessoes/{sid}/conta"),
        TOK_ANA,
        Some(&json!({ "conta_id": "ct_man_b", "etag_base": etag })),
    )
    .await;
    assert_eq!(r_put.status, 200, "PUT conta falhou: {}", r_put.json());

    // Flag precisa estar gravada logo após o PUT.
    let sess_pos_put: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
    assert!(
        sess_pos_put.get("continuidade_pendente").is_some(),
        "troca manual com sessao_acp_renovada deve gravar continuidade_pendente"
    );

    // 1ª tentativa de envio falha no nó: continuidade_pendente NÃO pode ser perdida.
    let r_fail = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "sim" })),
    )
    .await;
    assert_ne!(r_fail.status, 200);
    let sess_pos_falha: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
    assert!(
        sess_pos_falha.get("continuidade_pendente").is_some(),
        "erro no nó não pode limpar continuidade_pendente"
    );

    // 2ª tentativa tem sucesso e leva o anexo com o histórico completo.
    falhar_envio.store(false, Ordering::SeqCst);
    log_no.lock().unwrap().clear();
    let r_ok = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "sim" })),
    )
    .await;
    assert_eq!(r_ok.status, 200, "segundo envio falhou: {}", r_ok.json());

    let cmds = log_no.lock().unwrap().clone();
    let envio = cmds
        .iter()
        .find(|c| c["nome"] == "sessao.enviar")
        .expect("sessao.enviar");
    let anexo_txt = envio["dados"]["anexos"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["nome"] == "Contexto da conversa anterior"))
        .and_then(|x| x["texto"].as_str())
        .expect("anexo de continuidade ausente na retentativa");
    assert!(anexo_txt.contains("remover a regra da Cloudflare"));
    assert!(anexo_txt.contains("so-publicados-indice"));

    let sess_final: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
    assert!(sess_final.get("continuidade_pendente").is_none());
}

/// Retorno automático à conta primária (`retornar_a_primaria = 1`) com `sessao_acp_renovada: true`
/// também injeta o contexto no mesmo `sessao.enviar`.
#[tokio::test]
async fn retorno_a_primaria_pre_envio_preserva_continuidade() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let no = "no-cont-3";
    let sid = "s-cont-primaria";

    let log_no = amb
        .registrar_no(no, move |nome, dados| match nome {
            "sessao.trocar_perfil" => json!({
                "ok": true,
                "resultado": {
                    "perfil_anterior": "c10-ct_sec_02",
                    "perfil_novo": dados["perfil"],
                    "reiniciou_processo": false,
                    "sessao_acp_renovada": true
                }
            }),
            "sessao.enviar" => json!({
                "ok": true,
                "resultado": { "situacao": "entregue_agora" }
            }),
            _ => json!({ "ok": true, "resultado": {} }),
        })
        .await;

    amb.inserir_conta_pronta("ct_prim_01", "antigravity", "Primaria", no, "c10-ct_prim_01")
        .await;
    amb.inserir_conta_pronta("ct_sec_02", "antigravity", "Secundaria", no, "c10-ct_sec_02")
        .await;

    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 1, 0, 'ordem_fila', 'v1', ?1, 'etag-prim-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
         VALUES ('ana@exemplo.com', 'ct_prim_01', 1, 1), ('ana@exemplo.com', 'ct_sec_02', 2, 1)",
    )
    .execute(pool)
    .await
    .unwrap();

    amb.srv
        .banco
        .gravar(
            SESSOES,
            sid,
            &json!({
                "sessao": sid,
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "area": "trabalho",
                "pasta": amb.pasta_trabalho,
                "estado": "dormindo",
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "perfil": "c10-ct_sec_02",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        sid,
        "ana@exemplo.com",
        no,
        "antigravity",
        "ct_sec_02",
        "contingencia",
    )
    .await
    .unwrap();

    amb.inserir_evento_consumo(
        1,
        1,
        sid,
        no,
        "mensagem.pedaco",
        &json!({
            "no": no,
            "sessao": sid,
            "nome": "mensagem.pedaco",
            "dados": { "de": "agente", "mensagem": "m-p1", "texto": "Passo anterior concluído na conta secundária." }
        }),
    )
    .await;

    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "pode continuar" })),
    )
    .await;
    assert_eq!(r.status, 200, "envio retorno primaria: {}", r.json());

    let cmds = log_no.lock().unwrap().clone();
    assert!(
        cmds.iter()
            .any(|c| c["nome"] == "sessao.trocar_perfil" && c["dados"]["perfil"] == "c10-ct_prim_01"),
        "deve ter voltado para a primária"
    );
    let envio = cmds
        .iter()
        .find(|c| c["nome"] == "sessao.enviar")
        .expect("sessao.enviar");
    let anexo_txt = envio["dados"]["anexos"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["nome"] == "Contexto da conversa anterior"))
        .and_then(|x| x["texto"].as_str())
        .expect("anexo de continuidade ausente no retorno à primária");
    assert!(anexo_txt.contains("Passo anterior concluído na conta secundária."));
}
