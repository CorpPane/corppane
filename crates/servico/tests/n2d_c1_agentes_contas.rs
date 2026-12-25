//! Suíte de integração da Fatia N2d C1 (camada servidor de contas de agentes,
//! login conduzido, verificação sob demanda `EP12-04`, modelos `EP12-03`,
//! isolamento de perfis, regras, fila, consumo e conta da conversa).
//!
//! Cobertura explícita: `TC10-02, 06, 07, 10, 11, 14, 19, 20, 21, 22, 23, 24,
//! 25, 26, 29, 33, 34, 35, 36` e `TC12-03` (lado servidor).
//! (`TC10-12` e `TC10-37` estão cobertos em `crates/fundacao/tests/agentes_contas_050.rs`.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod z14_comum;

use serde_json::{Value, json};
use servico::agentes_contas::{
    GuardaAberturaChaveEmVoo, GuardaConferenciaEmVoo, pedido_credencial_agente,
    pedido_login_codigo, processar_eventos_lote_no, resolver_conta_automatica,
    sanitizar_evento_antes_de_gravar,
};
use servico::banco::{self, NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use z14_comum::{abrir_dominio, emitir_desafio_em};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ORIGEM_RUIM: &str = "https://malicioso.invalid";
const TOK_ADM: &str = "tok-c1-adm-0123456789abcdef";
const TOK_ANA: &str = "tok-c1-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-c1-bia-0123456789abcdef";
const TOK_SOAPPS: &str = "tok-c1-soapps-0123456789abcdef";
const TOK_SVC: &str = "tok-c1-svc-0123456789abcdef";
const TOK_SVC_LIM: &str = "tok-c1-svclim-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

struct Resp {
    status: u16,
    cabeca: String,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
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
    tok: Option<&str>,
    origem_opt: Option<&str>,
    idem: Option<&str>,
    corpo: Option<&Value>,
) -> Resp {
    req_raw_prazo(porta, metodo, caminho, tok, origem_opt, idem, corpo, 15).await
}

/// [`req_raw`] com prazo de leitura próprio (a rota que espera o nó até 25 s precisa de mais).
#[allow(clippy::too_many_arguments)]
async fn req_raw_prazo(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: Option<&str>,
    origem_opt: Option<&str>,
    idem: Option<&str>,
    corpo: Option<&Value>,
    prazo_s: u64,
) -> Resp {
    let corpo_str = corpo.map(|v| v.to_string()).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    if let Some(t) = tok {
        s.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(o) = origem_opt {
        s.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(k) = idem {
        s.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    if !dados.is_empty() {
        s.push_str("Content-Type: application/json\r\n");
    }
    s.push_str("\r\n");
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(dados).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(prazo_s), c.read_to_end(&mut buf))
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
    Resp {
        status,
        cabeca,
        corpo,
    }
}

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&Value>) -> Resp {
    let idem = if metodo != "GET" {
        Some(util::novo_id("idk").unwrap())
    } else {
        None
    };
    req_raw(
        porta,
        metodo,
        caminho,
        Some(tok),
        Some(ORIGEM_OK),
        idem.as_deref(),
        corpo,
    )
    .await
}

fn mk_token(t: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor, escopos: &[&str]) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: escopos.iter().map(|s| (*s).to_owned()).collect(),
    }
}

struct Ambiente {
    porta: u16,
    srv: Arc<Srv>,
    /// Z14: domínio real (C3), para as rotas de agente conferirem a prova da casa.
    nucleo: Arc<NucleoDominio>,
    _dir: tempfile::TempDir,
}

impl Ambiente {
    async fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        let raiz = std::fs::canonicalize(&raiz).unwrap();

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
                mk_token(
                    TOK_ADM,
                    "adm@exemplo.com",
                    Papel::Administrador,
                    TipoAtor::Pessoa,
                    &[],
                ),
                mk_token(
                    TOK_ANA,
                    "ana@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Pessoa,
                    &[],
                ),
                mk_token(
                    TOK_BIA,
                    "bia@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Pessoa,
                    &[],
                ),
                mk_token(
                    TOK_SOAPPS,
                    "app@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Pessoa,
                    &[],
                ),
                mk_token(
                    TOK_SVC,
                    "adm@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Servico,
                    &[],
                ),
                mk_token(
                    TOK_SVC_LIM,
                    "adm@exemplo.com",
                    Papel::Usuario,
                    TipoAtor::Servico,
                    &["agentes:limites:ler"],
                ),
            ],
            origens_permitidas: vec![ORIGEM_OK.to_owned()],
            limites: Limites {
                escritas_por_minuto: 500,
                aberturas_por_minuto: 200,
                // TC10-19: o teto configurado vale (a 11ª conta pessoal é recusada).
                contas_pessoais_por_provedor: 10,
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
                membros: vec![
                    "adm@exemplo.com".to_owned(),
                    "ana@exemplo.com".to_owned(),
                    "bia@exemplo.com".to_owned(),
                ],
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
        for (p, nome, papel, escopo) in [
            ("adm@exemplo.com", "Admin", "administrador", "completo"),
            ("ana@exemplo.com", "Ana", "usuario", "completo"),
            ("bia@exemplo.com", "Bia", "usuario", "completo"),
            ("app@exemplo.com", "AppOnly", "usuario", "so_apps"),
        ] {
            sqlx::query(
                "INSERT INTO auth_contas \
                 (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
                 VALUES (?1, ?1, ?2, ?3, ?4, 'local', 'ativa', ?5, ?6, ?6) \
                 ON CONFLICT(pessoa) DO NOTHING",
            )
            .bind(p)
            .bind(nome)
            .bind(papel)
            .bind(escopo)
            .bind(HASH_SENHA_DEMO)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
        }

        // Z14: domínio real sobre os mesmos bancos (como `tests/i2_comum`): as rotas de agente
        // conferem a prova de Nível 3/titular no C3 dele.
        let nucleo = abrir_dominio(
            &srv,
            &["adm@exemplo.com", "ana@exemplo.com", "bia@exemplo.com"],
        )
        .await;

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
            nucleo,
            _dir: dir,
        }
    }

    async fn registrar_no(
        &self,
        no_id: &str,
        dono: &str,
        autorizados: &[&str],
        ultimo_estado: Option<Value>,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": dono,
            "autorizados": autorizados,
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "leo",
            "ultimo_no_estado": ultimo_estado,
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
                    // `{"__so_recebido": true}`: o nó confirma o recebimento e não responde (o
                    // servidor espera o prazo e fica com `Resultado::EmAndamento`).
                    if resp_body["__so_recebido"] == true {
                        if let Some(p) = travar(&con_c.pendentes).get(&id) {
                            p.recebido.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        continue;
                    }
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

    async fn emitir_desafio(&self, pessoa: &str, tipo: &str, acao: &str, alvo: &Value) -> String {
        emitir_desafio_em(&self.nucleo, pessoa, tipo, acao, alvo).await
    }

    async fn criar_token_aparelho(&self, pessoa: &str, escopo: &str) -> String {
        let agora = util::agora_unix();
        let ap_id = util::novo_id("ap").unwrap();
        let tok = format!("orq_at_{}", util::sha256_hex(ap_id.as_bytes()));
        let tok_hash = util::sha256_hex(tok.as_bytes());
        sqlx::query(
            "INSERT INTO sessoes_dispositivo \
             (aparelho_id, pessoa, nome, plataforma, chave_publica, algoritmo_chave, escopo, \
              versao_seguranca, epoca_aparelhos, epoca_seguranca_global, criado_em, ultimo_uso_em) \
             VALUES (?1, ?2, 'Teste', 'desktop_linux', ?3, 'ed25519', ?4, 1, 1, 1, ?5, ?5)",
        )
        .bind(&ap_id)
        .bind(pessoa)
        .bind(format!("kpub-{ap_id}"))
        .bind(escopo)
        .bind(agora)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO aparelhos_tokens_acesso \
             (token_hash, aparelho_id, familia_id, criado_em, expira_em) \
             VALUES (?1, ?2, 'fam1', ?3, ?4)",
        )
        .bind(&tok_hash)
        .bind(&ap_id)
        .bind(agora)
        .bind(agora + 600)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();
        tok
    }

    async fn aprovar_isolamento_no(&self, no_id: &str, provedor: &str) {
        let agora = util::agora_unix();
        sqlx::query(
            "INSERT INTO agentes_provedores_nos (no_id, provedor, estado, motivo, prova_ok_em, atualizado_em) \
             VALUES (?1, ?2, 'ligado', '', ?3, ?3) \
             ON CONFLICT(no_id, provedor) DO UPDATE SET estado = 'ligado', prova_ok_em = ?3, atualizado_em = ?3",
        )
        .bind(no_id)
        .bind(provedor)
        .bind(agora)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();
    }

    async fn inserir_conta_ativa(
        &self,
        provedor: &str,
        escopo: &str,
        dono: Option<&str>,
        apelido: &str,
        no_id: &str,
        perfil: &str,
    ) -> String {
        let cid = format!(
            "ct_{}",
            &util::sha256_hex(util::novo_id("c").unwrap().as_bytes())[..20]
        );
        let agora = util::agora_unix();
        let quem_usa = if escopo == "time" { "lista" } else { "dono" };
        let criador = dono.unwrap_or("adm@exemplo.com");
        let desafio_tipo = if escopo == "time" {
            "admin_nivel3"
        } else {
            "titular_reauth"
        };
        let dhash = util::sha256_hex(cid.as_bytes());
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'login_assinatura', '', ?5, ?6, \
                     'ativa', 0, 'ativa', 'vigente', \
                     ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14, ?14)",
        )
        .bind(&cid)
        .bind(escopo)
        .bind(dono)
        .bind(provedor)
        .bind(apelido)
        .bind(quem_usa)
        .bind(if escopo == "time" { Some("adm@exemplo.com") } else { None })
        .bind(if escopo == "time" { Some(agora) } else { None })
        .bind(if escopo == "time" { "risco-1" } else { "" })
        .bind(criador)
        .bind(desafio_tipo)
        .bind(&dhash)
        .bind(format!("et_{}", &dhash[..12]))
        .bind(agora)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', ?4, ?5, ?5, ?5)",
        )
        .bind(&cid)
        .bind(no_id)
        .bind(perfil)
        .bind(criador)
        .bind(agora)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();

        servico::agentes_contas::garantir_linhas_cota_da_conta(self.srv.banco.pool_nucleo(), &cid)
            .await
            .unwrap();
        cid
    }
}

fn handler_ok(_nome: &str, _dados: &Value) -> Value {
    json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "ana@fornecedor.invalid",
        "impressao": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "plano": "Pro",
        "sessao": "s_mock_1",
        "revogacao_no_fornecedor": "nao_feita",
    })
}

// =========================================================================
// TC10-02: matriz de papéis, ordem 401 antes de 403, aparelhos e POST /verificacao
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_02_matriz_papeis_ordem_middleware_e_verificacao() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-adm", "adm@exemplo.com", &[], None, |nome, _| {
        if nome == "perfil.conferir" {
            json!({
                "autenticado": false,
                "verificacao_pendente": true,
                "host_verificacao": "accounts.google.com",
                "url_verificacao": "https://accounts.google.com/o/oauth2/verify?state=ok123"
            })
        } else {
            json!({})
        }
    })
    .await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;

    // 1. Sem credencial + Origin hostil -> 401 ANTES de 403.
    let r = req_raw(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        None,
        Some(ORIGEM_RUIM),
        Some("k-1"),
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        r.status,
        401,
        "401 deve preceder 403 de Origin: {}",
        r.texto()
    );

    // 2. Parâmetro sensível na URL -> 401 mesmo com Bearer válido.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas?codigo=segredo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 401);

    // 3. `so_apps` e `servico` bloqueados com 403 em 100% das rotas C10.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_SOAPPS,
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    for tok_s in [TOK_SVC, TOK_SVC_LIM] {
        let r = req(
            amb.porta,
            "GET",
            "/api/v1/config/agentes/contas",
            tok_s,
            None,
        )
        .await;
        assert_eq!(r.status, 403, "servico nunca acessa /config/agentes/contas");
    }

    // 4. Aparelhos `leitura` vs `operacao` vs `admin`.
    let tok_leitura = amb.criar_token_aparelho("ana@exemplo.com", "leitura").await;
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        &tok_leitura,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        &tok_leitura,
        Some(&json!({ "troca_automatica": false, "itens": [] })),
    )
    .await;
    assert_eq!(r.status, 403, "aparelho leitura bloqueado em mutação");

    // 5. Conta pessoal da Ana e conta do time do Admin em `verificacao_pendente`.
    let ct_ana = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "Ana AG",
            "no-ana",
            "c10-ana-1",
        )
        .await;
    let ct_time = amb
        .inserir_conta_ativa(
            "antigravity",
            "time",
            None,
            "Time AG",
            "no-adm",
            "c10-adm-1",
        )
        .await;
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente', motivo_local = 'verificacao_pendente' \
          WHERE conta_id IN (?1, ?2)",
    )
    .bind(&ct_ana)
    .bind(&ct_time)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    // Admin NÃO enxerga conta pessoal da Ana (404 sem oráculo).
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_ana}/verificacao"),
        TOK_ADM,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 404);

    // Membro comum em conta do time -> 403/404.
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/verificacao"),
        TOK_ANA,
        Some(&json!({})),
    )
    .await;
    assert!(matches!(r.status, 403 | 404), "status={}", r.status);

    // Admin com aparelho `operacao` em POST .../verificacao de conta do time -> 403.
    let tok_adm_op = amb
        .criar_token_aparelho("adm@exemplo.com", "operacao")
        .await;
    let d_n3 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.verificacao",
            &json!({ "conta_id": ct_time, "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/verificacao"),
        &tok_adm_op,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_n3 })),
    )
    .await;
    assert_eq!(
        r.status,
        403,
        "operacao bloqueado em Nível 3: {}",
        r.texto()
    );

    // Admin com desafio do regime ERRADO (`titular_reauth` em vez de `admin_nivel3`) -> 403
    // `auth.dominio_desafio_invalido` (Z14: prova da casa, `i2_comum::exigir_nivel3`).
    let tok_adm_adm = amb.criar_token_aparelho("adm@exemplo.com", "admin").await;
    let d_errado = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.verificacao",
            &json!({ "conta_id": ct_time, "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/verificacao"),
        &tok_adm_adm,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_errado })),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.dominio_desafio_invalido");

    // Admin com aparelho `admin` + `admin_nivel3` válido -> 200!
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/verificacao"),
        &tok_adm_adm,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_n3 })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["host_verificacao"], "accounts.google.com");
    assert!(r.cabeca.contains("cache-control: no-store"));

    // Reusar o mesmo desafio `d_n3` -> 403 `auth.desafio_expirado` (uso único da casa)!
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/verificacao"),
        &tok_adm_adm,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_n3 })),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.desafio_expirado");

    // Auditoria de recusas gravada no eventos.db.
    let qtd_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'recusa_autorizacao'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert!(qtd_aud >= 4, "esperava recusas auditadas, veio {qtd_aud}");
}

// =========================================================================
// TC10-06 + TC10-34: conta do time, materialização, condução e perda de alcance
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_06_e_34_conta_do_time_alcance_e_perda_de_alcance() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-adm", "adm@exemplo.com", &[], None, handler_ok)
        .await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;

    // 1. Criar conta do time sem risco -> 422 conta.risco_nao_aceito.
    let d1 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.criar",
            &json!({ "provedor": "claude", "tipo": "login_assinatura", "escopo_conta": "time", "no_id": "no-adm", "risco_aviso_versao": "" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude", "tipo": "login_assinatura", "escopo_conta": "time",
            "apelido": "Claude Time", "no_id": "no-adm", "desafio_id": d1
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.risco_nao_aceito");

    // 2. Insere conta do time ativa e libera acesso para Ana (regra `propria_senao_time`).
    let ct_time = amb
        .inserir_conta_ativa(
            "claude",
            "time",
            None,
            "Claude Time",
            "no-adm",
            "c10-time-adm",
        )
        .await;
    let etag_ct: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_time)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let d_ac = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_time, "quem_usa": "lista", "acessos": ["ana@exemplo.com"] }),
        )
        .await;
    let r = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_time}/acessos"),
        TOK_ADM,
        Some(&json!({
            "quem_usa": "lista",
            "acessos": ["ana@exemplo.com"],
            "etag_base": etag_ct,
            "desafio_id": d_ac
        })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // Regra `propria_senao_time` para Ana.
    let d_rg = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.regras",
            &json!({ "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "claude", "regra": "propria_senao_time" }] }),
        )
        .await;
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/regras",
        TOK_ADM,
        Some(&json!({
            "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "claude", "regra": "propria_senao_time" }],
            "desafio_id": d_rg
        })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // 3. Ana vê conta do time SEM `acessos`, SEM `identificacao_mascarada` e SEM nós do admin.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let ct_visto = r.json()["contas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conta_id"] == ct_time)
        .cloned()
        .unwrap();
    assert!(ct_visto.get("acessos").is_none());
    assert_eq!(ct_visto["identificacao_mascarada"], "");
    assert_eq!(
        ct_visto["identificacao"], "",
        "#104672: membro não vê o e-mail da conta do time"
    );
    assert_eq!(ct_visto["perfis"].as_array().unwrap().len(), 0);

    // 4. Ana pede materialização no próprio nó -> nasce `aguardando_administrador`;
    //    Ana NÃO vê `endereco`, NÃO envia código e NÃO assume!
    let d_mat = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.materializar",
            &json!({ "conta_id": ct_time, "no_id": "no-ana" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time}/materializar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana", "desafio_id": d_mat })),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    let login_id = r.json()["login"]["login_id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["login"]["estado"], "aguardando_administrador");

    let r = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/logins/{login_id}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["login"]["conduz"], false);
    assert!(r.json()["login"].get("endereco").is_none());

    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/logins/{login_id}/assumir"),
        TOK_ANA,
        Some(&json!({ "desafio_id": "x" })),
    )
    .await;
    assert_eq!(r.status, 403);

    // Admin assume com N3 -> passa para `preparando`, `conduz: true`.
    let d_ass = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_login.assumir",
            &json!({ "login_id": login_id }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/logins/{login_id}/assumir"),
        TOK_ADM,
        Some(&json!({ "desafio_id": d_ass })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["login"]["conduz"], true);

    // 5. TC10-34: retirar Ana da lista derruba padrão, fila, conversa, login e marca perfil `removendo`!
    // Marca perfil no nó da Ana como `pronto` e cria padrão + conversa da Ana na conta do time.
    let agora = util::agora_unix();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'pronto', conferido_em = ?1 WHERE conta_id = ?2 AND no_id = 'no-ana'",
    )
    .bind(agora)
    .bind(&ct_time)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) VALUES ('ana@exemplo.com', 'claude', ?1, ?2)",
    )
    .bind(&ct_time)
    .bind(agora)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_conversas (sessao_id, pessoa, no_id, provedor, conta_id, escolha, etag, criado_em, atualizado_em) \
         VALUES ('s_ana_time', 'ana@exemplo.com', 'no-ana', 'claude', ?1, 'padrao', 'et_conv_1234', ?2, ?2)",
    )
    .bind(&ct_time)
    .bind(agora)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let etag2: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_time)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let d_rem_ac = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_time, "quem_usa": "lista", "acessos": [] }),
        )
        .await;
    let r = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_time}/acessos"),
        TOK_ADM,
        Some(&json!({ "quem_usa": "lista", "acessos": [], "etag_base": etag2, "desafio_id": d_rem_ac })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    let pad_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_padrao WHERE pessoa = 'ana@exemplo.com'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(pad_qtd, 0, "padrão deve ser limpo na perda de alcance");

    let (conv_cid, conv_ant): (Option<String>, String) = sqlx::query_as(
        "SELECT conta_id, conta_anterior FROM agentes_contas_conversas WHERE sessao_id = 's_ana_time'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(conv_cid, None);
    assert_eq!(conv_ant, ct_time);

    let (log_est, log_mot): (String, String) =
        sqlx::query_as("SELECT estado, motivo_fim FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&login_id)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(log_est, "cancelado");
    assert_eq!(log_mot, "perda_de_alcance");

    // Perfil do nó do admin segue `pronto`!
    let est_adm: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&ct_time)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(est_adm, "pronto");
}

// =========================================================================
// TC10-07 + TC10-15: chave_api, nunca padrão, cofre e credencial_agente.obter
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_07_chave_api_e_credencial_sob_demanda() {
    let amb = Ambiente::novo().await;
    // M-5: conta restrita só abre sessão com a pasta dentro da raiz da área.
    let pasta_area = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let recusar_conf = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rec_c = recusar_conf.clone();
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, move |nome, _| {
        if nome == "perfil.conferir" && rec_c.load(std::sync::atomic::Ordering::SeqCst) {
            return json!({ "autenticado": false });
        }
        handler_ok(nome, &Value::Null)
    })
    .await;

    // 1. Sem `cobranca` -> 422 conta.cobranca_nao_confirmada.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "chave_api", "escopo_conta": "pessoal",
            "apelido": "API 1", "no_id": "no-ana",
            "chave": { "valor": "sk-ant-api03-TESTE_SEGREDO_ISCA_777" }
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.cobranca_nao_confirmada");

    // 2. Formato inválido -> 422 conta.chave_formato_invalido.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "chave_api", "escopo_conta": "pessoal",
            "apelido": "API 1", "no_id": "no-ana",
            "chave": { "valor": "invalida" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.chave_formato_invalido");

    // 3. Conferência recusa chave -> 422 conta.chave_recusada sem sobrar chave no cofre.
    recusar_conf.store(true, std::sync::atomic::Ordering::SeqCst);
    let d_rec = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({ "provedor": "claude", "tipo": "chave_api", "escopo_conta": "pessoal", "no_id": "no-ana", "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "chave_api", "escopo_conta": "pessoal",
            "apelido": "API Recusada", "no_id": "no-ana",
            "chave": { "valor": "sk-ant-api03-RECUSADA_ISCA_000111222" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_rec
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.chave_recusada");
    let sobrou: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(sobrou, 0, "não deve sobrar chave no cofre após recusa");

    // 4. Criação válida SEM desafio (: a sessão basta para adicionar conta) -> 201,
    //    GET mostra apenas sufixo mascarado.
    recusar_conf.store(false, std::sync::atomic::Ordering::SeqCst);
    let segredo = "sk-ant-api03-SEGREDO_ISCA_ABCD1234";
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "chave_api", "escopo_conta": "pessoal",
            "apelido": "API Boa", "no_id": "no-ana",
            "chave": { "valor": segredo },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let (tipo_gravado, id_gravado): (String, Option<String>) = sqlx::query_as(
        "SELECT desafio_tipo, desafio_id FROM agentes_contas WHERE apelido = 'API Boa'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(tipo_gravado, "titular_reauth");
    assert!(
        id_gravado.is_none(),
        "sem desafio, nada de desafio_id gravado"
    );

    // 4b. Sem desafio continua valendo quem pode: membro não cria conta do time (Nível 3 exige
    //     administrador) e nada é gravado.
    let r_time = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "chave_api", "escopo_conta": "time",
            "apelido": "API Time Membro", "no_id": "no-ana",
            "chave": { "valor": "sk-ant-api03-MEMBRO_TIME_ISCA_9876" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_time.status, 403, "{}", r_time.texto());
    let qtd_time: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE apelido = 'API Time Membro'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(qtd_time, 0);
    assert!(!r.texto().contains(segredo), "resposta jamais ecoa segredo");
    let ct_id = r.json()["conta"]["conta_id"].as_str().unwrap().to_owned();
    let etag_ct = r.json()["conta"]["etag"].as_str().unwrap().to_owned();
    assert!(
        r.json()["conta"]["chave"]["sufixo_mascarado"]
            .as_str()
            .unwrap()
            .ends_with("1234")
    );

    // 5. `chave_api` nunca pode ser padrão (`422 conta.api_nunca_padrao`).
    let r = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_id}"),
        TOK_ANA,
        Some(&json!({ "padrao": true, "etag_base": etag_ct })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.api_nunca_padrao");

    // 6. Fila com `chave_api` `entra = true` sem `cobranca_confirmada` -> 422 `fila.api_requer_confirmacao`.
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": false,
            "itens": [{ "conta_id": ct_id, "posicao": 1, "entra": true }]
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "fila.api_requer_confirmacao");

    // Com `cobranca_confirmada: true` -> 200!
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": false,
            "itens": [{ "conta_id": ct_id, "posicao": 1, "entra": true, "cobranca_confirmada": true }]
        })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // 7. Credencial de serviço informando `conta_id` na abertura -> 403 `conta.escolha_so_pessoa`.
    amb.registrar_no("no-adm", "adm@exemplo.com", &[], None, handler_ok)
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_SVC,
        Some(&json!({
            "no": "no-adm", "agente": "claude", "conta_id": ct_id,
            "pasta": &pasta_area, "modo": {}, "primeiro_pedido": { "texto": "oi", "origem": "aplicativo" }
        })),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "conta.escolha_so_pessoa");

    // 8. TC10-15 + C3: `credencial_agente.obter` fora das situações autorizadas -> recusado;
    //    durante conferência com finalidade canônica rev 7 `"conferir"` -> entrega segredo!
    let pnome: String = sqlx::query_scalar(
        "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_id)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let neg = pedido_credencial_agente(
        &amb.srv,
        "no-ana",
        &json!({ "id": "p1", "dados": { "perfil": pnome, "finalidade": "sessao" } }),
    );
    assert_eq!(neg["ok"], false);

    let _g_conf = GuardaConferenciaEmVoo::entrar(amb.srv.agentes.clone(), "no-ana", &pnome);
    let ok_cred = pedido_credencial_agente(
        &amb.srv,
        "no-ana",
        &json!({ "id": "p2", "dados": { "perfil": pnome, "finalidade": "conferir" } }),
    );
    drop(_g_conf);
    assert_eq!(ok_cred["ok"], true, "{ok_cred}");
    assert_eq!(ok_cred["resultado"]["segredo"], segredo);
}

// =========================================================================
// TC10-10 + TC10-19 + TC10-29: provedores/tipos desligados, tetos, apelido, pausa e sem_conta
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_10_19_29_desligados_tetos_apelido_e_sem_conta() {
    let amb = Ambiente::novo().await;
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        Some(json!({ "agentes": [{ "agente": "codex", "instalado": false }] })),
        handler_ok,
    )
    .await;

    // 1. token_longo -> 422 conta.tipo_desligado.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "token_longo", "escopo_conta": "pessoal",
            "apelido": "TL", "no_id": "no-ana"
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.tipo_desligado");

    // 2. gemini sem linha prévia em agentes_provedores_nos não é mais barrado por isolamento_nao_provado.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "gemini", "tipo": "login_assinatura", "escopo_conta": "pessoal",
            "apelido": "Gem", "no_id": "no-ana"
        })),
    )
    .await;
    assert_ne!(r.codigo(), "conta.provedor_desligado");

    // 3. `claude` sem linha prévia em agentes_provedores_nos não é barrado por isolamento_nao_provado.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "login_assinatura", "escopo_conta": "pessoal",
            "apelido": "Cl", "no_id": "no-ana"
        })),
    )
    .await;
    assert_ne!(r.codigo(), "conta.provedor_desligado");

    // 4. Apelido com forma de e-mail ou > 60 chars -> 400.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "antigravity", "tipo": "login_assinatura", "escopo_conta": "pessoal",
            "apelido": "ana@exemplo.com", "no_id": "no-ana"
        })),
    )
    .await;
    assert_eq!(r.status, 400);

    // 5. TC10-19: 11ª conta pessoal de `claude` -> 422 conta.teto_pessoal.
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    for i in 1..=10 {
        amb.inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            &format!("Claude {i}"),
            "no-ana",
            &format!("c10-p-{i}"),
        )
        .await;
    }
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude", "tipo": "login_assinatura", "escopo_conta": "pessoal",
            "apelido": "Claude 11", "no_id": "no-ana"
        })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.teto_pessoal");

    // 6. TC10-29: semente `ct_sem_conta_opencode` visível a toda pessoa completa e pode virar padrão.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let sem_conta = r.json()["contas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conta_id"] == "ct_sem_conta_opencode")
        .cloned()
        .expect("semente ct_sem_conta_opencode presente");
    assert_eq!(sem_conta["tipo"], "sem_conta");
    let et_sc = sem_conta["etag"].as_str().unwrap().to_owned();
    let r = req(
        amb.porta,
        "PATCH",
        "/api/v1/config/agentes/contas/ct_sem_conta_opencode",
        TOK_ANA,
        Some(&json!({ "padrao": true, "etag_base": et_sc })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["conta"]["padrao"], true);
}

// =========================================================================
// TC10-11 + TC10-23 + TC10-24 + TC10-25 + TC12-03: verificação sob demanda,
// UrlVolatil zero-persistência, suspeita de renovação e modelos EP12-03
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_11_23_24_25_e_tc12_03_verificacao_url_volatil_e_modelos() {
    let amb = Ambiente::novo().await;
    let url_alvo = Arc::new(Mutex::new(
        "https://accounts.google.com/verify?token=ISCA_VERIF_NUNCA_DISCO_9876".to_owned(),
    ));
    let url_c = url_alvo.clone();
    let cmd_log = amb
        .registrar_no("no-ana", "ana@exemplo.com", &[], None, move |nome, dados| {
            if nome == "perfil.conferir" {
                if dados["ler_url_verificacao"] == true {
                    return json!({
                        "autenticado": false,
                        "verificacao_pendente": true,
                        "host_verificacao": "accounts.google.com",
                        "url_verificacao": url_c.lock().unwrap().clone(),
                    });
                }
                return json!({
                    "autenticado": true,
                    "verificacao_pendente": false,
                    "opcoes": {
                        "modelos": [
                            { "id": "gemini-3-pro", "nome": "Gemini 3 Pro", "grupo_cota": "gemini" },
                            { "id": "claude-sonnet-4", "nome": "Claude Sonnet 4", "grupo_cota": "claude_gpt" }
                        ],
                        "esforcos": ["baixo", "medio", "alto"]
                    }
                });
            }
            handler_ok(nome, dados)
        })
        .await;

    let ct_ag = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "AG Ana",
            "no-ana",
            "c10-ag-1",
        )
        .await;

    // 1. TC10-11: campo desconhecido `estado_tecnico` em PATCH -> 400.
    let r = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_ag}"),
        TOK_ANA,
        Some(&json!({ "estado_tecnico": "ativa", "etag_base": "x" })),
    )
    .await;
    assert_eq!(r.status, 400);

    // 2. TC10-11: com outra sessão saudável < 120s, 1º `autenticado: false` só soma suspeita; 2º marca `sem_login`.
    amb.srv
        .agentes
        .registrar_sessao_saudavel("no-ana", "c10-ag-1", "s_saudavel_1");
    let ev_sem = json!({
        "nome": "conta.estado",
        "sessao": "s_outra_2",
        "dados": { "perfil": "c10-ag-1", "autenticado": false }
    });
    processar_eventos_lote_no(&amb.srv, "no-ana", std::slice::from_ref(&ev_sem)).await;
    let (est1, susp1): (String, i64) = sqlx::query_as(
        "SELECT estado_local, suspeitas_renovacao FROM agentes_contas_perfis WHERE conta_id = ?1",
    )
    .bind(&ct_ag)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        est1, "pronto",
        "1ª leitura com sessão saudável não deve derrubar"
    );
    assert_eq!(susp1, 1);

    processar_eventos_lote_no(&amb.srv, "no-ana", &[ev_sem]).await;
    let est2: String =
        sqlx::query_scalar("SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1")
            .bind(&ct_ag)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(est2, "sem_login", "2ª leitura deve marcar sem_login");

    // 3. Sanitização pré-gravação remove `url_verificacao` e e-mail cru em `conta.estado` (`EP10-18`, `TC12-03`).
    let mut ev_verif = json!({
        "nome": "conta.estado",
        "dados": {
            "perfil": "c10-ag-1",
            "conta_id": "ct_forjado_pelo_no",
            "verificacao_pendente": true,
            "host_verificacao": "accounts.google.com",
            "url_verificacao": "https://accounts.google.com/v?isca=ISCA_EVENTO_CRU_555",
            "rotulo": "isca.vazada@dominio-secreto.invalid"
        }
    });
    sanitizar_evento_antes_de_gravar(&mut ev_verif);
    assert!(ev_verif["dados"].get("url_verificacao").is_none());
    assert!(ev_verif["dados"].get("conta_id").is_none());
    assert!(ev_verif["dados"].get("rotulo").is_none());

    processar_eventos_lote_no(&amb.srv, "no-ana", &[ev_verif]).await;
    let est_ct: String =
        sqlx::query_scalar("SELECT estado_conta FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_ag)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(est_ct, "verificacao_pendente");

    // 4. POST /contas/{id}/verificacao devolve URL volátil válida com `Cache-Control: no-store`
    //    e NUNCA persiste a URL em nucleo.db nem eventos.db (`TC12-03`).
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_ag}/verificacao"),
        TOK_ANA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(r.cabeca.contains("cache-control: no-store"));
    assert_eq!(
        r.json()["url_verificacao"],
        "https://accounts.google.com/verify?token=ISCA_VERIF_NUNCA_DISCO_9876"
    );

    // Varredura em SQLite (`idempotencia_http`, `agentes_contas_auditoria`, `avisos_central`).
    let em_idem: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM idempotencia_http WHERE resposta_json LIKE '%ISCA_VERIF_NUNCA_DISCO_9876%'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let em_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE detalhe LIKE '%ISCA_VERIF_NUNCA_DISCO_9876%' OR detalhe LIKE '%://%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        em_idem, 0,
        "url_verificacao jamais vai para idempotencia_http"
    );
    assert_eq!(em_aud, 0, "url_verificacao jamais vai para auditoria");

    // 5. URL hostil devolvida pelo nó -> 422 `login.endereco_fora_da_lista`, nunca retornada!
    *url_alvo.lock().unwrap() = "https://phishing.invalid/roubar?token=ISCA_HOSTIL_111".to_owned();
    // Zera taxa de verificação em memória para testar logo em seguida.
    travar(&amb.srv.agentes.taxa_verificacao).clear();
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_ag}/verificacao"),
        TOK_ANA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 422, "{}", r.texto());
    assert_eq!(r.codigo(), "login.endereco_fora_da_lista");
    assert!(!r.texto().contains("ISCA_HOSTIL_111"));

    // 6. POST /contas/{id}/verificacao-concluida para `antigravity` (`verificacao_exige_sonda_turno = false`)
    //    envia `perfil.conferir` SEM `confirmar_desbloqueio: true` e restaura `ativa` + popula `opcoes`!
    let r = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_ag}/verificacao-concluida"),
        TOK_ANA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    assert_eq!(r.json()["confirmar_desbloqueio"], false);
    let ultimo_cmd = cmd_log.lock().unwrap().last().cloned().unwrap();
    assert!(ultimo_cmd["dados"].get("confirmar_desbloqueio").is_none());

    // 7. TC10-25 / EP12-03: `GET /contas/{id}/modelos` traz `grupo_cota` e restrição ativa!
    sqlx::query(
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, modelo, motivo, medido_em, atualizado_em) \
         VALUES ('pessoal', 'ana@exemplo.com', 'antigravity', ?1, 'claude-sonnet-4', 'credito_aparte', ?2, ?2)",
    )
    .bind(&ct_ag)
    .bind(util::agora_unix())
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/{ct_ag}/modelos"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let modelos = r.json()["nos"][0]["modelos"].as_array().unwrap().clone();
    assert_eq!(modelos.len(), 2);
    assert_eq!(modelos[0]["grupo_cota"], "gemini");
    assert_eq!(modelos[1]["grupo_cota"], "claude_gpt");
    assert_eq!(modelos[1]["restricao"]["motivo"], "credito_aparte");
}

// =========================================================================
// TC10-20 + TC10-21 + TC10-22 + TC10-36: resolução determinística, troca contra turno e remoção 2 fases
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_20_21_22_36_resolucao_troca_e_remocao_duas_fases() {
    let amb = Ambiente::novo().await;
    // M-5: conta restrita só abre sessão com a pasta dentro da raiz da área.
    let pasta_area = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let cmd_log = amb
        .registrar_no("no-ana", "ana@exemplo.com", &[], None, |nome, _dados| {
            if nome == "sessao.abrir" {
                json!({ "sessao": "s_c1_1" })
            } else {
                json!({ "revogacao_no_fornecedor": "nao_feita" })
            }
        })
        .await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;

    let ct1 = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Pessoal 1",
            "no-ana",
            "c10-ana-1",
        )
        .await;
    let ct2 = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Pessoal 2",
            "no-ana",
            "c10-ana-2",
        )
        .await;
    let ct_ag = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "AG",
            "no-ana",
            "c10-ag-1",
        )
        .await;

    // Define `ct1` como padrão.
    let et1: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct1)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let r = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct1}"),
        TOK_ANA,
        Some(&json!({ "padrao": true, "etag_base": et1 })),
    )
    .await;
    assert_eq!(r.status, 200);

    // 1. Abertura sem `conta_id` escolhe deterministicamente o padrão `ct1` (`c10-ana-1`).
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana", "agente": "claude", "pasta": &pasta_area, "modo": {}
        })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["sessao"], "s_c1_1");
    let abriu_com = cmd_log
        .lock()
        .unwrap()
        .iter()
        .find(|c| c["nome"] == "sessao.abrir")
        .unwrap()["dados"]["perfil"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(abriu_com, "c10-ana-1");

    // 2. GET /api/v1/sessoes/s_c1_1/conta mostra `ct1` e opções `ct1`, `ct2`.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s_c1_1/conta",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["conta"]["conta_id"], ct1);
    let et_conv = r.json()["etag"].as_str().unwrap().to_owned();

    // 3. Troca para provedor diferente (`ct_ag`) -> 422 `conta.provedor_diferente`.
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/sessoes/s_c1_1/conta",
        TOK_ANA,
        Some(&json!({ "conta_id": ct_ag, "etag_base": et_conv })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "conta.provedor_diferente");

    // 4. TC10-36: sessão em `rodando` recusa troca com 409 `conta.troca_em_turno`.
    amb.srv
        .banco
        .transacao(|tx| {
            let mut s: Value = banco::ler(tx, SESSOES, "s_c1_1")?.unwrap();
            s["estado"] = json!("rodando");
            banco::gravar(tx, SESSOES, "s_c1_1", &s)
        })
        .unwrap();
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/sessoes/s_c1_1/conta",
        TOK_ANA,
        Some(&json!({ "conta_id": ct2, "etag_base": et_conv })),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "conta.troca_em_turno");

    // 5. TC10-22: DELETE de `ct1` enquanto `s_c1_1` está `rodando` devolve 202 `aguardando_turnos`!
    let et1_cur: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct1)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let d_del = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.remover",
            &json!({ "conta_id": ct1 }),
        )
        .await;
    let r = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/config/agentes/contas/{ct1}"),
        TOK_ANA,
        Some(&json!({ "etag_base": et1_cur, "desafio_id": d_del })),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    assert_eq!(r.json()["fase"], "aguardando_turnos");
    assert_eq!(r.json()["turnos_em_andamento"], 1);

    // Termina o turno (`livre` + `turno.fim`) -> Fase 2 conclui remoção e apaga conta + cotas!
    amb.srv
        .banco
        .transacao(|tx| {
            let mut s: Value = banco::ler(tx, SESSOES, "s_c1_1")?.unwrap();
            s["estado"] = json!("livre");
            banco::gravar(tx, SESSOES, "s_c1_1", &s)
        })
        .unwrap();
    processar_eventos_lote_no(
        &amb.srv,
        "no-ana",
        &[json!({
            "nome": "turno.fim",
            "sessao": "s_c1_1",
            "dados": { "motivo": "fim", "uso": { "entrada": 100, "saida": 50, "modelo": "claude-sonnet-4" } }
        })],
    )
    .await;
    let mut resta_ct1: i64 = 1;
    for _ in 0..100 {
        resta_ct1 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct1)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
        if resta_ct1 == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let resta_cota1: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_cotas_estado WHERE conta_id = ?1")
            .bind(&ct1)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(
        resta_ct1, 0,
        "conta deve ser removida na Fase 2 após turno.fim"
    );
    assert_eq!(resta_cota1, 0, "cotas limpas via trg_ag_contas_limpa_cotas");

    // Agora troca `s_c1_1` para `ct2` com sucesso!
    let r_get = req(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s_c1_1/conta",
        TOK_ANA,
        None,
    )
    .await;
    let et_conv2 = r_get.json()["etag"].as_str().unwrap().to_owned();
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/sessoes/s_c1_1/conta",
        TOK_ANA,
        Some(&json!({ "conta_id": ct2, "etag_base": et_conv2 })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["conta"]["conta_id"], ct2);
}

// =========================================================================
// TC10-14 + TC10-26 + TC10-33 + TC10-35: resíduos, consumo, isolamento, C10-17.5 e código RAM
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc10_14_26_33_35_residuos_consumo_isolamento_e_adocao() {
    let amb = Ambiente::novo().await;
    let falhar_iso = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let iso_c = falhar_iso.clone();
    let sem_identidade = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sid_c = sem_identidade.clone();
    amb.registrar_no(
        "no-adm",
        "adm@exemplo.com",
        &[],
        Some(json!({ "perfis": [{ "perfil": "local-cli", "agente": "claude", "tipo": "login_no_agente" }] })),
        move |nome, _dados| {
            if nome == "perfil.conferir" {
                let iso_str = if iso_c.load(std::sync::atomic::Ordering::SeqCst) {
                    "reprovado"
                } else {
                    "ok"
                };
                let mut o = json!({
                    "autenticado": true,
                    "isolamento": iso_str,
                });
                if !sid_c.load(std::sync::atomic::Ordering::SeqCst) {
                    o["rotulo"] = json!("unico@fornecedor.invalid");
                }
                return o;
            }
            json!({ "arquivos": 3, "bytes": 1024 })
        },
    )
    .await;

    // 1. TC10-35: prova reprovada desliga provedor no nó; liberar sem nova prova -> 409 `provedor.liberacao_invalida`.
    let d_pr1 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_pr1 })),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());

    let d_lib1 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_lib1 })),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.texto());
    assert_eq!(r.codigo(), "provedor.liberacao_invalida");

    // Nova prova aprovada -> liberar agora devolve 200 `estado = "ligado"`!
    falhar_iso.store(false, std::sync::atomic::Ordering::SeqCst);
    let d_pr2 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_pr2 })),
    )
    .await;
    assert_eq!(r.status, 202);

    let d_lib2 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_lib2 })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["estado"], "ligado");

    // 2. TC10-09 / C10-17.5: campos trocados devolvem 400; sem identidade com conta do time -> 422 `identidade_desconhecida`.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({ "perfil": "local-cli" })),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({ "caminho": "/tmp/x" })),
    )
    .await;
    assert_eq!(r.status, 400);

    let _ct_time = amb
        .inserir_conta_ativa(
            "claude",
            "time",
            None,
            "Time Existente",
            "no-adm",
            "c10-t-1",
        )
        .await;
    let d_ad = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.adotar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "perfil": "local-cli",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "pessoal", "apelido": "Local", "no_id": "no-adm",
            "perfil": "local-cli", "desafio_id": d_ad
        })),
    )
    .await;
    assert_eq!(r.status, 422, "{}", r.texto());
    assert_eq!(r.codigo(), "perfil.importacao_recusada");
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "identidade_desconhecida"
    );
    assert_eq!(r.json()["erro"]["detalhes"]["saida"], "conectar");

    // 3. TC10-26: fila sem aviso -> 422; com aviso -> 200; consumo agregado e teto de período.
    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({ "troca_automatica": true, "itens": [] })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.codigo(), "fila.aviso_nao_aceito");

    let r = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "aviso_troca_versao": "troca-1",
            "itens": []
        })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // Consumo: insere 2 turnos na mesma sessão e verifica `sessoes = 1`, `turnos = 2`.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s_cons_1",
            &json!({ "sessao": "s_cons_1", "no": "no-adm", "dono_sessao": "ana@exemplo.com", "agente": "claude", "estado": "livre" }),
        )
        .unwrap();
    let ev_t = json!({
        "nome": "turno.fim",
        "sessao": "s_cons_1",
        "dados": { "motivo": "fim", "uso": { "entrada": 500, "saida": 200, "modelo": "claude-sonnet-4", "custo_usd": 0.01 } }
    });
    processar_eventos_lote_no(&amb.srv, "no-adm", &[ev_t.clone(), ev_t]).await;
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["total"]["turnos"], 2);
    assert_eq!(r.json()["total"]["sessoes"], 1);
    assert_eq!(r.json()["total"]["tokens_entrada"], 1000);
    assert_eq!(r.json()["linhas"][0]["participacao_pct"], 100.0);

    // Período > 92 dias -> 400.
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?de=2026-01-01&ate=2026-06-01",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 400);

    // 4. Código de login em RAM é entregue UMA única vez via `perfil.login_codigo` e depois some!
    let ct_res = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("adm@exemplo.com"),
            "Res",
            "no-adm",
            "c10-res-1",
        )
        .await;
    let agora_lg = util::agora_unix();
    let dhash_lg = util::sha256_hex(b"lg_01teste0000000001");
    sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, tentativas_codigo, desafio_tipo, desafio_hash, criado_em, expira_em, atualizado_em) \
         VALUES ('lg_01teste0000000001', ?1, 'antigravity', 'no-adm', 'reautenticar', 'link_codigo_colado', \
                 'adm@exemplo.com', 'adm@exemplo.com', 'criado', 0, 'titular_reauth', ?2, ?3, ?4, ?3)",
    )
    .bind(&ct_res)
    .bind(&dhash_lg)
    .bind(agora_lg)
    .bind(agora_lg + 600)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    for st in ["preparando", "aguardando_pessoa", "verificando"] {
        sqlx::query(
            "UPDATE agentes_contas_logins SET estado = ?1 WHERE login_id = 'lg_01teste0000000001'",
        )
        .bind(st)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    }
    amb.srv.agentes.guardar_codigo_login(
        "lg_01teste0000000001",
        1,
        servico::agentes_url::SegredoVolatil::novo("COD-UNICO-RAM".to_owned()),
    );
    let r1 = pedido_login_codigo(
        &amb.srv,
        "no-adm",
        &json!({ "id": "pc1", "dados": { "login": "lg_01teste0000000001", "tentativa": 1 } }),
    );
    assert_eq!(r1["ok"], true, "{r1}");
    assert_eq!(r1["resultado"]["codigo"], "COD-UNICO-RAM");
    let r2 = pedido_login_codigo(
        &amb.srv,
        "no-adm",
        &json!({ "id": "pc2", "dados": { "login": "lg_01teste0000000001", "tentativa": 1 } }),
    );
    assert_eq!(r2["ok"], false, "código não pode ser buscado duas vezes");

    // 5. TC10-14: revogar nó deixa perfil `ausente`, cancela login ativo e `POST /residuos` limpa!
    let r_nao_res = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_res}/residuos"),
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": "x" })),
    )
    .await;
    assert_eq!(r_nao_res.status, 409);
    assert_eq!(r_nao_res.codigo(), "perfil.nao_e_residuo");

    let r_rev = req(
        amb.porta,
        "POST",
        "/api/v1/nos/no-adm/revogar",
        TOK_ADM,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r_rev.status, 200);
    let est_pos_rev: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&ct_res)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(est_pos_rev, "ausente");
    let lg_pos_rev: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_contas_logins WHERE login_id = 'lg_01teste0000000001'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        lg_pos_rev, "cancelado",
        "revogar nó deve cancelar login vivo"
    );

    let d_res = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.residuo_resolver",
            &json!({ "conta_id": ct_res, "no_id": "no-adm" }),
        )
        .await;
    let r_ok_res = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_res}/residuos"),
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_res })),
    )
    .await;
    assert_eq!(r_ok_res.status, 200, "{}", r_ok_res.texto());
    assert_eq!(r_ok_res.json()["residuos_restantes"], 0);

    // 6. TC10-33: eventos persistidos `agente_conta.*` carregam cursor `g1:<seq>` e retomam via `Last-Event-ID`!
    let evs_ana = amb
        .srv
        .banco
        .eventos_consumo_pessoa_desde("ana@exemplo.com", 0, 100)
        .unwrap();
    assert!(
        evs_ana
            .iter()
            .any(|(_, nome, _)| nome == "agente_conta.fila"),
        "evento persistido agente_conta.fila deve estar em eventos_consumo para retomada Last-Event-ID"
    );
}

// =========================================================================
// R2 — C2, C3, C4: contrato cruzado real contra o motor rev 7
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_c2_c3_c4_contratos_rev7_isolamento_credencial_e_importar() {
    let amb = Ambiente::novo().await;
    let modo_iso = Arc::new(Mutex::new(Some("reprovado".to_owned())));
    let iso_c = modo_iso.clone();
    let cmd_log = amb
        .registrar_no(
            "no-adm",
            "adm@exemplo.com",
            &[],
            None,
            move |nome, _dados| {
                if nome == "perfil.conferir" {
                    let mut o = json!({
                        "autenticado": true,
                        "rotulo": "importada@fornecedor.invalid",
                    });
                    if let Some(ref v) = *iso_c.lock().unwrap() {
                        o["isolamento"] = json!(v);
                    }
                    return o;
                }
                if nome == "perfil.importar" {
                    return json!({ "arquivos": 2, "bytes": 512 });
                }
                handler_ok(nome, &Value::Null)
            },
        )
        .await;

    // --- C2: `perfil.conferir` lê estritamente `resultado.isolamento` fail-closed ---
    // (a) `"isolamento": "reprovado"` -> desliga provedor no nó.
    let d1 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d1 })),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    let est_prov: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-adm' AND provedor = 'claude'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(
        est_prov, "desligado",
        "C2: isolamento=reprovado deve desligar provedor"
    );

    // (b) `"isolamento"` ausente/null -> fail-closed 502 `no.resposta_invalida` (NUNCA aprova!).
    *modo_iso.lock().unwrap() = None;
    let d2 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d2 })),
    )
    .await;
    assert_eq!(r.status, 502, "C2 fail-closed: {}", r.texto());
    assert_eq!(r.codigo(), "no.resposta_invalida");

    // (c) `"isolamento": "ok"` -> aprova e libera. Sem `desafio_id` (Leo): a prova
    // não pede Passkey, a sessão basta.
    *modo_iso.lock().unwrap() = Some("ok".to_owned());
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm" })),
    )
    .await;
    assert_eq!(r.status, 202, "prova sem desafio: {}", r.texto());
    let d_lib = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-adm" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-adm", "desafio_id": d_lib })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());

    // --- C4: `POST /api/v1/config/agentes/contas/importar` envia `origem: { tipo: "pasta", caminho }` ---
    let d_imp = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.importar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "caminho": "/tmp/pasta-claude-rev7",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "escopo_conta": "pessoal",
            "apelido": "Pasta Claude",
            "no_id": "no-adm",
            "caminho": "/tmp/pasta-claude-rev7",
            "desafio_id": d_imp
        })),
    )
    .await;
    assert_eq!(r.status, 201, "C4 importar: {}", r.texto());
    let cmd_imp = cmd_log
        .lock()
        .unwrap()
        .iter()
        .find(|c| c["nome"] == "perfil.importar")
        .cloned()
        .expect("deveria ter enviado perfil.importar ao nó");
    assert_eq!(cmd_imp["dados"]["origem"]["tipo"], "pasta");
    assert_eq!(
        cmd_imp["dados"]["origem"]["caminho"],
        "/tmp/pasta-claude-rev7"
    );
    assert!(
        cmd_imp["dados"].get("caminho").is_none(),
        "C4: caminho deve ir dentro de origem:{{tipo:'pasta',caminho}}"
    );

    // --- C3: `credencial_agente.obter` aceita SOMENTE `"sessao"` / `"conferir"`, recusa legado e
    //         NÃO possui bypass `ab_geral_em_voo` entre duas contas `chave_api` no mesmo nó ---
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    let criar_api = |apelido: &'static str, valor: &'static str| {
        let amb_p = amb.porta;
        let srv_c = amb.srv.clone();
        let nucleo_c = Arc::clone(&amb.nucleo);
        async move {
            // Z14: desafio pelo caminho real do C3 (antes: linha crua em `auth_desafios`).
            let did = emitir_desafio_em(
                &nucleo_c,
                "ana@exemplo.com",
                "titular_reauth",
                "agente_conta.criar",
                &json!({
                    "provedor": "claude",
                    "tipo": "chave_api",
                    "escopo_conta": "pessoal",
                    "no_id": "no-ana",
                    "cobranca_aviso_versao": "cob-1"
                }),
            )
            .await;
            let r = req(
                amb_p,
                "POST",
                "/api/v1/config/agentes/contas",
                TOK_ANA,
                Some(&json!({
                    "provedor": "claude",
                    "tipo": "chave_api",
                    "escopo_conta": "pessoal",
                    "apelido": apelido,
                    "no_id": "no-ana",
                    "chave": { "valor": valor },
                    "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
                    "desafio_id": did
                })),
            )
            .await;
            assert_eq!(r.status, 201, "{}", r.texto());
            let cid = r.json()["conta"]["conta_id"].as_str().unwrap().to_owned();
            let pnome: String = sqlx::query_scalar(
                "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
            )
            .bind(&cid)
            .fetch_one(srv_c.banco.pool_nucleo())
            .await
            .unwrap();
            (cid, pnome)
        }
    };
    let (cid_k1, p_k1) = criar_api("API Um", "sk-ant-api03-CHAVE_UM_C3_TESTE_1111").await;
    let (_cid_k2, p_k2) = criar_api("API Dois", "sk-ant-api03-CHAVE_DOIS_C3_TESTE_2222").await;

    // Finalidades legadas `"abertura"` e `"conferencia"` são recusadas mesmo com guarda ativa!
    let _g_k1 = GuardaAberturaChaveEmVoo::entrar(
        amb.srv.agentes.clone(),
        "no-ana",
        &p_k1,
        &cid_k1,
        "ana@exemplo.com",
    );
    let _g_c1 = GuardaConferenciaEmVoo::entrar(amb.srv.agentes.clone(), "no-ana", &p_k1);
    for fin_legada in ["abertura", "conferencia", ""] {
        let res_leg = pedido_credencial_agente(
            &amb.srv,
            "no-ana",
            &json!({ "id": "leg", "dados": { "perfil": p_k1, "finalidade": fin_legada } }),
        );
        assert_eq!(
            res_leg["ok"], false,
            "C3: finalidade legada `{fin_legada}` deve ser recusada"
        );
    }

    // Com guarda RAII apenas para `p_k1`, `p_k1` com `"sessao"` passa, mas `p_k2` no MESMO nó
    // (mesmo existindo `aberturas` em voo no nó) é RECUSADA (zero bypass `ab_geral_em_voo`!).
    let ok_k1 = pedido_credencial_agente(
        &amb.srv,
        "no-ana",
        &json!({ "id": "k1s", "dados": { "perfil": p_k1, "finalidade": "sessao" } }),
    );
    assert_eq!(ok_k1["ok"], true, "{ok_k1}");
    assert_eq!(
        ok_k1["resultado"]["segredo"],
        "sk-ant-api03-CHAVE_UM_C3_TESTE_1111"
    );

    let neg_k2 = pedido_credencial_agente(
        &amb.srv,
        "no-ana",
        &json!({ "id": "k2s", "dados": { "perfil": p_k2, "finalidade": "sessao" } }),
    );
    assert_eq!(
        neg_k2["ok"], false,
        "C3: outra chave_api no mesmo nó NUNCA pode vazar durante abertura de k1!"
    );

    // Após `drop(_g_k1)` (RAII), `p_k1` com `"sessao"` volta a ser recusada!
    drop(_g_k1);
    let neg_k1_pos = pedido_credencial_agente(
        &amb.srv,
        "no-ana",
        &json!({ "id": "k1pos", "dados": { "perfil": p_k1, "finalidade": "sessao" } }),
    );
    assert_eq!(
        neg_k1_pos["ok"], false,
        "C3: guarda RAII deve limpar ao sair de escopo"
    );
    drop(_g_c1);
}

// =========================================================================
// R2 — A2, A4, A5, A6, A7, A8, A9: regressão dos achados Altos em C1
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_a2_a4_a5_a6_a7_a8_a9_regressao_altos_c1() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let falhar_login_ini = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fl_c = falhar_login_ini.clone();
    let falhar_conf_chave = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fc_c = falhar_conf_chave.clone();
    let rotulo_conf = Arc::new(Mutex::new(Some("original@fornecedor.invalid".to_owned())));
    let rc_c = rotulo_conf.clone();

    amb.registrar_no(
        "no-adm",
        "adm@exemplo.com",
        &[],
        None,
        move |nome, _dados| {
            if nome == "perfil.conferir" {
                let mut o = json!({
                    "autenticado": true,
                    "isolamento": "ok",
                });
                if let Some(ref r) = *rc_c.lock().unwrap() {
                    o["rotulo"] = json!(r);
                }
                return o;
            }
            if nome == "perfil.importar" {
                return json!({ "arquivos": 1, "bytes": 128 });
            }
            handler_ok(nome, &Value::Null)
        },
    )
    .await;
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        move |nome, _dados| {
            if nome == "perfil.login_iniciar" && fl_c.load(std::sync::atomic::Ordering::SeqCst) {
                return json!({
                    "ok": false,
                    "erro": {
                        "codigo": "politica.login_conduzido_nao_liberado",
                        "mensagem": "Política local bloqueia login conduzido.",
                        "pode_repetir": false
                    }
                });
            }
            if nome == "perfil.conferir" && fc_c.load(std::sync::atomic::Ordering::SeqCst) {
                return json!({ "autenticado": false });
            }
            handler_ok(nome, &Value::Null)
        },
    )
    .await;
    amb.registrar_no("no-bia", "bia@exemplo.com", &[], None, handler_ok)
        .await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    amb.aprovar_isolamento_no("no-bia", "claude").await;

    // --- A6: importar conta `time` do Antigravity SEM identidade (`identidade_conhecida = false`) -> 201! ---
    *rotulo_conf.lock().unwrap() = None;
    let d_a6 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.importar",
            &json!({
                "provedor": "antigravity",
                "escopo_conta": "time",
                "no_id": "no-adm",
                "caminho": "/tmp/agy-time",
                "risco_aviso_versao": "risco-1"
            }),
        )
        .await;
    let r_a6 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({
            "provedor": "antigravity",
            "escopo_conta": "time",
            "apelido": "AGY Time Sem Id",
            "no_id": "no-adm",
            "caminho": "/tmp/agy-time",
            "risco": { "aceito": true, "aviso_versao": "risco-1" },
            "desafio_id": d_a6
        })),
    )
    .await;
    assert_eq!(
        r_a6.status,
        201,
        "A6: importar conta time do Antigravity sem identidade deve passar: {}",
        r_a6.texto()
    );
    *rotulo_conf.lock().unwrap() = Some("original@fornecedor.invalid".to_owned());

    // --- A2: `identidade_divergente` em `conta.estado` marca `estado_local = 'erro'` + auditoria ---
    let ct_a2 = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude A2",
            "no-ana",
            "p-a2-1",
        )
        .await;
    let imp_orig = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "original@fornecedor.invalid",
    );
    let imp_outra = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "outra@fornecedor.invalid",
    );
    sqlx::query(
        "UPDATE agentes_contas SET impressao_identidade = ?1 WHERE conta_id = ?2; \
         UPDATE agentes_contas_perfis SET impressao_local = ?1 WHERE conta_id = ?2",
    )
    .bind(&imp_orig)
    .bind(&ct_a2)
    .execute(pool)
    .await
    .unwrap();
    processar_eventos_lote_no(
        &amb.srv,
        "no-ana",
        &[json!({
            "nome": "conta.estado",
            "dados": { "perfil": "p-a2-1", "autenticado": true, "impressao": imp_outra }
        })],
    )
    .await;
    let (est_a2, mot_a2): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_a2)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_a2, "erro", "A2: impressão divergente deve marcar erro");
    assert_eq!(mot_a2, "identidade_divergente");
    let aud_a2: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE conta_id = ?1 AND acao = 'identidade_divergente'",
    )
    .bind(&ct_a2)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert!(aud_a2 >= 1, "A2: deve auditar identidade_divergente");
    // R6 (MÉDIO / C10-07.9): identidade divergente também desliga o provedor no nó; religa para A4..A8.
    let (prov_est_a2, prov_mot_a2): (String, String) = sqlx::query_as(
        "SELECT estado, motivo FROM agentes_provedores_nos WHERE no_id = 'no-ana' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(prov_est_a2, "desligado");
    assert_eq!(prov_mot_a2, "identidade_divergente");
    let ag_a2 = util::agora_unix();
    sqlx::query(
        "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', prova_ok_em = ?1, \
            liberado_por = 'adm@exemplo.com', liberado_em = ?1, \
            desafio_n3_hash = 'a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2', \
            desafio_n3_id = NULL WHERE no_id = 'no-ana' AND provedor = 'claude'",
    )
    .bind(ag_a2 + 5)
    .execute(pool)
    .await
    .unwrap();

    // --- A4: `PUT .../acessos` `'todos' -> 'lista'` preserva membro mantido e faz rollback em erro ---
    let ct_a4 = amb
        .inserir_conta_ativa("claude", "time", None, "Time A4", "no-adm", "p-a4-adm")
        .await;
    let agora = util::agora_unix();
    // Muda para `todos` e dá regras `propria_senao_time` + perfis/padrões para Ana e Bia.
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'todos' WHERE conta_id = ?1")
        .bind(&ct_a4)
        .execute(pool)
        .await
        .unwrap();
    let h_rg = util::sha256_hex(b"teste.rg\0{\"k\":\"a4\"}");
    for (p, no, pn) in [
        ("ana@exemplo.com", "no-ana", "p-a4-ana"),
        ("bia@exemplo.com", "no-bia", "p-a4-bia"),
    ] {
        sqlx::query(
            "INSERT INTO agentes_contas_regras (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
             VALUES (?1, 'claude', 'propria_senao_time', 'adm@exemplo.com', ?2, ?3) ON CONFLICT DO NOTHING",
        )
        .bind(p)
        .bind(&h_rg)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', 'adm@exemplo.com', ?4, ?4, ?4)",
        )
        .bind(&ct_a4)
        .bind(no)
        .bind(pn)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) VALUES (?1, 'claude', ?2, ?3)",
        )
        .bind(p)
        .bind(&ct_a4)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }

    // (a) Pessoa inválida na lista -> 422 com rollback total (`quem_usa` continua `'todos'`).
    let et_a4: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_a4)
        .fetch_one(pool)
        .await
        .unwrap();
    let d_a4_inv = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_a4, "quem_usa": "lista", "acessos": ["ana@exemplo.com", "fantasma@exemplo.com"] }),
        )
        .await;
    let r_a4_inv = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_a4}/acessos"),
        TOK_ADM,
        Some(&json!({
            "quem_usa": "lista",
            "acessos": ["ana@exemplo.com", "fantasma@exemplo.com"],
            "etag_base": et_a4,
            "desafio_id": d_a4_inv
        })),
    )
    .await;
    assert_eq!(r_a4_inv.status, 422, "{}", r_a4_inv.texto());
    let qu_pos_err: String =
        sqlx::query_scalar("SELECT quem_usa FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_a4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(qu_pos_err, "todos", "A4: falha deve preservar quem_usa");

    // (b) Transição `'todos' -> 'lista'` mantendo apenas `ana@exemplo.com`: Ana PRESERVA padrão+perfil, Bia perde!
    let d_a4_ok = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_a4, "quem_usa": "lista", "acessos": ["ana@exemplo.com"] }),
        )
        .await;
    let r_a4_ok = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_a4}/acessos"),
        TOK_ADM,
        Some(&json!({
            "quem_usa": "lista",
            "acessos": ["ana@exemplo.com"],
            "etag_base": et_a4,
            "desafio_id": d_a4_ok
        })),
    )
    .await;
    assert_eq!(r_a4_ok.status, 200, "{}", r_a4_ok.texto());
    let pad_ana: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_padrao WHERE pessoa = 'ana@exemplo.com' AND conta_id = ?1",
    )
    .bind(&ct_a4)
    .fetch_one(pool)
    .await
    .unwrap();
    let pad_bia: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_padrao WHERE pessoa = 'bia@exemplo.com' AND conta_id = ?1",
    )
    .bind(&ct_a4)
    .fetch_one(pool)
    .await
    .unwrap();
    let perf_ana: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_a4)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(pad_ana, 1, "A4: membro mantido deve preservar padrão");
    assert_eq!(
        perf_ana, "pronto",
        "A4: membro mantido deve preservar perfil pronto"
    );
    assert_eq!(pad_bia, 0, "A4: membro removido deve perder padrão");

    // --- A7: (i) erro de `perfil.login_iniciar` propaga erro do nó e limpa conta `conectando` ---
    falhar_login_ini.store(true, std::sync::atomic::Ordering::SeqCst);
    let d_a7_lg = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "antigravity",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_a7_lg = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "antigravity",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "AGY Bloqueada",
            "no_id": "no-ana",
            "desafio_id": d_a7_lg
        })),
    )
    .await;
    assert_ne!(
        r_a7_lg.status,
        202,
        "A7: erro de perfil.login_iniciar não pode virar 202: {}",
        r_a7_lg.texto()
    );
    assert_eq!(r_a7_lg.codigo(), "politica.login_conduzido_nao_liberado");
    let orfa_conectando: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE apelido = 'AGY Bloqueada'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        orfa_conectando, 0,
        "A7: conta conectando deve ser limpa após erro do nó"
    );
    falhar_login_ini.store(false, std::sync::atomic::Ordering::SeqCst);

    // --- A7: (ii) `trocar_chave` falhando na conferência preserva a chave antiga intacta no cofre ---
    let seg_antigo = "sk-ant-api03-CHAVE_ANTIGA_A7_OK_9999";
    let d_ck = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_ck = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API A7",
            "no_id": "no-ana",
            "chave": { "valor": seg_antigo },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_ck
        })),
    )
    .await;
    assert_eq!(r_ck.status, 201, "{}", r_ck.texto());
    let cid_a7 = r_ck.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let et_a7 = r_ck.json()["conta"]["etag"].as_str().unwrap().to_owned();
    let suf_antes: String = sqlx::query_scalar(
        "SELECT sufixo_mascarado FROM chaves_cofre WHERE id = (SELECT chave_cofre_id FROM agentes_contas WHERE conta_id = ?1)",
    )
    .bind(&cid_a7)
    .fetch_one(pool)
    .await
    .unwrap();

    falhar_conf_chave.store(true, std::sync::atomic::Ordering::SeqCst);
    let d_tr = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.chave",
            &json!({ "conta_id": cid_a7, "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r_tr = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{cid_a7}/chave"),
        TOK_ANA,
        Some(&json!({
            "chave": { "valor": "sk-ant-api03-CHAVE_RUIM_REJEITADA_0000" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "etag_base": et_a7,
            "desafio_id": d_tr
        })),
    )
    .await;
    assert_eq!(r_tr.status, 422, "{}", r_tr.texto());
    assert_eq!(r_tr.codigo(), "conta.chave_recusada");
    let suf_depois: String = sqlx::query_scalar(
        "SELECT sufixo_mascarado FROM chaves_cofre WHERE id = (SELECT chave_cofre_id FROM agentes_contas WHERE conta_id = ?1)",
    )
    .bind(&cid_a7)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        suf_depois, suf_antes,
        "A7: chave antiga no cofre jamais pode ser sobrescrita se a conferência falhar"
    );
    falhar_conf_chave.store(false, std::sync::atomic::Ordering::SeqCst);

    // --- A8: `/verificacao` sem oráculo (`404` vs `403 conta.sem_alcance`) + bloqueio `provedor.desligado_no_no` ---
    // Em `ct_a4`, `quem_usa = 'lista'` com apenas `ana@exemplo.com`:
    // Bia (não vê) -> `404 conta.nao_encontrada`; Ana (vê) -> `403 conta.sem_alcance`.
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente' WHERE conta_id = ?1",
    )
    .bind(&ct_a4)
    .execute(pool)
    .await
    .unwrap();
    let r_bia_v = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_a4}/verificacao"),
        TOK_BIA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        r_bia_v.status, 404,
        "A8: membro fora da lista recebe 404 sem oráculo"
    );
    let r_ana_v = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_a4}/verificacao"),
        TOK_ANA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(r_ana_v.status, 403, "{}", r_ana_v.texto());
    assert_eq!(r_ana_v.codigo(), "conta.sem_alcance");

    // Desliga `claude` em `no-ana` -> `/verificacao` e `/verificacao-concluida` devolvem 409 `provedor.desligado_no_no`.
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente' WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_a2)
    .execute(pool)
    .await
    .unwrap();
    servico::agentes_contas::marcar_provedor_desligado_no_no(
        &amb.srv,
        "no-ana",
        "claude",
        "isolamento_reprovado",
        agora + 10,
    )
    .await;
    let r_v_desl = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_a2}/verificacao"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_v_desl.status, 409, "{}", r_v_desl.texto());
    assert_eq!(r_v_desl.codigo(), "provedor.desligado_no_no");
    let r_vc_desl = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_a2}/verificacao-concluida"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_vc_desl.status, 409, "{}", r_vc_desl.texto());
    assert_eq!(r_vc_desl.codigo(), "provedor.desligado_no_no");
    let decl_em: Option<i64> = sqlx::query_scalar(
        "SELECT verificacao_declarada_em FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&ct_a2)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(
        decl_em.is_none(),
        "A8/M6: verificacao_declarada_em não pode gravar se provedor está desligado"
    );

    // --- A9: `PUT /api/v1/config/agentes/fila` aceita `aviso_troca_versao` + CAS obrigatório de ETag ---
    let r_f1 = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": true,
            "aviso_troca_versao": "troca-1",
            "itens": []
        })),
    )
    .await;
    assert_eq!(r_f1.status, 200, "A9 criação: {}", r_f1.texto());
    let et_fila = r_f1.json()["fila"]["etag"].as_str().unwrap().to_owned();

    // Atualizar sem `etag_base`/`If-Match` -> 409 `conta.etag_divergente`.
    let r_f_sem = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({ "troca_automatica": false, "itens": [] })),
    )
    .await;
    assert_eq!(r_f_sem.status, 409, "A9 sem ETag: {}", r_f_sem.texto());
    assert_eq!(r_f_sem.codigo(), "conta.etag_divergente");

    // Com `etag_base` desatualizado -> 409; com `etag_base` correto -> 200!
    let r_f_velho = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({ "troca_automatica": false, "itens": [], "etag_base": "etag-errado-123" })),
    )
    .await;
    assert_eq!(r_f_velho.status, 409);

    let r_f_ok = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({ "troca_automatica": false, "itens": [], "etag_base": et_fila })),
    )
    .await;
    assert_eq!(r_f_ok.status, 200, "A9 com ETag válido: {}", r_f_ok.texto());

    // --- A5: rebaixamento de admin em `auth_contas` revoga privilégio imediatamente mesmo com token estático ---
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
         VALUES ('adm2@exemplo.com', 'adm2@exemplo.com', 'Admin 2', 'administrador', 'completo', 'local', 'ativa', ?1, ?2, ?2) \
         ON CONFLICT(pessoa) DO NOTHING",
    )
    .bind(HASH_SENHA_DEMO)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE auth_contas SET papel = 'usuario' WHERE pessoa = 'adm@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();
    let r_a5 = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/regras",
        TOK_ADM,
        None,
    )
    .await;
    assert_eq!(
        r_a5.status,
        403,
        "A5: rebaixamento em auth_contas deve ter efeito imediato: {}",
        r_a5.texto()
    );
}

// =========================================================================
// R2 — M2..M9, B1, B2: regressão dos Médios e Baixos em C1
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_m2_m3_m4_m5_m6_m7_m8_m9_b1_b2_medios_e_baixos_c1() {
    let amb = Ambiente::novo().await;
    // M-5: conta restrita só abre sessão com a pasta dentro da raiz da área.
    let pasta_area = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let pool = amb.srv.banco.pool_nucleo();
    let log_adm = amb
        .registrar_no(
            "no-adm",
            "adm@exemplo.com",
            &[],
            Some(json!({ "perfis": [{ "perfil": "local-reprovado", "agente": "claude", "tipo": "login_no_agente" }] })),
            |nome, _dados| {
                if nome == "perfil.conferir" {
                    return json!({ "autenticado": true, "isolamento": "reprovado" });
                }
                handler_ok(nome, &Value::Null)
            },
        )
        .await;
    let log_ana = amb
        .registrar_no("no-ana", "ana@exemplo.com", &[], None, |nome, _dados| {
            if nome == "sessao.abrir" {
                return json!({ "sessao": "s_m2_api" });
            }
            handler_ok(nome, &Value::Null)
        })
        .await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;

    // --- B2: parâmetro proibido com percent-encoding (`cod%69go`, `chav%65`) -> 401 ---
    for qs in ["?cod%69go=abc", "?chav%65=sk-1", "?codigo%5flogin=123"] {
        let r_b2 = req(
            amb.porta,
            "GET",
            &format!("/api/v1/config/agentes/contas{qs}"),
            TOK_ANA,
            None,
        )
        .await;
        assert_eq!(r_b2.status, 401, "B2 `{qs}` deve dar 401: {}", r_b2.texto());
    }

    // --- M7: `adotar` chama `perfil.conferir` ANTES de `perfil.gerir` (se isolamento reprova, não chama `perfil.gerir`) ---
    let d_m7 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.adotar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "perfil": "local-reprovado",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_m7 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "pessoal",
            "apelido": "Local M7",
            "no_id": "no-adm",
            "perfil": "local-reprovado",
            "desafio_id": d_m7
        })),
    )
    .await;
    assert_eq!(r_m7.status, 422, "{}", r_m7.texto());
    assert!(
        !log_adm
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.gerir"),
        "M7: perfil.gerir jamais pode rodar antes da prova de isolamento"
    );

    // --- M2: `chave_api` sem linha prévia em `agentes_contas_perfis` fica `ativa` e materializa sob demanda ---
    let d_m2 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_m2_c = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API Sob Demanda",
            "no_id": "no-ana",
            "chave": { "valor": "sk-ant-api03-SOB_DEMANDA_M2_5555" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_m2
        })),
    )
    .await;
    assert_eq!(r_m2_c.status, 201, "{}", r_m2_c.texto());
    let cid_m2 = r_m2_c.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Apaga o perfil para simular uso da `chave_api` em um nó ainda sem linha em `agentes_contas_perfis`.
    sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
        .bind(&cid_m2)
        .execute(pool)
        .await
        .unwrap();
    let _ = servico::agentes_contas::recomputar_estado_conta(&amb.srv, &cid_m2).await;
    let (est_m2, mot_m2): (String, String) = sqlx::query_as(
        "SELECT estado_conta, motivo_estado FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&cid_m2)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_m2, "ativa", "M2: chave_api sem perfis segue ativa");
    assert_eq!(mot_m2, "", "M2: motivo_estado limpo para chave_api ativa");

    log_ana.lock().unwrap().clear();
    let r_m2_ab = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-ana",
            "agente": "claude",
            "conta_id": cid_m2,
            "pasta": &pasta_area,
            "modo": {}
        })),
    )
    .await;
    assert_eq!(
        r_m2_ab.status,
        200,
        "M2 abrir sob demanda: {}",
        r_m2_ab.texto()
    );
    assert!(
        log_ana
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.criar" && c["dados"]["tipo"] == "chave_api"),
        "M2: deveria materializar perfil chave_api sob demanda"
    );

    // --- M3: desempate por `criada_em ASC` + pessoal vencendo padrão do time em `propria_senao_time` ---
    let agora = util::agora_unix();
    // Insere duas contas pessoais com `criada_em` distintos (respeitando `trg_ag_contas_imutaveis`):
    // `ct_p_nova` tem `conta_id` lexicograficamente MAIOR (`ct_m3_p_z`), mas `criada_em` MENOR (`agora - 500`),
    // provando que `criada_em ASC` prevalece sobre `conta_id ASC`!
    let ct_p_velha = "ct_m3_p_a_recente".to_owned();
    let ct_p_nova = "ct_m3_p_z_antiga".to_owned();
    for (cid, ap, pnome, cr_em) in [
        (&ct_p_velha, "AGY Recente", "p-m3-velha", agora - 100),
        (&ct_p_nova, "AGY Antiga", "p-m3-nova", agora - 500),
    ] {
        let dh = util::sha256_hex(cid.as_bytes());
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', 'ana@exemplo.com', 'antigravity', 'login_assinatura', '', ?2, 'dono', \
                     'ativa', 0, 'ativa', 'vigente', \
                     'ana@exemplo.com', 'titular_reauth', ?3, ?4, ?5, ?5, ?5)",
        )
        .bind(cid)
        .bind(ap)
        .bind(&dh)
        .bind(format!("et_{}", &dh[..12]))
        .bind(cr_em)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, 'no-ana', ?2, 'login_conduzido', 'pronto', 'ana@exemplo.com', ?3, ?3, ?3)",
        )
        .bind(cid)
        .bind(pnome)
        .bind(cr_em)
        .execute(pool)
        .await
        .unwrap();
        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, cid)
            .await
            .unwrap();
    }
    let ct_t_m3 = amb
        .inserir_conta_ativa(
            "antigravity",
            "time",
            None,
            "AGY Time M3",
            "no-adm",
            "p-m3-time-adm",
        )
        .await;
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'todos' WHERE conta_id = ?1")
        .bind(&ct_t_m3)
        .execute(pool)
        .await
        .unwrap();
    let h_rg3 = util::sha256_hex(b"teste.rg3\0{\"m\":3}");
    sqlx::query(
        "INSERT INTO agentes_contas_regras (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES ('ana@exemplo.com', 'antigravity', 'propria_senao_time', 'adm@exemplo.com', ?1, ?2)",
    )
    .bind(&h_rg3)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, 'no-ana', 'p-m3-time-ana', 'login_conduzido', 'pronto', 'adm@exemplo.com', ?2, ?2, ?2)",
    )
    .bind(&ct_t_m3)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
         VALUES ('ana@exemplo.com', 'antigravity', ?1, ?2)",
    )
    .bind(&ct_t_m3)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let escolhida =
        resolver_conta_automatica(pool, "ana@exemplo.com", "no-ana", "antigravity", None)
            .await
            .expect("M3 deve resolver conta");
    assert_eq!(
        escolhida.conta_id, ct_p_nova,
        "M3: em propria_senao_time, pessoal mais antiga (criada_em ASC) deve vencer padrão do time!"
    );

    // --- M4: sem oráculos em PATCH/DELETE/POST conferir de conta do time fora da visibilidade ---
    let ct_t_oculta = amb
        .inserir_conta_ativa(
            "antigravity",
            "time",
            None,
            "Oculta M4",
            "no-adm",
            "p-m4-adm",
        )
        .await;
    // `quem_usa = 'lista'` vazia: Bia não vê!
    let r_m4_patch = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_t_oculta}"),
        TOK_BIA,
        Some(&json!({ "apelido": "X", "etag_base": "errado" })),
    )
    .await;
    assert_eq!(
        r_m4_patch.status,
        404,
        "M4 PATCH sem oráculo: {}",
        r_m4_patch.texto()
    );
    let r_m4_del = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/config/agentes/contas/{ct_t_oculta}"),
        TOK_BIA,
        Some(&json!({ "etag_base": "errado" })),
    )
    .await;
    assert_eq!(
        r_m4_del.status,
        404,
        "M4 DELETE sem oráculo: {}",
        r_m4_del.texto()
    );
    let r_m4_conf = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_t_oculta}/conferir"),
        TOK_BIA,
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        r_m4_conf.status,
        404,
        "M4 conferir sem oráculo: {}",
        r_m4_conf.texto()
    );

    // --- M5: `reautenticar` põe `em_manutencao`, `cancelar` usa `pela_pessoa` e restaura estado anterior,
    //         e rate limit SQLite barra 4ª reauth em 15 min ---
    for i in 1..=3 {
        let d_re = amb
            .emitir_desafio(
                "ana@exemplo.com",
                "titular_reauth",
                "agente_conta.reautenticar",
                &json!({ "conta_id": ct_p_velha, "no_id": "no-ana" }),
            )
            .await;
        let r_re = req(
            amb.porta,
            "POST",
            &format!("/api/v1/config/agentes/contas/{ct_p_velha}/reautenticar"),
            TOK_ANA,
            Some(&json!({ "no_id": "no-ana", "desafio_id": d_re })),
        )
        .await;
        assert_eq!(r_re.status, 202, "reauth {i}: {}", r_re.texto());
        let lid = r_re.json()["login"]["login_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let est_man: String = sqlx::query_scalar(
            "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
        )
        .bind(&ct_p_velha)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(
            est_man, "em_manutencao",
            "M5: reauth deve pôr em_manutencao"
        );

        let r_canc = req(
            amb.porta,
            "POST",
            &format!("/api/v1/config/agentes/contas/logins/{lid}/cancelar"),
            TOK_ANA,
            Some(&json!({})),
        )
        .await;
        assert_eq!(r_canc.status, 200, "cancelar {i}: {}", r_canc.texto());
        let mot_fim: String =
            sqlx::query_scalar("SELECT motivo_fim FROM agentes_contas_logins WHERE login_id = ?1")
                .bind(&lid)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(mot_fim, "pela_pessoa", "M5: motivo_fim fechado C10-12.5");
        let est_rest: String = sqlx::query_scalar(
            "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
        )
        .bind(&ct_p_velha)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(
            est_rest, "pronto",
            "M5: cancelar reauth restaura perfil_estado_antes"
        );
    }
    // 4ª reauth da mesma conta em <15 min -> 429 (mesmo limpando RAM!).
    let d_re4 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.reautenticar",
            &json!({ "conta_id": ct_p_velha, "no_id": "no-ana" }),
        )
        .await;
    let r_re4 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_p_velha}/reautenticar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana", "desafio_id": d_re4 })),
    )
    .await;
    assert_eq!(
        r_re4.status,
        429,
        "M5: 4ª reauth em 15m deve dar 429: {}",
        r_re4.texto()
    );

    // --- M6: `/conferir` tem balde próprio (6/10m) independente de `/verificacao-concluida` (3/10m) ---
    for i in 1..=6 {
        let r_c = req(
            amb.porta,
            "POST",
            &format!("/api/v1/config/agentes/contas/{ct_p_velha}/conferir"),
            TOK_ANA,
            Some(&json!({ "no_id": "no-ana" })),
        )
        .await;
        assert_eq!(r_c.status, 202, "M6 conferir {i}/6: {}", r_c.texto());
    }
    let r_c7 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_p_velha}/conferir"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_c7.status, 429, "M6: 7ª conferência deve dar 429");
    // Mesmo com balde `/conferir` cheio, `/verificacao-concluida` no mesmo `(conta, no)` ainda aceita!
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente' WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_p_velha)
    .execute(pool)
    .await
    .unwrap();
    let r_vc = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_p_velha}/verificacao-concluida"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(
        r_vc.status,
        202,
        "M6: balde de verificacao-concluida é separado do /conferir: {}",
        r_vc.texto()
    );

    // --- M8: `GET .../modelos?no_id=` aplica TTL 7d em `credito_aparte` e retorna `vencida` ---
    sqlx::query(
        "UPDATE agentes_contas_perfis \
            SET opcoes_json = '{\"modelos\":[{\"id\":\"claude-opus-4\",\"nome\":\"Opus\"}],\"esforcos\":[]}', \
                opcoes_medidas_em = ?1, opcoes_versao_cli = '1.0.0' \
          WHERE conta_id = ?2 AND no_id = 'no-ana'",
    )
    .bind(agora - 90_000) // > 24h -> vencida = true
    .bind(&ct_p_velha)
    .execute(pool)
    .await
    .unwrap();
    // Insere `credito_aparte` expirado (> 7 dias) -> NÃO deve aparecer em `/modelos`!
    sqlx::query(
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, medido_em, atualizado_em) \
         VALUES ('pessoal', 'ana@exemplo.com', 'antigravity', ?1, 'claude_gpt', 'claude-opus-4', 'credito_aparte', ?2, ?2)",
    )
    .bind(&ct_p_velha)
    .bind(agora - 700_000)
    .execute(pool)
    .await
    .unwrap();
    let r_m8 = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/{ct_p_velha}/modelos?no_id=no-ana"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_m8.status, 200, "{}", r_m8.texto());
    let j_m8 = r_m8.json();
    assert_eq!(j_m8["nos"].as_array().unwrap().len(), 1);
    assert_eq!(j_m8["nos"][0]["no_id"], "no-ana");
    assert_eq!(
        j_m8["nos"][0]["vencida"], true,
        "M8: >24h deve marcar vencida=true"
    );
    assert!(
        j_m8["nos"][0]["modelos"][0].get("restricao").is_none(),
        "M8: credito_aparte > 7 dias não deve aparecer em /modelos: {j_m8}"
    );

    // --- M9: `estado_agente` em `GET /contas` pertence estritamente aos 6 valores fechados C10-22.4 ---
    let r_m9 = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_m9.status, 200);
    let permitidos = [
        "nao_instalado",
        "conectado_propria",
        "conectado_time",
        "login_vencido",
        "nao_conectado",
        "nao_conferido",
    ];
    for p in r_m9.json()["agentes"].as_array().unwrap() {
        let ea = p["estado_agente"].as_str().unwrap();
        assert!(
            permitidos.contains(&ea),
            "M9: estado_agente `{ea}` fora da enumeração fechada C10-22.4: {p}"
        );
    }

    // --- B1: `no.estado` omitindo perfil em `removendo` aciona conclusão de remoção da conta ---
    sqlx::query(
        "UPDATE agentes_contas SET ciclo = 'removendo', estado_tecnico = 'indisponivel', \
            estado_conta = 'indisponivel', motivo_estado = 'em_remocao' WHERE conta_id = ?1; \
         UPDATE agentes_contas_perfis SET estado_local = 'removendo' WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_p_nova)
    .execute(pool)
    .await
    .unwrap();
    processar_eventos_lote_no(
        &amb.srv,
        "no-ana",
        &[json!({
            "nome": "no.estado",
            "dados": { "perfis": [] }
        })],
    )
    .await;
    let mut resta_b1: i64 = 1;
    for _ in 0..80 {
        resta_b1 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_p_nova)
            .fetch_one(pool)
            .await
            .unwrap();
        if resta_b1 == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        resta_b1, 0,
        "B1: no.estado sem o último perfil em removendo deve concluir remoção da conta"
    );
}

// =========================================================================
// R3 — C1-R2, C2-R2, A1-R2/R2-1, A2-R2/R2-2, M3-R2, M4-R2, B2-R2, B4-R2, R2-3
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_c1_c2_a1_a2_m3_m4_b2_b4_r23_regressao_c1() {
    use servico::agentes_url::impressao_identidade;
    use std::sync::atomic::{AtomicBool, Ordering};

    let amb = Ambiente::novo().await;
    // M-5: conta restrita só abre sessão com a pasta dentro da raiz da área.
    let pasta_area = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let pool = amb.srv.banco.pool_nucleo();

    // --- C1-R2 + B2-R2: separação estrita HMAC servidor (`impressao_identidade`) vs nó (`impressao_local`)
    //     e ordem `autenticado != true` -> `nao_autenticado` antes de `isolamento_indeterminado` ---
    let conf_resp: Arc<std::sync::Mutex<Value>> = Arc::new(std::sync::Mutex::new(json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "clara@empresa.invalid",
        "impressao": "1111111111111111111111111111111111111111111111111111111111111111",
        "plano": "Pro"
    })));
    let conf_c = conf_resp.clone();
    let log_adm = amb
        .registrar_no(
            "no-adm",
            "adm@exemplo.com",
            &[],
            Some(json!({
                "perfis": [{ "perfil": "local-davi", "agente": "claude", "tipo": "login_no_agente" }]
            })),
            move |nome, _| {
                if nome == "perfil.conferir" {
                    return conf_c.lock().unwrap().clone();
                }
                if nome == "perfil.importar" {
                    return json!({ "arquivos": 2, "bytes": 256 });
                }
                if nome == "perfil.gerir" {
                    return json!({ "perfil": "adotado-ok" });
                }
                json!({ "ok": true, "sessao": "s_r3_adm" })
            },
        )
        .await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;

    // 1. B2-R2: `autenticado: false` sem campo `isolamento` devolve `motivo: "nao_autenticado"`.
    *conf_resp.lock().unwrap() = json!({ "autenticado": false });
    let d_b2 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.importar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "caminho": "/tmp/nao-logada",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_b2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "escopo_conta": "pessoal",
            "apelido": "Nao Logada",
            "no_id": "no-adm",
            "caminho": "/tmp/nao-logada",
            "desafio_id": d_b2
        })),
    )
    .await;
    assert_eq!(r_b2.status, 422, "B2-R2: {}", r_b2.texto());
    assert_eq!(
        r_b2.json()["erro"]["detalhes"]["motivo"],
        "nao_autenticado",
        "B2-R2: autenticado=false sem isolamento deve devolver nao_autenticado: {}",
        r_b2.texto()
    );

    // 2. C1-R2 (`importar`): grava `impressao_servidor` em `agentes_contas` e `impressao_local` do nó em `agentes_contas_perfis`.
    let imp_no_clara = "1111111111111111111111111111111111111111111111111111111111111111";
    *conf_resp.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "clara@empresa.invalid",
        "impressao": imp_no_clara,
        "plano": "Pro"
    });
    let d_c1_imp = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.importar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "caminho": "/tmp/clara-claude",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_c1_imp = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "escopo_conta": "pessoal",
            "apelido": "Clara Importada",
            "no_id": "no-adm",
            "caminho": "/tmp/clara-claude",
            "desafio_id": d_c1_imp
        })),
    )
    .await;
    assert_eq!(r_c1_imp.status, 201, "C1-R2 importar: {}", r_c1_imp.texto());
    let cid_clara = r_c1_imp.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let imp_srv_clara = impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "clara@empresa.invalid",
    );
    assert_ne!(imp_srv_clara, imp_no_clara);
    let (db_imp_srv, db_imp_loc, db_pnome): (Option<String>, Option<String>, String) =
        sqlx::query_as(
            "SELECT c.impressao_identidade, f.impressao_local, f.perfil_nome \
               FROM agentes_contas c \
               JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = 'no-adm' \
              WHERE c.conta_id = ?1",
        )
        .bind(&cid_clara)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        db_imp_srv.as_deref(),
        Some(imp_srv_clara.as_str()),
        "C1-R2: impressao_identidade deve usar HMAC do servidor"
    );
    assert_eq!(
        db_imp_loc.as_deref(),
        Some(imp_no_clara),
        "C1-R2: impressao_local deve usar HMAC do nó"
    );

    // Evento `conta.estado` com a mesma `impressao` do nó mantém `pronto` (zero falso positivo!).
    processar_eventos_lote_no(
        &amb.srv,
        "no-adm",
        &[json!({
            "nome": "conta.estado",
            "dados": {
                "perfil": db_pnome,
                "autenticado": true,
                "impressao": imp_no_clara
            }
        })],
    )
    .await;
    let est_apos_ok: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&cid_clara)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_apos_ok, "pronto",
        "C1-R2: conta.estado com impressao do nó deve manter perfil pronto"
    );

    // Evento `conta.estado` com `impressao` diferente no mesmo nó dispara `identidade_divergente`.
    processar_eventos_lote_no(
        &amb.srv,
        "no-adm",
        &[json!({
            "nome": "conta.estado",
            "dados": {
                "perfil": db_pnome,
                "autenticado": true,
                "impressao": "2222222222222222222222222222222222222222222222222222222222222222"
            }
        })],
    )
    .await;
    let (est_div, mot_div): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&cid_clara)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_div, "erro");
    assert_eq!(mot_div, "identidade_divergente");
    // R6 (MÉDIO / C10-07.9): provedor no nó deve ser desligado com `motivo = 'identidade_divergente'`;
    // religa em seguida para o teste 3 (`adotar`) em `no-adm`.
    let (prov_est_c1, prov_mot_c1): (String, String) = sqlx::query_as(
        "SELECT estado, motivo FROM agentes_provedores_nos WHERE no_id = 'no-adm' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(prov_est_c1, "desligado");
    assert_eq!(prov_mot_c1, "identidade_divergente");
    let ag_c1 = util::agora_unix();
    sqlx::query(
        "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', prova_ok_em = ?1, \
            liberado_por = 'adm@exemplo.com', liberado_em = ?1, \
            desafio_n3_hash = 'c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1', \
            desafio_n3_id = NULL WHERE no_id = 'no-adm' AND provedor = 'claude'",
    )
    .bind(ag_c1 + 5)
    .execute(pool)
    .await
    .unwrap();

    // 3. C1-R2 (`adotar`): mesma separação estrita de domínios HMAC.
    let imp_no_davi = "3333333333333333333333333333333333333333333333333333333333333333";
    *conf_resp.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "davi@empresa.invalid",
        "impressao": imp_no_davi,
        "plano": "Max"
    });
    let d_c1_ad = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.adotar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "perfil": "local-davi",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_c1_ad = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "pessoal",
            "apelido": "Davi Adotada",
            "no_id": "no-adm",
            "perfil": "local-davi",
            "desafio_id": d_c1_ad
        })),
    )
    .await;
    assert_eq!(r_c1_ad.status, 201, "C1-R2 adotar: {}", r_c1_ad.texto());
    let cid_davi = r_c1_ad.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ad_srv, ad_loc): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT c.impressao_identidade, f.impressao_local \
           FROM agentes_contas c \
           JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = 'no-adm' \
          WHERE c.conta_id = ?1",
    )
    .bind(&cid_davi)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        ad_srv.as_deref(),
        Some(
            impressao_identidade(
                amb.srv.agentes.chave_identidade(),
                "claude",
                "davi@empresa.invalid"
            )
            .as_str()
        )
    );
    assert_eq!(ad_loc.as_deref(), Some(imp_no_davi));

    // --- C2-R2: `opencode` `sem_conta` materializa `perfil.criar { tipo: "sem_credencial" }`
    //     e nunca envia `perfil: ""` em abertura automática, abertura explícita ou `PUT /conta` ---
    let log_op = amb
        .registrar_no("no-op", "ana@exemplo.com", &[], None, |nome, _| {
            if nome == "sessao.abrir" {
                return json!({ "sessao": "s_op_sem_conta" });
            }
            json!({ "ok": true })
        })
        .await;
    let cid_sem_conta: String = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas WHERE escopo_conta = 'time' AND provedor = 'opencode' AND tipo = 'sem_conta'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    // Define regra `propria_senao_time` para a resolução automática escolher `sem_conta` do `opencode`
    // enquanto não há conta pessoal, e permitir depois abrir uma pessoal e trocar para `sem_conta`.
    let d_rg_op = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.regras",
            &json!({ "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "opencode", "regra": "propria_senao_time" }] }),
        )
        .await;
    let r_reg = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/regras",
        TOK_ADM,
        Some(&json!({
            "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "opencode", "regra": "propria_senao_time" }],
            "desafio_id": d_rg_op
        })),
    )
    .await;
    assert_eq!(r_reg.status, 200, "{}", r_reg.texto());

    let r_ab_op = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-op",
            "agente": "opencode",
            "pasta": &pasta_area,
            "modo": {}
        })),
    )
    .await;
    assert_eq!(
        r_ab_op.status,
        200,
        "C2-R2 abrir opencode: {}",
        r_ab_op.texto()
    );
    {
        let cmds = log_op.lock().unwrap();
        let criar_sc = cmds
            .iter()
            .find(|c| c["nome"] == "perfil.criar")
            .cloned()
            .expect("C2-R2: deve chamar perfil.criar para sem_conta");
        assert_eq!(criar_sc["dados"]["perfil"], "sem-conta");
        assert_eq!(criar_sc["dados"]["agente"], "opencode");
        assert_eq!(criar_sc["dados"]["tipo"], "sem_credencial");
        let abrir_sc = cmds
            .iter()
            .find(|c| c["nome"] == "sessao.abrir")
            .cloned()
            .expect("C2-R2: deve chamar sessao.abrir");
        assert_eq!(
            abrir_sc["dados"]["perfil"], "sem-conta",
            "C2-R2: sessao.abrir nunca pode enviar perfil vazio"
        );
    }
    let (sc_orig, sc_est): (String, String) = sqlx::query_as(
        "SELECT origem, estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-op'",
    )
    .bind(&cid_sem_conta)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(sc_orig, "sem_credencial");
    assert_eq!(sc_est, "pronto");

    // Também testa `PUT /api/v1/sessoes/{s}/conta` trocando para `sem_conta` em nó sem perfil ainda.
    let log_op2 = amb
        .registrar_no("no-op2", "ana@exemplo.com", &[], None, |nome, _| {
            if nome == "sessao.abrir" {
                return json!({ "sessao": "s_op_troca" });
            }
            json!({ "ok": true })
        })
        .await;
    let cid_op_api = amb
        .inserir_conta_ativa(
            "opencode",
            "pessoal",
            Some("ana@exemplo.com"),
            "OpenCode API",
            "no-op2",
            "p-op-p1",
        )
        .await;
    let r_ab2 = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-op2",
            "agente": "opencode",
            "conta_id": cid_op_api,
            "pasta": &pasta_area,
            "modo": {}
        })),
    )
    .await;
    assert_eq!(r_ab2.status, 200, "{}", r_ab2.texto());
    let r_get_c = req(
        amb.porta,
        "GET",
        "/api/v1/sessoes/s_op_troca/conta",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_get_c.status, 200, "{}", r_get_c.texto());
    let et_op_conv = r_get_c.json()["etag"].as_str().unwrap().to_owned();
    let r_tr_sc = req(
        amb.porta,
        "PUT",
        "/api/v1/sessoes/s_op_troca/conta",
        TOK_ANA,
        Some(&json!({ "conta_id": cid_sem_conta, "etag_base": et_op_conv })),
    )
    .await;
    assert_eq!(
        r_tr_sc.status,
        200,
        "C2-R2 PUT /conta -> sem_conta: {}",
        r_tr_sc.texto()
    );
    {
        let cmds = log_op2.lock().unwrap();
        assert!(
            cmds.iter().any(|c| c["nome"] == "perfil.criar"
                && c["dados"]["tipo"] == "sem_credencial"
                && c["dados"]["perfil"] == "sem-conta"),
            "C2-R2: PUT /conta para sem_conta deve criar perfil sem_credencial no nó: {cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c["nome"] == "sessao.trocar_perfil"
                && c["dados"]["perfil"] == "sem-conta"),
            "C2-R2: PUT /conta deve enviar sessao.trocar_perfil com perfil=sem-conta: {cmds:?}"
        );
    }

    // --- A1-R2 / R2-1: `processar_perfil_login` (`terminou_ok`) sem `dados["impressao"]` consulta `perfil.conferir`,
    //     separa domínios HMAC, valida colisão ANTES de `'concluido'` (evita aborto em `trg_ag_logins_transicao`)
    //     e remove perfil no nó em caso de rejeição ---
    let conf_ana: Arc<std::sync::Mutex<Value>> = Arc::new(std::sync::Mutex::new(json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "login_real@empresa.invalid",
        "impressao": "4444444444444444444444444444444444444444444444444444444444444444",
        "plano": "Team"
    })));
    let conf_ana_c = conf_ana.clone();
    let log_ana = amb
        .registrar_no("no-ana", "ana@exemplo.com", &[], None, move |nome, _| {
            if nome == "perfil.conferir" {
                return conf_ana_c.lock().unwrap().clone();
            }
            if nome == "perfil.login_iniciar" {
                return json!({ "forma": "link_codigo_colado" });
            }
            json!({ "ok": true })
        })
        .await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;

    // 1º login: `terminou_ok` SEM `impressao` no evento (motor rev 7 real!) -> conclui, grava domínios distintos
    // e conferência posterior com mesmo `rotulo` + `impressao` NÃO dispara falso `identidade_divergente`.
    let d_lg1 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_lg1 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Login Real 1",
            "no_id": "no-ana",
            "desafio_id": d_lg1
        })),
    )
    .await;
    assert_eq!(r_lg1.status, 202, "A1-R2 criar 1: {}", r_lg1.texto());
    let lg1_id = r_lg1.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ct_lg1 = r_lg1.json()["conta_id"].as_str().unwrap().to_owned();
    for ev_st in [
        "aguardando_pessoa",
        "verificando",
        "conferindo",
        "terminou_ok",
    ] {
        processar_eventos_lote_no(
            &amb.srv,
            "no-ana",
            &[json!({
                "nome": "perfil.login",
                "dados": { "login": lg1_id, "estado": ev_st }
            })],
        )
        .await;
    }
    let st_lg1: String =
        sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg1_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(st_lg1, "concluido");
    let (lg1_srv, lg1_loc): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT c.impressao_identidade, f.impressao_local \
           FROM agentes_contas c \
           JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = 'no-ana' \
          WHERE c.conta_id = ?1",
    )
    .bind(&ct_lg1)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        lg1_srv.as_deref(),
        Some(
            impressao_identidade(
                amb.srv.agentes.chave_identidade(),
                "claude",
                "login_real@empresa.invalid"
            )
            .as_str()
        )
    );
    assert_eq!(
        lg1_loc.as_deref(),
        Some("4444444444444444444444444444444444444444444444444444444444444444")
    );
    // Conferência subsequente NÃO dispara falso `identidade_divergente`.
    let r_conf1 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_lg1}/conferir"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_conf1.status, 202, "{}", r_conf1.texto());
    let est_pos_conf1: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_lg1)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_pos_conf1, "pronto",
        "R2-1: conferência após login não pode gerar falso identidade_divergente"
    );
    // Leo #104672: o rótulo da conferência fica inteiro em `identificacao` e a projeção da conta
    // devolve para o dono, ao lado da máscara.
    let ident_lg1: Option<String> =
        sqlx::query_scalar("SELECT identificacao FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_lg1)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(ident_lg1.as_deref(), Some("login_real@empresa.invalid"));
    let r_ver = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_ver.status, 200, "{}", r_ver.texto());
    let ct_ver = r_ver.json()["contas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["conta_id"] == ct_lg1.as_str())
        .cloned()
        .unwrap();
    assert_eq!(ct_ver["identificacao"], "login_real@empresa.invalid");
    assert_eq!(ct_ver["identificacao_mascarada"], "l•••@e•••");

    // 2º login com o MESMO `rotulo` (colisão C10-16.6) -> `estado = 'falhou'` (NÃO `'concluido'`),
    // `motivo_fim = 'conta_ja_conectada'`, envia `perfil.remover` e limpa a conta duplicada.
    log_ana.lock().unwrap().clear();
    let d_lg2 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_lg2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Login Duplicado",
            "no_id": "no-ana",
            "desafio_id": d_lg2
        })),
    )
    .await;
    assert_eq!(r_lg2.status, 202, "A1-R2 criar 2: {}", r_lg2.texto());
    let lg2_id = r_lg2.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ct_lg2 = r_lg2.json()["conta_id"].as_str().unwrap().to_owned();
    for ev_st in [
        "aguardando_pessoa",
        "verificando",
        "conferindo",
        "terminou_ok",
    ] {
        processar_eventos_lote_no(
            &amb.srv,
            "no-ana",
            &[json!({
                "nome": "perfil.login",
                "dados": { "login": lg2_id, "estado": ev_st }
            })],
        )
        .await;
    }
    let (st_lg2, mot_lg2): (String, String) =
        sqlx::query_as("SELECT estado, motivo_fim FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg2_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        st_lg2, "falhou",
        "A1-R2/R2-1: login rejeitado por identidade duplicada deve ficar 'falhou' no banco (nunca 'concluido')"
    );
    assert_eq!(mot_lg2, "conta_ja_conectada");
    let existe_dup: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_lg2)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(existe_dup, 0, "A1-R2: conta duplicada deve ser removida");
    assert!(
        log_ana
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.remover"),
        "A1-R2: rejeição em conectar deve chamar perfil.remover no nó"
    );

    // Materialização em 2º nó com `impressao` local distinta (`5555...`) e MESMO `rotulo` -> sucesso (sem falso cross-node).
    amb.registrar_no("no-ana-2", "ana@exemplo.com", &[], None, |nome, _| {
        if nome == "perfil.conferir" {
            return json!({
                "autenticado": true,
                "isolamento": "ok",
                "rotulo": "login_real@empresa.invalid",
                "impressao": "5555555555555555555555555555555555555555555555555555555555555555",
                "plano": "Team"
            });
        }
        if nome == "perfil.login_iniciar" {
            return json!({ "forma": "link_codigo_colado" });
        }
        json!({ "ok": true })
    })
    .await;
    amb.aprovar_isolamento_no("no-ana-2", "claude").await;
    let d_mat2 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.materializar",
            &json!({ "conta_id": ct_lg1, "no_id": "no-ana-2" }),
        )
        .await;
    let r_mat2 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_lg1}/materializar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana-2", "desafio_id": d_mat2 })),
    )
    .await;
    assert_eq!(
        r_mat2.status,
        202,
        "A1-R2 materializar no-2: {}",
        r_mat2.texto()
    );
    let lg_mat2 = r_mat2.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for ev_st in [
        "aguardando_pessoa",
        "verificando",
        "conferindo",
        "terminou_ok",
    ] {
        processar_eventos_lote_no(
            &amb.srv,
            "no-ana-2",
            &[json!({
                "nome": "perfil.login",
                "dados": { "login": lg_mat2, "estado": ev_st }
            })],
        )
        .await;
    }
    let st_mat2: String =
        sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg_mat2)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        st_mat2, "concluido",
        "A1-R2/R2-1: materialização multi-nó com mesma identidade e chave de nó distinta deve concluir"
    );

    // --- A2-R2 / R2-2: nó desconectado devolve `503` em `POST /contas` e `POST /reautenticar`
    //     SEM deixar login zumbi em `'criado'` e permitindo retry imediato ao reconectar ---
    amb.registrar_no("no-off", "bia@exemplo.com", &[], None, handler_ok)
        .await;
    amb.aprovar_isolamento_no("no-off", "claude").await;
    let ct_bia_off = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("bia@exemplo.com"),
            "Bia Off",
            "no-off",
            "p-bia-off",
        )
        .await;
    // Desconecta `no-off` removendo a conexão ativa.
    amb.srv.conexoes.lock().unwrap().remove("no-off");

    let d_off1 = amb
        .emitir_desafio(
            "bia@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-off",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_off1 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_BIA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Off Criar",
            "no_id": "no-off",
            "desafio_id": d_off1
        })),
    )
    .await;
    assert_eq!(
        r_off1.status,
        503,
        "A2-R2 criar offline: {}",
        r_off1.texto()
    );

    let d_off2 = amb
        .emitir_desafio(
            "bia@exemplo.com",
            "titular_reauth",
            "agente_conta.reautenticar",
            &json!({ "conta_id": ct_bia_off, "no_id": "no-off" }),
        )
        .await;
    let r_off2 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_bia_off}/reautenticar"),
        TOK_BIA,
        Some(&json!({ "no_id": "no-off", "desafio_id": d_off2 })),
    )
    .await;
    assert_eq!(
        r_off2.status,
        503,
        "A2-R2 reautenticar offline: {}",
        r_off2.texto()
    );

    let zumbis_off: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_logins WHERE no_id = 'no-off' AND estado = 'criado'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        zumbis_off, 0,
        "A2-R2/R2-2: nó desconectado nunca pode deixar login zumbi em 'criado'"
    );

    // Reconecta `no-off` e repete `POST /contas` imediatamente -> 202 (nó não travado!).
    amb.registrar_no("no-off", "bia@exemplo.com", &[], None, |nome, _| {
        if nome == "perfil.login_iniciar" {
            return json!({ "forma": "link_codigo_colado" });
        }
        handler_ok(nome, &Value::Null)
    })
    .await;
    let d_off3 = amb
        .emitir_desafio(
            "bia@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-off",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_off3 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_BIA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "On Retry",
            "no_id": "no-off",
            "desafio_id": d_off3
        })),
    )
    .await;
    assert_eq!(
        r_off3.status,
        202,
        "A2-R2/R2-2: nova tentativa após reconexão deve passar imediato: {}",
        r_off3.texto()
    );

    // --- M4-R2 + B4-R2 + M3-R2: `chave_api` exige `autenticado == true` (null -> 503),
    //     `trocar_chave` pula nó com provedor desligado, `PATCH` valida `padrao: true` antes de gravar `apelido`,
    //     e `reautenticar`/`residuos` devolvem `404` antes de `422`/`403` para quem não tem acesso ---
    let null_auth = Arc::new(AtomicBool::new(true));
    let null_auth_c = null_auth.clone();
    amb.registrar_no("no-m4-ok", "adm@exemplo.com", &[], None, move |nome, _| {
        if nome == "perfil.conferir" {
            if null_auth_c.load(Ordering::SeqCst) {
                return json!({ "autenticado": Value::Null });
            }
            return json!({ "autenticado": true, "isolamento": "ok" });
        }
        json!({ "ok": true })
    })
    .await;
    amb.registrar_no("no-m4-desl", "adm@exemplo.com", &[], None, |_, _| {
        panic!("M4-R2: trocar_chave não deveria enviar perfil.conferir a nó com provedor desligado")
    })
    .await;

    // 1. M4-R2 `criar_conta (chave_api)` com `autenticado: null` -> 503 sem persistir nada.
    let d_m4_null = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-m4-ok",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_m4_null = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API Null",
            "no_id": "no-m4-ok",
            "chave": { "valor": "sk-ant-api03-M4_NULL_TESTE_000001" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_m4_null
        })),
    )
    .await;
    assert_eq!(
        r_m4_null.status,
        503,
        "M4-R2: autenticado=null em criar_conta chave_api deve devolver 503: {}",
        r_m4_null.texto()
    );
    assert_eq!(r_m4_null.codigo(), "no.conferencia_indeterminada");

    // 2. Cria `chave_api` válida com `autenticado: true`.
    null_auth.store(false, Ordering::SeqCst);
    let d_m4_ok = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-m4-ok",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_m4_ok = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API Valida M4",
            "no_id": "no-m4-ok",
            "chave": { "valor": "sk-ant-api03-M4_OK_TESTE_000002" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_m4_ok
        })),
    )
    .await;
    assert_eq!(r_m4_ok.status, 201, "{}", r_m4_ok.texto());
    let cid_api_m4 = r_m4_ok.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let etag_api_m4 = r_m4_ok.json()["conta"]["etag"].as_str().unwrap().to_owned();

    // B4-R2: `PATCH` combinando `apelido` + `padrao: true` em `chave_api` -> 422 SEM mutar `apelido`/`etag`.
    let r_b4 = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{cid_api_m4}"),
        TOK_ADM,
        Some(&json!({
            "etag_base": etag_api_m4,
            "apelido": "Apelido Parcial Indevido",
            "padrao": true
        })),
    )
    .await;
    assert_eq!(r_b4.status, 422, "B4-R2: {}", r_b4.texto());
    assert_eq!(r_b4.codigo(), "conta.api_nunca_padrao");
    let (ap_b4, et_b4): (String, String) =
        sqlx::query_as("SELECT apelido, etag FROM agentes_contas WHERE conta_id = ?1")
            .bind(&cid_api_m4)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(ap_b4, "API Valida M4", "B4-R2: apelido não pode ter mudado");
    assert_eq!(et_b4, etag_api_m4, "B4-R2: etag não pode ter mudado");

    // Adiciona perfil mais recente no nó `no-m4-desl` e desliga `claude` lá; `trocar_chave` deve pular `no-m4-desl`.
    let ag_fut = util::agora_unix() + 100;
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES (?1, 'no-m4-desl', 'p-m4-desl', 'chave_do_cofre', 'pronto', 'adm@exemplo.com', ?2, ?2)",
    )
    .bind(&cid_api_m4)
    .bind(ag_fut)
    .execute(pool)
    .await
    .unwrap();
    servico::agentes_contas::marcar_provedor_desligado_no_no(
        &amb.srv,
        "no-m4-desl",
        "claude",
        "isolamento_reprovado",
        ag_fut,
    )
    .await;

    // Com `no-m4-ok` devolvendo `autenticado: null` -> 503 sem rotacionar chave.
    null_auth.store(true, Ordering::SeqCst);
    let d_tr_null = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.chave",
            &json!({ "conta_id": cid_api_m4, "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r_tr_null = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{cid_api_m4}/chave"),
        TOK_ADM,
        Some(&json!({
            "etag_base": etag_api_m4,
            "chave": { "valor": "sk-ant-api03-M4_ROT_NULL_000003" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_tr_null
        })),
    )
    .await;
    assert_eq!(
        r_tr_null.status,
        503,
        "M4-R2 trocar_chave null: {}",
        r_tr_null.texto()
    );

    // Com `no-m4-ok` devolvendo `autenticado: true` -> pula `no-m4-desl` e rotaciona com sucesso (200).
    null_auth.store(false, Ordering::SeqCst);
    let d_tr_ok = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "titular_reauth",
            "agente_conta.chave",
            &json!({ "conta_id": cid_api_m4, "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r_tr_ok = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{cid_api_m4}/chave"),
        TOK_ADM,
        Some(&json!({
            "etag_base": etag_api_m4,
            "chave": { "valor": "sk-ant-api03-M4_ROT_OK_000004" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_tr_ok
        })),
    )
    .await;
    assert_eq!(
        r_tr_ok.status,
        200,
        "M4-R2 trocar_chave ok: {}",
        r_tr_ok.texto()
    );

    // M3-R2: `ana` (sem acesso) chama `POST .../reautenticar` em conta `chave_api` alheia -> `404` (não `422`!).
    let r_m3_reauth = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_api_m4}/reautenticar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(
        r_m3_reauth.status,
        404,
        "M3-R2: reautenticar conta alheia chave_api deve devolver 404 antes de 422: {}",
        r_m3_reauth.texto()
    );

    // M3-R2: conta do time restrita a `lista` (vazia, sem `ana`) com perfil resíduo -> `ana` recebe `404` em `/residuos` (não `403`!).
    let ct_time_res = amb
        .inserir_conta_ativa(
            "claude",
            "time",
            None,
            "Time Restrita M3",
            "no-adm",
            "p-time-m3",
        )
        .await;
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'lista' WHERE conta_id = ?1")
        .bind(&ct_time_res)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'removendo' WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&ct_time_res)
    .execute(pool)
    .await
    .unwrap();
    let r_m3_res = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time_res}/residuos"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-adm" })),
    )
    .await;
    assert_eq!(
        r_m3_res.status,
        404,
        "M3-R2: membro fora da lista em /residuos deve receber 404 antes de 403: {}",
        r_m3_res.texto()
    );

    // --- R2-3: `assumir_login` registra `motivo_fim` canônico (`politica_local`), nunca `'erro_no'` ---
    let d_rg_cl = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.regras",
            &json!({ "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "claude", "regra": "propria_senao_time" }] }),
        )
        .await;
    let r_rg_cl = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/regras",
        TOK_ADM,
        Some(&json!({
            "regras": [{ "pessoa": "ana@exemplo.com", "provedor": "claude", "regra": "propria_senao_time" }],
            "desafio_id": d_rg_cl
        })),
    )
    .await;
    assert_eq!(r_rg_cl.status, 200, "{}", r_rg_cl.texto());
    let ct_time_r23 = amb
        .inserir_conta_ativa("claude", "time", None, "Time R23", "no-adm", "p-time-r23")
        .await;
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'todos' WHERE conta_id = ?1")
        .bind(&ct_time_r23)
        .execute(pool)
        .await
        .unwrap();
    amb.registrar_no("no-r23-mem", "ana@exemplo.com", &[], None, |nome, _| {
        if nome == "perfil.login_iniciar" {
            return json!({
                "ok": false,
                "erro": {
                    "codigo": "politica.login_conduzido_nao_liberado",
                    "mensagem": "Bloqueado pela política local.",
                    "pode_repetir": false
                }
            });
        }
        json!({ "ok": true })
    })
    .await;
    amb.aprovar_isolamento_no("no-r23-mem", "claude").await;
    let d_ped_r23 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.materializar",
            &json!({ "conta_id": ct_time_r23, "no_id": "no-r23-mem" }),
        )
        .await;
    let r_ped_r23 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_time_r23}/materializar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-r23-mem", "desafio_id": d_ped_r23 })),
    )
    .await;
    assert_eq!(r_ped_r23.status, 202, "{}", r_ped_r23.texto());
    let lg_r23 = r_ped_r23.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let d_ass_r23 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_login.assumir",
            &json!({ "login_id": lg_r23 }),
        )
        .await;
    let r_ass_r23 = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/logins/{lg_r23}/assumir"),
        TOK_ADM,
        Some(&json!({ "desafio_id": d_ass_r23 })),
    )
    .await;
    assert_eq!(r_ass_r23.status, 403, "R2-3 assumir: {}", r_ass_r23.texto());
    let mot_r23: String =
        sqlx::query_scalar("SELECT motivo_fim FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg_r23)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        mot_r23, "politica_local",
        "R2-3: assumir_login deve gravar motivo_fim canônico de C10-12.5"
    );

    // --- B1-R2: `PUT .../acessos` (`'todos' -> 'lista'`) com login ativo envia `perfil.login_cancelar` ao nó ---
    let ct_b1_t = amb
        .inserir_conta_ativa(
            "claude",
            "time",
            None,
            "Time B1 Cancel",
            "no-adm",
            "p-time-b1",
        )
        .await;
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'todos' WHERE conta_id = ?1")
        .bind(&ct_b1_t)
        .execute(pool)
        .await
        .unwrap();
    let et_b1: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_b1_t)
        .fetch_one(pool)
        .await
        .unwrap();
    let log_b1_mem = amb
        .registrar_no(
            "no-b1-mem",
            "ana@exemplo.com",
            &[],
            None,
            |_, _| json!({ "ok": true }),
        )
        .await;
    amb.aprovar_isolamento_no("no-b1-mem", "claude").await;
    let d_b1_mat = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.materializar",
            &json!({ "conta_id": ct_b1_t, "no_id": "no-b1-mem" }),
        )
        .await;
    let r_b1_mat = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_b1_t}/materializar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-b1-mem", "desafio_id": d_b1_mat })),
    )
    .await;
    assert_eq!(r_b1_mat.status, 202, "{}", r_b1_mat.texto());
    let lg_b1_id = r_b1_mat.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    log_b1_mem.lock().unwrap().clear();

    // H1 (R4): em `todos -> lista` mantendo Ana, o login ativo de Ana NÃO pode ser cancelado.
    let d_h1_manter = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_b1_t, "quem_usa": "lista", "acessos": ["ana@exemplo.com"] }),
        )
        .await;
    let r_h1_manter = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_b1_t}/acessos"),
        TOK_ADM,
        Some(&json!({
            "etag_base": et_b1,
            "quem_usa": "lista",
            "acessos": ["ana@exemplo.com"],
            "desafio_id": d_h1_manter
        })),
    )
    .await;
    assert_eq!(
        r_h1_manter.status,
        200,
        "H1 todos->lista mantendo Ana: {}",
        r_h1_manter.texto()
    );
    let est_lg_mantido: String =
        sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg_b1_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_lg_mantido, "aguardando_administrador",
        "H1: login de membro mantido em todos->lista deve permanecer ativo"
    );

    // Agora volta para `todos` e transita `todos -> lista` REMOVENDO Ana (`acessos: []`):
    // B1-R2: login cancelado por `trg_ag_alcance_limpa` deve enviar `perfil.login_cancelar` ao nó.
    let et_b1_2: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_b1_t)
        .fetch_one(pool)
        .await
        .unwrap();
    let d_b1_todos = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_b1_t, "quem_usa": "todos", "acessos": [] }),
        )
        .await;
    let r_b1_todos = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_b1_t}/acessos"),
        TOK_ADM,
        Some(&json!({
            "etag_base": et_b1_2,
            "quem_usa": "todos",
            "acessos": [],
            "desafio_id": d_b1_todos
        })),
    )
    .await;
    assert_eq!(r_b1_todos.status, 200, "{}", r_b1_todos.texto());
    let et_b1_3: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_b1_t)
        .fetch_one(pool)
        .await
        .unwrap();

    let d_b1_ac = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.acessos",
            &json!({ "conta_id": ct_b1_t, "quem_usa": "lista", "acessos": [] }),
        )
        .await;
    let r_b1_ac = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_b1_t}/acessos"),
        TOK_ADM,
        Some(&json!({
            "etag_base": et_b1_3,
            "quem_usa": "lista",
            "acessos": [],
            "desafio_id": d_b1_ac
        })),
    )
    .await;
    assert_eq!(r_b1_ac.status, 200, "B1-R2 acessos: {}", r_b1_ac.texto());
    let mut viu_cancelar_b1 = false;
    for _ in 0..40 {
        if log_b1_mem
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.login_cancelar" && c["dados"]["login"] == lg_b1_id)
        {
            viu_cancelar_b1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        viu_cancelar_b1,
        "B1-R2: login cancelado por trg_ag_alcance_limpa em todos->lista (membro removido) deve enviar perfil.login_cancelar ao nó"
    );
    let _ = log_adm;
}

// =========================================================================
// Regressão Rodada R4 (R1/2 -> R2/2): S1, S2, S3, S5, S6, S7,
// H1, H2, H4, H9, H10, H11, H12, H13(1a)(1b), X2, X3, X4, X5, X6
// =========================================================================

#[tokio::test]
async fn r4_s1_a_s7_h1_a_h13_x2_a_x6_regressao_c1() {
    let amb = Ambiente::novo().await;
    // M-5: conta restrita só abre sessão com a pasta dentro da raiz da área.
    let pasta_area = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let conf_resp = Arc::new(Mutex::new(json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "ana-r4@fornecedor.invalid",
        "impressao": "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
        "plano": "Pro"
    })));
    let conf_ana_c = conf_resp.clone();
    let log_ana = amb
        .registrar_no(
            "no-ana",
            "ana@exemplo.com",
            &[],
            Some(json!({
                "agentes": [{ "agente": "claude", "instalado": true, "versao": "2.4.1" }],
                "perfis": [
                    { "perfil": "p-local-key", "agente": "claude", "tipo": "chave_api" },
                    { "perfil": "p-local-sem-tipo", "agente": "claude" }
                ]
            })),
            move |nome, _| {
                if nome == "perfil.conferir" {
                    return conf_ana_c.lock().unwrap().clone();
                }
                handler_ok(nome, &Value::Null)
            },
        )
        .await;
    let log_adm = amb
        .registrar_no(
            "no-adm",
            "adm@exemplo.com",
            &[],
            Some(json!({
                "agentes": [{ "agente": "claude", "instalado": true, "versao": "2.4.1" }]
            })),
            |nome, _| handler_ok(nome, &Value::Null),
        )
        .await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;

    // --- S1: escopo_aparelho enforçado globalmente fora de C10/C6 ---
    let tok_leitura = amb.criar_token_aparelho("ana@exemplo.com", "leitura").await;
    let tok_adm_oper = amb
        .criar_token_aparelho("adm@exemplo.com", "operacao")
        .await;
    let r_s1_get = req(amb.porta, "GET", "/api/v1/sessoes", &tok_leitura, None).await;
    assert_eq!(
        r_s1_get.status,
        200,
        "S1 leitura GET /sessoes: {}",
        r_s1_get.texto()
    );
    let r_s1_mut = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &tok_leitura,
        Some(&json!({ "no": "no-ana", "agente": "claude", "perfil": "x", "pasta": &pasta_area, "modo": {} })),
    )
    .await;
    assert_eq!(
        r_s1_mut.status,
        403,
        "S1: aparelho leitura não pode mutar POST /api/v1/sessoes: {}",
        r_s1_mut.texto()
    );
    let r_s1_adm = req(
        amb.porta,
        "POST",
        "/api/v1/areas",
        &tok_adm_oper,
        Some(&json!({ "id": "nova-r4", "nome": "Nova" })),
    )
    .await;
    assert_eq!(
        r_s1_adm.status,
        403,
        "S1: aparelho operacao de admin não pode exercer privilégio admin em POST /api/v1/areas: {}",
        r_s1_adm.texto()
    );

    // --- S3: adotar_conta recusa tipo != "login_no_agente" (chave_api ou ausente) ---
    for p_ruim in ["p-local-key", "p-local-sem-tipo"] {
        let d_ad = amb
            .emitir_desafio(
                "ana@exemplo.com",
                "titular_reauth",
                "agente_conta.adotar",
                &json!({
                    "provedor": "claude",
                    "escopo_conta": "pessoal",
                    "no_id": "no-ana",
                    "perfil": p_ruim,
                    "risco_aviso_versao": ""
                }),
            )
            .await;
        let r_s3 = req(
            amb.porta,
            "POST",
            "/api/v1/config/agentes/contas/adotar",
            TOK_ANA,
            Some(&json!({
                "escopo_conta": "pessoal",
                "apelido": "Adote Ruim",
                "no_id": "no-ana",
                "perfil": p_ruim,
                "desafio_id": d_ad
            })),
        )
        .await;
        assert_eq!(
            r_s3.status,
            422,
            "S3: adotar perfil `{p_ruim}` deve falhar fechado com 422: {}",
            r_s3.texto()
        );
        assert_eq!(r_s3.codigo(), "perfil.tipo_nao_adotavel");
    }

    // --- S2: assumir_login não destrói conta pessoal nem conta concluída após expira_em ---
    let d_ana_c = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_ana_c = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Ana R4 Pessoal",
            "no_id": "no-ana",
            "desafio_id": d_ana_c
        })),
    )
    .await;
    assert_eq!(r_ana_c.status, 202, "{}", r_ana_c.texto());
    let ct_ana_s2 = r_ana_c.json()["conta_id"].as_str().unwrap().to_owned();
    let lg_ana_s2 = r_ana_c.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // H10(1): pausar conta em `ciclo = 'conectando'` -> 409 conta.conectando.
    let et_con: String = sqlx::query_scalar("SELECT etag FROM agentes_contas WHERE conta_id = ?1")
        .bind(&ct_ana_s2)
        .fetch_one(pool)
        .await
        .unwrap();
    let r_pausa_con = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_ana_s2}"),
        TOK_ANA,
        Some(&json!({ "pausada": true, "etag_base": et_con })),
    )
    .await;
    assert_eq!(
        r_pausa_con.status,
        409,
        "H10: pausar em ciclo=conectando deve dar 409: {}",
        r_pausa_con.texto()
    );

    // Conclui o login de Ana via `terminou_ok` a partir de `aguardando_pessoa` (testa também H9(1)!).
    sqlx::query("UPDATE agentes_contas_logins SET estado = 'preparando' WHERE login_id = ?1")
        .bind(&lg_ana_s2)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_logins SET estado = 'aguardando_pessoa' WHERE login_id = ?1",
    )
    .bind(&lg_ana_s2)
    .execute(pool)
    .await
    .unwrap();
    processar_eventos_lote_no(
        &amb.srv,
        "no-ana",
        &[json!({
            "nome": "perfil.login",
            "dados": { "login": lg_ana_s2, "estado": "terminou_ok" }
        })],
    )
    .await;
    let est_lg_s2: String =
        sqlx::query_scalar("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg_ana_s2)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_lg_s2, "concluido",
        "H9(1): terminou_ok partindo de aguardando_pessoa deve transitar legalmente até concluido"
    );

    // Testa `POST .../assumir` sem desafio_id como admin sobre login pessoal já concluído (`S2`),
    // inclusive com `expira_em` vencido (`lg_s2_exp_pessoal` inserido em `criado` e concluído legalmente).
    sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, desafio_tipo, desafio_hash, criado_em, expira_em, atualizado_em) \
         VALUES ('lg_s2_exp_pessoal', ?1, 'claude', 'no-ana', 'reautenticar', 'link_codigo_colado', \
                 'ana@exemplo.com', 'ana@exemplo.com', 'criado', 'titular_reauth', \
                 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', ?2, ?3, ?2)",
    )
    .bind(&ct_ana_s2)
    .bind(agora - 950)
    .bind(agora - 60)
    .execute(pool)
    .await
    .unwrap();
    for st_p in [
        "preparando",
        "aguardando_pessoa",
        "verificando",
        "conferindo",
        "concluido",
    ] {
        sqlx::query("UPDATE agentes_contas_logins SET estado = ?1, concluido_em = CASE WHEN ?1 = 'concluido' THEN ?2 ELSE NULL END WHERE login_id = 'lg_s2_exp_pessoal'")
            .bind(st_p)
            .bind(agora - 100)
            .execute(pool)
            .await
            .unwrap();
    }
    log_ana.lock().unwrap().clear();
    let r_s2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/logins/lg_s2_exp_pessoal/assumir",
        TOK_ADM,
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        r_s2.status,
        404,
        "S2: assumir login pessoal de terceiros deve devolver 404 sem destruir perfil: {}",
        r_s2.texto()
    );
    let pf_ana_intacto: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_ana_s2)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        pf_ana_intacto, "pronto",
        "S2: perfil de Ana deve permanecer pronto"
    );
    assert!(
        !log_ana
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.remover"),
        "S2: não pode disparar perfil.remover para login já concluído/pessoal"
    );

    // --- X4: GET .../modelos lê no.estado["agentes"] em formato array canônico e marca vencida quando versão diverge ---
    sqlx::query(
        "UPDATE agentes_contas_perfis SET opcoes_medidas_em = ?1, opcoes_versao_cli = '2.4.0' \
          WHERE conta_id = ?2 AND no_id = 'no-ana'",
    )
    .bind(agora)
    .bind(&ct_ana_s2)
    .execute(pool)
    .await
    .unwrap();
    let r_x4_div = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/{ct_ana_s2}/modelos"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_x4_div.status, 200, "X4 modelos: {}", r_x4_div.texto());
    assert_eq!(
        r_x4_div.json()["nos"][0]["vencida"],
        true,
        "X4: versao_cli=2.4.0 divergindo de 2.4.1 no array no.estado.agentes deve marcar vencida=true"
    );
    sqlx::query(
        "UPDATE agentes_contas_perfis SET opcoes_versao_cli = '2.4.1' \
          WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_ana_s2)
    .execute(pool)
    .await
    .unwrap();
    let r_x4_ok = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/{ct_ana_s2}/modelos"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_x4_ok.status, 200, "X4 modelos ok: {}", r_x4_ok.texto());
    assert_eq!(
        r_x4_ok.json()["nos"][0]["vencida"],
        false,
        "X4: versao_cli=2.4.1 igual ao array no.estado.agentes deve marcar vencida=false"
    );

    // --- H10(1): PATCH em ct_sem_conta_opencode -> 422 conta.sistema_protegida ---
    let et_sc: String = sqlx::query_scalar(
        "SELECT etag FROM agentes_contas WHERE conta_id = 'ct_sem_conta_opencode'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let r_sc = req(
        amb.porta,
        "PATCH",
        "/api/v1/config/agentes/contas/ct_sem_conta_opencode",
        TOK_ANA,
        Some(&json!({ "pausada": true, "etag_base": et_sc })),
    )
    .await;
    assert_eq!(
        r_sc.status,
        422,
        "H10 sem_conta protegida: {}",
        r_sc.texto()
    );
    assert_eq!(r_sc.codigo(), "conta.sistema_protegida");

    // --- S7: GuardaChaveCandidataEmVoo recusa concorrência no mesmo (no_id, perfil) ---
    let g1 = servico::agentes_contas::GuardaChaveCandidataEmVoo::entrar(
        amb.srv.agentes.clone(),
        "no-ana",
        "p-s7-test",
        servico::agentes_url::SegredoVolatil::novo("k_primeira".to_owned()),
    )
    .expect("1a entrada deve adquirir slot");
    let g2 = servico::agentes_contas::GuardaChaveCandidataEmVoo::entrar(
        amb.srv.agentes.clone(),
        "no-ana",
        "p-s7-test",
        servico::agentes_url::SegredoVolatil::novo("k_segunda".to_owned()),
    );
    assert!(
        g2.is_err(),
        "S7: 2a entrada concorrente em GuardaChaveCandidataEmVoo deve falhar fechado (409)"
    );
    drop(g1);

    // --- S6: projecao::aplicar com sessao.aberta antes de resposta preserva reserva e grava agentes_contas_conversas ---
    let pasta_s6 = amb
        ._dir
        .path()
        .join("trabalho")
        .to_string_lossy()
        .into_owned();
    let ab_voo = servico::AberturaEmVoo {
        id: 1,
        pessoa: "ana@exemplo.com".to_owned(),
        area: Some("trabalho".to_owned()),
        sessao_mae: None,
        delegacao: None,
        tarefa_id: None,
        item_id: None,
        dados: json!({
            "agente": "claude",
            "perfil": format!("p-{ct_ana_s2}"),
            "pasta": pasta_s6,
            "reserva": [{ "agente": "claude", "modelo": "claude-sonnet-4" }]
        }),
        conta_resolvida: Some((
            "claude".to_owned(),
            servico::agentes_contas::ContaResolvida {
                conta_id: ct_ana_s2.clone(),
                perfil_nome: format!("p-{ct_ana_s2}"),
                tipo: "login_assinatura".to_owned(),
                escolha: "explicita",
            },
        )),
        chave: Some("ch-s6-tardia".to_owned()),
        resumo_conteudo: "r4".to_owned(),
        geracao_conexao: 1,
        criada_em: std::time::Instant::now(),
        reconectou_em: None,
        cmd_ids: Vec::new(),
    };
    let ab = json!({
        "seq": 1,
        "ts": "2026-12-03T07:00:00Z",
        "nome": "sessao.aberta",
        "sessao": "s-s6-tardia",
        "dados": {
            "agente": "claude",
            "perfil": format!("p-{ct_ana_s2}"),
            "pasta": pasta_s6,
        }
    });
    let mut no_s6 = amb
        .srv
        .banco
        .ler::<servico::canal::No>(NOS, "no-ana")
        .unwrap()
        .unwrap();
    let mut consumiu = false;
    amb.srv
        .banco
        .transacao(|tx| {
            consumiu = servico::projecao::aplicar(tx, &mut no_s6, &ab, None, Some(&ab_voo))?;
            Ok(())
        })
        .unwrap();
    assert!(consumiu, "S6: sessao.aberta deve consumir em_voo");
    let s6_row = amb
        .srv
        .banco
        .ler::<Value>(SESSOES, "s-s6-tardia")
        .unwrap()
        .unwrap();
    assert!(
        s6_row["reserva"].is_array(),
        "S6: reserva deve ser preservada em SESSOES[sessao]"
    );
    let s6_cid: Option<String> = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_conversas WHERE sessao_id = 's-s6-tardia'",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(
        s6_cid.as_deref(),
        Some(ct_ana_s2.as_str()),
        "S6: agentes_contas_conversas deve ser gravado atomicamente na abertura tardia"
    );

    // --- H11(1): sanitizar_evento_antes_de_gravar remove segredos/e-mail em perfil.login e conta.estado ---
    let mut ev_pl = json!({
        "nome": "perfil.login",
        "dados": {
            "login": "lg_1",
            "fase": "aguardando_pessoa",
            "rotulo": "maria@empresa.com",
            "plano": "vip@empresa.com",
            "url_verificacao": "https://evil.invalid/verify?token=SEGREDO_R4",
            "codigo_dispositivo": "ABCD-1234",
            "host_verificacao": "https://accounts.google.com/secret?t=99"
        }
    });
    sanitizar_evento_antes_de_gravar(&mut ev_pl);
    let ev_pl_s = ev_pl.to_string();
    assert!(
        !ev_pl_s.contains("maria@empresa.com"),
        "H11: vazou email em perfil.login"
    );
    assert!(
        !ev_pl_s.contains("SEGREDO_R4"),
        "H11: vazou url_verificacao em perfil.login"
    );
    assert!(
        !ev_pl_s.contains("ABCD-1234"),
        "H11: vazou codigo_dispositivo em perfil.login"
    );
    assert!(
        ev_pl["dados"].get("host_verificacao").is_none(),
        "H11: host_verificacao contendo URL completa deve ser descartado"
    );
    let mut ev_bare = json!({
        "nome": "conta.estado",
        "dados": { "perfil": "p1", "host_verificacao": "accounts.google.com" }
    });
    sanitizar_evento_antes_de_gravar(&mut ev_bare);
    assert_eq!(ev_bare["dados"]["host_verificacao"], "accounts.google.com");

    // --- H12: catalogo claude + rotinas_suportadas fail-closed + antigravity desconhecido ---
    let cat = servico::agentes_catalogo::CatalogoAgentes::global();
    assert_eq!(
        cat.entrada("claude").and_then(|e| e.forma_login()),
        Some("link_codigo_colado"),
        "H12: claude deve declarar login_forma"
    );
    assert!(
        !cat.rotinas_suportadas("codex"),
        "H12: codex ausente deve ser fail-closed"
    );
    assert!(
        !cat.rotinas_suportadas("gemini"),
        "H12: gemini desligado deve ser fail-closed"
    );

    // --- H4: conferir e verificacao com isolamento == "reprovado" desligam provedor e falham fechado ---
    *conf_resp.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "reprovado",
        "verificacao_pendente": true,
        "url_verificacao": "https://claude.ai/verify?ok=1"
    });
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente' WHERE conta_id = ?1 AND no_id = 'no-ana'",
    )
    .bind(&ct_ana_s2)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas SET estado_tecnico = 'verificacao_pendente', estado_conta = 'verificacao_pendente' WHERE conta_id = ?1",
    )
    .bind(&ct_ana_s2)
    .execute(pool)
    .await
    .unwrap();
    let r_h4_ver = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{ct_ana_s2}/verificacao"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(
        r_h4_ver.status,
        422,
        "H4: verificacao com isolamento=reprovado deve retornar 422 sem entregar URL: {}",
        r_h4_ver.texto()
    );
    assert_eq!(r_h4_ver.codigo(), "conta.isolamento_reprovado");
    assert!(!r_h4_ver.texto().contains("https://claude.ai/verify"));
    let est_prov_h4: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-ana' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_prov_h4, "desligado",
        "H4: provedor deve ser desligado no nó"
    );

    // Religa claude em no-ana no banco para os testes seguintes (`desafio_n3_id = NULL` respeita FK).
    sqlx::query(
        "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', prova_ok_em = ?1, liberado_por = 'adm@exemplo.com', \
            liberado_em = ?1, desafio_n3_hash = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', \
            desafio_n3_id = NULL WHERE no_id = 'no-ana' AND provedor = 'claude'",
    )
    .bind(agora + 50)
    .execute(pool)
    .await
    .unwrap();

    // --- H10(2): POST /contas (time, chave_api, lista com so_apps) -> 422 SEM gravar conta nem cofre ---
    let d_h10_ac = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "time",
                "no_id": "no-adm",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let qtd_chaves_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre")
        .fetch_one(pool)
        .await
        .unwrap();
    let r_h10_ac = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "time",
            "apelido": "Time SoApps",
            "no_id": "no-adm",
            "quem_usa": "lista",
            "acessos": ["app@exemplo.com"],
            "chave": { "valor": "sk-ant-api03-R4_NAO_GRAVAR_000111222" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_h10_ac
        })),
    )
    .await;
    assert_eq!(
        r_h10_ac.status,
        422,
        "H10(2): lista com membro so_apps deve falhar com 422: {}",
        r_h10_ac.texto()
    );
    let qtd_chaves_depois: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        qtd_chaves_antes, qtd_chaves_depois,
        "H10(2): não pode gravar chave no cofre antes de validar acessos"
    );

    // --- X2 + X3 + X6: cria conta chave_api time válida, pausa, rotaciona chave (X2), testa N3 bind (X3) e idempotência pós-authz (X6) ---
    let d_key_ok = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "time",
                "no_id": "no-adm",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_key_ok = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "time",
            "apelido": "API Time R4",
            "no_id": "no-adm",
            "quem_usa": "lista",
            "acessos": ["ana@exemplo.com"],
            "chave": { "valor": "sk-ant-api03-R4_V1_OK_000111222333" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_key_ok
        })),
    )
    .await;
    assert_eq!(
        r_key_ok.status,
        201,
        "criar chave_api time: {}",
        r_key_ok.texto()
    );
    let ct_api_t = r_key_ok.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let et_api_1 = r_key_ok.json()["conta"]["etag"]
        .as_str()
        .unwrap()
        .to_owned();

    // X3: desafio N3 emitido para `{ apelido: "Nome A" }` NÃO pode ser usado para `{ apelido: "Nome B" }`!
    let d_x3_f = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.editar",
            &json!({ "conta_id": ct_api_t, "apelido": "Nome A" }),
        )
        .await;
    let r_x3_bad = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_api_t}"),
        TOK_ADM,
        Some(&json!({ "apelido": "Nome B", "etag_base": et_api_1, "desafio_id": d_x3_f })),
    )
    .await;
    assert_eq!(
        r_x3_bad.status,
        403,
        "X3: desafio N3 de editar deve amarrar os campos editados: {}",
        r_x3_bad.texto()
    );

    // Pausa a conta do time (pausar é Nível 1 por C10) e testa idempotência pós-authz (`X6`) + rotação pausada (`X2`).
    let r_pausa_ok = req_raw(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_api_t}"),
        Some(TOK_ADM),
        Some(ORIGEM_OK),
        Some("idem-x6-admin-only"),
        Some(&json!({ "pausada": true, "etag_base": et_api_1 })),
    )
    .await;
    assert_eq!(r_pausa_ok.status, 200, "{}", r_pausa_ok.texto());
    let et_api_2 = r_pausa_ok.json()["conta"]["etag"]
        .as_str()
        .unwrap()
        .to_owned();

    // X6: Bia (sem acesso à conta `ct_api_t`) tentando mesma `Idempotency-Key` -> 404 (nunca replay 200)!
    let r_x6 = req_raw(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_api_t}"),
        Some(TOK_BIA),
        Some(ORIGEM_OK),
        Some("idem-x6-admin-only"),
        Some(&json!({ "pausada": true, "etag_base": et_api_1 })),
    )
    .await;
    assert_eq!(
        r_x6.status,
        404,
        "X6: terceiro não autorizado deve receber 404: {}",
        r_x6.texto()
    );

    // Marca perfil como `sem_login` e rotaciona chave em conta pausada (`X2`).
    sqlx::query("UPDATE agentes_contas_perfis SET estado_local = 'sem_login' WHERE conta_id = ?1")
        .bind(&ct_api_t)
        .execute(pool)
        .await
        .unwrap();
    let d_x2_rot = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.chave",
            &json!({ "conta_id": ct_api_t, "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r_x2_rot = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{ct_api_t}/chave"),
        TOK_ADM,
        Some(&json!({
            "chave": { "valor": "sk-ant-api03-R4_V2_OK_000111222333" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "etag_base": et_api_2,
            "desafio_id": d_x2_rot
        })),
    )
    .await;
    assert_eq!(
        r_x2_rot.status,
        200,
        "X2: rotacionar chave em conta pausada/sem_login deve funcionar: {}",
        r_x2_rot.texto()
    );
    let pf_x2: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&ct_api_t)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        pf_x2, "pronto",
        "X2: perfil deve retornar a pronto após rotação de chave"
    );

    // --- X3 (`importar`): caminho divergente do desafio N3 -> 403 ---
    let d_x3_imp = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.importar",
            &json!({
                "provedor": "claude",
                "escopo_conta": "pessoal",
                "no_id": "no-adm",
                "caminho": "/tmp/caminho-a",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_x3_imp = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "escopo_conta": "pessoal",
            "apelido": "Imp Adulterado",
            "no_id": "no-adm",
            "caminho": "/tmp/caminho-b",
            "desafio_id": d_x3_imp
        })),
    )
    .await;
    assert_eq!(
        r_x3_imp.status,
        403,
        "X3: importar com caminho divergente do desafio N3 deve falhar com 403: {}",
        r_x3_imp.texto()
    );

    // --- X5 (`definir_fila` posição duplicada -> 400; `obter_consumo` data sem zero -> 400) ---
    let r_x5_fila = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": false,
            "itens": [
                { "conta_id": ct_ana_s2, "posicao": 1, "entra": true },
                { "conta_id": "ct_sem_conta_opencode", "posicao": 1, "entra": true }
            ]
        })),
    )
    .await;
    assert_eq!(
        r_x5_fila.status,
        400,
        "X5: posição duplicada na fila deve devolver 400 (nunca 500): {}",
        r_x5_fila.texto()
    );
    let r_x5_cons = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?de=2026-1-5&ate=2026-12-01",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(
        r_x5_cons.status,
        400,
        "X5: data fora do formato YYYY-MM-DD estrito deve devolver 400: {}",
        r_x5_cons.texto()
    );

    // --- H11(2): cofre_id restrito inexistente -> 422 conta.cofre_invalido (nunca 500!) ---
    let d_cof = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "time",
                "no_id": "no-adm",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_cof = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ADM,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "time",
            "apelido": "Cofre Inexistente",
            "no_id": "no-adm",
            "chave": { "valor": "sk-ant-api03-R4_COF_000111222333", "cofre_id": "cofre_nao_existe" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_cof
        })),
    )
    .await;
    assert_eq!(
        r_cof.status,
        422,
        "H11(2): cofre_id inexistente deve devolver 422 (nunca 500): {}",
        r_cof.texto()
    );
    assert_eq!(r_cof.codigo(), "conta.cofre_invalido");

    // --- S5 + H9(2)(3): terminou_ok fail-closed quando perfil.conferir retorna autenticado=false; expirar_logins_vencidos ---
    *conf_resp.lock().unwrap() = json!({ "autenticado": false, "isolamento": "ok" });
    let d_s5 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_s5 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Ana S5 FailClosed",
            "no_id": "no-ana",
            "desafio_id": d_s5
        })),
    )
    .await;
    assert_eq!(r_s5.status, 202, "{}", r_s5.texto());
    let lg_s5 = r_s5.json()["login"]["login_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ct_s5 = r_s5.json()["conta_id"].as_str().unwrap().to_owned();
    processar_eventos_lote_no(
        &amb.srv,
        "no-ana",
        &[json!({
            "nome": "perfil.login",
            "dados": { "login": lg_s5, "estado": "terminou_ok" }
        })],
    )
    .await;
    let (est_lg_s5,): (String,) =
        sqlx::query_as("SELECT estado FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(&lg_s5)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        est_lg_s5, "falhou",
        "S5: terminou_ok com autenticado=false deve falhar fechado (estado=falhou)"
    );
    let ciclo_s5: Option<String> =
        sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
            .bind(&ct_s5)
            .fetch_optional(pool)
            .await
            .unwrap();
    assert_ne!(
        ciclo_s5.as_deref(),
        Some("vigente"),
        "S5: conta falhada no terminou_ok nunca pode virar vigente"
    );

    // H9(2): expirar_logins_vencidos limpa login vencido e destrava vaga.
    sqlx::query(
        "INSERT INTO agentes_contas_logins \
         (login_id, conta_id, provedor, no_id, finalidade, forma, iniciado_por, conduzido_por, \
          estado, desafio_tipo, desafio_hash, criado_em, expira_em, atualizado_em) \
         VALUES ('lg_h9_venc_0000001', ?1, 'claude', 'no-ana', 'reautenticar', 'link_codigo_colado', \
                 'ana@exemplo.com', 'ana@exemplo.com', 'criado', 'titular_reauth', \
                 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', ?2, ?3, ?2)",
    )
    .bind(&ct_ana_s2)
    .bind(agora - 900)
    .bind(agora - 10)
    .execute(pool)
    .await
    .unwrap();
    for st_p in ["preparando", "aguardando_pessoa"] {
        sqlx::query(
            "UPDATE agentes_contas_logins SET estado = ?1 WHERE login_id = 'lg_h9_venc_0000001'",
        )
        .bind(st_p)
        .execute(pool)
        .await
        .unwrap();
    }
    // H9(3): pedido_login_codigo recusa login vencido!
    let r_h9_cod = pedido_login_codigo(
        &amb.srv,
        "no-ana",
        &json!({ "login": "lg_h9_venc_0000001" }),
    );
    assert_eq!(
        r_h9_cod["ok"], false,
        "H9(3): pedido_login_codigo deve recusar login vencido"
    );
    let exp_qtd = servico::agentes_contas::expirar_logins_vencidos(&amb.srv).await;
    assert!(
        exp_qtd >= 1,
        "H9(2): expirar_logins_vencidos deve expirar o login vencido"
    );
    let est_h9: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_contas_logins WHERE login_id = 'lg_h9_venc_0000001'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_h9, "expirado");

    // --- H13(1a): definir_regras não toca em perfil `removendo` pré-existente de outra conta ---
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'removendo', motivo_local = 'remocao_conta' \
          WHERE conta_id = ?1 AND no_id = 'no-adm'",
    )
    .bind(&ct_api_t)
    .execute(pool)
    .await
    .unwrap();
    log_adm.lock().unwrap().clear();
    let d_h13_rg = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.regras",
            &json!({ "regras": [{ "pessoa": "bia@exemplo.com", "provedor": "claude", "regra": "so_propria" }] }),
        )
        .await;
    let r_h13_rg = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/regras",
        TOK_ADM,
        Some(&json!({
            "regras": [{ "pessoa": "bia@exemplo.com", "provedor": "claude", "regra": "so_propria" }],
            "desafio_id": d_h13_rg
        })),
    )
    .await;
    assert_eq!(r_h13_rg.status, 200, "H13(1a): {}", r_h13_rg.texto());
    assert_eq!(
        r_h13_rg.json()["perfis_em_remocao"],
        0,
        "H13(1a): não pode contar nem disparar perfil.remover para perfil removendo pré-existente"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !log_adm
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.remover"),
        "H13(1a): perfil removendo de outra conta não pode receber perfil.remover via definir_regras"
    );
}

// =========================================================================
// R5 — BAIXO 1 (/conferir e /verificacao-concluida com isolamento reprovado)
//      + BAIXO 2 (cofre.key compartilhada entre EstadoAgentes e NucleoDominio)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r5_b1_b2_conferir_verificacao_reprovado_422_e_cofre_key_compartilhada() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let pool_ev = amb.srv.banco.pool_eventos();
    let agora = util::agora_unix();

    // --- BAIXO 2: EstadoAgentes::novo e NucleoDominio compartilham exatamente o mesmo cofre.key ---
    let cfg_n2 = servico::nucleo::ConfigNucleoDominio::da_config(&amb.srv.cfg);
    let cam_ag =
        servico::agentes_contas::EstadoAgentes::caminho_cofre_key(&amb.srv.cfg.pasta_dados);
    let cam_n2 = cfg_n2.pasta_dados.join("cofre.key");
    assert_eq!(
        cam_ag, cam_n2,
        "R5 B2: caminho de cofre.key deve coincidir entre EstadoAgentes e NucleoDominio"
    );
    assert!(
        cam_n2.exists(),
        "R5 B2: <pasta_dados>/nucleo-n2/cofre.key deve ter sido criado por EstadoAgentes::novo"
    );
    assert!(
        !amb.srv.cfg.pasta_dados.join("cofre.key").exists(),
        "R5 B2: não deve existir cofre.key órfão na raiz de pasta_dados"
    );
    let dom = servico::nucleo::NucleoDominio::abrir_com_bancos(
        cfg_n2,
        amb.srv.banco.conjunto().clone(),
        &amb.srv.cfg.area,
        &[],
    )
    .await
    .expect("abrir NucleoDominio no mesmo pasta_dados");
    let cif_ag = amb
        .srv
        .agentes
        .cofre
        .cifrar("segredo-compartilhado-r5-b2")
        .expect("cifrar via EstadoAgentes.cofre");
    let dec_n2 = dom
        .cofre
        .abrir(&cif_ag)
        .expect("abrir via NucleoDominio.cofre");
    assert_eq!(
        dec_n2.as_str(),
        "segredo-compartilhado-r5-b2",
        "R5 B2: EstadoAgentes e NucleoDominio devem compartilhar exatamente os mesmos bytes de cofre.key"
    );
    let cif_n2 = dom
        .cofre
        .cifrar("segredo-reverso-r5-b2")
        .expect("cifrar via NucleoDominio.cofre");
    let dec_ag = amb
        .srv
        .agentes
        .cofre
        .abrir(&cif_n2)
        .expect("abrir via EstadoAgentes.cofre");
    assert_eq!(dec_ag.as_str(), "segredo-reverso-r5-b2");

    // --- BAIXO 1: /conferir e /verificacao-concluida com isolamento == "reprovado" -> 422 + auditoria não-ok + sem cache 202 ---
    let resp_conf = Arc::new(Mutex::new(json!({
        "autenticado": true,
        "isolamento": "reprovado",
        "rotulo": "ana@exemplo.com"
    })));
    let rc_c = resp_conf.clone();
    let _log = amb
        .registrar_no(
            "no-r5-b1",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            None,
            move |nome, dados| {
                if nome == "perfil.conferir" {
                    return rc_c.lock().unwrap().clone();
                }
                handler_ok(nome, dados)
            },
        )
        .await;

    let cid_b1 = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "R5 B1",
            "no-r5-b1",
            "p-r5-b1",
        )
        .await;

    // (a) POST /conferir com isolamento=reprovado -> 422 `conta.isolamento_reprovado`, audita `isolamento_reprovado`, sem cache 202.
    let idem_conf = "idem-r5-b1-conferir-001";
    let r_conf = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_b1}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_conf),
        Some(&json!({ "no_id": "no-r5-b1" })),
    )
    .await;
    assert_eq!(
        r_conf.status,
        422,
        "R5 B1: /conferir com isolamento=reprovado deve retornar 422: {}",
        r_conf.texto()
    );
    assert_eq!(r_conf.codigo(), "conta.isolamento_reprovado");

    let est_prov_a: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-r5-b1' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_prov_a, "desligado");
    let est_perf_a: String = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r5-b1'",
    )
    .bind(&cid_b1)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_perf_a, "erro");

    let aud_conf_ok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'perfil_conferido' AND resultado = 'ok'",
    )
    .bind(&cid_b1)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_conf_ok, 0,
        "R5 B1: /conferir reprovado jamais pode auditar resultado='ok'"
    );
    let aud_conf_rep: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'perfil_conferido' \
            AND resultado = 'falhou' AND codigo_erro = 'conta.isolamento_reprovado'",
    )
    .bind(&cid_b1)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_conf_rep, 1,
        "R5 B1: /conferir deve auditar resultado='falhou' e erro_codigo='conta.isolamento_reprovado'"
    );

    // Reenvio com a MESMA Idempotency-Key após religar provedor e restaurar isolamento=ok
    // prova que a resposta 422 não gravou 202 na idempotência (executa normalmente e devolve 202 agora).
    sqlx::query(
        "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', prova_ok_em = ?1, \
            liberado_por = 'adm@exemplo.com', liberado_em = ?1, \
            desafio_n3_hash = 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', \
            desafio_n3_id = NULL WHERE no_id = 'no-r5-b1' AND provedor = 'claude'",
    )
    .bind(agora + 10)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'pronto', motivo_local = '' \
          WHERE conta_id = ?1 AND no_id = 'no-r5-b1'",
    )
    .bind(&cid_b1)
    .execute(pool)
    .await
    .unwrap();
    // Antes de religar isolamento=ok, uma repetição imediata com a MESMA Idempotency-Key ainda recebe 422 (não replay 202)!
    let r_conf_rep = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_b1}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_conf),
        Some(&json!({ "no_id": "no-r5-b1" })),
    )
    .await;
    assert_eq!(
        r_conf_rep.status,
        422,
        "R5 B1: 422 em /conferir não pode ter salvo 202 em idempotencia_http: {}",
        r_conf_rep.texto()
    );

    // (b) POST /verificacao-concluida com isolamento=reprovado -> 422 `conta.isolamento_reprovado`,
    //     audita `isolamento_reprovado` (nunca `ok`), sem cache 202.
    sqlx::query(
        "UPDATE agentes_provedores_nos SET estado = 'ligado', motivo = '', prova_ok_em = ?1, \
            liberado_por = 'adm@exemplo.com', liberado_em = ?1, \
            desafio_n3_hash = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', \
            desafio_n3_id = NULL WHERE no_id = 'no-r5-b1' AND provedor = 'claude'",
    )
    .bind(agora + 20)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente', motivo_local = '' \
          WHERE conta_id = ?1 AND no_id = 'no-r5-b1'",
    )
    .bind(&cid_b1)
    .execute(pool)
    .await
    .unwrap();
    let idem_ver = "idem-r5-b1-verif-001";
    let r_ver = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_b1}/verificacao-concluida"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_ver),
        Some(&json!({ "no_id": "no-r5-b1" })),
    )
    .await;
    assert_eq!(
        r_ver.status,
        422,
        "R5 B1: /verificacao-concluida com isolamento=reprovado deve retornar 422: {}",
        r_ver.texto()
    );
    assert_eq!(r_ver.codigo(), "conta.isolamento_reprovado");

    let aud_ver_ok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'verificacao_declarada' AND resultado = 'ok'",
    )
    .bind(&cid_b1)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_ver_ok, 0,
        "R5 B1: /verificacao-concluida reprovado jamais pode auditar resultado='ok'"
    );
    let aud_ver_rep: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'verificacao_declarada' \
            AND resultado = 'falhou' AND codigo_erro = 'conta.isolamento_reprovado'",
    )
    .bind(&cid_b1)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_ver_rep, 1,
        "R5 B1: /verificacao-concluida deve auditar resultado='falhou' e erro_codigo='conta.isolamento_reprovado'"
    );
    // Confirma que `idempotencia_http` não gravou `202` para `idem_ver`:
    // se reenviarmos com `idem_ver`, volta `409 login.estado_invalido` (pois o perfil virou `erro`), jamais replay `202`!
    let r_ver_rep = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_b1}/verificacao-concluida"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_ver),
        Some(&json!({ "no_id": "no-r5-b1" })),
    )
    .await;
    assert_ne!(
        r_ver_rep.status,
        202,
        "R5 B1: /verificacao-concluida reprovado não pode ter cacheado 202 em idempotencia_http: {}",
        r_ver_rep.texto()
    );
    assert_eq!(r_ver_rep.status, 409, "{}", r_ver_rep.texto());
}

// =========================================================================
// R6 — C10-07.9 (`identidade_divergente`): bloqueio persistente em conta.estado
//      e /conferir, desligamento do provedor no nó, recusa 409 em comando_sessao,
//      422 em /conferir + /verificacao-concluida, e recuperação completa
//      (provar -> liberar Nível 3 -> reautenticar com identidade certa)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r6_c10_07_9_identidade_divergente_bloqueio_422_sessao_e_recuperacao() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let pool_ev = amb.srv.banco.pool_eventos();
    let agora = util::agora_unix();

    let imp_certa = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let imp_errada = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let resp_conf = Arc::new(Mutex::new(json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "intruso@externo.invalid",
        "impressao": imp_errada
    })));
    let rc_c = resp_conf.clone();
    let cmds = amb
        .registrar_no(
            "no-r6",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            None,
            move |nome, dados| {
                if nome == "perfil.conferir" {
                    return rc_c.lock().unwrap().clone();
                }
                handler_ok(nome, dados)
            },
        )
        .await;

    // 1. Cria conta pessoal de Ana com identidade registrada (`ana@exemplo.com` + `imp_certa`).
    let cid = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude R6",
            "no-r6",
            "p-r6-ana",
        )
        .await;
    let imp_srv_certa = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana@exemplo.com",
    );
    sqlx::query("UPDATE agentes_contas SET impressao_identidade = ?1 WHERE conta_id = ?2")
        .bind(&imp_srv_certa)
        .bind(&cid)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET impressao_local = ?1 WHERE conta_id = ?2 AND no_id = 'no-r6'",
    )
    .bind(imp_certa)
    .bind(&cid)
    .execute(pool)
    .await
    .unwrap();

    // Cria uma sessão aberta vinculada a esta conta para testar `comando_sessao` (`sessao.enviar` -> 409).
    let pasta_r6 = amb.srv.cfg.area[0].caminho.to_string_lossy().into_owned();
    let sid_r6 = "s-r6-id-div";
    amb.srv
        .banco
        .gravar(
            servico::banco::SESSOES,
            sid_r6,
            &json!({
                "sessao": sid_r6,
                "no": "no-r6",
                "dono_sessao": "ana@exemplo.com",
                "pasta": pasta_r6,
                "estado": "ociosa",
                "agente": "claude",
                "perfil": "p-r6-ana",
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        sid_r6,
        "ana@exemplo.com",
        "no-r6",
        "claude",
        &cid,
        "padrao",
    )
    .await
    .unwrap();

    // 2. BAIXO + MÉDIO: POST /conferir detecta identidade divergente -> 422 `conta.identidade_divergente`,
    //    ZERO auditoria `'ok'`, auditoria `'negado'`, SEM cache `202`, e provedor DESLIGADO com `identidade_divergente`.
    let idem_conf_r6 = "idem-r6-conferir-div-001";
    let r_conf_div = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_conf_r6),
        Some(&json!({ "no_id": "no-r6" })),
    )
    .await;
    assert_eq!(
        r_conf_div.status,
        422,
        "R6 BAIXO: /conferir com identidade divergente deve retornar 422: {}",
        r_conf_div.texto()
    );
    assert_eq!(r_conf_div.codigo(), "conta.identidade_divergente");

    let (prov_est, prov_mot): (String, String) = sqlx::query_as(
        "SELECT estado, motivo FROM agentes_provedores_nos WHERE no_id = 'no-r6' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        prov_est, "desligado",
        "R6 MÉDIO: identidade divergente deve desligar provedor no nó"
    );
    assert_eq!(prov_mot, "identidade_divergente");

    let aud_conf_ok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'perfil_conferido' AND resultado = 'ok'",
    )
    .bind(&cid)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_conf_ok, 0,
        "R6 BAIXO: /conferir divergente jamais pode auditar resultado='ok'"
    );
    let aud_conf_neg: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'perfil_conferido' \
            AND resultado = 'negado' AND codigo_erro = 'conta.identidade_divergente'",
    )
    .bind(&cid)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_conf_neg, 1);

    // Reenvio com a MESMA Idempotency-Key NÃO pode fazer replay de `202` (provedor já está desligado -> 409).
    let r_conf_idem = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_conf_r6),
        Some(&json!({ "no_id": "no-r6" })),
    )
    .await;
    assert_ne!(
        r_conf_idem.status,
        202,
        "R6 BAIXO: 422 em /conferir não pode ter salvo 202 em idempotencia_http: {}",
        r_conf_idem.texto()
    );

    // 3. ALTO: `conta.estado { autenticado: true }` SEM `impressao` NÃO destrava `erro/identidade_divergente`!
    processar_eventos_lote_no(
        &amb.srv,
        "no-r6",
        &[json!({
            "nome": "conta.estado",
            "sessao": sid_r6,
            "dados": {
                "perfil": "p-r6-ana",
                "autenticado": true
            }
        })],
    )
    .await;
    let (est_p, mot_p): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r6'",
    )
    .bind(&cid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_p, "erro",
        "R6 ALTO: conta.estado sem impressao jamais pode tirar perfil de erro/identidade_divergente"
    );
    assert_eq!(mot_p, "identidade_divergente");
    let est_conta: String =
        sqlx::query_scalar("SELECT estado_conta FROM agentes_contas WHERE conta_id = ?1")
            .bind(&cid)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_ne!(
        est_conta, "ativa",
        "R6 ALTO: conta não pode voltar a ativa após conta.estado sem impressao"
    );

    // 4. ALTO: `comando_sessao` (`sessao.enviar`) em sessão já aberta naquele perfil/provedor bloqueado -> 409!
    cmds.lock().unwrap().clear();
    let r_env = req(
        amb.porta,
        "POST",
        &format!("/api/v1/sessoes/{sid_r6}/mensagens"),
        TOK_ANA,
        Some(&json!({ "texto": "tentando acordar sessao bloqueada" })),
    )
    .await;
    assert_eq!(
        r_env.status,
        409,
        "R6 ALTO: sessao.enviar em perfil/provedor bloqueado deve retornar 409: {}",
        r_env.texto()
    );
    assert_eq!(r_env.codigo(), "conta.identidade_divergente");
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "R6 ALTO: sessao.enviar bloqueada jamais pode chegar ao nó"
    );
    // Nova conversa naquele provedor/conta também é recusada!
    let r_nova = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        TOK_ANA,
        Some(&json!({
            "no": "no-r6",
            "agente": "claude",
            "conta_id": cid,
            "pasta": pasta_r6,
            "modo": { "classe": "automatico" }
        })),
    )
    .await;
    assert!(
        r_nova.status == 409 || r_nova.status == 422,
        "R6 ALTO: nova conversa deve ser recusada com conta/provedor bloqueado: {} {}",
        r_nova.status,
        r_nova.texto()
    );

    // 5. Recuperação C10-07.9 (parte 1): enquanto provedor está desligado por `identidade_divergente`,
    //    `reautenticar` é recusado com 422 `conta.provedor_desligado`!
    let d_reauth_bloq = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.reautenticar",
            &json!({ "conta_id": cid, "no_id": "no-r6" }),
        )
        .await;
    let r_reauth_bloq = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/reautenticar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_reauth_bloq })),
    )
    .await;
    assert_eq!(
        r_reauth_bloq.status,
        422,
        "R6 C10-07.9: reautenticar com provedor desligado deve falhar: {}",
        r_reauth_bloq.texto()
    );
    assert_eq!(r_reauth_bloq.codigo(), "conta.provedor_desligado");

    // 6. Recuperação C10-07.9 (parte 2): `provar` (isolamento ok) + `liberar` (admin Nível 3) religa o provedor!
    *resp_conf.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok"
    });
    let d_prov = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-r6" }),
        )
        .await;
    let r_prov = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ANA,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_prov })),
    )
    .await;
    assert_eq!(r_prov.status, 202, "R6 provar: {}", r_prov.texto());

    let d_lib = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-r6" }),
        )
        .await;
    let r_lib = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_lib })),
    )
    .await;
    assert_eq!(r_lib.status, 200, "R6 liberar: {}", r_lib.texto());
    assert_eq!(r_lib.json()["estado"], "ligado");

    // 7. ALTO (parte 2): MESMO após o provedor ser religado, `/conferir` SEM `rotulo`/`impressao`
    //    NÃO pode tirar o perfil de `erro/identidade_divergente` — continua 422 `conta.identidade_divergente`!
    let idem_conf_sem = "idem-r6-conferir-sem-rotulo-002";
    let r_conf_sem = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_conf_sem),
        Some(&json!({ "no_id": "no-r6" })),
    )
    .await;
    assert_eq!(
        r_conf_sem.status,
        422,
        "R6 ALTO: /conferir sem rotulo/impressao não pode limpar erro/identidade_divergente: {}",
        r_conf_sem.texto()
    );
    assert_eq!(r_conf_sem.codigo(), "conta.identidade_divergente");
    let (est_p2, mot_p2): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r6'",
    )
    .bind(&cid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_p2, "erro");
    assert_eq!(mot_p2, "identidade_divergente");

    // 8. BAIXO (parte 2): `/verificacao-concluida` com identidade divergente também devolve 422
    //    `conta.identidade_divergente`, desliga o provedor, não grava `'ok'` nem cache `202`!
    let cid_v = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude Verif R6",
            "no-r6",
            "p-r6-verif",
        )
        .await;
    let imp_srv_v = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana2@exemplo.com",
    );
    let imp_local_v = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    sqlx::query("UPDATE agentes_contas SET impressao_identidade = ?1 WHERE conta_id = ?2")
        .bind(&imp_srv_v)
        .bind(&cid_v)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente', impressao_local = ?1 \
          WHERE conta_id = ?2 AND no_id = 'no-r6'",
    )
    .bind(imp_local_v)
    .bind(&cid_v)
    .execute(pool)
    .await
    .unwrap();
    *resp_conf.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "outro@externo.invalid",
        "impressao": imp_errada
    });
    let idem_ver_r6 = "idem-r6-verif-div-001";
    let r_ver_div = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_v}/verificacao-concluida"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_ver_r6),
        Some(&json!({ "no_id": "no-r6" })),
    )
    .await;
    assert_eq!(
        r_ver_div.status,
        422,
        "R6 BAIXO: /verificacao-concluida divergente deve retornar 422: {}",
        r_ver_div.texto()
    );
    assert_eq!(r_ver_div.codigo(), "conta.identidade_divergente");
    let aud_ver_ok: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'verificacao_declarada' AND resultado = 'ok'",
    )
    .bind(&cid_v)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_ver_ok, 0);
    let aud_ver_neg: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'verificacao_declarada' \
            AND resultado = 'negado' AND codigo_erro = 'conta.identidade_divergente'",
    )
    .bind(&cid_v)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_ver_neg, 1);
    let (prov_est_v, prov_mot_v): (String, String) = sqlx::query_as(
        "SELECT estado, motivo FROM agentes_provedores_nos WHERE no_id = 'no-r6' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(prov_est_v, "desligado");
    assert_eq!(prov_mot_v, "identidade_divergente");
    let r_ver_idem = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_v}/verificacao-concluida"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_ver_r6),
        Some(&json!({ "no_id": "no-r6" })),
    )
    .await;
    assert_ne!(
        r_ver_idem.status,
        202,
        "R6 BAIXO: /verificacao-concluida 422 não pode ter cacheado 202: {}",
        r_ver_idem.texto()
    );

    // 9. Recuperação C10-07.9 (parte 3): religa provedor (`provar` + `liberar` Nível 3) e executa
    //    `reautenticar` em `cid` com a identidade CERTA (`ana@exemplo.com` + `imp_certa`) ->
    //    perfil volta a `'pronto'` e conta volta a `'ativa'`!
    *resp_conf.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "ana@exemplo.com",
        "impressao": imp_certa
    });
    let d_prov2 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-r6" }),
        )
        .await;
    let r_prov2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ANA,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_prov2 })),
    )
    .await;
    assert_eq!(r_prov2.status, 202, "R6 provar2: {}", r_prov2.texto());
    let d_lib2 = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-r6" }),
        )
        .await;
    let r_lib2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_lib2 })),
    )
    .await;
    assert_eq!(r_lib2.status, 200, "R6 liberar2: {}", r_lib2.texto());

    let d_reauth_ok = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.reautenticar",
            &json!({ "conta_id": cid, "no_id": "no-r6" }),
        )
        .await;
    let r_reauth_ok = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/reautenticar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-r6", "desafio_id": d_reauth_ok })),
    )
    .await;
    assert_eq!(
        r_reauth_ok.status,
        202,
        "R6 C10-07.9: reautenticar após religar provedor deve iniciar (202): {}",
        r_reauth_ok.texto()
    );
    let login_id_r6 = r_reauth_ok.json()["login"]["login_id"]
        .as_str()
        .expect("login.login_id")
        .to_owned();
    // Nó finaliza login com sucesso e `perfil.conferir` confirma a identidade certa (`ana@exemplo.com` + `imp_certa`).
    processar_eventos_lote_no(
        &amb.srv,
        "no-r6",
        &[json!({
            "nome": "perfil.login",
            "dados": {
                "login": login_id_r6,
                "perfil": "p-r6-ana",
                "estado": "terminou_ok",
                "forma": "link_codigo_colado"
            }
        })],
    )
    .await;
    let (est_rec, mot_rec): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-r6'",
    )
    .bind(&cid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_rec, "pronto",
        "R6 C10-07.9: reautenticar com identidade certa deve restaurar perfil para pronto"
    );
    assert_eq!(mot_rec, "");
    let est_conta_rec: String =
        sqlx::query_scalar("SELECT estado_conta FROM agentes_contas WHERE conta_id = ?1")
            .bind(&cid)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_conta_rec, "ativa");
    let _ = agora;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opencode_v2_variante_gemini_e_login_google_ai_ultra() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-oc-v2", "ana@exemplo.com", &[], None, handler_ok)
        .await;

    // 1. Variante desconhecida em opencode chave_api -> 400 pedido.campo_invalido.
    let r_var_bad = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "opencode",
            "tipo": "chave_api",
            "variante": "desconhecida",
            "escopo_conta": "pessoal",
            "apelido": "OC Ruim",
            "no_id": "no-oc-v2",
            "chave": { "valor": "AI\x7aaSyTestGeminiCreditosUltra12345" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_var_bad.status, 400, "{}", r_var_bad.texto());
    assert_eq!(r_var_bad.codigo(), "pedido.campo_invalido");

    // 2. Variante gemini com chave sem prefixo AIza -> 422 conta.chave_formato_invalido.
    let r_fmt_bad = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "opencode",
            "tipo": "chave_api",
            "variante": "gemini",
            "escopo_conta": "pessoal",
            "apelido": "OC Gemini Ruim",
            "no_id": "no-oc-v2",
            "chave": { "valor": "sk-nao-e-chave-gemini-123456" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_fmt_bad.status, 422, "{}", r_fmt_bad.texto());
    assert_eq!(r_fmt_bad.codigo(), "conta.chave_formato_invalido");

    // 3. Variante gemini com chave AIza válida -> 201, variante propagada no credencial_agente.obter e guarda C10-10 ativa.
    let seg_gemini = "AI\x7aaSyTestGeminiCreditosUltra12345";
    let d_gem = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "opencode",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-oc-v2",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r_gem = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "opencode",
            "tipo": "chave_api",
            "variante": "gemini",
            "escopo_conta": "pessoal",
            "apelido": "Gemini Créditos Ultra",
            "no_id": "no-oc-v2",
            "chave": { "valor": seg_gemini },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_gem
        })),
    )
    .await;
    assert_eq!(r_gem.status, 201, "{}", r_gem.texto());
    assert!(!r_gem.texto().contains(seg_gemini));
    let ct_gem = r_gem.json()["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let etag_gem = r_gem.json()["conta"]["etag"].as_str().unwrap().to_owned();
    assert_eq!(r_gem.json()["conta"]["variante"], "gemini");

    // C10-10: chave paga continua proibida de virar padrão.
    let r_pad = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_gem}"),
        TOK_ANA,
        Some(&json!({ "padrao": true, "etag_base": etag_gem })),
    )
    .await;
    assert_eq!(r_pad.status, 422);
    assert_eq!(r_pad.codigo(), "conta.api_nunca_padrao");

    // pedido_credencial_agente devolve `segredo` + `variante: "gemini"` para o motor injetar GEMINI_API_KEY.
    let pool = amb.srv.banco.pool_nucleo();
    let perfil_gem: String = sqlx::query_scalar(
        "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-oc-v2'",
    )
    .bind(&ct_gem)
    .fetch_one(pool)
    .await
    .unwrap();
    let _guarda_ab = GuardaAberturaChaveEmVoo::entrar(
        amb.srv.agentes.clone(),
        "no-oc-v2",
        &perfil_gem,
        &ct_gem,
        "ana@exemplo.com",
    );
    let ret_cred = pedido_credencial_agente(
        &amb.srv,
        "no-oc-v2",
        &json!({ "id": "req-oc-gem-1", "dados": { "perfil": perfil_gem, "finalidade": "sessao" } }),
    );
    assert_eq!(ret_cred["ok"], true, "ret_cred: {ret_cred}");
    assert_eq!(ret_cred["resultado"]["segredo"], seg_gemini);
    assert_eq!(ret_cred["resultado"]["variante"], "gemini");

    // 4. OpenCode V2 login_assinatura (piloto Google AI Ultra) -> 202 com forma link_codigo_colado.
    let d_ultra = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "opencode",
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "no_id": "no-oc-v2",
                "risco_aviso_versao": ""
            }),
        )
        .await;
    let r_ultra = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "opencode",
            "tipo": "login_assinatura",
            "escopo_conta": "pessoal",
            "apelido": "Google AI Ultra Piloto",
            "no_id": "no-oc-v2",
            "desafio_id": d_ultra
        })),
    )
    .await;
    assert_eq!(r_ultra.status, 202, "{}", r_ultra.texto());
    assert_eq!(r_ultra.json()["login"]["estado"], "preparando");
    let login_id_ultra = r_ultra.json()["login"]["login_id"]
        .as_str()
        .expect("login.login_id")
        .to_owned();
    let r_ver_ultra = req(
        amb.porta,
        "GET",
        &format!("/api/v1/config/agentes/contas/logins/{login_id_ultra}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_ver_ultra.status, 200, "{}", r_ver_ultra.texto());
    assert_eq!(r_ver_ultra.json()["login"]["forma"], "link_codigo_colado");
    assert_eq!(r_ver_ultra.json()["login"]["provedor"], "opencode");

    // 5. GET /contas lista opencode com os 3 tipos aceitos e forma_login = link_codigo_colado.
    let r_list = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_list.status, 200);
    let ag_oc = r_list.json()["agentes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["provedor"] == "opencode")
        .cloned()
        .expect("agente opencode listado");
    assert_eq!(ag_oc["forma_login"], "link_codigo_colado");
    let tipos: Vec<&str> = ag_oc["tipos_aceitos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(tipos.contains(&"chave_api"));
    assert!(tipos.contains(&"login_assinatura"));
    assert!(tipos.contains(&"sem_conta"));
}

/// DeepSeek Harness (agente `deepseek`, só chave de API): a variante escolhe a variável da chave
/// (`deepseek` → DEEPSEEK_API_KEY, `lyber` → LYBER_API_KEY), variante fora da lista é recusada, o
/// provedor novo passa pelo `CHECK` das tabelas de contas (migração 116) e o motor recebe o segredo
/// com a variante certa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deepseek_chave_api_variantes_deepseek_e_lyber() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ds", "ana@exemplo.com", &[], None, handler_ok)
        .await;

    // 1. Variante desconhecida -> 400 pedido.campo_invalido.
    let r_var_bad = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "deepseek",
            "tipo": "chave_api",
            "variante": "desconhecida",
            "escopo_conta": "pessoal",
            "apelido": "DS Ruim",
            "no_id": "no-ds",
            "chave": { "valor": "ds-chave-teste-1234567890" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_var_bad.status, 400, "{}", r_var_bad.texto());
    assert_eq!(r_var_bad.codigo(), "pedido.campo_invalido");

    // 2. Chave curta demais -> 422 conta.chave_formato_invalido.
    let r_curta = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "deepseek",
            "tipo": "chave_api",
            "variante": "lyber",
            "escopo_conta": "pessoal",
            "apelido": "DS Curta",
            "no_id": "no-ds",
            "chave": { "valor": "curta" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_curta.status, 422, "{}", r_curta.texto());
    assert_eq!(r_curta.codigo(), "conta.chave_formato_invalido");

    // 3. As duas variantes válidas criam conta (201), com a variante propagada, e a chave não
    // aparece na resposta.
    let mut contas = Vec::new();
    for (variante, segredo) in [
        ("deepseek", "ds-chave-da-deepseek-1234567890"),
        ("lyber", "ly-chave-do-lyber-1234567890"),
    ] {
        let desafio = amb
            .emitir_desafio(
                "ana@exemplo.com",
                "titular_reauth",
                "agente_conta.criar",
                &json!({
                    "provedor": "deepseek",
                    "tipo": "chave_api",
                    "escopo_conta": "pessoal",
                    "no_id": "no-ds",
                    "cobranca_aviso_versao": "cob-1"
                }),
            )
            .await;
        let r = req(
            amb.porta,
            "POST",
            "/api/v1/config/agentes/contas",
            TOK_ANA,
            Some(&json!({
                "provedor": "deepseek",
                "tipo": "chave_api",
                "variante": variante,
                "escopo_conta": "pessoal",
                "apelido": format!("DS {variante}"),
                "no_id": "no-ds",
                "chave": { "valor": segredo },
                "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
                "desafio_id": desafio
            })),
        )
        .await;
        assert_eq!(r.status, 201, "{variante}: {}", r.texto());
        assert!(
            !r.texto().contains(segredo),
            "{variante}: chave na resposta"
        );
        assert_eq!(r.json()["conta"]["variante"], variante);
        assert_eq!(r.json()["conta"]["provedor"], "deepseek");
        contas.push((
            variante,
            segredo,
            r.json()["conta"]["conta_id"]
                .as_str()
                .expect("conta_id")
                .to_owned(),
            r.json()["conta"]["etag"].as_str().expect("etag").to_owned(),
        ));
    }

    // 4. O banco aceitou o provedor novo nas duas tabelas que a criação grava (`CHECK` da 116).
    let pool = amb.srv.banco.pool_nucleo();
    for (variante, _, conta_id, _) in &contas {
        let (prov, var, tipo): (String, String, String) = sqlx::query_as(
            "SELECT provedor, variante, tipo FROM agentes_contas WHERE conta_id = ?1",
        )
        .bind(conta_id)
        .fetch_one(pool)
        .await
        .expect("conta gravada");
        assert_eq!(
            (prov.as_str(), var.as_str(), tipo.as_str()),
            ("deepseek", *variante, "chave_api")
        );
    }

    // 5. C10-10: chave paga continua proibida de virar padrão.
    let (_, _, ct_ly, etag_ly) = &contas[1];
    let r_pad = req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/config/agentes/contas/{ct_ly}"),
        TOK_ANA,
        Some(&json!({ "padrao": true, "etag_base": etag_ly })),
    )
    .await;
    assert_eq!(r_pad.status, 422, "{}", r_pad.texto());
    assert_eq!(r_pad.codigo(), "conta.api_nunca_padrao");

    // 6. O motor recebe o segredo com a variante da conta (injeta LYBER_API_KEY / DEEPSEEK_API_KEY).
    for (variante, segredo, conta_id, _) in &contas {
        let perfil: String = sqlx::query_scalar(
            "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-ds'",
        )
        .bind(conta_id)
        .fetch_one(pool)
        .await
        .expect("perfil da conta");
        let _guarda = GuardaAberturaChaveEmVoo::entrar(
            amb.srv.agentes.clone(),
            "no-ds",
            &perfil,
            conta_id,
            "ana@exemplo.com",
        );
        let ret = pedido_credencial_agente(
            &amb.srv,
            "no-ds",
            &json!({ "id": format!("req-ds-{variante}"), "dados": { "perfil": perfil, "finalidade": "sessao" } }),
        );
        assert_eq!(ret["ok"], true, "{variante}: {ret}");
        assert_eq!(ret["resultado"]["segredo"], *segredo, "{variante}");
        assert_eq!(ret["resultado"]["variante"], *variante, "{variante}");
    }

    // 7. A lista de contas mostra o agente só com chave de API (sem login de assinatura).
    let r_list = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_list.status, 200);
    let ag = r_list.json()["agentes"]
        .as_array()
        .expect("agentes")
        .iter()
        .find(|a| a["provedor"] == "deepseek")
        .cloned()
        .expect("agente deepseek listado");
    let tipos: Vec<&str> = ag["tipos_aceitos"]
        .as_array()
        .expect("tipos_aceitos")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(tipos.contains(&"chave_api"), "{ag}");
    assert!(!tipos.contains(&"login_assinatura"), "{ag}");
}

// ------------------------------------------------------------ compartilhar conta

/// Grava uma concessão viva direto no banco (como ficará quando o servidor fizer de intermediário,
/// F8): a rota de criação ainda recusa todo tipo com `conta.compartilhamento_indisponivel`.
async fn inserir_concessao(amb: &Ambiente, id: &str, conta: &str, dono: &str, para: &str) {
    sqlx::query(
        "INSERT INTO agentes_contas_concessoes \
         (concessao_id, conta_id, pessoa, concedida_por, desafio_hash, criada_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(id)
    .bind(conta)
    .bind(para)
    .bind(dono)
    .bind(util::sha256_hex(id.as_bytes()))
    .bind(util::agora_unix())
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn alcanca(amb: &Ambiente, pessoa: &str, conta: &str) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(pessoa)
    .bind(conta)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
        > 0
}

/// F5: rotas de compartilhamento, falha fechada sem intermediário, o perfil da conta de Ana nunca
/// no nó de Bia, a escolha automática de Bia sem a conta de Ana e a revogação por quem pode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f5_concessoes_rotas_isolamento_e_revogacao() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    let log_bia = amb
        .registrar_no("no-bia", "bia@exemplo.com", &[], None, handler_ok)
        .await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    amb.aprovar_isolamento_no("no-bia", "claude").await;
    let ct = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude Ana",
            "no-ana",
            "perfil-ana-1",
        )
        .await;
    let rota = format!("/api/v1/config/agentes/contas/{ct}/concessoes");
    let pool = amb.srv.banco.pool_nucleo();

    // Quem não é dono não vê nem concede, sem oráculo.
    let r = req(amb.porta, "GET", &rota, TOK_BIA, None).await;
    assert_eq!(r.status, 404, "{}", r.texto());
    let r = req(
        amb.porta,
        "POST",
        &rota,
        TOK_BIA,
        Some(&json!({ "pessoa": "ana@exemplo.com" })),
    )
    .await;
    assert_eq!(r.status, 404, "{}", r.texto());
    // Nem o administrador concede conta pessoal alheia.
    let r = req(
        amb.porta,
        "POST",
        &rota,
        TOK_ADM,
        Some(&json!({ "pessoa": "bia@exemplo.com", "aviso_termos_versao": "termos-1" })),
    )
    .await;
    assert_eq!(r.status, 404, "{}", r.texto());

    // Validações do dono, na ordem: a si mesmo, pessoa só-apps, aviso de termos, falha fechada.
    for (corpo, codigo) in [
        (
            json!({ "pessoa": "ana@exemplo.com" }),
            "concessao.a_si_mesmo",
        ),
        (
            json!({ "pessoa": "app@exemplo.com", "aviso_termos_versao": "termos-1" }),
            "concessao.pessoa_invalida",
        ),
        (
            json!({ "pessoa": "bia@exemplo.com" }),
            "conta.termos_nao_aceitos",
        ),
        (
            json!({ "pessoa": "bia@exemplo.com", "aviso_termos_versao": "termos-1", "expira_em": 1 }),
            "pedido.campo_invalido",
        ),
        (
            json!({ "pessoa": "bia@exemplo.com", "aviso_termos_versao": "termos-1" }),
            "conta.compartilhamento_indisponivel",
        ),
    ] {
        let r = req(amb.porta, "POST", &rota, TOK_ANA, Some(&corpo)).await;
        assert_eq!(r.codigo(), codigo, "{corpo}: {}", r.texto());
    }
    let r = req(
        amb.porta,
        "POST",
        &rota,
        TOK_ANA,
        Some(&json!({ "pessoa": "bia@exemplo.com", "aviso_termos_versao": "termos-1" })),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "assinatura_sem_isolamento"
    );
    let vivas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_concessoes")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(vivas, 0);
    let r = req(amb.porta, "GET", &rota, TOK_ANA, None).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["compartilhavel"], false);
    assert_eq!(r.json()["aviso_termos_versao"], "termos-1");

    // Concessão viva: Bia vê em "recebidas", sem identificação da conta, e não na lista de contas.
    inserir_concessao(
        &amb,
        "cc_f5_00000001",
        &ct,
        "ana@exemplo.com",
        "bia@exemplo.com",
    )
    .await;
    assert!(alcanca(&amb, "bia@exemplo.com", &ct).await);
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/concessoes",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let rec = r.json()["recebidas"].clone();
    assert_eq!(rec.as_array().map(Vec::len), Some(1), "{rec}");
    assert_eq!(rec[0]["conta_id"], ct.as_str());
    assert_eq!(rec[0]["dono_nome"], "Ana");
    assert_eq!(rec[0]["utilizavel"], false);
    assert!(!r.texto().contains("identificacao"), "{}", r.texto());
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert!(!r.texto().contains(&ct), "{}", r.texto());
    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/concessoes",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.json()["dadas"].as_array().map(Vec::len), Some(1));

    // A escolha automática de Bia não usa a conta de Ana, nem como padrão.
    sqlx::query(
        "INSERT INTO agentes_contas_padrao (pessoa, provedor, conta_id, definida_em) \
         VALUES ('bia@exemplo.com', 'claude', ?1, 1)",
    )
    .bind(&ct)
    .execute(pool)
    .await
    .unwrap();
    let res = resolver_conta_automatica(pool, "bia@exemplo.com", "no-bia", "claude", None).await;
    assert!(
        !matches!(&res, Ok(c) if c.conta_id == ct),
        "a conta de Ana não pode ser escolhida sozinha para Bia"
    );

    // O perfil da conta de Ana nunca vai para o nó de Bia: recusa antes de falar com o nó...
    let antes = log_bia.lock().unwrap().len();
    let e = servico::agentes_contas::assegurar_perfil_chave_api_no_no(
        &amb.srv,
        "no-bia",
        "claude",
        &ct,
        "bia@exemplo.com",
    )
    .await
    .expect_err("perfil de conta alheia recusado");
    assert_eq!(e.codigo, "conta.compartilhamento_indisponivel");
    assert_eq!(
        log_bia.lock().unwrap().len(),
        antes,
        "nada foi mandado ao nó de Bia"
    );
    // ...e o banco também recusa (`trg_ag_perfis_isolamento`, quem recebe não é mantenedor).
    let r = sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES (?1, 'no-bia', 'perfil-ana-em-bia', 'login_conduzido', 'pronto', 'bia@exemplo.com', 1, 1)",
    )
    .bind(&ct)
    .execute(pool)
    .await;
    assert!(format!("{r:?}").contains("perfil.isolamento_no"), "{r:?}");

    // Revogação: Bia larga (duas vezes é idempotente); o padrão dela sai junto.
    let r = req(
        amb.porta,
        "DELETE",
        "/api/v1/config/agentes/concessoes/cc_f5_00000001",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["ja_revogada"], false);
    let r = req(
        amb.porta,
        "DELETE",
        "/api/v1/config/agentes/concessoes/cc_f5_00000001",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(r.json()["ja_revogada"], true);
    assert!(!alcanca(&amb, "bia@exemplo.com", &ct).await);
    let padrao: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_padrao WHERE pessoa = 'bia@exemplo.com'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(padrao, 0);
    // Administrador e dono também revogam; o motivo fica gravado.
    for (id, tok, motivo) in [
        ("cc_f5_00000002", TOK_ADM, "administrador"),
        ("cc_f5_00000003", TOK_ANA, "dono"),
    ] {
        inserir_concessao(&amb, id, &ct, "ana@exemplo.com", "bia@exemplo.com").await;
        let r = req(
            amb.porta,
            "DELETE",
            &format!("/api/v1/config/agentes/concessoes/{id}"),
            tok,
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let m: String = sqlx::query_scalar(
            "SELECT motivo_revogacao FROM agentes_contas_concessoes WHERE concessao_id = ?1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(m, motivo);
    }
    let r = req(
        amb.porta,
        "DELETE",
        "/api/v1/config/agentes/concessoes/cc_nao_existe_000",
        TOK_BIA,
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let revogadas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'concessao_revogada'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(revogadas, 3);
}

/// Conversa de quem recebeu, no próprio nó, como fica depois que o banco tira a conta dela
/// (`trg_ag_alcance_limpa`): `conta_id` nulo e a conta em `conta_anterior`. Com o isolamento da F5
/// é o único estado possível para a sessão de quem recebe (o perfil nunca vai para o nó dela).
async fn inserir_conversa_sem_conta(
    amb: &Ambiente,
    sessao: &str,
    pessoa: &str,
    no: &str,
    conta: &str,
) {
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, conta_anterior, etag, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'claude', NULL, 'explicita', ?4, 'et_f6_conversa', 1, 1)",
    )
    .bind(sessao)
    .bind(pessoa)
    .bind(no)
    .bind(conta)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

fn comandos_da_sessao(log: &Arc<Mutex<Vec<Value>>>, sessao: &str) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["dados"]["sessao"] == sessao)
        .filter_map(|v| v["nome"].as_str().map(str::to_owned))
        .collect()
}

/// F6: revogar derruba a sessão em curso de quem perdeu o acesso (parar + fechar no nó), na hora
/// pela rota e pela varredura quando quem revoga é o banco (prazo vencido, dono suspenso).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f6_revogar_encerra_a_sessao_em_curso() {
    use servico::agentes_concessoes::{segundos_ate_a_proxima_varredura, varrer_concessoes};

    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    let log_bia = amb
        .registrar_no("no-bia", "bia@exemplo.com", &[], None, handler_ok)
        .await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    let ct = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude Ana",
            "no-ana",
            "perfil-ana-f6",
        )
        .await;
    let pool = amb.srv.banco.pool_nucleo();
    let motivo = |id: &'static str| async move {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT motivo_revogacao, revogada_por FROM agentes_contas_concessoes WHERE concessao_id = ?1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    };

    // 1. Pela rota: a resposta já conta a sessão fechada; o nó recebeu parar e depois fechar.
    inserir_concessao(
        &amb,
        "cc_f6_00000001",
        &ct,
        "ana@exemplo.com",
        "bia@exemplo.com",
    )
    .await;
    inserir_conversa_sem_conta(&amb, "s_f6_bia_1", "bia@exemplo.com", "no-bia", &ct).await;
    let r = req(
        amb.porta,
        "DELETE",
        "/api/v1/config/agentes/concessoes/cc_f6_00000001",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["sessoes_encerradas"], 1, "{}", r.texto());
    assert_eq!(
        comandos_da_sessao(&log_bia, "s_f6_bia_1"),
        vec!["sessao.parar".to_owned(), "sessao.fechar".to_owned()]
    );
    // A varredura não repete o que a rota já tratou.
    assert_eq!(varrer_concessoes(&amb.srv).await, 0);
    assert_eq!(comandos_da_sessao(&log_bia, "s_f6_bia_1").len(), 2);
    assert_eq!(
        segundos_ate_a_proxima_varredura(pool, util::agora_unix()).await,
        300
    );

    // 2. Prazo vencido: a varredura revoga como sistema, audita e encerra.
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas_concessoes \
         (concessao_id, conta_id, pessoa, concedida_por, expira_em, desafio_hash, criada_em) \
         VALUES ('cc_f6_00000002', ?1, 'bia@exemplo.com', 'ana@exemplo.com', ?2, ?3, ?4)",
    )
    .bind(&ct)
    .bind(agora - 100)
    .bind(util::sha256_hex(b"cc_f6_00000002"))
    .bind(agora - 200)
    .execute(pool)
    .await
    .unwrap();
    inserir_conversa_sem_conta(&amb, "s_f6_bia_2", "bia@exemplo.com", "no-bia", &ct).await;
    assert!(
        !alcanca(&amb, "bia@exemplo.com", &ct).await,
        "vencida já não dá alcance"
    );
    assert!(segundos_ate_a_proxima_varredura(pool, agora).await <= 1);
    assert_eq!(varrer_concessoes(&amb.srv).await, 1);
    assert_eq!(
        motivo("cc_f6_00000002").await,
        ("prazo".to_owned(), Some("sistema".to_owned()))
    );
    assert!(
        comandos_da_sessao(&log_bia, "s_f6_bia_2")
            .iter()
            .any(|c| c == "sessao.fechar"),
        "sessão da concessão vencida fechada"
    );
    let expiradas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE acao = 'concessao_expirada' AND tipo_ator = 'sistema' AND conta_id = ?1",
    )
    .bind(&ct)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(expiradas, 1);

    // 3. Dono suspenso: o banco revoga tudo o que ele deu; a varredura derruba a sessão.
    inserir_concessao(
        &amb,
        "cc_f6_00000003",
        &ct,
        "ana@exemplo.com",
        "bia@exemplo.com",
    )
    .await;
    inserir_conversa_sem_conta(&amb, "s_f6_bia_3", "bia@exemplo.com", "no-bia", &ct).await;
    assert!(segundos_ate_a_proxima_varredura(pool, util::agora_unix()).await <= 30);
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ?1 WHERE pessoa = 'ana@exemplo.com'",
    )
    .bind(util::agora_unix())
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        motivo("cc_f6_00000003").await,
        ("pessoa_removida".to_owned(), Some("sistema".to_owned()))
    );
    assert!(segundos_ate_a_proxima_varredura(pool, util::agora_unix()).await <= 1);
    varrer_concessoes(&amb.srv).await;
    assert!(
        comandos_da_sessao(&log_bia, "s_f6_bia_3")
            .iter()
            .any(|c| c == "sessao.fechar"),
        "sessão de quem recebeu fechada quando o dono saiu"
    );
}

async fn somar_consumo(amb: &Ambiente, pessoa: &str, conta: &str, turnos: i64, custo: i64) {
    let dia = servico::agentes_contas::dia_utc_de_unix(util::agora_unix());
    sqlx::query(
        "INSERT INTO agentes_consumo_diario \
         (dia, pessoa, provedor, conta_id, turnos, custo_micros, tokens_entrada, tokens_saida, atualizado_em) \
         VALUES (?1, ?2, 'claude', ?3, ?4, ?5, 10, 20, 1)",
    )
    .bind(&dia)
    .bind(pessoa)
    .bind(conta)
    .bind(turnos)
    .bind(custo)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn contar_auditoria(amb: &Ambiente, acao: &str, conta: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = ?1 AND conta_id = ?2",
    )
    .bind(acao)
    .bind(conta)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap()
}

/// F7: teto diário por pessoa (dono na conta pessoal, administrador na do time), consumo por
/// pessoa para quem gere a conta e recusa só do turno de quem passou do teto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f7_teto_e_consumo_por_pessoa() {
    use servico::agentes_concessoes::{verificar_teto_pessoa, verificar_teto_pessoa_da_sessao};

    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    amb.registrar_no("no-adm", "adm@exemplo.com", &[], None, handler_ok)
        .await;
    amb.registrar_no("no-bia", "bia@exemplo.com", &[], None, handler_ok)
        .await;
    let pool = amb.srv.banco.pool_nucleo();
    let ct = amb
        .inserir_conta_ativa(
            "claude",
            "pessoal",
            Some("ana@exemplo.com"),
            "Claude Ana",
            "no-ana",
            "perfil-ana-f7",
        )
        .await;
    let rota = format!("/api/v1/config/agentes/contas/{ct}/tetos-pessoa");

    // Quem define, e o quê.
    let corpo = json!({ "pessoa": "bia@exemplo.com", "teto_turnos_dia": 2 });
    for (tok, status) in [(TOK_BIA, 404), (TOK_ADM, 404)] {
        let r = req(amb.porta, "PUT", &rota, tok, Some(&corpo)).await;
        assert_eq!(r.status, status, "{}", r.texto());
    }
    for (corpo, codigo) in [
        (
            json!({ "pessoa": "ana@exemplo.com", "teto_turnos_dia": 2 }),
            "teto_pessoa.a_si_mesmo",
        ),
        (
            json!({ "pessoa": "bia@exemplo.com", "teto_turnos_dia": 0 }),
            "pedido.campo_invalido",
        ),
        (
            json!({ "pessoa": "ninguem@exemplo.com", "teto_turnos_dia": 2 }),
            "pedido.campo_invalido",
        ),
        (
            json!({ "pessoa": "bia@exemplo.com", "outro": 1 }),
            "pedido.campo_invalido",
        ),
    ] {
        let r = req(amb.porta, "PUT", &rota, TOK_ANA, Some(&corpo)).await;
        assert_eq!(r.codigo(), codigo, "{corpo}: {}", r.texto());
    }
    let r = req(amb.porta, "PUT", &rota, TOK_ANA, Some(&corpo)).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["teto_turnos_dia"], 2);
    assert_eq!(r.json()["teto_custo_micros_dia"], Value::Null);
    assert_eq!(contar_auditoria(&amb, "teto_pessoa_definido", &ct).await, 1);

    // Abaixo do teto passa; no teto, só Bia é recusada (Ana, dona, segue) e fica auditado.
    somar_consumo(&amb, "bia@exemplo.com", &ct, 1, 500).await;
    verificar_teto_pessoa(&amb.srv, "bia@exemplo.com", &ct)
        .await
        .expect("abaixo do teto");
    sqlx::query("UPDATE agentes_consumo_diario SET turnos = 2 WHERE pessoa = 'bia@exemplo.com'")
        .execute(pool)
        .await
        .unwrap();
    somar_consumo(&amb, "ana@exemplo.com", &ct, 50, 9_000).await;
    let e = verificar_teto_pessoa(&amb.srv, "bia@exemplo.com", &ct)
        .await
        .expect_err("no teto");
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (429, "conta.teto_pessoa_atingido")
    );
    verificar_teto_pessoa(&amb.srv, "ana@exemplo.com", &ct)
        .await
        .expect("a dona não tem teto");
    assert_eq!(contar_auditoria(&amb, "teto_pessoa_atingido", &ct).await, 1);

    // Consumo por pessoa: dono e administrador veem; Bia não.
    let consumo = format!("/api/v1/config/agentes/contas/{ct}/consumo-pessoas");
    let r = req(amb.porta, "GET", &consumo, TOK_BIA, None).await;
    assert_eq!(r.status, 404, "{}", r.texto());
    for tok in [TOK_ANA, TOK_ADM] {
        let r = req(amb.porta, "GET", &consumo, tok, None).await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let pessoas = r.json()["pessoas"].clone();
        assert_eq!(pessoas.as_array().map(Vec::len), Some(2), "{pessoas}");
        assert_eq!(pessoas[1]["pessoa"], "bia@exemplo.com");
        assert_eq!(pessoas[1]["nome"], "Bia");
        assert_eq!(pessoas[1]["turnos"], 2);
        assert_eq!(pessoas[1]["teto_turnos_dia"], 2);
        assert_eq!(pessoas[0]["turnos"], 50);
        assert_eq!(pessoas[0]["teto_turnos_dia"], Value::Null);
    }
    let r = req(
        amb.porta,
        "GET",
        &format!("{consumo}?dia=2026-1-1"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.codigo(), "pedido.campo_invalido");
    let r = req(
        amb.porta,
        "GET",
        &format!("{consumo}?dia=2020-01-01"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(
        r.json()["pessoas"].as_array().map(Vec::len),
        Some(1),
        "só o teto"
    );

    // Tetos nulos tiram o teto.
    let r = req(
        amb.porta,
        "PUT",
        &rota,
        TOK_ANA,
        Some(&json!({ "pessoa": "bia@exemplo.com", "teto_turnos_dia": null })),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    verificar_teto_pessoa(&amb.srv, "bia@exemplo.com", &ct)
        .await
        .expect("sem teto");

    // Conta do time: quem define é o administrador; o teto vale na sessão de Bia nesta conta.
    let ct_time = amb
        .inserir_conta_ativa("claude", "time", None, "Claude Time", "no-adm", "p-f7-time")
        .await;
    sqlx::query("UPDATE agentes_contas SET quem_usa = 'todos' WHERE conta_id = ?1")
        .bind(&ct_time)
        .execute(pool)
        .await
        .unwrap();
    let agora = util::agora_unix();
    // Sem regra, a pessoa só usa conta própria (`so_propria`): Bia passa a poder usar a do time.
    sqlx::query(
        "INSERT INTO agentes_contas_regras (pessoa, provedor, regra, definida_por, desafio_n3_hash, atualizado_em) \
         VALUES ('bia@exemplo.com', 'claude', 'propria_senao_time', 'adm@exemplo.com', ?1, ?2)",
    )
    .bind(util::sha256_hex(b"teste.f7\0regra"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, 'no-bia', 'p-f7-time-bia', 'login_conduzido', 'pronto', 'adm@exemplo.com', ?2, ?2, ?2)",
    )
    .bind(&ct_time)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, etag, criado_em, atualizado_em) \
         VALUES ('s_f7_bia_time', 'bia@exemplo.com', 'no-bia', 'claude', ?1, 'explicita', 'et_f7_conversa', ?2, ?2)",
    )
    .bind(&ct_time)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let rota_time = format!("/api/v1/config/agentes/contas/{ct_time}/tetos-pessoa");
    let corpo = json!({ "pessoa": "bia@exemplo.com", "teto_custo_micros_dia": 1000 });
    let r = req(amb.porta, "PUT", &rota_time, TOK_ANA, Some(&corpo)).await;
    assert_eq!(r.status, 404, "{}", r.texto());
    let r = req(amb.porta, "PUT", &rota_time, TOK_ADM, Some(&corpo)).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    verificar_teto_pessoa_da_sessao(&amb.srv, "s_f7_bia_time")
        .await
        .expect("sem consumo");
    somar_consumo(&amb, "bia@exemplo.com", &ct_time, 1, 1000).await;
    let e = verificar_teto_pessoa_da_sessao(&amb.srv, "s_f7_bia_time")
        .await
        .expect_err("custo no teto");
    assert_eq!(e.codigo, "conta.teto_pessoa_atingido");
}

/// Gera certificado autoassinado (CA = folha) com SAN para `host` via `openssl`, retornando
/// `(TlsAcceptor, raiz_der)` para testar o cliente HTTPS/TLS de repasse em `127.0.0.1`.
fn gerar_cert_fornecedor_falso(
    dir: &std::path::Path,
    prefixo: &str,
    host: &str,
) -> (tokio_rustls::TlsAcceptor, Vec<u8>) {
    let ca_key = dir.join(format!("{prefixo}-ca.key"));
    let ca_crt = dir.join(format!("{prefixo}-ca.crt"));
    let ca_der = dir.join(format!("{prefixo}-ca.der"));
    let key = dir.join(format!("{prefixo}.key"));
    let csr = dir.join(format!("{prefixo}.csr"));
    let crt = dir.join(format!("{prefixo}.crt"));
    let ext = dir.join(format!("{prefixo}.ext"));

    let out_ca = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
            "-subj",
            &format!("/CN={prefixo}-ca"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
        ])
        .output()
        .expect("openssl ca");
    assert!(
        out_ca.status.success(),
        "openssl ca: {}",
        String::from_utf8_lossy(&out_ca.stderr)
    );

    std::fs::write(
        &ext,
        format!(
            "subjectAltName=DNS:{host}\nbasicConstraints=CA:FALSE\n\
             keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        ),
    )
    .unwrap();

    let out_csr = std::process::Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            &format!("/CN={host}"),
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ])
        .output()
        .expect("openssl csr");
    assert!(
        out_csr.status.success(),
        "openssl csr: {}",
        String::from_utf8_lossy(&out_csr.stderr)
    );

    let out_sign = std::process::Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            crt.to_str().unwrap(),
        ])
        .output()
        .expect("openssl sign");
    assert!(
        out_sign.status.success(),
        "openssl sign: {}",
        String::from_utf8_lossy(&out_sign.stderr)
    );

    let out_der = std::process::Command::new("openssl")
        .args([
            "x509",
            "-in",
            ca_crt.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            ca_der.to_str().unwrap(),
        ])
        .output()
        .expect("openssl x509");
    assert!(
        out_der.status.success(),
        "openssl x509: {}",
        String::from_utf8_lossy(&out_der.stderr)
    );
    let acceptor = servico::ouvinte::acceptor(&crt, &key).expect("acceptor tls teste");
    let raiz_der = std::fs::read(&ca_der).unwrap();
    (acceptor, raiz_der)
}

/// F8: compartilhamento real de conta `chave_api` pelo intermediário do servidor:
/// - nó antigo recebe `422 conta.compartilhamento_indisponivel` (`motivo: no_desatualizado`);
/// - nó na revisão 11 recebe perfil `sem_credencial` (`repasse: true`), nunca a chave em claro;
/// - `credencial_agente.obter` do nó de Bia é recusado;
/// - fornecedor falso com TLS 1.3 recebe a chave real no cabeçalho `x-api-key`, devolve resposta
///   normal, eco da chave (tapado com `***` e auditado como `repasse.eco_de_segredo`), destino
///   proibido, falha de TLS, timeout, fluxo SSE e revogação no meio do fluxo;
/// - marcador secreto nunca aparece nas respostas, na auditoria nem nos comandos ao nó de Bia.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f8_repasse_chave_api_tls_eco_fluxo_e_revogacao() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use servico::agentes_repasse::{FornecedorTesteRepasse, tratar_pedido_no};

    const MARCADOR: &str = "sk-ant-api03-MARCADOR_F8_NUNCA_VAZA_9981";
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    // 1. Nó de Bia antigo (sem recurso `repasse` e revisão 9).
    let log_bia_antigo = amb
        .registrar_no(
            "no-bia",
            "bia@exemplo.com",
            &[],
            Some(json!({ "revisao_contrato": 9, "recursos": ["sessao.anexo_gravar"] })),
            handler_ok,
        )
        .await;

    // 2. Ana cria conta pessoal `chave_api` com o marcador secreto.
    let d_criar = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.criar",
            &json!({
                "provedor": "claude",
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "no_id": "no-ana",
                "cobranca_aviso_versao": "cob-1"
            }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "claude",
            "tipo": "chave_api",
            "escopo_conta": "pessoal",
            "apelido": "API F8 Ana",
            "no_id": "no-ana",
            "chave": { "valor": MARCADOR },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "desafio_id": d_criar
        })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let conta_id = r.json()["conta"]["conta_id"].as_str().unwrap().to_owned();

    // 3. Ana libera a conta `chave_api` para Bia via API (TIPOS_COMPARTILHAVEIS agora inclui `chave_api`).
    let rota_conc = format!("/api/v1/config/agentes/contas/{conta_id}/concessoes");
    let d_conc = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.compartilhar",
            &json!({ "conta_id": conta_id, "pessoa": "bia@exemplo.com" }),
        )
        .await;
    let r = req(
        amb.porta,
        "POST",
        &rota_conc,
        TOK_ANA,
        Some(&json!({ "pessoa": "bia@exemplo.com", "desafio_id": d_conc })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.texto());
    let concessao_id = r.json()["concessao"]["concessao_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Nó antigo de Bia: recusa limpa `422 conta.compartilhamento_indisponivel` (`no_desatualizado`),
    // sem mandar nada ao nó.
    let antes_antigo = log_bia_antigo.lock().unwrap().len();
    let e_antigo = servico::agentes_contas::assegurar_perfil_chave_api_no_no(
        &amb.srv,
        "no-bia",
        "claude",
        &conta_id,
        "bia@exemplo.com",
    )
    .await
    .expect_err("nó antigo não recebe perfil de repasse");
    assert_eq!(e_antigo.status, 422);
    assert_eq!(e_antigo.codigo, "conta.compartilhamento_indisponivel");
    assert_eq!(
        e_antigo.detalhes.as_ref().unwrap()["motivo"],
        "no_desatualizado"
    );
    assert_eq!(log_bia_antigo.lock().unwrap().len(), antes_antigo);

    // 5. Nó de Bia atualizado (revisão 11 + recurso `repasse`): cria perfil sem credencial (`repasse: true`).
    let log_bia = amb
        .registrar_no(
            "no-bia",
            "bia@exemplo.com",
            &[],
            Some(json!({
                "revisao_contrato": 11,
                "recursos": ["sessao.anexo_gravar", "repasse"]
            })),
            handler_ok,
        )
        .await;
    let perfil_bia = servico::agentes_contas::assegurar_perfil_chave_api_no_no(
        &amb.srv,
        "no-bia",
        "claude",
        &conta_id,
        "bia@exemplo.com",
    )
    .await
    .expect("materializa perfil de repasse no nó atualizado");
    {
        let cmds = log_bia.lock().unwrap();
        let criar = cmds
            .iter()
            .find(|c| c["nome"] == "perfil.criar")
            .expect("perfil.criar enviado");
        assert_eq!(criar["dados"]["tipo"], "sem_credencial");
        assert_eq!(criar["dados"]["repasse"], true);
        assert!(
            !cmds.iter().any(|c| c.to_string().contains(MARCADOR)),
            "chave nunca vai para o nó de Bia"
        );
    }

    // `credencial_agente.obter` vindo do nó de Bia para o perfil de repasse é sempre recusado.
    let ret_cred = pedido_credencial_agente(
        &amb.srv,
        "no-bia",
        &json!({
            "v": 1, "tipo": "pedido", "id": "p-cred-bia",
            "nome": "credencial_agente.obter",
            "dados": { "perfil": perfil_bia, "sessao": "s_f8_bia", "finalidade": "sessao" }
        }),
    );
    assert_eq!(ret_cred["ok"], false, "{ret_cred}");
    assert!(!ret_cred.to_string().contains(MARCADOR));

    // Registra sessão ativa de Bia vinculada à conta de Ana.
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO servico_sessoes (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
         VALUES ('s_f8_bia', 'no-bia', 'bia@exemplo.com', '', 'aberta', '{}', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, etag, criado_em, atualizado_em) \
         VALUES ('s_f8_bia', 'bia@exemplo.com', 'no-bia', 'claude', ?1, 'explicita', 'et_f8_conv', ?2, ?2)",
    )
    .bind(&conta_id)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // 6. Sobe fornecedor falso em 127.0.0.1 com TLS 1.3 (SAN api.anthropic.com).
    let dir_tls = tempfile::tempdir().unwrap();
    let (acceptor, raiz_der) =
        gerar_cert_fornecedor_falso(dir_tls.path(), "anthropic", "api.anthropic.com");
    let (_, raiz_errada_der) =
        gerar_cert_fornecedor_falso(dir_tls.path(), "outra-ca", "outro.invalid");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta_forn = listener.local_addr().unwrap().port();
    let (liberar_sse_tx, liberar_sse_rx) = watch::channel(false);
    let recebidos_forn: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = recebidos_forn.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let mut rx_sse = liberar_sse_rx.clone();
            let rec = rec_c.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                let req_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                rec.lock().unwrap().push(req_txt.clone());
                if req_txt.contains("\"modo\":\"eco\"") {
                    let corpo = format!(r#"{{"erro":"chave {MARCADOR} recusada"}}"#);
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\
                         X-Debug: vaz={MARCADOR}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                } else if req_txt.contains("\"modo\":\"sse\"") {
                    let cab = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                               Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if tls.write_all(cab.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = tls.write_all(b"e\r\ndata: parte1\n\n\r\n").await;
                    let _ = tls.flush().await;
                    // Segura o fluxo até o teste revogar ou liberar.
                    let _ = tokio::time::timeout(Duration::from_secs(5), rx_sse.changed()).await;
                    let _ = tls.write_all(b"b\r\ndata: fim\n\n\r\n0\r\n\r\n").await;
                    let _ = tls.flush().await;
                } else if req_txt.contains("\"modo\":\"lento\"") {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                } else {
                    let corpo = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                        corpo.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                }
            });
        }
    });

    amb.srv
        .injetar_fornecedor_repasse_de_teste(Some(FornecedorTesteRepasse {
            porta_local: porta_forn,
            raiz_tls_der: raiz_der.clone(),
            prazo_primeiro_byte: None,
            prazo_entre_partes: None,
        }))
        .unwrap();

    // 7. Chamada normal: chave injetada no fornecedor, resposta OK sem vazar chave.
    let ret_ok = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-1", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_normal_00001",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": [
                    ["anthropic-version", "2023-06-01"],
                    ["content-type", "application/json"],
                    ["x-api-key", "repasse"],
                    ["authorization", "Bearer nao-vai"]
                ],
                "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"modo":"ok"}"#)
            }
        }),
    )
    .await;
    assert_eq!(ret_ok["ok"], true, "{ret_ok}");
    assert_eq!(ret_ok["resultado"]["status"], 200);
    assert_eq!(ret_ok["resultado"]["fim"], true);
    let corpo_ok = URL_SAFE_NO_PAD
        .decode(ret_ok["resultado"]["corpo_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(corpo_ok, br#"{"ok":true}"#);
    {
        let rec = recebidos_forn.lock().unwrap();
        let ultimo = rec.last().unwrap();
        assert!(ultimo.contains(&format!("x-api-key: {MARCADOR}\r\n")));
        assert!(!ultimo.contains("Bearer nao-vai"));
        assert!(ultimo.contains("anthropic-version: 2023-06-01\r\n"));
    }

    // 8. Eco da chave em cabeçalho e corpo 400 -> tapado com `***` e auditado como `repasse.eco_de_segredo`.
    let ret_eco = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-2", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_eco_00000002",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": [["content-type", "application/json"]],
                "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"modo":"eco"}"#)
            }
        }),
    )
    .await;
    assert_eq!(ret_eco["ok"], true, "{ret_eco}");
    assert_eq!(ret_eco["resultado"]["status"], 400);
    assert!(!ret_eco.to_string().contains(MARCADOR), "{ret_eco}");
    let corpo_eco = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(ret_eco["resultado"]["corpo_b64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(corpo_eco, r#"{"erro":"chave *** recusada"}"#);
    let eco_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE acao = 'conta_usada_por_concessao' AND codigo_erro = 'repasse.eco_de_segredo'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(eco_aud, 1);

    // 9. Destino fora da lista -> `repasse.destino_proibido`.
    let ret_dest = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-3", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_dest_0000003",
                "metodo": "POST",
                "caminho": "/v1/admin",
                "cabecalhos": []
            }
        }),
    )
    .await;
    assert_eq!(ret_dest["ok"], false);
    assert_eq!(ret_dest["erro"]["codigo"], "repasse.destino_proibido");

    // 10. Falha de TLS (raiz errada) -> `repasse.fornecedor_indisponivel` sem vazar marcador.
    amb.srv
        .injetar_fornecedor_repasse_de_teste(Some(FornecedorTesteRepasse {
            porta_local: porta_forn,
            raiz_tls_der: raiz_errada_der,
            prazo_primeiro_byte: None,
            prazo_entre_partes: None,
        }))
        .unwrap();
    let ret_tls = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-4", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_tls_00000004",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": []
            }
        }),
    )
    .await;
    assert_eq!(ret_tls["ok"], false);
    assert_eq!(ret_tls["erro"]["codigo"], "repasse.fornecedor_indisponivel");
    assert!(!ret_tls.to_string().contains(MARCADOR));

    // 11. Tempo esgotado -> `repasse.tempo_esgotado`.
    amb.srv
        .injetar_fornecedor_repasse_de_teste(Some(FornecedorTesteRepasse {
            porta_local: porta_forn,
            raiz_tls_der: raiz_der.clone(),
            prazo_primeiro_byte: Some(Duration::from_millis(120)),
            prazo_entre_partes: None,
        }))
        .unwrap();
    let ret_tempo = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-5", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_tempo_000005",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": [],
                "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"modo":"lento"}"#)
            }
        }),
    )
    .await;
    assert_eq!(ret_tempo["ok"], false, "{ret_tempo}");
    assert_eq!(ret_tempo["erro"]["codigo"], "repasse.tempo_esgotado");

    // 12. Fluxo SSE + revogação da concessão no meio do fluxo: o repasse em curso cai já e
    // a próxima chamada volta `repasse.sem_alcance`.
    amb.srv
        .injetar_fornecedor_repasse_de_teste(Some(FornecedorTesteRepasse {
            porta_local: porta_forn,
            raiz_tls_der: raiz_der,
            prazo_primeiro_byte: None,
            prazo_entre_partes: None,
        }))
        .unwrap();
    let ret_sse = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-6", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_sse_00000006",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": [["accept", "text/event-stream"]],
                "corpo_b64": URL_SAFE_NO_PAD.encode(br#"{"modo":"sse"}"#)
            }
        }),
    )
    .await;
    assert_eq!(ret_sse["ok"], true, "{ret_sse}");
    assert_eq!(ret_sse["resultado"]["fim"], false);
    assert_eq!(ret_sse["resultado"]["fluxo"], true);

    let ler1 = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-ler-1", "nome": "repasse.ler",
            "dados": { "id_repasse": "rep_f8_sse_00000006", "seq": 0 }
        }),
    )
    .await;
    assert_eq!(ler1["ok"], true, "{ler1}");
    let p1 = URL_SAFE_NO_PAD
        .decode(ler1["resultado"]["partes"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(p1, b"data: parte1\n\n");

    // Ana revoga a concessão no meio do fluxo SSE!
    let r_rev = req(
        amb.porta,
        "DELETE",
        &format!("/api/v1/config/agentes/concessoes/{concessao_id}"),
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_rev.status, 200, "{}", r_rev.texto());
    let _ = liberar_sse_tx.send(true);

    // O `repasse.ler` seguinte vê o repasse encerrado/cancelado, e o próximo `repasse.abrir` recusa.
    let ler2 = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-ler-2", "nome": "repasse.ler",
            "dados": { "id_repasse": "rep_f8_sse_00000006", "seq": 1 }
        }),
    )
    .await;
    assert_eq!(ler2["ok"], false, "{ler2}");
    assert_eq!(ler2["erro"]["codigo"], "repasse.sem_alcance");

    let apos_rev = tratar_pedido_no(
        amb.srv.clone(),
        "no-bia".into(),
        json!({
            "v": 1, "tipo": "pedido", "id": "p-rep-7", "nome": "repasse.abrir",
            "dados": {
                "sessao": "s_f8_bia",
                "perfil": perfil_bia,
                "id_repasse": "rep_f8_rev_00000007",
                "metodo": "POST",
                "caminho": "/v1/messages",
                "cabecalhos": []
            }
        }),
    )
    .await;
    assert_eq!(apos_rev["ok"], false);
    assert_eq!(apos_rev["erro"]["codigo"], "repasse.sem_alcance");

    // 13. Re-concessão após revogação: limpa o perfil antigo em `removendo` e recria o repasse.
    let d_conc2 = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.compartilhar",
            &json!({ "conta_id": conta_id, "pessoa": "bia@exemplo.com" }),
        )
        .await;
    let r_conc2 = req(
        amb.porta,
        "POST",
        &rota_conc,
        TOK_ANA,
        Some(&json!({ "pessoa": "bia@exemplo.com", "desafio_id": d_conc2 })),
    )
    .await;
    assert_eq!(r_conc2.status, 201, "{}", r_conc2.texto());
    let perfil_bia2 = servico::agentes_contas::assegurar_perfil_chave_api_no_no(
        &amb.srv,
        "no-bia",
        "claude",
        &conta_id,
        "bia@exemplo.com",
    )
    .await
    .expect("re-concessão deve limpar perfil em removendo e recriar perfil de repasse");
    assert_eq!(perfil_bia2, perfil_bia);

    // 14. Varredura total da auditoria: o marcador secreto não aparece em linha nenhuma.
    let vazou_aud: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE detalhe LIKE ?1 OR codigo_erro LIKE ?1",
    )
    .bind(format!("%{MARCADOR}%"))
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(vazou_aud, 0, "marcador nunca pode aparecer na auditoria");
}

/// Orquestrador (13/12/2026): `conta.estado` com `sem_licenca` (Antigravity) põe o
/// perfil em `erro`/`sem_licenca`, deixa a conta indisponível com esse motivo, audita e não
/// mexe em login; um `autenticado: true` depois (turno ou conferência que deu certo) volta a conta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orq5338_conta_sem_licenca_fica_indisponivel_ate_dar_certo() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;
    let ct = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "AG sem licença",
            "no-ana",
            "c5338-ag-1",
        )
        .await;
    let pool = amb.srv.banco.pool_nucleo();

    let ev = json!({
        "nome": "conta.estado",
        "sessao": "s_5338",
        "dados": { "perfil": "c5338-ag-1", "sem_licenca": true, "motivo": "sem_licenca" }
    });
    processar_eventos_lote_no(&amb.srv, "no-ana", &[ev]).await;

    let (est_l, mot_l): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1",
    )
    .bind(&ct)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!((est_l.as_str(), mot_l.as_str()), ("erro", "sem_licenca"));
    let (est_c, mot_c): (String, String) = sqlx::query_as(
        "SELECT estado_conta, motivo_estado FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&ct)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_c, "indisponivel");
    assert_eq!(
        mot_c, "sem_licenca",
        "motivo fechado próprio, não nao_conferida"
    );
    assert!(contar_auditoria(&amb, "conta_estado", &ct).await >= 1);

    // Conta voltou a responder: `autenticado: true` tira a marca.
    let ok = json!({
        "nome": "conta.estado",
        "sessao": "s_5338",
        "dados": { "perfil": "c5338-ag-1", "autenticado": true, "verificacao_pendente": false }
    });
    processar_eventos_lote_no(&amb.srv, "no-ana", &[ok]).await;
    let (est_l2, est_c2): (String, String) = sqlx::query_as(
        "SELECT f.estado_local, c.estado_conta FROM agentes_contas_perfis f \
           JOIN agentes_contas c ON c.conta_id = f.conta_id WHERE f.conta_id = ?1",
    )
    .bind(&ct)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_l2, "pronto");
    assert_eq!(est_c2, "ativa");
}

// =========================================================================
//  (Leo): importar e adotar sem Passkey, no molde da criação de conta
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orq6024_importar_e_adotar_sem_desafio() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let amb = Ambiente::novo().await;
    let seq = Arc::new(AtomicUsize::new(0));
    // Cada conferência devolve uma identidade nova (sem `conta.ja_conectada` entre os casos).
    let handler = move |seq: Arc<AtomicUsize>| {
        move |nome: &str, _dados: &Value| -> Value {
            if nome == "perfil.importar" {
                return json!({ "arquivos": 3, "bytes": 900 });
            }
            let n = seq.fetch_add(1, Ordering::SeqCst);
            json!({
                "autenticado": true,
                "isolamento": "ok",
                "rotulo": format!("pessoa{n}@fornecedor.invalid"),
                "plano": "Pro",
            })
        }
    };
    let perfis = |agente: &str| {
        json!({ "perfis": [
            { "perfil": "local-p", "agente": agente, "tipo": "login_no_agente" },
            { "perfil": "local-t", "agente": agente, "tipo": "login_no_agente" },
            { "perfil": "local-x", "agente": agente, "tipo": "login_no_agente" },
        ] })
    };
    let log_adm = amb
        .registrar_no(
            "no-adm",
            "adm@exemplo.com",
            &[],
            Some(perfis("claude")),
            handler(seq.clone()),
        )
        .await;
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        Some(perfis("claude")),
        handler(seq.clone()),
    )
    .await;
    amb.aprovar_isolamento_no("no-adm", "claude").await;
    amb.aprovar_isolamento_no("no-ana", "claude").await;
    let pool = amb.srv.banco.pool_nucleo();

    // 1. Importar (pessoal) SEM `desafio_id`: o administrador passa; a conta grava o hash do resumo
    //    canônico, `desafio_tipo = admin_nivel3` e `desafio_id` nulo.
    let corpo_imp = json!({
        "provedor": "claude",
        "escopo_conta": "pessoal",
        "apelido": "Pasta sem Passkey",
        "no_id": "no-adm",
        "caminho": "/tmp/pasta-sem-passkey",
    });
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&corpo_imp),
    )
    .await;
    assert_eq!(r.status, 201, "importar sem desafio: {}", r.texto());
    let conta_imp = r.json()["conta"]["conta_id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["importacao"]["arquivos"], 3);
    let (tipo, hash, did): (String, String, Option<String>) = sqlx::query_as(
        "SELECT desafio_tipo, desafio_hash, desafio_id FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_imp)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(tipo, "admin_nivel3");
    assert!(did.is_none(), "sem desafio, desafio_id fica nulo");
    let resumo = json!({
        "provedor": "claude",
        "escopo_conta": "pessoal",
        "no_id": "no-adm",
        "caminho": "/tmp/pasta-sem-passkey",
        "risco_aviso_versao": "",
    });
    assert_eq!(hash, sha256_hex(&resumo.to_string()));
    assert!(
        log_adm
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "perfil.conferir" && c["dados"]["prova_isolamento"] == true),
        "a conferência com prova de isolamento continua"
    );

    // 2. Importar com `desafio_id` inválido continua recusado (4xx), sem criar conta.
    let antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut corpo_ruim = corpo_imp.clone();
    corpo_ruim["caminho"] = json!("/tmp/pasta-desafio-ruim");
    corpo_ruim["desafio_id"] = json!("dsf_inexistente_0123456789abcdef0123");
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ADM,
        Some(&corpo_ruim),
    )
    .await;
    assert!(
        (400..500).contains(&r.status),
        "desafio inválido no importar: {} {}",
        r.status,
        r.texto()
    );
    let depois: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(antes, depois);

    // 3. Importar por quem não é administrador continua 403, com ou sem desafio.
    let mut corpo_ana = corpo_imp.clone();
    corpo_ana["no_id"] = json!("no-ana");
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/importar",
        TOK_ANA,
        Some(&corpo_ana),
    )
    .await;
    assert_eq!(r.status, 403, "membro importando: {}", r.texto());

    // 4. Adotar (pessoal) sem desafio: passa para o administrador.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "pessoal", "apelido": "Adotada", "no_id": "no-adm", "perfil": "local-p"
        })),
    )
    .await;
    assert_eq!(r.status, 201, "adotar pessoal sem desafio: {}", r.texto());

    // 5. Adotar conta do time sem desafio: administrador com acesso completo passa.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "time", "apelido": "Time Adotada", "no_id": "no-adm", "perfil": "local-t",
            "risco": { "aceito": true, "aviso_versao": "risco-1" }
        })),
    )
    .await;
    assert_eq!(r.status, 201, "adotar time sem desafio: {}", r.texto());
    let conta_t = r.json()["conta"]["conta_id"].as_str().unwrap().to_owned();
    let (tipo_t, did_t): (String, Option<String>) =
        sqlx::query_as("SELECT desafio_tipo, desafio_id FROM agentes_contas WHERE conta_id = ?1")
            .bind(&conta_t)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(tipo_t, "admin_nivel3");
    assert!(did_t.is_none());

    // 6. Membro sem acesso de administrador, adotando conta do time: 403.
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ANA,
        Some(&json!({
            "escopo_conta": "time", "apelido": "Time da Ana", "no_id": "no-ana", "perfil": "local-t",
            "risco": { "aceito": true, "aviso_versao": "risco-1" }
        })),
    )
    .await;
    assert_eq!(
        r.status,
        403,
        "membro adotando conta do time: {}",
        r.texto()
    );

    // 7. Adotar com desafio inválido continua 4xx e não cria conta.
    let antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas")
        .fetch_one(pool)
        .await
        .unwrap();
    let r = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/adotar",
        TOK_ADM,
        Some(&json!({
            "escopo_conta": "pessoal", "apelido": "Desafio Ruim", "no_id": "no-adm", "perfil": "local-x",
            "desafio_id": "dsf_inexistente_0123456789abcdef0123"
        })),
    )
    .await;
    assert!(
        (400..500).contains(&r.status),
        "desafio inválido no adotar: {} {}",
        r.status,
        r.texto()
    );
    let depois: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(antes, depois);
}

// =========================================================================
//  (caça DeepSeek 1214, achado 1): o nó confirma o recebimento do `perfil.conferir` e não
// responde no prazo -> 503 `no.indisponivel`, auditoria `falhou` e nada de 202 na idempotência.
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orq6334_verificacao_concluida_sem_resposta_do_no_nao_vira_202() {
    let amb = Ambiente::novo().await;
    let mudo = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mudo_c = mudo.clone();
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        move |nome, dados| {
            if nome == "perfil.conferir" && mudo_c.load(std::sync::atomic::Ordering::SeqCst) {
                return json!({ "__so_recebido": true });
            }
            handler_ok(nome, dados)
        },
    )
    .await;
    let ct = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "AG Ana",
            "no-ana",
            "c10-ag-6334",
        )
        .await;
    let pool = amb.srv.banco.pool_nucleo();
    let pool_ev = amb.srv.banco.pool_eventos();
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente', motivo_local = '' \
          WHERE conta_id = ?1",
    )
    .bind(&ct)
    .execute(pool)
    .await
    .unwrap();

    let caminho = format!("/api/v1/config/agentes/contas/{ct}/verificacao-concluida");
    let idem = "idem-6334-verif-001";
    let r = req_raw_prazo(
        amb.porta,
        "POST",
        &caminho,
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem),
        Some(&json!({})),
        40,
    )
    .await;
    assert_eq!(r.status, 503, "{}", r.texto());
    assert_eq!(r.codigo(), "no.indisponivel");

    let ct_ref = &ct;
    let contar = |resultado: &'static str| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM agentes_contas_auditoria \
              WHERE conta_id = ?1 AND acao = 'verificacao_declarada' AND resultado = ?2",
        )
        .bind(ct_ref)
        .bind(resultado)
        .fetch_one(pool_ev)
        .await
        .unwrap()
    };
    assert_eq!(contar("ok").await, 0, "sem resposta do nó não audita ok");
    assert_eq!(contar("falhou").await, 1);
    let estado: String =
        sqlx::query_scalar("SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1")
            .bind(&ct)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(estado, "verificacao_pendente");

    // A mesma chave, com o nó respondendo, processa de novo (nada foi guardado) e conclui.
    mudo.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = req_raw(
        amb.porta,
        "POST",
        &caminho,
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem),
        Some(&json!({})),
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    assert_eq!(contar("ok").await, 1);
}

// =========================================================================
// Lyber 1214 #13 (irmão do): o nó confirma o recebimento do `perfil.conferir` pedido por
// `/conferir` e não responde no prazo -> 503 `no.indisponivel`, auditoria `falhou` e nada de 202
// na idempotência.
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lyber13_conferir_sem_resposta_do_no_nao_vira_202() {
    let amb = Ambiente::novo().await;
    let mudo = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mudo_c = mudo.clone();
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        move |nome, dados| {
            if nome == "perfil.conferir" && mudo_c.load(std::sync::atomic::Ordering::SeqCst) {
                return json!({ "__so_recebido": true });
            }
            handler_ok(nome, dados)
        },
    )
    .await;
    let ct = amb
        .inserir_conta_ativa(
            "antigravity",
            "pessoal",
            Some("ana@exemplo.com"),
            "AG Ana",
            "no-ana",
            "c10-ag-lyber13",
        )
        .await;
    let pool_ev = amb.srv.banco.pool_eventos();

    let caminho = format!("/api/v1/config/agentes/contas/{ct}/conferir");
    let idem = "idem-lyber13-conferir-001";
    let corpo = json!({ "no_id": "no-ana" });
    let r = req_raw_prazo(
        amb.porta,
        "POST",
        &caminho,
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem),
        Some(&corpo),
        40,
    )
    .await;
    assert_eq!(r.status, 503, "{}", r.texto());
    assert_eq!(r.codigo(), "no.indisponivel");

    let ct_ref = &ct;
    let contar = |resultado: &'static str| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM agentes_contas_auditoria \
              WHERE conta_id = ?1 AND acao = 'perfil_conferido' AND resultado = ?2",
        )
        .bind(ct_ref)
        .bind(resultado)
        .fetch_one(pool_ev)
        .await
        .unwrap()
    };
    assert_eq!(contar("ok").await, 0, "sem resposta do nó não audita ok");
    assert_eq!(contar("falhou").await, 1);

    // A mesma chave, com o nó respondendo, processa de novo (nada foi guardado) e conclui.
    mudo.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = req_raw_prazo(
        amb.porta,
        "POST",
        &caminho,
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem),
        Some(&corpo),
        40,
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.texto());
    assert_eq!(contar("ok").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contas_gemini_grok_e_codex_chave_api_e_assinatura() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-ana", "ana@exemplo.com", &[], None, handler_ok)
        .await;

    // 1. GET /contas lista gemini, grok e codex como ligados.
    let r_list = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_list.status, 200);
    let ags = r_list.json()["agentes"].as_array().unwrap().clone();
    for prov in ["gemini", "grok", "codex"] {
        let ent = ags.iter().find(|x| x["provedor"] == prov).expect(prov);
        assert_eq!(ent["ligado"], true, "{prov} ligado: {ent}");
    }

    // 2. Prefixos inválidos são recusados com 422 conta.chave_formato_invalido.
    for (prov, bad) in [
        ("gemini", "sk-gemini-ruim-1234567890"),
        ("grok", "sk-grok-ruim-1234567890"),
        ("codex", "AIzaCodexRuim1234567890"),
    ] {
        let r_bad = req(
            amb.porta,
            "POST",
            "/api/v1/config/agentes/contas",
            TOK_ANA,
            Some(&json!({
                "provedor": prov,
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "apelido": format!("Bad {prov}"),
                "no_id": "no-ana",
                "chave": { "valor": bad },
                "cobranca": { "ciente": true, "aviso_versao": servico::agentes_contas::AVISO_COBRANCA_VERSAO }
            })),
        )
        .await;
        assert_eq!(r_bad.status, 422, "{prov} bad: {}", r_bad.texto());
        assert_eq!(r_bad.codigo(), "conta.chave_formato_invalido");
    }

    // 3. Chaves válidas criam contas ativas (201) para os três provedores.
    for (prov, good) in [
        ("gemini", "AIzaSyGeminiChaveValida1234567890"),
        ("grok", "xai-GrokChaveValida1234567890"),
        ("codex", "sk-proj-CodexChaveValida1234567890"),
    ] {
        let r_ok = req(
            amb.porta,
            "POST",
            "/api/v1/config/agentes/contas",
            TOK_ANA,
            Some(&json!({
                "provedor": prov,
                "tipo": "chave_api",
                "escopo_conta": "pessoal",
                "apelido": format!("API {prov}"),
                "no_id": "no-ana",
                "chave": { "valor": good },
                "cobranca": { "ciente": true, "aviso_versao": servico::agentes_contas::AVISO_COBRANCA_VERSAO }
            })),
        )
        .await;
        assert_eq!(r_ok.status, 201, "{prov} ok: {}", r_ok.texto());
        assert_eq!(r_ok.json()["conta"]["provedor"], prov);
        assert_eq!(r_ok.json()["conta"]["estado_conta"], "ativa");
        assert!(!r_ok.texto().contains(good));
    }

    // 4. Após aprovar prova de isolamento, assinatura (202) inicia para gemini, grok e codex.
    for prov in ["gemini", "grok", "codex"] {
        amb.aprovar_isolamento_no("no-ana", prov).await;
        let r_sig = req(
            amb.porta,
            "POST",
            "/api/v1/config/agentes/contas",
            TOK_ANA,
            Some(&json!({
                "provedor": prov,
                "tipo": "login_assinatura",
                "escopo_conta": "pessoal",
                "apelido": format!("Assinatura {prov}"),
                "no_id": "no-ana"
            })),
        )
        .await;
        assert_eq!(r_sig.status, 202, "{prov} sig: {}", r_sig.texto());
        assert_eq!(r_sig.json()["ok"], true);
        assert!(r_sig.json()["conta_id"].as_str().is_some());
        let lid = r_sig.json()["login"]["login_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(r_sig.json()["login"]["finalidade"], "conectar");
        let r_canc = req(
            amb.porta,
            "POST",
            &format!("/api/v1/config/agentes/contas/logins/{lid}/cancelar"),
            TOK_ANA,
            Some(&json!({})),
        )
        .await;
        assert_eq!(r_canc.status, 200, "cancelar {prov}: {}", r_canc.texto());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consumo_processa_dados_tokens_do_turno_fim_e_reconstroi_linhas_zeradas() {
    let amb = Ambiente::novo().await;
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s_cons_real_1",
            &json!({
                "sessao": "s_cons_real_1",
                "no": "no-adm",
                "dono_sessao": "ana@exemplo.com",
                "agente": "claude",
                "modelo": "claude-opus-5-5",
                "estado": "livre",
                "gasto_estado": {
                    "modelo_turno_atual": "claude-opus-5-5",
                    "turnos_recentes": [{
                        "turno": "t_1",
                        "modelo": "claude-opus-5-5",
                        "tokens_entrada": 146,
                        "tokens_saida": 4000,
                        "tokens_cache_lida": 1000000,
                        "tokens_cache_gravada": 50000,
                        "tokens_total": 1054146,
                        "custo_micros": 5450000,
                        "origem_custo": "informado",
                        "fim_em": util::agora_unix()
                    }]
                }
            }),
        )
        .unwrap();

    // 1. Formato real emitido pelo motor: `dados.tokens` (sem `dados.uso`).
    let ev_real = json!({
        "nome": "turno.fim",
        "sessao": "s_cons_real_1",
        "turno": "t_1",
        "dados": {
            "motivo": "fim",
            "turno": "t_1",
            "tokens": {
                "entrada": 146,
                "saida": 4000,
                "cache_lida": 1000000,
                "cache_gravada": 50000,
                "total": 1054146
            }
        }
    });
    processar_eventos_lote_no(&amb.srv, "no-adm", &[ev_real]).await;

    let r = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    assert_eq!(r.json()["total"]["turnos"], 1);
    assert_eq!(r.json()["total"]["tokens_entrada"], 146);
    assert_eq!(r.json()["total"]["tokens_saida"], 4000);
    assert_eq!(r.json()["total"]["tokens_cache_lida"], 1000000);
    assert_eq!(r.json()["total"]["tokens_cache_gravada"], 50000);
    assert_eq!(r.json()["linhas"][0]["chave"], "claude-opus-5-5");

    // 2. Backfill automático: simula linha antiga zerada com modelo = '' no dia anterior e verifica reconstrução.
    let ontem = servico::agentes_contas::dia_utc_de_unix(util::agora_unix() - 86_400);
    let ts_ontem = util::agora_unix() - 86_400;
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s_cons_backfill",
            &json!({
                "sessao": "s_cons_backfill",
                "no": "no-adm",
                "dono_sessao": "ana@exemplo.com",
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "estado": "livre",
                "gasto_estado": {
                    "turnos_recentes": [{
                        "turno": "t_old",
                        "modelo": "gemini-4-neon",
                        "tokens_entrada": 2000,
                        "tokens_saida": 500,
                        "tokens_cache_lida": 0,
                        "tokens_cache_gravada": 0,
                        "tokens_total": 2500,
                        "custo_micros": 13500,
                        "origem_custo": "estimado",
                        "fim_em": ts_ontem
                    }]
                }
            }),
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO agentes_consumo_diario \
         (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda, \
          turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
          tokens_cache_gravada, custo_micros, atualizado_em) \
         VALUES (?1, 'ana@exemplo.com', 'antigravity', '', '', '', '', 3, 1, 0, 0, 0, 0, 0, ?2)",
    )
    .bind(&ontem)
    .bind(ts_ontem)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    amb.srv.agentes.invalidar_cache_consumo();

    let r2 = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/consumo?agrupar=modelo",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r2.status, 200, "{}", r2.texto());
    let j2 = r2.json();
    let modelos: Vec<&str> = j2["linhas"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["chave"].as_str())
        .collect();
    assert!(modelos.contains(&"gemini-4-neon"), "linhas={modelos:?}");
    assert!(!modelos.contains(&""), "linha zerada sem modelo deve sumir");
}

// =========================================================================
// #105752: criação/rotação de chave de API (DeepSeek/Lyber) com prazo alinhado a `prazo_abrir_s`,
// classificação de `initialize_prazo_esgotado` -> `no.tempo_esgotado`, rollback atômico em erro ou
// cancelamento HTTP e recuperação de `chave_api` presa em `ciclo = 'conectando'` via `/conferir`.
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corppane_105752_chave_api_prazo_motivo_tempo_esgotado_e_opcoes() {
    let amb = Ambiente::novo().await;
    let modo = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0 = timeout motivo, 1 = ok, 2 = timeout na troca
    let modo_c = modo.clone();
    let prazo_visto = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let prazo_c = prazo_visto.clone();
    let removidos = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rem_c = removidos.clone();

    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        move |nome, dados| match nome {
            "perfil.criar" => json!({ "ok": true }),
            "perfil.remover" => {
                rem_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                json!({ "ok": true })
            }
            "perfil.conferir" => {
                if let Some(p) = dados["prazo_s"].as_u64() {
                    prazo_c.store(p, std::sync::atomic::Ordering::SeqCst);
                }
                match modo_c.load(std::sync::atomic::Ordering::SeqCst) {
                    0 | 2 => json!({
                        "autenticado": Value::Null,
                        "motivo": "initialize_prazo_esgotado"
                    }),
                    _ => json!({
                        "autenticado": true,
                        "versao_agente": "0.0.1",
                        "opcoes": {
                            "modos": [{"id": "default", "nome": "Padrão"}],
                            "opcoes": [{"id": "model", "valores": [{"valor": "lyber:deepseek-v4.1-flash-1214-abliterated"}]}]
                        }
                    }),
                }
            }
            _ => json!({ "ok": true }),
        },
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    // 1. Nó devolve `autenticado: null` com `motivo: initialize_prazo_esgotado`:
    //    deve retornar 503 `no.tempo_esgotado`, chamar `perfil.remover` e não deixar conta nem chave no cofre.
    let r_to = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "deepseek",
            "tipo": "chave_api",
            "variante": "lyber",
            "escopo_conta": "pessoal",
            "apelido": "DeepSeek Lyber Lento",
            "no_id": "no-ana",
            "chave": { "valor": "lyb_chave_teste_105752_000001" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_to.status, 503, "{}", r_to.texto());
    assert_eq!(r_to.codigo(), "no.tempo_esgotado");
    assert_eq!(
        prazo_visto.load(std::sync::atomic::Ordering::SeqCst),
        25,
        "servidor (prazo_abrir_s=30) deve enviar prazo_s=25 ao nó"
    );
    assert_eq!(removidos.load(std::sync::atomic::Ordering::SeqCst), 1);
    let sobrou_ct: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE provedor = 'deepseek'")
            .fetch_one(pool)
            .await
            .unwrap();
    let sobrou_chv: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre WHERE servico = 'deepseek'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(sobrou_ct, 0, "conta conectando não deve sobrar após falha");
    assert_eq!(sobrou_chv, 0, "chave do cofre não deve sobrar após falha");

    // 2. Com a conferência concluindo `autenticado: true`: cria em `vigente`/`ativa` e grava `opcoes`/`versao_agente`.
    modo.store(1, std::sync::atomic::Ordering::SeqCst);
    let r_ok = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "deepseek",
            "tipo": "chave_api",
            "variante": "lyber",
            "escopo_conta": "pessoal",
            "apelido": "DeepSeek Lyber OK",
            "no_id": "no-ana",
            "chave": { "valor": "lyb_chave_teste_105752_000002" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_ok.status, 201, "{}", r_ok.texto());
    let conta = &r_ok.json()["conta"];
    let conta_id = conta["conta_id"].as_str().unwrap().to_owned();
    let etag = conta["etag"].as_str().unwrap().to_owned();
    assert_eq!(conta["estado_conta"], "ativa");
    let (versao_cli, opcoes_json): (String, String) = sqlx::query_as(
        "SELECT opcoes_versao_cli, opcoes_json FROM agentes_contas_perfis WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(versao_cli, "0.0.1");
    assert!(
        opcoes_json.contains("deepseek-v4.1-flash-1214-abliterated"),
        "opcoes_json deve ser persistido na criação: {opcoes_json}"
    );

    // 3. Em `PUT /chave` com `motivo: initialize_prazo_esgotado`: 503 `no.tempo_esgotado` preservando chave anterior.
    modo.store(2, std::sync::atomic::Ordering::SeqCst);
    let d_troca = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.chave",
            &json!({ "conta_id": conta_id, "cobranca_aviso_versao": "cob-1" }),
        )
        .await;
    let r_tr = req(
        amb.porta,
        "PUT",
        &format!("/api/v1/config/agentes/contas/{conta_id}/chave"),
        TOK_ANA,
        Some(&json!({
            "chave": { "valor": "lyb_chave_teste_105752_000003" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" },
            "etag_base": etag,
            "desafio_id": d_troca
        })),
    )
    .await;
    assert_eq!(r_tr.status, 503, "{}", r_tr.texto());
    assert_eq!(r_tr.codigo(), "no.tempo_esgotado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corppane_105752_conferir_manual_promove_chave_api_conectando_sem_promover_assinatura() {
    let amb = Ambiente::novo().await;
    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        |nome, _| match nome {
            "perfil.conferir" => json!({
                "autenticado": true,
                "versao_agente": "0.0.1",
                "opcoes": { "modos": [], "opcoes": [] }
            }),
            _ => json!({ "ok": true }),
        },
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // Garante o cofre local pessoal real da Ana criando uma conta inicial pela API.
    let r_seed = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        Some(&json!({
            "provedor": "deepseek",
            "tipo": "chave_api",
            "variante": "lyber",
            "escopo_conta": "pessoal",
            "apelido": "deepseek semente",
            "no_id": "no-ana",
            "chave": { "valor": "lyb_semente_0123456789abcdef00" },
            "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
        })),
    )
    .await;
    assert_eq!(r_seed.status, 201, "{}", r_seed.texto());
    let cofre_id: String = sqlx::query_scalar(
        "SELECT id FROM cofres_externos \
          WHERE escopo = 'pessoal' AND dono_pessoa = 'ana@exemplo.com' AND provedor = 'local_hkdf' \
          LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    // Simula a conta `chave_api` retida em `ciclo = 'conectando'` (estado observado em produção).
    sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, \
          servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
         VALUES ('chv_105752_presa', 'AGENTE_DEEPSEEK_105752', 'pessoal', 'ana@exemplo.com', ?1, \
                 'secreto_local', 'enc_dummy', '••••0001', 'deepseek', 'conta_agente', \
                 'ana@exemplo.com', ?2, ?2, 'et_chv_105752')",
    )
    .bind(&cofre_id)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let hash_a = "a".repeat(64);
    let hash_b = "b".repeat(64);
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, chave_cofre_id, \
          cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
         VALUES ('ct_105752_presa', 'pessoal', 'ana@exemplo.com', 'deepseek', 'chave_api', 'lyber', \
                 'deepseek presa', 'dono', 'indisponivel', 0, 'indisponivel', 'conectando', \
                 'conectando', 'chv_105752_presa', 'ana@exemplo.com', ?1, 'cob-1', \
                 'ana@exemplo.com', 'titular_reauth', ?2, 'et_ct_105752', ?1, ?1)",
    )
    .bind(agora)
    .bind(&hash_a)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES ('ct_105752_presa', 'no-ana', 'c10-ct_105752_presa', 'chave_do_cofre', 'conectando', 'ana@exemplo.com', ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Conta `login_assinatura` em `conectando` NÃO pode ser promovida por `/conferir`.
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          criada_por, desafio_tipo, desafio_hash, etag, criada_em, atualizada_em) \
         VALUES ('ct_105752_login', 'pessoal', 'ana@exemplo.com', 'claude', 'login_assinatura', '', \
                 'claude conectando', 'dono', 'indisponivel', 0, 'indisponivel', 'conectando', \
                 'conectando', 'ana@exemplo.com', 'titular_reauth', ?2, 'et_ct_105752b', ?1, ?1)",
    )
    .bind(agora)
    .bind(&hash_b)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES ('ct_105752_login', 'no-ana', 'c10-ct_105752_login', 'login_conduzido', 'conectando', 'ana@exemplo.com', ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let r_api = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_105752_presa/conferir",
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_api.status, 202, "{}", r_api.texto());
    let (ciclo, est_tec, est_ct, mot, conectada): (String, String, String, String, Option<i64>) =
        sqlx::query_as(
            "SELECT ciclo, estado_tecnico, estado_conta, motivo_estado, conectada_em \
               FROM agentes_contas WHERE conta_id = 'ct_105752_presa'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(ciclo, "vigente");
    assert_eq!(est_tec, "ativa");
    assert_eq!(est_ct, "ativa");
    assert_eq!(mot, "");
    assert!(conectada.is_some());

    let r_lg = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_105752_login/conferir",
        TOK_ANA,
        Some(&json!({ "no_id": "no-ana" })),
    )
    .await;
    assert_eq!(r_lg.status, 202, "{}", r_lg.texto());
    let ciclo_lg: String =
        sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = 'ct_105752_login'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        ciclo_lg, "conectando",
        "login_assinatura em conectando não deve ser promovido por /conferir"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corppane_105752_cancelamento_http_limpa_conta_chave_api_conectando() {
    let amb = Ambiente::novo().await;
    let chegou_conf = Arc::new(tokio::sync::Notify::new());
    let chegou_c = chegou_conf.clone();
    let removidos = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rem_c = removidos.clone();

    amb.registrar_no(
        "no-ana",
        "ana@exemplo.com",
        &[],
        None,
        move |nome, _| match nome {
            "perfil.criar" => json!({ "ok": true }),
            "perfil.remover" => {
                rem_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                json!({ "ok": true })
            }
            "perfil.conferir" => {
                chegou_c.notify_one();
                json!({ "__so_recebido": true })
            }
            _ => json!({ "ok": true }),
        },
    )
    .await;

    // Dispara POST /contas e cancela a tarefa HTTP assim que `perfil.conferir` chegar ao nó.
    let porta = amb.porta;
    let fut = tokio::spawn(async move {
        let _ = req_raw_prazo(
            porta,
            "POST",
            "/api/v1/config/agentes/contas",
            Some(TOK_ANA),
            Some(ORIGEM_OK),
            None,
            Some(&json!({
                "provedor": "deepseek",
                "tipo": "chave_api",
                "variante": "lyber",
                "escopo_conta": "pessoal",
                "apelido": "DeepSeek Abortada",
                "no_id": "no-ana",
                "chave": { "valor": "lyb_chave_teste_abort_105752" },
                "cobranca": { "ciente": true, "aviso_versao": "cob-1" }
            })),
            10,
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), chegou_conf.notified())
        .await
        .expect("perfil.conferir deveria ter chegado ao nó");
    fut.abort();
    let _ = fut.await;

    let pool = amb.srv.banco.pool_nucleo();
    let mut limpou = false;
    for _ in 0..40 {
        let cts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE provedor = 'deepseek'")
                .fetch_one(pool)
                .await
                .unwrap();
        let chvs: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM chaves_cofre WHERE servico = 'deepseek'")
                .fetch_one(pool)
                .await
                .unwrap();
        if cts == 0 && chvs == 0 && removidos.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
            limpou = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        limpou,
        "cancelar HTTP durante perfil.conferir deve limpar conta, chave e perfil no nó"
    );
}
