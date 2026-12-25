//! Testes de integração da redefinição gratuita de limite (*banked reset* / "Reset for free"):
//! - Política por pessoa em `PUT /api/v1/config/agentes/fila` (`redefinicao_modo`, `redefinicao_chrome_sessao`)
//!   e projeção em `GET /api/v1/config/agentes/contas` e `GET /api/v1/agentes/limites`;
//! - Rota `POST /api/v1/config/agentes/contas/{conta_id}/redefinicao-limite` (`verificar`, `aplicar`,
//!   `confirmar_manual`, `registrar_disponivel`, anti-IDOR, conta não assinatura, idempotência);
//! - Guardas de segurança via executor Chrome simulado: `conta_divergente` (multi-conta),
//!   `bloqueio_antirobo` (Cloudflare/CAPTCHA), `precisa_login`, `chrome_offline`, fechamento de aba;
//! - Gancho no failover automático ("conforme necessidade"): troca para 2ª conta livre sem gastar
//!   reset; quando não há conta livre, alerta no modo `alerta` ou reseta e retoma no modo `chrome_automatico`;
//! - Alerta periódico de redefinição prestes a vencer (`<= 24 h`).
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

use nucleo_agenda::agendados::PessoaAgenda;
use serde_json::{Value, json};
use servico::agentes_contas::{processar_eventos_lote_no, sanitizar_evento_antes_de_gravar};
use servico::agentes_limites::criar_espera_limite;
use servico::agentes_redefinicao::{
    ExecutorChromeRedefinicao, FutChrome, definir_executor_teste_chrome,
    verificar_avisos_redefinicao_expirando,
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
const TOK_ANA: &str = "tok-redef-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-redef-bia-0123456789abcdef";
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

async fn req_idem(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: &str,
    idem: Option<&str>,
    corpo: Option<&Value>,
) -> Resp {
    let corpo_str = corpo.map(|v| v.to_string()).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n",
        dados.len()
    );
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

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&Value>) -> Resp {
    let idem = (metodo != "GET").then(|| util::novo_id("idk").unwrap());
    req_idem(porta, metodo, caminho, tok, idem.as_deref(), corpo).await
}

fn mk_token(t: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

struct Ambiente {
    porta: u16,
    srv: Arc<Srv>,
    _nucleo: Arc<NucleoDominio>,
    _dir: tempfile::TempDir,
}

impl Drop for Ambiente {
    fn drop(&mut self) {
        definir_executor_teste_chrome(&self.srv.cfg.pasta_dados, None);
    }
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
                mk_token(TOK_ANA, "ana@exemplo.com", Papel::Usuario),
                mk_token(TOK_BIA, "bia@exemplo.com", Papel::Usuario),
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
                membros: vec!["ana@exemplo.com".to_owned(), "bia@exemplo.com".to_owned()],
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
        for (p, nome) in [("ana@exemplo.com", "Ana"), ("bia@exemplo.com", "Bia")] {
            sqlx::query(
                "INSERT INTO auth_contas \
                 (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
                 VALUES (?1, ?1, ?2, 'usuario', 'completo', 'local', 'ativa', ?3, ?4, ?4) \
                 ON CONFLICT(pessoa) DO NOTHING",
            )
            .bind(p)
            .bind(nome)
            .bind(HASH_SENHA_DEMO)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
        }

        let nucleo = abrir_dominio(&srv, &["ana@exemplo.com", "bia@exemplo.com"]).await;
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
            _dir: dir,
        }
    }

    async fn registrar_no(
        &self,
        no_id: &str,
        dono: &str,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": "kpub-teste-redef",
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": dono,
            "autorizados": [dono],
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
                    let envelope = json!({
                        "v": 1,
                        "tipo": "resposta",
                        "id": id,
                        "ok": true,
                        "resultado": resp_body,
                    });
                    if let Some(p) = travar(&con_c.pendentes).remove(&id) {
                        let _ = p.resposta.send(envelope);
                    }
                }
            }
        });
        log
    }

    async fn inserir_conta(
        &self,
        conta_id: &str,
        dono: &str,
        provedor: &str,
        tipo: &str,
        apelido: &str,
        email_ident: Option<&str>,
        no_id: &str,
        perfil_nome: &str,
    ) {
        let pool = self.srv.banco.pool_nucleo();
        let agora = util::agora_unix();
        let hash = util::sha256_hex(format!("teste\0{conta_id}").as_bytes());
        let (chave_id, cob_por, cob_em, cob_ver, origem_perfil) = if tipo == "chave_api" {
            let cid_chv = format!("chv_{conta_id}");
            sqlx::query(
                "INSERT OR IGNORE INTO cofres_externos \
                 (id, nome, provedor, escopo, dono_pessoa, estado, criado_por, criado_em, atualizado_em, etag) \
                 VALUES ('cfr_redef_pessoal', 'Cofre teste', 'local_hkdf', 'pessoal', ?1, 'ativo', ?1, ?2, ?2, 'etag-cfr-1')",
            )
            .bind(dono)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT OR IGNORE INTO chaves_cofre \
                 (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
                  sufixo_mascarado, servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
                 VALUES (?1, ?2, 'pessoal', ?3, 'cfr_redef_pessoal', 'secreto_local', 'enc-teste', \
                         '••••1234', ?4, 'agente', ?3, ?5, ?5, 'etag-chv-1')",
            )
            .bind(&cid_chv)
            .bind(format!("KEY_{conta_id}"))
            .bind(dono)
            .bind(provedor)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
            (
                Some(cid_chv),
                Some(dono),
                Some(agora),
                "cobranca-1",
                "chave_do_cofre",
            )
        } else {
            (None, None, None, "", "importado_pasta")
        };

        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              chave_cofre_id, cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, \
              identificacao, identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, ?4, ?5, 'dono', 'ativa', 0, 'ativa', '', 'vigente', \
                     ?6, ?7, ?8, ?9, ?10, 'a•••@exemplo.com', ?2, 'titular_reauth', ?11, 'etag-12345678', ?12, ?12, ?12)",
        )
        .bind(conta_id)
        .bind(dono)
        .bind(provedor)
        .bind(tipo)
        .bind(apelido)
        .bind(chave_id.as_deref())
        .bind(cob_por)
        .bind(cob_em)
        .bind(cob_ver)
        .bind(email_ident)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, 'pronto', ?5, ?6, ?6)",
        )
        .bind(conta_id)
        .bind(no_id)
        .bind(perfil_nome)
        .bind(origem_perfil)
        .bind(dono)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, conta_id)
            .await
            .unwrap();
    }

    async fn emitir_evento(&self, no_id: &str, mut ev: Value) {
        sanitizar_evento_antes_de_gravar(&mut ev);
        processar_eventos_lote_no(&self.srv, no_id, &[ev]).await;
    }
}

/// Executor Chrome simulado para testar todos os cenários sem depender de extensão real.
struct ChromeSimulado {
    online: bool,
    etapa: Mutex<usize>,
    url_inicial: String,
    titulo_inicial: String,
    texto_inicial: String,
    texto_apos_clique1: String,
    texto_apos_clique2: String,
    texto_conta: Option<String>,
    acoes: Arc<Mutex<Vec<(String, Value)>>>,
}

impl ChromeSimulado {
    fn disponivel_com_confirmacao(email: &str) -> (Arc<Self>, Arc<Mutex<Vec<(String, Value)>>>) {
        let acoes = Arc::new(Mutex::new(Vec::new()));
        let sim = Arc::new(Self {
            online: true,
            etapa: Mutex::new(0),
            url_inicial: "https://claude.ai/settings/usage".to_owned(),
            titulo_inicial: "Usage - Claude".to_owned(),
            texto_inicial: format!(
                "Account {email}\nSession usage 100% used\n1 limit reset available\nReset for free"
            ),
            texto_apos_clique1: "Confirm limit reset?\nThis will reset your current usage limits.\nConfirm reset\nCancel".to_owned(),
            texto_apos_clique2: "Limits have been reset\n0% used\nNo resets available".to_owned(),
            texto_conta: None,
            acoes: acoes.clone(),
        });
        (sim, acoes)
    }
}

impl ExecutorChromeRedefinicao for ChromeSimulado {
    fn online<'a>(&'a self, _email: &'a str, _sessao: Option<&'a str>) -> FutChrome<'a, bool> {
        let on = self.online;
        Box::pin(async move { Ok(on) })
    }

    fn chamar<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        acao: &'a str,
        params: Value,
        _sessao: Option<&'a str>,
        _contexto: &'a str,
    ) -> FutChrome<'a, Value> {
        let acao_s = acao.to_owned();
        self.acoes
            .lock()
            .unwrap()
            .push((acao_s.clone(), params.clone()));
        let url_ini = self.url_inicial.clone();
        let tit_ini = self.titulo_inicial.clone();
        let txt_ini = self.texto_inicial.clone();
        let txt_c1 = self.texto_apos_clique1.clone();
        let txt_c2 = self.texto_apos_clique2.clone();
        let txt_conta = self.texto_conta.clone();

        let etapa_val = {
            let mut g = self.etapa.lock().unwrap();
            if acao_s == "clicar" {
                *g += 1;
            }
            *g
        };

        // Detecta leitura logo após navegação para página de conta.
        let leu_conta = {
            let g = self.acoes.lock().unwrap();
            g.iter()
                .rev()
                .find(|(a, _)| a == "navegar")
                .is_some_and(|(_, p)| {
                    p["url"]
                        .as_str()
                        .is_some_and(|u| u.contains("/account") || u.contains("Account"))
                })
        };

        Box::pin(async move {
            match acao_s.as_str() {
                "abrir" => Ok(json!({ "tab_id": 77, "url": url_ini, "titulo": tit_ini })),
                "esperar" | "navegar" | "fechar_aba" | "clicar" => Ok(json!({ "ok": true })),
                "ler" => {
                    if leu_conta && let Some(tc) = txt_conta {
                        return Ok(json!({
                            "tab_id": 77,
                            "url": "https://claude.ai/settings/account",
                            "titulo": "Account - Claude",
                            "texto": tc,
                        }));
                    }
                    let txt = match etapa_val {
                        0 => txt_ini,
                        1 => txt_c1,
                        _ => txt_c2,
                    };
                    Ok(json!({
                        "tab_id": 77,
                        "url": url_ini,
                        "titulo": tit_ini,
                        "texto": txt,
                    }))
                }
                _ => Ok(json!({ "ok": true })),
            }
        })
    }
}

#[tokio::test]
async fn fila_persiste_redefinicao_modo_e_aparece_em_contas_e_limites() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-1", "ana@exemplo.com", |_, _| json!({}))
        .await;
    amb.inserir_conta(
        "ct_redef_cl1",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude Pro",
        Some("ana@exemplo.com"),
        "no-1",
        "cl-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_ag1",
        "ana@exemplo.com",
        "antigravity",
        "login_assinatura",
        "AG Pro",
        Some("ana@exemplo.com"),
        "no-1",
        "ag-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_api1",
        "ana@exemplo.com",
        "claude",
        "chave_api",
        "Claude API",
        None,
        "no-1",
        "api-1",
    )
    .await;

    // Estado inicial: padrão seguro `alerta` e projeção `redefinicao` por conta.
    let r_lim = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r_lim.status, 200);
    let jl = r_lim.json();
    assert_eq!(jl["redefinicao_modo"], "alerta");
    let contas = jl["contas"].as_array().unwrap();
    let cl = contas
        .iter()
        .find(|c| c["conta_id"] == "ct_redef_cl1")
        .unwrap();
    assert_eq!(cl["redefinicao"]["suportada"], true);
    assert_eq!(cl["redefinicao"]["suporta_chrome"], true);
    let ag = contas
        .iter()
        .find(|c| c["conta_id"] == "ct_redef_ag1")
        .unwrap();
    assert_eq!(ag["redefinicao"]["suportada"], true);
    assert_eq!(ag["redefinicao"]["suporta_chrome"], false);
    let api = contas
        .iter()
        .find(|c| c["conta_id"] == "ct_redef_api1")
        .unwrap();
    assert_eq!(api["redefinicao"]["suportada"], false);

    // Valor inválido em `PUT /fila` retorna 400.
    let r_bad = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": false,
            "redefinicao_modo": "invalido",
            "itens": [{ "conta_id": "ct_redef_cl1", "posicao": 1, "entra": true }],
        })),
    )
    .await;
    assert_eq!(r_bad.status, 400);

    // Salva `chrome_automatico` + sessão Chrome opcional.
    let r_put = req(
        amb.porta,
        "PUT",
        "/api/v1/config/agentes/fila",
        TOK_ANA,
        Some(&json!({
            "troca_automatica": false,
            "redefinicao_modo": "chrome_automatico",
            "redefinicao_chrome_sessao": "chrome-casa",
            "itens": [{ "conta_id": "ct_redef_cl1", "posicao": 1, "entra": true }],
        })),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.json());
    assert_eq!(
        r_put.json()["fila"]["redefinicao_modo"],
        "chrome_automatico"
    );
    assert_eq!(
        r_put.json()["fila"]["redefinicao_chrome_sessao"],
        "chrome-casa"
    );

    // Confirma persistência em GET /contas e GET /limites.
    let r_contas = req(
        amb.porta,
        "GET",
        "/api/v1/config/agentes/contas",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_contas.status, 200);
    assert_eq!(
        r_contas.json()["fila"]["redefinicao_modo"],
        "chrome_automatico"
    );
    let r_lim2 = req(amb.porta, "GET", "/api/v1/agentes/limites", TOK_ANA, None).await;
    assert_eq!(r_lim2.json()["redefinicao_modo"], "chrome_automatico");
}

#[tokio::test]
async fn rota_redefinicao_verificar_aplicar_manual_registrar_e_idempotencia() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-1", "ana@exemplo.com", |_, _| json!({}))
        .await;
    amb.inserir_conta(
        "ct_redef_cl1",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude 1",
        Some("ana@exemplo.com"),
        "no-1",
        "cl-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_ag1",
        "ana@exemplo.com",
        "antigravity",
        "login_assinatura",
        "AG 1",
        Some("ana@exemplo.com"),
        "no-1",
        "ag-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_api1",
        "ana@exemplo.com",
        "claude",
        "chave_api",
        "API 1",
        None,
        "no-1",
        "api-1",
    )
    .await;

    // Anti-IDOR: Bia recebe 404 na conta pessoal da Ana.
    let r_idor = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_BIA,
        Some(&json!({ "acao": "verificar" })),
    )
    .await;
    assert_eq!(r_idor.status, 404);

    // Conta chave_api recebe 422.
    let r_api = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_api1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "verificar" })),
    )
    .await;
    assert_eq!(r_api.status, 422);
    assert_eq!(r_api.codigo(), "redefinicao.tipo_conta_incompativel");

    // Instala mock Chrome com 1 reset disponível + modal de confirmação.
    let (sim, acoes) = ChromeSimulado::disponivel_com_confirmacao("ana@exemplo.com");
    let sim_f = sim.clone();
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim_f.clone())),
    );

    // 1. Verificar: descobre 1 reset disponível sem clicar e fecha a aba.
    let r_ver = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "verificar" })),
    )
    .await;
    assert_eq!(r_ver.status, 200);
    let jv = r_ver.json();
    assert_eq!(jv["ok"], true);
    assert_eq!(jv["disponivel"], true);
    assert_eq!(jv["aplicada"], false);
    assert_eq!(jv["quantidade"], 1);
    {
        let log = acoes.lock().unwrap();
        assert!(!log.iter().any(|(a, _)| a == "clicar"));
        assert!(log.iter().any(|(a, _)| a == "fechar_aba"));
    }

    // Marca a conta como limitada + restrição de modelo + espera durável.
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = 'limitado_5h', uso_5h_pct = 100.0, volta_5h_em = ?1, volta_efetiva_em = ?1 \
          WHERE conta_id = 'ct_redef_cl1'",
    )
    .bind(agora + 7200)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_modelos_restricoes \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, modelo, motivo, volta_em, medido_em, atualizado_em) \
         VALUES ('pessoal', 'ana@exemplo.com', 'claude', 'ct_redef_cl1', 'padrao', 'claude-opus', 'limitado_modelo', ?1, ?2, ?2)",
    )
    .bind(agora + 7200)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let esp_id = criar_espera_limite(
        &amb.srv,
        "ana@exemplo.com",
        Some("sess-esp-1"),
        None,
        "claude",
        "ct_redef_cl1",
        "padrao",
        "limitado_5h",
        None,
        agora + 7200,
        agora,
    )
    .await
    .unwrap()
    .unwrap();

    // 2. Aplicar via Chrome com chave de idempotência: clica, confirma, limpa cota e antecipa espera.
    acoes.lock().unwrap().clear();
    let r_ap = req_idem(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some("idem-redef-aplicar-1"),
        Some(&json!({ "acao": "aplicar" })),
    )
    .await;
    assert_eq!(r_ap.status, 200);
    let ja = r_ap.json();
    assert_eq!(ja["ok"], true);
    assert_eq!(ja["aplicada"], true);
    assert_eq!(ja["estado"], "aplicada");
    {
        let log = acoes.lock().unwrap();
        let cliques: Vec<&str> = log
            .iter()
            .filter(|(a, _)| a == "clicar")
            .filter_map(|(_, p)| p["texto"].as_str())
            .collect();
        assert_eq!(cliques, vec!["Reset for free", "Confirm reset"]);
        assert!(log.iter().any(|(a, _)| a == "fechar_aba"));
    }

    // Cota voltou a `livre`, restrição de modelo removida e espera antecipada.
    let (est_g, uso5): (String, f64) = sqlx::query_as(
        "SELECT estado_grupo, uso_5h_pct FROM agentes_cotas_estado WHERE conta_id = 'ct_redef_cl1' LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_g, "livre");
    assert!((uso5 - 0.0).abs() < f64::EPSILON);

    let rest_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_modelos_restricoes WHERE conta_id = 'ct_redef_cl1'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(rest_qtd, 0);

    let volta_esp: i64 =
        sqlx::query_scalar("SELECT retomar_em FROM agenda_esperas_limite WHERE id = ?1")
            .bind(&esp_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(volta_esp <= agora + 5, "espera antecipada após reset");

    // Replay com mesma Idempotency-Key não dispara novas ações no Chrome.
    let antes_replay = acoes.lock().unwrap().len();
    let r_rep = req_idem(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some("idem-redef-aplicar-1"),
        Some(&json!({ "acao": "aplicar" })),
    )
    .await;
    assert_eq!(r_rep.status, 200);
    assert_eq!(acoes.lock().unwrap().len(), antes_replay);

    // 3. Antigravity: `confirmar_manual` funciona mesmo sem suporte a Chrome.
    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = 'limitado_5h', uso_5h_pct = 100.0, volta_5h_em = ?1, volta_efetiva_em = ?1 \
          WHERE conta_id = 'ct_redef_ag1'",
    )
    .bind(agora + 3600)
    .execute(pool)
    .await
    .unwrap();
    let r_man = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_ag1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "confirmar_manual" })),
    )
    .await;
    assert_eq!(r_man.status, 200);
    assert_eq!(r_man.json()["aplicada"], true);
    let est_ag: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_redef_ag1' LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_ag, "livre");

    // 4. Registrar disponível com vencimento em 6 h -> alerta periódico dispara aviso no sino.
    let exp_6h = agora + 6 * 3600;
    let r_reg = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({
            "acao": "registrar_disponivel",
            "quantidade": 2,
            "expira_em": exp_6h,
        })),
    )
    .await;
    assert_eq!(r_reg.status, 200);
    assert_eq!(r_reg.json()["disponivel"], true);
    assert_eq!(r_reg.json()["quantidade"], 2);

    verificar_avisos_redefinicao_expirando(&amb.srv).await;
    let avisos_exp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central \
          WHERE destinatario = 'ana@exemplo.com' AND chave_dedupe LIKE 'redefinicao_expira:ct_redef_cl1:%'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(avisos_exp, 1);
}

#[tokio::test]
async fn guardas_chrome_conta_divergente_captcha_login_e_offline() {
    let amb = Ambiente::novo().await;
    amb.registrar_no("no-1", "ana@exemplo.com", |_, _| json!({}))
        .await;
    amb.inserir_conta(
        "ct_redef_cl1",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude 1",
        Some("ana1@exemplo.com"),
        "no-1",
        "cl-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_cl2",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude 2",
        Some("ana2@exemplo.com"),
        "no-1",
        "cl-2",
    )
    .await;

    // Caso 1: Chrome logado na conta 2 enquanto tenta aplicar na conta 1 -> aborta com 0 cliques.
    let acoes1 = Arc::new(Mutex::new(Vec::new()));
    let sim1 = Arc::new(ChromeSimulado {
        online: true,
        etapa: Mutex::new(0),
        url_inicial: "https://claude.ai/settings/usage".to_owned(),
        titulo_inicial: "Usage - Claude".to_owned(),
        texto_inicial: "Signed in as ana2@exemplo.com\nReset for free".to_owned(),
        texto_apos_clique1: String::new(),
        texto_apos_clique2: String::new(),
        texto_conta: None,
        acoes: acoes1.clone(),
    });
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim1.clone())),
    );
    let r1 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "aplicar" })),
    )
    .await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.json()["ok"], false);
    assert_eq!(r1.json()["estado"], "conta_divergente");
    assert!(!acoes1.lock().unwrap().iter().any(|(a, _)| a == "clicar"));
    assert!(
        acoes1
            .lock()
            .unwrap()
            .iter()
            .any(|(a, _)| a == "fechar_aba")
    );

    // Caso 2: Cloudflare / CAPTCHA -> aborta imediatamente com `bloqueio_antirobo` e 0 cliques.
    let acoes2 = Arc::new(Mutex::new(Vec::new()));
    let sim2 = Arc::new(ChromeSimulado {
        online: true,
        etapa: Mutex::new(0),
        url_inicial: "https://claude.ai/settings/usage".to_owned(),
        titulo_inicial: "Just a moment...".to_owned(),
        texto_inicial: "Verify you are human by completing the action below. Cloudflare".to_owned(),
        texto_apos_clique1: String::new(),
        texto_apos_clique2: String::new(),
        texto_conta: None,
        acoes: acoes2.clone(),
    });
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim2.clone())),
    );
    let r2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "aplicar" })),
    )
    .await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json()["estado"], "bloqueio_antirobo");
    assert!(!acoes2.lock().unwrap().iter().any(|(a, _)| a == "clicar"));
    assert!(
        acoes2
            .lock()
            .unwrap()
            .iter()
            .any(|(a, _)| a == "fechar_aba")
    );

    // Caso 3: Redirecionou para login -> `precisa_login`, 0 cliques.
    let acoes3 = Arc::new(Mutex::new(Vec::new()));
    let sim3 = Arc::new(ChromeSimulado {
        online: true,
        etapa: Mutex::new(0),
        url_inicial: "https://claude.ai/login".to_owned(),
        titulo_inicial: "Sign in".to_owned(),
        texto_inicial: "Continue with Google".to_owned(),
        texto_apos_clique1: String::new(),
        texto_apos_clique2: String::new(),
        texto_conta: None,
        acoes: acoes3.clone(),
    });
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim3.clone())),
    );
    let r3 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "verificar" })),
    )
    .await;
    assert_eq!(r3.status, 200);
    assert_eq!(r3.json()["estado"], "precisa_login");
    assert!(!acoes3.lock().unwrap().iter().any(|(a, _)| a == "clicar"));

    // Caso 4: Chrome desconectado -> `chrome_offline`.
    let acoes4 = Arc::new(Mutex::new(Vec::new()));
    let sim4 = Arc::new(ChromeSimulado {
        online: false,
        etapa: Mutex::new(0),
        url_inicial: String::new(),
        titulo_inicial: String::new(),
        texto_inicial: String::new(),
        texto_apos_clique1: String::new(),
        texto_apos_clique2: String::new(),
        texto_conta: None,
        acoes: acoes4.clone(),
    });
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim4.clone())),
    );
    let r4 = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/contas/ct_redef_cl1/redefinicao-limite",
        TOK_ANA,
        Some(&json!({ "acao": "aplicar" })),
    )
    .await;
    assert_eq!(r4.status, 200);
    assert_eq!(r4.json()["estado"], "chrome_offline");
    assert_eq!(r4.json()["chrome_online"], false);
    assert!(acoes4.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failover_conforme_necessidade_troca_primeiro_alerta_ou_chrome_auto() {
    let amb = Ambiente::novo().await;
    let cmds_no = amb
        .registrar_no("no-1", "ana@exemplo.com", |nome, _dados| match nome {
            "fila.soltar" => json!({ "retomou": true, "liberados": 1 }),
            _ => json!({ "ok": true }),
        })
        .await;
    amb.inserir_conta(
        "ct_redef_cl1",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude 1",
        Some("ana1@exemplo.com"),
        "no-1",
        "cl-1",
    )
    .await;
    amb.inserir_conta(
        "ct_redef_cl2",
        "ana@exemplo.com",
        "claude",
        "login_assinatura",
        "Claude 2",
        Some("ana2@exemplo.com"),
        "no-1",
        "cl-2",
    )
    .await;

    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // Configura fila com troca automática + redefinicao_modo = chrome_automatico.
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          redefinicao_modo, redefinicao_chrome_sessao, aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES ('ana@exemplo.com', 1, 0, 0, 'ordem_fila', 'chrome_automatico', '', 'v1', ?1, 'etag-fila-1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    for (pos, cid) in [(1i64, "ct_redef_cl1"), (2i64, "ct_redef_cl2")] {
        sqlx::query(
            "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES ('ana@exemplo.com', ?1, ?2, 1)",
        )
        .bind(cid)
        .bind(pos)
        .execute(pool)
        .await
        .unwrap();
    }

    // Sessão ativa na conta 1.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "sess-f1",
            &json!({
                "sessao": "sess-f1",
                "no": "no-1",
                "dono_sessao": "ana@exemplo.com",
                "agente": "claude",
                "perfil": "cl-1",
                "estado": "ativa",
            }),
        )
        .unwrap();

    // Instala mock Chrome pronto para resetar `ana1@exemplo.com`.
    let (sim1, acoes1) = ChromeSimulado::disponivel_com_confirmacao("ana1@exemplo.com");
    let sim1_f = sim1.clone();
    definir_executor_teste_chrome(
        &amb.srv.cfg.pasta_dados,
        Some(Arc::new(move || sim1_f.clone())),
    );

    // Cenário A: ct_redef_cl2 está livre -> failover troca para ct_redef_cl2 SEM acionar Chrome!
    amb.emitir_evento(
        "no-1",
        json!({
            "nome": "limite",
            "sessao": "sess-f1",
            "dados": {
                "perfil": "cl-1",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno",
            }
        }),
    )
    .await;

    for _ in 0..80 {
        if cmds_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.trocar_perfil" && c["dados"]["perfil"] == "cl-2")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        acoes1.lock().unwrap().is_empty(),
        "não deve gastar redefinição enquanto houver outra conta livre do provedor"
    );
    assert!(
        cmds_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.trocar_perfil" && c["dados"]["perfil"] == "cl-2"),
        "deve ter trocado para cl-2: {:?}",
        *cmds_no.lock().unwrap()
    );

    // Cenário B: agora ct_redef_cl1 já está limitada, modo `alerta` na fila, ct_redef_cl2 bate no limite ->
    // nenhuma conta livre -> emite aviso no sino e NÃO abre Chrome.
    sqlx::query(
        "UPDATE agentes_fila_config SET redefinicao_modo = 'alerta' WHERE pessoa = 'ana@exemplo.com'",
    )
    .execute(pool)
    .await
    .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "sess-f2",
            &json!({
                "sessao": "sess-f2",
                "no": "no-1",
                "dono_sessao": "ana@exemplo.com",
                "agente": "claude",
                "perfil": "cl-2",
                "estado": "ativa",
            }),
        )
        .unwrap();

    amb.emitir_evento(
        "no-1",
        json!({
            "nome": "limite",
            "sessao": "sess-f2",
            "dados": {
                "perfil": "cl-2",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno",
            }
        }),
    )
    .await;

    let mut avisos_alerta: i64 = 0;
    for _ in 0..80 {
        avisos_alerta = sqlx::query_scalar(
            "SELECT COUNT(*) FROM avisos_central \
              WHERE destinatario = 'ana@exemplo.com' AND chave_dedupe = 'redefinicao_sugerida:ana@exemplo.com:ct_redef_cl2'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if avisos_alerta >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        acoes1.lock().unwrap().is_empty(),
        "modo alerta não chama Chrome"
    );
    assert_eq!(avisos_alerta, 1, "modo alerta deve avisar no sino");

    // Cenário C: modo `chrome_automatico` sem nenhuma conta livre -> reseta ct_redef_cl1 e retoma sessão!
    sqlx::query(
        "UPDATE agentes_fila_config SET redefinicao_modo = 'chrome_automatico' WHERE pessoa = 'ana@exemplo.com'",
    )
    .execute(pool)
    .await
    .unwrap();
    cmds_no.lock().unwrap().clear();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "sess-f3",
            &json!({
                "sessao": "sess-f3",
                "no": "no-1",
                "dono_sessao": "ana@exemplo.com",
                "agente": "claude",
                "perfil": "cl-1",
                "estado": "ativa",
            }),
        )
        .unwrap();

    amb.emitir_evento(
        "no-1",
        json!({
            "nome": "limite",
            "sessao": "sess-f3",
            "dados": {
                "perfil": "cl-1",
                "tipo": "limitado_5h",
                "grupo_cota": "padrao",
                "uso_pct": 100.0,
                "volta_em": agora + 3600,
                "fonte": "erro_turno",
            }
        }),
    )
    .await;

    for _ in 0..80 {
        if cmds_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "sess-f3")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let cliques: Vec<String> = acoes1
        .lock()
        .unwrap()
        .iter()
        .filter(|(a, _)| a == "clicar")
        .filter_map(|(_, p)| p["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(cliques, vec!["Reset for free", "Confirm reset"]);

    let est_cl1: String = sqlx::query_scalar(
        "SELECT estado_grupo FROM agentes_cotas_estado WHERE conta_id = 'ct_redef_cl1' LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_cl1, "livre",
        "cota de ct_redef_cl1 liberada pelo reset automático"
    );

    assert!(
        cmds_no
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "sess-f3"),
        "sessão retomada automaticamente após redefinição de limite: {:?}",
        *cmds_no.lock().unwrap()
    );
}
